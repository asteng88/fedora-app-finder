from __future__ import annotations

import json
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote

import requests

from .archive_inspector import slugify
from .menu_manager import find_existing_desktop_file, is_in_fedora_menu, parse_desktop_file
from .models import ArtifactKind, InstallMode, InstalledApp, SourceType
from .searchers import (
    HTTP_TIMEOUT,
    USER_AGENT,
    _asset_rank,
    _is_linux_asset_name,
    classify_filename,
    deb_arch_for_host,
    host_arch,
)

DEFAULT_REGISTRY_PATH = Path.home() / ".local/share/fedora-app-finder/installed.json"

_SNAP_RUNTIME_PREFIXES = (
    "core",
    "bare",
    "snapd",
    "gnome-",
    "gtk-",
    "kde-",
    "kf5-",
    "kf6-",
    "mesa-",
    "icon-themes",
    "sound-themes",
    "cups",
    "firmware-updater",
    "snap-store",
)


def now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def _version_tuple(raw: str) -> tuple[int, ...]:
    cleaned = raw.strip().lstrip("vV")
    # Strip Debian/RPM release suffix like -1 or -1.fc45
    cleaned = re.split(r"[-+~]", cleaned, maxsplit=1)[0]
    nums = [int(n) for n in re.findall(r"\d+", cleaned)]
    return tuple(nums) if nums else (0,)


def is_newer_version(current: str, latest: str) -> bool:
    if not latest or not latest.strip():
        return False
    if not current or not current.strip():
        return True
    cur_t = _version_tuple(current)
    lat_t = _version_tuple(latest)
    if cur_t != lat_t:
        return lat_t > cur_t
    return latest.strip().lstrip("vV") != current.strip().lstrip("vV")


def send_desktop_toast(title: str, body: str, urgency: str = "normal") -> bool:
    """Sends a native Fedora / KDE Plasma desktop toast notification via libnotify (`notify-send`)."""
    if not shutil.which("notify-send"):
        return False
    try:
        subprocess.run(
            [
                "notify-send",
                "--app-name=Fedora App Finder",
                "--icon=fedora-app-finder",
                f"--urgency={urgency}",
                title,
                body,
            ],
            capture_output=True,
            timeout=5,
            check=False,
        )
        return True
    except Exception:
        return False


class InstalledAppsRegistry:
    """Persistent registry of apps installed/tracked by Fedora App Finder."""

    def __init__(self, path: Optional[Path] = None) -> None:
        self.path = path or DEFAULT_REGISTRY_PATH
        self._apps: dict[str, InstalledApp] = {}
        self.load()

    def load(self) -> None:
        self._apps.clear()
        if not self.path.is_file():
            return
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
            if isinstance(raw, list):
                for item in raw:
                    if isinstance(item, dict) and item.get("app_id"):
                        app = InstalledApp.from_dict(item)
                        self._apps[app.app_id] = app
        except Exception:
            pass

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = [app.to_dict() for app in self.list_apps()]
        self.path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")

    def list_apps(self) -> list[InstalledApp]:
        return sorted(self._apps.values(), key=lambda a: (not a.update_available, a.name.lower()))

    def get(self, app_id: str) -> Optional[InstalledApp]:
        return self._apps.get(app_id)

    def upsert(self, app: InstalledApp) -> None:
        if not app.installed_at:
            app.installed_at = now_iso()
        self._apps[app.app_id] = app
        self.save()

    def remove(self, app_id: str) -> None:
        if app_id in self._apps:
            del self._apps[app_id]
            self.save()

    def refresh_menu_statuses(self) -> None:
        """Re-checks actual Fedora menu visibility for every tracked app."""
        changed = False
        user_apps = Path.home() / ".local/share/applications"
        for app in self._apps.values():
            desktop_path: Optional[Path] = Path(app.desktop_entry_path) if app.desktop_entry_path else None
            if not desktop_path or not desktop_path.is_file():
                # Prefer a visible user entry first
                desktop_path = find_existing_desktop_file(
                    slug=app.slug,
                    package_id=app.package_id,
                    kind=app.kind,
                    extra_dirs=[user_apps, Path("/usr/share/applications")],
                )
            visible, main_cat = is_in_fedora_menu(desktop_path)
            new_path = str(desktop_path) if (desktop_path and desktop_path.is_file()) else ""
            if app.in_menu != visible or (main_cat and app.menu_category != main_cat) or (new_path and app.desktop_entry_path != new_path):
                app.in_menu = visible
                if main_cat:
                    app.menu_category = main_cat
                if new_path:
                    app.desktop_entry_path = new_path
                changed = True
        if changed:
            self.save()

    def discover_existing_apps(self) -> int:
        """
        Auto-discovers apps already installed via Snap, ~/.local/share/AppImages, or ~/.local/opt
        (e.g. UpNote installed via Snap) so they appear in Installed Apps automatically.
        """
        added = 0

        # 1. Discover user Snaps (skip base/runtime snaps)
        discovered_snaps: dict[str, tuple[str, str]] = {}  # snap_name -> (version, confinement)
        if shutil.which("snap"):
            try:
                proc = subprocess.run(["snap", "list"], capture_output=True, text=True, timeout=4)
                if proc.returncode == 0:
                    for line in proc.stdout.splitlines()[1:]:
                        parts = line.split()
                        if len(parts) < 2:
                            continue
                        snap_name, ver = parts[0], parts[1]
                        if snap_name in _SNAP_RUNTIME_PREFIXES or snap_name.startswith(_SNAP_RUNTIME_PREFIXES):
                            continue
                        confinement = "classic" if "classic" in line.lower() else "strict"
                        discovered_snaps[snap_name] = (ver, confinement)
            except Exception:
                pass

        # Also inspect /var/lib/snapd/desktop/applications/*.desktop as an instant fallback
        snap_desktop_dir = Path("/var/lib/snapd/desktop/applications")
        if snap_desktop_dir.is_dir():
            for df in sorted(snap_desktop_dir.glob("*.desktop")):
                fields = parse_desktop_file(df)
                snap_name = fields.get("X-SnapInstanceName") or df.stem.split("_")[0]
                if not snap_name or snap_name in _SNAP_RUNTIME_PREFIXES or snap_name.startswith(_SNAP_RUNTIME_PREFIXES):
                    continue
                if snap_name not in discovered_snaps:
                    discovered_snaps[snap_name] = ("", "strict")

        for snap_name, (ver, confinement) in discovered_snaps.items():
            app_id = f"snap:{snap_name}"
            if app_id in self._apps:
                if ver and self._apps[app_id].version != ver:
                    self._apps[app_id].version = ver
                continue
            snap_desktop = snap_desktop_dir / f"{snap_name}_{snap_name}.desktop"
            if not snap_desktop.is_file():
                matches = list(snap_desktop_dir.glob(f"{snap_name}_*.desktop"))
                snap_desktop = matches[0] if matches else snap_desktop
            fields = parse_desktop_file(snap_desktop) if snap_desktop.is_file() else {}
            display_name = fields.get("Name") or snap_name.capitalize()
            summary = fields.get("Comment") or f"Ubuntu Snap package ({snap_name})"
            user_desktop = find_existing_desktop_file(
                slug=snap_name,
                package_id=snap_name,
                kind=ArtifactKind.SNAP.value,
                extra_dirs=[Path.home() / ".local/share/applications"],
            )
            visible, main_cat = is_in_fedora_menu(user_desktop)
            self._apps[app_id] = InstalledApp(
                app_id=app_id,
                name=display_name,
                slug=slugify(snap_name),
                source=SourceType.SNAP.value,
                kind=ArtifactKind.SNAP.value,
                version=ver,
                summary=summary,
                install_mode=InstallMode.DEFAULT.value,
                package_id=snap_name,
                homepage_url=f"https://snapcraft.io/{snap_name}",
                confinement=confinement,
                in_menu=visible,
                menu_category=main_cat,
                desktop_entry_path=str(user_desktop) if user_desktop else "",
                installed_at=now_iso(),
            )
            added += 1

        # 2. Discover local AppImages
        appimage_dir = Path.home() / ".local/share/AppImages"
        if appimage_dir.is_dir():
            for ai in sorted(appimage_dir.glob("*.AppImage")):
                slug = slugify(ai.stem)
                app_id = f"appimage:{slug}"
                if app_id in self._apps:
                    continue
                df = Path.home() / ".local/share/applications" / f"{slug}.desktop"
                visible, main_cat = is_in_fedora_menu(df)
                self._apps[app_id] = InstalledApp(
                    app_id=app_id,
                    name=ai.stem,
                    slug=slug,
                    source=SourceType.DOWNLOADS.value,
                    kind=ArtifactKind.APPIMAGE.value,
                    summary="Local AppImage installation",
                    local_path=str(ai),
                    in_menu=visible,
                    menu_category=main_cat,
                    desktop_entry_path=str(df) if df.is_file() else "",
                    installed_at=now_iso(),
                )
                added += 1

        # 3. Discover ~/.local/opt installs
        local_opt = Path.home() / ".local/opt"
        if local_opt.is_dir():
            for d in sorted(local_opt.iterdir()):
                if not d.is_dir():
                    continue
                slug = slugify(d.name)
                if any(a.slug == slug for a in self._apps.values()):
                    continue
                app_id = f"local:{slug}"
                df = find_existing_desktop_file(
                    slug=slug,
                    extra_dirs=[Path.home() / ".local/share/applications"],
                )
                visible, main_cat = is_in_fedora_menu(df)
                self._apps[app_id] = InstalledApp(
                    app_id=app_id,
                    name=d.name,
                    slug=slug,
                    source=SourceType.DOWNLOADS.value,
                    kind=ArtifactKind.ARCHIVE.value,
                    install_mode=InstallMode.ARCHIVE_LOCAL.value,
                    summary=f"Local user install in {d}",
                    local_path=str(d),
                    in_menu=visible,
                    menu_category=main_cat,
                    desktop_entry_path=str(df) if df else "",
                    installed_at=now_iso(),
                )
                added += 1

        self.refresh_menu_statuses()
        if added > 0:
            self.save()
        return added


def _check_snap_update(app: InstalledApp) -> tuple[bool, str, str, str]:
    snap_name = app.package_id or app.slug
    if not snap_name:
        return False, "", "", "No snap name"
    try:
        resp = requests.get(
            f"https://api.snapcraft.io/v2/snaps/info/{quote(snap_name)}",
            headers={
                "User-Agent": USER_AGENT,
                "Snap-Device-Series": "16",
                "Snap-Device-Architecture": deb_arch_for_host(),
            },
            timeout=HTTP_TIMEOUT,
        )
        resp.raise_for_status()
        data = resp.json()
        target_arch = deb_arch_for_host()
        latest = ""
        for entry in data.get("channel-map", []):
            ch = entry.get("channel") or {}
            if ch.get("risk") == "stable" and ch.get("architecture") == target_arch:
                latest = str(entry.get("version") or "")
                break
        if latest:
            has_upd = is_newer_version(app.version, latest)
            note = f"Update available: {latest}" if has_upd else "Up to date"
            return has_upd, latest, "", note
    except Exception as exc:
        return False, "", "", f"Check failed: {exc}"
    return False, app.version, "", "Up to date"


def _check_dnf_update(app: InstalledApp) -> tuple[bool, str, str, str]:
    pkg = app.package_id or app.slug
    if not pkg:
        return False, "", "", ""
    try:
        proc = subprocess.run(
            ["dnf", "check-upgrade", "--quiet", pkg],
            capture_output=True,
            text=True,
            timeout=20,
        )
        # dnf check-upgrade exits 100 when updates are available
        if proc.returncode == 100:
            for line in proc.stdout.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0].split(".")[0] == pkg:
                    latest = parts[1]
                    return True, latest, "", f"Update available: {latest}"
        return False, app.version, "", "Up to date"
    except Exception as exc:
        return False, "", "", f"Check failed: {exc}"


def _check_flatpak_update(app: InstalledApp) -> tuple[bool, str, str, str]:
    app_id = app.package_id
    if not app_id or not shutil.which("flatpak"):
        return False, "", "", ""
    scope = "--system" if app.install_mode == InstallMode.FLATPAK_SYSTEM.value else "--user"
    try:
        proc = subprocess.run(
            ["flatpak", "remote-ls", "--updates", scope, "--columns=application,version"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if parts and parts[0].strip() == app_id:
                latest = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "newer"
                return True, latest, "", f"Update available: {latest}"
        return False, app.version, "", "Up to date"
    except Exception as exc:
        return False, "", "", f"Check failed: {exc}"


def _check_github_update(app: InstalledApp) -> tuple[bool, str, str, str]:
    repo = app.github_repo
    if not repo:
        return False, "", "", ""
    try:
        resp = requests.get(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code != 200:
            return False, "", "", "GitHub check unavailable"
        rel = resp.json()
        latest = str(rel.get("tag_name") or "").lstrip("vV")
        has_upd = is_newer_version(app.version, latest)
        best_url = ""
        if has_upd:
            arch = host_arch()
            candidates: list[tuple[int, str]] = []
            for asset in rel.get("assets") or []:
                aname = asset.get("name") or ""
                url = asset.get("browser_download_url") or ""
                if not url or not _is_linux_asset_name(aname, arch):
                    continue
                kind = classify_filename(aname)
                if kind is None:
                    continue
                candidates.append((_asset_rank(kind, aname, arch), url))
            candidates.sort(key=lambda x: x[0], reverse=True)
            if candidates:
                best_url = candidates[0][1]
        note = f"Update available: {latest}" if has_upd else "Up to date"
        return has_upd, latest, best_url, note
    except Exception as exc:
        return False, "", "", f"Check failed: {exc}"


def _check_aur_update(app: InstalledApp) -> tuple[bool, str, str, str]:
    pkgbase = app.aur_pkgbase
    if not pkgbase:
        return False, "", "", ""
    try:
        resp = requests.get(
            f"https://aur.archlinux.org/rpc/v5/info/{quote(pkgbase)}",
            headers={"User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
        )
        resp.raise_for_status()
        results = resp.json().get("results") or []
        if results:
            latest = str(results[0].get("Version") or "")
            has_upd = is_newer_version(app.version, latest)
            note = f"Update available: {latest}" if has_upd else "Up to date"
            return has_upd, latest, "", note
    except Exception as exc:
        return False, "", "", f"Check failed: {exc}"
    return False, app.version, "", "Up to date"


def check_app_update(app: InstalledApp) -> InstalledApp:
    """Checks whether a newer release is available for a single InstalledApp."""
    if app.kind == ArtifactKind.SNAP.value:
        has_upd, latest, url, note = _check_snap_update(app)
    elif app.kind == ArtifactKind.DNF_PACKAGE.value:
        has_upd, latest, url, note = _check_dnf_update(app)
    elif app.kind == ArtifactKind.FLATPAK.value:
        has_upd, latest, url, note = _check_flatpak_update(app)
    elif app.github_repo:
        has_upd, latest, url, note = _check_github_update(app)
    elif app.aur_pkgbase:
        has_upd, latest, url, note = _check_aur_update(app)
    else:
        has_upd, latest, url, note = False, app.version, "", "Manual update (local file)"

    app.update_available = has_upd
    if latest:
        app.latest_version = latest
    if url:
        app.update_url = url
    app.update_note = note
    return app


def check_all_updates(registry: InstalledAppsRegistry, notify_toast: bool = True) -> list[InstalledApp]:
    """Checks updates for all tracked apps concurrently, saves registry, and optionally sends a desktop toast."""
    apps = registry.list_apps()
    if not apps:
        return []

    updated_list: list[InstalledApp] = []
    with ThreadPoolExecutor(max_workers=min(6, len(apps))) as pool:
        futs = {pool.submit(check_app_update, app): app for app in apps}
        for fut in as_completed(futs):
            try:
                res = fut.result()
                if res.update_available:
                    updated_list.append(res)
            except Exception:
                continue

    registry.save()

    if notify_toast and updated_list:
        names = ", ".join(f"{a.name} ({a.latest_version})" for a in updated_list[:4])
        extra = f" +{len(updated_list) - 4} more" if len(updated_list) > 4 else ""
        send_desktop_toast(
            title=f"Fedora App Finder: {len(updated_list)} App Update(s) Available",
            body=f"Updates ready for: {names}{extra}",
        )

    return updated_list
