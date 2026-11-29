from __future__ import annotations

import json
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import quote, unquote, urljoin, urlparse

import requests

from .archive_inspector import (
    inspect_archive,
    inspect_installed_dir_metadata,
    parse_github_repo_from_url,
    slugify,
)
from .deb_converter import inspect_deb
from .menu_manager import find_existing_desktop_file, is_in_fedora_menu, parse_desktop_file
from .models import ArtifactKind, InstallMode, InstalledApp, SearchResult, SourceType
from .searchers import (
    HTTP_TIMEOUT,
    USER_AGENT,
    UbuntuPackagesSearcher,
    _asset_rank,
    _is_linux_asset_name,
    _wrong_arch_tokens,
    classify_filename,
    deb_arch_for_host,
    extract_version_from_text,
    host_arch,
    resolve_aur_upstream_downloads,
    resolve_ubuntu_deb_url,
    scan_webpage_for_linux_downloads,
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


def clean_pkg_version(raw: str) -> str:
    """Normalizes a package/tag version string (strips leading v, epoch, and -pkgrel suffix)."""
    v = raw.strip().lstrip("vV")
    if ":" in v:
        v = v.split(":", 1)[1]
    v = re.split(r"[-+~]", v, maxsplit=1)[0]
    return v.strip()


def _version_tuple(raw: str) -> tuple[int, ...]:
    cleaned = clean_pkg_version(raw)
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
    # Same numeric version (e.g. '2.9.0' vs '2.9.0-1' or 'v2.9.0') -> not newer
    return False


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

    def find_matching_app(self, result: SearchResult) -> Optional[InstalledApp]:
        """Finds a tracked InstalledApp corresponding to a SearchResult, if already installed."""
        candidate_slug = slugify(result.package_id or result.name)
        exact_id = f"{result.kind.value}:{result.package_id or candidate_slug}"
        if exact_id in self._apps:
            return self._apps[exact_id]

        compatible_groups = (
            {ArtifactKind.DNF_PACKAGE.value, ArtifactKind.RPM.value, ArtifactKind.COPR_REPO.value},
            {ArtifactKind.FLATPAK.value, ArtifactKind.FLATPAKREF.value},
            {ArtifactKind.DEB.value, ArtifactKind.UBUNTU_PACKAGE.value},
            {ArtifactKind.SNAP.value},
            {ArtifactKind.APPIMAGE.value},
            {ArtifactKind.ARCHIVE.value},
        )
        compat_kinds = next((g for g in compatible_groups if result.kind.value in g), {result.kind.value})

        for app in self._apps.values():
            if result.local_path and app.local_path and app.local_path == str(result.local_path):
                return app
            if app.kind not in compat_kinds:
                continue
            if result.package_id and app.package_id and app.package_id.lower() == result.package_id.lower():
                return app
            if result.package_id and app.slug and app.slug == slugify(result.package_id):
                return app
        return None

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


def _preferred_kind_for_app(app: InstalledApp) -> Optional[ArtifactKind]:
    if app.install_mode == InstallMode.ARCHIVE_RPM.value or app.kind == ArtifactKind.ARCHIVE.value:
        return ArtifactKind.ARCHIVE
    if app.install_mode == InstallMode.DEB_RPM.value or app.kind in (
        ArtifactKind.DEB.value,
        ArtifactKind.UBUNTU_PACKAGE.value,
    ):
        return ArtifactKind.DEB
    if app.kind == ArtifactKind.RPM.value:
        return ArtifactKind.RPM
    if app.kind == ArtifactKind.APPIMAGE.value:
        return ArtifactKind.APPIMAGE
    return None


def parse_electron_update_manifest(
    text: str,
    base_url: str,
    arch: Optional[str] = None,
    prefer_kind: Optional[ArtifactKind] = None,
) -> tuple[str, str]:
    """
    Parses an electron-updater YAML (`latest-linux.yml`) or JSON release manifest.
    Returns (version, resolved_download_url).
    """
    target_arch = arch or host_arch()
    wrong_tokens = _wrong_arch_tokens(target_arch)
    stripped = text.strip()
    if not stripped:
        return "", ""

    version = ""
    raw_urls: list[str] = []

    if stripped.startswith("{"):
        try:
            data = json.loads(stripped)
            if isinstance(data, dict):
                version = str(data.get("version") or data.get("tag_name") or data.get("name") or "").strip()
                for key in ("url", "download_url", "path"):
                    v = data.get(key)
                    if isinstance(v, str) and v.strip():
                        raw_urls.append(v.strip())
                files = data.get("files")
                if isinstance(files, list):
                    for item in files:
                        if isinstance(item, dict):
                            u = item.get("url") or item.get("path")
                            if isinstance(u, str) and u.strip():
                                raw_urls.append(u.strip())
                        elif isinstance(item, str) and item.strip():
                            raw_urls.append(item.strip())
        except Exception:
            return "", ""
    else:
        for raw_line in stripped.splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            m_ver = re.match(r"^version\s*:\s*['\"]?([^'\"#]+?)['\"]?\s*$", line, flags=re.IGNORECASE)
            if m_ver and not version:
                version = m_ver.group(1).strip()
                continue
            m_url = re.match(r"^(?:-\s*)?(?:url|path)\s*:\s*['\"]?([^'\"#]+?)['\"]?\s*$", line, flags=re.IGNORECASE)
            if m_url:
                u = m_url.group(1).strip()
                if u:
                    raw_urls.append(u)

    if not version:
        return "", ""

    candidates: list[tuple[int, str]] = []
    seen: set[str] = set()
    for rel_u in raw_urls:
        full_u = urljoin(base_url, rel_u)
        if full_u in seen or not full_u.startswith(("http://", "https://")):
            continue
        seen.add(full_u)
        fname = unquote(Path(urlparse(full_u).path).name)
        low = fname.lower()
        if any(tok in low for tok in wrong_tokens):
            continue
        if any(bad in low for bad in (".exe", ".msi", ".dmg", ".pkg", ".blockmap", ".sha256", ".sha512")):
            continue
        kind = classify_filename(fname) if fname else None
        if kind is not None:
            rank = _asset_rank(kind, fname, target_arch, prefer_kind=prefer_kind)
            candidates.append((rank, full_u))
        elif not candidates:
            candidates.append((1, full_u))

    candidates.sort(key=lambda pair: pair[0], reverse=True)
    best_url = candidates[0][1] if candidates else ""
    return clean_pkg_version(version) or version, best_url


def parse_manual_online_source(raw_input: str) -> dict[str, str]:
    """
    Parses a user-entered online source string into InstalledApp update fields.
    Accepts:
      - '' (clears custom source so auto-discovery can re-run)
      - 'owner/repo' or 'https://github.com/owner/repo'
      - 'aur:pkgbase' or 'https://aur.archlinux.org/packages/pkgbase'
      - Any 'http(s)://' update manifest, download page, or direct file URL
    """
    raw = raw_input.strip()
    cleared = {"github_repo": "", "aur_pkgbase": "", "update_feed_url": "", "update_source_label": ""}
    if not raw:
        return cleared

    if raw.lower().startswith("aur:"):
        pkg = raw[4:].strip().strip("/")
        if pkg:
            return {**cleared, "aur_pkgbase": pkg, "update_source_label": f"AUR ({pkg})"}

    m_aur = re.match(r"^https?://aur\.archlinux\.org/packages/([A-Za-z0-9@._+-]+)/?$", raw, flags=re.IGNORECASE)
    if m_aur:
        pkg = m_aur.group(1)
        return {**cleared, "aur_pkgbase": pkg, "update_source_label": f"AUR ({pkg})"}

    gh = parse_github_repo_from_url(raw)
    if gh:
        return {**cleared, "github_repo": gh, "update_source_label": f"GitHub ({gh})"}

    if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", raw):
        return {**cleared, "github_repo": raw, "update_source_label": f"GitHub ({raw})"}

    if raw.startswith(("http://", "https://")):
        host = urlparse(raw).netloc or raw
        return {**cleared, "update_feed_url": raw, "update_source_label": f"Online URL ({host})"}

    raise ValueError(
        "Enter a valid https:// URL, GitHub 'owner/repo', 'aur:package-name', or leave blank for auto-detection."
    )


def enrich_local_app_metadata(app: InstalledApp) -> bool:
    """
    Enriches a locally installed/downloaded app with embedded online source metadata
    (app-update.yml feed URL, GitHub repo, homepage URL) and syncs installed RPM version if present.
    """
    changed = False

    # Sync actual installed RPM version when app was installed as an RPM
    if app.slug and (
        app.kind == ArtifactKind.RPM.value
        or app.install_mode in (InstallMode.ARCHIVE_RPM.value, InstallMode.DEB_RPM.value)
    ):
        if shutil.which("rpm"):
            try:
                proc = subprocess.run(
                    ["rpm", "-q", "--qf", "%{VERSION}", app.slug],
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode == 0:
                    rpm_ver = proc.stdout.strip()
                    if rpm_ver and rpm_ver != app.version:
                        app.version = rpm_ver
                        changed = True
            except Exception:
                pass

    if app.homepage_url and not app.github_repo:
        gh = parse_github_repo_from_url(app.homepage_url)
        if gh:
            app.github_repo = gh
            changed = True

    if app.update_feed_url and app.homepage_url:
        return changed

    # 1. Fast inspection of installed directory (/opt/<slug> or ~/.local/opt/<slug>)
    candidate_dirs = [Path("/opt") / app.slug, Path.home() / ".local/opt" / app.slug]
    if app.local_path:
        lp = Path(app.local_path)
        if lp.is_dir():
            candidate_dirs.insert(0, lp)

    for d in candidate_dirs:
        if d.is_dir():
            hints = inspect_installed_dir_metadata(d)
            if hints.get("update_feed_url") and not app.update_feed_url:
                app.update_feed_url = hints["update_feed_url"]
                changed = True
            if hints.get("github_repo") and not app.github_repo:
                app.github_repo = hints["github_repo"]
                changed = True
            if hints.get("homepage_url") and not app.homepage_url:
                app.homepage_url = hints["homepage_url"]
                changed = True
            if app.update_feed_url or app.github_repo or app.homepage_url:
                return changed

    # 2. Fallback: inspect original local archive/.deb or staged ~/rpmbuild/SOURCES archive
    candidate_files: list[Path] = []
    if app.local_path:
        lp = Path(app.local_path)
        if lp.is_file():
            candidate_files.append(lp)

    sources_dir = Path.home() / "rpmbuild/SOURCES"
    if sources_dir.is_dir() and app.slug:
        for pat in (f"{app.slug}-{app.version}.*", f"{app.slug}.*"):
            for p in sorted(sources_dir.glob(pat)):
                if p.is_file() and p not in candidate_files:
                    candidate_files.append(p)

    for fpath in candidate_files:
        fkind = classify_filename(fpath.name)
        try:
            if fkind == ArtifactKind.ARCHIVE:
                meta = inspect_archive(fpath)
                if meta.update_feed_url and not app.update_feed_url:
                    app.update_feed_url = meta.update_feed_url
                    changed = True
                if meta.github_repo and not app.github_repo:
                    app.github_repo = meta.github_repo
                    changed = True
                if meta.homepage_url and not app.homepage_url:
                    app.homepage_url = meta.homepage_url
                    changed = True
                if app.update_feed_url or app.github_repo or app.homepage_url:
                    break
            elif fkind == ArtifactKind.DEB:
                dmeta = inspect_deb(fpath)
                if dmeta.homepage and not app.homepage_url:
                    app.homepage_url = dmeta.homepage
                    changed = True
                    gh = parse_github_repo_from_url(dmeta.homepage)
                    if gh and not app.github_repo:
                        app.github_repo = gh
                if app.homepage_url or app.github_repo:
                    break
        except Exception:
            continue

    return changed


def _probe_direct_download_version(url: str) -> tuple[str, str]:
    """
    Follows redirects with a lightweight HEAD request to uncover a versioned filename
    in the final URL or Content-Disposition header. Returns (version, final_url).
    """
    ver = extract_version_from_text(unquote(url))
    if ver:
        return ver, url
    try:
        resp = requests.head(
            url,
            headers={"User-Agent": USER_AGENT},
            allow_redirects=True,
            timeout=HTTP_TIMEOUT,
        )
        final_url = resp.url or url
        cd = resp.headers.get("content-disposition", "")
        for text in (cd, unquote(final_url)):
            v = extract_version_from_text(text)
            if v:
                return v, final_url
        return "", final_url
    except Exception:
        return "", url


def _check_webpage_download_update(app: InstalledApp, page_url: str) -> tuple[bool, str, str, str, str]:
    """Scans a download webpage (or homepage + /download) for a newer Linux package download."""
    arch = host_arch()
    prefer_kind = _preferred_kind_for_app(app)
    parsed = urlparse(page_url)
    host = parsed.netloc or page_url
    source_label = f"Web ({host})"

    urls_to_try = [page_url]
    if parsed.path in ("", "/"):
        urls_to_try.append(urljoin(page_url.rstrip("/") + "/", "download"))

    slug_tokens = [t for t in re.split(r"[\s_\-]+", app.slug.lower()) if len(t) >= 2]
    all_links = []
    for u in urls_to_try:
        try:
            links = scan_webpage_for_linux_downloads(u)
            if links:
                all_links.extend(links)
                break
        except Exception:
            continue

    if not all_links:
        return False, "", "", "", ""

    # Rank links that match this app's name/slug and preferred artifact kind
    scored: list[tuple[int, str, str]] = []  # (score, filename, url)
    for res in all_links:
        if not res.download_url:
            continue
        fname = res.name
        low = f"{fname} {res.download_url}".lower()
        score = _asset_rank(res.kind, fname, arch, prefer_kind=prefer_kind)
        if slug_tokens and all(tok in low for tok in slug_tokens):
            score += 50
        elif slug_tokens and any(tok in low for tok in slug_tokens):
            score += 20
        scored.append((score, fname, res.download_url))

    if not scored:
        return False, "", "", "", ""

    scored.sort(key=lambda x: x[0], reverse=True)
    _, best_name, best_url = scored[0]
    latest, final_url = _probe_direct_download_version(best_url)
    if not latest:
        latest = extract_version_from_text(best_name)
    if not latest:
        # We found a direct download link on the official page, but no version string is exposed
        return False, app.version, final_url, f"Direct link found ({source_label})", source_label

    has_upd = is_newer_version(app.version, latest)
    note = f"Update available: {latest} ({source_label})" if has_upd else f"Up to date ({source_label})"
    return has_upd, latest, final_url, note, source_label


def _check_update_feed(app: InstalledApp) -> tuple[bool, str, str, str, str]:
    """Checks an embedded or user-configured update feed (electron-updater YAML/JSON, direct file, or webpage)."""
    feed_url = app.update_feed_url.strip()
    if not feed_url:
        return False, "", "", "", ""

    arch = host_arch()
    prefer_kind = _preferred_kind_for_app(app)
    parsed = urlparse(feed_url)
    host = parsed.netloc or feed_url
    source_label = f"Update feed ({host})"

    # If the configured URL points straight to a package file, probe its version
    fname = unquote(Path(parsed.path).name)
    if fname and classify_filename(fname) is not None:
        latest, final_url = _probe_direct_download_version(feed_url)
        if latest:
            has_upd = is_newer_version(app.version, latest)
            note = f"Update available: {latest} ({source_label})" if has_upd else f"Up to date ({source_label})"
            return has_upd, latest, final_url, note, source_label
        return False, app.version, final_url, f"Direct download linked ({source_label})", source_label

    # Build candidate manifest URLs
    manifest_candidates: list[str] = []
    if parsed.path.lower().endswith((".yml", ".yaml", ".json")):
        manifest_candidates.append(feed_url)
    else:
        base = feed_url.rstrip("/") + "/"
        if arch == "aarch64":
            manifest_candidates.extend([urljoin(base, "latest-linux-arm64.yml"), urljoin(base, "latest-linux.yml")])
        else:
            manifest_candidates.extend([urljoin(base, "latest-linux.yml"), urljoin(base, "latest-linux-x64.yml")])
        manifest_candidates.append(feed_url)

    html_fallback = False
    for cand in manifest_candidates:
        try:
            resp = requests.get(cand, headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
            if resp.status_code != 200:
                continue
            ctype = (resp.headers.get("content-type") or "").lower()
            body = resp.text
            if "text/html" in ctype or body.lstrip().lower().startswith(("<!doctype html", "<html")):
                html_fallback = True
                continue
            latest, dl_url = parse_electron_update_manifest(body, base_url=resp.url, arch=arch, prefer_kind=prefer_kind)
            if latest:
                has_upd = is_newer_version(app.version, latest)
                note = f"Update available: {latest} ({source_label})" if has_upd else f"Up to date ({source_label})"
                return has_upd, latest, dl_url, note, source_label
        except Exception:
            continue

    if html_fallback:
        return _check_webpage_download_update(app, feed_url)

    return False, "", "", "", ""


def _check_github_update(app: InstalledApp) -> tuple[bool, str, str, str, str]:
    repo = app.github_repo
    if not repo:
        return False, "", "", "", ""
    source_label = f"GitHub ({repo})"
    try:
        resp = requests.get(
            f"https://api.github.com/repos/{repo}/releases/latest",
            headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"},
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code != 200:
            return False, "", "", f"GitHub check unavailable ({repo})", source_label
        rel = resp.json()
        latest = clean_pkg_version(str(rel.get("tag_name") or ""))
        has_upd = is_newer_version(app.version, latest)
        best_url = ""
        arch = host_arch()
        prefer_kind = _preferred_kind_for_app(app)
        candidates: list[tuple[int, str]] = []
        for asset in rel.get("assets") or []:
            aname = asset.get("name") or ""
            url = asset.get("browser_download_url") or ""
            if not url or not _is_linux_asset_name(aname, arch):
                continue
            kind = classify_filename(aname)
            if kind is None:
                continue
            candidates.append((_asset_rank(kind, aname, arch, prefer_kind=prefer_kind), url))
        candidates.sort(key=lambda x: x[0], reverse=True)
        if candidates:
            best_url = candidates[0][1]
        note = f"Update available: {latest} ({source_label})" if has_upd else f"Up to date ({source_label})"
        return has_upd, latest, best_url, note, source_label
    except Exception as exc:
        return False, "", "", f"Check failed: {exc}", source_label


def _check_aur_update(app: InstalledApp) -> tuple[bool, str, str, str, str]:
    pkgbase = app.aur_pkgbase
    if not pkgbase:
        return False, "", "", "", ""
    source_label = f"AUR ({pkgbase})"
    try:
        resp = requests.get(
            f"https://aur.archlinux.org/rpc/v5/info/{quote(pkgbase)}",
            headers={"User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
        )
        resp.raise_for_status()
        results = resp.json().get("results") or []
        if results:
            raw_latest = str(results[0].get("Version") or "")
            latest = clean_pkg_version(raw_latest) or raw_latest
            has_upd = is_newer_version(app.version, latest)
            best_url = ""
            if has_upd:
                try:
                    aur_links = resolve_aur_upstream_downloads(pkgbase, prefer_kind=_preferred_kind_for_app(app))
                    if aur_links and aur_links[0].download_url:
                        best_url = aur_links[0].download_url
                except Exception:
                    pass
            note = f"Update available: {latest} ({source_label})" if has_upd else f"Up to date ({source_label})"
            return has_upd, latest, best_url, note, source_label
    except Exception as exc:
        return False, "", "", f"Check failed: {exc}", source_label
    return False, app.version, "", f"Up to date ({source_label})", source_label


def _discover_aur_match(app: InstalledApp) -> Optional[tuple[str, str, str]]:
    """
    Finds an exact AUR binary package match for a downloaded app (e.g. 'antigravity-ide' -> AUR 'antigravity-ide')
    and verifies it provides a direct upstream Linux download URL.
    Returns (pkgbase, latest_version, best_download_url) or None.
    """
    slug = slugify(app.slug or app.name)
    if not slug:
        return None

    candidate_names = [
        slug,
        f"{slug}-bin",
        f"{slug}-hub-bin",
        f"{slug}-appimage",
        f"{slug}-deb",
    ]
    compact = slug.replace("-", "")
    if compact and compact != slug:
        candidate_names.extend([compact, f"{compact}-bin"])

    try:
        resp = requests.get(
            "https://aur.archlinux.org/rpc/v5/info",
            params={"arg[]": candidate_names},
            headers={"User-Agent": USER_AGENT},
            timeout=HTTP_TIMEOUT,
        )
        resp.raise_for_status()
        items = resp.json().get("results") or []
    except Exception:
        return None

    if not items:
        return None

    # Order matches according to candidate_names priority (exact slug and -bin variants first)
    order_map = {name: idx for idx, name in enumerate(candidate_names)}
    items.sort(key=lambda it: (order_map.get((it.get("Name") or "").lower(), 99), -float(it.get("Popularity") or 0.0)))

    prefer_kind = _preferred_kind_for_app(app)
    for item in items:
        pkgbase = str(item.get("PackageBase") or item.get("Name") or "").strip()
        if not pkgbase:
            continue
        raw_ver = str(item.get("Version") or "")
        latest = clean_pkg_version(raw_ver) or raw_ver
        try:
            links = resolve_aur_upstream_downloads(pkgbase, prefer_kind=prefer_kind)
        except Exception:
            links = []
        if links and links[0].download_url:
            return pkgbase, latest, links[0].download_url

    return None


def _discover_github_match(app: InstalledApp) -> Optional[tuple[str, str, str]]:
    """
    Searches GitHub for an exact repository name match whose latest release ships Linux binaries.
    Returns (owner/repo, latest_version, best_download_url) or None.
    """
    slug = slugify(app.slug or app.name)
    if not slug or len(slug) < 3:
        return None
    acceptable_names = {slug, slug.replace("-", ""), app.name.strip().lower()}
    headers = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
    try:
        resp = requests.get(
            "https://api.github.com/search/repositories",
            params={"q": f"{slug} in:name", "sort": "stars", "order": "desc", "per_page": 5},
            headers=headers,
            timeout=HTTP_TIMEOUT,
        )
        if resp.status_code != 200:
            return None
        repos = resp.json().get("items") or []
    except Exception:
        return None

    arch = host_arch()
    prefer_kind = _preferred_kind_for_app(app)

    for repo in repos:
        rname = str(repo.get("name") or "").strip().lower()
        full_name = str(repo.get("full_name") or "").strip()
        if not full_name or rname not in acceptable_names:
            continue
        try:
            r = requests.get(
                f"https://api.github.com/repos/{full_name}/releases/latest",
                headers=headers,
                timeout=HTTP_TIMEOUT,
            )
            if r.status_code != 200:
                continue
            rel = r.json()
        except Exception:
            continue

        latest = clean_pkg_version(str(rel.get("tag_name") or ""))
        if not latest:
            continue
        candidates: list[tuple[int, str]] = []
        for asset in rel.get("assets") or []:
            aname = asset.get("name") or ""
            url = asset.get("browser_download_url") or ""
            if not url or not _is_linux_asset_name(aname, arch):
                continue
            kind = classify_filename(aname)
            if kind is None:
                continue
            candidates.append((_asset_rank(kind, aname, arch, prefer_kind=prefer_kind), url))
        if candidates:
            candidates.sort(key=lambda x: x[0], reverse=True)
            return full_name, latest, candidates[0][1]

    return None


def _check_ubuntu_deb_update(app: InstalledApp) -> tuple[bool, str, str, str, str]:
    """Checks official Ubuntu package repositories for a newer .deb matching app.slug."""
    if not app.slug:
        return False, "", "", "", ""
    try:
        matches = UbuntuPackagesSearcher().search(app.slug, limit=5)
        for m in matches:
            if m.package_id == app.slug and m.version:
                latest = clean_pkg_version(m.version) or m.version
                has_upd = is_newer_version(app.version, latest)
                dl_url = ""
                if has_upd and m.homepage_url:
                    try:
                        dl_url = resolve_ubuntu_deb_url(m.homepage_url)
                    except Exception:
                        pass
                source_label = "Ubuntu Packages"
                note = f"Update available: {latest} ({source_label})" if has_upd else f"Up to date ({source_label})"
                return has_upd, latest, dl_url, note, source_label
    except Exception:
        pass
    return False, "", "", "", ""


def _check_online_sources_for_downloaded_app(app: InstalledApp) -> tuple[bool, str, str, str, str]:
    """
    Resolves and checks online sources for a locally downloaded/file-based app:
      1. Embedded or user-configured update feed (app-update.yml / latest-linux.yml / URL)
      2. Known GitHub repository
      3. Known Arch AUR package (upstream binary URLs)
      4. Auto-discovery across AUR -> GitHub -> Homepage download scan -> Ubuntu Packages (.deb)
    """
    enrich_local_app_metadata(app)

    # 1. Explicit / embedded update feed
    if app.update_feed_url:
        has_upd, latest, url, note, src_label = _check_update_feed(app)
        if latest or url:
            return has_upd, latest, url, note, src_label

    # 2. Known GitHub repo
    if app.github_repo:
        has_upd, latest, url, note, src_label = _check_github_update(app)
        if latest:
            return has_upd, latest, url, note, src_label

    # 3. Known AUR pkgbase
    if app.aur_pkgbase:
        has_upd, latest, url, note, src_label = _check_aur_update(app)
        if latest:
            return has_upd, latest, url, note, src_label

    # 4a. Auto-discover exact AUR match with direct Linux binary URL
    aur_hit = _discover_aur_match(app)
    if aur_hit:
        pkgbase, latest, dl_url = aur_hit
        app.aur_pkgbase = pkgbase
        src_label = f"AUR ({pkgbase})"
        has_upd = is_newer_version(app.version, latest)
        note = f"Update available: {latest} ({src_label})" if has_upd else f"Up to date ({src_label})"
        return has_upd, latest, dl_url, note, src_label

    # 4b. Auto-discover exact GitHub Releases match
    gh_hit = _discover_github_match(app)
    if gh_hit:
        repo, latest, dl_url = gh_hit
        app.github_repo = repo
        src_label = f"GitHub ({repo})"
        has_upd = is_newer_version(app.version, latest)
        note = f"Update available: {latest} ({src_label})" if has_upd else f"Up to date ({src_label})"
        return has_upd, latest, dl_url, note, src_label

    # 4c. Scan homepage / download page if known
    if app.homepage_url:
        has_upd, latest, url, note, src_label = _check_webpage_download_update(app, app.homepage_url)
        if latest or url:
            return has_upd, latest, url, note, src_label

    # 4d. For .deb packages, check official Ubuntu Packages
    if app.kind in (ArtifactKind.DEB.value, ArtifactKind.UBUNTU_PACKAGE.value):
        has_upd, latest, url, note, src_label = _check_ubuntu_deb_update(app)
        if latest:
            return has_upd, latest, url, note, src_label

    return (
        False,
        app.version,
        "",
        "No online source found (set source URL to track)",
        "",
    )


def check_app_update(app: InstalledApp) -> InstalledApp:
    """Checks whether a newer release is available for a single InstalledApp."""
    src_label = app.update_source_label
    if app.kind == ArtifactKind.SNAP.value:
        has_upd, latest, url, note = _check_snap_update(app)
        src_label = "Ubuntu Snap Store"
    elif app.kind == ArtifactKind.DNF_PACKAGE.value:
        has_upd, latest, url, note = _check_dnf_update(app)
        src_label = "Fedora DNF"
    elif app.kind == ArtifactKind.FLATPAK.value:
        has_upd, latest, url, note = _check_flatpak_update(app)
        src_label = "Flathub"
    else:
        has_upd, latest, url, note, src_label = _check_online_sources_for_downloaded_app(app)

    app.update_available = has_upd
    if latest:
        app.latest_version = latest
    if url:
        app.update_url = url
    elif not has_upd:
        app.update_url = ""
    if src_label:
        app.update_source_label = src_label
    app.update_note = note
    return app


def check_local_artifact_online_update(
    app_name: str,
    slug: str,
    version: str,
    kind: ArtifactKind,
    homepage_url: str = "",
    github_repo: str = "",
    update_feed_url: str = "",
    local_path: Optional[Path] = None,
) -> InstalledApp:
    """Checks online sources for a local downloaded file before or after installation."""
    probe = InstalledApp(
        app_id=f"{kind.value}:{slug}",
        name=app_name,
        slug=slug,
        source=SourceType.DOWNLOADS.value,
        kind=kind.value,
        version=version,
        install_mode=(
            InstallMode.ARCHIVE_RPM.value
            if kind == ArtifactKind.ARCHIVE
            else (InstallMode.DEB_RPM.value if kind == ArtifactKind.DEB else InstallMode.DEFAULT.value)
        ),
        homepage_url=homepage_url,
        github_repo=github_repo,
        update_feed_url=update_feed_url,
        local_path=str(local_path) if local_path else "",
    )
    return check_app_update(probe)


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
