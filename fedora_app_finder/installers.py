from __future__ import annotations

import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path
from typing import Callable, Optional
from urllib.parse import unquote, urlparse

import requests

from .archive_inspector import extract_asar_entry, inspect_archive, parse_github_repo_from_url, slugify
from .deb_converter import build_rpm_from_deb, inspect_deb, install_deb_local
from .menu_manager import (
    ensure_menu_entry,
    infer_menu_category,
    refresh_fedora_menu_caches,
    remove_menu_entry,
)
from .models import ArchiveMetadata, ArtifactKind, InstallMode, InstalledApp, SearchResult, SourceType
from .registry import _preferred_kind_for_app, check_app_update, now_iso, send_desktop_toast
from .searchers import classify_filename, resolve_aur_upstream_downloads, resolve_ubuntu_deb_url

LogCallback = Callable[[str], None]
ProgressCallback = Callable[[int], None]  # 0..100, or -1 for indeterminate


class InstallError(RuntimeError):
    """Raised when an installation or build step fails."""


def _run_streamed(cmd: list[str], on_log: LogCallback, env: Optional[dict[str, str]] = None) -> None:
    on_log(f"$ {' '.join(cmd)}")
    with subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
        env=env,
    ) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            on_log(line.rstrip("\n"))
        rc = proc.wait()
    if rc != 0:
        raise InstallError(f"Command exited with code {rc}: {' '.join(cmd)}")


def download_file(
    url: str,
    dest_dir: Path,
    on_log: LogCallback,
    on_progress: Optional[ProgressCallback] = None,
) -> Path:
    dest_dir.mkdir(parents=True, exist_ok=True)
    on_log(f"Downloading {url} ...")
    with requests.get(
        url,
        stream=True,
        headers={"User-Agent": "FedoraAppFinder/1.0 (Linux; Fedora)"},
        timeout=30,
        allow_redirects=True,
    ) as resp:
        resp.raise_for_status()
        filename = ""
        cd = resp.headers.get("content-disposition", "")
        m = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?', cd, flags=re.IGNORECASE)
        if m:
            filename = unquote(m.group(1).strip())
        if not filename:
            filename = unquote(Path(urlparse(resp.url).path).name) or "download.bin"
        filename = Path(filename).name  # prevent path traversal

        dest = dest_dir / filename
        tmp_dest = dest_dir / (filename + ".part")
        total = int(resp.headers.get("content-length") or 0)
        downloaded = 0

        if on_progress:
            on_progress(0 if total > 0 else -1)

        with tmp_dest.open("wb") as f:
            for chunk in resp.iter_content(chunk_size=1024 * 128):
                if not chunk:
                    continue
                f.write(chunk)
                downloaded += len(chunk)
                if on_progress and total > 0:
                    on_progress(min(99, int(downloaded * 100 / total)))

        tmp_dest.replace(dest)
        if on_progress:
            on_progress(100)
        on_log(f"Saved to {dest} ({downloaded / (1024 * 1024):.1f} MB)")
        return dest


def install_dnf_package(package_name: str, on_log: LogCallback) -> None:
    on_log(f"Installing Fedora package '{package_name}' via DNF...")
    _run_streamed(["pkexec", "dnf", "install", "-y", package_name], on_log)


def install_rpm_file(rpm_path: Path, on_log: LogCallback) -> None:
    on_log(f"Installing RPM package {rpm_path} via DNF...")
    _run_streamed(["pkexec", "dnf", "install", "-y", str(rpm_path)], on_log)


def install_flatpak_app(app_id: str, user_scope: bool, on_log: LogCallback, remote: str = "flathub") -> None:
    scope_flag = "--user" if user_scope else "--system"
    if remote == "flathub":
        on_log(f"Ensuring Flathub remote is configured ({scope_flag})...")
        cmd = [
            "flatpak",
            "remote-add",
            "--if-not-exists",
            scope_flag,
            "flathub",
            "https://dl.flathub.org/repo/flathub.flatpakrepo",
        ]
        if not user_scope:
            cmd = ["pkexec"] + cmd
        _run_streamed(cmd, on_log)

    on_log(f"Installing Flatpak '{app_id}' ({scope_flag})...")
    cmd = ["flatpak", "install", "-y", scope_flag, remote, app_id]
    if not user_scope:
        cmd = ["pkexec"] + cmd
    _run_streamed(cmd, on_log)


def install_flatpakref(ref_path: Path, user_scope: bool, on_log: LogCallback) -> None:
    scope_flag = "--user" if user_scope else "--system"
    cmd = ["flatpak", "install", "-y", scope_flag, str(ref_path)]
    if not user_scope:
        cmd = ["pkexec"] + cmd
    _run_streamed(cmd, on_log)


def install_copr_repo(copr_slug: str, package_name: Optional[str], on_log: LogCallback) -> None:
    on_log(f"Enabling Fedora COPR repository '{copr_slug}'...")
    _run_streamed(["pkexec", "dnf", "copr", "enable", "-y", copr_slug], on_log)
    if package_name:
        on_log(f"Installing package '{package_name}' from COPR '{copr_slug}'...")
        _run_streamed(["pkexec", "dnf", "install", "-y", package_name], on_log)
    else:
        on_log(f"COPR '{copr_slug}' enabled. You can now install packages from it via DNF.")


def install_snap_app(snap_name: str, classic: bool, on_log: LogCallback) -> None:
    """Installs an Ubuntu Snap package on Fedora, automatically setting up snapd if missing."""
    if not shutil.which("snap"):
        on_log("snapd is not installed on Fedora yet. Installing and enabling snapd...")
        setup_script = (
            "dnf install -y snapd && "
            "systemctl enable --now snapd.socket && "
            "(test -e /snap || ln -s /var/lib/snapd/snap /snap) && "
            "snap wait system seed.loaded"
        )
        _run_streamed(["pkexec", "bash", "-c", setup_script], on_log)

    cmd = ["pkexec", "snap", "install", snap_name]
    if classic:
        cmd.append("--classic")
    on_log(f"Installing Snap package '{snap_name}' on Fedora...")
    _run_streamed(cmd, on_log)


def _refresh_user_desktop_caches(on_log: LogCallback) -> None:
    refresh_fedora_menu_caches(on_log)


def install_appimage(
    appimage_path: Path,
    on_log: LogCallback,
    add_to_menu: bool = True,
    menu_category: str = "Auto (Recommended)",
) -> tuple[Path, Optional[Path], str]:
    stem = re.sub(
        r"(?:[-_. ]+(?:x86_64|amd64|x64|arm64|aarch64|linux|v?\d+\.\d+(?:\.\d+)*))+$",
        "",
        appimage_path.stem,
        flags=re.IGNORECASE,
    )
    app_name = stem.strip(" -_.") or appimage_path.stem
    slug = slugify(app_name)

    dest_dir = Path.home() / ".local/share/AppImages"
    bin_dir = Path.home() / ".local/bin"
    apps_dir = Path.home() / ".local/share/applications"
    icons_dir = Path.home() / ".local/share/icons/hicolor/256x256/apps"
    for d in (dest_dir, bin_dir, apps_dir, icons_dir):
        d.mkdir(parents=True, exist_ok=True)

    target = dest_dir / f"{slug}.AppImage"
    on_log(f"Installing AppImage to {target} ...")
    shutil.copy2(appimage_path, target)
    target.chmod(target.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    # Create ~/.local/bin symlink
    bin_link = bin_dir / slug
    if bin_link.is_symlink() or bin_link.exists():
        bin_link.unlink()
    bin_link.symlink_to(target)

    # Best-effort icon extraction via --appimage-extract
    icon_name = "application-x-executable"
    with tempfile.TemporaryDirectory(prefix="appimage-icon-") as tmpdir:
        try:
            proc = subprocess.run(
                [str(target), "--appimage-extract", "*.png"],
                cwd=tmpdir,
                capture_output=True,
                timeout=15,
            )
            if proc.returncode == 0:
                pngs = sorted((Path(tmpdir) / "squashfs-root").glob("*.png"), key=lambda p: p.stat().st_size, reverse=True)
                if pngs:
                    icon_dest = icons_dir / f"{slug}.png"
                    shutil.copy2(pngs[0], icon_dest)
                    icon_name = slug
                    on_log(f"Extracted AppImage icon to {icon_dest}")
        except Exception:
            pass

    desktop_file: Optional[Path] = None
    resolved_cat = ""
    if add_to_menu:
        resolved_cat = infer_menu_category(app_name, "", "", menu_category)
        desktop_file = apps_dir / f"{slug}.desktop"
        desktop_file.write_text(
            f"""[Desktop Entry]
Name={app_name}
Comment={app_name} (AppImage)
Exec="{target}" %U
Icon={icon_name}
Type=Application
Terminal=false
Categories={resolved_cat};
StartupNotify=true
StartupWMClass={slug}
""",
            encoding="utf-8",
        )
        desktop_file.chmod(0o644)
        _refresh_user_desktop_caches(on_log)
        on_log(f"Added '{app_name}' to Fedora menu under '{resolved_cat}'.")
    on_log(f"Installed '{app_name}'! Launch via `{slug}`" + (" or the Fedora application menu." if add_to_menu else "."))
    return target, desktop_file, resolved_cat


def generate_rpm_spec(
    archive_filename: str,
    meta: ArchiveMetadata,
    rpm_arch: str,
    menu_category: str = "Auto (Recommended)",
) -> str:
    """Generates a clean Fedora RPM .spec file for a prebuilt Linux tarball/zip."""
    slug = meta.slug
    app_name = meta.app_name
    version = meta.version
    summary = meta.summary.replace("\n", " ").strip() or f"{app_name} Linux application"
    if len(summary) > 120:
        summary = summary[:117] + "..."

    is_zip = archive_filename.lower().endswith(".zip")
    extract_cmd = "unzip -q %{SOURCE0}" if is_zip else "tar -xf %{SOURCE0}"
    src_copy = f'cp -a "{meta.top_dir}/." %{{buildroot}}/opt/{slug}/' if meta.top_dir else f"cp -a . %{{buildroot}}/opt/{slug}/"

    bin_target = meta.cli_executable or meta.main_executable
    exec_for_desktop = f"/opt/{slug}/{meta.main_executable}" if meta.main_executable else f"/usr/bin/{slug}"

    # Icon install snippet
    icon_lines: list[str] = []
    icon_files: list[str] = []
    desktop_icon = slug
    if meta.icon_relpath:
        ext = Path(meta.icon_relpath).suffix.lower()
        if ext == ".svg":
            icon_lines.append("install -dm755 %{buildroot}%{_datadir}/icons/hicolor/scalable/apps")
            icon_lines.append(f'install -pm644 "%{{buildroot}}/opt/{slug}/{meta.icon_relpath}" "%{{buildroot}}%{{_datadir}}/icons/hicolor/scalable/apps/{slug}.svg"')
            icon_files.append(f"%{{_datadir}}/icons/hicolor/scalable/apps/{slug}.svg")
        else:
            icon_lines.append("install -dm755 %{buildroot}%{_datadir}/icons/hicolor/512x512/apps")
            icon_lines.append("install -dm755 %{buildroot}%{_datadir}/pixmaps")
            icon_lines.append(f'install -pm644 "%{{buildroot}}/opt/{slug}/{meta.icon_relpath}" "%{{buildroot}}%{{_datadir}}/icons/hicolor/512x512/apps/{slug}.png"')
            icon_lines.append(f'install -pm644 "%{{buildroot}}/opt/{slug}/{meta.icon_relpath}" "%{{buildroot}}%{{_datadir}}/pixmaps/{slug}.png"')
            icon_files.append(f"%{{_datadir}}/icons/hicolor/512x512/apps/{slug}.png")
            icon_files.append(f"%{{_datadir}}/pixmaps/{slug}.png")
    elif meta.asar_relpath and meta.asar_icon_entry:
        icon_lines.append("install -dm755 %{buildroot}%{_datadir}/icons/hicolor/512x512/apps")
        icon_lines.append("install -dm755 %{buildroot}%{_datadir}/pixmaps")
        icon_lines.append(
            f"""python3 - "%{{buildroot}}/opt/{slug}/{meta.asar_relpath}" "{meta.asar_icon_entry}" "%{{buildroot}}%{{_datadir}}/icons/hicolor/512x512/apps/{slug}.png" <<'PYEOF'
import json, struct, sys
asar_path, entry, out_path = sys.argv[1], sys.argv[2], sys.argv[3]
with open(asar_path, "rb") as f:
    _, header_size, _, json_len = struct.unpack("<IIII", f.read(16))
    header = json.loads(f.read(json_len).decode("utf-8"))
    base_offset = 8 + header_size
    node = header
    for part in [p for p in entry.split("/") if p]:
        node = node["files"][part]
    f.seek(base_offset + int(node["offset"]))
    data = f.read(int(node["size"]))
with open(out_path, "wb") as out:
    out.write(data)
PYEOF"""
        )
        icon_lines.append(f"chmod 0644 %{{buildroot}}%{{_datadir}}/icons/hicolor/512x512/apps/{slug}.png")
        icon_lines.append(f"cp -p %{{buildroot}}%{{_datadir}}/icons/hicolor/512x512/apps/{slug}.png %{{buildroot}}%{{_datadir}}/pixmaps/{slug}.png")
        icon_files.append(f"%{{_datadir}}/icons/hicolor/512x512/apps/{slug}.png")
        icon_files.append(f"%{{_datadir}}/pixmaps/{slug}.png")
    else:
        desktop_icon = "application-x-executable"

    # Desktop entry
    resolved_cat = infer_menu_category(app_name, summary, "", menu_category)
    mime_line = f"MimeType=x-scheme-handler/{meta.url_scheme};\n" if meta.url_scheme else ""
    desktop_content = f"""[Desktop Entry]
Name={app_name}
Comment={summary}
Exec="{exec_for_desktop}" %U
Icon={desktop_icon}
Type=Application
Terminal=false
StartupNotify=true
StartupWMClass={meta.desktop_name or slug}
Categories={resolved_cat};
{mime_line}"""

    # Sandbox handling
    if meta.has_chrome_sandbox and meta.chrome_sandbox_relpath:
        sandbox_exclude = f"! -path '%{{buildroot}}/opt/{slug}/{meta.chrome_sandbox_relpath}'"
        sandbox_files_entry = f"%attr(4755, root, root) /opt/{slug}/{meta.chrome_sandbox_relpath}"
    else:
        sandbox_exclude = ""
        sandbox_files_entry = ""

    # Exec chmods
    chmod_lines = []
    for ex in meta.all_executables[:8]:
        chmod_lines.append(f'if [ -f "%{{buildroot}}/opt/{slug}/{ex}" ]; then chmod 0755 "%{{buildroot}}/opt/{slug}/{ex}"; fi')

    symlink_install = ""
    symlink_file = ""
    if bin_target:
        symlink_install = f'install -dm755 %{{buildroot}}%{{_bindir}}\nln -s "/opt/{slug}/{bin_target}" "%{{buildroot}}%{{_bindir}}/{slug}"'
        symlink_file = f"%{{_bindir}}/{slug}"

    requires_block = """Requires:       desktop-file-utils
Requires:       hicolor-icon-theme"""
    if meta.has_chrome_sandbox or meta.asar_relpath:
        requires_block += """
Requires:       alsa-lib
Requires:       at-spi2-core
Requires:       cups-libs
Requires:       dbus-libs
Requires:       gtk3
Requires:       libX11
Requires:       libXcomposite
Requires:       libXdamage
Requires:       libXext
Requires:       libXfixes
Requires:       libXrandr
Requires:       libdrm
Requires:       libnotify
Requires:       libsecret
Requires:       libxcb
Requires:       libxkbcommon
Requires:       mesa-libgbm
Requires:       nspr
Requires:       nss
Requires:       xdg-utils"""

    spec = f"""%global debug_package %{{nil}}
%global __strip /bin/true
%global __brp_strip %{{nil}}
%global __brp_strip_comment_note %{{nil}}
%global __brp_strip_static_archive %{{nil}}
%global __brp_check_rpaths %{{nil}}
%global __brp_mangle_shebangs %{{nil}}
%global __brp_llvm_compile_lto_elf %{{nil}}
%global _build_id_links none
%global _binary_payload w3.zstdio

Name:           {slug}
Version:        {version}
Release:        1%{{?dist}}
Summary:        {summary}
License:        Proprietary
ExclusiveArch:  {rpm_arch}

Source0:        {archive_filename}

AutoReqProv:    no
{requires_block}

%description
{app_name} packaged automatically for Fedora Linux by Fedora App Finder.

%prep
%setup -q -c -T
{extract_cmd}

%build
# Prebuilt binary distribution

%install
install -dm755 %{{buildroot}}/opt/{slug}
{src_copy}
{chr(10).join(chmod_lines)}

{symlink_install}

{chr(10).join(icon_lines)}

install -dm755 %{{buildroot}}%{{_datadir}}/applications
cat > "%{{buildroot}}%{{_datadir}}/applications/{slug}.desktop" <<'EOF'
{desktop_content.rstrip()}
EOF
chmod 0644 "%{{buildroot}}%{{_datadir}}/applications/{slug}.desktop"

find "%{{buildroot}}/opt/{slug}" -mindepth 1 -maxdepth 1 {sandbox_exclude} \\
    | sed 's|^%{{buildroot}}|"|; s|$|"|' > opt.files

%post
/usr/bin/update-desktop-database %{{_datadir}}/applications &>/dev/null || :
/usr/bin/gtk-update-icon-cache -f -t %{{_datadir}}/icons/hicolor &>/dev/null || :

%postun
/usr/bin/update-desktop-database %{{_datadir}}/applications &>/dev/null || :
/usr/bin/gtk-update-icon-cache -f -t %{{_datadir}}/icons/hicolor &>/dev/null || :

%files -f opt.files
%dir /opt/{slug}
{sandbox_files_entry}
{symlink_file}
%{{_datadir}}/applications/{slug}.desktop
{chr(10).join(icon_files)}

%changelog
* Sun Nov 29 2026 Fedora App Finder <local@localhost> - {version}-1
- Auto-packaged {app_name} from {archive_filename}
"""
    return spec


def build_rpm_from_archive(
    archive_path: Path,
    on_log: LogCallback,
    meta: Optional[ArchiveMetadata] = None,
    menu_category: str = "Auto (Recommended)",
) -> Path:
    if not shutil.which("rpmbuild"):
        raise InstallError("`rpmbuild` is not installed. Run `sudo dnf install -y rpm-build` first.")

    if meta is None:
        on_log(f"Inspecting archive {archive_path.name} ...")
        meta = inspect_archive(archive_path)

    on_log(f"Detected app: {meta.app_name} (slug={meta.slug}, version={meta.version}, exec={meta.main_executable})")

    rpmbuild_root = Path.home() / "rpmbuild"
    for sub in ("BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS"):
        (rpmbuild_root / sub).mkdir(parents=True, exist_ok=True)

    # Use clean filename without spaces in SOURCES/
    safe_ext = "".join(archive_path.suffixes[-2:]) if archive_path.name.lower().endswith((".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst")) else archive_path.suffix
    source_name = f"{meta.slug}-{meta.version}{safe_ext}"
    source_dest = rpmbuild_root / "SOURCES" / source_name
    on_log(f"Staging archive into {source_dest} ...")
    shutil.copy2(archive_path, source_dest)

    rpm_arch = platform.machine()
    spec_text = generate_rpm_spec(source_name, meta, rpm_arch, menu_category=menu_category)
    spec_path = rpmbuild_root / "SPECS" / f"{meta.slug}.spec"
    spec_path.write_text(spec_text, encoding="utf-8")
    on_log(f"Generated spec file: {spec_path}")

    cmd = ["rpmbuild", "--define", "_tmppath /tmp", "-bb", str(spec_path)]
    _run_streamed(cmd, on_log)

    rpms_dir = rpmbuild_root / "RPMS" / rpm_arch
    built_rpms = sorted(rpms_dir.glob(f"{meta.slug}-{meta.version}-*.rpm"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not built_rpms:
        raise InstallError(f"RPM build succeeded, but no matching .rpm was found in {rpms_dir}")

    on_log(f"Built RPM: {built_rpms[0]}")
    return built_rpms[0]


def install_archive_local(
    archive_path: Path,
    on_log: LogCallback,
    meta: Optional[ArchiveMetadata] = None,
    add_to_menu: bool = True,
    menu_category: str = "Auto (Recommended)",
) -> Path:
    """Installs a Linux tarball/zip directly into ~/.local/opt/<slug> with no root privileges."""
    if meta is None:
        meta = inspect_archive(archive_path)

    install_dir = Path.home() / ".local/opt" / meta.slug
    bin_dir = Path.home() / ".local/bin"
    apps_dir = Path.home() / ".local/share/applications"
    icons_dir = Path.home() / ".local/share/icons/hicolor/512x512/apps"
    for d in (install_dir.parent, bin_dir, apps_dir, icons_dir):
        d.mkdir(parents=True, exist_ok=True)

    if install_dir.exists():
        on_log(f"Replacing previous installation at {install_dir} ...")
        shutil.rmtree(install_dir)
    install_dir.mkdir(parents=True, exist_ok=True)

    on_log(f"Extracting {archive_path.name} to {install_dir} ...")
    with tempfile.TemporaryDirectory(prefix="fedora-app-extract-") as tmpdir:
        tmp = Path(tmpdir)
        if archive_path.name.lower().endswith(".zip"):
            with zipfile.ZipFile(archive_path, "r") as zf:
                zf.extractall(tmp)
        else:
            with tarfile.open(archive_path, "r:*") as tf:
                tf.extractall(tmp, filter="tar")

        src = (tmp / meta.top_dir) if meta.top_dir and (tmp / meta.top_dir).is_dir() else tmp
        for item in src.iterdir():
            shutil.move(str(item), str(install_dir / item.name))

    for ex in meta.all_executables:
        p = install_dir / ex
        if p.is_file():
            p.chmod(p.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

    bin_target_rel = meta.cli_executable or meta.main_executable
    if bin_target_rel and (install_dir / bin_target_rel).exists():
        link = bin_dir / meta.slug
        if link.is_symlink() or link.exists():
            link.unlink()
        link.symlink_to(install_dir / bin_target_rel)
        on_log(f"Created CLI symlink: {link} -> {install_dir / bin_target_rel}")

    icon_name = "application-x-executable"
    if meta.icon_relpath and (install_dir / meta.icon_relpath).is_file():
        src_icon = install_dir / meta.icon_relpath
        dest_icon = icons_dir / f"{meta.slug}{src_icon.suffix.lower()}"
        shutil.copy2(src_icon, dest_icon)
        icon_name = meta.slug
    elif meta.asar_relpath and meta.asar_icon_entry and (install_dir / meta.asar_relpath).is_file():
        try:
            data = extract_asar_entry(install_dir / meta.asar_relpath, meta.asar_icon_entry)
            dest_icon = icons_dir / f"{meta.slug}.png"
            dest_icon.write_bytes(data)
            icon_name = meta.slug
        except Exception:
            pass

    if add_to_menu and meta.main_executable and (install_dir / meta.main_executable).exists():
        exec_path = install_dir / meta.main_executable
        # In user-local Electron installs without root-owned chrome-sandbox, add --no-sandbox only if needed
        extra_flags = " --no-sandbox" if meta.has_chrome_sandbox else ""
        resolved_cat = infer_menu_category(meta.app_name, meta.summary, "", menu_category)
        mime_line = f"MimeType=x-scheme-handler/{meta.url_scheme};\n" if meta.url_scheme else ""
        desktop_file = apps_dir / f"{meta.slug}.desktop"
        desktop_file.write_text(
            f"""[Desktop Entry]
Name={meta.app_name}
Comment={meta.summary}
Exec="{exec_path}"{extra_flags} %U
Icon={icon_name}
Type=Application
Terminal=false
StartupNotify=true
StartupWMClass={meta.desktop_name or meta.slug}
Categories={resolved_cat};
{mime_line}""",
            encoding="utf-8",
        )
        desktop_file.chmod(0o644)
        on_log(f"Created desktop launcher under '{resolved_cat}': {desktop_file}")
        _refresh_user_desktop_caches(on_log)

    on_log(f"Installed '{meta.app_name}' locally to {install_dir}!")
    return install_dir


def _read_installed_snap_version(snap_name: str, fallback: str = "") -> str:
    if not shutil.which("snap"):
        return fallback
    try:
        proc = subprocess.run(["snap", "list", snap_name], capture_output=True, text=True, timeout=10)
        lines = proc.stdout.splitlines()
        if len(lines) >= 2:
            parts = lines[1].split()
            if len(parts) >= 2:
                return parts[1]
    except Exception:
        pass
    return fallback


def execute_install(
    result: SearchResult,
    mode: InstallMode,
    downloads_dir: Path,
    on_log: LogCallback,
    on_progress: Optional[ProgressCallback] = None,
    copr_package: Optional[str] = None,
    build_rpm_only: bool = False,
    add_to_menu: bool = True,
    menu_category: str = "Auto (Recommended)",
) -> Optional[InstalledApp]:
    """High-level installer dispatcher for any SearchResult. Returns an InstalledApp record when installed."""
    app_name = result.name
    slug = slugify(result.package_id or result.name)
    version = result.version
    package_id = result.package_id or ""
    local_installed_path = ""
    downloaded_file_path: Optional[Path] = result.local_path
    desktop_entry: Optional[Path] = None
    resolved_cat = ""
    homepage_url = result.homepage_url or ""
    github_repo = str(result.extra.get("repo") or "")
    aur_pkgbase = str(result.extra.get("aur_pkgbase") or "")
    update_feed_url = str(result.extra.get("update_feed_url") or "")
    update_source_label = str(result.extra.get("update_source_label") or "")
    confinement = str(result.extra.get("confinement") or "")

    if result.kind == ArtifactKind.DNF_PACKAGE:
        assert result.package_id
        install_dnf_package(result.package_id, on_log)
    elif result.kind == ArtifactKind.FLATPAK:
        assert result.package_id
        user_scope = mode != InstallMode.FLATPAK_SYSTEM
        remote = str(result.extra.get("remote") or "flathub")
        install_flatpak_app(result.package_id, user_scope=user_scope, on_log=on_log, remote=remote)
    elif result.kind == ArtifactKind.COPR_REPO:
        assert result.package_id
        install_copr_repo(result.package_id, copr_package, on_log)
        if copr_package:
            slug = slugify(copr_package)
            package_id = copr_package
            app_name = copr_package
    elif result.kind == ArtifactKind.SNAP:
        assert result.package_id
        classic = confinement.lower() == "classic"
        install_snap_app(result.package_id, classic=classic, on_log=on_log)
        version = _read_installed_snap_version(result.package_id, fallback=version)
    elif result.kind == ArtifactKind.UBUNTU_PACKAGE:
        if not result.homepage_url:
            raise InstallError("No Ubuntu package page URL available.")
        on_log(f"Resolving direct Ubuntu .deb mirror from {result.homepage_url} ...")
        deb_url = resolve_ubuntu_deb_url(result.homepage_url)
        on_log(f"Found Ubuntu .deb URL: {deb_url}")
        local_deb = download_file(deb_url, downloads_dir, on_log, on_progress)
        downloaded_file_path = local_deb
        deb_meta = inspect_deb(local_deb)
        slug = deb_meta.slug
        app_name = deb_meta.package_name
        version = deb_meta.version
        if deb_meta.homepage and not homepage_url:
            homepage_url = deb_meta.homepage
        if deb_meta.homepage and not github_repo:
            github_repo = parse_github_repo_from_url(deb_meta.homepage)
        if mode == InstallMode.DEB_LOCAL:
            local_installed_path = str(
                install_deb_local(local_deb, on_log, meta=deb_meta, add_to_menu=add_to_menu, menu_category=menu_category)
            )
        else:
            rpm_path = build_rpm_from_deb(local_deb, on_log, meta=deb_meta)
            if build_rpm_only:
                on_log(f"Fedora RPM built at {rpm_path} (not installed).")
                return None
            install_rpm_file(rpm_path, on_log)
            package_id = deb_meta.slug
    elif result.kind == ArtifactKind.AUR_PACKAGE:
        raise InstallError("Use 'Extract Upstream Linux Download from AUR' to pull the Linux package URL for Fedora.")
    elif result.kind == ArtifactKind.WEB_PAGE:
        raise InstallError("This result is a webpage, not a direct package file. Scan it for Linux downloads or open it in your browser.")
    else:
        # File-based artifacts: either already local or need to be downloaded first
        local_file = result.local_path
        if local_file is None:
            if not result.download_url:
                raise InstallError("No local file path or download URL available.")
            local_file = download_file(result.download_url, downloads_dir, on_log, on_progress)
        downloaded_file_path = local_file

        if result.kind == ArtifactKind.RPM:
            install_rpm_file(local_file, on_log)
            # Extract rpm Name/Version if available
            q = subprocess.run(["rpm", "-qp", "--qf", "%{NAME}|%{VERSION}|%{URL}", str(local_file)], capture_output=True, text=True)
            if q.returncode == 0 and "|" in q.stdout:
                parts = q.stdout.strip().split("|")
                if len(parts) >= 2:
                    rname, rver = parts[0], parts[1]
                    slug = slugify(rname)
                    package_id = rname
                    app_name = rname
                    version = rver
                if len(parts) >= 3 and parts[2] and parts[2] != "(none)" and not homepage_url:
                    homepage_url = parts[2]
                    if not github_repo:
                        github_repo = parse_github_repo_from_url(homepage_url)
        elif result.kind == ArtifactKind.DEB:
            deb_meta = inspect_deb(local_file)
            slug = deb_meta.slug
            app_name = deb_meta.package_name
            version = deb_meta.version
            if deb_meta.homepage and not homepage_url:
                homepage_url = deb_meta.homepage
            if deb_meta.homepage and not github_repo:
                github_repo = parse_github_repo_from_url(deb_meta.homepage)
            if mode == InstallMode.DEB_LOCAL:
                local_installed_path = str(
                    install_deb_local(local_file, on_log, meta=deb_meta, add_to_menu=add_to_menu, menu_category=menu_category)
                )
            else:
                rpm_path = build_rpm_from_deb(local_file, on_log, meta=deb_meta)
                if build_rpm_only:
                    on_log(f"Fedora RPM built at {rpm_path} (not installed).")
                    return None
                install_rpm_file(rpm_path, on_log)
                package_id = deb_meta.slug
        elif result.kind == ArtifactKind.APPIMAGE:
            target, desktop_entry, resolved_cat = install_appimage(
                local_file, on_log, add_to_menu=add_to_menu, menu_category=menu_category
            )
            local_installed_path = str(target)
            slug = target.stem
        elif result.kind == ArtifactKind.FLATPAKREF:
            install_flatpakref(local_file, user_scope=(mode != InstallMode.FLATPAK_SYSTEM), on_log=on_log)
            parsed_fp_id = _parse_flatpakref_app_id(local_file)
            if parsed_fp_id:
                package_id = parsed_fp_id
        elif result.kind == ArtifactKind.ARCHIVE:
            arc_meta = inspect_archive(local_file)
            slug = arc_meta.slug
            app_name = arc_meta.app_name
            version = arc_meta.version
            if arc_meta.homepage_url and not homepage_url:
                homepage_url = arc_meta.homepage_url
            if arc_meta.github_repo and not github_repo:
                github_repo = arc_meta.github_repo
            if arc_meta.update_feed_url and not update_feed_url:
                update_feed_url = arc_meta.update_feed_url
            if mode == InstallMode.ARCHIVE_LOCAL:
                local_installed_path = str(
                    install_archive_local(local_file, on_log, meta=arc_meta, add_to_menu=add_to_menu, menu_category=menu_category)
                )
            else:
                rpm_path = build_rpm_from_archive(local_file, on_log, meta=arc_meta, menu_category=menu_category)
                if build_rpm_only:
                    on_log(f"RPM ready at {rpm_path} (not installed).")
                    return None
                install_rpm_file(rpm_path, on_log)
                package_id = arc_meta.slug
        elif result.kind == ArtifactKind.SHELL_INSTALLER:
            on_log(f"Running installer script {local_file} as current user ({os.getenv('USER', 'user')})...")
            local_file.chmod(local_file.stat().st_mode | stat.S_IXUSR)
            _run_streamed(["bash", str(local_file)], on_log)
        else:
            raise InstallError(f"Unsupported artifact kind: {result.kind}")

    # Guarantee immediate Fedora/KDE application menu visibility under the right category when enabled
    if add_to_menu and desktop_entry is None:
        try:
            desktop_entry, resolved_cat = ensure_menu_entry(
                app_name=app_name,
                slug=slug,
                requested_category=menu_category,
                kind=result.kind.value,
                package_id=package_id,
                summary=result.summary,
                on_log=on_log,
            )
        except Exception as exc:
            on_log(f"Warning: could not create menu entry automatically: {exc}")

    app_id = f"{result.kind.value}:{package_id or slug}"
    installed = InstalledApp(
        app_id=app_id,
        name=app_name,
        slug=slug,
        source=result.source.value,
        kind=result.kind.value,
        version=version,
        summary=result.summary,
        install_mode=mode.value,
        package_id=package_id,
        download_url=result.download_url or "",
        homepage_url=homepage_url,
        github_repo=github_repo,
        aur_pkgbase=aur_pkgbase,
        update_feed_url=update_feed_url,
        update_source_label=update_source_label,
        confinement=confinement,
        local_path=local_installed_path or (str(downloaded_file_path) if downloaded_file_path else ""),
        in_menu=bool(add_to_menu and desktop_entry and desktop_entry.is_file()),
        menu_category=resolved_cat,
        desktop_entry_path=str(desktop_entry) if desktop_entry else "",
        installed_at=now_iso(),
        latest_version=version,
        update_available=False,
        update_note="Up to date",
    )
    return installed


def update_installed_app(
    app: InstalledApp,
    downloads_dir: Path,
    on_log: LogCallback,
    on_progress: Optional[ProgressCallback] = None,
    build_rpm: Optional[bool] = None,
) -> InstalledApp:
    """
    Updates an installed application to its latest release and preserves its Fedora menu entry.
    For downloaded/file-based apps, downloads the latest package to `downloads_dir` (~/Downloads),
    builds a native Fedora RPM (for archives and .deb packages), and installs it via DNF.
    """
    on_log(f"Updating {app.name} ({app.kind})...")

    if app.kind == ArtifactKind.SNAP.value:
        pkg = app.package_id or app.slug
        _run_streamed(["pkexec", "snap", "refresh", pkg], on_log)
        app.version = _read_installed_snap_version(pkg, fallback=app.latest_version or app.version)
    elif app.kind == ArtifactKind.DNF_PACKAGE.value:
        pkg = app.package_id or app.slug
        _run_streamed(["pkexec", "dnf", "upgrade", "-y", pkg], on_log)
        if app.latest_version:
            app.version = app.latest_version
    elif app.kind == ArtifactKind.FLATPAK.value:
        scope = "--system" if app.install_mode == InstallMode.FLATPAK_SYSTEM.value else "--user"
        cmd = ["flatpak", "update", "-y", scope, app.package_id]
        if scope == "--system":
            cmd = ["pkexec"] + cmd
        _run_streamed(cmd, on_log)
        if app.latest_version:
            app.version = app.latest_version
    else:
        # Online source update (Update Feed / GitHub Releases / AUR / Webpage / Ubuntu Packages):
        # 1. Resolve latest download URL if not already populated
        if not app.update_url:
            on_log(f"Checking online source for latest release of {app.name}...")
            check_app_update(app)
        url = app.update_url
        if not url and app.aur_pkgbase:
            aur_links = resolve_aur_upstream_downloads(
                app.aur_pkgbase,
                prefer_kind=_preferred_kind_for_app(app),
            )
            if aur_links and aur_links[0].download_url:
                url = aur_links[0].download_url
        if not url:
            raise InstallError(
                f"No automatic online download URL was found for '{app.name}'. "
                "Click 'Set Online Source...' to link its download page, update feed, GitHub repo, or AUR package."
            )

        # 2. Download the latest package directly into ~/Downloads (downloads_dir)
        on_log(f"Downloading latest version of {app.name} to {downloads_dir} ...")
        downloaded_file = download_file(url, downloads_dir, on_log, on_progress)

        # 3. Classify the downloaded artifact and select RPM build & install mode
        kind = classify_filename(downloaded_file.name) or ArtifactKind(app.kind)
        if kind == ArtifactKind.ARCHIVE:
            if app.install_mode == InstallMode.ARCHIVE_LOCAL.value and build_rpm is not True:
                mode = InstallMode.ARCHIVE_LOCAL
            else:
                mode = InstallMode.ARCHIVE_RPM
        elif kind == ArtifactKind.DEB:
            if app.install_mode == InstallMode.DEB_LOCAL.value and build_rpm is not True:
                mode = InstallMode.DEB_LOCAL
            else:
                mode = InstallMode.DEB_RPM
        else:
            mode = InstallMode(app.install_mode) if app.install_mode in {m.value for m in InstallMode} else InstallMode.DEFAULT

        if mode in (InstallMode.ARCHIVE_RPM, InstallMode.DEB_RPM):
            on_log(f"Building Fedora RPM from {downloaded_file.name} and installing...")

        src_enum = next((s for s in SourceType if s.value == app.source), SourceType.DOWNLOADS)
        synth_res = SearchResult(
            name=app.name,
            source=src_enum,
            kind=kind,
            summary=app.summary,
            version=app.latest_version or app.version,
            local_path=downloaded_file,
            download_url=url,
            homepage_url=app.homepage_url or None,
            package_id=app.package_id or None,
            extra={
                "repo": app.github_repo,
                "aur_pkgbase": app.aur_pkgbase,
                "update_feed_url": app.update_feed_url,
                "update_source_label": app.update_source_label,
                "confinement": app.confinement,
            },
        )
        refreshed = execute_install(
            result=synth_res,
            mode=mode,
            downloads_dir=downloads_dir,
            on_log=on_log,
            on_progress=on_progress,
            add_to_menu=app.in_menu,
            menu_category=app.menu_category or "Auto (Recommended)",
        )
        if refreshed:
            refreshed.app_id = app.app_id
            refreshed.source = app.source
            refreshed.github_repo = app.github_repo or refreshed.github_repo
            refreshed.aur_pkgbase = app.aur_pkgbase or refreshed.aur_pkgbase
            refreshed.update_feed_url = app.update_feed_url or refreshed.update_feed_url
            refreshed.update_source_label = app.update_source_label or refreshed.update_source_label
            refreshed.homepage_url = refreshed.homepage_url or app.homepage_url
            if mode in (InstallMode.ARCHIVE_RPM, InstallMode.DEB_RPM) or kind == ArtifactKind.RPM:
                refreshed.local_path = str(downloaded_file)
            app = refreshed

    # Re-ensure menu entry if the user wants it in the Fedora menu
    if app.in_menu:
        df, cat = ensure_menu_entry(
            app_name=app.name,
            slug=app.slug,
            requested_category=app.menu_category or "Auto (Recommended)",
            kind=app.kind,
            package_id=app.package_id,
            summary=app.summary,
            on_log=on_log,
        )
        app.desktop_entry_path = str(df)
        app.menu_category = cat

    app.update_available = False
    app.latest_version = app.version
    app.update_url = ""
    app.update_note = f"Up to date ({app.update_source_label})" if app.update_source_label else "Up to date"
    send_desktop_toast(
        title=f"Updated {app.name}",
        body=f"{app.name} is now up to date ({app.version or 'latest'}).",
    )
    return app


def _parse_flatpakref_app_id(ref_path: Path) -> str:
    """Extracts the Flatpak application ID (Name=...) from a .flatpakref file."""
    try:
        in_section = False
        for raw_line in ref_path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                in_section = line == "[Flatpak Ref]"
                continue
            if in_section and line.startswith("Name="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def _is_within_dir(path: Path, parent: Path) -> bool:
    """Returns True if `path` resolves strictly inside `parent` (not equal to `parent`)."""
    try:
        resolved = path.resolve()
        resolved_parent = parent.resolve()
        return resolved != resolved_parent and resolved_parent in resolved.parents
    except OSError:
        return False


def _is_local_opt_install(app: InstalledApp, home: Optional[Path] = None) -> bool:
    base_home = home or Path.home()
    if app.install_mode in (InstallMode.ARCHIVE_LOCAL.value, InstallMode.DEB_LOCAL.value):
        return True
    if app.local_path and _is_within_dir(Path(app.local_path), base_home / ".local/opt"):
        return True
    return False


def can_uninstall_app(app: InstalledApp) -> bool:
    """Returns True if Fedora App Finder supports uninstalling this tracked application."""
    return app.kind not in (
        ArtifactKind.SHELL_INSTALLER.value,
        ArtifactKind.WEB_PAGE.value,
        ArtifactKind.AUR_PACKAGE.value,
    )


def describe_uninstall_action(app: InstalledApp, home_dir: Optional[Path] = None) -> str:
    """Returns a clear, human-readable summary of how `app` will be uninstalled."""
    home = home_dir or Path.home()
    if not can_uninstall_app(app):
        return "Shell script installations cannot be uninstalled automatically. You can still remove it from the list or remove its menu entry."

    if app.kind == ArtifactKind.SNAP.value:
        pkg = app.package_id or app.slug
        return f"Uninstall Ubuntu Snap package '{pkg}' via `snap remove` (requires administrator password)."

    if app.kind in (ArtifactKind.FLATPAK.value, ArtifactKind.FLATPAKREF.value):
        fp_id = app.package_id or app.slug
        if app.install_mode == InstallMode.FLATPAK_SYSTEM.value:
            return f"Uninstall system-wide Flatpak '{fp_id}' via `flatpak uninstall --system` (requires administrator password)."
        return f"Uninstall user Flatpak '{fp_id}' via `flatpak uninstall --user`."

    if app.kind == ArtifactKind.COPR_REPO.value:
        pkg = app.package_id or app.slug
        if "/" in pkg:
            return f"Remove Fedora COPR repository '{pkg}' via `dnf copr remove` (requires administrator password)."
        return f"Uninstall Fedora RPM package '{pkg}' via `dnf remove` (requires administrator password)."

    if app.kind == ArtifactKind.APPIMAGE.value:
        target = app.local_path or str(home / ".local/share/AppImages" / f"{app.slug}.AppImage")
        return f"Delete local AppImage ({target}), its CLI symlink in ~/.local/bin, icon, and menu entry."

    if app.kind in (ArtifactKind.ARCHIVE.value, ArtifactKind.DEB.value, ArtifactKind.UBUNTU_PACKAGE.value):
        if _is_local_opt_install(app, home):
            target = app.local_path or str(home / ".local/opt" / app.slug)
            return f"Delete local installation directory ({target}), CLI symlinks in ~/.local/bin, icons, and menu entry."
        pkg = app.package_id or app.slug
        return f"Uninstall Fedora RPM package '{pkg}' via `dnf remove` (requires administrator password)."

    if app.kind in (ArtifactKind.DNF_PACKAGE.value, ArtifactKind.RPM.value):
        pkg = app.package_id or app.slug
        return f"Uninstall Fedora RPM package '{pkg}' via `dnf remove` (requires administrator password)."

    return f"Uninstall '{app.name}' and remove its Fedora menu entry."


def _resolve_installed_rpm_name(app: InstalledApp) -> tuple[str, Optional[bool]]:
    """Returns `(rpm_name, is_installed)` checking RPM DB when `rpm` is available."""
    candidates: list[str] = []
    for cand in (app.package_id, app.slug):
        if cand and cand not in candidates:
            candidates.append(cand)
    if not candidates:
        return "", None

    if shutil.which("rpm"):
        queried = False
        for cand in candidates:
            try:
                proc = subprocess.run(["rpm", "-q", cand], capture_output=True, text=True, timeout=10)
                queried = True
                if proc.returncode == 0:
                    return cand, True
            except Exception:
                continue
        if queried:
            return candidates[0], False

    return candidates[0], None


def _cleanup_user_icons(slug: str, icons_root: Path, on_log: LogCallback) -> None:
    if not slug or not icons_root.is_dir():
        return
    hicolor = icons_root / "hicolor"
    if not hicolor.is_dir():
        return
    for size_dir in hicolor.iterdir():
        apps_icons = size_dir / "apps"
        if not apps_icons.is_dir():
            continue
        for ext in (".png", ".svg", ".xpm", ".ico"):
            icon_file = apps_icons / f"{slug}{ext}"
            if icon_file.is_file() or icon_file.is_symlink():
                try:
                    icon_file.unlink()
                    on_log(f"Removed icon: {icon_file}")
                except OSError:
                    pass


def _cleanup_local_bin_links(bin_dir: Path, slug: str, target_root: Path, on_log: LogCallback) -> None:
    if not bin_dir.is_dir():
        return
    try:
        resolved_root = target_root.resolve()
    except OSError:
        resolved_root = target_root
    raw_root_str = str(target_root)
    resolved_root_str = str(resolved_root)

    for entry in list(bin_dir.iterdir()):
        if not entry.is_symlink():
            continue
        should_remove = False
        try:
            resolved_target = entry.resolve()
            if resolved_target == resolved_root or resolved_root in resolved_target.parents:
                should_remove = True
        except OSError:
            pass
        if not should_remove:
            try:
                raw_target = str(entry.readlink())
                if (
                    raw_target == raw_root_str
                    or raw_target.startswith(raw_root_str + "/")
                    or raw_target == resolved_root_str
                    or raw_target.startswith(resolved_root_str + "/")
                ):
                    should_remove = True
            except OSError:
                pass
        if should_remove:
            try:
                entry.unlink()
                on_log(f"Removed CLI symlink: {entry}")
            except OSError:
                pass


def _cleanup_user_desktop_entries(
    app: InstalledApp,
    user_apps_dir: Path,
    on_log: LogCallback,
    extra_names: Optional[list[str]] = None,
) -> bool:
    removed_any = False
    if not user_apps_dir.is_dir():
        return False

    candidates: list[Path] = []
    if app.desktop_entry_path:
        candidates.append(Path(app.desktop_entry_path))
    if app.slug:
        candidates.append(user_apps_dir / f"{app.slug}.desktop")
        candidates.append(user_apps_dir / f"faf-{app.slug}.desktop")
    if app.kind == ArtifactKind.SNAP.value and app.package_id:
        candidates.append(user_apps_dir / f"{app.package_id}_{app.package_id}.desktop")
        candidates.append(user_apps_dir / f"{app.package_id}.desktop")
    for name in extra_names or []:
        if name:
            candidates.append(user_apps_dir / Path(name).name)

    seen: set[Path] = set()
    for path in candidates:
        try:
            key = path.resolve()
        except OSError:
            key = path
        if key in seen:
            continue
        seen.add(key)
        if remove_menu_entry(path, on_log=on_log, user_apps_dir=user_apps_dir, refresh_cache=False):
            removed_any = True
    return removed_any


def _uninstall_local_appimage(app: InstalledApp, home: Path, on_log: LogCallback) -> None:
    appimage_dir = home / ".local/share/AppImages"
    bin_dir = home / ".local/bin"
    icons_root = home / ".local/share/icons"

    target: Optional[Path] = None
    if app.local_path and _is_within_dir(Path(app.local_path), appimage_dir):
        target = Path(app.local_path)
    elif app.slug:
        target = appimage_dir / f"{app.slug}.AppImage"

    if target is not None:
        _cleanup_local_bin_links(bin_dir, app.slug, target, on_log)
        if (target.is_file() or target.is_symlink()) and _is_within_dir(target, appimage_dir):
            target.unlink()
            on_log(f"Removed AppImage: {target}")
        else:
            on_log(f"AppImage file already absent ({target}); cleaning up remaining entries...")

    _cleanup_user_icons(app.slug, icons_root, on_log)


def _uninstall_local_opt(app: InstalledApp, home: Path, on_log: LogCallback) -> list[str]:
    local_opt = home / ".local/opt"
    bin_dir = home / ".local/bin"
    icons_root = home / ".local/share/icons"
    extra_desktop_names: list[str] = []

    target_dir: Optional[Path] = None
    if app.local_path and _is_within_dir(Path(app.local_path), local_opt):
        target_dir = Path(app.local_path)
    elif app.slug:
        target_dir = local_opt / app.slug

    if target_dir is not None:
        if target_dir.is_dir():
            # Record any .desktop files installed from a local .deb extraction before removing target_dir
            deb_apps = target_dir / "usr/share/applications"
            if deb_apps.is_dir():
                extra_desktop_names = [df.name for df in deb_apps.glob("*.desktop")]

            # Remove user icons copied from a local .deb extraction without touching shared icon dirs
            deb_icons = target_dir / "usr/share/icons"
            if deb_icons.is_dir() and icons_root.is_dir():
                for src_icon in deb_icons.rglob("*"):
                    if src_icon.is_file():
                        rel = src_icon.relative_to(deb_icons)
                        user_icon = icons_root / rel
                        if user_icon.is_file() and _is_within_dir(user_icon, icons_root):
                            try:
                                user_icon.unlink()
                                on_log(f"Removed icon: {user_icon}")
                            except OSError:
                                pass

        _cleanup_local_bin_links(bin_dir, app.slug, target_dir, on_log)

        if target_dir.is_dir() and _is_within_dir(target_dir, local_opt):
            shutil.rmtree(target_dir)
            on_log(f"Removed local installation directory: {target_dir}")
        else:
            on_log(f"Local directory already absent ({target_dir}); cleaning up remaining entries...")

    _cleanup_user_icons(app.slug, icons_root, on_log)
    return extra_desktop_names


def _uninstall_rpm_package(app: InstalledApp, on_log: LogCallback) -> None:
    pkg, is_installed = _resolve_installed_rpm_name(app)
    if not pkg:
        raise InstallError(f"Cannot determine Fedora RPM package name for '{app.name}'.")
    if is_installed is False:
        on_log(f"RPM package '{pkg}' is not currently installed; cleaning up remaining entries...")
        return
    on_log(f"Uninstalling Fedora RPM package '{pkg}' via DNF...")
    _run_streamed(["pkexec", "dnf", "remove", "-y", pkg], on_log)


def _uninstall_snap_app(app: InstalledApp, on_log: LogCallback) -> None:
    pkg = app.package_id or app.slug
    if not pkg:
        raise InstallError(f"Cannot determine Snap package name for '{app.name}'.")
    if shutil.which("snap"):
        try:
            proc = subprocess.run(["snap", "list", pkg], capture_output=True, text=True, timeout=10)
            combined = (proc.stdout + "\n" + proc.stderr).lower()
            if proc.returncode != 0 and "no matching snaps installed" in combined:
                on_log(f"Snap package '{pkg}' is not currently installed; cleaning up remaining entries...")
                return
        except Exception:
            pass
    on_log(f"Uninstalling Snap package '{pkg}'...")
    _run_streamed(["pkexec", "snap", "remove", pkg], on_log)


def _uninstall_flatpak_app(app: InstalledApp, on_log: LogCallback) -> None:
    app_id = app.package_id
    if not app_id and app.local_path and app.local_path.lower().endswith(".flatpakref"):
        ref_path = Path(app.local_path)
        if ref_path.is_file():
            app_id = _parse_flatpakref_app_id(ref_path)
    app_id = app_id or app.slug
    if not app_id:
        raise InstallError(f"Cannot determine Flatpak application ID for '{app.name}'.")

    user_scope = app.install_mode != InstallMode.FLATPAK_SYSTEM.value
    if shutil.which("flatpak"):
        scopes = ("--user", "--system") if user_scope else ("--system", "--user")
        found_scope: Optional[str] = None
        not_installed_count = 0
        for sc in scopes:
            try:
                proc = subprocess.run(["flatpak", "info", sc, app_id], capture_output=True, text=True, timeout=10)
                if proc.returncode == 0:
                    found_scope = sc
                    break
                if "not installed" in (proc.stdout + proc.stderr).lower():
                    not_installed_count += 1
            except Exception:
                continue
        if found_scope is not None:
            user_scope = found_scope == "--user"
        elif not_installed_count == len(scopes):
            on_log(f"Flatpak '{app_id}' is not currently installed; cleaning up remaining entries...")
            return

    scope_flag = "--user" if user_scope else "--system"
    cmd = ["flatpak", "uninstall", "-y", scope_flag, app_id]
    if not user_scope:
        cmd = ["pkexec"] + cmd
    on_log(f"Uninstalling Flatpak '{app_id}' ({scope_flag})...")
    _run_streamed(cmd, on_log)


def _uninstall_copr(app: InstalledApp, on_log: LogCallback) -> None:
    pkg = app.package_id or app.slug
    if not pkg:
        raise InstallError(f"Cannot determine COPR repository or package name for '{app.name}'.")
    if "/" in pkg:
        on_log(f"Removing Fedora COPR repository '{pkg}'...")
        _run_streamed(["pkexec", "dnf", "copr", "remove", "-y", pkg], on_log)
    else:
        _uninstall_rpm_package(app, on_log)


def uninstall_installed_app(
    app: InstalledApp,
    on_log: LogCallback,
    home_dir: Optional[Path] = None,
    refresh_caches: bool = True,
) -> None:
    """Uninstalls a previously installed application and cleans up its user Fedora menu entry."""
    if not can_uninstall_app(app):
        raise InstallError(
            f"'{app.name}' was installed via an unsupported or custom script method ({app.kind}) and cannot be uninstalled automatically."
        )

    home = home_dir or Path.home()
    user_apps_dir = home / ".local/share/applications"
    extra_desktop_names: list[str] = []

    on_log(f"Uninstalling {app.name} ({app.kind})...")

    if app.kind == ArtifactKind.SNAP.value:
        _uninstall_snap_app(app, on_log)
    elif app.kind in (ArtifactKind.FLATPAK.value, ArtifactKind.FLATPAKREF.value):
        _uninstall_flatpak_app(app, on_log)
    elif app.kind in (ArtifactKind.DNF_PACKAGE.value, ArtifactKind.RPM.value):
        _uninstall_rpm_package(app, on_log)
    elif app.kind == ArtifactKind.COPR_REPO.value:
        _uninstall_copr(app, on_log)
    elif app.kind == ArtifactKind.APPIMAGE.value:
        _uninstall_local_appimage(app, home, on_log)
    elif app.kind in (ArtifactKind.ARCHIVE.value, ArtifactKind.DEB.value, ArtifactKind.UBUNTU_PACKAGE.value):
        if _is_local_opt_install(app, home):
            extra_desktop_names = _uninstall_local_opt(app, home, on_log)
        else:
            _uninstall_rpm_package(app, on_log)
    else:
        raise InstallError(f"Unsupported artifact kind for uninstall: {app.kind}")

    _cleanup_user_desktop_entries(app, user_apps_dir, on_log, extra_names=extra_desktop_names)
    if refresh_caches:
        refresh_fedora_menu_caches(on_log)
    on_log(f"Uninstalled '{app.name}' successfully.")
