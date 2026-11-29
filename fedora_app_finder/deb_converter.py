from __future__ import annotations

import io
import platform
import shutil
import subprocess
import tarfile
import tempfile
from pathlib import Path
from typing import Callable, Iterator, Optional

from .archive_inspector import sanitize_rpm_version, slugify
from .models import DebMetadata

LogCallback = Callable[[str], None]

# Standard Fedora filesystem directories that an RPM MUST NOT own (causes dnf file conflicts)
SYSTEM_OWNED_DIRS = {
    "/",
    "/bin",
    "/etc",
    "/etc/profile.d",
    "/lib",
    "/lib64",
    "/opt",
    "/sbin",
    "/usr",
    "/usr/bin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/sbin",
    "/usr/share",
    "/usr/share/applications",
    "/usr/share/appdata",
    "/usr/share/bash-completion",
    "/usr/share/bash-completion/completions",
    "/usr/share/doc",
    "/usr/share/icons",
    "/usr/share/icons/hicolor",
    "/usr/share/icons/hicolor/16x16",
    "/usr/share/icons/hicolor/16x16/apps",
    "/usr/share/icons/hicolor/24x24",
    "/usr/share/icons/hicolor/24x24/apps",
    "/usr/share/icons/hicolor/32x32",
    "/usr/share/icons/hicolor/32x32/apps",
    "/usr/share/icons/hicolor/48x48",
    "/usr/share/icons/hicolor/48x48/apps",
    "/usr/share/icons/hicolor/64x64",
    "/usr/share/icons/hicolor/64x64/apps",
    "/usr/share/icons/hicolor/128x128",
    "/usr/share/icons/hicolor/128x128/apps",
    "/usr/share/icons/hicolor/256x256",
    "/usr/share/icons/hicolor/256x256/apps",
    "/usr/share/icons/hicolor/512x512",
    "/usr/share/icons/hicolor/512x512/apps",
    "/usr/share/icons/hicolor/1024x1024",
    "/usr/share/icons/hicolor/1024x1024/apps",
    "/usr/share/icons/hicolor/scalable",
    "/usr/share/icons/hicolor/scalable/apps",
    "/usr/share/licenses",
    "/usr/share/man",
    "/usr/share/man/man1",
    "/usr/share/metainfo",
    "/usr/share/mime",
    "/usr/share/mime/packages",
    "/usr/share/pixmaps",
    "/usr/share/zsh",
    "/usr/share/zsh/site-functions",
    "/var",
}


def iter_ar_members(deb_path: Path) -> Iterator[tuple[str, bytes]]:
    """Pure-Python reader for Unix `ar` archives (.deb containers)."""
    with deb_path.open("rb") as f:
        magic = f.read(8)
        if magic != b"!<arch>\n":
            raise ValueError(f"{deb_path.name} is not a valid .deb (ar) archive")
        while True:
            header = f.read(60)
            if not header or len(header) < 60:
                break
            raw_name = header[:16].decode("ascii", errors="replace").strip().rstrip("/")
            size_str = header[48:58].decode("ascii", errors="replace").strip()
            size = int(size_str)
            data = f.read(size)
            if size % 2 == 1:
                f.read(1)  # ar pads odd-sized members to 2-byte boundary
            yield raw_name, data


def _extract_tar_bytes(tar_name: str, data: bytes, dest_dir: Path) -> None:
    """Extracts control.tar.* or data.tar.* supporting gz, xz, bz2, zst, and uncompressed tar."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    if tar_name.endswith(".zst"):
        # Use system `tar --zstd` (always present on Fedora)
        proc = subprocess.run(
            ["tar", "--zstd", "-xf", "-", "-C", str(dest_dir)],
            input=data,
            capture_output=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to extract {tar_name}: {proc.stderr.decode(errors='replace')}")
        return

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        tf.extractall(dest_dir, filter="tar")


def _list_tar_bytes(tar_name: str, data: bytes) -> list[str]:
    """Lists member paths inside a tar payload without writing files to disk."""
    if tar_name.endswith(".zst"):
        proc = subprocess.run(
            ["tar", "--zstd", "-tf", "-"],
            input=data,
            capture_output=True,
        )
        if proc.returncode != 0:
            return []
        return [line.strip() for line in proc.stdout.decode(errors="replace").splitlines() if line.strip()]

    with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
        return [m.name for m in tf.getmembers()]


def _parse_deb_control(text: str) -> dict[str, str]:
    fields: dict[str, str] = {}
    last_key = ""
    for line in text.splitlines():
        if not line.strip():
            continue
        if line.startswith((" ", "\t")) and last_key:
            fields[last_key] = fields[last_key] + "\n" + line.strip()
        elif ":" in line:
            k, v = line.split(":", 1)
            last_key = k.strip().lower()
            fields[last_key] = v.strip()
    return fields


def inspect_deb(deb_path: Path) -> DebMetadata:
    """Inspects an Ubuntu/Debian .deb archive and extracts package metadata & sandbox paths."""
    control_fields: dict[str, str] = {}
    data_name = ""
    data_paths: list[str] = []

    for name, payload in iter_ar_members(deb_path):
        if name.startswith("control.tar"):
            with tempfile.TemporaryDirectory(prefix="deb-ctrl-") as td:
                _extract_tar_bytes(name, payload, Path(td))
                ctrl = Path(td) / "control"
                if ctrl.is_file():
                    control_fields = _parse_deb_control(ctrl.read_text(encoding="utf-8", errors="replace"))
        elif name.startswith("data.tar"):
            data_name = name
            data_paths = _list_tar_bytes(name, payload)

    pkg_name = control_fields.get("package") or deb_path.stem.split("_")[0]
    slug = slugify(pkg_name)
    raw_ver = control_fields.get("version") or "1.0.0"
    # Strip Debian epoch (e.g. 1:2.3.4-1 -> 2.3.4)
    if ":" in raw_ver:
        raw_ver = raw_ver.split(":", 1)[1]
    if "-" in raw_ver:
        raw_ver = raw_ver.split("-", 1)[0]
    version = sanitize_rpm_version(raw_ver)

    desc_raw = control_fields.get("description") or f"{pkg_name} (converted from Ubuntu/Debian .deb)"
    summary = desc_raw.splitlines()[0].strip() or f"{pkg_name} Linux application"
    if len(summary) > 120:
        summary = summary[:117] + "..."

    arch = control_fields.get("architecture") or "amd64"
    homepage = control_fields.get("homepage") or ""

    sandbox_paths: list[str] = []
    desktop_files: list[str] = []
    for raw_p in data_paths:
        norm = "/" + raw_p.lstrip("./").rstrip("/")
        if norm.endswith("/chrome-sandbox"):
            sandbox_paths.append(norm)
        elif norm.startswith("/usr/share/applications/") and norm.endswith(".desktop"):
            desktop_files.append(norm)

    return DebMetadata(
        package_name=pkg_name,
        slug=slug,
        version=version,
        summary=summary,
        architecture=arch,
        homepage=homepage,
        has_chrome_sandbox=bool(sandbox_paths),
        chrome_sandbox_paths=sandbox_paths,
        desktop_files=desktop_files,
        data_member_name=data_name,
    )


def _deb_arch_to_rpm_arch(deb_arch: str) -> str:
    low = deb_arch.lower().strip()
    if low == "all":
        return "noarch"
    if low in ("amd64", "x86_64"):
        return "x86_64"
    if low in ("arm64", "aarch64"):
        return "aarch64"
    return platform.machine()


def _rpm_escape_path(path: str) -> str:
    # Quote paths for RPM %files (handles spaces like "/opt/UpNote/...")
    escaped = path.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%")
    return f'"{escaped}"'


def generate_rpm_spec_from_deb(
    deb_filename: str,
    meta: DebMetadata,
    file_entries: list[str],
    dir_entries: list[str],
) -> str:
    """Generates a clean Fedora RPM spec that repacks a .deb data payload without system dir conflicts."""
    rpm_arch = _deb_arch_to_rpm_arch(meta.architecture)
    arch_line = "BuildArch:      noarch" if rpm_arch == "noarch" else f"ExclusiveArch:  {rpm_arch}"

    requires_lines = [
        "Requires:       desktop-file-utils",
        "Requires:       hicolor-icon-theme",
    ]
    if meta.has_chrome_sandbox or meta.desktop_files:
        requires_lines.extend(
            [
                "Requires:       alsa-lib",
                "Requires:       at-spi2-core",
                "Requires:       cups-libs",
                "Requires:       dbus-libs",
                "Requires:       gtk3",
                "Requires:       libX11",
                "Requires:       libXcomposite",
                "Requires:       libXdamage",
                "Requires:       libXext",
                "Requires:       libXfixes",
                "Requires:       libXrandr",
                "Requires:       libdrm",
                "Requires:       libnotify",
                "Requires:       libsecret",
                "Requires:       libxcb",
                "Requires:       libxkbcommon",
                "Requires:       mesa-libgbm",
                "Requires:       nspr",
                "Requires:       nss",
                "Requires:       xdg-utils",
            ]
        )

    url_line = f"URL:            {meta.homepage}\n" if meta.homepage else ""

    # Build %files lines cleanly
    sandbox_set = set(meta.chrome_sandbox_paths)
    files_lines: list[str] = []
    for d in sorted(dir_entries):
        files_lines.append(f"%dir {_rpm_escape_path(d)}")
    for fp in sorted(file_entries):
        if fp in sandbox_set:
            files_lines.append(f"%attr(4755, root, root) {_rpm_escape_path(fp)}")
        else:
            files_lines.append(_rpm_escape_path(fp))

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

Name:           {meta.slug}
Version:        {meta.version}
Release:        1%{{?dist}}
Summary:        {meta.summary}
License:        Proprietary
{url_line}{arch_line}

Source0:        {deb_filename}

AutoReqProv:    no
{chr(10).join(requires_lines)}

%description
{meta.package_name} converted from an Ubuntu/Debian .deb package to a native Fedora RPM by Fedora App Finder.

%prep
%setup -q -c -T

%build
# Repackaging prebuilt .deb payload

%install
python3 - "%{{SOURCE0}}" "%{{buildroot}}" <<'PYEOF'
import io, subprocess, sys, tarfile
from pathlib import Path

deb_path = Path(sys.argv[1])
buildroot = Path(sys.argv[2])
buildroot.mkdir(parents=True, exist_ok=True)

with deb_path.open("rb") as f:
    if f.read(8) != b"!<arch>\\n":
        raise SystemExit("Invalid .deb archive")
    while True:
        hdr = f.read(60)
        if not hdr or len(hdr) < 60:
            break
        name = hdr[:16].decode("ascii", errors="replace").strip().rstrip("/")
        size = int(hdr[48:58].decode("ascii", errors="replace").strip())
        data = f.read(size)
        if size % 2 == 1:
            f.read(1)
        if name.startswith("data.tar"):
            if name.endswith(".zst"):
                subprocess.run(["tar", "--zstd", "-xf", "-", "-C", str(buildroot)], input=data, check=True)
            else:
                with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                    tf.extractall(buildroot, filter="tar")
            break
PYEOF

%post
/usr/bin/update-desktop-database %{{_datadir}}/applications &>/dev/null || :
/usr/bin/gtk-update-icon-cache -f -t %{{_datadir}}/icons/hicolor &>/dev/null || :

%postun
/usr/bin/update-desktop-database %{{_datadir}}/applications &>/dev/null || :
/usr/bin/gtk-update-icon-cache -f -t %{{_datadir}}/icons/hicolor &>/dev/null || :

%files
{chr(10).join(files_lines)}

%changelog
* Sun Nov 29 2026 Fedora App Finder <local@localhost> - {meta.version}-1
- Converted {meta.package_name} ({meta.version}) from Ubuntu/Debian .deb to Fedora RPM
"""
    return spec


def build_rpm_from_deb(
    deb_path: Path,
    on_log: LogCallback,
    meta: Optional[DebMetadata] = None,
) -> Path:
    """Converts a Debian/Ubuntu .deb package into a clean Fedora .rpm using rpmbuild."""
    if not shutil.which("rpmbuild"):
        raise RuntimeError("`rpmbuild` is not installed. Run `sudo dnf install -y rpm-build` first.")

    if meta is None:
        on_log(f"Inspecting Ubuntu/Debian package {deb_path.name} ...")
        meta = inspect_deb(deb_path)

    on_log(f"Detected .deb: {meta.package_name} (slug={meta.slug}, version={meta.version}, arch={meta.architecture})")

    # Extract payload to a temporary staging directory to compute exact file/dir lists cleanly
    file_entries: list[str] = []
    dir_entries: list[str] = []
    with tempfile.TemporaryDirectory(prefix="deb-stage-") as td:
        stage = Path(td)
        found_data = False
        for name, payload in iter_ar_members(deb_path):
            if name.startswith("data.tar"):
                _extract_tar_bytes(name, payload, stage)
                found_data = True
                break
        if not found_data:
            raise RuntimeError(f"No data.tar.* payload found inside {deb_path.name}")

        for p in stage.rglob("*"):
            rel = "/" + p.relative_to(stage).as_posix()
            if p.is_symlink() or p.is_file():
                file_entries.append(rel)
            elif p.is_dir():
                if rel not in SYSTEM_OWNED_DIRS:
                    dir_entries.append(rel)

    if not file_entries:
        raise RuntimeError(f"No files found inside {deb_path.name} data payload.")

    rpmbuild_root = Path.home() / "rpmbuild"
    for sub in ("BUILD", "RPMS", "SOURCES", "SPECS", "SRPMS"):
        (rpmbuild_root / sub).mkdir(parents=True, exist_ok=True)

    source_name = f"{meta.slug}-{meta.version}.deb"
    source_dest = rpmbuild_root / "SOURCES" / source_name
    on_log(f"Staging .deb into {source_dest} ...")
    shutil.copy2(deb_path, source_dest)

    spec_text = generate_rpm_spec_from_deb(source_name, meta, file_entries, dir_entries)
    spec_path = rpmbuild_root / "SPECS" / f"{meta.slug}.spec"
    spec_path.write_text(spec_text, encoding="utf-8")
    on_log(f"Generated Fedora spec from .deb: {spec_path} ({len(file_entries)} files)")

    cmd = ["rpmbuild", "--define", "_tmppath /tmp", "-bb", str(spec_path)]
    on_log(f"$ {' '.join(cmd)}")
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1) as proc:
        assert proc.stdout is not None
        for line in proc.stdout:
            on_log(line.rstrip("\n"))
        rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"rpmbuild failed with code {rc}")

    rpm_arch = _deb_arch_to_rpm_arch(meta.architecture)
    rpms_dir = rpmbuild_root / "RPMS" / rpm_arch
    built_rpms = sorted(rpms_dir.glob(f"{meta.slug}-{meta.version}-*.rpm"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not built_rpms:
        raise RuntimeError(f"RPM build finished, but no .rpm found in {rpms_dir}")

    on_log(f"Converted .deb to native Fedora RPM: {built_rpms[0]}")
    return built_rpms[0]


def install_deb_local(
    deb_path: Path,
    on_log: LogCallback,
    meta: Optional[DebMetadata] = None,
    add_to_menu: bool = True,
    menu_category: str = "Auto (Recommended)",
) -> Path:
    """Extracts a .deb payload to ~/.local/opt/<slug> and optionally wires user desktop launchers without root."""
    from .menu_manager import infer_menu_category, normalize_categories_line, refresh_fedora_menu_caches

    if meta is None:
        meta = inspect_deb(deb_path)

    dest = Path.home() / ".local/opt" / meta.slug
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True, exist_ok=True)

    on_log(f"Extracting {deb_path.name} into {dest} ...")
    for name, payload in iter_ar_members(deb_path):
        if name.startswith("data.tar"):
            _extract_tar_bytes(name, payload, dest)
            break

    # Link any /usr/bin/* executables into ~/.local/bin/
    bin_dir = Path.home() / ".local/bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    deb_usr_bin = dest / "usr/bin"
    if deb_usr_bin.is_dir():
        for entry in deb_usr_bin.iterdir():
            link = bin_dir / entry.name
            if link.is_symlink() or link.exists():
                link.unlink()
            if entry.is_symlink():
                raw_target = str(entry.readlink())
                if raw_target.startswith("/"):
                    target = dest / raw_target.lstrip("/")
                else:
                    target = (entry.parent / raw_target).resolve()
                link.symlink_to(target)
            else:
                link.symlink_to(entry)
            on_log(f"Linked CLI: {link}")

    # Copy icons to ~/.local/share/icons
    deb_icons = dest / "usr/share/icons"
    if deb_icons.is_dir():
        user_icons = Path.home() / ".local/share/icons"
        shutil.copytree(deb_icons, user_icons, dirs_exist_ok=True)

    if add_to_menu:
        # Rewrite and install .desktop files into ~/.local/share/applications with valid Main Category
        deb_apps = dest / "usr/share/applications"
        user_apps = Path.home() / ".local/share/applications"
        user_apps.mkdir(parents=True, exist_ok=True)
        if deb_apps.is_dir():
            for df in deb_apps.glob("*.desktop"):
                text = df.read_text(encoding="utf-8", errors="replace")
                rewritten_lines = []
                has_cat = False
                for line in text.splitlines():
                    if line.startswith("Exec="):
                        val = line[5:]
                        val = val.replace('"/opt/', f'"{dest}/opt/').replace(" /opt/", f" {dest}/opt/")
                        if val.startswith("/opt/"):
                            val = f"{dest}{val}"
                        elif val.startswith("/usr/bin/"):
                            val = f"{dest}{val}"
                        if meta.has_chrome_sandbox and "--no-sandbox" not in val:
                            val = val + " --no-sandbox"
                        rewritten_lines.append("Exec=" + val)
                    elif line.startswith("Categories="):
                        has_cat = True
                        existing = line[len("Categories=") :]
                        main_cat = infer_menu_category(meta.package_name, meta.summary, existing, menu_category)
                        rewritten_lines.append("Categories=" + normalize_categories_line(existing, main_cat))
                    else:
                        rewritten_lines.append(line)
                if not has_cat:
                    main_cat = infer_menu_category(meta.package_name, meta.summary, "", menu_category)
                    rewritten_lines.append(f"Categories={main_cat};")
                out_df = user_apps / df.name
                out_df.write_text("\n".join(rewritten_lines) + "\n", encoding="utf-8")
                out_df.chmod(0o644)
                on_log(f"Installed local launcher: {out_df}")

        refresh_fedora_menu_caches(on_log)

    on_log(f"Extracted '{meta.package_name}' locally to {dest}.")
    return dest
