from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from typing import Optional


class SourceType(str, Enum):
    DOWNLOADS = "Downloads"
    DNF = "Fedora DNF"
    FLATHUB = "Flathub"
    COPR = "Fedora COPR"
    SNAP = "Ubuntu Snap"
    UBUNTU = "Ubuntu Packages"
    AUR = "Arch AUR"
    GITHUB = "GitHub Releases"
    WEB = "Web"


class ArtifactKind(str, Enum):
    DNF_PACKAGE = "dnf"
    FLATPAK = "flatpak"
    COPR_REPO = "copr"
    SNAP = "snap"
    UBUNTU_PACKAGE = "ubuntu_pkg"
    AUR_PACKAGE = "aur"
    RPM = "rpm"
    DEB = "deb"
    APPIMAGE = "appimage"
    ARCHIVE = "archive"
    FLATPAKREF = "flatpakref"
    SHELL_INSTALLER = "script"
    WEB_PAGE = "webpage"


class InstallMode(str, Enum):
    DEFAULT = "default"
    ARCHIVE_RPM = "archive_rpm"
    ARCHIVE_LOCAL = "archive_local"
    DEB_RPM = "deb_rpm"
    DEB_LOCAL = "deb_local"
    FLATPAK_USER = "flatpak_user"
    FLATPAK_SYSTEM = "flatpak_system"


@dataclass
class SearchResult:
    """Unified representation of a Linux app/package found locally or online."""

    name: str
    source: SourceType
    kind: ArtifactKind
    summary: str = ""
    version: str = ""
    arch: str = ""
    size_bytes: Optional[int] = None
    local_path: Optional[Path] = None
    download_url: Optional[str] = None
    homepage_url: Optional[str] = None
    package_id: Optional[str] = None  # DNF pkg, Flatpak ID, COPR slug, Snap name, or AUR pkgbase
    extra: dict[str, object] = field(default_factory=dict)

    @property
    def display_size(self) -> str:
        if not self.size_bytes:
            return ""
        size = float(self.size_bytes)
        for unit in ("B", "KB", "MB", "GB"):
            if size < 1024 or unit == "GB":
                return f"{size:.1f} {unit}" if unit != "B" else f"{int(size)} B"
            size /= 1024.0
        return ""

    @property
    def badge_text(self) -> str:
        labels = {
            ArtifactKind.DNF_PACKAGE: "RPM (DNF)",
            ArtifactKind.FLATPAK: "Flatpak",
            ArtifactKind.COPR_REPO: "COPR",
            ArtifactKind.SNAP: "Snap (Ubuntu)",
            ArtifactKind.UBUNTU_PACKAGE: "Ubuntu .deb",
            ArtifactKind.AUR_PACKAGE: "Arch AUR",
            ArtifactKind.RPM: ".rpm",
            ArtifactKind.DEB: ".deb (Ubuntu/Debian)",
            ArtifactKind.APPIMAGE: "AppImage",
            ArtifactKind.ARCHIVE: "Archive",
            ArtifactKind.FLATPAKREF: ".flatpakref",
            ArtifactKind.SHELL_INSTALLER: "Script",
            ArtifactKind.WEB_PAGE: "Web Page",
        }
        return labels.get(self.kind, self.kind.value)


@dataclass
class ArchiveMetadata:
    """Metadata auto-detected from a Linux application tarball or zip."""

    app_name: str
    slug: str
    version: str
    summary: str
    top_dir: Optional[str]
    main_executable: Optional[str]  # Relative path inside extracted root
    cli_executable: Optional[str]  # Optional bin/<cli> wrapper script
    icon_relpath: Optional[str]  # Relative path to PNG/SVG inside archive
    asar_relpath: Optional[str]  # Relative path to app.asar if icon/meta inside it
    asar_icon_entry: Optional[str]  # Entry name inside app.asar (e.g. icon.png)
    has_chrome_sandbox: bool
    chrome_sandbox_relpath: Optional[str]
    url_scheme: Optional[str]
    desktop_name: Optional[str]
    all_executables: list[str] = field(default_factory=list)
    homepage_url: str = ""
    github_repo: str = ""
    update_feed_url: str = ""


@dataclass
class DebMetadata:
    """Metadata parsed from a Debian/Ubuntu .deb package."""

    package_name: str
    slug: str
    version: str
    summary: str
    architecture: str
    homepage: str = ""
    has_chrome_sandbox: bool = False
    chrome_sandbox_paths: list[str] = field(default_factory=list)
    desktop_files: list[str] = field(default_factory=list)
    data_member_name: str = ""


@dataclass
class InstalledApp:
    """Persistent record of an application installed or tracked by Fedora App Finder."""

    app_id: str
    name: str
    slug: str
    source: str  # SourceType.value
    kind: str  # ArtifactKind.value
    version: str = ""
    summary: str = ""
    install_mode: str = InstallMode.DEFAULT.value
    package_id: str = ""
    download_url: str = ""
    homepage_url: str = ""
    github_repo: str = ""
    aur_pkgbase: str = ""
    update_feed_url: str = ""
    update_source_label: str = ""
    confinement: str = ""
    local_path: str = ""
    in_menu: bool = False
    menu_category: str = ""
    desktop_entry_path: str = ""
    installed_at: str = ""
    latest_version: str = ""
    update_available: bool = False
    update_url: str = ""
    update_note: str = ""

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "InstalledApp":
        valid_fields = {f.name for f in cls.__dataclass_fields__.values()}  # type: ignore[attr-defined]
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)
