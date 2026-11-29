from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Callable, Optional

from .archive_inspector import slugify

LogCallback = Callable[[str], None]

# Standard FreeDesktop.org Main Categories shown in Fedora / KDE Plasma menus
XDG_MAIN_CATEGORIES: tuple[str, ...] = (
    "Office",
    "Development",
    "Utility",
    "Network",
    "AudioVideo",
    "Graphics",
    "Game",
    "Education",
    "Science",
    "System",
    "Settings",
)

MENU_CATEGORY_CHOICES: tuple[str, ...] = ("Auto (Recommended)",) + XDG_MAIN_CATEGORIES

# Keyword heuristics for inferring the right Main Category when an upstream .desktop lacks one
_CATEGORY_KEYWORDS: list[tuple[str, tuple[str, ...]]] = [
    (
        "Office",
        (
            "upnote",
            "note",
            "notes",
            "notebook",
            "obsidian",
            "notion",
            "joplin",
            "logseq",
            "evernote",
            "markdown",
            "writer",
            "document",
            "office",
            "spreadsheet",
            "calendar",
            "pdf",
            "todo",
            "task",
            "journal",
            "wordprocessor",
        ),
    ),
    (
        "Development",
        (
            "antigravity",
            "ide",
            "vscode",
            "code",
            "cursor",
            "zed",
            "jetbrains",
            "pycharm",
            "intellij",
            "compiler",
            "debugger",
            "git",
            "github",
            "postman",
            "insomnia",
            "docker",
            "developer",
            "programming",
            "agentic",
        ),
    ),
    (
        "Network",
        (
            "browser",
            "firefox",
            "chrome",
            "chromium",
            "brave",
            "vivaldi",
            "discord",
            "slack",
            "telegram",
            "signal",
            "whatsapp",
            "teams",
            "zoom",
            "mail",
            "thunderbird",
            "vpn",
            "torrent",
            "chat",
            "messenger",
        ),
    ),
    (
        "AudioVideo",
        (
            "spotify",
            "vlc",
            "mpv",
            "music",
            "audio",
            "video",
            "media",
            "player",
            "obs",
            "kdenlive",
            "audacity",
            "podcast",
            "stream",
            "youtube",
        ),
    ),
    (
        "Graphics",
        (
            "blender",
            "gimp",
            "inkscape",
            "krita",
            "darktable",
            "figma",
            "photo",
            "image",
            "drawing",
            "vector",
            "paint",
            "3d",
            "cad",
            "design",
        ),
    ),
    (
        "Game",
        (
            "steam",
            "lutris",
            "heroic",
            "minecraft",
            "game",
            "gaming",
            "emulator",
            "retroarch",
            "chess",
        ),
    ),
    (
        "Education",
        ("anki", "flashcard", "study", "learn", "education", "language", "quiz"),
    ),
    (
        "Science",
        ("math", "matlab", "octave", "rstudio", "science", "chemistry", "physics", "astronomy"),
    ),
    (
        "System",
        ("monitor", "backup", "disk", "partition", "terminal", "package", "system", "virtualbox", "vmware"),
    ),
]


def infer_menu_category(
    name: str,
    summary: str = "",
    existing_categories: str = "",
    requested: str = "Auto (Recommended)",
) -> str:
    """Returns a guaranteed valid XDG Main Category for the Fedora/KDE application menu."""
    if requested and requested in XDG_MAIN_CATEGORIES:
        return requested

    # 1. If the upstream .desktop already has a valid Main Category, keep it
    if existing_categories:
        parts = [p.strip() for p in existing_categories.split(";") if p.strip()]
        for part in parts:
            if part in XDG_MAIN_CATEGORIES:
                return part

    # 2. Infer from name + summary + existing additional categories (e.g. TextEditor + "notes")
    haystack = f"{name} {summary} {existing_categories}".lower()
    for category, keywords in _CATEGORY_KEYWORDS:
        if any(kw in haystack for kw in keywords):
            return category

    return "Utility"


def normalize_categories_line(existing_categories: str, main_category: str) -> str:
    """Ensures `main_category` is present as a Main Category while preserving additional tags."""
    existing = [p.strip() for p in existing_categories.split(";") if p.strip()]
    # Keep additional (sub) categories, put chosen main_category first, avoid duplicate Main Categories
    sub_cats = [c for c in existing if c not in XDG_MAIN_CATEGORIES]
    ordered = [main_category] + [c for c in sub_cats if c != main_category]
    return ";".join(ordered) + ";"


def _search_desktop_dirs() -> list[Path]:
    home = Path.home()
    return [
        home / ".local/share/applications",
        Path("/var/lib/snapd/desktop/applications"),
        Path("/usr/share/applications"),
        home / ".local/share/flatpak/exports/share/applications",
        Path("/var/lib/flatpak/exports/share/applications"),
    ]


def find_existing_desktop_file(
    slug: str,
    package_id: str = "",
    kind: str = "",
    extra_dirs: Optional[list[Path]] = None,
) -> Optional[Path]:
    """Locates an installed .desktop file across user, Snap, Flatpak, and system directories."""
    dirs = extra_dirs if extra_dirs is not None else _search_desktop_dirs()
    candidates_exact: list[str] = []
    if kind == "snap" and package_id:
        candidates_exact.append(f"{package_id}_{package_id}.desktop")
        candidates_exact.append(f"{package_id}.desktop")
    if package_id:
        candidates_exact.append(f"{package_id}.desktop")
    if slug:
        candidates_exact.append(f"{slug}.desktop")
        candidates_exact.append(f"faf-{slug}.desktop")

    # Pass 1: exact matches (prefer Snap dir first for snap packages so we grab canonical Exec/Icon)
    ordered_dirs = list(dirs)
    if kind == "snap":
        snap_dir = Path("/var/lib/snapd/desktop/applications")
        if snap_dir in ordered_dirs:
            ordered_dirs.remove(snap_dir)
            ordered_dirs.insert(0, snap_dir)

    for d in ordered_dirs:
        if not d.is_dir():
            continue
        for fname in candidates_exact:
            p = d / fname
            if p.is_file():
                return p

    # Pass 2: fuzzy prefix/contains match for slug or package_id
    tokens = [t.lower() for t in (package_id, slug) if t and len(t) >= 3]
    for d in ordered_dirs:
        if not d.is_dir():
            continue
        try:
            for p in sorted(d.glob("*.desktop")):
                low = p.stem.lower()
                if any(tok == low or low.startswith(tok + "_") or low.startswith(tok + "-") or low.endswith("." + tok) for tok in tokens):
                    return p
        except OSError:
            continue

    return None


def parse_desktop_file(path: Path) -> dict[str, str]:
    """Reads key=value entries from the [Desktop Entry] section of a .desktop file."""
    data: dict[str, str] = {}
    in_entry = False
    try:
        for raw_line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                in_entry = line == "[Desktop Entry]"
                continue
            if in_entry and "=" in line:
                k, v = line.split("=", 1)
                data[k.strip()] = v.strip()
    except OSError:
        pass
    return data


def is_in_fedora_menu(desktop_path: Optional[Path]) -> tuple[bool, str]:
    """Checks whether a .desktop file is currently visible to the running Fedora/KDE session."""
    if not desktop_path or not desktop_path.is_file():
        return False, ""

    fields = parse_desktop_file(desktop_path)
    if fields.get("NoDisplay", "").lower() == "true" or fields.get("Hidden", "").lower() == "true":
        return False, ""

    # Check if the directory is actually in XDG_DATA_DIRS or ~/.local/share/applications
    parent = desktop_path.parent.resolve()
    user_apps = (Path.home() / ".local/share/applications").resolve()
    sys_apps = Path("/usr/share/applications").resolve()

    xdg_dirs = [Path(p) / "applications" for p in os.environ.get("XDG_DATA_DIRS", "/usr/local/share:/usr/share").split(":") if p]
    visible_dirs = {user_apps, sys_apps} | {d.resolve() for d in xdg_dirs if d.exists()}
    if parent not in visible_dirs:
        return False, ""

    # Also verify it has a real Main Category (otherwise KDE Plasma hides or dumps in Lost & Found)
    cats = [c.strip() for c in fields.get("Categories", "").split(";") if c.strip()]
    main_cat = next((c for c in cats if c in XDG_MAIN_CATEGORIES), "")
    if not main_cat:
        return False, ""
    return True, main_cat


def refresh_fedora_menu_caches(on_log: Optional[LogCallback] = None) -> None:
    """Refreshes XDG desktop database, icon cache, and KDE Plasma 6 menu cache (kbuildsycoca6)."""
    user_apps = Path.home() / ".local/share/applications"
    user_icons = Path.home() / ".local/share/icons/hicolor"

    def _safe_run(cmd: list[str]) -> None:
        try:
            subprocess.run(cmd, capture_output=True, timeout=8, check=False)
        except Exception:
            pass

    if shutil.which("update-desktop-database") and user_apps.exists():
        _safe_run(["update-desktop-database", str(user_apps)])
    if shutil.which("gtk-update-icon-cache") and user_icons.exists():
        _safe_run(["gtk-update-icon-cache", "-f", "-t", str(user_icons)])

    # Critical for KDE Plasma 6 (Fedora KDE) so new menu items appear immediately without relogin
    for kbuild in ("kbuildsycoca6", "kbuildsycoca5"):
        if shutil.which(kbuild):
            _safe_run([kbuild])
            break

    if on_log:
        on_log("Refreshed Fedora/KDE application menu caches.")


def ensure_menu_entry(
    app_name: str,
    slug: str,
    requested_category: str = "Auto (Recommended)",
    kind: str = "",
    package_id: str = "",
    summary: str = "",
    exec_cmd: str = "",
    icon_name: str = "",
    source_desktop: Optional[Path] = None,
    user_apps_dir: Optional[Path] = None,
    on_log: Optional[LogCallback] = None,
    refresh_cache: bool = True,
) -> tuple[Path, str]:
    """
    Creates or updates a user-level .desktop entry in ~/.local/share/applications/
    with a guaranteed valid XDG Main Category so the app immediately appears in the Fedora menu.
    """
    apps_dir = user_apps_dir or (Path.home() / ".local/share/applications")
    apps_dir.mkdir(parents=True, exist_ok=True)

    upstream = source_desktop or find_existing_desktop_file(slug=slug, package_id=package_id, kind=kind)
    fields: dict[str, str] = parse_desktop_file(upstream) if upstream and upstream.is_file() else {}

    existing_cats = fields.get("Categories", "")
    resolved_cat = infer_menu_category(
        name=fields.get("Name") or app_name,
        summary=fields.get("Comment") or summary,
        existing_categories=existing_cats,
        requested=requested_category,
    )
    normalized_cats = normalize_categories_line(existing_cats, resolved_cat)

    # Determine Exec command
    final_exec = exec_cmd or fields.get("Exec", "")
    if not final_exec:
        if kind == "snap" and package_id:
            snap_bin = Path(f"/var/lib/snapd/snap/bin/{package_id}")
            final_exec = f"{snap_bin} %U" if snap_bin.exists() else f"snap run {package_id} %U"
        elif kind == "flatpak" and package_id:
            final_exec = f"flatpak run {package_id}"
        else:
            final_exec = f"{slug} %U"

    final_name = fields.get("Name") or app_name
    final_comment = fields.get("Comment") or summary or f"{final_name} application"
    final_icon = icon_name or fields.get("Icon") or "application-x-executable"
    wm_class = fields.get("StartupWMClass") or slug
    mime_type = fields.get("MimeType", "")

    # Preserve non-conflicting filename in ~/.local/share/applications/
    # If upstream is already inside apps_dir, update it in place; otherwise use upstream stem or faf-{slug}
    if upstream and upstream.parent.resolve() == apps_dir.resolve():
        dest = upstream
    elif upstream and upstream.stem:
        dest = apps_dir / f"{upstream.stem}.desktop"
    else:
        dest = apps_dir / f"{slugify(slug or app_name)}.desktop"

    lines = [
        "[Desktop Entry]",
        f"Name={final_name}",
        f"Comment={final_comment}",
        f"Exec={final_exec}",
        f"Icon={final_icon}",
        "Type=Application",
        f"Terminal={fields.get('Terminal', 'false')}",
        "StartupNotify=true",
        f"StartupWMClass={wm_class}",
        f"Categories={normalized_cats}",
    ]
    if mime_type:
        lines.append(f"MimeType={mime_type}")
    for extra_key in ("X-SnapInstanceName", "X-SnapAppName", "Keywords"):
        if extra_key in fields:
            lines.append(f"{extra_key}={fields[extra_key]}")

    dest.write_text("\n".join(lines) + "\n", encoding="utf-8")
    dest.chmod(0o644)

    if on_log:
        on_log(f"Added '{final_name}' to Fedora menu under '{resolved_cat}' ({dest})")

    if refresh_cache:
        refresh_fedora_menu_caches(on_log)
    return dest, resolved_cat


def remove_menu_entry(
    desktop_path: Path,
    on_log: Optional[LogCallback] = None,
    user_apps_dir: Optional[Path] = None,
    refresh_cache: bool = True,
) -> bool:
    """Removes a user-level .desktop entry from ~/.local/share/applications/."""
    user_apps = (user_apps_dir or (Path.home() / ".local/share/applications")).resolve()
    if desktop_path.is_file() and desktop_path.parent.resolve() == user_apps:
        desktop_path.unlink()
        if on_log:
            on_log(f"Removed menu entry {desktop_path}")
        if refresh_cache:
            refresh_fedora_menu_caches(on_log)
        return True
    return False
