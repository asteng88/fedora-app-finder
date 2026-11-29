from __future__ import annotations

import json
import re
import struct
import tarfile
import zipfile
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

from .models import ArchiveMetadata

HELPER_EXEC_NAMES = {
    "chrome-sandbox",
    "chrome_crashpad_handler",
    "crashpad_handler",
    "xdg-open",
    "xdg-mime",
    "nacl_helper",
    "nacl_helper_bootstrap",
    "libffmpeg.so",
    "rg",
    "ripgrep",
}


def slugify(name: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9]+", "-", name.strip().lower()).strip("-")
    return s or "linux-app"


def sanitize_rpm_version(raw: str) -> str:
    v = raw.strip().lstrip("vV")
    m = re.search(r"(\d+(?:\.\d+){1,3})", v)
    if m:
        return m.group(1)
    cleaned = re.sub(r"[^0-9A-Za-z._~]", ".", v).strip(".")
    return cleaned or "1.0.0"


_PLACEHOLDER_HOSTS = {"example.com", "www.example.com", "localhost", "127.0.0.1", "0.0.0.0"}


def _is_valid_public_url(url: str) -> bool:
    if not url or not isinstance(url, str):
        return False
    u = url.strip()
    if not u.startswith(("http://", "https://")) or "{{" in u or "*" in u:
        return False
    host = (urlparse(u).hostname or "").lower()
    if not host or host in _PLACEHOLDER_HOSTS or host.endswith(".local"):
        return False
    return True


def parse_github_repo_from_url(url: str) -> str:
    """Extracts 'owner/repo' from a GitHub URL (HTTPS, git+https, or shorthand)."""
    if not url or not isinstance(url, str):
        return ""
    raw = url.strip()
    if raw.startswith("git+"):
        raw = raw[4:]
    m = re.match(r"^https?://(?:www\.)?github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:/.*|#.*|\?.*)?$", raw)
    if m:
        owner, repo = m.group(1), m.group(2)
        if owner.lower() not in ("features", "topics", "orgs", "sponsors", "settings", "explore"):
            return f"{owner}/{repo}"
    return ""


def parse_app_update_yml(text: str) -> tuple[str, str]:
    """
    Parses an electron-updater `app-update.yml` file without external YAML deps.
    Returns (update_feed_url, github_repo).
    """
    fields: dict[str, str] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        fields[k.strip().lower()] = v.strip().strip("'\"")

    provider = fields.get("provider", "").lower()
    feed_url = ""
    github_repo = ""

    if provider == "github":
        owner = fields.get("owner", "")
        repo = fields.get("repo", "")
        if owner and repo:
            github_repo = f"{owner}/{repo}"
    elif fields.get("url") and _is_valid_public_url(fields["url"]):
        feed_url = fields["url"]

    return feed_url, github_repo


def _extract_pkg_json_urls(pkg: dict) -> tuple[str, str]:
    homepage = ""
    github_repo = ""
    raw_home = pkg.get("homepage")
    if isinstance(raw_home, str) and _is_valid_public_url(raw_home):
        homepage = raw_home.strip()
        gh = parse_github_repo_from_url(homepage)
        if gh:
            github_repo = gh

    repo_field = pkg.get("repository")
    repo_url = ""
    if isinstance(repo_field, str):
        repo_url = repo_field
    elif isinstance(repo_field, dict) and isinstance(repo_field.get("url"), str):
        repo_url = repo_field["url"]
    if repo_url:
        gh = parse_github_repo_from_url(repo_url)
        if gh:
            github_repo = gh
        if not homepage and _is_valid_public_url(repo_url):
            homepage = repo_url.strip()

    return homepage, github_repo


def _extract_product_json_urls(prod: dict) -> tuple[str, str]:
    homepage = ""
    update_feed = ""
    upd = prod.get("updateUrl")
    if isinstance(upd, str) and _is_valid_public_url(upd):
        update_feed = upd.strip()

    for key in ("downloadUrl", "homepageUrl", "releaseNotesUrl", "documentationUrl", "supportUrl"):
        val = prod.get(key)
        if isinstance(val, str) and _is_valid_public_url(val):
            parsed = urlparse(val)
            homepage = f"{parsed.scheme}://{parsed.netloc}"
            break

    # Fallback: scan string values for an official non-third-party homepage URL
    if not homepage:
        skip_hosts = {
            "github.com",
            "raw.githubusercontent.com",
            "avatars.githubusercontent.com",
            "nodejs.org",
            "open-vsx.org",
            "aka.ms",
            "gh.io",
            "portal.azure.com",
            "accounts.google.com",
            "login.microsoftonline.com",
            "one.google.com",
        }
        try:
            blob = json.dumps(prod)
            for u in re.findall(r"https?://[^\s\"'<>\\]+", blob):
                if not _is_valid_public_url(u):
                    continue
                parsed = urlparse(u)
                host = (parsed.hostname or "").lower()
                if host in skip_hosts or host.endswith((".vscode-cdn.net", ".vsassets.io", ".githubusercontent.com")):
                    continue
                if any(tok in u.lower() for tok in ("/changelog", "/docs", "/download", "/support")):
                    homepage = f"{parsed.scheme}://{parsed.netloc}"
                    break
        except Exception:
            pass

    return homepage, update_feed


def inspect_installed_dir_metadata(install_dir: Path) -> dict[str, str]:
    """Quickly extracts online update hints (update_feed_url, github_repo, homepage_url) from an installed directory."""
    result: dict[str, str] = {"update_feed_url": "", "github_repo": "", "homepage_url": ""}
    if not install_dir.is_dir():
        return result

    for rel in ("resources/app-update.yml", "app-update.yml"):
        p = install_dir / rel
        if p.is_file():
            try:
                feed, gh = parse_app_update_yml(p.read_text(encoding="utf-8", errors="replace"))
                if feed:
                    result["update_feed_url"] = feed
                if gh:
                    result["github_repo"] = gh
                break
            except Exception:
                pass

    prod_path = install_dir / "resources/app/product.json"
    if prod_path.is_file():
        try:
            prod = json.loads(prod_path.read_text(encoding="utf-8", errors="replace"))
            home, feed = _extract_product_json_urls(prod)
            if home and not result["homepage_url"]:
                result["homepage_url"] = home
            if feed and not result["update_feed_url"]:
                result["update_feed_url"] = feed
        except Exception:
            pass

    pkg_path = install_dir / "resources/app/package.json"
    if pkg_path.is_file():
        try:
            pkg = json.loads(pkg_path.read_text(encoding="utf-8", errors="replace"))
            home, gh = _extract_pkg_json_urls(pkg)
            if home and not result["homepage_url"]:
                result["homepage_url"] = home
            if gh and not result["github_repo"]:
                result["github_repo"] = gh
        except Exception:
            pass

    asar_path = install_dir / "resources/app.asar"
    if asar_path.is_file() and (not result["homepage_url"] or not result["github_repo"]):
        try:
            raw = extract_asar_entry(asar_path, "package.json")
            pkg = json.loads(raw.decode("utf-8", errors="replace"))
            home, gh = _extract_pkg_json_urls(pkg)
            if home and not result["homepage_url"]:
                result["homepage_url"] = home
            if gh and not result["github_repo"]:
                result["github_repo"] = gh
        except Exception:
            pass

    return result


def _strip_archive_suffix(filename: str) -> str:
    lower = filename.lower()
    for ext in (".tar.gz", ".tar.xz", ".tar.bz2", ".tar.zst", ".tgz", ".txz", ".tbz2", ".zip"):
        if lower.endswith(ext):
            return filename[: -len(ext)]
    return Path(filename).stem


def _parse_asar_bytes(data: bytes) -> tuple[dict, int]:
    """Parses the ASAR header from the beginning of an app.asar stream."""
    if len(data) < 16:
        raise ValueError("Truncated ASAR header")
    _, header_size, _, json_len = struct.unpack("<IIII", data[:16])
    header_json = data[16 : 16 + json_len].decode("utf-8")
    return json.loads(header_json), 8 + header_size


def extract_asar_entry(asar_path: Path, entry_path: str) -> bytes:
    """Extracts a single file entry (e.g. 'icon.png' or 'package.json') from an .asar archive."""
    with asar_path.open("rb") as f:
        prefix = f.read(16)
        _, header_size, _, json_len = struct.unpack("<IIII", prefix)
        header = json.loads(f.read(json_len).decode("utf-8"))
        base_offset = 8 + header_size

        node = header
        for part in [p for p in entry_path.split("/") if p]:
            node = node["files"][part]
        f.seek(base_offset + int(node["offset"]))
        return f.read(int(node["size"]))


def _detect_top_dir(paths: list[str]) -> Optional[str]:
    roots: set[str] = set()
    for p in paths:
        clean = p.lstrip("./")
        if not clean:
            continue
        first = clean.split("/", 1)[0]
        roots.add(first)
        if len(roots) > 1:
            return None
    if len(roots) == 1:
        root = next(iter(roots))
        # Confirm it's a directory prefix (there exist nested items)
        if any(p.lstrip("./").startswith(root + "/") for p in paths):
            return root
    return None


def _rel_without_top(path: str, top_dir: Optional[str]) -> str:
    clean = path.lstrip("./").rstrip("/")
    if top_dir and clean.startswith(top_dir + "/"):
        return clean[len(top_dir) + 1 :]
    return clean


def inspect_archive(archive_path: Path) -> ArchiveMetadata:
    """Inspects a Linux tarball or zip to detect executables, version, icons, and Electron sandbox."""
    lower = archive_path.name.lower()
    if lower.endswith(".zip"):
        return _inspect_zip(archive_path)
    return _inspect_tar(archive_path)


def _inspect_tar(archive_path: Path) -> ArchiveMetadata:
    members: list[tarfile.TarInfo] = []
    with tarfile.open(archive_path, "r:*") as tf:
        members = tf.getmembers()
        raw_paths = [m.name for m in members]
        top_dir = _detect_top_dir(raw_paths)

        def read_member(rel_target: str) -> Optional[bytes]:
            for m in members:
                if m.isfile() and _rel_without_top(m.name, top_dir) == rel_target:
                    f = tf.extractfile(m)
                    return f.read() if f else None
            return None

        def read_asar_meta(rel_target: str) -> tuple[Optional[dict], Optional[str]]:
            for m in members:
                if m.isfile() and _rel_without_top(m.name, top_dir) == rel_target:
                    f = tf.extractfile(m)
                    if not f:
                        return None, None
                    prefix = f.read(16)
                    if len(prefix) < 16:
                        return None, None
                    _, header_size, _, json_len = struct.unpack("<IIII", prefix)
                    header = json.loads(f.read(json_len).decode("utf-8"))
                    base_offset = 8 + header_size
                    pkg_json = None
                    icon_entry = None
                    files = header.get("files", {})
                    if "package.json" in files and "offset" in files["package.json"]:
                        info = files["package.json"]
                        f.seek(base_offset + int(info["offset"]))
                        try:
                            pkg_json = json.loads(f.read(int(info["size"])).decode("utf-8"))
                        except Exception:
                            pkg_json = None
                    for candidate in ("icon.png", "assets/icon.png", "resources/icon.png"):
                        node = header
                        ok = True
                        for part in candidate.split("/"):
                            if isinstance(node, dict) and "files" in node and part in node["files"]:
                                node = node["files"][part]
                            else:
                                ok = False
                                break
                        if ok and "offset" in node:
                            icon_entry = candidate
                            break
                    return pkg_json, icon_entry
            return None, None

        entries = [
            (_rel_without_top(m.name, top_dir), m.isfile(), bool(m.mode & 0o111), m.size)
            for m in members
            if _rel_without_top(m.name, top_dir)
        ]
        return _analyze_entries(archive_path, top_dir, entries, read_member, read_asar_meta)


def _inspect_zip(archive_path: Path) -> ArchiveMetadata:
    with zipfile.ZipFile(archive_path, "r") as zf:
        infos = zf.infolist()
        raw_paths = [i.filename for i in infos]
        top_dir = _detect_top_dir(raw_paths)

        def read_member(rel_target: str) -> Optional[bytes]:
            for info in infos:
                if not info.is_dir() and _rel_without_top(info.filename, top_dir) == rel_target:
                    return zf.read(info.filename)
            return None

        def read_asar_meta(rel_target: str) -> tuple[Optional[dict], Optional[str]]:
            raw = read_member(rel_target)
            if not raw:
                return None, None
            try:
                header, base_offset = _parse_asar_bytes(raw)
            except Exception:
                return None, None
            pkg_json = None
            icon_entry = None
            files = header.get("files", {})
            if "package.json" in files and "offset" in files["package.json"]:
                info = files["package.json"]
                off = base_offset + int(info["offset"])
                try:
                    pkg_json = json.loads(raw[off : off + int(info["size"])].decode("utf-8"))
                except Exception:
                    pkg_json = None
            if "icon.png" in files and "offset" in files["icon.png"]:
                icon_entry = "icon.png"
            return pkg_json, icon_entry

        entries = []
        for info in infos:
            rel = _rel_without_top(info.filename, top_dir)
            if not rel:
                continue
            unix_mode = (info.external_attr >> 16) & 0o777
            is_exec = bool(unix_mode & 0o111)
            entries.append((rel, not info.is_dir(), is_exec, info.file_size))
        return _analyze_entries(archive_path, top_dir, entries, read_member, read_asar_meta)


def _analyze_entries(
    archive_path: Path,
    top_dir: Optional[str],
    entries: list[tuple[str, bool, bool, int]],
    read_member,
    read_asar_meta,
) -> ArchiveMetadata:
    default_name = _strip_archive_suffix(archive_path.name)
    # Clean common trailing platform/arch/version suffixes from filename for a friendly default app name
    friendly_default = re.sub(
        r"(?:[-_. ]+(?:linux|fedora|gnu|x86_64|amd64|x64|arm64|aarch64|v?\d+\.\d+(?:\.\d+)*))+$",
        "",
        default_name,
        flags=re.IGNORECASE,
    ).strip(" -_.") or default_name

    app_name = friendly_default
    version = ""
    summary = f"{app_name} Linux application"
    url_scheme: Optional[str] = None
    desktop_name: Optional[str] = None
    icon_relpath: Optional[str] = None
    asar_relpath: Optional[str] = None
    asar_icon_entry: Optional[str] = None
    chrome_sandbox_relpath: Optional[str] = None
    homepage_url = ""
    github_repo = ""
    update_feed_url = ""

    # Check filename for version fallback
    m_ver = re.search(r"(\d+\.\d+(?:\.\d+)?)", archive_path.name)
    if m_ver:
        version = m_ver.group(1)

    rel_files = {rel for rel, is_file, _, _ in entries if is_file}

    # 1. Detect Electron chrome-sandbox & app-update.yml
    for candidate in ("chrome-sandbox", "bin/chrome-sandbox"):
        if candidate in rel_files:
            chrome_sandbox_relpath = candidate
            break

    for upd_candidate in ("resources/app-update.yml", "app-update.yml"):
        if upd_candidate in rel_files:
            raw = read_member(upd_candidate)
            if raw:
                try:
                    feed, gh = parse_app_update_yml(raw.decode("utf-8", errors="replace"))
                    if feed:
                        update_feed_url = feed
                    if gh:
                        github_repo = gh
                except Exception:
                    pass
            break

    # 2. Check VS Code / Electron product.json & package.json
    if "resources/app/product.json" in rel_files:
        raw = read_member("resources/app/product.json")
        if raw:
            try:
                prod = json.loads(raw.decode("utf-8"))
                app_name = prod.get("nameLong") or prod.get("nameShort") or app_name
                if prod.get("ideVersion"):
                    version = str(prod["ideVersion"])
                elif prod.get("version"):
                    version = str(prod["version"])
                if prod.get("urlProtocol"):
                    url_scheme = str(prod["urlProtocol"])
                if prod.get("applicationName"):
                    desktop_name = str(prod["applicationName"])
                p_home, p_feed = _extract_product_json_urls(prod)
                if p_home and not homepage_url:
                    homepage_url = p_home
                if p_feed and not update_feed_url:
                    update_feed_url = p_feed
            except Exception:
                pass

    if "resources/app/package.json" in rel_files:
        raw = read_member("resources/app/package.json")
        if raw:
            try:
                pkg = json.loads(raw.decode("utf-8"))
                if not version and pkg.get("version"):
                    version = str(pkg["version"])
                if pkg.get("description"):
                    summary = str(pkg["description"])
                if pkg.get("desktopName"):
                    desktop_name = str(pkg["desktopName"]).removesuffix(".desktop")
                p_home, p_gh = _extract_pkg_json_urls(pkg)
                if p_home and not homepage_url:
                    homepage_url = p_home
                if p_gh and not github_repo:
                    github_repo = p_gh
            except Exception:
                pass

    # 3. Check Electron resources/app.asar
    if "resources/app.asar" in rel_files:
        asar_relpath = "resources/app.asar"
        pkg_json, icon_entry = read_asar_meta("resources/app.asar")
        if pkg_json:
            app_name = pkg_json.get("productName") or pkg_json.get("name") or app_name
            if pkg_json.get("version"):
                version = str(pkg_json["version"])
            if pkg_json.get("description"):
                summary = str(pkg_json["description"])
            if not url_scheme and pkg_json.get("name"):
                url_scheme = slugify(str(pkg_json["name"]))
            p_home, p_gh = _extract_pkg_json_urls(pkg_json)
            if p_home and not homepage_url:
                homepage_url = p_home
            if p_gh and not github_repo:
                github_repo = p_gh
        if icon_entry:
            asar_icon_entry = icon_entry

    # 4. Find icon file directly in archive
    icon_candidates: list[tuple[int, str]] = []
    for rel, is_file, _, size in entries:
        if not is_file:
            continue
        low = rel.lower()
        if not low.endswith((".png", ".svg")) or "node_modules/" in low:
            continue
        score = 0
        if "resources/linux/" in low:
            score += 90
        if low.endswith(".svg"):
            score += 50
        if "icon" in Path(low).name or "logo" in Path(low).name or "code.png" in low:
            score += 40
        if rel.count("/") <= 2:
            score += 20
        if size > 4096:
            score += 10
        icon_candidates.append((score, rel))
    if icon_candidates:
        icon_candidates.sort(key=lambda x: x[0], reverse=True)
        icon_relpath = icon_candidates[0][1]

    # 5. Find candidate executables (top-level or bin/)
    slug = slugify(desktop_name or app_name)
    exec_candidates: list[tuple[int, str]] = []
    cli_candidates: list[tuple[int, str]] = []

    for rel, is_file, is_exec, size in entries:
        if not is_file:
            continue
        depth = rel.count("/")
        fname = Path(rel).name
        low = fname.lower()
        if low in HELPER_EXEC_NAMES or low.endswith((".so", ".node", ".pak", ".dat", ".bin", ".json", ".txt", ".html", ".md", ".yml", ".yaml", ".asar", ".png", ".svg", ".icns", ".ico", ".js", ".css", ".map")):
            continue
        if ".so." in low:
            continue

        # Detect bin/<cli> wrapper
        if depth == 1 and rel.startswith("bin/") and (is_exec or size < 100_000):
            score = 50
            if slug in low or low in slug:
                score += 40
            cli_candidates.append((score, rel))

        if depth <= 1 and (is_exec or (depth == 0 and "." not in fname and size > 100_000)):
            score = 0
            if depth == 0:
                score += 40
            if low == slug:
                score += 80
            elif slug.replace("-", "") in low.replace("-", ""):
                score += 50
            if is_exec:
                score += 20
            if size > 1_000_000:
                score += 25  # Main Electron/compiled binary
            exec_candidates.append((score, rel))

    exec_candidates.sort(key=lambda x: x[0], reverse=True)
    cli_candidates.sort(key=lambda x: x[0], reverse=True)

    main_exec = exec_candidates[0][1] if exec_candidates else (cli_candidates[0][1] if cli_candidates else None)
    cli_exec = cli_candidates[0][1] if cli_candidates else None
    all_execs = [p for _, p in exec_candidates] + [p for _, p in cli_candidates if p not in [e for _, e in exec_candidates]]

    return ArchiveMetadata(
        app_name=app_name,
        slug=slug,
        version=sanitize_rpm_version(version or "1.0.0"),
        summary=summary,
        top_dir=top_dir,
        main_executable=main_exec,
        cli_executable=cli_exec,
        icon_relpath=icon_relpath,
        asar_relpath=asar_relpath,
        asar_icon_entry=asar_icon_entry,
        has_chrome_sandbox=chrome_sandbox_relpath is not None,
        chrome_sandbox_relpath=chrome_sandbox_relpath,
        url_scheme=url_scheme,
        desktop_name=desktop_name or slug,
        all_executables=all_execs,
        homepage_url=homepage_url,
        github_repo=github_repo,
        update_feed_url=update_feed_url,
    )
