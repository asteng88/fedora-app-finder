from __future__ import annotations

import platform
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Callable, Iterable, Optional
from urllib.parse import parse_qs, quote, unquote, urljoin, urlparse

import requests
from bs4 import BeautifulSoup

from .models import ArtifactKind, SearchResult, SourceType

USER_AGENT = "FedoraAppFinder/1.1 (+https://fedoraproject.org; Linux)"
HTTP_TIMEOUT = 12


def host_arch() -> str:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    return m


def deb_arch_for_host() -> str:
    arch = host_arch()
    if arch == "x86_64":
        return "amd64"
    if arch == "aarch64":
        return "arm64"
    return arch


def _arch_aliases(arch: str) -> tuple[str, ...]:
    if arch == "x86_64":
        return ("x86_64", "amd64", "x64", "linux64", "64bit", "64-bit")
    if arch == "aarch64":
        return ("aarch64", "arm64")
    return (arch,)


def _wrong_arch_tokens(arch: str) -> tuple[str, ...]:
    if arch == "x86_64":
        return ("aarch64", "arm64", "armv7", "armhf", "ppc64", "s390x", "riscv", "i386", "i686", "386")
    if arch == "aarch64":
        return ("x86_64", "amd64", "x64", "i386", "i686", "ppc64", "s390x", "riscv")
    return ()


def classify_filename(name: str) -> Optional[ArtifactKind]:
    lower = name.lower()
    # Ignore checksums / signatures / Windows & macOS installers
    if any(
        lower.endswith(ext)
        for ext in (
            ".sha256",
            ".sha512",
            ".md5",
            ".sig",
            ".asc",
            ".zsync",
            ".part",
            ".crdownload",
            ".tmp",
            ".exe",
            ".msi",
            ".dmg",
            ".pkg",
        )
    ):
        return None
    if lower.endswith(".rpm"):
        return ArtifactKind.RPM
    if lower.endswith(".deb"):
        return ArtifactKind.DEB
    if lower.endswith(".appimage"):
        return ArtifactKind.APPIMAGE
    if lower.endswith(".flatpakref"):
        return ArtifactKind.FLATPAKREF
    if any(lower.endswith(ext) for ext in (".tar.gz", ".tgz", ".tar.xz", ".txz", ".tar.bz2", ".tbz2", ".tar.zst", ".zip")):
        return ArtifactKind.ARCHIVE
    if any(lower.endswith(ext) for ext in (".sh", ".run", ".bin")):
        return ArtifactKind.SHELL_INSTALLER
    return None


def _is_linux_asset_name(name: str, arch: str) -> bool:
    lower = name.lower()
    kind = classify_filename(lower)
    if kind is None:
        return False
    non_linux = (
        "windows",
        "win32",
        "win64",
        "mingw",
        "msvc",
        "macos",
        "darwin",
        "osx",
        "apple",
        "android",
        "ios",
        "freebsd",
        "openbsd",
        "netbsd",
    )
    if any(tok in lower for tok in non_linux):
        return False
    if any(tok in lower for tok in _wrong_arch_tokens(arch)):
        return False
    if kind in (ArtifactKind.RPM, ArtifactKind.DEB, ArtifactKind.APPIMAGE, ArtifactKind.FLATPAKREF):
        return True
    # For archives / scripts, require linux/distro hint or matching arch token and exclude source tarballs
    if any(src in lower for src in ("-src.", "_src.", "source", "sources")):
        return False
    linux_hints = ("linux", "fedora", "ubuntu", "debian", "rhel", "centos", "gnu") + _arch_aliases(arch)
    return any(tok in lower for tok in linux_hints)


def _asset_rank(
    kind: ArtifactKind,
    filename: str,
    arch: str,
    prefer_kind: Optional[ArtifactKind] = None,
) -> int:
    lower = filename.lower()
    base = {
        ArtifactKind.RPM: 100,
        ArtifactKind.APPIMAGE: 85,
        ArtifactKind.FLATPAKREF: 80,
        ArtifactKind.DEB: 75,
        ArtifactKind.ARCHIVE: 60,
        ArtifactKind.SHELL_INSTALLER: 40,
    }.get(kind, 10)
    if prefer_kind is not None:
        if kind == prefer_kind:
            base += 40
        elif prefer_kind in (ArtifactKind.ARCHIVE, ArtifactKind.DEB, ArtifactKind.RPM) and kind in (
            ArtifactKind.RPM,
            ArtifactKind.ARCHIVE,
            ArtifactKind.DEB,
        ):
            base += 20
    if any(tok in lower for tok in _arch_aliases(arch)):
        base += 15
    if "fedora" in lower:
        base += 15
    if "ubuntu" in lower or "debian" in lower:
        base += 8
    if "linux" in lower:
        base += 10
    if "musl" in lower:
        base -= 5
    return base


def extract_version_from_text(text: str) -> str:
    """Extracts a dotted version string (e.g. '2.37.0') from a filename, URL, or header."""
    if not text:
        return ""
    # Strip common arch tokens and Fedora/distro tags so digits inside them aren't confused for versions
    cleaned = re.sub(r"(?:x86_64|amd64|arm64|aarch64|fc\d+|el\d+|win64|win32|64bit|32bit)", " ", text, flags=re.IGNORECASE)
    m = re.search(r"(?:^|[^0-9A-Za-z])v?(\d+\.\d+(?:\.\d+){0,2})(?:$|[^0-9])", cleaned)
    if m:
        return m.group(1)
    return ""


def _matches_query(text: str, query: str) -> bool:
    q = query.strip().lower()
    if not q:
        return True
    hay = text.lower()
    tokens = [t for t in re.split(r"[\s_\-]+", q) if t]
    return all(tok in hay for tok in tokens)


class DownloadsSearcher:
    """Searches the local Downloads folder for installable Linux files (RPM, DEB, AppImage, archives)."""

    def __init__(self, downloads_dir: Optional[Path] = None) -> None:
        self.downloads_dir = downloads_dir or (Path.home() / "Downloads")

    def search(self, query: str) -> list[SearchResult]:
        if not self.downloads_dir.exists() or not self.downloads_dir.is_dir():
            return []

        results: list[SearchResult] = []
        candidates: list[Path] = []
        try:
            for item in self.downloads_dir.iterdir():
                if item.name.startswith("."):
                    continue
                if item.is_file():
                    candidates.append(item)
                elif item.is_dir():
                    try:
                        for sub in item.iterdir():
                            if sub.is_file() and not sub.name.startswith("."):
                                candidates.append(sub)
                    except PermissionError:
                        continue
        except PermissionError:
            return []

        for path in sorted(candidates, key=lambda p: p.stat().st_mtime, reverse=True):
            kind = classify_filename(path.name)
            if kind is None:
                continue
            rel = str(path.relative_to(self.downloads_dir))
            if not _matches_query(rel, query):
                continue
            try:
                size = path.stat().st_size
            except OSError:
                size = None
            summary = f"Local {kind.value.upper()} file in {path.parent}"
            if kind == ArtifactKind.DEB:
                summary = f"Ubuntu/Debian .deb in {path.parent} (can be converted to a native Fedora RPM)"
            results.append(
                SearchResult(
                    name=path.name,
                    source=SourceType.DOWNLOADS,
                    kind=kind,
                    summary=summary,
                    arch=host_arch(),
                    size_bytes=size,
                    local_path=path,
                )
            )
        return results


class DnfSearcher:
    """Searches configured Fedora DNF repositories."""

    def search(self, query: str, limit: int = 25) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        cmd = ["dnf", "search", "--quiet", q]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
            if proc.returncode != 0 and not proc.stdout.strip():
                proc = subprocess.run(["dnf", "search", "--quiet", "--cacheonly", q], capture_output=True, text=True, timeout=15)
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

        results: list[SearchResult] = []
        seen: set[str] = set()
        arch = host_arch()

        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            if not line or line.startswith(("Matched fields:", "Updating", "Last metadata", "Repositories", "=")):
                continue
            if "\t" in line:
                left, summary = line.split("\t", 1)
            elif " : " in line:
                left, summary = line.split(" : ", 1)
            else:
                continue

            left = left.strip()
            summary = summary.strip()
            if "." in left:
                pkg_name, pkg_arch = left.rsplit(".", 1)
            else:
                pkg_name, pkg_arch = left, ""

            if pkg_arch not in ("", "noarch", arch):
                continue
            if pkg_name in seen:
                continue
            seen.add(pkg_name)

            results.append(
                SearchResult(
                    name=pkg_name,
                    source=SourceType.DNF,
                    kind=ArtifactKind.DNF_PACKAGE,
                    summary=summary,
                    arch=pkg_arch or arch,
                    package_id=pkg_name,
                )
            )
            if len(results) >= limit:
                break

        return results


class FlathubSearcher:
    """Searches Flathub API v2 with fallback to local `flatpak search`."""

    def search(self, query: str, limit: int = 15) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        results = self._search_api(q, limit)
        if results is not None:
            return results
        return self._search_cli(q, limit)

    def _search_api(self, query: str, limit: int) -> Optional[list[SearchResult]]:
        try:
            resp = requests.post(
                "https://flathub.org/api/v2/search",
                json={"query": query, "filters": []},
                headers={"User-Agent": USER_AGENT},
                timeout=HTTP_TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            return None

        hits = data.get("hits", []) if isinstance(data, dict) else []
        arch = host_arch()
        results: list[SearchResult] = []
        for hit in hits[:limit]:
            arches = hit.get("arches") or []
            if arches and arch not in arches:
                continue
            app_id = hit.get("app_id", "")
            if not app_id:
                continue
            results.append(
                SearchResult(
                    name=hit.get("name") or app_id,
                    source=SourceType.FLATHUB,
                    kind=ArtifactKind.FLATPAK,
                    summary=hit.get("summary") or "",
                    arch=arch,
                    package_id=app_id,
                    homepage_url=f"https://flathub.org/apps/{app_id}",
                    extra={"verified": bool(hit.get("verification_verified"))},
                )
            )
        return results

    def _search_cli(self, query: str, limit: int) -> list[SearchResult]:
        try:
            proc = subprocess.run(
                ["flatpak", "search", "--columns=name,description,application,version,remotes", query],
                capture_output=True,
                text=True,
                timeout=15,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            return []

        results: list[SearchResult] = []
        for line in proc.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            name, desc, app_id = parts[0].strip(), parts[1].strip(), parts[2].strip()
            version = parts[3].strip() if len(parts) > 3 else ""
            remote = parts[4].strip() if len(parts) > 4 else "flathub"
            if not app_id or app_id.lower() == "application id":
                continue
            results.append(
                SearchResult(
                    name=name or app_id,
                    source=SourceType.FLATHUB,
                    kind=ArtifactKind.FLATPAK,
                    summary=desc,
                    version=version,
                    arch=host_arch(),
                    package_id=app_id,
                    extra={"remote": remote},
                )
            )
            if len(results) >= limit:
                break
        return results


class CoprSearcher:
    """Searches Fedora COPR repositories via COPR API v3."""

    def search(self, query: str, limit: int = 12) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        try:
            resp = requests.get(
                "https://copr.fedorainfracloud.org/api_3/project/search",
                params={"query": q, "limit": limit},
                headers={"User-Agent": USER_AGENT},
                timeout=HTTP_TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            return []

        items = data.get("items", []) if isinstance(data, dict) else []
        arch = host_arch()
        results: list[SearchResult] = []
        for item in items:
            full_name = item.get("full_name")
            if not full_name:
                continue
            chroots = item.get("chroot_repos") or {}
            fedora_chroots = sorted(k for k in chroots.keys() if k.startswith("fedora-") and arch in k)
            if not fedora_chroots:
                continue
            desc = (
                (item.get("description") or "").strip().splitlines()[0]
                if item.get("description")
                else f"Fedora COPR repo ({fedora_chroots[-1]})"
            )
            results.append(
                SearchResult(
                    name=full_name,
                    source=SourceType.COPR,
                    kind=ArtifactKind.COPR_REPO,
                    summary=desc,
                    arch=arch,
                    package_id=full_name,
                    homepage_url=f"https://copr.fedorainfracloud.org/coprs/{full_name}/",
                    extra={"chroots": fedora_chroots, "project_name": item.get("name", "")},
                )
            )
        return results


class SnapcraftSearcher:
    """Searches Ubuntu's Snap Store (api.snapcraft.io) for Linux apps like UpNote."""

    def search(self, query: str, limit: int = 12) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        snap_arch = deb_arch_for_host()
        try:
            resp = requests.get(
                "https://api.snapcraft.io/v2/snaps/find",
                params={
                    "q": q,
                    "fields": "title,summary,version,publisher,website,confinement,download",
                },
                headers={
                    "User-Agent": USER_AGENT,
                    "Snap-Device-Series": "16",
                    "Snap-Device-Architecture": snap_arch,
                },
                timeout=HTTP_TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            return []

        items = data.get("results", []) if isinstance(data, dict) else []
        results: list[SearchResult] = []
        for item in items[:limit]:
            snap_name = item.get("name") or ""
            snap_info = item.get("snap") or {}
            rev = item.get("revision") or {}
            if not snap_name:
                continue
            title = snap_info.get("title") or snap_name
            summary = snap_info.get("summary") or ""
            version = rev.get("version") or snap_info.get("version") or ""
            confinement = rev.get("confinement") or snap_info.get("confinement") or "strict"
            size = (rev.get("download") or {}).get("size")
            pub = (snap_info.get("publisher") or {}).get("display-name") or ""
            if pub:
                summary = f"{summary} (Publisher: {pub})" if summary else f"Published by {pub}"
            results.append(
                SearchResult(
                    name=f"{title} ({snap_name})" if title.lower() != snap_name.lower() else title,
                    source=SourceType.SNAP,
                    kind=ArtifactKind.SNAP,
                    summary=summary,
                    version=str(version),
                    arch=host_arch(),
                    size_bytes=size if isinstance(size, int) else None,
                    package_id=snap_name,
                    homepage_url=snap_info.get("website") or f"https://snapcraft.io/{snap_name}",
                    extra={"confinement": confinement, "publisher": pub},
                )
            )
        return results


class UbuntuPackagesSearcher:
    """Searches official Ubuntu package repositories (packages.ubuntu.com) for .deb packages."""

    def search(self, query: str, suite: str = "noble", limit: int = 12) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        try:
            resp = requests.get(
                "https://packages.ubuntu.com/search",
                params={"keywords": q, "searchon": "names", "suite": suite, "section": "all"},
                headers={"User-Agent": USER_AGENT},
                timeout=HTTP_TIMEOUT,
            )
            resp.raise_for_status()
        except Exception:
            return []

        soup = BeautifulSoup(resp.text, "html.parser")
        results: list[SearchResult] = []
        target_arch = deb_arch_for_host()

        for h3 in soup.select("#psearchres h3"):
            pkg_name = h3.get_text(" ", strip=True).replace("Package ", "").strip()
            ul = h3.find_next_sibling("ul")
            if not pkg_name or not ul:
                continue
            li = ul.find("li")
            if not li:
                continue
            a = li.find("a", href=True)
            if not a:
                continue
            pkg_url = urljoin("https://packages.ubuntu.com/", a["href"])
            li_text = li.get_text(" ", strip=True)
            # Extract summary & version best-effort
            m_ver = re.search(r"([0-9][0-9A-Za-z.+~:_-]+)\s*:", li_text)
            version = m_ver.group(1) if m_ver else ""
            # Check arch availability if listed in brackets e.g. [amd64, arm64]
            m_arch = re.search(r"\[([^\]]+)\]", li_text)
            arches = m_arch.group(1) if m_arch else ""
            if arches and target_arch not in arches and "all" not in arches:
                continue

            results.append(
                SearchResult(
                    name=pkg_name,
                    source=SourceType.UBUNTU,
                    kind=ArtifactKind.UBUNTU_PACKAGE,
                    summary=li_text[:180],
                    version=version,
                    arch=target_arch,
                    package_id=pkg_name,
                    homepage_url=pkg_url,
                    extra={"suite": suite, "arches": arches},
                )
            )
            if len(results) >= limit:
                break

        return results


def resolve_ubuntu_deb_url(package_page_url: str) -> str:
    """Resolves a packages.ubuntu.com package page to a direct .deb download URL."""
    target_arch = deb_arch_for_host()
    resp = requests.get(package_page_url, headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")

    download_page: Optional[str] = None
    for candidate_arch in (target_arch, "all"):
        for a in soup.find_all("a", href=True):
            href = a["href"]
            if f"/{candidate_arch}/" in href and href.endswith("/download"):
                download_page = urljoin(resp.url, href)
                break
        if download_page:
            break

    if not download_page:
        raise RuntimeError(f"Could not find an {target_arch}/all download link on {package_page_url}")

    dresp = requests.get(download_page, headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
    dresp.raise_for_status()
    dsoup = BeautifulSoup(dresp.text, "html.parser")

    # Prefer official archive.ubuntu.com / security.ubuntu.com mirrors
    deb_links: list[str] = []
    for a in dsoup.find_all("a", href=True):
        href = a["href"].strip()
        if href.startswith(("http://", "https://")) and href.lower().endswith(".deb"):
            deb_links.append(href)

    for preferred in ("archive.ubuntu.com", "security.ubuntu.com", "mirrors.kernel.org"):
        for link in deb_links:
            if preferred in link:
                return link
    if deb_links:
        return deb_links[0]
    raise RuntimeError(f"No direct .deb mirror URL found on {download_page}")


class AurSearcher:
    """Searches Arch Linux AUR RPC v5 — great for finding upstream Linux AppImage/.deb/.tar.gz URLs."""

    def search(self, query: str, limit: int = 12) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        try:
            resp = requests.get(
                f"https://aur.archlinux.org/rpc/v5/search/{quote(q)}",
                headers={"User-Agent": USER_AGENT},
                timeout=HTTP_TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()
        except Exception:
            return []

        items = data.get("results", []) if isinstance(data, dict) else []
        # Prioritize -bin and -appimage packages (they bundle prebuilt Linux binaries!), then popularity
        def sort_key(item: dict) -> tuple[int, float]:
            n = (item.get("Name") or "").lower()
            bonus = 2 if (n.endswith("-appimage") or n.endswith("-bin")) else (1 if "bin" in n or "appimage" in n else 0)
            return (bonus, float(item.get("Popularity") or 0.0))

        items.sort(key=sort_key, reverse=True)
        results: list[SearchResult] = []
        for item in items[:limit]:
            name = item.get("Name") or ""
            pkgbase = item.get("PackageBase") or name
            if not name:
                continue
            results.append(
                SearchResult(
                    name=name,
                    source=SourceType.AUR,
                    kind=ArtifactKind.AUR_PACKAGE,
                    summary=(item.get("Description") or "") + " — inspect AUR to pull upstream Linux download for Fedora",
                    version=str(item.get("Version") or ""),
                    arch=host_arch(),
                    package_id=pkgbase,
                    homepage_url=item.get("URL") or f"https://aur.archlinux.org/packages/{name}",
                    extra={"aur_url": f"https://aur.archlinux.org/packages/{name}", "votes": item.get("NumVotes", 0)},
                )
            )
        return results


def parse_srcinfo_sources_with_names(srcinfo_text: str, arch: Optional[str] = None) -> list[tuple[str, str]]:
    """Extracts (filename, url) pairs for upstream HTTP/HTTPS Linux downloads from an AUR .SRCINFO file."""
    target_arch = arch or host_arch()
    other_arches = {"x86_64", "aarch64", "i686", "armv7h", "arm"} - {target_arch}
    wrong_tokens = _wrong_arch_tokens(target_arch)
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()

    for raw_line in srcinfo_text.splitlines():
        line = raw_line.strip()
        if not line.startswith("source"):
            continue
        if "=" not in line:
            continue
        key, val = [s.strip() for s in line.split("=", 1)]
        # Skip sources scoped to a different architecture (e.g. source_aarch64 on x86_64)
        if "_" in key:
            src_arch = key.split("_", 1)[1]
            if src_arch in other_arches:
                continue
        # Handle AUR rename syntax: "filename::https://..."
        rename_name = ""
        if "::" in val:
            rename_name, val = val.split("::", 1)
            rename_name = rename_name.strip()
            val = val.strip()
        if not val.startswith(("http://", "https://")):
            continue
        if val in seen:
            continue
        url_filename = unquote(Path(urlparse(val).path).name)
        chosen_name = ""
        if url_filename and classify_filename(url_filename) is not None:
            chosen_name = url_filename
        elif rename_name and classify_filename(rename_name) is not None:
            chosen_name = rename_name
        if not chosen_name:
            continue
        low = chosen_name.lower()
        if any(tok in low for tok in wrong_tokens):
            continue
        seen.add(val)
        pairs.append((chosen_name, val))
    return pairs


def parse_srcinfo_sources(srcinfo_text: str, arch: Optional[str] = None) -> list[str]:
    """Extracts upstream HTTP/HTTPS Linux download URLs from an AUR .SRCINFO file."""
    return [url for _, url in parse_srcinfo_sources_with_names(srcinfo_text, arch=arch)]


def resolve_aur_upstream_downloads(
    pkgbase: str,
    prefer_kind: Optional[ArtifactKind] = None,
) -> list[SearchResult]:
    """Fetches an AUR package's .SRCINFO and returns direct Linux upstream downloads (.AppImage/.deb/.rpm/.tar.gz)."""
    srcinfo_url = f"https://aur.archlinux.org/cgit/aur.git/plain/.SRCINFO?h={quote(pkgbase)}"
    resp = requests.get(srcinfo_url, headers={"User-Agent": USER_AGENT}, timeout=HTTP_TIMEOUT)
    resp.raise_for_status()

    pkgver = ""
    for raw_line in resp.text.splitlines():
        line = raw_line.strip()
        if line.startswith("pkgver") and "=" in line:
            pkgver = line.split("=", 1)[1].strip()
            break

    arch = host_arch()
    pairs = parse_srcinfo_sources_with_names(resp.text, arch=arch)
    found: list[tuple[int, SearchResult]] = []
    for filename, url in pairs:
        kind = classify_filename(filename)
        if kind is None:
            continue
        rank = _asset_rank(kind, filename, arch, prefer_kind=prefer_kind)
        found.append(
            (
                rank,
                SearchResult(
                    name=f"{pkgbase} — {filename}",
                    source=SourceType.AUR,
                    kind=kind,
                    summary=f"Upstream Linux package extracted from Arch AUR ({pkgbase})",
                    version=pkgver,
                    arch=arch,
                    download_url=url,
                    homepage_url=f"https://aur.archlinux.org/packages/{pkgbase}",
                    extra={"aur_pkgbase": pkgbase, "asset_name": filename},
                ),
            )
        )
    found.sort(key=lambda pair: pair[0], reverse=True)
    return [item[1] for item in found]


class GitHubReleasesSearcher:
    """Searches GitHub repositories and inspects latest releases for Linux (.rpm/.AppImage/.deb/archive) downloads."""

    def search(self, query: str, max_repos: int = 6) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
        }
        try:
            resp = requests.get(
                "https://api.github.com/search/repositories",
                params={"q": f"{q} in:name,description", "sort": "stars", "order": "desc", "per_page": max_repos},
                headers=headers,
                timeout=HTTP_TIMEOUT,
            )
            if resp.status_code != 200:
                return []
            repos = resp.json().get("items", [])
        except Exception:
            return []

        arch = host_arch()
        results: list[SearchResult] = []

        def fetch_release(repo: dict) -> list[SearchResult]:
            full_name = repo.get("full_name", "")
            if not full_name:
                return []
            try:
                r = requests.get(
                    f"https://api.github.com/repos/{full_name}/releases/latest",
                    headers=headers,
                    timeout=HTTP_TIMEOUT,
                )
                if r.status_code != 200:
                    return []
                rel = r.json()
            except Exception:
                return []

            tag = rel.get("tag_name") or ""
            assets = rel.get("assets") or []
            matched: list[tuple[int, SearchResult]] = []
            for asset in assets:
                aname = asset.get("name") or ""
                url = asset.get("browser_download_url") or ""
                if not url or not _is_linux_asset_name(aname, arch):
                    continue
                kind = classify_filename(aname)
                if kind is None:
                    continue
                rank = _asset_rank(kind, aname, arch)
                matched.append(
                    (
                        rank,
                        SearchResult(
                            name=f"{repo.get('name', full_name)} — {aname}",
                            source=SourceType.GITHUB,
                            kind=kind,
                            summary=repo.get("description") or f"GitHub release from {full_name}",
                            version=tag.lstrip("v"),
                            arch=arch,
                            size_bytes=asset.get("size"),
                            download_url=url,
                            homepage_url=rel.get("html_url") or repo.get("html_url"),
                            extra={"repo": full_name, "asset_name": aname, "stars": repo.get("stargazers_count", 0)},
                        ),
                    )
                )
            matched.sort(key=lambda pair: pair[0], reverse=True)
            return [m[1] for m in matched[:3]]

        with ThreadPoolExecutor(max_workers=min(max_repos, 6)) as pool:
            futs = [pool.submit(fetch_release, repo) for repo in repos]
            for fut in as_completed(futs):
                try:
                    results.extend(fut.result())
                except Exception:
                    continue

        return results


class WebSearcher:
    """Searches the web (DuckDuckGo HTML) for Linux & Ubuntu download pages and direct links."""

    def search(self, query: str, limit: int = 10) -> list[SearchResult]:
        q = query.strip()
        if not q:
            return []

        search_q = f"{q} linux OR ubuntu download rpm OR deb OR appimage OR tar.gz"
        try:
            resp = requests.post(
                "https://html.duckduckgo.com/html/",
                data={"q": search_q},
                headers={"User-Agent": "Mozilla/5.0 (X11; Fedora; Linux x86_64) AppleWebKit/537.36 Safari/537.36"},
                timeout=HTTP_TIMEOUT,
            )
            resp.raise_for_status()
        except Exception:
            return []

        soup = BeautifulSoup(resp.text, "html.parser")
        results: list[SearchResult] = []
        seen_urls: set[str] = set()
        arch = host_arch()

        for block in soup.select(".result"):
            a = block.select_one("a.result__a")
            if not a:
                continue
            href = a.get("href") or ""
            if "uddg=" in href:
                parsed = parse_qs(urlparse(href).query)
                if "uddg" in parsed and parsed["uddg"]:
                    href = unquote(parsed["uddg"][0])
            if not href.startswith(("http://", "https://")) or href in seen_urls:
                continue
            seen_urls.add(href)

            title = a.get_text(" ", strip=True)
            snippet_el = block.select_one(".result__snippet")
            snippet = snippet_el.get_text(" ", strip=True) if snippet_el else ""

            path_name = Path(urlparse(href).path).name
            direct_kind = classify_filename(path_name) if path_name else None
            if direct_kind is not None and _is_linux_asset_name(path_name, arch):
                results.append(
                    SearchResult(
                        name=f"{title} ({path_name})",
                        source=SourceType.WEB,
                        kind=direct_kind,
                        summary=snippet or href,
                        arch=arch,
                        download_url=href,
                        homepage_url=href,
                    )
                )
            else:
                results.append(
                    SearchResult(
                        name=title,
                        source=SourceType.WEB,
                        kind=ArtifactKind.WEB_PAGE,
                        summary=snippet or href,
                        arch=arch,
                        homepage_url=href,
                    )
                )
            if len(results) >= limit:
                break

        return results


def scan_webpage_for_linux_downloads(url: str) -> list[SearchResult]:
    """Fetches a download webpage and extracts direct Linux (.rpm/.deb/.AppImage/.tar.gz/.tar.xz) links."""
    arch = host_arch()
    resp = requests.get(
        url,
        headers={"User-Agent": "Mozilla/5.0 (X11; Fedora; Linux x86_64) AppleWebKit/537.36 Safari/537.36"},
        timeout=HTTP_TIMEOUT,
    )
    resp.raise_for_status()
    soup = BeautifulSoup(resp.text, "html.parser")

    found: list[tuple[int, SearchResult]] = []
    seen: set[str] = set()

    for a in soup.find_all("a", href=True):
        full_url = urljoin(resp.url, a["href"].strip())
        if full_url in seen or not full_url.startswith(("http://", "https://")):
            continue
        parsed_path = urlparse(full_url).path
        filename = unquote(Path(parsed_path).name)
        if not filename:
            continue
        kind = classify_filename(filename)
        if kind is None:
            continue
        link_text = a.get_text(" ", strip=True)
        if not _is_linux_asset_name(filename, arch):
            combined = f"{filename} {link_text}".lower()
            if not any(tok in combined for tok in ("linux", "fedora", "ubuntu", "debian", "rpm", "deb", "appimage")):
                continue
            if any(bad in combined for bad in ("windows", "macos", "darwin", ".exe", ".dmg", ".msi")):
                continue
        seen.add(full_url)
        rank = _asset_rank(kind, filename, arch)
        found.append(
            (
                rank,
                SearchResult(
                    name=filename,
                    source=SourceType.WEB,
                    kind=kind,
                    summary=f"Direct link found on {urlparse(url).netloc}" + (f" ({link_text})" if link_text else ""),
                    arch=arch,
                    download_url=full_url,
                    homepage_url=url,
                ),
            )
        )

    found.sort(key=lambda pair: pair[0], reverse=True)
    return [item[1] for item in found[:20]]


class SearchCoordinator:
    """Runs enabled search providers concurrently and returns grouped/ranked results."""

    def __init__(self, downloads_dir: Optional[Path] = None) -> None:
        self.downloads_dir = downloads_dir or (Path.home() / "Downloads")

    def search_all(
        self,
        query: str,
        enabled_sources: Iterable[SourceType],
        on_error: Optional[Callable[[SourceType, str], None]] = None,
    ) -> list[SearchResult]:
        enabled = list(enabled_sources)
        provider_map: dict[SourceType, Callable[[], list[SearchResult]]] = {
            SourceType.DOWNLOADS: lambda: DownloadsSearcher(self.downloads_dir).search(query),
            SourceType.DNF: lambda: DnfSearcher().search(query),
            SourceType.FLATHUB: lambda: FlathubSearcher().search(query),
            SourceType.COPR: lambda: CoprSearcher().search(query),
            SourceType.SNAP: lambda: SnapcraftSearcher().search(query),
            SourceType.UBUNTU: lambda: UbuntuPackagesSearcher().search(query),
            SourceType.AUR: lambda: AurSearcher().search(query),
            SourceType.GITHUB: lambda: GitHubReleasesSearcher().search(query),
            SourceType.WEB: lambda: WebSearcher().search(query),
        }

        buckets: dict[SourceType, list[SearchResult]] = {}
        with ThreadPoolExecutor(max_workers=max(1, len(enabled))) as pool:
            future_to_src = {
                pool.submit(provider_map[src]): src
                for src in enabled
                if src in provider_map
            }
            for fut in as_completed(future_to_src):
                src = future_to_src[fut]
                try:
                    buckets[src] = fut.result()
                except Exception as exc:
                    buckets[src] = []
                    if on_error:
                        on_error(src, str(exc))

        # Priority order: Local Downloads -> Native Fedora -> Universal/Cross-Distro -> GitHub -> Web
        ordered: list[SearchResult] = []
        for src in (
            SourceType.DOWNLOADS,
            SourceType.DNF,
            SourceType.FLATHUB,
            SourceType.COPR,
            SourceType.SNAP,
            SourceType.UBUNTU,
            SourceType.AUR,
            SourceType.GITHUB,
            SourceType.WEB,
        ):
            ordered.extend(buckets.get(src, []))
        return ordered
