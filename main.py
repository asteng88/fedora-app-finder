#!/usr/bin/env python3
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from fedora_app_finder.models import SourceType
from fedora_app_finder.searchers import SearchCoordinator


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Fedora App Finder — search Downloads, Fedora, Ubuntu/Snap, AUR, and the web for Linux apps and install them on Fedora."
    )
    parser.add_argument("--downloads-dir", type=Path, default=None, help="Custom Downloads folder to scan")
    parser.add_argument("--cli-search", metavar="QUERY", help="Run a non-GUI search and print results")
    parser.add_argument(
        "--sources",
        default="downloads,dnf,flathub,copr,snap,ubuntu,aur,github,web",
        help="Comma-separated sources for --cli-search (downloads,dnf,flathub,copr,snap,ubuntu,aur,github,web)",
    )
    args = parser.parse_args()

    if args.cli_search is not None:
        source_map = {
            "downloads": SourceType.DOWNLOADS,
            "dnf": SourceType.DNF,
            "flathub": SourceType.FLATHUB,
            "copr": SourceType.COPR,
            "snap": SourceType.SNAP,
            "ubuntu": SourceType.UBUNTU,
            "aur": SourceType.AUR,
            "github": SourceType.GITHUB,
            "web": SourceType.WEB,
        }
        enabled = [source_map[s.strip().lower()] for s in args.sources.split(",") if s.strip().lower() in source_map]
        coord = SearchCoordinator(args.downloads_dir)
        results = coord.search_all(
            args.cli_search,
            enabled,
            on_error=lambda src, err: print(f"[warn:{src.value}] {err}", file=sys.stderr),
        )
        for r in results:
            loc = r.local_path or r.download_url or r.package_id or r.homepage_url or ""
            print(f"[{r.source.value}] ({r.badge_text}) {r.name} {r.version} -> {loc}")
        return 0

    from fedora_app_finder.ui import run_gui

    return run_gui(downloads_dir=args.downloads_dir)


if __name__ == "__main__":
    raise SystemExit(main())
