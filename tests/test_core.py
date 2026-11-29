from __future__ import annotations

import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock, patch

from fedora_app_finder.archive_inspector import (
    inspect_archive,
    parse_app_update_yml,
    parse_github_repo_from_url,
)
from fedora_app_finder.deb_converter import SYSTEM_OWNED_DIRS, build_rpm_from_deb, inspect_deb
from fedora_app_finder.installers import (
    InstallError,
    build_rpm_from_archive,
    can_uninstall_app,
    describe_uninstall_action,
    uninstall_installed_app,
    update_installed_app,
)
from fedora_app_finder.menu_manager import (
    ensure_menu_entry,
    infer_menu_category,
    normalize_categories_line,
    parse_desktop_file,
)
from fedora_app_finder.models import ArtifactKind, InstallMode, InstalledApp, SearchResult, SourceType
from fedora_app_finder.registry import (
    InstalledAppsRegistry,
    check_app_update,
    is_newer_version,
    parse_electron_update_manifest,
    parse_manual_online_source,
)
from fedora_app_finder.searchers import (
    DnfSearcher,
    DownloadsSearcher,
    classify_filename,
    extract_version_from_text,
    parse_srcinfo_sources,
)


def _create_synthetic_deb(dest_deb: Path, pkg_name: str = "upnote-demo", version: str = "9.8.1-1") -> None:
    """Builds a real Debian/Ubuntu .deb (ar archive with control.tar.gz + data.tar.zst)."""
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        ctrl_dir = root / "ctrl"
        ctrl_dir.mkdir()
        (ctrl_dir / "control").write_text(
            f"""Package: {pkg_name}
Version: {version}
Architecture: amd64
Maintainer: Example <test@example.com>
Homepage: https://getupnote.com
Description: UpNote Demo Notes App
 Cross-platform note-taking application packaged for Ubuntu.
""",
            encoding="utf-8",
        )
        ctrl_tar = root / "control.tar.gz"
        with tarfile.open(ctrl_tar, "w:gz") as tf:
            tf.add(ctrl_dir / "control", arcname="./control")

        data_dir = root / "data"
        app_dir = data_dir / "opt" / "UpNote Demo"
        app_dir.mkdir(parents=True)
        exe = app_dir / "upnote-demo"
        exe.write_text("#!/bin/sh\necho upnote\n", encoding="utf-8")
        exe.chmod(0o755)
        sandbox = app_dir / "chrome-sandbox"
        sandbox.write_bytes(b"\x7fELFdemo")
        sandbox.chmod(0o755)

        usr_bin = data_dir / "usr" / "bin"
        usr_bin.mkdir(parents=True)
        (usr_bin / "upnote-demo").symlink_to("/opt/UpNote Demo/upnote-demo")

        apps_dir = data_dir / "usr" / "share" / "applications"
        apps_dir.mkdir(parents=True)
        (apps_dir / "upnote-demo.desktop").write_text(
            """[Desktop Entry]
Name=UpNote Demo
Exec="/opt/UpNote Demo/upnote-demo" %U
Type=Application
Categories=Office;
""",
            encoding="utf-8",
        )

        data_tar = root / "data.tar.zst"
        subprocess.run(
            ["tar", "--zstd", "-cf", str(data_tar), "-C", str(data_dir), "."],
            check=True,
        )

        debian_bin = root / "debian-binary"
        debian_bin.write_text("2.0\n", encoding="utf-8")

        subprocess.run(
            ["ar", "rcs", str(dest_deb), str(debian_bin), str(ctrl_tar), str(data_tar)],
            check=True,
        )


class TestFedoraAppFinder(unittest.TestCase):
    def test_classify_filename(self) -> None:
        self.assertEqual(classify_filename("foo-1.0.x86_64.rpm"), ArtifactKind.RPM)
        self.assertEqual(classify_filename("upnote_amd64.deb"), ArtifactKind.DEB)
        self.assertEqual(classify_filename("Obsidian-1.7.AppImage"), ArtifactKind.APPIMAGE)
        self.assertEqual(classify_filename("Antigravity IDE.tar.gz"), ArtifactKind.ARCHIVE)
        self.assertEqual(classify_filename("app.tar.xz"), ArtifactKind.ARCHIVE)
        self.assertEqual(classify_filename("org.foo.App.flatpakref"), ArtifactKind.FLATPAKREF)
        self.assertIsNone(classify_filename("installer.exe"))
        self.assertIsNone(classify_filename("foo.rpm.sha256"))

    def test_downloads_searcher(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Antigravity.tar.gz").write_bytes(b"fake")
            (root / "Antigravity IDE.tar.gz").write_bytes(b"fake")
            (root / "upnote_amd64.deb").write_bytes(b"fake")
            (root / "notes.txt").write_text("ignore me")
            (root / "tool.AppImage").write_bytes(b"fake")

            searcher = DownloadsSearcher(root)
            all_items = searcher.search("")
            self.assertEqual(len(all_items), 4)

            deb_items = searcher.search("upnote")
            self.assertEqual(len(deb_items), 1)
            self.assertEqual(deb_items[0].kind, ArtifactKind.DEB)

            ag_items = searcher.search("antigravity")
            self.assertEqual(len(ag_items), 2)
            self.assertTrue(all(r.source == SourceType.DOWNLOADS for r in ag_items))

    def test_dnf_searcher(self) -> None:
        results = DnfSearcher().search("firefox", limit=5)
        self.assertGreater(len(results), 0)
        self.assertTrue(any(r.package_id == "firefox" for r in results))

    def test_parse_aur_srcinfo_sources(self) -> None:
        sample = """pkgbase = upnote-appimage
\tpkgver = 9.8.1
\tsource_x86_64 = upnote.AppImage::https://example.com/UpNote-9.8.1.AppImage
\tsource_aarch64 = https://example.com/UpNote-9.8.1-arm64.AppImage
\tsource = https://example.com/upnote_9.8.1_amd64.deb
\tsource = local-helper.desktop
"""
        urls = parse_srcinfo_sources(sample, arch="x86_64")
        self.assertEqual(
            urls,
            [
                "https://example.com/UpNote-9.8.1.AppImage",
                "https://example.com/upnote_9.8.1_amd64.deb",
            ],
        )

    def test_inspect_real_antigravity_tarballs(self) -> None:
        sources = Path.home() / "rpmbuild/SOURCES"
        ag = sources / "antigravity.tar.gz"
        if ag.is_file():
            meta = inspect_archive(ag)
            self.assertEqual(meta.slug, "antigravity")
            self.assertEqual(meta.version, "2.36.0")
            self.assertEqual(meta.main_executable, "antigravity")
            self.assertEqual(meta.asar_icon_entry, "icon.png")
            self.assertTrue(meta.has_chrome_sandbox)
            self.assertIn("antigravity-hub-auto-updater", meta.update_feed_url)
            self.assertEqual(meta.homepage_url, "https://antigravity.google")

        ide = sources / "antigravity-ide.tar.gz"
        if ide.is_file():
            meta = inspect_archive(ide)
            self.assertEqual(meta.slug, "antigravity-ide")
            self.assertEqual(meta.version, "2.9.0")
            self.assertEqual(meta.main_executable, "antigravity-ide")
            self.assertEqual(meta.cli_executable, "bin/antigravity-ide")
            self.assertTrue(meta.icon_relpath and meta.icon_relpath.endswith("code.png"))
            self.assertTrue(meta.has_chrome_sandbox)
            self.assertEqual(meta.update_feed_url, "")
            self.assertEqual(meta.homepage_url, "https://antigravity.google")

    def test_deb_zstd_to_fedora_rpm(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            deb_path = Path(td) / "upnote-demo_9.8.1_amd64.deb"
            _create_synthetic_deb(deb_path)

            meta = inspect_deb(deb_path)
            self.assertEqual(meta.slug, "upnote-demo")
            self.assertEqual(meta.version, "9.8.1")
            self.assertEqual(meta.architecture, "amd64")
            self.assertTrue(meta.has_chrome_sandbox)
            self.assertIn("/opt/UpNote Demo/chrome-sandbox", meta.chrome_sandbox_paths)
            self.assertIn("/usr/share/applications/upnote-demo.desktop", meta.desktop_files)

            logs: list[str] = []
            built_rpm = build_rpm_from_deb(deb_path, on_log=logs.append, meta=meta)
            try:
                self.assertTrue(built_rpm.is_file())
                chk = subprocess.run(["rpm", "-K", "--nosignature", str(built_rpm)], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)

                qlvp = subprocess.run(["rpm", "-qlvp", str(built_rpm)], capture_output=True, text=True, check=True).stdout
                self.assertIn("-rwsr-xr-x", qlvp)
                self.assertIn("/opt/UpNote Demo/chrome-sandbox", qlvp)
                self.assertIn("/usr/share/applications/upnote-demo.desktop", qlvp)

                qlp = set(subprocess.run(["rpm", "-qlp", str(built_rpm)], capture_output=True, text=True, check=True).stdout.splitlines())
                # Verify no Fedora system directory conflicts
                for sys_dir in ("/", "/opt", "/usr", "/usr/bin", "/usr/share", "/usr/share/applications"):
                    self.assertNotIn(sys_dir, qlp, f"RPM must not own system directory {sys_dir}")
            finally:
                built_rpm.unlink(missing_ok=True)
                (Path.home() / "rpmbuild/SPECS/upnote-demo.spec").unlink(missing_ok=True)
                (Path.home() / "rpmbuild/SOURCES/upnote-demo-9.8.1.deb").unlink(missing_ok=True)

    def test_build_rpm_from_synthetic_archive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            app_dir = td_path / "SampleApp-1.2.3"
            (app_dir / "bin").mkdir(parents=True)
            exe = app_dir / "sample-app"
            exe.write_text("#!/bin/sh\necho hello\n", encoding="utf-8")
            exe.chmod(0o755)

            tar_path = td_path / "sample-app-1.2.3-linux-x86_64.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                tf.add(app_dir, arcname="SampleApp-1.2.3")

            meta = inspect_archive(tar_path)
            self.assertEqual(meta.slug, "sample-app")
            self.assertEqual(meta.version, "1.2.3")
            self.assertEqual(meta.main_executable, "sample-app")

            logs: list[str] = []
            built_rpm = build_rpm_from_archive(tar_path, on_log=logs.append, meta=meta)
            try:
                self.assertTrue(built_rpm.is_file())
                chk = subprocess.run(["rpm", "-K", "--nosignature", str(built_rpm)], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
            finally:
                built_rpm.unlink(missing_ok=True)
                (Path.home() / "rpmbuild/SPECS/sample-app.spec").unlink(missing_ok=True)
                (Path.home() / "rpmbuild/SOURCES/sample-app-1.2.3.tar.gz").unlink(missing_ok=True)

    def test_menu_category_and_entry_creation(self) -> None:
        # UpNote's Snap desktop file only has "TextEditor;" (not a Main Category) — should infer "Office"
        self.assertEqual(infer_menu_category("UpNote", "App for writing and organizing notes", "TextEditor;"), "Office")
        self.assertEqual(normalize_categories_line("TextEditor;", "Office"), "Office;TextEditor;")
        self.assertEqual(infer_menu_category("Antigravity IDE", "Agentic code editor", ""), "Development")
        self.assertEqual(infer_menu_category("VLC", "Media player", "AudioVideo;Player;"), "AudioVideo")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            snap_df = root / "upnote_upnote.desktop"
            snap_df.write_text(
                """[Desktop Entry]
Name=UpNote
Exec=/var/lib/snapd/snap/bin/upnote %U
Icon=/var/lib/snapd/snap/upnote/current/meta/gui/icon.png
Type=Application
Comment=UpNote is a clean and beautiful app for writing and organizing notes.
Categories=TextEditor;
""",
                encoding="utf-8",
            )
            user_apps = root / "user_apps"
            written, cat = ensure_menu_entry(
                app_name="UpNote",
                slug="upnote",
                requested_category="Auto (Recommended)",
                kind="snap",
                package_id="upnote",
                source_desktop=snap_df,
                user_apps_dir=user_apps,
                refresh_cache=False,
            )
            self.assertEqual(cat, "Office")
            self.assertTrue(written.is_file())
            fields = parse_desktop_file(written)
            self.assertEqual(fields["Categories"], "Office;TextEditor;")
            self.assertEqual(fields["Exec"], "/var/lib/snapd/snap/bin/upnote %U")

    def test_registry_and_version_compare(self) -> None:
        self.assertTrue(is_newer_version("9.22.9", "9.23.0"))
        self.assertTrue(is_newer_version("1.9.0", "1.10.0"))
        self.assertFalse(is_newer_version("2.36.0", "2.36.0"))
        self.assertFalse(is_newer_version("2.36.0", "2.35.9"))
        self.assertFalse(is_newer_version("2.9.0", "2.9.0-1"))
        self.assertFalse(is_newer_version("2.9.0", "v2.9.0"))
        self.assertTrue(is_newer_version("2.9.0", "2.10.0-1"))
        self.assertEqual(extract_version_from_text("Antigravity-2.37.0-x86_64.tar.gz"), "2.37.0")

        with tempfile.TemporaryDirectory() as td:
            reg_path = Path(td) / "installed.json"
            reg = InstalledAppsRegistry(reg_path)
            app = InstalledApp(
                app_id="snap:upnote",
                name="UpNote",
                slug="upnote",
                source=SourceType.SNAP.value,
                kind=ArtifactKind.SNAP.value,
                version="9.22.9",
                package_id="upnote",
                in_menu=False,
                latest_version="9.23.0",
                update_available=True,
                update_note="Update available: 9.23.0",
            )
            reg.upsert(app)

            reg2 = InstalledAppsRegistry(reg_path)
            loaded = reg2.get("snap:upnote")
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded.version, "9.22.9")
            self.assertTrue(loaded.update_available)
            self.assertEqual(loaded.latest_version, "9.23.0")

    def test_parse_update_yml_manifest_and_manual_source(self) -> None:
        feed, gh = parse_app_update_yml(
            "provider: generic\nurl: https://updates.example.org/manifest/\nupdaterCacheDirName: demo\n"
        )
        self.assertEqual(feed, "https://updates.example.org/manifest/")
        self.assertEqual(gh, "")

        feed2, gh2 = parse_app_update_yml("provider: github\nowner: acme\nrepo: cool-app\n")
        self.assertEqual(feed2, "")
        self.assertEqual(gh2, "acme/cool-app")
        self.assertEqual(parse_github_repo_from_url("git+https://github.com/acme/cool-app.git"), "acme/cool-app")

        manifest = """version: 2.37.0
files:
  - url: Antigravity-2.37.0.AppImage
    sha512: abc
  - url: Antigravity-2.37.0-x86_64.tar.gz
    sha512: def
path: Antigravity-2.37.0.AppImage
"""
        ver, dl_url = parse_electron_update_manifest(
            manifest,
            base_url="https://updates.example.org/manifest/latest-linux.yml",
            arch="x86_64",
            prefer_kind=ArtifactKind.ARCHIVE,
        )
        self.assertEqual(ver, "2.37.0")
        self.assertEqual(dl_url, "https://updates.example.org/manifest/Antigravity-2.37.0-x86_64.tar.gz")

        self.assertEqual(parse_manual_online_source("aur:antigravity-ide")["aur_pkgbase"], "antigravity-ide")
        self.assertEqual(
            parse_manual_online_source("https://aur.archlinux.org/packages/antigravity-ide")["aur_pkgbase"],
            "antigravity-ide",
        )
        self.assertEqual(parse_manual_online_source("acme/tool")["github_repo"], "acme/tool")
        self.assertEqual(
            parse_manual_online_source("https://antigravity.google/download")["update_feed_url"],
            "https://antigravity.google/download",
        )
        with self.assertRaises(ValueError):
            parse_manual_online_source("not a valid source")

    def test_downloaded_app_checks_online_feed_and_aur(self) -> None:
        # 1. Downloaded app with embedded electron-updater feed checks online manifest
        app_feed = InstalledApp(
            app_id="archive:antigravity",
            name="Antigravity",
            slug="antigravity",
            source=SourceType.DOWNLOADS.value,
            kind=ArtifactKind.ARCHIVE.value,
            version="2.36.0",
            install_mode=InstallMode.ARCHIVE_RPM.value,
            update_feed_url="https://updates.example.org/manifest/",
        )
        manifest_resp = MagicMock()
        manifest_resp.status_code = 200
        manifest_resp.url = "https://updates.example.org/manifest/latest-linux.yml"
        manifest_resp.headers = {"content-type": "text/yaml"}
        manifest_resp.text = "version: 2.37.0\nfiles:\n  - url: Antigravity-2.37.0.tar.gz\n"

        with patch("fedora_app_finder.registry.enrich_local_app_metadata", return_value=False), patch(
            "fedora_app_finder.registry.requests.get", return_value=manifest_resp
        ):
            checked = check_app_update(app_feed)
        self.assertTrue(checked.update_available)
        self.assertEqual(checked.latest_version, "2.37.0")
        self.assertEqual(checked.update_url, "https://updates.example.org/manifest/Antigravity-2.37.0.tar.gz")
        self.assertIn("Update available: 2.37.0", checked.update_note)

        # 2. Downloaded app with no feed auto-discovers AUR match with direct tarball URL
        app_aur = InstalledApp(
            app_id="archive:antigravity-ide",
            name="Antigravity IDE",
            slug="antigravity-ide",
            source=SourceType.DOWNLOADS.value,
            kind=ArtifactKind.ARCHIVE.value,
            version="2.9.0",
            install_mode=InstallMode.ARCHIVE_RPM.value,
        )
        aur_info_resp = MagicMock()
        aur_info_resp.status_code = 200
        aur_info_resp.raise_for_status = MagicMock()
        aur_info_resp.json.return_value = {
            "results": [{"Name": "antigravity-ide", "PackageBase": "antigravity-ide", "Version": "2.10.0-1", "Popularity": 5.0}]
        }
        srcinfo_resp = MagicMock()
        srcinfo_resp.status_code = 200
        srcinfo_resp.raise_for_status = MagicMock()
        srcinfo_resp.text = (
            "pkgbase = antigravity-ide\n"
            "\tpkgver = 2.10.0\n"
            "\tsource_x86_64 = antigravity-ide-2.10.0.tar.gz::https://cdn.example.org/builds/latest?id=42\n"
        )

        def fake_get(url: str, *args, **kwargs):
            if "aur.archlinux.org/rpc/v5/info" in url:
                return aur_info_resp
            if ".SRCINFO" in url:
                return srcinfo_resp
            raise AssertionError(f"Unexpected URL: {url}")

        with patch("fedora_app_finder.registry.enrich_local_app_metadata", return_value=False), patch(
            "fedora_app_finder.registry.requests.get", side_effect=fake_get
        ), patch("fedora_app_finder.searchers.requests.get", side_effect=fake_get):
            checked2 = check_app_update(app_aur)

        self.assertTrue(checked2.update_available)
        self.assertEqual(checked2.aur_pkgbase, "antigravity-ide")
        self.assertEqual(checked2.latest_version, "2.10.0")
        self.assertEqual(checked2.update_url, "https://cdn.example.org/builds/latest?id=42")
        self.assertIn("AUR (antigravity-ide)", checked2.update_note)

    def test_update_downloaded_app_downloads_builds_rpm_and_installs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            downloads_dir = root / "Downloads"
            downloads_dir.mkdir()

            # Build a real synthetic v2.0.0 tarball to serve as the mocked online download
            app_dir = root / "SampleUpdateApp-2.0.0"
            app_dir.mkdir()
            exe = app_dir / "sample-update-app"
            exe.write_text("#!/bin/sh\necho v2\n", encoding="utf-8")
            exe.chmod(0o755)
            src_tar = root / "sample-update-app-2.0.0.tar.gz"
            with tarfile.open(src_tar, "w:gz") as tf:
                tf.add(app_dir, arcname="SampleUpdateApp-2.0.0")
            tar_bytes = src_tar.read_bytes()

            app = InstalledApp(
                app_id="archive:sample-update-app",
                name="Sample Update App",
                slug="sample-update-app",
                source=SourceType.DOWNLOADS.value,
                kind=ArtifactKind.ARCHIVE.value,
                version="1.0.0",
                install_mode=InstallMode.ARCHIVE_RPM.value,
                update_feed_url="https://updates.example.org/manifest/",
                update_source_label="Update feed (updates.example.org)",
                latest_version="2.0.0",
                update_available=True,
                update_url="https://updates.example.org/manifest/sample-update-app-2.0.0.tar.gz",
                in_menu=False,
            )

            mock_dl_resp = MagicMock()
            mock_dl_resp.__enter__.return_value = mock_dl_resp
            mock_dl_resp.__exit__.return_value = None
            mock_dl_resp.raise_for_status = MagicMock()
            mock_dl_resp.url = app.update_url
            mock_dl_resp.headers = {"content-length": str(len(tar_bytes))}
            mock_dl_resp.iter_content.return_value = [tar_bytes]

            installed_rpms: list[Path] = []
            logs: list[str] = []

            def fake_install_rpm(rpm_path: Path, on_log) -> None:
                installed_rpms.append(rpm_path)
                on_log(f"Mock-installed {rpm_path}")

            try:
                with patch("fedora_app_finder.installers.requests.get", return_value=mock_dl_resp), patch(
                    "fedora_app_finder.installers.install_rpm_file", side_effect=fake_install_rpm
                ), patch("fedora_app_finder.installers.send_desktop_toast", return_value=True):
                    refreshed = update_installed_app(app, downloads_dir=downloads_dir, on_log=logs.append)

                expected_dl = downloads_dir / "sample-update-app-2.0.0.tar.gz"
                self.assertTrue(expected_dl.is_file(), "Latest archive must be downloaded into Downloads")
                self.assertEqual(len(installed_rpms), 1, "Newly built RPM must be installed")
                self.assertTrue(installed_rpms[0].is_file())
                chk = subprocess.run(["rpm", "-K", "--nosignature", str(installed_rpms[0])], capture_output=True, text=True)
                self.assertEqual(chk.returncode, 0, chk.stdout + chk.stderr)
                self.assertEqual(refreshed.version, "2.0.0")
                self.assertFalse(refreshed.update_available)
                self.assertEqual(refreshed.local_path, str(expected_dl))
                self.assertEqual(refreshed.update_feed_url, "https://updates.example.org/manifest/")
            finally:
                for p in installed_rpms:
                    p.unlink(missing_ok=True)
                (Path.home() / "rpmbuild/SPECS/sample-update-app.spec").unlink(missing_ok=True)
                (Path.home() / "rpmbuild/SOURCES/sample-update-app-2.0.0.tar.gz").unlink(missing_ok=True)

    def test_gui_smoke(self) -> None:
        os.environ["QT_QPA_PLATFORM"] = "offscreen"
        from PySide6.QtWidgets import QApplication

        from fedora_app_finder.ui import FedoraAppFinderWindow

        app = QApplication.instance() or QApplication([])
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            deb_path = root / "upnote-demo_9.8.1_amd64.deb"
            _create_synthetic_deb(deb_path)
            reg_path = root / "installed.json"
            reg = InstalledAppsRegistry(reg_path)
            reg.upsert(
                InstalledApp(
                    app_id="archive:demo-notes",
                    name="Demo Notes",
                    slug="demo-notes",
                    source=SourceType.DOWNLOADS.value,
                    kind=ArtifactKind.ARCHIVE.value,
                    install_mode=InstallMode.ARCHIVE_RPM.value,
                    version="1.0.0",
                    latest_version="1.1.0",
                    update_available=True,
                    update_url="https://example.org/demo-notes-1.1.0.tar.gz",
                    update_source_label="Update feed (example.org)",
                    update_note="Update available: 1.1.0 (Update feed)",
                    in_menu=False,
                )
            )

            win = FedoraAppFinderWindow(
                downloads_dir=root,
                registry_path=reg_path,
                auto_check_updates=False,
            )
            if win._search_worker:
                win._search_worker.wait(5000)
            app.processEvents()
            if win._inspect_deb_worker:
                win._inspect_deb_worker.wait(5000)
            app.processEvents()

            self.assertEqual(win.windowTitle(), "Fedora App Finder")
            self.assertEqual(win.results_tree.topLevelItemCount(), 1)
            self.assertIn("Convert .deb", win.install_btn.text())
            self.assertIn("upnote-demo", win.archive_info_label.text())
            # Menu checkbox must be enabled by default
            self.assertTrue(win.add_to_menu_cb.isChecked())
            self.assertIn(SourceType.SNAP, win.source_checks)
            self.assertIn(SourceType.UBUNTU, win.source_checks)
            self.assertIn(SourceType.AUR, win.source_checks)

            # Installed Apps tab shows our tracked downloaded app & RPM update action
            self.assertGreaterEqual(win.installed_tree.topLevelItemCount(), 1)
            self.assertIn("update", win.tabs.tabText(1).lower())
            first_inst = win.installed_tree.topLevelItem(0)
            assert first_inst is not None
            self.assertIn("Update available", first_inst.text(3))
            self.assertEqual(first_inst.text(4), "Not in Menu")
            self.assertIn("Build RPM", win.update_one_btn.text())
            self.assertTrue(win.set_source_btn.isEnabled())
            self.assertTrue(win.uninstall_app_btn.isEnabled())

            # Search & Install tab shows Uninstall button when a search result matches an installed app
            self.assertTrue(win.search_uninstall_btn.isHidden())
            deb_installed = InstalledApp(
                app_id="deb:upnote-demo",
                name="upnote-demo",
                slug="upnote-demo",
                source=SourceType.DOWNLOADS.value,
                kind=ArtifactKind.DEB.value,
                version="9.8.1",
                local_path=str(deb_path),
            )
            win.registry.upsert(deb_installed)
            win.refresh_installed_apps_view()
            self.assertFalse(win.search_uninstall_btn.isHidden())
            self.assertTrue(win.search_uninstall_btn.isEnabled())

            # Completing uninstall removes the app from registry & hides search Uninstall button
            with mock.patch("fedora_app_finder.ui.QMessageBox.information"):
                win._on_uninstall_success("Uninstalled upnote-demo successfully!", deb_installed)
            self.assertIsNone(win.registry.get("deb:upnote-demo"))
            self.assertTrue(win.search_uninstall_btn.isHidden())

            # In-app toast banner works
            win.show_in_app_toast("1 update available", show_updates_btn=True)
            self.assertFalse(win.toast_banner.isHidden())
            win.close()

    def test_uninstall_local_appimage_and_opt(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            # 1. Local AppImage setup
            ai_dir = home / ".local/share/AppImages"
            bin_dir = home / ".local/bin"
            apps_dir = home / ".local/share/applications"
            icons_dir = home / ".local/share/icons/hicolor/256x256/apps"
            for d in (ai_dir, bin_dir, apps_dir, icons_dir):
                d.mkdir(parents=True, exist_ok=True)

            ai_file = ai_dir / "demo-notes.AppImage"
            ai_file.write_bytes(b"fake-appimage")
            keep_ai = ai_dir / "other.AppImage"
            keep_ai.write_bytes(b"keep-me")
            bin_link = bin_dir / "demo-notes"
            bin_link.symlink_to(ai_file)
            icon_file = icons_dir / "demo-notes.png"
            icon_file.write_bytes(b"png")
            desktop_file = apps_dir / "demo-notes.desktop"
            desktop_file.write_text("[Desktop Entry]\nName=Demo Notes\n", encoding="utf-8")

            app = InstalledApp(
                app_id="appimage:demo-notes",
                name="Demo Notes",
                slug="demo-notes",
                source=SourceType.DOWNLOADS.value,
                kind=ArtifactKind.APPIMAGE.value,
                local_path=str(ai_file),
                in_menu=True,
                desktop_entry_path=str(desktop_file),
            )
            logs: list[str] = []
            uninstall_installed_app(app, on_log=logs.append, home_dir=home, refresh_caches=False)

            self.assertFalse(ai_file.exists())
            self.assertTrue(keep_ai.exists())
            self.assertFalse(bin_link.exists() or bin_link.is_symlink())
            self.assertFalse(icon_file.exists())
            self.assertFalse(desktop_file.exists())

            # 2. Local ~/.local/opt (.deb local) setup
            opt_dir = home / ".local/opt/mytool"
            (opt_dir / "usr/bin").mkdir(parents=True)
            (opt_dir / "usr/share/applications").mkdir(parents=True)
            (opt_dir / "usr/share/icons/hicolor/128x128/apps").mkdir(parents=True)
            exe = opt_dir / "usr/bin/mytool-cli"
            exe.write_text("#!/bin/sh\n", encoding="utf-8")
            (opt_dir / "usr/share/applications/mytool-extra.desktop").write_text("[Desktop Entry]\n", encoding="utf-8")
            (opt_dir / "usr/share/icons/hicolor/128x128/apps/mytool-extra.png").write_bytes(b"png")

            cli_link = bin_dir / "mytool-cli"
            cli_link.symlink_to(exe)
            extra_df = apps_dir / "mytool-extra.desktop"
            extra_df.write_text("[Desktop Entry]\nName=MyTool\n", encoding="utf-8")
            copied_icon = home / ".local/share/icons/hicolor/128x128/apps/mytool-extra.png"
            copied_icon.parent.mkdir(parents=True, exist_ok=True)
            copied_icon.write_bytes(b"png")
            other_icon = home / ".local/share/icons/hicolor/128x128/apps/unrelated.png"
            other_icon.write_bytes(b"keep")

            deb_local_app = InstalledApp(
                app_id="deb:mytool",
                name="MyTool",
                slug="mytool",
                source=SourceType.DOWNLOADS.value,
                kind=ArtifactKind.DEB.value,
                install_mode=InstallMode.DEB_LOCAL.value,
                local_path=str(opt_dir),
                in_menu=True,
                desktop_entry_path=str(extra_df),
            )
            uninstall_installed_app(deb_local_app, on_log=logs.append, home_dir=home, refresh_caches=False)

            self.assertFalse(opt_dir.exists())
            self.assertFalse(cli_link.exists() or cli_link.is_symlink())
            self.assertFalse(extra_df.exists())
            self.assertFalse(copied_icon.exists())
            self.assertTrue(other_icon.exists())

    def test_uninstall_package_managers_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            home = Path(td)
            apps_dir = home / ".local/share/applications"
            apps_dir.mkdir(parents=True)

            # Snap uninstall + user desktop cleanup
            snap_df = apps_dir / "upnote_upnote.desktop"
            snap_df.write_text("[Desktop Entry]\nName=UpNote\n", encoding="utf-8")
            snap_app = InstalledApp(
                app_id="snap:upnote",
                name="UpNote",
                slug="upnote",
                source=SourceType.SNAP.value,
                kind=ArtifactKind.SNAP.value,
                package_id="upnote",
                desktop_entry_path=str(snap_df),
            )
            with mock.patch("fedora_app_finder.installers._run_streamed") as run_mock, mock.patch(
                "fedora_app_finder.installers.shutil.which", return_value=None
            ):
                uninstall_installed_app(snap_app, on_log=lambda _: None, home_dir=home, refresh_caches=False)
                run_mock.assert_called_once_with(["pkexec", "snap", "remove", "upnote"], mock.ANY)
            self.assertFalse(snap_df.exists())

            # Flatpak user vs system
            fp_user = InstalledApp(
                app_id="flatpak:org.demo.App",
                name="Demo Flatpak",
                slug="org-demo-app",
                source=SourceType.FLATHUB.value,
                kind=ArtifactKind.FLATPAK.value,
                install_mode=InstallMode.FLATPAK_USER.value,
                package_id="org.demo.App",
            )
            with mock.patch("fedora_app_finder.installers._run_streamed") as run_mock, mock.patch(
                "fedora_app_finder.installers.shutil.which", return_value=None
            ):
                uninstall_installed_app(fp_user, on_log=lambda _: None, home_dir=home, refresh_caches=False)
                run_mock.assert_called_once_with(["flatpak", "uninstall", "-y", "--user", "org.demo.App"], mock.ANY)

            fp_sys = InstalledApp(
                app_id="flatpak:org.demo.SysApp",
                name="Sys Flatpak",
                slug="org-demo-sysapp",
                source=SourceType.FLATHUB.value,
                kind=ArtifactKind.FLATPAK.value,
                install_mode=InstallMode.FLATPAK_SYSTEM.value,
                package_id="org.demo.SysApp",
            )
            with mock.patch("fedora_app_finder.installers._run_streamed") as run_mock, mock.patch(
                "fedora_app_finder.installers.shutil.which", return_value=None
            ):
                uninstall_installed_app(fp_sys, on_log=lambda _: None, home_dir=home, refresh_caches=False)
                run_mock.assert_called_once_with(
                    ["pkexec", "flatpak", "uninstall", "-y", "--system", "org.demo.SysApp"], mock.ANY
                )

            # Converted .deb RPM uninstall via DNF (must not touch downloaded .deb in ~/Downloads)
            dl_deb = home / "Downloads/upnote.deb"
            dl_deb.parent.mkdir(parents=True)
            dl_deb.write_bytes(b"deb")
            deb_rpm_app = InstalledApp(
                app_id="deb:upnote",
                name="UpNote",
                slug="upnote",
                source=SourceType.DOWNLOADS.value,
                kind=ArtifactKind.DEB.value,
                install_mode=InstallMode.DEB_RPM.value,
                local_path=str(dl_deb),
            )
            with mock.patch("fedora_app_finder.installers._run_streamed") as run_mock, mock.patch(
                "fedora_app_finder.installers.shutil.which", return_value=None
            ):
                uninstall_installed_app(deb_rpm_app, on_log=lambda _: None, home_dir=home, refresh_caches=False)
                run_mock.assert_called_once_with(["pkexec", "dnf", "remove", "-y", "upnote"], mock.ANY)
            self.assertTrue(dl_deb.exists())

            # COPR repo-only removal
            copr_app = InstalledApp(
                app_id="copr:owner/proj",
                name="owner/proj",
                slug="owner-proj",
                source=SourceType.COPR.value,
                kind=ArtifactKind.COPR_REPO.value,
                package_id="owner/proj",
            )
            with mock.patch("fedora_app_finder.installers._run_streamed") as run_mock:
                uninstall_installed_app(copr_app, on_log=lambda _: None, home_dir=home, refresh_caches=False)
                run_mock.assert_called_once_with(["pkexec", "dnf", "copr", "remove", "-y", "owner/proj"], mock.ANY)

            # Shell script installer cannot be auto-uninstalled
            script_app = InstalledApp(
                app_id="script:custom",
                name="Custom Script",
                slug="custom",
                source=SourceType.DOWNLOADS.value,
                kind=ArtifactKind.SHELL_INSTALLER.value,
            )
            self.assertFalse(can_uninstall_app(script_app))
            self.assertIn("cannot be uninstalled automatically", describe_uninstall_action(script_app))
            with self.assertRaises(InstallError):
                uninstall_installed_app(script_app, on_log=lambda _: None, home_dir=home, refresh_caches=False)

    def test_registry_find_matching_app(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            reg = InstalledAppsRegistry(Path(td) / "installed.json")
            reg.upsert(
                InstalledApp(
                    app_id="snap:upnote",
                    name="UpNote",
                    slug="upnote",
                    source=SourceType.SNAP.value,
                    kind=ArtifactKind.SNAP.value,
                    package_id="upnote",
                )
            )
            snap_res = SearchResult(
                name="UpNote",
                source=SourceType.SNAP,
                kind=ArtifactKind.SNAP,
                package_id="upnote",
            )
            dnf_res = SearchResult(
                name="UpNote",
                source=SourceType.DNF,
                kind=ArtifactKind.DNF_PACKAGE,
                package_id="upnote",
            )
            self.assertIsNotNone(reg.find_matching_app(snap_res))
            self.assertIsNone(reg.find_matching_app(dnf_res))


if __name__ == "__main__":
    unittest.main()
