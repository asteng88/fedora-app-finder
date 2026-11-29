from __future__ import annotations

import os
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path

from fedora_app_finder.archive_inspector import inspect_archive
from fedora_app_finder.deb_converter import SYSTEM_OWNED_DIRS, build_rpm_from_deb, inspect_deb
from fedora_app_finder.installers import build_rpm_from_archive
from fedora_app_finder.menu_manager import (
    ensure_menu_entry,
    infer_menu_category,
    normalize_categories_line,
    parse_desktop_file,
)
from fedora_app_finder.models import ArtifactKind, InstalledApp, SourceType
from fedora_app_finder.registry import InstalledAppsRegistry, is_newer_version
from fedora_app_finder.searchers import (
    DnfSearcher,
    DownloadsSearcher,
    classify_filename,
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

        ide = sources / "antigravity-ide.tar.gz"
        if ide.is_file():
            meta = inspect_archive(ide)
            self.assertEqual(meta.slug, "antigravity-ide")
            self.assertEqual(meta.version, "2.9.0")
            self.assertEqual(meta.main_executable, "antigravity-ide")
            self.assertEqual(meta.cli_executable, "bin/antigravity-ide")
            self.assertTrue(meta.icon_relpath and meta.icon_relpath.endswith("code.png"))
            self.assertTrue(meta.has_chrome_sandbox)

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
                    app_id="github:demo/app",
                    name="Demo Notes",
                    slug="demo-notes",
                    source=SourceType.GITHUB.value,
                    kind=ArtifactKind.APPIMAGE.value,
                    version="1.0.0",
                    latest_version="1.1.0",
                    update_available=True,
                    update_note="Update available: 1.1.0",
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

            # Installed Apps tab shows our tracked app & update status
            self.assertGreaterEqual(win.installed_tree.topLevelItemCount(), 1)
            self.assertIn("update", win.tabs.tabText(1).lower())
            first_inst = win.installed_tree.topLevelItem(0)
            assert first_inst is not None
            self.assertIn("Update available", first_inst.text(3))
            self.assertEqual(first_inst.text(4), "Not in Menu")

            # In-app toast banner works
            win.show_in_app_toast("1 update available", show_updates_btn=True)
            self.assertFalse(win.toast_banner.isHidden())
            win.close()


if __name__ == "__main__":
    unittest.main()
