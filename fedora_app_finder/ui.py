from __future__ import annotations

import shlex
import shutil
import subprocess
import webbrowser
from pathlib import Path
from typing import Optional

from PySide6.QtCore import Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from .archive_inspector import inspect_archive
from .deb_converter import inspect_deb
from .installers import (
    InstallError,
    can_uninstall_app,
    describe_uninstall_action,
    execute_install,
    uninstall_installed_app,
    update_installed_app,
)
from .menu_manager import (
    MENU_CATEGORY_CHOICES,
    ensure_menu_entry,
    parse_desktop_file,
    remove_menu_entry,
)
from .models import (
    ArchiveMetadata,
    ArtifactKind,
    DebMetadata,
    InstallMode,
    InstalledApp,
    SearchResult,
    SourceType,
)
from .registry import (
    InstalledAppsRegistry,
    check_all_updates,
    check_app_update,
    check_local_artifact_online_update,
    parse_manual_online_source,
    send_desktop_toast,
)
from .searchers import (
    SearchCoordinator,
    classify_filename,
    resolve_aur_upstream_downloads,
    scan_webpage_for_linux_downloads,
)


SOURCE_COLORS: dict[SourceType, str] = {
    SourceType.DOWNLOADS: "#2e7d32",
    SourceType.DNF: "#2962ff",
    SourceType.FLATHUB: "#00838f",
    SourceType.COPR: "#6a1b9a",
    SourceType.SNAP: "#e95420",
    SourceType.UBUNTU: "#c62828",
    SourceType.AUR: "#1793d1",
    SourceType.GITHUB: "#455a64",
    SourceType.WEB: "#ef6c00",
}


class SearchWorker(QThread):
    finished_results = Signal(list)
    log_message = Signal(str)

    def __init__(self, query: str, sources: list[SourceType], downloads_dir: Path) -> None:
        super().__init__()
        self.query = query
        self.sources = sources
        self.downloads_dir = downloads_dir

    def run(self) -> None:
        coord = SearchCoordinator(self.downloads_dir)

        def on_err(src: SourceType, msg: str) -> None:
            self.log_message.emit(f"[{src.value}] Warning: {msg}")

        results = coord.search_all(self.query, self.sources, on_error=on_err)
        self.finished_results.emit(results)


class PageScanWorker(QThread):
    finished_links = Signal(list, str)
    failed = Signal(str)

    def __init__(self, url: str) -> None:
        super().__init__()
        self.url = url

    def run(self) -> None:
        try:
            links = scan_webpage_for_linux_downloads(self.url)
            self.finished_links.emit(links, self.url)
        except Exception as exc:
            self.failed.emit(str(exc))


class AurResolveWorker(QThread):
    finished_links = Signal(list, str)
    failed = Signal(str)

    def __init__(self, pkgbase: str) -> None:
        super().__init__()
        self.pkgbase = pkgbase

    def run(self) -> None:
        try:
            links = resolve_aur_upstream_downloads(self.pkgbase)
            self.finished_links.emit(links, self.pkgbase)
        except Exception as exc:
            self.failed.emit(str(exc))


class InspectArchiveWorker(QThread):
    inspected = Signal(object, str)
    failed = Signal(str)

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path

    def run(self) -> None:
        try:
            meta = inspect_archive(self.path)
            self.inspected.emit(meta, str(self.path))
        except Exception as exc:
            self.failed.emit(str(exc))


class InspectDebWorker(QThread):
    inspected = Signal(object, str)
    failed = Signal(str)

    def __init__(self, path: Path) -> None:
        super().__init__()
        self.path = path

    def run(self) -> None:
        try:
            meta = inspect_deb(self.path)
            self.inspected.emit(meta, str(self.path))
        except Exception as exc:
            self.failed.emit(str(exc))


class InstallWorker(QThread):
    log_line = Signal(str)
    progress = Signal(int)
    succeeded = Signal(str, object)  # message, Optional[InstalledApp]
    failed = Signal(str)

    def __init__(
        self,
        result: SearchResult,
        mode: InstallMode,
        downloads_dir: Path,
        copr_package: Optional[str] = None,
        build_rpm_only: bool = False,
        add_to_menu: bool = True,
        menu_category: str = "Auto (Recommended)",
    ) -> None:
        super().__init__()
        self.result = result
        self.mode = mode
        self.downloads_dir = downloads_dir
        self.copr_package = copr_package
        self.build_rpm_only = build_rpm_only
        self.add_to_menu = add_to_menu
        self.menu_category = menu_category

    def run(self) -> None:
        try:
            installed = execute_install(
                result=self.result,
                mode=self.mode,
                downloads_dir=self.downloads_dir,
                on_log=self.log_line.emit,
                on_progress=self.progress.emit,
                copr_package=self.copr_package,
                build_rpm_only=self.build_rpm_only,
                add_to_menu=self.add_to_menu,
                menu_category=self.menu_category,
            )
            action = "Built Fedora RPM for" if self.build_rpm_only else "Installed"
            msg = f"{action} {self.result.name} successfully!"
            if installed and installed.in_menu:
                msg += f" Added to Fedora menu under '{installed.menu_category}'."
            send_desktop_toast(f"Fedora App Finder: {action}", msg)
            self.succeeded.emit(msg, installed)
        except (InstallError, Exception) as exc:
            self.failed.emit(str(exc))


class UpdateCheckWorker(QThread):
    finished_check = Signal(list)  # list of InstalledApp with updates

    def __init__(self, registry: InstalledAppsRegistry, notify_toast: bool = True) -> None:
        super().__init__()
        self.registry = registry
        self.notify_toast = notify_toast

    def run(self) -> None:
        updates = check_all_updates(self.registry, notify_toast=self.notify_toast)
        self.finished_check.emit(updates)


class SingleAppUpdateCheckWorker(QThread):
    checked = Signal(object)  # InstalledApp

    def __init__(self, registry: InstalledAppsRegistry, app: InstalledApp) -> None:
        super().__init__()
        self.registry = registry
        self.app = app

    def run(self) -> None:
        updated = check_app_update(self.app)
        self.registry.upsert(updated)
        self.checked.emit(updated)


class LocalOnlineCheckWorker(QThread):
    checked = Signal(object, str)  # InstalledApp probe, local_path_str

    def __init__(
        self,
        app_name: str,
        slug: str,
        version: str,
        kind: ArtifactKind,
        local_path: Path,
        homepage_url: str = "",
        github_repo: str = "",
        update_feed_url: str = "",
    ) -> None:
        super().__init__()
        self.app_name = app_name
        self.slug = slug
        self.version = version
        self.kind = kind
        self.local_path = local_path
        self.homepage_url = homepage_url
        self.github_repo = github_repo
        self.update_feed_url = update_feed_url

    def run(self) -> None:
        try:
            probe = check_local_artifact_online_update(
                app_name=self.app_name,
                slug=self.slug,
                version=self.version,
                kind=self.kind,
                homepage_url=self.homepage_url,
                github_repo=self.github_repo,
                update_feed_url=self.update_feed_url,
                local_path=self.local_path,
            )
            self.checked.emit(probe, str(self.local_path))
        except Exception:
            pass


class UpdateAppWorker(QThread):
    log_line = Signal(str)
    progress = Signal(int)
    succeeded = Signal(str, list)  # message, updated InstalledApp list
    failed = Signal(str)

    def __init__(self, apps: list[InstalledApp], downloads_dir: Path) -> None:
        super().__init__()
        self.apps = apps
        self.downloads_dir = downloads_dir

    def run(self) -> None:
        updated: list[InstalledApp] = []
        try:
            for app in self.apps:
                refreshed = update_installed_app(
                    app=app,
                    downloads_dir=self.downloads_dir,
                    on_log=self.log_line.emit,
                    on_progress=self.progress.emit,
                )
                updated.append(refreshed)
            names = ", ".join(a.name for a in updated)
            self.succeeded.emit(f"Updated {names} to the latest release!", updated)
        except (InstallError, Exception) as exc:
            self.failed.emit(str(exc))


class UninstallAppWorker(QThread):
    log_line = Signal(str)
    succeeded = Signal(str, object)  # message, uninstalled InstalledApp
    failed = Signal(str)

    def __init__(self, app: InstalledApp) -> None:
        super().__init__()
        self.app = app

    def run(self) -> None:
        try:
            uninstall_installed_app(
                app=self.app,
                on_log=self.log_line.emit,
            )
            msg = f"Uninstalled {self.app.name} successfully!"
            send_desktop_toast("Fedora App Finder: Uninstalled", msg)
            self.succeeded.emit(msg, self.app)
        except (InstallError, Exception) as exc:
            self.failed.emit(str(exc))


class FedoraAppFinderWindow(QMainWindow):
    def __init__(
        self,
        downloads_dir: Optional[Path] = None,
        registry_path: Optional[Path] = None,
        auto_check_updates: bool = True,
    ) -> None:
        super().__init__()
        self.setWindowTitle("Fedora App Finder")
        self.resize(1240, 800)

        self.downloads_dir = downloads_dir or (Path.home() / "Downloads")
        self.auto_check_updates = auto_check_updates
        self.registry = InstalledAppsRegistry(registry_path)
        self.results: list[SearchResult] = []
        self.current_result: Optional[SearchResult] = None
        self._current_local_online_probe: Optional[InstalledApp] = None
        self.installed_apps: list[InstalledApp] = []
        self.current_installed: Optional[InstalledApp] = None

        self._search_worker: Optional[SearchWorker] = None
        self._install_worker: Optional[InstallWorker] = None
        self._scan_worker: Optional[PageScanWorker] = None
        self._aur_worker: Optional[AurResolveWorker] = None
        self._inspect_worker: Optional[InspectArchiveWorker] = None
        self._inspect_deb_worker: Optional[InspectDebWorker] = None
        self._local_online_worker: Optional[LocalOnlineCheckWorker] = None
        self._update_check_worker: Optional[UpdateCheckWorker] = None
        self._single_update_check_worker: Optional[SingleAppUpdateCheckWorker] = None
        self._update_app_worker: Optional[UpdateAppWorker] = None
        self._uninstall_worker: Optional[UninstallAppWorker] = None
        self._is_busy = False

        self._build_ui()

        # Discover existing installed apps (e.g. Snap UpNote, AppImages) and populate Installed Apps tab
        self.registry.discover_existing_apps()
        self.refresh_installed_apps_view()

        # Scan Downloads on startup so local installers show up immediately
        self.scan_downloads_only()

        # Background update check on startup
        if auto_check_updates and self.installed_apps:
            self.start_update_check(silent=True)

    def _build_ui(self) -> None:
        central = QWidget()
        self.setCentralWidget(central)
        root_layout = QVBoxLayout(central)
        root_layout.setContentsMargins(12, 10, 12, 12)
        root_layout.setSpacing(8)

        # --- In-App Toast Notification Banner ---
        self.toast_banner = QFrame()
        self.toast_banner.setStyleSheet(
            "QFrame { background-color: #1e3a5f; border: 1px solid #3c6eb4; border-radius: 6px; padding: 6px; }"
            "QLabel { color: #ffffff; border: none; background: transparent; }"
        )
        toast_layout = QHBoxLayout(self.toast_banner)
        toast_layout.setContentsMargins(10, 6, 10, 6)
        self.toast_label = QLabel("")
        self.toast_label.setWordWrap(True)
        toast_layout.addWidget(self.toast_label, stretch=1)

        self.toast_view_btn = QPushButton("View Updates")
        self.toast_view_btn.clicked.connect(lambda: self.tabs.setCurrentIndex(1))
        toast_layout.addWidget(self.toast_view_btn)

        toast_dismiss_btn = QPushButton("Dismiss")
        toast_dismiss_btn.clicked.connect(lambda: self.toast_banner.setVisible(False))
        toast_layout.addWidget(toast_dismiss_btn)

        self.toast_banner.setVisible(False)
        root_layout.addWidget(self.toast_banner)

        # --- Vertical Splitter (Main Tabs | Output Log) ---
        vert_splitter = QSplitter(Qt.Orientation.Vertical)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_search_tab(), "Search & Install")
        self.tabs.addTab(self._build_installed_tab(), "Installed Apps")
        vert_splitter.addWidget(self.tabs)

        # --- Bottom Output Log ---
        log_panel = QWidget()
        log_layout = QVBoxLayout(log_panel)
        log_layout.setContentsMargins(0, 4, 0, 0)
        log_layout.setSpacing(4)

        log_header = QHBoxLayout()
        self.status_label = QLabel("Ready")
        log_header.addWidget(self.status_label, stretch=1)

        self.progress_bar = QProgressBar()
        self.progress_bar.setMaximumWidth(240)
        self.progress_bar.setVisible(False)
        log_header.addWidget(self.progress_bar)

        clear_log_btn = QPushButton("Clear Log")
        clear_log_btn.clicked.connect(lambda: self.log_view.clear())
        log_header.addWidget(clear_log_btn)
        log_layout.addLayout(log_header)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        mono = QFont("Monospace")
        mono.setStyleHint(QFont.StyleHint.TypeWriter)
        mono.setPointSize(9)
        self.log_view.setFont(mono)
        self.log_view.setMaximumBlockCount(2000)
        log_layout.addWidget(self.log_view)

        vert_splitter.addWidget(log_panel)
        vert_splitter.setStretchFactor(0, 4)
        vert_splitter.setStretchFactor(1, 1)

        root_layout.addWidget(vert_splitter, stretch=1)

    def _build_search_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        # --- Top Search Bar ---
        search_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText(
            "Search Downloads, Fedora, Ubuntu/Snap, AUR & web (e.g. upnote, antigravity, obsidian, vlc)..."
        )
        self.search_input.setClearButtonEnabled(True)
        self.search_input.setMinimumHeight(36)
        self.search_input.returnPressed.connect(self.start_search)
        search_row.addWidget(self.search_input, stretch=1)

        self.search_btn = QPushButton("Search")
        self.search_btn.setMinimumHeight(36)
        self.search_btn.setDefault(True)
        self.search_btn.clicked.connect(self.start_search)
        search_row.addWidget(self.search_btn)

        self.downloads_btn = QPushButton("Scan Downloads")
        self.downloads_btn.setMinimumHeight(36)
        self.downloads_btn.setToolTip("List all installable Linux packages (.rpm, .deb, .AppImage, archives) in Downloads")
        self.downloads_btn.clicked.connect(self.scan_downloads_only)
        search_row.addWidget(self.downloads_btn)

        layout.addLayout(search_row)

        # --- Source Filter Bar ---
        self.source_checks: dict[SourceType, QCheckBox] = {}

        filter_row_1 = QHBoxLayout()
        filter_row_1.addWidget(QLabel("Fedora & Local:"))
        for src in (
            SourceType.DOWNLOADS,
            SourceType.DNF,
            SourceType.FLATHUB,
            SourceType.COPR,
            SourceType.GITHUB,
        ):
            cb = QCheckBox(src.value)
            cb.setChecked(True)
            self.source_checks[src] = cb
            filter_row_1.addWidget(cb)
        filter_row_1.addStretch(1)
        layout.addLayout(filter_row_1)

        filter_row_2 = QHBoxLayout()
        filter_row_2.addWidget(QLabel("Other Distros & Web:"))
        for src in (
            SourceType.SNAP,
            SourceType.UBUNTU,
            SourceType.AUR,
            SourceType.WEB,
        ):
            cb = QCheckBox(src.value)
            cb.setChecked(True)
            self.source_checks[src] = cb
            filter_row_2.addWidget(cb)

        filter_row_2.addStretch(1)

        self.dir_label = QLabel(f"Folder: {self.downloads_dir}")
        self.dir_label.setStyleSheet("color: gray;")
        filter_row_2.addWidget(self.dir_label)

        change_dir_btn = QPushButton("Change...")
        change_dir_btn.clicked.connect(self.choose_downloads_dir)
        filter_row_2.addWidget(change_dir_btn)

        layout.addLayout(filter_row_2)

        # --- Main Splitter (Results List | Details & Install Panel) ---
        main_splitter = QSplitter(Qt.Orientation.Horizontal)

        self.results_tree = QTreeWidget()
        self.results_tree.setColumnCount(5)
        self.results_tree.setHeaderLabels(["Application / File", "Source", "Type", "Version", "Size"])
        self.results_tree.setRootIsDecorated(False)
        self.results_tree.setAlternatingRowColors(True)
        self.results_tree.setSortingEnabled(False)
        header = self.results_tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.results_tree.currentItemChanged.connect(self.on_result_selected)
        main_splitter.addWidget(self.results_tree)

        # Right: Details & Actions
        details_frame = QFrame()
        details_frame.setFrameShape(QFrame.Shape.StyledPanel)
        details_layout = QVBoxLayout(details_frame)
        details_layout.setContentsMargins(12, 12, 12, 12)
        details_layout.setSpacing(8)

        self.detail_title = QLabel("Select an item to view details")
        title_font = QFont()
        title_font.setPointSize(13)
        title_font.setBold(True)
        self.detail_title.setFont(title_font)
        self.detail_title.setWordWrap(True)
        details_layout.addWidget(self.detail_title)

        self.detail_meta = QLabel("")
        self.detail_meta.setWordWrap(True)
        self.detail_meta.setStyleSheet("color: gray;")
        details_layout.addWidget(self.detail_meta)

        self.detail_summary = QLabel("")
        self.detail_summary.setWordWrap(True)
        details_layout.addWidget(self.detail_summary)

        self.detail_location = QLabel("")
        self.detail_location.setWordWrap(True)
        self.detail_location.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(self.detail_location)

        # Dynamic Options Group (Archive / DEB / Flatpak / COPR / Snap)
        self.options_group = QGroupBox("Fedora Install Options")
        opts_layout = QVBoxLayout(self.options_group)

        self.mode_combo = QComboBox()
        self.mode_combo.currentIndexChanged.connect(self._update_install_button_label)
        opts_layout.addWidget(self.mode_combo)

        self.copr_pkg_row = QWidget()
        copr_layout = QHBoxLayout(self.copr_pkg_row)
        copr_layout.setContentsMargins(0, 0, 0, 0)
        copr_layout.addWidget(QLabel("Package to install (optional):"))
        self.copr_pkg_input = QLineEdit()
        self.copr_pkg_input.setPlaceholderText("Leave blank to only enable COPR repo")
        copr_layout.addWidget(self.copr_pkg_input)
        opts_layout.addWidget(self.copr_pkg_row)

        self.archive_info_label = QLabel("")
        self.archive_info_label.setWordWrap(True)
        self.archive_info_label.setStyleSheet("font-size: 11px;")
        opts_layout.addWidget(self.archive_info_label)

        self.options_group.setVisible(False)
        details_layout.addWidget(self.options_group)

        # Online version check status for local files in Downloads
        self.local_online_status_label = QLabel("")
        self.local_online_status_label.setWordWrap(True)
        self.local_online_status_label.setVisible(False)
        details_layout.addWidget(self.local_online_status_label)

        self.download_latest_btn = QPushButton("Download Latest to Downloads, Build RPM & Install")
        self.download_latest_btn.setMinimumHeight(36)
        self.download_latest_btn.setStyleSheet("font-weight: bold; color: #e65100;")
        self.download_latest_btn.setVisible(False)
        self.download_latest_btn.clicked.connect(self.on_download_latest_for_local)
        details_layout.addWidget(self.download_latest_btn)

        # --- Fedora Application Menu Integration Options (Enabled by Default!) ---
        self.menu_group = QGroupBox("Fedora Application Menu")
        menu_layout = QVBoxLayout(self.menu_group)

        self.add_to_menu_cb = QCheckBox("Add application to Fedora menu under the appropriate category")
        self.add_to_menu_cb.setChecked(True)
        self.add_to_menu_cb.toggled.connect(lambda checked: self.menu_category_combo.setEnabled(checked))
        menu_layout.addWidget(self.add_to_menu_cb)

        cat_row = QHBoxLayout()
        cat_row.addWidget(QLabel("Menu category:"))
        self.menu_category_combo = QComboBox()
        for cat in MENU_CATEGORY_CHOICES:
            self.menu_category_combo.addItem(cat)
        cat_row.addWidget(self.menu_category_combo, stretch=1)
        menu_layout.addLayout(cat_row)

        details_layout.addWidget(self.menu_group)

        # Action Buttons
        btn_row = QHBoxLayout()
        self.install_btn = QPushButton("Install on Fedora")
        self.install_btn.setMinimumHeight(38)
        self.install_btn.setEnabled(False)
        self.install_btn.setStyleSheet("font-weight: bold;")
        self.install_btn.clicked.connect(self.on_primary_action)
        btn_row.addWidget(self.install_btn, stretch=1)

        self.search_uninstall_btn = QPushButton("Uninstall")
        self.search_uninstall_btn.setMinimumHeight(38)
        self.search_uninstall_btn.setVisible(False)
        self.search_uninstall_btn.setStyleSheet(
            "QPushButton:enabled { color: #ffffff; background-color: #c62828; border: 1px solid #8e0000; "
            "border-radius: 4px; padding: 6px 12px; font-weight: bold; }"
            "QPushButton:enabled:hover { background-color: #b71c1c; }"
        )
        self.search_uninstall_btn.clicked.connect(self.on_uninstall_from_search)
        btn_row.addWidget(self.search_uninstall_btn)

        self.secondary_btn = QPushButton("Open Link")
        self.secondary_btn.setMinimumHeight(38)
        self.secondary_btn.setVisible(False)
        self.secondary_btn.clicked.connect(self.on_secondary_action)
        btn_row.addWidget(self.secondary_btn)

        details_layout.addLayout(btn_row)
        details_layout.addStretch(1)

        main_splitter.addWidget(details_frame)
        main_splitter.setStretchFactor(0, 3)
        main_splitter.setStretchFactor(1, 2)

        layout.addWidget(main_splitter, stretch=1)
        return tab

    def _build_installed_tab(self) -> QWidget:
        tab = QWidget()
        layout = QVBoxLayout(tab)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(8)

        # Toolbar
        top_row = QHBoxLayout()
        self.check_updates_btn = QPushButton("Check for Updates")
        self.check_updates_btn.setMinimumHeight(34)
        self.check_updates_btn.clicked.connect(lambda: self.start_update_check(silent=False))
        top_row.addWidget(self.check_updates_btn)

        self.update_all_btn = QPushButton("Update All")
        self.update_all_btn.setMinimumHeight(34)
        self.update_all_btn.setEnabled(False)
        self.update_all_btn.clicked.connect(self.on_update_all)
        top_row.addWidget(self.update_all_btn)

        self.discover_btn = QPushButton("Refresh / Discover Installed")
        self.discover_btn.setMinimumHeight(34)
        self.discover_btn.setToolTip("Scan for Snaps, AppImages, and local apps installed on this machine")
        self.discover_btn.clicked.connect(self.on_discover_installed)
        top_row.addWidget(self.discover_btn)

        top_row.addStretch(1)

        self.installed_summary_label = QLabel("0 installed app(s)")
        self.installed_summary_label.setStyleSheet("color: gray;")
        top_row.addWidget(self.installed_summary_label)

        layout.addLayout(top_row)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.installed_tree = QTreeWidget()
        self.installed_tree.setColumnCount(5)
        self.installed_tree.setHeaderLabels(["Application", "Source", "Installed Version", "Update Status", "Fedora Menu"])
        self.installed_tree.setRootIsDecorated(False)
        self.installed_tree.setAlternatingRowColors(True)
        hdr = self.installed_tree.header()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.installed_tree.currentItemChanged.connect(self.on_installed_selected)
        self.installed_tree.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.installed_tree.customContextMenuRequested.connect(self.on_installed_context_menu)
        splitter.addWidget(self.installed_tree)

        # Right: Installed App Actions
        panel = QFrame()
        panel.setFrameShape(QFrame.Shape.StyledPanel)
        p_layout = QVBoxLayout(panel)
        p_layout.setContentsMargins(12, 12, 12, 12)
        p_layout.setSpacing(8)

        self.inst_title = QLabel("Select an installed app")
        tf = QFont()
        tf.setPointSize(13)
        tf.setBold(True)
        self.inst_title.setFont(tf)
        self.inst_title.setWordWrap(True)
        p_layout.addWidget(self.inst_title)

        self.inst_meta = QLabel("")
        self.inst_meta.setWordWrap(True)
        self.inst_meta.setStyleSheet("color: gray;")
        p_layout.addWidget(self.inst_meta)

        self.inst_update_badge = QLabel("")
        self.inst_update_badge.setWordWrap(True)
        p_layout.addWidget(self.inst_update_badge)

        self.inst_source_label = QLabel("")
        self.inst_source_label.setWordWrap(True)
        self.inst_source_label.setStyleSheet("color: gray; font-size: 11px;")
        self.inst_source_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        p_layout.addWidget(self.inst_source_label)

        self.inst_desktop_label = QLabel("")
        self.inst_desktop_label.setWordWrap(True)
        self.inst_desktop_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        p_layout.addWidget(self.inst_desktop_label)

        # Update Action & Online Source Config
        self.update_one_btn = QPushButton("Update to Latest Release")
        self.update_one_btn.setMinimumHeight(36)
        self.update_one_btn.setEnabled(False)
        self.update_one_btn.setStyleSheet("font-weight: bold;")
        self.update_one_btn.clicked.connect(self.on_update_selected)
        p_layout.addWidget(self.update_one_btn)

        self.set_source_btn = QPushButton("Set Online Source...")
        self.set_source_btn.setMinimumHeight(32)
        self.set_source_btn.setEnabled(False)
        self.set_source_btn.setToolTip(
            "Link or override the online update source (download page URL, update feed URL, GitHub owner/repo, or aur:package)"
        )
        self.set_source_btn.clicked.connect(self.on_set_online_source)
        p_layout.addWidget(self.set_source_btn)

        # Menu Integration Box (Add / Fix / Remove menu entry after install!)
        inst_menu_box = QGroupBox("Fedora Menu Entry")
        imb_layout = QVBoxLayout(inst_menu_box)

        cat_row = QHBoxLayout()
        cat_row.addWidget(QLabel("Category:"))
        self.inst_category_combo = QComboBox()
        for cat in MENU_CATEGORY_CHOICES:
            self.inst_category_combo.addItem(cat)
        cat_row.addWidget(self.inst_category_combo, stretch=1)
        imb_layout.addLayout(cat_row)

        menu_btn_row = QHBoxLayout()
        self.add_menu_entry_btn = QPushButton("Add to Fedora Menu")
        self.add_menu_entry_btn.setMinimumHeight(34)
        self.add_menu_entry_btn.setEnabled(False)
        self.add_menu_entry_btn.clicked.connect(self.on_add_to_menu)
        menu_btn_row.addWidget(self.add_menu_entry_btn, stretch=1)

        self.remove_menu_entry_btn = QPushButton("Remove from Menu")
        self.remove_menu_entry_btn.setMinimumHeight(34)
        self.remove_menu_entry_btn.setEnabled(False)
        self.remove_menu_entry_btn.clicked.connect(self.on_remove_from_menu)
        menu_btn_row.addWidget(self.remove_menu_entry_btn)
        imb_layout.addLayout(menu_btn_row)

        p_layout.addWidget(inst_menu_box)

        # Launch, Uninstall & Forget buttons
        misc_row = QHBoxLayout()
        self.launch_app_btn = QPushButton("Launch App")
        self.launch_app_btn.setMinimumHeight(34)
        self.launch_app_btn.setEnabled(False)
        self.launch_app_btn.clicked.connect(self.on_launch_selected)
        misc_row.addWidget(self.launch_app_btn, stretch=1)

        self.forget_app_btn = QPushButton("Remove from List")
        self.forget_app_btn.setMinimumHeight(34)
        self.forget_app_btn.setEnabled(False)
        self.forget_app_btn.setToolTip("Remove from Fedora App Finder's list without uninstalling the application")
        self.forget_app_btn.clicked.connect(self.on_forget_selected)
        misc_row.addWidget(self.forget_app_btn)
        p_layout.addLayout(misc_row)

        self.uninstall_app_btn = QPushButton("Uninstall Application")
        self.uninstall_app_btn.setMinimumHeight(36)
        self.uninstall_app_btn.setEnabled(False)
        self.uninstall_app_btn.setToolTip("Uninstall this application from Fedora and remove it from the list")
        self.uninstall_app_btn.setStyleSheet(
            "QPushButton:enabled { color: #ffffff; background-color: #c62828; border: 1px solid #8e0000; "
            "border-radius: 4px; padding: 6px 12px; font-weight: bold; }"
            "QPushButton:enabled:hover { background-color: #b71c1c; }"
        )
        self.uninstall_app_btn.clicked.connect(self.on_uninstall_selected)
        p_layout.addWidget(self.uninstall_app_btn)

        p_layout.addStretch(1)

        splitter.addWidget(panel)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)

        layout.addWidget(splitter, stretch=1)
        return tab

    # ------------------------------------------------------------------
    # Shared helpers
    # ------------------------------------------------------------------
    def show_in_app_toast(self, message: str, show_updates_btn: bool = False) -> None:
        self.toast_label.setText(message)
        self.toast_view_btn.setVisible(show_updates_btn)
        self.toast_banner.setVisible(True)

    def append_log(self, text: str) -> None:
        self.log_view.appendPlainText(text)
        sb = self.log_view.verticalScrollBar()
        sb.setValue(sb.maximum())

    def _can_remove_menu_for_app(self, app: Optional[InstalledApp]) -> bool:
        if not app or not app.desktop_entry_path:
            return False
        try:
            return Path(app.desktop_entry_path).parent.resolve() == (Path.home() / ".local/share/applications").resolve()
        except OSError:
            return False

    def _refresh_search_uninstall_state(self) -> None:
        matched = self.registry.find_matching_app(self.current_result) if self.current_result else None
        if matched and can_uninstall_app(matched):
            self.search_uninstall_btn.setVisible(True)
            self.search_uninstall_btn.setEnabled(not self._is_busy)
            self.search_uninstall_btn.setToolTip(f"Uninstall {matched.name} (currently installed)")
        else:
            self.search_uninstall_btn.setVisible(False)
            self.search_uninstall_btn.setEnabled(False)

    def set_busy(self, busy: bool, status: str = "") -> None:
        self._is_busy = busy
        self.search_btn.setEnabled(not busy)
        self.downloads_btn.setEnabled(not busy)
        self.check_updates_btn.setEnabled(not busy)
        self.discover_btn.setEnabled(not busy)
        self.install_btn.setEnabled((not busy) and (self.current_result is not None))
        self.download_latest_btn.setEnabled((not busy) and (self._current_local_online_probe is not None))
        self._refresh_search_uninstall_state()
        has_inst = self.current_installed is not None
        self.update_one_btn.setEnabled((not busy) and has_inst)
        self.set_source_btn.setEnabled(
            (not busy)
            and has_inst
            and (
                self.current_installed.kind  # type: ignore[union-attr]
                not in (ArtifactKind.SNAP.value, ArtifactKind.DNF_PACKAGE.value, ArtifactKind.FLATPAK.value)
            )
        )
        has_updates = any(a.update_available for a in self.installed_apps)
        self.update_all_btn.setEnabled((not busy) and has_updates)
        self.add_menu_entry_btn.setEnabled((not busy) and has_inst)
        self.remove_menu_entry_btn.setEnabled((not busy) and self._can_remove_menu_for_app(self.current_installed))
        self.launch_app_btn.setEnabled((not busy) and has_inst)
        self.forget_app_btn.setEnabled((not busy) and has_inst)
        self.uninstall_app_btn.setEnabled(
            (not busy) and has_inst and can_uninstall_app(self.current_installed)  # type: ignore[arg-type]
        )
        if status:
            self.status_label.setText(status)
        self.progress_bar.setVisible(busy)
        if busy:
            self.progress_bar.setRange(0, 0)
        else:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(0)

    # ------------------------------------------------------------------
    # Search & Install Tab Logic
    # ------------------------------------------------------------------
    def choose_downloads_dir(self) -> None:
        chosen = QFileDialog.getExistingDirectory(self, "Choose Downloads Folder", str(self.downloads_dir))
        if chosen:
            self.downloads_dir = Path(chosen)
            self.dir_label.setText(f"Folder: {self.downloads_dir}")
            self.scan_downloads_only()

    def scan_downloads_only(self) -> None:
        query = self.search_input.text().strip()
        self._run_search(query, [SourceType.DOWNLOADS])

    def start_search(self) -> None:
        query = self.search_input.text().strip()
        enabled = [src for src, cb in self.source_checks.items() if cb.isChecked()]
        if not enabled:
            QMessageBox.information(self, "No Sources Selected", "Please select at least one search source.")
            return
        if not query:
            enabled = [SourceType.DOWNLOADS]
        self._run_search(query, enabled)

    def _run_search(self, query: str, sources: list[SourceType]) -> None:
        if self._search_worker and self._search_worker.isRunning():
            return
        src_names = ", ".join(s.value for s in sources)
        self.set_busy(True, f"Searching ({src_names})...")
        self.append_log(f"Searching for '{query or '*'}' across: {src_names}")

        self._search_worker = SearchWorker(query, sources, self.downloads_dir)
        self._search_worker.log_message.connect(self.append_log)
        self._search_worker.finished_results.connect(self._on_search_done)
        self._search_worker.start()

    def _on_search_done(self, results: list[SearchResult]) -> None:
        self.results = results
        self._populate_tree(results)
        self.set_busy(False, f"Found {len(results)} Linux result(s).")
        self.append_log(f"Search complete: {len(results)} result(s).")

    def _populate_tree(self, results: list[SearchResult]) -> None:
        self.results_tree.clear()
        self.current_result = None
        self.install_btn.setEnabled(False)
        self._refresh_search_uninstall_state()
        for idx, res in enumerate(results):
            item = QTreeWidgetItem([res.name, res.source.value, res.badge_text, res.version, res.display_size])
            item.setData(0, Qt.ItemDataRole.UserRole, idx)
            color = SOURCE_COLORS.get(res.source)
            if color:
                item.setForeground(1, QColor(color))
            self.results_tree.addTopLevelItem(item)
        if self.results_tree.topLevelItemCount() > 0:
            self.results_tree.setCurrentItem(self.results_tree.topLevelItem(0))

    def on_result_selected(self, current: Optional[QTreeWidgetItem], _prev: Optional[QTreeWidgetItem]) -> None:
        if current is None:
            self.current_result = None
            self.install_btn.setEnabled(False)
            self._refresh_search_uninstall_state()
            return
        idx = current.data(0, Qt.ItemDataRole.UserRole)
        if idx is None or idx >= len(self.results):
            return
        res = self.results[idx]
        self.current_result = res

        self.detail_title.setText(res.name)
        meta_parts = [f"Source: {res.source.value}", f"Type: {res.badge_text}"]
        if res.version:
            meta_parts.append(f"Version: {res.version}")
        if res.arch:
            meta_parts.append(f"Arch: {res.arch}")
        if res.display_size:
            meta_parts.append(f"Size: {res.display_size}")
        self.detail_meta.setText("  •  ".join(meta_parts))
        self.detail_summary.setText(res.summary or "No description available.")

        if res.local_path:
            self.detail_location.setText(f"Local file: {res.local_path}")
        elif res.download_url:
            self.detail_location.setText(f"Download URL: {res.download_url}")
        elif res.package_id:
            self.detail_location.setText(f"Package ID: {res.package_id}")
        elif res.homepage_url:
            self.detail_location.setText(f"Page URL: {res.homepage_url}")
        else:
            self.detail_location.setText("")

        # Configure options panel for result kind
        self.mode_combo.blockSignals(True)
        self.mode_combo.clear()
        self.mode_combo.setVisible(True)
        self.copr_pkg_row.setVisible(False)
        self.archive_info_label.setText("")
        self.options_group.setVisible(False)
        self._current_local_online_probe = None
        self.local_online_status_label.setText("")
        self.local_online_status_label.setVisible(False)
        self.download_latest_btn.setVisible(False)

        is_installable = res.kind not in (ArtifactKind.WEB_PAGE, ArtifactKind.AUR_PACKAGE)
        self.menu_group.setVisible(is_installable)

        if res.kind == ArtifactKind.ARCHIVE:
            self.options_group.setVisible(True)
            self.mode_combo.addItem("Build & Install Fedora RPM (Recommended)", ("rpm_install", InstallMode.ARCHIVE_RPM))
            self.mode_combo.addItem("Build Fedora RPM Only (Save to ~/rpmbuild/RPMS)", ("rpm_only", InstallMode.ARCHIVE_RPM))
            self.mode_combo.addItem("Install Locally to ~/.local/opt (No Root)", ("local", InstallMode.ARCHIVE_LOCAL))
            if res.local_path and res.local_path.is_file():
                self.archive_info_label.setText("Inspecting archive metadata...")
                self._inspect_local_archive(res.local_path)
            else:
                self.archive_info_label.setText("Archive will be downloaded to Downloads, inspected automatically, and packaged/installed.")
        elif res.kind in (ArtifactKind.DEB, ArtifactKind.UBUNTU_PACKAGE):
            self.options_group.setVisible(True)
            self.mode_combo.addItem("Convert .deb to Fedora RPM & Install (Recommended)", ("deb_rpm_install", InstallMode.DEB_RPM))
            self.mode_combo.addItem("Convert .deb to Fedora RPM Only (Save to ~/rpmbuild/RPMS)", ("deb_rpm_only", InstallMode.DEB_RPM))
            self.mode_combo.addItem("Extract Locally to ~/.local/opt (No Root)", ("deb_local", InstallMode.DEB_LOCAL))
            if res.local_path and res.local_path.is_file():
                self.archive_info_label.setText("Inspecting Ubuntu/Debian .deb package...")
                self._inspect_local_deb(res.local_path)
            elif res.kind == ArtifactKind.UBUNTU_PACKAGE:
                self.archive_info_label.setText(
                    "Will fetch the direct Ubuntu .deb mirror, repack it into a native Fedora RPM (no system dir conflicts), and install via DNF."
                )
            else:
                self.archive_info_label.setText(
                    "Ubuntu/Debian .deb will be downloaded, converted into a native Fedora RPM (preserving icons, desktop entries & Electron sandbox), and installed."
                )
        elif res.kind == ArtifactKind.SNAP:
            self.options_group.setVisible(True)
            self.mode_combo.setVisible(False)
            confinement = str(res.extra.get("confinement") or "strict")
            snap_ready = bool(shutil.which("snap"))
            status_note = (
                "snapd is already installed on this Fedora system."
                if snap_ready
                else "snapd is not installed yet — Fedora App Finder will automatically install & enable snapd via DNF before installing this Snap."
            )
            self.archive_info_label.setText(f"Confinement: {confinement}\n{status_note}")
        elif res.kind in (ArtifactKind.FLATPAK, ArtifactKind.FLATPAKREF):
            self.options_group.setVisible(True)
            self.mode_combo.addItem("Install for Current User (Recommended, No Root)", ("fp_user", InstallMode.FLATPAK_USER))
            self.mode_combo.addItem("Install System-Wide (Requires Admin)", ("fp_sys", InstallMode.FLATPAK_SYSTEM))
        elif res.kind == ArtifactKind.COPR_REPO:
            self.options_group.setVisible(True)
            self.mode_combo.addItem("Enable COPR Repository & Install Package", ("copr", InstallMode.DEFAULT))
            self.copr_pkg_row.setVisible(True)
            self.copr_pkg_input.setText(str(res.extra.get("project_name") or ""))

        self.mode_combo.blockSignals(False)

        if res.homepage_url:
            self.secondary_btn.setText("Open in Browser")
            self.secondary_btn.setVisible(True)
        elif res.local_path:
            self.secondary_btn.setText("Open Folder")
            self.secondary_btn.setVisible(True)
        else:
            self.secondary_btn.setVisible(False)

        self._update_install_button_label()
        self.install_btn.setEnabled(not self._is_busy)
        self._refresh_search_uninstall_state()

    def _inspect_local_archive(self, path: Path) -> None:
        self._inspect_worker = InspectArchiveWorker(path)
        self._inspect_worker.inspected.connect(self._on_archive_inspected)
        self._inspect_worker.failed.connect(lambda err: self.archive_info_label.setText(f"Could not inspect archive: {err}"))
        self._inspect_worker.start()

    def _on_archive_inspected(self, meta: ArchiveMetadata, path_str: str) -> None:
        if not self.current_result or str(self.current_result.local_path) != path_str:
            return
        lines = [
            f"Detected App: {meta.app_name} (slug: {meta.slug}, version: {meta.version})",
            f"Executable: {meta.main_executable or 'Not auto-detected'}"
            + (f"  |  CLI: {meta.cli_executable}" if meta.cli_executable else ""),
            f"Icon: {meta.icon_relpath or (f'{meta.asar_relpath}:{meta.asar_icon_entry}' if meta.asar_icon_entry else 'Default')}",
        ]
        if meta.has_chrome_sandbox:
            lines.append("Electron chrome-sandbox detected (RPM build sets 4755 root:root automatically).")
        if meta.update_feed_url:
            lines.append(f"Update feed: {meta.update_feed_url}")
        elif meta.github_repo:
            lines.append(f"GitHub repo: {meta.github_repo}")
        elif meta.homepage_url:
            lines.append(f"Homepage: {meta.homepage_url}")
        self.archive_info_label.setText("\n".join(lines))

        if self.auto_check_updates and self.current_result.local_path:
            self._start_local_online_check(
                app_name=meta.app_name,
                slug=meta.slug,
                version=meta.version,
                kind=ArtifactKind.ARCHIVE,
                local_path=self.current_result.local_path,
                homepage_url=meta.homepage_url,
                github_repo=meta.github_repo,
                update_feed_url=meta.update_feed_url,
            )

    def _inspect_local_deb(self, path: Path) -> None:
        self._inspect_deb_worker = InspectDebWorker(path)
        self._inspect_deb_worker.inspected.connect(self._on_deb_inspected)
        self._inspect_deb_worker.failed.connect(lambda err: self.archive_info_label.setText(f"Could not inspect .deb: {err}"))
        self._inspect_deb_worker.start()

    def _on_deb_inspected(self, meta: DebMetadata, path_str: str) -> None:
        if not self.current_result or str(self.current_result.local_path) != path_str:
            return
        lines = [
            f"Ubuntu/Debian Package: {meta.package_name} (version: {meta.version}, arch: {meta.architecture})",
            f"Desktop Entries: {', '.join(Path(p).name for p in meta.desktop_files) or 'None detected'}",
        ]
        if meta.has_chrome_sandbox:
            lines.append("Electron chrome-sandbox detected (RPM conversion sets 4755 root:root automatically).")
        if meta.homepage:
            lines.append(f"Homepage: {meta.homepage}")
        self.archive_info_label.setText("\n".join(lines))

        if self.auto_check_updates and self.current_result.local_path:
            self._start_local_online_check(
                app_name=meta.package_name,
                slug=meta.slug,
                version=meta.version,
                kind=ArtifactKind.DEB,
                local_path=self.current_result.local_path,
                homepage_url=meta.homepage,
            )

    def _start_local_online_check(
        self,
        app_name: str,
        slug: str,
        version: str,
        kind: ArtifactKind,
        local_path: Path,
        homepage_url: str = "",
        github_repo: str = "",
        update_feed_url: str = "",
    ) -> None:
        self.local_online_status_label.setText("Checking online source for newer version...")
        self.local_online_status_label.setStyleSheet("color: gray; font-size: 11px;")
        self.local_online_status_label.setVisible(True)
        self.download_latest_btn.setVisible(False)
        self._local_online_worker = LocalOnlineCheckWorker(
            app_name=app_name,
            slug=slug,
            version=version,
            kind=kind,
            local_path=local_path,
            homepage_url=homepage_url,
            github_repo=github_repo,
            update_feed_url=update_feed_url,
        )
        self._local_online_worker.checked.connect(self._on_local_online_checked)
        self._local_online_worker.start()

    def _on_local_online_checked(self, probe: object, path_str: str) -> None:
        if not isinstance(probe, InstalledApp):
            return
        if not self.current_result or str(self.current_result.local_path) != path_str:
            return
        self._current_local_online_probe = probe
        if probe.update_available:
            src = f" via {probe.update_source_label}" if probe.update_source_label else ""
            self.local_online_status_label.setText(
                f"Newer version available online: {probe.latest_version}{src} (local file is {probe.version})"
            )
            self.local_online_status_label.setStyleSheet("color: #e65100; font-weight: bold;")
            self.local_online_status_label.setVisible(True)
            if probe.update_url:
                self.download_latest_btn.setText(
                    f"Download Latest ({probe.latest_version}) to Downloads, Build RPM & Install"
                )
                self.download_latest_btn.setVisible(True)
                self.download_latest_btn.setEnabled(not (self._install_worker and self._install_worker.isRunning()))
        elif probe.update_source_label:
            self.local_online_status_label.setText(
                f"Online check ({probe.update_source_label}): Local file ({probe.version}) is up to date."
            )
            self.local_online_status_label.setStyleSheet("color: #2e7d32;")
            self.local_online_status_label.setVisible(True)
        else:
            self.local_online_status_label.setText("Online check: No automatic online source detected for this file.")
            self.local_online_status_label.setStyleSheet("color: gray; font-size: 11px;")
            self.local_online_status_label.setVisible(True)

    def on_download_latest_for_local(self) -> None:
        probe = self._current_local_online_probe
        if not probe or not probe.update_url:
            return
        fname = Path(probe.update_url.split("?", 1)[0]).name
        dl_kind = classify_filename(fname) or ArtifactKind(probe.kind)
        if dl_kind == ArtifactKind.ARCHIVE:
            mode = InstallMode.ARCHIVE_RPM
        elif dl_kind == ArtifactKind.DEB:
            mode = InstallMode.DEB_RPM
        else:
            mode = InstallMode.DEFAULT

        online_res = SearchResult(
            name=probe.name,
            source=SourceType.DOWNLOADS,
            kind=dl_kind,
            summary=f"Latest release ({probe.latest_version}) downloaded to {self.downloads_dir}",
            version=probe.latest_version or probe.version,
            download_url=probe.update_url,
            homepage_url=probe.homepage_url or None,
            extra={
                "repo": probe.github_repo,
                "aur_pkgbase": probe.aur_pkgbase,
                "update_feed_url": probe.update_feed_url,
                "update_source_label": probe.update_source_label,
            },
        )
        add_to_menu = self.add_to_menu_cb.isChecked()
        menu_cat = self.menu_category_combo.currentText()

        self.set_busy(True, f"Downloading {probe.name} {probe.latest_version} to Downloads, building RPM & installing...")
        self.append_log(
            f"--- Downloading latest {probe.name} ({probe.latest_version}) to {self.downloads_dir}, building RPM & installing ---"
        )
        self._install_worker = InstallWorker(
            result=online_res,
            mode=mode,
            downloads_dir=self.downloads_dir,
            add_to_menu=add_to_menu,
            menu_category=menu_cat,
        )
        self._install_worker.log_line.connect(self.append_log)
        self._install_worker.progress.connect(self._on_progress)
        self._install_worker.succeeded.connect(self._on_install_success)
        self._install_worker.failed.connect(self._on_install_error)
        self._install_worker.start()

    def _update_install_button_label(self) -> None:
        res = self.current_result
        if res is None:
            self.install_btn.setText("Install on Fedora")
            return
        if res.kind == ArtifactKind.WEB_PAGE:
            self.install_btn.setText("Scan Page for Linux Downloads")
        elif res.kind == ArtifactKind.AUR_PACKAGE:
            self.install_btn.setText("Extract Upstream Linux Download")
        elif res.kind == ArtifactKind.SNAP:
            self.install_btn.setText("Install Snap on Fedora")
        elif res.kind in (ArtifactKind.DEB, ArtifactKind.UBUNTU_PACKAGE):
            data = self.mode_combo.currentData()
            tag = data[0] if data else "deb_rpm_install"
            prefix = "" if res.local_path else "Download & "
            if tag == "deb_rpm_only":
                self.install_btn.setText(f"{prefix}Convert .deb to RPM")
            elif tag == "deb_local":
                self.install_btn.setText(f"{prefix}Extract to ~/.local")
            else:
                self.install_btn.setText(f"{prefix}Convert .deb & Install RPM")
        elif res.kind == ArtifactKind.ARCHIVE:
            data = self.mode_combo.currentData()
            tag = data[0] if data else "rpm_install"
            prefix = "" if res.local_path else "Download, "
            if tag == "rpm_only":
                self.install_btn.setText(f"{prefix}Build RPM")
            elif tag == "local":
                self.install_btn.setText(f"{prefix}Install to ~/.local")
            else:
                self.install_btn.setText(f"{prefix}Build & Install RPM")
        elif res.kind == ArtifactKind.COPR_REPO:
            self.install_btn.setText("Enable COPR & Install")
        elif res.local_path:
            self.install_btn.setText("Install on Fedora")
        elif res.download_url:
            self.install_btn.setText("Download & Install on Fedora")
        else:
            self.install_btn.setText("Install on Fedora")

    def on_secondary_action(self) -> None:
        res = self.current_result
        if not res:
            return
        if res.homepage_url:
            webbrowser.open(res.homepage_url)
        elif res.local_path:
            webbrowser.open(res.local_path.parent.as_uri())

    def on_primary_action(self) -> None:
        res = self.current_result
        if not res:
            return

        if res.kind == ArtifactKind.WEB_PAGE and res.homepage_url:
            self._scan_webpage(res.homepage_url)
            return

        if res.kind == ArtifactKind.AUR_PACKAGE and res.package_id:
            self._resolve_aur(res.package_id)
            return

        if res.kind == ArtifactKind.SHELL_INSTALLER:
            reply = QMessageBox.warning(
                self,
                "Confirm Script Execution",
                f"You are about to run an installer script:\n\n{res.local_path or res.download_url}\n\n"
                "Only run shell scripts from sources you trust. Continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        mode = InstallMode.DEFAULT
        build_rpm_only = False
        copr_pkg: Optional[str] = None

        data = self.mode_combo.currentData()
        if data:
            tag, mode = data
            build_rpm_only = tag in ("rpm_only", "deb_rpm_only")
        if res.kind == ArtifactKind.COPR_REPO:
            copr_pkg = self.copr_pkg_input.text().strip() or None

        add_to_menu = self.add_to_menu_cb.isChecked()
        menu_cat = self.menu_category_combo.currentText()

        self.set_busy(True, f"Installing {res.name}...")
        self.append_log(f"--- Starting action for {res.name} (add_to_menu={add_to_menu}, category={menu_cat}) ---")
        self._install_worker = InstallWorker(
            result=res,
            mode=mode,
            downloads_dir=self.downloads_dir,
            copr_package=copr_pkg,
            build_rpm_only=build_rpm_only,
            add_to_menu=add_to_menu,
            menu_category=menu_cat,
        )
        self._install_worker.log_line.connect(self.append_log)
        self._install_worker.progress.connect(self._on_progress)
        self._install_worker.succeeded.connect(self._on_install_success)
        self._install_worker.failed.connect(self._on_install_error)
        self._install_worker.start()

    def _scan_webpage(self, url: str) -> None:
        self.set_busy(True, f"Scanning {url} for Linux/Ubuntu download links...")
        self.append_log(f"Scanning webpage for Linux downloads (.rpm, .deb, .AppImage, archives): {url}")
        self._scan_worker = PageScanWorker(url)
        self._scan_worker.finished_links.connect(self._on_page_scanned)
        self._scan_worker.failed.connect(self._on_page_scan_error)
        self._scan_worker.start()

    def _on_page_scanned(self, links: list[SearchResult], url: str) -> None:
        self.set_busy(False, f"Found {len(links)} direct Linux download link(s).")
        if not links:
            self.append_log(f"No direct Linux download links found on {url}. You can open it in your browser.")
            QMessageBox.information(
                self,
                "No Direct Links Found",
                "No direct .rpm, .deb, .AppImage, or Linux archive links were detected on that page.\n"
                "Click 'Open in Browser' to download it manually into ~/Downloads, then click 'Scan Downloads'.",
            )
            return
        self.append_log(f"Found {len(links)} direct Linux download(s) on {url}; adding to top of results.")
        self.results = links + self.results
        self._populate_tree(self.results)

    def _on_page_scan_error(self, err: str) -> None:
        self.set_busy(False, "Operation failed.")
        self.append_log(f"Error: {err}")
        QMessageBox.warning(self, "Error", f"Could not complete request:\n{err}")

    def _resolve_aur(self, pkgbase: str) -> None:
        self.set_busy(True, f"Reading Arch AUR .SRCINFO for {pkgbase}...")
        self.append_log(f"Extracting upstream Linux download URLs from AUR package '{pkgbase}'...")
        self._aur_worker = AurResolveWorker(pkgbase)
        self._aur_worker.finished_links.connect(self._on_aur_resolved)
        self._aur_worker.failed.connect(self._on_page_scan_error)
        self._aur_worker.start()

    def _on_aur_resolved(self, links: list[SearchResult], pkgbase: str) -> None:
        self.set_busy(False, f"Extracted {len(links)} upstream Linux download(s) from AUR '{pkgbase}'.")
        if not links:
            self.append_log(f"No direct binary Linux URLs found in AUR '{pkgbase}' (it may build from source).")
            QMessageBox.information(
                self,
                "No Binary Download Found in AUR",
                f"AUR package '{pkgbase}' does not list a direct .AppImage, .deb, .rpm, or prebuilt archive URL in its .SRCINFO.",
            )
            return
        self.append_log(f"Found {len(links)} upstream Linux package(s) in AUR '{pkgbase}'; adding to top of results.")
        self.results = links + self.results
        self._populate_tree(self.results)

    def _on_progress(self, pct: int) -> None:
        self.progress_bar.setVisible(True)
        if pct < 0:
            self.progress_bar.setRange(0, 0)
        else:
            self.progress_bar.setRange(0, 100)
            self.progress_bar.setValue(pct)

    def _on_install_success(self, msg: str, installed: object) -> None:
        if isinstance(installed, InstalledApp):
            self.registry.upsert(installed)
            self.refresh_installed_apps_view()
        self.set_busy(False, msg)
        self.append_log(f"SUCCESS: {msg}")
        self.show_in_app_toast(msg, show_updates_btn=isinstance(installed, InstalledApp))
        QMessageBox.information(self, "Success", msg)
        if isinstance(installed, InstalledApp) and self.auto_check_updates and installed.source == SourceType.DOWNLOADS.value:
            self._check_single_app_online(installed)

    def _on_install_error(self, err: str) -> None:
        self.set_busy(False, "Installation failed.")
        self.append_log(f"ERROR: {err}")
        QMessageBox.critical(self, "Installation Failed", err)

    # ------------------------------------------------------------------
    # Installed Apps Tab Logic (Listing, Updates, Post-Install Menu Entry)
    # ------------------------------------------------------------------
    def refresh_installed_apps_view(self) -> None:
        self.registry.refresh_menu_statuses()
        self.installed_apps = self.registry.list_apps()
        prev_id = self.current_installed.app_id if self.current_installed else None

        self.installed_tree.clear()
        self.current_installed = None

        updates_count = 0
        select_item: Optional[QTreeWidgetItem] = None

        for idx, app in enumerate(self.installed_apps):
            if app.update_available:
                updates_count += 1
                upd_text = f"Update available: {app.latest_version or 'newer'}"
            else:
                upd_text = app.update_note or "Up to date"

            menu_text = f"In Menu ({app.menu_category})" if app.in_menu else "Not in Menu"
            item = QTreeWidgetItem([app.name, app.source, app.version or "—", upd_text, menu_text])
            item.setData(0, Qt.ItemDataRole.UserRole, idx)

            if app.update_available:
                bold = QFont()
                bold.setBold(True)
                item.setFont(3, bold)
                item.setForeground(3, QColor("#e65100"))
            elif upd_text.startswith("Up to date"):
                item.setForeground(3, QColor("#2e7d32"))

            if app.in_menu:
                item.setForeground(4, QColor("#2e7d32"))
            else:
                item.setForeground(4, QColor("#ef6c00"))

            self.installed_tree.addTopLevelItem(item)
            if prev_id and app.app_id == prev_id:
                select_item = item

        # Update tab title badge & summary
        if updates_count > 0:
            self.tabs.setTabText(1, f"Installed Apps ({len(self.installed_apps)} • {updates_count} update{'s' if updates_count != 1 else ''})")
            self.installed_summary_label.setText(f"{len(self.installed_apps)} installed • {updates_count} update(s) available")
        else:
            self.tabs.setTabText(1, f"Installed Apps ({len(self.installed_apps)})")
            self.installed_summary_label.setText(f"{len(self.installed_apps)} installed app(s)")

        self.update_all_btn.setEnabled(updates_count > 0)

        if select_item is not None:
            self.installed_tree.setCurrentItem(select_item)
        elif self.installed_tree.topLevelItemCount() > 0:
            self.installed_tree.setCurrentItem(self.installed_tree.topLevelItem(0))
        else:
            self.inst_title.setText("No installed apps tracked yet")
            self.inst_meta.setText("Apps you install via Fedora App Finder (plus discovered Snaps & AppImages) appear here.")
            self.inst_update_badge.setText("")
            self.inst_source_label.setText("")
            self.inst_desktop_label.setText("")
            self.update_one_btn.setEnabled(False)
            self.set_source_btn.setEnabled(False)
            self.add_menu_entry_btn.setEnabled(False)
            self.remove_menu_entry_btn.setEnabled(False)
            self.launch_app_btn.setEnabled(False)
            self.forget_app_btn.setEnabled(False)
            self.uninstall_app_btn.setEnabled(False)
        self._refresh_search_uninstall_state()

    def on_installed_selected(self, current: Optional[QTreeWidgetItem], _prev: Optional[QTreeWidgetItem]) -> None:
        if current is None:
            self.current_installed = None
            self.update_one_btn.setEnabled(False)
            self.set_source_btn.setEnabled(False)
            self.add_menu_entry_btn.setEnabled(False)
            self.remove_menu_entry_btn.setEnabled(False)
            self.launch_app_btn.setEnabled(False)
            self.forget_app_btn.setEnabled(False)
            self.uninstall_app_btn.setEnabled(False)
            return
        idx = current.data(0, Qt.ItemDataRole.UserRole)
        if idx is None or idx >= len(self.installed_apps):
            return
        app = self.installed_apps[idx]
        self.current_installed = app

        self.inst_title.setText(app.name)
        meta_parts = [f"Source: {app.source}", f"Type: {app.kind}"]
        if app.version:
            meta_parts.append(f"Installed: {app.version}")
        if app.latest_version and app.latest_version != app.version:
            meta_parts.append(f"Latest: {app.latest_version}")
        self.inst_meta.setText("  •  ".join(meta_parts))

        if app.update_available:
            src_suffix = f" via {app.update_source_label}" if app.update_source_label else ""
            self.inst_update_badge.setText(
                f"Update available: {app.latest_version}{src_suffix} (currently {app.version or 'unknown'})"
            )
            self.inst_update_badge.setStyleSheet("color: #e65100; font-weight: bold;")
        else:
            self.inst_update_badge.setText(app.update_note or "Up to date")
            if (app.update_note or "Up to date").startswith("Up to date"):
                self.inst_update_badge.setStyleSheet("color: #2e7d32;")
            else:
                self.inst_update_badge.setStyleSheet("color: #616161;")

        is_native = app.kind in (ArtifactKind.SNAP.value, ArtifactKind.DNF_PACKAGE.value, ArtifactKind.FLATPAK.value)
        if app.update_source_label:
            detail = app.update_feed_url or app.github_repo or app.aur_pkgbase or app.homepage_url
            src_text = f"Online source: {app.update_source_label}" + (f" ({detail})" if detail and detail not in app.update_source_label else "")
            self.inst_source_label.setText(src_text)
        elif is_native:
            self.inst_source_label.setText(f"Online source: {app.source}")
        else:
            self.inst_source_label.setText("Online source: Auto-detect on update check (or click 'Set Online Source...')")

        if app.desktop_entry_path:
            self.inst_desktop_label.setText(f"Menu entry: {app.desktop_entry_path}")
        else:
            self.inst_desktop_label.setText("Menu entry: Not in Fedora application menu yet")

        # Select current category in dropdown if known
        if app.menu_category and app.menu_category in MENU_CATEGORY_CHOICES:
            self.inst_category_combo.setCurrentText(app.menu_category)
        else:
            self.inst_category_combo.setCurrentIndex(0)

        self.add_menu_entry_btn.setText("Update Menu Entry" if app.in_menu else "Add to Fedora Menu")
        self.add_menu_entry_btn.setEnabled(not self._is_busy)
        self.remove_menu_entry_btn.setEnabled((not self._is_busy) and self._can_remove_menu_for_app(app))

        is_rpm_build_app = (
            app.kind in (ArtifactKind.ARCHIVE.value, ArtifactKind.DEB.value, ArtifactKind.UBUNTU_PACKAGE.value)
            and app.install_mode in (InstallMode.ARCHIVE_RPM.value, InstallMode.DEB_RPM.value, InstallMode.DEFAULT.value)
        )
        if is_rpm_build_app:
            self.update_one_btn.setText("Download Latest to Downloads, Build RPM & Install")
        else:
            self.update_one_btn.setText("Update to Latest Release")

        self.update_one_btn.setEnabled(not self._is_busy)
        self.set_source_btn.setEnabled((not self._is_busy) and (not is_native))
        self.launch_app_btn.setEnabled(not self._is_busy)
        self.forget_app_btn.setEnabled(not self._is_busy)
        can_uninst = can_uninstall_app(app)
        self.uninstall_app_btn.setEnabled((not self._is_busy) and can_uninst)
        self.uninstall_app_btn.setToolTip(describe_uninstall_action(app))

    def _check_single_app_online(self, app: InstalledApp) -> None:
        self.append_log(f"Checking online source for {app.name} ({app.version or 'unknown'})...")
        self._single_update_check_worker = SingleAppUpdateCheckWorker(self.registry, app)
        self._single_update_check_worker.checked.connect(self._on_single_app_checked)
        self._single_update_check_worker.start()

    def _on_single_app_checked(self, updated_app: object) -> None:
        if not isinstance(updated_app, InstalledApp):
            return
        self.refresh_installed_apps_view()
        if updated_app.update_available:
            msg = (
                f"Newer version of {updated_app.name} available online: "
                f"{updated_app.latest_version} (installed: {updated_app.version})"
            )
            self.append_log(f"UPDATE AVAILABLE: {msg}")
            self.show_in_app_toast(msg, show_updates_btn=True)
            send_desktop_toast("Fedora App Finder: Update Available", msg)
        else:
            self.append_log(f"Online check for {updated_app.name}: {updated_app.update_note}")

    def on_set_online_source(self) -> None:
        app = self.current_installed
        if not app:
            return
        current_val = (
            app.update_feed_url
            or app.github_repo
            or (f"aur:{app.aur_pkgbase}" if app.aur_pkgbase else "")
            or app.homepage_url
        )
        text, ok = QInputDialog.getText(
            self,
            f"Online Update Source for {app.name}",
            "Enter an online update source to check for newer releases:\n"
            "• Download page, manifest, or direct URL (https://...)\n"
            "• GitHub repository (owner/repo or https://github.com/owner/repo)\n"
            "• Arch AUR package (aur:package-name)\n"
            "• Leave blank to reset and auto-detect online sources",
            text=current_val,
        )
        if not ok:
            return
        try:
            fields = parse_manual_online_source(text)
        except ValueError as exc:
            QMessageBox.warning(self, "Invalid Source", str(exc))
            return

        app.github_repo = fields["github_repo"]
        app.aur_pkgbase = fields["aur_pkgbase"]
        app.update_feed_url = fields["update_feed_url"]
        app.update_source_label = fields["update_source_label"]
        app.update_url = ""
        app.update_note = "Checking online source..."
        self.registry.upsert(app)
        self.refresh_installed_apps_view()
        self._check_single_app_online(app)

    def on_discover_installed(self) -> None:
        added = self.registry.discover_existing_apps()
        self.refresh_installed_apps_view()
        self.append_log(f"Discovered {added} additional installed app(s).")

    def start_update_check(self, silent: bool = False) -> None:
        if self._update_check_worker and self._update_check_worker.isRunning():
            return
        if not self.installed_apps:
            if not silent:
                QMessageBox.information(self, "No Installed Apps", "No tracked apps to check for updates yet.")
            return
        if not silent:
            self.set_busy(True, "Checking for latest releases...")
        self.append_log("Checking installed apps for latest releases...")
        self._update_check_worker = UpdateCheckWorker(self.registry, notify_toast=True)
        self._update_check_worker.finished_check.connect(lambda updates: self._on_update_check_done(updates, silent))
        self._update_check_worker.start()

    def _on_update_check_done(self, updates: list[InstalledApp], silent: bool) -> None:
        self.refresh_installed_apps_view()
        if not silent:
            self.set_busy(False, f"Update check complete: {len(updates)} update(s) available.")
        if updates:
            names = ", ".join(f"{a.name} ({a.latest_version})" for a in updates)
            msg = f"{len(updates)} app update(s) available: {names}"
            self.append_log(f"UPDATES AVAILABLE: {names}")
            self.show_in_app_toast(msg, show_updates_btn=True)
        else:
            self.append_log("All installed apps are up to date.")

    def on_update_selected(self) -> None:
        if not self.current_installed:
            return
        app = self.current_installed
        if not app.update_available and (app.update_note or "").startswith("Up to date"):
            reply = QMessageBox.question(
                self,
                "Already Up to Date",
                f"'{app.name}' ({app.version or 'installed'}) appears to be on the latest version.\n\n"
                "Re-check online and re-download / rebuild RPM anyway?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        self._run_updates([app])

    def on_update_all(self) -> None:
        pending = [a for a in self.installed_apps if a.update_available]
        if not pending:
            return
        self._run_updates(pending)

    def _run_updates(self, apps: list[InstalledApp]) -> None:
        if self._update_app_worker and self._update_app_worker.isRunning():
            return
        names = ", ".join(a.name for a in apps)
        self.set_busy(True, f"Updating {names}...")
        self.append_log(f"--- Updating {names} ---")
        self._update_app_worker = UpdateAppWorker(apps, self.downloads_dir)
        self._update_app_worker.log_line.connect(self.append_log)
        self._update_app_worker.progress.connect(self._on_progress)
        self._update_app_worker.succeeded.connect(self._on_update_success)
        self._update_app_worker.failed.connect(self._on_install_error)
        self._update_app_worker.start()

    def _on_update_success(self, msg: str, updated_apps: list) -> None:
        for app in updated_apps:
            if isinstance(app, InstalledApp):
                self.registry.upsert(app)
        self.refresh_installed_apps_view()
        self.set_busy(False, msg)
        self.append_log(f"SUCCESS: {msg}")
        self.show_in_app_toast(msg, show_updates_btn=False)
        QMessageBox.information(self, "Update Complete", msg)

    def on_add_to_menu(self) -> None:
        app = self.current_installed
        if not app:
            return
        requested_cat = self.inst_category_combo.currentText()
        try:
            df, resolved_cat = ensure_menu_entry(
                app_name=app.name,
                slug=app.slug,
                requested_category=requested_cat,
                kind=app.kind,
                package_id=app.package_id,
                summary=app.summary,
                on_log=self.append_log,
            )
            app.in_menu = True
            app.menu_category = resolved_cat
            app.desktop_entry_path = str(df)
            self.registry.upsert(app)
            self.refresh_installed_apps_view()
            msg = f"Added '{app.name}' to the Fedora application menu under '{resolved_cat}'!"
            self.show_in_app_toast(msg, show_updates_btn=False)
            send_desktop_toast("Fedora Menu Updated", msg)
            QMessageBox.information(self, "Added to Fedora Menu", msg)
        except Exception as exc:
            self.append_log(f"ERROR adding menu entry: {exc}")
            QMessageBox.critical(self, "Menu Error", str(exc))

    def on_remove_from_menu(self) -> None:
        app = self.current_installed
        if not app or not app.desktop_entry_path:
            return
        removed = remove_menu_entry(Path(app.desktop_entry_path), on_log=self.append_log)
        if removed:
            app.in_menu = False
            app.desktop_entry_path = ""
            self.registry.upsert(app)
            self.refresh_installed_apps_view()

    def on_launch_selected(self) -> None:
        app = self.current_installed
        if not app:
            return
        try:
            if app.desktop_entry_path and Path(app.desktop_entry_path).is_file():
                fields = parse_desktop_file(Path(app.desktop_entry_path))
                raw_exec = fields.get("Exec", "")
                if raw_exec:
                    parts = [p for p in shlex.split(raw_exec) if not p.startswith("%")]
                    if parts:
                        subprocess.Popen(parts, start_new_session=True)
                        self.append_log(f"Launched {app.name}: {' '.join(parts)}")
                        return
            if app.kind == ArtifactKind.SNAP.value and app.package_id:
                subprocess.Popen(["snap", "run", app.package_id], start_new_session=True)
            elif app.kind == ArtifactKind.FLATPAK.value and app.package_id:
                subprocess.Popen(["flatpak", "run", app.package_id], start_new_session=True)
            elif app.local_path and Path(app.local_path).is_file():
                subprocess.Popen([app.local_path], start_new_session=True)
            else:
                subprocess.Popen([app.slug], start_new_session=True)
            self.append_log(f"Launched {app.name}")
        except Exception as exc:
            QMessageBox.warning(self, "Launch Failed", f"Could not launch {app.name}:\n{exc}")

    def on_forget_selected(self) -> None:
        app = self.current_installed
        if not app:
            return
        reply = QMessageBox.question(
            self,
            "Remove from Installed List",
            f"Remove '{app.name}' from Fedora App Finder's tracking list?\n(This does not uninstall the application itself.)",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.registry.remove(app.app_id)
            self.refresh_installed_apps_view()

    def on_uninstall_selected(self) -> None:
        if not self.current_installed:
            return
        self._confirm_and_uninstall(self.current_installed)

    def on_uninstall_from_search(self) -> None:
        if not self.current_result:
            return
        matched = self.registry.find_matching_app(self.current_result)
        if not matched:
            self._refresh_search_uninstall_state()
            return
        self._confirm_and_uninstall(matched)

    def on_installed_context_menu(self, pos) -> None:
        item = self.installed_tree.itemAt(pos)
        if item is None:
            return
        self.installed_tree.setCurrentItem(item)
        app = self.current_installed
        if not app:
            return

        menu = QMenu(self)
        launch_act = menu.addAction("Launch App")
        launch_act.setEnabled(not self._is_busy)
        launch_act.triggered.connect(self.on_launch_selected)

        update_act = menu.addAction("Update to Latest Release")
        update_act.setEnabled(not self._is_busy)
        update_act.triggered.connect(self.on_update_selected)

        menu_label = "Update Menu Entry" if app.in_menu else "Add to Fedora Menu"
        menu_act = menu.addAction(menu_label)
        menu_act.setEnabled(not self._is_busy)
        menu_act.triggered.connect(self.on_add_to_menu)

        menu.addSeparator()

        uninstall_act = menu.addAction("Uninstall Application...")
        uninstall_act.setEnabled((not self._is_busy) and can_uninstall_app(app))
        uninstall_act.triggered.connect(self.on_uninstall_selected)

        forget_act = menu.addAction("Remove from List")
        forget_act.setEnabled(not self._is_busy)
        forget_act.triggered.connect(self.on_forget_selected)

        menu.exec(self.installed_tree.viewport().mapToGlobal(pos))

    def _confirm_and_uninstall(self, app: InstalledApp) -> None:
        if (
            (self._uninstall_worker and self._uninstall_worker.isRunning())
            or (self._install_worker and self._install_worker.isRunning())
            or (self._update_app_worker and self._update_app_worker.isRunning())
        ):
            return

        if not can_uninstall_app(app):
            QMessageBox.information(
                self,
                "Automatic Uninstall Unavailable",
                describe_uninstall_action(app),
            )
            return

        ver_str = f" ({app.version})" if app.version else ""
        action_desc = describe_uninstall_action(app)
        reply = QMessageBox.warning(
            self,
            "Confirm Uninstall",
            f"Are you sure you want to uninstall '{app.name}'{ver_str}?\n\n"
            f"{action_desc}\n\n"
            "Its Fedora menu entry (if any) and entry in the Installed Apps list will also be removed.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return

        self.set_busy(True, f"Uninstalling {app.name}...")
        self.append_log(f"--- Uninstalling {app.name} ({app.kind}) ---")
        self._uninstall_worker = UninstallAppWorker(app)
        self._uninstall_worker.log_line.connect(self.append_log)
        self._uninstall_worker.succeeded.connect(self._on_uninstall_success)
        self._uninstall_worker.failed.connect(self._on_uninstall_error)
        self._uninstall_worker.start()

    def _on_uninstall_success(self, msg: str, uninstalled: object) -> None:
        if isinstance(uninstalled, InstalledApp):
            self.registry.remove(uninstalled.app_id)
        self.refresh_installed_apps_view()
        self.set_busy(False, msg)
        self.append_log(f"SUCCESS: {msg}")
        self.show_in_app_toast(msg, show_updates_btn=False)
        QMessageBox.information(self, "Uninstall Complete", msg)

    def _on_uninstall_error(self, err: str) -> None:
        self.set_busy(False, "Uninstall failed.")
        self.append_log(f"ERROR: {err}")
        QMessageBox.critical(self, "Uninstall Failed", err)


def run_gui(downloads_dir: Optional[Path] = None) -> int:
    app = QApplication.instance() or QApplication([])
    app.setApplicationName("Fedora App Finder")
    app.setDesktopFileName("fedora-app-finder")
    win = FedoraAppFinderWindow(downloads_dir=downloads_dir)
    win.show()
    return app.exec()
