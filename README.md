# Fedora App Finder

A native Qt 6 (`PySide6`) desktop application for **Fedora Linux** that searches your local `~/Downloads` folder, native Fedora repositories, **other Linux distributions** (Ubuntu Snap Store, Ubuntu `.deb` packages, Arch AUR), GitHub Releases, and the web — then installs and tracks Linux applications directly on Fedora with automatic application menu integration and update notifications.

## What It Does

### Multi-Source Linux App Search
Type any application name into the search bar to search across:
- **Downloads (`~/Downloads`)** — detects `.rpm`, `.deb`, `.AppImage`, `.tar.gz`/`.tar.xz`/`.tar.bz2`/`.tar.zst`/`.zip`, `.flatpakref`, and shell installers
- **Fedora DNF** — official and configured Fedora RPM repositories (`dnf5` / `dnf4`)
- **Flathub** — searches Flathub and automatically configures the Flathub remote if missing
- **Fedora COPR** — searches Fedora COPR repositories filtered to Fedora chroots for your CPU architecture
- **Ubuntu Snap Store** — finds Ubuntu Snap packages (such as UpNote, Spotify, etc.) and automatically installs/enables `snapd` on Fedora when needed
- **Ubuntu Packages (`packages.ubuntu.com`)** — searches Ubuntu packages, resolves the direct `.deb` mirror, and converts them to native Fedora RPMs
- **Arch AUR** — searches AUR packages and extracts direct upstream Linux binary URLs (`.AppImage`, `.deb`, `.rpm`, archives) from `.SRCINFO`
- **GitHub Releases** — finds latest Linux release assets matching your CPU architecture
- **Web Search** — discovers official Linux/Ubuntu download pages and includes a **Scan Page for Linux Downloads** tool to pull direct download links

### One-Click Fedora Installation & Cross-Distro Conversion
- **DNF & `.rpm`**: installs natively via `pkexec dnf install`
- **Ubuntu/Debian `.deb` → Native Fedora `.rpm`**: unpacks `.deb` packages (including modern Ubuntu `data.tar.zst` payloads) without requiring `alien` or `dpkg-deb`, avoids Fedora system directory conflicts, sets Electron `chrome-sandbox` permissions to `4755 root:root`, builds a native `.rpm` via `rpmbuild`, and installs via `dnf` (or extracts locally to `~/.local/opt` without root)
- **Linux `.tar.gz` / `.tar.xz` / `.zip` Archives → Native Fedora `.rpm`**: auto-detects executables, CLI wrappers (`bin/*`), versions, icons (including extracting icons from Electron `app.asar`), URL schemes, and `chrome-sandbox`, then builds and installs a native Fedora `.rpm` (or installs locally to `~/.local/opt`)
- **`.AppImage`**: installs to `~/.local/share/AppImages/`, extracts icons, links `~/.local/bin/<app>`, and creates a `.desktop` launcher
- **Snap & Flatpak**: installs cleanly with automatic `snapd` / Flathub remote setup

### Fedora Application Menu Integration
- **Enabled by default**: an **"Add application to Fedora menu under the appropriate category"** checkbox (with automatic or manual XDG category selection: `Office`, `Development`, `Utility`, `Network`, `AudioVideo`, `Graphics`, `Game`, `Education`, `Science`, `System`, `Settings`).
- Normalizes missing FreeDesktop Main Categories and refreshes `kbuildsycoca6`, `update-desktop-database`, and icon caches so newly installed apps (including Snaps) appear in the Fedora KDE menu immediately without logging out.
- **Post-install menu management**: add, recategorize, or remove menu entries anytime from the **Installed Apps** tab.

### Installed Apps, Uninstall & Release Update Manager
- Tracks installed apps in `~/.local/share/fedora-app-finder/installed.json` and auto-discovers existing Snaps, AppImages, and `~/.local/opt` installs.
- **One-click Uninstall**: uninstall previously installed apps directly from the **Installed Apps** tab (via the **Uninstall Application** button or right-click menu) or from matching results in **Search & Install** — supports Fedora DNF/RPM packages (including converted `.deb` and archive RPMs), Ubuntu Snaps, Flatpaks (user/system), COPR repositories, local AppImages, and `~/.local/opt` installs, while cleaning up CLI symlinks, icons, and Fedora menu entries.
- Checks for newer releases on startup and on demand across Snapcraft, DNF, Flathub, GitHub Releases, and Arch AUR.
- Notifies you via both **native Fedora desktop toast notifications (`notify-send`)** and an **in-app banner + per-app update badge**, with one-click **Update to Latest Release** and **Update All**.

## Requirements (Fedora Linux)
- Python 3
- `python3-pyside6`, `python3-requests`, `python3-beautifulsoup4`
- `rpm-build` (for converting `.deb` and `.tar.gz` archives to native Fedora `.rpm` packages)

```bash
sudo dnf install -y python3-pyside6 python3-requests python3-beautifulsoup4 rpm-build
```

## Installation

```bash
git clone https://github.com/asteng88/fedora-app-finder.git
cd fedora-app-finder
./install.sh
```

Launch **Fedora App Finder** from your application menu or run:

```bash
fedora-app-finder
```

You can also run CLI searches directly:

```bash
fedora-app-finder --cli-search upnote --sources downloads,dnf,flathub,snap,ubuntu,aur,github,web
```

## Running Tests

```bash
python3 -m unittest discover -s tests -v
```

## Author & License

Written by **asteng88** ([station88retro.com](https://station88retro.com)).
Released under the [MIT License](LICENSE) — free for everyone to use, modify, and share.
