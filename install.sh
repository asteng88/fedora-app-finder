#!/usr/bin/env bash
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

mkdir -p "$HOME/.local/bin" \
         "$HOME/.local/share/applications" \
         "$HOME/.local/share/icons/hicolor/scalable/apps"

cat > "$HOME/.local/bin/fedora-app-finder" <<EOF
#!/usr/bin/env bash
exec python3 "$REPO_DIR/main.py" "\$@"
EOF
chmod +x "$HOME/.local/bin/fedora-app-finder"

cp "$REPO_DIR/assets/fedora-app-finder.svg" \
   "$HOME/.local/share/icons/hicolor/scalable/apps/fedora-app-finder.svg"

cat > "$HOME/.local/share/applications/fedora-app-finder.desktop" <<EOF
[Desktop Entry]
Name=Fedora App Finder
Comment=Search Downloads and the web for Linux apps and install them on Fedora
GenericName=Linux Software Finder & Installer
Exec=python3 "$REPO_DIR/main.py"
Icon=fedora-app-finder
Type=Application
Terminal=false
Categories=System;Settings;PackageManager;
Keywords=fedora;rpm;dnf;flatpak;appimage;deb;snap;ubuntu;aur;tar;download;install;
StartupNotify=true
StartupWMClass=fedora-app-finder
EOF

update-desktop-database "$HOME/.local/share/applications" 2>/dev/null || true
gtk-update-icon-cache -f -t "$HOME/.local/share/icons/hicolor" 2>/dev/null || true

echo "Installed Fedora App Finder! Launch from your application menu or run: fedora-app-finder"
