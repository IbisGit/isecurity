#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p .runtime release
arch=$(uname -m)
work=$(mktemp -d "$PWD/.runtime/macos-package.XXXXXX")
"${PYTHON_BIN:-python3}" -m PyInstaller --noconfirm --onedir --windowed --name "Deluxe Guard" \
  --osx-bundle-identifier org.isecurity.deluxeguard --distpath "$work/dist" \
  --workpath "$work/build" --specpath "$work" desktop_app.py
app="$work/dist/Deluxe Guard.app"
/usr/bin/plutil -replace CFBundleShortVersionString -string 1.0.0 "$app/Contents/Info.plist"
/usr/bin/plutil -replace CFBundleVersion -string 1 "$app/Contents/Info.plist"
/usr/bin/codesign --force --sign - "$app"
/usr/bin/codesign --verify --deep --strict "$app"
"$app/Contents/MacOS/Deluxe Guard" --version
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$app" "$PWD/release/DeluxeGuard-macOS-$arch.zip"
