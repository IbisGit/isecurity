#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
mkdir -p .runtime release
work=$(mktemp -d "$PWD/.runtime/linux-package.XXXXXX")
python_bin=${PYTHON_BIN:-python3}
python_lib=$("$python_bin" -c 'import sys; print(sys.base_prefix + "/lib")')
LD_LIBRARY_PATH="$python_lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}" "$python_bin" -m PyInstaller \
    --noconfirm --onedir --windowed --name deluxe-guard \
    --distpath "$work/dist" --workpath "$work/build" --specpath "$work" desktop_app.py
app="$work/dist/deluxe-guard"
"$app/deluxe-guard" --version
tar -C "$work/dist" -czf release/deluxe-guard-linux-x86_64.tar.gz deluxe-guard
install -d "$work/deb/DEBIAN" "$work/deb/opt" "$work/deb/usr/share/applications"
cp -a "$app" "$work/deb/opt/deluxe-guard"
install -m 644 packaging/deluxe-guard.desktop "$work/deb/usr/share/applications/deluxe-guard.desktop"
cat > "$work/deb/DEBIAN/control" <<'CONTROL'
Package: deluxe-guard
Version: 1.0.0
Architecture: amd64
Maintainer: Deluxe Guard contributors
Depends: libc6, libx11-6, libxft2, libxext6, libxrender1, libfontconfig1
Section: utils
Priority: optional
Description: On-device download and malware scanner
 Deluxe Guard scans local files and monitors downloads for known threats.
CONTROL
dpkg-deb --root-owner-group --build "$work/deb" release/deluxe-guard_1.0.0_amd64.deb
