# Deluxe Guard

Deluxe Guard is a desktop security app for Windows and Linux. It checks files using local YARA rules, monitors a chosen download folder while the app runs, and quarantines detections. File removal requires confirmation.

## Install

[Open the Deluxe Guard download page](https://ibisgit.github.io/isecurity/download.html).

- **Windows 10/11 x64**. Run `DeluxeGuard-Setup-x64.exe` and open Deluxe Guard from the Start menu. This build is unsigned. Its installer adds or removes the app for the current user.
- **macOS 15+**. Download the DMG matching the Chip or Processor field in About This Mac. Open it and drag Deluxe Guard into Applications. The builds use ad-hoc signatures and are unnotarized.
- **Android 8.0+**. Open `DeluxeGuard-Android.apk` and follow the install prompt. Select a file or share an APK to check its SHA-256 fingerprint against the bundled MVT Indicators reports. Android scanning covers files the user selects or shares. Removal depends on the file provider. The Android app stores recent scan results locally and includes latency testing, system VPN settings, and a link to download app updates.
- **Linux x86-64**. Open `deluxe-guard_1.4.0_amd64.deb` with your Debian or Ubuntu package installer. To use the portable build, extract `deluxe-guard-linux-x86_64.tar.gz` and run the executable within its extracted folder.

On desktop, open **Malware Scanner**, choose **Set up scanner**, and let the app download the signature database. Choose individual files or select a folder to monitor. The monitor checks completed top-level files in the selected folder while the app runs. The app records detections in **Quarantine** and, for monitored files, moves them into the folder’s private `.deluxe-quarantine` subdirectory when file permissions permit. File contents stay on your device. Scans cover up to 40 MiB per file and supported ZIP contents within resource limits.

Use **Whole PC Scan** on the Overview screen to check files from accessible local volumes. The app skips links, inaccessible entries, quarantine folders, and files outside scanner limits. Scan results report what was checked and skipped. **24/7 Security** can start the app at sign-in and scan readable files across local drives in the background while the session runs. Continuous passes check new and changed files and record detections for review. Closing the window with this setting enabled minimizes it. Choose **Quit Deluxe Guard** to stop it during the current session. The 24/7 Security screen can also schedule daily or weekly whole-PC scans. If the app was closed when a scan was due, it runs the next time the app is open and the scanner is ready.

**Secure VPN** discovers saved profiles. Add one using your system’s VPN settings, refresh the list, then use VPN on or VPN off. Pin a profile for Quick Connect on the Overview screen, and use Check status to read the operating system’s connection state. Deluxe Guard does not supply a VPN service. On Windows **Ping Booster** can set an active-session QoS policy for a selected game executable when Windows grants permission. Its benefit depends on the device and network honoring DSCP. The latency tester compares up to two selected endpoints on one TCP port and reports replies, the median, and variation between successful attempts.

**Deluxe Main** accounts and linked email checklists are local to the installed app. They do not enable settings at external providers.

**Storage Cleanup** previews eligible browser caches regardless of age, supported thumbnail caches, and per-user temporary files at least one day old. Select the categories to remove and confirm. Changed, linked, or in-use files are skipped when their state or permissions prevent safe removal. Space figures are estimates based on file allocation where available.

## Desktop updates

Starting with version 1.3, Deluxe Guard checks for desktop releases while the app is open. The main Overview screen also offers **Check for updates**. It verifies the release signature and package checksum before staging an update, then waits for you to choose **Install update**. On macOS and Linux the update opens through the operating system’s usual package or file workflow. The portable Linux build opens the folder containing the verified archive.

Release maintainers build the five desktop packages, then run `python packaging/sign_updates.py PATH_TO_PRIVATE_RELEASE_KEY OUTPUT_DIRECTORY`. Publish that directory at `updates/` on GitHub Pages alongside the site. Keep the signing key in a private backup and out of Git. Apps pin the matching public key and refuse feeds signed by a different key.

## Run from source

Use Python 3.12 with Tk installed.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python desktop_app.py
```

On Windows, activate the virtual environment with `.venv\Scripts\Activate.ps1`.

## Build installers

Install PyInstaller 6.19 and run `sh packaging/build_linux.sh` on Linux with `dpkg-deb` available. For Windows, `python packaging/build_windows.py PYTHON_ARCHIVE YARA_WHEEL` accepts the Windows x86-64 CPython standalone archive and Windows x86-64 CPython 3.12 YARA wheel. Pass each dependency wheel with `--runtime-wheel`. It uses NSIS and can run on either Linux or Windows. The GitHub Actions workflows build the desktop packages and upload artifacts. For macOS, run `sh packaging/build_macos.sh` on the desired Mac architecture with PyInstaller 6.19 installed. `python packaging/build_macos_cross.py` can also create the macOS ZIPs on Linux using Zig, rcodesign, a matching standalone Python 3.12 archive, the target YARA and certifi wheels, and the updater dependency wheels passed with `--runtime-wheel`. Then run `python packaging/build_macos_dmg.py ZIP` with `mkfs.hfsplus` from hfsprogs and the `hfsplus` and `dmg` executables from libdmg-hfsplus. For Android, set `ANDROID_SDK_ROOT`, install Android platform 35 and SDK Build Tools 35.0.0, and run `sh packaging/build_android.sh` with a JDK on your path. Keep the Android signing key and password in a private backup to sign future updates with the same key. The builder stores them in `.runtime/android-signing/` unless `DELUXE_ANDROID_SIGNING_DIR` is set.

## Run the download site

Place the built files in `release/` and run `python download_server.py`. Open the server in a browser to download the installers. The download site serves the installers and static assets.

## Vercel

Import the GitHub repository in Vercel using the `main` branch and the repository root. Select the **Other** framework preset. The checked-in `vercel.json` builds the static product and download pages, including their fonts, artwork, and styles. Installer links direct visitors to the existing GitHub Pages downloads. The desktop app runs on the computer where it is installed.

## Sources

The scanner uses [YARA](https://virustotal.github.io/yara/) and [YARA Forge core rules](https://github.com/YARAHQ/yara-forge). Android threat fingerprints are extracted from [MVT Indicators](https://github.com/mvt-project/mvt-indicators), with attribution bundled in the APK. The download site uses Phosphor icons and Inter. Their licenses are in `web/assets`.

The earlier browser dashboard and Linux command-line companion remain available in the source tree. For the desktop installer download page, use `download_server.py`.

## Product references

- Public malware scanning and protection features informed the scan scheduling work. [AVG Antivirus](https://www.avg.com/en-us/free-antivirus-download)
- Saved connection profiles informed the Quick Connect workflow. [Proton VPN connection profiles](https://protonvpn.com/support/connection-profiles)
- Gaming latency and connection stability informed the endpoint comparison. Deluxe Guard uses direct TCP measurements and Windows QoS. [GearUP](https://www.gearupbooster.com/)
