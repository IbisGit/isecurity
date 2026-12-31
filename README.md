# Deluxe Guard

Deluxe Guard is a desktop security app for Windows and Linux. It checks files using local YARA rules, monitors a chosen download folder while the app runs, and quarantines detections. File removal requires confirmation.

## Install

[Download the Windows and Linux installers](https://ibisgit.github.io/isecurity/).

- **Windows 10/11 x64**. Run `DeluxeGuard-Setup-x64.exe` and open Deluxe Guard from the Start menu. This build is unsigned. Its installer adds or removes the app for the current user.
- **Linux x86-64**. Open `deluxe-guard_1.0.0_amd64.deb` with your Debian or Ubuntu package installer. To use the portable build, extract `deluxe-guard-linux-x86_64.tar.gz` and run the executable within its extracted folder.

Open **Malware Scanner**, choose **Set up scanner**, and let the app download the signature database. Choose individual files or select a folder to monitor. The monitor checks completed top-level files in the selected folder while the app runs. The app records detections in **Quarantine** and, for monitored files, moves them into the folder’s private `.deluxe-quarantine` subdirectory when file permissions permit. File contents stay on your device. Scans cover up to 40 MiB per file and supported ZIP contents within resource limits.

**Deluxe Main** accounts and linked email checklists are local to the installed app. They do not enable settings at external providers. **Ping Booster** measures TCP connection latency to the selected host. **Secure VPN** opens system VPN settings. Use a profile from a trusted provider.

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

Install PyInstaller 6.19 and run `sh packaging/build_linux.sh` on Linux with `dpkg-deb` available. For Windows, `python packaging/build_windows.py PYTHON_ARCHIVE YARA_WHEEL` accepts the Windows x86-64 CPython standalone archive and Windows x86-64 CPython 3.12 YARA wheel. It uses NSIS and can run on either Linux or Windows. The GitHub Actions workflow builds packages and publishes them for version tags.

## Run the download site

Place the built files in `release/` and run `python download_server.py`. Open the server in a browser to download the installers. The download site serves the installers and static assets.

## Sources

The scanner uses [YARA](https://virustotal.github.io/yara/) and [YARA Forge core rules](https://github.com/YARAHQ/yara-forge). The download site uses Phosphor icons and Inter. Their licenses are in `web/assets`.

The earlier browser dashboard and Linux command-line companion remain available in the source tree. For the desktop installer download page, use `download_server.py`.
