# Deluxe Guard

Deluxe Guard combines an installer scanner, download monitoring, detection review, network latency measurement, and a checklist for securing accounts linked to a Deluxe Main sign-in.

## Web dashboard

Use Python 3.10 or later. From this directory, set up an environment and start the dashboard.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python setup_scanner.py
python server.py
```

Open http://127.0.0.1:3000. Keep the server on localhost or behind an authenticated HTTPS proxy. The built-in service is intended for personal use. Deluxe Main accounts are created in this installation. The account form uses passwords unique to Deluxe Guard. Linked email addresses are stored as checklist entries and do not grant access to the linked providers. Checklists are self-reported and do not perform breach monitoring or enable MFA at your providers.

File scans send file contents to the dashboard server and evaluate them in memory with the YARA Forge core rules. The server does not keep the uploaded files. The browser stores scan results. Scans cover up to 40 MiB per file and supported ZIP contents within expansion, nesting, and time limits. A clear result means the scanned bytes did not match a rule. Rerun `python setup_scanner.py` to update the database.

Use **Malware Scanner → Choose folder** in a browser with directory-picker support. The monitor scans existing and newly completed files at the top level of your chosen folder while the tab remains open. The browser may suspend background tabs. To delete a detection, open **Quarantine**, choose **Delete**, confirm the removal, then grant access to the folder. Files from an upload require choosing their folder manually. The app verifies the scan fingerprint before deleting.

## Linux companion

The companion scans locally and can run while the browser is closed. Install the Python dependencies and download the rules using the first four commands above. Then run it from the extracted project directory as your normal user.

```sh
python companion.py watch "$HOME/Downloads"
python companion.py quarantine "$HOME/Downloads"
python companion.py purge "$HOME/Downloads" QUARANTINE_ID
```

Run the watch command in its own terminal or user service. It checks files after two matching observations and moves detections into the private `.deluxe-quarantine` directory inside Downloads. It prints the original filename and quarantine ID. Purging a file requires typing `DELETE` to confirm. Browser and companion scan histories are independent.

## Latency and VPN

Ping Booster measures HTTP latency to the dashboard server. For a specific target, run `python companion.py ping HOST` on the Linux device. This calls the system `ping` command. Compare results before and after changing network or VPN settings. Actual routing is controlled by your device and provider.

To use the companion’s VPN controls, first add a trusted provider’s VPN or WireGuard profile in NetworkManager. Find its UUID with `nmcli connection show`.

```sh
python companion.py vpn status
python companion.py vpn connect PROFILE_UUID
python companion.py vpn disconnect PROFILE_UUID
```

## Sources

The scanner uses [YARA](https://virustotal.github.io/yara/) and [YARA Forge core rules](https://github.com/YARAHQ/yara-forge). Icons are Phosphor, and the interface uses Inter. Their licenses are in `web/assets`.
