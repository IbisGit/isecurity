"""Linux download watcher, quarantine manager, and local network tools."""
import argparse
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import time

from scanner import MAX_FILE, fingerprint, ready, scan

TEMP_SUFFIXES = (".crdownload", ".part", ".download", ".tmp")
QUARANTINE = ".deluxe-quarantine"


def signature(info):
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def quarantine_folder(downloads):
    folder = downloads / QUARANTINE
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SystemExit(f"Quarantine must be an owner-only directory at {folder}")
    return folder


def read_file(path, expected):
    with open(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or signature(info) != expected:
            return None
        data = source.read(MAX_FILE + 1)
        return data if len(data) <= MAX_FILE and signature(os.fstat(source.fileno())) == expected else None


def watch(downloads):
    if not ready():
        raise SystemExit("Scanner rules are unavailable. Run setup_scanner.py first.")
    quarantine = quarantine_folder(downloads)
    previous, checked = {}, {}
    print(f"Monitoring {downloads}. Detections are moved to {quarantine}. Press Ctrl+C to stop.", flush=True)
    while True:
        current = {}
        for path in downloads.iterdir():
            if path.name.startswith(".") or path.name.lower().endswith(TEMP_SUFFIXES):
                continue
            try:
                info = path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    continue
                stamp = current[path] = signature(info)
                if previous.get(path) != stamp or checked.get(path) == stamp:
                    continue
                if info.st_size > MAX_FILE:
                    print(f"Skipped {path.name!r}: over the 40 MB scan limit.", flush=True)
                    checked[path] = stamp
                    continue
                data = read_file(path, stamp)
                if data is None:
                    continue
                result = scan(data)
                if result["status"] != "threat":
                    print(f"{path.name!r}: {result['detail']}", flush=True)
                    checked[path] = stamp
                    continue
                confirmation = read_file(path, stamp)
                if confirmation is None or fingerprint(confirmation) != result["digest"]:
                    continue
                key = secrets.token_hex(8)
                target = quarantine / (key + ".blocked")
                path.rename(target)
                if target.lstat().st_ino == info.st_ino:
                    target.chmod(0o600, follow_symlinks=False)
                print(f"Quarantined {path.name!r} as {key} ({result['detail']}).", flush=True)
            except OSError as error:
                print(f"Could not process {path.name!r}: {error.strerror}", flush=True)
                continue
        previous = current
        checked = {path: stamp for path, stamp in checked.items() if path in current}
        time.sleep(2)


def vpn(action, profile):
    if not shutil.which("nmcli"):
        raise SystemExit("Install NetworkManager or manage your VPN with your provider’s app.")
    query = ["nmcli", "-t", "-f", "UUID,TYPE", "connection", "show"]
    if action == "status":
        active = subprocess.check_output([*query, "--active"], text=True)
        profiles = [line for line in active.splitlines() if line.partition(":")[2] in {"vpn", "wireguard"}]
        print("\n".join(profiles) if profiles else "No active NetworkManager VPN profile.")
        return
    if not re.fullmatch(r"[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}", profile or ""):
        raise SystemExit("Supply a saved VPN profile UUID from nmcli connection show.")
    saved = subprocess.check_output(query, text=True)
    if not any(f"{profile}:{kind}" in saved.splitlines() for kind in ("vpn", "wireguard")):
        raise SystemExit("The UUID does not identify a saved NetworkManager VPN profile.")
    subprocess.run(["nmcli", "connection", "up" if action == "connect" else "down", "uuid", profile], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for operation in ("watch", "quarantine", "purge"):
        command = commands.add_parser(operation)
        command.add_argument("directory", type=Path)
        if operation == "purge":
            command.add_argument("id")
    ping = commands.add_parser("ping")
    ping.add_argument("host")
    tunnel = commands.add_parser("vpn")
    tunnel.add_argument("action", choices=("status", "connect", "disconnect"))
    tunnel.add_argument("profile", nargs="?")
    args = parser.parse_args()
    if args.command == "ping":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:-]{0,252}", args.host):
            parser.error("Enter a hostname or IP address.")
        if not shutil.which("ping"):
            raise SystemExit("Install iputils-ping to run a latency test.")
        raise SystemExit(subprocess.run(["ping", "-n", "-c", "5", "-W", "2", "--", args.host]).returncode)
    if args.command == "vpn":
        vpn(args.action, args.profile)
        return
    downloads = args.directory.expanduser().resolve(strict=True)
    if not downloads.is_dir():
        parser.error("Choose a download directory.")
    if args.command == "watch":
        try:
            watch(downloads)
        except KeyboardInterrupt:
            print("\nDownload monitor stopped.")
    elif args.command == "quarantine":
        for path in sorted(quarantine_folder(downloads).glob("*.blocked")):
            print(path.stem)
    else:
        if not re.fullmatch(r"[0-9a-f]{16}", args.id):
            parser.error("Enter the quarantine ID.")
        path = quarantine_folder(downloads) / (args.id + ".blocked")
        if not path.is_file() or path.is_symlink():
            raise SystemExit("That quarantine ID was not found.")
        if input(f"Permanently delete {args.id}? Type DELETE to confirm: ") == "DELETE":
            path.unlink()
            print("Deleted quarantined file.")


if __name__ == "__main__":
    main()
