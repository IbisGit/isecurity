"""Desktop-wide file traversal, sign-in startup, and system network controls."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import plistlib
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time

import scanner
from desktop.core import file_stamp

LINUX_LOCAL = {"ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "zfs", "exfat", "vfat", "ntfs", "ntfs3", "overlay"}


def scan_roots():
    if sys.platform == "win32":
        return [
            Path(f"{chr(65 + index)}:\\") for index in range(26)
            if ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(f"{chr(65 + index)}:\\")) == 3
        ]
    if sys.platform == "darwin":
        data = Path("/System/Volumes/Data")
        return [Path("/"), data] if data.is_dir() else [Path("/")]
    roots = [Path("/")]
    try:
        for line in Path("/proc/self/mountinfo").read_text().splitlines():
            mount, separator, fs = line.partition(" - ")
            if not separator or fs.split()[0] not in LINUX_LOCAL:
                continue
            target = re.sub(r"\\([0-7]{3})", lambda value: chr(int(value[1], 8)), mount.split()[4])
            if target != "/":
                roots.append(Path(target))
    except OSError:
        if Path.home().stat().st_dev != Path("/").stat().st_dev:
            roots.append(Path.home())
    return list(dict.fromkeys(roots))


def walk_files(roots, cancel, on_skip, excluded=()):
    visited_devices = set()
    for root in roots:
        if cancel.is_set():
            return
        try:
            device = root.stat().st_dev
        except OSError:
            on_skip()
            continue
        if device in visited_devices:
            continue
        visited_devices.add(device)
        pending = [root]
        while pending and not cancel.is_set():
            base = pending.pop()
            if base in excluded:
                continue
            try:
                info = base.lstat()
                if (info.st_dev != device or not stat.S_ISDIR(info.st_mode)
                        or getattr(info, "st_file_attributes", 0) & 0x400):
                    on_skip()
                    continue
                with os.scandir(base) as listing:
                    for entry in listing:
                        if cancel.is_set():
                            return
                        try:
                            info = entry.stat(follow_symlinks=False)
                        except OSError:
                            on_skip()
                            continue
                        if info.st_dev != device or getattr(info, "st_file_attributes", 0) & 0x400 or entry.name == ".deluxe-quarantine":
                            continue
                        if stat.S_ISDIR(info.st_mode):
                            pending.append(Path(entry.path))
                        elif stat.S_ISREG(info.st_mode):
                            yield Path(entry.path), info
            except OSError:
                on_skip()


def watch_device(directory, cancel, scan_record, report, roots=scan_roots, pause=60):
    """Continuously scan new or modified readable files, using a local scan index."""
    database = sqlite3.connect(directory / "protection.sqlite")
    try:
        database.execute("CREATE TABLE IF NOT EXISTS checked (path BLOB PRIMARY KEY, stamp TEXT, rules TEXT, last_seen INTEGER) WITHOUT ROWID")
        sweep_after = 0.0
        while not cancel.is_set():
            try:
                rules = repr(file_stamp(scanner.DATABASE.stat()))
            except OSError:
                report("status", "Waiting for scanner rules.")
                cancel.wait(10)
                continue
            if not scanner.ready():
                report("status", "Waiting for scanner rules.")
                cancel.wait(10)
                continue
            checked = skipped = 0
            generation = time.time_ns()
            sweep = time.monotonic() >= sweep_after
            last_report = 0.0
            roots_to_watch = roots()
            if not roots_to_watch:
                report("status", "No accessible local drives found. Checking again shortly.")
                cancel.wait(pause)
                continue

            def skip():
                nonlocal skipped
                skipped += 1

            visited = 0
            for path, info in walk_files(roots_to_watch, cancel, skip, (directory,)):
                if info.st_size > scanner.MAX_FILE or info.st_nlink != 1:
                    skipped += 1
                    continue
                key = os.fsencode(path)
                stamp = repr(file_stamp(info))
                row = database.execute("SELECT stamp, rules FROM checked WHERE path=?", (key,)).fetchone()
                if row != (stamp, rules):
                    if info.st_mtime > time.time() - 4:
                        continue
                    result = scan_record(path)
                    if cancel.is_set():
                        break
                    if result["status"] in {"error", "partial"}:
                        skipped += 1
                        continue
                    try:
                        if file_stamp(path.lstat()) != file_stamp(info):
                            continue
                    except OSError:
                        continue
                    if result["status"] == "threat":
                        report("detection", result)
                    database.execute("INSERT INTO checked VALUES (?, ?, ?, ?) ON CONFLICT(path) DO UPDATE SET stamp=excluded.stamp,rules=excluded.rules,last_seen=excluded.last_seen", (key, stamp, rules, generation))
                    checked += 1
                    if checked % 16 == 0:
                        cancel.wait(0.08)
                elif sweep:
                    database.execute("UPDATE checked SET last_seen=? WHERE path=?", (generation, key))
                visited += 1
                if visited % 256 == 0:
                    database.commit()
                    if time.monotonic() - last_report >= 2:
                        report("status", f"Checking local drives · {checked:,} files scanned this pass")
                        last_report = time.monotonic()
                    cancel.wait(0.025)
            if not cancel.is_set():
                if sweep:
                    database.execute("DELETE FROM checked WHERE last_seen < ?", (generation,))
                    sweep_after = time.monotonic() + 86400
                report("status", f"Watching local drives · last pass: {checked:,} scanned, {skipped:,} skipped")
            database.commit()
            cancel.wait(pause)
    finally:
        database.close()


def startup_command():
    executable = Path(sys.executable)
    if getattr(sys, "frozen", False):
        return [str(executable), "--minimized"]
    if sys.platform == "darwin":
        for parent in executable.parents:
            native = parent / "Contents" / "MacOS" / "Deluxe Guard"
            if parent.suffix == ".app" and native.is_file():
                return [str(native), "--minimized"]
    if sys.platform == "win32" and executable.with_name("pythonw.exe").exists():
        executable = executable.with_name("pythonw.exe")
    return [str(executable), str(Path(sys.argv[0]).resolve()), "--minimized"]


def set_startup(enabled):
    name = "DeluxeGuard"
    if sys.platform == "win32":
        import winreg
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            if enabled:
                winreg.SetValueEx(key, name, 0, winreg.REG_SZ, subprocess.list2cmdline(startup_command()))
            else:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
        return
    if sys.platform == "darwin":
        label = "org.isecurity.deluxeguard.startup"
        destination = Path.home() / "Library" / "LaunchAgents" / f"{label}.plist"
        content = plistlib.dumps({"Label": label, "ProgramArguments": startup_command(), "RunAtLoad": True})
    else:
        destination = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "autostart" / "deluxe-guard.desktop"
        args = []
        for arg in startup_command():
            escaped = arg.replace("\\", "\\\\").replace('"', '\\"').replace('`', '\\`').replace('$', '\\$').replace('%', '%%')
            args.append('"' + escaped + '"')
        content = ("[Desktop Entry]\nType=Application\nName=Deluxe Guard\nExec=" + " ".join(args) + "\n").encode()
    if not enabled:
        destination.unlink(missing_ok=True)
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as handle:
        handle.write(content)
        pending = Path(handle.name)
    pending.replace(destination)


def command(args, env=None):
    result = subprocess.run(args, capture_output=True, text=True, errors="replace", timeout=35, env=env,
                            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode:
        raise ValueError((result.stderr.strip() or result.stdout.strip() or "The operating system declined the command.")[-360:])
    return result.stdout.strip()


def powershell(script, variables):
    environment = {**os.environ, **variables}
    return command(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "$ErrorActionPreference='Stop'; " + script], environment)


def vpn_profiles():
    if sys.platform == "win32":
        output = powershell(
            "$profiles=@(Get-VpnConnection -ErrorAction SilentlyContinue) + @(Get-VpnConnection -AllUserConnection -ErrorAction SilentlyContinue); ConvertTo-Json -InputObject @($profiles | Select-Object -ExpandProperty Name -Unique) -Compress",
            {})
        return json.loads(output) if output else []
    if sys.platform == "darwin":
        output = command(["/usr/sbin/scutil", "--nc", "list"])
        return sorted(set(re.findall(r'\s"([^"]+)"\s+\[VPN:', output)))
    if not shutil.which("nmcli"):
        return []
    output = command(["nmcli", "-t", "-f", "TYPE,NAME", "connection", "show"])
    names = []
    for line in output.splitlines():
        kind, _, name = line.partition(":")
        if kind in {"vpn", "wireguard"} and name:
            names.append(re.sub(r"\\(.)", r"\1", name))
    return sorted(set(names), key=str.casefold)


def vpn_control(profile, connect):
    if not profile.strip() or len(profile) > 160 or any(ord(char) < 32 for char in profile):
        raise ValueError("Enter a saved system VPN profile name.")
    if sys.platform == "win32":
        listing = powershell(
            "$v=Get-VpnConnection -Name $env:DELUXE_VPN -ErrorAction SilentlyContinue; if(!$v){$v=Get-VpnConnection -AllUserConnection -Name $env:DELUXE_VPN -ErrorAction SilentlyContinue}; if(!$v){throw 'VPN profile not found'}; $v.Name",
            {"DELUXE_VPN": profile})
        command(["rasdial.exe", listing] + ([] if connect else ["/disconnect"]))
    elif sys.platform == "darwin":
        command(["/usr/sbin/scutil", "--nc", "start" if connect else "stop", profile])
    else:
        if not shutil.which("nmcli"):
            raise ValueError("Install NetworkManager or open your VPN provider’s app.")
        details = command(["nmcli", "-g", "connection.type,connection.uuid", "connection", "show", "id", profile]).splitlines()
        if len(details) != 2 or details[0] not in {"vpn", "wireguard"}:
            raise ValueError("Choose one saved NetworkManager VPN or WireGuard profile.")
        command(["nmcli", "connection", "up" if connect else "down", "uuid", details[1]])


def vpn_state(profile):
    if not profile:
        raise ValueError("Choose a saved VPN profile.")
    if sys.platform == "win32":
        return powershell(
            "$v=Get-VpnConnection -Name $env:DELUXE_VPN -ErrorAction SilentlyContinue; if(!$v){$v=Get-VpnConnection -AllUserConnection -Name $env:DELUXE_VPN -ErrorAction SilentlyContinue}; if(!$v){throw 'VPN profile not found'}; $v.ConnectionStatus",
            {"DELUXE_VPN": profile})
    if sys.platform == "darwin":
        output = command(["/usr/sbin/scutil", "--nc", "status", profile]).splitlines()
        return output[0] if output else "Status unavailable"
    if not shutil.which("nmcli"):
        raise ValueError("Install NetworkManager or open the provider’s app.")
    output = command(["nmcli", "-t", "-f", "TYPE,NAME", "connection", "show", "--active"])
    for line in output.splitlines():
        kind, _, name = line.partition(":")
        if kind in {"vpn", "wireguard"} and re.sub(r"\\(.)", r"\1", name) == profile:
            return "Connected"
    return "Disconnected"


def game_priority(executable, enabled):
    if sys.platform != "win32":
        raise ValueError("Per-app traffic priority is available for Windows executable files.")
    path = Path(executable).resolve()
    if path.suffix.lower() != ".exe" or (enabled and not path.is_file()):
        raise ValueError("Choose a Windows game executable (.exe).")
    identifier = "DeluxeGuard-" + hashlib.sha256(str(path).casefold().encode()).hexdigest()[:20]
    variables = {"DELUXE_QOS_NAME": identifier, "DELUXE_QOS_APP": str(path)}
    if enabled:
        powershell("if (!(Get-NetQosPolicy -PolicyStore ActiveStore -Name $env:DELUXE_QOS_NAME -ErrorAction SilentlyContinue)) { New-NetQosPolicy -Name $env:DELUXE_QOS_NAME -AppPathNameMatchCondition $env:DELUXE_QOS_APP -DSCPAction 34 -PolicyStore ActiveStore | Out-Null }", variables)
    else:
        powershell("if (Get-NetQosPolicy -PolicyStore ActiveStore -Name $env:DELUXE_QOS_NAME -ErrorAction SilentlyContinue) { Remove-NetQosPolicy -Name $env:DELUXE_QOS_NAME -PolicyStore ActiveStore -Confirm:$false }", variables)


def claim_instance(directory):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    session = (directory / "session.lock").open("a+b")
    signal = directory / "show.request"
    try:
        if os.name == "nt":
            import msvcrt
            session.seek(0)
            msvcrt.locking(session.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(session, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        session.close()
        signal.touch()
        return None, signal
    return session, signal
