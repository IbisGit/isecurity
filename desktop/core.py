"""On-device settings, accounts, file monitoring, and quarantine."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys

import scanner

EMAIL = re.compile(r"[^\s@]+@[^\s@]+\.[^\s@]+")
IN_PROGRESS = (".crdownload", ".part", ".download", ".tmp")
CHECKLIST = {
    "mfa": "Two-factor authentication enabled",
    "password": "Unique password in use",
    "recovery": "Recovery information up to date",
}


def data_folder():
    override = os.environ.get("DELUXE_GUARD_HOME")
    if override:
        return Path(override)
    if sys.platform == "win32":
        return Path(os.environ["LOCALAPPDATA"]) / "DeluxeGuard"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "Deluxe Guard"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "deluxe-guard"


class Storage:
    def __init__(self, directory):
        self.directory = directory
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.file = directory / "desktop.json"
        self.data = {"folder": "", "monitor": False, "history": [], "users": {}}
        if self.file.exists():
            self.data.update(json.loads(self.file.read_text(encoding="utf-8")))

    def save(self):
        temporary = self.file.with_suffix(".new")
        temporary.write_text(json.dumps(self.data, ensure_ascii=False), encoding="utf-8")
        if os.name != "nt":
            temporary.chmod(0o600)
        temporary.replace(self.file)

    def authenticate(self, email, password, name=None):
        email = email.strip().lower()
        if not EMAIL.fullmatch(email) or len(email) > 180 or not 12 <= len(password) <= 128:
            raise ValueError("Enter a valid email and a 12–128 character password.")
        users = self.data["users"]
        profile = users.get(email)
        if name is not None:
            if profile:
                raise ValueError("That email already has a Deluxe Main account on this device.")
            name = name.strip()
            if not 1 <= len(name) <= 50:
                raise ValueError("Enter a name from 1 to 50 characters.")
            salt = secrets.token_bytes(16)
            users[email] = {
                "name": name, "salt": salt.hex(), "key": password_key(password, salt),
                "identities": {email: []},
            }
            self.save()
        else:
            salt = bytes.fromhex(profile["salt"]) if profile else bytes(16)
            key = password_key(password, salt)
            if not profile or not hmac.compare_digest(profile["key"], key):
                raise ValueError("Email or password is incorrect.")
        return email


def password_key(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024**2).hex()


def file_stamp(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def regular(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Choose a regular file without links.")
    return info


def scan_file(path):
    stamp = file_stamp(regular(path))
    if stamp[2] > scanner.MAX_FILE:
        return {"status": "partial", "detail": "File exceeds the 40 MiB scan limit."}
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if file_stamp(os.fstat(stream.fileno())) != stamp:
            raise ValueError("File changed before it could be scanned.")
        data = stream.read(scanner.MAX_FILE + 1)
        if file_stamp(os.fstat(stream.fileno())) != stamp or len(data) != stamp[2]:
            raise ValueError("File changed during the scan.")
    return scanner.scan(data)


def quarantine(candidate, base, identifier):
    folder = base / ".deluxe-quarantine"
    folder.mkdir(mode=0o700, exist_ok=True)
    info = folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
        raise ValueError("Quarantine folder is a link or is unavailable.")
    if os.name != "nt" and (info.st_uid != os.getuid() or info.st_mode & 0o077):
        raise ValueError("Open the permissions for that quarantine folder and restrict it to the current user.")
    if file_stamp(regular(candidate)) != identifier:
        raise ValueError("File changed before quarantine.")
    destination = folder / (secrets.token_hex(16) + ".blocked")
    candidate.rename(destination)
    if os.name != "nt":
        destination.chmod(0o600, follow_symlinks=False)
    return destination


def digest_matches(path, expected):
    if regular(path).st_size > scanner.MAX_FILE:
        return False
    with path.open("rb") as stream:
        actual = hashlib.sha256(stream.read(scanner.MAX_FILE + 1)).hexdigest()
    return hmac.compare_digest(actual, expected)


class DownloadMonitor:
    def __init__(self, folder):
        self.folder = folder
        self.previous = {}
        self.checked = {}

    def candidates(self):
        current = {}
        for path in self.folder.iterdir():
            if path.name.startswith(".") or path.name.lower().endswith(IN_PROGRESS):
                continue
            try:
                stamp = file_stamp(regular(path))
            except (OSError, ValueError):
                continue
            current[path] = stamp
            if self.previous.get(path) == stamp and self.checked.get(path) != stamp:
                yield path, stamp
        self.previous = current
        self.checked = {path: stamp for path, stamp in self.checked.items() if path in current}
