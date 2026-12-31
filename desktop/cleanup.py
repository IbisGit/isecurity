"""Preview and remove expired files from known user cache directories."""
from dataclasses import dataclass
import os
from pathlib import Path
import re
import stat
import sys
import tempfile
import time

MINIMUM_AGE = 7 * 24 * 60 * 60
MAX_CANDIDATES = 80_000
BROWSER = "Browser caches"
TEMPORARY = "User temporary files"


@dataclass(frozen=True)
class Candidate:
    path: Path
    root: Path
    category: str
    identity: tuple
    bytes: int


def describe_size(size):
    for unit in ("B", "KiB", "MiB", "GiB", "TiB"):
        if size < 1024 or unit == "TiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024


def known_locations():
    home = Path.home().resolve()
    locations = []
    if sys.platform == "win32":
        local = Path(os.environ.get("LOCALAPPDATA", home / "AppData/Local")).resolve()
        chromium = [local / suffix for suffix in (
            "Google/Chrome/User Data", "Microsoft/Edge/User Data", "BraveSoftware/Brave-Browser/User Data", "Chromium/User Data"
        )]
        firefox = local / "Mozilla/Firefox/Profiles"
        locations.append((TEMPORARY, local / "Temp"))
    elif sys.platform == "darwin":
        cache = home / "Library/Caches"
        chromium = [cache / suffix for suffix in ("Google/Chrome", "Microsoft Edge", "BraveSoftware/Brave-Browser", "Chromium")]
        firefox = cache / "Firefox/Profiles"
        temporary = Path(tempfile.gettempdir()).resolve()
        if re.fullmatch(r"/private/var/folders/[^/]+/[^/]+/T", str(temporary)):
            locations.append((TEMPORARY, temporary))
    else:
        cache = Path(os.environ.get("XDG_CACHE_HOME", home / ".cache")).expanduser().absolute()
        chromium = [cache / suffix for suffix in ("google-chrome", "microsoft-edge", "BraveSoftware/Brave-Browser", "chromium")]
        firefox = cache / "mozilla/firefox"

    for base in chromium:
        for profile in safe_children(base):
            if profile.name == "Default" or re.fullmatch(r"Profile \d+", profile.name):
                locations.append((BROWSER, profile / "Cache"))
                locations.append((BROWSER, profile / "Code Cache"))
    for profile in safe_children(firefox):
        locations.append((BROWSER, profile / "cache2"))
    return locations


def safe_directory(path):
    try:
        info = path.lstat()
        return (stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0) & 0x400
                and path.resolve(strict=True) == path.absolute())
    except (OSError, RuntimeError):
        return False


def safe_children(path):
    if not safe_directory(path):
        return []
    try:
        return list(path.iterdir())
    except OSError:
        return []


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def eligible(info, cutoff):
    return (stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and not getattr(info, "st_file_attributes", 0) & 0x400
            and (os.name == "nt" or info.st_uid == os.getuid())
            and info.st_mtime < cutoff)


def preview(locations=None, now=None):
    locations = known_locations() if locations is None else locations
    cutoff = (time.time() if now is None else now) - MINIMUM_AGE
    candidates = []
    seen = set()
    for category, root in locations:
        if not safe_directory(root):
            continue
        device = root.stat().st_dev
        pending = [root]
        while pending:
            directory = pending.pop()
            for path in safe_children(directory):
                try:
                    details = path.lstat()
                except OSError:
                    continue
                if details.st_dev != device or getattr(details, "st_file_attributes", 0) & 0x400:
                    continue
                if stat.S_ISDIR(details.st_mode):
                    pending.append(path)
                    continue
                if path in seen or not eligible(details, cutoff):
                    continue
                seen.add(path)
                size = getattr(details, "st_blocks", None)
                allocated = details.st_size if size is None else size * 512
                candidates.append(Candidate(path, root, category, file_identity(details), allocated))
                if len(candidates) >= MAX_CANDIDATES:
                    return candidates, True
    return candidates, False


def remove(candidates, now=None):
    cutoff = (time.time() if now is None else now) - MINIMUM_AGE
    count = total = skipped = 0
    for candidate in candidates:
        path = candidate.path
        try:
            if not path.is_relative_to(candidate.root) or not safe_directory(path.parent):
                raise ValueError
            if os.unlink in os.supports_dir_fd:
                descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    info = os.stat(path.name, dir_fd=descriptor, follow_symlinks=False)
                    if not eligible(info, cutoff) or file_identity(info) != candidate.identity:
                        raise ValueError
                    os.unlink(path.name, dir_fd=descriptor)
                finally:
                    os.close(descriptor)
            else:
                info = path.lstat()
                if not eligible(info, cutoff) or file_identity(info) != candidate.identity:
                    raise ValueError
                path.unlink()
        except (OSError, ValueError):
            skipped += 1
        else:
            count += 1
            total += candidate.bytes
    return count, total, skipped
