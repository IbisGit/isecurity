"""Offline signature scanning shared by the web app and Linux companion."""
import hashlib
import io
from lzma import LZMAError
import re
import time
from pathlib import Path
from threading import Lock
from zipfile import BadZipFile, ZipFile
from zlib import error as ZlibError

ROOT = Path(__file__).resolve().parent
DATABASE = ROOT / ".runtime" / "malware.yarc"
MAX_FILE = 40 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
EICAR = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"

try:
    import yara
except ImportError:
    yara = None

_lock = Lock()
_rules = None
_stamp = None


def get_rules():
    global _rules, _stamp
    if yara is None:
        return None
    with _lock:
        try:
            stamp = DATABASE.stat().st_mtime_ns
            if _stamp != stamp:
                _rules = yara.load(str(DATABASE))
                _stamp = stamp
            return _rules
        except (OSError, yara.Error):
            return None


def ready():
    return get_rules() is not None


def fingerprint(data):
    return hashlib.sha256(data).hexdigest()


def scan(data):
    digest = fingerprint(data)
    rules = get_rules()
    if rules is None:
        return {"status": "error", "detail": "Scanner rules are unavailable.", "digest": digest}

    budget = MAX_EXPANDED
    entries = 200
    deadline = time.monotonic() + 12

    def inspect(payload, depth=0):
        nonlocal budget, entries
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "", True
        if fingerprint(payload) == EICAR:
            return "EICAR test file", False
        found = rules.match(data=payload, timeout=max(1, int(remaining)))
        if found:
            return str(found[0]), False
        if not payload.startswith(b"PK\x03\x04"):
            return "", False
        if depth == 2:
            return "", True
        partial = False
        try:
            with ZipFile(io.BytesIO(payload)) as archive:
                for member in archive.infolist():
                    if member.is_dir():
                        continue
                    if entries <= 0:
                        return "", True
                    entries -= 1
                    if member.flag_bits & 1 or member.file_size > budget:
                        partial = True
                        continue
                    with archive.open(member) as handle:
                        contents = handle.read(member.file_size + 1)
                    if len(contents) != member.file_size:
                        partial = True
                        continue
                    budget -= len(contents)
                    match, incomplete = inspect(contents, depth + 1)
                    if match:
                        return match, False
                    partial |= incomplete
        except (BadZipFile, EOFError, LZMAError, RuntimeError, OSError, ValueError, ZlibError):
            partial = True
        return "", partial

    try:
        match, partial = inspect(data)
    except yara.TimeoutError:
        match, partial = "", True
    except yara.Error:
        return {"status": "error", "detail": "The engine could not scan this file.", "digest": digest}
    if match:
        return {"status": "threat", "detail": re.sub(r"[^\w .-]", "", match)[:130], "digest": digest}
    if partial:
        return {"status": "partial", "detail": "Part of this file exceeded scan limits or could not be read.", "digest": digest}
    return {"status": "clear", "detail": "No signature matches found.", "digest": digest}
