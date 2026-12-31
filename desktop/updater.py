"""Verify and stage desktop upgrades from the official release feed."""
from base64 import b64decode
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.request import HTTPRedirectHandler, Request, build_opener

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from desktop.update_key import RELEASE_PUBLIC_KEY

VERSION = "1.3.1"
BASE_URL = "https://ibisgit.github.io/isecurity/updates/"
MAX_MANIFEST = 64 * 1024
MAX_PACKAGE = 256 * 1024 * 1024
FILES = {
    "windows-x64": "DeluxeGuard-Setup-x64.exe",
    "macos-arm64": "DeluxeGuard-macOS-arm64.dmg",
    "macos-x86_64": "DeluxeGuard-macOS-x86_64.dmg",
    "linux-deb-x64": "deluxe-guard_{version}_amd64.deb",
    "linux-portable-x64": "deluxe-guard-linux-x86_64.tar.gz",
}


@dataclass(frozen=True)
class Package:
    version: str
    platform: str
    name: str
    size: int
    sha256: str


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def open_official(path):
    request = Request(BASE_URL + path, headers={"User-Agent": f"DeluxeGuard/{VERSION}"})
    return build_opener(NoRedirect()).open(request, timeout=20)


def version_tuple(version):
    if not isinstance(version, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}", version):
        raise ValueError("The update version format is invalid.")
    return tuple(map(int, version.split(".")))


def current_platform():
    architecture = platform.machine().lower()
    if sys.platform == "win32" and architecture in {"amd64", "x86_64"}:
        return "windows-x64"
    if sys.platform == "darwin" and architecture in {"arm64", "x86_64"}:
        return f"macos-{architecture}"
    if sys.platform.startswith("linux") and architecture in {"amd64", "x86_64"}:
        if Path(sys.executable).resolve().parent == Path("/opt/deluxe-guard"):
            return "linux-deb-x64"
        return "linux-portable-x64"
    return None


def package_for_system(envelope_bytes, system, current=VERSION, public_key=RELEASE_PUBLIC_KEY):
    try:
        envelope = json.loads(envelope_bytes)
        payload = b64decode(envelope["signed"], validate=True)
        signature = b64decode(envelope["signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, payload)
        release = json.loads(payload)
        release_version = release["version"]
        if release["schema"] != 1:
            raise ValueError("Unsupported update feed format.")
        if version_tuple(release_version) <= version_tuple(current):
            return None
        asset = release["packages"][system]
        name = FILES[system].format(version=release_version)
        digest, size = asset["sha256"], asset["size"]
        if (asset["name"] != name or type(size) is not int or not 0 < size <= MAX_PACKAGE
                or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
            raise ValueError("The release package information is invalid.")
    except (InvalidSignature, KeyError, TypeError, AttributeError, ValueError) as error:
        raise ValueError("The update feed could not be verified.") from error
    return Package(release_version, system, name, size, digest)


def file_matches(path, package):
    if not path.is_file() or path.is_symlink() or path.stat().st_size != package.size:
        return False
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == package.sha256


def stage(package, updates):
    directory = updates / package.version
    directory.mkdir(parents=True, mode=0o700, exist_ok=True)
    destination = directory / package.name
    if file_matches(destination, package):
        return destination
    scratch = None
    try:
        with open_official(f"{package.version}/{package.name}") as response, tempfile.NamedTemporaryFile(
                dir=directory, suffix=".part", delete=False) as file:
            scratch = Path(file.name)
            total = 0
            while block := response.read(256 * 1024):
                total += len(block)
                if total > package.size:
                    raise ValueError("The update is larger than expected.")
                file.write(block)
        if not file_matches(scratch, package):
            raise ValueError("The downloaded update did not match the signed release.")
        scratch.replace(destination)
        return destination
    finally:
        if scratch is not None:
            scratch.unlink(missing_ok=True)


def check_and_stage(directory):
    system = current_platform()
    if system is None:
        raise ValueError("Automatic updates are unavailable for this desktop architecture.")
    with open_official("latest.json") as response:
        envelope = response.read(MAX_MANIFEST + 1)
    if len(envelope) > MAX_MANIFEST:
        raise ValueError("The update feed is larger than expected.")
    package = package_for_system(envelope, system)
    return (package, stage(package, directory)) if package else None


def open_installer(package, path):
    if not file_matches(path, package):
        raise ValueError("The downloaded update has changed. Check for updates again.")
    if package.platform == "windows-x64":
        powershell = Path(os.environ.get("SystemRoot", "C:\\Windows")) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        script = ('Wait-Process -Id ([int]$env:DELUXE_UPDATE_PID) -ErrorAction SilentlyContinue; '
                  'Start-Process -FilePath $env:DELUXE_UPDATE_FILE')
        env = {**os.environ, "DELUXE_UPDATE_PID": str(os.getpid()), "DELUXE_UPDATE_FILE": str(path)}
        subprocess.Popen([str(powershell), "-NoProfile", "-NonInteractive", "-Command", script],
                         env=env, creationflags=subprocess.CREATE_NO_WINDOW)
        return
    if package.platform.startswith("macos-"):
        subprocess.Popen(["/usr/bin/open", str(path)])
        return
    opener = shutil.which("xdg-open")
    if not opener:
        raise ValueError(f"Open the verified update manually at {path}.")
    subprocess.Popen([opener, str(path.parent if package.platform == "linux-portable-x64" else path)])
