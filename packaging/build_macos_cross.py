"""Assemble and ad-hoc sign a macOS desktop app on a non-Mac build machine."""
import argparse
from pathlib import Path
import plistlib
import shutil
import subprocess
import tarfile
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
FILES = ("scanner.py", "setup_scanner.py", "desktop/__init__.py", "desktop/core.py", "desktop/protection.py", "desktop/cleanup.py", "desktop/updater.py", "desktop/update_key.py")


def include(member):
    path = Path(member.name)
    excluded = {"include", "tests", "test", "idlelib", "ensurepip", "__pycache__", "pip"}
    return not excluded.intersection(path.parts) and path.suffix not in {".a", ".pyc"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("arm64", "x86_64"))
    parser.add_argument("runtime", type=Path)
    parser.add_argument("yara_wheel", type=Path)
    parser.add_argument("certifi_wheel", type=Path)
    parser.add_argument("--zig", default="zig")
    parser.add_argument("--codesign", default="rcodesign")
    parser.add_argument("--runtime-wheel", type=Path, action="append", default=[])
    args = parser.parse_args()
    output = ROOT / "release" / f"DeluxeGuard-macOS-{args.arch}.zip"
    output.parent.mkdir(exist_ok=True)
    work = ROOT / ".runtime"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as directory:
        bundle = Path(directory, "Deluxe Guard.app")
        contents = bundle / "Contents"
        resources = contents / "Resources"
        resources.mkdir(parents=True)
        launcher = contents / "MacOS" / "Deluxe Guard"
        launcher.parent.mkdir()
        with tarfile.open(args.runtime) as runtime:
            runtime.extractall(resources, members=(member for member in runtime if include(member)), filter="data")
        python_bin = resources / "python" / "bin" / "python3.12"
        site_packages = resources / "python" / "lib" / "python3.12" / "site-packages"
        for wheel in (args.yara_wheel, args.certifi_wheel, *args.runtime_wheel):
            with ZipFile(wheel) as archive:
                archive.extractall(site_packages)
        for filename in FILES:
            destination = site_packages / filename
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / filename, destination)
        # The launcher runs the bundled application with Python isolated mode. That mode
        # uses the bundled site-packages directory and ignores user-level Python settings.
        app = resources / "app"
        app.mkdir()
        shutil.copyfile(ROOT / "desktop_app.py", app / "desktop_app.py")
        with (contents / "Info.plist").open("wb") as plist:
            plistlib.dump({
                "CFBundleExecutable": "Deluxe Guard",
                "CFBundleIdentifier": "org.isecurity.deluxeguard",
                "CFBundleInfoDictionaryVersion": "6.0",
                "CFBundleName": "Deluxe Guard",
                "CFBundlePackageType": "APPL",
                "CFBundleShortVersionString": "1.3.0",
                "CFBundleVersion": "4",
                "LSMinimumSystemVersion": "15.0",
                "NSHighResolutionCapable": True,
            }, plist)
        if not python_bin.is_file():
            parser.error("The input runtime archive must contain Python 3.12 for macOS.")
        target = "aarch64" if args.arch == "arm64" else "x86_64"
        subprocess.run([args.zig, "cc", "-target", f"{target}-macos.15.0", "-O2", "-Wl,-headerpad,0x4000",
                        str(ROOT / "packaging" / "macos_launcher.c"), "-o", str(launcher)], check=True)
        subprocess.run([args.codesign, "sign", str(bundle)], check=True)
        subprocess.run([args.codesign, "print-signature-info", str(launcher)], check=True, stdout=subprocess.DEVNULL)
        result = Path(directory, output.name)
        subprocess.run(["zip", "-q", "-r", "-y", str(result), bundle.name], cwd=directory, check=True)
        result.replace(output)


if __name__ == "__main__":
    main()
