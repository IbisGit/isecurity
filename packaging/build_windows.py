"""Assemble a Windows installer from CPython, the Windows YARA wheel, and NSIS."""
import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
FILES = ("desktop_app.py", "scanner.py", "setup_scanner.py", "README.md", "desktop/__init__.py", "desktop/core.py", "desktop/protection.py", "desktop/cleanup.py", "desktop/updater.py", "desktop/update_key.py")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("python_archive", type=Path)
    parser.add_argument("yara_wheel", type=Path)
    parser.add_argument("--makensis", default="makensis")
    parser.add_argument("--runtime-wheel", type=Path, action="append", default=[])
    args = parser.parse_args()
    runtime = ROOT / ".runtime"
    output = ROOT / "release" / "DeluxeGuard-Setup-x64.exe"
    runtime.mkdir(exist_ok=True)
    output.parent.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=runtime) as folder:
        payload = Path(folder, "payload")
        payload.mkdir()
        with tarfile.open(args.python_archive) as archive:
            members = [member for member in archive.getmembers() if include(member.name)]
            archive.extractall(payload, members=members, filter="data")
        python = payload / "python"
        for package in [args.yara_wheel, *args.runtime_wheel]:
            with ZipFile(package) as wheel:
                wheel.extractall(python / "Lib" / "site-packages")
        for name in FILES:
            destination = payload / "app" / name
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, destination)
        if not all((python / name).is_file() for name in ("pythonw.exe", "DLLs/_tkinter.pyd", "tcl/tcl8.6/init.tcl")):
            sys.exit("The Windows Python archive is missing the GUI runtime.")
        define = "/D" if sys.platform == "win32" else "-D"
        subprocess.run([
            args.makensis, f"{define}PYTHON_FILES={python / '*'}",
            f"{define}APP_FILES={payload / 'app' / '*'}", f"{define}OUTPUT={output}",
            str(ROOT / "packaging/windows.nsi"),
        ], check=True)


def include(name):
    ignored = {"test", "tests", "__pycache__", "idlelib", "include", "libs", "Scripts", "pip", "pip-26.3.1.dist-info"}
    parts = Path(name).parts
    return parts and parts[0] == "python" and not (set(parts) & ignored) and not name.endswith((".pdb", ".lib", ".pyc"))


if __name__ == "__main__":
    main()
