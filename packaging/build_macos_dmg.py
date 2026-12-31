"""Wrap an existing Deluxe Guard macOS app ZIP in a compressed DMG on Linux."""
import argparse
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
import tempfile
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
APP = "Deluxe Guard.app"


def build(source, output, mkfs, hfsplus, dmg):
    work = ROOT / ".runtime"
    work.mkdir(exist_ok=True)
    with ZipFile(source) as archive, tempfile.TemporaryDirectory(dir=work) as directory:
        entries = archive.infolist()
        image = Path(directory, "volume.hfs")
        payload = Path(directory, "payload")
        packaged = Path(directory, output.name)
        with image.open("wb") as volume:
            volume.truncate(sum(entry.file_size for entry in entries) + 32 * 1024**2)
        subprocess.run([mkfs, "-s", "-v", "Deluxe Guard", str(image)], check=True)

        def add(*args):
            subprocess.run([hfsplus, str(image), *args], check=True, stdout=subprocess.DEVNULL)

        folders = set()
        for entry in sorted(entries, key=lambda item: len(PurePosixPath(item.filename).parts)):
            path = PurePosixPath(entry.filename)
            if not path.parts or path.parts[0] != APP or ".." in path.parts or not path.as_posix().isascii():
                raise ValueError(f"Unexpected path in Mac app ZIP: {entry.filename}")
            for parent in reversed(path.parents):
                if parent.parts and parent not in folders:
                    add("mkdir", f"/{parent}")
                    folders.add(parent)
            destination = f"/{path}"
            mode = entry.external_attr >> 16
            if entry.is_dir():
                if path not in folders:
                    add("mkdir", destination)
                    folders.add(path)
            elif stat.S_ISLNK(mode):
                add("symlink", destination, archive.read(entry).decode("utf-8"))
            else:
                payload.write_bytes(archive.read(entry))
                add("add", str(payload), destination)
                add("chmod", "0755" if mode & 0o111 else "0644", destination)

        add("symlink", "/Applications", "/Applications")
        subprocess.run([dmg, "build", str(image), str(packaged)], check=True)
        with packaged.open("rb") as artifact:
            artifact.seek(-512, 2)
            if artifact.read(4) != b"koly":
                raise ValueError("The disk image is missing its UDIF footer.")
        packaged.replace(output)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--mkfs", default="mkfs.hfsplus")
    parser.add_argument("--hfsplus", default="hfsplus")
    parser.add_argument("--dmg", default="dmg")
    args = parser.parse_args()
    if not re.fullmatch(r"DeluxeGuard-macOS-(arm64|x86_64)\.zip", args.source.name):
        parser.error("Use a Deluxe Guard Apple silicon or Intel ZIP.")
    output = args.source.with_suffix(".dmg")
    build(args.source, output, args.mkfs, args.hfsplus, args.dmg)
    print(output)


if __name__ == "__main__":
    main()
