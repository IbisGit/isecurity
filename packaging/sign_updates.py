"""Prepare an authenticated release feed and its versioned desktop downloads."""
import argparse
from base64 import b64encode
import hashlib
import json
from pathlib import Path
import shutil
import sys

from cryptography.hazmat.primitives import serialization

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from desktop.updater import FILES, MAX_PACKAGE, RELEASE_PUBLIC_KEY, VERSION


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("key", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    secret = serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    public = secret.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    if public != RELEASE_PUBLIC_KEY:
        parser.error("The key does not match the pinned release public key.")
    destination = args.output / VERSION
    destination.mkdir(parents=True, exist_ok=True)
    packages = {}
    for system, pattern in FILES.items():
        name = pattern.format(version=VERSION)
        source = ROOT / "release" / name
        size = source.stat().st_size
        if not 0 < size <= MAX_PACKAGE:
            parser.error(f"Invalid package size: {name}")
        with source.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        shutil.copyfile(source, destination / name)
        packages[system] = {"name": name, "size": size, "sha256": digest}
    payload = json.dumps({"schema": 1, "version": VERSION, "packages": packages}, sort_keys=True).encode("utf-8")
    envelope = {"signed": b64encode(payload).decode("ascii"), "signature": b64encode(secret.sign(payload)).decode("ascii")}
    temporary = args.output / "latest.new"
    temporary.write_text(json.dumps(envelope) + "\n", encoding="utf-8")
    temporary.replace(args.output / "latest.json")
    print(f"Signed desktop update manifest for {VERSION}.")


if __name__ == "__main__":
    main()
