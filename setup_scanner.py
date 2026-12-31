"""Download YARA Forge core rules and atomically replace the compiled database."""
import os
from pathlib import Path
import shutil
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

import yara

ROOT = Path(__file__).resolve().parent / ".runtime"
RULES_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"


def build_database(destination):
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as folder:
        bundle = Path(folder, "core.zip")
        with urlopen(RULES_URL, timeout=45) as response, bundle.open("wb") as output:
            shutil.copyfileobj(response, output)
        with ZipFile(bundle) as archive:
            source = archive.read("packages/core/yara-rules-core.yar").decode("utf-8")
        rules = yara.compile(source=source, includes=False)
        compiled = Path(folder, "malware.yarc")
        rules.save(str(compiled))
        os.replace(compiled, destination)


if __name__ == "__main__":
    print("Downloading and compiling YARA Forge core rules…", flush=True)
    build_database(ROOT / "malware.yarc")
    print("Scanner database ready.")
