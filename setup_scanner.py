"""Download YARA Forge core rules and atomically replace the compiled database."""
import os
from pathlib import Path
import tempfile
from urllib.request import urlretrieve
from zipfile import ZipFile

import yara

ROOT = Path(__file__).resolve().parent / ".runtime"
RULES_URL = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"


def main():
    ROOT.mkdir(mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT) as folder:
        bundle = Path(folder, "core.zip")
        print("Downloading YARA Forge core rules…", flush=True)
        urlretrieve(RULES_URL, bundle)
        with ZipFile(bundle) as archive:
            source = archive.read("packages/core/yara-rules-core.yar").decode("utf-8")
        print("Compiling rules…", flush=True)
        rules = yara.compile(source=source, includes=False)
        compiled = Path(folder, "malware.yarc")
        rules.save(str(compiled))
        os.replace(compiled, ROOT / "malware.yarc")
    print("Scanner database ready.")


if __name__ == "__main__":
    main()
