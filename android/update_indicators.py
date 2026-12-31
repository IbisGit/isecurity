"""Extract known Android file fingerprints from MIT-licensed MVT reports."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
from urllib.request import urlopen


ROOT = Path(__file__).resolve().parent / "assets"
REVISION = "3dac5fbdf7b2a501b47291fd1acea064f72080ec"
ORIGIN = f"https://raw.githubusercontent.com/mvt-project/mvt-indicators/{REVISION}/"
REPORTS = {
    "2023-07-25_wyrmspy_dragonegg/wyrmspy_dragonegg.stix2": "WyrmSpy / DragonEgg",
    "2024-12-25_eaglemsgspy/eaglemsgspy.stix2": "EagleMsgSpy",
    "2026-05-26_btmob/btmob.stix2": "BTMOB",
    "2026-12-03_robco_ultramob/ultramob.stix2": "RobCo / UltraMob",
}
PATTERN = re.compile(r"""file:hashes\.['"]?sha[-_]?256['"]?\s*=\s*'([0-9a-f]{64})'""", re.IGNORECASE)


def download(path):
    with urlopen(ORIGIN + path, timeout=20) as response:
        return response.read()


def main():
    fingerprints = {}
    with ThreadPoolExecutor() as workers:
        files = workers.map(download, REPORTS)
        for (source, name), data in zip(REPORTS.items(), files):
            count = 0
            for item in json.loads(data)["objects"]:
                for digest in PATTERN.findall(item.get("pattern", "")):
                    fingerprints[digest.lower()] = name
                    count += 1
            print(f"{source}: {count} file fingerprints")
    fingerprints["275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"] = "EICAR test file"
    ROOT.mkdir(exist_ok=True)
    comments = f"# MVT Indicators {REVISION}\n# Format: SHA-256 TAB Detection name\n"
    (ROOT / "fingerprints.tsv").write_text(
        comments + "".join(f"{digest}\t{name}\n" for digest, name in sorted(fingerprints.items())), encoding="utf-8"
    )
    (ROOT / "MVT-LICENSE.txt").write_bytes(download("LICENSE"))


if __name__ == "__main__":
    main()
