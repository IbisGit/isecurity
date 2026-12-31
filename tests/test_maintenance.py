import os
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
import time
import unittest
from unittest.mock import patch

import yara

import scanner
from desktop import cleanup
from desktop.core import scan_file
from desktop.protection import watch_device


class MaintenanceTests(unittest.TestCase):
    def test_cleanup_handles_fresh_caches_and_keeps_changed_files(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            cache = root / "cache"
            temporary = root / "temporary"
            cache.mkdir()
            temporary.mkdir()
            fresh_cache = cache / "fresh"
            fresh_cache.write_bytes(b"cache")
            changed = cache / "changed"
            changed.write_bytes(b"cache")
            recent_temp = temporary / "recent"
            recent_temp.write_bytes(b"recent")
            old_temp = temporary / "old"
            old_temp.write_bytes(b"old")
            now = time.time()
            os.utime(old_temp, (now - 86401, now - 86401))
            locations = [(cleanup.BROWSER, cache), (cleanup.TEMPORARY, temporary)]

            candidates, capped = cleanup.preview(locations, now=now)
            self.assertFalse(capped)
            self.assertEqual({item.path for item in candidates}, {fresh_cache, changed, old_temp})

            changed.write_bytes(b"changed after review")
            count, size, skipped = cleanup.remove(candidates)
            self.assertEqual((count, skipped), (2, 1))
            self.assertGreater(size, 0)
            self.assertTrue(changed.exists())
            self.assertTrue(recent_temp.exists())
            self.assertFalse(fresh_cache.exists())
            self.assertFalse(old_temp.exists())

    def test_device_watch_checks_changed_files_outside_downloads(self):
        with TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            storage = root / "storage"
            storage.mkdir()
            documents = root / "Documents"
            documents.mkdir()
            file = documents / "sample.txt"
            file.write_bytes(b"ordinary")
            timestamp = time.time() - 30
            os.utime(file, (timestamp, timestamp))
            rules = storage / "rules.yarc"
            yara.compile(source='rule maintenance_fixture { strings: $a = "DeluxeGuardTestMarker" condition: $a }').save(str(rules))
            calls = []
            detections = []

            def scan(path):
                calls.append(path)
                return scan_file(path)

            stop = Event()
            passes = 0

            def report(kind, value):
                nonlocal passes
                if kind == "detection":
                    detections.append(value)
                if kind == "status" and value.startswith("Watching"):
                    passes += 1
                    if passes == 2:
                        file.write_bytes(b"DeluxeGuardTestMarker")
                        os.utime(file, (timestamp, timestamp))
                    if passes == 3:
                        stop.set()

            with patch.object(scanner, "DATABASE", rules):
                watch_device(storage, stop, scan, report, roots=lambda: [root], pause=0)
                self.assertEqual(calls, [file, file])
                self.assertEqual([detection["detail"] for detection in detections], ["maintenance_fixture"])


if __name__ == "__main__":
    unittest.main()
