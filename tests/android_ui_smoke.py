"""Check the Android launcher, document picker, and primary navigation on an emulator."""
from pathlib import Path
import re
import subprocess
import tempfile
import time
from xml.etree import ElementTree

PACKAGE = "org.isecurity.deluxeguard"


def adb(*args):
    return subprocess.check_output(["adb", *args], text=True)


def expect(label, timeout=25):
    deadline = time.monotonic() + timeout
    with tempfile.TemporaryDirectory() as work:
        xml = Path(work, "screen.xml")
        while time.monotonic() < deadline:
            try:
                adb("shell", "uiautomator", "dump", "/sdcard/deluxe-ui-test.xml")
                adb("pull", "/sdcard/deluxe-ui-test.xml", str(xml))
                tree = ElementTree.parse(xml)
                for node in tree.iter("node"):
                    if node.get("text") == label:
                        return node
            except (subprocess.CalledProcessError, ElementTree.ParseError, FileNotFoundError):
                pass
            time.sleep(0.5)
    raise AssertionError(f"Missing Android control: {label}")


def tap(label):
    bounds = expect(label).get("bounds", "")
    x1, y1, x2, y2 = map(int, re.findall(r"\d+", bounds))
    adb("shell", "input", "tap", str((x1 + x2) // 2), str((y1 + y2) // 2))


def main():
    adb("install", "-r", "release/DeluxeGuard-Android.apk")
    adb("shell", "am", "start", "-W", "-n", f"{PACKAGE}/.MainActivity")
    expect("Scan a file")
    tap("Choose a file")
    for _ in range(20):
        current = adb("shell", "dumpsys", "activity", "activities")
        if any("documentsui" in line.lower() for line in current.splitlines() if "resumed" in line.lower()):
            break
        time.sleep(0.5)
    else:
        raise AssertionError("Android document picker did not open")
    adb("shell", "input", "keyevent", "4")
    expect("Recent scans")
    tap("Connection")
    expect("Run latency test")
    expect("Open VPN settings")
    tap("Settings")
    expect("Installed version 1.1.0")
    expect("Get the latest APK")
    expect("Clear scan history")
    adb("shell", "input", "keyevent", "4")
    expect("Scan a file")


if __name__ == "__main__":
    main()
