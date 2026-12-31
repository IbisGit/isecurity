"""Serve the public-facing files and installer packages without an app backend."""
import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import mimetypes
from pathlib import Path
import shutil
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
PAGES = {
    "/": ROOT / "download/index.html",
    "/index.html": ROOT / "download/index.html",
    "/download.html": ROOT / "download/download.html",
    "/style.css": ROOT / "download/style.css",
}
ASSETS = {"hero.webp", "icons.css", "inter.woff2", "phosphor.woff2"}
DOWNLOADS = {
    "DeluxeGuard-Setup-x64.exe",
    "DeluxeGuard-macOS-arm64.dmg",
    "DeluxeGuard-macOS-arm64.zip",
    "DeluxeGuard-macOS-x86_64.dmg",
    "DeluxeGuard-macOS-x86_64.zip",
    "DeluxeGuard-Android.apk",
    "deluxe-guard_1.3.0_amd64.deb",
    "deluxe-guard_1.3.1_amd64.deb",
    "deluxe-guard_1.4.0_amd64.deb",
    "deluxe-guard-linux-x86_64.tar.gz",
    "SHA256SUMS",
}


class Downloads(BaseHTTPRequestHandler):
    def serve(self, body):
        path = urlsplit(self.path).path
        name = path.rsplit("/", 1)[-1]
        file = PAGES.get(path)
        attachment = path == f"/downloads/{name}" and name in DOWNLOADS
        if attachment:
            file = ROOT / "release" / name
        elif path == f"/assets/{name}" and name in ASSETS:
            file = ROOT / "web/assets" / name
        if not file or not file.is_file():
            self.send_error(404)
            return

        content_type = "application/octet-stream" if attachment else mimetypes.guess_type(file)[0] or "application/octet-stream"
        with file.open("rb") as stream:
            self.send_response(200)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(file.stat().st_size))
            self.send_header("X-Content-Type-Options", "nosniff")
            if attachment:
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
            self.end_headers()
            if body:
                shutil.copyfileobj(stream, self.wfile)

    def do_GET(self):
        self.serve(True)

    def do_HEAD(self):
        self.serve(False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    args = parser.parse_args()
    ThreadingHTTPServer((args.host, args.port), Downloads).serve_forever()
