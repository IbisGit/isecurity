"""Deluxe Guard's private dashboard and scan service."""
import argparse
from collections import defaultdict, deque
from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import mimetypes
from pathlib import Path
import re
import secrets
import sqlite3
from threading import BoundedSemaphore, Lock
import time
from urllib.parse import urlsplit
from zipfile import ZIP_DEFLATED, ZipFile

import scanner

ROOT = Path(__file__).resolve().parent
WEB = ROOT / "web"
DATA = ROOT / ".runtime"
LIFETIME = 7 * 24 * 60 * 60
EMAIL = re.compile(r"[^\s@]{1,80}@[^\s@]{1,100}\.[^\s@]{1,40}")
CHECKS = {"mfa", "passwords", "recovery"}
SCAN_SLOTS = BoundedSemaphore(3)
AUTH_LOCK = Lock()
AUTH_TIMES = defaultdict(deque)


class RequestError(Exception):
    def __init__(self, status, detail):
        self.status = status
        self.detail = detail


@contextmanager
def db():
    connection = sqlite3.connect(DATA / "accounts.sqlite")
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize():
    DATA.mkdir(mode=0o700, exist_ok=True)
    with db() as connection:
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS accounts (
                id INTEGER PRIMARY KEY, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL,
                salt BLOB NOT NULL, secret BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token TEXT PRIMARY KEY, account INTEGER NOT NULL, expires INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS identities (
                account INTEGER NOT NULL, email TEXT NOT NULL, checks TEXT NOT NULL DEFAULT '[]',
                PRIMARY KEY (account, email)
            );
        """)


def password_key(value, salt):
    return hashlib.scrypt(value.encode(), salt=salt, n=2**15, r=8, p=3, maxmem=64 * 1024**2)


class Handler(BaseHTTPRequestHandler):
    server_version = "DeluxeGuard"
    protocol_version = "HTTP/1.1"

    def send_headers(self, status, size, kind, extra=None):
        self.send_response(status)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(size))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()

    def log_message(self, format, *args):
        if args and ('/api/scan' in str(args[0]) or '/api/ping' in str(args[0])):
            return
        super().log_message(format, *args)

    def send_json(self, value, status=200, extra=None):
        data = json.dumps(value).encode()
        self.send_headers(status, len(data), "application/json; charset=utf-8", extra)
        self.wfile.write(data)

    def body(self, limit):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > limit:
            self.close_connection = True
            raise RequestError(413, "That file or request is too large.")
        payload = self.rfile.read(length)
        if len(payload) != length:
            raise RequestError(400, "The request ended before the file was received.")
        return payload

    def json_body(self):
        try:
            value = json.loads(self.body(8192))
            if isinstance(value, dict):
                return value
        except (ValueError, UnicodeError):
            pass
        raise RequestError(400, "Invalid request data.")

    def token(self):
        cookies = SimpleCookie(self.headers.get("Cookie", ""))
        value = cookies.get("deluxe_session")
        return hashlib.sha256(value.value.encode()).hexdigest() if value else ""

    def cookie(self, value="", age=0):
        url = urlsplit("https://" + self.headers.get("Host", ""))
        hosted = self.headers.get("X-Forwarded-Proto") == "https" or (url.hostname or "").endswith(".preview.chatgpt.site")
        return {"Set-Cookie": f"deluxe_session={value}; Path=/; Max-Age={age}; HttpOnly; SameSite=Strict" + ("; Secure" if hosted else "")}

    def account(self):
        with db() as connection:
            user = connection.execute(
                """SELECT id, email, name FROM accounts JOIN sessions ON id=account
                   WHERE token=? AND expires>?""", (self.token(), int(time.time()))
            ).fetchone()
            if user is None:
                return None
            identities = connection.execute(
                "SELECT email, checks FROM identities WHERE account=? ORDER BY email", (user["id"],)
            ).fetchall()
        return {**dict(user), "identities": [{"email": row["email"], "checks": json.loads(row["checks"])} for row in identities]}

    def auth(self, action, payload):
        now = int(time.time())
        with AUTH_LOCK:
            for address, recent in list(AUTH_TIMES.items()):
                while recent and recent[0] <= now - 60:
                    recent.popleft()
                if not recent:
                    del AUTH_TIMES[address]
            recent = AUTH_TIMES[self.client_address[0]]
            if len(recent) >= 10:
                raise RequestError(429, "Too many attempts. Try again in a minute.")
            recent.append(now)
        email = payload.get("email", "")
        password = payload.get("password", "")
        if not isinstance(email, str) or not isinstance(password, str):
            raise RequestError(400, "Enter an email address and password.")
        email = email.strip().lower()
        if not EMAIL.fullmatch(email) or not 12 <= len(password) <= 128:
            raise RequestError(400, "Enter an email address and a password of 12 to 128 characters.")
        with db() as connection:
            if action == "register":
                name = payload.get("name", "")
                if not isinstance(name, str) or not 1 <= len(name.strip()) <= 50:
                    raise RequestError(400, "Enter a name of 1 to 50 characters.")
                salt = secrets.token_bytes(16)
                key = password_key(password, salt)
                try:
                    account_id = connection.execute(
                        "INSERT INTO accounts (email,name,salt,secret) VALUES (?,?,?,?)",
                        (email, name.strip(), salt, key)
                    ).lastrowid
                    connection.execute("INSERT INTO identities (account,email) VALUES (?,?)", (account_id, email))
                except sqlite3.IntegrityError:
                    raise RequestError(409, "That Deluxe Main email is already registered.")
            else:
                user = connection.execute("SELECT id,salt,secret FROM accounts WHERE email=?", (email,)).fetchone()
                key = password_key(password, user["salt"] if user else bytes(16))
                if user is None or not secrets.compare_digest(key, user["secret"]):
                    raise RequestError(401, "Email or password is incorrect.")
                account_id = user["id"]
            token = secrets.token_urlsafe(32)
            connection.execute("DELETE FROM sessions WHERE token=? OR expires<=?", (self.token(), now))
            connection.execute(
                "INSERT INTO sessions VALUES (?,?,?)", (hashlib.sha256(token.encode()).hexdigest(), account_id, now + LIFETIME)
            )
        self.send_json({"ok": True}, extra=self.cookie(token, LIFETIME))

    def identity(self, payload):
        user = self.account()
        if user is None:
            raise RequestError(401, "Sign in to Deluxe Main first.")
        action = payload.get("action")
        email = payload.get("email", "")
        if not isinstance(email, str) or not EMAIL.fullmatch(email):
            raise RequestError(400, "Enter a valid email address.")
        email = email.lower()
        with db() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if action == "add":
                count = connection.execute("SELECT COUNT(*) FROM identities WHERE account=?", (user["id"],)).fetchone()[0]
                if count >= 20:
                    raise RequestError(400, "This account already has 20 linked addresses.")
                connection.execute("INSERT OR IGNORE INTO identities (account,email) VALUES (?,?)", (user["id"], email))
            elif action == "remove" and email != user["email"]:
                connection.execute("DELETE FROM identities WHERE account=? AND email=?", (user["id"], email))
            elif action == "check":
                checks = payload.get("checks")
                if not isinstance(checks, list) or any(not isinstance(item, str) or item not in CHECKS for item in checks):
                    raise RequestError(400, "Invalid checklist.")
                connection.execute(
                    "UPDATE identities SET checks=? WHERE account=? AND email=?",
                    (json.dumps(list(dict.fromkeys(checks))), user["id"], email)
                )
            else:
                raise RequestError(400, "Invalid identity action.")
        self.send_json({"account": self.account()})

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/api/ping":
            self.send_headers(204, 0, "text/plain")
        elif path == "/api/status":
            self.send_json({"engine": scanner.ready(), "limit": scanner.MAX_FILE,
                            "rulesDate": datetime.fromtimestamp(scanner.DATABASE.stat().st_mtime, timezone.utc).date().isoformat()
                            if scanner.DATABASE.exists() else None})
        elif path == "/api/account":
            self.send_json({"account": self.account()})
        elif path == "/companion.zip":
            buffer = io.BytesIO()
            with ZipFile(buffer, "w", ZIP_DEFLATED) as archive:
                for name in ("companion.py", "scanner.py", "requirements.txt", "setup_scanner.py", "README.md"):
                    archive.write(ROOT / name, f"deluxe-guard/{name}")
            payload = buffer.getvalue()
            self.send_headers(200, len(payload), "application/zip", {"Content-Disposition": 'attachment; filename="deluxe-guard-linux.zip"'})
            self.wfile.write(payload)
        else:
            file = WEB / ("index.html" if path == "/" else path.lstrip("/"))
            if not file.is_relative_to(WEB) or ".." in file.parts or not file.is_file():
                self.send_json({"error": "Page unavailable."}, 404)
                return
            content = file.read_bytes()
            self.send_headers(200, len(content), mimetypes.guess_type(file)[0] or "application/octet-stream")
            self.wfile.write(content)

    def do_POST(self):
        try:
            if self.headers.get("X-Deluxe") != "1":
                raise RequestError(403, "Open the Deluxe Guard dashboard to continue.")
            path = urlsplit(self.path).path
            if path == "/api/scan":
                if not SCAN_SLOTS.acquire(blocking=False):
                    raise RequestError(503, "Scanner busy. Retry in a moment.")
                try:
                    data = self.body(scanner.MAX_FILE)
                    self.send_json(scanner.scan(data))
                finally:
                    SCAN_SLOTS.release()
            elif path in {"/api/login", "/api/register"}:
                self.auth(path.rsplit("/", 1)[1], self.json_body())
            elif path == "/api/logout":
                self.json_body()
                with db() as connection:
                    connection.execute("DELETE FROM sessions WHERE token=?", (self.token(),))
                self.send_json({"ok": True}, extra=self.cookie())
            elif path == "/api/identity":
                self.identity(self.json_body())
            else:
                raise RequestError(404, "Action unavailable.")
        except RequestError as error:
            self.close_connection = True
            self.send_json({"error": error.detail}, error.status)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=3000)
    args = parser.parse_args()
    initialize()
    with ThreadingHTTPServer((args.host, args.port), Handler) as server:
        print(f"Deluxe Guard listening on {args.host}:{args.port}", flush=True)
        server.serve_forever()
