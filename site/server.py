"""Serve the built memscan site and its early-access API. Standard library only.

    python -P site/server.py                          # http://127.0.0.1:8000, data in site/waitlist.sqlite3
    python -P site/server.py --host 0.0.0.0 --port 8080 --db /data/waitlist.sqlite3 --trust-proxy
    python -P site/server.py export --db /data/waitlist.sqlite3 > waitlist.csv
    python -P site/server.py delete someone@example.com --db /data/waitlist.sqlite3
    python -P site/server.py --access-log /data/access.log     # kept for 30 days, then deleted

Run it behind a TLS-terminating reverse proxy in production (Caddy, nginx, a platform load balancer).
Security headers come from dist/_headers, the same file Netlify and Cloudflare Pages read.
"""

from __future__ import annotations

import argparse
import contextlib
import csv
import hashlib
import hmac
import http.server
import ipaddress
import json
import logging
import logging.handlers
import mimetypes
import os
import re
import secrets
import signal
import socketserver
import sqlite3
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any
from urllib.parse import unquote, urlsplit

SITE = Path(__file__).resolve().parent
MAX_BODY = 4096
TEAM_SIZES = {"", "1–10", "11–50", "51–200", "201–1000", "More than 1000"}
TOOLS = {"claude-code", "cursor", "copilot", "codex", "windsurf", "gemini", "other"}
EMAIL = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".mjs": "text/javascript; charset=utf-8",
    ".json": "application/json",
    ".wasm": "application/wasm",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
    ".xml": "application/xml",
    ".zip": "application/zip",
}
COMPRESSIBLE = {".html", ".css", ".js", ".mjs", ".json", ".wasm", ".svg", ".txt", ".xml"}


def parse_headers_file(path: Path) -> list[tuple[str, list[tuple[str, str]]]]:
    """Read a Netlify-style _headers file: a path pattern line, then indented 'Name: value' lines."""
    rules: list[tuple[str, list[tuple[str, str]]]] = []
    if not path.exists():
        return rules
    for raw in path.read_text(encoding="utf-8").splitlines():
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        if not raw[0].isspace():
            rules.append((raw.strip(), []))
        elif rules and ":" in raw:
            name, value = raw.strip().split(":", 1)
            rules[-1][1].append((name.strip(), value.strip()))
    return rules


def headers_for(rules: list[tuple[str, list[tuple[str, str]]]], url_path: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for pattern, headers in rules:
        if pattern == url_path or (pattern.endswith("*") and url_path.startswith(pattern[:-1])):
            out.update(dict(headers))
    return out


class RateLimiter:
    """At most `limit` events per key per `window` seconds. Keys are salted hashes kept only in memory."""

    def __init__(self, limit: int = 5, window: float = 600.0):
        self.limit, self.window = limit, window
        self.salt = secrets.token_bytes(32)
        self.events: dict[str, deque[float]] = {}
        self.lock = threading.Lock()
        self.last_purge = time.monotonic()

    def key(self, ip: str) -> str:
        return hmac.new(self.salt, ip.encode(), hashlib.sha256).hexdigest()

    def allow(self, ip: str) -> bool:
        now = time.monotonic()
        k = self.key(ip)
        with self.lock:
            # Forget hashes once their window has passed (the privacy page promises minutes, not days),
            # and bound memory under a flood.
            if now - self.last_purge > self.window or len(self.events) > 50_000:
                self.events = {key: q for key, q in self.events.items() if q and now - q[-1] < self.window}
                self.last_purge = now
            q = self.events.setdefault(k, deque())
            while q and now - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(now)
            return True


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.lock = threading.Lock()
        with self.lock:
            self.db.execute("PRAGMA journal_mode=WAL")
            self.db.execute(
                "CREATE TABLE IF NOT EXISTS waitlist ("
                " email TEXT PRIMARY KEY, company TEXT NOT NULL, team_size TEXT NOT NULL, tools TEXT NOT NULL,"
                " created_at TEXT NOT NULL, updated_at TEXT NOT NULL)"
            )

    def add(self, entry: dict[str, Any]) -> bool:
        """Insert or update. Returns True for a new email."""
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with self.lock:
            existed = self.db.execute("SELECT 1 FROM waitlist WHERE email = ?", (entry["email"],)).fetchone()
            self.db.execute(
                "INSERT INTO waitlist (email, company, team_size, tools, created_at, updated_at)"
                " VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(email) DO UPDATE SET"
                " company = excluded.company, team_size = excluded.team_size, tools = excluded.tools,"
                " updated_at = excluded.updated_at",
                (entry["email"], entry["company"], entry["team_size"], ",".join(entry["tools"]), now, now),
            )
        return existed is None

    def delete(self, email: str) -> bool:
        """Remove one signup, for a deletion request. Returns False when the address was not stored."""
        with self.lock:
            return self.db.execute("DELETE FROM waitlist WHERE email = ?", (email.strip().lower(),)).rowcount > 0

    def close(self) -> None:
        with self.lock:
            self.db.close()

    def rows(self) -> list[tuple[Any, ...]]:
        with self.lock:
            return self.db.execute(
                "SELECT email, company, team_size, tools, created_at, updated_at FROM waitlist ORDER BY created_at"
            ).fetchall()


def validate(body: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(body, dict):
        return None, "Send a JSON object."
    email = body.get("email")
    if not isinstance(email, str) or not EMAIL.match(email.strip()):
        return None, "Enter a valid email address."
    company = body.get("company", "")
    team_size = body.get("team_size", "")
    tools = body.get("tools", [])
    if not isinstance(company, str) or len(company) > 120:
        return None, "Company must be 120 characters or fewer."
    if team_size not in TEAM_SIZES:
        return None, "Choose a team size from the list."
    if not isinstance(tools, list) or not all(isinstance(t, str) and t in TOOLS for t in tools) or len(tools) > 10:
        return None, "Choose agents from the list."
    clean_company = "".join(c for c in company.strip() if c.isprintable())
    return {
        "email": email.strip().lower(),
        "company": clean_company,
        "team_size": team_size,
        "tools": sorted(set(tools)),
    }, None


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "memscan-site"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # Set on the class by make_server().
    dist: Path
    header_rules: list[tuple[str, list[tuple[str, str]]]]
    store: Store
    limiter: RateLimiter
    trust_proxy: bool
    access_log: logging.Logger | None = None

    # ---- helpers
    def client_ip(self) -> str:
        """The address to rate-limit by. Behind a proxy that is the last X-Forwarded-For entry, the one the
        proxy itself added; everything before it is whatever the client chose to send."""
        if self.trust_proxy:
            forwarded = ",".join(self.headers.get_all("X-Forwarded-For") or [])
            try:
                return str(ipaddress.ip_address(forwarded.rsplit(",", 1)[-1].strip()))
            except ValueError:
                pass
        return self.client_address[0]

    def send(
        self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None, head_only: bool = False
    ) -> None:
        self.send_response(status)
        headers = headers_for(self.header_rules, "/*")
        headers.update(extra or {})
        headers["Content-Type"] = content_type
        headers["Content-Length"] = str(len(body))
        if self.close_connection:
            headers["Connection"] = "close"
        for name, value in headers.items():
            self.send_header(name, value)
        self.end_headers()
        if not head_only:
            self.wfile.write(body)

    def send_json(self, status: int, obj: dict[str, Any]) -> None:
        self.send(status, json.dumps(obj).encode(), "application/json", {"Cache-Control": "no-store"})

    def refuse(self, status: int, message: str) -> None:
        """Answer a request whose body was not read, then close the connection, so the unread bytes can
        never be taken for the next request on it."""
        self.close_connection = True
        self.send_json(status, {"error": message})

    def log_message(self, format: str, *args: Any) -> None:
        line = f"{self.log_date_time_string()} {self.client_ip()} {format % args}"
        if self.access_log is not None:
            self.access_log.info(line)
        else:
            sys.stderr.write(line + "\n")

    # ---- static files
    def resolve(self, url_path: str) -> Path | None:
        path = unquote(url_path)
        if "\x00" in path or "\\" in path:
            return None
        parts = [p for p in path.split("/") if p]
        if any(p in (".", "..") or (p.startswith(".") and p != ".well-known") for p in parts):
            return None
        target = self.dist.joinpath(*parts)
        if target.is_dir():
            if not path.endswith("/"):
                return None  # serve_static redirects /docs to the canonical /docs/
            target = target / "index.html"
        try:
            real = target.resolve(strict=True)
            real.relative_to(self.dist)
        except (OSError, ValueError):
            return None
        return real if real.is_file() else None

    def serve_static(self, head_only: bool) -> None:
        url_path = urlsplit(self.path).path or "/"
        target = self.resolve(url_path)
        if target is None and not url_path.endswith("/") and (self.dist / url_path.lstrip("/")).is_dir():
            self.send(308, b"", "text/plain", {"Location": url_path + "/"}, head_only)
            return
        status = 200
        if target is None:
            status, target = 404, self.dist / "404.html"
        ext = target.suffix.lower()
        content_type = TYPES.get(ext) or mimetypes.guess_type(target.name)[0] or "application/octet-stream"
        extra = headers_for(self.header_rules, url_path)
        extra.pop("Content-Security-Policy", None)  # sent by send() from the /* rule
        if ext == ".html":
            extra.setdefault("Cache-Control", "no-cache")
        gz = target.with_name(target.name + ".gz")
        if ext in COMPRESSIBLE and gz.exists() and "gzip" in self.headers.get("Accept-Encoding", ""):
            body = gz.read_bytes()
            extra["Content-Encoding"] = "gzip"
            extra["Vary"] = "Accept-Encoding"
        else:
            body = target.read_bytes()
        self.send(status, body, content_type, extra, head_only)

    # ---- methods
    def do_GET(self) -> None:
        if urlsplit(self.path).path == "/api/health":
            self.send_json(200, {"ok": True})
            return
        self.serve_static(head_only=False)

    def do_HEAD(self) -> None:
        self.serve_static(head_only=True)

    def do_POST(self) -> None:
        if urlsplit(self.path).path != "/api/waitlist":
            self.refuse(404, "Not found.")
            return
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        if origin and urlsplit(origin).netloc != host:
            self.refuse(403, "Cross-site requests are not accepted.")
            return
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            self.refuse(415, "Send JSON.")
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self.refuse(411, "Content-Length is required.")
            return
        if length < 0 or length > MAX_BODY:
            self.refuse(413, "Request too large.")
            return
        if not self.limiter.allow(self.client_ip()):
            self.refuse(429, "Too many requests. Wait a few minutes.")
            return
        try:
            body = json.loads(self.rfile.read(length) or b"null")
        except ValueError:
            self.send_json(400, {"error": "The request body isn't valid JSON."})
            return
        if isinstance(body, dict) and body.get("website"):
            self.send_json(201, {"ok": True})  # honeypot: look successful, store nothing
            return
        entry, error = validate(body)
        if entry is None:
            self.send_json(422, {"error": error})
            return
        created = self.store.add(entry)
        self.send_json(201 if created else 200, {"ok": True})

    def do_PUT(self) -> None:
        self.refuse(405, "Method not allowed.")

    do_DELETE = do_PATCH = do_PUT


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def server_bind(self) -> None:
        # http.server looks up this machine's full name here. Nothing uses it, and where reverse DNS is
        # slow (some Macs, many CI runners) the lookup holds up the start for twenty seconds or more.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = str(self.server_address[0]), int(self.server_address[1])


LOG_DAYS = 30  # what the privacy page promises


def access_logger(path: Path, days: int = LOG_DAYS) -> logging.Logger:
    """A log of requests in a file that starts afresh every midnight and is deleted after `days` days, so
    the retention the privacy page states is something the server does and not something to remember."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handler = logging.handlers.TimedRotatingFileHandler(path, when="midnight", backupCount=days, encoding="utf-8")
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger = logging.getLogger(f"memscan-site-access-{path}")
    logger.handlers[:] = [handler]
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


def make_server(
    host: str, port: int, dist: Path, db: Path, *, trust_proxy: bool = False, access_log: Path | None = None
) -> http.server.ThreadingHTTPServer:
    dist = dist.resolve()
    if not (dist / "index.html").exists():
        raise SystemExit(f"{dist} has no index.html; run 'python site/build.py' first")
    handler = type(
        "SiteHandler",
        (Handler,),
        {
            "dist": dist,
            "header_rules": parse_headers_file(dist / "_headers"),
            "store": Store(db),
            "limiter": RateLimiter(),
            "trust_proxy": trust_proxy,
            "access_log": access_logger(access_log) if access_log else None,
        },
    )
    return _Server((host, port), handler)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Serve the memscan site and early-access API.")
    ap.add_argument("command", nargs="?", choices=("serve", "export", "delete"), default="serve")
    ap.add_argument("email", nargs="?", help="for 'delete': the address to remove from the early-access list")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8000")))
    ap.add_argument("--dist", default=str(SITE / "dist"))
    ap.add_argument("--db", default=os.environ.get("MEMSCAN_SITE_DB", str(SITE / "waitlist.sqlite3")))
    ap.add_argument("--trust-proxy", action="store_true", help="use X-Forwarded-For for rate limiting")
    ap.add_argument(
        "--access-log",
        default=os.environ.get("MEMSCAN_SITE_ACCESS_LOG", ""),
        help=f"write the request log to this file, a new one each day, kept for {LOG_DAYS} days (default: stderr)",
    )
    args = ap.parse_args(argv)

    if args.command == "export":
        writer = csv.writer(sys.stdout)
        writer.writerow(["email", "company", "team_size", "tools", "created_at", "updated_at"])
        store = Store(Path(args.db))
        try:
            writer.writerows(store.rows())
        finally:
            store.close()
        return 0

    if args.command == "delete":
        if not args.email or not EMAIL.match(args.email.strip()):
            print("delete needs the email address to remove", file=sys.stderr)
            return 2
        store = Store(Path(args.db))
        try:
            removed = store.delete(args.email)
        finally:
            store.close()
        print("Removed 1 signup." if removed else "That address is not on the list.")
        return 0 if removed else 1
    if args.email:
        print(f"unexpected argument: {args.email[:60]}", file=sys.stderr)
        return 2

    access_log = Path(args.access_log) if args.access_log else None
    server = make_server(
        args.host, args.port, Path(args.dist), Path(args.db), trust_proxy=args.trust_proxy, access_log=access_log
    )
    signal.signal(signal.SIGTERM, lambda *_: threading.Thread(target=server.shutdown).start())
    print(f"serving {args.dist} at http://{args.host}:{server.server_address[1]}", flush=True)
    with contextlib.suppress(KeyboardInterrupt):
        server.serve_forever()
    server.server_close()
    server.RequestHandlerClass.store.close()  # type: ignore[attr-defined]
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
