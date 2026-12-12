"""`memscan console`: a local web app for reviewing memory.

It serves one page and a small JSON API on 127.0.0.1 only, for the person who started it:

  - every API call needs the session token printed (and opened) at start-up, compared in constant time;
  - the Host header must be this server's own address, which stops DNS-rebinding pages from reaching it;
  - state-changing calls must be JSON POSTs from this origin, so no other site can forge one;
  - a refused request closes its connection, so nothing in its body can be read as a second request;
  - every decision names the revision of the entry that was on screen, and is refused if the file changed;
  - a strict Content-Security-Policy, and no entry text is ever inserted into the page as HTML.

It changes files in the working tree exactly as the CLI does. Committing them is still up to you.
"""

from __future__ import annotations

import hmac
import http.server
import json
import secrets
import socket
import socketserver
import sys
import threading
import webbrowser
from importlib import resources
from typing import Any

from ..cliutil import EXIT_ERROR, EXIT_OK
from . import entry as entry_mod
from . import render, view
from .entry import inline, normalize_body, parse_date
from .store import Store, StoreError

MAX_BODY_BYTES = 256 * 1024
MAX_DISCARD_BYTES = 1024 * 1024  # how much of a refused request's body is read and dropped before closing
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/fonts/next-latin.woff2": ("fonts/next-latin.woff2", "font/woff2"),
    "/fonts/mono-latin.woff2": ("fonts/mono-latin.woff2", "font/woff2"),
    "/favicon.svg": ("favicon.svg", "image/svg+xml"),
}
CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)


def asset(name: str) -> bytes:
    return resources.files("memscan.memory").joinpath("console_assets", name).read_bytes()


class Api:
    """The console's operations on a store. One lock: requests are handled on threads."""

    def __init__(self, store: Store):
        self.store = store
        self.lock = threading.Lock()

    def state(self) -> dict[str, Any]:
        with self.lock:
            self.store.load()
            return view.state(self.store)

    def _sync(self) -> None:
        render.apply(self.store, render.status(self.store))

    def act(self, action: str, body: dict[str, Any]) -> dict[str, Any]:
        """Run one action and return the new state. Raises StoreError with a message for the user."""
        # The store's own lock as well as the console's: a command in a terminal may be changing the store
        # at this moment. It is taken before the store is read, so the action sees what that command left.
        with self.lock, self.store.locked():
            store = self.store
            store.load()
            if action == "sync":
                self._sync()
                return view.state(store)
            ref = body.get("id")
            if not isinstance(ref, str) or not ref:
                raise StoreError("missing id")
            e = store.find(ref)
            if body.get("rev") != view.revision(e):
                raise StoreError(f"{inline(e.id, 80)} changed on disk after this page loaded it; look at it again")
            reason = body.get("reason", "")
            if not isinstance(reason, str):
                raise StoreError("'reason' must be text")
            if action == "approve":
                store.approve(e, allow_flagged=False)
                self._sync()
            elif action == "reject":
                store.reject(e, reason)
            elif action == "retire":
                store.retire(e, reason)
                self._sync()
            elif action == "renew":
                expires = body.get("expires", "")
                if not isinstance(expires, str) or (expires and parse_date(expires) is None):
                    raise StoreError("'expires' must be a date (YYYY-MM-DD) or empty")
                store.renew(e, expires)
            elif action == "edit":
                self._edit(e, body)
            else:
                raise StoreError("unknown action")
            return view.state(store)

    def _edit(self, e: entry_mod.Entry, body: dict[str, Any]) -> None:
        if e.state != "proposed":
            raise StoreError("only proposals can be edited here; change approved memory in a pull request")
        if not view.displays_as_written(e):
            # The page shows a redacted or escaped version; saving that back would replace the real text
            # with the placeholder and make a flagged proposal look clean.
            raise StoreError("this text holds a secret or invisible characters; reject it, or edit the file itself")
        text, kind, paths = body.get("body"), body.get("type", e.type), body.get("paths", list(e.paths))
        if not isinstance(text, str) or not isinstance(kind, str):
            raise StoreError("'body' and 'type' must be text")
        if not isinstance(paths, list) or not all(isinstance(p, str) for p in paths):
            raise StoreError("'paths' must be a list of globs")
        before = (e.body, e.type, e.paths)
        e.body, e.type, e.paths = normalize_body(text), kind, tuple(p.strip() for p in paths if p.strip())
        try:
            self.store.save(e)
        except StoreError:
            e.body, e.type, e.paths = before
            raise


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "memscan-console"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    api: Api
    token: str
    hosts: frozenset[str]

    def log_message(self, format: str, *args: Any) -> None:
        pass  # the terminal that started the console is not a log

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(15)  # a stalled client cannot hold a thread for ever

    # --- Responses --------------------------------------------------------------------------------------

    def _send(self, status: int, body: bytes, content_type: str) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.send_header("Content-Security-Policy", CSP)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, Any]) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=True).encode(), "application/json; charset=utf-8")

    def parse_request(self) -> bool:
        self._body_taken = False  # a handler serves several requests on one connection
        return super().parse_request()

    def _fail(self, status: int, message: str) -> None:
        # A refused request may still have a body on the wire. It is read and dropped, then the connection
        # is closed, so the body can never be parsed as a second request with headers of the sender's
        # choosing. Dropping it first (rather than closing on unread data) also means the client receives
        # this answer instead of a connection reset.
        self.close_connection = True
        self._discard_body()
        self._json(status, {"ok": False, "error": message})

    def _discard_body(self) -> None:
        if self._body_taken:
            return
        self._body_taken = True
        try:
            remaining = min(int(self.headers.get("Content-Length") or 0), MAX_DISCARD_BYTES)
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 64 * 1024))
                if not chunk:
                    break
                remaining -= len(chunk)
        except (ValueError, OSError):
            pass  # a bad length or a stalled client: the connection is closed either way

    def _guarded(self, work: Any) -> None:
        try:
            work()
        except StoreError as e:
            self._fail(409, inline(str(e), 400))
        except Exception as e:  # a bug must be an answer, not a dropped connection
            self._fail(500, f"memscan could not do that: {type(e).__name__}")

    # --- Checks -----------------------------------------------------------------------------------------

    def _host_ok(self) -> bool:
        return self.headers.get("Host", "") in self.hosts

    def _authorised(self) -> bool:
        given = self.headers.get("X-Memscan-Token", "")
        return hmac.compare_digest(given.encode("utf-8", "replace"), self.token.encode())

    # --- Methods ----------------------------------------------------------------------------------------

    def do_GET(self) -> None:
        if not self._host_ok():
            self._fail(403, "wrong host")
            return
        path = self.path.split("?", 1)[0]
        if path == "/api/state":
            if not self._authorised():
                self._fail(401, "missing or wrong session token; reopen the address memscan printed")
                return
            self._guarded(lambda: self._json(200, {"ok": True, "state": self.api.state()}))
            return
        found = ASSETS.get(path)
        if found is None:
            self._fail(404, "not found")
            return
        self._send(200, asset(found[0]), found[1])

    do_HEAD = do_GET

    def do_POST(self) -> None:
        if not self._host_ok():
            self._fail(403, "wrong host")
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin not in {f"http://{h}" for h in self.hosts}:
            self._fail(403, "cross-origin request refused")
            return
        if not self._authorised():
            self._fail(401, "missing or wrong session token; reopen the address memscan printed")
            return
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            self._fail(415, "send JSON")
            return
        path = self.path.split("?", 1)[0]
        if not path.startswith("/api/"):
            self._fail(404, "not found")
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            self._fail(411, "Content-Length is required")
            return
        if not 0 <= length <= MAX_BODY_BYTES:
            self._fail(413, "request too large")
            return
        self._body_taken = True
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except (ValueError, RecursionError):
            self._fail(400, "the request body is not JSON")
            return
        if not isinstance(body, dict):
            self._fail(400, "the request body must be an object")
            return
        action = path.removeprefix("/api/")
        self._guarded(lambda: self._json(200, {"ok": True, "state": self.api.act(action, body)}))


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    address_family = socket.AF_INET

    def server_bind(self) -> None:
        # http.server looks up this machine's full name here. Nothing uses it, and where reverse DNS is
        # slow (some Macs, many CI runners) the lookup holds up the start for twenty seconds or more.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = str(self.server_address[0]), int(self.server_address[1])


def make_server(store: Store, port: int = 0) -> tuple[_Server, str]:
    """A console server bound to 127.0.0.1 and the session token for it."""
    token = secrets.token_urlsafe(24)
    server = _Server(("127.0.0.1", port), None)  # type: ignore[arg-type]
    actual = server.server_address[1]
    handler = type(
        "BoundHandler",
        (Handler,),
        {
            "api": Api(store),
            "token": token,
            "hosts": frozenset({f"127.0.0.1:{actual}", f"localhost:{actual}"}),
        },
    )
    server.RequestHandlerClass = handler
    return server, token


def run(store: Store, *, port: int = 0, open_browser: bool = True) -> int:
    try:
        server, token = make_server(store, port)
    except OSError as e:
        print(f"memscan: cannot listen on port {port}: {e.strerror or e}", file=sys.stderr)
        return EXIT_ERROR
    url = f"http://127.0.0.1:{server.server_address[1]}/#t={token}"
    # Flushed: the address holds the session token, and when the output is a pipe or a file it would
    # otherwise sit in a buffer until the console stops.
    print(f"memscan console for {store.root.name}")
    print(f"  {url}")
    print("  It listens on this machine only. Press Ctrl-C to stop.", flush=True)
    if open_browser:
        threading.Thread(target=webbrowser.open, args=(url,), daemon=True).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print()
    finally:
        server.server_close()
    return EXIT_OK
