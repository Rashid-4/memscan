"""The Team server's HTTP layer: routing, who may do what, and the browser-facing safeguards.

Two kinds of caller. People use the web app with a session cookie (HttpOnly, SameSite=Strict), and every
change they make must carry the session's CSRF token and come from this origin. Machines (a repository's CI
job, a person's CLI) send a bearer token instead, which a browser never attaches on its own.

Run it behind a TLS-terminating reverse proxy. The Host header must match the configured base URL, which
stops DNS-rebinding pages and misrouted requests; a refused request's body is read and dropped before the
answer, so the caller gets the reason rather than a reset and the body is never parsed.

A proxy may send several clients' requests down one connection, so where a request ends must never be in
doubt: Transfer-Encoding is refused, Content-Length must be a plain number, and a connection is closed
after any request whose body was not read in full. Otherwise the unread bytes would be taken for the next
request, with the next client's cookie attached.
"""

from __future__ import annotations

import contextlib
import hmac
import http.server
import ipaddress
import json
import re
import signal
import socket
import socketserver
import sys
import threading
import time
import traceback
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from html import escape
from importlib import resources
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from memscan.memory.entry import inline

from . import __version__
from .core import MAX_PAGE, PAGE, SESSION_SECONDS, Actor, Team, TeamError, access_patterns, repos_of
from .oidc import Oidc, OidcError, ProviderError, StaleSignIn
from .ratelimit import RateLimiter

MAX_BODY = 64 * 1024
MAX_PROPOSALS_BODY = 1024 * 1024
MAX_SNAPSHOT_BODY = 8 * 1024 * 1024
MAX_DISCARD = 1024 * 1024
MAX_CONTAINERS = 400_000  # objects and lists in one request body, counted before it is parsed
MAX_CONNECTIONS = 256
REQUEST_SECONDS = 60  # one request from its first byte to its answer, and how long an idle connection is kept
SHUTDOWN_SECONDS = 10.0  # how long requests under way are given to finish when the server is told to stop
STALE_CHECK_SECONDS = 900.0  # how often repositories that have stopped pushing are looked for
KEYS_REFUSED = "sign-in keys are not accepted here: people sign in through single sign-on"
_OTHER_IDENTITY = "this address is linked to a different identity at the provider; ask an administrator to unlink it"
# What http.server would otherwise answer with a page of its own. Its wording quotes the request; these do not.
_REFUSALS = {
    400: "the request was not understood",
    414: "the request line is too long",
    431: "the request's headers are too large",
    501: "that method is not supported here",
    505: "that version of HTTP is not supported",
}
_STATUSES = ("open", "decided", "all", "approved", "rejected", "applied", "merged", "withdrawn", "overridden")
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
_PAGE = '<!doctype html><meta charset="utf-8">{extra}<title>{title}</title><p>{text} <a href="/">Continue</a>'
_SLUG = r"(?P<slug>[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,99}){0,3})"


def names_an_address(host: str) -> bool:
    """True if a Host header is an IP address, with or without a port, and not a name.

    A load balancer or a container platform checks health at the address it routes to. A name is another
    matter: a page that rebinds its own name to this server would send that name."""
    literal, port = host, ""
    if host.startswith("["):
        literal, closed, rest = host[1:].partition("]")
        if not closed or (rest and not rest.startswith(":")):
            return False
        port = rest[1:] if rest else ""
    elif host.count(":") == 1:
        literal, _, port = host.partition(":")
    elif ":" in host:
        return False
    if len(host) > 64 or (port and not (port.isascii() and port.isdigit())):
        return False
    try:
        ipaddress.ip_address(literal)
    except ValueError:
        return False
    return True


def _refused_token(raw: str) -> str:
    """Why a bearer token was not accepted, for whoever has to fix it. It goes by what was sent, never by
    what the server knows, so it tells a stranger nothing about which tokens exist."""
    if raw.startswith("mst_r_"):
        return (
            "this repository token is not valid here: it was replaced by a newer one, or the repository was "
            "disconnected. Ask an administrator for the current token and save it as the CI secret"
        )
    if raw.startswith("mst_u_"):
        return (
            "this sign-in key is not valid here: it was revoked, or its account is disabled. "
            "Ask an administrator, then run 'memscan team login' again"
        )
    return "that is not a memscan Team token; send 'Authorization: Bearer <token>'"


def asset(name: str) -> bytes:
    return resources.files("memscan_team").joinpath("assets", name).read_bytes()


@dataclass
class App:
    team: Team
    base_url: str  # e.g. https://memory.acme.dev
    oidc: Oidc | None = None
    trust_proxy: bool = False
    extra_hosts: frozenset[str] = frozenset()  # the listening address, for development and health checks
    # Each of these counts per client address. Sign-in counts failures only: a valid key always works, so
    # nobody can lock other people out by guessing badly from the same address.
    signins: RateLimiter = field(default_factory=lambda: RateLimiter(limit=10, window=300))
    bad_tokens: RateLimiter = field(default_factory=lambda: RateLimiter(limit=30, window=300))
    sso_starts: RateLimiter = field(default_factory=lambda: RateLimiter(limit=30, window=300))
    sso_returns: RateLimiter = field(default_factory=lambda: RateLimiter(limit=30, window=300))

    def __post_init__(self) -> None:
        parts = urlsplit(self.base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc or parts.path not in ("", "/"):
            raise ValueError("base_url must look like https://memory.example.com")
        self.origin = f"{parts.scheme}://{parts.netloc}"
        self.secure = parts.scheme == "https"
        self.hosts = frozenset({parts.netloc, *self.extra_hosts})
        # The __Host- prefix makes browsers refuse the cookie unless it is Secure, host-only and for Path=/.
        self.cookie = "__Host-memscan_team" if self.secure else "memscan_team"
        self.sso_cookie = "__Host-memscan_team_sso" if self.secure else "memscan_team_sso"
        self._busy: set[int] = set()
        self._busy_lock = threading.Lock()

    @property
    def keys_refused(self) -> bool:
        """True where people may only sign in through the identity provider ([oidc] require)."""
        return self.oidc is not None and self.oidc.config.require

    @contextlib.contextmanager
    def one_snapshot(self, repo_id: int) -> Iterator[None]:
        """A repository sends one snapshot at a time, so its token cannot be used to hold many large
        request bodies in memory at once."""
        with self._busy_lock:
            if repo_id in self._busy:
                raise TeamError("a snapshot for this repository is still being processed; try again shortly", 429)
            self._busy.add(repo_id)
        try:
            yield
        finally:
            with self._busy_lock:
                self._busy.discard(repo_id)


@dataclass
class Request:
    actor: Actor | None
    via_session: bool
    csrf: str
    match: re.Match[str]
    query: dict[str, str]
    body: Any
    raw_cookie: str
    ip: str

    @property
    def user(self) -> dict[str, Any]:
        assert self.actor is not None and self.actor.user is not None
        return self.actor.user

    def number(self, name: str, default: int = 0) -> int:
        value = self.query.get(name, "")
        return int(value) if value.isascii() and value.isdigit() and len(value) < 12 else default


# (method, path pattern, handler name, who may call it, body limit)
# Access: public | optional (anyone; a session is recognised if there is one) | person (any signed-in person)
#         | reviewer | admin | repo (that repository's token)
#         | proposer (a person, or that repository's token)
ROUTES: list[tuple[str, re.Pattern[str], str, str, int]] = [
    (m, re.compile(p + r"\Z"), name, access, limit)
    for m, p, name, access, limit in (
        ("GET", r"/api/config", "config", "optional", 0),
        ("GET", r"/api/health", "health", "public", 0),
        ("POST", r"/api/session", "sign_in", "public", MAX_BODY),
        ("DELETE", r"/api/session", "sign_out", "person", 0),
        ("GET", r"/api/me", "me", "person", 0),
        ("GET", r"/api/overview", "overview", "person", 0),
        ("GET", r"/api/proposals", "proposals", "person", 0),
        ("GET", r"/api/proposals/(?P<id>\d{1,12})", "proposal", "person", 0),
        ("POST", r"/api/proposals/(?P<id>\d{1,12})/review", "review", "reviewer", MAX_BODY),
        ("POST", r"/api/proposals/(?P<id>\d{1,12})/reopen", "reopen", "admin", MAX_BODY),
        ("POST", r"/api/proposals/(?P<id>\d{1,12})/edit", "edit", "person", MAX_BODY),
        ("GET", r"/api/memories", "memories", "person", 0),
        ("GET", r"/api/events", "events", "admin", 0),
        ("GET", r"/api/events\.csv", "events_csv", "admin", 0),
        ("GET", r"/api/users", "users", "admin", 0),
        ("POST", r"/api/users", "add_user", "admin", MAX_BODY),
        ("POST", r"/api/users/(?P<id>\d{1,12})", "update_user", "admin", MAX_BODY),
        ("POST", r"/api/users/(?P<id>\d{1,12})/keys", "new_key", "person", MAX_BODY),
        ("GET", r"/api/users/(?P<id>\d{1,12})/keys", "user_keys", "admin", 0),
        ("GET", r"/api/keys", "keys", "person", 0),
        ("DELETE", r"/api/keys/(?P<id>\d{1,12})", "revoke_key", "person", 0),
        ("GET", r"/api/rules", "rules", "person", 0),
        ("POST", r"/api/rules", "add_rule", "admin", MAX_BODY),
        ("POST", r"/api/rules/(?P<id>\d{1,12})", "update_rule", "admin", MAX_BODY),
        ("DELETE", r"/api/rules/(?P<id>\d{1,12})", "remove_rule", "admin", 0),
        ("POST", r"/api/repos", "add_repo", "admin", MAX_BODY),
        ("POST", r"/api/repos/" + _SLUG + r"/token", "rotate_token", "admin", MAX_BODY),
        ("GET", r"/api/repos/" + _SLUG, "repo_detail", "person", 0),
        ("DELETE", r"/api/repos/" + _SLUG, "remove_repo", "admin", 0),
        ("GET", r"/api/v1/whoami", "whoami", "token", 0),
        ("POST", r"/api/v1/repos/" + _SLUG + r"/snapshot", "snapshot", "repo", MAX_SNAPSHOT_BODY),
        ("POST", r"/api/v1/repos/" + _SLUG + r"/proposals", "propose", "proposer", MAX_PROPOSALS_BODY),
        ("GET", r"/api/v1/repos/" + _SLUG + r"/decisions", "decisions", "repo", 0),
        ("POST", r"/api/v1/repos/" + _SLUG + r"/applied", "applied", "repo", MAX_PROPOSALS_BODY),
    )
]


def _public_user(user: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {k: user[k] for k in ("id", "email", "name", "role", "disabled", "created") if k in user}
    # The repositories they may work in, as patterns. An administrator may work in all of them.
    out["repos"] = list(repos_of(user))
    return out


class Api:
    """One method per route. Each returns the JSON payload; permissions were checked before the call."""

    def __init__(self, app: App):
        self.app, self.team = app, app.team

    def config(self, r: Request) -> dict[str, Any]:
        """What the web app needs before anything else: how to sign in, and whether this browser already
        is. Asking is never an error, so a signed-out page load leaves nothing in the browser's console."""
        out: dict[str, Any] = {
            "sso": self.app.oidc is not None,
            "sso_only": self.app.keys_refused,  # there is no sign-in key to ask for
            "version": __version__,
            "user": None,
        }
        if r.via_session and r.actor is not None and r.actor.user is not None:
            out.update(user=_public_user(r.actor.user), csrf=r.csrf)
        return out

    def health(self, r: Request) -> dict[str, Any]:
        """Liveness: the process answers and its database can be written to. Says nothing else."""
        if not self.team.healthy():
            raise TeamError("the database cannot be written to", 503)
        return {"status": "ok"}

    def sign_in(self, r: Request) -> dict[str, Any]:
        if self.app.keys_refused:
            raise TeamError(KEYS_REFUSED, 403)
        key = r.body.get("key") if isinstance(r.body, dict) else None
        actor = self.team.authenticate(key) if isinstance(key, str) else None
        if actor is None or actor.user is None:
            if not self.app.signins.allow(r.ip):
                raise TeamError("too many failed sign-in attempts from this address; wait a few minutes", 429)
            # Where it came from, and whose key it was if the key exists but its owner is disabled. The
            # address is the connection's (or the proxy's word for it), so it is an address and nothing
            # else; the key is never written down.
            self.team.log(
                "anonymous", "signin.failed", subject=self.team.key_owner(key), detail=f"sign-in key, from {r.ip}"
            )
            raise TeamError("that sign-in key is not valid", 401)
        raw, csrf = self.team.start_session(actor.user["id"], actor.token_id)
        self.team.log(actor.label, "signin", detail="sign-in key")
        return {"user": _public_user(actor.user), "csrf": csrf, "_cookie": raw}

    def sign_out(self, r: Request) -> dict[str, Any]:
        if r.raw_cookie:
            self.team.end_session(r.raw_cookie)
        return {"_cookie": ""}

    def me(self, r: Request) -> dict[str, Any]:
        return {"user": _public_user(r.user), "csrf": r.csrf, "sso": self.app.oidc is not None, "version": __version__}

    def overview(self, r: Request) -> dict[str, Any]:
        return self.team.overview(r.user)

    def proposals(self, r: Request) -> dict[str, Any]:
        """One page of a list of proposals, newest first, and how many the list holds in all. `before` is
        the id of the last proposal the caller already has."""
        status = r.query.get("status", "open")
        if status not in _STATUSES:
            raise TeamError("unknown status")
        repo, limit = r.query.get("repo", "")[:420], max(1, min(r.number("limit", PAGE), MAX_PAGE))
        found = self.team.proposals(status, repo, limit + 1, r.number("before"), viewer=r.user)
        return {
            "proposals": found[:limit],
            "total": self.team.count_proposals(status, repo, viewer=r.user),
            "more": len(found) > limit,
        }

    def proposal(self, r: Request) -> dict[str, Any]:
        return {"proposal": self.team.proposal_view(int(r.match["id"]), r.user)}

    def edit(self, r: Request) -> dict[str, Any]:
        """Change a proposal that is waiting for review. Who may, and what, is the core's to say."""
        return {"proposal": self.team.edit(int(r.match["id"]), r.user, r.body)}

    def review(self, r: Request) -> dict[str, Any]:
        body = r.body if isinstance(r.body, dict) else {}
        comment = body.get("comment", "")
        return {
            "proposal": self.team.review(
                int(r.match["id"]), r.user, str(body.get("verdict", "")), comment if isinstance(comment, str) else ""
            )
        }

    def reopen(self, r: Request) -> dict[str, Any]:
        return {"proposal": self.team.reopen(int(r.match["id"]), r.user)}

    def memories(self, r: Request) -> dict[str, Any]:
        """One page of a search of the memory in effect, and how many memories match in all."""
        query, repo = r.query.get("q", "")[:300], r.query.get("repo", "")[:420]
        limit = max(1, min(r.number("limit", PAGE), MAX_PAGE))
        return {
            "memories": self.team.search(query, repo, limit, r.number("offset"), viewer=r.user),
            "total": self.team.count_memories(query, repo, viewer=r.user),
        }

    def events(self, r: Request) -> dict[str, Any]:
        return {"events": self.team.events(r.number("limit", 200), r.number("before"))}

    def events_csv(self, r: Request) -> dict[str, Any]:
        self.team.log(r.actor.label if r.actor else "", "audit.exported")
        return {
            "_raw": self.team.events_csv().encode(),
            "_type": "text/csv; charset=utf-8",
            "_name": "memscan-audit.csv",
        }

    def users(self, r: Request) -> dict[str, Any]:
        return {"users": [{**_public_user(u), "keys": u["key_count"]} for u in self.team.users()]}

    def add_user(self, r: Request) -> dict[str, Any]:
        body = r.body if isinstance(r.body, dict) else {}
        email, name, role = body.get("email"), body.get("name", ""), body.get("role", "member")
        if not (isinstance(email, str) and isinstance(name, str) and isinstance(role, str)):
            raise TeamError("send an email, a name and a role")
        user = self.team.add_user(email, name, role, actor=r.user["email"])
        return {
            "user": _public_user(user),
            "key": self.team.new_key(user["id"], "first sign-in", actor=r.user["email"]),
        }

    def update_user(self, r: Request) -> dict[str, Any]:
        body = r.body if isinstance(r.body, dict) else {}
        role, disabled = body.get("role"), body.get("disabled")
        if (role is not None and not isinstance(role, str)) or (
            disabled is not None and not isinstance(disabled, bool)
        ):
            raise TeamError("'role' is text and 'disabled' is true or false")
        target, who = int(r.match["id"]), r.user["email"]
        changed = self.team.user(target)
        # Everything asked for is checked before any of it is done: a request that is refused changes nothing.
        repos = access_patterns(body["repos"]) if "repos" in body else None
        if role is not None or disabled is not None or repos is None:
            changed = self.team.update_user(target, role=role, disabled=disabled, actor=who)
        if repos is not None:  # which repositories they may work in
            changed = self.team.set_access(target, repos, actor=who)
        return {"user": _public_user(changed)}

    def new_key(self, r: Request) -> dict[str, Any]:
        target = int(r.match["id"])
        if r.user["role"] != "admin" and r.user["id"] != target:
            raise TeamError("only an administrator can create a key for someone else", 403)
        label = r.body.get("label", "") if isinstance(r.body, dict) else ""
        return {"key": self.team.new_key(target, label if isinstance(label, str) else "", actor=r.user["email"])}

    def keys(self, r: Request) -> dict[str, Any]:
        return {"keys": self.team.keys(r.user["id"])}

    def user_keys(self, r: Request) -> dict[str, Any]:
        """Someone's sign-in keys, for an administrator: what each is called and when it was made and last
        used, never the key. Each can be revoked by its id."""
        person = self.team.user(int(r.match["id"]))
        return {"user": _public_user(person), "keys": self.team.keys(person["id"])}

    def revoke_key(self, r: Request) -> dict[str, Any]:
        assert r.actor is not None
        self.team.revoke_key(int(r.match["id"]), r.actor)
        return {}

    def rules(self, r: Request) -> dict[str, Any]:
        return {"rules": self.team.rules(r.user)}

    def update_rule(self, r: Request) -> dict[str, Any]:
        return {"rule": self.team.update_rule(int(r.match["id"]), r.body, r.user["email"])}

    def add_rule(self, r: Request) -> dict[str, Any]:
        return {"rule": self.team.add_rule(r.body, r.user["email"])}

    def remove_rule(self, r: Request) -> dict[str, Any]:
        self.team.remove_rule(int(r.match["id"]), r.user["email"])
        return {}

    def add_repo(self, r: Request) -> dict[str, Any]:
        slug = r.body.get("slug") if isinstance(r.body, dict) else None
        if not isinstance(slug, str):
            raise TeamError("send the repository's name as 'slug'")
        repo, token = self.team.add_repo(slug, r.user["email"])
        return {"repo": repo["slug"], "token": token}

    def rotate_token(self, r: Request) -> dict[str, Any]:
        return {"repo": r.match["slug"], "token": self.team.rotate_repo_token(r.match["slug"], r.user["email"])}

    def repo_detail(self, r: Request) -> dict[str, Any]:
        return self.team.repo_detail(r.match["slug"], r.user)

    def remove_repo(self, r: Request) -> dict[str, Any]:
        self.team.remove_repo(r.match["slug"], r.user["email"])
        return {}

    def whoami(self, r: Request) -> dict[str, Any]:
        assert r.actor is not None
        if r.actor.user is not None:
            return {"kind": "person", "email": r.actor.user["email"], "role": r.actor.user["role"]}
        return {"kind": "repository", "repo": r.actor.repo["slug"] if r.actor.repo else ""}

    def snapshot(self, r: Request) -> dict[str, Any]:
        assert r.actor is not None and r.actor.repo is not None
        return {"received": self.team.ingest(r.actor.repo, r.body, r.actor.label)}

    def propose(self, r: Request) -> dict[str, Any]:
        assert r.actor is not None
        repo = r.actor.repo or self.team.repo(r.match["slug"], r.actor.user)
        items = r.body.get("proposals") if isinstance(r.body, dict) else None
        return {"results": self.team.propose(repo, items, r.actor)}

    def decisions(self, r: Request) -> dict[str, Any]:
        assert r.actor is not None and r.actor.repo is not None
        return {"decisions": self.team.decisions(r.actor.repo)}

    def applied(self, r: Request) -> dict[str, Any]:
        assert r.actor is not None and r.actor.repo is not None
        body = r.body if isinstance(r.body, dict) else {}
        return {"applied": self.team.mark_applied(r.actor.repo, body.get("ids"), body.get("skipped"), r.actor.label)}


class Handler(http.server.BaseHTTPRequestHandler):
    server_version = "memscan-team"
    sys_version = ""
    protocol_version = "HTTP/1.1"
    app: App
    api: Api
    server: _Server

    def log_message(self, format: str, *args: Any) -> None:
        pass  # requests are logged by _send, without query strings (a sign-in callback carries a code)

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(30)

    def handle_one_request(self) -> None:
        if self.server.stopping:  # no new request on a connection that was kept open
            self.close_connection = True
            return
        # A fresh allowance for each request, waiting for it included: an idle or dripping connection is
        # cut off when it runs out, however slowly its bytes arrive.
        self.server.allow(self.connection, REQUEST_SECONDS)
        super().handle_one_request()

    def finish(self) -> None:
        self.server.forget(self.connection)
        super().finish()

    def parse_request(self) -> bool:
        self._body_taken = False
        self._length = 0
        self._refused = ""
        return super().parse_request()

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        """What http.server itself refuses (a method this server has no use for, a request line it cannot
        read) is answered like everything else: JSON, the usual headers, a line in the log, and nothing
        of the request repeated back."""
        self.close_connection = True
        headers = getattr(self, "headers", None)
        if headers is not None and not self._body_taken:
            with contextlib.suppress(TeamError):
                self._length = self._framing()
            self._discard_body()
        try:
            text = _REFUSALS.get(code) or http.HTTPStatus(code).phrase.lower()
        except ValueError:
            text = "the request was refused"
        body = json.dumps({"ok": False, "error": text}).encode()
        self.send_response(code)
        for name, value in self._headers("application/json; charset=utf-8", len(body)).items():
            self.send_header(name, value)
        self.end_headers()
        method = inline(str(getattr(self, "command", None) or "?"), 20)
        path = inline(urlsplit(str(getattr(self, "path", ""))[:2048]).path[:400], 200)
        where = self._ip() if headers is not None else str(self.client_address[0])
        sys.stderr.write(f"{self.log_date_time_string()} {where} {method} {path} {code}\n")
        if getattr(self, "command", None) != "HEAD":
            self.wfile.write(body)

    # --- Answers ----------------------------------------------------------------------------------------

    def _ip(self) -> str:
        """The client's address. Behind a trusted proxy it is the last X-Forwarded-For entry: the one the
        proxy appended itself. Everything before it is whatever the client chose to send."""
        if self.app.trust_proxy:
            last = ",".join(self.headers.get_all("X-Forwarded-For") or []).rsplit(",", 1)[-1].strip()
            with contextlib.suppress(ValueError):
                return str(ipaddress.ip_address(last))
        return str(self.client_address[0])

    def _headers(self, content_type: str, length: int) -> dict[str, str]:
        headers = {
            "Content-Type": content_type,
            "Content-Length": str(length),
            "Content-Security-Policy": CSP,
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Cross-Origin-Resource-Policy": "same-origin",
            "Cache-Control": "no-store",
        }
        if self.app.secure:
            headers["Strict-Transport-Security"] = "max-age=31536000"
        if self.close_connection:
            headers["Connection"] = "close"
        return headers

    def _send(self, status: int, body: bytes, content_type: str, extra: dict[str, str] | None = None) -> None:
        self.send_response(status)
        headers = self._headers(content_type, len(body))
        headers.update(extra or {})
        for name, value in headers.items():
            self.send_header(name, value.replace("\r", "").replace("\n", ""))  # one header is one line
        self.end_headers()
        # Logged before the answer goes out: whoever receives it can count on the line being there.
        path = urlsplit(self.path[:2048]).path
        if not path.startswith(("/fonts/", "/app.", "/favicon")):
            shown = inline(path[:400], 200)
            sys.stderr.write(f"{self.log_date_time_string()} {self._ip()} {self.command} {shown} {status}\n")
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, payload: dict[str, Any], extra: dict[str, str] | None = None) -> None:
        self._send(status, json.dumps(payload, ensure_ascii=True).encode(), "application/json; charset=utf-8", extra)

    def _fail(self, status: int, message: str) -> None:
        self.close_connection = True
        self._discard_body()
        self._json(status, {"ok": False, "error": message})

    def _discard_body(self) -> None:
        if self._body_taken:
            return
        self._body_taken = True
        try:
            remaining = min(self._length, MAX_DISCARD)
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 64 * 1024))
                if not chunk:
                    break
                remaining -= len(chunk)
        except OSError:
            pass

    def _cookie_header(self, value: str) -> str:
        flags = "; Path=/; HttpOnly; SameSite=Strict" + ("; Secure" if self.app.secure else "")
        age = SESSION_SECONDS if value else 0
        return f"{self.app.cookie}={value}; Max-Age={age}{flags}"

    def _cookie(self, wanted: str) -> str:
        for part in self.headers.get("Cookie", "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == wanted:
                return value[:200]
        return ""

    def _session_cookie(self) -> str:
        return self._cookie(self.app.cookie)

    def _sso_cookie_header(self, value: str) -> str:
        # Lax, not Strict: it has to come back on the redirect from the identity provider. On https it is
        # host-bound, so another site on a sibling domain cannot plant one.
        path = "/" if self.app.secure else "/auth/oidc"
        flags = f"; Path={path}; HttpOnly; SameSite=Lax" + ("; Secure" if self.app.secure else "")
        return f"{self.app.sso_cookie}={value}; Max-Age={600 if value else 0}{flags}"

    # --- Dispatch ---------------------------------------------------------------------------------------

    def _handle(self) -> None:
        self.server.begin()
        try:
            self._route()
        except TeamError as e:
            self._fail(e.status, str(e))
        except Exception:
            if not self.server.stopping:  # a request cut off at shutdown is not a fault to report
                traceback.print_exc(file=sys.stderr)
            self._fail(500, "the server hit an error; it has been logged")
        finally:
            self._discard_body()  # the connection is closing if anything is unread; spare the client a reset
            self.server.end()

    do_GET = do_POST = do_DELETE = do_HEAD = _handle

    def _framing(self) -> int:
        """The length of this request's body. Anything that leaves the end of the request open to
        interpretation is refused, and the connection with it."""
        if self.headers.get("Transfer-Encoding") is not None:
            raise TeamError("Transfer-Encoding is not supported; send a Content-Length", 400)
        lengths = self.headers.get_all("Content-Length") or []
        if not lengths:
            return 0
        value = lengths[0].strip()
        if len(lengths) > 1 or not (value.isascii() and value.isdigit() and len(value) <= 9):
            raise TeamError("Content-Length must be one plain number", 400)
        return int(value)

    def _query(self, raw: str) -> dict[str, str]:
        try:
            return dict(parse_qsl(raw, max_num_fields=20))
        except ValueError:
            raise TeamError("too many query parameters", 400) from None

    def _route(self) -> None:
        self._length = self._framing()
        keep_alive = not self.close_connection
        if self._length:
            # Until the body has been read, whatever follows on this connection is not a request.
            self.close_connection = True
        self._keep_alive = keep_alive
        parts = urlsplit(self.path)
        path = parts.path
        host = self.headers.get("Host", "")
        # Health says only that the server is up, and whatever checks it (a load balancer, a container
        # platform) asks at the address it routes to, not by name. Every other request must use the name.
        probe = path == "/api/health" and self.command == "GET" and names_an_address(host)
        if host not in self.app.hosts and not probe:
            self._fail(421, "this server is not known by that name")
            return
        if self.command in ("GET", "HEAD"):
            if path in ASSETS:
                name, content_type = ASSETS[path]
                self._send(200, asset(name), content_type)
                return
            if path.startswith("/auth/oidc/"):
                self._sso(path, self._query(parts.query))
                return
        if self.command == "HEAD":
            self._fail(404, "not found")
            return
        for method, pattern, name, access, limit in ROUTES:
            match = pattern.match(path)
            if match and method == self.command:
                self._call(name, access, limit, match, self._query(parts.query))
                return
        if any(pattern.match(path) for _, pattern, *_ in ROUTES):
            self._fail(405, "that method is not allowed here")
        else:
            self._fail(404, "not found")

    def _identify(self) -> tuple[Actor | None, bool, str, str]:
        """(who is calling, whether by session cookie, the session's CSRF token, the raw cookie)."""
        header = self.headers.get("Authorization", "")
        if header:
            scheme, _, raw = header.partition(" ")
            actor = self.app.team.authenticate(raw.strip()) if scheme.lower() == "bearer" else None
            if actor is None:
                if not self.app.bad_tokens.allow(self._ip()):
                    raise TeamError("too many requests with a wrong token; wait a few minutes", 429)
                self._refused = _refused_token(raw.strip())
            elif actor.user is not None and self.app.keys_refused:
                # People sign in through the provider only, so that being removed there ends their access.
                # A repository's token is not a person's key and works as ever.
                actor, self._refused = None, KEYS_REFUSED
            return actor, False, "", ""
        raw_cookie = self._session_cookie()
        found = self.app.team.session(raw_cookie) if raw_cookie else None
        if found is None:
            return None, False, "", raw_cookie
        user, csrf = found
        return Actor("user", user=user), True, csrf, raw_cookie

    def _read_json(self, limit: int) -> Any:
        if self.headers.get("Content-Type", "").split(";")[0].strip().lower() != "application/json":
            raise TeamError("send JSON", 415)
        if self.headers.get("Content-Length") is None:
            raise TeamError("Content-Length is required", 411)
        if self._length > limit:
            raise TeamError("the request is too large", 413)
        raw = self.rfile.read(self._length)
        if len(raw) != self._length:
            raise TeamError("the request body was cut short", 400)
        # Read in full: what follows on this connection is the next request again.
        self._body_taken = True
        self.close_connection = not self._keep_alive
        if raw.count(b"{") + raw.count(b"[") > MAX_CONTAINERS:
            raise TeamError("the request holds too many items", 413)
        try:
            return json.loads(raw or b"null")
        except (ValueError, RecursionError):
            raise TeamError("the request body is not JSON") from None

    def _call(self, name: str, access: str, limit: int, match: re.Match[str], query: dict[str, str]) -> None:
        actor, via_session, csrf, raw_cookie = (None, False, "", "") if access == "public" else self._identify()
        if access not in ("public", "optional"):
            self._authorise(access, actor, match)
        if self.command != "GET":
            origin = self.headers.get("Origin")
            if origin is not None and origin != self.app.origin:
                raise TeamError("cross-origin request refused", 403)
            if via_session:
                sent = self.headers.get("X-Memscan-CSRF", "")
                if not csrf or not hmac.compare_digest(sent.encode("utf-8", "replace"), csrf.encode()):
                    raise TeamError("this page is out of date; reload it and try again", 403)
        one_at_a_time: contextlib.AbstractContextManager[None] = contextlib.nullcontext()
        if name == "snapshot" and actor is not None and actor.repo is not None:
            one_at_a_time = self.app.one_snapshot(actor.repo["id"])
        with one_at_a_time:
            body = self._read_json(limit) if limit else None
            request = Request(actor, via_session, csrf, match, query, body, raw_cookie, self._ip())
            payload = getattr(self.api, name)(request)
        extra: dict[str, str] = {}
        if "_cookie" in payload:
            extra["Set-Cookie"] = self._cookie_header(payload.pop("_cookie"))
        if "_raw" in payload:
            extra["Content-Disposition"] = f'attachment; filename="{payload["_name"]}"'
            self._send(200, payload["_raw"], payload["_type"], extra)
            return
        self._json(200, {"ok": True, **payload}, extra)

    def _authorise(self, access: str, actor: Actor | None, match: re.Match[str]) -> None:
        if actor is None:
            raise TeamError(self._refused or "sign in first", 401)
        slug = match.groupdict().get("slug")
        own_repo = actor.repo is not None and actor.repo["slug"] == slug
        if access == "token":
            return
        if access == "repo":
            if not own_repo:
                raise TeamError("this needs that repository's own token", 403)
            return
        if access == "proposer":
            if actor.user is None and not own_repo:
                raise TeamError("this needs a person's key or that repository's own token", 403)
            return
        if actor.user is None:
            raise TeamError("this needs a person, not a repository token", 403)
        if access == "admin" and actor.role != "admin":
            raise TeamError("only an administrator can do that", 403)
        if access == "reviewer" and actor.role not in ("admin", "reviewer"):
            raise TeamError("only reviewers and administrators can do that", 403)

    # --- Single sign-on ---------------------------------------------------------------------------------

    def _page(self, status: int, title: str, text: str, extra: str = "", cookie: str | None = None) -> None:
        page = _PAGE.format(title=title, extra=extra, text=escape(text))
        headers = {"Set-Cookie": cookie} if cookie else None
        self._send(status, page.encode(), "text/html; charset=utf-8", headers)

    def _by_groups(self, oidc: Oidc, user: dict[str, Any] | None, claims: dict[str, Any]) -> dict[str, Any]:
        """Apply what the provider's groups say about someone who has just proved who they are: whether
        they get in at all, and as what. Returns their account, with the role their groups give."""
        team, email = self.app.team, claims["email"]
        role = oidc.config.role_for(claims["groups"])
        if not role:
            if user is not None:
                team.end_access(user["id"], "sso", "no group at the provider gives access")
            raise OidcError("none of your groups at the identity provider gives access to this server")
        if user is None:
            if not oidc.config.create_accounts:
                raise OidcError("you have not been added to this server; ask an administrator")
            return team.add_user(email, claims["name"], role, actor="sso")
        try:
            if user["disabled"] and user["sso_disabled"]:
                # Shut out here because the provider stopped vouching for them, and now it does again.
                user = team.update_user(user["id"], role=role, disabled=False, actor="sso")
            elif user["role"] != role and not user["disabled"]:
                user = team.update_user(user["id"], role=role, actor="sso")
        except TeamError:
            # The only administrator, whose groups no longer say administrator. The provider is not
            # overruled by letting them in as one, and the server is not left with nobody to run it.
            team.log("sso", "user.kept", subject=email, detail=f"role not changed to {role}: the only administrator")
            raise OidcError(
                "your groups at the identity provider no longer make you an administrator, and you are the only "
                "one here; map a group to 'admin', or make someone else an administrator first"
            ) from None
        return user

    def _sso(self, path: str, query: dict[str, str]) -> None:
        oidc, team = self.app.oidc, self.app.team
        if oidc is None:
            self._fail(404, "single sign-on is not set up on this server")
            return
        if path not in ("/auth/oidc/start", "/auth/oidc/callback"):
            self._fail(404, "not found")
            return
        starting = path.endswith("/start")
        if not (self.app.sso_starts if starting else self.app.sso_returns).allow(self._ip()):
            self._page(
                429, "Sign-in failed", "Sign-in failed: too many attempts from this address; wait a few minutes."
            )
            return
        who = ""  # the address the provider vouched for, once it has
        try:
            if starting:
                location, binder = oidc.start()
                headers = {"Location": location, "Set-Cookie": self._sso_cookie_header(binder)}
                self._send(302, b"", "text/plain", headers)
                return
            claims = oidc.finish(query, self._cookie(self.app.sso_cookie))
            who = claims["email"]
            user = team.user_by_email(claims["email"])
            # After the first sign-in an account belongs to one identity at the provider, not to whoever
            # the provider later says has that address. That is settled first: what another identity's
            # groups say changes nothing about the account, and neither does anything else about it.
            if user is not None and not team.is_identity(user, claims["subject"]):
                raise OidcError(_OTHER_IDENTITY)
            if oidc.config.groups_claim:
                user = self._by_groups(oidc, user, claims)
            elif user is None:
                if not oidc.config.allowed_domains:
                    raise OidcError("you have not been added to this server; ask an administrator")
                user = team.add_user(claims["email"], claims["name"], oidc.config.default_role, actor="sso")
            if user["disabled"]:
                raise OidcError("your account here has been disabled")
            if not team.bind_subject(user["id"], claims["subject"]):  # two first sign-ins at once: one wins
                raise OidcError(_OTHER_IDENTITY)
            raw, _csrf = team.start_session(user["id"])
            team.log(user["email"], "signin", detail="single sign-on")
            # A page, not a redirect: a SameSite=Strict cookie is not sent on a redirect that began at the
            # identity provider, but it is sent on the navigation this page starts.
            refresh = '<meta http-equiv="refresh" content="0; url=/">'
            self._page(200, "Signed in", "Signed in.", refresh, self._cookie_header(raw))
        except StaleSignIn as e:
            # Nobody's sign-in: a link that was never started here, or was already used. Not worth a row
            # in the audit log, which anyone could otherwise fill.
            self._page(403, "Sign-in failed", f"Sign-in failed: {e}.")
        except (OidcError, TeamError) as e:
            if isinstance(e, ProviderError):
                # Nobody can sign in this way until it is fixed, and only the operator can fix it.
                sys.stderr.write(
                    f"memscan-team: single sign-on is not working: {inline(str(e), 300)}. "
                    "Check [oidc] issuer and that this server can reach it.\n"
                )
            team.log("anonymous", "signin.failed", subject=who, detail=f"single sign-on: {e}, from {self._ip()}")
            self._page(403, "Sign-in failed", f"Sign-in failed: {e}.")


def watch_stale(team: Team, stop: threading.Event, every: float = STALE_CHECK_SECONDS) -> threading.Thread:
    """Look for repositories that have stopped pushing snapshots: once now, then every `every` seconds until
    `stop` is set. Each is reported once (see Team.check_stale). The thread is returned so that whoever stops
    it can wait for a check that is under way."""

    def loop() -> None:
        while True:
            try:
                team.check_stale()
            except Exception:
                if not stop.is_set():
                    traceback.print_exc(file=sys.stderr)
            if stop.wait(every):
                return

    thread = threading.Thread(target=loop, name="memscan-team-stale", daemon=True)
    thread.start()
    return thread


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    address_family = socket.AF_INET
    request_queue_size = 64

    def server_bind(self) -> None:
        # http.server looks up this machine's full name here. Nothing uses it, and where reverse DNS is
        # slow (some Macs, many CI runners) the lookup holds up the start for twenty seconds or more.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = str(self.server_address[0]), int(self.server_address[1])

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        # Before the address is bound: if that fails, the base class closes the server at once.
        self._guard = threading.Lock()
        self._active = 0
        self._under_way = 0
        self._deadlines: dict[socket.socket, float] = {}
        self._closing = threading.Event()
        self.stopping = False
        super().__init__(*args, **kwargs)
        threading.Thread(target=self._reap, name="memscan-team-deadlines", daemon=True).start()

    # Requests under way, so that stopping can wait for them. A connection that is only being kept open
    # does not count.

    def begin(self) -> None:
        with self._guard:
            self._under_way += 1

    def end(self) -> None:
        with self._guard:
            self._under_way -= 1

    def under_way(self) -> int:
        with self._guard:
            return self._under_way

    def drain(self, seconds: float) -> int:
        """Take no new requests, give the ones under way `seconds` to finish, and return how many did not."""
        self.stopping = True
        until = time.monotonic() + seconds
        while self.under_way() and time.monotonic() < until:
            time.sleep(0.02)
        return self.under_way()

    # One thread serves one connection, so connections are capped, and none may take forever.

    def process_request(self, request: Any, client_address: Any) -> None:
        with self._guard:
            if self._active >= MAX_CONNECTIONS:
                self.shutdown_request(request)
                return
            self._active += 1
        super().process_request(request, client_address)

    def process_request_thread(self, request: Any, client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self._guard:
                self._active -= 1

    def allow(self, connection: socket.socket, seconds: float) -> None:
        with self._guard:
            self._deadlines[connection] = time.monotonic() + seconds

    def forget(self, connection: socket.socket) -> None:
        with self._guard:
            self._deadlines.pop(connection, None)

    def _reap(self) -> None:
        while not self._closing.wait(1.0):
            current = time.monotonic()
            with self._guard:
                late = [c for c, deadline in self._deadlines.items() if deadline < current]
                for connection in late:
                    del self._deadlines[connection]
            for connection in late:
                with contextlib.suppress(OSError):
                    connection.shutdown(socket.SHUT_RDWR)

    def handle_error(self, request: Any, client_address: Any) -> None:
        if isinstance(sys.exc_info()[1], OSError):
            return  # a client that went away, or was cut off for being too slow, is not news
        super().handle_error(request, client_address)

    def server_close(self) -> None:
        self._closing.set()
        super().server_close()


class _Server6(_Server):
    address_family = socket.AF_INET6


def make_server(app: App, host: str = "127.0.0.1", port: int = 0) -> _Server:
    """A server bound to `host` and `port`. Raises OSError if that address cannot be listened on."""
    server = (_Server6 if ":" in host else _Server)((host, port), None)
    actual = server.server_address[1]
    app.hosts = frozenset({*app.hosts, f"127.0.0.1:{actual}", f"localhost:{actual}", f"[::1]:{actual}"})
    server.RequestHandlerClass = type("BoundHandler", (Handler,), {"app": app, "api": Api(app)})
    return server


def run(server: _Server, ready: Callable[[str], None] | None = None, *, deadline: float = SHUTDOWN_SECONDS) -> None:
    """Serve until told to stop, then stop cleanly.

    SIGTERM (what a container platform or a service manager sends) and SIGINT (Ctrl-C) both mean: take no
    new requests, let the ones under way finish within `deadline` seconds, and say so in one line. SIGHUP
    is often sent to mean 'read your settings again', which this server does not do; it says that and
    carries on, where the default would be to die without a word."""
    why: list[str] = []

    def stop(number: int, _frame: Any) -> None:
        if not why:
            why.append(signal.Signals(number).name)
            # shutdown() waits for serve_forever() to return, and this handler runs inside it.
            threading.Thread(target=server.shutdown, name="memscan-team-stop", daemon=True).start()

    def hangup(_number: int, _frame: Any) -> None:
        sys.stderr.write(
            "memscan-team: SIGHUP received. Settings are read at start-up only; "
            "restart the server (SIGTERM, then start it again) to apply a change.\n"
        )

    previous: dict[int, Any] = {}
    if threading.current_thread() is threading.main_thread():
        for name, handler in (("SIGTERM", stop), ("SIGINT", stop), ("SIGHUP", hangup)):
            number = getattr(signal, name, None)
            if number is not None:
                previous[number] = signal.signal(number, handler)
    host, port = str(server.server_address[0]), int(server.server_address[1])
    if ready:
        ready(f"http://[{host}]:{port}" if ":" in host else f"http://{host}:{port}")
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        why.append("SIGINT")
    finally:
        cut_off = server.drain(deadline)
        server.server_close()
        for number, handler in previous.items():
            signal.signal(number, handler)
        ending = (
            f"{cut_off} request(s) were still running after {deadline:g} seconds and were cut off"
            if cut_off
            else "every request under way had finished"
        )
        sys.stderr.write(f"memscan Team stopped ({why[0] if why else 'shutdown'}): {ending}.\n")


def serve(app: App, host: str, port: int, ready: Callable[[str], None] | None = None) -> None:
    run(make_server(app, host, port), ready)
