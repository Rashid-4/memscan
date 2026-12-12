"""What the Team server does, independent of HTTP: people, repositories, proposals, reviews and the audit log.

The server never holds write access to a repository. Repositories push a snapshot of their memory store from
CI, people and agents send proposals, reviewers decide here, and each repository's own CI job pulls the
decisions and opens a pull request. Git stays the source of truth for what agents are told.

Everything that arrives over the network is untrusted, including snapshots from CI: sizes are capped, types
are checked, single-line fields are flattened, and every proposal is scanned again on arrival.
"""

from __future__ import annotations

import csv
import datetime as dt
import fnmatch
import functools
import hashlib
import hmac
import io
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

from memscan.memory import entry as entry_mod
from memscan.memory.entry import (
    MAX_BODY,
    TYPES,
    Entry,
    fingerprint,
    glob_problem,
    inline,
    normalize_body,
    parse_date,
    review_digest,
    shown,
    today,
)
from memscan.memory.store import scan_text
from memscan.models import Severity

from .db import Database

ROLES = ("admin", "reviewer", "member")
SLUG = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,99}){0,3}\Z")
EMAIL = re.compile(
    r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z"
)
_ADDRESS = re.compile(r"<([^<>\s]+@[^<>\s]+)>")

SESSION_SECONDS = 12 * 3600
MAX_MEMORIES = 5000
MAX_INBOX = 500
MAX_INVENTORY = 5000
MAX_FINDINGS = 200
MAX_BATCH = 200
MAX_OPEN = 2000  # open proposals per repository
MAX_WITHDRAWN = 200  # withdrawn proposals kept per repository; older ones are dropped
MAX_KEYS = 20  # sign-in keys per person
MAX_LISTED = 1000  # memories returned for one repository; search reaches the rest
MAX_FIELD = 300  # a single-line field, as in an entry's front matter
MAX_ID = 2**63 - 1
MAX_REASON = 300  # a review's comment; the repository's decision log keeps this many characters of a reason
PAGE = 100  # proposals or memories in one answer, unless the caller asks for another number
MAX_PAGE = 200
HEALTH_SECONDS = 5.0  # how long one check that the database can be written to is trusted
RULE_FIELDS = ("repo", "path", "reviewers", "min_approvals", "allow_self", "note")
EDIT_FIELDS = ("text", "type", "paths", "expires")  # what can be changed about a proposal before it is decided
MAX_ACCESS = 50  # repository patterns one person may be given
EVERY_REPO = ("*",)
_REPO_PATTERN = re.compile(r"[A-Za-z0-9._*/-]{1,200}\Z")
OVERRIDDEN = (
    "The repository approved this text itself, so the rejection here did not take effect. "
    "Retire the memory in the repository if it should go."
)
_WHOLE = MAX_BODY * 12
_FP = re.compile(r"[0-9a-f]{20}\Z")
OUTSTANDING = ("open", "approved", "applied")  # not yet on the repository's default branch


class TeamError(Exception):
    """A request that cannot be carried out. The message is shown to the caller."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


class Notifier(Protocol):
    def send(self, event: str, repo: str, text: str, path: str = "") -> None: ...


@dataclass
class Actor:
    """Who is making a request: a signed-in person, a person's key, or a repository's CI token."""

    kind: str  # user | repo
    user: dict[str, Any] | None = None
    repo: dict[str, Any] | None = None
    token_id: int | None = None  # the key or token that was presented, if one was

    @property
    def label(self) -> str:
        if self.user is not None:
            return str(self.user["email"])
        return f"ci:{self.repo['slug']}" if self.repo is not None else "system"

    @property
    def role(self) -> str:
        return str(self.user["role"]) if self.user is not None else ""


def now() -> str:
    return dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", "replace")).hexdigest()


def new_secret(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


@functools.lru_cache(maxsize=8192)
def _flat(value: str, limit: int) -> str:
    return inline(value, limit)


def _fits(value: Any, limit: int) -> bool:
    """A value far longer than its limit is dropped whole rather than cut: nothing legitimate is that long,
    and making text safe to show runs over every character it is given."""
    return isinstance(value, str) and len(value) <= limit * 4 + 256


def _text(obj: dict[str, Any], key: str, limit: int) -> str:
    """A single-line string field from untrusted JSON: flattened, made visible and cut to a limit."""
    value = obj.get(key, "")
    return _flat(value, limit) if _fits(value, limit) else ""


def _strings(obj: dict[str, Any], key: str, max_items: int, limit: int) -> list[str]:
    value = obj.get(key, [])
    if not isinstance(value, list):
        return []
    return [_flat(v, limit) for v in value[:max_items] if _fits(v, limit) and v.strip()]


def _person(name: str, email: str) -> str:
    """'Name <email>' for an approval record. The name is a person's own choice (or their identity
    provider's), so it cannot be allowed to look like a second person or a second address."""
    clean = " ".join(re.sub(r"[<>,;]", " ", name).split())
    return f"{clean} <{email}>" if clean else email


def _first_line(text: str, limit: int = 90) -> str:
    return text.split("\n", 1)[0][:limit]


@dataclass
class _Draft:
    """One proposal as it arrived: checked, and scanned once it is known to be new."""

    fp: str
    digest: str  # identity of everything a reviewer is shown; see review_digest()
    body: str
    fields: dict[str, Any]
    entry_id: str = ""
    problem: str = ""  # why it cannot be stored at all
    findings: list[dict[str, str]] | None = None  # None until scanned
    blocked: bool = False
    rules: list[str] = field(default_factory=list)


def _draft(item: dict[str, Any], origin: str, proposer: dict[str, Any] | None) -> _Draft | None:
    """Read one proposal from untrusted JSON, or None if it has no usable text."""
    raw = item.get("body") if origin == "inbox" else item.get("text")
    if not isinstance(raw, str) or "\x00" in raw or len(raw) > MAX_BODY * 2:
        return None
    try:
        raw.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate cannot be stored or scanned
        return None
    body = normalize_body(raw)
    if not body or len(body) > MAX_BODY:
        return None
    inbox = origin == "inbox"
    fields: dict[str, Any] = {
        "type": _kind(item),
        "paths": _strings(item, "paths", 32, 200),
        # Only an entry in a repository can restrict agents, expire or replace other memory.
        "agents": _strings(item, "agents", 16, 20) if inbox else [],
        "tags": _strings(item, "tags", 32, 40) if inbox else [],
        "supersedes": _strings(item, "supersedes", 32, 64) if inbox else [],
        "expires": _text(item, "expires", 20) if inbox else "",
        "author": str(proposer["email"]) if proposer else _text(item, "author", MAX_FIELD),
        "source": _text(item, "source", MAX_FIELD),
        "session": _text(item, "session", MAX_FIELD),
        "origin": _text(item, "origin", MAX_FIELD),
        "evidence": _text(item, "evidence", MAX_FIELD),
    }
    draft = _Draft(fingerprint(body), review_digest({"body": body, **fields}), body, fields)
    draft.entry_id = _text(item, "id", 80) if inbox else ""
    if any(glob_problem(g) for g in fields["paths"]):
        draft.problem = "a path glob is not usable"
    return draft


def _scan(draft: _Draft) -> None:
    """Scan a draft as the entry it would become, and decide whether it can be approved here at all.

    Two things block approval: a finding at high severity or above, and text that cannot be shown to a
    reviewer exactly as it is written (something in it looks like a credential and is redacted, or it holds
    invisible characters). Reviewers only ever approve what they can read. A blocked body is stored in its
    shown form, so a credential committed to a repository's inbox is not copied here."""
    f = draft.fields
    entry = Entry(
        id="mem_" + draft.fp[:10],
        body=draft.body,
        type=f["type"],
        created=now()[:10],
        author=f["author"],
        source=f["source"],
        session=f["session"],
        origin=f["origin"],
        evidence=f["evidence"],
        paths=tuple(f["paths"]),
        agents=tuple(f["agents"]),
        tags=tuple(f["tags"]),
        supersedes=tuple(f["supersedes"]),
        expires=f["expires"],
    )
    found = scan_text(entry_mod.dump(entry), "proposal.md")
    blocking = [x for x in found if x.severity >= Severity.HIGH]
    display = shown(draft.body, _WHOLE)
    draft.findings = [
        {"rule_id": x.rule.id, "rule": x.rule.name, "severity": x.severity.label, "message": inline(x.message, 400)}
        for x in found[:20]
    ]
    draft.rules = sorted({f"{x.rule.id} {x.rule.name}" for x in blocking})
    if display != draft.body:
        draft.rules.append("text that cannot be shown as written")
        draft.findings.append(
            {
                "rule_id": "",
                "rule": "not shown as written",
                "severity": "high",
                "message": "Part of this text is redacted or made visible here, so it is not what would be approved",
            }
        )
    draft.blocked = bool(draft.rules)
    if draft.blocked:
        draft.body = display


def _address(text: str) -> str:
    m = _ADDRESS.search(text)
    return (m.group(1) if m else text).strip().casefold()


def _reaches(globs: list[str], directory: str) -> bool:
    """True if memory scoped by these globs is told to an agent working under `directory`. Memory with no
    scope is told everywhere. Errs towards True: a rule that applies once too often only asks for a review."""
    if not globs:
        return True
    inside = directory + "/"
    for raw in globs:
        g = raw.strip("/")
        literal = re.split(r"[*?]", g, maxsplit=1)[0]
        if literal == g:  # no wildcard: a file or a directory
            if g == directory or g.startswith(inside) or directory.startswith(g + "/"):
                return True
        elif literal.startswith(inside) or inside.startswith(literal):
            return True
    return False


def repos_of(user: dict[str, Any] | None) -> tuple[str, ...]:
    """The repository name patterns a person may work in. What is stored is read with care: anything that is
    not a list of patterns gives no access at all."""
    if user is None or user.get("role") == "admin":
        return EVERY_REPO
    globs = _loads(user.get("repos", '["*"]'), [])
    return tuple(g for g in globs if isinstance(g, str) and _REPO_PATTERN.match(g))


def access_patterns(globs: Any) -> list[str]:
    """The repository patterns a person is to be given, checked and in a fixed order, or a TeamError saying
    what is wrong with them. It changes nothing, so a request can be checked whole before any of it is done."""
    if (
        not isinstance(globs, list)
        or not 1 <= len(globs) <= MAX_ACCESS
        or not all(isinstance(g, str) and _REPO_PATTERN.match(g) and g.count("*") <= 4 for g in globs)
    ):
        raise TeamError(
            f"'repos' is a list of 1 to {MAX_ACCESS} repository names or patterns such as 'acme/*'; '*' is every "
            "repository. To take all access away, disable the person"
        )
    return sorted(set(globs))


def reaches(user: dict[str, Any] | None, slug: str) -> bool:
    """May this person work in the repository `slug`? Administrators may work in all of them, and so may the
    server itself (None): its command line and its own housekeeping."""
    return any(fnmatch.fnmatchcase(slug, g) for g in repos_of(user))


def _when(stamp: str | None) -> dt.datetime | None:
    """A time the server wrote ('2026-12-12T07:01:02Z'), or None for anything else."""
    try:
        return dt.datetime.fromisoformat((stamp or "").replace("Z", "+00:00")).astimezone(dt.UTC)
    except ValueError:
        return None


def _like(term: str) -> str:
    return "%" + term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


class Team:
    def __init__(self, db: Database, notifier: Notifier | None = None):
        self.db = db
        self.notifier = notifier
        self.stale_days = 7  # a repository that has not pushed for this long is reported; 0 never reports
        self._probe: tuple[float, bool] = (float("-inf"), False)

    def healthy(self) -> bool:
        """Can the database be written to? Checked for real at most once every few seconds, so that the
        health endpoint, which anyone can call, is never a way to make the server write."""
        at, well = self._probe
        if time.monotonic() - at > HEALTH_SECONDS:
            well = self.db.writable()
            self._probe = (time.monotonic(), well)
        return well

    # --- Audit log --------------------------------------------------------------------------------------

    def log(self, actor: str, action: str, repo: str = "", subject: str = "", detail: str = "") -> None:
        self.db.run(
            "INSERT INTO events(at, actor, action, repo, subject, detail) VALUES (?, ?, ?, ?, ?, ?)",
            (now(), inline(actor, 200), action, inline(repo, 200), inline(subject, 200), inline(detail, 500)),
        )

    def events(self, limit: int = 200, before: int = 0) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 1000))
        if before:
            return self.db.all("SELECT * FROM events WHERE id < ? ORDER BY id DESC LIMIT ?", (before, limit))
        return self.db.all("SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,))

    def events_csv(self) -> str:
        out = io.StringIO()
        writer = csv.writer(out, lineterminator="\n")
        writer.writerow(["id", "at", "actor", "action", "repository", "subject", "detail"])
        for row in self.db.all("SELECT * FROM events ORDER BY id"):
            cells = [row["id"], row["at"], row["actor"], row["action"], row["repo"], row["subject"], row["detail"]]
            # A cell that starts with =, +, - or @ is run as a formula by spreadsheets: neutralise it.
            writer.writerow(["'" + c if isinstance(c, str) and c and c[0] in "=+-@\t\r" else c for c in cells])
        return out.getvalue()

    def _notify(self, event: str, repo: str, text: str, path: str = "") -> None:
        if self.notifier is not None:
            self.notifier.send(event, repo, text, path)

    # --- People -----------------------------------------------------------------------------------------

    def add_user(self, email: str, name: str = "", role: str = "member", actor: str = "system") -> dict[str, Any]:
        email = email.strip()
        if not EMAIL.match(email) or len(email) > 254:
            raise TeamError("that is not an email address")
        if role not in ROLES:
            raise TeamError(f"role must be one of: {', '.join(ROLES)}")
        if self.db.one("SELECT id FROM users WHERE email = ?", (email,)):
            raise TeamError("someone with that email already exists", 409)
        user_id = self.db.run(
            "INSERT INTO users(email, name, role, created) VALUES (?, ?, ?, ?)",
            (email, inline(name, 120), role, now()),
        )
        self.log(actor, "user.added", subject=email, detail=role)
        return self.user(user_id)

    def user(self, user_id: int) -> dict[str, Any]:
        found = self.db.one("SELECT * FROM users WHERE id = ?", (user_id,))
        if found is None:
            raise TeamError("no such person", 404)
        return found

    def user_by_email(self, email: str) -> dict[str, Any] | None:
        return self.db.one("SELECT * FROM users WHERE email = ?", (email.strip(),))

    def users(self) -> list[dict[str, Any]]:
        return self.db.all(
            "SELECT u.*, (SELECT COUNT(*) FROM tokens t WHERE t.user_id = u.id) AS key_count "
            "FROM users u ORDER BY u.email"
        )

    def update_user(
        self,
        user_id: int,
        *,
        role: str | None = None,
        disabled: bool | None = None,
        actor: str = "system",
        by_sso: bool = False,
    ) -> dict[str, Any]:
        """Change a person's role, or disable or enable them. `by_sso` marks a change the identity provider
        caused: an account it disabled is enabled again when it vouches for the person again, which an
        account an administrator disabled by hand never is."""
        with self.db.tx():
            user = self.user(user_id)
            new_role = role if role is not None else user["role"]
            new_disabled = int(disabled) if disabled is not None else user["disabled"]
            if new_role not in ROLES:
                raise TeamError(f"role must be one of: {', '.join(ROLES)}")
            if user["role"] == "admin" and not user["disabled"] and (new_role != "admin" or new_disabled):
                others = self.db.one(
                    "SELECT COUNT(*) AS n FROM users WHERE role = 'admin' AND disabled = 0 AND id != ?", (user_id,)
                )
                if not others or others["n"] == 0:
                    raise TeamError("this is the only administrator; make someone else one first", 409)
            self.db.run("UPDATE users SET role = ?, disabled = ? WHERE id = ?", (new_role, new_disabled, user_id))
            if disabled is not None:
                self.db.run("UPDATE users SET sso_disabled = ? WHERE id = ?", (int(by_sso and disabled), user_id))
            if new_disabled:
                self.db.run("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            self.log(actor, "user.changed", subject=user["email"], detail=f"role={new_role} disabled={new_disabled}")
        self.settle()  # an approval that did not count before may count now
        return self.user(user_id)

    def set_access(self, user_id: int, globs: Any, actor: str = "system") -> dict[str, Any]:
        """Say which repositories a person may work in, as name patterns such as 'acme/*'. '*' is all of
        them. Administrators always have all, whatever is stored for them."""
        wanted = access_patterns(globs)
        with self.db.tx():
            user = self.user(user_id)
            self.db.run("UPDATE users SET repos = ? WHERE id = ?", (json.dumps(wanted), user_id))
            self.log(actor, "user.access", subject=user["email"], detail=inline(" ".join(wanted), 500))
        self.settle()  # an approval counts only while its reviewer can work in the repository
        return self.user(user_id)

    def end_access(self, user_id: int, actor: str, why: str) -> None:
        """Shut someone out because the identity provider no longer vouches for them: the account is
        disabled, its sessions end and its sign-in keys are revoked. The one exception is the only
        administrator, whose account stays (a server must not be left with nobody to run it) but with no
        session and no key."""
        user = self.user(user_id)
        with self.db.tx():
            keys = self.db.run("DELETE FROM tokens WHERE kind = 'user' AND user_id = ?", (user_id,))
            self.db.run("DELETE FROM sessions WHERE user_id = ?", (user_id,))
            self.log(actor, "user.shut_out", subject=user["email"], detail=inline(f"{why}; {keys} key(s) revoked", 300))
        if not user["disabled"]:
            try:
                self.update_user(user_id, disabled=True, actor=actor, by_sso=True)
            except TeamError:
                self.log(actor, "user.kept", subject=user["email"], detail="not disabled: the only administrator")

    @staticmethod
    def is_identity(user: dict[str, Any], subject: str) -> bool:
        """True unless this account already belongs to a different identity at the provider. Asked before
        anything a sign-in says about a person is acted on, and it changes nothing."""
        return not user["subject"] or hmac.compare_digest(str(user["subject"]).encode(), subject[:600].encode())

    def bind_subject(self, user_id: int, subject: str) -> bool:
        """Tie an account to the identity that signed in through single sign-on. The first sign-in sets it;
        after that only the same identity is let in, even if the provider hands the address to someone else."""
        with self.db.tx():
            user = self.user(user_id)
            if not user["subject"]:
                self.db.run("UPDATE users SET subject = ? WHERE id = ?", (subject[:600], user_id))
                return True
            return self.is_identity(user, subject)

    def unlink_subject(self, user_id: int, actor: str = "system") -> None:
        """Forget which identity an account belongs to, so the next single sign-on with its address sets it."""
        user = self.user(user_id)
        self.db.run("UPDATE users SET subject = '' WHERE id = ?", (user_id,))
        self.log(actor, "user.unlinked", subject=user["email"])

    # --- Keys, tokens and sessions ----------------------------------------------------------------------

    def new_key(self, user_id: int, label: str = "", actor: str = "system") -> str:
        """A sign-in key for a person. It is returned once and stored only as a hash."""
        user = self.user(user_id)
        raw = new_secret("mst_u_")
        with self.db.tx():
            have = self.db.one("SELECT COUNT(*) AS n FROM tokens WHERE kind = 'user' AND user_id = ?", (user_id,))
            if have and have["n"] >= MAX_KEYS:
                raise TeamError(f"that is {MAX_KEYS} sign-in keys already; revoke one that is no longer used", 409)
            self.db.run(
                "INSERT INTO tokens(kind, hash, user_id, label, created) VALUES ('user', ?, ?, ?, ?)",
                (hash_secret(raw), user_id, inline(label, 80), now()),
            )
            self.log(actor, "key.created", subject=user["email"], detail=inline(label, 80))
        return raw

    def keys(self, user_id: int) -> list[dict[str, Any]]:
        return self.db.all(
            "SELECT id, label, created, last_used FROM tokens WHERE kind = 'user' AND user_id = ? ORDER BY id",
            (user_id,),
        )

    def revoke_key(self, token_id: int, actor: Actor | None, *, operator: str = "") -> None:
        """Revoke a sign-in key. `operator` names whoever runs the server's own command line, who needs no
        account here; over HTTP it is the caller in `actor`, who may revoke their own keys or, as an
        administrator, anyone's."""
        found = self.db.one("SELECT * FROM tokens WHERE id = ? AND kind = 'user'", (token_id,))
        if found is None:
            raise TeamError("no such key", 404)
        if not operator:
            if actor is None:
                raise TeamError("sign in first", 401)
            if actor.role != "admin" and (actor.user is None or actor.user["id"] != found["user_id"]):
                raise TeamError("only an administrator can revoke someone else's key", 403)
        who = operator or (actor.label if actor is not None else "system")
        with self.db.tx():
            self.db.run("DELETE FROM sessions WHERE token_id = ?", (token_id,))  # sessions it opened end with it
            self.db.run("DELETE FROM tokens WHERE id = ?", (token_id,))
            self.log(who, "key.revoked", subject=self.user(found["user_id"])["email"], detail=found["label"])

    def key_owner(self, raw: Any) -> str:
        """The address of the person a sign-in key belongs to, or ''. For the audit log, when a key that
        exists is refused because its owner is disabled; the key itself is never recorded."""
        if not isinstance(raw, str) or not raw.startswith("mst_u_") or len(raw) > 200:
            return ""
        found = self.db.one(
            "SELECT u.email FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.hash = ? AND t.kind = 'user'",
            (hash_secret(raw),),
        )
        return str(found["email"]) if found else ""

    def authenticate(self, raw: str) -> Actor | None:
        """The owner of a sign-in key or a repository token, or None."""
        if not raw.startswith(("mst_u_", "mst_r_")) or len(raw) > 200:
            return None
        found = self.db.one("SELECT * FROM tokens WHERE hash = ?", (hash_secret(raw),))
        if found is None:
            return None
        self.db.run("UPDATE tokens SET last_used = ? WHERE id = ?", (now(), found["id"]))
        if found["kind"] == "user":
            user = self.db.one("SELECT * FROM users WHERE id = ? AND disabled = 0", (found["user_id"],))
            return Actor("user", user=user, token_id=found["id"]) if user else None
        repo = self.db.one("SELECT * FROM repos WHERE id = ?", (found["repo_id"],))
        return Actor("repo", repo=repo, token_id=found["id"]) if repo else None

    def start_session(self, user_id: int, token_id: int | None = None) -> tuple[str, str]:
        """(cookie value, CSRF token) for a new browser session. `token_id` is the sign-in key that opened
        it, so that revoking the key ends the session too."""
        raw, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(24)
        current = time.time()
        with self.db.tx():
            self.db.run("DELETE FROM sessions WHERE expires < ?", (current,))
            self.db.run(
                "INSERT INTO sessions(hash, user_id, token_id, csrf, created, expires) VALUES (?, ?, ?, ?, ?, ?)",
                (hash_secret(raw), user_id, token_id, csrf, current, current + SESSION_SECONDS),
            )
        return raw, csrf

    def session(self, raw: str) -> tuple[dict[str, Any], str] | None:
        if not raw or len(raw) > 200:
            return None
        found = self.db.one(
            "SELECT s.csrf, u.* FROM sessions s JOIN users u ON u.id = s.user_id "
            "WHERE s.hash = ? AND s.expires > ? AND u.disabled = 0",
            (hash_secret(raw), time.time()),
        )
        if found is None:
            return None
        csrf = found.pop("csrf")
        return found, csrf

    def end_session(self, raw: str) -> None:
        self.db.run("DELETE FROM sessions WHERE hash = ?", (hash_secret(raw),))

    # --- Repositories -----------------------------------------------------------------------------------

    def repo(self, slug: str, viewer: dict[str, Any] | None = None) -> dict[str, Any]:
        """A repository by name. To someone who may not work in it, it is not there."""
        found = self.db.one("SELECT * FROM repos WHERE slug = ?", (slug,))
        if found is None or not reaches(viewer, slug):
            raise TeamError("no such repository", 404)
        return found

    def _only(self, viewer: dict[str, Any] | None, column: str) -> str:
        """A WHERE fragment that keeps a query to the repositories `viewer` may work in. It holds repository
        ids this server made itself, never anything a caller sent."""
        globs = repos_of(viewer)
        if "*" in globs:
            return ""
        ids = [int(r["id"]) for r in self.db.all("SELECT id, slug FROM repos") if reaches(viewer, r["slug"])]
        return f" AND {column} IN ({', '.join(str(i) for i in ids) or 'NULL'})"

    def quiet_days(self, repo: dict[str, Any], at: dt.datetime | None = None) -> int:
        """Whole days since a repository last pushed a snapshot, or since it was connected if it never has."""
        last = _when(repo.get("pushed")) or _when(repo.get("created"))
        if last is None:
            return 0
        return max(0, ((at or dt.datetime.now(dt.UTC)) - last).days)

    def is_stale(self, repo: dict[str, Any], at: dt.datetime | None = None) -> bool:
        return self.stale_days > 0 and self.quiet_days(repo, at) >= self.stale_days

    def check_stale(self, at: dt.datetime | None = None) -> list[str]:
        """Report each repository that has not pushed a snapshot for `stale_days`, once: its next push
        clears the mark, and only then can it be reported again. Returns the ones reported now."""
        reported: list[tuple[str, int, bool]] = []
        with self.db.tx():
            for repo in self.db.all("SELECT * FROM repos WHERE stale_alerted = '' ORDER BY slug"):
                if not self.is_stale(repo, at):
                    continue
                days = self.quiet_days(repo, at)
                self.db.run("UPDATE repos SET stale_alerted = ? WHERE id = ?", (now(), repo["id"]))
                self.log("system", "repo.stale", repo=repo["slug"], detail=f"no snapshot for {days} days")
                reported.append((repo["slug"], days, bool(repo["pushed"])))
        for slug, days, pushed in reported:
            what = "has not pushed a snapshot" if pushed else "was connected but has never pushed a snapshot"
            self._notify(
                "repo.stale",
                slug,
                f"{slug} {what} for {days} days. What this server shows for it may be out of date; "
                "check its 'memscan team' CI job and token.",
                f"/#/repos/{slug}",
            )
        return [slug for slug, _, _ in reported]

    def add_repo(self, slug: str, actor: str = "system") -> tuple[dict[str, Any], str]:
        if not SLUG.match(slug):
            raise TeamError("a repository is named like 'owner/name': letters, digits, '.', '_' and '-'")
        if self.db.one("SELECT id FROM repos WHERE slug = ?", (slug,)):
            raise TeamError("that repository is already connected", 409)
        with self.db.tx():
            repo_id = self.db.run("INSERT INTO repos(slug, created) VALUES (?, ?)", (slug, now()))
            token = self._new_repo_token(repo_id)
            self.log(actor, "repo.connected", repo=slug)
        return self.repo(slug), token

    def _new_repo_token(self, repo_id: int) -> str:
        raw = new_secret("mst_r_")
        self.db.run("DELETE FROM tokens WHERE kind = 'repo' AND repo_id = ?", (repo_id,))
        self.db.run(
            "INSERT INTO tokens(kind, hash, repo_id, created) VALUES ('repo', ?, ?, ?)",
            (hash_secret(raw), repo_id, now()),
        )
        return raw

    def rotate_repo_token(self, slug: str, actor: str = "system") -> str:
        with self.db.tx():
            token = self._new_repo_token(self.repo(slug)["id"])
            self.log(actor, "repo.token_rotated", repo=slug)
        return token

    def remove_repo(self, slug: str, actor: str = "system") -> None:
        with self.db.tx():
            self.db.run("DELETE FROM repos WHERE id = ?", (self.repo(slug)["id"],))
            self.log(actor, "repo.removed", repo=slug)

    def overview(self, viewer: dict[str, Any] | None = None) -> dict[str, Any]:
        """Every repository `viewer` may work in, and totals over those and nothing else."""
        repos = self.db.all(
            "SELECT r.slug, r.created, r.pushed, r.commit_sha, r.branch, r.gate, r.health_score, r.health_grade, "
            "r.summary, "
            "(SELECT COUNT(*) FROM memories m WHERE m.repo_id = r.id AND m.active = 1) AS memories, "
            "(SELECT COUNT(*) FROM proposals p WHERE p.repo_id = r.id AND p.status = 'open') AS open, "
            "(SELECT COUNT(*) FROM proposals p WHERE p.repo_id = r.id AND p.status IN ('approved', 'applied')) "
            "AS in_flight FROM repos r ORDER BY r.slug"
        )
        repos = [r for r in repos if reaches(viewer, r["slug"])]
        at = dt.datetime.now(dt.UTC)
        for r in repos:
            r["summary"] = _loads(r["summary"], {})
            r["quiet_days"] = self.quiet_days(r, at)
            r["stale"] = self.is_stale(r, at)
            del r["created"]
        return {
            "repos": repos,
            "totals": {
                "repos": len(repos),
                "memories": sum(r["memories"] for r in repos),
                "open": sum(r["open"] for r in repos),
                "failing": sum(1 for r in repos if r["gate"] == "fail"),
            },
            # How many of them have not pushed a snapshot for `stale_days`: what is shown may be out of date.
            "stale": sum(1 for r in repos if r["stale"]),
        }

    def repo_detail(self, slug: str, viewer: dict[str, Any] | None = None) -> dict[str, Any]:
        repo = self.repo(slug, viewer)
        repo["summary"] = _loads(repo["summary"], {})
        repo["quiet_days"] = self.quiet_days(repo)
        repo["stale"] = self.is_stale(repo)
        del repo["stale_alerted"]
        total = self.db.one("SELECT COUNT(*) AS n FROM memories WHERE repo_id = ?", (repo["id"],))
        rows = self.db.all(
            "SELECT * FROM memories WHERE repo_id = ? ORDER BY active DESC, type, id LIMIT ?", (repo["id"], MAX_LISTED)
        )
        inventory = self.db.all(
            "SELECT kind, name, detail FROM inventory WHERE repo_id = ? ORDER BY kind, name", (repo["id"],)
        )
        return {
            "repo": repo,
            "memories": [_memory_out(m, slug) for m in rows],
            "memory_total": total["n"] if total else 0,
            "inventory": inventory,
        }

    # --- Snapshots from CI ------------------------------------------------------------------------------

    def ingest(self, repo: dict[str, Any], payload: Any, actor: str) -> dict[str, int]:
        """Replace what is known about a repository with the snapshot its CI sent, and reconcile proposals.

        Everything expensive (making text safe to show, scanning new proposals) happens before the
        transaction opens, so a large snapshot does not hold up other requests."""
        if not isinstance(payload, dict) or payload.get("version") != 1:
            raise TeamError("unsupported snapshot; upgrade memscan on the client or the server")
        gate_in, health_in, inventory_in = (
            _table(payload, "gate"),
            _table(payload, "health"),
            _table(payload, "inventory"),
        )
        gone = payload.get("dismissed")
        gone = gone[:MAX_MEMORIES] if isinstance(gone, list) else []
        dismissed = sorted({fp for fp in gone if isinstance(fp, str) and _FP.match(fp)})

        failed = gate_in.get("failed")
        gate = "fail" if failed is True else "pass" if failed is False else "unknown"
        counts = _table(gate_in, "summary")
        summary = {
            "counts": {
                s.label: int(counts.get(s.label, 0)) for s in Severity if isinstance(counts.get(s.label, 0), int)
            },
            "findings": [
                {
                    "rule_id": _text(f, "rule_id", 12),
                    "severity": _text(f, "severity", 10),
                    "path": _text(f, "path", 300),
                    "line": f.get("line") if isinstance(f.get("line"), int) and 0 <= f["line"] <= MAX_ID else 0,
                    "message": _text(f, "message", 400),
                }
                for f in _records(gate_in.get("findings"), MAX_FINDINGS)
            ],
            "memscan": _text(payload, "memscan", 20),
        }
        score = health_in.get("score")
        score = score if isinstance(score, int) and not isinstance(score, bool) and 0 <= score <= 100 else None
        slug = repo["slug"]
        stats = {"memories": 0, "inbox": 0, "new_proposals": 0, "merged": 0, "withdrawn": 0, "recorded": 0}
        # What a limit cut off. The repository is told, so that nothing is left out without anyone knowing.
        stats["memories_left_out"] = _beyond(payload.get("memories"), MAX_MEMORIES)
        stats["inbox_left_out"] = _beyond(payload.get("inbox"), MAX_INBOX)
        stats["overridden"] = 0
        overridden: list[tuple[int, str]] = []  # (proposal, its first line), to announce once the change is saved

        # Memory in effect. Text is stored in the form it is shown in, worked out once per text.
        shown_before = {
            m["digest"]: m["body"]
            for m in self.db.all("SELECT digest, body FROM memories WHERE repo_id = ?", (repo["id"],))
        }
        in_effect: set[str] = set()
        rows = []
        for m in _records(payload.get("memories"), MAX_MEMORIES):
            raw = m.get("body")
            if not isinstance(raw, str) or not raw.strip() or len(raw) > MAX_BODY:
                continue
            try:
                exact = hashlib.sha256(normalize_body(raw).encode("utf-8")).hexdigest()
            except UnicodeEncodeError:
                continue
            body = normalize_body(raw)
            active = m.get("active") is True
            fp = fingerprint(body)
            if active:
                in_effect.add(fp)
            rows.append(
                (
                    repo["id"],
                    _text(m, "id", 80),
                    fp,
                    exact,
                    "shared" if m.get("state") == "shared" else "approved",
                    int(active),
                    _kind(m),
                    shown_before.get(exact) or shown(body, _WHOLE),
                    json.dumps(_strings(m, "paths", 32, 200)),
                    json.dumps(_strings(m, "agents", 16, 20)),
                    _text(m, "author", MAX_FIELD),
                    _text(m, "source", 80),
                    _text(m, "approved_by", MAX_FIELD),
                    _text(m, "approved", 20),
                    _text(m, "expires", 20),
                    _text(m, "created", 20),
                )
            )
        items = [
            (repo["id"], "agent-file", _text(f, "path", 300), _text(f, "kind", 20))
            for f in _records(inventory_in.get("files"), MAX_INVENTORY)
        ]
        items += [
            (repo["id"], "mcp-server", _text(s, "name", 120), _text(s, "launch", 300))
            for s in _records(inventory_in.get("mcp_servers"), MAX_INBOX)
        ]

        # Entries waiting in the repository's inbox. Only ones that are new here, or changed, are scanned.
        known = {
            r["fp"]: r for r in self.db.all("SELECT fp, digest, status FROM proposals WHERE repo_id = ?", (repo["id"],))
        }
        drafts: dict[str, _Draft] = {}
        for item in _records(payload.get("inbox"), MAX_INBOX):
            draft = _draft(item, "inbox", None)
            if draft is None or draft.fp in drafts:
                continue  # unusable, or a second entry with the same text: the first one stands
            old = known.get(draft.fp)
            fresh = old is None or old["digest"] != draft.digest or old["status"] not in OUTSTANDING
            if fresh and not draft.problem:
                _scan(draft)
            drafts[draft.fp] = draft

        with self.db.tx():
            self.db.run(
                "UPDATE repos SET pushed = ?, commit_sha = ?, branch = ?, gate = ?, health_score = ?, "
                "health_grade = ?, summary = ?, stale_alerted = '' WHERE id = ?",
                (
                    now(),
                    _text(payload, "commit", 64),
                    _text(payload, "branch", 200),
                    gate,
                    score,
                    _text(health_in, "grade", 2),
                    json.dumps(summary, ensure_ascii=True),
                    repo["id"],
                ),
            )
            for table in ("memories", "inventory", "dismissed"):
                self.db.run(f"DELETE FROM {table} WHERE repo_id = ?", (repo["id"],))  # noqa: S608  (fixed names)
            self.db.many(
                "INSERT INTO memories(repo_id, entry_id, fp, digest, state, active, type, body, paths, agents, "
                "author, source, approved_by, approved, expires, created) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows,
            )
            stats["memories"] = len(rows)
            self.db.many("INSERT INTO inventory(repo_id, kind, name, detail) VALUES (?, ?, ?, ?)", items)
            self.db.many("INSERT INTO dismissed(repo_id, fp) VALUES (?, ?)", [(repo["id"], fp) for fp in dismissed])

            # Entries waiting in the repository's own inbox become proposals here.
            waiting: set[str] = set()
            for draft in drafts.values():
                made = self._intake(repo, draft, origin="inbox", proposer=None, active=draft.fp in in_effect)
                if not made["fp"]:
                    continue
                waiting.add(made["fp"])
                stats["inbox"] += 1
                if made["new"]:
                    stats["new_proposals"] += 1
                    self.log(
                        actor,
                        "proposal.created",
                        repo=slug,
                        subject=f"#{made['id']}",
                        detail="an entry in the repository's inbox",
                    )
            # A rejection the repository did not follow: the text is in effect there all the same. It must
            # not go on reading as a plain rejection.
            for p in self.db.all(
                "SELECT id, fp, body FROM proposals WHERE repo_id = ? AND status = 'rejected'", (repo["id"],)
            ):
                if p["fp"] in in_effect:
                    self.db.run(
                        "UPDATE proposals SET status = 'overridden', note = ? WHERE id = ?", (OVERRIDDEN, p["id"])
                    )
                    stats["overridden"] += 1
                    overridden.append((p["id"], _first_line(p["body"], 80)))
                    self.log(
                        actor,
                        "proposal.overridden",
                        repo=slug,
                        subject=f"#{p['id']}",
                        detail="rejected here, but the repository approved the text itself and it is in effect",
                    )
            # Then settle every undecided or unapplied proposal against what the repository now holds.
            pending = self.db.all(
                "SELECT * FROM proposals WHERE repo_id = ? AND (status IN ('open', 'approved', 'applied') "
                "OR (status = 'rejected' AND applied = ''))",
                (repo["id"],),
            )
            gone_from_repo = set(dismissed)
            for p in pending:
                fp, at = p["fp"], now()
                if p["status"] == "rejected":
                    # A rejection has reached the repository once the text is gone from its inbox and, for
                    # text that was never there, once its decision log records the rejection.
                    if fp not in waiting and (p["origin"] == "inbox" or fp in gone_from_repo):
                        self.db.run("UPDATE proposals SET applied = ?, note = '' WHERE id = ?", (at, p["id"]))
                        stats["recorded"] += 1
                elif fp in in_effect:
                    self.db.run(
                        "UPDATE proposals SET status = 'merged', note = '', "
                        "decided = CASE decided WHEN '' THEN ? ELSE decided END WHERE id = ?",
                        (at, p["id"]),
                    )
                    stats["merged"] += 1
                    self.log(actor, "proposal.merged", repo=slug, subject=f"#{p['id']}")
                elif p["origin"] == "inbox" and fp not in waiting:
                    # The entry left the repository's inbox without being approved there.
                    self.db.run("UPDATE proposals SET status = 'withdrawn', decided = ? WHERE id = ?", (at, p["id"]))
                    stats["withdrawn"] += 1
                    self.log(actor, "proposal.withdrawn", repo=slug, subject=f"#{p['id']}")
            # Withdrawn proposals are only history. Keep the recent ones, so pushes cannot grow the table.
            self.db.run(
                "DELETE FROM proposals WHERE repo_id = ? AND status = 'withdrawn' AND id NOT IN "
                "(SELECT id FROM proposals WHERE repo_id = ? AND status = 'withdrawn' ORDER BY id DESC LIMIT ?)",
                (repo["id"], repo["id"], MAX_WITHDRAWN),
            )
            self.log(
                actor,
                "repo.pushed",
                repo=slug,
                detail=f"gate={gate} memories={stats['memories']} inbox={stats['inbox']}",
            )

        if gate != repo["gate"] and gate == "fail":
            self._notify("gate.failed", slug, f"The memory gate is failing in {slug}.", f"/#/repos/{slug}")
        elif gate == "pass" and repo["gate"] == "fail":
            self._notify("gate.recovered", slug, f"The memory gate is passing again in {slug}.", f"/#/repos/{slug}")
        if stats["new_proposals"]:
            n = stats["new_proposals"]
            self._notify(
                "proposal.created",
                slug,
                f"{n} new memory proposal{'s' if n != 1 else ''} in {slug} to review.",
                "/#/inbox",
            )
        for proposal_id, title in overridden:
            self._notify(
                "proposal.overridden",
                slug,
                f'"{title}" was rejected here, but {slug} approved the text itself and its agents are told it.',
                f"/#/inbox/{proposal_id}",
            )
        return stats

    # --- Proposals --------------------------------------------------------------------------------------

    def _was_dismissed(self, repo_id: int, fp: str) -> bool:
        """Was this text rejected or retired in the repository itself, as of its last push?"""
        return self.db.one("SELECT 1 AS x FROM dismissed WHERE repo_id = ? AND fp = ?", (repo_id, fp)) is not None

    def _intake(
        self,
        repo: dict[str, Any],
        draft: _Draft,
        *,
        origin: str,
        proposer: dict[str, Any] | None,
        active: bool,
        again: bool = False,
    ) -> dict[str, Any]:
        """Record one proposal. Returns {'fp', 'new', 'outcome', ...}; 'fp' is empty if nothing was kept.

        A text has one proposal per repository. A new round of review starts when:
          - an entry in the repository's inbox is no longer what was reviewed (its text, scope, author or
            anything else a reviewer is shown changed), because a decision applies to what the repository
            holds: the old reviews are dropped with the old proposal;
          - a withdrawn entry is back in the inbox;
          - a decided text is deliberately brought back: the entry is in the inbox again after its
            rejection was recorded there, or a person proposes it again and says so."""
        fp = draft.fp
        if draft.problem:
            return {"fp": "", "new": False, "outcome": "invalid", "detail": draft.problem}
        if origin == "direct" and active:
            return {"fp": fp, "new": False, "outcome": "duplicate", "detail": "already approved in the repository"}
        existing = self.db.one("SELECT * FROM proposals WHERE repo_id = ? AND fp = ?", (repo["id"], fp))
        authors: set[str] = set()
        changed = False
        if existing is not None:
            status, recorded = existing["status"], bool(existing["applied"])
            authors = {a for a in _loads(existing["authors"], []) if isinstance(a, str)}
            brought_back = (status == "rejected" and recorded) or (status in ("merged", "overridden") and not active)
            if origin == "inbox" and status in OUTSTANDING:
                changed = existing["digest"] != draft.digest
                if not changed:
                    # Reviewed as sent to the server, and now the same thing is an entry in the repository.
                    self.db.run(
                        "UPDATE proposals SET origin = 'inbox', entry_id = ? WHERE id = ?",
                        (draft.entry_id, existing["id"]),
                    )
                restart = changed
            elif origin == "inbox":
                restart = status == "withdrawn" or brought_back
            else:
                restart = status == "withdrawn" or (again and brought_back)
            if not restart:
                return {"fp": fp, "new": False, "outcome": "known", "detail": status, "id": existing["id"]}
        if draft.findings is None:
            _scan(draft)
        if draft.blocked and origin == "direct":
            return {"fp": fp, "new": False, "outcome": "blocked", "detail": ", ".join(draft.rules)}
        if origin == "direct":
            waiting = self.db.one(
                "SELECT COUNT(*) AS n FROM proposals WHERE repo_id = ? AND status = 'open'", (repo["id"],)
            )
            if waiting and waiting["n"] >= MAX_OPEN:
                detail = "this repository already has too many open proposals"
                return {"fp": fp, "new": False, "outcome": "invalid", "detail": detail}
        if existing is not None:
            self.db.run("DELETE FROM proposals WHERE id = ?", (existing["id"],))  # its reviews go with it
        f = draft.fields
        # Everyone who has ever been named as this text's author. Authorship of an entry is whatever the
        # repository says, so it cannot be un-said by sending the entry again under another name.
        stated = _address(f["author"])
        if stated:
            authors.add(stated)
        proposal_id = self.db.run(
            "INSERT INTO proposals(repo_id, fp, digest, origin, entry_id, body, type, paths, agents, tags, "
            "supersedes, expires, evidence, source, session, taken_from, author, authors, proposed_by, created, "
            "status, findings, blocked) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, ?)",
            (
                repo["id"],
                fp,
                draft.digest,
                origin,
                draft.entry_id,
                draft.body,
                f["type"],
                json.dumps(f["paths"]),
                json.dumps(f["agents"]),
                json.dumps(f["tags"]),
                json.dumps(f["supersedes"]),
                f["expires"],
                f["evidence"],
                f["source"],
                f["session"],
                f["origin"],
                f["author"],
                json.dumps(sorted(authors)[:50]),
                proposer["id"] if proposer else None,
                now(),
                json.dumps(draft.findings or [], ensure_ascii=True),
                int(draft.blocked),
            ),
        )
        if changed and existing is not None:
            self.log(
                "system",
                "proposal.changed",
                repo=repo["slug"],
                subject=f"#{proposal_id}",
                detail=f"replaces #{existing['id']}: the entry in the repository is no longer what was reviewed",
            )
        return {"fp": fp, "new": True, "outcome": "added", "id": proposal_id}

    def propose(self, repo: dict[str, Any], items: Any, actor: Actor) -> list[dict[str, Any]]:
        """Proposals sent straight to the server from a person's machine or an agent."""
        if not isinstance(items, list) or len(items) > MAX_BATCH:
            raise TeamError(f"send a list of at most {MAX_BATCH} proposals")
        unusable = {"outcome": "invalid", "detail": "the text is missing, empty or too long"}
        drafts: list[tuple[_Draft | None, bool]] = []
        for item in items:
            draft = _draft(item, "direct", actor.user) if isinstance(item, dict) else None
            if draft is not None and not draft.problem:
                _scan(draft)  # outside the transaction: scanning is the slow part
            drafts.append((draft, isinstance(item, dict) and item.get("again") is True))
        results: list[dict[str, Any]] = []
        added = 0
        with self.db.tx():
            for draft, again in drafts:
                if draft is None:
                    results.append(dict(unusable))
                    continue
                active = (
                    self.db.one(
                        "SELECT 1 AS x FROM memories WHERE repo_id = ? AND fp = ? AND active = 1",
                        (repo["id"], draft.fp),
                    )
                    is not None
                )
                made = self._intake(repo, draft, origin="direct", proposer=actor.user, active=active, again=again)
                made.pop("fp", None)
                made.pop("new", None)
                if made["outcome"] == "added":
                    added += 1
                    self.log(actor.label, "proposal.created", repo=repo["slug"], subject=f"#{made['id']}")
                results.append(made)
        if added:
            self._notify(
                "proposal.created",
                repo["slug"],
                f"{added} new memory proposal{'s' if added != 1 else ''} in {repo['slug']} to review.",
                "/#/inbox",
            )
        return results

    @staticmethod
    def _proposals_where(status: str, repo: str) -> tuple[str, list[Any]]:
        """The WHERE clause for a list of proposals: fixed fragments, every value a bound parameter."""
        where, params = ["1 = 1"], []
        if status == "decided":
            where.append("p.status != 'open'")
        elif status != "all":
            where.append("p.status = ?")
            params.append(status)
        if repo:
            where.append("r.slug = ?")
            params.append(repo)
        return " AND ".join(where), params

    def proposals(
        self,
        status: str = "open",
        repo: str = "",
        limit: int = 300,
        before: int = 0,
        *,
        viewer: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Proposals, newest first. `before` is the id of the last one already held: the next page starts
        below it, so a list that people are deciding from never skips or repeats one as it changes. With a
        `viewer`, only proposals for repositories that person may work in."""
        where, params = self._proposals_where(status, repo)
        where += self._only(viewer, "p.repo_id")
        if before:
            where += " AND p.id < ?"
            params.append(before)
        rows = self.db.all(
            "SELECT p.*, r.slug FROM proposals p JOIN repos r ON r.id = p.repo_id WHERE "  # noqa: S608
            + where
            + " ORDER BY p.id DESC LIMIT ?",
            (*params, max(1, min(limit, 1000))),
        )
        return [self._proposal_out(p) for p in rows]

    def count_proposals(self, status: str = "open", repo: str = "", *, viewer: dict[str, Any] | None = None) -> int:
        """How many proposals a list holds in all, whatever part of it has been fetched. Never more than
        `viewer` may see."""
        where, params = self._proposals_where(status, repo)
        where += self._only(viewer, "p.repo_id")
        found = self.db.one(
            "SELECT COUNT(*) AS n FROM proposals p JOIN repos r ON r.id = p.repo_id WHERE " + where,  # noqa: S608
            params,
        )
        return int(found["n"]) if found else 0

    def proposal(self, proposal_id: int) -> dict[str, Any]:
        found = self.db.one(
            "SELECT p.*, r.slug FROM proposals p JOIN repos r ON r.id = p.repo_id WHERE p.id = ?", (proposal_id,)
        )
        if found is None:
            raise TeamError("no such proposal", 404)
        return found

    def proposal_for(self, proposal_id: int, viewer: dict[str, Any] | None) -> dict[str, Any]:
        """A proposal, for someone who may work in its repository. For anyone else it does not exist: the
        answer is the one an id that was never used gets, so ids cannot be probed."""
        found = self.proposal(proposal_id)
        if not reaches(viewer, found["slug"]):
            raise TeamError("no such proposal", 404)
        return found

    def proposal_view(self, proposal_id: int, viewer: dict[str, Any] | None = None) -> dict[str, Any]:
        """One proposal as reviewers see it: its text, findings, reviews and what is still needed."""
        return self._proposal_out(self.proposal_for(proposal_id, viewer))

    def _reviews(self, proposal_id: int) -> list[dict[str, Any]]:
        return self.db.all(
            "SELECT v.verdict, v.comment, v.created, u.id AS user_id, u.email, u.name, u.role, u.disabled, u.repos "
            "FROM reviews v JOIN users u ON u.id = v.user_id WHERE v.proposal_id = ? ORDER BY v.id",
            (proposal_id,),
        )

    def requirements(self, p: dict[str, Any], reviews: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """The approval rules that apply to a proposal, and how far each is from being met. With no rule,
        one reviewer who is not the proposer must approve.

        A rule for a directory covers everything an agent working there would be told: memory scoped to
        that directory or to something that contains or overlaps it, and memory with no scope at all. Were
        it only memory scoped under the directory, proposing with a wider scope would step around the rule."""
        paths = [g for g in _loads(p["paths"], []) if isinstance(g, str)]
        rules = []
        for rule in self.db.all("SELECT * FROM rules ORDER BY id"):
            if not fnmatch.fnmatchcase(p["slug"], rule["repo"]):
                continue
            if rule["path"] and not _reaches(paths, rule["path"]):
                continue
            rules.append(rule)
        if not rules:
            rules = [
                {"id": 0, "repo": "*", "path": "", "reviewers": "[]", "min_approvals": 1, "allow_self": 0, "note": ""}
            ]
        proposers = self._proposers(p)
        out = []
        for rule in rules:
            named = [str(e).casefold() for e in _loads(rule["reviewers"], [])]
            approvals = [
                v["email"]
                for v in reviews
                if v["verdict"] == "approve"
                and not v["disabled"]
                and v["role"] in ("admin", "reviewer")
                and reaches(v, p["slug"])  # an approval counts while its reviewer may work in the repository
                and (not named or v["email"].casefold() in named)
                and (rule["allow_self"] or v["email"].casefold() not in proposers)
            ]
            out.append(
                {
                    "rule": rule["id"],
                    "repo": rule["repo"],
                    "path": rule["path"],
                    "reviewers": named,
                    "needed": rule["min_approvals"],
                    "have": len(approvals),
                    "approved_by": approvals,
                    "allow_self": bool(rule["allow_self"]),
                    "note": rule["note"],
                    "met": len(approvals) >= rule["min_approvals"],
                }
            )
        return out

    def _proposers(self, p: dict[str, Any]) -> set[str]:
        """Addresses that count as this proposal's proposer: the person who sent it, and everyone the
        repository has named as its author."""
        out = {a.casefold() for a in _loads(p["authors"], []) if isinstance(a, str)}
        if p["proposed_by"]:
            user = self.db.one("SELECT email FROM users WHERE id = ?", (p["proposed_by"],))
            if user:
                out.add(str(user["email"]).casefold())
        return out

    def _proposal_out(self, p: dict[str, Any]) -> dict[str, Any]:
        reviews = self._reviews(p["id"])
        supersedes = [x for x in _loads(p["supersedes"], []) if isinstance(x, str)]
        replaces = []
        for entry_id in supersedes:
            found = self.db.one(
                "SELECT body FROM memories WHERE repo_id = ? AND entry_id = ? LIMIT 1", (p["repo_id"], entry_id)
            )
            replaces.append({"id": entry_id, "title": _first_line(found["body"]) if found else ""})
        # Stored text is already in the form it is shown in: see _scan().
        return {
            "id": p["id"],
            "repo": p["slug"],
            "origin": p["origin"],
            "entry_id": p["entry_id"],
            "status": p["status"],
            "type": p["type"],
            "body": p["body"],
            "title": _first_line(p["body"]),
            "paths": _loads(p["paths"], []),
            "agents": _loads(p["agents"], []),
            "tags": _loads(p["tags"], []),
            "expires": p["expires"],
            "replaces": replaces,
            "evidence": p["evidence"],
            "source": p["source"],
            "session": p["session"],
            "taken_from": p["taken_from"],
            "author": p["author"],
            # Only a signed-in person's authorship is known. Otherwise it is what the repository states.
            "author_verified": bool(p["proposed_by"]),
            "created": p["created"],
            "decided": p["decided"],
            "applied": p["applied"],
            "note": p["note"],
            # The repository said it could not carry this decision out; `note` is its reason.
            "skipped": bool(p["note"]) and p["status"] in ("approved", "applied", "rejected"),
            "blocked": bool(p["blocked"]),
            # The repository rejected or retired this text before: approving it brings it back.
            "revived": bool(p["revived"]) if p["status"] != "open" else self._was_dismissed(p["repo_id"], p["fp"]),
            "findings": _loads(p["findings"], []),
            "reviews": [
                {
                    "email": v["email"],
                    "name": v["name"],
                    "verdict": v["verdict"],
                    "comment": v["comment"],
                    "at": v["created"],
                }
                for v in reviews
            ],
            "requirements": self.requirements(p, reviews),
        }

    def review(self, proposal_id: int, user: dict[str, Any], verdict: str, comment: str = "") -> dict[str, Any]:
        """Record a reviewer's verdict and decide the proposal if that settles it."""
        if user["role"] not in ("admin", "reviewer"):
            raise TeamError("only reviewers and administrators can review proposals", 403)
        if verdict not in ("approve", "reject"):
            raise TeamError("the verdict is 'approve' or 'reject'")
        if len(comment) > MAX_REASON:
            raise TeamError(f"a comment is at most {MAX_REASON} characters, so that the repository keeps all of it")
        decided = ""
        with self.db.tx():
            p = self.proposal_for(proposal_id, user)
            if p["status"] != "open":
                raise TeamError(f"this proposal is already {p['status']}", 409)
            if verdict == "approve" and p["blocked"]:
                raise TeamError(
                    "this text was flagged by the scanner, or cannot be shown exactly as written; "
                    "it can only be rejected, or fixed in the repository",
                    409,
                )
            # The proposer's approval counts only towards rules that say so (see requirements()). It is
            # refused when no rule that applies lets it count, and taken when one does: otherwise a rule
            # that names the proposer could never be met.
            mine = verdict == "approve" and str(user["email"]).casefold() in self._proposers(p)
            if mine and not any(r["allow_self"] for r in self.requirements(p, [])):
                raise TeamError("you proposed this memory, so someone else has to approve it", 409)
            self.db.run(
                "INSERT INTO reviews(proposal_id, user_id, verdict, comment, created) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(proposal_id, user_id) DO UPDATE SET verdict = excluded.verdict, "
                "comment = excluded.comment, created = excluded.created",
                (proposal_id, user["id"], verdict, inline(comment, MAX_REASON), now()),
            )
            self.log(
                user["email"],
                f"proposal.{verdict}",
                repo=p["slug"],
                subject=f"#{proposal_id}",
                detail=inline(comment, 300),
            )
            if verdict == "reject":
                decided = "rejected"
            elif all(r["met"] for r in self.requirements(p, self._reviews(proposal_id))):
                decided = "approved"
            if decided:
                # Recorded with the decision: the reviewers were told this text had been dismissed before.
                revived = int(decided == "approved" and self._was_dismissed(p["repo_id"], p["fp"]))
                self.db.run(
                    "UPDATE proposals SET status = ?, decided = ?, revived = ? WHERE id = ?",
                    (decided, now(), revived, proposal_id),
                )
                self.log("system", f"proposal.{decided}", repo=p["slug"], subject=f"#{proposal_id}")
        if decided:
            title = _first_line(p["body"], 80)
            self._notify(
                f"proposal.{decided}",
                p["slug"],
                f'"{title}" was {decided} in {p["slug"]} by {user["email"]}.',
                "/#/inbox",
            )
        return self.proposal_view(proposal_id)

    def reopen(self, proposal_id: int, user: dict[str, Any]) -> dict[str, Any]:
        """Undo a decision that is not in the repository's default branch yet. Reviews are cleared, and the
        repository's next CI run drops the decision from its pull request."""
        if user["role"] != "admin":
            raise TeamError("only an administrator can reopen a decided proposal", 403)
        with self.db.tx():
            p = self.proposal_for(proposal_id, user)
            if p["status"] not in ("approved", "applied", "rejected"):
                raise TeamError(f"this proposal is {p['status']}; only a decision can be reopened", 409)
            if p["origin"] == "inbox" and p["status"] == "rejected" and p["applied"]:
                raise TeamError("the repository has already dropped this entry; propose it again there", 409)
            self.db.run("DELETE FROM reviews WHERE proposal_id = ?", (proposal_id,))
            self.db.run(
                "UPDATE proposals SET status = 'open', decided = '', applied = '', note = '' WHERE id = ?",
                (proposal_id,),
            )
            self.log(user["email"], "proposal.reopened", repo=p["slug"], subject=f"#{proposal_id}")
        return self._proposal_out(self.proposal(proposal_id))

    def edit(self, proposal_id: int, user: dict[str, Any], data: Any) -> dict[str, Any]:
        """Change a proposal that is waiting for review: its text, kind, paths or expiry.

        Only a proposal that was sent to this server can be changed here; one that is an entry in a
        repository's inbox is changed in the repository. A reviewer, an administrator or one of its
        proposers may do it. What comes out is a new proposal, as when an entry changes in a repository:
        scanned again, with no reviews, and with the editor as its author and everyone before as its
        proposers, so that nobody approves alone what they wrote themselves."""
        if not isinstance(data, dict):
            raise TeamError(f"send what to change: {', '.join(EDIT_FIELDS)}")
        unknown = sorted(inline(str(k), 40) for k in data if k not in EDIT_FIELDS)
        if unknown:
            raise TeamError(
                f"unknown field(s) {', '.join(unknown[:5])}; a proposal's {', '.join(EDIT_FIELDS)} can change"
            )
        p = self.proposal_for(proposal_id, user)
        editor = str(user["email"])
        if user["role"] not in ("admin", "reviewer") and editor.casefold() not in self._proposers(p):
            raise TeamError(
                "only a reviewer, an administrator or the person who proposed it can change a proposal", 403
            )
        if p["status"] != "open":
            raise TeamError(f"this proposal is already {p['status']}; only one waiting for review can be changed", 409)
        if p["origin"] != "direct":
            raise TeamError(
                "this proposal is an entry in the repository's inbox, so it is changed there: edit the entry in "
                "the repository, and its next push brings the change here",
                409,
            )
        text, kind = data.get("text", p["body"]), data.get("type", p["type"])
        paths, expires = data.get("paths", _loads(p["paths"], [])), data.get("expires", p["expires"])
        if not isinstance(kind, str) or kind not in TYPES:
            raise TeamError(f"'type' is one of: {', '.join(TYPES)}")
        if not isinstance(paths, list) or len(paths) > 32 or not all(isinstance(g, str) and g.strip() for g in paths):
            raise TeamError("'paths' is a list of at most 32 path patterns such as 'apps/web/**'")
        when = parse_date(expires) if isinstance(expires, str) and expires else None
        if not isinstance(expires, str) or (expires and when is None):
            raise TeamError("'expires' is a date such as 2027-06-30, or empty for no expiry")
        if when is not None and when < today():
            raise TeamError("'expires' is a date that has passed")
        item = {
            "text": text,
            "type": kind,
            "paths": paths,
            "evidence": p["evidence"],
            "source": p["source"],
            "session": p["session"],
            "origin": p["taken_from"],
        }
        draft = _draft(item, "direct", {"email": editor})
        if draft is None:
            raise TeamError("the text is missing, empty or too long")
        if draft.problem:
            raise TeamError(draft.problem)
        f = draft.fields
        f["expires"] = expires
        draft.digest = review_digest({"body": draft.body, **f})
        if (draft.body, f["type"], f["paths"], expires) == (p["body"], p["type"], _loads(p["paths"], []), p["expires"]):
            raise TeamError("nothing was changed", 409)
        _scan(draft)  # outside the transaction: scanning is the slow part
        if draft.blocked:
            raise TeamError(
                f"the scanner flags this text ({', '.join(draft.rules)}), so the proposal was left as it was", 409
            )
        with self.db.tx():
            current = self.proposal(proposal_id)
            if current["status"] != "open" or current["digest"] != p["digest"]:
                raise TeamError("this proposal changed while you were editing it; look at it again", 409)
            if draft.fp != p["fp"]:
                clash = self.db.one(
                    "SELECT id, status FROM proposals WHERE repo_id = ? AND fp = ?", (p["repo_id"], draft.fp)
                )
                if clash is not None:
                    raise TeamError(
                        f"that text is already proposal #{clash['id']} for {p['slug']} ({clash['status']})", 409
                    )
                told = self.db.one(
                    "SELECT 1 AS x FROM memories WHERE repo_id = ? AND fp = ? AND active = 1", (p["repo_id"], draft.fp)
                )
                if told is not None:
                    raise TeamError("agents in that repository are already told this", 409)
            # Everyone who wrote any version of it is one of its proposers from now on.
            authors = sorted(self._proposers(p) | {editor.casefold()})[:50]
            self.db.run("DELETE FROM proposals WHERE id = ?", (proposal_id,))  # its reviews go with it
            new_id = self.db.run(
                "INSERT INTO proposals(repo_id, fp, digest, origin, body, type, paths, expires, evidence, source, "
                "session, taken_from, author, authors, proposed_by, created, status, findings, blocked) "
                "VALUES (?, ?, ?, 'direct', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', ?, 0)",
                (
                    p["repo_id"],
                    draft.fp,
                    draft.digest,
                    draft.body,
                    f["type"],
                    json.dumps(f["paths"]),
                    expires,
                    f["evidence"],
                    f["source"],
                    f["session"],
                    f["origin"],
                    f["author"],
                    json.dumps(authors),
                    user["id"],
                    now(),
                    json.dumps(draft.findings or [], ensure_ascii=True),
                ),
            )
            self.log(editor, "proposal.edited", repo=p["slug"], subject=f"#{new_id}", detail=f"replaces #{proposal_id}")
        return self.proposal_view(new_id)

    def decisions(self, repo: dict[str, Any]) -> list[dict[str, Any]]:
        """Every decision that is not yet in the repository's default branch, with the exact text to write.

        The repository's CI carries all of them out on a fresh checkout each time, so the pull request it
        opens always holds exactly the decisions that are still outstanding: an approval stays in this list
        until a snapshot shows the memory in effect, a rejection until a snapshot shows it recorded.

        An approval is checked against the rules again each time it is handed out. If it no longer meets
        them (an approver was disabled or is no longer a reviewer, or a stricter rule was added) it goes
        back to review instead of to the repository."""
        out = []
        with self.db.tx():
            rows = self.db.all(
                "SELECT p.*, ? AS slug FROM proposals p WHERE p.repo_id = ? AND (p.status IN ('approved', 'applied') "
                "OR (p.status = 'rejected' AND p.applied = '')) ORDER BY p.id LIMIT 5000",
                (repo["slug"], repo["id"]),
            )
            for p in rows:
                reviews = self._reviews(p["id"])
                approvers: list[str] = []
                if p["status"] != "rejected":
                    needs = self.requirements(p, reviews)
                    if not all(r["met"] for r in needs):
                        self.db.run(
                            "UPDATE proposals SET status = 'open', decided = '', applied = '', note = '', revived = 0 "
                            "WHERE id = ?",
                            (p["id"],),
                        )
                        self.log(
                            "system",
                            "proposal.reopened",
                            repo=repo["slug"],
                            subject=f"#{p['id']}",
                            detail="its approvals no longer meet the rules",
                        )
                        continue
                    counted = {email for r in needs for email in r["approved_by"]}
                    approvers = [_person(v["name"], v["email"]) for v in reviews if v["email"] in counted]
                rejection = next((v for v in reviews if v["verdict"] == "reject"), None)
                out.append(
                    {
                        "id": p["id"],
                        "action": "reject" if p["status"] == "rejected" else "approve",
                        "origin": p["origin"],
                        "entry_id": p["entry_id"],
                        "fp": p["fp"],
                        "digest": p["digest"],
                        "body": p["body"],
                        "type": p["type"],
                        "paths": _loads(p["paths"], []),
                        "agents": _loads(p["agents"], []),
                        "tags": _loads(p["tags"], []),
                        "supersedes": _loads(p["supersedes"], []),
                        "expires": p["expires"],
                        "evidence": p["evidence"],
                        "source": p["source"],
                        "session": p["session"],
                        "taken_from": p["taken_from"],
                        "author": p["author"],
                        "approved_by": approvers,
                        "reason": (rejection["comment"] if rejection else ""),
                        "decided_by": (rejection["email"] if rejection else ", ".join(v["email"] for v in reviews)),
                        "decided": p["decided"],
                        "created": p["created"],
                        "revived": bool(p["revived"]),
                    }
                )
        return out

    def mark_applied(self, repo: dict[str, Any], ids: Any, skipped: Any, actor: str) -> int:
        """Record what a repository's CI did with the decisions: which approvals are now in its pull
        request, and which decisions it could not carry out, with its reason."""

        def is_id(value: Any) -> bool:
            return isinstance(value, int) and not isinstance(value, bool) and 0 < value <= MAX_ID

        if not isinstance(ids, list) or len(ids) > 5000 or not all(is_id(i) for i in ids):
            raise TeamError("send a list of proposal ids")
        done = 0
        told: list[tuple[int, str, str]] = []  # (proposal, its first line, the repository's reason)
        with self.db.tx():
            for proposal_id in ids:
                self.db.run("UPDATE proposals SET note = '' WHERE id = ? AND repo_id = ?", (proposal_id, repo["id"]))
                changed = self.db.run(
                    "UPDATE proposals SET applied = ?, status = 'applied' "
                    "WHERE id = ? AND repo_id = ? AND status = 'approved'",
                    (now(), proposal_id, repo["id"]),
                )
                if changed:
                    done += 1
                    self.log(actor, "proposal.applied", repo=repo["slug"], subject=f"#{proposal_id}")
            for item in _records(skipped, 5000):
                proposal_id = item.get("id")
                if not is_id(proposal_id):
                    continue
                reason = _text(item, "reason", 300)
                # A decision the repository skipped is not in its pull request, whatever an earlier run did.
                changed = self.db.run(
                    "UPDATE proposals SET note = ?, applied = CASE status WHEN 'applied' THEN '' ELSE applied END, "
                    "status = CASE status WHEN 'applied' THEN 'approved' ELSE status END "
                    "WHERE id = ? AND repo_id = ? AND (note != ? OR status = 'applied') "
                    "AND status IN ('approved', 'applied', 'rejected')",
                    (reason, proposal_id, repo["id"], reason),
                )
                if changed:
                    self.log(actor, "proposal.skipped", repo=repo["slug"], subject=f"#{proposal_id}", detail=reason)
                    body = self.db.one("SELECT body FROM proposals WHERE id = ?", (proposal_id,))
                    assert isinstance(proposal_id, int)  # is_id() said so
                    told.append((proposal_id, _first_line(body["body"], 80) if body else "", reason))
        for proposal_id, title, reason in told:  # once for each new reason: the same one again changes nothing
            self._notify(
                "proposal.skipped",
                repo["slug"],
                f'{repo["slug"]} could not carry out the decision on "{title}": {reason or "no reason given"}',
                f"/#/inbox/{proposal_id}",
            )
        return done

    # --- Approval rules ---------------------------------------------------------------------------------

    def rules(self, viewer: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """The approval rules. Someone who may only work in some repositories sees the rules that could
        apply there: a rule for a repository they cannot see would name it."""
        rows = self.db.all("SELECT * FROM rules ORDER BY id")
        if "*" not in repos_of(viewer):
            mine = [r["slug"] for r in self.db.all("SELECT slug FROM repos") if reaches(viewer, r["slug"])]
            rows = [r for r in rows if any(fnmatch.fnmatchcase(slug, r["repo"]) for slug in mine)]
        for r in rows:
            r["reviewers"] = _loads(r["reviewers"], [])
            r["allow_self"] = bool(r["allow_self"])
        return rows

    def _rule(self, data: Any) -> tuple[str, str, str, int, int, str]:
        """A rule as it will be stored (repo, path, reviewers, approvals needed, allow_self, note), or a
        TeamError saying what is wrong with it. Adding a rule and changing one go through here."""
        if not isinstance(data, dict):
            raise TeamError("send a rule")
        unknown = sorted(inline(str(k), 40) for k in data if k not in RULE_FIELDS)
        if unknown:
            # A misspelt 'min_approvals' must not quietly become a rule that needs one approval.
            raise TeamError(f"unknown field(s) {', '.join(unknown[:5])}; a rule has: {', '.join(RULE_FIELDS)}")
        repo = data.get("repo", "*")
        path = data.get("path", "")
        reviewers = data.get("reviewers", [])
        needed = data.get("min_approvals", 1)
        if not isinstance(repo, str) or not re.fullmatch(r"[A-Za-z0-9._*/-]{1,200}", repo) or repo.count("*") > 4:
            raise TeamError("'repo' is a repository name or a pattern such as 'acme/*'")
        if isinstance(path, str):
            path = re.sub(r"/\*{0,2}\Z", "", path.strip())  # 'infra/', 'infra/*' and 'infra/**' all mean 'infra'
        if not isinstance(path, str) or (path and (glob_problem(path) or "*" in path or "?" in path)):
            raise TeamError("'path' is a directory such as 'services/payments', or empty for the whole repository")
        if (
            not isinstance(reviewers, list)
            or len(reviewers) > 50
            or not all(isinstance(e, str) and EMAIL.match(e) for e in reviewers)
        ):
            raise TeamError("'reviewers' is a list of email addresses, or empty for any reviewer")
        if isinstance(needed, bool) or not isinstance(needed, int) or not 1 <= needed <= 10:
            raise TeamError("'min_approvals' is a number from 1 to 10")
        if reviewers and needed > len({e.casefold() for e in reviewers}):
            raise TeamError("the rule asks for more approvals than it names reviewers")
        # A rule that names someone who cannot approve can never be met: every proposal under it would wait
        # for ever. Say so now, to the person adding it.
        people = {str(u["email"]).casefold(): u for u in self.db.all("SELECT email, role, disabled, repos FROM users")}
        # The repositories the rule is for: the ones connected now that its pattern matches, and the one it
        # names outright.
        covered = [r["slug"] for r in self.db.all("SELECT slug FROM repos") if fnmatch.fnmatchcase(r["slug"], repo)]
        covered += [repo] if "*" not in repo else []
        for address in sorted({e.casefold() for e in reviewers}):
            person = people.get(address)
            if person is None:
                raise TeamError(f"no one here has the address {address}; add them as a reviewer first")
            if person["disabled"] or person["role"] not in ("admin", "reviewer"):
                state = "is disabled" if person["disabled"] else "is a member, not a reviewer"
                raise TeamError(f"{address} {state}, so their approval could never count")
            # Nor can it count if they may not work in any repository the rule is for.
            if covered and not any(reaches(person, slug) for slug in covered):
                raise TeamError(
                    f"{address} may not work in any repository this rule covers, so their approval could never "
                    "count; give them access to it first"
                )
        note = data.get("note", "")
        return (
            repo,
            path,
            json.dumps(sorted({e.casefold() for e in reviewers})),
            needed,
            int(data.get("allow_self") is True),
            inline(note if isinstance(note, str) else "", 200),
        )

    def add_rule(self, data: Any, actor: str) -> dict[str, Any]:
        rule = self._rule(data)
        rule_id = self.db.run(
            "INSERT INTO rules(repo, path, reviewers, min_approvals, allow_self, note, created) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (*rule, now()),
        )
        self.log(actor, "rule.added", repo=rule[0], subject=f"rule {rule_id}", detail=f"path={rule[1]} min={rule[3]}")
        return next(r for r in self.rules() if r["id"] == rule_id)

    def update_rule(self, rule_id: int, data: Any, actor: str) -> dict[str, Any]:
        """Change a rule in place. What is sent is the whole rule, checked exactly as a new one is; it keeps
        its number. Open proposals are looked at again afterwards, since what they need may have changed."""
        before = self.db.one("SELECT * FROM rules WHERE id = ?", (rule_id,))
        if before is None:
            raise TeamError("no such rule", 404)
        rule = self._rule(data)
        with self.db.tx():
            changed = self.db.run(
                "UPDATE rules SET repo = ?, path = ?, reviewers = ?, min_approvals = ?, allow_self = ?, note = ? "
                "WHERE id = ?",
                (*rule, rule_id),
            )
            if not changed:  # removed by someone else between the look and the change
                raise TeamError("no such rule", 404)
            self.log(
                actor,
                "rule.changed",
                repo=rule[0],
                subject=f"rule {rule_id}",
                detail=inline(
                    f"path={rule[1]} min={rule[3]} self={rule[4]} reviewers={len(json.loads(rule[2]))}; "
                    f"was repo={before['repo']} path={before['path']} min={before['min_approvals']} "
                    f"self={before['allow_self']} reviewers={len(_loads(before['reviewers'], []))}",
                    400,
                ),
            )
        self.settle()  # a proposal that now meets its rules is approved; a stricter rule is met at collection
        return next(r for r in self.rules() if r["id"] == rule_id)

    def remove_rule(self, rule_id: int, actor: str) -> None:
        found = self.db.one("SELECT * FROM rules WHERE id = ?", (rule_id,))
        if found is None or not self.db.run("DELETE FROM rules WHERE id = ?", (rule_id,)):
            raise TeamError("no such rule", 404)
        self.log(
            actor,
            "rule.removed",
            repo=found["repo"],
            subject=f"rule {rule_id}",
            detail=f"path={found['path']} min={found['min_approvals']}",
        )
        self.settle()  # proposals it held back may have all the approvals they need

    def settle(self) -> int:
        """Approve every open proposal whose approvals already meet the rules, and say how many.

        A decision is normally taken when a review arrives. When a rule is removed or someone's role
        changes, a proposal can meet its rules with no review to come: without this it would wait for ever
        with every requirement shown as met."""
        settled: list[dict[str, Any]] = []
        with self.db.tx():
            rows = self.db.all(
                "SELECT p.*, r.slug FROM proposals p JOIN repos r ON r.id = p.repo_id "
                "WHERE p.status = 'open' AND p.blocked = 0 AND EXISTS "
                "(SELECT 1 FROM reviews v WHERE v.proposal_id = p.id AND v.verdict = 'approve') ORDER BY p.id"
            )
            for p in rows:
                if not all(r["met"] for r in self.requirements(p, self._reviews(p["id"]))):
                    continue
                revived = int(self._was_dismissed(p["repo_id"], p["fp"]))
                self.db.run(
                    "UPDATE proposals SET status = 'approved', decided = ?, revived = ? WHERE id = ?",
                    (now(), revived, p["id"]),
                )
                self.log(
                    "system",
                    "proposal.approved",
                    repo=p["slug"],
                    subject=f"#{p['id']}",
                    detail="its approvals now meet the rules",
                )
                settled.append(p)
        for p in settled:
            title = _first_line(p["body"], 80)
            self._notify(
                "proposal.approved",
                p["slug"],
                f'"{title}" was approved in {p["slug"]}: its approvals now meet the rules.',
                "/#/inbox",
            )
        return len(settled)

    # --- Search -----------------------------------------------------------------------------------------

    @staticmethod
    def _search_where(query: str, repo: str) -> tuple[str, list[Any]]:
        words = [w for w in query.split()[:8] if w]
        where, params = ["m.active = 1"], []
        for w in words:
            where.append("(m.body LIKE ? ESCAPE '\\' OR m.type LIKE ? ESCAPE '\\' OR r.slug LIKE ? ESCAPE '\\')")
            params += [_like(w[:80])] * 3
        if repo:
            where.append("r.slug = ?")
            params.append(repo)
        return " AND ".join(where), params

    def search(
        self,
        query: str,
        repo: str = "",
        limit: int = PAGE,
        offset: int = 0,
        *,
        viewer: dict[str, Any] | None = None,
    ) -> list[dict[str, Any]]:
        """Approved memory across every repository `viewer` may work in, in a fixed order. Every word of
        the query must appear. `offset` is how many of the matches the caller already has."""
        where, params = self._search_where(query, repo)
        where += self._only(viewer, "m.repo_id")
        rows = self.db.all(
            "SELECT m.*, r.slug FROM memories m JOIN repos r ON r.id = m.repo_id WHERE "  # noqa: S608
            + where
            + " ORDER BY r.slug, m.type, m.id LIMIT ? OFFSET ?",
            (*params, max(1, min(limit, 500)), max(0, min(offset, MAX_ID))),
        )
        return [_memory_out(m, m["slug"]) for m in rows]

    def count_memories(self, query: str, repo: str = "", *, viewer: dict[str, Any] | None = None) -> int:
        """How many memories a search matches in all, among those `viewer` may see."""
        where, params = self._search_where(query, repo)
        where += self._only(viewer, "m.repo_id")
        found = self.db.one(
            "SELECT COUNT(*) AS n FROM memories m JOIN repos r ON r.id = m.repo_id WHERE " + where,  # noqa: S608
            params,
        )
        return int(found["n"]) if found else 0


def _table(obj: dict[str, Any], key: str) -> dict[str, Any]:
    value = obj.get(key)
    return value if isinstance(value, dict) else {}


def _kind(obj: dict[str, Any]) -> str:
    value = obj.get("type")
    return value if isinstance(value, str) and value in TYPES else "note"


def _beyond(value: Any, limit: int) -> int:
    """How many items of a list in a snapshot lie past a limit, and so are not kept."""
    return max(0, len(value) - limit) if isinstance(value, list) else 0


def _records(value: Any, limit: int) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    return [v for v in value[:limit] if isinstance(v, dict)]


def _loads(text: str, default: Any) -> Any:
    try:
        value = json.loads(text)
    except (ValueError, TypeError, RecursionError):
        return default
    return value if isinstance(value, type(default)) else default


def _memory_out(m: dict[str, Any], slug: str) -> dict[str, Any]:
    # The stored text is already in the form it is shown in: see ingest().
    return {
        "repo": slug,
        "id": m["entry_id"],
        "state": m["state"],
        "active": bool(m["active"]),
        "type": m["type"],
        "body": m["body"],
        "title": _first_line(m["body"]),
        "paths": _loads(m["paths"], []),
        "agents": _loads(m["agents"], []),
        "author": m["author"],
        "source": m["source"],
        "approved_by": m["approved_by"],
        "approved": m["approved"],
        "expires": m["expires"],
    }
