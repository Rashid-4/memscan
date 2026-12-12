"""The repository's side of a memscan Team server.

A repository talks to its Team server in three ways, all started from the repository, never by the server:

  push      CI sends a snapshot of the store and the scan result
  propose   a person or an agent sends proposals, after the same local scan as any other proposal
  apply     CI fetches the reviewers' decisions and carries them out in the working tree

The server never has write access to the repository, and nothing it sends is taken on trust: an approval is
applied only if the text still matches what was reviewed, and it goes through the local scan again.
"""

from __future__ import annotations

import contextlib
import http.client
import json
import os
import re
import stat
import threading
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from .. import __version__, report
from ..config import TeamConfig
from ..detectors.credentials import find_secrets
from ..models import Finding
from ..pipeline import Run
from . import entry as entry_mod
from . import gitutil, view
from .entry import Entry, fingerprint, inline, review_digest, reviewed
from .store import Outcome, Store, StoreError

MAX_RESPONSE = 16 * 1024 * 1024
MAX_REQUEST = 8 * 1024 * 1024  # the server's limit for a snapshot
MAX_FINDINGS = 200
MAX_DECISIONS = 5000
MAX_BATCH = 200  # proposals per request
MAX_GHOSTS = 200  # rejections of text this repository never held, recorded in one run
MAX_REASON = 300  # a reviewer's reason for a rejection: what the server takes and what the decision log keeps
DEADLINE = 120.0  # seconds for one call, however slowly the answer arrives
ENV_TOKEN = "MEMSCAN_TEAM_TOKEN"  # noqa: S105  (the name of an environment variable, not a secret)
ENV_URL = "MEMSCAN_TEAM_URL"
_LOCAL = ("127.0.0.1", "localhost")
_BINARY = getattr(os, "O_BINARY", 0)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect would carry the token to another address


_OPENER = urllib.request.build_opener(_NoRedirect())
# A server on this machine is reached directly: a proxy named in the environment would be handed the token.
_DIRECT = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _read(source: Any, limit: int, deadline: float) -> bytes:
    """Read an answer with a limit on its size and on the time it may take in all. A timeout on each read
    is not enough: a server that sends one byte at a time would never trip it."""
    read = getattr(source, "read1", None) or source.read
    chunks: list[bytes] = []
    size = 0
    while True:
        if time.monotonic() > deadline:
            raise TimeoutError("the answer took too long")
        chunk = read(64 * 1024)
        if not chunk:
            return b"".join(chunks)
        size += len(chunk)
        if size > limit:
            raise ValueError("the answer was too large")
        chunks.append(chunk)


def _within(deadline: float, work: Callable[[], bytes]) -> bytes:
    """The result of `work`, or TimeoutError once the deadline has passed.

    The time allowed for one read does not bound a call: a server that sends its status line and headers
    a byte at a time passes every such check and can hold a CI job for hours. The call runs in a thread
    of its own, and is given up on when its time is over, whatever it is waiting for."""
    outcome: list[tuple[bool, Any]] = []

    def run() -> None:
        try:
            outcome.append((True, work()))
        except BaseException as e:  # handed to the caller below, whatever it is
            outcome.append((False, e))

    worker = threading.Thread(target=run, name="memscan-team-call", daemon=True)
    worker.start()
    worker.join(max(0.0, deadline - time.monotonic()) + 0.25)
    if not outcome:
        raise TimeoutError("the answer took too long")
    done, value = outcome[0]
    if done:
        return bytes(value)
    raise value


def credentials_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "memscan" / "team.json"


def _read_credentials() -> dict[str, str]:
    path = credentials_path()
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > 256 * 1024:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return {}
    return (
        {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)} if isinstance(data, dict) else {}
    )


def save_token(url: str, token: str | None) -> None:
    """Remember (or, with None, forget) the sign-in key for a server, in a file only its owner can read."""
    path = credentials_path()
    saved = _read_credentials()
    if token is None:
        saved.pop(url, None)
    else:
        saved[url] = token
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise StoreError(f"{path} is a symlink; refusing to write a sign-in key through it")
    # Created owner-only from the start, never widened and then narrowed, and moved into place whole.
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with contextlib.suppress(OSError):
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write((json.dumps(saved, indent=2, sort_keys=True) + "\n").encode())
        os.replace(tmp, path)
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink()


def load_saved(url: str) -> str:
    """The key `memscan team login` saved for exactly this address, or ''."""
    return _read_credentials().get(url, "")


def load_token(url: str) -> tuple[str, str]:
    """(token, where it came from) for a server: $MEMSCAN_TEAM_TOKEN (CI), else the key saved by
    `memscan team login`. A saved key is only ever sent to the address it was saved for."""
    from_env = os.environ.get(ENV_TOKEN, "").strip()
    if from_env:
        return from_env, f"${ENV_TOKEN}"
    saved = _read_credentials().get(url, "")
    return saved, ("the key saved by 'memscan team login'" if saved else "")


def check_pin(url: str) -> None:
    """The server address is read from a file a pull request can change, and a token is sent to it. Where
    $MEMSCAN_TEAM_URL is set (the CI workflow sets it), any other address is refused."""
    expected = os.environ.get(ENV_URL, "").strip().rstrip("/")
    if expected and expected != url:
        raise StoreError(
            f"[team] url is {url}, but this environment only allows {inline(expected, 200)} (${ENV_URL}); "
            "refusing to send a token there"
        )


@dataclass
class Client:
    url: str
    repo: str
    token: str = field(repr=False)

    @classmethod
    def from_config(cls, team: TeamConfig) -> Client:
        if not team.url or not team.repo:
            raise StoreError("this repository is not connected to a Team server; run 'memscan team init'")
        check_pin(team.url)
        token, source = load_token(team.url)
        if not token:
            raise StoreError(f"no token for {team.url}: set ${ENV_TOKEN}, or run 'memscan team login'")
        if source.startswith("$") and not os.environ.get(ENV_URL, "").strip():
            # A key saved by `login` belongs to one address. A token in the environment belongs to whatever
            # address the working tree names, unless the environment also says which one it is for.
            raise StoreError(
                f"${ENV_TOKEN} is set but ${ENV_URL} is not. Set ${ENV_URL} to the server this token is for, "
                "so that a changed .memscan.toml cannot send the token somewhere else"
            )
        return cls(team.url, team.repo, token)

    def call(self, method: str, path: str, body: Any = None) -> dict[str, Any]:
        """One API call. Errors come back as a StoreError carrying the server's own explanation."""
        parts = urlsplit(self.url)
        if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in _LOCAL):
            raise StoreError("the Team server address must be https")
        data = json.dumps(body, ensure_ascii=True).encode() if body is not None else None
        if data is not None and len(data) > MAX_REQUEST:
            raise StoreError(
                f"the request is {len(data) // (1024 * 1024)} MB, more than a Team server accepts "
                f"({MAX_REQUEST // (1024 * 1024)} MB); retire memory that is no longer needed"
            )
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/json",
            "User-Agent": f"memscan/{__version__}",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.url + path, data=data, headers=headers, method=method)  # noqa: S310
        opener = _DIRECT if parts.hostname in _LOCAL else _OPENER
        deadline = time.monotonic() + DEADLINE
        try:
            raw = _within(deadline, lambda: self._exchange(opener, request, deadline))
        except urllib.error.HTTPError as e:
            message = ""
            with contextlib.suppress(OSError, ValueError, AttributeError, RecursionError, http.client.HTTPException):
                message = json.loads(_read(e, 64 * 1024, deadline)).get("error", "")
            with contextlib.suppress(OSError):
                e.close()  # the refusal has been read: its connection is closed here, not left to the collector
            if 300 <= e.code < 400:
                message = "it answered with a redirect; check the address in [team] url"
            detail = inline(str(message), 300) or f"HTTP {e.code}"
            raise StoreError(f"the Team server refused: {detail}") from None
        except http.client.HTTPException:
            # What came back was not HTTP. Its bytes are not repeated: they would go straight to a terminal.
            raise StoreError(f"{self.url} did not answer like a Team server; is the address right?") from None
        except (urllib.error.URLError, OSError, ValueError) as e:
            why = inline(str(getattr(e, "reason", e)), 200)
            raise StoreError(f"could not reach the Team server at {self.url}: {why}") from None
        try:
            answer = json.loads(raw)
        except (ValueError, RecursionError):
            raise StoreError("the Team server's answer was not JSON; is the address right?") from None
        if not isinstance(answer, dict) or answer.get("ok") is not True:
            raise StoreError("the Team server's answer was not understood")
        return answer

    @staticmethod
    def _exchange(opener: urllib.request.OpenerDirector, request: urllib.request.Request, deadline: float) -> bytes:
        with opener.open(request, timeout=30) as response:
            return _read(response, MAX_RESPONSE, deadline)

    def repo_path(self, tail: str) -> str:
        return f"/api/v1/repos/{quote(self.repo, safe='/')}/{tail}"


# --- push -----------------------------------------------------------------------------------------------


# How each CI system says which branch it is building. A CI job usually has a detached HEAD, so git cannot
# say; the CI's own word is the only one there is. Jenkins' names are plain enough to be someone's own
# variables, so they are only read where Jenkins says it is running.
_CI_BRANCH = (
    "GITHUB_HEAD_REF",  # GitHub Actions, on a pull request: the branch it comes from
    "GITHUB_REF_NAME",  # GitHub Actions
    "CI_COMMIT_BRANCH",  # GitLab CI, on a branch
    "CI_COMMIT_REF_NAME",  # GitLab CI, otherwise: a tag, or a merge request's branch
    "CIRCLE_BRANCH",  # CircleCI
    "BITBUCKET_BRANCH",  # Bitbucket Pipelines
    "BUILDKITE_BRANCH",  # Buildkite
    "BUILD_SOURCEBRANCH",  # Azure Pipelines: 'refs/heads/main'
)
_JENKINS_BRANCH = ("BRANCH_NAME", "GIT_BRANCH")  # multibranch ('PR-12' for a change); git plugin ('origin/main')
# Set, and not to one of the values beside it, when the job is building a pull or merge request.
_CI_CHANGE = (
    ("GITHUB_HEAD_REF", ("",)),
    ("CI_MERGE_REQUEST_IID", ("",)),  # GitLab CI
    ("CIRCLE_PULL_REQUEST", ("",)),  # CircleCI
    ("BITBUCKET_PR_ID", ("",)),  # Bitbucket Pipelines
    ("BUILDKITE_PULL_REQUEST", ("", "false")),  # Buildkite
    ("SYSTEM_PULLREQUEST_PULLREQUESTID", ("",)),  # Azure Pipelines
)


def _jenkins() -> bool:
    return bool(os.environ.get("JENKINS_URL") or os.environ.get("JENKINS_HOME"))


def building_a_change() -> bool:
    """True if the CI says this job is for a pull or merge request, whatever its branch is called."""
    if os.environ.get("GITHUB_EVENT_NAME", "").startswith("pull_request"):
        return True
    if os.environ.get("CI_PIPELINE_SOURCE", "") == "merge_request_event":
        return True
    if _jenkins() and os.environ.get("CHANGE_ID", "").strip():
        return True
    return any(os.environ.get(name, "").strip().lower() not in ignore for name, ignore in _CI_CHANGE)


def current_branch(root: Path) -> str:
    """The branch being built: CI's own account of it, else what git says. Empty if neither knows."""
    branch = ""
    for name in (*_CI_BRANCH, *(_JENKINS_BRANCH if _jenkins() else ())):
        branch = os.environ.get(name, "").strip()
        if branch:
            # Azure gives the whole ref; anything but a branch (a tag, a pull request) stays as it is,
            # so it can never be taken for the default branch.
            branch = branch.removeprefix("refs/heads/") if name == "BUILD_SOURCEBRANCH" else branch
            branch = branch.removeprefix("origin/") if name == "GIT_BRANCH" else branch
            break
    if not branch:
        with contextlib.suppress(gitutil.GitError):
            branch = gitutil.run(["rev-parse", "--abbrev-ref", "HEAD"], root).decode("utf-8", "replace").strip()
    return "" if branch == "HEAD" else branch[:200]


def detached(root: Path) -> bool:
    """True if this is a git checkout that is on no branch: a commit checked out by itself."""
    try:
        return gitutil.run(["rev-parse", "--abbrev-ref", "HEAD"], root).decode("utf-8", "replace").strip() == "HEAD"
    except gitutil.GitError:
        return False


def _commit(root: Path) -> str:
    commit = os.environ.get("GITHUB_SHA", "")
    if not commit:
        with contextlib.suppress(gitutil.GitError):
            commit = gitutil.run(["rev-parse", "HEAD"], root).decode("ascii", "replace").strip()
    return commit[:64]


def _memory(e: Entry, active: bool) -> dict[str, Any]:
    return {
        "id": e.id,
        "state": e.state,
        "active": active,
        "type": e.type,
        "body": e.body,
        "paths": list(e.paths),
        "agents": list(e.agents),
        "author": e.author,
        "source": e.source,
        "approved_by": e.approved_by,
        "approved": e.approved,
        "expires": e.expires,
        "created": e.created,
    }


def _sendable(e: Entry) -> bool:
    """An entry that holds a detected credential, in its text or in any other field, never leaves the
    machine in a snapshot. It is already reported as a finding, and the snapshot must not be the thing that
    copies a secret to another system. This does not depend on the repository's block-on setting."""
    return not e.problems and not find_secrets(entry_mod.dump(e))


def snapshot(store: Store, run: Run, findings: list[Finding], failing: bool) -> dict[str, Any]:
    """What a repository tells its Team server: the memory in effect, what is waiting for review, which
    texts were rejected here, and the result of the scan."""
    in_effect = {id(e) for e in store.renderable()}
    health = view.health_report(store)
    return {
        "version": 1,
        "memscan": __version__,
        "commit": _commit(store.root),
        "branch": current_branch(store.root),
        "gate": {
            "failed": failing,
            "summary": report.summary_counts(findings),
            "findings": [
                {
                    "rule_id": f.rule.id,
                    "severity": f.severity.label,
                    "path": f.path,
                    "line": f.line,
                    "message": inline(f.message, 400),
                }
                for f in findings[:MAX_FINDINGS]
            ],
        },
        "health": {"score": health.score, "grade": health.grade},
        "memories": [_memory(e, id(e) in in_effect) for e in (*store.approved, *store.shared) if _sendable(e)],
        "inbox": [
            {
                "id": e.id,
                "type": e.type,
                "body": e.body,
                "paths": list(e.paths),
                "agents": list(e.agents),
                "tags": list(e.tags),
                "supersedes": list(e.supersedes),
                "expires": e.expires,
                "author": e.author,
                "source": e.source,
                "session": e.session,
                "origin": e.origin,
                "evidence": e.evidence,
                "created": e.created,
            }
            for e in store.inbox
            if _sendable(e)
        ],
        # Fingerprints only: enough for the server to see that a rejection has reached the repository.
        "dismissed": sorted(store.dismissed)[:MAX_DECISIONS],
        "inventory": {
            "files": [{"path": f.display, "kind": f.kind} for f in run.files[:5000]],
            "mcp_servers": [{"name": s.name, "launch": s.launch, "path": s.path} for s in run.servers[:500]],
        },
    }


# --- propose --------------------------------------------------------------------------------------------


def proposal(outcome: Outcome) -> dict[str, Any] | None:
    """The request item for a proposal that passed this repository's own checks, or None."""
    e = outcome.entry
    if outcome.status != "added" or e is None or find_secrets(entry_mod.dump(e)):
        return None  # a credential stays here, whatever this repository's block-on setting allows
    return {
        "text": e.body,
        "author": e.author,
        "type": e.type,
        "paths": list(e.paths),
        "evidence": e.evidence,
        "source": e.source,
        "session": e.session,
        "origin": e.origin,
    }


def send_proposals(client: Client, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Send proposals in batches. Returns the server's verdict on each, in order."""
    results: list[dict[str, Any]] = []
    for start in range(0, len(items), MAX_BATCH):
        batch = items[start : start + MAX_BATCH]
        answer = client.call("POST", client.repo_path("proposals"), {"proposals": batch}).get("results")
        if not isinstance(answer, list) or len(answer) != len(batch):
            raise StoreError("the Team server's answer was not understood")
        results += [r if isinstance(r, dict) else {} for r in answer]
    return results


# --- apply ----------------------------------------------------------------------------------------------

_WHEN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_DIGEST = re.compile(r"[0-9a-f]{64}\Z")
_ADDRESS = r"[^<>;,\s@]{1,64}@[^<>;,\s@]{1,190}"
_PERSON = re.compile(rf"(?:[^<>;,\s][^<>;,]{{0,78}} )?<{_ADDRESS}>\Z|{_ADDRESS}\Z")


@dataclass
class Applied:
    done: list[int] = field(default_factory=list)  # decisions that are carried out in this working tree
    skipped: list[dict[str, Any]] = field(default_factory=list)  # {'id', 'reason'}: could not be carried out
    lines: list[str] = field(default_factory=list)  # what happened, for the terminal
    changed: int = 0
    ghosts: int = 0  # rejections recorded for text this repository never held


class _Skip(Exception):
    pass


def _text(d: dict[str, Any], key: str) -> str:
    value = d.get(key, "")
    return value if isinstance(value, str) else ""


def _list(d: dict[str, Any], key: str) -> list[Any]:
    value = d.get(key)
    return value if isinstance(value, list) else []


def _strings(d: dict[str, Any], key: str) -> list[str]:
    return [v for v in _list(d, key)[:32] if isinstance(v, str)]


def _people(names: list[Any]) -> str:
    """'Name <address>; ...' from names a server sent, keeping only ones that look like a person. The
    result is written into an entry and a log, so it is one line and cannot hold a second identity."""
    people = [inline(n, 120) for n in names[:10] if isinstance(n, str)]
    return "; ".join(p for p in people if _PERSON.match(p))[:280]


def _when(d: dict[str, Any], key: str) -> str | None:
    """The time the server gives for something, if it is a plain UTC timestamp. Using the server's times
    rather than now means that carrying the same decisions out again writes the same bytes again."""
    value = _text(d, key)
    return value if _WHEN.match(value) else None


def _apply_one(store: Store, d: dict[str, Any], out: Applied, dry_run: bool) -> str | None:
    """Carry out one decision. Returns what was done, or None if there was nothing left to do."""
    action, body, fp = d.get("action"), _text(d, "body"), _text(d, "fp")
    if action not in ("approve", "reject"):
        raise _Skip("this version of memscan does not know that kind of decision")
    at = _when(d, "decided")
    known = store.by_fingerprint().get(fp)
    approved_here = store.in_effect_twin(fp)
    from_inbox = d.get("origin") == "inbox"
    if from_inbox:
        # The reviewers saw an entry in this repository's inbox. Only that entry is affected.
        entry = next((e for e in store.inbox if e.id == _text(d, "entry_id")), None)
        if entry is not None and entry.fingerprint != fp:
            raise _Skip("the text changed after it was reviewed")
        if entry is None:
            if action == "reject" or approved_here is not None:
                return None
            raise _Skip("it is no longer in the inbox")
    else:
        if not body.strip() or fingerprint(body) != fp:
            raise _Skip("the decision does not match its text")
        entry = known if known is not None and known.state == "proposed" else None

    if action == "reject":
        if approved_here is not None:
            # Approval is recorded per text, so a rejection here would take this repository's own approval
            # away, even when what is being rejected is a stray copy in the inbox.
            raise _Skip("this text is approved in the repository; retire it there if it should go")
        by = _people(re.split(r"[,;]", _text(d, "decided_by"))) or "memscan Team"
        reason = inline(_text(d, "reason"), MAX_REASON)
        if entry is not None:
            if not dry_run:
                store.reject(entry, reason, by=by, at=at)
            return "rejected"
        if fp in store.dismissed:
            return None
        if out.ghosts >= MAX_GHOSTS:
            raise _Skip(f"more than {MAX_GHOSTS} rejections in one run; the rest are recorded next time")
        out.ghosts += 1
        if not dry_run:
            store.dismiss(body, reason, by=by, at=at)
        return "rejected"

    if approved_here is not None:
        return None  # this text is already approved here
    by = _people(_list(d, "approved_by"))
    if not by:
        raise _Skip("the decision does not say who approved it")
    digest = _text(d, "digest")
    if not _DIGEST.match(digest):
        raise _Skip("the server did not say exactly what was reviewed; upgrade it")
    if fp in store.dismissed and d.get("revived") is not True:
        raise _Skip("this text was rejected or retired in the repository, and the reviewers were not told")
    if entry is not None:
        # Exactly what was reviewed, or nothing: the text to the letter, its scope, what it replaces, who
        # wrote it. The fingerprint alone would let a look-alike, or a wider scope, ride on the approval.
        if review_digest(reviewed(entry)) != digest:
            raise _Skip(
                "the entry in the repository is not exactly what was reviewed"
                if from_inbox
                else "a different version of this text is waiting in the repository's inbox"
            )
    else:
        kind, author, paths = _text(d, "type"), _text(d, "author"), _strings(d, "paths")
        source, session, taken_from, evidence = (_text(d, k) for k in ("source", "session", "taken_from", "evidence"))
        expires = _text(d, "expires")  # a proposal edited on the server may have been given an expiry
        sent: dict[str, Any] = {
            "body": body,
            "type": kind,
            "author": author,
            "source": source,
            "session": session,
            "origin": taken_from,
            "evidence": evidence,
            "expires": expires,
            "paths": paths,
        }
        if review_digest(sent) != digest:
            raise _Skip("the decision does not match what was reviewed")
        made = store.propose(
            body,
            type=kind or "note",
            paths=tuple(paths),
            evidence=evidence,
            source=source,
            session=session,
            origin=taken_from,
            expires=expires,
            author=author or "unknown",
            created=_text(d, "created")[:10],
            again=True,
            dry_run=dry_run,
        )
        if made.status == "blocked":
            rules = sorted({f"{f.rule.id} {f.rule.name}" for f in store.blocking(made.findings)})
            raise _Skip("this repository's scanner blocks it (" + ", ".join(rules) + ")")
        if made.status != "added" or made.entry is None:
            raise _Skip(made.detail or made.status)
        entry = made.entry
        if not dry_run:
            try:
                replaced = store.approve(entry, by=by, at=at)
            except StoreError:
                store.discard(entry)  # leave no trace of text this repository would not approve
                raise
            return "approved" + (f", retiring {', '.join(x.id for x in replaced)}" if replaced else "")
    if dry_run:
        blocking = store.blocking(store.findings_for(entry))
        if blocking:
            raise _Skip(f"this repository's scanner blocks it ({blocking[0].rule.id} {blocking[0].rule.name})")
        return "approved"
    replaced = store.approve(entry, by=by, at=at)
    return "approved" + (f", retiring {', '.join(x.id for x in replaced)}" if replaced else "")


def apply(store: Store, decisions: Any, *, dry_run: bool = False) -> Applied:
    """Carry out a Team server's decisions in the working tree.

    Nothing the server sends is taken on trust:
      - An approval applies only to exactly what was reviewed. An entry in this repository's inbox must
        match the digest the server recorded for it: its text to the letter, its scope, what it replaces
        and where it came from.
      - Approvals go through this repository's scan (with the approvers' names in the entry) and its
        second-reviewer rule again, so a server cannot push through what the repository would refuse.
      - A rejection never takes away an approval this repository holds.
      - Text the repository rejected or retired comes back only if the reviewers were told so.
    The times written are the server's, so running it twice writes the same bytes twice."""
    if not isinstance(decisions, list):
        raise StoreError("the Team server's answer was not understood")
    out = Applied()
    for d in decisions[:MAX_DECISIONS]:
        if not isinstance(d, dict) or not isinstance(d.get("id"), int) or isinstance(d.get("id"), bool):
            continue
        ident = d["id"]
        label = f"#{ident} {inline(_text(d, 'body').split(chr(10), 1)[0], 80)}"
        try:
            did = _apply_one(store, d, out, dry_run)
        except (_Skip, StoreError) as e:
            why = inline(str(e), 300)
            out.skipped.append({"id": ident, "reason": why})
            out.lines.append(f"  skipped   {label}: {why}")
            continue
        out.done.append(ident)
        if did:
            out.changed += 1
            who = f"  (by {_people(_list(d, 'approved_by'))})" if did.startswith("approved") else ""
            out.lines.append(f"  {did:<9} {label}{who}")
    return out
