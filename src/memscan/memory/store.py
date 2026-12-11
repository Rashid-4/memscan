"""The memory store on disk: loading entries, proposing, approving, rejecting and the decision log.

Everything an agent or a stranger's pull request can influence is treated as hostile. The store's
directories and the files in them are never read or written through a symlink, files are size-capped,
proposals are scanned before they are written, and an entry reaches agents only when the decision log holds
an approval for that exact text. Someone who can edit both an entry and the log can still forge an approval,
which is why the store belongs under branch protection; what this code guarantees is that nothing gets
there by accident, by an agent writing a file, or by an edit after approval.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import getpass
import hashlib
import json
import os
import re
import stat
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..config import MemoryConfig
from ..discovery import atomic_write
from ..engine import scan_files
from ..models import AgentFile, Finding
from ..textutil import visible
from . import entry as entry_mod
from .entry import MAX_BODY, MAX_FILE_BYTES, Entry, Problem, fingerprint, normalize_body, today
from .gitutil import git_exe

STORE_DIR = ".memory"
ENTRIES, INBOX, SHARED = "entries", "inbox", "shared"
DECISIONS = "decisions.log"
MAX_ENTRIES = 5000  # per directory
MAX_INBOX = 500  # an agent in a loop must not be able to flood review
MAX_LOG_BYTES = 8 * 1024 * 1024
MAX_RECORD = 16 * 1024  # more than one decision record can ever take
MAX_DEPTH = 4
MAX_DECISIONS = 200_000
DISMISSED = ("rejected", "retired", "superseded")
APPROVING = ("approved", "renewed")
LOCK = "sources.lock"
LOCK_VERSION = 1
_DECISION_KEYS = ("at", "by", "decision", "fp", "id", "reason", "source")
_BINARY = getattr(os, "O_BINARY", 0)  # Windows: never translate line endings in entry files or the log

_README = """# Agent memory

This directory is the reviewed memory for the coding agents used in this repository.
It is managed by memscan (https://github.com/Rashid-4/memscan).

- `entries/` holds approved memories. `memscan sync` writes them into each agent's own files.
- `inbox/` holds proposals waiting for review. Agents do not load them.
- `shared/` holds memories pinned from other repositories.
- `decisions.log` records who approved, rejected or retired each memory.

Propose a memory with `memscan add`, review with `memscan review`, then run `memscan sync`.
"""


class StoreError(Exception):
    """A problem the user can fix: reported as one line, exit code 2."""


@dataclass
class Outcome:
    """What happened to a proposal."""

    status: str  # added | duplicate | dismissed | blocked | invalid
    entry: Entry | None = None
    detail: str = ""
    findings: list[Finding] = field(default_factory=list)


def find_root(start: Path | None = None) -> Path | None:
    """The memory store that governs a directory: the nearest one at or above it, looking no further up
    than the top of the git repository it is in. A `.memory` that is a symlink is never a store."""
    here = Path(os.path.abspath(start or Path.cwd()))
    for candidate in (here, *list(here.parents)[:40]):
        if _is_real_dir(candidate / STORE_DIR):
            return candidate
        if os.path.lexists(candidate / ".git"):
            return None
    return None


def _one_line(value: str, limit: int = 120) -> str:
    return visible(" ".join(value.split()), limit)


def _git_config(root: Path, key: str) -> str:
    git = git_exe()
    if git is None:
        return ""
    try:
        done = subprocess.run(  # noqa: S603
            [git, "config", "--get", key],
            cwd=root,
            capture_output=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return done.stdout.decode("utf-8", "replace").strip() if done.returncode == 0 else ""


def identity(root: Path) -> str:
    """Who is acting: $MEMSCAN_AUTHOR, else git's user.name and user.email, else the login name."""
    env = os.environ.get("MEMSCAN_AUTHOR", "").strip()
    if env:
        return _one_line(env)
    name, email = _git_config(root, "user.name"), _git_config(root, "user.email")
    if name and email:
        return _one_line(f"{name} <{email}>")
    if name or email:
        return _one_line(name or email)
    with contextlib.suppress(Exception):
        return _one_line(getpass.getuser())
    return "unknown"


_EMAIL = re.compile(r"<([^<>\s]+@[^<>\s]+)>")


_BARE_ADDRESS = re.compile(r"[^<>\s@;,]+@[^<>\s@;,]+\Z")


def _address(who: str) -> str:
    """The email address in 'Name <address>' or in a bare 'address', else ''."""
    found = _EMAIL.search(who)
    if found:
        return found.group(1).casefold()
    return who.strip().casefold() if _BARE_ADDRESS.match(who.strip()) else ""


def same_person(a: str, b: str) -> bool:
    """Do two identities name one person? By address when both have one, whichever way it is written;
    otherwise by name, so 'Ada Lovelace' and 'Ada Lovelace <ada@example.com>' are the same person."""
    ea, eb = _address(a), _address(b)
    if ea and eb:
        return ea == eb

    def name(who: str) -> str:
        return " ".join(_EMAIL.sub("", who).split()).casefold()

    return name(a) == name(b) and bool(name(a))


def scan_text(text: str, display: str) -> list[Finding]:
    """Run the scanner over one entry's text, exactly as `memscan scan` would."""
    return scan_files([AgentFile(path=Path(display), display=display, kind="memory", text=text)]).findings


def _is_real_dir(path: Path) -> bool:
    try:
        return stat.S_ISDIR(path.lstat().st_mode)
    except OSError:
        return False


def read_small_file(path: Path, limit: int) -> bytes | None:
    """A regular file's bytes, or None if it is missing, a symlink, not a regular file or over the limit.
    Used for the log, the manifest and the lock, which a hostile tree could replace with a link or a FIFO."""
    try:
        st = path.lstat()
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        with open(path, "rb") as fh:
            return fh.read(limit + 1)[:limit]
    except OSError:
        return None


def shared_listing(directory: Path) -> tuple[dict[str, bytes], list[str]]:
    """(the entry files of one shared source by name, everything else found there).

    This is the one definition of what a shared source holds. The loader, the digest and the verifier all
    use it, so a file cannot be read as memory without also being covered by the lock."""
    files: dict[str, bytes] = {}
    extras: list[str] = []
    try:
        with os.scandir(directory) as it:
            listing = sorted(it, key=lambda d: d.name)
    except OSError:
        return files, extras
    for item in listing:
        ok = (
            not item.is_symlink()
            and item.is_file(follow_symlinks=False)
            and item.name.endswith(".md")
            and not item.name.startswith(".")
        )
        data = read_small_file(Path(item.path), MAX_FILE_BYTES) if ok and len(files) < MAX_ENTRIES else None
        if data is None:
            extras.append(item.name)
        else:
            files[item.name] = data
    return files, extras


def shared_digest(files: dict[str, bytes]) -> str:
    h = hashlib.sha256()
    for name in sorted(files):
        h.update(name.encode("utf-8", "surrogatepass") + b"\0")
        h.update(files[name].replace(b"\r\n", b"\n") + b"\0")
    return h.hexdigest()


def read_lock(store_dir: Path) -> dict[str, Any]:
    raw = read_small_file(store_dir / LOCK, 1024 * 1024)
    try:
        data = json.loads(raw.decode("utf-8")) if raw is not None else None
    except (ValueError, RecursionError):
        return {}
    if not isinstance(data, dict) or data.get("version") != LOCK_VERSION:
        return {}
    sources = data.get("sources")
    return sources if isinstance(sources, dict) else {}


def parse_decisions(raw: bytes) -> list[dict[str, str]]:
    """Records of a decision log, oldest first. They are untrusted text: each is reduced to the known keys,
    as single-line strings with nothing invisible in them."""
    out: list[dict[str, str]] = []
    for line in raw.decode("utf-8", "replace").splitlines()[:MAX_DECISIONS]:
        if not line.startswith("{"):
            continue  # a union merge can leave a conflict marker; ignore anything that is not a record
        try:
            rec = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if isinstance(rec, dict):
            values = ((k, rec.get(k)) for k in _DECISION_KEYS)
            out.append({k: _one_line(v, 300) if isinstance(v, str) else "" for k, v in values})
    return out


def approvals_in(records: list[dict[str, str]]) -> dict[str, str]:
    """fingerprint -> id for every text whose latest decision approves it."""
    latest = {rec["fp"]: rec for rec in records if rec["fp"]}
    return {fp: rec["id"] for fp, rec in latest.items() if rec["decision"] in APPROVING}


def _now() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    when = dt.datetime.fromtimestamp(int(epoch), dt.UTC) if epoch.isdigit() else dt.datetime.now(dt.UTC)
    return when.replace(microsecond=0).isoformat().replace("+00:00", "Z")


class Store:
    def __init__(self, root: Path, settings: MemoryConfig | None = None):
        self.root = Path(os.path.abspath(root))
        self.dir = self.root / STORE_DIR
        self.settings = settings or MemoryConfig()
        self.approved: list[Entry] = []
        self.inbox: list[Entry] = []
        self.shared: list[Entry] = []
        self.warnings: list[str] = []
        # Things wrong with the store's own structure, as (path, message): a linked directory, a stray file
        # among shared memory. The scan reports each one; nothing they point at is read.
        self.problems: list[tuple[str, str]] = []
        self.dismissed: dict[str, dict[str, Any]] = {}  # fingerprint -> the decision that dismissed it
        self.log_unreadable = False  # the decision log exists but could not be read: no approval is known
        self.approvals: dict[str, str] = {}  # fingerprint -> id, where the latest decision approves that text
        self.shared_ok: set[str] = set()  # shared sources whose files match the lock
        self._me: str | None = None
        self._by_fp: dict[str, Entry] | None = None
        self.load()

    # --- Setup and loading ----------------------------------------------------------------------------

    @staticmethod
    def create(root: Path) -> list[str]:
        """Create the store's directories and housekeeping files. Returns what was written."""
        base = Path(os.path.abspath(root)) / STORE_DIR
        for part in (base, base / ENTRIES, base / INBOX):
            if os.path.lexists(part) and not _is_real_dir(part):
                where = part.relative_to(base.parent).as_posix()
                raise StoreError(f"{where} exists and is not a directory; refusing to create a store through it")
        made: list[str] = []
        for sub in (ENTRIES, INBOX):
            (base / sub).mkdir(parents=True, exist_ok=True)
        for name, content in (
            ("README.md", _README),
            # Two branches that each record a decision append different lines; union keeps both.
            (".gitattributes", f"{DECISIONS} merge=union\n"),
            (f"{INBOX}/.gitkeep", ""),
            (f"{ENTRIES}/.gitkeep", ""),
        ):
            target = base / name
            if not os.path.lexists(target):
                atomic_write(target, content)
                made.append(f"{STORE_DIR}/{name}")
        return made

    @property
    def exists(self) -> bool:
        return _is_real_dir(self.dir)

    @property
    def me(self) -> str:
        if self._me is None:
            self._me = identity(self.root)
        return self._me

    def load(self) -> None:
        self.warnings = []
        self.problems = []
        self._by_fp = None
        self.approved = self._read_dir(ENTRIES, "approved")
        self.inbox = self._read_dir(INBOX, "proposed")
        self.shared = self._read_shared()
        seen: dict[str, Entry] = {}
        for e in (*self.shared, *self.approved, *self.inbox):
            if not e.id:
                continue
            other = seen.get(e.id)
            if other is None:
                seen[e.id] = e
            else:
                e.problems.append(Problem(1, f"the id '{e.id}' is already used by {other.rel}"))
        self._read_decisions()

    def _usable(self, sub: str) -> bool:
        """True if .memory/<sub> is a real directory. A link there would let the store read, write and
        delete somewhere else, so it is reported and left alone."""
        path = self.dir / sub
        if not os.path.lexists(path):
            return False
        if _is_real_dir(path):
            return True
        self.problems.append((f"{STORE_DIR}/{sub}", "is a symlink or a file, not a directory; nothing in it is used"))
        return False

    def _read_dir(self, sub: str, state: str) -> list[Entry]:
        out: list[Entry] = []
        if not self._usable(sub):
            return out
        stack = [(self.dir / sub, f"{STORE_DIR}/{sub}", 0)]
        while stack:
            directory, rel_dir, depth = stack.pop()
            try:
                with os.scandir(directory) as it:
                    listing = sorted(it, key=lambda d: d.name)
            except OSError:
                continue
            for item in listing:
                rel = f"{rel_dir}/{item.name}"
                try:
                    if item.is_symlink():
                        self.warnings.append(f"skipped {rel}: the store never follows symlinks")
                        continue
                    if item.is_dir(follow_symlinks=False):
                        if depth < MAX_DEPTH and not item.name.startswith("."):
                            stack.append((Path(item.path), rel, depth + 1))
                        continue
                    if not item.name.lower().endswith(".md") or item.name.startswith("."):
                        continue
                    if not item.is_file(follow_symlinks=False):
                        continue
                    if len(out) >= MAX_ENTRIES:
                        self.warnings.append(f"{rel_dir}: more than {MAX_ENTRIES} entries; the rest were not read")
                        return out
                    if item.stat(follow_symlinks=False).st_size > MAX_FILE_BYTES:
                        e = Entry(state=state, rel=rel, path=Path(item.path))
                        e.problems.append(Problem(1, f"the file is larger than {MAX_FILE_BYTES // 1024} KB"))
                        out.append(e)
                        continue
                    with open(item.path, "rb") as fh:
                        raw = fh.read(MAX_FILE_BYTES + 1)
                except OSError as err:
                    self.warnings.append(f"could not read {rel}: {err.strerror or err}")
                    continue
                text = raw.decode("utf-8", "replace")
                out.append(entry_mod.parse(text, state=state, rel=rel, path=Path(item.path)))
        return out

    def _read_shared(self) -> list[Entry]:
        """Shared memory is exactly .memory/shared/<source>/<file>.md. Anything else under shared/ is a
        structural problem, and a source renders only while its files match the lock."""
        out: list[Entry] = []
        self.shared_ok = set()
        if not self._usable(SHARED):
            return out
        lock = read_lock(self.dir)
        configured = {s.name for s in self.settings.sources}
        base = self.dir / SHARED
        try:
            with os.scandir(base) as it:
                listing = sorted(it, key=lambda d: d.name)
        except OSError:
            return out
        for item in listing:
            rel = f"{STORE_DIR}/{SHARED}/{item.name}"
            if item.is_symlink() or not item.is_dir(follow_symlinks=False):
                if item.name not in (".gitkeep", ".gitattributes"):
                    self.problems.append(
                        (rel, "is not a shared source directory; shared memory comes only from 'pull'")
                    )
                continue
            files, extras = shared_listing(Path(item.path))
            for name in extras[:20]:
                self.problems.append((f"{rel}/{name}", "is not an entry file that 'pull' wrote"))
            pinned = lock.get(item.name)
            if (
                item.name in configured
                and not extras
                and isinstance(pinned, dict)
                and pinned.get("digest") == shared_digest(files)
            ):
                self.shared_ok.add(item.name)
            for name, raw in files.items():
                out.append(
                    entry_mod.parse(
                        raw.decode("utf-8", "replace"),
                        state="shared",
                        rel=f"{rel}/{name}",
                        path=Path(item.path) / name,
                    )
                )
        return out

    # --- Queries --------------------------------------------------------------------------------------

    def is_approved(self, e: Entry) -> bool:
        """True if this exact text was approved: the entry is stamped, and the decision log's latest record
        for the text approves it under this id. Editing the text afterwards makes this false again."""
        return bool(e.approved_by and e.approved) and self.approvals.get(e.fingerprint) == e.id

    def source_of(self, e: Entry) -> str:
        parts = e.rel.split("/")
        return parts[2] if e.state == "shared" and len(parts) > 3 else ""

    def renderable(self) -> list[Entry]:
        """Entries that reach agents: valid, and either approved here (with a matching record in the
        decision log) or pinned from a shared source that still matches its lock."""
        shared = [e for e in self.shared if not e.problems and self.source_of(e) in self.shared_ok]
        return [*shared, *(e for e in self.approved if not e.problems and self.is_approved(e))]

    def effective(self, agent: str | None = None) -> list[Entry]:
        """Everything that is written for an agent, whatever its path scope."""
        return [e for e in self.renderable() if e.applies_to(agent, None)]

    def loaded(self, agent: str | None = None, path: str | None = None) -> list[Entry]:
        """What an agent is told while working on a path: memory with no path scope, plus memory scoped to
        that path. With no path, only the unscoped memory. With no agent, only memory that is not restricted
        to particular agents."""
        return [e for e in self.renderable() if e.loads_for(agent, path)]

    def find(self, ref: str) -> Entry:
        """An entry by id, unique id prefix, or file name."""
        ref = ref.strip()
        everything = [*self.inbox, *self.approved, *self.shared]
        exact = [e for e in everything if ref in (e.id, e.rel, Path(e.rel).name)]
        if len(exact) == 1:
            return exact[0]
        short = ref.removeprefix("mem_")
        if len(short) >= 4:
            matches = [e for e in everything if e.id.removeprefix("mem_").startswith(short)]
            if len(matches) == 1:
                return matches[0]
            if len(matches) > 1:
                raise StoreError(f"'{_one_line(ref, 40)}' matches {len(matches)} entries; use more of the id")
        raise StoreError(f"no memory with the id '{_one_line(ref, 40)}' (see 'memscan list --all')")

    def by_fingerprint(self) -> dict[str, Entry]:
        """Every stored memory by the fingerprint of its text. Built once per load and kept current, so
        proposing a thousand items against a large store stays linear."""
        if self._by_fp is None:
            self._by_fp = {}
            for e in (*self.inbox, *self.approved, *self.shared):
                self._by_fp.setdefault(e.fingerprint, e)
        return self._by_fp

    def findings_for(self, e: Entry) -> list[Finding]:
        return scan_text(entry_mod.dump(e), e.rel or f"{STORE_DIR}/{INBOX}/{e.id}.md")

    def blocking(self, findings: list[Finding]) -> list[Finding]:
        level = self.settings.block_on
        return [f for f in findings if level is not None and f.severity >= level]

    # --- Decisions ------------------------------------------------------------------------------------

    def _read_decisions(self) -> None:
        records = self.decisions()
        latest = {rec["fp"]: rec for rec in records if rec["fp"]}
        self.dismissed = {fp: rec for fp, rec in latest.items() if rec["decision"] in DISMISSED}
        self.approvals = approvals_in(records)

    def decisions(self) -> list[dict[str, str]]:
        """Every record in the decision log, oldest first."""
        path = self.dir / DECISIONS
        if not os.path.lexists(path):
            return []
        raw = read_small_file(path, MAX_LOG_BYTES)
        self.log_unreadable = raw is None
        if raw is None:
            problem = (f"{STORE_DIR}/{DECISIONS}", "is not a regular file under 8 MB; it was not read")
            if problem not in self.problems:
                self.problems.append(problem)
            return []
        return parse_decisions(raw)

    def _log_path(self) -> Path:
        """The decision log, checked to be something that can safely be appended to."""
        path = self.dir / DECISIONS
        if os.path.lexists(path) and not stat.S_ISREG(path.lstat().st_mode):
            raise StoreError(f"{STORE_DIR}/{DECISIONS} is not a regular file; refusing to write to it")
        # A log over the limit is not read at all, and then no approval is known. Stop while there is still
        # room for the record, before anything else is changed.
        with contextlib.suppress(FileNotFoundError):
            if path.stat().st_size + MAX_RECORD > MAX_LOG_BYTES:
                raise StoreError(
                    f"{STORE_DIR}/{DECISIONS} has reached its {MAX_LOG_BYTES // (1024 * 1024)} MB limit; "
                    "nothing was changed"
                )
        return path

    def _log(self, decision: str, e: Entry, reason: str = "", by: str | None = None, at: str | None = None) -> None:
        rec = {
            "at": at or _now(),
            "by": by or self.me,
            "decision": decision,
            "fp": e.fingerprint,
            "id": e.id,
            "reason": _one_line(reason, 300),
            "source": _one_line(e.source, 80),
        }
        line = (json.dumps(rec, ensure_ascii=True, sort_keys=True) + "\n").encode()
        path = self._log_path()
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | _BINARY, 0o644)
        try:
            os.write(fd, line)  # one small O_APPEND write: concurrent writers never interleave
        finally:
            os.close(fd)
        self.dismissed.pop(e.fingerprint, None)
        self.approvals.pop(e.fingerprint, None)
        if decision in DISMISSED:
            self.dismissed[e.fingerprint] = rec
        elif decision in APPROVING:
            self.approvals[e.fingerprint] = e.id

    # --- Writing --------------------------------------------------------------------------------------

    def _place(self, sub: str, e: Entry) -> Path:
        """Write a new entry file under sub/ without ever replacing an existing file."""
        directory = self.dir / sub
        if os.path.lexists(directory) and not _is_real_dir(directory):
            raise StoreError(f"{STORE_DIR}/{sub} is a symlink or a file; refusing to write through it")
        if not _is_real_dir(self.dir):
            raise StoreError(f"{STORE_DIR} is not a directory; refusing to write through it")
        directory.mkdir(exist_ok=True)
        stem = entry_mod.slug(e.title) or "memory"
        tail = e.id.removeprefix("mem_")
        data = entry_mod.dump(e).encode("utf-8", "replace")
        for attempt in range(50):
            name = f"{stem}-{tail}{f'-{attempt + 1}' if attempt else ''}.md"
            target = directory / name
            try:
                fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _BINARY, 0o644)
            except FileExistsError:
                continue
            try:
                os.write(fd, data)
                os.fsync(fd)
            finally:
                os.close(fd)
            e.path, e.rel = target, f"{STORE_DIR}/{sub}/{name}"
            return target
        raise StoreError(f"could not find a free file name for {e.id} in {STORE_DIR}/{sub}")

    def _unique_id(self, body: str) -> str:
        base = entry_mod.new_id(body)
        used = {e.id for e in (*self.inbox, *self.approved, *self.shared)}
        candidate, n = base, 1
        while candidate in used:
            n += 1
            candidate = f"{base}-{n}"
        return candidate

    def propose(
        self,
        text: str,
        *,
        type: str = "note",
        paths: tuple[str, ...] = (),
        tags: tuple[str, ...] = (),
        agents: tuple[str, ...] = (),
        source: str = "",
        session: str = "",
        origin: str = "",
        evidence: str = "",
        expires: str = "",
        supersedes: tuple[str, ...] = (),
        author: str | None = None,
        created: str | None = None,
        allow_flagged: bool = False,
        again: bool = False,
        dry_run: bool = False,
    ) -> Outcome:
        """Put a memory in the inbox. It is scanned first: text with findings at or above the store's
        block-on level is refused, so a secret or a hidden instruction is never written into the repository."""
        if "\x00" in text:
            return Outcome("invalid", detail="the text contains a NUL byte")
        body = normalize_body(text)
        if not body:
            return Outcome("invalid", detail="the text is empty")
        if len(body) > MAX_BODY:
            return Outcome("invalid", detail=f"the text is {len(body)} characters; keep a memory under {MAX_BODY}")
        fp = fingerprint(body)
        existing = self.by_fingerprint().get(fp)
        if existing is not None:
            where = {"proposed": "waiting in the inbox", "approved": "already approved", "shared": "shared"}
            return Outcome("duplicate", existing, f"{where[existing.state]} as {existing.id}")
        if fp in self.dismissed and not again:
            rec = self.dismissed[fp]
            why = f": {rec['reason']}" if rec["reason"] else ""
            return Outcome(
                "dismissed", detail=f"{rec['decision']} on {rec['at'][:10]} by {rec['by'] or 'someone'}{why}"
            )
        if len(self.inbox) >= MAX_INBOX:
            return Outcome("invalid", detail=f"the inbox already holds {MAX_INBOX} proposals; review them first")

        # `created` is given when the proposal was made somewhere else, on a known day: carrying a Team
        # server's decision out twice then writes the same bytes twice.
        made = entry_mod.parse_date(created) if created else None
        made = made or today()
        if not expires and self.settings.expire_after:
            expires = (made + dt.timedelta(days=self.settings.expire_after)).isoformat()
        e = Entry(
            id=self._unique_id(body),
            body=body,
            type=type,
            created=made.isoformat(),
            author=_one_line(author if author is not None else self.me),
            source=_one_line(source, 80),
            session=_one_line(session, 80),
            origin=_one_line(origin, 200),
            evidence=_one_line(evidence, 300),
            paths=tuple(paths),
            agents=tuple(agents),
            tags=tuple(tags),
            expires=expires,
            supersedes=tuple(supersedes),
            state="proposed",
        )
        problems = entry_mod.validate(e)
        if problems:
            return Outcome("invalid", detail=problems[0].message)
        if len(entry_mod.dump(e).encode("utf-8", "replace")) > MAX_FILE_BYTES:
            return Outcome("invalid", detail=f"the entry would be larger than {MAX_FILE_BYTES // 1024} KB")
        findings = self.findings_for(e)
        if self.blocking(findings) and not allow_flagged:
            return Outcome("blocked", e, findings=findings)
        if not dry_run:
            self._place(INBOX, e)
        self.inbox.append(e)  # also in a dry run, so a repeat later in the same batch counts as one
        self.by_fingerprint().setdefault(fp, e)
        return Outcome("added", e, findings=findings)

    def approve(
        self, e: Entry, *, allow_flagged: bool = False, by: str | None = None, at: str | None = None
    ) -> list[Entry]:
        """Approve a proposal: move it into entries/, stamp it and record the decision. Also re-approves an
        entry already in entries/ whose text has no approval on record (it was edited, or put there by
        hand). `by` names the approvers ('; ' between them) and `at` the time, when the decision was made
        elsewhere, such as on a memscan Team server; otherwise it is whoever is running the command, now.
        Returns the entries it superseded."""
        who = _one_line(by, 300) if by else self.me
        stamp = at[:10] if at else today().isoformat()
        again = e.state == "approved" and not self.is_approved(e)
        if e.state != "proposed" and not again:
            raise StoreError(f"{e.id} is {'already approved' if e.state == 'approved' else 'not waiting in the inbox'}")
        if e.problems:
            raise StoreError(f"{e.rel}: {e.problems[0].message}; fix it before approving")
        approvers = [p.strip() for p in who.split(";") if p.strip()]
        if self.settings.second_reviewer and (not e.author or all(same_person(p, e.author) for p in approvers)):
            whom = f"by the approver ({e.author})" if e.author else "by nobody on record"
            raise StoreError(f"{e.id} was proposed {whom}; this store requires a second reviewer to approve it")
        # Scan the entry as it will be written, approver included: that name can come from somewhere else.
        unstamped = (e.approved_by, e.approved)
        e.approved_by, e.approved = who, stamp
        try:
            blocking = self.blocking(self.findings_for(e))
        finally:
            e.approved_by, e.approved = unstamped
        if blocking and not allow_flagged:
            worst = blocking[0]
            raise StoreError(
                f"{e.id} has {len(blocking)} finding(s) that block approval, e.g. {worst.rule.id} "
                f"{worst.rule.name}; fix or reject it ('memscan show {e.id}' has the details)"
            )
        self._log_path()  # fail before anything moves if the decision cannot be recorded
        old, before = e.path, (e.approved_by, e.approved, e.state, e.rel)
        e.approved_by, e.approved, e.state = who, stamp, "approved"
        try:
            if again:
                self.save(e)
            else:
                self._place(ENTRIES, e)
        except BaseException:
            e.approved_by, e.approved, e.state, e.rel = before  # nothing was written: leave it as it was
            e.path = old
            raise
        if not again:
            self._unlink(old)
            self.inbox = [x for x in self.inbox if x is not e]
            self.approved.append(e)
        self._log("approved", e, by=who, at=at)
        replaced = [x for x in self.approved if x.id in e.supersedes and x is not e]
        for x in replaced:
            self._remove(x)
            x.state = "retired"
            self._log("superseded", x, f"by {e.id}")
        return replaced

    def in_effect_twin(self, fp: str) -> Entry | None:
        """An approved or shared entry with this fingerprint, if there is one."""
        return next((x for x in (*self.approved, *self.shared) if x.fingerprint == fp), None)

    def reject(self, e: Entry, reason: str = "", by: str | None = None, at: str | None = None) -> None:
        if e.state != "proposed":
            raise StoreError(f"{e.id} is not waiting in the inbox (use 'memscan retire' for approved memory)")
        self._log_path()
        twin = self.in_effect_twin(e.fingerprint)
        self._remove(e)
        e.state = "rejected"
        if twin is not None:
            # The same text is approved. Approval is recorded per text, so logging a rejection here would
            # take that approval away: this was a stray copy, and removing it is all there is to do.
            return
        self._log("rejected", e, reason, by=_one_line(by, 300) if by else None, at=at)

    def dismiss(self, text: str, reason: str = "", by: str | None = None, at: str | None = None) -> None:
        """Record a rejection of text that never reached this store (it was proposed and rejected on a Team
        server), so that capturing it again here does not propose it again."""
        self._log_path()
        body = normalize_body(text)
        if self.in_effect_twin(fingerprint(body)) is not None:
            raise StoreError("this text is approved here; retire it instead")
        ghost = Entry(id=entry_mod.new_id(body), body=body)
        self._log("rejected", ghost, reason, by=_one_line(by, 300) if by else None, at=at)

    def discard(self, e: Entry) -> None:
        """Take a proposal out of the inbox without recording a decision: it should not have been put there."""
        if e.state != "proposed":
            raise StoreError(f"{e.id} is not waiting in the inbox")
        self._remove(e)

    def retire(self, e: Entry, reason: str = "") -> None:
        if e.state != "approved":
            what = "pinned from a shared source; change it there" if e.state == "shared" else "not approved memory"
            raise StoreError(f"{e.id} is {what}")
        self._log_path()
        self._remove(e)
        e.state = "retired"
        self._log("retired", e, reason)

    def renew(self, e: Entry, expires: str) -> None:
        if e.state != "approved" or not self.is_approved(e):
            raise StoreError(f"{e.id} is not approved memory")
        self._log_path()
        e.expires = expires
        self.save(e)
        self._log("renewed", e, f"until {expires}" if expires else "no expiry")

    def _inside(self, path: Path) -> bool:
        """True if path is a file of this store, reached without passing through any symlink."""
        try:
            parent, base = path.parent.resolve(strict=True), self.dir.resolve(strict=True)
        except (OSError, RuntimeError):
            return False
        return (parent == base or base in parent.parents) and not path.is_symlink()

    def save(self, e: Entry) -> None:
        """Rewrite an entry in place after an edit."""
        if e.path is None or e.state == "shared":
            raise StoreError(f"{e.id} cannot be edited here")
        problems = entry_mod.validate(e)
        if problems:
            raise StoreError(problems[0].message)
        if not self._inside(e.path):
            raise StoreError(f"{e.rel} is reached through a symlink; refusing to write through it")
        atomic_write(e.path, entry_mod.dump(e))
        e.problems = []
        self._by_fp = None  # the text may have changed

    def _unlink(self, path: Path | None) -> None:
        if path is None or not os.path.lexists(path):
            return
        if not self._inside(path):
            raise StoreError(f"refusing to delete {path.name}: it is not a file inside {STORE_DIR}")
        path.unlink()

    def _remove(self, e: Entry) -> None:
        self._unlink(e.path)
        self.inbox = [x for x in self.inbox if x is not e]
        self.approved = [x for x in self.approved if x is not e]
        self._by_fp = None
