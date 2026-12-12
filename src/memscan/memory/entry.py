"""One memory entry: a Markdown file with a small front matter block.

    ---
    id: mem_3f9a1c2e4b
    type: convention
    created: 2026-12-10
    author: Ada Lovelace <ada@example.com>
    source: claude-code
    paths: [apps/web/**]
    approved_by: Grace Hopper <grace@example.com>
    approved: 2026-12-11
    ---
    Use pnpm, not npm. The lockfile is pnpm-lock.yaml.

The front matter is a strict subset of YAML (one `key: value` per line, strings and inline lists only), so
other tools can read it, and memscan can parse it without a YAML library or any of YAML's surprises. Unknown
keys are errors: a typo such as `expire:` must not silently produce a memory that never expires.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..textutil import visible

# Order matters: it is the order sections are written in for agents, most binding first.
TYPES = ("warning", "convention", "workflow", "decision", "fact", "preference", "reference", "note")
TYPE_TITLES = {
    "warning": "Warnings",
    "convention": "Conventions",
    "workflow": "Workflows",
    "decision": "Decisions",
    "fact": "Facts",
    "preference": "Preferences",
    "reference": "References",
    "note": "Notes",
}
AGENT_IDS = ("agents-md", "claude", "cursor", "copilot", "gemini", "windsurf", "cline", "kiro")

MAX_BODY = 4000  # characters; a memory is a fact or a rule, not a document
MAX_FILE_BYTES = 64 * 1024
MAX_FRONT_LINES = 80
MAX_LIST_ITEMS = 32
MAX_FIELD = 300

SCALAR_KEYS = (
    "id",
    "type",
    "created",
    "author",
    "source",
    "session",
    "origin",
    "evidence",
    "expires",
    "approved_by",
    "approved",
)
LIST_KEYS = ("paths", "tags", "agents", "supersedes")
_ORDER = ("id", "type", "created", "author", "source", "session", "origin", "evidence", "paths", "agents", "tags")
_ORDER_TAIL = ("expires", "supersedes", "approved_by", "approved")

_ID = re.compile(r"[a-z0-9][a-z0-9_-]{2,63}\Z")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
_KEY = re.compile(r"([a-z][a-z0-9_]{0,31}):(?:[ \t]+(.*))?\Z")
_TAG = re.compile(r"[a-z0-9][a-z0-9_.-]{0,39}\Z")
_PLAIN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_./@<>+*()-]*(?: [A-Za-z0-9_./@<>+*()-]+)*\Z")
_YAML_WORDS = {"true", "false", "null", "yes", "no", "on", "off", "y", "n"}
_BULLET = re.compile(r"^(?:#{1,6}|[-*+]|\d{1,3}[.)])[ \t]+")
# A line that would end or start the block memscan manages in an agent file.
_BLOCK_MARKER = re.compile(r"(?m)^\ufeff?<!-- memscan:memory:(?:start|end) -->[ \t]*$")
# What a reviewer is shown about a memory, beyond its text.
REVIEWED = ("type", "author", "source", "session", "origin", "evidence", "expires")
REVIEWED_LISTS = ("paths", "agents", "tags", "supersedes")


@dataclass(frozen=True)
class Problem:
    line: int
    message: str


@dataclass
class Entry:
    id: str = ""
    body: str = ""
    type: str = "note"
    created: str = ""
    author: str = ""
    source: str = ""
    session: str = ""
    origin: str = ""
    evidence: str = ""
    paths: tuple[str, ...] = ()
    agents: tuple[str, ...] = ()
    tags: tuple[str, ...] = ()
    expires: str = ""
    supersedes: tuple[str, ...] = ()
    approved_by: str = ""
    approved: str = ""
    extra: dict[str, str] = field(default_factory=dict)
    # Where it was loaded from. `state` comes from the directory, never from the file, so a file cannot
    # declare itself approved.
    state: str = "proposed"  # proposed | approved | shared
    rel: str = ""  # path relative to the store's repository root, '/'-separated
    path: Path | None = None
    problems: list[Problem] = field(default_factory=list)
    body_line: int = 1  # line the body starts on, for findings
    # A digest of the file as this process last read or wrote it, so a command can tell whether another
    # one has changed the entry since. Empty for an entry that is not on disk.
    disk: str = ""

    @property
    def title(self) -> str:
        """The first line, safe to print anywhere: secrets redacted, invisible characters made visible."""
        for line in self.body.splitlines():
            text = _BULLET.sub("", line.strip()).strip()
            if text:
                return shown(text, 90)
        return "(empty)"

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.body)

    def expired(self, today: dt.date) -> bool:
        when = parse_date(self.expires)
        return when is not None and when < today

    def applies_to(self, agent: str | None, path: str | None) -> bool:
        """Is this entry written for the agent (None: any), and does it cover the path (None: any)?"""
        if agent is not None and self.agents and agent not in self.agents:
            return False
        if path is None or not self.paths:
            return True
        return any(glob_match(g, path) for g in self.paths)

    def loads_for(self, agent: str | None, path: str | None) -> bool:
        """Is this entry in front of the agent while it works on the path? Unlike applies_to, a missing
        path means "nowhere in particular", so path-scoped memory is left out, and a missing agent means
        "an agent we cannot name", so memory restricted to particular agents is left out."""
        if self.agents and (agent is None or agent not in self.agents):
            return False
        if not self.paths:
            return True
        return path is not None and any(glob_match(g, path) for g in self.paths)


def shown(text: str, limit: int = 400) -> str:
    """Entry text for a terminal, a log or a page: secrets redacted, invisible characters made visible.
    Line breaks are kept; use inline() for a value that belongs on one line."""
    from ..detectors.credentials import redact_text  # noqa: PLC0415  (credentials imports textutil)

    return visible(redact_text(text), limit)


def inline(text: str, limit: int = 200) -> str:
    """A field value for one line of output: as shown(), with every run of whitespace, including line
    breaks, collapsed to a space. Front matter and log values are untrusted, and a line break in one
    would let it start a line of its own in a terminal or a CI log."""
    text = str(text)
    if len(text) > limit * 4 + 2048:
        text = text[: limit * 4 + 2048]  # only `limit` characters are kept; do not scan megabytes to get them
    return shown(" ".join(text.split()), limit)


def today() -> dt.date:
    """Today's date, or SOURCE_DATE_EPOCH's when set, so builds and tests are reproducible."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    if epoch.isdigit():
        return dt.datetime.fromtimestamp(int(epoch), dt.UTC).date()
    return dt.date.today()


def parse_date(value: str) -> dt.date | None:
    if not _DATE.match(value):
        return None
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        return None


def normalize_body(text: str) -> str:
    """Tidy text on its way into the store: one newline style, no trailing spaces, no runs of blank lines."""
    lines = [line.rstrip() for line in text.replace("\r\n", "\n").replace("\r", "\n").split("\n")]
    out: list[str] = []
    for line in lines:
        if line or (out and out[-1]):
            out.append(line)
    while out and not out[-1]:
        out.pop()
    return "\n".join(out)


def fingerprint(body: str) -> str:
    """Identity of a memory's text, ignoring case, spacing, a leading bullet and trailing punctuation.
    Used to recognise a memory that is already stored, or that someone already rejected."""
    norm = " ".join(body.split()).casefold()
    norm = _BULLET.sub("", norm).strip(" .;:!,")
    return hashlib.sha256(norm.encode("utf-8", "surrogatepass")).hexdigest()[:20]


# What text with nothing in it comes to. It identifies no memory: every blank line, and every line of dots,
# has it too, so it is never recorded as approved or dismissed and never matched against a file.
EMPTY_FINGERPRINT = fingerprint("")


def has_words(text: str) -> bool:
    """False for text that says nothing: empty, or only spaces, punctuation and symbols."""
    return any(c.isalnum() for c in text) and fingerprint(text) != EMPTY_FINGERPRINT


def review_digest(fields: Mapping[str, Any]) -> str:
    """One identity for everything a reviewer is shown about a memory: its exact text, kind, scope, expiry,
    what it replaces and where it came from. A decision made somewhere else (on a memscan Team server)
    applies to an entry only while this still matches, so nothing can change between review and approval.
    The fingerprint is not enough for that: it deliberately ignores case, spacing and punctuation."""
    canon: list[Any] = [normalize_body(str(fields.get("body", "")))]
    canon += [str(fields.get(key, "")) for key in REVIEWED]
    canon += [[str(v) for v in (fields.get(key) or ())] for key in REVIEWED_LISTS]
    return hashlib.sha256(json.dumps(canon, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def reviewed(e: Entry) -> dict[str, Any]:
    """The fields of an entry that review_digest() covers."""
    out: dict[str, Any] = {"body": e.body}
    out.update({key: getattr(e, key) for key in REVIEWED})
    out.update({key: list(getattr(e, key)) for key in REVIEWED_LISTS})
    return out


def new_id(body: str) -> str:
    return "mem_" + fingerprint(body)[:10]


def slug(text: str, limit: int = 48) -> str:
    words = re.findall(r"[a-z0-9]+", text.lower())
    out = ""
    for w in words:
        if len(out) + len(w) + 1 > limit:
            break
        out = f"{out}-{w}" if out else w
    return out


# --- Front matter -------------------------------------------------------------------------------------


def _split_list(inner: str) -> list[str] | None:
    """Items of an inline list. Returns None when a quote is left open."""
    items: list[str] = []
    buf: list[str] = []
    quote = ""
    i, n = 0, len(inner)
    while i < n:
        ch = inner[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(inner[i : i + 2])
                i += 2
                continue
            buf.append(ch)
            if ch == quote:
                quote = ""
        elif ch in "\"'":
            quote = ch
            buf.append(ch)
        elif ch == ",":
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if quote:
        return None
    last = "".join(buf).strip()
    if last or items:
        items.append(last)
    return items


def _scalar(raw: str) -> str | None:
    """A front matter string value, or None if it is malformed."""
    raw = raw.strip()
    if raw.startswith('"'):
        try:
            value = json.loads(raw)
        except ValueError:
            return None
        if not isinstance(value, str) or any(0xD800 <= ord(c) <= 0xDFFF for c in value):
            return None  # a lone surrogate cannot be written back to disk
        return value
    if raw.startswith("'"):
        if len(raw) < 2 or not raw.endswith("'"):
            return None
        return raw[1:-1].replace("''", "'")
    cut = raw.find(" #")  # YAML comment
    return (raw[:cut] if cut >= 0 else raw).strip()


def _dump_scalar(value: str) -> str:
    if _PLAIN.match(value) and value.lower() not in _YAML_WORDS and not value.replace(".", "").isdigit():
        return value
    return json.dumps(value, ensure_ascii=False)


def parse(text: str, *, state: str = "proposed", rel: str = "", path: Path | None = None) -> Entry:
    """Parse an entry file. Never raises: anything wrong is recorded in entry.problems."""
    entry = Entry(state=state, rel=rel, path=path)
    problems = entry.problems
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    if not lines or lines[0].strip() != "---":
        problems.append(Problem(1, "the file must start with a '---' front matter block"))
        entry.body = normalize_body(text)
        return entry
    end = next((i for i in range(1, min(len(lines), MAX_FRONT_LINES + 2)) if lines[i].strip() == "---"), None)
    if end is None:
        problems.append(Problem(1, "the front matter block is not closed with '---'"))
        return entry

    seen: set[str] = set()
    for n, line in enumerate(lines[1:end], 2):
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _KEY.match(line.rstrip())
        if not m:
            problems.append(Problem(n, "expected 'key: value'"))
            continue
        key, raw = m.group(1), (m.group(2) or "").strip()
        if key in seen:
            problems.append(Problem(n, f"'{key}' is set twice"))
            continue
        seen.add(key)
        if key in LIST_KEYS:
            if not (raw.startswith("[") and raw.endswith("]")):
                problems.append(Problem(n, f"'{key}' must be an inline list, e.g. {key}: [a, b]"))
                continue
            parts = _split_list(raw[1:-1])
            values = [_scalar(p) for p in parts] if parts is not None else [None]
            if any(v is None or v == "" for v in values):
                problems.append(Problem(n, f"'{key}' has an empty or malformed item"))
                continue
            if len(values) > MAX_LIST_ITEMS:
                problems.append(Problem(n, f"'{key}' has more than {MAX_LIST_ITEMS} items"))
                continue
            setattr(entry, key, tuple(v for v in values if v))
        elif key in SCALAR_KEYS or key.startswith("x_"):
            value = _scalar(raw)
            if value is None:
                problems.append(Problem(n, f"'{key}' has a malformed quoted value"))
            elif len(value) > MAX_FIELD:
                problems.append(Problem(n, f"'{key}' is longer than {MAX_FIELD} characters"))
            elif key.startswith("x_"):
                entry.extra[key] = value
            else:
                setattr(entry, key, value)
        else:
            known = ", ".join((*SCALAR_KEYS, *LIST_KEYS))
            problems.append(Problem(n, f"unknown key '{visible(key, 40)}' (known keys: {known}; or prefix with x_)"))

    entry.body_line = end + 2
    body = "\n".join(lines[end + 1 :])
    entry.body_line += len(body) - len(body.lstrip("\n"))
    entry.body = normalize_body(body)
    problems.extend(validate(entry))
    return entry


def validate(entry: Entry) -> list[Problem]:
    """Field-level checks. The body is checked for hostile content separately, by the scanner."""
    out: list[Problem] = []

    def bad(message: str, line: int = 1) -> None:
        out.append(Problem(line, message))

    if not _ID.match(entry.id):
        bad("'id' is required: 3-64 characters of a-z, 0-9, '_' and '-'" if not entry.id else "'id' is malformed")
    if entry.type not in TYPES:
        bad(f"unknown type '{visible(entry.type, 30)}' (use one of: {', '.join(TYPES)})")
    if not entry.created:
        bad("'created' is required (YYYY-MM-DD)")
    for key in ("created", "expires", "approved"):
        value = getattr(entry, key)
        if value and parse_date(value) is None:
            bad(f"'{key}' is not a date (YYYY-MM-DD)")
    for key in LIST_KEYS:
        if len(getattr(entry, key)) > MAX_LIST_ITEMS:
            bad(f"'{key}' has more than {MAX_LIST_ITEMS} items")
    for key in SCALAR_KEYS:
        value = getattr(entry, key)
        if len(value) > MAX_FIELD:
            bad(f"'{key}' is longer than {MAX_FIELD} characters")
        elif not value.isprintable():
            bad(f"'{key}' contains a control or invisible character")
    for agent in entry.agents:
        if agent not in AGENT_IDS:
            bad(f"unknown agent '{visible(agent, 30)}' (use: {', '.join(AGENT_IDS)})")
    for tag in entry.tags:
        if not _TAG.match(tag):
            bad(f"tag '{visible(tag, 40)}' must be lower-case letters, digits, '.', '_' or '-'")
    for ref in entry.supersedes:
        if not _ID.match(ref):
            bad(f"'supersedes' has a malformed id '{visible(ref, 40)}'")
    for glob in entry.paths:
        reason = glob_problem(glob)
        if reason:
            bad(f"path '{visible(glob, 60)}' {reason}")
    if not entry.body.strip():
        bad("the entry has no text", entry.body_line)
    elif not has_words(entry.body):
        bad("the text has no words in it; a memory has to say something", entry.body_line)
    elif len(entry.body) > MAX_BODY:
        bad(f"the text is {len(entry.body)} characters; keep a memory under {MAX_BODY}", entry.body_line)
    elif _BLOCK_MARKER.search(entry.body):
        # Written into an agent file, that line would close the managed block early.
        bad("the text contains a 'memscan:memory' marker line, which agent files reserve", entry.body_line)
    return out


def dump(entry: Entry) -> str:
    """Serialize an entry. Field order is fixed so diffs stay small."""
    lines = ["---"]

    def emit(key: str) -> None:
        value = getattr(entry, key)
        if not value:
            return
        if isinstance(value, tuple):
            lines.append(f"{key}: [{', '.join(_dump_scalar(v) for v in value)}]")
        else:
            lines.append(f"{key}: {_dump_scalar(value)}")

    for key in _ORDER:
        emit(key)
    lines.extend(f"{key}: {_dump_scalar(entry.extra[key])}" for key in sorted(entry.extra))
    for key in _ORDER_TAIL:
        emit(key)
    lines.append("---")
    return "\n".join(lines) + "\n" + normalize_body(entry.body) + "\n"


# --- Path globs ---------------------------------------------------------------------------------------

MAX_GLOB = 200


def glob_problem(glob: str) -> str | None:
    """Why a path glob is unusable, or None. Globs are always relative to the repository root."""
    if not glob or len(glob) > MAX_GLOB:
        return f"must be 1-{MAX_GLOB} characters"
    if glob.startswith(("/", "~")) or re.match(r"[A-Za-z]:", glob) or "\\" in glob:
        return "must be relative to the repository root and use '/'"
    if any(part in ("..", ".", "") for part in glob.split("/")):
        return "must not contain '..', '.' or empty segments (write 'apps/web', not './apps/web/')"
    if any(c in glob for c in "[]{}!,\"'"):
        return "may only use '*', '**' and '?' as wildcards"
    # Globs are copied into YAML front matter and comma-separated lists in agent rule files.
    if glob != glob.strip() or any(c in glob for c in "#:|<>&%`\u0085\u2028\u2029") or not glob.isprintable():
        return "contains a character that agent rule files cannot carry safely"
    return None


def _segment_match(pattern: str, name: str) -> bool:
    """Match one path segment against a pattern of literals, '*' and '?', in linear time and without regex."""
    p = n = 0
    star = mark = -1
    while n < len(name):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == name[n]):
            p += 1
            n += 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, n
            p += 1
        elif star >= 0:
            p = star + 1
            mark += 1
            n = mark
        else:
            return False
    while p < len(pattern) and pattern[p] == "*":
        p += 1
    return p == len(pattern)


def glob_match(glob: str, path: str) -> bool:
    """True if a repository-relative path matches a glob. '**' spans directories; a glob that names a
    directory also matches everything under it, so 'apps/web' and 'apps/web/**' mean the same."""
    pat = [s for s in glob.strip("/").split("/") if s]
    segs = [s for s in path.strip("/").split("/") if s and s != "."]
    if not pat:
        return False
    # frontier[i] is True when pat[:i] can match the path segments consumed so far.
    frontier = [False] * (len(pat) + 1)
    frontier[0] = True

    def spread(row: list[bool]) -> None:  # a '**' may match nothing
        for i, p in enumerate(pat):
            if row[i] and p == "**":
                row[i + 1] = True

    spread(frontier)
    for seg in segs:
        if frontier[len(pat)]:
            return True  # the glob is a prefix directory of the path
        nxt = [False] * (len(pat) + 1)
        for i, p in enumerate(pat):
            if not frontier[i]:
                continue
            if p == "**":
                nxt[i] = True
            elif _segment_match(p, seg):
                nxt[i + 1] = True
        spread(nxt)
        frontier = nxt
        if not any(frontier):
            return False
    return frontier[len(pat)]
