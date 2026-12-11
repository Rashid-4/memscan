"""Read what agents and memory services have already learned, as candidates for review.

Nothing here writes to the store: callers pass each candidate to Store.propose(), which scans it and puts it
in the inbox. Readers are defensive, because an agent's memory directory or a service export is exactly
where poisoned text ends up: sizes are capped, symlinks are not followed and nothing is executed.
"""

from __future__ import annotations

import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .entry import MAX_BODY, TYPES
from .store import StoreError

MAX_SOURCE_BYTES = 64 * 1024 * 1024
MAX_MD_BYTES = 2 * 1024 * 1024
MAX_CANDIDATES = 100_000
MAX_FILES = 2000

SOURCES = ("claude", "gemini", "codex")
_CLAUDE_TYPES = {"user": "preference", "feedback": "convention", "project": "fact", "reference": "reference"}
_BULLET = re.compile(r"^(?:[-*+]|\d{1,3}[.)])[ \t]+(.*)$")
_HEADING = re.compile(r"^#{1,6}[ \t]+\S")
_FENCE = re.compile(r"^[ \t]{0,3}(`{3,}|~{3,})")
_LINK_ONLY = re.compile(r"^\[[^\]\n]{1,200}\]\([^)\s]{1,300}\)(?:\s*[-:\u2013\u2014].{0,300})?$")
_FRONT_KEY = re.compile(r"^[ \t]*(name|description|type):[ \t]*(.{0,300})$")
_TEXT_KEYS = ("memory", "text", "content", "fact", "summary", "observation", "body", "data")
_ID_KEYS = ("id", "uuid", "memory_id")
_DATE_KEYS = ("created_at", "createdAt", "created", "timestamp", "updated_at")


@dataclass
class Candidate:
    text: str
    type: str = "note"
    source: str = ""
    origin: str = ""
    personal: bool = False  # about the person, not the project: not shared with a team by default
    external_id: str = ""
    created: str = ""


def _read(path: Path, limit: int) -> str:
    """A regular file's text, or a StoreError the user can act on."""
    try:
        st = path.lstat()
        if stat.S_ISLNK(st.st_mode):
            raise StoreError(f"{path} is a symlink; pass the real file")
        if not stat.S_ISREG(st.st_mode):
            raise StoreError(f"{path} is not a regular file")
        if st.st_size > limit:
            raise StoreError(f"{path} is larger than {limit // (1024 * 1024)} MB")
        return path.read_bytes().decode("utf-8-sig", "replace")
    except OSError as e:
        raise StoreError(f"cannot read {path}: {e.strerror or e}") from None


def _md_files(directory: Path) -> list[Path]:
    out: list[Path] = []
    stack = [directory]
    while stack and len(out) < MAX_FILES:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                listing = sorted(it, key=lambda d: d.name)
        except OSError:
            continue
        for item in listing:
            if item.is_symlink() or item.name.startswith("."):
                continue
            if item.is_dir(follow_symlinks=False):
                stack.append(Path(item.path))
            elif item.name.lower().endswith((".md", ".markdown", ".txt")):
                out.append(Path(item.path))
    return sorted(out)


# --- Markdown -----------------------------------------------------------------------------------------


def _front_matter(text: str) -> tuple[dict[str, str], str]:
    """(name/description/type found in a leading front matter block, the text after it)."""
    lines = text.replace("\r\n", "\n").split("\n")
    if not lines or lines[0].strip() != "---":
        return {}, text
    for i in range(1, min(len(lines), 60)):
        if lines[i].strip() == "---":
            meta: dict[str, str] = {}
            for line in lines[1:i]:
                m = _FRONT_KEY.match(line)
                if m:
                    meta.setdefault(m.group(1), m.group(2).strip().strip("\"'"))
            return meta, "\n".join(lines[i + 1 :])
    return {}, text


def split_markdown(text: str, *, bullets_only: bool = False) -> list[str]:
    """Break notes into separate memories: each top-level bullet, and each short paragraph, is one.
    Headings, index lines that only link to another file, and code outside a bullet are dropped."""
    out: list[str] = []
    current: list[str] = []
    kind = ""  # "bullet" | "para" | ""
    fence = ""

    def flush() -> None:
        nonlocal current, kind
        body = "\n".join(current).strip()
        keep = kind == "bullet" or (not bullets_only and len(body.split()) >= 3)
        if body and keep and not _LINK_ONLY.match(body):
            out.append(body[: MAX_BODY * 2])
        current, kind = [], ""

    for raw in text.replace("\r\n", "\n").split("\n"):
        line = raw.rstrip()
        m = _FENCE.match(line)
        if fence:
            if kind == "bullet":
                current.append(line[2:] if line.startswith("  ") else line)
            if m and m.group(1)[0] == fence[0] and len(m.group(1)) >= len(fence) and line.strip() == m.group(1):
                fence = ""
            continue
        if m:
            fence = m.group(1)
            if kind == "bullet" and raw.startswith((" ", "\t")):
                current.append(line[2:] if line.startswith("  ") else line)
            else:
                flush()
            continue
        if not line.strip():
            if kind == "para":
                flush()
            elif kind == "bullet":
                current.append("")
            continue
        if _HEADING.match(line) or re.match(r"^[ \t]*(?:---+|\*\*\*+|===+)[ \t]*$", line):
            flush()
            continue
        bullet = _BULLET.match(line)
        if bullet:
            flush()
            current, kind = [bullet.group(1)], "bullet"
        elif raw.startswith((" ", "\t")) and kind == "bullet":
            current.append(line[2:] if line.startswith("  ") else line.lstrip())
        elif kind == "bullet" and current and current[-1] != "":
            current.append(line)  # a lazy continuation line
        else:
            if kind != "para":
                flush()
                kind = "para"
            current.append(line)
        if len(out) >= MAX_CANDIDATES:
            break
    flush()
    return out


def from_markdown(
    path: Path, source: str = "markdown", *, bullets_only: bool = False, personal: bool = False
) -> list[Candidate]:
    """Candidates from a Markdown or text file, or every such file under a directory."""
    files = _md_files(path) if path.is_dir() and not path.is_symlink() else [path]
    out: list[Candidate] = []
    for file in files:
        meta, body = _front_matter(_read(file, MAX_MD_BYTES))
        origin = file.name
        kind = _CLAUDE_TYPES.get(meta.get("type", "").lower(), "note")
        about_me = personal or meta.get("type", "").lower() == "user"
        body = body.strip()
        # A topic file with front matter is one memory (Claude Code writes one file per memory).
        if meta and body and len(body) <= MAX_BODY and not _BULLET.match(body.split("\n", 1)[0]):
            out.append(Candidate(body, kind, source, origin, about_me))
            continue
        out += [Candidate(t, kind, source, origin, about_me) for t in split_markdown(body, bullets_only=bullets_only)]
    return out[:MAX_CANDIDATES]


# --- Agents -------------------------------------------------------------------------------------------


def claude_memory_dirs(root: Path, home: Path) -> list[Path]:
    """Claude Code's auto memory for this repository: ~/.claude/projects/<project>/memory, where <project> is
    the repository path with every non-alphanumeric character replaced by '-'. Names over 200 characters
    are cut there and given a hash suffix, so those are matched by prefix."""
    projects = home / ".claude" / "projects"
    names = {re.sub(r"[^A-Za-z0-9]", "-", str(p)) for p in (root, root.resolve())}
    found = {projects / n / "memory" for n in names if len(n) <= 200}
    long = [n[:200] for n in names if len(n) > 200]
    if long:
        try:
            with os.scandir(projects) as it:
                found |= {Path(d.path) / "memory" for d in it if any(d.name.startswith(n) for n in long)}
        except OSError:
            pass
    return sorted(d for d in found if d.is_dir() and not d.is_symlink())


def from_claude(root: Path, home: Path) -> list[Candidate]:
    return [
        c
        for directory in claude_memory_dirs(root, home)
        for c in from_markdown(directory, "claude-code")
        if c.origin.lower() != "memory.md" or not _LINK_ONLY.match(c.text)  # the index only points at files
    ]


def _gemini_project_dirs(root: Path, home: Path) -> list[Path]:
    """Gemini CLI keeps private notes per project in ~/.gemini/tmp/<slug>/memory. Each <slug> directory
    holds a .project_root file naming the project it belongs to."""
    tmp = home / ".gemini" / "tmp"
    wanted = {str(root), str(root.resolve())}
    out: list[Path] = []
    try:
        with os.scandir(tmp) as it:
            listing = sorted((d for d in it if d.is_dir(follow_symlinks=False)), key=lambda d: d.name)[:1000]
    except OSError:
        return out
    for item in listing:
        marker = Path(item.path) / ".project_root"
        try:
            if marker.is_symlink() or marker.stat().st_size > 4096:
                continue
            owner = marker.read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            continue
        memory = Path(item.path) / "memory"
        if owner in wanted and memory.is_dir() and not memory.is_symlink():
            out.append(memory)
    return out


def from_gemini(root: Path, home: Path) -> list[Candidate]:
    """What Gemini CLI saved: its private notes for this project, and, from versions before 0.50, the bullets
    under '## Gemini Added Memories' in ~/.gemini/GEMINI.md (those are about you, not one project)."""
    out: list[Candidate] = []
    for directory in _gemini_project_dirs(root, home):
        out += from_markdown(directory, "gemini-cli")
    path = home / ".gemini" / "GEMINI.md"
    if path.is_file() and not path.is_symlink():
        text = _read(path, MAX_MD_BYTES)
        m = re.search(r"(?mi)^##[ \t]+Gemini Added Memories[ \t]*$", text)
        if m:
            section = text[m.end() :]
            nxt = re.search(r"(?m)^#{1,2}[ \t]+\S", section)
            section = section[: nxt.start()] if nxt else section
            out += [Candidate(t, "note", "gemini-cli", "GEMINI.md", personal=True) for t in split_markdown(section)]
    return out


def from_codex(home: Path) -> list[Candidate]:
    """Codex CLI's generated memory (off by default): ~/.codex/memories_v2 or ~/.codex/memories. The files are
    written by a model from a template, so only their bullet points are taken. They span every project on
    the machine, which is why they count as personal."""
    base = Path(os.environ.get("CODEX_HOME") or home / ".codex")
    out: list[Candidate] = []
    for name in ("memories_v2", "memories"):
        for file in ("MEMORY.md", "memory_summary.md"):
            path = base / name / file
            if path.is_file() and not path.is_symlink():
                out += from_markdown(path, "codex", bullets_only=True, personal=True)
    return out


# --- Exports ------------------------------------------------------------------------------------------


def _first(obj: dict[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        value = obj.get(key)
        if isinstance(value, str) and value.strip():
            return value
        if isinstance(value, (int, float)) and not isinstance(value, bool):
            return str(value)
    return ""


def _from_record(obj: Any, source: str, origin: str) -> list[Candidate]:
    if isinstance(obj, str):
        return [Candidate(obj, "note", source, origin)] if obj.strip() else []
    if not isinstance(obj, dict):
        return []
    # The reference MCP memory server: entities with observations, and relations between them.
    if obj.get("type") == "entity" and isinstance(obj.get("observations"), list):
        name = str(obj.get("name", "")).strip()
        return [
            Candidate(f"{name}: {o}" if name else o, "fact", source or "mcp-memory", origin)
            for o in obj["observations"]
            if isinstance(o, str) and o.strip()
        ]
    if obj.get("type") == "relation" and all(isinstance(obj.get(k), str) for k in ("from", "to", "relationType")):
        text = f"{obj['from']} {obj['relationType']} {obj['to']}"
        return [Candidate(text, "fact", source or "mcp-memory", origin)]
    text = _first(obj, _TEXT_KEYS)
    if not text:
        return []
    created = _first(obj, _DATE_KEYS)[:10]
    declared = obj.get("type")
    kind = declared if isinstance(declared, str) and declared in TYPES else "note"  # a memscan export keeps types
    return [Candidate(text, kind, source, origin, external_id=_first(obj, _ID_KEYS)[:80], created=created)]


def from_json(path: Path, source: str = "") -> list[Candidate]:
    """Candidates from a JSON or JSON Lines export: a list of records, or an object holding one under
    'results' (what Mem0's list call returns), 'items', 'edges' or 'episodes' (Zep), 'memories' (memscan's
    own export) or 'data'. The text of a record is its 'memory', 'text', 'content', 'fact', 'summary',
    'observation' or 'body'."""
    raw = _read(path, MAX_SOURCE_BYTES)
    origin = path.name
    records: list[Any] = []
    try:
        data = json.loads(raw)
    except (ValueError, RecursionError):
        data = None
        for line in raw.splitlines():
            if not line.strip():
                continue
            try:
                records.append(json.loads(line))
            except (ValueError, RecursionError):
                raise StoreError(f"{path} is neither JSON nor JSON Lines") from None
            if len(records) >= MAX_CANDIDATES:
                break
    if isinstance(data, dict):
        for key in ("results", "memories", "items", "data", "edges", "episodes"):
            if isinstance(data.get(key), list):
                records = data[key]
                break
        else:
            records = [data]
    elif isinstance(data, list):
        records = data
    out: list[Candidate] = []
    for rec in records[:MAX_CANDIDATES]:
        out += _from_record(rec, source or "export", origin)
    return out[:MAX_CANDIDATES]


def from_path(path: Path, source: str = "") -> list[Candidate]:
    """Pick a reader from the file's type."""
    if path.is_dir() and not path.is_symlink():
        return from_markdown(path, source or "markdown")
    if not path.exists():
        raise StoreError(f"no such file: {path}")
    if path.suffix.lower() in (".json", ".jsonl", ".ndjson"):
        return from_json(path, source)
    return from_markdown(path, source or "markdown")
