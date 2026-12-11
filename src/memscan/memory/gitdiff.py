"""`memscan diff`: what a branch changes in agent memory, for a reviewer.

A pull request that touches .memory/ changes what every agent on the team is told. The file diff shows
that as front matter and renamed files; this shows it as memories added, changed and removed, with who
proposed and approved each one and anything the scanner found in it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..models import Finding
from ..report import _md
from . import entry as entry_mod
from . import gitutil
from .entry import Entry, inline
from .store import ENTRIES, INBOX, SHARED, STORE_DIR, Store, scan_text

_FIELDS = ("type", "paths", "agents", "tags", "expires", "supersedes", "approved_by", "evidence")


@dataclass
class Changed:
    old: Entry
    new: Entry
    fields: list[str]


@dataclass
class Diff:
    base: str
    added: list[Entry] = field(default_factory=list)
    changed: list[Changed] = field(default_factory=list)
    removed: list[Entry] = field(default_factory=list)
    proposed: list[Entry] = field(default_factory=list)  # new files in the inbox
    findings: dict[str, list[Finding]] = field(default_factory=dict)  # entry id -> findings
    notes: dict[str, list[str]] = field(default_factory=dict)  # entry id -> why it is not in effect

    @property
    def empty(self) -> bool:
        return not (self.added or self.changed or self.removed or self.proposed)


def _key(e: Entry) -> str:
    return e.id or e.rel


def _at(root: Path, commit: str, sub: str, state: str) -> dict[str, Entry]:
    out: dict[str, Entry] = {}
    for name, data in gitutil.files_at(root, commit, f"{STORE_DIR}/{sub}").items():
        e = entry_mod.parse(data.decode("utf-8", "replace"), state=state, rel=name)
        out.setdefault(_key(e), e)
    return out


def compute(store: Store, base: str) -> Diff:
    """Compare the store in the working tree with the one at a base commit."""
    commit = gitutil.resolve(store.root, base)
    # `git ls-tree` paths are relative to the repository's top level, which may be above the store.
    top = Path(gitutil.run(["rev-parse", "--show-toplevel"], store.root).decode("utf-8", "replace").strip())
    prefix = gitutil.run(["rev-parse", "--show-prefix"], store.root).decode("utf-8", "replace").strip()
    if prefix:
        raise gitutil.GitError(
            f"the memory store is in {prefix} but the git repository starts at {top.name}; "
            "run memscan from a store at the repository's top level"
        )
    old = _at(store.root, commit, ENTRIES, "approved")
    for key, e in _at(store.root, commit, SHARED, "shared").items():
        old.setdefault(key, e)
    old_inbox = _at(store.root, commit, INBOX, "proposed")
    return compare(store, old, old_inbox, commit)


def compare(store: Store, old: dict[str, Entry], old_inbox: dict[str, Entry], base: str) -> Diff:
    """What the store holds now against an earlier set of approved, shared and proposed entries, keyed by
    id. Everything under entries/ and shared/ is compared, whether or not it is in effect, so a file that
    was slipped in shows up here with the reason it is not being written to agents."""
    new: dict[str, Entry] = {}
    for e in (*store.approved, *store.shared):
        new.setdefault(_key(e), e)
    diff = Diff(base=base)
    for key, e in new.items():
        notes = []
        if e.problems:
            notes.append("invalid entry")
        elif e.state == "shared" and store.source_of(e) not in store.shared_ok:
            notes.append("shared memory that does not match its lock")
        elif e.state == "approved" and not store.is_approved(e):
            notes.append("no approval on record for this text")
        if notes:
            diff.notes[key] = notes
    for key, e in new.items():
        before = old.get(key)
        if before is None:
            diff.added.append(e)
        else:
            fields = ["text"] if before.body != e.body else []
            fields += [f for f in _FIELDS if getattr(before, f) != getattr(e, f)]
            if fields:
                diff.changed.append(Changed(before, e, fields))
    diff.removed = [e for key, e in old.items() if key not in new]
    diff.proposed = [e for e in store.inbox if _key(e) not in old_inbox]
    diff.notes.update({_key(e): ["invalid entry"] for e in diff.proposed if e.problems})
    for e in (*diff.added, *(c.new for c in diff.changed), *diff.proposed):
        found = scan_text(entry_mod.dump(e), e.rel)
        if found:
            diff.findings[_key(e)] = found
    for group in (diff.added, diff.removed, diff.proposed):
        group.sort(key=lambda e: (e.title.casefold(), e.id))
    diff.changed.sort(key=lambda c: (c.new.title.casefold(), c.new.id))
    return diff


def _who(e: Entry) -> str:
    parts = [inline(p, 80) for p in (e.source, e.author.split("<")[0].strip()) if p]
    return " via ".join(reversed(parts)) if len(parts) == 2 else (parts[0] if parts else "unknown")


def _scope(e: Entry) -> str:
    return inline(", ".join(e.paths), 400) if e.paths else "everywhere"


def _flags(diff: Diff, e: Entry) -> str:
    found = diff.findings.get(_key(e), [])
    notes = [*diff.notes.get(_key(e), []), *sorted({f"{f.rule.id} {f.rule.name}" for f in found})]
    return ", ".join(notes)


def summary(diff: Diff) -> str:
    counts = [
        (len(diff.added), "added"),
        (len(diff.changed), "changed"),
        (len(diff.removed), "removed"),
        (len(diff.proposed), "waiting for review"),
    ]
    return ", ".join(f"{n} {label}" for n, label in counts if n) or "no changes"


def render_text(diff: Diff) -> str:
    out = [f"Memory changes since {diff.base[:12]}: {summary(diff)}", ""]

    def block(title: str, mark: str, entries: list[Entry]) -> None:
        if not entries:
            return
        out.append(title)
        for e in entries:
            flags = _flags(diff, e)
            out.append(f"  {mark} {inline(e.id, 70):<16} {e.title}")
            out.append(f"    {inline(e.type, 20)}, {_scope(e)}, proposed by {_who(e)}")
            if e.approved_by:
                out.append(f"    approved by {inline(e.approved_by, 80)} on {inline(e.approved, 20)}")
            if flags:
                out.append(f"    ! {inline(flags, 300)}")
        out.append("")

    block("Added", "+", diff.added)
    if diff.changed:
        out.append("Changed")
        for c in diff.changed:
            out.append(f"  ~ {inline(c.new.id, 70):<16} {c.new.title}")
            out.append(f"    changed: {', '.join(c.fields)}")
            if "text" in c.fields:
                out.append(f"    was: {c.old.title}")
            flags = _flags(diff, c.new)
            if flags:
                out.append(f"    ! {inline(flags, 300)}")
        out.append("")
    block("Removed", "-", diff.removed)
    block("Waiting for review (not loaded by agents)", "?", diff.proposed)
    return "\n".join(out).rstrip("\n") + "\n"


def render_markdown(diff: Diff) -> str:
    """A summary for a pull request. Every value from an entry is escaped: entries are untrusted text."""
    if diff.empty:
        return "### Agent memory\n\nThis change does not touch what agents remember.\n"
    out = ["### Agent memory", "", f"This change alters what your agents are told: **{summary(diff)}**.", ""]
    rows: list[str] = []

    def row(mark: str, e: Entry, note: str = "") -> None:
        flags = _flags(diff, e)
        approver = e.approved_by.split("<")[0].strip()
        rows.append(
            f"| {mark} | {_md(e.title)} | {_md(e.type)} | {_md(_scope(e))} | {_md(_who(e))} | "
            f"{_md(approver) if approver else '-'} | {_md(note or flags) if (note or flags) else ''} |"
        )

    for e in diff.added:
        row("Added", e)
    for c in diff.changed:
        row("Changed", c.new, ", ".join(filter(None, [f"changed {', '.join(c.fields)}", _flags(diff, c.new)])))
    for e in diff.removed:
        row("Removed", e)
    for e in diff.proposed:
        row("Proposed", e, ", ".join(filter(None, ["not loaded until approved", _flags(diff, e)])))
    out += ["| | Memory | Type | Applies to | Proposed by | Approved by | Notes |", "|---|---|---|---|---|---|---|"]
    out += rows[:200]
    if len(rows) > 200:
        out.append(f"| | ...and {len(rows) - 200} more | | | | | |")
    out.append("")
    return "\n".join(out) + "\n"


def as_dict(diff: Diff) -> dict[str, object]:
    def one(e: Entry) -> dict[str, object]:
        return {
            "id": inline(e.id, 80),
            "path": inline(e.rel, 300),
            "title": e.title,
            "type": inline(e.type, 20),
            "paths": [inline(g, 300) for g in e.paths],
            "author": inline(e.author, 300),
            "source": inline(e.source, 300),
            "approved_by": inline(e.approved_by, 300),
            "findings": sorted({f.rule.id for f in diff.findings.get(_key(e), [])}),
            "notes": diff.notes.get(_key(e), []),
            "valid": not e.problems,
        }

    return {
        "base": diff.base,
        "added": [one(e) for e in diff.added],
        "changed": [{**one(c.new), "changed": c.fields} for c in diff.changed],
        "removed": [one(e) for e in diff.removed],
        "proposed": [one(e) for e in diff.proposed],
    }
