"""Memory shared between repositories.

A source is another repository's memory store: a directory on disk or a git remote pinned to a ref.
`memscan pull` copies that store's approved entries into .memory/shared/<name>/ and records a digest in
.memory/sources.lock. A source is in effect only while its files match that digest: the store loads shared
memory through the same listing the digest covers, so a file added, changed or renamed there is not
rendered and is reported, offline, by the scan.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from pathlib import Path

from ..config import Source
from ..discovery import atomic_write
from . import entry as entry_mod
from . import gitutil
from .entry import Entry, today
from .store import (
    DECISIONS,
    ENTRIES,
    LOCK,
    LOCK_VERSION,
    MAX_ENTRIES,
    MAX_LOG_BYTES,
    SHARED,
    STORE_DIR,
    Store,
    StoreError,
    _is_real_dir,
    approvals_in,
    parse_decisions,
    read_lock,
    scan_text,
    shared_digest,
    shared_listing,
)

__all__ = ["LOCK", "pull", "verify"]


def verify(store: Store) -> list[str]:
    """Reasons a shared source is not in effect. Empty when every source matches its lock."""
    problems: list[str] = []
    lock = read_lock(store.dir)
    configured = {s.name for s in store.settings.sources}
    shared = store.dir / SHARED
    on_disk: set[str] = set()
    if _is_real_dir(shared):
        try:
            with os.scandir(shared) as it:
                on_disk = {d.name for d in it if not d.is_symlink() and d.is_dir(follow_symlinks=False)}
        except OSError:
            pass
    for name in sorted(on_disk):
        where = f"{STORE_DIR}/{SHARED}/{name}"
        if name not in configured:
            problems.append(f"{where} is not a [[memory.source]] in the config; shared memory must come from 'pull'")
        elif not isinstance(lock.get(name), dict) or not isinstance(lock[name].get("digest"), str):
            problems.append(f"{where} has no entry in {STORE_DIR}/{LOCK}; run 'memscan pull'")
        elif name not in store.shared_ok:
            problems.append(f"{where} was changed after it was pulled; run 'memscan pull' and review the diff")
    for name in sorted(configured - on_disk):
        if isinstance(lock.get(name), dict) and lock[name].get("entries") == 0:
            continue  # pulled, and the source had nothing to share
        problems.append(f"the memory source '{name}' is configured but has not been pulled; run 'memscan pull'")
    return problems


def _from_git(source: Source, tmp: Path) -> tuple[list[Entry], str, int]:
    bare = tmp / "repo.git"
    bare.mkdir()
    commit = gitutil.clone_bare(source.git, source.ref, bare)
    blobs = gitutil.files_at(bare, commit, f"{STORE_DIR}/{ENTRIES}")
    log = gitutil.file_at(bare, commit, f"{STORE_DIR}/{DECISIONS}", MAX_LOG_BYTES)
    approvals = approvals_in(parse_decisions(log or b""))
    entries = [
        entry_mod.parse(data.decode("utf-8", "replace"), state="approved", rel=name) for name, data in blobs.items()
    ]
    # Invalid entries are returned too, so the caller can say how many it skipped.
    usable = [
        e for e in entries if e.problems or (e.approved_by and e.approved and approvals.get(e.fingerprint) == e.id)
    ]
    return usable, commit, len(entries) - len(usable)


def _from_path(source: Source, store: Store) -> tuple[list[Entry], str, int]:
    root = Path(os.path.abspath(store.root / source.path))
    if not _is_real_dir(root / STORE_DIR):
        raise StoreError(f"source '{source.name}': {source.path} has no {STORE_DIR} directory")
    if root == store.root:
        raise StoreError(f"source '{source.name}' points at this repository")
    other = Store(root)
    usable = [e for e in other.approved if e.problems or other.is_approved(e)]
    return usable, "", len(other.approved) - len(usable)


def pull(store: Store, only: set[str] | None = None) -> list[str]:
    """Refresh every configured source. Returns one line per source describing what happened."""
    notes: list[str] = []
    lock = read_lock(store.dir)
    known = {s.name for s in store.settings.sources}
    for name in sorted((only or set()) - known):
        raise StoreError(f"no [[memory.source]] named '{name}' in the config")
    shared = store.dir / SHARED
    if not _is_real_dir(store.dir) or (os.path.lexists(shared) and not _is_real_dir(shared)):
        raise StoreError(f"{STORE_DIR}/{SHARED} is a symlink or a file; refusing to write through it")

    for source in store.settings.sources:
        if only and source.name not in only:
            continue
        with tempfile.TemporaryDirectory(prefix="memscan-pull-") as tmp:
            try:
                reader = _from_git(source, Path(tmp)) if source.git else _from_path(source, store)
                found, commit, unapproved = reader
            except gitutil.GitError as err:
                raise StoreError(f"source '{source.name}': {err}") from None
        files: dict[str, bytes] = {}
        skipped = 0
        for e in found:
            name = f"{e.id}.md"  # ids are short, lower-case and unique, so names cannot collide or differ by case
            if e.problems or name in files or len(files) >= MAX_ENTRIES:
                skipped += 1
                continue
            text = entry_mod.dump(e)
            blocking = store.blocking(scan_text(text, f"{source.name}:{name}"))
            if blocking:
                worst = blocking[0]
                raise StoreError(
                    f"source '{source.name}': {e.id} has a blocking finding ({worst.rule.id} "
                    f"{worst.rule.name}); nothing was pulled from this source"
                )
            files[name] = text.encode("utf-8", "replace")

        target = shared / source.name
        if os.path.lexists(target) and not _is_real_dir(target):
            raise StoreError(f"{STORE_DIR}/{SHARED}/{source.name} is a symlink or a file; refusing to replace it")
        before, _extras = shared_listing(target)
        shared.mkdir(exist_ok=True)
        # Build the new copy beside the old one and swap, so a failure never leaves half a source behind.
        staging = shared / f".pull-{source.name}-{os.getpid()}"
        if os.path.lexists(staging):
            shutil.rmtree(staging)
        try:
            if files:
                staging.mkdir()
                for name, data in files.items():
                    atomic_write(staging / name, data.decode("utf-8"))
            if _is_real_dir(target):
                shutil.rmtree(target)
            if files:
                os.replace(staging, target)
        finally:
            if os.path.lexists(staging):
                shutil.rmtree(staging, ignore_errors=True)
        lock[source.name] = {
            "from": source.git or source.path,
            "ref": source.ref,
            "commit": commit,
            "digest": shared_digest(files),
            "entries": len(files),
            "pulled": today().isoformat(),
        }
        added = len(files.keys() - before.keys())
        removed = len(before.keys() - files.keys())
        changed = sum(1 for k in files.keys() & before.keys() if files[k] != before[k].replace(b"\r\n", b"\n"))
        at = f" at {commit[:12]}" if commit else ""
        note = f"{source.name}: {len(files)} memories{at} ({added} new, {changed} changed, {removed} removed)"
        if skipped:
            note += f"; skipped {skipped} that are invalid or repeat an id"
        if unapproved:
            note += f"; left out {unapproved} with no approval on record at the source"
        notes.append(note)

    if store.settings.sources:
        payload = {"version": LOCK_VERSION, "sources": {k: lock[k] for k in sorted(lock) if k in known}}
        target_lock = store.dir / LOCK
        if (os.path.lexists(target_lock) and not target_lock.is_file()) or target_lock.is_symlink():
            raise StoreError(f"{STORE_DIR}/{LOCK} is not a regular file; refusing to write through it")
        atomic_write(target_lock, json.dumps(payload, indent=2, ensure_ascii=True) + "\n")
    store.load()
    return notes
