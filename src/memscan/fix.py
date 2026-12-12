"""`memscan fix`: delete hidden characters from agent files, safely.

Only characters the hidden-text detector reports are removed (see detectors.hidden.removals). Files keep their
encoding, byte-order mark, line endings and permissions, are rewritten atomically, and are skipped if they are not
valid text, so a fix can never corrupt a file.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .detectors.hidden import REMOVAL_NAMES, removals
from .discovery import MAX_BYTES, atomic_write_bytes, read_regular_file, sniff_encoding
from .models import AgentFile


@dataclass
class FileFix:
    path: str
    counts: Counter[str] = field(default_factory=Counter)
    lines: list[int] = field(default_factory=list)
    skipped: str | None = None
    new_bytes: bytes | None = None
    mode: int | None = None
    kept: int = 0  # hidden characters inside the block `memscan sync` generates, which is not rewritten here

    @property
    def changed(self) -> bool:
        return self.new_bytes is not None

    def describe(self) -> str:
        parts = []
        for cls, n in self.counts.most_common():
            one, many = REMOVAL_NAMES[cls]
            parts.append(f"{n} {one if n == 1 else many}")
        where = ", ".join(str(n) for n in self.lines[:8]) + (", …" if len(self.lines) > 8 else "")
        return f"{', '.join(parts)} on line{'s' if len(self.lines) != 1 else ''} {where}"


def plan(f: AgentFile) -> FileFix:
    """Work out the fix from the file as it is on disk now (not the possibly stale scanned copy)."""
    result = FileFix(f.display)
    try:
        raw = read_regular_file(f.path, MAX_BYTES)
        result.mode = f.path.stat().st_mode
    except (OSError, ValueError) as e:
        result.skipped = f"could not read it: {e}"
        return result
    bom, encoding = sniff_encoding(raw)  # as the scanner read it, so UTF-16 without a mark stays UTF-16
    try:
        text = raw[len(bom) :].decode(encoding)
    except UnicodeDecodeError:
        result.skipped = f"it is not valid {encoding.upper()}, so it was left untouched"
        return result
    spans = removals(text)
    # The block `memscan sync` writes into AGENTS.md or GEMINI.md is generated from approved memory. A fix
    # there would be undone by the next sync and fail the scan until then, so only the text around it is
    # cleaned; the caller says where the characters in the block come from.
    block = _generated_block(text)
    if block is not None:
        inside = [s for s in spans if block[0] <= s[0] < block[1]]
        result.kept = sum(end - start for start, end, _cls in inside)
        spans = [s for s in spans if s not in inside]
    if not spans:
        return result
    pieces, pos, line = [], 0, 1
    for start, end, cls in spans:
        pieces.append(text[pos:start])
        result.counts[cls] += end - start
        line += text.count("\n", pos, start)  # incremental: linear however many spans there are
        if not result.lines or result.lines[-1] != line:
            result.lines.append(line)
        pos = end
    pieces.append(text[pos:])
    result.new_bytes = bom + "".join(pieces).encode(encoding)
    return result


def _generated_block(text: str) -> tuple[int, int] | None:
    """(start, end) of the memscan memory block in a file's text, or None if it has no intact block."""
    from .memory import render  # noqa: PLC0415  (the store is only needed when a file has such a block)

    if not render.has_marker(text):
        return None
    try:
        parts = render.split_block(text)
    except render.BlockError:
        return None  # damaged markers: nothing here is generated any more, so nothing is protected
    if parts is None:
        return None
    before, _inside, after = parts
    return len(before), len(text) - len(after)


def apply(fix: FileFix, path: Path) -> None:
    if fix.new_bytes is not None:
        atomic_write_bytes(path, fix.new_bytes, fix.mode)
