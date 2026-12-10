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
from .discovery import MAX_BYTES, atomic_write_bytes, read_regular_file
from .models import AgentFile

_BOMS = ((b"\xef\xbb\xbf", "utf-8"), (b"\xff\xfe", "utf-16-le"), (b"\xfe\xff", "utf-16-be"))


@dataclass
class FileFix:
    path: str
    counts: Counter[str] = field(default_factory=Counter)
    lines: list[int] = field(default_factory=list)
    skipped: str | None = None
    new_bytes: bytes | None = None
    mode: int | None = None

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
    bom, encoding = b"", "utf-8"
    for prefix, enc in _BOMS:
        if raw.startswith(prefix):
            bom, encoding = prefix, enc
            break
    try:
        text = raw[len(bom) :].decode(encoding)
    except UnicodeDecodeError:
        result.skipped = f"it is not valid {encoding.upper()}, so it was left untouched"
        return result
    spans = removals(text)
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


def apply(fix: FileFix, path: Path) -> None:
    if fix.new_bytes is not None:
        atomic_write_bytes(path, fix.new_bytes, fix.mode)
