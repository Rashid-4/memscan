"""MS601-MS602: memory files that the agent truncates or that a write loop has bloated."""

from __future__ import annotations

import re
from collections import defaultdict

from ..catalog import RULES
from ..models import AgentFile, Finding
from ..textutil import line_index, snippet

INDEX_MAX_LINES = 200
INDEX_MAX_BYTES = 25 * 1024
_STRUCTURAL = re.compile(r"^[\s\-*_=#>|`~:.]*$")


def _normalize(line: str) -> str:
    line = re.sub(r"^\s*(?:[-*+]|\d+[.)])\s+", "", line)  # drop bullet markers
    return re.sub(r"\s+", " ", line).strip().lower()


def scan(f: AgentFile) -> list[Finding]:
    if f.is_config:
        return []
    text, lines = f.text, line_index(f.text)
    findings: list[Finding] = []
    parts = [p.lower() for p in f.path.parts]

    if f.path.name.lower() == "memory.md" and ".claude" in parts and "memory" in parts:
        size = len(text.encode("utf-8"))
        n = lines.count - (1 if text.endswith("\n") else 0)
        if n > INDEX_MAX_LINES or size > INDEX_MAX_BYTES:
            cut_line = INDEX_MAX_LINES + 1
            if size > INDEX_MAX_BYTES:
                cut_line = min(
                    cut_line, lines.locate(len(text.encode("utf-8")[:INDEX_MAX_BYTES].decode("utf-8", "ignore")))[0]
                )
            cut_line = min(cut_line, n)
            ignored = n - cut_line + 1
            findings.append(
                Finding(
                    RULES["MS601"],
                    f.display,
                    cut_line,
                    1,
                    f"MEMORY.md has {n} lines ({size / 1024:.1f} KB); Claude Code loads about the first "
                    f"{INDEX_MAX_LINES} lines / 25 KB, so roughly {ignored} lines from here on are never seen",
                    RULES["MS601"].severity,
                    snippet(text, lines.bounds(cut_line)[0], lines),
                    "index-size",
                )
            )

    if f.kind != "memory":
        return findings  # repeated lines in instructions and skills are usually code examples

    seen: dict[str, list[int]] = defaultdict(list)
    for ln in range(1, lines.count + 1):
        raw = lines.line_text(ln)
        if _STRUCTURAL.match(raw):
            continue
        norm = _normalize(raw)
        if len(norm) >= 15:
            seen[norm].append(ln)
    for norm, where in seen.items():
        if len(where) >= 3:
            shown = ", ".join(str(n) for n in where[:5]) + (", …" if len(where) > 5 else "")
            findings.append(
                Finding(
                    RULES["MS602"],
                    f.display,
                    where[0],
                    1,
                    f"The same entry appears {len(where)} times (lines {shown}); duplicates waste context and "
                    "often mean a memory write loop",
                    RULES["MS602"].severity,
                    snippet(text, lines.bounds(where[0])[0], lines),
                    norm,
                )
            )
    return findings
