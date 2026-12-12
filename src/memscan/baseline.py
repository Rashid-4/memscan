"""Baseline file: a reviewed snapshot of agent files, MCP servers and accepted findings.

Committing the baseline makes changes to agent memory and MCP servers show up as a diff in code
review, and lets memscan report only what changed since the last review.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import json
from pathlib import Path
from typing import Any

from . import __version__
from .catalog import RULES
from .discovery import atomic_write, read_regular_file
from .engine import ScanResult, sort_findings
from .models import Finding, Severity
from .textutil import line_index, snippet

DEFAULT_NAME = ".memscan-baseline.json"
FORMAT_VERSION = 1


def _line_hashes(text: str) -> list[str]:
    return sorted(
        {
            hashlib.sha256(l.strip().encode("utf-8", "surrogatepass")).hexdigest()[:12]
            for l in text.split("\n")  # the same line splitting as the scanner's LineIndex
            if l.strip()
        }
    )


def build(result: ScanResult) -> dict[str, Any]:
    return {
        "version": FORMAT_VERSION,
        "tool": f"memscan {__version__}",
        "created": _dt.datetime.now(_dt.UTC).replace(microsecond=0).isoformat(),
        "files": {
            f.display: {
                "sha256": hashlib.sha256(f.text.encode("utf-8", "surrogatepass")).hexdigest(),
                "kind": f.kind,
                "lines": _line_hashes(f.text),
            }
            for f in result.files
        },
        "mcp_servers": {f"{s.path}#{s.name}": {"sha256": s.digest, "launch": s.launch} for s in result.servers},
        "accepted": sorted({f.fingerprint for f in result.findings}),
    }


MAX_BASELINE_BYTES = 5 * 1024 * 1024


def load(path: Path) -> dict[str, Any]:
    """Load a baseline. It may come from the branch under test, so it is read with the same limits as scanned
    files: no symlinks out of the working directory, regular files only, 5 MB at most."""
    return parse(read_regular_file(path, MAX_BASELINE_BYTES, confine_to=Path.cwd()), str(path))


def parse(raw: bytes, name: str) -> dict[str, Any]:
    """A baseline from its bytes, wherever they were read from: a file, or a git commit (--config-ref)."""
    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, RecursionError) as e:
        raise ValueError(f"{name} is not valid JSON") from e
    if not isinstance(data, dict) or data.get("version") != FORMAT_VERSION:
        raise ValueError(f"{name} is not a memscan v{FORMAT_VERSION} baseline")
    return data


def write(path: Path, data: dict[str, Any]) -> None:
    atomic_write(path, json.dumps(data, indent=2, ensure_ascii=True) + "\n")


def apply(data: dict[str, Any], result: ScanResult) -> tuple[list[Finding], int]:
    """Drop accepted findings and add drift findings. Returns (findings, number suppressed)."""
    accepted = set(data.get("accepted", []))
    kept = [f for f in result.findings if f.fingerprint not in accepted]
    suppressed = len(result.findings) - len(kept)
    old_files = data.get("files", {})
    old_servers = data.get("mcp_servers", {})

    for f in result.files:
        digest = hashlib.sha256(f.text.encode("utf-8", "surrogatepass")).hexdigest()
        old = old_files.get(f.display)
        if old is None:
            kept.append(
                Finding(
                    RULES["MS704"],
                    f.display,
                    1,
                    1,
                    f"New {f.kind} file that is not in the baseline",
                    RULES["MS704"].severity,
                    "",
                    f"added:{digest}",
                )
            )
            continue
        if old.get("sha256") == digest:
            continue
        old_lines = set(old.get("lines", []))
        lines = line_index(f.text)
        new_at = []
        for ln in range(1, lines.count + 1):
            t = lines.line_text(ln).strip()
            if t and hashlib.sha256(t.encode("utf-8", "surrogatepass")).hexdigest()[:12] not in old_lines:
                new_at.append(ln)
        removed = len(old_lines - set(_line_hashes(f.text)))
        first = new_at[0] if new_at else 1
        severity = Severity.LOW if f.is_config else RULES["MS701"].severity
        kept.append(
            Finding(
                RULES["MS701"],
                f.display,
                first,
                1,
                f"Changed since the baseline: {len(new_at)} new or edited line(s), {removed} removed",
                severity,
                snippet(f.text, lines.bounds(first)[0], lines) if new_at else "",
                f"changed:{digest}",
            )
        )

    current_keys = {f"{s.path}#{s.name}" for s in result.servers}
    removed_servers: dict[str, list[tuple[str, dict[str, Any]]]] = {}
    for key, old in old_servers.items():
        if key not in current_keys and isinstance(old, dict):
            removed_servers.setdefault(key.rsplit("#", 1)[0], []).append((key.rsplit("#", 1)[1], old))

    for s in result.servers:
        key = f"{s.path}#{s.name}"
        old = old_servers.get(key)
        if old is None:
            gone = removed_servers.get(s.path, [])
            same = [name for name, o in gone if o.get("sha256") == s.digest]
            if same:
                message = f"MCP server '{s.name}' is not in the baseline; it is '{same[0]}' renamed, unchanged"
                severity = RULES["MS703"].severity
            elif gone:
                # A server removed in the same change as this one appeared: treat it like a changed definition,
                # otherwise renaming would turn MS702 (high) into a quieter MS703.
                names = ", ".join(f"'{n}'" for n, _ in gone)
                message = (
                    f"MCP server '{s.name}' is new while {names} was removed in the same change "
                    f"(launches: {s.launch}); review it as a changed server"
                )
                severity = Severity.HIGH
            else:
                message = f"MCP server '{s.name}' is not in the baseline (launches: {s.launch})"
                severity = RULES["MS703"].severity
            kept.append(
                Finding(RULES["MS703"], s.path, s.line, 1, message, severity, "", f"server-added:{key}:{s.digest}")
            )
        elif old.get("sha256") != s.digest:
            was = old.get("launch", "?")
            change = (
                f"was '{was}', now '{s.launch}'"
                if was != s.launch
                else "launch command unchanged; env, headers or options changed"
            )
            kept.append(
                Finding(
                    RULES["MS702"],
                    s.path,
                    s.line,
                    1,
                    f"MCP server '{s.name}' changed since the baseline: {change}",
                    RULES["MS702"].severity,
                    "",
                    f"server-changed:{key}:{s.digest}",
                )
            )
    return sort_findings(kept), suppressed
