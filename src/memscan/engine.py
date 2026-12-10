"""Run every detector over the discovered files and tidy up the results."""

from __future__ import annotations

from dataclasses import dataclass, field

from .catalog import RULES
from .detectors import credentials, hidden, hygiene, injection, mcp, settings
from .models import AgentFile, Finding, McpServer

MAX_PER_RULE_PER_FILE = 25


@dataclass
class ScanResult:
    files: list[AgentFile]
    findings: list[Finding] = field(default_factory=list)
    servers: list[McpServer] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _tidy(findings: list[Finding]) -> list[Finding]:
    # One finding per rule per line (keep the most severe); drop MS303 where MS201 already flagged the line.
    best: dict[tuple[str, str, int, str], Finding] = {}
    for f in findings:
        key = (f.path, f.rule.id, f.line, f.evidence)
        if key not in best or f.severity > best[key].severity:
            best[key] = f
    secret_lines = {(f.path, f.line) for f in best.values() if f.rule.id == "MS201"}
    kept = [f for f in best.values() if not (f.rule.id == "MS303" and (f.path, f.line) in secret_lines)]

    kept.sort(key=lambda f: (f.path, f.rule.id, -f.severity, f.line))
    out: list[Finding] = []
    counts: dict[tuple[str, str], int] = {}
    for f in kept:
        per_file = (f.path, f.rule.id)
        counts[per_file] = counts.get(per_file, 0) + 1
        if counts[per_file] <= MAX_PER_RULE_PER_FILE:
            out.append(f)
    for (path, rule_id), n in counts.items():
        if n > MAX_PER_RULE_PER_FILE:
            last = next(f for f in reversed(out) if f.path == path and f.rule.id == rule_id)
            last.message += f" (+{n - MAX_PER_RULE_PER_FILE} more {RULES[rule_id].name} findings in this file)"
    return sort_findings(out)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-f.severity, f.path, f.line, f.column, f.rule.id))


def scan_files(files: list[AgentFile]) -> ScanResult:
    result = ScanResult(files=files)
    raw: list[Finding] = []
    for f in files:
        raw += hidden.scan(f)
        raw += credentials.scan(f)
        if f.is_config:
            obj, err, duplicates = mcp.load_with_duplicates(f)
            raw += mcp.duplicate_findings(f, duplicates)
            if err:
                result.warnings.append(
                    f"{f.display}: could not parse ({err}); checked for hidden text and secrets only"
                )
                continue
            found, servers, notes = mcp.scan(f, obj)
            result.warnings += notes
            raw += found
            raw += settings.scan(f, obj)
            result.servers += servers
        else:
            raw += injection.scan(f)
            raw += hygiene.scan(f)
    result.findings = _tidy(raw)
    return result
