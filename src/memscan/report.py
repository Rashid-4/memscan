"""Text, JSON, SARIF, GitHub and Markdown output.

Everything that came from a scanned file passes through visible() (no invisible or control characters)
and the secret redactor before it is printed. Output that GitHub Actions reads is additionally protected
against workflow-command injection: a hostile file must not be able to emit '::set-output', '::add-mask'
or fake annotations by getting its text into the log.
"""

from __future__ import annotations

import html
import json
import re
import secrets
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from . import __version__
from .catalog import RULES
from .models import AgentFile, Finding, Rule, Severity

if TYPE_CHECKING:
    from .config import Config
from .textutil import visible

JSON_SCHEMA_VERSION = 1

_COLORS = {
    Severity.CRITICAL: "\033[1;97;41m",
    Severity.HIGH: "\033[1;31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[2m",
}
_RESET, _BOLD, _DIM = "\033[0m", "\033[1m", "\033[2m"
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}
_GITHUB_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "notice",
    Severity.INFO: "notice",
}
_SECURITY_SEVERITY = {
    Severity.CRITICAL: "9.5",
    Severity.HIGH: "8.0",
    Severity.MEDIUM: "5.5",
    Severity.LOW: "3.0",
    Severity.INFO: "1.0",
}


@dataclass
class Context:
    files: list[AgentFile]
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)
    fail_on: Severity | None = Severity.HIGH
    failing: bool = False
    suppressed: int = 0  # accepted in the baseline
    ignored: int = 0  # disabled or ignored by config
    hidden: int = 0  # below --min-severity
    baseline: str | None = None
    config: Config | None = None
    headline: str | None = None  # replaces "scanned N agent files" (used by `memscan mcp`)
    notes: list[str] = field(default_factory=list)  # extra lines under the header
    uninspected: int = 0  # MCP servers `memscan mcp` could not read: never a pass, whatever was found


_COMMAND_START = re.compile(r"(?m)(^|\r)([^\S\n]*)::")


def safe_lines(text: str) -> str:
    """Keep any line of output from being read as a GitHub Actions workflow command.

    The runner trims leading whitespace before it looks for '::', and it also accepts the older
    '##[command]' form anywhere in a line. Indenting is therefore not enough: both tokens are broken up."""
    return _COMMAND_START.sub(r"\1\2: :", text).replace("##[", "## [")


def json_text(payload: object) -> str:
    """JSON for stdout or a file: ASCII-only, with '##[' written as an escape inside strings. The decoded
    value is unchanged, and no line of it can be read as a workflow command in a CI log."""
    return json.dumps(payload, indent=2, ensure_ascii=True).replace("##[", "#\\u0023[") + "\n"


def summary_counts(findings: list[Finding]) -> dict[str, int]:
    c = Counter(f.severity for f in findings)
    return {s.label: c.get(s, 0) for s in sorted(Severity, reverse=True)}


def _config_note(ctx: Context) -> str | None:
    """Say what the config or options switched off, so a weakened scan is visible in every report."""
    cfg = ctx.config
    if cfg is None:
        return None
    parts = []
    if cfg.disable:
        parts.append(f"disables {', '.join(sorted(cfg.disable))}")
    if cfg.ignores:
        parts.append(f"{len(cfg.ignores)} path ignore(s)")
    if cfg.severity:
        parts.append(f"{len(cfg.severity)} severity override(s)")
    if cfg.exclude:
        parts.append(f"excludes {', '.join(cfg.exclude)}")
    memory = cfg.memory
    if memory.block_on != Severity.HIGH:
        parts.append(f"memory block-on {memory.block_on.label if memory.block_on is not None else 'never'}")
    if not memory.agents:
        parts.append("memory written for no agents")
    if not cfg.source and not parts:
        return None
    label = f"config {cfg.source}" if cfg.source else "options"
    return visible(label + (f": {'; '.join(parts)}" if parts else ""), 400)


def _summary_line(ctx: Context) -> str:
    parts = [f"{n} {label}" for label, n in summary_counts(ctx.findings).items() if n]
    line = "No findings." if not parts else "Found " + ", ".join(parts) + "."
    if ctx.hidden:
        line += f" {ctx.hidden} below --min-severity not shown."
    if ctx.suppressed:
        line += f" {ctx.suppressed} accepted in baseline."
    if ctx.ignored:
        line += f" {ctx.ignored} ignored by config."
    if ctx.uninspected:
        line += f" {ctx.uninspected} MCP server{'s' if ctx.uninspected != 1 else ''} could not be inspected."
    return line


def _verdict(ctx: Context) -> tuple[str, bool]:
    """(the words that end the summary, whether they say it failed). A server that could not be inspected
    is a failure of its own: nothing is known about what it publishes."""
    if ctx.fail_on is not None and ctx.failing:
        return f"FAIL (--fail-on {ctx.fail_on.label})", True
    if ctx.uninspected:
        return "FAIL (not every server could be inspected)", True
    return (f"pass (--fail-on {ctx.fail_on.label})", False) if ctx.fail_on is not None else ("", False)


def render_text(ctx: Context, *, color: bool) -> str:
    def paint(s: str, code: str) -> str:
        return f"{code}{s}{_RESET}" if color else s

    n = len(ctx.files)
    subject = ctx.headline or f"scanned {n} agent file{'s' if n != 1 else ''}"
    header = paint(f"memscan {__version__}", _BOLD) + f" · {subject}"
    header += f" · baseline {visible(ctx.baseline, 200)}" if ctx.baseline else ""
    out = [header]
    out.extend(paint(f"  {visible(n_, 300)}", _DIM) for n_ in ctx.notes)
    note = _config_note(ctx)
    if note:
        out.append(paint(note, _DIM))
    out.extend(paint(f"warning: {visible(w, 300)}", _DIM) for w in ctx.warnings)
    out.append("")

    kinds = {f.display: f.kind for f in ctx.files}
    by_path: dict[str, list[Finding]] = {}
    for f in ctx.findings:
        by_path.setdefault(f.path, []).append(f)
    for path in sorted(by_path, key=lambda p: (-max(f.severity for f in by_path[p]), p)):
        kind = kinds.get(path, "")
        out.append(paint(visible(path, 200), _BOLD) + (paint(f"  ({kind})", _DIM) if kind else ""))
        for f in sorted(by_path[path], key=lambda f: (f.line, -f.severity)):
            sev = f"{f.severity.label.upper():<8}"
            loc = f"{f.line}:{f.column}"
            out.append(
                f"  {paint(sev, _COLORS[f.severity])} {loc:<8} {paint(f.rule.id, _DIM)}  {visible(f.message, 400)}"
            )
            if f.snippet:
                out.append(f"  {'':8} {'':8}       {paint('│ ' + f.snippet, _DIM)}")
        out.append("")

    line = _summary_line(ctx)
    verdict, failed = _verdict(ctx)
    if verdict:
        line += " " + paint(verdict, _COLORS[Severity.HIGH] if failed else _BOLD)
    out.append(line)
    if ctx.findings:
        out.append(paint("Run 'memscan rules RULE' for what a rule means and how to fix it.", _DIM))
    return safe_lines("\n".join(out)) + "\n"


def _gh_escape_data(s: str) -> str:
    return s.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _gh_escape_prop(s: str) -> str:
    return _gh_escape_data(s).replace(":", "%3A").replace(",", "%2C")


def render_github(ctx: Context) -> str:
    """The text report with workflow commands suspended, then one annotation per finding."""
    token = secrets.token_hex(16)
    out = [f"::stop-commands::{token}", render_text(ctx, color=False).rstrip("\n"), f"::{token}::"]
    for f in ctx.findings:
        props = [
            f"file={_gh_escape_prop(visible(f.path, 500))}",
            f"line={max(f.line, 1)}",
            f"col={max(f.column, 1)}",
            f"title={_gh_escape_prop(f'{f.rule.id} {f.rule.name}')}",
        ]
        out.append(f"::{_GITHUB_LEVEL[f.severity]} {','.join(props)}::{_gh_escape_data(visible(f.message, 1000))}")
    return "\n".join(out) + "\n"


_MD_PUNCT = re.compile(r"([\\`*_\[\]()~])")


def _md(s: str) -> str:
    """Text for a Markdown table cell that renders literally: no HTML, emphasis, links or autolinks."""
    text = _MD_PUNCT.sub(r"\\\1", visible(s, 500).replace("\n", " ").replace("\r", " "))
    text = html.escape(text, quote=True).replace("|", "&#124;").replace(":", "&#58;")
    return re.sub(r"(?i)\bwww\.", "www&#46;", text)


def render_markdown(ctx: Context) -> str:
    verdict = ""
    if ctx.fail_on is not None or ctx.uninspected:
        verdict = " **Failed.**" if ctx.failing or ctx.uninspected else " Passed."
    out = [
        f"### memscan {__version__}",
        "",
        f"Scanned {len(ctx.files)} agent files. {_md(_summary_line(ctx))}{verdict}",
        "",
    ]
    if ctx.findings:
        out += ["| Severity | Rule | Location | Finding |", "|---|---|---|---|"]
        for f in ctx.findings[:200]:
            out.append(
                f"| {f.severity.label} | {f.rule.id} {f.rule.name} | {_md(f.path)}:{f.line} | "
                f"{_md(visible(f.message, 300))} |"
            )
        if len(ctx.findings) > 200:
            out.append(f"| | | | …and {len(ctx.findings) - 200} more |")
        out.append("")
    return "\n".join(out) + "\n"


def _finding_dict(f: Finding) -> dict[str, Any]:
    return {
        "rule_id": f.rule.id,
        "rule": f.rule.name,
        "category": f.rule.category,
        "severity": f.severity.label,
        "path": f.path,
        "line": f.line,
        "column": f.column,
        "message": visible(f.message, 1000),
        "snippet": f.snippet,
        "fingerprint": f.fingerprint,
    }


def render_json(ctx: Context) -> str:
    return (
        json.dumps(
            {
                "schema_version": JSON_SCHEMA_VERSION,
                "tool": "memscan",
                "version": __version__,
                "files_scanned": [{"path": f.display, "kind": f.kind} for f in ctx.files],
                "summary": summary_counts(ctx.findings),
                "failed": ctx.failing or bool(ctx.uninspected),
                "fail_on": ctx.fail_on.label if ctx.fail_on is not None else "never",
                **({"servers_not_inspected": ctx.uninspected} if ctx.uninspected else {}),
                "suppressed_by_baseline": ctx.suppressed,
                "ignored_by_config": ctx.ignored,
                "hidden_below_min_severity": ctx.hidden,
                "warnings": [visible(w, 300) for w in ctx.warnings],
                "findings": [_finding_dict(f) for f in ctx.findings],
            },
            indent=2,
            ensure_ascii=True,
        ).replace("##[", "#\\u0023[")  # see json_text()
        + "\n"
    )


def _uri(path: str) -> dict[str, Any]:
    if re.match(r"^[A-Za-z]:[/\\]", path):
        return {"uri": PureWindowsPath(path).as_uri()}
    if path.startswith(("/", "~/")):
        return {"uri": Path(path).expanduser().as_uri()}
    return {"uri": quote(path, safe="/~-._"), "uriBaseId": "%SRCROOT%"}


def render_sarif(findings: list[Finding]) -> str:
    used = sorted({f.rule.id for f in findings})
    rules = [RULES[r] for r in used]
    index = {r.id: i for i, r in enumerate(rules)}
    return (
        json.dumps(
            {
                "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {
                            "driver": {
                                "name": "memscan",
                                "version": __version__,
                                "semanticVersion": __version__,
                                "rules": [
                                    {
                                        "id": r.id,
                                        "name": r.name,
                                        "shortDescription": {"text": r.summary},
                                        "fullDescription": {"text": r.help},
                                        "help": {"text": r.help},
                                        "defaultConfiguration": {"level": _SARIF_LEVEL[r.severity]},
                                        "properties": {
                                            "tags": ["security", r.category],
                                            "precision": "medium",
                                            "security-severity": _SECURITY_SEVERITY[r.severity],
                                        },
                                    }
                                    for r in rules
                                ],
                            }
                        },
                        "results": [
                            {
                                "ruleId": f.rule.id,
                                "ruleIndex": index[f.rule.id],
                                "level": _SARIF_LEVEL[f.severity],
                                "message": {"text": visible(f.message, 1000)},
                                "locations": [
                                    {
                                        "physicalLocation": {
                                            "artifactLocation": _uri(f.path),
                                            "region": {"startLine": max(f.line, 1), "startColumn": max(f.column, 1)},
                                        }
                                    }
                                ],
                                "partialFingerprints": {"memscan/v1": f.fingerprint},
                                "properties": {"severity": f.severity.label},
                            }
                            for f in findings
                        ],
                    }
                ],
            },
            indent=2,
            ensure_ascii=True,
        ).replace("##[", "#\\u0023[")  # see json_text()
        + "\n"
    )


def render_rules_text(rules: list[Rule] | None = None) -> str:
    out = []
    for r in rules if rules is not None else list(RULES.values()):
        out.append(f"{r.id}  {r.name}  [{r.category}, default {r.severity.label}]")
        out.append(f"       {r.summary}.")
        out.append(f"       {r.help}")
        out.append("")
    return "\n".join(out)
