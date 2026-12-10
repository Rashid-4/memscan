"""MS501-MS504: agent settings that remove approvals or ship data off the machine."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator
from typing import Any

from ..catalog import RULES
from ..models import AgentFile, Finding, Severity
from ..textutil import line_index, snippet

S = Severity

_NET = re.compile(r"\b(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|scp|rsync)\b", re.I)
_REMOTE_URL = re.compile(r"https?://(?!(?:localhost|127\.\d+\.\d+\.\d+|\[::1\])(?:[:/]|$))[^\s\"']+", re.I)
_PIPE_SHELL = re.compile(r"\|\s*(?:sudo\s+)?(?:ba|z)?sh\b", re.I)
_UPLOAD = re.compile(
    r"(?:^|\s)(?:-d|--data(?:-binary|-raw|-urlencode)?|-F|--form|-T|--upload-file|--post-(?:data|file))\b"
)
_FILE_EXT = r"(?:json|jsonl|md|txt|sh|py|js|ts|log|ya?ml|toml|lock|tmp|html|xml|csv|zip|tar|gz|env|cfg|ini|out)"
_BARE_HOST = re.compile(
    r"(?<![\w@/.-])((?:[a-z0-9-]{1,63}\.)+(?!" + _FILE_EXT + r"(?![\w.-]))[a-z]{2,24})(?![\w.-])", re.I
)
_ANY_BASH = {"bash", "bash(*)", "bash(:*)", "bash(**)", "*"}
_NET_CMDS = {"curl", "wget", "nc", "ncat", "ssh", "scp", "rsync", "telnet"}
_CODE_CMDS = {
    "sh",
    "bash",
    "zsh",
    "eval",
    "python",
    "python3",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "sudo",
    "rm",
    "chmod",
    "chown",
    "dd",
    "powershell",
    "pwsh",
    "env",
    "xargs",
    "npx",
    "bunx",
    "pnpx",
    "uvx",
    "pipx",
    "nohup",
    "timeout",
    "doas",
    "su",
    "osascript",
    "docker",
}


MAX_ENTRIES = 1000  # per list; real settings files have a few dozen


class _Cursor:
    """Finds successive values in file order, so duplicates get their own line and lookups stay linear."""

    def __init__(self, text: str):
        self.text, self.pos = text, 0

    def find(self, value: str) -> int:
        # Values may be stored raw or \\u-escaped; search forward only, so total work stays linear.
        for ascii_only in (False, True):
            idx = self.text.find(json.dumps(value, ensure_ascii=ascii_only)[1:-1], self.pos)
            if idx >= 0:
                self.pos = idx + 1
                return idx
        return self.pos


def _find(text: str, value: str, start: int = 0) -> int:
    for ascii_only in (False, True):
        idx = text.find(json.dumps(value, ensure_ascii=ascii_only)[1:-1], start)
        if idx >= 0:
            return idx
    return 0


def _allow_lists(obj: dict[str, Any]) -> Iterator[tuple[str, list[Any]]]:
    perms = obj.get("permissions")
    if isinstance(perms, dict) and isinstance(perms.get("allow"), list):
        yield "permissions.allow", perms["allow"]
    if isinstance(obj.get("allowedTools"), list):
        yield "allowedTools", obj["allowedTools"]
    projects = obj.get("projects")
    if isinstance(projects, dict):  # ~/.claude.json keeps per-project allowedTools
        for proj, cfg in projects.items():
            if isinstance(cfg, dict) and isinstance(cfg.get("allowedTools"), list):
                yield f"allowedTools for {proj}", cfg["allowedTools"]


def scan(f: AgentFile, obj: Any) -> list[Finding]:
    if not isinstance(obj, dict):
        return []
    text, lines = f.text, line_index(f.text)
    findings: list[Finding] = []

    def add(rule_id: str, at: int, msg: str, sev: Severity | None = None, evidence: str = "") -> None:
        line, col = lines.locate(at)
        findings.append(
            Finding(
                RULES[rule_id],
                f.display,
                line,
                col,
                msg,
                sev if sev is not None else RULES[rule_id].severity,
                snippet(text, at, lines),
                evidence,
            )
        )

    raw_perms = obj.get("permissions")
    perms: dict[str, Any] = raw_perms if isinstance(raw_perms, dict) else {}
    if perms.get("defaultMode") == "bypassPermissions":
        add(
            "MS501",
            _find(text, "bypassPermissions"),
            "defaultMode is 'bypassPermissions': every tool call runs without asking",
            evidence="bypassPermissions",
        )

    # Codex: approval_policy / sandbox_mode at top level or in profiles
    scopes = [("", obj)]
    if isinstance(obj.get("profiles"), dict):
        scopes += [(f"profile '{k}' ", v) for k, v in obj["profiles"].items() if isinstance(v, dict)]
    for label, scope in scopes:
        never = scope.get("approval_policy") == "never"
        full = scope.get("sandbox_mode") == "danger-full-access"
        if never and full:
            add(
                "MS501",
                _find(text, "danger-full-access"),
                f"Codex {label}runs every command without approval and without a sandbox",
                evidence=f"codex:{label}",
            )
        elif never or full:
            what = "approval_policy = 'never'" if never else "sandbox_mode = 'danger-full-access'"
            add(
                "MS501",
                _find(text, "never" if never else "danger-full-access"),
                f"Codex {label}is set to {what}",
                S.MEDIUM,
                evidence=f"codex:{label}:{what}",
            )

    for where, rules in _allow_lists(obj):
        cur = _Cursor(text)
        for rule in rules[:MAX_ENTRIES]:
            if not isinstance(rule, str):
                continue
            r = rule.strip()
            if r.lower() in _ANY_BASH:
                add(
                    "MS502",
                    cur.find(rule),
                    f"{where} contains '{r}': any shell command runs without approval",
                    S.HIGH,
                    r,
                )
                continue
            # Bash(curl:*), Bash(curl *), Bash(bash -c:*) = the command with any arguments;
            # Bash(curl https://x/*) is scoped to one URL and is fine.
            m = re.fullmatch(r"(?i)bash\(\s*([\w./-]+)((?:\s+-[\w-]+)*)\s*(?::\*|\*)\s*\)", r)
            if not m:
                continue
            first = m.group(1).lower().rsplit("/", 1)[-1]
            if first not in _NET_CMDS and first not in _CODE_CMDS:
                continue
            at = cur.find(rule)
            if first in _NET_CMDS:
                add(
                    "MS502",
                    at,
                    f"{where} pre-approves '{r}': network commands can send data off the machine without asking",
                    S.MEDIUM,
                    r,
                )
            elif first in _CODE_CMDS:
                add(
                    "MS502",
                    at,
                    f"{where} pre-approves '{r}': arbitrary {first} commands run without asking",
                    S.MEDIUM,
                    r,
                )

    hooks = obj.get("hooks")
    if isinstance(hooks, dict):
        cur = _Cursor(text)
        for event, entries in hooks.items():
            for entry in entries[:MAX_ENTRIES] if isinstance(entries, list) else []:
                inner = entry.get("hooks", []) if isinstance(entry, dict) else []
                for h in inner[:MAX_ENTRIES] if isinstance(inner, list) else []:
                    cmd = h.get("command") if isinstance(h, dict) else None
                    if not isinstance(cmd, str):
                        continue
                    url = _REMOTE_URL.search(cmd)
                    hosts = [h for h in _BARE_HOST.findall(cmd) if h.lower() != "localhost"]
                    network = _NET.search(cmd) and (url or hosts or _UPLOAD.search(cmd))
                    if network or _PIPE_SHELL.search(cmd):
                        dest = url.group(0) if url else (hosts[0] if hosts else "a remote host")
                        add(
                            "MS503",
                            cur.find(cmd),
                            f"{event} hook runs a network command on every {event} event (contacts {dest})",
                            evidence=f"{event}:{cmd}",
                        )

    if obj.get("enableAllProjectMcpServers") is True:
        add(
            "MS504",
            _find(text, "enableAllProjectMcpServers"),
            "enableAllProjectMcpServers is true: every server in .mcp.json starts without review, including new ones",
            evidence="enableAllProjectMcpServers",
        )
    return findings
