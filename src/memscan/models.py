from __future__ import annotations

import hashlib
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: str) -> Severity:
        try:
            return cls[value.strip().upper()]
        except KeyError:
            names = ", ".join(s.label for s in cls)
            raise ValueError(f"unknown severity {value!r} (use one of: {names})") from None

    @property
    def label(self) -> str:
        return self.name.lower()

    def bump(self) -> Severity:
        return Severity(min(int(self) + 1, int(Severity.CRITICAL)))


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    severity: Severity
    summary: str
    help: str


# File kinds. "Text" kinds are read by the agent as instructions or memory;
# "config" kinds are parsed as JSON/TOML.
TEXT_KINDS = ("instructions", "memory", "skill", "config-text")
CONFIG_KINDS = ("mcp-config", "agent-settings")


@dataclass
class AgentFile:
    path: Path
    display: str
    kind: str
    text: str

    @property
    def is_config(self) -> bool:
        return self.kind in CONFIG_KINDS


@dataclass
class Finding:
    rule: Rule
    path: str
    line: int
    column: int
    message: str
    severity: Severity
    snippet: str = ""
    # Stable text used for the fingerprint, so accepted findings survive line moves.
    # Never shown to the user; for secrets it is a hash of the value.
    evidence: str = ""

    @property
    def fingerprint(self) -> str:
        raw = f"{self.rule.id}\x00{self.path}\x00{self.evidence or self.message}"
        return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()[:20]


@dataclass
class McpServer:
    path: str
    name: str
    launch: str
    digest: str
    line: int
