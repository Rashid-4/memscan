"""Project configuration: .memscan.toml or [tool.memscan] in pyproject.toml.

    fail-on = "high"
    min-severity = "low"
    include = ["prompts/**/*.md"]
    exclude = ["tests/fixtures/*"]
    disable = ["MS304"]
    baseline = ".memscan-baseline.json"

    [severity]
    MS404 = "high"

    [[ignore]]
    rules = ["MS405"]
    paths = ["docs/*"]
    reason = "The docs explain these flags"

Command-line options override the file. Unknown keys and rule IDs are errors, so typos never silently
turn a check off.
"""

from __future__ import annotations

import fnmatch
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .catalog import RULES
from .discovery import read_regular_file
from .models import Finding, Severity

CONFIG_NAME = ".memscan.toml"
_KEYS = {"fail-on", "min-severity", "include", "exclude", "disable", "baseline", "severity", "ignore"}
_IGNORE_KEYS = {"rules", "paths", "reason"}


class ConfigError(ValueError):
    pass


@dataclass
class Ignore:
    rules: frozenset[str]  # empty = every rule
    paths: tuple[str, ...]
    reason: str

    def matches(self, f: Finding) -> bool:
        if self.rules and f.rule.id not in self.rules:
            return False
        return any(fnmatch.fnmatch(f.path, g) for g in self.paths)


@dataclass
class Config:
    source: str | None = None
    fail_on: Severity | None = Severity.HIGH
    min_severity: Severity | None = Severity.LOW
    include: list[str] = field(default_factory=list)
    exclude: list[str] = field(default_factory=list)
    disable: frozenset[str] = frozenset()
    severity: dict[str, Severity] = field(default_factory=dict)
    ignores: list[Ignore] = field(default_factory=list)
    baseline: str | None = None


def parse_level(value: Any, where: str) -> Severity | None:
    if not isinstance(value, str):
        raise ConfigError(f"{where}: expected a severity name, got {value!r}")
    if value.lower() == "never":
        return None
    try:
        return Severity.parse(value)
    except ValueError as e:
        raise ConfigError(f"{where}: {e}") from None


def parse_rule_ids(values: Any, where: str) -> frozenset[str]:
    if isinstance(values, str):
        values = [v for v in values.replace(",", " ").split() if v]
    if not isinstance(values, list) or not all(isinstance(v, str) for v in values):
        raise ConfigError(f"{where}: expected a list of rule IDs")
    ids = {v.strip().upper() for v in values}
    unknown = sorted(ids - RULES.keys())
    if unknown:
        raise ConfigError(f"{where}: unknown rule ID(s) {', '.join(unknown)} (see 'memscan rules')")
    return frozenset(ids)


def _str_list(value: Any, where: str) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise ConfigError(f"{where}: expected a list of strings")
    return list(value)


def from_dict(data: dict[str, Any], source: str) -> Config:
    unknown = sorted(set(data) - _KEYS)
    if unknown:
        raise ConfigError(f"{source}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(_KEYS))}")
    cfg = Config(source=source)
    if "fail-on" in data:
        cfg.fail_on = parse_level(data["fail-on"], f"{source}: fail-on")
    if "min-severity" in data:
        cfg.min_severity = parse_level(data["min-severity"], f"{source}: min-severity")
    if "include" in data:
        cfg.include = _str_list(data["include"], f"{source}: include")
    if "exclude" in data:
        cfg.exclude = _str_list(data["exclude"], f"{source}: exclude")
    if "disable" in data:
        cfg.disable = parse_rule_ids(data["disable"], f"{source}: disable")
    if "baseline" in data:
        if not isinstance(data["baseline"], str):
            raise ConfigError(f"{source}: baseline: expected a file path")
        cfg.baseline = data["baseline"]
    sev = data.get("severity", {})
    if not isinstance(sev, dict):
        raise ConfigError(f'{source}: [severity] must be a table of RULE = "level"')
    for rule_id, level in sev.items():
        (rid,) = parse_rule_ids([rule_id], f"{source}: [severity]")
        parsed = parse_level(level, f"{source}: [severity] {rid}")
        if parsed is None:
            raise ConfigError(f"{source}: [severity] {rid}: use 'disable' to turn a rule off")
        cfg.severity[rid] = parsed
    ignores = data.get("ignore", [])
    if not isinstance(ignores, list):
        raise ConfigError(f"{source}: use [[ignore]] tables")
    for i, entry in enumerate(ignores, 1):
        where = f"{source}: [[ignore]] #{i}"
        if not isinstance(entry, dict):
            raise ConfigError(f"{where}: expected a table")
        bad = sorted(set(entry) - _IGNORE_KEYS)
        if bad:
            raise ConfigError(f"{where}: unknown key(s) {', '.join(bad)}")
        paths = _str_list(entry.get("paths", []), f"{where}: paths")
        reason = entry.get("reason", "")
        if not paths:
            raise ConfigError(f"{where}: 'paths' is required (use 'disable' to turn a rule off everywhere)")
        if not isinstance(reason, str) or not reason.strip():
            raise ConfigError(f"{where}: 'reason' is required so reviewers know why")
        rules = parse_rule_ids(entry["rules"], f"{where}: rules") if "rules" in entry else frozenset()
        cfg.ignores.append(Ignore(rules, tuple(paths), reason))
    return cfg


def load(explicit: str | None = None, cwd: Path | None = None) -> Config:
    """Load --config FILE, else ./.memscan.toml, else [tool.memscan] in ./pyproject.toml, else defaults."""
    cwd = cwd or Path.cwd()
    if explicit:
        path = Path(explicit)
        if not path.is_file():
            raise ConfigError(f"config file not found: {explicit}")
        data = _read_toml(path)
        if path.name == "pyproject.toml":
            section = data.get("tool", {}).get("memscan")
            if not isinstance(section, dict):
                raise ConfigError(f"{path}: no [tool.memscan] table")
            return from_dict(section, f"{path} [tool.memscan]")
        return from_dict(data, str(path))
    own = cwd / CONFIG_NAME
    if own.is_file():
        return from_dict(_read_toml(own), CONFIG_NAME)
    pyproject = cwd / "pyproject.toml"
    if pyproject.is_file():
        section = _read_toml(pyproject).get("tool", {}).get("memscan")
        if isinstance(section, dict):
            return from_dict(section, "pyproject.toml [tool.memscan]")
    return Config()


def _read_toml(path: Path) -> dict[str, Any]:
    try:
        raw = read_regular_file(path, 1024 * 1024, confine_to=Path.cwd() if not Path(path).is_absolute() else None)
        return tomllib.loads(raw.decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
        raise ConfigError(f"{path}: {e}") from None


def apply(cfg: Config, findings: list[Finding]) -> tuple[list[Finding], int]:
    """Drop disabled and ignored findings and apply severity overrides. Returns (findings, number ignored)."""
    out, ignored = [], 0
    for f in findings:
        if f.rule.id in cfg.disable or any(ig.matches(f) for ig in cfg.ignores):
            ignored += 1
            continue
        if f.rule.id in cfg.severity:
            f.severity = cfg.severity[f.rule.id]
        out.append(f)
    return out, ignored
