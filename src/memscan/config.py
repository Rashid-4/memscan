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

    [memory]
    agents = ["agents-md", "claude", "cursor"]   # which agents `memscan sync` writes for
    budget = 2500                                # tokens of always-loaded memory per agent
    expire-after = "180d"                        # default lifetime of a new memory
    second-reviewer = true                       # the approver must not be the proposer
    block-on = "high"                            # refuse proposals with findings at this level

    [[memory.source]]                            # memory shared from another repository
    name = "org"
    git = "https://github.com/acme/agent-memory"
    ref = "v3"

Command-line options override the file. Unknown keys and rule IDs are errors, so typos never silently
turn a check off.
"""

from __future__ import annotations

import fnmatch
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .catalog import RULES
from .discovery import read_regular_file
from .memory.entry import AGENT_IDS
from .models import Finding, Severity

CONFIG_NAME = ".memscan.toml"
_KEYS = {"fail-on", "min-severity", "include", "exclude", "disable", "baseline", "severity", "ignore", "memory", "team"}
_TEAM_KEYS = {"url", "repo", "branch"}
_TEAM_BRANCH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/-]{0,199}\Z")
_TEAM_URL = re.compile(r"(?:https://[A-Za-z0-9.-]+(?::\d{1,5})?|http://(?:127\.0\.0\.1|localhost)(?::\d{1,5})?)/?\Z")
_TEAM_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,99}){0,3}\Z")
_IGNORE_KEYS = {"rules", "paths", "reason"}
_MEMORY_KEYS = {"agents", "budget", "expire-after", "second-reviewer", "block-on", "source"}
_SOURCE_KEYS = {"name", "path", "git", "ref"}
DEFAULT_AGENTS = ("agents-md", "claude")
_SOURCE_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}\Z")
_DURATION = re.compile(r"(\d{1,4})\s*([dwmy])\Z")
_DAYS = {"d": 1, "w": 7, "m": 30, "y": 365}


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


@dataclass(frozen=True)
class Source:
    """Memory shared from another repository: a local directory or a git URL pinned to a ref."""

    name: str
    path: str = ""
    git: str = ""
    ref: str = ""


@dataclass
class MemoryConfig:
    agents: tuple[str, ...] = DEFAULT_AGENTS
    budget: int = 2500
    expire_after: int | None = None  # days
    second_reviewer: bool = False
    block_on: Severity | None = Severity.HIGH
    sources: list[Source] = field(default_factory=list)


@dataclass
class TeamConfig:
    """Where this repository's memscan Team server is, and what the repository is called there."""

    url: str = ""
    repo: str = ""
    branch: str = "main"  # the branch whose memory the server is told about, and that decisions are applied to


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
    memory: MemoryConfig = field(default_factory=MemoryConfig)
    team: TeamConfig = field(default_factory=TeamConfig)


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


def parse_duration(value: Any, where: str) -> int:
    """'90d', '26w', '6m' or '1y' as a number of days."""
    m = _DURATION.match(value.strip().lower()) if isinstance(value, str) else None
    if not m or int(m.group(1)) == 0:
        raise ConfigError(f"{where}: expected a duration such as '90d', '26w', '6m' or '1y'")
    return int(m.group(1)) * _DAYS[m.group(2)]


def _memory(data: Any, source: str) -> MemoryConfig:
    where = f"{source}: [memory]"
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must be a table")
    unknown = sorted(set(data) - _MEMORY_KEYS)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(_MEMORY_KEYS))}")
    mem = MemoryConfig()
    if "agents" in data:
        agents = _str_list(data["agents"], f"{where} agents")
        bad = sorted(set(agents) - set(AGENT_IDS))
        if bad:
            raise ConfigError(f"{where} agents: unknown agent(s) {', '.join(bad)}; use: {', '.join(AGENT_IDS)}")
        mem.agents = tuple(dict.fromkeys(agents))
    if "budget" in data:
        budget = data["budget"]
        if isinstance(budget, bool) or not isinstance(budget, int) or not 100 <= budget <= 1_000_000:
            raise ConfigError(f"{where} budget: expected a number of tokens between 100 and 1000000")
        mem.budget = budget
    if "expire-after" in data:
        mem.expire_after = parse_duration(data["expire-after"], f"{where} expire-after")
    if "second-reviewer" in data:
        if not isinstance(data["second-reviewer"], bool):
            raise ConfigError(f"{where} second-reviewer: expected true or false")
        mem.second_reviewer = data["second-reviewer"]
    if "block-on" in data:
        mem.block_on = parse_level(data["block-on"], f"{where} block-on")
    sources = data.get("source", [])
    if not isinstance(sources, list):
        raise ConfigError(f"{source}: use [[memory.source]] tables")
    for i, entry in enumerate(sources, 1):
        at = f"{source}: [[memory.source]] #{i}"
        if not isinstance(entry, dict):
            raise ConfigError(f"{at}: expected a table")
        bad = sorted(set(entry) - _SOURCE_KEYS)
        if bad:
            raise ConfigError(f"{at}: unknown key(s) {', '.join(bad)}")
        if not all(isinstance(v, str) for v in entry.values()):
            raise ConfigError(f"{at}: every value must be a string")
        name = entry.get("name", "")
        if not _SOURCE_NAME.match(name):
            raise ConfigError(f"{at}: 'name' is required: lower-case letters, digits, '_' or '-'")
        if any(s.name == name for s in mem.sources):
            raise ConfigError(f"{at}: the name '{name}' is used twice")
        if bool(entry.get("path")) == bool(entry.get("git")):
            raise ConfigError(f"{at}: set exactly one of 'path' (a directory) or 'git' (a repository URL)")
        if entry.get("ref") and not entry.get("git"):
            raise ConfigError(f"{at}: 'ref' only applies to a 'git' source")
        mem.sources.append(Source(name, entry.get("path", ""), entry.get("git", ""), entry.get("ref", "")))
    return mem


def parse_team(data: Any, source: str) -> TeamConfig:
    """Validate a [team] table. The server address is one a token will be sent to, so it is checked strictly."""
    where = f"{source}: [team]"
    if not isinstance(data, dict):
        raise ConfigError(f"{where} must be a table")
    unknown = sorted(set(data) - _TEAM_KEYS)
    if unknown:
        raise ConfigError(f"{where}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(_TEAM_KEYS))}")
    url, repo = data.get("url", ""), data.get("repo", "")
    # The server address comes from a file a pull request can change, and tokens are sent to it.
    if not isinstance(url, str) or not _TEAM_URL.match(url):
        raise ConfigError(f"{where} url: expected an https:// address with no path (http is accepted for localhost)")
    if not isinstance(repo, str) or not _TEAM_REPO.match(repo):
        raise ConfigError(f"{where} repo: expected this repository's name on the server, such as 'acme/web'")
    branch = data.get("branch", "main")
    if not isinstance(branch, str) or not _TEAM_BRANCH.match(branch) or ".." in branch:
        raise ConfigError(f"{where} branch: expected the name of the default branch, such as 'main'")
    return TeamConfig(url.rstrip("/"), repo, branch)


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
    if "memory" in data:
        cfg.memory = _memory(data["memory"], source)
    if "team" in data:
        cfg.team = parse_team(data["team"], source)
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
    # The default config comes from the tree being scanned: never follow it out of that tree.
    own = cwd / CONFIG_NAME
    if own.is_file():
        return from_dict(_read_toml(own, confine_to=cwd), CONFIG_NAME)
    pyproject = cwd / "pyproject.toml"
    if pyproject.is_file():
        section = _read_toml(pyproject, confine_to=cwd).get("tool", {}).get("memscan")
        if isinstance(section, dict):
            return from_dict(section, "pyproject.toml [tool.memscan]")
    return Config()


def _read_toml(path: Path, confine_to: Path | None = None) -> dict[str, Any]:
    try:
        if confine_to is None and not Path(path).is_absolute():
            confine_to = Path.cwd()
        raw = read_regular_file(path, 1024 * 1024, confine_to=confine_to)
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
