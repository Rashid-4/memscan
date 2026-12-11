"""Acceptance tests for memory: assertions about what an agent is told, checked on every change.

    # .memory/tests.toml
    [[test]]
    name = "Everyone is told not to push to main"
    includes = ["push directly to main"]

    [[test]]
    name = "The web app's memory stays small and current"
    agent = "claude"
    path = "apps/web/page.tsx"
    includes = ["server components"]
    excludes = ["pages router"]
    max-tokens = 800

A test looks at the memory in front of one agent working on one path: everything with no path scope, plus
whatever is scoped to that path. With no `path`, that is the unscoped memory only. It fails when a memory is
retired by mistake, scoped to the wrong directory, or simply grows too large.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field

from ..discovery import read_regular_file
from ..textutil import visible
from . import render
from .entry import AGENT_IDS, glob_problem, inline
from .store import STORE_DIR, Store, StoreError

TESTS_FILE = "tests.toml"
_KEYS = {"name", "agent", "path", "includes", "excludes", "max-tokens"}
MAX_TESTS = 500


@dataclass
class Case:
    name: str
    agent: str = ""
    path: str = ""
    includes: list[str] = field(default_factory=list)
    excludes: list[str] = field(default_factory=list)
    max_tokens: int = 0


@dataclass
class Result:
    case: Case
    agent: str
    tokens: int
    failures: list[str]

    @property
    def passed(self) -> bool:
        return not self.failures


def load(store: Store) -> list[Case]:
    path = store.dir / TESTS_FILE
    where = f"{STORE_DIR}/{TESTS_FILE}"
    if not path.exists():
        return []
    try:
        data = tomllib.loads(read_regular_file(path, 1024 * 1024, confine_to=store.root).decode("utf-8"))
    except (OSError, ValueError, UnicodeDecodeError, RecursionError) as e:
        raise StoreError(f"{where}: {e}") from None
    tests = data.get("test", [])
    if set(data) - {"test"} or not isinstance(tests, list):
        raise StoreError(f"{where}: expected only [[test]] tables")
    if len(tests) > MAX_TESTS:
        raise StoreError(f"{where}: more than {MAX_TESTS} tests")
    cases: list[Case] = []
    for i, t in enumerate(tests, 1):
        at = f"{where}: [[test]] #{i}"
        if not isinstance(t, dict):
            raise StoreError(f"{at}: expected a table")
        unknown = sorted(set(t) - _KEYS)
        if unknown:
            raise StoreError(f"{at}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(_KEYS))}")
        name = t.get("name")
        if not isinstance(name, str) or not name.strip():
            raise StoreError(f"{at}: 'name' is required")
        case = Case(name=name.strip())
        for key in ("includes", "excludes"):
            value = t.get(key, [])
            if not isinstance(value, list) or not all(isinstance(v, str) and v.strip() for v in value):
                raise StoreError(f"{at}: '{key}' must be a list of non-empty strings")
            setattr(case, key, list(value))
        agent = t.get("agent", "")
        if agent and agent not in AGENT_IDS:
            raise StoreError(f"{at}: unknown agent '{visible(str(agent), 30)}'; use: {', '.join(AGENT_IDS)}")
        case.agent = agent
        target = t.get("path", "")
        if not isinstance(target, str) or (target and glob_problem(target)) or any(c in target for c in "*?"):
            raise StoreError(f"{at}: 'path' must be one file or directory, relative to the repository root")
        case.path = target
        limit = t.get("max-tokens", 0)
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
            raise StoreError(f"{at}: 'max-tokens' must be a positive number")
        case.max_tokens = limit
        if not (case.includes or case.excludes or case.max_tokens):
            raise StoreError(f"{at}: add 'includes', 'excludes' or 'max-tokens'; a test must assert something")
        cases.append(case)
    return cases


def _flat(text: str) -> str:
    return " ".join(text.split()).casefold()


def run(store: Store, cases: list[Case]) -> list[Result]:
    results: list[Result] = []
    for case in cases:
        agents = [case.agent] if case.agent else list(store.settings.agents)
        for agent in agents:
            entries = store.loaded(agent, case.path or None)
            text = render.markdown(entries) if entries else ""
            flat = _flat(text)
            failures = [f'does not include "{inline(s, 80)}"' for s in case.includes if _flat(s) not in flat]
            failures += [f'includes "{inline(s, 80)}"' for s in case.excludes if _flat(s) in flat]
            tokens = render.estimate_tokens(text)
            if case.max_tokens and tokens > case.max_tokens:
                failures.append(f"is about {tokens} tokens; the limit is {case.max_tokens}")
            results.append(Result(case, agent, tokens, failures))
    return results
