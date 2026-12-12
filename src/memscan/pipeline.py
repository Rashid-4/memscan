"""The scan itself, shared by `memscan scan` and `memscan team push`: discover agent files, run every
detector, check the memory stores that govern the scanned paths, and apply the baseline."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import baseline, config
from .catalog import RULES
from .config import MemoryConfig
from .discovery import discover, display_path
from .engine import scan_files, sort_findings
from .memory import policy
from .memory.store import ENTRIES, INBOX, SHARED, STORE_DIR, Store, _is_real_dir, find_root
from .models import AgentFile, Finding, McpServer

MAX_STORES = 20


class BaselineError(Exception):
    pass


@dataclass
class Run:
    files: list[AgentFile]
    findings: list[Finding]
    warnings: list[str] = field(default_factory=list)
    servers: list[McpServer] = field(default_factory=list)
    suppressed: int = 0
    baseline: str | None = None


def scan(
    paths: list[str],
    cfg: config.Config,
    *,
    home: bool = False,
    use_baseline: bool = True,
    own_config: bool = True,
    explicit_baseline: bool = False,
) -> Run:
    """Scan paths. `own_config` lets a store outside the current directory use its own config file.

    When the config was read from a git commit (`cfg.ref`, --config-ref), the baseline is read from that
    commit as well, unless one was named on the command line (`explicit_baseline`): the branch under test
    must not be able to accept its own findings."""
    files, warnings = discover(paths, home=home, include=cfg.include, exclude=cfg.exclude)
    result = scan_files(files)
    warnings = warnings + result.warnings
    found, notes, managed = memory_findings(paths, cfg, files, own_config=own_config)
    result.findings = sort_findings(result.findings + found)
    warnings += notes
    run = Run(files, result.findings, warnings, result.servers)

    if use_baseline:
        bpath = Path(cfg.baseline or baseline.DEFAULT_NAME)
        data: dict[str, Any] | None = None
        if cfg.ref is not None and not explicit_baseline:
            label = f"{bpath} at {cfg.ref.name}"
            try:
                raw = config.read_at(cfg.ref, bpath, baseline.MAX_BASELINE_BYTES)
                data = baseline.parse(raw, label) if raw is not None else None
            except (config.ConfigError, ValueError) as e:
                raise BaselineError(f"cannot use baseline {label}: {e}") from None
            if data is None and cfg.baseline:
                raise BaselineError(f"baseline file not found at {cfg.ref.name}: {bpath}")
        elif bpath.exists():
            label = str(bpath)
            try:
                data = baseline.load(bpath)
            except (OSError, ValueError) as e:
                raise BaselineError(f"cannot use baseline {bpath}: {e}") from None
        elif cfg.baseline:
            raise BaselineError(f"baseline file not found: {bpath}")
        if data is not None:
            run.findings, run.suppressed = baseline.apply(data, result)
            run.baseline = label
            # Files the store manages are reviewed through the store; reporting them as drift too is noise.
            run.findings = [
                f for f in run.findings if not (f.rule.id in ("MS701", "MS704") and _is_managed(f.path, managed))
            ]

    if not files:
        where = ", ".join(paths) + (" and your home directory" if home else "")
        run.warnings.append(f"no agent instruction, memory or MCP config files found under {where}")
    return run


def _memory_settings(root: Path, cfg: config.Config, own_config: bool, warnings: list[str]) -> MemoryConfig:
    """[memory] settings for a store. One that is not in the current directory has its own config file.
    With --config-ref that file is read from the same commit as the rest of the config, so the store
    above a subdirectory is checked by the settings the base branch gave it."""
    here = root == Path(os.path.abspath("."))
    if here or (not own_config and cfg.ref is None):
        return cfg.memory
    try:
        if cfg.ref is not None:
            return config.load_at(cfg.ref, root).memory
        return config.load(None, cwd=root).memory
    except config.ConfigError as e:
        warnings.append(f"using default memory settings for {display_path(root)}: {e}")
        return MemoryConfig()


def memory_findings(
    paths: list[str], cfg: config.Config, files: list[AgentFile], *, own_config: bool = True
) -> tuple[list[Finding], list[str], set[str]]:
    """Store rules for every memory store at, above or below the scanned paths, and generated memory that no
    store accounts for. Returns (findings, warnings, paths the stores manage, for the baseline)."""
    found: list[Finding] = []
    warnings: list[str] = []
    roots: dict[Path, None] = {}
    for p in paths:
        here = Path(os.path.abspath(p))
        base = here if here.is_dir() else here.parent
        link = base / STORE_DIR
        if link.is_symlink():
            found.append(
                Finding(
                    RULES["MS801"],
                    display_path(link),
                    1,
                    1,
                    f"{STORE_DIR} is a symlink. A memory store is never read through one, so none of its "
                    "rules are being checked; make it a real directory",
                    RULES["MS801"].severity,
                    "",
                    "store-symlink",
                )
            )
        root = find_root(base)
        if root is not None:
            roots[root] = None
    for f in files:  # stores below the scanned paths, such as packages in a monorepo
        parts = f.path.parts
        if STORE_DIR in parts[:-1]:
            root = Path(*parts[: parts.index(STORE_DIR)])
            if _is_real_dir(root / STORE_DIR):
                roots[root] = None
    if len(roots) > MAX_STORES:
        warnings.append(f"found {len(roots)} memory stores; only the first {MAX_STORES} were checked")

    planned: set[str] = set()
    managed: set[str] = set()
    for root in list(roots)[:MAX_STORES]:
        store = Store(root, _memory_settings(root, cfg, own_config, warnings))
        more, notes, outputs = policy.check(store, files)
        found += more
        warnings += notes
        planned |= {display_path(root / o.path) for o in outputs}
        # A file the store has already reported as out of step is not reported a second time below.
        planned |= {f.path for f in more if f.rule.id == "MS804"}
        # Nor is a second name for a file the store writes (CLAUDE.md hard-linked to AGENTS.md): it is the
        # same bytes, already checked against the store under its first name.
        written = {_identity(root / o.path) for o in outputs} - {None}
        planned |= {f.display for f in files if written and _identity(f.path) in written}
        # Entries and the files memscan owns outright are reviewed through the store, not the baseline.
        managed |= {display_path(store.dir / sub) + "/" for sub in (ENTRIES, INBOX, SHARED)}
        managed |= {display_path(root / o.path) for o in outputs if o.kind == "file"}
    found += policy.unaccounted(files, planned, have_store=bool(roots))
    return found, warnings, managed


def _identity(path: Path) -> tuple[int, int] | None:
    """What makes two names one file, or None if that cannot be told."""
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_dev, st.st_ino) if st.st_ino else None


def _is_managed(path: str, managed: set[str]) -> bool:
    return path in managed or any(m.endswith("/") and path.startswith(m) for m in managed)
