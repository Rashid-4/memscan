"""Command-line interface."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import sys
import traceback
from pathlib import Path
from typing import Any

from . import __version__, baseline, cli_memory, config, fix, inspect_mcp, report
from .catalog import RULES
from .cliutil import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK
from .cliutil import err as _err
from .cliutil import silence_stdout as _silence_stdout
from .cliutil import warn as _warn
from .cliutil import write as _write
from .config import MemoryConfig
from .discovery import atomic_write, discover, display_path
from .engine import scan_files, sort_findings
from .memory import policy
from .memory.store import ENTRIES, INBOX, SHARED, STORE_DIR, Store, StoreError, _is_real_dir, find_root
from .models import AgentFile, Finding, Severity
from .textutil import visible

COMMANDS = ("scan", "baseline", "mcp", "fix", "init", "rules", "files", *cli_memory.COMMANDS)


def _severity(value: str) -> Severity | None:
    try:
        return config.parse_level(value, "severity")
    except config.ConfigError as e:
        raise argparse.ArgumentTypeError(str(e).replace("severity: ", "")) from None


def _rule_ids(value: str) -> frozenset[str]:
    try:
        return config.parse_rule_ids(value, "--disable")
    except config.ConfigError as e:
        raise argparse.ArgumentTypeError(str(e).replace("--disable: ", "")) from None


def _add_common_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("paths", nargs="*", default=["."], help="files or directories to scan (default: .)")
    p.add_argument(
        "--home",
        action="store_true",
        help="also scan user-level agent config and memory (~/.claude, ~/.cursor, ~/.codex, ...)",
    )
    p.add_argument(
        "--include",
        action="append",
        default=[],
        metavar="GLOB",
        help="extra files to treat as agent instructions, e.g. 'prompts/*.md' (repeatable)",
    )
    p.add_argument(
        "--exclude",
        action="append",
        default=[],
        metavar="GLOB",
        help="skip matching paths, e.g. 'tests/fixtures/*' (repeatable)",
    )
    p.add_argument(
        "--config",
        metavar="FILE",
        help=f"config file (default: ./{config.CONFIG_NAME} or [tool.memscan] in ./pyproject.toml)",
    )
    p.add_argument("--no-config", action="store_true", help="ignore any config file and use the defaults")


def _add_report_args(p: argparse.ArgumentParser) -> None:
    p.add_argument(
        "--format",
        choices=("text", "json", "sarif", "github"),
        default="text",
        help="stdout format; 'github' adds workflow annotations to the text report",
    )
    p.add_argument("-o", "--output", metavar="FILE", help="write the --format output to FILE instead of stdout")
    p.add_argument("--sarif", metavar="FILE", help="also write SARIF 2.1.0 to FILE (GitHub code scanning)")
    p.add_argument("--json", metavar="FILE", dest="json_file", help="also write JSON to FILE")
    p.add_argument(
        "--markdown", metavar="FILE", help="also append a Markdown summary to FILE (e.g. $GITHUB_STEP_SUMMARY)"
    )
    p.add_argument(
        "--fail-on",
        type=_severity,
        default=argparse.SUPPRESS,
        metavar="LEVEL",
        help="exit 1 if any finding is at or above LEVEL: critical, high (default), medium, low, never",
    )
    p.add_argument(
        "--min-severity",
        type=_severity,
        default=argparse.SUPPRESS,
        metavar="LEVEL",
        help="hide findings below LEVEL in the report; they still count for --fail-on (default: low)",
    )
    p.add_argument(
        "--disable",
        type=_rule_ids,
        action="append",
        default=[],
        metavar="RULES",
        help="turn off rules, e.g. MS304,MS602 (repeatable)",
    )
    p.add_argument("--no-color", action="store_true", help="disable colored output (also: NO_COLOR=1)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="memscan",
        description="Reviewed memory for coding agents: capture what agents learn, approve it like code, write it "
        "to every agent's own files, and scan all of it for poisoning, hidden text and leaked secrets.",
        epilog="Run 'memscan COMMAND --help' for a command's options. With no command, memscan scans the current "
        "directory. Exit codes: 0 nothing at or above --fail-on, 1 findings (or a failed check), 2 error.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"memscan {__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", title="commands")

    init = sub.add_parser("init", help="set up memscan here: memory store, config, CI workflow, first scan")
    init.add_argument("--no-workflow", action="store_true", help="don't write .github/workflows/memscan.yml")
    init.add_argument("--force", action="store_true", help="overwrite files that already exist")
    init.set_defaults(func=cmd_init)

    cli_memory.add_parsers(sub)

    scan = sub.add_parser("scan", help="scan agent files and the memory store for findings (the default command)")
    _add_common_args(scan)
    _add_report_args(scan)
    scan.add_argument(
        "--baseline",
        metavar="FILE",
        default=argparse.SUPPRESS,
        help=f"compare against a baseline (default: {baseline.DEFAULT_NAME} if it exists)",
    )
    scan.add_argument("--no-baseline", action="store_true", help="ignore any baseline file")
    scan.set_defaults(func=cmd_scan)

    base = sub.add_parser("baseline", help="record the current state as reviewed (accepts current findings)")
    _add_common_args(base)
    base.add_argument(
        "-o",
        "--output",
        metavar="FILE",
        help=f"baseline file to write (default: {baseline.DEFAULT_NAME}, or 'baseline' in the config)",
    )
    base.set_defaults(func=cmd_baseline)

    rules = sub.add_parser("rules", help="describe rules and how to fix their findings")
    rules.add_argument("ids", nargs="*", metavar="RULE", help="rule IDs to show (default: all)")
    rules.add_argument("--format", choices=("text", "json"), default="text")
    rules.set_defaults(func=cmd_rules)

    live = sub.add_parser(
        "mcp",
        help="start the configured MCP servers and scan the tools, prompts and resources they publish",
        description="Start each configured MCP server, list what it publishes to the model and scan it for tool "
        "poisoning, shadowing and changes since the lock file. Servers run with your privileges, so memscan asks "
        "first; pass --yes to skip the question (required when not running in a terminal).",
    )
    _add_common_args(live)
    _add_report_args(live)
    live.add_argument("--yes", action="store_true", help="start the servers without asking")
    live.add_argument("--list", action="store_true", help="show which servers would be started, then exit")
    live.add_argument("--server", action="append", default=[], metavar="NAME", help="only these servers (repeatable)")
    live.add_argument("--timeout", type=float, default=20.0, metavar="SECONDS", help="per server (default: 20)")
    live.add_argument("--jobs", type=int, default=4, metavar="N", help="servers inspected at once (default: 4)")
    live.add_argument(
        "--lock",
        default=inspect_mcp.LOCK_NAME,
        metavar="FILE",
        help=f"tool lock file to compare against (default: {inspect_mcp.LOCK_NAME} if it exists)",
    )
    live.add_argument("--update-lock", action="store_true", help="pin what the servers publish now")
    live.add_argument("--no-lock", action="store_true", help="ignore the lock file")
    live.set_defaults(func=cmd_mcp)

    fixer = sub.add_parser(
        "fix", help="remove hidden characters from agent files (keeps legitimate emoji and RTL text)"
    )
    _add_common_args(fixer)
    fixer.add_argument(
        "--dry-run", action="store_true", help="show what would change without writing; exit 1 if anything would"
    )
    fixer.set_defaults(func=cmd_fix)

    files = sub.add_parser("files", help="list the agent files memscan would scan")
    _add_common_args(files)
    files.set_defaults(func=cmd_files)
    return parser


def _use_color(args: argparse.Namespace) -> bool:
    if args.no_color or os.environ.get("NO_COLOR") or args.output or args.format == "github":
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    return sys.stdout.isatty()


def _load_config(args: argparse.Namespace) -> config.Config:
    cfg = config.Config() if args.no_config else config.load(args.config)
    cfg.include = cfg.include + args.include
    cfg.exclude = cfg.exclude + args.exclude
    for ids in getattr(args, "disable", []):
        cfg.disable = cfg.disable | ids
    if hasattr(args, "fail_on"):
        cfg.fail_on = args.fail_on
    if hasattr(args, "min_severity"):
        cfg.min_severity = args.min_severity
    if hasattr(args, "baseline"):
        cfg.baseline = args.baseline
    return cfg


def _discover(args: argparse.Namespace, cfg: config.Config) -> tuple[list[AgentFile], list[str]]:
    return discover(args.paths, home=args.home, include=cfg.include, exclude=cfg.exclude)


def cmd_scan(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    files, warnings = _discover(args, cfg)
    result = scan_files(files)
    warnings = warnings + result.warnings
    found, notes, managed = _memory_findings(args, cfg, files)
    result.findings = sort_findings(result.findings + found)
    warnings += notes
    findings, suppressed, baseline_name = result.findings, 0, None

    if not args.no_baseline:
        bpath = Path(cfg.baseline or baseline.DEFAULT_NAME)
        if bpath.exists():
            try:
                findings, suppressed = baseline.apply(baseline.load(bpath), result)
            except (OSError, ValueError) as e:
                _err(f"cannot use baseline {bpath}: {e}")
                return EXIT_ERROR
            baseline_name = str(bpath)
            # Files the store manages are reviewed through the store; reporting them as drift too is noise.
            findings = [f for f in findings if not (f.rule.id in ("MS701", "MS704") and _is_managed(f.path, managed))]
        elif cfg.baseline:
            _err(f"baseline file not found: {bpath}")
            return EXIT_ERROR

    if not files:
        where = ", ".join(args.paths) + (" and your home directory" if args.home else "")
        warnings.append(f"no agent instruction, memory or MCP config files found under {where}")
    return _emit(args, cfg, files, findings, warnings, suppressed=suppressed, baseline_name=baseline_name)


MAX_STORES = 20


def _memory_settings(root: Path, args: argparse.Namespace, cfg: config.Config, warnings: list[str]) -> MemoryConfig:
    """[memory] settings for a store. One that is not in the current directory has its own config file."""
    if root == Path(os.path.abspath(".")) or args.no_config or args.config:
        return cfg.memory
    try:
        return config.load(None, cwd=root).memory
    except config.ConfigError as e:
        warnings.append(f"using default memory settings for {display_path(root)}: {e}")
        return MemoryConfig()


def _memory_findings(
    args: argparse.Namespace, cfg: config.Config, files: list[AgentFile]
) -> tuple[list[Finding], list[str], set[str]]:
    """Store rules for every memory store at, above or below the scanned paths, and generated memory that no
    store accounts for. Returns (findings, warnings, paths the stores manage, for the baseline)."""
    found: list[Finding] = []
    warnings: list[str] = []
    roots: dict[Path, None] = {}
    for p in args.paths:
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
        store = Store(root, _memory_settings(root, args, cfg, warnings))
        more, notes, outputs = policy.check(store, files)
        found += more
        warnings += notes
        planned |= {display_path(root / o.path) for o in outputs}
        # Entries and the files memscan owns outright are reviewed through the store, not the baseline.
        managed |= {display_path(store.dir / sub) + "/" for sub in (ENTRIES, INBOX, SHARED)}
        managed |= {display_path(root / o.path) for o in outputs if o.kind == "file"}
    found += policy.unaccounted(files, planned, have_store=bool(roots))
    return found, warnings, managed


def _is_managed(path: str, managed: set[str]) -> bool:
    return path in managed or any(m.endswith("/") and path.startswith(m) for m in managed)


def _emit(
    args: argparse.Namespace,
    cfg: config.Config,
    files: list[AgentFile],
    findings: list[Finding],
    warnings: list[str],
    *,
    suppressed: int = 0,
    baseline_name: str | None = None,
    headline: str | None = None,
    notes: list[str] | None = None,
) -> int:
    """Apply config, render every requested format and return the exit code."""
    findings, ignored = config.apply(cfg, findings)
    shown = [f for f in findings if cfg.min_severity is None or f.severity >= cfg.min_severity]
    failing = cfg.fail_on is not None and any(f.severity >= cfg.fail_on for f in findings)
    ctx = report.Context(
        files=files,
        findings=shown,
        warnings=warnings,
        fail_on=cfg.fail_on,
        failing=failing,
        suppressed=suppressed,
        ignored=ignored,
        hidden=len(findings) - len(shown),
        baseline=baseline_name,
        config=cfg,
        headline=headline,
        notes=notes or [],
    )

    if args.format == "json":
        out = report.render_json(ctx)
    elif args.format == "sarif":
        out = report.render_sarif(shown)
    elif args.format == "github":
        out = report.render_github(ctx)
    else:
        out = report.render_text(ctx, color=_use_color(args))
    _write(args.output, out)
    if args.sarif:
        _write(args.sarif, report.render_sarif(shown))
    if args.json_file:
        _write(args.json_file, report.render_json(ctx))
    if args.markdown:
        _write(args.markdown, report.render_markdown(ctx), append=True)
    return EXIT_FINDINGS if failing else EXIT_OK


def cmd_mcp(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    files, warnings = _discover(args, cfg)
    targets = inspect_mcp.targets_from(files)
    if args.server:
        wanted = set(args.server)
        targets = [t for t in targets if t.name in wanted or t.name.split(" (", 1)[0] in wanted]
    if not targets:
        where = ", ".join(args.paths) + (" and your home directory" if args.home else "")
        print(f"No MCP servers configured under {visible(where, 200)}.", file=sys.stderr)
        return EXIT_OK

    print(
        report.safe_lines(f"memscan will start {len(targets)} MCP server(s) to read what they publish:"),
        file=sys.stderr,
    )
    for t in targets:
        where = t.launch if not t.problem else f"skipped: {t.problem}"
        print(
            report.safe_lines(
                f"  {visible(t.name, 60):<28} {t.transport:<6} {visible(where, 90)}  ({visible(t.config, 80)})"
            ),
            file=sys.stderr,
        )
    if args.list:
        return EXIT_OK
    if not args.yes:
        if not (sys.stdin.isatty() and sys.stderr.isatty()):
            _err("refusing to start MCP servers without --yes: they run with your privileges")
            return EXIT_ERROR
        answer = input("Start them now? [y/N] ").strip().lower()
        if answer not in ("y", "yes"):
            print("Nothing was started.", file=sys.stderr)
            return EXIT_OK

    inspections = inspect_mcp.inspect_all(targets, timeout=args.timeout, jobs=args.jobs)
    owners = inspect_mcp.tool_owners(inspections)
    findings = [f for insp in inspections for f in inspect_mcp.analyse(insp, owners)]
    notes = []
    for insp in inspections:
        counts: dict[str, int] = {}
        for item in insp.items:
            counts[item.kind] = counts.get(item.kind, 0) + 1
        what = ", ".join(f"{n} {k}{'s' if n != 1 and k != 'server-instructions' else ''}" for k, n in counts.items())
        status = f"failed: {insp.error}" if insp.error else f"{what or 'nothing published'} in {insp.ms} ms"
        notes.append(f"{visible(insp.target.name, 40)}: {visible(status, 200)}")
        if insp.error:
            warnings.append(f"MCP server '{insp.target.name}' ({insp.target.config}) was not inspected: {insp.error}")

    lock_path = Path(args.lock)
    if args.update_lock:
        data = inspect_mcp.build_lock(inspections)
        if lock_path.exists():  # keep pins for servers that weren't inspected this time
            try:
                old = inspect_mcp.load_lock(lock_path)
                data["servers"] = {**old["servers"], **data["servers"]}
            except (OSError, ValueError) as e:
                _err(f"cannot read the existing lock file {lock_path}: {e}")
                return EXIT_ERROR
        inspect_mcp_write(lock_path, data)
        pinned = sum(len(v["items"]) for v in data["servers"].values())
        notes.append(f"pinned {pinned} item(s) from {len(data['servers'])} server(s) to {lock_path}")
    elif not args.no_lock and lock_path.exists():
        try:
            findings += inspect_mcp.drift(inspect_mcp.load_lock(lock_path), inspections)
        except (OSError, ValueError) as e:
            _err(f"cannot use the lock file {lock_path}: {e}")
            return EXIT_ERROR

    reached = sum(1 for i in inspections if not i.error)
    items = sum(len(i.items) for i in inspections)
    headline = f"inspected {reached} of {len(inspections)} MCP server(s), {items} published item(s)"
    return _emit(args, cfg, [], sort_findings(findings), warnings, headline=headline, notes=notes)


def inspect_mcp_write(path: Path, data: dict[str, Any]) -> None:
    atomic_write(path, json.dumps(data, indent=2, ensure_ascii=True) + "\n")


def cmd_fix(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    files, warnings = _discover(args, cfg)
    for w in warnings:
        _warn(w)
    changed = 0
    for f in files:
        plan = fix.plan(f)
        if plan.skipped:
            _warn(f"{plan.path}: {plan.skipped}")
            continue
        if not plan.changed:
            continue
        changed += 1
        verb = "would remove" if args.dry_run else "removed"
        if not args.dry_run:
            try:
                fix.apply(plan, f.path)
            except OSError as e:
                _err(f"could not write {plan.path}: {e.strerror or e}")
                return EXIT_ERROR
        print(report.safe_lines(f"{visible(plan.path, 200)}: {verb} {plan.describe()}"))
    if not changed:
        print("No hidden characters to remove.")
        return EXIT_OK
    if args.dry_run:
        print(f"{changed} file(s) would change. Run 'memscan fix' to apply.")
        return EXIT_FINDINGS
    print(f"Fixed {changed} file(s). Run 'memscan' to review what is left.")
    return EXIT_OK


_CONFIG_TEMPLATE = """# memscan configuration: https://github.com/Rashid-4/memscan#configuration
# Command-line options override these. Unknown keys are errors, so typos never switch a check off.

fail-on = "high"          # critical | high | medium | low | never
min-severity = "low"
# exclude = ["tests/fixtures/*"]
# disable = ["MS304"]

# [severity]
# MS404 = "high"

# [[ignore]]              # turn rules off for some paths; a reason is required
# rules = ["MS405"]
# paths = ["docs/*"]
# reason = "The docs explain these flags"

[memory]
# Which agents 'memscan sync' writes approved memory for. AGENTS.md is read by Codex, Cursor, Copilot,
# Devin (Windsurf), Cline, Kiro and others. Add cursor, copilot, windsurf, cline or kiro to also write
# their own rule files; an agent never gets the same memory from two files.
agents = [{agents}]
budget = 2500             # tokens of always-loaded memory per agent before MS811 fires
# expire-after = "180d"   # new memories get an expiry date, so someone looks at them again
# second-reviewer = true  # the approver must not be the person who proposed the memory

# [[memory.source]]       # memory shared from another repository, pinned by 'memscan pull'
# name = "org"
# git = "https://github.com/your-org/agent-memory"
# ref = "main"
"""

_WORKFLOW_TEMPLATE = """name: memscan
on:
  pull_request:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  memscan:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 0 # 'memscan diff' compares with the base branch
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: python -m pip install memscan=={version}
      # Hostile content, a bypassed review and agent files that drifted from the store all fail here.
      - run: memscan --format github --markdown "$GITHUB_STEP_SUMMARY"
      - run: memscan test
      - if: github.event_name == 'pull_request'
        run: memscan diff --base "origin/$GITHUB_BASE_REF" --markdown "$GITHUB_STEP_SUMMARY"
"""


def detect_agents(root: Path) -> list[str]:
    """Which agents to write memory for. AGENTS.md reaches Codex, Cursor, Copilot, Devin, Cline, Kiro and
    more, so it is always on. Claude Code and Gemini CLI get their own files when the repository shows they
    are in use; memscan leaves those out again wherever the agent already reads AGENTS.md."""
    agents = ["agents-md", "claude"]
    if os.path.lexists(root / "GEMINI.md") or os.path.lexists(root / ".gemini"):
        agents.append("gemini")
    return agents


def cmd_init(args: argparse.Namespace) -> int:
    root = Path.cwd()
    agents = detect_agents(root)
    planned = [(Path(config.CONFIG_NAME), _CONFIG_TEMPLATE.format(agents=", ".join(f'"{a}"' for a in agents)))]
    if not args.no_workflow:
        planned.append((Path(".github/workflows/memscan.yml"), _WORKFLOW_TEMPLATE.format(version=__version__)))
    kept_config = False
    here = root.resolve()
    for path, _ in planned:
        parent = (root / path).parent.resolve()
        if (root / path).is_symlink() or not (parent == here or here in parent.parents):
            _err(f"refusing to write {path}: it is reached through a symlink")
            return EXIT_ERROR
    for path, content in planned:
        if path.exists() and not args.force:
            print(f"kept     {path} (exists; use --force to overwrite)")
            kept_config = kept_config or path.name == config.CONFIG_NAME
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(path, content)
        print(f"wrote    {path}")
    for made in Store.create(root):
        print(f"wrote    {made}")
    print()
    files, _warnings = discover(["."])
    result = scan_files(files)
    counts = report.summary_counts(result.findings)
    found = ", ".join(f"{n} {k}" for k, n in counts.items() if n) or "no findings"
    print(f"First scan: {len(files)} agent file(s), {found}.")
    print(f"Memory will be written for: {', '.join(agents)}.", end="")
    print(" Edit [memory] agents in .memscan.toml to change that." if not kept_config else "")
    if kept_config and "[memory]" not in Path(config.CONFIG_NAME).read_text(encoding="utf-8", errors="replace"):
        print("Your existing config has no [memory] table; the defaults (agents-md, claude) apply until you add one.")
    print("Next:")
    print("  1. Collect what your agents already learned with 'memscan capture', or add one with 'memscan add TEXT'.")
    print("  2. Review proposals: 'memscan review' in the terminal or 'memscan console' in a browser.")
    print("  3. Commit .memory/ and the agent files 'memscan sync' wrote. CI then checks every change.")
    if result.findings:
        print("  4. Run 'memscan' and review each finding. 'memscan fix' removes hidden characters safely.")
    print("  Protect the gate: add .memory/, .memscan.toml and .memscan-baseline.json to CODEOWNERS.")
    if any(f.kind == "mcp-config" for f in files):
        print("  Check what your MCP servers publish: 'memscan mcp', then 'memscan mcp --update-lock' to pin it.")
    return EXIT_OK


def cmd_baseline(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    files, warnings = _discover(args, cfg)
    result = scan_files(files)
    for w in warnings + result.warnings:
        _warn(w)
    result.findings, _ = config.apply(cfg, result.findings)
    data = baseline.build(result)
    target = args.output or cfg.baseline or baseline.DEFAULT_NAME
    baseline.write(Path(target), data)
    print(
        f"Wrote {target}: {len(data['files'])} files, {len(data['mcp_servers'])} MCP servers, "
        f"{len(data['accepted'])} accepted findings."
    )
    if data["accepted"]:
        print("Accepted findings are suppressed in future scans. Run 'memscan scan --no-baseline' to see them again.")
    print("Commit this file so changes to agent memory and MCP servers show up in code review.")
    return EXIT_OK


def cmd_rules(args: argparse.Namespace) -> int:
    try:
        wanted = config.parse_rule_ids(args.ids, "rules") if args.ids else frozenset(RULES)
    except config.ConfigError as e:
        _err(str(e))
        return EXIT_ERROR
    rules = [r for r in RULES.values() if r.id in wanted]
    if args.format == "json":
        sys.stdout.write(
            json.dumps(
                [
                    {
                        "id": r.id,
                        "name": r.name,
                        "category": r.category,
                        "default_severity": r.severity.label,
                        "summary": r.summary,
                        "help": r.help,
                    }
                    for r in rules
                ],
                indent=2,
            )
            + "\n"
        )
    else:
        sys.stdout.write(report.render_rules_text(rules))
    return EXIT_OK


def cmd_files(args: argparse.Namespace) -> int:
    cfg = _load_config(args)
    files, warnings = _discover(args, cfg)
    for w in warnings:
        _warn(w)
    for f in files:
        print(report.safe_lines(f"{f.kind:<15} {visible(f.display, 300)}"))
    if not files:
        print("No agent files found.", file=sys.stderr)
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] not in (*COMMANDS, "-h", "--help", "-V", "--version"):
        argv.insert(0, "scan")
    for stream in (sys.stdout, sys.stderr):
        with contextlib.suppress(AttributeError, ValueError):
            stream.reconfigure(errors="replace")  # type: ignore[union-attr]
    args = build_parser().parse_args(argv)
    try:
        return int(args.func(args))
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        _silence_stdout()
        return EXIT_OK
    except (config.ConfigError, StoreError) as e:
        _err(str(e))
        return EXIT_ERROR
    except OSError as e:
        _err(f"{e.strerror or e}: {e.filename or ''}".rstrip(": "))
        return EXIT_ERROR
    except Exception as e:  # pragma: no cover - last-resort guard so CI sees exit 2, not a crash
        if os.environ.get("MEMSCAN_DEBUG"):
            raise
        _err(f"internal error: {type(e).__name__}: {e}")
        print("Set MEMSCAN_DEBUG=1 for a traceback, and please report it.", file=sys.stderr)
        traceback.print_exc(limit=0, file=sys.stderr)
        return EXIT_ERROR
