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

from . import __version__, baseline, config, fix, inspect_mcp, report
from .catalog import RULES
from .discovery import atomic_write, discover
from .engine import scan_files, sort_findings
from .models import AgentFile, Finding, Severity
from .textutil import visible

COMMANDS = ("scan", "baseline", "mcp", "fix", "init", "rules", "files")
EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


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
        description="Scan AI agent memory, rules and MCP config for poisoning, hidden text and leaked secrets.",
        epilog="Exit codes: 0 no findings at or above --fail-on, 1 findings, 2 error.",
    )
    parser.add_argument("-V", "--version", action="version", version=f"memscan {__version__}")
    sub = parser.add_subparsers(dest="command")

    scan = sub.add_parser("scan", help="scan for findings (default command)")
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

    init = sub.add_parser("init", help="set up memscan in this repository (config, CI workflow, first scan)")
    init.add_argument("--no-workflow", action="store_true", help="don't write .github/workflows/memscan.yml")
    init.add_argument("--force", action="store_true", help="overwrite files that already exist")
    init.set_defaults(func=cmd_init)

    files = sub.add_parser("files", help="list the agent files memscan would scan")
    _add_common_args(files)
    files.set_defaults(func=cmd_files)
    return parser


def _write(path: str | None, content: str, append: bool = False) -> None:
    if path:
        with open(path, "a" if append else "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        return
    try:
        sys.stdout.write(content)
        sys.stdout.flush()
    except BrokenPipeError:
        _silence_stdout()  # `memscan | head`: the reader left; keep the exit code, skip the traceback


def _silence_stdout() -> None:
    with contextlib.suppress(OSError, ValueError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())


def _warn(message: str) -> None:
    print(report.safe_lines(f"warning: {visible(message, 300)}"), file=sys.stderr)


def _err(message: str) -> None:
    """Errors can quote config keys, paths or baseline names from the scanned tree: sanitize them too."""
    print(report.safe_lines(f"memscan: {visible(message, 600)}"), file=sys.stderr)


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
        elif cfg.baseline:
            _err(f"baseline file not found: {bpath}")
            return EXIT_ERROR

    if not files:
        where = ", ".join(args.paths) + (" and your home directory" if args.home else "")
        warnings.append(f"no agent instruction, memory or MCP config files found under {where}")
    return _emit(args, cfg, files, findings, warnings, suppressed=suppressed, baseline_name=baseline_name)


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
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: python -m pip install memscan=={version}
      - run: memscan --format github --markdown "$GITHUB_STEP_SUMMARY"
"""


def cmd_init(args: argparse.Namespace) -> int:
    planned = [(Path(config.CONFIG_NAME), _CONFIG_TEMPLATE)]
    if not args.no_workflow:
        planned.append((Path(".github/workflows/memscan.yml"), _WORKFLOW_TEMPLATE.format(version=__version__)))
    for path, content in planned:
        if path.exists() and not args.force:
            print(f"kept     {path} (exists; use --force to overwrite)")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_write(path, content)
        print(f"wrote    {path}")
    print()
    files, _warnings = discover(["."])
    result = scan_files(files)
    counts = report.summary_counts(result.findings)
    found = ", ".join(f"{n} {k}" for k, n in counts.items() if n) or "no findings"
    print(f"First scan: {len(files)} agent file(s), {found}.")
    print("Next:")
    if result.findings:
        print("  1. Run 'memscan' and review each finding. 'memscan fix' removes hidden characters safely.")
        print("  2. When what remains is intentional, run 'memscan baseline' and commit the baseline.")
    else:
        print("  1. Run 'memscan baseline' and commit it, so changes to agent files show up in review.")
    print("  3. Protect the config and baseline: add .memscan.toml and .memscan-baseline.json to CODEOWNERS.")
    if any(f.kind == "mcp-config" for f in files):
        print("  4. Check what your MCP servers publish: 'memscan mcp', then 'memscan mcp --update-lock' to pin it.")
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
    except config.ConfigError as e:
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
