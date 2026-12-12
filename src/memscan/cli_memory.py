"""Commands for the reviewed memory store: add, capture, review, approve, sync, audit, test and friends."""

from __future__ import annotations

import argparse
import bisect
import contextlib
import datetime as dt
import os
import shlex
import subprocess
import sys
from collections import Counter
from collections.abc import Callable
from pathlib import Path
from typing import Any

from . import config
from .cliutil import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, say, warn, write
from .detectors import credentials, hidden, injection
from .memory import accept, capture, gitdiff, gitutil, health, render, sources, view
from .memory.entry import AGENT_IDS, MAX_BODY, TYPES, Entry, inline, parse_date, shown, today
from .memory.server import Server
from .memory.store import Outcome, Store, StoreError, find_root
from .models import AgentFile, Severity
from .report import json_text, safe_lines
from .textutil import visible

COMMANDS = (
    "add",
    "capture",
    "list",
    "show",
    "review",
    "approve",
    "reject",
    "retire",
    "renew",
    "sync",
    "context",
    "audit",
    "test",
    "diff",
    "serve",
    "console",
    "export",
    "pull",
    "status",
)


# --- Parsers ------------------------------------------------------------------------------------------


def add_parsers(sub: Any) -> None:
    def cmd(name: str, func: Any, help_: str, **kw: Any) -> argparse.ArgumentParser:
        p: argparse.ArgumentParser = sub.add_parser(name, help=help_, **kw)
        p.set_defaults(func=func)
        return p

    p = cmd("add", cmd_add, "propose a memory (it waits in the inbox until someone approves it)")
    p.add_argument("text", nargs="*", help="the memory; use '-' or leave out to read it from stdin")
    p.add_argument("--type", choices=TYPES, default="note", help="what kind of memory this is (default: note)")
    p.add_argument("--path", action="append", default=[], metavar="GLOB", help="only for these paths (repeatable)")
    p.add_argument("--agent", action="append", default=[], choices=AGENT_IDS, help="only for these agents")
    p.add_argument("--tag", action="append", default=[], metavar="TAG", help="a label to find it by (repeatable)")
    p.add_argument("--evidence", metavar="REF", help="where this was learned: a file, a pull request, an issue")
    p.add_argument("--expires", metavar="WHEN", help="a date (YYYY-MM-DD), a duration such as 90d, or 'never'")
    p.add_argument("--supersedes", action="append", default=[], metavar="ID", help="replaces this memory on approval")
    p.add_argument("--approve", action="store_true", help="approve it straight away, as you")
    p.add_argument("--again", action="store_true", help="propose it even though it was rejected or retired before")
    p.add_argument("--allow-flagged", action="store_true", help="accept text the scanner flags, for review")
    p.add_argument("--no-sync", action="store_true", help="with --approve: do not update agent files")

    p = cmd(
        "capture",
        cmd_capture,
        "collect what your agents have learned into the inbox",
        description="Read memory that agents saved on this machine, or a file exported from a memory service, "
        "and propose each item for review. Nothing is approved, and text the scanner flags is left out.",
    )
    p.add_argument(
        "--from",
        dest="source",
        action="append",
        default=[],
        metavar="SOURCE",
        help="claude or gemini (both read by default), codex, or a path to a Markdown, JSON or JSON Lines "
        "file or directory (repeatable)",
    )
    p.add_argument("--include-personal", action="store_true", help="also take memories about you, not the project")
    p.add_argument("--dry-run", action="store_true", help="show what would be proposed without writing anything")
    p.add_argument("--allow-flagged", action="store_true", help="import text the scanner flags, for review")

    p = cmd("list", cmd_list, "list memories")
    which = p.add_mutually_exclusive_group()
    which.add_argument("--inbox", action="store_true", help="proposals waiting for review")
    which.add_argument("--all", action="store_true", help="approved, shared and proposed")
    p.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")

    p = cmd("show", cmd_show, "show one memory with its provenance and findings")
    p.add_argument("id", metavar="ID", help="the memory's id, the start of it (4 characters or more), or its file name")

    cmd("review", cmd_review, "review the inbox one proposal at a time")

    p = cmd("approve", cmd_approve, "approve proposals")
    p.add_argument("ids", nargs="*", metavar="ID", help="the proposals to approve (or --all)")
    p.add_argument("--all", action="store_true", help="every proposal without blocking findings")
    p.add_argument("--allow-flagged", action="store_true", help="approve even with blocking findings")
    p.add_argument("--no-sync", action="store_true", help="do not update agent files")

    p = cmd("reject", cmd_reject, "reject proposals; the same text is not proposed again")
    p.add_argument("ids", nargs="*", metavar="ID", help="the proposals to reject (or --all)")
    p.add_argument("--all", action="store_true", help="every proposal in the inbox")
    p.add_argument("--reason", default="", help="why, for the decision log")

    p = cmd("retire", cmd_retire, "remove approved memories")
    p.add_argument("ids", nargs="*", metavar="ID", help="the memories to retire (or --expired)")
    p.add_argument("--expired", action="store_true", help="every memory past its expiry date")
    p.add_argument("--reason", default="", help="why, for the decision log")
    p.add_argument("--no-sync", action="store_true", help="do not update agent files")

    p = cmd("renew", cmd_renew, "change when approved memories expire")
    p.add_argument("ids", nargs="+", metavar="ID", help="the approved memories to renew")
    p.add_argument("--expires", required=True, metavar="WHEN", help="a date, a duration such as 180d, or 'never'")

    p = cmd("sync", cmd_sync, "write approved memory into each agent's own files")
    p.add_argument("--check", action="store_true", help="change nothing; exit 1 if any file is out of date")

    p = cmd("context", cmd_context, "print the memory that applies to an agent working on a path")
    p.add_argument("--agent", choices=AGENT_IDS, help="the agent to show memory for (default: memory for every agent)")
    p.add_argument("--path", metavar="PATH", help="a file or directory, relative to the repository root")

    p = cmd(
        "audit",
        cmd_audit,
        "score memory health: repeats, conflicts, stale references, low-value entries",
        description="Audit this repository's approved memory, or any export: a Markdown file or directory, or a "
        "JSON or JSON Lines export from a memory service.",
    )
    p.add_argument("file", nargs="?", metavar="FILE", help="an export to audit instead of this repository's store")
    p.add_argument(
        "--format", choices=("text", "json", "markdown"), default="text", help="output format (default: text)"
    )
    p.add_argument("--fail-under", type=int, metavar="SCORE", help="exit 1 if the score is below SCORE")

    p = cmd(
        "test",
        cmd_test,
        "run the acceptance tests in .memory/tests.toml",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="Assert what an agent is told, on every change. Each [[test]] in .memory/tests.toml looks at "
        "the memory that\napplies to one agent working on one path:\n\n"
        "  [[test]]\n"
        '  name = "Everyone is told not to push to main"\n'
        '  includes = ["push directly to main"]\n\n'
        "  [[test]]\n"
        '  name = "Web memory stays small"\n'
        '  agent = "claude"            # default: every configured agent\n'
        '  path = "apps/web/page.tsx"  # default: repository-wide memory\n'
        '  excludes = ["pages router"]\n'
        "  max-tokens = 800",
    )
    p.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")

    p = cmd("diff", cmd_diff, "summarise how memory differs from another commit, for review")
    p.add_argument("--base", required=True, metavar="REF", help="the commit to compare with, e.g. origin/main")
    p.add_argument(
        "--format", choices=("text", "json", "markdown"), default="text", help="output format (default: text)"
    )
    p.add_argument("--markdown", metavar="FILE", help="also append the Markdown summary to FILE")

    p = cmd("serve", cmd_serve, "run an MCP server so agents can search memory and propose new memory")
    p.add_argument(
        "--team",
        action="store_true",
        help="send proposals to this repository's memscan Team server instead of its own inbox",
    )

    p = cmd("console", cmd_console, "open the review console in your browser")
    p.add_argument("--port", type=int, default=0, help="port to listen on (default: a free one)")
    p.add_argument("--no-open", action="store_true", help="print the address instead of opening a browser")

    p = cmd("export", cmd_export, "export approved memory as JSON or Markdown")
    p.add_argument(
        "--format",
        choices=("json", "markdown"),
        default="json",
        help="json keeps scope, agents, tags and expiry; markdown keeps the text, type and path scope (default: json)",
    )
    p.add_argument("-o", "--output", metavar="FILE", help="write the export to FILE instead of stdout")

    p = cmd("pull", cmd_pull, "refresh memory shared from other repositories")
    p.add_argument("names", nargs="*", metavar="SOURCE", help="only these [[memory.source]] names (default: all)")

    p = cmd("status", cmd_status, "show the state of the memory store")
    p.add_argument("--format", choices=("text", "json"), default="text", help="output format (default: text)")


# --- Helpers ------------------------------------------------------------------------------------------


def open_store(args: argparse.Namespace | None = None) -> Store:
    root = find_root()
    if root is None:
        raise StoreError("there is no memory store here; run 'memscan init' at the top of the repository")
    return Store(root, config.load(None, cwd=root).memory)


def expiry(value: str) -> str:
    """'never', a date, or a duration from today."""
    value = value.strip()
    if value.lower() in ("never", "none"):
        return ""
    if parse_date(value) is not None:
        if value < today().isoformat():
            warn(f"{value} is in the past, so the memory counts as expired straight away")
        return value
    try:
        days = config.parse_duration(value, "--expires")
    except config.ConfigError:
        raise StoreError("--expires takes a date (YYYY-MM-DD), a duration such as 90d, or 'never'") from None
    return (today() + dt.timedelta(days=days)).isoformat()


# Everything printed from an entry goes through inline() or shown(): ids, types, dates and names come from
# files anyone can write, and may hold escape sequences, line breaks or a credential.


def _id(e: Entry) -> str:
    return inline(e.id, 70) or "(no id)"


def _scope(e: Entry) -> str:
    return inline(", ".join(e.paths), 4000) if e.paths else "everywhere"


def _provenance(e: Entry) -> str:
    parts = [f"proposed by {inline(e.author or 'unknown', 80)}"]
    if e.source:
        parts.append(f"via {inline(e.source, 60)}")
    if e.created:
        parts.append(f"on {inline(e.created, 20)}")
    if e.origin:
        parts.append(f"(from {inline(e.origin, 80)})")
    return " ".join(parts)


def _line(store: Store, e: Entry) -> str:
    marks = []
    if e.problems:
        marks.append("invalid")
    elif e.state == "approved" and not store.is_approved(e):
        marks.append("not approved")
    if e.expired(today()):
        marks.append("expired")
    if e.state == "shared":
        marks.append("shared" if store.source_of(e) in store.shared_ok else "shared, not in effect")
    tail = f"  [{', '.join(marks)}]" if marks else ""
    scope = _scope(e)
    scope = scope if len(scope) <= 28 else scope[:27] + "\u2026"
    return f"  {_id(e):<18} {inline(e.type, 11):<11} {scope:<28} {e.title}{tail}"


def do_sync(store: Store, *, quiet: bool = False) -> int:
    """Write agent files. Returns how many changed."""
    changes = render.status(store)
    todo = [c for c in changes if c.action != "ok"]
    render.apply(store, changes)
    if not quiet:
        for c in todo:
            verb = {"create": "wrote", "update": "updated", "remove": "cleared"}[c.action]
            say(f"  {verb:<8} {visible(c.path, 200)}")
    return len(todo)


def _after_change(store: Store, args: argparse.Namespace) -> None:
    if getattr(args, "no_sync", False):
        say("Agent files were not updated. Run 'memscan sync' before you commit.")
        return
    n = do_sync(store)
    say(f"Synced {n} agent file(s)." if n else "Agent files were already up to date.")


def _resolve(store: Store, ids: list[str]) -> list[Entry]:
    found: list[Entry] = []
    for ref in ids:
        e = store.find(ref)
        if e not in found:
            found.append(e)
    return found


def _read_text(parts: list[str]) -> str:
    text = " ".join(parts)
    if text and text != "-":
        return text
    if sys.stdin.isatty():
        say("Type the memory, then press Ctrl-D:")
    return sys.stdin.read(MAX_BODY * 4)


def _outcome_line(o: Outcome, store: Store) -> str:
    if o.status == "added" and o.entry is not None:
        return f"Proposed {_id(o.entry)}: {o.entry.title}"
    if o.status == "duplicate":
        return f"Nothing to add: this memory is {inline(o.detail, 300)}."
    if o.status == "dismissed":
        return f"Not added: this memory was {inline(o.detail, 400)}. Use --again to propose it anyway."
    if o.status == "blocked":
        rules = sorted({f"{f.rule.id} {f.rule.name}" for f in store.blocking(o.findings)})
        return (
            "Not added: the scanner flagged this text (" + ", ".join(rules) + "). "
            "Reword it, or pass --allow-flagged to put it in the inbox for review anyway."
        )
    return f"Not added: {inline(o.detail, 400)}."


# --- Commands -----------------------------------------------------------------------------------------


def cmd_add(args: argparse.Namespace) -> int:
    store = open_store(args)
    for ref in args.supersedes:
        store.find(ref)  # fail early on a typo
    text = _read_text(args.text)  # before the lock is taken: this may wait for someone to type
    expires = expiry(args.expires) if args.expires else ""
    with store.locked():
        store.load()  # as the last command to change the store left it
        outcome = store.propose(
            text,
            type=args.type,
            paths=tuple(args.path),
            agents=tuple(args.agent),
            tags=tuple(args.tag),
            evidence=args.evidence or "",
            expires=expires,
            supersedes=tuple(store.find(ref).id for ref in args.supersedes),
            allow_flagged=args.allow_flagged,
            again=args.again,
        )
        say(_outcome_line(outcome, store))
        if outcome.status in ("blocked", "dismissed"):
            return EXIT_FINDINGS
        if outcome.status == "invalid":
            return EXIT_ERROR
        if outcome.status == "added" and outcome.entry is not None:
            if args.approve:
                store.approve(outcome.entry, allow_flagged=args.allow_flagged)
                say(f"Approved as {store.me}.")
                _after_change(store, args)
            else:
                for line in _related_lines(store, outcome.entry):
                    say(line)
                say(f"Review it with 'memscan review', or approve it with 'memscan approve {_id(outcome.entry)}'.")
    return EXIT_OK


# The `source` of what capture read from an agent's own memory on this machine. Those places are scanned by
# 'memscan --home'; a file given with --from is not.
_AGENT_SOURCES = ("claude-code", "gemini-cli", "codex")


def gather(store: Store, sources: list[str]) -> list[capture.Candidate]:
    """What agents saved on this machine for this repository, or the items in an exported file."""
    home = Path.home()
    found: list[capture.Candidate] = []
    for src in sources:
        if src == "claude":
            found += capture.from_claude(store.root, home)
        elif src == "gemini":
            found += capture.from_gemini(store.root, home)
        elif src == "codex":
            found += capture.from_codex(home)
        else:
            found += capture.from_path(Path(src))
    return found


def cmd_capture(args: argparse.Namespace) -> int:
    store = open_store(args)
    found = gather(store, args.source or ["claude", "gemini"])
    if not found and not args.source:
        say("Neither Claude Code nor Gemini CLI has saved memory for this repository on this machine.")
        say("Agents can also propose memory as they work: add 'memscan serve' to them as an MCP server.")
        return EXIT_OK

    counts: Counter[str] = Counter()
    lines: list[str] = []
    blocked_in: set[str] = set()  # where blocked items came from: "agents" or "files"
    # A dry run writes nothing, so it takes no lock (and works on a store that cannot be written to).
    with contextlib.nullcontext() if args.dry_run else store.locked():
        if not args.dry_run:
            store.load()  # as the last command to change the store left it
        for c in found:
            if c.personal and not args.include_personal:
                counts["personal"] += 1
                continue
            o = store.propose(
                c.text,
                type=c.type,
                source=c.source,
                origin=c.origin,
                paths=c.paths,  # a memscan export says where each memory applies; anything else has none
                agents=c.agents,
                tags=c.tags,
                expires=c.expires,
                allow_flagged=args.allow_flagged,
                dry_run=args.dry_run,
            )
            counts[o.status] += 1
            where = f"  ({inline(c.origin, 60)})" if c.origin else ""
            if o.status == "added" and o.entry is not None:
                lines.append(f"  new      {_id(o.entry):<16} {o.entry.title}{where}")
            elif o.status == "blocked" and o.entry is not None:
                rules = ", ".join(sorted({f.rule.id for f in store.blocking(o.findings)}))
                lines.append(f"  blocked  {rules:<16} {o.entry.title}{where}")
                blocked_in.add("agents" if c.source in _AGENT_SOURCES else "files")
            elif o.status == "invalid":
                lines.append(f"  skipped  {inline(o.detail, 80)}{where}")

    labels = [
        ("added", "would be proposed" if args.dry_run else "proposed"),
        ("duplicate", "already in the store"),
        ("dismissed", "rejected or retired earlier"),
        ("blocked", "blocked by the scanner"),
        ("invalid", "unusable"),
        ("personal", "personal, left out"),
    ]
    summary = ", ".join(f"{counts[key]} {label}" for key, label in labels if counts[key])
    say(f"Read {len(found)} item(s): {summary or 'nothing to do'}.")
    for line in lines[:200]:
        say(line)
    if len(lines) > 200:
        say(f"  ...and {len(lines) - 200} more")
    if "agents" in blocked_in:
        say("Blocked items were not written. Run 'memscan --home' to see what the scanner found in the source.")
    if "files" in blocked_in:
        # --home does not look at a file given with --from; the audit scans it and names each item.
        say("Blocked items were not written. Run 'memscan audit FILE' on the file to see what the scanner found.")
    if counts["personal"]:
        say("Personal memories stay on your machine. Pass --include-personal to propose them too.")
    if counts["added"] and not args.dry_run:
        say("Review the proposals with 'memscan review' or 'memscan console'.")
    return EXIT_FINDINGS if counts["blocked"] else EXIT_OK


def cmd_list(args: argparse.Namespace) -> int:
    store = open_store(args)
    groups: list[tuple[str, list[Entry]]] = []
    if not args.inbox:
        groups.append(("Approved", store.approved))
        if store.shared:
            groups.append(("Shared", store.shared))
    if args.inbox or args.all:
        groups.append(("Waiting for review", store.inbox))
    if args.format == "json":
        payload = {name.lower().replace(" ", "_"): [view.entry_dict(e) for e in entries] for name, entries in groups}
        write(None, json_text(payload))
        return EXIT_OK
    for name, entries in groups:
        say(f"{name} ({len(entries)})")
        for e in sorted(entries, key=lambda e: (TYPES.index(e.type) if e.type in TYPES else 99, e.title.casefold())):
            say(_line(store, e))
        say()
    return EXIT_OK


def _show(store: Store, e: Entry) -> None:
    """Everything a reviewer needs, with nothing cut short: what is approved is exactly what is shown."""
    if e.state == "approved":
        state = (
            "approved" if store.is_approved(e) else "in entries/ but NOT approved: no approval on record for this text"
        )
    elif e.state == "shared":
        ok = store.source_of(e) in store.shared_ok
        state = "shared" if ok else "shared, but not in effect: its source does not match the lock"
    else:
        state = "waiting for review"
    say(f"{_id(e)}  {inline(e.type, 20)}  {state}")
    say()
    for line in shown(e.body, MAX_BODY * 12).split("\n"):
        say(f"  {line}")
    say()
    say(f"  {_provenance(e)}")
    if e.session:
        say(f"  session {inline(e.session, 60)}")
    say(f"  applies to: {_scope(e)}" + (f"; agents: {inline(', '.join(e.agents), 300)}" if e.agents else ""))
    if e.evidence:
        say(f"  evidence: {inline(e.evidence, 300)}")
    if e.approved_by:
        say(f"  approved by {inline(e.approved_by, 80)} on {inline(e.approved, 20)}")
    if e.expires:
        say(f"  expires {inline(e.expires, 20)}" + (" (expired)" if e.expired(today()) else ""))
    if e.supersedes:
        say(f"  supersedes: {inline(', '.join(e.supersedes), 600)}")
    say(f"  file: {inline(e.rel, 300)}")
    for p in e.problems:
        say(f"  ! invalid: {inline(p.message, 300)}")
    for f in store.findings_for(e):
        say(f"  ! {f.severity.label.upper()} {f.rule.id} {f.rule.name}: {inline(f.message, 300)}")


def cmd_show(args: argparse.Namespace) -> int:
    store = open_store(args)
    _show(store, store.find(args.id))
    return EXIT_OK


def _related_lines(store: Store, e: Entry) -> list[str]:
    active = store.renderable()
    shown = {id(x): x.rel for x in (*active, e)}
    from .memory.policy import health_items  # noqa: PLC0415

    found = health.related(health_items(active, shown), health_items([e], shown))[e.id]
    return [f"  ! {kind} {inline(other.id, 70)}: {inline(other.text, 120)}" for kind, other in found[:3]]


def _edit(store: Store, e: Entry) -> Entry:
    editor = os.environ.get("VISUAL") or os.environ.get("EDITOR")
    if not editor or e.path is None:
        say("Set $EDITOR to edit proposals here, or edit the file directly: " + inline(e.rel, 300))
        return e
    try:
        subprocess.run([*shlex.split(editor), str(e.path)], check=False)  # noqa: S603
    except (OSError, ValueError) as err:
        say(f"Could not start the editor: {err}")
        return e
    store.load()
    return next((x for x in store.inbox if x.path == e.path), e)


def _interactive() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def cmd_review(args: argparse.Namespace) -> int:
    store = open_store(args)
    if not store.inbox:
        say("The inbox is empty. 'memscan capture' collects what your agents have learned.")
        return EXIT_OK
    if not _interactive():
        say(f"{len(store.inbox)} proposal(s) are waiting:")
        for e in store.inbox:
            say(_line(store, e))
        say("Run 'memscan review' in a terminal, 'memscan console' in a browser, or 'memscan approve ID'.")
        return EXIT_OK

    queue = list(store.inbox)
    approved = rejected = 0
    i = 0
    while i < len(queue):
        e = queue[i]
        say()
        say(f"Proposal {i + 1} of {len(queue)}")
        _show(store, e)
        for line in _related_lines(store, e):
            say(line)
        try:
            answer = input("\n[a]pprove  [r]eject  [e]dit  [s]kip  [q]uit > ").strip().lower()
        except EOFError:
            break
        if answer in ("q", "quit"):
            break
        if answer in ("e", "edit"):
            queue[i] = _edit(store, e)
            continue
        if answer in ("s", "skip"):
            i += 1
            continue
        if answer not in ("a", "approve", "r", "reject"):
            # A slip of the finger must not pass over a proposal: ask again.
            say("Type a to approve, r to reject, e to edit, s to skip or q to stop.")
            continue
        reason = ""
        if answer in ("r", "reject"):
            try:
                reason = input("Reason (optional) > ").strip()
            except EOFError:
                reason = ""
        # The lock is held for the decision only, not while the proposal sits on screen. Another command
        # may have decided on it meanwhile, so it is looked up again in the store as it is now.
        with store.locked():
            store.load()
            now = next((x for x in store.inbox if x.path == e.path), None)
            if now is None:
                say(f"{_id(e)} is no longer in the inbox: another command decided on it.")
                i += 1
                continue
            if view.revision(now) != view.revision(e):
                say(f"{_id(e)} was changed while it was on screen; here it is again.")
                queue[i] = now
                continue
            if answer in ("a", "approve"):
                try:
                    replaced = store.approve(now)
                except StoreError as err:
                    say(f"Not approved: {inline(str(err), 400)}")
                    continue
                approved += 1
                say(f"Approved {_id(now)}." + (f" Retired {', '.join(_id(x) for x in replaced)}." if replaced else ""))
            else:
                store.reject(now, reason)
                rejected += 1
                say(f"Rejected {_id(now)}.")
        i += 1
    say()
    say(f"Approved {approved}, rejected {rejected}, {len(store.inbox)} still waiting.")
    if approved:
        with store.locked():
            store.load()
            _after_change(store, args)
    return EXIT_OK


def _ids_or(args: argparse.Namespace, flag: str, what: str) -> None:
    """A command takes ids, or a flag that stands for all of them: never both, never neither."""
    if getattr(args, flag) and args.ids:
        raise StoreError(f"give ids or --{flag}, not both: --{flag} already means {what}")
    if not (getattr(args, flag) or args.ids):
        raise StoreError(
            f"name the {'memories' if flag == 'expired' else 'proposals'} to {args.command}, or pass --{flag}"
        )


def cmd_approve(args: argparse.Namespace) -> int:
    store = open_store(args)
    _ids_or(args, "all", "every proposal in the inbox")
    done = failed = 0
    with store.locked():
        store.load()  # as the last command to change the store left it
        # By id, this is also an entry in entries/ whose text has no approval on record.
        targets = list(store.inbox) if args.all else _resolve(store, args.ids)
        for e in targets:
            try:
                replaced = store.approve(e, allow_flagged=args.allow_flagged)
            except StoreError as err:
                failed += 1
                say(f"  skipped  {inline(str(err), 400)}")
                continue
            done += 1
            retired = f"  (retired {', '.join(_id(x) for x in replaced)})" if replaced else ""
            say(f"  approved {_id(e)}  {e.title}{retired}")
        say(f"Approved {done} as {store.me}." + (f" {failed} could not be approved." if failed else ""))
        if done:
            _after_change(store, args)
    return EXIT_FINDINGS if failed else EXIT_OK


def cmd_reject(args: argparse.Namespace) -> int:
    store = open_store(args)
    _ids_or(args, "all", "every proposal in the inbox")
    with store.locked():
        store.load()
        targets = list(store.inbox) if args.all else _resolve(store, args.ids)
        for e in targets:
            store.reject(e, args.reason)
            say(f"  rejected {_id(e)}  {e.title}")
    say(f"Rejected {len(targets)}. The same text will not be proposed again.")
    return EXIT_OK


def cmd_retire(args: argparse.Namespace) -> int:
    store = open_store(args)
    _ids_or(args, "expired", "every memory past its expiry date")
    with store.locked():
        store.load()
        if args.expired:
            targets = [e for e in store.approved if e.expired(today())]
        else:
            targets = _resolve(store, args.ids)
        for e in targets:
            store.retire(e, args.reason or ("expired" if args.expired else ""))
            say(f"  retired  {_id(e)}  {e.title}")
        say(f"Retired {len(targets)}.")
        if targets:
            _after_change(store, args)
    return EXIT_OK


def cmd_renew(args: argparse.Namespace) -> int:
    store = open_store(args)
    when = expiry(args.expires)
    with store.locked():
        store.load()
        for e in _resolve(store, args.ids):
            store.renew(e, when)
            say(f"  {_id(e)} now " + (f"expires {when}" if when else "never expires"))
    return EXIT_OK


def cmd_sync(args: argparse.Namespace) -> int:
    store = open_store(args)
    if not args.check:
        with store.locked():
            store.load()  # as the last command to change the store left it
            return _sync(store)
    changes = render.status(store)
    todo = [c for c in changes if c.action != "ok"]
    for c in todo:
        what = {"create": "missing", "update": "out of date", "remove": "should be cleared"}[c.action]
        say(f"  {what:<18} {visible(c.path, 200)}")
    if todo:
        say(f"{len(todo)} agent file(s) do not match the store. Run 'memscan sync'.")
        return EXIT_FINDINGS
    say(f"All {len(changes)} agent file(s) match the store.")
    return EXIT_OK


def _sync(store: Store) -> int:
    changes = render.status(store)
    n = do_sync(store)
    entries = len(store.renderable())
    agents = ", ".join(store.settings.agents) or "no agents"
    say(f"Synced {entries} memories for {agents}: {n} file(s) changed, {len(changes) - n} already up to date.")
    waiting = [e for e in store.approved if not e.problems and not store.is_approved(e)]
    if waiting:
        say(f"{len(waiting)} entr{'y' if len(waiting) == 1 else 'ies'} in entries/ lack an approval and were left out.")
    return EXIT_OK


def cmd_context(args: argparse.Namespace) -> int:
    store = open_store(args)
    path = args.path.replace("\\", "/").removeprefix("./") if args.path else None
    entries = store.loaded(args.agent, path)
    if not entries:
        say("No approved memory applies here.")
        return EXIT_OK
    text = render.markdown(entries)
    write(None, safe_lines(text))  # memory text must not be able to start a CI workflow command
    print(f"about {render.estimate_tokens(text)} tokens from {len(entries)} memories", file=sys.stderr)
    return EXIT_OK


def _audit_export(path: Path) -> tuple[health.Report, str]:
    candidates = capture.from_path(path)
    items = [
        health.Item(
            id=c.external_id or f"#{n}",
            text=c.text,
            where=c.origin,
            created=c.created,
            provenance=bool(c.external_id or c.created),
            # Every item of an export comes from the one file, so a report line says which item it means.
            label=f"{c.origin} #{n}" + (f" ({c.external_id})" if c.external_id else ""),
        )
        for n, c in enumerate(candidates, 1)
    ]
    report = health.audit(items)
    # One pass of the scanner over everything, mapped back to the item each finding sits in.
    starts: list[int] = []
    chunks: list[str] = []
    line = 1
    for item in items:
        starts.append(line)
        chunks.append(item.text.strip("\n") + "\n")
        line += chunks[-1].count("\n")
    merged = AgentFile(path=path, display=str(path), kind="memory", text="".join(chunks))
    found = hidden.scan(merged) + credentials.scan(merged) + injection.scan(merged)
    for f in sorted(found, key=lambda f: -f.severity):
        if f.severity < Severity.HIGH:
            continue
        report.security += 1
        if report.security <= 50:
            item = items[max(0, bisect.bisect_right(starts, f.line) - 1)]
            report.issues.insert(0, health.Issue(f.rule.id, item, f.message, f.severity))
    return report, f"{len(items)} memories in {path.name}"


def cmd_audit(args: argparse.Namespace) -> int:
    if args.file:
        report, subject = _audit_export(Path(args.file))
    else:
        store = open_store(args)
        report = view.health_report(store)
        subject = f"{report.total} approved memories in {store.root.name}"
    if args.format == "json":
        write(None, json_text(report.as_dict()))
    elif args.format == "markdown":
        write(None, safe_lines(health.render_markdown(report, subject)))
    else:
        write(None, safe_lines(health.render_text(report, subject)))
    if args.fail_under is not None and report.score < args.fail_under:
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_test(args: argparse.Namespace) -> int:
    store = open_store(args)
    cases = accept.load(store)
    results = accept.run(store, cases)
    failed = [r for r in results if not r.passed]
    if args.format == "json":
        payload = {
            "passed": len(results) - len(failed),
            "failed": len(failed),
            "results": [
                {
                    "name": r.case.name,
                    "agent": r.agent,
                    "path": r.case.path,
                    "passed": r.passed,
                    "tokens": r.tokens,
                    "failures": r.failures,
                }
                for r in results
            ],
        }
        write(None, json_text(payload))
        return EXIT_FINDINGS if failed else EXIT_OK
    if not cases:
        say(f"No tests yet. Add [[test]] tables to .memory/{accept.TESTS_FILE}; 'memscan test --help' has an example.")
        return EXIT_OK
    for r in results:
        where = f" on {inline(r.case.path, 60)}" if r.case.path else ""
        say(f"  {'ok  ' if r.passed else 'FAIL'}  {inline(r.case.name, 80)}  [{r.agent}{where}, ~{r.tokens} tokens]")
        for why in r.failures:
            say(f"        memory {inline(why, 200)}")
    say(f"{len(results) - len(failed)} passed, {len(failed)} failed.")
    return EXIT_FINDINGS if failed else EXIT_OK


def cmd_diff(args: argparse.Namespace) -> int:
    store = open_store(args)
    try:
        diff = gitdiff.compute(store, args.base)
    except gitutil.GitError as e:
        raise StoreError(str(e)) from None
    if args.format == "json":
        write(None, json_text(gitdiff.as_dict(diff)))
    elif args.format == "markdown":
        write(None, safe_lines(gitdiff.render_markdown(diff)))
    else:
        write(None, safe_lines(gitdiff.render_text(diff)))
    if args.markdown:
        write(args.markdown, gitdiff.render_markdown(diff), append=True)
    return EXIT_OK


def cmd_serve(args: argparse.Namespace) -> int:
    store = open_store(args)
    forward: Callable[[Outcome], dict[str, Any]] | None = None
    if args.team:
        from .memory import teamclient  # noqa: PLC0415  (the network client is only needed here)

        team = config.load(None, cwd=store.root).team
        try:
            client = teamclient.Client.from_config(team)
        except StoreError as e:
            if not (team.url and team.repo) or teamclient.load_token(team.url)[0]:
                raise  # not connected, or a token that may not be sent there: a setup to fix, not to hide
            # No sign-in on this machine must not cost the agent its memory: search and context still
            # work, and proposals wait in the repository's own inbox, from where the next push takes
            # them to the server.
            print(
                f"memscan: {inline(str(e), 300)}. Proposals are kept in this repository's inbox instead.",
                file=sys.stderr,
            )
        else:

            def send(outcome: Outcome) -> dict[str, Any]:
                item = teamclient.proposal(outcome)
                return teamclient.send_proposals(client, [item])[0] if item else {"outcome": "blocked"}

            forward = send
    where = "; proposals go to the Team server" if forward is not None else ""
    print(f"memscan: serving memory for {store.root.name} over MCP (stdio){where}", file=sys.stderr)
    Server(store, forward).serve()
    return EXIT_OK


def cmd_console(args: argparse.Namespace) -> int:
    from .memory import console  # noqa: PLC0415  (http.server is only needed here)

    store = open_store(args)
    if not 0 <= args.port <= 65535:
        raise StoreError("--port must be between 0 and 65535")
    return console.run(store, port=args.port, open_browser=not args.no_open)


def cmd_export(args: argparse.Namespace) -> int:
    store = open_store(args)
    entries = store.renderable()
    if args.format == "markdown":
        out = capture.export_markdown(render.markdown(entries) if entries else "# Team memory\n", today().isoformat())
    else:
        payload = {
            "format": "memscan-memory",
            "version": 1,
            "exported": today().isoformat(),
            "repository": store.root.name,
            "memories": [view.entry_dict(e, exact=True) for e in entries],
        }
        out = json_text(payload)
    write(args.output, out if args.output else safe_lines(out))
    if args.output:
        say(f"Exported {len(entries)} memories to {visible(args.output, 200)}.")
    return EXIT_OK


def cmd_pull(args: argparse.Namespace) -> int:
    store = open_store(args)
    if not store.settings.sources and not sources.leftovers(store):
        say("No shared sources are configured. Add a [[memory.source]] table to .memscan.toml.")
        return EXIT_OK
    # With no source configured there may still be shared memory from one that was: pull takes it out.
    for note in sources.pull(store, set(args.names) or None):
        say(f"  {visible(note, 300)}")
    with store.locked():
        store.load()
        n = do_sync(store, quiet=True)
    if store.settings.sources:
        say(f"Shared memory is pinned in .memory/sources.lock. Synced {n} agent file(s).")
    else:
        say(f"No shared sources are configured any more. Synced {n} agent file(s).")
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    store = open_store(args)
    if args.format == "json":
        write(None, json_text(view.state(store)))
        return EXIT_OK
    report = view.health_report(store)
    sync = view.sync_state(store)
    # Approved means approved: a file in entries/ that is broken or has no approval on record is counted
    # on the 'problems' line, not here.
    in_effect = [e for e in store.approved if not e.problems and store.is_approved(e)]
    scoped = sum(1 for e in in_effect if e.paths)
    unapproved = sum(1 for e in store.approved if not e.problems and not store.is_approved(e))
    invalid = sum(1 for e in (*store.approved, *store.inbox, *store.shared) if e.problems)
    say(f"Memory store for {store.root.name}")
    say()
    line = f"  approved  {len(in_effect)} memories ({scoped} path-scoped)"
    say(line + (f", {len(store.shared)} shared" if store.shared else ""))
    oldest = min((e.created for e in store.inbox if e.created), default="")
    say(f"  inbox     {len(store.inbox)} waiting for review" + (f" (oldest from {oldest})" if oldest else ""))
    notes = [
        f"{n} {label}"
        for n, label in (
            (report.conflicts, "conflict(s)"),
            (report.duplicates, "repeat(s)"),
            (report.stale, "stale reference(s)"),
            (report.expired, "expired"),
            (report.low_value, "low value"),
            (report.security, "security finding(s)"),
        )
        if n
    ]
    say(f"  health    {report.grade} ({report.score}/100)" + (f": {', '.join(notes)}" if notes else ""))
    if sync["error"]:
        say(f"  sync      cannot check: {visible(sync['error'], 200)}")
    elif sync["in_sync"]:
        say("  sync      agent files match the store")
    else:
        say(f"  sync      {len(sync['changes'])} agent file(s) out of date")
    totals = render.budgets(store)
    usage = ", ".join(f"{agent} ~{tokens}" for agent, tokens in totals.items())
    if usage:
        say(f"  loaded    {usage} tokens (budget {store.settings.budget})")
    else:
        say("  loaded    nothing: no agents are configured ([memory] agents)")
    if invalid or unapproved:
        say(f"  problems  {invalid} invalid, {unapproved} in entries/ without approval")
    for w in store.warnings:
        warn(w)
    say()
    if invalid or unapproved:
        say("Next: 'memscan' lists what is wrong with each entry.")
    elif store.inbox:
        say("Next: 'memscan review' (terminal) or 'memscan console' (browser).")
    elif sync["error"]:
        say("Next: fix what stops the sync check (the 'sync' line above), then run 'memscan sync'.")
    elif not sync["in_sync"]:
        say("Next: 'memscan sync'.")
    elif not store.approved:
        say("Next: 'memscan capture' to collect what your agents learned, or 'memscan add \"...\"'.")
    else:
        say("Nothing to do.")
    return EXIT_OK
