"""`memscan team ...`: connect a repository to a memscan Team server.

A Team server gives an organisation one place to review memory across every repository. The repository
stays in charge of its own files: CI tells the server what the repository's agents are told (`push`), people
and agents send proposals (`propose`), and CI fetches the reviewers' decisions and writes them into the
working tree (`apply`), where they become a pull request like any other change.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import re
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

from . import __version__, config, pipeline
from .cli_memory import _read_text, do_sync, gather, open_store
from .cliutil import EXIT_ERROR, EXIT_FINDINGS, EXIT_OK, say, write
from .config import CONFIG_NAME, ConfigError, TeamConfig
from .discovery import atomic_write, read_regular_file
from .memory import gitutil, teamclient
from .memory.capture import Candidate
from .memory.entry import TYPES, inline
from .memory.store import StoreError, find_root
from .memory.teamclient import ENV_TOKEN, Client
from .report import json_text

WORKFLOW = Path(".github/workflows/memscan-team.yml")
PR_BRANCH = "memscan/team-decisions"
_TABLE = re.compile(r"^\[team\][ \t]*(?:#[^\n]*)?\n.*?(?=^\[|\Z)", re.M | re.S)

_WORKFLOW_TEMPLATE = """name: memscan team
on:
  push:
    branches: ["__BRANCH__"]
  schedule:
    - cron: "7,37 * * * *" # pick up reviewers' decisions twice an hour
  workflow_dispatch:
permissions:
  contents: write # push the branch that carries the reviewed memory
  pull-requests: write # open the pull request for it
concurrency:
  group: memscan-team
jobs:
  team:
    # Only ever for the default branch, also when started by hand from another one.
    if: github.ref == 'refs/heads/__BRANCH__'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      # The only address the token may be sent to, whatever .memscan.toml says by then.
      MEMSCAN_TEAM_URL: "__URL__"
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: "__BRANCH__"
          persist-credentials: false # only the last step can write to the repository
      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.13"
      - run: python -m pip install memscan-cli==__VERSION__
      - name: Tell the Team server what this repository's agents are told
        env:
          MEMSCAN_TEAM_TOKEN: ${{ secrets.MEMSCAN_TEAM_TOKEN }}
        run: memscan team push
      - name: Write the reviewers' decisions into the working tree
        env:
          MEMSCAN_TEAM_TOKEN: ${{ secrets.MEMSCAN_TEAM_TOKEN }}
        run: memscan team apply
      - name: Open or update the pull request that carries them
        env:
          # A pull request opened with the workflow's own token does not start other workflows, so your
          # checks would not run on it. Save a GitHub App or fine-grained token (contents and pull requests:
          # write) as MEMSCAN_TEAM_PR_TOKEN to have them run.
          GH_TOKEN: ${{ secrets.MEMSCAN_TEAM_PR_TOKEN || github.token }}
        run: |
          # The branch is rebuilt from __BRANCH__ on every run and holds exactly the decisions that are
          # still outstanding. Do not add commits to it by hand: change the decision on the server instead.
          branch="__PR_BRANCH__"
          own_pr() {
            gh pr list --head "$branch" --state open --json number,isCrossRepository \\
              --jq '[.[] | select(.isCrossRepository | not)][0].number // empty'
          }
          if [ -z "$(git status --porcelain)" ]; then
            number="$(own_pr)"
            if [ -n "$number" ]; then
              gh pr close "$number" --delete-branch --comment "No reviewed decisions are waiting."
            fi
            exit 0
          fi
          git config user.name "github-actions[bot]"
          git config user.email "41898282+github-actions[bot]@users.noreply.github.com"
          gh auth setup-git
          git checkout -q -B "$branch"
          git add -A
          git commit -q -m "memscan: apply reviewed memory decisions"
          pushed=""
          if git fetch -q origin "$branch" 2>/dev/null; then
            pushed="$(git rev-parse 'FETCH_HEAD^{tree}')"
          fi
          if [ "$pushed" = "$(git rev-parse 'HEAD^{tree}')" ]; then
            echo "The branch already holds these decisions."
          else
            git push -q --force origin "$branch"
          fi
          if [ -z "$(own_pr)" ]; then
            body="Reviewers decided on these memories on the memscan Team server. This pull request writes"
            body="$body their decisions into .memory/ and the agent files. Merging it puts them in effect."
            gh pr create --base "__BRANCH__" --head "$branch" --title "Apply reviewed memory decisions" --body "$body"
          fi
"""


# --- Parsers --------------------------------------------------------------------------------------------


def add_parsers(sub: Any) -> None:
    team: argparse.ArgumentParser = sub.add_parser(
        "team",
        help="connect this repository to a memscan Team server (organisation-wide review)",
        description="Connect this repository to a memscan Team server: one inbox, approval rules, search and an "
        "audit log across every repository. The server never gets write access to the repository; CI sends it "
        "a snapshot and fetches the reviewers' decisions.",
    )
    team.set_defaults(func=lambda args: _usage(team))
    tsub = team.add_subparsers(dest="team_command", metavar="COMMAND")

    def cmd(name: str, func: Any, help_: str, **kw: Any) -> argparse.ArgumentParser:
        p: argparse.ArgumentParser = tsub.add_parser(name, help=help_, **kw)
        p.set_defaults(func=func)
        return p

    p = cmd("init", cmd_init, "connect this repository: write [team] settings and the CI workflow")
    p.add_argument(
        "--url", required=True, metavar="URL", help="the Team server's address, e.g. https://memory.acme.dev"
    )
    p.add_argument("--repo", required=True, metavar="NAME", help="this repository's name on the server, e.g. acme/web")
    p.add_argument("--branch", metavar="BRANCH", help="the default branch (detected from git if left out)")
    p.add_argument("--no-workflow", action="store_true", help="do not write the GitHub Actions workflow")
    p.add_argument("--force", action="store_true", help="replace existing [team] settings and workflow")

    p = cmd("login", cmd_login, "save your sign-in key for the Team server on this machine")
    p.add_argument("--url", metavar="URL", help="the server's address (default: the one this repository uses)")

    p = cmd("logout", cmd_logout, "forget the sign-in key saved on this machine")
    p.add_argument("--url", metavar="URL", help="the server's address (default: the one this repository uses)")

    cmd("status", cmd_status, "show which server this repository uses and who you are there")

    p = cmd(
        "push",
        cmd_push,
        "tell the server what this repository's agents are told (run by CI)",
        description="Scan the repository and send the server a snapshot: approved memory, proposals waiting in "
        "the inbox, the scan result and the list of agent files. Memory that holds a detected credential is "
        "left out. --dry-run prints exactly what would be sent.",
    )
    p.add_argument("--dry-run", action="store_true", help="print the snapshot instead of sending it")
    p.add_argument("--any-branch", action="store_true", help="send it even when this is not the default branch")

    p = cmd(
        "propose",
        cmd_propose,
        "send a proposal to the server's inbox instead of this repository's",
        description="Propose memory for review on the Team server. The text is scanned here first, so nothing "
        "the scanner flags leaves this machine. With --from, propose what your agents saved (as 'memscan "
        "capture' does).",
    )
    p.add_argument("text", nargs="*", help="the memory; use '-' or leave out to read it from stdin")
    p.add_argument(
        "--from",
        dest="source",
        action="append",
        default=[],
        metavar="SOURCE",
        help="claude, gemini, codex, or a file or directory to import (repeatable)",
    )
    p.add_argument("--type", choices=TYPES, default="note", help="what kind of memory it is (default: note)")
    p.add_argument("--path", action="append", default=[], metavar="GLOB", help="only for these paths (repeatable)")
    p.add_argument("--evidence", metavar="REF", help="where this was learned: a file, a pull request, an issue")
    p.add_argument("--include-personal", action="store_true", help="with --from: also send memories about you")
    p.add_argument("--again", action="store_true", help="propose it even though it was rejected or retired before")
    p.add_argument("--dry-run", action="store_true", help="show what would be sent without sending it")

    p = cmd(
        "apply",
        cmd_apply,
        "write the reviewers' decisions into the working tree (run by CI)",
        description="Fetch the decisions made on the Team server and carry them out here: approved memory is "
        "written to .memory/entries and the agent files, rejections are recorded in the decision log. A "
        "decision is applied only to exactly the text that was reviewed, and only if it passes this "
        "repository's own scan. Commit the result as a pull request.",
    )
    p.add_argument("--dry-run", action="store_true", help="show what would change without writing anything")
    p.add_argument("--no-sync", action="store_true", help="do not update agent files")
    p.add_argument("--any-branch", action="store_true", help="apply even when this is not the default branch")


def _usage(parser: argparse.ArgumentParser) -> int:
    parser.print_help(sys.stderr)
    return EXIT_ERROR


# --- Helpers --------------------------------------------------------------------------------------------


def _root() -> Path:
    return find_root() or Path.cwd()


def _settings(root: Path) -> TeamConfig:
    return config.load(None, cwd=root).team


def _connected(root: Path) -> TeamConfig:
    team = _settings(root)
    if not team.url:
        raise StoreError("this repository is not connected to a Team server; run 'memscan team init'")
    return team


def _parse(url: str, repo: str = "placeholder", branch: str = "main") -> TeamConfig:
    try:
        return config.parse_team({"url": url, "repo": repo, "branch": branch}, "memscan team")
    except ConfigError as e:
        raise StoreError(str(e).replace("memscan team: [team] ", "--")) from None


def _default_branch(root: Path) -> str:
    """The repository's default branch: where origin's HEAD points, else the branch checked out, else main."""
    with contextlib.suppress(gitutil.GitError):
        ref = gitutil.run(["symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"], root)
        name = ref.decode("utf-8", "replace").strip().removeprefix("origin/")
        if name:
            return name
    return teamclient.current_branch(root) or "main"


def _wrong_branch(root: Path, team: TeamConfig, any_branch: bool) -> str:
    """What is being built, if it is not the branch the server is told about. A pull request never is,
    whatever its branch is called: a fork can name its branch 'main'.

    A commit checked out by itself (as most CI systems do) is on no branch. Where the CI says which branch
    it is building, that is used; where nothing says, the answer is not guessed: it would let any commit
    stand in for the default branch."""
    if any_branch:
        return ""
    if teamclient.building_a_change():
        return "a pull request"
    branch = teamclient.current_branch(root)
    if not branch and teamclient.detached(root):
        raise StoreError(
            f"cannot tell which branch this is: the checkout is a detached HEAD and this CI names no branch. "
            f"The Team server is told about '{team.branch}' only. If this is that branch, pass --any-branch "
            "(and run this step only for it)"
        )
    return f"'{inline(branch, 80)}'" if branch and branch != team.branch else ""


def _table(team: TeamConfig, header: str = "[team]") -> str:
    return f'{header}\nurl = "{team.url}"\nrepo = "{team.repo}"\nbranch = "{team.branch}"\n'


def _safe_target(root: Path, rel: Path) -> Path:
    """Where to write rel under root. Never through a symlink, and never outside the repository."""
    target, here = root / rel, root.resolve()
    parent = target.parent.resolve()
    if target.is_symlink() or not (parent == here or here in parent.parents):
        raise StoreError(f"refusing to write {rel}: it is reached through a symlink")
    return target


def _write_settings(root: Path, team: TeamConfig, force: bool) -> str:
    """Put the [team] table in .memscan.toml. Returns what happened: wrote | updated | kept."""
    target = _safe_target(root, Path(CONFIG_NAME))
    if not target.exists():
        atomic_write(target, _table(team))
        return "wrote"
    try:
        text = read_regular_file(target, 1024 * 1024, confine_to=root).decode("utf-8")
        current = tomllib.loads(text)
    except (OSError, ValueError, RecursionError) as e:
        raise StoreError(f"{CONFIG_NAME}: {e}") from None
    if "team" not in current:
        new = text.rstrip("\n") + ("\n\n" if text.strip() else "") + _table(team)
    else:
        existing = config.parse_team(current["team"], CONFIG_NAME)
        if existing == team:
            return "kept"
        if not force:
            raise StoreError(
                f"this repository is already connected to {existing.url} as {existing.repo}; "
                "pass --force to replace that"
            )
        new, count = _TABLE.subn(lambda _: _table(team) + "\n", text, count=1)
        if not count:
            raise StoreError(f"could not find the [team] table in {CONFIG_NAME}; edit it by hand")
        new = new.rstrip("\n") + "\n"
    try:  # never leave a config file behind that no longer loads, or that says something else
        ok = config.from_dict(tomllib.loads(new), CONFIG_NAME).team == team
    except (ValueError, ConfigError):
        ok = False
    if not ok:
        raise StoreError(f"could not add [team] to {CONFIG_NAME} safely; add it by hand:\n{_table(team)}")
    atomic_write(target, new)
    return "updated"


def workflow_text(team: TeamConfig) -> str:
    return (
        _WORKFLOW_TEMPLATE.replace("__URL__", team.url)
        .replace("__BRANCH__", team.branch)
        .replace("__PR_BRANCH__", PR_BRANCH)
        .replace("__VERSION__", __version__)
    )


# --- Commands -------------------------------------------------------------------------------------------


def cmd_init(args: argparse.Namespace) -> int:
    root = _root()
    team = _parse(args.url, args.repo, args.branch or _default_branch(root))
    in_pyproject = False
    if not (root / CONFIG_NAME).exists() and (root / "pyproject.toml").is_file():
        try:
            data = tomllib.loads(
                read_regular_file(root / "pyproject.toml", 1024 * 1024, confine_to=root).decode("utf-8")
            )
        except (OSError, ValueError, RecursionError):
            data = {}
        tool = data.get("tool")
        in_pyproject = isinstance(tool, dict) and isinstance(tool.get("memscan"), dict)

    if in_pyproject:
        # A new .memscan.toml would take over from [tool.memscan] and drop every setting kept there.
        say("This repository keeps its memscan settings in pyproject.toml. Add this table to it:")
        say()
        say(_table(team, "[tool.memscan.team]"))
    else:
        say(f"{_write_settings(root, team, args.force):<8} {CONFIG_NAME}  [team]")
    if not args.no_workflow:
        target = _safe_target(root, WORKFLOW)
        if target.exists() and not args.force:
            say(f"{'kept':<8} {WORKFLOW.as_posix()} (exists; use --force to overwrite)")
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            atomic_write(target, workflow_text(team))
            say(f"{'wrote':<8} {WORKFLOW.as_posix()}")
    say()
    say(f"This repository reports to {team.url} as {team.repo} (default branch: {team.branch}).")
    say("Next:")
    say(f"  1. On the Team server, an administrator connects the repository '{team.repo}' and copies its token.")
    say(f"  2. Save that token as the Actions secret {ENV_TOKEN} in this repository.")
    say("  3. Let the workflow open pull requests: Settings > Actions > General > Workflow permissions >")
    say('     "Allow GitHub Actions to create and approve pull requests".')
    say(f"  4. Commit {CONFIG_NAME}{'' if args.no_workflow else ' and ' + WORKFLOW.as_posix()}.")
    say("     For your checks to run on that pull request, also save a GitHub App or fine-grained token as")
    say("     MEMSCAN_TEAM_PR_TOKEN: a pull request opened with the workflow's own token starts no workflows.")
    say(f"To propose memory from your own machine: 'memscan team login --url {team.url}', then")
    say("'memscan team propose'.")
    return EXIT_OK


def _server_url(args: argparse.Namespace) -> str:
    if args.url:
        return _parse(args.url).url
    url = _settings(_root()).url
    if not url:
        raise StoreError("which server? Pass --url, or run this inside a repository connected with 'memscan team init'")
    return url


def cmd_login(args: argparse.Namespace) -> int:
    url = _server_url(args)
    teamclient.check_pin(url)
    # The address may come from .memscan.toml, which a branch or a pull request can change. Say where the
    # key is about to go, and do not send it somewhere new without being told to.
    known = bool(teamclient.load_saved(url))
    if sys.stdin.isatty():
        if not args.url and not known:
            say(f"This repository names {url} as its Team server, and you have not signed in there before.")
            if input("Send your sign-in key to that address? [y/N] ").strip().lower() not in ("y", "yes"):
                raise StoreError("nothing was sent")
        key = getpass.getpass(f"Sign-in key for {url}: ")
    else:
        if not args.url and not known:
            raise StoreError(
                f"this would send your sign-in key to {url}, which you have not signed in to before; "
                "pass --url with that address to confirm it"
            )
        key = sys.stdin.readline(400)
    key = key.strip()
    if not key.startswith("mst_u_"):
        raise StoreError(
            f"that is not a sign-in key (they start with mst_u_). A repository's token belongs in CI, as ${ENV_TOKEN}"
        )
    who = Client(url, "", key).call("GET", "/api/v1/whoami")
    teamclient.save_token(url, key)
    say(f"Signed in to {url} as {inline(str(who.get('email', '')), 200)} ({inline(str(who.get('role', '')), 20)}).")
    say(f"The key is saved in {teamclient.credentials_path()}, readable only by you.")
    return EXIT_OK


def cmd_logout(args: argparse.Namespace) -> int:
    url = _server_url(args)
    teamclient.save_token(url, None)
    say(f"Forgot the sign-in key for {url}. Revoke it on the server too if this machine is no longer yours.")
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    root = _root()
    team = _connected(root)
    token, source = teamclient.load_token(team.url)
    say(f"Team server   {team.url}")
    say(f"Repository    {team.repo}  (default branch: {team.branch})")
    say(f"Token         {source or 'none'}")
    if not token:
        say(f"Run 'memscan team login --url {team.url}' to propose from this machine. CI uses the secret {ENV_TOKEN}.")
        return EXIT_OK
    who = Client.from_config(team).call("GET", "/api/v1/whoami")
    if who.get("kind") == "person":
        say(f"Signed in as  {inline(str(who.get('email', '')), 200)} ({inline(str(who.get('role', '')), 20)})")
    else:
        name = inline(str(who.get("repo", "")), 200)
        say(f"Signed in as  the repository {name}")
        if name != team.repo:
            say(f"That token belongs to another repository. '{team.repo}' needs its own.")
            return EXIT_ERROR
    return EXIT_OK


def cmd_push(args: argparse.Namespace) -> int:
    store = open_store(args)
    cfg = config.load(None, cwd=store.root)
    client = None if args.dry_run else Client.from_config(cfg.team)
    other = _wrong_branch(store.root, cfg.team, args.any_branch)
    if other and client is not None:
        say(f"Nothing sent: this is {other}, and the Team server is told about '{cfg.team.branch}'.")
        return EXIT_OK
    try:
        with contextlib.chdir(store.root):  # the scan and its baseline are relative to the repository
            run = pipeline.scan(["."], cfg)
    except pipeline.BaselineError as e:
        raise StoreError(str(e)) from None
    findings, _ = config.apply(cfg, run.findings)
    failing = cfg.fail_on is not None and any(f.severity >= cfg.fail_on for f in findings)
    payload = teamclient.snapshot(store, run, findings, failing)
    if client is None:
        write(None, json_text(payload) + "\n")
        return EXIT_OK
    got = client.call("POST", client.repo_path("snapshot"), payload).get("received")
    got = got if isinstance(got, dict) else {}
    left_out = len(store.approved) + len(store.shared) - len(payload["memories"])
    say(
        f"Sent to {client.url}: {len(payload['memories'])} memories, {len(payload['inbox'])} waiting in the inbox, "
        f"gate {'failing' if failing else 'passing'}."
    )
    if left_out:
        say(f"{left_out} entr{'y was' if left_out == 1 else 'ies were'} left out: invalid, or holding a credential.")

    def count(key: str) -> int:
        value = got.get(key)
        return value if isinstance(value, int) and not isinstance(value, bool) and 0 < value < 10**9 else 0

    news = [
        f"{count(k)} {label}"
        for k, label in (
            ("new_proposals", "new to review"),
            ("merged", "now in effect"),
            ("overridden", "rejected there but in effect here"),
        )
        if count(k)
    ]
    if news:
        say("On the server: " + ", ".join(news) + ".")
    # A snapshot is cut off at the server's limits. Say so: what was left out is not reviewed or searchable.
    cut = [
        f"{count(k)} {one if count(k) == 1 else many}"
        for k, one, many in (
            ("memories_left_out", "memory", "memories"),
            ("inbox_left_out", "entry waiting in the inbox", "entries waiting in the inbox"),
        )
        if count(k)
    ]
    if cut:
        say(
            "Left out by the server, which takes a limited number per repository: " + " and ".join(cut) + ". "
            "Retire or decide what is no longer needed; the rest are sent with a later push."
        )
    return EXIT_OK


def cmd_propose(args: argparse.Namespace) -> int:
    store = open_store(args)
    team = config.load(None, cwd=store.root).team
    client = None if args.dry_run else Client.from_config(team)
    if args.source:
        found = gather(store, args.source)
    else:
        found = [Candidate(_read_text(args.text), type=args.type, source="cli")]

    counts: Counter[str] = Counter()
    lines: list[str] = []
    items: list[dict[str, Any]] = []
    titles: list[str] = []
    for c in found:
        if c.personal and not args.include_personal:
            counts["personal"] += 1
            continue
        o = store.propose(
            c.text,
            type=c.type,
            paths=tuple(args.path),
            evidence=args.evidence or "",
            source=c.source,
            origin=c.origin,
            again=args.again,
            dry_run=True,  # checked against this repository's store and scanner; nothing is written here
        )
        item = teamclient.proposal(o)
        if item is not None and o.entry is not None:
            if args.again:
                item["again"] = True
            items.append(item)
            titles.append(o.entry.title)
        elif o.status == "added" and o.entry is not None:
            counts["blocked"] += 1  # it holds a credential; this repository's block-on setting let it by
            lines.append(f"  blocked  {'MS201':<16} {o.entry.title}")
        elif o.status == "blocked" and o.entry is not None:
            counts["blocked"] += 1
            rules = ", ".join(sorted({f.rule.id for f in store.blocking(o.findings)}))
            lines.append(f"  blocked  {rules:<16} {o.entry.title}")
        elif o.status in ("duplicate", "dismissed"):
            counts[o.status] += 1
        else:
            counts["invalid"] += 1
            lines.append(f"  skipped  {inline(o.detail, 120)}")

    if client is None:
        counts["added"] = len(items)
        lines = [f"  would send  {t}" for t in titles] + lines
    else:
        for title, r in zip(titles, teamclient.send_proposals(client, items), strict=True):
            outcome = r.get("outcome")
            if outcome == "added":
                counts["added"] += 1
                number = r.get("id") if isinstance(r.get("id"), int) and not isinstance(r.get("id"), bool) else "?"
                lines.append(f"  sent     #{number!s:<15} {title}")
            elif outcome in ("known", "duplicate"):
                counts["known"] += 1
            elif outcome == "blocked":
                counts["blocked"] += 1
                lines.append(f"  blocked  {inline(str(r.get('detail', '')), 60):<16} {title}")
            else:
                counts["invalid"] += 1
                lines.append(f"  refused  {inline(str(r.get('detail', '')), 120)}")

    labels = [
        ("added", "would be sent" if client is None else "sent for review"),
        ("known", "already on the server"),
        ("duplicate", "already in this repository"),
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
    if counts["added"] and client is not None:
        say(f"Reviewers will find {'it' if counts['added'] == 1 else 'them'} at {client.url}/#/inbox.")
    if counts["blocked"]:
        return EXIT_FINDINGS
    return EXIT_ERROR if counts["invalid"] and not counts["added"] else EXIT_OK


def cmd_apply(args: argparse.Namespace) -> int:
    store = open_store(args)
    team = config.load(None, cwd=store.root).team
    client = Client.from_config(team)
    other = _wrong_branch(store.root, team, args.any_branch)
    if other:
        say(f"Nothing applied: this is {other}, and decisions are applied to '{team.branch}'.")
        return EXIT_OK
    decisions = client.call("GET", client.repo_path("decisions")).get("decisions")
    result = teamclient.apply(store, decisions, dry_run=args.dry_run)
    for line in result.lines:
        say(line)
    if args.dry_run:
        say(f"{result.changed} decision(s) would be applied, {len(result.skipped)} skipped. Nothing was written.")
        return EXIT_OK
    if result.changed and not args.no_sync:
        n = do_sync(store, quiet=True)
        say(f"Synced {n} agent file(s)." if n else "Agent files were already up to date.")
    if result.done or result.skipped:
        client.call("POST", client.repo_path("applied"), {"ids": result.done, "skipped": result.skipped})
    if not result.done and not result.skipped:
        say("No decisions are waiting.")
    elif not result.changed and not result.skipped:
        say("Every decision is already carried out in this working tree.")
    else:
        say(
            f"Applied {result.changed} decision(s)"
            + (f", skipped {len(result.skipped)}" if result.skipped else "")
            + ". Commit the result as a pull request."
        )
    return EXIT_OK
