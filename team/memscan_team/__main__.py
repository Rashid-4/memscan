"""Run and administer a memscan Team server.

    memscan-team --config team.toml serve
    memscan-team --config team.toml user add ada@acme.dev --name "Ada Lovelace" --role admin  # prints a key once
    memscan-team --config team.toml user list
    memscan-team --config team.toml user role ada@acme.dev reviewer
    memscan-team --config team.toml user disable ada@acme.dev  # and 'user enable'
    memscan-team --config team.toml user key ada@acme.dev      # another sign-in key for them
    memscan-team --config team.toml user keys ada@acme.dev     # their keys, with the number 'user revoke' takes
    memscan-team --config team.toml user revoke ada@acme.dev 7
    memscan-team --config team.toml user unlink ada@acme.dev   # let a new single sign-on identity claim the account
    memscan-team --config team.toml repo add acme/web          # prints the repository's token once
    memscan-team --config team.toml repo list
    memscan-team --config team.toml repo token acme/web        # a new token; the old one stops working
    memscan-team --config team.toml repo remove acme/web --yes
    memscan-team --config team.toml audit > audit.csv

(`python -m memscan_team` works in place of `memscan-team`.) Every command needs --config: the settings file
says where the database is, and a command that guessed would work on the wrong one. Everything these commands
change is written to the audit log as 'cli'.

Configuration (team.toml):

    base_url = "https://memory.acme.dev"    # the address people use; cookies and sign-in depend on it
    data = "/var/lib/memscan-team"          # where team.sqlite3 lives; a relative path starts at this file
    host = "127.0.0.1"
    port = 8770
    trust_proxy = true                      # the client address is the last X-Forwarded-For entry

    [oidc]                                  # optional single sign-on
    issuer = "https://accounts.google.com"
    client_id = "..."
    client_secret = "..."                   # or the MEMSCAN_TEAM_OIDC_SECRET environment variable
    allowed_domains = ["acme.dev"]          # people from these domains are added on first sign-in
    default_role = "member"
    groups_claim = "groups"                 # optional: let the provider's groups decide who gets in, and as what
    create_accounts = true                  # with groups: add people who have a mapped group on first sign-in
    require = true                          # people sign in through the provider only; sign-in keys are refused

    [oidc.roles]                            # with groups_claim: group name = role (admin, reviewer or member)
    "memory-admins" = "admin"
    "engineering" = "member"

    [notify]                                # optional
    slack_webhook = "https://hooks.slack.com/services/..."   # or MEMSCAN_TEAM_SLACK_WEBHOOK
    webhook = "https://example.com/hooks/memscan"
    webhook_secret = "..."                  # or MEMSCAN_TEAM_WEBHOOK_SECRET; signs each delivery
    stale_days = 7                          # report a repository that has not pushed for this long; 0 never does
"""

from __future__ import annotations

import argparse
import os
import re
import sqlite3
import sys
import threading
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from . import __version__, net
from .core import ROLES, Team, TeamError, repos_of
from .db import Database, SchemaError
from .notify import Webhooks
from .oidc import Oidc, OidcConfig
from .server import App, make_server, run, watch_stale

_KEYS = {"base_url", "data", "host", "port", "trust_proxy", "oidc", "notify"}
_OIDC_KEYS = {
    "issuer",
    "client_id",
    "client_secret",
    "allowed_domains",
    "default_role",
    "require_verified_email",
    "groups_claim",
    "roles",
    "create_accounts",
    "require",
}
_NOTIFY_KEYS = {"slack_webhook", "webhook", "webhook_secret", "stale_days"}
MAX_ROLE_GROUPS = 200  # groups that [oidc.roles] may name
_DOMAIN = re.compile(
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+\Z"
)


class ConfigError(ValueError):
    pass


@dataclass
class Settings:
    base_url: str = "http://127.0.0.1:8770"
    data: str = "."
    host: str = "127.0.0.1"
    port: int = 8770
    trust_proxy: bool = False
    oidc: OidcConfig | None = None
    notify: dict[str, str] = field(default_factory=dict)
    stale_days: int = 7


def _table(data: dict[str, Any], name: str, allowed: set[str]) -> dict[str, Any]:
    table = data.get(name, {})
    if not isinstance(table, dict):
        raise ConfigError(f"[{name}] must be a table")
    unknown = sorted(set(table) - allowed)
    if unknown:
        raise ConfigError(f"[{name}]: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(allowed))}")
    return table


def load_settings(path: str | None, env: dict[str, str] | None = None) -> Settings:
    """Settings from a TOML file. Unknown keys are errors, and secrets may come from the environment."""
    env = dict(os.environ) if env is None else env
    data: dict[str, Any] = {}
    if path:
        try:
            data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError) as e:
            raise ConfigError(f"{path}: {e}") from None
    unknown = sorted(set(data) - _KEYS)
    if unknown:
        raise ConfigError(f"unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(_KEYS))}")
    s = Settings()
    for key, kind in (("base_url", str), ("data", str), ("host", str), ("port", int), ("trust_proxy", bool)):
        if key in data:
            if not isinstance(data[key], kind) or (kind is int and isinstance(data[key], bool)):
                raise ConfigError(f"'{key}' has the wrong type")
            setattr(s, key, data[key])
    s.base_url = s.base_url.rstrip("/")
    if not 0 <= s.port <= 65535:
        raise ConfigError("'port' must be between 0 and 65535")
    if path and not Path(s.data).is_absolute():
        # Relative to the settings file, not to wherever the command happens to be run from: the same
        # file must always mean the same database.
        s.data = str(Path(path).resolve().parent / s.data)

    oidc = _table(data, "oidc", _OIDC_KEYS)
    if "oidc" in data and not oidc:
        raise ConfigError("[oidc] is empty: set issuer, client_id and client_secret, or remove the table")
    if oidc:
        secret = oidc.get("client_secret") or env.get("MEMSCAN_TEAM_OIDC_SECRET", "")
        domains = oidc.get("allowed_domains", [])
        role = oidc.get("default_role", "member")
        if not all(isinstance(oidc.get(k), str) and oidc.get(k) for k in ("issuer", "client_id")) or not secret:
            raise ConfigError("[oidc] needs issuer, client_id and client_secret (or MEMSCAN_TEAM_OIDC_SECRET)")
        if not isinstance(secret, str):
            raise ConfigError("[oidc] client_secret is text")
        # Everything that can be checked without asking the provider is checked now, not when the first
        # person tries to sign in.
        issuer = urlsplit(oidc["issuer"])
        if not net.allowed(oidc["issuer"]) or issuer.query or issuer.fragment:
            raise ConfigError("[oidc] issuer must be an https URL, such as https://accounts.google.com")
        if not isinstance(domains, list) or not all(isinstance(d, str) and d for d in domains):
            raise ConfigError("[oidc] allowed_domains is a list of domain names")
        if not all(_DOMAIN.match(d) for d in domains):
            raise ConfigError("[oidc] allowed_domains holds domain names such as 'example.com', without '@'")
        if role not in ("member", "reviewer"):
            raise ConfigError("[oidc] default_role is 'member' or 'reviewer'; make administrators by hand")
        verified = oidc.get("require_verified_email", True)
        if not isinstance(verified, bool):
            raise ConfigError("[oidc] require_verified_email is true or false")
        s.oidc = OidcConfig(oidc["issuer"], oidc["client_id"], str(secret), tuple(domains), role, verified)
        _groups(oidc, s.oidc)

    notify = _table(data, "notify", _NOTIFY_KEYS)
    s.stale_days = notify.get("stale_days", 7)
    if isinstance(s.stale_days, bool) or not isinstance(s.stale_days, int) or not 0 <= s.stale_days <= 3650:
        raise ConfigError("[notify] stale_days is a number of days from 0 (never report) to 3650")
    s.notify = {
        "slack_url": notify.get("slack_webhook") or env.get("MEMSCAN_TEAM_SLACK_WEBHOOK", ""),
        "webhook_url": notify.get("webhook", ""),
        "webhook_secret": notify.get("webhook_secret") or env.get("MEMSCAN_TEAM_WEBHOOK_SECRET", ""),
    }
    if not all(isinstance(v, str) for v in s.notify.values()):
        raise ConfigError("[notify] values are text")
    return s


def _groups(oidc: dict[str, Any], config: OidcConfig) -> None:
    """Read and check the settings that let the provider's groups decide who signs in, and whether people
    may sign in any other way. All of it is checked here, when the server starts."""
    claim, roles = oidc.get("groups_claim", ""), oidc.get("roles", {})
    create, require = oidc.get("create_accounts", False), oidc.get("require", False)
    if not isinstance(create, bool) or not isinstance(require, bool):
        raise ConfigError("[oidc] create_accounts and require are true or false")
    if not isinstance(claim, str) or not re.fullmatch(r"[!-~]{1,200}", claim or "x"):
        raise ConfigError("[oidc] groups_claim is the name of a claim, such as 'groups'")
    if not isinstance(roles, dict):
        raise ConfigError("[oidc.roles] is a table of group name = role")
    if bool(claim) != bool(roles):
        raise ConfigError(
            "[oidc] groups_claim and [oidc.roles] go together: the claim that lists a person's groups, and "
            "which role each group gives"
        )
    if len(roles) > MAX_ROLE_GROUPS:
        raise ConfigError(f"[oidc.roles] names more than {MAX_ROLE_GROUPS} groups")
    for group, role in roles.items():
        if not group or len(group) > 200 or not isinstance(role, str) or role not in ROLES:
            raise ConfigError(
                "[oidc.roles] maps a group's name (up to 200 characters) to 'admin', 'reviewer' or 'member', "
                'for example "memory-admins" = "admin"'
            )
    if create and not claim:
        raise ConfigError("[oidc] create_accounts needs groups_claim: a mapped group is what earns an account")
    if create and not config.allowed_domains:
        raise ConfigError(
            "[oidc] create_accounts needs allowed_domains: with a provider other organisations use too, the "
            "domain is what says an account is yours"
        )
    config.groups_claim, config.roles = claim, tuple(sorted(roles.items()))
    config.create_accounts, config.require = create, require


def open_team(settings: Settings, *, with_notifications: bool = False) -> Team:
    """The database named by the settings, created if this is the first run. Anything that stops it being
    used (a directory that cannot be written, a file that is not a database, a database from a newer
    build) is a ConfigError with the reason, never a traceback."""
    directory = Path(settings.data)
    notifier = None
    if with_notifications:
        try:
            notifier = Webhooks(settings.base_url, **settings.notify)
        except ValueError as e:
            raise ConfigError(str(e)) from None
    db_path = directory / "team.sqlite3"
    try:
        directory.mkdir(parents=True, exist_ok=True)
        if not db_path.exists():
            # Owner-only from the first byte: it holds session and token hashes, and the audit log. SQLite
            # gives its journal files the same permissions as the database.
            os.close(os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    except OSError as e:
        raise ConfigError(
            f"cannot use the data directory {directory}: {e.strerror or e}. "
            "Set 'data' in the settings file to a directory this user can write to"
        ) from None
    try:
        db = Database(db_path)
    except SchemaError as e:
        raise ConfigError(str(e)) from None
    except sqlite3.Error as e:
        raise ConfigError(f"cannot open the database {db_path}: {e}") from None
    team = Team(db, notifier)
    team.stale_days = settings.stale_days
    return team


def build_app(settings: Settings, team: Team) -> App:
    try:
        app = App(team, settings.base_url, trust_proxy=settings.trust_proxy)
    except ValueError as e:
        raise ConfigError(str(e)) from None
    if settings.oidc:
        app.oidc = Oidc(settings.oidc, app.origin + "/auth/oidc/callback")
    return app


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="memscan-team", description="The memscan Team server.")
    parser.add_argument("-V", "--version", action="version", version=f"memscan-team {__version__}")
    parser.add_argument("--config", metavar="FILE", help="settings file (TOML); every command needs it")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)
    sub.add_parser("serve", help="run the server")
    email = "the person's email address"
    slug = "the repository's name on this server, such as acme/web"

    user = sub.add_parser("user", help="people and their sign-in keys").add_subparsers(
        dest="action", metavar="ACTION", required=True
    )
    add = user.add_parser("add", help="add a person and print their first sign-in key")
    add.add_argument("email", help=email)
    add.add_argument("--name", default="", help="their name, as reviewers will see it")
    add.add_argument("--role", choices=ROLES, default="member", help="what they may do (default: member)")
    user.add_parser("list", help="list everyone, with role, state and number of keys")
    role = user.add_parser("role", help="change someone's role")
    role.add_argument("email", help=email)
    role.add_argument("role", choices=ROLES, help="their new role")
    for name, text in (
        ("disable", "stop someone signing in; their sessions end and their keys are refused"),
        ("enable", "let a disabled person sign in again"),
        ("keys", "list someone's sign-in keys"),
        ("unlink", "let the next single sign-on with this address claim the account"),
    ):
        user.add_parser(name, help=text).add_argument("email", help=email)
    key = user.add_parser("key", help="print a new sign-in key for someone")
    key.add_argument("email", help=email)
    key.add_argument("--label", default="", help="a name for the key, so its owner can tell their keys apart")
    repos = user.add_parser("repos", help="say which repositories someone may work in")
    repos.add_argument("email", help=email)
    repos.add_argument(
        "repos",
        nargs="+",
        metavar="PATTERN",
        help="a repository's name, or a pattern such as 'acme/*'; '*' is every repository",
    )
    revoke = user.add_parser("revoke", help="revoke one of someone's sign-in keys")
    revoke.add_argument("email", help=email)
    revoke.add_argument("key", type=int, metavar="NUMBER", help="the key's number, from 'user keys'")

    repo = sub.add_parser("repo", help="repositories and their CI tokens").add_subparsers(
        dest="action", metavar="ACTION", required=True
    )
    repo.add_parser("add", help="connect a repository and print its token").add_argument("slug", help=slug)
    repo.add_parser("list", help="list connected repositories")
    repo.add_parser("token", help="print a new CI token; the old one stops working").add_argument("slug", help=slug)
    remove = repo.add_parser("remove", help="disconnect a repository; its proposals and reviews are deleted")
    remove.add_argument("slug", help=slug)
    remove.add_argument("--yes", action="store_true", help="really delete its proposals and reviews here")
    sub.add_parser("audit", help="print the audit log as CSV")
    return parser


def _person(team: Team, email: str) -> dict[str, Any]:
    found = team.user_by_email(email)
    if found is None:
        raise TeamError("no one here has that email")
    return found


_NO_KEYS = (
    "Sign-in keys are refused on this server ([oidc] require = true): people sign in through single sign-on, "
    "and this key will not work."
)


def _user_command(team: Team, args: argparse.Namespace, *, sso_only: bool = False) -> None:
    """People and keys, from the command line. Whatever changes is logged as 'cli'; so is what is read,
    because the lists name everyone. `sso_only` is true where sign-in keys are refused for people."""
    if args.action == "add":
        person = team.add_user(args.email, args.name, args.role, actor="cli")
        if sso_only:
            print(f"Added {person['email']} as {person['role']}. They sign in through single sign-on.")
            return
        print(f"Added {person['email']} as {person['role']}. Their sign-in key, shown once:")
        print(team.new_key(person["id"], "first sign-in", actor="cli"))
        return
    if args.action == "list":
        people = team.users()
        team.log("cli", "user.listed", detail=f"{len(people)} people")
        for u in people:
            state = "disabled" if u["disabled"] else "active"
            line = f"{u['email']:<40} {u['role']:<9} {state:<9} {u['key_count']} key(s)  {u['name']}".rstrip()
            limited = u["role"] != "admin" and "*" not in repos_of(u)
            print(line + (f"  (only {' '.join(repos_of(u)) or 'no repository'})" if limited else ""))
        return
    person = _person(team, args.email)
    if args.action == "role":
        changed = team.update_user(person["id"], role=args.role, actor="cli")
        print(f"{changed['email']} is now {changed['role']}.")
    elif args.action in ("disable", "enable"):
        changed = team.update_user(person["id"], disabled=args.action == "disable", actor="cli")
        print(
            f"{changed['email']} is disabled: their sessions have ended and their keys are refused."
            if changed["disabled"]
            else f"{changed['email']} can sign in again."
        )
    elif args.action == "repos":
        changed = team.set_access(person["id"], args.repos, actor="cli")
        print(f"{changed['email']} may work in: {' '.join(repos_of(changed))}")
        if changed["role"] == "admin":
            print("They are an administrator, and administrators may work in every repository whatever is set here.")
    elif args.action == "keys":
        keys = team.keys(person["id"])
        team.log("cli", "key.listed", subject=person["email"], detail=f"{len(keys)} key(s)")
        for k in keys:
            print(f"{k['id']:<6} created {k['created']}  last used {k['last_used'] or 'never'}  {k['label']}".rstrip())
        if not keys:
            print(f"{person['email']} has no sign-in keys.")
    elif args.action == "revoke":
        if not any(k["id"] == args.key for k in team.keys(person["id"])):
            raise TeamError(f"{person['email']} has no key number {args.key}; see 'user keys {person['email']}'")
        team.revoke_key(args.key, None, operator="cli")
        print(f"Revoked key {args.key} of {person['email']}. Sessions it opened have ended.")
    elif args.action == "unlink":
        team.unlink_subject(person["id"], actor="cli")
        print(f"Unlinked {person['email']} from its identity at the provider.")
    else:
        print(team.new_key(person["id"], args.label, actor="cli"))
        if sso_only:
            print(_NO_KEYS, file=sys.stderr)


def _repo_command(team: Team, args: argparse.Namespace) -> None:
    if args.action == "add":
        _repo, token = team.add_repo(args.slug, actor="cli")
        print(f"Connected {args.slug}. Store this as the MEMSCAN_TEAM_TOKEN secret in its CI; it is shown once:")
        print(token)
    elif args.action == "list":
        repos = team.overview()["repos"]
        team.log("cli", "repo.listed", detail=f"{len(repos)} repositories")
        for r in repos:
            pushed = f"last push {r['pushed']}" if r["pushed"] else "never pushed"
            print(f"{r['slug']:<40} scan {r['gate']:<8} {r['memories']} in effect  {r['open']} to review  {pushed}")
    elif args.action == "token":
        token = team.rotate_repo_token(args.slug, actor="cli")
        print(f"A new token for {args.slug}. The old one has stopped working; save this as its CI secret now:")
        print(token)
    else:
        team.repo(args.slug)  # say "no such repository" before asking for --yes
        if not args.yes:
            raise TeamError(
                f"this deletes every proposal and review of {args.slug} on this server (the repository itself "
                "is not touched, and the audit log keeps its rows). Add --yes to go ahead"
            )
        team.remove_repo(args.slug, actor="cli")
        print(f"Disconnected {args.slug}. Its token no longer works.")


def _serve(settings: Settings, team: Team) -> None:
    app = build_app(settings, team)
    try:
        server = make_server(app, settings.host, settings.port)
    except OSError as e:
        raise ConfigError(
            f"cannot listen on {settings.host} port {settings.port}: {e.strerror or e}. "
            "Is another server running there, or is 'host' not an address of this machine?"
        ) from None
    if not team.db.one("SELECT 1 AS x FROM users WHERE role = 'admin' AND disabled = 0"):
        print("No administrator yet. Create one with: memscan-team user add EMAIL --role admin", file=sys.stderr)
    if app.secure and not settings.trust_proxy:
        print(
            "trust_proxy is off, so every request appears to come from the proxy and the rate limits "
            "are shared by everyone. Set trust_proxy = true if all traffic comes through your own proxy.",
            file=sys.stderr,
        )
    quiet = threading.Event()
    watcher = watch_stale(team, quiet) if settings.stale_days else None
    try:
        run(server, lambda at: print(f"memscan Team at {settings.base_url} (listening on {at})", file=sys.stderr))
    finally:
        quiet.set()
        if watcher is not None:
            watcher.join(5.0)  # a check under way finishes before the database is closed
    flush = getattr(team.notifier, "flush", None)
    if callable(flush):
        flush(3.0)  # notifications already queued get a moment to leave


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if not args.config:
        # Without it the database would be wherever the command was run from: a second, empty one.
        print(
            "memscan-team: say which server with --config FILE (its settings file). Nothing was read or created.",
            file=sys.stderr,
        )
        return 2
    team = None
    try:
        settings = load_settings(args.config)
        team = open_team(settings, with_notifications=args.command == "serve")
        if team.db.upgraded_from is not None:
            print(
                f"memscan-team: brought the database up to date (schema {team.db.upgraded_from} to "
                f"{team.db.version}). Versions older than this one can no longer open it.",
                file=sys.stderr,
            )
        if args.command == "serve":
            _serve(settings, team)
        elif args.command == "user":
            _user_command(team, args, sso_only=bool(settings.oidc and settings.oidc.require))
        elif args.command == "repo":
            _repo_command(team, args)
        elif args.command == "audit":
            sys.stdout.write(team.events_csv())
    except (ConfigError, TeamError) as e:
        print(f"memscan-team: {e}", file=sys.stderr)
        return 2
    finally:
        if team is not None:
            team.db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
