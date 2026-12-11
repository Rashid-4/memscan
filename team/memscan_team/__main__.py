"""Run and administer a memscan Team server.

    memscan-team --config team.toml serve
    memscan-team --config team.toml user add ada@acme.dev --name "Ada Lovelace" --role admin  # prints a key once
    memscan-team --config team.toml user key ada@acme.dev      # another sign-in key for them
    memscan-team --config team.toml user unlink ada@acme.dev   # let a new single sign-on identity claim the account
    memscan-team --config team.toml repo add acme/web          # prints the repository's token once
    memscan-team --config team.toml audit > audit.csv

(`python -m memscan_team` works in place of `memscan-team`.)

Configuration (team.toml):

    base_url = "https://memory.acme.dev"    # the address people use; cookies and sign-in depend on it
    data = "/var/lib/memscan-team"          # where team.sqlite3 lives
    host = "127.0.0.1"
    port = 8770
    trust_proxy = true                      # the client address is the last X-Forwarded-For entry

    [oidc]                                  # optional single sign-on
    issuer = "https://accounts.google.com"
    client_id = "..."
    client_secret = "..."                   # or the MEMSCAN_TEAM_OIDC_SECRET environment variable
    allowed_domains = ["acme.dev"]          # people from these domains are added on first sign-in
    default_role = "member"

    [notify]                                # optional
    slack_webhook = "https://hooks.slack.com/services/..."   # or MEMSCAN_TEAM_SLACK_WEBHOOK
    webhook = "https://example.com/hooks/memscan"
    webhook_secret = "..."                  # or MEMSCAN_TEAM_WEBHOOK_SECRET; signs each delivery
"""

from __future__ import annotations

import argparse
import os
import sys
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import __version__
from .core import ROLES, Team, TeamError
from .db import Database
from .notify import Webhooks
from .oidc import Oidc, OidcConfig
from .server import App, serve

_KEYS = {"base_url", "data", "host", "port", "trust_proxy", "oidc", "notify"}
_OIDC_KEYS = {"issuer", "client_id", "client_secret", "allowed_domains", "default_role", "require_verified_email"}
_NOTIFY_KEYS = {"slack_webhook", "webhook", "webhook_secret"}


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

    oidc = _table(data, "oidc", _OIDC_KEYS)
    if oidc:
        secret = oidc.get("client_secret") or env.get("MEMSCAN_TEAM_OIDC_SECRET", "")
        domains = oidc.get("allowed_domains", [])
        role = oidc.get("default_role", "member")
        if not all(isinstance(oidc.get(k), str) and oidc.get(k) for k in ("issuer", "client_id")) or not secret:
            raise ConfigError("[oidc] needs issuer, client_id and client_secret (or MEMSCAN_TEAM_OIDC_SECRET)")
        if not isinstance(domains, list) or not all(isinstance(d, str) and d for d in domains):
            raise ConfigError("[oidc] allowed_domains is a list of domain names")
        if role not in ("member", "reviewer"):
            raise ConfigError("[oidc] default_role is 'member' or 'reviewer'; make administrators by hand")
        verified = oidc.get("require_verified_email", True)
        if not isinstance(verified, bool):
            raise ConfigError("[oidc] require_verified_email is true or false")
        s.oidc = OidcConfig(oidc["issuer"], oidc["client_id"], str(secret), tuple(domains), role, verified)

    notify = _table(data, "notify", _NOTIFY_KEYS)
    s.notify = {
        "slack_url": notify.get("slack_webhook") or env.get("MEMSCAN_TEAM_SLACK_WEBHOOK", ""),
        "webhook_url": notify.get("webhook", ""),
        "webhook_secret": notify.get("webhook_secret") or env.get("MEMSCAN_TEAM_WEBHOOK_SECRET", ""),
    }
    if not all(isinstance(v, str) for v in s.notify.values()):
        raise ConfigError("[notify] values are text")
    return s


def open_team(settings: Settings, *, with_notifications: bool = False) -> Team:
    directory = Path(settings.data)
    directory.mkdir(parents=True, exist_ok=True)
    notifier = None
    if with_notifications:
        try:
            notifier = Webhooks(settings.base_url, **settings.notify)
        except ValueError as e:
            raise ConfigError(str(e)) from None
    db_path = directory / "team.sqlite3"
    if not db_path.exists():
        # Owner-only from the first byte: it holds session and token hashes, and the audit log. SQLite
        # gives its journal files the same permissions as the database.
        os.close(os.open(db_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600))
    return Team(Database(db_path), notifier)


def build_app(settings: Settings, team: Team) -> App:
    try:
        app = App(team, settings.base_url, trust_proxy=settings.trust_proxy)
    except ValueError as e:
        raise ConfigError(str(e)) from None
    if settings.oidc:
        app.oidc = Oidc(settings.oidc, app.origin + "/auth/oidc/callback")
    return app


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="memscan-team", description="The memscan Team server.")
    parser.add_argument("-V", "--version", action="version", version=f"memscan-team {__version__}")
    parser.add_argument("--config", metavar="FILE", help="settings file (TOML)")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND", required=True)
    sub.add_parser("serve", help="run the server")
    user = sub.add_parser("user", help="add people and create sign-in keys").add_subparsers(
        dest="action", required=True
    )
    add = user.add_parser("add", help="add a person and print their first sign-in key")
    add.add_argument("email")
    add.add_argument("--name", default="")
    add.add_argument("--role", choices=ROLES, default="member")
    key = user.add_parser("key", help="print a new sign-in key for someone")
    key.add_argument("email")
    key.add_argument("--label", default="")
    unlink = user.add_parser("unlink", help="let the next single sign-on with this address claim the account")
    unlink.add_argument("email")
    repo = sub.add_parser("repo", help="connect repositories").add_subparsers(dest="action", required=True)
    repo.add_parser("add", help="connect a repository and print its token").add_argument("slug")
    sub.add_parser("audit", help="print the audit log as CSV")
    args = parser.parse_args(argv)

    team = None
    try:
        settings = load_settings(args.config)
        team = open_team(settings, with_notifications=args.command == "serve")
        if args.command == "serve":
            app = build_app(settings, team)
            if not team.db.one("SELECT 1 AS x FROM users WHERE role = 'admin' AND disabled = 0"):
                print(
                    "No administrator yet. Create one with: memscan-team user add EMAIL --role admin", file=sys.stderr
                )
            if app.secure and not settings.trust_proxy:
                print(
                    "trust_proxy is off, so every request appears to come from the proxy and the rate limits "
                    "are shared by everyone. Set trust_proxy = true if all traffic comes through your own proxy.",
                    file=sys.stderr,
                )
            serve(
                app,
                settings.host,
                settings.port,
                lambda at: print(f"memscan Team at {settings.base_url} (listening on {at})", file=sys.stderr),
            )
        elif args.command == "user" and args.action == "add":
            person = team.add_user(args.email, args.name, args.role, actor="cli")
            print(f"Added {person['email']} as {person['role']}. Their sign-in key, shown once:")
            print(team.new_key(person["id"], "first sign-in", actor="cli"))
        elif args.command == "user":
            found = team.user_by_email(args.email)
            if found is None:
                raise TeamError("no one here has that email")
            if args.action == "unlink":
                team.unlink_subject(found["id"], actor="cli")
                print(f"Unlinked {found['email']} from its identity at the provider.")
            else:
                print(team.new_key(found["id"], args.label, actor="cli"))
        elif args.command == "repo":
            _repo, token = team.add_repo(args.slug, actor="cli")
            print(f"Connected {args.slug}. Store this as the MEMSCAN_TEAM_TOKEN secret in its CI; it is shown once:")
            print(token)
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
