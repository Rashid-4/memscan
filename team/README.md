# memscan Team

A self-hosted server for reviewing agent memory across repositories: one inbox, approval rules, search, single sign-on, notifications and an audit log. The repositories stay in charge of their own files; the server never has write access to them.

```bash
python -m pip install . ./team                       # from the repository root
cp team/team.example.toml team.toml                  # set base_url and data
memscan-team --config team.toml user add ada@example.com --role admin
memscan-team --config team.toml serve                # behind a TLS-terminating proxy
```

Then open `base_url` in a browser and sign in with the key `user add` printed. `memscan-team --help` lists the rest: people, keys and repositories can all be managed from the command line, and every command needs `--config`.

Or with Docker, from the repository root: `docker build -f team/Dockerfile -t memscan-team .`

To run it from a checkout without installing: `PYTHONPATH=src:team python3 -m memscan_team --config team.toml serve`.

Everything else is in [docs/team.md](../docs/team.md): connecting repositories, proposing and reviewing, approval rules, single sign-on, notifications, the API and the security model.

## Layout

| File | What it holds |
| --- | --- |
| `memscan_team/core.py` | People, keys, repositories, snapshots, proposals, approval rules, the audit log |
| `memscan_team/server.py` | HTTP routing, who may call what, sessions, CSRF, single sign-on callback |
| `memscan_team/db.py` | The SQLite schema, upgrades from older schemas, and a single locked connection |
| `memscan_team/oidc.py`, `net.py`, `notify.py`, `ratelimit.py` | Single sign-on, outbound requests, notifications, rate limits |
| `memscan_team/assets/` | The web app: plain HTML, CSS and JavaScript, no build step |
| `tools/sync_console_css.py` | Writes the local console's stylesheet from this app's shared sections, so the two apps stay one family. Run it after changing `assets/app.css`; `tests/test_app_styles.py` fails if they drift |

Tests are in `tests/test_team_*.py` at the repository root and run with the rest: `python3 -m unittest discover -s tests`. `tests/test_team_webapp.py` runs the web app's real script under a stub DOM and needs Node; it is skipped without it.

## Licence

This directory is not part of the `memscan` package on PyPI, and the MIT licence in the repository root has not been extended to it. Decide how the Team server is licensed before distributing it.
