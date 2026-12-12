"""Shared pieces for the memscan Team tests: a live server on a free port, and a plain HTTP caller."""

from __future__ import annotations

import http.client
import json
import shutil
import tempfile
import threading
from pathlib import Path
from typing import Any

import helpers  # puts src/ and team/ on the path

helpers.needs("team", "memscan_team")

from memscan_team.core import Team
from memscan_team.db import Database
from memscan_team.server import App, make_server


def new_team(directory: Path, notifier: Any = None) -> Team:
    return Team(Database(directory / "team.sqlite3"), notifier)


class LiveTeam:
    """A Team server with an administrator (Ada), a reviewer (Grace), a member (Mei) and one repository."""

    def __init__(self, notifier: Any = None, base_url: str | None = None, **app_options: Any):
        self.notifier, self.base_url, self.app_options = notifier, base_url, app_options

    def __enter__(self) -> LiveTeam:
        self.dir = Path(tempfile.mkdtemp(prefix="memscan-team-test-"))
        self.team = new_team(self.dir, self.notifier)
        self.ada = self.team.add_user("ada@acme.dev", "Ada Lovelace", "admin")
        self.grace = self.team.add_user("grace@acme.dev", "Grace Hopper", "reviewer")
        self.mei = self.team.add_user("mei@acme.dev", "Mei Tanaka", "member")
        self.keys = {u["email"]: self.team.new_key(u["id"]) for u in (self.ada, self.grace, self.mei)}
        self.repo, self.token = self.team.add_repo("acme/web")
        self.app = App(self.team, self.base_url or "http://127.0.0.1:1", **self.app_options)
        self.server = make_server(self.app)
        self.port = self.server.server_address[1]
        self.url = f"http://127.0.0.1:{self.port}"
        if self.base_url is None:
            self.app.origin = self.url  # the port was not known when the app was made
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, *exc: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)
        self.team.db.close()
        shutil.rmtree(self.dir, ignore_errors=True)

    # --- HTTP -----------------------------------------------------------------------------------------

    def call(
        self,
        method: str,
        path: str,
        body: Any = None,
        *,
        token: str | None = None,
        session: tuple[str, str] | None = None,
        headers: dict[str, str] | None = None,
        raw: bytes | None = None,
    ) -> tuple[int, Any, dict[str, str]]:
        """(status, parsed JSON or raw bytes, headers). `session` is (cookie, csrf) from sign_in()."""
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        sent = {"Host": f"127.0.0.1:{self.port}"}
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            sent["Content-Type"] = "application/json"
        if token:
            sent["Authorization"] = f"Bearer {token}"
        if session:
            sent["Cookie"] = session[0]
            if method != "GET":
                sent["X-Memscan-CSRF"] = session[1]
        sent.update(headers or {})
        try:
            conn.request(method, path, body=data, headers=sent)
            response = conn.getresponse()
            payload = response.read()
        finally:
            conn.close()
        got = {k.lower(): v for k, v in response.getheaders()}
        try:
            return response.status, json.loads(payload), got
        except ValueError:
            return response.status, payload, got

    def sign_in(self, email: str = "ada@acme.dev") -> tuple[str, str]:
        status, body, headers = self.call("POST", "/api/session", {"key": self.keys[email]})
        assert status == 200, (status, body)
        return headers["set-cookie"].split(";")[0], body["csrf"]


def snapshot(**parts: Any) -> dict[str, Any]:
    """A minimal valid snapshot, with anything given replacing the defaults."""
    base: dict[str, Any] = {
        "version": 1,
        "memscan": "0.2.0",
        "commit": "0123456789abcdef",
        "branch": "main",
        "gate": {"failed": False, "summary": {}, "findings": []},
        "health": {"score": 100, "grade": "A"},
        "memories": [],
        "inbox": [],
        "dismissed": [],
        "inventory": {"files": [], "mcp_servers": []},
    }
    base.update(parts)
    return base


def memory(body: str, **fields: Any) -> dict[str, Any]:
    return {"id": "mem_x", "state": "approved", "active": True, "type": "note", "body": body, **fields}
