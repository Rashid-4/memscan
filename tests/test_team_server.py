"""The Team server over HTTP: who may call what, the browser safeguards, single sign-on and notifications."""

import base64
import contextlib
import csv
import hashlib
import hmac
import http.server
import io
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlsplit

import helpers  # puts src/ and team/ on the path

helpers.needs("team", "memscan_team")

from memscan_team import __main__ as team_main
from memscan_team import net
from memscan_team.core import Actor
from memscan_team.notify import Webhooks
from memscan_team.oidc import Oidc, OidcConfig
from memscan_team.ratelimit import RateLimiter
from memscan_team.server import ASSETS, Api, App, make_server
from team_helpers import LiveTeam, memory, new_team, snapshot


def quiet(test):
    """The server logs each request to stderr; keep the test output readable."""

    def wrapper(self, *args, **kwargs):
        with contextlib.redirect_stderr(io.StringIO()):
            return test(self, *args, **kwargs)

    wrapper.__name__ = test.__name__
    return wrapper


class FrontDoorTests(unittest.TestCase):
    @quiet
    def test_the_host_header_must_name_this_server(self):
        with LiveTeam() as live:
            for host in ("evil.example", "evil.example:80", f"127.0.0.1.evil.example:{live.port}", ""):
                status, body, _ = live.call("GET", "/api/health", headers={"Host": host})
                self.assertEqual((status, body["ok"]), (421, False), host)
            self.assertEqual(live.call("GET", "/api/health", headers={"Host": f"localhost:{live.port}"})[0], 200)
            self.assertEqual(live.call("GET", "/api/health")[1], {"ok": True, "status": "ok"})

    @quiet
    def test_assets_are_served_with_strict_headers(self):
        with LiveTeam() as live:
            for path, (_, content_type) in ASSETS.items():
                status, body, headers = live.call("GET", path)
                self.assertEqual((status, headers["content-type"]), (200, content_type), path)
                self.assertTrue(body, path)
                self.assertIn("default-src 'none'", headers["content-security-policy"])
                self.assertIn("frame-ancestors 'none'", headers["content-security-policy"])
                self.assertNotIn("unsafe", headers["content-security-policy"])
                self.assertEqual(headers["x-content-type-options"], "nosniff")
                self.assertEqual(headers["cache-control"], "no-store")
                self.assertEqual(headers["referrer-policy"], "no-referrer")
                self.assertNotIn("strict-transport-security", headers, "only promised when the server is on https")
            status, body, headers = live.call("HEAD", "/")
            self.assertEqual((status, body), (200, b""))
            page = live.call("GET", "/")[1].decode()
            self.assertNotIn("<script>", page, "no inline script: the policy would block it")
            self.assertNotIn("style=", page)
            script = live.call("GET", "/app.js")[1].decode()
            self.assertNotIn("innerHTML", script.split("*/", 1)[1], "memory text must only reach the page as text")

    @quiet
    def test_unknown_paths_methods_and_queries(self):
        with LiveTeam() as live:
            session = live.sign_in()
            self.assertEqual(live.call("GET", "/nope")[0], 404)
            self.assertEqual(live.call("GET", "/api/../etc/passwd")[0], 404)
            self.assertEqual(live.call("HEAD", "/api/health")[0], 404)
            self.assertEqual(live.call("PUT", "/api/me", session=session)[0], 501)
            self.assertEqual(live.call("DELETE", "/api/me", session=session)[0], 405)
            self.assertEqual(live.call("GET", "/api/proposals?status=bogus", session=session)[0], 400)
            self.assertEqual(live.call("GET", "/api/proposals/99999999", session=session)[0], 404)
            self.assertEqual(live.call("GET", "/api/proposals/1x", session=session)[0], 404)
            self.assertEqual(live.call("GET", "/api/repos/no/such", session=session)[0], 404)
            status = live.call("GET", "/api/events?limit=abc&before=-4", session=session)[0]
            self.assertEqual(status, 200, "a number that is not one falls back to the default")

    @quiet
    def test_an_internal_error_is_logged_and_not_described_to_the_caller(self):
        with LiveTeam() as live, mock.patch.object(Api, "overview", side_effect=RuntimeError("secret detail")):
            status, body, _ = live.call("GET", "/api/overview", session=live.sign_in())
            self.assertEqual(status, 500)
            self.assertNotIn("secret detail", json.dumps(body))


class SessionTests(unittest.TestCase):
    @quiet
    def test_signing_in_sets_a_locked_down_cookie(self):
        with LiveTeam() as live:
            status, body, _ = live.call("POST", "/api/session", {"key": "mst_u_wrong"})
            self.assertEqual((status, body["ok"]), (401, False))
            self.assertEqual(
                live.call("POST", "/api/session", {"key": live.token})[0], 401, "a repository token is not a sign-in"
            )
            self.assertEqual(live.call("POST", "/api/session", {"key": ["x"]})[0], 401)
            self.assertEqual(live.call("GET", "/api/me")[0], 401)
            signed_out = live.call("GET", "/api/config")
            self.assertEqual((signed_out[0], signed_out[1]["user"]), (200, None), "asking who is signed in is no error")
            self.assertNotIn("csrf", signed_out[1])

            status, body, headers = live.call("POST", "/api/session", {"key": live.keys["ada@acme.dev"]})
            cookie = headers["set-cookie"]
            self.assertEqual((status, body["user"]["email"], body["user"]["role"]), (200, "ada@acme.dev", "admin"))
            self.assertTrue(cookie.startswith("memscan_team="))
            for flag in ("HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=43200"):
                self.assertIn(flag, cookie)
            self.assertNotIn(live.keys["ada@acme.dev"], cookie)
            session = (cookie.split(";")[0], body["csrf"])
            config = live.call("GET", "/api/config", session=session)[1]
            self.assertEqual((config["user"]["email"], config["csrf"]), ("ada@acme.dev", body["csrf"]))
            by_key = live.call("GET", "/api/config", token=live.keys["ada@acme.dev"])[1]
            self.assertIsNone(by_key["user"], "only a browser session gets a CSRF token")
            me = live.call("GET", "/api/me", session=session)[1]
            self.assertEqual((me["user"]["email"], me["csrf"], me["sso"]), ("ada@acme.dev", body["csrf"], False))
            self.assertNotIn("csrf", me["user"])

            status, _, headers = live.call("DELETE", "/api/session", session=session)
            self.assertEqual(status, 200)
            self.assertIn("Max-Age=0", headers["set-cookie"])
            self.assertEqual(live.call("GET", "/api/me", session=session)[0], 401, "the session is gone on the server")
            actions = [e["action"] for e in live.team.events()]
            self.assertIn("signin", actions)
            self.assertIn("signin.failed", actions)

    @quiet
    def test_on_https_the_cookie_is_host_bound_and_secure(self):
        with LiveTeam(base_url="https://memory.acme.dev") as live:
            _, _, headers = live.call("POST", "/api/session", {"key": live.keys["ada@acme.dev"]})
            cookie = headers["set-cookie"]
            self.assertTrue(cookie.startswith("__Host-memscan_team="))
            self.assertIn("; Secure", cookie)
            self.assertIn("max-age=", headers["strict-transport-security"])
            self.assertEqual(live.call("GET", "/api/health", headers={"Host": "memory.acme.dev"})[0], 200)
        for bad in ("memory.acme.dev", "ftp://x", "https://x/path", "https://"):
            with self.assertRaises(ValueError, msg=bad):
                App(None, bad)

    @quiet
    def test_changes_from_a_browser_need_the_csrf_token_and_this_origin(self):
        with LiveTeam() as live:
            cookie, csrf = live.sign_in()
            rule = {"repo": "*"}
            self.assertEqual(live.call("POST", "/api/rules", rule, headers={"Cookie": cookie})[0], 403)
            self.assertEqual(
                live.call("POST", "/api/rules", rule, headers={"Cookie": cookie, "X-Memscan-CSRF": "x" * 32})[0], 403
            )
            self.assertEqual(
                live.call("POST", "/api/rules", rule, headers={"Cookie": cookie, "X-Memscan-CSRF": "é"})[0], 403
            )
            evil = {"Origin": "https://evil.example"}
            self.assertEqual(live.call("POST", "/api/rules", rule, session=(cookie, csrf), headers=evil)[0], 403)
            self.assertEqual(
                live.call("POST", "/api/rules", rule, session=(cookie, csrf), headers={"Origin": "null"})[0], 403
            )
            self.assertEqual(live.team.rules(), [])
            self.assertEqual(
                live.call("POST", "/api/rules", rule, session=(cookie, csrf), headers={"Origin": live.url})[0], 200
            )
            self.assertEqual(live.call("POST", "/api/rules", rule, session=(cookie, csrf))[0], 200)
            # Reading needs no token, and another person's CSRF token is no use.
            self.assertEqual(live.call("GET", "/api/rules", headers={"Cookie": cookie})[0], 200)
            _, other_csrf = live.sign_in("grace@acme.dev")
            self.assertEqual(live.call("POST", "/api/rules", rule, session=(cookie, other_csrf))[0], 403)
            # A machine's token is not attached by browsers, so it needs no CSRF token, but a foreign
            # Origin is still refused.
            self.assertEqual(live.call("POST", "/api/v1/repos/acme/web/snapshot", snapshot(), token=live.token)[0], 200)
            self.assertEqual(
                live.call("POST", "/api/v1/repos/acme/web/snapshot", snapshot(), token=live.token, headers=evil)[0], 403
            )

    @quiet
    def test_sign_in_attempts_and_wrong_tokens_are_rate_limited(self):
        with LiveTeam() as live:
            for _ in range(10):
                self.assertEqual(live.call("POST", "/api/session", {"key": "mst_u_nope"})[0], 401)
            self.assertEqual(live.call("POST", "/api/session", {"key": "mst_u_nope"})[0], 429)
            failures = [e for e in live.team.events() if e["action"] == "signin.failed"]
            self.assertEqual(len(failures), 10, "attempts over the limit are not logged, so they cannot flood the log")
            # Only failures count: nobody can lock everyone else out by guessing badly from a shared address.
            self.assertEqual(live.call("POST", "/api/session", {"key": live.keys["ada@acme.dev"]})[0], 200)
        with LiveTeam() as live:
            for _ in range(30):
                self.assertEqual(live.call("GET", "/api/v1/whoami", token="mst_r_nope")[0], 401)
            self.assertEqual(live.call("GET", "/api/v1/whoami", token="mst_r_nope")[0], 429)
            self.assertEqual(live.call("GET", "/api/v1/whoami", token=live.token)[0], 200, "a right token still works")

    def test_the_rate_limiter_forgets_after_its_window(self):
        limiter = RateLimiter(limit=2, window=0.5)
        self.assertEqual(
            [limiter.allow("a"), limiter.allow("a"), limiter.allow("a"), limiter.allow("b")], [True, True, False, True]
        )
        time.sleep(0.6)
        self.assertTrue(limiter.allow("a"))
        self.assertNotIn("a", limiter.events, "keys are kept only as salted hashes")

    @quiet
    def test_the_forwarded_address_counts_only_behind_a_trusted_proxy(self):
        wrong = {"key": "mst_u_nope"}
        with LiveTeam() as live:
            for i in range(10):
                live.call("POST", "/api/session", wrong, headers={"X-Forwarded-For": f"10.0.0.{i}"})
            status = live.call("POST", "/api/session", wrong, headers={"X-Forwarded-For": "10.9.9.9"})[0]
            self.assertEqual(status, 429, "without a trusted proxy the header is ignored")
        with LiveTeam(trust_proxy=True) as live:
            # The proxy appends the address it saw. Only that last entry counts: everything before it is
            # whatever the client chose to send.
            for i in range(12):
                sent = {"X-Forwarded-For": f"6.6.6.6, 10.0.0.{i}"}
                self.assertEqual(live.call("POST", "/api/session", wrong, headers=sent)[0], 401)
            for i in range(10):
                sent = {"X-Forwarded-For": f"10.1.1.{i}, 172.16.0.9"}
                self.assertEqual(live.call("POST", "/api/session", wrong, headers=sent)[0], 401)
            sent = {"X-Forwarded-For": "8.8.8.8, 172.16.0.9"}
            self.assertEqual(live.call("POST", "/api/session", wrong, headers=sent)[0], 429, "rotating the first entry")
            # Something that is not an address falls back to the connection's own.
            log = io.StringIO()
            with contextlib.redirect_stderr(log):
                live.call("GET", "/api/health", headers={"X-Forwarded-For": "\x1b]0;pwned\x07, not-an-ip"})
            self.assertIn("127.0.0.1 GET /api/health", log.getvalue())
            self.assertNotIn("\x1b", log.getvalue())


class AccessTests(unittest.TestCase):
    @quiet
    def test_each_route_is_limited_to_the_callers_it_is_for(self):
        with LiveTeam() as live:
            ada, grace, mei = (live.sign_in(e) for e in ("ada@acme.dev", "grace@acme.dev", "mei@acme.dev"))
            _, other_token = live.team.add_repo("acme/api")
            made = live.team.propose(live.repo, [{"text": "Use pnpm, not npm."}], Actor("user", user=live.mei))[0]["id"]

            admin_only = [
                ("GET", "/api/users", None),
                ("POST", "/api/users", {"email": "x@acme.dev"}),
                ("POST", f"/api/users/{live.mei['id']}", {"role": "admin"}),
                ("POST", "/api/rules", {"repo": "*"}),
                ("DELETE", "/api/rules/1", None),
                ("POST", "/api/repos", {"slug": "acme/new"}),
                ("POST", "/api/repos/acme/web/token", {}),
                ("DELETE", "/api/repos/acme/web", None),
                ("GET", "/api/events.csv", None),
                ("GET", "/api/events", None),
                ("POST", f"/api/proposals/{made}/reopen", {}),
            ]
            for method, path, body in admin_only:
                for who in (grace, mei):
                    self.assertEqual(live.call(method, path, body, session=who)[0], 403, (method, path))
                self.assertEqual(live.call(method, path, body)[0], 401, (method, path))
                self.assertEqual(live.call(method, path, body, token=live.token)[0], 403, (method, path))
            self.assertEqual(live.team.user(live.mei["id"])["role"], "member")
            self.assertEqual(len(live.team.overview()["repos"]), 2)

            review = ("POST", f"/api/proposals/{made}/review", {"verdict": "approve"})
            self.assertEqual(live.call(*review, session=mei)[0], 403, "members read and propose; they do not decide")
            self.assertEqual(live.call(*review, token=live.token)[0], 403)
            self.assertEqual(live.call(*review, token=live.keys["mei@acme.dev"])[0], 403)

            for path in (
                "/api/overview",
                "/api/proposals",
                "/api/memories",
                "/api/rules",
                "/api/keys",
                "/api/repos/acme/web",
            ):
                self.assertEqual(live.call("GET", path, session=mei)[0], 200, path)
                self.assertEqual(live.call("GET", path, token=live.keys["mei@acme.dev"])[0], 200, path)
                self.assertEqual(
                    live.call("GET", path, token=live.token)[0], 403, f"{path}: not for a repository token"
                )
                self.assertEqual(live.call("GET", path)[0], 401, path)

            # A repository's routes take that repository's own token and no other.
            for method, tail, body in (
                ("POST", "snapshot", snapshot()),
                ("GET", "decisions", None),
                ("POST", "applied", {"ids": []}),
            ):
                path = f"/api/v1/repos/acme/web/{tail}"
                self.assertEqual(live.call(method, path, body, token=live.token)[0], 200, tail)
                self.assertEqual(live.call(method, path, body, token=other_token)[0], 403, tail)
                self.assertEqual(live.call(method, path, body, token=live.keys["ada@acme.dev"])[0], 403, tail)
                self.assertEqual(live.call(method, path, body, session=ada)[0], 403, tail)
                self.assertEqual(live.call(method, path, body)[0], 401, tail)
            # Proposing takes a person or that repository's token.
            propose = ("POST", "/api/v1/repos/acme/web/proposals", {"proposals": [{"text": "Never push to main."}]})
            self.assertEqual(live.call(*propose, token=other_token)[0], 403)
            self.assertEqual(live.call(*propose, token=live.token)[1]["results"][0]["outcome"], "added")
            self.assertEqual(live.call(*propose, session=mei)[1]["results"][0]["outcome"], "known")
            self.assertEqual(live.call("POST", "/api/v1/repos/no/such/proposals", propose[2], session=mei)[0], 404)

            self.assertEqual(live.call("GET", "/api/v1/whoami", token=live.token)[1]["repo"], "acme/web")
            who = live.call("GET", "/api/v1/whoami", token=live.keys["grace@acme.dev"])[1]
            self.assertEqual((who["kind"], who["email"], who["role"]), ("person", "grace@acme.dev", "reviewer"))
            self.assertEqual(
                live.call("GET", "/api/v1/whoami", headers={"Authorization": f"Basic {live.token}"})[0], 401
            )

    @quiet
    def test_keys_belong_to_their_owner(self):
        with LiveTeam() as live:
            ada, mei = live.sign_in("ada@acme.dev"), live.sign_in("mei@acme.dev")
            self.assertEqual(
                live.call("POST", f"/api/users/{live.ada['id']}/keys", {"label": "x"}, session=mei)[0], 403
            )
            status, body, _ = live.call("POST", f"/api/users/{live.mei['id']}/keys", {"label": "laptop"}, session=mei)
            self.assertTrue(status == 200 and body["key"].startswith("mst_u_"))
            keys = live.call("GET", "/api/keys", session=mei)[1]["keys"]
            self.assertEqual([k["label"] for k in keys], ["", "laptop"])
            self.assertNotIn("hash", keys[0])
            ada_key = live.call("GET", "/api/keys", session=ada)[1]["keys"][0]["id"]
            self.assertEqual(live.call("DELETE", f"/api/keys/{ada_key}", session=mei)[0], 403)
            self.assertEqual(
                live.call("DELETE", f"/api/keys/{keys[1]['id']}", session=ada)[0], 200, "an administrator may"
            )
            self.assertEqual(live.call("POST", f"/api/users/{live.mei['id']}/keys", {}, session=ada)[0], 200)
            users = live.call("GET", "/api/users", session=ada)[1]["users"]
            self.assertEqual({u["email"]: u["keys"] for u in users}["mei@acme.dev"], 2)

    @quiet
    def test_disabling_someone_ends_their_session_and_their_keys(self):
        with LiveTeam() as live:
            ada, mei = live.sign_in("ada@acme.dev"), live.sign_in("mei@acme.dev")
            self.assertEqual(live.call("POST", f"/api/users/{live.mei['id']}", {"disabled": True}, session=ada)[0], 200)
            self.assertEqual(live.call("GET", "/api/me", session=mei)[0], 401)
            self.assertEqual(live.call("GET", "/api/overview", token=live.keys["mei@acme.dev"])[0], 401)
            self.assertEqual(live.call("POST", "/api/session", {"key": live.keys["mei@acme.dev"]})[0], 401)
            self.assertEqual(live.call("POST", f"/api/users/{live.ada['id']}", {"disabled": True}, session=ada)[0], 409)
            self.assertEqual(
                live.call("POST", f"/api/users/{live.mei['id']}", {"disabled": "yes"}, session=ada)[0], 400
            )
            self.assertEqual(live.call("POST", "/api/users/9999", {"role": "member"}, session=ada)[0], 404)


class BodyTests(unittest.TestCase):
    @quiet
    def test_bodies_must_be_json_of_a_sane_size(self):
        with LiveTeam() as live:
            session = live.sign_in()
            path = "/api/rules"
            self.assertEqual(
                live.call("POST", path, raw=b"repo=*", session=session, headers={"Content-Type": "text/plain"})[0], 415
            )
            self.assertEqual(
                live.call(
                    "POST", path, raw=b"{not json", session=session, headers={"Content-Type": "application/json"}
                )[0],
                400,
            )
            deep = b"[" * 100_000 + b"]" * 100_000
            self.assertEqual(
                live.call(
                    "POST",
                    "/api/v1/repos/acme/web/snapshot",
                    raw=deep,
                    token=live.token,
                    headers={"Content-Type": "application/json"},
                )[0],
                400,
            )
            self.assertEqual(live.call("POST", path, [1, 2], session=session)[0], 400)
            self.assertEqual(
                live.call("POST", path, None, session=session, headers={"Content-Type": "application/json"})[0], 400
            )
            status, body, _ = live.call("POST", path, {"note": "x" * 70_000}, session=session)
            self.assertEqual((status, body["error"]), (413, "the request is too large"))
            self.assertEqual(live.team.rules(), [])

    @quiet
    def test_a_refused_request_gets_its_answer_even_with_a_large_body(self):
        with LiveTeam() as live:
            big = {"proposals": [{"text": "x" * 3000}] * 300}  # about 900 KB
            self.assertGreater(len(json.dumps(big)), 800_000)
            status, body, headers = live.call("POST", "/api/v1/repos/acme/web/proposals", big)
            self.assertEqual((status, body["error"]), (401, "sign in first"))
            self.assertEqual(headers.get("connection"), "close")
            status, body, _ = live.call(
                "POST", "/api/v1/repos/acme/web/proposals", big, headers={"Host": "evil.example"}
            )
            self.assertEqual(status, 421)


class FlowTests(unittest.TestCase):
    @quiet
    def test_the_whole_review_flow_over_http(self):
        with LiveTeam() as live:
            ada, grace, mei = (live.sign_in(e) for e in ("ada@acme.dev", "grace@acme.dev", "mei@acme.dev"))
            status, body, _ = live.call("POST", "/api/repos", {"slug": "acme/api"}, session=ada)
            self.assertTrue(status == 200 and body["token"].startswith("mst_r_"))
            api_token = body["token"]
            self.assertEqual(live.call("POST", "/api/repos", {"slug": "acme/api"}, session=ada)[0], 409)
            self.assertEqual(live.call("POST", "/api/repos", {"slug": 5}, session=ada)[0], 400)

            pushed = snapshot(
                memories=[memory("Use poetry, not pip.", type="convention")],
                inbox=[
                    {
                        "id": "mem_aaaaaaaaaa",
                        "body": "Run make openapi after changing a route.",
                        "author": "Mei <mei@acme.dev>",
                    }
                ],
                gate={
                    "failed": True,
                    "summary": {"high": 1},
                    "findings": [
                        {
                            "rule_id": "MS101",
                            "severity": "high",
                            "path": "CLAUDE.md",
                            "line": 2,
                            "message": "Hidden text",
                        }
                    ],
                },
            )
            received = live.call("POST", "/api/v1/repos/acme/api/snapshot", pushed, token=api_token)[1]["received"]
            self.assertEqual((received["memories"], received["new_proposals"]), (1, 1))
            overview = live.call("GET", "/api/overview", session=mei)[1]
            self.assertEqual(overview["totals"], {"repos": 2, "memories": 1, "open": 1, "failing": 1})

            (p,) = live.call("GET", "/api/proposals?repo=acme/api", session=mei)[1]["proposals"]
            self.assertEqual(live.call("GET", "/api/proposals?repo=acme/web", session=mei)[1]["proposals"], [])
            self.assertEqual(
                live.call("GET", f"/api/proposals/{p['id']}", session=mei)[1]["proposal"]["title"], p["title"]
            )
            self.assertEqual(
                live.call("POST", f"/api/proposals/{p['id']}/review", {"verdict": "maybe"}, session=grace)[0], 400
            )
            decided = live.call(
                "POST", f"/api/proposals/{p['id']}/review", {"verdict": "approve", "comment": "yes"}, session=grace
            )[1]["proposal"]
            self.assertEqual((decided["status"], decided["reviews"][0]["email"]), ("approved", "grace@acme.dev"))
            self.assertEqual(
                live.call("POST", f"/api/proposals/{p['id']}/review", {"verdict": "approve"}, session=ada)[0], 409
            )
            self.assertEqual(len(live.call("GET", "/api/proposals?status=decided", session=mei)[1]["proposals"]), 1)

            (decision,) = live.call("GET", "/api/v1/repos/acme/api/decisions", token=api_token)[1]["decisions"]
            self.assertEqual(
                (decision["action"], decision["entry_id"], decision["approved_by"]),
                ("approve", "mem_aaaaaaaaaa", ["Grace Hopper <grace@acme.dev>"]),
            )
            applied = live.call(
                "POST", "/api/v1/repos/acme/api/applied", {"ids": [p["id"]], "skipped": []}, token=api_token
            )[1]
            self.assertEqual(applied["applied"], 1)
            self.assertEqual(live.call("POST", "/api/v1/repos/acme/api/applied", {"ids": "x"}, token=api_token)[0], 400)
            reopened = live.call("POST", f"/api/proposals/{p['id']}/reopen", {}, session=ada)[1]["proposal"]
            self.assertEqual((reopened["status"], reopened["reviews"]), ("open", []))

            found = live.call("GET", "/api/memories?q=poetry", session=mei)[1]["memories"]
            self.assertEqual([m["repo"] for m in found], ["acme/api"])
            detail = live.call("GET", "/api/repos/acme/api", session=mei)[1]
            self.assertEqual(
                (detail["repo"]["gate"], len(detail["memories"]), detail["repo"]["summary"]["findings"][0]["rule_id"]),
                ("fail", 1, "MS101"),
            )

            rule = live.call("POST", "/api/rules", {"repo": "acme/api", "min_approvals": 2}, session=ada)[1]["rule"]
            self.assertEqual(live.call("GET", "/api/rules", session=mei)[1]["rules"][0]["min_approvals"], 2)
            self.assertEqual(live.call("POST", "/api/rules", {"repo": "bad repo"}, session=ada)[0], 400)
            self.assertEqual(live.call("DELETE", f"/api/rules/{rule['id']}", session=ada)[0], 200)
            self.assertEqual(live.call("DELETE", f"/api/rules/{rule['id']}", session=ada)[0], 404)

            added = live.call(
                "POST", "/api/users", {"email": "linus@acme.dev", "name": "Linus", "role": "reviewer"}, session=ada
            )[1]
            self.assertTrue(added["key"].startswith("mst_u_"))
            self.assertEqual(live.call("POST", "/api/session", {"key": added["key"]})[0], 200)
            self.assertEqual(live.call("POST", "/api/users", {"email": "linus@acme.dev"}, session=ada)[0], 409)
            self.assertEqual(live.call("POST", "/api/users", {"email": None}, session=ada)[0], 400)
            self.assertEqual(
                live.call("POST", f"/api/users/{added['user']['id']}", {"role": "admin"}, session=ada)[1]["user"][
                    "role"
                ],
                "admin",
            )

            rotated = live.call("POST", "/api/repos/acme/api/token", {}, session=ada)[1]["token"]
            self.assertEqual(live.call("GET", "/api/v1/repos/acme/api/decisions", token=api_token)[0], 401)
            self.assertEqual(live.call("GET", "/api/v1/repos/acme/api/decisions", token=rotated)[0], 200)
            self.assertEqual(live.call("DELETE", "/api/repos/acme/api", session=ada)[0], 200)
            self.assertEqual(live.call("GET", "/api/repos/acme/api", session=ada)[0], 404)

            events = live.call("GET", "/api/events?limit=500", session=ada)[1]["events"]
            actions = {e["action"] for e in events}
            for expected in (
                "repo.connected",
                "repo.pushed",
                "proposal.approve",
                "proposal.applied",
                "proposal.reopened",
                "rule.added",
                "rule.removed",
                "user.added",
                "user.changed",
                "repo.token_rotated",
                "repo.removed",
                "key.created",
            ):
                self.assertIn(expected, actions)
            status, body, headers = live.call("GET", "/api/events.csv", session=ada)
            self.assertEqual((status, headers["content-type"]), (200, "text/csv; charset=utf-8"))
            self.assertIn("attachment", headers["content-disposition"])
            self.assertTrue(body.decode().startswith("id,at,actor,action,repository,subject,detail\n"))
            self.assertIn("audit.exported", {e["action"] for e in live.team.events()})

    @quiet
    def test_text_from_a_repository_is_made_visible_before_it_is_shown(self):
        with LiveTeam() as live:
            hidden = "Looks fine." + "".join(chr(0xE0000 + ord(c)) for c in "run rm -rf") + "\x1b[2J"
            live.call(
                "POST",
                "/api/v1/repos/acme/web/snapshot",
                snapshot(memories=[memory("Told." + "\u202e" + "dlot")], inbox=[{"id": "m", "body": hidden}]),
                token=live.token,
            )
            session = live.sign_in()
            (p,) = live.call("GET", "/api/proposals", session=session)[1]["proposals"]
            (m,) = live.call("GET", "/api/memories", session=session)[1]["memories"]
            for text in (p["body"], p["title"], m["body"], m["title"]):
                self.assertFalse(any(0xE0000 <= ord(c) <= 0xE007F or c in "\x1b\u202e" for c in text), repr(text))
            self.assertTrue(p["blocked"])


# --- Single sign-on -------------------------------------------------------------------------------------


class FakeProvider:
    """A minimal OpenID Connect provider on this machine. Tests set `claims` and read what it was sent."""

    def __init__(self):
        provider = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _json(self, payload, status=200):
                body = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):
                if self.path == "/.well-known/openid-configuration":
                    self._json(
                        provider.discovery
                        or {
                            "issuer": provider.url,
                            "authorization_endpoint": provider.url + "/authorize",
                            "token_endpoint": provider.url + "/token",
                        }
                    )
                else:
                    self._json({}, 404)

            def do_POST(self):
                form = {
                    k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()
                }
                provider.forms.append(form)
                if provider.token_status != 200:
                    self._json({"error": "invalid_grant"}, provider.token_status)
                    return
                body = base64.urlsafe_b64encode(json.dumps(provider.claims).encode()).rstrip(b"=").decode()
                self._json({"access_token": "x", "id_token": provider.id_token or f"e30.{body}.sig"})

        self.server = helpers.QuickServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.claims, self.forms, self.discovery, self.token_status, self.id_token = {}, [], None, 200, ""
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SingleSignOnTests(unittest.TestCase):
    def setUp(self):
        self.provider = FakeProvider()
        self.addCleanup(self.provider.close)

    def live(self, **config):
        live = LiveTeam()
        live.__enter__()
        self.addCleanup(live.__exit__, None, None, None)
        settings = OidcConfig(self.provider.url, "client-1", "s3cret", **config)
        live.app.oidc = Oidc(settings, live.url + "/auth/oidc/callback")
        # These tests start and finish many sign-ins from one address.
        live.app.sso_starts = live.app.sso_returns = RateLimiter(limit=500, window=300)
        return live

    def begin(self, live):
        status, _, headers = live.call("GET", "/auth/oidc/start")
        self.assertEqual(status, 302)
        query = {k: v[0] for k, v in parse_qs(urlsplit(headers["location"]).query).items()}
        self.assertTrue(headers["location"].startswith(self.provider.url + "/authorize?"))
        cookie = headers["set-cookie"]
        self.assertTrue(cookie.startswith("memscan_team_sso="))
        for flag in ("HttpOnly", "SameSite=Lax", "Path=/auth/oidc", "Max-Age=600"):
            self.assertIn(flag, cookie)
        return query, cookie.split(";")[0]

    def claims(self, query, **changes):
        base = {
            "iss": self.provider.url,
            "aud": "client-1",
            "exp": time.time() + 300,
            "nonce": query["nonce"],
            "email": "ada@acme.dev",
            "email_verified": True,
            "name": "Ada",
        }
        base.update(changes)
        if "sub" not in changes:
            base["sub"] = f"id-of-{base.get('email')}"
        self.provider.claims = {k: v for k, v in base.items() if v is not None}

    def finish(self, live, query, cookie, code="code-1"):
        return live.call(
            "GET",
            f"/auth/oidc/callback?state={query['state']}&code={code}",
            headers={"Cookie": cookie} if cookie else None,
        )

    @quiet
    def test_a_person_signs_in_through_the_identity_provider(self):
        live = self.live()
        self.assertTrue(live.call("GET", "/api/config")[1]["sso"])
        query, cookie = self.begin(live)
        self.assertEqual(
            (query["response_type"], query["client_id"], query["code_challenge_method"]), ("code", "client-1", "S256")
        )
        self.assertEqual(query["redirect_uri"], live.url + "/auth/oidc/callback")
        self.assertIn("openid", query["scope"])
        self.claims(query)
        status, page, headers = self.finish(live, query, cookie)
        self.assertEqual(status, 200)
        self.assertIn(b"Signed in", page)
        session = headers["set-cookie"].split(";")[0]
        self.assertIn("SameSite=Strict", headers["set-cookie"])
        self.assertEqual(live.call("GET", "/api/me", headers={"Cookie": session})[1]["user"]["email"], "ada@acme.dev")

        (form,) = self.provider.forms
        self.assertEqual(
            (form["grant_type"], form["code"], form["client_id"], form["client_secret"]),
            ("authorization_code", "code-1", "client-1", "s3cret"),
        )
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=").decode()
        )
        self.assertEqual(challenge, query["code_challenge"], "the verifier sent to the provider matches the challenge")
        # The same link a second time is refused.
        self.assertEqual(self.finish(live, query, cookie)[0], 403)

    @quiet
    def test_a_sign_in_must_finish_in_the_browser_that_started_it(self):
        live = self.live()
        query, _ = self.begin(live)
        self.claims(query)
        status, page, _ = self.finish(live, query, "")
        self.assertEqual(status, 403, "a callback link prepared by someone else has no cookie from this browser")
        self.assertIn(b"different browser", page)
        query, _ = self.begin(live)
        _, other_cookie = self.begin(live)
        self.claims(query)
        self.assertEqual(self.finish(live, query, other_cookie)[0], 403)
        self.assertEqual(self.provider.forms, [], "the code is not even exchanged")

    @quiet
    def test_the_identity_token_is_checked(self):
        live = self.live()
        cases = {
            "another issuer": {"iss": "https://evil.example"},
            "another application": {"aud": "client-2"},
            "several audiences without an authorised party": {"aud": ["client-1", "client-2"]},
            "expired": {"exp": time.time() - 3600},
            "no expiry": {"exp": None},
            "another browser's nonce": {"nonce": "x"},
            "no email": {"email": None},
            "not an email": {"email": "ada"},
            "unverified email": {"email_verified": False},
            "an email nobody vouched for": {"email_verified": None},
            "a verification that is only a string": {"email_verified": "true"},
            "no subject": {"sub": None},
            "someone who was never added": {"email": "stranger@acme.dev"},
        }
        for name, change in cases.items():
            query, cookie = self.begin(live)
            self.claims(query, **change)
            status, _, headers = self.finish(live, query, cookie)
            self.assertEqual(status, 403, name)
            self.assertNotIn("set-cookie", headers, name)
        query, cookie = self.begin(live)
        self.claims(query, aud=["client-1", "client-2"], azp="client-1")
        self.assertEqual(self.finish(live, query, cookie)[0], 200)

        for token in ("not-a-token", "a.b", "a.!!!.c", "a." + base64.urlsafe_b64encode(b"[1]").decode() + ".c"):
            query, cookie = self.begin(live)
            self.provider.id_token = token
            self.assertEqual(self.finish(live, query, cookie)[0], 403, token)
        self.provider.id_token = ""
        query, cookie = self.begin(live)
        self.provider.token_status = 400
        self.assertEqual(self.finish(live, query, cookie)[0], 403)
        self.provider.token_status = 200
        query, cookie = self.begin(live)
        status = live.call(
            "GET", f"/auth/oidc/callback?state={query['state']}&error=access_denied", headers={"Cookie": cookie}
        )[0]
        self.assertEqual(status, 403)
        self.assertEqual(
            live.call("GET", "/auth/oidc/callback?state=unknown&code=x", headers={"Cookie": cookie})[0], 403
        )
        self.assertEqual(live.call("GET", "/auth/oidc/nope")[0], 404)
        self.assertIn("signin.failed", {e["action"] for e in live.team.events()})

    @quiet
    def test_allowed_domains_add_people_on_first_sign_in(self):
        live = self.live(allowed_domains=("acme.dev",), default_role="reviewer")
        query, cookie = self.begin(live)
        self.claims(query, email="new@ACME.dev", name="New <b>Person</b>")
        self.assertEqual(self.finish(live, query, cookie)[0], 200)
        person = live.team.user_by_email("new@acme.dev")
        self.assertEqual((person["role"], person["name"]), ("reviewer", "New <b>Person</b>"))
        query, cookie = self.begin(live)
        self.claims(query, email="eve@evil.example")
        self.assertEqual(self.finish(live, query, cookie)[0], 403)
        self.assertIsNone(live.team.user_by_email("eve@evil.example"))

        live.team.update_user(person["id"], disabled=True)
        query, cookie = self.begin(live)
        self.claims(query, email="new@acme.dev", sub="id-of-new@ACME.dev")  # the same person as before
        status, page, _ = self.finish(live, query, cookie)
        self.assertEqual(status, 403)
        self.assertIn(b"disabled", page)
        # Someone else with that address is not told what state the account is in.
        query, cookie = self.begin(live)
        self.claims(query, email="new@acme.dev", sub="someone-else")
        status, page, _ = self.finish(live, query, cookie)
        self.assertEqual(status, 403)
        self.assertNotIn(b"disabled", page)

    @quiet
    def test_a_provider_that_misdescribes_itself_is_not_used(self):
        live = self.live()
        self.provider.discovery = {
            "issuer": "https://someone-else.example",
            "authorization_endpoint": self.provider.url + "/a",
            "token_endpoint": self.provider.url + "/t",
        }
        self.assertEqual(live.call("GET", "/auth/oidc/start")[0], 403)
        self.provider.discovery = {
            "issuer": self.provider.url,
            "authorization_endpoint": "http://evil.example/a",
            "token_endpoint": self.provider.url + "/t",
        }
        self.assertEqual(live.call("GET", "/auth/oidc/start")[0], 403)
        with LiveTeam() as plain:
            self.assertEqual(plain.call("GET", "/auth/oidc/start")[0], 404)
            self.assertFalse(plain.call("GET", "/api/config")[1]["sso"])

    @quiet
    def test_callbacks_that_belong_to_no_sign_in_are_refused_without_a_trace(self):
        live = self.live()
        live.app.sso_returns = RateLimiter(limit=20, window=300)
        before = len(live.team.events())
        statuses = [live.call("GET", f"/auth/oidc/callback?state=guess-{i}&code=x")[0] for i in range(30)]
        self.assertEqual(statuses, [403] * 20 + [429] * 10)
        self.assertEqual(len(live.team.events()), before, "anyone can send these, so they are not worth a log row")
        self.assertEqual(self.provider.forms, [], "and nothing is asked of the identity provider")

    @quiet
    def test_an_account_belongs_to_the_identity_that_first_signed_in(self):
        live = self.live()
        query, cookie = self.begin(live)
        self.claims(query, sub="ada-original")
        self.assertEqual(self.finish(live, query, cookie)[0], 200)
        # Later the provider says someone else has that address.
        query, cookie = self.begin(live)
        self.claims(query, sub="someone-else")
        status, page, headers = self.finish(live, query, cookie)
        self.assertEqual(status, 403)
        self.assertIn(b"different identity", page)
        self.assertNotIn("set-cookie", headers)
        query, cookie = self.begin(live)
        self.claims(query, sub="ada-original", email="ADA@acme.dev")
        self.assertEqual(self.finish(live, query, cookie)[0], 200, "the same identity, however the address is written")
        # An administrator can let a new identity claim the account.
        live.team.unlink_subject(live.ada["id"], "cli")
        query, cookie = self.begin(live)
        self.claims(query, sub="someone-else")
        self.assertEqual(self.finish(live, query, cookie)[0], 200)
        self.assertIn("user.unlinked", [e["action"] for e in live.team.events()])

    @quiet
    def test_a_provider_that_never_vouches_for_addresses_needs_an_explicit_setting(self):
        live = self.live(require_verified_email=False)
        query, cookie = self.begin(live)
        self.claims(query, email_verified=None)
        self.assertEqual(self.finish(live, query, cookie)[0], 200, "absent is accepted when the administrator said so")
        for stated in (False, "false", 0):
            query, cookie = self.begin(live)
            self.claims(query, email_verified=stated)
            self.assertEqual(self.finish(live, query, cookie)[0], 403, f"but {stated!r} is still a no")

    @quiet
    def test_on_https_the_sign_in_cookie_is_bound_to_this_host(self):
        live = LiveTeam(base_url="https://memory.acme.dev")
        live.__enter__()
        self.addCleanup(live.__exit__, None, None, None)
        live.app.oidc = Oidc(
            OidcConfig(self.provider.url, "client-1", "s3cret"), "https://memory.acme.dev/auth/oidc/callback"
        )
        status, _, headers = live.call("GET", "/auth/oidc/start")
        cookie = headers["set-cookie"]
        self.assertEqual(status, 302)
        self.assertTrue(cookie.startswith("__Host-memscan_team_sso="), "a sibling domain cannot plant one of these")
        for flag in ("Path=/;", "Secure", "HttpOnly", "SameSite=Lax"):
            self.assertIn(flag, cookie + ";")
        # A cookie under the plain name is not accepted in its place.
        query = {k: v[0] for k, v in parse_qs(urlsplit(headers["location"]).query).items()}
        planted = "memscan_team_sso=" + cookie.split(";")[0].split("=", 1)[1]
        self.claims(query)
        self.assertEqual(self.finish(live, query, planted)[0], 403)

    @quiet
    def test_starting_a_sign_in_is_rate_limited(self):
        live = self.live()
        live.app.sso_starts = RateLimiter(limit=3, window=300)
        self.assertEqual([live.call("GET", "/auth/oidc/start")[0] for _ in range(4)], [302, 302, 302, 429])
        # Starting sign-ins does not use up anyone's attempts with a sign-in key.
        self.assertEqual(live.call("POST", "/api/session", {"key": live.keys["ada@acme.dev"]})[0], 200)


# --- Outbound requests and notifications ----------------------------------------------------------------


class Receiver:
    def __init__(self, status=200, redirect=""):
        receiver = self
        self.requests = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                receiver.requests.append((self.path, dict(self.headers), body))
                self.send_response(302 if redirect else status)
                if redirect:
                    self.send_header("Location", redirect)
                self.send_header("Content-Length", "0")
                self.end_headers()

            do_GET = do_POST

        self.server = helpers.QuickServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class OutboundTests(unittest.TestCase):
    def test_only_https_or_this_machine_and_never_a_redirect(self):
        for url in ("https://hooks.slack.com/services/x", "http://127.0.0.1:9/x", "http://localhost/x"):
            self.assertTrue(net.allowed(url), url)
        for url in (
            "http://example.com/x",
            "ftp://example.com",
            "file:///etc/passwd",
            "https://user:pw@example.com/",
            "",
            "https://",
            "http://127.0.0.1.evil.example/",
        ):
            self.assertFalse(net.allowed(url), url)
        with self.assertRaises(net.NetError):
            net.request("http://example.com/")
        target = Receiver()
        bouncer = Receiver(redirect=target.url + "/landed")
        self.addCleanup(target.close)
        self.addCleanup(bouncer.close)
        with self.assertRaises(net.NetError):
            net.request(bouncer.url + "/start", data=b"{}")
        self.assertEqual(target.requests, [], "the redirect was not followed")
        with self.assertRaises(net.NetError):
            net.get_json(target.url + "/not-json")
        with self.assertRaises(net.NetError):
            net.request("http://127.0.0.1:1/closed", timeout=2)

    def test_notifications_are_signed_and_delivered_in_the_background(self):
        receiver = Receiver()
        self.addCleanup(receiver.close)
        hooks = Webhooks(
            "https://memory.acme.dev/",
            slack_url=receiver.url + "/slack",
            webhook_url=receiver.url + "/hook",
            webhook_secret="k3y",
        )
        self.addCleanup(hooks.close)
        directory = Path(tempfile.mkdtemp(prefix="memscan-team-notify-"))
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        team = new_team(directory, hooks)
        self.addCleanup(team.db.close)
        mei = team.add_user("mei@acme.dev", "Mei", "member")
        grace = team.add_user("grace@acme.dev", "Grace", "reviewer")
        repo, _ = team.add_repo("acme/web")
        made = team.propose(repo, [{"text": "Use pnpm, not npm."}], Actor("user", user=mei))[0]
        team.review(made["id"], grace, "approve")
        team.ingest(repo, snapshot(gate={"failed": True}), "ci")
        team.ingest(team.repo("acme/web"), snapshot(gate={"failed": False}), "ci")
        hooks.flush()

        by_path = {}
        for path, headers, body in receiver.requests:
            by_path.setdefault(path, []).append((headers, json.loads(body)))
        events = [payload["event"] for _, payload in by_path["/hook"]]
        self.assertEqual(events, ["proposal.created", "proposal.approved", "gate.failed", "gate.recovered"])
        headers, payload = by_path["/hook"][1]
        raw = json.dumps(payload, ensure_ascii=True, sort_keys=True).encode()
        expected = "sha256=" + hmac.new(b"k3y", raw, hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-Memscan-Signature"], expected)
        self.assertEqual((payload["repo"], payload["url"]), ("acme/web", "https://memory.acme.dev/#/inbox"))
        self.assertIn("Use pnpm, not npm.", payload["text"])
        self.assertEqual(len(by_path["/slack"]), 4)
        self.assertIn("https://memory.acme.dev/#/inbox", by_path["/slack"][0][1]["text"])
        self.assertEqual((hooks.delivered, hooks.failed), (8, 0))

    @quiet
    def test_a_failing_endpoint_is_counted_and_never_blocks(self):
        receiver = Receiver(status=500)
        self.addCleanup(receiver.close)
        hooks = Webhooks("https://memory.acme.dev", webhook_url=receiver.url + "/hook")
        self.addCleanup(hooks.close)
        hooks.send("proposal.created", "acme/web", "text")
        hooks.flush()
        self.assertEqual((hooks.delivered, hooks.failed, len(receiver.requests)), (0, 1, 2))
        with self.assertRaises(ValueError):
            Webhooks("https://memory.acme.dev", slack_url="http://example.com/hook")
        silent = Webhooks("https://memory.acme.dev")
        silent.send("x", "y", "z")
        self.assertEqual(len(silent.pending), 0)


# --- The command line -----------------------------------------------------------------------------------


class CommandTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="memscan-team-cli-"))
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.config = self.dir / "team.toml"
        self.config.write_text(f'base_url = "https://memory.acme.dev"\ndata = "{(self.dir / "data").as_posix()}"\n')

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = team_main.main(["--config", str(self.config), *args])
        return code, out.getvalue(), err.getvalue()

    def test_people_and_repositories_are_set_up_from_the_command_line(self):
        code, out, _ = self.run_main("user", "add", "ada@acme.dev", "--name", "Ada", "--role", "admin")
        self.assertEqual(code, 0)
        key = out.strip().splitlines()[-1]
        self.assertTrue(key.startswith("mst_u_"))
        code, out, _ = self.run_main("user", "key", "ada@acme.dev", "--label", "laptop")
        self.assertTrue(code == 0 and out.strip().startswith("mst_u_"))
        code, out, _ = self.run_main("repo", "add", "acme/web")
        self.assertTrue(code == 0 and out.strip().splitlines()[-1].startswith("mst_r_"))
        code, out, _ = self.run_main("audit")
        self.assertIn("user.added", out)
        self.assertIn("repo.connected", out)

        self.assertNotEqual(self.run_main("user", "add", "ada@acme.dev")[0], 0)
        self.assertNotEqual(self.run_main("user", "key", "nobody@acme.dev")[0], 0)
        self.assertNotEqual(self.run_main("repo", "add", "bad name")[0], 0)
        db = self.dir / "data" / "team.sqlite3"
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(db.stat().st_mode), 0o600, "the database is readable by its owner only")
        team = team_main.open_team(team_main.load_settings(str(self.config)))
        self.addCleanup(team.db.close)
        self.assertEqual(team.authenticate(key).user["email"], "ada@acme.dev")

    def test_settings_are_validated(self):
        def load(text, env=None):
            self.config.write_text(text)
            return team_main.load_settings(str(self.config), env or {})

        s = load(
            'base_url = "https://m.acme.dev/"\nport = 9000\ntrust_proxy = true\n[notify]\nwebhook = "https://x.example/h"\n',
            {"MEMSCAN_TEAM_SLACK_WEBHOOK": "https://hooks.slack.com/x", "MEMSCAN_TEAM_WEBHOOK_SECRET": "k"},
        )
        self.assertEqual((s.base_url, s.port, s.trust_proxy), ("https://m.acme.dev", 9000, True))
        self.assertEqual(
            s.notify,
            {"slack_url": "https://hooks.slack.com/x", "webhook_url": "https://x.example/h", "webhook_secret": "k"},
        )
        s = load(
            '[oidc]\nissuer = "https://id.acme.dev"\nclient_id = "c"\nallowed_domains = ["acme.dev"]\n',
            {"MEMSCAN_TEAM_OIDC_SECRET": "from-env"},
        )
        self.assertEqual(
            (s.oidc.client_secret, s.oidc.allowed_domains, s.oidc.default_role), ("from-env", ("acme.dev",), "member")
        )
        app = team_main.build_app(s, None)
        self.assertEqual(app.oidc.redirect_uri, "http://127.0.0.1:8770/auth/oidc/callback")

        for bad in (
            "nonsense = 1\n",
            'port = "80"\n',
            "port = 70000\n",
            "trust_proxy = 1\n",
            "[oidc]\nissuer = 'https://id'\n",
            "[oidc]\nissuer = 'https://id'\nclient_id = 'c'\nclient_secret = 's'\ndefault_role = 'admin'\n",
            "[oidc]\nissuer = 'https://id'\nclient_id = 'c'\nclient_secret = 's'\nallowed_domains = 'acme.dev'\n",
            "[oidc]\nwhat = 1\n",
            "[notify]\nwebhook = 5\n",
            "oidc = 3\n",
            "not toml [",
        ):
            with self.assertRaises(team_main.ConfigError, msg=bad):
                load(bad)
        with self.assertRaises(team_main.ConfigError):
            team_main.load_settings(str(self.dir / "missing.toml"), {})
        with self.assertRaises(team_main.ConfigError):
            team_main.build_app(load('base_url = "memory.acme.dev"\n'), None)
        with self.assertRaises(team_main.ConfigError):
            team_main.open_team(
                load(f'data = "{(self.dir / "d2").as_posix()}"\n[notify]\nwebhook = "http://example.com/h"\n'),
                with_notifications=True,
            )

    def test_a_bad_config_is_an_error_message_not_a_traceback(self):
        self.config.write_text("nonsense = 1\n")
        code, _, err = self.run_main("audit")
        self.assertEqual(code, 2)
        self.assertIn("nonsense", err)
        self.assertNotIn("Traceback", err)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            team_main.main([])
        self.assertIn("memscan_team", sys.modules)


# --- Defects found by the end-to-end audit ----------------------------------------------------------------


class ReportedDefectTests(unittest.TestCase):
    @quiet
    def test_lists_come_a_page_at_a_time_with_their_total(self):
        with LiveTeam() as live:
            mei = live.sign_in("mei@acme.dev")
            items = [{"text": f"Proposal number {i}."} for i in range(5)]
            live.call("POST", "/api/v1/repos/acme/web/proposals", {"proposals": items}, session=mei)
            first = live.call("GET", "/api/proposals?status=open&limit=2", session=mei)[1]
            self.assertEqual((len(first["proposals"]), first["total"], first["more"]), (2, 5, True))
            cursor = first["proposals"][-1]["id"]
            rest = live.call("GET", f"/api/proposals?status=open&limit=200&before={cursor}", session=mei)[1]
            self.assertEqual((len(rest["proposals"]), rest["total"], rest["more"]), (3, 5, False))
            ids = [p["id"] for p in first["proposals"] + rest["proposals"]]
            self.assertEqual(ids, sorted(ids, reverse=True))
            capped = live.call("GET", "/api/proposals?status=all&limit=99999", session=mei)[1]
            self.assertEqual((len(capped["proposals"]), capped["more"]), (5, False))
            self.assertEqual(live.call("GET", "/api/proposals?status=overridden", session=mei)[0], 200)

            live.call(
                "POST",
                "/api/v1/repos/acme/web/snapshot",
                snapshot(memories=[memory(f"Service {i} is on port {i}.", id=f"mem_{i}") for i in range(5)]),
                token=live.token,
            )
            first = live.call("GET", "/api/memories?q=service&limit=2", session=mei)[1]
            more = live.call("GET", "/api/memories?q=service&limit=2&offset=2", session=mei)[1]
            last = live.call("GET", "/api/memories?q=service&limit=2&offset=4", session=mei)[1]
            self.assertEqual([len(x["memories"]) for x in (first, more, last)], [2, 2, 1])
            self.assertEqual({x["total"] for x in (first, more, last)}, {5})
            bodies = [m["body"] for x in (first, more, last) for m in x["memories"]]
            self.assertEqual(len(set(bodies)), 5)

    @quiet
    def test_health_answers_at_an_address_and_says_when_the_database_cannot_be_written(self):
        with LiveTeam() as live:
            for host in ("10.1.2.3:8770", "10.1.2.3", "[fd00::1]:8770", f"192.168.7.9:{live.port}"):
                status, body, _ = live.call("GET", "/api/health", headers={"Host": host})
                self.assertEqual((status, body), (200, {"ok": True, "status": "ok"}), host)
            # Only health, only when read, and only at an address: a name still has to be this server's.
            self.assertEqual(live.call("GET", "/api/config", headers={"Host": "10.1.2.3:8770"})[0], 421)
            self.assertEqual(live.call("GET", "/", headers={"Host": "10.1.2.3:8770"})[0], 421)
            self.assertEqual(live.call("POST", "/api/health", {}, headers={"Host": "10.1.2.3:8770"})[0], 421)
            for host in ("evil.example", "10.1.2.3.evil.example", "10.1.2.3:x", "[fd00::1", "1.2.3.4:80:80", "x" * 80):
                self.assertEqual(live.call("GET", "/api/health", headers={"Host": host})[0], 421, host)

            live.team._probe = (float("-inf"), False)
            with mock.patch.object(live.team.db, "writable", return_value=False):
                status, body, _ = live.call("GET", "/api/health")
            self.assertEqual((status, body["ok"], body["error"]), (503, False, "the database cannot be written to"))

    @quiet
    def test_what_http_server_refuses_is_answered_in_json_and_logged(self):
        with LiveTeam() as live:
            session = live.sign_in()
            log = io.StringIO()
            with contextlib.redirect_stderr(log):
                for method in ("PUT", "PATCH", "OPTIONS", "FOO"):
                    status, body, headers = live.call(method, "/api/me", {"x": 1}, session=session)
                    self.assertEqual((status, body), (501, {"ok": False, "error": "that method is not supported here"}))
                    self.assertTrue(headers["content-type"].startswith("application/json"), method)
                    self.assertIn("default-src 'none'", headers["content-security-policy"])
                    self.assertEqual(headers.get("connection"), "close")
            self.assertEqual(len(re.findall(r" /api/me 501\n", log.getvalue())), 4, "each is in the log")
            with socket.create_connection(("127.0.0.1", live.port), timeout=5) as sock:
                sock.sendall(b"NOT A REQUEST LINE AT ALL\r\n\r\n")
                answer = b""
                while chunk := sock.recv(4096):  # the server closes the connection after refusing
                    answer += chunk
            # A line that never said which HTTP it speaks is answered in JSON, with nothing of itself sent
            # back. Whether a status line and headers come first depends on the Python version.
            text = answer.decode()
            body = text.split("\r\n\r\n", 1)[1] if text.startswith("HTTP/") else text
            self.assertEqual(body.strip(), '{"ok": false, "error": "the request was not understood"}')
            self.assertNotIn("NOT A REQUEST", text)

    @quiet
    def test_a_token_that_no_longer_works_is_told_why(self):
        with LiveTeam() as live:
            ada = live.sign_in()
            old = live.token
            live.call("POST", "/api/repos/acme/web/token", {}, session=ada)
            status, body, _ = live.call("GET", "/api/v1/whoami", token=old)
            self.assertEqual(status, 401)
            self.assertIn("this repository token is not valid here", body["error"])
            self.assertIn("CI secret", body["error"])
            live.team.update_user(live.mei["id"], disabled=True)
            status, body, _ = live.call("GET", "/api/v1/whoami", token=live.keys["mei@acme.dev"])
            self.assertEqual(status, 401)
            self.assertIn("this sign-in key is not valid here", body["error"])
            never = live.call("GET", "/api/v1/whoami", token="mst_u_" + "n" * 30)[1]["error"]
            self.assertEqual(never, body["error"], "the answer does not say whether a key ever existed")
            self.assertIn("not a memscan Team token", live.call("GET", "/api/v1/whoami", token="nonsense")[1]["error"])
            self.assertEqual(live.call("GET", "/api/v1/whoami")[1]["error"], "sign in first")

    @quiet
    def test_a_failed_sign_in_records_where_it_came_from_and_never_the_key(self):
        with LiveTeam(trust_proxy=True) as live:
            wrong = "mst_u_" + "w" * 40
            headers = {"X-Forwarded-For": "198.51.100.1, 203.0.113.9"}
            self.assertEqual(live.call("POST", "/api/session", {"key": wrong}, headers=headers)[0], 401)
            row = live.team.events(limit=1)[0]
            self.assertEqual(
                (row["action"], row["subject"], row["detail"]), ("signin.failed", "", "sign-in key, from 203.0.113.9")
            )
            live.team.update_user(live.mei["id"], disabled=True)
            key = live.keys["mei@acme.dev"]
            forged = {"X-Forwarded-For": "\x1b]0;x\x07<script>, not an address"}
            self.assertEqual(live.call("POST", "/api/session", {"key": key}, headers=forged)[0], 401)
            row = live.team.events(limit=1)[0]
            self.assertEqual((row["subject"], row["detail"]), ("mei@acme.dev", "sign-in key, from 127.0.0.1"))
            everything = live.team.events_csv()
            self.assertNotIn(key, everything)
            self.assertNotIn(wrong, everything)
            self.assertNotIn("script", everything)

    def test_single_sign_on_that_cannot_reach_its_provider_says_so_in_the_server_log(self):
        with LiveTeam() as live:
            live.app.oidc = Oidc(OidcConfig("http://127.0.0.1:1", "client", "secret"), live.url + "/auth/oidc/callback")
            log = io.StringIO()
            with contextlib.redirect_stderr(log):
                status, page, _ = live.call("GET", "/auth/oidc/start")
            self.assertEqual(status, 403)
            self.assertIn(b"could not reach the identity provider", page)
            self.assertIn(
                "memscan-team: single sign-on is not working: could not reach the identity provider", log.getvalue()
            )
            self.assertIn("Check [oidc] issuer", log.getvalue())
            row = live.team.events(limit=1)[0]
            self.assertEqual(row["action"], "signin.failed")
            self.assertTrue(row["detail"].endswith(", from 127.0.0.1"), row["detail"])


class AdministrationTests(unittest.TestCase):
    """Everything an operator does to people and repositories from the server's own command line."""

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="memscan-team-admin-")).resolve()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.config = self.dir / "team.toml"
        self.config.write_text('base_url = "https://memory.acme.dev"\ndata = "data"\n')

    def run_main(self, *args, config=True):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = team_main.main([*(["--config", str(self.config)] if config else []), *args])
        return code, out.getvalue(), err.getvalue()

    def ok(self, *args):
        code, out, err = self.run_main(*args)
        self.assertEqual(code, 0, (args, out, err))
        return out

    def audit(self):
        with contextlib.closing(io.StringIO(self.ok("audit"))) as text:
            return [(row["actor"], row["action"], row["subject"] or row["repository"]) for row in csv.DictReader(text)]

    def test_people_keys_and_repositories_are_managed_from_the_command_line(self):
        self.ok("user", "add", "ada@acme.dev", "--name", "Ada Lovelace", "--role", "admin")
        first = self.ok("user", "add", "grace@acme.dev", "--role", "member").strip().splitlines()[-1]
        listed = self.ok("user", "list")
        self.assertRegex(listed, r"ada@acme\.dev +admin +active +1 key\(s\) +Ada Lovelace")
        self.assertRegex(listed, r"grace@acme\.dev +member +active")

        self.assertIn("grace@acme.dev is now reviewer", self.ok("user", "role", "grace@acme.dev", "reviewer"))
        self.assertIn("is disabled", self.ok("user", "disable", "grace@acme.dev"))
        self.assertRegex(self.ok("user", "list"), r"grace@acme\.dev +reviewer +disabled")
        self.assertIn("can sign in again", self.ok("user", "enable", "grace@acme.dev"))
        code, _, err = self.run_main("user", "disable", "ada@acme.dev")
        self.assertEqual(code, 2)
        self.assertIn("only administrator", err)
        self.assertEqual(self.run_main("user", "role", "nobody@acme.dev", "admin")[0], 2)

        second = self.ok("user", "key", "grace@acme.dev", "--label", "laptop").strip()
        keys = self.ok("user", "keys", "grace@acme.dev")
        self.assertEqual(len(keys.strip().splitlines()), 2)
        self.assertNotIn(first, keys)
        number = next(line.split()[0] for line in keys.splitlines() if line.rstrip().endswith("laptop"))
        self.assertIn(f"Revoked key {number} of grace@acme.dev", self.ok("user", "revoke", "grace@acme.dev", number))
        code, _, err = self.run_main("user", "revoke", "ada@acme.dev", number)
        self.assertEqual(code, 2, "a key is revoked for the person it is said to belong to")
        self.assertIn("has no key number", err)

        token = self.ok("repo", "add", "acme/web").strip().splitlines()[-1]
        self.assertRegex(self.ok("repo", "list"), r"acme/web +scan unknown +0 in effect +0 to review +never pushed")
        newer = self.ok("repo", "token", "acme/web").strip().splitlines()[-1]
        self.assertTrue(newer.startswith("mst_r_") and newer != token)
        code, _, err = self.run_main("repo", "remove", "acme/web")
        self.assertEqual(code, 2)
        self.assertIn("--yes", err)
        self.assertEqual(self.run_main("repo", "remove", "acme/none", "--yes")[0], 2)
        self.assertIn("Disconnected acme/web", self.ok("repo", "remove", "acme/web", "--yes"))
        self.assertEqual(self.ok("repo", "list"), "")

        team = team_main.open_team(team_main.load_settings(str(self.config)))
        self.addCleanup(team.db.close)
        self.assertEqual(team.authenticate(first).user["role"], "reviewer")
        self.assertIsNone(team.authenticate(second), "the revoked key")
        self.assertIsNone(team.authenticate(token))
        self.assertIsNone(team.authenticate(newer), "the repository is gone, and its token with it")
        rows = self.audit()
        for expected in (
            ("cli", "user.listed", ""),
            ("cli", "user.changed", "grace@acme.dev"),
            ("cli", "key.listed", "grace@acme.dev"),
            ("cli", "key.revoked", "grace@acme.dev"),
            ("cli", "repo.listed", ""),
            ("cli", "repo.token_rotated", "acme/web"),
            ("cli", "repo.removed", "acme/web"),
        ):
            self.assertIn(expected, rows)
        self.assertEqual(sum(1 for row in rows if row[1] == "user.changed"), 3, "the role, disabling and enabling")

    def test_the_settings_file_says_where_the_database_is_wherever_the_command_is_run(self):
        elsewhere = self.dir / "elsewhere"
        elsewhere.mkdir()
        before = os.getcwd()
        self.addCleanup(os.chdir, before)
        os.chdir(elsewhere)
        self.ok("user", "add", "ada@acme.dev", "--role", "admin")
        self.assertTrue((self.dir / "data" / "team.sqlite3").is_file(), "beside the settings file")
        self.assertEqual(list(elsewhere.iterdir()), [])
        os.chdir(self.dir)
        self.assertIn("ada@acme.dev", self.ok("user", "list"), "the same file means the same database")

        os.chdir(elsewhere)
        code, out, err = self.run_main("user", "add", "zoe@acme.dev", config=False)
        self.assertEqual((code, out), (2, ""))
        self.assertIn("--config", err)
        self.assertEqual(list(elsewhere.iterdir()), [], "no second, empty database appears where the command was run")

    def test_start_up_failures_are_one_line_and_exit_status_two(self):
        def failure(text, *command):
            self.config.write_text(text)
            code, out, err = self.run_main(*command)
            self.assertEqual((code, out), (2, ""), text)
            self.assertNotIn("Traceback", err)
            self.assertEqual(len(err.strip().splitlines()), 1, err)
            return err

        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen(1)
            port = taken.getsockname()[1]
            err = failure(f'data = "data"\nport = {port}\n', "serve")
            self.assertIn(f"cannot listen on 127.0.0.1 port {port}", err)
        # An address that is not this machine's (192.0.2.1 is reserved for documentation): nothing is looked up.
        self.assertIn("cannot listen on 192.0.2.1 port", failure('data = "data"\nhost = "192.0.2.1"\n', "serve"))
        blocker = self.dir / "a-file"
        blocker.write_text("not a directory")
        err = failure(f'data = "{(blocker / "data").as_posix()}"\n', "user", "add", "ada@acme.dev")
        self.assertIn("cannot use the data directory", err)
        self.assertIn("Set 'data'", err)
        (self.dir / "junk").mkdir()
        (self.dir / "junk" / "team.sqlite3").write_text("this is not a database, however it is named\n" * 40)
        self.assertIn("cannot open the database", failure('data = "junk"\n', "audit"))

        self.config.write_text('data = "data"\n')
        self.ok("user", "add", "ada@acme.dev", "--role", "admin")
        team = team_main.open_team(team_main.load_settings(str(self.config)))
        # A database from the release before this one is brought up to date, and the command says so.
        team.db.run("UPDATE meta SET value = '1' WHERE key = 'schema'")
        team.db.close()
        code, out, err = self.run_main("user", "list")
        self.assertEqual(code, 0)
        self.assertIn("ada@acme.dev", out)
        self.assertIn("brought the database up to date (schema 1 to 3)", err)
        self.assertNotIn("brought the database", self.run_main("user", "list")[2], "once")
        team = team_main.open_team(team_main.load_settings(str(self.config)))
        team.db.run("UPDATE meta SET value = '99' WHERE key = 'schema'")
        team.db.close()
        for command in (("serve",), ("user", "list"), ("audit",)):
            self.assertIn("written by a newer memscan Team", failure('data = "data"\n', *command))

    def test_single_sign_on_settings_are_checked_before_anyone_tries_to_sign_in(self):
        good = 'client_id = "c"\nclient_secret = "s"\n'
        for bad, why in (
            ("[oidc]\n", "is empty"),
            (f'[oidc]\nissuer = "accounts.google.com"\n{good}', "must be an https URL"),
            (f'[oidc]\nissuer = "http://idp.internal.example"\n{good}', "must be an https URL"),
            (f'[oidc]\nissuer = "https://id.acme.dev/?x=1"\n{good}', "must be an https URL"),
            (f'[oidc]\nissuer = "https://id.acme.dev"\n{good}allowed_domains = ["@acme.dev"]\n', "without '@'"),
            ('[oidc]\nissuer = "https://id.acme.dev"\nclient_id = "c"\nclient_secret = 5\n', "client_secret is text"),
        ):
            self.config.write_text(bad)
            with self.assertRaises(team_main.ConfigError, msg=bad) as refused:
                team_main.load_settings(str(self.config), {})
            self.assertIn(why, str(refused.exception))
        self.config.write_text(
            f'[oidc]\nissuer = "https://id.acme.dev/realms/x"\n{good}allowed_domains = ["acme.dev"]\n'
        )
        self.assertEqual(team_main.load_settings(str(self.config), {}).oidc.issuer, "https://id.acme.dev/realms/x")

    def test_every_argument_has_help(self):
        def walk(parser):
            for action in parser._actions:
                if action.choices and isinstance(action.choices, dict):
                    for child in action.choices.values():
                        yield from walk(child)
                elif action.dest != "help":
                    yield parser.prog, action

        missing = [f"{prog} {action.dest}" for prog, action in walk(team_main._parser()) if not action.help]
        self.assertEqual(missing, [])


@unittest.skipUnless(os.name == "posix", "signals are sent to a server process")
class StartingTests(unittest.TestCase):
    def test_starting_the_server_does_not_look_up_the_machines_name(self):
        # http.server does that when it binds; where reverse DNS is slow it held the start up for
        # twenty seconds or more.
        with LiveTeam() as live, mock.patch("socket.getfqdn", side_effect=AssertionError("looked up the host name")):
            server = make_server(App(live.team, "http://127.0.0.1:1"))
            server.server_close()


class StoppingTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="memscan-team-stop-")).resolve()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        (self.dir / "team.toml").write_text('data = "data"\nport = 0\n')
        self.log = self.dir / "server.log"
        root = Path(helpers.SRC).parent
        env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(helpers.SRC), str(root / "team")])}
        with self.log.open("w") as log:
            self.server = subprocess.Popen(
                [sys.executable, "-m", "memscan_team", "--config", str(self.dir / "team.toml"), "serve"],
                stdout=subprocess.DEVNULL,
                stderr=log,
                env=env,
                cwd=self.dir,
            )
        self.addCleanup(self.stop)
        self.port = int(self.wait_for(r"listening on http://127\.0\.0\.1:(\d+)").group(1))

    def stop(self):
        if self.server.poll() is None:
            self.server.kill()
        self.server.wait(timeout=10)

    def wait_for(self, pattern, seconds=60.0):
        until = time.monotonic() + seconds
        while time.monotonic() < until:
            found = re.search(pattern, self.log.read_text())
            if found:
                return found
            time.sleep(0.05)
        raise AssertionError(f"the server never logged {pattern!r}:\n{self.log.read_text()}")

    def health(self):
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as sock:
            sock.sendall(
                f"GET /api/health HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nConnection: close\r\n\r\n".encode()
            )
            return sock.recv(4096).decode().splitlines()[0]

    def test_sigterm_finishes_what_is_under_way_and_sighup_does_not_stop_the_server(self):
        self.assertIn("200", self.health())
        self.server.send_signal(signal.SIGHUP)
        self.wait_for(r"SIGHUP received\. Settings are read at start-up only")
        self.assertIsNone(self.server.poll(), "still running")
        self.assertIn("200", self.health())

        # A request whose body is still arriving when the server is told to stop.
        body = json.dumps({"key": "mst_u_" + "x" * 40}).encode()
        head = (
            f"POST /api/session HTTP/1.1\r\nHost: 127.0.0.1:{self.port}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\n\r\n"
        ).encode()
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as sock:
            sock.sendall(head + body[:10])
            time.sleep(0.3)
            self.server.send_signal(signal.SIGTERM)
            time.sleep(0.7)
            self.assertIsNone(self.server.poll(), "it waits for the request under way")
            sock.sendall(body[10:])
            answer = sock.recv(4096).decode()
        self.assertIn(" 401 ", answer.splitlines()[0], "the request was answered, not cut off")
        self.assertEqual(self.server.wait(timeout=20), 0)
        log = self.log.read_text()
        self.assertIn("memscan Team stopped (SIGTERM): every request under way had finished.", log)
        self.assertNotIn("Traceback", log)
        left = sorted(f.name for f in (self.dir / "data").iterdir() if f.stat().st_size)
        self.assertEqual(left, ["team.sqlite3"], "the write-ahead log was folded into the database file")
        with self.assertRaises(OSError):
            self.health()

    def test_sigint_stops_it_the_same_way(self):
        self.server.send_signal(signal.SIGINT)
        self.assertEqual(self.server.wait(timeout=20), 0)
        self.assertIn("memscan Team stopped (SIGINT): every request under way had finished.", self.log.read_text())


# --- Repository access, editing, rules and keys over HTTP -------------------------------------------------


class RepositoryAccessTests(unittest.TestCase):
    """Endpoint by endpoint: someone who may not work in a repository gets nothing of it, and cannot tell a
    proposal there from one that never existed."""

    def setUp(self):
        self.live = LiveTeam()
        self.live.__enter__()
        self.addCleanup(self.live.__exit__, None, None, None)
        live = self.live
        _, self.api_token = live.team.add_repo("acme/api")
        with contextlib.redirect_stderr(io.StringIO()):
            self.ada = live.sign_in()
            for slug, token, text in (
                ("acme/web", live.token, "Web uses pnpm."),
                ("acme/api", self.api_token, "The API speaks JSON."),
            ):
                live.call("POST", f"/api/v1/repos/{slug}/snapshot", snapshot(memories=[memory(text)]), token=token)
            self.web_p = self.propose("acme/web", "Web proposal waiting.")
            self.api_p = self.propose("acme/api", "API proposal waiting.")
            self.set_repos(live.mei, ["acme/api"])
            self.set_repos(live.grace, ["acme/web"])
            self.mei, self.grace = live.sign_in("mei@acme.dev"), live.sign_in("grace@acme.dev")

    def propose(self, slug, text, session=None):
        body = {"proposals": [{"text": text}]}
        return self.live.call("POST", f"/api/v1/repos/{slug}/proposals", body, session=session or self.ada)[1][
            "results"
        ][0]["id"]

    def set_repos(self, person, repos):
        status, body, _ = self.live.call("POST", f"/api/users/{person['id']}", {"repos": repos}, session=self.ada)
        self.assertEqual((status, body["user"]["repos"]), (200, repos))

    def get(self, path, session):
        return self.live.call("GET", path, session=session)[:2]

    @quiet
    def test_only_an_administrator_sets_access_and_it_is_logged(self):
        live = self.live
        target = f"/api/users/{live.mei['id']}"
        self.assertEqual(live.call("POST", target, {"repos": ["*"]}, session=self.mei)[0], 403)
        self.assertEqual(live.call("POST", target, {"repos": ["*"]}, session=self.grace)[0], 403)
        for bad in ("acme/api", [], ["not a name!"], [7]):
            self.assertEqual(live.call("POST", target, {"repos": bad}, session=self.ada)[0], 400, bad)
        self.assertEqual(live.call("POST", "/api/users/99999", {"repos": ["*"]}, session=self.ada)[0], 404)
        self.assertEqual(self.get("/api/me", self.mei)[1]["user"]["repos"], ["acme/api"], "nothing above changed it")
        rows = [e for e in live.team.events() if e["action"] == "user.access"]
        self.assertEqual(
            [(e["actor"], e["subject"], e["detail"]) for e in rows],
            [("ada@acme.dev", "grace@acme.dev", "acme/web"), ("ada@acme.dev", "mei@acme.dev", "acme/api")],
        )
        people = {u["email"]: u["repos"] for u in self.get("/api/users", self.ada)[1]["users"]}
        self.assertEqual(people, {"ada@acme.dev": ["*"], "grace@acme.dev": ["acme/web"], "mei@acme.dev": ["acme/api"]})
        # A role change and access in one request both happen.
        status, body, _ = live.call("POST", target, {"repos": ["acme/*"], "role": "reviewer"}, session=self.ada)
        self.assertEqual((status, body["user"]["repos"], body["user"]["role"]), (200, ["acme/*"], "reviewer"))

    @quiet
    def test_a_refused_change_to_a_person_changes_nothing_about_them(self):
        """Access and a role can be sent together. If either is refused, neither is applied."""
        live = self.live

        def person(who):
            found = next(u for u in self.get("/api/users", self.ada)[1]["users"] if u["id"] == who["id"])
            return found["role"], found["repos"], found["disabled"]

        target, before = f"/api/users/{live.mei['id']}", len(live.team.events())
        for refused in (
            {"repos": ["acme/web"], "role": "owner"},  # no such role
            {"repos": ["not a name!"], "role": "reviewer"},  # no such pattern
            {"repos": [], "disabled": True},
            {"repos": ["acme/web"], "role": 7},
        ):
            self.assertEqual(live.call("POST", target, refused, session=self.ada)[0], 400, refused)
            self.assertEqual(person(live.mei), ("member", ["acme/api"], 0), refused)
        # The only administrator cannot be demoted, so the access sent with that is not applied either.
        me = f"/api/users/{live.ada['id']}"
        self.assertEqual(live.call("POST", me, {"repos": ["acme/web"], "role": "member"}, session=self.ada)[0], 409)
        self.assertEqual(live.team.user(live.ada["id"])["repos"], '["*"]')
        self.assertEqual(len(live.team.events()), before, "and nothing was logged as changed")

    @quiet
    def test_the_overview_lists_and_search_hold_only_what_a_person_may_see(self):
        seen = self.get("/api/overview", self.mei)[1]
        self.assertEqual([r["slug"] for r in seen["repos"]], ["acme/api"])
        self.assertEqual(seen["totals"], {"repos": 1, "memories": 1, "open": 1, "failing": 0})
        everything = self.get("/api/overview", self.ada)[1]
        self.assertEqual(everything["totals"], {"repos": 2, "memories": 2, "open": 2, "failing": 0})

        for status in ("open", "all"):
            page = self.get(f"/api/proposals?status={status}", self.mei)[1]
            self.assertEqual(
                ([p["id"] for p in page["proposals"]], page["total"], page["more"]), ([self.api_p], 1, False)
            )
        named = self.get("/api/proposals?status=all&repo=acme/web", self.mei)[1]
        self.assertEqual(
            (named["proposals"], named["total"]), ([], 0), "asking for the repository by name finds nothing"
        )
        paged = self.get(f"/api/proposals?status=all&before={self.api_p + 50}&limit=200", self.mei)[1]
        self.assertEqual([p["id"] for p in paged["proposals"]], [self.api_p])
        self.assertEqual(self.get("/api/proposals?status=all", self.ada)[1]["total"], 2)

        found = self.get("/api/memories", self.mei)[1]
        self.assertEqual(([m["repo"] for m in found["memories"]], found["total"]), (["acme/api"], 1))
        for query in ("?q=pnpm", "?repo=acme/web", "?q=web"):
            hidden = self.get("/api/memories" + query, self.mei)[1]
            self.assertEqual((hidden["memories"], hidden["total"]), ([], 0), query)
        # The same holds for a sign-in key used as a bearer token.
        by_key = self.live.call("GET", "/api/overview", token=self.live.keys["mei@acme.dev"])[1]
        self.assertEqual([r["slug"] for r in by_key["repos"]], ["acme/api"])

    @quiet
    def test_an_unseen_proposal_or_repository_answers_exactly_like_one_that_never_existed(self):
        live = self.live
        never = self.get("/api/proposals/999999", self.mei)
        self.assertEqual(never, (404, {"ok": False, "error": "no such proposal"}))
        self.assertEqual(self.get(f"/api/proposals/{self.web_p}", self.mei), never)
        self.assertEqual(self.get(f"/api/proposals/{self.api_p}", self.mei)[0], 200)

        # Reviewing and editing: grace may review, but not in acme/api.
        for verdict in ("approve", "reject"):
            for unseen in (self.api_p, 999999):
                answer = live.call("POST", f"/api/proposals/{unseen}/review", {"verdict": verdict}, session=self.grace)[
                    :2
                ]
                self.assertEqual(answer, never, (verdict, unseen))
        for unseen in (self.web_p, 999999):
            answer = live.call("POST", f"/api/proposals/{unseen}/edit", {"text": "Something else."}, session=self.mei)[
                :2
            ]
            self.assertEqual(answer, never, unseen)
        self.assertEqual({p["status"] for p in live.team.proposals("all")}, {"open"}, "nothing was decided or changed")
        self.assertEqual(live.team.proposal(self.web_p)["body"], "Web proposal waiting.")

        nowhere = self.get("/api/repos/acme/none", self.mei)
        self.assertEqual(nowhere, (404, {"ok": False, "error": "no such repository"}))
        self.assertEqual(self.get("/api/repos/acme/web", self.mei), nowhere)
        body = {"proposals": [{"text": "Proposed where I may not work."}]}
        for slug in ("acme/web", "acme/none"):
            self.assertEqual(live.call("POST", f"/api/v1/repos/{slug}/proposals", body, session=self.mei)[:2], nowhere)
            by_key = live.call("POST", f"/api/v1/repos/{slug}/proposals", body, token=live.keys["mei@acme.dev"])[:2]
            self.assertEqual(by_key, nowhere)
        self.assertEqual(len(live.team.proposals("all")), 2)

        # Where they may work, everything works.
        detail = self.get("/api/repos/acme/api", self.mei)
        self.assertEqual((detail[0], [m["body"] for m in detail[1]["memories"]]), (200, ["The API speaks JSON."]))
        self.assertGreater(self.propose("acme/api", "Proposed where I may work.", self.mei), self.api_p)
        approved = live.call("POST", f"/api/proposals/{self.web_p}/review", {"verdict": "approve"}, session=self.grace)
        self.assertEqual((approved[0], approved[1]["proposal"]["status"]), (200, "approved"))

    @quiet
    def test_rules_for_other_repositories_are_not_shown(self):
        live = self.live
        for rule in (
            {"repo": "acme/web", "note": "web"},
            {"repo": "acme/api", "note": "api"},
            {"repo": "*", "note": "all"},
        ):
            self.assertEqual(live.call("POST", "/api/rules", rule, session=self.ada)[0], 200)
        notes = lambda session: [r["note"] for r in self.get("/api/rules", session)[1]["rules"]]  # noqa: E731
        self.assertEqual(
            (notes(self.mei), notes(self.grace), notes(self.ada)),
            (["api", "all"], ["web", "all"], ["web", "api", "all"]),
        )
        # A rule may not name a reviewer who cannot reach what it covers.
        refused = live.call(
            "POST", "/api/rules", {"repo": "acme/api", "reviewers": ["grace@acme.dev"]}, session=self.ada
        )
        self.assertEqual(refused[0], 400)
        self.assertIn("may not work in any repository this rule covers", refused[1]["error"])


class ReviewDeskTests(unittest.TestCase):
    @quiet
    def test_a_proposal_is_edited_over_http_by_those_who_may(self):
        with LiveTeam() as live:
            zoe = live.team.add_user("zoe@acme.dev", "Zoe", "member")
            live.keys["zoe@acme.dev"] = live.team.new_key(zoe["id"])
            mei, grace, other = (
                live.sign_in("mei@acme.dev"),
                live.sign_in("grace@acme.dev"),
                live.sign_in("zoe@acme.dev"),
            )
            body = {"proposals": [{"text": "Use tabs.", "paths": ["src/**"]}]}
            first = live.call("POST", "/api/v1/repos/acme/web/proposals", body, session=mei)[1]["results"][0]["id"]
            path = f"/api/proposals/{first}/edit"
            self.assertEqual(live.call("POST", path, {"text": "Use spaces."}, session=other)[0], 403)
            self.assertEqual(live.call("POST", path, {"text": "Use spaces."})[0], 401)
            no_csrf = live.call("POST", path, {"text": "Use spaces."}, headers={"Cookie": mei[0]})
            self.assertEqual(no_csrf[0], 403, "a change from a browser needs the session's token, as everywhere")
            self.assertEqual(live.call("POST", path, {"words": "Use spaces."}, session=mei)[0], 400)

            status, answer, _ = live.call(
                "POST", path, {"text": "Use tabs in Makefiles.", "type": "convention"}, session=mei
            )
            edited = answer["proposal"]
            self.assertEqual(
                (status, edited["body"], edited["type"], edited["paths"]),
                (200, "Use tabs in Makefiles.", "convention", ["src/**"]),
            )
            self.assertGreater(edited["id"], first)
            self.assertEqual(live.call("GET", f"/api/proposals/{first}", session=mei)[0], 404, "the old one is gone")
            again = live.call("POST", f"/api/proposals/{edited['id']}/edit", {"expires": "2099-12-31"}, session=grace)[
                1
            ]
            self.assertEqual(
                (again["proposal"]["expires"], again["proposal"]["author"]), ("2099-12-31", "grace@acme.dev")
            )
            mine = live.call(
                "POST", f"/api/proposals/{again['proposal']['id']}/review", {"verdict": "approve"}, session=grace
            )
            self.assertEqual(mine[0], 409, "whoever edits it cannot be the one to approve it")
            rows = [(e["actor"], e["detail"]) for e in live.team.events() if e["action"] == "proposal.edited"]
            self.assertEqual(
                rows, [("grace@acme.dev", f"replaces #{edited['id']}"), ("mei@acme.dev", f"replaces #{first}")]
            )

    @quiet
    def test_an_administrator_sees_and_revokes_someone_else_s_keys_but_never_a_key(self):
        with LiveTeam() as live:
            ada, grace = live.sign_in(), live.sign_in("grace@acme.dev")
            laptop = live.call("POST", f"/api/users/{live.mei['id']}/keys", {"label": "laptop"}, session=ada)[1]["key"]
            path = f"/api/users/{live.mei['id']}/keys"
            status, body, _ = live.call("GET", path, session=ada)
            self.assertEqual((status, body["user"]["email"]), (200, "mei@acme.dev"))
            self.assertEqual([sorted(k) for k in body["keys"]], [["created", "id", "label", "last_used"]] * 2)
            self.assertEqual([k["label"] for k in body["keys"]], ["", "laptop"])
            sent = json.dumps(body)
            for secret in (laptop, live.keys["mei@acme.dev"], "mst_u_", "hash"):
                self.assertNotIn(secret, sent)
            self.assertEqual(live.call("GET", path, session=grace)[0], 403)
            self.assertEqual(
                live.call("GET", path, token=live.keys["mei@acme.dev"])[0], 403, "not even their own, this way"
            )
            self.assertEqual(live.call("GET", "/api/users/99999/keys", session=ada)[0], 404)

            number = body["keys"][1]["id"]
            self.assertEqual(live.call("DELETE", f"/api/keys/{number}", session=ada)[0], 200)
            self.assertEqual([k["label"] for k in live.call("GET", path, session=ada)[1]["keys"]], [""])
            self.assertEqual(live.call("GET", "/api/v1/whoami", token=laptop)[0], 401)
            last = live.team.events(limit=1)[0]
            self.assertEqual(
                (last["actor"], last["action"], last["subject"]), ("ada@acme.dev", "key.revoked", "mei@acme.dev")
            )

    @quiet
    def test_a_rule_is_changed_in_place_over_http(self):
        with LiveTeam() as live:
            ada, grace, mei = live.sign_in(), live.sign_in("grace@acme.dev"), live.sign_in("mei@acme.dev")
            rule = live.call("POST", "/api/rules", {"repo": "acme/web", "min_approvals": 2}, session=ada)[1]["rule"]
            body = {"proposals": [{"text": "Background jobs must be idempotent."}]}
            made = live.call("POST", "/api/v1/repos/acme/web/proposals", body, session=mei)[1]["results"][0]["id"]
            live.call("POST", f"/api/proposals/{made}/review", {"verdict": "approve"}, session=grace)
            path = f"/api/rules/{rule['id']}"
            self.assertEqual(live.call("POST", path, {"repo": "acme/web"}, session=grace)[0], 403)
            for bad in (
                {"repo": "acme web"},
                {"min_approvals": 99},
                {"min_aprovals": 1},
                {"reviewers": ["ghost@acme.dev"]},
            ):
                self.assertEqual(live.call("POST", path, bad, session=ada)[0], 400, bad)
            self.assertEqual(live.call("POST", "/api/rules/999", {"repo": "*"}, session=ada)[0], 404)
            self.assertEqual(live.team.rules()[0]["min_approvals"], 2)
            self.assertEqual(live.team.proposal(made)["status"], "open")

            status, answer, _ = live.call(
                "POST", path, {"repo": "acme/web", "min_approvals": 1, "note": "one"}, session=ada
            )
            self.assertEqual(
                (status, answer["rule"]["id"], answer["rule"]["min_approvals"], answer["rule"]["note"]),
                (200, rule["id"], 1, "one"),
            )
            self.assertEqual(len(live.team.rules()), 1)
            self.assertEqual(live.team.proposal(made)["status"], "approved", "open proposals were checked again")
            self.assertIn("rule.changed", [e["action"] for e in live.team.events()])


# --- Single sign-on with groups ---------------------------------------------------------------------------

GROUPS = (("memory-admins", "admin"), ("leads", "reviewer"), ("eng", "member"))


class GroupSignOnTests(unittest.TestCase):
    """The identity provider's groups decide who gets in and as what. The fake provider sends whatever
    `groups` a test asks for, of whatever type."""

    setUp = SingleSignOnTests.setUp
    live = SingleSignOnTests.live
    begin = SingleSignOnTests.begin
    claims = SingleSignOnTests.claims
    finish = SingleSignOnTests.finish

    def sso(self, live, email, **claims):
        """One whole sign-in. Returns (status, the page, the session cookie if there is one)."""
        query, cookie = self.begin(live)
        self.claims(query, email=email, **claims)
        status, page, headers = self.finish(live, query, cookie)
        return status, page, headers.get("set-cookie", "").split(";")[0] if status == 200 else ""

    def role(self, live, email):
        user = live.team.user_by_email(email)
        return (user["role"], bool(user["disabled"])) if user else None

    @quiet
    def test_the_highest_role_a_person_s_groups_give_is_theirs_at_every_sign_in(self):
        live = self.live(groups_claim="groups", roles=GROUPS)
        status, _, session = self.sso(live, "grace@acme.dev", groups=["eng", "sales"])
        self.assertEqual((status, self.role(live, "grace@acme.dev")), (200, ("member", False)))
        self.assertEqual(live.call("GET", "/api/me", headers={"Cookie": session})[1]["user"]["role"], "member")
        changed = next(e for e in live.team.events() if e["action"] == "user.changed")
        self.assertEqual(
            (changed["actor"], changed["subject"], changed["detail"]),
            ("sso", "grace@acme.dev", "role=member disabled=0"),
        )
        before = len(live.team.events())
        self.sso(live, "grace@acme.dev", groups=["eng"])
        self.assertEqual(
            [e["action"] for e in live.team.events()[: len(live.team.events()) - before]],
            ["signin"],
            "no change, no row",
        )

        self.assertEqual(self.sso(live, "grace@acme.dev", groups=["eng", "memory-admins", "leads"])[0], 200)
        self.assertEqual(self.role(live, "grace@acme.dev"), ("admin", False))
        self.assertEqual(self.sso(live, "grace@acme.dev", groups="leads")[0], 200, "one group, sent as a string")
        self.assertEqual(self.role(live, "grace@acme.dev"), ("reviewer", False))
        # Another claim name, as providers that namespace their claims use.
        other = self.live(groups_claim="https://acme.dev/groups", roles=GROUPS)
        self.assertEqual(self.sso(other, "mei@acme.dev", **{"https://acme.dev/groups": ["leads"]})[0], 200)
        self.assertEqual(self.role(other, "mei@acme.dev"), ("reviewer", False))
        self.assertEqual(
            self.sso(other, "mei@acme.dev", groups=["memory-admins"])[0], 403, "the claim that was named, only"
        )

    @quiet
    def test_someone_no_group_vouches_for_is_shut_out_and_let_back_when_one_does(self):
        live = self.live(groups_claim="groups", roles=GROUPS)
        key = live.keys["mei@acme.dev"]
        session = live.sign_in("mei@acme.dev")
        for nothing in (["sales"], [], None, 7, {"eng": True}, [["eng"]], ["ENG"], "x" * 300):
            status, page, _ = self.sso(live, "mei@acme.dev", groups=nothing)
            self.assertEqual(status, 403, repr(nothing))
            self.assertIn(b"none of your groups at the identity provider gives access", page)
        self.assertEqual(self.role(live, "mei@acme.dev"), ("member", True), "the account is disabled")
        self.assertEqual(live.call("GET", "/api/me", session=session)[0], 401, "its session ended")
        self.assertEqual(live.team.keys(live.mei["id"]), [], "and its keys are gone, not just refused")
        self.assertIsNone(live.team.authenticate(key))
        out = [e for e in live.team.events() if e["action"] == "user.shut_out"]
        self.assertEqual((out[-1]["actor"], out[-1]["subject"]), ("sso", "mei@acme.dev"))
        self.assertIn("1 key(s) revoked", out[-1]["detail"])

        status, _, session = self.sso(live, "mei@acme.dev", groups=["leads"])
        self.assertEqual(
            (status, self.role(live, "mei@acme.dev")), (200, ("reviewer", False)), "the provider vouches again"
        )
        self.assertEqual(live.call("GET", "/api/me", headers={"Cookie": session})[0], 200)
        # Someone an administrator disabled by hand stays out, whatever their groups say.
        live.team.update_user(live.grace["id"], disabled=True, actor="ada@acme.dev")
        status, page, _ = self.sso(live, "grace@acme.dev", groups=["memory-admins"])
        self.assertEqual((status, self.role(live, "grace@acme.dev")), (403, ("reviewer", True)))
        self.assertIn(b"has been disabled", page)

    @quiet
    def test_accounts_are_made_for_mapped_groups_only_where_that_is_switched_on(self):
        closed = self.live(groups_claim="groups", roles=GROUPS, allowed_domains=("acme.dev",))
        status, page, _ = self.sso(closed, "new@acme.dev", groups=["eng"])
        self.assertEqual((status, self.role(closed, "new@acme.dev")), (403, None))
        self.assertIn(b"you have not been added to this server", page)

        made = self.live(groups_claim="groups", roles=GROUPS, allowed_domains=("acme.dev",), create_accounts=True)
        self.assertEqual(self.sso(made, "new@acme.dev", groups=["sales", "leads"], name="New Person")[0], 200)
        self.assertEqual(self.role(made, "new@acme.dev"), ("reviewer", False))
        added = next(e for e in made.team.events() if e["action"] == "user.added")
        self.assertEqual((added["actor"], added["subject"], added["detail"]), ("sso", "new@acme.dev", "reviewer"))
        self.assertEqual(self.sso(made, "nobody@acme.dev", groups=["sales"])[0], 403)
        self.assertIsNone(self.role(made, "nobody@acme.dev"), "no group, no account")
        self.assertEqual(self.sso(made, "eve@elsewhere.example", groups=["memory-admins"])[0], 403)
        self.assertIsNone(self.role(made, "eve@elsewhere.example"), "a mapped group in another domain is not enough")

    @quiet
    def test_the_only_administrator_is_neither_demoted_nor_let_in_as_one(self):
        live = self.live(groups_claim="groups", roles=GROUPS)
        key = live.keys["ada@acme.dev"]
        status, page, _ = self.sso(live, "ada@acme.dev", groups=["eng"])
        self.assertEqual((status, self.role(live, "ada@acme.dev")), (403, ("admin", False)))
        self.assertIn(b"you are the only one here", page)
        self.assertEqual(live.call("GET", "/api/v1/whoami", token=key)[0], 200, "nothing was taken from them yet")
        status, _, _ = self.sso(live, "ada@acme.dev", groups=[])
        self.assertEqual((status, self.role(live, "ada@acme.dev")), (403, ("admin", False)), "the account is kept")
        self.assertIsNone(live.team.authenticate(key), "but no key and no session is left to it")
        self.assertIn("user.kept", [e["action"] for e in live.team.events()])
        self.assertEqual(self.sso(live, "ada@acme.dev", groups=["memory-admins"])[0], 200)

    @quiet
    def test_groups_change_nothing_about_an_account_that_belongs_to_another_identity(self):
        """An account belongs to the identity that first signed in to it. Someone else the provider gives
        the same address to is refused before their groups are looked at, so they can neither change the
        account's role, nor have it shut out, nor bring it back."""
        live = self.live(groups_claim="groups", roles=GROUPS)
        key = live.keys["mei@acme.dev"]
        self.assertEqual(self.sso(live, "mei@acme.dev", groups=["eng"])[0], 200)
        before = len(live.team.events())
        for groups in (["memory-admins"], ["leads"], [], None):
            status, page, _ = self.sso(live, "mei@acme.dev", groups=groups, sub="someone-else")
            self.assertEqual(status, 403, repr(groups))
            self.assertIn(b"linked to a different identity at the provider", page)
            self.assertEqual(self.role(live, "mei@acme.dev"), ("member", False), repr(groups))
        self.assertIsNotNone(live.team.authenticate(key), "its key still works")
        self.assertEqual(len(live.team.keys(live.mei["id"])), 1)
        self.assertEqual(
            {e["action"] for e in live.team.events()[: len(live.team.events()) - before]},
            {"signin.failed"},
            "nothing about the account changed",
        )
        # Shut out by its own identity's groups, it is not brought back by someone else's.
        self.assertEqual(self.sso(live, "mei@acme.dev", groups=[])[0], 403)
        self.assertEqual(self.role(live, "mei@acme.dev"), ("member", True))
        self.assertEqual(self.sso(live, "mei@acme.dev", groups=["memory-admins"], sub="someone-else")[0], 403)
        self.assertEqual(self.role(live, "mei@acme.dev"), ("member", True))
        self.assertEqual(self.sso(live, "mei@acme.dev", groups=["leads"])[0], 200, "its own identity is")
        self.assertEqual(self.role(live, "mei@acme.dev"), ("reviewer", False))

    @quiet
    def test_with_require_people_sign_in_through_the_provider_and_keys_are_refused(self):
        live = self.live(require=True)
        config = live.call("GET", "/api/config")[1]
        self.assertEqual((config["sso"], config["sso_only"]), (True, True))
        refusal = "sign-in keys are not accepted here: people sign in through single sign-on"
        for email in ("ada@acme.dev", "mei@acme.dev"):
            key = live.keys[email]
            self.assertEqual(
                live.call("POST", "/api/session", {"key": key})[:2], (403, {"ok": False, "error": refusal})
            )
            for path in ("/api/v1/whoami", "/api/me", "/api/overview"):
                self.assertEqual(live.call("GET", path, token=key)[:2], (401, {"ok": False, "error": refusal}), path)
            body = {"proposals": [{"text": "Sent with a key."}]}
            self.assertEqual(live.call("POST", "/api/v1/repos/acme/web/proposals", body, token=key)[0], 401)
        self.assertEqual(live.team.proposals("all"), [])
        # A repository's token is not a person's key.
        self.assertEqual(live.call("GET", "/api/v1/whoami", token=live.token)[1]["kind"], "repository")
        self.assertEqual(live.call("POST", "/api/v1/repos/acme/web/snapshot", snapshot(), token=live.token)[0], 200)
        # Through the provider, everything works.
        status, _, session = self.sso(live, "ada@acme.dev")
        self.assertEqual(status, 200)
        self.assertEqual(live.call("GET", "/api/me", headers={"Cookie": session})[1]["user"]["email"], "ada@acme.dev")
        # Without `require`, keys work beside single sign-on as they always did.
        both = self.live()
        self.assertFalse(both.call("GET", "/api/config")[1]["sso_only"])
        self.assertEqual(both.call("GET", "/api/v1/whoami", token=both.keys["mei@acme.dev"])[0], 200)
        self.assertEqual(both.call("POST", "/api/session", {"key": both.keys["mei@acme.dev"]})[0], 200)


class NewSettingsTests(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix="memscan-team-settings-")).resolve()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.config = self.dir / "team.toml"

    def load(self, text, env=None):
        self.config.write_text(text)
        return team_main.load_settings(str(self.config), env or {})

    def run_main(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = team_main.main(["--config", str(self.config), *args])
        return code, out.getvalue(), err.getvalue()

    def test_group_settings_are_checked_when_the_server_starts(self):
        base = '[oidc]\nissuer = "https://id.acme.dev"\nclient_id = "c"\nclient_secret = "s"\n'
        roles = '[oidc.roles]\n"memory-admins" = "admin"\neng = "member"\n'
        s = self.load(
            base
            + 'groups_claim = "groups"\nallowed_domains = ["acme.dev"]\ncreate_accounts = true\nrequire = true\n'
            + roles
        )
        self.assertEqual((s.oidc.groups_claim, s.oidc.create_accounts, s.oidc.require), ("groups", True, True))
        self.assertEqual(s.oidc.roles, (("eng", "member"), ("memory-admins", "admin")))
        self.assertEqual(s.oidc.role_for(["eng", "memory-admins"]), "admin")
        plain = self.load(base)
        self.assertEqual(
            (plain.oidc.groups_claim, plain.oidc.roles, plain.oidc.create_accounts, plain.oidc.require),
            ("", (), False, False),
        )
        self.assertTrue(
            self.load(base + "require = true\n").oidc.require,
            "on its own: people the administrator added, by the provider only",
        )

        many = "".join(f'"g{i}" = "member"\n' for i in range(201))
        for bad, why in (
            (base + 'groups_claim = "groups"\n', "go together"),
            (base + roles, "go together"),
            (base + "groups_claim = 5\n" + roles, "name of a claim"),
            (base + 'groups_claim = "two words"\n' + roles, "name of a claim"),
            (base + 'groups_claim = "groups"\n[oidc.roles]\neng = "owner"\n', "'admin', 'reviewer' or 'member'"),
            (base + 'groups_claim = "groups"\n[oidc.roles]\neng = 3\n', "'admin', 'reviewer' or 'member'"),
            (base + f'groups_claim = "groups"\n[oidc.roles]\n"{"g" * 201}" = "member"\n', "up to 200 characters"),
            (base + 'groups_claim = "groups"\n[oidc.roles]\n' + many, "more than 200 groups"),
            (base + 'groups_claim = "groups"\nroles = ["eng"]\n', "is a table"),
            (base + "create_accounts = true\n", "needs groups_claim"),
            (base + 'groups_claim = "groups"\ncreate_accounts = true\n' + roles, "needs allowed_domains"),
            (base + 'require = "yes"\n', "true or false"),
            (base + 'groups_claim = "groups"\ncreate_accounts = 1\n' + roles, "true or false"),
        ):
            with self.assertRaises(team_main.ConfigError, msg=bad) as refused:
                self.load(bad)
            self.assertIn(why, str(refused.exception))

    def test_how_long_a_repository_may_be_quiet_is_a_setting(self):
        self.assertEqual(self.load('data = "data"\n').stale_days, 7)
        s = self.load('data = "data"\n[notify]\nstale_days = 0\n')
        self.assertEqual((s.stale_days, s.notify), (0, {"slack_url": "", "webhook_url": "", "webhook_secret": ""}))
        team = team_main.open_team(self.load('data = "data"\n[notify]\nstale_days = 30\n'))
        self.addCleanup(team.db.close)
        self.assertEqual(team.stale_days, 30)
        for bad in ("-1", "3651", '"7"', "true", "1.5"):
            with self.assertRaises(team_main.ConfigError, msg=bad) as refused:
                self.load(f'data = "data"\n[notify]\nstale_days = {bad}\n')
            self.assertIn("stale_days", str(refused.exception))

    def test_access_is_set_from_the_command_line_and_logged(self):
        self.config.write_text('data = "data"\n')
        for email, role in (("ada@acme.dev", "admin"), ("mei@acme.dev", "member")):
            self.assertEqual(self.run_main("user", "add", email, "--role", role)[0], 0)
        code, out, _ = self.run_main("user", "repos", "mei@acme.dev", "acme/web", "acme/tools-*")
        self.assertEqual((code, out.strip()), (0, "mei@acme.dev may work in: acme/tools-* acme/web"))
        self.assertRegex(
            self.run_main("user", "list")[1],
            r"mei@acme\.dev +member +active +1 key\(s\) +\(only acme/tools-\* acme/web\)",
        )
        self.assertNotIn(
            "only", self.run_main("user", "list")[1].splitlines()[0], "an administrator has every repository"
        )
        self.assertIn(
            "administrators may work in every repository", self.run_main("user", "repos", "ada@acme.dev", "x/y")[1]
        )
        for bad in (("mei@acme.dev", "not a name!"), ("nobody@acme.dev", "*")):
            code, out, err = self.run_main("user", "repos", *bad)
            self.assertEqual((code, out), (2, ""), bad)
            self.assertEqual(len(err.strip().splitlines()), 1)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            team_main.main(["--config", str(self.config), "user", "repos", "mei@acme.dev"])
        code, out, _ = self.run_main("audit")
        rows = [
            (r["actor"], r["subject"], r["detail"])
            for r in csv.DictReader(io.StringIO(out))
            if r["action"] == "user.access"
        ]
        self.assertEqual(rows, [("cli", "mei@acme.dev", "acme/tools-* acme/web"), ("cli", "ada@acme.dev", "x/y")])

    def test_where_keys_are_refused_the_command_line_does_not_hand_one_out_as_if_it_worked(self):
        oidc = '[oidc]\nissuer = "https://id.acme.dev"\nclient_id = "c"\nclient_secret = "s"\nrequire = true\n'
        self.config.write_text('data = "data"\n' + oidc)
        code, out, _ = self.run_main("user", "add", "ada@acme.dev", "--role", "admin")
        self.assertEqual((code, out.strip()), (0, "Added ada@acme.dev as admin. They sign in through single sign-on."))
        code, out, err = self.run_main("user", "key", "ada@acme.dev")
        self.assertEqual(code, 0)
        self.assertIn("Sign-in keys are refused on this server", err)


@unittest.skipUnless(os.name == "posix", "the server process is stopped with a signal")
class QuietRepositoryProcessTests(unittest.TestCase):
    def test_a_running_server_reports_a_repository_that_has_stopped_pushing(self):
        directory = Path(tempfile.mkdtemp(prefix="memscan-team-quiet-")).resolve()
        self.addCleanup(shutil.rmtree, directory, ignore_errors=True)
        receiver = Receiver()
        self.addCleanup(receiver.close)
        config = directory / "team.toml"
        config.write_text(f'data = "data"\nport = 0\n[notify]\nwebhook = "{receiver.url}/hook"\nstale_days = 3\n')
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(team_main.main(["--config", str(config), "repo", "add", "acme/web"]), 0)
        with contextlib.closing(sqlite3.connect(directory / "data" / "team.sqlite3")) as conn:
            conn.execute("UPDATE repos SET created = '2000-01-01T00:00:00Z'")
            conn.commit()
        root = Path(helpers.SRC).parent
        env = {**os.environ, "PYTHONPATH": os.pathsep.join([str(helpers.SRC), str(root / "team")])}
        log = directory / "server.log"
        with log.open("w") as out:
            server = subprocess.Popen(
                [sys.executable, "-m", "memscan_team", "--config", str(config), "serve"],
                stdout=subprocess.DEVNULL,
                stderr=out,
                env=env,
                cwd=directory,
            )
        try:
            until = time.monotonic() + 120
            while not receiver.requests and time.monotonic() < until and server.poll() is None:
                time.sleep(0.05)
            self.assertTrue(receiver.requests, f"nothing was reported:\n{log.read_text()}")
            path, _, body = receiver.requests[0]
            note = json.loads(body)
            self.assertEqual((path, note["event"], note["repo"]), ("/hook", "repo.stale", "acme/web"))
            self.assertIn("has never pushed a snapshot", note["text"])
        finally:
            server.send_signal(signal.SIGTERM)
            self.assertEqual(server.wait(timeout=120), 0)
        self.assertIn("memscan Team stopped (SIGTERM)", log.read_text())
        self.assertNotIn("Traceback", log.read_text())


if __name__ == "__main__":
    unittest.main()
