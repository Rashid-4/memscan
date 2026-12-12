"""The Team server over HTTP: who may call what, the browser safeguards, single sign-on and notifications."""

import base64
import contextlib
import hashlib
import hmac
import http.server
import io
import json
import os
import shutil
import stat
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
from memscan_team.server import ASSETS, Api, App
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

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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
        self.claims(query, email="new@acme.dev")
        status, page, _ = self.finish(live, query, cookie)
        self.assertEqual(status, 403)
        self.assertIn(b"disabled", page)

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

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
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


if __name__ == "__main__":
    unittest.main()
