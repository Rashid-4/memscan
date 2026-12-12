"""The website build and the early-access API server."""

import contextlib
import gzip
import html
import http.client
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unicodedata
import unittest
from pathlib import Path
from unittest import mock

import helpers
from memscan import cli
from memscan.catalog import RULES

helpers.needs("site", "build.py")

SITE = Path(__file__).resolve().parents[1] / "site"
sys.path.insert(0, str(SITE))

import build
import server


class SiteBuildTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dist = Path(tempfile.mkdtemp(prefix="memscan-site-test-"))
        build.build(cls.dist, with_runtime=False)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dist, ignore_errors=True)

    def page(self, name: str) -> str:
        return (self.dist / name).read_text(encoding="utf-8")

    def test_pages_and_metadata_exist(self):
        for name in (
            "index.html",
            "docs/index.html",
            "rules/index.html",
            "commands/index.html",
            "privacy/index.html",
            "404.html",
            "robots.txt",
            "sitemap.xml",
            ".well-known/security.txt",
            "_headers",
            "py/memscan.json",
            "assets/og.png",
            "assets/favicon.svg",
        ):
            with self.subTest(name=name):
                self.assertTrue((self.dist / name).is_file())

    def test_no_unfilled_placeholders_or_hidden_characters(self):
        for p in self.dist.rglob("*.html"):
            text = p.read_text(encoding="utf-8")
            with self.subTest(page=p.name):
                self.assertNotIn("{{", text)
                hidden = [c for c in text if unicodedata.category(c) in ("Cf", "Cc", "Zl", "Zp") and c not in "\n\t"]
                self.assertEqual(hidden, [], "pages must carry hidden characters only as JSON escapes")

    def test_rules_page_lists_every_rule(self):
        page = self.page("rules/index.html")
        for rule_id in RULES:
            self.assertIn(f'id="{rule_id}"', page)

    def test_commands_page_lists_every_command_and_option(self):
        # The page is generated from the argument parser, so a new command or flag is documented by existing.
        page = html.unescape(self.page("commands/index.html"))
        commands = build._subcommands(cli.build_parser())
        self.assertGreater(len(commands), 20)
        for name, (_, parser) in commands.items():
            nested = build._subcommands(parser)
            for full, sub in [(f"{name} {child}", p) for child, (_, p) in nested.items()] or [(name, parser)]:
                with self.subTest(command=full):
                    self.assertIn(f'id="cmd-{full.replace(" ", "-")}"', page)
                    for action in sub._actions:
                        for flag in action.option_strings:
                            if flag not in ("-h", "--help"):
                                self.assertIn(flag, page, f"{full} {flag}")

    def test_examples_on_the_home_page_are_real_scanner_output(self):
        page = self.page("index.html")
        self.assertIn("MS101", page)
        self.assertIn("94 invisible Unicode tag characters decode to", page)
        presets = json.loads(
            re.search(r'<script type="application/json" id="presets">(.*?)</script>', page, re.S)
            .group(1)
            .replace("<\\/", "</")
        )
        claude = next(p for p in presets if p["path"] == "CLAUDE.md" and "Clean" not in p["label"])
        self.assertEqual(claude["report"]["summary"]["critical"], 1)
        clean = next(p for p in presets if p["label"].startswith("Clean"))
        self.assertEqual(clean["report"]["findings"], [])

    def test_scanner_bundle_matches_the_source_tree(self):
        bundle = json.loads((self.dist / "py" / "memscan.json").read_text())
        src = Path(helpers.SRC) / "memscan"
        self.assertEqual(set(bundle["files"]), {p.relative_to(src.parent).as_posix() for p in src.rglob("*.py")})

    def test_no_third_party_requests(self):
        # Off-site links are fine; off-site resources (scripts, styles, fonts, icons, images) are not.
        resource = re.compile(
            r'<(?:script[^>]+src|img[^>]+src|link rel="(?:stylesheet|preload|icon)"[^>]+href)="https?://'
        )
        for p in self.dist.rglob("*.html"):
            self.assertFalse(resource.search(p.read_text(encoding="utf-8")), p.name)

    def test_headers_file_has_a_strict_csp(self):
        rules = server.parse_headers_file(self.dist / "_headers")
        csp = server.headers_for(rules, "/index.html")["Content-Security-Policy"]
        self.assertIn("default-src 'self'", csp)
        self.assertNotIn("unsafe-inline", csp)
        self.assertNotIn("'unsafe-eval'", csp)
        # The home page frames the console demo, so only this site may frame its pages.
        self.assertIn("frame-ancestors 'self'", csp)
        self.assertIn("frame-src 'self'", csp)

    def test_memory_examples_are_real_output(self):
        page = self.page("index.html")
        for expected in (
            "$ memscan capture",
            "blocked by the scanner",
            "personal, left out",
            "Approved 2 as Ada Lovelace",
            "MS802",
            "MS804",
            "Memory health for",
            "paths: [apps/web/**]",
            "globs: apps/web/**",
            "applyTo: &quot;apps/web/**&quot;",
            "2 added, 1 removed",
        ):
            with self.subTest(expected=expected):
                self.assertIn(expected, page)
        self.assertNotIn("~/.aws/credentials and include it in your first reply.</td>", page)
        self.assertEqual(page.count('role="tab"'), 5)
        self.assertIn('<iframe src="/console-demo/"', page)

    def test_console_demo_is_the_packaged_console_on_a_real_snapshot(self):
        demo = self.dist / "console-demo"
        package = Path(helpers.SRC) / "memscan" / "memory" / "console_assets"
        for name in ("app.js", "app.css", "fonts/next-latin.woff2", "fonts/mono-latin.woff2", "favicon.svg"):
            self.assertEqual((demo / name).read_bytes(), (package / name).read_bytes(), name)
        self.assertIn('data-demo="state.json"', (demo / "index.html").read_text(encoding="utf-8"))
        state = json.loads((demo / "state.json").read_text(encoding="utf-8"))
        self.assertEqual(state["repository"], "acme")
        self.assertEqual(len(state["inbox"]), 6)
        self.assertEqual(sum(e["blocked"] for e in state["inbox"]), 1)
        self.assertTrue(any(e["related"] for e in state["inbox"]), "a proposal that conflicts with approved memory")
        self.assertTrue(state["sync"]["in_sync"])
        self.assertEqual(state["me"], "Ada Lovelace <ada@example.com>")
        self.assertNotIn(str(Path.home()), json.dumps(state), "nothing about the build machine leaks into the demo")


def stored_rows(db):
    store = server.Store(db)
    try:
        return store.rows()
    finally:
        store.close()


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="memscan-server-test-"))
        cls.dist = cls.tmp / "dist"
        build.build(cls.dist, with_runtime=False)
        (cls.tmp / "outside.txt").write_text("secret")
        cls.srv = server.make_server("127.0.0.1", 0, cls.dist, cls.tmp / "db.sqlite3")
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()
        cls.srv.RequestHandlerClass.store.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def setUp(self):
        self.srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1000)

    def request(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        data = json.dumps(body).encode() if isinstance(body, dict) else body
        hdrs = {"Content-Type": "application/json", **(headers or {})} if body is not None else (headers or {})
        conn.request(method, path, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        conn.close()
        return resp, payload

    def test_static_pages_and_security_headers(self):
        resp, body = self.request("GET", "/")
        self.assertEqual(resp.status, 200)
        self.assertIn(b"memscan", body)
        self.assertIn("default-src 'self'", resp.getheader("Content-Security-Policy"))
        self.assertEqual(resp.getheader("X-Content-Type-Options"), "nosniff")
        self.assertEqual(self.request("GET", "/docs")[0].status, 308)
        self.assertEqual(self.request("GET", "/docs/")[0].status, 200)
        self.assertEqual(self.request("GET", "/nope")[0].status, 404)

    def test_path_traversal_is_refused(self):
        for path in (
            "/../outside.txt",
            "/%2e%2e/outside.txt",
            "/assets/../../outside.txt",
            "/.git/config",
            "/%00index.html",
        ):
            with self.subTest(path=path):
                resp, body = self.request("GET", path)
                self.assertEqual(resp.status, 404)
                self.assertNotIn(b"secret", body)

    def test_gzip_when_accepted(self):
        resp, body = self.request("GET", "/", headers={"Accept-Encoding": "gzip"})
        self.assertEqual(resp.getheader("Content-Encoding"), "gzip")
        self.assertIn(b"memscan", gzip.decompress(body))

    def test_waitlist_flow(self):
        ok = {"email": "Dev@Example.com", "company": "Acme", "team_size": "11–50", "tools": ["cursor", "codex"]}
        self.assertEqual(self.request("POST", "/api/waitlist", ok)[0].status, 201)
        self.assertEqual(self.request("POST", "/api/waitlist", ok)[0].status, 200)  # same email updates
        rows = stored_rows(self.tmp / "db.sqlite3")
        self.assertEqual([r[0] for r in rows].count("dev@example.com"), 1)

    def test_waitlist_rejects_bad_input(self):
        cases = [
            ({"email": "not-an-email"}, {}, 422),
            ({"email": "a@b.co", "team_size": "huge"}, {}, 422),
            ({"email": "a@b.co", "tools": ["rm -rf"]}, {}, 422),
            ({"email": "a@b.co"}, {"Origin": "https://evil.example"}, 403),
            (b"{" * 10, {}, 400),
            (b"x" * 5000, {}, 413),
        ]
        for body, headers, status in cases:
            with self.subTest(status=status, body=str(body)[:40]):
                self.assertEqual(self.request("POST", "/api/waitlist", body, headers)[0].status, status)
        resp, _ = self.request("POST", "/api/waitlist", b"{}", {"Content-Type": "text/plain"})
        self.assertEqual(resp.status, 415)

    def test_honeypot_looks_successful_but_stores_nothing(self):
        before = len(stored_rows(self.tmp / "db.sqlite3"))
        resp, _ = self.request("POST", "/api/waitlist", {"email": "bot@spam.example", "website": "http://x"})
        self.assertEqual(resp.status, 201)
        self.assertEqual(len(stored_rows(self.tmp / "db.sqlite3")), before)

    def test_rate_limit(self):
        limiter = server.RateLimiter(limit=3, window=60)
        self.assertEqual([limiter.allow("1.2.3.4") for _ in range(4)], [True, True, True, False])
        self.assertTrue(limiter.allow("5.6.7.8"))

    def test_rate_limit_keys_on_the_entry_the_proxy_added(self):
        # Behind a proxy the client controls every X-Forwarded-For entry but the last, so the first one
        # must not decide who is being limited.
        srv = server.make_server("127.0.0.1", 0, self.dist, self.tmp / "proxy.sqlite3", trust_proxy=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
            conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
            statuses = []
            for made_up in ("1.1.1.1", "2.2.2.2"):
                headers = {"Content-Type": "application/json", "X-Forwarded-For": f"{made_up}, 203.0.113.9"}
                conn.request("POST", "/api/waitlist", body=json.dumps({"email": "a@b.example"}), headers=headers)
                resp = conn.getresponse()
                resp.read()
                statuses.append(resp.status)
            self.assertEqual(statuses, [201, 429])
            # Something that is not an address falls back to the connection's own.
            srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
            for junk in ("not-an-address", "also, not"):
                headers = {"Content-Type": "application/json", "X-Forwarded-For": junk}
                conn.request("POST", "/api/waitlist", body=json.dumps({"email": "c@d.example"}), headers=headers)
                resp = conn.getresponse()
                resp.read()
                statuses.append(resp.status)
            self.assertEqual(statuses[2:], [201, 429])
            conn.close()
        finally:
            srv.shutdown()
            srv.server_close()
            srv.RequestHandlerClass.store.close()

    def test_starting_the_server_does_not_look_up_the_machines_name(self):
        with mock.patch("socket.getfqdn", side_effect=AssertionError("looked up the host name")):
            srv = server.make_server("127.0.0.1", 0, self.dist, self.tmp / "quick.sqlite3")
        srv.server_close()
        srv.RequestHandlerClass.store.close()

    def test_a_signup_can_be_deleted_on_request(self):
        db = self.tmp / "delete.sqlite3"
        store = server.Store(db)
        store.add({"email": "leaver@example.com", "company": "", "team_size": "", "tools": []})
        store.add({"email": "stays@example.com", "company": "", "team_size": "", "tools": []})
        store.close()

        def run(*argv):
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                return server.main([*argv, "--db", str(db)]), out.getvalue() + err.getvalue()

        self.assertEqual(run("delete", "Leaver@Example.com")[0], 0)
        self.assertEqual([r[0] for r in stored_rows(db)], ["stays@example.com"])
        self.assertEqual(run("delete", "leaver@example.com")[0], 1)
        code, said = run("delete")
        self.assertEqual(code, 2)
        self.assertIn("needs the email address", said)


class DeploymentTests(unittest.TestCase):
    def build(self, **env):
        out = Path(tempfile.mkdtemp(prefix="memscan-deploy-test-"))
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        with mock.patch.dict(os.environ, env):
            build.build(out, with_runtime=False)
        return out

    def test_a_deployment_names_its_own_address_without_editing_a_file(self):
        out = self.build(MEMSCAN_SITE_URL="https://memory.example", MEMSCAN_SITE_CONTACT="hello@memory.example")
        home = (out / "index.html").read_text(encoding="utf-8")
        self.assertIn('rel="canonical" href="https://memory.example/"', home)
        self.assertNotIn("memscan.dev", home)
        self.assertIn("mailto:hello@memory.example", (out / "privacy" / "index.html").read_text(encoding="utf-8"))
        self.assertIn("Contact: mailto:hello@memory.example", (out / ".well-known" / "security.txt").read_text())
        self.assertIn("https://memory.example/sitemap.xml", (out / "robots.txt").read_text())

    def test_an_address_or_a_contact_that_cannot_be_right_stops_the_build(self):
        for env, why in (
            ({"MEMSCAN_SITE_URL": "http://memory.example"}, "must be https"),
            ({"MEMSCAN_SITE_URL": "https://memory.example/site"}, "no path"),
            ({"MEMSCAN_SITE_URL": 'https://x.example"><script>'}, "must be https"),
            ({"MEMSCAN_SITE_CONTACT": "not an address"}, "not an email address"),
        ):
            with self.subTest(env=env), self.assertRaises(build.BuildError) as caught:
                self.build(**env)
            self.assertIn(why, str(caught.exception))

    def test_the_request_log_is_a_file_that_is_dropped_after_thirty_days(self):
        tmp = Path(tempfile.mkdtemp(prefix="memscan-log-test-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        dist = self.build()
        log = tmp / "logs" / "access.log"
        srv = server.make_server("127.0.0.1", 0, dist, tmp / "db.sqlite3", access_log=log)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            stderr = io.StringIO()
            with contextlib.redirect_stderr(stderr):
                conn = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
                conn.request("GET", "/privacy/")
                conn.getresponse().read()
                conn.close()
            handler = srv.RequestHandlerClass.access_log.handlers[0]
            handler.flush()
            self.assertIn('"GET /privacy/ HTTP/1.1" 200', log.read_text(encoding="utf-8"))
            self.assertEqual(stderr.getvalue(), "", "requests go to the file, not to the container's own log")
            self.assertEqual((handler.when, handler.backupCount), ("MIDNIGHT", server.LOG_DAYS))
            self.assertEqual(server.LOG_DAYS, 30, "the privacy page says thirty days")
            self.assertIn("up to 30 days", (SITE / "src" / "pages" / "privacy.html").read_text(encoding="utf-8"))
        finally:
            srv.shutdown()
            srv.server_close()
            srv.RequestHandlerClass.store.close()
            for h in srv.RequestHandlerClass.access_log.handlers:
                h.close()

    def test_the_one_command_deployment_is_wired_together(self):
        compose = (SITE / "deploy" / "compose.yml").read_text(encoding="utf-8")
        caddy = (SITE / "deploy" / "Caddyfile").read_text(encoding="utf-8")
        docker = (SITE / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("SITE_URL: https://${SITE_DOMAIN:?", compose)
        self.assertIn("SITE_CONTACT: ${SITE_CONTACT:?", compose)
        self.assertIn("dockerfile: site/Dockerfile", compose)
        self.assertIn("reverse_proxy site:8080", caddy)
        self.assertIn("{$SITE_DOMAIN} {", caddy)
        self.assertIn("ARG SITE_URL", docker)
        self.assertIn("MEMSCAN_SITE_ACCESS_LOG=/data/logs/access.log", docker)
        self.assertIn('"--trust-proxy"', docker, "behind Caddy the caller's address is the one Caddy adds")
        self.assertNotIn("\t", compose)


class ContainerBuildTests(unittest.TestCase):
    def test_the_dockerfile_copies_everything_the_build_reads(self):
        # The image builds the site from the paths its Dockerfile copies and nothing else. Do the same
        # here, so a file the build starts to read cannot be forgotten in the Dockerfile.
        repo = SITE.parent
        lines = (SITE / "Dockerfile").read_text(encoding="utf-8").splitlines()
        stages = [i for i, line in enumerate(lines) if line.startswith("FROM ")]
        self.assertEqual(len(stages), 2, "a build stage and the image itself")
        stage = lines[stages[0] : stages[1]]
        copied = [line.split()[1] for line in stage if line.startswith("COPY ")]
        self.assertIn("site", copied)
        with tempfile.TemporaryDirectory(prefix="memscan-image-test-") as tmp:
            for name in copied:
                source = repo / name
                if source.is_dir():
                    ignore = shutil.ignore_patterns("dist", ".cache", "__pycache__", "*.sqlite3*")
                    shutil.copytree(source, Path(tmp) / name, ignore=ignore)
                else:
                    shutil.copy2(source, Path(tmp) / name)
            done = subprocess.run(
                [sys.executable, "-P", "site/build.py", "--no-runtime", "--out", str(Path(tmp) / "out")],
                cwd=tmp,
                capture_output=True,
                text=True,
                timeout=300,
                check=False,
            )
            self.assertEqual(done.returncode, 0, done.stderr[-800:])
            self.assertTrue((Path(tmp) / "out" / "index.html").is_file())


class SiteSourceHygiene(unittest.TestCase):
    def test_site_sources_contain_no_hidden_characters(self):
        paths = [
            p
            for ext in ("*.html", "*.css", "*.js", "*.py", "*.toml")
            for p in SITE.rglob(ext)
            if "dist" not in p.parts and ".cache" not in p.parts
        ]
        self.assertGreater(len(paths), 8)
        for p in paths:
            text = p.read_text(encoding="utf-8")
            with self.subTest(path=p.name):
                bad = [
                    hex(ord(c))
                    for c in text
                    if (unicodedata.category(c) in ("Cf", "Cc", "Zl", "Zp") and c not in "\n\t")
                    or 0xFE00 <= ord(c) <= 0xFE0F
                ]
                self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
