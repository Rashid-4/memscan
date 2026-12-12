"""The website build and the early-access API server."""

import contextlib
import gzip
import html
import http.client
import io
import itertools
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import tomllib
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

    # ---- what search engines, link previews and devices read

    INDEXED = {
        "index.html": "/",
        "docs/index.html": "/docs/",
        "rules/index.html": "/rules/",
        "commands/index.html": "/commands/",
        "privacy/index.html": "/privacy/",
    }

    def head(self, name: str) -> str:
        return self.page(name).split("</head>")[0]

    def meta(self, name: str, key: str) -> str | None:
        for tag in re.findall(r"<meta [^>]*>", self.head(name)):
            if f'name="{key}"' in tag or f'property="{key}"' in tag:
                return html.unescape(re.search(r'content="([^"]*)"', tag).group(1))
        return None

    def graph(self, name: str) -> list[dict]:
        blocks = re.findall(r'<script type="application/ld\+json">(.*?)</script>', self.page(name), re.S)
        self.assertEqual(len(blocks), 1, name)
        data = json.loads(blocks[0])
        self.assertEqual(data["@context"], "https://schema.org")
        return data["@graph"]

    def test_every_page_says_what_it_is_in_the_space_a_results_page_gives_it(self):
        titles, descriptions = set(), set()
        for name, path in self.INDEXED.items():
            with self.subTest(page=name):
                title = html.unescape(re.search(r"<title>(.*?)</title>", self.head(name)).group(1))
                description = self.meta(name, "description")
                self.assertLessEqual(len(title), 60, title)
                self.assertIn("memscan", title)
                self.assertTrue(70 <= len(description) <= 160, (len(description), description))
                titles.add(title)
                descriptions.add(description)
                self.assertIn(f'<link rel="canonical" href="https://memscan.dev{path}">', self.head(name))
                self.assertTrue(self.meta(name, "robots").startswith("index, follow"))
                self.assertEqual(len(re.findall(r"<h1[\s>]", self.page(name))), 1, "one main heading")
                # What a shared link shows: the same title and description, the page's own address, a picture.
                self.assertEqual(self.meta(name, "og:title"), title)
                self.assertEqual(self.meta(name, "og:description"), description)
                self.assertEqual(self.meta(name, "og:url"), "https://memscan.dev" + path)
                self.assertEqual(self.meta(name, "og:image"), "https://memscan.dev/assets/og.png")
                self.assertTrue(self.meta(name, "og:image:alt"))
                self.assertEqual(self.meta(name, "twitter:card"), "summary_large_image")
        self.assertEqual((len(titles), len(descriptions)), (len(self.INDEXED),) * 2, "no two pages say the same")
        # Pages that are not for search results say so, and are not in the sitemap.
        self.assertEqual(self.meta("404.html", "robots"), "noindex")
        self.assertEqual(self.meta("console-demo/index.html", "robots"), "noindex")
        self.assertNotIn("application/ld+json", self.page("404.html"))
        sitemap = self.page("sitemap.xml")
        self.assertEqual(
            re.findall(r"<loc>(.*?)</loc>", sitemap), ["https://memscan.dev" + p for p in self.INDEXED.values()]
        )
        self.assertEqual(len(re.findall(r"<lastmod>\d{4}-\d\d-\d\d</lastmod>", sitemap)), len(self.INDEXED))
        robots = self.page("robots.txt")
        self.assertIn("Sitemap: https://memscan.dev/sitemap.xml", robots)
        self.assertIn("Disallow: /api/", robots)

    def test_a_title_or_description_too_long_to_be_shown_whole_stops_the_build(self):
        out = Path(tempfile.mkdtemp(prefix="memscan-seo-test-"))
        self.addCleanup(shutil.rmtree, out, ignore_errors=True)
        with mock.patch.object(build, "MAX_TITLE", 20), self.assertRaises(build.BuildError) as stopped:
            build.build(out, with_runtime=False)
        self.assertIn("a results page cuts them short", str(stopped.exception))

    def test_the_structured_data_says_what_the_page_says_and_nothing_more(self):
        home = {node["@type"]: node for node in self.graph("index.html")}
        self.assertEqual(set(home), {"WebSite", "Organization", "SoftwareApplication", "FAQPage"})
        app = home["SoftwareApplication"]
        self.assertEqual(app["softwareVersion"], cli.__version__)
        self.assertEqual(app["offers"], {"@type": "Offer", "price": "0", "priceCurrency": "USD"})
        self.assertEqual(app["description"], self.meta("index.html", "description"))
        self.assertIn("https://pypi.org/project/memscan-cli/", app["sameAs"])
        # Every question on the page is in the data, word for word, and no other.
        page = self.page("index.html")
        faq = page[page.index('id="faq"') :]
        faq = faq[: faq.index("</section>")]
        asked = [html.unescape(re.sub(r"<[^>]+>", "", q)).strip() for q in re.findall(r"<summary>(.*?)</summary>", faq)]
        self.assertGreaterEqual(len(asked), 8)
        answers = home["FAQPage"]["mainEntity"]
        self.assertEqual([q["name"] for q in answers], asked)
        for q in answers:
            text = q["acceptedAnswer"]["text"]
            self.assertTrue(text and "<" not in text and "  " not in text, text[:80])
        # Nothing is claimed that the site cannot show: there are no ratings or reviews to quote.
        everything = "".join(json.dumps(self.graph(name)) for name in self.INDEXED)
        for made_up in ("aggregateRating", "ratingValue", "reviewCount", '"review"'):
            self.assertNotIn(made_up, everything)
        for name, path in self.INDEXED.items():
            if path == "/":
                continue
            with self.subTest(page=name):
                nodes = {node["@type"]: node for node in self.graph(name)}
                kind = "WebPage" if path == "/privacy/" else "TechArticle"
                self.assertEqual(set(nodes), {"WebSite", "Organization", kind, "BreadcrumbList"})
                self.assertEqual(nodes[kind]["url"], "https://memscan.dev" + path)
                self.assertEqual(nodes[kind]["description"], self.meta(name, "description"))
                self.assertRegex(nodes[kind]["dateModified"], r"^\d{4}-\d\d-\d\d$")
                crumbs = nodes["BreadcrumbList"]["itemListElement"]
                self.assertEqual([c["item"] for c in crumbs], ["https://memscan.dev/", "https://memscan.dev" + path])
        # A data block cannot be closed from inside it, whatever the page's text holds.
        self.assertEqual(build.plain("<p>One <code>two</code>.</p><p>Three</p>"), "One two. Three")
        closed = build.structured_data(
            build.site_pages()["index.html"], "https://x.example", "https://x.example/r", "", "2026-01-01"
        )
        self.assertEqual(closed.count("</script>"), 1)

    def test_the_icons_a_browser_a_phone_and_a_search_engine_ask_for_are_there(self):
        def png_size(data: bytes) -> tuple[int, int, int]:
            self.assertEqual(data[:8], b"\x89PNG\r\n\x1a\n")
            width, height = struct.unpack(">II", data[16:24])
            return width, height, data[25]  # the last is the colour type: 2 is opaque, 6 has transparency

        ico = (self.dist / "favicon.ico").read_bytes()
        reserved, kind, count = struct.unpack("<HHH", ico[:6])
        self.assertEqual((reserved, kind, count), (0, 1, 3))
        sizes = []
        for i in range(count):
            width, height, _, _, _, _, length, offset = struct.unpack("<BBBBHHII", ico[6 + 16 * i : 22 + 16 * i])
            self.assertEqual(png_size(ico[offset : offset + length])[:2], (width, height))
            sizes.append(width)
        self.assertEqual(sizes, [16, 32, 48])
        self.assertEqual(png_size((self.dist / "apple-touch-icon.png").read_bytes()), (180, 180, 2), "no transparency")
        manifest = json.loads(self.page("site.webmanifest"))
        self.assertEqual(manifest["name"], "memscan")
        for icon in manifest["icons"]:
            side = int(icon["sizes"].split("x")[0])
            self.assertEqual(png_size((self.dist / icon["src"].lstrip("/")).read_bytes())[:2], (side, side))
        head = self.head("index.html")
        for link in ('rel="icon" href="/favicon.ico"', 'rel="apple-touch-icon" href="/apple-touch-icon.png"'):
            self.assertIn(link, head)
        self.assertIn('rel="manifest" href="/site.webmanifest"', head)
        self.assertTrue((self.dist / "assets" / "favicon.svg").is_file())
        self.assertFalse((self.dist / "assets" / "favicon.ico").exists(), "one copy, where it is asked for")

    def test_the_summary_for_assistants_points_at_pages_that_exist(self):
        text = self.page("llms.txt")
        self.assertTrue(text.startswith("# memscan\n\n> "))
        self.assertIn(f"The current version is {cli.__version__}.", text)
        links = re.findall(r"\]\((https://memscan\.dev[^)]*)\)", text)
        self.assertEqual(len(links), 4)
        for link in links:
            path = link.removeprefix("https://memscan.dev").strip("/")
            self.assertTrue((self.dist / path / "index.html").is_file(), link)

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

    visitors = itertools.count()  # every signup a test sends is by someone new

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

    def signups(self, port, requests):
        """Send signups on one connection. Each request is a list of (header, value) pairs, so a header can
        be sent twice. Returns the statuses."""
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        statuses = []
        for pairs in requests:
            body = json.dumps({"email": f"visitor{next(self.visitors)}@b.example"}).encode()
            conn.putrequest("POST", "/api/waitlist")
            for name, value in [("Content-Type", "application/json"), ("Content-Length", str(len(body))), *pairs]:
                conn.putheader(name, value)
            conn.endheaders(body)
            resp = conn.getresponse()
            resp.read()
            statuses.append(resp.status)
        conn.close()
        return statuses

    def test_icons_and_the_manifest_are_served_as_what_they_are(self):
        for path, kind in (
            ("/favicon.ico", "image/x-icon"),
            ("/site.webmanifest", "application/manifest+json"),
            ("/apple-touch-icon.png", "image/png"),
            ("/llms.txt", "text/plain; charset=utf-8"),
        ):
            resp, body = self.request("GET", path)
            self.assertEqual((resp.status, resp.getheader("Content-Type")), (200, kind), path)
            self.assertTrue(body)
            if not path.endswith(".txt"):
                self.assertEqual(resp.getheader("Cache-Control"), "public, max-age=86400", path)

    def test_a_header_that_names_the_visitor_is_read_only_when_the_server_is_told_a_proxy_sets_it(self):
        # Not told about a proxy, the server takes nobody's word for who is calling: these two "visitors"
        # are one connection and share one limit.
        self.srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
        got = self.signups(self.port, [[("X-Real-IP", "198.51.100.1")], [("X-Real-IP", "198.51.100.2")]])
        self.assertEqual(got, [201, 429])

        log = self.tmp / "named" / "access.log"
        srv = server.make_server(
            "127.0.0.1", 0, self.dist, self.tmp / "named.sqlite3", ip_header="X-Real-IP", access_log=log
        )
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            port = srv.server_address[1]
            srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
            one, two = ("X-Real-IP", "203.0.113.7"), ("X-Real-IP", "203.0.113.8")
            self.assertEqual(self.signups(port, [[one], [one], [two]]), [201, 429, 201], "a limit for each visitor")
            # A header the visitor sent themself comes before the one the proxy adds. The proxy's counts.
            self.assertEqual(self.signups(port, [[("X-Real-IP", "192.0.2.99"), two]]), [429])
            # X-Forwarded-For says nothing here: this server was told to read one header.
            srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
            forwarded = [[one, ("X-Forwarded-For", "192.0.2.1")], [one, ("X-Forwarded-For", "192.0.2.2")]]
            self.assertEqual(self.signups(port, forwarded), [201, 429])
            # Told about both, as the image is on Railway, the header set for the purpose wins.
            srv.RequestHandlerClass.trust_proxy = True
            srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
            both = [
                [one, ("X-Forwarded-For", "192.0.2.1, 192.0.2.50")],
                [one, ("X-Forwarded-For", "192.0.2.2, 192.0.2.51")],
            ]
            self.assertEqual(self.signups(port, both), [201, 429])
            # Without it, the last X-Forwarded-For entry is still what decides.
            srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
            only = [[("X-Forwarded-For", "192.0.2.1, 192.0.2.60")], [("X-Forwarded-For", "192.0.2.2, 192.0.2.60")]]
            self.assertEqual(self.signups(port, only), [201, 429])
            srv.RequestHandlerClass.trust_proxy = False
            # Something that is not an address is never taken for one: it is the connection's own, twice.
            srv.RequestHandlerClass.limiter = server.RateLimiter(limit=1)
            junk = [[("X-Real-IP", "not-an-address")], [("X-Real-IP", "203.0.113.7, 203.0.113.8")]]
            self.assertEqual(self.signups(port, junk), [201, 429])
            srv.RequestHandlerClass.access_log.handlers[0].flush()
            logged = log.read_text(encoding="utf-8")
            self.assertIn(' 203.0.113.7 "POST /api/waitlist HTTP/1.1" 201', logged, "the log names the visitor")
            self.assertNotIn("192.0.2.99", logged)
        finally:
            srv.shutdown()
            srv.server_close()
            srv.RequestHandlerClass.store.close()
            for h in srv.RequestHandlerClass.access_log.handlers:
                h.close()
        for name in ("X Real IP", "X-Real-IP: 1.2.3.4", "-x", "x" * 65, "X-Réal"):
            with self.subTest(name=name), self.assertRaises(SystemExit) as refused:
                server.make_server("127.0.0.1", 0, self.dist, self.tmp / "bad.sqlite3", ip_header=name)
            self.assertIn("--client-ip-header takes the name of a header", str(refused.exception))

    def test_the_sites_other_name_is_redirected_to_the_canonical_one(self):
        canonical = self.srv.RequestHandlerClass.canonical
        self.assertEqual(canonical, "https://memscan.dev", "read from the front page that was built")
        name = canonical.removeprefix("https://")

        def ask(method, path, host):
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
            conn.request(method, path, headers={"Host": host})
            resp = conn.getresponse()
            body = resp.read()
            conn.close()
            return resp.status, resp.getheader("Location"), body

        for method in ("GET", "HEAD"):
            self.assertEqual(
                ask(method, "/docs/?from=search#rules", "www." + name)[:2],
                (308, canonical + "/docs/?from=search#rules"),
                method,
            )
        self.assertEqual(ask("GET", "/", f"WWW.{name.upper()}.")[:2], (308, canonical + "/"), "however it is spelt")
        # Whatever the path looks like, the redirect leads to the canonical address and nowhere else.
        self.assertEqual(ask("GET", "//elsewhere.example/x", "www." + name)[1], canonical + "/elsewhere.example/x")
        # Its own name, and names that are nothing to do with it, are served as ever.
        for host in (name, "localhost", "www.elsewhere.example", "www." + name + ".elsewhere.example", ""):
            self.assertEqual(ask("GET", "/docs/", host)[:2], (200, None), host)
        # A health check is answered whatever name it came by, and a signup is never bounced.
        self.assertEqual(ask("GET", "/api/health", "www." + name)[0], 200)
        resp, _ = self.request("POST", "/api/waitlist", {"email": "www@b.example"}, {"Host": "www." + name})
        self.assertEqual(resp.status, 201)
        # A path that is not plain text goes to the front page rather than into a header.
        with socket.create_connection(("127.0.0.1", self.port), timeout=10) as raw:
            raw.sendall(b"GET /caf\xe9 HTTP/1.1\r\nHost: www." + name.encode() + b"\r\nConnection: close\r\n\r\n")
            answer = b""
            while chunk := raw.recv(4096):
                answer += chunk
        self.assertTrue(answer.startswith(b"HTTP/1.1 308 "), answer[:40])
        self.assertIn(b"Location: " + canonical.encode() + b"/\r\n", answer)

        # A site whose pages call the www name canonical is the same thing the other way round.
        page = b'<!doctype html><link rel="canonical" href="https://www.memory.example/">'
        other = self.tmp / "www-dist"
        other.mkdir()
        (other / "index.html").write_bytes(page)
        self.assertEqual(server.canonical_origin(other), "https://www.memory.example")
        (other / "index.html").write_bytes(b"<!doctype html><title>no canonical link</title>")
        self.assertEqual(server.canonical_origin(other), "", "no canonical address, no redirects")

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

    @unittest.skipUnless(hasattr(os, "geteuid"), "needs POSIX users")
    def test_started_as_root_the_server_hands_its_files_over_and_stops_being_root(self):
        import pwd

        tmp = Path(tempfile.mkdtemp(prefix="memscan-root-test-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        db, log = tmp / "data" / "waitlist.sqlite3", tmp / "data" / "logs" / "access.log"
        log.parent.mkdir(parents=True)
        for path in (db, log):
            for suffix in ("", "-wal", "-shm", ".2026-12-11"):
                path.with_name(path.name + suffix).write_text("")
        (db.parent / "someone-elses.txt").write_text("")
        (log.parent / "unrelated.log").write_text("")
        did = []
        account = pwd.struct_passwd(("svc", "x", 4242, 4343, "", "/nonexistent", "/bin/false"))
        with (
            mock.patch("pwd.getpwnam", return_value=account) as looked_up,
            mock.patch("os.chown", side_effect=lambda p, u, g, **kw: did.append(("chown", Path(p), u, g, kw))),
            mock.patch("os.setgroups", side_effect=lambda groups: did.append(("setgroups", groups))),
            mock.patch("os.setgid", side_effect=lambda gid: did.append(("setgid", gid))),
            mock.patch("os.setuid", side_effect=lambda uid: did.append(("setuid", uid))),
        ):
            self.assertTrue(server.give_up_root("svc", [db, log]))
        looked_up.assert_called_once_with("svc")
        given = {step[1].relative_to(tmp).as_posix() for step in did if step[0] == "chown"}
        self.assertEqual(
            given,
            {
                "data",
                "data/waitlist.sqlite3",
                "data/waitlist.sqlite3-wal",
                "data/waitlist.sqlite3-shm",
                "data/waitlist.sqlite3.2026-12-11",
                "data/logs",
                "data/logs/access.log",
                "data/logs/access.log-wal",
                "data/logs/access.log-shm",
                "data/logs/access.log.2026-12-11",
            },
            "the files the server writes and their folders, and nothing that only happens to be there",
        )
        for step in did:
            if step[0] == "chown":
                self.assertEqual(step[2:], (4242, 4343, {"follow_symlinks": False}), "never through a link")
        # Root goes last, and for good: once the user id is dropped nothing else could be changed.
        self.assertEqual(did[-3:], [("setgroups", []), ("setgid", 4343), ("setuid", 4242)])
        self.assertTrue(all(step[0] == "chown" for step in did[:-3]))

        # Where the platform does not allow it, the server says so and carries on as it was started.
        said = io.StringIO()
        with (
            mock.patch("pwd.getpwnam", return_value=account),
            mock.patch("os.chown"),
            mock.patch("os.setgroups", side_effect=PermissionError(1, "Operation not permitted")),
            mock.patch("os.setuid") as dropped,
            contextlib.redirect_stderr(said),
        ):
            self.assertFalse(server.give_up_root("svc", [db]))
        dropped.assert_not_called()
        self.assertIn("could not give up root to run as svc", said.getvalue())
        self.assertIn("still running as root", said.getvalue())
        with mock.patch("pwd.getpwnam", side_effect=KeyError("no-such-user")), self.assertRaises(SystemExit) as stop:
            server.give_up_root("no-such-user", [db])
        self.assertIn("names a user this machine does not have", str(stop.exception))

    @unittest.skipUnless(hasattr(os, "geteuid"), "needs POSIX users")
    def test_root_is_given_up_only_when_asked_and_only_when_the_server_is_root(self):
        tmp = Path(tempfile.mkdtemp(prefix="memscan-runas-test-"))
        self.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        dist = self.build()
        db, log = tmp / "db.sqlite3", tmp / "logs" / "access.log"

        def serve(*extra, uid):
            """Run the server's own entry point until it would start answering. Returns what it gave away."""
            real = server.make_server
            made = []

            def make(*args, **kwargs):
                srv = real(*args, **kwargs)
                srv.serve_forever = lambda *a, **k: None
                made.append(srv)
                return srv

            argv = ["--port", "0", "--dist", str(dist), "--db", str(db), "--access-log", str(log), *extra]
            with (
                mock.patch.object(server, "make_server", make),
                mock.patch.object(server, "give_up_root", return_value=True) as gave,
                mock.patch.object(server.signal, "signal"),
                mock.patch("os.geteuid", return_value=uid),
                contextlib.redirect_stdout(io.StringIO()) as out,
            ):
                self.assertEqual(server.main(argv), 0)
            for h in made[0].RequestHandlerClass.access_log.handlers:
                h.close()
            return gave.call_args_list, out.getvalue()

        calls, said = serve("--run-as", "nobody", uid=0)
        self.assertEqual([c.args for c in calls], [("nobody", [db, log])])
        self.assertIn("started as root; now running as nobody", said)
        self.assertLess(said.index("now running as nobody"), said.index("serving "), "before anything is served")
        self.assertEqual(serve("--run-as", "nobody", uid=1000)[0], [], "already someone else: nothing to give up")
        self.assertEqual(serve(uid=0)[0], [], "not asked: a server run as root on purpose is left alone")
        with mock.patch.dict(
            os.environ, {"MEMSCAN_SITE_RUN_AS": "nobody", "MEMSCAN_SITE_CLIENT_IP_HEADER": "X-Real-IP"}
        ):
            args = server.parser().parse_args([])
        self.assertEqual((args.run_as, args.client_ip_header), ("nobody", "X-Real-IP"), "both can come from the image")

    def test_the_railway_settings_match_the_server_and_the_image(self):
        repo = SITE.parent
        text = (repo / "railway.toml").read_text(encoding="utf-8")
        settings = tomllib.loads(text)
        docker = (SITE / "Dockerfile").read_text(encoding="utf-8")
        readme = (repo / "README.md").read_text(encoding="utf-8")
        build_, deploy = settings["build"], settings["deploy"]
        self.assertEqual(build_["builder"], "DOCKERFILE")
        self.assertTrue((repo / build_["dockerfilePath"]).is_file())
        self.assertEqual(deploy["healthcheckPath"], "/api/health")
        # The image starts itself. A start command in this file was not applied when the site was first
        # deployed, so nothing may depend on one: what Railway needs is said with variables instead.
        self.assertNotIn("startCommand", deploy)
        for variable in ("RAILWAY_RUN_UID=0", "MEMSCAN_SITE_CLIENT_IP_HEADER=X-Real-IP", "PORT=8080"):
            self.assertIn(variable, text, "explained beside the settings")
            self.assertIn(variable, readme, "and in the commands people copy")
        # Each of them is something the server or the image reads.
        with mock.patch.dict(os.environ, {"MEMSCAN_SITE_CLIENT_IP_HEADER": "X-Real-IP", "PORT": "8080"}):
            args = server.parser().parse_args(["--host", "0.0.0.0", "--trust-proxy"])  # the image's own command
        self.assertEqual((args.client_ip_header, args.port, args.trust_proxy), ("X-Real-IP", 8080, True))
        self.assertRegex(args.client_ip_header, server.HEADER_NAME)
        self.assertIn('CMD ["python", "-P", "site/server.py", "--host", "0.0.0.0", "--trust-proxy"]', docker)
        self.assertIn("MEMSCAN_SITE_RUN_AS=nobody", docker)
        self.assertIn("\nUSER nobody\n", docker, "unprivileged everywhere a platform does not say otherwise")
        # Everything the image is built from starts a deployment when it changes.
        watched = build_["watchPatterns"]
        copied = {line.split()[1] for line in docker.splitlines() if line.startswith("COPY ") and "--from" not in line}
        for source in sorted(copied):
            top = "/" + source.split("/")[0]
            self.assertTrue(top in watched or top + "/**" in watched, f"{source} is not watched")
        self.assertIn("/railway.toml", watched)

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
