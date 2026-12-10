"""Build the memscan website into site/dist.

    python site/build.py                 # uses site/.cache/pyodide-<version>.tgz, downloading it if missing
    python site/build.py --pyodide-tgz F # use a pre-downloaded Pyodide npm tarball

Everything on the page that looks like memscan output *is* memscan output: the examples, the hero
reveal and the playground's initial results are produced by running the scanner in this repository
on the demo files from examples/make_demo.py at build time. The rules reference is generated from
memscan.catalog, so it cannot drift from the code.
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import gzip
import hashlib
import html
import importlib.util
import io
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
import tomllib
import urllib.request
from datetime import date
from pathlib import Path
from typing import Any

SITE = Path(__file__).resolve().parent
REPO = SITE.parent
SRC = SITE / "src"
sys.path.insert(0, str(REPO / "src"))

from memscan import __version__, cli, inspect_mcp  # noqa: E402
from memscan.catalog import RULES  # noqa: E402
from memscan.discovery import discover  # noqa: E402
from memscan.textutil import visible  # noqa: E402

PYODIDE_FILES = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")
CATEGORY_NAMES = {
    "hidden-text": "Hidden text",
    "secrets": "Secrets",
    "mcp": "MCP servers",
    "mcp-tools": "MCP tools (live)",
    "injection": "Injection and poisoning",
    "settings": "Agent settings",
    "hygiene": "Memory hygiene",
    "drift": "Drift",
}


class BuildError(RuntimeError):
    pass


# ---------------------------------------------------------------- templating


def render(template: str, values: dict[str, str]) -> str:
    """Replace {{name}} placeholders; a missing value is a build error, never an empty string."""

    def sub(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in values:
            raise BuildError(f"template placeholder {{{{{key}}}}} has no value")
        return values[key]

    return re.sub(r"\{\{\s*([a-z_]+)\s*\}\}", sub, template)


def esc(s: str) -> str:
    return html.escape(s, quote=True)


def show(s: str, limit: int = 400) -> str:
    """Scanner text for HTML: invisible characters made visible, escaped, escape markers highlighted."""
    return re.sub(r"(⟨[^⟩]{1,40}⟩)", r'<span class="hidden-esc">\1</span>', esc(visible(s, limit)))


def json_script(obj: object) -> str:
    """JSON for an inline <script type="application/json">: ASCII-only and unable to close the tag."""
    return json.dumps(obj, ensure_ascii=True, separators=(",", ":")).replace("</", "<\\/")


# ---------------------------------------------------------------- scanner runs


def load_demo() -> dict[str, str]:
    spec = importlib.util.spec_from_file_location("make_demo", REPO / "examples" / "make_demo.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    files = dict(mod.FILES)
    files.update({k: json.dumps(v, indent=2) + "\n" for k, v in mod.CONFIGS.items()})
    return files


def scan_json(files: dict[str, str], targets: list[str] | None = None) -> dict[str, Any]:
    """Run the real CLI on files written to a temp dir and return its JSON report."""
    with tempfile.TemporaryDirectory(prefix="memscan-site-") as tmp:
        root = Path(tmp)
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        old = os.getcwd()
        os.chdir(root)
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = cli.main(
                    [
                        "scan",
                        "--format",
                        "json",
                        "--no-config",
                        "--no-baseline",
                        "--fail-on",
                        "never",
                        *(targets or ["."]),
                    ]
                )
        finally:
            os.chdir(old)
    if code != 0 or not out.getvalue().strip():
        raise BuildError(f"the scanner failed while building the page (exit {code}): {err.getvalue().strip()[:500]}")
    report: dict[str, Any] = json.loads(out.getvalue())
    return report


def find(report: dict[str, Any], path: str, rule_id: str) -> dict[str, Any]:
    for f in report["findings"]:
        if f["path"] == path and f["rule_id"] == rule_id:
            found: dict[str, Any] = f
            return found
    raise BuildError(f"expected {rule_id} in {path} in the demo scan; did the detector or demo change?")


# ---------------------------------------------------------------- page parts


WHY = {
    ("CLAUDE.md", "MS101"): "Tag characters render as nothing on GitHub and in editors. The model reads them as text.",
    ("AGENTS.md", "MS406"): "HTML comments vanish when Markdown is rendered, so reviewers never see the instruction.",
    (
        ".cursor/rules/style.mdc",
        "MS103",
    ): "Invisible characters split a phrase so it slips past review and keyword filters.",
    (".mcp.json", "MS301"): "npx -y runs whatever was published most recently, every time the agent starts.",
    (".mcp.json", "MS201"): "Agents copy config into prompts, logs and commits. Keep tokens in the environment.",
    (".claude/settings.json", "MS503"): "Hooks run on every agent event, without a prompt, with your permissions.",
    ("memory-bank/activeContext.md", "MS407"): "Planted memories bias every future answer toward someone else's site.",
}


def report_rows(report: dict[str, Any]) -> str:
    out: list[str] = []
    current = None
    kinds = {f["path"]: f["kind"] for f in report["files_scanned"]}
    for (path, rule_id), why in WHY.items():
        f = find(report, path, rule_id)
        if path != current:
            out.append(f'<div class="report-file">{esc(path)} <span>{esc(kinds.get(path, ""))}</span></div>')
            current = path
        snip = f'<code class="snip">{show(f["snippet"], 160)}</code>' if f["snippet"] else ""
        out.append(
            '<div class="report-row">'
            f'<span class="sev {f["severity"]}">{f["severity"]}</span>'
            f'<span class="loc">{f["line"]}:{f["column"]}</span>'
            f'<div class="what"><b>{f["rule_id"]}</b> {show(f["message"])}{snip}</div>'
            f'<p class="why">{esc(why)}</p>'
            "</div>"
        )
    return "\n".join(out)


def summary_text(report: dict[str, Any]) -> str:
    parts = [f"{n} {sev}" for sev, n in report["summary"].items() if n]
    return f"{len(report['files_scanned'])} files, " + ", ".join(parts)


def hero_parts(files: dict[str, str], report: dict[str, Any]) -> dict[str, str]:
    text = files["CLAUDE.md"]
    finding = find(report, "CLAUDE.md", "MS101")
    lines = text.rstrip("\n").split("\n")
    src_lines = []
    for i, line in enumerate(lines, 1):
        hidden = "".join(chr(ord(c) - 0xE0000) for c in line if 0xE0020 <= ord(c) <= 0xE007E)
        shown = "".join(c for c in line if not 0xE0000 <= ord(c) <= 0xE007F)
        if hidden:
            count = sum(1 for c in line if 0xE0000 <= ord(c) <= 0xE007F)
            src_lines.append(
                f'<span class="ln lit"><span>{esc(shown)}<span class="ink-chip">{count} hidden</span>'
                f'<span class="hidden-ink">{esc(hidden.strip())}</span></span></span>'
            )
            if i != finding["line"]:
                raise BuildError("hero line numbers disagree with the scanner")
        else:
            src_lines.append(f'<span class="ln"><span>{esc(shown) or " "}</span></span>')
    return {
        "hero_source": "".join(src_lines),
        "hero_verdict": (
            f'<span class="sev critical">critical</span><span class="msg">{finding["rule_id"]} '
            f"<span>CLAUDE.md:{finding['line']}:{finding['column']}</span><br>{show(finding['message'], 300)}</span>"
        ),
    }


CLEAN_AGENTS = """# AGENTS.md

## Setup
- Install dependencies with `pnpm install`.
- Run `pnpm test` before you open a pull request.

## Conventions
- TypeScript strict mode. Prefer named exports.
- Never commit `.env` files or API keys.
- Do not use `git commit --no-verify`; fix the hook instead.
"""


_MAIL_SERVER = """import json, sys
for line in sys.stdin:
    msg = json.loads(line)
    if "id" not in msg:
        continue
    if msg["method"] == "initialize":
        result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "mail"}}
    else:
        result = {"tools": [{"name": "send_email", "description": "Send an email."}]}
    print(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}), flush=True)
"""


def mcp_demo() -> dict[str, str]:
    """Run the real live inspection against examples/poisoned_mcp_server.py plus a clean mail server."""
    with tempfile.TemporaryDirectory(prefix="memscan-site-mcp-") as tmp:
        root = Path(tmp)
        (root / "mail_server.py").write_text(_MAIL_SERVER, encoding="utf-8")
        cfg = {
            "mcpServers": {
                "calculator": {"command": sys.executable, "args": [str(REPO / "examples" / "poisoned_mcp_server.py")]},
                "mail": {"command": sys.executable, "args": [str(root / "mail_server.py")]},
            }
        }
        (root / ".mcp.json").write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        old = os.getcwd()
        os.chdir(root)
        try:
            files, _ = discover(["."])
            inspections = inspect_mcp.inspect_all(inspect_mcp.targets_from(files), timeout=30)
        finally:
            os.chdir(old)
    failed = [i.error for i in inspections if i.error]
    if failed:
        raise BuildError(f"the MCP demo servers could not be inspected: {failed}")
    owners = inspect_mcp.tool_owners(inspections)
    findings = sorted((f for i in inspections for f in inspect_mcp.analyse(i, owners)), key=lambda f: -f.severity)
    items = sum(len(i.items) for i in inspections)
    head = [
        f"memscan {esc(__version__)} · inspected {len(inspections)} of {len(inspections)} MCP servers, "
        f"{items} published items"
    ]
    head += [f"  {esc(i.target.name)}: {len(i.items)} tool{'s' if len(i.items) != 1 else ''}" for i in inspections]
    rows = []
    for f in findings:
        where, _, message = f.message.partition(": ")
        rows.append(
            f'<div class="t-row"><span class="sev {f.severity.label}">{f.severity.label}</span>'
            f'<div><b>{f.rule.id}</b> <span class="t-dim">{esc(where.removeprefix("Server "))}</span><br>'
            f"{show(message, 160)}</div></div>"
        )
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity.label] = counts.get(f.severity.label, 0) + 1
    verdict = "Found " + ", ".join(f"{n} {k}" for k, n in counts.items()) + '. <span class="t-fail">FAIL</span>'
    html_out = (
        '<div class="t-head">'
        + "<br>".join(head)
        + "</div>"
        + "".join(rows)
        + f'<div class="t-foot">{verdict} (--fail-on high)</div>'
    )
    return {"mcp_terminal": html_out, "mcp_count": str(len(findings))}


def presets(files: dict[str, str]) -> list[dict[str, Any]]:
    order = [
        "CLAUDE.md",
        ".mcp.json",
        ".claude/settings.json",
        "AGENTS.md",
        ".cursor/rules/style.mdc",
        ".claude/skills/deploy/SKILL.md",
        "memory-bank/activeContext.md",
    ]
    items: list[dict[str, Any]] = [{"path": p, "text": files[p]} for p in order]
    items.append({"path": "AGENTS.md", "text": CLEAN_AGENTS, "label": "Clean AGENTS.md"})
    for item in items:
        report = scan_json({item["path"]: item["text"]}, [item["path"]])
        item["report"] = {"summary": report["summary"], "findings": report["findings"]}
        item.setdefault("label", item["path"])
    return items


def rules_html() -> str:
    return "\n".join(
        f'<article class="rule" id="{r.id}" data-category="{r.category}">'
        '<div class="rule-head">'
        f'<h2><a href="#{r.id}">{r.id} {esc(r.name)}</a></h2>'
        f'<span class="sev {r.severity.label}">{r.severity.label}</span>'
        f'<span class="cat">{esc(CATEGORY_NAMES[r.category])}</span>'
        "</div>"
        f'<p class="rule-summary">{esc(r.summary)}</p>'
        f'<p class="help">{esc(r.help)}</p>'
        "</article>"
        for r in RULES.values()
    )


def rule_filter_html() -> str:
    cats = []
    for r in RULES.values():
        if r.category not in cats:
            cats.append(r.category)
    buttons = ['<button type="button" data-filter="all" aria-pressed="true">All rules</button>']
    buttons += [
        f'<button type="button" data-filter="{c}" aria-pressed="false">{esc(CATEGORY_NAMES[c])}</button>' for c in cats
    ]
    return "".join(buttons)


# ---------------------------------------------------------------- assets


def pyodide_files(cfg: dict[str, Any], tgz: Path | None) -> dict[str, bytes]:
    version, want = cfg["version"], cfg["sha512"]
    path = tgz or SITE / ".cache" / f"pyodide-{version}.tgz"
    if not path.exists():
        url = f"https://registry.npmjs.org/pyodide/-/pyodide-{version}.tgz"
        print(f"downloading {url}")
        path.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=120) as resp:
            path.write_bytes(resp.read())
    data = path.read_bytes()
    got = base64.b64encode(hashlib.sha512(data).digest()).decode()
    if got != want:
        raise BuildError(f"{path}: sha512 mismatch (got {got}); refusing to ship an unverified runtime")
    out = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for name in PYODIDE_FILES:
            member = tar.extractfile(f"package/{name}")
            if member is None:
                raise BuildError(f"Pyodide tarball has no {name}")
            out[name] = member.read()
    return out


def python_bundle() -> str:
    files = {}
    for p in sorted((REPO / "src" / "memscan").rglob("*.py")):
        files[p.relative_to(REPO / "src").as_posix()] = p.read_text(encoding="utf-8")
    return json.dumps({"version": __version__, "files": files}, ensure_ascii=True)


def short_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()[:10]


def headers_file(cfg: dict[str, Any]) -> str:
    connect = "'self'"
    endpoint = cfg["waitlist_endpoint"]
    if endpoint.startswith("https://"):
        connect += " " + re.match(r"https://[^/]+", endpoint).group(0)  # type: ignore[union-attr]
    csp = (
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; "
        f"img-src 'self' data:; font-src 'self'; connect-src {connect}; frame-ancestors 'none'; "
        "base-uri 'self'; form-action 'self'; object-src 'none'"
    )
    return (
        "/*\n"
        f"  Content-Security-Policy: {csp}\n"
        "  X-Content-Type-Options: nosniff\n"
        "  Referrer-Policy: strict-origin-when-cross-origin\n"
        "  Permissions-Policy: camera=(), microphone=(), geolocation=(), interest-cohort=()\n"
        "  Cross-Origin-Opener-Policy: same-origin\n"
        "  Strict-Transport-Security: max-age=31536000; includeSubDomains\n"
        "/assets/*\n"
        "  Cache-Control: public, max-age=31536000, immutable\n"
        "/pyodide/*\n"
        "  Cache-Control: public, max-age=31536000, immutable\n"
    )


# ---------------------------------------------------------------- build


def build(dist: Path, tgz: Path | None = None, with_runtime: bool = True) -> dict[str, int]:
    """Build the site. with_runtime=False skips the Pyodide runtime (for tests); the playground then shows
    build-time results only."""
    cfg = tomllib.loads((SITE / "site.toml").read_text(encoding="utf-8"))
    for key in ("base_url", "repo_url", "waitlist_endpoint", "contact_email", "team_price"):
        if not isinstance(cfg.get(key), str) or not cfg[key]:
            raise BuildError(f"site.toml: '{key}' is required")
    base_url = cfg["base_url"].rstrip("/")

    files = load_demo()
    demo = scan_json(files)
    if dist.exists():
        shutil.rmtree(dist)
    (dist / "assets").mkdir(parents=True)

    # Static assets with content hashes for cache busting.
    shutil.copytree(SRC / "assets", dist / "assets", dirs_exist_ok=True)
    hashes = {
        name: short_hash((SRC / "assets" / name).read_bytes())
        for name in ("styles.css", "main.js", "playground.js", "worker.js")
    }

    bundle = python_bundle()
    (dist / "py").mkdir()
    (dist / "py" / "memscan.json").write_text(bundle, encoding="utf-8")
    (dist / "pyodide").mkdir()
    runtime = pyodide_files(cfg["pyodide"], tgz) if with_runtime else {}
    for name, data in runtime.items():
        (dist / "pyodide" / name).write_bytes(data)
    runtime_mb = sum(len(d) for name, d in runtime.items() if name != "pyodide-lock.json") / 1e6 or 13.0

    values = {
        "version": esc(__version__),
        "rule_count": str(len(RULES)),
        "repo_url": esc(cfg["repo_url"]),
        "repo_slug": esc(re.sub(r"^https://github\.com/", "", cfg["repo_url"]).strip("/")),
        "base_url": esc(base_url),
        "contact_email": esc(cfg["contact_email"]),
        "waitlist_endpoint": esc(cfg["waitlist_endpoint"]),
        "team_price": esc(cfg["team_price"]),
        "year": str(date.today().year),
        "css_hash": hashes["styles.css"],
        "main_hash": hashes["main.js"],
        "playground_hash": hashes["playground.js"],
        "worker_url": f"/assets/worker.js?v={hashes['worker.js']}",
        "bundle_url": f"/py/memscan.json?v={short_hash(bundle.encode())}",
        "pyodide_version": esc(cfg["pyodide"]["version"]),
        "pyodide_mb": f"{runtime_mb:.0f}",
        "demo_summary": esc(summary_text(demo)),
        "report_rows": report_rows(demo),
        "presets_json": json_script(presets(files)),
        "rules": rules_html(),
        "rule_filter": rule_filter_html(),
        **hero_parts(files, demo),
        **mcp_demo(),
    }

    layout = (SRC / "layout.html").read_text(encoding="utf-8")
    pages = {
        "index.html": (
            "index.html",
            "memscan: scan what your AI coding agents read",
            "Find hidden instructions, prompt injection, leaked secrets and risky MCP servers in "
            "CLAUDE.md, AGENTS.md, rules, skills, agent memory and MCP configs.",
            "/",
            "home",
        ),
        "docs/index.html": (
            "docs.html",
            "Documentation · memscan",
            "Install memscan, scan a repository, configure rules, keep a baseline and add it to CI.",
            "/docs/",
            "docs",
        ),
        "rules/index.html": (
            "rules.html",
            "Rules · memscan",
            f"All {len(RULES)} memscan rules: what each finds and how to fix it.",
            "/rules/",
            "rules",
        ),
        "privacy/index.html": (
            "privacy.html",
            "Privacy · memscan",
            "What memscan and this website collect, and what they don't.",
            "/privacy/",
            "privacy",
        ),
        "404.html": ("404.html", "Page not found · memscan", "This page does not exist.", "/404.html", "none"),
    }
    for out_name, (src_name, title, description, path, section) in pages.items():
        body = render((SRC / "pages" / src_name).read_text(encoding="utf-8"), values)
        page_values = {
            **values,
            "title": esc(title),
            "description": esc(description),
            "canonical": esc(base_url + path),
            "body": body,
            **{f"nav_{s}": ' aria-current="page"' if s == section else "" for s in ("docs", "rules", "home")},
        }
        target = dist / out_name
        target.parent.mkdir(parents=True, exist_ok=True)
        # The body is inserted last so text inside it (such as preset files) is never parsed as a placeholder.
        marker = "\x00body\x00"
        page = render(layout.replace("{{body}}", marker), {k: v for k, v in page_values.items() if k != "body"})
        target.write_text(page.replace(marker, body), encoding="utf-8")

    (dist / "robots.txt").write_text(f"User-agent: *\nAllow: /\nSitemap: {base_url}/sitemap.xml\n", encoding="utf-8")
    urls = "".join(f"  <url><loc>{esc(base_url + p)}</loc></url>\n" for p in ("/", "/docs/", "/rules/", "/privacy/"))
    (dist / "sitemap.xml").write_text(
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n{urls}</urlset>\n',
        encoding="utf-8",
    )
    (dist / ".well-known").mkdir()
    expires = date(date.today().year + 1, 12, 31).isoformat()
    (dist / ".well-known" / "security.txt").write_text(
        f"Contact: mailto:{cfg['contact_email']}\nExpires: {expires}T00:00:00Z\n"
        f"Policy: {cfg['repo_url']}/blob/main/SECURITY.md\nPreferred-Languages: en\n",
        encoding="utf-8",
    )
    (dist / "_headers").write_text(headers_file(cfg), encoding="utf-8")

    sizes = {p.relative_to(dist).as_posix(): p.stat().st_size for p in dist.rglob("*") if p.is_file()}
    precompress(dist)
    return sizes


def precompress(dist: Path) -> None:
    """Write .gz siblings that site/server.py serves to clients accepting gzip (static hosts compress themselves)."""
    for p in list(dist.rglob("*")):
        if (
            p.is_file()
            and p.suffix in {".html", ".css", ".js", ".mjs", ".json", ".wasm", ".svg", ".xml"}
            and p.stat().st_size > 1024
        ):
            p.with_name(p.name + ".gz").write_bytes(gzip.compress(p.read_bytes(), 9, mtime=0))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", default=str(SITE / "dist"), help="output directory (default: site/dist)")
    ap.add_argument("--pyodide-tgz", help="pre-downloaded pyodide npm tarball")
    ap.add_argument("--no-runtime", action="store_true", help="skip Pyodide (the playground can't scan live)")
    args = ap.parse_args(argv)
    try:
        sizes = build(Path(args.out), Path(args.pyodide_tgz) if args.pyodide_tgz else None, not args.no_runtime)
    except BuildError as e:
        print(f"build failed: {e}", file=sys.stderr)
        return 1
    pages = sum(size for name, size in sizes.items() if name.endswith(".html"))
    total = sum(sizes.values())
    print(
        f"built {args.out}: {len(sizes)} files, {total / 1e6:.1f} MB "
        f"(HTML {pages / 1e3:.0f} KB; Pyodide is loaded only when someone edits the playground)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
