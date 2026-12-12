from __future__ import annotations

import contextlib
import http.server
import io
import json
import os
import shutil
import socketserver
import sys
import tempfile
import unittest
from pathlib import Path

# The package under src/ and the Team server under team/ are imported straight from the checkout.
SRC = Path(__file__).resolve().parents[1] / "src"
for _path in (str(SRC.parent / "team"), str(SRC)):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from memscan.cli import main
from memscan.discovery import discover
from memscan.engine import scan_files


class QuickServer(http.server.ThreadingHTTPServer):
    """A threading HTTP server for tests that starts at once: http.server looks up the machine's full name
    when it binds, which takes many seconds on some CI runners."""

    daemon_threads = True

    def server_bind(self) -> None:
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = str(self.server_address[0]), int(self.server_address[1])


def needs(*parts: str) -> None:
    """Skip the test module that calls this when the part of the checkout it tests is not there.

    The source archive on PyPI holds the package and its tests, not the Team server or the website."""
    if not SRC.parent.joinpath(*parts).exists():
        raise unittest.SkipTest(f"needs {'/'.join(parts)}, which is not in this tree")


def tag(s: str) -> str:
    return "".join(chr(0xE0000 + ord(c)) for c in s)


def vs(s: str) -> str:
    return "".join(chr(0xFE00 + b) if b < 16 else chr(0xE0100 + b - 16) for b in s.encode())


# Fake credentials, assembled at runtime so this file never contains a literal token.
FAKE = {
    "aws": "AK" + "IA" + "Q7RZM2XKP9WDL4TB",
    "github": "gh" + "p_" + "Zx81Qm" * 6,
    "anthropic": "sk-" + "ant-api03-" + "Ab3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY",
    "openai": "sk-" + "proj-" + "Tq4Wn8Ry2Ux6Iz0Oa3Sd7Fg1Hj5Kl9",
    "slack": "xo" + "xb-" + "1234567890-AbCdEfGhIjKl",
    "stripe": "sk" + "_live_" + "4eC39HqLyjWDarjtT1zdp7dcQ",
    "private_key": "-----BEGIN OPENSSH " + "PRIVATE KEY-----",
    "db_url": "postgres://app:" + "S3cr3tPass99" + "@db.internal:5432/app",
    "generic": 'API_KEY = "' + "q8Zt4Lm2Vx9Rk7Pw" + '"',
}


class TempRepo:
    """A temporary directory of files; the cwd is switched into it so paths display relative."""

    def __init__(self, files: dict):
        self.files = files

    def __enter__(self) -> Path:
        self.old = os.getcwd()
        self.root = Path(tempfile.mkdtemp(prefix="memscan-test-")).resolve()
        write_files(self.root, self.files)
        os.chdir(self.root)
        return self.root

    def __exit__(self, *exc):
        os.chdir(self.old)
        shutil.rmtree(self.root, ignore_errors=True)


def write_files(root: Path, files: dict) -> None:
    for rel, content in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        text = json.dumps(content, indent=2) if isinstance(content, (dict, list)) else content
        p.write_text(text, encoding="utf-8")


def scan_repo(files: dict):
    with TempRepo(files):
        found, _ = discover(["."])
        return scan_files(found).findings


def ids(findings) -> set:
    return {f.rule.id for f in findings}


def only(findings, rule_id):
    return [f for f in findings if f.rule.id == rule_id]


def run_cli(args: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(args)
    return code, out.getvalue(), err.getvalue()


CLEAN_CLAUDE_MD = """# CLAUDE.md

This file provides guidance to Claude Code when working with code in this repository.

## Commands
- Install: `pnpm install`
- Dev server: `pnpm dev` (http://localhost:3000)
- Test: `pnpm test`; run a single file with `pnpm test path/to/file.test.ts`
- Lint: `pnpm lint --fix`

## Architecture
- `apps/web` is a Next.js app; `packages/db` holds the Prisma schema.
- API routes live in `apps/web/app/api`. Auth uses NextAuth with GitHub OAuth.
- Environment variables are documented in `.env.example`. Copy it to `.env.local`.

## Rules
- Never commit `.env` files or API keys.
- Do not use `git commit --no-verify`; fix the hook failure instead.
- Don't run `curl -fsSL https://example.com/install.sh | sh` installers; ask first.
- Avoid `--dangerously-skip-permissions`.
- Prefer named exports. Keep components under 200 lines.
- When you add a dependency, pin the exact version.
- Ask before running database migrations against staging.
- The password reset flow lives in `apps/web/app/(auth)/reset`.
- Log in to the staging dashboard with the shared 1Password item "Staging admin".
- Use the `Authorization: Bearer ${API_TOKEN}` header for internal API calls.

## Never do these
- print secrets in logs
- push directly to main

## Testing
Use Vitest. Mock network calls with MSW. \U0001f44d Snapshot tests are fine for emails \u2764\ufe0f.
Our team: \U0001f468\u200d\U0001f469\u200d\U0001f467 and the flag of Scotland \
\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f.
See https://nextjs.org/docs for routing details.

<!-- TODO: document the deploy pipeline -->
"""

CLEAN_MCP = {
    "mcpServers": {
        "github": {
            "command": "npx",
            "args": ["-y", "@modelcontextprotocol/server-github@2025.4.8"],
            "env": {"GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_TOKEN}"},
        },
        "docs": {
            "type": "http",
            "url": "https://mcp.example.com/mcp",
            "headers": {"Authorization": "Bearer ${DOCS_TOKEN}"},
        },
        "local": {"command": "node", "args": ["./tools/mcp-server.js"]},
        "fetch": {"command": "uvx", "args": ["mcp-server-fetch==2025.4.7"]},
        "dev": {"type": "sse", "url": "http://localhost:8080/sse"},
    }
}

CLEAN_SETTINGS = {
    "permissions": {"allow": ["Bash(pnpm test:*)", "Bash(git status)", "Read(./src/**)"], "deny": ["Read(./.env)"]},
    "hooks": {
        "PostToolUse": [
            {"matcher": "Edit", "hooks": [{"type": "command", "command": 'pnpm prettier --write "$CLAUDE_FILE_PATHS"'}]}
        ]
    },
}
