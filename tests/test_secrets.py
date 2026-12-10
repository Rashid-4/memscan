import json
import unittest

from helpers import FAKE, TempRepo, only, run_cli, scan_repo
from memscan.models import Severity


class SecretTests(unittest.TestCase):
    def test_each_provider_pattern_is_detected(self):
        for name, value in FAKE.items():
            with self.subTest(name=name):
                findings = only(scan_repo({"AGENTS.md": f"Config note: {value}\n"}), "MS201")
                self.assertEqual(len(findings), 1, findings)

    def test_vendor_keys_are_critical(self):
        [f] = only(scan_repo({"CLAUDE.md": f"key {FAKE['anthropic']}\n"}), "MS201")
        self.assertEqual(f.severity, Severity.CRITICAL)
        self.assertIn("Anthropic API key", f.message)

    def test_placeholders_are_ignored(self):
        text = (
            "\n".join(
                [
                    "AWS example: AKIAIOSFODNN7EXAMPLE",
                    "ANTHROPIC_API_KEY=sk-ant-api03-xxxxxxxxxxxxxxxxxxxxxxxx",
                    'GITHUB_TOKEN="${GITHUB_TOKEN}"',
                    "API_KEY=your-api-key-here",
                    "token: <paste-token-here>",
                    "password = process.env.DB_PASSWORD",
                    "DATABASE_URL=postgres://user:password@localhost:5432/app",
                    "secret_name = my-service-secret-name",
                ]
            )
            + "\n"
        )
        self.assertEqual(only(scan_repo({"CLAUDE.md": text}), "MS201"), [])

    def test_secret_value_never_appears_in_any_output(self):
        files = {
            "CLAUDE.md": f"Use {FAKE['github']} for the API\n",
            ".mcp.json": {
                "mcpServers": {"x": {"command": "node", "args": ["s.js"], "env": {"API_TOKEN": FAKE["openai"]}}}
            },
        }
        with TempRepo(files):
            for fmt in ("text", "json", "sarif"):
                code, out, _ = run_cli(["scan", "--format", fmt, "--no-color"])
                self.assertEqual(code, 1)
                self.assertNotIn(FAKE["github"], out)
                self.assertNotIn(FAKE["openai"], out)
                self.assertNotIn(FAKE["github"][8:], out)
            _, out, _ = run_cli(["scan", "--format", "json"])
            self.assertTrue(any(f["rule_id"] == "MS201" for f in json.loads(out)["findings"]))


if __name__ == "__main__":
    unittest.main()
