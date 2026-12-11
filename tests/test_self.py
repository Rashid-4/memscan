"""memscan's own repository must pass its own hidden-text and secret checks."""

import unittest
from pathlib import Path

import helpers  # noqa: F401  (puts src/ on sys.path)
from memscan.detectors import credentials, hidden
from memscan.models import AgentFile

ROOT = Path(__file__).resolve().parents[1]


class SelfScanTests(unittest.TestCase):
    def test_no_hidden_characters_or_secrets_in_this_repository(self):
        paths = [
            p
            for pattern in (
                "src/**/*.py",
                "tests/*.py",
                "examples/*.py",
                "team/**/*.py",
                "team/memscan_team/assets/*.js",
                "team/memscan_team/assets/*.css",
                "team/memscan_team/assets/*.html",
                "team/*.md",
                "team/*.toml",
                "docs/*.md",
                "*.md",
                "*.yml",
                "*.toml",
                ".github/**/*.yml",
                ".pre-commit-hooks.yaml",
            )
            for p in ROOT.glob(pattern)
        ]
        self.assertGreater(len(paths), 20)
        for path in paths:
            f = AgentFile(path, path.relative_to(ROOT).as_posix(), "instructions", path.read_text(encoding="utf-8"))
            with self.subTest(path=f.display):
                found = hidden.scan(f) + credentials.scan(f)
                self.assertEqual([(x.rule.id, x.line, x.message) for x in found], [])


if __name__ == "__main__":
    unittest.main()
