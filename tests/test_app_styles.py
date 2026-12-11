"""The console and the Team app are one family: the console's stylesheet is written from the Team app's by
`team/tools/sync_console_css.py`, and must not drift from it."""

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "team" / "tools" / "sync_console_css.py"


@unittest.skipUnless(TOOL.is_file(), "needs the Team sources")
class AppStyleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("sync_console_css", TOOL)
        cls.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.tool)

    def test_the_console_stylesheet_is_in_step_with_the_team_app(self):
        self.assertTrue(
            self.tool.in_step(),
            "the console's app.css was edited by hand, or the Team app's changed: "
            "run 'python3 team/tools/sync_console_css.py'",
        )

    def test_neither_app_ships_rules_it_does_not_use(self):
        _, notes = self.tool.build()
        self.assertEqual(notes["unused in Team"], [])
        self.assertEqual(notes["listed but not in the console"], [])


if __name__ == "__main__":
    unittest.main()
