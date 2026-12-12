"""The memscan mark is drawn in several places. `team/tools/sync_brand_mark.py` holds the drawing and writes
it into each of them; none may drift, and nothing may repaint it."""

import contextlib
import importlib.util
import io
import re
import unittest
import xml.dom.minidom
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "team" / "tools" / "sync_brand_mark.py"


@unittest.skipUnless(TOOL.is_file() and (ROOT / "site" / "src").is_dir(), "needs the Team and site sources")
class BrandMarkTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("sync_brand_mark", TOOL)
        cls.tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.tool)

    def test_every_copy_of_the_mark_is_the_same_drawing(self):
        for name in (*self.tool.SVG_FILES, *self.tool.HTML_FILES):
            path = ROOT / name
            with self.subTest(file=name):
                text = path.read_text(encoding="utf-8")
                self.assertEqual(
                    text,
                    self.tool.wanted(path),
                    "edited by hand, or the drawing changed: run 'python3 team/tools/sync_brand_mark.py'",
                )
                self.assertIn(self.tool.OUTLINE, text)
                self.assertIn(self.tool.BRACKETS, text)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.tool.main(["--check"]), 0)

    def test_two_copies_in_one_page_do_not_share_ids(self):
        # Gradients are found by id. Two copies with the same ids in one document would be invalid, and one
        # copy removed from the page would take the other's colours with it.
        for name in self.tool.HTML_FILES:
            ids = re.findall(r'\bid="([^"]+)"', (ROOT / name).read_text(encoding="utf-8"))
            repeated = sorted({i for i in ids if ids.count(i) > 1})
            self.assertEqual(repeated, [], name)
        for name in self.tool.SVG_FILES:
            xml.dom.minidom.parseString((ROOT / name).read_text(encoding="utf-8"))

    def test_the_icon_filled_to_its_corners_has_no_rim_and_no_outline(self):
        bleed, round_ = self.tool.inside("a", bleed=True), self.tool.inside("a")
        self.assertNotIn(self.tool.OUTLINE, bleed, "a phone rounds this one itself")
        self.assertIn('<rect width="32" height="32"/>', bleed)
        self.assertEqual(round_.count(self.tool.OUTLINE), 2, "the shape, and the hairline round it")

    def test_no_stylesheet_repaints_the_mark(self):
        # A rule that fills every <rect> in the brand once turned the mark into a flat square on dark pages.
        site = (ROOT / "site" / "src" / "assets" / "styles.css").read_text(encoding="utf-8")
        team = (ROOT / "team" / "memscan_team" / "assets" / "app.css").read_text(encoding="utf-8")
        for css, where in ((site, "site"), (team, "Team app")):
            for selector in re.findall(r"([^{}]+)\{[^{}]*\bfill\s*:[^{}]*\}", css):
                self.assertNotRegex(selector, r"\.(brand|mark|boot-mark)\b[^,{]*\b(rect|path|circle)\b", where)


if __name__ == "__main__":
    unittest.main()
