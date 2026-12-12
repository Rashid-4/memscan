"""What the README and the docs tell people to copy must work as printed."""

import re
import tomllib
import unittest
from pathlib import Path

from helpers import SRC, TempRepo, run_cli
from memscan import __version__, cli, config

REPO = Path(SRC).parent
README = (REPO / "README.md").read_text(encoding="utf-8")
DOCS_PAGE = REPO / "site" / "src" / "pages" / "docs.html"


def fenced(text: str, language: str) -> list[str]:
    """The fenced code blocks of one language ('' for a bare fence) in a Markdown text."""
    blocks: list[str] = []
    inside: str | None = None
    lines: list[str] = []
    for line in text.splitlines():
        if line.startswith("```"):
            if inside is None:
                inside, lines = line[3:].strip(), []
            else:
                if inside == language:
                    blocks.append("\n".join(lines) + "\n")
                inside = None
        elif inside is not None:
            lines.append(line)
    return blocks


class ReadmeTests(unittest.TestCase):
    def test_pinned_versions_are_the_current_release(self):
        # A copied pin must name a tag that exists: the release tag is always v<version>.
        pins = re.findall(r"rev: (v[0-9][^\s]*)", README) + re.findall(r"uses: [\w-]+/memscan@(v[0-9][^\s]*)", README)
        self.assertGreaterEqual(len(pins), 2)
        self.assertEqual(set(pins), {f"v{__version__}"})
        self.assertIn(f"memscan {__version__}", README)

    def test_the_sample_config_loads_and_a_scan_with_it_runs(self):
        samples = [block for block in fenced(README, "toml") if "fail-on" in block]
        self.assertEqual(len(samples), 1)
        tomllib.loads(samples[0])
        with TempRepo({"CLAUDE.md": "# Project\n", ".memscan.toml": samples[0]}):
            code, out, err = run_cli([])
            self.assertEqual(code, 0, out + err)

    def test_every_command_in_a_code_block_exists(self):
        commands = set(cli.build_parser()._subparsers._group_actions[0].choices)
        named = set()
        for block in fenced(README, "bash") + fenced(README, ""):
            for line in block.splitlines():
                m = re.match(r"(?:\$ )?memscan ([a-z][a-z-]+)(?:\s|$)", line.strip())
                if m:
                    named.add(m.group(1))
        self.assertGreater(len(named), 12)
        self.assertEqual(named - commands, set())

    def test_action_inputs_in_the_example_exist(self):
        action = (REPO / "action.yml").read_text(encoding="utf-8")
        inputs = set(re.findall(r"(?m)^  ([a-z][a-z-]+):\n    description:", action.split("\noutputs:")[0]))
        example = next(block for block in fenced(README, "yaml") if "uses: " in block and "memscan@" in block)
        used = set(re.findall(r"(?m)^\s+(?:# )?([a-z][a-z-]+): ", example.split("with:", 2)[-1]))
        self.assertTrue(used)
        self.assertEqual(used - inputs, set())
        self.assertIn("config-ref", inputs)


@unittest.skipUnless(DOCS_PAGE.is_file(), "the website's sources are not in this tree")
class DocsPageTests(unittest.TestCase):
    def test_the_sample_config_loads_and_a_scan_with_it_runs(self):
        page = DOCS_PAGE.read_text(encoding="utf-8")
        sample = next(block for block in re.findall(r"<pre>(.*?)</pre>", page, re.S) if block.startswith("fail-on"))
        text = sample.replace("&quot;", '"').replace("&amp;", "&").replace("&lt;", "<").replace("&gt;", ">")
        self.assertIsInstance(config.from_dict(tomllib.loads(text), "the docs sample"), config.Config)
        with TempRepo({"CLAUDE.md": "# Project\n", ".memscan.toml": text}):
            code, out, err = run_cli([])
            self.assertEqual(code, 0, out + err)
