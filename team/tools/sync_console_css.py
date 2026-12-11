"""Keep the console's stylesheet in step with the Team app's.

The two apps are one family and share most of their CSS. The Team app's `app.css` is the source: this writes
the console's `app.css` from its shared sections, leaving out the rules the console has no use for, and adds
the console's own rules from `console_own.css` next to this file.

    python3 team/tools/sync_console_css.py           # rewrite the console's app.css
    python3 team/tools/sync_console_css.py --check   # exit 1 if it is out of step (tests/test_app_styles.py)
    python3 team/tools/sync_console_css.py -v        # also list what was left out

Change a shared rule in `team/memscan_team/assets/app.css`, a console-only rule in `console_own.css`, then
run this. Never edit the console's `app.css` by hand.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TEAM = ROOT / "team" / "memscan_team" / "assets"
CONSOLE = ROOT / "src" / "memscan" / "memory" / "console_assets"
OWN = Path(__file__).with_name("console_own.css")
SHARED_END = "/* ---------- 10. Team"
NARROW = "/* ---------- 13. Narrow windows"

# Every class the console's script and page put on an element.
_CONSOLE_CLASSES = (
    "sprite icon mark boot boot-mark",
    "rail brand brand-text brand-name brand-place nav nav-pill label count waiting tick rail-foot rail-note",
    "user user-text user-name user-role main toast sync warn act",
    "button large secondary danger solid icon-button input field select search",
    "tag ok alarm caution uv solid code status none flag quiet error",
    "split picked queue queue-head queue-title queue-note queue-body queue-empty group row settled row-mark",
    "row-title row-meta clip end mono",
    "sheet-pane sheet-bar back crumbs sep id grow pager sheet-scroll sheet-body sheet-kind told long notices notice",
    "facts span wide finding snippet quote clear decide swap keys hint form-body cmd empty",
    "page page-head panel note section-title lines",
    "agent-head budget over meter files file-meta verdict tallies some log what who",
)
CONSOLE_CLASSES = {word for line in _CONSOLE_CLASSES for word in line.split()}

HEADER = """/* memscan console. The same paper and ink as memscan Team and the site. Violet marks what no agent has been
   told yet.

   Three surfaces: paper is the app, a sheet is what you read or fill in, ink is the terminal.
   Hairlines separate; a shadow only lifts what floats over the page (a toast).
   One sans for everything that is read. The mono is for what could be pasted into a terminal.
   Everything sits on a 4 px grid. Controls are 32 px tall, 36 px where a decision is taken.

   The numbered sections up to "Motion", and the shared part of "Narrow windows", are memscan Team's app.css
   to the letter, less the rules this app has no use for (which is why a number is missing). Change them
   there first. */
"""


def blocks(css: str):
    """Top-level pieces of a stylesheet: ('comment'|'rule'|'at', text, prelude, body)."""
    i, n = 0, len(css)
    while i < n:
        if css[i].isspace():
            i += 1
            continue
        if css.startswith("/*", i):
            j = css.index("*/", i) + 2
            yield ("comment", css[i:j], "", "")
            i = j
            continue
        j = css.index("{", i)
        depth, k = 1, j + 1
        while depth:
            if css[k] == "{":
                depth += 1
            elif css[k] == "}":
                depth -= 1
            k += 1
        prelude = css[i:j].strip()
        yield ("at" if prelude.startswith("@") else "rule", css[i:k], prelude, css[j + 1 : k - 1])
        i = k


def classes(selector: str) -> set[str]:
    return set(re.findall(r"\.(-?[a-zA-Z_][\w-]*)", selector))


def used_in(script: str, page: str) -> set[str]:
    words: set[str] = set()
    for m in re.finditer(r'"((?:[^"\\\n]|\\.)*)"|`((?:[^`\\]|\\.)*)`', script):
        words.update(re.findall(r"[a-zA-Z_][\w-]*", m.group(1) or m.group(2) or ""))
    for m in re.finditer(r'class="([^"]*)"', page):
        words.update(m.group(1).split())
    return words


def purge(css: str, used: set[str], dropped: list[str], indent: str = "") -> str:
    out: list[str] = []
    pending: list[str] = []  # comments waiting to see whether the rule after them stays
    for kind, text, prelude, body in blocks(css):
        if kind == "comment":
            if text.startswith("/* ----------"):
                out.extend(pending)
                pending = []
                out.append(text)
            else:
                pending.append(text)
            continue
        if kind == "at":
            if prelude.startswith("@media"):
                inner = purge(body, used, dropped, "  ")
                if not inner.strip():
                    pending = []
                    continue
                out.append("\n".join([*pending, f"{prelude} {{\n{inner}\n}}"]))
            else:
                out.append("\n".join([*pending, text]))
            pending = []
            continue
        selectors = [s.strip() for s in prelude.split(",")]
        kept = [s for s in selectors if classes(s) <= used]
        if not kept:
            dropped.append(prelude.replace("\n", " "))
            pending = []
            continue
        out.append(("\n" + indent).join([*pending, (",\n" + indent).join(kept) + " {" + body + "}"]))
        pending = []
    return ("\n\n").join((indent + piece if indent and not piece.startswith(indent) else piece) for piece in out)


def build() -> tuple[str, dict[str, list[str]]]:
    """(the console's stylesheet, notes about what was found on the way)."""
    team_css = (TEAM / "app.css").read_text(encoding="utf-8")
    head, rest = team_css.split(SHARED_END, 1)
    _team_own, narrow = rest.split(NARROW, 1)
    narrow = NARROW + narrow

    notes: dict[str, list[str]] = {"unused in Team": [], "left out": []}
    team_used = used_in(
        (TEAM / "app.js").read_text(encoding="utf-8"), (TEAM / "index.html").read_text(encoding="utf-8")
    )
    purge(team_css, team_used, notes["unused in Team"])
    console_used = used_in(
        (CONSOLE / "app.js").read_text(encoding="utf-8"), (CONSOLE / "index.html").read_text(encoding="utf-8")
    )
    notes["listed but not in the console"] = sorted(w for w in CONSOLE_CLASSES if w not in console_used)

    own_main, own_narrow = OWN.read_text(encoding="utf-8").split("/* ---------- Narrow", 1)
    _intro, body = head.split("/* ---------- 1. Tokens", 1)
    shared = purge("/* ---------- 1. Tokens" + body, CONSOLE_CLASSES, notes["left out"])
    shared_narrow = purge(narrow, CONSOLE_CLASSES, notes["left out"])
    parts = [HEADER, shared, "", own_main.strip(), "", shared_narrow, "", "/* ---------- Narrow" + own_narrow.rstrip()]
    result = "\n".join(parts) + "\n"
    result = re.sub(r"\n{3,}", "\n\n", result)
    # A section none of whose rules this app uses loses its heading too.
    result = re.sub(r"/\* -{10} [^*]*-{10} \*/\n\n(?=/\* -{10} )", "", result)
    return result, notes


def in_step() -> bool:
    return (CONSOLE / "app.css").read_text(encoding="utf-8") == build()[0]


def main(argv: list[str]) -> int:
    result, notes = build()
    print("Team rules nothing in the Team app uses:", notes["unused in Team"] or "none")
    print("Listed for the console but not in its script:", notes["listed but not in the console"] or "none")
    print("Left out of the console:", len(notes["left out"]), "rules")
    target = CONSOLE / "app.css"
    if "--check" in argv:
        same = target.read_text(encoding="utf-8") == result
        print("the console's app.css is", "in step" if same else "OUT OF STEP: run this tool without --check")
        return 0 if same else 1
    target.write_text(result, encoding="utf-8")
    print("wrote", target, len(result.splitlines()), "lines")
    if "-v" in argv:
        for line in notes["left out"]:
            print("   -", line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
