"""Keep every copy of the memscan mark the same drawing.

The mark is drawn in several places: the website's header, footer and favicon, the page its icons and its
social image are rendered from, and the favicon and sprite of the Team app and the console. This file is the
drawing; it writes it into each of them.

    python3 team/tools/sync_brand_mark.py           # rewrite every copy
    python3 team/tools/sync_brand_mark.py --check   # exit 1 if a copy is out of step (tests/test_brand_mark.py)

In HTML a copy is whatever sits inside an <svg> carrying data-mark="name", or inside <symbol id="i-mark">;
only the inside is rewritten, so each place keeps its own size and attributes. The PNG and ICO icons are
rendered from site/src/og/icon.html (the commands are in that file) and committed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

# A superellipse (|x|^5 + |y|^5 = 1) filling the 32-unit box: the continuous curve app icons use, which a
# rectangle with rounded corners only approximates. Two cubic curves a quadrant; off by under 0.01 units.
OUTLINE = (
    "M32 16C32 23.7 32.18 27.67 29.93 29.93C27.67 32.18 23.7 32 16 32C8.3 32 4.33 32.18 2.07 29.93"
    "C-.18 27.67 0 23.7 0 16C0 8.3-.18 4.33 2.07 2.07C4.33-.18 8.3 0 16 0C23.7 0 27.67-.18 29.93 2.07"
    "C32.18 4.33 32 8.3 32 16Z"
)
# Two brackets around one point: the text an agent is told, and the single thing in it being looked at.
BRACKETS = "M12.4 9.1 8 16l4.4 6.9M19.6 9.1 24 16l-4.4 6.9"

SVG_FILES = (
    "site/src/assets/favicon.svg",
    "team/memscan_team/assets/favicon.svg",
    "src/memscan/memory/console_assets/favicon.svg",
)
HTML_FILES = (
    "site/src/layout.html",
    "site/src/og/og.html",
    "site/src/og/icon.html",
    "team/memscan_team/assets/index.html",
    "src/memscan/memory/console_assets/index.html",
)
_EMBEDDED = re.compile(r'(<svg\b[^>]*\bdata-mark="([a-z]+)"[^>]*>)(.*?)(</svg>)', re.S)
_SYMBOL = re.compile(r'(<symbol id="i-mark"[^>]*>)(.*?)(</symbol>)', re.S)


def inside(uid: str, bleed: bool = False) -> str:
    """The drawing itself, for a 32-unit box. `uid` keeps its gradients apart from another copy's in the
    same document. `bleed` fills the box to its corners with no rim, for icons a phone rounds itself."""
    stop = '<stop offset="{}" stop-color="{}"{}/>'.format

    def faded(offset: str, colour: str, opacity: str) -> str:
        return stop(offset, colour, f' stop-opacity="{opacity}"')

    shape = '<rect width="32" height="32"/>' if bleed else f'<path d="{OUTLINE}"/>'
    rim = "" if bleed else f'<path d="{OUTLINE}" fill="none" stroke="url(#{uid}-rim)"/>'
    return (
        "<defs>"
        f'<linearGradient id="{uid}-ink" x1="0" y1="0" x2="0" y2="1">'
        f"{stop('0', '#232967', '')}{stop('1', '#0a0c24', '')}</linearGradient>"
        f'<radialGradient id="{uid}-glow" cx="16" cy="16.4" r="12.5" gradientUnits="userSpaceOnUse">'
        f"{faded('0', '#7654ff', '.66')}{faded('.5', '#7654ff', '.24')}{faded('1', '#7654ff', '0')}</radialGradient>"
        f'<linearGradient id="{uid}-rim" x1="0" y1="0" x2="0" y2="1">'
        f"{faded('0', '#fff', '.3')}{faded('.3', '#fff', '.09')}{faded('1', '#fff', '.04')}</linearGradient>"
        f'<linearGradient id="{uid}-line" x1="0" y1="0" x2="0" y2="1">'
        f"{stop('0', '#fff', '')}{stop('1', '#dcdfff', '')}</linearGradient>"
        f'<linearGradient id="{uid}-point" x1="0" y1="0" x2="0" y2="1">'
        f"{stop('0', '#d6c9ff', '')}{stop('1', '#7d59ff', '')}</linearGradient>"
        f'<clipPath id="{uid}-shape">{shape}</clipPath>'
        "</defs>"
        f'<g clip-path="url(#{uid}-shape)" stroke="none">'
        f'<rect width="32" height="32" fill="url(#{uid}-ink)"/><rect width="32" height="32" fill="url(#{uid}-glow)"/>'
        f"{rim}</g>"
        f'<path d="{BRACKETS}" fill="none" stroke="url(#{uid}-line)" stroke-width="2.45" stroke-linecap="round" '
        'stroke-linejoin="round"/>'
        f'<circle cx="16" cy="16" r="3" fill="url(#{uid}-point)" stroke="none"/>'
    )


def standalone() -> str:
    return f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">{inside("m")}</svg>\n'


def wanted(path: Path) -> str:
    """What `path` holds once its copies of the mark are the current drawing."""
    if path.suffix == ".svg":
        return standalone()
    text = path.read_text(encoding="utf-8")
    text = _EMBEDDED.sub(lambda m: m[1] + inside("mark-" + m[2], bleed=m[2] == "touch") + m[4], text)
    return _SYMBOL.sub(lambda m: m[1] + inside("mark") + m[3], text)


def main(argv: list[str]) -> int:
    check, stale = "--check" in argv, []
    for name in (*SVG_FILES, *HTML_FILES):
        path = ROOT / name
        text = wanted(path)
        if path.suffix == ".html" and "url(#mark" not in text:
            print(f'{name}: no copy of the mark found (an <svg data-mark=...> or <symbol id="i-mark">)')
            return 1
        if not path.exists() or path.read_text(encoding="utf-8") != text:
            stale.append(name)
            if not check:
                path.write_text(text, encoding="utf-8")
    if check and stale:
        print("out of step with team/tools/sync_brand_mark.py: " + ", ".join(stale))
        return 1
    print("every copy of the mark is in step" if not stale else "rewrote " + ", ".join(stale))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
