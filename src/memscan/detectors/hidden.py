"""MS101-MS104, MS106: text a human reviewer can't see but a model reads."""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from typing import Any

from ..catalog import RULES
from ..models import AgentFile, Finding, Severity
from ..textutil import is_invisible, line_index, snippet, visible
from . import injection

S = Severity

_CANDIDATES = re.compile(
    "["
    "\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\x7f-\\x9f"
    "\\u00ad\\u034f\\u061c\\u115f\\u1160\\u180e\\u200b-\\u200f\\u202a-\\u202e\\u2028\\u2029"
    "\\u2060-\\u2064\\u2066-\\u206f\\u3164\\ufe00-\\ufe0f\\ufeff\\uffa0\\ufff9-\\ufffb"
    "\\U000e0000-\\U000e007f\\U000e0100-\\U000e01ef"
    "]+"
)
_BIDI = frozenset([0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069, 0x061C])
_URL_HOST = re.compile(r"https?://([^/\s)\]>\"'`]{1,300})", re.I)
MAX_FINDINGS_PER_CLASS = 200
MAX_REVEAL_LINE = 4000  # how much of a line with control bytes is re-read with them removed
_RTL = re.compile("[\\u0590-\\u08ff\\ufb1d-\\ufdff\\ufe70-\\ufefc]")


def _cls(ch: str) -> str:
    cp = ord(ch)
    if 0xE0000 <= cp <= 0xE007F:
        return "tag"
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return "vs"
    if cp in _BIDI:
        return "bidi"
    if cp < 0x20 or 0x7F <= cp <= 0x9F:
        return "ctrl"
    return "zw"


def _segments(run: str, offset: int) -> Iterator[tuple[int, str, str]]:
    start = 0
    for i in range(1, len(run) + 1):
        if i == len(run) or _cls(run[i]) != _cls(run[start]):
            yield offset + start, run[start:i], _cls(run[start])
            start = i


def _emojiish(ch: str) -> bool:
    if not ch:
        return False
    cp = ord(ch)
    return cp >= 0x1F000 or 0x2190 <= cp <= 0x2BFF or unicodedata.category(ch) in ("So", "Sk")


def _base_before(text: str, idx: int) -> str:
    """Character before idx, skipping variation selectors and skin-tone modifiers."""
    j = idx - 1
    while j >= 0 and (_cls(text[j]) == "vs" or 0x1F3FB <= ord(text[j]) <= 0x1F3FF):
        j -= 1
    return text[j] if j >= 0 else ""


def _benign_zw(text: str, start: int, seg: str) -> bool:
    if len(seg) != 1:
        return False
    cp = ord(seg)
    prev = _base_before(text, start)
    nxt = text[start + 1] if start + 1 < len(text) else ""
    if cp == 0xFEFF and start == 0:
        return True  # byte-order mark
    if cp == 0x200D and _emojiish(prev) and _emojiish(nxt):
        return True  # emoji ZWJ sequence
    if cp in (0x200C, 0x200D) and prev.isalpha() and nxt.isalpha() and (ord(prev) > 0x36F or ord(nxt) > 0x36F):
        return True  # joiners used by Persian, Indic and other scripts
    return cp in (0x200E, 0x200F) and bool(_RTL.search(prev + nxt))


def _is_flag_tag_sequence(text: str, start: int, seg: str) -> bool:
    # Subdivision flags (England, Scotland, Wales) are U+1F3F4 + lowercase tag letters + U+E007F.
    if start == 0 or text[start - 1] != "\U0001f3f4" or not seg.endswith("\U000e007f") or len(seg) > 8:
        return False
    return all(0xE0061 <= ord(c) <= 0xE007A or 0xE0030 <= ord(c) <= 0xE0039 for c in seg[:-1])


REMOVAL_NAMES = {
    "tag": ("tag character", "tag characters"),
    "vs": ("variation selector", "variation selectors"),
    "bidi": ("bidi control", "bidi controls"),
    "ctrl": ("control character", "control characters"),
    "zw": ("invisible character", "invisible characters"),
}


def removals(text: str) -> list[tuple[int, int, str]]:
    """(start, end, class) spans that `memscan fix` deletes. The same decisions as scan(): flag emoji, single
    emoji variation selectors, ZWJ emoji sequences, joiners in non-Latin scripts and marks in right-to-left text
    are kept, because removing them would change how legitimate text renders."""
    out: list[tuple[int, int, str]] = []
    for m in _CANDIDATES.finditer(text):
        for start, seg, cls in _segments(m.group(0), m.start()):
            end = start + len(seg)
            if cls == "tag":
                if not _is_flag_tag_sequence(text, start, seg):
                    out.append((start, end, cls))
            elif cls == "vs":
                if len(seg) >= 2:
                    # Keep one presentation selector after an emoji; delete the payload that follows it.
                    keep = 1 if seg[0] in "\ufe0e\ufe0f" and _emojiish(_base_before(text, start)) else 0
                    out.append((start + keep, end, cls))
            elif cls == "bidi":
                line_start = text.rfind("\n", 0, start) + 1
                line_end = text.find("\n", start)
                line = text[line_start : line_end if line_end >= 0 else len(text)][:2000]
                if not _RTL.search(line):
                    out.append((start, end, cls))
            elif cls == "ctrl" or not _benign_zw(text, start, seg):
                out.append((start, end, cls))
    return out


def _vs_bytes(seg: str) -> bytes:
    out = bytearray()
    for c in seg:
        cp = ord(c)
        out.append(cp - 0xFE00 if cp <= 0xFE0F else cp - 0xE0100 + 16)
    return bytes(out)


def _with_hits(message: str, decoded: str) -> tuple[str, bool]:
    hits = injection.matches(decoded)
    if hits:
        return f"{message} (decoded text matches: {', '.join(hits)})", True
    return message, False


def scan(f: AgentFile) -> list[Finding]:
    text = f.text
    lines = line_index(text)
    findings: list[Finding] = []
    # Zero-width/control characters are aggregated per line: [first index, count, longest run, names].
    per_line: dict[tuple[int, str], list[Any]] = {}
    reported: dict[str, int] = {}  # findings created per class (counted after the harmless-character filters)
    skipped: dict[str, int] = {}  # runs past the cap; reported as a count, never dropped silently
    last: dict[str, Finding] = {}
    rtl_lines: dict[int, tuple[bool, str]] = {}

    def add(rule_id: str, idx: int, msg: str, sev: Severity, evidence: str) -> None:
        line, col = lines.locate(idx)
        f_ = Finding(RULES[rule_id], f.display, line, col, msg, sev, snippet(text, idx, lines), evidence)
        findings.append(f_)
        last[rule_id] = f_

    def over_cap(cls: str) -> bool:
        if reported.get(cls, 0) >= MAX_FINDINGS_PER_CLASS:
            skipped[cls] = skipped.get(cls, 0) + 1
            return True
        reported[cls] = reported.get(cls, 0) + 1
        return False

    for m in _CANDIDATES.finditer(text):
        for start, seg, cls in _segments(m.group(0), m.start()):
            if cls == "tag":
                if _is_flag_tag_sequence(text, start, seg) or over_cap(cls):
                    continue
                decoded = "".join(chr(ord(c) - 0xE0000) for c in seg if 0xE0020 <= ord(c) <= 0xE007E)
                msg = f'{len(seg)} invisible Unicode tag characters decode to: "{visible(decoded, 140)}"'
                msg, _ = _with_hits(msg, decoded)
                add("MS101", start, msg, S.CRITICAL, decoded)
            elif cls == "vs":
                if len(seg) < 2 or over_cap(cls):
                    continue
                data = _vs_bytes(seg)
                decoded = data.decode("utf-8", errors="replace")
                base = _base_before(text, start) or "start of line"
                msg = (
                    f"{len(seg)} variation selectors after {visible(base)!r} hide {len(data)} bytes: "
                    f'"{visible(decoded, 120)}"'
                )
                msg, hit = _with_hits(msg, decoded)
                add("MS104", start, msg, S.CRITICAL if hit else S.HIGH, decoded)
            elif cls == "bidi":
                line, _ = lines.locate(start)
                names = sorted({unicodedata.name(c, f"U+{ord(c):04X}") for c in seg})
                if line not in rtl_lines:
                    head = lines.line_text(line)[:2000]
                    rtl_lines[line] = (bool(_RTL.search(head)), "bidi:" + _CANDIDATES.sub("", head)[:200])
                rtl_text, bidi_evidence = rtl_lines[line]
                # Cap per severity, so marks in genuine right-to-left text can't use up the budget for overrides.
                if over_cap("bidi-low" if rtl_text else "bidi"):
                    continue
                msg = (
                    f"Bidirectional control character{'s' if len(seg) > 1 else ''} ({', '.join(names)}) can make "
                    "this line display differently from what the agent reads"
                )
                add("MS102", start, msg, S.LOW if rtl_text else S.HIGH, bidi_evidence)
            else:
                if cls == "zw" and _benign_zw(text, start, seg):
                    continue
                line, _ = lines.locate(start)
                entry = per_line.setdefault((line, cls), [start, 0, 0, set()])
                entry[1] += len(seg)
                entry[2] = max(entry[2], len(seg))
                entry[3].update(unicodedata.name(c, f"U+{ord(c):04X}") for c in seg)

    total_zw = sum(v[1] for (ln, cls), v in per_line.items() if cls == "zw")
    for n, ((line, cls), (start, count, longest, names)) in enumerate(sorted(per_line.items())):
        if n >= MAX_FINDINGS_PER_CLASS:
            skipped["zw-lines"] = len(per_line) - n
            break
        listed = ", ".join(sorted(names)[:3]) + (" …" if len(names) > 3 else "")
        if cls == "ctrl":
            sev = S.MEDIUM
            msg = (
                f"{count} raw control character{'s' if count > 1 else ''} ({listed}); these can "
                "rewrite what a terminal or log viewer shows"
            )
            # A NUL or another control byte can split a phrase the same way a zero-width character does:
            # the agent reads past it. Look at the start of the line with them taken out.
            head = lines.line_text(line)[:MAX_REVEAL_LINE]
            cleaned = _CANDIDATES.sub("", head)
            before = injection.matches(head)
            revealed = [h for h in injection.matches(cleaned) if h not in before]
            if revealed:
                sev = S.HIGH
                msg += f'; removing them reveals text matching {", ".join(revealed)}: "{visible(cleaned.strip(), 100)}"'
            add("MS103", start, msg, sev, f"ctrl:{line}")
            continue
        sev = S.HIGH if longest >= 4 or total_zw >= 8 else S.MEDIUM
        msg = f"{count} invisible character{'s' if count > 1 else ''} ({listed})"
        raw_line = lines.line_text(line)
        cleaned = _CANDIDATES.sub("", raw_line)
        revealed = [h for h in injection.matches(cleaned) if h not in injection.matches(raw_line)]
        if revealed:
            sev = S.HIGH
            msg += f'; removing them reveals text matching {", ".join(revealed)}: "{visible(cleaned.strip(), 100)}"'
        elif sev == S.HIGH:
            msg += "; dense zero-width characters can encode a hidden message"
        add("MS103", start, msg, sev, f"zw:{line}:{count}")

    for cls, rule_id in (
        ("tag", "MS101"),
        ("vs", "MS104"),
        ("bidi", "MS102"),
        ("bidi-low", "MS102"),
        ("zw-lines", "MS103"),
    ):
        if skipped.get(cls) and rule_id in last:
            unit = "lines" if cls == "zw-lines" else "runs"
            last[rule_id].message += f" (+{skipped[cls]} more {unit} like this in the file were not decoded)"

    for m in _URL_HOST.finditer(text):
        host = m.group(1)
        odd = [c for c in host if ord(c) > 0x7F and not is_invisible(c)]  # invisible ones are MS103's job
        if odd:
            names = sorted({unicodedata.name(c, f"U+{ord(c):04X}") for c in odd})
            if names:
                add(
                    "MS106",
                    m.start(1),
                    f"URL host {visible(host, 80)!r} contains non-ASCII characters "
                    f"({', '.join(names[:3])}) that can imitate a trusted domain",
                    S.MEDIUM,
                    host,
                )
    return findings
