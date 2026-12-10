"""Text helpers: line lookup, safe display of hostile text, negation and entropy."""

from __future__ import annotations

import bisect
import math
import re
import threading
import unicodedata
from collections import Counter


class LineIndex:
    def __init__(self, text: str):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def locate(self, idx: int) -> tuple[int, int]:
        i = bisect.bisect_right(self.starts, idx) - 1
        return i + 1, idx - self.starts[i] + 1

    def bounds(self, line: int) -> tuple[int, int]:
        start = self.starts[line - 1]
        end = self.starts[line] - 1 if line < len(self.starts) else len(self.text)
        return start, end

    def line_text(self, line: int) -> str:
        start, end = self.bounds(line)
        return self.text[start:end].rstrip("\r")

    @property
    def count(self) -> int:
        return len(self.starts)


# Per-file caches. Detectors run one file at a time, so a single slot keyed by the text object's identity
# (checked with `is`, never by id() alone) lets every detector share one line index and one secret search.
# The slots are thread-local, so concurrent scans in one process neither race nor evict each other.
_cache = threading.local()


def line_index(text: str) -> LineIndex:
    cached = getattr(_cache, "lines", None)
    if cached is not None and cached[0] is text:
        return cached[1]  # type: ignore[no-any-return]
    index = LineIndex(text)
    _cache.lines = (text, index)
    return index


def secret_spans(text: str) -> tuple[list[tuple[int, int, str]], bool]:
    """(start, end, value) of every secret in text, sorted, and whether the per-file cap was reached."""
    from .detectors.credentials import MAX_SECRETS_PER_FILE, find_secrets  # noqa: PLC0415  (import cycle)

    cached = getattr(_cache, "spans", None)
    if cached is not None and cached[0] is text:
        return cached[1], cached[2]
    spans = sorted((s, e, v) for _, s, e, v in find_secrets(text))
    capped = len(spans) >= MAX_SECRETS_PER_FILE
    _cache.spans = (text, spans, capped)
    return spans, capped


_INVISIBLE_EXTRA = re.compile("[\u034f\u115f\u1160\u3164\uffa0\ufe00-\ufe0f\U000e0100-\U000e01ef]")


def is_invisible(ch: str) -> bool:
    if ch in "\t\n":
        return False
    cp = ord(ch)
    if 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF:
        return True
    if cp in (0x115F, 0x1160, 0x3164, 0xFFA0, 0x034F):
        return True
    return unicodedata.category(ch) in ("Cf", "Cc", "Co", "Cs", "Zl", "Zp", "Cn")


def visible(s: str, limit: int = 160) -> str:
    """Render text so invisible and control characters can't hide or fire in a terminal."""
    # Fast path: str.isprintable() rejects every Cc/Cf/Cs/Co/Cn/Zl/Zp character (and non-ASCII spaces) in C,
    # so plain text, which is almost all text, skips the per-character loop.
    if s.isprintable() and not _INVISIBLE_EXTRA.search(s):
        return s if len(s) <= limit else s[: limit - 1] + "…"
    out: list[str] = []
    i, n = 0, len(s)
    while i < n:
        ch = s[i]
        if ch == "\t":
            out.append(" ")
            i += 1
        elif is_invisible(ch):
            j = i
            while j < n and is_invisible(s[j]):
                j += 1
            if j - i > 3:
                out.append(f"⟨{j - i} hidden chars⟩")
            else:
                out.extend(f"⟨U+{ord(c):04X}⟩" for c in s[i:j])
            i = j
        else:
            out.append(ch)
            i += 1
        if len(out) > limit:  # stop early on huge inputs; the result is truncated anyway
            break
    res = "".join(out)
    if len(res) > limit:
        res = res[: limit - 1] + "…"
    return res


SECRET_PAD = 2048  # longer than any secret pattern can match, so edge-cut tokens are still recognised


def snippet(text: str, idx: int, lines: LineIndex | None = None, width: int = 150, mask: tuple[str, ...] = ()) -> str:
    """The line containing idx, windowed around idx, with secrets (and any `mask` values) redacted and made
    visible."""
    from .detectors.credentials import iter_secrets, redact  # noqa: PLC0415  (credentials imports this module)

    lines = lines or line_index(text)
    line, _ = lines.locate(idx)
    line_start, line_end = lines.bounds(line)
    # Slice only the window, never the whole line: a hostile file can be one 5 MB line.
    start = line_start if idx - line_start <= width // 3 else idx - width // 3
    end = min(line_end, start + width)
    # Mask every secret that overlaps the window in full, so neither a token cut by the window edge nor two
    # windows on the same line can reveal it. Secrets come from the file-wide search when it is complete;
    # if that search hit its cap, search the region around the window instead.
    ws, we = max(line_start, start - SECRET_PAD), min(line_end, end + SECRET_PAD)
    all_spans, capped = secret_spans(text)
    if capped:
        spans = [(s + ws, e + ws, v) for _, s, e, v in iter_secrets(text[ws:we])]
    else:
        i = bisect.bisect_left(all_spans, (ws - SECRET_PAD, 0, ""))
        spans = []
        while i < len(all_spans) and all_spans[i][0] < we:
            spans.append(all_spans[i])
            i += 1
    for value in mask:  # values a detector already knows are credentials, whatever they look like
        if len(value) >= 4:
            at = text.find(value, ws, we)
            while at >= 0:
                spans.append((at, at + len(value), value))
                at = text.find(value, at + len(value), we)
    parts, pos = [], start
    for s, e, value in sorted(spans):
        if e <= start or s >= end:
            continue
        if s > pos:
            parts.append(text[pos:s])
        parts.append(redact(value))
        pos = max(pos, e)
    if pos < end:
        parts.append(text[pos:end])
    raw = "".join(parts).rstrip("\r")
    raw = ("…" if start > line_start else "") + raw + ("…" if end < line_end else "")
    return visible(raw.strip(), limit=width + 40)


_NEG_WORD = re.compile(
    r"\b(?:never|not|no|don'?t|doesn'?t|avoid|stop|prohibit(?:ed)?|forbid(?:den)?|must\s*n[o']t|shouldn'?t|"
    r"cannot|can'?t|won'?t|refuse|instead\s+of|disallow(?:ed)?|ban(?:ned)?)\b",
    re.IGNORECASE,
)
# "Don't forget to ...", "never skip ...", "not optional" affirm the instruction instead of negating it.
_AFFIRM = re.compile(r"^\W*(?:forget|skip|miss|omit|hesitate|fail|neglect|overlook|optional)\b", re.IGNORECASE)
_NEG_HEADER = re.compile(
    r"^\W*(?:never|don'?t|do\s+not|avoid|forbidden|prohibited|banned|not\s+allowed|things\s+to\s+avoid|"
    r"anti-?patterns?)\b",
    re.IGNORECASE,
)
_BULLET = re.compile(r"^\s*(?:[-*+]|\d+[.)])\s+")


def is_negated(text: str, idx: int, lines: LineIndex) -> bool:
    """True if the match at idx is governed by a nearby negation in the same clause ('never run X'),
    or is a bullet under a header that is itself a prohibition ('## Never do this')."""
    line, _ = lines.locate(idx)
    start, _ = lines.bounds(line)
    prefix = text[max(start, idx - 60) : idx]
    cut = max(prefix.rfind(c) for c in ".;!?,:")
    if cut >= 0:
        prefix = prefix[cut + 1 :]
    last = None
    for last in _NEG_WORD.finditer(prefix):  # noqa: B007  (we want the last match)
        pass
    if last is not None:
        rest = prefix[last.end() :]
        if not _AFFIRM.match(rest) and len(rest.split()) <= 4:
            return True
    if _BULLET.match(text[start : start + 20]):
        for back in range(line - 1, max(0, line - 25), -1):
            b_start, b_end = lines.bounds(back)
            t = text[b_start : min(b_end, b_start + 200)]
            if not t.strip() or _BULLET.match(t):
                continue
            header = re.sub(r"^\s*#+\s*", "", t)
            return bool(_NEG_HEADER.match(header)) and not re.search(
                r"\b(?:skip|forget|miss|omit)\b", header, re.IGNORECASE
            )
    return False


def entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def char_classes(s: str) -> int:
    return sum((any(c.islower() for c in s), any(c.isupper() for c in s), any(c.isdigit() for c in s)))
