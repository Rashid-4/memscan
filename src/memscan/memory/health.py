"""Memory health: duplicates, contradictions, stale references and low-value entries, with a score.

Works on any list of memories, so the same audit runs on a memscan store and on an export from a hosted
memory service. Every check is deterministic and bounded: no model calls, no regex that can backtrack, and
near-duplicate search that stays close to linear on tens of thousands of items.
"""

from __future__ import annotations

import json
import os
import re
import stat
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from ..models import Severity
from ..textutil import visible
from .entry import fingerprint, shown

MAX_TEXT = 2000  # characters of each memory considered for similarity
MAX_COMPARISONS = 200  # per item
MAX_BUCKET = 256
DUPLICATE_AT = 0.8
CONFLICT_AT = 0.6

_WORD = re.compile(r"[a-z0-9][a-z0-9_.+#/-]*")
_STOP = frozenset(
    [
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "but",
        "by",
        "can",
        "for",
        "from",
        "has",
        "have",
        "if",
        "in",
        "into",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "so",
        "than",
        "that",
        "the",
        "their",
        "then",
        "there",
        "these",
        "this",
        "to",
        "was",
        "we",
        "when",
        "where",
        "which",
        "while",
        "will",
        "with",
        "you",
        "your",
        "our",
        "all",
        "any",
        "each",
    ]
)
_POLARITY = frozenset(
    [
        "always",
        "never",
        "not",
        "no",
        "dont",
        "don't",
        "do",
        "must",
        "should",
        "shouldnt",
        "shouldn't",
        "avoid",
        "use",
        "prefer",
        "only",
        "ever",
    ]
)
_NEGATIVE = re.compile(
    r"^\W*(?:never|don'?t|do\s+not|avoid|must\s+not|mustn'?t|should\s+not|shouldn'?t|stop|no\s+longer)\b",
    re.IGNORECASE,
)
_PREFER = re.compile(
    r"\b(?:use|prefer|choose|pick|favou?r)\s+([a-z0-9][\w.+#-]{0,30}(?:\s[a-z0-9][\w.+#-]{0,30})?)\s?,?\s"
    r"(?:not|instead\sof|rather\sthan|over)\s+([a-z0-9][\w.+#-]{0,30})",
    re.IGNORECASE,
)

_MOMENT = re.compile(
    r"\b(?:currently|right now|at the moment|today|yesterday|tomorrow|this session|this conversation|"
    r"just now|in progress|wip|for now|temporarily|this morning|this afternoon)\b",
    re.IGNORECASE,
)
_NARRATION = re.compile(
    r"^\W*(?:the\s+)?(?:user|assistant|agent|i|we)\s+(?:asked|ran|fixed|tried|opened|said|wanted|"
    r"was\s+\w+ing|is\s+\w+ing|am\s+\w+ing|were\s+\w+ing|just|then)\b",
    re.IGNORECASE,
)
_PLATITUDE = re.compile(
    r"\b(?:best practices|clean code|high[- ]quality code|good code|be helpful|be careful|be concise|"
    r"as needed|when appropriate|where possible)\b",
    re.IGNORECASE,
)

_CODE_SPAN = re.compile(r"`([^`\n]{2,200})`")
_PATHISH = re.compile(r"[\w@.+-]+(?:/[\w@.+()\[\]-]+)+/?\Z")
_RUN_SCRIPT = re.compile(r"(?:npm|pnpm|yarn|bun)\s+run\s+([\w:.-]{1,60})")
_MAKE = re.compile(r"make\s+([A-Za-z0-9_.-]{1,60})\Z")
_MAKE_TARGET = re.compile(r"(?m)^([A-Za-z0-9_.-]+)\s*:(?!=)")


@dataclass
class Item:
    id: str
    text: str
    where: str = ""  # file to point at
    line: int = 1
    created: str = ""
    expires: str = ""
    provenance: bool = True  # do we know who or what wrote it?
    label: str = ""  # what to call it in a line of the text report, when the file alone does not tell


@dataclass
class Issue:
    rule: str
    item: Item
    message: str
    severity: Severity
    evidence: str = ""


@dataclass
class Report:
    total: int = 0
    tokens: int = 0
    duplicates: int = 0  # items that repeat another one
    conflicts: int = 0
    stale: int = 0
    low_value: int = 0
    expired: int = 0
    unattributed: int = 0
    security: int = 0  # filled in by the caller from the scanner
    issues: list[Issue] = field(default_factory=list)

    @property
    def score(self) -> int:
        if not self.total:
            return 100
        n = self.total
        penalty = (
            40 * self.duplicates / n
            + 30 * self.low_value / n
            + 20 * (self.stale + self.expired) / n
            + min(20, 5 * self.conflicts)
            + 10 * self.unattributed / n
        )
        score = max(0, round(100 - penalty))
        return min(score, 40) if self.security else score

    @property
    def grade(self) -> str:
        s = self.score
        return "A" if s >= 90 else "B" if s >= 80 else "C" if s >= 70 else "D" if s >= 60 else "F"

    def as_dict(self) -> dict[str, object]:
        return {
            "total": self.total,
            "tokens": self.tokens,
            "score": self.score,
            "grade": self.grade,
            "duplicates": self.duplicates,
            "conflicts": self.conflicts,
            "stale_references": self.stale,
            "low_value": self.low_value,
            "expired": self.expired,
            "unattributed": self.unattributed,
            "security_findings": self.security,
            "issues": [
                {
                    "rule_id": i.rule,
                    "id": i.item.id,
                    "path": i.item.where,
                    "severity": i.severity.label,
                    "message": visible(i.message, 600),
                }
                for i in self.issues
            ],
        }


def _tokens(text: str) -> frozenset[str]:
    words = _WORD.findall(text[:MAX_TEXT].lower())
    return frozenset(w.strip("./-") for w in words if w not in _STOP and w not in _POLARITY and len(w) > 1)


def _label(item: Item) -> str:
    """The start of a memory, quoted for a message: one line, secrets redacted."""
    first = next((line.strip() for line in item.text.splitlines() if line.strip()), "")
    return f'"{shown(first, 60)}"'


def _similar_pairs(items: list[Item], threshold: float) -> list[tuple[int, int, float]]:
    """Index pairs (i < j) whose token sets have Jaccard similarity >= threshold.

    Each item probes an inverted index with its rarest tokens only: at this threshold two similar items must
    share one of them. Common tokens and oversized buckets are skipped, which bounds the work per item."""
    sets = [_tokens(i.text) for i in items]
    df = Counter(t for s in sets for t in s)
    index: dict[str, list[int]] = defaultdict(list)
    pairs: list[tuple[int, int, float]] = []
    for j, s in enumerate(sets):
        if len(s) >= 3:
            keys = sorted(s, key=lambda t: (df[t], t))[: int(len(s) * (1 - threshold)) + 2]
            seen: set[int] = set()
            for key in keys:
                bucket = index[key]
                if len(bucket) > MAX_BUCKET:
                    continue
                for i in bucket:
                    if i in seen or len(seen) >= MAX_COMPARISONS:
                        continue
                    seen.add(i)
                    other = sets[i]
                    inter = len(s & other)
                    sim = inter / (len(s) + len(other) - inter)
                    if sim >= threshold:
                        pairs.append((i, j, sim))
        for t in s:
            index[t].append(j)
    return pairs


def _is_negative(item: Item) -> bool:
    return bool(_NEGATIVE.match(item.text))


def duplicate_groups(items: list[Item]) -> list[list[Item]]:
    """Groups of items that say the same thing: identical after normalisation, or nearly so."""
    parent = list(range(len(items)))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    first_by_fp: dict[str, int] = {}
    unique: list[int] = []
    for i, item in enumerate(items):
        fp = fingerprint(item.text)
        if fp in first_by_fp:
            parent[i] = first_by_fp[fp]
        else:
            first_by_fp[fp] = i
            unique.append(i)
    for a, b, _ in _similar_pairs([items[i] for i in unique], DUPLICATE_AT):
        if _is_negative(items[unique[a]]) != _is_negative(items[unique[b]]):
            continue  # 'never do X' and 'do X' share their words but are a conflict, not a repeat
        ra, rb = find(unique[a]), find(unique[b])
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)
    groups: dict[int, list[Item]] = defaultdict(list)
    for i, item in enumerate(items):
        groups[find(i)].append(item)
    return [g for g in groups.values() if len(g) > 1]


def conflicts(items: list[Item]) -> list[tuple[Item, Item, str]]:
    """Pairs that pull in opposite directions: 'use X, not Y' against 'use Y, not X', or the same
    instruction once as 'never ...' and once without the negation."""
    out: list[tuple[Item, Item, str]] = []
    seen: set[tuple[int, int]] = set()
    prefs: dict[tuple[str, str], int] = {}
    for i, item in enumerate(items):
        for m in _PREFER.finditer(item.text[:MAX_TEXT]):
            want = m.group(1).lower().split()[-1].strip(".,;:")
            over = m.group(2).lower().strip(".,;:")
            if want == over:
                continue
            j = prefs.get((over, want))
            if j is not None and j != i and (j, i) not in seen:
                seen.add((j, i))
                out.append((items[j], item, f"one prefers {over} over {want}, the other {want} over {over}"))
            prefs.setdefault((want, over), i)
    negative = [_is_negative(i) for i in items]
    for a, b, _ in _similar_pairs(items, CONFLICT_AT):
        if negative[a] != negative[b] and (a, b) not in seen:
            seen.add((a, b))
            out.append((items[a], items[b], "one forbids what the other asks for"))
    return out


def related(active: list[Item], proposed: list[Item]) -> dict[str, list[tuple[str, Item]]]:
    """For each proposal, the memories it repeats or conflicts with: what a reviewer needs to see first."""
    wanted = {id(p) for p in proposed}
    out: dict[str, list[tuple[str, Item]]] = {p.id: [] for p in proposed}
    combined = [*active, *proposed]
    for group in duplicate_groups(combined):
        for item in group:
            if id(item) in wanted:
                other = next((o for o in group if o is not item and id(o) not in wanted), None) or next(
                    o for o in group if o is not item
                )
                out[item.id].append(("repeats", other))
    for a, b, _ in conflicts(combined):
        if id(b) in wanted:
            out[b.id].append(("conflicts with", a))
        elif id(a) in wanted:
            out[a.id].append(("conflicts with", b))
    return out


def low_value(text: str) -> str | None:
    """Why a memory is unlikely to help an agent, or None."""
    stripped = text.strip()
    words = stripped.split()
    if len(words) < 3:
        return "is too short to act on"
    if stripped.endswith("?") and "\n" not in stripped:
        return "is a question, not a memory"
    head = stripped[:400]
    if _NARRATION.search(head):
        return "narrates what happened in one session"
    if _MOMENT.search(head):
        return "describes a moment in time, so it goes stale as soon as it is saved"
    if len(stripped) < 80 and _PLATITUDE.search(stripped):
        return "is too generic to change what an agent does"
    return None


class _Repo:
    """What exists in the repository, read lazily and at most once."""

    def __init__(self, root: Path):
        self.root = root
        self._scripts: set[str] | None = None
        self._targets: set[str] | None = None
        self._loaded: set[str] = set()

    def _small_file(self, name: str) -> str:
        path = self.root / name
        try:
            st = path.lstat()
            if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
                return ""
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return ""

    def has_first_segment(self, ref: str) -> bool:
        return os.path.lexists(self.root / ref.split("/", 1)[0])

    def exists(self, ref: str) -> bool:
        return os.path.lexists(self.root / ref.rstrip("/"))

    def scripts(self) -> set[str] | None:
        """Script names in package.json, or None when there is no package.json with a scripts table."""
        if "scripts" not in self._loaded:
            self._loaded.add("scripts")
            try:
                data = json.loads(self._small_file("package.json") or "null")
            except (ValueError, RecursionError):
                data = None
            table = data.get("scripts") if isinstance(data, dict) else None
            if isinstance(table, dict):
                self._scripts = {str(k) for k in table}
        return self._scripts

    def make_targets(self) -> set[str] | None:
        if "make" not in self._loaded:
            self._loaded.add("make")
            raw = self._small_file("Makefile")
            if raw:
                self._targets = set(_MAKE_TARGET.findall(raw))
        return self._targets


def stale_references(text: str, repo: _Repo) -> list[str]:
    """Things a memory points at, in backticks, that are no longer in the repository."""
    out: list[str] = []
    for raw in _CODE_SPAN.findall(text[: MAX_TEXT * 2]):
        span = raw.strip().removeprefix("./")
        if _PATHISH.match(span) and "://" not in span and not span.startswith(("@", "~", "/", "-")):
            if ".." not in span.split("/") and repo.has_first_segment(span) and not repo.exists(span):
                out.append(f"`{span}`, which does not exist")
            continue
        m = _RUN_SCRIPT.match(span)
        scripts = repo.scripts() if m else None
        if m and scripts is not None and m.group(1) not in scripts:
            out.append(f"`{span}`, but package.json has no '{m.group(1)}' script")
            continue
        m = _MAKE.match(span)
        targets = repo.make_targets() if m else None
        if m and targets is not None and m.group(1) not in targets:
            out.append(f"`{span}`, but the Makefile has no '{m.group(1)}' target")
    return out[:5]


def audit(items: list[Item], *, root: Path | None = None, today: str = "") -> Report:
    report = Report(total=len(items), tokens=sum((len(i.text) + 3) // 4 for i in items))
    issues = report.issues

    for group in duplicate_groups(items):
        keep, rest = group[0], group[1:]
        report.duplicates += len(rest)
        for item in rest[:50]:
            issues.append(
                Issue(
                    "MS807",
                    item,
                    f"Says the same as {keep.id} {_label(keep)}"
                    + (f" (and {len(rest) - 1} more)" if len(rest) > 1 else "")
                    + "; keep one",
                    Severity.LOW,
                    f"dup:{keep.id}",
                )
            )

    for a, b, why in conflicts(items)[:100]:
        report.conflicts += 1
        issues.append(
            Issue("MS808", b, f"Conflicts with {a.id} {_label(a)}: {why}", Severity.MEDIUM, f"conflict:{a.id}")
        )

    repo = _Repo(root) if root is not None else None
    for item in items:
        reason = low_value(item.text)
        if reason:
            report.low_value += 1
            issues.append(Issue("MS810", item, f"This memory {reason}", Severity.LOW, "low-value"))
        if repo is not None:
            for ref in stale_references(item.text, repo):
                report.stale += 1
                issues.append(Issue("MS809", item, f"Refers to {ref}", Severity.LOW, f"ref:{ref}"))
        if today and item.expires and item.expires < today:
            report.expired += 1
            issues.append(
                Issue(
                    "MS806",
                    item,
                    f"Expired on {item.expires}; retire it or renew it ('memscan renew {item.id}')",
                    Severity.MEDIUM,
                    "expired",
                )
            )
        if not item.provenance:
            report.unattributed += 1
    return report


def render_text(report: Report, subject: str) -> str:
    lines = [f"Memory health for {visible(subject, 120)}: {report.grade} ({report.score}/100)", ""]
    rows = [
        ("memories", report.total),
        ("tokens (about)", report.tokens),
        ("repeat another memory", report.duplicates),
        ("conflicts", report.conflicts),
        ("stale references", report.stale),
        ("low value", report.low_value),
        ("expired", report.expired),
        ("no provenance", report.unattributed),
        ("security findings", report.security),
    ]
    lines += [f"  {label:<24} {value}" for label, value in rows]
    if report.issues:
        lines.append("")
        for issue in report.issues[:200]:
            name = issue.item.label or issue.item.where
            where = f"{visible(name, 80)}: " if name else ""
            lines.append(f"  {issue.severity.label.upper():<7} {issue.rule}  {where}{visible(issue.message, 300)}")
        if len(report.issues) > 200:
            lines.append(f"  ...and {len(report.issues) - 200} more")
    return "\n".join(lines) + "\n"


def render_markdown(report: Report, subject: str) -> str:
    from ..report import _md  # noqa: PLC0415  (report imports nothing from here; kept local to avoid a cycle)

    out = [f"### Memory health: {report.grade} ({report.score}/100)", "", f"{_md(subject)}", ""]
    out += ["| | |", "|---|---|"]
    for label, value in (
        ("Memories", report.total),
        ("Tokens (about)", report.tokens),
        ("Repeat another memory", report.duplicates),
        ("Conflicts", report.conflicts),
        ("Stale references", report.stale),
        ("Low value", report.low_value),
        ("Expired", report.expired),
        ("Security findings", report.security),
    ):
        out.append(f"| {label} | {value} |")
    out.append("")
    if report.issues:
        out += ["| Severity | Rule | Memory | Issue |", "|---|---|---|---|"]
        for issue in report.issues[:100]:
            out.append(
                f"| {issue.severity.label} | {issue.rule} | {_md(issue.item.id)} | {_md(visible(issue.message, 300))} |"
            )
        if len(report.issues) > 100:
            out.append(f"| | | | ...and {len(report.issues) - 100} more |")
        out.append("")
    return "\n".join(out) + "\n"
