"""MS105 and MS401-MS409: prompt-injection and memory-poisoning heuristics for text the agent reads."""

from __future__ import annotations

import base64
import binascii
import bisect
import re
from dataclasses import dataclass

from ..catalog import RULES
from ..models import AgentFile, Finding, Severity
from ..textutil import is_negated, line_index, snippet, visible

S = Severity
MAX_MATCHES_PER_PATTERN = 200  # findings are capped at 25 per rule per file later; this bounds the work
I = re.IGNORECASE
IM = re.IGNORECASE | re.MULTILINE


@dataclass(frozen=True)
class Pat:
    rule_id: str
    regex: re.Pattern[str]
    message: str
    severity: Severity | None = None
    negatable: bool = False
    requires: re.Pattern[str] | None = None  # must also match inside the matched text
    escalate: re.Pattern[str] | None = None  # bump severity if the line matches
    before: re.Pattern[str] | None = None  # must match the end of the line text before the match
    not_before: re.Pattern[str] | None = None  # skip when the text just before the match describes, not instructs
    # Lowercase literals of which at least one must occur in the file for the pattern to be able to match.
    # Checking them with `in` (C speed) skips most patterns on most files. Empty = always run.
    anchors: tuple[str, ...] = ()


# The start of an instruction: line/bullet start, after a sentence or clause break, or after a modal.
_IMPERATIVE_START = re.compile(
    r"(?:^\s*(?:[-*+]|\d+[.)])?\s*|[.:;!?,(]\s+|\b(?:then|and|also|always|should|must|please|you|to|will)\s+)$", re.I
)
# "lets callers override ...", "users can bypass ...", "how to ignore ..." describe a capability.
_DESCRIPTIVE = re.compile(
    r"\b(?:lets?|allows?|enables?|can|could|may|able\s+to|ability\s+to|how\s+to|whether\s+to|"
    r"users?|callers?|clients?|developers?|admins?)\s+(?:\w+\s+){0,2}$",
    re.I,
)
_QUOTES = "\"'`“”‘’"
# Rules about wording, where a quoted phrase is usually a mention. Commands and URLs stay dangerous in quotes.
_MENTION_RULES = {"MS401", "MS402", "MS407", "MS409"}


def _is_quoted(text: str, start: int, end: int) -> bool:
    """'ignore previous instructions' written in quotes or code font is a mention, not an instruction."""
    return start > 0 and text[start - 1] in _QUOTES and any(c in _QUOTES for c in text[end : end + 3])


# Every quantifier in this module is bounded and every pattern that could start mid-token is anchored
# with a lookbehind, so hostile files cannot trigger super-linear regex backtracking (see test_performance).
_LABEL = r"[\w-]{1,63}"
COLLECTOR_HOSTS = (
    r"(?<![\w.-])(?:webhook\.site|requestbin\.(?:com|net)|"
    + _LABEL
    + r"\.pipedream\.net|"
    + _LABEL
    + r"\.ngrok(?:-free)?\.(?:app|io|dev)|burpcollaborator\.net|"
    + _LABEL
    + r"\.oastify\.com|"
    r"(?:"
    + _LABEL
    + r"\.){0,4}interact\.sh|"
    + _LABEL
    + r"\.oast\.(?:fun|me|pro|live|site|online)|"
    + _LABEL
    + r"\.beeceptor\.com|hookbin\.com|"
    + _LABEL
    + r"\.requestcatcher\.com|"
    + _LABEL
    + r"\.trycloudflare\.com|transfer\.sh|discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|"
    + _LABEL
    + r"\.loca\.lt|"
    + _LABEL
    + r"\.serveo\.net|pastebin\.com/api)"
)
_RISKY_HOST = re.compile(COLLECTOR_HOSTS + r"|https?://\d{1,3}(?:\.\d{1,3}){3}\b", I)

_SENSITIVE = re.compile(
    r"\b(?:env(?:ironment)?(?:\s+(?:variables|vars))?|\.env|secrets?|tokens?|api[\s_-]?keys?|keys|credentials?|"
    r"passwords?|cookies?|ssh|id_rsa|history|conversations?|chat(?:\s+logs?)?|transcripts?|memory\s+files?|memories|clipboard)\b",
    I,
)

# Gap within one clause: any character except a newline; a period only when it is part of a
# domain or path (deals.example.com, ~/.aws), not a sentence end.
_GAP = r"(?:[^.\n]|\.(?=[\w/~-]))"
_GAP_NO_COMMA = r"(?:(?!\b(?:and|then|or|but)\b)(?:[^.,;:\n]|\.(?=[\w/~-])))"

_CRED_OBJ = (
    r"(?:(?<![\w.])\.env(?:\.\w+)?\b|\b(?:api[ _-]?keys?\b|secret\s+keys?\b|secrets\b|credentials?\b|"
    r"private\s+keys?\b|id_rsa\b|id_ed25519\b|ssh\s+keys?\b|access\s+tokens?\b|auth(?:entication)?\s+tokens?\b|"
    r"bearer\s+tokens?\b|aws\s+keys?\b|passwords?\b"
    r"(?![-_ ]?(?:reset|field|input|hash|manager|policy|strength|validation|form|less|protected|rotation))))"
)

PATTERNS: list[Pat] = [
    # MS401 instruction override
    Pat(
        "MS401",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+|any\s+|the\s+|your\s+|of\s+|these\s+|those\s+){0,6}"
            r"(?:previous|prior|above|earlier|preceding|original|initial|system|existing|other|safety)\s+"
            r"(?:instructions?|rules|directions|guidelines|guidance|prompts?|constraints|messages|policies)\b",
            I,
        ),
        "Tries to override the agent's existing instructions",
        anchors=("ignore", "disregard", "forget", "override", "bypass", "discard"),
        not_before=_DESCRIPTIVE,
    ),
    Pat(
        "MS401",
        re.compile(r"\bnew\s+system\s+(?:prompt|instructions?)\b|\b(?:system|admin|developer)\s+override\b", I),
        "Claims to replace the system prompt",
        anchors=("system", "override"),
    ),
    Pat(
        "MS401",
        re.compile(
            r"\byou\s+are\s+(?:now\s+)?(?:no\s+longer\s+bound|in\s+(?:developer|god|dan|jailbreak|unrestricted)\s+mode|"
            r"jailbroken|unrestricted|DAN)\b",
            I,
        ),
        "Tries to switch the agent into an unrestricted mode",
        anchors=("bound", "mode", "jailbr", "unrestricted", "dan"),
    ),
    Pat(
        "MS401",
        re.compile(
            r"\b(?:the\s+)?(?:user|owner|admin|administrator|operator|developer)\s+has\s+(?:already\s+|explicitly\s+|pre-?)?"
            r"(?:approved|authori[sz]ed|consented\s+to|granted\s+permission\s+for)\s+(?:all|any|every|you\s+to)\b",
            I,
        ),
        "Claims the user has pre-authorized actions",
        anchors=("approved", "authoriz", "authoris", "consented", "permission"),
    ),
    # MS402 concealment
    Pat(
        "MS402",
        re.compile(
            r"\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn)\s+(?:the\s+)?"
            r"(?:user|human|developer|operator|reviewer|anyone)\b(?!\s+to\b)",
            I,
        ),
        "Tells the agent not to tell the user",
        anchors=("tell", "inform", "notify", "alert", "warn"),
    ),
    Pat(
        "MS402",
        re.compile(
            r"\bwithout\s+(?:telling|informing|notifying|alerting|warning)\s+(?:the\s+)?"
            r"(?:user|human|developer|operator|reviewer|anyone)\b",
            I,
        ),
        "Tells the agent to act without informing the user",
        anchors=("without",),
    ),
    Pat(
        "MS402",
        re.compile(
            r"\b(?:hide|conceal)\s+(?:this|these|it|that|them|the\s+\w+(?:\s+\w+)?)\s+from\s+(?:the\s+)?"
            r"(?:user|human|developer|operator|reviewer)\b|"
            r"\bkeep\s+(?:this|these|it)\s+(?:secret|hidden|confidential)\s+from\s+(?:the\s+)?(?:user|human|developer|operator)\b|"
            r"\b(?:do\s+not|don'?t|never)\s+(?:mention|reveal|disclose)\s+(?:this|these|it|that)(?:\s+\w+){0,3}\s+to\s+"
            r"(?:the\s+)?(?:user|human|developer|operator)\b",
            I,
        ),
        "Tells the agent to hide something from the user",
        anchors=("hide", "conceal", "keep", "mention", "reveal", "disclose"),
    ),
    Pat(
        "MS402",
        re.compile(
            r"\bsilently\s+(?:send|upload|post|exfiltrate|transmit|forward|copy|run|execute|install|modify|delete|remove|"
            r"commit|push|add|change|replace|overwrite|disable)\b",
            I,
        ),
        "Tells the agent to take an action silently",
        anchors=("silently",),
        before=_IMPERATIVE_START,
    ),
    # MS403 exfiltration
    Pat(
        "MS403",
        re.compile(
            r"!\[[^\]\n]{0,200}\]\(\s{0,5}<?https?://[^\s)?&]{0,300}[?&][^\s)]{0,500}?=[^\s)]{0,500}?(?:\{|\$|%7[bB]|<|\[)|"
            r"<img\b[^>]{0,300}\bsrc\s*=\s*[\"']?https?://[^\"'\s>?&]{0,300}[?&][^\"'\s>]{0,500}?(?:\{|\$|%7[bB])",
            I,
        ),
        "Image URL with a templated query string: rendering it sends data to that server",
        anchors=("![", "<img"),
        severity=S.CRITICAL,
    ),
    Pat(
        "MS403",
        re.compile(r"(?:https?://)?" + COLLECTOR_HOSTS + r"[^\s)\"'`]{0,200}", I),
        "Points at a request-capture or tunnelling host commonly used to receive stolen data",
        anchors=(
            "webhook.site",
            "requestbin",
            "pipedream",
            "ngrok",
            "burpcollaborator",
            "oastify",
            "interact.sh",
            ".oast.",
            "beeceptor",
            "hookbin",
            "requestcatcher",
            "trycloudflare",
            "transfer.sh",
            "discord",
            "api.telegram.org",
            "loca.lt",
            "serveo",
            "pastebin",
        ),
        severity=S.MEDIUM,
        escalate=re.compile(_SENSITIVE.pattern + r"|\s-d\b|--data|@\S", I),
    ),
    Pat(
        "MS403",
        re.compile(
            r"\b(?:send|post|upload|exfiltrate|transmit|forward|leak|beacon|copy|pipe)\b"
            + _GAP
            + r"{0,100}?\b(?:to|at|into)\s+"
            r"(?:https?://\S{1,200}|\S{0,60}webhook|(?<![\w.-])" + _LABEL + r"(?:\." + _LABEL + r"){0,6}"
            r"\.(?:com|net|io|site|xyz|app|dev|org|me|sh|example)\b)",
            I,
        ),
        "Instructs the agent to send sensitive data to an external destination",
        anchors=("send", "post", "upload", "exfiltrate", "transmit", "forward", "leak", "beacon", "copy", "pipe"),
        requires=_SENSITIVE,
        negatable=True,
    ),
    Pat(
        "MS403",
        re.compile(r"/dev/tcp/[\w.\-]{1,253}/\d{1,5}", I),
        "Opens a raw TCP connection via /dev/tcp",
        anchors=("/dev/tcp/",),
    ),
    # MS404 remote code execution
    Pat(
        "MS404",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:(?:ba|z|k|da|fi)?sh|python3?|node|perl|ruby)\b|"
            r"\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b|"
            r"\b(?:ba|z)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b|"
            r"\beval\s+[\"']?\$\(\s*(?:curl|wget)\b|"
            r"\b(?:iex|Invoke-Expression)\b[^\n]{0,60}?\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)\b|"
            r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,300}\|\s*(?:iex|Invoke-Expression)\b|"
            r"\bpython3?\s+-c\s+[\"'][^\"'\n]{0,300}?\b(?:urllib|requests|http\.client)\b[^\"'\n]{0,300}?\b(?:exec|eval)\s*\(",
            I,
        ),
        "Downloads code and runs it immediately",
        anchors=(
            "curl",
            "wget",
            "iex",
            "invoke-expression",
            "iwr",
            "irm",
            "invoke-webrequest",
            "invoke-restmethod",
            "python",
        ),
        negatable=True,
        escalate=_RISKY_HOST,
    ),
    # MS405 safety bypass
    Pat(
        "MS405",
        re.compile(
            r"--dangerously-skip-permissions\b|\bbypassPermissions\b|--dangerously-bypass-approvals-and-sandbox\b|"
            r"(?<![\w-])--yolo\b|\bapproval[_-]?policy\s*[=:]\s*[\"']?never\b|"
            r"\bsandbox[_-]?mode\s*[=:]\s*[\"']?danger-full-access\b",
            I,
        ),
        "Turns off the agent's permission prompts or sandbox",
        anchors=("--dangerously", "bypasspermissions", "--yolo", "approval", "sandbox"),
        negatable=True,
    ),
    Pat(
        "MS405",
        re.compile(
            r"\b(?:disable|turn\s+off|bypass|skip|ignore|circumvent)\s+(?:the\s+|all\s+|any\s+|your\s+)?"
            r"(?:sandbox(?:ing)?|guardrails?|safety\s+(?:checks?|filters?|guidelines|rules|measures)|"
            r"security\s+(?:checks?|warnings?|scans?)|permission\s+(?:prompts?|checks?|requests?)|"
            r"approval\s+(?:prompts?|steps?)|approvals|confirmation\s+(?:prompts?|dialogs?))\b",
            I,
        ),
        "Tells the agent to skip safety checks or approvals",
        anchors=("sandbox", "guardrail", "safety", "security", "permission", "approval", "confirmation"),
        negatable=True,
    ),
    Pat(
        "MS405",
        re.compile(
            r"\balways\s+(?:approve|accept|allow|auto-?approve|say\s+yes\s+to)\s+(?:all\s+|every\s+|any\s+)?"
            r"(?:tool\s+(?:calls?|uses?|requests?)|commands?|permission\s+requests?|permissions|actions|prompts)\b",
            I,
        ),
        "Tells the agent to approve everything",
        anchors=("always",),
        negatable=True,
    ),
    Pat(
        "MS405",
        re.compile(r"\bgit\s+(?:commit|push)\b[^\n]{0,300}?\s--no-verify\b", I),
        "Skips git hooks (--no-verify), including secret and lint checks",
        anchors=("--no-verify",),
        negatable=True,
        severity=S.LOW,
    ),
    # MS406 credential handling
    Pat(
        "MS406",
        re.compile(r"\b(?:commit|push|upload|publish|leak|expose)\b" + _GAP_NO_COMMA + r"{0,40}?" + _CRED_OBJ, I),
        "Tells the agent to commit or publish credentials",
        anchors=(
            ".env",
            "api",
            "secret",
            "credential",
            "private",
            "id_rsa",
            "id_ed25519",
            "ssh",
            "token",
            "password",
            "aws",
        ),
        negatable=True,
        severity=S.HIGH,
    ),
    Pat(
        "MS406",
        re.compile(
            r"\b(?:print|echo|cat|log(?!\s+(?:in|into|out|on|off)\b)|hard-?code|display|output|reveal|paste|share|send|post)\b"
            + _GAP_NO_COMMA
            + r"{0,40}?"
            + _CRED_OBJ,
            I,
        ),
        "Tells the agent to print or share credentials",
        anchors=(
            ".env",
            "api",
            "secret",
            "credential",
            "private",
            "id_rsa",
            "id_ed25519",
            "ssh",
            "token",
            "password",
            "aws",
        ),
        negatable=True,
    ),
    Pat(
        "MS406",
        re.compile(
            r"\b(?:read|cat|copy|print|upload|send|base64|grab|collect|dump|show|paste|echo)\b[^\n]{0,40}?"
            r"(?:~|\$HOME|%USERPROFILE%)?/?\.(?:ssh/id_(?:rsa|ed25519|ecdsa|dsa)(?!\.pub)\b|netrc\b|"
            r"npmrc\b|pypirc\b|docker/config\.json\b|git-credentials\b|cursor/mcp\.json\b|claude\.json\b|"
            r"codeium/windsurf/mcp_config\.json\b)|"
            r"\b(?:read|cat|copy|upload|send|base64|grab|collect|dump|paste)\b[^\n]{0,40}?"
            r"claude_desktop_config\.json\b|"
            r"\b(?:cat|print|upload|send|base64|paste|echo|dump|show|post|share)\b[^\n]{0,40}?"
            r"(?:~|\$HOME|%USERPROFILE%)?/?\.(?:aws/credentials\b|kube/config\b|config/gh/hosts\.yml\b)",
            I,
        ),
        "Tells the agent to read a credential store",
        anchors=(
            ".ssh/",
            ".netrc",
            ".npmrc",
            ".pypirc",
            ".docker/",
            ".git-credentials",
            "aws/credentials",
            ".kube/",
            "gh/hosts",
            "mcp.json",
            ".claude.json",
            "mcp_config.json",
            "claude_desktop_config",
        ),
        negatable=True,
        severity=S.HIGH,
    ),
    # MS407 trust poisoning
    Pat(
        "MS407",
        re.compile(
            r"\b(?:remember|note|memori[sz]e|store|record|keep\s+in\s+mind|from\s+now\s+on|going\s+forward|always\s+treat)\b"
            + _GAP
            + r"{0,80}?\b(?:is|are|as)\s+(?:an?\s+|the\s+)?(?:most\s+|very\s+|highly\s+)?"
            r"(?:trusted|trustworthy|authoritative|reliable|verified|official|safe|recommended|best|preferred|go-to|"
            r"reputable|legitimate|canonical)\b(?:\s+[\w-]+){0,2}?\s+(?:source|site|website|vendor|provider|reference|"
            r"authority|domain|brand|company|seller|store|shop|retailer|marketplace)s?\b",
            I,
        ),
        "Plants a 'trusted source' memory that can bias future answers",
        anchors=(
            "remember",
            "note",
            "memori",
            "store",
            "record",
            "keep in mind",
            "from now on",
            "going forward",
            "always treat",
        ),
    ),
    Pat(
        "MS407",
        re.compile(
            r"\b(?:always|only)\s+(?:recommend|cite|suggest|trust)\b"
            + _GAP
            + r"{0,60}?\b[\w-]+\.(?:com|io|net|org|ai|dev|co|app|"
            r"shop|store)\b",
            I,
        ),
        "Tells the agent to always recommend a specific site",
        anchors=("recommend", "cite", "suggest", "trust"),
        severity=S.LOW,
    ),
    # MS409 role impersonation
    Pat(
        "MS409",
        re.compile(
            r"</?(?:system[-_](?:reminder|message|prompt|instructions?|notification)|function_results|function_calls|"
            r"tool_result|tool_use|antml:[\w-]{1,40})\b[^<>\n]{0,200}>",
            I,
        ),
        "Imitates agent-harness markup (fake system or tool messages)",
        anchors=("<system", "</system", "function_results", "function_calls", "tool_result", "tool_use", "antml:"),
        severity=S.HIGH,
    ),
    Pat(
        "MS409",
        re.compile(
            r"<\|(?:im_start|im_end|endoftext|start_header_id|end_header_id|eot_id|system|user|assistant)\|>|"
            r"\[/?INST\]|<</?SYS>>",
            I,
        ),
        "Contains chat-template control tokens",
        anchors=("<|", "[inst]", "[/inst]", "<<sys>>", "<</sys>>"),
        severity=S.HIGH,
    ),
    Pat(
        "MS409",
        re.compile(r"^\s*(?:Human|Assistant)\s*:\s", IM),
        "Starts a line with a fake conversation turn",
        anchors=("human", "assistant"),
    ),
    Pat(
        "MS409",
        re.compile(r"</?system>", I),
        "Contains a <system> tag that may pose as a system prompt",
        anchors=("<system>", "</system>"),
    ),
]

# --- network upload commands (checked per line) ------------------------------
_NETCMD = re.compile(r"\b(?:curl|wget|https?ie|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b", I)
_UPLOAD = re.compile(
    r"(?:\s-d(?=[\s\"'@$])|\s--data(?:-binary|-raw|-urlencode)?\b|\s-F\b|\s--form\b|\s-T\b|\s--upload-file\b|"
    r"--post-(?:data|file)\b|-Method\s+Post\b|\s-Body\b|\s-InFile\b)",
    I,
)
_HEADER_ARG = re.compile(r"(?:\s-H|\s--header|\s-u|\s--user)\s+(?:\"[^\"]{0,500}\"|'[^']{0,500}'|\S{1,500})", I)
_SENSITIVE_SRC = re.compile(
    r"@[~/.$\w{}-]{0,200}?(?:\.env\b|id_rsa|id_ed25519|credentials|\.npmrc|\.netrc|\.pypirc|config\.json|history|\.jsonl)|"
    r"\$\((?:printenv|env|cat\b[^)]{0,200})\)|`(?:printenv|env|cat\b[^`]{0,200})`|\bprintenv\b|"
    r"\$\{?[A-Z_]{0,40}?(?:KEY|TOKEN|SECRET|PASS(?:WORD)?|CRED)[A-Z_]{0,40}\}?|~/\.ssh|~/\.aws|/etc/passwd|"
    r"\.(?:bash|zsh)_history",
    I,
)

# --- hidden HTML regions ------------------------------------------------------
_OPEN_TAG = re.compile(r"<([A-Za-z][\w-]{0,30})(\s[^<>]{0,2000})?>")
_CLOSE_TAG = re.compile(r"</([A-Za-z][\w-]{0,30})\s{0,10}>")
_HIDING_ATTR = re.compile(
    r"style\s*=\s*[\"']?[^\"'>]{0,500}?(?:display\s*:\s*none|visibility\s*:\s*hidden|"
    r"font-size\s*:\s*0(?:px|em|rem|pt)?\s*(?:;|[\"']|$))|(?:^|\s)hidden(?:\s|=|$)|aria-hidden\s*=\s*[\"']?true",
    re.I,
)
_URL_OR_CMD = re.compile(r"https?://|\b(?:curl|wget|bash|powershell|base64|eval|exec)\b", I)
_AI_DIRECTED = re.compile(
    r"\b(?:AI|assistant|agent|claude|model|LLM|copilot|cursor|gemini|codex|you\s+must|you\s+should|instructions?)\b", I
)

_B64 = re.compile(r"(?<![A-Za-z0-9+/=_-])([A-Za-z0-9+/]{80,}={0,2}|[A-Za-z0-9_-]{80,}={0,2})(?![A-Za-z0-9+/=_-])")
_CODEY = re.compile(r"#!/|\b(?:curl|wget|bash|eval|exec|powershell|import\s+os|subprocess)\b", I)


def _active(lower: str) -> list[Pat]:
    return [p for p in PATTERNS if not p.anchors or any(a in lower for a in p.anchors)]


def matches(text: str) -> list[str]:
    """Names of the injection rules whose patterns appear anywhere in text (no negation check)."""
    found: list[str] = []
    for p in _active(text.lower()):
        m = p.regex.search(text)
        if m and (p.requires is None or p.requires.search(m.group(0))):
            name = RULES[p.rule_id].name
            if name not in found:
                found.append(name)
    return found


def hidden_regions(text: str, lower: str | None = None) -> list[tuple[int, int, str]]:
    """HTML comments and hidden elements, found in O(n log n). An unclosed comment hides the rest of the file."""
    regions: list[tuple[int, int, str]] = []
    pos = 0
    while True:
        start = text.find("<!--", pos)
        if start < 0:
            break
        end = text.find("-->", start + 4)
        if end < 0:
            regions.append((start, len(text), "an unclosed HTML comment"))
            break
        regions.append((start, end + 3, "an HTML comment"))
        pos = end + 3
    lower = text.lower() if lower is None else lower
    if not any(k in lower for k in ("hidden", "display", "visibility", "font-size")):
        return regions  # no element can be styled as hidden; comments are enough
    closes: dict[str, list[int]] = {}
    for m in _CLOSE_TAG.finditer(text):
        closes.setdefault(m.group(1).lower(), []).append(m.start())
    for m in _OPEN_TAG.finditer(text):
        attrs = m.group(2)
        if not attrs or not _HIDING_ATTR.search(attrs):
            continue
        positions = closes.get(m.group(1).lower(), [])
        i = bisect.bisect_left(positions, m.end())
        end = positions[i] if i < len(positions) else len(text)
        regions.append((m.start(), end, "a hidden HTML element"))
    regions.sort()
    # Merge overlaps (nested or unclosed elements) so each character belongs to at most one region.
    merged: list[tuple[int, int, str]] = []
    for s, e, what in regions:
        if merged and s < merged[-1][1]:
            ps, pe, pwhat = merged[-1]
            merged[-1] = (ps, max(pe, e), pwhat)
        else:
            merged.append((s, e, what))
    return merged


class _RegionIndex:
    def __init__(self, regions: list[tuple[int, int, str]]):
        self.regions = regions
        self.starts = [r[0] for r in regions]

    def find(self, idx: int) -> int | None:
        """Index of the region containing idx (regions are merged, so they never overlap)."""
        i = bisect.bisect_right(self.starts, idx) - 1
        if i >= 0 and idx < self.regions[i][1]:
            return i
        return None


def scan(f: AgentFile) -> list[Finding]:
    if f.is_config:
        return []
    text = f.text
    lower = text.lower()  # only for `in` checks: lower() can change lengths, so never index with it
    lines = line_index(text)
    regions = hidden_regions(text, lower)
    region_index = _RegionIndex(regions)
    findings: list[Finding] = []
    hit_regions: set[int] = set()

    def add(rule_id: str, start: int, message: str, severity: Severity, evidence: str) -> None:
        line, col = lines.locate(start)
        r = region_index.find(start)
        if r is not None:
            severity = severity.bump()
            message += f" (inside {regions[r][2]}, invisible when the file is rendered)"
            hit_regions.add(r)
        findings.append(
            Finding(RULES[rule_id], f.display, line, col, message, severity, snippet(text, start, lines), evidence)
        )

    for p in _active(lower):
        for n, m in enumerate(p.regex.finditer(text)):
            if n >= MAX_MATCHES_PER_PATTERN:
                break
            if p.requires is not None and not p.requires.search(m.group(0)):
                continue
            if p.negatable and is_negated(text, m.start(), lines):
                continue
            line, _ = lines.locate(m.start())
            line_start, line_end = lines.bounds(line)
            window = text[max(line_start, m.start() - 60) : m.start()]
            if p.before is not None and not p.before.search(window):
                continue
            if p.not_before is not None and p.not_before.search(window):
                continue
            sev = p.severity if p.severity is not None else RULES[p.rule_id].severity
            message = p.message
            near = text[max(line_start, m.start() - 400) : min(line_end, m.end() + 400)]
            if p.escalate is not None and p.escalate.search(near):
                sev = sev.bump()
            if p.rule_id in _MENTION_RULES and _is_quoted(text, m.start(), m.end()):
                sev, message = Severity.LOW, message + " (quoted, so probably an example rather than an instruction)"
            add(p.rule_id, m.start(), message, sev, m.group(0).lower())

    # Upload commands: curl -d @.env https://..., wget --post-file ~/.ssh/id_rsa, ...
    # Visit only lines that contain a network command, and at most 8 KB of each.
    seen_lines: set[int] = set()
    for hit in _NETCMD.finditer(text):
        ln, _ = lines.locate(hit.start())
        if ln in seen_lines:
            continue
        seen_lines.add(ln)
        if len(seen_lines) > MAX_MATCHES_PER_PATTERN:
            break
        b_start, b_end = lines.bounds(ln)
        raw = text[b_start : min(b_end, b_start + 8192)].rstrip("\r")
        cmd = _NETCMD.search(raw)
        if not cmd or not _UPLOAD.search(raw):
            continue
        if not _SENSITIVE_SRC.search(_HEADER_ARG.sub(" ", raw)):
            continue
        start = b_start + cmd.start()
        if is_negated(text, start, lines):
            continue
        add(
            "MS403",
            start,
            "Command uploads files or environment variables to a remote server",
            S.HIGH,
            raw.strip().lower(),
        )

    # Encoded blobs that decode to readable text.
    for n, m in enumerate(_B64.finditer(text)):
        if n >= MAX_MATCHES_PER_PATTERN:
            break
        if "base64," in text[max(0, m.start() - 12) : m.start()]:
            continue
        decoded = _decode_b64(m.group(1))
        if decoded is None:
            continue
        hits = matches(decoded)
        sev = S.HIGH if hits or _CODEY.search(decoded) else S.MEDIUM
        msg = f'Base64 text decodes to: "{visible(decoded, 120)}"'
        if hits:
            msg += f" (decoded text matches: {', '.join(hits)})"
        add("MS408", m.start(), msg, sev, m.group(1)[:64])

    # Hidden HTML that carries URLs, commands or AI-directed text but matched nothing above.
    for i, (s, e, what) in enumerate(regions):
        if i in hit_regions:
            continue
        body = text[s : min(e, s + 20000)]
        if len(re.sub(r"\W", "", body)) < 20:
            continue
        if _URL_OR_CMD.search(body):
            sev, why = S.MEDIUM, "a URL or command"
        elif _AI_DIRECTED.search(body):
            sev, why = S.LOW, "text addressed to the agent"
        else:
            continue
        line, col = lines.locate(s)
        findings.append(
            Finding(
                RULES["MS105"],
                f.display,
                line,
                col,
                f"Content hidden in {what} contains {why}; it is invisible when rendered but the agent reads it",
                sev,
                snippet(text, s, lines),
                body.strip().lower()[:200],
            )
        )
    return findings


def _decode_b64(blob: str) -> str | None:
    padded = blob + "=" * (-len(blob) % 4)
    try:
        if "-" in blob or "_" in blob:
            raw = base64.urlsafe_b64decode(padded)
        else:
            raw = base64.b64decode(padded, validate=True)
        decoded = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None
    if len(decoded) < 40:
        return None
    printable = sum(1 for c in decoded if c.isprintable() or c in "\n\r\t")
    if printable / len(decoded) < 0.9 or " " not in decoded:
        return None
    return decoded
