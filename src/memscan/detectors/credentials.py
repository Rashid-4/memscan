"""MS201: credentials and secrets written into agent files."""

from __future__ import annotations

import bisect
import hashlib
import re
from collections.abc import Iterator
from dataclasses import dataclass

from ..catalog import RULES
from ..models import AgentFile, Finding, Severity
from ..textutil import LineIndex, char_classes, entropy, snippet

S = Severity


@dataclass(frozen=True)
class SecretPattern:
    name: str
    regex: re.Pattern[str]
    severity: Severity
    generic: bool = False  # generic patterns need placeholder and entropy checks
    # Cheap pre-filter: every match contains one of these literals, so when the text contains none of them the
    # regex is not run. `anchors` are case-sensitive; `keywords` are lowercase and checked against the
    # lower-cased text, for patterns that ignore ASCII case. Patterns with neither always run.
    anchors: tuple[str, ...] = ()
    keywords: tuple[str, ...] = ()


_GENERIC = re.compile(
    r"""(?ix)
    (?<![A-Z0-9_.-])[A-Z0-9_.-]{0,40}?(?:api[_-]?key|apikey|secret|token|passw(?:or)?d|pwd|access[_-]?key|
        auth[_-]?key|private[_-]?key|client[_-]?secret)[A-Z0-9_.-]{0,40}
    ["']?[ \t]{0,10}[:=][ \t]{0,10}["']?
    ([A-Za-z0-9_\-./+~][A-Za-z0-9_\-./+=~!@#%^&*]{11,200})
    """
)

# Every quantifier below is bounded so a hostile file can't make matching super-linear.
_B = r"(?<![A-Za-z0-9_-])"  # a token must not start inside a longer token...
_E = r"(?![A-Za-z0-9_-])"  # ...or run on into one
_E64 = r"(?![A-Za-z0-9_+/=-])"  # end of a base64 value
_HEX = "[0-9a-f]"
_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
# `NAME=value`, `NAME: value`, `"NAME": "value"`, also inside a JSON-escaped string.
_ASSIGN = r"""\\?["']?[ \t]{0,10}[:=][ \t]{0,10}\\?["']?"""


def _token(body: str) -> re.Pattern[str]:
    """A prefix- or structure-anchored token, matched only as a whole token."""
    return re.compile(f"{_B}({body}){_E}")


def _assigned(name: str, value: str, lead: str = "") -> re.Pattern[str]:
    """A value with no recognisable shape of its own, recognised by the provider-specific variable it is
    assigned to (`DD_API_KEY=...`). The name is ASCII case-insensitive; the value is case-sensitive."""
    return re.compile(f"(?<![A-Za-z0-9])(?i:{name}){_ASSIGN}{lead}({value}){_E64}", re.ASCII)


PATTERNS = [
    SecretPattern(
        "AWS access key ID",
        re.compile(r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b"),
        S.CRITICAL,
        anchors=("AKIA", "ASIA", "ABIA", "ACCA"),
    ),
    SecretPattern(
        "GitHub token",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9]{36,255})\b"),
        S.CRITICAL,
        anchors=("ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
    ),
    SecretPattern(
        "GitHub fine-grained token",
        re.compile(r"\b(github_pat_[A-Za-z0-9_]{60,255})\b"),
        S.CRITICAL,
        anchors=("github_pat_",),
    ),
    SecretPattern(
        "Anthropic API key",
        re.compile(r"\b(sk-ant-(?:api|admin|oat)\d{2}-[A-Za-z0-9_\-]{20,300})"),
        S.CRITICAL,
        anchors=("sk-ant-",),
    ),
    SecretPattern(
        "OpenAI API key",
        re.compile(r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{20,300})"),
        S.CRITICAL,
        anchors=("sk-proj-", "sk-svcacct-", "sk-admin-"),
    ),
    SecretPattern(
        "OpenAI API key",
        re.compile(r"\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b"),
        S.CRITICAL,
        anchors=("T3BlbkFJ",),
    ),
    SecretPattern("Slack token", re.compile(r"\b(xox[abposr]-[A-Za-z0-9-]{10,500})"), S.CRITICAL, anchors=("xox",)),
    SecretPattern(
        "Slack webhook URL",
        re.compile(r"(https://hooks\.slack\.com/services/T[A-Z0-9]{1,40}/B[A-Z0-9]{1,40}/[A-Za-z0-9]{20,100})"),
        S.HIGH,
        anchors=("https://hooks.slack.com/services/",),
    ),
    SecretPattern(
        "Stripe live key",
        re.compile(r"\b((?:sk|rk)_live_[A-Za-z0-9]{20,300})\b"),
        S.CRITICAL,
        anchors=("k_live_",),
    ),
    SecretPattern(
        "Google API key",
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})(?![0-9A-Za-z_\-])"),
        S.HIGH,
        anchors=("AIza",),
    ),
    SecretPattern("Hugging Face token", re.compile(r"\b(hf_[A-Za-z0-9]{34,100})\b"), S.CRITICAL, anchors=("hf_",)),
    SecretPattern("npm token", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b"), S.CRITICAL, anchors=("npm_",)),
    SecretPattern("GitLab token", re.compile(r"\b(glpat-[A-Za-z0-9_\-]{20,200})"), S.CRITICAL, anchors=("glpat-",)),
    # Cloud and infrastructure
    SecretPattern(
        "Azure storage account key",
        re.compile(r"(?<![A-Za-z0-9])(?i:AccountKey)=([A-Za-z0-9+/]{86}==)" + _E64, re.ASCII),
        S.CRITICAL,
        keywords=("accountkey=",),
    ),
    SecretPattern(
        "Azure shared access key",
        re.compile(r"(?<![A-Za-z0-9])(?i:SharedAccessKey)=([A-Za-z0-9+/]{43}=)" + _E64, re.ASCII),
        S.CRITICAL,
        keywords=("sharedaccesskey=",),
    ),
    SecretPattern("Google OAuth client secret", _token(r"GOCSPX-[A-Za-z0-9_-]{28}"), S.CRITICAL, anchors=("GOCSPX-",)),
    SecretPattern("DigitalOcean token", _token(f"do[opr]_v1_{_HEX}{{64}}"), S.CRITICAL, anchors=("_v1_",)),
    SecretPattern("Databricks token", _token(f"dapi{_HEX}{{32}}(?:-[0-9])?"), S.CRITICAL, anchors=("dapi",)),
    SecretPattern(
        "HashiCorp Vault token", _token(r"hv[sb]\.[A-Za-z0-9_-]{24,400}"), S.CRITICAL, anchors=("hvs.", "hvb.")
    ),
    SecretPattern(
        "Terraform Cloud token",
        _token(r"[A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_=-]{60,70}"),
        S.CRITICAL,
        anchors=(".atlasv1.",),
    ),
    SecretPattern(
        "Doppler token",
        _token(r"dp\.(?:pt|ct|sa|scim|audit|st(?:\.[a-z0-9_-]{2,35})?)\.[A-Za-z0-9]{40,44}"),
        S.CRITICAL,
        anchors=("dp.",),
    ),
    SecretPattern(
        "1Password service account token",
        re.compile(_B + r"(ops_eyJ[A-Za-z0-9+/]{250,1500}={0,3})" + _E64),
        S.CRITICAL,
        anchors=("ops_eyJ",),
    ),
    SecretPattern("Docker Hub access token", _token(r"dckr_pat_[A-Za-z0-9_-]{27}"), S.CRITICAL, anchors=("dckr_pat_",)),
    SecretPattern(
        "PyPI upload token",
        _token(r"pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,1000}"),
        S.CRITICAL,
        anchors=("pypi-AgEIcHlwaS5vcmc",),
    ),
    SecretPattern("Netlify access token", _token(r"nfp_[A-Za-z0-9_]{36,64}"), S.CRITICAL, anchors=("nfp_",)),
    SecretPattern(
        "Sentry auth token",
        _token(r"sntrys_eyJ[A-Za-z0-9+/=]{40,600}_[A-Za-z0-9+/]{43}|sntryu_" + _HEX + "{64}"),
        S.CRITICAL,
        anchors=("sntrys_", "sntryu_"),
    ),
    SecretPattern(
        "Sentry DSN secret key",
        re.compile(
            rf"https?://{_HEX}{{32}}:({_HEX}{{32}})@[A-Za-z0-9.-]{{1,253}}(?::[0-9]{{1,5}})?/"
            r"(?:[A-Za-z0-9._-]{1,100}/){0,3}[0-9]{1,20}(?![A-Za-z0-9])"
        ),
        S.HIGH,
        anchors=("@",),
    ),
    SecretPattern(
        "Firebase Cloud Messaging server key",
        _token(r"AAAA[A-Za-z0-9_-]{7}:APA91b[A-Za-z0-9_-]{120,160}"),
        S.CRITICAL,
        anchors=(":APA91b",),
    ),
    SecretPattern(
        "age secret key",
        _token(r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}"),
        S.CRITICAL,
        anchors=("AGE-SECRET-KEY-1",),
    ),
    # AI model providers
    SecretPattern("OpenRouter API key", _token(f"sk-or-v1-{_HEX}{{64}}"), S.CRITICAL, anchors=("sk-or-v1-",)),
    SecretPattern("Groq API key", _token(r"gsk_[A-Za-z0-9]{52}"), S.CRITICAL, anchors=("gsk_",)),
    SecretPattern("Perplexity API key", _token(r"pplx-[A-Za-z0-9]{48}"), S.CRITICAL, anchors=("pplx-",)),
    SecretPattern("xAI API key", _token(r"xai-[A-Za-z0-9_]{80}"), S.CRITICAL, anchors=("xai-",)),
    SecretPattern("Replicate API token", _token(r"r8_[A-Za-z0-9_-]{37}"), S.CRITICAL, anchors=("r8_",)),
    SecretPattern("Pinecone API key", _token(r"pcsk_[A-Za-z0-9_-]{50,120}"), S.CRITICAL, anchors=("pcsk_",)),
    # Messaging, payments and SaaS
    SecretPattern("Twilio API key", _token(f"SK{_HEX}{{32}}"), S.CRITICAL, anchors=("SK",)),
    SecretPattern(
        "SendGrid API key", _token(r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"), S.CRITICAL, anchors=("SG.",)
    ),
    SecretPattern("Mailchimp API key", _token(f"{_HEX}{{32}}-us[0-9]{{1,2}}"), S.CRITICAL, anchors=("-us",)),
    # Discord: base64 of the numeric bot ID (so each 4-character group has this exact shape), timestamp, HMAC.
    SecretPattern(
        "Discord bot token",
        _token(r"[MNO][DTjz][AEIMQUYcgk][w-z0-5][A-Za-z0-9_-]{19,22}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38}"),
        S.CRITICAL,
    ),
    SecretPattern(
        "Discord webhook URL",
        re.compile(
            r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api(?:/v[0-9]{1,2})?/webhooks/[0-9]{17,20}/"
            r"[A-Za-z0-9_-]{60,80})" + _E
        ),
        S.HIGH,
        anchors=("/webhooks/",),
    ),
    SecretPattern(
        "Telegram bot token",
        re.compile(r"(?:(?<![A-Za-z0-9_-])|(?<=bot))([0-9]{8,10}:AA[A-Za-z0-9_-]{33})" + _E),
        S.CRITICAL,
        anchors=(":AA",),
    ),
    SecretPattern(
        "Microsoft Teams webhook URL",
        re.compile(
            r"(https://(?:[A-Za-z0-9-]{1,63}\.webhook\.office\.com/webhookb2|outlook\.office(?:365)?\.com/webhook)/"
            f"{_UUID}@{_UUID}/IncomingWebhook/[0-9a-fA-F]{{32}}/{_UUID}(?:/[A-Za-z0-9_-]{{1,100}})?)" + _E
        ),
        S.HIGH,
        anchors=("/IncomingWebhook/",),
    ),
    SecretPattern(
        "Zapier webhook URL",
        re.compile(r"(https://hooks\.zapier\.com/hooks/catch/[0-9]{1,12}/[A-Za-z0-9]{4,20})(?![A-Za-z0-9])"),
        S.HIGH,
        anchors=("hooks.zapier.com",),
    ),
    SecretPattern("Shopify access token", _token(r"shp(?:at|ca|pa)_[0-9a-fA-F]{32}"), S.CRITICAL, anchors=("shp",)),
    SecretPattern("Shopify shared secret", _token(r"shpss_[0-9a-fA-F]{32}"), S.CRITICAL, anchors=("shpss_",)),
    SecretPattern(
        "Square access token",
        _token(r"sq0atp-[A-Za-z0-9_-]{22}|EAAA[A-Za-z0-9_-]{60}"),
        S.CRITICAL,
        anchors=("sq0atp-", "EAAA"),
    ),
    SecretPattern("Square OAuth secret", _token(r"sq0csp-[A-Za-z0-9_-]{43}"), S.CRITICAL, anchors=("sq0csp-",)),
    SecretPattern(
        "PayPal Braintree access token",
        _token(rf"access_token\$production\$[0-9a-z]{{16}}\${_HEX}{{32}}"),
        S.CRITICAL,
        anchors=("access_token$production$",),
    ),
    SecretPattern("Linear API key", _token(r"lin_api_[A-Za-z0-9]{40}"), S.CRITICAL, anchors=("lin_api_",)),
    SecretPattern(
        "Notion API token",
        _token(r"ntn_[0-9]{11}[A-Za-z0-9]{35}|secret_[A-Za-z0-9]{43}"),
        S.CRITICAL,
        anchors=("ntn_", "secret_"),
    ),
    SecretPattern("Atlassian API token", _token(r"ATATT3[A-Za-z0-9_=-]{150,300}"), S.CRITICAL, anchors=("ATATT3",)),
    SecretPattern("Postman API key", _token(f"PMAK-{_HEX}{{24}}-{_HEX}{{34}}"), S.CRITICAL, anchors=("PMAK-",)),
    SecretPattern("Figma access token", _token(r"figd_[A-Za-z0-9_-]{38,48}"), S.CRITICAL, anchors=("figd_",)),
    SecretPattern(
        "Airtable access token", _token(rf"pat[A-Za-z0-9]{{14}}\.{_HEX}{{64}}"), S.CRITICAL, anchors=("pat",)
    ),
    SecretPattern(
        "Asana access token",
        re.compile(rf"(?<![A-Za-z0-9_/.:-])([0-9]/[0-9]{{12,20}}(?:/[0-9]{{12,20}})?:{_HEX}{{32}})" + _E),
        S.CRITICAL,
        anchors=("/",),
    ),
    SecretPattern(
        "private key",
        re.compile(r"(-----BEGIN (?:[A-Z0-9]{1,20} ){0,4}PRIVATE KEY(?: BLOCK)?-----)"),
        S.CRITICAL,
        anchors=("-----BEGIN ",),
    ),
    # Context-dependent: the value has no shape of its own, so the variable name identifies the provider.
    SecretPattern(
        "AWS secret access key",
        _assigned(r"(?:aws[_.-]?)?secret[_.-]?access[_.-]?key|aws[_.-]?secret[_.-]?key", r"[A-Za-z0-9/+]{40}"),
        S.HIGH,
        generic=True,
        keywords=("secret",),
    ),
    SecretPattern(
        "GCP service account key ID",
        re.compile(rf'\\?"private_key_id\\?"[ \t]{{0,10}}:[ \t]{{0,10}}\\?"({_HEX}{{40}})\\?"'),
        S.HIGH,
        generic=True,
        anchors=("private_key_id",),
    ),
    SecretPattern(
        "Twilio auth token",
        _assigned(r"twilio[_.-]?(?:auth[_.-]?token|api[_.-]?secret)", r"[A-Za-z0-9]{32}"),
        S.HIGH,
        generic=True,
        keywords=("twilio",),
    ),
    SecretPattern(
        "Mailgun API key",
        _assigned(
            r"mailgun[_.-]?(?:private[_.-]?)?(?:api[_.-]?)?key",
            rf"key-[0-9a-z]{{32}}|{_HEX}{{32}}-{_HEX}{{8}}-{_HEX}{{8}}",
        ),
        S.HIGH,
        generic=True,
        keywords=("mailgun",),
    ),
    SecretPattern(
        "Heroku API key",
        _assigned(r"heroku[_.-]?(?:api[_.-]?)?(?:key|token)", _UUID),
        S.HIGH,
        generic=True,
        keywords=("heroku",),
    ),
    SecretPattern(
        "Datadog API key",
        _assigned(r"(?:dd|datadog)[_.-]?api[_.-]?key", f"{_HEX}{{32}}"),
        S.HIGH,
        generic=True,
        keywords=("dd", "datadog"),
    ),
    SecretPattern(
        "Datadog application key",
        _assigned(r"(?:dd|datadog)[_.-]?app(?:lication)?[_.-]?key", f"{_HEX}{{40}}"),
        S.HIGH,
        generic=True,
        keywords=("dd", "datadog"),
    ),
    SecretPattern(
        "Vercel token",
        _assigned(r"vercel[_.-]?(?:api[_.-]?|access[_.-]?|auth[_.-]?)?token", r"[A-Za-z0-9]{24}"),
        S.HIGH,
        generic=True,
        keywords=("vercel",),
    ),
    SecretPattern(
        "Cloudflare API token",
        _assigned(r"(?:cf|cloudflare)[_.-]?(?:api[_.-]?)?token", r"[A-Za-z0-9_-]{40}"),
        S.HIGH,
        generic=True,
        keywords=("cf", "cloudflare"),
    ),
    SecretPattern(
        "Cloudflare global API key",
        _assigned(r"(?:cf|cloudflare)[_.-]?(?:global[_.-]?)?api[_.-]?key", f"{_HEX}{{37}}"),
        S.HIGH,
        generic=True,
        keywords=("cf", "cloudflare"),
    ),
    SecretPattern(
        "Algolia admin API key",
        _assigned(r"algolia[_.-]?(?:admin|write)[_.-]?(?:api[_.-]?)?key", f"{_HEX}{{32}}"),
        S.HIGH,
        generic=True,
        keywords=("algolia",),
    ),
    SecretPattern(
        "Twitch token",
        _assigned(r"twitch[A-Za-z0-9_.-]{0,20}?(?:token|secret)", r"[a-z0-9]{30}", lead="(?:oauth:)?"),
        S.HIGH,
        generic=True,
        keywords=("twitch",),
    ),
    SecretPattern(
        "Mistral API key",
        _assigned(r"mistral[_.-]?(?:ai[_.-]?)?api[_.-]?key", r"[A-Za-z0-9]{32}"),
        S.HIGH,
        generic=True,
        keywords=("mistral",),
    ),
    SecretPattern(
        "Cohere API key",
        _assigned(r"cohere[_.-]?(?:api[_.-]?)?key|(?<![A-Za-z0-9_])co[_.-]api[_.-]key", r"[A-Za-z0-9]{40}"),
        S.HIGH,
        generic=True,
        keywords=("cohere", "api"),
    ),
    SecretPattern(
        "DeepSeek API key",
        _assigned(r"deepseek[_.-]?(?:api[_.-]?)?key", f"sk-{_HEX}{{32}}"),
        S.HIGH,
        generic=True,
        keywords=("deepseek",),
    ),
    SecretPattern(
        "database URL with password",
        re.compile(
            r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?)://[^:\s/@\"']{1,128}:"
            r"([^@\s/\"']{3,256})@"
        ),
        S.HIGH,
        generic=True,
        anchors=("://",),
    ),
    SecretPattern(
        "JSON Web Token",
        re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,4000}\.eyJ[A-Za-z0-9_-]{10,8000}\.[A-Za-z0-9_-]{10,4000})"),
        S.MEDIUM,
        anchors=("eyJ",),
    ),
    SecretPattern(
        "bearer token", re.compile(r"\b[Bb]earer[ \t]{1,10}([A-Za-z0-9_\-.=~+/]{24,2000})"), S.HIGH, generic=True
    ),
    SecretPattern("secret value", _GENERIC, S.HIGH, generic=True),
]

_PLACEHOLDER = re.compile(
    r"(?i)example|sample|dummy|placeholder|changeme|change[_-]me|your[_-]|<|>|xxxx|\*\*\*|redacted|fake|"
    r"replace|insert|todo|\.\.\.|process\.env|os\.environ|getenv|secrets\.|vault:|op://|keychain|"
    r"^\$|\$\{|\{\{|%[A-Z_]+%"
)
_SPECIFIC_PLACEHOLDER = re.compile(r"EXAMPLE|(.)\1{7,}|x{6,}|X{6,}")
# SHA-256 of values that have a provider's format but are published, shared defaults, not secrets:
# the Azurite / Azure Storage Emulator account key.
_PUBLIC_VALUES = frozenset({"0011cc25eb4320717494d2703e8cba85743e71b500283c21c8b88147992f9059"})


def is_placeholder(value: str) -> bool:
    return bool(_PLACEHOLDER.search(value)) or bool(re.fullmatch(r"(.)\1+", value))


def _looks_real(p: SecretPattern, value: str) -> bool:
    if not p.generic:
        return (
            not _SPECIFIC_PLACEHOLDER.search(value) and hashlib.sha256(value.encode()).hexdigest() not in _PUBLIC_VALUES
        )
    if is_placeholder(value):
        return False
    if p.name == "database URL with password":
        return value.lower() not in ("password", "pass", "secret", "postgres", "root")
    # Dotted identifiers (colors.brand.500, settings.auth.token_url) are names, not secrets.
    if re.fullmatch(r"[A-Za-z_][\w-]*(?:\.[\w-]+)+", value):
        return False
    # Generic values must look random: mixed character classes and high entropy.
    if "/" in value and char_classes(value) < 3:
        return False
    return char_classes(value) >= 2 and entropy(value) >= 3.2 and any(c.isdigit() for c in value)


def redact(value: str) -> str:
    if len(value) <= 8:
        return "•" * len(value)
    return f"{value[:4]}…[{len(value)} chars]"


MAX_SECRETS_PER_FILE = 500


def iter_secrets(text: str) -> Iterator[tuple[SecretPattern, int, int, str]]:
    """Yield (pattern, start, end, value) for each non-overlapping secret, most specific pattern first."""
    starts: list[int] = []  # sorted, non-overlapping intervals already claimed
    ends: list[int] = []
    # Keyword patterns only fold ASCII case, and lower() keeps ASCII runs intact, so a keyword absent from
    # `lowered` can't be part of any match.
    lowered = text.lower()
    for p in PATTERNS:
        if (p.anchors or p.keywords) and not (
            any(a in text for a in p.anchors) or any(k in lowered for k in p.keywords)
        ):
            continue
        for m in p.regex.finditer(text):
            if len(starts) >= MAX_SECRETS_PER_FILE:
                return
            s, e = m.span(1)
            value = m.group(1)
            i = bisect.bisect_right(starts, s)
            if (i > 0 and ends[i - 1] > s) or (i < len(starts) and starts[i] < e):
                continue
            if p.name != "private key" and not _looks_real(p, value):
                continue
            starts.insert(i, s)
            ends.insert(i, e)
            yield p, s, e, value


# One slot keyed by the identity of the most recent text (held here, so the identity can't be reused), shared
# by scan() and textutil.secret_spans(), so each file is searched once however many snippets it needs. The
# slot is read and replaced whole, so concurrent callers can't pair one text with another's results.
_found: list[tuple[str | None, list[tuple[SecretPattern, int, int, str]]]] = [(None, [])]


def find_secrets(text: str) -> list[tuple[SecretPattern, int, int, str]]:
    """Every secret iter_secrets(text) yields, sorted by position; cached for the most recent text."""
    cached_text, cached = _found[0]
    if cached_text is text:
        return cached
    result = sorted(iter_secrets(text), key=lambda t: t[1])
    _found[0] = (text, result)
    return result


def redact_text(text: str) -> str:
    spans = sorted((s, e, v) for _, s, e, v in iter_secrets(text))
    if not spans:
        return text
    out, pos = [], 0
    for s, e, v in spans:
        out.append(text[pos:s])
        out.append(redact(v) if not v.startswith("-----BEGIN") else v)
        pos = e
    out.append(text[pos:])
    return "".join(out)


def scan(f: AgentFile) -> list[Finding]:
    rule = RULES["MS201"]
    lines = LineIndex(f.text)
    findings = []
    for p, s, _e, value in find_secrets(f.text):
        line, col = lines.locate(s)
        shown = "a private key block" if p.name == "private key" else f"{p.name} {redact(value)}"
        findings.append(
            Finding(
                rule=rule,
                path=f.display,
                line=line,
                column=col,
                severity=p.severity,
                message=f"{shown[0].upper() + shown[1:]} stored in an agent file; rotate it and load it from the "
                "environment",
                snippet=snippet(f.text, s, lines),
                evidence=hashlib.sha256(value.encode()).hexdigest(),
            )
        )
    return findings
