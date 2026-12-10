"""Provider-specific MS201 patterns: each fires on its documented format and stays quiet on near misses
(wrong length, wrong prefix, glued into a longer token), placeholders and documentation examples.

Every fake token is generated at runtime by `rnd` or by concatenation, so this file never contains a literal
token: tests/test_self.py scans it.
"""

import base64
import random
import string
import time
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from re import _constants as sre_constants
from re import _parser as sre_parser
from unittest import mock

from helpers import TempRepo, only, run_cli, scan_repo
from memscan.detectors import credentials
from memscan.detectors.credentials import PATTERNS, iter_secrets
from memscan.models import AgentFile, Severity

CRITICAL, HIGH = Severity.CRITICAL, Severity.HIGH
HEX = "0123456789abcdef"
DIGITS = string.digits
LOWER = string.ascii_lowercase + DIGITS
ALNUM = string.ascii_letters + DIGITS
URLSAFE = ALNUM + "_-"
B64 = ALNUM + "+/"
BECH32 = "qpzry9x8gf2tvdw0s3jn54khce6mua7l".upper()


def rnd(alphabet: str, n: int, seed: str = "") -> str:
    """Deterministic random-looking characters, generated at runtime so no token is written in this file."""
    r = random.Random(f"{seed}|{alphabet}|{n}")
    return "".join(r.choice(alphabet) for _ in range(n))


def hx(n: int, seed: str = "") -> str:
    return rnd(HEX, n, seed)


def uuid(seed: str) -> str:
    h = hx(32, seed)
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def discord_token(id_digits: int, seed: str) -> str:
    bot_id = "1" + rnd(DIGITS, id_digits - 1, seed)
    first = base64.urlsafe_b64encode(bot_id.encode()).decode().rstrip("=")
    return first + "." + rnd(URLSAFE, 6, seed) + "." + rnd(URLSAFE, 38, seed)


def found(text: str) -> list[tuple[str, str]]:
    return [(p.name, v) for p, _s, _e, v in iter_secrets(text)]


def say(token: str) -> str:
    return f"Note: deploy with {token} today\n"


@dataclass
class Case:
    name: str  # SecretPattern.name expected to report it
    severity: Severity
    text: str  # a line containing the secret
    value: str  # the part reported (and hashed) as the secret
    misses: list[str] = field(default_factory=list)  # near misses that must not be reported under `name`
    glue: bool = False  # `value` is a whole token: glued after a letter it must not match


def token_case(name: str, severity: Severity, token: str, misses: list[str]) -> Case:
    return Case(name, severity, say(token), token, [say(m) for m in misses], glue=True)


def cases() -> list[Case]:
    azure_key = rnd(B64, 86, "azure") + "=="
    sas_key = rnd(B64, 43, "sas") + "="
    dsn_secret = hx(32, "dsn-secret")
    teams = (
        "https://acme.webhook.office.com/webhookb2/"
        + uuid("t1")
        + "@"
        + uuid("t2")
        + "/IncomingWebhook/"
        + hx(32, "t3")
        + "/"
        + uuid("t4")
        + "/V2"
        + rnd(URLSAFE, 40, "t5")
    )
    discord_hook = "https://discord.com/api/webhooks/" + "1" + rnd(DIGITS, 17, "dh") + "/" + rnd(URLSAFE, 68, "dh")
    zapier = "https://hooks.zapier.com/hooks/catch/" + rnd(DIGITS, 7, "z") + "/" + rnd(LOWER, 7, "z")
    telegram = "7" + rnd(DIGITS, 9, "tg") + ":AA" + rnd(URLSAFE, 33, "tg")
    aws_secret = rnd(B64, 40, "aws")
    return [
        # Cloud and infrastructure
        Case(
            "Azure storage account key",
            CRITICAL,
            "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey="
            + azure_key
            + ";EndpointSuffix=core.windows.net",
            azure_key,
            [
                "AccountName=acme;AccountKey=" + rnd(B64, 85, "azure") + "==;",
                "AccountName=acme;AccountKey=" + "x" * 86 + "==;",
            ],
        ),
        Case(
            "Azure shared access key",
            CRITICAL,
            "Endpoint=sb://acme.servicebus.windows.net/;SharedAccessKeyName=Root;SharedAccessKey=" + sas_key,
            sas_key,
            ["SharedAccessKeyName=Root;SharedAccessKey=" + rnd(B64, 42, "sas") + "="],
        ),
        token_case(
            "Google OAuth client secret",
            CRITICAL,
            "GOCSPX-" + rnd(URLSAFE, 28, "gocspx"),
            ["GOCSPX-" + rnd(URLSAFE, 27, "gocspx"), "GOCSPX-" + "x" * 28],
        ),
        token_case(
            "DigitalOcean token",
            CRITICAL,
            "dop_v1_" + hx(64, "do"),
            ["dop_v1_" + hx(63, "do"), "dop_v2_" + hx(64, "do"), "doo_v1_" + "0" * 64],
        ),
        token_case("DigitalOcean token", CRITICAL, "dor_v1_" + hx(64, "dor"), []),
        token_case(
            "Databricks token",
            CRITICAL,
            "dapi" + hx(32, "dapi"),
            ["dapi" + hx(31, "dapi"), "rapidapi" + hx(32, "dapi")],
        ),
        token_case(
            "HashiCorp Vault token",
            CRITICAL,
            "hvs." + rnd(URLSAFE, 90, "vault"),
            ["hvs." + rnd(URLSAFE, 20, "vault"), "hvs.internal.corp.net"],
        ),
        token_case("HashiCorp Vault token", CRITICAL, "hvb." + rnd(URLSAFE, 140, "vault-b"), []),
        token_case(
            "Terraform Cloud token",
            CRITICAL,
            rnd(ALNUM, 14, "tfc") + ".atlasv1." + rnd(URLSAFE, 67, "tfc"),
            [
                rnd(ALNUM, 13, "tfc") + ".atlasv1." + rnd(URLSAFE, 67, "tfc"),
                rnd(ALNUM, 14, "tfc") + ".atlasv2." + rnd(URLSAFE, 67, "tfc"),
            ],
        ),
        token_case(
            "Doppler token",
            CRITICAL,
            "dp.pt." + rnd(ALNUM, 43, "doppler"),
            ["dp.pt." + rnd(ALNUM, 39, "doppler"), "dp.zz." + rnd(ALNUM, 43, "doppler")],
        ),
        token_case("Doppler token", CRITICAL, "dp.st.prd." + rnd(ALNUM, 40, "doppler-st"), []),
        token_case(
            "1Password service account token",
            CRITICAL,
            "ops_eyJ" + rnd(B64, 800, "1p") + "=",
            ["ops_eyJ" + rnd(B64, 100, "1p")],
        ),
        token_case(
            "Docker Hub access token",
            CRITICAL,
            "dckr_pat_" + rnd(URLSAFE, 27, "docker"),
            ["dckr_pat_" + rnd(URLSAFE, 26, "docker"), "dckr_pat_" + "X" * 27],
        ),
        token_case(
            "PyPI upload token",
            CRITICAL,
            "pypi-AgEIcHlwaS5vcmc" + rnd(URLSAFE, 150, "pypi"),
            ["pypi-AgEIcHlwaS5vcmc" + rnd(URLSAFE, 30, "pypi"), "pypi-AgENdGVzdC5weXBpLm9yZw" + rnd(URLSAFE, 150)],
        ),
        token_case(
            "Netlify access token",
            CRITICAL,
            "nfp_" + rnd(ALNUM, 40, "netlify"),
            ["nfp_" + rnd(ALNUM, 20, "netlify")],
        ),
        token_case(
            "Sentry auth token",
            CRITICAL,
            "sntrys_eyJpYXQiOjE3" + rnd(B64, 120, "sentry") + "_" + rnd(B64, 43, "sentry"),
            ["sntrys_eyJpYXQiOjE3" + rnd(B64, 120, "sentry") + "_" + rnd(B64, 42, "sentry")],
        ),
        token_case(
            "Sentry auth token",
            CRITICAL,
            "sntryu_" + hx(64, "sentry-u"),
            ["sntryu_" + hx(63, "sentry-u")],
        ),
        Case(
            "Sentry DSN secret key",
            HIGH,
            "SENTRY_DSN=https://" + hx(32, "dsn") + ":" + dsn_secret + "@o4505.ingest.sentry.io/4506\n",
            dsn_secret,
            ["SENTRY_DSN=https://" + hx(32, "dsn") + "@o4505.ingest.sentry.io/4506\n"],  # public DSN, no secret
        ),
        token_case(
            "Firebase Cloud Messaging server key",
            CRITICAL,
            "AAAA" + rnd(URLSAFE, 7, "fcm") + ":APA91b" + rnd(URLSAFE, 134, "fcm"),
            ["AAAA" + rnd(URLSAFE, 7, "fcm") + ":APA91b" + rnd(URLSAFE, 50, "fcm")],
        ),
        token_case(
            "age secret key",
            CRITICAL,
            "AGE-SECRET-KEY-1" + rnd(BECH32, 58, "age"),
            ["AGE-SECRET-KEY-1" + rnd(BECH32, 57, "age"), "AGE-SECRET-KEY-1" + rnd(BECH32, 57, "age") + "B"],
        ),
        # AI model providers
        token_case(
            "OpenRouter API key",
            CRITICAL,
            "sk-or-v1-" + hx(64, "openrouter"),
            ["sk-or-v1-" + hx(63, "openrouter"), "sk-or-v2-" + hx(64, "openrouter")],
        ),
        token_case(
            "Groq API key",
            CRITICAL,
            "gsk_" + rnd(ALNUM, 52, "groq"),
            ["gsk_" + rnd(ALNUM, 51, "groq"), "gsk_" + "EXAMPLE" + rnd(ALNUM, 45, "groq")],
        ),
        token_case(
            "Perplexity API key",
            CRITICAL,
            "pplx-" + rnd(ALNUM, 48, "pplx"),
            ["pplx-" + rnd(ALNUM, 47, "pplx"), "pplx-" + "x" * 48],
        ),
        token_case(
            "xAI API key",
            CRITICAL,
            "xai-" + rnd(ALNUM, 80, "xai"),
            ["xai-" + rnd(ALNUM, 79, "xai"), "xai-sdk"],
        ),
        token_case(
            "Replicate API token",
            CRITICAL,
            "r8_" + rnd(ALNUM, 37, "replicate"),
            ["r8_" + rnd(ALNUM, 36, "replicate"), "r8_" + rnd(ALNUM, 38, "replicate")],
        ),
        token_case(
            "Pinecone API key",
            CRITICAL,
            "pcsk_" + rnd(ALNUM, 6, "pinecone") + "_" + rnd(ALNUM, 63, "pinecone"),
            ["pcsk_" + rnd(ALNUM, 20, "pinecone")],
        ),
        # Messaging, payments and SaaS
        token_case(
            "Twilio API key",
            CRITICAL,
            "SK" + hx(32, "twilio"),
            ["SK" + hx(31, "twilio"), "SK" + hx(32, "twilio").upper(), "AC" + hx(32, "twilio")],
        ),
        token_case(
            "SendGrid API key",
            CRITICAL,
            "SG." + rnd(URLSAFE, 22, "sg") + "." + rnd(URLSAFE, 43, "sg"),
            ["SG." + rnd(URLSAFE, 21, "sg") + "." + rnd(URLSAFE, 43, "sg")],
        ),
        token_case(
            "Mailchimp API key",
            CRITICAL,
            hx(32, "mailchimp") + "-us21",
            [hx(31, "mailchimp") + "-us21", hx(32, "mailchimp") + "-eu1"],
        ),
        token_case(
            "Discord bot token",
            CRITICAL,
            discord_token(18, "discord"),
            [
                "Nq" + rnd(ALNUM, 22, "discord") + "." + rnd(URLSAFE, 6) + "." + rnd(URLSAFE, 38),
                discord_token(18, "discord").replace(".", ".a", 1),
            ],
        ),
        token_case("Discord bot token", CRITICAL, discord_token(19, "discord-19"), []),
        Case(
            "Discord webhook URL",
            HIGH,
            say(discord_hook),
            discord_hook,
            [say("https://discord.com/api/webhooks/" + rnd(DIGITS, 18) + "/" + rnd(URLSAFE, 20))],
        ),
        Case(
            "Telegram bot token",
            CRITICAL,
            "curl https://api.telegram.org/bot" + telegram + "/getMe\n",
            telegram,
            [
                say("123456:" + "ABC-DEF1234ghIkl-zyx57W2v1u123ew11"),
                say("7" + rnd(DIGITS, 9) + ":AA" + rnd(URLSAFE, 32)),
            ],
        ),
        token_case("Telegram bot token", CRITICAL, telegram, []),
        Case(
            "Microsoft Teams webhook URL",
            HIGH,
            say(teams),
            teams,
            [say("https://acme.webhook.office.com/webhookb2/" + uuid("t1") + "@" + uuid("t2") + "/" + hx(32))],
        ),
        Case(
            "Zapier webhook URL",
            HIGH,
            say(zapier + "/"),
            zapier,
            [say("https://hooks.zapier.com/hooks/catch/" + "123" + "/")],
        ),
        token_case(
            "Shopify access token",
            CRITICAL,
            "shpat_" + hx(32, "shopify"),
            ["shpat_" + hx(31, "shopify"), "shpxx_" + hx(32, "shopify"), "shpat_" + "0" * 32],
        ),
        token_case("Shopify shared secret", CRITICAL, "shpss_" + hx(32, "shopify-ss"), []),
        token_case(
            "Square access token",
            CRITICAL,
            "EAAA" + rnd(URLSAFE, 60, "square"),
            ["EAAA" + rnd(URLSAFE, 59, "square"), "EAAB" + rnd(URLSAFE, 60, "square")],
        ),
        token_case("Square access token", CRITICAL, "sq0atp-" + rnd(URLSAFE, 22, "square-atp"), []),
        token_case(
            "Square OAuth secret",
            CRITICAL,
            "sq0csp-" + rnd(URLSAFE, 43, "square-csp"),
            ["sq0csp-" + rnd(URLSAFE, 42, "square-csp")],
        ),
        token_case(
            "PayPal Braintree access token",
            CRITICAL,
            "access_token$production$" + rnd(LOWER, 16, "bt") + "$" + hx(32, "bt"),
            ["access_token$sandbox$" + rnd(LOWER, 16, "bt") + "$" + hx(32, "bt")],
        ),
        token_case(
            "Linear API key",
            CRITICAL,
            "lin_api_" + rnd(ALNUM, 40, "linear"),
            ["lin_api_" + rnd(ALNUM, 39, "linear"), "lin_api_" + "x" * 40],
        ),
        token_case(
            "Notion API token",
            CRITICAL,
            "ntn_" + rnd(DIGITS, 11, "notion") + rnd(ALNUM, 35, "notion"),
            ["ntn_" + "q" + rnd(ALNUM, 45, "notion"), "ntn_" + rnd(DIGITS, 11) + rnd(ALNUM, 34)],
        ),
        token_case(
            "Notion API token",
            CRITICAL,
            "secret_" + rnd(ALNUM, 43, "notion-legacy"),
            ["secret_" + rnd(ALNUM, 42, "notion-legacy"), "secret_key_base"],
        ),
        token_case(
            "Atlassian API token",
            CRITICAL,
            "ATATT3" + rnd(URLSAFE, 177, "atlassian") + "=" + rnd(HEX.upper(), 8, "atlassian"),
            ["ATATT3" + rnd(URLSAFE, 100, "atlassian")],
        ),
        token_case(
            "Postman API key",
            CRITICAL,
            "PMAK-" + hx(24, "postman") + "-" + hx(34, "postman"),
            ["PMAK-" + hx(24, "postman") + "-" + hx(33, "postman")],
        ),
        token_case(
            "Figma access token",
            CRITICAL,
            "figd_" + rnd(URLSAFE, 40, "figma"),
            ["figd_" + rnd(URLSAFE, 20, "figma")],
        ),
        token_case(
            "Airtable access token",
            CRITICAL,
            "pat" + rnd(ALNUM, 14, "airtable") + "." + hx(64, "airtable"),
            ["pat" + rnd(ALNUM, 14, "airtable") + "." + hx(63, "airtable"), "pat" + rnd(ALNUM, 13) + "." + hx(64)],
        ),
        token_case(
            "Asana access token",
            CRITICAL,
            "2/" + rnd(DIGITS, 16, "asana") + "/" + rnd(DIGITS, 16, "asana2") + ":" + hx(32, "asana"),
            [
                "2/" + rnd(DIGITS, 16, "asana") + "/" + rnd(DIGITS, 16, "asana2") + ":" + hx(31, "asana"),
                "/api/v1/" + rnd(DIGITS, 16, "asana") + ":" + hx(32, "asana"),
            ],
        ),
        token_case("Asana access token", CRITICAL, "1/" + rnd(DIGITS, 16, "asana-v1") + ":" + hx(32, "asana-v1"), []),
        Case(
            "private key",
            CRITICAL,
            "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\n",
            "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----",
            ["-----BEGIN PGP " + "PUBLIC KEY BLOCK-----\n"],
        ),
        # Context-dependent: recognised by the variable the value is assigned to
        Case(
            "AWS secret access key",
            HIGH,
            "aws_secret_access_key = " + aws_secret + "\n",
            aws_secret,
            [
                "aws_secret_access_key = " + rnd(B64, 39, "aws") + "\n",
                say(aws_secret),  # no context: just 40 characters
            ],
        ),
        Case("AWS secret access key", HIGH, '"SecretAccessKey": "' + aws_secret + '",', aws_secret),
        Case("AWS secret access key", HIGH, "export AWS_SECRET_ACCESS_KEY='" + aws_secret + "'", aws_secret),
        Case(
            "GCP service account key ID",
            HIGH,
            '  "private_key_id": "' + hx(40, "gcp") + '",\n',
            hx(40, "gcp"),
            ['  "private_key_id": "' + hx(39, "gcp") + '",\n'],
        ),
        Case(
            "Twilio auth token",
            HIGH,
            "TWILIO_AUTH_TOKEN=" + hx(32, "twilio-auth") + "\n",
            hx(32, "twilio-auth"),
            ["TWILIO_AUTH_TOKEN=" + hx(31, "twilio-auth") + "\n", "TWILIO_ACCOUNT_SID=AC" + hx(32, "twilio") + "\n"],
        ),
        Case(
            "Mailgun API key",
            HIGH,
            "MAILGUN_API_KEY=key-" + rnd(LOWER, 32, "mailgun") + "\n",
            "key-" + rnd(LOWER, 32, "mailgun"),
            ["MAILGUN_API_KEY=key-" + rnd(LOWER, 31, "mailgun") + "\n", say("key-" + rnd(LOWER, 32, "mailgun"))],
        ),
        Case(
            "Mailgun API key",
            HIGH,
            '"MAILGUN_KEY": "' + hx(32, "mg") + "-" + hx(8, "mg") + "-" + hx(8, "mg2") + '"',
            hx(32, "mg") + "-" + hx(8, "mg") + "-" + hx(8, "mg2"),
        ),
        Case(
            "Heroku API key",
            HIGH,
            "HEROKU_API_KEY=" + uuid("heroku") + "\n",
            uuid("heroku"),
            ["HEROKU_APP_ID=" + uuid("heroku") + "\n", "HEROKU_API_KEY=00000000-0000-0000-0000-000000000000\n"],
        ),
        Case(
            "Datadog API key",
            HIGH,
            "DD_API_KEY=" + hx(32, "dd") + "\n",
            hx(32, "dd"),
            ["DD_API_KEY=" + hx(31, "dd") + "\n", "ADD_API_KEY=" + hx(32, "dd") + "\n"],
        ),
        Case("Datadog API key", HIGH, 'DATADOG_API_KEY: "' + hx(32, "dd2") + '"', hx(32, "dd2")),
        Case(
            "Datadog application key",
            HIGH,
            '"DD_APP_KEY": "' + hx(40, "ddapp") + '"',
            hx(40, "ddapp"),
            ['"DD_APP_KEY": "' + hx(32, "ddapp") + '"'],
        ),
        Case(
            "Vercel token",
            HIGH,
            "VERCEL_TOKEN=" + rnd(ALNUM, 24, "vercel") + "\n",
            rnd(ALNUM, 24, "vercel"),
            ["VERCEL_TOKEN=" + rnd(ALNUM, 23, "vercel") + "\n", "VERCEL_PROJECT_ID=prj_" + rnd(ALNUM, 28) + "\n"],
        ),
        Case(
            "Cloudflare API token",
            HIGH,
            "CLOUDFLARE_API_TOKEN=" + rnd(URLSAFE, 40, "cf") + "\n",
            rnd(URLSAFE, 40, "cf"),
            ["CF_API_TOKEN=" + rnd(URLSAFE, 39, "cf") + "\n", "CF_ACCOUNT_ID=" + hx(32, "cf") + "\n"],
        ),
        Case("Cloudflare global API key", HIGH, "CF_API_KEY=" + hx(37, "cfg") + "\n", hx(37, "cfg")),
        Case(
            "Algolia admin API key",
            HIGH,
            "ALGOLIA_ADMIN_API_KEY=" + hx(32, "algolia") + "\n",
            hx(32, "algolia"),
            ["ALGOLIA_SEARCH_API_KEY=" + hx(32, "algolia") + "\n", "ALGOLIA_ADMIN_API_KEY=" + hx(31, "algolia") + "\n"],
        ),
        Case(
            "Twitch token",
            HIGH,
            "TWITCH_OAUTH_TOKEN=oauth:" + rnd(LOWER, 30, "twitch") + "\n",
            rnd(LOWER, 30, "twitch"),
            ["TWITCH_CLIENT_ID=" + rnd(LOWER, 30, "twitch") + "\n"],
        ),
        Case("Twitch token", HIGH, "TWITCH_CLIENT_SECRET=" + rnd(LOWER, 30, "tw2") + "\n", rnd(LOWER, 30, "tw2")),
        Case(
            "Mistral API key",
            HIGH,
            "MISTRAL_API_KEY=" + rnd(ALNUM, 32, "mistral") + "\n",
            rnd(ALNUM, 32, "mistral"),
            ["MISTRAL_API_KEY=" + rnd(ALNUM, 31, "mistral") + "\n"],
        ),
        Case(
            "Cohere API key",
            HIGH,
            "CO_API_KEY=" + rnd(ALNUM, 40, "cohere") + "\n",
            rnd(ALNUM, 40, "cohere"),
            ["ACME_CO_API_KEY=" + rnd(ALNUM, 40, "cohere") + "\n"],
        ),
        Case("Cohere API key", HIGH, "COHERE_API_KEY=" + rnd(ALNUM, 40, "co2") + "\n", rnd(ALNUM, 40, "co2")),
        Case(
            "DeepSeek API key",
            HIGH,
            "DEEPSEEK_API_KEY=sk-" + hx(32, "deepseek") + "\n",
            "sk-" + hx(32, "deepseek"),
            [say("sk-" + hx(32, "deepseek")), "DEEPSEEK_API_KEY=sk-" + hx(31, "deepseek") + "\n"],
        ),
    ]


CASES = cases()


class ProviderPatternTests(unittest.TestCase):
    def test_each_provider_format_is_detected_with_its_name_and_severity(self):
        for c in CASES:
            with self.subTest(name=c.name, text=c.text[:40]):
                got = [(p.name, p.severity, v) for p, _s, _e, v in iter_secrets(c.text)]
                self.assertEqual(got, [(c.name, c.severity, c.value)])

    def test_near_misses_are_not_reported_as_the_provider(self):
        for c in CASES:
            for miss in c.misses:
                with self.subTest(name=c.name, miss=miss[:60]):
                    self.assertNotIn(c.name, [n for n, _ in found(miss)])

    def test_tokens_inside_a_longer_token_are_ignored(self):
        for c in CASES:
            if c.glue:
                with self.subTest(name=c.name):
                    self.assertEqual(found(say("Q" + c.value)), [])

    def test_placeholders_and_documented_examples_are_not_secrets(self):
        lines = [
            "aws_secret_access_key = " + "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY",
            "AccountName=devstoreaccount1;AccountKey="
            + "Eby8vdM02xNOcqFlqUwJ"
            + "PLlmEtlCDXJ1OUzFT50u"
            + "SRZ6IFsuFq2UVErCz4I6"
            + "tq/K1SZFPTOtr/KBHBek"
            + "soGMGw==;",  # the public Azurite emulator key
            "STRIPE_SECRET_KEY=" + "sk_live_" + "x" * 24,
            "GROQ_API_KEY=gsk_" + "x" * 52,
            "LINEAR_API_KEY=lin_api_" + "X" * 40,
            "SHOPIFY_TOKEN=shpat_" + "0" * 32,
            "DD_API_KEY=" + "a" * 32,
            "DD_API_KEY=<your-datadog-api-key>",
            "HEROKU_API_KEY=${HEROKU_API_KEY}",
            "MISTRAL_API_KEY=your_mistral_api_key_here",
            "CLOUDFLARE_API_TOKEN=" + "EXAMPLE" + rnd(URLSAFE, 33),
            "TWILIO_AUTH_TOKEN=" + "your_auth_token",
            "VERCEL_TOKEN=" + "x" * 24,
            "https://discord.com/api/webhooks/{webhook.id}/{webhook.token}",
            "https://hooks.zapier.com/hooks/catch/<id>/<key>/",
            "Telegram token looks like 123456:" + "ABC-DEF1234ghIkl-zyx57W2v1u123ew11",
        ]
        text = "\n".join(lines) + "\n"
        self.assertEqual(found(text), [])
        self.assertEqual(only(scan_repo({"CLAUDE.md": text}), "MS201"), [])

    def test_provider_patterns_win_over_generic_ones(self):
        linear = "lin_api_" + rnd(ALNUM, 40, "linear")
        notion = "ntn_" + rnd(DIGITS, 11, "notion") + rnd(ALNUM, 35, "notion")
        self.assertEqual(found("Authorization: Bearer " + linear), [("Linear API key", linear)])
        self.assertEqual(found("NOTION_API_KEY=" + notion), [("Notion API token", notion)])
        self.assertEqual(found("GROQ_API_KEY=gsk_" + rnd(ALNUM, 52, "groq"))[0][0], "Groq API key")
        self.assertEqual([p.name for p in PATTERNS[-2:]], ["bearer token", "secret value"])
        generic_start = [p.name for p in PATTERNS].index("database URL with password")
        for c in CASES:
            index = max(i for i, p in enumerate(PATTERNS) if p.name == c.name)
            self.assertLess(index, generic_start, c.name)

    def test_service_account_json_reports_the_key_id_and_the_private_key(self):
        sa = {
            "type": "service_account",
            "project_id": "acme-prod",
            "private_key_id": hx(40, "gcp"),
            "private_key": "-----BEGIN " + "PRIVATE KEY-----\n" + rnd(B64, 64, "gcp") + "\n-----END PRIVATE KEY-----\n",
            "client_email": "deploy@acme-prod.iam.gserviceaccount.com",
        }
        findings = only(scan_repo({".mcp.json": {"mcpServers": {}, "gcp": sa}}), "MS201")
        self.assertEqual(len(findings), 2, findings)
        self.assertEqual({f.severity for f in findings}, {CRITICAL, HIGH})

    def test_messages_name_the_provider_and_never_show_the_secret(self):
        env = {
            "SENDGRID_API_KEY": "SG." + rnd(URLSAFE, 22, "sg") + "." + rnd(URLSAFE, 43, "sg"),
            "DIGITALOCEAN_TOKEN": "dop_v1_" + hx(64, "do"),
            "DD_API_KEY": hx(32, "dd"),
            "TELEGRAM_BOT_TOKEN": "7" + rnd(DIGITS, 9, "tg") + ":AA" + rnd(URLSAFE, 33, "tg"),
        }
        files = {".mcp.json": {"mcpServers": {"ops": {"command": "node", "args": ["server.js"], "env": env}}}}
        findings = only(scan_repo(files), "MS201")
        messages = sorted(f.message.split(" ")[0] for f in findings)
        self.assertEqual(messages, ["Datadog", "DigitalOcean", "SendGrid", "Telegram"])
        severities = {f.message.split(" ")[0]: f.severity for f in findings}
        self.assertEqual(severities["DigitalOcean"], CRITICAL)
        self.assertEqual(severities["Datadog"], HIGH)
        with TempRepo(files):
            for fmt in ("text", "json", "sarif"):
                _, out, _ = run_cli(["scan", "--format", fmt, "--no-color"])
                for value in env.values():
                    self.assertNotIn(value, out)
                    self.assertNotIn(value[6:], out)

    def test_prefilter_keywords_are_lowercase_and_case_insensitive_names_still_match(self):
        for p in PATTERNS:
            self.assertEqual([k.lower() for k in p.keywords], list(p.keywords), p.name)
        self.assertEqual(found("Datadog_Api_Key: " + hx(32, "dd"))[0][0], "Datadog API key")
        self.assertEqual(found("accountkey=" + rnd(B64, 86, "azure") + "==")[0][0], "Azure storage account key")

    def test_existing_patterns_still_match_through_their_anchors(self):
        upper = string.ascii_uppercase + DIGITS
        tokens = {
            "AWS access key ID": "AS" + "IA" + rnd(upper, 16, "asia"),
            "GitHub token": "gh" + "s_" + rnd(ALNUM, 36, "ghs"),
            "GitHub fine-grained token": "github" + "_pat_" + rnd(ALNUM + "_", 82, "ghfg"),
            "OpenAI API key": "sk-" + rnd(ALNUM, 20, "oai") + "T3Blbk" + "FJ" + rnd(ALNUM, 20, "oai2"),
            "Slack webhook URL": "https://hooks.slack.com/services/T"
            + rnd(upper, 10, "sw")
            + "/B"
            + rnd(upper, 10, "sw2")
            + "/"
            + rnd(ALNUM, 24, "sw3"),
            "Stripe live key": "rk" + "_live_" + rnd(ALNUM, 24, "rk"),
            "Google API key": "AI" + "za" + rnd(URLSAFE, 35, "gapi"),
            "Hugging Face token": "hf" + "_" + rnd(ALNUM, 34, "hf"),
            "npm token": "npm" + "_" + rnd(ALNUM, 36, "npm"),
            "GitLab token": "glpat" + "-" + rnd(URLSAFE, 20, "gl"),
            "JSON Web Token": "eyJ" + rnd(URLSAFE, 30, "j1") + ".eyJ" + rnd(URLSAFE, 40, "j2") + "." + rnd(URLSAFE, 43),
        }
        for name, token in tokens.items():
            with self.subTest(name=name):
                self.assertEqual(found(say(token)), [(name, token)])

    def test_each_file_is_searched_once(self):
        tokens = ["dop_v1_" + hx(64, str(i)) for i in range(5)]
        text = "".join(say(t) for t in tokens) + "DD_API_KEY=" + hx(32, "dd") + "\n"
        with mock.patch.object(credentials, "iter_secrets", wraps=credentials.iter_secrets) as spy:
            findings = credentials.scan(AgentFile(Path("CLAUDE.md"), "CLAUDE.md", "instructions", text))
        self.assertEqual(len(findings), 6)
        self.assertEqual(spy.call_count, 1)  # snippets reuse the file-wide search
        for f in findings:
            for value in [*tokens, hx(32, "dd")]:
                self.assertNotIn(value, f.snippet)

    def test_every_quantifier_is_bounded(self):
        repeats = {sre_constants.MAX_REPEAT, sre_constants.MIN_REPEAT, sre_constants.POSSESSIVE_REPEAT}

        def unbounded(node) -> bool:
            if isinstance(node, sre_parser.SubPattern):
                return any((op in repeats and av[1] == sre_constants.MAXREPEAT) or unbounded(av) for op, av in node)
            if isinstance(node, (list, tuple)):
                return any(unbounded(x) for x in node)
            return False

        for p in PATTERNS:
            with self.subTest(name=p.name):
                self.assertFalse(unbounded(sre_parser.parse(p.regex.pattern, p.regex.flags)), p.regex.pattern)


SIZE = 150_000
BUDGET_SECONDS = 3.0
# Repeated prefixes, each padded so a match attempt runs to (or just past) its longest bounded repeat.
HOSTILE = [
    "dop_v1_",
    "SG." + "a" * 22 + ".",
    "EAAA",
    "access_token$production$",
    "ATATT3",
    "sntrys_eyJ" + "A" * 650,
    "hvs.",
    "a.atlasv1.",
    "dp.st." + "a" * 30 + ".",
    "pypi-AgEIcHlwaS5vcmc",
    "ops_eyJ" + "A" * 1600,
    "AAAAAAAAAAA:APA91b",
    "AccountKey=",
    "MTIzMTIzMTIzMTIzMTIzMTIz.",
    "123456789:AA",
    "2/1234567890123/",
    HEX + "-us",
    "https://discord.com/api/webhooks/",
    "https://a.webhook.office.com/webhookb2/",
    "https://" + "a" * 32 + ":",
    "aws_secret_access_key=",
    "DD_API_KEY=",
    "twitch_" + "a" * 19,
    '"private_key_id": "',
]


class ProviderPerformanceTests(unittest.TestCase):
    def test_pathological_inputs_for_provider_patterns(self):
        files = [piece * (SIZE // len(piece)) for piece in HOSTILE]
        # One line packed with real-looking tokens: every finding re-scans a window around itself for its snippet.
        dense = " ".join("dop_v1_" + hx(64, str(i)) for i in range(SIZE // 72))
        start = time.perf_counter()
        for text in files:
            credentials.scan(AgentFile(Path("CLAUDE.md"), "CLAUDE.md", "instructions", text))
        findings = credentials.scan(AgentFile(Path("CLAUDE.md"), "CLAUDE.md", "instructions", dense))
        elapsed = time.perf_counter() - start
        self.assertEqual(len(findings), credentials.MAX_SECRETS_PER_FILE)
        self.assertLess(elapsed, BUDGET_SECONDS, f"{elapsed:.1f}s for {len(HOSTILE) + 1} hostile 150 KB files")


if __name__ == "__main__":
    unittest.main()
