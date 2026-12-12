"""Single sign-on with OpenID Connect (authorization code flow with PKCE).

The ID token is taken from the provider's token endpoint over TLS, in direct exchange for the code, and its
claims are checked (issuer, audience, expiry, nonce). OpenID Connect Core 3.1.3.7 allows TLS server
validation to stand in for checking the token's signature in exactly this case, which is what lets this
work with the standard library alone. An ID token arriving any other way is never accepted.

A sign-in is tied to the browser that started it by a short-lived cookie, so a link to the callback that
someone else prepared (to sign a victim in to the attacker's account) is refused.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlencode

from . import net
from .core import EMAIL

STATE_SECONDS = 600
MAX_GROUPS = 1000  # group names read from one sign-in; the token itself is capped well below what this allows
MAX_GROUP_NAME = 200
_RANK = {"member": 1, "reviewer": 2, "admin": 3}
MAX_PENDING = 2000


class OidcError(Exception):
    pass


class ProviderError(OidcError):
    """The identity provider could not be used at all: unreachable, or not what the settings say it is.
    Nobody's fault who is signing in, and nothing they can fix."""


class StaleSignIn(OidcError):
    """A callback that does not belong to a sign-in in progress here: never started, expired, already used,
    or started in another browser. Anyone can send one, so it is refused without being recorded."""


@dataclass
class OidcConfig:
    issuer: str
    client_id: str
    client_secret: str
    allowed_domains: tuple[str, ...] = ()
    default_role: str = "member"
    # Providers that never send the email_verified claim (Microsoft Entra ID) need this off. Only turn it
    # off for a provider where people cannot choose their own address.
    require_verified_email: bool = True
    # Groups. With `groups_claim` set, the groups the provider lists for a person decide whether they get in
    # and as what: `roles` maps a group's name to a role, and the highest one wins.
    groups_claim: str = ""
    roles: tuple[tuple[str, str], ...] = ()
    create_accounts: bool = False  # add someone with a mapped group and an allowed domain on first sign-in
    require: bool = False  # people sign in through the provider only; their sign-in keys are refused

    def role_for(self, groups: list[str]) -> str:
        """The highest role any of these groups gives, or '' if none of them gives one."""
        held = set(groups)
        best = max((_RANK[role] for group, role in self.roles if group in held), default=0)
        return next((role for role, rank in _RANK.items() if rank == best), "")


def group_names(value: Any) -> list[str]:
    """The group names in a claim, whatever the provider put there. Only a list of strings (or one string)
    counts; anything else, and any name that is empty or over-long, is left out, and the list is cut at a
    fixed length. A claim is the provider's word, not a type to rely on."""
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        return []
    return [g for g in value[:MAX_GROUPS] if isinstance(g, str) and 0 < len(g) <= MAX_GROUP_NAME]


@dataclass
class _Pending:
    nonce: str
    verifier: str
    binder: str
    expires: float


@dataclass
class Oidc:
    config: OidcConfig
    redirect_uri: str
    pending: dict[str, _Pending] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    _discovered: tuple[float, dict[str, Any]] | None = None

    def _discover(self) -> dict[str, Any]:
        if self._discovered and time.time() - self._discovered[0] < 3600:
            return self._discovered[1]
        issuer = self.config.issuer.rstrip("/")
        try:
            doc = net.get_json(issuer + "/.well-known/openid-configuration")
        except net.NetError as e:
            raise ProviderError(f"could not reach the identity provider: {e}") from None
        if str(doc.get("issuer", "")).rstrip("/") != issuer:
            raise ProviderError("the identity provider's configuration names a different issuer")
        for key in ("authorization_endpoint", "token_endpoint"):
            if not isinstance(doc.get(key), str) or not net.allowed(doc[key]):
                raise ProviderError(f"the identity provider's {key} is missing or not https")
        self._discovered = (time.time(), doc)
        return doc

    def start(self) -> tuple[str, str]:
        """(the URL to send the browser to, a value to keep in that browser's cookie). Remembers a state, a
        nonce and a PKCE verifier for the way back."""
        doc = self._discover()
        state, nonce, verifier, binder = (secrets.token_urlsafe(24) for _ in range(4))
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        with self.lock:
            current = time.time()
            self.pending = {k: v for k, v in self.pending.items() if v.expires > current}
            if len(self.pending) >= MAX_PENDING:
                raise OidcError("too many sign-ins are in progress; try again in a few minutes")
            self.pending[state] = _Pending(nonce, verifier, binder, current + STATE_SECONDS)
        query = urlencode(
            {
                "response_type": "code",
                "client_id": self.config.client_id,
                "redirect_uri": self.redirect_uri,
                "scope": "openid email profile",
                "state": state,
                "nonce": nonce,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            }
        )
        endpoint = str(doc["authorization_endpoint"])
        return endpoint + ("&" if "?" in endpoint else "?") + query, binder

    def finish(self, params: dict[str, str], binder: str) -> dict[str, Any]:
        """Exchange the code the provider sent back for the person's verified email and name. `binder` is
        the cookie value this browser was given when it started."""
        with self.lock:
            pending = self.pending.pop(params.get("state", ""), None)
        if pending is None or pending.expires < time.time():
            raise StaleSignIn("this sign-in link has expired or was already used; start again")
        if not binder or not secrets.compare_digest(binder.encode("utf-8", "replace"), pending.binder.encode()):
            raise StaleSignIn("this sign-in was started in a different browser; start again")
        if params.get("error"):
            raise OidcError("the identity provider refused the sign-in")
        code = params.get("code", "")
        if not code or len(code) > 4096:
            raise OidcError("the identity provider did not send a code")
        doc = self._discover()
        form = urlencode(
            {
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": self.redirect_uri,
                "client_id": self.config.client_id,
                "client_secret": self.config.client_secret,
                "code_verifier": pending.verifier,
            }
        ).encode()
        try:
            status, body = net.request(
                doc["token_endpoint"],
                data=form,
                headers={"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
            )
            answer = json.loads(body) if status == 200 else None
        except (net.NetError, ValueError, RecursionError):
            answer = None
        if not isinstance(answer, dict) or not isinstance(answer.get("id_token"), str):
            raise OidcError("the identity provider did not confirm the sign-in")
        claims = self._claims(answer["id_token"])

        issuer = self.config.issuer.rstrip("/")
        audience = claims.get("aud")
        audiences = audience if isinstance(audience, list) else [audience]
        expires = claims.get("exp")
        if str(claims.get("iss", "")).rstrip("/") != issuer:
            raise OidcError("the sign-in was issued by a different identity provider")
        if self.config.client_id not in audiences or (
            len(audiences) > 1 and claims.get("azp") != self.config.client_id
        ):
            raise OidcError("the sign-in was issued for a different application")
        if not isinstance(expires, (int, float)) or isinstance(expires, bool) or expires < time.time() - 60:
            raise OidcError("the sign-in has expired; start again")
        if not secrets.compare_digest(str(claims.get("nonce", "")), pending.nonce):
            raise OidcError("the sign-in does not belong to this browser; start again")
        email = claims.get("email")
        if not isinstance(email, str) or not EMAIL.match(email) or len(email) > 254:
            raise OidcError("the identity provider did not share an email address")
        verified = claims.get("email_verified")
        if verified is not True and (self.config.require_verified_email or verified is not None):
            # Absent is accepted only when the administrator said this provider never sends the claim.
            raise OidcError("that email address has not been verified by the identity provider")
        subject = claims.get("sub")
        if not isinstance(subject, str) or not subject or len(subject) > 255:
            raise OidcError("the identity provider did not say who signed in")
        domains = {d.casefold() for d in self.config.allowed_domains}
        if domains and email.rsplit("@", 1)[1].casefold() not in domains:
            raise OidcError("that email address is not in a domain allowed to sign in here")
        name = claims.get("name")
        return {
            "email": email,
            "name": name if isinstance(name, str) else "",
            "subject": f"{issuer}|{subject}",
            "groups": group_names(claims.get(self.config.groups_claim)) if self.config.groups_claim else [],
        }

    @staticmethod
    def _claims(token: str) -> dict[str, Any]:
        parts = token.split(".")
        if len(parts) != 3 or len(token) > 16384:
            raise OidcError("the identity provider sent a malformed token")
        try:
            raw = base64.urlsafe_b64decode(parts[1] + "=" * (-len(parts[1]) % 4))
            claims = json.loads(raw)
        except (ValueError, RecursionError):
            raise OidcError("the identity provider sent a malformed token") from None
        if not isinstance(claims, dict):
            raise OidcError("the identity provider sent a malformed token")
        return claims
