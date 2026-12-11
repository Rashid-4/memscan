"""Outbound HTTP for the Team server: sign-in with an identity provider, and notifications.

Every destination comes from the administrator's configuration, never from a request. Even so, requests are
kept on a short leash: https only (plain http is allowed to this machine alone, for development and tests),
no redirects, a timeout and a cap on how much of a response is read.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

MAX_RESPONSE = 256 * 1024
_LOCAL = ("127.0.0.1", "localhost", "::1")


class NetError(Exception):
    pass


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        raise NetError("the server answered with a redirect, which is not followed")


_OPENER = urllib.request.build_opener(_NoRedirect())


def allowed(url: str) -> bool:
    """True for an https URL, or an http URL that points at this machine."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return False
    if not parts.hostname or parts.username or parts.password:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOCAL)


def request(
    url: str,
    *,
    data: bytes | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
) -> tuple[int, bytes]:
    """(status, body) of one request. Raises NetError for anything that is not an HTTP answer."""
    if not allowed(url):
        raise NetError("only https URLs are used (http is accepted for this machine only)")
    req = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")  # noqa: S310
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, resp.read(MAX_RESPONSE + 1)[:MAX_RESPONSE]
    except urllib.error.HTTPError as e:
        return e.code, e.read(MAX_RESPONSE + 1)[:MAX_RESPONSE]
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise NetError(str(getattr(e, "reason", e))) from None


def get_json(url: str, **kw: Any) -> dict[str, Any]:
    status, body = request(url, **kw)
    if status != 200:
        raise NetError(f"HTTP {status}")
    try:
        value = json.loads(body)
    except (ValueError, RecursionError):
        raise NetError("the answer was not JSON") from None
    if not isinstance(value, dict):
        raise NetError("the answer was not a JSON object")
    return value
