"""Notifications: a Slack incoming webhook and a signed generic webhook.

Deliveries run on a background thread so a slow endpoint never holds up a request, and a full queue drops
the oldest pending notification rather than growing without bound.
"""

from __future__ import annotations

import collections
import hashlib
import hmac
import json
import sys
import threading

from . import net
from .core import now


class Webhooks:
    def __init__(self, base_url: str, slack_url: str = "", webhook_url: str = "", webhook_secret: str = ""):
        for name, url in (("slack_webhook", slack_url), ("webhook", webhook_url)):
            if url and not net.allowed(url):
                raise ValueError(f"[notify] {name} must be an https URL")
        self.base_url = base_url.rstrip("/")
        self.slack_url, self.webhook_url, self.secret = slack_url, webhook_url, webhook_secret
        self.pending: collections.deque[dict[str, str]] = collections.deque(maxlen=500)
        self.wake = threading.Event()
        self.stopped = False
        self.delivered = self.failed = 0
        self.enabled = bool(slack_url or webhook_url)
        if self.enabled:
            threading.Thread(target=self._run, name="memscan-team-notify", daemon=True).start()

    def send(self, event: str, repo: str, text: str, path: str = "") -> None:
        if not self.enabled:
            return
        self.pending.append({"event": event, "repo": repo, "text": text, "url": self.base_url + path, "at": now()})
        self.wake.set()

    def close(self) -> None:
        self.stopped = True
        self.wake.set()

    def flush(self, timeout: float = 5.0) -> None:
        """Wait for pending deliveries (used by tests and at shutdown)."""
        waited = 0.0
        while (self.pending or self._busy) and waited < timeout:
            threading.Event().wait(0.02)
            waited += 0.02

    _busy = False

    def _run(self) -> None:
        while not self.stopped:
            self.wake.wait()
            self.wake.clear()
            while self.pending and not self.stopped:
                self._busy = True
                try:
                    self._deliver(self.pending.popleft())
                finally:
                    self._busy = False

    def _deliver(self, note: dict[str, str]) -> None:
        targets = []
        if self.slack_url:
            # Slack reads &, < and > as markup: <!channel>, <https://...|label>. This text quotes memory.
            plain = note["text"].replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            body = json.dumps({"text": f"{plain}\n{note['url']}"}).encode()
            targets.append((self.slack_url, body, {"Content-Type": "application/json"}))
        if self.webhook_url:
            body = json.dumps(note, ensure_ascii=True, sort_keys=True).encode()
            headers = {"Content-Type": "application/json", "User-Agent": "memscan-team"}
            if self.secret:
                digest = hmac.new(self.secret.encode(), body, hashlib.sha256).hexdigest()
                headers["X-Memscan-Signature"] = f"sha256={digest}"
            targets.append((self.webhook_url, body, headers))
        for url, body, headers in targets:
            for _attempt in range(2):
                try:
                    status, _ = net.request(url, data=body, headers=headers, timeout=5.0)
                except net.NetError as e:
                    reason = str(e)
                else:
                    if 200 <= status < 300:
                        self.delivered += 1
                        break
                    reason = f"HTTP {status}"
            else:
                self.failed += 1
                print(f"memscan-team: a {note['event']} notification was not delivered ({reason})", file=sys.stderr)
