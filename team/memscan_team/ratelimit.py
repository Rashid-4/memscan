"""A small in-memory rate limiter for sign-in attempts and wrong tokens."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections import deque


class RateLimiter:
    """At most `limit` events per key per `window` seconds. Keys are salted hashes kept only in memory."""

    def __init__(self, limit: int = 10, window: float = 300.0):
        self.limit, self.window = limit, window
        self.salt = secrets.token_bytes(32)
        self.events: dict[str, deque[float]] = {}
        self.lock = threading.Lock()
        self.last_purge = time.monotonic()
        self.max_keys = 20_000

    def allow(self, key: str) -> bool:
        current = time.monotonic()
        hashed = hmac.new(self.salt, key.encode("utf-8", "replace"), hashlib.sha256).hexdigest()
        with self.lock:
            if current - self.last_purge > self.window or len(self.events) >= self.max_keys:
                self.events = {k: q for k, q in self.events.items() if q and current - q[-1] < self.window}
                self.last_purge = current
                if len(self.events) >= self.max_keys:
                    # More live keys than this is a flood from many addresses. Start again rather than let
                    # the table, and the time spent under this lock, grow without bound.
                    self.events = {}
            q = self.events.setdefault(hashed, deque())
            while q and current - q[0] > self.window:
                q.popleft()
            if len(q) >= self.limit:
                return False
            q.append(current)
            return True
