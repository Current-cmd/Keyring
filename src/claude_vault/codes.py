"""One-time codes sent to Telegram to authorise things the Keyring app asks for.

The app is only a convenience UI: a same-user process (including Claude Code) can drive
or impersonate it. So the app can never approve a request or loosen security on its own.
Instead the daemon sends a 6-digit code to your Telegram chat, bound to ONE specific
approval or ONE specific change (a hash of its payload). The app must send that code back.

  * single use, 3 attempts, expires after 5 minutes (or with the request)
  * bound to the exact binding string (a different request/change can't use it)
  * issuing is rate limited; comparison is constant-time
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from typing import Any

TTL_S = 300
MAX_ATTEMPTS = 3
ISSUE_EVERY_S = 5


class CodeError(Exception):
    def __init__(self, msg: str, status: int = 403) -> None:
        super().__init__(msg)
        self.status = status


def binding_for(kind: str, payload: dict[str, Any]) -> str:
    blob = json.dumps({"kind": kind, **payload}, sort_keys=True, default=str).encode()
    return hashlib.sha256(blob).hexdigest()


class CodeGate:
    def __init__(self, ttl: float = TTL_S) -> None:
        self.ttl = ttl
        self._codes: dict[str, dict[str, Any]] = {}
        self._last_issue = 0.0

    def issue(self, binding: str, expires_at: float | None = None) -> str:
        now = time.monotonic()
        if now - self._last_issue < ISSUE_EVERY_S:
            raise CodeError("a code was just sent; wait a few seconds before asking for another", 429)
        self._last_issue = now
        self._codes = {b: c for b, c in self._codes.items() if c["exp"] > now}
        code = f"{secrets.randbelow(10**6):06d}"
        exp = now + self.ttl
        if expires_at is not None:
            exp = min(exp, now + max(0.0, expires_at - time.time()))
        self._codes[binding] = {"hash": hashlib.sha256(code.encode()).digest(), "exp": exp, "left": MAX_ATTEMPTS}
        return code

    def verify(self, binding: str, code: str | None) -> None:
        """Raises CodeError unless `code` is the live code for exactly this binding. Consumes it on success."""
        c = self._codes.get(binding)
        if c is None or c["exp"] <= time.monotonic():
            self._codes.pop(binding, None)
            raise CodeError("no valid code for this action: request a new one", 403)
        c["left"] -= 1
        ok = hmac.compare_digest(hashlib.sha256((code or "").strip().encode()).digest(), c["hash"])
        if ok:
            del self._codes[binding]
            return
        if c["left"] <= 0:
            del self._codes[binding]
            raise CodeError("wrong code, and no attempts left: request a new one", 403)
        raise CodeError(f"wrong code ({c['left']} attempts left)", 403)
