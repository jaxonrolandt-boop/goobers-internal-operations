"""One-time codes that let the local panel authorise a single Discord action.

The password never travels through Discord. Instead the panel mints a short
numeric code, the operator retypes that code into a slash command, and the
code dies on first use or after a couple of minutes.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field

from .security import new_numeric_code


@dataclass
class _Code:
    purpose: str
    expires_at: float
    issued_to: str


@dataclass
class OneTimeCodes:
    ttl_seconds: float = 120.0
    _codes: dict[str, _Code] = field(default_factory=dict)

    def issue(self, purpose: str, issued_to: str = "panel") -> tuple[str, float]:
        self._sweep()
        code = new_numeric_code(8)
        expires_at = time.time() + self.ttl_seconds
        self._codes[code] = _Code(purpose=purpose, expires_at=expires_at, issued_to=issued_to)
        return code, expires_at

    def redeem(self, code: str, purpose: str) -> bool:
        """Consume a code. Returns False for wrong, expired or reused codes.

        A code is consumed only when it genuinely matches. Presenting a live
        code for the wrong purpose must not destroy it: the panel's step-3
        codes and the Discord trigger's codes share this pool, and pasting one
        into the wrong box should not cost you the code. Brute force is not a
        concern here because every caller is behind its own gate -- a password
        and an attempt limiter on the Discord side, an armed wipe on the panel
        side -- so a wrong-purpose attempt proves nothing and earns nothing.
        """
        self._sweep()
        key = code.strip()
        entry = self._codes.get(key)
        if entry is None:
            return False
        if entry.purpose != purpose:
            return False
        # Expiry is re-checked rather than left to _sweep, which could have
        # run a moment before the code lapsed.
        self._codes.pop(key, None)
        return entry.expires_at >= time.time()

    def clear(self) -> None:
        self._codes.clear()

    def _sweep(self) -> None:
        now = time.time()
        for code in [c for c, e in self._codes.items() if e.expires_at < now]:
            self._codes.pop(code, None)
