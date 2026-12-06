"""Moderator-initiated purge requests, awaiting approval in the local panel.

The flow this implements:

    a staff member runs /purge in Discord   ->  a request is opened
    the owner sees it in the panel          ->  approves with the wipe
                                                password, confirm phrase and
                                                the server name typed out
    the wipe runs                           ->  the request is closed

No credential is ever typed into Discord. The slash command proves only that
the caller holds a configured staff role; all authority stays in the panel on
127.0.0.1.

State lives in memory on purpose. A pending request dying with the bot process
is the fail-safe direction: a restart should never leave a stale approval
sitting around waiting to empty a server.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

PENDING = "pending"
APPROVED = "approved"
DENIED = "denied"
EXPIRED = "expired"
EXECUTED = "executed"


@dataclass
class PurgeRequest:
    requester_id: int
    requester_name: str
    reason: str
    guild_id: int
    created_at: float
    expires_at: float
    status: str = PENDING
    decided_at: float | None = None
    decided_by: str | None = None

    @property
    def seconds_left(self) -> float:
        return max(0.0, self.expires_at - time.time())

    def is_live(self) -> bool:
        return self.status == PENDING and self.seconds_left > 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "requester_id": str(self.requester_id),
            "requester_name": self.requester_name,
            "reason": self.reason,
            "guild_id": str(self.guild_id),
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "seconds_left": round(self.seconds_left),
            "status": self.status,
            "decided_at": self.decided_at,
            "decided_by": self.decided_by,
        }


@dataclass
class PurgeRequestStore:
    """Holds at most one request at a time.

    One slot rather than a queue: a second pending purge request is never
    something you want, and refusing it is clearer than letting two
    approvals race over the same channels.
    """

    ttl_seconds: float = 900.0
    _current: PurgeRequest | None = field(default=None)
    _last: PurgeRequest | None = field(default=None)

    def _sweep(self) -> None:
        if self._current is not None and self._current.status == PENDING:
            if self._current.seconds_left <= 0:
                self._current.status = EXPIRED
                self._last = self._current
                self._current = None

    def open(
        self, *, requester_id: int, requester_name: str, reason: str, guild_id: int
    ) -> tuple[PurgeRequest | None, str | None]:
        """Open a request. Returns (request, error)."""
        self._sweep()
        if self._current is not None and self._current.is_live():
            waiting = round(self._current.seconds_left)
            return None, (
                f"a purge request from {self._current.requester_name} is already "
                f"waiting for approval ({waiting}s left)"
            )
        now = time.time()
        request = PurgeRequest(
            requester_id=requester_id,
            requester_name=requester_name,
            reason=reason,
            guild_id=guild_id,
            created_at=now,
            expires_at=now + self.ttl_seconds,
        )
        self._current = request
        return request, None

    def current(self) -> PurgeRequest | None:
        """The live request whatever its status.

        pending() deliberately goes quiet once a request is approved, so the
        panel needs this to keep showing an approved request while the wipe
        it authorised is still running.
        """
        self._sweep()
        return self._current

    def pending(self) -> PurgeRequest | None:
        self._sweep()
        return self._current if self._current and self._current.is_live() else None

    def last(self) -> PurgeRequest | None:
        """The most recent finished request, for showing an outcome."""
        self._sweep()
        return self._last

    def approve(self, by: str) -> PurgeRequest | None:
        request = self.pending()
        if request is None:
            return None
        request.status = APPROVED
        request.decided_at = time.time()
        request.decided_by = by
        return request

    def deny(self, by: str) -> PurgeRequest | None:
        request = self.pending()
        if request is None:
            return None
        request.status = DENIED
        request.decided_at = time.time()
        request.decided_by = by
        self._last = request
        self._current = None
        return request

    def finish(self, status: str = EXECUTED) -> None:
        """Close out an approved request once the wipe has run."""
        if self._current is not None:
            self._current.status = status
            self._last = self._current
            self._current = None

    def clear(self) -> None:
        self._current = None
