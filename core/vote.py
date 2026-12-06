"""Quorum votes on a /purge request.

The flow this adds, when wipe.vote_role_ids is not empty:

    a staff member runs /purge
      -> everyone holding a voting role is DMed Accept / Deny
      -> more than the threshold accept  -> the request reaches the panel
      -> otherwise                       -> refused, and said so in the log

The vote never authorises a wipe by itself. It decides only whether the
request is worth putting in front of the owner, who still has to approve it in
the panel with the wipe password, the confirm phrase and the server name. So
this can only ever make a wipe harder to start, never easier.

No asyncio and no discord here on purpose: the counting rules are the part
worth testing, and they are testable offline because this module is pure.

Decisions baked in, with reasons:

- **The requester does not vote and is not counted.** They already said what
  they want by running the command. Counting them would let a lone moderator
  carry their own motion 1-0.
- **Unreachable people are not counted.** A moderator with DMs closed cannot
  answer, and leaving them in the denominator would let closed DMs make
  quorum unreachable. The tally reports how many were skipped so the owner
  can see when a vote was decided by a small slice of the team.
- **Nobody reachable means the vote fails.** Never pass by default: a vote
  with no voters is not unanimous consent, it is no answer at all.
- **A decision lands the moment it is arithmetically certain**, so a vote that
  cannot be rescued does not sit there burning its timeout.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

ACCEPT = "accept"
DENY = "deny"

PENDING = "pending"
PASSED = "passed"
FAILED = "failed"
EXPIRED = "expired"


@dataclass
class Ballot:
    voter_id: int
    voter_name: str
    choice: str | None = None
    reachable: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "voter_id": str(self.voter_id),
            "voter_name": self.voter_name,
            "choice": self.choice,
            "reachable": self.reachable,
        }


@dataclass
class PurgeVote:
    requester_id: int
    requester_name: str
    reason: str
    guild_id: int
    created_at: float
    expires_at: float
    threshold_percent: int = 50
    status: str = PENDING
    ballots: dict[int, Ballot] = field(default_factory=dict)

    # ---- roll ----

    def add_voter(self, voter_id: int, voter_name: str) -> None:
        """Add someone to the roll. The requester is never on it."""
        if voter_id == self.requester_id:
            return
        self.ballots.setdefault(voter_id, Ballot(voter_id=voter_id, voter_name=voter_name))

    def mark_unreachable(self, voter_id: int) -> None:
        """Their DMs are shut. Drops them from the denominator."""
        ballot = self.ballots.get(voter_id)
        if ballot is not None:
            ballot.reachable = False
            ballot.choice = None

    # ---- counting ----

    @property
    def eligible(self) -> list[Ballot]:
        return [b for b in self.ballots.values() if b.reachable]

    @property
    def unreachable(self) -> int:
        return sum(1 for b in self.ballots.values() if not b.reachable)

    @property
    def accepts(self) -> int:
        return sum(1 for b in self.eligible if b.choice == ACCEPT)

    @property
    def denies(self) -> int:
        return sum(1 for b in self.eligible if b.choice == DENY)

    @property
    def undecided(self) -> int:
        return sum(1 for b in self.eligible if b.choice is None)

    @property
    def needed(self) -> int:
        """Accepts required to pass: strictly more than the threshold share.

        At the default 50% and four voters this is 3, not 2, because "more
        than half of four" is three. Integer arithmetic throughout, so there
        is no float rounding to argue about at the boundary.
        """
        total = len(self.eligible)
        if total <= 0:
            return 0
        return min(total, (total * self.threshold_percent) // 100 + 1)

    @property
    def seconds_left(self) -> float:
        return max(0.0, self.expires_at - time.time())

    # ---- state ----

    def cast(self, voter_id: int, choice: str) -> tuple[bool, str]:
        """Record a vote. Returns (accepted, message for the voter)."""
        if self.status != PENDING:
            return False, "This vote has already finished."
        if choice not in (ACCEPT, DENY):
            return False, "Unknown choice."
        ballot = self.ballots.get(voter_id)
        if ballot is None:
            return False, "You are not on the roll for this vote."
        if not ballot.reachable:
            return False, "Your ballot was marked unreachable."

        # Changing your mind is allowed right up until the vote resolves.
        ballot.choice = choice
        self.resolve()
        return True, ("Recorded: accept." if choice == ACCEPT else "Recorded: deny.")

    def resolve(self) -> str:
        """Settle the vote if the outcome is already certain. Returns status."""
        if self.status != PENDING:
            return self.status

        if not self.eligible:
            # Nobody could be asked. Fail closed.
            self.status = FAILED
            return self.status

        needed = self.needed
        if self.accepts >= needed:
            self.status = PASSED
        elif self.accepts + self.undecided < needed:
            # Even if every remaining voter accepted, it could not pass.
            self.status = FAILED
        elif self.seconds_left <= 0:
            self.status = EXPIRED
        return self.status

    def expire(self) -> str:
        """Force a decision at the deadline on whatever has come in."""
        if self.status != PENDING:
            return self.status
        if self.eligible and self.accepts >= self.needed:
            self.status = PASSED
        else:
            self.status = EXPIRED
        return self.status

    @property
    def passed(self) -> bool:
        return self.status == PASSED

    @property
    def decided(self) -> bool:
        return self.status != PENDING

    # ---- reporting ----

    def tally_line(self) -> str:
        total = len(self.eligible)
        parts = [
            f"{self.accepts} accepted",
            f"{self.denies} denied",
            f"{self.undecided} did not answer",
            f"needed {self.needed} of {total}",
        ]
        if self.unreachable:
            parts.append(f"{self.unreachable} unreachable by DM")
        return ", ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        return {
            "requester_id": str(self.requester_id),
            "requester_name": self.requester_name,
            "reason": self.reason,
            "guild_id": str(self.guild_id),
            "status": self.status,
            "threshold_percent": self.threshold_percent,
            "accepts": self.accepts,
            "denies": self.denies,
            "undecided": self.undecided,
            "unreachable": self.unreachable,
            "eligible": len(self.eligible),
            "needed": self.needed,
            "seconds_left": round(self.seconds_left),
            "tally": self.tally_line(),
            "ballots": [b.to_dict() for b in self.ballots.values()],
        }


@dataclass
class PurgeVoteStore:
    """One vote at a time, matching the single pending request slot.

    In memory on purpose, like the request store: a restart killing an open
    vote is the fail-safe direction.
    """

    _current: PurgeVote | None = field(default=None)
    _last: PurgeVote | None = field(default=None)

    def open(
        self,
        *,
        requester_id: int,
        requester_name: str,
        reason: str,
        guild_id: int,
        minutes: float,
        threshold_percent: int,
    ) -> tuple[PurgeVote | None, str | None]:
        # A live vote blocks a new one; a lapsed one is closed out first so a
        # stale slot cannot wedge the command shut.
        if self._current is not None:
            self._current.resolve()
            if self._current.status == PENDING and self._current.seconds_left > 0:
                return None, (
                    f"a vote on {self._current.requester_name}'s purge request is "
                    f"already running ({round(self._current.seconds_left)}s left)"
                )
            self._current.expire()
            self._last = self._current
            self._current = None

        now = time.time()
        vote = PurgeVote(
            requester_id=requester_id,
            requester_name=requester_name,
            reason=reason,
            guild_id=guild_id,
            created_at=now,
            expires_at=now + max(1.0, minutes * 60.0),
            threshold_percent=max(1, min(100, int(threshold_percent))),
        )
        self._current = vote
        return vote, None

    def current(self) -> PurgeVote | None:
        return self._current

    def last(self) -> PurgeVote | None:
        return self._last

    def finish(self) -> None:
        if self._current is not None:
            self._last = self._current
            self._current = None

    def clear(self) -> None:
        self._current = None
