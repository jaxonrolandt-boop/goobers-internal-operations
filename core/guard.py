"""The arithmetic behind the anti-raid and the anti-nuke.

Kept apart from Discord so it can be tested without a connection: sliding
windows of who did what when, which permissions a lockdown takes off
@everyone, and the settings with their limits applied.
"""
from __future__ import annotations

import collections
from typing import Any, Hashable

import discord

# Where an alert goes is decided in one place, for the bot and the tray alike.
from core.downtime import alert_channel_id, alert_role_ids  # noqa: F401 - re-exported

# What a lockdown takes off @everyone: talking, in channels and in threads,
# starting threads, and reacting. Reading is left alone, so members can still
# see what staff post about it. Only the bits @everyone actually had are
# taken, and only those are handed back afterwards.
LOCK_PERMISSIONS = discord.Permissions(
    send_messages=True,
    send_messages_in_threads=True,
    create_public_threads=True,
    create_private_threads=True,
    add_reactions=True,
)
LOCK_MASK = LOCK_PERMISSIONS.value

# Discord will not pause invites for longer than this.
MAX_INVITE_PAUSE = 24 * 3600

# The anti-nuke's checks: the setting that holds each limit, what it is
# called in an alert, and the audit-log actions that count towards it.
NUKE_CHECKS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "channel_deletes": ("security.nuke_channel_deletes", "deleted channels", ("channel_delete",)),
    "role_deletes": ("security.nuke_role_deletes", "deleted roles", ("role_delete",)),
    "bans": ("security.nuke_bans", "banned or kicked members", ("ban", "kick", "member_prune")),
    "channel_creates": ("security.nuke_channel_creates", "created channels", ("channel_create",)),
}
# Action name -> check name.
NUKE_ACTIONS: dict[str, str] = {
    action: check for check, (_, _, actions) in NUKE_CHECKS.items() for action in actions
}


def _whole(value: Any, default: int, low: int, high: int) -> int:
    """A setting that should be a whole number, kept inside its limits."""
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(low, min(high, number))


def raid_settings(cfg: Any) -> dict[str, Any]:
    return {
        "joins": _whole(cfg.get("security.raid_joins"), 10, 3, 1000),
        "window": _whole(cfg.get("security.raid_window_seconds"), 60, 5, 3600),
        "minutes": _whole(cfg.get("security.lockdown_minutes"), 60, 0, 7 * 24 * 60),
        "pause_invites": cfg.get("security.lockdown_pause_invites") is not False,
    }


def nuke_settings(cfg: Any) -> dict[str, Any]:
    limits = {
        check: _whole(cfg.get(path), 0, 0, 1000) for check, (path, _, _) in NUKE_CHECKS.items()
    }
    return {
        "window": _whole(cfg.get("security.nuke_window_seconds"), 60, 5, 3600),
        "limits": limits,
    }


class Window:
    """Who did something, and when, over the last few seconds.

    One deque per key. add() drops what has slid out of the window and
    returns what is left, the new hit included, so the caller compares one
    length with its limit.
    """

    def __init__(self) -> None:
        self._hits: dict[Hashable, collections.deque[tuple[float, Any]]] = {}

    def add(self, key: Hashable, now: float, seconds: float, item: Any = None, weight: int = 1) -> list[tuple[float, Any]]:
        hits = self._hits.setdefault(key, collections.deque())
        for _ in range(max(1, int(weight))):
            hits.append((now, item))
        while hits and hits[0][0] <= now - seconds:
            hits.popleft()
        # A runaway key cannot grow without end: past a thousand, the limit
        # has long been crossed and the oldest hits say nothing new.
        while len(hits) > 1000:
            hits.popleft()
        return list(hits)

    def clear(self, key: Hashable) -> None:
        self._hits.pop(key, None)

    def drop_older(self, now: float, seconds: float) -> None:
        """Forget keys nobody has touched within the window."""
        for key in [k for k, hits in self._hits.items() if not hits or hits[-1][0] <= now - seconds]:
            del self._hits[key]


def lock_bits(current: int) -> tuple[int, int]:
    """(@everyone's permissions during a lockdown, the bits that took away)."""
    removed = int(current) & LOCK_MASK
    return int(current) & ~LOCK_MASK, removed


def unlock_value(current: int, removed: int) -> int:
    """@everyone's permissions once a lockdown ends.

    Only what the lockdown took is put back. Anything changed by hand while
    it lasted is kept, and nothing @everyone did not have before is given.
    """
    return int(current) | (int(removed) & LOCK_MASK)


def alert_ping(cfg: Any, owner_id: Any) -> tuple[str, discord.AllowedMentions]:
    """Who an alert pings: the alert roles, or the server owner without them."""
    roles = alert_role_ids(cfg)
    if roles:
        text = " ".join(f"<@&{r}>" for r in roles)
        return text, discord.AllowedMentions(
            everyone=False, users=False, roles=[discord.Object(r) for r in roles]
        )
    try:
        owner = int(owner_id)
    except (TypeError, ValueError):
        return "", discord.AllowedMentions.none()
    return f"<@{owner}>", discord.AllowedMentions(
        everyone=False, roles=False, users=[discord.Object(owner)]
    )


def trusted(cfg: Any, user_id: int, owner_id: Any) -> bool:
    """Whether the anti-nuke leaves this person alone."""
    try:
        if int(owner_id) == int(user_id):
            return True
    except (TypeError, ValueError):
        pass
    return str(user_id) in {str(x) for x in (cfg.get("security.trusted_user_ids") or [])}
