"""The arithmetic behind the anti-raid and the anti-nuke.

Kept apart from Discord so it can be tested without a connection: sliding
windows of who did what when, which permissions a lockdown takes off
@everyone, which audit-log entries count towards which limit, when the
strict hours are on, which powers are too dangerous to hand out, and the
settings with their limits applied.
"""
from __future__ import annotations

import collections
import time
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
# called in an alert, and the audit-log actions that count towards it. Some
# actions only count in part: see nuke_check().
NUKE_CHECKS: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "channel_deletes": ("security.nuke_channel_deletes", "deleted channels", ("channel_delete",)),
    "role_deletes": ("security.nuke_role_deletes", "deleted roles", ("role_delete",)),
    "bans": ("security.nuke_bans", "banned or kicked members", ("ban", "kick", "member_prune")),
    "channel_creates": ("security.nuke_channel_creates", "created channels", ("channel_create",)),
    # A timeout of somebody else. Lifting one does not count.
    "timeouts": ("security.nuke_timeouts", "timed out members", ("member_update",)),
    # Roles taken off somebody else: staff being stripped of their powers.
    # Roles given do not count, and neither does somebody dropping their own.
    "role_removals": ("security.nuke_role_removals", "took roles off members", ("member_role_update",)),
    # A webhook can post @everyone as fast as it likes, as anybody.
    "webhooks": ("security.nuke_webhook_creates", "created webhooks", ("webhook_create",)),
    # A channel or role given a new name. Other changes do not count: moving
    # channels about or tidying permissions is ordinary work.
    "renames": ("security.nuke_renames", "renamed channels or roles", ("channel_update", "role_update")),
    "emoji_deletes": ("security.nuke_emoji_deletes", "deleted emojis or stickers", ("emoji_delete", "sticker_delete")),
}
# Action name -> check name.
NUKE_ACTIONS: dict[str, str] = {
    action: check for check, (_, _, actions) in NUKE_CHECKS.items() for action in actions
}

# What else can put somebody on the anti-nuke's list, and how an alert or
# the panel says it. These take one action, not a run of them.
INCIDENT_WORDS: dict[str, str] = {
    **{check: words for check, (_, words, _) in NUKE_CHECKS.items()},
    "admin_grant": "handed out Administrator or a dangerous power",
    "bot_add": "was a bot added by somebody not trusted",
    "quarantine": "were quarantined by hand",
}

# What @everyone may never be given by anybody but the people in charge:
# each one lets every member of the server wreck it, or ping all of it.
# Any other role may be given these in the ordinary run of things -- that is
# how a moderator role is made -- so for those only Administrator counts.
DANGEROUS_POWERS: tuple[str, ...] = (
    "administrator",
    "manage_guild",
    "manage_roles",
    "manage_channels",
    "manage_webhooks",
    "ban_members",
    "kick_members",
    "moderate_members",
    "mention_everyone",
)

# Discord will not time anybody out for longer than 28 days.
MAX_TIMEOUT_MINUTES = 28 * 24 * 60
# Somebody the anti-nuke stopped stays stopped this long at most, unless
# somebody in charge lets them go sooner: any roles given back to them, and
# any lifting of their timeout, by anybody else is undone meanwhile.
HOLD_SECONDS = 7 * 24 * 3600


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


def strict_now(cfg: Any, hour: int | None = None) -> bool:
    """Whether the strict hours are on at this hour, by this PC's clock.

    From strict_from_hour up to strict_to_hour, round midnight if the first
    is the later: 22 to 7 is ten at night until seven in the morning. The
    same hour for both means all day.
    """
    if cfg.get("security.strict_hours") is not True:
        return False
    if hour is None:
        hour = time.localtime().tm_hour
    start = _whole(cfg.get("security.strict_from_hour"), 0, 0, 23)
    end = _whole(cfg.get("security.strict_to_hour"), 8, 0, 23)
    if start == end:
        return True
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def strict_limit(limit: int) -> int:
    """A limit during the strict hours: half, rounded up. 0 stays off."""
    return 0 if limit <= 0 else max(1, (limit + 1) // 2)


def nuke_settings(cfg: Any, hour: int | None = None) -> dict[str, Any]:
    strict = strict_now(cfg, hour)
    limits = {
        check: _whole(cfg.get(path), 0, 0, 1000) for check, (path, _, _) in NUKE_CHECKS.items()
    }
    if strict:
        limits = {check: strict_limit(limit) for check, limit in limits.items()}
    return {
        "window": _whole(cfg.get("security.nuke_window_seconds"), 60, 5, 3600),
        "limits": limits,
        "strict": strict,
        "timeout_minutes": _whole(cfg.get("security.nuke_timeout_minutes"), 1440, 0, MAX_TIMEOUT_MINUTES),
        "dm_owner": cfg.get("security.dm_owner_on_nuke") is not False,
        "guard_admin": cfg.get("security.guard_admin_grants") is not False,
        "guard_bots": cfg.get("security.guard_bot_adds") is True,
    }


def nuke_check(action: str, entry: Any) -> str | None:
    """Which limit this audit-log entry counts towards, or None.

    Most actions count whole. A member update counts only when it times
    somebody out, a role update on a member only when it takes roles off
    somebody else, and a channel or role change only when it renames it.
    """
    check = NUKE_ACTIONS.get(action)
    if check is None:
        return None
    after = getattr(entry, "after", None)
    before = getattr(entry, "before", None)
    target_id = getattr(getattr(entry, "target", None), "id", None)
    on_self = target_id is not None and entry.user_id is not None and int(target_id) == int(entry.user_id)
    if check == "timeouts":
        return check if getattr(after, "timed_out_until", None) is not None and not on_self else None
    if check == "role_removals":
        return check if getattr(before, "roles", None) and not on_self else None
    if check == "renames":
        return check if hasattr(after, "name") else None
    return check


def _perm_value(value: Any) -> int:
    if value is None:
        return 0
    if isinstance(value, discord.Permissions):
        return value.value
    try:
        return int(getattr(value, "value", value))
    except (TypeError, ValueError):
        return 0


def dangerous_gained(before: Any, after: Any, *, everyone: bool) -> list[str]:
    """The dangerous powers a role has just been given, by name.

    For @everyone, any of DANGEROUS_POWERS. For any other role, only
    Administrator: giving a role Ban Members is how a moderator role is
    made, and nothing to stop.
    """
    gained = _perm_value(after) & ~_perm_value(before)
    names = DANGEROUS_POWERS if everyone else ("administrator",)
    return [name for name in names if gained & discord.Permissions(**{name: True}).value]


def take_powers(value: Any, names: list[str] | tuple[str, ...]) -> int:
    """A role's permissions with these ones taken out."""
    mask = 0
    for name in names:
        mask |= discord.Permissions(**{name: True}).value
    return _perm_value(value) & ~mask


# How Discord's own settings name each dangerous power.
POWER_LABELS: dict[str, str] = {
    "administrator": "Administrator",
    "manage_guild": "Manage Server",
    "manage_roles": "Manage Roles",
    "manage_channels": "Manage Channels",
    "manage_webhooks": "Manage Webhooks",
    "ban_members": "Ban Members",
    "kick_members": "Kick Members",
    "moderate_members": "Timeout Members",
    "mention_everyone": "Mention @everyone",
}


def power_label(name: str) -> str:
    return POWER_LABELS.get(name, name.replace("_", " ").title())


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


def in_charge(cfg: Any, user_id: int, owner_id: Any) -> bool:
    """Whether this person may overrule the anti-nuke.

    The server owner, the bot's owners (owner_ids) and the trusted list.
    Only they may give back what it took, let somebody it stopped go, hand
    out Administrator, or quarantine somebody by hand. Manage Server is
    deliberately not enough: the staff member who has gone rogue may well
    hold it, and so may a friend of theirs.
    """
    if trusted(cfg, user_id, owner_id):
        return True
    return str(user_id) in {str(x) for x in (cfg.get("owner_ids") or [])}
