"""Small helpers the ticket and application cogs share.

Not a cog. The loader in bot.py skips any file whose name starts with an
underscore, so this is never handed to load_extension.
"""
from __future__ import annotations

import math
from typing import Any

import discord

BUTTON_STYLES: dict[str, discord.ButtonStyle] = {
    "primary": discord.ButtonStyle.primary,
    "secondary": discord.ButtonStyle.secondary,
    "success": discord.ButtonStyle.success,
    "danger": discord.ButtonStyle.danger,
}

# For notices that name people without pinging them.
QUIET = discord.AllowedMentions.none()


def button_style(name: Any) -> discord.ButtonStyle:
    return BUTTON_STYLES.get(str(name or ""), discord.ButtonStyle.primary)


def emoji_or_none(text: Any) -> str | None:
    """Discord wants None, not "", for a button with no emoji."""
    cleaned = str(text or "").strip()
    return cleaned or None


def clip(text: Any, limit: int) -> str:
    """Cut to a Discord limit, marking that something was cut."""
    value = str(text or "")
    if len(value) <= limit:
        return value
    return value[: max(0, limit - 3)].rstrip() + "..."


def span(seconds: float) -> str:
    """A duration the way a person would say it: "3d 4h", "2h 05m", "40s"."""
    total = max(0, int(seconds))
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes, secs = divmod(rest, 60)
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes:02d}m"
    if minutes:
        return f"{minutes}m"
    return f"{secs}s"


def role_ids(value: Any) -> set[int]:
    out: set[int] = set()
    for item in value or []:
        try:
            out.add(int(item))
        except (TypeError, ValueError):
            continue
    return out


def has_any_role(member: discord.Member, wanted: set[int]) -> bool:
    return bool(wanted) and any(role.id in wanted for role in member.roles)


def number(value: Any, default: float = 0.0) -> float:
    """A setting that should be a number, whatever was actually stored."""
    try:
        out = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    # float() is happy with "nan" and "inf"; int() and time arithmetic are
    # not, and every caller goes on to one or the other.
    return out if math.isfinite(out) else default


def as_int(value: Any) -> int | None:
    """A stored id as a number, or None when it is not one.

    Ids are kept as text. One somebody mistyped into config.json by hand
    should read as "not set", not raise half-way through closing a ticket.
    """
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return None


async def find_member(guild: discord.Guild, user_id: Any) -> discord.Member | None:
    """The member, from the cache if it is there and from Discord if not.

    Without the members intent the cache holds almost nobody, so a cache miss
    says nothing about whether the person is still in the server.
    """
    try:
        uid = int(user_id)
    except (TypeError, ValueError):
        return None
    member = guild.get_member(uid)
    if member is not None:
        return member
    try:
        return await guild.fetch_member(uid)
    except (discord.NotFound, discord.HTTPException):
        return None
