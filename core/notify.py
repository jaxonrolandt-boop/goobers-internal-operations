"""Staff-log announcements in Discord.

One implementation shared by the panel and the cogs, so a wipe announces
itself the same way whether it was started from the web panel, from a slash
command, or by approving a moderator's /purge.

Every function here is best-effort and never raises. A missing log channel, a
revoked permission or a Discord outage must not be able to stop or crash a
wipe that is already running.
"""
from __future__ import annotations

import datetime as dt
from typing import Any

import discord

# Discord's own limits. Going over them makes the API reject the whole
# message, which for a log line means losing it entirely.
DESCRIPTION_LIMIT = 4096
FIELD_VALUE_LIMIT = 1024

COLOUR_DRY_RUN = discord.Colour.blurple()
COLOUR_DANGER = discord.Colour.red()
COLOUR_DONE = discord.Colour.green()
COLOUR_STOPPED = discord.Colour.orange()


def log_channel(guild: discord.Guild | None, cfg: Any) -> discord.TextChannel | None:
    """The configured staff log channel, or None if it is unset or unreachable."""
    if guild is None:
        return None
    channel_id = cfg.get("log_channel_id")
    if not channel_id:
        return None
    try:
        channel = guild.get_channel(int(channel_id))
    except (TypeError, ValueError):
        return None
    return channel if isinstance(channel, discord.TextChannel) else None


def _clip(text: str, limit: int) -> str:
    text = str(text)
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


async def announce(
    guild: discord.Guild | None,
    cfg: Any,
    *,
    title: str,
    description: str = "",
    colour: discord.Colour | None = None,
    fields: list[tuple[str, str]] | None = None,
    footer: str | None = None,
) -> bool:
    """Post an embed to the staff log channel.

    Returns True if it was sent. Swallows every failure, because the callers
    are mid-wipe and a log line is never worth aborting over.
    """
    channel = log_channel(guild, cfg)
    if channel is None:
        return False

    embed = discord.Embed(
        title=_clip(title, 256),
        description=_clip(description, DESCRIPTION_LIMIT),
        colour=colour if colour is not None else discord.Colour.greyple(),
        timestamp=dt.datetime.now(dt.timezone.utc),
    )
    for name, value in (fields or [])[:25]:
        embed.add_field(name=_clip(name, 256), value=_clip(value, FIELD_VALUE_LIMIT), inline=True)
    if footer:
        embed.set_footer(text=_clip(footer, 2048))

    try:
        await channel.send(embed=embed)
        return True
    except (discord.HTTPException, discord.Forbidden, discord.NotFound):
        return False


async def announce_run_started(
    guild: discord.Guild | None, cfg: Any, *, dry_run: bool, actor: str
) -> bool:
    """Say a run has begun, and be unmistakable about which kind it is."""
    if dry_run:
        return await announce(
            guild,
            cfg,
            title="Dry run started",
            description=(
                "Counting messages only. **Nothing is being deleted** and nothing "
                "will be. This is a report, not a wipe."
            ),
            colour=COLOUR_DRY_RUN,
            fields=[("Started by", actor)],
        )
    return await announce(
        guild,
        cfg,
        title="Channel wipe started",
        description=(
            "A **real wipe** is running now. Messages are being deleted and this "
            "cannot be undone."
        ),
        colour=COLOUR_DANGER,
        fields=[("Started by", actor)],
    )


async def announce_run_finished(
    guild: discord.Guild | None,
    cfg: Any,
    *,
    dry_run: bool,
    actor: str,
    summary: str = "",
    error: str | None = None,
) -> bool:
    """Say how a run ended, including when it ended badly."""
    if error:
        stopped = error.strip().lower() == "cancelled"
        return await announce(
            guild,
            cfg,
            title="Dry run stopped" if dry_run else "Wipe stopped",
            description=(
                "Cancelled before it finished."
                if stopped
                else f"Ended early: {error}"
            ),
            colour=COLOUR_STOPPED,
            fields=[("Started by", actor)],
            footer=(
                "Nothing was deleted."
                if dry_run
                else "Messages deleted before it stopped are gone for good."
            ),
        )

    if dry_run:
        return await announce(
            guild,
            cfg,
            title="Dry run finished",
            description=summary or "No channels were counted.",
            colour=COLOUR_DRY_RUN,
            fields=[("Started by", actor)],
            footer="Nothing was deleted. This was a count only.",
        )
    return await announce(
        guild,
        cfg,
        title="Channel wipe finished",
        description=summary or "No channels were wiped.",
        colour=COLOUR_DONE,
        fields=[("Started by", actor)],
    )
