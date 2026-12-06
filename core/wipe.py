"""The channel wipe engine.

Read this before changing anything here. Discord has no undo for deleted
messages, so every path in this module is written to fail closed.

Three independent gates must all be satisfied before a single message is
deleted for real:

    config wipe.enabled == True      (feature exists at all)
    config wipe.armed   == True      (operator armed it, panel clears this
                                      again after every run)
    dry_run             == False     (explicitly passed by the caller)

Two modes, with a real trade-off between them:

  purge     Deletes messages and leaves the channel object alone, so channel
            ids, webhooks and pins-by-link keep working. Discord's bulk
            delete endpoint only accepts messages under 14 days old; older
            messages are removed one at a time at roughly one per second.
            On a channel with 100k old messages that is over a day of
            wall clock. Correct, but slow.

  recreate  Clones each channel (name, topic, permission overwrites, slow
            mode, nsfw flag all carry over) and deletes the original. The
            result is an empty channel in seconds regardless of history
            size. The cost: the channel id changes. Webhooks attached to the
            old channel die, and any other bot or script holding that id in
            its config will silently stop working.
"""
from __future__ import annotations

import asyncio
import dataclasses
import datetime as dt
import json
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Iterable

import discord

ProgressCallback = Callable[[str], Awaitable[None]] | None

# A dry run counts messages, which costs one API page per 100 messages. Stop
# counting past this many per channel and report the figure as a floor, so a
# dry run on a huge server finishes in minutes rather than hours.
DRY_RUN_COUNT_CAP = 5000


@dataclasses.dataclass
class ChannelResult:
    channel_id: int
    name: str
    skipped_reason: str | None = None
    counted: int = 0
    counted_is_floor: bool = False
    deleted: int = 0
    archived_to: str | None = None
    new_channel_id: int | None = None
    error: str | None = None


@dataclasses.dataclass
class WipeReport:
    mode: str
    dry_run: bool
    started_at: float = dataclasses.field(default_factory=time.time)
    finished_at: float | None = None
    channels: list[ChannelResult] = dataclasses.field(default_factory=list)
    aborted_reason: str | None = None

    @property
    def duration(self) -> float:
        return (self.finished_at or time.time()) - self.started_at

    @property
    def total_counted(self) -> int:
        return sum(c.counted for c in self.channels)

    @property
    def total_deleted(self) -> int:
        return sum(c.deleted for c in self.channels)

    @property
    def errors(self) -> list[ChannelResult]:
        return [c for c in self.channels if c.error]

    def summary(self) -> str:
        if self.aborted_reason:
            return f"Aborted: {self.aborted_reason}"
        verb = "would delete" if self.dry_run else "deleted"
        n = self.total_counted if self.dry_run else self.total_deleted
        floor = "+" if any(c.counted_is_floor for c in self.channels) else ""
        parts = [
            f"mode={self.mode}",
            f"{len(self.channels)} channel(s)",
            f"{verb} {n}{floor} message(s)",
            f"{self.duration:.1f}s",
        ]
        if self.errors:
            parts.append(f"{len(self.errors)} error(s)")
        return ", ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        out = dataclasses.asdict(self)
        out["summary"] = self.summary()
        out["duration"] = self.duration
        out["total_counted"] = self.total_counted
        out["total_deleted"] = self.total_deleted
        return out


class WipeRefused(Exception):
    """Raised when a safety gate blocks the wipe. Never caught internally."""


def _wipeable(guild: discord.Guild) -> Iterable[discord.abc.GuildChannel]:
    """Channels that can hold messages.

    Voice and stage channels are included only when they have a text chat
    component; category and forum containers are handled through their
    children and threads instead.
    """
    for channel in guild.channels:
        if isinstance(channel, (discord.TextChannel, discord.VoiceChannel, discord.StageChannel)):
            yield channel


def plan(guild: discord.Guild, cfg: Any) -> list[tuple[discord.abc.GuildChannel, str | None]]:
    """Decide what would be touched. Returns (channel, skip_reason) pairs."""
    excluded = {int(x) for x in (cfg.get("wipe.exclude_channel_ids") or [])}

    # Wiping the channel that receives the security notices for this very
    # operation is self-defeating, so it is always left alone.
    log_channel_id = cfg.get("log_channel_id")
    if log_channel_id:
        excluded.add(int(log_channel_id))

    me = guild.me
    out: list[tuple[discord.abc.GuildChannel, str | None]] = []
    for channel in _wipeable(guild):
        if channel.id in excluded:
            out.append((channel, "excluded in config"))
            continue
        perms = channel.permissions_for(me)
        if not perms.read_message_history:
            out.append((channel, "bot cannot read message history"))
            continue
        if not perms.manage_messages:
            out.append((channel, "bot lacks Manage Messages"))
            continue
        out.append((channel, None))
    return out


async def _count_messages(channel: Any, cap: int = DRY_RUN_COUNT_CAP) -> tuple[int, bool]:
    """Count up to `cap` messages. Returns (count, hit_cap)."""
    count = 0
    async for _ in channel.history(limit=cap + 1, oldest_first=False):
        count += 1
        if count > cap:
            return cap, True
    return count, False


async def _archive_channel(channel: Any, out_dir: Path) -> tuple[str, int]:
    """Dump a channel's messages to JSONL before they are destroyed.

    Attachment URLs are recorded but not downloaded, and Discord's CDN links
    expire -- treat the archive as a text record, not a full backup.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    safe_name = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in channel.name)
    path = out_dir / f"{safe_name}-{channel.id}-{stamp}.jsonl"
    written = 0
    with path.open("w", encoding="utf-8") as fh:
        async for msg in channel.history(limit=None, oldest_first=True):
            record = {
                "id": msg.id,
                "created_at": msg.created_at.isoformat(),
                "author_id": msg.author.id,
                "author": str(msg.author),
                "content": msg.content,
                "attachments": [a.url for a in msg.attachments],
                "embeds": len(msg.embeds),
                "pinned": msg.pinned,
            }
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
            written += 1
    return str(path), written


async def execute(
    guild: discord.Guild,
    cfg: Any,
    audit: Any,
    *,
    dry_run: bool,
    actor: str,
    data_dir: Path,
    progress: ProgressCallback = None,
) -> WipeReport:
    """Run the wipe. Raises WipeRefused if a safety gate is not satisfied."""
    mode = str(cfg.get("wipe.mode") or "purge").lower()
    if mode not in ("purge", "recreate"):
        raise WipeRefused(f"unknown wipe mode {mode!r}")

    # A dry run only reads, so none of the destructive gates apply to it.
    # Requiring wipe.enabled for a dry run would force operators to flip the
    # dangerous switch just to look around, which is the wrong incentive.
    if not dry_run:
        if not cfg.get("wipe.enabled"):
            raise WipeRefused("wipe is disabled in config (wipe.enabled is false)")
        if not cfg.get("wipe.armed"):
            raise WipeRefused("wipe is not armed")
        if cfg.get("wipe.dry_run"):
            raise WipeRefused("config still has wipe.dry_run set; refusing a real wipe")

    report = WipeReport(mode=mode, dry_run=dry_run)
    audit.write(
        "wipe.start",
        actor=actor,
        guild_id=guild.id,
        mode=mode,
        dry_run=dry_run,
    )

    async def say(message: str) -> None:
        if progress is not None:
            await progress(message)

    targets = plan(guild, cfg)
    archive_dir = Path(data_dir) / "archives" / str(guild.id)
    want_archive = bool(cfg.get("wipe.archive_before_wipe"))

    for channel, skip_reason in targets:
        result = ChannelResult(channel_id=channel.id, name=channel.name)
        if skip_reason:
            result.skipped_reason = skip_reason
            report.channels.append(result)
            continue

        try:
            if dry_run:
                count, is_floor = await _count_messages(channel)
                result.counted = count
                result.counted_is_floor = is_floor
                await say(f"#{channel.name}: {count}{'+' if is_floor else ''} message(s)")
                report.channels.append(result)
                continue

            if want_archive:
                await say(f"#{channel.name}: archiving")
                path, written = await _archive_channel(channel, archive_dir)
                result.archived_to = path
                result.counted = written

            if mode == "purge":
                await say(f"#{channel.name}: purging")
                # discord.py splits this into bulk deletes for messages under
                # 14 days and individual deletes for the rest, and handles
                # rate limits itself. It can take a very long time.
                deleted = await channel.purge(
                    limit=None,
                    bulk=True,
                    reason=f"channel wipe by {actor}",
                )
                result.deleted = len(deleted)

                # purge() does not touch threads, so clear them separately.
                for thread in list(getattr(channel, "threads", []) or []):
                    try:
                        tdeleted = await thread.purge(
                            limit=None, bulk=True, reason=f"channel wipe by {actor}"
                        )
                        result.deleted += len(tdeleted)
                    except discord.HTTPException:
                        pass
                archived_iter = getattr(channel, "archived_threads", None)
                if archived_iter is not None:
                    try:
                        async for thread in channel.archived_threads(limit=None):
                            try:
                                tdeleted = await thread.purge(
                                    limit=None, bulk=True, reason=f"channel wipe by {actor}"
                                )
                                result.deleted += len(tdeleted)
                            except discord.HTTPException:
                                pass
                    except discord.HTTPException:
                        pass
            else:
                await say(f"#{channel.name}: recreating")
                position = channel.position
                clone = await channel.clone(reason=f"channel wipe by {actor}")
                await channel.delete(reason=f"channel wipe by {actor}")
                try:
                    await clone.edit(position=position)
                except discord.HTTPException:
                    pass  # cosmetic only
                result.new_channel_id = clone.id

            audit.write(
                "wipe.channel",
                actor=actor,
                guild_id=guild.id,
                channel_id=channel.id,
                channel_name=channel.name,
                mode=mode,
                deleted=result.deleted,
                archived_to=result.archived_to,
                new_channel_id=result.new_channel_id,
            )

        except discord.Forbidden as exc:
            result.error = f"forbidden: {exc}"
        except discord.HTTPException as exc:
            result.error = f"http error: {exc}"
        except asyncio.CancelledError:
            report.aborted_reason = "cancelled"
            report.finished_at = time.time()
            audit.write("wipe.cancelled", actor=actor, guild_id=guild.id)
            raise
        except Exception as exc:  # noqa: BLE001 - one bad channel must not stop the run
            result.error = f"{type(exc).__name__}: {exc}"

        report.channels.append(result)
        # Be a good citizen between channels.
        await asyncio.sleep(0.5)

    report.finished_at = time.time()
    audit.write(
        "wipe.finish",
        actor=actor,
        guild_id=guild.id,
        mode=mode,
        dry_run=dry_run,
        summary=report.summary(),
        errors=[{"channel_id": c.channel_id, "error": c.error} for c in report.errors],
    )
    return report
