"""A copy of each server's layout once a day, and rebuilding from one.

See core/layout.py for what a snapshot holds and what a rebuild does. This
takes them on a timer -- once a day per server, kept for
``snapshots.keep`` -- and runs a rebuild, which can take minutes, in the
background for the owner window to watch.

No snapshot is taken on the day the anti-nuke has had to act in a server:
a copy of the wreckage is no use, and it would push a good copy out.
"""
from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Any

import discord
from discord.ext import commands, tasks

from core import layout

log = logging.getLogger("bot.layout")

DAY = 24 * 3600


class Layout(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.store = bot.store      # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]
        self.data_dir = Path(getattr(bot, "data_dir", "data"))
        # The rebuild running now or last run: what the owner window shows.
        self.job: dict[str, Any] | None = None
        self._task: asyncio.Task[None] | None = None

    async def cog_unload(self) -> None:
        if self.daily.is_running():
            self.daily.cancel()

    @commands.Cog.listener()
    async def on_ready(self) -> None:
        if not self.daily.is_running():
            self.daily.start()

    def settings(self) -> tuple[bool, int]:
        enabled = self.cfg.get("snapshots.enabled") is not False
        keep = self.cfg.get("snapshots.keep")
        if isinstance(keep, bool) or not isinstance(keep, int):
            keep = 14
        return enabled, max(1, min(keep, 365))

    def members_known(self) -> bool:
        return bool(getattr(self.bot, "members_intent", False))

    async def take(self, guild: discord.Guild, *, by: str) -> str:
        """Take one now. Returns its id."""
        snap = layout.capture(guild, members_known=self.members_known())
        _, keep = self.settings()
        snap_id = await asyncio.to_thread(layout.save, self.data_dir, snap)
        pruned = await asyncio.to_thread(layout.prune, self.data_dir, guild.id, keep)
        self.audit.write(
            "layout.snapshot_taken",
            guild_id=str(guild.id),
            id=snap_id,
            by=by,
            roles=len(snap["roles"]),
            channels=len(snap["channels"]),
            pruned=pruned,
        )
        return snap_id

    async def take_due(self, now: float | None = None) -> list[int]:
        """A snapshot of every server that has not had one today."""
        enabled, _ = self.settings()
        if not enabled:
            return []
        now = now or time.time()
        taken = []
        for guild in list(self.bot.guilds):
            newest = layout.newest_at(self.data_dir, guild.id)
            if newest is not None and now - newest < DAY - 1800:
                continue
            nuked = self.store.last_nuke_at(guild.id)
            if nuked is not None and now - nuked < DAY:
                continue
            try:
                await self.take(guild, by="the daily snapshot")
                taken.append(guild.id)
            except Exception:  # noqa: BLE001 - one server must not stop the rest
                log.exception("layout snapshot of %s failed", guild.id)
        return taken

    @tasks.loop(minutes=30)
    async def daily(self) -> None:
        try:
            await self.take_due()
        except Exception:  # noqa: BLE001 - one bad pass must not end the loop
            log.exception("layout snapshot pass failed")

    # ---- rebuilding ----

    def running(self) -> bool:
        return self._task is not None and not self._task.done()

    def start_rebuild(self, guild: discord.Guild, snap_id: str, *, by: str) -> str | None:
        """Start one in the background. A reason it cannot, or None."""
        if self.running():
            return "A rebuild is already running."
        snap = layout.load(self.data_dir, guild.id, snap_id)
        if snap is None:
            return "That snapshot is not there any more."
        self.job = {
            "guild_id": str(guild.id),
            "snapshot": snap_id,
            "by": by,
            "started": time.time(),
            "lines": [],
            "done": False,
            "report": None,
            "error": None,
        }
        self._task = asyncio.get_running_loop().create_task(self._run(guild, snap, snap_id, by))
        return None

    async def _run(self, guild: discord.Guild, snap: dict[str, Any], snap_id: str, by: str) -> None:
        job = self.job or {}
        lines: list[str] = job.setdefault("lines", [])

        def say(text: str) -> None:
            lines.append(text)
            del lines[:-400]

        self.audit.write("layout.rebuild_started", guild_id=str(guild.id), snapshot=snap_id, by=by)
        try:
            report = await layout.rebuild(
                guild,
                snap,
                members_known=self.members_known(),
                reason=f"Rebuilt from the {snap_id} snapshot by {by}"[:400],
                say=say,
            )
            job["report"] = report
            say(
                f"Done: made {layout.count(report['roles'], 'role')} and "
                f"{layout.count(report['channels'], 'channel')}, "
                f"and gave roles back to {layout.count(report['given'], 'member')}."
            )
            for problem in report["problems"]:
                say(f"Problem: {problem}")
            self.audit.write(
                "layout.rebuilt",
                guild_id=str(guild.id),
                snapshot=snap_id,
                by=by,
                roles=report["roles"],
                channels=report["channels"],
                given=report["given"],
                problems=len(report["problems"]),
            )
        except Exception as exc:  # noqa: BLE001 - reported to the window
            log.exception("rebuild of %s failed", guild.id)
            job["error"] = f"{type(exc).__name__}: {exc}"
            say(f"Stopped: {job['error']}")
            self.audit.write("layout.rebuild_failed", guild_id=str(guild.id), snapshot=snap_id, error=job["error"])
        finally:
            job["done"] = True


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Layout(bot))
