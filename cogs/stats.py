"""The numbers behind the owner window's Stats tab.

Counts what happens -- messages (never what they say), slash commands,
button presses, forms sent, people joining and leaving -- as a row per day
in the database. Keeps the last hour of Discord latency, the event loop's
delay, the machine's load and the bot's connection history in memory.
core/stats.py has the run history, the machine readings and the rest.

Only the owner window shows any of it.
"""
from __future__ import annotations

import asyncio
import collections
import datetime as dt
import logging
import math
import os
import threading
import time
from typing import Any

import discord
from discord.ext import commands, tasks

from core import stats

log = logging.getLogger("bot.stats")

# What the tab counts day by day, in the order it shows them.
ACTIVITY = ("messages", "commands", "buttons", "forms", "joins", "leaves")
COMMAND_PREFIX = "command:"
SIZES_FOR = 300.0  # seconds a reading of the data folder is good for


def today(now: float | None = None) -> str:
    return dt.datetime.fromtimestamp(time.time() if now is None else now).strftime("%Y-%m-%d")


def days_back(n: int, now: float | None = None) -> str:
    """The date ``n`` days before today."""
    base = dt.datetime.fromtimestamp(time.time() if now is None else now).date()
    return (base - dt.timedelta(days=n)).strftime("%Y-%m-%d")


class Stats(commands.Cog):
    LATENCY_KEEP = 240  # an hour, one reading every 15 seconds
    LAG_KEEP = 120  # a minute, one reading every half second

    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.store = bot.store
        self.data_dir = bot.data_dir
        self.uptime = stats.UptimeBook(self.data_dir)
        self.uptime.begin(os.getpid(), started=stats.PROCESS_STARTED)
        self.errors = stats.level_counter()
        self.pending: collections.Counter[tuple[str, str]] = collections.Counter()
        self.latency: collections.deque[tuple[float, float]] = collections.deque(maxlen=self.LATENCY_KEEP)
        self.lag: collections.deque[float] = collections.deque(maxlen=self.LAG_KEEP)
        self.cpu = stats.CpuMeter()
        self.connected_since: float | None = None
        self.first_connected: float | None = None
        self.disconnects = 0
        self.resumes = 0
        self.last_disconnect: float | None = None
        self._sizes: dict[str, Any] | None = None
        self._sizes_at = 0.0
        self._ticks = 0
        self._probe: asyncio.Task[None] | None = None

    async def cog_load(self) -> None:
        self.cpu.sample()
        self.sample.start()
        self._probe = asyncio.create_task(self._watch_loop(), name="stats-loop-delay")

    async def cog_unload(self) -> None:
        self.sample.cancel()
        if self._probe is not None:
            self._probe.cancel()
        try:
            self.write(self.take())
            self.uptime.touch()
        except Exception:  # noqa: BLE001 - shutting down; nothing to tell
            log.exception("could not save the stats on the way out")

    # ---- counting ----

    def bump(self, key: str, n: int = 1, now: float | None = None) -> None:
        self.pending[(today(now), key)] += n

    def take(self) -> dict[tuple[str, str], int]:
        """What has been counted since the last time, handed over and
        forgotten. Only ever called on the event loop, where the counting is."""
        pending, self.pending = self.pending, collections.Counter()
        return dict(pending)

    def write(self, pending: dict[tuple[str, str], int]) -> bool:
        """Save counts handed over by take(). Safe off the event loop."""
        if not pending:
            return True
        try:
            self.store.bump_stats(pending)
            return True
        except Exception:  # noqa: BLE001 - counts are worth keeping, not crashing over
            log.exception("could not save the activity counts")
            return False

    async def flush(self) -> None:
        pending = self.take()
        if not await asyncio.to_thread(self.write, pending):
            for key, n in pending.items():
                self.pending[key] += n

    @commands.Cog.listener()
    async def on_message(self, message: discord.Message) -> None:
        if message.guild is not None and not message.author.bot:
            self.bump("messages")

    @commands.Cog.listener()
    async def on_interaction(self, interaction: discord.Interaction) -> None:
        kind = {
            discord.InteractionType.application_command: "commands",
            discord.InteractionType.component: "buttons",
            discord.InteractionType.modal_submit: "forms",
        }.get(interaction.type)
        if kind:
            self.bump(kind)

    @commands.Cog.listener()
    async def on_app_command_completion(self, interaction: discord.Interaction, command: Any) -> None:
        name = getattr(command, "qualified_name", None) or getattr(command, "name", None)
        if name:
            self.bump(f"{COMMAND_PREFIX}/{name}")

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member) -> None:
        self.bump("joins")

    @commands.Cog.listener()
    async def on_raw_member_remove(self, payload: discord.RawMemberRemoveEvent) -> None:
        self.bump("leaves")

    # ---- the connection ----

    @commands.Cog.listener()
    async def on_ready(self) -> None:
        now = time.time()
        if self.connected_since is None:
            self.connected_since = now
        if self.first_connected is None:
            self.first_connected = now

    @commands.Cog.listener()
    async def on_resumed(self) -> None:
        self.resumes += 1
        if self.connected_since is None:
            self.connected_since = time.time()

    @commands.Cog.listener()
    async def on_disconnect(self) -> None:
        if self.connected_since is not None:
            self.disconnects += 1
            self.last_disconnect = time.time()
        self.connected_since = None

    # ---- readings taken all the time ----

    @tasks.loop(seconds=15)
    async def sample(self) -> None:
        now = time.time()
        latency = getattr(self.bot, "latency", None)
        if isinstance(latency, float) and math.isfinite(latency) and latency > 0:
            self.latency.append((now, round(latency * 1000, 1)))
        self.cpu.sample()
        self._ticks += 1
        if self._ticks % 2 == 0:
            await asyncio.to_thread(self.uptime.touch)
        if self._ticks % 4 == 0:
            await self.flush()

    @sample.error
    async def _sample_failed(self, exc: BaseException) -> None:
        log.error("stats sampling stopped: %s", exc)

    async def _watch_loop(self) -> None:
        """How late the bot gets round to things. A busy or stuck bot answers
        everything late, and this is where that shows first."""
        loop = asyncio.get_running_loop()
        while True:
            before = loop.time()
            await asyncio.sleep(0.5)
            self.lag.append(max(0.0, (loop.time() - before - 0.5) * 1000))

    # ---- what the tab shows ----

    async def sizes(self) -> dict[str, Any]:
        if self._sizes is None or time.time() - self._sizes_at > SIZES_FOR:
            self._sizes = await asyncio.to_thread(stats.data_sizes, self.data_dir)
            self._sizes_at = time.time()
        return {**self._sizes, "read_at": self._sizes_at}

    def _discord(self) -> dict[str, Any]:
        bot = self.bot
        guilds = list(getattr(bot, "guilds", None) or [])
        tree = getattr(bot, "tree", None)
        try:
            commands_known = sum(1 for _ in tree.walk_commands()) if tree is not None else 0
        except Exception:  # noqa: BLE001 - a count, not worth failing the tab over
            commands_known = 0
        points = list(self.latency)
        values = [ms for _, ms in points]
        latency = getattr(bot, "latency", None)
        return {
            "latency_ms": round(latency * 1000, 1) if isinstance(latency, float) and math.isfinite(latency) else None,
            "latency": points,
            "latency_avg": round(sum(values) / len(values), 1) if values else None,
            "latency_min": min(values) if values else None,
            "latency_max": max(values) if values else None,
            "servers": len(guilds),
            "members": sum(int(getattr(g, "member_count", 0) or 0) for g in guilds),
            "channels": sum(len(getattr(g, "channels", []) or []) for g in guilds),
            "roles": sum(len(getattr(g, "roles", []) or []) for g in guilds),
            "users_seen": len(getattr(bot, "users", []) or []),
            "commands": commands_known,
            "members_intent": bool(getattr(getattr(bot, "intents", None), "members", False)),
            "connected_since": self.connected_since,
            "first_connected": self.first_connected,
            "disconnects": self.disconnects,
            "resumes": self.resumes,
            "last_disconnect": self.last_disconnect,
        }

    def _activity(self, now: float) -> dict[str, Any]:
        totals = {
            "today": self.store.stat_totals(today(now)),
            "week": self.store.stat_totals(days_back(6, now)),
            "month": self.store.stat_totals(days_back(29, now)),
            "all": self.store.stat_totals(),
        }

        def plain(counts: dict[str, int]) -> dict[str, int]:
            return {key: counts.get(key, 0) for key in ACTIVITY}

        def top(counts: dict[str, int]) -> list[list[Any]]:
            used = [
                [key[len(COMMAND_PREFIX):], n]
                for key, n in counts.items()
                if key.startswith(COMMAND_PREFIX) and n
            ]
            return sorted(used, key=lambda item: (-item[1], item[0]))[:10]

        by_day = self.store.stat_days(days_back(13, now), ACTIVITY)
        daily = []
        for back in range(13, -1, -1):
            day = days_back(back, now)
            daily.append({"day": day, **{key: by_day.get(day, {}).get(key, 0) for key in ACTIVITY}})
        return {
            "counting_since": self.store.stat_first_day(),
            **{name: plain(counts) for name, counts in totals.items()},
            "top_week": top(totals["week"]),
            "top_all": top(totals["all"]),
            "daily": daily,
        }

    def _machine(self) -> dict[str, Any]:
        lag = list(self.lag)
        loop = asyncio.get_running_loop()
        return {
            "bot_memory": stats.process_memory(),
            "pc_memory": stats.pc_memory(),
            "cpu": dict(self.cpu.latest),
            "cpus": self.cpu.cpus,
            "loop_delay_ms": round(lag[-1], 1) if lag else None,
            "loop_delay_max_ms": round(max(lag), 1) if lag else None,
            "threads": threading.active_count(),
            "tasks": len(asyncio.all_tasks(loop)),
            "pc_up": stats.pc_uptime(),
        }

    async def report(self) -> dict[str, Any]:
        now = time.time()
        await self.flush()
        records = await asyncio.to_thread(self.store.record_counts)
        activity = await asyncio.to_thread(self._activity, now)
        return {
            "now": now,
            "process_started": stats.PROCESS_STARTED,
            "uptime": self.uptime.summary(now),
            "discord": self._discord(),
            "activity": activity,
            "machine": self._machine(),
            "data": await self.sizes(),
            "records": records,
            "log": self.errors.report(),
        }


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Stats(bot))
