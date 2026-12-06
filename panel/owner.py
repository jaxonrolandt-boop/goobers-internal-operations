"""The owner window's own tools: everything under /api/console/.

None of this is reachable from a web sign-in, whoever signs in and whatever
areas they hold. It answers only to the window the tray opens on the PC the
bot runs on -- see core/console.py for how the panel tells the two apart.

What is here is here because it is too sharp for the web panel: restarting
and stopping the bot, putting a backup back over the live settings and
database, speaking as the bot, taking the bot out of a server, signing
everybody else out, deciding which tabs stop working outside this window,
erasing what the bot holds about a staff member who has asked for that, and
rebuilding a wrecked server from a snapshot of its layout.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import platform
import time
from pathlib import Path
from typing import Any

import aiohttp
import discord
from aiohttp import web

from core import backup, console, layout
from core import staff as staff_book
from core.security import AttemptLimiter
from core.version import VERSION

log = logging.getLogger("panel.owner")

PREFIX = "/api/console/"
# Reached before there is a session, like /api/login.
OPEN_PATHS = (PREFIX + "open", PREFIX + "resume")
LIMIT_KEY = "owner-window"
# Discord's own cap on one message.
MAX_MESSAGE = 2000
# What has to be typed before a backup is put back.
RESTORE_WORD = "RESTORE"
# And before somebody's staff data is erased: there is no putting that back.
ERASE_WORD = "ERASE"
# And before roles and channels are made in the server from a snapshot.
REBUILD_WORD = "REBUILD"
# Overview is left out on purpose: a web panel with no Overview would have
# nowhere to land, and there is nothing on it worth keeping to one room.
LOCKABLE = (
    "wipe", "settings", "roles", "access", "tickets", "applications", "staff", "security", "audit",
)
MANIFEST = Path(__file__).resolve().parent.parent / "update-manifest.json"


def _refuse(text: str, status: int = 400, **extra: Any) -> web.Response:
    return web.json_response({"error": text, **extra}, status=status)


class OwnerConsole:
    def __init__(self, panel: Any) -> None:
        self.panel = panel
        self.bot = panel.bot
        self.cfg = panel.cfg
        self.audit = panel.audit
        self.data_dir: Path = panel.data_dir
        self.limiter = AttemptLimiter(max_failures=5, base_lockout=30.0)
        self.started = time.time()

    # ---- who is asking ----

    @staticmethod
    def direct(request: web.Request) -> bool:
        """Whether this request came straight from this PC, through no proxy."""
        peer = None
        if request.transport is not None:
            info = request.transport.get_extra_info("peername")
            if info:
                peer = str(info[0])
        return console.is_direct(request.headers.get("Host"), request.headers, peer)

    def is_window(self, request: web.Request) -> bool:
        entry = self.panel._session_for(request)
        return bool(entry and entry.get("console")) and self.direct(request)

    def locked_areas(self) -> set[str]:
        """Tabs the owner has kept to the window. Nobody reaches them from
        the web panel while they are listed, owners included."""
        raw = self.cfg.get("panel.window_only_areas") or []
        if isinstance(raw, str):
            raw = [raw]
        return {str(a) for a in raw if str(a) in LOCKABLE}

    def guard(self, request: web.Request) -> web.Response | None:
        """Called for every /api/console/ request. A response means no."""
        if request.path in OPEN_PATHS:
            if not self.direct(request):
                self.audit.write("console.refused", reason="not_this_pc", path=request.path)
                return _refuse("The owner window only opens on the PC the bot runs on.", 403)
            return None
        if not self.is_window(request):
            entry = self.panel._session_for(request) or {}
            self.audit.write(
                "console.denied", path=request.path, by=entry.get("discord_id")
            )
            return _refuse(
                "That is only available in the owner window, on the PC the bot runs on.", 403
            )
        return None

    # ---- opening the window ----

    def _locked_out(self) -> web.Response | None:
        locked = self.limiter.locked_for(LIMIT_KEY)
        if locked > 0:
            return _refuse(f"locked out for {int(locked)}s", 429)
        return None

    def _session(self) -> dict[str, Any]:
        token = self.panel._new_session(console=True)
        return {"token": token, "ttl_seconds": int(self.panel._ttl())}

    async def open(self, request: web.Request) -> web.StreamResponse:
        """Trade the ticket the launcher made for a session and a key."""
        refusal = self._locked_out()
        if refusal is not None:
            return refusal
        body = await self.panel._body(request)
        ticket = str(body.get("ticket") or "")[:200]
        if not console.spend_ticket(self.data_dir, ticket):
            delay = self.limiter.record_failure(LIMIT_KEY)
            self.audit.write("console.refused", reason="bad_ticket", lockout_seconds=int(delay))
            return _refuse(
                "That window was opened too long ago to sign in. Open it again "
                "from the tray icon.",
                403,
            )
        self.limiter.record_success(LIMIT_KEY)
        key = console.new_key(self.data_dir)
        self.audit.write("console.opened")
        return web.json_response({**self._session(), "key": key})

    async def resume(self, request: web.Request) -> web.StreamResponse:
        """Sign the window back in with the key it kept, after a restart."""
        refusal = self._locked_out()
        if refusal is not None:
            return refusal
        body = await self.panel._body(request)
        key = str(body.get("key") or "")[:200]
        if not console.check_key(self.data_dir, key):
            delay = self.limiter.record_failure(LIMIT_KEY)
            self.audit.write("console.refused", reason="bad_key", lockout_seconds=int(delay))
            # forget: the page drops a key that will never work again.
            return _refuse(
                "This window is no longer signed in. Open it again from the tray icon.",
                403,
                forget=True,
            )
        self.limiter.record_success(LIMIT_KEY)
        self.audit.write("console.resumed")
        return web.json_response(self._session())

    async def close(self, request: web.Request) -> web.StreamResponse:
        """Log the window out for good: its session and its key both go."""
        header = request.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            self.panel._sessions.pop(header[7:].strip(), None)
        console.forget_key(self.data_dir)
        self.audit.write("console.closed")
        return web.json_response({"ok": True})

    # ---- what the tab shows ----

    @staticmethod
    def _version() -> str | None:
        try:
            built = json.loads(MANIFEST.read_text(encoding="utf-8")).get("built")
        except (OSError, ValueError, AttributeError):
            return None
        return str(built) if built else None

    async def stats(self, request: web.Request) -> web.StreamResponse:
        """Everything the Stats tab shows. Bot-wide, not one server's."""
        cog = (getattr(self.bot, "cogs", None) or {}).get("Stats")
        if cog is None:
            return _refuse("The stats part of the bot is not running.", 503)
        report = await cog.report()
        sessions = list(self.panel._sessions.values())
        report["panel"] = {
            "requests": getattr(self.panel, "requests_served", 0),
            "web": sum(1 for s in sessions if not s.get("console")),
            "window": sum(1 for s in sessions if s.get("console")),
            "tray": console.tray_running(),
        }
        report["versions"] = {
            "bot": VERSION,
            "built": self._version(),
            "python": platform.python_version(),
            "discord_py": discord.__version__,
            "aiohttp": aiohttp.__version__,
            "system": platform.platform(terse=True),
            "pid": os.getpid(),
        }
        return web.json_response(report)

    async def overview(self, request: web.Request) -> web.StreamResponse:
        bot = self.bot
        sessions = list(self.panel._sessions.values())
        web_sessions = [s for s in sessions if not s.get("console")]
        locked = self.locked_areas()
        from panel.server import PANEL_AREAS  # the two modules need each other

        return web.json_response(
            {
                "bot": {
                    "user": str(bot.user) if getattr(bot, "user", None) else None,
                    "started": self.started,
                    "release": VERSION,
                    "version": self._version(),
                    "python": platform.python_version(),
                    "tray": console.tray_running(),
                    "pid": os.getpid(),
                },
                "servers": [
                    {"id": str(g.id), "name": g.name, "members": g.member_count}
                    for g in bot.guilds
                ],
                "sessions": {
                    "web": len(web_sessions),
                    "window": len(sessions) - len(web_sessions),
                    "names": sorted(
                        {str(s["discord_name"]) for s in web_sessions if s.get("discord_name")}
                    ),
                },
                "areas": [
                    {"key": key, "label": label, "locked": key in locked}
                    for key, label in PANEL_AREAS
                    if key in LOCKABLE
                ],
                "restore": backup.pending_restore(self.data_dir),
            }
        )

    # ---- the bot itself ----

    async def power(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        action = str(body.get("action") or "")
        if action not in ("restart", "stop"):
            return _refuse("restart or stop")
        tray = console.tray_running()
        if action == "restart" and not tray:
            return _refuse(
                "The bot was started without its tray icon, so nothing here can "
                "start it again. Stop it, then run run-tray.cmd.",
                409,
            )
        self.audit.write(f"console.{action}", via="tray" if tray else "itself")
        if tray:
            # The tray owns this process. It does the stopping, and for a
            # restart the starting too; the answer below gets out first.
            console.ask_tray(self.data_dir, action)
        else:
            loop = asyncio.get_running_loop()
            loop.call_later(0.6, lambda: self.panel._spawn(self.bot.close()))
        return web.json_response({"ok": True, "via": "tray" if tray else "itself"})

    async def update(self, request: web.Request) -> web.StreamResponse:
        if not console.tray_running():
            return _refuse(
                "The tray icon is not running, and it is the tray that opens the "
                "updater. Double-click update.cmd in the bot's folder instead.",
                409,
            )
        console.ask_tray(self.data_dir, "update")
        self.audit.write("console.update_opened")
        return web.json_response({"ok": True})

    # ---- backups ----

    async def backups(self, request: web.Request) -> web.StreamResponse:
        rows = await asyncio.to_thread(backup.catalogue, self.data_dir)
        return web.json_response(
            {
                "backups": rows,
                "restore": backup.pending_restore(self.data_dir),
                "word": RESTORE_WORD,
            }
        )

    async def backup_now(self, request: web.Request) -> web.StreamResponse:
        try:
            made = await asyncio.to_thread(
                backup.snapshot_now, self.cfg.path, self.data_dir
            )
        except Exception as exc:  # noqa: BLE001 - told to the person who asked
            log.exception("a backup asked for from the owner window failed")
            self.audit.write("backup.failed", error=f"{type(exc).__name__}: {exc}", asked=True)
            return _refuse(f"The backup could not be made: {exc}", 500)
        self.audit.write(
            "backup.made", day=made["day"], files=made["files"],
            size_kb=made["bytes"] // 1024, asked=True,
        )
        return web.json_response({"ok": True, "id": made["id"], "files": made["files"]})

    async def restore(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        if str(body.get("confirm") or "").strip() != RESTORE_WORD:
            return _refuse(f"Type {RESTORE_WORD} to go ahead.")
        if self.panel._job_running():
            return _refuse("A wipe is running. Wait for it to finish first.", 409)
        ident = body.get("id")
        try:
            pending = await asyncio.to_thread(
                backup.stage_restore,
                self.data_dir,
                ident,
                settings=body.get("settings") is True,
                database=body.get("database") is True,
                by="the owner window",
            )
        except ValueError as exc:
            return _refuse(str(exc)[:1].upper() + str(exc)[1:] + ".")
        tray = console.tray_running()
        self.audit.write(
            "console.restore_staged",
            backup=pending["id"],
            settings=pending["settings"],
            database=pending["database"],
            restarting=tray,
        )
        if tray:
            console.ask_tray(self.data_dir, "restart")
        return web.json_response({"ok": True, "restarting": tray, "restore": pending})

    async def restore_cancel(self, request: web.Request) -> web.StreamResponse:
        gone = backup.cancel_restore(self.data_dir)
        if gone:
            self.audit.write("console.restore_cancelled")
        return web.json_response({"ok": True, "cancelled": gone})

    # ---- speaking as the bot ----

    async def say(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        text = str(body.get("text") or "").strip()
        if not text:
            return _refuse("There is nothing to send.")
        if len(text) > MAX_MESSAGE:
            return _refuse(f"Discord takes {MAX_MESSAGE} characters at most; that is {len(text)}.")
        raw = str(body.get("channel_id") or "")
        channel = guild.get_channel(int(raw)) if raw.isdigit() else None
        if channel is None or not callable(getattr(channel, "send", None)):
            return _refuse("Pick a channel in this server that takes messages.")

        pings = body.get("pings") is True
        allowed = discord.AllowedMentions(everyone=pings, roles=pings, users=pings)
        try:
            await channel.send(text, allowed_mentions=allowed)
        except discord.Forbidden:
            return _refuse(
                f"I cannot post in #{channel.name}. I need View Channel and "
                "Send Messages there.",
                409,
            )
        except discord.HTTPException as exc:
            return _refuse(f"Discord rejected the message: {exc}", 502)
        self.audit.write(
            "console.said",
            guild_id=str(guild.id),
            channel_id=str(channel.id),
            pings=pings,
            text=text[:300],
        )
        return web.json_response({"ok": True, "channel": str(channel.name)})

    # ---- leaving a server ----

    async def leave(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        raw = str(body.get("server_id") or "")
        guild = self.bot.get_guild(int(raw)) if raw.isdigit() else None
        if guild is None:
            return _refuse("The bot is not in that server.")
        if str(body.get("confirm") or "").strip() != str(guild.name).strip():
            return _refuse("Type the server's name exactly as it is shown.")
        if self.panel._job_running() and self.panel._job_guild_id == str(guild.id):
            return _refuse("A wipe is running in that server. Wait for it to finish.", 409)
        try:
            await guild.leave()
        except discord.HTTPException as exc:
            return _refuse(f"Discord would not let the bot leave: {exc}", 502)
        self.audit.write("console.left_server", guild_id=str(guild.id), guild=str(guild.name))
        return web.json_response({"ok": True, "name": str(guild.name)})

    # ---- everybody else ----

    async def end_sessions(self, request: web.Request) -> web.StreamResponse:
        header = request.headers.get("Authorization", "")
        mine = header[7:].strip() if header.startswith("Bearer ") else ""
        doomed = [token for token in self.panel._sessions if token != mine]
        for token in doomed:
            self.panel._sessions.pop(token, None)
        self.audit.write("console.signed_everyone_out", sessions=len(doomed))
        return web.json_response({"ok": True, "ended": len(doomed)})

    async def lock(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        raw = body.get("areas")
        if not isinstance(raw, list):
            return _refuse("areas must be a list")
        chosen = sorted({str(a) for a in raw if str(a) in LOCKABLE})
        before = sorted(self.locked_areas())
        self.cfg.set("panel.window_only_areas", chosen)
        self.cfg.save()
        self.audit.write("console.lock_changed", before=before, after=chosen)
        return web.json_response({"ok": True, "locked": chosen})

    # ---- erasing a staff member's data ----

    async def _member(self, guild: Any, user_id: int) -> Any:
        """The member, asking Discord when the cache does not have them."""
        getter = getattr(guild, "get_member", None)
        member = getter(user_id) if callable(getter) else None
        if member is not None:
            return member
        fetch = getattr(guild, "fetch_member", None)
        if not callable(fetch):
            return None
        try:
            return await asyncio.wait_for(fetch(user_id), timeout=4.0)
        except (discord.HTTPException, asyncio.TimeoutError):
            return None

    @staticmethod
    def _member_names(member: Any) -> list[str]:
        """Every name Discord has for somebody: any of them may be in the log."""
        out: list[str] = []
        for attr in ("display_name", "global_name", "name"):
            value = getattr(member, attr, None)
            if isinstance(value, str) and value.strip() and value not in out:
                out.append(value)
        return out

    def _staff_flags(self, guild: Any, user_id: int, member: Any) -> dict[str, Any]:
        """What erasing does not change: panel access, and holding a staff role."""
        allowed = {str(x) for x in (self.cfg.get("panel.discord_user_ids") or [])}
        wanted = staff_book.staff_role_ids(self.panel._cfg_for(guild))
        roles = getattr(member, "roles", None) or []
        return {
            "access": str(user_id) in allowed,
            "staff": any(getattr(role, "id", None) in wanted for role in roles),
        }

    @staticmethod
    def _person(user_id: int, stored: dict[str, Any], name: str | None, log_lines: int) -> dict[str, Any]:
        return {
            "id": str(user_id),
            "name": name or stored.get("name") or None,
            "records": int(stored.get("records") or 0),
            "wrote": int(stored.get("wrote") or 0),
            "tickets": int(stored.get("tickets") or 0),
            "applications": int(stored.get("applications") or 0),
            "log": int(log_lines or 0),
        }

    async def staff_data(self, request: web.Request) -> web.StreamResponse:
        """Who the bot holds staff data about in this server, and how much.

        With ?id= it is one person, counted exactly, whether or not the
        database knows them: somebody who only ever signed in to the panel is
        in the action log and nowhere else.
        """
        guild = self.panel._guild(request)
        if guild is None:
            return _refuse("Pick a server first.")
        store = self.panel.store
        holders = await asyncio.to_thread(store.staff_data_holders, guild.id)

        raw = request.query.get("id")
        if raw is not None:
            user_id = self.panel._staff_target(raw)
            if user_id is None:
                return _refuse("That is not a Discord user id (15 to 20 digits).")
            stored = holders.get(user_id) or {}
            member = await self._member(guild, user_id)
            names = list(stored.get("names") or []) + self._member_names(member)
            lines = await asyncio.to_thread(
                self.audit.scrub, user_id, names=names, guild_id=guild.id, dry_run=True
            )
            person = self._person(
                user_id, stored, getattr(member, "display_name", None), lines
            )
            person.update(self._staff_flags(guild, user_id, member), in_server=member is not None)
            return web.json_response({"people": [person], "word": ERASE_WORD})

        counts = await asyncio.to_thread(self.audit.mentions, list(holders), guild_id=guild.id)
        people = []
        budget = 5  # each of these is a call to Discord
        for user_id, stored in holders.items():
            name = self.panel._name_for(guild, user_id) or stored.get("name")
            if not name and budget > 0:
                budget -= 1
                name, _present = await self.panel._who(guild, user_id)
            people.append(self._person(user_id, stored, name, counts.get(user_id, 0)))
        people.sort(key=lambda p: (p["name"] is None, str(p["name"] or "").casefold(), p["id"]))
        return web.json_response({"people": people, "word": ERASE_WORD})

    async def staff_erase(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        user_id = self.panel._staff_target(body.get("user_id"))
        if user_id is None:
            return _refuse("That is not a Discord user id (15 to 20 digits).")
        if str(body.get("confirm") or "").strip() != ERASE_WORD:
            return _refuse(f"Type {ERASE_WORD} to go ahead.")

        store = self.panel.store
        holders = await asyncio.to_thread(store.staff_data_holders, guild.id)
        stored = holders.get(user_id) or {}
        # Before anything is removed: the names are how they are found in the log.
        member = await self._member(guild, user_id)
        names = list(stored.get("names") or []) + self._member_names(member)

        erased = await asyncio.to_thread(store.erase_staff_data, guild.id, user_id)
        lines: int | None = None
        problem = None
        if body.get("log") is True:
            try:
                lines = await asyncio.to_thread(
                    self.audit.scrub, user_id, names=names, guild_id=guild.id
                )
            except OSError as exc:
                log.warning("the action log could not be rewritten: %s", exc)
                problem = (
                    "Their data is out of the database, but the action log could "
                    "not be rewritten just now. Run this again to finish."
                )
        self.panel._names.pop((int(guild.id), user_id), None)
        # Counts only. Naming them here would put them straight back.
        self.audit.write(
            "console.staff_data_erased",
            guild_id=str(guild.id),
            lines=erased["records"],
            written=erased["wrote"],
            tickets=erased["tickets"],
            applications=erased["applications"],
            log_lines=lines,
        )
        return web.json_response(
            {
                "ok": True,
                "erased": {**erased, "log": lines},
                "problem": problem,
                **self._staff_flags(guild, user_id, member),
            }
        )

    # ---- server layout snapshots ----

    def _layout_cog(self) -> Any:
        return self.panel._cog("Layout")

    def _members_known(self) -> bool:
        return bool(getattr(self.bot, "members_intent", False))

    def _layout_job(self, guild: Any) -> dict[str, Any] | None:
        cog = self._layout_cog()
        job = getattr(cog, "job", None) if cog is not None else None
        if not job or job.get("guild_id") != str(guild.id):
            return None
        return {
            "snapshot": job.get("snapshot"),
            "started": job.get("started"),
            "done": bool(job.get("done")),
            "lines": list(job.get("lines") or [])[-200:],
            "error": job.get("error"),
            "report": job.get("report"),
        }

    async def layouts(self, request: web.Request) -> web.StreamResponse:
        guild = self.panel._guild(request)
        if guild is None:
            return _refuse("Pick a server first.")
        cog = self._layout_cog()
        rows = await asyncio.to_thread(layout.listing, self.data_dir, guild.id)
        enabled, keep = cog.settings() if cog is not None else (False, 14)
        return web.json_response(
            {
                "snapshots": rows,
                "enabled": enabled,
                "keep": keep,
                "members_known": self._members_known(),
                "running": cog is not None,
                "job": self._layout_job(guild),
                "word": REBUILD_WORD,
            }
        )

    async def layout_take(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        cog = self._layout_cog()
        if cog is None:
            return _refuse("The layout part of the bot is not running.", 503)
        snap_id = await cog.take(guild, by="the owner window")
        return web.json_response({"ok": True, "id": snap_id})

    async def layout_compare(self, request: web.Request) -> web.StreamResponse:
        guild = self.panel._guild(request)
        if guild is None:
            return _refuse("Pick a server first.")
        snap_id = str(request.query.get("id") or "")
        snap = await asyncio.to_thread(layout.load, self.data_dir, guild.id, snap_id)
        if snap is None:
            return _refuse("That snapshot is not there any more.", 404)
        now = layout.capture(guild, members_known=self._members_known())
        return web.json_response(
            {
                "id": snap_id,
                "taken_at": snap.get("taken_at"),
                "members_known": bool(snap.get("members_known")),
                **layout.compare(snap, now),
                "word": REBUILD_WORD,
            }
        )

    async def layout_rebuild(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        if str(body.get("confirm") or "").strip() != REBUILD_WORD:
            return _refuse(f"Type {REBUILD_WORD} to go ahead.")
        cog = self._layout_cog()
        if cog is None:
            return _refuse("The layout part of the bot is not running.", 503)
        problem = cog.start_rebuild(guild, str(body.get("id") or ""), by="the owner window")
        if problem:
            return _refuse(problem, 409)
        return web.json_response({"ok": True})

    # ---- routes ----

    def add_routes(self, app: web.Application) -> None:
        post, get = app.router.add_post, app.router.add_get
        post(PREFIX + "open", self.open)
        post(PREFIX + "resume", self.resume)
        post(PREFIX + "close", self.close)
        get(PREFIX + "overview", self.overview)
        get(PREFIX + "stats", self.stats)
        post(PREFIX + "power", self.power)
        post(PREFIX + "update", self.update)
        get(PREFIX + "backups", self.backups)
        post(PREFIX + "backups/make", self.backup_now)
        post(PREFIX + "backups/restore", self.restore)
        post(PREFIX + "backups/cancel", self.restore_cancel)
        post(PREFIX + "say", self.say)
        post(PREFIX + "leave", self.leave)
        post(PREFIX + "sessions/end", self.end_sessions)
        post(PREFIX + "lock", self.lock)
        get(PREFIX + "staff-data", self.staff_data)
        post(PREFIX + "staff-data/erase", self.staff_erase)
        get(PREFIX + "layout", self.layouts)
        post(PREFIX + "layout/take", self.layout_take)
        get(PREFIX + "layout/compare", self.layout_compare)
        post(PREFIX + "layout/rebuild", self.layout_rebuild)
