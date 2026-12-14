"""Anti-raid, anti-nuke, the alert channel, and the heartbeat the tray watches.

Anti-raid. When ``security.raid_joins`` members join within
``security.raid_window_seconds``, the server is locked down: @everyone loses
the right to talk, start threads and react, and invites are paused, so the
raid stops growing and the accounts already in cannot post. The alert lists
who joined, with buttons to end the lockdown and to kick them. It lifts
itself after ``security.lockdown_minutes``. /lockdown starts and ends one by
hand. Seeing members join needs the Server Members intent.

Anti-nuke. Somebody who deletes channels or roles, bans or kicks, creates
channels, times members out, takes roles off other members, makes webhooks,
renames things or deletes emojis faster than the limits allow -- a member of
staff gone rogue, an admin account that has been taken over, or a bot gone
wrong -- has every role the bot can reach taken off them, which takes their
power with it, and is timed out. A bot doing it is kicked instead. During the
strict hours every limit is halved.

Some things take no run of them. Somebody not in charge giving a role
Administrator, giving @everyone a dangerous power, or giving somebody a role
with Administrator has it put back and is stopped there and then; a bot
added by somebody not in charge can be kicked as it arrives.

Whoever it stops stays stopped: roles given back to them, or their timeout
lifted, by anybody but the people in charge are undone. The people in charge
are the server owner, the bot's owners and the trusted list. Only they may
press the button that lets somebody go, and /quarantine stops somebody by
hand. They are never acted on themselves, only reported. Every stop is
DMed to the owners as well as posted, and goes on a staff member's record.
The actions are read from the server's audit log, which needs View Audit Log.

Both are off until switched on in the panel, per server, because both change
the server by themselves.

The heartbeat is a small file this writes every few seconds. The tray reads
it to tell when the bot is down, and says so in the alert channel. See
core/downtime.py.
"""
from __future__ import annotations

import datetime as dt
import logging
import time
from pathlib import Path
from typing import Any

import discord
from discord import app_commands
from discord.ext import commands, tasks

from cogs._ui import QUIET, clip, find_member, span
from core import downtime, guard
from core import staff as staff_book

log = logging.getLogger("bot.security")

RED = discord.Colour(0xE5484D)
AMBER = discord.Colour(0xE09B3D)
GREEN = discord.Colour(0x3FB27F)

# Permissions that make somebody staff for the purpose of the raid kick:
# nobody holding one of these is kicked as a raider, whenever they joined.
STAFF_POWERS = (
    "administrator",
    "manage_guild",
    "manage_roles",
    "manage_channels",
    "manage_messages",
    "kick_members",
    "ban_members",
    "moderate_members",
)
# The same alert about the same person is not sent twice within this long.
ACTED_COOLDOWN = 120.0
IN_CHARGE_ONLY = "Only the server owner, the bot's owners and the trusted list can do that."


def _who(user: Any, user_id: Any) -> str:
    name = str(user) if user is not None else ""
    return f"<@{user_id}>" + (f" ({discord.utils.escape_markdown(name)})" if name else "")


def _by(member: Any) -> str:
    """How a person is written into the database and the audit log."""
    return f"{member} ({member.id})"


# ---- buttons on the alerts ----
#
# Matched by pattern, so they work on an alert posted before a restart. The
# id in each is the lockdown or incident the alert was about.


class EndLockdownButton(
    discord.ui.DynamicItem[discord.ui.Button], template=r"security:end:(?P<id>\d{1,18})"
):
    def __init__(self, lockdown_id: int) -> None:
        super().__init__(
            discord.ui.Button(
                label="End the lockdown",
                style=discord.ButtonStyle.success,
                custom_id=f"security:end:{lockdown_id}",
            )
        )
        self.lockdown_id = lockdown_id

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: Any, match: Any, /) -> "EndLockdownButton":
        return cls(int(match["id"]))

    async def callback(self, interaction: discord.Interaction) -> None:
        cog = interaction.client.get_cog("Security")  # type: ignore[attr-defined]
        if cog is not None:
            await cog.button_end(interaction, self.lockdown_id)


class KickRaidersButton(
    discord.ui.DynamicItem[discord.ui.Button], template=r"security:kick:(?P<id>\d{1,18})"
):
    def __init__(self, lockdown_id: int, label: str = "Kick the new accounts") -> None:
        super().__init__(
            discord.ui.Button(
                label=label,
                style=discord.ButtonStyle.danger,
                custom_id=f"security:kick:{lockdown_id}",
            )
        )
        self.lockdown_id = lockdown_id

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: Any, match: Any, /) -> "KickRaidersButton":
        return cls(int(match["id"]))

    async def callback(self, interaction: discord.Interaction) -> None:
        cog = interaction.client.get_cog("Security")  # type: ignore[attr-defined]
        if cog is not None:
            await cog.button_kick(interaction, self.lockdown_id)


class GiveRolesBackButton(
    discord.ui.DynamicItem[discord.ui.Button], template=r"security:restore:(?P<id>\d{1,18})"
):
    def __init__(self, incident_id: int, label: str = "It was a mistake: give their roles back") -> None:
        super().__init__(
            discord.ui.Button(
                label=label,
                style=discord.ButtonStyle.secondary,
                custom_id=f"security:restore:{incident_id}",
            )
        )
        self.incident_id = incident_id

    @classmethod
    async def from_custom_id(cls, interaction: discord.Interaction, item: Any, match: Any, /) -> "GiveRolesBackButton":
        return cls(int(match["id"]))

    async def callback(self, interaction: discord.Interaction) -> None:
        cog = interaction.client.get_cog("Security")  # type: ignore[attr-defined]
        if cog is not None:
            await cog.button_restore(interaction, self.incident_id)


def lockdown_view(lockdown_id: int, joined: int) -> discord.ui.View:
    view = discord.ui.View(timeout=None)
    view.add_item(EndLockdownButton(lockdown_id))
    if joined:
        view.add_item(KickRaidersButton(lockdown_id, f"Kick the {joined} new account{'s' if joined != 1 else ''}"))
    return view


class Security(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.store = bot.store      # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]
        self.data_dir = Path(getattr(bot, "data_dir", "data"))
        self.joins = guard.Window()
        self.actions = guard.Window()
        # (guild, user) -> when the anti-nuke last acted on them.
        self._acted: dict[tuple[int, int], float] = {}
        # Servers a lockdown is being started in, and who joined meanwhile.
        self._starting: dict[int, list[tuple[int, float]]] = {}
        self._connected = False
        self._started = time.time()

    async def cog_load(self) -> None:
        self.bot.add_dynamic_items(EndLockdownButton, KickRaidersButton, GiveRolesBackButton)
        if not self.heartbeat.is_running():
            self.heartbeat.start()

    async def cog_unload(self) -> None:
        for loop in (self.heartbeat, self.lockdown_timer):
            if loop.is_running():
                loop.cancel()

    # ---- connection, for the heartbeat ----

    @commands.Cog.listener()
    async def on_ready(self) -> None:
        self._connected = True
        if not self.lockdown_timer.is_running():
            self.lockdown_timer.start()

    @commands.Cog.listener()
    async def on_connect(self) -> None:
        self._connected = True

    @commands.Cog.listener()
    async def on_resumed(self) -> None:
        self._connected = True

    @commands.Cog.listener()
    async def on_disconnect(self) -> None:
        self._connected = False

    def write_heartbeat(self) -> None:
        owners = {
            str(g.id): str(g.owner_id) for g in self.bot.guilds if getattr(g, "owner_id", None)
        }
        try:
            downtime.write_heartbeat(
                self.data_dir,
                connected=self._connected and not self.bot.is_closed(),
                started=self._started,
                owners=owners,
            )
        except OSError as exc:
            log.warning("could not write the heartbeat: %s", exc)

    @tasks.loop(seconds=downtime.BEAT_SECONDS)
    async def heartbeat(self) -> None:
        self.write_heartbeat()

    # ---- who may press the buttons ----

    def may_act(self, user: Any) -> bool:
        if not isinstance(user, discord.Member):
            return False
        if user.id == user.guild.owner_id:
            return True
        if str(user.id) in {str(o) for o in (self.cfg.get("owner_ids") or [])}:
            return True
        return bool(user.guild_permissions.manage_guild)

    # ---- the alert channel ----

    def alert_channel(self, guild: discord.Guild) -> Any:
        channel_id = guard.alert_channel_id(self.cfg.for_guild(guild.id))
        channel = guild.get_channel(channel_id) if channel_id else None
        return channel if hasattr(channel, "send") else None

    async def send_alert(
        self,
        guild: discord.Guild,
        embed: discord.Embed,
        *,
        view: discord.ui.View | None = None,
        ping: bool = True,
    ) -> discord.Message | None:
        channel = self.alert_channel(guild)
        if channel is None:
            log.warning("no alert channel in %s for: %s", guild.id, embed.title)
            self.audit.write("security.alert_undelivered", guild_id=str(guild.id), why="no alert channel")
            return None
        content, mentions = ("", QUIET)
        if ping:
            content, mentions = guard.alert_ping(self.cfg.for_guild(guild.id), guild.owner_id)
        kwargs: dict[str, Any] = {"embed": embed, "allowed_mentions": mentions}
        if view is not None:
            kwargs["view"] = view
        try:
            return await channel.send(content or None, **kwargs)
        except discord.HTTPException as exc:
            log.warning("could not post an alert in %s: %s", guild.id, exc)
            self.audit.write(
                "security.alert_undelivered", guild_id=str(guild.id), why=f"{type(exc).__name__}"
            )
            return None

    async def test_alert(self, guild: discord.Guild, by: str) -> tuple[bool, str]:
        channel = self.alert_channel(guild)
        if channel is None:
            return False, "No alert channel is set, and there is no log channel to fall back on."
        embed = discord.Embed(
            title="Test alert",
            description=(
                "This is where raids, nukes and the bot going down will be "
                f"announced, pinging whoever is pinged here. Sent from the panel by {by}."
            ),
            colour=GREEN,
        )
        sent = await self.send_alert(guild, embed)
        if sent is None:
            return False, f"The bot could not post in #{getattr(channel, 'name', '?')}. Check it may send messages there."
        return True, f"#{getattr(channel, 'name', '?')}"

    # ---- anti-raid ----

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member) -> None:
        guild = member.guild
        if not self.cfg.for_guild(guild.id).get("security.raid_enabled"):
            return
        now = time.time()
        if guild.id in self._starting:
            self._starting[guild.id].append((member.id, now))
            return
        active = self.store.active_lockdown(guild.id)
        if active is not None:
            self.store.add_raid_joins(active["id"], [(member.id, now)])
            return
        settings = guard.raid_settings(self.cfg)
        hits = self.joins.add(guild.id, now, settings["window"], member.id)
        if len(hits) < settings["joins"]:
            return
        self.joins.clear(guild.id)
        await self.start_lockdown(
            guild,
            by="the anti-raid",
            reason=f"{len(hits)} members joined within {settings['window']} seconds",
            joiners=[(uid, at) for at, uid in hits],
        )

    async def start_lockdown(
        self,
        guild: discord.Guild,
        *,
        by: str,
        reason: str,
        joiners: list[tuple[int, float]] | tuple = (),
    ) -> dict[str, Any]:
        existing = self.store.active_lockdown(guild.id)
        if existing is not None or guild.id in self._starting:
            return {"ok": False, "already": True, "lockdown": existing, "problems": []}
        self._starting[guild.id] = list(joiners)
        problems: list[str] = []
        try:
            settings = guard.raid_settings(self.cfg)
            everyone = guild.default_role
            locked, removed = guard.lock_bits(everyone.permissions.value)
            if removed:
                try:
                    await everyone.edit(
                        permissions=discord.Permissions(locked), reason=clip(f"Lockdown: {reason}", 400)
                    )
                except discord.HTTPException as exc:
                    log.warning("lockdown could not edit @everyone in %s: %s", guild.id, exc)
                    problems.append(
                        "Members could not be stopped from talking: the bot needs "
                        "Manage Roles."
                    )
                    removed = 0
            now = time.time()
            ends_at = now + settings["minutes"] * 60 if settings["minutes"] else None
            paused = False
            if settings["pause_invites"]:
                until = now + guard.MAX_INVITE_PAUSE
                if ends_at is not None:
                    until = min(until, ends_at)
                try:
                    await guild.edit(
                        invites_disabled_until=dt.datetime.fromtimestamp(until, dt.timezone.utc),
                        reason=clip(f"Lockdown: {reason}", 400),
                    )
                    paused = True
                except discord.HTTPException as exc:
                    log.warning("lockdown could not pause invites in %s: %s", guild.id, exc)
                    problems.append("Invites could not be paused: the bot needs Manage Server.")
            lockdown_id = self.store.start_lockdown(
                guild_id=guild.id,
                started_by=by,
                reason=reason,
                ends_at=ends_at,
                removed_perms=removed,
                invites_paused=paused,
            )
            self.store.add_raid_joins(lockdown_id, self._starting.get(guild.id) or [])
        finally:
            self._starting.pop(guild.id, None)

        joined = self.store.raid_joins(lockdown_id)
        self.audit.write(
            "security.lockdown_started",
            guild_id=str(guild.id),
            by=by,
            reason=reason,
            joined=len(joined),
            invites_paused=paused,
            problems=problems or None,
        )
        log.warning("lockdown started in %s by %s: %s", guild.id, by, reason)
        row = self.store.lockdown(lockdown_id) or {}
        message = await self.send_alert(
            guild, self.lockdown_embed(row, joined, problems), view=lockdown_view(lockdown_id, len(joined))
        )
        if message is not None:
            self.store.set_lockdown_alert(lockdown_id, message.channel.id, message.id)
        return {"ok": True, "lockdown": self.store.lockdown(lockdown_id), "problems": problems}

    @staticmethod
    def lockdown_embed(row: dict[str, Any], joined: list[dict[str, Any]], problems: list[str]) -> discord.Embed:
        lines = [f"**Why:** {row.get('reason') or 'started by hand'}"]
        if row.get("removed_perms"):
            lines.append("Members can still read, but cannot talk, start threads or react.")
        if row.get("invites_paused"):
            lines.append("Invites are paused, so nobody new can join.")
        if row.get("ends_at"):
            lines.append(f"It lifts itself <t:{int(row['ends_at'])}:R>.")
        else:
            lines.append("It lasts until somebody ends it.")
        for problem in problems:
            lines.append(f"\N{WARNING SIGN} {problem}")
        embed = discord.Embed(
            title=f"\N{LOCK} Lockdown, started by {row.get('started_by') or 'somebody'}",
            description="\n".join(lines),
            colour=RED,
        )
        if joined:
            shown = [f"<@{j['user_id']}>" for j in joined[:20]]
            more = len(joined) - len(shown)
            embed.add_field(
                name=f"Joined in the wave ({len(joined)})",
                value=clip(" ".join(shown) + (f" and {more} more" if more else ""), 1024),
                inline=False,
            )
        return embed

    async def end_lockdown(self, guild: discord.Guild, *, by: str) -> dict[str, Any] | None:
        row = self.store.active_lockdown(guild.id)
        if row is None or not self.store.end_lockdown(row["id"], by):
            return None
        problems: list[str] = []
        if row.get("removed_perms"):
            everyone = guild.default_role
            value = guard.unlock_value(everyone.permissions.value, row["removed_perms"])
            try:
                await everyone.edit(permissions=discord.Permissions(value), reason=clip(f"Lockdown ended by {by}", 400))
            except discord.HTTPException as exc:
                log.warning("could not give @everyone its permissions back in %s: %s", guild.id, exc)
                problems.append(
                    "@everyone could not be given back what the lockdown took. "
                    "Do it in Server Settings > Roles > @everyone: Send Messages, "
                    "Send Messages in Threads, Create Threads and Add Reactions."
                )
        if row.get("invites_paused"):
            try:
                await guild.edit(invites_disabled_until=None, reason=clip(f"Lockdown ended by {by}", 400))
            except discord.HTTPException as exc:
                log.warning("could not unpause invites in %s: %s", guild.id, exc)
                problems.append("Invites are still paused. Resume them in Server Settings > Invites.")
        self.audit.write(
            "security.lockdown_ended",
            guild_id=str(guild.id),
            by=by,
            lasted_seconds=int(time.time() - float(row["started_at"])),
            problems=problems or None,
        )
        await self._strip_buttons(guild, row)
        lines = [f"Ended by {by} after {span(time.time() - float(row['started_at']))}."]
        lines += [f"\N{WARNING SIGN} {p}" for p in problems]
        await self.send_alert(
            guild,
            discord.Embed(title="\N{OPEN LOCK} The lockdown is over", description="\n".join(lines), colour=GREEN),
            ping=False,
        )
        return {"ok": True, "problems": problems, "lockdown": self.store.lockdown(row["id"])}

    async def _strip_buttons(self, guild: discord.Guild, row: dict[str, Any]) -> None:
        """Take the buttons off a lockdown's alert once it is over."""
        channel = guild.get_channel(row.get("alert_channel_id") or 0)
        if channel is None or not row.get("alert_message_id"):
            return
        try:
            message = await channel.fetch_message(int(row["alert_message_id"]))
            await message.edit(view=None)
        except (discord.HTTPException, AttributeError):
            pass

    @tasks.loop(seconds=30)
    async def lockdown_timer(self) -> None:
        try:
            for row in self.store.due_lockdowns(time.time()):
                guild = self.bot.get_guild(int(row["guild_id"]))
                if guild is None:
                    self.store.end_lockdown(row["id"], "the timer (the bot is not in that server)")
                    continue
                await self.end_lockdown(guild, by="the timer")
        except Exception:  # noqa: BLE001 - one bad pass must not end the loop
            log.exception("lockdown timer pass failed")

    def looks_like_staff(self, member: discord.Member) -> bool:
        perms = member.guild_permissions
        if any(getattr(perms, name, False) for name in STAFF_POWERS):
            return True
        gcfg = self.cfg.for_guild(member.guild.id)
        wanted = staff_book.staff_role_ids(gcfg) | staff_book.manager_role_ids(gcfg)
        return any(role.id in wanted for role in member.roles)

    async def kick_raiders(self, guild: discord.Guild, lockdown_id: int, *, by: str) -> dict[str, Any]:
        row = self.store.lockdown(lockdown_id)
        if row is None or int(row["guild_id"]) != guild.id:
            return {"ok": False, "error": "That lockdown is not in this server."}
        gcfg = self.cfg.for_guild(guild.id)
        me = guild.me
        kicked = skipped = gone = failed = 0
        for join in self.store.raid_joins(lockdown_id):
            member = guild.get_member(int(join["user_id"])) or await find_member(guild, join["user_id"])
            if member is None:
                gone += 1
                continue
            if (
                member.bot
                or guard.trusted(gcfg, member.id, guild.owner_id)
                or self.looks_like_staff(member)
                or (me is not None and member.top_role >= me.top_role)
            ):
                skipped += 1
                continue
            try:
                await member.kick(reason=clip(f"Joined in a raid (lockdown {lockdown_id}); kicked by {by}", 400))
                kicked += 1
            except discord.HTTPException:
                failed += 1
        self.store.add_lockdown_kicks(lockdown_id, kicked)
        self.audit.write(
            "security.raiders_kicked",
            guild_id=str(guild.id),
            lockdown=lockdown_id,
            by=by,
            kicked=kicked,
            skipped=skipped,
            gone=gone,
            failed=failed,
        )
        return {"ok": True, "kicked": kicked, "skipped": skipped, "gone": gone, "failed": failed}

    @staticmethod
    def kick_words(out: dict[str, Any]) -> str:
        if not out.get("ok"):
            return str(out.get("error") or "Nothing was done.")
        parts = [f"Kicked {out['kicked']}."]
        if out["gone"]:
            parts.append(f"{out['gone']} had already left.")
        if out["skipped"]:
            parts.append(f"{out['skipped']} left alone: bots, staff, or trusted.")
        if out["failed"]:
            parts.append(f"{out['failed']} could not be kicked: the bot needs Kick Members.")
        return " ".join(parts)

    # ---- anti-nuke ----

    def in_charge(self, guild: discord.Guild, user_id: Any) -> bool:
        """The server owner, the bot's owners and the trusted list."""
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return False
        return guard.in_charge(self.cfg.for_guild(guild.id), uid, guild.owner_id)

    def _cooling(self, guild: discord.Guild, actor_id: int, now: float) -> bool:
        """True if the anti-nuke acted on this person moments ago, so a run of
        entries already on their way does not raise the alarm again and
        again. Otherwise notes that it is acting now."""
        last = self._acted.get((guild.id, actor_id))
        if last is not None and now - last < ACTED_COOLDOWN:
            return True
        self._acted[(guild.id, actor_id)] = now
        return False

    @commands.Cog.listener()
    async def on_audit_log_entry_create(self, entry: discord.AuditLogEntry) -> None:
        action = getattr(entry.action, "name", "")
        guild = entry.guild
        actor_id = entry.user_id
        me = self.bot.user
        if actor_id is None or (me is not None and int(actor_id) == me.id):
            return
        if not self.cfg.for_guild(guild.id).get("security.nuke_enabled"):
            return
        actor_id = int(actor_id)
        settings = guard.nuke_settings(self.cfg)
        await self.watch_powers(guild, actor_id, action, entry, settings)

        check = guard.nuke_check(action, entry)
        if check is None:
            return
        limit = settings["limits"][check]
        if not limit:
            return
        weight = 1
        if action == "member_prune":
            weight = int(getattr(getattr(entry, "extra", None), "members_removed", 1) or 1)
        key = (guild.id, actor_id, check)
        now = time.time()
        hits = self.actions.add(key, now, settings["window"], weight=weight)
        if len(hits) < limit:
            return
        self.actions.clear(key)
        if self._cooling(guild, actor_id, now):
            return
        await self.stop_nuker(guild, actor_id, check, len(hits), settings["window"])

    # -- the actions one of is enough for --

    async def watch_powers(
        self, guild: discord.Guild, actor_id: int, action: str, entry: Any, settings: dict[str, Any]
    ) -> None:
        """What does not wait for a limit: Administrator handed out, a bot
        added, and somebody the anti-nuke stopped being let go by somebody
        not in charge."""
        if action == "member_role_update":
            await self._roles_given(guild, actor_id, entry, settings)
        elif action == "member_update":
            await self._timeout_lifted(guild, actor_id, entry)
        elif action in ("role_update", "role_create") and settings["guard_admin"]:
            await self._role_powers(guild, actor_id, action, entry)
        elif action == "bot_add" and settings["guard_bots"]:
            await self._bot_added(guild, actor_id, entry)

    def _release(self, guild: discord.Guild, held: dict[str, Any], actor_id: int, how: str) -> None:
        """Somebody in charge let a held person go by hand, in Discord."""
        member = guild.get_member(actor_id)
        by = f"{member} ({actor_id})" if member is not None else str(actor_id)
        if self.store.mark_restored(held["id"], f"{by}, {how}"):
            self.audit.write(
                "security.hold_released",
                guild_id=str(guild.id),
                user_id=str(held["user_id"]),
                incident=held["id"],
                by=by,
                how=how,
            )

    def _held(self, guild: discord.Guild, user_id: Any) -> dict[str, Any] | None:
        try:
            uid = int(user_id)
        except (TypeError, ValueError):
            return None
        return self.store.held_incident(guild.id, uid, time.time() - guard.HOLD_SECONDS)

    async def _roles_given(
        self, guild: discord.Guild, actor_id: int, entry: Any, settings: dict[str, Any]
    ) -> None:
        added = list(getattr(entry.after, "roles", None) or [])
        target_id = getattr(entry.target, "id", None)
        if not added or target_id is None:
            return
        held = self._held(guild, target_id)
        if self.in_charge(guild, actor_id):
            if held is not None:
                self._release(guild, held, actor_id, "by giving them roles by hand")
            return
        if held is not None:
            await self._keep_held(guild, held, actor_id, roles=added)
            return
        if not settings["guard_admin"]:
            return
        powerful = [guild.get_role(int(r.id)) for r in added]
        powerful = [r for r in powerful if r is not None and not r.managed and r.permissions.administrator]
        if not powerful:
            return
        member = await find_member(guild, target_id)
        names = ", ".join(r.name for r in powerful)
        undone = None
        problem = None
        if member is not None:
            try:
                await member.remove_roles(*powerful, reason=clip(f"Anti-nuke: {names} given by {actor_id}, who may not hand out Administrator", 400))
                undone = f"took {names} back off {_who(member, member.id)}"
            except discord.HTTPException:
                problem = f"{names} could not be taken back off them: the bot needs Manage Roles, and a role above it."
        await self._instant(
            guild,
            actor_id,
            detail=f"gave {_who(member, target_id)} a role with Administrator: {names}",
            undone=undone,
            problem=problem,
        )

    async def _timeout_lifted(self, guild: discord.Guild, actor_id: int, entry: Any) -> None:
        after = entry.after
        if not hasattr(after, "timed_out_until") or getattr(after, "timed_out_until", None) is not None:
            return
        target_id = getattr(entry.target, "id", None)
        held = self._held(guild, target_id) if target_id is not None else None
        if held is None or not held.get("timeout_until") or float(held["timeout_until"]) <= time.time():
            return
        if self.in_charge(guild, actor_id):
            self._release(guild, held, actor_id, "by lifting their timeout by hand")
            return
        await self._keep_held(guild, held, actor_id, timeout=True)

    async def _keep_held(
        self,
        guild: discord.Guild,
        held: dict[str, Any],
        actor_id: int,
        *,
        roles: list[Any] = (),  # type: ignore[assignment]
        timeout: bool = False,
    ) -> None:
        """Undo somebody not in charge letting a held person go."""
        member = await find_member(guild, held["user_id"])
        if member is None:
            return
        actor = guild.get_member(actor_id)
        reason = clip(
            f"Anti-nuke: {member} is held until the server owner, the bot's owners or the trusted list "
            "let them go", 400,
        )
        done: list[str] = []
        problems: list[str] = []
        if roles:
            me = guild.me
            real = [guild.get_role(int(r.id)) for r in roles]
            real = [r for r in real if r is not None and (me is None or r < me.top_role)]
            if real:
                try:
                    await member.remove_roles(*real, reason=reason)
                    done.append("took the roles back off them: " + ", ".join(r.name for r in real))
                except discord.HTTPException:
                    problems.append("The roles could not be taken back: the bot needs Manage Roles.")
            if len(real) < len(roles):
                problems.append("Some of the roles sit at or above the bot's own, and were left on them.")
            what = "gave roles back to"
        else:
            what = "lifted the timeout of"
        if timeout:
            until = float(held["timeout_until"])
            try:
                await member.timeout(dt.datetime.fromtimestamp(until, dt.timezone.utc), reason=reason)
                done.append(f"timed them out again, until <t:{int(until)}:f>")
            except discord.HTTPException:
                problems.append("They could not be timed out again: the bot needs Moderate Members.")
        self.audit.write(
            "security.hold_kept",
            guild_id=str(guild.id),
            user_id=str(held["user_id"]),
            incident=held["id"],
            by=str(actor_id),
            undone=bool(done),
            problem=" ".join(problems) or None,
        )
        log.warning("anti-nuke in %s: %s %s %s, who is held; undone", guild.id, actor_id, what, member.id)
        lines = [
            f"{_who(actor, actor_id)} {what} {_who(member, member.id)}, whom the anti-nuke stopped "
            f"<t:{int(held['at'])}:R>.",
        ]
        if done:
            lines.append("The bot " + " and ".join(done) + ".")
        lines += [f"\N{WARNING SIGN} {p}" for p in problems]
        lines.append(
            "Only the server owner, the bot's owners and the trusted list can let somebody the "
            "anti-nuke stopped go: with the button on its alert, or by doing it themselves."
        )
        embed = discord.Embed(
            title=f"\N{OCTAGONAL SIGN} Anti-nuke: kept {clip(str(member), 100)} stopped",
            description="\n".join(lines),
            colour=AMBER,
        )
        await self.send_alert(guild, embed)
        await self.tell_owners(guild, embed)

    async def _role_powers(self, guild: discord.Guild, actor_id: int, action: str, entry: Any) -> None:
        role_id = getattr(entry.target, "id", None)
        role = guild.get_role(int(role_id)) if role_id is not None else None
        after = getattr(entry.after, "permissions", None)
        # A bot's own role is made by Discord when it is invited, with what
        # its invite asked for. Bots arriving are guard_bot_adds' business.
        if role is None or after is None or role.managed:
            return
        before = getattr(entry.before, "permissions", None) if action == "role_update" else None
        everyone = role.is_default()
        gained = guard.dangerous_gained(before, after, everyone=everyone)
        if not gained or self.in_charge(guild, actor_id):
            return
        label = "@everyone" if everyone else f"the role {role.name}"
        powers = ", ".join(guard.power_label(p) for p in gained)
        undone = None
        problem = None
        me = guild.me
        if me is not None and not everyone and role >= me.top_role:
            problem = (
                f"{label} sits at or above the bot's own role, so its permissions could not be put "
                "back. Take " + powers + " off it in Server Settings > Roles."
            )
        else:
            try:
                await role.edit(
                    permissions=discord.Permissions(guard.take_powers(role.permissions.value, gained)),
                    reason=clip(f"Anti-nuke: {powers} given by {actor_id}, who may not hand that out", 400),
                )
                undone = f"took {powers} back off {label}"
            except discord.HTTPException:
                problem = f"{powers} could not be taken back off {label}: the bot needs Manage Roles."
        await self._instant(
            guild,
            actor_id,
            detail=f"gave {label} {powers}",
            undone=undone,
            problem=problem,
        )

    async def _instant(
        self,
        guild: discord.Guild,
        actor_id: int,
        *,
        detail: str,
        undone: str | None,
        problem: str | None,
    ) -> None:
        """Stop somebody for one thing they did, once what they did has been
        put back as far as it could be."""
        self.audit.write(
            "security.power_undone",
            guild_id=str(guild.id),
            user_id=str(actor_id),
            what=detail,
            undone=undone,
            problem=problem,
        )
        if self._cooling(guild, actor_id, time.time()):
            return
        await self.stop_nuker(guild, actor_id, "admin_grant", 1, 0, detail=detail, undone=undone, problem=problem)

    async def _bot_added(self, guild: discord.Guild, actor_id: int, entry: Any) -> None:
        if self.in_charge(guild, actor_id):
            return
        bot_id = getattr(entry.target, "id", None)
        if bot_id is None:
            return
        member = await find_member(guild, bot_id)
        adder = guild.get_member(actor_id)
        problems: list[str] = []
        action = "gone"
        if member is not None:
            try:
                await member.kick(reason=clip(f"Anti-nuke: added by {adder or actor_id}, who may not add bots", 400))
                action = "kicked"
            except discord.HTTPException:
                action = "none"
                problems.append("It could not be kicked: the bot needs Kick Members, and a role above it.")
        incident_id = self.store.add_nuke_incident(
            guild_id=guild.id,
            user_id=int(bot_id),
            user_name=str(member) if member is not None else None,
            what="bot_add",
            count=1,
            action=action,
            role_ids=[],
            problem=" ".join(problems) or None,
        )
        self.audit.write(
            "security.bot_add_stopped",
            guild_id=str(guild.id),
            bot_id=str(bot_id),
            added_by=str(actor_id),
            incident=incident_id,
            action=action,
        )
        lines = [f"{_who(adder, actor_id)} added the bot {_who(member, bot_id)}."]
        if action == "kicked":
            lines.append(
                "It was kicked: while *Kick bots added by anybody not trusted* is on, only the "
                "server owner, the bot's owners and the trusted list may add bots."
            )
        elif action == "gone":
            lines.append("It had already left.")
        lines += [f"\N{WARNING SIGN} {p}" for p in problems]
        embed = discord.Embed(
            title=f"\N{OCTAGONAL SIGN} Anti-nuke: a bot was added",
            description="\n".join(lines),
            colour=RED,
        )
        await self.send_alert(guild, embed)
        if guard.nuke_settings(self.cfg)["dm_owner"]:
            await self.tell_owners(guild, embed)

    # -- stopping somebody --

    async def stop_nuker(
        self,
        guild: discord.Guild,
        actor_id: int,
        check: str,
        count: int,
        window: int,
        *,
        detail: str | None = None,
        undone: str | None = None,
        problem: str | None = None,
        by: str | None = None,
    ) -> int:
        """Take somebody's roles, time them out, and say so.

        ``window`` is the seconds a limit was counted over, or 0 for one
        thing that was enough on its own. ``by`` is set when somebody in
        charge quarantined them by hand.
        """
        settings = guard.nuke_settings(self.cfg)
        words = guard.INCIDENT_WORDS.get(check, check)
        member = await find_member(guild, actor_id)
        name = str(member) if member is not None else None
        taken: list[discord.Role] = []
        problems: list[str] = [problem] if problem else []
        action = "none"
        timeout_until: float | None = None
        if by:
            reason = clip(f"Quarantined by {by}: {detail or 'no reason given'}", 400)
        elif window:
            reason = clip(f"Anti-nuke: {count} {words} within {window} seconds", 400)
        else:
            reason = clip(f"Anti-nuke: {detail or words}", 400)

        if by is None and self.in_charge(guild, actor_id):
            action = "trusted"
            problems.append(
                "They are the server owner, one of the bot's owners or on the trusted list, so "
                "nothing was done to them."
            )
        elif member is None:
            action = "gone"
            problems.append("They are no longer in the server.")
        else:
            was_staff = not member.bot and self.looks_like_staff(member)
            me = guild.me
            mine = me.top_role if me is not None else None
            held = [r for r in member.roles if not r.is_default() and not r.managed]
            removable = [r for r in held if mine is not None and r < mine]
            stuck = [r for r in held if r not in removable]
            if removable:
                try:
                    await member.remove_roles(*removable, reason=reason)
                    taken = removable
                    action = "stripped"
                except discord.HTTPException as exc:
                    log.warning("anti-nuke could not take roles in %s: %s", guild.id, exc)
                    problems.append("Their roles could not be taken: the bot needs Manage Roles.")
            if member.bot:
                try:
                    await member.kick(reason=reason)
                    action = "kicked"
                except discord.HTTPException:
                    problems.append("This bot could not be kicked: the bot needs Kick Members, and a role above it.")
            elif settings["timeout_minutes"]:
                minutes = settings["timeout_minutes"]
                try:
                    await member.timeout(dt.timedelta(minutes=minutes), reason=reason)
                    timeout_until = time.time() + minutes * 60
                    if action == "none":
                        action = "muted"
                except discord.HTTPException as exc:
                    log.warning("anti-nuke could not time out %s in %s: %s", actor_id, guild.id, exc)
                    problems.append(
                        "They could not be timed out: the bot needs Moderate Members, and a role "
                        "above every one of theirs. Discord never times out somebody with Administrator."
                    )
            if stuck:
                names = ", ".join(r.name for r in stuck[:10])
                problems.append(
                    f"They kept {len(stuck)} role{'s' if len(stuck) != 1 else ''} that sit at or "
                    f"above the bot's own: {names}. Drag the bot's role higher in "
                    "Server Settings > Roles, and take these off them by hand."
                )
            if action == "none" and not problems:
                problems.append("They hold no role the bot could take.")
            if was_staff and action in ("stripped", "muted"):
                self._write_on_record(guild, member, check, count, window, detail, by)

        incident_id = self.store.add_nuke_incident(
            guild_id=guild.id,
            user_id=actor_id,
            user_name=name,
            what=check,
            count=count,
            action=action,
            role_ids=[r.id for r in taken],
            problem=" ".join(problems) or None,
            timeout_until=timeout_until,
            undone=undone,
        )
        self.audit.write(
            "security.nuke_stopped",
            guild_id=str(guild.id),
            user_id=str(actor_id),
            what=check,
            count=count,
            action=action,
            roles_taken=len(taken),
            timed_out=timeout_until is not None,
            by=by,
            strict=settings["strict"] or None,
            problem=" ".join(problems) or None,
        )
        log.warning("anti-nuke in %s: %s %s %s; %s", guild.id, actor_id, count, words, action)

        if by:
            first = f"{_who(member, actor_id)} was quarantined by {by}."
            if detail:
                first += f" Reason: {detail}"
        elif window:
            first = f"{_who(member, actor_id)} {words}: {count} within {window} seconds."
            if settings["strict"]:
                first += " The strict hours are on, so every limit is halved."
        else:
            first = f"{_who(member, actor_id)} {detail or words}."
        lines = [first]
        if undone:
            lines.append(f"The bot put it back: it {undone}.")
        if action == "stripped":
            lines.append(
                f"Their {len(taken)} role{'s were' if len(taken) != 1 else ' was'} taken away: "
                + clip(", ".join(r.mention for r in taken), 900)
            )
        if action == "kicked":
            lines.append("They are a bot, and were kicked from the server.")
        if timeout_until is not None:
            lines.append(f"They are timed out until <t:{int(timeout_until)}:f>.")
        lines += [f"\N{WARNING SIGN} {p}" for p in problems]
        if taken or timeout_until is not None:
            lines.append(
                "Until somebody in charge lets them go, any roles given back to them and any "
                "lifting of their timeout are undone. If this was somebody you trust, use the "
                "button below: only the server owner, the bot's owners and the trusted list can."
            )
        view = None
        if taken or timeout_until is not None:
            view = discord.ui.View(timeout=None)
            label = (
                "It was a mistake: give their roles back" if taken
                else "It was a mistake: lift their timeout"
            )
            view.add_item(GiveRolesBackButton(incident_id, label))
        title = "Quarantined" if by else "Anti-nuke"
        embed = discord.Embed(
            title=f"\N{OCTAGONAL SIGN} {title}: {clip(name or str(actor_id), 100)}",
            description="\n".join(lines),
            colour=RED,
        )
        await self.send_alert(guild, embed, view=view)
        if settings["dm_owner"] and action != "trusted":
            await self.tell_owners(guild, embed)
        return incident_id

    def _write_on_record(
        self,
        guild: discord.Guild,
        member: discord.Member,
        check: str,
        count: int,
        window: int,
        detail: str | None,
        by: str | None,
    ) -> None:
        """A note on a staff member's record, so the roster remembers."""
        words = guard.INCIDENT_WORDS.get(check, check)
        if by:
            text = f"Quarantined by {by}" + (f": {detail}" if detail else ".")
        elif window:
            text = f"Stopped by the anti-nuke: {count} {words} within {window} seconds."
        else:
            text = f"Stopped by the anti-nuke: {detail or words}."
        try:
            self.store.add_staff_record(
                guild_id=guild.id,
                user_id=member.id,
                kind="note",
                detail=clip(text, 1000),
                user_name=str(member),
                created_label=by or "the anti-nuke",
            )
        except Exception:  # noqa: BLE001 - the record is a nicety; stopping them is not
            log.exception("could not write the anti-nuke on %s's staff record", member.id)

    async def tell_owners(self, guild: discord.Guild, embed: discord.Embed) -> int:
        """DM the server owner and the bot's owners a copy of an alert.

        For when the alert channel is gone, or muted on somebody's phone.
        Returns how many it reached.
        """
        ids: list[int] = []
        for value in [guild.owner_id, *(self.cfg.get("owner_ids") or [])]:
            try:
                uid = int(value)
            except (TypeError, ValueError):
                continue
            if uid not in ids:
                ids.append(uid)
        copy = discord.Embed.from_dict(embed.to_dict())
        copy.set_footer(text=f"In {guild.name}. The alert channel has buttons to undo this.")
        reached = 0
        for uid in ids:
            try:
                user = self.bot.get_user(uid) or await self.bot.fetch_user(uid)
                await user.send(embed=copy)
                reached += 1
            except (discord.HTTPException, AttributeError) as exc:
                log.info("could not DM %s about an anti-nuke alert: %s", uid, exc)
        return reached

    async def give_roles_back(self, guild: discord.Guild, incident_id: int, *, by: str) -> dict[str, Any]:
        row = self.store.nuke_incident(incident_id)
        if row is None or int(row["guild_id"]) != guild.id:
            return {"ok": False, "error": "That is not an anti-nuke alert from this server."}
        if row.get("restored_at"):
            return {"ok": False, "error": "They were already let go."}
        member = await find_member(guild, row["user_id"])
        if member is None:
            return {"ok": False, "error": "They are no longer in the server."}
        me = guild.me
        roles = [guild.get_role(r) for r in row["role_ids"]]
        roles = [r for r in roles if r is not None and (me is None or r < me.top_role)]
        missing = len(row["role_ids"]) - len(roles)
        # The bot's own role changes and timeouts are never read back as
        # somebody letting them go, so the order here does not matter to the
        # hold. Marked last, so a failure leaves the button working.
        reason = clip(f"Let go by {by}", 400)
        if roles:
            try:
                await member.add_roles(*roles, reason=reason)
            except discord.HTTPException:
                return {"ok": False, "error": "The roles could not be given back: the bot needs Manage Roles."}
        unmuted = False
        if row.get("timeout_until") and float(row["timeout_until"]) > time.time():
            try:
                await member.timeout(None, reason=reason)
                unmuted = True
            except discord.HTTPException:
                return {
                    "ok": False,
                    "error": "Their roles are back, but their timeout could not be lifted: the bot "
                    "needs Moderate Members. Lift it by hand.",
                }
        if not self.store.mark_restored(incident_id, by):
            return {"ok": False, "error": "They were already let go."}
        self.audit.write(
            "security.roles_given_back",
            guild_id=str(guild.id),
            user_id=str(row["user_id"]),
            incident=incident_id,
            by=by,
            given=len(roles),
            missing=missing,
            unmuted=unmuted,
        )
        return {"ok": True, "given": len(roles), "missing": missing, "unmuted": unmuted}

    async def quarantine(self, guild: discord.Guild, member: discord.Member, *, by: str, reason: str) -> dict[str, Any]:
        """Stop somebody by hand, exactly as the anti-nuke would."""
        me = self.bot.user
        if me is not None and member.id == me.id:
            return {"ok": False, "error": "The bot will not quarantine itself."}
        if self.in_charge(guild, member.id):
            return {
                "ok": False,
                "error": "They are the server owner, one of the bot's owners or on the trusted list, "
                "and cannot be quarantined.",
            }
        incident_id = await self.stop_nuker(guild, member.id, "quarantine", 1, 0, detail=reason or None, by=by)
        row = self.store.nuke_incident(incident_id) or {}
        return {"ok": True, "incident": row}

    # ---- the buttons ----

    async def _refuse(self, interaction: discord.Interaction, text: str) -> None:
        try:
            if interaction.response.is_done():
                await interaction.followup.send(text, ephemeral=True)
            else:
                await interaction.response.send_message(text, ephemeral=True)
        except discord.HTTPException:
            pass

    async def button_end(self, interaction: discord.Interaction, lockdown_id: int) -> None:
        if interaction.guild is None or not self.may_act(interaction.user):
            await self._refuse(interaction, "Only somebody with Manage Server can do that.")
            return
        row = self.store.lockdown(lockdown_id)
        active = self.store.active_lockdown(interaction.guild.id)
        if row is None or active is None or active["id"] != row["id"]:
            await self._refuse(interaction, "That lockdown is already over.")
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        out = await self.end_lockdown(interaction.guild, by=_by(interaction.user))
        if out is None:
            await self._refuse(interaction, "That lockdown is already over.")
        else:
            await self._refuse(interaction, " ".join(out["problems"]) or "The lockdown is over.")

    async def button_kick(self, interaction: discord.Interaction, lockdown_id: int) -> None:
        if interaction.guild is None or not self.may_act(interaction.user):
            await self._refuse(interaction, "Only somebody with Manage Server can do that.")
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        out = await self.kick_raiders(interaction.guild, lockdown_id, by=_by(interaction.user))
        await self._refuse(interaction, self.kick_words(out))

    async def button_restore(self, interaction: discord.Interaction, incident_id: int) -> None:
        # Not Manage Server: whoever went rogue may have friends who hold it.
        if interaction.guild is None or not self.in_charge(interaction.guild, interaction.user.id):
            await self._refuse(interaction, IN_CHARGE_ONLY)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        out = await self.give_roles_back(interaction.guild, incident_id, by=_by(interaction.user))
        if not out["ok"]:
            await self._refuse(interaction, out["error"])
            return
        text = f"Gave back {out['given']} role{'s' if out['given'] != 1 else ''}."
        if out["missing"]:
            text += f" {out['missing']} no longer exist or sit above the bot's own role."
        if out.get("unmuted"):
            text += " Their timeout is lifted."
        await self._refuse(interaction, text)
        try:
            await interaction.message.edit(view=None)  # type: ignore[union-attr]
        except (discord.HTTPException, AttributeError):
            pass

    # ---- commands ----

    lockdown = app_commands.Group(
        name="lockdown",
        description="Lock the server during a raid",
        guild_only=True,
        default_permissions=discord.Permissions(manage_guild=True),
    )

    @lockdown.command(name="start", description="Stop everyone talking and pause invites.")
    @app_commands.describe(reason="Said in the alert")
    async def lockdown_start(self, interaction: discord.Interaction, reason: str = "") -> None:
        if interaction.guild is None or not self.may_act(interaction.user):
            await self._refuse(interaction, "Only somebody with Manage Server can do that.")
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        out = await self.start_lockdown(
            interaction.guild, by=_by(interaction.user), reason=clip(reason, 300) or "started by hand"
        )
        if out.get("already"):
            await self._refuse(interaction, "The server is already locked down.")
            return
        text = "The server is locked down."
        if out["problems"]:
            text += " " + " ".join(out["problems"])
        await self._refuse(interaction, text)

    @lockdown.command(name="end", description="End the lockdown.")
    async def lockdown_end(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None or not self.may_act(interaction.user):
            await self._refuse(interaction, "Only somebody with Manage Server can do that.")
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        out = await self.end_lockdown(interaction.guild, by=_by(interaction.user))
        if out is None:
            await self._refuse(interaction, "The server is not locked down.")
        else:
            await self._refuse(interaction, " ".join(out["problems"]) or "The lockdown is over.")

    @app_commands.command(
        name="quarantine",
        description="Take somebody's roles and time them out, as the anti-nuke would.",
    )
    @app_commands.guild_only()
    @app_commands.default_permissions(manage_guild=True)
    @app_commands.describe(member="Who to stop", reason="Said in the alert and kept on their staff record")
    async def quarantine_command(
        self, interaction: discord.Interaction, member: discord.Member, reason: str = ""
    ) -> None:
        if interaction.guild is None or not self.in_charge(interaction.guild, interaction.user.id):
            await self._refuse(interaction, IN_CHARGE_ONLY)
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        out = await self.quarantine(interaction.guild, member, by=_by(interaction.user), reason=clip(reason, 300))
        if not out["ok"]:
            await self._refuse(interaction, out["error"])
            return
        row = out["incident"]
        parts = []
        if row.get("role_ids"):
            parts.append(f"took {len(row['role_ids'])} role{'s' if len(row['role_ids']) != 1 else ''}")
        if row.get("timeout_until"):
            parts.append(f"timed them out until <t:{int(row['timeout_until'])}:f>")
        if row.get("action") == "kicked":
            parts.append("kicked them, as they are a bot")
        text = f"Quarantined {member.mention}: " + (" and ".join(parts) if parts else "nothing could be done") + "."
        if row.get("problem"):
            text += " " + row["problem"]
        await self._refuse(interaction, text)

    @lockdown.command(name="status", description="Whether the server is locked down.")
    async def lockdown_status(self, interaction: discord.Interaction) -> None:
        if interaction.guild is None:
            return
        row = self.store.active_lockdown(interaction.guild.id)
        if row is None:
            await self._refuse(interaction, "The server is not locked down.")
            return
        joined = self.store.raid_joins(row["id"])
        await self._refuse(
            interaction,
            f"Locked down since <t:{int(row['started_at'])}:R> by {row['started_by']}. "
            + (f"It lifts itself <t:{int(row['ends_at'])}:R>. " if row.get("ends_at") else "")
            + f"{len(joined)} joined in the wave.",
        )

    # ---- what the panel shows ----

    def checks(self, guild: discord.Guild) -> list[dict[str, Any]]:
        """What stands in the way of all this working, one line each."""
        out: list[dict[str, Any]] = []

        def line(ok: bool, text: str, fix: str = "") -> None:
            out.append({"ok": bool(ok), "text": text, "fix": fix})

        line(
            bool(self.bot.intents.members),
            "The bot sees members join and leave",
            "The anti-raid and the join and leave log need the Server Members "
            "intent. Turn on SERVER MEMBERS INTENT in the Discord Developer "
            "Portal (your app > Bot), add the line ENABLE_MEMBERS_INTENT=1 to "
            ".env on the server PC, then restart the bot.",
        )
        me = guild.me
        perms = me.guild_permissions if me is not None else discord.Permissions.none()
        for attr, label, why in (
            ("view_audit_log", "View Audit Log", "The anti-nuke and the server log read the audit log."),
            ("manage_roles", "Manage Roles", "Taking roles off a nuker, and locking down @everyone."),
            ("manage_guild", "Manage Server", "Pausing invites during a lockdown."),
            ("kick_members", "Kick Members", "Kicking raiders, and kicking a bot that nukes."),
            ("moderate_members", "Moderate Members", "Timing out somebody the anti-nuke stops."),
            ("manage_channels", "Manage Channels", "Rebuilding channels from a layout snapshot."),
        ):
            line(bool(perms.administrator or getattr(perms, attr)), f"The bot has {label}", why + f" Give the bot's role {label}.")
        if me is not None:
            top = me.top_role
            above = [
                r
                for r in guild.roles
                if not r.is_default()
                and r != top
                and r >= top
                and (r.permissions.administrator or r.permissions.manage_channels
                     or r.permissions.manage_roles or r.permissions.ban_members
                     or r.permissions.manage_guild)
                and not (r.managed and getattr(r.tags, "bot_id", None) == me.id)
            ]
            line(
                not above,
                "The bot's role sits above every role with dangerous powers",
                "The anti-nuke cannot take a role that sits at or above the bot's "
                "own. Drag the bot's role above these in Server Settings > Roles: "
                + ", ".join(r.name for r in above[:10]),
            )
        gcfg = self.cfg.for_guild(guild.id)
        channel = self.alert_channel(guild)
        if channel is None:
            line(False, "There is an alert channel", "Choose one below, under Alerts.")
        else:
            can = channel.permissions_for(me) if me is not None else None
            line(
                bool(can and can.send_messages and can.embed_links),
                f"The bot can post alerts in #{channel.name}",
                "Let the bot send messages and embed links there.",
            )
        log_id = gcfg.get("logs.channel_id")
        if log_id:
            log_channel = guild.get_channel(int(log_id)) if str(log_id).isdigit() else None
            can = log_channel.permissions_for(me) if (log_channel is not None and me is not None) else None
            line(
                bool(can and can.send_messages and can.embed_links),
                "The bot can post in the server log channel",
                "Let the bot send messages and embed links there.",
            )
        return out


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Security(bot))
