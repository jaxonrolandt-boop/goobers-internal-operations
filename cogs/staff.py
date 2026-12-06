"""Staff roster and records.

Two halves. The roster is a reading of what the bot already knows: who
claimed and closed tickets, who decided applications, and when they last did
either. Nothing is counted separately, so it cannot disagree with the ticket
and application lists. See core/staff.py.

The record is the part people write: strikes, promotions, demotions and
private notes, kept per person. A line is never deleted. Lifting a strike
marks it lifted and says who did it.

Records can be written from Discord or from the control panel. Both go
through Staff.add_record() and Staff.lift_record(), so the DM, the notice in
the staff log channel and the audit entry are the same whichever door was
used.

Once a week the bot posts a summary to the server's report channel.
"""
from __future__ import annotations

import datetime as dt
import logging
import time
from typing import Any

import discord
from discord import app_commands
from discord.ext import commands, tasks

from cogs._ui import QUIET, as_int, clip, find_member, has_any_role, number
from core import staff

log = logging.getLogger("bot.staff")

# A report that could not be posted is tried again for this long, then left
# for next week. Long enough to ride out Discord having a bad evening.
RETRY_WINDOW = 6 * 3600
WEEK = 7 * 86400

COLOURS = {
    "strike": discord.Colour(0xE5484D),
    "promotion": discord.Colour(0x3FB27F),
    "demotion": discord.Colour(0xE09B3D),
    "note": discord.Colour(0x6B7589),
    "lifted": discord.Colour(0x5B7CFA),
}
DM_TITLES = {
    "strike": "You have been given a strike",
    "promotion": "You have been promoted",
    "demotion": "Your staff role has changed",
}


def _ago(now: float, then: Any) -> str:
    if not then:
        return "never"
    return f"{staff.how_long(now - float(then))} ago"


class Staff(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.store = bot.store      # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]

    async def cog_unload(self) -> None:
        if self.report_loop.is_running():
            self.report_loop.cancel()

    @commands.Cog.listener()
    async def on_ready(self) -> None:
        # Started here rather than in cog_load: the loop needs the guild list,
        # which does not exist until the gateway has connected.
        if not self.report_loop.is_running():
            self.report_loop.start()

    # ---- who may do what ----

    def members_visible(self) -> bool:
        """Whether the bot has the whole member list, and so knows who holds
        a role rather than only who it happens to have seen."""
        return bool(getattr(self.bot, "members_intent", False))

    def is_manager(self, member: discord.Member) -> bool:
        if member.guild_permissions.manage_guild:
            return True
        return has_any_role(
            member, staff.manager_role_ids(self.cfg.for_guild(member.guild.id))
        )

    def is_staff(self, member: discord.Member) -> bool:
        if self.is_manager(member):
            return True
        return has_any_role(member, staff.staff_role_ids(self.cfg.for_guild(member.guild.id)))

    @staticmethod
    def rank_problem(actor: discord.Member, target: discord.Member) -> str | None:
        """Why this person may not put a line on that person's record.

        The same rule Discord applies to kicking and banning: only downwards.
        Without it a manager role could be used on the people above it.
        """
        guild = actor.guild
        if target.id == actor.id:
            return "You cannot do that to yourself."
        if target.id == guild.owner_id:
            return "That is the server owner."
        if actor.id == guild.owner_id:
            return None
        if target.top_role >= actor.top_role:
            return (
                f"{target.display_name}'s highest role is not below yours, "
                "so that is not yours to do."
            )
        return None

    @staticmethod
    def role_problem(guild: discord.Guild, role: discord.Role) -> str | None:
        """Why the bot cannot give or take this role, or None if it can."""
        me = guild.me
        if me is None or not me.guild_permissions.manage_roles:
            return "I do not have Manage Roles in this server."
        if role.is_default():
            return "@everyone cannot be given or taken."
        if role.managed:
            return f"'{role.name}' belongs to an integration and cannot be given by hand."
        if role.position >= me.top_role.position:
            return (
                f"'{role.name}' sits at or above my own role. In Server Settings "
                "then Roles, drag my role above it."
            )
        return None

    # ---- writing on the record ----

    async def add_record(
        self,
        guild: discord.Guild,
        user_id: int,
        kind: str,
        *,
        detail: str = "",
        role: discord.Role | None = None,
        actor_id: int | None = None,
        actor_name: str = "",
        actor_label: str = "",
    ) -> tuple[dict[str, Any] | None, list[str]]:
        """Put a line on somebody's record. Returns it, plus anything worth
        telling whoever wrote it: the strike count, a DM that bounced.

        The row is None when nothing was written, and the notes then say why.
        A promotion or demotion that names a role changes that role first; if
        the role cannot be changed, nothing is written down either, so the
        record never claims a promotion that did not happen.

        actor_name is plain text for the record. actor_label is what goes in
        a Discord message, and may be a mention.
        """
        if kind not in staff.KINDS:
            return None, ["That is not a kind of record."]
        detail = clip((detail or "").strip(), staff.DETAIL_LIMIT)
        if kind == "strike" and not detail:
            return None, ["A strike needs a reason."]
        if kind == "note" and not detail:
            return None, ["A note needs some text."]
        if kind in ("strike", "note"):
            role = None
        elif role is None and not detail:
            return None, ["Choose a role, or write down what changed."]

        member = await find_member(guild, user_id)
        actor_label = actor_label or actor_name or "the control panel"

        if role is not None:
            if member is None:
                return None, ["They are not in this server, so their roles cannot be changed."]
            problem = self.role_problem(guild, role)
            if problem:
                return None, [problem]
            why = clip(f"staff {kind} by {actor_name or 'the control panel'}", 400)
            try:
                if kind == "promotion":
                    await member.add_roles(role, reason=why)
                else:
                    await member.remove_roles(role, reason=why)
            except discord.Forbidden:
                return None, ["Discord refused the role change. Check my role sits above that one."]
            except discord.HTTPException as exc:
                return None, [f"Discord rejected the role change: {exc}"]

        row = self.store.add_staff_record(
            guild_id=guild.id,
            user_id=int(user_id),
            kind=kind,
            detail=detail,
            role_id=role.id if role is not None else None,
            role_name=role.name if role is not None else None,
            user_name=member.display_name if member is not None else None,
            created_by=actor_id,
            created_label=actor_name or None,
        )

        notes: list[str] = []
        counts = staff.record_counts(self.store, self.cfg, guild.id, user_id)
        if kind == "strike":
            limit = counts["limit"]
            notes.append(
                f"That is strike {counts['strikes']} of {limit}."
                if limit
                else f"That is strike {counts['strikes']}."
            )
            if limit and counts["strikes"] >= limit:
                notes.append("They are now at the limit.")
        if member is None:
            notes.append("They are not in this server; it was written down all the same.")

        if kind != "note":
            if member is not None and staff.knobs(self.cfg)["dm_on_record"]:
                if not await self._tell(member, guild, row, counts):
                    notes.append("They could not be told by DM (their DMs are closed).")
            await self._announce(guild, row, actor_label, counts)

        self.audit.write(
            f"staff.{kind}",
            guild_id=str(guild.id),
            user_id=str(user_id),
            record=row["id"],
            by=str(actor_id) if actor_id else actor_label,
            role=role.name if role is not None else None,
            detail=detail or None,
        )
        return row, notes

    async def lift_record(
        self,
        guild: discord.Guild,
        record_id: int,
        *,
        reason: str = "",
        actor_id: int | None = None,
        actor_name: str = "",
        actor_label: str = "",
    ) -> tuple[dict[str, Any] | None, list[str]]:
        """Lift a strike, or strike any other line out. Same shape of answer
        as add_record."""
        existing = self.store.staff_record(record_id)
        if existing is None or int(existing["guild_id"]) != guild.id:
            return None, ["There is no such line on anybody's record in this server."]
        row = self.store.remove_staff_record(
            record_id,
            guild_id=guild.id,
            removed_by=actor_id,
            removed_label=actor_name or None,
            reason=clip((reason or "").strip(), 500),
        )
        if row is None:
            return None, ["That one has already been removed."]

        notes: list[str] = []
        actor_label = actor_label or actor_name or "the control panel"
        if row["kind"] == "strike":
            counts = staff.record_counts(self.store, self.cfg, guild.id, row["user_id"])
            member = await find_member(guild, row["user_id"])
            if member is not None and staff.knobs(self.cfg)["dm_on_record"]:
                if not await self._tell(member, guild, row, counts, lifted=True):
                    notes.append("They could not be told by DM (their DMs are closed).")
            await self._announce(guild, row, actor_label, counts, lifted=True)
        elif row.get("role_id"):
            notes.append("The role itself was left as it is.")

        self.audit.write(
            "staff.strike_lifted" if row["kind"] == "strike" else "staff.record_removed",
            guild_id=str(guild.id),
            user_id=str(row["user_id"]),
            record=row["id"],
            by=str(actor_id) if actor_id else actor_label,
            reason=row.get("remove_reason"),
        )
        return row, notes

    @staticmethod
    def _strike_words(counts: dict[str, int]) -> str:
        if counts["limit"]:
            return f"{counts['strikes']} of {counts['limit']}"
        return str(counts["strikes"])

    async def _tell(
        self,
        member: discord.Member,
        guild: discord.Guild,
        row: dict[str, Any],
        counts: dict[str, int],
        *,
        lifted: bool = False,
    ) -> bool:
        """DM the person the line is about. False if it could not be sent."""
        kind = row["kind"]
        embed = discord.Embed(
            title="One of your strikes has been lifted" if lifted else DM_TITLES[kind],
            description=f"In **{discord.utils.escape_markdown(guild.name)}**.",
            colour=COLOURS["lifted" if lifted else kind],
        )
        if row.get("role_name") and not lifted:
            embed.add_field(
                name="Role given" if kind == "promotion" else "Role removed",
                value=clip(row["role_name"], 200),
            )
        words = row.get("remove_reason") if lifted else row.get("detail")
        if words:
            embed.add_field(
                name="Reason" if (lifted or kind == "strike") else "Note",
                value=clip(words, 1000),
                inline=False,
            )
        if kind == "strike":
            embed.add_field(name="Strikes that count now", value=self._strike_words(counts))
        try:
            await member.send(embed=embed)
        except discord.HTTPException:
            return False
        return True

    async def _announce(
        self,
        guild: discord.Guild,
        row: dict[str, Any],
        actor_label: str,
        counts: dict[str, int],
        *,
        lifted: bool = False,
    ) -> None:
        """Say it in the staff log channel, when the server has one."""
        channel_id = as_int(self.cfg.for_guild(guild.id).get("staff.log_channel_id"))
        channel = guild.get_channel(channel_id) if channel_id else None
        if channel is None:
            return
        kind = row["kind"]
        what = "Strike lifted" if lifted else staff.KIND_WORDS[kind]
        embed = discord.Embed(
            description=f"**{what}** for <@{row['user_id']}> by {actor_label}",
            colour=COLOURS["lifted" if lifted else kind],
        )
        if row.get("role_name") and not lifted:
            embed.add_field(
                name="Role given" if kind == "promotion" else "Role removed",
                value=clip(row["role_name"], 200),
            )
        words = row.get("remove_reason") if lifted else row.get("detail")
        if words:
            embed.add_field(name="Reason", value=clip(words, 1000), inline=False)
        if kind == "strike":
            embed.add_field(name="Strikes that count now", value=self._strike_words(counts))
        embed.set_footer(text=f"Record #{row['id']}")
        try:
            await channel.send(embed=embed, allowed_mentions=QUIET)
        except discord.HTTPException as exc:
            log.warning("could not post to the staff log channel in %s: %s", guild.id, exc)

    # ---- the weekly report ----

    @staticmethod
    def _report_key(guild_id: int) -> str:
        return f"staff.report.{guild_id}"

    def report_embed(self, data: dict[str, Any]) -> discord.Embed:
        embed = discord.Embed(
            title=clip(data["title"], 250),
            description=data["summary"],
            colour=discord.Colour(0x5B7CFA),
        )
        for heading, text in data["sections"]:
            embed.add_field(name=clip(heading, 250), value=text, inline=False)
        embed.set_footer(text="Counted from the tickets and applications themselves.")
        return embed

    async def send_report(self, guild: discord.Guild) -> tuple[bool, str]:
        """Post this server's report now. (True, channel name) or (False, why)."""
        gcfg = self.cfg.for_guild(guild.id)
        channel_id = as_int(gcfg.get("staff.report_channel_id"))
        if not channel_id:
            return False, "No report channel is set. Choose one in the staff settings."
        channel = guild.get_channel(channel_id)
        if channel is None:
            return False, "The report channel no longer exists, or I cannot see it."
        data = staff.report(
            self.store, guild, gcfg, members_visible=self.members_visible()
        )
        try:
            await channel.send(embed=self.report_embed(data), allowed_mentions=QUIET)
        except discord.Forbidden:
            return False, (
                f"I cannot post in #{channel.name}. I need Send Messages and "
                "Embed Links there."
            )
        except discord.HTTPException as exc:
            return False, f"Discord rejected the report: {exc}"
        self.store.set_meta(self._report_key(guild.id), repr(time.time()))
        self.audit.write(
            "staff.report_posted", guild_id=str(guild.id), channel_id=str(channel.id)
        )
        return True, str(channel.name)

    @tasks.loop(minutes=10)
    async def report_loop(self) -> None:
        try:
            await self.reports_due()
        except Exception:  # noqa: BLE001 - one bad pass must not end the loop
            log.exception("staff report pass failed")

    async def reports_due(self, now: dt.datetime | None = None) -> list[int]:
        """Post any weekly report that has fallen due. Returns the servers
        it posted for.

        The time is the PC's own clock, not UTC: "Sunday at six" should mean
        six on the clock its owner is looking at.
        """
        settings = staff.knobs(self.cfg)
        if not (settings["enabled"] and settings["report_enabled"]):
            return []
        now = now or dt.datetime.now()
        stamp = now.timestamp()
        due = staff.last_due(now, settings["report_day"], settings["report_hour"]).timestamp()

        posted: list[int] = []
        for guild in list(self.bot.guilds):
            if not as_int(self.cfg.for_guild(guild.id).get("staff.report_channel_id")):
                continue
            key = self._report_key(guild.id)
            last = number(self.store.get_meta(key))
            if last >= due:
                continue
            # Nothing on file, or nothing for more than a week before this
            # one fell due: the channel has only just been chosen, or the bot
            # has been off for a while. Either way the next report is the one
            # to post, not a late one the moment the bot notices.
            if due - last > WEEK:
                self.store.set_meta(key, repr(stamp))
                continue
            ok, why = await self.send_report(guild)
            if ok:
                posted.append(guild.id)
            elif stamp - due > RETRY_WINDOW:
                log.warning("giving up on this week's staff report for %s: %s", guild.id, why)
                self.audit.write("staff.report_failed", guild_id=str(guild.id), why=why)
                self.store.set_meta(key, repr(stamp))
            else:
                log.warning("staff report for %s not posted, will retry: %s", guild.id, why)
        return posted

    # ---- commands ----

    group = app_commands.Group(
        name="staff",
        description="Staff roster and records",
        guild_only=True,
    )

    @staticmethod
    async def _say(interaction: discord.Interaction, text: str = "", **kwargs: Any) -> None:
        """Answer privately, whether or not the interaction was deferred."""
        try:
            if interaction.response.is_done():
                await interaction.followup.send(text or None, ephemeral=True, **kwargs)
            else:
                await interaction.response.send_message(text or None, ephemeral=True, **kwargs)
        except discord.HTTPException:
            pass

    async def _gate(self, interaction: discord.Interaction, *, manager: bool) -> bool:
        """Refuse, with a reason, anyone who may not use the command."""
        user = interaction.user
        if interaction.guild is None or not isinstance(user, discord.Member):
            await self._say(interaction, "This only works in a server.")
            return False
        if not staff.knobs(self.cfg)["enabled"]:
            await self._say(interaction, "The staff commands are turned off.")
            return False
        if manager and not self.is_manager(user):
            await self._say(
                interaction, "Only staff managers, or anyone with Manage Server, can do that."
            )
            return False
        if not manager and not self.is_staff(user):
            await self._say(interaction, "Staff only.")
            return False
        return True

    def _stats_embed(self, target: discord.Member, days: int) -> discord.Embed:
        now = time.time()
        days = staff.clean_days(days)
        since = now - days * staff.DAY_SECONDS if days else 0.0
        guild_id = target.guild.id
        blank = {"claimed": 0, "closed": 0, "handled": 0, "decided": 0, "last": None}
        period = self.store.staff_activity(guild_id, since=since).get(target.id, blank)
        ever = self.store.staff_activity(guild_id, since=0.0).get(target.id, blank)
        counts = staff.record_counts(self.store, self.cfg, guild_id, target.id)

        span = f"the last {days} days" if days else "all time"
        embed = discord.Embed(
            title=clip(f"{target.display_name}: {span}", 250),
            colour=discord.Colour(0x5B7CFA),
        )
        embed.add_field(name="Tickets handled", value=str(period["handled"]))
        embed.add_field(name="Claimed", value=str(period["claimed"]))
        embed.add_field(name="Closed", value=str(period["closed"]))
        embed.add_field(name="Applications decided", value=str(period["decided"]))
        embed.add_field(name="Last active", value=_ago(now, ever["last"]))
        embed.add_field(name="Strikes that count now", value=self._strike_words(counts))
        return embed

    @group.command(name="stats", description="What a member of staff has handled.")
    @app_commands.describe(
        member="Leave empty for yourself",
        days="How many days back. 0 counts everything.",
    )
    async def staff_stats(
        self,
        interaction: discord.Interaction,
        member: discord.Member | None = None,
        days: app_commands.Range[int, 0, staff.MAX_DAYS] = 30,
    ) -> None:
        if not await self._gate(interaction, manager=False):
            return
        actor = interaction.user
        target = member or actor
        if target.id != actor.id and not self.is_manager(actor):
            await self._say(interaction, "You can look up yourself, but not other people.")
            return
        await self._say(interaction, embed=self._stats_embed(target, days))

    @group.command(name="roster", description="Everyone on the staff roster and what they handled.")
    @app_commands.describe(days="How many days back. 0 counts everything.")
    async def staff_roster(
        self,
        interaction: discord.Interaction,
        days: app_commands.Range[int, 0, staff.MAX_DAYS] = 30,
    ) -> None:
        if not await self._gate(interaction, manager=True):
            return
        guild = interaction.guild
        now = time.time()
        data = staff.roster(
            self.store,
            guild,
            self.cfg.for_guild(guild.id),
            days=days,
            now=now,
            members_visible=self.members_visible(),
        )
        lines = []
        for row in data["staff"]:
            if row["current"] is False:
                continue
            bits = [
                f"{row['handled']} tickets",
                f"{row['decided']} applications",
                f"active {_ago(now, row['last_active'])}",
            ]
            if row["strikes"]:
                bits.append(f"{row['strikes']} strikes")
            if row["quiet"]:
                bits.append("**quiet**")
            lines.append(f"<@{row['id']}> - {', '.join(bits)}")
        span = f"the last {data['days']} days" if data["days"] else "all time"
        embed = discord.Embed(
            title=f"Staff roster: {span}",
            description=staff.fit(lines, 3800) if lines else "Nobody is on the roster yet.",
            colour=discord.Colour(0x5B7CFA),
        )
        await self._say(interaction, embed=embed, allowed_mentions=QUIET)

    @group.command(name="history", description="The strikes, promotions and notes on a record.")
    @app_commands.describe(member="Leave empty for your own record")
    async def staff_history(
        self, interaction: discord.Interaction, member: discord.Member | None = None
    ) -> None:
        if not await self._gate(interaction, manager=False):
            return
        actor = interaction.user
        target = member or actor
        manager = self.is_manager(actor)
        if target.id != actor.id and not manager:
            await self._say(interaction, "You can read your own record, but not other people's.")
            return
        now = time.time()
        settings = staff.knobs(self.cfg)
        lines = []
        for row in self.store.staff_records(interaction.guild.id, user_id=target.id, limit=40):
            # A note is for whoever keeps the record, not for its subject.
            if row["kind"] == "note" and not manager:
                continue
            text = " ".join(str(row.get("detail") or "").split())
            if row.get("role_name"):
                text = f"{row['role_name']}. {text}".strip()
            state = ""
            if row.get("removed_at") is not None:
                state = " *(lifted)*" if row["kind"] == "strike" else " *(removed)*"
            elif row["kind"] == "strike" and not staff.strike_counts_now(row, settings, now):
                state = " *(expired)*"
            lines.append(
                f"`#{row['id']}` **{staff.KIND_WORDS[row['kind']]}**{state} - "
                f"{clip(text or 'nothing written', 160)} - {_ago(now, row['created_at'])}"
            )
        counts = staff.record_counts(self.store, self.cfg, interaction.guild.id, target.id)
        embed = discord.Embed(
            title=clip(f"Record: {target.display_name}", 250),
            description=staff.fit(lines, 3800) if lines else "Nothing on this record.",
            colour=discord.Colour(0x5B7CFA),
        )
        embed.set_footer(text=f"Strikes that count now: {self._strike_words(counts)}")
        await self._say(interaction, embed=embed, allowed_mentions=QUIET)

    async def _write(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        kind: str,
        *,
        detail: str = "",
        role: discord.Role | None = None,
        ranked: bool = True,
    ) -> None:
        """The part every record-writing command shares."""
        if not await self._gate(interaction, manager=True):
            return
        actor = interaction.user
        if member.bot:
            await self._say(interaction, "Bots do not have staff records.")
            return
        if ranked:
            problem = self.rank_problem(actor, member)
            if problem:
                await self._say(interaction, problem)
                return
        if role is not None:
            # Giving a role through the bot must take what giving it by hand
            # takes, or a manager role becomes a way round Discord's own rule.
            owner = actor.id == interaction.guild.owner_id
            if not actor.guild_permissions.manage_roles or not (
                owner or role < actor.top_role
            ):
                await self._say(
                    interaction,
                    "Changing a role through me takes what changing it by hand "
                    "takes: Manage Roles, and the role has to sit below your own "
                    "highest one. Leave the role out to only write it down.",
                )
                return
        # A role change and a DM are round trips to Discord, which can take
        # longer than the three seconds an interaction waits.
        await interaction.response.defer(ephemeral=True)
        row, notes = await self.add_record(
            interaction.guild,
            member.id,
            kind,
            detail=detail,
            role=role,
            actor_id=actor.id,
            actor_name=actor.display_name,
            actor_label=actor.mention,
        )
        if row is None:
            await self._say(interaction, " ".join(notes))
            return
        done = {
            "strike": f"Strike recorded for {member.mention}.",
            "promotion": f"Promotion recorded for {member.mention}.",
            "demotion": f"Demotion recorded for {member.mention}.",
            "note": f"Note added to {member.mention}'s record.",
        }[kind]
        await self._say(
            interaction,
            " ".join([done, *notes, f"It is line #{row['id']}."]),
            allowed_mentions=QUIET,
        )

    @group.command(name="strike", description="Give a member of staff a strike.")
    @app_commands.describe(reason="Why. They are told this.")
    async def staff_strike(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        reason: app_commands.Range[str, 1, staff.DETAIL_LIMIT],
    ) -> None:
        await self._write(interaction, member, "strike", detail=reason)

    @group.command(name="promote", description="Promote a member of staff, and write it on their record.")
    @app_commands.describe(
        role="A role to give them (optional)",
        note="Anything to add. They are told this.",
    )
    async def staff_promote(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        role: discord.Role | None = None,
        note: app_commands.Range[str, 1, staff.DETAIL_LIMIT] | None = None,
    ) -> None:
        await self._write(interaction, member, "promotion", detail=note or "", role=role)

    @group.command(name="demote", description="Move a member of staff down, and write it on their record.")
    @app_commands.describe(
        role="A role to take away (optional)",
        note="Anything to add. They are told this.",
    )
    async def staff_demote(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        role: discord.Role | None = None,
        note: app_commands.Range[str, 1, staff.DETAIL_LIMIT] | None = None,
    ) -> None:
        await self._write(interaction, member, "demotion", detail=note or "", role=role)

    @group.command(name="note", description="Add a private note to a record. They are not told.")
    async def staff_note(
        self,
        interaction: discord.Interaction,
        member: discord.Member,
        text: app_commands.Range[str, 1, staff.DETAIL_LIMIT],
    ) -> None:
        await self._write(interaction, member, "note", detail=text, ranked=False)

    @group.command(name="lift", description="Lift a strike, or remove a line from a record.")
    @app_commands.describe(
        record="The line's number, as /staff history shows it",
        reason="Why (optional)",
    )
    async def staff_lift(
        self,
        interaction: discord.Interaction,
        record: app_commands.Range[int, 1, 2_000_000_000],
        reason: app_commands.Range[str, 1, 500] | None = None,
    ) -> None:
        if not await self._gate(interaction, manager=True):
            return
        actor = interaction.user
        existing = self.store.staff_record(record)
        if (
            existing is not None
            and int(existing["user_id"]) == actor.id
            and not actor.guild_permissions.manage_guild
        ):
            # Nobody marks their own homework.
            await self._say(interaction, "You cannot remove a line from your own record.")
            return
        await interaction.response.defer(ephemeral=True)
        row, notes = await self.lift_record(
            interaction.guild,
            record,
            reason=reason or "",
            actor_id=actor.id,
            actor_name=actor.display_name,
            actor_label=actor.mention,
        )
        if row is None:
            await self._say(interaction, " ".join(notes))
            return
        done = (
            f"Strike #{row['id']} on <@{row['user_id']}> lifted."
            if row["kind"] == "strike"
            else f"Line #{row['id']} on <@{row['user_id']}>'s record removed."
        )
        await self._say(interaction, " ".join([done, *notes]), allowed_mentions=QUIET)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Staff(bot))
