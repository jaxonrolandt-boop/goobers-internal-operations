"""Discord-side wipe commands.

Deliberately limited. There is no password parameter on any command in this
file, because a slash command argument still travels through Discord and can
end up in logs, caches and other bots' message handlers.

What Discord can do here:
  /wipe status   read the current safety gates
  /wipe dryrun   count what would be deleted, delete nothing
  /wipe execute  only with a one-time code minted in the local panel, and
                 only if wipe.allow_discord_trigger is turned on
  /purge         open a request for the owner to approve in the panel

/purge takes no password. Holding a role in wipe.request_role_ids lets a
moderator ask for a wipe; it does not let them cause one. Every credential
stays in the panel on 127.0.0.1.

When wipe.vote_role_ids is set, /purge first puts the question to those roles
by DM and needs a majority before the request reaches the panel at all. The
vote is an extra gate in front of the owner's approval, never a substitute for
it: passing a vote still deletes nothing.
"""
from __future__ import annotations

import asyncio
import datetime as dt

import discord
from discord import app_commands
from discord.ext import commands

from core import notify
from core import vote as vote_engine
from core import wipe as wipe_engine


class VoteView(discord.ui.View):
    """Accept / Deny buttons on a voter's DM.

    One instance per DM. Not a persistent view: a restart should kill an open
    vote rather than leave buttons that resolve into nothing.
    """

    def __init__(self, cog: "Wipe", vote: vote_engine.PurgeVote, done: asyncio.Event) -> None:
        super().__init__(timeout=max(5.0, vote.seconds_left))
        self.cog = cog
        self.vote = vote
        self.done = done

    async def _record(self, interaction: discord.Interaction, choice: str) -> None:
        ok, message = self.vote.cast(interaction.user.id, choice)
        if not ok:
            await interaction.response.send_message(message, ephemeral=True)
            return

        for child in self.children:
            child.disabled = True
        self.stop()

        try:
            await interaction.response.edit_message(
                content=f"{message} Thanks - nothing is deleted by this vote.",
                embed=None,
                view=self,
            )
        except discord.HTTPException:
            pass

        self.cog.audit.write(
            "purge.vote_cast",
            actor=f"discord:{interaction.user.id}",
            voter=str(interaction.user),
            choice=choice,
        )
        if self.vote.decided:
            self.done.set()

    @discord.ui.button(label="Accept", style=discord.ButtonStyle.danger)
    async def accept(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        await self._record(interaction, vote_engine.ACCEPT)

    @discord.ui.button(label="Deny", style=discord.ButtonStyle.secondary)
    async def deny(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        await self._record(interaction, vote_engine.DENY)


class Wipe(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]
        self.codes = bot.wipe_codes  # type: ignore[attr-defined]
        self.requests = bot.purge_requests  # type: ignore[attr-defined]
        self.votes = bot.purge_votes  # type: ignore[attr-defined]
        self.limiter = bot.wipe_limiter  # type: ignore[attr-defined]
        self.data_dir = bot.data_dir  # type: ignore[attr-defined]

    def _cfg_for(self, interaction: discord.Interaction):
        """Settings for the server this command was run in.

        Every gate, channel id and role id this cog touches is per-server, so
        nothing here may read self.cfg directly: doing so in a second server
        would check the first server's roles and arm the first server's wipe.
        Shared settings (the confirm phrase, the vote threshold) still resolve
        through this view, so one view covers both kinds.
        """
        if interaction.guild_id is None:
            return self.cfg
        return self.cfg.for_guild(interaction.guild_id)

    def _may_request(self, interaction: discord.Interaction, cfg) -> bool:
        """Owner, or anyone holding a configured requester role."""
        if self._owner_ok(interaction):
            return True
        member = interaction.user
        if not isinstance(member, discord.Member):
            return False
        allowed = {int(r) for r in (cfg.get("wipe.request_role_ids") or [])}
        if not allowed:
            return False
        return any(role.id in allowed for role in member.roles)

    def _owner_ok(self, interaction: discord.Interaction) -> bool:
        guild_owner_id = interaction.guild.owner_id if interaction.guild else None
        return self.cfg.is_owner(interaction.user.id, guild_owner_id)

    async def _deny(self, interaction: discord.Interaction, reason: str) -> None:
        self.audit.write(
            "wipe.denied",
            actor=f"discord:{interaction.user.id}",
            guild_id=interaction.guild_id,
            reason=reason,
        )
        if interaction.response.is_done():
            await interaction.followup.send(reason, ephemeral=True)
        else:
            await interaction.response.send_message(reason, ephemeral=True)

    group = app_commands.Group(
        name="wipe",
        description="Channel wipe controls",
        guild_only=True,
        default_permissions=discord.Permissions(administrator=True),
    )

    @group.command(name="status", description="Show the wipe safety gates.")
    async def wipe_status(self, interaction: discord.Interaction) -> None:
        if not self._owner_ok(interaction):
            await self._deny(interaction, "Owner only.")
            return

        cfg = self._cfg_for(interaction)
        gates = [
            ("wipe.enabled", bool(cfg.get("wipe.enabled"))),
            ("wipe.armed", bool(cfg.get("wipe.armed"))),
            ("dry run forced", bool(cfg.get("wipe.dry_run"))),
            ("discord trigger allowed", bool(cfg.get("wipe.allow_discord_trigger"))),
            ("archive before wipe", bool(cfg.get("wipe.archive_before_wipe"))),
        ]
        # Named explicitly. These gates are per-server, so "armed" without
        # saying armed where is the one thing this output must never imply.
        server = interaction.guild.name if interaction.guild else "this server"
        lines = [f"server: {server}", ""]
        lines += [f"{'yes' if value else 'no ':>3}  {name}" for name, value in gates]
        lines.append(f"     mode: {cfg.get('wipe.mode')}")
        excluded = cfg.get("wipe.exclude_channel_ids") or []
        lines.append(f"     excluded channels: {len(excluded)}")

        would_run = (
            cfg.get("wipe.enabled")
            and cfg.get("wipe.armed")
            and not cfg.get("wipe.dry_run")
        )
        lines.append("")
        lines.append(
            f"A real wipe of {server} WOULD run if triggered." if would_run
            else f"A real wipe of {server} would be refused right now."
        )
        await interaction.response.send_message(
            "```\n" + "\n".join(lines) + "\n```", ephemeral=True
        )

    @group.command(name="dryrun", description="Count what a wipe would delete. Deletes nothing.")
    async def wipe_dryrun(self, interaction: discord.Interaction) -> None:
        if not self._owner_ok(interaction):
            await self._deny(interaction, "Owner only.")
            return
        if interaction.guild is None:
            await self._deny(interaction, "Run this in a server.")
            return

        cfg = self._cfg_for(interaction)
        await interaction.response.defer(ephemeral=True, thinking=True)
        # The reply is ephemeral, so without this a dry run would leave no
        # trace anyone else in the server could see.
        await notify.announce_run_started(
            interaction.guild, cfg, dry_run=True, actor=str(interaction.user)
        )
        try:
            report = await wipe_engine.execute(
                interaction.guild,
                cfg,
                self.audit,
                dry_run=True,
                actor=f"discord:{interaction.user.id}",
                data_dir=self.data_dir,
            )
        except wipe_engine.WipeRefused as exc:
            await notify.announce_run_finished(
                interaction.guild,
                cfg,
                dry_run=True,
                actor=str(interaction.user),
                error=str(exc),
            )
            await interaction.followup.send(f"Refused: {exc}", ephemeral=True)
            return

        await notify.announce_run_finished(
            interaction.guild,
            cfg,
            dry_run=True,
            actor=str(interaction.user),
            summary=report.summary(),
        )

        lines = [report.summary(), ""]
        for result in report.channels[:40]:
            if result.skipped_reason:
                lines.append(f"  skip  #{result.name}  ({result.skipped_reason})")
            elif result.error:
                lines.append(f"  err   #{result.name}  {result.error}")
            else:
                floor = "+" if result.counted_is_floor else ""
                lines.append(f"  {result.counted:>6}{floor}  #{result.name}")
        if len(report.channels) > 40:
            lines.append(f"  ... and {len(report.channels) - 40} more")

        await interaction.followup.send("```\n" + "\n".join(lines) + "\n```", ephemeral=True)

    @group.command(
        name="execute",
        description="Run a real wipe using a one-time code from the local panel.",
    )
    @app_commands.describe(code="The 8-digit code shown in the panel. Expires in 2 minutes.")
    async def wipe_execute(self, interaction: discord.Interaction, code: str) -> None:
        actor = f"discord:{interaction.user.id}"

        if not self._owner_ok(interaction):
            await self._deny(interaction, "Owner only.")
            return
        if interaction.guild is None:
            await self._deny(interaction, "Run this in a server.")
            return
        cfg = self._cfg_for(interaction)
        if not cfg.get("wipe.allow_discord_trigger"):
            await self._deny(
                interaction,
                "Triggering a wipe from Discord is turned off. Use the local panel.",
            )
            return

        locked = self.limiter.locked_for(actor)
        if locked > 0:
            await self._deny(
                interaction, f"Too many failed attempts. Try again in {int(locked)}s."
            )
            return

        if not self.codes.redeem(code, "wipe"):
            delay = self.limiter.record_failure(actor)
            self.audit.write("wipe.bad_code", actor=actor, guild_id=interaction.guild_id)
            msg = "That code is wrong, already used, or expired."
            if delay:
                msg += f" Locked out for {int(delay)}s."
            await interaction.response.send_message(msg, ephemeral=True)
            return

        self.limiter.record_success(actor)
        await interaction.response.defer(ephemeral=True, thinking=True)
        await notify.announce_run_started(
            interaction.guild, cfg, dry_run=False, actor=str(interaction.user)
        )

        try:
            report = await wipe_engine.execute(
                interaction.guild,
                cfg,
                self.audit,
                dry_run=False,
                actor=actor,
                data_dir=self.data_dir,
            )
        except wipe_engine.WipeRefused as exc:
            await notify.announce_run_finished(
                interaction.guild,
                cfg,
                dry_run=False,
                actor=str(interaction.user),
                error=str(exc),
            )
            await interaction.followup.send(f"Refused: {exc}", ephemeral=True)
            return

        # Arming is single-shot, and clears only for the server that just ran.
        cfg.set("wipe.armed", False)
        cfg.save()

        await notify.announce_run_finished(
            interaction.guild,
            cfg,
            dry_run=False,
            actor=str(interaction.user),
            summary=report.summary(),
        )

        await interaction.followup.send(
            f"```\n{report.summary()}\n```\nArming has been cleared.", ephemeral=True
        )


    @app_commands.command(
        name="purge",
        description="Request a full channel wipe. The owner approves it in the local panel.",
    )
    @app_commands.describe(reason="Why it is needed. The owner sees this in the panel.")
    @app_commands.guild_only()
    async def purge(self, interaction: discord.Interaction, reason: str = "") -> None:
        actor = f"discord:{interaction.user.id}"

        if interaction.guild is None:
            await self._deny(interaction, "Run this in a server.")
            return

        cfg = self._cfg_for(interaction)

        if not self._may_request(interaction, cfg):
            allowed = cfg.get("wipe.request_role_ids") or []
            if not allowed:
                await self._deny(
                    interaction,
                    "No requester roles are configured yet for this server, so only "
                    "the server owner can request a purge. Pick this server in the "
                    "panel and set them under wipe.request_role_ids.",
                )
            else:
                await self._deny(interaction, "You do not hold a role that can request a purge.")
            return

        if not cfg.get("wipe.enabled"):
            await self._deny(
                interaction,
                "The wipe feature is switched off for this server, so a request "
                "cannot be approved. The owner has to enable it for this server in "
                "the panel first.",
            )
            return

        reason = reason.strip()[:500]

        # With voting roles configured the request has to clear a majority of
        # them first. Without any, it goes straight to the panel as before.
        if cfg.get("wipe.vote_role_ids"):
            await self._start_vote(interaction, reason, cfg)
            return

        await self._open_request(interaction, reason, cfg)

    async def _open_request(
        self,
        interaction: discord.Interaction,
        reason: str,
        cfg,
        *,
        followup: bool = False,
    ) -> None:
        """Put a request in front of the owner. Deletes nothing."""
        actor = f"discord:{interaction.user.id}"
        assert interaction.guild is not None

        # Pick up a TTL edited in the panel without needing a restart.
        self.requests.ttl_seconds = (
            float(cfg.get("wipe.request_ttl_minutes") or 15) * 60.0
        )
        request, error = self.requests.open(
            requester_id=interaction.user.id,
            requester_name=str(interaction.user),
            reason=reason,
            guild_id=interaction.guild.id,
        )
        if request is None:
            if followup:
                await interaction.followup.send(f"Not opened: {error}", ephemeral=True)
            else:
                await self._deny(interaction, f"Not opened: {error}")
            return

        self.audit.write(
            "purge.requested",
            actor=actor,
            guild_id=interaction.guild.id,
            requester=str(interaction.user),
            reason=request.reason,
            expires_in=round(request.seconds_left),
        )

        minutes = round(request.seconds_left / 60)
        note = (
            f"Purge request opened for **{interaction.guild.name}**. It is now "
            "waiting for the owner to approve it in the local panel, and expires in "
            f"about {minutes} minute(s) if nobody acts on it.\n\nNothing has been "
            "deleted, and nothing will be unless the owner approves with the wipe "
            "password and confirmation phrase."
        )
        # After a vote the original interaction has already been answered, so
        # the result has to go out as a followup instead.
        if followup:
            try:
                await interaction.followup.send(note, ephemeral=True)
            except discord.HTTPException:
                pass
        else:
            await interaction.response.send_message(note, ephemeral=True)

        # Tell the staff log, so a request is never invisible to everyone but
        # the person who made it.
        log_channel_id = cfg.get("log_channel_id")
        if log_channel_id:
            channel = interaction.guild.get_channel(int(log_channel_id))
            if isinstance(channel, discord.TextChannel):
                embed = discord.Embed(
                    title="Purge requested",
                    description="Awaiting owner approval in the local panel.",
                    colour=discord.Colour.red(),
                    timestamp=dt.datetime.now(dt.timezone.utc),
                )
                embed.add_field(name="Requested by", value=interaction.user.mention)
                embed.add_field(name="Expires in", value=f"{minutes} min")
                if request.reason:
                    embed.add_field(name="Reason", value=request.reason, inline=False)
                try:
                    await channel.send(embed=embed)
                except discord.HTTPException:
                    pass

    # ---- the DM vote ----

    def _voters_for(
        self, guild: discord.Guild, exclude_id: int, cfg
    ) -> list[discord.Member]:
        """Unique non-bot members holding any voting role, minus the requester.

        The requester is left out deliberately: they already said what they
        want by running the command, and counting them would let a lone
        moderator carry their own motion.
        """
        allowed = {int(r) for r in (cfg.get("wipe.vote_role_ids") or [])}
        if not allowed:
            return []
        found: dict[int, discord.Member] = {}
        for member in guild.members:
            if member.bot or member.id == exclude_id or member.id in found:
                continue
            if any(role.id in allowed for role in member.roles):
                found[member.id] = member
        return list(found.values())

    async def _start_vote(self, interaction: discord.Interaction, reason: str, cfg) -> None:
        guild = interaction.guild
        assert guild is not None

        # Listing a role's members needs the Server Members privileged intent.
        # Without it guild.members holds only whoever happens to be cached,
        # and a vote run on that would be silently counting the wrong people.
        # Refuse loudly instead.
        if not self.bot.intents.members:
            await self._deny(
                interaction,
                "Voting needs the Server Members intent, which is switched off. "
                "Turn on SERVER MEMBERS INTENT for this bot in the Discord "
                "Developer Portal under Bot > Privileged Gateway Intents, then "
                "restart the bot. Until then, clear wipe.vote_role_ids in the "
                "panel to go straight to the owner instead.",
            )
            return

        voters = self._voters_for(guild, interaction.user.id, cfg)
        if not voters:
            await self._deny(
                interaction,
                "Nobody else in this server holds a voting role, so there is nobody "
                "to put this to. Add people to the roles in wipe.vote_role_ids for "
                "this server, or clear that setting to send requests straight to "
                "the owner.",
            )
            return

        vote, error = self.votes.open(
            requester_id=interaction.user.id,
            requester_name=str(interaction.user),
            reason=reason,
            guild_id=guild.id,
            minutes=float(cfg.get("wipe.vote_minutes") or 10),
            threshold_percent=int(cfg.get("wipe.vote_threshold_percent") or 50),
        )
        if vote is None:
            await self._deny(interaction, f"Not started: {error}")
            return

        for member in voters:
            vote.add_voter(member.id, str(member))

        # Answer the command before the DMs, which can take a few seconds.
        await interaction.response.send_message(
            f"Put to a vote. {len(voters)} moderator(s) are being asked to accept "
            "or deny this in their DMs.\n\nNothing has been deleted. If the vote "
            "passes, the request goes to the owner's panel, and only the owner "
            "can actually start a wipe.",
            ephemeral=True,
        )

        done = asyncio.Event()
        minutes = max(1, round(vote.seconds_left / 60))
        reached = 0
        for member in voters:
            embed = discord.Embed(
                title="Purge vote",
                description=(
                    f"**{interaction.user}** is asking to wipe every message in "
                    f"**{guild.name}**.\n\n"
                    "Accepting does **not** delete anything. It only sends the "
                    "request to the owner, who still has to approve it in the "
                    "local panel with the wipe password."
                ),
                colour=discord.Colour.red(),
                timestamp=dt.datetime.now(dt.timezone.utc),
            )
            embed.add_field(name="Reason", value=reason or "none given", inline=False)
            embed.add_field(name="Needed to pass", value=f"{vote.needed} of {len(vote.eligible)}")
            embed.add_field(name="Closes in", value=f"{minutes} min")
            try:
                await member.send(embed=embed, view=VoteView(self, vote, done))
                reached += 1
            except (discord.Forbidden, discord.HTTPException):
                # DMs closed, or Discord refused. They cannot answer, so they
                # come out of the denominator rather than block quorum.
                vote.mark_unreachable(member.id)

        self.audit.write(
            "purge.vote_opened",
            actor=f"discord:{interaction.user.id}",
            requester=str(interaction.user),
            reason=reason,
            asked=len(voters),
            reached=reached,
            needed=vote.needed,
        )

        if reached == 0:
            self.votes.finish()
            await notify.announce(
                guild,
                cfg,
                title="Purge request denied",
                description=(
                    f"{interaction.user.mention} asked for a wipe, but not one of "
                    f"the {len(voters)} moderator(s) on the roll could be reached "
                    "by DM, so the vote could not be held. Nothing was deleted."
                ),
                colour=notify.COLOUR_STOPPED,
            )
            try:
                await interaction.followup.send(
                    "Nobody on the voting roll has DMs open, so the vote could not "
                    "run. Nothing was sent to the panel.",
                    ephemeral=True,
                )
            except discord.HTTPException:
                pass
            return

        await notify.announce(
            guild,
            cfg,
            title="Purge vote opened",
            description=(
                f"{interaction.user.mention} asked for a full channel wipe. "
                f"{reached} moderator(s) have been asked to accept or deny by DM."
            ),
            colour=notify.COLOUR_DRY_RUN,
            fields=[
                ("Needed to pass", f"{vote.needed} of {len(vote.eligible)}"),
                ("Closes in", f"{minutes} min"),
                ("Reason", reason or "none given"),
            ],
            footer="Nothing is deleted by this vote.",
        )

        self.bot.loop.create_task(self._await_vote(interaction, vote, done, cfg))

    async def _await_vote(
        self,
        interaction: discord.Interaction,
        vote: vote_engine.PurgeVote,
        done: asyncio.Event,
        cfg,
    ) -> None:
        """Wait for the vote to settle, then either escalate it or refuse it."""
        try:
            await asyncio.wait_for(done.wait(), timeout=max(1.0, vote.seconds_left))
        except asyncio.TimeoutError:
            vote.expire()
        except asyncio.CancelledError:
            return
        vote.resolve()

        guild = interaction.guild
        self.audit.write(
            "purge.vote_closed",
            requester=vote.requester_name,
            status=vote.status,
            accepts=vote.accepts,
            denies=vote.denies,
            eligible=len(vote.eligible),
            needed=vote.needed,
        )
        self.votes.finish()

        if vote.passed:
            await notify.announce(
                guild,
                cfg,
                title="Purge vote passed",
                description=(
                    f"The moderators accepted {vote.requester_name}'s request. "
                    "It has been sent to the owner's panel for final approval. "
                    "**Nothing has been deleted.**"
                ),
                colour=notify.COLOUR_DANGER,
                fields=[("Result", vote.tally_line())],
            )
            await self._open_request(interaction, vote.reason, cfg, followup=True)
            return

        # Failed, or ran out of time.
        reason_line = (
            "The vote closed without enough support."
            if vote.status == vote_engine.EXPIRED
            else "The moderators did not agree to it."
        )
        await notify.announce(
            guild,
            cfg,
            title="Purge request DENIED",
            description=(
                f"{vote.requester_name} asked for a full channel wipe. {reason_line} "
                "The request was not sent to the panel and nothing was deleted."
            ),
            colour=notify.COLOUR_STOPPED,
            fields=[("Requested by", vote.requester_name), ("Result", vote.tally_line())],
        )

        # Tell the requester directly. The command's own reply is ephemeral
        # and may well have expired by now.
        user = self.bot.get_user(vote.requester_id)
        if user is not None:
            try:
                await user.send(
                    f"Your purge request in {guild.name if guild else 'the server'} "
                    f"was denied by the moderators. {vote.tally_line()}. "
                    "Nothing was deleted."
                )
            except (discord.Forbidden, discord.HTTPException):
                pass


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Wipe(bot))
