"""The server log: what happened in the server, posted to one channel.

Most of it is read from the server's own audit log as Discord writes it, which
is what says *who* did a thing: who banned, who gave a role, who deleted a
channel. That needs View Audit Log. Joins and leaves are not in the audit
log; they need the Server Members intent. Voice comes with the connection.

What it cannot do: show what a deleted message said. Reading message text
needs the Message Content intent, which this bot does not ask for, so a
deletion is logged with who deleted it, whose it was, and where.

Things the bot does itself -- making and deleting ticket channels, giving
roles on an accepted application, the anti-nuke and the lockdown -- are left
out. They are announced where they happen, and here they would only bury
what people did.

Entries are queued and sent ten to a message, so a burst -- a raid, a nuke --
is a handful of messages rather than hundreds.
"""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import discord
from discord.ext import commands

from cogs._ui import QUIET, as_int, clip

log = logging.getLogger("bot.serverlog")

COLOURS = {
    "members": discord.Colour(0x3FB27F),
    "left": discord.Colour(0x6B7589),
    "moderation": discord.Colour(0xE5484D),
    "roles": discord.Colour(0x5B7CFA),
    "nicknames": discord.Colour(0x8E6BD8),
    "server": discord.Colour(0xE09B3D),
    "messages": discord.Colour(0xC0577E),
    "voice": discord.Colour(0x4FB0C6),
}
# An account younger than this gets a warning on its join line.
NEW_ACCOUNT_DAYS = 7
# Discord's own cap on embeds in one message.
BATCH = 10
# The queue for one server stops growing here. Past it, a flood is being
# logged faster than Discord will take it, and the oldest news is the least
# useful.
MAX_QUEUE = 500

# Audit-log actions -> the log setting that covers them.
ACTION_KINDS: dict[str, str] = {
    "ban": "moderation",
    "unban": "moderation",
    "kick": "moderation",
    "member_prune": "moderation",
    "member_role_update": "roles",
    "channel_create": "server",
    "channel_delete": "server",
    "channel_update": "server",
    "overwrite_create": "server",
    "overwrite_update": "server",
    "overwrite_delete": "server",
    "role_create": "server",
    "role_delete": "server",
    "role_update": "server",
    "webhook_create": "server",
    "webhook_delete": "server",
    "bot_add": "server",
    "guild_update": "server",
    "integration_create": "server",
    "message_delete": "messages",
    "message_bulk_delete": "messages",
}


def _who(user: Any, user_id: Any = None) -> str:
    uid = user_id if user_id is not None else getattr(user, "id", None)
    name = getattr(user, "name", None) if user is not None and not isinstance(user, discord.Object) else None
    if uid is None:
        return "somebody"
    return f"<@{uid}>" + (f" ({discord.utils.escape_markdown(str(name))})" if name else "")


def _channel(target: Any, before: Any = None) -> str:
    """A channel that may have been deleted: its mention, or its old name."""
    name = getattr(target, "name", None) or getattr(before, "name", None)
    cid = getattr(target, "id", None)
    if isinstance(target, discord.Object) or getattr(target, "guild", None) is None:
        return f"#{name}" if name else (f"<#{cid}>" if cid else "a channel")
    return f"<#{cid}>"


def _role(role: Any, before: Any = None) -> str:
    """A role that may have been deleted: its mention, or its old name."""
    mention = getattr(role, "mention", None)
    if mention and not isinstance(role, discord.Object):
        return str(mention)
    name = getattr(role, "name", None) or getattr(before, "name", None)
    return f"@{name}" if name else f"<@&{getattr(role, 'id', '?')}>"


def _perm_names(value: Any) -> list[str]:
    perms = value if isinstance(value, discord.Permissions) else discord.Permissions(int(value or 0))
    return [name.replace("_", " ") for name, on in perms if on]


def _perm_change(before: Any, after: Any) -> str:
    old = set(_perm_names(before))
    new = set(_perm_names(after))
    parts = []
    if new - old:
        parts.append("now allowed: " + ", ".join(sorted(new - old)))
    if old - new:
        parts.append("no longer allowed: " + ", ".join(sorted(old - new)))
    return "; ".join(parts)


class ServerLog(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]
        self._queues: dict[int, list[discord.Embed]] = {}
        self._workers: dict[int, asyncio.Task[None]] = {}
        # Servers whose log channel refused a message, so the audit log says
        # so once rather than once per entry.
        self._failing: set[int] = set()

    async def cog_unload(self) -> None:
        for task in self._workers.values():
            task.cancel()

    # ---- settings ----

    def wanted(self, kind: str) -> bool:
        return self.cfg.get(f"logs.{kind}") is not False

    def channel_for(self, guild: discord.Guild) -> Any:
        channel_id = as_int(self.cfg.for_guild(guild.id).get("logs.channel_id"))
        channel = guild.get_channel(channel_id) if channel_id else None
        return channel if hasattr(channel, "send") else None

    def _ours(self, user_id: Any) -> bool:
        me = self.bot.user
        return me is not None and user_id is not None and int(user_id) == me.id

    # ---- posting ----

    def post(self, guild: discord.Guild, kind: str, embed: discord.Embed) -> bool:
        """Queue an entry. False when this kind is off or there is no channel."""
        if not self.wanted("members" if kind == "left" else kind):
            return False
        if self.channel_for(guild) is None:
            return False
        embed.colour = COLOURS.get(kind, COLOURS["server"])
        embed.timestamp = discord.utils.utcnow()
        queue = self._queues.setdefault(guild.id, [])
        queue.append(embed)
        del queue[:-MAX_QUEUE]
        worker = self._workers.get(guild.id)
        if worker is None or worker.done():
            self._workers[guild.id] = asyncio.get_running_loop().create_task(self._drain(guild))
        return True

    async def _drain(self, guild: discord.Guild) -> None:
        # A moment's wait gathers a burst into full messages.
        await asyncio.sleep(1.0)
        while self._queues.get(guild.id):
            queue = self._queues[guild.id]
            batch, queue[:] = queue[:BATCH], queue[BATCH:]
            channel = self.channel_for(guild)
            if channel is None:
                self._queues.pop(guild.id, None)
                return
            try:
                await channel.send(embeds=batch, allowed_mentions=QUIET)
                self._failing.discard(guild.id)
            except discord.HTTPException as exc:
                log.warning("server log for %s could not be posted: %s", guild.id, exc)
                if guild.id not in self._failing:
                    self._failing.add(guild.id)
                    self.audit.write(
                        "serverlog.undelivered", guild_id=str(guild.id), why=type(exc).__name__
                    )
                if isinstance(exc, discord.Forbidden):
                    self._queues.pop(guild.id, None)
                    return
            await asyncio.sleep(1.0)

    # ---- members joining and leaving ----

    @commands.Cog.listener()
    async def on_member_join(self, member: discord.Member) -> None:
        created = int(member.created_at.timestamp())
        young = time.time() - created < NEW_ACCOUNT_DAYS * 86400
        lines = [f"{_who(member)} joined.", f"Account made <t:{created}:R>."]
        if young:
            lines[1] = "\N{WARNING SIGN} " + lines[1] + " A new account."
        embed = discord.Embed(title="Member joined", description="\n".join(lines))
        embed.set_thumbnail(url=member.display_avatar.url)
        embed.set_footer(text=f"User id {member.id}")
        self.post(member.guild, "members", embed)

    @commands.Cog.listener()
    async def on_raw_member_remove(self, payload: discord.RawMemberRemoveEvent) -> None:
        guild = self.bot.get_guild(payload.guild_id)
        if guild is None:
            return
        user = payload.user
        lines = [f"{_who(user)} left, or was kicked or banned."]
        joined = getattr(user, "joined_at", None)
        if joined is not None:
            lines.append(f"Had been here since <t:{int(joined.timestamp())}:R>.")
        roles = [r.mention for r in getattr(user, "roles", []) if not r.is_default()]
        if roles:
            lines.append("Roles: " + clip(" ".join(roles), 900))
        embed = discord.Embed(title="Member left", description="\n".join(lines))
        embed.set_footer(text=f"User id {user.id}")
        self.post(guild, "left", embed)

    # ---- voice ----

    @commands.Cog.listener()
    async def on_voice_state_update(
        self, member: discord.Member, before: discord.VoiceState, after: discord.VoiceState
    ) -> None:
        if before.channel == after.channel:
            return
        if before.channel is None:
            text = f"{_who(member)} joined voice in {after.channel.mention}."  # type: ignore[union-attr]
        elif after.channel is None:
            text = f"{_who(member)} left voice in {before.channel.mention}."
        else:
            text = f"{_who(member)} moved from {before.channel.mention} to {after.channel.mention}."
        self.post(member.guild, "voice", discord.Embed(title="Voice", description=text))

    # ---- everything the audit log says ----

    @commands.Cog.listener()
    async def on_audit_log_entry_create(self, entry: discord.AuditLogEntry) -> None:
        action = getattr(entry.action, "name", "")
        if self._ours(entry.user_id):
            return
        try:
            made = self.describe(entry, action)
        except Exception:  # noqa: BLE001 - one odd entry must not stop the log
            log.exception("could not describe audit entry %s", action)
            return
        if made is None:
            return
        kind, title, text = made
        embed = discord.Embed(title=title, description=clip(text, 4000))
        reason = getattr(entry, "reason", None)
        if reason:
            embed.add_field(name="Reason", value=clip(reason, 1000), inline=False)
        self.post(entry.guild, kind, embed)

    def describe(self, entry: discord.AuditLogEntry, action: str) -> tuple[str, str, str] | None:
        """(log kind, title, text) for one audit entry, or None to skip it."""
        by = _who(entry.user, entry.user_id)
        target = entry.target
        before, after = entry.before, entry.after

        if action == "member_update":
            nick_before = getattr(before, "nick", None)
            nick_after = getattr(after, "nick", None)
            if hasattr(after, "nick") or hasattr(before, "nick"):
                if entry.user_id == getattr(target, "id", None):
                    text = f"{_who(target)} changed their nickname"
                else:
                    text = f"{by} changed the nickname of {_who(target)}"
                text += f" from **{nick_before or '(none)'}** to **{nick_after or '(none)'}**."
                return "nicknames", "Nickname changed", text
            if hasattr(after, "timed_out_until"):
                until = getattr(after, "timed_out_until", None)
                if until is not None:
                    return (
                        "moderation",
                        "Member timed out",
                        f"{by} timed out {_who(target)} until <t:{int(until.timestamp())}:f>.",
                    )
                return "moderation", "Timeout removed", f"{by} lifted the timeout on {_who(target)}."
            return None

        kind = ACTION_KINDS.get(action)
        if kind is None:
            return None

        if action == "ban":
            return kind, "Member banned", f"{by} banned {_who(target)}."
        if action == "unban":
            return kind, "Member unbanned", f"{by} unbanned {_who(target)}."
        if action == "kick":
            return kind, "Member kicked", f"{by} kicked {_who(target)}."
        if action == "member_prune":
            extra = entry.extra
            return (
                kind,
                "Members pruned",
                f"{by} pruned {getattr(extra, 'members_removed', '?')} members inactive for "
                f"{getattr(extra, 'delete_member_days', '?')} days.",
            )
        if action == "member_role_update":
            added = list(getattr(after, "roles", []) or [])
            removed = list(getattr(before, "roles", []) or [])
            lines = []
            if added:
                lines.append(f"{by} gave {_who(target)}: " + " ".join(_role(r) for r in added))
            if removed:
                lines.append(f"{by} took from {_who(target)}: " + " ".join(_role(r) for r in removed))
            if not lines:
                return None
            return kind, "Roles changed", "\n".join(lines)
        if action == "channel_create":
            return kind, "Channel created", f"{by} created {_channel(target, after)}."
        if action == "channel_delete":
            return kind, "Channel deleted", f"{by} deleted **#{getattr(before, 'name', None) or getattr(target, 'id', '?')}**."
        if action == "channel_update":
            changes = sorted(name for name, _ in after)
            if not changes:
                return None
            text = f"{by} changed {_channel(target)}: " + ", ".join(c.replace("_", " ") for c in changes)
            if "name" in changes:
                text += f". Name was **{getattr(before, 'name', '?')}**"
            return kind, "Channel changed", text + "."
        if action.startswith("overwrite_"):
            subject = entry.extra
            if isinstance(subject, discord.Role):
                whom = subject.mention
            elif isinstance(subject, (discord.Member, discord.User)):
                whom = _who(subject)
            else:
                whom = f"@{getattr(subject, 'name', None) or getattr(subject, 'id', '?')}"
            verb = {"overwrite_create": "set", "overwrite_update": "changed", "overwrite_delete": "removed"}[action]
            text = f"{by} {verb} the permissions for {whom} in {_channel(target)}."
            if action != "overwrite_delete":
                allow = _perm_names(getattr(after, "allow", 0))
                deny = _perm_names(getattr(after, "deny", 0))
                if allow:
                    text += "\nAllowed: " + ", ".join(allow)
                if deny:
                    text += "\nDenied: " + ", ".join(deny)
            return kind, "Channel permissions", text
        if action == "role_create":
            return kind, "Role created", f"{by} created {_role(target, after)}."
        if action == "role_delete":
            return kind, "Role deleted", f"{by} deleted **@{getattr(before, 'name', None) or getattr(target, 'id', '?')}**."
        if action == "role_update":
            lines = [f"{by} changed {_role(target)}"]
            if hasattr(after, "permissions"):
                change = _perm_change(getattr(before, "permissions", 0), getattr(after, "permissions", 0))
                if change:
                    lines.append(change)
            if hasattr(after, "name"):
                lines.append(f"name was **{getattr(before, 'name', '?')}**")
            others = sorted(n for n, _ in after if n not in ("permissions", "name"))
            if others:
                lines.append("also: " + ", ".join(o.replace("_", " ") for o in others))
            return kind, "Role changed", "\n".join(lines)
        if action == "webhook_create":
            return kind, "Webhook created", f"{by} created a webhook, **{getattr(after, 'name', '?')}**."
        if action == "webhook_delete":
            return kind, "Webhook deleted", f"{by} deleted a webhook, **{getattr(before, 'name', '?')}**."
        if action == "bot_add":
            return kind, "Bot added", f"{by} added the bot {_who(target)}."
        if action == "integration_create":
            return kind, "Integration added", f"{by} added an integration, **{getattr(after, 'name', '?')}**."
        if action == "guild_update":
            changes = sorted(name.replace("_", " ") for name, _ in after)
            if not changes:
                return None
            return kind, "Server settings changed", f"{by} changed: " + ", ".join(changes) + "."
        if action == "message_delete":
            extra = entry.extra
            count = getattr(extra, "count", 1) or 1
            where = getattr(getattr(extra, "channel", None), "id", None)
            place = f" in <#{where}>" if where else ""
            what = "a message" if count == 1 else f"{count} messages"
            return kind, "Message deleted", f"{by} deleted {what} by {_who(target)}{place}."
        if action == "message_bulk_delete":
            count = getattr(entry.extra, "count", "?")
            return kind, "Messages deleted", f"{by} deleted {count} messages at once in {_channel(target)}."
        return None


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(ServerLog(bot))
