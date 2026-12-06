"""Ticket system.

A panel message carries one button per ticket type (or a menu, past five).
Pressing one asks that type's questions in a pop-up, then opens a private
channel -- or a private thread -- between the person and the staff for that
type. Staff can claim a ticket, and closing one saves a transcript before the
channel is deleted or archived.

Everything a server would want to change lives in config.json and is edited
from the control panel: the types, their questions, colours, wording, who is
pinged, what happens on close. See core/forms.py for the shape of a type.

The views are persistent (timeout=None plus fixed custom_ids), so a panel
message keeps working across bot restarts without being reposted. The
per-type buttons are DynamicItems, matched by pattern, so a type added in the
panel works on a message posted before it existed.

One rule that is easy to break: never put a persistent custom_id, or a
DynamicItem, into an *ephemeral* reply. discord.py gives an ephemeral view a
15 minute timeout, and when it expires it unregisters every custom_id it
carried -- which would silently kill the real button on the panel message.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import io
import logging
import time
from pathlib import Path
from typing import Any

import discord
from discord import app_commands
from discord.ext import commands, tasks

from cogs._ui import (
    QUIET,
    as_int,
    button_style,
    clip,
    emoji_or_none,
    find_member,
    has_any_role,
    number,
    role_ids,
    span,
)
from core import forms

log = logging.getLogger("bot.tickets")

OPEN_BUTTON_ID = "ticket:open"
OPEN_SELECT_ID = "ticket:open-select"
CLOSE_BUTTON_ID = "ticket:close"
CLAIM_BUTTON_ID = "ticket:claim"
REOPEN_BUTTON_ID = "ticket:reopen"
DELETE_BUTTON_ID = "ticket:delete"

# Discord's hard limit on modal titles.
MODAL_TITLE_LIMIT = 45
# Longest the "closing" notice may hold a channel open.
MAX_CLOSE_DELAY = 60
# An embed may hold 6000 characters in total. Stay clear of it.
EMBED_BUDGET = 5200
# A ticket this old that still has no channel is not being made any more.
ORPHAN_GRACE = 15 * 60


class TicketSetupError(RuntimeError):
    """The server's ticket settings do not add up. The text is for the
    person who pressed the button, so it says what to tell staff."""


def _safe_format(template: str, **kwargs: Any) -> str:
    """format() that tolerates unknown placeholders instead of raising."""
    return forms.render(template, **kwargs)


# ---------------------------------------------------------------- opening


class OpenTypeButton(
    discord.ui.DynamicItem[discord.ui.Button],
    template=r"ticket:open:(?P<type>[a-z0-9-]{1,40})",
):
    """One button per ticket type, matched by pattern rather than by instance.

    That is what lets a type created in the panel today work on a message
    that is already sitting in Discord, and survive a restart.
    """

    def __init__(
        self,
        type_id: str,
        *,
        label: str = "Open a ticket",
        emoji: str | None = None,
        style: discord.ButtonStyle = discord.ButtonStyle.primary,
    ) -> None:
        super().__init__(
            discord.ui.Button(
                label=label,
                emoji=emoji,
                style=style,
                custom_id=f"ticket:open:{type_id}",
            )
        )
        self.type_id = type_id

    @classmethod
    async def from_custom_id(
        cls, interaction: discord.Interaction, item: discord.ui.Button, match: Any, /
    ) -> "OpenTypeButton":
        return cls(match["type"])

    async def callback(self, interaction: discord.Interaction) -> None:
        cog = interaction.client.get_cog("Tickets")  # type: ignore[attr-defined]
        if cog is None:
            await interaction.response.send_message(
                "The ticket system is not running right now.", ephemeral=True
            )
            return
        await cog.prompt_open(interaction, self.type_id)


class TicketOpenView(discord.ui.View):
    """The single built-in button, used when no ticket types are set up."""

    def __init__(self, cog: "Tickets") -> None:
        super().__init__(timeout=None)
        self.cog = cog

    @discord.ui.button(
        label="Open a ticket",
        style=discord.ButtonStyle.primary,
        custom_id=OPEN_BUTTON_ID,
        emoji="\N{ADMISSION TICKETS}",
    )
    async def open_ticket(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await self.cog.prompt_open(interaction, None)


class _TypeSelect(discord.ui.Select):
    def __init__(
        self,
        cog: "Tickets",
        options: list[discord.SelectOption] | None,
        *,
        custom_id: str | None,
    ) -> None:
        kwargs: dict[str, Any] = {}
        if custom_id:
            kwargs["custom_id"] = custom_id
        super().__init__(
            placeholder="Choose what you need help with",
            min_values=1,
            max_values=1,
            # The registered copy never shows its options; it only needs one
            # to be a valid component. The posted message carries the real
            # list, and Discord sends back the chosen value either way.
            options=options or [discord.SelectOption(label="Ticket", value="ticket")],
            **kwargs,
        )
        self.cog = cog

    async def callback(self, interaction: discord.Interaction) -> None:
        await self.cog.prompt_open(interaction, self.values[0])
        if self.custom_id == OPEN_SELECT_ID:
            await self.cog.reset_menu(interaction)


class TypeSelectView(discord.ui.View):
    """The menu used on the panel message once there are too many buttons."""

    def __init__(
        self, cog: "Tickets", options: list[discord.SelectOption] | None = None
    ) -> None:
        super().__init__(timeout=None)
        self.add_item(_TypeSelect(cog, options, custom_id=OPEN_SELECT_ID))


class _TypeChooser(discord.ui.View):
    """Ephemeral "which kind?" menu. Deliberately not persistent -- see the
    module docstring for why it must not reuse the panel's custom_id."""

    def __init__(self, cog: "Tickets", options: list[discord.SelectOption]) -> None:
        super().__init__(timeout=120)
        self.add_item(_TypeSelect(cog, options, custom_id=None))


class IntakeModal(discord.ui.Modal):
    """The questions asked before a ticket opens. One modal, five at most."""

    def __init__(
        self,
        cog: "Tickets",
        type_id: str | None,
        title: str,
        questions: list[dict[str, Any]],
    ) -> None:
        super().__init__(title=title)
        self.cog = cog
        self.type_id = type_id
        self.inputs: list[tuple[str, discord.ui.TextInput]] = []
        for question in questions[: forms.MODAL_INPUTS]:
            field: discord.ui.TextInput = discord.ui.TextInput(
                label=question["label"],
                placeholder=question.get("placeholder") or None,
                style=(
                    discord.TextStyle.paragraph
                    if question.get("style") == "long"
                    else discord.TextStyle.short
                ),
                required=bool(question.get("required", True)),
                max_length=int(question.get("max_length") or forms.DEFAULT_ANSWER_LENGTH),
            )
            self.add_item(field)
            self.inputs.append((question["label"], field))

    async def on_submit(self, interaction: discord.Interaction) -> None:
        answers = [(label, str(field.value or "").strip()) for label, field in self.inputs]
        await self.cog.create_ticket(interaction, self.type_id, answers)


# Kept under its old name: anyone reading an old traceback knows it as this.
SubjectModal = IntakeModal


# ---------------------------------------------------------------- in a ticket


class TicketControlView(discord.ui.View):
    """The buttons under a ticket's opening message."""

    def __init__(self, cog: "Tickets", *, claim: bool = True, claimed: bool = False) -> None:
        super().__init__(timeout=None)
        self.cog = cog
        if not claim:
            self.remove_item(self.claim_ticket)
        elif claimed:
            self.claim_ticket.label = "Unclaim"

    @discord.ui.button(
        label="Close ticket",
        style=discord.ButtonStyle.danger,
        custom_id=CLOSE_BUTTON_ID,
        emoji="\N{LOCK}",
    )
    async def close_ticket(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await self.cog.prompt_close(interaction)

    @discord.ui.button(
        label="Claim",
        style=discord.ButtonStyle.secondary,
        custom_id=CLAIM_BUTTON_ID,
        emoji="\N{RAISED HAND}",
    )
    async def claim_ticket(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await self.cog.toggle_claim(interaction)


# The name this view had when Close was its only button.
TicketCloseView = TicketControlView


class ArchivedTicketView(discord.ui.View):
    """Under the "closed" notice of a ticket that was archived, not deleted."""

    def __init__(self, cog: "Tickets") -> None:
        super().__init__(timeout=None)
        self.cog = cog

    @discord.ui.button(
        label="Reopen",
        style=discord.ButtonStyle.success,
        custom_id=REOPEN_BUTTON_ID,
        emoji="\N{OPEN LOCK}",
    )
    async def reopen(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await self.cog.reopen(interaction)

    @discord.ui.button(
        label="Delete",
        style=discord.ButtonStyle.danger,
        custom_id=DELETE_BUTTON_ID,
        emoji="\N{WASTEBASKET}",
    )
    async def delete(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await self.cog.delete_archived(interaction)


class CloseReasonModal(discord.ui.Modal):
    def __init__(self, cog: "Tickets", *, required: bool) -> None:
        super().__init__(title="Close ticket")
        self.cog = cog
        self.reason: discord.ui.TextInput = discord.ui.TextInput(
            label="Reason",
            placeholder="Shown to the person who opened it, and kept on record",
            style=discord.TextStyle.paragraph,
            required=required,
            max_length=500,
        )
        self.add_item(self.reason)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        await interaction.response.send_message("Closing...", ephemeral=True)
        await self.cog.close_channel(
            interaction.channel,
            closed_by=interaction.user,
            reason=str(self.reason.value or "").strip(),
        )


class _ConfirmClose(discord.ui.View):
    """Short-lived ephemeral confirmation, so a stray click cannot nuke a ticket."""

    def __init__(self, cog: "Tickets") -> None:
        super().__init__(timeout=60)
        self.cog = cog

    def _lock(self) -> None:
        for child in self.children:
            child.disabled = True  # type: ignore[attr-defined]

    @discord.ui.button(label="Yes, close it", style=discord.ButtonStyle.danger)
    async def confirm(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        self._lock()
        await interaction.response.edit_message(content="Closing...", view=self)
        await self.cog.close_channel(interaction.channel, closed_by=interaction.user)

    @discord.ui.button(label="Close with a reason", style=discord.ButtonStyle.secondary)
    async def with_reason(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await interaction.response.send_modal(CloseReasonModal(self.cog, required=False))

    @discord.ui.button(label="Cancel", style=discord.ButtonStyle.secondary)
    async def cancel(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        self._lock()
        await interaction.response.edit_message(content="Left open.", view=self)


# ---------------------------------------------------------------- the cog


class Tickets(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.store = bot.store      # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]
        self.data_dir: Path = bot.data_dir  # type: ignore[attr-defined]

    async def cog_load(self) -> None:
        # Register the persistent views once the cog is live.
        self.bot.add_view(TicketOpenView(self))
        self.bot.add_view(TicketControlView(self))
        self.bot.add_view(ArchivedTicketView(self))
        self.bot.add_view(TypeSelectView(self))
        self.bot.add_dynamic_items(OpenTypeButton)

    async def cog_unload(self) -> None:
        if self.auto_close.is_running():
            self.auto_close.cancel()

    @commands.Cog.listener()
    async def on_ready(self) -> None:
        # Started here rather than in cog_load: the loop needs the guild list,
        # which does not exist until the gateway has connected.
        if not self.auto_close.is_running():
            self.auto_close.start()

    # ---- settings ----

    def _cfg_for(self, guild_id: int | None):
        """Settings for one server.

        The ticket category, the staff roles and the log channel are all
        per-server ids. Reading them off the shared config would look up the
        wrong server's roles the moment the bot is in two.
        """
        if guild_id is None:
            return self.cfg
        return self.cfg.for_guild(guild_id)

    @property
    def display_name(self) -> str:
        # Shared across servers, so no guild needed.
        return str(self.cfg.get("tickets.display_name") or "Support")

    def types_for(
        self, guild_id: int | None, *, enabled_only: bool = True
    ) -> list[dict[str, Any]]:
        """This server's ticket types, cleaned on the way out.

        Cleaned on every read, not just when the panel saves them, so a type
        somebody edited by hand in config.json cannot produce a message that
        Discord rejects.
        """
        types = forms.clean_ticket_types(self._cfg_for(guild_id).get("tickets.types"))
        if enabled_only:
            types = [t for t in types if t["enabled"]]
        return types

    def _type_of(self, ticket: dict[str, Any]) -> dict[str, Any] | None:
        """The type an existing ticket was opened as, if it still exists."""
        if not ticket.get("type_id"):
            return None
        return forms.find(
            self.types_for(ticket.get("guild_id"), enabled_only=False), ticket["type_id"]
        )

    def _staff_role_ids(
        self, guild_id: int | None, ticket_type: dict[str, Any] | None = None
    ) -> set[int]:
        """Who handles a ticket. A type's own staff roles replace the server's."""
        if ticket_type and ticket_type.get("staff_role_ids"):
            return role_ids(ticket_type["staff_role_ids"])
        return role_ids(self._cfg_for(guild_id).get("tickets.staff_role_ids"))

    def _is_staff(
        self, member: discord.Member, ticket_type: dict[str, Any] | None = None
    ) -> bool:
        if member.guild_permissions.manage_guild:
            return True
        return has_any_role(member, self._staff_role_ids(member.guild.id, ticket_type))

    def _colour(self, ticket_type: dict[str, Any] | None = None) -> discord.Colour:
        chosen = (ticket_type or {}).get("colour") or self.cfg.get("tickets.embed_colour")
        return discord.Colour(forms.colour_int(chosen))

    def _questions(self, ticket_type: dict[str, Any] | None) -> list[dict[str, Any]]:
        if ticket_type and ticket_type.get("questions"):
            return ticket_type["questions"]
        if self.cfg.get("tickets.ask_subject"):
            label = forms.clean_text(
                self.cfg.get("tickets.subject_label"), forms.QUESTION_LABEL_LIMIT
            )
            return [
                {
                    "label": label or "What do you need help with?",
                    "placeholder": "A short summary",
                    "style": "short",
                    "required": True,
                    "max_length": 100,
                }
            ]
        return []

    # ---- the panel message ----

    def build_panel(
        self, guild_id: int, *, emojis: bool = True
    ) -> tuple[discord.Embed, discord.ui.View]:
        cfg = self._cfg_for(guild_id)
        types = self.types_for(guild_id)

        description = str(cfg.get("tickets.panel_description") or "")
        if len(types) > 1:
            lines = []
            for entry in types:
                line = f"**{entry['label']}**"
                if emojis and entry["emoji"]:
                    line = f"{entry['emoji']} {line}"
                if entry["description"]:
                    line += f" - {entry['description']}"
                lines.append(line)
            description = (description + "\n\n" + "\n".join(lines)).strip()

        embed = discord.Embed(
            title=clip(cfg.get("tickets.panel_title") or self.display_name, 256),
            description=clip(description, 4000) or None,
            colour=self._colour(),
        )
        footer = str(cfg.get("tickets.panel_footer") or "")
        if footer:
            embed.set_footer(text=clip(footer, 2048))

        view: discord.ui.View
        if not types:
            opener = TicketOpenView(self)
            opener.open_ticket.label = clip(
                self.cfg.get("tickets.panel_button_label") or "Open a ticket",
                forms.BUTTON_LABEL_LIMIT,
            )
            opener.open_ticket.emoji = (
                emoji_or_none(forms.clean_emoji(self.cfg.get("tickets.panel_button_emoji")))
                if emojis
                else None
            )
            view = opener
        elif len(types) <= forms.MAX_BUTTONS:
            view = discord.ui.View(timeout=None)
            for entry in types:
                view.add_item(
                    OpenTypeButton(
                        entry["id"],
                        label=entry["label"],
                        emoji=emoji_or_none(entry["emoji"]) if emojis else None,
                        style=button_style(entry["style"]),
                    )
                )
        else:
            view = TypeSelectView(self, self._type_options(types, emojis=emojis))
        return embed, view

    @staticmethod
    def _type_options(
        types: list[dict[str, Any]], *, emojis: bool = True
    ) -> list[discord.SelectOption]:
        return [
            discord.SelectOption(
                label=clip(entry["label"], 100),
                value=entry["id"],
                description=entry["description"] or None,
                emoji=emoji_or_none(entry["emoji"]) if emojis else None,
            )
            for entry in types[: forms.MAX_TICKET_TYPES]
        ]

    async def post_panel(self, channel: Any) -> discord.Message:
        """Post the panel message. Used by /ticket panel and by the web panel."""
        embed, view = self.build_panel(channel.guild.id)
        try:
            return await channel.send(embed=embed, view=view)
        except discord.Forbidden:
            raise
        except discord.HTTPException as exc:
            if exc.status != 400:
                raise
            # A 400 here is nearly always an emoji Discord does not recognise,
            # and it rejects the whole message for it. Better a panel without
            # emoji than no panel.
            embed, view = self.build_panel(channel.guild.id, emojis=False)
            return await channel.send(embed=embed, view=view)

    # ---- open ----

    def _refusal(self, guild: discord.Guild, member: discord.Member) -> str | None:
        """Why this person may not open a ticket right now, or None."""
        blocked = role_ids(self._cfg_for(guild.id).get("tickets.blocked_role_ids"))
        if has_any_role(member, blocked):
            return "You are not able to open tickets in this server."
        limit = int(number(self.cfg.get("tickets.max_open_per_user")))
        if limit > 0:
            existing = self.store.open_ticket_count(guild.id, member.id)
            if existing >= limit:
                return f"You already have {existing} open ticket(s). Close one first."
        return None

    async def prompt_open(
        self, interaction: discord.Interaction, type_id: str | None = None
    ) -> None:
        guild = interaction.guild
        user = interaction.user
        if guild is None or not isinstance(user, discord.Member):
            await interaction.response.send_message("Use this in a server.", ephemeral=True)
            return
        if not self.cfg.get("tickets.enabled"):
            await interaction.response.send_message(
                "The ticket system is turned off right now.", ephemeral=True
            )
            return

        types = self.types_for(guild.id)
        ticket_type: dict[str, Any] | None = None
        if type_id is None:
            # The built-in button, or /ticket open. With several types on
            # offer, ask which one rather than guess.
            if len(types) > 1:
                await self._ask_which(interaction, types)
                return
            ticket_type = types[0] if types else None
        else:
            ticket_type = forms.find(types, type_id)
            if ticket_type is None and types:
                await interaction.response.send_message(
                    "That kind of ticket is no longer offered. Pick another one.",
                    ephemeral=True,
                )
                return

        refusal = self._refusal(guild, user)
        if refusal:
            await interaction.response.send_message(refusal, ephemeral=True)
            return

        chosen_id = ticket_type["id"] if ticket_type else None
        questions = self._questions(ticket_type)
        if not questions:
            await self.create_ticket(interaction, chosen_id, [])
            return

        # Prefer the branded title, but a long name would be truncated
        # mid-word, which looks broken. Fall back to the generic one instead.
        title = ticket_type["label"] if ticket_type else f"Open a {self.display_name} ticket"
        if len(title) > MODAL_TITLE_LIMIT:
            title = "Open a ticket"
        await interaction.response.send_modal(IntakeModal(self, chosen_id, title, questions))

    async def _ask_which(
        self, interaction: discord.Interaction, types: list[dict[str, Any]]
    ) -> None:
        """The private "what kind of ticket?" menu.

        Tried with emoji first. One emoji Discord does not recognise gets the
        whole reply rejected, which the person sees as "this interaction
        failed", so a rejection is tried once more without them.
        """
        for emojis in (True, False):
            try:
                await interaction.response.send_message(
                    "What kind of ticket?",
                    view=_TypeChooser(self, self._type_options(types, emojis=emojis)),
                    ephemeral=True,
                )
                return
            except discord.HTTPException as exc:
                if not emojis or exc.status != 400 or interaction.response.is_done():
                    raise

    async def reset_menu(self, interaction: discord.Interaction) -> None:
        """Clear the choice the panel's menu is left showing.

        Discord keeps whatever somebody picked selected on their screen and
        does not send the same choice twice, so without this they could not
        open a second ticket of the same kind without picking a different
        kind first. Sending the menu again is what clears it.
        """
        message, guild = interaction.message, interaction.guild
        if message is None or guild is None:
            return
        types = self.types_for(guild.id)
        if len(types) <= forms.MAX_BUTTONS:
            # The types have changed since this was posted and a fresh panel
            # would have buttons. Leave the old message as it is.
            return
        for emojis in (True, False):
            try:
                await message.edit(
                    view=TypeSelectView(self, self._type_options(types, emojis=emojis))
                )
                return
            except discord.HTTPException as exc:
                if not emojis or exc.status != 400:
                    return

    @staticmethod
    async def _followup(interaction: discord.Interaction, text: str) -> None:
        """A private follow-up that cannot itself take the caller down."""
        try:
            await interaction.followup.send(text, ephemeral=True, allowed_mentions=QUIET)
        except discord.HTTPException:
            pass

    async def create_ticket(
        self,
        interaction: discord.Interaction,
        type_id: str | None,
        answers: Any,
    ) -> None:
        guild = interaction.guild
        user = interaction.user
        if guild is None or not isinstance(user, discord.Member):
            await interaction.response.send_message("Use this in a server.", ephemeral=True)
            return

        answers = [(str(label), str(value)) for label, value in (answers or [])]

        # Checked again here: the limit was read before the pop-up opened, and
        # a second click in the meantime would otherwise slip a ticket past.
        refusal = self._refusal(guild, user)
        if refusal:
            await interaction.response.send_message(refusal, ephemeral=True)
            return

        ticket_type = forms.find(self.types_for(guild.id), type_id) if type_id else None
        cfg = self._cfg_for(guild.id)

        number_ = self.store.next_ticket_number(guild.id)
        subject = next((value for _, value in answers if value), "")
        if not subject and ticket_type:
            subject = ticket_type["label"]
        template = (
            (ticket_type or {}).get("name_template")
            or self.cfg.get("tickets.name_template")
            or "ticket-{number:04d}"
        )
        name = _safe_format(
            str(template),
            number=number_,
            user=user.name,
            type=(ticket_type or {}).get("id") or "ticket",
        ).strip()[:95] or f"ticket-{number_:04d}"

        # Written down before the first await. Checking the limit and taking
        # the slot are then a single step, so two presses that arrive together
        # cannot both get past the check above.
        ticket_id = self.store.create_ticket(
            guild_id=guild.id,
            number=number_,
            opener_id=user.id,
            subject=clip(subject, 100),
            type_id=(ticket_type or {}).get("id"),
            type_label=(ticket_type or {}).get("label"),
            answers=answers,
        )

        try:
            await interaction.response.defer(ephemeral=True, thinking=True)
            channel = await self._make_ticket_channel(guild, user, name, ticket_type)
        except Exception as exc:  # noqa: BLE001 - whatever it was, undo the row
            # Without this the ticket would sit "open" with no channel, and
            # count against the person's limit with nothing they can close.
            self.store.drop_ticket(ticket_id)
            if isinstance(exc, discord.Forbidden):
                problem = (
                    "I do not have permission to create the ticket channel. "
                    "I need Manage Channels, and access to the configured category."
                )
            elif isinstance(exc, TicketSetupError):
                problem = str(exc)
            elif isinstance(exc, discord.HTTPException):
                problem = f"Discord rejected that: {exc}"
            else:
                log.exception("ticket #%s could not be opened", number_)
                problem = (
                    "Something went wrong opening your ticket. Let a member "
                    "of staff know."
                )
            await self._followup(interaction, problem)
            return

        self.store.set_ticket_channel(ticket_id, channel.id)

        label = ticket_type["label"] if ticket_type else self.display_name
        greeting = _safe_format(
            str((ticket_type or {}).get("greeting") or self.cfg.get("tickets.greeting") or ""),
            user=user.mention,
            server=guild.name,
            number=number_,
            type=label,
        )
        embed = discord.Embed(
            title=clip(
                f"{label} - ticket #{number_}" if ticket_type else f"{label} ticket #{number_}",
                256,
            ),
            description=clip(greeting, 4000) or None,
            colour=self._colour(ticket_type),
            timestamp=dt.datetime.now(dt.timezone.utc),
        )
        # Discord rejects the whole message once an embed passes 6000
        # characters, and five long answers under a long greeting would. What
        # does not fit is cut here; the answers are kept in full with the
        # ticket and shown in the control panel.
        room = EMBED_BUDGET - len(embed.title or "") - len(embed.description or "")
        for question, value in answers[: forms.MODAL_INPUTS]:
            heading = clip(question, 100)
            space = min(1024, room - len(heading))
            if not value:
                shown = "(left blank)"
            elif space < 40:
                shown = "(too long to show here)"
            else:
                shown = clip(value, space)
            embed.add_field(name=heading, value=shown, inline=False)
            room -= len(heading) + len(shown)
        embed.add_field(name="Opened by", value=user.mention)

        staff = self._staff_role_ids(guild.id, ticket_type)
        wanted: set[int] = set()
        if self.cfg.get("tickets.ping_staff_on_open"):
            own_ping = role_ids((ticket_type or {}).get("ping_role_ids"))
            if own_ping:
                wanted = own_ping
            elif (ticket_type or {}).get("staff_role_ids"):
                # A type with its own staff has replaced the server's staff,
                # so the server-wide ping list is not for it either. Pinging
                # it would call in the very people the type keeps out, and in
                # a thread a mention is what lets somebody in.
                wanted = set(staff)
            else:
                wanted = role_ids(cfg.get("tickets.ping_role_ids")) or set(staff)
        if isinstance(channel, discord.Thread):
            # A private thread has no permission overwrites: mentioning a role
            # is the only thing that brings its members in. Without this,
            # staff would never see a threaded ticket at all.
            wanted = wanted | staff
        mentions = " ".join(f"<@&{role_id}>" for role_id in sorted(wanted))

        content = clip(f"{user.mention} {mentions}".strip(), 2000)
        allowed = discord.AllowedMentions(everyone=False, users=[user], roles=True)
        claim = bool(self.cfg.get("tickets.claim_enabled"))
        try:
            await channel.send(
                content=content,
                embed=embed,
                view=TicketControlView(self, claim=claim),
                allowed_mentions=allowed,
            )
        except discord.HTTPException as exc:
            # The ticket exists by now. Whatever Discord disliked about the
            # embed, the person still needs to be told where their ticket is
            # and the channel still needs its Close button.
            log.warning("ticket #%s: opening message rejected: %s", number_, exc)
            try:
                await channel.send(
                    content=content,
                    view=TicketControlView(self, claim=claim),
                    allowed_mentions=allowed,
                )
            except discord.HTTPException as again:
                log.warning("ticket #%s: plain opening message failed too: %s", number_, again)

        self.audit.write(
            "ticket.open",
            guild_id=guild.id,
            number=number_,
            opener_id=user.id,
            channel_id=channel.id,
            type_id=(ticket_type or {}).get("id"),
        )
        await self._followup(interaction, f"Opened {channel.mention}")

    async def _make_ticket_channel(
        self,
        guild: discord.Guild,
        opener: discord.Member,
        name: str,
        ticket_type: dict[str, Any] | None = None,
    ) -> Any:
        cfg = self._cfg_for(guild.id)
        if cfg.get("tickets.use_threads"):
            parent_id = as_int(cfg.get("tickets.open_channel_id"))
            parent = guild.get_channel(parent_id) if parent_id else None
            if not isinstance(parent, discord.TextChannel):
                raise TicketSetupError(
                    "Tickets open as private threads here, but no ticket "
                    "button channel is set for them to go under. Let a member "
                    "of staff know."
                )
            thread = await parent.create_thread(
                name=name, type=discord.ChannelType.private_thread, invitable=False
            )
            try:
                await thread.add_user(opener)
            except discord.HTTPException:
                # A ticket its opener is not in is no use to anybody.
                try:
                    await thread.delete()
                except discord.HTTPException:
                    pass
                raise
            return thread

        overwrites: dict[Any, discord.PermissionOverwrite] = {
            guild.default_role: discord.PermissionOverwrite(view_channel=False),
            guild.me: discord.PermissionOverwrite(
                view_channel=True,
                send_messages=True,
                read_message_history=True,
                manage_channels=True,
                manage_messages=True,
                attach_files=True,
                embed_links=True,
            ),
            opener: discord.PermissionOverwrite(
                view_channel=True,
                send_messages=True,
                read_message_history=True,
                attach_files=True,
                embed_links=True,
            ),
        }
        for role_id in self._staff_role_ids(guild.id, ticket_type):
            role = guild.get_role(role_id)
            if role is not None:
                overwrites[role] = discord.PermissionOverwrite(
                    view_channel=True,
                    send_messages=True,
                    read_message_history=True,
                    attach_files=True,
                    embed_links=True,
                    manage_messages=True,
                )

        return await guild.create_text_channel(
            name=name,
            category=self._category(guild, ticket_type),
            overwrites=overwrites,
            topic=f"Ticket opened by {opener} ({opener.id})",
            reason=f"{self.display_name} ticket",
        )

    def _category(
        self, guild: discord.Guild, ticket_type: dict[str, Any] | None
    ) -> discord.CategoryChannel | None:
        category_id = as_int(
            (ticket_type or {}).get("category_id")
            or self._cfg_for(guild.id).get("tickets.category_id")
        )
        category = guild.get_channel(category_id) if category_id else None
        return category if isinstance(category, discord.CategoryChannel) else None

    # ---- claim ----

    async def toggle_claim(self, interaction: discord.Interaction) -> None:
        ticket = self.store.ticket_by_channel(interaction.channel_id)
        if ticket is None or ticket["status"] != "open":
            await interaction.response.send_message(
                "This channel is not an open ticket.", ephemeral=True
            )
            return
        user = interaction.user
        ticket_type = self._type_of(ticket)
        if not isinstance(user, discord.Member) or not self._is_staff(user, ticket_type):
            await interaction.response.send_message(
                "Only staff can claim a ticket.", ephemeral=True
            )
            return
        if not self.cfg.get("tickets.claim_enabled"):
            await interaction.response.send_message(
                "Claiming is turned off.", ephemeral=True
            )
            return

        current = ticket.get("claimed_by")
        if current is None:
            holder: int | None = user.id
            note = f"{user.mention} has claimed this ticket."
        elif int(current) == user.id:
            holder = None
            note = f"{user.mention} is no longer handling this ticket."
        elif user.guild_permissions.manage_guild:
            holder = user.id
            note = f"{user.mention} has taken this ticket over from <@{current}>."
        else:
            await interaction.response.send_message(
                f"<@{current}> already has this one.",
                ephemeral=True,
                allowed_mentions=QUIET,
            )
            return

        self.store.claim_ticket(ticket["id"], holder)
        await interaction.response.send_message(
            embed=discord.Embed(description=note, colour=self._colour(ticket_type)),
            allowed_mentions=QUIET,
        )
        # Flip the button's wording, when this came from the button itself.
        message = interaction.message
        if message is not None and message.components:
            try:
                await message.edit(
                    view=TicketControlView(self, claim=True, claimed=holder is not None)
                )
            except discord.HTTPException:
                pass
        self.audit.write(
            "ticket.claim" if holder else "ticket.unclaim",
            guild_id=ticket["guild_id"],
            number=ticket["number"],
            by=user.id,
        )

    # ---- close ----

    async def prompt_close(
        self, interaction: discord.Interaction, reason: str | None = None
    ) -> None:
        ticket = self.store.ticket_by_channel(interaction.channel_id)
        if ticket is None or ticket["status"] != "open":
            await interaction.response.send_message(
                "This channel is not an open ticket.", ephemeral=True
            )
            return
        user = interaction.user
        is_staff = isinstance(user, discord.Member) and self._is_staff(
            user, self._type_of(ticket)
        )
        is_opener = user.id == ticket["opener_id"]
        if not is_staff and not (is_opener and self.cfg.get("tickets.opener_can_close")):
            await interaction.response.send_message(
                "Only staff can close this ticket."
                if is_opener
                else "Only the person who opened this ticket or staff can close it.",
                ephemeral=True,
            )
            return

        if reason:
            await interaction.response.send_message("Closing...", ephemeral=True)
            await self.close_channel(interaction.channel, closed_by=user, reason=reason)
            return
        if self.cfg.get("tickets.close_reason_required"):
            await interaction.response.send_modal(CloseReasonModal(self, required=True))
            return
        if self.cfg.get("tickets.close_confirm"):
            note = (
                "Close this ticket? A transcript is saved first."
                if self.cfg.get("tickets.transcript_on_close")
                else "Close this ticket?"
            )
            await interaction.response.send_message(
                note, view=_ConfirmClose(self), ephemeral=True
            )
            return
        await interaction.response.send_message("Closing...", ephemeral=True)
        await self.close_channel(interaction.channel, closed_by=user)

    async def do_close(self, interaction: discord.Interaction) -> None:
        """The old entry point, kept so nothing that called it breaks."""
        await self.close_channel(interaction.channel, closed_by=interaction.user)

    async def close_channel(
        self,
        channel: Any,
        *,
        closed_by: Any = None,
        closed_by_id: int | None = None,
        reason: str = "",
        closer_label: str | None = None,
    ) -> bool:
        """Close the ticket living in this channel. False if there was none.

        Takes a channel rather than an interaction because three different
        things close tickets: a button, the inactivity timer, and the web
        panel. Only the first has an interaction to hand over. The panel
        knows who pressed Close only as an id, which is what closed_by_id
        is for.
        """
        if channel is None:
            return False
        reason = clip((reason or "").strip(), 500)
        closer_id = getattr(closed_by, "id", None) or closed_by_id
        ticket = self.store.close_ticket(
            channel_id=channel.id,
            closed_by=closer_id,
            reason=reason or None,
        )
        if ticket is None:
            return False

        guild: discord.Guild = channel.guild
        closer = closer_label or (
            closed_by.mention if closed_by is not None else "the inactivity timer"
        )

        transcript_text = ""
        if self.cfg.get("tickets.transcript_on_close"):
            try:
                transcript_text = await self._build_transcript(channel, ticket)
            except discord.HTTPException:
                transcript_text = ""

        filename = f"ticket-{int(ticket['number']):04d}.txt"
        if transcript_text:
            out_dir = self.data_dir / "transcripts" / str(ticket["guild_id"])
            out_dir.mkdir(parents=True, exist_ok=True)
            (out_dir / filename).write_text(transcript_text, encoding="utf-8")

        await self._post_summary(guild, ticket, closer, transcript_text, filename)
        await self._dm_opener(guild, ticket, closer_id, transcript_text, filename)

        self.audit.write(
            "ticket.close",
            guild_id=ticket["guild_id"],
            number=ticket["number"],
            closed_by=closer_id or closer,
            channel_id=channel.id,
            reason=reason or None,
        )

        if str(self.cfg.get("tickets.close_action") or "delete") == "archive":
            await self._archive(channel, ticket, closer)
            return True

        delay = int(
            max(0, min(MAX_CLOSE_DELAY, number(self.cfg.get("tickets.close_delay_seconds"))))
        )
        if delay:
            try:
                await channel.send(
                    embed=discord.Embed(
                        description=(
                            f"Ticket closed by {closer}. "
                            f"This channel will be removed in {delay} seconds."
                        ),
                        colour=discord.Colour.red(),
                    ),
                    allowed_mentions=QUIET,
                )
            except discord.HTTPException:
                pass
            await asyncio.sleep(delay)
        try:
            await channel.delete(reason=f"{self.display_name} ticket closed")
        except discord.HTTPException:
            pass
        return True

    def _summary_embed(
        self, ticket: dict[str, Any], closer: str, *, title: str
    ) -> discord.Embed:
        embed = discord.Embed(
            title=clip(title, 256),
            colour=discord.Colour.red(),
            timestamp=dt.datetime.now(dt.timezone.utc),
        )
        if ticket.get("subject"):
            embed.description = clip(ticket["subject"], 300)
        embed.add_field(name="Opened by", value=f"<@{ticket['opener_id']}>")
        embed.add_field(name="Closed by", value=closer)
        if ticket.get("claimed_by"):
            embed.add_field(name="Handled by", value=f"<@{ticket['claimed_by']}>")
        if ticket.get("type_label"):
            embed.add_field(name="Type", value=clip(ticket["type_label"], 100))
        created = ticket.get("created_at")
        if created:
            embed.add_field(name="Open for", value=span(time.time() - float(created)))
        if ticket.get("close_reason"):
            embed.add_field(
                name="Reason", value=clip(ticket["close_reason"], 1024), inline=False
            )
        return embed

    async def _post_summary(
        self,
        guild: discord.Guild,
        ticket: dict[str, Any],
        closer: str,
        transcript_text: str,
        filename: str,
    ) -> None:
        cfg = self._cfg_for(guild.id)
        channel_id = as_int(
            cfg.get("tickets.transcript_channel_id") or cfg.get("log_channel_id")
        )
        target = guild.get_channel(channel_id) if channel_id else None
        if not isinstance(target, discord.TextChannel):
            return
        embed = self._summary_embed(
            ticket, closer, title=f"{self.display_name} ticket #{ticket['number']} closed"
        )
        kwargs: dict[str, Any] = {"embed": embed, "allowed_mentions": QUIET}
        if transcript_text:
            kwargs["file"] = discord.File(
                io.BytesIO(transcript_text.encode("utf-8")), filename=filename
            )
        try:
            await target.send(**kwargs)
        except discord.HTTPException:
            pass

    async def _dm_opener(
        self,
        guild: discord.Guild,
        ticket: dict[str, Any],
        closer_id: int | None,
        transcript_text: str,
        filename: str,
    ) -> None:
        if not self.cfg.get("tickets.dm_on_close"):
            return
        send_file = bool(transcript_text and self.cfg.get("tickets.dm_transcript"))
        # Somebody who closed their own ticket does not need telling, unless
        # the DM is how they get their copy of the transcript.
        if closer_id == ticket["opener_id"] and not send_file:
            return
        member = await find_member(guild, ticket["opener_id"])
        if member is None:
            return
        embed = discord.Embed(
            title=clip(f"Your ticket #{ticket['number']} in {guild.name} was closed", 256),
            colour=self._colour(self._type_of(ticket)),
        )
        if ticket.get("subject"):
            embed.description = clip(ticket["subject"], 300)
        if ticket.get("close_reason"):
            embed.add_field(
                name="Reason", value=clip(ticket["close_reason"], 1024), inline=False
            )
        kwargs: dict[str, Any] = {"embed": embed}
        if send_file:
            kwargs["file"] = discord.File(
                io.BytesIO(transcript_text.encode("utf-8")), filename=filename
            )
        try:
            await member.send(**kwargs)
        except discord.HTTPException:
            # DMs closed, or the bot is blocked. Nothing to be done about it.
            pass

    async def _archive(self, channel: Any, ticket: dict[str, Any], closer: str) -> None:
        guild: discord.Guild = channel.guild
        description = f"Closed by {closer}."
        if ticket.get("close_reason"):
            description += "\n**Reason:** " + clip(ticket["close_reason"], 500)
        note = discord.Embed(
            title="Ticket closed", description=description, colour=discord.Colour.red()
        )
        if isinstance(channel, discord.Thread):
            # Nothing can be pressed in a locked, archived thread, so there
            # are no Reopen and Delete buttons to offer here.
            try:
                await channel.send(embed=note, allowed_mentions=QUIET)
                await channel.edit(archived=True, locked=True)
            except discord.HTTPException:
                pass
            return

        try:
            opener = await find_member(guild, ticket["opener_id"])
            if opener is not None:
                await channel.set_permissions(
                    opener,
                    view_channel=True,
                    send_messages=False,
                    read_message_history=True,
                    reason="ticket closed",
                )
            closed_id = as_int(self._cfg_for(guild.id).get("tickets.closed_category_id"))
            closed_category = guild.get_channel(closed_id) if closed_id else None
            if (
                isinstance(closed_category, discord.CategoryChannel)
                and channel.category_id != closed_category.id
            ):
                # Only the category moves. Renaming is rate limited to twice
                # in ten minutes per channel, and discord.py would sit and
                # wait that out with the ticket half closed.
                await channel.edit(category=closed_category, reason="ticket closed")
        except discord.HTTPException:
            pass
        try:
            await channel.send(
                embed=note, view=ArchivedTicketView(self), allowed_mentions=QUIET
            )
        except discord.HTTPException:
            pass

    async def _archived_ticket(
        self, interaction: discord.Interaction
    ) -> dict[str, Any] | None:
        """The closed ticket behind an archived channel, if the caller is staff."""
        ticket = self.store.ticket_by_channel(interaction.channel_id)
        if ticket is None or ticket["status"] != "closed":
            await interaction.response.send_message(
                "This channel is not a closed ticket.", ephemeral=True
            )
            return None
        user = interaction.user
        if not isinstance(user, discord.Member) or not self._is_staff(
            user, self._type_of(ticket)
        ):
            await interaction.response.send_message("Staff only.", ephemeral=True)
            return None
        return ticket

    async def reopen(self, interaction: discord.Interaction) -> None:
        if await self._archived_ticket(interaction) is None:
            return
        ticket = self.store.reopen_ticket(channel_id=interaction.channel_id)
        if ticket is None:
            await interaction.response.send_message(
                "Somebody else got there first.", ephemeral=True
            )
            return
        channel = interaction.channel
        guild = interaction.guild
        # Take the Reopen and Delete buttons off the notice they sat under.
        await interaction.response.edit_message(view=None)

        ticket_type = self._type_of(ticket)
        try:
            opener = await find_member(guild, ticket["opener_id"])
            if opener is not None:
                await channel.set_permissions(
                    opener,
                    view_channel=True,
                    send_messages=True,
                    read_message_history=True,
                    attach_files=True,
                    embed_links=True,
                    reason="ticket reopened",
                )
            home = self._category(guild, ticket_type)
            closed_id = as_int(self._cfg_for(guild.id).get("tickets.closed_category_id"))
            if home is not None:
                if channel.category_id != home.id:
                    await channel.edit(category=home, reason="ticket reopened")
            elif closed_id and channel.category_id == closed_id:
                # No ticket category is set, so there is nowhere to move it
                # back to. It still must not stay filed under "closed".
                await channel.edit(category=None, reason="ticket reopened")
        except discord.HTTPException:
            pass
        try:
            await channel.send(
                content=f"<@{ticket['opener_id']}>",
                embed=discord.Embed(
                    description=f"Reopened by {interaction.user.mention}.",
                    colour=self._colour(ticket_type),
                ),
                view=TicketControlView(
                    self,
                    claim=bool(self.cfg.get("tickets.claim_enabled")),
                    claimed=bool(ticket.get("claimed_by")),
                ),
            )
        except discord.HTTPException:
            pass
        self.audit.write(
            "ticket.reopen",
            guild_id=ticket["guild_id"],
            number=ticket["number"],
            by=interaction.user.id,
        )

    async def delete_archived(self, interaction: discord.Interaction) -> None:
        ticket = await self._archived_ticket(interaction)
        if ticket is None:
            return
        await interaction.response.send_message("Deleting this channel...", ephemeral=True)
        self.audit.write(
            "ticket.delete",
            guild_id=ticket["guild_id"],
            number=ticket["number"],
            by=interaction.user.id,
        )
        try:
            await interaction.channel.delete(reason=f"{self.display_name} ticket deleted")
        except discord.HTTPException:
            pass

    async def _build_transcript(self, channel: Any, ticket: dict[str, Any]) -> str:
        lines = [
            f"{self.display_name} ticket #{ticket['number']}",
            f"subject: {ticket.get('subject') or '(none)'}",
            f"opened by: {ticket['opener_id']}",
            f"channel: #{channel.name} ({channel.id})",
        ]
        if ticket.get("type_label"):
            lines.append(f"type: {ticket['type_label']}")
        if ticket.get("claimed_by"):
            lines.append(f"handled by: {ticket['claimed_by']}")
        if ticket.get("close_reason"):
            lines.append(f"close reason: {ticket['close_reason']}")
        for answer in ticket.get("answers") or []:
            lines.append(f"Q: {answer['label']}")
            lines.append(f"A: {answer['value'] or '(left blank)'}")
        lines.append("-" * 60)
        async for msg in channel.history(limit=None, oldest_first=True):
            stamp = msg.created_at.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
            body = msg.content or ""
            for attachment in msg.attachments:
                body += f"\n    [attachment] {attachment.filename} {attachment.url}"
            if not body.strip():
                if msg.embeds:
                    titles = [e.title or e.description or "" for e in msg.embeds]
                    body = "[embed] " + " | ".join(clip(t, 120) for t in titles if t)
                else:
                    # Discord withholds what other people wrote unless the bot
                    # has the Message Content intent, which this one runs
                    # without on purpose. Say so rather than print a blank.
                    body = "[text not visible to the bot]"
            lines.append(f"[{stamp}] {msg.author}: {body}")
        return "\n".join(lines) + "\n"

    # ---- housekeeping ----

    @commands.Cog.listener()
    async def on_guild_channel_delete(self, channel: Any) -> None:
        self._forget_channel(channel.id)

    @commands.Cog.listener()
    async def on_raw_thread_delete(self, payload: Any) -> None:
        self._forget_channel(payload.thread_id)

    def _forget_channel(self, channel_id: int) -> None:
        """A ticket whose channel was deleted by hand is closed, not stuck.

        Left open it would count against its opener's limit for ever, with no
        channel left to close it from.
        """
        ticket = self.store.close_ticket(
            channel_id=channel_id, closed_by=None, reason="channel deleted"
        )
        if ticket is not None:
            self.audit.write(
                "ticket.channel_deleted",
                guild_id=ticket["guild_id"],
                number=ticket["number"],
                channel_id=channel_id,
            )

    @tasks.loop(minutes=10)
    async def auto_close(self) -> None:
        try:
            await self._sweep_inactive()
        except Exception:  # noqa: BLE001 - one bad pass must not end the loop
            log.exception("ticket auto-close pass failed")

    async def _ticket_channel(self, guild: discord.Guild, ticket: dict[str, Any]) -> Any:
        """Where an open ticket lives, settling the record if it lives nowhere.

        The cache is not the whole truth. A thread nobody has written in is
        archived and drops out of it while still existing, and a channel
        deleted while the bot was offline never sent the event that would
        have closed its ticket. So a miss is checked with Discord, and only
        "no such channel" counts as gone.
        """
        channel_id = as_int(ticket.get("channel_id"))
        if not channel_id:
            # Never got a channel: the bot stopped half-way through opening
            # it. Give one still being made time to finish, then let it go.
            if time.time() - float(ticket.get("created_at") or 0) > ORPHAN_GRACE:
                self.store.drop_ticket(int(ticket["id"]))
            return None
        channel = guild.get_channel_or_thread(channel_id)
        if channel is not None:
            return channel
        try:
            return await guild.fetch_channel(channel_id)
        except discord.NotFound:
            self._forget_channel(channel_id)
        except discord.HTTPException:
            # Hidden from the bot, or Discord having a bad minute. Neither
            # says the ticket is over.
            pass
        return None

    async def _sweep_inactive(self) -> None:
        hours = number(self.cfg.get("tickets.auto_close_hours"))
        closing = hours > 0 and bool(self.cfg.get("tickets.enabled"))
        # Capped, because a silly number typed into config.json would
        # otherwise be more hours than a date can be moved back by.
        cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(
            hours=min(max(hours, 0), 24 * 365 * 10)
        )
        for guild in list(self.bot.guilds):
            for ticket in self.store.open_tickets(guild.id):
                # Looked up whether or not auto-close is on: this is also what
                # notices a ticket whose channel no longer exists.
                channel = await self._ticket_channel(guild, ticket)
                if channel is None or not closing:
                    continue
                last_id = getattr(channel, "last_message_id", None)
                last = (
                    discord.utils.snowflake_time(last_id)
                    if last_id
                    else getattr(channel, "created_at", None)
                )
                if last is None or last > cutoff:
                    continue
                await self.close_channel(
                    channel, closed_by=None, reason=f"No activity for {hours:g} hours"
                )

    # ---- commands ----

    group = app_commands.Group(
        name="ticket",
        description="Ticket system",
        guild_only=True,
    )

    def _open_ticket_here(self, interaction: discord.Interaction) -> dict[str, Any] | None:
        ticket = self.store.ticket_by_channel(interaction.channel_id)
        return ticket if ticket is not None and ticket["status"] == "open" else None

    @group.command(name="panel", description="Post the ticket panel in this channel.")
    @app_commands.default_permissions(manage_guild=True)
    async def ticket_panel(self, interaction: discord.Interaction) -> None:
        if not isinstance(interaction.user, discord.Member) or not self._is_staff(
            interaction.user
        ):
            await interaction.response.send_message("Staff only.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        try:
            await self.post_panel(interaction.channel)
        except discord.Forbidden:
            await interaction.followup.send(
                "I cannot post in this channel. I need Send Messages and Embed Links here.",
                ephemeral=True,
            )
            return
        except discord.HTTPException as exc:
            await interaction.followup.send(f"Discord rejected that: {exc}", ephemeral=True)
            return
        await interaction.followup.send("Posted.", ephemeral=True)

    @group.command(name="open", description="Open a ticket.")
    async def ticket_open(self, interaction: discord.Interaction) -> None:
        await self.prompt_open(interaction, None)

    @group.command(name="close", description="Close the ticket in this channel.")
    @app_commands.describe(reason="Why it is being closed (optional)")
    async def ticket_close(
        self, interaction: discord.Interaction, reason: str | None = None
    ) -> None:
        await self.prompt_close(interaction, reason)

    @group.command(name="claim", description="Take this ticket, or hand it back.")
    async def ticket_claim(self, interaction: discord.Interaction) -> None:
        await self.toggle_claim(interaction)

    @group.command(name="add", description="Add someone to this ticket.")
    async def ticket_add(
        self, interaction: discord.Interaction, member: discord.Member
    ) -> None:
        ticket = self._open_ticket_here(interaction)
        if ticket is None:
            await interaction.response.send_message(
                "This channel is not an open ticket.", ephemeral=True
            )
            return
        if not isinstance(interaction.user, discord.Member) or not self._is_staff(
            interaction.user, self._type_of(ticket)
        ):
            await interaction.response.send_message("Staff only.", ephemeral=True)
            return
        channel = interaction.channel
        # Discord wants an answer within three seconds, and the change below
        # is a round trip to Discord that can take longer when it is busy.
        await interaction.response.defer(ephemeral=True)
        try:
            if isinstance(channel, discord.Thread):
                await channel.add_user(member)
            else:
                await channel.set_permissions(
                    member, view_channel=True, send_messages=True, read_message_history=True
                )
        except discord.HTTPException as exc:
            await self._followup(interaction, f"Could not add them: {exc}")
            return
        await self._followup(interaction, f"Added {member.mention}.")

    @group.command(name="remove", description="Remove someone from this ticket.")
    async def ticket_remove(
        self, interaction: discord.Interaction, member: discord.Member
    ) -> None:
        ticket = self._open_ticket_here(interaction)
        if ticket is None:
            await interaction.response.send_message(
                "This channel is not an open ticket.", ephemeral=True
            )
            return
        if not isinstance(interaction.user, discord.Member) or not self._is_staff(
            interaction.user, self._type_of(ticket)
        ):
            await interaction.response.send_message("Staff only.", ephemeral=True)
            return
        if member.id == ticket["opener_id"]:
            await interaction.response.send_message(
                "That is the person who opened this ticket. Close it instead.",
                ephemeral=True,
            )
            return
        channel = interaction.channel
        await interaction.response.defer(ephemeral=True)
        try:
            if isinstance(channel, discord.Thread):
                await channel.remove_user(member)
            else:
                await channel.set_permissions(member, overwrite=None)
        except discord.HTTPException as exc:
            await self._followup(interaction, f"Could not remove them: {exc}")
            return
        await self._followup(interaction, f"Removed {member.mention}.")


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Tickets(bot))
