"""Application system.

A panel message carries one button per application form (or a menu, past
five). Pressing one walks the person through that form's questions in
pop-ups -- five to a page, because that is all a Discord modal holds -- and
posts the result in a review channel with Accept and Deny buttons. Accepting
hands out the roles the form names and tells the applicant; denying tells
them why and starts the form's cooldown.

Forms are built in the control panel and stored per server in config.json.
See core/forms.py for the shape of one.

Decisions can be made from Discord or from the control panel. Both go
through Applications.decide(), so the roles, the DM and the audit entry are
the same whichever door was used.

The same rule as the ticket cog applies, for the same reason: no persistent
custom_id and no DynamicItem may ever go into an ephemeral reply.
"""
from __future__ import annotations

import datetime as dt
import io
import logging
import time
from typing import Any

import discord
from discord import app_commands
from discord.ext import commands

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
)
from core import forms

log = logging.getLogger("bot.applications")

APPLY_SELECT_ID = "app:apply-select"
ACCEPT_BUTTON_ID = "app:accept"
DENY_BUTTON_ID = "app:deny"

MODAL_TITLE_LIMIT = 45
# An embed may hold 6000 characters in total. Stay clear of it, and put
# whatever does not fit in an attached text file instead.
EMBED_BUDGET = 5200
# How long somebody may sit between two pages of a form.
DRAFT_TIMEOUT = 15 * 60

DEFAULT_QUESTION = {
    "label": "Why are you applying?",
    "placeholder": "",
    "style": "long",
    "required": True,
    "max_length": forms.ANSWER_LIMIT,
}
DEFAULT_ACCEPT = "Your **{form}** application in **{server}** was accepted."
DEFAULT_DENY = "Your **{form}** application in **{server}** was not accepted this time."

# Permissions worth a line in the audit log when a form hands them out.
RISKY_PERMISSIONS = (
    "administrator",
    "manage_guild",
    "manage_roles",
    "manage_channels",
    "manage_webhooks",
    "ban_members",
    "kick_members",
    "manage_messages",
    "mention_everyone",
)


def risky_permissions(role: discord.Role) -> list[str]:
    return [name for name in RISKY_PERMISSIONS if getattr(role.permissions, name, False)]


# ---------------------------------------------------------------- applying


class ApplyButton(
    discord.ui.DynamicItem[discord.ui.Button],
    template=r"app:apply:(?P<form>[a-z0-9-]{1,40})",
):
    """One button per form, matched by pattern so it outlives restarts and
    works for a form added after the message was posted."""

    def __init__(
        self,
        form_id: str,
        *,
        label: str = "Apply",
        emoji: str | None = None,
        style: discord.ButtonStyle = discord.ButtonStyle.primary,
    ) -> None:
        super().__init__(
            discord.ui.Button(
                label=label,
                emoji=emoji,
                style=style,
                custom_id=f"app:apply:{form_id}",
            )
        )
        self.form_id = form_id

    @classmethod
    async def from_custom_id(
        cls, interaction: discord.Interaction, item: discord.ui.Button, match: Any, /
    ) -> "ApplyButton":
        return cls(match["form"])

    async def callback(self, interaction: discord.Interaction) -> None:
        cog = interaction.client.get_cog("Applications")  # type: ignore[attr-defined]
        if cog is None:
            await interaction.response.send_message(
                "Applications are not running right now.", ephemeral=True
            )
            return
        await cog.start(interaction, self.form_id)


class _FormSelect(discord.ui.Select):
    def __init__(
        self,
        cog: "Applications",
        options: list[discord.SelectOption] | None,
        *,
        custom_id: str | None,
    ) -> None:
        kwargs: dict[str, Any] = {}
        if custom_id:
            kwargs["custom_id"] = custom_id
        super().__init__(
            placeholder="Choose what to apply for",
            min_values=1,
            max_values=1,
            # See the same note in cogs/tickets.py: the registered copy only
            # needs one option to be a valid component.
            options=options or [discord.SelectOption(label="Apply", value="form")],
            **kwargs,
        )
        self.cog = cog

    async def callback(self, interaction: discord.Interaction) -> None:
        await self.cog.start(interaction, self.values[0])
        if self.custom_id == APPLY_SELECT_ID:
            await self.cog.reset_menu(interaction)


class FormSelectView(discord.ui.View):
    """The menu on the panel message once there are too many buttons."""

    def __init__(
        self, cog: "Applications", options: list[discord.SelectOption] | None = None
    ) -> None:
        super().__init__(timeout=None)
        self.add_item(_FormSelect(cog, options, custom_id=APPLY_SELECT_ID))


class _FormChooser(discord.ui.View):
    """Ephemeral menu for /apply. Not persistent, on purpose."""

    def __init__(self, cog: "Applications", options: list[discord.SelectOption]) -> None:
        super().__init__(timeout=120)
        self.add_item(_FormSelect(cog, options, custom_id=None))


class Draft:
    """An application somebody is part-way through. Lives in memory only."""

    def __init__(self, form: dict[str, Any], questions: list[dict[str, Any]]) -> None:
        self.form = form
        self.pages = forms.pages(questions)
        self.index = 0
        self.answers: list[tuple[str, str]] = []
        self.submitted = False


class AnswerModal(discord.ui.Modal):
    """One page of a form."""

    def __init__(self, cog: "Applications", draft: Draft) -> None:
        title = draft.form["label"]
        if len(draft.pages) > 1:
            suffix = f" ({draft.index + 1}/{len(draft.pages)})"
            title = clip(title, MODAL_TITLE_LIMIT - len(suffix)) + suffix
        # The same limit as the gap between pages. Without one a pop-up left
        # open all afternoon would still be accepted when it was finally sent.
        super().__init__(title=clip(title, MODAL_TITLE_LIMIT), timeout=DRAFT_TIMEOUT)
        self.cog = cog
        self.draft = draft
        self.page = draft.index
        self.inputs: list[tuple[str, discord.ui.TextInput]] = []
        for question in draft.pages[draft.index]:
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
        draft = self.draft
        # The same page opened twice and sent twice, or a page sent after the
        # whole thing went in. Either would double up the answers.
        if draft.submitted or draft.index != self.page:
            await interaction.response.send_message(
                "That part was already sent.", ephemeral=True
            )
            return
        draft.answers.extend(
            (label, str(field.value or "").strip()) for label, field in self.inputs
        )
        draft.index += 1
        if draft.index < len(draft.pages):
            await interaction.response.send_message(
                f"Part {draft.index} of {len(draft.pages)} saved. "
                "Press Continue for the next questions.",
                view=_ContinueView(self.cog, draft),
                ephemeral=True,
            )
            return
        draft.submitted = True
        await self.cog.submit(interaction, draft)


class _ContinueView(discord.ui.View):
    """Bridges two pages. A modal cannot open another modal directly, so the
    next page has to hang off a button press."""

    def __init__(self, cog: "Applications", draft: Draft) -> None:
        super().__init__(timeout=DRAFT_TIMEOUT)
        self.cog = cog
        self.draft = draft

    @discord.ui.button(label="Continue", style=discord.ButtonStyle.primary)
    async def proceed(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        if self.draft.submitted or self.draft.index >= len(self.draft.pages):
            await interaction.response.send_message(
                "That application was already sent.", ephemeral=True
            )
            return
        await interaction.response.send_modal(AnswerModal(self.cog, self.draft))


# ---------------------------------------------------------------- reviewing


class ReviewView(discord.ui.View):
    """Accept and Deny, under an application in the review channel.

    The custom_ids are fixed and the application is found from the message
    the button sits on, so one registered view serves every application.
    """

    def __init__(self, cog: "Applications") -> None:
        super().__init__(timeout=None)
        self.cog = cog

    @discord.ui.button(
        label="Accept",
        style=discord.ButtonStyle.success,
        custom_id=ACCEPT_BUTTON_ID,
        emoji="\N{WHITE HEAVY CHECK MARK}",
    )
    async def accept(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await self.cog.review(interaction, accept=True)

    @discord.ui.button(
        label="Deny",
        style=discord.ButtonStyle.danger,
        custom_id=DENY_BUTTON_ID,
        emoji="\N{CROSS MARK}",
    )
    async def deny(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        await self.cog.review(interaction, accept=False)


class DenyReasonModal(discord.ui.Modal):
    def __init__(self, cog: "Applications", application_id: int, *, required: bool) -> None:
        super().__init__(title="Deny application")
        self.cog = cog
        self.application_id = application_id
        self.reason: discord.ui.TextInput = discord.ui.TextInput(
            label="Reason",
            placeholder="Sent to the applicant, and kept on record",
            style=discord.TextStyle.paragraph,
            required=required,
            max_length=500,
        )
        self.add_item(self.reason)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        await self.cog.finish_review(
            interaction,
            self.application_id,
            accept=False,
            reason=str(self.reason.value or "").strip(),
        )


# ---------------------------------------------------------------- the cog


class Applications(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.store = bot.store      # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]

    async def cog_load(self) -> None:
        self.bot.add_view(ReviewView(self))
        self.bot.add_view(FormSelectView(self))
        self.bot.add_dynamic_items(ApplyButton)

    # ---- settings ----

    def _cfg_for(self, guild_id: int | None):
        if guild_id is None:
            return self.cfg
        return self.cfg.for_guild(guild_id)

    @property
    def display_name(self) -> str:
        return str(self.cfg.get("applications.display_name") or "Applications")

    def forms_for(self, guild_id: int | None, *, open_only: bool = True) -> list[dict[str, Any]]:
        """This server's forms, cleaned on every read. See Tickets.types_for."""
        found = forms.clean_forms(self._cfg_for(guild_id).get("applications.forms"))
        if open_only:
            found = [f for f in found if f["open"]]
        return found

    def _colour(self, form: dict[str, Any] | None = None) -> discord.Colour:
        chosen = (form or {}).get("colour") or self.cfg.get("applications.embed_colour")
        return discord.Colour(forms.colour_int(chosen, 0x3FB27F))

    def _questions(self, form: dict[str, Any]) -> list[dict[str, Any]]:
        return form.get("questions") or [dict(DEFAULT_QUESTION)]

    def _review_channel(
        self, guild: discord.Guild, form: dict[str, Any] | None
    ) -> discord.TextChannel | None:
        channel_id = as_int(
            (form or {}).get("review_channel_id")
            or self._cfg_for(guild.id).get("applications.review_channel_id")
        )
        channel = guild.get_channel(channel_id) if channel_id else None
        return channel if isinstance(channel, discord.TextChannel) else None

    def _is_reviewer(self, member: discord.Member) -> bool:
        if member.guild_permissions.manage_guild:
            return True
        return has_any_role(
            member, role_ids(self._cfg_for(member.guild.id).get("applications.reviewer_role_ids"))
        )

    # ---- the panel message ----

    @staticmethod
    def _form_options(
        found: list[dict[str, Any]], *, emojis: bool = True
    ) -> list[discord.SelectOption]:
        return [
            discord.SelectOption(
                label=clip(entry["label"], 100),
                value=entry["id"],
                description=entry["description"] or None,
                emoji=emoji_or_none(entry["emoji"]) if emojis else None,
            )
            for entry in found[: forms.MAX_FORMS]
        ]

    def build_panel(
        self, guild_id: int, *, emojis: bool = True
    ) -> tuple[discord.Embed, discord.ui.View]:
        cfg = self._cfg_for(guild_id)
        found = self.forms_for(guild_id)
        if not found:
            raise ValueError("there are no open application forms to offer")

        description = str(cfg.get("applications.panel_description") or "")
        lines = []
        for entry in found:
            line = f"**{entry['label']}**"
            if emojis and entry["emoji"]:
                line = f"{entry['emoji']} {line}"
            if entry["description"]:
                line += f" - {entry['description']}"
            lines.append(line)
        if len(found) > 1 or any(entry["description"] for entry in found):
            description = (description + "\n\n" + "\n".join(lines)).strip()

        embed = discord.Embed(
            title=clip(cfg.get("applications.panel_title") or self.display_name, 256),
            description=clip(description, 4000) or None,
            colour=self._colour(),
        )

        view: discord.ui.View
        if len(found) <= forms.MAX_BUTTONS:
            view = discord.ui.View(timeout=None)
            for entry in found:
                view.add_item(
                    ApplyButton(
                        entry["id"],
                        label=entry["label"],
                        emoji=emoji_or_none(entry["emoji"]) if emojis else None,
                        style=button_style(entry["style"]),
                    )
                )
        else:
            view = FormSelectView(self, self._form_options(found, emojis=emojis))
        return embed, view

    async def post_panel(self, channel: Any) -> discord.Message:
        """Post the panel. Used by /application panel and by the web panel."""
        embed, view = self.build_panel(channel.guild.id)
        try:
            return await channel.send(embed=embed, view=view)
        except discord.Forbidden:
            raise
        except discord.HTTPException as exc:
            if exc.status != 400:
                raise
            # Nearly always an emoji Discord does not recognise. Try without.
            embed, view = self.build_panel(channel.guild.id, emojis=False)
            return await channel.send(embed=embed, view=view)

    # ---- applying ----

    def _refusal(
        self, guild: discord.Guild, member: discord.Member, form: dict[str, Any]
    ) -> str | None:
        """Why this person may not send this form right now, or None."""
        label = form["label"]
        if not self.cfg.get("applications.enabled"):
            return "Applications are closed right now."
        if not form.get("open", True):
            return f"**{label}** applications are closed right now."
        if self._review_channel(guild, form) is None:
            return (
                "Applications are not fully set up here yet: there is nowhere "
                "for them to be sent. Let a member of staff know."
            )

        if has_any_role(member, role_ids(form.get("blocked_role_ids"))):
            return f"You are not able to apply for **{label}**."
        required = role_ids(form.get("required_role_ids"))
        if required and not has_any_role(member, required):
            names = [
                role.name for role in (guild.get_role(r) for r in sorted(required)) if role
            ]
            wanted = ", ".join(names[:3]) or "a role you do not have"
            return f"You need one of these roles to apply for **{label}**: {wanted}."

        now = dt.datetime.now(dt.timezone.utc)
        min_account = int(number(self.cfg.get("applications.min_account_age_days")))
        if min_account > 0 and (now - member.created_at).days < min_account:
            return f"Your Discord account needs to be at least {min_account} days old to apply."
        min_member = int(number(self.cfg.get("applications.min_member_days")))
        if min_member > 0 and member.joined_at is not None:
            if (now - member.joined_at).days < min_member:
                return (
                    f"You need to have been in this server for at least "
                    f"{min_member} days to apply."
                )

        if self.store.has_pending_application(guild.id, member.id, form["id"]):
            return f"You already have a **{label}** application waiting for an answer."
        limit = int(number(self.cfg.get("applications.max_pending_per_user")))
        if limit > 0:
            pending = self.store.pending_application_count(guild.id, member.id)
            if pending >= limit:
                return (
                    f"You already have {pending} application(s) waiting for an "
                    "answer. Wait for those first."
                )

        cooldown = number(form.get("cooldown_hours"))
        if cooldown > 0:
            denied_at = self.store.last_denied_at(guild.id, member.id, form["id"])
            if denied_at is not None:
                ready = denied_at + cooldown * 3600
                if ready > time.time():
                    return f"You can apply for **{label}** again <t:{int(ready)}:R>."
        return None

    async def _ask_which(
        self, interaction: discord.Interaction, on_offer: list[dict[str, Any]]
    ) -> None:
        """The private "what would you like to apply for?" menu.

        Tried with emoji first, then once more without if Discord rejects it.
        See the same method in cogs/tickets.py.
        """
        for emojis in (True, False):
            try:
                await interaction.response.send_message(
                    "What would you like to apply for?",
                    view=_FormChooser(self, self._form_options(on_offer, emojis=emojis)),
                    ephemeral=True,
                )
                return
            except discord.HTTPException as exc:
                if not emojis or exc.status != 400 or interaction.response.is_done():
                    raise

    async def reset_menu(self, interaction: discord.Interaction) -> None:
        """Clear the choice the panel's menu is left showing.

        Discord keeps whatever somebody picked selected on their screen and
        does not send the same choice twice. Somebody who closed the pop-up
        by accident could not open it again without picking a different form
        first. Sending the menu again is what clears it.
        """
        message, guild = interaction.message, interaction.guild
        if message is None or guild is None:
            return
        found = self.forms_for(guild.id)
        if len(found) <= forms.MAX_BUTTONS:
            # The forms have changed since this was posted and a fresh panel
            # would have buttons. Leave the old message as it is.
            return
        for emojis in (True, False):
            try:
                await message.edit(
                    view=FormSelectView(self, self._form_options(found, emojis=emojis))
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

    async def start(self, interaction: discord.Interaction, form_id: str | None = None) -> None:
        guild = interaction.guild
        user = interaction.user
        if guild is None or not isinstance(user, discord.Member):
            await interaction.response.send_message("Use this in a server.", ephemeral=True)
            return
        if not self.cfg.get("applications.enabled"):
            await interaction.response.send_message(
                "Applications are closed right now.", ephemeral=True
            )
            return

        every = self.forms_for(guild.id, open_only=False)
        if form_id is None:
            # /apply with no form named.
            on_offer = [f for f in every if f["open"]]
            if not on_offer:
                await interaction.response.send_message(
                    "There is nothing to apply for right now.", ephemeral=True
                )
                return
            if len(on_offer) > 1:
                await self._ask_which(interaction, on_offer)
                return
            form = on_offer[0]
        else:
            form = forms.find(every, form_id)
            if form is None:
                await interaction.response.send_message(
                    "That application is no longer offered.", ephemeral=True
                )
                return

        refusal = self._refusal(guild, user, form)
        if refusal:
            await interaction.response.send_message(
                refusal, ephemeral=True, allowed_mentions=QUIET
            )
            return
        await interaction.response.send_modal(
            AnswerModal(self, Draft(form, self._questions(form)))
        )

    async def submit(self, interaction: discord.Interaction, draft: Draft) -> None:
        guild = interaction.guild
        user = interaction.user
        if guild is None or not isinstance(user, discord.Member):
            await interaction.response.send_message("Use this in a server.", ephemeral=True)
            return
        # The form as it stands now, not as it stood when the first page
        # opened. It may have been closed, changed or deleted since, and the
        # copy the draft carries would not know.
        form = forms.find(self.forms_for(guild.id, open_only=False), draft.form["id"])
        if form is None:
            await interaction.response.send_message(
                "That application is no longer offered.", ephemeral=True
            )
            return

        # Checked again: minutes may have passed across the pages, and a
        # second copy of the form may have gone in from another device.
        refusal = self._refusal(guild, user, form)
        if refusal:
            await interaction.response.send_message(
                refusal, ephemeral=True, allowed_mentions=QUIET
            )
            return
        channel = self._review_channel(guild, form)
        if channel is None:  # _refusal covers this; kept for the type checker
            return

        # Written down before the first await. The check above and this are
        # then a single step, so two copies sent at the same moment cannot
        # both be told there is nothing waiting.
        row = self.store.create_application(
            guild_id=guild.id,
            form_id=form["id"],
            form_label=form["label"],
            applicant_id=user.id,
            answers=draft.answers,
        )
        try:
            await interaction.response.defer(ephemeral=True, thinking=True)
            message = await self._post_for_review(guild, channel, row, form, user)
        except Exception as exc:  # noqa: BLE001 - whatever it was, undo the row
            # Nobody can review what was never posted, so do not leave it
            # pending and counting against the person's limit.
            self.store.decide_application(
                row["id"], status="withdrawn", decided_by=None, reason="could not be posted"
            )
            if isinstance(exc, discord.HTTPException):
                log.warning("could not post application %s: %s", row["id"], exc)
            else:
                log.exception("could not post application %s", row["id"])
            await self._followup(
                interaction,
                "Your application could not be delivered. Let a member of staff "
                "know: the bot may be missing permission in the review channel.",
            )
            return

        self.store.set_application_message(row["id"], channel.id, message.id)
        if self.cfg.get("applications.discussion_thread"):
            try:
                await message.create_thread(
                    name=clip(f"{form['label']} - {user.display_name}", 100)
                )
            except discord.HTTPException:
                pass

        self.audit.write(
            "application.submit",
            guild_id=guild.id,
            number=row["number"],
            form_id=form["id"],
            applicant_id=user.id,
        )
        note = f"Your **{form['label']}** application has been sent."
        if self.cfg.get("applications.dm_applicant"):
            note += " You will get a DM from me when it has been looked at."
        await self._followup(interaction, note)

    async def _post_for_review(
        self,
        guild: discord.Guild,
        channel: discord.TextChannel,
        row: dict[str, Any],
        form: dict[str, Any],
        user: discord.Member,
    ) -> discord.Message:
        """Put a new application in front of the reviewers."""
        embed, overflow = self._review_embed(row, form, user)

        reviewers = sorted(
            role_ids(self._cfg_for(guild.id).get("applications.reviewer_role_ids"))
        )
        content = None
        if self.cfg.get("applications.ping_reviewers") and reviewers:
            content = " ".join(f"<@&{role_id}>" for role_id in reviewers)

        kwargs: dict[str, Any] = {
            "content": content,
            "embed": embed,
            "view": ReviewView(self),
            "allowed_mentions": discord.AllowedMentions(
                everyone=False, users=False, roles=True
            ),
        }
        if overflow:
            kwargs["file"] = discord.File(
                io.BytesIO(overflow.encode("utf-8")),
                filename=f"application-{int(row['number']):04d}.txt",
            )
        return await channel.send(**kwargs)

    def _review_embed(
        self, row: dict[str, Any], form: dict[str, Any], applicant: discord.Member | None
    ) -> tuple[discord.Embed, str]:
        """The embed for the review channel, and the full text if it overflowed.

        An embed tops out at 6000 characters, and fifteen long answers can go
        well past that. Whatever does not fit is cut in the embed and the
        whole application is returned as text to attach instead -- it is
        never silently lost.
        """
        embed = discord.Embed(
            title=clip(f"{row['form_label']} - application #{row['number']}", 256),
            description=f"From <@{row['applicant_id']}>",
            colour=self._colour(form),
            timestamp=dt.datetime.now(dt.timezone.utc),
        )
        if applicant is not None:
            embed.set_author(
                name=clip(str(applicant), 256), icon_url=applicant.display_avatar.url
            )
            embed.add_field(
                name="Account made",
                value=discord.utils.format_dt(applicant.created_at, style="R"),
            )
            if applicant.joined_at is not None:
                embed.add_field(
                    name="Joined here",
                    value=discord.utils.format_dt(applicant.joined_at, style="R"),
                )
        embed.set_footer(text=f"User id {row['applicant_id']}")

        used = len(embed.title or "") + len(embed.description or "") + 200
        cut = False
        answers = row.get("answers") or []
        for index, answer in enumerate(answers):
            name = clip(answer["label"], 256)
            room = EMBED_BUDGET - used - len(name)
            # 25 fields is Discord's cap; leave one for the decision later.
            if room < 60 or len(embed.fields) >= 23:
                embed.add_field(
                    name="More answers",
                    value=f"{len(answers) - index} more in the attached file.",
                    inline=False,
                )
                cut = True
                break
            value = answer["value"] or "(left blank)"
            shown = clip(value, min(1024, room))
            if shown != value:
                cut = True
            embed.add_field(name=name, value=shown, inline=False)
            used += len(name) + len(shown)

        overflow = ""
        if cut:
            lines = [
                f"{row['form_label']} - application #{row['number']}",
                f"from: {applicant or row['applicant_id']} ({row['applicant_id']})",
                "-" * 60,
            ]
            for answer in answers:
                lines.append(f"Q: {answer['label']}")
                lines.append(f"A: {answer['value'] or '(left blank)'}")
                lines.append("")
            overflow = "\n".join(lines)
        return embed, overflow

    # ---- deciding ----

    async def review(self, interaction: discord.Interaction, *, accept: bool) -> None:
        """A press of Accept or Deny in the review channel."""
        user = interaction.user
        if not isinstance(user, discord.Member) or not self._is_reviewer(user):
            await interaction.response.send_message(
                "You are not able to decide applications.", ephemeral=True
            )
            return
        message = interaction.message
        row = self.store.application_by_message(message.id) if message else None
        if row is None:
            await interaction.response.send_message(
                "I have no record of this application.", ephemeral=True
            )
            return
        if row["status"] != "pending":
            await interaction.response.send_message(
                f"This one was already {row['status']}.", ephemeral=True
            )
            return
        if row["applicant_id"] == user.id and not user.guild_permissions.manage_guild:
            await interaction.response.send_message(
                "You cannot decide your own application.", ephemeral=True
            )
            return

        if accept:
            await self.finish_review(interaction, row["id"], accept=True, reason="")
            return
        await interaction.response.send_modal(
            DenyReasonModal(
                self,
                row["id"],
                required=bool(self.cfg.get("applications.deny_reason_required")),
            )
        )

    async def finish_review(
        self,
        interaction: discord.Interaction,
        application_id: int,
        *,
        accept: bool,
        reason: str,
    ) -> None:
        guild = interaction.guild
        user = interaction.user
        if guild is None:
            return
        # Acknowledge without changing anything: decide() edits the message.
        await interaction.response.defer()
        row, notes = await self.decide(
            guild,
            application_id,
            accept=accept,
            decided_id=user.id,
            decided_label=user.mention,
            reason=reason,
        )
        if row is None:
            await interaction.followup.send(" ".join(notes), ephemeral=True)
            return
        summary = f"Application #{row['number']} {'accepted' if accept else 'denied'}."
        if notes:
            summary += "\n" + "\n".join(f"- {note}" for note in notes)
        await interaction.followup.send(summary, ephemeral=True, allowed_mentions=QUIET)

    async def decide(
        self,
        guild: discord.Guild,
        application_id: int,
        *,
        accept: bool,
        decided_id: int | None,
        decided_label: str,
        reason: str = "",
    ) -> tuple[dict[str, Any] | None, list[str]]:
        """Settle an application. Returns it, plus anything worth telling
        whoever decided -- a role that could not be given, a DM that bounced.

        The row is None when there was nothing to settle, and the notes then
        say why. This is the one place a decision is made, for Discord and
        for the control panel alike.
        """
        existing = self.store.application(application_id)
        if existing is None or int(existing["guild_id"]) != guild.id:
            return None, ["There is no such application in this server."]

        reason = clip((reason or "").strip(), 500)
        row = self.store.decide_application(
            application_id,
            status="accepted" if accept else "denied",
            decided_by=decided_id,
            reason=reason or None,
        )
        if row is None:
            return None, [f"That application was already {existing['status']}."]

        form = forms.find(self.forms_for(guild.id, open_only=False), row["form_id"])
        notes: list[str] = []
        member = await find_member(guild, row["applicant_id"])
        granted: list[discord.Role] = []
        if accept:
            if form is None:
                notes.append("The form no longer exists, so no roles were changed.")
            else:
                granted, role_notes = await self._change_roles(
                    guild, member, form, row, decided_label
                )
                notes.extend(role_notes)

        await self._mark_message(guild, row, accept, decided_label, reason)

        if self.cfg.get("applications.dm_applicant"):
            if not await self._tell_applicant(guild, member, row, form, accept, reason):
                notes.append("They could not be told by DM (DMs closed, or they left).")

        self.audit.write(
            "application.accept" if accept else "application.deny",
            guild_id=guild.id,
            number=row["number"],
            form_id=row["form_id"],
            applicant_id=row["applicant_id"],
            by=decided_id or decided_label,
            reason=reason or None,
            roles=[role.name for role in granted] or None,
            risky=sorted({p for role in granted for p in risky_permissions(role)}) or None,
        )
        return row, notes

    async def _change_roles(
        self,
        guild: discord.Guild,
        member: discord.Member | None,
        form: dict[str, Any],
        row: dict[str, Any],
        decided_label: str,
    ) -> tuple[list[discord.Role], list[str]]:
        give_ids = role_ids(form.get("accept_role_ids"))
        take_ids = role_ids(form.get("remove_role_ids"))
        if not give_ids and not take_ids:
            return [], []
        if member is None:
            return [], ["They are no longer in the server, so no roles were changed."]
        me = guild.me
        if me is None or not me.guild_permissions.manage_roles:
            return [], ["I do not have Manage Roles here, so no roles were changed."]

        notes: list[str] = []

        def usable(wanted: set[int]) -> list[discord.Role]:
            out = []
            for role_id in sorted(wanted):
                role = guild.get_role(role_id)
                if role is None:
                    notes.append("A role named in this form no longer exists.")
                elif role.is_default() or role.managed:
                    notes.append(f"'{role.name}' cannot be handed out by a bot.")
                elif role.position >= me.top_role.position:
                    # Discord enforces this too, but its refusal is opaque.
                    notes.append(
                        f"'{role.name}' sits at or above my own role, so I "
                        "cannot touch it. Drag my role above it in Server Settings."
                    )
                else:
                    out.append(role)
            return out

        give = [role for role in usable(give_ids) if role not in member.roles]
        take = [role for role in usable(take_ids) if role in member.roles]
        why = f"application #{row['number']} accepted"
        given: list[discord.Role] = []
        try:
            if give:
                await member.add_roles(*give, reason=why)
                given = give
            if take:
                await member.remove_roles(*take, reason=why)
        except discord.HTTPException as exc:
            notes.append(f"Discord refused a role change: {exc}")
        return given, notes

    async def _mark_message(
        self,
        guild: discord.Guild,
        row: dict[str, Any],
        accept: bool,
        decided_label: str,
        reason: str,
    ) -> None:
        """Stamp the decision on the review message and take its buttons off."""
        channel_id, message_id = row.get("review_channel_id"), row.get("review_message_id")
        if not channel_id or not message_id:
            return
        channel = guild.get_channel_or_thread(int(channel_id))
        if channel is None or not hasattr(channel, "fetch_message"):
            return
        try:
            message = await channel.fetch_message(int(message_id))
            if message.embeds:
                embed = message.embeds[0].copy()
            else:
                embed = discord.Embed(
                    title=clip(f"{row['form_label']} - application #{row['number']}", 256)
                )
            embed.colour = discord.Colour.green() if accept else discord.Colour.red()
            verdict = f"{'Accepted' if accept else 'Denied'} by {decided_label}"
            if reason:
                verdict += f"\n{reason}"
            if len(embed.fields) < 25:
                embed.add_field(name="Decision", value=clip(verdict, 1024), inline=False)
            await message.edit(embed=embed, view=None, allowed_mentions=QUIET)
        except discord.HTTPException:
            pass

    async def _tell_applicant(
        self,
        guild: discord.Guild,
        member: discord.Member | None,
        row: dict[str, Any],
        form: dict[str, Any] | None,
        accept: bool,
        reason: str,
    ) -> bool:
        target: Any = member
        if target is None:
            try:
                target = await self.bot.fetch_user(int(row["applicant_id"]))
            except discord.HTTPException:
                return False
        template = (form or {}).get("accept_message" if accept else "deny_message") or (
            DEFAULT_ACCEPT if accept else DEFAULT_DENY
        )
        text = forms.render(
            template,
            user=target.mention,
            server=guild.name,
            form=row.get("form_label") or "",
            reason=reason,
            number=row["number"],
        )
        embed = discord.Embed(
            title="Application accepted" if accept else "Application denied",
            description=clip(text, 4000),
            colour=discord.Colour.green() if accept else discord.Colour.red(),
        )
        # Only when the template did not already place the reason itself.
        if reason and "{reason}" not in template:
            embed.add_field(name="Reason", value=clip(reason, 1024), inline=False)
        try:
            await target.send(embed=embed)
        except discord.HTTPException:
            return False
        return True

    # ---- commands ----

    @app_commands.command(name="apply", description="Send an application.")
    @app_commands.guild_only()
    async def apply(self, interaction: discord.Interaction) -> None:
        await self.start(interaction, None)

    group = app_commands.Group(
        name="application",
        description="Application system",
        guild_only=True,
    )

    @group.command(name="panel", description="Post the application panel in this channel.")
    @app_commands.default_permissions(manage_guild=True)
    async def application_panel(self, interaction: discord.Interaction) -> None:
        user = interaction.user
        if not isinstance(user, discord.Member) or not self._is_reviewer(user):
            await interaction.response.send_message("Staff only.", ephemeral=True)
            return
        await interaction.response.defer(ephemeral=True)
        try:
            await self.post_panel(interaction.channel)
        except ValueError:
            await interaction.followup.send(
                "There are no open application forms yet. Make one in the "
                "control panel, under Applications.",
                ephemeral=True,
            )
            return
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

    @group.command(name="status", description="See how your own applications are doing.")
    async def application_status(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None:
            await interaction.response.send_message("Use this in a server.", ephemeral=True)
            return
        mine = [
            row
            for row in self.store.list_applications(guild.id, limit=200)
            if row["applicant_id"] == interaction.user.id
        ][:10]
        if not mine:
            await interaction.response.send_message(
                "You have not sent any applications here.", ephemeral=True
            )
            return
        lines = [
            f"**{row['form_label']}** #{row['number']} - {row['status']} "
            f"(sent <t:{int(row['created_at'])}:R>)"
            for row in mine
        ]
        await interaction.response.send_message("\n".join(lines), ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Applications(bot))
