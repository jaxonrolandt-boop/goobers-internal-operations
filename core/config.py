"""Configuration loading and saving.

The config file holds no plaintext secrets. The two passwords (panel login
and wipe confirmation) are stored only as scrypt hashes, and the bot token
lives in .env, not here.

Two kinds of setting
--------------------
This bot runs in more than one server from a single token, so settings split
in two:

* **Global** -- the credentials and the behavioural knobs. One wipe password,
  one confirm phrase, one vote threshold, one panel port. Shared by every
  server, because duplicating a password per server only multiplies the ways
  to get it wrong.

* **Per-server** -- every channel id, every role id, and the three wipe
  safety gates (``enabled`` / ``armed`` / ``dry_run``). These live under
  ``guilds.<guild_id>``. Channel and role ids obviously cannot be shared
  between servers. The gates are per-server for a blunter reason: a single
  global ``armed`` flag would mean arming a scratch server also armed the
  real one, and the whole point of a second server is to rehearse without
  that risk.

Per-server settings deliberately do **not** fall back to a global value. A
server with no entry yet gets ``GUILD_DEFAULTS``: wipe disabled, dry-run on,
no roles, no channels. A newly added server is therefore inert until someone
configures it on purpose, rather than silently inheriting permission to
delete things.
"""
from __future__ import annotations

import copy
import json
import os
import threading
from pathlib import Path
from typing import Any

# Distinguishes "set to None" from "absent", which plain .get() cannot.
_MISSING = object()

DEFAULTS: dict[str, Any] = {
    # The server the panel selects on load, and the one manage.py edits. Not
    # a limit on where the bot works: every key under "guilds" is synced and
    # served. Set automatically to the first server configured.
    "guild_id": None,
    # Discord user ids allowed to use owner-only commands. Deliberately NOT
    # "anyone with Administrator" -- admin lists grow and accounts get taken
    # over. An empty list falls back to the guild owner only.
    "owner_ids": [],
    # Per-server settings, keyed by guild id as a string. See GUILD_DEFAULTS.
    "guilds": {},
    "wipe": {
        # "purge"    -> delete messages, keep the channel and its id.
        #               Correct but slow: Discord only bulk-deletes messages
        #               under 14 days old, the rest go one at a time.
        # "recreate" -> clone each channel and delete the original. Instant
        #               and complete, but the channel id changes, which
        #               breaks webhooks and anything keyed to that id.
        "mode": "purge",
        # Off by default: the panel is the only trigger. See core/wipe.py.
        "allow_discord_trigger": False,
        # Dump messages to data/archives/ before deleting them. Strongly
        # recommended -- Discord has no undo.
        "archive_before_wipe": True,
        # Operator must type this exact string to confirm. Not a secret, a
        # speed bump against muscle memory.
        "confirm_phrase": "",
        "password_hash": "",
        "request_ttl_minutes": 15,
        "vote_minutes": 10,
        "vote_threshold_percent": 50,
    },
    "tickets": {
        "enabled": True,
        "use_threads": False,
        "name_template": "ticket-{number:04d}",
        "transcript_on_close": True,
        "max_open_per_user": 1,
        "display_name": "Support",
        "greeting": "Thanks for opening a ticket. Staff will be with you shortly.",
        # Colour of the ticket embeds, as "#rrggbb".
        "embed_colour": "#5b7cfa",
        # Ask what the ticket is about before opening it. A ticket type with
        # its own questions always asks those instead.
        "ask_subject": True,
        "subject_label": "What do you need help with?",
        # A Claim button, so two members of staff do not answer the same
        # ticket and the person who took it is on record.
        "claim_enabled": True,
        "ping_staff_on_open": True,
        "opener_can_close": True,
        # Ask "are you sure" before closing.
        "close_confirm": True,
        "close_reason_required": False,
        # "delete"  -> the channel is removed once the transcript is saved.
        # "archive" -> it is locked and moved to the closed category instead,
        #              where staff can reopen or delete it.
        "close_action": "delete",
        # How long the "closing" notice stays up before the channel goes.
        "close_delay_seconds": 5,
        "dm_on_close": True,
        "dm_transcript": False,
        # Close a ticket nobody has written in for this many hours. 0 is off.
        "auto_close_hours": 0,
        "panel_button_label": "Open a ticket",
        "panel_button_emoji": "🎟",
    },
    "applications": {
        "enabled": True,
        "display_name": "Applications",
        "embed_colour": "#3fb27f",
        # Tell the applicant by DM when they are accepted or denied.
        "dm_applicant": True,
        # How many undecided applications one person may have at a time.
        "max_pending_per_user": 1,
        "deny_reason_required": False,
        "ping_reviewers": True,
        # Open a thread under each application for reviewers to talk it over.
        "discussion_thread": False,
        # Refuse accounts younger than this, or newer to the server than
        # this. 0 turns the check off.
        "min_account_age_days": 0,
        "min_member_days": 0,
    },
    "staff": {
        # The /staff commands and the weekly report. The roster in the panel
        # is only ever a reading of the tickets and applications, so it has
        # no switch of its own.
        "enabled": True,
        # Tell a member by DM when they are given a strike, promoted or moved
        # down. A note is private to whoever keeps the record and is never
        # sent.
        "dm_on_record": True,
        # Strikes that still count before somebody is flagged. 0 never flags.
        "strike_limit": 3,
        # A strike stops counting after this many days. 0 means never.
        "strike_expiry_days": 0,
        # No ticket or application handled for this many days marks somebody
        # as quiet. 0 marks nobody.
        "inactive_days": 14,
        # A summary of the week, posted to the server's report channel. By
        # this PC's own clock, because that is the clock its owner reads.
        "report_enabled": True,
        "report_day": "sunday",
        "report_hour": 18,
    },
    # Anti-raid, anti-nuke and the down alert. The switches that turn the
    # first two on are per server; these are the numbers they go by.
    "security": {
        # This many members joining within raid_window_seconds is a raid.
        "raid_joins": 10,
        "raid_window_seconds": 60,
        # A lockdown lifts itself after this long. 0 waits for somebody to
        # end it.
        "lockdown_minutes": 60,
        # Pause the server's invites for the lockdown, so nobody else gets in
        # while it lasts. Discord allows 24 hours at most.
        "lockdown_pause_invites": True,
        # One person doing this much within nuke_window_seconds has their
        # roles taken away. 0 turns that one check off.
        "nuke_window_seconds": 60,
        "nuke_channel_deletes": 3,
        "nuke_role_deletes": 3,
        "nuke_bans": 5,
        "nuke_channel_creates": 8,
        # What staff gone rogue do besides: mute people, strip other staff of
        # their roles, make webhooks to spam with, rename everything, delete
        # the emojis. See core/guard.py for what counts.
        "nuke_timeouts": 5,
        "nuke_role_removals": 8,
        "nuke_webhook_creates": 3,
        "nuke_renames": 6,
        "nuke_emoji_deletes": 5,
        # Somebody the anti-nuke stops is timed out for this long as well as
        # losing their roles. 0 only takes the roles. Discord allows 28 days.
        "nuke_timeout_minutes": 1440,
        # Halve every limit above between these hours, by this PC's clock:
        # the hours nobody in charge is awake to notice. From 22 to 7 runs
        # through midnight; the same hour for both means all day.
        "strict_hours": False,
        "strict_from_hour": 0,
        "strict_to_hour": 8,
        # DM the server owner and the bot's owners whenever the anti-nuke
        # acts, so they hear even if the alert channel itself is deleted.
        "dm_owner_on_nuke": True,
        # Undo, and stop whoever did it, when anybody but the people in
        # charge gives a role Administrator, gives @everyone a dangerous
        # power, or gives somebody a role with Administrator.
        "guard_admin_grants": True,
        # Kick a bot added by anybody but the people in charge. Off to start
        # with: staff adding a music bot is ordinary. A bot that nukes is
        # still kicked by the limits above once it starts.
        "guard_bot_adds": False,
        # Said in the alert channel by the tray on the bot's PC, which keeps
        # running when the bot does not. Nothing is said about an outage
        # shorter than down_alert_minutes: an update or a restart.
        "down_alerts": True,
        "down_alert_minutes": 3,
    },
    # What the server log channel is told about.
    "logs": {
        "members": True,
        "moderation": True,
        "roles": True,
        "nicknames": True,
        "server": True,
        "messages": True,
        "voice": False,
    },
    # A copy of each server's roles, channels and permissions, taken once a
    # day and kept under data/layouts, so a wrecked server can be rebuilt.
    # Not in the panel: this is edited here, by hand.
    "snapshots": {
        "enabled": True,
        "keep": 14,
    },
    # Nightly copies of config.json and the database, kept under
    # data/backups. Not in the panel: this is edited here, by hand.
    "backups": {
        "enabled": True,
        "keep_days": 14,
    },
    "panel": {
        # Loopback only. core/panel refuses to serve on anything else unless
        # you explicitly override it, because this panel can wipe a server.
        "host": "127.0.0.1",
        "port": 8787,
        "password_hash": "",
        "session_ttl_minutes": 30,
        # Extra Host names to answer to, for when a reverse proxy in front of
        # the panel passes its own public name through. Loopback is always
        # allowed; this is in addition to it.
        "extra_hosts": [],
        # Tabs that only work in the owner window on the bot's own PC, and
        # are refused to every web sign-in, owners included. Changed from
        # that window and nowhere else, which is why it is not a setting the
        # panel's own Settings tab can store.
        "window_only_areas": [],
        # Require a Discord sign-in before the password is even looked at.
        # Two gates: an account you hold and a secret you know, so a stolen
        # password on its own opens nothing. Off by default, or a fresh
        # install would be locked out of its own panel before OAuth exists.
        "require_discord": False,
        # Discord user ids allowed to sign in, as strings. Strings because a
        # 19-digit snowflake is larger than a JS Number holds exactly, and an
        # id that silently loses its last digits is worse than no id.
        # Only consulted when require_discord is on.
        "discord_user_ids": [],
        # Where Discord sends the browser back. Must match a redirect URI
        # registered on the application in Discord's developer portal,
        # exactly. Blank means derive it from the request, which works but is
        # harder to reason about -- prefer setting it.
        "oauth_redirect_uri": "",
    },
}


# What a server looks like before anyone has configured it: nothing wired up,
# and the wipe both disabled and in dry-run. Adding the bot to a server must
# never be enough to let anything be deleted there.
GUILD_DEFAULTS: dict[str, Any] = {
    # Free-text name for the panel's server switcher. Cosmetic; the bot shows
    # Discord's own name for the server when it can see it.
    "label": "",
    # Optional private channel that receives security notices.
    "log_channel_id": None,
    "wipe": {
        # Three independent switches have to all be true before anything is
        # deleted for real: enabled, armed, and dry_run off.
        "enabled": False,
        "armed": False,
        "dry_run": True,
        "exclude_channel_ids": [],
        # Roles allowed to run /purge, which only opens a request for the
        # owner to approve in the panel. Holding one of these grants no
        # ability to wipe anything on its own.
        "request_role_ids": [],
        # Empty means no vote: /purge goes straight to the panel.
        "vote_role_ids": [],
    },
    "tickets": {
        "category_id": None,
        "staff_role_ids": [],
        # Channel where the "open a ticket" button is posted.
        "open_channel_id": None,
        # Where closed-ticket summaries and transcripts go. Empty falls back
        # to the log channel.
        "transcript_channel_id": None,
        # Where an archived ticket is moved, when tickets.close_action is
        # "archive".
        "closed_category_id": None,
        # Roles pinged when a ticket opens. Empty pings the staff roles.
        "ping_role_ids": [],
        # Roles that may not open tickets at all.
        "blocked_role_ids": [],
        # The message the button sits under. Per server, because two servers
        # rarely want the same wording.
        "panel_title": "",
        "panel_description": "Press a button below to open a private ticket with staff.",
        "panel_footer": "",
        # Ticket types: see core/forms.py for the shape. Empty means the one
        # built-in "Open a ticket" button.
        "types": [],
    },
    "applications": {
        # Where a submitted application is posted for review.
        "review_channel_id": None,
        # Roles that may accept or deny. Manage Server always can.
        "reviewer_role_ids": [],
        "panel_title": "",
        "panel_description": "Choose a form below to apply.",
        # Application forms: see core/forms.py for the shape.
        "forms": [],
    },
    "staff": {
        # Roles whose members are on the staff roster. Empty means everyone
        # who handles tickets or reviews applications.
        "role_ids": [],
        # Roles that may give strikes, promote and write notes from Discord.
        # Manage Server always can.
        "manager_role_ids": [],
        # Where the weekly report is posted. Empty posts none.
        "report_channel_id": None,
        # Where strikes and promotions are announced. Empty announces nothing.
        "log_channel_id": None,
    },
    "security": {
        # Both off until switched on: each one changes the server by itself.
        "raid_enabled": False,
        "nuke_enabled": False,
        # Where raids, nukes and the bot going down are announced. Empty
        # falls back to the log channel.
        "alert_channel_id": None,
        # Pinged on an alert. Empty pings the server owner.
        "alert_role_ids": [],
        # Pinged when the bot goes down. Empty pings the alert roles above,
        # or the server owner when there are none of those either.
        "down_alert_role_ids": [],
        # Never acted on by the anti-nuke: other moderation bots, and anybody
        # trusted completely. The server owner never is, whatever this says.
        # These people, the owner and owner_ids are also the only ones who
        # may give back what the anti-nuke took, or quarantine somebody.
        "trusted_user_ids": [],
    },
    "logs": {
        # Where the server log goes. Empty logs nothing.
        "channel_id": None,
    },
}


# Paths that resolve under guilds.<id> instead of at the top level. Every one
# is either an id (which cannot be shared between servers) or a wipe gate
# (which must not be).
GUILD_SCOPED_PATHS = frozenset(
    {
        "label",
        "log_channel_id",
        "wipe.enabled",
        "wipe.armed",
        "wipe.dry_run",
        "wipe.exclude_channel_ids",
        "wipe.request_role_ids",
        "wipe.vote_role_ids",
        "tickets.category_id",
        "tickets.open_channel_id",
        "tickets.staff_role_ids",
        "tickets.transcript_channel_id",
        "tickets.closed_category_id",
        "tickets.ping_role_ids",
        "tickets.blocked_role_ids",
        "tickets.panel_title",
        "tickets.panel_description",
        "tickets.panel_footer",
        "tickets.types",
        "applications.review_channel_id",
        "applications.reviewer_role_ids",
        "applications.panel_title",
        "applications.panel_description",
        "applications.forms",
        "staff.role_ids",
        "staff.manager_role_ids",
        "staff.report_channel_id",
        "staff.log_channel_id",
        "security.raid_enabled",
        "security.nuke_enabled",
        "security.alert_channel_id",
        "security.alert_role_ids",
        "security.down_alert_role_ids",
        "security.trusted_user_ids",
        "logs.channel_id",
    }
)

# Lists of dictionaries rather than single values. They are validated as a
# whole by core/forms.py and saved through their own panel endpoints, never
# through the generic "set this path" one, which would store whatever shape
# it was handed.
STRUCTURED_PATHS = frozenset({"tickets.types", "applications.forms"})


def _leaves(tree: dict[str, Any], prefix: str = "") -> dict[str, Any]:
    """{"wipe": {"mode": "purge"}} -> {"wipe.mode": "purge"}."""
    out: dict[str, Any] = {}
    for key, value in tree.items():
        if isinstance(value, dict):
            out.update(_leaves(value, f"{prefix}{key}."))
        else:
            out[f"{prefix}{key}"] = value
    return out


# Everything the panel's generic "set this path" endpoint may write, with the
# default each one starts from. A path that is not in here is refused there,
# so that endpoint cannot be used to reach round a more careful one:
#   - "guilds.<id>.anything" would write a server's settings, or its list of
#     forms, past every check the proper route makes
#   - "panel.anything" is who may sign in and what each account may see
#   - "wipe.armed" belongs to the arm and disarm endpoints, which ask for the
#     panel password first
#   - the password hashes are set by endpoints that hash what they are given
_NOT_PLAIN_SETTINGS = STRUCTURED_PATHS | {"wipe.armed", "wipe.password_hash"}
PANEL_SETTINGS: dict[str, Any] = {
    path: default
    for path, default in {
        "owner_ids": DEFAULTS["owner_ids"],
        **_leaves(
            {
                key: DEFAULTS[key]
                for key in ("wipe", "tickets", "applications", "staff", "security", "logs")
            }
        ),
        **_leaves(GUILD_DEFAULTS),
    }.items()
    if path not in _NOT_PLAIN_SETTINGS
}

# Settings with a fixed set of answers.
SETTING_CHOICES: dict[str, tuple[str, ...]] = {
    "wipe.mode": ("purge", "recreate"),
    "tickets.close_action": ("delete", "archive"),
    "staff.report_day": (
        "monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday",
    ),
}

_SETTING_TEXT_LIMIT = 4000
_SETTING_LIST_LIMIT = 500
_SETTING_NUMBER_LIMIT = 1_000_000_000


def _is_id(value: Any) -> bool:
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        return False
    text = str(value)
    return text.isascii() and text.isdigit() and len(text) <= 22


def setting_problem(path: str, value: Any) -> str | None:
    """Why the panel may not store this value at this path, or None if it may.

    The kind of value is taken from the setting's default. Without the check
    a number box could be saved holding a sentence, and the part of the bot
    that reads it would find out at the worst possible moment.
    """
    if path not in PANEL_SETTINGS:
        return "is not a setting the panel can change"
    default = PANEL_SETTINGS[path]
    if isinstance(default, bool):
        return None if isinstance(value, bool) else "must be on or off"
    if isinstance(default, (int, float)):
        # The comparison is false for NaN and for either infinity, so one
        # test covers "not a number at all" and "not a usable one".
        fits = (
            isinstance(value, (int, float))
            and not isinstance(value, bool)
            and abs(value) <= _SETTING_NUMBER_LIMIT
        )
        return None if fits else "must be a number"
    if isinstance(default, str):
        if not isinstance(value, str):
            return "must be text"
        if len(value) > _SETTING_TEXT_LIMIT:
            return f"is longer than {_SETTING_TEXT_LIMIT} characters"
        choices = SETTING_CHOICES.get(path)
        if choices and value not in choices:
            return "must be one of: " + ", ".join(choices)
        return None
    if isinstance(default, list):
        fits = (
            isinstance(value, list)
            and len(value) <= _SETTING_LIST_LIMIT
            and all(_is_id(item) for item in value)
        )
        return None if fits else "must be a list of ids"
    # What is left starts out as None: one channel or category id.
    if value is None or value == "" or _is_id(value):
        return None
    return "must be an id, or empty"


# Discord snowflake ids are 19 digits, which is past JavaScript's safe integer
# range (2**53, 16 digits). A browser loses precision on one the moment
# JSON.parse touches it, so a round trip through the web panel would silently
# corrupt an id: 1234567890123456789 comes back as ...800. Storing ids as
# strings removes the hazard completely, and every read site in this project
# already coerces with int().
#
# These hold bare paths. A guild-scoped write arrives as
# "guilds.123.log_channel_id", and _strip_guild_prefix maps it back before the
# membership test, so one entry covers both spellings.
ID_PATHS = frozenset(
    {
        "guild_id",
        "log_channel_id",
        "tickets.category_id",
        "tickets.open_channel_id",
        "tickets.transcript_channel_id",
        "tickets.closed_category_id",
        "applications.review_channel_id",
        "staff.report_channel_id",
        "staff.log_channel_id",
        "security.alert_channel_id",
        "logs.channel_id",
    }
)
ID_LIST_PATHS = frozenset(
    {
        "owner_ids",
        "wipe.exclude_channel_ids",
        "wipe.request_role_ids",
        "wipe.vote_role_ids",
        "tickets.staff_role_ids",
        "tickets.ping_role_ids",
        "tickets.blocked_role_ids",
        "applications.reviewer_role_ids",
        "staff.role_ids",
        "staff.manager_role_ids",
        "security.alert_role_ids",
        "security.down_alert_role_ids",
        "security.trusted_user_ids",
    }
)

_GUILD_PREFIX = "guilds."


def _strip_guild_prefix(dotted: str) -> str:
    """"guilds.123.wipe.armed" -> "wipe.armed". Anything else is unchanged."""
    if not dotted.startswith(_GUILD_PREFIX):
        return dotted
    _, sep, tail = dotted[len(_GUILD_PREFIX) :].partition(".")
    return tail if sep and tail else dotted


def _as_id(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


def _as_id_list(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if item is not None and item != ""]


def _deep_merge(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for key, value in overlay.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def _default_for(dotted: str) -> Any:
    """The GUILD_DEFAULTS value for a per-server path."""
    node: Any = GUILD_DEFAULTS
    for part in dotted.split("."):
        if not isinstance(node, dict) or part not in node:
            return None
        node = node[part]
    return copy.deepcopy(node)


class GuildConfig:
    """One server's view of the config.

    Deliberately exposes the same get/set/save surface as Config, so anything
    that reads settings can be handed either one. That is what keeps
    core/wipe.py and core/notify.py free of per-server plumbing: they take a
    "cfg" and never need to know which kind they were given.

    Per-server paths resolve under guilds.<id>; everything else falls through
    to the shared config untouched.
    """

    def __init__(self, cfg: Config, guild_id: int | str) -> None:
        self._cfg = cfg
        self.guild_id = str(guild_id)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"<GuildConfig {self.guild_id}>"

    def scoped_path(self, dotted: str) -> str:
        """Where this path actually lives in the config file."""
        if dotted in GUILD_SCOPED_PATHS:
            return f"{_GUILD_PREFIX}{self.guild_id}.{dotted}"
        return dotted

    def get(self, dotted: str, default: Any = None) -> Any:
        if dotted in GUILD_SCOPED_PATHS:
            found = self._cfg.get(self.scoped_path(dotted), _MISSING)
            if found is _MISSING:
                # No fallback to a global value on purpose: an unconfigured
                # server is inert, not a copy of the configured one.
                fallback = _default_for(dotted)
                return fallback if fallback is not None else default
            return found
        return self._cfg.get(dotted, default)

    def set(self, dotted: str, value: Any) -> None:
        self._cfg.set(self.scoped_path(dotted), value)

    def save(self) -> None:
        self._cfg.save()

    def load(self) -> None:
        self._cfg.load()

    def is_owner(self, user_id: int, guild_owner_id: int | None = None) -> bool:
        return self._cfg.is_owner(user_id, guild_owner_id)


class Config:
    """A dict-backed config with dotted-path access and atomic saves."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self._lock = threading.Lock()
        # True when the last load moved pre-multi-server settings into a
        # guilds.<id> entry. Migration happens in memory, so without someone
        # calling save() the file on disk keeps its old shape and disagrees
        # with what is running. bot.py saves once at startup when this is set.
        self.migrated = False
        self.data: dict[str, Any] = copy.deepcopy(DEFAULTS)
        self.load()

    def load(self) -> None:
        self.migrated = False
        if not self.path.exists():
            self.data = copy.deepcopy(DEFAULTS)
            return
        with self.path.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            raise ValueError(f"{self.path} does not contain a JSON object")
        # Merging over DEFAULTS means a config written by an older version
        # picks up new keys instead of crashing on a missing one.
        self.data = _deep_merge(DEFAULTS, raw)
        # Moves single-server settings written before guilds existed.
        self._migrate_to_guilds()
        self._fill_guilds()
        # Migrates ids written as numbers by an older version, or by hand.
        self._normalize_ids()

    # ---- per-server access ----

    def for_guild(self, guild_id: int | str) -> GuildConfig:
        return GuildConfig(self, guild_id)

    def guild_ids(self) -> list[str]:
        """Every configured server id, the primary one first."""
        guilds = self.data.get("guilds")
        ids = sorted(guilds) if isinstance(guilds, dict) else []
        primary = _as_id(self.get("guild_id"))
        if primary and primary in ids:
            ids.remove(primary)
            ids.insert(0, primary)
        elif primary:
            ids.insert(0, primary)
        return ids

    def ensure_guild(self, guild_id: int | str, label: str = "") -> GuildConfig:
        """Create this server's entry if it has none. Returns its view.

        A fresh entry is GUILD_DEFAULTS, so a server the bot was just added to
        starts with the wipe disabled and in dry-run.
        """
        gid = str(guild_id)
        guilds = self.data.setdefault("guilds", {})
        if not isinstance(guilds, dict):
            guilds = {}
            self.data["guilds"] = guilds
        entry = guilds.get(gid)
        if not isinstance(entry, dict):
            guilds[gid] = copy.deepcopy(GUILD_DEFAULTS)
        else:
            guilds[gid] = _deep_merge(GUILD_DEFAULTS, entry)
        if label and not guilds[gid].get("label"):
            guilds[gid]["label"] = label
        if not self.get("guild_id"):
            self._raw_set("guild_id", gid)
        return self.for_guild(gid)

    def forget_guild(self, guild_id: int | str) -> bool:
        """Drop a server's settings. Returns whether there was an entry."""
        gid = str(guild_id)
        guilds = self.data.get("guilds")
        if not isinstance(guilds, dict) or gid not in guilds:
            return False
        guilds.pop(gid, None)
        if _as_id(self.get("guild_id")) == gid:
            remaining = sorted(guilds)
            self._raw_set("guild_id", remaining[0] if remaining else None)
        return True

    def _migrate_to_guilds(self) -> None:
        """Move pre-multi-server settings under guilds.<guild_id>.

        Runs once: it deletes what it moves, so a later load finds nothing to
        do. Values already written under guilds.<id> win, so this can never
        overwrite a deliberate per-server setting with a stale global one.
        """
        legacy: dict[str, Any] = {}
        for path in GUILD_SCOPED_PATHS:
            found = self.get(path, _MISSING)
            if found is not _MISSING:
                legacy[path] = found
        if not legacy:
            return

        gid = _as_id(self.get("guild_id"))
        if gid:
            for path, value in legacy.items():
                scoped = f"{_GUILD_PREFIX}{gid}.{path}"
                if self.get(scoped, _MISSING) is _MISSING:
                    self._raw_set(scoped, value)
        for path in legacy:
            self._delete(path)
        self.migrated = True

    def _fill_guilds(self) -> None:
        """Give every server entry the full set of keys."""
        guilds = self.data.get("guilds")
        if not isinstance(guilds, dict):
            self.data["guilds"] = {}
            return
        for gid, entry in list(guilds.items()):
            guilds[gid] = _deep_merge(
                GUILD_DEFAULTS, entry if isinstance(entry, dict) else {}
            )

    def save(self) -> None:
        """Write atomically so a crash mid-save cannot truncate the config."""
        self._normalize_ids()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(self.path.suffix + ".tmp")
        with self._lock:
            with tmp.open("w", encoding="utf-8") as fh:
                json.dump(self.data, fh, indent=2, ensure_ascii=False)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self.path)

    def get(self, dotted: str, default: Any = None) -> Any:
        node: Any = self.data
        for part in dotted.split("."):
            if not isinstance(node, dict) or part not in node:
                return default
            node = node[part]
        return node

    def set(self, dotted: str, value: Any) -> None:
        bare = _strip_guild_prefix(dotted)
        if bare in ID_PATHS:
            value = _as_id(value)
        elif bare in ID_LIST_PATHS:
            value = _as_id_list(value)
        self._raw_set(dotted, value)

    def _normalize_ids(self) -> None:
        """Force every id field to a string, in place."""
        guilds = self.data.get("guilds")
        gids = sorted(guilds) if isinstance(guilds, dict) else []

        def paths(bare: frozenset[str]) -> list[str]:
            out = [p for p in bare if p not in GUILD_SCOPED_PATHS]
            for gid in gids:
                out.extend(
                    f"{_GUILD_PREFIX}{gid}.{p}" for p in bare if p in GUILD_SCOPED_PATHS
                )
            return out

        for path in paths(ID_PATHS):
            current = self.get(path, _MISSING)
            if current is _MISSING:
                continue
            normalized = _as_id(current)
            if current != normalized:
                self._raw_set(path, normalized)
        for path in paths(ID_LIST_PATHS):
            current = self.get(path, _MISSING)
            if current is _MISSING:
                continue
            normalized = _as_id_list(current)
            if current != normalized:
                self._raw_set(path, normalized)

    def _raw_set(self, dotted: str, value: Any) -> None:
        parts = dotted.split(".")
        node = self.data
        for part in parts[:-1]:
            nxt = node.get(part)
            if not isinstance(nxt, dict):
                nxt = {}
                node[part] = nxt
            node = nxt
        node[parts[-1]] = value

    def _delete(self, dotted: str) -> None:
        parts = dotted.split(".")
        node: Any = self.data
        for part in parts[:-1]:
            if not isinstance(node, dict) or part not in node:
                return
            node = node[part]
        if isinstance(node, dict):
            node.pop(parts[-1], None)

    def public_view(self) -> dict[str, Any]:
        """The config with every hash stripped, for sending to the panel UI."""
        clone = copy.deepcopy(self.data)

        def strip(node: Any) -> None:
            if isinstance(node, dict):
                for key in list(node):
                    if key.endswith("password_hash"):
                        node[key] = bool(node[key])  # True == "one is set"
                    else:
                        strip(node[key])
            elif isinstance(node, list):
                for item in node:
                    strip(item)

        strip(clone)
        return clone

    def is_owner(self, user_id: int, guild_owner_id: int | None = None) -> bool:
        owners = self.get("owner_ids") or []
        if owners:
            return int(user_id) in {int(o) for o in owners}
        # No explicit list configured: trust only the server owner.
        return guild_owner_id is not None and int(user_id) == int(guild_owner_id)
