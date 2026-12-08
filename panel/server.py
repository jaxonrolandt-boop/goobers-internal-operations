"""Local control panel, served on 127.0.0.1 only.

Security model, in order of importance:

1. It binds to loopback. Nothing outside this machine can reach it, and
   start() refuses a non-loopback bind unless PANEL_ALLOW_REMOTE=1 is set in
   the environment, which you should not do.
2. Bearer tokens, no cookies. The browser holds the session token in memory
   and sends it in an Authorization header. With no cookie there is no
   CSRF surface, so a malicious page in another tab cannot drive this panel.
3. The Host header is checked on every request. Without that, a hostile site
   could point a DNS name at 127.0.0.1 and talk to the panel from a browser
   (DNS rebinding).
4. Destructive endpoints re-ask for the password even inside a live session,
   and the wipe additionally needs the confirm phrase and the server name
   typed out by hand.
5. The sharpest tools are not in the web panel at all. They live under
   /api/console/ and answer only to the owner window, which the tray opens
   on this PC. See panel/owner.py and core/console.py.
"""
from __future__ import annotations

import asyncio
import os
import time
from pathlib import Path
from typing import Any
from urllib.parse import quote

import discord
from aiohttp import ClientSession, ClientTimeout, web

from core import forms
from core import staff as staff_book
from core import wipe as wipe_engine
from core import notify
from core.version import VERSION
from core.config import GUILD_SCOPED_PATHS, STRUCTURED_PATHS, setting_problem
from core.oauth import (
    FlightStore,
    OAuthError,
    authorize_url,
    exchange_code,
    fetch_user,
)
from core.security import AttemptLimiter, hash_secret, new_token, verify_secret
from panel.owner import OPEN_PATHS as CONSOLE_OPEN_PATHS
from panel.owner import PREFIX as CONSOLE_PREFIX
from panel.owner import OwnerConsole
from panel.branding import BrandingPanel
from panel.security import SecurityPanel

STATIC_DIR = Path(__file__).parent / "static"
_ALLOWED_HOSTS = {"localhost", "127.0.0.1", "[::1]", "::1"}

# One shared limiter key for panel logins rather than one per client address.
# An attacker can rotate addresses at will, so per-address lockout buys
# nothing. The cost is that anyone who can reach the panel can keep the real
# user locked out -- the right way round for a panel that can empty a server.
# Permissions that make a role worth looking at twice before handing it out.
# Not a complete list of what Discord offers -- these are the ones that let
# the holder take the server, or make a mess that cannot be swept up.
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


def _risky(perms: discord.Permissions) -> list[str]:
    """Which of the permissions worth worrying about a role carries."""
    return [name for name in RISKY_PERMISSIONS if getattr(perms, name, False)]


# Every permission Discord has, grouped the way its own settings screen groups
# them, with the wording it uses. Written out rather than generated, for two
# reasons: discord.py exposes several aliases that share one bit
# (read_messages/view_channel, manage_roles/manage_permissions), which would
# show up as duplicate checkboxes, and a generated label like
# "use_embedded_activities" tells you less than "Use Activities".
#
# smoke_test.py checks this covers every bit exactly once, so a discord.py
# upgrade that adds a permission fails the suite rather than silently hiding
# it.
PERMISSION_GROUPS: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    (
        "Server",
        (
            ("administrator", "Administrator"),
            ("manage_guild", "Manage Server"),
            ("manage_roles", "Manage Roles"),
            ("manage_channels", "Manage Channels"),
            ("manage_webhooks", "Manage Webhooks"),
            ("manage_expressions", "Manage Expressions"),
            ("create_expressions", "Create Expressions"),
            ("manage_events", "Manage Events"),
            ("create_events", "Create Events"),
            ("view_audit_log", "View Audit Log"),
            ("view_channel", "View Channels"),
            ("view_guild_insights", "View Server Insights"),
            ("view_creator_monetization_analytics", "View Monetization Analytics"),
        ),
    ),
    (
        "Members",
        (
            ("create_instant_invite", "Create Invite"),
            ("change_nickname", "Change Nickname"),
            ("manage_nicknames", "Manage Nicknames"),
            ("kick_members", "Kick Members"),
            ("ban_members", "Ban Members"),
            ("moderate_members", "Timeout Members"),
        ),
    ),
    (
        "Text",
        (
            ("send_messages", "Send Messages"),
            ("send_messages_in_threads", "Send Messages in Threads"),
            ("create_public_threads", "Create Public Threads"),
            ("create_private_threads", "Create Private Threads"),
            ("manage_threads", "Manage Threads"),
            ("manage_messages", "Manage Messages"),
            ("pin_messages", "Pin Messages"),
            ("read_message_history", "Read Message History"),
            ("embed_links", "Embed Links"),
            ("attach_files", "Attach Files"),
            ("add_reactions", "Add Reactions"),
            ("use_external_emojis", "Use External Emoji"),
            ("use_external_stickers", "Use External Stickers"),
            ("mention_everyone", "Mention @everyone, @here and All Roles"),
            ("send_tts_messages", "Send Text-to-Speech Messages"),
            ("send_voice_messages", "Send Voice Messages"),
            ("send_polls", "Create Polls"),
            ("use_application_commands", "Use Application Commands"),
            ("use_external_apps", "Use External Apps"),
            ("bypass_slowmode", "Bypass Slowmode"),
        ),
    ),
    (
        "Voice",
        (
            ("connect", "Connect"),
            ("speak", "Speak"),
            ("stream", "Video"),
            ("use_embedded_activities", "Use Activities"),
            ("use_soundboard", "Use Soundboard"),
            ("use_external_sounds", "Use External Sounds"),
            ("use_voice_activation", "Use Voice Activity"),
            ("priority_speaker", "Priority Speaker"),
            ("request_to_speak", "Request to Speak"),
            ("set_voice_channel_status", "Set Voice Channel Status"),
            ("mute_members", "Mute Members"),
            ("deafen_members", "Deafen Members"),
            ("move_members", "Move Members"),
        ),
    ),
)

PERMISSION_LABELS: dict[str, str] = {
    flag: label for _, items in PERMISSION_GROUPS for flag, label in items
}

# Discord's own cap on a role name.
MAX_ROLE_NAME = 100


# What a signed-in account is allowed to reach. These are the panel's tabs,
# but hiding a tab in the browser is decoration -- anyone can open the devtools
# and unhide it, or call the endpoint directly with curl. So every area is
# enforced here, on the way in, and the tab is hidden as a convenience.
PANEL_AREAS: tuple[tuple[str, str], ...] = (
    ("overview", "Overview"),
    ("wipe", "Wipe"),
    ("settings", "Settings"),
    ("roles", "Roles"),
    ("access", "Access"),
    ("tickets", "Tickets"),
    ("applications", "Applications"),
    ("staff", "Staff"),
    ("security", "Security"),
    ("audit", "Audit log"),
)
AREA_NAMES: tuple[str, ...] = tuple(name for name, _ in PANEL_AREAS)

# Which area each endpoint sits behind, longest prefix first so that
# /api/wipe/password is read before /api/wipe/.
#
# /api/status is deliberately absent: it is how the browser asks whether its
# session is still good, so gating it would log people out rather than limit
# them. /api/config is absent too -- it is checked per setting in its own
# handler, because the wipe settings live in the Wipe tab now and the rest
# live in Settings.
AREA_ROUTES: tuple[tuple[str, str], ...] = (
    ("/api/wipe/", "wipe"),
    ("/api/purge/", "wipe"),
    ("/api/roles", "roles"),
    ("/api/members", "roles"),
    ("/api/permissions", "roles"),
    ("/api/users", "access"),
    ("/api/audit", "audit"),
    ("/api/tickets", "tickets"),
    ("/api/applications", "applications"),
    ("/api/staff", "staff"),
    ("/api/security", "security"),
    # The bot's name and look in a server: the Settings tab's.
    ("/api/branding", "settings"),
)


def area_for_setting(path: str) -> str:
    """The area a setting is changed from: its own tab's, or Settings."""
    if path.startswith("wipe."):
        return "wipe"
    if path.startswith(("security.", "logs.")):
        return "security"
    return "settings"


def area_for_path(path: str) -> str:
    """The area an endpoint belongs to, or "" when it needs only a session."""
    for prefix, area in AREA_ROUTES:
        if path == prefix.rstrip("/") or path.startswith(prefix):
            return area
    return ""


LOGIN_KEY = "panel-login"

# Nothing legitimate sends a password longer than this, and capping it keeps
# an oversized body from reaching scrypt at all.
MAX_PASSWORD_LENGTH = 1024

# Kept distinct from the "wipe" purpose used by /wipe execute, so a code
# minted for the panel's own step 3 can never fire the Discord command,
# and vice versa.
CONFIRM_PURPOSE = "panel-wipe"


class Panel:
    def __init__(self, bot: Any) -> None:
        self.bot = bot
        self.cfg = bot.cfg
        self.store = bot.store
        self.audit = bot.audit
        self.codes = bot.wipe_codes
        self.requests = bot.purge_requests
        self.votes = bot.purge_votes
        self.data_dir: Path = bot.data_dir
        self.login_limiter = AttemptLimiter(max_failures=5, base_lockout=30.0)
        # token -> {"expires", "discord_id", "discord_name"}
        self._sessions: dict[str, dict[str, Any]] = {}
        self._runner: web.AppRunner | None = None
        # For the owner window's Stats tab: every request, since the start.
        self.requests_served = 0
        # The OAuth `state`, which ties a callback to the request that began
        # it, and the grant the browser trades for a session afterwards.
        # Separate stores so a value from one can never be spent as the other.
        self._oauth_states = FlightStore(ttl_seconds=600.0)
        self._oauth_grants = FlightStore(ttl_seconds=300.0)
        # Serialises password hashing; see _verify_password for why.
        self._hash_lock = asyncio.Lock()

        # A purge can run for hours, so wipes run as a background task and the
        # browser polls for progress. Doing it inside the request handler
        # would time the connection out, and a client disconnect could cancel
        # the handler mid-wipe and leave the server half emptied.
        self._job: asyncio.Task[None] | None = None
        self._job_kind: str | None = None
        # Which server the current job targets. One job at a time across all
        # servers: two concurrent wipes would interleave in this one console
        # and make it impossible to tell which server a line came from.
        self._job_guild_id: str | None = None
        self._job_guild_name: str | None = None
        self._job_lines: list[str] = []
        self._job_report: dict[str, Any] | None = None
        self._job_error: str | None = None
        self._job_started: float | None = None
        # Fire-and-forget announcements. References are held so the loop
        # cannot garbage-collect one mid-flight.
        self._side_tasks: set[asyncio.Task[Any]] = set()
        # (guild id, user id) -> (good until, name, in the server). Names the
        # staff roster had to ask Discord for, kept a while so that opening
        # the tab twice is not two rounds of lookups.
        self._names: dict[tuple[int, int], tuple[float, str | None, bool | None]] = {}
        # Everything only the owner window may do. Last, because it reads
        # what was set up above.
        self.owner = OwnerConsole(self)
        # The Security tab.
        self.security = SecurityPanel(self)
        # The bot's name and look in each server, on the Settings tab.
        self.branding = BrandingPanel(self)

    # ---- sessions ----

    def _ttl(self) -> float:
        return float(self.cfg.get("panel.session_ttl_minutes") or 30) * 60.0

    def _new_session(
        self, discord_user: dict[str, str] | None = None, *, console: bool = False
    ) -> str:
        """Mint a session, remembering which Discord account it belongs to.

        The identity is kept so the panel can say who you are and decide
        whether you may manage the allowlist -- not to re-check Discord,
        which is asked once at sign-in and not again.

        console marks the owner window's session. Only panel/owner.py mints
        one, and only in exchange for the window's ticket or its key.
        """
        self._sweep()
        token = new_token(32)
        self._sessions[token] = {
            "expires": time.time() + self._ttl(),
            "discord_id": (discord_user or {}).get("id"),
            "discord_name": (discord_user or {}).get("name"),
            "console": bool(console),
        }
        return token

    def _sweep(self) -> None:
        now = time.time()
        for token in [t for t, s in self._sessions.items() if s["expires"] < now]:
            self._sessions.pop(token, None)

    def _session_for(self, request: web.Request) -> dict[str, Any] | None:
        """The live session behind this request, or None."""
        self._sweep()
        header = request.headers.get("Authorization", "")
        if not header.startswith("Bearer "):
            return None
        entry = self._sessions.get(header[7:].strip())
        if entry is None:
            return None
        # The owner window's session is good from this PC and nowhere else.
        # Presented through a proxy it is not a lesser session, it is none.
        if entry.get("console") and not self.owner.direct(request):
            return None
        # Sliding expiry: active use keeps the session alive.
        entry["expires"] = time.time() + self._ttl()
        return entry

    def _valid_session(self, request: web.Request) -> bool:
        return self._session_for(request) is not None

    def _revoke_discord(self, discord_id: str) -> int:
        """Drop every live session and half-finished sign-in for an account.

        Taking someone off the list has to mean taking them off now. A session
        already in hand would otherwise keep working until it expired, and the
        expiry slides on every request -- so for anyone with the tab open,
        "until it expires" means "never". Their next call gets a 401 and the
        page drops them back to the login screen within a poll or two.
        """
        doomed = [
            token
            for token, entry in self._sessions.items()
            if entry.get("discord_id") == discord_id
        ]
        for token in doomed:
            self._sessions.pop(token, None)
        self._oauth_grants.drop_for(id=discord_id)
        return len(doomed)

    def areas_for_user(self, discord_id: str | None) -> set[str]:
        """Which parts of the panel this account may reach.

        Three deliberate defaults, each one a way of not locking somebody out:

        * With the Discord gate off there is only a password, so everyone
          holding a session already has every power the panel has. Per-user
          limits would be theatre.
        * An owner always has everything. This is what makes it impossible to
          strip your own access by mistake.
        * An account with no entry gets everything, because it was added
          before areas existed and nobody chose to restrict it.
        """
        if not self.cfg.get("panel.require_discord"):
            return set(AREA_NAMES)

        uid = str(discord_id or "")
        owners = {str(o) for o in (self.cfg.get("owner_ids") or [])}
        if not uid or uid in owners:
            return set(AREA_NAMES)

        table = self.cfg.get("panel.user_areas") or {}
        raw = table.get(uid)
        if raw is None:
            return set(AREA_NAMES)
        return {str(a) for a in raw if str(a) in AREA_NAMES}

    def _areas(self, request: web.Request) -> set[str]:
        entry = self._session_for(request)
        if entry is None:
            return set()
        if entry.get("console"):
            return set(AREA_NAMES)
        # Tabs the owner has kept to the window are taken away from every
        # web sign-in here, in the one place every area check comes through.
        return self.areas_for_user(entry.get("discord_id")) - self.owner.locked_areas()

    def _may_manage_users(self, request: web.Request) -> bool:
        """Who may edit the sign-in allowlist.

        With the Discord gate off, the password is the only credential there
        is, so anyone holding a session already has every power the panel
        offers and gating this would be theatre. With it on, it is the owners
        -- or, when no owner is set, anyone who signed in, so the list cannot
        become uneditable.
        """
        entry = self._session_for(request)
        if entry is None:
            return False
        if entry.get("console"):
            return True
        if not self.cfg.get("panel.require_discord"):
            return True
        owners = [str(o) for o in (self.cfg.get("owner_ids") or [])]
        uid = str(entry.get("discord_id") or "")
        if not owners:
            return bool(uid)
        return uid in owners

    # ---- middleware ----

    def _allowed_hosts(self) -> set[str]:
        """Host names this panel will answer to.

        Loopback always, plus anything listed in panel.extra_hosts. That list
        is how a reverse proxy in front of the panel -- Tailscale's, say --
        passes its own public name through without the DNS-rebinding guard
        rejecting every request. Read fresh each call, so adding a name does
        not need a restart.
        """
        hosts = {h.strip("[]").lower() for h in _ALLOWED_HOSTS}
        extra = self.cfg.get("panel.extra_hosts") or []
        if isinstance(extra, str):
            extra = [extra]
        for name in extra:
            cleaned = str(name).strip().strip("[]").lower()
            if cleaned:
                hosts.add(cleaned)
        return hosts

    @web.middleware
    async def _guard(self, request: web.Request, handler: Any) -> web.StreamResponse:
        self.requests_served += 1
        host = (request.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        if host and host.lower() not in self._allowed_hosts():
            self.audit.write("panel.bad_host", host=host, path=request.path)
            return web.json_response({"error": "bad host"}, status=421)

        # /api/auth-info is open because the login screen needs to know
        # whether to offer a Discord button before anyone has signed in.
        # It reveals only whether the gate is on, never who may pass it.
        if request.path.startswith("/api/") and request.path not in (
            "/api/login",
            "/api/auth-info",
            *CONSOLE_OPEN_PATHS,
        ):
            if not self._valid_session(request):
                # 401 is reserved for "this panel session is not valid", because
                # the browser logs itself out when it sees one. A valid session
                # that supplies a wrong wipe password gets 403 instead, so a
                # typo there does not throw you out of the panel.
                return web.json_response({"error": "not authenticated"}, status=401)

            # The session is good; this asks whether it may be *here*. 403, not
            # 401, so the browser keeps the session rather than logging out.
            area = area_for_path(request.path)
            if area and area not in self._areas(request):
                entry = self._session_for(request) or {}
                self.audit.write(
                    "panel.area_denied",
                    area=area,
                    path=request.path,
                    by=entry.get("discord_id"),
                )
                if area in self.owner.locked_areas():
                    return web.json_response(
                        {
                            "error": f"{area} can only be used from the owner "
                            "window, on the PC the bot runs on"
                        },
                        status=403,
                    )
                return web.json_response(
                    {"error": f"your account has no access to {area}"}, status=403
                )

        # The owner window's own endpoints, signed in or signing in.
        if request.path.startswith(CONSOLE_PREFIX):
            refusal = self.owner.guard(request)
            if refusal is not None:
                return refusal

        response = await handler(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        # frame-ancestors is the one that starts to matter once the panel is
        # reachable from a browser that is not on this machine. The panel has
        # destructive buttons, and refusing to be framed at all is cheaper
        # than reasoning about whether a framed copy could be driven.
        # X-Frame-Options says the same to anything too old to read a CSP.
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self'; script-src 'self'; "
            "img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; "
            "form-action 'self'"
        )
        return response

    # ---- helpers ----

    def _guild(
        self,
        request: web.Request | None = None,
        body: dict[str, Any] | None = None,
        *,
        fallback: bool = True,
    ) -> discord.Guild | None:
        """The server a call targets.

        An explicit id wins: POSTs carry "guild_id" in the body, GETs a
        "guild" query parameter. Both are sent by the panel's server switcher.
        Falling back to the configured primary keeps older callers working.

        Every destructive endpoint resolves its target this way and then
        re-checks that target's own gates, so the switcher cannot be used to
        aim an approval at a server it was not shown for.

        fallback=False returns None rather than the primary when no server was
        named, which lets a caller tell "this one" from "none given". Disarm
        uses it to mean every server instead of guessing one.
        """
        raw = ""
        if body:
            raw = str(body.get("guild_id") or "")
        if not raw and request is not None:
            raw = str(request.query.get("guild") or "")
        if not raw and fallback:
            raw = str(self.cfg.get("guild_id") or "")
        if not raw:
            guilds = list(self.bot.guilds)
            return guilds[0] if len(guilds) == 1 else None
        try:
            return self.bot.get_guild(int(raw))
        except (TypeError, ValueError):
            return None

    def _cfg_for(self, guild: discord.Guild | None) -> Any:
        """That server's settings view, or the shared config if none resolved."""
        if guild is None:
            return self.cfg
        return self.cfg.for_guild(guild.id)

    def _servers(self) -> list[dict[str, Any]]:
        """Every server for the switcher, with each one's own gates.

        The gates travel with the row on purpose: a server left armed should
        be visible from the switcher without having to select it first.
        """
        configured = self.cfg.data.get("guilds") or {}
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()

        for guild in self.bot.guilds:
            gid = str(guild.id)
            seen.add(gid)
            gcfg = self.cfg.for_guild(gid)
            rows.append(
                {
                    "id": gid,
                    "name": guild.name,
                    "label": gcfg.get("label") or "",
                    "present": True,
                    "configured": gid in configured,
                    "members": guild.member_count,
                    "text_channels": len(guild.text_channels),
                    "enabled": bool(gcfg.get("wipe.enabled")),
                    "armed": bool(gcfg.get("wipe.armed")),
                    "dry_run": bool(gcfg.get("wipe.dry_run")),
                }
            )

        # Servers with settings but no live connection: the bot was removed,
        # or has not finished connecting. Shown rather than hidden, so their
        # settings are not silently unreachable.
        for gid in sorted(configured):
            if gid in seen:
                continue
            gcfg = self.cfg.for_guild(gid)
            rows.append(
                {
                    "id": gid,
                    "name": gcfg.get("label") or f"server {gid}",
                    "label": gcfg.get("label") or "",
                    "present": False,
                    "configured": True,
                    "members": None,
                    "text_channels": None,
                    "enabled": bool(gcfg.get("wipe.enabled")),
                    "armed": bool(gcfg.get("wipe.armed")),
                    "dry_run": bool(gcfg.get("wipe.dry_run")),
                }
            )

        primary = str(self.cfg.get("guild_id") or "")
        rows.sort(key=lambda r: (r["id"] != primary, not r["present"], r["name"].lower()))
        return rows

    async def _body(self, request: web.Request) -> dict[str, Any]:
        try:
            data = await request.json()
        except Exception:  # noqa: BLE001
            return {}
        return data if isinstance(data, dict) else {}

    async def _verify_password(
        self, stored: str, attempt: str, *, limiter_key: str | None = None
    ) -> bool:
        """Check a password without stalling the bot.

        scrypt here is deliberately expensive -- tens of megabytes and real
        CPU per attempt -- which is most of what makes the stored hash worth
        having. Called inline it blocks the event loop that the Discord
        gateway runs on, so a handful of login attempts in flight at once
        could stall heartbeats and drop the bot off Discord. That is merely
        untidy while only this machine can reach the panel. It is a free
        denial of service the moment anything else can.

        So the hash goes off the loop into a thread, and behind a lock, so
        concurrent attempts queue instead of each allocating its own scrypt
        arena and multiplying the memory cost by the number of attackers.
        """
        async with self._hash_lock:
            # Re-check under the lock. Requests that queued here may have
            # arrived before a lockout engaged, and should not each buy
            # themselves one more free hash on the way in.
            if limiter_key and self.login_limiter.locked_for(limiter_key) > 0:
                return False
            return await asyncio.to_thread(verify_secret, stored, attempt)

    async def _check_panel_password(self, attempt: str) -> bool:
        return await self._verify_password(
            self.cfg.get("panel.password_hash") or "", attempt, limiter_key=LOGIN_KEY
        )

    async def _check_wipe_password(self, attempt: str) -> bool:
        return await self._verify_password(self.cfg.get("wipe.password_hash") or "", attempt)

    # ---- routes ----

    async def index(self, request: web.Request) -> web.StreamResponse:
        return web.FileResponse(STATIC_DIR / "index.html")

    async def login(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        password = str(body.get("password") or "")
        key = LOGIN_KEY

        locked = self.login_limiter.locked_for(key)
        if locked > 0:
            return web.json_response(
                {"error": f"locked out for {int(locked)}s"}, status=429
            )

        if not self.cfg.get("panel.password_hash"):
            # The password is usually set with manage.py, in a separate
            # process, after the bot is already running -- so our in-memory
            # copy of the config is stale. Re-read from disk once before
            # giving up, otherwise first-time setup needs a pointless restart.
            try:
                self.cfg.load()
            except Exception:  # noqa: BLE001 - a broken config must not 500 here
                pass

        if not self.cfg.get("panel.password_hash"):
            return web.json_response(
                {"error": "no panel password is set. Run: py manage.py set-panel-password"},
                status=503,
            )

        # The Discord gate comes first, and deliberately before the hash:
        # an attacker without a grant never costs us a scrypt run. A missing
        # grant is NOT counted as a failed password attempt, or anyone who
        # found the URL could lock the real user out for free.
        discord_user: dict[str, str] | None = None
        if self.cfg.get("panel.require_discord"):
            grant = str(body.get("auth") or "")
            payload = self._oauth_grants.peek(grant) if grant else None
            if payload is None:
                self.audit.write("panel.login_blocked", reason="no_discord_grant")
                return web.json_response(
                    {"error": "sign in with Discord first", "need_discord": True},
                    status=401,
                )
            discord_user = {"id": payload["id"], "name": payload["name"]}

        # Same 401 and same lockout accounting as a wrong password, so an
        # oversized body learns nothing a wrong guess would not.
        if len(password) > MAX_PASSWORD_LENGTH:
            delay = self.login_limiter.record_failure(key)
            self.audit.write(
                "panel.login_failed", reason="oversized", lockout_seconds=int(delay)
            )
            return web.json_response({"error": "wrong password"}, status=401)

        if not await self._check_panel_password(password):
            delay = self.login_limiter.record_failure(key)
            self.audit.write("panel.login_failed", lockout_seconds=int(delay))
            return web.json_response({"error": "wrong password"}, status=401)

        self.login_limiter.record_success(key)
        # Spent only now that the login has actually succeeded.
        if discord_user is not None:
            self._oauth_grants.spend(str(body.get("auth") or ""))
        token = self._new_session(discord_user)
        self.audit.write(
            "panel.login_ok",
            discord_id=(discord_user or {}).get("id"),
            discord_name=(discord_user or {}).get("name"),
        )
        return web.json_response({"token": token, "ttl_seconds": int(self._ttl())})

    # ---- Discord sign-in ----

    def _oauth_client_id(self) -> str:
        """The application id, which doubles as the OAuth client id."""
        explicit = os.getenv("DISCORD_CLIENT_ID", "").strip()
        if explicit:
            return explicit
        app_id = getattr(self.bot, "application_id", None)
        return str(app_id) if app_id else ""

    def _redirect_uri(self, request: web.Request) -> str:
        """Where Discord sends the browser back.

        Prefer the configured value: Discord demands an exact match against a
        registered URI, so guessing it from the request makes failures hard to
        read. The derived fallback is safe enough -- Host has already been
        checked against the allowlist by _guard, so it cannot be pointed at
        somewhere this panel does not serve.
        """
        configured = str(self.cfg.get("panel.oauth_redirect_uri") or "").strip()
        if configured:
            return configured
        host = (request.headers.get("Host") or "").strip()
        if not host:
            host = f"127.0.0.1:{int(self.cfg.get('panel.port') or 8787)}"
        forwarded = (request.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip()
        bare = host.rsplit(":", 1)[0].strip("[]")
        scheme = forwarded or ("http" if bare in {"127.0.0.1", "localhost", "::1"} else "https")
        return f"{scheme}://{host}/auth/callback"

    def _auth_done(self, *, grant: str = "", error: str = "") -> web.StreamResponse:
        """Send the browser home carrying the result in the URL fragment.

        A fragment is never sent to a server, stays out of Referer headers and
        out of any access log -- which is exactly where a grant has no
        business being. app.js reads it and wipes it immediately.
        """
        if grant:
            return web.HTTPFound(f"/#auth={quote(grant)}")
        return web.HTTPFound(f"/#autherr={quote(error or 'sign-in failed')}")

    async def auth_info(self, request: web.Request) -> web.StreamResponse:
        """What the login screen needs before anyone has signed in.

        Says only whether the gate is on and whether it is usable. Never who
        is on the list: that would turn the login page into a directory.
        """
        return web.json_response(
            {
                "require_discord": bool(self.cfg.get("panel.require_discord")),
                "configured": bool(
                    self._oauth_client_id() and os.getenv("DISCORD_CLIENT_SECRET", "").strip()
                ),
            }
        )

    async def auth_start(self, request: web.Request) -> web.StreamResponse:
        if not self.cfg.get("panel.require_discord"):
            return web.json_response({"error": "discord sign-in is off"}, status=404)
        client_id = self._oauth_client_id()
        if not client_id or not os.getenv("DISCORD_CLIENT_SECRET", "").strip():
            return web.json_response(
                {"error": "discord sign-in is not configured on the server"}, status=503
            )
        state = self._oauth_states.issue()
        return web.HTTPFound(authorize_url(client_id, self._redirect_uri(request), state))

    async def auth_callback(self, request: web.Request) -> web.StreamResponse:
        # State first, and always consumed, so a callback nobody asked for
        # gets no further and cannot be replayed.
        if self._oauth_states.redeem(request.query.get("state") or "") is None:
            self.audit.write("panel.oauth_bad_state")
            return self._auth_done(error="that sign-in expired or was not started here")

        if request.query.get("error"):
            return self._auth_done(error="Discord sign-in was cancelled")

        code = request.query.get("code") or ""
        if not code:
            return self._auth_done(error="Discord sent no authorisation code")

        client_id = self._oauth_client_id()
        secret = os.getenv("DISCORD_CLIENT_SECRET", "").strip()
        if not client_id or not secret:
            return self._auth_done(error="discord sign-in is not configured on the server")

        try:
            async with ClientSession(timeout=ClientTimeout(total=15)) as http:
                access = await exchange_code(
                    http,
                    client_id=client_id,
                    client_secret=secret,
                    code=code,
                    redirect_uri=self._redirect_uri(request),
                )
                user = await fetch_user(http, access)
        except OAuthError as exc:
            self.audit.write("panel.oauth_error", detail=str(exc))
            return self._auth_done(error=str(exc))

        allowed = {str(x) for x in (self.cfg.get("panel.discord_user_ids") or [])}
        if user["id"] not in allowed:
            # Logged with the id, because a refused sign-in is the single
            # most useful line in the audit trail when the panel is public.
            self.audit.write(
                "panel.oauth_denied", discord_id=user["id"], discord_name=user["name"]
            )
            return self._auth_done(error="that Discord account is not allowed on this panel")

        self.audit.write("panel.oauth_ok", discord_id=user["id"], discord_name=user["name"])
        return self._auth_done(grant=self._oauth_grants.issue(id=user["id"], name=user["name"]))

    # ---- who may sign in ----

    @staticmethod
    def _looks_like_snowflake(value: str) -> bool:
        return value.isdigit() and 15 <= len(value) <= 20

    async def list_users(self, request: web.Request) -> web.StreamResponse:
        if not self._may_manage_users(request):
            return web.json_response({"error": "not allowed"}, status=403)
        entry = self._session_for(request) or {}
        me = str(entry.get("discord_id") or "")
        owners = {str(o) for o in (self.cfg.get("owner_ids") or [])}
        ids = [str(x) for x in (self.cfg.get("panel.discord_user_ids") or [])]
        return web.json_response(
            {
                "require_discord": bool(self.cfg.get("panel.require_discord")),
                "you": me or None,
                "you_name": entry.get("discord_name"),
                "areas": [{"key": key, "label": label} for key, label in PANEL_AREAS],
                "users": [
                    {
                        "id": i,
                        "owner": i in owners,
                        "you": bool(me) and i == me,
                        "areas": sorted(self.areas_for_user(i)),
                    }
                    for i in ids
                ],
            }
        )

    async def add_user(self, request: web.Request) -> web.StreamResponse:
        if not self._may_manage_users(request):
            return web.json_response({"error": "not allowed"}, status=403)
        body = await self._body(request)
        uid = str(body.get("discord_user_id") or "").strip()
        if not self._looks_like_snowflake(uid):
            return web.json_response(
                {"error": "that is not a Discord user id (15-20 digits)"}, status=400
            )
        picked = self._clean_areas(body.get("areas"))

        ids = [str(x) for x in (self.cfg.get("panel.discord_user_ids") or [])]
        if uid not in ids:
            ids.append(uid)
            self.cfg.set("panel.discord_user_ids", ids)
        if picked is not None:
            table = dict(self.cfg.get("panel.user_areas") or {})
            table[uid] = picked
            self.cfg.set("panel.user_areas", table)
        self.cfg.save()
        self.audit.write("panel.user_allowed", discord_id=uid, areas=picked)
        return web.json_response(
            {"ok": True, "users": ids, "areas": sorted(self.areas_for_user(uid))}
        )

    @staticmethod
    def _clean_areas(raw: Any) -> list[str] | None:
        """A requested area list, filtered to the real ones. None if absent."""
        if raw is None:
            return None
        if not isinstance(raw, list):
            return None
        return [name for name in AREA_NAMES if name in {str(x) for x in raw}]

    async def set_user_areas(self, request: web.Request) -> web.StreamResponse:
        if not self._may_manage_users(request):
            return web.json_response({"error": "not allowed"}, status=403)

        body = await self._body(request)
        uid = str(body.get("discord_user_id") or "").strip()
        ids = [str(x) for x in (self.cfg.get("panel.discord_user_ids") or [])]
        if uid not in ids:
            return web.json_response({"error": "that id is not on the list"}, status=404)

        entry = self._session_for(request) or {}
        me = str(entry.get("discord_id") or "")
        owners = {str(o) for o in (self.cfg.get("owner_ids") or [])}
        if uid == me and me not in owners:
            # The same guard as refusing to remove yourself: an owner always
            # keeps every area, but anyone else could strip their own Access
            # and then have no way back in from the browser.
            return web.json_response(
                {"error": "you cannot change your own access"}, status=400
            )
        if uid in owners:
            # Saying this plainly beats silently saving a choice that the
            # permission check then ignores.
            return web.json_response(
                {
                    "error": (
                        "that account is an owner, and owners always have every "
                        "area. Take it out of owner_ids first if you want to "
                        "limit it."
                    )
                },
                status=400,
            )

        picked = self._clean_areas(body.get("areas"))
        if picked is None:
            return web.json_response({"error": "expected {areas: [...]}"}, status=400)

        table = dict(self.cfg.get("panel.user_areas") or {})
        table[uid] = picked
        self.cfg.set("panel.user_areas", table)
        self.cfg.save()
        self.audit.write("panel.user_areas", discord_id=uid, areas=picked)

        # Live sessions read this on every request, so the change has already
        # taken effect for anyone signed in right now.
        return web.json_response({"ok": True, "areas": picked})

    async def remove_user(self, request: web.Request) -> web.StreamResponse:
        if not self._may_manage_users(request):
            return web.json_response({"error": "not allowed"}, status=403)
        body = await self._body(request)
        uid = str(body.get("discord_user_id") or "").strip()
        entry = self._session_for(request) or {}
        me = str(entry.get("discord_id") or "")

        ids = [str(x) for x in (self.cfg.get("panel.discord_user_ids") or [])]
        if uid not in ids:
            return web.json_response({"error": "that id is not on the list"}, status=404)

        # Two guards against locking everyone out of a public panel. Both are
        # recoverable only from the machine itself, which is the thing you may
        # not have to hand when you need it.
        if uid == me:
            return web.json_response(
                {"error": "you cannot remove yourself"}, status=400
            )
        if len(ids) <= 1:
            return web.json_response(
                {"error": "the last account cannot be removed"}, status=400
            )

        ids.remove(uid)
        self.cfg.set("panel.discord_user_ids", ids)
        # Whatever areas they had go with them, so re-adding somebody later
        # starts from a clean slate rather than quietly restoring old access.
        table = dict(self.cfg.get("panel.user_areas") or {})
        table.pop(uid, None)
        self.cfg.set("panel.user_areas", table)
        self.cfg.save()
        killed = self._revoke_discord(uid)
        self.audit.write(
            "panel.user_removed", discord_id=uid, by=me or None, sessions_ended=killed
        )
        return web.json_response({"ok": True, "users": ids, "sessions_ended": killed})

    # ---- roles ----

    async def list_roles(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)

        me = guild.me
        can_manage = bool(me and me.guild_permissions.manage_roles)
        top = me.top_role.position if me else 0

        roles = []
        for role in sorted(guild.roles, key=lambda r: r.position, reverse=True):
            if role.is_default():
                continue  # @everyone is not something anyone hands out
            if not can_manage:
                blocked = "the bot does not have Manage Roles here"
            elif role.managed:
                blocked = "managed by an integration"
            elif role.position >= top:
                blocked = "sits at or above the bot's own role"
            else:
                blocked = ""
            roles.append(
                {
                    "id": str(role.id),
                    "name": role.name,
                    "colour": f"#{role.colour.value:06x}" if role.colour.value else None,
                    "members": len(role.members),
                    "risky": _risky(role.permissions),
                    "assignable": not blocked,
                    "blocked": blocked,
                }
            )

        return web.json_response(
            {
                "can_manage": can_manage,
                "bot_role": me.top_role.name if me else None,
                "roles": roles,
            }
        )

    async def list_members(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)

        query = (request.query.get("q") or "").strip().lower()
        found = []
        for member in guild.members:
            handle = (member.name or "").lower()
            shown = (member.display_name or "").lower()
            if query and query not in handle and query not in shown and query != str(member.id):
                continue
            found.append(
                {
                    "id": str(member.id),
                    "name": member.display_name or member.name,
                    "handle": member.name,
                    "bot": bool(member.bot),
                    "roles": [str(r.id) for r in member.roles if not r.is_default()],
                }
            )

        found.sort(key=lambda m: m["name"].lower())
        # Capped after sorting, so a cap takes the first N by name rather than
        # whichever N happened to come out of the cache first.
        return web.json_response({"members": found[:60], "total": len(found)})

    async def assign_role(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)

        action = str(body.get("action") or "").strip()
        if action not in {"add", "remove"}:
            return web.json_response({"error": "action must be add or remove"}, status=400)

        user_id = str(body.get("user_id") or "").strip()
        role_id = str(body.get("role_id") or "").strip()
        if not (user_id.isdigit() and role_id.isdigit()):
            return web.json_response({"error": "that is not a valid id"}, status=400)

        member = guild.get_member(int(user_id))
        role = guild.get_role(int(role_id))
        if member is None:
            return web.json_response({"error": "that member is not in this server"}, status=404)
        if role is None:
            return web.json_response({"error": "no such role in this server"}, status=404)

        me = guild.me
        if me is None or not me.guild_permissions.manage_roles:
            return web.json_response(
                {"error": "the bot does not have Manage Roles in this server"}, status=403
            )
        if role.is_default():
            return web.json_response({"error": "@everyone cannot be assigned"}, status=400)
        if role.managed:
            return web.json_response(
                {"error": "that role belongs to an integration and cannot be assigned"},
                status=400,
            )
        # Discord enforces the hierarchy too, but its refusal is opaque.
        # Saying it plainly here is the difference between a fix and a shrug.
        if role.position >= me.top_role.position:
            return web.json_response(
                {
                    "error": (
                        f"'{role.name}' sits at or above the bot's own role "
                        f"('{me.top_role.name}'). In Server Settings then Roles, "
                        "drag the bot's role above it."
                    )
                },
                status=400,
            )

        entry = self._session_for(request) or {}
        who = entry.get("discord_name") or entry.get("discord_id") or "the panel"
        try:
            if action == "add":
                await member.add_roles(role, reason=f"panel role change by {who}")
            else:
                await member.remove_roles(role, reason=f"panel role change by {who}")
        except discord.Forbidden:
            return web.json_response(
                {"error": "Discord refused. Check the bot's role sits above that one."},
                status=403,
            )
        except discord.HTTPException as exc:
            return web.json_response({"error": f"Discord error: {exc}"}, status=502)

        self.audit.write(
            "panel.role_change",
            action=action,
            guild_id=str(guild.id),
            user_id=user_id,
            role_id=role_id,
            role_name=role.name,
            risky=_risky(role.permissions) or None,
            by=entry.get("discord_id"),
        )
        return web.json_response(
            {
                "ok": True,
                "roles": [str(r.id) for r in member.roles if not r.is_default()],
            }
        )

    async def list_permissions(self, request: web.Request) -> web.StreamResponse:
        """The permission catalogue, marked up with what the bot can pass on."""
        guild = self._guild(request)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)

        me = guild.me
        mine = me.guild_permissions if me else discord.Permissions.none()
        # Discord will not let a bot grant a permission it does not hold
        # itself. Administrator is the exception that covers everything, so
        # check it once rather than per flag.
        admin = bool(mine.administrator)

        groups = [
            {
                "title": title,
                "permissions": [
                    {
                        "flag": flag,
                        "label": label,
                        "risky": flag in RISKY_PERMISSIONS,
                        "grantable": admin or bool(getattr(mine, flag, False)),
                    }
                    for flag, label in items
                ],
            }
            for title, items in PERMISSION_GROUPS
        ]

        return web.json_response(
            {
                "can_manage": bool(me and mine.manage_roles),
                "bot_has_admin": admin,
                "bot_role": me.top_role.name if me else None,
                "groups": groups,
            }
        )

    async def create_role(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)

        name = str(body.get("name") or "").strip()
        if not name:
            return web.json_response({"error": "the role needs a name"}, status=400)
        if len(name) > MAX_ROLE_NAME:
            return web.json_response(
                {"error": f"a role name cannot be longer than {MAX_ROLE_NAME} characters"},
                status=400,
            )

        me = guild.me
        if me is None or not me.guild_permissions.manage_roles:
            return web.json_response(
                {"error": "the bot does not have Manage Roles in this server"}, status=403
            )

        raw = body.get("permissions")
        if raw is None:
            raw = []
        if not isinstance(raw, list):
            return web.json_response({"error": "permissions must be a list"}, status=400)

        wanted: list[str] = []
        for item in raw:
            flag = str(item).strip()
            if flag not in PERMISSION_LABELS:
                return web.json_response(
                    {"error": f"'{flag}' is not a permission this panel knows"}, status=400
                )
            if flag not in wanted:
                wanted.append(flag)

        mine = me.guild_permissions
        if not mine.administrator:
            # Say which ones and how to fix it. Discord's own refusal here is
            # a bare "Missing Permissions" that names nothing.
            short = [PERMISSION_LABELS[f] for f in wanted if not getattr(mine, f, False)]
            if short:
                return web.json_response(
                    {
                        "error": (
                            "Discord will not let the bot hand out a permission it does "
                            "not have itself. It is missing: " + ", ".join(short) + ". "
                            "Give the bot's own role those permissions in Server Settings "
                            "then Roles, or give it Administrator."
                        )
                    },
                    status=403,
                )

        colour = discord.Colour.default()
        raw_colour = body.get("colour") or body.get("color") or ""
        if raw_colour:
            text = str(raw_colour).strip().lstrip("#")
            if len(text) != 6 or any(c not in "0123456789abcdefABCDEF" for c in text):
                return web.json_response(
                    {"error": "the colour has to be a hex value like #5865f2"}, status=400
                )
            colour = discord.Colour(int(text, 16))

        entry = self._session_for(request) or {}
        who = entry.get("discord_name") or entry.get("discord_id") or "the panel"

        try:
            role = await guild.create_role(
                name=name,
                permissions=discord.Permissions(**{flag: True for flag in wanted}),
                colour=colour,
                hoist=bool(body.get("hoist")),
                mentionable=bool(body.get("mentionable")),
                reason=f"panel role created by {who}",
            )
        except discord.Forbidden:
            return web.json_response(
                {"error": "Discord refused to create that role. Check the bot's permissions."},
                status=403,
            )
        except discord.HTTPException as exc:
            return web.json_response({"error": f"Discord error: {exc}"}, status=502)

        risky = _risky(role.permissions)
        self.audit.write(
            "panel.role_create",
            guild_id=str(guild.id),
            role_id=str(role.id),
            role_name=role.name,
            permissions=wanted or None,
            risky=risky or None,
            by=entry.get("discord_id"),
        )

        # A new role lands at the bottom of the list, so it is below the bot's
        # own role and can be handed out straight away.
        return web.json_response(
            {
                "ok": True,
                "role": {
                    "id": str(role.id),
                    "name": role.name,
                    "colour": f"#{role.colour.value:06x}" if role.colour.value else None,
                    "risky": risky,
                },
            }
        )

    async def logout(self, request: web.Request) -> web.StreamResponse:
        header = request.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            self._sessions.pop(header[7:].strip(), None)
        return web.json_response({"ok": True})

    async def status(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        cfg = self._cfg_for(guild)
        entry = self._session_for(request) or {}
        areas = self._areas(request)
        owners = {str(o) for o in (self.cfg.get("owner_ids") or [])}
        return web.json_response(
            {
                # Who the browser is, and what it may show. The browser hides
                # tabs from this; the server refuses them regardless.
                "you": {
                    "id": entry.get("discord_id"),
                    "name": entry.get("discord_name"),
                    "owner": bool(entry.get("console"))
                    or str(entry.get("discord_id") or "") in owners,
                    "areas": sorted(areas),
                    # The owner window, which is what shows the Owner tab.
                    "console": bool(entry.get("console")),
                },
                "bot_user": str(self.bot.user) if self.bot.user else None,
                "version": VERSION,
                "latency_ms": round(self.bot.latency * 1000) if self.bot.latency else None,
                "guild": (
                    {
                        "id": str(guild.id),
                        "name": guild.name,
                        "text_channels": len(guild.text_channels),
                        "members": guild.member_count,
                    }
                    if guild
                    else None
                ),
                "servers": self._servers(),
                "wipe_running": self._job_running(),
                # Which server the running job is emptying, so the console is
                # never ambiguous about what is being deleted.
                "wipe_guild_id": self._job_guild_id,
                "purge_request": self._purge_request_view(),
                "purge_vote": self._purge_vote_view(),
                # Small numbers for the badges on the tabs. Only for the
                # areas this account can open: a count is information too.
                "counts": self._counts(guild, areas),
                "gates": {
                    # Per-server.
                    "enabled": bool(cfg.get("wipe.enabled")),
                    "armed": bool(cfg.get("wipe.armed")),
                    "dry_run": bool(cfg.get("wipe.dry_run")),
                    # Shared by every server.
                    "mode": cfg.get("wipe.mode"),
                    "allow_discord_trigger": bool(cfg.get("wipe.allow_discord_trigger")),
                    "archive_before_wipe": bool(cfg.get("wipe.archive_before_wipe")),
                    "wipe_password_set": bool(cfg.get("wipe.password_hash")),
                    "confirm_phrase_set": bool(cfg.get("wipe.confirm_phrase")),
                },
            }
        )

    def _counts(self, guild: Any, areas: set[str]) -> dict[str, int]:
        out: dict[str, int] = {}
        if guild is None:
            return out
        if "tickets" in areas:
            out["tickets_open"] = self.store.ticket_counts(guild.id)["open"]
        if "applications" in areas:
            out["applications_pending"] = self.store.application_counts(guild.id)["pending"]
        if "security" in areas:
            out["lockdown"] = 1 if self.store.active_lockdown(guild.id) else 0
        return out

    async def get_config(self, request: web.Request) -> web.StreamResponse:
        """The whole config, plus a flattened view of the selected server.

        "config" keeps its original shape so nothing that read it before has
        to change. "guild_config" is that one server's settings hoisted to
        bare paths, which is what the panel's own field table is keyed by.
        """
        # Settings live in three places now: the wipe ones at the foot of the
        # Wipe tab, the security ones on the Security tab, everything else in
        # Settings. Any of those areas can read them.
        areas = self._areas(request)
        if not areas & {"settings", "wipe", "security"}:
            return web.json_response({"error": "your account has no access to settings"}, status=403)

        guild = self._guild(request)
        cfg = self._cfg_for(guild)
        return web.json_response(
            {
                **self.cfg.public_view(),
                "selected_guild_id": str(guild.id) if guild else None,
                "guild_config": {path: cfg.get(path) for path in sorted(GUILD_SCOPED_PATHS)},
            }
        )

    async def patch_config(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        updates = body.get("updates")
        if not isinstance(updates, dict) or not updates:
            return web.json_response({"error": "expected {updates: {path: value}}"}, status=400)
        updates = {str(path): value for path, value in updates.items()}

        # A wipe setting needs the Wipe area, a security one the Security
        # area, anything else needs Settings. Checked per path rather than per
        # request, so somebody with one area cannot smuggle another's
        # settings along in the same save.
        areas = self._areas(request)
        refused = [path for path in updates if area_for_setting(path) not in areas]
        if refused:
            return web.json_response(
                {"error": "your account cannot change: " + ", ".join(sorted(refused))},
                status=403,
            )

        # Hashes are never settable through the generic config endpoint.
        rejected = [k for k in updates if k.endswith("password_hash")]
        if rejected:
            return web.json_response(
                {"error": f"use the dedicated endpoints for: {', '.join(rejected)}"},
                status=400,
            )

        # Ticket types and application forms are lists of dictionaries with
        # their own validation. Taken here they would be stored unchecked.
        structured = sorted(str(k) for k in updates if str(k) in STRUCTURED_PATHS)
        if structured:
            return web.json_response(
                {"error": f"use the dedicated endpoints for: {', '.join(structured)}"},
                status=400,
            )

        # Only the settings the panel shows, and only values of the right
        # kind. The area check above goes by how a path starts, which is
        # sound only because nothing but a bare setting gets past this:
        # "guilds.<id>.wipe.armed" does not start with "wipe." and would
        # otherwise have gone in as an ordinary setting, as would
        # "panel.user_areas", which is every account's permissions.
        problems = sorted(
            f"{path} {problem}"
            for path, value in updates.items()
            if (problem := setting_problem(path, value))
        )
        if problems:
            return web.json_response({"error": "; ".join(problems)}, status=400)

        # Being an owner is holding every area, so the owner list is not
        # something the Settings area can hand out: that would let such an
        # account promote itself. The Settings tab sends the list with every
        # save, though, so an unchanged one is let through and left alone.
        if "owner_ids" in updates and not self._may_manage_users(request):
            current = {str(o) for o in (self.cfg.get("owner_ids") or [])}
            if {str(o) for o in updates["owner_ids"]} != current:
                self.audit.write(
                    "panel.config_denied",
                    paths=["owner_ids"],
                    by=(self._session_for(request) or {}).get("discord_id"),
                )
                return web.json_response(
                    {"error": "only an owner can change the owner list"}, status=403
                )
            del updates["owner_ids"]

        # Per-server paths arrive bare ("wipe.vote_role_ids") and are scoped
        # here, so the browser never has to build a "guilds.<id>." path and
        # cannot accidentally write one server's roles into another's entry.
        guild = self._guild(request, body)
        scoped = [p for p in updates if str(p) in GUILD_SCOPED_PATHS]
        if scoped and guild is None:
            return web.json_response(
                {
                    "error": (
                        "no server resolved, so these per-server settings have "
                        f"nowhere to go: {', '.join(sorted(scoped))}"
                    )
                },
                status=400,
            )

        if guild is not None:
            # Gives a server its entry the first time anything is set for it.
            self.cfg.ensure_guild(guild.id, guild.name)
        target = self._cfg_for(guild)

        if updates:
            for path, value in updates.items():
                target.set(path, value)
            self.cfg.save()
            self.audit.write(
                "panel.config_changed",
                paths=sorted(updates),
                guild_id=str(guild.id) if guild else None,
            )
        return web.json_response(
            {
                "ok": True,
                "config": self.cfg.public_view(),
                "guild_config": {
                    path: target.get(path) for path in sorted(GUILD_SCOPED_PATHS)
                },
            }
        )

    async def set_wipe_password(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        current = str(body.get("panel_password") or "")
        new = str(body.get("new_password") or "")
        if not await self._check_panel_password(current):
            self.audit.write("panel.wipe_password_change_denied")
            return web.json_response({"error": "panel password is wrong"}, status=403)
        if len(new) < 12:
            return web.json_response(
                {"error": "use at least 12 characters for a key that empties a server"},
                status=400,
            )
        self.cfg.set("wipe.password_hash", hash_secret(new))
        self.cfg.save()
        self.audit.write("panel.wipe_password_changed")
        return web.json_response({"ok": True})

    # ---- background wipe jobs ----

    def _job_running(self) -> bool:
        return self._job is not None and not self._job.done()

    def _reset_job(self, kind: str, guild: discord.Guild | None = None) -> None:
        self._job_kind = kind
        self._job_guild_id = str(guild.id) if guild else None
        self._job_guild_name = guild.name if guild else None
        self._job_lines = []
        self._job_report = None
        self._job_error = None
        self._job_started = time.time()

    async def _run_job(self, guild: discord.Guild, *, dry_run: bool, actor: str) -> None:
        async def progress(line: str) -> None:
            self._job_lines.append(line)
            # Bound the buffer; a server with thousands of channels would
            # otherwise grow this without limit over a long purge.
            if len(self._job_lines) > 1000:
                del self._job_lines[: len(self._job_lines) - 1000]

        label = self._actor_label(actor)
        cfg = self._cfg_for(guild)
        # Awaited, not spawned: the "started" line should land before the
        # "finished" one, and nothing destructive has happened yet.
        await notify.announce_run_started(guild, cfg, dry_run=dry_run, actor=label)

        try:
            report = await wipe_engine.execute(
                guild,
                cfg,
                self.audit,
                dry_run=dry_run,
                actor=actor,
                data_dir=self.data_dir,
                progress=progress,
            )
            self._job_report = report.to_dict()
        except wipe_engine.WipeRefused as exc:
            self._job_error = str(exc)
        except asyncio.CancelledError:
            self._job_error = "cancelled"
            raise
        except Exception as exc:  # noqa: BLE001
            self._job_error = f"{type(exc).__name__}: {exc}"
            self.audit.write("wipe.crashed", actor=actor, error=str(exc))
        finally:
            if not dry_run:
                # Single-shot arming, however the run ended. Clears only this
                # server: another server's arming is not this run's business.
                cfg.set("wipe.armed", False)
                cfg.save()
                # No-op unless this run came from an approved /purge.
                self.requests.finish()
            self._spawn(
                notify.announce_run_finished(
                    guild,
                    cfg,
                    dry_run=dry_run,
                    actor=label,
                    summary=(self._job_report or {}).get("summary", ""),
                    error=self._job_error,
                )
            )

    async def wipe_progress(self, request: web.Request) -> web.StreamResponse:
        return web.json_response(
            {
                "running": self._job_running(),
                "kind": self._job_kind,
                "guild_id": self._job_guild_id,
                "guild_name": self._job_guild_name,
                "lines": self._job_lines[-200:],
                "report": self._job_report,
                "error": self._job_error,
                "elapsed": (
                    time.time() - self._job_started if self._job_started else None
                ),
            }
        )

    async def wipe_cancel(self, request: web.Request) -> web.StreamResponse:
        if not self._job_running() or self._job is None:
            return web.json_response({"error": "nothing is running"}, status=409)
        self._job.cancel()
        self.audit.write("panel.wipe_cancel_requested")
        return web.json_response({"ok": True})

    async def wipe_dryrun(self, request: web.Request) -> web.StreamResponse:
        if self._job_running():
            return web.json_response({"error": "a wipe job is already running"}, status=409)
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response(
                {"error": "no server resolved; pick one in the panel"}, status=400
            )

        self._reset_job("dryrun", guild)
        self._job = asyncio.create_task(self._run_job(guild, dry_run=True, actor="panel"))
        return web.json_response(
            {"started": True, "kind": "dryrun", "guild_name": guild.name}, status=202
        )

    def _spawn(self, coro: Any) -> None:
        """Run a coroutine loose from the caller, holding a reference to it.

        Used for announcements made while a job is being torn down: awaiting
        inside a finally block during cancellation can be cut short, and a
        task created there runs independently of the task being cancelled.
        """
        task = asyncio.create_task(coro)
        self._side_tasks.add(task)
        task.add_done_callback(self._side_tasks.discard)

    @staticmethod
    def _actor_label(actor: str) -> str:
        if actor == "panel:purge":
            return "the local panel, approving a /purge request"
        if actor.startswith("panel"):
            return "the local panel"
        return actor

    async def wipe_arm(self, request: web.Request) -> web.StreamResponse:
        """Step 1 of three.

        Guarded by the panel password rather than the wipe password. Arming
        destroys nothing by itself, and nothing can be deleted without the
        wipe password at step 3, so this keeps the wipe password for the one
        step that is actually irreversible.
        """
        body = await self._body(request)
        if not await self._check_panel_password(str(body.get("panel_password") or "")):
            self.audit.write("panel.arm_denied", reason="bad panel password")
            return web.json_response({"error": "panel password is wrong"}, status=403)

        guild = self._guild(request, body)
        if guild is None:
            return web.json_response(
                {"error": "no server resolved; pick one in the panel"}, status=400
            )
        cfg = self._cfg_for(guild)

        if not cfg.get("wipe.enabled"):
            return web.json_response(
                {"error": f"wipe.enabled is false for {guild.name}"}, status=409
            )
        if cfg.get("wipe.dry_run"):
            return web.json_response(
                {
                    "error": (
                        f"wipe.dry_run is still set for {guild.name}; turn it off "
                        "before arming"
                    )
                },
                status=409,
            )
        # Arms this server alone. A second server stays unarmed, which is the
        # whole reason the gates are per-server.
        cfg.set("wipe.armed", True)
        cfg.save()
        self.audit.write("panel.armed", guild_id=str(guild.id), guild=guild.name)
        return web.json_response({"ok": True, "guild_name": guild.name})

    async def wipe_confirm_code(self, request: web.Request) -> web.StreamResponse:
        """Step 2 of three: mint the code step 3 has to present.

        This is not a second factor and does not pretend to be one -- you mint
        it and retype it in the same browser session. What it buys is a
        deadline. The code dies in two minutes, so an armed, half-finished
        wipe sequence cannot sit around waiting for someone to come back and
        click the last button.
        """
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response(
                {"error": "no server resolved; pick one in the panel"}, status=400
            )
        cfg = self._cfg_for(guild)

        if not cfg.get("wipe.enabled"):
            return web.json_response(
                {"error": f"wipe.enabled is false for {guild.name}"}, status=409
            )
        if not cfg.get("wipe.armed"):
            return web.json_response(
                {
                    "error": (
                        f"arm {guild.name} first: step 1 comes before step 2"
                    )
                },
                status=409,
            )
        if cfg.get("wipe.dry_run"):
            return web.json_response(
                {
                    "error": (
                        f"wipe.dry_run is still set for {guild.name}; turn it off "
                        "to run for real"
                    )
                },
                status=409,
            )
        # Scoped to this server, so a code minted while one server was
        # selected is not redeemable against another.
        code, expires_at = self.codes.issue(f"{CONFIRM_PURPOSE}:{guild.id}")
        self.audit.write("panel.confirm_code_issued", guild_id=str(guild.id))
        return web.json_response(
            {"code": code, "expires_at": expires_at, "ttl": self.codes.ttl_seconds}
        )

    async def wipe_disarm(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        # No fallback to the primary here. An unnamed disarm means every
        # server: saying no is always safe, and guessing one server would
        # leave another armed while reporting success.
        guild = self._guild(request, body, fallback=False)
        if guild is None:
            for gid in self.cfg.guild_ids():
                self.cfg.for_guild(gid).set("wipe.armed", False)
            self.cfg.save()
            self.audit.write("panel.disarmed", guild_id="all")
            return web.json_response({"ok": True, "scope": "all servers"})
        cfg = self._cfg_for(guild)
        cfg.set("wipe.armed", False)
        cfg.save()
        self.audit.write("panel.disarmed", guild_id=str(guild.id), guild=guild.name)
        return web.json_response({"ok": True, "guild_name": guild.name})

    async def wipe_code(self, request: web.Request) -> web.StreamResponse:
        """Mint a one-time code so a wipe can be fired from Discord."""
        body = await self._body(request)
        if not await self._check_wipe_password(str(body.get("wipe_password") or "")):
            return web.json_response({"error": "wipe password is wrong"}, status=403)
        if not self.cfg.get("wipe.allow_discord_trigger"):
            return web.json_response(
                {"error": "wipe.allow_discord_trigger is false"}, status=409
            )
        code, expires_at = self.codes.issue("wipe")
        self.audit.write("panel.wipe_code_issued")
        return web.json_response({"code": code, "expires_at": expires_at})

    async def wipe_execute(self, request: web.Request) -> web.StreamResponse:
        if self._job_running():
            return web.json_response({"error": "a wipe job is already running"}, status=409)

        body = await self._body(request)
        password = str(body.get("wipe_password") or "")
        phrase = str(body.get("confirm_phrase") or "")
        typed_name = str(body.get("guild_name") or "")
        code = str(body.get("code") or "")

        # The password is checked before anything else, including before the
        # guild is resolved. A caller who cannot prove the credential learns
        # nothing at all about how this bot is set up.
        if not await self._check_wipe_password(password):
            self.audit.write("panel.execute_denied", reason="bad wipe password")
            return web.json_response({"error": "wipe password is wrong"}, status=403)

        expected_phrase = str(self.cfg.get("wipe.confirm_phrase") or "")
        if not expected_phrase:
            return web.json_response({"error": "set wipe.confirm_phrase first"}, status=409)
        if phrase != expected_phrase:
            self.audit.write("panel.execute_denied", reason="confirm phrase mismatch")
            return web.json_response({"error": "confirm phrase does not match"}, status=400)

        guild = self._guild(request, body)
        if guild is None:
            return web.json_response(
                {"error": "no server resolved; pick one in the panel"}, status=400
            )
        cfg = self._cfg_for(guild)

        # The typed name is what ties this request to one specific server. The
        # confirm phrase is shared between servers, so on its own it would not
        # stop a wipe aimed at the wrong one; the name cannot be right for two.
        if typed_name.strip() != guild.name:
            self.audit.write(
                "panel.execute_denied",
                reason="server name mismatch",
                guild_id=str(guild.id),
            )
            return web.json_response(
                {"error": f"typed server name does not match {guild.name}"}, status=400
            )

        # Re-check the engine's gates here so an obvious refusal comes back on
        # this request instead of only showing up in the progress feed.
        if not cfg.get("wipe.enabled"):
            return web.json_response(
                {"error": f"wipe.enabled is false for {guild.name}"}, status=409
            )
        if not cfg.get("wipe.armed"):
            return web.json_response(
                {"error": f"{guild.name} is not armed"}, status=409
            )
        if cfg.get("wipe.dry_run"):
            return web.json_response(
                {
                    "error": (
                        f"wipe.dry_run is still set for {guild.name}; turn it off "
                        "to run for real"
                    )
                },
                status=409,
            )

        if not code:
            return web.json_response(
                {"error": "a confirmation code from step 2 is required"}, status=400
            )
        # Redeemed last, on purpose. A typo in the phrase or the server name
        # must not burn the code and send you back to step 2.
        if not self.codes.redeem(code, f"{CONFIRM_PURPOSE}:{guild.id}"):
            self.audit.write(
                "panel.execute_denied",
                reason="bad confirm code",
                guild_id=str(guild.id),
            )
            return web.json_response(
                {
                    "error": (
                        "that confirmation code is wrong, expired, already used, or "
                        f"was minted for a different server than {guild.name}"
                    )
                },
                status=400,
            )

        self._reset_job("execute", guild)
        self._job = asyncio.create_task(self._run_job(guild, dry_run=False, actor="panel"))
        self.audit.write(
            "panel.execute_started", guild_id=str(guild.id), guild=guild.name
        )
        return web.json_response(
            {"started": True, "kind": "execute", "guild_name": guild.name}, status=202
        )

    # ---- moderator purge requests ----

    def _purge_vote_view(self) -> dict[str, Any] | None:
        """Read-only. The panel watches a vote; it does not take part in one."""
        vote = self.votes.current() or self.votes.last()
        if vote is None:
            return None
        view = vote.to_dict()
        view["live"] = vote.status == "pending" and vote.seconds_left > 0
        return view

    def _purge_request_view(self) -> dict[str, Any] | None:
        request = self.requests.current() or self.requests.last()
        if request is None:
            return None
        view = request.to_dict()
        view["live"] = request.is_live()
        return view

    async def _log_to_discord(self, text: str, guild: discord.Guild | None = None) -> None:
        """Best-effort note in the staff log channel. Never fails a request."""
        if guild is None:
            guild = self._guild()
        if guild is None:
            return
        channel_id = self._cfg_for(guild).get("log_channel_id")
        if not channel_id:
            return
        channel = guild.get_channel(int(channel_id))
        if not isinstance(channel, discord.TextChannel):
            return
        try:
            await channel.send(text)
        except (discord.HTTPException, discord.Forbidden):
            pass

    async def purge_approve(self, request: web.Request) -> web.StreamResponse:
        """Approve a moderator's /purge and run it.

        Proof required is exactly what the panel's own execute button asks
        for: the wipe password, the confirm phrase, and the server name typed
        out by hand. Approving is also what arms the wipe, so there is no
        separate switch to remember.
        """
        if self._job_running():
            return web.json_response({"error": "a wipe job is already running"}, status=409)

        body = await self._body(request)
        password = str(body.get("wipe_password") or "")
        phrase = str(body.get("confirm_phrase") or "")
        typed_name = str(body.get("guild_name") or "")

        # Password first, before anything that could leak configuration.
        if not await self._check_wipe_password(password):
            self.audit.write("purge.approve_denied", reason="bad wipe password")
            return web.json_response({"error": "wipe password is wrong"}, status=403)

        waiting = self.requests.pending()
        if waiting is None:
            return web.json_response(
                {"error": "no purge request is waiting; it may have expired"}, status=409
            )

        expected_phrase = str(self.cfg.get("wipe.confirm_phrase") or "")
        if not expected_phrase:
            return web.json_response({"error": "set wipe.confirm_phrase first"}, status=409)
        if phrase != expected_phrase:
            self.audit.write("purge.approve_denied", reason="confirm phrase mismatch")
            return web.json_response({"error": "confirm phrase does not match"}, status=400)

        # The target comes from the request, never from the panel's server
        # switcher. Approving is agreeing to the wipe that was asked for, so
        # the one server it can possibly apply to is the one /purge ran in --
        # whatever happens to be selected on screen at the time.
        guild = self.bot.get_guild(waiting.guild_id)
        if guild is None:
            return web.json_response(
                {
                    "error": (
                        "the server that request came from is not reachable "
                        "right now, so it cannot be approved"
                    )
                },
                status=409,
            )
        cfg = self._cfg_for(guild)

        if typed_name.strip() != guild.name:
            self.audit.write(
                "purge.approve_denied",
                reason="server name mismatch",
                guild_id=str(guild.id),
            )
            return web.json_response(
                {
                    "error": (
                        f"typed server name does not match. This request came from "
                        f"{guild.name}."
                    )
                },
                status=400,
            )

        if not cfg.get("wipe.enabled"):
            return web.json_response(
                {"error": f"wipe.enabled is false for {guild.name}"}, status=409
            )
        if cfg.get("wipe.dry_run"):
            return web.json_response(
                {
                    "error": (
                        f"wipe.dry_run is still set for {guild.name}; turn it off "
                        "to run for real"
                    )
                },
                status=409,
            )

        approved = self.requests.approve(by="panel")
        if approved is None:
            return web.json_response({"error": "that request expired just now"}, status=409)

        cfg.set("wipe.armed", True)
        cfg.save()

        self._reset_job("execute", guild)
        self._job = asyncio.create_task(
            self._run_job(guild, dry_run=False, actor="panel:purge")
        )
        self.audit.write(
            "purge.approved",
            requester=approved.requester_name,
            requester_id=str(approved.requester_id),
            reason=approved.reason,
            guild_id=str(guild.id),
            guild=guild.name,
        )
        await self._log_to_discord(
            f"Purge requested by {approved.requester_name} was approved in the panel. "
            "The wipe is running now.",
            guild,
        )
        return web.json_response(
            {"started": True, "kind": "execute", "guild_name": guild.name}, status=202
        )

    async def purge_deny(self, request: web.Request) -> web.StreamResponse:
        """Refuse a request. Needs only a valid panel session: saying no is safe."""
        denied = self.requests.deny(by="panel")
        if denied is None:
            return web.json_response({"error": "no purge request is waiting"}, status=409)
        self.audit.write(
            "purge.denied",
            requester=denied.requester_name,
            requester_id=str(denied.requester_id),
            reason=denied.reason,
            guild_id=str(denied.guild_id),
        )
        # Posted back where it was asked for, not wherever the panel is
        # pointing.
        await self._log_to_discord(
            f"Purge requested by {denied.requester_name} was denied in the panel. "
            "Nothing was deleted.",
            self.bot.get_guild(denied.guild_id),
        )
        return web.json_response({"denied": True})

    async def guild_info(self, request: web.Request) -> web.StreamResponse:
        """Categories, channels and roles, so the panel can offer real pickers.

        Every id goes out as a string. A 19-digit snowflake does not survive
        JSON.parse in a browser as a number -- see core/config.py.
        """
        guild = self._guild(request)
        if guild is None:
            return web.json_response(
                {"error": "no server resolved; pick one in the panel"}, status=400
            )

        me = guild.me
        categories = [
            {"id": str(c.id), "name": c.name}
            for c in sorted(guild.categories, key=lambda x: x.position)
        ]
        channels = [
            {
                "id": str(c.id),
                "name": c.name,
                "category": c.category.name if c.category else None,
                "visible": bool(c.permissions_for(me).read_messages) if me else True,
            }
            for c in sorted(
                guild.text_channels,
                key=lambda x: (x.category.position if x.category else -1, x.position),
            )
        ]
        roles = [
            {
                "id": str(r.id),
                "name": r.name,
                "position": r.position,
                "admin": bool(r.permissions.administrator),
                "bot": bool(r.is_bot_managed()),
            }
            for r in sorted(guild.roles, key=lambda x: -x.position)
            if not r.is_default()
        ]
        return web.json_response(
            {
                "guild": {"id": str(guild.id), "name": guild.name},
                "categories": categories,
                "channels": channels,
                "roles": roles,
            }
        )

    async def audit_tail(self, request: web.Request) -> web.StreamResponse:
        limit = min(int(request.query.get("limit", 100)), 1000)
        return web.json_response({"entries": self.audit.tail(limit)})

    # ---- tickets ----

    def _cog(self, name: str) -> Any:
        """A loaded cog, or None. The panel can outlive a cog that failed to
        load, and the tests drive it with a bot that has none at all."""
        getter = getattr(self.bot, "get_cog", None)
        return getter(name) if callable(getter) else None

    @staticmethod
    def _name_for(guild: Any, user_id: Any) -> str | None:
        """A display name for an id, when the member happens to be cached."""
        getter = getattr(guild, "get_member", None)
        if not callable(getter) or not user_id:
            return None
        try:
            member = getter(int(user_id))
        except (TypeError, ValueError):
            return None
        return member.display_name if member is not None else None

    def _actor(self, request: web.Request) -> tuple[int | None, str, str]:
        """Who is acting through the panel: (discord id, name, Discord label).

        The label is what gets written into a Discord message, so it mentions
        the account when there is one and says "the control panel" when the
        Discord gate is off and there is nobody to name.
        """
        entry = self._session_for(request) or {}
        if entry.get("console"):
            return None, "the owner window", "the owner"
        raw = str(entry.get("discord_id") or "")
        uid = int(raw) if raw.isdigit() else None
        name = str(entry.get("discord_name") or raw or "the control panel")
        label = f"<@{uid}> (control panel)" if uid else "the control panel"
        return uid, name, label

    @staticmethod
    def _row_number(value: Any) -> int | None:
        """A ticket number or a row id out of a request, or None if it is not one.

        int() alone is not enough: it raises OverflowError for an infinity,
        and a number too big for SQLite raises again when it is looked up.
        """
        if isinstance(value, bool):
            return None
        try:
            number = int(value)
        except (TypeError, ValueError, OverflowError):
            return None
        return number if 0 < number < 2**63 else None

    def _transcript_path(self, guild_id: Any, number: Any) -> Path:
        return (
            self.data_dir / "transcripts" / str(int(guild_id)) / f"ticket-{int(number):04d}.txt"
        )

    def _ticket_row(self, guild: Any, row: dict[str, Any]) -> dict[str, Any]:
        """A ticket for the browser. Every id goes out as a string."""

        def sid(value: Any) -> str | None:
            return str(value) if value else None

        return {
            "number": row["number"],
            "subject": row.get("subject") or "",
            "status": row["status"],
            "type_id": row.get("type_id"),
            "type_label": row.get("type_label") or "",
            "opener_id": sid(row.get("opener_id")),
            "opener_name": self._name_for(guild, row.get("opener_id")),
            "channel_id": sid(row.get("channel_id")),
            "claimed_by": sid(row.get("claimed_by")),
            "claimed_name": self._name_for(guild, row.get("claimed_by")),
            "closed_by": sid(row.get("closed_by")),
            "close_reason": row.get("close_reason") or "",
            "created_at": row.get("created_at"),
            "closed_at": row.get("closed_at"),
            "answers": row.get("answers") or [],
            "has_transcript": self._transcript_path(row["guild_id"], row["number"]).is_file(),
        }

    def _may_configure(self, request: web.Request) -> bool:
        """Building ticket types and forms is a settings change.

        The Tickets and Applications areas let somebody work the queue. They
        do not let them rewire who sees a ticket or what a form hands out;
        that takes Settings as well.
        """
        return "settings" in self._areas(request)

    async def tickets(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        if guild is None:
            return web.json_response({"tickets": [], "counts": {}, "types": []})
        status = request.query.get("status") or None
        rows = self.store.list_tickets(guild.id, status=status, limit=200)
        return web.json_response(
            {
                "tickets": [self._ticket_row(guild, row) for row in rows],
                "counts": self.store.ticket_counts(guild.id),
                "types": forms.clean_ticket_types(
                    self._cfg_for(guild).get("tickets.types")
                ),
                "can_configure": self._may_configure(request),
            }
        )

    async def tickets_save_types(self, request: web.Request) -> web.StreamResponse:
        if not self._may_configure(request):
            return web.json_response(
                {"error": "changing ticket types needs the Settings area as well"},
                status=403,
            )
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        raw = body.get("types")
        if not isinstance(raw, list):
            return web.json_response({"error": "expected {types: [...]}"}, status=400)
        if len(raw) > forms.MAX_TICKET_TYPES:
            return web.json_response(
                {"error": f"at most {forms.MAX_TICKET_TYPES} ticket types"}, status=400
            )
        for index, item in enumerate(raw, start=1):
            if not isinstance(item, dict) or not str(item.get("label") or "").strip():
                return web.json_response(
                    {"error": f"ticket type {index} needs a name"}, status=400
                )

        cleaned = forms.clean_ticket_types(raw)
        self.cfg.ensure_guild(guild.id, guild.name)
        self.cfg.for_guild(guild.id).set("tickets.types", cleaned)
        self.cfg.save()
        self.audit.write(
            "panel.ticket_types_changed",
            guild_id=str(guild.id),
            types=[entry["id"] for entry in cleaned],
            by=(self._session_for(request) or {}).get("discord_id"),
        )
        return web.json_response({"ok": True, "types": cleaned})

    async def _post_panel_message(
        self, request: web.Request, *, cog_name: str, default_path: str | None, event: str
    ) -> web.StreamResponse:
        """Shared by the ticket and application "post the panel" buttons."""
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        cog = self._cog(cog_name)
        if cog is None:
            return web.json_response(
                {"error": "that part of the bot is not loaded; check the log"}, status=503
            )
        fallback = self._cfg_for(guild).get(default_path) if default_path else None
        channel_id = str(body.get("channel_id") or fallback or "").strip()
        if not channel_id.isdigit():
            return web.json_response({"error": "pick a channel to post in"}, status=400)
        channel = guild.get_channel(int(channel_id))
        if not isinstance(channel, discord.TextChannel):
            return web.json_response(
                {"error": "that is not a text channel in this server"}, status=404
            )
        try:
            message = await cog.post_panel(channel)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except discord.Forbidden:
            return web.json_response(
                {
                    "error": (
                        f"the bot cannot post in #{channel.name}. It needs View "
                        "Channel, Send Messages and Embed Links there."
                    )
                },
                status=403,
            )
        except discord.HTTPException as exc:
            return web.json_response({"error": f"Discord error: {exc}"}, status=502)
        self.audit.write(
            event,
            guild_id=str(guild.id),
            channel_id=str(channel.id),
            by=(self._session_for(request) or {}).get("discord_id"),
        )
        return web.json_response(
            {"ok": True, "channel": channel.name, "message_id": str(message.id)}
        )

    async def tickets_post_panel(self, request: web.Request) -> web.StreamResponse:
        return await self._post_panel_message(
            request,
            cog_name="Tickets",
            default_path="tickets.open_channel_id",
            event="panel.ticket_panel_posted",
        )

    async def tickets_transcript(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        number = self._row_number(request.query.get("number"))
        if number is None:
            return web.json_response({"error": "which ticket?"}, status=400)
        # Built from two integers, so there is no path for a caller to steer.
        path = self._transcript_path(guild.id, number)
        if not path.is_file():
            return web.json_response(
                {"error": "no transcript was saved for that ticket"}, status=404
            )
        text = path.read_text(encoding="utf-8", errors="replace")
        return web.json_response({"number": number, "text": text[:500_000]})

    async def tickets_close(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        number = self._row_number(body.get("number"))
        if number is None:
            return web.json_response({"error": "which ticket?"}, status=400)
        ticket = self.store.ticket_by_number(guild.id, number)
        if ticket is None:
            return web.json_response({"error": "no such ticket"}, status=404)
        if ticket["status"] != "open":
            return web.json_response({"error": "that ticket is already closed"}, status=409)

        reason = str(body.get("reason") or "").strip()[:500]
        uid, name, label = self._actor(request)
        channel_id = ticket.get("channel_id")
        getter = getattr(guild, "get_channel_or_thread", None)
        channel = getter(int(channel_id)) if channel_id and callable(getter) else None
        cog = self._cog("Tickets")

        # Not in the cache is not the same as gone: a thread nobody has
        # written in for a while is archived, and Discord stops listing it.
        # Ask before deciding there is nothing left to close.
        fetcher = getattr(guild, "fetch_channel", None)
        if channel is None and channel_id and cog is not None and callable(fetcher):
            try:
                channel = await fetcher(int(channel_id))
            except discord.NotFound:
                channel = None
            except discord.HTTPException as exc:
                return web.json_response(
                    {
                        "error": (
                            "that ticket's channel could not be reached, so "
                            f"nothing was closed: {exc}"
                        )
                    },
                    status=502,
                )

        self.audit.write(
            "panel.ticket_close",
            guild_id=str(guild.id),
            number=number,
            by=uid or name,
            reason=reason or None,
        )
        if channel is None or cog is None:
            # Nothing left in Discord to close: settle the record so the
            # ticket stops counting against whoever opened it.
            if channel_id:
                self.store.close_ticket(
                    channel_id=int(channel_id),
                    closed_by=uid,
                    reason=reason or "closed from the control panel",
                )
            else:
                self.store.drop_ticket(int(ticket["id"]))
            return web.json_response({"ok": True, "note": "its channel was already gone"})

        # Closing saves a transcript and then waits out the "closing" notice,
        # which is far too long to hold a request open for.
        self._spawn(
            cog.close_channel(
                channel, closed_by_id=uid, reason=reason, closer_label=label
            )
        )
        return web.json_response({"ok": True})

    # ---- applications ----

    def _application_row(self, guild: Any, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": row["id"],
            "number": row["number"],
            "form_id": row.get("form_id"),
            "form_label": row.get("form_label") or "",
            "status": row["status"],
            "applicant_id": str(row["applicant_id"]),
            "applicant_name": self._name_for(guild, row.get("applicant_id")),
            "answers": row.get("answers") or [],
            "created_at": row.get("created_at"),
            "decided_at": row.get("decided_at"),
            "decided_by": str(row["decided_by"]) if row.get("decided_by") else None,
            "decided_name": self._name_for(guild, row.get("decided_by")),
            "decision_reason": row.get("decision_reason") or "",
        }

    async def applications(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        if guild is None:
            return web.json_response({"applications": [], "counts": {}, "forms": []})
        status = request.query.get("status") or None
        rows = self.store.list_applications(guild.id, status=status, limit=200)
        return web.json_response(
            {
                "applications": [self._application_row(guild, row) for row in rows],
                "counts": self.store.application_counts(guild.id),
                "forms": forms.clean_forms(
                    self._cfg_for(guild).get("applications.forms")
                ),
                "can_configure": self._may_configure(request),
                "can_set_roles": "roles" in self._areas(request),
            }
        )

    async def applications_save_forms(self, request: web.Request) -> web.StreamResponse:
        if not self._may_configure(request):
            return web.json_response(
                {"error": "changing application forms needs the Settings area as well"},
                status=403,
            )
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        raw = body.get("forms")
        if not isinstance(raw, list):
            return web.json_response({"error": "expected {forms: [...]}"}, status=400)
        if len(raw) > forms.MAX_FORMS:
            return web.json_response(
                {"error": f"at most {forms.MAX_FORMS} application forms"}, status=400
            )
        for index, item in enumerate(raw, start=1):
            if not isinstance(item, dict) or not str(item.get("label") or "").strip():
                return web.json_response({"error": f"form {index} needs a name"}, status=400)

        cleaned = forms.clean_forms(raw)
        gcfg = self._cfg_for(guild)

        # A form hands out roles when it is accepted, so choosing those roles
        # is handing out roles at one remove. Somebody who may not do that in
        # the Roles tab may not do it here either: without this, an account
        # limited to Applications could add a powerful role to a form, apply,
        # and accept itself. Roles already on a form are left alone, so such
        # an account can still edit the questions around them.
        #
        # The roles a form takes away count as well. Taking a role off
        # somebody is as much a change to who holds what as giving one.
        if "roles" not in self._areas(request):
            before = {
                entry["id"]: entry
                for entry in forms.clean_forms(gcfg.get("applications.forms"))
            }
            for entry in cleaned:
                old = before.get(entry["id"]) or {}
                for key in ("accept_role_ids", "remove_role_ids"):
                    if set(entry[key]) - set(old.get(key) or ()):
                        return web.json_response(
                            {
                                "error": (
                                    "your account cannot choose the roles "
                                    f"'{entry['label']}' gives or takes away; "
                                    "that needs the Roles area"
                                )
                            },
                            status=403,
                        )

        self.cfg.ensure_guild(guild.id, guild.name)
        self.cfg.for_guild(guild.id).set("applications.forms", cleaned)
        self.cfg.save()
        self.audit.write(
            "panel.application_forms_changed",
            guild_id=str(guild.id),
            forms=[entry["id"] for entry in cleaned],
            by=(self._session_for(request) or {}).get("discord_id"),
        )
        return web.json_response({"ok": True, "forms": cleaned})

    async def applications_decide(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        decision = str(body.get("decision") or "")
        if decision not in {"accept", "deny"}:
            return web.json_response({"error": "decision must be accept or deny"}, status=400)
        application_id = self._row_number(body.get("id"))
        if application_id is None:
            return web.json_response({"error": "which application?"}, status=400)
        reason = str(body.get("reason") or "").strip()[:500]
        if (
            decision == "deny"
            and not reason
            and self.cfg.get("applications.deny_reason_required")
        ):
            return web.json_response({"error": "a reason is required to deny"}, status=400)
        cog = self._cog("Applications")
        if cog is None:
            return web.json_response(
                {"error": "the application system is not loaded; check the log"}, status=503
            )

        uid, _name, label = self._actor(request)
        # Nobody marks their own homework. In Discord the Accept button
        # refuses the applicant unless they hold Manage Server; here the
        # equivalent is the Roles area, since an account with that can
        # already choose which roles a form gives out.
        if uid is not None and "roles" not in self._areas(request):
            mine = self.store.application(application_id)
            if mine is not None and int(mine["applicant_id"]) == uid:
                self.audit.write(
                    "panel.application_decide_denied",
                    guild_id=str(guild.id),
                    number=mine.get("number"),
                    by=str(uid),
                    reason="own application",
                )
                return web.json_response(
                    {"error": "you cannot decide your own application"}, status=403
                )
        row, notes = await cog.decide(
            guild,
            application_id,
            accept=decision == "accept",
            decided_id=uid,
            decided_label=label,
            reason=reason,
        )
        if row is None:
            return web.json_response({"error": " ".join(notes)}, status=409)
        return web.json_response(
            {"ok": True, "application": self._application_row(guild, row), "notes": notes}
        )

    async def applications_post_panel(self, request: web.Request) -> web.StreamResponse:
        return await self._post_panel_message(
            request,
            cog_name="Applications",
            # No fallback: the one channel this server has on record is the
            # private review channel, and that is the last place to put a
            # public Apply button by accident.
            default_path=None,
            event="panel.application_panel_posted",
        )

    # ---- staff ----

    def _members_visible(self) -> bool:
        """Whether the bot has the whole member list. See core/staff.py."""
        return bool(getattr(self.bot, "members_intent", False))

    async def _who(self, guild: Any, user_id: int) -> tuple[str | None, bool | None]:
        """A name for an id, and whether they are in the server.

        The cache first. Past that Discord is asked, because without the
        member list the cache holds almost nobody and a roster of bare ids is
        no roster at all. The second answer is None when it is not known.
        """
        member = guild.get_member(user_id)
        if member is not None:
            return member.display_name, True
        key = (int(guild.id), int(user_id))
        cached = self._names.get(key)
        if cached is not None and cached[0] > time.time():
            return cached[1], cached[2]
        fetch = getattr(guild, "fetch_member", None)
        if not callable(fetch):
            return None, None
        name: str | None = None
        present: bool | None = None
        try:
            found = await asyncio.wait_for(fetch(user_id), timeout=4.0)
            name, present = found.display_name, True
        except discord.NotFound:
            present = False
        except (discord.HTTPException, asyncio.TimeoutError):
            # Discord having a bad minute says nothing about the person, so
            # it is not remembered as if it did.
            return None, None
        if len(self._names) > 2000:
            self._names.clear()
        self._names[key] = (time.time() + 600.0, name, present)
        return name, present

    async def _fill_names(self, guild: Any, rows: list[dict[str, Any]]) -> None:
        """Put names on the roster rows the cache could not name.

        Only a handful per request: each one is a call to Discord, and the
        rest are picked up the next time the tab is refreshed.
        """
        budget = 10
        for row in rows:
            if row.get("in_server") is not None:
                continue
            key = (int(guild.id), int(row["id"]))
            cached = self._names.get(key)
            if cached is None or cached[0] <= time.time():
                if budget <= 0:
                    continue
                budget -= 1
            name, present = await self._who(guild, int(row["id"]))
            if name:
                row["name"] = name
            if present is not None:
                row["in_server"] = present

    @staticmethod
    def _staff_target(raw: Any) -> int | None:
        """A Discord user id out of a request, or None if it is not one."""
        if isinstance(raw, bool) or not isinstance(raw, (str, int)):
            return None
        text = str(raw).strip()
        if not (text.isascii() and text.isdigit() and 15 <= len(text) <= 20):
            return None
        return int(text)

    def _staff_record_row(
        self, guild: Any, row: dict[str, Any], settings: dict[str, Any], now: float
    ) -> dict[str, Any]:
        """A line on a staff record for the browser. Every id is a string."""

        def sid(value: Any) -> str | None:
            return str(value) if value else None

        return {
            "id": row["id"],
            "kind": row["kind"],
            "detail": row.get("detail") or "",
            "user_id": str(row["user_id"]),
            "role_id": sid(row.get("role_id")),
            "role_name": row.get("role_name") or "",
            "created_at": row.get("created_at"),
            "created_by": sid(row.get("created_by")),
            "created_name": self._name_for(guild, row.get("created_by"))
            or row.get("created_label"),
            "removed_at": row.get("removed_at"),
            "removed_by": sid(row.get("removed_by")),
            "removed_name": self._name_for(guild, row.get("removed_by"))
            or row.get("removed_label"),
            "remove_reason": row.get("remove_reason") or "",
            # A strike that still counts: not lifted, and not yet expired.
            "counts": staff_book.strike_counts_now(row, settings, now),
        }

    async def staff_list(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        if guild is None:
            return web.json_response(
                {"staff": [], "totals": {}, "days": 30, "settings": {}, "report": {}}
            )
        gcfg = self._cfg_for(guild)
        data = staff_book.roster(
            self.store,
            guild,
            gcfg,
            days=request.query.get("days", 30),
            members_visible=self._members_visible(),
        )
        await self._fill_names(guild, data["staff"])
        settings = staff_book.knobs(self.cfg)
        try:
            last_report = float(self.store.get_meta(f"staff.report.{guild.id}") or 0) or None
        except (TypeError, ValueError):
            last_report = None
        return web.json_response(
            {
                **data,
                "can_configure": self._may_configure(request),
                "can_change_roles": "roles" in self._areas(request),
                "loaded": self._cog("Staff") is not None,
                "report": {
                    "channel_set": bool(gcfg.get("staff.report_channel_id")),
                    "enabled": bool(settings["enabled"] and settings["report_enabled"]),
                    "day": staff_book.DAYS[settings["report_day"]],
                    "hour": settings["report_hour"],
                    "last": last_report,
                },
            }
        )

    async def staff_member(self, request: web.Request) -> web.StreamResponse:
        guild = self._guild(request)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        user_id = self._staff_target(request.query.get("id"))
        if user_id is None:
            return web.json_response({"error": "that is not a Discord user id"}, status=400)

        now = time.time()
        settings = staff_book.knobs(self.cfg)
        counts = staff_book.record_counts(self.store, self.cfg, guild.id, user_id, now=now)
        records = self.store.staff_records(guild.id, user_id=user_id, limit=200)
        name, present = await self._who(guild, user_id)
        if not name:
            # The name they were last recorded under, for somebody who left.
            name = next((r["user_name"] for r in records if r.get("user_name")), None)
        member = guild.get_member(user_id)
        wanted = staff_book.staff_role_ids(self._cfg_for(guild))
        uid, _name, _label = self._actor(request)
        return web.json_response(
            {
                "member": {
                    "id": str(user_id),
                    "name": name,
                    "in_server": present,
                    "roles": [r.name for r in member.roles if r.id in wanted]
                    if member is not None
                    else [],
                },
                "activity": staff_book.activity_for(self.store, guild.id, user_id, now=now),
                "counts": counts,
                "records": [
                    self._staff_record_row(guild, row, settings, now) for row in records
                ],
                "can_change_roles": "roles" in self._areas(request),
                "is_you": uid is not None and uid == user_id,
            }
        )

    def _own_record_refusal(
        self, request: web.Request, guild: Any, user_id: int
    ) -> web.StreamResponse | None:
        """Nobody keeps their own staff record.

        An account that could would be able to lift its own strikes, or write
        itself a promotion. An owner is let through, as an owner is
        everywhere. With the Discord gate off there is nobody to compare
        against, and the password is already the whole of the panel's trust.
        """
        uid, _name, _label = self._actor(request)
        if uid is None or uid != user_id:
            return None
        owners = {str(o) for o in (self.cfg.get("owner_ids") or [])}
        if str(uid) in owners:
            return None
        self.audit.write(
            "panel.staff_record_denied",
            guild_id=str(guild.id),
            by=str(uid),
            reason="own record",
        )
        return web.json_response(
            {"error": "you cannot change your own staff record"}, status=403
        )

    async def staff_add_record(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        user_id = self._staff_target(body.get("user_id"))
        if user_id is None:
            return web.json_response({"error": "that is not a Discord user id"}, status=400)
        kind = body.get("kind")
        if not isinstance(kind, str) or kind not in staff_book.KINDS:
            return web.json_response(
                {"error": "kind must be one of: " + ", ".join(staff_book.KINDS)}, status=400
            )
        detail = body.get("detail")
        if detail is None:
            detail = ""
        if not isinstance(detail, str):
            return web.json_response({"error": "the reason must be text"}, status=400)
        detail = detail.strip()
        if len(detail) > staff_book.DETAIL_LIMIT:
            return web.json_response(
                {"error": f"at most {staff_book.DETAIL_LIMIT} characters"}, status=400
            )

        # A promotion that names a role gives that role, so it takes what the
        # Roles tab takes. Without the role it only writes a line, which the
        # Staff area covers on its own.
        role = None
        raw_role = body.get("role_id")
        if raw_role not in (None, "") and kind in ("promotion", "demotion"):
            if "roles" not in self._areas(request):
                self.audit.write(
                    "panel.staff_record_denied",
                    guild_id=str(guild.id),
                    by=(self._session_for(request) or {}).get("discord_id"),
                    reason="role change without the Roles area",
                )
                return web.json_response(
                    {
                        "error": (
                            "changing a role needs the Roles area; leave the "
                            "role out to only write it down"
                        )
                    },
                    status=403,
                )
            role_id = self._staff_target(raw_role)
            role = guild.get_role(role_id) if role_id is not None else None
            if role is None:
                return web.json_response({"error": "no such role in this server"}, status=404)

        refusal = self._own_record_refusal(request, guild, user_id)
        if refusal is not None:
            return refusal
        cog = self._cog("Staff")
        if cog is None:
            return web.json_response(
                {"error": "the staff system is not loaded; check the log"}, status=503
            )

        uid, name, label = self._actor(request)
        row, notes = await cog.add_record(
            guild,
            user_id,
            kind,
            detail=detail,
            role=role,
            actor_id=uid,
            actor_name=name,
            actor_label=label,
        )
        if row is None:
            return web.json_response({"error": " ".join(notes)}, status=400)
        return web.json_response(
            {
                "ok": True,
                "record": self._staff_record_row(
                    guild, row, staff_book.knobs(self.cfg), time.time()
                ),
                "notes": notes,
            }
        )

    async def staff_remove_record(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        record_id = self._row_number(body.get("id"))
        if record_id is None:
            return web.json_response({"error": "which line?"}, status=400)
        reason = body.get("reason")
        reason = reason.strip()[:500] if isinstance(reason, str) else ""

        existing = self.store.staff_record(record_id)
        if existing is None or int(existing["guild_id"]) != guild.id:
            return web.json_response(
                {"error": "there is no such line on a record in this server"}, status=404
            )
        refusal = self._own_record_refusal(request, guild, int(existing["user_id"]))
        if refusal is not None:
            return refusal
        cog = self._cog("Staff")
        if cog is None:
            return web.json_response(
                {"error": "the staff system is not loaded; check the log"}, status=503
            )

        uid, name, label = self._actor(request)
        row, notes = await cog.lift_record(
            guild,
            record_id,
            reason=reason,
            actor_id=uid,
            actor_name=name,
            actor_label=label,
        )
        if row is None:
            return web.json_response({"error": " ".join(notes)}, status=409)
        return web.json_response(
            {
                "ok": True,
                "record": self._staff_record_row(
                    guild, row, staff_book.knobs(self.cfg), time.time()
                ),
                "notes": notes,
            }
        )

    async def staff_send_report(self, request: web.Request) -> web.StreamResponse:
        body = await self._body(request)
        guild = self._guild(request, body)
        if guild is None:
            return web.json_response({"error": "no server selected"}, status=400)
        cog = self._cog("Staff")
        if cog is None:
            return web.json_response(
                {"error": "the staff system is not loaded; check the log"}, status=503
            )
        ok, text = await cog.send_report(guild)
        if not ok:
            return web.json_response({"error": text}, status=400)
        self.audit.write(
            "panel.staff_report_sent",
            guild_id=str(guild.id),
            by=(self._session_for(request) or {}).get("discord_id"),
        )
        return web.json_response({"ok": True, "channel": text})

    # ---- lifecycle ----

    def build_app(self) -> web.Application:
        app = web.Application(middlewares=[self._guard])
        app.router.add_get("/", self.index)
        app.router.add_post("/api/login", self.login)
        app.router.add_get("/api/auth-info", self.auth_info)
        app.router.add_get("/auth/discord", self.auth_start)
        app.router.add_get("/auth/callback", self.auth_callback)
        app.router.add_get("/api/users", self.list_users)
        app.router.add_post("/api/users", self.add_user)
        app.router.add_post("/api/users/remove", self.remove_user)
        app.router.add_post("/api/users/areas", self.set_user_areas)
        app.router.add_get("/api/roles", self.list_roles)
        app.router.add_get("/api/members", self.list_members)
        app.router.add_post("/api/roles/assign", self.assign_role)
        app.router.add_get("/api/permissions", self.list_permissions)
        app.router.add_post("/api/roles/create", self.create_role)
        app.router.add_post("/api/logout", self.logout)
        app.router.add_get("/api/status", self.status)
        app.router.add_get("/api/config", self.get_config)
        app.router.add_post("/api/config", self.patch_config)
        app.router.add_post("/api/wipe/password", self.set_wipe_password)
        app.router.add_post("/api/wipe/dryrun", self.wipe_dryrun)
        app.router.add_post("/api/wipe/arm", self.wipe_arm)
        app.router.add_post("/api/wipe/disarm", self.wipe_disarm)
        app.router.add_post("/api/wipe/code", self.wipe_code)
        app.router.add_post("/api/wipe/confirm-code", self.wipe_confirm_code)
        app.router.add_post("/api/wipe/execute", self.wipe_execute)
        app.router.add_get("/api/wipe/progress", self.wipe_progress)
        app.router.add_post("/api/wipe/cancel", self.wipe_cancel)
        app.router.add_post("/api/purge/approve", self.purge_approve)
        app.router.add_post("/api/purge/deny", self.purge_deny)
        app.router.add_get("/api/guild", self.guild_info)
        app.router.add_get("/api/audit", self.audit_tail)
        app.router.add_get("/api/tickets", self.tickets)
        app.router.add_post("/api/tickets/types", self.tickets_save_types)
        app.router.add_post("/api/tickets/panel", self.tickets_post_panel)
        app.router.add_get("/api/tickets/transcript", self.tickets_transcript)
        app.router.add_post("/api/tickets/close", self.tickets_close)
        app.router.add_get("/api/applications", self.applications)
        app.router.add_post("/api/applications/forms", self.applications_save_forms)
        app.router.add_post("/api/applications/decide", self.applications_decide)
        app.router.add_post("/api/applications/panel", self.applications_post_panel)
        app.router.add_get("/api/staff", self.staff_list)
        app.router.add_get("/api/staff/member", self.staff_member)
        app.router.add_post("/api/staff/record", self.staff_add_record)
        app.router.add_post("/api/staff/record/remove", self.staff_remove_record)
        app.router.add_post("/api/staff/report", self.staff_send_report)
        self.owner.add_routes(app)
        self.security.add_routes(app)
        self.branding.add_routes(app)
        app.router.add_static("/static/", STATIC_DIR, show_index=False)
        return app

    async def start(self) -> str:
        host = str(self.cfg.get("panel.host") or "127.0.0.1")
        port = int(self.cfg.get("panel.port") or 8787)

        if host not in _ALLOWED_HOSTS and os.getenv("PANEL_ALLOW_REMOTE") != "1":
            raise RuntimeError(
                f"panel.host is {host!r}. This panel can empty a Discord server, so it "
                "refuses to listen anywhere but loopback. Set PANEL_ALLOW_REMOTE=1 only "
                "if you genuinely understand the consequences."
            )

        self._runner = web.AppRunner(self.build_app(), access_log=None)
        await self._runner.setup()
        site = web.TCPSite(self._runner, host, port)
        await site.start()
        url = f"http://{host}:{port}/"
        self.audit.write("panel.started", url=url)
        return url

    async def stop(self) -> None:
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
