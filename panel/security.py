"""The Security tab: everything under /api/security.

What it shows: whether the anti-raid and the anti-nuke can do their job (the
member list, the bot's permissions, where its role sits), the lockdown if
there is one, whether the strict hours are on, and the anti-nuke's recent
alerts. What it does: start and end a lockdown, kick the accounts that joined
in a raid, let somebody the anti-nuke stopped go (their roles back and their
timeout lifted), and send a test alert.

The work itself is done by cogs/security.py, the same code the buttons on
the alerts in Discord run, so the two can never disagree. Settings are saved
through /api/config, which asks for the Security area for these paths.
"""
from __future__ import annotations

from typing import Any

from aiohttp import web

from core import guard

PREFIX = "/api/security"


def _refuse(text: str, status: int = 400) -> web.Response:
    return web.json_response({"error": text}, status=status)


def _sid(value: Any) -> str | None:
    return str(value) if value else None


class SecurityPanel:
    def __init__(self, panel: Any) -> None:
        self.panel = panel
        self.bot = panel.bot
        self.cfg = panel.cfg
        self.store = panel.store
        self.audit = panel.audit

    def _cog(self) -> Any:
        return self.panel._cog("Security")

    def _by(self, request: web.Request) -> str:
        """Who did it, as written into the alert and the audit log."""
        uid, name, _label = self.panel._actor(request)
        if uid is None and name == "the owner window":
            return "the owner window"
        return f"{name} ({uid}), from the panel" if uid else "the control panel"

    def _lockdown(self, row: dict[str, Any] | None, joined: int | None = None) -> dict[str, Any] | None:
        if row is None:
            return None
        if joined is None:
            joined = len(self.store.raid_joins(row["id"]))
        return {
            "id": str(row["id"]),
            "started_at": row.get("started_at"),
            "started_by": row.get("started_by") or "",
            "reason": row.get("reason") or "",
            "ends_at": row.get("ends_at"),
            "ended_at": row.get("ended_at"),
            "ended_by": row.get("ended_by") or "",
            "talk_locked": bool(row.get("removed_perms")),
            "invites_paused": bool(row.get("invites_paused")),
            "joined": int(joined),
            "kicked": int(row.get("kicked") or 0),
        }

    def _incident(self, guild: Any, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": str(row["id"]),
            "user_id": _sid(row.get("user_id")),
            "user_name": row.get("user_name") or self.panel._name_for(guild, row.get("user_id")),
            "what": guard.INCIDENT_WORDS.get(row.get("what") or "", row.get("what") or ""),
            "instant": (row.get("what") or "") not in guard.NUKE_CHECKS,
            "count": row.get("count"),
            "at": row.get("at"),
            "action": row.get("action"),
            "roles": len(row.get("role_ids") or []),
            "problem": row.get("problem") or "",
            "restored_at": row.get("restored_at"),
            "restored_by": row.get("restored_by") or "",
            "timeout_until": row.get("timeout_until"),
            "undone": row.get("undone") or "",
        }

    @staticmethod
    def _channel_name(guild: Any, value: Any) -> str | None:
        try:
            channel = guild.get_channel(int(value)) if value else None
        except (TypeError, ValueError):
            channel = None
        return getattr(channel, "name", None)

    # ---- reading ----

    async def status(self, request: web.Request) -> web.StreamResponse:
        guild = self.panel._guild(request)
        if guild is None:
            return _refuse("Pick a server first.")
        cog = self._cog()
        gcfg = self.panel._cfg_for(guild)
        active = self.store.active_lockdown(guild.id)
        alert_id = guard.alert_channel_id(gcfg)
        return web.json_response(
            {
                "running": cog is not None,
                "members_intent": bool(getattr(self.bot, "members_intent", False)),
                "raid_enabled": bool(gcfg.get("security.raid_enabled")),
                "nuke_enabled": bool(gcfg.get("security.nuke_enabled")),
                "strict_now": guard.strict_now(self.cfg),
                "alert_channel": self._channel_name(guild, alert_id),
                "alert_is_fallback": bool(alert_id) and not gcfg.get("security.alert_channel_id"),
                "log_channel": self._channel_name(guild, gcfg.get("logs.channel_id")),
                "checks": cog.checks(guild) if cog is not None else [],
                "lockdown": self._lockdown(active),
                "lockdowns": [
                    self._lockdown(row, row.get("joined"))
                    for row in self.store.recent_lockdowns(guild.id, 5)
                ],
                "incidents": [
                    self._incident(guild, row) for row in self.store.recent_nuke_incidents(guild.id, 20)
                ],
            }
        )

    # ---- doing ----

    async def lockdown(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        cog = self._cog()
        if cog is None:
            return _refuse("The security part of the bot is not running.", 503)
        action = str(body.get("action") or "")
        by = self._by(request)
        if action == "start":
            reason = str(body.get("reason") or "").strip()[:300] or "started by hand"
            out = await cog.start_lockdown(guild, by=by, reason=reason)
            if out.get("already"):
                return _refuse("The server is already locked down.", 409)
            return web.json_response(
                {"ok": True, "problems": out["problems"], "lockdown": self._lockdown(out["lockdown"])}
            )
        if action == "end":
            out = await cog.end_lockdown(guild, by=by)
            if out is None:
                return _refuse("The server is not locked down.", 409)
            return web.json_response({"ok": True, "problems": out["problems"]})
        return _refuse('Say "start" or "end".')

    async def kick(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        cog = self._cog()
        if cog is None:
            return _refuse("The security part of the bot is not running.", 503)
        lockdown_id = self.panel._row_number(body.get("lockdown_id"))
        if lockdown_id is None:
            return _refuse("Which lockdown?")
        out = await cog.kick_raiders(guild, lockdown_id, by=self._by(request))
        if not out.get("ok"):
            return _refuse(out.get("error") or "Nothing was done.")
        return web.json_response({**out, "text": cog.kick_words(out)})

    async def restore(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        cog = self._cog()
        if cog is None:
            return _refuse("The security part of the bot is not running.", 503)
        incident_id = self.panel._row_number(body.get("incident_id"))
        if incident_id is None:
            return _refuse("Which alert?")
        out = await cog.give_roles_back(guild, incident_id, by=self._by(request))
        if not out.get("ok"):
            return _refuse(out.get("error") or "Nothing was done.")
        return web.json_response(out)

    async def test(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild = self.panel._guild(request, body)
        if guild is None:
            return _refuse("Pick a server first.")
        cog = self._cog()
        if cog is None:
            return _refuse("The security part of the bot is not running.", 503)
        ok, text = await cog.test_alert(guild, self._by(request))
        if not ok:
            return _refuse(text)
        self.audit.write("security.test_alert", guild_id=str(guild.id), by=self._by(request))
        return web.json_response({"ok": True, "channel": text})

    def add_routes(self, app: web.Application) -> None:
        app.router.add_get(PREFIX, self.status)
        app.router.add_post(PREFIX + "/lockdown", self.lockdown)
        app.router.add_post(PREFIX + "/kick", self.kick)
        app.router.add_post(PREFIX + "/restore", self.restore)
        app.router.add_post(PREFIX + "/test", self.test)
