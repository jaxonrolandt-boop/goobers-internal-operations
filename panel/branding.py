"""The bot's look in each server: everything under /api/branding.

Discord keeps a profile for the bot in every server it is in, on top of its
account's own: a nickname, a picture and a banner that only that server
sees. The Settings tab sets them here, one server at a time, so the same bot
can go by a different name and face in each server it serves.

Nothing is stored on this side. Discord holds the profile, and asking it is
the only way to know what a server sees. Going back to the default is
clearing the server's own value, which leaves the account's showing through.

The account's own name and picture, which every server without its own
sees, are changed in Discord's Developer Portal, not here.
"""
from __future__ import annotations

import asyncio
import base64
from typing import Any

import discord
from aiohttp import web

PREFIX = "/api/branding"

# Discord's longest nickname.
NICK_MAX = 32
# Discord turns larger pictures down, and nothing needs more.
IMAGE_MAX = 8 * 1024 * 1024
# What Discord takes for a profile picture or banner.
IMAGE_KINDS = ("avatar", "banner")
# Long enough for a slow upload, short enough that a request does not hang
# while Discord makes the bot wait out a rate limit.
DISCORD_TIMEOUT = 45.0
# Preview sizes: enough for the panel, small enough to send inline.
PREVIEW_SIZE = {"avatar": 256, "banner": 600}


def image_type(data: bytes) -> str | None:
    """The image's type from its first bytes, or None if Discord would not
    take it. The name and the browser's label are not trusted: only what
    the file actually starts with."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if len(data) >= 12 and data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def data_url(data: bytes | None) -> str | None:
    """An image the panel can show as it is, without fetching anything from
    Discord's servers. The panel's own rules allow images from itself and
    from data: URLs and nothing else."""
    if not data:
        return None
    kind = image_type(data)
    if kind is None:
        return None
    return f"data:{kind};base64,{base64.b64encode(data).decode('ascii')}"


def nick_problem(nick: str) -> str | None:
    if len(nick) > NICK_MAX:
        return f"a name in a server can be {NICK_MAX} characters at most"
    if any(ord(ch) < 32 for ch in nick):
        return "the name cannot have line breaks or other control characters"
    return None


def may_rename(me: Any) -> bool:
    """Whether Discord lets the bot set its own nickname in this server.
    discord.py counts Administrator as every permission already; a stand-in
    or a partial member might not, so it is checked for as well."""
    perms = getattr(me, "guild_permissions", None)
    return bool(perms is not None and (perms.administrator or perms.change_nickname))


def _refuse(text: str, status: int = 400) -> web.Response:
    return web.json_response({"error": text}, status=status)


class TooLarge(Exception):
    pass


class BrandingPanel:
    def __init__(self, panel: Any) -> None:
        self.panel = panel
        self.bot = panel.bot
        self.audit = panel.audit

    # ---- what a server sees ----

    @staticmethod
    async def _picture(asset: Any, size: int) -> str | None:
        """An asset's bytes as a data URL, or None when there is none or
        Discord's image server does not answer. A preview is not worth
        failing the whole tab over."""
        if asset is None:
            return None
        try:
            sized = asset.with_size(size) if hasattr(asset, "with_size") else asset
            return data_url(await asyncio.wait_for(sized.read(), timeout=15.0))
        except (discord.DiscordException, OSError, ValueError, asyncio.TimeoutError):
            return None

    async def _profile(self, guild: Any, me: Any) -> dict[str, Any]:
        user = getattr(self.bot, "user", None)
        account_name = str(getattr(user, "global_name", None) or getattr(user, "name", None) or "")
        account_avatar = getattr(user, "display_avatar", None)
        own_avatar = getattr(me, "guild_avatar", None)
        own_banner = getattr(me, "guild_banner", None)
        account_pic, avatar, banner = await asyncio.gather(
            self._picture(account_avatar, PREVIEW_SIZE["avatar"]),
            self._picture(own_avatar, PREVIEW_SIZE["avatar"]),
            self._picture(own_banner, PREVIEW_SIZE["banner"]),
        )
        return {
            "guild": {"id": str(guild.id), "name": guild.name},
            "account": {"name": account_name, "avatar": account_pic},
            "nick": str(getattr(me, "nick", None) or ""),
            "avatar": avatar,
            "has_avatar": own_avatar is not None,
            "banner": banner,
            "has_banner": own_banner is not None,
            "can_rename": may_rename(me),
            "limits": {"nick": NICK_MAX, "image_bytes": IMAGE_MAX},
        }

    def _target(self, request: web.Request, body: dict[str, Any] | None = None) -> tuple[Any, Any]:
        guild = self.panel._guild(request, body)
        if guild is None:
            return None, None
        return guild, getattr(guild, "me", None)

    async def status(self, request: web.Request) -> web.StreamResponse:
        guild, me = self._target(request)
        if guild is None:
            return _refuse("no server selected")
        if me is None:
            return _refuse("the bot is not in that server right now", 409)
        return web.json_response(await self._profile(guild, me))

    # ---- changing it ----

    def _who(self, request: web.Request) -> tuple[str | None, str]:
        """Who did it, for the audit log here and the one in Discord."""
        uid, name, _label = self.panel._actor(request)
        if uid:
            return str(uid), f"changed from the control panel by {name}"
        if name == "the owner window":
            return None, "changed from the owner window"
        return None, "changed from the control panel"

    async def _edit(self, request: web.Request, guild: Any, me: Any, what: str,
                    changes: dict[str, Any], *, note: str = "") -> web.StreamResponse:
        by, reason = self._who(request)
        try:
            updated = await asyncio.wait_for(me.edit(**changes, reason=reason[:500]), timeout=DISCORD_TIMEOUT)
        except asyncio.TimeoutError:
            return _refuse(
                "Discord did not answer in time. It may be limiting how often the bot's "
                "profile can change: try again in a few minutes.", 504)
        except discord.Forbidden:
            if what == "name":
                return _refuse(
                    "Discord would not let the bot change its own name here. Give its role "
                    "Change Nickname in Server Settings, then Roles.", 403)
            return _refuse("Discord refused to change the bot's profile in this server.", 403)
        except discord.HTTPException as exc:
            if exc.status == 429:
                return _refuse(
                    "Discord is limiting how often the bot's profile can change. Try again "
                    "in a few minutes.", 429)
            detail = " ".join(str(exc.text or "").split()) or f"error {exc.status}"
            return _refuse(f"Discord turned it down: {detail[:300]}", 502)
        except ValueError as exc:
            return _refuse(str(exc) or "Discord does not take that kind of image")
        self.audit.write("panel.branding", guild_id=str(guild.id), what=what,
                         change=note, by=by)
        return web.json_response(await self._profile(guild, updated if updated is not None else me))

    async def set_name(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        guild, me = self._target(request, body)
        if guild is None:
            return _refuse("no server selected")
        if me is None:
            return _refuse("the bot is not in that server right now", 409)
        raw = body.get("nick")
        if raw is not None and not isinstance(raw, str):
            return _refuse("the name must be text")
        nick = (raw or "").strip()
        problem = nick_problem(nick)
        if problem:
            return _refuse(problem)
        if not may_rename(me):
            return _refuse(
                "The bot cannot change its own name in this server. Give its role Change "
                "Nickname in Server Settings, then Roles.", 403)
        note = f"name set to {nick}" if nick else "name back to the default"
        # None clears it, and the account's own name shows again.
        return await self._edit(request, guild, me, "name", {"nick": nick or None}, note=note)

    async def set_image(self, request: web.Request) -> web.StreamResponse:
        """The picture or banner, sent as the file's own bytes rather than in
        JSON, so a large one is not half as large again in base64 and can be
        counted as it arrives."""
        kind = str(request.query.get("kind") or "")
        if kind not in IMAGE_KINDS:
            return _refuse("kind must be avatar or banner")
        guild, me = self._target(request)
        if guild is None:
            return _refuse("no server selected")
        if me is None:
            return _refuse("the bot is not in that server right now", 409)
        try:
            data = await self._read_upload(request)
        except TooLarge:
            return _refuse(f"that image is larger than {IMAGE_MAX // (1024 * 1024)} MB", 413)
        if not data:
            return _refuse("no image was sent")
        if image_type(data) is None:
            return _refuse("that is not a PNG, JPEG, GIF or WebP image")
        label = "picture" if kind == "avatar" else "banner"
        return await self._edit(request, guild, me, kind, {kind: data},
                                note=f"new {label}, {len(data) // 1024 or 1} KB")

    async def reset_image(self, request: web.Request) -> web.StreamResponse:
        body = await self.panel._body(request)
        kind = str(body.get("kind") or "")
        if kind not in IMAGE_KINDS:
            return _refuse("kind must be avatar or banner")
        guild, me = self._target(request, body)
        if guild is None:
            return _refuse("no server selected")
        if me is None:
            return _refuse("the bot is not in that server right now", 409)
        label = "picture" if kind == "avatar" else "banner"
        return await self._edit(request, guild, me, kind, {kind: None},
                                note=f"{label} back to the default")

    @staticmethod
    async def _read_upload(request: web.Request) -> bytes:
        """The body, refused as soon as it passes the limit instead of after
        the whole of it has been taken in."""
        declared = request.content_length
        if declared is not None and declared > IMAGE_MAX:
            raise TooLarge
        chunks: list[bytes] = []
        size = 0
        async for chunk in request.content.iter_chunked(64 * 1024):
            size += len(chunk)
            if size > IMAGE_MAX:
                raise TooLarge
            chunks.append(chunk)
        return b"".join(chunks)

    def add_routes(self, app: web.Application) -> None:
        app.router.add_get(PREFIX, self.status)
        app.router.add_post(PREFIX + "/name", self.set_name)
        app.router.add_post(PREFIX + "/image", self.set_image)
        app.router.add_post(PREFIX + "/reset", self.reset_image)
