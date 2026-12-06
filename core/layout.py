"""Snapshots of a server's layout, and rebuilding from one.

A snapshot is every role (name, colour, permissions, who held it), every
category and channel (name, type, place, topic, permission overwrites), as
JSON under data/layouts/<server id>/. One is taken a day, and on demand.

Rebuilding puts back what is *missing*: roles and channels in the snapshot
that the server no longer has -- neither the same one, nor one of the same
name (and, for a channel, the same kind in the same category). It never
deletes anything and never changes what is still there, so running it on a
healthy server does nothing, and running it twice does nothing the second
time, even though what it made the first time has new ids. A role it recreates goes back
to the members who held it, as far as the snapshot knew who they were.

What it cannot bring back: messages, threads, emoji, webhooks and invites --
a snapshot holds none of them -- and anything at or above the bot's own role,
which Discord will not let the bot create there.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Callable

import discord

FOLDER = "layouts"
VERSION = 1
# The id of a snapshot is the moment it was taken, which sorts by itself.
_ID = re.compile(r"^\d{8}-\d{6}(?:-\d{1,3})?$")
# Discord's own word for each kind of channel -> the one kept here.
_KINDS = {
    discord.ChannelType.category: "category",
    discord.ChannelType.text: "text",
    discord.ChannelType.news: "news",
    discord.ChannelType.voice: "voice",
    discord.ChannelType.stage_voice: "stage",
    discord.ChannelType.forum: "forum",
}


def count(n: int, word: str) -> str:
    """'1 role', '3 roles'."""
    return f"{n} {word}{'' if n == 1 else 's'}"


def folder(data_dir: Path, guild_id: Any) -> Path:
    return Path(data_dir) / FOLDER / str(int(guild_id))


def _kind(channel: Any) -> str:
    return _KINDS.get(getattr(channel, "type", None), "other")


def _overwrites(channel: Any) -> list[dict[str, Any]]:
    out = []
    for target, overwrite in channel.overwrites.items():
        is_role = isinstance(target, discord.Role) or getattr(target, "type", None) is discord.Role
        allow, deny = overwrite.pair()
        out.append(
            {"id": str(target.id), "kind": "role" if is_role else "member", "allow": allow.value, "deny": deny.value}
        )
    return out


def capture(guild: Any, *, members_known: bool) -> dict[str, Any]:
    """The server as it is now. members_known says whether the bot can see
    the whole member list, and so whether who held a role means anything."""
    roles = []
    for role in guild.roles:
        everyone = role.is_default()
        roles.append(
            {
                "id": str(role.id),
                "name": role.name,
                "colour": role.colour.value,
                "permissions": role.permissions.value,
                "hoist": bool(role.hoist),
                "mentionable": bool(role.mentionable),
                "position": role.position,
                "managed": bool(role.managed),
                "everyone": everyone,
                "members": [] if everyone or not members_known else sorted(str(m.id) for m in role.members),
            }
        )
    channels = []
    for channel in guild.channels:
        kind = _kind(channel)
        entry: dict[str, Any] = {
            "id": str(channel.id),
            "name": channel.name,
            "kind": kind,
            "position": channel.position,
            "parent_id": str(channel.category_id) if getattr(channel, "category_id", None) else None,
            "overwrites": _overwrites(channel),
        }
        if kind in ("text", "news", "forum"):
            entry["topic"] = getattr(channel, "topic", None) or ""
            entry["nsfw"] = bool(getattr(channel, "nsfw", False))
            entry["slowmode"] = int(getattr(channel, "slowmode_delay", 0) or 0)
        if kind in ("voice", "stage"):
            entry["bitrate"] = int(getattr(channel, "bitrate", 64000) or 64000)
            entry["user_limit"] = int(getattr(channel, "user_limit", 0) or 0)
        channels.append(entry)
    return {
        "version": VERSION,
        "guild_id": str(guild.id),
        "guild_name": guild.name,
        "taken_at": time.time(),
        "members_known": bool(members_known),
        "roles": roles,
        "channels": channels,
    }


# ---- on disk ----

def save(data_dir: Path, snap: dict[str, Any], *, now: dt.datetime | None = None) -> str:
    """Write a snapshot. Returns its id."""
    where = folder(data_dir, snap["guild_id"])
    where.mkdir(parents=True, exist_ok=True)
    stamp = (now or dt.datetime.now()).strftime("%Y%m%d-%H%M%S")
    snap_id, n = stamp, 1
    while (where / f"{snap_id}.json").exists():
        n += 1
        snap_id = f"{stamp}-{n}"
    tmp = where / f"{snap_id}.json.tmp"
    tmp.write_text(json.dumps(snap, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, where / f"{snap_id}.json")
    return snap_id


def load(data_dir: Path, guild_id: Any, snap_id: str) -> dict[str, Any] | None:
    if not _ID.match(str(snap_id or "")):
        return None
    try:
        data = json.loads((folder(data_dir, guild_id) / f"{snap_id}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or str(data.get("guild_id")) != str(int(guild_id)):
        return None
    return data


def listing(data_dir: Path, guild_id: Any) -> list[dict[str, Any]]:
    """Every snapshot of one server, newest first, without the bulk."""
    out = []
    where = folder(data_dir, guild_id)
    if not where.is_dir():
        return out
    for path in sorted(where.glob("*.json"), reverse=True):
        if not _ID.match(path.stem):
            continue
        snap = load(data_dir, guild_id, path.stem)
        if snap is None:
            continue
        roles = [r for r in snap.get("roles") or [] if not r.get("everyone") and not r.get("managed")]
        out.append(
            {
                "id": path.stem,
                "taken_at": snap.get("taken_at"),
                "roles": len(roles),
                "channels": len(snap.get("channels") or []),
                "holders": sum(len(r.get("members") or []) for r in roles),
                "members_known": bool(snap.get("members_known")),
                "size": path.stat().st_size,
            }
        )
    return out


def prune(data_dir: Path, guild_id: Any, keep: int) -> int:
    where = folder(data_dir, guild_id)
    if not where.is_dir():
        return 0
    paths = sorted((p for p in where.glob("*.json") if _ID.match(p.stem)), reverse=True)
    removed = 0
    for path in paths[max(1, int(keep)):]:
        try:
            path.unlink()
            removed += 1
        except OSError:
            continue
    return removed


def newest_at(data_dir: Path, guild_id: Any) -> float | None:
    """When the newest snapshot was written, from the file itself."""
    where = folder(data_dir, guild_id)
    if not where.is_dir():
        return None
    times = [p.stat().st_mtime for p in where.glob("*.json") if _ID.match(p.stem)]
    return max(times) if times else None


# ---- comparing ----

def rebuildable_roles(snap: dict[str, Any]) -> list[dict[str, Any]]:
    """Roles a rebuild could create: not @everyone, not a bot's own role."""
    return [r for r in snap.get("roles") or [] if not r.get("everyone") and not r.get("managed")]


def _channel_keys(layout_: dict[str, Any]) -> dict[str, tuple[str, str, str]]:
    """Each channel's id -> (kind, name, its category's name)."""
    channels = layout_.get("channels") or []
    names = {c["id"]: c["name"] for c in channels if c.get("kind") == "category"}
    return {
        c["id"]: (c.get("kind") or "", c["name"], names.get(c.get("parent_id") or "", ""))
        for c in channels
    }


def compare(snap: dict[str, Any], now: dict[str, Any]) -> dict[str, Any]:
    """What the snapshot has that the server does not.

    Matched by id, and failing that by name: a role or channel a rebuild has
    already put back has a new id, and must not be made a second time.
    """
    have_role_ids = {r["id"] for r in now.get("roles") or []}
    have_role_names = {r["name"] for r in now.get("roles") or [] if not r.get("managed")}
    now_keys = _channel_keys(now)
    have_channels = set(now_keys)
    have_channel_keys = set(now_keys.values())
    snap_keys = _channel_keys(snap)
    roles = [
        r
        for r in rebuildable_roles(snap)
        if r["id"] not in have_role_ids and r["name"] not in have_role_names
    ]
    channels = [
        c
        for c in snap.get("channels") or []
        if c["id"] not in have_channels
        and snap_keys[c["id"]] not in have_channel_keys
        and c.get("kind") != "other"
    ]
    return {
        "roles": [{"id": r["id"], "name": r["name"], "holders": len(r.get("members") or [])} for r in roles],
        "channels": [{"id": c["id"], "name": c["name"], "kind": c["kind"]} for c in channels],
    }


# ---- rebuilding ----

Say = Callable[[str], Awaitable[None] | None]


async def _say(say: Say | None, text: str) -> None:
    if say is None:
        return
    result = say(text)
    if hasattr(result, "__await__"):
        await result  # type: ignore[misc]


async def rebuild(
    guild: Any,
    snap: dict[str, Any],
    *,
    members_known: bool,
    reason: str,
    say: Say | None = None,
) -> dict[str, Any]:
    """Put back what is missing. Returns counts, and the problems met."""
    current = capture(guild, members_known=members_known)
    missing = compare(snap, current)
    want_roles = {r["id"] for r in missing["roles"]}
    want_channels = {c["id"] for c in missing["channels"]}
    report: dict[str, Any] = {
        "roles": 0,
        "channels": 0,
        "given": 0,
        "problems": [],
    }
    problems: list[str] = report["problems"]
    me = guild.me
    mine = me.guild_permissions if me is not None else discord.Permissions.none()
    top = me.top_role.position if me is not None else 0

    # Roles first, lowest first, so they stack in their old order.
    made: dict[str, Any] = {}
    made_channels: dict[str, Any] = {}
    roles = sorted(
        (r for r in rebuildable_roles(snap) if r["id"] in want_roles), key=lambda r: int(r.get("position") or 0)
    )
    for spec in roles:
        perms = int(spec.get("permissions") or 0)
        if not mine.administrator and perms & ~mine.value:
            perms &= mine.value
            problems.append(f"@{spec['name']}: made without permissions the bot does not have itself.")
        try:
            role = await guild.create_role(
                name=spec["name"],
                permissions=discord.Permissions(perms),
                colour=discord.Colour(int(spec.get("colour") or 0)),
                hoist=bool(spec.get("hoist")),
                mentionable=bool(spec.get("mentionable")),
                reason=reason,
            )
        except discord.HTTPException as exc:
            problems.append(f"@{spec['name']}: could not be made ({type(exc).__name__}).")
            continue
        made[spec["id"]] = role
        report["roles"] += 1
        await _say(say, f"Made the role @{spec['name']}.")

    if made:
        # Back to their old places, as far as the bot's own role allows.
        positions = {}
        for spec in roles:
            role = made.get(spec["id"])
            if role is not None:
                positions[role] = max(1, min(int(spec.get("position") or 1), top - 1))
        try:
            await guild.edit_role_positions(positions=positions, reason=reason)
        except (discord.HTTPException, TypeError, ValueError):
            problems.append("The new roles could not all be put back in their old order. Drag them into place.")

    snap_role_names = {r["id"]: r["name"] for r in snap.get("roles") or []}

    def role_for(old_id: str) -> Any:
        if old_id in made:
            return made[old_id]
        if old_id == str(guild.id):
            return guild.default_role
        found = guild.get_role(int(old_id))
        if found is not None:
            return found
        # Put back by an earlier rebuild, under a new id.
        name = snap_role_names.get(old_id)
        return next((r for r in guild.roles if r.name == name and not r.managed), None)

    snap_channel_names = {c["id"]: c["name"] for c in snap.get("channels") or [] if c.get("kind") == "category"}

    def category_for(old_id: str) -> Any:
        if old_id in made_channels:
            return made_channels[old_id]
        found = guild.get_channel(int(old_id))
        if found is not None:
            return found
        name = snap_channel_names.get(old_id)
        return next(
            (c for c in guild.channels
             if c.name == name and getattr(c, "type", None) == discord.ChannelType.category),
            None,
        )

    def overwrites_for(spec: dict[str, Any], with_members: bool) -> dict[Any, discord.PermissionOverwrite]:
        out: dict[Any, discord.PermissionOverwrite] = {}
        for ow in spec.get("overwrites") or []:
            pair = discord.PermissionOverwrite.from_pair(
                discord.Permissions(int(ow.get("allow") or 0)), discord.Permissions(int(ow.get("deny") or 0))
            )
            if ow.get("kind") == "role":
                target = role_for(str(ow["id"]))
                if target is not None:
                    out[target] = pair
            elif with_members:
                member = guild.get_member(int(ow["id"]))
                out[member if member is not None else discord.Object(int(ow["id"]))] = pair
        return out

    async def create(spec: dict[str, Any], parent: Any) -> Any:
        kind = spec["kind"]
        common: dict[str, Any] = {"reason": reason, "position": int(spec.get("position") or 0)}
        for with_members in (True, False):
            common["overwrites"] = overwrites_for(spec, with_members)
            try:
                if kind == "category":
                    return await guild.create_category(spec["name"], **common)
                if kind in ("text", "news"):
                    return await guild.create_text_channel(
                        spec["name"],
                        category=parent,
                        news=kind == "news",
                        topic=spec.get("topic") or "",
                        nsfw=bool(spec.get("nsfw")),
                        slowmode_delay=int(spec.get("slowmode") or 0),
                        **common,
                    )
                if kind == "voice":
                    return await guild.create_voice_channel(
                        spec["name"],
                        category=parent,
                        bitrate=min(int(spec.get("bitrate") or 64000), int(getattr(guild, "bitrate_limit", 96000))),
                        user_limit=int(spec.get("user_limit") or 0),
                        **common,
                    )
                if kind == "stage":
                    return await guild.create_stage_channel(spec["name"], category=parent, **common)
                if kind == "forum":
                    return await guild.create_forum(
                        spec["name"],
                        category=parent,
                        topic=spec.get("topic") or "",
                        nsfw=bool(spec.get("nsfw")),
                        slowmode_delay=int(spec.get("slowmode") or 0),
                        **common,
                    )
                return None
            except discord.HTTPException as exc:
                # A member overwrite for somebody who has left is the usual
                # reason: try once more without the members' own overwrites.
                if with_members and any(o.get("kind") == "member" for o in spec.get("overwrites") or []):
                    continue
                problems.append(f"#{spec['name']}: could not be made ({type(exc).__name__}).")
                return None
        return None

    channels = [c for c in snap.get("channels") or [] if c["id"] in want_channels]
    for spec in sorted((c for c in channels if c["kind"] == "category"), key=lambda c: int(c.get("position") or 0)):
        channel = await create(spec, None)
        if channel is not None:
            made_channels[spec["id"]] = channel
            report["channels"] += 1
            await _say(say, f"Made the category {spec['name']}.")
    for spec in sorted((c for c in channels if c["kind"] != "category"), key=lambda c: int(c.get("position") or 0)):
        parent = category_for(spec["parent_id"]) if spec.get("parent_id") else None
        channel = await create(spec, parent)
        if channel is not None:
            made_channels[spec["id"]] = channel
            report["channels"] += 1
            await _say(say, f"Made #{spec['name']}.")

    # The recreated roles go back to whoever held them, one call per member.
    if made:
        if not snap.get("members_known"):
            problems.append(
                "The snapshot did not know who held each role (the Server Members "
                "intent was off), so the new roles were given to nobody."
            )
        holders: dict[int, list[Any]] = {}
        for spec in roles:
            role = made.get(spec["id"])
            if role is None:
                continue
            for uid in spec.get("members") or []:
                holders.setdefault(int(uid), []).append(role)
        absent = 0
        for uid, give in holders.items():
            member = guild.get_member(uid)
            if member is None:
                try:
                    member = await guild.fetch_member(uid)
                except discord.HTTPException:
                    absent += 1
                    continue
            try:
                await member.add_roles(*give, reason=reason)
                report["given"] += 1
            except discord.HTTPException:
                problems.append(f"Could not give {member} their roles back.")
        if report["given"]:
            await _say(say, f"Gave roles back to {count(report['given'], 'member')}.")
        if absent:
            problems.append(f"{count(absent, 'member')} who held a recreated role "
                f"{'is' if absent == 1 else 'are'} no longer in the server.")
    return report
