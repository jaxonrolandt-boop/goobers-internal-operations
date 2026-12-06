"""The staff roster, and the weekly report made from it.

Nothing in here talks to Discord. It reads the tickets and applications the
bot already keeps and works out who handled what, so there is no second log
of staff activity to fall out of step with the first. The cog and the control
panel both call in here, and the tests drive it with neither.
"""
from __future__ import annotations

import datetime as dt
import math
import time
from typing import Any

from core import forms
from core.storage import STAFF_RECORD_KINDS

KINDS = STAFF_RECORD_KINDS
KIND_WORDS = {
    "strike": "Strike",
    "promotion": "Promotion",
    "demotion": "Demotion",
    "note": "Note",
}
DAYS = ("monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday")

# The longest reason or note a line on the record may hold.
DETAIL_LIMIT = 1000
# How far back a roster may be asked to count. Ten years.
MAX_DAYS = 3650
# What one field of a Discord embed holds.
FIELD_LIMIT = 1024
DAY_SECONDS = 86400


def _ids(value: Any) -> set[int]:
    out: set[int] = set()
    for item in value or []:
        try:
            out.add(int(item))
        except (TypeError, ValueError, OverflowError):
            continue
    return out


def _whole(value: Any, default: int, low: int, high: int) -> int:
    """A setting that should be a whole number in a range, whatever was stored."""
    if isinstance(value, bool):
        return default
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(number):
        return default
    return int(max(low, min(high, number)))


def clean_days(value: Any, default: int = 30) -> int:
    """How many days back to count. 0 means since the beginning."""
    return _whole(value, default, 0, MAX_DAYS)


def knobs(cfg: Any) -> dict[str, Any]:
    """The staff settings shared by every server, made safe to do sums with."""
    day = str(cfg.get("staff.report_day") or "").strip().lower()
    return {
        "enabled": bool(cfg.get("staff.enabled", True)),
        "dm_on_record": bool(cfg.get("staff.dm_on_record", True)),
        "strike_limit": _whole(cfg.get("staff.strike_limit"), 3, 0, 100),
        "strike_expiry_days": _whole(cfg.get("staff.strike_expiry_days"), 0, 0, MAX_DAYS),
        "inactive_days": _whole(cfg.get("staff.inactive_days"), 14, 0, MAX_DAYS),
        "report_enabled": bool(cfg.get("staff.report_enabled", True)),
        "report_day": DAYS.index(day) if day in DAYS else 6,
        "report_hour": _whole(cfg.get("staff.report_hour"), 18, 0, 23),
    }


def staff_role_ids(gcfg: Any) -> set[int]:
    """Roles whose members are on the roster.

    The server's own choice when it has made one. Otherwise everyone the bot
    already treats as staff somewhere: the ticket staff, each ticket type's
    own staff, and the application reviewers.
    """
    chosen = _ids(gcfg.get("staff.role_ids"))
    if chosen:
        return chosen
    out = _ids(gcfg.get("tickets.staff_role_ids")) | _ids(
        gcfg.get("applications.reviewer_role_ids")
    )
    for ticket_type in forms.clean_ticket_types(gcfg.get("tickets.types")):
        out |= _ids(ticket_type.get("staff_role_ids"))
    return out


def manager_role_ids(gcfg: Any) -> set[int]:
    return _ids(gcfg.get("staff.manager_role_ids"))


def strike_cutoff(settings: dict[str, Any], now: float) -> float:
    """Strikes older than this have expired. 0.0 when they never do."""
    days = settings["strike_expiry_days"]
    return now - days * DAY_SECONDS if days else 0.0


def roster(
    store: Any,
    guild: Any,
    gcfg: Any,
    *,
    days: Any = 30,
    now: float | None = None,
    members_visible: bool = False,
) -> dict[str, Any]:
    """Everyone on the staff roster, with what they handled in the period.

    Who is on it:
      * anyone holding a staff role, when the bot can see who holds what
      * anyone who handled a ticket or an application in the period
      * anyone with a line on their record

    members_visible says whether the bot has the whole member list. Without
    it a role cannot be turned into its members, so people who were active
    once and have gone quiet are kept too: those are the very people a roster
    is for, and with no list there is no other way to know about them.
    """
    now = time.time() if now is None else float(now)
    settings = knobs(gcfg)
    days = clean_days(days)
    since = now - days * DAY_SECONDS if days else 0.0

    period = store.staff_activity(guild.id, since=since)
    ever = store.staff_activity(guild.id, since=0.0) if days else period
    records = store.staff_record_counts(
        guild.id, strikes_since=strike_cutoff(settings, now)
    )

    role_ids = staff_role_ids(gcfg)
    holders: dict[int, list[str]] = {}
    for role_id in sorted(role_ids):
        role = guild.get_role(role_id)
        if role is None:
            continue
        for member in list(getattr(role, "members", None) or []):
            if getattr(member, "bot", False):
                continue
            holders.setdefault(int(member.id), []).append(str(role.name))

    people = set(holders) | set(period) | set(records)
    if not members_visible:
        people |= set(ever)

    quiet_after = settings["inactive_days"] * DAY_SECONDS
    rows: list[dict[str, Any]] = []
    for user_id in people:
        got = period.get(user_id) or {}
        last = (ever.get(user_id) or {}).get("last")
        record = records.get(user_id) or {}
        member = guild.get_member(user_id)

        # True, False, or None for "the bot cannot tell".
        current = True if user_id in holders else (False if members_visible else None)
        in_server = True if member is not None else (False if members_visible else None)
        strikes = int(record.get("strikes") or 0)
        rows.append(
            {
                "id": str(user_id),
                "name": (member.display_name if member is not None else None)
                or record.get("name"),
                "in_server": in_server,
                "current": current,
                "roles": holders.get(user_id, []),
                "claimed": int(got.get("claimed") or 0),
                "closed": int(got.get("closed") or 0),
                "handled": int(got.get("handled") or 0),
                "decided": int(got.get("decided") or 0),
                "last_active": last,
                "strikes": strikes,
                "strikes_all": int(record.get("strikes_all") or 0),
                "records": int(record.get("records") or 0),
                # Somebody who is no longer staff is not "quiet", they have left.
                "quiet": bool(
                    quiet_after
                    and current is not False
                    and (last is None or now - last > quiet_after)
                ),
                "at_limit": bool(
                    settings["strike_limit"] and strikes >= settings["strike_limit"]
                ),
            }
        )

    rows.sort(
        key=lambda r: (
            r["current"] is False,
            -(r["handled"] + r["decided"]),
            (r["name"] or "~").lower(),
            r["id"],
        )
    )
    on_roster = [r for r in rows if r["current"] is not False]
    return {
        "days": days,
        "since": since,
        "members_visible": bool(members_visible),
        "roles_set": bool(role_ids),
        "staff": rows,
        "totals": {
            "staff": len(on_roster),
            "handled": sum(r["handled"] for r in rows),
            "decided": sum(r["decided"] for r in rows),
            "strikes": sum(r["strikes"] for r in rows),
            "quiet": sum(1 for r in on_roster if r["quiet"]),
            "at_limit": sum(1 for r in rows if r["at_limit"]),
        },
        "settings": {
            "inactive_days": settings["inactive_days"],
            "strike_limit": settings["strike_limit"],
            "strike_expiry_days": settings["strike_expiry_days"],
        },
    }


def activity_for(
    store: Any, guild_id: int, user_id: int, *, now: float | None = None
) -> dict[str, dict[str, Any]]:
    """One person's numbers over the last week, the last month, and for ever."""
    now = time.time() if now is None else float(now)
    blank = {"claimed": 0, "closed": 0, "handled": 0, "decided": 0, "last": None}
    out: dict[str, dict[str, Any]] = {}
    for name, since in (
        ("week", now - 7 * DAY_SECONDS),
        ("month", now - 30 * DAY_SECONDS),
        ("all", 0.0),
    ):
        out[name] = store.staff_activity(guild_id, since=since).get(int(user_id), dict(blank))
    return out


def record_counts(store: Any, cfg: Any, guild_id: int, user_id: int, *, now: float | None = None) -> dict[str, int]:
    """One person's strikes that still count, and their limit."""
    now = time.time() if now is None else float(now)
    settings = knobs(cfg)
    counts = store.staff_record_counts(
        guild_id, strikes_since=strike_cutoff(settings, now)
    ).get(int(user_id), {})
    return {
        "strikes": int(counts.get("strikes") or 0),
        "strikes_all": int(counts.get("strikes_all") or 0),
        "records": int(counts.get("records") or 0),
        "limit": settings["strike_limit"],
    }


def strike_counts_now(record: dict[str, Any], settings: dict[str, Any], now: float) -> bool:
    """Whether this line is a strike that still counts against somebody."""
    return (
        record.get("kind") == "strike"
        and record.get("removed_at") is None
        and float(record.get("created_at") or 0) >= strike_cutoff(settings, now)
    )


# ---- the weekly report --------------------------------------------------------


def last_due(now: dt.datetime, weekday: int, hour: int) -> dt.datetime:
    """The most recent moment a weekly report fell due, at or before now.

    weekday is 0 for Monday, as datetime counts them.
    """
    due = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    due -= dt.timedelta(days=(due.weekday() - weekday) % 7)
    if due > now:
        due -= dt.timedelta(days=7)
    return due


def how_long(seconds: float) -> str:
    """How long ago, to the nearest thing worth saying."""
    seconds = max(0.0, float(seconds))
    if seconds < 3600:
        return "under an hour"
    if seconds < DAY_SECONDS:
        return f"{int(seconds // 3600)} h"
    return f"{int(seconds // DAY_SECONDS)} d"


def _count(number: int, word: str) -> str:
    return f"{number} {word}" if number == 1 else f"{number} {word}s"


def fit(lines: list[str], limit: int = FIELD_LIMIT) -> str:
    """As many whole lines as an embed field holds, and how many were left out."""
    kept: list[str] = []
    used = 0
    for index, line in enumerate(lines):
        left = len(lines) - index
        # Room is kept for the "and N more" line unless this is the last one.
        reserve = 0 if left == 1 else 24
        if used + len(line) + 1 + reserve > limit:
            kept.append(f"and {left} more")
            break
        kept.append(line)
        used += len(line) + 1
    return "\n".join(kept)


def _day(moment: dt.datetime) -> str:
    return f"{moment.day} {moment:%b}"


def report(
    store: Any,
    guild: Any,
    gcfg: Any,
    *,
    days: Any = 7,
    now: float | None = None,
    members_visible: bool = False,
) -> dict[str, Any]:
    """The staff report as plain text: a title, a summary, and headed sections.

    The cog turns it into an embed. Kept as words so it can be checked
    without Discord, and so every section is known to fit before it is sent.
    """
    now = time.time() if now is None else float(now)
    days = clean_days(days, 7) or 7
    data = roster(
        store, guild, gcfg, days=days, now=now, members_visible=members_visible
    )
    since = data["since"]
    busy = store.period_counts(guild.id, since=since)
    settings = data["settings"]

    title = (
        f"Staff report: {_day(dt.datetime.fromtimestamp(since))}"
        f" to {_day(dt.datetime.fromtimestamp(now))}"
    )
    summary = (
        f"**{busy['tickets_opened']}** {'ticket' if busy['tickets_opened'] == 1 else 'tickets'}"
        f" opened and **{busy['tickets_closed']}** closed,"
        f" with **{busy['tickets_open']}** still open.\n"
        f"**{busy['applications_received']}**"
        f" {'application' if busy['applications_received'] == 1 else 'applications'}"
        f" received and **{busy['applications_decided']}** decided,"
        f" with **{busy['applications_waiting']}** waiting."
    )

    on_roster = [r for r in data["staff"] if r["current"] is not False]
    active = [r for r in data["staff"] if r["handled"] + r["decided"] > 0]
    idle = [r for r in on_roster if r["handled"] + r["decided"] == 0]

    sections: list[tuple[str, str]] = []
    if active:
        lines = []
        for row in active:
            parts = []
            if row["handled"]:
                parts.append(
                    f"{_count(row['handled'], 'ticket')}"
                    f" ({row['claimed']} claimed, {row['closed']} closed)"
                )
            if row["decided"]:
                parts.append(_count(row["decided"], "application"))
            lines.append(f"<@{row['id']}> - {', '.join(parts)}")
        sections.append(("Most active", fit(lines)))

    if idle:
        lines = []
        for row in idle:
            if row["last_active"] is None:
                when = "nothing on record yet"
            else:
                when = f"last active {how_long(now - row['last_active'])} ago"
            flag = " **(quiet)**" if row["quiet"] else ""
            lines.append(f"<@{row['id']}> - {when}{flag}")
        heading = "No activity this week" if days == 7 else f"No activity in {days} days"
        sections.append((heading, fit(lines)))

    strike_lines = []
    for record in store.staff_records(guild.id, kind="strike", since=since, limit=50):
        if record.get("removed_at") is not None:
            continue
        reason = " ".join(str(record.get("detail") or "no reason given").split())
        if len(reason) > 140:
            reason = reason[:137].rstrip() + "..."
        strike_lines.append(f"<@{record['user_id']}> - {reason}")
    at_limit = [r for r in data["staff"] if r["at_limit"]]
    if at_limit:
        strike_lines.append(
            f"At the limit of {settings['strike_limit']}: "
            + ", ".join(f"<@{r['id']}>" for r in at_limit[:20])
        )
    if strike_lines:
        sections.append(("Strikes", fit(strike_lines)))

    if not data["staff"]:
        sections.append(
            (
                "Nobody is on the roster yet",
                "People appear here once they hold a staff role, or handle a "
                "ticket or an application.",
            )
        )

    return {
        "title": title,
        "summary": summary,
        "sections": sections,
        "days": days,
        "totals": data["totals"],
    }
