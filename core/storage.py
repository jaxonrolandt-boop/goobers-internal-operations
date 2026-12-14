"""SQLite persistence for tickets, applications and small bits of bot state.

Volume here is tiny (a few writes per ticket), so plain synchronous sqlite3
behind a lock is simpler and safer than pulling in an async driver.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;

CREATE TABLE IF NOT EXISTS tickets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    number      INTEGER NOT NULL,
    guild_id    INTEGER NOT NULL,
    channel_id  INTEGER,
    opener_id   INTEGER NOT NULL,
    subject     TEXT,
    status      TEXT NOT NULL DEFAULT 'open',
    created_at  REAL NOT NULL,
    closed_at   REAL,
    closed_by   INTEGER,
    UNIQUE (guild_id, number)
);

CREATE INDEX IF NOT EXISTS idx_tickets_open
    ON tickets (guild_id, opener_id, status);

CREATE TABLE IF NOT EXISTS meta (
    key   TEXT PRIMARY KEY,
    value TEXT
);

CREATE TABLE IF NOT EXISTS applications (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    number             INTEGER NOT NULL,
    guild_id           INTEGER NOT NULL,
    form_id            TEXT NOT NULL,
    form_label         TEXT,
    applicant_id       INTEGER NOT NULL,
    answers            TEXT,
    status             TEXT NOT NULL DEFAULT 'pending',
    created_at         REAL NOT NULL,
    decided_at         REAL,
    decided_by         INTEGER,
    decision_reason    TEXT,
    review_channel_id  INTEGER,
    review_message_id  INTEGER,
    UNIQUE (guild_id, number)
);

CREATE INDEX IF NOT EXISTS idx_applications_user
    ON applications (guild_id, applicant_id, status);

CREATE INDEX IF NOT EXISTS idx_applications_message
    ON applications (review_message_id);

CREATE TABLE IF NOT EXISTS staff_records (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id       INTEGER NOT NULL,
    user_id        INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    detail         TEXT,
    role_id        INTEGER,
    role_name      TEXT,
    user_name      TEXT,
    created_by     INTEGER,
    created_label  TEXT,
    created_at     REAL NOT NULL,
    removed_at     REAL,
    removed_by     INTEGER,
    removed_label  TEXT,
    remove_reason  TEXT
);

CREATE INDEX IF NOT EXISTS idx_staff_records_user
    ON staff_records (guild_id, user_id, created_at);

-- A lockdown, started by the anti-raid or by hand. What was taken off
-- @everyone is kept here, so the lockdown can be undone exactly even after a
-- restart, and so nothing @everyone never had is handed to it on the way out.
CREATE TABLE IF NOT EXISTS lockdowns (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id          INTEGER NOT NULL,
    started_at        REAL NOT NULL,
    started_by        TEXT,
    reason            TEXT,
    ends_at           REAL,
    removed_perms     INTEGER NOT NULL DEFAULT 0,
    invites_paused    INTEGER NOT NULL DEFAULT 0,
    ended_at          REAL,
    ended_by          TEXT,
    alert_channel_id  INTEGER,
    alert_message_id  INTEGER,
    kicked            INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_lockdowns_guild
    ON lockdowns (guild_id, ended_at);

-- Who joined in the wave that started a lockdown, and while it lasted.
CREATE TABLE IF NOT EXISTS raid_joins (
    lockdown_id  INTEGER NOT NULL,
    user_id      INTEGER NOT NULL,
    joined_at    REAL NOT NULL,
    PRIMARY KEY (lockdown_id, user_id)
);

-- Somebody the anti-nuke stopped, and the roles it took off them, so they
-- can be given back if it was a mistake. timeout_until is when the timeout
-- it gave them runs out, and undone what it put back the way it was. Both
-- added in 1.7.0: see INCIDENT_COLUMNS.
CREATE TABLE IF NOT EXISTS nuke_incidents (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    guild_id       INTEGER NOT NULL,
    user_id        INTEGER NOT NULL,
    user_name      TEXT,
    what           TEXT NOT NULL,
    count          INTEGER NOT NULL,
    at             REAL NOT NULL,
    action         TEXT NOT NULL,
    role_ids       TEXT,
    problem        TEXT,
    restored_at    REAL,
    restored_by    TEXT,
    timeout_until  REAL,
    undone         TEXT
);

CREATE INDEX IF NOT EXISTS idx_nuke_incidents_guild
    ON nuke_incidents (guild_id, at);

-- How many of each thing happened on each day, for the owner window's
-- Stats tab: "messages", "commands", "command:/ticket open" and so on.
-- Counts only: never who, never what was said.
CREATE TABLE IF NOT EXISTS stat_counts (
    day  TEXT NOT NULL,
    key  TEXT NOT NULL,
    n    INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, key)
);
"""

# Columns added to the tickets table after it first shipped. CREATE TABLE IF
# NOT EXISTS leaves an existing table exactly as it is, so a database made by
# an older version needs these added one at a time.
TICKET_COLUMNS: tuple[tuple[str, str], ...] = (
    ("type_id", "TEXT"),
    ("type_label", "TEXT"),
    ("claimed_by", "INTEGER"),
    ("close_reason", "TEXT"),
    ("answers", "TEXT"),
    ("claimed_at", "REAL"),
)

# Columns added to nuke_incidents after it was first made, put on an older
# database when it is opened.
INCIDENT_COLUMNS: tuple[tuple[str, str], ...] = (
    ("timeout_until", "REAL"),
    ("undone", "TEXT"),
)

# What a line on somebody's staff record can be.
STAFF_RECORD_KINDS: tuple[str, ...] = ("strike", "promotion", "demotion", "note")

# Written where a name was, on a line whose writer has since had their data
# erased. The line is somebody else's record and stays.
ERASED_LABEL = "(erased)"


def _answers_out(row: dict[str, Any]) -> dict[str, Any]:
    """Decode the stored answers into a list of {"label", "value"}."""
    raw = row.get("answers")
    try:
        parsed = json.loads(raw) if raw else []
    except (TypeError, ValueError):
        parsed = []
    row["answers"] = [
        {"label": str(item.get("label") or ""), "value": str(item.get("value") or "")}
        for item in parsed
        if isinstance(item, dict)
    ]
    return row


def _answers_in(answers: Any) -> str:
    out = []
    for item in answers or []:
        if isinstance(item, dict):
            label, value = item.get("label"), item.get("value")
        else:
            label, value = item
        out.append({"label": str(label or ""), "value": str(value or "")})
    return json.dumps(out, ensure_ascii=False)


class Storage:
    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(self.path, check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.executescript(SCHEMA)
            have = {
                row["name"] for row in self._db.execute("PRAGMA table_info(tickets)")
            }
            for name, kind in TICKET_COLUMNS:
                if name not in have:
                    self._db.execute(f"ALTER TABLE tickets ADD COLUMN {name} {kind}")
            have = {
                row["name"] for row in self._db.execute("PRAGMA table_info(nuke_incidents)")
            }
            for name, kind in INCIDENT_COLUMNS:
                if name not in have:
                    self._db.execute(f"ALTER TABLE nuke_incidents ADD COLUMN {name} {kind}")
            self._db.commit()

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ---- tickets ----

    def next_ticket_number(self, guild_id: int) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(MAX(number), 0) + 1 AS n FROM tickets WHERE guild_id = ?",
                (guild_id,),
            ).fetchone()
        return int(row["n"])

    def create_ticket(
        self,
        *,
        guild_id: int,
        number: int,
        opener_id: int,
        subject: str | None,
        channel_id: int | None = None,
        type_id: str | None = None,
        type_label: str | None = None,
        answers: Any = None,
    ) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO tickets (number, guild_id, channel_id, opener_id, subject,"
                " status, created_at, type_id, type_label, answers)"
                " VALUES (?, ?, ?, ?, ?, 'open', ?, ?, ?, ?)",
                (
                    number,
                    guild_id,
                    channel_id,
                    opener_id,
                    subject,
                    time.time(),
                    type_id,
                    type_label,
                    _answers_in(answers),
                ),
            )
            self._db.commit()
        return int(cur.lastrowid)

    def drop_ticket(self, ticket_id: int) -> None:
        """Remove a ticket whose channel could never be made.

        Leaving it would count against the opener's limit for a ticket that
        does not exist anywhere they can close it.
        """
        with self._lock:
            self._db.execute(
                "DELETE FROM tickets WHERE id = ? AND channel_id IS NULL", (ticket_id,)
            )
            self._db.commit()

    def set_ticket_channel(self, ticket_id: int, channel_id: int) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE tickets SET channel_id = ? WHERE id = ?", (channel_id, ticket_id)
            )
            self._db.commit()

    def close_ticket(
        self, *, channel_id: int, closed_by: int | None, reason: str | None = None
    ) -> dict[str, Any] | None:
        """Mark the open ticket in this channel closed. Returns it, or None.

        The check and the update share one lock, so two people pressing Close
        at the same moment cannot both be told they closed it.
        """
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM tickets WHERE channel_id = ? AND status = 'open'",
                (channel_id,),
            ).fetchone()
            if row is None:
                return None
            now = time.time()
            self._db.execute(
                "UPDATE tickets SET status = 'closed', closed_at = ?, closed_by = ?,"
                " close_reason = ? WHERE id = ?",
                (now, closed_by, reason or None, row["id"]),
            )
            self._db.commit()
        out = _answers_out(dict(row))
        out.update(status="closed", closed_at=now, closed_by=closed_by, close_reason=reason or None)
        return out

    def reopen_ticket(self, *, channel_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM tickets WHERE channel_id = ? AND status = 'closed'",
                (channel_id,),
            ).fetchone()
            if row is None:
                return None
            self._db.execute(
                "UPDATE tickets SET status = 'open', closed_at = NULL, closed_by = NULL,"
                " close_reason = NULL WHERE id = ?",
                (row["id"],),
            )
            self._db.commit()
        out = _answers_out(dict(row))
        out.update(status="open", closed_at=None, closed_by=None, close_reason=None)
        return out

    def claim_ticket(self, ticket_id: int, user_id: int | None) -> None:
        """Record who has taken a ticket. None hands it back."""
        with self._lock:
            self._db.execute(
                "UPDATE tickets SET claimed_by = ?, claimed_at = ? WHERE id = ?",
                (user_id, time.time() if user_id is not None else None, ticket_id),
            )
            self._db.commit()

    def ticket_by_channel(self, channel_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM tickets WHERE channel_id = ?", (channel_id,)
            ).fetchone()
        return _answers_out(dict(row)) if row else None

    def ticket_by_number(self, guild_id: int, number: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM tickets WHERE guild_id = ? AND number = ?",
                (guild_id, number),
            ).fetchone()
        return _answers_out(dict(row)) if row else None

    def open_tickets(self, guild_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM tickets WHERE guild_id = ? AND status = 'open'"
                " ORDER BY number",
                (guild_id,),
            ).fetchall()
        return [_answers_out(dict(r)) for r in rows]

    def ticket_counts(self, guild_id: int) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT status, COUNT(*) AS c,"
                " SUM(CASE WHEN claimed_by IS NOT NULL THEN 1 ELSE 0 END) AS claimed"
                " FROM tickets WHERE guild_id = ? GROUP BY status",
                (guild_id,),
            ).fetchall()
        counts = {"open": 0, "closed": 0, "claimed": 0}
        for row in rows:
            counts[str(row["status"])] = int(row["c"])
            if row["status"] == "open":
                counts["claimed"] = int(row["claimed"] or 0)
        counts["total"] = counts["open"] + counts["closed"]
        return counts

    def open_ticket_count(self, guild_id: int, opener_id: int) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) AS c FROM tickets"
                " WHERE guild_id = ? AND opener_id = ? AND status = 'open'",
                (guild_id, opener_id),
            ).fetchone()
        return int(row["c"])

    def list_tickets(self, guild_id: int, *, status: str | None = None, limit: int = 50):
        sql = "SELECT * FROM tickets WHERE guild_id = ?"
        params: list[Any] = [guild_id]
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY number DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        return [_answers_out(dict(r)) for r in rows]

    # ---- applications ----

    def create_application(
        self,
        *,
        guild_id: int,
        form_id: str,
        form_label: str,
        applicant_id: int,
        answers: Any,
    ) -> dict[str, Any]:
        """Store a submitted application and return it, numbered per server."""
        with self._lock:
            row = self._db.execute(
                "SELECT COALESCE(MAX(number), 0) + 1 AS n FROM applications"
                " WHERE guild_id = ?",
                (guild_id,),
            ).fetchone()
            cur = self._db.execute(
                "INSERT INTO applications (number, guild_id, form_id, form_label,"
                " applicant_id, answers, status, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)",
                (
                    int(row["n"]),
                    guild_id,
                    form_id,
                    form_label,
                    applicant_id,
                    _answers_in(answers),
                    time.time(),
                ),
            )
            self._db.commit()
            made = self._db.execute(
                "SELECT * FROM applications WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
        return _answers_out(dict(made))

    def set_application_message(
        self, application_id: int, channel_id: int, message_id: int
    ) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE applications SET review_channel_id = ?, review_message_id = ?"
                " WHERE id = ?",
                (channel_id, message_id, application_id),
            )
            self._db.commit()

    def application(self, application_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM applications WHERE id = ?", (application_id,)
            ).fetchone()
        return _answers_out(dict(row)) if row else None

    def application_by_message(self, message_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM applications WHERE review_message_id = ?", (message_id,)
            ).fetchone()
        return _answers_out(dict(row)) if row else None

    def decide_application(
        self,
        application_id: int,
        *,
        status: str,
        decided_by: int | None,
        reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Settle a pending application. None if it was already settled.

        One lock around the check and the write: two reviewers pressing
        Accept and Deny together get one decision, not both.
        """
        if status not in {"accepted", "denied", "withdrawn"}:
            raise ValueError(f"not a decision: {status}")
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM applications WHERE id = ? AND status = 'pending'",
                (application_id,),
            ).fetchone()
            if row is None:
                return None
            now = time.time()
            self._db.execute(
                "UPDATE applications SET status = ?, decided_at = ?, decided_by = ?,"
                " decision_reason = ? WHERE id = ?",
                (status, now, decided_by, reason or None, application_id),
            )
            self._db.commit()
        out = _answers_out(dict(row))
        out.update(
            status=status, decided_at=now, decided_by=decided_by, decision_reason=reason or None
        )
        return out

    def pending_application_count(self, guild_id: int, applicant_id: int) -> int:
        with self._lock:
            row = self._db.execute(
                "SELECT COUNT(*) AS c FROM applications"
                " WHERE guild_id = ? AND applicant_id = ? AND status = 'pending'",
                (guild_id, applicant_id),
            ).fetchone()
        return int(row["c"])

    def has_pending_application(self, guild_id: int, applicant_id: int, form_id: str) -> bool:
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM applications WHERE guild_id = ? AND applicant_id = ?"
                " AND form_id = ? AND status = 'pending' LIMIT 1",
                (guild_id, applicant_id, form_id),
            ).fetchone()
        return row is not None

    def last_denied_at(self, guild_id: int, applicant_id: int, form_id: str) -> float | None:
        """When this person was last turned down for this form, for cooldowns."""
        with self._lock:
            row = self._db.execute(
                "SELECT MAX(decided_at) AS t FROM applications WHERE guild_id = ?"
                " AND applicant_id = ? AND form_id = ? AND status = 'denied'",
                (guild_id, applicant_id, form_id),
            ).fetchone()
        return float(row["t"]) if row and row["t"] is not None else None

    def list_applications(
        self, guild_id: int, *, status: str | None = None, limit: int = 100
    ) -> list[dict[str, Any]]:
        sql = "SELECT * FROM applications WHERE guild_id = ?"
        params: list[Any] = [guild_id]
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY number DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        return [_answers_out(dict(r)) for r in rows]

    def application_counts(self, guild_id: int) -> dict[str, int]:
        with self._lock:
            rows = self._db.execute(
                "SELECT status, COUNT(*) AS c FROM applications WHERE guild_id = ?"
                " GROUP BY status",
                (guild_id,),
            ).fetchall()
        counts = {"pending": 0, "accepted": 0, "denied": 0, "withdrawn": 0}
        for row in rows:
            counts[str(row["status"])] = int(row["c"])
        counts["total"] = sum(counts.values())
        return counts

    # ---- staff ----

    def add_staff_record(
        self,
        *,
        guild_id: int,
        user_id: int,
        kind: str,
        detail: str | None = None,
        role_id: int | None = None,
        role_name: str | None = None,
        user_name: str | None = None,
        created_by: int | None = None,
        created_label: str | None = None,
    ) -> dict[str, Any]:
        """Write one line on somebody's record and return it."""
        if kind not in STAFF_RECORD_KINDS:
            raise ValueError(f"not a kind of staff record: {kind}")
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO staff_records (guild_id, user_id, kind, detail, role_id,"
                " role_name, user_name, created_by, created_label, created_at)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    guild_id,
                    user_id,
                    kind,
                    detail or None,
                    role_id,
                    role_name or None,
                    user_name or None,
                    created_by,
                    created_label or None,
                    time.time(),
                ),
            )
            self._db.commit()
            row = self._db.execute(
                "SELECT * FROM staff_records WHERE id = ?", (cur.lastrowid,)
            ).fetchone()
        return dict(row)

    def staff_record(self, record_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM staff_records WHERE id = ?", (record_id,)
            ).fetchone()
        return dict(row) if row else None

    def remove_staff_record(
        self,
        record_id: int,
        *,
        guild_id: int,
        removed_by: int | None,
        removed_label: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any] | None:
        """Lift a strike, or strike a line out. None if there was nothing to do.

        The line stays in the table, marked: a record that could be made to
        vanish would not be much of a record. One lock around the check and
        the write, so two people lifting the same strike get one answer.
        """
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM staff_records WHERE id = ? AND guild_id = ?"
                " AND removed_at IS NULL",
                (record_id, guild_id),
            ).fetchone()
            if row is None:
                return None
            now = time.time()
            self._db.execute(
                "UPDATE staff_records SET removed_at = ?, removed_by = ?,"
                " removed_label = ?, remove_reason = ? WHERE id = ?",
                (now, removed_by, removed_label or None, reason or None, record_id),
            )
            self._db.commit()
        out = dict(row)
        out.update(
            removed_at=now,
            removed_by=removed_by,
            removed_label=removed_label or None,
            remove_reason=reason or None,
        )
        return out

    def staff_records(
        self,
        guild_id: int,
        *,
        user_id: int | None = None,
        kind: str | None = None,
        since: float = 0.0,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        """Lines on the record, newest first."""
        sql = "SELECT * FROM staff_records WHERE guild_id = ? AND created_at >= ?"
        params: list[Any] = [guild_id, since]
        if user_id is not None:
            sql += " AND user_id = ?"
            params.append(user_id)
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        sql += " ORDER BY created_at DESC, id DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def staff_record_counts(
        self, guild_id: int, *, strikes_since: float = 0.0
    ) -> dict[int, dict[str, Any]]:
        """Per person: strikes that still count, strikes ever given, lines in all.

        A strike counts while it has not been lifted and is newer than
        strikes_since, which is how strikes are made to expire. "name" is the
        most recent name the person was recorded under, for when Discord can
        no longer supply one.
        """
        with self._lock:
            rows = self._db.execute(
                "SELECT user_id,"
                " SUM(CASE WHEN kind = 'strike' AND removed_at IS NULL"
                "          AND created_at >= ? THEN 1 ELSE 0 END) AS strikes,"
                " SUM(CASE WHEN kind = 'strike' THEN 1 ELSE 0 END) AS strikes_all,"
                " COUNT(*) AS records"
                " FROM staff_records WHERE guild_id = ? GROUP BY user_id",
                (strikes_since, guild_id),
            ).fetchall()
            names = self._db.execute(
                "SELECT user_id, user_name FROM staff_records WHERE guild_id = ?"
                " AND user_name IS NOT NULL ORDER BY created_at, id",
                (guild_id,),
            ).fetchall()
        out: dict[int, dict[str, Any]] = {
            int(row["user_id"]): {
                "strikes": int(row["strikes"] or 0),
                "strikes_all": int(row["strikes_all"] or 0),
                "records": int(row["records"] or 0),
                "name": None,
            }
            for row in rows
        }
        for row in names:  # oldest first, so the newest name is the one left
            out[int(row["user_id"])]["name"] = row["user_name"]
        return out

    def staff_activity(self, guild_id: int, *, since: float = 0.0) -> dict[int, dict[str, Any]]:
        """Who handled what since a moment, read off the tickets and applications.

        Per person: tickets claimed, tickets closed, tickets handled (either
        of those, each ticket once), applications decided, and when the last
        of any of it happened.

        Closing your own ticket and withdrawing your own application are not
        staff work, so neither counts. A ticket claimed before claims were
        timed is dated by when it was opened.
        """
        claimed_when = "COALESCE(claimed_at, created_at)"
        claimed = (
            f"FROM tickets WHERE guild_id = ? AND claimed_by IS NOT NULL"
            f" AND {claimed_when} >= ?"
        )
        closed = (
            "FROM tickets WHERE guild_id = ? AND status = 'closed'"
            " AND closed_by IS NOT NULL AND closed_by != opener_id AND closed_at >= ?"
        )
        decided = (
            "FROM applications WHERE guild_id = ? AND status IN ('accepted', 'denied')"
            " AND decided_by IS NOT NULL AND decided_by != applicant_id"
            " AND decided_at >= ?"
        )
        pair = (guild_id, since)
        with self._lock:
            claimed_rows = self._db.execute(
                f"SELECT claimed_by AS u, COUNT(*) AS c, MAX({claimed_when}) AS t"
                f" {claimed} GROUP BY claimed_by",
                pair,
            ).fetchall()
            closed_rows = self._db.execute(
                f"SELECT closed_by AS u, COUNT(*) AS c, MAX(closed_at) AS t"
                f" {closed} GROUP BY closed_by",
                pair,
            ).fetchall()
            handled_rows = self._db.execute(
                f"SELECT u, COUNT(*) AS c FROM ("
                f"SELECT claimed_by AS u, id {claimed}"
                f" UNION SELECT closed_by AS u, id {closed}) GROUP BY u",
                pair + pair,
            ).fetchall()
            decided_rows = self._db.execute(
                f"SELECT decided_by AS u, COUNT(*) AS c, MAX(decided_at) AS t"
                f" {decided} GROUP BY decided_by",
                pair,
            ).fetchall()

        out: dict[int, dict[str, Any]] = {}

        def entry(user_id: Any) -> dict[str, Any]:
            return out.setdefault(
                int(user_id),
                {"claimed": 0, "closed": 0, "handled": 0, "decided": 0, "last": None},
            )

        for key, rows in (("claimed", claimed_rows), ("closed", closed_rows), ("decided", decided_rows)):
            for row in rows:
                item = entry(row["u"])
                item[key] = int(row["c"])
                if row["t"] is not None and (item["last"] is None or row["t"] > item["last"]):
                    item["last"] = float(row["t"])
        for row in handled_rows:
            entry(row["u"])["handled"] = int(row["c"])
        return out

    def staff_data_holders(self, guild_id: int) -> dict[int, dict[str, Any]]:
        """Everybody the staff side of the database holds something about.

        Per person: lines on their own record, lines they wrote or lifted on
        somebody else's, tickets marked as claimed or closed by them,
        applications marked as decided by them, and every name they were
        written down under ("name" is the newest).

        Closing your own ticket and withdrawing your own application are not
        staff work and are not counted, as in staff_activity.
        """
        one = (guild_id,)
        with self._lock:
            record_rows = self._db.execute(
                "SELECT user_id AS u, COUNT(*) AS c FROM staff_records"
                " WHERE guild_id = ? GROUP BY user_id",
                one,
            ).fetchall()
            wrote_rows = self._db.execute(
                "SELECT u, COUNT(*) AS c FROM ("
                "SELECT created_by AS u, id FROM staff_records WHERE guild_id = ?"
                " AND created_by IS NOT NULL AND created_by != user_id"
                " UNION SELECT removed_by AS u, id FROM staff_records WHERE guild_id = ?"
                " AND removed_by IS NOT NULL AND removed_by != user_id) GROUP BY u",
                one + one,
            ).fetchall()
            ticket_rows = self._db.execute(
                "SELECT u, COUNT(*) AS c FROM ("
                "SELECT claimed_by AS u, id FROM tickets WHERE guild_id = ?"
                " AND claimed_by IS NOT NULL"
                " UNION SELECT closed_by AS u, id FROM tickets WHERE guild_id = ?"
                " AND closed_by IS NOT NULL AND closed_by != opener_id) GROUP BY u",
                one + one,
            ).fetchall()
            application_rows = self._db.execute(
                "SELECT decided_by AS u, COUNT(*) AS c FROM applications"
                " WHERE guild_id = ? AND decided_by IS NOT NULL"
                " AND decided_by != applicant_id GROUP BY decided_by",
                one,
            ).fetchall()
            name_rows = self._db.execute(
                "SELECT u, n FROM ("
                "SELECT user_id AS u, user_name AS n, created_at AS t FROM staff_records"
                " WHERE guild_id = ? AND user_name IS NOT NULL"
                " UNION ALL SELECT created_by, created_label, created_at FROM staff_records"
                " WHERE guild_id = ? AND created_by IS NOT NULL AND created_label IS NOT NULL"
                " UNION ALL SELECT removed_by, removed_label, removed_at FROM staff_records"
                " WHERE guild_id = ? AND removed_by IS NOT NULL AND removed_label IS NOT NULL"
                ") ORDER BY t",
                one + one + one,
            ).fetchall()

        out: dict[int, dict[str, Any]] = {}

        def entry(user_id: Any) -> dict[str, Any]:
            return out.setdefault(
                int(user_id),
                {"records": 0, "wrote": 0, "tickets": 0, "applications": 0,
                 "name": None, "names": []},
            )

        for key, rows in (
            ("records", record_rows),
            ("wrote", wrote_rows),
            ("tickets", ticket_rows),
            ("applications", application_rows),
        ):
            for row in rows:
                entry(row["u"])[key] = int(row["c"])
        for row in name_rows:  # oldest first, so the newest name is the one left
            item = out.get(int(row["u"]))
            name = str(row["n"] or "").strip()
            if item is None or not name or name == ERASED_LABEL:
                continue
            item["name"] = name
            if name not in item["names"]:
                item["names"].append(name)
        return out

    def erase_staff_data(self, guild_id: int, user_id: int) -> dict[str, int]:
        """Take one person out of the staff side of the database, for good.

        Their own record goes, every line of it. On other people's records
        the lines they wrote or lifted stay, with nobody's name on them. The
        tickets they claimed or closed and the applications they decided
        stay too, no longer saying who handled them.

        Not touched: tickets they opened and applications they sent in
        themselves. Those are a member's, not a staff member's.

        All of it or none of it, and what is removed is overwritten rather
        than left in the file's free space. Running it again does nothing.
        """
        pair = (guild_id, user_id)
        with self._lock:
            self._db.execute("PRAGMA secure_delete = ON")
            try:
                tickets = self._db.execute(
                    "SELECT COUNT(*) AS c FROM tickets WHERE guild_id = ? AND"
                    " (claimed_by = ? OR (closed_by = ? AND closed_by != opener_id))",
                    (guild_id, user_id, user_id),
                ).fetchone()["c"]
                records = self._db.execute(
                    "DELETE FROM staff_records WHERE guild_id = ? AND user_id = ?", pair
                ).rowcount
                wrote = self._db.execute(
                    "SELECT COUNT(*) AS c FROM staff_records WHERE guild_id = ?"
                    " AND (created_by = ? OR removed_by = ?)",
                    (guild_id, user_id, user_id),
                ).fetchone()["c"]
                self._db.execute(
                    "UPDATE staff_records SET created_by = NULL, created_label = ?"
                    " WHERE guild_id = ? AND created_by = ?",
                    (ERASED_LABEL, guild_id, user_id),
                )
                self._db.execute(
                    "UPDATE staff_records SET removed_by = NULL, removed_label = ?"
                    " WHERE guild_id = ? AND removed_by = ?",
                    (ERASED_LABEL, guild_id, user_id),
                )
                self._db.execute(
                    "UPDATE tickets SET claimed_by = NULL, claimed_at = NULL"
                    " WHERE guild_id = ? AND claimed_by = ?",
                    pair,
                )
                self._db.execute(
                    "UPDATE tickets SET closed_by = NULL"
                    " WHERE guild_id = ? AND closed_by = ? AND closed_by != opener_id",
                    pair,
                )
                applications = self._db.execute(
                    "UPDATE applications SET decided_by = NULL"
                    " WHERE guild_id = ? AND decided_by = ? AND decided_by != applicant_id",
                    pair,
                ).rowcount
                self._db.commit()
            except BaseException:
                self._db.rollback()
                raise
            try:
                # The write-ahead file still has the old pages until this.
                self._db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
            except sqlite3.Error:
                pass
        return {
            "records": int(records or 0),
            "wrote": int(wrote or 0),
            "tickets": int(tickets or 0),
            "applications": int(applications or 0),
        }

    def period_counts(self, guild_id: int, *, since: float) -> dict[str, int]:
        """How busy the server was since a moment, for the staff report."""
        with self._lock:
            tickets = self._db.execute(
                "SELECT"
                " SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS opened,"
                " SUM(CASE WHEN status = 'closed' AND closed_at >= ? THEN 1 ELSE 0 END) AS closed,"
                " SUM(CASE WHEN status = 'open' THEN 1 ELSE 0 END) AS still_open"
                " FROM tickets WHERE guild_id = ?",
                (since, since, guild_id),
            ).fetchone()
            apps = self._db.execute(
                "SELECT"
                " SUM(CASE WHEN created_at >= ? THEN 1 ELSE 0 END) AS received,"
                " SUM(CASE WHEN status IN ('accepted', 'denied') AND decided_at >= ?"
                "          THEN 1 ELSE 0 END) AS decided,"
                " SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS waiting"
                " FROM applications WHERE guild_id = ?",
                (since, since, guild_id),
            ).fetchone()
        return {
            "tickets_opened": int(tickets["opened"] or 0),
            "tickets_closed": int(tickets["closed"] or 0),
            "tickets_open": int(tickets["still_open"] or 0),
            "applications_received": int(apps["received"] or 0),
            "applications_decided": int(apps["decided"] or 0),
            "applications_waiting": int(apps["waiting"] or 0),
        }

    # ---- meta ----

    # ---- lockdowns (anti-raid) ----

    def start_lockdown(
        self,
        *,
        guild_id: int,
        started_by: str,
        reason: str,
        ends_at: float | None,
        removed_perms: int,
        invites_paused: bool,
    ) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO lockdowns (guild_id, started_at, started_by, reason, ends_at,"
                " removed_perms, invites_paused) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    guild_id,
                    time.time(),
                    started_by,
                    reason,
                    ends_at,
                    int(removed_perms),
                    1 if invites_paused else 0,
                ),
            )
            self._db.commit()
        return int(cur.lastrowid)

    def set_lockdown_alert(self, lockdown_id: int, channel_id: int, message_id: int) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE lockdowns SET alert_channel_id = ?, alert_message_id = ? WHERE id = ?",
                (channel_id, message_id, lockdown_id),
            )
            self._db.commit()

    def lockdown(self, lockdown_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM lockdowns WHERE id = ?", (lockdown_id,)
            ).fetchone()
        return dict(row) if row else None

    def active_lockdown(self, guild_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM lockdowns WHERE guild_id = ? AND ended_at IS NULL"
                " ORDER BY id DESC LIMIT 1",
                (guild_id,),
            ).fetchone()
        return dict(row) if row else None

    def due_lockdowns(self, now: float) -> list[dict[str, Any]]:
        """Lockdowns whose time is up and that nobody has ended yet."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM lockdowns WHERE ended_at IS NULL AND ends_at IS NOT NULL"
                " AND ends_at <= ? ORDER BY id",
                (now,),
            ).fetchall()
        return [dict(r) for r in rows]

    def end_lockdown(self, lockdown_id: int, ended_by: str) -> bool:
        """Mark it over. False when it already was: only one ender wins."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE lockdowns SET ended_at = ?, ended_by = ?"
                " WHERE id = ? AND ended_at IS NULL",
                (time.time(), ended_by, lockdown_id),
            )
            self._db.commit()
        return cur.rowcount == 1

    def recent_lockdowns(self, guild_id: int, limit: int = 10) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT l.*, (SELECT COUNT(*) FROM raid_joins j WHERE j.lockdown_id = l.id)"
                " AS joined FROM lockdowns l WHERE l.guild_id = ? ORDER BY l.id DESC LIMIT ?",
                (guild_id, max(1, int(limit))),
            ).fetchall()
        return [dict(r) for r in rows]

    def add_raid_joins(self, lockdown_id: int, joins: list[tuple[int, float]]) -> None:
        if not joins:
            return
        with self._lock:
            self._db.executemany(
                "INSERT OR IGNORE INTO raid_joins (lockdown_id, user_id, joined_at)"
                " VALUES (?, ?, ?)",
                [(lockdown_id, int(uid), float(at)) for uid, at in joins],
            )
            self._db.commit()

    def raid_joins(self, lockdown_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT user_id, joined_at FROM raid_joins WHERE lockdown_id = ?"
                " ORDER BY joined_at",
                (lockdown_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    def add_lockdown_kicks(self, lockdown_id: int, count: int) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE lockdowns SET kicked = kicked + ? WHERE id = ?",
                (int(count), lockdown_id),
            )
            self._db.commit()

    # ---- anti-nuke incidents ----

    def add_nuke_incident(
        self,
        *,
        guild_id: int,
        user_id: int,
        user_name: str | None,
        what: str,
        count: int,
        action: str,
        role_ids: list[int],
        problem: str | None,
        timeout_until: float | None = None,
        undone: str | None = None,
    ) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO nuke_incidents (guild_id, user_id, user_name, what, count, at,"
                " action, role_ids, problem, timeout_until, undone)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    guild_id,
                    user_id,
                    user_name,
                    what,
                    int(count),
                    time.time(),
                    action,
                    json.dumps([str(r) for r in role_ids]),
                    problem,
                    timeout_until,
                    undone,
                ),
            )
            self._db.commit()
        return int(cur.lastrowid)

    @staticmethod
    def _incident_out(row: Any) -> dict[str, Any]:
        out = dict(row)
        try:
            ids = json.loads(out.get("role_ids") or "[]")
        except (TypeError, ValueError):
            ids = []
        out["role_ids"] = [int(r) for r in ids if str(r).isdigit()]
        return out

    def nuke_incident(self, incident_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM nuke_incidents WHERE id = ?", (incident_id,)
            ).fetchone()
        return self._incident_out(row) if row else None

    def recent_nuke_incidents(self, guild_id: int, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM nuke_incidents WHERE guild_id = ? ORDER BY id DESC LIMIT ?",
                (guild_id, max(1, int(limit))),
            ).fetchall()
        return [self._incident_out(r) for r in rows]

    def held_incident(self, guild_id: int, user_id: int, since: float) -> dict[str, Any] | None:
        """The newest incident still holding this person: they had roles
        taken or were timed out, at or after ``since``, and nobody has let
        them go. None when nothing holds them."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM nuke_incidents WHERE guild_id = ? AND user_id = ?"
                " AND at >= ? AND restored_at IS NULL AND action IN ('stripped', 'muted')"
                " ORDER BY id DESC LIMIT 1",
                (guild_id, user_id, since),
            ).fetchone()
        return self._incident_out(row) if row else None

    def last_nuke_at(self, guild_id: int) -> float | None:
        with self._lock:
            row = self._db.execute(
                "SELECT MAX(at) AS at FROM nuke_incidents WHERE guild_id = ?", (guild_id,)
            ).fetchone()
        return float(row["at"]) if row and row["at"] is not None else None

    def mark_restored(self, incident_id: int, restored_by: str) -> bool:
        """Mark the roles given back. False when they already were."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE nuke_incidents SET restored_at = ?, restored_by = ?"
                " WHERE id = ? AND restored_at IS NULL",
                (time.time(), restored_by, incident_id),
            )
            self._db.commit()
        return cur.rowcount == 1

    # ---- the owner window's stats ----

    def bump_stats(self, counts: dict[tuple[str, str], int]) -> None:
        """Add to the day's counts. ``counts`` maps (day, key) to how many."""
        rows = [(str(day), str(key)[:120], int(n)) for (day, key), n in counts.items() if n]
        if not rows:
            return
        with self._lock:
            self._db.executemany(
                "INSERT INTO stat_counts (day, key, n) VALUES (?, ?, ?)"
                " ON CONFLICT(day, key) DO UPDATE SET n = n + excluded.n",
                rows,
            )
            self._db.commit()

    def stat_totals(self, since_day: str | None = None) -> dict[str, int]:
        """Each key's count, added up from ``since_day`` on (or ever)."""
        sql = "SELECT key, SUM(n) AS n FROM stat_counts"
        args: tuple[Any, ...] = ()
        if since_day:
            sql += " WHERE day >= ?"
            args = (since_day,)
        with self._lock:
            rows = self._db.execute(sql + " GROUP BY key", args).fetchall()
        return {row["key"]: int(row["n"] or 0) for row in rows}

    def stat_days(self, since_day: str, keys: tuple[str, ...]) -> dict[str, dict[str, int]]:
        """Day by day, from ``since_day`` on, for the keys asked for."""
        if not keys:
            return {}
        marks = ",".join("?" for _ in keys)
        with self._lock:
            rows = self._db.execute(
                f"SELECT day, key, n FROM stat_counts WHERE day >= ? AND key IN ({marks})",
                (since_day, *keys),
            ).fetchall()
        out: dict[str, dict[str, int]] = {}
        for row in rows:
            out.setdefault(row["day"], {})[row["key"]] = int(row["n"] or 0)
        return out

    def stat_first_day(self) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT MIN(day) AS day FROM stat_counts").fetchone()
        return row["day"] if row and row["day"] else None

    def record_counts(self) -> dict[str, int]:
        """How much of everything the database holds, across every server."""
        queries = {
            "tickets": "SELECT COUNT(*) FROM tickets",
            "tickets_open": "SELECT COUNT(*) FROM tickets WHERE status = 'open'",
            "applications": "SELECT COUNT(*) FROM applications",
            "applications_pending": "SELECT COUNT(*) FROM applications WHERE status = 'pending'",
            "staff_records": "SELECT COUNT(*) FROM staff_records",
            "lockdowns": "SELECT COUNT(*) FROM lockdowns",
            "nuke_incidents": "SELECT COUNT(*) FROM nuke_incidents",
        }
        out: dict[str, int] = {}
        with self._lock:
            for name, sql in queries.items():
                out[name] = int(self._db.execute(sql).fetchone()[0] or 0)
        return out

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        with self._lock:
            row = self._db.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO meta (key, value) VALUES (?, ?)"
                " ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (key, value),
            )
            self._db.commit()
