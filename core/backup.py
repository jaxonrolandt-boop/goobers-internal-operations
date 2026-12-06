"""Nightly copies of the three things that cannot be rebuilt from the code:
the settings, the database, and the audit log.

They go in ``data/backups/nightly/<date>/``. The folder for a day appears all
at once: it is filled under another name and renamed into place only when
every file is in it, so a half-written backup never looks like a finished one.

``.env`` is never copied. It holds the bot token, and a second copy of a
secret is a second thing to lose.

The second half of this file puts a backup back. That is never done to a
running bot: the owner window stages it, and it is applied the next time the
bot starts, before the settings or the database have been opened.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import shutil
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

FOLDER = "backups"
NIGHTLY = "nightly"
# Made from the owner window, with "Back up now".
MANUAL = "manual"
# What was there the moment before a restore replaced it.
BEFORE_RESTORE = "before-restore"
# update.py's own backups sit beside these, as update-<stamp>.
UPDATE_PREFIX = "update-"
STAMP = "%Y%m%d-%H%M%S"
KEEP_MANUAL = 10
KEEP_BEFORE_RESTORE = 5
# The restore waiting for the next start, and what became of the last one.
PENDING = "restore.pending"
RESTORE_RESULT = "restore-result.json"
PARTS = ("config.json", "bot.db", "audit.jsonl")
# Not before this hour by the PC's own clock, so the copy is taken when the
# server is at its quietest.
HOUR = 4
PARTIAL = ".partial"


def nightly_dir(data_dir: Path | str) -> Path:
    return Path(data_dir) / FOLDER / NIGHTLY


def _day(name: str) -> dt.date | None:
    """The date a backup folder is named for. None for anything else."""
    try:
        return dt.date.fromisoformat(name)
    except ValueError:
        return None


def days(folder: Path | str) -> list[dt.date]:
    """Every finished backup in the folder, oldest first."""
    folder = Path(folder)
    if not folder.is_dir():
        return []
    found = []
    for entry in folder.iterdir():
        day = _day(entry.name)
        if day is not None and entry.is_dir():
            found.append(day)
    return sorted(found)


def latest(folder: Path | str) -> dt.date | None:
    found = days(folder)
    return found[-1] if found else None


def is_due(folder: Path | str, now: dt.datetime, hour: int = HOUR) -> bool:
    """Whether today's backup still has to be made.

    A PC that was switched off at four in the morning takes its backup when
    the bot next runs, rather than skipping the day.
    """
    if now.hour < hour:
        return False
    return not (Path(folder) / now.date().isoformat()).is_dir()


def copy_database(source: Path | str, target: Path | str) -> None:
    """Copy a SQLite database that may be in use.

    A plain file copy of a live database can catch it mid-write, and in WAL
    mode the newest rows are not in the main file at all. SQLite's own backup
    reads a consistent snapshot through a connection of its own.
    """
    # mode=ro: a backup must never be the thing that creates or alters the
    # database it was asked to copy.
    uri = Path(source).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=30.0)) as src:
        with closing(sqlite3.connect(str(target))) as dst:
            src.backup(dst)
        # The copy is opened once more to be checked. A backup that cannot
        # be read is worse than none, because it looks like one.
        with closing(sqlite3.connect(str(target))) as check:
            row = check.execute("PRAGMA integrity_check").fetchone()
    if not row or row[0] != "ok":
        raise RuntimeError(f"the copy of {Path(source).name} did not pass its check")


def snapshot(
    config_path: Path | str,
    data_dir: Path | str,
    *,
    now: dt.datetime | None = None,
    folder: Path | str | None = None,
    name: str | None = None,
) -> dict:
    """Make today's backup. Returns ``{"day", "path", "files", "bytes"}``.

    ``name`` is the folder to make, for a backup that is not the nightly one.

    Raises OSError, sqlite3.Error or RuntimeError if it could not be made;
    nothing is left behind under the day's name in that case.
    """
    now = now or dt.datetime.now()
    config_path = Path(config_path)
    data_dir = Path(data_dir)
    folder = Path(folder) if folder is not None else nightly_dir(data_dir)
    day = name or now.date().isoformat()
    final = folder / day
    work = folder / f"{day}{PARTIAL}"

    folder.mkdir(parents=True, exist_ok=True)
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    try:
        files: list[str] = []
        if config_path.is_file():
            shutil.copyfile(config_path, work / "config.json")
            files.append("config.json")
        database = data_dir / "bot.db"
        if database.is_file():
            copy_database(database, work / "bot.db")
            files.append("bot.db")
        audit = data_dir / "audit.jsonl"
        if audit.is_file():
            shutil.copyfile(audit, work / "audit.jsonl")
            files.append("audit.jsonl")
        if not files:
            raise RuntimeError("there was nothing to back up")
        size = sum((work / name).stat().st_size for name in files)
        if final.exists():
            shutil.rmtree(final)
        os.replace(work, final)
    except BaseException:
        shutil.rmtree(work, ignore_errors=True)
        raise
    return {"day": day, "path": str(final), "files": files, "bytes": size}


def prune(
    folder: Path | str, keep_days: int, *, now: dt.datetime | None = None
) -> list[str]:
    """Delete backups older than ``keep_days``. Returns the days removed.

    Only folders named for a date are ever touched, the newest backup is
    always kept however old it is, and a ``keep_days`` below one keeps
    everything.
    """
    folder = Path(folder)
    if keep_days < 1 or not folder.is_dir():
        return []
    now = now or dt.datetime.now()
    oldest_kept = now.date() - dt.timedelta(days=keep_days - 1)
    found = days(folder)
    removed: list[str] = []
    for day in found[:-1]:
        if day < oldest_kept:
            shutil.rmtree(folder / day.isoformat(), ignore_errors=True)
            removed.append(day.isoformat())
    # Anything a crash left half-written, except today's, which may be the
    # backup being made right now.
    for entry in folder.iterdir():
        if entry.name.endswith(PARTIAL) and entry.is_dir():
            day = _day(entry.name[: -len(PARTIAL)])
            if day is not None and day != now.date():
                shutil.rmtree(entry, ignore_errors=True)
    return removed

# ---- backups made on request, and the list of everything there is -------------


def _stamp(name: str) -> dt.datetime | None:
    try:
        return dt.datetime.strptime(name, STAMP)
    except ValueError:
        return None


def keep_newest(folder: Path | str, keep: int) -> list[str]:
    """Delete all but the newest ``keep`` stamped backups in a folder."""
    folder = Path(folder)
    if keep < 1 or not folder.is_dir():
        return []
    found = sorted(
        entry.name for entry in folder.iterdir()
        if entry.is_dir() and _stamp(entry.name) is not None
    )
    removed = []
    for name in found[:-keep]:
        shutil.rmtree(folder / name, ignore_errors=True)
        removed.append(name)
    return removed


def snapshot_now(
    config_path: Path | str, data_dir: Path | str, *, now: dt.datetime | None = None
) -> dict:
    """A backup made because somebody asked for one. Returns what snapshot()
    does, plus the ``id`` the list knows it by."""
    now = now or dt.datetime.now()
    folder = Path(data_dir) / FOLDER / MANUAL
    name = now.strftime(STAMP)
    made = snapshot(config_path, data_dir, now=now, folder=folder, name=name)
    keep_newest(folder, KEEP_MANUAL)
    made["id"] = f"{MANUAL}/{name}"
    return made


_IDENT = re.compile(
    r"^(?:nightly/\d{4}-\d{2}-\d{2}"
    r"|manual/\d{8}-\d{6}"
    r"|before-restore/\d{8}-\d{6}"
    r"|update-\d{8}-\d{6})$"
)


def find(data_dir: Path | str, ident: Any) -> Path | None:
    """The folder a backup's id names, or None.

    The id comes from a browser, so it is matched against the few shapes a
    real one can have before it is allowed anywhere near a path.
    """
    if not isinstance(ident, str) or not _IDENT.match(ident):
        return None
    root = (Path(data_dir) / FOLDER).resolve()
    folder = (root / ident).resolve()
    if root not in folder.parents or not folder.is_dir():
        return None
    return folder


def _row(kind: str, ident: str, folder: Path, when: float) -> dict[str, Any] | None:
    files = [name for name in PARTS if (folder / name).is_file()]
    if not any(name in files for name in ("config.json", "bot.db")):
        return None
    row: dict[str, Any] = {
        "id": ident,
        "kind": kind,
        "when": when,
        "files": files,
        "bytes": sum((folder / name).stat().st_size for name in files),
    }
    if kind == "update":
        try:
            about = json.loads((folder / "about.json").read_text(encoding="utf-8"))
            row["note"] = str(about.get("bundle") or "")[:120]
        except (OSError, ValueError, AttributeError):
            pass
    return row


def catalogue(data_dir: Path | str) -> list[dict[str, Any]]:
    """Every backup that could be restored from, newest first."""
    root = Path(data_dir) / FOLDER
    rows: list[dict[str, Any]] = []

    def each(folder: Path):
        try:
            return [entry for entry in folder.iterdir() if entry.is_dir()]
        except OSError:
            return []

    for entry in each(root / NIGHTLY):
        day = _day(entry.name)
        if day is None:
            continue
        try:
            when = max((entry / name).stat().st_mtime for name in PARTS if (entry / name).is_file())
        except (OSError, ValueError):
            when = dt.datetime.combine(day, dt.time(HOUR)).timestamp()
        row = _row("nightly", f"{NIGHTLY}/{entry.name}", entry, when)
        if row:
            rows.append(row)

    for kind, sub in (("manual", MANUAL), ("before-restore", BEFORE_RESTORE)):
        for entry in each(root / sub):
            made = _stamp(entry.name)
            if made is None:
                continue
            row = _row(kind, f"{sub}/{entry.name}", entry, made.timestamp())
            if row:
                rows.append(row)

    for entry in each(root):
        if not entry.name.startswith(UPDATE_PREFIX):
            continue
        made = _stamp(entry.name[len(UPDATE_PREFIX):])
        if made is None:
            continue
        row = _row("update", entry.name, entry, made.timestamp())
        if row:
            rows.append(row)

    rows.sort(key=lambda r: (r["when"], r["id"]), reverse=True)
    return rows


def inspect(folder: Path | str) -> dict[str, Any]:
    """What in a backup is fit to restore: ``{"settings", "database", "problems"}``."""
    folder = Path(folder)
    problems: list[str] = []

    settings = False
    config = folder / "config.json"
    if config.is_file():
        try:
            settings = isinstance(json.loads(config.read_text(encoding="utf-8")), dict)
        except (OSError, ValueError):
            settings = False
        if not settings:
            problems.append("its settings file cannot be read")

    database = False
    db = folder / "bot.db"
    if db.is_file():
        try:
            uri = db.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=10.0)) as conn:
                row = conn.execute("PRAGMA integrity_check").fetchone()
                tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            database = bool(row) and row[0] == "ok" and "tickets" in tables
        except sqlite3.Error:
            database = False
        if not database:
            problems.append("its database does not pass its check")
    return {"settings": settings, "database": database, "problems": problems}


# ---- putting one back ----------------------------------------------------------


def pending_restore(data_dir: Path | str) -> dict[str, Any] | None:
    """The restore waiting for the next start, if there is one."""
    try:
        data = json.loads((Path(data_dir) / PENDING).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("id") else None


def cancel_restore(data_dir: Path | str) -> bool:
    try:
        (Path(data_dir) / PENDING).unlink()
        return True
    except OSError:
        return False


def stage_restore(
    data_dir: Path | str,
    ident: Any,
    *,
    settings: bool,
    database: bool,
    by: str = "",
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Line a backup up to be restored at the next start.

    Raises ValueError, with words fit to show, if it cannot be. Nothing is
    replaced here: a database cannot be swapped under a running bot.
    """
    if not (settings or database):
        raise ValueError("choose the settings, the database, or both")
    folder = find(data_dir, ident)
    if folder is None:
        raise ValueError("that backup is not there any more")
    state = inspect(folder)
    if settings and not state["settings"]:
        raise ValueError("that backup holds no settings that can be read")
    if database and not state["database"]:
        raise ValueError("that backup holds no database that passes its check")
    now = now or dt.datetime.now()
    pending = {
        "id": ident,
        "settings": bool(settings),
        "database": bool(database),
        "by": str(by or "")[:80],
        "at": now.isoformat(timespec="seconds"),
    }
    path = Path(data_dir) / PENDING
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(pending, indent=2), encoding="utf-8")
    os.replace(temp, path)
    return pending


def _keep_what_is_there(config_path: Path, data_dir: Path, now: dt.datetime) -> str:
    """Copy the live settings and database aside. Returns the copy's id."""
    folder = data_dir / FOLDER / BEFORE_RESTORE
    name = now.strftime(STAMP)
    try:
        snapshot(config_path, data_dir, now=now, folder=folder, name=name)
    except (sqlite3.Error, RuntimeError):
        # The database will not open, which may be the very reason for the
        # restore. Keep its bytes as they are: still better than nothing.
        target = folder / name
        target.mkdir(parents=True, exist_ok=True)
        for source in (config_path, data_dir / "bot.db", data_dir / "bot.db-wal"):
            if source.is_file():
                shutil.copyfile(source, target / source.name)
    keep_newest(folder, KEEP_BEFORE_RESTORE)
    return f"{BEFORE_RESTORE}/{name}"


def _put(source: Path, target: Path) -> None:
    temp = target.with_name(target.name + ".restoring")
    shutil.copyfile(source, temp)
    os.replace(temp, target)


def apply_pending_restore(
    config_path: Path | str, data_dir: Path | str, *, now: dt.datetime | None = None
) -> dict[str, Any] | None:
    """Carry out a staged restore. Called once, as the bot starts, before the
    settings and the database are opened.

    Returns what happened, or None when nothing was waiting. Never raises: a
    restore that cannot be done must leave the bot able to start on what it
    had. The outcome is also left in ``restore-result.json`` for the audit log.
    """
    config_path = Path(config_path)
    data_dir = Path(data_dir)
    pending = pending_restore(data_dir)
    if pending is None:
        # A file that is there and cannot be read would otherwise be tried
        # again at every start.
        cancel_restore(data_dir)
        return None
    # Gone first. Whatever happens below, it is not tried twice.
    cancel_restore(data_dir)

    now = now or dt.datetime.now()
    result: dict[str, Any] = {
        "outcome": "failed",
        "id": str(pending.get("id")),
        "settings": bool(pending.get("settings")),
        "database": bool(pending.get("database")),
        "by": str(pending.get("by") or ""),
        "at": now.isoformat(timespec="seconds"),
    }
    try:
        folder = find(data_dir, pending.get("id"))
        if folder is None:
            raise ValueError("the backup was not there any more")
        state = inspect(folder)
        if result["settings"] and not state["settings"]:
            raise ValueError("the backup's settings could not be read")
        if result["database"] and not state["database"]:
            raise ValueError("the backup's database did not pass its check")
        if not (result["settings"] or result["database"]):
            raise ValueError("nothing was chosen to restore")

        result["saved"] = _keep_what_is_there(config_path, data_dir, now)
        if result["database"]:
            # The write-ahead files belong to the database being replaced.
            # Left behind, SQLite could try to apply them to the new one.
            for leftover in ("bot.db-wal", "bot.db-shm"):
                try:
                    (data_dir / leftover).unlink()
                except FileNotFoundError:
                    pass
            _put(folder / "bot.db", data_dir / "bot.db")
        if result["settings"]:
            _put(folder / "config.json", config_path)
        result["outcome"] = "restored"
    except Exception as exc:  # noqa: BLE001 - the bot must still start
        result["reason"] = f"{type(exc).__name__}: {exc}"[:300]

    try:
        (data_dir / RESTORE_RESULT).write_text(json.dumps(result, indent=2), encoding="utf-8")
    except OSError:
        pass
    return result
