"""Nightly backups, and the note an update leaves behind.

Once a day, after four in the morning by the PC's own clock, the settings,
the database and the audit log are copied to ``data/backups/nightly/<date>``.
Old copies are deleted after ``backups.keep_days``. See core/backup.py.

There are no commands here. A backup that has to be asked for is one that
will not exist on the day it is wanted.
"""
from __future__ import annotations

import asyncio
import datetime as dt
import json
import logging
from pathlib import Path
from typing import Any

from discord.ext import commands, tasks

from core import backup

log = logging.getLogger("bot.backup")

# Written by update.py when it finishes. The bot reads it the next time it
# starts, so the audit log has one writer and still records every update.
UPDATE_RESULT = "update-result.json"


class Backup(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot
        self.cfg = bot.cfg          # type: ignore[attr-defined]
        self.audit = bot.audit      # type: ignore[attr-defined]
        self.data_dir = Path(getattr(bot, "data_dir", "data"))
        # The day a failure was last written to the audit log. A full disk
        # would otherwise add a line every half hour until someone looked.
        self._failed_on: str | None = None

    async def cog_unload(self) -> None:
        if self.backup_loop.is_running():
            self.backup_loop.cancel()

    @commands.Cog.listener()
    async def on_ready(self) -> None:
        self.note_update()
        self.note_restore()
        if not self.backup_loop.is_running():
            self.backup_loop.start()

    def settings(self) -> tuple[bool, int]:
        """(enabled, days to keep)."""
        enabled = self.cfg.get("backups.enabled")
        keep = self.cfg.get("backups.keep_days")
        if isinstance(keep, bool) or not isinstance(keep, int):
            keep = 14
        return enabled is not False, max(1, min(keep, 365))

    # ---- the update note ----

    def note_update(self) -> dict[str, Any] | None:
        """Put the result of the last update in the audit log, once."""
        path = self.data_dir / UPDATE_RESULT
        if not path.is_file():
            return None
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result = None
        try:
            path.unlink()
        except OSError:
            log.warning("could not remove %s", path)
        if not isinstance(result, dict):
            return None

        outcome = str(result.get("outcome") or "")
        event = {
            "installed": "update.installed",
            "rolled_back": "update.rolled_back",
        }.get(outcome)
        if event is None:
            return None
        fields = {
            key: result[key]
            for key in ("release", "previous_release", "version", "previous", "bundle", "changed", "added",
                        "removed", "reason", "at")
            if result.get(key) not in (None, "")
        }
        self.audit.write(event, **fields)
        log.info("%s: %s", event, fields)
        return result

    def note_restore(self) -> dict[str, Any] | None:
        """Put the result of a restore in the audit log, once. The restore
        itself happens before the bot has an audit log to write to."""
        path = self.data_dir / backup.RESTORE_RESULT
        if not path.is_file():
            return None
        try:
            result = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            result = None
        try:
            path.unlink()
        except OSError:
            log.warning("could not remove %s", path)
        if not isinstance(result, dict):
            return None

        event = "backup.restored" if result.get("outcome") == "restored" else "backup.restore_failed"
        fields = {
            key: result[key]
            for key in ("id", "settings", "database", "saved", "reason", "by", "at")
            if result.get(key) not in (None, "")
        }
        fields["backup"] = fields.pop("id", None)
        self.audit.write(event, **fields)
        log.info("%s: %s", event, fields)
        return result

    # ---- the nightly copy ----

    async def run_due(self, now: dt.datetime | None = None) -> dict[str, Any] | None:
        """Make today's backup if it has not been made. Returns what was
        made, or None when there was nothing to do or it could not be done."""
        enabled, keep = self.settings()
        if not enabled:
            return None
        now = now or dt.datetime.now()
        folder = backup.nightly_dir(self.data_dir)
        if not backup.is_due(folder, now):
            return None

        try:
            # Off the event loop: copying the database is disk work, and the
            # bot should go on answering while it happens.
            made = await asyncio.to_thread(
                backup.snapshot, self.cfg.path, self.data_dir, now=now
            )
            removed = await asyncio.to_thread(backup.prune, folder, keep, now=now)
        except Exception as exc:  # noqa: BLE001 - reported, and tried again later
            log.exception("the nightly backup failed")
            today = now.date().isoformat()
            if self._failed_on != today:
                self._failed_on = today
                self.audit.write("backup.failed", error=f"{type(exc).__name__}: {exc}")
            return None

        self._failed_on = None
        self.audit.write(
            "backup.made",
            day=made["day"],
            files=made["files"],
            size_kb=made["bytes"] // 1024,
            pruned=removed,
        )
        log.info("backup made: %s (%d KB)", made["path"], made["bytes"] // 1024)
        return made

    @tasks.loop(minutes=30)
    async def backup_loop(self) -> None:
        try:
            await self.run_due()
        except Exception:  # noqa: BLE001 - one bad pass must not end the loop
            log.exception("backup pass failed")


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(Backup(bot))
