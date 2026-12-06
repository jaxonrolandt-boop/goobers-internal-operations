"""Secret hashing, attempt throttling, and append-only audit logging.

Nothing in this module ever writes a plaintext secret to disk or to a log.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

# scrypt cost. n must be a power of two. 2**14 with r=8 needs ~16 MiB per
# hash, which stays under OpenSSL's default memory ceiling while still being
# slow enough (~50-100 ms) that brute forcing a password is unattractive.
_SCRYPT_N = 2**14
_SCRYPT_R = 8
_SCRYPT_P = 1
_DKLEN = 64
_MAXMEM = 96 * 1024 * 1024


def hash_secret(secret: str) -> str:
    """Hash a password into a self-describing string that is safe to store."""
    if not secret:
        raise ValueError("refusing to hash an empty secret")
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_DKLEN,
        maxmem=_MAXMEM,
    )
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_secret(stored: str, attempt: str) -> bool:
    """Constant-time comparison of `attempt` against a hash_secret() string."""
    if not stored or not attempt:
        return False
    try:
        scheme, n, r, p, salt_hex, hash_hex = stored.split("$")
        if scheme != "scrypt":
            return False
        expected = bytes.fromhex(hash_hex)
        dk = hashlib.scrypt(
            attempt.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=int(n),
            r=int(r),
            p=int(p),
            dklen=len(expected),
            maxmem=_MAXMEM,
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


def new_token(nbytes: int = 32) -> str:
    """A URL-safe random token for sessions and one-time codes."""
    return secrets.token_urlsafe(nbytes)


def new_numeric_code(digits: int = 8) -> str:
    """A short numeric code that is easy to retype into Discord."""
    return "".join(secrets.choice("0123456789") for _ in range(digits))


@dataclass
class _Bucket:
    failures: int = 0
    locked_until: float = 0.0


@dataclass
class AttemptLimiter:
    """Per-identity failure throttle with exponential lockout.

    Keyed by whatever identity string the caller chooses (a Discord user id,
    a panel session, the string "panel"). Lives in memory only, so a bot
    restart clears it -- the audit log is the durable record.
    """

    max_failures: int = 3
    base_lockout: float = 60.0
    max_lockout: float = 3600.0
    _buckets: dict[str, _Bucket] = field(default_factory=dict)

    def locked_for(self, key: str) -> float:
        """Seconds remaining on a lockout, or 0.0 if not locked."""
        bucket = self._buckets.get(key)
        if bucket is None:
            return 0.0
        return max(0.0, bucket.locked_until - time.monotonic())

    def record_failure(self, key: str) -> float:
        """Count a failure. Returns the new lockout length in seconds."""
        bucket = self._buckets.setdefault(key, _Bucket())
        bucket.failures += 1
        if bucket.failures >= self.max_failures:
            overage = bucket.failures - self.max_failures
            delay = min(self.base_lockout * (2**overage), self.max_lockout)
            bucket.locked_until = time.monotonic() + delay
            return delay
        return 0.0

    def record_success(self, key: str) -> None:
        self._buckets.pop(key, None)

    def failures(self, key: str) -> int:
        bucket = self._buckets.get(key)
        return bucket.failures if bucket else 0


# What is written where somebody used to be, once they have been erased.
ERASED = "erased"
# A Discord id standing by itself.
_SNOWFLAKE = re.compile(r"(?<!\d)\d{15,20}(?!\d)")
# Where a line names who did something, by a label rather than an id.
_PERSON_KEYS = ("by", "actor", "closed_by", "discord_name")
# What was written about somebody on a line about their own staff record.
_RECORD_TEXT = ("detail", "reason", "role")
# The bot's own names for itself. Nobody is erased by matching one of these.
_OWN_LABELS = frozenset({
    "panel", "the control panel", "the local panel", "the owner",
    "the owner window", "the inactivity timer",
})


class AuditLog:
    """Append-only JSONL audit trail.

    One JSON object per line so it stays greppable and survives partial
    writes. Every security-relevant decision goes through here, including
    the ones that were refused.
    """

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()

    def write(self, event: str, **fields: Any) -> None:
        record: dict[str, Any] = {
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "event": event,
        }
        for key, value in fields.items():
            # Belt and braces: never let a caller slip a secret into the log.
            if any(word in key.lower() for word in ("password", "secret", "token", "code")):
                record[key] = "<redacted>"
            else:
                record[key] = value
        line = json.dumps(record, ensure_ascii=False, default=str)
        with self._lock, self.path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

    def tail(self, limit: int = 100) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        with self._lock, self.path.open("r", encoding="utf-8") as fh:
            lines = fh.readlines()[-limit:]
        out: list[dict[str, Any]] = []
        for line in lines:
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
        return out

    # ---- taking one person out ----
    #
    # The log is append-only for everything the bot does by itself. This is
    # the one exception, and it is the owner's to make: somebody who has asked
    # for their data to be deleted is blanked out of the lines they are in.
    # The lines stay, so the log still says that something happened and when.

    @staticmethod
    def _in_scope(record: dict[str, Any], guild_id: Any) -> bool:
        """Lines of one server, and the lines that belong to no server."""
        if guild_id is None:
            return True
        own = record.get("guild_id")
        return own in (None, "", "all") or str(own) == str(guild_id)

    def mentions(self, user_ids: Any, *, guild_id: Any = None) -> dict[int, int]:
        """How many lines name each of these people by their Discord id."""
        wanted = {int(u) for u in user_ids}
        counts = {u: 0 for u in wanted}
        if not wanted or not self.path.exists():
            return counts
        with self._lock, self.path.open("r", encoding="utf-8") as fh:
            lines = fh.readlines()
        for line in lines:
            found = {int(t) for t in _SNOWFLAKE.findall(line)} & wanted
            if not found:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                record = None
            if isinstance(record, dict) and not self._in_scope(record, guild_id):
                continue
            for user_id in found:
                counts[user_id] += 1
        return counts

    @staticmethod
    def _without(
        record: dict[str, Any], user_id: int, token: "re.Pattern[str]", names: set[str]
    ) -> dict[str, Any] | None:
        """One line with a person taken out, or None when they are not in it."""
        hit = False

        def clean(value: Any) -> Any:
            nonlocal hit
            if isinstance(value, bool):
                return value
            if isinstance(value, int):
                if value == user_id:
                    hit = True
                    return ERASED
                return value
            if isinstance(value, str):
                new = token.sub(ERASED, value)
                if new != value:
                    hit = True
                return new
            if isinstance(value, list):
                return [clean(item) for item in value]
            if isinstance(value, dict):
                out: dict[Any, Any] = {}
                for key, item in value.items():
                    new_key = token.sub(ERASED, key) if isinstance(key, str) else key
                    if new_key != key:
                        hit = True
                    out[new_key] = clean(item)
                return out
            return value

        out: dict[str, Any] = {}
        for key, value in record.items():
            out[key] = value if key in ("ts", "event") else clean(value)
        by_id = hit

        uid = str(user_id)
        # The name that signed in is theirs when the id beside it is.
        if "discord_name" in out and str(record.get("discord_id")) == uid:
            out["discord_name"] = ERASED
        for key in _PERSON_KEYS:
            value = record.get(key)
            if not isinstance(value, str):
                continue
            if token.search(value):
                # "discord:<id>", "<name> (<id>)": the whole label goes.
                out[key] = ERASED
            elif value.strip().casefold() in names:
                out[key] = ERASED
                hit = True
        # A line about their own staff record: what was written about them
        # goes with it. On a line they wrote about somebody else it stays.
        about_them = str(record.get("event") or "").startswith("staff.") and (
            str(record.get("user_id")) == uid
        )
        if by_id and about_them:
            for key in _RECORD_TEXT:
                if out.get(key) not in (None, ""):
                    out[key] = ERASED
        return out if hit else None

    def scrub(
        self,
        user_id: int,
        *,
        names: Any = (),
        guild_id: Any = None,
        dry_run: bool = False,
    ) -> int:
        """Blank one person out of the log. Returns how many lines changed.

        Their Discord id is replaced wherever it stands as a whole number,
        and so is a name they are known by, where a line names who did
        something. With guild_id, only that server's lines and the lines that
        belong to no server (signing in to the panel, say) are touched.

        With dry_run nothing is written; the count is what would change.

        The new file is written beside the old one and swapped in, so a
        power cut leaves either the old log or the new one, never half.
        """
        user_id = int(user_id)
        token = re.compile(rf"(?<!\d){user_id}(?!\d)")
        known = {
            str(name).strip().casefold()
            for name in names
            if name and len(str(name).strip()) >= 2
        } - _OWN_LABELS

        with self._lock:
            if not self.path.exists():
                return 0
            with self.path.open("r", encoding="utf-8") as fh:
                lines = fh.readlines()
            # The log knows one more name than anybody can hand in: the one
            # they signed in to the panel under, beside their id.
            for line in lines:
                if not token.search(line):
                    continue
                try:
                    record = json.loads(line)
                except ValueError:
                    continue
                if isinstance(record, dict) and str(record.get("discord_id")) == str(user_id):
                    name = record.get("discord_name")
                    if isinstance(name, str) and len(name.strip()) >= 2:
                        known.add(name.strip().casefold())
            known -= _OWN_LABELS
            # What a name looks like inside a line as it is stored, for skipping
            # the lines that cannot be about them without parsing each one.
            needles = [json.dumps(name, ensure_ascii=False)[1:-1] for name in known]
            out: list[str] = []
            changed = 0
            for line in lines:
                text = line.rstrip("\n")
                ending = line[len(text):]
                if not token.search(text):
                    low = text.casefold()
                    if not any(needle in low for needle in needles):
                        out.append(line)
                        continue
                try:
                    record = json.loads(text)
                except ValueError:
                    record = None
                if not isinstance(record, dict):
                    # A torn line: nothing to parse, so only the id is taken.
                    new = token.sub(ERASED, text)
                    changed += new != text
                    out.append(new + ending)
                    continue
                cleaned = (
                    self._without(record, user_id, token, known)
                    if self._in_scope(record, guild_id)
                    else None
                )
                if cleaned is None:
                    out.append(line)
                    continue
                changed += 1
                out.append(json.dumps(cleaned, ensure_ascii=False, default=str) + ending)
            if not changed or dry_run:
                return changed

            fresh = self.path.with_name(self.path.name + ".new")
            with fresh.open("w", encoding="utf-8") as fh:
                fh.writelines(out)
                fh.flush()
                os.fsync(fh.fileno())
            for attempt in range(60):
                try:
                    os.replace(fresh, self.path)
                    break
                except PermissionError:
                    # Windows will not swap a file somebody is reading, and a
                    # backup may be copying this one. It is quick; wait.
                    if attempt == 59:
                        fresh.unlink(missing_ok=True)
                        raise
                    time.sleep(0.05)
            return changed
