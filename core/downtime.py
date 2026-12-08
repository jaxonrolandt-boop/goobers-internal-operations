"""Saying so in Discord when the bot is down.

The bot cannot announce its own outage, so this is split in two. The bot
writes data/heartbeat.json every few seconds while it runs. The tray, which
stays running when the bot does not, reads it and posts to each server's
alert channel through Discord's web API, with the bot's own token, so the
message comes from the bot's account even while the bot is off.

What can be said, and when:

* The bot stops answering while the tray is running: once it has been
  quiet for ``security.down_alert_minutes``, "down", with the likeliest
  reason; then "back" when it returns.
* The PC was off, or the tray was not running: nobody was watching, so
  nothing could be said at the time. When the tray starts again and the bot
  comes back, it says how long it was offline. If the bot does not come back
  within the same few minutes, it says "down".
* Somebody quits the tray: there will be nobody watching, so it says so
  straight away, and "back" once a tray is running again and the bot is up.

Short outages -- a restart, an update -- are not mentioned at all.

Nothing here imports discord.py: the tray runs this, and the tray should not
have to load the whole of Discord's client to send one message.
"""
from __future__ import annotations

import json
import logging
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("downtime")

HEARTBEAT = "heartbeat.json"
STATE = "downtime.json"
# How often the bot writes its heartbeat, and how old one may get before the
# bot counts as not answering. Three missed beats and a margin.
BEAT_SECONDS = 20
FRESH_SECONDS = 75
API = "https://discord.com/api/v10"
USER_AGENT = "DiscordBot (https://discord.com, 1.0) goobers-internal-operations"

# (ok, permanent): permanent means trying again would not help.
SendResult = tuple[bool, bool]
Sender = Callable[[str, int, str, dict[str, Any]], SendResult]


# ---- settings ----

def _whole(value: Any, default: int, low: int, high: int) -> int:
    if isinstance(value, bool):
        return default
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(low, min(high, number))


def down_settings(cfg: Any) -> dict[str, Any]:
    return {
        "enabled": cfg.get("security.down_alerts") is not False,
        "minutes": _whole(cfg.get("security.down_alert_minutes"), 3, 1, 24 * 60),
    }


def alert_channel_id(cfg: Any) -> int | None:
    """A server's alert channel, or its log channel when none was chosen."""
    for path in ("security.alert_channel_id", "log_channel_id"):
        try:
            value = int(cfg.get(path))
        except (TypeError, ValueError):
            continue
        if value:
            return value
    return None


def _role_ids(raw: Any) -> list[int]:
    out: list[int] = []
    for item in raw if isinstance(raw, list) else []:
        try:
            out.append(int(item))
        except (TypeError, ValueError):
            continue
    return out


def alert_role_ids(cfg: Any) -> list[int]:
    return _role_ids(cfg.get("security.alert_role_ids"))


def down_role_ids(cfg: Any) -> list[int]:
    """Who is pinged when the bot goes down: the roles chosen for that, or
    the same roles as any other alert when none were. Empty pings the
    server owner."""
    return _role_ids(cfg.get("security.down_alert_role_ids")) or alert_role_ids(cfg)


# ---- the heartbeat ----

def _write_json(path: Path, data: dict[str, Any]) -> None:
    """Written whole or not at all: a reader never sees half a file."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def read_json(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def write_heartbeat(
    data_dir: Path,
    *,
    connected: bool,
    started: float,
    owners: dict[str, str],
    now: float | None = None,
) -> None:
    """Called by the bot. owners maps each server to its owner, so the tray
    knows whom to ping without asking Discord."""
    _write_json(
        Path(data_dir) / HEARTBEAT,
        {
            "ts": time.time() if now is None else now,
            "connected": bool(connected),
            "started": started,
            "pid": os.getpid(),
            "owners": owners,
        },
    )


def is_up(beat: dict[str, Any] | None, now: float) -> bool:
    if not beat:
        return False
    try:
        age = now - float(beat.get("ts") or 0)
    except (TypeError, ValueError):
        return False
    return age <= FRESH_SECONDS and bool(beat.get("connected"))


# ---- sending ----

def post_message(token: str, channel_id: int, content: str, mentions: dict[str, Any]) -> SendResult:
    """One message to one channel, as the bot. (sent, permanent failure)."""
    body = json.dumps({"content": content, "allowed_mentions": mentions}).encode("utf-8")
    request = urllib.request.Request(
        f"{API}/channels/{int(channel_id)}/messages",
        data=body,
        method="POST",
        headers={
            "Authorization": f"Bot {token}",
            "Content-Type": "application/json",
            "User-Agent": USER_AGENT,
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:  # noqa: S310 - fixed https URL
            return 200 <= response.status < 300, False
    except urllib.error.HTTPError as exc:
        # 429 and 5xx are Discord asking for later. Anything else in the 400s
        # -- no access to the channel, a channel that is gone, a bad token --
        # will be the same answer every time.
        permanent = 400 <= exc.code < 500 and exc.code != 429
        log.warning("Discord refused the alert for channel %s: HTTP %s", channel_id, exc.code)
        return False, permanent
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        log.info("could not reach Discord for the alert: %s", exc)
        return False, False


def read_token(root: Path) -> str:
    """The bot token from .env. Read when needed and never kept or logged."""
    try:
        from dotenv import dotenv_values
    except ImportError:  # pragma: no cover - the venv always has it
        return ""
    return str(dotenv_values(Path(root) / ".env").get("DISCORD_TOKEN") or "").strip()


# ---- the watch ----

def _span(seconds: float) -> str:
    total = max(0, int(seconds))
    days, rest = divmod(total, 86400)
    hours, rest = divmod(rest, 3600)
    minutes = rest // 60
    if days:
        return f"{days}d {hours}h"
    if hours:
        return f"{hours}h {minutes:02d}m"
    return f"{max(1, minutes)} min"


class Watch:
    """Run by the tray, every few seconds. Decides what to say, and says it.

    Its memory is data/downtime.json, so an outage that began under one tray
    -- before an update, say -- is finished by the next.
    """

    def __init__(
        self,
        root: Path,
        *,
        send: Sender | None = None,
        token: Callable[[], str] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.root = Path(root)
        self.data = self.root / "data"
        self.clock = clock
        self.started = clock()
        self._send = send or post_message
        self._token = token or (lambda: read_token(self.root))
        self.state: dict[str, Any] = read_json(self.data / STATE) or {}

    # -- what the tray tells it --

    def mark_stopped(self, why: str = "it was stopped from the tray") -> None:
        """The bot was stopped on purpose. Still worth saying, but truthfully."""
        self.state["stopped"] = {"at": self.clock(), "why": why}
        self._save()

    def clear_stopped(self) -> None:
        if self.state.pop("stopped", None) is not None:
            self._save()

    def tray_quitting(self) -> None:
        """Nobody will be watching after this, so say so now."""
        now = self.clock()
        outage = self.state.get("outage") or {"since": now, "before": False}
        if not outage.get("alerted"):
            outage["why"] = "the tray icon on the server PC was closed, which stops the bot"
            self.state["outage"] = outage
            self._announce_down(outage, now)
        self._save()

    # -- the regular look --

    def tick(self, process_alive: bool | None = None) -> str:
        """One look. Returns what happened, for the log and the tests."""
        now = self.clock()
        cfg = self._config()
        if cfg is None:
            return "no config"
        settings = down_settings(cfg)
        if not settings["enabled"]:
            if self.state.pop("outage", None) is not None:
                self._save()
            return "off"
        grace = settings["minutes"] * 60
        beat = read_json(self.data / HEARTBEAT)

        if is_up(beat, now):
            self.state.pop("stopped", None)
            outage = self.state.get("outage")
            if outage is None:
                return "up"
            down_for = now - float(outage.get("since") or now)
            if outage.get("alerted"):
                if self._announce(outage, "back", now, self._back_text(outage, now), ping=False):
                    self.state.pop("outage", None)
                    self._save()
                    return "said back"
                self._save()
                return "back, still telling"
            if outage.get("before") and down_for >= grace:
                if self._announce(outage, "back", now, self._gap_text(outage, now), ping=False):
                    self.state.pop("outage", None)
                    self._save()
                    return "said it was offline"
                self._save()
                return "back, still telling"
            self.state.pop("outage", None)
            self._save()
            return "short outage, not mentioned"

        outage = self.state.get("outage")
        if outage is None:
            since = now
            if beat:
                try:
                    since = min(now, float(beat.get("ts") or now))
                except (TypeError, ValueError):
                    since = now
            outage = {"since": since, "before": since < self.started - 5}
            self.state["outage"] = outage
            self._save()
        if outage.get("alerted"):
            return "down, already said"
        # An outage that began before this tray did gets the same few minutes
        # from the tray's start: the bot is still starting up.
        clock_from = max(float(outage["since"]), self.started) if outage.get("before") else float(outage["since"])
        if now - clock_from < grace:
            return "down, waiting"
        outage["why"] = self._why(beat, outage, process_alive, now)
        self._announce_down(outage, now)
        self._save()
        return "said down" if outage.get("alerted") else "down, still telling"

    # -- the words --

    def _why(self, beat: dict[str, Any] | None, outage: dict[str, Any], alive: bool | None, now: float) -> str:
        stopped = self.state.get("stopped")
        if stopped:
            return str(stopped.get("why") or "it was stopped on purpose")
        if outage.get("before"):
            return "the server PC was off or restarting, and the bot has not come back since"
        if alive is False:
            return "it stopped by itself. data\\bot.log on the server PC says why"
        if beat and now - float(beat.get("ts") or 0) <= FRESH_SECONDS:
            return "it is running but cannot reach Discord. The server PC may have lost its internet"
        if alive:
            return "it is running but has stopped answering"
        return "it is not running"

    @staticmethod
    def _down_text(outage: dict[str, Any]) -> str:
        since = int(float(outage["since"]))
        return (
            f"\N{LARGE RED CIRCLE} **The bot is down.** Last seen <t:{since}:R>, at <t:{since}:t>: "
            f"{outage.get('why') or 'no reason known'}.\n"
            "This channel will be told when it is back."
        )

    @staticmethod
    def _back_text(outage: dict[str, Any], now: float) -> str:
        since = int(float(outage["since"]))
        return (
            f"\N{LARGE GREEN CIRCLE} **The bot is back.** It was down for "
            f"{_span(now - since)}, from <t:{since}:t> to <t:{int(now)}:t>."
        )

    @staticmethod
    def _gap_text(outage: dict[str, Any], now: float) -> str:
        since = int(float(outage["since"]))
        return (
            f"\N{LARGE YELLOW CIRCLE} **The bot is back after {_span(now - since)} offline**, "
            f"from <t:{since}:f> to <t:{int(now)}:t>. Nothing could be said at the time: "
            "the server PC was off, restarting or without internet."
        )

    # -- saying it --

    def _announce_down(self, outage: dict[str, Any], now: float) -> None:
        if self._announce(outage, "down", now, self._down_text(outage), ping=True):
            outage["alerted"] = True
            outage["alerted_at"] = now

    def _announce(self, outage: dict[str, Any], kind: str, now: float, text: str, *, ping: bool) -> bool:
        """Post to every server's alert channel that has not had it yet.
        True once every one has it, or has refused it for good."""
        done: list[str] = outage.setdefault(f"sent_{kind}", [])
        targets = self._targets(ping)
        if not targets:
            return True
        token = ""
        for channel_id, mentions, prefix in targets:
            if str(channel_id) in done:
                continue
            if not token:
                token = self._token()
                if not token:
                    log.warning("no bot token in .env, so the alert cannot be sent")
                    return True
            ok, permanent = self._send(token, channel_id, f"{prefix}{text}"[:2000], mentions)
            if ok or permanent:
                done.append(str(channel_id))
        return all(str(c) in done for c, _, _ in targets)

    def _targets(self, ping: bool) -> list[tuple[int, dict[str, Any], str]]:
        cfg = self._config()
        if cfg is None:
            return []
        beat = read_json(self.data / HEARTBEAT) or {}
        owners = beat.get("owners") if isinstance(beat.get("owners"), dict) else {}
        out = []
        seen: set[int] = set()
        for guild_id in cfg.guild_ids():
            gcfg = cfg.for_guild(guild_id)
            channel = alert_channel_id(gcfg)
            if not channel or channel in seen:
                continue
            seen.add(channel)
            mentions: dict[str, Any] = {"parse": []}
            prefix = ""
            if ping:
                roles = down_role_ids(gcfg)
                owner = str(owners.get(str(guild_id)) or "")
                if roles:
                    mentions["roles"] = [str(r) for r in roles]
                    prefix = " ".join(f"<@&{r}>" for r in roles) + " "
                elif owner.isdigit():
                    mentions["users"] = [owner]
                    prefix = f"<@{owner}> "
            out.append((channel, mentions, prefix))
        return out

    # -- files --

    def _config(self) -> Any:
        from core.config import Config

        try:
            return Config(self.root / "config.json")
        except (OSError, ValueError):
            return None

    def _save(self) -> None:
        try:
            _write_json(self.data / STATE, self.state)
        except OSError:
            log.exception("could not save %s", STATE)
