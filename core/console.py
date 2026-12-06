"""The owner window: how the panel tells it apart from any other browser.

The owner window is a browser window opened on the PC the bot runs on, by the
tray. It gets tools no web sign-in gets, so the panel has to know for certain
that a request comes from that window and not from somebody who has signed in
over the internet. Three things together say so:

1. A ticket. The launcher writes a random secret's hash into ``data/`` and
   hands the secret to the window it opens. Only somebody who can write to
   the bot's own folder can make one, and that person can already read the
   bot token. A ticket works once, for a minute and a half.
2. A key. The window trades its ticket for a key it keeps, so that it can
   carry on after the bot restarts without being opened again. The panel
   stores only the key's hash.
3. The request arrived directly. Anything that came through a proxy -- which
   is the only way in from outside this PC -- is refused whatever it holds.
   See is_direct().

Standard library only: the launcher imports this, and it has to work before
anything else in the project does.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
from pathlib import Path
from typing import Any, Mapping

TICKET_FILE = "console.ticket"
KEY_FILE = "console.key"
# One word telling the tray what the owner window asked for.
TRAY_COMMAND = "tray.do"
TRAY_WORDS = ("restart", "stop", "update")
TRAY_MUTEX = "Local\\GoobersInternalOperationsTray"

TICKET_TTL = 90.0
# A key that has not been used for this long is forgotten. The window uses
# its key every time the bot restarts, so only an abandoned one gets here.
KEY_TTL = 30 * 86400.0
# How long a word for the tray stays good. The tray looks every second; a
# word older than this was left by a click made while no tray was running.
COMMAND_TTL = 60.0

LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
LOOPBACK_PEERS = frozenset({"127.0.0.1", "::1", "::ffff:127.0.0.1"})
# Headers a reverse proxy adds on the way through. A browser on this PC
# talking straight to the panel sends none of them, and a caller on the far
# side of a proxy cannot take them off.
PROXY_HEADERS = frozenset(
    {
        "forwarded",
        "via",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-port",
        "x-forwarded-server",
        "x-real-ip",
        "x-original-forwarded-for",
        "cf-connecting-ip",
        "true-client-ip",
    }
)
PROXY_PREFIXES = ("tailscale-", "x-forwarded-", "cf-")


def _digest(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _write(path: Path, payload: dict[str, Any]) -> None:
    """Replace a small file in one step, so it is never read half-written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(path.name + ".tmp")
    temp.write_text(json.dumps(payload), encoding="utf-8")
    os.replace(temp, path)


def _read(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def _forget(path: Path) -> None:
    try:
        path.unlink()
    except OSError:
        pass


def _number(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return 0.0
    return float(value)


# ---- is this request from this PC ---------------------------------------------


def is_direct(host: str | None, headers: Mapping[str, str], peer: str | None) -> bool:
    """Whether a request reached the panel straight from this PC.

    ``host`` is the Host header, ``peer`` the address the connection came
    from. All three have to agree: a loopback name was asked for, the
    connection came from loopback, and nothing on the way added a proxy's
    header. The public name a proxy passes through (panel.extra_hosts) is
    deliberately not good enough, and neither is a Host header on its own:
    somebody on the far side of a proxy can type any Host they like.
    """
    name = (host or "").strip().lower()
    if name.startswith("["):
        name = name[1:].split("]", 1)[0]
    elif name.count(":") == 1:
        name = name.rsplit(":", 1)[0]
    if name not in LOOPBACK_HOSTS:
        return False
    if (peer or "").strip().lower() not in LOOPBACK_PEERS:
        return False
    for header in headers:
        low = str(header).lower()
        if low in PROXY_HEADERS or low.startswith(PROXY_PREFIXES):
            return False
    return True


# ---- the ticket: opening the window -------------------------------------------


def make_ticket(data_dir: Path | str, now: float | None = None) -> str:
    """Write a ticket and return its secret, for the window about to open."""
    secret = secrets.token_urlsafe(32)
    _write(
        Path(data_dir) / TICKET_FILE,
        {"hash": _digest(secret), "made": time.time() if now is None else float(now)},
    )
    return secret


def spend_ticket(data_dir: Path | str, secret: str, now: float | None = None) -> bool:
    """Whether ``secret`` is the live ticket. It is used up if it is.

    A wrong guess leaves the ticket where it is: otherwise anything able to
    reach this far could stop the real window opening by guessing first.
    """
    now = time.time() if now is None else float(now)
    path = Path(data_dir) / TICKET_FILE
    ticket = _read(path)
    if ticket is None:
        return False
    made = _number(ticket.get("made"))
    if not made or now - made > TICKET_TTL or now < made - 5:
        _forget(path)
        return False
    stored = str(ticket.get("hash") or "")
    if not secret or not hmac.compare_digest(stored, _digest(str(secret))):
        return False
    _forget(path)
    return True


# ---- the key: staying signed in across restarts -------------------------------


def new_key(data_dir: Path | str, now: float | None = None) -> str:
    """Make the window's key, replacing any earlier one."""
    now = time.time() if now is None else float(now)
    key = secrets.token_urlsafe(32)
    _write(Path(data_dir) / KEY_FILE, {"hash": _digest(key), "made": now, "used": now})
    return key


def check_key(data_dir: Path | str, key: str, now: float | None = None) -> bool:
    now = time.time() if now is None else float(now)
    path = Path(data_dir) / KEY_FILE
    stored = _read(path)
    if stored is None:
        return False
    used = _number(stored.get("used")) or _number(stored.get("made"))
    if not used or now - used > KEY_TTL:
        _forget(path)
        return False
    if not key or not hmac.compare_digest(str(stored.get("hash") or ""), _digest(str(key))):
        return False
    # Noted at most once an hour: the point is to notice an abandoned key,
    # not to write a file every time the window reconnects.
    if now - used > 3600:
        stored["used"] = now
        try:
            _write(path, stored)
        except OSError:
            pass
    return True


def forget_key(data_dir: Path | str) -> None:
    _forget(Path(data_dir) / KEY_FILE)


def has_key(data_dir: Path | str) -> bool:
    return (Path(data_dir) / KEY_FILE).is_file()


# ---- asking the tray to do something ------------------------------------------


def ask_tray(data_dir: Path | str, word: str, now: float | None = None) -> None:
    """Leave a word for the tray: restart, stop or update.

    The bot cannot restart itself, and must not start the updater: both are
    done by the tray, which is the process that owns the bot.
    """
    if word not in TRAY_WORDS:
        raise ValueError(f"not something the tray does: {word!r}")
    _write(
        Path(data_dir) / TRAY_COMMAND,
        {"do": word, "at": time.time() if now is None else float(now)},
    )


def take_tray_command(data_dir: Path | str, now: float | None = None) -> str:
    """The word waiting for the tray, or "". Reading it removes it."""
    now = time.time() if now is None else float(now)
    path = Path(data_dir) / TRAY_COMMAND
    if not path.exists():
        return ""
    command = _read(path)
    _forget(path)
    if command is None:
        return ""
    word = str(command.get("do") or "")
    asked = _number(command.get("at"))
    if word not in TRAY_WORDS or not asked or abs(now - asked) > COMMAND_TTL:
        return ""
    return word


def tray_running() -> bool:
    """Whether the tray icon is running on this PC."""
    if os.name != "nt":
        return False
    try:
        import ctypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenMutexW.restype = ctypes.c_void_p
        kernel32.OpenMutexW.argtypes = [ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p]
        kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
        # SYNCHRONIZE: enough to open it, and nothing that could change it.
        handle = kernel32.OpenMutexW(0x00100000, 0, TRAY_MUTEX)
        if not handle:
            return False
        kernel32.CloseHandle(handle)
        return True
    except (OSError, AttributeError):
        return False
