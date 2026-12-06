"""The owner window: the control panel in a window of its own.

    pythonw window.py

It opens the panel as an application window -- its own taskbar button, no
address bar, no tabs -- and signs it in as the owner, with the tools that the
web panel does not have. The tray opens it when the bot starts; this file is
also what "Open owner window" in the tray menu runs.

How it is signed in: a one-time ticket is written into data/ and handed to
the window on its way up. The panel accepts it once, within a minute and a
half, and only from this PC. See core/console.py.

The window itself is Microsoft Edge, or Google Chrome, started in app mode
with a profile of its own under data/window-profile. Nothing new is installed
and the browser you use for everything else is not touched: no shared
history, extensions or sign-ins.

Standard library only.
"""
from __future__ import annotations

import os
import socket
import subprocess
import sys
from pathlib import Path
from typing import Callable
from urllib.parse import urlsplit

from core import console

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
PANEL_URL = "http://127.0.0.1:8787/"
PROFILE = "window-profile"
SIZE = (1320, 880)
TITLE = "Goobers Internal Operations"

DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000

NO_BROWSER = (
    "The owner window needs Microsoft Edge or Google Chrome, and neither was "
    "found on this PC."
)
NOT_UP = "The panel is not up yet. Start the bot, or give it a moment."


def browser_candidates(env: dict[str, str] | None = None) -> list[Path]:
    """Where Edge and Chrome install themselves, Edge first: it ships with
    Windows, so it is the one that is always there."""
    env = dict(os.environ) if env is None else env
    roots = [env.get(name) for name in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData")]
    found: list[Path] = []
    for tail in (
        ("Microsoft", "Edge", "Application", "msedge.exe"),
        ("Google", "Chrome", "Application", "chrome.exe"),
    ):
        for root in roots:
            if root:
                found.append(Path(root).joinpath(*tail))
    return found


def _registered(name: str) -> Path | None:
    """Where Windows itself says a program is, for an install somewhere else."""
    try:
        import winreg
    except ImportError:
        return None
    key = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}"
    for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
        try:
            with winreg.OpenKey(hive, key) as handle:
                value, _kind = winreg.QueryValueEx(handle, None)
        except OSError:
            continue
        path = Path(str(value).strip('"'))
        if path.is_file():
            return path
    return None


def find_browser(env: dict[str, str] | None = None) -> Path | None:
    for path in browser_candidates(env):
        if path.is_file():
            return path
    for name in ("msedge.exe", "chrome.exe"):
        path = _registered(name)
        if path is not None:
            return path
    return None


def profile_dir(data: Path | str = DATA) -> Path:
    return Path(data) / PROFILE


def is_open(data: Path | str = DATA) -> bool:
    """Whether the owner window is open now.

    A running browser holds a file named ``lockfile`` in its profile and
    Windows removes it the moment the browser is gone, however it went. If
    the file can be deleted, nothing was holding it.
    """
    lock = profile_dir(data) / "lockfile"
    if not lock.exists():
        return False
    try:
        lock.unlink()
    except OSError:
        return True
    return False


def build_command(browser: Path | str, url: str, profile: Path | str) -> list[str]:
    return [
        str(browser),
        f"--app={url}",
        f"--user-data-dir={profile}",
        f"--window-size={SIZE[0]},{SIZE[1]}",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-background-mode",
        "--disable-sync",
        "--hide-crash-restore-bubble",
        # A tab dragged out of the bar opens in a window of its own. Edge
        # only allows that within a few seconds of the click that started
        # the drag; this window shows nothing but the bot's own panel, so
        # there is no pop-up here worth blocking.
        "--disable-popup-blocking",
    ]


def panel_is_up(url: str = PANEL_URL, timeout: float = 0.5) -> bool:
    parts = urlsplit(url)
    try:
        with socket.create_connection((parts.hostname or "127.0.0.1", parts.port or 80), timeout):
            return True
    except OSError:
        return False


def _launch(command: list[str]) -> None:
    """Start the browser so that it outlives whatever started it."""
    base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    last: OSError | None = None
    # Outside the tray's own group of processes where Windows allows it, so
    # the window stays open while the tray is restarted by an update.
    for flags in ((base | CREATE_BREAKAWAY_FROM_JOB, base) if os.name == "nt" else (0,)):
        try:
            subprocess.Popen(  # noqa: S603 - a browser found on this PC, and our own URL
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                creationflags=flags,
            )
            return
        except OSError as exc:
            last = exc
    raise last if last is not None else OSError("the browser could not be started")


def open_window(
    url: str = PANEL_URL,
    data: Path | str = DATA,
    *,
    browser: Path | str | None = None,
    launch: Callable[[list[str]], None] = _launch,
    check_up: bool = True,
) -> str:
    """Open the owner window. "" if it was opened, otherwise why not."""
    if check_up and not panel_is_up(url):
        return NOT_UP
    browser = browser or find_browser()
    if browser is None:
        return NO_BROWSER
    data = Path(data)
    profile = profile_dir(data)
    try:
        profile.mkdir(parents=True, exist_ok=True)
        secret = console.make_ticket(data)
    except OSError as exc:
        return f"The window's sign-in ticket could not be written ({exc})."
    # In the fragment: a fragment is never sent to a server and never lands
    # in a log. The page reads it once and wipes it from its address.
    target = f"{url.split('#', 1)[0]}#window={secret}"
    try:
        launch(build_command(browser, target, profile))
    except OSError as exc:
        return f"{Path(browser).name} could not be started ({exc})."
    return ""


def _tell(text: str) -> None:
    """Say something to whoever double-clicked. There is no console to print
    to under pythonw, so it is a message box."""
    if sys.stdout is not None and sys.stdout.isatty():
        print(text)
        return
    try:
        import ctypes

        ctypes.windll.user32.MessageBoxW(None, text, TITLE, 0x40)
    except (AttributeError, OSError):
        pass


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        _tell("window.py takes no options. Run it on its own to open the owner window.")
        return 2
    problem = open_window()
    if problem:
        _tell(problem)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
