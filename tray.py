"""System tray control for the bot.

Puts an icon in the Windows notification area (the tray behind the ^ arrow)
with start, stop and restart, so turning the bot off is two clicks instead of
hunting for a python.exe in Task Manager.

Run it with pythonw.exe so it has no console of its own:

    .venv\\Scripts\\pythonw.exe tray.py

The tray owns the bot as a child process rather than driving the scheduled
task. That makes start and stop immediate and makes the icon's colour an
honest reflection of what is actually running, instead of what a task was last
asked to do.

"Start at logon" in the menu makes Windows launch this tray when you sign in,
creating the scheduled task for it if there is none yet. The same switch works
from a terminal -- with python.exe, so there is somewhere to print:

    .venv\\Scripts\\python.exe tray.py --autostart on
    .venv\\Scripts\\python.exe tray.py --autostart off
    .venv\\Scripts\\python.exe tray.py --autostart status

Note it cannot start before you log in: the Windows notification area belongs
to an interactive desktop session and does not exist at the login screen. See
the README on closing that gap with automatic logon.

The tray is also what says in Discord that the bot is down: it keeps running
when the bot does not, reads the heartbeat the bot writes, and posts to each
server's alert channel. See core/downtime.py.
"""
from __future__ import annotations

import ctypes
import json
import logging
import os
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import webbrowser
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import NamedTuple
from xml.sax.saxutils import escape as _xml_escape

import pystray
from PIL import Image, ImageDraw, ImageFont

import window
from core import console, downtime

ROOT = Path(__file__).resolve().parent
PYTHON = ROOT / ".venv" / "Scripts" / "python.exe"
# The same interpreter without a console. The logon task launches the tray
# with this one, so nothing flashes a black window onto the desktop.
PYTHONW = ROOT / ".venv" / "Scripts" / "pythonw.exe"
TRAY = Path(__file__).resolve()
BOT = ROOT / "bot.py"
DATA = ROOT / "data"
BOT_LOG = DATA / "bot.log"
TRAY_LOG = DATA / "tray.log"
# How update.py asks this tray to quit: it writes this file, the tray deletes
# it, stops the bot and exits. A file rather than a signal because the tray
# has no console to send one to, and killing it would leave the bot running.
QUIT_FLAG = DATA / "tray.quit"
# Held by update.py for as long as it is replacing files.
UPDATE_LOCK = DATA / "update.lock"
UPDATER = ROOT / "update.cmd"
# This tray's own preferences. Not config.json: that file belongs to the bot,
# which keeps a copy in memory and would write over a change made here.
PREFS = DATA / "tray.json"
TASK_NAME = "Goobers Internal Operations Bot"
TASK_NAMESPACE = "http://schemas.microsoft.com/windows/2004/02/mit/task"

# Matches the panel's own palette, so the two read as one product.
COLOUR_RUNNING = (63, 178, 127)
COLOUR_STOPPED = (107, 117, 137)
COLOUR_BUSY = (224, 155, 61)

PANEL_HOST = "127.0.0.1"
PANEL_PORT = 8787
PANEL_URL = f"http://{PANEL_HOST}:{PANEL_PORT}/"

# Hides the console window of a child process. Without it every start would
# flash a black window, which for a background bot is pure noise.
CREATE_NO_WINDOW = 0x08000000

log = logging.getLogger("tray")


def _setup_logging() -> None:
    """Send this process's logging to data\\tray.log.

    Done from main() rather than at import. The smoke test imports this
    module to check the logon-task logic, and importing it must not create
    files or take over logging for whatever did the importing.
    """
    DATA.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        filename=TRAY_LOG,
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
    )


MUTEX_NAME = "Local\\GoobersInternalOperationsTray"
ERROR_ALREADY_EXISTS = 183

# Held for the life of the process. Windows releases the mutex when the last
# handle closes, so letting this fall out of scope would defeat the check.
_mutex_handle: int | None = None


def single_instance() -> bool:
    """True if this is the only tray running.

    Two tray icons for one bot would be confusing, and each would think it
    owned the process. A named mutex is the cheapest reliable check on
    Windows and is released automatically if this process dies.

    The name is session-local on purpose: the notification area belongs to one
    interactive session, so a tray in another session is not a duplicate of
    this one and should not be suppressed by it.
    """
    global _mutex_handle

    # windll does not preserve the error code across the call, and the default
    # restype is a 32-bit int, which would truncate a 64-bit handle. Both have
    # to be spelled out or this check quietly misreports.
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.CreateMutexW.restype = ctypes.c_void_p
    kernel32.CreateMutexW.argtypes = (ctypes.c_void_p, ctypes.c_bool, ctypes.c_wchar_p)

    handle = kernel32.CreateMutexW(None, False, MUTEX_NAME)
    error = ctypes.get_last_error()
    if not handle:
        # Cannot tell either way. Starting is the better failure: a second
        # tray is untidy, but no tray at all looks like the feature is broken.
        log.warning("could not create the single-instance mutex (error %s)", error)
        return True
    _mutex_handle = handle
    return error != ERROR_ALREADY_EXISTS


def panel_is_up(timeout: float = 0.35) -> bool:
    """Whether something is already serving the panel port.

    Used to notice a bot started outside this tray -- by the scheduled task's
    older launcher, or by hand -- so the tray never starts a second copy.
    Discord allows one gateway session per token, and two would fight.
    """
    try:
        with socket.create_connection((PANEL_HOST, PANEL_PORT), timeout):
            return True
    except OSError:
        return False


def panel_owner_pid() -> int | None:
    """PID of whatever is listening on the panel port, or None.

    This is how the tray can stop a bot it did not start: one orphaned when
    a previous tray was killed rather than quit, or one launched by hand.
    The listening socket is an unambiguous handle on it -- whoever holds
    127.0.0.1:8787 is the bot, no guessing from process names needed.
    """
    try:
        out = subprocess.run(
            ["netstat", "-ano", "-p", "tcp"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        log.exception("could not run netstat")
        return None
    if out.returncode != 0:
        return None

    needle = f"{PANEL_HOST}:{PANEL_PORT}"
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[1] != needle:
            continue
        # The state word is localised on some Windows installs, so fall back
        # to the shape of a listening row: no peer on the other end.
        if parts[3].upper() != "LISTENING" and not parts[2].startswith("0.0.0.0"):
            continue
        try:
            return int(parts[4])
        except ValueError:
            return None
    return None


def _kill_tree(pid: int) -> bool:
    """Kill a process and everything it started.

    This matters more than it looks. The interpreter in .venv\\Scripts is a
    small redirector stub that re-launches the real interpreter as a child,
    so the process we start is not the process that holds the Discord
    gateway session and the panel port -- its child is. Terminating just the
    pid we have would leave the bot running while the tray reported it
    stopped, and the next Start would then refuse itself because the port
    was still taken.

    /F is a hard kill. There is no gentler option here: the bot is launched
    without a console, so there is no Ctrl+Break to send it. Nothing is lost
    by it -- config is written when it changes and the audit log is appended
    as events happen, so neither is holding unsaved state.
    """
    try:
        out = subprocess.run(
            ["taskkill", "/PID", str(pid), "/T", "/F"],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        log.exception("taskkill failed for pid %s", pid)
        return False
    if out.returncode != 0:
        log.warning("taskkill pid %s returned %s: %s",
                    pid, out.returncode, out.stdout.strip() or out.stderr.strip())
    return out.returncode == 0


def make_icon(colour: tuple[int, int, int]) -> Image.Image:
    """A rounded square badge with a G, drawn large and downscaled by Windows."""
    size = 64
    image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle((2, 2, size - 3, size - 3), radius=14, fill=colour + (255,))

    letter = "G"
    font = None
    for name in ("segoeuib.ttf", "arialbd.ttf", "seguisb.ttf"):
        try:
            font = ImageFont.truetype(name, 40)
            break
        except OSError:
            continue
    if font is None:
        font = ImageFont.load_default()

    left, top, right, bottom = draw.textbbox((0, 0), letter, font=font)
    draw.text(
        ((size - (right - left)) / 2 - left, (size - (bottom - top)) / 2 - top),
        letter,
        font=font,
        fill=(255, 255, 255, 255),
    )
    return image


class BotProcess:
    """The bot, as a child process this tray starts and stops."""

    def __init__(self) -> None:
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()

    @property
    def running(self) -> bool:
        with self._lock:
            return self._proc is not None and self._proc.poll() is None

    def managed_elsewhere(self) -> bool:
        """Bot up, but not as our child -- started by hand or by the old task."""
        return not self.running and panel_is_up()

    def start(self) -> str:
        with self._lock:
            if self._proc is not None and self._proc.poll() is None:
                return "already running"
        if panel_is_up():
            log.warning("refusing to start: panel port already in use")
            return "something is already serving the panel port"
        if not PYTHON.exists():
            log.error("no interpreter at %s", PYTHON)
            return "the virtual environment is missing"

        handle = open(BOT_LOG, "a", encoding="utf-8", errors="replace")
        handle.write(f"\n{'=' * 66}\nstarted from the tray {time.strftime('%Y-%m-%d %H:%M:%S')}\n{'=' * 66}\n")
        handle.flush()
        proc = subprocess.Popen(
            [str(PYTHON), str(BOT)],
            cwd=str(ROOT),
            stdout=handle,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            creationflags=CREATE_NO_WINDOW,
        )
        with self._lock:
            self._proc = proc
        log.info("started bot, pid %s", proc.pid)
        return ""

    def stop(self, timeout: float = 15.0) -> str:
        with self._lock:
            proc = self._proc
            self._proc = None

        if proc is not None and proc.poll() is None:
            log.info("stopping bot, pid %s", proc.pid)
            _kill_tree(proc.pid)
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                log.warning("stub pid %s outlived the kill; killing it", proc.pid)
                proc.kill()
        elif not panel_is_up():
            return "not running"

        # The port is the honest signal. The process we launched is only a
        # stub, so its death does not by itself prove the bot is gone.
        deadline = time.time() + timeout
        while time.time() < deadline and panel_is_up():
            time.sleep(0.25)

        # Still held means a bot we did not launch: one orphaned by a tray
        # that was killed rather than quit, or started by hand. Stop should
        # mean stopped, so take that one down too.
        if panel_is_up():
            orphan = panel_owner_pid()
            if orphan is not None:
                log.warning("panel port held by pid %s; stopping that one too", orphan)
                _kill_tree(orphan)
                deadline = time.time() + 8
                while time.time() < deadline and panel_is_up():
                    time.sleep(0.25)

        if panel_is_up():
            log.error("the panel port is still held after stopping")
            return "something still holds the panel port; see data\\tray.log"
        return ""

    def restart(self) -> str:
        problem = self.stop()
        if problem and problem != "not running":
            return problem
        return self.start()


# ---- start at logon --------------------------------------------------------
#
# "Start at logon" is a scheduled task that launches this tray when you sign
# in; the tray then starts the bot. The tray creates that task itself the
# first time the menu item is ticked, so a fresh copy of this folder -- a new
# PC, or the folder moved somewhere else -- needs nothing set up by hand.

# The task, in the form schtasks /Create /XML takes. The elements are in the
# order Windows itself writes them when it exports a task, which is the one
# order known to be accepted back.
_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{description}</Description>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
    </Principal>
  </Principals>
  <Settings>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <Enabled>{enabled}</Enabled>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <RestartOnFailure>
      <Count>3</Count>
      <Interval>PT1M</Interval>
    </RestartOnFailure>
  </Settings>
  <Triggers>
    <LogonTrigger>
      <Delay>PT30S</Delay>
      <UserId>{user}</UserId>
    </LogonTrigger>
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>{command}</Command>
      <Arguments>{arguments}</Arguments>
      <WorkingDirectory>{workdir}</WorkingDirectory>
    </Exec>
  </Actions>
</Task>
"""


class TaskState(NamedTuple):
    """What the logon task is right now, as far as this copy is concerned."""

    exists: bool
    enabled: bool = False
    # Whether it launches *this* folder's tray. A task left behind by another
    # copy of the bot -- the folder was moved, or this is a second install --
    # exists and may be enabled, yet would start the wrong copy or nothing.
    here: bool = False
    command: str = ""

    @property
    def on(self) -> bool:
        return self.exists and self.enabled and self.here


def current_user() -> str:
    """The account this tray runs as, as DOMAIN\\name. Empty if unknown.

    The logon task is tied to this one account on purpose. A trigger for
    *anyone* signing in needs administrator rights to create; one for
    yourself does not. A tray icon lives in one desktop session anyway.
    """
    try:
        secur32 = ctypes.WinDLL("secur32", use_last_error=True)
        get_name = secur32.GetUserNameExW
        get_name.argtypes = (ctypes.c_int, ctypes.c_wchar_p, ctypes.POINTER(ctypes.c_ulong))
        get_name.restype = ctypes.c_ubyte
        sam_compatible = 2  # DOMAIN\name, the form Task Scheduler itself writes
        size = ctypes.c_ulong(0)
        get_name(sam_compatible, None, ctypes.byref(size))  # asks only for the length
        if size.value:
            buffer = ctypes.create_unicode_buffer(size.value + 1)
            size = ctypes.c_ulong(len(buffer))
            if get_name(sam_compatible, buffer, ctypes.byref(size)) and buffer.value:
                return buffer.value
    except (OSError, AttributeError):
        log.exception("could not ask Windows for the account name")
    domain = os.environ.get("USERDOMAIN", "")
    name = os.environ.get("USERNAME", "")
    return f"{domain}\\{name}" if domain and name else name


def build_task_xml(
    user: str,
    pythonw: Path | str,
    tray: Path | str,
    workdir: Path | str,
    enabled: bool = True,
) -> str:
    """The logon task for one account and one copy of this folder.

    Written as XML because schtasks' own switches cannot say most of what
    matters here:

    * The trigger is this account signing in, not anyone. That is what lets
      an ordinary, unelevated process create it.
    * It runs with the token of the session that just signed in. No password
      is stored, and it is not elevated.
    * No execution time limit. The default is three days, after which Windows
      would stop the task out from under a tray that is meant to run for as
      long as you are signed in.
    * It runs on battery and stays up when unplugged; the defaults do neither.
    * A second launch is ignored while one is running, and a tray that dies
      is started again, up to three times a minute apart.
    * It waits 30 seconds after sign-in, so the desktop and the network have
      settled before the bot first reaches for Discord.
    """

    def text(value: object) -> str:
        return _xml_escape(str(value))

    return _TASK_XML.format(
        description=text(
            "Starts the Goobers Internal Operations tray icon at logon; the tray "
            "starts the bot. Logs to data\\tray.log and data\\bot.log."
        ),
        user=text(user),
        enabled="true" if enabled else "false",
        command=text(pythonw),
        arguments=text(f'"{tray}"'),
        workdir=text(workdir),
    )


def parse_task_xml(text: str) -> tuple[bool, str, str] | None:
    """(enabled, command, arguments) out of schtasks /Query /XML.

    None means the text was not a task definition at all.
    """
    # Drop the declaration. It claims UTF-16, which stopped being true the
    # moment schtasks wrote the text down a pipe.
    body = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    try:
        root = ET.fromstring(body)
    except ET.ParseError:
        return None
    if root.tag != f"{{{TASK_NAMESPACE}}}Task":
        return None
    ns = {"t": TASK_NAMESPACE}
    # Windows leaves <Enabled> out altogether for an enabled task and writes
    # <Enabled>false</Enabled> for a disabled one, so absent has to mean on.
    flag = root.findtext("t:Settings/t:Enabled", default="", namespaces=ns) or ""
    enabled = flag.strip().lower() not in {"false", "0"}
    command = root.findtext("t:Actions/t:Exec/t:Command", default="", namespaces=ns) or ""
    arguments = root.findtext("t:Actions/t:Exec/t:Arguments", default="", namespaces=ns) or ""
    return enabled, command.strip(), arguments.strip()


def _blank_non_ascii(value: str) -> str:
    """Collapse every run of non-ASCII characters, or question marks, to one ?.

    schtasks prints in the console's code page, and a character that page
    cannot hold comes back as a question mark. Blanking such characters on
    both sides of a comparison keeps a folder with an unusual name from
    reading as "some other folder" for ever.
    """
    return re.sub(r"(?:[^\x20-\x7e]|\?)+", "?", value)


def _comparable(path: str) -> str:
    """A path reduced to what is significant on Windows and survives schtasks."""
    cleaned = os.path.expandvars(path.strip().strip('"'))
    return _blank_non_ascii(os.path.normcase(os.path.normpath(cleaned)))


def task_points_here(
    command: str,
    arguments: str,
    pythonw: Path | str | None = None,
    tray: Path | str | None = None,
) -> bool:
    """Whether a task with this action launches this folder's tray."""
    if not command.strip() or not arguments.strip():
        return False
    if _comparable(command) != _comparable(str(pythonw or PYTHONW)):
        return False
    # The arguments are a command line, not a path, so they are only folded
    # for case and slash direction before looking for the script in them.
    haystack = _blank_non_ascii(os.path.normcase(arguments))
    return _comparable(str(tray or TRAY)) in haystack


def _decode(raw: bytes) -> str:
    """schtasks output as text.

    It writes in the console's OEM code page when its output is a pipe,
    whatever the XML declaration on its first line says.
    """
    try:
        return raw.decode("oem", errors="replace")
    except LookupError:  # no such codec off Windows
        return raw.decode("utf-8", errors="replace")


def _schtasks(*args: str, timeout: float = 15.0) -> subprocess.CompletedProcess | None:
    """Run schtasks quietly. None if it could not be run at all."""
    try:
        return subprocess.run(
            ["schtasks", *args],
            capture_output=True,
            # Never left waiting on a prompt nobody can see.
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        log.exception("could not run schtasks %s", args[0] if args else "")
        return None


def _schtasks_said(out: subprocess.CompletedProcess) -> str:
    """Whatever schtasks printed, on one line."""
    return " ".join(_decode(out.stderr or out.stdout or b"").split())


def query_task(task_name: str = TASK_NAME) -> TaskState | None:
    """The logon task as it stands. None only if schtasks could not be run."""
    out = _schtasks("/Query", "/TN", task_name, "/XML", timeout=10.0)
    if out is None:
        return None
    if out.returncode != 0:
        # schtasks answers "no such task" and every other refusal with the
        # same exit code. Either way there is no task this copy can rely on.
        return TaskState(exists=False)
    parsed = parse_task_xml(_decode(out.stdout))
    if parsed is None:
        log.warning("could not read the definition of task %r", task_name)
        return TaskState(exists=True)
    enabled, command, arguments = parsed
    return TaskState(True, enabled, task_points_here(command, arguments), command)


_cached_state: TaskState | None = None
_cached_at = 0.0


def task_state(max_age: float = 5.0) -> TaskState | None:
    """query_task(), remembered for a few seconds.

    pystray asks for the checkbox's state every time the menu is drawn, and
    shelling out to schtasks on each of those would make the menu visibly
    sluggish. Pass 0 to insist on a fresh read.
    """
    global _cached_state, _cached_at
    now = time.time()
    if max_age > 0 and now - _cached_at < max_age:
        return _cached_state
    _cached_state = query_task()
    _cached_at = now
    return _cached_state


def _forget_task_state() -> None:
    """Force a re-read the next time the menu is drawn."""
    global _cached_at
    _cached_at = 0.0


def autostart_is_on() -> bool:
    state = task_state()
    return state is not None and state.on


def register_task(task_name: str = TASK_NAME, enabled: bool = True) -> str:
    """Create the logon task for this folder, replacing any of the same name.

    Returns "" on success, otherwise a short reason fit to show the user.
    """
    if not PYTHONW.exists():
        log.error("no interpreter at %s", PYTHONW)
        return "the virtual environment is missing"
    user = current_user()
    if not user:
        return "could not work out which Windows account this is"

    handle, name = tempfile.mkstemp(prefix="goobers-logon-task-", suffix=".xml")
    try:
        # UTF-16 with a byte-order mark, to match the declaration on the
        # file's first line.
        with os.fdopen(handle, "w", encoding="utf-16", newline="\r\n") as stream:
            stream.write(build_task_xml(user, PYTHONW, TRAY, ROOT, enabled=enabled))
        out = _schtasks("/Create", "/TN", task_name, "/XML", name, "/F", timeout=30.0)
    except OSError:
        log.exception("could not write the task definition")
        return "could not create the logon task; see data\\tray.log"
    finally:
        try:
            os.remove(name)
        except OSError:
            pass
    _forget_task_state()

    if out is None:
        return "could not create the logon task; see data\\tray.log"
    if out.returncode != 0:
        detail = _schtasks_said(out)
        log.warning("creating task %r failed (rc=%s): %s", task_name, out.returncode, detail)
        if detail:
            return f"could not create the logon task: {detail}"
        return "could not create the logon task"
    log.info("logon task %r now launches %s for %s", task_name, TRAY, user)
    return ""


def set_task_enabled(enabled: bool, task_name: str = TASK_NAME) -> str:
    """Enable or disable the existing task. "" on success, else a reason."""
    out = _schtasks(
        "/Change", "/TN", task_name, "/ENABLE" if enabled else "/DISABLE", timeout=10.0
    )
    _forget_task_state()
    if out is None:
        return "could not change the logon task; see data\\tray.log"
    log.info("autostart -> %s (rc=%s)", enabled, out.returncode)
    if out.returncode != 0:
        detail = _schtasks_said(out)
        if detail:
            return f"could not change the logon task: {detail}"
        return "could not change the logon task"
    return ""


def turn_autostart_on(task_name: str = TASK_NAME) -> tuple[str, bool]:
    """Make this copy start at logon. Returns (problem, created).

    ``created`` is true when the task had to be written, as opposed to an
    existing one for this folder merely being switched back on.
    """
    state = query_task(task_name)
    if state is not None and state.exists and state.here:
        if state.enabled:
            return "", False
        return set_task_enabled(True, task_name), False
    # No task yet, or one that would launch some other copy of the bot.
    problem = register_task(task_name)
    return problem, not problem


def turn_autostart_off(task_name: str = TASK_NAME) -> str:
    """Stop anything starting at logon under this task's name.

    Disables rather than deletes, so ticking the item again is instant and
    nothing about the task has to be worked out twice.
    """
    state = query_task(task_name)
    if state is None or not state.exists or not state.enabled:
        return ""
    return set_task_enabled(False, task_name)


def describe_autostart(state: TaskState | None) -> str:
    """One line on where "start at logon" stands, for the command line."""
    if state is None:
        return "Start at logon: unknown (schtasks could not be run)"
    if not state.exists:
        return "Start at logon: off (there is no logon task yet)"
    if not state.here:
        other = state.command or "something else"
        return f"Start at logon: off for this copy (the task launches {other}, not this folder)"
    if not state.enabled:
        return "Start at logon: off (the task exists but is disabled)"
    return f"Start at logon: on (signing in launches {TRAY})"


def autostart_cli(argv: list[str]) -> int:
    """``tray.py --autostart on|off|status``: the menu item, from a terminal.

    Exit code 0 means the task is in the state that was asked for.
    """
    if len(argv) != 2 or argv[0] != "--autostart" or argv[1] not in {"on", "off", "status"}:
        print("usage: tray.py [--autostart on|off|status]")
        return 2
    wanted = argv[1]
    problem = ""
    if wanted == "on":
        problem, _created = turn_autostart_on()
    elif wanted == "off":
        problem = turn_autostart_off()
    if problem:
        print(f"Not changed: {problem}")
    state = query_task()
    print(describe_autostart(state))
    if wanted == "on":
        return 0 if state is not None and state.on else 1
    if wanted == "off":
        return 0 if state is not None and not (state.exists and state.enabled) else 1
    return 0


def open_panel(icon=None, _item=None) -> None:
    # The panel only exists while the bot is up, and it binds a little after
    # the process starts -- Discord's command sync runs first and can take a
    # while. Say so rather than opening a browser tab at a refused port.
    if not panel_is_up():
        message = "The panel is not up yet. Start the bot, or give it a moment."
        log.info(message)
        if icon is not None:
            try:
                icon.notify(message, "Goobers Internal Operations")
            except Exception:  # noqa: BLE001
                pass
        return
    webbrowser.open(PANEL_URL)


def quit_requested() -> bool:
    """Whether the updater has asked this tray to quit."""
    return QUIT_FLAG.exists()


def clear_quit_flag() -> None:
    try:
        QUIT_FLAG.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        log.exception("could not remove %s", QUIT_FLAG)


def update_in_progress(max_age: float = 30 * 60) -> bool:
    """Whether update.py is part-way through replacing this folder's files.

    Starting the bot then would run half of one version and half of another.
    A lock older than ``max_age`` belongs to an update that was closed
    part-way and is ignored, so it can never keep the bot down for good.
    """
    try:
        return time.time() - UPDATE_LOCK.stat().st_mtime < max_age
    except OSError:
        return False


def launch_updater() -> str:
    """Open update.cmd in a window of its own. "" if it was opened."""
    if not UPDATER.exists():
        return "update.cmd is missing from the bot's folder"
    try:
        # The same as double-clicking it. The updater then asks this tray to
        # quit, and starts a new one when it has finished.
        os.startfile(UPDATER)  # noqa: S606 - this folder's own script
    except OSError:
        log.exception("could not open %s", UPDATER)
        return "the updater could not be opened; see data\\tray.log"
    log.info("opened the updater")
    return ""


def read_prefs() -> dict:
    try:
        prefs = json.loads(PREFS.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return prefs if isinstance(prefs, dict) else {}


def window_on_start() -> bool:
    """Whether to open the owner window each time the bot comes up. On until
    it is switched off."""
    return read_prefs().get("open_window") is not False


def set_window_on_start(value: bool) -> None:
    prefs = read_prefs()
    prefs["open_window"] = bool(value)
    try:
        DATA.mkdir(parents=True, exist_ok=True)
        PREFS.write_text(json.dumps(prefs, indent=2), encoding="utf-8")
    except OSError:
        log.exception("could not write %s", PREFS)


def open_owner_window(only_if_closed: bool = False) -> str:
    """Open the owner window. "" if it opened, or was already open and
    ``only_if_closed`` said to leave it be."""
    if only_if_closed and window.is_open(DATA):
        return ""
    problem = window.open_window(PANEL_URL, DATA)
    if problem:
        log.warning("owner window: %s", problem)
    else:
        log.info("opened the owner window")
    return problem


def open_log(_icon=None, _item=None) -> None:
    if not BOT_LOG.exists():
        BOT_LOG.write_text("", encoding="utf-8")
    os.startfile(BOT_LOG)  # noqa: S606 - opening the user's own log in their editor


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    _setup_logging()
    if args:
        # Anything on the command line is the logon-task switch. It does its
        # one job and exits; it never becomes a second tray.
        return autostart_cli(args)

    if not single_instance():
        log.info("another tray is already running; exiting")
        return 0

    # Left over from an update that found no tray to ask. Acting on it now
    # would make this tray quit the moment it started.
    clear_quit_flag()
    # The same for anything the owner window asked of a tray that was not
    # there: read, which removes it, and not acted on.
    console.take_tray_command(DATA)

    bot = BotProcess()
    state = {"colour": COLOUR_STOPPED}
    # Says in Discord when the bot is down. Its looks go over the network,
    # so they run on a thread of their own, one at a time.
    watch = downtime.Watch(ROOT)
    watching = threading.Lock()

    def look() -> None:
        if not watching.acquire(blocking=False):
            return
        try:
            alive = bot.running or bot.managed_elsewhere()
            said = watch.tick(process_alive=alive)
            if said.startswith("said"):
                log.info("down alert: %s", said)
        except Exception:  # noqa: BLE001 - a tray must not die on a look
            log.exception("the down-alert look failed")
        finally:
            watching.release()

    def stop_on_purpose(why: str = "it was stopped from the tray on the server PC"):
        def run() -> str:
            watch.mark_stopped(why)
            return bot.stop()

        return run

    def start_again(action):
        def run() -> str:
            watch.clear_stopped()
            return action()

        return run

    def status_text(_item=None) -> str:
        if bot.running:
            return "Bot: running"
        if bot.managed_elsewhere():
            return "Bot: running (started outside the tray)"
        return "Bot: stopped"

    def refresh(icon: pystray.Icon) -> None:
        if bot.running or bot.managed_elsewhere():
            colour = COLOUR_RUNNING
        else:
            colour = COLOUR_STOPPED
        if colour != state["colour"]:
            state["colour"] = colour
            icon.icon = make_icon(colour)
        icon.title = f"Goobers Internal Operations - {status_text().split(': ', 1)[1]}"
        icon.update_menu()

    def do(action, busy_colour: bool = True):
        """Run a menu action off the UI thread so the menu never freezes."""

        def run(icon, _item=None):
            def worker():
                if busy_colour:
                    state["colour"] = COLOUR_BUSY
                    icon.icon = make_icon(COLOUR_BUSY)
                    icon.update_menu()
                try:
                    problem = action()
                except Exception:  # noqa: BLE001 - a tray must not die on a click
                    log.exception("menu action failed")
                    problem = "something went wrong; see data\\tray.log"
                if problem:
                    try:
                        icon.notify(problem, "Goobers Internal Operations")
                    except Exception:  # noqa: BLE001
                        log.info("could not show a notification: %s", problem)
                refresh(icon)

            threading.Thread(target=worker, daemon=True).start()

        return run

    def on_quit(icon, _item=None):
        def worker():
            try:
                # Nobody will be watching once this tray has gone.
                watch.tray_quitting()
            except Exception:  # noqa: BLE001
                log.exception("could not say the bot is stopping")
            bot.stop()
            icon.visible = False
            icon.stop()

        threading.Thread(target=worker, daemon=True).start()

    def toggle_autostart(icon, _item=None):
        def worker():
            created = False
            try:
                # A fresh read, not the one the menu was drawn from: this is
                # about to change the task, so it acts on what is there now.
                state = task_state(max_age=0.0)
                if state is not None and state.on:
                    problem = turn_autostart_off()
                else:
                    problem, created = turn_autostart_on()
            except Exception:  # noqa: BLE001 - a tray must not die on a click
                log.exception("changing the logon task failed")
                problem = "something went wrong; see data\\tray.log"
            message = problem
            if not problem and created:
                message = "Will now start each time you sign in to Windows."
            if message:
                try:
                    icon.notify(message, "Goobers Internal Operations")
                except Exception:  # noqa: BLE001
                    log.info("could not show a notification: %s", message)
            refresh(icon)

        threading.Thread(target=worker, daemon=True).start()

    def on_update(icon, _item=None):
        problem = launch_updater()
        if problem:
            try:
                icon.notify(problem, "Goobers Internal Operations")
            except Exception:  # noqa: BLE001
                log.info("could not show a notification: %s", problem)

    def toggle_window(icon, _item=None):
        set_window_on_start(not window_on_start())
        icon.update_menu()

    def obey(icon: pystray.Icon, word: str) -> None:
        """Do what the owner window asked for. It cannot do these itself:
        the bot is this tray's child, so only the tray can start it again,
        and an updater started by the bot would be killed along with it."""
        log.info("the owner window asked for: %s", word)
        if word == "restart":
            do(start_again(bot.restart))(icon)
        elif word == "stop":
            do(stop_on_purpose("it was stopped from the owner window"))(icon)
        elif word == "update":
            on_update(icon)

    menu = pystray.Menu(
        pystray.MenuItem(status_text, None, enabled=False),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(
            "Start",
            do(start_again(bot.start)),
            enabled=lambda _: not (bot.running or bot.managed_elsewhere()),
        ),
        # Enabled for a bot the tray did not start too: it can still be
        # stopped by the socket it holds, so the menu should not look
        # helpless in front of one.
        pystray.MenuItem(
            "Stop", do(stop_on_purpose()), enabled=lambda _: bot.running or bot.managed_elsewhere()
        ),
        pystray.MenuItem(
            "Restart",
            do(start_again(bot.restart)),
            enabled=lambda _: bot.running or bot.managed_elsewhere(),
        ),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Open owner window", do(open_owner_window, busy_colour=False)),
        pystray.MenuItem(
            "Open it when the bot starts",
            toggle_window,
            checked=lambda _: window_on_start(),
        ),
        pystray.MenuItem("Open control panel", open_panel),
        pystray.MenuItem("Open log file", open_log),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem(
            "Start at logon",
            toggle_autostart,
            checked=lambda _: autostart_is_on(),
        ),
        pystray.MenuItem("Install update...", on_update),
        pystray.Menu.SEPARATOR,
        pystray.MenuItem("Quit (stops the bot)", on_quit),
    )

    icon = pystray.Icon(
        "goobers_internal_operations",
        make_icon(COLOUR_STOPPED),
        "Goobers Internal Operations",
        menu,
    )

    def setup(icon: pystray.Icon) -> None:
        icon.visible = True
        if update_in_progress():
            log.info("an update is being installed; waiting for it before starting the bot")
            while update_in_progress() and not quit_requested():
                time.sleep(2)
        # Auto-start on launch unless something is already serving the panel.
        if not quit_requested() and not panel_is_up():
            problem = bot.start()
            if problem:
                log.warning("autostart on tray launch: %s", problem)
        refresh(icon)

        ticks = 0
        # Whether the panel was answering at the last look. The owner window
        # is opened when that turns from no to yes: when the bot has started.
        panel_was_up = False
        while True:
            time.sleep(1)
            if quit_requested():
                log.info("asked to quit by the updater")
                # Deleted first: that is how the updater knows it was heard.
                clear_quit_flag()
                try:
                    bot.stop()
                except Exception:  # noqa: BLE001
                    log.exception("stopping the bot for the updater failed")
                icon.visible = False
                icon.stop()
                return
            try:
                word = console.take_tray_command(DATA)
                if word:
                    obey(icon, word)
            except Exception:  # noqa: BLE001
                log.exception("could not do what the owner window asked")
            ticks += 1
            if ticks % 15 == 0:
                threading.Thread(target=look, daemon=True).start()
            if ticks % 4:
                continue
            try:
                refresh(icon)
            except Exception:  # noqa: BLE001
                log.exception("refresh failed")
            try:
                up = panel_is_up()
                if up and not panel_was_up and window_on_start():
                    # Left alone if it is still open from before a restart:
                    # it signs itself back in.
                    open_owner_window(only_if_closed=True)
                panel_was_up = up
            except Exception:  # noqa: BLE001
                log.exception("could not open the owner window")

    log.info("tray starting")
    icon.run(setup=setup)
    log.info("tray exited")
    return 0


if __name__ == "__main__":
    sys.exit(main())
