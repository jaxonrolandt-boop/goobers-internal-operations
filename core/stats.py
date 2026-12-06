"""Numbers about the bot itself, for the owner window's Stats tab.

Nothing here talks to Discord. It keeps:

* when the bot ran, run by run, in data/uptime.json, so the tab can say how
  much of the last day, week and month it was up, and when it was not;
* how busy the machine is: the bot's own memory and CPU, and the PC's;
* how many warnings and errors the bot has logged since it started;
* how much room the data folder takes.

The counts of what people did -- messages, commands, buttons -- are kept in
the database, a row per day: see Storage.bump_stats and cogs/stats.py.
"""
from __future__ import annotations

import collections
import ctypes
import datetime as dt
import json
import logging
import os
import re
import shutil
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

log = logging.getLogger("bot.stats")

# When this process started, near enough: this module is imported while the
# bot loads, a second or two after Python starts.
PROCESS_STARTED = time.time()

UPTIME = "uptime.json"
KEEP_DAYS = 90
DAY = 86400.0


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return float(value)


def _write(path: Path, data: Any) -> None:
    """All of the file or none of it: written aside, then swapped in."""
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def day_start(ts: float) -> float:
    """Midnight, by this PC's clock, at the start of the day ``ts`` falls in."""
    d = dt.datetime.fromtimestamp(ts)
    return dt.datetime(d.year, d.month, d.day).timestamp()


class UptimeBook:
    """When the bot ran: one ``{from, to}`` per run, and the run going on now.

    The run going on now is written down every half minute, so when the bot
    stops -- or the PC does -- the last write says roughly when. The next
    start closes it off at that time.
    """

    def __init__(self, data_dir: Path | str, clock: Callable[[], float] = time.time) -> None:
        self.path = Path(data_dir) / UPTIME
        self.clock = clock
        self.state: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        try:
            raw = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        runs = []
        for run in raw.get("runs") or []:
            if isinstance(run, dict):
                start, end = _number(run.get("from")), _number(run.get("to"))
                if start is not None and end is not None and end >= start:
                    runs.append({"from": start, "to": end})
        current = raw.get("current")
        if isinstance(current, dict):
            start, seen = _number(current.get("from")), _number(current.get("seen"))
            pid = current.get("pid")
            current = (
                {"from": start, "seen": seen, "pid": pid}
                if start is not None and seen is not None and seen >= start
                else None
            )
        else:
            current = None
        since = _number(raw.get("since"))
        return {"runs": runs, "current": current, "since": since}

    def _save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            _write(self.path, self.state)
        except OSError as exc:
            log.warning("could not write %s: %s", self.path.name, exc)

    def begin(self, pid: int, started: float | None = None) -> None:
        """This process has started. Close off the run before it."""
        now = self.clock()
        state = self._load()
        current = state["current"]
        if current is not None and current.get("pid") == pid:
            # The same process loading its cogs a second time, which happens
            # when Discord refuses the members intent and the bot starts over.
            current["seen"] = now
        else:
            if current is not None and current["seen"] > current["from"]:
                state["runs"].append({"from": current["from"], "to": current["seen"]})
            begun = min(now, started) if started else now
            state["current"] = {"from": begun, "seen": now, "pid": pid}
        if state["since"] is None:
            firsts = [r["from"] for r in state["runs"]] + [state["current"]["from"]]
            state["since"] = min(firsts)
        # Forget runs older than three months, and with them the claim to
        # know what happened before.
        cutoff = now - KEEP_DAYS * DAY
        state["runs"] = [r for r in state["runs"] if r["to"] >= cutoff][-5000:]
        state["since"] = max(state["since"], cutoff)
        self.state = state
        self._save()

    def touch(self) -> None:
        """Still running."""
        current = self.state.get("current")
        if current is not None:
            current["seen"] = self.clock()
            self._save()

    def runs(self, now: float | None = None) -> list[tuple[float, float]]:
        now = self.clock() if now is None else now
        out = [(r["from"], r["to"]) for r in self.state["runs"]]
        current = self.state.get("current")
        if current is not None:
            out.append((current["from"], now))
        return sorted(out)

    def summary(self, now: float | None = None, days: int = 14) -> dict[str, Any]:
        now = self.clock() if now is None else now
        runs = self.runs(now)
        since = self.state.get("since") or (runs[0][0] if runs else now)

        def up_between(start: float, end: float) -> float:
            return sum(max(0.0, min(b, end) - max(a, start)) for a, b in runs)

        def share(seconds: float) -> float | None:
            start = max(now - seconds, since)
            span = now - start
            if span <= 60:
                return None
            return round(min(1.0, up_between(start, now) / span), 5)

        gaps = [
            {"from": runs[i][1], "to": runs[i + 1][0]}
            for i in range(len(runs) - 1)
            if runs[i + 1][0] - runs[i][1] > 1
        ]
        week = now - 7 * DAY

        daily = []
        today = day_start(now)
        for back in range(days - 1, -1, -1):
            start = day_start(today - back * DAY + DAY / 2)
            end = min(day_start(start + DAY * 1.5), now)
            lo = max(start, since)
            span = end - lo
            daily.append({
                "day": dt.datetime.fromtimestamp(start).strftime("%Y-%m-%d"),
                "up": round(min(1.0, up_between(lo, end) / span), 5) if span > 60 else None,
            })

        current = self.state.get("current")
        return {
            "since": since,
            "current_from": current["from"] if current else None,
            "day": share(DAY),
            "week": share(7 * DAY),
            "month": share(30 * DAY),
            "starts_week": sum(1 for a, _ in runs if a >= week),
            "outages_week": sum(1 for g in gaps if g["to"] >= week),
            "down_week": round(sum(
                max(0.0, g["to"] - max(g["from"], week)) for g in gaps if g["to"] >= week
            )),
            "longest": round(max((b - a for a, b in runs), default=0.0)),
            "last_outage": gaps[-1] if gaps else None,
            "daily": daily,
            "recent": [
                {"from": a, "to": b, "now": current is not None and a == current["from"]}
                for a, b in runs[-8:][::-1]
            ],
        }


# ---- the machine ----------------------------------------------------------

if sys.platform == "win32":
    from ctypes import wintypes

    class _ProcessMemory(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("PageFaultCount", wintypes.DWORD),
            ("PeakWorkingSetSize", ctypes.c_size_t),
            ("WorkingSetSize", ctypes.c_size_t),
            ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPagedPoolUsage", ctypes.c_size_t),
            ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
            ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
            ("PagefileUsage", ctypes.c_size_t),
            ("PeakPagefileUsage", ctypes.c_size_t),
        ]

    class _MemoryStatus(ctypes.Structure):
        _fields_ = [
            ("dwLength", wintypes.DWORD),
            ("dwMemoryLoad", wintypes.DWORD),
            ("ullTotalPhys", ctypes.c_ulonglong),
            ("ullAvailPhys", ctypes.c_ulonglong),
            ("ullTotalPageFile", ctypes.c_ulonglong),
            ("ullAvailPageFile", ctypes.c_ulonglong),
            ("ullTotalVirtual", ctypes.c_ulonglong),
            ("ullAvailVirtual", ctypes.c_ulonglong),
            ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _k32.GetTickCount64.restype = ctypes.c_ulonglong
    _k32.GetCurrentProcess.restype = wintypes.HANDLE
    _k32.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(_ProcessMemory), wintypes.DWORD]
    _k32.K32GetProcessMemoryInfo.restype = wintypes.BOOL
    _k32.GlobalMemoryStatusEx.argtypes = [ctypes.POINTER(_MemoryStatus)]
    _k32.GlobalMemoryStatusEx.restype = wintypes.BOOL
    _k32.GetSystemTimes.argtypes = [ctypes.POINTER(wintypes.FILETIME)] * 3
    _k32.GetSystemTimes.restype = wintypes.BOOL

    def _filetime(ft: Any) -> int:
        return (ft.dwHighDateTime << 32) | ft.dwLowDateTime


def pc_uptime() -> float | None:
    """Seconds since the PC was switched on or restarted."""
    try:
        if sys.platform == "win32":
            return _k32.GetTickCount64() / 1000.0
        with open("/proc/uptime", encoding="ascii") as stream:
            return float(stream.read().split()[0])
    except (OSError, ValueError, AttributeError):
        return None


def process_memory() -> dict[str, int] | None:
    """The bot's own memory, now and at its highest, in bytes."""
    if sys.platform != "win32":
        return None
    counters = _ProcessMemory()
    counters.cb = ctypes.sizeof(counters)
    if not _k32.K32GetProcessMemoryInfo(_k32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
        return None
    return {"now": int(counters.WorkingSetSize), "peak": int(counters.PeakWorkingSetSize)}


def pc_memory() -> dict[str, int] | None:
    """The PC's memory: how much there is, and how much is in use."""
    if sys.platform != "win32":
        return None
    status = _MemoryStatus()
    status.dwLength = ctypes.sizeof(status)
    if not _k32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return None
    total = int(status.ullTotalPhys)
    return {"total": total, "used": total - int(status.ullAvailPhys), "load": int(status.dwMemoryLoad)}


class CpuMeter:
    """How hard the bot, and the whole PC, worked since the last sample."""

    def __init__(self, clock: Callable[[], float] = time.monotonic) -> None:
        self.clock = clock
        self.cpus = os.cpu_count() or 1
        self._last: tuple[float, float, tuple[int, int] | None] | None = None
        self.latest: dict[str, float | None] = {"bot": None, "pc": None}

    @staticmethod
    def _system() -> tuple[int, int] | None:
        """(busy, total) in 100ns ticks, counted since the PC started."""
        if sys.platform != "win32":
            return None
        idle, kernel, user = wintypes.FILETIME(), wintypes.FILETIME(), wintypes.FILETIME()
        if not _k32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        total = _filetime(kernel) + _filetime(user)  # kernel time includes idle time
        return total - _filetime(idle), total

    def sample(self) -> dict[str, float | None]:
        now, used, system = self.clock(), time.process_time(), self._system()
        if self._last is not None:
            then, used_then, system_then = self._last
            wall = now - then
            bot = None
            if wall > 0:
                bot = round(max(0.0, min(100.0, (used - used_then) / wall / self.cpus * 100)), 1)
            pc = None
            if system and system_then and system[1] > system_then[1]:
                pc = round(max(0.0, min(100.0, (system[0] - system_then[0]) / (system[1] - system_then[1]) * 100)), 1)
            self.latest = {"bot": bot, "pc": pc}
        self._last = (now, used, system)
        return self.latest


def folder_size(path: Path | str, limit: int = 200_000) -> int:
    """Everything under a folder, in bytes. Stops counting after ``limit``
    files, which no folder of this bot's comes near."""
    total, seen = 0, 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            seen += 1
            if seen > limit:
                return total
            try:
                total += os.stat(os.path.join(root, name)).st_size
            except OSError:
                continue
    return total


def _size(path: Path) -> int:
    try:
        return path.stat().st_size if path.is_file() else (folder_size(path) if path.is_dir() else 0)
    except OSError:
        return 0


def count_lines(path: Path | str) -> int:
    lines = 0
    try:
        with open(path, "rb") as stream:
            while chunk := stream.read(1 << 20):
                lines += chunk.count(b"\n")
    except OSError:
        return 0
    return lines


def data_sizes(data_dir: Path | str) -> dict[str, Any]:
    """What the data folder holds, part by part. Slow on a big folder: run it
    off the event loop."""
    data = Path(data_dir)
    database = sum(_size(data / name) for name in ("bot.db", "bot.db-wal", "bot.db-shm"))
    parts = {
        "database": database,
        "audit_log": _size(data / "audit.jsonl"),
        "backups": _size(data / "backups"),
        "transcripts": _size(data / "transcripts"),
        "archives": _size(data / "archives"),
        "layouts": _size(data / "layouts"),
        "logs": sum(_size(p) for p in data.glob("*.log")),
        "window": _size(data / "window-profile"),
    }
    try:
        disk = shutil.disk_usage(data)
        free, room = int(disk.free), int(disk.total)
    except OSError:
        free = room = None
    return {
        "parts": parts,
        "total": folder_size(data),
        "audit_lines": count_lines(data / "audit.jsonl"),
        "disk_free": free,
        "disk_total": room,
    }


# ---- warnings and errors --------------------------------------------------

# A Discord bot token or a GitHub token, should one ever end up in an error
# message.
_TOKEN = re.compile(r"[\w-]{23,28}\.[\w-]{6,7}\.[\w-]{27,}|\bgithub_pat_\w{20,}|\bgh[opsu]_[A-Za-z0-9]{20,}")


class LevelCounter(logging.Handler):
    """Counts what the bot logs at WARNING and above, and keeps the last few
    errors to show."""

    def __init__(self) -> None:
        super().__init__(level=logging.WARNING)
        self.started = time.time()
        self.counts: collections.Counter[str] = collections.Counter()
        self.last: collections.deque[dict[str, Any]] = collections.deque(maxlen=5)
        self._guard = threading.Lock()

    def emit(self, record: logging.LogRecord) -> None:
        try:
            with self._guard:
                self.counts[record.levelname] += 1
                if record.levelno >= logging.ERROR:
                    text = record.getMessage()
                    if record.exc_info and record.exc_info[1] is not None:
                        text += f" ({type(record.exc_info[1]).__name__}: {record.exc_info[1]})"
                    self.last.append({
                        "at": record.created,
                        "level": record.levelname,
                        "where": record.name,
                        "text": _TOKEN.sub("[hidden]", text)[:400],
                    })
        except Exception:  # noqa: BLE001 - logging must never raise
            self.handleError(record)

    def report(self) -> dict[str, Any]:
        with self._guard:
            return {
                "since": self.started,
                "warnings": self.counts.get("WARNING", 0),
                "errors": self.counts.get("ERROR", 0) + self.counts.get("CRITICAL", 0),
                "last": list(self.last)[::-1],
            }


_counter: LevelCounter | None = None


def level_counter() -> LevelCounter:
    """The one counter for this process, hung on the root logger the first
    time it is asked for."""
    global _counter
    if _counter is None:
        _counter = LevelCounter()
        logging.getLogger().addHandler(_counter)
    return _counter
