"""One-click update.

    update.cmd                       install the newest update it can find
    update.cmd path\\to\\bundle.zip    install that one
    update.cmd --check               say what would change, and change nothing
    update.cmd --no-github           only look on this PC, not on GitHub

Double-click update.cmd, choose "Install update..." on the tray icon, or drop
an update zip onto update.cmd.

Where it looks. When the bot was installed from a build that names a GitHub
repository, it first asks GitHub for the newest release there -- with the
read-only GITHUB_TOKEN in .env if there is one, which only a private
repository needs -- and downloads its zip into ``data\\updates``.
It also looks for ``goobers-update-*.zip`` in this folder, the folder above
it, and your Downloads, Desktop and Documents. Of everything it finds, the one
built last is the one installed. If GitHub cannot be reached, the zips on this
PC still work.

What it does, in order:

1. Reads the zip and refuses it outright unless every file in it is code that
   belongs to this bot. A zip holding ``.env``, ``config.json``, anything
   under ``data`` or a path that climbs out of this folder is not installed.
2. Stops the bot, by asking the tray icon to quit.
3. Copies your settings, the database, the audit log and every file about to
   be replaced into ``data\\backups\\update-<time>``.
4. Installs the new files, and removes files an earlier update put here that
   the new one no longer has.
5. Runs the self-test. If it fails, everything is put back as it was.
6. Starts the bot again, if it was running when this began.

Your settings, your token and your data are never written to. This file uses
nothing but Python itself, so a bad update cannot break the tool that undoes
it.
"""
from __future__ import annotations

import argparse
import ctypes
import datetime as dt
import fnmatch
import http.client
import importlib
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from contextlib import closing
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

ROOT = Path(__file__).resolve().parent

MANIFEST = "update-manifest.json"
BUNDLE_GLOB = "goobers-update-*.zip"
RESULT = "update-result.json"
LOCK = "update.lock"
LOG = "update.log"
QUIT_FLAG = "tray.quit"
BACKUPS = "backups"
BACKUP_PREFIX = "update-"

# Must match tray.py: this is how the two find each other.
TRAY_MUTEX = "Local\\GoobersInternalOperationsTray"
PANEL_HOST = "127.0.0.1"
PANEL_PORT = 8787

KEEP_UPDATE_BACKUPS = 5
MAX_FILES = 400
MAX_BYTES = 40 * 1024 * 1024
LOCK_STALE_AFTER = 30 * 60

# Updates published as GitHub releases. The repository is the one named in
# the installed manifest, so only a build that says where it came from
# checks anywhere at all. Read with a token that can only read.
GITHUB_API = "https://api.github.com"
GITHUB_API_HOST = "api.github.com"
TOKEN_KEY = "GITHUB_TOKEN"
DOWNLOADS = "updates"
KEEP_DOWNLOADS = 3
MAX_DOWNLOAD = MAX_BYTES + 5 * 1024 * 1024
MAX_LISTING = 5 * 1024 * 1024
REPOSITORY = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$")
# Also what the file is saved as, so nothing in it can name another folder.
ASSET_NAME = re.compile(r"^goobers-update-[A-Za-z0-9._-]{1,80}\.zip$")

# Everything a bundle may hold. A path that fits none of these is refused,
# and one refusal refuses the whole bundle: an update is installed whole or
# not at all.
TOP_LEVEL = ("*.py", "*.cmd", "*.md", "requirements.txt", ".env.example", ".gitignore", MANIFEST)
FOLDERS = {
    "cogs": ("*.py",),
    "core": ("*.py",),
    "panel": ("*.py",),
    "panel/static": ("*.html", "*.js", "*.css", "*.svg", "*.png", "*.ico"),
}
# Proof that the zip is this bot and not some other zip with a similar name.
REQUIRED = ("bot.py", "smoke_test.py", "core/config.py")
# Never removed as "left over from an earlier update", whatever a manifest
# says: without these there is no way to install the next one.
KEEP_ALWAYS = {"update.py", "update.cmd"}
OFF_LIMITS = {"data", ".venv", "venv", "__pycache__", ".claude", ".git"}

CREATE_NO_WINDOW = 0x08000000
DETACHED_PROCESS = 0x00000008
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_BREAKAWAY_FROM_JOB = 0x01000000
SYNCHRONIZE = 0x00100000


class Refused(Exception):
    """This bundle, or the state of this folder, is not something to install.

    Raised before anything has been changed.
    """


# ---- what a bundle may hold ------------------------------------------------


def entry_problem(name: str) -> str | None:
    """Why a path inside a bundle is not allowed. None if it is.

    Deliberately strict about spelling: Windows would treat ``Cogs/X.PY`` and
    ``cogs/x.py`` as the same file, so anything not written exactly the way
    this project writes it is turned away rather than guessed at.
    """
    if not name or name != name.strip() or "\x00" in name:
        return "is not a plain file name"
    if "\\" in name or ":" in name or name.startswith("/"):
        return "is not a path inside this folder"
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return "is not a path inside this folder"

    lowered = [part.lower().rstrip(". ") for part in parts]
    leaf = lowered[-1]
    if leaf == ".env" or (leaf.startswith(".env.") and leaf != ".env.example"):
        return "is the file that holds this PC's bot token"
    if leaf.startswith("config.json"):
        return "is this PC's settings"
    if any(part in OFF_LIMITS for part in lowered):
        return "belongs to this PC, not to an update"

    folder = "/".join(parts[:-1])
    patterns = TOP_LEVEL if not folder else FOLDERS.get(folder)
    if patterns is None:
        return "is in a folder updates do not touch"
    if not any(fnmatch.fnmatchcase(parts[-1], pattern) for pattern in patterns):
        return "is not a kind of file an update carries"
    return None


@dataclass
class Bundle:
    path: Path
    files: dict[str, bytes]
    manifest: dict = field(default_factory=dict)

    @property
    def built(self) -> str:
        """When it was made, as sortable text. Empty for a bundle made
        before bundles said."""
        value = self.manifest.get("built")
        return value if isinstance(value, str) else ""

    @property
    def release(self) -> str:
        """Its version number, such as ``1.3.0``. Empty for a bundle made
        before bundles had one."""
        value = self.manifest.get("release")
        return value if isinstance(value, str) else ""


def read_bundle(path: Path | str) -> Bundle:
    """Read an update zip into memory, or raise Refused saying why not.

    Nothing is written anywhere. The whole bundle is checked before any of it
    is trusted.
    """
    path = Path(path)
    if not path.is_file():
        raise Refused(f"There is no file at {path}")
    try:
        archive = zipfile.ZipFile(path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise Refused(f"{path.name} is not a zip file that can be read ({exc})") from exc

    with archive:
        infos = [info for info in archive.infolist() if not info.is_dir()]
        if not infos:
            raise Refused(f"{path.name} is empty")
        if len(infos) > MAX_FILES:
            raise Refused(f"{path.name} holds {len(infos)} files, far more than an update does")
        if sum(info.file_size for info in infos) > MAX_BYTES:
            raise Refused(f"{path.name} unpacks to far more than an update does")

        seen: set[str] = set()
        for info in infos:
            problem = entry_problem(info.filename)
            if problem:
                raise Refused(f"{path.name} was not installed: {info.filename!r} {problem}")
            # A link stored in a zip can point anywhere once it is unpacked.
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                raise Refused(f"{path.name} was not installed: {info.filename!r} is a link")
            key = info.filename.lower()
            if key in seen:
                raise Refused(f"{path.name} was not installed: {info.filename!r} is in it twice")
            seen.add(key)

        names = {info.filename for info in infos}
        missing = [name for name in REQUIRED if name not in names]
        if missing:
            raise Refused(
                f"{path.name} is not an update for this bot (it has no {missing[0]})"
            )

        try:
            damaged = archive.testzip()
            files = {info.filename: archive.read(info) for info in infos}
        except (zipfile.BadZipFile, OSError, RuntimeError, EOFError) as exc:
            raise Refused(f"{path.name} is damaged ({exc}). Download it again.") from exc
        if damaged:
            raise Refused(f"{path.name} is damaged ({damaged}). Download it again.")

    manifest: dict = {}
    if MANIFEST in files:
        try:
            loaded = json.loads(files[MANIFEST].decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise Refused(f"{path.name} is damaged (its manifest cannot be read)") from exc
        if not isinstance(loaded, dict):
            raise Refused(f"{path.name} is damaged (its manifest cannot be read)")
        manifest = loaded
    return Bundle(path=path, files=files, manifest=manifest)


def installed_manifest(root: Path) -> dict:
    """What the last update left here. Empty if there has not been one."""
    try:
        loaded = json.loads((root / MANIFEST).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def search_folders(root: Path) -> list[Path]:
    home = Path.home()
    folders = [root / "data" / DOWNLOADS, root, root.parent,
               home / "Downloads", home / "Desktop", home / "Documents"]
    out: list[Path] = []
    for folder in folders:
        if folder not in out:
            out.append(folder)
    return out


def find_bundle(folders: list[Path], say: Callable[[str], None] | None = None) -> Bundle | None:
    """The newest readable update in these folders, or None.

    Newest by when the bundle says it was built, not by the date on the file:
    downloading an old zip again must not make it look new.
    """
    best: Bundle | None = None
    best_key: tuple[str, float] | None = None
    for folder in folders:
        try:
            candidates = sorted(folder.glob(BUNDLE_GLOB))
        except OSError:
            continue
        for candidate in candidates:
            try:
                bundle = read_bundle(candidate)
                key = (bundle.built, candidate.stat().st_mtime)
            except Refused as exc:
                if say:
                    say(f"  (skipped: {exc})")
                continue
            except OSError:
                continue
            if best_key is None or key > best_key:
                best, best_key = bundle, key
    return best


def show_built(value: str) -> str:
    """A build time for a person: ``2026-12-05 21:30``."""
    return value.replace("T", " ")[:16] if value else "unknown"


def show_release(release: str, built: str) -> str:
    """``v1.3.0, built 2026-12-05 21:30``, or only the build time for a
    bundle from before version numbers."""
    when = f"built {show_built(built)}"
    return f"v{release}, {when}" if release else when


# ---- updates published on GitHub -------------------------------------------


class SourceProblem(Exception):
    """GitHub could not be asked, or said no. The message is for a person,
    and never holds the token."""


def env_value(path: Path, key: str) -> str:
    """One value out of a .env file, read with nothing but Python. "" if it
    is not there. Nothing in this file prints or logs what it returns."""
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return ""
    found = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        name, equals, value = line.partition("=")
        if not equals or name.strip() != key:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        elif " #" in value:
            value = value.split(" #", 1)[0]
        found = value.strip()  # the last one wins, as it does for the bot
    return found


def send_headers(url: str, headers: dict[str, str]) -> dict[str, str]:
    """The headers that may go to ``url``. The token goes to GitHub's API and
    nowhere else: a download is answered with a redirect to a file server,
    which has no business seeing it."""
    host = (urllib.parse.urlsplit(url).hostname or "").lower()
    return {
        name: value for name, value in headers.items()
        if name.lower() != "authorization" or host == GITHUB_API_HOST
    }


class _HoldRedirects(urllib.request.HTTPRedirectHandler):
    """Hands every redirect back to http_get, which decides what is sent to
    the next address, instead of urllib passing the token along."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
        return None


def windows_tls() -> ssl.SSLContext | None:
    """A TLS context that asks Windows itself whether to trust a certificate.

    Python only trusts the root certificates already stored on the PC, and
    Windows fetches most of those the first time one of its own programs
    needs them -- so on a PC that never needed GitHub's, Python turns GitHub
    away. Windows, asked properly, fetches the missing one and says yes.

    The asking is done by ``truststore``, which pip carries inside itself,
    so it is there in every environment this bot runs in. None if it is not:
    then Python's own answer stands.
    """
    for name in ("truststore", "pip._vendor.truststore"):
        try:
            module = importlib.import_module(name)
            return module.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        except Exception:  # noqa: BLE001 - any trouble here only means: do without
            continue
    return None


def _windows_opener():
    context = windows_tls()
    if context is None:
        return None
    return urllib.request.build_opener(_HoldRedirects, urllib.request.HTTPSHandler(context=context))


def _certificate_refused(exc: BaseException) -> bool:
    return isinstance(getattr(exc, "reason", None), ssl.SSLCertVerificationError)


def http_get(url: str, headers: dict[str, str], *, limit: int, opener=None, second=None,
             timeout: float = 30.0) -> bytes:
    """GET over https only, following redirects by hand, reading at most
    ``limit`` bytes. Raises urllib's errors for a person to be told about.

    A certificate Python will not vouch for is put to Windows, through
    ``second``, once, before giving up on it.
    """
    if opener is None:
        opener, second = urllib.request.build_opener(_HoldRedirects), _windows_opener
    for _hop in range(6):
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https":
            raise SourceProblem(f"GitHub sent the download to an address that is not https ({parts.hostname})")
        request = urllib.request.Request(url, headers=send_headers(url, headers))
        try:
            with opener.open(request, timeout=timeout) as response:
                body = response.read(limit + 1)
        except urllib.error.HTTPError as exc:
            location = exc.headers.get("Location") if exc.headers is not None else None
            exc.close()
            if exc.code in (301, 302, 303, 307, 308) and location:
                url = urllib.parse.urljoin(url, location)
                continue
            raise
        except urllib.error.URLError as exc:
            fallback = second() if second is not None and _certificate_refused(exc) else None
            second = None
            if fallback is None:
                raise
            opener = fallback  # the same address again, and every one after it
            continue
        if len(body) > limit:
            raise SourceProblem("the download is far bigger than an update is, so it was not used")
        return body
    raise SourceProblem("GitHub sent the download round in circles")


class GitHub:
    """The releases of one repository."""

    def __init__(self, repository: str, token: str, *, get: Callable[..., bytes] | None = None) -> None:
        self.repository = repository
        self.token = token
        self.get = get or http_get

    def _headers(self, accept: str) -> dict[str, str]:
        headers = {
            "Accept": accept,
            "User-Agent": "release-updater",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:  # a public repository is read without one
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _explain(self, exc: urllib.error.HTTPError) -> str:
        if exc.code == 403 and exc.headers is not None and exc.headers.get("X-RateLimit-Remaining") == "0":
            return "GitHub says this PC has asked too often in the last hour. Try again later."
        if not self.token and exc.code in (401, 403, 404):
            return (f"GitHub showed no releases of {self.repository} without a token. If the repository "
                    f"is private, put a read-only {TOKEN_KEY} in .env (README.md, \"Updates from GitHub\").")
        if exc.code == 401:
            return (f"GitHub did not accept the {TOKEN_KEY} in .env. It may have expired: "
                    "make a new one and paste it in (README.md, \"Updates from GitHub\").")
        if exc.code in (403, 404):
            return (f"GitHub showed no releases of {self.repository} to the {TOKEN_KEY} in .env. "
                    "Check the token was made for that repository, with Contents set to Read-only.")
        return f"GitHub answered with an error ({exc.code}). Try again in a few minutes."

    def _call(self, url: str, accept: str, limit: int) -> bytes:
        try:
            return self.get(url, self._headers(accept), limit=limit)
        except urllib.error.HTTPError as exc:
            raise SourceProblem(self._explain(exc)) from None
        except (urllib.error.URLError, OSError, http.client.HTTPException, ValueError) as exc:
            reason = getattr(exc, "reason", None) or exc
            if isinstance(reason, ssl.SSLCertVerificationError):
                raise SourceProblem(
                    "This PC could not confirm it was talking to the real GitHub "
                    f"({getattr(reason, 'verify_message', None) or reason}), "
                    "so nothing was downloaded. An antivirus \"web shield\" or a network filter that inspects "
                    "secure connections can cause this."
                ) from None
            raise SourceProblem(f"GitHub could not be reached ({reason}). Is this PC online?") from None

    def latest(self) -> dict | None:
        """The newest published release with an update zip on it, or None."""
        body = self._call(f"{GITHUB_API}/repos/{self.repository}/releases?per_page=30",
                          "application/vnd.github+json", MAX_LISTING)
        try:
            releases = json.loads(body.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise SourceProblem("GitHub's answer could not be read") from None
        if not isinstance(releases, list):
            raise SourceProblem("GitHub's answer could not be read")
        best: dict | None = None
        for release in releases:
            if not isinstance(release, dict) or release.get("draft") or release.get("prerelease"):
                continue
            for asset in release.get("assets") or []:
                if not isinstance(asset, dict):
                    continue
                name, ident, size = asset.get("name"), asset.get("id"), asset.get("size")
                if not (isinstance(name, str) and ASSET_NAME.match(name) and isinstance(ident, int)):
                    continue
                found = {
                    "title": str(release.get("name") or release.get("tag_name") or name)[:100],
                    "published": str(release.get("published_at") or ""),
                    "asset": name,
                    "asset_id": ident,
                    "size": size if isinstance(size, int) else None,
                }
                if best is None or found["published"] > best["published"]:
                    best = found
                break
        return best

    def download(self, release: dict, folder: Path) -> Path:
        """Save a release's zip into ``folder``. Checked afterwards like any
        other zip: coming from GitHub earns it no trust."""
        body = self._call(f"{GITHUB_API}/repos/{self.repository}/releases/assets/{release['asset_id']}",
                          "application/octet-stream", MAX_DOWNLOAD)
        if release.get("size") is not None and len(body) != release["size"]:
            raise SourceProblem("the download was cut short. Try again.")
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / release["asset"]
        temp = target.with_name(target.name + ".downloading")
        temp.write_bytes(body)
        os.replace(temp, target)
        return target


def prune_downloads(folder: Path, keep: int = KEEP_DOWNLOADS) -> None:
    """Delete all but the last few zips downloaded from GitHub."""
    try:
        found = sorted(folder.glob(BUNDLE_GLOB), key=lambda p: p.stat().st_mtime)
    except OSError:
        return
    for path in found[:-keep] if keep > 0 else found:
        try:
            path.unlink()
        except OSError:
            pass


def fetch_from_github(root: Path, say: Callable[[str], None] = print, *, source=None) -> Path | None:
    """Download the newest update published on GitHub into data\\updates.

    Returns where it was saved, or None, having said why, when there is
    nothing there or GitHub could not be asked. Says nothing at all for an
    install whose build named no repository.
    """
    repository = installed_manifest(root).get("repository")
    if not isinstance(repository, str) or not REPOSITORY.match(repository):
        return None
    say(f"Checking GitHub for updates ({repository})...")
    # Only a private repository needs a token. Without one, GitHub is asked
    # anyway, and says no if the repository is private.
    github = (source or GitHub)(repository, env_value(root / ".env", TOKEN_KEY))
    folder = root / "data" / DOWNLOADS
    try:
        release = github.latest()
        if release is None:
            say("  Nothing has been published there yet.")
            return None
        say(f"  Newest there: {release['title']}. Downloading...")
        path = github.download(release, folder)
    except SourceProblem as exc:
        say(f"  {exc}")
        return None
    except OSError as exc:
        say(f"  The download could not be saved ({exc}).")
        return None
    prune_downloads(folder)
    return path


# ---- working out what changes ----------------------------------------------


@dataclass
class Plan:
    changed: list[str]
    added: list[str]
    removed: list[str]

    @property
    def anything(self) -> bool:
        return bool(self.changed or self.added or self.removed)

    @property
    def writes(self) -> list[str]:
        return self.changed + self.added


def make_plan(root: Path, bundle: Bundle) -> Plan:
    changed: list[str] = []
    added: list[str] = []
    for name in sorted(bundle.files):
        target = root / name
        if not target.is_file():
            added.append(name)
        elif target.read_bytes() != bundle.files[name]:
            changed.append(name)

    # Files the previous update installed that this one no longer carries.
    # Only ever names from that manifest, and only ones an update could have
    # put here in the first place, so nothing of yours is in reach.
    removed: list[str] = []
    previous = installed_manifest(root).get("files")
    if isinstance(previous, list):
        for name in sorted({item for item in previous if isinstance(item, str)}):
            if name in bundle.files or name in KEEP_ALWAYS:
                continue
            if entry_problem(name) is not None:
                continue
            if (root / name).is_file():
                removed.append(name)
    return Plan(changed=changed, added=added, removed=removed)


# ---- the running bot -------------------------------------------------------


def _port_open(timeout: float = 0.35) -> bool:
    try:
        with socket.create_connection((PANEL_HOST, PANEL_PORT), timeout):
            return True
    except OSError:
        return False


def _tray_mutex_held() -> bool:
    """Whether a tray is running in this desktop session."""
    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    except (AttributeError, OSError):
        return False  # not Windows
    kernel32.OpenMutexW.restype = ctypes.c_void_p
    kernel32.OpenMutexW.argtypes = (ctypes.c_uint32, ctypes.c_int, ctypes.c_wchar_p)
    kernel32.CloseHandle.argtypes = (ctypes.c_void_p,)
    handle = kernel32.OpenMutexW(SYNCHRONIZE, 0, TRAY_MUTEX)
    if not handle:
        return False
    kernel32.CloseHandle(handle)
    return True


def _run_quiet(command: list[str], timeout: float) -> subprocess.CompletedProcess | None:
    try:
        return subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def parse_process_list(text: str) -> list[tuple[int, str]]:
    """``pid|command line`` lines into pairs. Lines that are not, are skipped."""
    out: list[tuple[int, str]] = []
    for line in text.splitlines():
        pid, bar, command = line.partition("|")
        if bar and pid.strip().isdigit():
            out.append((int(pid.strip()), command.strip()))
    return out


def command_runs(command: str, root: Path, script: str) -> bool:
    """Whether a command line is this folder's copy of ``script``."""
    folded = command.replace("/", "\\").lower()
    wanted = str(root / script).replace("/", "\\").lower()
    return wanted in folded


def port_owner(text: str) -> int | None:
    """The pid listening on the panel port, out of ``netstat -ano -p tcp``."""
    needle = f"{PANEL_HOST}:{PANEL_PORT}"
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[1] != needle:
            continue
        if parts[3].upper() != "LISTENING" and not parts[2].startswith("0.0.0.0"):
            continue
        return int(parts[4]) if parts[4].isdigit() else None
    return None


class Machine:
    """Everything the updater does to things outside its own folder: looking
    for the running bot, stopping it, starting it, running the self-test.

    Kept in one place so the tests can swap it for a stand-in. Nothing else
    in this file starts or stops a process.
    """

    def __init__(self, root: Path, say: Callable[[str], None] = print) -> None:
        self.root = root
        self.say = say

    # -- looking --

    def tray_running(self) -> bool:
        return _tray_mutex_held()

    def bot_running(self) -> bool:
        return _port_open()

    def running(self) -> bool:
        return self.tray_running() or self.bot_running()

    def _python_processes(self) -> list[tuple[int, str]]:
        out = _run_quiet(
            [
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                "Get-CimInstance Win32_Process | "
                "Where-Object { $_.Name -like 'python*.exe' } | "
                "ForEach-Object { '{0}|{1}' -f $_.ProcessId, $_.CommandLine }",
            ],
            timeout=40,
        )
        if out is None or out.returncode != 0:
            return []
        return parse_process_list(out.stdout)

    def _port_owner(self) -> int | None:
        out = _run_quiet(["netstat", "-ano", "-p", "tcp"], timeout=15)
        if out is None or out.returncode != 0:
            return None
        return port_owner(out.stdout)

    # -- stopping --

    def _wait(self, still: Callable[[], bool], seconds: float) -> bool:
        """Wait for ``still()`` to turn false. True if it did."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            if not still():
                return True
            time.sleep(0.5)
        return not still()

    def stop(self) -> str:
        """Stop the tray and the bot. "" once both are gone, else why not."""
        flag = self.root / "data" / QUIT_FLAG

        if self.tray_running():
            # The polite way: the tray stops the bot it owns and then exits,
            # exactly as "Quit" in its menu does.
            try:
                flag.parent.mkdir(parents=True, exist_ok=True)
                flag.write_text(str(int(time.time())), encoding="utf-8")
            except OSError:
                pass
            # A tray that understands the flag deletes it within a second or
            # two. One that has not after this long never will.
            self._wait(lambda: flag.exists() and self.tray_running(), 12)
            if self.tray_running() and not flag.exists():
                self._wait(self.tray_running, 45)
            if self.tray_running():
                self.say("  The tray did not quit when asked. Closing it.")
                for pid, command in self._python_processes():
                    if pid != os.getpid() and command_runs(command, self.root, "tray.py"):
                        # Without /T. This updater may have been started from
                        # the tray's own menu, which would make it one of the
                        # tray's children.
                        _run_quiet(["taskkill", "/PID", str(pid), "/F"], timeout=20)
                self._wait(self.tray_running, 10)
        try:
            flag.unlink()
        except OSError:
            pass

        if self.bot_running():
            self._wait(self.bot_running, 6)
        if self.bot_running():
            pids = {
                pid for pid, command in self._python_processes()
                if pid != os.getpid() and command_runs(command, self.root, "bot.py")
            }
            owner = self._port_owner()
            if owner:
                pids.add(owner)
            for pid in sorted(pids):
                # The interpreter in .venv is a stub that starts the real one
                # as a child, so the whole tree has to go. The bot is never an
                # ancestor of this updater.
                _run_quiet(["taskkill", "/PID", str(pid), "/T", "/F"], timeout=20)
            self._wait(self.bot_running, 15)

        if self.tray_running():
            return "the tray icon is still running"
        if self.bot_running():
            return "something is still serving the control panel"
        return ""

    # -- starting --

    def start(self) -> str:
        """Start the tray, which starts the bot. "" if it was launched."""
        pythonw = self.root / ".venv" / "Scripts" / "pythonw.exe"
        if not pythonw.exists():
            return f"there is no interpreter at {pythonw}"
        command = [str(pythonw), str(self.root / "tray.py")]
        base = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        last: OSError | None = None
        # Outside whatever group of processes this updater is in, where
        # Windows allows it, so the bot outlives this window.
        for flags in (base | CREATE_BREAKAWAY_FROM_JOB, base):
            try:
                subprocess.Popen(  # noqa: S603 - this folder's own interpreter and script
                    command,
                    cwd=str(self.root),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    close_fds=True,
                    creationflags=flags,
                )
                return ""
            except OSError as exc:
                last = exc
        return f"the tray could not be started ({last})"

    # -- checking the new code --

    def install_requirements(self) -> str:
        out = None
        try:
            out = subprocess.run(
                [sys.executable, "-m", "pip", "install", "--disable-pip-version-check",
                 "-r", str(self.root / "requirements.txt")],
                cwd=str(self.root),
                capture_output=True,
                text=True,
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=900,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return f"pip could not be run ({exc})"
        if out.returncode != 0:
            tail = (out.stderr or out.stdout or "").strip().splitlines()[-3:]
            return "pip failed: " + " / ".join(tail)
        return ""

    def run_tests(self) -> tuple[bool, str]:
        """(passed, everything it printed)."""
        env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
        try:
            out = subprocess.run(
                [sys.executable, str(self.root / "smoke_test.py")],
                cwd=str(self.root),
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                stdin=subprocess.DEVNULL,
                timeout=900,
                env=env,
            )
        except subprocess.TimeoutExpired:
            return False, "the self-test did not finish within fifteen minutes"
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"the self-test could not be run ({exc})"
        return out.returncode == 0, (out.stdout or "") + (out.stderr or "")


# ---- backing up and installing ---------------------------------------------


def copy_database(source: Path, target: Path) -> None:
    """Copy a SQLite database through SQLite, so rows still sitting in its
    write-ahead log come too."""
    uri = source.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, timeout=30.0)) as src:
        with closing(sqlite3.connect(str(target))) as dst:
            src.backup(dst)


def make_backup(root: Path, plan: Plan, folder: Path, about: dict) -> None:
    """Copy this PC's settings, data and the code about to be replaced."""
    folder.mkdir(parents=True, exist_ok=False)
    data = root / "data"
    if (root / "config.json").is_file():
        shutil.copyfile(root / "config.json", folder / "config.json")
    if (data / "bot.db").is_file():
        try:
            copy_database(data / "bot.db", folder / "bot.db")
        except sqlite3.Error:
            # Not something SQLite will open. Keep the bytes as they are:
            # a copy of a broken file is still what was there.
            shutil.copyfile(data / "bot.db", folder / "bot.db")
    if (data / "audit.jsonl").is_file():
        shutil.copyfile(data / "audit.jsonl", folder / "audit.jsonl")
    for name in plan.changed + plan.removed:
        target = folder / "code" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, target)
    (folder / "about.json").write_text(json.dumps(about, indent=2), encoding="utf-8")


def _write(target: Path, content: bytes) -> None:
    """Replace a file in one step, so it is never seen half-written."""
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = target.with_name(target.name + ".updating")
    temp.write_bytes(content)
    os.replace(temp, target)


def apply_plan(root: Path, bundle: Bundle, plan: Plan, done: list[tuple[str, str]]) -> None:
    """Install. Each step is appended to ``done`` as it happens, so a failure
    part-way leaves an exact list of what to undo."""
    for name in plan.writes:
        kind = "changed" if name in plan.changed else "added"
        _write(root / name, bundle.files[name])
        done.append((kind, name))
    for name in plan.removed:
        (root / name).unlink()
        done.append(("removed", name))


def undo(root: Path, backup: Path, done: list[tuple[str, str]]) -> list[str]:
    """Put back everything in ``done``. Returns what could not be put back."""
    stuck: list[str] = []
    for kind, name in reversed(done):
        try:
            if kind == "added":
                (root / name).unlink(missing_ok=True)
            else:
                _write(root / name, (backup / "code" / name).read_bytes())
        except OSError as exc:
            stuck.append(f"{name} ({exc})")
    return stuck


def prune_backups(folder: Path, keep: int = KEEP_UPDATE_BACKUPS) -> list[str]:
    """Delete all but the newest few update backups."""
    if not folder.is_dir():
        return []
    found = sorted(
        entry for entry in folder.iterdir()
        if entry.is_dir() and entry.name.startswith(BACKUP_PREFIX)
    )
    removed = []
    for entry in found[:-keep] if keep > 0 else []:
        shutil.rmtree(entry, ignore_errors=True)
        removed.append(entry.name)
    return removed


def take_lock(data: Path) -> Path:
    """Make sure only one update runs at a time. Raises Refused otherwise."""
    data.mkdir(parents=True, exist_ok=True)
    lock = data / LOCK
    for _attempt in range(2):
        try:
            handle = os.open(lock, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
        except FileExistsError:
            try:
                age = time.time() - lock.stat().st_mtime
            except OSError:
                continue
            if age < LOCK_STALE_AFTER:
                raise Refused(
                    "Another update is already running. If it is not, delete "
                    f"{lock} and try again."
                ) from None
            # Left behind by an update that was closed part-way.
            lock.unlink(missing_ok=True)
            continue
        with os.fdopen(handle, "w", encoding="utf-8") as stream:
            stream.write(f"{os.getpid()} {int(time.time())}\n")
        return lock
    raise Refused(f"Could not take the update lock at {lock}")


# ---- the update itself -----------------------------------------------------


def run_update(
    root: Path,
    bundle: Bundle,
    machine,
    *,
    say: Callable[[str], None] = print,
    force: bool = False,
    check_only: bool = False,
    restart: bool = True,
    now: dt.datetime | None = None,
) -> str:
    """Install ``bundle`` into ``root``.

    Returns one of ``up_to_date``, ``would_install``, ``installed``,
    ``rolled_back`` or ``not_stopped``. Raises Refused if it will not start.
    """
    now = now or dt.datetime.now()
    data = root / "data"
    previous = installed_manifest(root)
    previous_built = previous.get("built") if isinstance(previous.get("built"), str) else ""
    previous_release = previous.get("release") if isinstance(previous.get("release"), str) else ""

    say(f"Update:        {bundle.path.name}  ({show_release(bundle.release, bundle.built)})")
    if previous_built:
        installed = show_release(previous_release, previous_built) if previous_release else show_built(previous_built)
    else:
        installed = "not recorded"
    say(f"Installed now: {installed}")

    # A bundle from before bundles said when they were built is older than
    # anything that has a build time on record.
    older = bool(previous_built) and (not bundle.built or bundle.built < previous_built)
    if older and not force:
        say("")
        say("That update is older than what is installed, so nothing was changed.")
        say("To install it anyway, run:  update.cmd --force \"path to the zip\"")
        return "up_to_date"

    plan = make_plan(root, bundle)
    if not plan.anything:
        say("")
        say("Already up to date. Nothing was changed.")
        return "up_to_date"

    say("")
    say(
        f"{len(plan.changed)} file(s) will change, {len(plan.added)} are new, "
        f"{len(plan.removed)} will be removed."
    )
    if check_only:
        for title, names in (("change", plan.changed), ("new", plan.added), ("remove", plan.removed)):
            for name in names:
                say(f"  {title:7} {name}")
        say("")
        say("This was only a check. Nothing was changed.")
        return "would_install"

    lock = take_lock(data)
    try:
        was_running = bool(machine.running())
        if was_running:
            say("")
            say("Stopping the bot...")
            problem = machine.stop()
            if problem:
                say(f"Could not stop it: {problem}.")
                say("Nothing was changed. Quit the bot from its tray icon, then run this again.")
                return "not_stopped"

        stamp = now.strftime("%Y%m%d-%H%M%S")
        backup = data / BACKUPS / f"{BACKUP_PREFIX}{stamp}"
        about = {
            "at": now.isoformat(timespec="seconds"),
            "bundle": bundle.path.name,
            "version": bundle.built,
            "previous": previous_built,
            "release": bundle.release,
            "previous_release": previous_release,
            "changed": plan.changed,
            "added": plan.added,
            "removed": plan.removed,
        }
        say(f"Backing up to data\\{BACKUPS}\\{backup.name} ...")
        try:
            make_backup(root, plan, backup, about)
        except OSError as exc:
            shutil.rmtree(backup, ignore_errors=True)
            say(f"The backup could not be made ({exc}), so nothing was installed.")
            _restart(machine, was_running and restart, say)
            return "not_stopped"

        say("Installing...")
        done: list[tuple[str, str]] = []
        failure = ""
        try:
            try:
                apply_plan(root, bundle, plan, done)
            except OSError as exc:
                failure = f"a file could not be written ({exc})"

            if not failure and "requirements.txt" in plan.writes:
                say("Installing the packages it needs...")
                failure = machine.install_requirements()

            if not failure:
                say("Running the self-test. This takes a minute...")
                passed, output = machine.run_tests()
                try:
                    (backup / "self-test.txt").write_text(
                        output, encoding="utf-8", errors="replace"
                    )
                except OSError:
                    pass
                lines = [line for line in output.strip().splitlines() if line.strip()]
                if passed:
                    say(f"  {lines[-1].strip() if lines else 'passed'}")
                else:
                    failure = "the self-test failed"
                    for line in lines[-12:]:
                        say(f"  {line.rstrip()}")
        except BaseException:
            # Closed or interrupted half-way. A folder holding half of one
            # version and half of another is the one outcome worth any
            # effort to avoid.
            say("")
            say("Interrupted. Putting everything back...")
            undo(root, backup, done)
            _restart(machine, was_running and restart, say)
            raise

        result = {
            "at": about["at"],
            "bundle": bundle.path.name,
            "version": bundle.built,
            "previous": previous_built,
            "release": bundle.release,
            "previous_release": previous_release,
            "changed": len(plan.changed),
            "added": len(plan.added),
            "removed": len(plan.removed),
        }

        if failure:
            say("")
            say(f"Not installed: {failure}. Putting everything back...")
            stuck = undo(root, backup, done)
            result.update(outcome="rolled_back", reason=failure)
            _write_result(data, result)
            _log(data, f"rolled back {bundle.path.name}: {failure}")
            if stuck:
                say("These could not be put back, and are in the backup folder:")
                for line in stuck:
                    say(f"  {line}")
            else:
                say("Everything is back as it was.")
            say(f"The full self-test output is in data\\{BACKUPS}\\{backup.name}\\self-test.txt")
            _restart(machine, was_running and restart, say)
            return "rolled_back"

        if MANIFEST not in bundle.files:
            # An old bundle, installed on purpose. Without this the manifest
            # of the newer one would go on describing files that are gone.
            try:
                (root / MANIFEST).write_text(
                    json.dumps({"built": "", "files": sorted(bundle.files)}, indent=2),
                    encoding="utf-8",
                )
            except OSError:
                pass
        result.update(outcome="installed")
        _write_result(data, result)
        _log(data, f"installed {bundle.path.name} ({show_release(bundle.release, bundle.built)})")
        prune_backups(data / BACKUPS)
        say("")
        say("Updated.")
        _restart(machine, was_running and restart, say)
        if not was_running:
            say("The bot was not running, so it was not started.")
        elif not restart:
            say("The bot was left stopped, as asked. Start it with run-tray.cmd.")
        return "installed"
    finally:
        try:
            lock.unlink()
        except OSError:
            pass


def _restart(machine, wanted: bool, say: Callable[[str], None]) -> None:
    if not wanted:
        return
    say("Starting the bot...")
    problem = machine.start()
    if problem:
        say(f"It could not be started: {problem}. Start it with run-tray.cmd.")
    else:
        say("Started. The control panel will be back in about half a minute.")


def _write_result(data: Path, result: dict) -> None:
    try:
        (data / RESULT).write_text(json.dumps(result, indent=2), encoding="utf-8")
    except OSError:
        pass


def _log(data: Path, line: str) -> None:
    try:
        with (data / LOG).open("a", encoding="utf-8") as stream:
            stream.write(f"{dt.datetime.now().isoformat(timespec='seconds')} {line}\n")
    except OSError:
        pass


# ---- the command line ------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="update.cmd",
        description="Install the newest update zip, with a backup and a self-test.",
    )
    parser.add_argument("bundle", nargs="?", help="the update zip (default: the newest one found)")
    parser.add_argument("--check", action="store_true", help="say what would change, and change nothing")
    parser.add_argument("--force", action="store_true", help="install even if it is older than what is here")
    parser.add_argument("--no-restart", action="store_true", help="leave the bot stopped afterwards")
    parser.add_argument("--no-github", action="store_true", help="only look for update zips on this PC")
    parser.add_argument("--pause", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    code = 1
    try:
        print("Goobers Internal Operations - update")
        print()
        if args.bundle:
            bundle = read_bundle(Path(args.bundle).expanduser())
        else:
            if not args.no_github and fetch_from_github(ROOT, print) is not None:
                print()
            folders = search_folders(ROOT)
            bundle = find_bundle(folders, say=print)
            if bundle is None:
                print("No update zip was found. Looked for goobers-update-*.zip in:")
                for folder in folders:
                    print(f"  {folder}")
                print()
                print("Save the zip into one of those, or drop it onto update.cmd.")
                return 1
        outcome = run_update(
            ROOT,
            bundle,
            Machine(ROOT),
            force=args.force,
            check_only=args.check,
            restart=not args.no_restart,
        )
        code = 0 if outcome in {"up_to_date", "would_install", "installed"} else 1
    except Refused as exc:
        print(str(exc))
        print("Nothing was changed.")
    except KeyboardInterrupt:
        print("Stopped.")
    except Exception:  # noqa: BLE001 - the window must stay open on anything
        traceback.print_exc()
        print()
        print("The update stopped on an error it did not expect. Nothing above")
        print("touches your settings or data. A backup of any replaced code is in")
        print(f"data\\{BACKUPS}.")
    finally:
        if args.pause and sys.stdin is not None and sys.stdin.isatty():
            print()
            try:
                input("Press Enter to close this window.")
            except (EOFError, KeyboardInterrupt):
                pass
    return code


if __name__ == "__main__":
    sys.exit(main())
