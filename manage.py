"""Small admin CLI for the things that must not go through a web form.

    py manage.py init                     create config.json
    py manage.py set-panel-password       password for the local panel
    py manage.py set-wipe-password        password that authorises a wipe
    py manage.py set-phrase "..."         confirmation phrase for a wipe
    py manage.py set <path> <value>       set any other setting, e.g.
                                          set tickets.display_name "Support"
                                          set wipe.enabled true
    py manage.py check                    what is still missing before first run
    py manage.py show                     print config with hashes masked
    py manage.py audit [n]                print the last n audit entries
    py manage.py allow-user <id>          let a Discord account sign in
    py manage.py deny-user <id>           take one off the list
    py manage.py discord-gate on|off      require a Discord sign-in, or not

The discord-gate commands exist so you are never locked out of your own
panel by the panel: they work from this machine with no password and no
browser, which is the one thing you can still reach when the web login is
refusing you.

Passwords are read with getpass, so they are never echoed and never land in
your shell history.
"""
from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path

from core.config import Config
from core.security import AuditLog, hash_secret

ROOT = Path(__file__).resolve().parent
CONFIG_PATH = ROOT / "config.json"
DATA_DIR = ROOT / "data"

MIN_LENGTH = 12


def _env_value(key: str) -> str | None:
    """Read one key out of .env without importing anything.

    Deliberately never returns the value to a caller that prints it; `check`
    only ever reports whether it is set.
    """
    path = ROOT / ".env"
    if not path.exists():
        return None
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key_part, _, value = line.partition("=")
        if key_part.strip() == key:
            return value.strip().strip('"').strip("'") or None
    return None


def _check(cfg: Config) -> int:
    """Report what still has to be done before the bot can run."""
    required: list[tuple[bool, str, str]] = []
    optional: list[tuple[bool, str, str]] = []

    try:
        import discord  # noqa: F401

        deps_ok = True
    except ImportError:
        deps_ok = False

    required.append((deps_ok, "dependencies installed",
                     r".venv\Scripts\python.exe -m pip install -r requirements.txt"))
    required.append((bool(_env_value("DISCORD_TOKEN")), "bot token in .env",
                     "paste it after DISCORD_TOKEN= in .env (never into chat)"))
    required.append((bool(cfg.get("panel.password_hash")), "panel password set",
                     "py manage.py set-panel-password"))
    required.append((bool(cfg.get("guild_id")), "a primary server set",
                     "add the bot to a server and start it once; it registers itself"))

    # Per-server settings are checked for the primary server. The bot may be
    # in several, each with its own; the panel's switcher is where the rest
    # are configured.
    primary = cfg.get("guild_id")
    pcfg = cfg.for_guild(primary) if primary else cfg

    wipe_ready = bool(cfg.get("wipe.password_hash")) and bool(cfg.get("wipe.confirm_phrase"))
    optional.append((bool(cfg.get("wipe.password_hash")), "wipe password set",
                     "py manage.py set-wipe-password  (only needed to use the wipe)"))
    optional.append((bool(cfg.get("wipe.confirm_phrase")), "wipe confirm phrase set",
                     'py manage.py set-phrase "..."'))
    optional.append((bool(cfg.get("owner_ids")), "owner_ids set",
                     "py manage.py set owner_ids \"[your user id]\"  (else only the server owner)"))
    optional.append((bool(pcfg.get("tickets.category_id")), "ticket category set",
                     "py manage.py set tickets.category_id <id>  (else tickets go uncategorised)"))
    optional.append((bool(pcfg.get("tickets.staff_role_ids")), "staff roles set",
                     "py manage.py set tickets.staff_role_ids \"[id, id]\""))
    optional.append((bool(pcfg.get("log_channel_id")), "log channel set",
                     "py manage.py set log_channel_id <id>  (transcripts and notices)"))

    def show(title: str, rows: list[tuple[bool, str, str]]) -> None:
        print(title)
        for ok, label, hint in rows:
            mark = "x" if ok else " "
            print(f"  [{mark}] {label}")
            if not ok and hint:
                print(f"        {hint}")
        print()

    show("Required before the bot will start:", required)
    show("Optional, but features stay off without them:", optional)

    # Per server, because that is how the gates work: arming one server does
    # not arm another. A single list here would be a dangerous simplification.
    print("Wipe gates (all three must line up, per server):")
    for gid in cfg.guild_ids():
        gcfg = cfg.for_guild(gid)
        label = gcfg.get("label")
        # Without a live Discord connection the label is all we have to go on,
        # so print the bare id rather than the id twice.
        shown = f"{label} ({gid})" if label else gid
        bits = " ".join(
            f"{key.split('.')[-1]}={gcfg.get(key)}"
            for key in ("wipe.enabled", "wipe.armed", "wipe.dry_run")
        )
        live = (
            gcfg.get("wipe.enabled")
            and gcfg.get("wipe.armed")
            and not gcfg.get("wipe.dry_run")
        )
        print(f"  {shown}: {bits}{'   <- A REAL WIPE WOULD RUN' if live else ''}")
    if not cfg.guild_ids():
        print("  no servers configured yet")
    print(f"  wipe.mode = {cfg.get('wipe.mode')} (shared)")
    allowed = [str(x) for x in (cfg.get("panel.discord_user_ids") or [])]
    gate = "ON" if cfg.get("panel.require_discord") else "OFF"
    print()
    print(f"Panel sign-in: Discord gate {gate}, {len(allowed)} account(s) allowed")
    if cfg.get("panel.require_discord") and not _env_value("DISCORD_CLIENT_SECRET"):
        print("  DISCORD_CLIENT_SECRET is missing from .env; sign-in will fail")
    if not wipe_ready:
        print("  the wipe cannot run until its password and phrase are set")
    print()

    missing = [label for ok, label, _ in required if not ok]
    if missing:
        print(f"Not ready. Still needed: {', '.join(missing)}")
        return 1
    print(r"Ready to start: .venv\Scripts\python.exe bot.py")
    return 0


def _parse_value(raw: str) -> object:
    """Read a CLI value as JSON when it looks like JSON, else as a string.

    So `true` becomes a boolean, `123` an int, `[1,2]` a list, and
    `Goobers Internal Operations` stays the string it obviously is.
    """
    try:
        return json.loads(raw)
    except ValueError:
        return raw


def _read_new_password(label: str) -> str:
    first = getpass.getpass(f"{label}: ")
    if len(first) < MIN_LENGTH:
        sys.exit(f"Too short. Use at least {MIN_LENGTH} characters.")
    second = getpass.getpass("Again: ")
    if first != second:
        sys.exit("They did not match.")
    return first


def main(argv: list[str]) -> int:
    if not argv:
        print(__doc__)
        return 1

    command = argv[0]
    cfg = Config(CONFIG_PATH)

    if command == "init":
        if CONFIG_PATH.exists():
            print(f"{CONFIG_PATH.name} already exists, leaving it alone.")
        else:
            cfg.save()
            print(f"wrote {CONFIG_PATH.name}")
        return 0

    if command == "set-panel-password":
        cfg.set("panel.password_hash", hash_secret(_read_new_password("New panel password")))
        cfg.save()
        print("panel password set")
        return 0

    if command == "set-wipe-password":
        print("This password authorises deleting every message in the server.")
        cfg.set("wipe.password_hash", hash_secret(_read_new_password("New wipe password")))
        cfg.save()
        print("wipe password set")
        return 0

    if command == "set-phrase":
        if len(argv) < 2:
            sys.exit('usage: py manage.py set-phrase "some phrase"')
        cfg.set("wipe.confirm_phrase", argv[1])
        cfg.save()
        print("confirmation phrase set")
        return 0

    if command == "set":
        if len(argv) < 3:
            sys.exit('usage: py manage.py set <dotted.path> <value>')
        path, raw = argv[1], argv[2]
        if path.endswith("password_hash"):
            sys.exit("passwords go through set-panel-password / set-wipe-password")

        # A per-server path typed bare would otherwise land at the top level,
        # where nothing reads it: the setting would look saved and do nothing.
        # Send it to the primary server instead, and say which that is.
        from core.config import GUILD_SCOPED_PATHS

        if path in GUILD_SCOPED_PATHS:
            primary = cfg.get("guild_id")
            if not primary:
                sys.exit(
                    f"{path} is a per-server setting and no server is configured "
                    "yet. Start the bot once so it registers the servers it is in, "
                    "then set this in the panel or re-run this command."
                )
            target = cfg.for_guild(primary)
            target.set(path, _parse_value(raw))
            cfg.save()
            label = target.get("label") or primary
            print(f"[{label}] {path} = {json.dumps(target.get(path))}")
            print("(per-server setting; use the panel's switcher for other servers)")
            return 0

        cfg.set(path, _parse_value(raw))
        cfg.save()
        print(f"{path} = {json.dumps(cfg.get(path))}")
        return 0

    if command == "check":
        return _check(cfg)

    if command == "show":
        print(json.dumps(cfg.public_view(), indent=2))
        return 0

    if command in {"allow-user", "deny-user"}:
        if len(argv) < 2:
            sys.exit(f"usage: py manage.py {command} <discord user id>")
        uid = argv[1].strip()
        if not (uid.isdigit() and 15 <= len(uid) <= 20):
            sys.exit("that does not look like a Discord user id (15-20 digits)")

        ids = [str(x) for x in (cfg.get("panel.discord_user_ids") or [])]
        if command == "allow-user":
            if uid in ids:
                print(f"{uid} is already on the list")
                return 0
            ids.append(uid)
        else:
            if uid not in ids:
                sys.exit(f"{uid} is not on the list")
            if len(ids) == 1 and cfg.get("panel.require_discord"):
                sys.exit(
                    "that is the only account that can sign in, and the gate is on. "
                    "Add another first, or turn the gate off with: "
                    "py manage.py discord-gate off"
                )
            ids.remove(uid)

        cfg.set("panel.discord_user_ids", ids)
        cfg.save()
        print(f"{'allowed' if command == 'allow-user' else 'removed'} {uid}")
        print(f"{len(ids)} account(s) may sign in")
        return 0

    if command == "discord-gate":
        want = argv[1].strip().lower() if len(argv) > 1 else "status"
        if want not in {"on", "off", "status"}:
            sys.exit("usage: py manage.py discord-gate on|off|status")

        ids = [str(x) for x in (cfg.get("panel.discord_user_ids") or [])]
        if want == "status":
            state = "ON" if cfg.get("panel.require_discord") else "OFF"
            print(f"discord gate: {state}")
            print(f"accounts allowed: {len(ids)}")
            for uid in ids:
                print(f"  {uid}")
            if not _env_value("DISCORD_CLIENT_SECRET"):
                print("  (DISCORD_CLIENT_SECRET is not set in .env)")
            return 0

        if want == "on":
            # Turning this on with nobody on the list would lock the panel to
            # everyone, including you, from anywhere but this machine.
            if not ids:
                sys.exit(
                    "nobody is on the list yet, so turning the gate on would lock "
                    "everyone out. Run: py manage.py allow-user <your discord id>"
                )
            if not _env_value("DISCORD_CLIENT_SECRET"):
                print("warning: DISCORD_CLIENT_SECRET is not set in .env.")
                print("The gate will refuse every sign-in until it is.")

        cfg.set("panel.require_discord", want == "on")
        cfg.save()
        print(f"discord gate: {'ON' if want == 'on' else 'OFF'}")
        if want == "off":
            print("The panel password is now the only thing in the way.")
        return 0

    if command == "audit":
        limit = int(argv[1]) if len(argv) > 1 else 50
        audit = AuditLog(DATA_DIR / "audit.jsonl")
        for entry in audit.tail(limit):
            print(json.dumps(entry, ensure_ascii=False))
        return 0

    print(__doc__)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
