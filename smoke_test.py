"""Offline checks. No Discord token and no network needed.

    py smoke_test.py

Run this after copying the project to a new machine. It exercises the
security primitives, the storage layer, the panel routing table and the cog
imports, so a broken deploy fails here instead of at 3am in production.
"""
from __future__ import annotations

import asyncio
import json
import sys
import tempfile
import time
from pathlib import Path

failures: list[str] = []


def check(label: str, condition: bool) -> None:
    status = "ok  " if condition else "FAIL"
    print(f"  {status}  {label}")
    if not condition:
        failures.append(label)


def test_security() -> None:
    print("security")
    from core.security import AttemptLimiter, AuditLog, hash_secret, verify_secret

    stored = hash_secret("correct horse battery staple")
    check("correct password verifies", verify_secret(stored, "correct horse battery staple"))
    check("wrong password rejected", not verify_secret(stored, "Correct horse battery staple"))
    check("empty attempt rejected", not verify_secret(stored, ""))
    check("garbage hash rejected", not verify_secret("not-a-hash", "anything"))
    check("hash is not the password", "correct horse" not in stored)

    limiter = AttemptLimiter(max_failures=3, base_lockout=60.0)
    limiter.record_failure("x")
    limiter.record_failure("x")
    check("not locked before threshold", limiter.locked_for("x") == 0)
    limiter.record_failure("x")
    check("locked at threshold", limiter.locked_for("x") > 0)
    limiter.record_success("x")
    check("success clears lockout", limiter.locked_for("x") == 0)

    with tempfile.TemporaryDirectory() as tmp:
        audit = AuditLog(Path(tmp) / "audit.jsonl")
        audit.write("test.event", actor="someone", password="hunter2", note="kept")
        entries = audit.tail(10)
        check("audit entry written", len(entries) == 1)
        check("audit redacts secrets", entries[0]["password"] == "<redacted>")
        check("audit keeps normal fields", entries[0]["note"] == "kept")


def test_config() -> None:
    print("config")
    from core.config import Config
    from core.security import hash_secret

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.json"
        cfg = Config(path)
        # The three gates are per-server, so they are read through a server's
        # view. An unconfigured server must still answer, and must answer safe.
        unknown = cfg.for_guild(123456789012345678)
        check("wipe disabled by default", unknown.get("wipe.enabled") is False)
        check("dry run on by default", unknown.get("wipe.dry_run") is True)
        check("armed off by default", unknown.get("wipe.armed") is False)
        check("discord trigger off by default", cfg.get("wipe.allow_discord_trigger") is False)
        check("panel binds loopback by default", cfg.get("panel.host") == "127.0.0.1")

        cfg.set("wipe.password_hash", hash_secret("a very long password"))
        cfg.set("guild_id", 123)
        cfg.save()

        reloaded = Config(path)
        # Ids come back as strings now, deliberately: see test_id_precision.
        check("config round trips", reloaded.get("guild_id") == "123")
        public = reloaded.public_view()
        check("public view masks hashes", public["wipe"]["password_hash"] is True)

        check("owner list respected", reloaded.is_owner(5, None) is False)
        reloaded.set("owner_ids", [5])
        check("listed owner allowed", reloaded.is_owner(5, None) is True)
        reloaded.set("owner_ids", [])
        check("guild owner fallback", reloaded.is_owner(9, 9) is True)
        check("non-owner rejected", reloaded.is_owner(8, 9) is False)


def test_id_precision() -> None:
    print("discord id handling")
    from core.config import Config

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.json"
        cfg = Config(path)

        # A real 19-digit snowflake, well past JavaScript's safe integer range.
        snowflake = 1234567890123456789
        check("a float round trip really does corrupt it", int(float(snowflake)) != snowflake)

        # These are per-server ids, so they are written through a server view.
        # The coercion has to survive the extra guilds.<id>. path prefix.
        home = cfg.ensure_guild(246813579024681357, "Home")
        home.set("tickets.category_id", snowflake)
        home.set("tickets.staff_role_ids", [snowflake, 246813579024681357])
        cfg.save()

        reloaded = Config(path).for_guild(246813579024681357)
        check(
            "single id stored as a string",
            reloaded.get("tickets.category_id") == "1234567890123456789",
        )
        check(
            "id lists stored as strings",
            reloaded.get("tickets.staff_role_ids")
            == ["1234567890123456789", "246813579024681357"],
        )
        check(
            "no precision lost through the round trip",
            int(reloaded.get("tickets.category_id")) == snowflake,
        )

        # Ints written by an older version, or by hand, migrate on load.
        path.write_text(json.dumps({"guild_id": 246813579024681357}), encoding="utf-8")
        migrated = Config(path)
        check("legacy integer id migrated", migrated.get("guild_id") == "246813579024681357")

        # The /purge requester roles are IDs too, so the same rule holds.
        home2 = Config(path)
        home2.ensure_guild(246813579024681357).set(
            "wipe.request_role_ids", [1357924680135792463]
        )
        home2.save()
        again = Config(path).for_guild(246813579024681357)
        check(
            "requester role ids stored as strings",
            again.get("wipe.request_role_ids") == ["1357924680135792463"],
        )

        # Blank means unset, not the string "None".
        blank = Config(path).ensure_guild(246813579024681357)
        blank.set("log_channel_id", "")
        check("empty id becomes null", blank.get("log_channel_id") is None)


def test_storage() -> None:
    print("storage")
    from core.storage import Storage

    with tempfile.TemporaryDirectory() as tmp:
        store = Storage(Path(tmp) / "bot.db")
        first = store.next_ticket_number(1)
        check("first ticket is 1", first == 1)
        tid = store.create_ticket(guild_id=1, number=first, opener_id=42, subject="help")
        store.set_ticket_channel(tid, 999)
        check("open count tracks", store.open_ticket_count(1, 42) == 1)
        check("next number increments", store.next_ticket_number(1) == 2)
        check("lookup by channel", store.ticket_by_channel(999)["subject"] == "help")
        closed = store.close_ticket(channel_id=999, closed_by=7)
        check("close returns the row", closed is not None and closed["number"] == 1)
        check("closing is idempotent", store.close_ticket(channel_id=999, closed_by=7) is None)
        check("open count drops", store.open_ticket_count(1, 42) == 0)
        store.close()


def test_otp() -> None:
    print("one-time codes")
    from core.otp import OneTimeCodes

    codes = OneTimeCodes(ttl_seconds=60)
    code, _ = codes.issue("wipe")
    check("code is 8 digits", len(code) == 8 and code.isdigit())
    check("wrong purpose rejected", codes.redeem(code, "something-else") is False)
    code, _ = codes.issue("wipe")
    check("valid code redeems", codes.redeem(code, "wipe") is True)
    check("code cannot be reused", codes.redeem(code, "wipe") is False)
    check("unknown code rejected", codes.redeem("00000000", "wipe") is False)

    expired = OneTimeCodes(ttl_seconds=-1)
    stale, _ = expired.issue("wipe")
    check("expired code rejected", expired.redeem(stale, "wipe") is False)


def test_wipe_gates() -> None:
    print("wipe safety gates")
    import core.wipe as wipe_engine
    from core.config import Config

    with tempfile.TemporaryDirectory() as tmp:
        root = Config(Path(tmp) / "config.json")
        # The engine is always handed one server's view, never the shared
        # config. Testing it the other way round would not exercise what runs.
        cfg = root.ensure_guild(111, "Primary")
        other = root.ensure_guild(222, "Test server")

        async def run(dry: bool):
            return await wipe_engine.execute(
                guild=None, cfg=cfg, audit=_NullAudit(), dry_run=dry,
                actor="test", data_dir=Path(tmp),
            )

        refused = False
        try:
            asyncio.run(run(False))
        except wipe_engine.WipeRefused:
            refused = True
        check("refuses when disabled", refused)

        cfg.set("wipe.enabled", True)
        refused = False
        try:
            asyncio.run(run(False))
        except wipe_engine.WipeRefused:
            refused = True
        check("refuses when not armed", refused)

        cfg.set("wipe.armed", True)
        refused = False
        try:
            asyncio.run(run(False))
        except wipe_engine.WipeRefused:
            refused = True
        check("refuses while dry_run is forced", refused)

        # The point of per-server gates: everything just switched on for one
        # server must leave the other exactly as safe as it was.
        check("arming one server does not arm another", other.get("wipe.armed") is False)
        check("enabling one server does not enable another", other.get("wipe.enabled") is False)
        check("the other server is still in dry run", other.get("wipe.dry_run") is True)

        # ...and the engine refuses for that server, with the same config
        # object open and the first server fully armed.
        async def run_other(dry: bool):
            return await wipe_engine.execute(
                guild=None, cfg=other, audit=_NullAudit(), dry_run=dry,
                actor="test", data_dir=Path(tmp),
            )

        refused = False
        try:
            asyncio.run(run_other(False))
        except wipe_engine.WipeRefused:
            refused = True
        check("refuses the unarmed server while the other is armed", refused)

        cfg.set("wipe.mode", "nonsense")
        refused = False
        try:
            asyncio.run(run(True))
        except wipe_engine.WipeRefused:
            refused = True
        check("refuses an unknown mode", refused)

        # Shared settings are shared: mode is not per server.
        check("wipe mode is shared between servers", other.get("wipe.mode") == "nonsense")


class _NullAudit:
    def write(self, *args, **kwargs) -> None:
        pass

    def tail(self, limit: int = 0):
        return []


def test_purge_requests() -> None:
    print("purge requests")
    from core.requests import APPROVED, DENIED, EXECUTED, EXPIRED, PurgeRequestStore

    store = PurgeRequestStore(ttl_seconds=900.0)
    check("nothing pending at rest", store.pending() is None)

    req, err = store.open(
        requester_id=11, requester_name="mod#1", reason="raid", guild_id=22
    )
    check("a request opens", req is not None and err is None)
    check("it shows as pending", store.pending() is not None)
    check("it is live", req is not None and req.is_live())

    # One slot, not a queue: two approvals must never race the same channels.
    second, err2 = store.open(
        requester_id=33, requester_name="mod#2", reason="", guild_id=22
    )
    check("a second request is refused", second is None and err2 is not None)

    # Same rule as the config: ids leave as strings, never as JS-lossy numbers.
    payload = req.to_dict() if req else {}
    check(
        "ids serialise as strings",
        isinstance(payload.get("requester_id"), str)
        and isinstance(payload.get("guild_id"), str),
    )

    approved = store.approve(by="panel")
    check("approval works", approved is not None and approved.status == APPROVED)
    check("an approved request stops being pending", store.pending() is None)
    check("but it is still the current one", store.current() is not None)
    check("it cannot be approved twice", store.approve(by="panel") is None)

    store.finish()
    check("finishing clears the slot", store.current() is None)
    last = store.last()
    check("the outcome is kept", last is not None and last.status == EXECUTED)

    store.open(requester_id=44, requester_name="mod#3", reason="", guild_id=22)
    denied = store.deny(by="panel")
    check("denial works", denied is not None and denied.status == DENIED)
    check("denial clears the slot", store.pending() is None)
    check("there is nothing to deny twice", store.deny(by="panel") is None)

    # A request past its TTL must be unusable, not merely stale.
    quick = PurgeRequestStore(ttl_seconds=0.0)
    quick.open(requester_id=55, requester_name="mod#4", reason="", guild_id=22)
    check("an expired request is not pending", quick.pending() is None)
    check("an expired request cannot be approved", quick.approve(by="panel") is None)
    gone = quick.last()
    check("expiry is recorded", gone is not None and gone.status == EXPIRED)


def test_code_purposes_are_separate() -> None:
    """A code minted for the panel's step 3 must not fire /wipe execute.

    Both paths draw from one OneTimeCodes pool, so the purposes are what keep
    them apart. If this ever regresses, a code shown on screen in the panel
    would become a Discord-usable wipe trigger.
    """
    print("one-time code purposes")
    from core.otp import OneTimeCodes
    from panel.server import CONFIRM_PURPOSE

    codes = OneTimeCodes()

    panel_code, _ = codes.issue(CONFIRM_PURPOSE)
    check("a panel code cannot fire the Discord command",
          not codes.redeem(panel_code, "wipe"))
    check("and the failed attempt did not consume it",
          codes.redeem(panel_code, CONFIRM_PURPOSE))

    discord_code, _ = codes.issue("wipe")
    check("a Discord code cannot satisfy panel step 3",
          not codes.redeem(discord_code, CONFIRM_PURPOSE))
    check("and that one survived too", codes.redeem(discord_code, "wipe"))

    check("the two purposes are not the same string", CONFIRM_PURPOSE != "wipe")


def test_purge_vote() -> None:
    """The quorum arithmetic, which is where a silent mistake would live."""
    print("purge votes")
    from core.vote import ACCEPT, DENY, EXPIRED, FAILED, PASSED, PurgeVoteStore

    def fresh(n_voters: int, *, percent: int = 50, minutes: float = 10):
        store = PurgeVoteStore()
        vote, _ = store.open(
            requester_id=1, requester_name="mod#1", reason="raid",
            guild_id=99, minutes=minutes, threshold_percent=percent,
        )
        for i in range(n_voters):
            vote.add_voter(100 + i, f"voter{i}")
        return store, vote

    # "More than half" at the boundary, which is the whole point.
    for voters, expected in ((1, 1), (2, 2), (3, 2), (4, 3), (5, 3), (10, 6)):
        _, vote = fresh(voters)
        check(f"{voters} voters need {expected} accepts", vote.needed == expected)

    # The requester is never on the roll, even if they hold a voting role.
    _, vote = fresh(3)
    vote.add_voter(1, "mod#1")
    check("the requester cannot vote on their own request", len(vote.ballots) == 3)

    # Passing: 3 of 4.
    _, vote = fresh(4)
    for i in range(3):
        vote.cast(100 + i, ACCEPT)
    check("3 of 4 passes", vote.status == PASSED)

    # Failing early: once 2 of 4 deny, 3 accepts is unreachable.
    _, vote = fresh(4)
    vote.cast(100, DENY)
    check("one deny does not settle it", vote.status != FAILED)
    vote.cast(101, DENY)
    check("two denies of four fails immediately", vote.status == FAILED)
    check("a settled vote takes no more votes", vote.cast(102, ACCEPT)[0] is False)

    # Exactly half is not enough.
    _, vote = fresh(4)
    vote.cast(100, ACCEPT)
    vote.cast(101, ACCEPT)
    vote.cast(102, DENY)
    vote.cast(103, DENY)
    check("a 2-2 tie does not pass", vote.status == FAILED)

    # Unreachable voters leave the denominator.
    _, vote = fresh(4)
    vote.mark_unreachable(103)
    check("unreachable drops the roll to 3", len(vote.eligible) == 3)
    check("and the bar to 2", vote.needed == 2)
    vote.cast(100, ACCEPT)
    vote.cast(101, ACCEPT)
    check("2 of 3 reachable passes", vote.status == PASSED)

    # Nobody reachable must fail, never pass by default.
    _, vote = fresh(2)
    vote.mark_unreachable(100)
    vote.mark_unreachable(101)
    check("a vote with nobody to ask fails", vote.resolve() == FAILED)

    # Changing your mind is allowed until it settles.
    _, vote = fresh(5)
    vote.cast(100, ACCEPT)
    vote.cast(100, DENY)
    check("a changed vote is not double counted", vote.accepts == 0 and vote.denies == 1)

    # The deadline forces a decision on what came in.
    _, vote = fresh(4, minutes=0)
    vote.cast(100, ACCEPT)
    check("too few accepts at the deadline expires", vote.expire() == EXPIRED)
    _, vote = fresh(4, minutes=0)
    for i in range(3):
        vote.cast(100 + i, ACCEPT)
    check("enough accepts still passes at the deadline", vote.status == PASSED)

    # A stricter threshold.
    _, vote = fresh(4, percent=75)
    check("75% of four needs all four", vote.needed == 4)

    # Serialisation keeps ids as strings, like everything else here.
    _, vote = fresh(2)
    payload = vote.to_dict()
    check("vote ids serialise as strings",
          isinstance(payload["requester_id"], str)
          and isinstance(payload["ballots"][0]["voter_id"], str))

    # One vote at a time.
    store, _ = fresh(3)
    second, err = store.open(requester_id=2, requester_name="mod#2", reason="",
                             guild_id=99, minutes=10, threshold_percent=50)
    check("a second vote is refused while one runs", second is None and err is not None)


def test_purge_approval_gates() -> None:
    """The approve handler is where a mistake would be expensive.

    Checks the order of its gates, and in particular that a wrong password
    produces a byte-identical refusal whether or not a request is waiting.
    An earlier version of the execute handler resolved the guild before
    checking the password, which leaked setup state to an unauthorised
    caller; this is the regression test for that class of bug.
    """
    print("purge approval gates")
    from core.config import Config
    from core.otp import OneTimeCodes
    from core.requests import DENIED, PurgeRequestStore
    from core.security import hash_secret
    from core.storage import Storage
    from core.vote import PurgeVoteStore
    from panel.server import Panel

    class _FakeGuild:
        def __init__(self, gid: int, name: str) -> None:
            self.id = gid
            self.name = name
            self.text_channels: list = []
            self.member_count = 0

    class _StubRequest:
        """Only _body() touches the request, and only via .json()."""

        def __init__(self, payload: dict, query: dict | None = None) -> None:
            self._payload = payload
            self.query = query or {}

        async def json(self) -> dict:
            return self._payload

    guild = _FakeGuild(246813579024681357, "Goobers")
    testing = _FakeGuild(111222333444555666, "Goobers Test")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        class _FakeBot:
            def __init__(self) -> None:
                self.cfg = Config(root / "config.json")
                self.store = Storage(root / "bot.db")
                self.audit = _NullAudit()
                self.wipe_codes = OneTimeCodes()
                self.purge_requests = PurgeRequestStore()
                self.purge_votes = PurgeVoteStore()
                self.data_dir = root
                self.guilds = [guild, testing]
                self.user = None
                self.latency = 0.0

            def get_guild(self, gid: int):
                return {guild.id: guild, testing.id: testing}.get(int(gid))

        fake = _FakeBot()
        fake.cfg.set("guild_id", guild.id)
        fake.cfg.set("wipe.password_hash", hash_secret("correct-horse-battery"))
        fake.cfg.set("wipe.confirm_phrase", "WIPE GOOBERS")
        # Per-server, so it is set through that server's own view. Setting it
        # on the shared config would write a key nothing reads.
        gcfg = fake.cfg.ensure_guild(guild.id, "Goobers")
        tcfg = fake.cfg.ensure_guild(testing.id, "Goobers Test")
        gcfg.set("wipe.enabled", False)
        panel = Panel(fake)

        good = {
            "wipe_password": "correct-horse-battery",
            "confirm_phrase": "WIPE GOOBERS",
            "guild_name": "Goobers",
        }
        bad = dict(good, wipe_password="not-the-password")

        async def approve(body: dict):
            res = await panel.purge_approve(_StubRequest(body))
            return res.status, json.loads(res.body)

        async def run() -> None:
            status_empty, body_empty = await approve(bad)
            check("wrong password refused with nothing waiting", status_empty == 403)

            status_none, _ = await approve(good)
            check("right password but nothing to approve", status_none == 409)

            fake.purge_requests.open(
                requester_id=1, requester_name="mod#1", reason="", guild_id=guild.id
            )
            status_pending, body_pending = await approve(bad)
            check("wrong password refused with a request waiting", status_pending == 403)
            check(
                "a wrong password says the same thing either way",
                body_empty == body_pending,
            )
            check(
                "a refused approval leaves the request pending",
                fake.purge_requests.pending() is not None,
            )

            status_phrase, _ = await approve(dict(good, confirm_phrase="wrong"))
            check("wrong confirm phrase refused", status_phrase == 400)

            status_name, _ = await approve(dict(good, guild_name="Not Goobers"))
            check("wrong server name refused", status_name == 400)

            # Everything correct, but the feature is off. Reaching this gate
            # proves every earlier one passed, without running a wipe.
            status_off, body_off = await approve(good)
            check("refused while wipe.enabled is false", status_off == 409)
            check("and it says why", "enabled" in str(body_off.get("error", "")))
            check("nothing got armed", not gcfg.get("wipe.armed"))
            check(
                "the request survived every refusal",
                fake.purge_requests.pending() is not None,
            )

            # The approval must follow the server the request came from, not
            # whatever the panel has selected. Here the panel is pointed at
            # the test server and the live request belongs to Goobers: typing
            # the selected server's name must not approve the other one.
            fake.purge_requests.finish()
            fake.purge_requests.open(
                requester_id=2, requester_name="mod#2", reason="", guild_id=testing.id
            )
            tcfg.set("wipe.enabled", True)
            tcfg.set("wipe.dry_run", False)
            status_cross, body_cross = await approve(
                dict(good, guild_name="Goobers", guild_id=str(guild.id))
            )
            check(
                "an approval aimed at the wrong server is refused",
                status_cross == 400,
            )
            check(
                "and it names the server the request actually came from",
                "Goobers Test" in str(body_cross.get("error", "")),
            )
            check(
                "the cross-server attempt armed nothing",
                not tcfg.get("wipe.armed") and not gcfg.get("wipe.armed"),
            )
            check(
                "and left the request pending",
                fake.purge_requests.pending() is not None,
            )
            tcfg.set("wipe.enabled", False)
            tcfg.set("wipe.dry_run", True)
            fake.purge_requests.finish()
            fake.purge_requests.open(
                requester_id=1, requester_name="mod#1", reason="", guild_id=guild.id
            )

            denied = await panel.purge_deny(_StubRequest({}))
            check("deny succeeds", denied.status == 200)
            last = fake.purge_requests.last()
            check(
                "the request is recorded as denied",
                last is not None and last.status == DENIED,
            )

            again = await panel.purge_deny(_StubRequest({}))
            check("there is nothing left to deny", again.status == 409)

        asyncio.run(run())
        fake.store.close()


def test_cogs_and_panel() -> None:
    print("cogs and panel")

    async def run() -> None:
        import bot as bot_module

        # The real Bot, but pointed at a scratch folder: constructing it opens
        # the database and may write the config, and a test has no business
        # doing either to the live ones.
        scratch = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        real_paths = (bot_module.DATA_DIR, bot_module.CONFIG_PATH)
        bot_module.DATA_DIR = Path(scratch.name) / "data"
        bot_module.CONFIG_PATH = Path(scratch.name) / "config.json"
        instance = bot_module.Bot()
        try:
            check("the test bot is not using the live database",
                  Path(scratch.name) in Path(instance.data_dir).parents)
            # Loaded the way the bot itself finds them, so a new cog cannot be
            # added to the folder and forgotten here.
            names = sorted(
                p.stem for p in bot_module.COGS_DIR.glob("*.py") if not p.stem.startswith("_")
            )
            check("the cog folder holds the ten cogs",
                  names == ["applications", "backup", "general", "layout", "security",
                            "serverlog", "staff", "stats", "tickets", "wipe"])
            for name in names:
                await instance.load_extension(f"cogs.{name}")
            check("all cogs load", len(instance.cogs) == 10)

            commands = {c.name for c in instance.tree.get_commands()}
            check("ping registered", "ping" in commands)
            check("ticket group registered", "ticket" in commands)
            check("wipe group registered", "wipe" in commands)
            check("purge command registered", "purge" in commands)
            check("apply command registered", "apply" in commands)
            check("application group registered", "application" in commands)

            def subcommands(group_name):
                group = instance.tree.get_command(group_name)
                return {c.name for c in getattr(group, "commands", [])}

            check("ticket has its subcommands",
                  {"panel", "open", "close", "claim", "add", "remove"} <= subcommands("ticket"))
            check("application has its subcommands", {"panel", "status"} <= subcommands("application"))
            check("staff group registered", "staff" in commands)
            check("staff has its subcommands",
                  subcommands("staff") == {"stats", "roster", "history", "strike", "promote",
                                           "demote", "note", "lift"})
            check("nothing runs in the background until the bot is connected",
                  not instance.get_cog("Staff").report_loop.is_running()
                  and not instance.get_cog("Backup").backup_loop.is_running())

            # Every button the bot posts has to survive a restart, which means
            # a fixed custom_id and no timeout. A view that forgot either
            # would work until the next reboot and then silently stop.
            from cogs import applications as applications_cog
            from cogs import tickets as tickets_cog
            tickets_loaded = instance.get_cog("Tickets")
            applications_loaded = instance.get_cog("Applications")
            persistent = [
                tickets_cog.TicketOpenView(tickets_loaded),
                tickets_cog.TicketControlView(tickets_loaded),
                tickets_cog.ArchivedTicketView(tickets_loaded),
                applications_cog.ReviewView(applications_loaded),
            ]
            check("posted buttons never time out", all(v.timeout is None for v in persistent))
            check("and all carry a fixed id",
                  all(getattr(item, "custom_id", None) for v in persistent for item in v.children))
            ids = [item.custom_id for v in persistent for item in v.children]
            check("with no two buttons sharing one", len(ids) == len(set(ids)))
            check("ticket and application ids cannot collide",
                  all(i.startswith(("ticket:", "app:")) for i in ids))

            app = instance.panel.build_app()
            routes = {
                getattr(r.resource, "canonical", "")
                for r in app.router.routes()
            }
            check("login route exists", "/api/login" in routes)
            check("execute route exists", "/api/wipe/execute" in routes)
            check("purge approve route exists", "/api/purge/approve" in routes)
            check("confirm-code route exists", "/api/wipe/confirm-code" in routes)
            check("purge deny route exists", "/api/purge/deny" in routes)
            for route in (
                "/api/tickets", "/api/tickets/types", "/api/tickets/panel",
                "/api/tickets/transcript", "/api/tickets/close",
                "/api/applications", "/api/applications/forms",
                "/api/applications/decide", "/api/applications/panel",
            ):
                check(f"{route} route exists", route in routes)

            # No command may ever accept a password over Discord. This walks
            # the whole tree, not just the wipe group, so a new top-level
            # command like /purge cannot quietly reintroduce one.
            def walk(cmds):
                for command in cmds:
                    subs = getattr(command, "commands", None)
                    if subs:
                        yield from walk(subs)
                    else:
                        for param in getattr(command, "parameters", []):
                            yield param.name

            every_param = set(walk(instance.tree.get_commands()))
            check("no password parameter on any Discord command",
                  not any("password" in n for n in every_param))
            check("/purge takes a reason and nothing else",
                  "reason" in every_param)
        finally:
            await instance.close()
            bot_module.DATA_DIR, bot_module.CONFIG_PATH = real_paths
            scratch.cleanup()

    asyncio.run(run())


def test_panel_refuses_remote_bind() -> None:
    print("panel bind guard")
    import os

    from panel.server import Panel

    class _FakeBot:
        from core.config import Config as _Config

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory()
            root = Path(self._tmp.name)
            from core.config import Config
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.vote import PurgeVoteStore
            from core.storage import Storage
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guilds = []
            self.user = None
            self.latency = 0.0

    fake = _FakeBot()
    fake.cfg.set("panel.host", "0.0.0.0")
    os.environ.pop("PANEL_ALLOW_REMOTE", None)
    panel = Panel(fake)

    refused = False
    try:
        asyncio.run(panel.start())
    except RuntimeError:
        refused = True
    except Exception:
        pass
    check("refuses to bind to 0.0.0.0", refused)
    fake.store.close()


def test_multi_server() -> None:
    """One bot, several servers: the settings must not bleed between them."""
    print("multi-server settings")
    from core.config import GUILD_DEFAULTS, Config

    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "config.json"

        # A config written before multi-server support: per-server settings
        # sat at the top level. They must move under the server they belonged
        # to, not be lost and not stay where nothing reads them.
        path.write_text(
            json.dumps(
                {
                    "guild_id": "246813579024681357",
                    "log_channel_id": "1357924680135792462",
                    "wipe": {
                        "enabled": True,
                        "armed": True,
                        "dry_run": False,
                        "confirm_phrase": "WIPE GOOBERS",
                        "vote_role_ids": ["1357924680135792464"],
                    },
                    "tickets": {"category_id": "1234567890123456789"},
                }
            ),
            encoding="utf-8",
        )

        cfg = Config(path)
        home = cfg.for_guild("246813579024681357")
        check("migrated log channel", home.get("log_channel_id") == "1357924680135792462")
        check("migrated the wipe gates", home.get("wipe.enabled") is True)
        check("migrated armed state", home.get("wipe.armed") is True)
        check("migrated dry run state", home.get("wipe.dry_run") is False)
        check("migrated vote roles", home.get("wipe.vote_role_ids") == ["1357924680135792464"])
        check("migrated ticket category", home.get("tickets.category_id") == "1234567890123456789")
        check("shared settings stayed shared", cfg.get("wipe.confirm_phrase") == "WIPE GOOBERS")
        check(
            "per-server keys left the top level",
            "log_channel_id" not in cfg.data and "enabled" not in cfg.data["wipe"],
        )

        # Migration runs once and is not destructive on a second load.
        cfg.save()
        again = Config(path).for_guild("246813579024681357")
        check("migration survives a save and reload", again.get("wipe.enabled") is True)

        # A second server is inert until configured, however open the first is.
        fresh = cfg.ensure_guild("111222333444555666", "Test server")
        check("a new server starts disabled", fresh.get("wipe.enabled") is False)
        check("a new server starts unarmed", fresh.get("wipe.armed") is False)
        check("a new server starts in dry run", fresh.get("wipe.dry_run") is True)
        check("a new server has no voting roles", fresh.get("wipe.vote_role_ids") == [])
        check("a new server has no log channel", fresh.get("log_channel_id") is None)
        check("a new server does not inherit a ticket category", fresh.get("tickets.category_id") is None)

        # Writes stay on their own side.
        fresh.set("wipe.enabled", True)
        fresh.set("log_channel_id", "999888777666555444")
        check("writing one server leaves the other alone",
              home.get("log_channel_id") == "1357924680135792462")
        check("and does not change its gates", home.get("wipe.enabled") is True)
        home.set("wipe.armed", False)
        check("disarming one does not touch the other", fresh.get("wipe.armed") is False)

        # The primary is listed first so the panel opens on it.
        cfg.save()
        ids = Config(path).guild_ids()
        check("both servers are listed", len(ids) == 2)
        check("the primary server comes first", ids[0] == "246813579024681357")

        # Every GUILD_DEFAULTS key is reachable through a server view, so a
        # setting added there can never be silently unreadable.
        def leaves(node, prefix=""):
            for key, value in node.items():
                path_ = f"{prefix}{key}"
                if isinstance(value, dict):
                    yield from leaves(value, f"{path_}.")
                else:
                    yield path_

        from core.config import GUILD_SCOPED_PATHS

        missing = [p for p in leaves(GUILD_DEFAULTS) if p not in GUILD_SCOPED_PATHS]
        check(f"every per-server default is scoped (missing: {missing})", not missing)

        # Removing a server takes its settings and moves the primary on.
        cfg.forget_guild("246813579024681357")
        check("forgetting a server drops its entry", len(cfg.guild_ids()) == 1)
        check("and moves the primary", cfg.get("guild_id") == "111222333444555666")


def test_panel_server_routing() -> None:
    """The panel endpoints must act on the server the call names.

    Covers the HTTP layer rather than the config layer: a request carrying
    guild_id (POST) or ?guild= (GET) has to reach that server's settings and
    no other. Getting this wrong is how you arm the wrong server.
    """
    print("panel server routing")
    from core.config import Config
    from core.otp import OneTimeCodes
    from core.requests import PurgeRequestStore
    from core.security import hash_secret
    from core.storage import Storage
    from core.vote import PurgeVoteStore
    from panel.server import Panel

    class _FakeGuild:
        def __init__(self, gid: int, name: str) -> None:
            self.id = gid
            self.name = name
            self.text_channels: list = []
            self.member_count = 7

    class _Req:
        def __init__(self, payload: dict | None = None, query: dict | None = None) -> None:
            self._payload = payload or {}
            self.query = query or {}
            # A real request always carries a session, because the guard
            # refuses every /api/ path without one before a handler sees it.
            self.headers: dict[str, str] = {"Authorization": "Bearer test-session"}
            self.path = "/api/status"

        async def json(self) -> dict:
            return self._payload

    live = _FakeGuild(246813579024681357, "Goobers")
    test = _FakeGuild(111222333444555666, "Goobers Test")

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)

        class _FakeBot:
            def __init__(self) -> None:
                self.cfg = Config(root / "config.json")
                self.store = Storage(root / "bot.db")
                self.audit = _NullAudit()
                self.wipe_codes = OneTimeCodes()
                self.purge_requests = PurgeRequestStore()
                self.purge_votes = PurgeVoteStore()
                self.data_dir = root
                self.guilds = [live, test]
                self.user = "Bot#0001"
                self.latency = 0.05

            def get_guild(self, gid: int):
                return {live.id: live, test.id: test}.get(int(gid))

        fake = _FakeBot()
        fake.cfg.set("guild_id", live.id)
        fake.cfg.set("panel.password_hash", hash_secret("panel-password-long"))
        fake.cfg.set("wipe.confirm_phrase", "WIPE IT")
        lcfg = fake.cfg.ensure_guild(live.id, "Goobers")
        tcfg = fake.cfg.ensure_guild(test.id, "Goobers Test")
        panel = Panel(fake)
        panel._sessions["test-session"] = {
            "expires": time.time() + 3600,
            "discord_id": None,
            "discord_name": None,
        }

        async def run() -> None:
            # Both servers show up for the switcher, primary first.
            res = await panel.status(_Req())
            body = json.loads(res.body)
            ids = [row["id"] for row in body["servers"]]
            check("the switcher lists both servers", len(ids) == 2)
            check("the primary server is listed first", ids[0] == str(live.id))
            check("server ids go out as strings", all(isinstance(i, str) for i in ids))

            # ?guild= selects whose gates come back.
            tcfg.set("wipe.enabled", True)
            res = await panel.status(_Req(query={"guild": str(test.id)}))
            check("status follows ?guild=", json.loads(res.body)["gates"]["enabled"] is True)
            res = await panel.status(_Req(query={"guild": str(live.id)}))
            check("and the other server is unaffected",
                  json.loads(res.body)["gates"]["enabled"] is False)

            # A per-server write lands on the named server only.
            res = await panel.patch_config(
                _Req({"guild_id": str(test.id),
                      "updates": {"wipe.vote_role_ids": ["42"], "log_channel_id": "77"}})
            )
            check("a per-server patch is accepted", res.status == 200)
            check("it wrote to the named server", tcfg.get("wipe.vote_role_ids") == ["42"])
            check("not to the other one", lcfg.get("wipe.vote_role_ids") == [])
            check("and the response reflects the named server",
                  json.loads(res.body)["guild_config"]["log_channel_id"] == "77")

            # A shared write is visible from both.
            await panel.patch_config(
                _Req({"guild_id": str(test.id), "updates": {"wipe.vote_minutes": 3}})
            )
            check("a shared setting is shared", lcfg.get("wipe.vote_minutes") == 3)

            # Arming names its target and leaves the other alone.
            tcfg.set("wipe.dry_run", False)
            res = await panel.wipe_arm(
                _Req({"panel_password": "panel-password-long", "guild_id": str(test.id)})
            )
            check("arming the named server succeeds", res.status == 200)
            check("that server is armed", tcfg.get("wipe.armed") is True)
            check("the other server is still unarmed", lcfg.get("wipe.armed") is False)

            # A code minted for one server must not execute against another.
            res = await panel.wipe_confirm_code(_Req({"guild_id": str(test.id)}))
            code = json.loads(res.body)["code"]
            lcfg.set("wipe.enabled", True)
            lcfg.set("wipe.dry_run", False)
            lcfg.set("wipe.armed", True)
            res = await panel.wipe_execute(
                _Req(
                    {
                        "guild_id": str(live.id),
                        "wipe_password": "no",
                        "confirm_phrase": "WIPE IT",
                        "guild_name": "Goobers",
                        "code": code,
                    }
                )
            )
            # No wipe password is set at all here, so this stops at the
            # password gate -- which is itself the right order.
            check("execute without the wipe password is refused", res.status == 403)

            fake.cfg.set("wipe.password_hash", hash_secret("wipe-password-long"))
            res = await panel.wipe_execute(
                _Req(
                    {
                        "guild_id": str(live.id),
                        "wipe_password": "wipe-password-long",
                        "confirm_phrase": "WIPE IT",
                        "guild_name": "Goobers",
                        "code": code,
                    }
                )
            )
            check(
                "a code minted for one server is refused for another",
                res.status == 400,
            )
            check("nothing started", not panel._job_running())

            # Typing the wrong server's name is refused even when armed.
            res = await panel.wipe_execute(
                _Req(
                    {
                        "guild_id": str(live.id),
                        "wipe_password": "wipe-password-long",
                        "confirm_phrase": "WIPE IT",
                        "guild_name": "Goobers Test",
                        "code": code,
                    }
                )
            )
            check("the typed name must match the targeted server", res.status == 400)

            # Disarm with no server named clears every one, since leaving
            # something armed is the worse failure.
            res = await panel.wipe_disarm(_Req({}))
            check("a disarm with no target clears all servers",
                  not lcfg.get("wipe.armed") and not tcfg.get("wipe.armed"))

        asyncio.run(run())
        fake.store.close()


def test_panel_exposure_hardening() -> None:
    """What has to hold before this panel is reachable from anywhere but here.

    Every check here is cheap locally and load-bearing once the panel is
    exposed, which is exactly the kind of thing that rots silently.
    """
    print("exposure hardening")
    import inspect
    import socket

    from aiohttp import ClientSession

    from core.security import hash_secret
    from panel.server import MAX_PASSWORD_LENGTH, Panel

    class _FakeBot:
        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory()
            root = Path(self._tmp.name)
            from core.config import Config
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.storage import Storage
            from core.vote import PurgeVoteStore
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guilds = []
            self.user = None
            self.latency = 0.0

    fake = _FakeBot()
    panel = Panel(fake)

    # -- the password hash must not run on the event loop --
    # It is tens of megabytes of scrypt. Inline, a few concurrent logins
    # stall the Discord gateway's heartbeats and the bot drops offline.
    check(
        "panel password check is awaitable",
        inspect.iscoroutinefunction(panel._check_panel_password),
    )
    check(
        "wipe password check is awaitable",
        inspect.iscoroutinefunction(panel._check_wipe_password),
    )

    # -- host allowlist --
    check("loopback allowed by default", "127.0.0.1" in panel._allowed_hosts())
    check("a stranger host is not", "evil.example.com" not in panel._allowed_hosts())

    fake.cfg.set("panel.extra_hosts", ["Msi.Tail1234.ts.net"])
    check("extra_hosts honoured, case folded", "msi.tail1234.ts.net" in panel._allowed_hosts())
    fake.cfg.set("panel.extra_hosts", "bare-string.ts.net")
    check("extra_hosts accepts a bare string", "bare-string.ts.net" in panel._allowed_hosts())
    fake.cfg.set("panel.extra_hosts", [])
    check("cleared extra_hosts drops the name", "bare-string.ts.net" not in panel._allowed_hosts())

    # -- live server --
    fake.cfg.set("panel.host", "127.0.0.1")
    # Ask the OS for a free port rather than guessing. The real bot is very
    # likely sitting on the default one while this suite runs, and start()
    # reads the port with `or 8787`, so a literal 0 would land right on it.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        free_port = probe.getsockname()[1]
    fake.cfg.set("panel.port", free_port)
    fake.cfg.set("panel.password_hash", hash_secret("a-long-enough-test-password"))

    async def run() -> None:
        await panel.start()
        port = panel._runner.addresses[0][1]
        base = f"http://127.0.0.1:{port}"
        try:
            async with ClientSession() as http:
                async with http.get(f"{base}/") as r:
                    check("nosniff set", r.headers.get("X-Content-Type-Options") == "nosniff")
                    check("framing refused", r.headers.get("X-Frame-Options") == "DENY")
                    check("referrer withheld", r.headers.get("Referrer-Policy") == "no-referrer")
                    check(
                        "csp forbids framing",
                        "frame-ancestors 'none'" in (r.headers.get("Content-Security-Policy") or ""),
                    )

                # DNS rebinding: a name we never allowed, pointed at us
                async with http.get(f"{base}/", headers={"Host": "evil.example.com"}) as r:
                    check("unknown Host rejected", r.status == 421)

                fake.cfg.set("panel.extra_hosts", ["evil.example.com"])
                async with http.get(f"{base}/", headers={"Host": "evil.example.com"}) as r:
                    check("extra_hosts applies without a restart", r.status == 200)
                fake.cfg.set("panel.extra_hosts", [])

                # An oversized body must be refused before it reaches scrypt,
                # and must look exactly like any other wrong password.
                async with http.post(
                    f"{base}/api/login", json={"password": "x" * (MAX_PASSWORD_LENGTH + 1)}
                ) as r:
                    check("oversized password refused", r.status == 401)
                    check("api responses are no-store", r.headers.get("Cache-Control") == "no-store")

                async with http.post(f"{base}/api/login", json={"password": "wrong"}) as r:
                    check("wrong password refused", r.status == 401)

                async with http.post(
                    f"{base}/api/login", json={"password": "a-long-enough-test-password"}
                ) as r:
                    check("right password accepted", r.status == 200)
                    check("a session token comes back", bool((await r.json()).get("token")))
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        # Always, or the temp dir cannot be removed and the failure is
        # buried under a PermissionError at interpreter exit.
        fake.store.close()


def test_discord_gate() -> None:
    """The Discord sign-in gate, and the guards that stop it locking you out."""
    print("discord sign-in gate")
    import socket

    from aiohttp import ClientSession

    from core.oauth import FlightStore, authorize_url
    from core.security import hash_secret
    from panel.server import Panel

    # -- the token store the OAuth flow leans on --
    store = FlightStore(ttl_seconds=60.0)
    token = store.issue(id="123", name="someone")
    check("issued tokens are long", len(token) >= 32)
    check("peek does not spend", store.peek(token) is not None and store.peek(token) is not None)
    check("peek returns the payload", (store.peek(token) or {}).get("id") == "123")
    store.spend(token)
    check("spend consumes", store.peek(token) is None)

    once = store.issue(id="9")
    check("redeem works once", store.redeem(once) is not None)
    check("redeem does not work twice", store.redeem(once) is None)
    check("an unknown token is refused", store.redeem("not-a-real-token") is None)

    stale = FlightStore(ttl_seconds=-1.0).issue(id="1")
    check("an expired token is refused", FlightStore(ttl_seconds=-1.0).peek(stale) is None)

    url = authorize_url("appid", "https://example.test/auth/callback", "st8")
    check("authorize url carries the state", "state=st8" in url)
    check("authorize url asks only for identify", "scope=identify" in url)
    check("authorize url has no secret in it", "secret" not in url.lower())

    # -- live panel with the gate on --
    class _FakeBot:
        application_id = 111222333444555666

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory()
            root = Path(self._tmp.name)
            from core.config import Config
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.storage import Storage
            from core.vote import PurgeVoteStore
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guilds = []
            self.user = None
            self.latency = 0.0

    fake = _FakeBot()
    panel = Panel(fake)
    PASSWORD = "a-long-enough-test-password"
    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", True)
    fake.cfg.set("panel.discord_user_ids", ["1357924680135792461"])
    fake.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    port = fake.cfg.get("panel.port")
    base = f"http://127.0.0.1:{port}"

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                async with http.get(f"{base}/api/auth-info") as r:
                    info = await r.json()
                    check("auth-info is reachable logged out", r.status == 200)
                    check("auth-info reports the gate", info.get("require_discord") is True)
                    check("auth-info names nobody", "users" not in info and "1357924680135792461" not in str(info))

                # The whole point: the right password is not enough.
                async with http.post(f"{base}/api/login", json={"password": PASSWORD}) as r:
                    check("right password alone is refused", r.status == 401)
                    check("and says why", (await r.json()).get("need_discord") is True)

                # A grant for an account that IS allowed.
                grant = panel._oauth_grants.issue(id="1357924680135792461", name="owner")

                async with http.post(
                    f"{base}/api/login", json={"password": "wrong", "auth": grant}
                ) as r:
                    check("wrong password still refused with a grant", r.status == 401)

                # ...and the grant survived that, so a typo does not cost a round trip.
                async with http.post(
                    f"{base}/api/login", json={"password": PASSWORD, "auth": grant}
                ) as r:
                    check("grant survives a wrong password", r.status == 200)
                    token = (await r.json()).get("token")
                    check("a session token comes back", bool(token))

                # ...but it is spent now.
                async with http.post(
                    f"{base}/api/login", json={"password": PASSWORD, "auth": grant}
                ) as r:
                    check("the grant is single use", r.status == 401)

                auth = {"Authorization": f"Bearer {token}"}
                async with http.get(f"{base}/api/users") as r:
                    check("the user list needs a session", r.status == 401)

                async with http.get(f"{base}/api/users", headers=auth) as r:
                    data = await r.json()
                    check("the list loads", r.status == 200)
                    check("it knows who you are", data.get("you") == "1357924680135792461")
                    check("ids come back as strings", all(isinstance(u["id"], str) for u in data["users"]))

                async with http.post(
                    f"{base}/api/users", headers=auth, json={"discord_user_id": "12345"}
                ) as r:
                    check("a too-short id is refused", r.status == 400)

                async with http.post(
                    f"{base}/api/users", headers=auth,
                    json={"discord_user_id": "987654321098765432"},
                ) as r:
                    check("a real-looking id is accepted", r.status == 200)

                async with http.post(
                    f"{base}/api/users/remove", headers=auth,
                    json={"discord_user_id": "1357924680135792461"},
                ) as r:
                    check("you cannot remove yourself", r.status == 400)

                async with http.post(
                    f"{base}/api/users/remove", headers=auth,
                    json={"discord_user_id": "987654321098765432"},
                ) as r:
                    check("someone else can be removed", r.status == 200)

                async with http.post(
                    f"{base}/api/users/remove", headers=auth,
                    json={"discord_user_id": "1357924680135792461"},
                ) as r:
                    check("the last account cannot be removed", r.status == 400)

                # With the gate off, the password alone is enough again.
                fake.cfg.set("panel.require_discord", False)
                async with http.post(f"{base}/api/login", json={"password": PASSWORD}) as r:
                    check("gate off: password alone works", r.status == 200)
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        fake.store.close()


def test_revocation_and_roles() -> None:
    """Removing access has to bite now, and role endpoints must stay gated."""
    print("revocation and roles")
    import socket

    import discord
    from aiohttp import ClientSession

    from core.security import hash_secret
    from panel.server import Panel, _risky

    # -- which permissions count as worth a warning --
    check(
        "administrator is flagged",
        "administrator" in _risky(discord.Permissions(administrator=True)),
    )
    check(
        "banning is flagged",
        "ban_members" in _risky(discord.Permissions(ban_members=True)),
    )
    check(
        "an ordinary role is not",
        _risky(discord.Permissions(send_messages=True, read_messages=True)) == [],
    )
    check(
        "several are reported together",
        len(_risky(discord.Permissions(administrator=True, ban_members=True))) >= 2,
    )

    class _FakeBot:
        application_id = 111222333444555666

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory()
            root = Path(self._tmp.name)
            from core.config import Config
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.storage import Storage
            from core.vote import PurgeVoteStore
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guilds = []
            self.user = None
            self.latency = 0.0

    fake = _FakeBot()
    panel = Panel(fake)
    PASSWORD = "a-long-enough-test-password"
    OWNER = "1357924680135792461"
    GUEST = "987654321098765432"

    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", True)
    fake.cfg.set("panel.discord_user_ids", [OWNER, GUEST])
    fake.cfg.set("owner_ids", [OWNER])
    fake.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    base = f"http://127.0.0.1:{fake.cfg.get('panel.port')}"

    async def login(http, uid, name):
        grant = panel._oauth_grants.issue(id=uid, name=name)
        async with http.post(
            f"{base}/api/login", json={"password": PASSWORD, "auth": grant}
        ) as r:
            if r.status != 200:
                return None
            return (await r.json()).get("token")

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                owner_token = await login(http, OWNER, "owner")
                guest_token = await login(http, GUEST, "guest")
                check("both accounts can sign in", bool(owner_token) and bool(guest_token))

                guest = {"Authorization": f"Bearer {guest_token}"}
                owner = {"Authorization": f"Bearer {owner_token}"}

                async with http.get(f"{base}/api/status", headers=guest) as r:
                    check("the guest session works", r.status == 200)

                # A grant the guest has not spent yet must die with them too.
                pending = panel._oauth_grants.issue(id=GUEST, name="guest")

                async with http.post(
                    f"{base}/api/users/remove", headers=owner,
                    json={"discord_user_id": GUEST},
                ) as r:
                    body = await r.json()
                    check("the owner can remove the guest", r.status == 200)
                    check("it reports the session it ended", body.get("sessions_ended") == 1)

                async with http.get(f"{base}/api/status", headers=guest) as r:
                    check("the guest session dies at once", r.status == 401)

                check(
                    "a half-finished sign-in dies too",
                    panel._oauth_grants.peek(pending) is None,
                )

                async with http.post(
                    f"{base}/api/login", json={"password": PASSWORD, "auth": pending}
                ) as r:
                    check("and cannot be spent", r.status == 401)

                check("the owner is untouched", True)
                async with http.get(f"{base}/api/status", headers=owner) as r:
                    check("the owner session survives", r.status == 200)

                # -- role endpoints --
                for path in ("/api/roles", "/api/members"):
                    async with http.get(f"{base}{path}") as r:
                        check(f"{path} needs a session", r.status == 401)

                async with http.post(
                    f"{base}/api/roles/assign",
                    json={"user_id": "1", "role_id": "2", "action": "add"},
                ) as r:
                    check("assigning needs a session", r.status == 401)

                # Signed in, but this fake bot is in no servers at all.
                async with http.get(f"{base}/api/roles", headers=owner) as r:
                    check("roles needs a server", r.status == 400)

                async with http.post(
                    f"{base}/api/roles/assign", headers=owner,
                    json={"user_id": "1", "role_id": "2", "action": "sideways"},
                ) as r:
                    check("a nonsense action is refused", r.status == 400)
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        fake.store.close()


def test_role_creation() -> None:
    """The permission catalogue, and the gates on creating a role."""
    print("role creation")
    import socket

    import discord
    from aiohttp import ClientSession

    from core.security import hash_secret
    from panel.server import (
        MAX_ROLE_NAME,
        PERMISSION_GROUPS,
        PERMISSION_LABELS,
        RISKY_PERMISSIONS,
        Panel,
    )

    flags = [flag for _, items in PERMISSION_GROUPS for flag, _ in items]
    labels = [label for _, items in PERMISSION_GROUPS for _, label in items]

    check("every flag is one discord.py knows", all(f in discord.Permissions.VALID_FLAGS for f in flags))
    check("no flag is listed twice", len(flags) == len(set(flags)))
    check("no two permissions share a label", len(labels) == len(set(labels)))
    check("the label map matches the groups", len(PERMISSION_LABELS) == len(flags))

    # discord.py exposes aliases that share a bit (read_messages/view_channel).
    # Listing both would put duplicate checkboxes in front of you, and missing
    # a bit would hide a permission entirely. Both are failures here, so a
    # discord.py upgrade that adds a permission cannot slip past unnoticed.
    seen: dict[int, list[str]] = {}
    for flag in flags:
        seen.setdefault(discord.Permissions.VALID_FLAGS[flag], []).append(flag)
    check("no two listed flags are the same bit", all(len(v) == 1 for v in seen.values()))
    check(
        "every permission Discord has is offered",
        set(seen) == set(discord.Permissions.VALID_FLAGS.values()),
    )

    # If a risky permission were missing from the catalogue the UI could not
    # warn about it, so the warning and the checkbox list have to agree.
    check(
        "every risky permission is in the catalogue",
        all(name in PERMISSION_LABELS for name in RISKY_PERMISSIONS),
    )
    check("administrator is offered", "administrator" in PERMISSION_LABELS)
    check("the name cap is Discord's own", MAX_ROLE_NAME == 100)

    class _FakeBot:
        application_id = 111222333444555666

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory()
            root = Path(self._tmp.name)
            from core.config import Config
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.storage import Storage
            from core.vote import PurgeVoteStore
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guilds = []
            self.user = None
            self.latency = 0.0

    fake = _FakeBot()
    panel = Panel(fake)
    PASSWORD = "a-long-enough-test-password"
    OWNER = "1357924680135792461"

    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", False)
    fake.cfg.set("owner_ids", [OWNER])
    fake.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    base = f"http://127.0.0.1:{fake.cfg.get('panel.port')}"

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                async with http.get(f"{base}/api/permissions") as r:
                    check("the catalogue needs a session", r.status == 401)
                async with http.post(
                    f"{base}/api/roles/create", json={"name": "Admin"}
                ) as r:
                    check("creating needs a session", r.status == 401)

                async with http.post(
                    f"{base}/api/login", json={"password": PASSWORD}
                ) as r:
                    token = (await r.json()).get("token")
                head = {"Authorization": f"Bearer {token}"}

                # This fake bot is in no servers, so everything below stops at
                # the server check -- which is itself the thing being tested.
                async with http.get(f"{base}/api/permissions", headers=head) as r:
                    check("the catalogue needs a server", r.status == 400)

                cases = (
                    ("an unnamed role is refused", {"name": "   "}, 400),
                    ("a made-up permission is refused", {"name": "X", "permissions": ["be_god"]}, 400),
                    ("permissions must be a list", {"name": "X", "permissions": "administrator"}, 400),
                    ("a bad colour is refused", {"name": "X", "colour": "octarine"}, 400),
                    ("an over-long name is refused", {"name": "x" * 101}, 400),
                )
                for why, body, want in cases:
                    async with http.post(
                        f"{base}/api/roles/create", headers=head, json=body
                    ) as r:
                        check(why, r.status == want)

                # A valid request gets past validation and stops at the server
                # check, which proves the order: nothing is sent to Discord
                # until the input is known good.
                async with http.post(
                    f"{base}/api/roles/create",
                    headers=head,
                    json={"name": "Admin", "permissions": ["administrator"], "colour": "#ff0000"},
                ) as r:
                    check("a good request reaches the server check", r.status == 400)
                    check(
                        "and says so plainly",
                        "server" in (await r.json()).get("error", "").lower(),
                    )
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        fake.store.close()


def test_panel_areas() -> None:
    """What a limited account may reach -- checked on the server, not the tab."""
    print("panel areas")
    import socket

    from aiohttp import ClientSession

    from core.security import hash_secret
    from panel.server import AREA_NAMES, PANEL_AREAS, Panel, area_for_path

    check("every area has a label", len(PANEL_AREAS) == len(AREA_NAMES))
    check("the areas are the panel's tabs", set(AREA_NAMES) == {
        "overview", "wipe", "settings", "roles", "access", "tickets",
        "applications", "staff", "security", "audit",
    })

    # The map from endpoint to area. Getting one of these wrong is how a
    # limited account quietly keeps access to something, so they are spelled
    # out rather than inferred.
    for path, want in (
        ("/api/wipe/execute", "wipe"),
        ("/api/wipe/password", "wipe"),
        ("/api/purge/approve", "wipe"),
        ("/api/roles", "roles"),
        ("/api/roles/create", "roles"),
        ("/api/members", "roles"),
        ("/api/permissions", "roles"),
        ("/api/users", "access"),
        ("/api/users/remove", "access"),
        ("/api/audit", "audit"),
        ("/api/tickets", "tickets"),
    ):
        check(f"{path} sits behind {want}", area_for_path(path) == want)

    # Status is how the browser checks its session is still alive. Gate it and
    # a limited account gets logged out instead of limited.
    check("status is never gated", area_for_path("/api/status") == "")
    check("config is checked per setting", area_for_path("/api/config") == "")

    class _FakeBot:
        application_id = 111222333444555666

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory()
            root = Path(self._tmp.name)
            from core.config import Config
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.storage import Storage
            from core.vote import PurgeVoteStore
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guilds = []
            self.user = None
            self.latency = 0.0

    fake = _FakeBot()
    panel = Panel(fake)
    PASSWORD = "a-long-enough-test-password"
    OWNER = "1357924680135792461"
    LIMITED = "987654321098765432"
    OLD = "555555555555555555"

    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", True)
    fake.cfg.set("panel.discord_user_ids", [OWNER, LIMITED, OLD])
    fake.cfg.set("panel.user_areas", {LIMITED: ["overview", "tickets"]})
    fake.cfg.set("owner_ids", [OWNER])
    fake.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    base = f"http://127.0.0.1:{fake.cfg.get('panel.port')}"

    check("an owner always has every area", panel.areas_for_user(OWNER) == set(AREA_NAMES))
    check("a limited account has only its own", panel.areas_for_user(LIMITED) == {"overview", "tickets"})
    check("an account added before areas keeps everything", panel.areas_for_user(OLD) == set(AREA_NAMES))

    # With the gate off the password is the only credential, so everyone who
    # has it already has every power. Per-user limits would be decoration.
    fake.cfg.set("panel.require_discord", False)
    check("limits do not apply with the gate off", panel.areas_for_user(LIMITED) == set(AREA_NAMES))
    fake.cfg.set("panel.require_discord", True)

    async def login(http, uid, name):
        grant = panel._oauth_grants.issue(id=uid, name=name)
        async with http.post(
            f"{base}/api/login", json={"password": PASSWORD, "auth": grant}
        ) as r:
            return (await r.json()).get("token") if r.status == 200 else None

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                owner = {"Authorization": f"Bearer {await login(http, OWNER, 'owner')}"}
                least = {"Authorization": f"Bearer {await login(http, LIMITED, 'guest')}"}

                async with http.get(f"{base}/api/status", headers=least) as r:
                    body = await r.json()
                    check("a limited account still has a session", r.status == 200)
                    check(
                        "and is told what it may see",
                        body.get("you", {}).get("areas") == ["overview", "tickets"],
                    )
                    check("and that it is not an owner", body["you"]["owner"] is False)

                async with http.get(f"{base}/api/status", headers=owner) as r:
                    body = await r.json()
                    check("an owner is told so", body["you"]["owner"] is True)
                    check("and gets every area", len(body["you"]["areas"]) == len(AREA_NAMES))

                # Refused, and refused with 403 rather than 401: a 401 would
                # throw them out of the panel instead of keeping them out of
                # one tab.
                for path in ("/api/roles", "/api/members", "/api/audit", "/api/users"):
                    async with http.get(f"{base}{path}", headers=least) as r:
                        check(f"{path} is refused to a limited account", r.status == 403)

                async with http.post(
                    f"{base}/api/roles/create", headers=least, json={"name": "X"}
                ) as r:
                    check("and so is creating a role", r.status == 403)

                # Tickets is one it does have, so it gets past the area check
                # and stops somewhere else.
                async with http.get(f"{base}/api/tickets", headers=least) as r:
                    check("tickets is not refused", r.status != 403)

                async with http.get(f"{base}/api/config", headers=least) as r:
                    check("settings are refused", r.status == 403)
                async with http.post(
                    f"{base}/api/config", headers=least,
                    json={"updates": {"wipe.mode": "purge"}},
                ) as r:
                    check("and so is writing a wipe setting", r.status == 403)

                async with http.get(f"{base}/api/config", headers=owner) as r:
                    check("an owner can read settings", r.status == 200)

                # Areas are read fresh on every request, so a change bites at
                # once rather than at their next sign-in.
                async with http.post(
                    f"{base}/api/users/areas", headers=owner,
                    json={"discord_user_id": LIMITED, "areas": ["overview", "roles"]},
                ) as r:
                    check("areas can be changed", r.status == 200)
                async with http.get(f"{base}/api/roles", headers=least) as r:
                    check("the new area works immediately", r.status != 403)
                async with http.get(f"{base}/api/tickets", headers=least) as r:
                    check("and the dropped one stops working", r.status == 403)

                async with http.post(
                    f"{base}/api/users/areas", headers=owner,
                    json={"discord_user_id": OWNER, "areas": ["overview"]},
                ) as r:
                    check("an owner cannot be limited", r.status == 400)

                async with http.post(
                    f"{base}/api/users/areas", headers=owner,
                    json={"discord_user_id": LIMITED, "areas": ["overview", "nonsense"]},
                ) as r:
                    check("made-up areas are dropped", r.status == 200)
                    check("silently, keeping the real ones", (await r.json())["areas"] == ["overview"])

                async with http.get(f"{base}/api/users", headers=owner) as r:
                    body = await r.json()
                    check("the list offers every area", len(body.get("areas", [])) == len(AREA_NAMES))
                    rows = {u["id"]: u for u in body["users"]}
                    check("and reports each account's own", rows[LIMITED]["areas"] == ["overview"])
                    check("owners read as having all of them", len(rows[OWNER]["areas"]) == len(AREA_NAMES))

                # Removing somebody takes their areas with them.
                async with http.post(
                    f"{base}/api/users/remove", headers=owner,
                    json={"discord_user_id": LIMITED},
                ) as r:
                    check("the limited account can be removed", r.status == 200)
                check(
                    "and its areas went too",
                    LIMITED not in (fake.cfg.get("panel.user_areas") or {}),
                )
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        fake.store.close()


def test_tray_autostart() -> None:
    """The tray's "Start at logon" switch: the task it writes, and when.

    Nothing here touches Task Scheduler. The task definition is built and
    read back in memory, and the on/off decisions run against a stand-in for
    schtasks, so this is safe on a machine that must not start the bot.
    """
    print("tray: start at logon")
    if sys.platform != "win32":
        print("  skip  the tray is Windows-only")
        return

    import contextlib
    import io
    import logging
    import xml.etree.ElementTree as ET

    handlers_before = list(logging.getLogger().handlers)
    try:
        import tray
    except Exception as exc:  # noqa: BLE001 - a missing dependency is a finding
        check(f"tray.py imports ({type(exc).__name__}: {exc})", False)
        return
    check(
        "importing the tray does not take over logging",
        logging.getLogger().handlers == handlers_before,
    )
    check("the task name the README refers to", tray.TASK_NAME == "Goobers Internal Operations Bot")

    ns = {"t": tray.TASK_NAMESPACE}
    user = "SOMEPC\\someone"
    # An ampersand and angle brackets: legal in a Windows path, fatal in XML
    # unless they are escaped on the way in.
    folder = Path(r"C:\Bots\R&D <one>")
    pythonw = folder / ".venv" / "Scripts" / "pythonw.exe"
    script = folder / "tray.py"

    xml = tray.build_task_xml(user, pythonw, script, folder)
    check(
        "the file is declared UTF-16, as it is written",
        xml.startswith('<?xml version="1.0" encoding="UTF-16"?>'),
    )
    root = ET.fromstring(xml.split("?>", 1)[1])

    def text(path: str) -> str | None:
        return root.findtext(path, namespaces=ns)

    check("launches pythonw, so no console window", text("t:Actions/t:Exec/t:Command") == str(pythonw))
    check("passes the tray script, quoted", text("t:Actions/t:Exec/t:Arguments") == f'"{script}"')
    check("starts in the bot's folder", text("t:Actions/t:Exec/t:WorkingDirectory") == str(folder))
    check("runs as the account that asked", text("t:Principals/t:Principal/t:UserId") == user)
    check(
        "runs in the signed-in session",
        text("t:Principals/t:Principal/t:LogonType") == "InteractiveToken",
    )
    check(
        "stores no password and is not elevated",
        "Password" not in xml
        and "S4U" not in xml
        and "HighestAvailable" not in xml
        and root.find("t:Principals/t:Principal/t:RunLevel", ns) is None,
    )
    triggers = list(root.find("t:Triggers", ns))
    check(
        "one trigger: this account signing in",
        len(triggers) == 1
        and triggers[0].tag.endswith("}LogonTrigger")
        and text("t:Triggers/t:LogonTrigger/t:UserId") == user,
    )
    check("waits 30 seconds after sign-in", text("t:Triggers/t:LogonTrigger/t:Delay") == "PT30S")
    check(
        "no time limit, or Windows would stop the tray after three days",
        text("t:Settings/t:ExecutionTimeLimit") == "PT0S",
    )
    check(
        "runs on battery and survives being unplugged",
        text("t:Settings/t:DisallowStartIfOnBatteries") == "false"
        and text("t:Settings/t:StopIfGoingOnBatteries") == "false",
    )
    check(
        "a second launch is ignored, not stacked",
        text("t:Settings/t:MultipleInstancesPolicy") == "IgnoreNew",
    )

    check("written enabled by default", tray.parse_task_xml(xml) == (True, str(pythonw), f'"{script}"'))
    off = tray.build_task_xml(user, pythonw, script, folder, enabled=False)
    check("can be written disabled", tray.parse_task_xml(off) == (False, str(pythonw), f'"{script}"'))

    # What Windows hands back: no <Enabled> at all for an enabled task, and
    # the doubled carriage returns schtasks puts on every line.
    exported = "".join(
        line + "\r\r\n" for line in xml.splitlines() if "<Enabled>" not in line
    )
    check("<Enabled> left out means enabled", "<Enabled>" not in exported and tray.parse_task_xml(exported)[0] is True)
    check("text that is not a task reads as nothing", tray.parse_task_xml("ERROR: no such task") is None)
    check("an empty reply reads as nothing", tray.parse_task_xml("") is None)
    check("some other XML reads as nothing", tray.parse_task_xml("<Other><Settings/></Other>") is None)

    here_cmd, here_arg = str(tray.PYTHONW), f'"{tray.TRAY}"'
    check("recognises its own task", tray.task_points_here(here_cmd, here_arg))
    check(
        "case, slashes and quotes do not matter",
        tray.task_points_here(f'"{here_cmd.upper()}"', str(tray.TRAY).replace("\\", "/").lower()),
    )
    check(
        "a task for another folder is not this one",
        not tray.task_points_here(str(pythonw), f'"{script}"'),
    )
    check(
        "the console interpreter is not the tray's task",
        not tray.task_points_here(str(tray.PYTHON), here_arg),
    )
    check(
        "the right interpreter running something else is not it",
        not tray.task_points_here(here_cmd, f'"{tray.BOT}"'),
    )
    check("an empty action is not it", not tray.task_points_here("", ""))
    check(
        "a name schtasks could not print still matches itself",
        tray.task_points_here(
            r"C:\Users\Zo?\bot\.venv\Scripts\pythonw.exe",
            r'"C:\Users\Zo?\bot\tray.py"',
            pythonw=r"C:\Users\Zoë\bot\.venv\Scripts\pythonw.exe",
            tray=r"C:\Users\Zoë\bot\tray.py",
        ),
    )

    State = tray.TaskState
    check(
        "ticked only when it exists, is enabled and points here",
        State(True, True, True).on
        and not State(True, True, False).on
        and not State(True, False, True).on
        and not State(False).on,
    )
    described = {
        tray.describe_autostart(state)
        for state in (None, State(False), State(True, True, False, "X"), State(True, False, True), State(True, True, True))
    }
    check("each state is described differently", len(described) == 5)

    # The decisions, against a stand-in for schtasks.
    calls: list[str] = []
    real = (tray.query_task, tray.register_task, tray.set_task_enabled)

    def fake_register(task_name: str = tray.TASK_NAME, enabled: bool = True) -> str:
        calls.append("register")
        return ""

    def fake_enable(enabled: bool, task_name: str = tray.TASK_NAME) -> str:
        calls.append("enable" if enabled else "disable")
        return ""

    def decide(state, on: bool = True):
        calls.clear()
        tray.query_task = lambda task_name=tray.TASK_NAME: state
        result = tray.turn_autostart_on() if on else tray.turn_autostart_off()
        return list(calls), result

    try:
        tray.register_task = fake_register
        tray.set_task_enabled = fake_enable

        check("no task yet: ticking creates it", decide(State(False)) == (["register"], ("", True)))
        check(
            "a disabled task for this folder is switched on, not rewritten",
            decide(State(True, False, True)) == (["enable"], ("", False)),
        )
        check(
            "a task for another folder is re-pointed here",
            decide(State(True, True, False)) == (["register"], ("", True)),
        )
        check("already on: ticking changes nothing", decide(State(True, True, True)) == ([], ("", False)))
        check("task unreadable: it still tries to create one", decide(None)[0] == ["register"])
        check("unticking disables, never deletes", decide(State(True, True, True), on=False) == (["disable"], ""))
        check("unticking with no task does nothing", decide(State(False), on=False) == ([], ""))
        check(
            "unticking an already disabled task does nothing",
            decide(State(True, False, True), on=False) == ([], ""),
        )

        tray.register_task = lambda task_name=tray.TASK_NAME, enabled=True: "access is denied"
        calls.clear()
        tray.query_task = lambda task_name=tray.TASK_NAME: State(False)
        check(
            "a refused create is reported, not claimed as done",
            tray.turn_autostart_on() == ("access is denied", False),
        )

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = tray.autostart_cli(["--autostart", "on"])
        check(
            "the command line fails loudly when nothing changed",
            code == 1 and "access is denied" in buffer.getvalue(),
        )

        buffer = io.StringIO()
        tray.query_task = lambda task_name=tray.TASK_NAME: State(True, True, True)
        with contextlib.redirect_stdout(buffer):
            code = tray.autostart_cli(["--autostart", "status"])
        check("the command line reports status", code == 0 and "on" in buffer.getvalue())

        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = tray.autostart_cli(["--autostart", "sideways"])
        check("the command line rejects an unknown switch", code == 2 and "usage" in buffer.getvalue())
    finally:
        tray.query_task, tray.register_task, tray.set_task_enabled = real


def test_forms() -> None:
    """Ticket types and application forms, as the panel and the cogs read them."""
    print("ticket types and application forms")
    from core import forms

    role = "123456789012345678"
    types = forms.clean_ticket_types([
        {
            "label": "  Billing help  ",
            "emoji": "not an emoji",
            "style": "rainbow",
            "colour": "5B7CFA",
            "staff_role_ids": [int(role), role, "abc", "12"],
            "category_id": 99,
            "questions": (
                ["What happened?", {"label": "L" * 80, "style": "essay", "max_length": 99999}]
                + [{"label": ""}, 7]
                + [f"q{i}" for i in range(9)]
            ),
        },
        {"label": "Billing help"},
        {"label": "   "},
        "not even a dictionary",
    ])
    check("unusable entries are dropped", len(types) == 2)
    first = types[0]
    check("the name is trimmed", first["label"] == "Billing help")
    check("the id is a slug", first["id"] == "billing-help")
    check("and two types never share one", types[1]["id"] == "billing-help-2")
    check("a word in the emoji box is thrown out", first["emoji"] == "")
    check("an unknown button colour falls back", first["style"] == "primary")
    check("a colour is normalised", first["colour"] == "#5b7cfa")
    check("role ids are strings, once each", first["staff_role_ids"] == [role])
    check("a made-up category id is dropped", first["category_id"] is None)
    check("questions are capped at one pop-up", len(first["questions"]) == forms.MAX_TICKET_QUESTIONS)
    check("a question label fits Discord's limit",
          all(len(q["label"]) <= forms.QUESTION_LABEL_LIMIT for q in first["questions"]))
    check("an unknown question style falls back", first["questions"][1]["style"] == "short")
    check("answer length is clamped", first["questions"][1]["max_length"] == forms.ANSWER_LIMIT)
    check("cleaning twice changes nothing", forms.clean_ticket_types(types) == types)
    check("garbage in, empty list out",
          forms.clean_ticket_types("nope") == [] and forms.clean_forms(None) == [])

    renamed = forms.clean_ticket_types([{"id": "billing-help", "label": "Payments"}])
    check("renaming keeps the id, so posted buttons keep working",
          renamed[0]["id"] == "billing-help" and renamed[0]["label"] == "Payments")
    check("ids fit a Discord custom_id",
          len(forms.clean_ticket_types([{"label": "x" * 200}])[0]["id"]) <= 40)

    many = forms.clean_forms([
        {"label": "Staff", "accept_role_ids": [role], "cooldown_hours": "-5",
         "questions": [f"question {i}" for i in range(40)]},
    ])
    check("a form keeps up to fifteen questions", len(many[0]["questions"]) == forms.MAX_FORM_QUESTIONS)
    check("asked five at a time", [len(p) for p in forms.pages(many[0]["questions"])] == [5, 5, 5])
    check("a negative cooldown is clamped", many[0]["cooldown_hours"] == 0)
    check("a form is open unless switched off", many[0]["open"] is True)
    check("at most 25 of either",
          len(forms.clean_forms([{"label": f"f{i}"} for i in range(60)])) == forms.MAX_FORMS
          and len(forms.clean_ticket_types([{"label": f"t{i}"} for i in range(60)])) == forms.MAX_TICKET_TYPES)
    check("find matches on the id", forms.find(many, "staff") is many[0] and forms.find(many, "x") is None)

    # An id is how a posted button, an open ticket and a waiting application
    # find their type or form. A new entry has none yet and takes one from
    # its name, and must never be handed one in use further down the list.
    kept = forms.clean_forms([
        {"label": "Staff"},
        {"id": "staff", "label": "Staff", "accept_role_ids": [role]},
    ])
    check("a new form cannot take the id of an existing one",
          [f["id"] for f in kept] == ["staff-2", "staff"] and kept[1]["accept_role_ids"] == [role])
    kept_types = forms.clean_ticket_types([
        {"label": "Billing"},
        {"id": "billing", "label": "Billing", "staff_role_ids": [role]},
    ])
    check("nor a new ticket type",
          [t["id"] for t in kept_types] == ["billing-2", "billing"]
          and kept_types[1]["staff_role_ids"] == [role])
    check("cleaning a second time changes nothing",
          forms.clean_forms(kept) == kept and forms.clean_ticket_types(kept_types) == kept_types)
    check("two entries claiming one id still end up with one each",
          [f["id"] for f in forms.clean_forms([{"id": "a", "label": "x"}, {"id": "a", "label": "y"}])]
          == ["a", "a-2"])
    check("digits that are not 0 to 9 do not make an id",
          forms.clean_id("²" * 18) is None and forms.clean_id("１" * 18) is None)
    check("a cooldown of infinity falls back to the default",
          forms.clean_forms([{"label": "x", "cooldown_hours": "inf"}])[0]["cooldown_hours"] == 24)

    # The message templates are typed into a web form. They must never raise,
    # and must never be a way to read anything but the values handed in.
    class _Holder:
        secret = "do-not-print"

        def __str__(self) -> str:
            return "holder"

    check("placeholders are filled in",
          forms.render("Hi {user}, ticket {number:04d}", user="<@1>", number=7) == "Hi <@1>, ticket 0007")
    check("an unknown placeholder is left alone", forms.render("{nope} {user}", user="a") == "{nope} a")
    check("a stray brace cannot break a message", forms.render("oops { here", user="a") == "oops { here")
    check("a template cannot reach inside a value",
          "do-not-print" not in forms.render("{user.secret}", user=_Holder()))
    check("or index into one", forms.render("{user[0]}", user="abc") == "{user[0]}")
    check("or pad its way to a huge string", len(forms.render("{number:>90000000}", number=1)) < 100)


def test_ticket_and_application_storage() -> None:
    print("ticket and application storage")
    import sqlite3

    from core.storage import Storage

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        # A database made by the version before ticket types existed: the
        # columns have to appear without losing the row that is already there.
        old = Path(tmp) / "old.db"
        db = sqlite3.connect(old)
        db.execute(
            "CREATE TABLE tickets (id INTEGER PRIMARY KEY AUTOINCREMENT, number INTEGER NOT NULL,"
            " guild_id INTEGER NOT NULL, channel_id INTEGER, opener_id INTEGER NOT NULL,"
            " subject TEXT, status TEXT NOT NULL DEFAULT 'open', created_at REAL NOT NULL,"
            " closed_at REAL, closed_by INTEGER)"
        )
        db.execute(
            "INSERT INTO tickets (number, guild_id, channel_id, opener_id, subject, status, created_at)"
            " VALUES (1, 5, 700, 42, 'from before', 'open', 1.0)"
        )
        db.commit()
        db.close()
        upgraded = Storage(old)
        kept = upgraded.ticket_by_channel(700)
        check("an older database is upgraded in place", kept is not None and kept["subject"] == "from before")
        check("and gains the new columns", "type_id" in kept and "claimed_by" in kept and kept["answers"] == [])
        upgraded.close()
        again = Storage(old)
        check("upgrading twice is harmless", again.ticket_by_channel(700)["number"] == 1)
        again.close()

        store = Storage(Path(tmp) / "bot.db")
        answers = [{"label": "What happened?", "value": "It broke"}]
        tid = store.create_ticket(
            guild_id=1, number=store.next_ticket_number(1), opener_id=42, subject="help",
            channel_id=900, type_id="billing", type_label="Billing", answers=answers,
        )
        row = store.ticket_by_number(1, 1)
        check("a ticket keeps its type", row["type_id"] == "billing" and row["type_label"] == "Billing")
        check("and its answers, as a list", row["answers"] == answers)
        store.claim_ticket(tid, 77)
        check("claiming is recorded", store.ticket_by_channel(900)["claimed_by"] == 77)
        check("counts split open from claimed",
              store.ticket_counts(1) == {"open": 1, "closed": 0, "claimed": 1, "total": 1})
        store.claim_ticket(tid, None)
        check("and can be handed back", store.ticket_by_channel(900)["claimed_by"] is None)
        check("open tickets are listed", [t["number"] for t in store.open_tickets(1)] == [1])
        closed = store.close_ticket(channel_id=900, closed_by=7, reason="sorted")
        check("a close keeps its reason", closed is not None and store.ticket_by_number(1, 1)["close_reason"] == "sorted")
        check("a closed ticket can be reopened", store.reopen_ticket(channel_id=900) is not None)
        check("and is open again", store.ticket_by_number(1, 1)["status"] == "open")
        check("reopening an open one does nothing", store.reopen_ticket(channel_id=900) is None)
        store.drop_ticket(tid)
        check("a ticket with a channel is never dropped", store.ticket_by_number(1, 1) is not None)
        orphan = store.create_ticket(
            guild_id=1, number=store.next_ticket_number(1), opener_id=42, subject="never got a channel",
        )
        check("a ticket with no channel yet counts as open", store.open_ticket_count(1, 42) == 2)
        store.drop_ticket(orphan)
        check("one whose channel never got made leaves no trace",
              store.ticket_by_number(1, 2) is None and store.open_ticket_count(1, 42) == 1)
        check("another server's tickets are its own", store.ticket_counts(2)["total"] == 0)

        one = store.create_application(
            guild_id=1, form_id="staff", form_label="Staff", applicant_id=42, answers=answers,
        )
        two = store.create_application(
            guild_id=1, form_id="staff", form_label="Staff", applicant_id=43, answers=[],
        )
        other = store.create_application(
            guild_id=2, form_id="staff", form_label="Staff", applicant_id=42, answers=[],
        )
        check("applications are numbered per server",
              (one["number"], two["number"], other["number"]) == (1, 2, 1))
        check("answers survive the round trip", store.application(one["id"])["answers"] == answers)
        check("a waiting application is found",
              store.has_pending_application(1, 42, "staff") and not store.has_pending_application(1, 42, "other"))
        check("and counted per person", store.pending_application_count(1, 42) == 1)
        store.set_application_message(one["id"], 555, 666)
        check("and found again from its review message", store.application_by_message(666)["id"] == one["id"])

        denied = store.decide_application(one["id"], status="denied", decided_by=9, reason="not yet")
        check("a decision is recorded", denied is not None and denied["status"] == "denied")
        check("with who and why",
              store.application(one["id"])["decided_by"] == 9
              and store.application(one["id"])["decision_reason"] == "not yet")
        check("a second decision is refused",
              store.decide_application(one["id"], status="accepted", decided_by=8) is None)
        check("and the first one stands", store.application(one["id"])["status"] == "denied")
        check("the denial starts the cooldown clock", store.last_denied_at(1, 42, "staff") is not None)
        check("for that person only", store.last_denied_at(1, 43, "staff") is None)
        try:
            store.decide_application(two["id"], status="maybe", decided_by=1)
            refused = False
        except ValueError:
            refused = True
        check("only a real decision is accepted", refused)
        check("counts follow",
              store.application_counts(1) == {"pending": 1, "accepted": 0, "denied": 1, "withdrawn": 0, "total": 2}
              or (store.application_counts(1)["pending"], store.application_counts(1)["denied"],
                  store.application_counts(1)["total"]) == (1, 1, 2))
        check("the list can be filtered",
              [a["id"] for a in store.list_applications(1, status="pending")] == [two["id"]])
        check("and never crosses servers", len(store.list_applications(2)) == 1)
        store.close()


def test_ticket_and_application_panel() -> None:
    """Who may read, decide and reconfigure tickets and applications."""
    print("tickets and applications in the panel")
    import socket

    from aiohttp import ClientSession

    from types import SimpleNamespace

    import discord

    from core.config import PANEL_SETTINGS
    from core.security import hash_secret
    from panel.server import AREA_NAMES, Panel, area_for_path

    for path, want in (
        ("/api/tickets/types", "tickets"),
        ("/api/tickets/panel", "tickets"),
        ("/api/tickets/close", "tickets"),
        ("/api/tickets/transcript", "tickets"),
        ("/api/applications", "applications"),
        ("/api/applications/forms", "applications"),
        ("/api/applications/decide", "applications"),
        ("/api/applications/panel", "applications"),
    ):
        check(f"{path} sits behind {want}", area_for_path(path) == want)

    GUILD = 700000000000000001
    ROLE_A = "800000000000000001"
    ROLE_B = "800000000000000002"

    class _FakeGuild:
        id = GUILD
        name = "Test server"
        member_count = 3
        text_channels: list = []

        def get_member(self, _uid):
            return None

        def get_channel(self, _cid):
            return None

        def get_channel_or_thread(self, _cid):
            return None

        # What Discord itself would say, as opposed to what is in the cache.
        fetchable: dict = {}

        async def fetch_channel(self, cid):
            found = self.fetchable.get(int(cid))
            if isinstance(found, Exception):
                raise found
            if found is None:
                raise discord.NotFound(
                    SimpleNamespace(status=404, reason="Not Found"), "Unknown Channel"
                )
            return found

    class _FakeTickets:
        """Stands in for the cog: records what the panel asked it to close."""

        def __init__(self) -> None:
            self.closed: list[tuple] = []

        async def close_channel(self, channel, **kwargs):
            self.closed.append((channel.id, kwargs))
            return True

    class _FakeApplications:
        """Stands in for the cog: records what the panel asked it to decide."""

        def __init__(self, store) -> None:
            self.store = store
            self.calls: list[dict] = []

        async def decide(self, guild, application_id, *, accept, decided_id, decided_label, reason=""):
            self.calls.append({"id": application_id, "accept": accept, "by": decided_id, "label": decided_label})
            row = self.store.decide_application(
                application_id, status="accepted" if accept else "denied",
                decided_by=decided_id, reason=reason,
            )
            if row is None:
                return None, ["That application has already been decided."]
            return row, ["could not DM the applicant"]

    class _FakeBot:
        application_id = 111222333444555666

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
            root = Path(self._tmp.name)
            from core.config import Config
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.storage import Storage
            from core.vote import PurgeVoteStore
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guild = _FakeGuild()
            self.guilds = [self.guild]
            self.user = None
            self.latency = 0.0
            self.cogs = {"Applications": _FakeApplications(self.store)}

        def get_guild(self, gid):
            return self.guild if int(gid) == GUILD else None

        def get_cog(self, name):
            return self.cogs.get(name)

    fake = _FakeBot()
    panel = Panel(fake)
    PASSWORD = "a-long-enough-test-password"
    OWNER = "1357924680135792461"
    QUEUE = "987654321098765432"       # tickets + applications, nothing else
    BUILDER = "555555555555555555"     # those two plus settings, but not roles
    NOBODY = "444444444444444444"      # overview only

    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", True)
    fake.cfg.set("panel.discord_user_ids", [OWNER, QUEUE, BUILDER, NOBODY])
    fake.cfg.set("panel.user_areas", {
        QUEUE: ["overview", "tickets", "applications"],
        BUILDER: ["overview", "tickets", "applications", "settings"],
        NOBODY: ["overview"],
    })
    fake.cfg.set("owner_ids", [OWNER])
    fake.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    base = f"http://127.0.0.1:{fake.cfg.get('panel.port')}"

    store = fake.store
    store.create_ticket(guild_id=GUILD, number=store.next_ticket_number(GUILD), opener_id=42,
                        subject="help", channel_id=901, type_id="billing", type_label="Billing",
                        answers=[{"label": "What happened?", "value": "<script>alert(1)</script>"}])
    waiting = store.create_application(guild_id=GUILD, form_id="staff", form_label="Staff",
                                       applicant_id=42, answers=[{"label": "Why?", "value": "because"}])

    # A transcript on disk, where the cog would have left it.
    transcript = fake.data_dir / "transcripts" / str(GUILD) / "ticket-0001.txt"
    transcript.parent.mkdir(parents=True, exist_ok=True)
    transcript.write_text("line one\nline two\n", encoding="utf-8")

    async def login(http, uid, name):
        grant = panel._oauth_grants.issue(id=uid, name=name)
        async with http.post(f"{base}/api/login", json={"password": PASSWORD, "auth": grant}) as r:
            return {"Authorization": f"Bearer {(await r.json()).get('token')}"}

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                owner = await login(http, OWNER, "owner")
                queue = await login(http, QUEUE, "queue")
                builder = await login(http, BUILDER, "builder")
                nobody = await login(http, NOBODY, "nobody")

                # ---- reading ----
                async with http.get(f"{base}/api/tickets", headers=queue) as r:
                    body = await r.json()
                    check("the queue account can read tickets", r.status == 200 and len(body["tickets"]) == 1)
                    ticket = body["tickets"][0]
                    check("ids reach the browser as strings",
                          ticket["opener_id"] == "42" and ticket["channel_id"] == "901")
                    check("with the type and the answers", ticket["type_label"] == "Billing" and ticket["answers"])
                    check("and whether a transcript exists", ticket["has_transcript"] is True)
                    check("counts come with the list", body["counts"]["open"] == 1)
                    check("but it is told it cannot reconfigure", body["can_configure"] is False)
                async with http.get(f"{base}/api/applications", headers=queue) as r:
                    body = await r.json()
                    check("and can read applications", r.status == 200 and len(body["applications"]) == 1)
                    check("applicant ids are strings too", body["applications"][0]["applicant_id"] == "42")
                    check("and is told it cannot choose roles",
                          body["can_configure"] is False and body["can_set_roles"] is False)
                async with http.get(f"{base}/api/tickets", headers=builder) as r:
                    check("an account with Settings may reconfigure", (await r.json())["can_configure"] is True)

                for path in ("/api/tickets", "/api/applications"):
                    async with http.get(f"{base}{path}", headers=nobody) as r:
                        check(f"{path} is refused without its area", r.status == 403)
                    async with http.get(f"{base}{path}") as r:
                        check(f"{path} is refused without a session", r.status == 401)

                # ---- the tab badges ----
                async with http.get(f"{base}/api/status", headers=queue) as r:
                    counts = (await r.json())["counts"]
                    check("status carries the badge counts",
                          counts == {"tickets_open": 1, "applications_pending": 1})
                async with http.get(f"{base}/api/status", headers=nobody) as r:
                    check("but not for tabs the account cannot open", (await r.json())["counts"] == {})

                # ---- transcripts ----
                async with http.get(f"{base}/api/tickets/transcript?number=1", headers=queue) as r:
                    check("a saved transcript can be read", r.status == 200 and "line two" in (await r.json())["text"])
                async with http.get(f"{base}/api/tickets/transcript?number=2", headers=queue) as r:
                    check("a missing one is a 404", r.status == 404)
                for bad in ("../../config", "1/../../x", "-1", "0", "abc", "",
                            "9" * 30, "1e400", "Infinity"):
                    async with http.get(
                        f"{base}/api/tickets/transcript", headers=queue, params={"number": bad}
                    ) as r:
                        check(f"transcript number {bad!r} is refused", r.status == 400)

                # ---- building ticket types ----
                types = [{"label": "Billing", "staff_role_ids": [ROLE_A], "questions": ["What happened?"]}]
                async with http.post(f"{base}/api/tickets/types", headers=queue, json={"types": types}) as r:
                    check("the queue account cannot change ticket types", r.status == 403)
                async with http.post(f"{base}/api/tickets/types", headers=builder, json={"types": types}) as r:
                    body = await r.json()
                    check("an account with Settings can", r.status == 200 and body["types"][0]["id"] == "billing")
                check("and they are stored for that server",
                      fake.cfg.for_guild(GUILD).get("tickets.types")[0]["staff_role_ids"] == [ROLE_A])
                check("not for every server", not fake.cfg.get("tickets.types"))
                async with http.post(f"{base}/api/tickets/types", headers=builder, json={"types": [{"label": " "}]}) as r:
                    check("a type with no name is refused", r.status == 400)
                async with http.post(f"{base}/api/tickets/types", headers=builder, json={"types": "x"}) as r:
                    check("and so is something that is not a list", r.status == 400)
                async with http.post(
                    f"{base}/api/tickets/types", headers=builder,
                    json={"types": [{"label": f"t{i}"} for i in range(26)]},
                ) as r:
                    check("and more than Discord can show", r.status == 400)

                # The generic settings endpoint must not be a back door to the
                # same lists, where none of the cleaning above would run.
                for path in ("tickets.types", "applications.forms"):
                    async with http.post(
                        f"{base}/api/config", headers=owner, json={"updates": {path: [{"label": "x"}]}}
                    ) as r:
                        check(f"{path} cannot be written through /api/config", r.status == 400)

                # Nor is it a way round the areas. Each of these used to be
                # stored as an ordinary setting, and each is a way for the
                # Settings area to take something it was never given.
                gid = str(GUILD)
                sneaky = {
                    f"guilds.{gid}.applications.forms": [{"label": "x", "accept_role_ids": [ROLE_A]}],
                    f"guilds.{gid}.wipe.armed": True,
                    f"guilds.{gid}.wipe.enabled": True,
                    f"guilds.{gid}.wipe.dry_run": False,
                    "panel.user_areas": {BUILDER: list(AREA_NAMES)},
                    "panel.discord_user_ids": [BUILDER],
                    "panel.require_discord": False,
                    "panel.session_ttl_minutes": 100000,
                    "guild_id": "1",
                    "made.up": 1,
                }
                for path, value in sneaky.items():
                    async with http.post(
                        f"{base}/api/config", headers=builder, json={"updates": {path: value}}
                    ) as r:
                        check(f"the Settings area cannot write {path.replace(gid, '<id>')}",
                              r.status == 400)
                async with http.post(
                    f"{base}/api/config", headers=owner, json={"updates": {"wipe.armed": True}}
                ) as r:
                    check("arming is not a setting, even for an owner", r.status == 400)
                async with http.post(
                    f"{base}/api/config", headers=builder, json={"updates": {"wipe.armed": True}}
                ) as r:
                    check("and is a 403 without the Wipe area", r.status == 403)
                served = fake.cfg.for_guild(GUILD)
                check("none of it was stored",
                      fake.cfg.get("panel.user_areas")[BUILDER]
                      == ["overview", "tickets", "applications", "settings"]
                      and fake.cfg.get("panel.require_discord") is True
                      and fake.cfg.get("panel.discord_user_ids") == [OWNER, QUEUE, BUILDER, NOBODY]
                      and served.get("wipe.armed") is False
                      and served.get("wipe.enabled") is False
                      and served.get("wipe.dry_run") is True
                      and not served.get("applications.forms"))

                # Being an owner is holding every area.
                async with http.post(
                    f"{base}/api/config", headers=builder,
                    json={"updates": {"owner_ids": [OWNER, BUILDER]}},
                ) as r:
                    check("the Settings area cannot make itself an owner", r.status == 403)
                check("and the owner list is as it was", fake.cfg.get("owner_ids") == [OWNER])
                async with http.post(
                    f"{base}/api/config", headers=builder,
                    json={"updates": {"owner_ids": [OWNER], "label": "Renamed"}},
                ) as r:
                    check("an unchanged owner list does not block the rest of a save", r.status == 200)
                check("which is stored", served.get("label") == "Renamed"
                      and fake.cfg.get("owner_ids") == [OWNER])
                async with http.post(
                    f"{base}/api/config", headers=owner, json={"updates": {"owner_ids": [OWNER]}}
                ) as r:
                    check("an owner can save the owner list", r.status == 200)

                # And a setting has to be the kind of thing it is.
                for path, value in (
                    ("tickets.max_open_per_user", "nan"),
                    ("tickets.enabled", "yes"),
                    ("tickets.close_action", "explode"),
                    ("tickets.staff_role_ids", "123"),
                    ("tickets.category_id", "not-an-id"),
                ):
                    async with http.post(
                        f"{base}/api/config", headers=builder, json={"updates": {path: value}}
                    ) as r:
                        check(f"{path} = {value!r} is refused", r.status == 400)
                async with http.post(
                    f"{base}/api/config", headers=builder,
                    json={"updates": {"tickets.staff_role_ids": [ROLE_A], "tickets.max_open_per_user": 3}},
                ) as r:
                    check("a sensible save still goes through", r.status == 200)
                check("with ids as strings, in that server's entry",
                      served.get("tickets.staff_role_ids") == [ROLE_A]
                      and fake.cfg.get("tickets.max_open_per_user") == 3)
                everything = {path: served.get(path) for path in PANEL_SETTINGS}
                async with http.post(
                    f"{base}/api/config", headers=owner, json={"updates": everything}
                ) as r:
                    check("every setting the page shows can be saved back as it came", r.status == 200)

                # ---- building forms: Settings to edit, Roles to hand out roles ----
                form = {"label": "Staff", "questions": ["Why?"], "accept_role_ids": []}
                async with http.post(f"{base}/api/applications/forms", headers=queue, json={"forms": [form]}) as r:
                    check("the queue account cannot change forms", r.status == 403)
                async with http.post(f"{base}/api/applications/forms", headers=builder, json={"forms": [form]}) as r:
                    check("an account with Settings can edit a form", r.status == 200)
                grab = dict(form, id="staff", accept_role_ids=[ROLE_A])
                async with http.post(f"{base}/api/applications/forms", headers=builder, json={"forms": [grab]}) as r:
                    check("but cannot make it hand out a role", r.status == 403)
                check("and nothing was saved",
                      fake.cfg.for_guild(GUILD).get("applications.forms")[0]["accept_role_ids"] == [])
                brand_new = {"label": "Sneaky", "accept_role_ids": [ROLE_A]}
                async with http.post(
                    f"{base}/api/applications/forms", headers=builder, json={"forms": [dict(form, id="staff"), brand_new]}
                ) as r:
                    check("nor slip one in on a new form", r.status == 403)
                async with http.post(f"{base}/api/applications/forms", headers=owner, json={"forms": [grab]}) as r:
                    check("an owner can choose the roles", r.status == 200)
                squat = [{"label": "Staff", "questions": ["Why?"]}, grab]
                async with http.post(f"{base}/api/applications/forms", headers=builder, json={"forms": squat}) as r:
                    body = await r.json()
                    check("a new form of the same name does not take over the id that has the roles",
                          r.status == 200
                          and [f["id"] for f in body["forms"]] == ["staff-2", "staff"]
                          and body["forms"][0]["accept_role_ids"] == []
                          and body["forms"][1]["accept_role_ids"] == [ROLE_A])
                edited = dict(grab, description="now with a description")
                async with http.post(f"{base}/api/applications/forms", headers=builder, json={"forms": [edited]}) as r:
                    check("roles already on a form do not block other edits", r.status == 200)
                more = dict(grab, accept_role_ids=[ROLE_A, ROLE_B])
                async with http.post(f"{base}/api/applications/forms", headers=builder, json={"forms": [more]}) as r:
                    check("adding a second role is still refused", r.status == 403)
                fewer = dict(grab, accept_role_ids=[])
                async with http.post(f"{base}/api/applications/forms", headers=builder, json={"forms": [fewer]}) as r:
                    check("taking a role off is allowed", r.status == 200)
                strip = dict(fewer, remove_role_ids=[ROLE_B])
                async with http.post(f"{base}/api/applications/forms", headers=builder, json={"forms": [strip]}) as r:
                    check("nor can it make a form take a role away from people", r.status == 403)
                check("and that was not saved either",
                      fake.cfg.for_guild(GUILD).get("applications.forms")[0]["remove_role_ids"] == [])
                async with http.post(f"{base}/api/applications/forms", headers=owner, json={"forms": [strip]}) as r:
                    check("an owner can", r.status == 200)
                async with http.post(
                    f"{base}/api/applications/forms", headers=builder,
                    json={"forms": [dict(strip, description="edited again")]},
                ) as r:
                    check("and a role already being taken away does not block other edits", r.status == 200)

                # ---- deciding ----
                cog = fake.cogs["Applications"]
                async with http.post(
                    f"{base}/api/applications/decide", headers=nobody, json={"id": waiting["id"], "decision": "accept"}
                ) as r:
                    check("deciding needs the Applications area", r.status == 403)
                async with http.post(
                    f"{base}/api/applications/decide", headers=queue, json={"id": waiting["id"], "decision": "maybe"}
                ) as r:
                    check("a decision is accept or deny, nothing else", r.status == 400)
                async with http.post(
                    f"{base}/api/applications/decide", headers=queue, json={"id": "x", "decision": "deny"}
                ) as r:
                    check("and has to name an application", r.status == 400)
                for odd in (10 ** 30, float("inf"), True, -1, 0, 1.5e300):
                    async with http.post(
                        f"{base}/api/applications/decide", headers=queue, json={"id": odd, "decision": "deny"}
                    ) as r:
                        check(f"an application id of {odd!r} is a 400, not a crash", r.status == 400)
                check("none of that reached the bot", cog.calls == [])

                # Nobody marks their own homework: an account limited to the
                # queue cannot apply and then accept itself from the panel.
                own = store.create_application(guild_id=GUILD, form_id="staff", form_label="Staff",
                                               applicant_id=int(QUEUE), answers=[])
                for decision in ("accept", "deny"):
                    async with http.post(
                        f"{base}/api/applications/decide", headers=queue,
                        json={"id": own["id"], "decision": decision, "reason": "because"},
                    ) as r:
                        check(f"the queue account cannot {decision} its own application", r.status == 403)
                check("and the bot was never asked",
                      cog.calls == [] and store.application(own["id"])["status"] == "pending")
                async with http.post(
                    f"{base}/api/applications/decide", headers=builder,
                    json={"id": own["id"], "decision": "deny", "reason": "not this time"},
                ) as r:
                    check("somebody else can decide it", r.status == 200)
                mine = store.create_application(guild_id=GUILD, form_id="staff", form_label="Staff",
                                                applicant_id=int(OWNER), answers=[])
                async with http.post(
                    f"{base}/api/applications/decide", headers=owner,
                    json={"id": mine["id"], "decision": "accept"},
                ) as r:
                    check("an account with the Roles area is not stopped, as it could give the role anyway",
                          r.status == 200)
                cog.calls.clear()

                fake.cfg.set("applications.deny_reason_required", True)
                async with http.post(
                    f"{base}/api/applications/decide", headers=queue, json={"id": waiting["id"], "decision": "deny"}
                ) as r:
                    check("a required reason is enforced on the server", r.status == 400 and cog.calls == [])
                async with http.post(
                    f"{base}/api/applications/decide", headers=queue,
                    json={"id": waiting["id"], "decision": "accept", "reason": "welcome"},
                ) as r:
                    body = await r.json()
                    check("the queue account can accept", r.status == 200 and body["application"]["status"] == "accepted")
                    check("and hears what did not go to plan", body["notes"] == ["could not DM the applicant"])
                check("the decision is signed with the Discord account, not a name it typed",
                      cog.calls[-1]["by"] == int(QUEUE) and f"<@{QUEUE}>" in cog.calls[-1]["label"])
                async with http.post(
                    f"{base}/api/applications/decide", headers=owner,
                    json={"id": waiting["id"], "decision": "deny", "reason": "changed my mind"},
                ) as r:
                    check("a decided application cannot be decided again", r.status == 409)
                check("and stays as it was", store.application(waiting["id"])["status"] == "accepted")

                fake.cogs.clear()
                later = store.create_application(guild_id=GUILD, form_id="staff", form_label="Staff",
                                                 applicant_id=43, answers=[])
                async with http.post(
                    f"{base}/api/applications/decide", headers=owner, json={"id": later["id"], "decision": "accept"}
                ) as r:
                    check("with the cog missing, deciding says so instead of half-working", r.status == 503)
                check("and decides nothing", store.application(later["id"])["status"] == "pending")

                # ---- posting a panel, closing a ticket ----
                async with http.post(f"{base}/api/tickets/panel", headers=queue, json={}) as r:
                    check("posting a panel with the bot's cog missing is a clear error", r.status == 503)
                async with http.post(f"{base}/api/tickets/close", headers=nobody, json={"number": 1}) as r:
                    check("closing needs the Tickets area", r.status == 403)
                async with http.post(f"{base}/api/tickets/close", headers=queue, json={"number": 99}) as r:
                    check("closing a ticket that does not exist is a 404", r.status == 404)
                async with http.post(f"{base}/api/tickets/close", headers=queue, json={"number": "x"}) as r:
                    check("and a nonsense number a 400", r.status == 400)
                async with http.post(
                    f"{base}/api/tickets/close", headers=queue, json={"number": 1, "reason": "tidying up"}
                ) as r:
                    check("a ticket whose channel is gone is settled in the records", r.status == 200)
                row = store.ticket_by_number(GUILD, 1)
                check("closed, by the account that asked",
                      row["status"] == "closed" and row["closed_by"] == int(QUEUE))
                check("with the reason kept", row["close_reason"] == "tidying up")
                async with http.post(f"{base}/api/tickets/close", headers=queue, json={"number": 1}) as r:
                    check("closing it twice is refused", r.status == 409)
                for odd in (10 ** 30, float("inf"), True, -1, 0):
                    async with http.post(f"{base}/api/tickets/close", headers=queue, json={"number": odd}) as r:
                        check(f"a ticket number of {odd!r} is a 400, not a crash", r.status == 400)

                # With the cog loaded, a channel missing from the cache is
                # asked after rather than assumed deleted. A thread nobody has
                # written in is archived, and the cache stops listing it.
                tickets_cog = _FakeTickets()
                fake.cogs["Tickets"] = tickets_cog

                def ticket_in(channel_id: int) -> int:
                    number = store.next_ticket_number(GUILD)
                    store.create_ticket(guild_id=GUILD, number=number, opener_id=50 + number,
                                        subject="x", channel_id=channel_id)
                    return number

                in_archive, deleted, unreachable = ticket_in(902), ticket_in(903), ticket_in(904)
                fake.guild.fetchable[902] = SimpleNamespace(id=902)
                fake.guild.fetchable[904] = discord.HTTPException(
                    SimpleNamespace(status=500, reason="Server Error"), "try again later"
                )
                async with http.post(
                    f"{base}/api/tickets/close", headers=queue, json={"number": in_archive, "reason": "done"}
                ) as r:
                    body = await r.json()
                    check("a ticket in an archived thread is closed properly, not written off",
                          r.status == 200 and "note" not in body)
                for _ in range(20):
                    if tickets_cog.closed:
                        break
                    await asyncio.sleep(0.01)
                check("the cog is handed the thread, and who asked",
                      [cid for cid, _ in tickets_cog.closed] == [902]
                      and tickets_cog.closed[0][1].get("closed_by_id") == int(QUEUE)
                      and tickets_cog.closed[0][1].get("reason") == "done")
                async with http.post(f"{base}/api/tickets/close", headers=queue, json={"number": deleted}) as r:
                    check("one Discord says is gone is settled in the records",
                          r.status == 200 and "gone" in (await r.json()).get("note", ""))
                check("as closed", store.ticket_by_number(GUILD, deleted)["status"] == "closed")
                async with http.post(f"{base}/api/tickets/close", headers=queue, json={"number": unreachable}) as r:
                    check("and when Discord cannot be asked, nothing is decided", r.status == 502)
                check("the ticket stays open", store.ticket_by_number(GUILD, unreachable)["status"] == "open")
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        fake.store.close()
    check("the areas now include applications", "applications" in AREA_NAMES)


def test_cogs_when_things_go_wrong() -> None:
    """What only shows up in a busy server: two presses at once, a channel
    that vanished while the bot was off, a message Discord will not take."""
    print("tickets and applications when things go wrong")
    import datetime as dt
    import logging
    from types import SimpleNamespace

    import discord

    from cogs import _ui
    from cogs.applications import DRAFT_TIMEOUT, AnswerModal, Applications, Draft
    from cogs.tickets import Tickets
    from core.config import Config
    from core.storage import Storage

    check("a setting of 'nan' reads as the default", _ui.number("nan", 3.0) == 3.0)
    check("and so does an infinity", _ui.number(float("inf"), 3.0) == 3.0 and _ui.number("-inf") == 0.0)
    check("a real number still reads as itself", _ui.number("2.5") == 2.5 and _ui.number(4) == 4.0)
    check("a mistyped id reads as not set",
          _ui.as_int("12x") is None and _ui.as_int(None) is None and _ui.as_int(float("inf")) is None)
    check("a good id reads as a number", _ui.as_int("700000000000000001") == 700000000000000001)

    GUILD = 700000000000000001
    STAFF, MODS, HELPERS = 800000000000000001, 800000000000000002, 800000000000000003

    def http_error(kind, status, text):
        return kind(SimpleNamespace(status=status, reason=text), text)

    class _Member(discord.Member):
        """Enough of a member for the cogs, which insist on a real one."""

        def __init__(self, uid: int) -> None:  # deliberately not the real __init__
            self._uid = uid
            self.joined_at = None

        id = property(lambda self: self._uid)
        name = property(lambda self: f"user{self._uid}")
        display_name = property(lambda self: f"user{self._uid}")
        mention = property(lambda self: f"<@{self._uid}>")
        roles = property(lambda self: [])
        created_at = property(lambda self: dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc))
        guild_permissions = property(lambda self: discord.Permissions.none())

        def __hash__(self) -> int:
            return hash(self._uid)

        def __eq__(self, other) -> bool:
            return getattr(other, "id", None) == self._uid

        def __str__(self) -> str:
            return f"user{self._uid}"

    class _Channel:
        def __init__(self, cid: int, *, reject_embeds: bool = False) -> None:
            self.id = cid
            self.mention = f"<#{cid}>"
            self.sent: list[dict] = []
            self.reject_embeds = reject_embeds
            self.last_message_id = None

        async def send(self, content=None, *, embed=None, **_kwargs):
            # Discord's own rule: an embed over 6000 characters sinks the message.
            if embed is not None and (self.reject_embeds or len(embed) > 6000):
                raise http_error(discord.HTTPException, 400, "Invalid Form Body")
            self.sent.append({"content": content or "", "embed": embed})
            return SimpleNamespace(id=len(self.sent))

    class _Thread(discord.Thread):
        def __init__(self, cid: int) -> None:  # deliberately not the real __init__
            self.id = cid
            self.sent: list[dict] = []

        async def send(self, content=None, *, embed=None, **_kwargs):
            self.sent.append({"content": content or "", "embed": embed})
            return SimpleNamespace(id=len(self.sent))

    class _Guild:
        id = GUILD
        name = "Test server"

        def __init__(self) -> None:
            self.cached: dict[int, object] = {}
            self.fetchable: dict[int, object] = {}
            self.fetched: list[int] = []

        def get_channel(self, cid):
            return self.cached.get(cid)

        get_channel_or_thread = get_channel

        def get_role(self, _rid):
            return None

        def get_member(self, _uid):
            return None

        async def fetch_channel(self, cid):
            self.fetched.append(cid)
            found = self.fetchable.get(cid)
            if isinstance(found, Exception):
                raise found
            if found is None:
                raise http_error(discord.NotFound, 404, "Unknown Channel")
            return found

    class _Response:
        def __init__(self, *, fail_defer: bool = False, reject_emoji: bool = False) -> None:
            self.sent: list = []
            self.views: list = []
            self.deferred = False
            self.fail_defer = fail_defer
            self.reject_emoji = reject_emoji

        def is_done(self) -> bool:
            return self.deferred or bool(self.sent)

        async def send_message(self, content=None, *, view=None, **_kwargs):
            if self.reject_emoji and view is not None:
                if any(option.emoji for item in view.children for option in item.options):
                    raise http_error(discord.HTTPException, 400, "Invalid emoji")
            self.sent.append(content)
            self.views.append(view)

        async def defer(self, **_kwargs):
            # A real defer is a round trip to Discord. Yielding here is what
            # lets a second press run in the gap, as it would in a server.
            await asyncio.sleep(0)
            if self.fail_defer:
                raise http_error(discord.NotFound, 404, "Unknown interaction")
            self.deferred = True

    class _Followup:
        def __init__(self) -> None:
            self.sent: list = []

        async def send(self, content=None, **_kwargs):
            self.sent.append(content)

    class _Interaction:
        def __init__(self, guild, user, **response) -> None:
            self.guild = guild
            self.user = user
            self.response = _Response(**response)
            self.followup = _Followup()
            self.message = None
            self.channel_id = None

        def said(self) -> str:
            return " | ".join(str(x) for x in self.response.sent + self.followup.sent)

    class _Bot:
        def __init__(self, root: Path, guild) -> None:
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.data_dir = root
            self.guilds = [guild]

    def mentioned(channel) -> set[int]:
        import re
        return {int(found) for found in re.findall(r"<@&([0-9]+)>", channel.sent[0]["content"])}

    async def run(root: Path) -> None:
        guild = _Guild()
        bot = _Bot(root, guild)
        cfg, store = bot.cfg, bot.store
        cfg.ensure_guild(GUILD, "Test server")
        gcfg = cfg.for_guild(GUILD)
        try:
            # ================================================= tickets
            cog = Tickets(bot)
            made: list = []
            next_id = iter(range(900, 2000))

            def channel_maker(kind=_Channel, **extra):
                async def make(_guild, _opener, _name, _ticket_type=None):
                    await asyncio.sleep(0)
                    channel = kind(next(next_id), **extra)
                    made.append(channel)
                    return channel
                return make

            cog._make_ticket_channel = channel_maker()

            # ---- two presses at the same moment, a limit of one
            eager = _Member(1001)
            first, second = _Interaction(guild, eager), _Interaction(guild, eager)
            await asyncio.gather(
                cog.create_ticket(first, None, [("Subject", "help")]),
                cog.create_ticket(second, None, [("Subject", "help")]),
            )
            check("two presses at once open one ticket, not two",
                  store.open_ticket_count(GUILD, 1001) == 1 and len(made) == 1)
            told = sorted([first.said(), second.said()])
            check("one is told where it is and the other why not",
                  told[0].startswith("Opened <#") and "already have 1 open ticket" in told[1])
            check("the ticket knows its channel",
                  store.ticket_by_channel(made[0].id)["status"] == "open")

            # ---- settings that do not add up
            cfg.set("tickets.use_threads", True)
            real = Tickets(bot)          # the real channel maker this time
            lost = _Interaction(guild, _Member(1002))
            await real.create_ticket(lost, None, [])
            check("threads with no channel to put them under is explained, not a crash",
                  "private threads" in lost.said() and lost.response.deferred)
            check("and leaves no ticket behind", store.open_ticket_count(GUILD, 1002) == 0)
            again = _Interaction(guild, _Member(1002))
            await real.create_ticket(again, None, [])
            check("so the person is not locked out by it",
                  "already have" not in again.said())
            cfg.set("tickets.use_threads", False)

            # ---- anything else going wrong while the channel is made
            async def explode(*_args, **_kwargs):
                raise AttributeError("boom")

            cog._make_ticket_channel = explode
            unlucky = _Interaction(guild, _Member(1003))
            await cog.create_ticket(unlucky, None, [])
            check("an unexpected error is reported to the person",
                  "Something went wrong" in unlucky.said())
            check("and leaves no ticket behind either", store.open_ticket_count(GUILD, 1003) == 0)

            # ---- Discord has already given up on the press
            cog._make_ticket_channel = channel_maker()
            before = len(made)
            expired = _Interaction(guild, _Member(1004), fail_defer=True)
            await cog.create_ticket(expired, None, [])
            check("a press Discord gave up on opens nothing",
                  store.open_ticket_count(GUILD, 1004) == 0 and len(made) == before)

            # ---- the opening message is rejected
            cog._make_ticket_channel = channel_maker(reject_embeds=True)
            rejected = _Interaction(guild, _Member(1005))
            await cog.create_ticket(rejected, None, [("Subject", "help")])
            plain = made[-1]
            check("a rejected opening message falls back to a plain one",
                  len(plain.sent) == 1 and plain.sent[0]["embed"] is None
                  and "<@1005>" in plain.sent[0]["content"])
            check("and the person is still told where their ticket is",
                  rejected.said() == f"Opened <#{plain.id}>")
            check("with the ticket on record", store.open_ticket_count(GUILD, 1005) == 1)

            # ---- five long answers under a long greeting
            cfg.set("tickets.greeting", "g" * 5000)
            cog._make_ticket_channel = channel_maker()
            wordy = _Interaction(guild, _Member(1006))
            long_answers = [("Q" * 45, "a" * 1000) for _ in range(5)]
            await cog.create_ticket(wordy, None, long_answers)
            opening = made[-1].sent[0]["embed"]
            check("long answers are trimmed to fit one embed",
                  opening is not None and len(opening) <= 6000 and len(opening.fields) == 6)
            check("and kept in full with the ticket",
                  store.ticket_by_channel(made[-1].id)["answers"][4]["value"] == "a" * 1000)
            cfg.set("tickets.greeting", "Hello {user}")

            # ---- who gets pinged
            cfg.set("tickets.max_open_per_user", 0)
            gcfg.set("tickets.staff_role_ids", [str(STAFF)])
            gcfg.set("tickets.ping_role_ids", [str(MODS)])
            gcfg.set("tickets.types", [
                {"id": "report", "label": "Report a moderator", "staff_role_ids": [str(HELPERS)]},
                {"id": "general", "label": "General"},
            ])
            pinger = _Member(1007)

            async def open_as(type_id):
                await cog.create_ticket(_Interaction(guild, pinger), type_id, [])
                return made[-1]

            check("a type with its own staff pings them, not the server's list",
                  mentioned(await open_as("report")) == {HELPERS})
            check("a type without its own staff pings the server's list",
                  mentioned(await open_as("general")) == {MODS})
            gcfg.set("tickets.ping_role_ids", [])
            check("and with no list, the staff roles", mentioned(await open_as("general")) == {STAFF})
            cfg.set("tickets.ping_staff_on_open", False)
            check("pings off means no role is mentioned", mentioned(await open_as("general")) == set())

            cog._make_ticket_channel = channel_maker(_Thread)
            check("in a thread staff are mentioned anyway, or they could not get in",
                  mentioned(await open_as("general")) == {STAFF})
            cfg.set("tickets.ping_staff_on_open", True)
            gcfg.set("tickets.ping_role_ids", [str(MODS)])
            check("and are added to whoever else is pinged",
                  mentioned(await open_as("general")) == {MODS, STAFF})
            check("but a type's own staff still keeps the server's list out",
                  mentioned(await open_as("report")) == {HELPERS})
            cog._make_ticket_channel = channel_maker()

            # ---- the private "which kind?" menu and a bad emoji
            picky = _Interaction(guild, _Member(1008), reject_emoji=True)
            await cog._ask_which(picky, [
                {"id": "a", "label": "A", "emoji": "\N{TICKET}", "description": ""},
                {"id": "b", "label": "B", "emoji": "", "description": ""},
            ])
            check("a menu Discord rejects for its emoji is sent again without them",
                  len(picky.response.sent) == 1
                  and not any(o.emoji for item in picky.response.views[0].children for o in item.options))

            # ---- tickets whose channel is not where the bot left it
            for row in store.open_tickets(GUILD):
                store.close_ticket(channel_id=row["channel_id"], closed_by=None)

            def ticket_at(channel_id, opener, *, age=0.0):
                ticket_id = store.create_ticket(
                    guild_id=GUILD, number=store.next_ticket_number(GUILD), opener_id=opener,
                    subject="x", channel_id=channel_id,
                )
                if age:
                    with store._lock:
                        store._db.execute(
                            "UPDATE tickets SET created_at = ? WHERE id = ?",
                            (time.time() - age, ticket_id),
                        )
                        store._db.commit()
                return ticket_id

            ticket_at(None, 2001, age=3600)          # never got a channel, long ago
            ticket_at(None, 2002)                    # still being made
            ticket_at(5001, 2003)                    # deleted while the bot was off
            ticket_at(5002, 2004)                    # an archived thread: exists, not cached
            ticket_at(5003, 2005)                    # hidden from the bot
            ticket_at(5004, 2006)                    # an ordinary, cached channel
            archived = _Channel(5002)
            guild.fetchable[5002] = archived
            guild.fetchable[5003] = http_error(discord.Forbidden, 403, "Missing Access")
            guild.cached[5004] = _Channel(5004)

            cfg.set("tickets.auto_close_hours", 0)
            closed_by_sweep: list = []

            async def record_close(channel, **kwargs):
                closed_by_sweep.append((channel.id, kwargs.get("reason")))
                return True

            cog.close_channel = record_close
            await cog._sweep_inactive()
            check("a ticket that never got a channel is cleared away",
                  store.open_ticket_count(GUILD, 2001) == 0)
            check("but not one still being made", store.open_ticket_count(GUILD, 2002) == 1)
            gone = store.ticket_by_channel(5001)
            check("a channel deleted while the bot was off closes its ticket",
                  gone["status"] == "closed" and gone["close_reason"] == "channel deleted")
            check("an archived thread is not mistaken for a deleted one",
                  store.ticket_by_channel(5002)["status"] == "open")
            check("nor is a channel the bot simply cannot see",
                  store.ticket_by_channel(5003)["status"] == "open")
            check("a cached channel is not looked up again", 5004 not in guild.fetched)
            check("and with auto-close off, nothing is closed for being quiet", closed_by_sweep == [])

            cfg.set("tickets.auto_close_hours", 1)
            stale = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=3)
            archived.last_message_id = discord.utils.time_snowflake(stale)
            guild.cached[5004].last_message_id = discord.utils.time_snowflake(
                dt.datetime.now(dt.timezone.utc)
            )
            await cog._sweep_inactive()
            check("auto-close reaches a quiet ticket in an archived thread",
                  [cid for cid, _reason in closed_by_sweep] == [5002])
            cfg.set("tickets.auto_close_hours", 10 ** 300)
            await cog._sweep_inactive()
            check("a silly number of hours does not break the pass", len(closed_by_sweep) == 1)
            cfg.set("tickets.auto_close_hours", 0)

            # ================================================= applications
            apps = Applications(bot)
            review = _Channel(7000)
            posted: list = []

            async def post(_guild, _channel, row, _form, _user):
                await asyncio.sleep(0)
                posted.append(row["id"])
                return SimpleNamespace(id=7000 + len(posted))

            apps._review_channel = lambda _guild, _form: review
            apps._post_for_review = post
            gcfg.set("applications.forms", [
                {"id": "staff", "label": "Staff", "questions": ["Why?"]},
                {"id": "builder", "label": "Builder", "questions": ["What have you built?"]},
            ])

            def draft_for(form_id):
                form = next(f for f in apps.forms_for(GUILD) if f["id"] == form_id)
                draft = Draft(form, apps._questions(form))
                draft.answers = [(form["questions"][0]["label"], "because")]
                return draft

            # ---- the same form sent twice at the same moment
            keen = _Member(3001)
            one, two = _Interaction(guild, keen), _Interaction(guild, keen)
            await asyncio.gather(
                apps.submit(one, draft_for("staff")),
                apps.submit(two, draft_for("staff")),
            )
            check("two copies sent at once make one application",
                  store.pending_application_count(GUILD, 3001) == 1 and len(posted) == 1)
            told = sorted([one.said(), two.said()])
            check("and the second is told one is already waiting",
                  "already have" in told[0] and "has been sent" in told[1])

            # ---- the form changed while it was being filled in
            stale_draft = draft_for("builder")
            closing = draft_for("builder")
            gcfg.set("applications.forms", [
                {"id": "staff", "label": "Staff", "questions": ["Why?"]},
                {"id": "builder", "label": "Builder", "open": False},
            ])
            shut = _Interaction(guild, _Member(3002))
            await apps.submit(shut, closing)
            check("a form closed half-way through is not accepted",
                  "closed right now" in shut.said()
                  and store.pending_application_count(GUILD, 3002) == 0)
            gcfg.set("applications.forms", [{"id": "staff", "label": "Staff", "questions": ["Why?"]}])
            removed = _Interaction(guild, _Member(3003))
            await apps.submit(removed, stale_draft)
            check("nor one deleted half-way through",
                  "no longer offered" in removed.said()
                  and store.pending_application_count(GUILD, 3003) == 0)

            # ---- the review channel cannot be reached
            async def unreachable(*_args, **_kwargs):
                raise OSError("connection reset")

            apps._post_for_review = unreachable
            undelivered = _Interaction(guild, _Member(3004))
            await apps.submit(undelivered, draft_for("staff"))
            check("an application that could not be posted is not left waiting",
                  store.pending_application_count(GUILD, 3004) == 0)
            check("and the applicant is told", "could not be delivered" in undelivered.said())
            apps._post_for_review = post
            retry = _Interaction(guild, _Member(3004))
            await apps.submit(retry, draft_for("staff"))
            check("so they can simply try again", "has been sent" in retry.said())

            check("a page of a form cannot be left open for ever",
                  AnswerModal(apps, draft_for("staff")).timeout == DRAFT_TIMEOUT)
        finally:
            store.close()

    # The cogs log each failure they recover from, which is what they should
    # do in a server and is only noise here, where the failures are staged.
    logging.disable(logging.CRITICAL)
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            asyncio.run(run(Path(tmp)))
    finally:
        logging.disable(logging.NOTSET)


def test_setting_checks() -> None:
    """What the panel's settings endpoint will and will not store."""
    print("what the panel may save as a setting")
    from core.config import (
        GUILD_DEFAULTS,
        GUILD_SCOPED_PATHS,
        PANEL_SETTINGS,
        _leaves,
        setting_problem,
    )

    check("every per-server setting is known as one",
          set(_leaves(GUILD_DEFAULTS)) == set(GUILD_SCOPED_PATHS))
    for path in (
        "wipe.armed", "wipe.password_hash", "panel.password_hash", "panel.user_areas",
        "panel.discord_user_ids", "panel.require_discord", "panel.host", "guild_id",
        "guilds", "tickets.types", "applications.forms",
    ):
        check(f"{path} is not a plain setting", path not in PANEL_SETTINGS)
    for path in (
        "guilds.1.wipe.armed", "guilds.1.applications.forms", "guilds.1.tickets.staff_role_ids",
        "panel.user_areas", "owner_ids.0", "wipe", "",
    ):
        check(f"{path!r} is refused whatever the value", setting_problem(path, True) is not None)
    check("every setting accepts its own default",
          all(setting_problem(path, default) is None for path, default in PANEL_SETTINGS.items()))

    for path, value in (
        ("tickets.max_open_per_user", "nan"),
        ("tickets.max_open_per_user", float("nan")),
        ("tickets.max_open_per_user", float("inf")),
        ("tickets.max_open_per_user", 10 ** 400),
        ("tickets.max_open_per_user", True),
        ("tickets.max_open_per_user", None),
        ("tickets.enabled", 1),
        ("tickets.enabled", "true"),
        ("tickets.greeting", 5),
        ("tickets.greeting", "x" * 4001),
        ("wipe.mode", "nuke"),
        ("tickets.close_action", "explode"),
        ("owner_ids", "123"),
        ("owner_ids", ["12", "x"]),
        ("owner_ids", [True]),
        ("owner_ids", [{"a": 1}]),
        ("log_channel_id", "12a"),
        ("log_channel_id", ["1"]),
        ("log_channel_id", True),
        ("tickets.staff_role_ids", ["²²²"]),
    ):
        check(f"{path} = {str(value)[:12]!a} is refused", setting_problem(path, value) is not None)
    for path, value in (
        ("tickets.max_open_per_user", 3),
        ("tickets.auto_close_hours", 1.5),
        ("tickets.enabled", False),
        ("wipe.mode", "recreate"),
        ("tickets.close_action", "archive"),
        ("owner_ids", ["1357924680135792461", 42]),
        ("log_channel_id", None),
        ("log_channel_id", ""),
        ("log_channel_id", "1357924680135792461"),
        ("tickets.greeting", ""),
    ):
        check(f"{path} = {str(value)[:12]!a} is accepted", setting_problem(path, value) is None)


def test_panel_page() -> None:
    """The page, the script and the stylesheet still fit together.

    None of this needs a browser. It catches the mistakes that only show up
    as a blank tab: an id the script reaches for that the page no longer has,
    or something inline that the panel's own content policy would block.
    """
    print("panel page")
    import re

    static = Path(__file__).resolve().parent / "panel" / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    script = (static / "app.js").read_text(encoding="utf-8")
    css = (static / "style.css").read_text(encoding="utf-8")

    wanted = set(re.findall(r'\$\("([^"]+)"\)', script))
    present = set(re.findall(r'\bid="([^"]+)"', html))
    missing = sorted(wanted - present)
    check("every element the script reaches for exists" + (f" (missing: {missing})" if missing else ""),
          not missing)
    ids = re.findall(r'\bid="([^"]+)"', html)
    check("no id is used twice", len(ids) == len(set(ids)))

    # script-src 'self' and style-src 'self': anything inline is dropped by
    # the browser without a word.
    check("no inline style attributes", not re.search(r'\sstyle\s*=\s*"', html))
    check("no inline event handlers", not re.search(r'\son[a-z]+\s*=\s*"', html))
    check("no inline script", not re.search(r"<script(?![^>]*\bsrc=)", html))
    check("nothing is loaded from another site",
          not re.search(r'(?:src|href)\s*=\s*"(?:https?:)?//', html))
    # innerHTML is only ever given a fixed piece of markup, never anything
    # with a value from the server or a person joined into it.
    built = [
        m.group(2).strip()[:50]
        for m in re.finditer(r"innerHTML\s*(\+?=)\s*([^;]*);", script)
        if m.group(1) == "+=" or not re.fullmatch("\"[^\"]*\"|'[^']*'", m.group(2).strip())
    ]
    check("the script never builds markup from data" + (f" ({built})" if built else ""), not built)
    check("a snowflake is never turned into a number",
          not re.search(r"Number\([^)]*(?:_id|\.id)\b", script))

    tabs = set(re.findall(r'<button class="tab[^"]*" data-view="([^"]+)"', html))
    views = set(re.findall(r'<section class="view" data-view="([^"]+)"', html))
    from panel.server import AREA_NAMES
    # Owner and Stats are the tabs that are not areas: they belong to the
    # owner window, and test_owner_window checks who is shown them.
    check("every area has a tab and a view, and the owner window two more",
          tabs == views == set(AREA_NAMES) | {"owner", "stats"})
    check("only the owner window is shown Stats",
          'if (name === "stats") return !!(state.you && state.you.console);' in script)
    check("only the owner window lets a tab be dragged into a window of its own",
          "tab.draggable = windowed;" in script and "const windowed = !!(state.you && state.you.console);" in script)

    from core.config import PANEL_SETTINGS
    shown = set(re.findall(r'\bpath: "([^"]+)"', script))
    check("the page offers exactly the settings the server will store", shown == set(PANEL_SETTINGS))

    check("the stylesheet's braces balance", css.count("{") == css.count("}"))
    check("motion can be switched off", css.count("prefers-reduced-motion") >= 2)
    for name in ("dialog", "toast", "b-item", "q-row", "seg-btn", "feed-row", "tab-ink", "progress",
                 "rec", "rec-head", "flag-row", "table-people"):
        check(f".{name} is styled", f".{name}" in css)

    # The two lists of dangerous permissions have to agree, or the panel would
    # warn about a role that an accepted application hands out without one.
    from cogs.applications import RISKY_PERMISSIONS as cog_risky
    from panel.server import RISKY_PERMISSIONS as panel_risky
    check("both lists of risky permissions agree", tuple(cog_risky) == tuple(panel_risky))


def test_staff_records_and_roster() -> None:
    """Who handled what is read off the tickets and applications themselves,
    and a record keeps every line that was ever written on it."""
    print("staff records and roster")
    import datetime as dt

    from core import staff
    from core.config import Config
    from core.storage import Storage

    GUILD, ELSEWHERE, EMPTY = 700000000000000001, 700000000000000002, 700000000000000003
    ANA, BEN, CAZ, DEE, OPENER = (900000000000000000 + n for n in range(1, 6))
    STAFF_ROLE = 800000000000000001
    NOW = time.time()
    DAY = 86400.0

    class _Person:
        def __init__(self, uid: int, name: str, bot: bool = False) -> None:
            self.id, self.display_name, self.bot = uid, name, bot

    class _Role:
        def __init__(self, rid: int, name: str, members: list) -> None:
            self.id, self.name, self.members = rid, name, members

    class _Guild:
        def __init__(self, gid: int) -> None:
            self.id = gid
            self.roles: dict[int, _Role] = {}
            self.people: dict[int, _Person] = {}

        def get_role(self, rid):
            return self.roles.get(rid)

        def get_member(self, uid):
            return self.people.get(uid)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        store = Storage(root / "bot.db")
        cfg = Config(root / "config.json")
        cfg.ensure_guild(GUILD, "Test server")
        gcfg = cfg.for_guild(GUILD)
        guild = _Guild(GUILD)

        def backdate(table: str, row_id: int, **fields) -> None:
            with store._lock:
                store._db.execute(
                    f"UPDATE {table} SET {', '.join(f'{k} = ?' for k in fields)} WHERE id = ?",
                    (*fields.values(), row_id),
                )
                store._db.commit()

        def ticket(opener, *, opened, claimed=None, closed=None, guild_id=GUILD) -> int:
            """A ticket with its times in the past. claimed and closed are
            (who, how many days ago)."""
            number = store.next_ticket_number(guild_id)
            tid = store.create_ticket(guild_id=guild_id, number=number, opener_id=opener,
                                      subject="x", channel_id=guild_id % 1000 * 1000 + number)
            fields = {"created_at": NOW - opened * DAY}
            if claimed:
                fields.update(claimed_by=claimed[0],
                              claimed_at=None if claimed[1] is None else NOW - claimed[1] * DAY)
            if closed:
                fields.update(status="closed", closed_by=closed[0], closed_at=NOW - closed[1] * DAY)
            backdate("tickets", tid, **fields)
            return tid

        def application(applicant, *, by=None, status="accepted", days_ago=0.0) -> int:
            row = store.create_application(guild_id=GUILD, form_id="staff", form_label="Staff",
                                           applicant_id=applicant, answers=[])
            if by is not None:
                store.decide_application(row["id"], status=status, decided_by=by)
                backdate("applications", row["id"], decided_at=NOW - days_ago * DAY)
            return row["id"]

        try:
            ticket(OPENER, opened=3, claimed=(ANA, 3), closed=(ANA, 2))     # one ticket, both by Ana
            ticket(OPENER, opened=5, claimed=(ANA, 5), closed=(BEN, 1))     # claimed by one, closed by another
            ticket(OPENER, opened=2, closed=(OPENER, 1))                    # closed by its own opener
            ticket(OPENER, opened=40, claimed=(CAZ, 40), closed=(CAZ, 39))  # outside the month
            ticket(OPENER, opened=4, claimed=(DEE, None))                   # claimed before claims were timed
            ticket(OPENER, opened=1, claimed=(ANA, 1), guild_id=ELSEWHERE)  # another server
            application(OPENER, by=BEN, days_ago=2)
            application(CAZ, by=CAZ, status="withdrawn")                    # withdrew their own
            application(ANA, by=ANA)                                        # decided their own
            application(DEE)                                                # still waiting

            month = store.staff_activity(GUILD, since=NOW - 30 * DAY)
            check("a ticket claimed and closed by one person is handled once",
                  month[ANA]["claimed"] == 2 and month[ANA]["closed"] == 1 and month[ANA]["handled"] == 2)
            check("closing somebody else's claim counts for the closer",
                  month[BEN]["closed"] == 1 and month[BEN]["handled"] == 1 and month[BEN]["claimed"] == 0)
            check("deciding an application counts", month[BEN]["decided"] == 1)
            check("closing your own ticket is not staff work", OPENER not in month)
            check("nor is deciding or withdrawing your own application",
                  month[ANA]["decided"] == 0 and CAZ not in month)
            check("last active is the most recent of any of it",
                  abs(month[ANA]["last"] - (NOW - 2 * DAY)) < 1 and abs(month[BEN]["last"] - (NOW - 1 * DAY)) < 1)
            check("a claim from before claims were timed is dated by the ticket",
                  month[DEE]["claimed"] == 1 and abs(month[DEE]["last"] - (NOW - 4 * DAY)) < 1)
            check("work older than the period is left out of it", CAZ not in month)
            ever = store.staff_activity(GUILD)
            check("but is there for all time", ever[CAZ]["handled"] == 1 and ever[CAZ]["closed"] == 1)
            check("another server's tickets are not counted here",
                  store.staff_activity(ELSEWHERE)[ANA]["claimed"] == 1 and ever[ANA]["claimed"] == 2)

            busy = store.period_counts(GUILD, since=NOW - 7 * DAY)
            check("the week's ticket counts are right",
                  (busy["tickets_opened"], busy["tickets_closed"], busy["tickets_open"]) == (4, 3, 1))
            check("and the application counts, with a withdrawal not a decision",
                  (busy["applications_received"], busy["applications_decided"],
                   busy["applications_waiting"]) == (4, 2, 1))

            # ---- the roster, when the bot cannot see who holds a role
            blind = staff.roster(store, guild, gcfg, days=30, now=NOW, members_visible=False)
            ids = [row["id"] for row in blind["staff"]]
            check("ids on the roster are strings", all(isinstance(i, str) for i in ids))
            check("without the member list, anyone who ever handled something is kept",
                  set(ids) == {str(ANA), str(BEN), str(CAZ), str(DEE)})
            check("busiest first", ids[:2] == [str(ANA), str(BEN)] and ids[-1] == str(CAZ))
            by_id = {row["id"]: row for row in blind["staff"]}
            check("and it does not claim to know who is staff or who has left",
                  all(row["current"] is None and row["in_server"] is None for row in blind["staff"]))
            check("someone with nothing for a fortnight is marked quiet",
                  by_id[str(CAZ)]["quiet"] is True and by_id[str(ANA)]["quiet"] is False)
            check("the totals add up",
                  blind["totals"] == {"staff": 4, "handled": 4, "decided": 1, "strikes": 0,
                                      "quiet": 1, "at_limit": 0})
            check("it says no staff roles are set", blind["roles_set"] is False)
            cfg.set("staff.inactive_days", 0)
            check("quiet can be switched off",
                  not any(r["quiet"] for r in staff.roster(store, guild, gcfg, now=NOW)["staff"]))
            cfg.set("staff.inactive_days", 14)

            # ---- and when it can
            guild.people = {ANA: _Person(ANA, "Ana"), BEN: _Person(BEN, "Ben")}
            guild.roles[STAFF_ROLE] = _Role(
                STAFF_ROLE, "Staff", [guild.people[ANA], guild.people[BEN], _Person(77, "Helper bot", bot=True)]
            )
            gcfg.set("staff.role_ids", [STAFF_ROLE])
            check("staff roles are stored as strings, for that server",
                  gcfg.get("staff.role_ids") == [str(STAFF_ROLE)] and not cfg.get("staff.role_ids"))
            seen = staff.roster(store, guild, gcfg, days=30, now=NOW, members_visible=True)
            by_id = {row["id"]: row for row in seen["staff"]}
            check("role holders are on it by name, and bots are not",
                  by_id[str(ANA)]["name"] == "Ana" and by_id[str(ANA)]["roles"] == ["Staff"] and "77" not in by_id)
            check("someone active who holds no staff role is shown as not staff now",
                  by_id[str(DEE)]["current"] is False and by_id[str(DEE)]["in_server"] is False)
            check("and sorted after the people who are", seen["staff"][-1]["id"] == str(DEE))
            check("and is not counted, nor called quiet",
                  seen["totals"]["staff"] == 2 and by_id[str(DEE)]["quiet"] is False)
            check("with the member list, old activity alone no longer lists anyone", str(CAZ) not in by_id)
            gcfg.set("staff.role_ids", [])
            gcfg.set("tickets.staff_role_ids", [STAFF_ROLE])
            check("with none chosen, the ticket staff are the staff",
                  staff.staff_role_ids(gcfg) == {STAFF_ROLE})
            gcfg.set("tickets.staff_role_ids", [])
            gcfg.set("staff.role_ids", [STAFF_ROLE])

            # ---- the record
            try:
                store.add_staff_record(guild_id=GUILD, user_id=BEN, kind="medal")
                refused = False
            except ValueError:
                refused = True
            check("a made-up kind of record is refused", refused)
            first = store.add_staff_record(guild_id=GUILD, user_id=BEN, kind="strike", detail="late",
                                           user_name="Ben", created_by=ANA, created_label="Ana")
            store.add_staff_record(guild_id=GUILD, user_id=BEN, kind="strike", detail="late again",
                                   user_name="Benjamin", created_by=ANA)
            third = store.add_staff_record(guild_id=GUILD, user_id=BEN, kind="strike", detail="rude")
            store.add_staff_record(guild_id=GUILD, user_id=BEN, kind="note", detail="spoke to him")
            store.add_staff_record(guild_id=ELSEWHERE, user_id=BEN, kind="strike", detail="other server")
            check("a line comes back as it was written",
                  first["kind"] == "strike" and first["detail"] == "late" and first["removed_at"] is None
                  and first["created_by"] == ANA)
            lines = store.staff_records(GUILD, user_id=BEN)
            check("a record reads newest first, one server at a time",
                  [l["detail"] for l in lines] == ["spoke to him", "rude", "late again", "late"])
            check("and can be read one kind at a time",
                  len(store.staff_records(GUILD, kind="strike")) == 3)
            counts = store.staff_record_counts(GUILD)[BEN]
            check("strikes and lines are counted, under the newest name",
                  counts == {"strikes": 3, "strikes_all": 3, "records": 4, "name": "Benjamin"})

            settings = staff.knobs(cfg)
            check("three strikes is the limit until it is changed", settings["strike_limit"] == 3)
            row = {r["id"]: r for r in staff.roster(store, guild, gcfg, now=NOW + 5, members_visible=True)["staff"]}[str(BEN)]
            check("at the limit is flagged", row["strikes"] == 3 and row["at_limit"] is True)

            check("a strike cannot be lifted from another server",
                  store.remove_staff_record(third["id"], guild_id=ELSEWHERE, removed_by=ANA) is None)
            lifted = store.remove_staff_record(third["id"], guild_id=GUILD, removed_by=ANA,
                                               removed_label="Ana", reason="apologised")
            check("lifting marks the line and says who and why",
                  lifted is not None and lifted["removed_at"] and lifted["removed_by"] == ANA
                  and lifted["remove_reason"] == "apologised")
            check("and cannot be done twice",
                  store.remove_staff_record(third["id"], guild_id=GUILD, removed_by=ANA) is None)
            check("the line is still on the record", len(store.staff_records(GUILD, user_id=BEN)) == 4)
            counts = store.staff_record_counts(GUILD)[BEN]
            check("a lifted strike stops counting but is still remembered",
                  counts["strikes"] == 2 and counts["strikes_all"] == 3)

            # ---- strikes that expire
            backdate("staff_records", first["id"], created_at=NOW - 20 * DAY)
            check("with no expiry an old strike still counts",
                  staff.record_counts(store, cfg, GUILD, BEN, now=NOW + 5)["strikes"] == 2)
            cfg.set("staff.strike_expiry_days", 10)
            counted = staff.record_counts(store, cfg, GUILD, BEN, now=NOW + 5)
            check("with one, it stops counting", counted == {"strikes": 1, "strikes_all": 3, "records": 4, "limit": 3})
            settings = staff.knobs(cfg)
            old = store.staff_record(first["id"])
            check("and each line knows whether it counts",
                  staff.strike_counts_now(old, settings, NOW + 5) is False
                  and staff.strike_counts_now(store.staff_record(third["id"]), settings, NOW + 5) is False
                  and staff.strike_counts_now(lines[2], settings, NOW + 5) is True
                  and staff.strike_counts_now(lines[0], settings, NOW + 5) is False)
            cfg.set("staff.strike_expiry_days", 0)

            # ---- settings that were stored wrong still give something usable
            check("days are clamped to something countable",
                  [staff.clean_days(v) for v in ("abc", -5, 99999, True, "7", float("nan"), None, 0)]
                  == [30, 0, 3650, 30, 7, 30, 30, 0])
            cfg.set("staff.report_day", "someday")
            cfg.set("staff.report_hour", 99)
            cfg.set("staff.strike_limit", "lots")
            wrong = staff.knobs(cfg)
            check("a mistyped report day falls back to Sunday", wrong["report_day"] == 6)
            check("an hour past midnight is brought back in", wrong["report_hour"] == 23)
            check("a limit that is not a number is the default", wrong["strike_limit"] == 3)
            cfg.set("staff.report_day", "sunday")
            cfg.set("staff.report_hour", 18)
            cfg.set("staff.strike_limit", 3)

            # ---- when a weekly report falls due
            wednesday = dt.datetime(2026, 12, 9, 12, 0)
            check("the last Sunday at six before a Wednesday",
                  staff.last_due(wednesday, 6, 18) == dt.datetime(2026, 12, 6, 18, 0))
            check("a minute before it is due, the one before",
                  staff.last_due(dt.datetime(2026, 12, 6, 17, 59), 6, 18) == dt.datetime(2026, 11, 29, 18, 0))
            check("and on the dot, that moment",
                  staff.last_due(dt.datetime(2026, 12, 6, 18, 0), 6, 18) == dt.datetime(2026, 12, 6, 18, 0))
            check("it is never in the future",
                  all(staff.last_due(wednesday, day, hour) <= wednesday
                      and wednesday - staff.last_due(wednesday, day, hour) < dt.timedelta(days=7)
                      for day in range(7) for hour in (0, 12, 23)))

            # ---- the report itself
            check("durations are said simply",
                  [staff.how_long(s) for s in (5, 7200, 3 * DAY + 5)] == ["under an hour", "2 h", "3 d"])
            many = [f"line number {n} with some words in it" for n in range(200)]
            fitted = staff.fit(many)
            check("a long list is cut at whole lines and says how many are missing",
                  len(fitted) <= 1024 and fitted.splitlines()[-1].startswith("and ")
                  and fitted.splitlines()[-1].endswith(" more")
                  and int(fitted.splitlines()[-1].split()[1]) == 200 - (len(fitted.splitlines()) - 1))
            check("a short one is left alone", staff.fit(["a", "b"]) == "a\nb")

            gcfg.set("staff.role_ids", [])
            guild.roles.clear()
            data = staff.report(store, guild, gcfg, now=NOW + 5, members_visible=False)
            sections = dict(data["sections"])
            check("the report is titled with its dates", data["title"].startswith("Staff report: "))
            check("its summary gives the week's numbers",
                  "**4** tickets opened and **3** closed" in data["summary"]
                  and "**4** applications received and **2** decided" in data["summary"]
                  and "**1** waiting" in data["summary"])
            check("the most active are listed first, with what they did",
                  sections["Most active"].splitlines()[0].startswith(f"<@{ANA}> - 2 tickets (2 claimed, 1 closed)"))
            check("the idle are listed, and the quiet ones marked",
                  f"<@{CAZ}>" in sections["No activity this week"]
                  and "**(quiet)**" in sections["No activity this week"])
            check("the week's strikes are in it, but not the lifted one or the old one",
                  "late again" in sections["Strikes"] and "rude" not in sections["Strikes"]
                  and "<@%d> - late\n" % BEN not in sections["Strikes"] + "\n")
            for n in range(120):
                store.add_staff_record(guild_id=GUILD, user_id=910000000000000000 + n, kind="strike",
                                       detail="a reason long enough to take up some room " * 3)
            crowded = staff.report(store, guild, gcfg, now=NOW + 10, members_visible=False)
            check("every section fits a Discord embed field however busy the week",
                  all(0 < len(text) <= 1024 for _heading, text in crowded["sections"]))
            check("and the whole report fits one embed",
                  len(crowded["title"]) + len(crowded["summary"])
                  + sum(len(h) + len(t) for h, t in crowded["sections"]) < 5500)
            cfg.ensure_guild(EMPTY, "Empty server")
            empty = staff.report(store, _Guild(EMPTY), cfg.for_guild(EMPTY), now=NOW)
            check("an empty server gets a report that says so",
                  [heading for heading, _text in empty["sections"]] == ["Nobody is on the roster yet"])
        finally:
            store.close()


def test_staff_cog() -> None:
    """The /staff commands: who may use them, on whom, and what happens when
    Discord says no part-way through."""
    print("staff commands")
    import datetime as dt
    from types import SimpleNamespace

    import discord

    from cogs.staff import RETRY_WINDOW, Staff
    from core.config import Config
    from core.storage import Storage

    GUILD, ELSEWHERE = 700000000000000001, 700000000000000002
    OWNER, BOSS, LEAD, MOD, HELPER, OUTSIDER, GONE = (900000000000000000 + n for n in range(1, 8))
    R_MANAGER, R_SENIOR, R_STAFF, R_BOT, R_NITRO = (800000000000000000 + n for n in range(1, 6))
    LOG_CHANNEL, REPORT_CHANNEL = 600000000000000001, 600000000000000002

    def http_error(kind, status, text):
        return kind(SimpleNamespace(status=status, reason=text), text)

    class _Role:
        def __init__(self, rid, name, position, *, managed=False, default=False) -> None:
            self.id, self.name, self.position, self.managed = rid, name, position, managed
            self._default = default
            self.members: list = []

        def is_default(self) -> bool:
            return self._default

        def __lt__(self, other):
            return self.position < other.position

        def __ge__(self, other):
            return self.position >= other.position

    EVERYONE = _Role(GUILD, "@everyone", 0, default=True)

    class _Member(discord.Member):
        def __init__(self, uid, guild, name, *, roles=(), perms=None, bot=False) -> None:
            self._uid = uid                       # deliberately not the real __init__
            self.guild = guild
            self._name = name
            self._held = list(roles)
            self._perms = perms or discord.Permissions.none()
            self._is_bot = bot
            self.inbox: list = []
            self.dms_open = True
            self.role_error: Exception | None = None

        id = property(lambda self: self._uid)
        name = property(lambda self: self._name)
        display_name = property(lambda self: self._name)
        mention = property(lambda self: f"<@{self._uid}>")
        bot = property(lambda self: self._is_bot)
        roles = property(lambda self: [EVERYONE, *self._held])
        top_role = property(lambda self: max([EVERYONE, *self._held], key=lambda r: r.position))
        guild_permissions = property(lambda self: self._perms)

        def __hash__(self) -> int:
            return hash(self._uid)

        def __eq__(self, other) -> bool:
            return getattr(other, "id", None) == self._uid

        async def send(self, content=None, *, embed=None, **_kwargs):
            if not self.dms_open:
                raise http_error(discord.Forbidden, 403, "Cannot send messages to this user")
            self.inbox.append(embed)

        async def add_roles(self, *roles, reason=None):
            if self.role_error:
                raise self.role_error
            self._held.extend(r for r in roles if r not in self._held)

        async def remove_roles(self, *roles, reason=None):
            if self.role_error:
                raise self.role_error
            self._held = [r for r in self._held if r not in roles]

    class _Channel:
        def __init__(self, cid, name) -> None:
            self.id, self.name = cid, name
            self.sent: list[dict] = []
            self.error: Exception | None = None

        async def send(self, content=None, *, embed=None, allowed_mentions=None, **_kwargs):
            if self.error:
                raise self.error
            self.sent.append({"content": content, "embed": embed, "mentions": allowed_mentions})

    class _Guild:
        id = GUILD
        name = "Test *server*"
        owner_id = OWNER

        def __init__(self) -> None:
            self.members: dict[int, _Member] = {}
            self.roles: dict[int, _Role] = {}
            self.channels: dict[int, _Channel] = {}
            self.me = None

        def get_member(self, uid):
            return self.members.get(uid)

        async def fetch_member(self, uid):
            raise http_error(discord.NotFound, 404, "Unknown Member")

        def get_role(self, rid):
            return self.roles.get(rid)

        def get_channel(self, cid):
            return self.channels.get(cid)

    class _Audit:
        def __init__(self) -> None:
            self.events: list[tuple[str, dict]] = []

        def write(self, event, **fields) -> None:
            self.events.append((event, fields))

        def named(self, event) -> list[dict]:
            return [fields for name, fields in self.events if name == event]

    class _Reply:
        def __init__(self) -> None:
            self.sent: list[dict] = []
            self.deferred = False

        def is_done(self) -> bool:
            return self.deferred or bool(self.sent)

        async def send_message(self, content=None, **kwargs):
            self.sent.append({"content": content, **kwargs})

        async def defer(self, **_kwargs):
            self.deferred = True

    class _Interaction:
        def __init__(self, guild, user) -> None:
            self.guild, self.user = guild, user
            self.response = _Reply()
            self.followup = SimpleNamespace(send=self._follow)
            self.after: list[dict] = []

        async def _follow(self, content=None, **kwargs):
            self.after.append({"content": content, **kwargs})

        def replies(self) -> list[dict]:
            return self.response.sent + self.after

        def said(self) -> str:
            out = []
            for reply in self.replies():
                out.append(str(reply.get("content") or ""))
                embed = reply.get("embed")
                if embed is not None:
                    out.append(str(embed.title or ""))
                    out.append(str(embed.description or ""))
                    out.extend(f"{f.name}: {f.value}" for f in embed.fields)
                    out.append(str(embed.footer.text or ""))
            return " | ".join(out)

        def private(self) -> bool:
            return bool(self.replies()) and all(r.get("ephemeral") is True for r in self.replies())

    def embed_text(embed) -> str:
        return " | ".join(
            [str(embed.title or ""), str(embed.description or "")]
            + [f"{f.name}: {f.value}" for f in embed.fields]
        )

    async def run(root: Path) -> None:
        guild = _Guild()
        manager_role = _Role(R_MANAGER, "Staff manager", 30)
        senior = _Role(R_SENIOR, "Senior", 20)
        staff_role = _Role(R_STAFF, "Staff", 10)
        bot_role = _Role(R_BOT, "Goobers", 25)
        nitro = _Role(R_NITRO, "Server Booster", 5, managed=True)
        guild.roles = {r.id: r for r in (manager_role, senior, staff_role, bot_role, nitro, EVERYONE)}

        owner = _Member(OWNER, guild, "Owner", perms=discord.Permissions.all())
        boss = _Member(BOSS, guild, "Boss", roles=[manager_role],
                       perms=discord.Permissions(manage_roles=True))
        lead = _Member(LEAD, guild, "Lead", roles=[senior])
        mod = _Member(MOD, guild, "Mod", roles=[staff_role])
        helper = _Member(HELPER, guild, "Helper", roles=[staff_role])
        outsider = _Member(OUTSIDER, guild, "Outsider")
        robot = _Member(555, guild, "Robot", bot=True)
        me = _Member(999, guild, "Goobers", roles=[bot_role], perms=discord.Permissions(manage_roles=True))
        guild.me = me
        guild.members = {m.id: m for m in (owner, boss, lead, mod, helper, outsider, robot, me)}
        log_channel = _Channel(LOG_CHANNEL, "staff-log")
        report_channel = _Channel(REPORT_CHANNEL, "staff-reports")
        guild.channels = {LOG_CHANNEL: log_channel, REPORT_CHANNEL: report_channel}

        cfg = Config(root / "config.json")
        cfg.ensure_guild(GUILD, "Test server")
        gcfg = cfg.for_guild(GUILD)
        gcfg.set("staff.role_ids", [R_STAFF, R_SENIOR])
        gcfg.set("staff.manager_role_ids", [R_MANAGER, R_SENIOR])
        gcfg.set("staff.log_channel_id", LOG_CHANNEL)
        store = Storage(root / "bot.db")
        audit = _Audit()
        bot = SimpleNamespace(cfg=cfg, store=store, audit=audit, guilds=[guild], members_intent=False)
        cog = Staff(bot)

        async def call(command, user, *args, **kwargs) -> _Interaction:
            interaction = _Interaction(guild, user)
            await command.callback(cog, interaction, *args, **kwargs)
            return interaction

        try:
            # ---- who may use what
            check("staff roles make someone staff", cog.is_staff(mod) and not cog.is_staff(outsider))
            check("manager roles make someone a manager", cog.is_manager(lead) and not cog.is_manager(mod))
            check("and so does Manage Server", cog.is_manager(owner))
            said = (await call(cog.staff_stats, outsider)).said()
            check("someone who is not staff is turned away", "Staff only" in said)
            turned = await call(cog.staff_strike, mod, helper, "no")
            check("staff who are not managers cannot give strikes",
                  "Only staff managers" in turned.said() and turned.private())
            check("and nothing was written", store.staff_records(GUILD) == [])
            cfg.set("staff.enabled", False)
            check("switched off, even the owner is told so",
                  "turned off" in (await call(cog.staff_strike, owner, helper, "x")).said())
            cfg.set("staff.enabled", True)

            # ---- a strike
            done = await call(cog.staff_strike, lead, helper, "Ignored a ticket for a day")
            check("a manager can give one, and is told where it stands",
                  "Strike recorded" in done.said() and "strike 1 of 3" in done.said()
                  and "line #1" in done.said() and done.private())
            line = store.staff_records(GUILD, user_id=HELPER)[0]
            check("it is on the record with who gave it",
                  line["kind"] == "strike" and line["created_by"] == LEAD and line["created_label"] == "Lead"
                  and line["user_name"] == "Helper")
            check("they are told by DM, with the reason and the count",
                  len(helper.inbox) == 1 and "given a strike" in embed_text(helper.inbox[0])
                  and "Ignored a ticket" in embed_text(helper.inbox[0]) and "1 of 3" in embed_text(helper.inbox[0]))
            check("the server's name cannot break the DM's formatting",
                  "Test \\*server\\*" in embed_text(helper.inbox[0]))
            check("it is announced in the staff log, pinging nobody",
                  len(log_channel.sent) == 1 and "**Strike** for <@%d> by <@%d>" % (HELPER, LEAD)
                  in embed_text(log_channel.sent[0]["embed"])
                  and log_channel.sent[0]["mentions"] is not None
                  and not log_channel.sent[0]["mentions"].users and not log_channel.sent[0]["mentions"].roles)
            check("and it is in the audit log", audit.named("staff.strike")[0]["user_id"] == str(HELPER))

            # ---- only downwards
            for who, target, words in (
                (lead, lead, "yourself"),
                (lead, owner, "server owner"),
                (lead, boss, "not below yours"),
                (lead, robot, "Bots do not have"),
            ):
                refused = await call(cog.staff_strike, who, target, "x")
                check(f"{who.display_name} cannot strike {target.display_name}", words in refused.said())
            check("none of those was written", len(store.staff_records(GUILD)) == 1)
            check("the owner can strike a manager",
                  "Strike recorded" in (await call(cog.staff_strike, owner, boss, "example")).said())

            # ---- promotions that change a role
            refused = await call(cog.staff_promote, lead, helper, senior, None)
            check("giving a role through the bot needs Manage Roles yourself",
                  "Manage Roles" in refused.said() and senior not in helper.roles)
            refused = await call(cog.staff_promote, boss, helper, manager_role, None)
            check("and the role has to be below your own", "below your own" in refused.said())
            refused = await call(cog.staff_promote, boss, helper, None, None)
            check("a promotion with no role and no note says nothing, so is refused",
                  "Choose a role" in refused.said())
            before = len(store.staff_records(GUILD))
            me._perms = discord.Permissions.none()
            refused = await call(cog.staff_promote, boss, helper, senior, None)
            check("without Manage Roles the bot says so and writes nothing",
                  "I do not have Manage Roles" in refused.said() and len(store.staff_records(GUILD)) == before)
            me._perms = discord.Permissions(manage_roles=True)
            bot_role.position = 15
            refused = await call(cog.staff_promote, boss, helper, senior, None)
            check("a role above the bot's own is explained", "at or above my own role" in refused.said())
            bot_role.position = 25
            refused = await call(cog.staff_promote, owner, helper, nitro, None)
            check("an integration's role cannot be handed out", "belongs to an integration" in refused.said())
            refused = await call(cog.staff_promote, owner, helper, EVERYONE, None)
            check("nor can @everyone", "@everyone" in refused.said())
            helper.role_error = http_error(discord.Forbidden, 403, "Missing Permissions")
            refused = await call(cog.staff_promote, boss, helper, senior, None)
            check("if Discord refuses the role, no promotion is written down",
                  "Discord refused" in refused.said() and len(store.staff_records(GUILD)) == before)
            helper.role_error = http_error(discord.HTTPException, 500, "Server Error")
            refused = await call(cog.staff_promote, boss, helper, senior, None)
            check("nor if Discord fails", "Discord rejected" in refused.said()
                  and len(store.staff_records(GUILD)) == before)
            helper.role_error = None

            helper.inbox.clear()
            done = await call(cog.staff_promote, boss, helper, senior, "Well earned")
            line = store.staff_records(GUILD, user_id=HELPER)[0]
            check("a promotion gives the role and records it",
                  senior in helper.roles and line["kind"] == "promotion" and line["role_id"] == R_SENIOR
                  and line["role_name"] == "Senior" and "Promotion recorded" in done.said())
            check("the DM says which role", "Role given: Senior" in embed_text(helper.inbox[0])
                  and "Well earned" in embed_text(helper.inbox[0]))
            done = await call(cog.staff_demote, boss, helper, senior, None)
            check("a demotion takes it away again",
                  senior not in helper.roles and "Demotion recorded" in done.said()
                  and store.staff_records(GUILD, user_id=HELPER)[0]["kind"] == "demotion")
            done = await call(cog.staff_promote, lead, mod, None, "Now covers weekends")
            check("a promotion can be only words, which needs no Manage Roles",
                  "Promotion recorded" in done.said() and store.staff_records(GUILD, user_id=MOD)[0]["role_id"] is None)

            # ---- notes
            helper.inbox.clear()
            announced = len(log_channel.sent)
            done = await call(cog.staff_note, lead, helper, "Asked for fewer weekend shifts")
            check("a note is written", "Note added" in done.said()
                  and store.staff_records(GUILD, user_id=HELPER)[0]["kind"] == "note")
            check("and is neither sent to them nor announced",
                  helper.inbox == [] and len(log_channel.sent) == announced)
            check("a manager can keep a note on someone above them",
                  "Note added" in (await call(cog.staff_note, lead, boss, "Hard to reach")).said())

            # ---- DMs closed, the limit, and people who have left
            helper.dms_open = False
            done = await call(cog.staff_strike, lead, helper, "Second time")
            check("closed DMs are reported, and the strike still stands",
                  "could not be told by DM" in done.said() and "strike 2 of 3" in done.said())
            helper.dms_open = True
            done = await call(cog.staff_strike, lead, helper, "Third time")
            check("the third strike says they are at the limit", "at the limit" in done.said())
            cfg.set("staff.dm_on_record", False)
            helper.inbox.clear()
            await call(cog.staff_strike, owner, helper, "Not sent")
            check("with DMs switched off nothing is sent", helper.inbox == [])
            cfg.set("staff.dm_on_record", True)

            row, notes = await cog.add_record(guild, GONE, "strike", detail="left on bad terms",
                                              actor_name="Panel person")
            check("someone who has left can still have a line written",
                  row is not None and row["created_label"] == "Panel person"
                  and any("not in this server" in n for n in notes))
            row, notes = await cog.add_record(guild, GONE, "promotion", role=senior, actor_name="Panel person")
            check("but not a role change", row is None and "not in this server" in notes[0])
            row, notes = await cog.add_record(guild, HELPER, "medal", detail="x")
            check("an unknown kind is refused", row is None)
            row, notes = await cog.add_record(guild, HELPER, "strike", detail="   ")
            check("a strike with no reason is refused", row is None and "needs a reason" in notes[0])
            row, notes = await cog.add_record(guild, HELPER, "note", detail="")
            check("and a note with no text", row is None and "needs some text" in notes[0])

            # ---- lifting
            strikes = [l for l in store.staff_records(GUILD, user_id=HELPER, kind="strike")]
            target = strikes[-1]["id"]            # the first one given
            own = store.add_staff_record(guild_id=GUILD, user_id=LEAD, kind="strike", detail="for the test")
            refused = await call(cog.staff_lift, lead, own["id"], None)
            check("a manager cannot lift a strike of their own",
                  "your own record" in refused.said() and store.staff_record(own["id"])["removed_at"] is None)
            done = await call(cog.staff_lift, owner, own["id"], "was a test")
            check("someone with Manage Server can", "lifted" in done.said())
            helper.inbox.clear()
            before_log = len(log_channel.sent)
            done = await call(cog.staff_lift, lead, target, "Made up for it")
            check("lifting a strike says so, tells them and announces it",
                  f"Strike #{target}" in done.said() and len(helper.inbox) == 1
                  and "lifted" in embed_text(helper.inbox[0]) and "Made up for it" in embed_text(helper.inbox[0])
                  and "Strike lifted" in embed_text(log_channel.sent[-1]["embed"])
                  and len(log_channel.sent) == before_log + 1)
            check("and is audited", audit.named("staff.strike_lifted")[-1]["record"] == target)
            again = await call(cog.staff_lift, lead, target, None)
            check("it cannot be lifted twice", "already been removed" in again.said())
            check("a line that does not exist is said to be missing",
                  "no such line" in (await call(cog.staff_lift, lead, 99999, None)).said())
            foreign = store.add_staff_record(guild_id=ELSEWHERE, user_id=HELPER, kind="strike", detail="x")
            check("and so is one from another server",
                  "no such line" in (await call(cog.staff_lift, owner, foreign["id"], None)).said()
                  and store.staff_record(foreign["id"])["removed_at"] is None)
            promo = [l for l in store.staff_records(GUILD, user_id=HELPER) if l["kind"] == "promotion"][0]
            done = await call(cog.staff_lift, lead, promo["id"], None)
            check("removing a promotion leaves the role alone and says so",
                  "removed" in done.said() and "role itself was left" in done.said())

            # ---- reading
            mine = await call(cog.staff_history, helper, None)
            check("someone can read their own record", "Record: Helper" in mine.said() and "Third time" in mine.said())
            check("with lifted strikes marked", "*(lifted)*" in mine.said())
            check("but not the notes kept about them", "weekend shifts" not in mine.said())
            theirs = await call(cog.staff_history, lead, helper)
            check("a manager sees the notes too", "weekend shifts" in theirs.said() and theirs.private())
            check("staff cannot read each other's records",
                  "not other people's" in (await call(cog.staff_history, mod, helper)).said())
            check("or each other's numbers",
                  "not other people" in (await call(cog.staff_stats, mod, helper, 30)).said())
            claimed = store.create_ticket(guild_id=GUILD, number=1, opener_id=OUTSIDER,
                                          subject="x", channel_id=1)
            store.claim_ticket(claimed, MOD)
            stats = await call(cog.staff_stats, mod, None, 30)
            check("their own numbers are shown", "Mod: the last 30 days" in stats.said()
                  and "Tickets handled: 1" in stats.said() and "Claimed: 1" in stats.said())
            roster = await call(cog.staff_roster, lead, 30)
            check("a manager can list the roster",
                  "Staff roster: the last 30 days" in roster.said() and f"<@{MOD}> - 1 tickets" in roster.said())
            check("the roster is managers only",
                  "Only staff managers" in (await call(cog.staff_roster, mod, 30)).said())

            # ---- the report
            ok, why = await cog.send_report(guild)
            check("with no channel chosen there is no report, and it says why",
                  ok is False and "No report channel" in why)
            gcfg.set("staff.report_channel_id", 123456789012345678)
            ok, why = await cog.send_report(guild)
            check("a channel that has gone is explained", ok is False and "no longer exists" in why)
            gcfg.set("staff.report_channel_id", REPORT_CHANNEL)
            report_channel.error = http_error(discord.Forbidden, 403, "Missing Permissions")
            ok, why = await cog.send_report(guild)
            check("and one the bot cannot post in", ok is False and "#staff-reports" in why)
            check("a report that was not posted is not marked as sent",
                  store.get_meta(f"staff.report.{GUILD}") is None)
            report_channel.error = None
            ok, name = await cog.send_report(guild)
            sent = report_channel.sent[-1]
            check("a report can be posted on demand", ok is True and name == "staff-reports")
            check("as one embed that fits, pinging nobody",
                  sent["embed"] is not None and len(sent["embed"]) < 6000
                  and sent["embed"].title.startswith("Staff report") and not sent["mentions"].users)
            check("and it is remembered", float(store.get_meta(f"staff.report.{GUILD}")) > 0)

            # ---- the weekly schedule. A Sunday in the past, so "now" in
            # here is always earlier than the clock a posted report is stamped with.
            key = f"staff.report.{GUILD}"
            sunday = dt.datetime(2026, 11, 29, 18, 5)
            due = dt.datetime(2026, 11, 29, 18, 0).timestamp()

            def forget() -> None:
                with store._lock:
                    store._db.execute("DELETE FROM meta WHERE key = ?", (key,))
                    store._db.commit()

            forget()
            posted_before = len(report_channel.sent)
            check("the first pass after a channel is chosen only starts the clock",
                  await cog.reports_due(sunday) == [] and len(report_channel.sent) == posted_before
                  and store.get_meta(key) is not None)
            store.set_meta(key, repr(due - 30 * 86400))
            check("nor is a report posted late after the bot was off for weeks",
                  await cog.reports_due(sunday) == [] and len(report_channel.sent) == posted_before)
            store.set_meta(key, repr(due - 86400))
            check("a report that has fallen due is posted",
                  await cog.reports_due(sunday) == [GUILD] and len(report_channel.sent) == posted_before + 1)
            check("once", await cog.reports_due(sunday) == [] and len(report_channel.sent) == posted_before + 1)
            store.set_meta(key, repr(due - 86400))
            check("not before its hour",
                  await cog.reports_due(dt.datetime(2026, 11, 29, 17, 55)) == [])
            cfg.set("staff.report_enabled", False)
            check("and not at all when switched off", await cog.reports_due(sunday) == [])
            cfg.set("staff.report_enabled", True)
            cfg.set("staff.report_day", "monday")
            check("the day can be changed",
                  await cog.reports_due(sunday) == []
                  and await cog.reports_due(dt.datetime(2026, 11, 30, 18, 5)) == [GUILD])
            cfg.set("staff.report_day", "sunday")

            store.set_meta(key, repr(due - 86400))
            report_channel.error = http_error(discord.HTTPException, 500, "Server Error")
            check("a report Discord would not take is tried again later",
                  await cog.reports_due(sunday) == [] and float(store.get_meta(key)) == due - 86400
                  and audit.named("staff.report_failed") == [])
            late = sunday + dt.timedelta(seconds=RETRY_WINDOW + 600)
            check("and given up on after a few hours, with a line in the audit log",
                  await cog.reports_due(late) == [] and float(store.get_meta(key)) > due
                  and len(audit.named("staff.report_failed")) == 1)
            report_channel.error = None
        finally:
            store.close()

    import logging
    logging.disable(logging.CRITICAL)
    try:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            asyncio.run(run(Path(tmp)))
    finally:
        logging.disable(logging.NOTSET)


def test_staff_panel() -> None:
    """The Staff tab's endpoints: who may read the roster, who may write on a
    record, and that nobody keeps their own."""
    print("staff in the panel")
    import socket
    from types import SimpleNamespace

    import discord
    from aiohttp import ClientSession

    from cogs.staff import Staff
    from core.config import PANEL_SETTINGS, Config
    from core.security import hash_secret
    from core.storage import Storage
    from panel.server import Panel, area_for_path

    for path in ("/api/staff", "/api/staff/member", "/api/staff/record",
                 "/api/staff/record/remove", "/api/staff/report"):
        check(f"{path} sits behind staff", area_for_path(path) == "staff")
    check("every staff setting is one the panel may store",
          {p for p in PANEL_SETTINGS if p.startswith("staff.")} == {
              "staff.enabled", "staff.dm_on_record", "staff.strike_limit", "staff.strike_expiry_days",
              "staff.inactive_days", "staff.report_enabled", "staff.report_day", "staff.report_hour",
              "staff.role_ids", "staff.manager_role_ids", "staff.report_channel_id", "staff.log_channel_id",
          })
    check("where backups are kept is not a panel setting",
          not any(p.startswith("backups.") for p in PANEL_SETTINGS))

    GUILD = 700000000000000001
    OWNER = "1357924680135792461"
    LEAD = "987654321098765432"        # staff, nothing else
    RANKER = "555555555555555555"      # staff and roles
    BUILDER = "666666666666666666"     # staff and settings
    NOBODY = "444444444444444444"      # overview only
    BEN, CAZ = 900000000000000002, 900000000000000003
    R_SENIOR, R_BOT = 800000000000000002, 800000000000000004
    REPORTS = 600000000000000002

    class _Role:
        def __init__(self, rid, name, position) -> None:
            self.id, self.name, self.position, self.managed = rid, name, position, False
            self.members: list = []

        def is_default(self) -> bool:
            return False

    class _Member:
        bot = False

        def __init__(self, uid, name, roles=()) -> None:
            self.id, self.display_name = uid, name
            self.roles = list(roles)
            self.inbox: list = []
            self.guild_permissions = discord.Permissions(manage_roles=True)

        @property
        def top_role(self):
            return max(self.roles, key=lambda r: r.position)

        async def send(self, content=None, *, embed=None, **_kwargs):
            self.inbox.append(embed)

        async def add_roles(self, *roles, reason=None):
            self.roles.extend(roles)

        async def remove_roles(self, *roles, reason=None):
            self.roles = [r for r in self.roles if r not in roles]

    class _Channel:
        id, name = REPORTS, "staff-reports"

        def __init__(self) -> None:
            self.sent: list = []

        async def send(self, content=None, *, embed=None, **_kwargs):
            self.sent.append(embed)

    class _FakeGuild:
        id = GUILD
        name = "Test server"
        owner_id = int(OWNER)
        member_count = 3
        text_channels: list = []

        def __init__(self) -> None:
            self.senior = _Role(R_SENIOR, "Senior", 20)
            self.me = _Member(999, "Goobers", [_Role(R_BOT, "Goobers", 25)])
            self.ben = _Member(BEN, "Ben")
            self.channel = _Channel()
            self.fetched: list[int] = []

        def get_member(self, uid):
            return self.ben if int(uid) == BEN else None

        async def fetch_member(self, uid):
            self.fetched.append(int(uid))
            if int(uid) == CAZ:
                return SimpleNamespace(id=CAZ, display_name="Caz")
            raise discord.NotFound(SimpleNamespace(status=404, reason="Not Found"), "Unknown Member")

        def get_role(self, rid):
            return self.senior if int(rid) == R_SENIOR else None

        def get_channel(self, cid):
            return self.channel if int(cid) == REPORTS else None

    class _FakeBot:
        application_id = 111222333444555666
        members_intent = False

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
            root = Path(self._tmp.name)
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.vote import PurgeVoteStore
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "bot.db")
            self.audit = _NullAudit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root
            self.guild = _FakeGuild()
            self.guilds = [self.guild]
            self.user = None
            self.latency = 0.0
            self.cogs: dict = {}

        def get_guild(self, gid):
            return self.guild if int(gid) == GUILD else None

        def get_cog(self, name):
            return self.cogs.get(name)

    fake = _FakeBot()
    panel = Panel(fake)
    PASSWORD = "a-long-enough-test-password"
    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", True)
    fake.cfg.set("panel.discord_user_ids", [OWNER, LEAD, RANKER, BUILDER, NOBODY])
    fake.cfg.set("panel.user_areas", {
        LEAD: ["overview", "staff"],
        RANKER: ["overview", "staff", "roles"],
        BUILDER: ["overview", "staff", "settings"],
        NOBODY: ["overview"],
    })
    fake.cfg.set("owner_ids", [OWNER])
    fake.cfg.set("guild_id", str(GUILD))
    fake.cfg.ensure_guild(GUILD, "Test server")
    fake.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    base = f"http://127.0.0.1:{fake.cfg.get('panel.port')}"
    store = fake.store
    served = fake.cfg.for_guild(GUILD)

    tid = store.create_ticket(guild_id=GUILD, number=1, opener_id=42, subject="x", channel_id=901)
    store.claim_ticket(tid, BEN)
    tid = store.create_ticket(guild_id=GUILD, number=2, opener_id=42, subject="x", channel_id=902)
    store.claim_ticket(tid, CAZ)

    async def login(http, uid, name):
        grant = panel._oauth_grants.issue(id=uid, name=name)
        async with http.post(f"{base}/api/login", json={"password": PASSWORD, "auth": grant}) as r:
            return {"Authorization": f"Bearer {(await r.json()).get('token')}"}

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                owner = await login(http, OWNER, "owner")
                lead = await login(http, LEAD, "lead")
                ranker = await login(http, RANKER, "ranker")
                builder = await login(http, BUILDER, "builder")
                nobody = await login(http, NOBODY, "nobody")

                async def post(path, who, body):
                    async with http.post(f"{base}{path}", headers=who, json=body) as r:
                        try:
                            return r.status, await r.json()
                        except Exception:  # noqa: BLE001 - an error page is not JSON
                            return r.status, {}

                # ---- reading the roster
                async with http.get(f"{base}/api/staff", headers=lead) as r:
                    body = await r.json()
                    rows = {row["id"]: row for row in body["staff"]}
                    check("an account with the Staff area can read the roster",
                          r.status == 200 and set(rows) == {str(BEN), str(CAZ)})
                    check("ids reach the browser as strings",
                          all(isinstance(row["id"], str) for row in body["staff"]))
                    check("someone the bot has cached is named", rows[str(BEN)]["name"] == "Ben"
                          and rows[str(BEN)]["in_server"] is True)
                    check("someone it has not is looked up, a few at a time",
                          rows[str(CAZ)]["name"] == "Caz" and rows[str(CAZ)]["in_server"] is True
                          and fake.guild.fetched == [CAZ])
                    check("it counts what they handled",
                          rows[str(BEN)]["claimed"] == 1 and rows[str(BEN)]["handled"] == 1)
                    check("it says what this account may not do",
                          body["can_configure"] is False and body["can_change_roles"] is False)
                    check("and what the page needs to explain",
                          body["members_visible"] is False and body["roles_set"] is False
                          and body["loaded"] is False and body["report"]["channel_set"] is False)
                    check("the period defaults to a month", body["days"] == 30)
                async with http.get(f"{base}/api/staff", headers=lead) as r:
                    await r.json()
                    check("a name is remembered rather than asked for twice", fake.guild.fetched == [CAZ])
                for asked, got in (("7", 7), ("0", 0), ("abc", 30), ("-4", 0), ("99999999", 3650), ("1e400", 30)):
                    async with http.get(f"{base}/api/staff", headers=lead, params={"days": asked}) as r:
                        check(f"days={asked} is read as {got}", r.status == 200 and (await r.json())["days"] == got)
                async with http.get(f"{base}/api/staff", headers=builder) as r:
                    check("an account with Settings is told it can reconfigure",
                          (await r.json())["can_configure"] is True)
                async with http.get(f"{base}/api/staff", headers=ranker) as r:
                    check("and one with Roles that it can change roles",
                          (await r.json())["can_change_roles"] is True)
                for path in ("/api/staff", f"/api/staff/member?id={BEN}"):
                    async with http.get(f"{base}{path}", headers=nobody) as r:
                        check(f"{path.split('?')[0]} is refused without its area", r.status == 403)
                    async with http.get(f"{base}{path}") as r:
                        check(f"{path.split('?')[0]} is refused without a session", r.status == 401)
                for path in ("/api/staff/record", "/api/staff/record/remove", "/api/staff/report"):
                    status, _ = await post(path, nobody, {"user_id": str(BEN), "kind": "note", "detail": "x", "id": 1})
                    check(f"{path} is refused without its area", status == 403)

                # ---- one person
                async with http.get(f"{base}/api/staff/member", headers=lead, params={"id": str(BEN)}) as r:
                    body = await r.json()
                    check("a record can be opened",
                          r.status == 200 and body["member"] == {"id": str(BEN), "name": "Ben",
                                                                 "in_server": True, "roles": []})
                    check("with their numbers for the week, the month and all time",
                          body["activity"]["week"]["claimed"] == 1 and body["activity"]["all"]["handled"] == 1
                          and set(body["activity"]) == {"week", "month", "all"})
                    check("an empty record is empty, with the limit shown",
                          body["records"] == [] and body["counts"] == {"strikes": 0, "strikes_all": 0,
                                                                        "records": 0, "limit": 3})
                    check("it is not their own", body["is_you"] is False)
                async with http.get(f"{base}/api/staff/member", headers=lead, params={"id": LEAD}) as r:
                    check("their own record is marked as theirs", (await r.json())["is_you"] is True)
                for bad in ("abc", "12", "1" * 25, "", "9" * 14, "12345678901234567x", "1e18", "-123456789012345678"):
                    async with http.get(f"{base}/api/staff/member", headers=lead, params={"id": bad}) as r:
                        check(f"member id {bad!r} is refused", r.status == 400)

                # ---- writing, before the staff system is loaded
                status, body = await post("/api/staff/record", lead,
                                          {"user_id": str(BEN), "kind": "strike", "detail": "late"})
                check("with the staff system not loaded, nothing can be written", status == 503)
                fake.cogs["Staff"] = Staff(fake)
                async with http.get(f"{base}/api/staff", headers=lead) as r:
                    check("once it is, the page is told", (await r.json())["loaded"] is True)

                # ---- writing
                status, body = await post("/api/staff/record", lead,
                                          {"user_id": str(BEN), "kind": "strike", "detail": "  late twice  "})
                check("the Staff area can give a strike",
                      status == 200 and body["record"]["kind"] == "strike" and body["record"]["detail"] == "late twice"
                      and body["record"]["counts"] is True)
                check("the answer says where they stand", any("strike 1 of 3" in n for n in body["notes"]))
                check("ids in it are strings",
                      body["record"]["user_id"] == str(BEN) and body["record"]["created_by"] == LEAD)
                strike_id = body["record"]["id"]
                line = store.staff_record(strike_id)
                check("it is recorded against the account that gave it",
                      line["created_by"] == int(LEAD) and line["created_label"] == "lead")
                check("and they were told", len(fake.guild.ben.inbox) == 1)

                for label, payload in (
                    ("a made-up kind", {"user_id": str(BEN), "kind": "medal", "detail": "x"}),
                    ("no kind", {"user_id": str(BEN), "detail": "x"}),
                    ("a strike with no reason", {"user_id": str(BEN), "kind": "strike"}),
                    ("a reason that is not text", {"user_id": str(BEN), "kind": "strike", "detail": ["x"]}),
                    ("a reason too long to keep", {"user_id": str(BEN), "kind": "strike", "detail": "x" * 1001}),
                    ("a user id that is not one", {"user_id": "ben", "kind": "strike", "detail": "x"}),
                    ("a user id sent as true", {"user_id": True, "kind": "strike", "detail": "x"}),
                    ("no user id", {"kind": "strike", "detail": "x"}),
                    ("a promotion that says nothing", {"user_id": str(BEN), "kind": "promotion"}),
                ):
                    status, _ = await post("/api/staff/record", lead, payload)
                    check(f"{label} is refused", status == 400)
                check("and none of it was written", len(store.staff_records(GUILD)) == 1)

                # ---- a role change takes the Roles area as well
                promote = {"user_id": str(BEN), "kind": "promotion", "role_id": str(R_SENIOR)}
                status, body = await post("/api/staff/record", lead, promote)
                check("the Staff area alone cannot change a role",
                      status == 403 and "Roles area" in body["error"] and fake.guild.senior not in fake.guild.ben.roles)
                status, _ = await post("/api/staff/record", ranker, {**promote, "role_id": "800000000000000099"})
                check("a role that is not in the server is a 404", status == 404)
                status, _ = await post("/api/staff/record", ranker, {**promote, "role_id": "senior"})
                check("and so is one that is not an id", status == 404)
                status, body = await post("/api/staff/record", ranker, promote)
                check("with Roles as well, the promotion gives the role",
                      status == 200 and fake.guild.senior in fake.guild.ben.roles
                      and body["record"]["role_id"] == str(R_SENIOR) and body["record"]["role_name"] == "Senior")
                status, body = await post("/api/staff/record", lead,
                                          {"user_id": str(BEN), "kind": "promotion", "detail": "Now a trainer"})
                check("a promotion in words only needs just the Staff area",
                      status == 200 and body["record"]["role_id"] is None)
                status, body = await post("/api/staff/record", lead,
                                          {"user_id": str(BEN), "kind": "strike", "detail": "x",
                                           "role_id": str(R_SENIOR)})
                check("a role sent with a strike is ignored, not acted on",
                      status == 200 and body["record"]["role_id"] is None)
                status, body = await post("/api/staff/record", lead,
                                          {"user_id": "900000000000000077", "kind": "note", "detail": "applied twice"})
                check("a note can be kept on someone who is not in the server", status == 200)

                # ---- nobody keeps their own record
                status, body = await post("/api/staff/record", lead,
                                          {"user_id": LEAD, "kind": "promotion", "detail": "I deserve it"})
                check("an account cannot write on its own record",
                      status == 403 and "own staff record" in body["error"]
                      and store.staff_records(GUILD, user_id=int(LEAD)) == [])
                status, body = await post("/api/staff/record", owner,
                                          {"user_id": LEAD, "kind": "strike", "detail": "from the owner"})
                check("an owner can write on anyone's", status == 200)
                own_strike = body["record"]["id"]
                status, body = await post("/api/staff/record/remove", lead, {"id": own_strike, "reason": "nah"})
                check("and an account cannot lift a strike of its own",
                      status == 403 and store.staff_record(own_strike)["removed_at"] is None)
                status, body = await post("/api/staff/record", owner,
                                          {"user_id": OWNER, "kind": "note", "detail": "owners are owners"})
                check("an owner is trusted with their own, as everywhere", status == 200)

                # ---- lifting
                status, body = await post("/api/staff/record/remove", lead,
                                          {"id": strike_id, "reason": "  made up for it  "})
                check("a strike can be lifted, with a reason",
                      status == 200 and body["record"]["removed_at"] and body["record"]["remove_reason"] == "made up for it"
                      and body["record"]["removed_by"] == LEAD and body["record"]["counts"] is False)
                status, _ = await post("/api/staff/record/remove", lead, {"id": strike_id})
                check("but only once", status == 409)
                status, _ = await post("/api/staff/record/remove", lead, {"id": 99999})
                check("a line that does not exist is a 404", status == 404)
                foreign = store.add_staff_record(guild_id=GUILD + 1, user_id=BEN, kind="strike", detail="x")
                status, _ = await post("/api/staff/record/remove", owner, {"id": foreign["id"]})
                check("and so is one from another server",
                      status == 404 and store.staff_record(foreign["id"])["removed_at"] is None)
                for bad in ("abc", None, True, 0, -1, "1e400", [1]):
                    status, _ = await post("/api/staff/record/remove", lead, {"id": bad})
                    check(f"line id {bad!r} is refused", status == 400)

                async with http.get(f"{base}/api/staff/member", headers=lead, params={"id": str(BEN)}) as r:
                    body = await r.json()
                    kinds = [(rec["kind"], rec["removed_at"] is not None) for rec in body["records"]]
                    check("the record shows every line, newest first, lifted ones included",
                          kinds == [("strike", False), ("promotion", False), ("promotion", False), ("strike", True)])
                    check("with who wrote each", body["records"][0]["created_name"] == "lead"
                          and body["records"][-1]["removed_name"] == "lead")
                    check("and the counts that follow from it",
                          body["counts"]["strikes"] == 1 and body["counts"]["strikes_all"] == 2
                          and body["counts"]["records"] == 4)

                # ---- the report
                status, body = await post("/api/staff/report", lead, {})
                check("with no channel there is no report, and the reason comes back",
                      status == 400 and "No report channel" in body["error"])
                served.set("staff.report_channel_id", REPORTS)
                status, body = await post("/api/staff/report", lead, {})
                check("with one, it is posted",
                      status == 200 and body == {"ok": True, "channel": "staff-reports"}
                      and len(fake.guild.channel.sent) == 1)
                async with http.get(f"{base}/api/staff", headers=lead) as r:
                    report = (await r.json())["report"]
                    check("and the page is told when",
                          report["channel_set"] is True and report["enabled"] is True and report["last"] > 0
                          and report["day"] == "sunday" and report["hour"] == 18)

                # ---- settings
                status, _ = await post("/api/config", lead, {"updates": {"staff.strike_limit": 5}})
                check("the Staff area cannot change the staff settings", status == 403)
                status, _ = await post("/api/config", builder, {"updates": {
                    "staff.strike_limit": 5, "staff.report_day": "friday", "staff.report_hour": 9,
                    "staff.role_ids": [str(R_SENIOR)], "staff.log_channel_id": str(REPORTS),
                }})
                check("an account with Settings can", status == 200)
                check("the rules are shared and the roles are that server's",
                      fake.cfg.get("staff.strike_limit") == 5 and fake.cfg.get("staff.report_day") == "friday"
                      and served.get("staff.role_ids") == [str(R_SENIOR)]
                      and served.get("staff.log_channel_id") == str(REPORTS)
                      and not fake.cfg.get("staff.role_ids"))
                for path, value in (
                    ("staff.report_day", "someday"),
                    ("staff.report_day", 3),
                    ("staff.report_hour", "noon"),
                    ("staff.strike_limit", "nan"),
                    ("staff.enabled", "yes"),
                    ("staff.role_ids", "123"),
                    ("staff.report_channel_id", "not-an-id"),
                    ("backups.keep_days", 1),
                    ("backups.enabled", False),
                ):
                    status, _ = await post("/api/config", builder, {"updates": {path: value}})
                    check(f"{path} = {value!r} is refused", status == 400)
                check("and the backups are still on", fake.cfg.get("backups.enabled") is True
                      and fake.cfg.get("backups.keep_days") == 14)
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        fake.store.close()


def test_backups() -> None:
    """The nightly copy of the settings, the database and the audit log."""
    print("nightly backups")
    import datetime as dt
    import json as jsonlib
    import sqlite3
    from types import SimpleNamespace

    from cogs.backup import UPDATE_RESULT, Backup
    from core import backup
    from core.config import Config
    from core.storage import Storage

    night = dt.datetime(2026, 12, 5, 4, 10)

    class _Audit:
        def __init__(self) -> None:
            self.events: list[tuple[str, dict]] = []

        def write(self, event, **fields) -> None:
            self.events.append((event, fields))

        def named(self, event) -> list[dict]:
            return [fields for name, fields in self.events if name == event]

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        data = root / "data"
        data.mkdir()
        cfg = Config(root / "config.json")
        cfg.set("label", "the real settings")
        cfg.save()
        (root / ".env").write_text("DISCORD_TOKEN=not-a-real-token\n", encoding="utf-8")
        (data / "audit.jsonl").write_text('{"event": "one"}\n', encoding="utf-8")
        store = Storage(data / "bot.db")
        try:
            # Written and left in the write-ahead log, as it would be in a
            # running bot: a plain file copy would miss this row.
            store.set_meta("written.just.now", "yes")
            folder = backup.nightly_dir(data)

            check("nothing is due before four in the morning",
                  backup.is_due(folder, dt.datetime(2026, 12, 5, 3, 59)) is False)
            check("after four, with none made, it is", backup.is_due(folder, night) is True)

            made = backup.snapshot(root / "config.json", data, now=night)
            day = folder / "2026-12-05"
            check("a backup is a folder named for the day",
                  made["day"] == "2026-12-05" and Path(made["path"]) == day and day.is_dir())
            check("holding the settings, the database and the audit log",
                  sorted(p.name for p in day.iterdir()) == ["audit.jsonl", "bot.db", "config.json"]
                  and made["files"] == ["config.json", "bot.db", "audit.jsonl"] and made["bytes"] > 0)
            check("and never the token", not list(folder.rglob(".env*")))
            check("the settings are copied exactly",
                  (day / "config.json").read_bytes() == (root / "config.json").read_bytes())
            copy = sqlite3.connect(day / "bot.db")
            try:
                row = copy.execute("SELECT value FROM meta WHERE key = 'written.just.now'").fetchone()
            finally:
                copy.close()
            check("the database copy has rows written a moment ago, while it was open",
                  row is not None and row[0] == "yes")
            check("the live database was not disturbed", store.get_meta("written.just.now") == "yes")
            check("no half-made folder is left", not [p for p in folder.iterdir() if p.name.endswith(".partial")])
            check("once made, it is not due again that day",
                  backup.is_due(folder, dt.datetime(2026, 12, 5, 23, 0)) is False)
            check("and is the next", backup.is_due(folder, dt.datetime(2026, 12, 6, 4, 0)) is True)
            check("the newest backup can be asked for", backup.latest(folder) == dt.date(2026, 12, 5))

            # ---- when it cannot be made
            broken = root / "broken"
            (broken / "data").mkdir(parents=True)
            (broken / "data" / "bot.db").write_text("this is not a database", encoding="utf-8")
            try:
                backup.snapshot(broken / "config.json", broken / "data", now=night)
                failed = False
            except Exception:  # noqa: BLE001
                failed = True
            leftovers = list(backup.nightly_dir(broken / "data").iterdir())
            check("a database that cannot be read fails the backup", failed)
            check("and leaves no folder that looks like one", leftovers == [])
            empty = root / "empty"
            (empty / "data").mkdir(parents=True)
            try:
                backup.snapshot(empty / "config.json", empty / "data", now=night)
                failed = False
            except RuntimeError:
                failed = True
            check("with nothing to copy it says so rather than making an empty one", failed)

            # ---- old ones are cleared out
            for n in range(1, 20):
                (folder / (night.date() - dt.timedelta(days=n)).isoformat()).mkdir()
            (folder / "notes").mkdir()
            (folder / "2026-11-01.partial").mkdir()
            (folder / "2026-12-05.partial").mkdir()
            removed = backup.prune(folder, 14, now=night)
            kept = backup.days(folder)
            check("fourteen days are kept", len(kept) == 14 and kept[0] == dt.date(2026, 11, 22)
                  and kept[-1] == dt.date(2026, 12, 5) and len(removed) == 6)
            check("a folder that is not a backup is left alone", (folder / "notes").is_dir())
            check("a half-made one from another day is cleared, today's is not",
                  not (folder / "2026-11-01.partial").exists() and (folder / "2026-12-05.partial").is_dir())
            check("keeping zero days deletes nothing", backup.prune(folder, 0, now=night) == [])
            far = night + dt.timedelta(days=400)
            backup.prune(folder, 14, now=far)
            check("the newest backup is kept however old it is", backup.days(folder) == [dt.date(2026, 12, 5)])
            check("and by then the half-made one is old enough to clear",
                  not (folder / "2026-12-05.partial").exists())

            # ---- the cog
            audit = _Audit()
            bot = SimpleNamespace(cfg=cfg, audit=audit, data_dir=data)
            cog = Backup(bot)

            async def run() -> None:
                check("the cog makes nothing when today's exists", await cog.run_due(night) is None)
                tomorrow = dt.datetime(2026, 12, 6, 4, 30)
                made = await cog.run_due(tomorrow)
                check("and makes the next day's when it falls due",
                      made is not None and (folder / "2026-12-06" / "bot.db").is_file())
                check("which goes in the audit log",
                      audit.named("backup.made")[0]["day"] == "2026-12-06"
                      and audit.named("backup.made")[0]["files"] == ["config.json", "bot.db", "audit.jsonl"])
                check("once", await cog.run_due(tomorrow) is None and len(audit.named("backup.made")) == 1)

                cfg.set("backups.enabled", False)
                later = dt.datetime(2026, 12, 7, 5, 0)
                check("switched off in config.json, none is made",
                      await cog.run_due(later) is None and not (folder / "2026-12-07").exists())
                cfg.set("backups.enabled", True)

                real = backup.snapshot

                def fails(*_args, **_kwargs):
                    raise OSError("the disk is full")

                import logging
                backup.snapshot = fails
                logging.disable(logging.CRITICAL)
                try:
                    first = await cog.run_due(later)
                    second = await cog.run_due(later + dt.timedelta(minutes=30))
                finally:
                    backup.snapshot = real
                    logging.disable(logging.NOTSET)
                check("a failed backup is reported, not raised", first is None and second is None)
                check("and audited once a day, not every half hour",
                      len(audit.named("backup.failed")) == 1
                      and "disk is full" in audit.named("backup.failed")[0]["error"])
                check("and made as soon as it can be", await cog.run_due(later) is not None)

            asyncio.run(run())

            for stored, want in ((14, 14), (0, 1), (9999, 365), ("lots", 14), (True, 14), (None, 14)):
                cfg.set("backups.keep_days", stored)
                check(f"keep_days of {stored!r} is read as {want}", cog.settings() == (True, want))
            cfg.set("backups.keep_days", 14)

            # ---- the note an update leaves for the audit log
            result = data / UPDATE_RESULT
            check("with no update to report, nothing is written",
                  cog.note_update() is None and audit.named("update.installed") == [])
            result.write_text(jsonlib.dumps({
                "outcome": "installed", "version": "2026-12-05T21:30:00", "previous": "",
                "bundle": "goobers-update-x.zip", "changed": 9, "added": 4, "removed": 0,
            }), encoding="utf-8")
            noted = cog.note_update()
            entry = audit.named("update.installed")
            check("an installed update is written to the audit log",
                  noted is not None and len(entry) == 1 and entry[0]["version"] == "2026-12-05T21:30:00"
                  and entry[0]["changed"] == 9 and entry[0]["bundle"] == "goobers-update-x.zip")
            check("once, and the note is cleared", not result.exists() and cog.note_update() is None
                  and len(audit.named("update.installed")) == 1)
            result.write_text(jsonlib.dumps({"outcome": "rolled_back", "reason": "the self-test failed"}),
                              encoding="utf-8")
            cog.note_update()
            check("an update that was put back is recorded with its reason",
                  audit.named("update.rolled_back")[0]["reason"] == "the self-test failed")
            for junk in ("not json", "[1, 2]", jsonlib.dumps({"outcome": "exploded"})):
                result.write_text(junk, encoding="utf-8")
                before = len(audit.events)
                check(f"a note reading {junk[:12]!r} is cleared without a word",
                      cog.note_update() is None or len(audit.events) == before)
                check("and does not come back", not result.exists() and len(audit.events) == before)
        finally:
            store.close()


def test_owner_window() -> None:
    """The owner window: who the panel takes for it, what only it may do, and
    how it is opened. Nothing here opens a browser or touches the real data."""
    print("owner window")
    import datetime as dt
    import json as jsonlib
    import os
    import re
    import shutil
    import socket
    import sqlite3
    from types import SimpleNamespace

    import discord
    from aiohttp import ClientSession

    import tray
    import update
    import window
    from cogs.backup import Backup
    from core import backup, console
    from core.config import DEFAULTS, PANEL_SETTINGS, Config
    from core.security import hash_secret
    from core.storage import Storage
    from panel import owner as owner_module
    from panel.server import AREA_NAMES, Panel, area_for_path

    here = Path(__file__).resolve().parent

    # ---- is this request from this PC
    plain = {"Accept": "*/*", "User-Agent": "x"}
    for host, peer in (("127.0.0.1:8787", "127.0.0.1"), ("localhost:8787", "::1"),
                       ("[::1]:8787", "::1"), ("LOCALHOST", "::ffff:127.0.0.1")):
        check(f"{host} from {peer} is this PC", console.is_direct(host, plain, peer) is True)
    for host, peer in (("bot.example.ts.net", "127.0.0.1"), ("127.0.0.1:8787", "100.64.0.9"),
                       ("127.0.0.1:8787", None), (None, "127.0.0.1"), ("", "127.0.0.1"),
                       ("127.0.0.1.evil.example", "127.0.0.1"), ("localhost.evil.example:8787", "::1")):
        check(f"{host!r} from {peer!r} is not", console.is_direct(host, plain, peer) is False)
    for header in ("X-Forwarded-For", "x-forwarded-host", "X-Forwarded-Anything", "Forwarded", "Via",
                   "X-Real-IP", "Tailscale-User-Login", "Tailscale-Funnel-Request", "CF-Connecting-IP",
                   "True-Client-IP"):
        check(f"a request carrying {header} came through a proxy",
              console.is_direct("127.0.0.1:8787", {**plain, header: "1"}, "127.0.0.1") is False)

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        data = Path(tmp)

        # ---- the ticket
        secret = console.make_ticket(data, now=1000.0)
        on_disk = (data / console.TICKET_FILE).read_text(encoding="utf-8")
        check("the ticket's secret is never written down", secret not in on_disk and len(secret) >= 40)
        check("a wrong ticket is refused", console.spend_ticket(data, "guess", now=1001.0) is False)
        check("and does not use up the real one", (data / console.TICKET_FILE).is_file())
        check("an empty one is refused", console.spend_ticket(data, "", now=1001.0) is False)
        check("the real ticket works", console.spend_ticket(data, secret, now=1002.0) is True)
        check("once", console.spend_ticket(data, secret, now=1003.0) is False)
        secret = console.make_ticket(data, now=1000.0)
        check("and not after a minute and a half",
              console.spend_ticket(data, secret, now=1000.0 + console.TICKET_TTL + 1) is False
              and not (data / console.TICKET_FILE).exists())
        (data / console.TICKET_FILE).write_text("not json", encoding="utf-8")
        check("a ticket file that cannot be read lets nobody in",
              console.spend_ticket(data, "", now=1000.0) is False
              and console.spend_ticket(data, "not json", now=1000.0) is False)

        # ---- the key
        check("with no key, none is accepted", console.check_key(data, "anything") is False
              and console.has_key(data) is False)
        key = console.new_key(data, now=5000.0)
        check("the key's hash is stored, not the key",
              key not in (data / console.KEY_FILE).read_text(encoding="utf-8") and console.has_key(data))
        check("the key works, and keeps working", console.check_key(data, key, now=5001.0) is True
              and console.check_key(data, key, now=5002.0) is True)
        check("a wrong key does not", console.check_key(data, key + "x", now=5001.0) is False
              and console.check_key(data, "", now=5001.0) is False)
        check("a key used within the month is kept alive by it",
              console.check_key(data, key, now=5000.0 + console.KEY_TTL - 60) is True
              and console.check_key(data, key, now=5000.0 + console.KEY_TTL + 86400) is True)
        check("a key left unused for a month is forgotten",
              console.check_key(data, key, now=5000.0 + 3 * console.KEY_TTL) is False
              and console.has_key(data) is False)
        second = console.new_key(data)
        first_again = console.new_key(data)
        check("a new key replaces the old one", console.check_key(data, second) is False
              and console.check_key(data, first_again) is True)
        console.forget_key(data)
        console.forget_key(data)             # twice: forgetting nothing is not an error
        check("a forgotten key is gone", console.check_key(data, first_again) is False)

        # ---- words for the tray
        check("with nothing asked, the tray is told nothing", console.take_tray_command(data) == "")
        console.ask_tray(data, "restart", now=100.0)
        check("the tray reads what was asked", console.take_tray_command(data, now=101.0) == "restart")
        check("once", console.take_tray_command(data, now=102.0) == "")
        console.ask_tray(data, "stop", now=100.0)
        check("a word left a long time ago is not obeyed",
              console.take_tray_command(data, now=100.0 + console.COMMAND_TTL + 1) == ""
              and not (data / console.TRAY_COMMAND).exists())
        for junk in ("not json", '{"do": "format", "at": 100}', '{"do": "stop"}', "[]"):
            (data / console.TRAY_COMMAND).write_text(junk, encoding="utf-8")
            check(f"a word file reading {junk[:16]!r} is cleared and ignored",
                  console.take_tray_command(data, now=100.0) == ""
                  and not (data / console.TRAY_COMMAND).exists())
        try:
            console.ask_tray(data, "format")
            refused = False
        except ValueError:
            refused = True
        check("the tray is only ever asked for what it knows how to do", refused)
        check("everyone agrees on how the tray is found",
              console.TRAY_MUTEX == tray.MUTEX_NAME == update.TRAY_MUTEX)

    # ---- backups: listing, and putting one back
    night = dt.datetime(2026, 12, 5, 4, 10)
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        data = root / "data"
        data.mkdir()
        config_path = root / "config.json"
        cfg = Config(config_path)
        cfg.set("label", "as it was")
        cfg.save()
        (data / "audit.jsonl").write_text('{"event": "one"}\n', encoding="utf-8")
        store = Storage(data / "bot.db")
        store.set_meta("when", "before")
        backup.snapshot(config_path, data, now=night)
        # Dated well ahead: a nightly backup is dated by when its files were
        # written, which is the moment this test runs.
        made = backup.snapshot_now(config_path, data, now=dt.datetime(2031, 1, 2, 9, 30, 15))
        check("a backup made by hand has an id of its own",
              made["id"] == "manual/20310102-093015" and (data / "backups" / "manual" / "20310102-093015").is_dir())
        rows = backup.catalogue(data)
        check("both kinds are listed, newest first",
              [r["id"] for r in rows] == ["manual/20310102-093015", "nightly/2026-12-05"]
              and [r["kind"] for r in rows] == ["manual", "nightly"])
        check("with what each holds and how big it is",
              all(r["files"] == ["config.json", "bot.db", "audit.jsonl"] and r["bytes"] > 0 for r in rows))
        check("a backup is found by its id", backup.find(data, "nightly/2026-12-05") is not None)
        for ident in ("../config.json", "nightly/../../", "manual/..", "nightly/2026-12-05/../..",
                      "C:/Windows", "nightly\\2026-12-05", "nightly/2026-13-99x", "", None, 5,
                      "manual/20310102-093015/bot.db", "before-restore/nope", "update-", "nightly/"):
            check(f"nothing is found for {ident!r}", backup.find(data, ident) is None)
        state = backup.inspect(data / "backups" / "nightly" / "2026-12-05")
        check("a good backup passes its check",
              state["settings"] is True and state["database"] is True and state["problems"] == [])

        for kwargs, why in (
            ({"settings": False, "database": False}, "choose"),
            ({"settings": True, "database": True, "ident": "nightly/1999-01-01"}, "not there"),
        ):
            ident = kwargs.pop("ident", "nightly/2026-12-05")
            try:
                backup.stage_restore(data, ident, **kwargs)
                said = ""
            except ValueError as exc:
                said = str(exc)
            check(f"a restore that cannot be done is refused ({why})", why in said)
        check("and nothing is left waiting", backup.pending_restore(data) is None)

        def label() -> str:
            # Read off the file: this is a key of the test's own, which the
            # bot's settings would not hand back.
            return jsonlib.loads(config_path.read_text(encoding="utf-8")).get("label")

        # Things move on after the backup...
        cfg.set("label", "changed since")
        cfg.save()
        store.set_meta("when", "after")
        store.close()
        live_config = config_path.read_bytes()

        # ...and then the backup is put back.
        staged = backup.stage_restore(data, "nightly/2026-12-05", settings=True, database=True,
                                      by="the owner window", now=dt.datetime(2026, 12, 6, 10, 0))
        check("a restore is lined up, not done on the spot",
              staged["id"] == "nightly/2026-12-05" and backup.pending_restore(data) == staged
              and config_path.read_bytes() == live_config)
        check("it can be called off", backup.cancel_restore(data) is True
              and backup.pending_restore(data) is None and backup.cancel_restore(data) is False)
        check("with nothing lined up, starting the bot restores nothing",
              backup.apply_pending_restore(config_path, data) is None)

        backup.stage_restore(data, "nightly/2026-12-05", settings=True, database=True, by="the owner window")
        done = backup.apply_pending_restore(config_path, data, now=dt.datetime(2026, 12, 6, 10, 5, 0))
        check("at the next start the backup is put back",
              done is not None and done["outcome"] == "restored" and done["id"] == "nightly/2026-12-05")
        check("the settings are the backup's", label() == "as it was")
        conn = sqlite3.connect(data / "bot.db")
        try:
            value = conn.execute("SELECT value FROM meta WHERE key = 'when'").fetchone()[0]
            healthy = conn.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            conn.close()
        check("and so is the database", value == "before" and healthy == "ok")
        saved = backup.find(data, done.get("saved"))
        check("what was replaced was copied aside first",
              saved is not None and done["saved"] == "before-restore/20261206-100500"
              and jsonlib.loads((saved / "config.json").read_text(encoding="utf-8"))["label"] == "changed since")
        conn = sqlite3.connect(saved / "bot.db")
        try:
            value = conn.execute("SELECT value FROM meta WHERE key = 'when'").fetchone()[0]
        finally:
            conn.close()
        check("database included, down to the last thing written", value == "after")
        check("that copy is itself something to restore from",
              "before-restore/20261206-100500" in [r["id"] for r in backup.catalogue(data)])
        check("it is done once", backup.pending_restore(data) is None
              and backup.apply_pending_restore(config_path, data) is None)

        # The note it leaves is written to the audit log by the cog.
        class _Audit:
            def __init__(self) -> None:
                self.events: list[tuple[str, dict]] = []

            def write(self, event, **fields) -> None:
                self.events.append((event, fields))

            def tail(self, limit: int = 0):
                return []

            def named(self, event) -> list[dict]:
                return [fields for name, fields in self.events if name == event]

        audit = _Audit()
        cog = Backup(SimpleNamespace(cfg=Config(config_path), audit=audit, data_dir=data))
        cog.note_restore()
        entry = audit.named("backup.restored")
        check("the restore is written to the audit log",
              len(entry) == 1 and entry[0]["backup"] == "nightly/2026-12-05"
              and entry[0]["saved"] == "before-restore/20261206-100500" and entry[0]["by"] == "the owner window")
        check("once", cog.note_restore() is None and len(audit.named("backup.restored")) == 1
              and not (data / backup.RESTORE_RESULT).exists())

        # Only the settings: the database is left exactly as it is.
        before = (data / "bot.db").read_bytes()
        Path(config_path).write_text(jsonlib.dumps({"label": "third"}), encoding="utf-8")
        backup.stage_restore(data, "manual/20310102-093015", settings=True, database=False)
        done = backup.apply_pending_restore(config_path, data, now=dt.datetime(2026, 12, 6, 11, 0, 0))
        check("the settings alone can be put back",
              done["outcome"] == "restored" and label() == "as it was"
              and (data / "bot.db").read_bytes() == before)
        cog.note_restore()

        # A backup that has gone by the time the bot starts.
        backup.stage_restore(data, "manual/20310102-093015", settings=True, database=True)
        shutil.rmtree(data / "backups" / "manual" / "20310102-093015")
        live = (config_path.read_bytes(), (data / "bot.db").read_bytes())
        done = backup.apply_pending_restore(config_path, data)
        check("a restore that cannot be done leaves everything as it was",
              done["outcome"] == "failed" and "not there" in done["reason"]
              and (config_path.read_bytes(), (data / "bot.db").read_bytes()) == live)
        cog.note_restore()
        check("and says so in the audit log", len(audit.named("backup.restore_failed")) == 1
              and "not there" in audit.named("backup.restore_failed")[0]["reason"])
        (data / backup.PENDING).write_text("not json", encoding="utf-8")
        check("a restore request that cannot be read is cleared, not retried forever",
              backup.apply_pending_restore(config_path, data) is None and not (data / backup.PENDING).exists())

        # A backup whose database is damaged is never put over a good one.
        bad = data / "backups" / "manual" / "20261207-000000"
        bad.mkdir(parents=True)
        (bad / "config.json").write_text("{}", encoding="utf-8")
        (bad / "bot.db").write_text("this is not a database", encoding="utf-8")
        try:
            backup.stage_restore(data, "manual/20261207-000000", settings=False, database=True)
            said = ""
        except ValueError as exc:
            said = str(exc)
        check("a damaged database is refused", "check" in said and backup.pending_restore(data) is None)

        for n in range(14):
            (data / "backups" / "manual" / f"202601{n + 10:02d}-000000").mkdir()
        backup.keep_newest(data / "backups" / "manual", backup.KEEP_MANUAL)
        left = sorted(p.name for p in (data / "backups" / "manual").iterdir())
        check("only the newest hand-made backups are kept",
              len(left) == backup.KEEP_MANUAL and left[-1] == "20261207-000000")

    bot_source = (here / "bot.py").read_text(encoding="utf-8")
    check("the bot puts a backup back before it opens the settings or the database",
          0 < bot_source.index("backup.apply_pending_restore(CONFIG_PATH, DATA_DIR)")
          < bot_source.index("bot = Bot("))

    # ---- the panel: what the window gets, and what nobody else does
    check("which tabs are kept to the window is not something the Settings tab can store",
          not any("window_only" in p for p in PANEL_SETTINGS)
          and DEFAULTS["panel"]["window_only_areas"] == [])
    check("the window's own endpoints sit behind no area a person can be given",
          area_for_path("/api/console/overview") == "" and area_for_path("/api/console/power") == "")
    check("overview cannot be kept to the window", "overview" not in owner_module.LOCKABLE
          and set(owner_module.LOCKABLE) == set(AREA_NAMES) - {"overview"})

    GUILD, OTHER = 700000000000000001, 700000000000000002
    OWNER = "1357924680135792461"
    CHANNEL = 600000000000000002
    PUBLIC = "bot.example.ts.net"

    class _Channel:
        id, name = CHANNEL, "announcements"

        def __init__(self) -> None:
            self.sent: list = []
            self.fail: Exception | None = None

        async def send(self, content=None, *, allowed_mentions=None, **_kwargs):
            if self.fail is not None:
                raise self.fail
            self.sent.append((content, allowed_mentions))

    class _Guild:
        owner_id = int(OWNER)
        member_count = 12
        text_channels: list = []

        def __init__(self, gid, name) -> None:
            self.id, self.name = gid, name
            self.channel = _Channel()
            self.left = False

        def get_channel(self, cid):
            return self.channel if int(cid) == CHANNEL else None

        def get_member(self, _uid):
            return None

        def get_role(self, _rid):
            return None

        async def leave(self) -> None:
            self.left = True

    class _FakeBot:
        application_id = 111222333444555666
        members_intent = False

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
            root = Path(self._tmp.name)
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.vote import PurgeVoteStore
            (root / "data").mkdir()
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "data" / "bot.db")
            self.audit = _Audit()
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root / "data"
            self.guilds = [_Guild(GUILD, "Test server"), _Guild(OTHER, "Second server")]
            self.user = "Goobers#0001"
            self.latency = 0.0
            self.closed = False

        def get_guild(self, gid):
            for guild in self.guilds:
                if guild.id == int(gid) and not guild.left:
                    return guild
            return None

        def get_cog(self, _name):
            return None

        async def close(self) -> None:
            self.closed = True

    fake = _FakeBot()
    PASSWORD = "a-long-enough-test-password"
    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", True)
    fake.cfg.set("panel.discord_user_ids", [OWNER])
    fake.cfg.set("owner_ids", [OWNER])
    fake.cfg.set("guild_id", str(GUILD))
    fake.cfg.ensure_guild(GUILD, "Test server")
    fake.cfg.ensure_guild(OTHER, "Second server")
    fake.cfg.set("panel.host", "127.0.0.1")
    fake.cfg.set("panel.extra_hosts", [PUBLIC])
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    fake.cfg.save()
    panel = Panel(fake)
    base = f"http://127.0.0.1:{fake.cfg.get('panel.port')}"
    data = fake.data_dir
    audit = fake.audit
    # Through the proxy: what a request looks like when it came in from outside.
    proxied = {"Host": PUBLIC, "X-Forwarded-For": "203.0.113.9", "Tailscale-Funnel-Request": "?1"}

    real_tray_running = console.tray_running
    tray_is_up = [False]
    console.tray_running = lambda: tray_is_up[0]

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                async def call(method, path, headers=None, body=None):
                    async with http.request(method, f"{base}{path}", headers=headers or {}, json=body) as r:
                        try:
                            return r.status, await r.json()
                        except Exception:  # noqa: BLE001 - an error page is not JSON
                            return r.status, {}

                grant = panel._oauth_grants.issue(id=OWNER, name="owner")
                status, body = await call("POST", "/api/login", body={"password": PASSWORD, "auth": grant})
                web = {"Authorization": f"Bearer {body.get('token')}"}
                check("the owner can sign in to the web panel as before", status == 200)
                status, body = await call("GET", "/api/status", web)
                check("a web sign-in is not the owner window, owner or not",
                      body["you"]["console"] is False and body["you"]["owner"] is True)

                # Everything under /api/console/ is closed to it.
                routes = [("GET", "/api/console/overview"), ("GET", "/api/console/backups"),
                          ("POST", "/api/console/power"), ("POST", "/api/console/update"),
                          ("POST", "/api/console/backups/make"), ("POST", "/api/console/backups/restore"),
                          ("POST", "/api/console/backups/cancel"), ("POST", "/api/console/say"),
                          ("POST", "/api/console/leave"), ("POST", "/api/console/sessions/end"),
                          ("POST", "/api/console/lock"), ("POST", "/api/console/close"),
                          ("GET", "/api/console/staff-data"), ("POST", "/api/console/staff-data/erase")]
                for method, path in routes:
                    status, body = await call(method, path, web, {} if method == "POST" else None)
                    check(f"{path} is refused to the owner's web sign-in", status == 403
                          and "owner window" in body.get("error", ""))
                    status, _ = await call(method, path, None, {} if method == "POST" else None)
                    check(f"{path} is refused with no sign-in at all", status == 401)
                check("each refusal is written down", len(audit.named("console.denied")) == len(routes))
                check("and nothing was asked of the tray, backed up, or locked",
                      not (data / console.TRAY_COMMAND).exists() and backup.catalogue(data) == []
                      and not fake.cfg.get("panel.window_only_areas"))

                # ---- opening the window
                status, body = await call("POST", "/api/console/open", body={"ticket": "made-up"})
                check("with no ticket lined up, nothing opens", status == 403 and "token" not in body)
                secret = console.make_ticket(data)
                status, body = await call("POST", "/api/console/open", proxied, {"ticket": secret})
                check("a real ticket presented from outside is refused", status == 403 and "token" not in body)
                status, body = await call("POST", "/api/console/open",
                                          {"X-Forwarded-For": "203.0.113.9"}, {"ticket": secret})
                check("and so is one carrying a proxy's header on a local address", status == 403)
                check("without using the ticket up", (data / console.TICKET_FILE).is_file())
                status, body = await call("POST", "/api/console/open", body={"ticket": secret + "x"})
                check("a wrong ticket is refused on this PC too", status == 403)
                status, body = await call("POST", "/api/console/open", body={"ticket": secret})
                check("the ticket opens the window", status == 200 and len(body.get("token", "")) >= 40
                      and len(body.get("key", "")) >= 40 and body.get("ttl_seconds", 0) > 0)
                win = {"Authorization": f"Bearer {body['token']}"}
                key = body["key"]
                status, body = await call("POST", "/api/console/open", body={"ticket": secret})
                check("once", status == 403)
                check("what is kept of the key is its hash",
                      key not in (data / console.KEY_FILE).read_text(encoding="utf-8"))

                status, body = await call("GET", "/api/status", win)
                check("the window is told it is the window",
                      status == 200 and body["you"]["console"] is True and body["you"]["owner"] is True
                      and body["you"]["areas"] == sorted(AREA_NAMES))
                status, body = await call("GET", "/api/status", {**win, **proxied})
                check("its session is no session at all from outside", status == 401)
                status, body = await call("GET", "/api/console/overview", {**win, "X-Forwarded-For": "1.2.3.4"})
                check("nor through a proxy on this PC", status == 401)
                status, body = await call("GET", "/api/users", win)
                check("the window may manage who has access", status == 200)

                status, body = await call("GET", "/api/console/overview", win)
                check("the window sees the bot, its servers and who is signed in",
                      status == 200 and body["bot"]["user"] == "Goobers#0001" and body["bot"]["tray"] is False
                      and [s["id"] for s in body["servers"]] == [str(GUILD), str(OTHER)]
                      and body["servers"][0]["members"] == 12
                      and body["sessions"] == {"web": 1, "window": 1, "names": ["owner"]}
                      and body["restore"] is None)
                check("and which tabs can be kept to it",
                      [a["key"] for a in body["areas"]] == [a for a in AREA_NAMES if a != "overview"]
                      and not any(a["locked"] for a in body["areas"]))

                # ---- keeping tabs to the window
                status, body = await call("POST", "/api/console/lock", win,
                                          {"areas": ["wipe", "audit", "overview", "nonsense"]})
                check("tabs can be kept to the window", status == 200 and body["locked"] == ["audit", "wipe"])
                check("and that is saved", Config(fake.cfg.path).get("panel.window_only_areas") == ["audit", "wipe"])
                status, body = await call("GET", "/api/audit", web)
                check("a tab kept to the window is refused to the web panel, owner included",
                      status == 403 and "owner window" in body.get("error", ""))
                status, body = await call("POST", "/api/wipe/arm", web, {})
                check("the wipe included", status == 403)
                status, body = await call("GET", "/api/status", web)
                check("and the web panel is told it does not have them",
                      status == 200 and "audit" not in body["you"]["areas"] and "wipe" not in body["you"]["areas"]
                      and "tickets" in body["you"]["areas"])
                status, body = await call("GET", "/api/audit", win)
                check("the window still has them", status == 200)
                status, body = await call("POST", "/api/console/lock", win, {"areas": "wipe"})
                check("a lock list that is not a list is refused", status == 400)
                status, body = await call("POST", "/api/console/lock", win, {"areas": []})
                check("the tabs can be given back", status == 200 and body["locked"] == [])
                status, body = await call("GET", "/api/audit", web)
                check("and work in the web panel again at once", status == 200)
                check("changing the locks is written down", len(audit.named("console.lock_changed")) == 2)
                fake.cfg.set("panel.window_only_areas", ["overview", "made-up", "staff"])
                check("only real tabs other than Overview can ever be kept back",
                      panel.owner.locked_areas() == {"staff"})
                fake.cfg.set("panel.window_only_areas", [])

                # ---- restart, stop, update
                status, body = await call("POST", "/api/console/power", win, {"action": "explode"})
                check("the bot can only be restarted or stopped", status == 400)
                status, body = await call("POST", "/api/console/power", win, {"action": "restart"})
                check("with no tray, a restart is refused: nothing would start the bot again",
                      status == 409 and not (data / console.TRAY_COMMAND).exists() and fake.closed is False)
                status, body = await call("POST", "/api/console/update", win, {})
                check("and so is the updater", status == 409 and not (data / console.TRAY_COMMAND).exists())
                tray_is_up[0] = True
                status, body = await call("POST", "/api/console/power", win, {"action": "restart"})
                check("with the tray running, the tray is asked to restart the bot",
                      status == 200 and body["via"] == "tray" and console.take_tray_command(data) == "restart"
                      and fake.closed is False)
                status, body = await call("POST", "/api/console/power", win, {"action": "stop"})
                check("or to stop it", status == 200 and console.take_tray_command(data) == "stop")
                status, body = await call("POST", "/api/console/update", win, {})
                check("or to open the updater", status == 200 and console.take_tray_command(data) == "update")
                check("each is written down",
                      [len(audit.named(e)) for e in ("console.restart", "console.stop", "console.update_opened")]
                      == [1, 1, 1])

                # ---- backups
                status, body = await call("POST", "/api/console/backups/make", win, {})
                check("a backup can be made on the spot", status == 200 and body["id"].startswith("manual/")
                      and body["files"] == ["config.json", "bot.db"])
                ident = body["id"]
                status, body = await call("GET", "/api/console/backups", win)
                check("and is listed", status == 200 and [r["id"] for r in body["backups"]] == [ident]
                      and body["word"] == "RESTORE" and body["restore"] is None)
                for payload, why in (
                    ({"id": ident, "settings": True, "database": True}, "the word is missing"),
                    ({"id": ident, "settings": True, "database": True, "confirm": "restore"}, "the word is wrong"),
                    ({"id": ident, "settings": False, "database": False, "confirm": "RESTORE"}, "nothing chosen"),
                    ({"id": ident, "settings": "yes", "database": 1, "confirm": "RESTORE"}, "ticks that are not ticks"),
                    ({"id": "manual/19990101-000000", "settings": True, "database": True, "confirm": "RESTORE"},
                     "no such backup"),
                    ({"id": "../../config.json", "settings": True, "database": True, "confirm": "RESTORE"},
                     "a path, not a backup"),
                ):
                    status, body = await call("POST", "/api/console/backups/restore", win, payload)
                    check(f"a restore is refused when {why}", status == 400
                          and backup.pending_restore(data) is None)
                check("and none of those restarted anything", console.take_tray_command(data) == "")
                status, body = await call("POST", "/api/console/backups/restore", win,
                                          {"id": ident, "settings": True, "database": False, "confirm": "RESTORE"})
                check("a restore is lined up and the tray asked to restart the bot",
                      status == 200 and body["restarting"] is True
                      and backup.pending_restore(data)["id"] == ident
                      and backup.pending_restore(data)["database"] is False
                      and console.take_tray_command(data) == "restart")
                status, body = await call("GET", "/api/console/overview", win)
                check("the window is shown what is waiting", body["restore"]["id"] == ident)
                status, body = await call("POST", "/api/console/backups/cancel", win, {})
                check("and it can be called off", status == 200 and body["cancelled"] is True
                      and backup.pending_restore(data) is None)
                tray_is_up[0] = False
                status, body = await call("POST", "/api/console/backups/restore", win,
                                          {"id": ident, "settings": True, "database": True, "confirm": "RESTORE"})
                check("with no tray it waits for the next start instead",
                      status == 200 and body["restarting"] is False
                      and not (data / console.TRAY_COMMAND).exists())
                await call("POST", "/api/console/backups/cancel", win, {})

                # ---- speaking as the bot
                guild = fake.guilds[0]
                for payload, why in (
                    ({"guild_id": str(GUILD), "channel_id": str(CHANNEL), "text": "   "}, "there is nothing to say"),
                    ({"guild_id": str(GUILD), "channel_id": str(CHANNEL), "text": "x" * 2001}, "it is too long"),
                    ({"guild_id": str(GUILD), "channel_id": "123", "text": "hello"}, "the channel is not there"),
                    ({"guild_id": str(GUILD), "channel_id": "", "text": "hello"}, "no channel is picked"),
                ):
                    status, body = await call("POST", "/api/console/say", win, payload)
                    check(f"nothing is sent when {why}", status == 400 and guild.channel.sent == [])
                status, body = await call("POST", "/api/console/say", win, {
                    "guild_id": str(GUILD), "channel_id": str(CHANNEL), "text": "hello @everyone"})
                sent = guild.channel.sent[-1] if guild.channel.sent else (None, None)
                check("the bot says it", status == 200 and body["channel"] == "announcements"
                      and sent[0] == "hello @everyone")
                check("and pings nobody unless told to",
                      isinstance(sent[1], discord.AllowedMentions) and sent[1].everyone is False
                      and sent[1].roles is False and sent[1].users is False)
                status, body = await call("POST", "/api/console/say", win, {
                    "guild_id": str(GUILD), "channel_id": str(CHANNEL), "text": "hello @everyone", "pings": True})
                sent = guild.channel.sent[-1]
                check("told to, it does", status == 200 and sent[1].everyone is True and sent[1].roles is True)
                status, body = await call("POST", "/api/console/say", win, {
                    "guild_id": str(GUILD), "channel_id": str(CHANNEL), "text": "hi", "pings": "yes"})
                check("and only a real tick counts as being told", guild.channel.sent[-1][1].everyone is False)
                check("what was said is in the audit log",
                      [e["text"] for e in audit.named("console.said")] == ["hello @everyone", "hello @everyone", "hi"]
                      and audit.named("console.said")[1]["pings"] is True)
                guild.channel.fail = discord.Forbidden(SimpleNamespace(status=403, reason="Forbidden"), "Missing Access")
                status, body = await call("POST", "/api/console/say", win, {
                    "guild_id": str(GUILD), "channel_id": str(CHANNEL), "text": "hello"})
                check("a channel the bot cannot post in is explained, not a crash",
                      status == 409 and "Send Messages" in body["error"])
                guild.channel.fail = None

                # ---- leaving a server
                other = fake.guilds[1]
                for payload, why in (
                    ({"server_id": str(OTHER), "confirm": "second server"}, "the name is not exact"),
                    ({"server_id": str(OTHER)}, "the name is missing"),
                    ({"server_id": "123", "confirm": "Second server"}, "the bot is not in it"),
                    ({"guild_id": str(OTHER), "confirm": "Second server"}, "only the picked server is named"),
                ):
                    status, body = await call("POST", "/api/console/leave", win, payload)
                    check(f"the bot stays when {why}", status == 400 and other.left is False)
                status, body = await call("POST", "/api/console/leave", win,
                                          {"server_id": str(OTHER), "confirm": " Second server "})
                check("with its name typed out, the bot leaves that server",
                      status == 200 and body["name"] == "Second server" and other.left is True
                      and fake.guilds[0].left is False)
                check("which is written down",
                      audit.named("console.left_server")[0]["guild_id"] == str(OTHER))

                # ---- signing everybody else out
                status, body = await call("POST", "/api/console/sessions/end", win, {})
                check("everyone else can be signed out", status == 200 and body["ended"] == 1)
                status, _ = await call("GET", "/api/status", web)
                check("their session is gone", status == 401)
                status, _ = await call("GET", "/api/status", win)
                check("the window's is not", status == 200)

                # ---- after a restart: the key
                panel._sessions.clear()
                status, _ = await call("GET", "/api/status", win)
                check("a restart ends the window's session like any other", status == 401)
                status, body = await call("POST", "/api/console/resume", proxied, {"key": key})
                check("the key is refused from outside", status == 403 and "token" not in body)
                status, body = await call("POST", "/api/console/resume", body={"key": key + "x"})
                check("a wrong key is refused, and the page told to drop it",
                      status == 403 and body.get("forget") is True)
                status, body = await call("POST", "/api/console/resume", body={"key": key})
                check("the key signs the window back in", status == 200 and len(body.get("token", "")) >= 40
                      and "key" not in body)
                win = {"Authorization": f"Bearer {body['token']}"}
                status, body = await call("GET", "/api/status", win)
                check("as the window", status == 200 and body["you"]["console"] is True)

                # ---- stopping with no tray: the bot closes itself
                status, body = await call("POST", "/api/console/power", win, {"action": "stop"})
                check("with no tray, the bot is told to stop itself", status == 200 and body["via"] == "itself")
                for _ in range(40):
                    if fake.closed:
                        break
                    await asyncio.sleep(0.05)
                check("and does, after it has answered", fake.closed is True)

                # ---- logging the window out
                status, body = await call("POST", "/api/console/close", win, {})
                check("the window can be logged out", status == 200)
                status, _ = await call("GET", "/api/status", win)
                check("which ends its session", status == 401)
                status, body = await call("POST", "/api/console/resume", body={"key": key})
                check("and its key, so it does not sign itself back in",
                      status == 403 and console.has_key(data) is False)

                # ---- guessing
                for _ in range(6):
                    status, body = await call("POST", "/api/console/open", body={"ticket": "guess"})
                check("guessing at tickets locks the door for a while", status == 429)
                secret = console.make_ticket(data)
                status, body = await call("POST", "/api/console/open", body={"ticket": secret})
                check("even for the real ticket, until it passes", status == 429)
                check("refusals are written down, with why",
                      {e.get("reason") for e in audit.named("console.refused")}
                      >= {"bad_ticket", "bad_key", "not_this_pc"})
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        console.tray_running = real_tray_running
        fake.store.close()

    # ---- the window itself
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        data = work / "data"
        url = "http://127.0.0.1:8787/"
        command = window.build_command("C:/Edge/msedge.exe", url + "#window=abc", data / "window-profile")
        check("the window is a browser in app mode with a profile of its own",
              command[0] == "C:/Edge/msedge.exe" and f"--app={url}#window=abc" in command
              and f"--user-data-dir={data / 'window-profile'}" in command and "--no-first-run" in command)
        check("and nothing that would let another program drive it",
              not any("remote-debugging" in part or "disable-web-security" in part for part in command))
        check("and a tab dragged out of it may open a window of its own", "--disable-popup-blocking" in command)

        launched: list[list[str]] = []
        problem = window.open_window(url, data, browser="C:/Edge/msedge.exe",
                                     launch=launched.append, check_up=False)
        target = next((p[6:] for p in launched[0] if p.startswith("--app=")), "") if launched else ""
        secret = target.split("#window=", 1)[1] if "#window=" in target else ""
        check("opening it starts the browser once, at the panel", problem == "" and len(launched) == 1
              and target.startswith(url + "#window="))
        check("with a ticket in the fragment, which is never sent to a server",
              "?" not in target and len(secret) >= 40)
        check("the ticket it carries is the one the panel will take",
              console.spend_ticket(data, secret) is True)
        check("and its profile is kept in the bot's data folder",
              window.profile_dir(data) == data / "window-profile" and (data / "window-profile").is_dir())

        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            closed_port = probe.getsockname()[1]
        launched.clear()
        problem = window.open_window(f"http://127.0.0.1:{closed_port}/", data,
                                     browser="C:/Edge/msedge.exe", launch=launched.append)
        check("with the bot not running, no window opens and no ticket is made",
              problem == window.NOT_UP and launched == [] and not (data / console.TICKET_FILE).exists())

        def no_start(_command):
            raise OSError("access denied")

        problem = window.open_window(url, data, browser="C:/Edge/msedge.exe", launch=no_start, check_up=False)
        check("a browser that will not start is reported, not raised", "could not be started" in problem)

        real_registered = window._registered
        window._registered = lambda _name: None
        try:
            env = {"ProgramFiles(x86)": str(work / "x86"), "ProgramFiles": str(work / "pf"),
                   "LocalAppData": str(work / "local")}
            check("with no browser installed, none is found", window.find_browser(env) is None)
            real_find = window.find_browser
            window.find_browser = lambda env=None: None
            try:
                problem = window.open_window(url, data, launch=launched.append, check_up=False)
            finally:
                window.find_browser = real_find
            check("and the window says what it needs", problem == window.NO_BROWSER and launched == [])
            chrome = work / "local" / "Google" / "Chrome" / "Application" / "chrome.exe"
            chrome.parent.mkdir(parents=True)
            chrome.write_bytes(b"")
            check("Chrome will do", window.find_browser(env) == chrome)
            edge = work / "x86" / "Microsoft" / "Edge" / "Application" / "msedge.exe"
            edge.parent.mkdir(parents=True)
            edge.write_bytes(b"")
            check("Edge is used when it is there: it comes with Windows", window.find_browser(env) == edge)
        finally:
            window._registered = real_registered

        lock = window.profile_dir(data) / "lockfile"
        check("with no browser holding the profile, the window is not open", window.is_open(data) is False)
        lock.write_bytes(b"")
        check("a lock left behind by a browser that has gone does not count",
              window.is_open(data) is False and not lock.exists())
        if os.name == "nt":
            with open(lock, "wb"):
                check("a lock a browser is holding means the window is open", window.is_open(data) is True)
            check("and it is noticed when that browser closes", window.is_open(data) is False)

        told: list[str] = []
        real_tell = window._tell
        window._tell = told.append
        try:
            check("window.py takes no options", window.main(["--url", "http://evil.example/"]) == 2
                  and len(told) == 1)
        finally:
            window._tell = real_tell

        # ---- the tray's side of it, with its files pointed at a stand-in
        real = (tray.DATA, tray.PREFS, window.is_open, window.open_window)
        tray.DATA = work / "traydata"
        tray.PREFS = tray.DATA / "tray.json"
        opened: list[tuple] = []
        seen_open = [False]
        window.is_open = lambda _data=None: seen_open[0]
        window.open_window = lambda *args, **kwargs: opened.append(args) or ""
        try:
            check("the tray opens the window at start unless told not to", tray.window_on_start() is True)
            tray.set_window_on_start(False)
            check("that can be switched off, and stays off",
                  tray.window_on_start() is False
                  and jsonlib.loads(tray.PREFS.read_text(encoding="utf-8")) == {"open_window": False})
            tray.set_window_on_start(True)
            check("and back on", tray.window_on_start() is True)
            tray.PREFS.write_text("not json", encoding="utf-8")
            check("a preferences file that cannot be read means the default", tray.window_on_start() is True)
            check("the tray opens the window against the bot's own panel and data folder",
                  tray.open_owner_window() == "" and opened == [(tray.PANEL_URL, tray.DATA)])
            seen_open[0] = True
            check("at start it leaves an open window alone",
                  tray.open_owner_window(only_if_closed=True) == "" and len(opened) == 1)
            check("but the menu item always opens one", tray.open_owner_window() == "" and len(opened) == 2)
        finally:
            tray.DATA, tray.PREFS, window.is_open, window.open_window = real

    check("the window and the tray mean the same panel", window.PANEL_URL == tray.PANEL_URL)
    tray_source = (here / "tray.py").read_text(encoding="utf-8")
    check("the tray's menu offers the window, and whether to open it at start",
          '"Open owner window"' in tray_source and '"Open it when the bot starts"' in tray_source)
    check("a word left for a tray that was not running is thrown away at start, not obeyed",
          tray_source.index("clear_quit_flag()\n    # The same for anything the owner window asked")
          < tray_source.index("console.take_tray_command(DATA)")
          < tray_source.index("def obey("))

    source = (here / "window.py").read_text(encoding="utf-8")
    imported = set(re.findall(r"^\s*(?:import|from) ([a-z_0-9.]+)", source, re.MULTILINE))
    check("window.py leans on nothing but Python itself and the ticket",
          imported <= {"__future__", "os", "socket", "subprocess", "sys", "pathlib", "typing", "urllib.parse",
                       "core", "winreg", "ctypes"} and "core" in imported)
    source = (here / "core" / "console.py").read_text(encoding="utf-8")
    imported = set(re.findall(r"^\s*(?:import|from) ([a-z_0-9.]+)", source, re.MULTILINE))
    check("and so does what it shares with the panel",
          imported <= {"__future__", "hashlib", "hmac", "json", "os", "secrets", "time", "pathlib", "typing",
                       "ctypes"})

    raw = (here / "open-window.cmd").read_bytes()
    text = raw.decode("ascii")
    check("open-window.cmd has Windows line endings throughout",
          raw.count(b"\r\n") == raw.count(b"\n") and raw.count(b"\r\n") > 10)
    runs = [line for line in text.splitlines() if "window.py" in line and not line.startswith("rem")]
    check("it opens the window without a console of its own",
          runs == ['start "" "%~dp0.venv\\Scripts\\pythonw.exe" "%~dp0window.py"'])
    check("and never reads or names the secrets file", ".env" not in text and "config.json" not in text)
    for name in ("window.py", "open-window.cmd", "core/console.py", "panel/owner.py", "panel/static/icon.svg"):
        check(f"an update carries {name}", update.entry_problem(name) is None and (here / name).is_file())

    # ---- the page
    static = here / "panel" / "static"
    html = (static / "index.html").read_text(encoding="utf-8")
    script = (static / "app.js").read_text(encoding="utf-8")
    tab = re.search(r'<button class="tab[^"]*" data-view="owner"[^>]*>', html)
    check("the Owner tab is hidden until the server says this is the window",
          tab is not None and " hidden" in tab.group(0)
          and 'if (name === "owner") return !!(state.you && state.you.console);' in script)
    check("the page wipes the ticket from its address as soon as it has read it",
          script.index('.get("window")') < script.index("history.replaceState", script.index('.get("window")'))
          < script.index("async function windowPost"))
    check("the window's key is the one thing the page keeps on disk",
          script.count("localStorage.") == 3 and script.count("WINDOW_KEY") == 4)
    used = set(re.findall(r'"(/api/console/[a-z/-]+)"', script))
    served = {route.resource.canonical for route in panel.build_app().router.routes()
              if route.resource is not None and route.resource.canonical.startswith("/api/console/")}
    check("the page asks for exactly the window's endpoints the server has"
          + (f" (page only: {sorted(used - served)}, server only: {sorted(served - used)})"
             if used != served else ""), used == served and len(served) == 21)
    icon = (static / "icon.svg").read_text(encoding="utf-8")
    check("the window has an icon, and it loads nothing from anywhere",
          icon.lstrip().startswith("<svg") and "href" not in icon and "<script" not in icon
          and 'href="/static/icon.svg"' in html)


def test_staff_data_erase() -> None:
    """Erasing one staff member: what goes, what stays, and who may ask for it.
    Its own database and its own log, both in a temp folder."""
    print("erasing a staff member's data")
    import json as jsonlib
    import socket

    from aiohttp import ClientSession

    from core import console
    from core.config import Config
    from core.security import ERASED, AuditLog, hash_secret
    from core.storage import ERASED_LABEL, Storage
    from panel.server import Panel

    GUILD, OTHER = 700000000000000001, 700000000000000002
    ADA, BEA, CY = 111111111111111111, 222222222222222222, 333333333333333333
    NEAR = int(str(ADA) + "9")           # Ada's id with a digit more: somebody else
    STAFF_ROLE = 800000000000000001
    NOTHING = {"records": 0, "wrote": 0, "tickets": 0, "applications": 0}

    def fill(store) -> None:
        """Ada has a record, kept Bea's, and handled a ticket and an application."""
        store.add_staff_record(guild_id=GUILD, user_id=ADA, kind="strike", detail="never-on-time-7731",
                               user_name="Ada", created_by=BEA, created_label="Bea")
        store.add_staff_record(guild_id=GUILD, user_id=ADA, kind="note", detail="fine since",
                               user_name="Ada L", created_by=CY, created_label="Cy")
        store.add_staff_record(guild_id=GUILD, user_id=BEA, kind="strike", detail="rude",
                               user_name="Bea", created_by=ADA, created_label="Ada")
        lifted = store.add_staff_record(guild_id=GUILD, user_id=BEA, kind="strike", detail="x",
                                        user_name="Bea", created_by=CY, created_label="Cy")
        store.remove_staff_record(lifted["id"], guild_id=GUILD, removed_by=ADA,
                                  removed_label="Ada", reason="fair")
        store.add_staff_record(guild_id=OTHER, user_id=ADA, kind="note", detail="elsewhere",
                               user_name="Ada")
        handled = store.create_ticket(guild_id=GUILD, number=1, opener_id=CY, subject="help", channel_id=901)
        store.claim_ticket(handled, ADA)
        store.close_ticket(channel_id=901, closed_by=ADA)
        store.create_ticket(guild_id=GUILD, number=2, opener_id=ADA, subject="mine", channel_id=902)
        store.close_ticket(channel_id=902, closed_by=ADA)
        beas = store.create_ticket(guild_id=GUILD, number=3, opener_id=CY, subject="other", channel_id=903)
        store.claim_ticket(beas, BEA)
        decided = store.create_application(guild_id=GUILD, form_id="mod", form_label="Mod",
                                           applicant_id=CY, answers=[])
        store.decide_application(decided["id"], status="accepted", decided_by=ADA)
        own = store.create_application(guild_id=GUILD, form_id="mod", form_label="Mod",
                                       applicant_id=ADA, answers=[])
        store.decide_application(own["id"], status="withdrawn", decided_by=ADA)

    # ---- the database
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        store = Storage(Path(tmp) / "bot.db")
        fill(store)
        holders = store.staff_data_holders(GUILD)
        check("everybody the staff side holds something about is listed, with how much",
              set(holders) == {ADA, BEA, CY}
              and {k: holders[ADA][k] for k in NOTHING}
              == {"records": 2, "wrote": 2, "tickets": 1, "applications": 1}
              and {k: holders[CY][k] for k in NOTHING} == {**NOTHING, "wrote": 2})
        check("under every name they were written down as",
              set(holders[ADA]["names"]) == {"Ada", "Ada L"} and holders[BEA]["name"] == "Bea")
        check("closing your own ticket and withdrawing your own application are not staff work",
              holders[ADA]["tickets"] == 1 and holders[ADA]["applications"] == 1)

        counts = store.erase_staff_data(GUILD, ADA)
        check("erasing says what it removed",
              counts == {"records": 2, "wrote": 2, "tickets": 1, "applications": 1})
        check("their own record is gone, every line", store.staff_records(GUILD, user_id=ADA) == [])
        kept = {r["detail"]: r for r in store.staff_records(GUILD, user_id=BEA)}
        check("lines they wrote or lifted for others stay, with no name on them",
              len(kept) == 2 and kept["rude"]["created_by"] is None
              and kept["rude"]["created_label"] == ERASED_LABEL
              and kept["x"]["removed_by"] is None and kept["x"]["removed_label"] == ERASED_LABEL
              and kept["x"]["created_by"] == CY and kept["x"]["remove_reason"] == "fair"
              and kept["x"]["removed_at"] is not None)
        tickets = {t["number"]: t for t in store.list_tickets(GUILD)}
        check("the ticket they handled stays, no longer saying who handled it",
              tickets[1]["claimed_by"] is None and tickets[1]["claimed_at"] is None
              and tickets[1]["closed_by"] is None and tickets[1]["status"] == "closed"
              and tickets[1]["opener_id"] == CY)
        check("a ticket they opened themselves is a member's, and is left alone",
              tickets[2]["opener_id"] == ADA and tickets[2]["closed_by"] == ADA)
        check("somebody else's ticket is untouched",
              tickets[3]["claimed_by"] == BEA and tickets[3]["claimed_at"] is not None)
        applications = {a["number"]: a for a in store.list_applications(GUILD)}
        check("the application they decided keeps its decision and loses their name",
              applications[1]["decided_by"] is None and applications[1]["status"] == "accepted")
        check("their own application is left alone",
              applications[2]["applicant_id"] == ADA and applications[2]["decided_by"] == ADA)
        check("nothing staff-side is left of them in that server",
              ADA not in store.staff_data_holders(GUILD) and ADA not in store.staff_activity(GUILD))
        check("another server's record of them is another erase",
              len(store.staff_records(OTHER, user_id=ADA)) == 1)
        check("erasing twice does nothing the second time", store.erase_staff_data(GUILD, ADA) == NOTHING)
        check("and erasing somebody the bot has never heard of does nothing",
              store.erase_staff_data(GUILD, NEAR) == NOTHING and set(store.staff_data_holders(GUILD)) == {BEA, CY})
        store.close()
        on_disk = b"".join(p.read_bytes() for p in Path(tmp).iterdir())
        check("what was removed is overwritten, not left lying in the file",
              b"never-on-time-7731" not in on_disk and b"Ada L" not in on_disk
              and b"elsewhere" in on_disk)

    # ---- the action log
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        path = Path(tmp) / "audit.jsonl"
        audit = AuditLog(path)
        audit.write("panel.login_ok", discord_id=str(ADA), discord_name="ada.l")
        audit.write("staff.strike", guild_id=str(GUILD), user_id=str(ADA), record=1, by=str(BEA),
                    detail="never-on-time-7731", role="Helper")
        audit.write("staff.strike", guild_id=str(GUILD), user_id=str(BEA), record=3, by=str(ADA), detail="rude")
        audit.write("ticket.close", guild_id=GUILD, number=1, closed_by=ADA, channel_id=901, reason="done")
        audit.write("wipe.start", actor="ada.l", guild_id=GUILD, mode="channels")
        audit.write("wipe.start", actor=f"discord:{ADA}", guild_id=OTHER, mode="channels")
        audit.write("ticket.open", guild_id=GUILD, number=9, opener_id=NEAR, channel_id=1)
        audit.write("panel.login_ok", discord_id=str(BEA), discord_name="bea")
        audit.write("panel.user_areas", discord_id=str(CY), areas={str(ADA): ["staff"]}, by="the owner")
        with path.open("a", encoding="utf-8") as fh:
            fh.write('{"torn": ' + str(ADA) + "\n")
        before = path.read_bytes()
        # "ada.l" is not handed in: the log itself knows it, from the sign-in.
        names = ["Ada", "Ada L", "the owner", "x"]

        check("the log can say how many of a server's lines name somebody",
              audit.mentions([ADA, BEA, CY], guild_id=GUILD) == {ADA: 6, BEA: 3, CY: 1}
              and audit.mentions([], guild_id=GUILD) == {})
        check("a dry run counts and changes nothing",
              audit.scrub(ADA, names=names, guild_id=GUILD, dry_run=True) == 7 and path.read_bytes() == before)
        check("the real thing changes that many lines", audit.scrub(ADA, names=names, guild_id=GUILD) == 7)
        lines = path.read_text(encoding="utf-8").splitlines()
        rows = [jsonlib.loads(line) for line in lines[:9]]
        was = before.decode("utf-8").splitlines()
        check("every line is still there, in order, and still a line of JSON",
              len(lines) == 10 and [r["event"] for r in rows] == [jsonlib.loads(w)["event"] for w in was[:9]]
              and all(r["ts"] == jsonlib.loads(w)["ts"] for r, w in zip(rows, was)))
        check("their id and the name they signed in under are blanked",
              rows[0]["discord_id"] == ERASED and rows[0]["discord_name"] == ERASED)
        check("a line about their own record loses what was written about them",
              rows[1]["user_id"] == ERASED and rows[1]["detail"] == ERASED and rows[1]["role"] == ERASED
              and rows[1]["by"] == str(BEA) and rows[1]["record"] == 1)
        check("a line they wrote about somebody else keeps what it says",
              rows[2]["by"] == ERASED and rows[2]["detail"] == "rude" and rows[2]["user_id"] == str(BEA))
        check("an id stored as a number is found too",
              rows[3]["closed_by"] == ERASED and rows[3]["reason"] == "done" and rows[3]["guild_id"] == GUILD)
        check("a line naming them without their id is found by the name", rows[4]["actor"] == ERASED)
        check("another server's lines are left alone", lines[5] == was[5] and str(ADA) in lines[5])
        check("a longer number that only starts like their id is somebody else",
              lines[6] == was[6] and rows[6]["opener_id"] == NEAR)
        check("other people's lines are untouched, to the letter", lines[7] == was[7])
        check("an id used as a key is blanked, and the bot's own names are never taken for a person",
              rows[8]["areas"] == {ERASED: ["staff"]} and rows[8]["by"] == "the owner"
              and rows[8]["discord_id"] == str(CY))
        check("a torn line loses the id as well", lines[9] == '{"torn": ' + ERASED)
        check("the file keeps the line endings it had",
              (b"\r\n" in path.read_bytes()) == (b"\r\n" in before))
        check("nothing of them is left in that server's lines",
              audit.mentions([ADA], guild_id=GUILD) == {ADA: 0}
              and audit.scrub(ADA, names=names, guild_id=GUILD) == 0)
        audit.write("after", ok=True)
        check("the log carries on being written to, and no spare file is left behind",
              audit.tail(1)[0]["event"] == "after"
              and sorted(p.name for p in Path(tmp).iterdir()) == ["audit.jsonl"])
        check("with no server named, every line is in reach",
              audit.scrub(ADA) == 1 and audit.mentions([ADA]) == {ADA: 0})
        check("a log that is not there yet has nothing to blank",
              AuditLog(Path(tmp) / "none.jsonl").scrub(ADA) == 0
              and AuditLog(Path(tmp) / "none.jsonl").mentions([ADA]) == {ADA: 0})

    # ---- asking for it: the owner window, and nobody else
    OWNER = "1357924680135792461"
    PASSWORD = "a-long-enough-test-password"

    class _Role:
        def __init__(self, rid) -> None:
            self.id = rid

    class _Member:
        global_name = None

        def __init__(self, uid, display, name, roles=()) -> None:
            self.id, self.display_name, self.name, self.roles = uid, display, name, list(roles)

    class _Guild:
        owner_id = int(OWNER)
        member_count = 3
        text_channels: list = []

        def __init__(self, gid, name, members=()) -> None:
            self.id, self.name = gid, name
            self._members = {m.id: m for m in members}

        def get_member(self, uid):
            return self._members.get(int(uid))

        def get_channel(self, _cid):
            return None

        def get_role(self, _rid):
            return None

    class _FakeBot:
        application_id = 111222333444555666
        members_intent = False

        def __init__(self) -> None:
            self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
            root = Path(self._tmp.name)
            from core.otp import OneTimeCodes
            from core.requests import PurgeRequestStore
            from core.vote import PurgeVoteStore
            (root / "data").mkdir()
            self.cfg = Config(root / "config.json")
            self.store = Storage(root / "data" / "bot.db")
            self.audit = AuditLog(root / "data" / "audit.jsonl")
            self.wipe_codes = OneTimeCodes()
            self.purge_requests = PurgeRequestStore()
            self.purge_votes = PurgeVoteStore()
            self.data_dir = root / "data"
            ada = _Member(ADA, "Ada Lovelace", "ada.l", [_Role(STAFF_ROLE)])
            self.guilds = [_Guild(GUILD, "Test server", [ada]), _Guild(OTHER, "Second server")]
            self.user = "Goobers#0001"
            self.latency = 0.0

        def get_guild(self, gid):
            return next((g for g in self.guilds if g.id == int(gid)), None)

        def get_cog(self, _name):
            return None

        async def close(self) -> None:
            return None

    fake = _FakeBot()
    fake.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    fake.cfg.set("panel.require_discord", True)
    fake.cfg.set("panel.discord_user_ids", [OWNER, str(ADA)])
    fake.cfg.set("owner_ids", [OWNER])
    fake.cfg.set("guild_id", str(GUILD))
    fake.cfg.ensure_guild(GUILD, "Test server")
    fake.cfg.ensure_guild(OTHER, "Second server")
    fake.cfg.for_guild(GUILD).set("staff.role_ids", [str(STAFF_ROLE)])
    fake.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        fake.cfg.set("panel.port", probe.getsockname()[1])
    fake.cfg.save()
    fill(fake.store)
    fake.audit.write("panel.login_ok", discord_id=str(ADA), discord_name="ada.l")
    fake.audit.write("staff.strike", guild_id=str(GUILD), user_id=str(ADA), record=1, by=str(BEA),
                     detail="never-on-time-7731")
    fake.audit.write("wipe.start", actor="ada.l", guild_id=GUILD, mode="channels")
    fake.audit.write("wipe.start", actor=f"discord:{ADA}", guild_id=OTHER, mode="channels")
    panel = Panel(fake)
    base = f"http://127.0.0.1:{fake.cfg.get('panel.port')}"
    log_path = fake.data_dir / "audit.jsonl"
    erase = "/api/console/staff-data/erase"
    listing = f"/api/console/staff-data?guild={GUILD}"

    def ask(**fields) -> dict:
        return {"guild_id": str(GUILD), "user_id": str(ADA), "confirm": "ERASE", **fields}

    real_tray_running = console.tray_running
    console.tray_running = lambda: False

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                async def call(method, path, headers=None, body=None):
                    async with http.request(method, f"{base}{path}", headers=headers or {}, json=body) as r:
                        try:
                            return r.status, await r.json()
                        except Exception:  # noqa: BLE001 - an error page is not JSON
                            return r.status, {}

                grant = panel._oauth_grants.issue(id=OWNER, name="owner")
                status, body = await call("POST", "/api/login", body={"password": PASSWORD, "auth": grant})
                web = {"Authorization": f"Bearer {body.get('token')}"}
                status, body = await call("GET", listing, web)
                check("who the bot holds data about is not shown to the owner's web sign-in",
                      status == 403 and "people" not in body)
                status, body = await call("POST", erase, web, ask(log=True))
                check("and it erases nothing for them, with everything else right",
                      status == 403 and ADA in fake.store.staff_data_holders(GUILD)
                      and log_path.read_text(encoding="utf-8").count(str(ADA)) == 3)

                status, body = await call("POST", "/api/console/open",
                                          body={"ticket": console.make_ticket(fake.data_dir)})
                win = {"Authorization": f"Bearer {body.get('token')}"}

                status, body = await call("GET", listing, win)
                people = body.get("people", [])
                check("the window is shown who the bot holds staff data about",
                      status == 200 and body.get("word") == "ERASE"
                      and [p["id"] for p in people] == [str(ADA), str(BEA), str(CY)]
                      and people[0] == {"id": str(ADA), "name": "Ada Lovelace", "records": 2, "wrote": 2,
                                        "tickets": 1, "applications": 1, "log": 2}
                      and [p["name"] for p in people[1:]] == ["Bea", "Cy"])
                status, body = await call("GET", f"{listing}&id={ADA}", win)
                one = (body.get("people") or [{}])[0]
                check("one person is counted exactly: by their names as well as their id",
                      status == 200 and one.get("log") == 3 and one.get("records") == 2
                      and one.get("staff") is True and one.get("access") is True
                      and one.get("in_server") is True)
                status, body = await call("GET", f"{listing}&id={NEAR}", win)
                check("somebody the bot holds nothing about can be looked up, and comes back empty",
                      status == 200 and body["people"] == [{
                          "id": str(NEAR), "name": None, **NOTHING, "log": 0,
                          "access": False, "staff": False, "in_server": False}])
                status, body = await call("GET", f"{listing}&id=12345", win)
                check("something that is not a user id is refused", status == 400)

                refused = []
                for payload in (ask(confirm=""), ask(confirm="erase"), ask(confirm="ERASE!"),
                                ask(user_id="abc"), ask(user_id=None), ask(user_id="1" * 21)):
                    status, body = await call("POST", erase, win, payload)
                    refused.append(status)
                check("erasing needs a real user id and the word, typed exactly",
                      refused == [400] * 6 and ADA in fake.store.staff_data_holders(GUILD))

                panel._names[(GUILD, ADA)] = (time.time() + 600.0, "Ada Lovelace", True)
                status, body = await call("POST", erase, win, ask())
                check("the window erases them from the database and says what went",
                      status == 200 and body.get("erased") == {
                          "records": 2, "wrote": 2, "tickets": 1, "applications": 1, "log": None}
                      and body.get("problem") is None
                      and ADA not in fake.store.staff_data_holders(GUILD))
                check("it says what erasing leaves as it is: their panel access and their role",
                      body.get("access") is True and body.get("staff") is True
                      and str(ADA) in fake.cfg.get("panel.discord_user_ids"))
                check("the name the panel had remembered for them is dropped", (GUILD, ADA) not in panel._names)
                check("without the tick the action log is left as it was",
                      log_path.read_text(encoding="utf-8").count(str(ADA)) == 3)

                status, body = await call("POST", erase, win, ask(log=True))
                text = log_path.read_text(encoding="utf-8")
                check("asked again with the tick, the log is blanked as well",
                      status == 200 and body.get("erased") == {**NOTHING, "log": 3})
                check("their id is left only in the other server's line, and their names nowhere",
                      text.count(str(ADA)) == 1 and "ada.l" not in text
                      and "never-on-time-7731" not in text and "Ada" not in text)
                status, body = await call("POST", erase, win, ask(log="yes"))
                check("the tick has to be a real yes", status == 200 and body["erased"]["log"] is None)

                events = [r for r in fake.audit.tail(50) if r.get("event") == "console.staff_data_erased"]
                check("each erase is written down, in numbers only",
                      len(events) == 3 and events[0]["lines"] == 2 and events[0]["written"] == 2
                      and events[0]["tickets"] == 1 and events[0]["applications"] == 1
                      and events[0]["log_lines"] is None and events[1]["log_lines"] == 3
                      and all(e["guild_id"] == str(GUILD) and str(ADA) not in jsonlib.dumps(e)
                              for e in events))
                check("the other server's record of them is still there",
                      len(fake.store.staff_records(OTHER, user_id=ADA)) == 1)
                status, body = await call("GET", listing, win)
                check("and they are off the list",
                      status == 200 and [p["id"] for p in body["people"]] == [str(BEA), str(CY)])
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        console.tray_running = real_tray_running
        fake.store.close()

    # ---- the page
    static = Path(__file__).resolve().parent / "panel" / "static"
    script = (static / "app.js").read_text(encoding="utf-8")
    check("the page leaves the action log alone unless the box is ticked",
          "box.checked = false;" in script
          and "body: { user_id: p.id, confirm: typed, log: box.checked }" in script)
    check("and takes a typed user id as text, never as a number",
          "/^\\d{15,20}$/.test(id)" in script and "Number(id" not in script)


# ---- stand-ins for the security, server log and layout tests ----
#
# Just enough of a Discord server for the code under test to read and to act
# on. Roles compare by their position, as Discord's do, and everything the
# code does to the server is recorded so a check can look at it afterwards.

SEC_GUILD, SEC_OWNER, SEC_BOT = 710000000000000001, 710000000000000002, 710000000000000003


def _sec_refusal(status: int = 403):
    import discord
    from types import SimpleNamespace

    response = SimpleNamespace(status=status, reason="refused")
    return (discord.Forbidden if status == 403 else discord.NotFound)(response, "refused")


class _SecRole:
    def __init__(self, rid, name, position, perms=0, *, managed=False, default=False, colour=0) -> None:
        import discord

        self.id, self.name, self.position = int(rid), name, position
        self.permissions = discord.Permissions(perms)
        self.managed, self._default = managed, default
        self.colour = discord.Colour(colour)
        self.hoist = self.mentionable = False
        self.members: list = []
        self.tags = None
        self.mention = f"<@&{rid}>"
        self.refuse = False

    def is_default(self) -> bool:
        return self._default

    def __lt__(self, other) -> bool:
        return self.position < other.position

    def __le__(self, other) -> bool:
        return self.position <= other.position

    def __gt__(self, other) -> bool:
        return self.position > other.position

    def __ge__(self, other) -> bool:
        return self.position >= other.position

    async def edit(self, *, permissions=None, reason=None) -> None:
        if self.refuse:
            raise _sec_refusal()
        self.permissions = permissions


class _SecMember:
    def __init__(self, guild, uid, name, roles=(), *, bot=False, perms=0, days_old=400) -> None:
        import datetime
        from types import SimpleNamespace

        import discord

        self.guild, self.id, self.name, self.bot = guild, int(uid), name, bot
        self.display_name = self.global_name = name
        self.roles = [guild.default_role, *roles]
        self.guild_permissions = discord.Permissions(perms)
        self.mention = f"<@{uid}>"
        self.joined_at = None
        self.kicked = False
        self.timed_out_until = None
        self.created_at = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=days_old)
        self.display_avatar = SimpleNamespace(url="https://cdn.discordapp.com/embed/avatars/0.png")
        guild._members[self.id] = self

    def __str__(self) -> str:
        return self.name

    @property
    def top_role(self):
        return max(self.roles, key=lambda r: r.position)

    async def remove_roles(self, *roles, reason=None) -> None:
        self.roles = [r for r in self.roles if r not in roles]

    async def add_roles(self, *roles, reason=None) -> None:
        self.roles += [r for r in roles if r not in self.roles]

    async def kick(self, reason=None) -> None:
        self.kicked = True
        self.guild._members.pop(self.id, None)

    async def timeout(self, until, /, *, reason=None) -> None:
        import datetime

        if getattr(self, "refuse_timeout", False) or self.guild_permissions.administrator:
            raise _sec_refusal()
        if isinstance(until, datetime.timedelta):
            until = datetime.datetime.now(datetime.timezone.utc) + until
        self.timed_out_until = until


class _SecChannel:
    def __init__(self, guild, cid, name, kind=None, *, position=0, category_id=None, overwrites=None) -> None:
        import discord

        self.guild, self.id, self.name = guild, int(cid), name
        self.type = kind or discord.ChannelType.text
        self.position, self.category_id = position, category_id
        self.overwrites = dict(overwrites or {})
        self.mention = f"<#{cid}>"
        self.topic, self.nsfw, self.slowmode_delay = "", False, 0
        self.bitrate, self.user_limit = 64000, 0
        self.sent: list = []
        self.can_send = True

    def permissions_for(self, _member):
        import discord

        return discord.Permissions(send_messages=self.can_send, embed_links=self.can_send)

    async def send(self, content=None, **kwargs):
        from types import SimpleNamespace

        if not self.can_send:
            raise _sec_refusal()
        message = SimpleNamespace(id=990000 + len(self.sent), channel=self, content=content, edited=None, **kwargs)

        async def edit(**changes) -> None:
            message.edited = changes

        message.edit = edit
        self.sent.append(message)
        return message

    async def fetch_message(self, message_id):
        return next(m for m in self.sent if m.id == message_id)


class _SecGuild:
    def __init__(self, gid=SEC_GUILD, owner_id=SEC_OWNER, bot_id=SEC_BOT) -> None:
        from types import SimpleNamespace

        import discord

        self.id, self.owner_id, self.name = int(gid), int(owner_id), "Test server"
        self.member_count = 0
        self.bitrate_limit = 96000
        everyone = discord.Permissions(view_channel=True, send_messages=True, add_reactions=True, connect=True)
        self.default_role = _SecRole(gid, "@everyone", 0, everyone.value, default=True)
        self.roles = [self.default_role]
        self._members: dict = {}
        self.channels: list = []
        self.edits: list = []
        self._ids = 960000000000000000
        self.bot_role = self.add_role("Goobers", 10, discord.Permissions(administrator=True).value, managed=True)
        self.bot_role.tags = SimpleNamespace(bot_id=bot_id)
        self.me = _SecMember(self, bot_id, "Goobers", [self.bot_role], bot=True,
                             perms=discord.Permissions(administrator=True).value)

    def new_id(self) -> int:
        self._ids += 1
        return self._ids

    def add_role(self, name, position, perms=0, **kw):
        role = _SecRole(kw.pop("rid", None) or self.new_id(), name, position, perms, **kw)
        self.roles.append(role)
        return role

    def add_channel(self, name, kind=None, **kw):
        channel = _SecChannel(self, kw.pop("cid", None) or self.new_id(), name, kind, **kw)
        self.channels.append(channel)
        return channel

    @property
    def text_channels(self) -> list:
        import discord

        return [c for c in self.channels if c.type == discord.ChannelType.text]

    def get_member(self, uid):
        return self._members.get(int(uid))

    async def fetch_member(self, uid):
        member = self._members.get(int(uid))
        if member is None:
            raise _sec_refusal(404)
        return member

    def get_channel(self, cid):
        return next((c for c in self.channels if c.id == int(cid or 0)), None)

    def get_role(self, rid):
        return next((r for r in self.roles if r.id == int(rid)), None)

    async def edit(self, **changes) -> None:
        self.edits.append(changes)

    # -- what a rebuild calls --

    async def create_role(self, *, name, permissions, colour, hoist, mentionable, reason):
        return self.add_role(name, 1, permissions.value, colour=colour.value)

    async def edit_role_positions(self, positions, *, reason=None) -> None:
        for role, place in positions.items():
            role.position = place

    async def _make(self, kind, name, *, category=None, overwrites=None, position=0, **_):
        if name == "refuse-me":
            raise _sec_refusal()
        return self.add_channel(name, kind, position=position,
                                category_id=category.id if category is not None else None,
                                overwrites=overwrites)

    async def create_category(self, name, **kw):
        import discord

        return await self._make(discord.ChannelType.category, name, **kw)

    async def create_text_channel(self, name, *, news=False, **kw):
        import discord

        return await self._make(discord.ChannelType.news if news else discord.ChannelType.text, name, **kw)

    async def create_voice_channel(self, name, **kw):
        import discord

        return await self._make(discord.ChannelType.voice, name, **kw)

    async def create_stage_channel(self, name, **kw):
        import discord

        return await self._make(discord.ChannelType.stage_voice, name, **kw)

    async def create_forum(self, name, **kw):
        import discord

        return await self._make(discord.ChannelType.forum, name, **kw)


class _SecBot:
    """A bot with real settings, a real database and a real audit log, in a
    temp folder, and one stand-in server."""

    def __init__(self, guild) -> None:
        from types import SimpleNamespace

        from core.config import Config
        from core.otp import OneTimeCodes
        from core.requests import PurgeRequestStore
        from core.security import AuditLog
        from core.storage import Storage
        from core.vote import PurgeVoteStore

        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        root = Path(self._tmp.name)
        (root / "data").mkdir()
        self.root = root
        self.cfg = Config(root / "config.json")
        self.store = Storage(root / "data" / "bot.db")
        self.audit = AuditLog(root / "data" / "audit.jsonl")
        self.data_dir = root / "data"
        self.wipe_codes = OneTimeCodes()
        self.purge_requests = PurgeRequestStore()
        self.purge_votes = PurgeVoteStore()
        self.guilds = [guild]
        self.user = SimpleNamespace(id=SEC_BOT)
        self.intents = SimpleNamespace(members=True)
        self.members_intent = True
        self.latency = 0.0
        self.cogs: dict = {}
        self.dms: dict = {}
        self.cfg.ensure_guild(guild.id, guild.name)

    def get_guild(self, gid):
        return next((g for g in self.guilds if g.id == int(gid)), None)

    def get_user(self, uid):
        """Somebody to DM. What is sent is kept in self.dms, by user id."""
        from types import SimpleNamespace

        uid = int(uid)
        if uid in getattr(self, "dms_refused", ()):
            async def refuse(**kwargs):
                raise _sec_refusal()
            return SimpleNamespace(id=uid, send=refuse)

        async def send(content=None, **kwargs):
            self.dms.setdefault(uid, []).append(SimpleNamespace(content=content, **kwargs))

        return SimpleNamespace(id=uid, send=send)

    async def fetch_user(self, uid):
        return self.get_user(uid)

    def get_cog(self, name):
        return self.cogs.get(name)

    def is_closed(self) -> bool:
        return False

    def add_dynamic_items(self, *_items) -> None:
        return None

    async def close(self) -> None:
        return None

    def done(self) -> None:
        self.store.close()
        self._tmp.cleanup()


def _sec_entry(guild, action, user_id, **fields):
    """An audit-log entry as discord.py hands one to a listener."""
    from types import SimpleNamespace

    class _Diff(SimpleNamespace):
        def __iter__(self):
            return iter(self.__dict__.items())

    entry = SimpleNamespace(
        guild=guild, action=SimpleNamespace(name=action), user_id=user_id,
        user=fields.pop("user", None), target=fields.pop("target", None),
        before=_Diff(**fields.pop("before", {})), after=_Diff(**fields.pop("after", {})),
        extra=fields.pop("extra", None), reason=fields.pop("reason", None),
    )
    return entry


def test_guard_and_down_alerts() -> None:
    """The anti-raid's and anti-nuke's arithmetic, and the tray's down alert."""
    print("security arithmetic and the down alert")
    import discord

    from core import downtime, guard
    from core.config import Config

    # ---- windows
    window = guard.Window()
    hits = [len(window.add("g", t, 10, t)) for t in (0.0, 1.0, 2.0)]
    check("a window counts what falls inside it", hits == [1, 2, 3])
    check("and forgets what slides out of it", len(window.add("g", 11.5, 10, 11.5)) == 2)
    check("a weight counts as that many at once", len(window.add("p", 0.0, 60, weight=5)) == 5)
    window.clear("g")
    check("a cleared key starts again", len(window.add("g", 12.0, 10)) == 1)

    # ---- the lockdown's permissions
    before = discord.Permissions(view_channel=True, send_messages=True, add_reactions=True,
                                 connect=True, create_public_threads=False).value
    locked, removed = guard.lock_bits(before)
    as_perms = discord.Permissions(locked)
    check("a lockdown takes talking and reacting off @everyone, and leaves reading",
          not as_perms.send_messages and not as_perms.add_reactions
          and as_perms.view_channel and as_perms.connect)
    check("and remembers only what @everyone actually had",
          removed == discord.Permissions(send_messages=True, add_reactions=True).value)
    changed_meanwhile = locked | discord.Permissions(attach_files=True).value
    after = guard.unlock_value(changed_meanwhile, removed)
    check("ending it puts back what it took and keeps what was changed meanwhile",
          after == before | discord.Permissions(attach_files=True).value)
    check("and never hands @everyone more than the lockdown took",
          not discord.Permissions(guard.unlock_value(0, removed)).create_public_threads)

    # ---- settings
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        cfg = Config(Path(tmp) / "config.json")
        check("the anti-raid starts from ten joins in a minute, lifting after an hour",
              guard.raid_settings(cfg) == {"joins": 10, "window": 60, "minutes": 60, "pause_invites": True})
        cfg.set("security.raid_joins", 1)
        cfg.set("security.raid_window_seconds", "soon")
        cfg.set("security.lockdown_minutes", True)
        odd = guard.raid_settings(cfg)
        check("silly numbers are kept inside sane limits", odd["joins"] == 3 and odd["window"] == 60
              and odd["minutes"] == 60)
        check("the anti-nuke's limits, with 0 meaning no limit",
              guard.nuke_settings(cfg)["limits"] == {"channel_deletes": 3, "role_deletes": 3,
                                                       "bans": 5, "channel_creates": 8,
                                                       "timeouts": 5, "role_removals": 8,
                                                       "webhooks": 3, "renames": 6, "emoji_deletes": 5})
        plain = guard.nuke_settings(cfg, hour=3)
        check("out of the box it times somebody out for a day, DMs the owners and guards Administrator,"
              " and leaves bots being added alone",
              plain["timeout_minutes"] == 1440 and plain["dm_owner"] and plain["guard_admin"]
              and not plain["guard_bots"] and not plain["strict"])
        cfg.set("security.nuke_timeout_minutes", 10 ** 9)
        check("a timeout is never longer than Discord allows",
              guard.nuke_settings(cfg)["timeout_minutes"] == 28 * 24 * 60)
        cfg.set("security.strict_hours", True)
        check("the strict hours run from midnight to eight to start with",
              guard.strict_now(cfg, 0) and guard.strict_now(cfg, 7) and not guard.strict_now(cfg, 8)
              and not guard.strict_now(cfg, 23))
        strict = guard.nuke_settings(cfg, hour=3)
        check("and halve every limit, rounding up, never to 0",
              strict["strict"] and strict["limits"]["channel_deletes"] == 2 and strict["limits"]["bans"] == 3
              and strict["limits"]["webhooks"] == 2 and guard.strict_limit(1) == 1 and guard.strict_limit(0) == 0)
        cfg.set("security.strict_from_hour", 22)
        cfg.set("security.strict_to_hour", 7)
        check("hours that run through midnight",
              guard.strict_now(cfg, 23) and guard.strict_now(cfg, 2) and not guard.strict_now(cfg, 12)
              and not guard.strict_now(cfg, 7))
        cfg.set("security.strict_to_hour", 22)
        check("the same hour twice means all day", guard.strict_now(cfg, 12) and guard.strict_now(cfg, 3))
        cfg.set("security.strict_hours", False)
        check("and switched off, never", not guard.strict_now(cfg, 23))
        cfg.ensure_guild(SEC_GUILD, "Test")
        gcfg = cfg.for_guild(SEC_GUILD)
        check("both protections start switched off in a new server",
              gcfg.get("security.raid_enabled") is False and gcfg.get("security.nuke_enabled") is False)
        text, mentions = guard.alert_ping(gcfg, SEC_OWNER)
        check("with no alert roles chosen an alert pings the server owner, and only them",
              text == f"<@{SEC_OWNER}>" and [u.id for u in mentions.users] == [SEC_OWNER]
              and mentions.roles is False and mentions.everyone is False)
        gcfg.set("security.alert_role_ids", ["720000000000000001"])
        text, mentions = guard.alert_ping(gcfg, SEC_OWNER)
        check("with alert roles it pings those instead",
              text == "<@&720000000000000001>" and mentions.users is False
              and [r.id for r in mentions.roles] == [720000000000000001])
        check("the down alert pings the alert roles when it has none of its own",
              downtime.down_role_ids(gcfg) == [720000000000000001])
        gcfg.set("security.down_alert_role_ids", ["720000000000000002", "nonsense", None])
        check("and its own roles when it has them, skipping anything that is not an id",
              downtime.down_role_ids(gcfg) == [720000000000000002])
        check("which leaves every other alert pinging the alert roles",
              guard.alert_ping(gcfg, SEC_OWNER)[0] == "<@&720000000000000001>")
        check("an alert falls back to the log channel", guard.alert_channel_id(gcfg) is None)
        gcfg.set("log_channel_id", "720000000000000009")
        check("when there is one", guard.alert_channel_id(gcfg) == 720000000000000009)
        gcfg.set("security.trusted_user_ids", ["720000000000000005"])
        check("the owner and the trusted list are trusted, nobody else",
              guard.trusted(gcfg, SEC_OWNER, SEC_OWNER) and guard.trusted(gcfg, 720000000000000005, SEC_OWNER)
              and not guard.trusted(gcfg, 720000000000000006, SEC_OWNER))
        check("every anti-nuke action belongs to one check",
              guard.NUKE_ACTIONS == {"channel_delete": "channel_deletes", "role_delete": "role_deletes",
                                     "ban": "bans", "kick": "bans", "member_prune": "bans",
                                     "channel_create": "channel_creates", "member_update": "timeouts",
                                     "member_role_update": "role_removals", "webhook_create": "webhooks",
                                     "channel_update": "renames", "role_update": "renames",
                                     "emoji_delete": "emoji_deletes", "sticker_delete": "emoji_deletes"})
        check("every check, and every one-off, has words for the alert",
              set(guard.NUKE_CHECKS) | {"admin_grant", "bot_add", "quarantine"} == set(guard.INCIDENT_WORDS))
        cfg.set("owner_ids", ["720000000000000007"])
        check("the people in charge: the owner, the bot's owners and the trusted list",
              guard.in_charge(gcfg, SEC_OWNER, SEC_OWNER) and guard.in_charge(gcfg, 720000000000000005, SEC_OWNER)
              and guard.in_charge(gcfg, 720000000000000007, SEC_OWNER)
              and not guard.in_charge(gcfg, 720000000000000006, SEC_OWNER))

        import datetime
        mod, victim = 720000000000000010, 720000000000000011

        def entry(action, target=victim, **fields):
            return _sec_entry(None, action, mod, target=discord.Object(target), **fields)

        until = datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc)
        check("a timeout of somebody else counts, lifting one does not",
              guard.nuke_check("member_update", entry("member_update", after={"timed_out_until": until})) == "timeouts"
              and guard.nuke_check("member_update", entry("member_update", after={"timed_out_until": None})) is None
              and guard.nuke_check("member_update", entry("member_update", after={"nick": "x"})) is None)
        role = discord.Object(720000000000000012)
        check("roles taken off somebody else count; roles given, or dropped by oneself, do not",
              guard.nuke_check("member_role_update", entry("member_role_update", before={"roles": [role]})) == "role_removals"
              and guard.nuke_check("member_role_update", entry("member_role_update", after={"roles": [role]})) is None
              and guard.nuke_check("member_role_update",
                                   entry("member_role_update", target=mod, before={"roles": [role]})) is None)
        check("a rename counts, other changes to a channel or role do not",
              guard.nuke_check("channel_update", entry("channel_update", after={"name": "x"})) == "renames"
              and guard.nuke_check("role_update", entry("role_update", after={"colour": 1})) is None)
        admin = discord.Permissions(administrator=True)
        check("a role given Administrator is dangerous; given Ban Members it is not",
              guard.dangerous_gained(discord.Permissions.none(), admin, everyone=False) == ["administrator"]
              and guard.dangerous_gained(0, discord.Permissions(ban_members=True), everyone=False) == [])
        check("but @everyone given Ban Members or Mention @everyone is",
              guard.dangerous_gained(0, discord.Permissions(ban_members=True, mention_everyone=True,
                                                            send_messages=True), everyone=True)
              == ["ban_members", "mention_everyone"])
        check("a power the role already had is not counted again",
              guard.dangerous_gained(admin, admin, everyone=False) == [])
        check("taking powers away leaves every other permission alone",
              guard.take_powers(discord.Permissions(administrator=True, send_messages=True).value, ["administrator"])
              == discord.Permissions(send_messages=True).value)

    # ---- the down alert
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)
        (root / "data").mkdir()
        CHANNEL = 730000000000000001
        cfg = Config(root / "config.json")
        cfg.ensure_guild(SEC_GUILD, "Test")
        cfg.for_guild(SEC_GUILD).set("security.alert_channel_id", str(CHANNEL))
        cfg.save()
        sent: list = []
        answer = {"ok": True, "permanent": False}

        def send(token, channel_id, content, mentions):
            sent.append((token, channel_id, content, mentions))
            return answer["ok"], answer["permanent"]

        clock = [10_000.0]

        def beat(at, connected=True) -> None:
            downtime.write_heartbeat(root / "data", connected=connected, started=0.0,
                                     owners={str(SEC_GUILD): str(SEC_OWNER)}, now=at)

        watch = downtime.Watch(root, send=send, token=lambda: "the-token", clock=lambda: clock[0])
        beat(10_000.0)
        check("a fresh heartbeat is the bot up", watch.tick(True) == "up" and not sent)
        clock[0] = 10_100.0
        check("a quiet bot is not mentioned at once", watch.tick(False) == "down, waiting" and not sent)
        clock[0] = 10_000.0 + 3 * 60 + 1
        said = watch.tick(False)
        check("after three minutes it is said to be down, pinging the server owner",
              said == "said down" and len(sent) == 1 and sent[0][0] == "the-token"
              and sent[0][1] == CHANNEL and sent[0][2].startswith(f"<@{SEC_OWNER}> ")
              and "The bot is down" in sent[0][2] and "stopped by itself" in sent[0][2]
              and sent[0][3] == {"parse": [], "users": [str(SEC_OWNER)]})
        check("once", watch.tick(False) == "down, already said" and len(sent) == 1)
        clock[0] += 60
        beat(clock[0])
        check("and back, without a ping", watch.tick(True) == "said back" and len(sent) == 2
              and "The bot is back" in sent[1][2] and "<@" not in sent[1][2]
              and sent[1][3] == {"parse": []})
        state = downtime.read_json(root / "data" / downtime.STATE) or {}
        check("the outage is forgotten once it is over", "outage" not in state)

        # A short outage -- an update -- is never mentioned.
        clock[0] += 80
        check("a short outage waits", watch.tick(False) == "down, waiting")
        clock[0] += 40
        beat(clock[0])
        check("a short outage is not mentioned at all",
              watch.tick(True) == "short outage, not mentioned" and len(sent) == 2)

        # Stopped from the tray: said, and truthfully.
        watch.mark_stopped()
        clock[0] += 100
        watch.tick(False)
        clock[0] += 100
        watch.tick(False)
        check("a bot stopped on purpose is said to be stopped, not crashed",
              len(sent) == 3 and "stopped from the tray" in sent[2][2])
        watch.clear_stopped()
        beat(clock[0])
        watch.tick(True)

        # Discord refuses the channel for good: given up on, not retried forever.
        answer.update(ok=False, permanent=True)
        clock[0] += 100
        watch.tick(False)
        clock[0] += 100
        check("a channel that refuses for good is given up on", watch.tick(False) == "said down"
              and watch.tick(False) == "down, already said")
        answer.update(ok=False, permanent=False)
        before_count = len(sent)
        beat(clock[0])
        check("one that cannot be reached right now is tried again",
              watch.tick(True) == "back, still telling" and watch.tick(True) == "back, still telling"
              and len(sent) == before_count + 2)
        answer.update(ok=True, permanent=False)
        check("until it goes through", watch.tick(True) == "said back")

        # The PC was off: nobody watched, so the gap is said afterwards.
        beat(clock[0])
        clock[0] += 3600
        later = downtime.Watch(root, send=send, token=lambda: "the-token", clock=lambda: clock[0])
        check("after the PC was off, the bot is given time to start", later.tick(False) == "down, waiting")
        clock[0] += 30
        beat(clock[0])
        count = len(sent)
        check("and when it is back, how long it was offline is said",
              later.tick(True) == "said it was offline" and len(sent) == count + 1
              and "offline" in sent[-1][2] and "<@" not in sent[-1][2])
        beat(clock[0])
        clock[0] += 100
        soon = downtime.Watch(root, send=send, token=lambda: "the-token", clock=lambda: clock[0])
        soon.tick(False)
        clock[0] += 20
        beat(clock[0])
        check("a quick restart of the whole PC is not mentioned",
              soon.tick(True) == "short outage, not mentioned" and len(sent) == count + 1)

        # Quitting the tray: nobody will be watching, so it is said at once.
        soon.tray_quitting()
        check("closing the tray says the bot is stopping, straight away",
              len(sent) == count + 2 and "tray icon on the server PC was closed" in sent[-1][2])
        clock[0] += 3600
        beat(clock[0])
        after_quit = downtime.Watch(root, send=send, token=lambda: "the-token", clock=lambda: clock[0])
        check("and the next tray says when it is back",
              after_quit.tick(True) == "said back" and "The bot is back" in sent[-1][2])

        # Roles chosen for the down alert are pinged, and only those.
        cfg = Config(root / "config.json")
        cfg.for_guild(SEC_GUILD).set("security.alert_role_ids", ["720000000000000001"])
        cfg.for_guild(SEC_GUILD).set("security.down_alert_role_ids",
                                     ["720000000000000002", "720000000000000003"])
        cfg.save()
        clock[0] += 60
        beat(clock[0])
        after_quit.tick(True)
        clock[0] += 3 * 60 + 1
        count = len(sent)
        check("the down alert pings the roles chosen for it, and nobody else",
              after_quit.tick(False) == "said down" and len(sent) == count + 1
              and sent[-1][2].startswith("<@&720000000000000002> <@&720000000000000003> ")
              and "720000000000000001" not in sent[-1][2] and f"<@{SEC_OWNER}>" not in sent[-1][2]
              and sent[-1][3] == {"parse": [], "roles": ["720000000000000002", "720000000000000003"]})
        clock[0] += 60
        beat(clock[0])
        check("and the back message still pings nobody",
              after_quit.tick(True) == "said back" and "<@" not in sent[-1][2] and sent[-1][3] == {"parse": []})
        cfg = Config(root / "config.json")
        cfg.for_guild(SEC_GUILD).set("security.down_alert_role_ids", [])
        cfg.save()
        clock[0] += 60
        beat(clock[0])
        after_quit.tick(True)
        clock[0] += 3 * 60 + 1
        check("with none chosen it falls back to the alert roles",
              after_quit.tick(False) == "said down" and sent[-1][2].startswith("<@&720000000000000001> ")
              and sent[-1][3] == {"parse": [], "roles": ["720000000000000001"]})
        clock[0] += 60
        beat(clock[0])
        after_quit.tick(True)

        # No token, no alert channel, or switched off: nothing is sent.
        bare = downtime.Watch(root, send=send, token=lambda: "", clock=lambda: clock[0])
        clock[0] += 3600
        count = len(sent)
        check("without a bot token nothing is sent", bare.tick(False) == "said down" and len(sent) == count)
        cfg = Config(root / "config.json")
        cfg.set("security.down_alerts", False)
        cfg.save()
        check("switched off, the watch does nothing", bare.tick(False) == "off" and len(sent) == count)
        check("and the heartbeat never holds the token",
              "the-token" not in (root / "data" / downtime.HEARTBEAT).read_text(encoding="utf-8"))

    tray = (Path(__file__).resolve().parent / "tray.py").read_text(encoding="utf-8")
    check("the tray looks at the heartbeat off its own thread, and says why the bot stopped",
          "threading.Thread(target=look, daemon=True).start()" in tray
          and "watch.mark_stopped(why)" in tray and "watch.tray_quitting()" in tray
          and 'do(stop_on_purpose("it was stopped from the owner window"))' in tray)
    downtime_src = (Path(__file__).resolve().parent / "core" / "downtime.py").read_text(encoding="utf-8")
    check("the down alert never loads discord.py into the tray",
          "import discord" not in downtime_src)


def test_raid_and_nuke() -> None:
    """The anti-raid and the anti-nuke, on a stand-in server."""
    print("anti-raid and anti-nuke")
    import discord

    from cogs.security import Security
    from core import downtime

    guild = _SecGuild()
    bot = _SecBot(guild)
    alerts = guild.add_channel("alerts")
    gcfg = bot.cfg.for_guild(guild.id)
    gcfg.set("security.alert_channel_id", str(alerts.id))
    bot.cfg.set("security.raid_joins", 3)
    cog = Security(bot)
    bot.cogs["Security"] = cog
    everyone_before = guild.default_role.permissions.value

    async def run() -> None:
        # ---- anti-raid, switched off
        for n in range(4):
            await cog.on_member_join(_SecMember(guild, 740000000000000000 + n, f"early{n}"))
        check("with the anti-raid off, a wave of joins does nothing",
              bot.store.active_lockdown(guild.id) is None and not alerts.sent)

        # ---- switched on: three joins in a minute
        gcfg.set("security.raid_enabled", True)
        raiders = [_SecMember(guild, 741000000000000000 + n, f"raider{n}", days_old=1) for n in range(3)]
        await cog.on_member_join(raiders[0])
        await cog.on_member_join(raiders[1])
        check("two joins are not a raid", bot.store.active_lockdown(guild.id) is None)
        await cog.on_member_join(raiders[2])
        lock = bot.store.active_lockdown(guild.id)
        perms = guild.default_role.permissions
        check("the third starts a lockdown", lock is not None and lock["started_by"] == "the anti-raid")
        check("@everyone can no longer talk or react, and can still read",
              not perms.send_messages and not perms.add_reactions and perms.view_channel)
        pause = guild.edits[-1].get("invites_disabled_until") if guild.edits else None
        check("invites are paused for as long as the lockdown lasts",
              pause is not None and abs(pause.timestamp() - lock["ends_at"]) < 2)
        check("the three who joined are written down",
              [j["user_id"] for j in bot.store.raid_joins(lock["id"])] == [r.id for r in raiders])
        alert = alerts.sent[-1] if alerts.sent else None
        check("the alert pings the owner, lists them, and carries the two buttons",
              alert is not None and alert.content == f"<@{SEC_OWNER}>"
              and "raider" not in alert.embed.title and str(raiders[0].id) in alert.embed.fields[0].value
              and [i.custom_id for i in alert.view.children]
              == [f"security:end:{lock['id']}", f"security:kick:{lock['id']}"])
        late = _SecMember(guild, 741000000000000009, "late", days_old=1)
        await cog.on_member_join(late)
        check("somebody joining during the lockdown is added to the list",
              len(bot.store.raid_joins(lock["id"])) == 4)
        again = await cog.start_lockdown(guild, by="x", reason="y")
        check("a second lockdown cannot start on top of the first", again.get("already") is True)

        # ---- kicking the wave
        staff = _SecMember(guild, 741000000000000010, "staffer", perms=discord.Permissions(kick_members=True).value)
        bot.store.add_raid_joins(lock["id"], [(staff.id, time.time()), (741000000000000099, time.time())])
        out = await cog.kick_raiders(guild, lock["id"], by="tester")
        check("kicking the wave kicks the raiders and leaves staff alone",
              out == {"ok": True, "kicked": 4, "skipped": 1, "gone": 1, "failed": 0}
              and all(r.kicked for r in raiders) and not staff.kicked)
        check("a lockdown from another server cannot be used",
              (await cog.kick_raiders(_SecGuild(gid=SEC_GUILD + 50), lock["id"], by="x"))["ok"] is False)

        # ---- ending it
        guild.default_role.permissions = discord.Permissions(guild.default_role.permissions.value
                                                             | discord.Permissions(attach_files=True).value)
        out = await cog.end_lockdown(guild, by="tester")
        check("ending it gives @everyone back exactly what it had, and keeps a change made meanwhile",
              out is not None and out["problems"] == []
              and guild.default_role.permissions.value
              == everyone_before | discord.Permissions(attach_files=True).value)
        check("invites are unpaused", guild.edits[-1] == {"invites_disabled_until": None,
                                                          "reason": "Lockdown ended by tester"})
        check("the buttons come off the alert, and the end is announced without a ping",
              alert.edited == {"view": None} and alerts.sent[-1].content is None
              and "over" in alerts.sent[-1].embed.title)
        check("a lockdown ends once", await cog.end_lockdown(guild, by="tester") is None)

        # ---- the timer, and a bot without Manage Roles
        bot.cfg.set("security.lockdown_minutes", 0)
        guild.default_role.refuse = True
        out = await cog.start_lockdown(guild, by="tester", reason="by hand")
        check("without Manage Roles it says members could not be silenced, and still pauses invites",
              out["ok"] and any("Manage Roles" in p for p in out["problems"])
              and out["lockdown"]["removed_perms"] == 0 and out["lockdown"]["ends_at"] is None)
        guild.default_role.refuse = False
        bot.store._db.execute("UPDATE lockdowns SET ends_at = 1 WHERE id = ?", (out["lockdown"]["id"],))
        bot.store._db.commit()
        await cog.lockdown_timer.coro(cog)
        check("a lockdown past its time is ended by the timer",
              bot.store.active_lockdown(guild.id) is None
              and bot.store.lockdown(out["lockdown"]["id"])["ended_by"] == "the timer")

        # ---- anti-nuke
        mod_role = guild.add_role("Moderator", 5, discord.Permissions(manage_channels=True).value)
        top_role = guild.add_role("Head admin", 20, discord.Permissions(administrator=True).value)
        rogue = _SecMember(guild, 742000000000000001, "rogue", [mod_role])
        for _ in range(3):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", rogue.id))
        check("with the anti-nuke off, nothing is done", mod_role in rogue.roles
              and not bot.store.recent_nuke_incidents(guild.id))
        gcfg.set("security.nuke_enabled", True)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", rogue.id))
        await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", rogue.id))
        check("two deleted channels are within the limit", mod_role in rogue.roles)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", rogue.id))
        incident = (bot.store.recent_nuke_incidents(guild.id) or [{}])[0]
        check("the third has their roles taken off them",
              mod_role not in rogue.roles and incident.get("action") == "stripped"
              and incident.get("role_ids") == [mod_role.id] and incident.get("count") == 3)
        nuke_alert = alerts.sent[-1]
        check("the alert says who and what, pings, and offers the roles back",
              nuke_alert.content == f"<@{SEC_OWNER}>" and "rogue" in nuke_alert.embed.title
              and [i.custom_id for i in nuke_alert.view.children] == [f"security:restore:{incident['id']}"])
        check("and they are timed out for a day", rogue.timed_out_until is not None
              and incident.get("timeout_until") and abs(incident["timeout_until"] - time.time() - 86400) < 5)
        out = await cog.give_roles_back(guild, incident["id"], by="tester")
        check("one button gives them back and lifts the timeout",
              out == {"ok": True, "given": 1, "missing": 0, "unmuted": True}
              and mod_role in rogue.roles and rogue.timed_out_until is None)
        check("but only once", (await cog.give_roles_back(guild, incident["id"], by="tester"))["ok"] is False)

        boss = _SecMember(guild, 742000000000000002, "boss", [mod_role, top_role])
        for _ in range(5):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "ban", boss.id))
        incident = bot.store.recent_nuke_incidents(guild.id)[0]
        check("a role above the bot's own is kept, and the alert says to move the bot's role",
              incident["user_id"] == boss.id and top_role in boss.roles and mod_role not in boss.roles
              and "Head admin" in (incident["problem"] or ""))

        rogue_bot = _SecMember(guild, 742000000000000003, "nukebot", [mod_role], bot=True)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "member_prune", rogue_bot.id,
                                                       extra=type("X", (), {"members_removed": 9})()))
        incident = bot.store.recent_nuke_incidents(guild.id)[0]
        check("a prune counts as every member it removed, and a bot doing it is kicked",
              incident["user_id"] == rogue_bot.id and rogue_bot.kicked and incident["action"] == "kicked")

        trusted = _SecMember(guild, 742000000000000004, "friendly-mod-bot", [mod_role], bot=True)
        gcfg.set("security.trusted_user_ids", [str(trusted.id)])
        for _ in range(3):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "role_delete", trusted.id))
        incident = bot.store.recent_nuke_incidents(guild.id)[0]
        check("somebody trusted is reported and left alone",
              incident["user_id"] == trusted.id and incident["action"] == "trusted"
              and not trusted.kicked and mod_role in trusted.roles)
        for _ in range(3):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", guild.owner_id))
        check("the server owner is never acted on", bot.store.recent_nuke_incidents(guild.id)[0]["action"] == "trusted")
        count = len(bot.store.recent_nuke_incidents(guild.id))
        for _ in range(10):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", SEC_BOT))
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_update", rogue.id))
        check("the bot's own work, and actions outside the checks, are never counted",
              len(bot.store.recent_nuke_incidents(guild.id)) == count)

        # ---- the heartbeat and the checks
        cog._connected = True
        cog.write_heartbeat()
        beat = downtime.read_json(bot.data_dir / downtime.HEARTBEAT) or {}
        check("the heartbeat says connected, and who owns each server",
              beat.get("connected") is True and beat.get("owners") == {str(guild.id): str(SEC_OWNER)})
        checks = {c["text"]: c["ok"] for c in cog.checks(guild)}
        check("the checks see the member list, the permissions and the alert channel",
              checks.get("The bot sees members join and leave") is True
              and checks.get("The bot has View Audit Log") is True
              and checks.get("The bot can post alerts in #alerts") is True)
        check("and a role with dangerous powers above the bot's own",
              checks.get("The bot's role sits above every role with dangerous powers") is False)
        alerts.can_send = False
        check("a test alert that cannot be posted says so",
              (await cog.test_alert(guild, "tester"))[0] is False)
        alerts.can_send = True
        events = [e["event"] for e in bot.audit.tail(200)]
        check("each of these is in the audit log",
              {"security.lockdown_started", "security.lockdown_ended", "security.raiders_kicked",
               "security.nuke_stopped", "security.roles_given_back"} <= set(events))

    try:
        asyncio.run(run())
    finally:
        bot.done()

    commands = {c.name: c for c in Security.__cog_app_commands__}
    group = commands.get("lockdown")
    check("/lockdown start, end and status exist, for Manage Server by default",
          group is not None and {c.name for c in group.commands} == {"start", "end", "status"}
          and group.default_permissions is not None and group.default_permissions.manage_guild)


def test_rogue_staff() -> None:
    """Staff gone rogue: muted as well as stripped, kept stopped, Administrator
    handed out put back, bots added kicked, the strict hours, /quarantine."""
    print("rogue staff")
    import datetime
    import sqlite3

    import discord

    from cogs.security import Security
    from core.storage import Storage

    guild = _SecGuild()
    bot = _SecBot(guild)
    alerts = guild.add_channel("alerts")
    gcfg = bot.cfg.for_guild(guild.id)
    gcfg.set("security.alert_channel_id", str(alerts.id))
    gcfg.set("security.nuke_enabled", True)
    cog = Security(bot)
    bot.cogs["Security"] = cog
    mod_role = guild.add_role("Moderator", 5, discord.Permissions(moderate_members=True, manage_roles=True).value)
    gcfg.set("staff.role_ids", [str(mod_role.id)])
    trusted_admin = _SecMember(guild, 770000000000000009, "co-owner", [mod_role])
    gcfg.set("security.trusted_user_ids", [str(trusted_admin.id)])
    victims = [_SecMember(guild, 770000000000000100 + n, f"member{n}") for n in range(10)]
    until = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)

    def mute(actor, victim):
        return _sec_entry(guild, "member_update", actor.id, target=victim, after={"timed_out_until": until})

    async def run() -> None:
        # ---- a moderator timing everybody out at night
        rogue = _SecMember(guild, 770000000000000001, "rogue-mod", [mod_role])
        for victim in victims[:4]:
            await cog.on_audit_log_entry_create(mute(rogue, victim))
        check("four timeouts in a minute are within the limit", mod_role in rogue.roles)
        await cog.on_audit_log_entry_create(mute(rogue, victims[4]))
        incident = bot.store.recent_nuke_incidents(guild.id)[0]
        check("the fifth has their roles taken and times them out",
              incident["user_id"] == rogue.id and incident["what"] == "timeouts"
              and mod_role not in rogue.roles and rogue.timed_out_until is not None
              and incident["timeout_until"] is not None)
        alert = alerts.sent[-1]
        check("the alert says they are timed out, and offers to let them go",
              "timed out until" in alert.embed.description
              and [i.custom_id for i in alert.view.children] == [f"security:restore:{incident['id']}"])
        check("the server owner is DMed a copy, saying which server",
              len(bot.dms.get(SEC_OWNER, [])) == 1
              and "Test server" in bot.dms[SEC_OWNER][0].embed.footer.text)
        note = bot.store.staff_records(guild.id, user_id=rogue.id)
        check("and it goes on their staff record, as a private note",
              len(note) == 1 and note[0]["kind"] == "note" and "5 timed out members" in note[0]["detail"]
              and note[0]["created_label"] == "the anti-nuke")

        # ---- a friend of theirs letting them go
        friend = _SecMember(guild, 770000000000000002, "friend-mod", [mod_role])
        await rogue.add_roles(mod_role)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "member_role_update", friend.id, target=rogue,
                                                       after={"roles": [mod_role]}))
        check("roles given back by somebody not in charge are taken off again",
              mod_role not in rogue.roles and "kept rogue-mod stopped" in alerts.sent[-1].embed.title
              and mod_role in friend.roles)
        rogue.timed_out_until = None
        await cog.on_audit_log_entry_create(_sec_entry(guild, "member_update", friend.id, target=rogue,
                                                       after={"timed_out_until": None}))
        check("and a timeout lifted by them is put back, to when it was going to end",
              rogue.timed_out_until is not None
              and abs(rogue.timed_out_until.timestamp() - incident["timeout_until"]) < 2)
        check("only the people in charge may press the button",
              not cog.in_charge(guild, friend.id) and cog.in_charge(guild, trusted_admin.id)
              and cog.in_charge(guild, SEC_OWNER))

        # ---- somebody in charge letting them go by hand
        await rogue.add_roles(mod_role)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "member_role_update", trusted_admin.id, target=rogue,
                                                       after={"roles": [mod_role]}))
        row = bot.store.nuke_incident(incident["id"])
        check("roles given back by somebody in charge are left, and let them go",
              mod_role in rogue.roles and row["restored_at"] is not None
              and "co-owner" in row["restored_by"])
        check("after which the button says so", (await cog.give_roles_back(guild, incident["id"], by="x"))["ok"] is False)

        # ---- stripping other staff of their roles
        rogue2 = _SecMember(guild, 770000000000000003, "rogue-two", [mod_role])
        for victim in victims[:8]:
            await cog.on_audit_log_entry_create(_sec_entry(guild, "member_role_update", rogue2.id, target=victim,
                                                           before={"roles": [mod_role]}))
        check("taking roles off eight members in a minute stops them",
              bot.store.recent_nuke_incidents(guild.id)[0]["what"] == "role_removals" and mod_role not in rogue2.roles)

        # ---- Administrator handed out
        helper = guild.add_role("Helper", 3)
        rogue3 = _SecMember(guild, 770000000000000004, "rogue-three", [mod_role])
        before = helper.permissions
        helper.permissions = discord.Permissions(administrator=True, send_messages=True)
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "role_update", rogue3.id, target=helper,
            before={"permissions": before}, after={"permissions": helper.permissions}))
        incident = bot.store.recent_nuke_incidents(guild.id)[0]
        check("a role given Administrator has it taken back, and keeps everything else",
              not helper.permissions.administrator and helper.permissions.send_messages)
        check("and whoever gave it is stopped there and then, the alert saying what was put back",
              incident["user_id"] == rogue3.id and incident["what"] == "admin_grant" and incident["count"] == 1
              and mod_role not in rogue3.roles and "took Administrator back off the role Helper" in incident["undone"]
              and "Administrator back off" in alerts.sent[-1].embed.description)

        everyone = guild.default_role
        old = everyone.permissions
        everyone.permissions = discord.Permissions(old.value | discord.Permissions(ban_members=True).value)
        rogue4 = _SecMember(guild, 770000000000000005, "rogue-four", [mod_role])
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "role_update", rogue4.id, target=everyone,
            before={"permissions": old}, after={"permissions": everyone.permissions}))
        check("@everyone given Ban Members has it taken back",
              not everyone.permissions.ban_members and everyone.permissions.value == old.value
              and mod_role not in rogue4.roles)

        boss_role = guild.add_role("Admins", 8, discord.Permissions(administrator=True).value)
        rogue5 = _SecMember(guild, 770000000000000006, "rogue-five", [mod_role])
        pal = _SecMember(guild, 770000000000000007, "pal", [boss_role])
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "member_role_update", rogue5.id, target=pal, after={"roles": [boss_role]}))
        check("a role with Administrator given to somebody is taken back off them",
              boss_role not in pal.roles and mod_role not in rogue5.roles
              and bot.store.recent_nuke_incidents(guild.id)[0]["what"] == "admin_grant")

        alerts_before = len(alerts.sent)
        helper.permissions = discord.Permissions(administrator=True)
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "role_update", rogue3.id, target=helper,
            before={"permissions": discord.Permissions.none()}, after={"permissions": helper.permissions}))
        check("a second grant moments later is put back without raising the alarm again",
              not helper.permissions.administrator and len(alerts.sent) == alerts_before)

        helper.permissions = discord.Permissions(administrator=True)
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "role_update", SEC_OWNER, target=helper,
            before={"permissions": discord.Permissions.none()}, after={"permissions": helper.permissions}))
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "role_update", trusted_admin.id, target=helper,
            before={"permissions": discord.Permissions.none()}, after={"permissions": helper.permissions}))
        check("the owner and the trusted list may hand out Administrator",
              helper.permissions.administrator and len(alerts.sent) == alerts_before)
        botrole = guild.add_role("SomeBot", 2, discord.Permissions(administrator=True).value, managed=True)
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "role_create", rogue6_id := 770000000000000010, target=botrole,
            after={"permissions": botrole.permissions}))
        check("a bot's own role, made by Discord as it is invited, is left to the bot-add guard",
              botrole.permissions.administrator and len(alerts.sent) == alerts_before)

        bot.cfg.set("security.guard_admin_grants", False)
        helper.permissions = discord.Permissions.none()
        rogue6 = _SecMember(guild, 770000000000000008, "rogue-six", [mod_role])
        helper.permissions = discord.Permissions(administrator=True)
        await cog.on_audit_log_entry_create(_sec_entry(
            guild, "role_update", rogue6.id, target=helper,
            before={"permissions": discord.Permissions.none()}, after={"permissions": helper.permissions}))
        check("with that switched off, nothing is put back", helper.permissions.administrator and mod_role in rogue6.roles)
        bot.cfg.set("security.guard_admin_grants", True)

        # ---- bots added
        newbot = _SecMember(guild, 770000000000000020, "nukebot", bot=True)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "bot_add", rogue6.id, target=newbot))
        check("out of the box a bot added by staff is left alone", not newbot.kicked)
        bot.cfg.set("security.guard_bot_adds", True)
        newbot2 = _SecMember(guild, 770000000000000021, "nukebot2", bot=True)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "bot_add", rogue6.id, target=newbot2))
        incident = bot.store.recent_nuke_incidents(guild.id)[0]
        check("switched on, a bot added by somebody not in charge is kicked as it arrives",
              newbot2.kicked and incident["what"] == "bot_add" and incident["user_id"] == newbot2.id
              and incident["action"] == "kicked" and mod_role in rogue6.roles)
        musicbot = _SecMember(guild, 770000000000000022, "music", bot=True)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "bot_add", SEC_OWNER, target=musicbot))
        check("and one the owner adds stays", not musicbot.kicked)

        # ---- the strict hours
        bot.cfg.set("security.strict_hours", True)
        bot.cfg.set("security.strict_from_hour", 5)
        bot.cfg.set("security.strict_to_hour", 5)
        night = _SecMember(guild, 770000000000000030, "night-owl", [mod_role])
        for _ in range(2):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", night.id))
        check("during the strict hours two deleted channels are enough",
              mod_role not in night.roles and "strict hours" in alerts.sent[-1].embed.description)
        bot.cfg.set("security.strict_hours", False)

        # ---- when the bot cannot time somebody out
        stubborn = _SecMember(guild, 770000000000000031, "stubborn", [mod_role])
        stubborn.refuse_timeout = True
        for _ in range(3):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", stubborn.id))
        incident = bot.store.recent_nuke_incidents(guild.id)[0]
        check("a timeout that fails is said, and the roles are still taken",
              incident["action"] == "stripped" and incident["timeout_until"] is None
              and "Moderate Members" in (incident["problem"] or ""))

        bot.cfg.set("security.nuke_timeout_minutes", 0)
        bare = _SecMember(guild, 770000000000000032, "bare")
        for _ in range(3):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", bare.id))
        check("with the timeout set to 0 nobody is timed out",
              bare.timed_out_until is None and bot.store.recent_nuke_incidents(guild.id)[0]["action"] == "none")
        bot.cfg.set("security.nuke_timeout_minutes", 1440)

        # ---- /quarantine
        suspect = _SecMember(guild, 770000000000000040, "suspect", [mod_role])
        out = await cog.quarantine(guild, suspect, by="owner (1)", reason="acting strange")
        row = out["incident"]
        check("quarantining somebody takes their roles and times them out, with the reason",
              out["ok"] and mod_role not in suspect.roles and suspect.timed_out_until is not None
              and row["what"] == "quarantine" and "Quarantined" in alerts.sent[-1].embed.title
              and "acting strange" in alerts.sent[-1].embed.description)
        check("and goes on their staff record as by whoever did it",
              bot.store.staff_records(guild.id, user_id=suspect.id)[0]["created_label"] == "owner (1)")
        check("the people in charge cannot be quarantined",
              (await cog.quarantine(guild, trusted_admin, by="x", reason=""))["ok"] is False
              and mod_role in trusted_admin.roles)
        out = await cog.give_roles_back(guild, row["id"], by="owner")
        check("letting them go gives everything back",
              out["ok"] and out["unmuted"] and mod_role in suspect.roles and suspect.timed_out_until is None)

        # ---- DMs
        dms = len(bot.dms.get(SEC_OWNER, []))
        bot.cfg.set("security.dm_owner_on_nuke", False)
        quiet = _SecMember(guild, 770000000000000041, "quiet", [mod_role])
        for _ in range(3):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "channel_delete", quiet.id))
        check("with DMs switched off the owner is not DMed", len(bot.dms.get(SEC_OWNER, [])) == dms)
        bot.cfg.set("owner_ids", ["770000000000000050", "770000000000000051"])
        bot.dms_refused = {770000000000000051}
        reached = await cog.tell_owners(guild, discord.Embed(title="x"))
        check("the bot's owners are DMed too, and one with DMs closed does not stop the rest",
              reached == 2 and len(bot.dms.get(770000000000000050, [])) == 1)

        events = {e["event"] for e in bot.audit.tail(400)}
        check("each of these is in the audit log",
              {"security.nuke_stopped", "security.hold_kept", "security.hold_released",
               "security.power_undone", "security.bot_add_stopped", "security.roles_given_back"} <= events)
        checks = {c["text"] for c in cog.checks(guild)}
        check("the checks ask for Moderate Members", "The bot has Moderate Members" in checks)

    try:
        asyncio.run(run())
    finally:
        bot.done()

    commands = {c.name: c for c in Security.__cog_app_commands__}
    command = commands.get("quarantine")
    check("/quarantine exists, shown to Manage Server by default, and takes a member and a reason",
          command is not None and command.default_permissions is not None
          and command.default_permissions.manage_guild
          and [p.name for p in command.parameters] == ["member", "reason"])

    # ---- a database from before 1.7.0
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        path = Path(tmp) / "bot.db"
        old = sqlite3.connect(path)
        old.execute("CREATE TABLE nuke_incidents (id INTEGER PRIMARY KEY AUTOINCREMENT, guild_id INTEGER NOT NULL,"
                    " user_id INTEGER NOT NULL, user_name TEXT, what TEXT NOT NULL, count INTEGER NOT NULL,"
                    " at REAL NOT NULL, action TEXT NOT NULL, role_ids TEXT, problem TEXT, restored_at REAL,"
                    " restored_by TEXT)")
        old.execute("INSERT INTO nuke_incidents (guild_id, user_id, what, count, at, action, role_ids)"
                    " VALUES (1, 2, 'bans', 5, 1.0, 'stripped', '[\"3\"]')")
        old.commit()
        old.close()
        store = Storage(path)
        try:
            row = store.nuke_incident(1)
            check("an older database gains the new columns, and keeps its alerts",
                  row is not None and row["timeout_until"] is None and row["undone"] is None
                  and row["role_ids"] == [3])
            check("and an old alert holds nobody past a week", store.held_incident(1, 2, time.time() - 3600) is None)
        finally:
            store.close()


def test_server_log() -> None:
    """What the server log says, and that it sends in batches."""
    print("server log")
    import discord

    from cogs.serverlog import ServerLog

    guild = _SecGuild()
    bot = _SecBot(guild)
    logs = guild.add_channel("server-log")
    cog = ServerLog(bot)
    mod = _SecMember(guild, 750000000000000001, "mod")
    victim = _SecMember(guild, 750000000000000002, "victim")
    role = guild.add_role("Helper", 3)

    def said(action, **fields):
        made = cog.describe(_sec_entry(guild, action, mod.id, user=mod, **fields), action)
        return made

    check("a ban says who banned whom", said("ban", target=victim)
          == ("moderation", "Member banned", f"<@{mod.id}> (mod) banned <@{victim.id}> (victim)."))
    gave = said("member_role_update", target=victim, after={"roles": [role]}, before={"roles": []})
    check("a role given says by whom", gave[0] == "roles" and "gave" in gave[2] and role.mention in gave[2])
    gone = said("channel_delete", target=discord.Object(1), before={"name": "general"})
    check("a deleted channel is named, since it cannot be linked", gone[0] == "server" and "#general" in gone[2])
    nick = said("member_update", target=victim, before={"nick": None}, after={"nick": "vic"})
    check("a nickname change", nick[0] == "nicknames" and "**(none)** to **vic**" in nick[2])
    import datetime
    until = datetime.datetime(2030, 1, 1, tzinfo=datetime.timezone.utc)
    timeout = said("member_update", target=victim, after={"timed_out_until": until})
    check("a timeout", timeout[0] == "moderation" and str(int(until.timestamp())) in timeout[2])
    deleted = said("message_delete", target=victim, extra=type("E", (), {"count": 2, "channel": logs})())
    check("a deleted message says whose and where, and not what it said",
          deleted[0] == "messages" and "2 messages" in deleted[2] and logs.mention in deleted[2])
    power = said("role_update", target=role, before={"permissions": discord.Permissions.none()},
                 after={"permissions": discord.Permissions(administrator=True)})
    check("a role given new powers says which", power[0] == "server" and "now allowed: administrator" in power[2])
    check("an action the log does not cover is skipped", said("sticker_create") is None)

    async def run() -> None:
        await cog.on_audit_log_entry_create(_sec_entry(guild, "ban", mod.id, user=mod, target=victim))
        check("nothing is posted without a log channel", cog._queues == {})
        bot.cfg.for_guild(guild.id).set("logs.channel_id", str(logs.id))
        await cog.on_audit_log_entry_create(_sec_entry(guild, "ban", SEC_BOT, target=victim))
        check("the bot's own actions are left out", cog._queues == {})
        for n in range(12):
            await cog.on_audit_log_entry_create(_sec_entry(guild, "kick", mod.id, user=mod, target=victim))
        await asyncio.sleep(2.6)
        check("a burst goes out ten to a message",
              [len(m.embeds) for m in logs.sent] == [10, 2]
              and all(m.allowed_mentions == discord.AllowedMentions.none() or
                      m.allowed_mentions.to_dict() == discord.AllowedMentions.none().to_dict()
                      for m in logs.sent))
        await cog.on_voice_state_update(victim, type("V", (), {"channel": None})(), type("V", (), {"channel": logs})())
        check("voice is off until switched on", guild.id not in cog._queues or not cog._queues[guild.id])
        bot.cfg.set("logs.moderation", False)
        before = len(logs.sent)
        await cog.on_audit_log_entry_create(_sec_entry(guild, "ban", mod.id, user=mod, target=victim))
        await asyncio.sleep(1.3)
        check("a kind switched off is not logged", len(logs.sent) == before)
        await cog.on_member_join(_SecMember(guild, 750000000000000003, "newbie", days_old=1))
        await asyncio.sleep(1.3)
        joined = logs.sent[-1].embeds[0] if logs.sent else None
        check("a join warns about a new account", joined is not None and "A new account" in joined.description)

    try:
        asyncio.run(run())
    finally:
        bot.done()


def test_layout_snapshots() -> None:
    """Taking a snapshot of a server, and rebuilding what went missing."""
    print("server layout snapshots")
    import discord

    from core import layout

    guild = _SecGuild()
    helper = guild.add_role("Helper", 3, discord.Permissions(manage_messages=True).value, colour=0x123456)
    vip = guild.add_role("VIP", 2)
    ada = _SecMember(guild, 760000000000000001, "ada", [helper])
    bea = _SecMember(guild, 760000000000000002, "bea", [helper, vip])
    helper.members, vip.members = [ada, bea], [bea]
    staff_area = guild.add_channel("STAFF", discord.ChannelType.category, position=1, overwrites={
        discord.Object(guild.id, type=discord.Role): discord.PermissionOverwrite(view_channel=False),
        discord.Object(helper.id, type=discord.Role): discord.PermissionOverwrite(view_channel=True),
    })
    general = guild.add_channel("general", position=0)
    staff_chat = guild.add_channel("staff-chat", position=2, category_id=staff_area.id, overwrites={
        discord.Object(ada.id, type=discord.User): discord.PermissionOverwrite(send_messages=True),
    })
    guild.add_channel("Lounge", discord.ChannelType.voice, position=3)

    snap = layout.capture(guild, members_known=True)
    roles = {r["name"]: r for r in snap["roles"]}
    check("a snapshot holds every role, with its permissions and who held it",
          roles["Helper"]["permissions"] == helper.permissions.value and roles["Helper"]["colour"] == 0x123456
          and roles["Helper"]["members"] == sorted([str(ada.id), str(bea.id)])
          and roles["@everyone"]["everyone"] and roles["@everyone"]["members"] == [])
    kinds = {c["name"]: c["kind"] for c in snap["channels"]}
    check("and every channel, with its kind and its permission overwrites",
          kinds == {"STAFF": "category", "general": "text", "staff-chat": "text", "Lounge": "voice"}
          and {o["kind"] for c in snap["channels"] for o in c["overwrites"]} == {"role", "member"})
    blind = layout.capture(guild, members_known=False)
    check("without the member list it does not pretend to know who held a role",
          all(r["members"] == [] for r in blind["roles"]))

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        data = Path(tmp)
        import datetime as dt
        first = layout.save(data, snap, now=dt.datetime(2026, 12, 1, 4, 0, 0))
        second = layout.save(data, snap, now=dt.datetime(2026, 12, 1, 4, 0, 0))
        check("snapshots are named by when they were taken, and never overwrite each other",
              first == "20261201-040000" and second == "20261201-040000-2")
        listing = layout.listing(data, guild.id)
        check("the list says how much each holds", len(listing) == 2 and listing[0]["roles"] == 2
              and listing[0]["channels"] == 4 and listing[0]["holders"] == 3)
        check("a snapshot is read back only by a real name, and only for its own server",
              layout.load(data, guild.id, first) is not None
              and layout.load(data, guild.id, "../../config") is None
              and layout.load(data, guild.id + 1, first) is None)
        for n in range(3):
            layout.save(data, snap, now=dt.datetime(2026, 12, 2 + n, 4, 0, 0))
        check("old ones are pruned to the number kept", layout.prune(data, guild.id, 2) == 3
              and [r["id"] for r in layout.listing(data, guild.id)] == ["20261204-040000", "20261203-040000"])

    check("comparing a server with its own snapshot finds nothing missing",
          layout.compare(snap, layout.capture(guild, members_known=True)) == {"roles": [], "channels": []})

    # ---- the nuke
    guild.roles.remove(helper)
    guild.channels.remove(staff_area)
    guild.channels.remove(staff_chat)
    ada.roles.remove(helper)
    bea.roles.remove(helper)
    missing = layout.compare(snap, layout.capture(guild, members_known=True))
    check("after the damage, the comparison names what is gone",
          missing["roles"] == [{"id": str(helper.id), "name": "Helper", "holders": 2}]
          and sorted(c["name"] for c in missing["channels"]) == ["STAFF", "staff-chat"])
    untouched = {c.id for c in guild.channels} | {r.id for r in guild.roles}
    lines: list = []

    async def rebuild(perms=None):
        if perms is not None:
            guild.me.guild_permissions = perms
        return await layout.rebuild(guild, snap, members_known=True, reason="test", say=lines.append)

    report = asyncio.run(rebuild())
    new_helper = next((r for r in guild.roles if r.name == "Helper"), None)
    new_area = next((c for c in guild.channels if c.name == "STAFF"), None)
    new_chat = next((c for c in guild.channels if c.name == "staff-chat"), None)
    check("the rebuild makes the missing role and channels, and says so",
          report["roles"] == 1 and report["channels"] == 2 and report["problems"] == []
          and new_helper is not None and new_area is not None and new_chat is not None and len(lines) >= 3)
    check("the role comes back with its permissions and colour",
          new_helper.permissions.value == helper.permissions.value and new_helper.colour.value == 0x123456)
    check("the channel goes back into the recreated category",
          new_chat.category_id == new_area.id)
    check("permission overwrites point at the recreated role and at @everyone",
          new_area.overwrites.get(new_helper) is not None
          and new_area.overwrites.get(guild.default_role) is not None
          and new_area.overwrites[guild.default_role].view_channel is False)
    check("a member's own overwrite comes back too",
          any(getattr(k, "id", None) == ada.id for k in new_chat.overwrites))
    check("the recreated role goes back to everyone who held it",
          report["given"] == 2 and new_helper in ada.roles and new_helper in bea.roles)
    check("the rebuild's lines count things properly",
          "Gave roles back to 2 members." in lines
          and layout.count(1, "member") == "1 member" and layout.count(0, "role") == "0 roles")
    check("nothing that was still there is touched",
          untouched <= {c.id for c in guild.channels} | {r.id for r in guild.roles})
    report = asyncio.run(rebuild())
    check("run again, a rebuild does nothing", report == {"roles": 0, "channels": 0, "given": 0, "problems": []})

    guild.roles.remove(new_helper)
    report = asyncio.run(rebuild(discord.Permissions(manage_roles=True, manage_channels=True)))
    again = next((r for r in guild.roles if r.name == "Helper"), None)
    check("a bot without a permission cannot hand it out, and says so",
          again is not None and again.permissions.value == 0
          and any("permissions the bot does not have" in p for p in report["problems"]))


def test_security_panel() -> None:
    """The Security tab and the owner window's layout card, through the panel."""
    print("security in the panel")
    import socket

    from aiohttp import ClientSession

    from cogs.layout import Layout
    from cogs.security import Security
    from cogs.stats import Stats
    from core import console
    from core.security import hash_secret
    from core.version import VERSION
    from panel.server import Panel

    PASSWORD = "a long test password 123"
    LIMITED = "770000000000000001"
    guild = _SecGuild()
    bot = _SecBot(guild)
    alerts = guild.add_channel("alerts")
    guild.add_role("Helper", 3)
    bot.cfg.for_guild(guild.id).set("security.alert_channel_id", str(alerts.id))
    bot.cogs["Security"] = Security(bot)
    bot.cogs["Layout"] = Layout(bot)
    bot.cogs["Stats"] = Stats(bot)
    bot.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    bot.cfg.set("guild_id", str(guild.id))
    bot.cfg.set("owner_ids", [str(SEC_OWNER)])
    bot.cfg.set("panel.discord_user_ids", [str(SEC_OWNER), LIMITED])
    bot.cfg.set("panel.user_areas", {LIMITED: ["overview", "settings"]})
    bot.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        bot.cfg.set("panel.port", probe.getsockname()[1])
    bot.cfg.save()
    panel = Panel(bot)
    base = f"http://127.0.0.1:{bot.cfg.get('panel.port')}"
    g = f"guild={guild.id}"
    real_tray_running = console.tray_running
    console.tray_running = lambda: False

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                async def call(method, path, headers=None, body=None):
                    async with http.request(method, f"{base}{path}", headers=headers or {}, json=body) as r:
                        try:
                            return r.status, await r.json()
                        except Exception:  # noqa: BLE001 - an error page is not JSON
                            return r.status, {}

                status, body = await call("POST", "/api/login", body={"password": PASSWORD})
                web = {"Authorization": f"Bearer {body.get('token')}"}
                status, body = await call("GET", f"/api/security?{g}", web)
                check("the Security tab says what is on and what it needs",
                      status == 200 and body["raid_enabled"] is False and body["alert_channel"] == "alerts"
                      and body["lockdown"] is None and any(c["text"].startswith("The bot has") for c in body["checks"]))
                status, body = await call("POST", "/api/config", web, {
                    "guild_id": str(guild.id),
                    "updates": {"security.raid_enabled": True, "security.raid_joins": 7, "logs.voice": True}})
                check("its settings save, the per-server ones to this server",
                      status == 200 and bot.cfg.for_guild(guild.id).get("security.raid_enabled") is True
                      and bot.cfg.get("security.raid_joins") == 7 and bot.cfg.get("logs.voice") is True)
                status, body = await call("POST", "/api/security/lockdown", web,
                                          {"guild_id": str(guild.id), "action": "start", "reason": "drill"})
                check("a lockdown can be started from the panel, and the alert says from where",
                      status == 200 and body["lockdown"]["reason"] == "drill"
                      and "the control panel" in alerts.sent[-1].embed.title)
                status, body = await call("GET", f"/api/status?{g}", web)
                check("the tab's badge knows", body.get("counts", {}).get("lockdown") == 1)
                status, body = await call("POST", "/api/security/lockdown", web,
                                          {"guild_id": str(guild.id), "action": "start"})
                check("not twice", status == 409)
                status, body = await call("POST", "/api/security/lockdown", web,
                                          {"guild_id": str(guild.id), "action": "end"})
                check("and ended", status == 200 and bot.store.active_lockdown(guild.id) is None)
                status, body = await call("POST", "/api/security/lockdown", web,
                                          {"guild_id": str(guild.id), "action": "end"})
                check("ending one that is not there is refused", status == 409)
                status, body = await call("POST", "/api/security/test", web, {"guild_id": str(guild.id)})
                check("a test alert is posted", status == 200 and body["channel"] == "#alerts"
                      and alerts.sent[-1].embed.title == "Test alert")
                for path, payload in (("/api/security/restore", {"incident_id": "x"}),
                                      ("/api/security/restore", {"incident_id": 999}),
                                      ("/api/security/kick", {"lockdown_id": None})):
                    status, body = await call("POST", path, web, {"guild_id": str(guild.id), **payload})
                    check(f"{path} refuses {payload}", status == 400)

                # Areas: Security is its own, and the owner can keep it to the window.
                bot.cfg.set("panel.require_discord", True)
                grant = panel._oauth_grants.issue(id=LIMITED, name="limited")
                status, body = await call("POST", "/api/login", body={"password": PASSWORD, "auth": grant})
                limited = {"Authorization": f"Bearer {body.get('token')}"}
                status, body = await call("GET", f"/api/security?{g}", limited)
                check("an account without the Security area cannot see it", status == 403)
                status, body = await call("POST", "/api/config", limited, {
                    "guild_id": str(guild.id), "updates": {"security.nuke_enabled": True}})
                check("or switch the anti-nuke through Settings",
                      status == 403 and bot.cfg.for_guild(guild.id).get("security.nuke_enabled") is False)
                bot.cfg.set("panel.window_only_areas", ["security"])
                grant = panel._oauth_grants.issue(id=str(SEC_OWNER), name="owner")
                status, body = await call("POST", "/api/login", body={"password": PASSWORD, "auth": grant})
                owner = {"Authorization": f"Bearer {body.get('token')}"}
                status, body = await call("POST", "/api/security/lockdown", owner,
                                          {"guild_id": str(guild.id), "action": "start"})
                check("kept to the window, not even the owner's web sign-in can lock the server down",
                      status == 403 and "owner window" in body.get("error", "")
                      and bot.store.active_lockdown(guild.id) is None)
                bot.cfg.set("panel.window_only_areas", [])

                # ---- the owner window's layout card
                status, body = await call("GET", f"/api/console/layout?{g}", owner)
                check("the layout card is the window's alone", status == 403)
                status, body = await call("POST", "/api/console/open",
                                          body={"ticket": console.make_ticket(bot.data_dir)})
                win = {"Authorization": f"Bearer {body.get('token')}"}
                status, body = await call("GET", f"/api/console/stats?{g}", win)
                check("the window's Stats tab gets the bot's numbers",
                      status == 200
                      and {"uptime", "discord", "activity", "machine", "data", "records", "log", "panel",
                           "versions"} <= set(body)
                      and body["versions"]["bot"] == VERSION and body["discord"]["servers"] == 1
                      and body["panel"]["window"] == 1 and body["panel"]["requests"] > 0)
                status, _ = await call("GET", f"/api/console/stats?{g}")
                check("and nothing else does", status == 401)
                status, body = await call("GET", f"/api/console/layout?{g}", win)
                check("the window lists the snapshots, none yet",
                      status == 200 and body["snapshots"] == [] and body["word"] == "REBUILD"
                      and body["members_known"] is True)
                status, body = await call("POST", "/api/console/layout/take", win, {"guild_id": str(guild.id)})
                snap_id = body.get("id")
                status, body = await call("GET", f"/api/console/layout?{g}", win)
                check("one can be taken now", snap_id and [s["id"] for s in body["snapshots"]] == [snap_id])
                helper = next(r for r in guild.roles if r.name == "Helper")
                guild.roles.remove(helper)
                status, body = await call("GET", f"/api/console/layout/compare?{g}&id={snap_id}", win)
                check("comparing names the missing role",
                      status == 200 and [r["name"] for r in body["roles"]] == ["Helper"])
                status, body = await call("GET", f"/api/console/layout/compare?{g}&id=..%2Fx", win)
                check("a made-up snapshot name is refused", status == 404)
                status, body = await call("POST", "/api/console/layout/rebuild", win,
                                          {"guild_id": str(guild.id), "id": snap_id, "confirm": "rebuild"})
                check("rebuilding needs the word, typed exactly", status == 400)
                status, body = await call("POST", "/api/console/layout/rebuild", win,
                                          {"guild_id": str(guild.id), "id": snap_id, "confirm": "REBUILD"})
                job = None
                for _ in range(50):
                    await asyncio.sleep(0.05)
                    _, data = await call("GET", f"/api/console/layout?{g}", win)
                    job = data.get("job")
                    if job and job["done"]:
                        break
                check("the rebuild runs, and the window can follow it",
                      status == 200 and job is not None and job["done"] and job["error"] is None
                      and job["report"]["roles"] == 1 and any(r.name == "Helper" for r in guild.roles))
                events = {e["event"] for e in bot.audit.tail(200)}
                check("snapshots and the rebuild are in the audit log",
                      {"layout.snapshot_taken", "layout.rebuild_started", "layout.rebuilt",
                       "security.lockdown_started", "security.test_alert"} <= events)
        finally:
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        console.tray_running = real_tray_running
        bot.done()


class _BrandAsset:
    """A picture as discord.py hands one over: sized, then read."""

    def __init__(self, data: bytes) -> None:
        self.data, self.sizes = data, []

    def with_size(self, size: int):
        self.sizes.append(size)
        return self

    async def read(self) -> bytes:
        return self.data


def test_branding_panel() -> None:
    """The bot's name, picture and banner in each server, through the panel."""
    print("the bot's name and look in each server")
    import socket
    from types import SimpleNamespace

    import discord
    from aiohttp import ClientSession

    from core.security import hash_secret
    from panel import branding
    from panel.server import Panel, area_for_path

    PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
    GIF = b"GIF89a" + b"\x01" * 64
    JPEG = b"\xff\xd8\xff\xe0" + b"\x02" * 64
    WEBP = b"RIFF\x10\x00\x00\x00WEBPVP8 " + b"\x03" * 64

    # ---- the plain checks
    check("PNG, JPEG, GIF and WebP are told apart by their first bytes",
          [branding.image_type(x) for x in (PNG, JPEG, GIF, WEBP)]
          == ["image/png", "image/jpeg", "image/gif", "image/webp"])
    check("and anything else is not an image, whatever it is called",
          branding.image_type(b"<svg onload=alert(1)>") is None and branding.image_type(b"") is None
          and branding.image_type(b"RIFF\x00\x00\x00\x00WAVE") is None)
    check("a picture goes to the panel as a data: URL, which its rules allow",
          branding.data_url(PNG).startswith("data:image/png;base64,") and branding.data_url(b"text") is None
          and branding.data_url(None) is None)
    check("a name is 32 characters at most, on one line",
          branding.nick_problem("x" * 32) is None and branding.nick_problem("x" * 33) is not None
          and branding.nick_problem("two\nlines") is not None and branding.nick_problem("") is None)
    check("its endpoints belong to the Settings area",
          area_for_path("/api/branding") == "settings" and area_for_path("/api/branding/image") == "settings")

    # ---- through the panel
    PASSWORD = "a long test password 123"
    LIMITED = "770000000000000002"
    guild = _SecGuild()
    bot = _SecBot(guild)
    bot.user = SimpleNamespace(id=SEC_BOT, name="Goobers", global_name=None, display_avatar=_BrandAsset(JPEG))
    me = guild.me
    me.nick, me.guild_avatar, me.guild_banner = None, None, None
    edits: list = []
    trouble: dict = {"next": None, "slow": False}

    async def edit(**changes):
        edits.append(changes)
        if trouble["slow"]:
            await asyncio.sleep(5)
        if trouble["next"] is not None:
            exc, trouble["next"] = trouble["next"], None
            raise exc
        if "nick" in changes:
            me.nick = changes["nick"]
        for kind in ("avatar", "banner"):
            if kind in changes:
                setattr(me, f"guild_{kind}", None if changes[kind] is None else _BrandAsset(changes[kind]))
        return me

    me.edit = edit
    bot.cfg.set("panel.password_hash", hash_secret(PASSWORD))
    bot.cfg.set("guild_id", str(guild.id))
    bot.cfg.set("owner_ids", [str(SEC_OWNER)])
    bot.cfg.set("panel.discord_user_ids", [str(SEC_OWNER), LIMITED])
    bot.cfg.set("panel.user_areas", {LIMITED: ["overview"]})
    bot.cfg.set("panel.host", "127.0.0.1")
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        bot.cfg.set("panel.port", probe.getsockname()[1])
    bot.cfg.save()
    panel = Panel(bot)
    base = f"http://127.0.0.1:{bot.cfg.get('panel.port')}"
    g = f"guild={guild.id}"
    real_limit, real_timeout = branding.IMAGE_MAX, branding.DISCORD_TIMEOUT

    def http_error(status: int, text: str):
        return discord.HTTPException(SimpleNamespace(status=status, reason="refused"), text)

    async def run() -> None:
        await panel.start()
        try:
            async with ClientSession() as http:
                async def call(method, path, headers=None, body=None, data=None):
                    async with http.request(method, f"{base}{path}", headers=headers or {},
                                            json=body, data=data) as r:
                        try:
                            return r.status, await r.json()
                        except Exception:  # noqa: BLE001 - an error page is not JSON
                            return r.status, {}

                status, _ = await call("GET", f"/api/branding?{g}")
                check("nothing about the bot's look without signing in", status == 401)
                status, body = await call("POST", "/api/login", body={"password": PASSWORD})
                web = {"Authorization": f"Bearer {body.get('token')}"}

                status, body = await call("GET", f"/api/branding?{g}", web)
                check("the card says what the server sees: the account's name and picture to start with",
                      status == 200 and body["nick"] == "" and body["account"]["name"] == "Goobers"
                      and body["account"]["avatar"].startswith("data:image/jpeg;base64,")
                      and body["avatar"] is None and body["banner"] is None
                      and body["has_avatar"] is False and body["can_rename"] is True
                      and body["limits"] == {"nick": 32, "image_bytes": branding.IMAGE_MAX})
                status, body = await call("GET", "/api/branding?guild=123456789012345678", web)
                check("a server the bot is not in is refused", status == 400)

                # The name
                status, body = await call("POST", "/api/branding/name", web,
                                          {"guild_id": str(guild.id), "nick": "  Helpdesk  "})
                check("a name is set in this server, trimmed",
                      status == 200 and me.nick == "Helpdesk" and body["nick"] == "Helpdesk"
                      and edits[-1]["nick"] == "Helpdesk" and "control panel" in edits[-1]["reason"])
                count = len(edits)
                for bad in ("x" * 33, "two\nlines", 42, ["Helpdesk"]):
                    status, body = await call("POST", "/api/branding/name", web,
                                              {"guild_id": str(guild.id), "nick": bad})
                    check(f"a name like {str(bad)[:12]!r} is refused before Discord is asked",
                          status == 400 and len(edits) == count and me.nick == "Helpdesk")
                status, body = await call("POST", "/api/branding/name", web, {"guild_id": str(guild.id), "nick": ""})
                check("an empty name goes back to the account's own",
                      status == 200 and edits[-1]["nick"] is None and me.nick is None and body["nick"] == "")

                me.guild_permissions = discord.Permissions(0)
                status, body = await call("GET", f"/api/branding?{g}", web)
                check("without Change Nickname the card knows", status == 200 and body["can_rename"] is False)
                count = len(edits)
                status, body = await call("POST", "/api/branding/name", web,
                                          {"guild_id": str(guild.id), "nick": "Helpdesk"})
                check("and the name is refused with the fix, Discord not asked",
                      status == 403 and "Change Nickname" in body.get("error", "") and len(edits) == count)
                me.guild_permissions = discord.Permissions(administrator=True)
                trouble["next"] = _sec_refusal(403)
                status, body = await call("POST", "/api/branding/name", web,
                                          {"guild_id": str(guild.id), "nick": "Helpdesk"})
                check("Discord refusing a name says how to fix it", status == 403
                      and "Change Nickname" in body.get("error", "") and me.nick is None)

                # The picture and the banner, sent as the file itself
                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web, data=PNG)
                check("a picture is sent to Discord as it is, and shown back",
                      status == 200 and edits[-1]["avatar"] == PNG and body["has_avatar"] is True
                      and body["avatar"] == branding.data_url(PNG) and me.guild_avatar.sizes == [256])
                status, body = await call("POST", f"/api/branding/image?kind=banner&{g}", web, data=GIF)
                check("so is a banner, and a GIF stays a GIF",
                      status == 200 and edits[-1]["banner"] == GIF and body["banner"].startswith("data:image/gif"))
                count = len(edits)
                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web, data=b"<html>hi</html>")
                check("something that is not a picture is refused", status == 400 and len(edits) == count)
                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web, data=b"")
                check("so is nothing at all", status == 400 and len(edits) == count)
                status, body = await call("POST", f"/api/branding/image?kind=face&{g}", web, data=PNG)
                check("and a kind that is neither", status == 400 and len(edits) == count)
                branding.IMAGE_MAX = 1000
                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web,
                                          data=PNG + b"\x00" * 1000)
                check("one over the limit is refused by its declared size", status == 413 and len(edits) == count)

                async def trickle():
                    yield PNG
                    for _ in range(20):
                        yield b"\x00" * 100

                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web, data=trickle())
                check("and by counting, when it does not say how big it is", status == 413 and len(edits) == count)
                branding.IMAGE_MAX = real_limit

                status, body = await call("POST", "/api/branding/reset", web, {"guild_id": str(guild.id), "kind": "avatar"})
                check("the picture goes back to the account's own",
                      status == 200 and edits[-1] == {"avatar": None, "reason": edits[-1]["reason"]}
                      and body["has_avatar"] is False and body["avatar"] is None and body["has_banner"] is True)
                status, body = await call("POST", "/api/branding/reset", web, {"guild_id": str(guild.id), "kind": "banner"})
                check("and the banner comes off", status == 200 and body["has_banner"] is False)
                status, body = await call("POST", "/api/branding/reset", web, {"guild_id": str(guild.id), "kind": "nick"})
                check("reset takes a picture or a banner, nothing else", status == 400)

                # When Discord says no, or says nothing
                trouble["next"] = http_error(429, "You are being rate limited.")
                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web, data=PNG)
                check("Discord limiting changes says to wait", status == 429 and "few minutes" in body.get("error", ""))
                trouble["next"] = http_error(400, "Invalid Form Body\nIn avatar: File cannot be larger than 10240.0 kb.")
                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web, data=PNG)
                check("and any other refusal says what Discord said, on one line",
                      status == 502 and "File cannot be larger" in body.get("error", "") and "\n" not in body["error"])
                branding.DISCORD_TIMEOUT = 0.2
                trouble["slow"] = True
                status, body = await call("POST", f"/api/branding/image?kind=avatar&{g}", web, data=PNG)
                check("Discord taking too long is not waited on forever", status == 504)
                trouble["slow"] = False
                branding.DISCORD_TIMEOUT = real_timeout
                check("a picture Discord refused is not shown as set", me.guild_avatar is None)

                events = [e for e in bot.audit.tail(200) if e["event"] == "panel.branding"]
                check("every change is in the audit log, and only the ones that went through",
                      [e["what"] for e in events] == ["name", "name", "avatar", "banner", "avatar", "banner"]
                      and events[0]["change"] == "name set to Helpdesk")

                # Settings is the area it belongs to
                bot.cfg.set("panel.require_discord", True)
                grant = panel._oauth_grants.issue(id=LIMITED, name="limited")
                status, body = await call("POST", "/api/login", body={"password": PASSWORD, "auth": grant})
                limited = {"Authorization": f"Bearer {body.get('token')}"}
                count = len(edits)
                status, _ = await call("GET", f"/api/branding?{g}", limited)
                check("an account without Settings cannot see the bot's look", status == 403)
                status, _ = await call("POST", "/api/branding/name", limited, {"guild_id": str(guild.id), "nick": "Mine"})
                status2, _ = await call("POST", f"/api/branding/image?kind=avatar&{g}", limited, data=PNG)
                check("or change it", status == 403 and status2 == 403 and len(edits) == count)
                bot.cfg.set("panel.require_discord", False)

                guild.me = None
                status, body = await call("GET", f"/api/branding?{g}", web)
                check("while the bot cannot see itself in a server, it says so", status == 409)
                guild.me = me
        finally:
            branding.IMAGE_MAX, branding.DISCORD_TIMEOUT = real_limit, real_timeout
            await panel.stop()

    try:
        asyncio.run(run())
    finally:
        bot.done()

    static = Path(__file__).resolve().parent / "panel" / "static"
    script = (static / "app.js").read_text(encoding="utf-8")
    check("the panel sends a picture as the file itself, with the server in the address",
          'if (method === "GET" || raw)' in script and "body: raw ||" in script)


def test_updater() -> None:
    """The one-click updater, on stand-in folders. Nothing here touches the
    folder this test runs from, and nothing here starts or stops a process."""
    print("one-click updater")
    import contextlib
    import io
    import json as jsonlib
    import os
    import re
    import sqlite3
    import zipfile

    import tray
    import update

    here = Path(__file__).resolve().parent

    # ---- what a bundle may hold
    for name in ("bot.py", "update.py", "update.cmd", "run-tray.cmd", "README.md", "requirements.txt",
                 ".env.example", ".gitignore", "update-manifest.json", "cogs/staff.py", "core/config.py",
                 "panel/server.py", "panel/static/app.js", "panel/static/index.html", "panel/static/style.css"):
        check(f"an update may carry {name}", update.entry_problem(name) is None)
    for name in (".env", ".ENV", ".env.local", ".env.", "config.json", "CONFIG.JSON", "config.json.bak",
                 "config.json.pre-multiserver-backup", "data/bot.db", "data/x.py", "Data/x.py",
                 "data /x.py", ".venv/Scripts/python.exe", "__pycache__/x.py", ".claude/settings.json",
                 "../evil.py", "cogs/../../evil.py", "./bot.py", "/abs.py", "C:/x.py", "C:x.py",
                 "cogs\\x.py", "\\\\server\\share\\x.py", "Cogs/x.py", "cogs/x.PY", "cogs/sub/x.py",
                 "cogs/x.py.", "bot.py:stream", "panel/static/x.exe", "x.exe", "run.bat", "tool.ps1",
                 "", " bot.py", "bot.py ", "cogs/", "cogs//x.py", "bot\x00.py", "other/x.py"):
        check(f"an update may not carry {name!r}", update.entry_problem(name) is not None)

    shipped = [p.name for p in here.iterdir() if p.is_file() and p.suffix in {".py", ".cmd", ".md"}]
    shipped += ["requirements.txt", ".env.example", ".gitignore"]
    for folder, patterns in update.FOLDERS.items():
        for pattern in patterns:
            shipped += [f"{folder}/{p.name}" for p in (here / folder).glob(pattern)]
    turned_away = [name for name in shipped if update.entry_problem(name)]
    check("every file this project ships would be accepted" + (f" (not: {turned_away})" if turned_away else ""),
          len(shipped) > 30 and not turned_away)
    check("the updater and the tray agree on how they find each other",
          update.TRAY_MUTEX == tray.MUTEX_NAME and update.PANEL_PORT == tray.PANEL_PORT
          and update.QUIT_FLAG == tray.QUIT_FLAG.name and update.LOCK == tray.UPDATE_LOCK.name)

    OLD = {
        "bot.py": "print('old bot')\n",
        "smoke_test.py": "print('old test')\n",
        "update.py": "print('old updater')\n",
        "requirements.txt": "discord.py\n",
        "core/config.py": "OLD = True\n",
        "cogs/general.py": "old general\n",
        "cogs/retired.py": "dropped by the next update\n",
        "panel/static/app.js": "old js\n",
    }
    NEW = {
        "bot.py": "print('new bot')\n",
        "smoke_test.py": "print('old test')\n",          # unchanged
        "requirements.txt": "discord.py\n",              # unchanged
        "core/config.py": "OLD = False\n",
        "cogs/general.py": "new general\n",
        "cogs/staff.py": "brand new\n",
        "panel/static/app.js": "new js\n",
    }
    SECRET = "DISCORD_TOKEN=not-a-real-token\n"

    def make_install(root: Path) -> None:
        # Bytes throughout: written as text, Windows would turn every \n
        # into \r\n and no file would match the one in the zip.
        for name, text in OLD.items():
            (root / name).parent.mkdir(parents=True, exist_ok=True)
            (root / name).write_bytes(text.encode())
        (root / "cogs" / "mine.py").write_bytes(b"something I added myself\n")
        (root / ".env").write_bytes(SECRET.encode())
        (root / "config.json").write_bytes(b'{"owner_ids": ["1"]}')
        (root / "data").mkdir()
        db = sqlite3.connect(root / "data" / "bot.db")
        db.execute("CREATE TABLE kept (word TEXT)")
        db.execute("INSERT INTO kept VALUES ('precious')")
        db.commit()
        db.close()
        (root / "data" / "audit.jsonl").write_bytes(b'{"event": "one"}\n')
        (root / update.MANIFEST).write_text(jsonlib.dumps({
            "built": "2026-01-01T00:00:00", "files": sorted([*OLD, update.MANIFEST]),
        }), encoding="utf-8")

    def make_zip(path: Path, files: dict, built: str | None = "2026-06-01T00:00:00") -> Path:
        with zipfile.ZipFile(path, "w") as bundle:
            for name, text in files.items():
                bundle.writestr(name, text)
            if built is not None:
                bundle.writestr(update.MANIFEST, jsonlib.dumps(
                    {"built": built, "files": sorted([*files, update.MANIFEST])}))
        return path

    def tree(root: Path) -> dict:
        """Every file under root and what is in it, apart from backups and logs."""
        out = {}
        for path in sorted(root.rglob("*")):
            rel = path.relative_to(root).as_posix()
            if path.is_file() and not rel.startswith("data/backups/") and rel not in (
                "data/update.log", "data/update-result.json"
            ):
                out[rel] = path.read_bytes()
        return out

    class _Machine:
        """Stands in for the running bot. Records what was asked of it."""

        def __init__(self, root: Path, *, running=False, stop_problem="", passes=True,
                     pip_problem="", interrupt=False) -> None:
            self.root = root
            self.is_running = running
            self.stop_problem, self.passes = stop_problem, passes
            self.pip_problem, self.interrupt = pip_problem, interrupt
            self.calls: list[str] = []
            self.seen: dict[str, str] = {}

        def _look(self, when: str) -> None:
            self.seen[when] = (self.root / "bot.py").read_bytes().decode()

        def running(self) -> bool:
            self.calls.append("running")
            return self.is_running

        def stop(self) -> str:
            self.calls.append("stop")
            self._look("stop")
            if not self.stop_problem:
                self.is_running = False
            return self.stop_problem

        def start(self) -> str:
            self.calls.append("start")
            self._look("start")
            return ""

        def install_requirements(self) -> str:
            self.calls.append("pip")
            return self.pip_problem

        def run_tests(self):
            self.calls.append("tests")
            self._look("tests")
            if self.interrupt:
                raise KeyboardInterrupt
            if self.passes:
                return True, "  ok   everything\n\nall checks passed\n"
            return False, "  FAIL something\n\n1 check(s) failed:\n  - something\n"

    def install(root: Path, bundle_path: Path, machine, **kwargs):
        said: list[str] = []
        outcome = update.run_update(root, update.read_bundle(bundle_path), machine, say=said.append, **kwargs)
        return outcome, "\n".join(said)

    def refusal(path: Path) -> str:
        try:
            update.read_bundle(path)
        except update.Refused as exc:
            return str(exc)
        return ""

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        work = Path(tmp)
        zips = work / "zips"
        zips.mkdir()
        good = make_zip(zips / "goobers-update-good.zip", NEW)

        # ---- bundles that are turned away whole
        for label, files, words in (
            ("the token file", {**NEW, ".env": "DISCORD_TOKEN=stolen"}, "token"),
            ("settings", {**NEW, "config.json": "{}"}, "settings"),
            ("a database", {**NEW, "data/bot.db": "x"}, "belongs to this PC"),
            ("a path that climbs out of the folder", {**NEW, "../evil.py": "x"}, "not a path inside"),
            ("a program", {**NEW, "panel/static/tool.exe": "x"}, "not a kind of file"),
            ("the same file twice", {**NEW, "cogs/Staff.py": "x"}, "twice"),
            ("no bot at all", {"README.md": "hello", "cogs/x.py": "x"}, "not an update for this bot"),
        ):
            said = refusal(make_zip(zips / "bad.zip", files))
            check(f"a zip holding {label} is refused whole", words in said)
        (zips / "bad.zip").write_text("this is not a zip", encoding="utf-8")
        check("a file that is not a zip is refused", "not a zip file" in refusal(zips / "bad.zip"))
        check("and so is one that is not there", "no file" in refusal(zips / "missing.zip").lower())
        with zipfile.ZipFile(zips / "bad.zip", "w") as bundle:
            for name, text in NEW.items():
                bundle.writestr(name, text)
            link = zipfile.ZipInfo("cogs/link.py")
            link.external_attr = 0o120777 << 16
            bundle.writestr(link, "../../.env")
        check("a link inside a zip is refused", "is a link" in refusal(zips / "bad.zip"))
        make_zip(zips / "bad.zip", {**NEW, **{f"cogs/f{n}.py": "x" for n in range(update.MAX_FILES)}})
        check("a zip with far too many files is refused", "far more than an update" in refusal(zips / "bad.zip"))
        make_zip(zips / "bad.zip", {**NEW, update.MANIFEST: "not json"}, built=None)
        check("a manifest that cannot be read is refused", "manifest" in refusal(zips / "bad.zip"))
        (zips / "bad.zip").unlink()

        # ---- only a check
        root = work / "check"
        make_install(root)
        before = tree(root)
        machine = _Machine(root, running=True)
        outcome, said = install(root, good, machine, check_only=True)
        check("a check reports what would change",
              outcome == "would_install" and "5 file(s) will change, 1 are new, 1 will be removed" in said
              and "cogs/staff.py" in said and "cogs/retired.py" in said)
        check("and changes nothing", tree(root) == before and not (root / "data" / "backups").exists())
        check("and does not so much as look for the bot", machine.calls == [])

        # ---- the ordinary case, with the bot running
        root = work / "running"
        make_install(root)
        machine = _Machine(root, running=True)
        now = __import__("datetime").datetime(2026, 12, 5, 21, 30, 0)
        outcome, said = install(root, good, machine, now=now)
        after = tree(root)
        check("an update installs", outcome == "installed" and "Updated." in said)
        check("stopping the bot first, testing, then starting it again",
              machine.calls == ["running", "stop", "tests", "start"])
        check("nothing is replaced until the bot has stopped", machine.seen["stop"] == OLD["bot.py"])
        check("the self-test runs against the new code", machine.seen["tests"] == NEW["bot.py"])
        check("changed files are replaced and new ones added",
              all(after[name] == text.encode() for name, text in NEW.items()))
        check("a file the last update installed and this one dropped is removed",
              "cogs/retired.py" not in after)
        check("a file of your own is left alone", after["cogs/mine.py"] == b"something I added myself\n")
        check("the updater never removes itself", after["update.py"] == OLD["update.py"].encode())
        check("the token, the settings and the audit log are untouched",
              after[".env"] == SECRET.encode() and after["config.json"] == b'{"owner_ids": ["1"]}'
              and after["data/audit.jsonl"] == b'{"event": "one"}\n')
        db = sqlite3.connect(root / "data" / "bot.db")
        word = db.execute("SELECT word FROM kept").fetchone()[0]
        db.close()
        check("and so is the database", word == "precious")
        check("no temporary files are left behind", not [name for name in after if name.endswith(".updating")])
        check("the lock is released", not (root / "data" / update.LOCK).exists())
        check("it now knows which update is installed",
              update.installed_manifest(root)["built"] == "2026-06-01T00:00:00")

        backup = root / "data" / "backups" / "update-20261205-213000"
        check("the backup is named for when it was made", backup.is_dir())
        check("it holds the settings, the audit log and every file that was replaced",
              (backup / "config.json").read_bytes() == b'{"owner_ids": ["1"]}'
              and (backup / "audit.jsonl").is_file()
              and (backup / "code" / "bot.py").read_bytes() == OLD["bot.py"].encode()
              and (backup / "code" / "cogs" / "retired.py").is_file()
              and (backup / "self-test.txt").is_file())
        db = sqlite3.connect(backup / "bot.db")
        word = db.execute("SELECT word FROM kept").fetchone()[0]
        db.close()
        check("and a database that opens", word == "precious")
        check("but not the token", not list(backup.rglob(".env*")))
        about = jsonlib.loads((backup / "about.json").read_text(encoding="utf-8"))
        check("with a note of what was done",
              about["added"] == ["cogs/staff.py"] and about["removed"] == ["cogs/retired.py"]
              and about["previous"] == "2026-01-01T00:00:00"
              and about["changed"] == ["bot.py", "cogs/general.py", "core/config.py",
                                       "panel/static/app.js", update.MANIFEST])
        result = jsonlib.loads((root / "data" / update.RESULT).read_text(encoding="utf-8"))
        check("and a note for the bot to put in the audit log",
              result["outcome"] == "installed" and result["version"] == "2026-06-01T00:00:00"
              and (result["changed"], result["added"], result["removed"]) == (5, 1, 1))

        machine = _Machine(root, running=True)
        outcome, said = install(root, good, machine)
        check("installing the same update again does nothing",
              outcome == "up_to_date" and "Already up to date" in said and machine.calls == []
              and tree(root) == after)

        # ---- older bundles
        older = make_zip(zips / "goobers-update-older.zip", OLD, built="2025-01-01T00:00:00")
        outcome, said = install(root, older, _Machine(root))
        check("an older update is not installed over a newer one",
              outcome == "up_to_date" and "older than what is installed" in said and tree(root) == after)
        undated = make_zip(zips / "goobers-update-undated.zip", OLD, built=None)
        outcome, said = install(root, undated, _Machine(root))
        check("nor is one from before updates were dated", outcome == "up_to_date" and tree(root) == after)
        outcome, said = install(root, undated, _Machine(root), force=True)
        check("unless it is forced", outcome == "installed"
              and (root / "bot.py").read_bytes() == OLD["bot.py"].encode()
              and not (root / "cogs" / "staff.py").exists())
        check("after which the folder no longer claims to be the newer one",
              update.installed_manifest(root)["built"] == "")

        # ---- the bot was not running
        root = work / "stopped"
        make_install(root)
        machine = _Machine(root, running=False)
        outcome, said = install(root, good, machine)
        check("with the bot stopped, an update never starts it",
              outcome == "installed" and machine.calls == ["running", "tests"]
              and "was not running" in said)
        root = work / "stay-stopped"
        make_install(root)
        machine = _Machine(root, running=True)
        outcome, said = install(root, good, machine, restart=False)
        check("and can be told to leave it stopped",
              outcome == "installed" and machine.calls == ["running", "stop", "tests"])

        # ---- the self-test fails
        root = work / "failing"
        make_install(root)
        before = tree(root)
        machine = _Machine(root, running=True, passes=False)
        outcome, said = install(root, good, machine)
        check("an update that fails its self-test is not kept",
              outcome == "rolled_back" and "the self-test failed" in said and "back as it was" in said)
        check("every file is back exactly as it was", tree(root) == before)
        check("the bot is started again on the old code",
              machine.calls == ["running", "stop", "tests", "start"] and machine.seen["start"] == OLD["bot.py"])
        result = jsonlib.loads((root / "data" / update.RESULT).read_text(encoding="utf-8"))
        check("and the audit note says it was put back",
              result["outcome"] == "rolled_back" and "self-test" in result["reason"])
        check("the lock is released then too", not (root / "data" / update.LOCK).exists())

        # ---- new packages
        root = work / "packages"
        make_install(root)
        needs = make_zip(zips / "goobers-update-needs.zip", {**NEW, "requirements.txt": "discord.py\nrich\n"})
        machine = _Machine(root)
        outcome, said = install(root, needs, machine)
        check("changed requirements are installed before the self-test",
              outcome == "installed" and machine.calls == ["running", "pip", "tests"])
        root = work / "no-network"
        make_install(root)
        before = tree(root)
        machine = _Machine(root, pip_problem="pip failed: no network")
        outcome, said = install(root, needs, machine)
        check("if they cannot be, the update is put back without testing it",
              outcome == "rolled_back" and machine.calls == ["running", "pip"] and tree(root) == before
              and "no network" in said)

        # ---- the bot will not stop
        root = work / "stubborn"
        make_install(root)
        before = tree(root)
        machine = _Machine(root, running=True, stop_problem="the tray icon is still running")
        outcome, said = install(root, good, machine)
        check("if the bot cannot be stopped, nothing is installed",
              outcome == "not_stopped" and tree(root) == before and machine.calls == ["running", "stop"]
              and "Nothing was changed" in said and not (root / "data" / "backups").exists())

        # ---- closed half-way
        root = work / "interrupted"
        make_install(root)
        before = tree(root)
        machine = _Machine(root, running=True, interrupt=True)
        try:
            install(root, good, machine)
            interrupted = False
        except KeyboardInterrupt:
            interrupted = True
        check("closing the window half-way puts everything back",
              interrupted and tree(root) == before and machine.calls[-1] == "start"
              and not (root / "data" / update.LOCK).exists())

        # ---- one at a time
        root = work / "locked"
        make_install(root)
        lock = root / "data" / update.LOCK
        lock.write_text("1234 0\n", encoding="utf-8")
        before = tree(root)
        machine = _Machine(root)
        try:
            install(root, good, machine)
            said = ""
        except update.Refused as exc:
            said = str(exc)
        check("a second update is refused while one is running",
              "already running" in said and machine.calls == [] and tree(root) == before)
        stale = time.time() - 2 * 3600
        os.utime(lock, (stale, stale))
        outcome, _ = install(root, good, _Machine(root))
        check("a lock left by one that died is not obeyed for ever", outcome == "installed")

        # ---- old backups are cleared
        folder = work / "many" / "backups"
        for n in range(8):
            (folder / f"update-2026010{n}-000000").mkdir(parents=True)
        (folder / "nightly").mkdir()
        removed = update.prune_backups(folder)
        check("the five newest update backups are kept, and the nightly ones are not its business",
              len(removed) == 3 and (folder / "nightly").is_dir()
              and sorted(p.name for p in folder.iterdir() if p.name.startswith("update-"))[0]
              == "update-20260103-000000")

        # ---- finding the newest
        found = work / "found"
        found.mkdir()
        newest = make_zip(found / "goobers-update-a.zip", NEW, built="2026-09-01T00:00:00")
        oldest = make_zip(found / "goobers-update-z.zip", NEW, built="2026-03-01T00:00:00")
        os.utime(newest, (stale, stale))        # downloaded long ago, but built later
        (found / "goobers-update-broken.zip").write_text("not a zip", encoding="utf-8")
        make_zip(found / "something-else.zip", NEW, built="2030-01-01T00:00:00")
        notes: list[str] = []
        picked = update.find_bundle([found, work / "no-such-folder"], say=notes.append)
        check("the newest update is the one built last, not the one downloaded last",
              picked is not None and picked.path == newest and oldest.exists())
        check("a damaged zip in the folder is skipped, and said to be", len(notes) == 1 and "broken" in notes[0])
        check("with none to find, it finds none", update.find_bundle([work / "no-such-folder"]) is None)

        # ---- the command line, pointed at a stand-in
        root = work / "cli"
        make_install(root)
        before = tree(root)
        machines: list[_Machine] = []

        def machine_for(folder, *_args, **_kwargs):
            machines.append(_Machine(Path(folder)))
            return machines[-1]

        real = (update.ROOT, update.Machine, update.search_folders)
        update.ROOT, update.Machine = root, machine_for
        update.search_folders = lambda _root: [found]
        try:
            def cli(*args) -> tuple[int, str]:
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    code = update.main(list(args))
                return code, out.getvalue()

            make_zip(zips / "bad.zip", {**NEW, ".env": "x"})
            code, said = cli(str(zips / "bad.zip"))
            check("from the command line, a refused zip changes nothing and says so",
                  code == 1 and "Nothing was changed" in said and tree(root) == before)
            code, said = cli("--check")
            check("a check finds the newest zip by itself",
                  code == 0 and "goobers-update-a.zip" in said and "only a check" in said and tree(root) == before)
            update.search_folders = lambda _root: [work / "no-such-folder"]
            code, said = cli()
            check("with no zip to be found it says where it looked",
                  code == 1 and "No update zip was found" in said and "no-such-folder" in said)
            code, said = cli(str(good))
            check("and a zip named on the command line is installed",
                  code == 0 and "Updated." in said and (root / "cogs" / "staff.py").is_file()
                  and machines[-1].calls == ["running", "tests"])
        finally:
            update.ROOT, update.Machine, update.search_folders = real

        # ---- reading what Windows says is running
        listing = "\n".join([
            "4012|\"C:\\Bots\\goobers\\.venv\\Scripts\\pythonw.exe\" \"C:\\Bots\\goobers\\tray.py\"",
            "4020|C:\\Python314\\pythonw.exe C:/Bots/goobers/tray.py",
            "5100|\"C:\\Bots\\goobers\\.venv\\Scripts\\python.exe\" C:\\Bots\\goobers\\bot.py",
            "6200|python.exe D:\\elsewhere\\tray.py",
            "7300|",
            "not a process line",
        ])
        procs = update.parse_process_list(listing)
        home = Path("C:/Bots/goobers")
        check("the process list is read, blank and odd lines included",
              [pid for pid, _ in procs] == [4012, 4020, 5100, 6200, 7300])
        check("only this folder's tray is taken for the tray",
              [pid for pid, cmd in procs if update.command_runs(cmd, home, "tray.py")] == [4012, 4020])
        check("and only this folder's bot for the bot",
              [pid for pid, cmd in procs if update.command_runs(cmd, home, "bot.py")] == [5100])
        netstat = "\n".join([
            "  Proto  Local Address          Foreign Address        State           PID",
            "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1204",
            "  TCP    127.0.0.1:8787         127.0.0.1:51000        ESTABLISHED     900",
            "  TCP    127.0.0.1:8787         0.0.0.0:0              LISTENING       5104",
            "  TCP    127.0.0.1:18787        0.0.0.0:0              LISTENING       777",
        ])
        check("the bot is found by the port it listens on", update.port_owner(netstat) == 5104)
        check("and not found when nothing listens there", update.port_owner(netstat.replace("5104", "x")) is None
              and update.port_owner("") is None)

        # ---- the tray's side of it, with its files pointed at a stand-in
        real_tray = (tray.QUIT_FLAG, tray.UPDATE_LOCK, tray.UPDATER)
        tray.QUIT_FLAG = work / "tray.quit"
        tray.UPDATE_LOCK = work / "update.lock"
        tray.UPDATER = work / "no-such-update.cmd"
        try:
            check("the tray is not asked to quit until the file appears", tray.quit_requested() is False)
            tray.QUIT_FLAG.write_text("1", encoding="utf-8")
            check("and is once it does", tray.quit_requested() is True)
            tray.clear_quit_flag()
            tray.clear_quit_flag()               # twice: clearing nothing is not an error
            check("clearing the request removes the file", not tray.QUIT_FLAG.exists())
            check("no lock means no update in progress", tray.update_in_progress() is False)
            tray.UPDATE_LOCK.write_text("1", encoding="utf-8")
            check("a fresh lock holds the bot back", tray.update_in_progress() is True)
            os.utime(tray.UPDATE_LOCK, (stale, stale))
            check("a stale one does not, or the bot could stay down for good",
                  tray.update_in_progress() is False)
            check("with update.cmd missing, the menu item says so and opens nothing",
                  "missing" in tray.launch_updater())
        finally:
            tray.QUIT_FLAG, tray.UPDATE_LOCK, tray.UPDATER = real_tray

    tray_source = (here / "tray.py").read_text(encoding="utf-8")
    check("the tray's menu offers the update", '"Install update..."' in tray_source)
    check("and the tray deletes the quit request before it stops the bot",
          tray_source.index("clear_quit_flag()\n                try:\n                    bot.stop()") > 0)

    # ---- update.cmd itself
    raw = (here / "update.cmd").read_bytes()
    text = raw.decode("ascii")
    check("update.cmd has Windows line endings throughout",
          raw.count(b"\r\n") == raw.count(b"\n") and raw.count(b"\r\n") > 10)
    runs = [line for line in text.splitlines() if "update.py" in line and not line.startswith("rem")]
    check("it runs the updater on one line, and leaves on that same line",
          len(runs) == 1 and runs[0].endswith("--pause %* && exit /b 0 || exit /b 1")
          and runs[0].startswith('"%~dp0.venv\\Scripts\\python.exe" "%~dp0update.py"'))
    check("and never reads or names the secrets file", ".env" not in text and "config.json" not in text)
    source = (here / "update.py").read_text(encoding="utf-8")
    imported = set(re.findall(r"^(?:import|from) ([a-z_0-9]+)", source, re.MULTILINE))
    check("update.py leans on nothing but Python itself",
          "zipfile" in imported
          and imported <= {"__future__", "argparse", "ctypes", "datetime", "fnmatch", "json", "os", "shutil",
                           "socket", "sqlite3", "subprocess", "sys", "time", "traceback", "zipfile",
                           "contextlib", "dataclasses", "pathlib", "typing", "http", "re", "urllib",
                           "importlib", "ssl"})


def test_version_and_update_log() -> None:
    """Every update has a version number, and an update log entry under it."""
    print("version and update log")
    import re
    import zipfile

    import update
    from core.version import VERSION

    check("the version is MAJOR.MINOR.PATCH", re.fullmatch(r"\d+\.\d+\.\d+", VERSION) is not None)
    text = (Path(__file__).resolve().parent / "CHANGELOG.md").read_text(encoding="utf-8")
    heads = [line for line in text.splitlines() if line.startswith("# ")]
    found = [re.search(r"(?<![\w.])v(\d+\.\d+\.\d+)\b", head) for head in heads]
    check("every entry in the update log has a version", bool(heads) and all(found))
    numbers = [tuple(int(n) for n in m.group(1).split(".")) for m in found if m]
    check("the newest entry is for this version",
          bool(found) and found[0] is not None and found[0].group(1) == VERSION)
    check("each version has one entry, newest first", numbers == sorted(set(numbers), reverse=True))

    with tempfile.TemporaryDirectory() as tmp:
        def bundle(name: str, manifest: dict | None) -> "update.Bundle":
            path = Path(tmp) / name
            with zipfile.ZipFile(path, "w") as z:
                for rel in ("bot.py", "smoke_test.py", "core/config.py"):
                    z.writestr(rel, "# stand-in\n")
                if manifest is not None:
                    z.writestr(update.MANIFEST, json.dumps(
                        {**manifest, "files": ["bot.py", "core/config.py", "smoke_test.py", update.MANIFEST]}))
            return update.read_bundle(path)

        new = bundle("goobers-update-v9.9.9-new.zip", {"built": "2026-12-06T01:32:12", "release": "9.9.9"})
        old = bundle("goobers-update-old.zip", {"built": "2026-12-05T18:00:19"})
        check("the updater reads an update's version", new.release == "9.9.9" and old.release == "")
        check("and shows it next to when it was built",
              update.show_release(new.release, new.built) == "v9.9.9, built 2026-12-06 01:32"
              and update.show_release(old.release, old.built) == "built 2026-12-05 18:00")


def test_stats() -> None:
    """The owner window's Stats tab: run history, daily counts, the report."""
    print("stats")
    import datetime as dt
    import logging
    from types import SimpleNamespace

    import discord

    from cogs.stats import Stats, today
    from core import stats
    from core.storage import Storage

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        data = Path(tmp)
        base = dt.datetime(2026, 12, 1, 12, 0).timestamp()
        now = [base]
        clock = lambda: now[0]  # noqa: E731

        # ---- when the bot ran
        first = stats.UptimeBook(data, clock=clock)
        first.begin(1, started=base)
        now[0] = base + 3600
        first.touch()
        now[0] = base + 4200  # ten minutes with nothing running
        second = stats.UptimeBook(data, clock=clock)
        second.begin(2, started=now[0])
        check("a new start closes the last run where it was last seen",
              second.state["runs"] == [{"from": base, "to": base + 3600}]
              and second.state["current"]["from"] == base + 4200)
        second.begin(2)
        check("the same process starting its cogs again is not a new run", len(second.state["runs"]) == 1)
        now[0] = base + 7200
        summary = second.summary()
        check("the gap between runs is an outage",
              summary["last_outage"] == {"from": base + 3600, "to": base + 4200}
              and summary["outages_week"] == 1 and summary["down_week"] == 600)
        check("and the share of time up counts it",
              abs(summary["day"] - 6600 / 7200) < 1e-4 and summary["starts_week"] == 2
              and summary["longest"] == 3600)
        check("day by day, today last",
              len(summary["daily"]) == 14 and summary["daily"][-1]["day"] == "2026-12-01"
              and summary["daily"][0]["up"] is None)
        check("the newest run is listed first, marked as running",
              summary["recent"][0]["now"] is True and summary["recent"][1]["to"] == base + 3600)
        (data / stats.UPTIME).write_text("not json", encoding="utf-8")
        check("a damaged file is started afresh, not a crash",
              stats.UptimeBook(data, clock=clock).state["runs"] == [])

        # ---- counts by day
        store = Storage(data / "bot.db")
        store.bump_stats({("2026-12-01", "messages"): 3, ("2026-12-01", "command:/ping"): 1})
        store.bump_stats({("2026-12-01", "messages"): 2, ("2026-11-20", "messages"): 4})
        check("counts add up within a day",
              store.stat_totals("2026-12-01") == {"messages": 5, "command:/ping": 1}
              and store.stat_totals()["messages"] == 9)
        check("and are kept day by day",
              store.stat_days("2026-11-01", ("messages",)) == {"2026-12-01": {"messages": 5},
                                                              "2026-11-20": {"messages": 4}}
              and store.stat_first_day() == "2026-11-20")
        check("the database says how much it holds",
              set(store.record_counts()) == {"tickets", "tickets_open", "applications", "applications_pending",
                                             "staff_records", "lockdowns", "nuke_incidents"})
        store.close()

        # ---- warnings and errors
        counter = stats.LevelCounter()
        logger = logging.getLogger("smoke.stats.counter")
        logger.propagate = False
        logger.addHandler(counter)
        token = "MTA" + "x" * 21 + ".abcdef." + "y" * 27
        logger.info("not counted")
        logger.warning("a warning")
        logger.error("went wrong with %s", token)
        logger.removeHandler(counter)
        report = counter.report()
        check("warnings and errors are counted",
              report["warnings"] == 1 and report["errors"] == 1 and len(report["last"]) == 1)
        check("and a token in an error is never shown", token not in report["last"][0]["text"]
              and "[hidden]" in report["last"][0]["text"])

        # ---- the machine
        sizes = stats.data_sizes(data)
        check("the data folder is measured part by part",
              sizes["parts"]["database"] > 0 and sizes["total"] >= sizes["parts"]["database"]
              and sizes["disk_free"] and sizes["disk_total"] >= sizes["disk_free"])
        if sys.platform == "win32":
            memory, pc = stats.process_memory(), stats.pc_memory()
            check("the bot's memory and the PC's are read",
                  memory and memory["peak"] >= memory["now"] > 0 and pc and pc["total"] > pc["used"] > 0)
            check("and how long the PC has been on", (stats.pc_uptime() or 0) > 0)
            meter = stats.CpuMeter()
            meter.sample()
            sum(i * i for i in range(200_000))
            load = meter.sample()
            check("and how hard it is working",
                  load["bot"] is not None and 0 <= load["bot"] <= 100
                  and (load["pc"] is None or 0 <= load["pc"] <= 100))

    # ---- the cog, on a stand-in bot
    guild = _SecGuild()
    bot = _SecBot(guild)
    try:
        cog = Stats(bot)
        robot = SimpleNamespace(guild=guild, author=SimpleNamespace(bot=True))
        person = SimpleNamespace(guild=guild, author=SimpleNamespace(bot=False))
        private = SimpleNamespace(guild=None, author=SimpleNamespace(bot=False))

        async def run() -> dict:
            for message in (person, person, robot, private):
                await cog.on_message(message)
            for kind in (discord.InteractionType.application_command, discord.InteractionType.component,
                         discord.InteractionType.component, discord.InteractionType.modal_submit,
                         discord.InteractionType.ping):
                await cog.on_interaction(SimpleNamespace(type=kind))
            await cog.on_app_command_completion(None, SimpleNamespace(qualified_name="ticket open"))
            await cog.on_member_join(None)
            await cog.on_ready()
            await cog.on_disconnect()
            await cog.on_resumed()
            return await cog.report()

        out = asyncio.run(run())
        day = out["activity"]["today"]
        check("people's messages are counted, not bots' and not DMs", day["messages"] == 2)
        check("commands, buttons, forms and joins too",
              day["commands"] == 1 and day["buttons"] == 2 and day["forms"] == 1 and day["joins"] == 1)
        check("and which commands were used",
              out["activity"]["top_all"] == [["/ticket open", 1]]
              and out["activity"]["daily"][-1]["day"] == today() and out["activity"]["daily"][-1]["messages"] == 2)
        check("a dropped connection is counted",
              out["discord"]["disconnects"] == 1 and out["discord"]["resumes"] == 1
              and out["discord"]["connected_since"] is not None)
        check("the report has every part the tab shows",
              {"now", "process_started", "uptime", "discord", "activity", "machine", "data", "records", "log"}
              <= set(out) and out["uptime"]["current_from"] is not None)
        check("and the run is written down", (bot.data_dir / stats.UPTIME).is_file())
    finally:
        bot.done()


def test_updates_from_github() -> None:
    """Fetching the newest release from GitHub, with GitHub played by a
    stand-in. Nothing here goes on the network or touches this folder."""
    print("updates from GitHub")
    import urllib.request

    import update
    from core import stats

    here = Path(__file__).resolve().parent
    TOKEN = "github_pat_" + "A1b2" * 10
    REPO = "goobers/goobers-internal-operations"

    # Anything below that tried to reach the real GitHub fails here instead.
    def offline(*_args, **_kwargs):
        raise AssertionError("the self-test tried to go on the network")

    real = (urllib.request.build_opener, urllib.request.urlopen)
    urllib.request.build_opener = urllib.request.urlopen = offline
    try:
        _github_checks(update, stats, here, TOKEN, REPO)
    finally:
        urllib.request.build_opener, urllib.request.urlopen = real


def _github_checks(update, stats, here, TOKEN, REPO) -> None:
    import contextlib
    import email.message
    import io
    import json as jsonlib
    import logging
    import os
    import urllib.error
    import zipfile

    # ---- the token, out of .env
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        env = Path(tmp) / ".env"
        env.write_bytes(b"DISCORD_TOKEN=abc\r\n# GITHUB_TOKEN=commented\r\nGITHUB_TOKEN=\"" + TOKEN.encode() + b"\"\r\n")
        check("the updater reads its token out of .env, quotes and all",
              update.env_value(env, "GITHUB_TOKEN") == TOKEN)
        env.write_text("export GITHUB_TOKEN=first\nGITHUB_TOKEN = second  # the new one\n", encoding="utf-8")
        check("the last one wins, and a comment after it is not part of it",
              update.env_value(env, "GITHUB_TOKEN") == "second")
        env.write_text("GITHUB_TOKEN=\n", encoding="utf-8")
        check("an empty one is no token, and neither is no .env",
              update.env_value(env, "GITHUB_TOKEN") == "" and update.env_value(Path(tmp) / "none", "X") == "")

    bot_source = (here / "bot.py").read_text(encoding="utf-8")
    dropped = bot_source.find('os.environ.pop("GITHUB_TOKEN", None)')
    check("the bot drops the updater's token as soon as it has read .env",
          dropped > bot_source.find('load_dotenv(ROOT / ".env")') > 0)
    counter = stats.LevelCounter()
    logger = logging.getLogger("smoke.github.counter")
    logger.propagate = False
    logger.addHandler(counter)
    classic = "ghp_" + "Zy9" * 12
    logger.error("could not read %s or %s", TOKEN, classic)
    logger.removeHandler(counter)
    text = counter.report()["last"][0]["text"]
    check("and a GitHub token in an error is never shown",
          TOKEN not in text and classic not in text and text.count("[hidden]") == 2)

    # ---- where the token may go
    sent = {"Authorization": "Bearer x", "Accept": "a"}
    check("the token goes to GitHub's API",
          "Authorization" in update.send_headers("https://api.github.com/repos/a/b/releases", sent))
    check("and nowhere else, not even another GitHub address",
          all("Authorization" not in update.send_headers(url, sent) for url in (
              "https://objects.githubusercontent.com/x", "https://release-assets.githubusercontent.com/x",
              "https://github.com/a/b", "https://api.github.com.evil.example/x",
              "https://api.github.com@evil.example/x", "https://evil.example/?api.github.com")))

    class Answer(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            self.close()

    def headers_of(pairs: dict) -> email.message.Message:
        message = email.message.Message()
        for name, value in pairs.items():
            message[name] = value
        return message

    def failed(url: str, code: int, pairs: dict | None = None) -> urllib.error.HTTPError:
        return urllib.error.HTTPError(url, code, "no", headers_of(pairs or {}), io.BytesIO(b""))

    class Opener:
        def __init__(self, answers: dict) -> None:
            self.answers, self.seen = answers, []

        def open(self, request, timeout=None):
            self.seen.append((request.full_url, dict(request.header_items())))
            answer = self.answers[request.full_url]
            if isinstance(answer, BaseException):
                raise answer
            return Answer(answer)

    def outcome(call) -> str:
        try:
            call()
        except update.SourceProblem as exc:
            return str(exc)
        return "went ahead"

    api = "https://api.github.com/repos/a/b/releases/assets/7"
    cdn = "https://objects.githubusercontent.com/file?sig=1"
    opener = Opener({api: failed(api, 302, {"Location": cdn}), cdn: b"zip bytes"})
    body = update.http_get(api, {"Authorization": "Bearer t", "Accept": "application/octet-stream"},
                           limit=100, opener=opener)
    check("a download follows GitHub's redirect to its file server",
          body == b"zip bytes" and [url for url, _ in opener.seen] == [api, cdn])
    check("taking the token to GitHub and not to the file server",
          "Authorization" in opener.seen[0][1] and "Authorization" not in opener.seen[1][1]
          and opener.seen[1][1].get("Accept") == "application/octet-stream")
    opener = Opener({api: failed(api, 302, {"Location": "http://objects.githubusercontent.com/x"})})
    check("never to an address that is not https",
          "not https" in outcome(lambda: update.http_get(api, {}, limit=100, opener=opener))
          and len(opener.seen) == 1)
    opener = Opener({api: failed(api, 302, {"Location": api})})
    check("and not round in circles",
          "circles" in outcome(lambda: update.http_get(api, {}, limit=100, opener=opener)))
    opener = Opener({api: b"x" * 101})
    check("and not more than an update could be",
          "far bigger" in outcome(lambda: update.http_get(api, {}, limit=100, opener=opener)))

    # ---- a certificate Python will not vouch for
    # What the server PC said: Python only trusts root certificates already
    # stored on the PC, and Windows had not yet fetched GitHub's.
    import ssl

    refused = urllib.error.URLError(ssl.SSLCertVerificationError(1, "unable to get local issuer certificate"))
    windows = Opener({api: failed(api, 302, {"Location": cdn}), cdn: b"zip bytes"})
    asked: list = []

    def ask(answer):
        def second():
            asked.append(1)
            return answer
        return second

    first = Opener({api: refused})
    body = update.http_get(api, {"Authorization": "Bearer t"}, limit=100, opener=first, second=ask(windows))
    check("a certificate Python will not vouch for is put to Windows, once, and the download carries on",
          body == b"zip bytes" and asked == [1] and len(first.seen) == 1
          and [url for url, _ in windows.seen] == [api, cdn])
    check("with the token still going to GitHub alone",
          "Authorization" in windows.seen[0][1] and "Authorization" not in windows.seen[1][1])

    def raised(call) -> str:
        try:
            call()
        except urllib.error.URLError as exc:
            return "certificate" if update._certificate_refused(exc) else "other"
        return "went ahead"

    asked.clear()
    first = Opener({api: urllib.error.URLError(ConnectionRefusedError("refused"))})
    check("no other kind of failure is",
          raised(lambda: update.http_get(api, {}, limit=100, opener=first, second=ask(windows))) == "other"
          and asked == [])
    first = Opener({api: refused})
    check("and without Windows' check to ask, the refusal stands",
          raised(lambda: update.http_get(api, {}, limit=100, opener=first, second=ask(None))) == "certificate")
    windows_too = Opener({api: refused})
    first = Opener({api: refused})
    asked.clear()
    check("as it does when Windows refuses it too, asked only once",
          raised(lambda: update.http_get(api, {}, limit=100, opener=first, second=ask(windows_too))) == "certificate"
          and asked == [1] and len(windows_too.seen) == 1)
    check("Windows' check comes with pip, which every environment the bot runs in has",
          sys.platform != "win32" or update.windows_tls() is not None)

    # ---- the releases
    def zip_bytes(built: str) -> bytes:
        buffer = io.BytesIO()
        files = {"bot.py": "new bot\n", "smoke_test.py": "test\n", "core/config.py": "config\n"}
        with zipfile.ZipFile(buffer, "w") as bundle:
            for name, text in files.items():
                bundle.writestr(name, text)
            bundle.writestr(update.MANIFEST, jsonlib.dumps({
                "built": built, "release": "9.9.9", "repository": REPO,
                "files": sorted([*files, update.MANIFEST])}))
        return buffer.getvalue()

    NEWEST = zip_bytes("2027-01-02T00:00:00")
    NAME = "goobers-update-v9.9.9-2027-01-02-0000.zip"
    releases = [
        {"tag_name": "v9.9.9-draft", "draft": True, "published_at": "2027-02-01T00:00:00Z",
         "assets": [{"name": "goobers-update-draft.zip", "id": 1, "size": 5}]},
        {"tag_name": "v9.9.9-rc", "prerelease": True, "published_at": "2027-02-01T00:00:00Z",
         "assets": [{"name": "goobers-update-rc.zip", "id": 2, "size": 5}]},
        {"tag_name": "v9.9.9", "name": "v9.9.9", "published_at": "2027-01-02T00:00:00Z",
         "assets": [{"name": "notes.txt", "id": 3, "size": 1}, {"name": NAME, "id": 4, "size": len(NEWEST)}]},
        {"tag_name": "v9.9.8", "published_at": "2026-12-30T00:00:00Z",
         "assets": [{"name": "goobers-update-v9.9.8.zip", "id": 5, "size": 9}]},
        {"tag_name": "odd", "published_at": "2027-03-01T00:00:00Z",
         "assets": [{"name": "../goobers-update-evil.zip", "id": 6}, {"name": "goobers-update-x.zip.exe", "id": 7},
                    {"name": "goobers-update-a\\b.zip", "id": 8}, {"name": "goobers-update-y.zip", "id": "9"}]},
        "not a release",
    ]
    listing = f"https://api.github.com/repos/{REPO}/releases?per_page=30"
    asset = f"https://api.github.com/repos/{REPO}/releases/assets/4"
    calls: list = []

    def stand_in(answers: dict):
        def get(url, headers, *, limit):
            calls.append((url, headers, limit))
            answer = answers[url]
            if isinstance(answer, BaseException):
                raise answer
            return answer
        return get

    GOOD = {listing: jsonlib.dumps(releases).encode(), asset: NEWEST}
    hub = update.GitHub(REPO, TOKEN, get=stand_in(GOOD))
    newest = hub.latest()
    check("the newest published release with an update zip is the one, "
          "not a draft, a test build or a file with a strange name",
          newest is not None and newest["asset_id"] == 4 and newest["asset"] == NAME and newest["title"] == "v9.9.9")
    check("asked for with the token", calls[-1][1]["Authorization"] == f"Bearer {TOKEN}")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        saved = hub.download(newest, Path(tmp) / "updates")
        check("its zip is saved under its own name, and is then checked like any other",
              saved.name == NAME and update.read_bundle(saved).built == "2027-01-02T00:00:00"
              and calls[-1][1]["Accept"] == "application/octet-stream")
        check("a download cut short is not used",
              "cut short" in outcome(lambda: hub.download(dict(newest, size=len(NEWEST) + 1), Path(tmp) / "x"))
              and not (Path(tmp) / "x").exists())
    check("nothing published is nothing to install",
          update.GitHub(REPO, TOKEN, get=stand_in({listing: b"[]"})).latest() is None)

    for answer, words, about in (
        (failed(listing, 401), "expired", "a token GitHub does not take"),
        (failed(listing, 404), "Read-only", "a token that cannot see the repository"),
        (failed(listing, 403, {"X-RateLimit-Remaining": "0"}), "too often", "asking too often"),
        (failed(listing, 502), "502", "GitHub having a bad day"),
        (urllib.error.URLError("no route to host"), "online", "no internet"),
        (TimeoutError("timed out"), "online", "a slow line"),
        (urllib.error.URLError(ssl.SSLCertVerificationError(1, "unable to get local issuer certificate")),
         "real GitHub", "a certificate nobody would vouch for"),
        (b"<html>not json</html>", "could not be read", "an answer that is not GitHub's"),
    ):
        said = outcome(update.GitHub(REPO, TOKEN, get=stand_in({listing: answer})).latest)
        check(f"{about} is said in words, without the token", words in said and TOKEN not in said)

    # ---- on a stand-in install
    def boom(*_args):
        raise AssertionError("GitHub was asked")

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
        root = Path(tmp)

        def manifest(**extra) -> None:
            (root / update.MANIFEST).write_text(jsonlib.dumps(
                {"built": "2026-01-01T00:00:00", "files": [], **extra}), encoding="utf-8")

        notes: list[str] = []
        manifest()
        check("an install whose build names no repository does not ask GitHub, and says nothing",
              update.fetch_from_github(root, notes.append, source=boom) is None and notes == [])
        manifest(repository="../../somewhere/else")
        check("nor one that names something that is not a repository",
              update.fetch_from_github(root, notes.append, source=boom) is None and notes == [])
        manifest(repository=REPO)
        real_github, given = update.GitHub, []

        def tokenless(repository, token):
            given.append(token)
            return real_github(repository, token, get=stand_in({listing: failed(listing, 404)}))

        check("without a token it asks GitHub anyway, since a public repository needs none",
              update.fetch_from_github(root, notes.append, source=tokenless) is None and given == [""])
        check("and when GitHub says no, it says a private one needs a token, and where to read how",
              any("without a token" in note for note in notes) and any("README" in note for note in notes))
        calls.clear()
        update.GitHub(REPO, "", get=stand_in(GOOD)).latest()
        check("asking with no Authorization header at all", "Authorization" not in calls[-1][1])

        (root / ".env").write_text(f"DISCORD_TOKEN=x\nGITHUB_TOKEN={TOKEN}\n", encoding="utf-8")
        made: list = []
        github = update.GitHub

        def source(repository, token):
            made.append((repository, token))
            return github(repository, token, get=stand_in(GOOD))

        downloads = root / "data" / update.DOWNLOADS
        downloads.mkdir(parents=True)
        for number in range(4):
            old = downloads / f"goobers-update-old-{number}.zip"
            old.write_bytes(b"old")
            os.utime(old, (1_000_000 + number, 1_000_000 + number))
        (downloads / "keep-me.txt").write_text("not a download", encoding="utf-8")
        notes.clear()
        path = update.fetch_from_github(root, notes.append, source=source)
        check("with one, the newest release is downloaded into data\\updates",
              path == downloads / NAME and path.read_bytes() == NEWEST and made == [(REPO, TOKEN)])
        check("saying what it found, and never the token",
              any("v9.9.9" in note for note in notes) and not any(TOKEN in note for note in notes))
        check("and only the last three downloads are kept",
              sorted(p.name for p in downloads.glob("goobers-update-*.zip"))
              == ["goobers-update-old-2.zip", "goobers-update-old-3.zip", NAME]
              and (downloads / "keep-me.txt").exists())
        notes.clear()
        check("when GitHub says no, it says why and carries on without it",
              update.fetch_from_github(root, notes.append,
                                       source=lambda r, t: update.GitHub(r, t, get=stand_in({listing: failed(listing, 401)})))
              is None and any("expired" in note for note in notes))

        # ---- from the command line, the way "Install update..." runs it
        class NoMachine:
            def __init__(self, *_args, **_kwargs) -> None:
                pass

            def __getattr__(self, name):
                raise AssertionError(f"the machine was used: {name}")

        real = (update.ROOT, update.Machine, update.GitHub, update.search_folders)
        update.ROOT, update.Machine, update.GitHub = root, NoMachine, source
        update.search_folders = lambda folder: [folder / "data" / update.DOWNLOADS]
        try:
            def cli(*args) -> tuple[int, str]:
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    code = update.main(list(args))
                return code, out.getvalue()

            path.unlink()
            code, said = cli("--check")
            check("Install update asks GitHub first, then installs what it downloaded",
                  code == 0 and "Checking GitHub" in said and f"Update:        {NAME}" in said
                  and "only a check" in said and TOKEN not in said)
            made.clear()
            code, said = cli("--check", "--no-github")
            check("and --no-github only looks on this PC", "Checking GitHub" not in said and made == [])
        finally:
            update.ROOT, update.Machine, update.GitHub, update.search_folders = real


# These set off the anti-raid and the anti-nuke on purpose. The warnings a
# real one writes to the bot's log would only be noise in the updater's
# window, so their loggers are muted while these run.
QUIET_LOGGERS = ("bot.security", "bot.serverlog", "bot.layout", "downtime")


def main() -> int:
    import logging

    noisy = {
        test_guard_and_down_alerts,
        test_raid_and_nuke,
        test_rogue_staff,
        test_server_log,
        test_layout_snapshots,
        test_security_panel,
        test_branding_panel,
    }
    for test in (
        test_security,
        test_config,
        test_setting_checks,
        test_multi_server,
        test_id_precision,
        test_storage,
        test_forms,
        test_ticket_and_application_storage,
        test_otp,
        test_wipe_gates,
        test_purge_requests,
        test_purge_vote,
        test_code_purposes_are_separate,
        test_purge_approval_gates,
        test_panel_server_routing,
        test_cogs_and_panel,
        test_panel_refuses_remote_bind,
        test_panel_exposure_hardening,
        test_discord_gate,
        test_revocation_and_roles,
        test_role_creation,
        test_panel_areas,
        test_ticket_and_application_panel,
        test_cogs_when_things_go_wrong,
        test_staff_records_and_roster,
        test_staff_cog,
        test_staff_panel,
        test_backups,
        test_owner_window,
        test_staff_data_erase,
        test_guard_and_down_alerts,
        test_raid_and_nuke,
        test_rogue_staff,
        test_server_log,
        test_layout_snapshots,
        test_security_panel,
        test_branding_panel,
        test_stats,
        test_updater,
        test_updates_from_github,
        test_version_and_update_log,
        test_panel_page,
        test_tray_autostart,
    ):
        muted = [logging.getLogger(name) for name in QUIET_LOGGERS] if test in noisy else []
        for logger in muted:
            logger.disabled = True
        try:
            test()
        finally:
            for logger in muted:
                logger.disabled = False
        print()

    if failures:
        print(f"{len(failures)} check(s) failed:")
        for name in failures:
            print(f"  - {name}")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
