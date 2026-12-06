"""Entry point.

    py bot.py

Reads the token from .env, the rest of its settings from config.json, and
serves the control panel on 127.0.0.1 alongside the Discord connection.
"""
from __future__ import annotations

import asyncio
import logging
import os
import sys
from pathlib import Path

import discord
from discord import app_commands
from discord.ext import commands
from dotenv import load_dotenv

from core import backup
from core.config import Config
from core.otp import OneTimeCodes
from core.requests import PurgeRequestStore
from core.vote import PurgeVoteStore
from core.security import AttemptLimiter, AuditLog
from core.storage import Storage
from panel.server import Panel

ROOT = Path(__file__).resolve().parent
COGS_DIR = ROOT / "cogs"
DATA_DIR = ROOT / "data"
CONFIG_PATH = ROOT / "config.json"

load_dotenv(ROOT / ".env")
# The updater's token, for reading releases on GitHub. update.py reads it out
# of .env itself; the bot has no use for it, so it is not left lying in this
# process's environment for anything the bot starts to inherit.
os.environ.pop("GITHUB_TOKEN", None)
log = logging.getLogger("bot")

# Set once a command sync succeeds, so the members-intent fallback in
# main() does not sync the same commands twice and get rate limited.
_synced_this_process = False


class Bot(commands.Bot):
    def __init__(self, members_intent: bool | None = None) -> None:
        # No privileged intents by default. Everything here works through
        # slash commands and interaction payloads, so the bot never needs to
        # read message content or the full member list. Keep it that way if
        # you can: it is one less thing to get approved and one less to leak.
        #
        # The one exception is the /purge DM vote, which has to list everyone
        # holding a voting role and therefore needs SERVER MEMBERS. It is
        # opt-in through .env rather than config.json on purpose: the panel
        # runs inside this process, so a setting that stopped the bot starting
        # could only be undone from a panel that was no longer running.
        #
        # Asking for it is always safe. If the Developer Portal switch is off
        # Discord refuses the connection, and main() simply starts again
        # without it, so the bot comes up either way. Leaving the flag set
        # before flipping the portal switch costs nothing but the vote.
        #
        # Note this is the member list only. MESSAGE CONTENT stays off, so a
        # stolen token still cannot read what people type.
        intents = discord.Intents.default()
        if members_intent is None:
            members_intent = os.getenv("ENABLE_MEMBERS_INTENT") == "1"
        self.members_intent = members_intent
        if members_intent:
            intents.members = True
        super().__init__(command_prefix=commands.when_mentioned, intents=intents, help_command=None)

        self.data_dir = DATA_DIR
        self.data_dir.mkdir(parents=True, exist_ok=True)

        self.cfg = Config(CONFIG_PATH)
        self.store = Storage(self.data_dir / "bot.db")
        self.audit = AuditLog(self.data_dir / "audit.jsonl")
        self.wipe_codes = OneTimeCodes(ttl_seconds=120.0)
        self.purge_requests = PurgeRequestStore(
            ttl_seconds=float(self.cfg.get("wipe.request_ttl_minutes") or 15) * 60.0
        )
        self.purge_votes = PurgeVoteStore()
        self.wipe_limiter = AttemptLimiter(max_failures=3, base_lockout=120.0)
        self.panel = Panel(self)
        self._panel_url: str | None = None
        # Guilds whose slash commands are registered this run, so on_ready and
        # on_guild_join never re-sync one setup_hook already did. Discord rate
        # limits repeat syncs hard enough to stall startup.
        self._synced_guilds: set[str] = set()

        # BOT_SELFTEST=1 connects, reports, and exits without registering any
        # slash commands. Useful for proving a deploy works before the bot is
        # configured: syncing globally when guild_id is unset would leave
        # global commands registered that later show up alongside the
        # guild-scoped ones.
        self.selftest = os.getenv("BOT_SELFTEST") == "1"

    async def setup_hook(self) -> None:
        for path in sorted(COGS_DIR.glob("*.py")):
            if path.stem.startswith("_"):
                continue
            await self.load_extension(f"cogs.{path.stem}")
            log.info("loaded cog %s", path.stem)

        global _synced_this_process

        if self.selftest:
            log.info("selftest: skipping command sync")
        elif _synced_this_process:
            # Second pass of the members-intent fallback in main(). The
            # commands are identical to the pass that just ran, and Discord
            # rate-limits back-to-back syncs hard enough to stall startup and
            # leave the panel unbound. Nothing to do here.
            log.info("commands already synced this run; skipping")
        else:
            # Every configured server, not just the primary one. This runs
            # before the gateway hands over the guild list, so a server added
            # since the last run is picked up later by _adopt_new_guilds().
            guild_ids = self._target_guild_ids()
            if guild_ids:
                for guild_id in guild_ids:
                    try:
                        count = await self._sync_to(guild_id)
                        log.info("synced %d command(s) to guild %s", count, guild_id)
                    except (discord.HTTPException, discord.Forbidden) as exc:
                        # One unreachable server must not stop the others, nor
                        # take down a boot on an unattended machine.
                        log.warning(
                            "could not sync commands to guild %s: %s", guild_id, exc
                        )
            else:
                synced = await self.tree.sync()
                log.info(
                    "synced %d command(s) globally; new commands can take up to an "
                    "hour to appear. Set guild_id in config.json for instant sync.",
                    len(synced),
                )
            _synced_this_process = True

        try:
            self._panel_url = await self.panel.start()
            log.info("panel listening on %s", self._panel_url)
        except Exception:
            log.exception("panel failed to start; the bot will keep running without it")

        self.tree.error(self.on_app_command_error)

    # ---- which servers this bot serves ----

    def _target_guild_ids(self) -> list[str]:
        """Servers to register commands in.

        GUILD_ID in .env pins the bot to one server and is honoured strictly;
        it exists so a developer can point a build at a scratch server without
        editing config.json.
        """
        env = os.getenv("GUILD_ID")
        if env:
            return [str(env).strip()]
        return self.cfg.guild_ids()

    async def _sync_to(self, guild_id: int | str) -> int:
        guild = discord.Object(id=int(guild_id))
        self.tree.copy_global_to(guild=guild)
        synced = await self.tree.sync(guild=guild)
        self._synced_guilds.add(str(guild_id))
        return len(synced)

    async def _adopt_new_guilds(self) -> None:
        """Give every server the bot is actually in settings and commands.

        setup_hook cannot do this: it runs before Discord sends the guild
        list, so it only knows what config.json already mentions. A server
        added while the bot was offline would otherwise have no slash commands
        until someone noticed and restarted.

        A new entry is GUILD_DEFAULTS, so being added to a server grants
        nothing: the wipe is off and in dry-run until it is configured on
        purpose. Idempotent, because on_ready fires again after a reconnect.
        """
        if self.selftest:
            return

        # A migration from the pre-multi-server format has already happened in
        # memory by now. Persist it, so config.json stops disagreeing with
        # what is actually running. Done before the GUILD_ID check, because a
        # pinned bot still needs its config file to be in the current format.
        if self.cfg.migrated:
            log.info("config migrated to per-server settings; writing it back")
            self.cfg.save()
            self.cfg.migrated = False

        if os.getenv("GUILD_ID"):
            log.warning(
                "GUILD_ID is set in .env, which pins this bot to one server: it "
                "will not register commands or settings for any other server it "
                "is in. Remove that line to use more than one server."
            )
            return

        changed = False
        for guild in self.guilds:
            gid = str(guild.id)
            entry = (self.cfg.data.get("guilds") or {}).get(gid)
            if entry is None:
                self.cfg.ensure_guild(guild.id, guild.name)
                changed = True
                log.info(
                    "new server %s (%s): added settings with the wipe disabled "
                    "and dry-run on",
                    guild.name,
                    gid,
                )
            elif not entry.get("label"):
                # Entries made before labels existed, or by the migration.
                # Useful to anything with no live connection, such as
                # manage.py. Never overwrites a name set by hand.
                entry["label"] = guild.name
                changed = True
            if gid not in self._synced_guilds:
                try:
                    count = await self._sync_to(gid)
                    log.info(
                        "synced %d command(s) to %s (%s)", count, guild.name, gid
                    )
                except (discord.HTTPException, discord.Forbidden) as exc:
                    log.warning(
                        "could not sync commands to %s (%s): %s", guild.name, gid, exc
                    )
        if changed:
            self.cfg.save()

    async def on_guild_join(self, guild: discord.Guild) -> None:
        """Wire up a server the bot is added to while it is running."""
        log.info("added to %s (%s)", guild.name, guild.id)
        self.cfg.ensure_guild(guild.id, guild.name)
        self.cfg.save()
        self.audit.write(
            "bot.guild_joined", guild_id=str(guild.id), guild=guild.name
        )
        try:
            count = await self._sync_to(guild.id)
            log.info("synced %d command(s) to %s", count, guild.name)
        except (discord.HTTPException, discord.Forbidden) as exc:
            log.warning("could not sync commands to %s: %s", guild.name, exc)

    async def on_ready(self) -> None:
        log.info("online as %s (%s)", self.user, getattr(self.user, "id", "?"))
        if self._panel_url:
            log.info("panel: %s", self._panel_url)

        await self._adopt_new_guilds()
        for guild in self.guilds:
            gcfg = self.cfg.for_guild(guild.id)
            flags = []
            if gcfg.get("wipe.enabled"):
                flags.append("wipe enabled")
            if gcfg.get("wipe.armed"):
                flags.append("ARMED")
            if not gcfg.get("wipe.dry_run"):
                flags.append("dry-run OFF")
            log.info(
                "serving %s (%s)%s",
                guild.name,
                guild.id,
                f" -- {', '.join(flags)}" if flags else "",
            )

        # Say plainly whether the /purge DM vote can run, so this is never a
        # question you have to answer by reading code or guessing.
        if self.intents.members:
            seen = sum(len(g.members) for g in self.guilds)
            total = sum(g.member_count or 0 for g in self.guilds)
            log.info("members intent active: %d of %d members visible; /purge voting is available",
                     seen, total)
        else:
            log.info(
                "members intent off: /purge sends requests straight to the panel, no vote"
            )

        if self.selftest:
            log.info("selftest: cogs loaded = %s", ", ".join(sorted(self.cogs)))
            log.info("selftest: guilds = %d", len(self.guilds))
            for guild in self.guilds:
                log.info("selftest:   %s (%s)", guild.name, guild.id)
            log.info("selftest: everything came up; closing")
            await self.close()

    async def on_app_command_error(
        self, interaction: discord.Interaction, error: app_commands.AppCommandError
    ) -> None:
        log.exception("command error in %r", getattr(interaction.command, "name", None), exc_info=error)
        self.audit.write(
            "command.error",
            command=getattr(interaction.command, "name", None),
            user_id=interaction.user.id if interaction.user else None,
            error=f"{type(error).__name__}: {error}",
        )
        message = "Something went wrong. The details are in the bot log."
        try:
            if interaction.response.is_done():
                await interaction.followup.send(message, ephemeral=True)
            else:
                await interaction.response.send_message(message, ephemeral=True)
        except discord.HTTPException:
            pass

    async def close(self) -> None:
        await self.panel.stop()
        self.store.close()
        await super().close()


def main() -> None:
    discord.utils.setup_logging(level=logging.INFO)

    token = os.getenv("DISCORD_TOKEN")
    if not token:
        sys.exit(
            "DISCORD_TOKEN is not set.\n"
            "Copy .env.example to .env and paste your bot token into it."
        )

    # A restore asked for from the owner window is carried out here, before
    # anything has opened the settings or the database it replaces. It never
    # raises: a restore that cannot be done leaves the bot starting on what
    # it had, and says so in the audit log.
    restored = backup.apply_pending_restore(CONFIG_PATH, DATA_DIR)
    if restored:
        log.info("restore from backup: %s", restored)

    # Ask for the members intent when it is wanted, but never let wanting it
    # stop the bot from starting. This machine may be unattended, and a bot
    # that refuses to boot after a reboot because of a switch in a web portal
    # is a bot nobody can fix remotely.
    attempts = [True, False] if os.getenv("ENABLE_MEMBERS_INTENT") == "1" else [False]

    for members_intent in attempts:
        bot = Bot(members_intent=members_intent)
        try:
            bot.run(token, log_handler=None)
            return
        except discord.LoginFailure:
            sys.exit(
                "Discord rejected that token. Reset it in the Developer Portal "
                "and try again."
            )
        except discord.PrivilegedIntentsRequired:
            if not members_intent:
                raise
            log.warning(
                "Discord refused the Server Members intent, so the /purge DM vote "
                "is off and requests will go straight to the panel. Turn on "
                "SERVER MEMBERS INTENT at "
                "https://discord.com/developers/applications -> your app -> Bot "
                "-> Privileged Gateway Intents, then restart to enable voting. "
                "Starting without it now."
            )
            continue
        except KeyboardInterrupt:
            return


if __name__ == "__main__":
    main()
