"""Basic health and info commands."""
from __future__ import annotations

import datetime as dt

import discord
from discord import app_commands
from discord.ext import commands

from core.version import VERSION


class General(commands.Cog):
    def __init__(self, bot: commands.Bot) -> None:
        self.bot = bot

    @app_commands.command(description="Check that the bot is alive and see its latency.")
    async def ping(self, interaction: discord.Interaction) -> None:
        latency_ms = round(self.bot.latency * 1000)
        await interaction.response.send_message(f"Pong - {latency_ms} ms - v{VERSION}", ephemeral=True)

    @app_commands.command(description="Show information about this server.")
    @app_commands.guild_only()
    async def serverinfo(self, interaction: discord.Interaction) -> None:
        guild = interaction.guild
        if guild is None:
            await interaction.response.send_message("Run this in a server.", ephemeral=True)
            return

        embed = discord.Embed(title=guild.name, colour=discord.Colour.blurple())
        if guild.icon:
            embed.set_thumbnail(url=guild.icon.url)
        embed.add_field(name="Server ID", value=str(guild.id), inline=False)
        if guild.member_count is not None:
            embed.add_field(name="Members", value=str(guild.member_count))
        embed.add_field(name="Text channels", value=str(len(guild.text_channels)))
        embed.add_field(name="Roles", value=str(len(guild.roles)))
        created = guild.created_at.astimezone(dt.timezone.utc)
        embed.add_field(
            name="Created", value=discord.utils.format_dt(created, style="D"), inline=False
        )
        await interaction.response.send_message(embed=embed, ephemeral=True)


async def setup(bot: commands.Bot) -> None:
    await bot.add_cog(General(bot))
