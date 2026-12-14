# Discord bot: channel wipe, tickets, applications, staff, security, local panel

A discord.py bot with six features:

- **Channel wipe** — empties every channel in the server, gated behind several
  independent safety checks and driven from a local panel, not from Discord.
- **Ticket system** — buttons that open a private channel, with your own
  ticket types, questions, staff per type, claiming, and a transcript written
  when it closes.
- **Application system** — forms people fill in from Discord, reviewed with
  Accept and Deny buttons, handing out roles when accepted.
- **Staff roster** — who handled which tickets and applications, a strike
  and promotion record for each member of staff, and a weekly report.
- **Security** — an anti-raid lockdown, an anti-nuke, a server log channel,
  and a message in Discord when the bot goes down.
- **Local control panel** — a web UI on `127.0.0.1` for settings, dry runs,
  the ticket and application queues, the staff roster, and the audit log.

Updates install with one double-click, and the settings and database are
backed up every night. Section 9 covers both.

On the PC the bot runs on, the panel also opens in a window of its own -- the
**owner window** -- with a few tools the web panel is never given: restarting
the bot, restoring a backup, speaking as the bot, leaving a server, rebuilding
the server's roles and channels after a wreck. Section 8.

Built and tested on Python 3.14 with discord.py 2.7. Free to use, change and
share under the MIT license (section 12).

---

## 1. Setup

To get the bot, download the newest `goobers-update-v<version>-<date>.zip` from
the **Releases** page of its GitHub repository and extract it into a folder
of its own, such as `Documents\goobers-internal-operations`. A copy set up
from that zip fetches later versions from the same page by itself (section
9, "Updates from GitHub").

All commands below assume **PowerShell**, run from the project root:

```
cd C:\Users\<you>\Documents\goobers-internal-operations
```

The `.\` prefix on `.\.venv\Scripts\python.exe` is required: PowerShell will not run a
relative executable without it, and reports the folder as an unloadable module.

```
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Create the bot application:

1. Go to <https://discord.com/developers/applications> and make a new application.
2. **Bot** tab → **Reset Token** → copy it.
3. Copy `.env.example` to `.env` and paste the token after `DISCORD_TOKEN=`.

You do **not** need to enable any privileged intents to get started. This bot
works through slash commands and interaction payloads, so it never reads
message content. Leave Message Content Intent off. The **Server Members**
intent is optional: the moderator vote (section 4), the staff list (section
6), the anti-raid and the join and leave log (section 7) want it, and each
says how to turn it on.

Set the passwords. These are read with `getpass`, so they never appear on
screen or in your shell history:

```
.\.venv\Scripts\python.exe manage.py init
.\.venv\Scripts\python.exe manage.py set-panel-password
.\.venv\Scripts\python.exe manage.py set-wipe-password
.\.venv\Scripts\python.exe manage.py set-phrase "yes wipe everything"
```

Anything else can be set from the CLI too, which is handy over SSH with no
browser to hand:

```
.\.venv\Scripts\python.exe manage.py set wipe.enabled true
.\.venv\Scripts\python.exe manage.py set owner_ids "[123456789012345678]"
.\.venv\Scripts\python.exe manage.py show
```

You do not set a server id by hand. The bot registers each server it is in the
first time it connects there, and the panel's switcher is how you choose
between them. `set` edits the primary server for per-server paths such as
`wipe.enabled`, and tells you which one that was.

See what is still outstanding at any point:

```
.\.venv\Scripts\python.exe manage.py check
```

It lists what is required before the bot will start, what is optional, and the
current state of the wipe gates. It exits non-zero while anything required is
missing, so it also works as a pre-start check in a script.

Check the install before you go further:

```
.\.venv\Scripts\python.exe smoke_test.py
```

Prove a deploy works before the bot is configured:

```
$env:BOT_SELFTEST=1; .\.venv\Scripts\python.exe bot.py
```

That connects to Discord, loads the cogs, starts the panel, reports which
servers it is in, and exits. It deliberately does **not** register slash
commands, and does not create settings for the servers it finds: syncing
globally with nothing configured would leave global commands registered that
later show up alongside the per-server ones.

Run it:

```
.\.venv\Scripts\python.exe bot.py
```

## 2. Inviting the bot

Use **OAuth2 → URL Generator** in the Developer Portal. Scopes: `bot` and
`applications.commands`. Permissions:

| Permission | Needed for |
|---|---|
| View Channels | everything |
| Send Messages | everything |
| Read Message History | wiping, transcripts |
| Manage Messages | wiping in `purge` mode |
| Manage Channels | wiping in `recreate` mode, ticket channels |
| Manage Roles | the per-ticket permission overwrites that make a ticket private; giving roles when an application is accepted |
| Embed Links, Attach Files | ticket embeds and transcripts |
| Create Private Threads, Manage Threads, Send Messages in Threads | tickets if `use_threads` is on |
| View Audit Log | the anti-nuke and the server log |
| Kick Members | kicking raiders, and kicking a bot that nukes |
| Moderate Members | timing out somebody the anti-nuke stops |
| Manage Server | pausing invites during a lockdown |
| Change Nickname | giving the bot its own name in a server |

Or skip the generator and use this, which is the same set as a link:

```
https://discord.com/oauth2/authorize?client_id=<your application id>&scope=bot+applications.commands&permissions=1460624551090
```

Already invited? You do not need to invite it again: give the bot's role the
missing permissions in Server Settings → Roles.

Three things that trip people up:

- The bot's **role must sit high enough** in Server Settings → Roles. It cannot
  manage a channel whose permissions outrank it.
- It cannot delete messages in a channel it cannot see. A dry run reports every
  channel it had to skip and why.
- **Manage Roles is easy to miss.** Without it the bot connects, syncs its
  commands and looks healthy, but opening a ticket fails with a permissions
  error, because it cannot write the overwrites that hide the channel from
  everyone else. On a server where the bot has Administrator this is masked.

## 3. The panel

Starts automatically with the bot, at <http://127.0.0.1:8787/>. On the PC the
bot runs on, the tray also opens it in a window of its own, already signed in:
the owner window, in section 8.

It binds to loopback and **refuses to start on any other address** unless you
set `PANEL_ALLOW_REMOTE=1`. Do not set that. If you need the panel from
somewhere else, tunnel to it instead of exposing it:

```
ssh -L 8787:127.0.0.1:8787 you@your-pc
```

Then open `http://127.0.0.1:8787/` on your own machine. Tailscale works too.
Either way the panel itself is never listening on a public interface.

### Reaching it from off this machine

The panel is still served on `127.0.0.1` and nothing about that changed. What
reaches it from elsewhere is **Tailscale Funnel**, a separate service that
proxies a public HTTPS address to the loopback port:

```
https://your-pc.your-tailnet.ts.net/   ->   http://127.0.0.1:8787
```

That shape is the point. The panel never binds anywhere but loopback, so the
guard in `start()` that refuses a non-loopback bind stays switched on and goes
on meaning something. No port was forwarded and nothing was opened on the
router -- Tailscale makes an outbound connection and traffic comes back down
it.

**Funnel is public.** Anyone on the internet who knows that address reaches
the panel's login page. Between them and your servers stand the panel password
and the lockout -- five attempts, then exponential backoff to an hour, keyed
globally so rotating addresses buys an attacker nothing. Make the password
long and unique, and treat the address as a secret even though it is not
really one: the name is in public Certificate Transparency logs the moment the
certificate is issued.

Because the proxy passes its own hostname through, the panel would reject
those requests as DNS rebinding unless that name is allowed. That is what
`panel.extra_hosts` is for:

```powershell
.venv\Scripts\python.exe manage.py set panel.extra_hosts '["your-pc.your-tailnet.ts.net"]'
```

The list is read fresh on every request, so adding a name does not need a
restart -- but the bot reads `config.json` into memory at startup, so a change
made with `manage.py` while it is running does need one. Use the tray's
**Restart**.

Day to day:

```powershell
& "C:\Program Files\Tailscale\tailscale.exe" funnel status
```

To take it off the internet again, which is the right move any time you are
not actively using it remotely:

```powershell
& "C:\Program Files\Tailscale\tailscale.exe" funnel --https=443 off
```

To put it back:

```powershell
& "C:\Program Files\Tailscale\tailscale.exe" funnel --bg 8787
```

**If you want it reachable only from your own devices** rather than the whole
internet, swap `funnel` for `serve` -- same proxy, same loopback bind, but
only machines signed into your tailnet can reach it. That is the safer setting
for a panel that can empty a Discord server, and it still works from anywhere
in the world:

```powershell
& "C:\Program Files\Tailscale\tailscale.exe" serve --bg 8787
```

### What was hardened for this

Exposing the panel changed what some old assumptions cost, so three things
moved before Funnel went on:

- **The password hash no longer runs on the event loop.** scrypt here is
  deliberately expensive, and it shared a loop with the Discord gateway, so a
  handful of simultaneous login attempts could stall heartbeats and drop the
  bot off Discord. It now runs in a thread, behind a lock so concurrent
  attempts queue rather than each allocating its own scrypt arena, and the
  lockout is re-checked inside that lock.
- **Oversized passwords are refused before they reach scrypt**, with the same
  401 and the same lockout accounting as any wrong guess, so they reveal
  nothing.
- **The panel refuses to be framed** (`frame-ancestors 'none'` and
  `X-Frame-Options: DENY`), which matters once a browser that is not yours can
  load it.

### Signing in with Discord

With `panel.require_discord` on, the panel wants two things: a Discord account
on its list, **and** the panel password. Neither alone opens anything. That
matters most when the panel is reachable from the internet, where otherwise
the password is the only thing between a stranger and an empty server.

How it goes:

1. The login page offers **Sign in with Discord**, and keeps the password box
   disabled until you have been.
2. Discord sends you back carrying a short-lived grant in the URL *fragment* --
   a fragment because it is never sent to a server and never reaches a log.
   The page reads it once and wipes it from the address bar.
3. The panel reads the account id, checks it against `panel.discord_user_ids`,
   and only then looks at the password.

An account not on the list is refused before the password is considered at
all, and the refusal is written to the audit log with the id that tried. On a
public panel that is the most useful line in the file.

Mistyping the password does **not** cost you the Discord step: the grant is
only spent once a login actually succeeds. The attempt limiter is what guards
the password, which is its job.

Only the `identify` scope is asked for. The access token Discord returns is
read once for the id and then dropped -- never stored, never logged, never
handed to the browser.

**Refreshing the page does not sign you out.** The session token is kept in
the tab's `sessionStorage`, and on load the panel tries it against the server
before showing you anything. A good token drops you straight back in; a dead
one is thrown away and you get the login page.

`sessionStorage`, specifically, and not the two obvious alternatives:

- A **cookie** would be sent on every request automatically, which is exactly
  what makes CSRF possible. The token goes in an `Authorization` header that
  nothing attaches for you, so a form on some other site cannot borrow it.
- **`localStorage`** would survive closing the tab, and the browser writes it
  to disk. For a thing that can empty a Discord server, closing the tab should
  end it.

So: refresh freely, move between tabs in the panel, let the laptop sleep.
Close the browser tab and you are signed out.

**Managing the list** is the **Access** tab. Two things it refuses, because
both lock everyone out of a panel you may not be sitting in front of: removing
yourself, and removing the last account.

**Removing somebody takes effect at once**, not at their next login. It drops
every session that account is holding and every half-finished sign-in it has
going, so a browser they left open loses the panel within about five seconds
-- its next poll comes back 401 and the page falls to the login screen. They
cannot get back in, either: the id is off the list before the password is ever
looked at. The response tells you how many sessions it ended, which is a
useful thing to see when you were not sure whether they were still on.

The reverse is not symmetrical, and that is deliberate. Adding somebody only
lets them start a login; it does not hand them one.

**Each account sees only what you tick for it.** The Access tab lists the
ten areas -- Overview, Wipe, Settings, Roles, Access, Tickets, Applications,
Staff, Security, Audit log -- and every account gets its own set. Add somebody with just
Overview and Tickets and that is all they can reach.

Tickets and Applications let an account *work the queue*. Rebuilding the
ticket types or the forms takes Settings as well, and choosing the roles a
form hands out takes Roles; section 5 says why.

Hiding a tab in a browser is decoration: anyone can open the developer tools
and unhide it, or skip the page and call the endpoint with `curl`. So the
areas are enforced **on the server**, on the way in, and the tab is hidden
only so the panel does not offer a door that will not open. A refused request
comes back 403 and is written to the audit log with the account and the path.

Three rules make this hard to lock yourself out with:

- **Owners always have every area.** `owner_ids` wins over any tick box, and
  the panel refuses to limit an owner rather than saving a choice it would
  then ignore. For the same reason the owner list itself is not something the
  Settings area can change: with Discord sign-in on, only an owner can edit
  **Owner user IDs**. Anybody else with Settings can still save the rest of
  that tab; a change to the list is refused and written to the audit log.
- **You cannot change your own access**, for the same reason you cannot remove
  yourself from the list.
- **An account added before this existed keeps everything**, because nobody
  ever chose to restrict it.

Changes apply **immediately**: areas are read fresh on every request, so
somebody signed in right now loses the tab within a poll. If they were
standing on it, the panel moves them to one they still have.

Two areas are worth thinking about before you tick them. **Wipe** can empty a
server. **Access** lets them hand out areas, including Wipe, to anybody --
including themselves. Overview is the one that is only cosmetic, because the
data behind it (which servers exist, whether the bot is up) is what every
other page needs to work at all.

**From the machine itself**, for when the web login is the thing refusing you:

```powershell
.venv\Scripts\python.exe manage.py discord-gate status
```

```powershell
.venv\Scripts\python.exe manage.py allow-user 000000000000000000
```

```powershell
.venv\Scripts\python.exe manage.py discord-gate off
```

That last one is the way back in. It needs no password and no browser, only
this machine -- which is the one thing you still have when the panel will not
let you in. For the same reason `discord-gate on` refuses to enable a gate
with nobody on the list.

**Setting it up again**, if it ever comes to that:

- Discord developer portal, your application, OAuth2 &rarr; **Redirects**.
  Register every address the panel is reached at, exactly:
  `https://<your-machine>.ts.net/auth/callback` and
  `http://127.0.0.1:8787/auth/callback`.
- OAuth2 &rarr; **Client Secret** &rarr; Reset, then paste it into `.env` as
  `DISCORD_CLIENT_SECRET=`. Same rule as the bot token: that file and nowhere
  else, never a chat window.
- `panel.oauth_redirect_uri` is deliberately left blank, so the panel uses
  whichever address you actually arrived on and sign-in works both locally and
  remotely. That is safe because `Host` has already been checked against the
  allowlist, so it can only ever be an address this panel already serves.

### Giving out roles

The **Roles** tab does the thing you would otherwise do by hand in Discord:
hand somebody a role, or take one back. Pick the server, search a name or
paste an id, and you get that member with their roles listed and every role
the bot is actually able to move.

What it checks before it touches anything:

- The bot needs **Manage Roles**. Without it, the tab says so rather than
  letting you click and fail.
- **Discord's hierarchy applies to bots too.** The bot can only grant roles
  positioned *below its own highest role*. A role it cannot reach is shown
  greyed out with the reason, and the fix is in plain English: drag the bot's
  role above that one in Server Settings &rarr; Roles. This is Discord's rule,
  not the panel's, and no amount of permission granting gets around it.
- `@everyone` and roles Discord manages itself (a bot's own role, a Twitch
  subscriber role, the Server Booster role) are not assignable by anyone,
  including you, so they are not offered.

**Roles carrying real power ask first.** If a role has Administrator, Manage
Server, Manage Roles, Manage Channels, Ban, Kick, Manage Webhooks or Mention
Everyone, you get a confirmation naming the permissions before it goes
through. That holds when you are granting it to *yourself*, which is the case
worth guarding: Administrator on your own account is also Administrator for
anybody who gets into your panel session.

Every change lands in the audit log -- who did it, to whom, which role, and
whether it was one of the risky ones. Discord's own audit log will show it as
the bot, so the panel's log is the only place the *person* behind it is
recorded.

#### Making a new role

**Make a new role** in the same tab builds one from scratch: a name, a colour,
whether it shows separately in the sidebar, whether anyone can `@mention` it,
and every permission Discord has, grouped the way its own settings screen
groups them. Permissions that hand over the server are coloured, and the same
confirmation as above names them before the role is created.

New roles land at the **bottom** of the server's list, below the bot's own
role, so you can hand one out the moment it exists. Position is what governs
assignment, not what the role can do -- an Administrator role created this way
is immediately assignable, while a role dragged above the bot's own stops
being assignable regardless of its permissions.

The one rule you cannot talk Discord out of: **a bot cannot hand out a
permission it does not hold itself.** Permissions yours is missing are struck
through and cannot be ticked, and the fix is to give the bot's own role those
permissions -- or Administrator, which covers the lot. Right now this bot has
Administrator in both servers, so nothing is struck through.

Ticking Administrator says so plainly, because it is not one permission among
many: it covers every other one and overrides per-channel settings too, so the
rest of the boxes make no difference beside it.

Every role created is written to the audit log with its permissions, which of
them were the dangerous ones, and who created it. Discord's own log will
record the bot as the author; the panel's log is the only place the person is
named.

It still does not **edit or delete** an existing role -- that stays in
Discord. Creating and assigning is what the panel does.

### Running in more than one server

One bot, one token, as many servers as you like. There is no second bot to set
up and no second process to run -- **do not** try to run two copies of this
with the same token, because Discord allows one gateway session per shard and
two would fight over which receives each interaction.

The **server switcher** sits in the panel's top bar and every tab is scoped by
it: the stats, the gates, the three wipe steps, the pickers, the ticket list
and the audit view all follow the selection.

Settings split in two, and each row in Settings is labelled with which it is:

| | |
|---|---|
| **this server** | Every channel id, every role id, and the three wipe gates (`enabled`, `armed`, `dry_run`). |
| **all servers** | The panel password, the wipe password, the confirm phrase, the wipe mode, archiving, the request and vote timers, the vote threshold, the ticket behaviour settings, `owner_ids`. |

**The gates are per-server, and that is the point.** A single global `armed`
flag would mean arming a scratch server also armed the real one, which would
make a test server more dangerous than no test server. Arming, disarming,
dry-running and executing all apply to the selected server alone.

Some consequences worth knowing:

- **A server the bot joins starts inert.** Its settings are created
  automatically with the wipe disabled and dry-run on, no roles and no
  channels. Being added to a server grants nothing until you configure it.
- **Commands sync to every configured server** at startup, and to a new one the
  moment the bot is added to it -- no restart needed.
- **A `/purge` approval follows the request, not the switcher.** Approving in
  the panel acts on the server the command was run in, whatever is selected on
  screen, and the name you type must match *that* server.
- **A step 2 confirmation code is minted for one server** and is not redeemable
  against another.
- **The top bar warns you if another server is left armed**, because that is
  easy to do and easy to forget.
- `wipe.mode` is shared, so both servers purge the same way.

To add a test server: invite the bot to it with the same invite link, and it
appears in the switcher. Configure it there. Nothing you do to it can reach
your main server.

### The bot's name and look in each server

The **Settings** tab starts with *The bot in this server*: the name, picture
and banner the bot goes by in the selected server. Each server keeps its own,
so the same bot can be one name and face in one server and another in the
next. Pick a server in the switcher to change that one.

- **Name**: 32 characters at most. *Use the default name* goes back to the
  account's own. Needs **Change Nickname** on the bot's role; the card says so
  when it is missing.
- **Picture** and **banner**: PNG, JPEG, GIF or WebP, 8 MB at most, sent to
  Discord as soon as one is picked. A GIF moves. About 600 by 240 suits the
  banner. *Use the default picture* and *Remove the banner* undo them.
- **Discord keeps all of it**, so nothing is written to `config.json`, and a
  restore from a backup leaves it as it is.
- The account's own name and picture, which every server without its own
  shows, are changed in the Developer Portal, under **Bot**.
- Discord limits how often a profile can change. If it says to wait, try
  again in a few minutes.
- Every change goes in the audit log, with who made it.

### Settings changed outside the panel

Settings changed **in the panel** take effect immediately -- same process.

Settings changed with **`manage.py`** while the bot is running are written to
`config.json`, but the running bot keeps its in-memory copy until it restarts.
The one exception is the panel password: the login endpoint re-reads the config
when it has no password in memory, so first-time setup does not need a restart.
For anything else, restart the bot after a `manage.py set`.

`manage.py set` only ever edits the **primary** server (the first one listed).
Hand it a per-server path and it says which server it wrote to; use the panel's
switcher for any other. `manage.py doctor` prints the gates for every server
separately, because a single combined line would be a dangerous simplification.

### Settings

The Settings section reads your server live and gives you real pickers rather
than boxes to paste ids into:

- Channel and category settings, such as the **Log channel**, the **Ticket
  category** and the **Review channel**, are dropdowns of the actual channels
  and categories, in server order.
- **Staff roles**, **Roles that may run `/purge`**, **Roles that vote on
  `/purge`** and **Channels to never wipe** are checkbox lists. Roles are
  listed highest first and tagged `admin` or `bot`.
- Each setting sits in the tab for the thing it changes: wipe settings at the
  foot of the Wipe tab, ticket settings in Tickets, application settings in
  Applications. The Settings tab keeps what belongs to the server as a whole.
- Channels the bot cannot see are labelled `bot cannot see`, so you can spot
  gaps before a wipe silently skips them.

The pickers always show the **selected** server's own channels and roles. If no
server has resolved yet, every picker falls back to a plain id box, so the panel
is usable before the bot is configured.

**Ids are stored as strings, on purpose.** A Discord snowflake is 19 digits,
which is past JavaScript's safe integer limit of 2**53. Held as a number, one
loses precision the moment `JSON.parse` touches it in a browser:
`1234567890123456789` comes back as `1234567890123456768`. The config layer
normalises every id field to a string on load and save, migrating any integer
written by hand or by an older version, and every read site coerces with
`int()`. `smoke_test.py` guards this. Do not "tidy" an id into a number.

Why it is built the way it is:

- **Bearer tokens, not cookies.** The browser keeps the session token in memory
  only. With no cookie there is no CSRF surface, so another tab cannot drive
  the panel behind your back.
- **The `Host` header is checked** on every request. Without that, a hostile web
  page could point a DNS name at `127.0.0.1` and reach the panel through your
  browser. That attack is called DNS rebinding and it is exactly why a
  "localhost only" service still needs real auth.
- **Passwords are scrypt hashes** in `config.json`, compared in constant time.
  The plaintext is never stored and never logged.
- **Destructive endpoints re-ask for the password** even inside a live session.
- **Failed logins lock out** with exponential backoff.

## 4. The wipe

Read this part properly. Deleted Discord messages do not come back.

### Two modes, and the trade-off

**`purge`** (default) deletes messages and leaves the channel object alone.
Channel IDs, webhooks and links to the channel all keep working.

The catch is Discord's API: bulk delete only accepts messages **under 14 days
old**. Everything older is deleted one request at a time, at roughly one per
second. A channel with 100,000 old messages is over a day of continuous work.
It is correct, it is just slow.

**`recreate`** clones each channel and deletes the original. Name, topic,
permission overwrites, slow mode and the NSFW flag all carry over, and you get
an empty channel in seconds no matter how much history there was.

The cost: **the channel ID changes.** Webhooks on the old channel die, and
anything holding that ID in its config stops working silently. Your PC already
runs two other bots — if either has channel IDs in its config, `recreate` will
break them. That is the main reason `purge` is the default.

### Where the settings are

Everything that governs a wipe lives at the **foot of the Wipe tab**, not in
Settings: the mode, the confirmation phrase, which roles may run `/purge`,
which channels are never touched, the vote thresholds. Settings keeps the
server's name, the log channel and the owners; tickets and applications each
have their settings in their own tab.

They are under the thing they govern so you are never changing a wipe's rules
on a different screen from the wipe itself. Each tab saves its own, which also
means somebody with Wipe but not Settings can change wipe rules without being
refused for touching fields they cannot even see.

### The safety gates

Three independent conditions must all hold before one message is deleted:

```
wipe.enabled == true      the feature exists at all
wipe.armed   == true      you armed it, and it clears itself after one run
wipe.dry_run == false     the forced-dry-run flag is off
```

On top of that, a real wipe from the panel needs all of:

- the **wipe password** (separate from the panel password)
- the **confirmation phrase** typed exactly
- the **server name** typed exactly
- a browser confirm dialog

And `wipe.armed` resets to `false` after every run, successful or not. Arming
is single-shot by design.

### Running one

1. Open the panel, log in.
2. **Dry run** first, on the Wipe tab. It deletes nothing, needs none of the
   gates above, and reports a per-channel count. Counting stops at 5,000 per
   channel and shows `5000+`, so a dry run on a big server finishes in minutes
   rather than hours. You can explore safely without turning on anything
   dangerous.
3. Check the skip list. Anything the bot cannot touch shows up there.
4. Turn on `wipe.enabled` in Settings, turn off `wipe.dry_run`, save. The
   prerequisite badges on the Wipe tab go green when you are ready.
5. Work down the three steps. They unlock in order, and the server enforces
   that order independently of the buttons:

   | Step | Asks for | Why that credential |
   |---|---|---|
   | 1. Arm | panel password | Arming deletes nothing, so it does not need the wipe password. |
   | 2. Confirmation code | nothing, but the wipe must be armed | Puts a two-minute clock on the armed state. |
   | 3. Run it | wipe password, confirm phrase, server name, the step 2 code | The only irreversible action, so it carries the real credential. |

The locks in the browser are a guide, not a guard. The server refuses a code
when nothing is armed and refuses a wipe without a live code, whatever the page
chooses to grey out.

**The step 2 code is not a second factor.** You mint it and retype it in the
same browser session, so it proves nothing a session cookie did not already
prove, and this file is not going to pretend otherwise. What it buys is a
deadline. Without it an armed wipe sits armed until someone remembers to
disarm it; with it, the sequence dies two minutes after you stop paying
attention, and you start again from step 2. The code is deliberately not
auto-filled into step 3. Typing it out is the last deliberate act before
something irreversible.

If a prerequisite is switched off after you arm, the sequence locks again but
**Disarm** stays available. You must always be able to stand down.

### What the server sees

Every run announces itself in the channel set as `log_channel_id`, at both
ends, whether it was started from the panel, from a slash command, or by
approving a `/purge`:

- **Dry run started** / **Dry run finished** - blue, and both say in as many
  words that nothing is being deleted. The slash command's own reply is
  ephemeral, so without this a dry run would leave no trace anyone else could
  see.
- **Channel wipe started** - red, before any message is removed.
- **Channel wipe finished** - green, with the summary line.
- **Wipe stopped** - amber, if it was cancelled or died partway.

The log channel is excluded from wiping automatically, so these survive the
run that produced them. With no `log_channel_id` set, nothing is announced and
nothing breaks.

### Long runs

Wipes run as a **background job**, not inside the web request. In `purge` mode
a full wipe can take hours, and doing that inside an HTTP request would time the
connection out — worse, a browser disconnect could cancel the handler and leave
the server half emptied.

So: the panel starts the job, then polls for progress. Practical consequences:

- **Closing the tab does not stop the wipe.** It keeps running in the bot
  process. Reopen the panel and it reattaches to the job in progress.
- Use **Stop the running job** to actually cancel. The run stops after the
  current channel and the cancellation is recorded in the audit log.
- Only one job runs at a time. A second request gets a 409 rather than two
  wipes racing each other over the same channels.
- `wipe.armed` is cleared when the job finishes, however it finished — success,
  refusal, crash or cancellation.

### Making the moderators vote on it first

Set **Roles that vote on /purge** (`wipe.vote_role_ids`) and `/purge` stops
going straight to the panel. Instead:

1. Everyone holding one of those roles is DMed the request with **Accept** and
   **Deny** buttons. Bots are skipped, and so is the requester.
2. More than the threshold accept, and the request reaches your panel as
   usual, where you still have to approve it properly.
3. Not enough accept, and it is refused. The log channel says **DENIED** and
   names who asked, with the tally. The requester gets a DM telling them.

Leave `wipe.vote_role_ids` empty and none of this happens: requests go
straight to the panel, exactly as before.

**A vote can only ever make a wipe harder.** It is a gate in front of your
approval, never a replacement for it. A vote that passes unanimously still
deletes nothing: it just puts the card on your screen. The wipe password, the
confirm phrase and the typed server name are all still required afterwards.

#### This needs a privileged intent

Listing everyone who holds a role requires the **Server Members** intent, so
there is a one-time setup step and the bot will not do it quietly behind your
back:

1. Go to the [Developer Portal](https://discord.com/developers/applications),
   open the app, then **Bot** -> **Privileged Gateway Intents**, and turn on
   **SERVER MEMBERS INTENT**.
2. Add `ENABLE_MEMBERS_INTENT=1` to your `.env`.
3. Restart the bot.

**Setting the `.env` line is safe at any time, in either order.** If the portal
switch is off, Discord refuses the intent, the bot logs a warning saying so
and then starts again without it. You get a working bot with voting switched
off, not a bot that will not boot. That matters when the machine is unattended:
a bot that refuses to start after a reboot because of a switch in a web portal
is a bot nobody can fix remotely.

It is an `.env` setting rather than a panel one because the panel runs inside
the bot. A value set there that stopped the bot starting could only be undone
from a panel that was no longer running.

This is the **member list only**. MESSAGE CONTENT stays off, so the bot still
cannot read what anyone types. The claim in the security summary holds.

Without the intent, `/purge` refuses with an explanation instead of running a
vote among whichever handful of members happen to be cached. Counting the
wrong electorate silently would be much worse than refusing.

#### How the counting works

The threshold is a percentage (`wipe.vote_threshold_percent`, default 50) and
it is **strictly more than**, so at the default four voters need three, not
two. The arithmetic is all integers, so there is nothing to argue about at the
boundary. `smoke_test.py` pins every case from one voter to ten.

- **The requester does not vote and is not counted.** They already said what
  they want by running the command. Counting them would let a lone moderator
  carry their own motion 1-0.
- **People whose DMs are shut are dropped from the denominator**, not left in
  it. Otherwise closed DMs could put quorum permanently out of reach. The
  tally reports how many were skipped, so you can see when a vote was decided
  by a small slice of the team.
- **Nobody reachable means the vote fails.** No answer is not consent.
- **The result lands as soon as it is arithmetically certain.** Two denies out
  of four ends it immediately; there is no point waiting out the clock on a
  vote that cannot pass.
- **Changing your mind is allowed** right up until it settles.
- `wipe.vote_minutes` (default 10) forces a decision at the deadline on
  whatever has come in by then.
- One vote at a time, like one request at a time. A second `/purge` while a
  vote is running is refused, which also stops anyone using the command to
  spam the moderators with DMs.
- A restart kills an open vote rather than preserving it. Fail-safe, same as a
  pending request.

### A note on the panel's status codes

`401` means your panel session is invalid, and the browser logs itself out when
it sees one. A wrong **wipe** password returns `403` instead: the session is
fine, that one credential was wrong. Keeping these apart means fat-fingering the
wipe password does not throw you out of the panel.

`wipe.archive_before_wipe` is on by default and dumps each channel to
`data/archives/<server id>/` as JSONL before deleting. Treat it as a text
record, not a backup — Discord's attachment URLs expire, so the archive keeps
the links but not the files.

`wipe.exclude_channel_ids` protects specific channels. The channel set as
`log_channel_id` is always excluded automatically, since wiping your own audit
trail during a wipe is self-defeating.

### Why there is no password command in Discord

There is no `/wipe password:...` command, and there will not be. A slash command
argument still travels through Discord's servers, and typed messages are worse:
visible in the channel, cached by other clients, and readable by any other bot
with message content access. Deleting the message afterwards does not undo any
of that.

If you want to fire a wipe from Discord anyway, turn on
`wipe.allow_discord_trigger`, generate a one-time code in the panel under
**One-time code for the Discord command**, and run
`/wipe execute code:12345678`. The code is 8 digits, expires in two minutes,
dies on first use, and three wrong codes lock the command for a while. The
password itself never leaves your machine.

There are **two kinds of code** and they are not interchangeable. The panel's
step 2 mints a `panel-wipe` code; this section mints a `wipe` code. Pasting
one into the other's box is refused, and refused without consuming it, so a
misdirected paste costs you nothing. `smoke_test.py` asserts both halves.

### Letting a moderator ask for a wipe

`/purge` lets a trusted moderator *request* a wipe without holding any
credential. The shape of it:

1. A moderator runs `/purge` in the server, with an optional reason.
2. The bot opens a single pending request and replies privately. Nothing is
   deleted. A note also goes to your log channel, so a request is never
   visible only to the person who made it.
3. A red **Purge request** card appears at the top of the panel, naming the
   moderator, their reason, and how long the request has left.
4. You approve it with the wipe password, the confirm phrase and the server
   name typed out, or you hit **Deny**. Either way the outcome is written to
   the audit log and announced in the log channel.
5. Approving is what arms the wipe and starts it. There is no separate arm
   step to remember, and `wipe.armed` clears itself when the run ends.

Two settings control it, both in the panel:

- **Roles that may run `/purge`** (`wipe.request_role_ids`) — a checkbox list
  of your actual roles. Empty means nobody but an owner can run the command.
- **Purge request expires after** (`wipe.request_ttl_minutes`), 15 by default.
  An ignored request dies on its own, so an old one cannot be approved by
  accident days later. Editing this takes effect on the next `/purge`, with
  no restart.

**Why `/purge` does not ask for the password, even though that is the obvious
design.** The original idea was for `/purge` to prompt for the master password
and only then notify the panel. Doing that would hand your panel password to
Discord — through their servers, into a modal payload — and it would buy
nothing, because you still have to authorise the wipe in the panel afterwards.
The password would be a second lock on a door you are already standing behind.
So the command proves one thing instead: that the caller holds a role you
picked. Moderators never hold a credential, and every piece of real authority
stays on `127.0.0.1`.

Other properties worth knowing:

- **One request at a time.** A second `/purge` while one is pending is refused
  and told who is already waiting. Two approvals racing over the same channels
  is never something you want.
- **Requests live in memory only.** Restarting the bot drops a pending request
  rather than preserving it. That is the fail-safe direction: a restart should
  never leave a stale approval sitting around waiting to empty a server.
- **A wrong wipe password on the approve form is byte-identical** whether or
  not a request is waiting, so a wrong guess reveals nothing about the state of
  your server. `smoke_test.py` asserts this.
- A request made in one server cannot be approved against another.

### Commands

| Command | Who | What |
|---|---|---|
| `/wipe status` | owner | show the gates |
| `/wipe dryrun` | owner | count what would go, delete nothing |
| `/wipe execute code:...` | owner | real wipe, needs a panel-issued code |
| `/purge [reason]` | requester roles, owner | ask for a wipe; the voting roles and then you decide |

"Owner" means a user ID in `owner_ids`, or the server owner if that list is
empty. Deliberately not "anyone with Administrator" — admin lists grow, and
accounts get compromised.

## 5. Tickets and applications

Both are run from their own tab in the panel. Each tab has the same four
parts, top to bottom: the queue, a button to post the panel message, a builder
for the types or forms, and the settings.

Working the queue (reading, closing, accepting, denying, posting the panel)
needs only that tab's area. **Changing how it is set up needs Settings as
well**, so somebody you trust to answer tickets cannot quietly change who can
see them. An account without Settings simply does not see the builder or the
settings card.

### Tickets

**The queue.** Every ticket, newest first, with who opened it, who is handling
it and how long ago. Filter by open or closed, or type in the search box.
Select a ticket to see what the person wrote when they opened it, read its
transcript, or close it with a reason. The Tickets tab shows a count of open
tickets; so does a tile on the Overview.

**Ticket types.** Leave the list empty and the panel message has one "Open a
ticket" button, as before. Add types and each becomes its own button, with its
own:

- name, emoji, button colour and one-line description
- **questions** -- up to five, asked in a pop-up when the button is pressed.
  Each is one line or a paragraph, required or optional, with its own length
  limit and grey hint text. The answers are posted at the top of the ticket
  and kept with it.
- **staff roles** -- who can see and answer that type. None ticked means the
  server's staff roles. Ticking some *replaces* them for that type, which is
  how a "Report a moderator" type stays away from the moderators. A type with
  its own staff also ignores the server-wide **roles to ping**: it pings its
  own staff, or its own roles to ping if you tick any.
- roles to ping, category, channel name, embed colour and opening message

Up to five types show as buttons; more than five become a drop-down menu.
Twenty-five is the most Discord can show. A type can be switched off without
deleting it. Renaming a type keeps its id, so buttons already posted in
Discord keep working. After changing types, **post the panel again**: a
message already in Discord keeps the buttons it was posted with.

**Settings.** Grouped the way you would think about them:

| Group | What is in it |
|---|---|
| Channels and people | ticket category, button channel, transcript channel, closed-tickets category, staff roles, roles to ping, roles that cannot open tickets |
| Panel message | title, text, footer, embed colour, the system's name, the single button's text and emoji |
| Opening a ticket | on/off, private threads or channels, whether to ask what it is about, the question asked, ping staff, show a Claim button, channel name, tickets per person, opening message |
| Closing a ticket | whether the opener may close, "are you sure", require a reason, save a transcript, DM the opener, include the transcript in the DM, delete or archive, the delay, auto-close after quiet hours |

A few of those are worth a sentence:

- **Channel name** takes `{number}`, `{user}` and `{type}`. `{number:04d}`
  gives `0007`. **Opening message** takes `{user}`, `{server}`, `{number}` and
  `{type}`. An unknown `{placeholder}` is left as typed rather than breaking
  the ticket.
- **Archive instead of delete** locks the ticket and moves it to the closed
  category, with Reopen and Delete buttons for staff. Set a closed-tickets
  category for it to move to. An archived ticket keeps its name: Discord only
  allows two renames per channel every ten minutes, so the bot does not spend
  them.
- **Auto-close** closes a ticket nobody has written in for that many hours.
  It is checked every ten minutes. `0` turns it off.
- **Claim** marks a ticket as being handled by one member of staff and shows
  their name in the panel. Pressing it again hands the ticket back.
- `tickets.display_name` is what the system is called in embeds. Keep it under
  about 37 characters: Discord caps pop-up titles at 45, and a longer name
  falls back to a plain `Open a ticket` rather than being cut off mid-word.

| Command | What |
|---|---|
| `/ticket panel` | post the panel message in this channel (staff) |
| `/ticket open` | open a ticket without going to the panel message |
| `/ticket close [reason]` | close the ticket in this channel |
| `/ticket claim` | take this ticket, or hand it back (staff) |
| `/ticket add @user` | pull someone into this ticket (staff) |
| `/ticket remove @user` | take someone out of it again (staff) |

**Transcripts** are written to `data/transcripts/<server id>/` and posted to
the transcript channel (or the log channel if none is set) when a ticket
closes. One limit to know about: the bot runs with the **Message Content
intent off**, which is the safer setting, and Discord then hides the text of
other people's messages from it. A transcript therefore records who spoke and
when, the bot's own messages, attachments and embeds, and prints
`[text not visible to the bot]` for the rest. The answers people gave when
opening the ticket are always kept in full. To get whole transcripts you would
turn on Message Content Intent in the Developer Portal and in `bot.py`; that
is a privacy decision for you to make, so it is not done for you.

Role pings only make a sound if the role is set to "Allow anyone to @mention
this role", or the bot has Mention Everyone.

**If tickets open as private threads, that matters more.** A thread has no
permissions of its own: mentioning a role is what brings its members in, so
the bot always mentions the staff roles in a threaded ticket, even with
pinging switched off. A role the bot is not allowed to mention brings nobody
in, and staff then never see the ticket. Either make the staff roles
mentionable or give the bot Mention Everyone (it is not in the invite link
above). Staff who have Manage Threads can see every private thread anyway.
Threaded tickets also need a **button channel** set, because that is the
channel the threads are made under.

The bot tidies its own records every ten minutes. A ticket whose channel was
deleted while the bot was switched off is marked closed on the next pass, so
it stops counting against the person who opened it.

### Applications

People apply for something -- staff, a builder role, a whitelist -- by pressing
a button or running `/apply`. Their answers arrive in a private **review
channel** as a card with **Accept** and **Deny** buttons. Nothing can be sent
until a review channel is picked, so that is the first thing to set.

**Forms.** Each form has a name, emoji, colour and description like a ticket
type, and:

- **questions** -- up to fifteen. Discord allows five boxes in one pop-up, so
  a longer form is asked five at a time, with a Continue button in between.
  Nothing is sent until the last page is filled in.
- **roles given when accepted**, and roles taken away. The bot's own role has
  to sit above them in Server Settings -> Roles, and it needs Manage Roles.
- **who may apply** -- roles they must have one of, and roles that rule them
  out.
- its own review channel, if different forms should go to different people
- a **wait before re-applying** after a denial, in hours
- the DM sent on acceptance and on denial. `{user}`, `{server}`, `{form}` and
  `{reason}` are filled in.
- an open/closed switch, so a form can stop taking applications without being
  deleted

**Choosing the roles a form gives out, or takes away, needs the Roles area
too.** A form changes roles when it is accepted, so picking them is handing
out roles at one remove. Without this, an account limited to Applications
could add a powerful role to a form, apply, and accept itself. Such an account
can still edit a form's questions; it just cannot add to either list of roles.
For the same reason an account without the Roles area cannot accept or deny
**its own** application from the panel, just as the Accept button in Discord
refuses the applicant unless they have Manage Server. The builder tags roles
that carry Administrator, and whenever an accepted application hands out a
role with dangerous permissions (Administrator, Manage Server, Manage Roles
and the like) the audit log names them.

**Deciding.** In Discord, the reviewers press Accept or Deny on the card;
Deny asks for a reason. In the panel, select an application to read it and
press Accept or Deny there -- each has to be pressed twice, so a slip of the
mouse decides nothing. Either way the card in Discord is updated, the roles
are changed, and the applicant gets a DM. If something did not go to plan --
the bot could not give a role, the applicant has DMs closed -- you are told
straight away rather than finding out from the log. Two people deciding the
same application at once get one decision, not two.

If somebody deletes the card in the review channel, the application is not
lost: it stays in the panel's queue as waiting, and can be accepted or denied
from there.

Who counts as a reviewer: anyone with Manage Server, plus the roles ticked
under **Roles that can accept and deny**.

**Settings.**

| Group | What is in it |
|---|---|
| Channels and people | review channel, reviewer roles |
| Panel message | title, text, embed colour, the system's name |
| Rules | on/off, DM the applicant, ping reviewers, require a reason to deny, open a discussion thread under each application, how many undecided applications one person may have, minimum Discord account age, minimum time in the server |

The discussion thread needs the bot to have **Create Public Threads** in the
review channel. That permission is not in the invite link above, because the
option is off by default.

| Command | What |
|---|---|
| `/apply` | choose a form and fill it in |
| `/application panel` | post the panel message with the Apply buttons (reviewers) |
| `/application status` | see how your own applications are doing |

**After updating the bot, restart it** so the new commands (`/apply`,
`/application`, `/staff`, `/ticket open`, `/ticket claim`, `/ticket remove`)
are sent to Discord. `update.cmd` does that restart for you.

## 6. Staff

The **Staff** tab shows who is doing the work and keeps a record for each
member of staff. Nothing in the roster is typed in by hand: it is counted from
the tickets and applications the bot already keeps, so it cannot drift from
the Tickets and Applications tabs.

**The roster.** One row per person: tickets handled (claimed or closed),
applications decided, when they last did either, and their strikes. Count over
the last 7, 30 or 90 days, or all time. Two flags are worked out for you:
**quiet**, when somebody has handled nothing for 14 days, and **at the
limit**, when their strikes reach 3. Both numbers are settings.

Who is on it: everyone holding one of the **staff roles**, plus anyone who
handled something in the period or has a line on their record. With no staff
roles ticked, the ticket staff and the application reviewers are used.

**Listing everyone who holds a staff role needs the Server Members intent** --
the same one-time step as the moderator vote in section 4: turn on **SERVER
MEMBERS INTENT** in the Developer Portal, add `ENABLE_MEMBERS_INTENT=1` to
`.env`, and restart the bot. Without it the roster still works, but it can
only list people who have handled something or have a record, and the tab says
so. Somebody who holds a staff role and has never done anything is exactly who
a roster is for, so this is worth turning on.

**Records.** Select anybody on the roster to open their record, or paste a
Discord user id under **Open anyone's record** for somebody who is not listed.
A record holds four kinds of line:

| Line | What it is |
| --- | --- |
| **Strike** | Needs a reason. Counts towards the limit until it is lifted or expires |
| **Promotion** | Can give a role at the same time |
| **Demotion** | Can take a role away at the same time |
| **Note** | Private. Never sent to the person, and left out when they read their own record |

**Nothing on a record is ever deleted.** Lifting a strike, or removing any
other line, crosses it out and keeps who did it and why. Removing a promotion
or demotion leaves the role itself as it is. And if a role cannot be changed --
the bot's own role sits below it, or it lacks Manage Roles -- nothing is
written down either, so a record never claims a promotion that did not happen.

Strikes, promotions and demotions are sent to the person by DM and announced
in the **staff log channel** if one is set. Reaching the strike limit flags
the person on the roster and in the weekly report. The bot takes no action of
its own at the limit: what happens next is your decision.

**Changing a role from the panel needs the Roles area as well as Staff**, for
the same reason application forms do. Leave the role out to only write the
promotion down. The settings card at the bottom of the tab needs the Settings
area, like the other tabs.

**The weekly report.** Posted in the **report channel** on the day and hour
you choose -- Sunday at 18:00 unless changed, by the clock of the PC the bot
runs on. It covers the last seven days: tickets opened and closed,
applications received and decided, who was most active, who handled nothing,
and the strikes given. **No report is posted until a report channel is
chosen.** The first one arrives at the next Sunday (or whichever day is set),
not the moment the channel is picked; **Send a report now** on the Staff tab
posts one straight away. A bot that was switched off when the report fell due
posts it when it is next started, unless more than a week has gone by.

**Settings.**

| Group | What is in it |
|---|---|
| Who is staff | staff roles, roles that can give strikes and promotions, staff log channel |
| Rules | on/off, DM a member their strike or promotion, strikes before someone is flagged, days until a strike stops counting, days with nothing handled before someone is marked quiet |
| Weekly report | report channel, on/off, day, hour |

**Commands.** Every answer is private to whoever ran the command.

| Command | Who | What |
|---|---|---|
| `/staff stats` | staff | what you have handled. Managers can look up anybody |
| `/staff history` | staff | your own record, without the notes. Managers can read anybody's, notes included |
| `/staff roster` | managers | everyone on the roster and what they handled |
| `/staff strike` | managers | give a strike, with a reason |
| `/staff promote` | managers | write a promotion down, and optionally give a role |
| `/staff demote` | managers | write a demotion down, and optionally take a role away |
| `/staff note` | managers | add a private note |
| `/staff lift` | managers | lift a strike or remove a line, by the number `/staff history` shows |

**Staff** are the people on the roster. **Managers** are anyone with Manage
Server, plus the roles ticked under **Roles that can give strikes and
promotions**.

The commands follow the rule Discord applies to kicking and banning: **only
downwards.** A manager cannot give a strike, promotion or demotion to
themselves, to the server owner, or to anyone whose highest role is not below
their own. Giving or taking a role through the bot takes what doing it by hand
takes -- Manage Roles, and the role has to sit below the manager's own highest
one -- so a manager role is not a way round Discord's own limits. Nobody
without Manage Server can remove a line from their own record.

### What is kept about staff, and erasing it

About each member of staff the bot keeps: their Discord id and the name they
were recorded under; which tickets they claimed or closed and which
applications they decided, and when; their record -- strikes, promotions,
demotions and notes, with who wrote each line and why; and the lines of the
audit log that mention them. It does not keep what anybody writes in messages.

When somebody asks for theirs to be deleted, use **Staff data** on the owner
window's Owner tab (section 8). Find them in the list -- or type their Discord
user id, for somebody who is not listed -- press **Erase...**, and type
`ERASE`. There is no undoing it.

| | What happens to it |
|---|---|
| Their own record | Deleted, every line |
| Lines they wrote or lifted on other people's records | Kept, with *(erased)* where their name was |
| Tickets they claimed or closed, applications they decided | Kept, no longer saying who handled them |
| The audit log | Left alone unless you tick the box. Ticked, every line about them stays, with `erased` where their id and name were; a line about their own record also loses what was written about them |
| Tickets they opened and applications they sent in themselves | Not touched. Those are a member's, not a staff member's |
| Ticket transcripts, and anything already posted in Discord | Not touched |

It is done for the server picked at the top, and it can be run again -- to add
the audit log later, say. Three things it does not do:

- **Backups made earlier still hold all of it.** Nightly ones are gone after
  14 days. The others are kept by count, not by age, so delete the older
  folders under `data\backups\` by hand if it has to be gone sooner -- and do
  not restore from one, or it is back.
- **It does not take them off the Access list or out of their role.** Somebody
  still on the staff starts a new record with the next thing they do. Until
  then the roster shows them as having handled nothing.
- **It does not hide that it happened.** The audit log gets a
  `console.staff_data_erased` line saying how much was removed, and not whose.

## 7. Security

Four things that watch the server instead of waiting to be asked, all on the
panel's **Security** tab:

- an **anti-raid**, which locks the server down when too many people join at
  once
- an **anti-nuke**, which takes the power off somebody -- a member of staff
  gone rogue, a hacked admin, a bot gone wrong -- tearing the server down
  faster than any person would, and times them out
- a **server log**: what happened in the server, and who did it, posted to one
  channel
- a **message when the bot goes down**, and another when it is back

The owner window also keeps a daily copy of the server's roles and channels,
and can put back what has gone missing. That is *Server layout snapshots* in
section 8.

### Before you switch anything on

1. **Choose an alert channel** under *Alerts* on the Security tab. Lockdowns,
   the anti-nuke and the down messages all go there. With none chosen they go
   to the log channel on the Settings tab, and with neither, nowhere. Pick one
   that staff can see and nobody else can.
2. **Choose the roles to ping**, under *Alerts* too. With none ticked, an alert
   pings the server owner.
3. **Read *Can it do its job?*** on the same tab. It goes through what the bot
   needs and says how to fix each thing it lacks. **Send a test alert** proves
   the channel works.

What the bot needs:

| What | Needed for |
|---|---|
| View Audit Log | the anti-nuke and the server log, which read the server's audit log |
| Manage Roles | taking roles off a nuker; locking @everyone down |
| Manage Server | pausing invites during a lockdown |
| Kick Members | kicking raiders, and kicking a bot that nukes |
| Moderate Members | timing out somebody the anti-nuke stops |
| Manage Channels | rebuilding channels from a layout snapshot |
| **Its role above every role with real power** | Discord lets a bot take away only roles that sit below its own. Drag the bot's role above your admin and moderator roles in Server Settings -> Roles |
| The Server Members intent | the anti-raid, and joins and leaves in the server log. Below |

#### Turning on the Server Members intent

The same one-time step as the moderator vote in section 4:

1. In the [Developer Portal](https://discord.com/developers/applications), open
   the app, then **Bot** -> **Privileged Gateway Intents**, turn on **SERVER
   MEMBERS INTENT**, and save.
2. On the server PC, open `.env` in Notepad and add the line
   `ENABLE_MEMBERS_INTENT=1`. Do this one yourself: `.env` holds the bot token.
3. Restart the bot from the tray.

It is the member list only. Message Content stays off.

### Anti-raid

**Off until you switch it on**, per server, under *Anti-raid*.

When 10 people join within 60 seconds (both are settings), the server is
**locked down**:

- @everyone loses Send Messages, Send Messages in Threads, Create Threads and
  Add Reactions. Reading is left alone, so members still see what staff post.
  Only what @everyone actually had is taken, and only that is handed back.
- Invites are paused, so the raid stops growing. Discord allows a pause of 24
  hours at most.
- An alert lists who joined in the wave, with **End the lockdown** and
  **Kick the new accounts** buttons.

It lifts itself after 60 minutes (0 means it lasts until somebody ends it).
End it early from the alert, the Security tab, or `/lockdown end`.
`/lockdown start` locks the server down by hand and `/lockdown status` says
where it stands; out of the box only members with Manage Server see them.

**Kick** leaves alone bots, staff, anybody on the trusted list, and anybody
whose role is at or above the bot's.

What a lockdown cannot do: a channel whose own permissions give @everyone Send
Messages stays open, because a channel's own setting beats the role's. Staff
keep talking because their own roles still allow it.

### Anti-nuke

**Off until you switch it on**, per server, under *Anti-nuke*.

A nuke is somebody tearing the server down: a member of staff gone rogue, an
admin account that has been taken over, or a bot gone wrong. The bot reads
the server's audit log as Discord writes it, and when one person, within 60
seconds:

| does this | this many times |
|---|---|
| deletes channels | 3 |
| deletes roles | 3 |
| bans or kicks members (a prune counts every member it removed) | 5 |
| creates channels | 8 |
| times out members | 5 |
| takes roles off somebody else -- stripping the other staff | 8 |
| creates webhooks, which can ping @everyone as often as they like | 3 |
| renames channels or roles | 6 |
| deletes emojis or stickers | 5 |

it **stops them**:

- it takes **every role off them that sits below the bot's own**, and their
  power goes with the roles
- it **times them out** for a day (*Also time them out for*; 0 only takes the
  roles), so they cannot talk, react or join voice either
- a **bot** doing it is kicked instead
- a staff member gets a private **note on their staff record** saying what
  they did

The alert says what they did, which roles were taken, how long the timeout
lasts, and anything it could not do. A limit of 0 turns that check off.
Giving roles never counts, nor does lifting a timeout, nor moving channels
about: only the things in the table.

#### Some things take only one go

With *Undo Administrator handed out by anyone not trusted* on, as it is to
start with, the bot does not wait for a run of these. Somebody not in charge
(below) who

- gives a role **Administrator**,
- gives **@everyone** Administrator, Manage Server, Manage Roles, Manage
  Channels, Manage Webhooks, Ban Members, Kick Members, Timeout Members or
  Mention @everyone, or
- gives somebody a role that has Administrator

has it **put back at once** -- the power taken back off the role, or the role
back off the person -- and is stopped there and then. Giving an ordinary role
Ban Members is how moderator roles are made, so that is left alone. A bot's
own role, made by Discord when it is invited, is left to the next switch.

*Kick bots added by anyone not trusted* is **off** to start with, so staff can
add a music bot. Switched on, a bot added by anybody not in charge is kicked as
it arrives. Either way, a bot that starts nuking is kicked by the limits.

#### Who is in charge

The **server owner**, the **bot's owners** (`owner_ids`) and the **trusted
list** (*Never act on these user IDs*). They are never acted on, only
reported, and only they may:

- let somebody the anti-nuke stopped go -- with **It was a mistake: give their
  roles back** on the alert, or by giving the roles back by hand. Having Manage
  Server is not enough: the person who went rogue may have friends who hold it.
  On the panel, **Give roles back** on the Security tab does the same.
- hand out Administrator, as above
- **quarantine** somebody by hand: `/quarantine member reason` takes their
  roles and times them out exactly as the anti-nuke would, with the same alert
  and the same button. For when somebody is up to something that has not
  crossed a limit yet. It is shown to Manage Server in Discord's menu, but
  refuses anybody not in charge.

Put your other moderation bots on the trusted list: a bot that bans five
spammers in a minute is doing its job.

#### They stay stopped

Until somebody in charge lets them go, or for a week, **anything done to undo
it by anybody else is undone**: roles given back to them are taken off again,
and a timeout lifted is put back to when it was going to end. The alert channel
is told who tried. Letting them go from the button gives back every role it
took and lifts the timeout.

#### The strict hours

*Halve every limit during these hours*, under *Strict hours*, is for the
hours nobody in charge is awake to notice. From 0 until 8, by the clock of the
PC the bot runs on, every limit above is halved, rounding up: two deleted
channels instead of three. From 22 until 7 runs through midnight; the same
hour for both means all day. The alert says when the strict hours were on.

#### Hearing about it

Every time the anti-nuke acts, the alert channel is told and the alert roles
pinged as usual, and **the server owner and the bot's owners are DMed** a copy
(*DM the server owner and the bot's owners when it acts*). So you hear even if
the alert channel itself was the first thing deleted. Somebody with DMs from
the server closed is skipped.

#### What it cannot do

- **Undo what was done before it acted.** Deleted channels stay deleted; that
  is what the layout snapshots are for.
- **Take a role that sits at or above the bot's own**, or time out somebody
  with Administrator. Drag the bot's role above every staff role; *Can it do
  its job?* names any role in the way.
- **Act on the server owner.** Discord gives nobody power over them.

### The server log

Choose a channel under *Server log* on the Security tab -- nothing is logged
until you do -- and tick what goes in it:

| Kind | What | Out of the box |
|---|---|---|
| Joins and leaves | with a warning for an account under 7 days old | on |
| Bans, kicks and timeouts | unbans and prunes too, with who did it and why | on |
| Roles given and taken | to whom, and by whom | on |
| Nickname changes | old and new, and by whom | on |
| Channels, roles, permissions, webhooks and bots added | made, changed or deleted, and server settings | on |
| Messages deleted by somebody else | and bulk deletes | on |
| Voice joins, leaves and moves | | off |

What it **cannot** show:

- **What a deleted message said.** That needs the Message Content intent, which
  this bot does not ask for. A deletion says whose message it was, where, and
  who deleted it.
- **Somebody deleting their own message.** Discord does not put that in the
  audit log.
- Joins and leaves, without the Server Members intent.

What the bot does itself -- ticket channels, roles from an accepted
application, the anti-nuke, lockdowns -- is left out. Those are announced
where they happen.

### When the bot goes down

The bot cannot say it is down, so the **tray** says it. The bot writes a small
heartbeat file every 20 seconds. The tray watches it, and when the bot has been
quiet for 3 minutes (*Minutes down before saying so*) it posts in the alert
channel, as the bot, with the likeliest reason:

- it stopped by itself, and `data\bot.log` says why
- it is running but cannot reach Discord -- usually the PC's internet
- it was stopped from the tray or the owner window

and once more when it is back. A restart or an update takes less than 3
minutes, so neither is mentioned. *Say so when the bot is down* turns all of
it off.

The "down" message pings the roles ticked under *Roles to ping when the bot is
down*, set for each server. With none ticked it pings the same roles as any
other alert (*Roles to ping on an alert*), or the server owner when those are
empty too. The "back" message pings nobody.

**While the PC itself is off, nothing can be said**: there is nothing left
running to say it. When the PC is back and the bot is up again, it posts how
long it was offline. Knowing the moment the PC dies takes something running
somewhere else, such as an uptime monitor pointed at the panel's Funnel
address.

Quitting the tray posts straight away, since nobody will be watching after
that. All of this needs the tray: `run-bot.cmd` on its own sends no down
messages.

## 8. Running it always-on on Windows

Start the tray once by hand with `.\run-tray.cmd`, click its icon, and tick
**Start at logon**. That creates a scheduled task named **Goobers Internal
Operations Bot**, which runs 30 seconds after you log in and restarts up to 3
times, a minute apart, if it crashes. From then on the bot comes up on its own.

The same switch works from a terminal:

```powershell
.venv\Scripts\python.exe tray.py --autostart on
```

`--autostart status` says where it stands and `--autostart off` disables it.
None of this needs an administrator prompt: the task belongs to your account
and fires only when you sign in.

The task remembers which folder it was made for. Move the folder, or copy it
to another PC, and **Start at logon** shows unticked there -- nothing carries
over. Tick it again and the task is pointed at the copy you ticked it from.

What the task starts is not the bot directly but **`tray.py`**, the icon in
the notification area. The tray then starts the bot as a child process and
owns it from there. That indirection is what makes the icon honest: its
colour reflects a process that is actually running, rather than what a task
was last asked to do.

It is launched with `pythonw.exe`, which has no console, so nothing flashes a
black window onto the desktop at logon. The bot's own output still goes to
`data\bot.log`, and the tray's to `data\tray.log`.

### The tray icon

Click the **^** arrow at the right of the taskbar; the icon is in the panel
that opens -- a rounded square with a **G** in it.

- **Green** -- the bot is running.
- **Grey** -- it is stopped.
- **Amber** -- a start, stop or restart is in progress.

To keep it out where you can see it, drag it from that panel down onto the
taskbar itself. Windows remembers where you put it.

Click it for the menu:

| Item | What it does |
| --- | --- |
| *Bot: running / stopped* | Status line, not clickable |
| **Start** | Starts the bot. Greyed out when it is already up |
| **Stop** | Stops it |
| **Restart** | Stop, then start |
| **Open owner window** | Opens the panel in a window of its own, signed in as the owner. Below |
| **Open it when the bot starts** | Ticked while the tray opens that window by itself each time the bot comes up |
| **Open control panel** | Opens the panel in your browser |
| **Open log file** | Opens `data\bot.log` |
| **Start at logon** | Ticked while Windows is set to launch this copy when you sign in. Ticking it creates the scheduled task if there is none; unticking disables it |
| **Install update...** | Opens `update.cmd`, which installs the newest update zip it finds. Section 9 |
| **Quit (stops the bot)** | Closes the tray *and* the bot |

**Quit stops the bot as well.** The tray owns the process, so a bot left
running without it would have nothing managing it. Use **Stop** when you want
the bot down but the icon still there, and untick **Start at logon** when you
want it to stay down across reboots.

While it runs, the tray also keeps an eye on the bot, and says so in Discord
when the bot goes down. Section 7.

Stop also works on a bot the tray did not start -- one left behind by a tray
that was killed rather than quit, for instance. The tray finds it by the panel
socket it holds, so the menu is never left looking at a bot it cannot touch.

A **restart can take a minute or two to serve the panel again** if you do
several in a row. Discord rate-limits command syncing, and the bot syncs
before it binds the panel port; the icon goes green as soon as the process is
up, but the panel follows a little later.

`run-bot.cmd` is still there for running the bot with no tray at all -- from a
terminal, or from a task on a machine where nobody logs in.

**Why duplicates matter so much here:** Discord allows one gateway session per
shard. Two processes sharing this token would fight over which receives each
interaction, and the bot would misbehave in ways that are miserable to
diagnose. Both guards exist for that one reason.

Day to day the menu covers it and you should not need PowerShell. If you want
it anyway:

```powershell
Get-ScheduledTaskInfo -TaskName 'Goobers Internal Operations Bot'
```

```powershell
Start-ScheduledTask -TaskName 'Goobers Internal Operations Bot'
```

```powershell
Get-Content "$HOME\Documents\goobers-internal-operations\data\bot.log" -Tail 40 -Wait
```

`Stop-ScheduledTask` is deliberately not in that list. It stops the *tray*,
and the bot the tray started carries on running and keeps the panel port --
which is the orphan case above. Use the tray's **Quit**, which stops both. If
you do end up with an orphan, start the tray again and click **Stop**.

### The owner window

When the bot starts, the tray opens the control panel in a window of its own:
its own taskbar button, no address bar, no tabs. It is the same panel, already
signed in as the owner, with one more tab -- **Owner** -- that the web panel
does not have and cannot be given.

The window is Microsoft Edge (or Chrome, where Edge is missing) in app mode,
with a profile of its own under `data\window-profile`. Nothing is installed,
and the browser you use for everything else is not touched.

Close it like any window; the bot carries on. **Open owner window** in the
tray menu brings it back, and so does double-clicking `open-window.cmd`.
Untick **Open it when the bot starts** to stop it appearing on its own.

What is on the Owner tab:

| Tool | What it does |
| --- | --- |
| **Restart / Stop the bot** | The same as the tray's Restart and Stop. The window waits, and signs itself back in when the bot is up |
| **Install update...** | Opens the updater, as the tray item does |
| **Backups** | Lists every backup, makes one on the spot, and restores from one. Section 9 |
| **Speak as the bot** | Posts a message in a channel of the server picked at the top. It pings nobody unless you tick the box |
| **Servers the bot is in** | Takes the bot out of a server, once you have typed that server's name |
| **Staff data** | Shows what is held about each member of staff, and erases one person's when they ask for it. Section 6 |
| **Server layout** | A daily copy of the server's roles and channels, and rebuilding what has gone missing. Below |
| **Stats** (a tab of its own) | Uptime, latency, activity, the PC's load, what is stored, errors. Below |
| **Only in this window** | Tick a tab -- Wipe, say -- and it stops working in the web panel for everyone, owners included. It then works here and nowhere else |
| **Web sign-ins** | Shows who is signed in to the web panel, and signs them all out |

Everything done from it is written to the audit log as `console.*`.

**How the panel knows it is this window.** Not by a password:

- The tray writes a one-time ticket into `data\` and hands it to the window it
  opens. The ticket works once, for ninety seconds. Only something able to
  write to the bot's own folder can make one, and anything able to do that can
  already read the bot token.
- The window trades the ticket for a key, kept in its own profile, which is
  how it signs itself back in after a restart. The panel keeps only the key's
  hash, in `data\console.key`. **Log out** in the window throws the key away,
  and a key left unused for thirty days is forgotten.
- Every request has to arrive straight from this PC. Anything that came
  through a proxy -- Tailscale Funnel included, which is the only way in from
  outside -- is refused whatever it carries, the window's own session
  included.

So signing in to the web panel as the owner, from anywhere, never shows the
Owner tab and never reaches anything on it.

**If a tab has been kept to the window and the window will not open**, quit
the bot and set `"window_only_areas": []` under `"panel"` in `config.json`.

### Server layout snapshots

Once a day the bot saves a copy of each server's layout -- every role (name,
colour, permissions, place, and who held it) and every category and channel
(name, type, place, topic, permission overwrites) -- under
`data\layouts\<server id>\`. The newest 14 are kept. A day on which the
anti-nuke fired is skipped, so a wrecked server cannot push the good copies
out.

**Server layout** on the Owner tab lists them. **Take one now** makes one on
the spot, which is worth doing after you rearrange the server on purpose.

To rebuild after a wreck:

1. Click **Compare...** next to a snapshot from before it happened. It lists
   the roles and channels that snapshot has and the server no longer does.
2. Type `REBUILD` and confirm. The card shows what it makes as it goes.

A rebuild **only puts back what is missing**. It never deletes anything and
never changes what is still there, so on a healthy server it does nothing, and
run twice it does nothing the second time. A role it makes again goes back to
the members who held it -- if the bot could see the member list when the
snapshot was taken (the Server Members intent, section 7).

What it cannot bring back: **messages** (a snapshot holds none, and Discord
keeps none for a deleted channel), threads, emoji, webhooks, invites, bots'
own roles, and permissions the bot does not have itself. A channel or role
made again is a new one with a new id, so anything that pointed at the old
one -- a ticket panel, a channel picked in the panel's settings -- needs
pointing at the new one.

There is no panel setting for this. To turn the daily copy off, or keep more,
edit `config.json` while the bot is stopped:

```json
"snapshots": { "enabled": true, "keep": 14 }
```

### The Stats tab

A second tab only the owner window has, with numbers about the bot itself
across every server it is in. It updates every few seconds while it is open.

- **Uptime** -- how long the bot, its Discord connection and the PC have been
  on; how much of the last day, week and month the bot was up; outages, the
  longest run, and the last few runs. The run history is kept in
  `data\uptime.json` for three months. It starts counting when this version is
  installed, so the first days say less.
- **Discord** -- latency now and over the last hour, servers, members,
  channels, roles, connection drops.
- **Activity** -- messages, slash commands, buttons, forms, joins and leaves:
  today, the last 7 and 30 days, and all time, with the most used commands.
  Counts only, a row per day in the database. Messages are counted, never
  read.
- **The server PC** -- the bot's memory and CPU, the PC's, how long the bot
  takes to get round to things, and free disk space.
- **Stored** -- how much the database holds, and how big each part of `data\`
  is.
- **Health** -- warnings and errors since the bot started, with the last few
  errors, and whether the tray is running.

### Tabs in windows of their own

In the owner window, drag any tab down out of the bar -- or out of the window
-- and it opens in a window of its own, the way a browser tab does. Drag it
back onto the main window's bar, or press **Put back** in its window, to
return it. Each window keeps its own server picked at the top.

The owner window starts Edge with pop-up blocking off so it is allowed to open
those windows. It only ever shows the bot's own panel. After installing the
update that brought this, close the owner window once and open it again from
the tray icon, so it starts with that setting.

### At logon, not at boot -- and why

The trigger is **At log on**, so the bot starts when you sign in, not when the
machine powers on. If the PC reboots and nobody signs in, the bot stays down.

With the tray this is not only a trade-off, it is a hard limit. The Windows
notification area belongs to an interactive desktop session, and there is no
such session at the login screen -- so there is no tray for an icon to appear
in until you sign in, whatever the task is set to.

That is a deliberate trade. Starting before logon means ticking **Run whether
user is logged on or not**, and Windows then demands your account password to
store with the task. Keeping a Windows password in a scheduled task to run a
Discord bot is a bad bargain, and it is not needed if the machine signs in.

Two ways to get boot-without-logon if you want it:

- **Enable automatic logon** for the account. Press `Win+R`, run `netplwiz`,
  untick *Users must enter a user name and password to use this computer*, and
  confirm with your password. Windows then signs in on every boot, so the tray
  and the bot both come up on their own, and no password is stored in the
  scheduled task. Do this one yourself: it is the only step here that wants
  your Windows password typed in, and that belongs in your hands, not in a
  script. The cost is a laptop that is unlocked to whoever opens the lid, so
  weigh that against where it actually sits.
- **Run the task as `SYSTEM`**, which needs no stored password either. It
  works, but the bot would then run far more privileged than it needs for
  something holding a Discord token. Prefer the first.

With no interactive session there is also no browser on that machine, so reach
the panel by SSH tunnel or Tailscale as above.

**NSSM** (`nssm install DiscordBot`) remains an alternative if you ever want a
real service with its own restart supervision.

To remove the task entirely:

```powershell
Unregister-ScheduledTask -TaskName 'Goobers Internal Operations Bot' -Confirm:$false
```

## 9. Updates and backups

### Installing an update

An update arrives as one file named `goobers-update-v<version>-<date>.zip`. It
holds code only: no settings, no token, no data.

Every update has a **version number** -- v1.3.0, say -- and an entry under that
number in `CHANGELOG.md` saying what changed. The panel's top bar shows which
version is running, and so do the owner window and `/ping`. A new feature
raises the middle number; fixes alone raise the last.

1. Save the zip into **Downloads**, the **Desktop**, **Documents**, or the
   folder the bot's folder sits in. Once updates come from GitHub (below),
   skip this step.
2. Double-click **`update.cmd`** in the bot's folder -- or click the tray icon
   and choose **Install update...**.

That is the whole procedure. The window that opens then:

- checks GitHub for a newer release, when it has been set up to (below)
- finds the newest zip, going by when each was built, not by its file name,
  and refuses one that is older than what is installed
- checks every file in it against a short list of what an update may contain.
  A zip holding anything else -- `.env`, `config.json`, anything under `data\`,
  a path that leads outside the folder -- is refused whole
- stops the bot, by asking the tray to quit
- backs up `config.json`, the database, the audit log and every file about to
  be replaced into `data\backups\update-<date>-<time>\`
- installs the files, and any new packages if `requirements.txt` changed
- runs `smoke_test.py`. **If it fails, every file is put back** and the bot is
  started again on the version it had
- starts the bot again, if it was running when you began

`.env`, `config.json` and everything under `data\` are never written to by an
update. Files you added to the folder yourself are left alone: an update only
removes a file that an earlier update installed and a later one dropped.

The newest five update backups are kept. The next time the bot starts it
writes the result to the audit log as `update.installed` or
`update.rolled_back`, and `data\update.log` keeps one line per update.

From a terminal, the same script takes a few options:

```powershell
.\update.cmd --check
```

says what would change and changes nothing. Giving it a path installs that zip
instead of looking for one (dragging a zip onto `update.cmd` does the same),
`--no-restart` leaves the bot stopped afterwards, and `--force` installs a zip
that is older than what is installed.

### Updates from GitHub

From v1.4.0 on, new versions are published as releases of the bot's
repository on GitHub, and **Install update...** fetches the newest one by
itself: there is no zip to copy over any more.

While the repository is public, that needs nothing more. A private one needs
a token that lets the PC read that one repository. Set it up once:

1. On GitHub, signed in to the account that owns the repository: your
   picture (top right) -> **Settings** -> **Developer settings** ->
   **Personal access tokens** -> **Fine-grained tokens** -> **Generate new
   token**.
2. Name it `goobers server updates` and pick an expiry -- a year at most.
3. Under **Repository access** choose **Only select repositories** and pick
   the bot's repository.
4. Under **Permissions** -> **Repository permissions**, set **Contents** to
   **Read-only**. Leave everything else alone (GitHub adds Metadata,
   read-only, by itself).
5. **Generate token** and copy it.
6. On the server PC, open `.env` in the bot's folder with Notepad, add a line
   `GITHUB_TOKEN=` with the token straight after the `=`, and save.

Same rule as the bot token: paste it there yourself, never into a chat
window. The bot never sees it -- only the updater reads it, and the bot drops
it from its own environment as it starts. A read-only token cannot change
anything, but it can read the code, so keep it as secret as the rest of
`.env`.

With that in place, **Install update...** first:

- asks GitHub for the repository's newest release, skipping drafts and
  pre-releases
- downloads its zip into `data\updates\` (the last three are kept)
- and from there on treats it exactly like a zip you saved yourself: the
  same checks, backup, self-test and rollback. Coming from GitHub earns it no
  trust.

If GitHub cannot be reached, or the token has expired, the window says so and
carries on with any zip saved on the PC, so the old way still works.
`update.cmd --no-github` leaves GitHub out.

GitHub's address is checked by its security certificate before anything is
sent to it. Python only trusts the root certificates already stored on the
PC, and Windows fetches most of those the first time one of its own
programs needs them, so on a fresh PC Python can turn GitHub away
(`CERTIFICATE_VERIFY_FAILED`). The updater then asks Windows itself to check
the certificate, which fetches the missing one. If Windows refuses it too,
the window says so: something that inspects secure connections, such as an
antivirus "web shield", is the usual cause, and nothing is downloaded.

Which repository it asks is recorded by the build that is installed, in
`update-manifest.json`, so the update that brought this was the last one to
arrive as a zip. GitHub emails a reminder before the token expires; make a
new one the same way and replace the line in `.env`.

Anyone who can publish a release in that repository can put code on every
PC that installs from it. Turn on two-step sign-in for the GitHub account
that owns it.

### Publishing a new version

Releases publish themselves. To put out a new version:

1. Raise `VERSION` in `core/version.py`: the middle number for a new
   feature, the last for fixes alone.
2. Put that version's entry at the top of `CHANGELOG.md`.
3. Push to `main`.

A GitHub Action (`.github/workflows/release.yml`) notices the new number,
runs the self-test, builds the update zip with `.github/build_update.py` and
publishes it as release `v<version>`, with the changelog entry as its notes.
Once it is published, **Install update...** on the server PC picks it up. A
push that leaves the version alone finds it already released and does
nothing.

It publishes nothing if the self-test fails, or the changelog has no entry
for the version; the **Actions** tab on GitHub says why. Pushing a tag
`v<version>` by hand, or **Run workflow** on the Actions tab, starts it too.

The zip holds every committed file the updater accepts, read from git, so
nothing uncommitted -- `.env`, `config.json`, `data\` -- can end up in it.
`python .github/build_update.py --out dist` builds the same zip by hand.

### Nightly backups

Every night after 04:00, by the PC's own clock, the bot copies `config.json`,
the database and the audit log into `data\backups\nightly\<date>\`. A PC that
was off at four takes its backup when the bot next runs that day, rather than
skipping it. Fourteen days are kept, and the newest is never deleted whatever
its age.

`.env` is never copied, so the bot token is not in any backup. Each backup is
written under a temporary name and renamed when it is complete, so a folder
with a date for a name is always a whole backup. `backup.made` and
`backup.failed` appear in the audit log.

**Back up now** on the owner window's Owner tab makes one on the spot, in
`data\backups\manual\`. The newest ten of those are kept.

There is no panel setting for this. To change it, edit `config.json` while the
bot is stopped:

```json
"backups": { "enabled": true, "keep_days": 14 }
```

These backups sit on the same disk as the bot. They protect against a bad
update, a wrong click or a damaged database -- not against the disk failing.
Copy `data\backups` somewhere else now and then if that matters to you.

### Restoring from a backup

**From the owner window** (section 8). On the **Owner** tab, find the backup
under **Backups** and click **Restore...**. Choose the settings, the database,
or both, type `RESTORE`, and confirm. The bot restarts, and the backup is put
in place before anything has opened the files it replaces.

What was there is copied to `data\backups\before-restore\` first and listed as
*Before a restore*, so a restore is undone the same way. The newest five are
kept. The audit log is never rolled back, and records the result as
`backup.restored` or `backup.restore_failed`. A backup whose database does not
pass its check is refused rather than put over a good one.

Restoring the settings also puts back which tabs were kept to the window.

**By hand**, when the window is not to be had:

1. Quit the bot from the tray icon. **Quit**, not Stop: nothing may have the
   database open.
2. From the backup folder you want -- `data\backups\nightly\<date>\`,
   `data\backups\manual\<date>-<time>\` or
   `data\backups\update-<date>-<time>\` -- copy `config.json` over the one in
   the bot's folder, and `bot.db` over `data\bot.db`.
3. Delete `data\bot.db-wal` and `data\bot.db-shm` if they are there. They
   belong to the database you have just replaced.
4. Start the bot again with `run-tray.cmd`.

An update backup also holds a `code\` folder with every file the update
replaced, as it was. An update that fails its own self-test is undone for you;
to go back after one that passed and still misbehaves, quit the bot and copy
the contents of `code\` over the bot's folder.

## 10. Layout

```
bot.py              entry point
tray.py             notification-area icon: start, stop, restart the bot
run-tray.cmd        starts the tray by hand; the logon task launches it directly
run-bot.cmd         runs the bot with no tray, logs to data\bot.log
update.cmd          installs the newest update, from GitHub or a zip: double-click it
update.py           what update.cmd runs; standard library only
open-window.cmd     opens the owner window by hand; the tray does it at start
window.py           what open-window.cmd runs; standard library only
manage.py           password and config CLI
smoke_test.py       offline checks, no token needed
config.json         settings (hashes only, no plaintext secrets)
.env                the bot token, and the updater's GitHub token; gitignored
core/
  config.py         load/save, defaults, hash masking
  security.py       scrypt hashing, lockout, audit log
  storage.py        sqlite for tickets, applications and staff records
  staff.py          the roster and the weekly report, worked out from the above
  backup.py         the nightly copy of settings, database and audit log,
                    and putting one back
  guard.py          the anti-raid's and the anti-nuke's arithmetic
  downtime.py       the heartbeat, and the tray's down messages
  layout.py         server layout snapshots, and rebuilding from one
  stats.py          uptime history and machine readings for the Stats tab
  version.py        the version number
  console.py        how the panel tells the owner window from any other browser
  forms.py          cleans ticket types and application forms to Discord's limits
  otp.py            one-time codes, purpose-scoped and single use
  notify.py         staff-log announcements, shared by panel and cogs
  requests.py       pending /purge requests awaiting panel approval
  vote.py           quorum maths for the moderator DM vote
  wipe.py           the wipe engine
cogs/
  general.py        /ping, /serverinfo
  _ui.py            small helpers the ticket and application cogs share
  tickets.py        ticket system
  applications.py   application forms, review and decisions
  staff.py          /staff, the staff records and the weekly report
  backup.py         runs the nightly backup, and logs what an update did
  security.py       anti-raid, anti-nuke, /lockdown, the heartbeat
  serverlog.py      the server log channel
  layout.py         takes the daily layout snapshot, and runs a rebuild
  stats.py          counts activity for the owner window's Stats tab
  wipe.py           /wipe status, dryrun, execute, and /purge
panel/
  server.py         aiohttp app, loopback only
  owner.py          the owner window's own tools, refused to every web sign-in
  security.py       the Security tab's own endpoints
  branding.py       the bot's name, picture and banner in each server
  static/           the UI
data/               db, audit log, archives, transcripts, backups, bot.log,
                    tray.log, update.log, layout snapshots, the heartbeat,
                    the owner window's profile, updates fetched from GitHub
                    (gitignored)
```

## 11. Security summary

- The token lives in `.env`, which is gitignored. Anyone with it controls the
  bot — if it leaks, reset it in the Developer Portal immediately.
- Passwords are scrypt hashes in `config.json`. `config.json` is also gitignored,
  since it holds those hashes and your server's IDs.
- Every security-relevant decision is appended to `data/audit.jsonl`, including
  refusals: bad passwords, bad codes, foreign `Host` headers, config changes,
  arming, and every channel touched by a wipe. Read it with
  `py manage.py audit 50`. The logger redacts any field whose name looks like a
  secret. Nothing ever rewrites it except erasing a staff member's data with
  the audit-log box ticked (section 6), and that blanks one person out of
  their lines without removing a line.
- **The sharpest tools are not in the web panel at all.** Restarting the bot,
  restoring a backup, speaking as the bot, leaving a server, erasing a staff
  member's data and signing everyone out live under `/api/console/`, which
  answers only to the owner window: a one-time ticket made on this PC, and a
  request that came through no proxy. A web sign-in is refused there, the
  owner's included, and so is the window's own session if it ever arrives
  from outside.
- **An update can only bring code.** `update.py` refuses any zip holding a file
  outside a short list of kinds and folders, so an update cannot replace
  `.env`, `config.json` or anything under `data\`, and cannot write outside the
  bot's folder. No backup contains `.env`.
- Message Content is never asked for, so even a fully compromised bot token
  cannot read your server's messages through this application. The one
  privileged intent the bot can use, Server Members, stays off unless you add
  `ENABLE_MEMBERS_INTENT=1` to `.env`.
- **No command takes a password.** `smoke_test.py` walks the whole command
  tree and fails if any parameter name contains `password`, so this cannot be
  reintroduced by accident. A moderator's `/purge` proves a role, nothing
  more; approving it is a panel action.
- The panel session is a bearer token in `sessionStorage`, never a cookie, so
  there is nothing a page on another site can make your browser attach to a
  request. It survives a refresh and dies with the browser tab.
- **Taking an account off the Discord list cuts it off immediately** — live
  sessions and half-finished sign-ins both — rather than waiting for a logout.
- Handing out a role is checked against Discord's own role hierarchy, refuses
  `@everyone` and Discord-managed roles, asks for confirmation when the role
  carries Administrator or other real power, and is recorded with the person
  who did it rather than just the bot.
- Each Discord account gets its own set of panel areas, enforced on the
  server rather than by hiding tabs, and an owner always keeps all of them so
  the list cannot be made uneditable. Refusals are audited.
- Roles can be **created from the panel with any permission**, Administrator
  included. That is deliberate, and it means a panel session is as powerful as
  the bot is: anyone holding one can mint an Administrator role and give it to
  themselves. The Discord gate and the panel password are what stand in front
  of that, which is why both are on.
- **The anti-raid and the anti-nuke are off until switched on**, per server,
  because both change the server by themselves. The anti-nuke never acts on
  the server owner, the bot's owners or anybody on its trusted list, only they
  can let somebody it stopped go, and every role it takes
  can be given back with one button. Both write to the audit log as
  `security.*`.
- **Rebuilding the server's layout is an owner-window tool**, behind a typed
  `REBUILD`, and it only ever adds what is missing.
- **The tray reads the bot token** from `.env`, to post down messages while
  the bot is off. It sends it to Discord and nowhere else, and never writes
  it to a log.
- **The updater's GitHub token** in `.env`, if there is one, can only read the
  one repository.
  It goes to GitHub's API and nowhere else -- not even to the file server a
  download is redirected to -- and is never printed or logged. The bot
  removes it from its own environment as it starts. A release downloaded,
  with a token or without, is checked like any other zip.

## 12. License

MIT -- see `LICENSE.md`. Anyone may use, change and share this bot, as long
as the copyright notice and the license go with it. It comes with no
warranty.
