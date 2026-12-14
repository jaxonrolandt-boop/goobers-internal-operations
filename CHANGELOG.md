# Update Log - v1.7.0 - Staff Protection

**When staff go rogue**
- **Muted as well as stripped** - anyone the anti-nuke stops now loses their roles *and* is timed out, for a day to start with
- **Catches more** - timing lots of people out, taking roles off the other staff, making webhooks, renaming channels and roles, and deleting emojis now count too
- **Administrator can't be handed out** - if somebody you don't trust gives a role Administrator, gives @everyone a dangerous power, or gives someone an admin role, it's put back straight away and they're stopped
- **They stay stopped** - if another staff member gives their roles back or lifts their timeout, the bot undoes it. Only the server owner, the bot's owners and the trusted list can let them go
- **Strict hours** - halve every limit during the hours you choose, like while you're asleep
- **A DM to you** whenever the anti-nuke acts, so you hear even if the alert channel gets deleted
- **`/quarantine`** - take someone's roles and time them out by hand, straight from your phone
- **Their staff record remembers** - a private note is added when a member of staff is stopped
- **Kick bots added by staff** - optional, off to start with

**Changed**
- The "give their roles back" button now works only for the server owner, the bot's owners and the trusted list, not anyone with Manage Server
- The bot's owners are now never acted on by the anti-nuke, the same as the server owner
- The bot needs the **Moderate Members** permission to time people out. Give it to the bot's role in Server Settings, then Roles

---

# Update Log - v1.6.0 - Rebranding

**The bot's look in each server**
- **Give the bot its own name, picture and banner in each server** - from the control panel, at the top of the Settings tab
- Every server keeps its own look, so the bot can go by a different name and face in each one
- Animated GIF pictures work too
- One click puts the name, picture or banner back to the bot's normal one
- Every change is written to the audit log, with who made it

---

# Update Log - v1.5.0 - Down Alert Pings

**When the bot goes down**
- **Choose who gets pinged** - pick the roles to ping when the bot goes offline, separately for each server, in the control panel under Security, then Alerts
- With none picked it pings the same roles as other security alerts, or the server owner, like before
- The "back online" message still pings nobody

---

# Update Log - v1.4.2 - Open Source

**The bot is now open source**
- **Anyone can download it** and run their own copy, under the MIT license
- Copies people set up themselves get updates the same way, from the same place

---

# Update Log - v1.4.1 - Fix

**Fixes**
- Updates now download on PCs where they stopped with a security certificate error

---

# Update Log - v1.4.0 - Updates from GitHub

**Updates**
- **Updates download themselves** - new versions are now published online, and the bot's PC fetches the newest one as soon as an update is started. No more moving files between computers
- Every update is still checked, backed up and tested before it goes live, and put back by itself if anything fails
- A saved update file still works too, for when the internet is down

---

# Update Log - v1.3.0 - Security

**Anti-raid**
- **Automatic lockdown** - when lots of people join at once (10 in a minute to start with), nobody can talk, start threads or react, and invites are paused
- **Kick the raiders** with one button on the alert, and end the lockdown from the alert, the control panel or `/lockdown end`
- A lockdown lifts itself after an hour
- New commands: `/lockdown start`, `/lockdown end`, `/lockdown status`

**Anti-nuke**
- **Stops a wrecker** - anyone deleting channels or roles, banning, or making channels far faster than a person would has their roles taken away, and a bot doing it is kicked
- **Give roles back** with one button if it was a mistake
- **Trusted list** for your other moderation bots, and the server owner is never touched

**Server log**
- **A log channel** for joins and leaves, bans, kicks and timeouts, roles given and taken, nickname changes, channel and role changes, deleted messages and more, with who did each one
- Pick what goes in it; voice is off unless you turn it on

**Down alerts**
- **The bot going down is posted in Discord** after 3 minutes, and again when it is back
- After the server PC was off, it says how long the bot was offline

**Owner window**
- **Server layout** - a copy of the server's roles and channels every day, and a rebuild that puts back whatever went missing after a wreck

**Control panel**
- New **Security** tab with the lockdown, recent anti-nuke alerts, a check of what the bot still needs, a test alert button, and all the settings
- The anti-raid and anti-nuke are off until switched on there
- **Version numbers** - the control panel and `/ping` now show which version the bot is running

---

# Update Log - v1.2.0 - Owner Window

**Owner window**
- **A window of its own** - the control panel now opens as its own app window on the bot's PC when the bot starts, already signed in
- **Owner tab** - a tab that only exists in that window; nobody signing in through the web panel can see it or use it
- **Restart, stop and update** the bot from the window, which reconnects by itself once the bot is back
- **Backups** - see every backup, make one on the spot, and restore one in a few clicks, with what it replaces saved first
- **Speak as the bot** - post a message in any channel as the bot
- **Leave a server** - take the bot out of a server it should not be in
- **Staff data** - see what the bot holds about each staff member, and erase one person's data when they ask for it
- **Sign everyone out** of the web panel at once
- **Window-only tabs** - pick tabs, like Wipe, that stop working in the web panel and only work in the window

---

# Update Log - v1.1.0 - Staff, Backups and One-Click Updates

**Staff**
- **Staff roster** - a new Staff tab in the control panel showing who handled which tickets and when each person was last active
- **Quiet flag** - anyone who has handled nothing for 14 days is flagged automatically
- **Staff records** - strikes, promotions, demotions and private notes for every member of staff, and nothing on a record is ever deleted
- **Strike limit** - staff are flagged at 3 strikes, and a strike can be lifted or set to expire
- **Promotions and demotions** can give or take a role at the same time
- **Weekly staff report** - posted in a staff channel every week, with who was most active and who was not
- New commands: `/staff stats`, `/staff history`, `/staff roster`, `/staff strike`, `/staff promote`, `/staff demote`, `/staff note`, `/staff lift`

**Behind the scenes**
- **One-click updates** - an update now installs itself with a backup, a self-test and an automatic undo if anything fails
- **Nightly backups** of the bot's settings and data, kept for 14 days

---

# Update Log - v1.0.0 - Tickets and Control Panel

**Tickets**
- **Ticket types** - separate buttons for different kinds of tickets, each with its own name, emoji, colour and opening message
- **Custom questions** - each type can ask up to 5 questions when you open it, and your answers are posted at the top of the ticket
- **Staff per type** - each type can go to its own staff roles
- **Claiming** - staff can claim a ticket so everyone can see who is handling it
- **Better closing** - a confirm step, close reasons, a DM when your ticket is closed, and tickets can be archived and reopened instead of deleted
- **Auto-close** for tickets that go quiet
- New commands: `/ticket open`, `/ticket claim`, `/ticket remove`, and `/ticket close` now takes a reason

**Fixes**
- Staff are now actually pinged when a ticket opens
- A ticket that failed to open no longer stops you opening another
- Pressing the button twice can no longer open two tickets
- Tickets whose channel was deleted no longer stay stuck open

**Control panel**
- Rebuilt Tickets tab with counts, search, filters and a click-to-view pop-up for answers and transcripts
- Ticket types and their questions are built right in the panel
- Recent-activity feed on the overview, and a searchable, colour-coded audit log
- New look: tab icons with a sliding highlight, smooth animations, pop-up notices and a loading bar
- Works better on phones
- Stricter checks on what each panel account is allowed to change
