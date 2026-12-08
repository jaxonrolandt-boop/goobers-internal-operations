/* Goobers Internal Operations - panel front end
 *
 * Two things worth knowing before changing anything here:
 *
 * 1. Discord ids are 19-digit snowflakes, past JavaScript's safe integer
 *    limit of 2**53. They are strings everywhere in this file and must stay
 *    strings. Never pass one through Number(): 1234567890123456789 comes back
 *    as 1234567890123456768 and you have silently repointed a setting.
 *
 * 2. The step locks on the wipe tab are a guide, not a guard. The server
 *    enforces the same order independently: no code without being armed, no
 *    wipe without a live code. Disabling a button here changes nothing about
 *    what the server will accept.
 *
 * 3. This bot runs in more than one Discord server. Every request carries the
 *    selected server's id, attached once inside api() rather than at each
 *    call site, so no endpoint can be reached without one. The per-server
 *    settings are the channel ids, the role ids and the wipe gates; the
 *    passwords, the confirm phrase and the thresholds are shared. Fields
 *    carrying scope: "server" are the per-server ones and read their value
 *    from the guild_config the server sends for the selection.
 */

"use strict";

const state = {
  token: null,
  /* Which tabs this account may see. The server refuses the rest regardless;
     this is only so the browser does not offer a door that will not open. */
  areas: null,
  you: null,
  gates: null,
  /* The step 2 code, held in memory only: { value, expiresAt }. */
  code: null,
  /* Local mirrors of the pending request and vote so their clocks can tick between polls. */
  purge: null,
  vote: null,
  guild: null,
  guildData: null,
  /* The selected server's id as a STRING, and the switcher's rows. */
  serverId: null,
  servers: [],
  view: "overview",
  /* The Discord grant from the sign-in redirect, held in memory only. */
  authGrant: null,
  requireDiscord: false,
  /* The last /api/config answer, and the per-tab counts from /api/status. */
  config: null,
  counts: {},
  countSignature: null,
  /* The bot stopped answering, and what to say about it while it is away. */
  offline: false,
  offlineText: "",
  /* The owner window's key was refused: say so on the way out. */
  windowLost: false,
  /* In a window holding one tab dragged out of the main one: which tab. */
  torn: "",
};

const timers = {
  status: null,
  job: null,
  tick: null,
};

/* Which settings appear, in which group, with which control.
 *
 * scope: "server" marks a setting that belongs to the selected server alone.
 * Everything without it is shared by every server the bot is in. There is no
 * guild_id field: the switcher picks the server, and the bot registers one
 * itself for each server it is added to.
 */
const FIELDS = [
  { group: "Server", path: "label", label: "Name for this server in the panel", type: "text", scope: "server" },
  { group: "Server", path: "log_channel_id", label: "Log channel", type: "channel", scope: "server" },
  { group: "Server", path: "owner_ids", label: "Owner user IDs", type: "idlist" },

  { tab: "wipe", group: "Wipe", path: "wipe.enabled", label: "Wipe feature enabled", type: "bool", scope: "server" },
  { tab: "wipe", group: "Wipe", path: "wipe.dry_run", label: "Force dry run", type: "bool", scope: "server" },
  { tab: "wipe", group: "Wipe", path: "wipe.request_role_ids", label: "Roles that may run /purge", type: "roles", scope: "server" },
  { tab: "wipe", group: "Wipe", path: "wipe.vote_role_ids", label: "Roles that vote on /purge (empty = no vote)", type: "roles", scope: "server" },
  { tab: "wipe", group: "Wipe", path: "wipe.exclude_channel_ids", label: "Channels to never wipe", type: "channels", scope: "server" },
  { tab: "wipe", group: "Wipe", path: "wipe.allow_discord_trigger", label: "Allow Discord trigger", type: "bool" },
  { tab: "wipe", group: "Wipe", path: "wipe.archive_before_wipe", label: "Archive before wiping", type: "bool" },
  { tab: "wipe", group: "Wipe", path: "wipe.mode", label: "Wipe mode", type: "select", options: ["purge", "recreate"] },
  { tab: "wipe", group: "Wipe", path: "wipe.confirm_phrase", label: "Confirmation phrase", type: "text" },
  { tab: "wipe", group: "Wipe", path: "wipe.request_ttl_minutes", label: "Purge request expires after (min)", type: "number" },
  { tab: "wipe", group: "Wipe", path: "wipe.vote_minutes", label: "Vote closes after (min)", type: "number" },
  { tab: "wipe", group: "Wipe", path: "wipe.vote_threshold_percent", label: "Vote threshold (% that must accept)", type: "number" },

  { tab: "tickets", group: "Channels and people", path: "tickets.category_id", label: "Ticket category", type: "category", scope: "server", hint: "New ticket channels are created in here." },
  { tab: "tickets", group: "Channels and people", path: "tickets.open_channel_id", label: "Ticket button channel", type: "channel", scope: "server", hint: "Where the panel message lives. Private threads are made under it." },
  { tab: "tickets", group: "Channels and people", path: "tickets.transcript_channel_id", label: "Transcript channel", type: "channel", scope: "server", hint: "Closed-ticket summaries go here. None uses the log channel." },
  { tab: "tickets", group: "Channels and people", path: "tickets.closed_category_id", label: "Closed tickets category", type: "category", scope: "server", hint: "Only used when closing archives a ticket instead of deleting it." },
  { tab: "tickets", group: "Channels and people", path: "tickets.staff_role_ids", label: "Staff roles", type: "roles", scope: "server", hint: "Can see, claim and close every ticket." },
  { tab: "tickets", group: "Channels and people", path: "tickets.ping_role_ids", label: "Roles to ping when a ticket opens", type: "roles", scope: "server", hint: "None ticked pings the staff roles." },
  { tab: "tickets", group: "Channels and people", path: "tickets.blocked_role_ids", label: "Roles that cannot open tickets", type: "roles", scope: "server" },

  { tab: "tickets", group: "Panel message", path: "tickets.panel_title", label: "Title", type: "text", scope: "server", hint: "Blank uses the ticket system name." },
  { tab: "tickets", group: "Panel message", path: "tickets.panel_footer", label: "Footer", type: "text", scope: "server" },
  { tab: "tickets", group: "Panel message", path: "tickets.panel_description", label: "Text", type: "textarea", scope: "server" },
  { tab: "tickets", group: "Panel message", path: "tickets.display_name", label: "Ticket system name", type: "text" },
  { tab: "tickets", group: "Panel message", path: "tickets.embed_colour", label: "Embed colour", type: "colour" },
  { tab: "tickets", group: "Panel message", path: "tickets.panel_button_label", label: "Button text (when there are no ticket types)", type: "text" },
  { tab: "tickets", group: "Panel message", path: "tickets.panel_button_emoji", label: "Button emoji", type: "text" },

  { tab: "tickets", group: "Opening a ticket", path: "tickets.enabled", label: "Tickets enabled", type: "bool" },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.use_threads", label: "Use private threads instead of channels", type: "bool" },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.ask_subject", label: "Ask what it is about first", type: "bool", hint: "A ticket type with its own questions asks those instead." },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.ping_staff_on_open", label: "Ping staff when one opens", type: "bool" },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.claim_enabled", label: "Show a Claim button to staff", type: "bool" },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.subject_label", label: "The question asked", type: "text", hint: "45 characters at most." },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.name_template", label: "Channel name", type: "text", hint: "{number}, {user} and {type} are filled in. {number:04d} gives 0007." },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.max_open_per_user", label: "Open tickets allowed per person (0 = no limit)", type: "number" },
  { tab: "tickets", group: "Opening a ticket", path: "tickets.greeting", label: "Opening message", type: "textarea", hint: "{user}, {server}, {number} and {type} are filled in." },

  { tab: "tickets", group: "Closing a ticket", path: "tickets.opener_can_close", label: "The person who opened it can close it", type: "bool" },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.close_confirm", label: "Ask \"are you sure\" first", type: "bool" },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.close_reason_required", label: "A reason must be given", type: "bool" },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.transcript_on_close", label: "Save a transcript", type: "bool" },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.dm_on_close", label: "DM the opener when it closes", type: "bool" },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.dm_transcript", label: "Include the transcript in that DM", type: "bool" },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.close_action", label: "What happens to the channel", type: "select", options: ["delete", "archive"], hint: "Archive locks it and moves it to the closed category, where staff can reopen it." },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.close_delay_seconds", label: "Seconds before the channel is removed", type: "number" },
  { tab: "tickets", group: "Closing a ticket", path: "tickets.auto_close_hours", label: "Close after this many quiet hours (0 = never)", type: "number" },

  { tab: "applications", group: "Channels and people", path: "applications.review_channel_id", label: "Review channel", type: "channel", scope: "server", hint: "Applications are posted here with Accept and Deny buttons. Nothing can be sent until this is set." },
  { tab: "applications", group: "Channels and people", path: "applications.reviewer_role_ids", label: "Roles that can accept and deny", type: "roles", scope: "server", hint: "Anyone with Manage Server always can." },

  { tab: "applications", group: "Panel message", path: "applications.panel_title", label: "Title", type: "text", scope: "server", hint: "Blank uses the application system name." },
  { tab: "applications", group: "Panel message", path: "applications.display_name", label: "Application system name", type: "text" },
  { tab: "applications", group: "Panel message", path: "applications.panel_description", label: "Text", type: "textarea", scope: "server" },
  { tab: "applications", group: "Panel message", path: "applications.embed_colour", label: "Embed colour", type: "colour" },

  { tab: "applications", group: "Rules", path: "applications.enabled", label: "Applications enabled", type: "bool" },
  { tab: "applications", group: "Rules", path: "applications.dm_applicant", label: "DM the applicant the decision", type: "bool" },
  { tab: "applications", group: "Rules", path: "applications.ping_reviewers", label: "Ping reviewers when one arrives", type: "bool" },
  { tab: "applications", group: "Rules", path: "applications.deny_reason_required", label: "A reason must be given to deny", type: "bool" },
  { tab: "applications", group: "Rules", path: "applications.discussion_thread", label: "Open a thread under each application", type: "bool" },
  { tab: "applications", group: "Rules", path: "applications.max_pending_per_user", label: "Undecided applications allowed per person (0 = no limit)", type: "number" },
  { tab: "applications", group: "Rules", path: "applications.min_account_age_days", label: "Discord account must be this many days old", type: "number" },
  { tab: "applications", group: "Rules", path: "applications.min_member_days", label: "Must have been in the server this many days", type: "number" },

  { tab: "staff", group: "Who is staff", path: "staff.role_ids", label: "Staff roles", type: "roles", scope: "server", hint: "Everyone holding one is on the roster. None ticked uses the ticket staff and the application reviewers." },
  { tab: "staff", group: "Who is staff", path: "staff.manager_role_ids", label: "Roles that can give strikes and promotions", type: "roles", scope: "server", hint: "From Discord, with /staff. Anyone with Manage Server always can." },
  { tab: "staff", group: "Who is staff", path: "staff.log_channel_id", label: "Staff log channel", type: "channel", scope: "server", hint: "Strikes and promotions are announced here. None announces nothing." },

  { tab: "staff", group: "Rules", path: "staff.enabled", label: "Staff commands and report enabled", type: "bool" },
  { tab: "staff", group: "Rules", path: "staff.dm_on_record", label: "DM a member their strike or promotion", type: "bool", hint: "Notes are private and are never sent." },
  { tab: "staff", group: "Rules", path: "staff.strike_limit", label: "Strikes before someone is flagged (0 = never)", type: "number" },
  { tab: "staff", group: "Rules", path: "staff.strike_expiry_days", label: "A strike stops counting after this many days (0 = never)", type: "number" },
  { tab: "staff", group: "Rules", path: "staff.inactive_days", label: "Days with nothing handled before someone is marked quiet (0 = never)", type: "number" },

  { tab: "staff", group: "Weekly report", path: "staff.report_channel_id", label: "Report channel", type: "channel", scope: "server", hint: "No report is posted until one is chosen." },
  { tab: "staff", group: "Weekly report", path: "staff.report_enabled", label: "Post it every week", type: "bool" },
  { tab: "staff", group: "Weekly report", path: "staff.report_day", label: "Day", type: "select", options: ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"] },
  { tab: "staff", group: "Weekly report", path: "staff.report_hour", label: "Hour, 0 to 23", type: "number", hint: "By the clock of the PC the bot runs on." },

  { tab: "security", group: "Alerts", path: "security.alert_channel_id", label: "Alert channel", type: "channel", scope: "server", hint: "Raids, nukes, and the bot going down are announced here. None uses the log channel on the Settings tab." },
  { tab: "security", group: "Alerts", path: "security.alert_role_ids", label: "Roles to ping on an alert", type: "roles", scope: "server", hint: "None ticked pings the server owner." },
  { tab: "security", group: "Alerts", path: "security.down_alerts", label: "Say so when the bot is down", type: "bool", hint: "Said by the tray icon on the server PC, which keeps running when the bot does not." },
  { tab: "security", group: "Alerts", path: "security.down_alert_minutes", label: "Minutes down before saying so", type: "number", hint: "Shorter outages, such as a restart or an update, are not mentioned." },
  { tab: "security", group: "Alerts", path: "security.down_alert_role_ids", label: "Roles to ping when the bot is down", type: "roles", scope: "server", hint: "None ticked pings the roles chosen for an alert, or the server owner. Nobody is pinged when it is back." },

  { tab: "security", group: "Anti-raid", path: "security.raid_enabled", label: "Lock the server down when a raid starts", type: "bool", scope: "server", hint: "Needs the Server Members intent, or the bot never sees anyone join." },
  { tab: "security", group: "Anti-raid", path: "security.raid_joins", label: "This many people joining...", type: "number" },
  { tab: "security", group: "Anti-raid", path: "security.raid_window_seconds", label: "...within this many seconds is a raid", type: "number" },
  { tab: "security", group: "Anti-raid", path: "security.lockdown_minutes", label: "A lockdown lifts itself after (minutes, 0 = never)", type: "number" },
  { tab: "security", group: "Anti-raid", path: "security.lockdown_pause_invites", label: "Pause invites during a lockdown", type: "bool", hint: "Discord allows 24 hours at most." },

  { tab: "security", group: "Anti-nuke", path: "security.nuke_enabled", label: "Take the roles off anyone wrecking the server", type: "bool", scope: "server", hint: "A bot doing it is kicked as well. The roles can be given back with one button." },
  { tab: "security", group: "Anti-nuke", path: "security.trusted_user_ids", label: "Never act on these user IDs", type: "idlist", scope: "server", hint: "Other moderation bots, and anyone you trust completely. The server owner is never acted on." },
  { tab: "security", group: "Anti-nuke", path: "security.nuke_window_seconds", label: "Counted over this many seconds", type: "number" },
  { tab: "security", group: "Anti-nuke", path: "security.nuke_channel_deletes", label: "Channels one person may delete (0 = no limit)", type: "number" },
  { tab: "security", group: "Anti-nuke", path: "security.nuke_role_deletes", label: "Roles one person may delete (0 = no limit)", type: "number" },
  { tab: "security", group: "Anti-nuke", path: "security.nuke_bans", label: "Members one person may ban or kick (0 = no limit)", type: "number" },
  { tab: "security", group: "Anti-nuke", path: "security.nuke_channel_creates", label: "Channels one person may create (0 = no limit)", type: "number" },

  { tab: "security", group: "Server log", path: "logs.channel_id", label: "Server log channel", type: "channel", scope: "server", hint: "Nothing is logged until one is chosen." },
  { tab: "security", group: "Server log", path: "logs.members", label: "Joins and leaves", type: "bool", hint: "Needs the Server Members intent." },
  { tab: "security", group: "Server log", path: "logs.moderation", label: "Bans, kicks and timeouts", type: "bool" },
  { tab: "security", group: "Server log", path: "logs.roles", label: "Roles given and taken", type: "bool" },
  { tab: "security", group: "Server log", path: "logs.nicknames", label: "Nickname changes", type: "bool" },
  { tab: "security", group: "Server log", path: "logs.server", label: "Channels, roles, permissions, webhooks and bots added", type: "bool" },
  { tab: "security", group: "Server log", path: "logs.messages", label: "Messages deleted by somebody else", type: "bool", hint: "Who deleted whose, and where. What they said cannot be shown: the bot does not read messages." },
  { tab: "security", group: "Server log", path: "logs.voice", label: "Voice joins, leaves and moves", type: "bool" },
];

const PURGE_OUTCOMES = {
  approved: ["approved", "The wipe is running."],
  executed: ["approved", "The wipe has finished."],
  denied: ["denied", "Nothing was deleted."],
  expired: ["left to expire", "Nothing was deleted."],
};

/* ------------------------------------------------------------- utilities */

const $ = (id) => document.getElementById(id);

function dig(obj, path) {
  return path.split(".").reduce((node, key) => (node == null ? undefined : node[key]), obj);
}

function clock(seconds) {
  const s = Math.max(0, Math.round(seconds));
  const m = Math.floor(s / 60);
  return m > 0 ? `${m}m ${String(s % 60).padStart(2, "0")}s` : `${s}s`;
}

function setMsg(el, text, kind) {
  if (!text) {
    el.hidden = true;
    el.textContent = "";
    return;
  }
  el.hidden = false;
  el.textContent = text;
  if (el.classList.contains("alert")) {
    el.className = kind === "ok" ? "alert alert-ok" : "alert alert-error";
  } else {
    el.className = `form-msg is-${kind === "ok" ? "ok" : "error"}`;
  }
}

async function api(path, { method = "GET", body, raw, quiet = false, again = false } = {}) {
  // The selected server rides along on every API call, attached here rather
  // than at ~20 call sites. Doing it in one place is what makes it impossible
  // to add an endpoint that silently acts on whichever server happens to be
  // configured as primary. Login is excluded: it happens before a selection
  // exists and is not server-specific anyway.
  let url = path;
  let payload = body;
  if (state.serverId && path.startsWith("/api/") && path !== "/api/login") {
    // A raw upload is the file itself, so the server goes in the query.
    if (method === "GET" || raw) {
      url += (path.includes("?") ? "&" : "?") + `guild=${encodeURIComponent(state.serverId)}`;
    } else {
      payload = { ...(body || {}), guild_id: state.serverId };
    }
  }

  // The token this request goes out with. By the time the answer is back
  // another request may already have replaced it.
  const sent = state.token;
  const headers = {};
  if (sent) headers["Authorization"] = `Bearer ${sent}`;
  if (raw) headers["Content-Type"] = raw.type || "application/octet-stream";
  else if (payload) headers["Content-Type"] = "application/json";

  // quiet: a background poll, which should not light the progress bar.
  if (!quiet) busy(1);
  let res;
  try {
    res = await fetch(url, {
      method,
      headers,
      body: raw || (payload ? JSON.stringify(payload) : undefined),
    });
  } catch (_) {
    // fetch() itself failing means nothing answered at all: the bot is
    // stopped, restarting, or being updated.
    throw offlineError();
  } finally {
    if (!quiet) busy(-1);
  }

  let data = {};
  try {
    data = await res.json();
  } catch (_) {
    /* empty or non-JSON body */
  }

  // 401 means the panel session itself is gone, so log out. A wrong wipe
  // password is 403 on purpose: one typo must not eject you from the panel.
  if (res.status === 401 && sent) {
    // The owner window signs itself back in. Its session does not outlive
    // the bot, and the bot is restarted from that very window.
    if (!again) {
      const retry = () => api(path, { method, body, raw, quiet, again: true });
      if (state.token && state.token !== sent) return retry();
      const outcome = await resumeWindow();
      if (outcome === "ok") {
        if (!$("app").hidden) setTimeout(afterReconnect, 0);
        return retry();
      }
      if (outcome === "down") throw offlineError();
    }
    if (state.token) endSession();
    if (state.windowLost) {
      state.windowLost = false;
      setMsg(
        $("login-error"),
        "This window is no longer signed in as the owner. Open it again from the tray icon."
      );
    }
    throw new Error("Session expired. Log in again.");
  }
  if (!res.ok) throw new Error(data.error || `${res.status} ${res.statusText}`);
  return data;
}

/* ------------------------------------------------------------------ views */

function maySee(name) {
  // The Owner tab is not an area anybody can be given. It belongs to the
  // owner window, and stays out of sight until the server says this is it.
  if (name === "owner") return !!(state.you && state.you.console);
  if (name === "stats") return !!(state.you && state.you.console);
  // Until status has been read, show everything: the server is the thing
  // that actually refuses, and a flicker of a tab is better than a panel
  // that looks empty for a moment on every load.
  return !state.areas || state.areas.has(name);
}

/* Whether a tab belongs in this window's bar. One dragged out into a window
   of its own shows there and nowhere else. */
function shownHere(name) {
  if (!maySee(name)) return false;
  if (state.torn) return name === state.torn;
  return !tearing.out.has(name);
}

function applyAreas() {
  // Only the owner window lets tabs be dragged out: it is the one browser
  // set up to let the panel open more windows.
  const windowed = !!(state.you && state.you.console);
  for (const tab of document.querySelectorAll(".tab")) {
    tab.hidden = !shownHere(tab.dataset.view);
    tab.draggable = windowed;
  }
  if (state.torn) {
    if (shownHere(state.torn) && !tearing.loaded) {
      tearing.loaded = true;
      showView(state.torn);
      loadView(state.torn);
    }
  } else if (state.view && !shownHere(state.view)) {
    // Standing on a tab that has just been taken away -- which happens the
    // moment somebody edits your access while you are looking at it, or the
    // tab is dragged into a window of its own.
    const first = [...document.querySelectorAll(".tab")].find((t) => !t.hidden);
    if (first) {
      showView(first.dataset.view);
      loadView(first.dataset.view);
    }
  }
  moveInk();
}

function showView(name) {
  state.view = name;
  for (const tab of document.querySelectorAll(".tab")) {
    tab.classList.toggle("is-active", tab.dataset.view === name);
  }
  for (const view of document.querySelectorAll(".view")) {
    view.hidden = view.dataset.view !== name;
  }
  moveInk();
}

$("tabs").addEventListener("click", (event) => {
  const tab = event.target.closest(".tab");
  if (!tab) return;
  showView(tab.dataset.view);
  // Loaded on demand: the list is small but it is one more thing to leak
  // onto a screen nobody asked to see it on.
  loadView(tab.dataset.view);
});

/* ------------------------------------------------------- discord sign-in */

/* The grant comes back in the URL fragment. A fragment is never sent to a
   server, never lands in a Referer and never reaches an access log, which is
   exactly where a credential has no business being. Read it once, then wipe
   it from the address bar so it does not ride along in a screenshot or a
   shared link. */
function takeAuthFromUrl() {
  const hash = location.hash || "";
  if (hash.length < 2) return;
  const params = new URLSearchParams(hash.slice(1));
  const grant = params.get("auth");
  const failed = params.get("autherr");
  if (grant) state.authGrant = grant;
  if (failed) setMsg($("login-error"), failed);
  if (grant || failed) {
    history.replaceState(null, "", location.pathname + location.search);
  }
}

async function initAuthUi() {
  takeAuthFromUrl();

  let info = { require_discord: false, configured: true };
  try {
    info = await api("/api/auth-info");
  } catch (_) {
    /* Non-fatal. The server decides what it requires; this only decides
       what the form looks like. */
  }

  state.requireDiscord = !!info.require_discord;
  $("discord-step").hidden = !state.requireDiscord;

  const signedIn = !state.requireDiscord || !!state.authGrant;
  if (state.requireDiscord) {
    $("discord-login").hidden = !!state.authGrant;
    $("discord-prompt").hidden = !!state.authGrant;
    setMsg(
      $("discord-who"),
      state.authGrant ? "Discord verified. Now the panel password." : "",
      "ok"
    );
    if (!info.configured) {
      setMsg(
        $("login-error"),
        "Discord sign-in is required but not configured on the server."
      );
    }
  }

  // Disabled as well as hidden: a hidden input that is still `required`
  // blocks form submission with an error nobody can see.
  $("password-field").hidden = !signedIn;
  $("panel-password").disabled = !signedIn;
  $("login-submit").disabled = !signedIn;
  if (signedIn && state.requireDiscord) $("panel-password").focus();
}

/* ------------------------------------------------------- session storage */

/* sessionStorage, not localStorage, and not a cookie.

   Not a cookie, because the whole auth design here is bearer-token precisely
   so there is no CSRF surface to reason about. Not localStorage, because a
   panel that can empty a Discord server should not leave a working key on
   disk after the tab is closed. sessionStorage survives a refresh -- which is
   the actual complaint -- and dies with the tab. The server's own sliding
   30-minute expiry still applies on top. */
const TOKEN_KEY = "gio.session";

function saveToken(token) {
  try {
    sessionStorage.setItem(TOKEN_KEY, token);
  } catch (_) {
    /* Private mode, or storage blocked by policy. The panel still works, it
       just forgets on refresh -- not worth an error nobody can act on. */
  }
}

function clearToken() {
  try {
    sessionStorage.removeItem(TOKEN_KEY);
  } catch (_) {
    /* see saveToken */
  }
}

/* ------------------------------------------------------ the owner window */

/* The owner window is this same page, opened by the tray on the PC the bot
   runs on. The tray hands it a one-time ticket in the address; the page
   trades that for a session and a key. The key is what signs the window back
   in after the bot has restarted, which the window itself can ask for.

   Unlike the web panel's token the key is kept on disk, on purpose. It lives
   in the window's own browser profile, inside the bot's data folder, beside
   files worth far more to anybody able to read it. And it is good from this
   PC alone: the server refuses it through any proxy. */
const WINDOW_KEY = "gio.window";

function windowKey() {
  try {
    return localStorage.getItem(WINDOW_KEY) || "";
  } catch (_) {
    return "";
  }
}

function keepWindowKey(key) {
  try {
    localStorage.setItem(WINDOW_KEY, key);
  } catch (_) {
    /* The window still works. It just cannot sign itself back in. */
  }
}

function dropWindowKey() {
  try {
    localStorage.removeItem(WINDOW_KEY);
  } catch (_) {
    /* see keepWindowKey */
  }
}

/* In the fragment for the same reason the Discord grant is: it is never sent
   to a server and never lands in a log. Read once, then wiped. */
function takeWindowTicket() {
  const hash = location.hash || "";
  if (hash.length < 2) return "";
  const ticket = new URLSearchParams(hash.slice(1)).get("window") || "";
  if (ticket) history.replaceState(null, "", location.pathname + location.search);
  return ticket;
}

/* Not api(): these two are what api() itself falls back on, and neither
   carries a session or a server. */
async function windowPost(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  let data = {};
  try {
    data = await res.json();
  } catch (_) {
    /* empty or non-JSON body */
  }
  return { ok: res.ok, data };
}

/* "" when the window is signed in, otherwise what to tell whoever is looking. */
async function openWindow(ticket) {
  let out;
  try {
    out = await windowPost("/api/console/open", { ticket });
  } catch (_) {
    return "The bot is not answering. Open the window again from the tray icon.";
  }
  if (!out.ok || !out.data.token) {
    return out.data.error || "The owner window could not sign in.";
  }
  state.token = out.data.token;
  saveToken(out.data.token);
  if (out.data.key) keepWindowKey(out.data.key);
  return "";
}

/* "ok", "no" (there is no key, or it is no longer good) or "down" (nothing
   answered, so the key is kept for the next try). One at a time: several
   requests find out together that the session is gone. */
let resuming = null;
function resumeWindow() {
  const key = windowKey();
  if (!key) return Promise.resolve("no");
  if (!resuming) {
    resuming = (async () => {
      try {
        const out = await windowPost("/api/console/resume", { key });
        if (out.ok && out.data.token) {
          state.token = out.data.token;
          saveToken(out.data.token);
          return "ok";
        }
        if (out.data.forget) {
          dropWindowKey();
          state.windowLost = true;
        }
        return "no";
      } catch (_) {
        return "down";
      } finally {
        resuming = null;
      }
    })();
  }
  return resuming;
}

/* -------------------------------------------------- when the bot goes away */

/* Ordinary, not an error: the bot restarts for every update, and the owner
   window restarts it on purpose. The page says so and keeps asking. */
const OFFLINE_TEXT = "The bot is not answering. Waiting for it to come back.";

function offlineError() {
  const down = new Error("The bot is not answering. It may be restarting.");
  down.offline = true;
  return down;
}

function setOffline(on, text) {
  state.offline = on;
  if (text) state.offlineText = text;
  if (!on) state.offlineText = "";
  $("offline").hidden = !on;
  $("offline-text").textContent = state.offlineText || OFFLINE_TEXT;
  if (on) {
    const bot = $("chip-bot");
    bot.textContent = "not answering";
    bot.className = "chip chip-danger";
  }
}

/* Everything on the page is from before the bot went away. */
function afterReconnect() {
  setOffline(false);
  setMsg($("owner-power-msg"), "");
  refreshAll().catch(() => {});
  loadView(state.view);
}

let polling = false;
async function pollStatus() {
  if (polling) return;
  polling = true;
  try {
    await refreshStatus();
    if (state.offline) afterReconnect();
  } catch (e) {
    if (e && e.offline && state.token) setOffline(true);
  } finally {
    polling = false;
  }
}

/* After asking for a restart: say why the bot is about to go quiet, and look
   every second instead of every five until it has gone and come back. */
function expectOffline(text) {
  state.offlineText = text;
  let left = 45;
  let wentDown = false;
  const timer = setInterval(() => {
    left -= 1;
    if (state.offline) wentDown = true;
    if (left <= 0 || !state.token || (wentDown && !state.offline)) {
      clearInterval(timer);
      return;
    }
    pollStatus();
  }, 1000);
}

/* ----------------------------------------------------------------- access */

function chip(text, kind) {
  const span = document.createElement("span");
  span.className = `chip ${kind}`;
  span.textContent = text;
  return span;
}

async function refreshUsers() {
  const tbody = $("users-table").querySelector("tbody");
  let data;
  try {
    data = await api("/api/users");
  } catch (e) {
    setMsg($("access-state"), e.message);
    tbody.replaceChildren();
    $("users-empty").hidden = true;
    return;
  }

  setMsg(
    $("access-state"),
    data.require_discord
      ? "Discord sign-in is required to reach this panel."
      : "Discord sign-in is OFF. The password alone gets in from anywhere this panel is reachable.",
    data.require_discord ? "ok" : "error"
  );

  accessState.areas = data.areas || [];
  renderAreaPicker($("new-user-areas"), accessState.areas, DEFAULT_NEW_AREAS);

  tbody.replaceChildren();
  for (const user of data.users) {
    const row = document.createElement("tr");

    // textContent, never innerHTML: these ids come back from the server and
    // are rendered as data, not markup.
    const idCell = document.createElement("td");
    idCell.className = "id-cell";
    idCell.textContent = user.id;
    row.appendChild(idCell);

    const tagCell = document.createElement("td");
    if (user.you) tagCell.appendChild(chip("you", "chip-safe"));
    if (user.owner) tagCell.appendChild(chip("owner", "chip-idle"));
    row.appendChild(tagCell);

    // An owner's areas are not editable, because the server always hands
    // them everything. Saying "every tab" beats listing seven chips that
    // cannot be changed.
    const areaCell = document.createElement("td");
    areaCell.className = "area-cell";
    if (user.owner) {
      const all = document.createElement("span");
      all.className = "muted fine";
      all.textContent = "every tab (owner)";
      areaCell.appendChild(all);
    } else if (!user.areas.length) {
      const none = document.createElement("span");
      none.className = "muted fine";
      none.textContent = "nothing";
      areaCell.appendChild(none);
    } else {
      for (const key of user.areas) {
        areaCell.appendChild(chip(labelForArea(key), key === "wipe" ? "chip-danger" : "chip-plain"));
      }
    }
    row.appendChild(areaCell);

    const actionCell = document.createElement("td");
    actionCell.className = "btn-row";
    // No button at all when it would only ever be refused: an owner's areas,
    // your own access, removing yourself, or emptying the list.
    if (!user.owner && !user.you) {
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "btn btn-ghost btn-sm";
      edit.textContent = "Edit access";
      edit.addEventListener("click", () => editAreas(row, user));
      actionCell.appendChild(edit);
    }
    if (!user.you && data.users.length > 1) {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "btn btn-ghost btn-sm";
      button.textContent = "Remove";
      button.addEventListener("click", () => removeUser(user.id));
      actionCell.appendChild(button);
    }
    row.appendChild(actionCell);

    tbody.appendChild(row);
  }
  $("users-empty").hidden = data.users.length > 0;
}

/* Areas a newly added account starts with: enough to be useful, nothing that
   deletes anything. Wipe, Settings and Access are all deliberate choices. */
const DEFAULT_NEW_AREAS = ["overview", "tickets"];

const accessState = { areas: [] };

function labelForArea(key) {
  const found = accessState.areas.find((a) => a.key === key);
  return found ? found.label : key;
}

function renderAreaPicker(host, areas, ticked) {
  host.textContent = "";
  const chosen = new Set(ticked);
  for (const area of areas) {
    const label = document.createElement("label");
    label.className = "perm";
    if (area.key === "wipe") label.classList.add("perm-risky");

    const box = document.createElement("input");
    box.type = "checkbox";
    box.dataset.area = area.key;
    box.checked = chosen.has(area.key);

    const text = document.createElement("span");
    text.textContent = area.label;

    label.append(box, text);
    host.appendChild(label);
  }
}

function pickedAreas(host) {
  return [...host.querySelectorAll("input[type=checkbox]:checked")].map((b) => b.dataset.area);
}

/* Edits happen in the row itself. An editor below a table is an editor
   nobody can see once the table is long. */
function editAreas(row, user) {
  const areaCell = row.querySelector(".area-cell");
  const actionCell = row.lastElementChild;
  areaCell.textContent = "";
  actionCell.textContent = "";

  const picker = document.createElement("div");
  picker.className = "area-picker";
  renderAreaPicker(picker, accessState.areas, user.areas);
  areaCell.appendChild(picker);

  const save = document.createElement("button");
  save.type = "button";
  save.className = "btn btn-primary btn-sm";
  save.textContent = "Save";
  save.addEventListener("click", async () => {
    setMsg($("access-error"), "");
    save.disabled = true;
    try {
      await api("/api/users/areas", {
        method: "POST",
        body: { discord_user_id: user.id, areas: pickedAreas(picker) },
      });
    } catch (e) {
      setMsg($("access-error"), e.message);
      save.disabled = false;
      return;
    }
    await refreshUsers();
  });

  const cancel = document.createElement("button");
  cancel.type = "button";
  cancel.className = "btn btn-ghost btn-sm";
  cancel.textContent = "Cancel";
  cancel.addEventListener("click", () => {
    refreshUsers().catch(() => {});
  });

  actionCell.append(save, cancel);
}

async function removeUser(id) {
  setMsg($("access-error"), "");
  try {
    await api("/api/users/remove", { method: "POST", body: { discord_user_id: id } });
  } catch (e) {
    setMsg($("access-error"), e.message);
    return;
  }
  await refreshUsers();
}

$("add-user-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setMsg($("access-error"), "");
  const input = $("new-user-id");
  try {
    await api("/api/users", {
      method: "POST",
      body: {
        discord_user_id: input.value.trim(),
        areas: pickedAreas($("new-user-areas")),
      },
    });
  } catch (e) {
    setMsg($("access-error"), e.message);
    return;
  }
  input.value = "";
  await refreshUsers();
});

/* ---------------------------------------------------------------- session */

function startTimers() {
  stopTimers();
  // One poll for server state, one local ticker for the countdowns so they
  // move smoothly without hammering the server.
  timers.status = setInterval(() => {
    if (!document.hidden) pollStatus();
  }, 5000);
  timers.tick = setInterval(tick, 1000);
}

function stopTimers() {
  for (const key of Object.keys(timers)) {
    if (timers[key]) clearInterval(timers[key]);
    timers[key] = null;
  }
}

// Catch up immediately when the tab comes back, rather than waiting out the
// rest of a poll interval on stale numbers.
document.addEventListener("visibilitychange", () => {
  if (!document.hidden && state.token) pollStatus();
});

function endSession() {
  state.token = null;
  state.code = null;
  state.purge = null;
  // Who this was goes with the session: the Owner tab must not outlast it.
  state.you = null;
  stopTimers();
  closeDetail();
  setOffline(false);
  $("app").hidden = true;
  $("login-view").hidden = false;
  $("panel-password").value = "";
  clearToken();
  // The grant was spent when this session was created, so the Discord step
  // has to be walked again. Put the form back the way the server expects.
  state.authGrant = null;
  initAuthUi().catch(() => {});
}

$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setMsg($("login-error"), "");

  try {
    const data = await api("/api/login", {
      method: "POST",
      body: { password: $("panel-password").value, auth: state.authGrant },
    });
    state.token = data.token;
    saveToken(data.token);
    $("panel-password").value = "";
    state.authGrant = null;
  } catch (e) {
    setMsg($("login-error"), e.message);
    // If the grant is what was refused, it is gone or was never good, and
    // leaving an Unlock button that cannot work is just cruel.
    if (/discord/i.test(e.message)) {
      state.authGrant = null;
      await initAuthUi();
    }
    return;
  }

  // Logged in. A failure past this point is a dashboard load problem, not a
  // bad password, and must never be reported as one.
  await enterPanel();
});

$("server-select").addEventListener("change", async (event) => {
  const chosen = event.target.value;
  try {
    await selectServer(chosen);
  } catch (err) {
    // Put the dropdown back where it was: pretending the switch worked while
    // the panel still shows the old server's settings is the worst outcome.
    event.target.value = state.serverId || "";
    setMsg($("config-msg"), err.message, "error");
  }
});

$("logout").addEventListener("click", async () => {
  // Logging the owner window out is for good: its key goes too, so it does
  // not sign itself straight back in.
  const windowed = !!(state.you && state.you.console);
  try {
    await api(windowed ? "/api/console/close" : "/api/logout", { method: "POST" });
  } catch (_) {
    /* going away regardless */
  }
  if (windowed) dropWindowKey();
  endSession();
  if (windowed) {
    setMsg(
      $("login-error"),
      "The owner window is signed out. Open it again from the tray icon to get back in."
    );
  }
});

/* ----------------------------------------------------------------- status */

async function refreshStatus() {
  const s = await api("/api/status", { quiet: true });
  if (s.you) {
    state.you = s.you;
    state.areas = new Set(s.you.areas || []);
    applyAreas();
  }
  $("chip-window").hidden = !(s.you && s.you.console);
  state.gates = s.gates;
  state.guild = s.guild;
  renderServers(s);

  const bot = $("chip-bot");
  bot.textContent = s.bot_user
    ? `${s.bot_user}${s.latency_ms != null ? ` - ${s.latency_ms} ms` : ""}`
    : "bot offline";
  bot.className = s.bot_user ? "chip chip-ok" : "chip chip-danger";
  const version = $("topbar-version");
  version.textContent = s.version ? `v${s.version}` : "";
  version.hidden = !s.version;

  // Flags any OTHER server left armed. Easy to arm a test server, switch
  // away, and forget -- and an armed server is one password from empty.
  const elsewhere = (s.servers || []).filter(
    (row) => row.armed && row.id !== state.serverId
  );
  const warn = $("chip-elsewhere");
  if (warn) {
    warn.hidden = elsewhere.length === 0;
    warn.className = "chip chip-danger";
    warn.textContent =
      elsewhere.length === 1
        ? `${elsewhere[0].name} is armed`
        : `${elsewhere.length} other servers armed`;
  }

  state.counts = s.counts || {};
  renderStats(s);
  renderCounts();
  renderGates(s.gates);
  renderPrereqs(s.gates);

  // Keep a local copy so the expiry clock can run between polls.
  state.purge = s.purge_request
    ? { ...s.purge_request, fetchedAt: Date.now() / 1000 }
    : null;
  renderPurgeRequest();

  state.vote = s.purge_vote ? { ...s.purge_vote, fetchedAt: Date.now() / 1000 } : null;
  renderVote();

  renderSteps();
  $("cancel").hidden = !s.wipe_running;
}

function renderServers(s) {
  state.servers = s.servers || [];
  const select = $("server-select");
  if (!select) return;

  // First poll of a session: adopt whatever the server reports as selected.
  if (!state.serverId) {
    state.serverId =
      (s.guild && s.guild.id) || (state.servers[0] && state.servers[0].id) || null;
  }

  // Rebuilt only when something actually changed. Replacing the options on
  // every 5s poll would close the dropdown under the pointer mid-click.
  const signature = state.servers
    .map((r) => `${r.id}:${r.label || r.name}:${r.armed}:${r.present}`)
    .join("|");
  if (select.dataset.signature !== signature) {
    select.dataset.signature = signature;
    select.innerHTML = "";
    for (const row of state.servers) {
      const opt = document.createElement("option");
      opt.value = row.id; // string: never Number() a snowflake
      const marks = [];
      if (row.armed) marks.push("ARMED");
      if (!row.present) marks.push("not connected");
      opt.textContent =
        (row.label || row.name) + (marks.length ? ` - ${marks.join(", ")}` : "");
      select.append(opt);
    }
  }
  if (state.serverId) select.value = state.serverId;
  select.hidden = state.servers.length === 0;
}

async function selectServer(id) {
  if (!id || id === state.serverId) return;
  state.serverId = String(id);
  // Both are tied to the server they were made for: a step 2 code is minted
  // per server, and the channel and role lists are that server's own.
  state.code = null;
  state.guildData = null;
  // Roles and members belong to the server they were listed from. Keeping
  // them would show one server's roles while acting on another's.
  roleState.roles = [];
  roleState.member = null;
  permState.loaded = false;
  setMsg($("role-new-msg"), "");
  $("member-roles").hidden = true;
  $("member-browse").hidden = false;
  await refreshStatus();
  if (maySee("settings") || maySee("wipe") || maySee("security")) await refreshConfig();
  if (state.view === "roles") await refreshRoles();
  // The bot's name and look are the selected server's own.
  brandState.data = null;
  if (state.view === "settings" && maySee("settings")) await refreshBrand({ quiet: true });
  // The queues and the builders belong to the server they were read from.
  await Promise.allSettled([
    maySee("tickets") ? refreshTickets({ builder: true }) : null,
    maySee("applications") ? refreshApplications({ builder: true }) : null,
    maySee("security") ? refreshSecurity({ quiet: true }) : null,
  ]);
  if (state.view === "owner" && maySee("owner")) {
    await fillOwnerChannels();
    renderOwner();
    // Staff data and the layout are one server's, like the channels above.
    await refreshOwnerData({ quiet: true }).catch(() => {});
    await refreshOwnerLayout({ quiet: true }).catch(() => {});
  }
}

function renderStats(s) {
  const tiles = [
    // The full bot name lives in the topbar chip. Putting it in the tile too
    // made a 30-character value wrap four lines deep and stretch the row.
    ["Bot", s.bot_user ? "online" : "offline", s.bot_user || "not connected"],
    ["Server", s.guild ? s.guild.name : "not resolved", s.guild ? s.guild.id : "pick one above"],
    ["Text channels", s.guild ? s.guild.text_channels : "-", ""],
    ["Members", s.guild && s.guild.members != null ? s.guild.members : "-", ""],
    ["Wipe", s.gates.armed ? "ARMED" : s.gates.enabled ? "standing by" : "disabled", s.gates.mode ? `mode: ${s.gates.mode}` : ""],
    ["Job", s.wipe_running ? "running" : "idle", ""],
  ];
  // Only present for an account that may open those tabs. The fourth entry
  // makes the tile a shortcut to its tab.
  const counts = s.counts || {};
  if (counts.tickets_open != null) {
    tiles.push(["Open tickets", counts.tickets_open, "", "tickets"]);
  }
  if (counts.applications_pending != null) {
    tiles.push(["Applications waiting", counts.applications_pending, "", "applications"]);
  }
  if (counts.lockdown) {
    tiles.push(["Lockdown", "on", "the server is locked down", "security"]);
  }
  const latency = s.latency_ms != null ? `${s.latency_ms} ms` : "";
  if (latency) tiles[0][2] = `${tiles[0][2]} - ${latency}`;

  const grid = $("stat-grid");
  // Build once, then write text in place. Rebuilding this DOM every 5s
  // churned nodes and made the numbers flicker.
  if (grid.children.length !== tiles.length) {
    grid.innerHTML = "";
    for (const _ of tiles) {
      const cell = document.createElement("div");
      cell.className = "stat";
      cell.innerHTML =
        '<span class="stat-label"></span><span class="stat-value"></span><span class="stat-sub"></span>';
      grid.append(cell);
    }
  }
  tiles.forEach(([label, value, sub, go], i) => {
    const cell = grid.children[i];
    cell.dataset.go = go || "";
    cell.classList.toggle("stat-link", Boolean(go));
    cell.querySelector(".stat-label").textContent = label;
    setStatValue(cell.querySelector(".stat-value"), value);
    const subEl = cell.querySelector(".stat-sub");
    subEl.textContent = sub;
    subEl.hidden = !sub;
  });
}

function renderGates(g) {
  // "danger" marks a switch that being ON makes a wipe possible; "on" marks
  // one that being on is protective.
  const rows = [
    ["enabled", g.enabled, g.enabled ? "danger" : ""],
    ["armed", g.armed, g.armed ? "danger" : ""],
    ["forced dry run", g.dry_run, g.dry_run ? "on" : "warn"],
    ["discord trigger", g.allow_discord_trigger, g.allow_discord_trigger ? "warn" : ""],
    ["archiving", g.archive_before_wipe, g.archive_before_wipe ? "on" : "warn"],
    ["wipe password set", g.wipe_password_set, g.wipe_password_set ? "on" : "warn"],
    ["phrase set", g.confirm_phrase_set, g.confirm_phrase_set ? "on" : "warn"],
    // null, not false: this one is a value, not a yes/no flag. Passing false
    // here rendered it as "mode: purge: no".
    [`mode: ${g.mode}`, null, ""],
  ];

  const box = $("gates");
  box.innerHTML = "";
  for (const [label, value, kind] of rows) {
    const el = document.createElement("span");
    el.className = `badge ${kind}`.trim();
    el.textContent = value === null ? label : `${label}: ${value ? "yes" : "no"}`;
    box.append(el);
  }
}

/* What has to be true before step 1 is even worth attempting. */
function prereqs(g) {
  return [
    ["wipe.enabled", g.enabled],
    ["dry run off", !g.dry_run],
    ["wipe password", g.wipe_password_set],
    ["confirm phrase", g.confirm_phrase_set],
  ];
}

function renderPrereqs(g) {
  const items = prereqs(g);
  const box = $("prereqs");
  box.innerHTML = "";
  for (const [label, ok] of items) {
    const el = document.createElement("span");
    el.className = `badge ${ok ? "on" : "danger"}`;
    el.textContent = `${ok ? "" : "missing: "}${label}`;
    box.append(el);
  }
  if (items.every(([, ok]) => ok)) {
    const el = document.createElement("span");
    el.className = "badge on";
    el.textContent = "ready to arm";
    box.append(el);
  }
}

/* ------------------------------------------------------------ the stepper */

function codeLive() {
  return Boolean(state.code) && state.code.expiresAt > Date.now() / 1000;
}

function setStep(n, cls, label) {
  const el = $(`step-${n}`);
  el.className = `step${n === 3 ? " is-final" : ""} ${cls}`;
  $(`step-${n}-state`).textContent = label;
  for (const control of el.querySelectorAll("input, button")) {
    control.disabled = cls === "is-locked";
  }
}

function renderSteps() {
  const g = state.gates;
  if (!g) return;

  const ready = prereqs(g).every(([, ok]) => ok);

  if (!ready) {
    setStep(1, "is-locked", "Blocked");
  } else if (g.armed) {
    setStep(1, "is-done", "Armed");
  } else {
    setStep(1, "is-active", "To do");
  }
  // Disarm stays usable whenever something is armed, even if a prerequisite
  // was switched off afterwards: you must always be able to stand down.
  $("disarm").disabled = !g.armed;

  // A prerequisite can be switched off after arming, and the server refuses
  // to mint a code in that state. Lock the step rather than offer a button
  // that is guaranteed to come back refused.
  if (!ready || !g.armed) {
    setStep(2, "is-locked", "Locked");
  } else if (codeLive()) {
    setStep(2, "is-done", "Code live");
  } else {
    setStep(2, "is-active", "To do");
  }

  if (ready && g.armed && codeLive()) {
    setStep(3, "is-active", "Ready");
  } else {
    setStep(3, "is-locked", "Locked");
  }
}

/* One ticker drives every countdown on the page. */
function tick() {
  if (state.code) {
    const left = state.code.expiresAt - Date.now() / 1000;
    if (left <= 0) {
      state.code = null;
      $("code-out").hidden = true;
      $("code-timer").hidden = true;
      $("exec-code").value = "";
      setMsg($("code-msg"), "That code expired. Generate another one.");
      renderSteps();
    } else {
      $("code-timer").hidden = false;
      $("code-timer").textContent = `expires in ${clock(left)}`;
    }
  }

  if (state.purge && state.purge.live) {
    const left = state.purge.seconds_left - (Date.now() / 1000 - state.purge.fetchedAt);
    if (left <= 0) {
      state.purge.live = false;
      renderPurgeRequest();
    } else {
      $("purge-timer").textContent = `expires in ${clock(left)}`;
    }
  }

  if (state.vote && state.vote.live) {
    const left = state.vote.seconds_left - (Date.now() / 1000 - state.vote.fetchedAt);
    if (left <= 0) {
      // The server has the real verdict; this just stops the clock until the
      // next poll brings the outcome back.
      state.vote.live = false;
      renderVote();
    } else {
      $("vote-chip").textContent = `voting - ${clock(left)} left`;
    }
  }

  tickTimes();
}

/* --------------------------------------------------------------- the wipe */

function showJob(text, kind) {
  $("wipe-out").textContent = text;
  const chip = $("job-chip");
  chip.textContent = kind || "idle";
  chip.className = `chip chip-${
    kind === "running" ? "warn" : kind === "error" ? "danger" : kind === "done" ? "ok" : "idle"
  }`;
}

function renderReport(report) {
  const lines = [report.summary || "", ""];
  for (const channel of report.channels || []) {
    if (channel.skipped_reason) {
      lines.push(`  skip   #${channel.name}  (${channel.skipped_reason})`);
    } else if (channel.error) {
      lines.push(`  error  #${channel.name}  ${channel.error}`);
    } else if (report.dry_run) {
      const n = String(channel.counted).padStart(6);
      lines.push(`  ${n}${channel.counted_is_floor ? "+" : " "}  #${channel.name}`);
    } else {
      lines.push(`  ${String(channel.deleted).padStart(6)}   #${channel.name}`);
    }
  }
  return lines.join("\n");
}

function stopJobPolling() {
  if (timers.job) clearInterval(timers.job);
  timers.job = null;
  $("cancel").hidden = true;
}

// A wipe can run for hours, so the server runs it as a background job and we
// poll. Closing this tab does not stop it; the stop button does.
function startJobPolling() {
  if (timers.job) return;
  $("cancel").hidden = false;

  const poll = async () => {
    let job;
    try {
      job = await api("/api/wipe/progress", { quiet: true });
    } catch (e) {
      showJob(e.message, "error");
      stopJobPolling();
      return;
    }

    const elapsed = job.elapsed ? `${Math.round(job.elapsed)}s elapsed` : "";
    let head;
    if (job.running) head = `${job.kind} running, ${elapsed}`;
    else if (!job.kind) head = "No job has run yet.";
    else head = `${job.kind} finished, ${elapsed}`;

    if (job.report) showJob(`${head}\n\n${renderReport(job.report)}`, job.running ? "running" : "done");
    else if (job.error) showJob(`${head}\n\n${job.error}`, "error");
    else showJob([head, "", ...(job.lines || [])].join("\n"), job.running ? "running" : "done");

    if (!job.running) {
      stopJobPolling();
      await refreshStatus().catch(() => {});
    }
  };

  timers.job = setInterval(() => poll().catch(() => {}), 1500);
  poll().catch(() => {});
}

$("dryrun").addEventListener("click", async () => {
  showJob("Starting dry run...", "running");
  try {
    await api("/api/wipe/dryrun", { method: "POST" });
    startJobPolling();
  } catch (e) {
    showJob(`Refused: ${e.message}`, "error");
  }
});

$("cancel").addEventListener("click", async () => {
  try {
    await api("/api/wipe/cancel", { method: "POST" });
  } catch (e) {
    showJob(e.message, "error");
  }
});

/* Step 1 */
$("arm-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const password = $("arm-password").value;
  $("arm-password").value = "";
  try {
    await api("/api/wipe/arm", { method: "POST", body: { panel_password: password } });
    setMsg($("code-msg"), "");
    await refreshStatus();
  } catch (e) {
    showJob(`Refused: ${e.message}`, "error");
    showView("wipe");
  }
});

$("disarm").addEventListener("click", async () => {
  try {
    await api("/api/wipe/disarm", { method: "POST" });
    state.code = null;
    $("code-out").hidden = true;
    $("code-timer").hidden = true;
    $("exec-code").value = "";
    await refreshStatus();
    showJob("Disarmed. Nothing is armed and no code is live.", "idle");
  } catch (e) {
    showJob(e.message, "error");
  }
});

/* Step 2 */
$("confirm-code").addEventListener("click", async () => {
  setMsg($("code-msg"), "");
  try {
    const data = await api("/api/wipe/confirm-code", { method: "POST" });
    state.code = { value: data.code, expiresAt: data.expires_at };
    const out = $("code-out");
    out.hidden = false;
    out.textContent = data.code;
    // Deliberately not filled into step 3 for you. Retyping it is the
    // point: it is the last deliberate act before something irreversible.
    $("exec-code").value = "";
    tick();
    renderSteps();
  } catch (e) {
    setMsg($("code-msg"), e.message);
  }
});

/* Step 3 */
$("execute-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = {
    wipe_password: $("exec-password").value,
    confirm_phrase: $("exec-phrase").value,
    guild_name: $("exec-guild").value,
    code: $("exec-code").value.trim(),
  };
  // Clear the secrets whatever happens next. A refused attempt must not
  // leave the wipe password sitting in a box.
  $("exec-password").value = "";
  $("exec-phrase").value = "";
  setMsg($("exec-msg"), "");

  try {
    await api("/api/wipe/execute", { method: "POST", body });
    // The code is spent now, however the run goes.
    state.code = null;
    $("code-out").hidden = true;
    $("code-timer").hidden = true;
    $("exec-guild").value = "";
    $("exec-code").value = "";
    showJob("Wipe started.", "running");
    startJobPolling();
    await refreshStatus().catch(() => {});
  } catch (e) {
    setMsg($("exec-msg"), `Refused: ${e.message}`);
  }
});

/* The separate Discord-trigger code. */
$("discord-code-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  setMsg($("discord-code-msg"), "");
  const password = $("discord-code-password").value;
  $("discord-code-password").value = "";
  try {
    const data = await api("/api/wipe/code", {
      method: "POST",
      body: { wipe_password: password },
    });
    const out = $("discord-code-out");
    out.hidden = false;
    out.textContent = data.code;
  } catch (e) {
    $("discord-code-out").hidden = true;
    setMsg($("discord-code-msg"), e.message);
  }
});

/* ------------------------------------------------------- moderator votes */

const VOTE_WORDS = {
  pending: ["voting", "warn"],
  passed: ["passed", "danger"],
  failed: ["denied", "ok"],
  expired: ["timed out", "ok"],
};

function renderVote() {
  const v = state.vote;
  const card = $("vote-card");
  if (!v) {
    card.hidden = true;
    return;
  }
  card.hidden = false;

  const [word, tone] = VOTE_WORDS[v.status] || [v.status, "idle"];
  const chip = $("vote-chip");
  chip.className = `chip chip-${tone}`;
  chip.textContent = v.live ? `${word} - ${clock(v.seconds_left)} left` : word;

  // A passed vote is the dangerous outcome here, not the failed one: it is
  // what puts a wipe request in front of you.
  card.className = v.status === "passed" ? "card card-danger" : "card";

  $("vote-summary").textContent = v.live
    ? `${v.requester_name} asked for a wipe. The moderators are voting on whether to put it to you. Nothing is deleted by this vote.`
    : `${v.requester_name}'s request was ${word} by the moderators.`;

  const pct = v.eligible ? Math.min(100, Math.round((v.accepts / v.eligible) * 100)) : 0;
  const fill = $("vote-fill");
  fill.style.width = `${pct}%`;
  fill.className = v.accepts >= v.needed ? "is-met" : "";
  $("vote-tally").textContent = v.tally;
}

/* -------------------------------------------------------- purge requests */

function renderPurgeRequest() {
  const pr = state.purge;
  const card = $("purge-card");
  const form = $("purge-form");
  const summary = $("purge-summary");
  const timer = $("purge-timer");

  if (!pr) {
    card.hidden = true;
    return;
  }
  card.hidden = false;

  if (pr.live) {
    card.className = "card card-alert";
    form.hidden = false;
    timer.hidden = false;
    timer.className = "chip chip-danger";
    timer.textContent = `expires in ${clock(pr.seconds_left)}`;
    summary.textContent =
      `${pr.requester_name} used /purge and is asking for every channel to be wiped. ` +
      (pr.reason ? `Reason given: "${pr.reason}". ` : "No reason was given. ") +
      "Approving arms the wipe and starts it immediately.";
    return;
  }

  card.className = "card";
  form.hidden = true;
  timer.hidden = true;
  setMsg($("purge-msg"), "");
  const [verb, consequence] = PURGE_OUTCOMES[pr.status] || [pr.status, ""];
  const when = pr.decided_at ? new Date(pr.decided_at * 1000).toLocaleTimeString() : null;
  summary.textContent =
    `Last purge request, from ${pr.requester_name}, was ${verb}` +
    (when ? ` at ${when}` : "") +
    `. ${consequence}`;
}

$("purge-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const body = {
    wipe_password: $("purge-password").value,
    confirm_phrase: $("purge-phrase").value,
    guild_name: $("purge-guild").value,
  };
  $("purge-password").value = "";
  $("purge-phrase").value = "";
  $("purge-guild").value = "";
  setMsg($("purge-msg"), "");

  try {
    await api("/api/purge/approve", { method: "POST", body });
    showJob("Purge approved. The wipe is starting.", "running");
    startJobPolling();
    await refreshStatus().catch(() => {});
    showView("wipe");
  } catch (e) {
    setMsg($("purge-msg"), `Refused: ${e.message}`);
  }
});

$("purge-deny").addEventListener("click", async () => {
  try {
    await api("/api/purge/deny", { method: "POST" });
    setMsg($("purge-msg"), "");
    await refreshStatus();
  } catch (e) {
    setMsg($("purge-msg"), e.message);
  }
});

/* ---------------------------------------------------------------- config */

/* Where each group of settings is drawn. A field with no tab belongs to
   Settings; the rest sit in the tab for the thing they change. */
const CONFIG_HOSTS = {
  settings: "config-form",
  wipe: "wipe-config-form",
  tickets: "tickets-config-form",
  applications: "apps-config-form",
  staff: "staff-config-form",
  security: "security-config-form",
};

async function refreshConfig() {
  const cfg = await api("/api/config");
  state.config = cfg;

  // Real pickers need the server's channels and roles. Without a resolved
  // guild every picker falls back to a plain id box, so the panel is still
  // usable before guild_id is set.
  try {
    state.guildData = await api("/api/guild");
  } catch (_) {
    state.guildData = null;
  }

  for (const id of Object.values(CONFIG_HOSTS)) $(id).innerHTML = "";

  // One fieldset per (tab, group), in the order the table lists them.
  const sections = [];
  for (const field of FIELDS) {
    const key = `${field.tab || "settings"}|${field.group}`;
    if (!sections.includes(key)) sections.push(key);
  }

  for (const key of sections) {
    const [tab, group] = key.split("|");
    const form = $(CONFIG_HOSTS[tab]);
    const set = document.createElement("fieldset");
    set.className = "config-group";
    const legend = document.createElement("legend");
    legend.textContent = group;
    set.append(legend);

    for (const field of FIELDS.filter((f) => (f.tab || "settings") === tab && f.group === group)) {
      const row = document.createElement("div");
      row.className = "config-row";

      const label = document.createElement("label");
      label.textContent = field.label;
      label.htmlFor = `cfg:${field.path}`;
      const path = document.createElement("span");
      path.className = "config-path";
      path.textContent = field.path;
      label.append(path);
      // Says plainly whether editing this touches one server or all of them.
      const scope = document.createElement("span");
      scope.className =
        field.scope === "server" ? "config-scope is-server" : "config-scope is-shared";
      scope.textContent = field.scope === "server" ? "this server" : "all servers";
      label.append(scope);
      if (field.hint) {
        const hint = document.createElement("span");
        hint.className = "config-hint";
        hint.textContent = field.hint;
        label.append(hint);
      }

      // Per-server values come from the flattened guild_config the server
      // sends for the current selection, not from the shared tree.
      const value =
        field.scope === "server"
          ? (cfg.guild_config || {})[field.path]
          : dig(cfg, field.path);
      const control = buildControl(field, value);
      if (control.wide) row.classList.add("wide");
      if (field.type === "bool") row.classList.add("inline");
      row.append(label, control.el);
      set.append(row);
    }
    form.append(set);
  }
}

function optionsFor(field) {
  if (!state.guildData) return null;
  if (field.type === "category") return state.guildData.categories;
  if (field.type === "channel" || field.type === "channels") return state.guildData.channels;
  if (field.type === "roles") return state.guildData.roles;
  return null;
}

function buildControl(field, value) {
  const items = optionsFor(field);

  // One-of picker: a select of categories or channels.
  if (items && (field.type === "category" || field.type === "channel")) {
    const select = document.createElement("select");
    select.id = `cfg:${field.path}`;
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "(none)";
    select.append(blank);
    for (const item of items) {
      const opt = document.createElement("option");
      opt.value = item.id;
      const prefix = field.type === "channel" ? "#" : "";
      const where = item.category ? ` [${item.category}]` : "";
      const blind = item.visible === false ? "  (bot cannot see)" : "";
      opt.textContent = `${prefix}${item.name}${where}${blind}`;
      if (value != null && String(value) === item.id) opt.selected = true;
      select.append(opt);
    }
    return { el: select, wide: false };
  }

  // Many-of picker: a scrollable checkbox list.
  if (items && (field.type === "channels" || field.type === "roles")) {
    const chosen = new Set((Array.isArray(value) ? value : []).map(String));
    const box = document.createElement("div");
    box.className = "picker";
    box.id = `cfg:${field.path}`;
    box.dataset.kind = "multi";
    for (const item of items) {
      const line = document.createElement("label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = item.id;
      cb.checked = chosen.has(item.id);
      const text = document.createElement("span");
      text.textContent = (field.type === "channels" ? "#" : "@") + item.name;
      const meta = document.createElement("span");
      meta.className = "meta";
      if (field.type === "roles") {
        meta.textContent = [item.admin ? "admin" : "", item.bot ? "bot" : ""]
          .filter(Boolean)
          .join(" ");
      } else if (item.visible === false) {
        meta.textContent = "bot cannot see";
      } else if (item.category) {
        meta.textContent = item.category;
      }
      line.append(cb, text, meta);
      box.append(line);
    }
    return { el: box, wide: true };
  }

  if (field.type === "bool") {
    const input = document.createElement("input");
    input.type = "checkbox";
    input.checked = Boolean(value);
    input.id = `cfg:${field.path}`;
    return { el: input, wide: false };
  }

  if (field.type === "select") {
    const select = document.createElement("select");
    select.id = `cfg:${field.path}`;
    for (const option of field.options) {
      const opt = document.createElement("option");
      opt.value = option;
      opt.textContent = option;
      if (option === value) opt.selected = true;
      select.append(opt);
    }
    return { el: select, wide: false };
  }

  if (field.type === "textarea") {
    const area = document.createElement("textarea");
    area.id = `cfg:${field.path}`;
    area.rows = 3;
    area.value = value == null ? "" : value;
    return { el: area, wide: true };
  }

  if (field.type === "colour") {
    const colour = document.createElement("input");
    colour.type = "color";
    colour.id = `cfg:${field.path}`;
    colour.value = /^#[0-9a-f]{6}$/i.test(String(value || "")) ? value : "#5b7cfa";
    return { el: colour, wide: false };
  }

  const input = document.createElement("input");
  input.id = `cfg:${field.path}`;
  if (field.type === "idlist" || field.type === "channels" || field.type === "roles") {
    input.type = "text";
    input.placeholder = "comma separated ids";
    input.value = Array.isArray(value) ? value.join(", ") : "";
  } else if (field.type === "number") {
    input.type = "number";
    input.value = value == null ? "" : value;
  } else {
    input.type = "text";
    input.value = value == null ? "" : value;
  }
  return { el: input, wide: false };
}

async function collectUpdates(fields) {
  const updates = {};

  for (const field of fields) {
    const el = $(`cfg:${field.path}`);
    if (!el) continue;

    if (field.type === "bool") {
      updates[field.path] = el.checked;
    } else if (el.dataset && el.dataset.kind === "multi") {
      updates[field.path] = [...el.querySelectorAll("input[type=checkbox]")]
        .filter((cb) => cb.checked)
        .map((cb) => cb.value);
    } else if (field.type === "number") {
      updates[field.path] = el.value === "" ? 0 : Number(el.value);
    } else if (field.type === "idlist" || field.type === "channels" || field.type === "roles") {
      // Snowflakes stay strings. Number() would silently round a 19-digit id.
      updates[field.path] = el.value
        .split(",")
        .map((part) => part.trim())
        .filter(Boolean);
    } else if (field.type === "id" || field.type === "channel" || field.type === "category") {
      const raw = el.value.trim();
      updates[field.path] = raw === "" ? null : raw;
    } else {
      updates[field.path] = el.value;
    }
  }

  return updates;
}

/* Two Save buttons now, one per tab, each sending only its own settings.
   Sending the lot from either button would mean a person with Wipe but not
   Settings got a 403 for touching a field they cannot even see. */
async function saveFields(fields, msgId) {
  const msg = $(msgId);
  setMsg(msg, "Saving...", "ok");
  try {
    await api("/api/config", {
      method: "POST",
      body: { updates: await collectUpdates(fields) },
    });
    setMsg(msg, "Saved.", "ok");
    toast("Settings saved.");
    await refreshStatus();
  } catch (e) {
    setMsg(msg, e.message, "error");
    toast(e.message, "error");
  }
}

const WIPE_FIELDS = FIELDS.filter((f) => f.tab === "wipe");
const OTHER_FIELDS = FIELDS.filter((f) => !f.tab);
const TICKET_FIELDS = FIELDS.filter((f) => f.tab === "tickets");
const APP_FIELDS = FIELDS.filter((f) => f.tab === "applications");
const STAFF_FIELDS = FIELDS.filter((f) => f.tab === "staff");
const SECURITY_FIELDS = FIELDS.filter((f) => f.tab === "security");

$("config-save").addEventListener("click", () => {
  saveFields(OTHER_FIELDS, "config-msg").catch(() => {});
});
$("wipe-config-save").addEventListener("click", () => {
  saveFields(WIPE_FIELDS, "wipe-config-msg").catch(() => {});
});
$("wipe-config-reload").addEventListener("click", () => {
  setMsg($("wipe-config-msg"), "");
  refreshConfig().catch(() => {});
});

$("config-reload").addEventListener("click", async () => {
  const msg = $("config-msg");
  setMsg(msg, "Reloading...", "ok");
  try {
    await refreshConfig();
    setMsg(msg, "Reloaded from disk.", "ok");
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

/* The ticket queue, the application queue and the audit feed are further
   down, in the section that begins "Tickets, applications, the audit feed". */

/* ------------------------------------------------------------------ boot */

async function refreshAll() {
  await refreshStatus();

  // If a job was already running before this tab opened, attach to it.
  try {
    const job = await api("/api/wipe/progress");
    if (job.running) startJobPolling();
  } catch (_) {
    /* non-fatal */
  }

  // Each of these sits behind an area this account may not have. One being
  // refused must not stop the others loading.
  if (maySee("settings") || maySee("wipe") || maySee("security")) {
    try {
      await refreshConfig();
    } catch (_) {
      /* the tab says so itself when it is opened */
    }
  }
  await Promise.allSettled([
    maySee("tickets") ? refreshTickets({ builder: true }) : null,
    maySee("applications") ? refreshApplications({ builder: true }) : null,
    maySee("staff") ? refreshStaff() : null,
    maySee("security") ? refreshSecurity() : null,
    maySee("audit") ? refreshAudit() : null,
  ]);
  moveInk();
}


/* Shared by a fresh login and a restored one, so the two cannot drift. */
async function enterPanel() {
  $("login-view").hidden = true;
  $("app").hidden = false;
  moveInk();
  try {
    await refreshAll();
  } catch (e) {
    showJob(`Logged in, but loading panel data failed: ${e.message}`, "error");
  }
  startTimers();
}

async function boot() {
  // A window opened for one tab dragged out of the main one.
  state.torn = takeTornTab();
  if (state.torn) enterTornMode();
  else tellWindows({ type: "who" });

  // The owner window arrives with a one-time ticket in its address.
  const ticket = takeWindowTicket();
  let trouble = "";
  if (ticket) {
    trouble = await openWindow(ticket);
    if (!trouble) {
      await enterPanel();
      return;
    }
  }

  let saved = null;
  try {
    saved = sessionStorage.getItem(TOKEN_KEY);
  } catch (_) {
    /* see saveToken */
  }

  if (saved) {
    state.token = saved;
    try {
      // The cheapest call that proves the token is still good. If the account
      // was dropped from the list, or the bot restarted, this is where we
      // find out -- and api() has already cleared up after a 401.
      await api("/api/status");
      await enterPanel();
      return;
    } catch (_) {
      state.token = null;
      clearToken();
    }
  }

  // The owner window, reopened or reloaded with nothing but its key.
  if ((await resumeWindow()) === "ok") {
    await enterPanel();
    return;
  }
  await initAuthUi();
  if (trouble) setMsg($("login-error"), trouble);
}



/* ------------------------------------------------------------------ roles */

const roleState = { roles: [], canManage: false, member: null, timer: null };

async function refreshRoles() {
  setMsg($("roles-error"), "");
  try {
    const data = await api("/api/roles");
    roleState.roles = data.roles;
    roleState.canManage = data.can_manage;
    $("roles-bot").textContent = data.bot_role
      ? `bot's highest role: ${data.bot_role}`
      : "";
    const reachable = data.roles.filter((r) => r.assignable).length;
    let trouble = "";
    if (!data.can_manage) {
      trouble =
        "The bot does not have Manage Roles in this server, so nothing here can be changed.";
    } else if (data.roles.length && !reachable) {
      // Discord's rule: a bot can only touch roles below its own. A bot sitting
      // at the bottom of the list can touch nothing, and no permission fixes
      // that -- only moving the role does.
      trouble =
        `Every role in this server sits at or above the bot's own role` +
        (data.bot_role ? ` ('${data.bot_role}')` : "") +
        ", so it cannot hand out any of them. In Server Settings then Roles, " +
        "drag the bot's role above the ones it should manage. This is " +
        "Discord's rule and no permission gets around it.";
    }
    setMsg($("roles-state"), trouble, "error");
  } catch (e) {
    setMsg($("roles-error"), e.message);
    return;
  }
  await refreshPermissions();
  await searchMembers();
  if (roleState.member) renderMemberRoles();
}

async function searchMembers() {
  const query = $("member-search").value.trim();
  let data;
  try {
    data = await api(`/api/members${query ? `?q=${encodeURIComponent(query)}` : ""}`);
  } catch (e) {
    setMsg($("roles-error"), e.message);
    return;
  }

  const tbody = $("members-table").querySelector("tbody");
  tbody.replaceChildren();
  for (const member of data.members) {
    const row = document.createElement("tr");

    const who = document.createElement("td");
    // textContent: a display name is whatever the user set it to, and it is
    // rendered here as text, never as markup.
    who.textContent = member.name;
    if (member.bot) who.appendChild(chip("bot", "chip-idle"));
    row.appendChild(who);

    const count = document.createElement("td");
    count.textContent = String(member.roles.length);
    row.appendChild(count);

    const action = document.createElement("td");
    const button = document.createElement("button");
    button.type = "button";
    button.className = "btn btn-ghost btn-sm";
    button.textContent = "Manage";
    button.addEventListener("click", () => {
      roleState.member = member;
      renderMemberRoles();
      $("member-roles").scrollIntoView({ behavior: "smooth", block: "nearest" });
    });
    action.appendChild(button);
    row.appendChild(action);

    tbody.appendChild(row);
  }
  $("members-empty").hidden = data.members.length > 0;
}

function renderMemberRoles() {
  const member = roleState.member;
  if (!member) {
    $("member-roles").hidden = true;
    $("member-browse").hidden = false;
    return;
  }
  // The member list runs to 60 rows. Leaving it in place put this panel so
  // far down the page that clicking Manage looked like it did nothing at
  // all, so the list steps aside while one member is open.
  $("member-roles").hidden = false;
  $("member-browse").hidden = true;
  $("member-roles-title").textContent = `Roles for ${member.name}`;

  const held = new Set(member.roles);
  const tbody = $("role-table").querySelector("tbody");
  tbody.replaceChildren();

  for (const role of roleState.roles) {
    const row = document.createElement("tr");

    const name = document.createElement("td");
    const dot = document.createElement("span");
    dot.className = "role-dot";
    if (role.colour) dot.style.background = role.colour;
    name.appendChild(dot);
    name.appendChild(document.createTextNode(role.name));
    row.appendChild(name);

    const perms = document.createElement("td");
    for (const perm of role.risky) {
      perms.appendChild(chip(perm.replace(/_/g, " "), "chip-danger"));
    }
    if (!role.risky.length) {
      const none = document.createElement("span");
      none.className = "muted fine";
      none.textContent = "nothing notable";
      perms.appendChild(none);
    }
    row.appendChild(perms);

    const action = document.createElement("td");
    if (!role.assignable) {
      // Say why rather than showing a button that can only fail.
      const why = document.createElement("span");
      why.className = "muted fine";
      why.textContent = role.blocked;
      action.appendChild(why);
    } else {
      const has = held.has(role.id);
      const button = document.createElement("button");
      button.type = "button";
      button.className = has ? "btn btn-ghost btn-sm" : "btn btn-primary btn-sm";
      button.textContent = has ? "Remove" : "Add";
      button.addEventListener("click", () => changeRole(role, has ? "remove" : "add"));
      action.appendChild(button);
    }
    row.appendChild(action);

    tbody.appendChild(row);
  }
}

async function changeRole(role, action) {
  setMsg($("roles-error"), "");
  const member = roleState.member;
  if (!member) return;

  // A role carrying any of these hands over real control of the server.
  // One deliberate pause before that, every time -- including on yourself,
  // because "I meant to" is exactly what a mis-click feels like afterwards.
  if (action === "add" && role.risky.length) {
    const ok = window.confirm(
      `"${role.name}" grants: ${role.risky.join(", ")}.\n\nGive it to ${member.name}?`
    );
    if (!ok) return;
  }

  let data;
  try {
    data = await api("/api/roles/assign", {
      method: "POST",
      body: { user_id: member.id, role_id: role.id, action },
    });
  } catch (e) {
    setMsg($("roles-error"), e.message);
    return;
  }

  member.roles = data.roles;
  renderMemberRoles();
  await searchMembers();
}

$("member-search").addEventListener("input", () => {
  // Debounced: every keystroke otherwise walks the whole member list.
  clearTimeout(roleState.timer);
  roleState.timer = setTimeout(() => searchMembers().catch(() => {}), 200);
});

/* ---------------------------------------------------------- making a role */

const permState = {
  loaded: false,
  canManage: false,
  botAdmin: false,
  labels: new Map(),
  risky: new Set(),
};

async function refreshPermissions() {
  let data;
  try {
    data = await api("/api/permissions");
  } catch (e) {
    setMsg($("role-new-msg"), e.message);
    return;
  }

  permState.loaded = true;
  permState.canManage = !!data.can_manage;
  permState.botAdmin = !!data.bot_has_admin;
  permState.labels = new Map();
  permState.risky = new Set();

  const host = $("perm-groups");
  host.textContent = "";

  for (const group of data.groups) {
    const section = document.createElement("div");
    section.className = "perm-group";

    const title = document.createElement("h4");
    title.textContent = group.title;
    section.appendChild(title);

    const grid = document.createElement("div");
    grid.className = "perm-grid";

    for (const perm of group.permissions) {
      permState.labels.set(perm.flag, perm.label);
      if (perm.risky) permState.risky.add(perm.flag);

      const label = document.createElement("label");
      label.className = "perm";
      if (perm.risky) label.classList.add("perm-risky");
      if (!perm.grantable) {
        label.classList.add("perm-off");
        label.title =
          "The bot does not have this permission itself, so Discord will not " +
          "let it hand it out. Give the bot's own role this permission first.";
      }

      const box = document.createElement("input");
      box.type = "checkbox";
      box.dataset.flag = perm.flag;
      box.disabled = !perm.grantable || !permState.canManage;

      const text = document.createElement("span");
      text.textContent = perm.label;

      label.append(box, text);
      grid.appendChild(label);
    }

    section.appendChild(grid);
    host.appendChild(section);
  }

  $("role-new-submit").disabled = !permState.canManage;
  updatePermNote();
}

function pickedPermissions() {
  return [...$("perm-groups").querySelectorAll("input[type=checkbox]:checked")].map(
    (box) => box.dataset.flag
  );
}

function updatePermNote() {
  const picked = pickedPermissions();
  const note = $("role-new-note");
  const count = $("role-new-count");

  count.textContent = picked.length
    ? `${picked.length} permission${picked.length === 1 ? "" : "s"} ticked`
    : "no permissions ticked";

  if (!permState.canManage) {
    setMsg(note, "");
    note.hidden = false;
    note.textContent =
      "The bot does not have Manage Roles in this server, so it cannot create roles.";
    return;
  }

  // Administrator is not one permission among many -- it is all of them, and
  // it ignores every channel override besides. Worth saying out loud at the
  // moment it gets ticked rather than afterwards.
  if (picked.includes("administrator")) {
    note.hidden = false;
    note.textContent =
      "Administrator covers every other permission on its own, and overrides " +
      "per-channel settings. The other boxes make no difference alongside it.";
    return;
  }

  if (!permState.botAdmin) {
    note.hidden = false;
    note.textContent =
      "Struck-through permissions are ones the bot does not have itself, and " +
      "Discord will not let it pass on what it does not hold.";
    return;
  }

  note.hidden = true;
  note.textContent = "";
}

function resetRoleForm() {
  $("role-new-name").value = "";
  $("role-new-hoist").checked = false;
  $("role-new-mentionable").checked = false;
  for (const box of $("perm-groups").querySelectorAll("input[type=checkbox]")) {
    box.checked = false;
  }
  updatePermNote();
}

async function createRole() {
  const msg = $("role-new-msg");
  setMsg(msg, "");

  const name = $("role-new-name").value.trim();
  if (!name) {
    setMsg(msg, "Give the role a name first.");
    return;
  }

  const picked = pickedPermissions();
  const risky = picked.filter((flag) => permState.risky.has(flag));

  // Same pause as handing an existing powerful role to somebody. Creating one
  // is the cheaper half of that -- it is one click from being assigned.
  if (risky.length) {
    const named = risky.map((flag) => permState.labels.get(flag) || flag);
    const ok = window.confirm(
      `"${name}" will carry: ${named.join(", ")}.\n\n` +
        "Anyone holding it gets those permissions everywhere in the server. Create it?"
    );
    if (!ok) return;
  }

  const button = $("role-new-submit");
  button.disabled = true;
  let data;
  try {
    data = await api("/api/roles/create", {
      method: "POST",
      body: {
        name,
        permissions: picked,
        colour: $("role-new-colour").value,
        hoist: $("role-new-hoist").checked,
        mentionable: $("role-new-mentionable").checked,
      },
    });
  } catch (e) {
    setMsg(msg, e.message);
    return;
  } finally {
    button.disabled = !permState.canManage;
  }

  resetRoleForm();
  setMsg(
    msg,
    `Created "${data.role.name}". New roles land at the bottom of the server's ` +
      "list, which is below the bot's own, so you can hand it out right away.",
    "ok"
  );
  await refreshRoles();
}

$("perm-groups").addEventListener("change", updatePermNote);
$("role-new-submit").addEventListener("click", () => {
  createRole().catch((e) => setMsg($("role-new-msg"), e.message));
});
$("role-new-reset").addEventListener("click", () => {
  setMsg($("role-new-msg"), "");
  resetRoleForm();
});

$("member-roles-close").addEventListener("click", () => {
  roleState.member = null;
  $("member-roles").hidden = true;
  $("member-browse").hidden = false;
});

/* ==========================================================================
   Tickets, applications, the audit feed, and the small pieces they share
   --------------------------------------------------------------------------
   Everything here follows the two rules at the top of the file. Ids are
   strings and stay strings. And nothing is ever put on the page with
   innerHTML: ticket subjects, application answers and audit fields are all
   text somebody else typed, so they go in through textContent, where a
   <script> is just eight odd characters.
   ========================================================================== */

/* -------------------------------------------------------- shared helpers */

const reduceMotion = window.matchMedia("(prefers-reduced-motion: reduce)");

/* Lights the bar across the top while something the user asked for is in
   flight. Background polls pass quiet: true and never touch it. */
let inflight = 0;
function busy(delta) {
  inflight = Math.max(0, inflight + delta);
  const bar = $("progress");
  if (bar) bar.classList.toggle("is-on", inflight > 0);
}

function toast(text, kind = "ok") {
  const host = $("toasts");
  if (!host || !text) return;
  const el = document.createElement("div");
  el.className = `toast toast-${kind}`;
  el.textContent = text;
  host.append(el);
  // Lifted into the top layer, and lifted again if a dialog has opened since:
  // otherwise a message about the dialog would sit dimmed underneath it.
  if (typeof host.showPopover === "function") {
    try {
      const up = host.matches(":popover-open");
      if (!up || $("detail").open) {
        if (up) host.hidePopover();
        host.showPopover();
      }
    } catch (_) {
      /* it stays an ordinary fixed box, which is fine */
    }
  }
  let gone = false;
  const leave = () => {
    if (gone) return;
    gone = true;
    el.classList.add("is-leaving");
    setTimeout(() => el.remove(), 260);
  };
  setTimeout(leave, kind === "error" ? 7000 : 4200);
  el.addEventListener("click", leave);
}

function make(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text != null) el.textContent = String(text);
  return el;
}

function pad(number) {
  return String(number).padStart(4, "0");
}

/* Seconds since the epoch in, words out. These are timestamps, not ids, so
   Number() is safe here. */
function ago(ts) {
  if (!ts) return "";
  const seconds = Math.max(0, Date.now() / 1000 - Number(ts));
  if (seconds < 45) return "just now";
  if (seconds < 3600) return `${Math.round(seconds / 60)} min ago`;
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h ago`;
  if (seconds < 86400 * 14) return `${Math.round(seconds / 86400)} d ago`;
  return new Date(Number(ts) * 1000).toLocaleDateString();
}

function timeEl(ts) {
  const el = make("time", "when", ago(ts));
  if (ts) {
    el.dataset.ts = String(ts);
    el.title = new Date(Number(ts) * 1000).toLocaleString();
  }
  return el;
}

/* Called once a second by tick(). Every thirty, the "5 min ago" labels are
   brought up to date, and the overview's activity feed is refetched. */
let timeTicks = 0;
function tickTimes() {
  timeTicks += 1;
  if (timeTicks % 30) return;
  for (const el of document.querySelectorAll("time[data-ts]")) {
    el.textContent = ago(Number(el.dataset.ts));
  }
  if (state.token && state.view === "overview" && maySee("audit") && !document.hidden) {
    refreshAudit().catch(() => {});
  }
  if (state.token && state.view === "owner" && maySee("owner") && !document.hidden && !state.offline) {
    refreshOwner({ light: true }).catch(() => {});
  }
}

/* A person: their name when the server knows it, their id when it does not.
   The id is always in the tooltip, because names change and ids do not. */
function person(name, id) {
  const el = make("span", name ? "who" : "who id-cell", name || id || "-");
  if (id) el.title = `user id ${id}`;
  return el;
}

/* Numbers that change roll to their new value instead of snapping. */
function setNumber(el, value) {
  const to = Number(value);
  const from = Number(el.dataset.n);
  el.dataset.n = String(to);
  if (!Number.isFinite(from) || from === to || reduceMotion.matches) {
    el.textContent = String(to);
    return;
  }
  const started = performance.now();
  const step = (now) => {
    // A newer value arrived mid-roll; its own animation has taken over.
    if (el.dataset.n !== String(to)) return;
    const t = Math.min(1, (now - started) / 420);
    const eased = 1 - Math.pow(1 - t, 3);
    el.textContent = String(Math.round(from + (to - from) * eased));
    if (t < 1) requestAnimationFrame(step);
  };
  requestAnimationFrame(step);
}

function setStatValue(el, value) {
  if (typeof value === "number") {
    setNumber(el, value);
  } else {
    delete el.dataset.n;
    el.textContent = String(value);
  }
}

/* A row of stat tiles: [label, value, sub-line, tone]. Built once and then
   written in place, like the overview's. */
function renderTiles(hostId, tiles) {
  const grid = $(hostId);
  if (!grid) return;
  if (grid.children.length !== tiles.length) {
    grid.innerHTML = "";
    for (let i = 0; i < tiles.length; i += 1) {
      const cell = make("div", "stat");
      cell.append(make("span", "stat-label"), make("span", "stat-value"), make("span", "stat-sub"));
      grid.append(cell);
    }
  }
  tiles.forEach(([label, value, sub, tone], i) => {
    const cell = grid.children[i];
    cell.className = tone ? `stat stat-${tone}` : "stat";
    cell.querySelector(".stat-label").textContent = label;
    setStatValue(cell.querySelector(".stat-value"), value);
    const subEl = cell.querySelector(".stat-sub");
    subEl.textContent = sub || "";
    subEl.hidden = !sub;
  });
}

/* ------------------------------------------------------------- the chrome */

/* The pill that slides under the selected tab. */
let inkTab = null;
function moveInk() {
  const ink = $("tab-ink");
  const tabs = $("tabs");
  if (!ink || !tabs) return;
  const active = tabs.querySelector(".tab.is-active:not([hidden])");
  if (!active || $("app").hidden) {
    tabs.classList.remove("has-ink");
    return;
  }
  // On a phone the row of tabs is wider than the screen. When the selection
  // changes, slide the row so the chosen tab is not sitting off the edge.
  if (inkTab !== active) {
    inkTab = active;
    if (tabs.scrollWidth > tabs.clientWidth) {
      tabs.scrollTo({
        left: active.offsetLeft - (tabs.clientWidth - active.offsetWidth) / 2,
        behavior: reduceMotion.matches ? "auto" : "smooth",
      });
    }
  }
  ink.style.width = `${active.offsetWidth}px`;
  ink.style.height = `${active.offsetHeight}px`;
  ink.style.transform = `translate(${active.offsetLeft}px, ${active.offsetTop}px)`;
  tabs.classList.add("has-ink");
}
window.addEventListener("resize", moveInk);

window.addEventListener(
  "scroll",
  () => {
    const bar = $("topbar");
    if (bar) bar.classList.toggle("is-scrolled", window.scrollY > 4);
  },
  { passive: true }
);

/* A soft light that follows the pointer across a card. Purely decoration:
   it sets two custom properties and the stylesheet does the rest. */
let glowFrame = 0;
document.addEventListener("pointermove", (event) => {
  if (glowFrame || reduceMotion.matches || event.pointerType === "touch") return;
  const target = event.target;
  const card = target && target.closest ? target.closest(".card, .stat") : null;
  if (!card) return;
  glowFrame = requestAnimationFrame(() => {
    glowFrame = 0;
    const box = card.getBoundingClientRect();
    card.style.setProperty("--mx", `${event.clientX - box.left}px`);
    card.style.setProperty("--my", `${event.clientY - box.top}px`);
  });
});

function setBadge(id, count) {
  const el = $(id);
  if (!el) return;
  const show = Number(count) > 0;
  el.hidden = !show;
  if (show && el.textContent !== String(count)) {
    el.textContent = String(count);
    // Restart the little bump so a change is noticed out of the corner of
    // an eye. Reading offsetWidth forces the browser to see the class go.
    el.classList.remove("is-bump");
    void el.offsetWidth;
    el.classList.add("is-bump");
  }
}

function renderCounts() {
  const counts = state.counts || {};
  setBadge("badge-tickets", counts.tickets_open);
  setBadge("badge-applications", counts.applications_pending);
  setBadge("badge-security", counts.lockdown);

  // A ticket opened or an application arrived since the last poll: bring the
  // list on screen up to date without anyone pressing Refresh.
  const signature = `${state.serverId}:${counts.tickets_open}:${counts.applications_pending}`;
  if (state.countSignature && state.countSignature !== signature) {
    if (state.view === "tickets") refreshTickets().catch(() => {});
    if (state.view === "applications") refreshApplications().catch(() => {});
  }
  state.countSignature = signature;
  moveInk();
}

/* A list that has just been read knows its own count; no need to wait for
   the next status poll before the badge on the tab agrees with it. */
function noteCount(key, badgeId, value) {
  if (!state.counts || !(key in state.counts)) return;
  state.counts = { ...state.counts, [key]: value };
  state.countSignature =
    `${state.serverId}:${state.counts.tickets_open}:${state.counts.applications_pending}`;
  setBadge(badgeId, value);
  moveInk();
}

/* What each tab fetches when it is opened. */
function loadView(name) {
  if (name === "settings") refreshBrand().catch(() => {});
  if (name === "access") refreshUsers().catch(() => {});
  if (name === "roles") refreshRoles().catch(() => {});
  if (name === "tickets") refreshTickets().catch((e) => toast(e.message, "error"));
  if (name === "applications") refreshApplications().catch((e) => toast(e.message, "error"));
  if (name === "staff") refreshStaff().catch((e) => toast(e.message, "error"));
  if (name === "security") refreshSecurity().catch((e) => toast(e.message, "error"));
  if (name === "audit") refreshAudit().catch((e) => toast(e.message, "error"));
  if (name === "owner") refreshOwner().catch((e) => toast(e.message, "error"));
  if (name === "stats") refreshStats().catch((e) => toast(e.message, "error"));
}

/* --------------------------------------------- the bot in this server */

/* Discord keeps a name, a picture and a banner for the bot in each server,
   on top of its account's own. These read and change the selected server's.
   Every picture arrives from the panel as a data: URL, so nothing here is
   fetched from Discord's servers by the browser. */

const brandState = { data: null };

const BRAND_IMAGES = {
  avatar: { file: "brand-avatar-file", reset: "brand-avatar-reset", saved: "Picture changed.", cleared: "Back to the account's own picture." },
  banner: { file: "brand-banner-file", reset: "brand-banner-reset", saved: "Banner changed.", cleared: "Banner removed." },
};

function renderBrand(data) {
  brandState.data = data;
  const account = data.account || {};
  $("brand-shown").textContent = data.nick || account.name || "The bot";
  $("brand-account").textContent = data.nick
    ? `Its account is ${account.name || "unnamed"}`
    : "Going by its account's own name";

  const picture = data.avatar || account.avatar;
  $("brand-avatar-img").hidden = !picture;
  if (picture) $("brand-avatar-img").src = picture;
  else $("brand-avatar-img").removeAttribute("src");
  $("brand-banner-img").hidden = !data.banner;
  if (data.banner) $("brand-banner-img").src = data.banner;
  else $("brand-banner-img").removeAttribute("src");

  const nick = $("brand-nick");
  if (document.activeElement !== nick) nick.value = data.nick || "";
  nick.placeholder = account.name || "";
  if (data.limits && data.limits.nick) nick.maxLength = data.limits.nick;
  nick.disabled = !data.can_rename;
  $("brand-nick-save").disabled = !data.can_rename;
  $("brand-nick-reset").disabled = !data.can_rename || !data.nick;
  $("brand-avatar-reset").disabled = !data.has_avatar;
  $("brand-banner-reset").disabled = !data.has_banner;
  setMsg(
    $("brand-state"),
    data.can_rename
      ? ""
      : "The bot cannot change its own name here. Give its role Change Nickname in Server Settings, then Roles. The picture and banner work without it.",
    "error"
  );
}

async function refreshBrand({ quiet = false } = {}) {
  try {
    renderBrand(await api("/api/branding", { quiet }));
  } catch (e) {
    brandState.data = null;
    setMsg($("brand-state"), e.message, "error");
  }
}

async function brandChange(path, options, done) {
  setMsg($("brand-msg"), "");
  try {
    renderBrand(await api(path, { method: "POST", ...options }));
    setMsg($("brand-msg"), done, "ok");
  } catch (e) {
    setMsg($("brand-msg"), e.message, "error");
  }
}

$("brand-nick-save").addEventListener("click", () => {
  const nick = $("brand-nick").value.trim();
  brandChange("/api/branding/name", { body: { nick } },
    nick ? `It goes by ${nick} in this server now.` : "Back to the account's own name.");
});

$("brand-nick").addEventListener("keydown", (event) => {
  if (event.key === "Enter") $("brand-nick-save").click();
});

$("brand-nick-reset").addEventListener("click", () => {
  $("brand-nick").value = "";
  brandChange("/api/branding/name", { body: { nick: "" } }, "Back to the account's own name.");
});

for (const [kind, ids] of Object.entries(BRAND_IMAGES)) {
  $(ids.file).addEventListener("change", (event) => {
    const file = event.target.files && event.target.files[0];
    // Cleared at once, so picking the same file again still counts.
    event.target.value = "";
    if (!file) return;
    const limit = (brandState.data && brandState.data.limits && brandState.data.limits.image_bytes) || 8 * 1024 * 1024;
    if (file.size > limit) {
      setMsg($("brand-msg"), `That image is larger than ${Math.round(limit / (1024 * 1024))} MB.`, "error");
      return;
    }
    setMsg($("brand-msg"), "Sending it to Discord...", "ok");
    brandChange(`/api/branding/image?kind=${kind}`, { raw: file }, ids.saved);
  });
  $(ids.reset).addEventListener("click", () => {
    brandChange("/api/branding/reset", { body: { kind } }, ids.cleared);
  });
}

$("stat-grid").addEventListener("click", (event) => {
  const cell = event.target.closest(".stat-link");
  if (!cell || !cell.dataset.go || !maySee(cell.dataset.go)) return;
  showView(cell.dataset.go);
  loadView(cell.dataset.go);
});

/* The channel and role lists. Usually loaded with the settings, but an
   account with Tickets and not Settings still needs them for its pickers. */
async function ensureGuildData() {
  if (state.guildData) return state.guildData;
  try {
    state.guildData = await api("/api/guild", { quiet: true });
  } catch (_) {
    state.guildData = null;
  }
  return state.guildData;
}

function fillChannelSelect(select, chosen) {
  const keep = chosen != null && chosen !== "" ? String(chosen) : select.value;
  select.innerHTML = "";
  const blank = document.createElement("option");
  blank.value = "";
  blank.textContent = "(pick a channel)";
  select.append(blank);
  for (const channel of (state.guildData && state.guildData.channels) || []) {
    const opt = document.createElement("option");
    opt.value = channel.id; // a string, and it stays one
    const where = channel.category ? ` [${channel.category}]` : "";
    const blind = channel.visible === false ? "  (bot cannot see)" : "";
    opt.textContent = `#${channel.name}${where}${blind}`;
    select.append(opt);
  }
  select.value = keep || "";
}

function wireSeg(id, onPick) {
  const host = $(id);
  host.addEventListener("click", (event) => {
    const btn = event.target.closest(".seg-btn");
    if (!btn) return;
    for (const other of host.querySelectorAll(".seg-btn")) {
      other.classList.toggle("is-active", other === btn);
    }
    onPick(btn.dataset.status || "");
  });
}

/* ------------------------------------------------------- the detail dialog */

function openDetail(title, build) {
  $("detail-title").textContent = title;
  const body = $("detail-body");
  body.innerHTML = "";
  build(body);
  const dialog = $("detail");
  if (!dialog.open) dialog.showModal();
  body.scrollTop = 0;
}

function closeDetail() {
  const dialog = $("detail");
  if (dialog && dialog.open) dialog.close();
}

$("detail-close").addEventListener("click", closeDetail);
// A click on the dimmed backdrop lands on the dialog element itself.
$("detail").addEventListener("click", (event) => {
  if (event.target === $("detail")) closeDetail();
});

function metaGrid(pairs) {
  const grid = make("div", "meta-grid");
  for (const [label, value] of pairs) {
    if (value == null || value === "") continue;
    const cell = make("div", "meta-cell");
    cell.append(make("span", "meta-label", label));
    const holder = make("span", "meta-value");
    if (value instanceof Node) holder.append(value);
    else holder.textContent = String(value);
    cell.append(holder);
    grid.append(cell);
  }
  return grid;
}

function answersBlock(answers) {
  const box = make("div", "answers");
  for (const answer of answers || []) {
    const row = make("div", "answer");
    row.append(make("div", "answer-q", answer.label || ""));
    row.append(make("div", "answer-a", answer.value || "(left blank)"));
    box.append(row);
  }
  return box;
}

function statusChip(status) {
  const tones = {
    open: "chip-ok",
    pending: "chip-warn",
    accepted: "chip-ok",
    denied: "chip-danger",
    closed: "chip-idle",
    withdrawn: "chip-idle",
  };
  const words = { pending: "waiting" };
  return chip(words[status] || status, tones[status] || "chip-idle");
}

/* A destructive button that has to be pressed twice. The first press arms
   it for a few seconds; a native confirm() box would do the same job and
   look like 1998 doing it. */
function twoStep(button, label, armedLabel, action) {
  let armed = null;
  button.textContent = label;
  button.addEventListener("click", async () => {
    if (!armed) {
      button.textContent = armedLabel;
      button.classList.add("is-armed");
      armed = setTimeout(() => {
        armed = null;
        button.textContent = label;
        button.classList.remove("is-armed");
      }, 4000);
      return;
    }
    clearTimeout(armed);
    armed = null;
    button.classList.remove("is-armed");
    button.disabled = true;
    try {
      await action();
    } finally {
      button.disabled = false;
      button.textContent = label;
    }
  });
}

/* ------------------------------------------------------------ the builder */

const STYLE_OPTIONS = [
  ["primary", "Blue"],
  ["secondary", "Grey"],
  ["success", "Green"],
  ["danger", "Red"],
];

/* One input for one property of a ticket type or a form. Returns the element
   and a get() that reads it back in the shape the server expects. */
function makeControl(spec, value) {
  const data = state.guildData;

  if (spec.type === "bool") {
    const label = make("label", "perm");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = value == null ? Boolean(spec.fallback) : Boolean(value);
    label.append(box, make("span", "", spec.label));
    return { el: label, get: () => box.checked, bare: true };
  }

  if (spec.type === "select") {
    const select = document.createElement("select");
    for (const [optionValue, optionLabel] of spec.options) {
      const opt = document.createElement("option");
      opt.value = optionValue;
      opt.textContent = optionLabel;
      if (optionValue === value) opt.selected = true;
      select.append(opt);
    }
    return { el: select, get: () => select.value };
  }

  if (spec.type === "textarea") {
    const area = document.createElement("textarea");
    area.rows = 3;
    if (spec.max) area.maxLength = spec.max;
    area.value = value == null ? "" : String(value);
    return { el: area, get: () => area.value.trim(), wide: true };
  }

  if (spec.type === "number") {
    const input = document.createElement("input");
    input.type = "number";
    if (spec.min != null) input.min = String(spec.min);
    if (spec.max != null) input.max = String(spec.max);
    input.value = value == null ? String(spec.fallback == null ? 0 : spec.fallback) : String(value);
    return {
      el: input,
      get: () => (input.value === "" ? spec.fallback || 0 : Number(input.value)),
    };
  }

  if (spec.type === "colour") {
    // A colour input cannot be empty, and empty means "use the default", so
    // a tick box carries that.
    const wrap = make("div", "colour-pick");
    const colour = document.createElement("input");
    colour.type = "color";
    const has = /^#[0-9a-f]{6}$/i.test(String(value || ""));
    colour.value = has ? value : "#5b7cfa";
    const label = make("label", "perm");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.checked = !has;
    label.append(box, make("span", "", "Use the default"));
    colour.disabled = box.checked;
    box.addEventListener("change", () => {
      colour.disabled = box.checked;
    });
    wrap.append(colour, label);
    return { el: wrap, get: () => (box.checked ? "" : colour.value) };
  }

  if ((spec.type === "channel" || spec.type === "category") && data) {
    const select = document.createElement("select");
    const blank = document.createElement("option");
    blank.value = "";
    blank.textContent = "(use the default)";
    select.append(blank);
    const items = spec.type === "channel" ? data.channels : data.categories;
    for (const item of items || []) {
      const opt = document.createElement("option");
      opt.value = item.id;
      opt.textContent = (spec.type === "channel" ? "#" : "") + item.name;
      if (value != null && String(value) === item.id) opt.selected = true;
      select.append(opt);
    }
    return { el: select, get: () => select.value || null };
  }

  if (spec.type === "roles" && data) {
    const chosen = new Set((Array.isArray(value) ? value : []).map(String));
    const box = make("div", "picker picker-short");
    for (const role of data.roles || []) {
      const line = document.createElement("label");
      const cb = document.createElement("input");
      cb.type = "checkbox";
      cb.value = role.id;
      cb.checked = chosen.has(role.id);
      const meta = make(
        "span",
        "meta",
        [role.admin ? "admin" : "", role.bot ? "bot" : ""].filter(Boolean).join(" ")
      );
      line.append(cb, make("span", "", `@${role.name}`), meta);
      box.append(line);
    }
    if (!box.children.length) box.append(make("p", "empty", "This server has no roles yet."));
    return {
      el: box,
      get: () =>
        [...box.querySelectorAll("input[type=checkbox]")]
          .filter((cb) => cb.checked)
          .map((cb) => cb.value),
      wide: true,
    };
  }

  // Plain text, and the fallback for the pickers when the server's channel
  // and role lists could not be loaded: ids typed by hand, kept as strings.
  const input = document.createElement("input");
  input.type = "text";
  if (spec.max) input.maxLength = spec.max;
  if (spec.placeholder) input.placeholder = spec.placeholder;
  if (spec.type === "roles") {
    input.placeholder = "comma separated role ids";
    input.value = Array.isArray(value) ? value.join(", ") : "";
    return {
      el: input,
      get: () =>
        input.value
          .split(",")
          .map((part) => part.trim())
          .filter(Boolean),
      wide: true,
    };
  }
  input.value = value == null ? "" : String(value);
  if (spec.type === "channel" || spec.type === "category") {
    input.placeholder = "an id, or blank for the default";
    return { el: input, get: () => input.value.trim() || null };
  }
  return { el: input, get: () => input.value.trim() };
}

/* The list of questions inside one type or form. */
function makeQuestions(list, max, onChange) {
  const el = make("div", "q-list");
  const rowsHost = make("div", "q-rows");
  const foot = make("div", "q-foot");
  const counter = make("span", "fine muted");
  const addBtn = make("button", "btn btn-ghost btn-sm", "Add a question");
  addBtn.type = "button";
  foot.append(addBtn, counter);
  el.append(rowsHost, foot);

  const rows = [];

  function recount() {
    counter.textContent =
      rows.length === 0
        ? `No questions yet. Up to ${max}.`
        : `${rows.length} of ${max}` + (max > 5 && rows.length > 5 ? ", asked five at a time" : "");
    addBtn.disabled = rows.length >= max;
    rows.forEach((entry, i) => {
      entry.num.textContent = String(i + 1);
    });
  }

  function addRow(question) {
    const q = question || {};
    const row = make("div", "q-row");
    const num = make("span", "q-num");

    const label = document.createElement("input");
    label.type = "text";
    label.maxLength = 45;
    label.placeholder = "The question (45 characters at most)";
    label.value = q.label || "";
    label.className = "q-label";

    const style = document.createElement("select");
    for (const [value, text] of [
      ["short", "One line"],
      ["long", "Paragraph"],
    ]) {
      const opt = document.createElement("option");
      opt.value = value;
      opt.textContent = text;
      if ((q.style || "short") === value) opt.selected = true;
      style.append(opt);
    }

    const length = document.createElement("input");
    length.type = "number";
    length.min = "1";
    length.max = "1000";
    length.value = String(q.max_length || 300);
    length.title = "Longest answer allowed, in characters";
    length.className = "q-len";

    const required = make("label", "perm");
    const requiredBox = document.createElement("input");
    requiredBox.type = "checkbox";
    requiredBox.checked = q.required == null ? true : Boolean(q.required);
    required.append(requiredBox, make("span", "", "Required"));

    const hint = document.createElement("input");
    hint.type = "text";
    hint.maxLength = 100;
    hint.placeholder = "Grey hint text inside the box (optional)";
    hint.value = q.placeholder || "";
    hint.className = "q-hint";

    const remove = make("button", "btn btn-ghost btn-sm", "Remove");
    remove.type = "button";

    row.append(num, label, style, length, required, remove, hint);
    rowsHost.append(row);

    const entry = {
      row,
      num,
      get: () => ({
        label: label.value.trim(),
        style: style.value,
        max_length: Math.max(1, Math.min(1000, Number(length.value) || 300)),
        required: requiredBox.checked,
        placeholder: hint.value.trim(),
      }),
    };
    rows.push(entry);
    remove.addEventListener("click", () => {
      rows.splice(rows.indexOf(entry), 1);
      row.remove();
      recount();
      onChange();
    });
    recount();
    return entry;
  }

  addBtn.addEventListener("click", () => {
    if (rows.length >= max) return;
    const entry = addRow(null);
    entry.row.querySelector(".q-label").focus();
    onChange();
  });

  for (const question of (list || []).slice(0, max)) addRow(question);
  recount();

  return {
    el,
    count: () => rows.filter((entry) => entry.get().label).length,
    get: () => rows.map((entry) => entry.get()).filter((q) => q.label),
  };
}

/* A list of collapsible cards, one per ticket type or application form.
   The two builders differ only in their schema. */
function makeBuilder({ hostId, countId, msgId, schema, noun, maxItems, maxQuestions, describe }) {
  const host = $(hostId);
  const items = [];

  function markDirty() {
    const msg = $(msgId);
    msg.hidden = false;
    msg.textContent = "Unsaved changes";
    msg.className = "form-msg is-warn";
  }

  function recount() {
    const n = items.length;
    $(countId).textContent = `${n} ${noun}${n === 1 ? "" : "s"}`;
    let empty = host.querySelector(".builder-empty");
    if (n === 0 && !empty) {
      empty = make("p", "empty builder-empty", `No ${noun}s yet.`);
      host.append(empty);
    } else if (n > 0 && empty) {
      empty.remove();
    }
    items.forEach((item, i) => {
      item.up.disabled = i === 0;
      item.down.disabled = i === n - 1;
    });
  }

  function move(item, delta) {
    const from = items.indexOf(item);
    const to = from + delta;
    if (to < 0 || to >= items.length) return;
    items.splice(from, 1);
    items.splice(to, 0, item);
    if (delta < 0) host.insertBefore(item.el, items[to + 1].el);
    else host.insertBefore(item.el, items[to - 1].el.nextSibling);
    recount();
    markDirty();
  }

  function add(dataIn, open) {
    const data = dataIn || {};
    const item = { id: data.id || "", controls: {} };
    const el = document.createElement("details");
    el.className = "b-item";
    el.open = Boolean(open);

    const summary = document.createElement("summary");
    const emoji = make("span", "b-emoji");
    const title = make("span", "b-title");
    const meta = make("span", "b-meta");
    const tools = make("span", "b-tools");
    item.up = make("button", "btn btn-ghost btn-sm", "Up");
    item.down = make("button", "btn btn-ghost btn-sm", "Down");
    const remove = make("button", "btn btn-ghost btn-sm btn-quiet-danger", "Remove");
    for (const button of [item.up, item.down, remove]) button.type = "button";
    tools.append(item.up, item.down, remove);
    summary.append(emoji, title, meta, tools);

    const body = make("div", "b-body");
    const grid = make("div", "b-grid");
    for (const spec of schema) {
      const control = makeControl(spec, data[spec.key]);
      item.controls[spec.key] = control;
      const field = make("div", "field");
      if (control.wide || spec.wide) field.classList.add("wide");
      if (!control.bare) field.append(make("label", "", spec.label));
      field.append(control.el);
      if (spec.hint) field.append(make("span", "field-hint", spec.hint));
      grid.append(field);
    }
    body.append(grid);

    const sync = () => {
      title.textContent = item.controls.label.get() || `New ${noun}`;
      emoji.textContent = item.controls.emoji.get() || "";
      emoji.hidden = !emoji.textContent;
      meta.textContent = describe(item);
    };

    body.append(make("h3", "b-sub", "Questions"));
    item.questions = makeQuestions(data.questions, maxQuestions, () => {
      sync();
      markDirty();
    });
    body.append(item.questions.el);
    el.append(summary, body);

    el.addEventListener("input", () => {
      sync();
      markDirty();
    });
    el.addEventListener("change", () => {
      sync();
      markDirty();
    });

    // These sit inside the <summary>, where a click would otherwise also
    // fold the card open or shut.
    item.up.addEventListener("click", (event) => {
      event.preventDefault();
      move(item, -1);
    });
    item.down.addEventListener("click", (event) => {
      event.preventDefault();
      move(item, 1);
    });
    remove.addEventListener("click", (event) => {
      event.preventDefault();
      items.splice(items.indexOf(item), 1);
      el.remove();
      recount();
      markDirty();
    });

    item.el = el;
    items.push(item);
    host.append(el);
    sync();
    recount();
    return item;
  }

  return {
    load(list, keepOpen = false) {
      const open = keepOpen ? items.map((item) => item.el.open) : [];
      host.innerHTML = "";
      items.length = 0;
      (list || []).forEach((data, i) => add(data, open[i]));
      recount();
      setMsg($(msgId), "");
    },
    read() {
      return items.map((item) => {
        // The id rides along untouched, so renaming something does not
        // orphan the buttons already posted in Discord for it.
        const out = { id: item.id };
        for (const [key, control] of Object.entries(item.controls)) out[key] = control.get();
        out.questions = item.questions.get();
        return out;
      });
    },
    addBlank() {
      if (items.length >= maxItems) {
        toast(`That is the most ${noun}s Discord can show (${maxItems}).`, "error");
        return;
      }
      const item = add({}, true);
      markDirty();
      item.el.scrollIntoView({ behavior: reduceMotion.matches ? "auto" : "smooth", block: "center" });
      const first = item.el.querySelector(".b-grid input[type=text]");
      if (first) first.focus({ preventScroll: true });
    },
  };
}

const COMMON_SCHEMA = [
  { key: "label", label: "Name", type: "text", max: 80, hint: "The text on the button." },
  {
    key: "emoji",
    label: "Emoji",
    type: "text",
    max: 64,
    hint: "One emoji. A custom one goes in as <:name:id>.",
  },
  { key: "style", label: "Button colour", type: "select", options: STYLE_OPTIONS },
];

const TYPE_SCHEMA = [
  ...COMMON_SCHEMA,
  { key: "enabled", label: "Offered on the panel", type: "bool", fallback: true },
  {
    key: "description",
    label: "Short description",
    type: "text",
    max: 100,
    wide: true,
    hint: "Shown beside the name on the panel message.",
  },
  {
    key: "category_id",
    label: "Category",
    type: "category",
    hint: "Where these tickets are created. Blank uses the server's ticket category.",
  },
  {
    key: "name_template",
    label: "Channel name",
    type: "text",
    max: 80,
    placeholder: "ticket-{number:04d}",
    hint: "Blank uses the default. {number}, {user} and {type} are filled in.",
  },
  { key: "colour", label: "Embed colour", type: "colour" },
  {
    key: "staff_role_ids",
    label: "Staff for this type",
    type: "roles",
    hint: "Who can see and answer these. None ticked means the server's staff roles.",
  },
  {
    key: "ping_role_ids",
    label: "Roles to ping when one opens",
    type: "roles",
    hint: "None ticked pings the staff.",
  },
  {
    key: "greeting",
    label: "Opening message",
    type: "textarea",
    max: 1500,
    hint: "Blank uses the default. {user}, {server}, {number} and {type} are filled in.",
  },
];

const FORM_SCHEMA = [
  ...COMMON_SCHEMA,
  { key: "open", label: "Accepting applications", type: "bool", fallback: true },
  {
    key: "description",
    label: "Short description",
    type: "text",
    max: 100,
    wide: true,
    hint: "Shown beside the name on the panel message.",
  },
  {
    key: "review_channel_id",
    label: "Review channel",
    type: "channel",
    hint: "Where these land. Blank uses the default review channel.",
  },
  {
    key: "cooldown_hours",
    label: "Wait before re-applying (hours)",
    type: "number",
    min: 0,
    max: 8760,
    fallback: 24,
  },
  { key: "colour", label: "Embed colour", type: "colour" },
  {
    key: "accept_role_ids",
    label: "Roles given when accepted",
    type: "roles",
    hint: "The bot's own role has to sit above these in the server's role list.",
  },
  { key: "remove_role_ids", label: "Roles taken away when accepted", type: "roles" },
  {
    key: "required_role_ids",
    label: "Must have one of these to apply",
    type: "roles",
    hint: "None ticked lets anyone apply.",
  },
  { key: "blocked_role_ids", label: "Cannot apply with any of these", type: "roles" },
  {
    key: "accept_message",
    label: "DM when accepted",
    type: "textarea",
    max: 1500,
    hint: "Blank uses a plain one. {user}, {server}, {form} and {reason} are filled in.",
  },
  { key: "deny_message", label: "DM when denied", type: "textarea", max: 1500 },
];

const typeBuilder = makeBuilder({
  hostId: "ticket-types",
  countId: "ticket-types-count",
  msgId: "ticket-types-msg",
  schema: TYPE_SCHEMA,
  noun: "ticket type",
  maxItems: 25,
  maxQuestions: 5,
  describe: (item) => {
    const bits = [];
    const n = item.questions.count();
    bits.push(n ? `${n} question${n === 1 ? "" : "s"}` : "default question");
    if (!item.controls.enabled.get()) bits.push("switched off");
    return bits.join(" - ");
  },
});

const formBuilder = makeBuilder({
  hostId: "app-forms",
  countId: "app-forms-count",
  msgId: "app-forms-msg",
  schema: FORM_SCHEMA,
  noun: "form",
  maxItems: 25,
  maxQuestions: 15,
  describe: (item) => {
    const bits = [];
    const n = item.questions.count();
    bits.push(n ? `${n} question${n === 1 ? "" : "s"}` : "one default question");
    const roles = item.controls.accept_role_ids.get().length;
    if (roles) bits.push(`gives ${roles} role${roles === 1 ? "" : "s"}`);
    if (!item.controls.open.get()) bits.push("closed");
    return bits.join(" - ");
  },
});

/* ----------------------------------------------------------------- tickets */

const ticketState = {
  rows: [],
  status: "",
  query: "",
  types: [],
  canConfigure: false,
  loadedFor: null,
};

async function refreshTickets({ builder = false } = {}) {
  const data = await api("/api/tickets", { quiet: state.view !== "tickets" });
  ticketState.rows = data.tickets || [];
  ticketState.types = data.types || [];
  ticketState.canConfigure = Boolean(data.can_configure);

  const counts = data.counts || {};
  renderTiles("ticket-stats", [
    ["Open", counts.open || 0, "waiting or in progress", counts.open ? "warn" : ""],
    ["Being handled", counts.claimed || 0, "claimed by staff", ""],
    ["Closed", counts.closed || 0, "", ""],
    ["All time", counts.total || 0, "", ""],
  ]);
  noteCount("tickets_open", "badge-tickets", counts.open || 0);
  renderTickets();

  $("ticket-types-card").hidden = !ticketState.canConfigure;
  $("ticket-settings-card").hidden = !ticketState.canConfigure;

  // The builder is filled once per server, and again only when asked. A
  // routine refresh of the list must never wipe out half-typed edits.
  if (builder || ticketState.loadedFor !== state.serverId) {
    ticketState.loadedFor = state.serverId;
    await ensureGuildData();
    typeBuilder.load(ticketState.types);
    const scoped = (state.config && state.config.guild_config) || {};
    fillChannelSelect($("ticket-post-channel"), scoped["tickets.open_channel_id"]);
  }
}

function renderTickets() {
  const body = $("tickets-table").querySelector("tbody");
  body.innerHTML = "";
  const needle = ticketState.query.trim().toLowerCase();
  const rows = ticketState.rows.filter((t) => {
    if (ticketState.status && t.status !== ticketState.status) return false;
    if (!needle) return true;
    return [pad(t.number), t.subject, t.type_label, t.opener_name, t.opener_id, t.claimed_name]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(needle));
  });

  for (const ticket of rows) {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    const cells = [
      `#${pad(ticket.number)}`,
      ticket.subject || "(no subject)",
      ticket.type_label ? chip(ticket.type_label, "chip-plain chip-idle") : "",
      person(ticket.opener_name, ticket.opener_id),
      ticket.claimed_by ? person(ticket.claimed_name, ticket.claimed_by) : make("span", "muted", "nobody yet"),
      timeEl(ticket.created_at),
      statusChip(ticket.status),
    ];
    for (const value of cells) {
      const td = document.createElement("td");
      if (value instanceof Node) td.append(value);
      else td.textContent = String(value);
      tr.append(td);
    }
    tr.children[1].classList.add("cell-main");
    const open = () => openTicket(ticket);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (event) => {
      if (event.key === "Enter") open();
    });
    body.append(tr);
  }

  const openCount = ticketState.rows.filter((t) => t.status === "open").length;
  $("ticket-count").textContent = `${openCount} open`;
  $("ticket-count").className = openCount ? "chip chip-warn" : "chip chip-idle";
  const empty = $("tickets-empty");
  empty.hidden = rows.length > 0;
  empty.textContent = ticketState.rows.length ? "Nothing matches that." : "No tickets yet.";
}

function openTicket(ticket) {
  openDetail(`Ticket #${pad(ticket.number)}`, (body) => {
    body.append(
      metaGrid([
        ["Status", statusChip(ticket.status)],
        ["Type", ticket.type_label],
        ["Opened by", person(ticket.opener_name, ticket.opener_id)],
        ["Opened", timeEl(ticket.created_at)],
        ["Handled by", ticket.claimed_by ? person(ticket.claimed_name, ticket.claimed_by) : ""],
        ["Closed", ticket.closed_at ? timeEl(ticket.closed_at) : ""],
        ["Reason given", ticket.close_reason],
      ])
    );

    if ((ticket.answers || []).length) {
      body.append(make("h3", "dialog-sub", "What they said"));
      body.append(answersBlock(ticket.answers));
    } else if (ticket.subject) {
      body.append(make("h3", "dialog-sub", "Subject"));
      body.append(make("p", "answer-a", ticket.subject));
    }

    if (ticket.has_transcript) {
      body.append(make("h3", "dialog-sub", "Transcript"));
      const show = make("button", "btn btn-ghost btn-sm", "Show transcript");
      show.type = "button";
      const out = make("pre", "console");
      out.hidden = true;
      show.addEventListener("click", async () => {
        show.disabled = true;
        try {
          const data = await api(`/api/tickets/transcript?number=${encodeURIComponent(ticket.number)}`);
          out.textContent = data.text || "(empty)";
          out.hidden = false;
          show.hidden = true;
        } catch (e) {
          toast(e.message, "error");
          show.disabled = false;
        }
      });
      body.append(show, out);
    }

    if (ticket.status === "open") {
      body.append(make("h3", "dialog-sub", "Close this ticket"));
      const field = make("div", "field");
      field.append(make("label", "", "Reason (optional)"));
      const reason = document.createElement("input");
      reason.type = "text";
      reason.maxLength = 500;
      reason.placeholder = "Shown to the person who opened it";
      field.append(reason);
      const row = make("div", "btn-row dialog-actions");
      const close = make("button", "btn btn-danger");
      close.type = "button";
      twoStep(close, "Close ticket", "Press again to close", async () => {
        try {
          const data = await api("/api/tickets/close", {
            method: "POST",
            body: { number: ticket.number, reason: reason.value.trim() },
          });
          toast(
            data.note
              ? `Ticket #${pad(ticket.number)} closed (${data.note}).`
              : `Closing ticket #${pad(ticket.number)}. The transcript is saved first.`
          );
          closeDetail();
          // The close runs in the background on the bot; give it a moment
          // before asking what the list looks like now.
          setTimeout(() => refreshTickets().catch(() => {}), 1200);
        } catch (e) {
          toast(e.message, "error");
        }
      });
      row.append(close);
      body.append(field, row);
    }
  });
}

wireSeg("ticket-filter", (status) => {
  ticketState.status = status;
  renderTickets();
});
$("ticket-search").addEventListener("input", (event) => {
  ticketState.query = event.target.value;
  renderTickets();
});
$("tickets-refresh").addEventListener("click", () => {
  refreshTickets()
    .then(() => toast("Tickets are up to date."))
    .catch((e) => toast(e.message, "error"));
});

$("ticket-type-add").addEventListener("click", () => typeBuilder.addBlank());
$("ticket-types-reload").addEventListener("click", () => {
  refreshTickets({ builder: true }).catch((e) => toast(e.message, "error"));
});
$("ticket-types-save").addEventListener("click", async () => {
  const msg = $("ticket-types-msg");
  try {
    const data = await api("/api/tickets/types", {
      method: "POST",
      body: { types: typeBuilder.read() },
    });
    ticketState.types = data.types || [];
    typeBuilder.load(ticketState.types, true);
    setMsg(msg, "Saved.", "ok");
    toast("Ticket types saved. Post the panel again to show the new buttons.");
  } catch (e) {
    setMsg(msg, e.message, "error");
    toast(e.message, "error");
  }
});

async function postPanel(url, selectId, msgId, what) {
  const msg = $(msgId);
  setMsg(msg, "");
  try {
    const data = await api(url, {
      method: "POST",
      body: { channel_id: $(selectId).value || null },
    });
    setMsg(msg, `Posted in #${data.channel}.`, "ok");
    toast(`${what} posted in #${data.channel}.`);
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
}
$("ticket-post").addEventListener("click", () => {
  postPanel("/api/tickets/panel", "ticket-post-channel", "ticket-post-msg", "Ticket panel");
});

/* ------------------------------------------------------------ applications */

const appState = {
  rows: [],
  status: "pending",
  query: "",
  forms: [],
  canConfigure: false,
  canSetRoles: false,
  loadedFor: null,
};

async function refreshApplications({ builder = false } = {}) {
  const data = await api("/api/applications", { quiet: state.view !== "applications" });
  appState.rows = data.applications || [];
  appState.forms = data.forms || [];
  appState.canConfigure = Boolean(data.can_configure);
  appState.canSetRoles = Boolean(data.can_set_roles);

  const counts = data.counts || {};
  renderTiles("app-stats", [
    ["Waiting", counts.pending || 0, "need a decision", counts.pending ? "warn" : ""],
    ["Accepted", counts.accepted || 0, "", "ok"],
    ["Denied", counts.denied || 0, "", ""],
    ["All time", counts.total || 0, "", ""],
  ]);
  noteCount("applications_pending", "badge-applications", counts.pending || 0);
  renderApplications();

  $("app-forms-card").hidden = !appState.canConfigure;
  $("app-settings-card").hidden = !appState.canConfigure;
  const note = $("app-roles-note");
  note.hidden = appState.canSetRoles || !appState.canConfigure;
  if (!note.hidden) {
    note.className = "alert alert-warn";
    note.textContent =
      "Your account does not have the Roles area, so you can edit forms but " +
      "cannot add to the roles a form gives or takes away. An owner can.";
  }

  if (builder || appState.loadedFor !== state.serverId) {
    appState.loadedFor = state.serverId;
    await ensureGuildData();
    formBuilder.load(appState.forms);
    fillChannelSelect($("app-post-channel"), null);
  }
}

function renderApplications() {
  const body = $("apps-table").querySelector("tbody");
  body.innerHTML = "";
  const needle = appState.query.trim().toLowerCase();
  const rows = appState.rows.filter((a) => {
    if (appState.status && a.status !== appState.status) return false;
    if (!needle) return true;
    return [pad(a.number), a.form_label, a.applicant_name, a.applicant_id]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(needle));
  });

  for (const application of rows) {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    const cells = [
      `#${pad(application.number)}`,
      application.form_label || application.form_id || "",
      person(application.applicant_name, application.applicant_id),
      timeEl(application.created_at),
      statusChip(application.status),
      application.decided_by
        ? person(application.decided_name, application.decided_by)
        : make("span", "muted", application.status === "pending" ? "not yet" : "-"),
    ];
    for (const value of cells) {
      const td = document.createElement("td");
      if (value instanceof Node) td.append(value);
      else td.textContent = String(value);
      tr.append(td);
    }
    tr.children[1].classList.add("cell-main");
    const open = () => openApplication(application);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (event) => {
      if (event.key === "Enter") open();
    });
    body.append(tr);
  }

  const waiting = appState.rows.filter((a) => a.status === "pending").length;
  $("app-count").textContent = `${waiting} waiting`;
  $("app-count").className = waiting ? "chip chip-warn" : "chip chip-idle";
  const empty = $("apps-empty");
  empty.hidden = rows.length > 0;
  if (!appState.rows.length) empty.textContent = "No applications yet.";
  else if (appState.status === "pending" && !needle) empty.textContent = "Nothing is waiting. All caught up.";
  else empty.textContent = "Nothing matches that.";
}

function openApplication(application) {
  const name = application.form_label || "Application";
  openDetail(`${name} #${pad(application.number)}`, (body) => {
    body.append(
      metaGrid([
        ["Status", statusChip(application.status)],
        ["From", person(application.applicant_name, application.applicant_id)],
        ["Sent", timeEl(application.created_at)],
        [
          "Decided by",
          application.decided_by ? person(application.decided_name, application.decided_by) : "",
        ],
        ["Decided", application.decided_at ? timeEl(application.decided_at) : ""],
        ["Reason given", application.decision_reason],
      ])
    );

    body.append(make("h3", "dialog-sub", "Their answers"));
    body.append(answersBlock(application.answers));

    if (application.status !== "pending") return;

    body.append(make("h3", "dialog-sub", "Decide"));
    const field = make("div", "field");
    field.append(make("label", "", "Reason (sent to the applicant if you deny)"));
    const reason = document.createElement("textarea");
    reason.rows = 2;
    reason.maxLength = 500;
    field.append(reason);

    const decide = async (decision) => {
      try {
        const data = await api("/api/applications/decide", {
          method: "POST",
          body: { id: application.id, decision, reason: reason.value.trim() },
        });
        toast(`Application #${pad(application.number)} ${decision === "accept" ? "accepted" : "denied"}.`);
        // Anything that did not go to plan: a role the bot could not give,
        // a DM that bounced. Said out loud rather than buried in a log.
        for (const line of data.notes || []) toast(line, "error");
        closeDetail();
        await refreshApplications();
        refreshStatus().catch(() => {});
      } catch (e) {
        toast(e.message, "error");
      }
    };

    const row = make("div", "btn-row dialog-actions");
    const accept = make("button", "btn btn-success");
    accept.type = "button";
    twoStep(accept, "Accept", "Press again to accept", () => decide("accept"));
    const deny = make("button", "btn btn-danger");
    deny.type = "button";
    twoStep(deny, "Deny", "Press again to deny", () => decide("deny"));
    row.append(accept, deny);
    body.append(field, row);
  });
}

wireSeg("app-filter", (status) => {
  appState.status = status;
  renderApplications();
});
$("app-search").addEventListener("input", (event) => {
  appState.query = event.target.value;
  renderApplications();
});
$("apps-refresh").addEventListener("click", () => {
  refreshApplications()
    .then(() => toast("Applications are up to date."))
    .catch((e) => toast(e.message, "error"));
});

$("app-form-add").addEventListener("click", () => formBuilder.addBlank());
$("app-forms-reload").addEventListener("click", () => {
  refreshApplications({ builder: true }).catch((e) => toast(e.message, "error"));
});
$("app-forms-save").addEventListener("click", async () => {
  const msg = $("app-forms-msg");
  try {
    const data = await api("/api/applications/forms", {
      method: "POST",
      body: { forms: formBuilder.read() },
    });
    appState.forms = data.forms || [];
    formBuilder.load(appState.forms, true);
    setMsg(msg, "Saved.", "ok");
    toast("Forms saved. Post the panel again to show the new buttons.");
  } catch (e) {
    setMsg(msg, e.message, "error");
    toast(e.message, "error");
  }
});
$("app-post").addEventListener("click", () => {
  postPanel("/api/applications/panel", "app-post-channel", "app-post-msg", "Application panel");
});

/* ------------------------------------------------------------------- staff */

const staffState = {
  rows: [],
  days: "30",
  query: "",
  canConfigure: false,
  settings: {},
};

const RECORD_WORDS = {
  strike: ["Strike", "chip-danger"],
  promotion: ["Promotion", "chip-ok"],
  demotion: ["Demotion", "chip-warn"],
  note: ["Note", "chip-plain chip-idle"],
};

const RECORD_PROMPTS = {
  strike: "Reason. They are told this.",
  promotion: "Note (optional if you pick a role). They are told this.",
  demotion: "Note (optional if you pick a role). They are told this.",
  note: "Note. Private: they are not told.",
};

function capital(word) {
  const text = String(word || "");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

function strikeWords(counts) {
  if (!counts) return "0";
  return counts.limit ? `${counts.strikes} of ${counts.limit}` : String(counts.strikes);
}

async function refreshStaff() {
  const data = await api(`/api/staff?days=${encodeURIComponent(staffState.days)}`, {
    quiet: state.view !== "staff",
  });
  staffState.rows = data.staff || [];
  staffState.canConfigure = Boolean(data.can_configure);
  staffState.settings = data.settings || {};

  const totals = data.totals || {};
  const rules = staffState.settings;
  const span = data.days ? `in the last ${data.days} days` : "all time";
  renderTiles("staff-stats", [
    ["On the roster", totals.staff || 0, "", ""],
    ["Tickets handled", totals.handled || 0, span, ""],
    ["Applications decided", totals.decided || 0, span, ""],
    [
      "Gone quiet",
      totals.quiet || 0,
      rules.inactive_days ? `nothing for ${rules.inactive_days} days` : "not being watched",
      totals.quiet ? "warn" : "",
    ],
    [
      "Strikes that count",
      totals.strikes || 0,
      totals.at_limit ? `${totals.at_limit} at the limit` : "",
      totals.at_limit ? "warn" : "",
    ],
  ]);

  const hints = [];
  if (data.loaded === false) {
    hints.push(
      "The staff commands did not load, so records cannot be changed from here. Check the bot's log."
    );
  }
  if (data.roles_set === false) {
    hints.push("No staff roles are set yet. Choose them in the staff settings below.");
  }
  if (data.members_visible === false) {
    hints.push(
      "The bot cannot see this server's full member list, so the roster shows " +
        "people who have handled something or have a record. The README explains " +
        "how to turn on Server Members so everyone holding a staff role is listed."
    );
  }
  const note = $("staff-note");
  note.hidden = hints.length === 0;
  note.textContent = hints.join(" ");

  renderStaff();
  $("staff-settings-card").hidden = !staffState.canConfigure;

  const report = data.report || {};
  let when = "No report channel chosen yet";
  if (report.channel_set) {
    when = report.enabled
      ? `Every ${capital(report.day)} at ${String(report.hour).padStart(2, "0")}:00`
      : "Weekly posting is switched off";
    if (report.last) when += `, last sent ${ago(report.last)}`;
  }
  $("staff-report-when").textContent = when;
}

function renderStaff() {
  const body = $("staff-table").querySelector("tbody");
  body.innerHTML = "";
  const needle = staffState.query.trim().toLowerCase();
  const rows = staffState.rows.filter((row) => {
    if (!needle) return true;
    return [row.name, row.id, ...(row.roles || [])]
      .filter(Boolean)
      .some((value) => String(value).toLowerCase().includes(needle));
  });

  for (const row of rows) {
    const tr = document.createElement("tr");
    tr.tabIndex = 0;
    if (row.current === false) tr.classList.add("is-former");

    const flags = make("span", "flag-row");
    if (row.at_limit) flags.append(chip("at the limit", "chip-danger"));
    if (row.quiet) flags.append(chip("quiet", "chip-warn"));
    if (row.in_server === false) flags.append(chip("not in the server", "chip-plain chip-idle"));
    else if (row.current === false) flags.append(chip("not staff now", "chip-plain chip-idle"));

    const cells = [
      person(row.name, row.id),
      row.handled,
      row.claimed,
      row.closed,
      row.decided,
      row.last_active ? timeEl(row.last_active) : make("span", "muted", "never"),
      row.strikes
        ? chip(String(row.strikes), row.at_limit ? "chip-plain chip-danger" : "chip-plain chip-warn")
        : make("span", "muted", "0"),
      flags,
    ];
    for (const value of cells) {
      const td = document.createElement("td");
      if (value instanceof Node) td.append(value);
      else td.textContent = String(value);
      tr.append(td);
    }
    tr.children[0].classList.add("cell-main");
    const open = () => openStaff(row.id, row.name);
    tr.addEventListener("click", open);
    tr.addEventListener("keydown", (event) => {
      if (event.key === "Enter") open();
    });
    body.append(tr);
  }

  const listed = staffState.rows.filter((row) => row.current !== false).length;
  $("staff-count").textContent = `${listed} on the roster`;
  const empty = $("staff-empty");
  empty.hidden = rows.length > 0;
  empty.textContent = staffState.rows.length
    ? "Nothing matches that."
    : "Nobody is on the roster yet. People appear once they hold a staff role, or handle a ticket or an application.";
}

/* One person: what they handled, their record, and the form that adds to it.
   Fetched fresh each time it is opened, and again after every change. */
async function openStaff(id, knownName) {
  let data;
  try {
    [data] = await Promise.all([
      api(`/api/staff/member?id=${encodeURIComponent(id)}`),
      ensureGuildData(),
    ]);
  } catch (e) {
    toast(e.message, "error");
    return false;
  }
  const member = data.member || {};
  const name = member.name || knownName || "";
  openDetail(name || `User ${id}`, (body) => drawStaff(body, id, name, data));
  return true;
}

function activityTable(activity) {
  const wrap = make("div", "table-wrap");
  const table = make("table", "table table-people");
  const head = document.createElement("tr");
  for (const title of ["", "Tickets handled", "Claimed", "Closed", "Applications"]) {
    head.append(make("th", "", title));
  }
  const thead = document.createElement("thead");
  thead.append(head);
  const tbody = document.createElement("tbody");
  for (const [key, title] of [["week", "Last 7 days"], ["month", "Last 30 days"], ["all", "All time"]]) {
    const got = (activity || {})[key] || {};
    const tr = document.createElement("tr");
    for (const value of [title, got.handled || 0, got.claimed || 0, got.closed || 0, got.decided || 0]) {
      tr.append(make("td", "", value));
    }
    tbody.append(tr);
  }
  table.append(thead, tbody);
  wrap.append(table);
  return wrap;
}

function recordLine(record, onLift) {
  const [word, tone] = RECORD_WORDS[record.kind] || [record.kind, "chip-idle"];
  const gone = record.removed_at != null;
  const item = make("div", gone ? "rec is-gone" : "rec");

  const head = make("div", "rec-head");
  head.append(chip(word, tone));
  if (record.role_name) head.append(make("span", "rec-role", `@${record.role_name}`));
  if (record.kind === "strike" && !gone && !record.counts) {
    head.append(chip("expired", "chip-plain chip-idle"));
  }
  head.append(make("span", "rec-by", `by ${record.created_name || record.created_by || "the control panel"}`));
  head.append(timeEl(record.created_at));
  head.append(make("span", "rec-id", `#${record.id}`));
  item.append(head);

  if (record.detail) item.append(make("p", "rec-text", record.detail));
  if (gone) {
    const by = record.removed_name || record.removed_by || "the control panel";
    const why = record.remove_reason ? `: ${record.remove_reason}` : "";
    const verb = record.kind === "strike" ? "Lifted" : "Removed";
    const line = make("p", "rec-gone", `${verb} by ${by}${why} `);
    line.append(timeEl(record.removed_at));
    item.append(line);
  } else if (onLift) {
    const lift = make("button", "btn btn-ghost btn-sm btn-quiet-danger rec-lift");
    lift.type = "button";
    twoStep(lift, record.kind === "strike" ? "Lift" : "Remove", "Press again", () => onLift(record));
    head.append(lift);
  }
  return item;
}

function drawStaff(body, id, name, data) {
  const member = data.member || {};
  const counts = data.counts || {};
  const last = ((data.activity || {}).all || {}).last;
  // The server refuses this anyway. Hiding the controls saves somebody
  // filling in a form that cannot be sent.
  const readOnly = Boolean(data.is_you) && !(state.you && state.you.owner);
  const again = () => openStaff(id, name).then(() => refreshStaff().catch(() => {}));

  let presence = "";
  if (member.in_server === true) presence = chip("in the server", "chip-ok");
  if (member.in_server === false) presence = chip("not in the server", "chip-plain chip-idle");
  body.append(
    metaGrid([
      ["Member", person(name, id)],
      ["Now", presence],
      ["Staff roles", (member.roles || []).join(", ")],
      ["Last active", last ? timeEl(last) : "never"],
      ["Strikes that count", strikeWords(counts)],
      ["Strikes ever given", counts.strikes_all ? String(counts.strikes_all) : ""],
    ])
  );

  body.append(make("h3", "dialog-sub", "What they handled"));
  body.append(activityTable(data.activity));

  body.append(make("h3", "dialog-sub", "Their record"));
  const records = data.records || [];
  const liftReason = document.createElement("input");
  const onLift = readOnly
    ? null
    : async (record) => {
        try {
          const out = await api("/api/staff/record/remove", {
            method: "POST",
            body: { id: record.id, reason: liftReason.value.trim() },
          });
          toast(record.kind === "strike" ? `Strike #${record.id} lifted.` : `Line #${record.id} removed.`);
          for (const line of out.notes || []) toast(line);
          await again();
        } catch (e) {
          toast(e.message, "error");
        }
      };
  if (records.length) {
    const list = make("div", "rec-list");
    for (const record of records) list.append(recordLine(record, onLift));
    body.append(list);
    if (!readOnly && records.some((record) => record.removed_at == null)) {
      const field = make("div", "field");
      field.append(make("label", "", "Reason, when lifting a strike or removing a line (optional)"));
      liftReason.type = "text";
      liftReason.maxLength = 500;
      field.append(liftReason);
      body.append(field);
    }
  } else {
    body.append(make("p", "empty", "Nothing on this record."));
  }

  if (readOnly) {
    body.append(make("p", "fine muted", "This is your own record, so it is read-only here."));
    return;
  }

  body.append(make("h3", "dialog-sub", "Add to their record"));
  const grid = make("div", "field-grid");

  const kindField = make("div", "field");
  kindField.append(make("label", "", "What"));
  const kind = document.createElement("select");
  for (const [value, [word]] of Object.entries(RECORD_WORDS)) {
    const opt = document.createElement("option");
    opt.value = value;
    opt.textContent = word;
    kind.append(opt);
  }
  kindField.append(kind);

  const roleField = make("div", "field");
  roleField.append(make("label", "", "Role to give"));
  const role = document.createElement("select");
  const none = document.createElement("option");
  none.value = "";
  none.textContent = "(no role change, only write it down)";
  role.append(none);
  for (const item of (state.guildData && state.guildData.roles) || []) {
    if (item.bot) continue;
    const opt = document.createElement("option");
    opt.value = item.id; // a string, and it stays one
    opt.textContent = `@${item.name}${item.admin ? "  (admin)" : ""}`;
    role.append(opt);
  }
  roleField.append(role);
  const roleHint = make("span", "field-hint");
  roleField.append(roleHint);
  if (!data.can_change_roles) {
    role.disabled = true;
    roleHint.textContent =
      "Your account does not have the Roles area, so this only writes the line down.";
  } else if (member.in_server === false) {
    role.disabled = true;
    roleHint.textContent = "They are not in the server, so there is no role to change.";
  }
  grid.append(kindField, roleField);

  const textField = make("div", "field");
  const textLabel = make("label", "");
  const text = document.createElement("textarea");
  text.rows = 3;
  text.maxLength = 1000;
  textField.append(textLabel, text);

  const sync = () => {
    const picked = kind.value;
    const takesRole = picked === "promotion" || picked === "demotion";
    roleField.hidden = !takesRole;
    roleField.querySelector("label").textContent =
      picked === "demotion" ? "Role to take away" : "Role to give";
    textLabel.textContent = RECORD_PROMPTS[picked];
  };
  kind.addEventListener("change", sync);
  sync();

  const row = make("div", "btn-row dialog-actions");
  const add = make("button", "btn btn-primary");
  add.type = "button";
  twoStep(add, "Add to record", "Press again to add", async () => {
    const picked = kind.value;
    const takesRole = picked === "promotion" || picked === "demotion";
    try {
      const out = await api("/api/staff/record", {
        method: "POST",
        body: {
          user_id: id,
          kind: picked,
          detail: text.value.trim(),
          role_id: takesRole && !role.disabled ? role.value : "",
        },
      });
      toast(`${RECORD_WORDS[picked][0]} added to the record.`);
      for (const line of out.notes || []) toast(line);
      await again();
    } catch (e) {
      toast(e.message, "error");
    }
  });
  row.append(add);
  body.append(grid, textField, row);
}

wireSeg("staff-period", (days) => {
  staffState.days = days || "0";
  refreshStaff().catch((e) => toast(e.message, "error"));
});
$("staff-search").addEventListener("input", (event) => {
  staffState.query = event.target.value;
  renderStaff();
});
$("staff-refresh").addEventListener("click", () => {
  refreshStaff()
    .then(() => toast("The roster is up to date."))
    .catch((e) => toast(e.message, "error"));
});
$("staff-open").addEventListener("click", async () => {
  const msg = $("staff-open-msg");
  // Kept as text from the box to the request: a user id is too long to be
  // a number here.
  const id = $("staff-open-id").value.trim();
  if (!/^[0-9]{15,20}$/.test(id)) {
    setMsg(msg, "That is not a Discord user id. It is a number about 18 digits long.", "error");
    return;
  }
  setMsg(msg, "");
  if (await openStaff(id, "")) $("staff-open-id").value = "";
});
$("staff-report-send").addEventListener("click", async () => {
  const msg = $("staff-report-msg");
  setMsg(msg, "Sending...", "ok");
  try {
    const data = await api("/api/staff/report", { method: "POST", body: {} });
    setMsg(msg, `Posted in #${data.channel}.`, "ok");
    toast(`Staff report posted in #${data.channel}.`);
    refreshStaff().catch(() => {});
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

/* -------------------------------------------- settings forms on these tabs */

function wireConfigCard(saveId, reloadId, msgId, fields) {
  $(saveId).addEventListener("click", () => {
    saveFields(fields, msgId).catch(() => {});
  });
  $(reloadId).addEventListener("click", () => {
    setMsg($(msgId), "");
    refreshConfig().catch((e) => toast(e.message, "error"));
  });
}
wireConfigCard("tickets-config-save", "tickets-config-reload", "tickets-config-msg", TICKET_FIELDS);
wireConfigCard("apps-config-save", "apps-config-reload", "apps-config-msg", APP_FIELDS);
wireConfigCard("staff-config-save", "staff-config-reload", "staff-config-msg", STAFF_FIELDS);
wireConfigCard("security-config-save", "security-config-reload", "security-config-msg", SECURITY_FIELDS);

/* ------------------------------------------------------------------- audit */

const auditState = { entries: [], query: "" };

/* Which colour an event gets. Refusals stand out whatever part of the bot
   they came from, because those are the lines worth reading. */
function eventTone(event) {
  const name = String(event || "");
  if (/denied|refused|failed|bad_|lockout|rejected/.test(name)) return "warn";
  const family = name.split(".")[0];
  if (family === "wipe" || family === "purge") return "danger";
  if (family === "ticket") return "ok";
  if (family === "application") return "violet";
  if (family === "staff") return name === "staff.strike" ? "danger" : "violet";
  if (family === "backup" || family === "update") return "ok";
  if (family === "panel") return "accent";
  if (family === "security") {
    return /nuke_stopped|lockdown_started|raiders_kicked/.test(name) ? "danger" : "accent";
  }
  if (family === "layout") return name === "layout.rebuilt" ? "danger" : "ok";
  // What the owner window did. The ones that cannot be taken back in red.
  if (family === "console") {
    return /left_server|restore_staged|stop|staff_data_erased/.test(name) ? "danger" : "accent";
  }
  return "idle";
}

function feedRow(entry) {
  const { ts, event, ...rest } = entry;
  const row = make("div", "feed-row");
  const seconds = Date.parse(ts) / 1000;
  row.append(timeEl(Number.isFinite(seconds) ? seconds : 0));
  row.append(make("span", `event event-${eventTone(event)}`, event || "?"));
  const detail = Object.entries(rest)
    .filter(([, value]) => value != null && value !== "")
    .map(([key, value]) => `${key}=${typeof value === "object" ? JSON.stringify(value) : value}`)
    .join("   ");
  row.append(make("span", "feed-detail", detail));
  return row;
}

async function refreshAudit() {
  const data = await api("/api/audit?limit=200", { quiet: state.view !== "audit" });
  auditState.entries = (data.entries || []).slice().reverse();
  renderAudit();
  renderActivity();
}

function renderAudit() {
  const host = $("audit-out");
  host.innerHTML = "";
  const needle = auditState.query.trim().toLowerCase();
  const rows = needle
    ? auditState.entries.filter((entry) => JSON.stringify(entry).toLowerCase().includes(needle))
    : auditState.entries;
  for (const entry of rows) host.append(feedRow(entry));
  if (!rows.length) {
    host.append(make("p", "empty", auditState.entries.length ? "Nothing matches that." : "Nothing logged yet."));
  }
  $("audit-count").textContent = needle
    ? `${rows.length} of ${auditState.entries.length}`
    : `latest ${auditState.entries.length}`;
}

/* The overview's short version. Only for accounts that have the audit log. */
function renderActivity() {
  const card = $("activity-card");
  const allowed = maySee("audit") && auditState.entries.length > 0;
  card.hidden = !allowed;
  if (!allowed) return;
  const host = $("activity");
  host.innerHTML = "";
  for (const entry of auditState.entries.slice(0, 8)) host.append(feedRow(entry));
}

$("audit-refresh").addEventListener("click", () => {
  refreshAudit()
    .then(() => toast("Audit log is up to date."))
    .catch((e) => toast(e.message, "error"));
});
$("audit-search").addEventListener("input", (event) => {
  auditState.query = event.target.value;
  renderAudit();
});
$("activity-more").addEventListener("click", () => {
  showView("audit");
  loadView("audit");
});

/* ----------------------------------------------------------- the owner tab */

/* Everything here talks to /api/console/, which answers to the owner window
   and to nothing else. The tab is hidden everywhere else, but that is only
   tidiness: it is the server that refuses. */

const ownerState = { overview: null, backups: [], restore: null, word: "RESTORE", people: [] };

const BACKUP_KINDS = {
  nightly: ["Nightly", "chip-plain chip-ok"],
  manual: ["Made by hand", "chip-plain"],
  "before-restore": ["Before a restore", "chip-plain chip-warn"],
  update: ["Before an update", "chip-plain"],
};
const BACKUP_PARTS = {
  "config.json": "settings",
  "bot.db": "database",
  "audit.jsonl": "audit log",
};

function howMany(n, word) {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function sizeWords(bytes) {
  const n = Number(bytes) || 0;
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${Math.round(n / 1024)} KB`;
  if (n < 1024 * 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(1)} MB`;
  return `${(n / (1024 * 1024 * 1024)).toFixed(1)} GB`;
}

function spanWords(seconds) {
  const s = Math.max(0, Math.round(seconds));
  if (s < 60) return "under a minute";
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(s / 86400)} d ${Math.floor((s % 86400) / 3600)} h`;
}

function dateWords(ts) {
  return new Date(Number(ts) * 1000).toLocaleString(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  });
}

function backupHolds(row) {
  return (row.files || []).map((name) => BACKUP_PARTS[name] || name).join(", ");
}

function restoreWords(pending) {
  if (pending.settings && pending.database) return "the settings and the database";
  return pending.settings ? "the settings" : "the database";
}

/* light: the half-minute refresh. It leaves alone whatever is being filled
   in: the tab locks and the message. */
async function refreshOwner({ light = false } = {}) {
  if (!maySee("owner")) return;
  const quiet = light || state.view !== "owner";
  const [overview, backups] = await Promise.all([
    api("/api/console/overview", { quiet }),
    api("/api/console/backups", { quiet }),
  ]);
  ownerState.overview = overview;
  ownerState.backups = backups.backups || [];
  ownerState.restore = backups.restore || null;
  ownerState.word = backups.word || "RESTORE";
  renderOwner();
  if (light) return;
  renderOwnerLock();
  await fillOwnerChannels();
  await refreshOwnerData({ quiet }).catch(() => {});
  await refreshOwnerLayout({ quiet }).catch(() => {});
}

async function fillOwnerChannels() {
  await ensureGuildData();
  fillChannelSelect($("owner-say-channel"));
}

function renderOwnerLock() {
  const areas = (ownerState.overview && ownerState.overview.areas) || [];
  renderAreaPicker(
    $("owner-lock"),
    areas,
    areas.filter((area) => area.locked).map((area) => area.key)
  );
}

function renderOwner() {
  const o = ownerState.overview;
  if (!o) return;
  const bot = o.bot || {};
  const servers = o.servers || [];
  const sessions = o.sessions || {};
  const rows = ownerState.backups;
  const locked = (o.areas || []).filter((area) => area.locked);
  const signedIn = sessions.web || 0;

  renderTiles("owner-stats", [
    [
      "Running for",
      bot.started ? spanWords(Date.now() / 1000 - bot.started) : "-",
      bot.user || "not connected to Discord",
      bot.user ? "" : "warn",
    ],
    ["Servers", servers.length, "", ""],
    ["Web sign-ins", signedIn, (sessions.names || []).join(", "), ""],
    [
      "Backups",
      rows.length,
      rows.length ? `newest ${ago(rows[0].when)}` : "none yet",
      rows.length ? "" : "warn",
    ],
    ["Kept to this window", locked.length, locked.map((area) => area.label).join(", "), ""],
  ]);

  $("owner-version").textContent = [
    bot.release ? `v${bot.release}` : "",
    bot.version ? `Update built ${String(bot.version).replace("T", " ").slice(0, 16)}` : "",
    bot.python ? `Python ${bot.python}` : "",
  ]
    .filter(Boolean)
    .join(" - ");

  // Restarting and updating are the tray's doing. Without it they cannot be.
  const noTray = bot.tray === false;
  const note = $("owner-power-note");
  note.hidden = !noTray;
  note.textContent = noTray
    ? "The bot was started without its tray icon, so nothing here can start " +
      "it again or open the updater. Stopping it still works. Start it with " +
      "run-tray.cmd to get the rest."
    : "";
  $("owner-restart").disabled = noTray;
  $("owner-update").disabled = noTray;

  // ---- backups
  $("owner-backup-count").textContent = howMany(rows.length, "backup");
  const pending = ownerState.restore;
  const waiting = $("owner-restore-pending");
  waiting.hidden = !pending;
  waiting.textContent = pending
    ? `A restore is waiting: ${restoreWords(pending)}, from ${pending.id}. ` +
      "It is carried out the next time the bot starts."
    : "";
  $("owner-restore-cancel").hidden = !pending;

  const table = $("owner-backups");
  const body = table.querySelector("tbody");
  body.innerHTML = "";
  for (const row of rows) {
    const tr = document.createElement("tr");
    const made = make("td");
    made.append(make("span", "", dateWords(row.when)), make("span", "fine muted cell-sub", ago(row.when)));
    const kind = make("td");
    const [word, tone] = BACKUP_KINDS[row.kind] || [row.kind, "chip-plain"];
    kind.append(chip(word, tone));
    if (row.note) kind.append(make("span", "fine muted cell-sub", row.note));
    const act = make("td", "cell-act");
    const button = make("button", "btn btn-ghost btn-sm", "Restore...");
    button.type = "button";
    button.addEventListener("click", () => openRestore(row));
    act.append(button);
    tr.append(made, kind, make("td", "", backupHolds(row)), make("td", "", sizeWords(row.bytes)), act);
    body.append(tr);
  }
  table.closest(".table-wrap").hidden = rows.length === 0;
  $("owner-backups-empty").hidden = rows.length > 0;

  // ---- servers
  $("owner-server-count").textContent = howMany(servers.length, "server");
  const list = $("owner-servers").querySelector("tbody");
  list.innerHTML = "";
  for (const server of servers) {
    const tr = document.createElement("tr");
    const name = make("td", "", server.name);
    if (server.id === state.serverId) {
      name.append(chip("picked at the top", "chip-plain chip-idle cell-chip"));
    }
    const act = make("td", "cell-act");
    const button = make("button", "btn btn-danger btn-sm", "Leave...");
    button.type = "button";
    button.addEventListener("click", () => openLeave(server));
    act.append(button);
    tr.append(
      name,
      make("td", "", server.members == null ? "-" : String(server.members)),
      make("td", "id-cell", server.id), // a string, and it stays one
      act
    );
    list.append(tr);
  }

  // ---- web sign-ins
  const count = $("owner-session-count");
  count.textContent = signedIn ? `${signedIn} signed in` : "nobody signed in";
  count.className = signedIn ? "chip chip-plain chip-warn" : "chip chip-plain chip-idle";
  const names = sessions.names || [];
  const who = $("owner-session-names");
  who.hidden = names.length === 0;
  who.textContent = names.length ? `Signed in now: ${names.join(", ")}.` : "";
}

/* A ticked row in a dialog: [the row, its checkbox]. */
function tickRow(text, enabled) {
  const label = make("label", enabled ? "perm" : "perm perm-off");
  const box = document.createElement("input");
  box.type = "checkbox";
  box.checked = enabled;
  box.disabled = !enabled;
  label.append(box, make("span", "", text));
  return [label, box];
}

/* The bottom of a dialog that does something final: what has to be typed,
   then Cancel and the button that does it. */
function typedConfirm(body, prompt, goLabel, onGo) {
  const field = make("div", "field");
  const typed = document.createElement("input");
  typed.type = "text";
  typed.autocomplete = "off";
  typed.spellcheck = false;
  field.append(make("label", "", prompt), typed);
  body.append(field);

  const msg = make("span", "form-msg");
  msg.hidden = true;
  const row = make("div", "btn-row dialog-actions");
  const cancel = make("button", "btn btn-ghost", "Cancel");
  cancel.type = "button";
  cancel.addEventListener("click", closeDetail);
  const go = make("button", "btn btn-danger", goLabel);
  go.type = "button";
  const run = async () => {
    go.disabled = true;
    try {
      await onGo(typed.value.trim());
    } catch (e) {
      setMsg(msg, e.message, "error");
    } finally {
      go.disabled = false;
    }
  };
  go.addEventListener("click", run);
  typed.addEventListener("keydown", (event) => {
    if (event.key === "Enter") run();
  });
  row.append(msg, cancel, go);
  body.append(row);
}

function openRestore(row) {
  const [kindWord] = BACKUP_KINDS[row.kind] || [row.kind];
  openDetail("Restore from a backup", (body) => {
    body.append(
      metaGrid([
        ["Made", dateWords(row.when)],
        ["Kind", kindWord],
        ["Holds", backupHolds(row)],
        ["Size", sizeWords(row.bytes)],
      ])
    );
    body.append(
      make(
        "p",
        "alert alert-warn",
        "Restoring puts things back the way they were when this backup was " +
          "made. Whatever changed since is lost: tickets, applications, staff " +
          "records, settings. What is there now is saved as a backup of its " +
          "own first, and the bot restarts to do it. The audit log is never " +
          "rolled back."
      )
    );

    body.append(make("h3", "dialog-sub", "What to put back"));
    const files = row.files || [];
    const [settingsRow, settingsBox] = tickRow("The settings", files.includes("config.json"));
    const [dbRow, dbBox] = tickRow(
      "The database: tickets, applications and staff records",
      files.includes("bot.db")
    );
    const picks = make("div", "tick-list");
    picks.append(settingsRow, dbRow);
    body.append(picks);

    typedConfirm(body, `Type ${ownerState.word} to go ahead`, "Restore and restart", async (typed) => {
      const out = await api("/api/console/backups/restore", {
        method: "POST",
        body: {
          id: row.id,
          settings: settingsBox.checked,
          database: dbBox.checked,
          confirm: typed,
        },
      });
      closeDetail();
      if (out.restarting) {
        toast("Restoring. The bot is restarting.");
        expectOffline(
          "Restoring from the backup. The bot is restarting, and this window signs itself back in."
        );
      } else {
        toast("Lined up. It is carried out the next time the bot starts.");
        refreshOwner({ light: true }).catch(() => {});
      }
    });
  });
}

function openLeave(server) {
  openDetail("Leave a server", (body) => {
    body.append(
      metaGrid([
        ["Server", server.name],
        ["Members", server.members == null ? "" : String(server.members)],
        ["Server id", make("span", "id-cell", server.id)],
      ])
    );
    body.append(
      make(
        "p",
        "alert alert-warn",
        "The bot leaves at once and stops working there. Its settings and " +
          "records for the server are kept on this PC. Getting it back in " +
          "takes an invite from somebody who may add bots to that server."
      )
    );
    typedConfirm(body, "Type the server's name to go ahead", "Leave this server", async (typed) => {
      const out = await api("/api/console/leave", {
        method: "POST",
        body: { server_id: server.id, confirm: typed },
      });
      closeDetail();
      toast(`The bot has left ${out.name}.`);
      await refreshStatus().catch(() => {});
      refreshOwner().catch(() => {});
    });
  });
}

async function ownerPower(action) {
  const msg = $("owner-power-msg");
  try {
    await api("/api/console/power", { method: "POST", body: { action } });
  } catch (e) {
    setMsg(msg, e.message, "error");
    return;
  }
  if (action === "restart") {
    setMsg(msg, "Restarting. This window signs itself back in.", "ok");
    expectOffline("The bot is restarting. This window signs itself back in when it is up.");
  } else {
    setMsg(msg, "Stopping.", "ok");
    expectOffline(
      "The bot is stopped. Start it from the tray icon and this window signs itself back in."
    );
  }
}

twoStep($("owner-restart"), "Restart the bot", "Press again to restart", () => ownerPower("restart"));
twoStep($("owner-stop"), "Stop the bot", "Press again to stop", () => ownerPower("stop"));

$("owner-update").addEventListener("click", async () => {
  const msg = $("owner-power-msg");
  try {
    await api("/api/console/update", { method: "POST" });
    setMsg(msg, "The updater is opening in a window of its own.", "ok");
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

$("owner-backup-now").addEventListener("click", async (event) => {
  const button = event.currentTarget;
  button.disabled = true;
  try {
    await api("/api/console/backups/make", { method: "POST" });
    toast("Backup made.");
    await refreshOwner({ light: true });
  } catch (e) {
    toast(e.message, "error");
  } finally {
    button.disabled = false;
  }
});

$("owner-backup-refresh").addEventListener("click", () => {
  refreshOwner({ light: true })
    .then(() => toast("The list is up to date."))
    .catch((e) => toast(e.message, "error"));
});

$("owner-restore-cancel").addEventListener("click", async () => {
  try {
    await api("/api/console/backups/cancel", { method: "POST" });
    toast("The restore is cancelled.");
    await refreshOwner({ light: true });
  } catch (e) {
    toast(e.message, "error");
  }
});

function countSayText() {
  $("owner-say-count").textContent = `${$("owner-say-text").value.length} of 2000`;
}
$("owner-say-text").addEventListener("input", countSayText);

twoStep($("owner-say-send"), "Send as the bot", "Press again to send", async () => {
  const msg = $("owner-say-msg");
  try {
    const out = await api("/api/console/say", {
      method: "POST",
      body: {
        channel_id: $("owner-say-channel").value, // a string, and it stays one
        text: $("owner-say-text").value,
        pings: $("owner-say-pings").checked,
      },
    });
    setMsg(msg, `Sent in #${out.channel}.`, "ok");
    $("owner-say-text").value = "";
    $("owner-say-pings").checked = false;
    countSayText();
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

$("owner-lock-save").addEventListener("click", async () => {
  const msg = $("owner-lock-msg");
  try {
    const out = await api("/api/console/lock", {
      method: "POST",
      body: { areas: pickedAreas($("owner-lock")) },
    });
    const n = (out.locked || []).length;
    setMsg(
      msg,
      n
        ? `Saved. ${howMany(n, "tab")} now ${n === 1 ? "works" : "work"} only in this window.`
        : "Saved. Every tab works in the web panel again.",
      "ok"
    );
    await refreshOwner();
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

twoStep($("owner-signout"), "Sign everyone else out", "Press again to sign them out", async () => {
  const msg = $("owner-signout-msg");
  try {
    const out = await api("/api/console/sessions/end", { method: "POST" });
    setMsg(msg, out.ended ? `${howMany(out.ended, "sign-in")} ended.` : "Nobody else was signed in.", "ok");
    await refreshOwner({ light: true });
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

/* ---- staff data: erasing what is held about one person ---- */

const STAFF_DATA = "/api/console/staff-data";

async function refreshOwnerData({ quiet = false } = {}) {
  if (!maySee("owner")) return;
  let people = [];
  if (state.serverId) {
    const out = await api(STAFF_DATA, { quiet });
    people = out.people || [];
  }
  ownerState.people = people;
  renderOwnerData();
}

function renderOwnerData() {
  const people = ownerState.people;
  $("owner-data-count").textContent = people.length ? howMany(people.length, "member") : "nobody";
  const table = $("owner-data");
  const body = table.querySelector("tbody");
  body.innerHTML = "";
  const cell = (n, word) => make("td", n ? "" : "muted", n ? howMany(n, word) : "-");
  for (const p of people) {
    const tr = document.createElement("tr");
    const who = make("td");
    who.append(person(p.name, p.id));
    // The id under the name: it is what gets erased, and it stays a string.
    if (p.name) who.append(make("span", "fine muted cell-sub id-cell", p.id));
    const act = make("td", "cell-act");
    const button = make("button", "btn btn-danger btn-sm", "Erase...");
    button.type = "button";
    button.addEventListener("click", () => lookUpStaffData(p.id));
    act.append(button);
    tr.append(
      who,
      cell(p.records, "line"),
      cell(p.wrote, "line"),
      cell(p.tickets, "ticket"),
      cell(p.applications, "application"),
      cell(p.log, "line"),
      act
    );
    body.append(tr);
  }
  table.closest(".table-wrap").hidden = people.length === 0;
  $("owner-data-empty").hidden = people.length > 0;
}

/* One person, counted exactly, then the dialog. */
async function lookUpStaffData(id) {
  const msg = $("owner-data-msg");
  setMsg(msg, "");
  try {
    const out = await api(`${STAFF_DATA}?id=${encodeURIComponent(id)}`);
    const found = (out.people || [])[0];
    if (found) openErase(found, out.word || "ERASE");
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
}

function erasedWords(erased) {
  const parts = [
    erased.records ? howMany(erased.records, "record line") : "",
    erased.wrote ? `their name off ${howMany(erased.wrote, "line")} written for others` : "",
    erased.tickets ? `their name off ${howMany(erased.tickets, "ticket")}` : "",
    erased.applications ? `their name off ${howMany(erased.applications, "application")}` : "",
    erased.log ? `${howMany(erased.log, "action-log line")} blanked` : "",
  ].filter(Boolean);
  return parts.length ? `Erased: ${parts.join(", ")}.` : "There was nothing of theirs to erase.";
}

function openErase(p, word) {
  const nothing = !(p.records || p.wrote || p.tickets || p.applications || p.log);
  openDetail("Erase a staff member's data", (body) => {
    body.append(
      metaGrid([
        ["Member", person(p.name, p.id)],
        ["User id", make("span", "id-cell", p.id)],
        ["Lines on their record", String(p.records)],
        ["Lines they wrote for others", String(p.wrote)],
        ["Tickets handled", String(p.tickets)],
        ["Applications decided", String(p.applications)],
        ["Action-log lines about them", String(p.log)],
      ])
    );
    if (nothing) {
      body.append(make("p", "alert alert-ok", "Nothing is held about them in this server."));
      const row = make("div", "btn-row dialog-actions");
      const close = make("button", "btn btn-ghost", "Close");
      close.type = "button";
      close.addEventListener("click", closeDetail);
      row.append(close);
      body.append(row);
      return;
    }
    body.append(
      make(
        "p",
        "alert alert-warn",
        "This cannot be undone. Their staff record is deleted, every line " +
          "of it. Lines they wrote on other people's records stay, with " +
          "their name taken off. The tickets they claimed or closed and the " +
          "applications they decided stay too, no longer saying who handled them."
      )
    );
    body.append(
      make(
        "p",
        "fine muted",
        "Not touched: tickets they opened and applications they sent in " +
          "themselves, ticket transcripts, and anything already posted in " +
          "Discord. Backups made before now still hold all of it: nightly " +
          "ones are gone after 14 days, and the others can be deleted by " +
          "hand from data\\backups."
      )
    );
    if (p.staff) {
      body.append(
        make(
          "p",
          "fine muted",
          "They still hold a staff role, so the bot starts keeping new data " +
            "about them from the next thing they do."
        )
      );
    }
    if (p.access) {
      body.append(
        make(
          "p",
          "fine muted",
          "They are on the Access list. Erasing does not take them off it: " +
            "that is done on the Access tab."
        )
      );
    }
    const ticks = make("div", "tick-list");
    const [row, box] = tickRow(
      "Blank them out of the action log too. The lines stay, with " +
        "\"erased\" where their id and name were.",
      true
    );
    // The log is what shows who did what. Giving it up is asked for, not assumed.
    box.checked = false;
    ticks.append(row);
    body.append(ticks);

    typedConfirm(body, `Type ${word} to go ahead`, "Erase their data", async (typed) => {
      const out = await api("/api/console/staff-data/erase", {
        method: "POST",
        body: { user_id: p.id, confirm: typed, log: box.checked },
      });
      closeDetail();
      const text = erasedWords(out.erased || {});
      toast(text);
      setMsg($("owner-data-msg"), out.problem || text, out.problem ? "error" : "ok");
      $("owner-data-id").value = "";
      await refreshOwnerData().catch(() => {});
      if (maySee("staff")) refreshStaff().catch(() => {});
      if (maySee("audit")) refreshAudit().catch(() => {});
    });
  });
}

$("owner-data-find").addEventListener("click", () => {
  const id = $("owner-data-id").value.trim();
  if (!/^\d{15,20}$/.test(id)) {
    setMsg($("owner-data-msg"), "A Discord user id is 15 to 20 digits.", "error");
    return;
  }
  lookUpStaffData(id);
});

$("owner-data-id").addEventListener("keydown", (event) => {
  if (event.key === "Enter") $("owner-data-find").click();
});

$("owner-data-refresh").addEventListener("click", () => {
  setMsg($("owner-data-msg"), "");
  refreshOwnerData().catch((e) => setMsg($("owner-data-msg"), e.message, "error"));
});

/* ---- security: the lockdown, the anti-nuke's alerts, what they need ---- */

const securityState = { data: null };

async function refreshSecurity({ quiet = false } = {}) {
  if (!maySee("security") || !state.serverId) return;
  securityState.data = await api("/api/security", { quiet });
  renderSecurity();
}

function incidentWords(row) {
  if (row.restored_at) return `Roles taken, then given back by ${row.restored_by}`;
  if (row.action === "stripped") return `${howMany(row.roles, "role")} taken away`;
  if (row.action === "kicked") return "A bot: kicked";
  if (row.action === "trusted") return "Trusted: left alone";
  if (row.action === "gone") return "Already gone";
  return "Nothing could be done";
}

function renderSecurity() {
  const d = securityState.data;
  if (!d) return;
  const lock = d.lockdown;
  renderTiles("security-stats", [
    [
      "Anti-raid",
      d.raid_enabled ? "on" : "off",
      d.raid_enabled && !d.members_intent ? "cannot see anyone join" : "",
      d.raid_enabled && d.members_intent ? "ok" : "warn",
    ],
    ["Anti-nuke", d.nuke_enabled ? "on" : "off", "", d.nuke_enabled ? "ok" : "warn"],
    [
      "Alerts go to",
      d.alert_channel ? `#${d.alert_channel}` : "nowhere",
      d.alert_is_fallback ? "the log channel, as none is chosen" : "",
      d.alert_channel ? "" : "warn",
    ],
    ["Server log", d.log_channel ? `#${d.log_channel}` : "off", "", ""],
    ["Lockdown", lock ? "on" : "no", lock ? `since ${ago(lock.started_at)}` : "", lock ? "warn" : ""],
  ]);

  // ---- the lockdown
  const lockChip = $("security-lockdown-chip");
  lockChip.textContent = lock ? "locked down" : "not locked down";
  lockChip.className = lock ? "chip chip-plain chip-warn" : "chip chip-plain chip-idle";
  const lockText = $("security-lockdown-state");
  lockText.hidden = !lock;
  if (lock) {
    const parts = [`Locked down ${ago(lock.started_at)} by ${lock.started_by}: ${lock.reason}.`];
    parts.push(lock.ends_at ? `It lifts itself at ${dateWords(lock.ends_at)}.` : "It lasts until somebody ends it.");
    if (lock.joined) {
      parts.push(
        `${howMany(lock.joined, "account")} joined in the wave` +
          (lock.kicked ? `, ${lock.kicked} kicked so far.` : ".")
      );
    }
    if (!lock.talk_locked) parts.push("Members were not stopped from talking: the bot lacks Manage Roles.");
    if (!lock.invites_paused) parts.push("Invites are not paused.");
    lockText.textContent = parts.join(" ");
  }
  $("security-lockdown-start").hidden = Boolean(lock);
  $("security-lockdown-end").hidden = !lock;
  const kick = $("security-lockdown-kick");
  kick.hidden = !(lock && lock.joined);
  if (lock && lock.joined) kick.textContent = `Kick the ${howMany(lock.joined, "new account")}`;

  // ---- what the protections need
  const list = $("security-checks");
  list.innerHTML = "";
  const checks = d.running
    ? d.checks || []
    : [{ ok: false, text: "The security part of the bot is running", fix: "It did not load. data\\bot.log on the server PC says why." }];
  for (const check of checks) {
    const li = make("li", check.ok ? "ready-item is-ok" : "ready-item is-bad");
    const text = make("span", "", check.text);
    if (!check.ok && check.fix) text.append(make("span", "ready-fix", check.fix));
    li.append(make("span", "ready-mark", check.ok ? "✓" : "!"), text);
    list.append(li);
  }

  // ---- the anti-nuke's alerts
  const rows = d.incidents || [];
  $("security-incident-count").textContent = rows.length ? howMany(rows.length, "alert") : "none";
  const body = $("security-incidents").querySelector("tbody");
  body.innerHTML = "";
  for (const row of rows) {
    const tr = document.createElement("tr");
    const when = make("td");
    when.append(timeEl(row.at));
    const who = make("td");
    who.append(person(row.user_name, row.user_id));
    const done = make("td", "", incidentWords(row));
    if (row.problem) done.append(make("span", "fine muted cell-sub", row.problem));
    const act = make("td", "cell-act");
    if (row.action === "stripped" && row.roles && !row.restored_at) {
      const button = make("button", "btn btn-ghost btn-sm", "Give roles back");
      button.type = "button";
      button.addEventListener("click", () => giveRolesBack(row, button));
      act.append(button);
    }
    tr.append(when, who, make("td", "", `${row.count} ${row.what}`), done, act);
    body.append(tr);
  }
  $("security-incidents").closest(".table-wrap").hidden = rows.length === 0;
  $("security-incidents-empty").hidden = rows.length > 0;
}

async function giveRolesBack(row, button) {
  const ok = window.confirm(
    `Give ${row.user_name || row.user_id} back the ${howMany(row.roles, "role")} the anti-nuke took?`
  );
  if (!ok) return;
  button.disabled = true;
  try {
    const out = await api("/api/security/restore", { method: "POST", body: { incident_id: row.id } });
    toast(`Gave back ${howMany(out.given, "role")}.` + (out.missing ? ` ${out.missing} no longer exist.` : ""));
    await refreshSecurity();
  } catch (e) {
    toast(e.message, "error");
    button.disabled = false;
  }
}

async function lockdownAction(body, working, done) {
  const msg = $("security-lockdown-msg");
  setMsg(msg, working, "ok");
  try {
    const out = await api("/api/security/lockdown", { method: "POST", body });
    const problems = out.problems || [];
    setMsg(msg, problems.length ? problems.join(" ") : done, problems.length ? "error" : "ok");
    toast(done);
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
  await refreshSecurity().catch(() => {});
  refreshStatus().catch(() => {});
}

$("security-lockdown-start").addEventListener("click", () => {
  const reason = window.prompt(
    "Lock the server down? Everyone is stopped from talking and invites are paused.\n\n" +
      "A reason, said in the alert (you can leave it empty):",
    ""
  );
  if (reason === null) return;
  lockdownAction({ action: "start", reason }, "Locking down...", "The server is locked down.");
});

$("security-lockdown-end").addEventListener("click", () => {
  lockdownAction({ action: "end" }, "Ending the lockdown...", "The lockdown is over.");
});

$("security-lockdown-kick").addEventListener("click", async () => {
  const lock = securityState.data && securityState.data.lockdown;
  if (!lock) return;
  const ok = window.confirm(
    `Kick the ${howMany(lock.joined, "account")} that joined in the wave? ` +
      "Staff, bots and anyone trusted are left alone."
  );
  if (!ok) return;
  const msg = $("security-lockdown-msg");
  setMsg(msg, "Kicking...", "ok");
  try {
    const out = await api("/api/security/kick", { method: "POST", body: { lockdown_id: lock.id } });
    setMsg(msg, out.text, "ok");
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
  refreshSecurity().catch(() => {});
});

$("security-test").addEventListener("click", async () => {
  const msg = $("security-test-msg");
  setMsg(msg, "");
  try {
    const out = await api("/api/security/test", { method: "POST", body: {} });
    setMsg(msg, `A test alert was posted in ${out.channel}.`, "ok");
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

/* ---- server layout: snapshots, and rebuilding from one ---- */

const LAYOUT = "/api/console/layout";
const LAYOUT_COMPARE = "/api/console/layout/compare";
const layoutState = { data: null, polling: null };

async function refreshOwnerLayout({ quiet = false } = {}) {
  if (!maySee("owner") || !state.serverId) return;
  layoutState.data = await api(LAYOUT, { quiet });
  renderOwnerLayout();
  const job = layoutState.data.job;
  if (job && !job.done) pollLayoutJob();
}

function pollLayoutJob() {
  if (layoutState.polling) return;
  layoutState.polling = setInterval(async () => {
    let data = null;
    try {
      data = await api(LAYOUT, { quiet: true });
    } catch (_) {
      data = null;
    }
    if (data) {
      layoutState.data = data;
      renderOwnerLayout();
    }
    if (!data || !data.job || data.job.done) {
      clearInterval(layoutState.polling);
      layoutState.polling = null;
      if (data && data.job) toast(data.job.error ? "The rebuild stopped part-way." : "The rebuild has finished.");
    }
  }, 2000);
}

function renderOwnerLayout() {
  const d = layoutState.data;
  if (!d) return;
  const rows = d.snapshots || [];
  $("owner-layout-count").textContent = rows.length ? howMany(rows.length, "snapshot") : "no snapshots";
  const notes = [];
  if (!d.running) notes.push("The layout part of the bot is not running, so nothing can be taken or rebuilt.");
  if (!d.enabled) notes.push("Daily snapshots are off (snapshots.enabled in config.json). Taking one by hand still works.");
  if (!d.members_known) {
    notes.push(
      "The bot cannot see the member list, so snapshots do not record who held each role, " +
        "and a rebuilt role goes back to nobody. The Security tab says how to fix that."
    );
  }
  const note = $("owner-layout-note");
  note.hidden = notes.length === 0;
  note.textContent = notes.join(" ");

  const job = d.job;
  const feed = $("owner-layout-job");
  feed.hidden = !job;
  feed.innerHTML = "";
  if (job) {
    const head = job.done ? (job.error ? "The rebuild stopped." : "The rebuild has finished.") : "Rebuilding...";
    feed.append(make("div", "feed-row", `${head} From the snapshot taken ${snapshotWhen(job.snapshot, rows)}.`));
    for (const line of job.lines || []) feed.append(make("div", "feed-row", line));
  }
  $("owner-layout-take").disabled = Boolean(job && !job.done);

  const body = $("owner-layouts").querySelector("tbody");
  body.innerHTML = "";
  for (const row of rows) {
    const tr = document.createElement("tr");
    const taken = make("td");
    taken.append(make("span", "", dateWords(row.taken_at)), make("span", "fine muted cell-sub", ago(row.taken_at)));
    const act = make("td", "cell-act");
    const button = make("button", "btn btn-ghost btn-sm", "Compare...");
    button.type = "button";
    button.addEventListener("click", () => compareLayout(row));
    act.append(button);
    tr.append(
      taken,
      make("td", "", String(row.roles)),
      make("td", "", String(row.channels)),
      make("td", row.members_known ? "" : "muted", row.members_known ? String(row.holders) : "not known"),
      make("td", "", sizeWords(row.size)),
      act
    );
    body.append(tr);
  }
  $("owner-layouts").closest(".table-wrap").hidden = rows.length === 0;
  $("owner-layouts-empty").hidden = rows.length > 0;
}

function snapshotWhen(id, rows) {
  const row = (rows || []).find((r) => r.id === id);
  if (row) return dateWords(row.taken_at);
  const m = /^(\d{4})(\d{2})(\d{2})-(\d{2})(\d{2})/.exec(String(id || ""));
  return m ? `${m[1]}-${m[2]}-${m[3]} at ${m[4]}:${m[5]}` : String(id || "");
}

async function compareLayout(row) {
  const msg = $("owner-layout-msg");
  setMsg(msg, "");
  let diff;
  try {
    diff = await api(`${LAYOUT_COMPARE}?id=${encodeURIComponent(row.id)}`);
  } catch (e) {
    setMsg(msg, e.message, "error");
    return;
  }
  const roles = diff.roles || [];
  const channels = diff.channels || [];
  openDetail("Rebuild from a snapshot", (body) => {
    body.append(
      metaGrid([
        ["Taken", dateWords(diff.taken_at)],
        ["Roles missing now", String(roles.length)],
        ["Channels missing now", String(channels.length)],
      ])
    );
    if (!roles.length && !channels.length) {
      body.append(
        make("p", "alert alert-ok", "Everything in this snapshot is still in the server. There is nothing to rebuild.")
      );
      const row = make("div", "btn-row dialog-actions");
      const close = make("button", "btn btn-ghost", "Close");
      close.type = "button";
      close.addEventListener("click", closeDetail);
      row.append(close);
      body.append(row);
      return;
    }
    if (roles.length) {
      body.append(
        make(
          "p",
          "",
          "Roles: " + roles.map((r) => `@${r.name}` + (r.holders ? ` (${r.holders})` : "")).join(", ")
        )
      );
    }
    if (channels.length) {
      body.append(
        make(
          "p",
          "",
          "Channels: " + channels.map((c) => (c.kind === "category" ? c.name.toUpperCase() : `#${c.name}`)).join(", ")
        )
      );
    }
    body.append(
      make(
        "p",
        "alert alert-warn",
        "These are made again in the server, with their old permissions, and each " +
          "recreated role goes back to the members who held it. Nothing still in the " +
          "server is deleted or changed. Messages, threads, emoji and webhooks cannot " +
          "be brought back."
      )
    );
    if (!diff.members_known) {
      body.append(
        make("p", "fine muted", "This snapshot does not know who held each role, so the roles go back to nobody.")
      );
    }
    typedConfirm(body, `Type ${diff.word || "REBUILD"} to go ahead`, "Rebuild", async (typed) => {
      await api("/api/console/layout/rebuild", { method: "POST", body: { id: row.id, confirm: typed } });
      closeDetail();
      toast("Rebuilding. Progress shows under Server layout.");
      await refreshOwnerLayout();
      pollLayoutJob();
    });
  });
}

$("owner-layout-take").addEventListener("click", async () => {
  const msg = $("owner-layout-msg");
  setMsg(msg, "Taking a snapshot...", "ok");
  try {
    await api("/api/console/layout/take", { method: "POST", body: {} });
    setMsg(msg, "Snapshot taken.", "ok");
    await refreshOwnerLayout();
  } catch (e) {
    setMsg(msg, e.message, "error");
  }
});

$("owner-layout-refresh").addEventListener("click", () => {
  setMsg($("owner-layout-msg"), "");
  refreshOwnerLayout().catch((e) => setMsg($("owner-layout-msg"), e.message, "error"));
});

/* ---- the Stats tab: numbers about the bot itself ---- */

const STATS = "/api/console/stats";
const statsState = { data: null, at: 0, timer: null, ticks: 0, busy: false };

function two(n) {
  return String(n).padStart(2, "0");
}

/* "3 d 04:12:09": a clock that visibly moves. */
function uptimeClock(seconds) {
  const s = Math.max(0, Math.floor(Number(seconds) || 0));
  const d = Math.floor(s / 86400);
  const hms = `${two(Math.floor((s % 86400) / 3600))}:${two(Math.floor((s % 3600) / 60))}:${two(s % 60)}`;
  return d ? `${d} d ${hms}` : hms;
}

function lasted(seconds) {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  if (s < 60) return `${s} s`;
  return spanWords(s);
}

/* Rounded down, so a bot that was down for a minute never shows 100%. */
function percent(fraction) {
  if (fraction == null) return "-";
  if (fraction >= 1) return "100%";
  return `${(Math.floor(fraction * 10000) / 100).toFixed(2)}%`;
}

function upTone(fraction) {
  if (fraction == null) return "";
  if (fraction >= 0.999) return "ok";
  return fraction >= 0.98 ? "" : "warn";
}

function count(n) {
  return n == null ? "-" : Number(n).toLocaleString();
}

function dayWords(day, long) {
  const [y, m, d] = String(day).split("-").map((part) => parseInt(part, 10));
  const date = new Date(y, m - 1, d);
  return date.toLocaleDateString(
    undefined,
    long ? { weekday: "short", day: "numeric", month: "short" } : { day: "numeric", month: "short" }
  );
}

function statsNow() {
  const d = statsState.data;
  return d ? d.now + (Date.now() / 1000 - statsState.at) : Date.now() / 1000;
}

async function refreshStats({ quiet = false } = {}) {
  if (!maySee("stats") || statsState.busy) return;
  statsState.busy = true;
  try {
    statsState.data = await api(STATS, { quiet });
    statsState.at = Date.now() / 1000;
  } finally {
    statsState.busy = false;
  }
  renderStatsTab();
  // Live while the tab is on screen: the clocks every second, everything
  // else every five.
  if (!statsState.timer) {
    statsState.timer = setInterval(() => {
      if (state.view !== "stats" || !state.token) {
        clearInterval(statsState.timer);
        statsState.timer = null;
        return;
      }
      if (document.hidden) return;
      statsState.ticks += 1;
      if (statsState.ticks % 5 === 0 && !state.offline) {
        refreshStats({ quiet: true }).catch(() => {});
      } else {
        renderUptimeTiles();
      }
    }, 1000);
  }
}

function renderStatsTab() {
  const d = statsState.data;
  if (!d) return;
  renderUptimeTiles();
  renderStatsCharts();

  const u = d.uptime;
  const runs = $("stats-runs").querySelector("tbody");
  runs.innerHTML = "";
  for (const run of u.recent || []) {
    const tr = document.createElement("tr");
    tr.append(
      make("td", "", dateWords(run.from)),
      make("td", run.now ? "muted" : "", run.now ? "still running" : dateWords(run.to)),
      make("td", "", lasted((run.now ? statsNow() : run.to) - run.from))
    );
    runs.append(tr);
  }
  const upTable = $("stats-uptime-table").querySelector("tbody");
  upTable.innerHTML = "";
  for (const day of [...(u.daily || [])].reverse()) {
    const tr = document.createElement("tr");
    tr.append(make("td", "", dayWords(day.day, true)), make("td", "", day.up == null ? "not tracked" : percent(day.up)));
    upTable.append(tr);
  }

  const dc = d.discord;
  const connection = $("stats-connection");
  connection.textContent = dc.connected_since ? "connected" : "not connected";
  connection.className = dc.connected_since ? "chip chip-ok" : "chip chip-danger";
  renderTiles("stats-discord", [
    [
      "Latency now",
      dc.latency_ms != null ? `${Math.round(dc.latency_ms)} ms` : "-",
      dc.latency_avg != null
        ? `last hour: avg ${Math.round(dc.latency_avg)}, best ${Math.round(dc.latency_min)}, worst ${Math.round(dc.latency_max)}`
        : "",
      dc.latency_ms != null && dc.latency_ms > 400 ? "warn" : "",
    ],
    ["Servers", dc.servers, "", ""],
    ["Members", dc.members, "across every server", ""],
    ["Channels", dc.channels, "", ""],
    ["Roles", dc.roles, "", ""],
    ["People in memory", dc.users_seen, "users the bot holds right now", ""],
    ["Slash commands", dc.commands, "subcommands included", ""],
    [
      "Connection drops",
      dc.disconnects,
      dc.last_disconnect ? `last one ${ago(dc.last_disconnect)}, picked up again ${dc.resumes} times` : "none since it started",
      "",
    ],
    [
      "Member list",
      dc.members_intent ? "on" : "off",
      dc.members_intent ? "joins and leaves are seen" : "joins and leaves cannot be seen",
      dc.members_intent ? "" : "warn",
    ],
  ]);

  const a = d.activity;
  $("stats-counting").textContent = a.counting_since
    ? `Counting since ${dayWords(a.counting_since, true)}`
    : "Counting from now on";
  const rows = [
    ["messages", "Messages"],
    ["commands", "Slash commands"],
    ["buttons", "Buttons and menus"],
    ["forms", "Forms sent"],
    ["joins", "People joined"],
    ["leaves", "People left"],
  ];
  const act = $("stats-activity").querySelector("tbody");
  act.innerHTML = "";
  for (const [key, label] of rows) {
    const tr = document.createElement("tr");
    tr.append(
      make("td", "", label),
      make("td", "", count(a.today[key])),
      make("td", "", count(a.week[key])),
      make("td", "", count(a.month[key])),
      make("td", "", count(a.all[key]))
    );
    act.append(tr);
  }
  const days = $("stats-days").querySelector("tbody");
  days.innerHTML = "";
  for (const day of [...(a.daily || [])].reverse()) {
    const tr = document.createElement("tr");
    tr.append(make("td", "", dayWords(day.day, true)));
    for (const [key] of rows) tr.append(make("td", "", count(day[key])));
    days.append(tr);
  }
  const weekly = new Map((a.top_week || []).map(([name, n]) => [name, n]));
  const cmds = $("stats-commands").querySelector("tbody");
  cmds.innerHTML = "";
  for (const [name, n] of a.top_all || []) {
    const tr = document.createElement("tr");
    tr.append(make("td", "mono", name), make("td", "", count(weekly.get(name) || 0)), make("td", "", count(n)));
    cmds.append(tr);
  }
  $("stats-commands").closest(".table-wrap").hidden = !(a.top_all || []).length;
  $("stats-commands-empty").hidden = (a.top_all || []).length > 0;

  const m = d.machine;
  const data = d.data;
  const mem = m.pc_memory;
  const freeShare = data.disk_free != null && data.disk_total ? data.disk_free / data.disk_total : null;
  renderTiles("stats-machine", [
    ["Bot memory", m.bot_memory ? sizeWords(m.bot_memory.now) : "-", m.bot_memory ? `at most ${sizeWords(m.bot_memory.peak)}` : "", ""],
    ["Bot CPU", m.cpu.bot != null ? `${m.cpu.bot}%` : "-", `of all ${m.cpus} cores together`, ""],
    ["PC CPU", m.cpu.pc != null ? `${m.cpu.pc}%` : "-", "everything running on the PC", m.cpu.pc >= 90 ? "warn" : ""],
    ["PC memory", mem ? `${mem.load}%` : "-", mem ? `${sizeWords(mem.used)} of ${sizeWords(mem.total)}` : "", mem && mem.load >= 90 ? "warn" : ""],
    [
      "Reaction delay",
      m.loop_delay_ms != null ? `${m.loop_delay_ms} ms` : "-",
      m.loop_delay_max_ms != null ? `worst ${m.loop_delay_max_ms} ms in the last minute` : "",
      m.loop_delay_max_ms >= 250 ? "warn" : "",
    ],
    ["Threads", m.threads, "", ""],
    ["Background jobs", m.tasks, "running inside the bot", ""],
    [
      "Disk free",
      data.disk_free != null ? sizeWords(data.disk_free) : "-",
      data.disk_total ? `of ${sizeWords(data.disk_total)}` : "",
      freeShare != null && freeShare < 0.1 ? "warn" : "",
    ],
  ]);

  const r = d.records;
  renderTiles("stats-records", [
    ["Tickets", r.tickets, `${count(r.tickets_open)} open`, ""],
    ["Applications", r.applications, `${count(r.applications_pending)} waiting`, ""],
    ["Staff record lines", r.staff_records, "", ""],
    ["Lockdowns", r.lockdowns, "", ""],
    ["Anti-nuke alerts", r.nuke_incidents, "", ""],
    ["Audit log lines", data.audit_lines, "", ""],
  ]);
  $("stats-data-read").textContent = `Measured ${ago(data.read_at)}`;
  const parts = [
    ["database", "Database"],
    ["audit_log", "Audit log"],
    ["backups", "Backups"],
    ["transcripts", "Ticket transcripts"],
    ["archives", "Wipe archives"],
    ["layouts", "Server layout snapshots"],
    ["logs", "Log files"],
    ["window", "This window's browser profile"],
  ];
  const sizes = $("stats-data").querySelector("tbody");
  sizes.innerHTML = "";
  for (const [key, label] of parts) {
    const tr = document.createElement("tr");
    tr.append(make("td", "", label), make("td", "", sizeWords(data.parts[key])));
    sizes.append(tr);
  }
  const total = document.createElement("tr");
  total.className = "row-total";
  total.append(make("td", "", "All of it"), make("td", "", sizeWords(data.total)));
  sizes.append(total);

  const lg = d.log;
  const p = d.panel;
  renderTiles("stats-health", [
    ["Errors", lg.errors, "since the bot started", lg.errors ? "warn" : "ok"],
    ["Warnings", lg.warnings, "since the bot started", ""],
    ["Panel requests", p.requests, "since the bot started", ""],
    ["Web panel sign-ins", p.web, "signed in now", ""],
    ["Owner windows", p.window, "open now, this one included", ""],
    ["Tray icon", p.tray ? "running" : "not running", p.tray ? "" : "down alerts and restarts need it", p.tray ? "ok" : "warn"],
  ]);
  const errors = $("stats-errors");
  errors.innerHTML = "";
  for (const item of lg.last || []) {
    const row = make("div", "feed-row");
    row.append(timeEl(item.at), make("span", "mono muted", item.where), make("span", "", item.text));
    errors.append(row);
  }
  errors.hidden = !(lg.last || []).length;
  $("stats-errors-empty").hidden = (lg.last || []).length > 0;

  const v = d.versions;
  const versions = $("stats-versions").querySelector("tbody");
  versions.innerHTML = "";
  for (const [label, value] of [
    ["Bot", `v${v.bot}`],
    ["Update built", v.built ? String(v.built).replace("T", " ").slice(0, 16) : "not recorded"],
    ["Python", v.python],
    ["discord.py", v.discord_py],
    ["aiohttp", v.aiohttp],
    ["Windows", v.system],
    ["Process id", String(v.pid)],
  ]) {
    const tr = document.createElement("tr");
    tr.append(make("th", "", label), make("td", "mono", value || "-"));
    versions.append(tr);
  }
}

/* The tiles that tick: drawn from the last reading plus the time since. */
function renderUptimeTiles() {
  const d = statsState.data;
  if (!d) return;
  const now = statsNow();
  const u = d.uptime;
  const dc = d.discord;
  const outage = u.last_outage;
  renderTiles("stats-uptime", [
    ["Bot on for", uptimeClock(now - d.process_started), `since ${dateWords(d.process_started)}`, ""],
    [
      "Connected to Discord",
      dc.connected_since ? uptimeClock(now - dc.connected_since) : "not now",
      dc.connected_since ? `since ${dateWords(dc.connected_since)}` : "trying to get back",
      dc.connected_since ? "" : "warn",
    ],
    ["PC on for", d.machine.pc_up != null ? uptimeClock(d.machine.pc_up + (now - d.now)) : "-", "since Windows last started", ""],
    ["Up, last 24 hours", percent(u.day), u.day == null ? "not enough tracked yet" : "", upTone(u.day)],
    ["Up, last 7 days", percent(u.week), `${howMany(u.outages_week, "outage")}, ${lasted(u.down_week)} down in all`, upTone(u.week)],
    ["Up, last 30 days", percent(u.month), "", upTone(u.month)],
    ["Starts, last 7 days", u.starts_week, "every restart, update and crash", ""],
    ["Longest run", lasted(u.longest), "", ""],
    [
      "Last down",
      outage ? ago(outage.to) : "not yet",
      outage ? `for ${lasted(outage.to - outage.from)}` : "not since tracking began",
      "",
    ],
  ]);
  $("stats-updated").textContent = `Tracking since ${dateWords(u.since)}`;
}

/* ---- the three charts ---- */

const SVG_NS = "http://www.w3.org/2000/svg";

function svgEl(tag, attrs = {}, className = "") {
  const el = document.createElementNS(SVG_NS, tag);
  for (const [key, value] of Object.entries(attrs)) el.setAttribute(key, String(value));
  if (className) el.setAttribute("class", className);
  return el;
}

function svgText(x, y, text, className, anchor = "start") {
  const el = svgEl("text", { x, y, "text-anchor": anchor }, className);
  el.textContent = text;
  return el;
}

/* The one tooltip a chart has: the value first, then what it belongs to. */
function showTip(host, x, y, value, label) {
  let tip = host.querySelector(".chart-tip");
  if (!tip) {
    tip = make("div", "chart-tip");
    host.append(tip);
  }
  tip.textContent = "";
  tip.append(make("strong", "", value), make("span", "", label));
  tip.style.left = `${Math.max(40, Math.min(host.clientWidth - 40, x))}px`;
  tip.style.top = `${y}px`;
  tip.hidden = false;
}

function hideTip(host) {
  const tip = host.querySelector(".chart-tip");
  if (tip) tip.hidden = true;
}

/* A bar with a 4px rounded end, square where it meets the baseline. */
function barPath(x, y, w, h, r) {
  const k = Math.min(r, w / 2, h);
  return `M${x},${y + h}V${y + k}Q${x},${y} ${x + k},${y}H${x + w - k}Q${x + w},${y} ${x + w},${y + k}V${y + h}Z`;
}

function niceMax(value) {
  const v = Math.max(1, value * 1.1);
  const power = 10 ** Math.floor(Math.log10(v));
  for (const step of [1, 2, 2.5, 5, 10]) {
    if (step * power >= v) return step * power;
  }
  return 10 * power;
}

const CHART = { height: 160, left: 44, right: 10, top: 12, bottom: 26 };

function chartFrame(host, label) {
  host.textContent = "";
  const width = Math.max(300, Math.round(host.clientWidth || 640));
  const root = svgEl("svg", { viewBox: `0 0 ${width} ${CHART.height}`, role: "img", "aria-label": label }, "chart-svg");
  return { root, width, plotW: width - CHART.left - CHART.right, plotH: CHART.height - CHART.top - CHART.bottom };
}

function chartGrid(root, width, plotH, max, axis) {
  for (const f of [0, 0.5, 1]) {
    const y = CHART.top + plotH - f * plotH;
    root.append(svgEl("line", { x1: CHART.left, x2: width - CHART.right, y1: y, y2: y }, "chart-grid"));
    root.append(svgText(CHART.left - 8, y + 4, axis(max * f), "chart-axis", "end"));
  }
}

/* One series of bars, one per day. Every bar's slot is its hover target. */
function drawBars(host, rows, { label, max, axis, format, emptyText }) {
  const { root, width, plotW, plotH } = chartFrame(host, label);
  const top = max || niceMax(Math.max(0, ...rows.map((row) => row.value || 0)));
  chartGrid(root, width, plotH, top, axis);
  const slot = plotW / Math.max(1, rows.length);
  const barW = Math.min(24, Math.max(2, slot - 2));
  const base = CHART.top + plotH;
  rows.forEach((row, i) => {
    const x = CHART.left + i * slot + (slot - barW) / 2;
    const h = row.value ? Math.max(1, (row.value / top) * plotH) : 0;
    let bar = null;
    if (h) {
      bar = svgEl("path", { d: barPath(x, base - h, barW, h, 4) }, "chart-bar");
      root.append(bar);
    }
    if ((rows.length - 1 - i) % 2 === 0) {
      root.append(svgText(x + barW / 2, CHART.height - 8, row.short, "chart-axis", "middle"));
    }
    const words = row.value == null ? emptyText : format(row.value);
    const hit = svgEl("rect", { x: CHART.left + i * slot, y: CHART.top, width: slot, height: plotH, tabindex: 0 }, "chart-hit");
    hit.setAttribute("aria-label", `${row.long}: ${words}`);
    const show = () => {
      if (bar) bar.classList.add("is-hot");
      showTip(host, x + barW / 2, base - h - 6, words, row.long);
    };
    const hide = () => {
      if (bar) bar.classList.remove("is-hot");
      hideTip(host);
    };
    hit.addEventListener("pointerenter", show);
    hit.addEventListener("focus", show);
    hit.addEventListener("pointerleave", hide);
    hit.addEventListener("blur", hide);
    root.append(hit);
  });
  host.append(root);
}

/* Latency over the last hour: a line, a faint wash under it, the latest
   reading labelled, and a crosshair that snaps to the nearest reading. */
function drawLine(host, points, { label, unit, emptyText }) {
  const { root, width, plotW, plotH } = chartFrame(host, label);
  if (points.length < 2) {
    root.append(svgText(width / 2, CHART.height / 2, emptyText, "chart-empty", "middle"));
    host.append(root);
    return;
  }
  const t0 = points[0][0];
  const span = Math.max(60, points[points.length - 1][0] - t0);
  const top = niceMax(Math.max(...points.map((p) => p[1])));
  const base = CHART.top + plotH;
  const xOf = (t) => CHART.left + ((t - t0) / span) * plotW;
  const yOf = (v) => base - (v / top) * plotH;
  chartGrid(root, width, plotH, top, (v) => `${Math.round(v)} ${unit}`);

  const line = points.map((p, i) => `${i ? "L" : "M"}${xOf(p[0]).toFixed(1)},${yOf(p[1]).toFixed(1)}`).join("");
  const last = points[points.length - 1];
  root.append(svgEl("path", { d: `${line}L${xOf(last[0]).toFixed(1)},${base}L${xOf(t0).toFixed(1)},${base}Z` }, "chart-area"));
  root.append(svgEl("path", { d: line }, "chart-line"));
  root.append(svgEl("circle", { cx: xOf(last[0]), cy: yOf(last[1]), r: 4 }, "chart-dot"));
  root.append(svgText(xOf(last[0]) - 8, yOf(last[1]) - 10, `${Math.round(last[1])} ${unit}`, "chart-label", "end"));
  root.append(svgText(CHART.left, CHART.height - 8, `${Math.round(span / 60)} min ago`, "chart-axis", "start"));
  root.append(svgText(width - CHART.right, CHART.height - 8, "now", "chart-axis", "end"));

  const cross = svgEl("line", { x1: 0, x2: 0, y1: CHART.top, y2: base, visibility: "hidden" }, "chart-cross");
  const dot = svgEl("circle", { cx: 0, cy: 0, r: 4, visibility: "hidden" }, "chart-dot");
  root.append(cross, dot);
  let at = points.length - 1;
  const point = (i) => {
    at = Math.max(0, Math.min(points.length - 1, i));
    const [t, v] = points[at];
    const x = xOf(t);
    cross.setAttribute("x1", x);
    cross.setAttribute("x2", x);
    cross.setAttribute("visibility", "visible");
    dot.setAttribute("cx", x);
    dot.setAttribute("cy", yOf(v));
    dot.setAttribute("visibility", "visible");
    showTip(host, x, yOf(v) - 8, `${Math.round(v)} ${unit}`, new Date(t * 1000).toLocaleTimeString());
  };
  const away = () => {
    cross.setAttribute("visibility", "hidden");
    dot.setAttribute("visibility", "hidden");
    hideTip(host);
  };
  const hit = svgEl("rect", { x: CHART.left, y: CHART.top, width: plotW, height: plotH, tabindex: 0 }, "chart-hit");
  hit.setAttribute("aria-label", `${label}. Latest ${Math.round(last[1])} ${unit}. Arrow keys step through the readings.`);
  hit.addEventListener("pointermove", (event) => {
    const box = root.getBoundingClientRect();
    const x = ((event.clientX - box.left) / box.width) * width;
    const t = t0 + ((x - CHART.left) / plotW) * span;
    let best = 0;
    for (let i = 1; i < points.length; i += 1) {
      if (Math.abs(points[i][0] - t) < Math.abs(points[best][0] - t)) best = i;
    }
    point(best);
  });
  hit.addEventListener("pointerleave", away);
  hit.addEventListener("focus", () => point(points.length - 1));
  hit.addEventListener("blur", away);
  hit.addEventListener("keydown", (event) => {
    if (event.key === "ArrowLeft") point(at - 1);
    else if (event.key === "ArrowRight") point(at + 1);
    else return;
    event.preventDefault();
  });
  root.append(hit);
  host.append(root);
}

/* A chart somebody is pointing at, or has focused, is left alone until they
   are done: redrawing it would take the readout away from under them. */
function chartInUse(host) {
  return host.matches(":hover") || host.contains(document.activeElement);
}

function renderStatsCharts({ force = false } = {}) {
  const d = statsState.data;
  if (!d || state.view !== "stats") return;
  const free = (id) => force || !chartInUse($(id));
  if (free("stats-uptime-chart")) drawBars(
    $("stats-uptime-chart"),
    (d.uptime.daily || []).map((day) => ({
      value: day.up,
      short: dayWords(day.day, false),
      long: dayWords(day.day, true),
    })),
    {
      label: "Share of each day the bot was up, the last 14 days",
      max: 1,
      axis: (v) => `${Math.round(v * 100)}%`,
      format: (v) => `${percent(v)} up`,
      emptyText: "not tracked yet",
    }
  );
  if (free("stats-latency-chart")) drawLine($("stats-latency-chart"), d.discord.latency || [], {
    label: "Discord latency over the last hour",
    unit: "ms",
    emptyText: "Gathering readings: one every 15 seconds.",
  });
  if (free("stats-activity-chart")) drawBars(
    $("stats-activity-chart"),
    (d.activity.daily || []).map((day) => ({
      value: day.messages,
      short: dayWords(day.day, false),
      long: dayWords(day.day, true),
    })),
    {
      label: "Messages sent in the bot's servers each day, the last 14 days",
      axis: (v) => count(Math.round(v)),
      format: (v) => `${count(v)} message${v === 1 ? "" : "s"}`,
      emptyText: "none",
    }
  );
}

let chartResize = 0;
window.addEventListener("resize", () => {
  clearTimeout(chartResize);
  chartResize = setTimeout(() => renderStatsCharts({ force: true }), 150);
});

/* ---- tabs in windows of their own ---- */

/* In the owner window a tab can be dragged out of the bar into a window of
   its own, and dragged back onto the bar -- the way a browser does it. The
   windows tell each other what they hold over a BroadcastChannel, which
   reaches the pages of this panel open in the same browser profile and
   nothing else. Each window keeps its own sign-in, so a torn-out tab works
   on its own, with its own server picked at the top. */
const TORN_KEY = "gio.torn";
const TAB_MARK = "gio-tab:";
const tearing = {
  out: new Set(), // main window: tabs that are in windows of their own
  heard: new Map(), // main window: when each of those last said it was open
  loaded: false, // torn window: its tab has been loaded once
  done: false, // torn window: its tab has gone back to the main window
  channel: null,
};
try {
  tearing.channel = new BroadcastChannel("gio-tabs");
} catch (_) {
  tearing.channel = null;
}

function tellWindows(message) {
  if (tearing.channel) tearing.channel.postMessage(message);
}

function tabLabel(view) {
  const label = document.querySelector(`.tab[data-view="${view}"] .tab-label`);
  return label ? label.textContent : view;
}

/* A window opened for one tab is told which in its address, and keeps it
   across a reload. */
function takeTornTab() {
  let view = "";
  const hash = location.hash || "";
  if (hash.length > 1) view = new URLSearchParams(hash.slice(1)).get("tab") || "";
  if (view) {
    history.replaceState(null, "", location.pathname + location.search);
    try {
      sessionStorage.setItem(TORN_KEY, view);
    } catch (_) {
      /* it just will not survive a reload */
    }
  } else {
    try {
      view = sessionStorage.getItem(TORN_KEY) || "";
    } catch (_) {
      view = "";
    }
  }
  return /^[a-z]+$/.test(view) && document.querySelector(`.tab[data-view="${view}"]`) ? view : "";
}

function enterTornMode() {
  document.body.classList.add("is-torn");
  $("tab-putback").hidden = false;
  document.title = `${tabLabel(state.torn)} - Goobers Internal Operations`;
  showView(state.torn);
  for (const tab of document.querySelectorAll(".tab")) tab.hidden = tab.dataset.view !== state.torn;
  tellWindows({ type: "here", view: state.torn });
  setInterval(() => {
    if (!tearing.done) tellWindows({ type: "here", view: state.torn });
  }, 2000);
  window.addEventListener("pagehide", () => {
    if (!tearing.done) tellWindows({ type: "gone", view: state.torn });
  });
}

/* This window's tab is back in the main one. A window the page itself did
   not open cannot close itself; it stops claiming the tab and says so. */
function leaveTorn() {
  tearing.done = true;
  window.close();
  setTimeout(() => {
    if (!window.closed) toast("The tab is back in the main window. This one can be closed.");
  }, 400);
}

function tearOff(view, x, y) {
  const width = Math.round(Math.min(1280, Math.max(760, window.outerWidth * 0.8)));
  const height = Math.round(Math.min(960, Math.max(560, window.outerHeight * 0.8)));
  const left = Math.max(0, Math.round(x - width / 2));
  const top = Math.max(0, Math.round(y - 30));
  const opened = window.open(
    `/#tab=${encodeURIComponent(view)}`,
    `gio-tab-${view}`,
    `popup=yes,width=${width},height=${height},left=${left},top=${top}`
  );
  if (!opened) {
    // Some browsers load a refused window's address into this one instead.
    // This window must not come back from a reload thinking it holds one tab.
    if (location.hash) history.replaceState(null, "", location.pathname + location.search);
    toast("The new window was blocked. Close this window, open it again from the tray icon, and try again.", "error");
    return;
  }
  tearing.out.add(view);
  tearing.heard.set(view, Date.now());
  applyAreas();
}

function bringBack(view) {
  tearing.heard.delete(view);
  tearing.out.delete(view);
  applyAreas();
  showView(view);
  loadView(view);
}

if (tearing.channel) {
  tearing.channel.addEventListener("message", (event) => {
    const msg = event.data || {};
    const view = typeof msg.view === "string" && /^[a-z]+$/.test(msg.view) ? msg.view : "";
    if (state.torn) {
      if (msg.type === "who") tellWindows({ type: "here", view: state.torn });
      if (msg.type === "return" && view === state.torn) leaveTorn();
      return;
    }
    if (!view || !document.querySelector(`.tab[data-view="${view}"]`)) return;
    if (msg.type === "here") {
      tearing.heard.set(view, Date.now());
      if (!tearing.out.has(view)) {
        tearing.out.add(view);
        applyAreas();
      }
    } else if (msg.type === "gone" && tearing.out.has(view)) {
      tearing.heard.delete(view);
      tearing.out.delete(view);
      applyAreas();
    } else if (msg.type === "back") {
      bringBack(view);
      window.focus();
    }
  });
}

/* A window that stopped saying it is open crashed or was killed: its tab
   comes home. */
setInterval(() => {
  if (state.torn || !tearing.out.size) return;
  let changed = false;
  for (const view of [...tearing.out]) {
    if (Date.now() - (tearing.heard.get(view) || 0) > 7000) {
      tearing.out.delete(view);
      tearing.heard.delete(view);
      changed = true;
    }
  }
  if (changed) applyAreas();
}, 3000);

$("tab-putback").addEventListener("click", () => {
  tellWindows({ type: "back", view: state.torn });
  leaveTorn();
});

$("tabs").addEventListener("dragstart", (event) => {
  const tab = event.target.closest ? event.target.closest(".tab") : null;
  if (!tab || !tab.draggable) return;
  event.dataTransfer.effectAllowed = "move";
  event.dataTransfer.setData("text/plain", `${TAB_MARK}${tab.dataset.view}:${state.torn ? "torn" : "main"}`);
  tab.classList.add("is-dragging");
});

$("tabs").addEventListener("dragend", (event) => {
  const tab = event.target.closest ? event.target.closest(".tab") : null;
  if (!tab) return;
  tab.classList.remove("is-dragging");
  if (state.torn) {
    // Dropped on the main window's bar, which has taken it back.
    if (event.dataTransfer.dropEffect !== "none") leaveTorn();
    return;
  }
  if (event.dataTransfer.dropEffect !== "none" || (event.screenX === 0 && event.screenY === 0)) return;
  const bar = $("tabs").getBoundingClientRect();
  // Where it was let go, by the page's own reckoning first; by the screen's
  // only where the browser says how big the window is.
  const offPage =
    event.clientX < 0 || event.clientY < 0 || event.clientX > window.innerWidth || event.clientY > window.innerHeight;
  const offScreen =
    window.outerWidth > 0 &&
    window.outerHeight > 0 &&
    (event.screenX < window.screenX ||
      event.screenX > window.screenX + window.outerWidth ||
      event.screenY < window.screenY ||
      event.screenY > window.screenY + window.outerHeight);
  const outside = offPage || offScreen;
  // Out of the window altogether, or well clear of the bar: the same pull a
  // browser wants before it lets go of a tab.
  if (outside || event.clientY > bar.bottom + 60) tearOff(tab.dataset.view, event.screenX, event.screenY);
});

$("tabs").addEventListener("dragover", (event) => {
  if (state.torn || !event.dataTransfer.types.includes("text/plain")) return;
  event.preventDefault();
  event.dataTransfer.dropEffect = "move";
  $("tabs").classList.add("is-drop");
});

$("tabs").addEventListener("dragleave", (event) => {
  if (!$("tabs").contains(event.relatedTarget)) $("tabs").classList.remove("is-drop");
});

$("tabs").addEventListener("drop", (event) => {
  $("tabs").classList.remove("is-drop");
  if (state.torn) return;
  const text = event.dataTransfer.getData("text/plain") || "";
  if (!text.startsWith(TAB_MARK)) return;
  event.preventDefault();
  const [view, from] = text.slice(TAB_MARK.length).split(":");
  if (from !== "torn" || !tearing.out.has(view)) return;
  tellWindows({ type: "return", view });
  bringBack(view);
});

/* Last line in the file on purpose: boot() reaches for things declared all
   the way down, and a `const` is not hoisted the way a function is. */
boot().catch(() => {});
