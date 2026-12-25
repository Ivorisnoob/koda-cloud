// Koda Cloud admin. Plain DOM, no dependencies; every value from the server is
// inserted as text, never as markup.
"use strict";

const $ = (id) => document.getElementById(id);
const reduceMotion = matchMedia("(prefers-reduced-motion: reduce)").matches;

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null || v === false) continue;
    if (k === "class") n.className = v;
    else if (k === "text") n.textContent = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v === true ? "" : v);
  }
  for (const kid of kids.flat()) {
    if (kid == null || kid === false) continue;
    n.append(kid instanceof Node ? kid : document.createTextNode(String(kid)));
  }
  return n;
}

// ---- Formatting ----

const DAY = 86400000;
const MB = 1048576;

function bytes(n) {
  if (n < 1024) return n + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (v < 10 ? Number(v.toFixed(1)) : Math.round(v)) + " " + units[i];
}

function ago(ms, now) {
  if (!ms) return "Never";
  const s = Math.max(0, (now - ms) / 1000);
  if (s < 60) return "Just now";
  if (s < 3600) return Math.floor(s / 60) + " min ago";
  if (s < 86400) return Math.floor(s / 3600) + " h ago";
  const d = Math.floor(s / 86400);
  if (d < 31) return d === 1 ? "Yesterday" : d + " days ago";
  return date(ms);
}

function lasting(ms) {
  const min = Math.floor(ms / 60000);
  if (min < 1) return "under a minute";
  if (min < 60) return min + " min";
  if (min < 1440) return `${Math.floor(min / 60)} h ${min % 60} min`;
  return plural(Math.floor(min / 1440), "day", "days");
}

function date(ms) {
  return new Date(ms).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

// Days are counted in UTC by the server, so they are named in UTC too.
function dayName(day) {
  return new Date(day * DAY).toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
}

function until(ms, now) {
  const d = Math.ceil((ms - now) / DAY);
  if (d <= 1) return "in " + Math.max(1, Math.ceil((ms - now) / 3600000)) + " h";
  return "in " + d + " days";
}

function plural(n, one, many) { return n.toLocaleString() + " " + (n === 1 ? one : many); }

function age(ms, now) {
  if (!ms) return "old";
  const d = now - ms;
  if (d < DAY) return "day";
  if (d < 7 * DAY) return "week";
  if (d < 30 * DAY) return "month";
  return "old";
}

// ---- Sigils: a 5x5 mirrored grid from the account's random id ----

function idBytes(id) {
  // FNV-1a over the id's text, stretched to 16 bytes: stable, cheap, enough to tell ids apart.
  const out = [];
  let h = 2166136261;
  for (let round = 0; round < 4; round++) {
    for (let i = 0; i < id.length; i++) { h ^= id.charCodeAt(i) + round; h = Math.imul(h, 16777619) >>> 0; }
    out.push(h & 255, (h >>> 8) & 255, (h >>> 16) & 255, (h >>> 24) & 255);
  }
  return out;
}

function sigil(id, big) {
  const b = idBytes(id);
  const hue = Math.round((b[0] / 255) * 360);
  const on = `oklch(62% 0.17 ${hue})`;
  const dim = `oklch(62% 0.17 ${hue} / 0.16)`;
  const node = el("span", { class: big ? "sigil big" : "sigil", "aria-hidden": "true" });
  for (let r = 0; r < 5; r++) {
    for (let c = 0; c < 5; c++) {
      const col = c < 3 ? c : 4 - c;
      const bit = (b[1 + r * 3 + col] ?? b[r]) & 1;
      const cell = el("i");
      cell.style.background = bit ? on : dim;
      node.append(cell);
    }
  }
  return node;
}

// ---- API ----

async function api(path, opts = {}) {
  const init = { method: opts.method || "GET", headers: {}, credentials: "same-origin" };
  if (opts.body !== undefined) {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch {
    throw new Error("The console stopped. Start koda-cloud admin again.");
  }
  if (res.status === 401) { $("locked").hidden = false; throw new Error("locked"); }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || "Something went wrong (" + res.status + ").");
  return data;
}

let toastTimer;
function toast(msg, bad) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.toggle("bad", !!bad);
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), bad ? 5000 : 2600);
}

function report(err) {
  if (err.message !== "locked") toast(err.message, true);
}

// ---- The public server: health, and whether its limits are the ones here ----

let live = null;

async function loadLive() {
  try { live = await api("/api/live"); } catch (e) { report(e); return; }
  renderHealth();
  renderNotices();
  if (current === "server") renderServer();
}

function failing() {
  return Object.entries(live?.status?.checks || {}).filter(([, c]) => c?.status !== "ok");
}

function renderHealth() {
  const say = (state, text, more) => {
    document.querySelector("#health .dot").dataset.state = state;
    $("health-text").textContent = text;
    $("health-more").textContent = more;
  };
  if (!live.configured) return say("unknown", "Server not watched", "Start with --server to see it here.");
  const host = overview?.server ? new URL(overview.server).host : "";
  if (!live.reachable) return say("down", "Server is down", host);
  const s = live.status;
  if (s.maintenance) return say("warn", "In maintenance", host);
  if (s.status !== "ok" || failing().length) return say("warn", "Server has a problem", host);
  say("ok", "Server is up", `${host}, answered in ${live.ms} ms`);
}

// Every limit of a plan: its key, its name, how to say it, and what the
// server's status calls it when that differs.
const count = (n) => Number(n || 0).toLocaleString();
const megabytes = (n) => bytes(n * MB);
const LIMITS = [
  ["devices", "Devices", count],
  ["sync_mb", "Sync storage", megabytes, "sync_bytes"],
  ["blob_mb", "File storage", megabytes, "blob_bytes"],
  ["restore_days", "Restore history", (n) => plural(n, "day", "days")],
  ["friends", "Friends", count],
  ["room_size", "People in a room", count],
  ["open_rooms", "Rooms open at once", count],
  ["shared_playlists", "Shared playlists", count],
  ["server_smart_features", "Smart features", (on) => on ? "Yes" : "No"],
  ["upload_alerts_channels", "Upload alert channels", count],
];

// The server's own value of a limit, for its default plan: the only plan its
// status tells. undefined when it doesn't say.
function serverLimit([key, , , wire]) {
  const v = live?.reachable ? live.status.limits?.[wire || key] : undefined;
  return v === undefined ? undefined : wire ? v / MB : v;
}

function differences() {
  const plan = overview?.plans.find((p) => p.name === overview.default_plan);
  if (!plan) return [];
  return LIMITS.filter((l) => serverLimit(l) !== undefined && serverLimit(l) !== plan[l[0]])
    .map((l) => ({ key: l[0], name: l[1], here: l[2](plan[l[0]]), there: l[2](serverLimit(l)), value: serverLimit(l) }));
}

function renderNotices() {
  const out = [];
  const add = (bad, title, ...text) => out.push(el("div", { class: "notice" + (bad ? " bad" : "") }, el("strong", { text: title }), text.map((t) => el("p", {}, t))));
  if (live?.configured && !live.reachable) add(true, "The public server isn't answering", live.error);
  if (live?.reachable && live.status.maintenance) add(false, "The server is in maintenance", "Apps can't sync until it's switched off.");
  for (const [name, c] of failing()) add(true, `The server's ${name.replace("_", " ")} check fails`, `It answered "${c?.status}".`);
  const diff = differences();
  if (diff.length) {
    add(false, "This console's limits aren't the server's",
      `On the ${overview.default_plan} plan: ` + diff.map((d) => `${d.name.toLowerCase()} ${d.there} on the server, ${d.here} here`).join("; ") + ".",
      ["Start the console with ", ...diff.flatMap((d, i) => [i ? " " : "", el("code", { text: `KODA_CLOUD_PLANS_${overview.default_plan}_${d.key}`.toUpperCase() + "=" + d.value })]), " to match."]);
  }
  const signups = live?.reachable && live.status.features?.registration;
  if (signups && overview && signups !== overview.registration) {
    add(false, "Signups are set differently here", `The server says "${signups}", this console "${overview.registration}". The server's is the one that counts.`);
  }
  $("notices").replaceChildren(...out);
}

// ---- Overview ----

let overview = null;
let fieldLit = false;

async function loadOverview() {
  try { overview = await api("/api/overview"); } catch (e) { report(e); return; }
  $("n-accounts").textContent = overview.counts.accounts.toLocaleString();
  const rooms = $("n-rooms");
  rooms.textContent = overview.rooms.length || "";
  rooms.classList.toggle("live", overview.rooms.length > 0);
  if (current === "overview") renderOverview();
  if (current === "friends") renderFriends();
  if (current === "server") renderServer();
  if (live) renderNotices();
}

function list(rows) {
  return el("dl", {}, rows.filter(Boolean).map(([k, v, cls]) => el("div", {}, el("dt", { text: k }), el("dd", { class: cls, text: typeof v === "number" ? v.toLocaleString() : v }))));
}

function figures(title, rows, note) {
  return el("div", {}, el("h2", { text: title }), list(rows),
    note ? el("p", { class: "fine", text: note }) : null);
}

function renderOverview() {
  const o = overview, c = o.counts;
  $("sentence").replaceChildren(...(c.accounts === 0
    ? ["No accounts yet. ", el("span", { class: "quiet", text: "The first device to sign up starts one." })]
    : [`${plural(c.accounts, "account", "accounts")}, ${plural(c.active_devices, "device", "devices")}. `,
      el("span", { class: "quiet", text: c.seen_day === 0 ? "None seen today." : `${c.seen_day} seen today.` })]));
  renderField();
  renderRooms($("rooms-now"), 2);
  $("charts").replaceChildren(
    chart("Changes synced", o.activity, "ops", "change", "changes"),
    chart("New accounts", o.activity, "accounts", "new account", "new accounts"),
    chart("New friendships", o.activity, "friends", "new friendship", "new friendships"));
  $("facts").replaceChildren(
    figures("Devices", [
      ["Seen this week", c.seen_week],
      ["Seen in 30 days", c.seen_month],
      ["Signed in now", c.sessions],
      ["Pairings in progress", c.pairings],
      ["Removed", c.removed_devices],
    ]),
    figures("Storage", [
      o.database_bytes != null && ["Database on disk", bytes(o.database_bytes)],
      ["Synced changes", bytes(c.sync_bytes)],
      ["Files", bytes(c.blob_bytes)],
      ["Changes stored", c.ops],
      ["Snapshots kept", c.snapshots],
    ], o.database_bytes != null
      ? "The database's size includes its indexes. Compare it with your database provider's limit."
      : "A SQLite database is as big as its file in the data folder."));
}

// The field: one square per active device, grouped by account, lit by how
// recently that device was seen. The accounts seen last come first, and past
// FIELD_MAX the rest are a link away.
const FIELD_MAX = 36;

function renderField() {
  const field = $("field");
  const now = overview.now_ms;
  const latest = (g) => Math.max(...g.seen);
  const all = [...overview.field].sort((a, b) => latest(b) - latest(a));
  let i = 0;
  $("field-more").hidden = all.length <= FIELD_MAX;
  $("field-more").textContent = `All ${all.length.toLocaleString()} accounts`;
  field.classList.toggle("fresh", !fieldLit);
  field.replaceChildren(...all.slice(0, FIELD_MAX).map((g) =>
    el("button", { class: "group", type: "button", "aria-label": `${g.username || "Account " + g.id.slice(0, 8)}, ${plural(g.seen.length, "device", "devices")}`,
      onclick: () => { location.hash = "#accounts/" + g.id; } },
    el("span", {}, g.seen.map((seen) => {
      const sq = el("b", { class: "sq", "data-age": age(seen, now) });
      if (!fieldLit) sq.style.animationDelay = Math.min(i++ * 14, 420) + "ms";
      return sq;
    })),
    el("span", { class: g.username ? "" : "id", text: g.username || g.id.slice(0, 6) }))));
  $("legend").hidden = overview.field.length === 0;
  fieldLit = overview.field.length > 0;
}

function seats(r) {
  const n = Math.min(24, Math.max(r.size, r.members));
  return el("div", { class: "seats", "aria-hidden": "true" }, Array.from({ length: n }, (_, i) => el("i", { class: i < r.members ? "on" : "" })));
}

// Rooms open now. max shows the first few and links to the rest.
function renderRooms(box, max) {
  const all = overview.rooms, now = overview.now_ms;
  const people = all.reduce((n, r) => n + r.members, 0);
  const shown = max ? all.slice(0, max) : all;
  box.replaceChildren(el("h2", { text: "Rooms open now" }), el("div", { class: "big", text: all.length }),
    el("p", { text: all.length ? `${plural(people, "person", "people")} in ${all.length === 1 ? "it" : "them"}` : "Nobody is listening together right now." }));
  if (shown.length) {
    box.append(el("ul", { class: "rooms" }, shown.map((r) => el("li", {},
      el("div", { class: "top" }, el("span", { text: `${r.members} of ${r.size}${r.members >= r.size ? ", full" : ""}` }), el("span", { text: "Open for " + lasting(now - r.created_ms) })),
      seats(r)))));
  }
  if (max) {
    const f = overview.friends, c = overview.counts;
    box.append(list([
      ["Friendships", f.friendships],
      ["Accounts with a friend", `${f.with_friends} of ${c.accounts}`],
      ["Shared playlists", f.shared_playlists],
      ["Requests waiting", f.requests],
    ]), el("a", { href: "#friends", text: all.length > max ? `All ${all.length} rooms, and more` : "More about friends" }));
  }
}

// One measure, one bar a day, on its own scale.
function chart(title, days, key, one, many) {
  const top = Math.max(1, ...days.map((d) => d[key]));
  const total = days.reduce((n, d) => n + d[key], 0);
  const best = days.reduce((a, d) => (d[key] > a[key] ? d : a), days[0]);
  const bars = el("div", { class: "bars", role: "img", "aria-label": `${title}: ${total.toLocaleString()} in 30 days` + (total ? `, most on ${dayName(best.day)} with ${best[key].toLocaleString()}` : "") },
    days.map((d) => {
      const bar = el("i");
      bar.style.height = d[key] ? Math.max(3, (d[key] / top) * 100) + "%" : "0";
      const col = el("div", {}, bar);
      col.addEventListener("pointerenter", () => tip(col, `${dayName(d.day)}: ${plural(d[key], one, many)}`));
      col.addEventListener("pointerleave", () => { col.classList.remove("on"); $("tip").hidden = true; });
      return col;
    }));
  return el("div", { class: "chart" }, el("h3", { text: title }), el("div", { class: "total", text: total.toLocaleString() }), bars,
    el("div", { class: "axis" }, el("span", { text: dayName(days[0].day) }), el("span", { text: "Today" })));
}

function tip(col, text) {
  const t = $("tip"), box = col.getBoundingClientRect(), half = 80;
  col.classList.add("on");
  t.textContent = text;
  t.style.left = Math.min(innerWidth - half, Math.max(half, box.left + box.width / 2)) + "px";
  t.style.top = box.top + "px";
  t.hidden = false;
}

// ---- Friends ----

function renderFriends() {
  const o = overview, f = o.friends, c = o.counts;
  $("friends-sentence").replaceChildren(...(f.friendships === 0
    ? ["No friendships yet. ", el("span", { class: "quiet", text: "They appear here once people add each other." })]
    : [plural(f.friendships, "friendship", "friendships") + ". ",
      el("span", { class: "quiet", text: `${plural(f.with_friends, "account has", "accounts have")} at least one friend.` })]));
  renderRooms($("rooms-all"));
  $("friend-facts").replaceChildren(
    figures("People", [
      ["Usernames taken", `${f.usernames} of ${plural(c.accounts, "account", "accounts")}`],
      ["Requests waiting", f.requests],
      ["Invitation links that work", f.invites],
      ["Blocks", f.blocks],
      ["Devices ready for friends", `${f.devices} of ${c.active_devices}`],
    ], "The other devices run an older version of Koda, or haven't opened the new one yet."),
    figures("Shared playlists", [
      ["Playlists", f.shared_playlists],
      ["Accounts in one", f.playlist_accounts],
    ]),
    figures("Waiting for devices", [
      ["Messages", f.mail],
      ["Size", bytes(f.mail_bytes)],
      ["Devices with something waiting", f.mail_devices],
      ["Oldest", f.oldest_mail_ms ? ago(f.oldest_mail_ms, o.now_ms) : "None"],
    ], "Songs sent, playlist changes and requests, encrypted, kept up to 30 days until each device is back online."));
  $("friend-chart").replaceChildren(chart("New friendships in 30 days", o.activity, "friends", "new friendship", "new friendships"));
}

// ---- Accounts ----

let accounts = [], accountSkip = 0, accountsMore = false, accountsAsked = 0;

async function loadAccounts(append) {
  const asked = ++accountsAsked;
  const skip = append ? accountSkip : 0;
  let page;
  try { page = await api("/api/accounts?skip=" + skip + "&q=" + encodeURIComponent($("find").value)); } catch (e) { report(e); return; }
  if (asked !== accountsAsked) return; // a newer search is on its way
  accounts = append ? accounts.concat(page.accounts) : page.accounts;
  accountSkip = skip + page.accounts.length;
  accountsMore = page.more;
  renderAccounts();
}

function level(fill, used) {
  if (used > 0.95) fill.dataset.level = "full"; else if (used > 0.75) fill.dataset.level = "high";
  fill.style.width = used * 100 + "%";
  return fill;
}

function planPill(a) {
  if (!a.plan_in_config) return el("span", { class: "pill warn", title: `This configuration has no plan "${a.stored_plan}", so the account gets ${a.plan}.`, text: a.stored_plan + "?" });
  return el("span", { class: "pill" + (a.plan !== overview?.default_plan ? " pro" : ""), text: a.plan });
}

function renderAccounts() {
  const now = overview?.now_ms || Date.now();
  const searched = $("find").value.trim();
  $("accounts-empty").hidden = accounts.length > 0;
  $("accounts-empty").textContent = searched ? `No username or id starts with "${searched}".` : "No accounts yet. The first device to sign up creates one.";
  $("account-table").hidden = accounts.length === 0;
  $("more-accounts").hidden = !accountsMore;
  $("account-rows").replaceChildren(...accounts.map((a) => {
    const used = a.sync_limit ? Math.min(1, a.sync_bytes / a.sync_limit) : 0;
    const open = () => openAccount(a.id);
    return el("tr", { onclick: open },
      el("td", {}, el("a", { class: "who", href: "#accounts/" + a.id, onclick: (e) => { e.preventDefault(); e.stopPropagation(); open(); } },
        sigil(a.id), el("span", {}, el("strong", { class: a.username ? "" : "none", text: a.username || "No username" }), el("span", { class: "id", text: a.id.slice(0, 10) })))),
      el("td", {}, planPill(a)),
      el("td", {}, el("span", { class: a.devices > a.device_limit ? "over" : "", text: `${a.devices} of ${a.device_limit}` })),
      el("td", { class: a.friends ? "" : "zero", text: a.friends }),
      el("td", {}, el("div", { class: "mini" }, el("div", { class: "track" }, level(el("div", { class: "fill" }), used)), el("span", { text: bytes(a.sync_bytes) }))),
      el("td", { text: ago(a.last_seen_ms, now) }),
      el("td", { text: date(a.created_ms) }));
  }));
}

// ---- Account sheet ----

let lastFocus = null, sheetTimer;

function openSheet(body) {
  const sheet = $("sheet"), scrim = $("scrim");
  clearTimeout(sheetTimer);
  if (sheet.hidden) lastFocus = document.activeElement;
  $("sheet-body").replaceChildren(body);
  sheet.hidden = false; scrim.hidden = false; sheet.scrollTop = 0;
  requestAnimationFrame(() => { sheet.classList.add("open"); scrim.classList.add("open"); });
  $("sheet-close").focus();
}

function closeSheet() {
  const sheet = $("sheet"), scrim = $("scrim");
  if (sheet.hidden) return;
  sheet.classList.remove("open"); scrim.classList.remove("open");
  sheetTimer = setTimeout(() => { sheet.hidden = true; scrim.hidden = true; }, reduceMotion ? 0 : 280);
  if (location.hash.startsWith("#accounts/")) history.replaceState(null, "", "#accounts");
  lastFocus?.focus?.();
}

async function openAccount(id) {
  history.replaceState(null, "", "#accounts/" + id);
  let d;
  try { d = await api("/api/accounts/" + id); } catch (e) { report(e); return; }
  openSheet(accountSheet(d));
}

function meter(label, used, limit) {
  return el("div", { class: "meter" },
    el("div", { class: "meter-top" }, el("span", { text: label }), el("span", { text: `${bytes(used)} of ${bytes(limit)}` })),
    el("div", { class: "track" }, level(el("div", { class: "fill" }), limit ? Math.min(1, used / limit) : 0)));
}

function accountSheet(d) {
  const a = d.account;
  const now = overview?.now_ms || Date.now();

  const seg = el("div", { class: "seg", role: "group", "aria-label": "Plan" });
  for (const p of d.plans) {
    const isDefault = p.name === d.default_plan;
    const pressed = a.plan === p.name;
    seg.append(el("button", {
      type: "button",
      "aria-pressed": pressed ? "true" : "false",
      text: p.name,
      onclick: async (e) => {
        if (pressed && a.plan_in_config) return;
        const btn = e.currentTarget;
        btn.disabled = true;
        try {
          const next = await api(`/api/accounts/${a.id}/plan`, { method: "PUT", body: { plan: isDefault ? "" : p.name } });
          $("sheet-body").replaceChildren(accountSheet(next));
          toast(`Moved to ${p.name}`);
          loadAccounts(); loadOverview();
        } catch (err) { report(err); btn.disabled = false; }
      },
    }));
  }
  const planInfo = d.plans.find((p) => p.name === a.plan);

  const devices = el("ul", { class: "devices" }, d.devices.map((dv) =>
    el("li", {},
      el("b", { class: "sq", "data-age": dv.removed_ms ? "removed" : age(dv.last_seen_ms, now) }),
      el("div", { class: "grow" },
        el("div", { class: "id", text: dv.id.slice(0, 12) }),
        el("div", { class: "when", text: (dv.removed_ms ? `Removed ${date(dv.removed_ms)}` : `Added ${date(dv.added_ms)}, seen ${ago(dv.last_seen_ms, now).toLowerCase()}`) + (dv.mail ? `, ${plural(dv.mail, "message", "messages")} waiting` : "") })),
      dv.read_only ? el("span", { class: "pill warn", title: "Over the plan's device limit: it can read but not write", text: "Read-only" }) : null)));

  const input = el("input", { type: "text", autocomplete: "off", spellcheck: "false", placeholder: a.id.slice(0, 6), "aria-label": "First 6 characters of the account id" });
  const del = el("button", { class: "danger", type: "button", disabled: true, text: "Delete account" });
  input.addEventListener("input", () => { del.disabled = !(input.value.length >= 6 && a.id.startsWith(input.value)); });
  del.addEventListener("click", async () => {
    del.disabled = true;
    try {
      await api("/api/accounts/" + a.id, { method: "DELETE", body: { confirm: input.value } });
      closeSheet();
      toast("Account deleted");
      loadAccounts(); loadOverview();
    } catch (err) { report(err); del.disabled = false; }
  });

  return el("div", {},
    el("div", { class: "sheet-top" }, sigil(a.id, true),
      el("div", {}, el("h2", { id: "sheet-title", text: a.username || "No username" }),
        el("div", { class: "id", text: a.id }),
        el("p", { class: "when", text: `Created ${date(a.created_ms)}, last seen ${ago(a.last_seen_ms, now).toLowerCase()}` }))),
    el("section", {},
      el("h2", { text: "Plan" }), seg,
      a.plan_in_config ? null : el("p", { class: "fine", text: `The account's plan "${a.stored_plan}" isn't in this configuration, so it gets ${a.plan}.` }),
      planInfo ? el("p", { class: "fine", text: `${plural(planInfo.devices, "device", "devices")}, ${bytes(planInfo.sync_mb * MB)} of sync storage, ${plural(planInfo.restore_days, "day", "days")} of restore history, rooms of up to ${planInfo.room_size}.` }) : null),
    el("section", { class: "lists" },
      figures("Friends", [
        ["Friends", `${a.friends} of ${a.friend_limit}`, a.friends >= a.friend_limit ? "warn" : ""],
        ["Requests to answer", d.requests],
        ["Rooms hosting now", `${d.rooms} of ${d.room_limit}`],
        ["Shared playlists owned", `${d.shared_playlists} of ${d.shared_playlist_limit}`, d.shared_playlists >= d.shared_playlist_limit ? "warn" : ""],
      ])),
    el("section", {},
      el("h2", { text: "Storage" }),
      meter("Sync", a.sync_bytes, a.sync_limit),
      meter("Files", a.blob_bytes, a.blob_limit),
      el("p", { class: "fine", text: `${plural(d.ops, "change", "changes")} and ${plural(d.snapshots, "snapshot", "snapshots")} kept. Key epoch ${a.epoch}, ${plural(a.chain_seq + 1, "link", "links")} in its device chain.` })),
    el("section", {},
      el("h2", { text: `Devices, ${a.devices} of ${a.device_limit}` }),
      devices,
      el("p", { class: "fine", text: "What devices are called is encrypted, so they show by id." })),
    el("section", { class: "danger-zone" },
      el("h2", { text: "Delete this account" }),
      el("p", { text: `Removes the account and everything stored for it, on every device, at once. It can't be undone. Type ${a.id.slice(0, 6)} to confirm.` }),
      el("div", { class: "row" }, input, del)));
}

// ---- Signup codes ----

async function loadCodes() {
  let d;
  try { d = await api("/api/codes"); } catch (e) { report(e); return; }
  const mode = (live?.reachable && live.status.features?.registration) || d.registration;
  $("codes-mode").textContent = {
    open: "Signups are open: anyone who reaches the server can create an account, so codes aren't needed. To require one, set KODA_CLOUD_REGISTRATION=invite on the server.",
    invite: "Signups need a code. Each code creates one account and is then used up.",
    closed: "Signups are closed: no new accounts, with or without a code. Set KODA_CLOUD_REGISTRATION=invite on the server to let people in with codes.",
  }[mode] || "";
  $("codes-empty").hidden = d.codes.length > 0;
  $("code-list").replaceChildren(...d.codes.map((k) => {
    const state = k.used_ms ? "used" : k.expires_ms <= d.now_ms ? "expired" : "open";
    const label = { used: `Used ${date(k.used_ms)}`, expired: `Expired ${date(k.expires_ms)}`, open: `Open, expires ${until(k.expires_ms, d.now_ms)}` }[state];
    return el("li", {},
      el("div", {}, el("div", { class: "id", text: k.id.slice(0, 8) }), el("div", { class: "when", text: `Created ${date(k.created_ms)}` })),
      el("span", { class: "state " + state, text: label }),
      el("button", { class: "ghost", type: "button", text: state === "open" ? "Withdraw" : "Remove", onclick: async (e) => {
        const btn = e.currentTarget;
        btn.disabled = true;
        try { await api("/api/codes/" + k.id, { method: "DELETE" }); toast(state === "open" ? "Code withdrawn" : "Code removed"); loadCodes(); }
        catch (err) { report(err); btn.disabled = false; }
      } }));
  }));
}

async function makeCode(e) {
  e.preventDefault();
  const btn = e.submitter;
  btn.disabled = true;
  try {
    const d = await api("/api/codes", { method: "POST", body: { days: Number($("code-days").value) } });
    revealCode(d.code);
    loadCodes();
  } catch (err) { report(err); }
  btn.disabled = false;
}

// A new code settles in character by character: a rare moment, made once.
function revealCode(code) {
  const box = $("reveal"), out = $("reveal-code");
  out.classList.remove("settled");
  out.replaceChildren(...[...code].map((ch, i) => {
    const s = el("span", { text: ch });
    s.style.transitionDelay = reduceMotion ? "0ms" : i * 22 + "ms";
    return s;
  }));
  out.dataset.code = code;
  box.hidden = false;
  requestAnimationFrame(() => requestAnimationFrame(() => out.classList.add("settled")));
}

async function copyCode() {
  const code = $("reveal-code").dataset.code;
  try { await navigator.clipboard.writeText(code); toast("Copied"); }
  catch { toast("Select the code and copy it.", true); }
}

// ---- Server ----

function renderServer() {
  const o = overview;
  if (!o) return;
  $("server-sub").textContent = `This console reads the ${o.dialect === "postgres" ? "PostgreSQL" : "SQLite"} database directly. The status below is what the apps get from the server's address.`;
  if (!live?.configured) {
    $("live").replaceChildren(figures("Status", [["Public server", "Not watched"]], "Start the console with --server https://your.address to see it here."));
  } else if (!live.reachable) {
    $("live").replaceChildren(figures("Status", [["Address", new URL(o.server).host], ["Status", "Not answering", "warn"]], live.error));
  } else {
    const s = live.status;
    const good = (v) => [v === "ok" ? "Fine" : v || "Unknown", v === "ok" ? "ok" : "warn"];
    $("live").replaceChildren(
      figures("Status", [
        ["Address", new URL(o.server).host],
        ["Server", ...(s.maintenance ? ["In maintenance", "warn"] : good(s.status))],
        ["Database", ...good(s.checks?.database?.status)],
        ["File storage", ...good(s.checks?.blob_store?.status)],
        ["Answered in", live.ms + " ms"],
        ["Running for", lasting(Date.now() - s.started_at)],
      ]),
      figures("Features", [
        ["Signups", { open: "Open to anyone", invite: "With a code", closed: "Closed" }[s.features?.registration] || "Unknown"],
        ["Friends", s.features?.friends ? "On" : "Off"],
        ["Kinds of data synced", (s.collections || []).length],
        ["Protocol", (s.protocols || []).join(", ")],
        ["Version", s.version + (/^[0-9a-f]{7,}$/.test(s.commit) ? ` (${s.commit.slice(0, 7)})` : "")],
      ]));
  }

  const compared = live?.reachable && !!live.status.limits;
  const differs = new Set(differences().map((d) => d.key));
  $("limits-sub").textContent = compared
    ? (differs.size ? `The server's ${o.default_plan} plan differs from this console's in the marked rows.` : `The ${o.default_plan} plan here matches the server's. The server doesn't tell its other plans.`)
    : "These come from this computer's configuration. Start the console with --server to compare them with the server's.";
  // The server's own column stands beside the plan it is compared with.
  const columns = o.plans.flatMap((p) => p.name === o.default_plan
    ? [[p.name + " (default)", (l) => el("td", { text: l[2](p[l[0]]) })],
      compared && [p.name + " on the server", (l) => el("td", { class: differs.has(l[0]) ? "differs" : "", text: serverLimit(l) === undefined ? "Not said" : l[2](serverLimit(l)) })]]
    : [[p.name, (l) => el("td", { text: l[2](p[l[0]]) })]]).filter(Boolean);
  $("limits").replaceChildren(
    el("thead", {}, el("tr", {}, el("th", { scope: "col", text: "Limit" }), columns.map(([name]) => el("th", { scope: "col", text: name })))),
    el("tbody", {}, LIMITS.map((l) => el("tr", {}, el("th", { scope: "row", text: l[1] }), columns.map(([, cell]) => cell(l))))));
}

// ---- Tabs ----

const TABS = { overview: renderOverview, accounts: () => loadAccounts(), friends: renderFriends, codes: loadCodes, server: renderServer };
let current = null;

function route() {
  const [tab, arg] = (location.hash.slice(1) || "overview").split("/");
  const name = Object.hasOwn(TABS, tab) ? tab : "overview";
  if (name !== current) {
    current = name;
    for (const s of document.querySelectorAll(".tab")) s.hidden = s.id !== "tab-" + name;
    for (const a of document.querySelectorAll("nav a")) {
      if (a.dataset.tab === name) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    $("tip").hidden = true;
    scrollTo(0, 0);
    if (overview || name === "accounts" || name === "codes") TABS[name]();
  }
  if (name === "accounts" && arg) openAccount(arg);
  else if (!arg) closeSheet();
}

async function refresh() {
  const btn = $("refresh");
  btn.disabled = true;
  await Promise.all([loadOverview(), loadLive()]);
  if (current === "accounts" && $("sheet").hidden) await loadAccounts();
  if (current === "codes") await loadCodes();
  btn.disabled = false;
}

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") closeSheet();
  if (e.key === "Tab" && !$("sheet").hidden) {
    const f = [...$("sheet").querySelectorAll("button:not(:disabled), input, a[href]")];
    if (!f.length) return;
    const first = f[0], last = f[f.length - 1];
    if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
    else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
  }
});
$("scrim").addEventListener("click", closeSheet);
$("sheet-close").addEventListener("click", closeSheet);
$("more-accounts").addEventListener("click", () => loadAccounts(true));
$("make-code").addEventListener("submit", makeCode);
$("copy-code").addEventListener("click", copyCode);
$("refresh").addEventListener("click", refresh);
let findTimer;
$("find").addEventListener("input", () => { clearTimeout(findTimer); findTimer = setTimeout(() => loadAccounts(), 180); });
addEventListener("hashchange", route);

loadOverview().then(() => { route(); return loadLive(); });
// While someone looks at it, the page keeps up: rooms open and close in minutes.
setInterval(() => { if (!document.hidden) { loadOverview(); loadLive(); } }, 60000);
