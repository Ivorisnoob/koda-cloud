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

function bytes(n) {
  if (n < 1024) return n + " B";
  const units = ["KB", "MB", "GB", "TB"];
  let v = n / 1024, i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
  return (v < 10 ? v.toFixed(1) : Math.round(v)) + " " + units[i];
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

function date(ms) {
  return new Date(ms).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

function until(ms, now) {
  const d = Math.ceil((ms - now) / DAY);
  if (d <= 1) {
    const h = Math.max(1, Math.ceil((ms - now) / 3600000));
    return "in " + h + " h";
  }
  return "in " + d + " days";
}

function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }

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

// ---- Health in the bar ----

let live = null;

async function loadLive() {
  const dot = document.querySelector("#health .dot");
  const text = $("health-text");
  try {
    live = await api("/api/live");
  } catch (e) { report(e); return; }
  if (!live.configured) {
    dot.dataset.state = "unknown";
    text.textContent = "Local database. Start with --server to watch the public server.";
    return;
  }
  if (!live.reachable) {
    dot.dataset.state = "down";
    text.textContent = live.error;
    return;
  }
  const s = live.status;
  const host = new URL(overview?.server || location.href).host;
  const ok = s.status === "ok" && !s.maintenance;
  dot.dataset.state = ok ? "ok" : "warn";
  text.textContent = `${host}  ${ok ? "up" : s.status}, answered in ${live.ms} ms`;
  if (current === "server") renderServer();
}

// ---- Overview ----

let overview = null;

async function loadOverview() {
  try { overview = await api("/api/overview"); } catch (e) { report(e); return; }
  renderOverview();
  loadLive();
}

function renderOverview() {
  const o = overview, c = o.counts;
  const s = $("sentence");
  s.replaceChildren();
  if (c.accounts === 0) {
    s.append("No accounts yet. ", el("span", { class: "quiet", text: "The first device to sign up starts one." }));
  } else {
    s.append(`${plural(c.accounts, "account", "accounts")}, ${plural(c.active_devices, "device", "devices")}. `);
    s.append(el("span", { class: "quiet", text: c.seen_day === 0 ? "None seen today." : `${c.seen_day} seen today.` }));
  }
  fieldFromAccounts();
  renderChart(o.activity);
  renderStorage(o);
  const facts = [
    ["Seen this week", c.seen_week],
    ["Seen in 30 days", c.seen_month],
    ["Signed in now", c.sessions],
    ["Pairings in progress", c.pairings],
    ["Unused signup codes", c.open_codes],
    ["Snapshots kept", c.snapshots],
    ["Changes stored", c.ops.toLocaleString()],
    ["Removed devices", c.removed_devices],
  ];
  $("facts").replaceChildren(...facts.map(([k, v]) => el("div", {}, el("dt", { text: k }), el("dd", { text: v }))));
}

// The field: one square per active device, grouped by account, lit by how
// recently that device was seen. Clicking a group opens its account.
function fieldFromAccounts() {
  const field = $("field");
  const now = overview.now_ms;
  field.classList.remove("lit");
  field.replaceChildren();
  let i = 0;
  for (const g of overview.field) {
    const group = el("button", { class: "group", title: `Account ${g.id.slice(0, 8)}, ${plural(g.seen.length, "device", "devices")}`,
      "aria-label": `Account ${g.id.slice(0, 8)}, ${plural(g.seen.length, "device", "devices")}`,
      onclick: () => { location.hash = "#accounts/" + g.id; } });
    for (const seen of g.seen) {
      const sq = el("b", { class: "sq", "data-age": age(seen, now) });
      sq.style.transitionDelay = reduceMotion ? "0ms" : Math.min(i * 18, 420) + "ms";
      group.append(sq);
      i++;
    }
    field.append(group);
  }
  $("legend").hidden = overview.field.length === 0;
  requestAnimationFrame(() => requestAnimationFrame(() => field.classList.add("lit")));
}

function renderChart(days) {
  const chart = $("chart");
  const top = Math.max(1, ...days.map((d) => d.ops));
  const topAcc = Math.max(1, ...days.map((d) => d.accounts));
  const total = days.reduce((n, d) => n + d.ops, 0);
  const made = days.reduce((n, d) => n + d.accounts, 0);
  chart.setAttribute("aria-label", `${total.toLocaleString()} changes synced and ${made} accounts created in the last 30 days`);
  if (total === 0 && made === 0) {
    chart.classList.add("quiet");
    chart.replaceChildren(el("p", { class: "note", text: "Nothing synced and no new accounts in the last 30 days. Bars appear here as devices sync." }));
    return;
  }
  chart.classList.remove("quiet");
  chart.replaceChildren(...days.map((d) => {
    const col = el("div", { class: "day", title: `${date(d.day * DAY)}: ${d.ops} changes, ${d.accounts} new accounts, ${d.devices} devices added` });
    const ops = el("div", { class: "bar-ops" });
    ops.style.height = (d.ops / top) * 86 + "%";
    col.append(ops);
    if (d.accounts) {
      const acc = el("div", { class: "bar-acc" });
      acc.style.height = Math.max(4, (d.accounts / topAcc) * 12) + "%";
      col.append(acc);
    }
    return col;
  }));
}

function meter(label, used, limit, note) {
  const f = el("div", { class: "fill" });
  const ratio = limit ? Math.min(1, used / limit) : 0;
  f.style.transform = `scaleX(${ratio})`;
  if (ratio > 0.95) f.dataset.level = "full"; else if (ratio > 0.75) f.dataset.level = "high";
  return el("div", { class: "meter" },
    el("div", { class: "meter-top" }, el("span", { text: label }), el("span", { text: limit ? `${bytes(used)} of ${bytes(limit)}` : bytes(used) })),
    limit ? el("div", { class: "track" }, f) : null,
    note ? el("p", { class: "note", text: note }) : null);
}

function renderStorage(o) {
  const c = o.counts;
  const box = $("storage");
  box.replaceChildren(
    o.database_bytes != null
      ? meter("Database on disk", o.database_bytes, 0, "Includes indexes and the server's own tables. Compare it with your database provider's limit.")
      : el("p", { class: "note", text: "The size of a SQLite database is the size of its file in the data folder." }),
    meter("Synced changes", c.sync_bytes, 0, "Encrypted likes, playlists and history, across every account."),
    meter("Files", c.blob_bytes, 0));
}

// ---- Accounts ----

let accounts = [], accountSkip = 0, accountsMore = false;

async function loadAccounts(append) {
  if (!append) { accounts = []; accountSkip = 0; }
  let page;
  try { page = await api("/api/accounts?skip=" + accountSkip); } catch (e) { report(e); return; }
  accounts = accounts.concat(page.accounts);
  accountSkip += page.accounts.length;
  accountsMore = page.more;
  renderAccounts();
}

function renderAccounts() {
  const now = overview?.now_ms || Date.now();
  $("accounts-empty").hidden = accounts.length > 0;
  $("more-accounts").hidden = !accountsMore;
  $("account-rows").replaceChildren(...accounts.map((a) => {
    const over = a.devices > a.device_limit;
    const used = a.sync_limit ? Math.min(1, a.sync_bytes / a.sync_limit) : 0;
    const fill = el("div", { class: "fill" });
    fill.style.transform = `scaleX(${used})`;
    if (used > 0.95) fill.dataset.level = "full"; else if (used > 0.75) fill.dataset.level = "high";
    const open = () => openAccount(a.id);
    return el("tr", { onclick: open },
      el("td", {}, sigil(a.id)),
      el("td", {}, el("a", { class: "row-id id", href: "#accounts/" + a.id, onclick: (e) => { e.preventDefault(); e.stopPropagation(); open(); }, text: a.id.slice(0, 10) })),
      el("td", {}, el("span", { class: "pill" + (a.plan !== overview?.default_plan ? " pro" : ""), text: a.plan })),
      el("td", {}, el("span", { class: over ? "over" : "", text: `${a.devices} of ${a.device_limit}` })),
      el("td", {}, el("div", { class: "mini" }, el("div", { class: "track" }, fill), el("span", { text: bytes(a.sync_bytes) }))),
      el("td", { text: ago(a.last_seen_ms, now) }),
      el("td", { text: date(a.created_ms) }));
  }));
}

// ---- Account sheet ----

let lastFocus = null;

function openSheet(body) {
  lastFocus = document.activeElement;
  $("sheet-body").replaceChildren(body);
  const sheet = $("sheet"), scrim = $("scrim");
  sheet.hidden = false; scrim.hidden = false;
  requestAnimationFrame(() => { sheet.classList.add("open"); scrim.classList.add("open"); });
  $("sheet-close").focus();
}

function closeSheet() {
  const sheet = $("sheet"), scrim = $("scrim");
  if (sheet.hidden) return;
  sheet.classList.remove("open"); scrim.classList.remove("open");
  const done = () => { sheet.hidden = true; scrim.hidden = true; };
  if (reduceMotion) done(); else setTimeout(done, 280);
  if (location.hash.startsWith("#accounts/")) history.replaceState(null, "", "#accounts");
  lastFocus?.focus?.();
}

async function openAccount(id) {
  history.replaceState(null, "", "#accounts/" + id);
  let d;
  try { d = await api("/api/accounts/" + id); } catch (e) { report(e); return; }
  openSheet(accountSheet(d));
}

function accountSheet(d) {
  const a = d.account;
  const now = overview?.now_ms || Date.now();

  const seg = el("div", { class: "seg", role: "group", "aria-label": "Plan" });
  for (const p of d.plans) {
    const isDefault = p.name === d.default_plan;
    const pressed = a.plan === p.name;
    seg.append(el("button", {
      "aria-pressed": pressed ? "true" : "false",
      text: p.name + (isDefault ? " (default)" : ""),
      onclick: async (e) => {
        if (pressed) return;
        e.currentTarget.disabled = true;
        try {
          const next = await api(`/api/accounts/${a.id}/plan`, { method: "PUT", body: { plan: isDefault ? "" : p.name } });
          $("sheet-body").replaceChildren(accountSheet(next));
          toast(`Moved to ${p.name}`);
          loadAccounts(); loadOverview();
        } catch (err) { report(err); e.currentTarget.disabled = false; }
      },
    }));
  }
  const planInfo = d.plans.find((p) => p.name === a.plan);

  const devices = el("ul", { class: "devices" }, d.devices.map((dv) =>
    el("li", {},
      el("b", { class: "sq", "data-age": dv.removed_ms ? "removed" : age(dv.last_seen_ms, now) }),
      el("div", { class: "grow" },
        el("div", { class: "id", text: dv.id.slice(0, 12) }),
        el("div", { class: "when", text: dv.removed_ms ? `Removed ${date(dv.removed_ms)}` : `Added ${date(dv.added_ms)}, seen ${ago(dv.last_seen_ms, now).toLowerCase()}` })),
      dv.read_only ? el("span", { class: "pill warn", title: "Over the plan's device limit: it can read but not write", text: "Read-only" }) : null)));

  const input = el("input", { type: "text", autocomplete: "off", spellcheck: "false", "aria-label": "First 6 characters of the account id" });
  const del = el("button", { class: "danger", disabled: true, text: "Delete account" });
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
      el("div", {}, el("h2", { id: "sheet-title", text: a.id }),
        el("p", { class: "sub", text: `Created ${date(a.created_ms)}. Last seen ${ago(a.last_seen_ms, now).toLowerCase()}.` }))),
    el("section", {},
      el("h2", { text: "Plan" }), seg,
      planInfo ? el("p", { class: "note", text: `${plural(planInfo.devices, "device", "devices")}, ${bytes(planInfo.sync_mb * 1048576)} of sync storage, restore points kept ${planInfo.restore_days} days.` }) : null,
      a.plan_in_config ? null : el("p", { class: "note", text: `The stored plan "${a.stored_plan}" isn't in this configuration, so the account gets the default.` })),
    el("section", {},
      el("h2", { text: "Usage" }),
      meter("Sync storage", a.sync_bytes, a.sync_limit),
      meter("Files", a.blob_bytes, a.blob_limit),
      el("p", { class: "note", text: `${d.ops.toLocaleString()} changes and ${plural(d.snapshots, "snapshot", "snapshots")} kept. Key epoch ${a.epoch}, ${plural(a.chain_seq + 1, "link", "links")} in its device chain.` })),
    el("section", {},
      el("h2", { text: `Devices (${a.devices} of ${a.device_limit})` }),
      el("p", { class: "note", text: "Device names are encrypted, so devices show by id. The apps show their names." }),
      devices),
    el("section", { class: "danger-zone" },
      el("h2", { text: "Delete this account" }),
      el("p", { text: "Removes the account and everything stored for it, on every device, at once. It can't be undone. Type the first 6 characters of the id to confirm." }),
      el("div", { class: "row" }, input, del)));
}

// ---- Signup codes ----

async function loadCodes() {
  let d;
  try { d = await api("/api/codes"); } catch (e) { report(e); return; }
  const mode = {
    open: "Signups are open: anyone who reaches the server can create an account, so codes aren't needed. To require one, set KODA_CLOUD_REGISTRATION=invite on the server.",
    invite: "Signups need a code. Each code creates one account and is then used up.",
    closed: "Signups are closed: no new accounts, with or without a code. Set KODA_CLOUD_REGISTRATION=invite to let people in with codes.",
  }[d.registration] || "";
  $("codes-mode").textContent = mode + " This shows this computer's setting; make sure it matches the server's.";
  $("codes-empty").hidden = d.codes.length > 0;
  $("code-list").replaceChildren(...d.codes.map((k) => {
    const state = k.used_ms ? "used" : k.expires_ms <= d.now_ms ? "expired" : "open";
    const label = { used: `Used ${date(k.used_ms)}`, expired: `Expired ${date(k.expires_ms)}`, open: `Open, expires ${until(k.expires_ms, d.now_ms)}` }[state];
    return el("li", {},
      el("div", { class: "what" }, el("div", { class: "id", text: "Code " + k.id.slice(0, 8) }), el("div", { class: "when", text: `Created ${date(k.created_ms)}` })),
      el("span", { class: "state " + state, text: label }),
      el("button", { class: "ghost", text: state === "open" ? "Withdraw" : "Remove", onclick: async (e) => {
        e.currentTarget.disabled = true;
        try { await api("/api/codes/" + k.id, { method: "DELETE" }); toast(state === "open" ? "Code withdrawn" : "Code removed"); loadCodes(); loadOverview(); }
        catch (err) { report(err); e.currentTarget.disabled = false; }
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
    loadCodes(); loadOverview();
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
  $("server-sub").textContent = `This console reads a ${o.dialect === "postgres" ? "PostgreSQL" : "SQLite"} database directly. The public server's status comes from its address, as the apps see it.`;
  const rows = [];
  if (live?.reachable) {
    const s = live.status;
    const up = Date.now() - s.started_at;
    rows.push(
      ["Address", o.server],
      ["Status", s.status + (s.maintenance ? " (maintenance)" : "")],
      ["Answered in", live.ms + " ms"],
      ["Running for", up < 3600000 ? Math.max(1, Math.round(up / 60000)) + " min" : Math.round(up / 3600000) + " h"],
      ["Version", `${s.version} (${(s.commit || "").slice(0, 7)})`],
      ["Protocols", (s.protocols || []).join(", ")],
      ["Signups", s.features?.registration],
      ["Database check", s.checks?.database?.status],
      ["File storage check", s.checks?.blob_store?.status]);
  } else if (live?.configured) {
    rows.push(["Address", o.server], ["Status", live.error]);
  } else {
    rows.push(["Public server", "Not watched. Start with --server https://your.address to see it here."]);
  }
  $("live").replaceChildren(el("dl", { class: "live" }, rows.map(([k, v]) => el("div", {}, el("dt", { text: k }), el("dd", { text: v ?? "" })))));

  const cols = [["devices", "Devices"], ["sync_mb", "Sync MB"], ["blob_mb", "Files MB"], ["restore_days", "Restore days"], ["room_size", "Room size"], ["open_rooms", "Open rooms"], ["friends", "Friends"], ["shared_playlists", "Shared playlists"]];
  $("plans").replaceChildren(
    el("thead", {}, el("tr", {}, el("th", { scope: "col", text: "Plan" }), cols.map(([, h]) => el("th", { scope: "col", text: h })))),
    el("tbody", {}, o.plans.map((p) => el("tr", {},
      el("td", { text: p.name + (p.name === o.default_plan ? " (default)" : "") }),
      cols.map(([k]) => el("td", { text: p[k] }))))));
}

// ---- Tabs ----

let current = null;

function route() {
  const hash = location.hash.slice(1) || "overview";
  const [tab, arg] = hash.split("/");
  const name = ["overview", "accounts", "codes", "server"].includes(tab) ? tab : "overview";
  if (name !== current) {
    current = name;
    for (const s of document.querySelectorAll(".tab")) s.hidden = s.id !== "tab-" + name;
    for (const a of document.querySelectorAll(".tabs a")) {
      if (a.dataset.tab === name) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    }
    if (name === "overview" && overview) renderOverview();
    if (name === "accounts") loadAccounts();
    if (name === "codes") loadCodes();
    if (name === "server") renderServer();
  }
  if (name === "accounts" && arg) openAccount(arg);
  else if (!$("sheet").hidden && !arg) closeSheet();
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
addEventListener("hashchange", route);

loadOverview().then(route);
setInterval(loadLive, 60000);
