const $ = (selector) => document.querySelector(selector);
const icon = (name) => `<i class="ph ph-${name}" aria-hidden="true"></i>`;
const escape = (value = "") => String(value).replace(/[&<>"']/g, (character) => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
})[character]);
const button = (label, action, symbol, type = "") =>
  `<button class="button ${type}" data-action="${action}">${symbol ? icon(symbol) : ""}${label}</button>`;
const pill = (label, color = "", symbol = "") =>
  `<span class="pill ${color}">${symbol ? icon(symbol) : ""}${label}</span>`;
const tileIcon = (symbol, color = "") => `<span class="feature-icon ${color}">${icon(symbol)}</span>`;
const heading = (title, subtitle, accessory = "") =>
  `<div class="page-head"><div><h1>${title}</h1><p>${subtitle}</p></div>${accessory}</div>`;

const labels = {
  overview: "Overview", scanner: "Malware Scanner", quarantine: "Quarantine",
  vpn: "Secure VPN", ping: "Ping Booster", identity: "Identity Protection",
  account: "Deluxe Account", settings: "Settings",
};
const steps = { mfa: "Two-factor authentication enabled", passwords: "Unique password", recovery: "Recovery info up to date" };
function loadActivity() {
  try {
    const saved = JSON.parse(localStorage.getItem("deluxe.activity.v1") || "[]");
    return Array.isArray(saved) ? saved : [];
  } catch { return []; }
}
const state = {
  engine: null, account: null, activity: loadActivity(), busy: false, ping: null,
  pingBusy: false, monitor: null, scanLimit: 40 * 1024 * 1024, rulesDate: null,
};
const locations = new Map();
let toastTimer;
let authMode = "login";
const currentPage = () => Object.hasOwn(labels, location.hash.slice(1)) ? location.hash.slice(1) : "overview";
const threats = () => state.activity.filter((entry) => entry.status === "threat");
const scans = () => state.activity.filter((entry) => ["threat", "clear", "partial", "deleted"].includes(entry.status));
const displayDate = (date) => new Intl.DateTimeFormat(undefined, { month: "short", day: "numeric", year: "numeric" }).format(date);
function toast(message) {
  $("#toast").textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $("#toast").textContent = ""; }, 4700);
}
async function api(path, payload, raw = false) {
  const response = await fetch(`/api/${path}`, payload === undefined ? {} : {
    method: "POST",
    headers: { "X-Deluxe": "1", "Content-Type": raw ? "application/octet-stream" : "application/json" },
    body: raw ? payload : JSON.stringify(payload),
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Something went wrong.");
  return result;
}
function saveActivity() {
  try { localStorage.setItem("deluxe.activity.v1", JSON.stringify(state.activity)); }
  catch { toast("This browser could not save your scan history."); }
}
function dateBadge() {
  return `<span class="date">${icon("calendar")}${displayDate(new Date())}</span>`;
}
function runButton() {
  return state.busy
    ? `<button class="button primary" disabled>${icon("arrows-clockwise")} Scanning…</button>`
    : button("Scan a file", "scan", "scan", "primary");
}
function scanRows(entries, empty, remove = true) {
  if (!entries.length) return `<div class="empty">${empty}</div>`;
  const statuses = {
    clear: ["No matches", "ok", "check-circle", ""],
    partial: ["Partial scan", "warn", "warning-circle", "amber"],
    threat: ["Detected", "bad", "shield-warning", "amber"],
    error: ["Scan unavailable", "warn", "warning-circle", "amber"],
    deleted: ["Deleted", "ok", "trash", ""],
  };
  return entries.map((entry) => {
    const [label, color, symbol, background] = statuses[entry.status] || statuses.error;
    return `<div class="activity-row">${tileIcon(symbol, background)}
      <div><strong>${escape(entry.name)}</strong><small>${escape(entry.detail)}</small></div>
      <time datetime="${escape(entry.date)}">${displayDate(new Date(entry.date))}</time>${pill(label, color)}
      ${remove && entry.status === "threat" ? `<button class="button danger" data-action="review-delete" data-id="${escape(entry.id)}">Delete</button>` : ""}
    </div>`;
  }).join("");
}
function feature(destination, name, description, label, tone, symbol, color) {
  return `<a class="feature" href="#${destination}"><div class="feature-top">${tileIcon(symbol, color)}${icon("arrow-up-right")}</div><h3>${name}</h3><p>${description}</p>${pill(label, tone)}</a>`;
}
function stat(label, value, symbol, color) {
  return `<div class="stat">${tileIcon(symbol, color)}<div><small>${label}</small><strong>${value}</strong></div></div>`;
}
function overview() {
  const latest = scans()[0];
  const headline = threats().length ? "Threats need your attention" : "Your security command center";
  const engineLabel = state.engine ? "Scanner ready" : state.engine === null ? "Checking scanner" : "Scanner offline";
  return `${heading("Security Overview", "Manage device, network, and identity protection in one place.", dateBadge())}
  <section class="hero"><div class="hero-main">
    ${pill(threats().length ? "REVIEW DETECTIONS" : engineLabel.toUpperCase(), threats().length ? "warn" : state.engine ? "ok" : "warn", threats().length ? "warning-circle" : "shield-check")}
    <h2>${headline}</h2><p>Scan downloads for malware, review flagged files, and keep track of your security settings.</p>
    <div class="hero-actions">${runButton()}${button("View activity", "activity", "activity")}</div>
  </div></section>
  <section aria-label="Security statistics" class="stats">
    ${stat("Files Scanned", scans().length.toLocaleString(), "file", "")}
    ${stat("Threats Detected", state.activity.filter((entry) => ["threat", "deleted"].includes(entry.status)).length.toLocaleString(), "shield-warning", "amber")}
    ${stat("Download Monitor", state.monitor ? "On" : "Off", "download-simple", "blue")}
    ${stat("Latest Scan", latest ? displayDate(new Date(latest.date)) : "Pending", "clock", "purple")}
  </section>
  <section aria-labelledby="tools-title"><div class="section-title"><h2 id="tools-title">Protection tools</h2></div>
    <div class="features">
      ${feature("scanner", "Malware Scanner", "Check downloaded apps and files for known threats.", engineLabel, state.engine ? "ok" : "warn", "scan", "")}
      ${feature("vpn", "Secure VPN", "Set up an encrypted connection with your VPN provider.", "Setup available", "", "globe", "blue")}
      ${feature("ping", "Ping Booster", "Measure latency and compare your connection.", state.ping ? `${state.ping.median} ms` : "Ready to test", "", "lightning", "purple")}
      ${feature("identity", "Identity Protection", "Track security checks for your linked accounts.", state.account ? `${state.account.identities.length} linked` : "Sign in required", state.account ? "ok" : "", "fingerprint", "amber")}
    </div>
  </section>
  <section class="panel activity" id="activity"><div class="section-title"><h2>Recent activity</h2><a href="#scanner">Scan history ${icon("arrow-right")}</a></div>
  ${scanRows(state.activity.slice(0, 4), "Your file scans and detections will appear here.", false)}</section>`;
}
function scannerPage() {
  return `${heading("Malware Scanner", "Scan downloads with the YARA Forge malware rule database.", state.engine ? pill("Scanner ready", "ok", "check-circle") : pill(state.engine === null ? "Checking engine" : "Scanner unavailable", "warn"))}
  <div class="subgrid">
    <section class="panel">${tileIcon("scan")}<h2>Scan files</h2><p>Selected files are sent to this private dashboard’s server for scanning. File contents are discarded after the scan.</p>
      <div class="dropzone" id="dropzone">${tileIcon("upload-simple")}<h3>Choose or drop files</h3><p>Up to 40 MB per file.</p><div class="panel-actions centered">${runButton()}</div></div>
    </section>
    <section class="panel">${tileIcon("folder-open", "blue")}<h2>Download monitor</h2><p>Choose a download folder. New or changed files are scanned while this page stays open. For all-day monitoring on Linux, run the companion on your device.</p>
      <div class="panel-actions">${state.monitor ? button("Stop monitoring", "stop-monitor", "x") : button("Choose folder", "monitor", "folder-open")}
      <a class="button" href="/companion.zip" download>${icon("download-simple")} Linux companion</a></div>
      <p>${state.monitor ? `Monitoring <strong>${escape(state.monitor.folder.name)}</strong>` : "Browser monitoring is off."}</p>
    </section>
  </div>
  <section class="panel activity"><div class="section-title"><h2>Scan history</h2></div>
  ${scanRows(state.activity.slice(0, 40), "No files have been scanned yet.")}</section>`;
}
function quarantinePage() {
  return `${heading("Quarantine", "Review files flagged by the scanner and remove them from your device.", pill(`${threats().length} pending`, threats().length ? "warn" : "ok"))}
  <section class="panel activity"><div class="section-title"><h2>Flagged files</h2></div>${scanRows(threats(), "No detections to review.")}</section>
  <section class="panel"><h3>File removal</h3><p>The browser asks for folder access before deleting the original. Deluxe Guard checks that the file still matches its scan. The Linux companion moves detections into a private quarantine folder on your device.</p></section>`;
}
function vpnPage() {
  return `${heading("Secure VPN", "Manage encrypted traffic through a VPN profile on your device.")}
  <div class="subgrid"><section class="panel">${tileIcon("globe", "blue")}<h2>VPN connection</h2><p>Use a trusted VPN provider and connect through your device’s VPN settings. A provider profile is required.</p>
  <div class="panel-actions">${button("VPN setup", "vpn-guide", "lock", "primary")}<a class="button" href="#ping">${icon("lightning")} Compare latency</a></div></section>
  <section class="panel">${tileIcon("lock")}<h2>Linux controls</h2><p>The companion can connect, disconnect, or check a provider profile saved in NetworkManager.</p>
  <div class="panel-actions"><a class="button" href="/companion.zip" download>${icon("download-simple")} Linux companion</a></div></section></div>`;
}
function pingPage() {
  return `${heading("Ping Booster", "Measure response time and compare connection changes.")}
  <div class="subgrid"><section class="panel">${tileIcon("lightning", "purple")}<h2>Latency test</h2><p>Measures browser round trips to your Deluxe Guard server.</p>
  <div class="metric">${state.ping?.median ?? "—"} <small>ms median</small></div>
  <p>${state.ping ? `${state.ping.count}/6 replies · ${state.ping.best} ms best · ${state.ping.spread} ms spread${state.ping.previous !== null ? ` · Previous ${state.ping.previous} ms` : ""}` : "Run a test to see your results."}</p>
  <div class="panel-actions">${state.pingBusy ? '<button class="button primary" disabled>Testing…</button>' : button("Run latency test", "ping", "activity", "primary")}</div></section>
  <section class="panel">${tileIcon("wifi", "blue")}<h2>Compare your connection</h2><p>Run a baseline, then retry after switching to Ethernet, pausing background downloads, or changing your VPN location. Compare the two medians.</p><p>To measure a specific host from Linux, run <code>python3 companion.py ping HOST</code> on your device.</p></section></div>`;
}
function accountPage() {
  if (state.account) {
    return `${heading("Deluxe Account", "Manage your Deluxe Main sign-in and linked identities.")}
    <section class="panel">${tileIcon("user-circle")}<h2>${escape(state.account.name)}</h2><p>${escape(state.account.email)}</p><div class="panel-actions"><a href="#identity" class="button primary">${icon("fingerprint")} Manage linked accounts</a>${button("Sign out", "logout", "lock")}</div></section>`;
  }
  const register = authMode === "register";
  return `${heading("Deluxe Account", "Sign in to Deluxe Main to manage your identity checklist.")}
    <section class="panel form-panel">${tileIcon("user-circle")}<h2>${register ? "Create a Deluxe Main account" : "Sign in to Deluxe Main"}</h2>
    <form class="form" id="auth-form">
      ${register ? '<label>Name<input name="name" type="text" required maxlength="50" autocomplete="name"></label>' : ""}
      <label>Email<input name="email" type="email" required maxlength="180" autocomplete="email"></label>
      <label>Password<input name="password" type="password" required minlength="12" maxlength="128" autocomplete="${register ? "new-password" : "current-password"}"></label>
      <div class="form-message" role="status"></div>
      <button type="submit" class="button primary">${register ? "Create account" : "Sign in"}</button>
    </form><div class="panel-actions"><button class="text-btn" data-action="toggle-auth">${register ? "Already have an account? Sign in" : "Create a Deluxe Main account"}</button></div></section>`;
}
function identityPage() {
  const user = state.account;
  if (!user) return `${heading("Identity Protection", "Track essential security checks for your accounts.")}
    <section class="panel">${tileIcon("fingerprint", "amber")}<h2>Link accounts to Deluxe Main</h2><p>Sign in to add email addresses and track the steps you’ve taken to secure them.</p><div class="panel-actions"><a class="button primary" href="#account">${icon("user-circle")} Go to Deluxe Main</a></div></section>`;
  return `${heading("Identity Protection", "Track security checks for each address linked to Deluxe Main.")}
  <div class="subgrid">${user.identities.map((identity, index) => `<section class="panel">
    <div class="section-title"><h2 class="identity-email">${escape(identity.email)}</h2>${pill(`${identity.checks.length}/3 complete`, identity.checks.length === 3 ? "ok" : "")}</div>
    <form class="form identity-checks" data-index="${index}">${Object.entries(steps).map(([check, text]) => `<label class="checkbox-label"><input type="checkbox" name="${check}" ${identity.checks.includes(check) ? "checked" : ""}>${text}</label>`).join("")}
    <button class="button" type="submit">Save checklist</button></form>
    ${identity.email === user.email ? "" : `<div class="panel-actions"><button class="text-btn" data-action="remove-identity" data-index="${index}">Remove linked account</button></div>`}
    </section>`).join("")}
    <section class="panel"><h2>Add a linked account</h2><p>Enter the address you want to track.</p><form class="form" id="add-identity"><label>Email<input name="email" type="email" required autocomplete="off" maxlength="180"></label><div class="form-message" role="status"></div><button class="button primary" type="submit">${icon("plus")}Add account</button></form></section>
  </div>`;
}
function settingsPage() {
  return `${heading("Settings", "Check scanner status and device monitoring.")}
  <section class="panel"><h2>Scanner configuration</h2>
    <div class="setting-row"><div><strong>Signature engine</strong><small>YARA Forge core rules${state.rulesDate ? ` · Compiled ${escape(state.rulesDate)}` : ""}</small></div>${pill(state.engine ? "Ready" : "Unavailable", state.engine ? "ok" : "warn")}</div>
    <div class="setting-row"><div><strong>Browser download monitor</strong><small>Runs while Deluxe Guard is open.</small></div>${button(state.monitor ? "Stop" : "Choose folder", state.monitor ? "stop-monitor" : "monitor", "folder-open")}</div>
    <div class="setting-row"><div><strong>File scan limit</strong><small>40 MB per file. Supported ZIP contents are scanned within extraction limits.</small></div></div>
    <div class="setting-row"><div><strong>Scan history</strong><small>File names and results are stored in this browser.</small></div>${button("Clear history", "clear-history", "trash")}</div>
  </section>`;
}
const pages = { overview, scanner: scannerPage, quarantine: quarantinePage, vpn: vpnPage, ping: pingPage, identity: identityPage, account: accountPage, settings: settingsPage };

function render() {
  const page = currentPage();
  $("#breadcrumb").textContent = labels[page];
  const count = $("#nav-count");
  count.textContent = threats().length;
  count.hidden = !threats().length;
  $("#side-name").textContent = state.account?.name ?? "Deluxe Main";
  $("#side-email").textContent = state.account?.email ?? "Sign in to your account";
  $("#top-name").textContent = state.account?.name ?? "Deluxe Main";
  document.querySelectorAll("nav a").forEach((link) => {
    link.classList.toggle("active", link.dataset.page === page);
    if (link.dataset.page === page) link.setAttribute("aria-current", "page"); else link.removeAttribute("aria-current");
  });
  $("#content").innerHTML = pages[page]();
}
function dialog(title, content, actions = "") {
  $("#dialog-content").innerHTML = `<div class="dialog-title"><h2>${title}</h2><button class="icon-btn" data-action="close-dialog" aria-label="Close">${icon("x")}</button></div><div class="dialog-text">${content}</div>${actions ? `<div class="panel-actions">${actions}</div>` : ""}`;
  if (!$("#dialog").open) $("#dialog").showModal();
}
function addResult(file, result, folder) {
  const id = crypto.randomUUID();
  if (folder && result.status === "threat") locations.set(id, folder);
  state.activity.unshift({ ...result, id, name: file.name, date: new Date().toISOString() });
  saveActivity();
}
async function scanFiles(files, folder = null) {
  if (state.busy || !files.length) return;
  state.busy = true;
  if (["overview", "scanner", "quarantine"].includes(currentPage())) render();
  let detections = 0;
  let incomplete = 0;
  try {
    for (const file of files) {
      let result;
      try {
        result = file.size > state.scanLimit
          ? { status: "error", detail: "File is over the 40 MB limit." } : await api("scan", file, true);
      } catch (error) {
        result = { status: "error", detail: error.message };
      }
      addResult(file, result, folder);
      if (result.status === "threat") detections++;
      if (["partial", "error"].includes(result.status)) incomplete++;
    }
  } finally {
    state.busy = false;
    if (["overview", "scanner", "quarantine"].includes(currentPage())) render();
  }
  toast(detections ? `${detections} detection${detections === 1 ? "" : "s"} to review in Quarantine.` :
    incomplete ? "Some files could not be fully scanned. Check scan history." : "Scan complete. No signature matches found.");
}
async function chooseMonitor() {
  if (!window.showDirectoryPicker) {
    dialog("Download monitor", "<p>This browser does not offer folder access. Use a compatible Chromium browser or the Linux companion.</p>",
      '<a class="button primary" href="/companion.zip" download>Download Linux companion</a>');
    return;
  }
  if (state.engine === false) {
    toast("The scanner needs a rules database before monitoring can start.");
    return;
  }
  const folder = await window.showDirectoryPicker({ mode: "read" });
  const monitor = { folder, listed: new Map(), completed: new Map(), timer: null, working: false };
  state.monitor = monitor;
  monitor.timer = setInterval(() => { pollMonitor(monitor); }, 4500);
  await pollMonitor(monitor);
  render();
}
function stopMonitor() {
  clearInterval(state.monitor?.timer);
  state.monitor = null;
  render();
  toast("Download monitoring stopped.");
}
async function pollMonitor(monitor) {
  if (monitor.working || state.busy || state.monitor !== monitor) return;
  monitor.working = true;
  try {
    const next = new Map();
    const files = [];
    for await (const [name, handle] of monitor.folder.entries()) {
      if (handle.kind !== "file" || /^\.|\.(crdownload|part|download|tmp)$/i.test(name)) continue;
      const file = await handle.getFile().catch(() => null);
      if (!file) continue;
      const stamp = `${file.lastModified}:${file.size}`;
      next.set(name, stamp);
      if (monitor.listed.get(name) === stamp && monitor.completed.get(name) !== stamp) files.push(file);
    }
    monitor.listed = next;
    if (state.monitor !== monitor || state.busy) return;
    for (const name of monitor.completed.keys()) {
      if (!next.has(name)) monitor.completed.delete(name);
    }
    if (files.length) {
      await scanFiles(files, monitor.folder);
      for (const file of files) monitor.completed.set(file.name, next.get(file.name));
    }
  } catch {
    if (state.monitor === monitor) {
      stopMonitor();
      toast("Folder access was lost. Choose your downloads folder again.");
    }
  } finally {
    monitor.working = false;
  }
}
async function removeFile(id) {
  const entry = threats().find((item) => item.id === id);
  if (!entry || !window.showDirectoryPicker) return;
  let folder = locations.get(id);
  if (folder) {
    if (await folder.requestPermission({ mode: "readwrite" }) !== "granted") return toast("File was kept. Write access was declined.");
  } else {
    folder = await window.showDirectoryPicker({ mode: "readwrite" });
  }
  const handle = await folder.getFileHandle(entry.name);
  const file = await handle.getFile();
  if (file.size > state.scanLimit) throw new Error("File was kept because its size changed.");
  const digest = await crypto.subtle.digest("SHA-256", await file.arrayBuffer());
  const hex = Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
  const latest = await handle.getFile();
  if (hex !== entry.digest || latest.size !== file.size || latest.lastModified !== file.lastModified) {
    throw new Error("File was kept because it no longer matches the scan.");
  }
  await folder.removeEntry(entry.name);
  entry.status = "deleted";
  entry.detail = "Removed from your device.";
  locations.delete(id);
  saveActivity();
  $("#dialog").close();
  render();
  toast("Detected file deleted.");
}
async function ping() {
  if (state.pingBusy) return;
  state.pingBusy = true;
  render();
  const samples = [];
  for (let attempt = 0; attempt < 7; attempt++) {
    try {
      const start = performance.now();
      const response = await fetch("/api/ping", { cache: "no-store", signal: AbortSignal.timeout(2200) });
      if (response.status === 204 && attempt) samples.push(performance.now() - start);
    } catch { /* Lost probe. */ }
  }
  samples.sort((a, b) => a - b);
  const midpoint = Math.floor(samples.length / 2);
  if (samples.length) {
    const median = samples.length % 2 ? samples[midpoint] : (samples[midpoint - 1] + samples[midpoint]) / 2;
    state.ping = { median: Math.round(median), best: Math.round(samples[0]),
      spread: Math.round(samples.at(-1) - samples[0]), count: samples.length, previous: state.ping?.median ?? null };
  } else toast("No latency probes returned. Check your connection and retry.");
  state.pingBusy = false;
  if (["ping", "overview"].includes(currentPage())) render();
}
const actions = {
  account: () => { location.hash = "account"; },
  menu: () => $("#sidebar").classList.toggle("open"),
  "close-dialog": () => $("#dialog").close(),
  scan: () => $("#file-picker").click(),
  activity: () => $("#activity")?.scrollIntoView({ behavior: "smooth", block: "start" }),
  monitor: chooseMonitor,
  "stop-monitor": stopMonitor,
  ping,
  "toggle-auth": () => { authMode = authMode === "login" ? "register" : "login"; render(); },
  logout: async () => {
    await api("logout", {});
    state.account = null;
    authMode = "login";
    render();
    toast("Signed out of Deluxe Main.");
  },
  "remove-identity": async (trigger) => {
    const identity = state.account?.identities[Number(trigger.dataset.index)];
    if (!identity) return;
    const data = await api("identity", { action: "remove", email: identity.email });
    state.account = data.account;
    render();
    toast("Linked account removed.");
  },
  notifications: () => dialog("Notifications",
    threats().length ? `<p>${threats().length} detected file${threats().length === 1 ? " needs" : "s need"} review.</p>` : "<p>You have no unresolved malware detections.</p>",
    threats().length ? '<a class="button primary" href="#quarantine" data-action="close-dialog">Review detections</a>' : ""),
  help: () => dialog("Help &amp; Support",
    "<p>Use Malware Scanner to check a downloaded file. Choose a folder to monitor downloads while the dashboard is open.</p><p>To scan in the background on Linux, download the companion and follow its README.</p>",
    '<a class="button" href="/companion.zip" download>Download Linux companion</a>'),
  "vpn-guide": () => dialog("Set up a VPN",
    "<p>Get a configuration or app from your VPN provider. Import your profile in the provider app or your device’s VPN settings, then connect.</p><p>On Linux, find the saved WireGuard or VPN profile with <code>nmcli connection show</code>. Run <code>python3 companion.py vpn connect UUID</code> and check it with <code>python3 companion.py vpn status</code>.</p>",
    '<a class="button" href="/companion.zip" download>Download Linux companion</a>'),
  "review-delete": (trigger) => {
    const entry = threats().find((item) => item.id === trigger.dataset.id);
    if (!entry) return;
    if (!window.showDirectoryPicker) {
      dialog("Remove detected file", `<p>Delete <strong>${escape(entry.name)}</strong> using your device’s file manager. This browser does not provide folder access.</p>`);
      return;
    }
    dialog("Delete detected file?", `<p><strong>${escape(entry.name)}</strong> will be permanently removed after its contents are verified. ${locations.has(entry.id) ? "Confirm write access if your browser asks." : "Choose the folder that contains the file when prompted."}</p>`,
      `<button class="button danger" data-action="delete" data-id="${escape(entry.id)}">${icon("trash")} Delete file</button>${button("Cancel", "close-dialog")}`);
  },
  delete: (trigger) => removeFile(trigger.dataset.id),
  "clear-history": () => dialog("Clear scan history?", "<p>This removes cleared scans and completed removals from this browser’s history. Open detections stay available for review.</p>",
    button("Clear history", "confirm-clear", "trash", "danger") + button("Cancel", "close-dialog")),
  "confirm-clear": () => {
    state.activity = threats();
    saveActivity();
    $("#dialog").close();
    render();
    toast("Scan history cleared.");
  },
};
document.addEventListener("click", async (event) => {
  const trigger = event.target.closest("[data-action]");
  const action = trigger && actions[trigger.dataset.action];
  if (!action) return;
  try { await action(trigger); }
  catch (error) {
    if (error.name !== "AbortError") toast(error.name === "NotFoundError" ? "That folder does not contain the flagged file." : error.message);
  }
});
document.addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = event.target;
  const values = Object.fromEntries(new FormData(form));
  const submit = form.querySelector("button[type=submit]");
  const message = form.querySelector(".form-message");
  submit.disabled = true;
  if (message) message.textContent = "";
  try {
    if (form.id === "auth-form") {
      await api(authMode, values);
      state.account = (await api("account")).account;
      toast("Signed in to Deluxe Main.");
    } else if (form.id === "add-identity") {
      state.account = (await api("identity", { action: "add", email: values.email.trim().toLowerCase() })).account;
      toast("Linked account saved.");
    } else if (form.classList.contains("identity-checks")) {
      const identity = state.account.identities[Number(form.dataset.index)];
      const checks = Object.keys(values).filter((name) => Object.hasOwn(steps, name));
      state.account = (await api("identity", { action: "check", email: identity.email, checks })).account;
      toast("Checklist saved.");
    }
    render();
  } catch (error) {
    if (message) message.textContent = error.message; else toast(error.message);
  } finally { submit.disabled = false; }
});
$("#file-picker").addEventListener("change", (event) => {
  const files = Array.from(event.currentTarget.files);
  event.currentTarget.value = "";
  scanFiles(files);
});
document.addEventListener("dragover", (event) => {
  const zone = event.target.closest("#dropzone");
  if (!zone) return;
  event.preventDefault();
  zone.classList.add("drag");
});
document.addEventListener("dragleave", (event) => {
  const zone = event.target.closest("#dropzone");
  if (zone && !zone.contains(event.relatedTarget)) zone.classList.remove("drag");
});
document.addEventListener("drop", (event) => {
  const zone = event.target.closest("#dropzone");
  if (!zone) return;
  event.preventDefault();
  zone.classList.remove("drag");
  if (!state.busy) scanFiles(Array.from(event.dataTransfer.files));
});
window.addEventListener("hashchange", () => {
  $("#sidebar").classList.remove("open");
  render();
  window.scrollTo(0, 0);
});
render();
Promise.allSettled([api("status"), api("account")]).then(([status, account]) => {
  state.engine = status.status === "fulfilled" && status.value.engine;
  if (status.status === "fulfilled") {
    state.scanLimit = status.value.limit;
    state.rulesDate = status.value.rulesDate;
  }
  if (account.status === "fulfilled") state.account = account.value.account;
  if (!document.querySelector("form :focus")) render();
});
