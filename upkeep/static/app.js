"use strict";
const $ = s => document.querySelector(s);
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const RULES = {notify: "Notify only", rebuild: "Rebuilds of the same version", patch: "Patch versions", minor: "Minor and patch versions", nonmajor: "Everything except major versions", always: "Always, including major"};
const SHORT = {notify: "Notify only", rebuild: "Auto: rebuilds", patch: "Auto: patch", minor: "Auto: minor + patch", nonmajor: "Auto: all but major", always: "Auto: everything"};
const LOCKS = {none: "No lock", major: "Stay on this major version", minor: "Stay on this minor version", full: "Never update"};
const LEVEL = {rebuild: "rebuild", patch: "patch", minor: "minor", major: "major", unknown: "new build"};
const FROM = {project: "this project", source: "its folder", global: "the global setting"};
let S = null, tab = "containers", drawn = "", lastJob = null;

async function api(path, method = "GET", body) {
  let r;
  try {
    r = await fetch("/api/" + path, {method, headers: {"X-Upkeep": "1", ...(body && {"Content-Type": "application/json"})}, body: body && JSON.stringify(body)});
  } catch { throw new Error("The server is not responding. It may be restarting"); }
  if (!(r.headers.get("content-type") || "").includes("json")) throw new Error(r.status === 403 ? await r.text() : "Your session has expired. Reload the page");
  const d = await r.json();
  if (!r.ok) throw new Error(typeof d.detail === "string" ? d.detail : (d.detail || []).map(e => e.msg.replace("Value error, ", "")).join(". ") || "Something went wrong");
  return d;
}
let toastTimer;
function toast(m) { const t = $("#toast"); t.textContent = m; t.hidden = false; clearTimeout(toastTimer); toastTimer = setTimeout(() => t.hidden = true, 6000); }
function when(ts) {
  if (!ts) return "never";
  const d = ts - Date.now() / 1000, a = Math.abs(d);
  const [n, u] = a < 5400 ? [d / 60, "minute"] : a < 129600 ? [d / 3600, "hour"] : [d / 86400, "day"];
  return a < 45 ? (d > 0 ? "in a moment" : "just now") : new Intl.RelativeTimeFormat("en", {numeric: "auto"}).format(Math.round(n), u);
}
const plural = (n, w) => `${n} ${w}${n === 1 ? "" : "s"}`;
const images = () => S.projects.flatMap(p => p.images.map(i => ({...i, project: p})));
const ready = () => images().filter(i => i.running && i.target);
const vulnerable = () => images().filter(i => i.running && i.security.findings?.length);
const opts = (o, v, none) => (none ? `<option value="">${esc(none)}</option>` : "") + Object.entries(o).map(([k, t]) => `<option value="${k}" ${k === v ? "selected" : ""}>${esc(t)}</option>`).join("");
const safeUrl = u => /^https:\/\//.test(u || "") ? u : null;
const cves = f => f.slice(0, 4).map(x => safeUrl(x.url) ? `<a href="${esc(x.url)}" target="_blank" rel="noreferrer" title="${esc(x.why)}">${esc(x.id)}</a>` : `<span title="${esc(x.why)}">${esc(x.id)}</span>`).join(", ") + (f.length > 4 ? ` and ${f.length - 4} more` : "");

const target = (i, t) => t.version || (t.tag === (i.ref || "").split("@")[0].split(":").pop() ? `newer build of ${t.tag}` : t.tag);
// ---- views
function imageRow(i) {
  const pol = i.policy, tag = (i.ref || "").split("@")[0].split("/").pop(), t = i.target;
  let st, act = "";
  if (i.built) st = `<span class="muted">Built on this server</span>`;
  else if (!i.running) st = `<span class="muted">Not running, so not updated</span>`;
  else if (pol.lock === "full") st = `<span class="muted">Locked</span>`;
  else if (t) {
    st = `<span class="mono">${esc(target(i, t))}</span> <span class="tag">${LEVEL[t.level]}</span>`;
    act = `<button data-act="up" data-id="${i.id}">Update</button>`;
  } else if (i.error) st = `<span class="muted">Check failed</span>`;
  else st = i.last_check ? `<span class="good">Up to date</span>` : `<span class="muted">Not checked yet</span>`;
  if (i.running && i.major && (!t || i.major.tag !== t.tag)) act += `<button data-act="major" data-id="${i.id}">Update to ${esc(i.major.tag)}</button>`;
  else if (i.held_back && !i.major) st += ` <span class="muted small">${esc(i.held_back.tag)} is held back by the lock</span>`;
  const f = i.running && i.security.findings || [];
  return `<div class="img ${i.running ? "" : "off"}">
    <div><b>${esc(i.service)}</b><div class="mono muted">${esc(tag)}${i.version && !tag.includes(i.version) ? ` (${esc(i.version)})` : ""}</div></div>
    <div>${st}${f.length ? `<div class="small"><span class="tag bad">Security</span> ${cves(f)}</div>` : ""}</div>
    <div class="small muted">${pol.lock === "full" ? "" : esc(SHORT[pol.rule])}${pol.lock !== "none" && pol.lock !== "full" ? `<br>${esc(LOCKS[pol.lock])}` : ""}</div>
    <div class="row act">${act}<button data-act="rules" data-id="${i.id}" aria-label="Rules for ${esc(i.service)}">Rules</button></div>
    ${i.error ? `<div class="err">${esc(i.error)}</div>` : ""}</div>`;
}
function vContainers() {
  const n = ready().length, by = S.settings;
  if (!S.sources.length) return `<div class="card pad"><h1>Add your compose projects</h1><p>Choose a folder to scan, or a single compose file. Upkeep checks them for updates and installs only what your rules allow.</p><button class="primary" data-act="add">Add folder or file</button></div>`;
  const o = S.old_images, gb = o && (o.bytes / 1e9).toFixed(1);
  return `<div class="head"><div><h1>${n ? plural(n, "container update") + " ready" : "Containers are up to date"}</h1>
    <div class="muted">Next check ${when(S.next.containers)}${by.auto_containers ? "" : ". Automatic updates are off"}</div>
    ${o?.count ? `<div class="muted">${plural(o.count, "old image")} using up to ${gb} GB. <button class="link" data-act="cleanup">Clean up now</button></div>` : ""}</div>
    <div class="row"><button data-act="check">Check now</button><button data-act="add">Add folder or file</button><button class="primary" data-act="all" ${n || images().some(i => i.running && i.major) ? "" : "disabled"}>Update all containers</button></div></div>` +
  (S.projects.length ? S.projects.map(p => `<div class="card"><div class="phead"><div><h2>${esc(p.name)}</h2><div class="mono muted">${p.files.map(esc).join("<br>")}</div></div>
    <div class="row"><button data-act="prules" data-id="${p.id}">Project rules</button><button data-act="ignore" data-id="${p.id}">Ignore</button></div></div>
    ${p.error ? `<div class="err pad">${esc(p.error)}</div>` : ""}${p.images.map(imageRow).join("")}</div>`).join("") : `<div class="card pad muted">Scanning. Projects appear here when the first check finishes.</div>`);
}
const warnBox = w => (w || []).map(x => `<div class="banner bad">${esc(x)}.</div>`).join("");
const newsBox = n => n?.length ? `<div class="banner"><b>Arch news since your last upgrade.</b> Read it first, because some upgrades need manual steps.<ul>${n.map(x => `<li><a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.title)}</a></li>`).join("")}</ul></div>` : "";
function vSystem() {
  const y = S.system, pk = y.packages, easy = pk.filter(p => !p.reason).length, crit = pk.filter(p => p.critical?.length).length;
  const h = S.host, cs = S.critical;
  return `<div class="head"><div><h1>${pk.length ? plural(pk.length, "package") + " to upgrade" : y.checked ? "Packages are up to date" : "Packages not checked yet"}</h1>
    <div class="muted">${esc(h.os)}, kernel ${esc(h.kernel)}. Checked ${when(y.checked)}, next check ${when(S.next.system)}${S.next.full ? `, full upgrade ${when(S.next.full)}` : ""}</div></div>
    <div class="row"><button data-act="check">Check now</button>${h.arch ? "" : `<button data-act="easy" ${easy ? "" : "disabled"}>Install ${easy || ""} easy</button>`}<button class="primary" data-act="full">Full upgrade and restart</button></div></div>
  ${warnBox(y.warnings)}${newsBox(y.news)}${y.problem ? `<div class="banner bad">pacman cannot plan the upgrade: ${esc(y.problem)}</div>` : ""}
  <div class="card pad"><h2>Critical security fixes</h2><p class="muted">${h.arch ? `Arch has no way to install a single fix, so you get a message and use the full upgrade. Its list of known flaws is incomplete: upgrade regularly, also when nothing is marked critical. Last check ${when(cs?.checked)}.` : S.settings.auto_critical ? `Installed automatically. Next check ${when(S.next.critical)}, last check ${when(cs?.checked)}.` : `Automatic installation is off, so you only get a message. Next check ${when(S.next.critical)}, last check ${when(cs?.checked)}.`}
    ${crit ? `<b class="err">${plural(crit, "waiting package")} ${crit === 1 ? "fixes" : "fix"} a critical flaw.</b>` : ""}</p>${(cs?.errors || []).map(e => `<div class="err">${esc(e)}</div>`).join("")}<button data-act="critical">Check critical fixes now</button></div>
  ${pk.length ? `<div class="card scroll"><table><thead><tr><th>Package</th><th>Change</th><th>When it installs</th></tr></thead><tbody>${pk.map(p => `<tr><td><b>${esc(p.name)}</b>${p.critical?.length ? `<div class="small"><span class="tag bad">Critical</span> ${cves(p.critical)}</div>` : p.security ? `<div class="small muted">Security update</div>` : ""}</td>
    <td class="mono">${esc(p.old || "new")} → ${esc(p.new)}</td><td>${p.reason ? esc(p.reason) : `<span class="good">Easy${S.settings.auto_easy ? ", automatic" : ""}</span>`}</td></tr>`).join("")}</tbody></table></div>` : ""}
  ${y.stale_services.length ? `<div class="card pad"><h2>Services still using old libraries</h2><p class="muted">They pick up the new versions when they restart.</p><div class="mono">${y.stale_services.map(esc).join(", ")}</div></div>` : ""}
  ${y.pacnew?.length ? `<div class="card pad"><h2>Config files to merge</h2><p class="muted">pacman saved new defaults next to files you edited. Compare them, for example with pacdiff.</p><div class="mono">${y.pacnew.map(esc).join("<br>")}</div></div>` : ""}`;
}
const JOB = {held: "Restart held", done: "Done", failed: "Failed", running: "Running", queued: "Waiting", rebooting: "Restarting"};
const KIND = {container: "Container", package: "Package", image: "Old image", server: "Server", setting: "Setting", other: "Earlier"};
const change = c => `<li><span class="muted">${KIND[c.kind]}</span> <b>${esc(c.item)}</b> ${c.kind === "setting" || c.kind === "other" ? "" : `<span class="tag ${{failed: "bad", "rolled back": "warn", removed: "warn"}[c.result] || ""}">${esc(c.result)}</span>`}
  ${c.before || c.after ? `<span class="mono">${c.before ? esc(c.before) : ""}${c.before && c.after ? " → " : ""}${c.after ? esc(c.after) : ""}</span>` : ""}${c.detail ? `<br><span class="small muted">${esc(c.detail)}</span>` : ""}</li>`;
const SIZES = [25, 50, 100, 200];
let A = {only: "all", limit: 50, page: 1, jobs: null, total: 0};
const FILTER = {all: "Everything", changes: "Changes only", cleanups: "Cleanups", failed: "Failed or held"};
const EMPTY = {all: "Nothing has run yet.", changes: "Nothing has been changed yet.", cleanups: "No old images have been deleted yet.", failed: "Nothing has failed."};
const shown = j => A.only === "changes" ? j.changes : A.only === "cleanups" ? j.changes.filter(c => c.kind === "image") : [];
const cleaned = j => { const d = j.changes.filter(c => c.kind === "image"); return d.length && !shown(j).length ? `<br><span class="muted small">Cleaned up: ${esc(d.slice(0, 3).map(c => c.item).join(", "))}${d.length > 3 ? ` and ${d.length - 3} more` : ""}</span>` : ""; };
const vActivity = () => `<div class="head"><h1>Activity</h1><div class="seg" role="group" aria-label="Show">${Object.entries(FILTER).map(([k, t]) => `<button data-act="filter" data-only="${k}" aria-pressed="${A.only === k}">${t}</button>`).join("")}</div></div>` +
  (!A.jobs ? `<p class="muted">Loading…</p>` : A.jobs.length ? `<div class="card">${A.jobs.map(j => `<div class="entry"><button class="job" data-act="log" data-id="${j.id}"><span class="tag ${j.status === "failed" ? "bad" : j.status === "done" ? "" : "warn"}">${JOB[j.status]}</span>
  <span><b>${esc(j.title)}</b> ${j.changes.length && !shown(j).length ? `<span class="tag">${plural(j.changes.length, "change")}</span>` : ""}${j.kind === "settings" && A.only === "changes" ? "" : `<br><span class="muted small">${esc(j.summary)}</span>`}${cleaned(j)}</span><span class="muted small" title="${esc(new Date(j.created * 1000).toLocaleString())}">${when(j.created)}</span></button>
  ${shown(j).length ? `<ul class="changes">${shown(j).slice(0, 15).map(change).join("")}</ul>${shown(j).length > 15 ? `<details class="changes"><summary>${shown(j).length - 15} more</summary><ul>${shown(j).slice(15).map(change).join("")}</ul></details>` : ""}` : ""}</div>`).join("")}</div>${pager()}` : `<div class="card pad muted">${EMPTY[A.only]}</div>`);
const pager = () => {
  const last = Math.max(1, Math.ceil(A.total / A.limit)), from = (A.page - 1) * A.limit;
  const btn = (n, text, on) => `<button data-act="page" data-page="${n}" ${on ? "" : "disabled"}>${text}</button>`;
  return `<div class="pager" role="navigation" aria-label="Pages"><label class="muted">Per page <select name="per">${SIZES.map(n => `<option ${n === A.limit ? "selected" : ""}>${n}</option>`).join("")}</select></label>
  <span class="muted">${from + 1} to ${from + A.jobs.length} of ${A.total}</span>
  <span class="row">${btn(1, "First", A.page > 1)}${btn(A.page - 1, "Newer", A.page > 1)}<span>Page ${A.page} of ${last}</span>${btn(A.page + 1, "Older", A.page < last)}${btn(last, "Last", A.page < last)}</span></div>`;
};

// ---- address: #activity?show=changes&per=100&page=2, with defaults left out
const address = () => {
  const q = new URLSearchParams();
  if (A.only !== "all") q.set("show", A.only);
  if (A.limit !== 50) q.set("per", A.limit);
  if (A.page > 1) q.set("page", A.page);
  return "#" + tab + (tab === "activity" && `${q}` ? "?" + q : "");
};
function readAddress() {
  const [t, rest] = location.hash.slice(1).split("?"), q = new URLSearchParams(rest), per = Number(q.get("per")), page = Number(q.get("page"));
  tab = Object.hasOwn(VIEWS, t) ? t : "containers";
  if (tab === "activity") A = {only: Object.hasOwn(FILTER, q.get("show")) ? q.get("show") : "all", limit: SIZES.includes(per) ? per : 50,
    page: Number.isSafeInteger(page) && page > 0 && page <= 1e9 ? page : 1, jobs: null, total: 0};
}
function go(change) {
  Object.assign(A, {jobs: null}, change);
  if (address() !== location.hash) history.pushState(null, "", address());
  render(true); scrollTo(0, 0);
  return load();
}

const field = (k, label, hint, v = S.settings[k], type = "text") => `<label class="f"><span>${label}</span><input name="${k}" type="${type}" value="${esc(v)}" ${type === "number" ? "min=0 step=any required" : ""} autocomplete="off">${hint ? `<small>${hint}</small>` : ""}</label>`;
const box = (k, label, hint) => `<label class="c"><input type="checkbox" name="${k}" ${S.settings[k] ? "checked" : ""}><span>${label}<small>${hint}</small></span></label>`;
function vSettings() {
  const s = S.settings;
  return `<div class="head"><h1>Settings</h1></div>
  <div class="card pad"><div class="phead flat"><div><h2>${s.paused ? "Upkeep is paused" : "Pause Upkeep"}</h2><p class="muted">${s.paused ? "Checks and messages continue, but nothing is downloaded, installed, deleted or restarted, not even critical fixes. After you resume, automatic updates start with the next scheduled check."
    : "Checks and messages continue, but nothing is downloaded, installed, deleted or restarted, not even critical fixes. A container update that is already running is finished first."}</p></div><button data-act="pause" class="${s.paused ? "primary" : ""}">${s.paused ? "Resume" : "Pause"}</button></div></div>
  <div class="card"><div class="phead"><h2>Folders and compose files</h2><button data-act="add">Add folder or file</button></div>
  ${S.sources.map(x => `<div class="phead"><div><span class="mono">${esc(x.path)}</span><div class="small muted">${x.kind === "folder" ? `Folder, ${plural(x.depth, "level")} deep` : "Single file"}</div></div><div class="row"><button data-act="srules" data-id="${x.id}">Rules</button><button class="danger" data-act="delsrc" data-id="${x.id}">Remove</button></div></div>`).join("")}
  ${S.ignored.map(x => `<div class="phead"><div>${esc(x.name)}<div class="small muted">Ignored</div></div><button data-act="monitor" data-id="${x.id}">Monitor again</button></div>`).join("")}</div>
  <form id="settings">
  <div class="card pad"><h2>Critical security updates</h2><br>
    ${box("auto_critical", "Install critical security updates automatically", "Ignores the automatic-update switches, rules and waiting times below, for packages and containers. It still respects locks and never crosses a major version. Services may restart briefly. The server itself never restarts on its own: you get a message when a kernel fix needs it.")}
    ${field("critical_cron", "Check for critical updates", "Cron format. The default is every 3 hours, at a quarter past.")}
    <label class="f"><span>Exposed systems</span><textarea name="critical_watch" spellcheck="false">${esc(s.critical_watch)}</textarea><small>High-severity flaws also count as critical for these. Package, image, service or project names, separated by spaces. * matches anything. Clear the box to restore the defaults.</small></label></div>
  <div class="card pad"><h2>Schedule</h2><br><div class="two">${field("check_cron", "Check for updates", "Cron format: minute, hour, day, month, weekday. Allowed automatic updates install right after.")}${field("system_cron", "Check system packages", "Leave empty to use the same schedule.")}</div></div>
  <div class="card pad"><h2>Containers</h2><br>${box("auto_containers", "Update containers automatically", "Follows the rules of each image.")}
    <div class="two"><label class="f"><span>Default rule</span><select name="rule">${opts(RULES, s.rule)}</select><small>The biggest change installed automatically.</small></label>
    <label class="f"><span>Default lock</span><select name="lock">${opts(LOCKS, s.lock)}</select><small>A limit that also applies to the update buttons.</small></label>
    ${field("min_age", "Wait before automatic updates (days)", "Counted from when Upkeep first sees a version.", s.min_age, "number")}${field("health_timeout", "Time allowed to become healthy (seconds)", "", s.health_timeout, "number")}</div>
    ${box("rollback", "Roll back when an update fails", "Restores the compose file and the previous image. It cannot undo changes an app made to its database.")}
    ${box("prune_images", "Delete replaced images", "As soon as the new version works. Going back later means downloading the old one again. Volumes are never deleted.")}
    ${field("min_free_gb", "Keep free disk space (GB)", "Updates are skipped and you get a message when less is free.", s.min_free_gb, "number")}</div>
  <div class="card pad"><h2>System packages</h2><br>${S.host.arch ? `<p class="muted">Arch upgrades all packages together, so nothing is installed until you start a full upgrade. Hold packages with IgnorePkg in pacman.conf.</p>` : box("auto_easy", "Install easy upgrades automatically", "Only packages that need no reboot and restart no running service.")}
    ${S.host.arch ? "" : field("hold_packages", "Never treat as easy", "Package names separated by spaces. * matches anything.")}${box("snap_refresh", "Refresh snaps during a full upgrade", "Skipped if snap is not installed.")}</div>
  <div class="card pad"><h2>Scheduled full upgrade</h2><br>${box("auto_full", S.host.arch ? "Remind me to run a full upgrade" : "Run a full upgrade on a schedule", S.host.arch ? "Only a message, because some Arch upgrades need manual steps." : "Upgrades all packages, then restarts the server if that is needed. Containers are not updated, but everything is offline during a restart. If the server does not come back, Upkeep cannot tell you.")}
    ${field("full_cron", "When", `Cron format, in the server's time zone. 0 3 * * 0 is Sunday at 03:00. Once a day at most.${S.next.full ? " Next: " + esc(new Date(S.next.full * 1000).toLocaleString()) + "." : ""}`)}${S.host.arch ? "" : box("full_always_restart", "Restart every time", "Otherwise only for a new kernel, or when services still use old libraries.")}</div>
  <div class="card pad"><h2>Restart</h2><br>${field("restart_blockers", "Never interrupt these services", "The restart is held while one of them runs, or while packages are being installed. Separate names with spaces.")}</div>
  <div class="card pad"><h2>Telegram</h2><br>${box("telegram_enabled", "Send notifications", "Updates that need you, results, failures and required restarts.")}
    <div class="two"><label class="f"><span>Bot token</span><input name="telegram_token" type="password" autocomplete="new-password" placeholder="${s.telegram_token ? "Saved. Type to replace" : "From @BotFather"}"></label>${field("telegram_chat", "Chat ID", "")}</div>${box("telegram_restart", "Restart button", "Adds Restart now to messages about a needed restart. Only you can use it, in a private chat with the bot. Give each server its own bot.")}<button type="button" data-act="tg">Send a test message</button> <span class="small muted">Save first.</span></div>
  <div class="card pad"><h2>ntfy</h2><br>${box("ntfy_enabled", "Send notifications", "The same messages as Telegram. You can use either or both.")}
    <div class="two">${field("ntfy_server", "Server", "ntfy.sh, or the address of your own server.")}${field("ntfy_topic", "Topic", "On ntfy.sh, anyone who knows the topic can read your messages, so pick a long random name.")}</div>
    <label class="f"><span>Access token (optional)</span><input name="ntfy_token" type="password" autocomplete="new-password" placeholder="${s.ntfy_token ? "Saved. Type to replace" : "Only for topics that need a login"}"></label>
    ${box("ntfy_restart", "Restart button", "Adds Restart now to messages about a needed restart. ntfy cannot tell who pressed it, so anyone who can read the topic can restart the server. Use a private topic.")}<button type="button" data-act="ntfy">Send a test message</button> ${s.ntfy_token ? `<button type="button" data-act="ntfyforget">Remove token</button> ` : ""}<span class="small muted">Save first.</span></div>
  <button class="primary">Save settings</button></form>`;
}
const VIEWS = {containers: vContainers, system: vSystem, activity: vActivity, settings: vSettings};

function render(force) {
  if (!S) return;
  document.querySelectorAll("#tabs button").forEach(b => b.dataset.tab === tab ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  $("#host").textContent = S.host.hostname || "";
  const v = vulnerable();
  $("#banners").innerHTML = (S.host.root === false ? `<div class="banner bad">Upkeep is not running as root, so it cannot install anything.</div>` : "") +
    (S.settings.paused ? `<div class="banner"><b>Paused.</b> Upkeep only checks, and changes nothing. <button data-act="pause">Resume</button></div>` : "") +
    (S.needrestart ? "" : `<div class="banner">needrestart is not installed, so running services can keep using old libraries after a security fix. Install it with <span class="mono">sudo apt install needrestart</span>.</div>`) +
    (S.held ? `<div class="banner"><b>Restart held.</b> ${S.held.why.map(esc).join("; ")}. <button data-act="restart">Restart…</button> <button data-act="dismiss">Don't restart</button></div>`
      : S.reboot ? `<div class="banner">Restart needed. ${esc(S.reboot)}. <button data-act="restart">Restart…</button></div>` : "") +
    (v.length ? `<div class="banner bad">Critical flaws in ${v.map(i => esc(i.service)).join(", ")}.</div>` : "");
  const run = S.jobs.find(j => ["running", "rebooting"].includes(j.status)) || S.jobs.find(j => j.status === "queued"), bar = $("#jobbar");
  bar.hidden = !run;
  if (run) bar.innerHTML = `<span class="spin"></span><span>${esc(run.title)}</span><button data-act="log" data-id="${run.id}">View log</button>`;
  if (!force && document.activeElement?.name === "per") return;  // would close the open list
  // Never redraw a form while someone is typing in it
  if (!force && tab === "settings" && drawn) return;
  const html = VIEWS[tab]();
  if (force || html !== drawn) { $("#view").innerHTML = drawn = html; }
}
async function load(force) {
  try {
    S = await api("state");
    if (tab === "activity") {
      const asked = address(), r = await api(`activity?only=${A.only}&limit=${A.limit}&page=${A.page}`);
      if (asked !== address()) return;  // the user moved on, and that has its own request
      Object.assign(A, r);
      if (asked !== address()) history.replaceState(null, "", address());
    }
    render(force);
  }
  catch (e) { S ? toast(e.message) : $("#view").innerHTML = `<div class="card pad">${esc(e.message)}</div>`; }
}
async function loop() { if (!document.hidden) await load(); setTimeout(loop, S?.jobs.some(j => ["running", "queued", "rebooting"].includes(j.status)) ? 2000 : 10000); }

// ---- dialogs
const dlg = $("#dlg");
function open(html, submit, wide) {
  dlg.className = wide ? "wide" : ""; dlg.innerHTML = `<form method="dialog">${html}</form>`;
  dlg.querySelector("form").onsubmit = async e => {
    e.preventDefault(); if (!submit) return dlg.close();
    const b = dlg.querySelector(".primary"); b.disabled = true;
    try { await submit(new FormData(e.target)); } catch (x) { toast(x.message); } finally { b.disabled = false; }
  };
  if (!dlg.open) dlg.showModal();
}
const foot = ok => `<div class="foot"><button type="button" data-act="close">Cancel</button><button class="primary">${ok}</button></div>`;
async function start(path, body) { const r = await api(path, "POST", body || {}); await load(true); if (r.job) showLog(r.job); else dlg.close(); }

function rulesDialog(kind, id) {
  const img = kind === "images" ? images().find(i => i.id === id) : null;
  const row = img ? img.own : (kind === "projects" ? S.projects : S.sources).find(x => x.id === id);
  const inherit = k => img && img.policy[k + "_from"] !== "image" ? `Same as ${FROM[img.policy[k + "_from"]]}` : "Not set here";
  const name = img ? img.service : row.name || row.path, sec = img?.security;
  open(`<h2>Rules for ${esc(name)}</h2>${img ? "" : `<p class="muted">These apply unless something more specific sets its own.</p>`}
    <label class="f"><span>Install automatically</span><select name="rule">${opts(RULES, row.rule, inherit("rule"))}</select></label>
    <label class="f"><span>Lock</span><select name="lock">${opts(LOCKS, row.lock, inherit("lock"))}</select><small>A hard limit for automatic updates and buttons. Databases start on their major version.</small></label>
    <div class="two"><label class="f"><span>Schedule</span><input name="cron" value="${esc(row.cron)}" placeholder="${esc(img ? img.policy.cron : S.settings.check_cron)}"><small>Cron format. Empty means inherit.</small></label>
    <label class="f"><span>Wait (days)</span><input name="min_age" type="number" min="0" step="any" value="${esc(row.min_age)}" placeholder="${esc(img ? img.policy.min_age : S.settings.min_age)}"></label></div>
    ${img ? `<label class="f"><span>Only these tags</span><input name="tag_regex" value="${esc(row.tag_regex)}" placeholder="Any matching version"><small>Optional regular expression.</small></label>
    <label class="f"><span>GitHub project for security advisories</span><input name="advisory_repo" value="${esc(row.advisory_repo)}" placeholder="${esc(sec?.repo || "owner/repository")}"><small>${sec?.repo && sec?.version ? `Checking version ${esc(sec.version)} against ${esc(sec.repo)}.` : sec?.repo ? "The image does not say which version it is, so critical fixes cannot be detected." : "Unknown, so critical fixes cannot be detected."}</small></label>` : ""}${foot("Save rules")}`,
  async f => {
    const b = Object.fromEntries([...f].map(([k, v]) => [k, v.trim() === "" ? null : k === "min_age" ? Number(v) : v.trim()]));
    await api(`${kind}/${id}`, "PATCH", b); dlg.close(); toast("Rules saved"); load(true);
  });
}
const li = i => `<li><b>${esc(i.project.name)}/${esc(i.service)}</b> to <span class="mono">${esc(target(i, i.target || i.major))}</span></li>`;
function allDialog() {
  const r = ready(), m = images().filter(i => i.running && i.major);
  open(`<h2>Update all containers</h2>${r.length ? `<p>These are downloaded and restarted one at a time:</p><ul class="list">${r.map(li).join("")}</ul>` : ""}
   ${m.length ? `<label class="c"><input type="checkbox" name="major"><span>Also install major versions<small>${m.map(i => `${esc(i.service)} ${esc(i.major.tag)}`).join(", ")}. Read their release notes first.</small></span></label>` : ""}${foot("Update containers")}`,
   f => start("upgrade", {major: !!f.get("major")}));
}
const inTheWay = p => (p.blockers.length ? `<div class="banner">Running now: ${p.blockers.map(esc).join("; ")}.</div>` : "") +
  (p.sessions.length ? `<p class="muted">Open SSH sessions will be cut off: ${p.sessions.map(esc).join(", ")}.</p>` : "");
async function restartDialog() {
  const p = await api("restart/check"), n = p.blockers.length;
  open(`<h2>Restart ${esc(S.host.hostname)}</h2>${inTheWay(p)}<p>Everything it hosts is offline during the restart. Make sure you can reach it another way if it does not come back.</p>${foot(n ? "Restart anyway" : "Restart now")}`,
    () => start("restart", {force: n > 0}));
}
async function fullDialog() {
  const p = await api("full/preview");
  open(`<h2>Full upgrade and restart</h2><p>${esc(S.host.hostname)} will upgrade all packages, remove unused ones, then restart. Everything it hosts is offline during the restart. Containers are not updated: use the Containers page for that.</p>
   ${inTheWay(p)}${p.blockers.length ? `<p class="muted">If that is still running at the end, the restart is held until you decide.</p>` : ""}
   ${warnBox(p.warnings)}${newsBox(p.news)}
   ${p.removals.length ? `<div class="banner bad">The upgrade removes: ${p.removals.map(esc).join(", ")}</div>` : ""}
   ${p.unused.length ? `<p class="muted">Cleanup removes ${plural(p.unused.length, "unused package")}: <span class="mono">${p.unused.map(esc).join(", ")}</span></p>` : ""}
   <p class="muted">If Docker itself is upgraded, running containers may restart. More packages may appear once the package lists are refreshed, but it stops if any new removal turns up.</p>
   <label class="c"><input type="checkbox" name="reboot" checked><span>Restart the server at the end<small>Make sure you can reach it another way if it does not come back.</small></span></label>
   ${foot("Start full upgrade")}`,
   f => start("full", {reboot: !!f.get("reboot"), removals: p.removals, unused: p.unused}));
}
async function addDialog() {
  open(`<h2>Add folder or file</h2><label class="f"><span>Path on this server</span><input name="path" class="mono" required placeholder="/home/you/apps" autofocus><small>A folder is scanned for compose files. New projects are only checked at first, not updated.</small></label>
   <label class="f"><span>Folder levels to scan</span><input name="depth" type="number" min="0" max="5" value="2"></label><div id="found"></div>${foot("Add")}`,
   f => start("sources", {path: f.get("path"), depth: Number(f.get("depth"))}));
  try {
    const d = await api("discover"), el = $("#found");
    if (el && d.length) el.innerHTML = `<p class="muted">Running now but not monitored:</p>${d.map(p => `<div class="row"><button type="button" data-act="pick" data-path="${esc(p.path)}">${esc(p.name)}</button><span class="mono muted">${esc(p.path)}</span></div>`).join("")}`;
  } catch { /* the path field still works */ }
}
async function showLog(id) {
  lastJob = id; let after = 0;
  open(`<h2 id="lt"></h2><p id="ls" class="muted"></p><div class="log" id="lg" tabindex="0"></div><div class="foot"><button class="primary">Close</button></div>`, null, true);
  while (dlg.open && lastJob === id && $("#lg")) {
    try {
      const j = await api(`jobs/${id}?after=${after}`), g = $("#lg");
      if (!g || lastJob !== id) return;
      const end = g.scrollTop + g.clientHeight >= g.scrollHeight - 30;
      $("#lt").textContent = j.title; $("#ls").textContent = j.summary || JOB[j.status];
      for (const l of j.log) { g.append(l.line + "\n"); after = l.id; }
      if (end) g.scrollTop = g.scrollHeight;
      if (["done", "failed", "held"].includes(j.status) && j.log.length < 2000) { load(true); return; }
    } catch (e) { if ($("#ls")) $("#ls").textContent = e.message; }
    await new Promise(r => setTimeout(r, 1200));
  }
}
const ACT = {
  close: () => dlg.close(), add: addDialog, all: allDialog, full: fullDialog, pick: (_, b) => { dlg.querySelector("[name=path]").value = b.dataset.path; },
  check: () => start("check"), critical: () => start("critical"), easy: () => start("system/easy"), log: showLog,
  filter: (_, b) => go({only: b.dataset.only, page: 1}),
  page: (_, b) => go({page: Number(b.dataset.page)}),
  restart: restartDialog, dismiss: async () => { await api("restart/dismiss", "POST", {}); load(true); },
  cleanup: () => open(`<h2>Delete old images</h2><p>Deletes images Upkeep replaced, plus any other image that has no tag and is not used by a container. Volumes are not touched.</p>${foot("Delete old images")}`, () => start("cleanup")),
  up: id => start("upgrade", {ids: [id]}),
  major: id => { const i = images().find(x => x.id === id); open(`<h2>Update ${esc(i.service)} to ${esc(i.major.tag)}</h2><p>This is a major version. It may need manual steps or a backup, so read the release notes first.</p>${foot("Update to " + esc(i.major.tag))}`, () => start("upgrade", {ids: [id], major: true})); },
  rules: id => rulesDialog("images", id), prules: id => rulesDialog("projects", id), srules: id => rulesDialog("sources", id),
  ignore: async id => { await api(`projects/${id}/ignore`, "POST", {}); toast("Ignored. You can bring it back in Settings"); load(true); },
  monitor: id => start(`projects/${id}/monitor`),
  delsrc: id => { const s = S.sources.find(x => x.id === id); open(`<h2>Remove ${esc(s.path)}</h2><p>Upkeep stops monitoring it and forgets its rules. Your files and containers are not touched.</p>${foot("Remove")}`, async () => { await api(`sources/${id}`, "DELETE"); dlg.close(); load(true); }); },
  pause: async () => { const p = !S.settings.paused; await api("settings", "PUT", {paused: p}); toast(p ? "Paused" : "Resumed"); await load(true); },
  ntfy: async () => { await api("ntfy/test", "POST", {}); toast("Test message sent"); },
  ntfyforget: async () => { await api("settings", "PUT", {ntfy_token: ""}); toast("Token removed"); await load(true); },
  tg: async () => { await api("telegram/test", "POST", {}); toast("Test message sent"); },
};
document.addEventListener("click", async e => {
  const t = e.target.closest("[data-tab]"), b = e.target.closest("[data-act]");
  if (t) { tab = t.dataset.tab; go({page: 1}); }
  if (b && !b.disabled) try { await ACT[b.dataset.act](Number(b.dataset.id), b); } catch (x) { toast(x.message); }
});
document.addEventListener("change", e => { if (e.target.name === "per") go({limit: Number(e.target.value), page: 1}); });
addEventListener("popstate", () => { readAddress(); render(true); load(); });
readAddress();
document.addEventListener("submit", async e => {
  if (e.target.id !== "settings") return;
  e.preventDefault();
  const b = {};
  for (const el of e.target.elements) if (el.name && !(["telegram_token", "ntfy_token"].includes(el.name) && !el.value)) b[el.name] = el.type === "checkbox" ? el.checked : el.type === "number" ? Number(el.value) : el.value.trim();
  try { await api("settings", "PUT", b); toast("Settings saved"); load(true); } catch (x) { toast(x.message); }
});
loop();
