// norn-trace window frontend. Vanilla JS, no build step.
"use strict";

const T = window.__TAURI__;
const invoke = (cmd, args) => T.core.invoke(cmd, args);
const $ = (id) => document.getElementById(id);

const ROW_H = 20;
const PAGE = 400;
// Browsers cap element heights (~16-33 M px); beyond this the scrollbar is scaled.
const MAX_PX = 8000000;

let report = null;
let current = "empty";
let lastPaths = null;
let log = { total: 0, pages: new Map(), query: null, sel: null, pending: new Set(), gen: 0 };
const codeCache = new Map();

// ---------- helpers
function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}
const CODE_RE = /\b(0x[0-9A-Fa-f]{8})\b/g;
function withCodes(text) {
  return esc(text).replace(CODE_RE, '<span class="code" data-code="$1">$1</span>');
}
function status(msg, isError) {
  const s = $("status");
  if (!msg) { s.hidden = true; return; }
  s.hidden = false;
  s.textContent = msg;
  s.classList.toggle("error", !!isError);
}
function failedOutcome(o) {
  return /^(Failed|Download failed|Not detected after|Still detected after|Not remediated|Exit )/.test(o || "");
}
function sevLabel(s) {
  return { blocker: "Blocker", warning: "Warning", context: "Context", noise: "Noise" }[s] || s;
}

function statusBadge(st) {
  if (!st) return "";
  const cls = /^decoded/.test(st) ? "ok" : /partial/.test(st) ? "part" : "gap";
  return `<span class="st ${cls}">${esc(st)}</span>`;
}

// ---------- views
function show(view) {
  if (!report && view !== "empty") view = "empty";
  current = view;
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== view;
  for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("active", b.dataset.view === view);
  if (view === "logs") { renderLogs(); $("log-scroll").focus(); }
  if (view === "explorer") renderReader();
  if (view === "evlog") evEnter();
}
for (const b of document.querySelectorAll("#nav button")) b.addEventListener("click", () => show(b.dataset.view));

// ---------- progress bar (events from the analysis while a package loads)
function progressShow(pct, text) {
  $("progress").hidden = false;
  $("progress-bar").style.width = Math.max(0, Math.min(100, pct)) + "%";
  $("progress-text").textContent = text;
}
function progressHide() { $("progress").hidden = true; }
T.event.listen("load-progress", (e) => {
  const p = e.payload;
  if ($("progress").hidden) return;
  const count = p.total ? ` ${p.done}/${p.total}` : p.done ? ` (${p.done} files)` : "";
  progressShow(p.percent, `${p.label}${count} · ${p.percent}%`);
});

// ---------- open
async function openPaths(paths) {
  if (!paths || !paths.length) return;
  status("");
  progressShow(0, "Opening " + paths.join(", ") + " …");
  document.body.style.cursor = "progress";
  try {
    report = await invoke("open_paths", { args: { paths, full: $("full").checked } });
    lastPaths = paths;
    coordReveal = false;
    await loadRealCoords();
    await loadMaskMap();
    resetLog();
    evReset();
    await loadSources();
    await loadTree();
    renderAll();
    status(`${report.summary.events} entries from ${report.summary.files} files in ${(report.summary.duration_ms / 1000).toFixed(1)} s`);
    $("export-btn").disabled = false;
    show("findings");
  } catch (e) {
    status("Error: " + e, true);
  } finally {
    progressHide();
    document.body.style.cursor = "";
  }
}
// One file dialog at a time (Open, Folder, Export, names file). The window goes
// on while it is open, so a second click has to be answered here. Null: canceled
// or another dialog is open.
const DIALOG_OPEN = "A file dialog is already open. Finish or cancel it first.";
let dialogOpen = false;
async function fileDialog(cmd, args) {
  if (dialogOpen) { status(DIALOG_OPEN); return null; }
  dialogOpen = true;
  try {
    return await invoke(cmd, args);
  } finally {
    dialogOpen = false;
    if ($("status").textContent === DIALOG_OPEN) status("");
  }
}
async function pick(folder) {
  try {
    const p = await fileDialog("pick_input", { folder });
    if (p) openPaths([p]);
  } catch (e) { status("Open: " + e, true); }
}
$("open-file").onclick = () => pick(false);
$("open-file2").onclick = () => pick(false);
$("open-folder").onclick = () => pick(true);
$("open-folder2").onclick = () => pick(true);

T.event.listen("tauri://drag-enter", () => document.body.classList.add("dragging"));
T.event.listen("tauri://drag-leave", () => document.body.classList.remove("dragging"));
T.event.listen("tauri://drag-drop", (e) => {
  document.body.classList.remove("dragging");
  openPaths(e.payload.paths || []);
});

// ---------- masking / full mode
$("mask").addEventListener("change", async (e) => {
  if (!report) return;
  report = await invoke("set_mask", { masked: e.target.checked });
  coordReveal = false;
  refreshChips();
  log.pages.clear();
  ev.pages.clear(); ev.gen++;
  if (current === "evlog") renderEv();
  renderAll();
  // the names of the sources are masked too; the chosen one stays
  const source = $("log-source").value;
  await loadSources();
  $("log-source").value = source;
  if (current === "logs") renderLogs();
  const keep = ex.id;
  await loadTree();
  if (keep != null) await openFile(keep, ex.selLine);
});
$("full").addEventListener("change", () => { if (lastPaths) openPaths(lastPaths); });

// ---------- export
// Menus of the header: at most one is open. A menu that closes gives the focus
// back to its button, so the keyboard does not start over at the top.
const MENUS = { "export-menu": "export-btn", "more-menu": "more-btn" };
function setMenu(open) {
  for (const [menu, btn] of Object.entries(MENUS)) {
    if (menu !== open && $(menu).contains(document.activeElement)) $(btn).focus();
    $(menu).hidden = menu !== open;
    $(btn).setAttribute("aria-expanded", String(menu === open));
  }
}
for (const [menu, btn] of Object.entries(MENUS)) $(btn).onclick = (e) => { e.stopPropagation(); setMenu($(menu).hidden ? menu : null); };
$("more-menu").addEventListener("click", (e) => e.stopPropagation());
document.addEventListener("click", () => setMenu(null));
document.addEventListener("keydown", (e) => { if (e.key === "Escape") setMenu(null); });
for (const b of document.querySelectorAll("#export-menu button")) {
  b.onclick = async () => {
    try {
      // masked as shown now: Mask may change while the dialog is open
      const p = await fileDialog("export", { format: b.dataset.fmt, masked: report.masked });
      if (p) status("Exported: " + p);
    } catch (e) { status("Export failed: " + e, true); }
  };
}

// ---------- update
$("update-btn").onclick = async () => {
  setMenu(null);
  status("Checking for updates …");
  try {
    const u = await invoke("check_update");
    if (!u.newer) { status(`Up to date (${u.current}; latest version ${u.latest}).`); return; }
    // the dialog plugin replaces confirm(): it returns a promise
    if (!(await confirm(`Version ${u.latest} is available (installed: ${u.current}). Update now?`))) { status(""); return; }
    status("Downloading update …");
    const msg = await invoke("apply_update");
    status(msg + " Please restart norn-trace.");
  } catch (e) { status("Update: " + e, true); }
};

// ---------- theme
function setTheme(dark) {
  document.documentElement.classList.toggle("dark", dark);
  localStorage.setItem("norn-theme", dark ? "dark" : "light");
}
$("theme-btn").onclick = () => setTheme(!document.documentElement.classList.contains("dark"));
setTheme((localStorage.getItem("norn-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark");

// ---------- foldable sections (state remembered in localStorage)
const OPEN_KEY = "norn-open";
let openState = (() => {
  try { return JSON.parse(localStorage.getItem(OPEN_KEY) || "{}") || {}; } catch (_) { return {}; }
})();
let openSaveTimer = null;
function saveOpen() {
  clearTimeout(openSaveTimer);
  openSaveTimer = setTimeout(() => {
    const keys = Object.keys(openState);
    // keep the map small: per-finding states are dropped first
    if (keys.length > 600) for (const k of keys.slice(0, keys.length - 600)) delete openState[k];
    localStorage.setItem(OPEN_KEY, JSON.stringify(openState));
  }, 200);
}
/// `<details>` with a remembered state; `def` is the default when nothing is stored.
function fold(key, def, summary, body, cls) {
  const open = key in openState ? openState[key] : def;
  return `<details class="${cls || ""}" data-k="${esc(key)}"${open ? " open" : ""}><summary>${summary}</summary>${body}</details>`;
}
function applyOpen(root) {
  for (const d of root.querySelectorAll("details[data-k]")) if (d.dataset.k in openState) d.open = !!openState[d.dataset.k];
}
document.addEventListener("toggle", (e) => {
  const d = e.target;
  if (!(d instanceof HTMLDetailsElement) || !d.dataset.k) return;
  if (openState[d.dataset.k] === d.open) return;
  openState[d.dataset.k] = d.open;
  saveOpen();
}, true);
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-fold]");
  if (!b) return;
  const view = b.closest(".view");
  const open = b.dataset.fold === "1";
  for (const d of view.querySelectorAll("details")) d.open = open;
});
applyOpen(document);

// ---------- coordinates bar (key facts, each one copyable)
const COORD_MORE = new Set(["fqdn", "model", "join", "tenant_id"]);
let coordMore = localStorage.getItem("norn-coords-more") === "1";
// Unmasked values (from the backend, never part of the masked report): the
// copy buttons use them, so Mask protects the screen and the exports but not
// copying during the analysis. "reveal" shows the real values in all views of
// this window (not stored); reports and exports stay masked.
let realCoords = null;
let coordReveal = false;
async function loadRealCoords() {
  try { realCoords = await invoke("coords_real"); } catch (_) { realCoords = null; }
}

// ---------- placeholder chips: "<kind-N>" in shown text as a small chip, the
// real value while "reveal" is on. Works on the DOM (text nodes only), so every
// view gets it; attributes, inputs and options keep the raw placeholder. The
// hidden brackets keep "<kind-N>" in copied text.
const PH_RE = /<([a-z]{2,12})-(\d{1,6}|x[0-9a-f]{4})>/g;
const PH_SKIP = new Set(["SCRIPT", "STYLE", "TEXTAREA", "OPTION", "SELECT", "INPUT", "TITLE"]);
let maskMap = null;
async function loadMaskMap() {
  try { maskMap = new Map(await invoke("mask_map")); } catch (_) { maskMap = null; }
}
function revealOn() {
  return !!(report && report.masked && coordReveal && maskMap);
}
function chipSet(span) {
  const ph = span.dataset.ph;
  const kind = span.dataset.kind;
  const real = revealOn() ? maskMap.get(ph) : undefined;
  if (real != null) {
    span.classList.add("revealed");
    span.textContent = real;
    span.title = `real value of ${ph} (revealed in this window only; reports and exports stay masked)`;
  } else {
    span.classList.remove("revealed");
    span.innerHTML = `<i>&lt;</i>${esc(ph.slice(1, -1))}<i>&gt;</i>`;
    span.title = `masked value (${kind})`;
  }
}
function chipText(node) {
  const t = node.nodeValue;
  if (!t || t.indexOf("<") < 0) return;
  const p = node.parentNode;
  if (!p || p.nodeType !== 1 || PH_SKIP.has(p.nodeName) || p.closest(".ph, [contenteditable]")) return;
  PH_RE.lastIndex = 0;
  if (!PH_RE.test(t)) return;
  PH_RE.lastIndex = 0;
  const frag = document.createDocumentFragment();
  let last = 0;
  for (const m of t.matchAll(PH_RE)) {
    if (m.index > last) frag.appendChild(document.createTextNode(t.slice(last, m.index)));
    const span = document.createElement("span");
    span.className = "ph";
    span.dataset.ph = m[0];
    span.dataset.kind = m[1];
    chipSet(span);
    frag.appendChild(span);
    last = m.index + m[0].length;
  }
  if (last < t.length) frag.appendChild(document.createTextNode(t.slice(last)));
  p.replaceChild(frag, node);
}
function chipify(root) {
  if (root.nodeType === 3) { chipText(root); return; }
  if (root.nodeType !== 1 || PH_SKIP.has(root.nodeName)) return;
  const w = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  for (let n = w.nextNode(); n; n = w.nextNode()) if (n.nodeValue.indexOf("<") >= 0) nodes.push(n);
  nodes.forEach(chipText);
}
function refreshChips() {
  for (const s of document.querySelectorAll("span.ph")) chipSet(s);
}
new MutationObserver((muts) => {
  for (const m of muts) for (const n of m.addedNodes) chipify(n);
}).observe(document.body, { childList: true, subtree: true });
async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (_) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (_) { ok = false; }
    ta.remove();
    return ok;
  }
}
function coordItems(real) {
  const list = (real ? realCoords : report && report.coords) || [];
  const by = Object.fromEntries(list.map((c) => [c.key, c]));
  const out = [];
  for (const c of list) {
    if (c.key === "last") continue;
    if (c.key === "first") {
      const l = by.last;
      out.push({ key: "period", label: "Period (UTC)", value: l ? `${c.value} – ${l.value}` : c.value, source: "first and last event of the package" });
      continue;
    }
    out.push(c);
  }
  return out;
}
// Masked report and real values have the same keys; map by key.
function coordReal(key) {
  const c = realCoords ? coordItems(true).find((x) => x.key === key) : null;
  return c ? c.value : null;
}
function renderCoords() {
  const bar = $("coords");
  const items = report ? coordItems() : [];
  const masked = report && report.masked;
  const showReal = masked && coordReveal && realCoords;
  if (!items.length) { bar.hidden = true; bar.innerHTML = ""; return; }
  const more = items.filter((c) => COORD_MORE.has(c.key)).length;
  const html = items.map((c, i) => {
    const hide = COORD_MORE.has(c.key) && !coordMore;
    return `<span class="co${COORD_MORE.has(c.key) ? " more" : ""}"${hide ? " hidden" : ""} title="${esc(c.label)} · source: ${esc(c.source)}"><span class="k">${esc(c.label)}</span><span class="v${c.key === "period" ? " wide" : ""}" data-copy="${i}">${esc(showReal ? (coordReal(c.key) ?? c.value) : c.value)}</span><button class="cp" data-copy="${i}" title="Copy ${esc(c.label)}${masked ? " (real value)" : ""}">⧉</button></span>`;
  }).join("");
  bar.innerHTML = html +
    `<span class="co-tools">${masked ? (showReal
      ? '<span class="masked revealed" title="Real values shown in all views of this window (not stored). Reports and exports stay masked.">revealed</span>'
      : '<span class="masked" title="Mask is on: shown values are placeholders. Copy buttons in this bar copy the real values; reports and exports stay masked.">redacted</span>') : ""}` +
    (masked && realCoords ? `<button id="co-reveal" class="${showReal ? "on" : ""}" title="${showReal ? "Show the placeholders again" : "Show the real values in all views of this window (not stored; reports and exports stay masked)"}">${showReal ? "redact" : "reveal"}</button>` : "") +
    (more ? `<button id="co-more" title="Show or hide more coordinates">${coordMore ? "less" : `more (${more})`}</button>` : "") +
    `<button id="co-all" data-copy="all" title="Copy all coordinates as a text block${masked ? " (real values)" : ""}">⧉ copy all</button></span>`;
  bar.hidden = false;
}
$("coords").addEventListener("click", async (e) => {
  if (e.target.closest("#co-more")) {
    coordMore = !coordMore;
    localStorage.setItem("norn-coords-more", coordMore ? "1" : "0");
    renderCoords();
    return;
  }
  if (e.target.closest("#co-reveal")) {
    coordReveal = !coordReveal;
    renderCoords();
    refreshChips();
    return;
  }
  const el = e.target.closest("[data-copy]");
  if (!el) return;
  const items = coordItems();
  // with Mask on, copy the real value (fall back to the shown one)
  const real = report.masked && realCoords;
  const val = (c) => (real ? coordReal(c.key) ?? c.value : c.value);
  const text = el.dataset.copy === "all"
    ? items.map((c) => `${c.label}: ${val(c)}`).join("\n")
    : (items[Number(el.dataset.copy)] ? val(items[Number(el.dataset.copy)]) : "");
  if (!text) return;
  const ok = await copyText(text);
  const btn = el.tagName === "BUTTON" ? el : el.parentElement.querySelector(".cp");
  if (!btn) return;
  const old = btn.textContent;
  btn.textContent = ok ? (real ? "✓ copied (real value)" : "✓ copied") : "copy failed";
  btn.classList.add(ok ? "ok" : "bad");
  setTimeout(() => { btn.textContent = old; btn.classList.remove("ok", "bad"); }, 1200);
});

// ---------- rendering of report views
function renderAll() {
  renderCoords();
  renderSummary();
  renderFindings();
  renderFlows();
  renderRemediations();
  renderPmpc();
  renderChains();
  renderTimeline();
  renderSources();
}

// how many of the failed flows are historical
const oldFlows = (n) => n ? ` (${n} historical)` : "";
function renderSummary() {
  const s = report.summary;
  const chip = (n, cls, label, view) => n ? `<span class="chip ${cls}"${view ? ` data-goto="${view}"` : ""}>${n} ${label}</span>` : "";
  const groups = (s.overview || []).map((c) => { const g = groupOf(c.group); return `<span class="chip ${g.badge}" data-group="${esc(c.group)}" title="${esc(g.note)}">${c.count} ${esc(c.group)}</span>`; }).join("");
  $("summary").innerHTML = `<div class="verdict">${esc(s.verdict)}</div>
    ${groups ? `<div class="chips overview">${groups}</div>` : ""}
    <div class="chips">
      ${chip(s.active_blockers, "b", s.active_blockers === 1 ? "active error" : "active errors")}
      ${chip(s.flows_failed, s.flows_failed > s.flows_failed_historical ? "b" : "", "failed flows" + oldFlows(s.flows_failed_historical), "flows")}
      ${chip(s.active_warnings, "w", s.active_warnings === 1 ? "active warning" : "active warnings")}
      ${chip(s.blockers + s.warnings - s.active_blockers - s.active_warnings, "", "older or undated")}
      ${chip(report.gaps.length, "w", report.gaps.length === 1 ? "gap" : "gaps", "sources")}
      ${chip(s.context, "i", "info")}
      <span class="chip muted">${s.events} entries · ${s.files} files</span>
    </div>${s.belonging ? `<div class="muted">Main findings only: ${s.belonging} more belong${s.belonging === 1 ? "s" : ""} to ${s.belonging === 1 ? "one of them" : "them"}</div>` : ""}${s.coverage ? `<div class="muted">Not covered completely: ${esc(s.coverage)}</div>` : ""}`;
}
$("summary").addEventListener("click", (e) => {
  const c = e.target.closest("[data-goto]");
  if (c) show(c.dataset.goto);
  const g = e.target.closest("[data-group]");
  if (g) revealGroup(report.findings.findIndex((f) => f.group === g.dataset.group && !f.belongs_to));
});

// ---------- origin of a message (file in the package, channel/provider, line)
// "IntuneManagementExtension.log:12" / "Event log: Application #4711"
function srcLoc(src) {
  const n = src.lines && src.lines.length ? src.lines[0] : null;
  if (n == null) return src.label;
  return src.unit === "line" ? `${src.label}:${n}` : `${src.label} #${n}`;
}
// one-line text with all numbers: "AgentExecutor.log:12, 40 (3×)"
function srcText(src) {
  let t = src.label;
  if (src.lines && src.lines.length) {
    const more = src.count > src.lines.length ? ", …" : "";
    t += src.unit === "line" ? `:${src.lines.join(", ")}${more}` : ` (${src.unit} ${src.lines.join(", ")}${more})`;
  }
  return src.count > 1 ? `${t} (${src.count}×)` : t;
}
function srcTip(src) {
  const t = [src.path];
  if (src.channel) t.push(`Channel: ${src.channel}`);
  if (src.provider) t.push(`Provider: ${src.provider}`);
  if (src.lines && src.lines.length) t.push(`${src.unit}: ${src.lines.join(", ")}${src.count > src.lines.length ? ", …" : ""}`);
  if (src.count > 1) t.push(`${src.count} hits · ${src.first || "?"} – ${src.last || "?"}`);
  return t.join("\n");
}
function srcBadge(src, loc) {
  const text = loc ? srcLoc(src) : (src.count > 1 ? `${src.label} ×${src.count}` : src.label);
  return `<span class="src ${esc(src.kind)}" title="${esc(srcTip(src))}">${esc(text)}</span>`;
}
// Where a finding comes from, for its head: visible while the card is folded. Files of
// one kind are one badge; all files stand in the details.
function headSources(f) {
  const max = 2;
  const groups = f.source_groups || [];
  if ((f.sources || []).length === 1) return `<span class="srcs">${srcBadge(f.sources[0], false)}</span>`;
  if (!groups.length) return "";
  const badge = (g) => `<span class="src ${esc(g.kind)}" title="${esc(`${g.files} ${g.files === 1 ? "file" : "files"} · ${g.count} hits`)}">${esc(g.count > 1 ? `${g.label} ×${g.count}` : g.label)}</span>`;
  const rest = groups.slice(max);
  const more = rest.length ? `<span class="src more" title="${esc(rest.map((g) => g.label).join("\n"))}">+${rest.length}</span>` : "";
  return `<span class="srcs">${groups.slice(0, max).map(badge).join("")}${more}</span>`;
}
// text block of a finding for the clipboard (values as shown, i.e. masked with Mask on)
function findingFacts(f) {
  const l = [`${sevLabel(f.severity)}: ${f.title}${f.subject ? " – " + f.subject : ""}`,
    actionText(f),
    ...(f.assessment ? [f.assessment] : []),
    ...(f.components || []).map((c) => `- ${c.text}`),
    ...(f.statements ? f.statements.rows.map((x) => `${x.label}: ${x.text}`) : []),
    `State: ${f.standing} · evidence: ${f.confidence} (${f.confidence_reason})`,
    ...(f.gaps.length ? [`Gaps: ${f.gaps.join("; ")}`] : []),
    `Rule: ${f.rule_id} · ${f.count}× · ${f.first || "?"} – ${f.last || "?"}`];
  if (f.source_line) l.push(`Source: ${f.source_line}${f.sources.length === 1 ? " · " + f.sources[0].path : ""}`);
  for (const c of f.codes) l.push(`Code: ${c.hex} ${c.name} – ${c.text}`);
  return l.join("\n");
}

function evidenceHtml(list) {
  return list.map((e) => `<div class="ev" data-event="${e.event}"><span class="loc">${esc(e.time || "")}</span> ${e.source ? srcBadge(e.source, true) : `<span class="loc">${esc(e.file.split("/").pop())}:${e.line}</span>`}\n${withCodes(e.text)}</div>`).join("");
}
function refsHtml(refs) {
  return refs.map((r) => `<a class="ref" data-url="${esc(r)}">${esc(r)}</a>`).join("<br>");
}
function codesHtml(codes) {
  return codes.map((c) => `<div><b>${esc(c.hex)}</b> ${esc(c.name)} – ${esc(c.text)}</div>`).join("");
}

// Groups of the overview by what has to be done (action.rs, Group). What needs action
// or a look stands open, the rest is folded.
const GROUPS = [
  { id: "action required", key: "grp:action", title: "Action required", note: "open, somebody has to do something", open: true, badge: "b", sev: "blocker" },
  { id: "check first", key: "grp:check", title: "Check first", note: "not known whether anything has to be done", open: true, badge: "w", sev: "warning" },
  { id: "historical", key: "grp:historical", title: "Historical", note: "last seen well before the end of the package", open: false, badge: "" },
  { id: "resolved", key: "grp:resolved", title: "Resolved", note: "a later success is recorded", open: false, badge: "" },
  { id: "informational", key: "grp:info", title: "Informational", note: "background, nothing to do", open: false, badge: "i", sev: "context" },
  { id: "noise", key: "grp:noise", title: "Noise", note: "known harmless messages", open: false, badge: "" },
];
const groupOf = (id) => GROUPS.find((g) => g.id === id) || { title: id, note: "", badge: "" };
// what has to be done, in the words of the reports (render.rs, action_text)
const actionText = (f) => `Action needed: ${f.action} · effect on the device: ${f.effect} · ${f.action_reason}`;

// "(see RULE-ID)" in an assessment leads to that finding
function linkRules(html) {
  return html.replace(/\(see ([A-Z0-9-]+)\)/g, '(see <a class="ref" data-rule="$1">$1</a>)');
}
// hits per day, hatched where no log covers the day (as in days.rs)
function perDayHtml(f) {
  const days = f.per_day || [];
  if (!days.length) return "";
  const unit = f.per_day_unit === "lines" ? "line" : "hit";
  const H = 24, W = 6, max = Math.max(1, ...days.map((d) => d.count));
  const cols = days.map((d, i) => {
    const x = i * W;
    const h = d.count ? Math.max(3, Math.ceil(d.count * H / max)) : 1;
    const bar = d.covered ? `<rect class="${d.count ? "hit" : "none"}" x="${x}" y="${H - h}" width="${W - 1}" height="${h}"/>` : `<path class="nolog" d="M${x} ${H}l${W} -12M${x} 12l${W} -12"/>`;
    return `<g><title>${esc(d.date)}: ${d.covered ? `${d.count} ${unit}${d.count === 1 ? "" : "s"}` : "no log of this day"}</title>${bar}</g>`;
  }).join("");
  const top = days.reduce((a, d) => d.count > a.count ? d : a, days[0]);
  const text = `${days[0].date} to ${days[days.length - 1].date}${top.count ? `, most on ${top.date} (${top.count})` : ""}${f.earlier_hits ? `, ${f.earlier_hits} before that` : ""}${f.later_hits ? `, ${f.later_hits} after that` : ""}${f.untimed_hits ? `, ${f.untimed_hits} without a time` : ""}${days.some((d) => !d.covered) ? "; hatched: its logs do not cover the day" : ""}`;
  return `<dt>${unit === "line" ? "Lines per day" : "Hits per day"}</dt><dd class="perday"><svg class="days" width="${days.length * W}" height="${H}" viewBox="0 0 ${days.length * W} ${H}" role="img" aria-label="${unit === "line" ? "Lines per day" : "Hits per day"}">${cols}</svg><span class="muted">${esc(text)}</span></dd>`;
}
// the groups a finding stands on, a line for each (together.rs)
const groupsHtml = (f) => (f.components || []).length ? `<ul class="groups">${f.components.map((c) => `<li>${esc(c.text)}</li>`).join("")}</ul>` : "";
// findings of the same failed installation stand in the card of the main one, and
// those whose entries a joint one stands on
function partsHtml(f) {
  const parts = f.parts || [];
  if (!parts.length) return "";
  return `<div class="muted">${(f.components || []).length ? "Also a finding of its own" : "Also reported for this failed installation"}:</div>${parts.map((i) => findingCard(report.findings[i], i)).join("")}`;
}
// what to do in this package in the words of the reports (advice.rs)
const adviceHtml = (rows) => rows.map((x) => `<dt>${esc(x.label)}</dt><dd>${esc(x.text)}</dd>`).join("");
// observation, interpretation and hypotheses in the words of the reports (evidence/report.rs)
const causeRows = (f) => f.statements ? f.statements.rows : [{ label: f.cause_label, text: f.cause }];
function findingCard(f, i) {
  const id = `${f.rule_id}|${f.subject || ""}${f.belongs_to ? "|" + f.belongs_to.rule_id : ""}`;
  const head = `<span class="sev ${f.severity}">${sevLabel(f.severity)}</span><b>${esc(f.title)}</b>${f.subject ? ` <span class="subj">${esc(f.subject)}</span>` : ""} <span class="badge">${esc(f.standing)}</span> <span class="badge ${f.action === "yes" ? "b" : f.action === "no" ? "" : "w"}">action: ${esc(f.action)}</span> <span class="muted">${f.count}× · ${esc(f.last || f.first || "")}</span> ${headSources(f)}${f.assessment ? `<span class="say ${esc(f.standing)}">${linkRules(esc(f.assessment))}</span>` : ""}<button class="cp fcopy" data-fcopy="${i}" title="Copy the key facts of this finding (title, assessment, rule, period, sources, codes) as shown">⧉</button>`;
  const details = `<dl>
      ${f.severity_reason ? `<dt>Rating</dt><dd>${esc(f.severity_reason)}</dd>` : ""}
      <dt>Rule</dt><dd>${esc(f.rule_id)}</dd>
      <dt>First seen</dt><dd>${esc(f.first || "?")}</dd><dt>Last seen</dt><dd>${esc(f.last || "?")} (${f.count}×)</dd>${f.last_success ? `<dt>Last success</dt><dd>${esc(f.last_success)}</dd>` : ""}
      ${f.sources && f.sources.length ? `<dt>${f.sources.length === 1 ? "Source" : "Files"}</dt><dd>${f.sources.map((x) => `<div>${srcBadge(x, false)} <span class="muted">${esc(srcText(x))}</span><div class="path">${esc(x.path)}</div></div>`).join("")}</dd>` : ""}
      ${f.codes.length ? `<dt>Codes</dt><dd>${codesHtml(f.codes)}</dd>` : ""}
      ${f.refs.length ? `<dt>References</dt><dd>${refsHtml(f.refs)}</dd>` : ""}
    </dl>`;
  const body = `${groupsHtml(f)}<div class="todo">${esc(actionText(f))}</div><dl>${causeRows(f).map((x) => `<dt>${esc(x.label)}</dt><dd>${esc(x.text)}</dd>`).join("")}${adviceHtml(f.advice.rows)}<dt>Evidence</dt><dd>${esc(f.confidence)}: ${esc(f.confidence_reason)}</dd>${perDayHtml(f)}${f.gaps.length ? `<dt>Gaps</dt><dd>${esc(f.gaps.join("; "))}</dd>` : ""}${f.source_line ? `<dt>Source</dt><dd>${esc(f.source_line)}</dd>` : ""}</dl>
    ${f.evidence.length ? fold("fe:" + id, f.severity === "blocker", `Evidence <span class="badge">${f.evidence.length}</span> <span class="muted">click a line to open it in the Explorer</span>`, evidenceHtml(f.evidence), "sub") : ""}
    ${fold("fd:" + id, false, `Details <span class="muted">rule, period, sources${f.codes.length ? ", codes" : ""}${f.refs.length ? ", links" : ""}</span>`, details, "sub")}
    ${partsHtml(f)}`;
  return fold("f:" + id, f.severity === "blocker" && f.action === "yes" && !f.belongs_to, head, body, `card ${f.severity}" data-fi="${i}`);
}

// the group "Needs investigation" in the words of the reports (investigate.rs)
const INVESTIGATE = "Repeated errors no rule knows, with more than one sign that a look is worth it. They are no findings and in none of the numbers of the report. What they do to the device is not known, and being close in time does not make one thing the cause of another.";
const FULL_LIST = "All errors without a rule are in the Markdown and the JSON report (unmatched errors).";
const NOT_FOUND = "not found in the entries";
const investigateFacts = (x) => [["Seen", `${x.count}×, ${x.first || "unknown"} to ${x.last || "unknown"}`], ["Rate", x.rate], ["Error code", x.code ?? NOT_FOUND], ["Service or process", x.process ?? NOT_FOUND],
  ...(x.tied_by ? [["One entry because of", x.tied_by]] : []), ["Why it is here", x.why.join("; ")], ["Check next", x.next.join(" ")], ["Effect on the device", x.effect]];
function investigateHtml(g) {
  const more = g.omitted ? `<p class="muted">${g.omitted} more error${g.omitted === 1 ? "" : "s"} with enough signs ${g.omitted === 1 ? "is" : "are"} not shown here.</p>` : "";
  return `<p class="muted">${esc(INVESTIGATE)} ${esc(FULL_LIST)}</p>${g.entries.map((x, k) => fold(`i:${k}:${x.title}`, false, `<b>${esc(x.title)}</b> <span class="muted">${x.count}× · ${esc(x.last || "unknown")}</span><span class="say">${esc(x.why.join("; "))}</span>`,
    `<dl>${investigateFacts(x).map(([k, v]) => `<dt>${k}</dt><dd>${esc(v)}</dd>`).join("")}<dt>Last entry</dt><dd class="mono">${esc(x.example)}</dd></dl>`, "card")).join("")}${more}`;
}
// both sides with their place, as in the reports (contradict.rs)
const contradictionHtml = (c) => `<div class="line"><b>${esc(c.what)}${c.subject ? " – " + esc(c.subject) : ""}</b>${c.count > 1 ? ` <span class="muted">${c.count}×, the last one</span>` : ""}${c.sides.map((s) => `<div>${esc(s.says)}: ${esc(s.place)}</div>`).join("")}<div class="muted">${esc(c.text)}</div></div>`;
// the same lines as in the reports (questions.rs)
const ANSWERS_LISTED = 20;
const answerHtml = (a) => `<div class="line">${a.disputed ? `<b>${esc(a.text)}</b>` : esc(a.text)}${a.notes.map((n) => `<div class="muted">${esc(n)}</div>`).join("")}</div>`;
const questionHtml = (q) => {
  // one that stands for a contradiction is always listed (QuestionOut::listed)
  const max = Math.max(ANSWERS_LISTED, q.answers.filter((a) => (a.contradictions || []).length).length);
  const more = q.answers.length - max;
  const order = q.order.map((s, i) => `<div>${i + 1}. <b>${esc(s.name)}</b>${s.in_package ? "" : " (not in this package)"}: ${esc(s.why)}${s.assumed ? ` <span class="muted">Assumption: ${esc(s.assumed)}</span>` : ""}</div>`).join("");
  return fold("q:" + q.id, q.answers.some((a) => a.disputed), `<b>${esc(q.question)}</b> <span class="muted">${esc(q.summary)}</span>`,
    `${fold("qo:" + q.id, false, "Order of the sources", order, "sub")}${q.answers.slice(0, max).map(answerHtml).join("")}${more > 0 ? `<p class="muted">${more} more in the JSON report.</p>` : ""}`, "card");
};
function renderFindings() {
  const out = [];
  const group = (g, n, body) => n ? fold(g.key, g.open, `<span class="gt">${g.title}</span><span class="badge ${g.badge}">${n}</span><span class="muted">${g.note}</span>`, `<div class="grp-body">${body}</div>`, `grp ${g.sev || ""}`) : "";
  const findings = (...ids) => {
    for (const id of ids) {
      const list = report.findings.map((f, i) => [f, i]).filter(([f]) => f.group === id && !f.belongs_to);
      out.push(group(groupOf(id), list.length, list.map(([f, i]) => findingCard(f, i)).join("")));
    }
  };
  findings("action required");
  const failed = report.flows.map((f, i) => [f, i]).filter(([f]) => failedOutcome(f.outcome));
  out.push(group({ sev: "blocker", key: "grp:flows", title: "Failed flows", note: "apps and scripts that did not finish" + oldFlows(report.summary.flows_failed_historical), open: true, badge: "b" }, failed.length,
    failed.map(([f, i]) => `<div class="line${flowOld(f)}" data-flow="${i}"><span class="outcome">${esc(f.outcome)}</span> <b>${esc(flowTitle(f))}</b> ${flowStanding(f)} <span class="muted">${onDevice(f)} · ${esc(f.kind)}${flowContext(f)}${f.last_exit_code != null ? " · Exit " + f.last_exit_code : ""}</span></div>`).join("")));
  findings("check first");
  const asked = report.questions || [];
  out.push(group({ key: "grp:questions", title: "Which source the report follows", note: "several sources can answer the same question; no finding changes because of it", open: asked.some((q) => q.answers.some((a) => a.disputed)), badge: "" }, asked.length, asked.map(questionHtml).join("")));
  // one that a question answers is shown there
  const both = (report.contradictions || []).filter((c) => !c.answered_by);
  out.push(group({ key: "grp:contradict", title: "Contradicting evidence", note: "the package says two different things about the same thing; neither side is preferred", open: true, badge: "w" }, both.length, both.map(contradictionHtml).join("")));
  const look = report.needs_investigation || { entries: [] };
  out.push(group({ key: "grp:norule", title: "Needs investigation", note: "errors without a rule, no findings, effect not known", open: true, badge: "" }, look.entries.length, look.entries.length ? investigateHtml(look) : ""));
  out.push(group({ sev: "blocker", key: "grp:clusters", title: "Repeated errors", note: "error lines without a rule, grouped", open: false, badge: "" }, report.clusters.length,
    report.clusters.map((c, k) => fold(`c:${k}`, false, `<b>${c.count}×</b> ${c.example && c.example.source ? srcBadge(c.example.source, false) : `<span class="muted">${esc(c.source)}</span>`} ${withCodes(c.pattern)}`,
      `<div class="muted">${esc(c.first || "?")} – ${esc(c.last || "?")}</div>${c.codes.length ? codesHtml(c.codes) : ""}${evidenceHtml([c.example])}`, "card")).join("")));
  out.push(group({ sev: "warning", key: "grp:gaps", title: "Gaps", note: "missing or undecoded sources: details in Sources & gaps", open: false, badge: "" }, report.gaps.length,
    report.gaps.map((g, i, l) => `${gapHead(g, l[i - 1])}<div class="line"><b>${esc(g.what)}</b> <span class="muted">${esc(g.why)}</span></div>`).join("")));
  findings("historical", "resolved", "informational", "noise");
  $("finding-list").innerHTML = out.join("") || `<p class="muted">${report.summary.analysed ? "No findings." : "No findings, because nothing could be analysed."}</p>`;
}
$("finding-list").addEventListener("click", async (e) => {
  const cp = e.target.closest("[data-fcopy]");
  if (cp) {
    // the button sits in the card summary: do not fold the card
    e.preventDefault();
    e.stopPropagation();
    const f = report.findings[Number(cp.dataset.fcopy)];
    const ok = f ? await copyText(findingFacts(f)) : false;
    cp.textContent = ok ? "✓" : "✗";
    setTimeout(() => { cp.textContent = "⧉"; }, 1200);
    return;
  }
  const rule = e.target.closest("[data-rule]");
  if (rule) {
    e.preventDefault();
    const i = report.findings.findIndex((f) => f.rule_id === rule.dataset.rule);
    if (i >= 0) revealFinding(i);
    return;
  }
  const fl = e.target.closest("[data-flow]");
  if (fl) openFlow(Number(fl.dataset.flow));
});

/// Open a finding card (and its group) in the overview and scroll to it.
function revealFinding(i) {
  show("findings");
  const card = document.querySelector(`#finding-list [data-fi="${i}"]`);
  if (!card) return;
  for (let d = card; d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
  card.scrollIntoView({ block: "start" });
}

/// Open the group of a finding in the overview and scroll to its head.
function revealGroup(i) {
  show("findings");
  const card = document.querySelector(`#finding-list [data-fi="${i}"]`);
  const grp = card && card.parentElement.closest("details");
  if (!grp) return;
  grp.open = true;
  grp.scrollIntoView({ block: "start" });
}

// the account something ran with, in the words of the reports (model.rs, ExecContext::label)
function contextText(x) {
  const rights = x.elevated === "yes" && x.account !== "system" ? ", elevated" : x.elevated === "no" ? ", not elevated" : "";
  return (x.account === "unknown" && rights ? "unknown account" : x.account) + rights;
}
// a hint stands next to the id, never as the name
const flowTitle = (f) => f.name || (f.hint ? `${f.hint.text} (from the ${f.hint.source}) · ${f.id}` : f.id);
// with several devices in the package an app is there once for each (render.rs, on_device)
const onDeviceText = (x) => x.device ? ` · on ${x.device}` : "";
const onDevice = (x) => esc(onDeviceText(x));
// behind the subject of a timeline row, alone if there is none
const rowSubject = (r) => r.subject ? esc(r.subject) + onDevice(r) : onDevice(r).replace(" · ", "");
// standing and time of the last failure, as at the findings; nothing if it did not fail
const flowStanding = (f) => f.standing ? `<span class="badge">${esc(f.standing)}</span> <span class="muted">last failed ${esc(f.last_failed || "(no time)")}</span>` : "";
const flowOld = (f) => f.standing === "historical" ? " old" : "";
// nothing if nothing ran
const flowContext = (f) => f.execution ? ` · context ${esc(contextText(f.execution))}` : "";
const stagesHtml = (list) => (list || []).length ? `<div class="stages">${list.map((s) => `<div class="line"><b>${esc(s.name)}</b> ${esc(s.state)} <span class="muted">${esc(s.time || "")}</span></div>`).join("")}</div>` : "";
// one attempt in words, as in the reports (render.rs, attempt_text)
function attemptText(f, i) {
  const a = f.attempts[i];
  const hex = (e) => "0x" + e.toString(16).toUpperCase().padStart(8, "0");
  return [`Attempt ${i + 1} of ${f.attempts.length}: ${a.state}${a.missing ? ", not in the logs: " + a.missing : ""}`,
    a.revision && `revision ${a.revision}`, a.session && `for ${a.session}`, a.execution && `context ${contextText(a.execution)}`,
    a.stored && `registry: state ${a.stored.state ?? "?"}${a.stored.error == null ? "" : ", error " + hex(a.stored.error)}`].filter(Boolean).join(" · ");
}
// relations, earlier attempts folded, the last one open
function attemptsHtml(f, key) {
  const n = (f.attempts || []).length;
  const open = (f.still_failed || []).map((x) => `<div class="muted">${esc(`Not over for ${x.session}: ${x.outcome} (${x.last_failed || "no time"})`)}</div>`).join("");
  const rel = open + (f.relations || []).map((x) => `<div class="muted">${esc(`${x.kind}: ${x.name || x.app} (${x.rule})`)}</div>`).join("");
  const head = (i) => `<div class="line" data-event="${f.attempts[i].first}">${withCodes(attemptText(f, i))}</div>`;
  const older = n > 1 ? fold(key, false, `${n - 1} earlier attempt${n > 2 ? "s" : ""}`, f.attempts.slice(0, -1).map((a, i) => head(i) + stagesHtml(a.stages)).join("")) : "";
  return rel + older + (n ? head(n - 1) : "") + stagesHtml(f.history);
}
function flowHtml(f, i) {
  const key = f.id + (f.device || "");
  return fold("fl:" + key, false,
    `<span class="outcome">${esc(f.outcome)}</span><b>${esc(flowTitle(f))}</b>${flowStanding(f)}<span class="muted">${esc(f.kind)}${onDevice(f)}${flowContext(f)} · ${f.steps.length} steps${f.last_exit_code != null ? " · Exit " + f.last_exit_code : ""}</span>`,
    `<div class="steps">${attemptsHtml(f, "at:" + key)}<table class="grid"><tbody>
      ${f.steps.map((s) => `<tr class="click" data-event="${s.event}"><td>${esc(s.time || "")}</td><td>${esc(s.kind)}</td><td>${esc(s.status)}</td><td class="mono">${withCodes(s.detail)}</td></tr>`).join("")}
      </tbody></table></div>`,
    `flow ${failedOutcome(f.outcome) ? "failed" : ""}${flowOld(f)}" data-flow-i="${i}`);
}
function renderFlows() {
  const all = report.flows.map((f, i) => [f, i]);
  const failed = all.filter(([f]) => failedOutcome(f.outcome));
  const rest = all.filter(([f]) => !failedOutcome(f.outcome));
  const group = (key, title, badge, note, open, list) => list.length ? fold(key, open, `<span class="gt">${title}</span><span class="badge ${badge}">${list.length}</span><span class="muted">${note}</span>`, `<div class="grp-body">${list.map(([f, i]) => flowHtml(f, i)).join("")}</div>`, "grp") : "";
  $("flow-note").textContent = `${report.flows.length} flows (app installs, scripts, remediations)`;
  $("flow-list").innerHTML = (group("grp:flows-failed", "Failed", "b", "did not finish successfully" + oldFlows(report.summary.flows_failed_historical), true, failed) +
    group("grp:flows-other", "Succeeded / other", "", "installed, detected, running or unknown", false, rest)) || '<p class="muted">No flows detected.</p>';
}
// ---------- remediations (one row per policy GUID, failing first)
const REM_BAD = { "timeout": "b", "script error": "b", "remediation failed": "b", "not compliant": "w" };
const REM_RUNS = 10;
// x: a remediation or one of its runs
function remCells(x) {
  const res = (ok, exit) => [ok == null ? "" : (ok ? "compliant" : "not compliant"), exit == null ? "" : `exit ${exit}`].filter(Boolean).join(" · ") || "–";
  const ran = x.remediation_ran ? "ran" + (x.remediate_exit == null ? "" : ` · exit ${x.remediate_exit}`) : (x.remediation_note || "not run");
  return [res(x.pre_detect, x.detect_exit), ran, res(x.post_detect, x.post_exit)];
}
const remProblem = (x) => x.problem_present == null ? "not known" : (x.problem_present ? "yes" : "no");
function remHistory(x) {
  const n = x.run_list.length;
  return x.history.map((h) => `${h.state} in ${h.count} of ${n} runs${h.last ? ", last " + h.last : ""}`).join(" · ");
}
function remRuns(x) {
  const runs = x.run_list.slice(-REM_RUNS).reverse();
  if (!runs.length) return "";
  const rows = runs.map((r) => {
    const [d, m, p] = remCells(r);
    const log = r.event == null ? esc(r.start || r.source) : `<button class="rem-log" data-event="${r.event}" title="Open the start of this run in the Logs view">${esc(r.start || r.source)}</button>`;
    return `<tr><td>${log}${r.cut ? " (start not in the log)" : ""}</td><td>${r.duration_s == null ? "" : Math.round(r.duration_s) + " s"}</td><td title="${esc(r.user_id ? "session of user " + r.user_id : "")}">${esc(contextText(r.execution))}</td><td>${esc(d)}</td><td>${esc(m)}</td><td>${esc(p)}</td><td title="${esc(r.reason)}"><span class="badge ${REM_BAD[r.state] || ""}">${esc(r.state)}</span></td></tr>`;
  }).join("");
  return `<div><b>Runs</b> <span class="muted">last ${runs.length} of ${x.run_list.length}</span></div><table class="grid"><thead><tr><th>Start</th><th>Duration</th><th>Context</th><th>Detection</th><th>Remediation</th><th>Detection afterwards</th><th>Result</th></tr></thead><tbody>${rows}</tbody></table>`;
}
// how somebody with access to the tenant finds the name (remediations.rs, Lookup)
const LOOKUP_OUTPUT = "First line of its detection output, not its name";
function lookupHtml(x, i) {
  const l = x.lookup;
  if (!l) return "";
  return `<div><b>Find this policy</b> <span class="muted">in Graph Explorer, permission ${esc(l.permission)}; the answer is its name. Load it with ⋯ → Load names.</span> <button class="rem-find" data-rem-i="${i}" title="Copy the query and what the package knows about this policy, as shown">⧉ copy</button><pre class="mono">${esc(l.query)}</pre><div class="muted">${esc(l.facts)}</div>${l.output ? `<div class="muted">${LOOKUP_OUTPUT}: <span class="mono">${esc(l.output)}</span></div>` : ""}</div>`;
}
function lookupText(x) {
  const l = x.lookup;
  return [`Remediation ${x.id}`, l.query, `Permission: ${l.permission}`, l.facts, l.output && `${LOOKUP_OUTPUT}: ${l.output}`].filter(Boolean).join("\n");
}
document.addEventListener("click", async (e) => {
  const b = e.target.closest(".rem-find");
  if (!b) return;
  const ok = await copyText(lookupText(report.remediations[Number(b.dataset.remI)]));
  b.textContent = ok ? "✓ copied" : "copy failed";
  setTimeout(() => { b.textContent = "⧉ copy"; }, 1200);
});
function remHtml(x, i) {
  const label = x.name || `Remediation ${x.id.slice(0, 8)}${x.script_log ? " · " + x.script_log : ""}`;
  const [d, r, p] = remCells(x);
  const texts = [["Detection output", x.detect_output], ["Detection error", x.detect_error], ["Remediation output", x.remediate_output], ["Remediation error", x.remediate_error], ["Detection after remediation output", x.post_output], ["Detection after remediation error", x.post_error]]
    .filter(([, v]) => v).map(([k, v]) => `<div><b>${k}</b><pre class="mono">${esc(v)}</pre></div>`).join("");
  const scripts = (x.scripts || []).map((s) => `<div><b>Script ${esc(s.role)} v${esc(s.version || "")}</b> <span class="muted mono">${esc(s.path)} · ${s.size} bytes · SHA-256 ${esc(s.sha256)}</span><pre class="mono">${esc(s.head.join("\n"))}</pre></div>`).join("");
  const reg = (x.registry || []).map(([k, v]) => `<div class="muted mono">${esc(k)} = ${esc(v)}</div>`).join("");
  const errs = (x.errors || []).map((e) => `<div class="mono bad">${withCodes(e)}</div>`).join("");
  const body = `<div class="steps">
    <div>${esc(x.reason)}</div>
    <div class="muted">Policy <span class="mono">${esc(x.id)}</span>${x.name_source ? " · name from " + esc(x.name_source) : " · name not on the device"}${x.script_log ? " · transcript of its script: " + esc(x.script_log) : ""}${x.versions.length ? " · version " + esc(x.versions.join(", ")) : ""}${" · context " + esc(contextText(x.execution))} · ${x.runs} runs${x.first_run ? " · first " + esc(x.first_run) : ""}${x.schedule ? " · schedule " + esc(x.schedule) : ""}</div>
    <table class="grid"><tbody><tr><td>Last run with a result</td><td>${esc(x.result_run || "–")}${x.duration_s == null ? "" : ` · ${Math.round(x.duration_s)} s`}</td></tr><tr><td>Detection</td><td>${esc(d)}</td></tr><tr><td>Remediation</td><td>${esc(r)}</td></tr><tr><td>Detection afterwards</td><td>${esc(p)}</td></tr><tr><td>Problem still present</td><td>${remProblem(x)}</td></tr></tbody></table>
    <div class="muted">History: ${esc(remHistory(x))}</div>
    ${lookupHtml(x, i)}
    ${remRuns(x)}
    ${texts}${errs}${scripts}${reg}
    <div><button class="rem-tl" data-rem-i="${i}" title="Show the timeline lines of this remediation">Timeline (${x.events.length} lines)</button>${x.last_event != null ? ` <button class="rem-log" data-event="${x.last_event}" title="Open the start of the last run in the Logs view">Last run in Logs</button>` : ""}</div>
  </div>`;
  return fold("rem:" + x.id + (x.device || ""), REM_BAD[x.state] === "b", `<span class="badge ${REM_BAD[x.state] || ""}">${esc(x.state)}</span><b>${esc(label)}</b><span class="muted">${x.device ? `on ${esc(x.device)} · ` : ""}${esc(d)} → ${esc(r)} → ${esc(p)}${x.result_run ? " · " + esc(x.result_run) : ""} · problem present: ${remProblem(x)}</span>`, body, "flow");
}
function renderRemediations() {
  const list = report.remediations || [];
  const bad = list.filter((x) => REM_BAD[x.state] === "b").length;
  $("rem-note").textContent = list.length ? `${list.length} remediations, ${bad} failing or with errors in the last run with a result. The display name is not stored on the device; load a names file (⋯ → Load names) to see it.` : "";
  $("rem-list").innerHTML = list.map(remHtml).join("") || '<p class="muted">No Intune Remediations (HealthScripts) in this package.</p>';
}
document.addEventListener("click", (e) => {
  const b = e.target.closest(".rem-tl");
  if (!b) return;
  const x = report.remediations[Number(b.dataset.remI)];
  $("tl-search").value = x.id;
  $("tl-kind").value = "all";
  renderTimeline();
  show("timeline");
});
$("names-btn").onclick = async () => {
  setMenu(null);
  try {
    const r = await fileDialog("load_names");
    if (r == null) return;
    const n = r.names_loaded;
    if (r.summary) { report = r; renderAll(); }
    status(`${n} names loaded` + (r.summary ? "" : "; applied to the next package"));
  } catch (e) { status("Names file: " + e, true); }
};

// ---------- Patch My PC (checks per app/version, ScriptRunner runs, install logs)
const PMPC_CLS = { "install failed": "b", "not found after install": "b", "update needed": "w", "no longer found": "w", "installed": "o" };
function renderPmpc() {
  const p = report.pmpc || { apps: [], checks: [], runs: [], installs: [], other_logs: [] };
  const f = (b) => b == null ? "–" : (b ? "found" : "not found");
  const ok = (x) => x == null || x === 0 || x === 1641 || x === 3010;
  const row = (ev) => ev != null ? ` class="click" data-event="${ev}"` : "";
  const table = (head, rows) => `<table class="grid"><thead><tr>${head.map((h) => `<th>${h}</th>`).join("")}</tr></thead><tbody>${rows.join("")}</tbody></table>`;
  const fold = (k, title, body) => `<details class="grp" data-k="pmpc:${k}"><summary><span class="gt">${title}</span></summary><div class="grp-body">${body}</div></details>`;
  const n = p.apps.length + p.runs.length + p.installs.length;
  $("pmpc-note").textContent = n ? `${p.apps.length} apps checked, ${p.runs.length} installations. installed = the checked version is there; update needed = an older version is there; not applicable = neither is there.` : "";
  const name = (x) => `${x.app || x.product || ""} ${x.version || x.app_version || ""}`.trim() || x.file || "ScriptRunner";
  const remark = (x) => [x.failed && "failed", x.gone_after && `previous version no longer detected afterwards${x.back ? ` (until ${x.back})` : ""}`, x.failed && x.resolved && "found or installed again later", ...x.errors].filter(Boolean).join("; ");
  const apps = p.apps.length ? table(["App", "Checked version", "State", "Last check", "Remark"], p.apps.map((a) => `<tr${row(a.last_event)}><td><b>${esc(a.app)}</b>${onDevice(a)}</td><td class="mono">${esc(a.version)}</td><td><span class="badge ${PMPC_CLS[a.state] || ""}">${esc(a.state)}</span></td><td>${esc(a.last || "")}</td><td class="muted">${esc(a.note)}</td></tr>`)) : "";
  const failed = p.runs.filter((x) => x.failed).length;
  const runs = p.runs.length ? fold("runs", `Installations (${p.runs.length}, ${failed} failed)`, `<p class="muted">ScriptRunner log: ${p.runner_warnings} warnings/errors, ${p.runner_noise} harmless lines.</p>` + table(["Start", "App", "Action", "Exit", "Setup file", "Remark"], p.runs.slice().reverse().map((x) => `<tr${row(x.event)}><td>${esc(x.time || "")}</td><td>${esc(name(x))}${onDevice(x)}</td><td>${esc(x.action || "")}</td><td>${x.failed ? `<span class="badge b">${x.install_exit ?? x.runner_exit}</span>` : (x.install_exit ?? x.runner_exit ?? "–")}</td><td class="mono">${esc(x.file || "")}</td><td>${esc(remark(x))}</td></tr>`))) : "";
  const inst = p.installs.length ? fold("logs", `Install logs (${p.installs.length})`, table(["End", "Product", "Status", "File"], p.installs.map((i) => `<tr${row(i.event)}><td>${esc(i.time || "")}${i.date_unclear ? " (day/month unclear)" : ""}</td><td>${esc(i.product || "")} ${esc(i.version || "")}${onDevice(i)}</td><td>${ok(i.status) ? (i.status ?? "–") : `<span class="badge b">${i.status}</span>`}</td><td class="mono">${esc(i.file)}</td></tr>`))) : "";
  const hist = p.checks.length ? fold("history", `History: all checked versions (${p.checks.length})`, table(["App", "Version", "State", "Detection", "Requirement", "Checks", "First / last check", "Last found", "Install exit"], p.checks.slice().sort((a, b) => b.last_event - a.last_event).map((c) => `<tr${row(c.last_event)}><td>${esc(c.app)}${onDevice(c)}</td><td class="mono">${esc(c.version)}</td><td>${esc(c.current ? c.state : `superseded (${c.state})`)}</td><td>${f(c.detection)}</td><td>${f(c.requirement)}</td><td>${c.checks}</td><td>${esc(c.first || "")} – ${esc(c.last || "")}</td><td>${esc(c.last_found || "–")}</td><td>${c.install_exit ?? "–"}</td></tr>`))) : "";
  const other = p.other_logs.length ? `<p class="muted">Other logs in these folders, not written by Patch My PC: ${p.other_logs.map(([x, c]) => `${esc(x)} (${c} entries)`).join(", ")}</p>` : "";
  $("pmpc-list").innerHTML = (apps + runs + inst + hist + other) || '<p class="muted">No Patch My PC client logs in this package.</p>';
}

function openFlow(i) {
  show("flows");
  const el = document.querySelector(`#flow-list [data-flow-i="${i}"]`);
  if (!el) return;
  for (let d = el; d; d = d.parentElement && d.parentElement.closest("details")) d.open = true;
  el.scrollIntoView({ block: "start" });
}

const KEY_KINDS = { restart: "Restart", app: "App", remediation: "Remediation", sync: "MDM sync", update: "Update", finding: "Finding" };
const KEY_CLS = { succeeded: "o", failed: "b" };
// The short timeline: few rows, a failure and its later success name each other.
function renderKeyEvents(q) {
  const list = report.key_events || [];
  const note = (x) => [x.count > 1 && `${x.count}× until ${x.last}`, x.pair].filter(Boolean).join(" · ");
  const text = (x) => [KEY_KINDS[x.kind], x.subject, x.text, x.rule, note(x)].filter(Boolean).join(" ").toLowerCase();
  const rows = list.filter((x) => !q || text(x).includes(q));
  $("tl-note").textContent = report.key_events_left_out ? `${report.key_events_left_out} older rows not listed, successful update installations first.` : (list.length ? "" : "No key events with a time in this package.");
  $("tl-body").innerHTML = rows.map((x) => `<tr class="click" data-event="${x.event}"><td>${esc(x.time || "")}</td><td><span class="badge ${KEY_CLS[x.outcome] || ""}">${esc(KEY_KINDS[x.kind] || x.kind)}</span></td><td>${esc(x.rule || "")}</td><td>${esc(x.subject || "")}</td><td>${withCodes(x.text)}<div class="muted">${esc(note(x))}</div></td></tr>`).join("");
}

// restarts: does the device wait for one?
function renderRestarts() {
  const p = report.restarts && report.restarts.pending;
  const l = (p && report.restarts.list) || [], out = (p && report.restarts.left_out) || 0;
  // as Update::text in restarts/list.rs
  const update = (u) => u.link === "recorded"
    ? `${u.name}: needed a restart${u.needed ? ` (noted ${u.needed})` : ""}, ${u.installed ? `installed ${u.installed}` : "no entry before the next restart says it is installed"}`
    : `${u.name}: near in time only (installed ${u.installed || "?"}), no entry connects it with the restart`;
  const updates = (x) => [...x.updates.map(update), ...(x.updates_left_out ? [`${x.updates_left_out} more`] : [])].map(esc).join("<br>");
  // the search of the timeline renders this again
  const open = $("restarts").querySelector("details")?.open ? " open" : "";
  const list = l.length ? `<details${open}><summary>Restarts in the event logs (${l.length + out})</summary>${out ? `<p class="muted">${out} older restarts are not in this list.</p>` : ""}<table class="grid"><thead><tr><th>Windows started</th><th>Went down</th><th>How</th><th>Windows updates</th></tr></thead><tbody>${l.map((x) => `<tr class="click" data-event="${x.event}"><td>${esc(x.start || "")}</td><td>${esc(x.down || "")}</td><td>${esc(x.text)}</td><td>${updates(x)}</td></tr>`).join("")}</tbody></table></details>`
    : `<div class="muted">No start of Windows is in the event logs of this package.</div>`;
  $("restarts").innerHTML = p ? `<div class="line"><b>Restart pending: ${esc(p.state)}.</b> ${esc(p.text)}</div>${list}` : "";
}

// the same steps in the same order in several attempts, with the words of the reports (chains.rs)
const CHAINS_LISTED = 20;
const TIMELINE_ROWS = 3000;
const chainOf = (at) => at && (report.chains || [])[at.chain - 1];
function chainHtml(c) {
  const runs = c.run_list.map((x) => `<button data-event="${x.events[0]}" title="Show the first entry of attempt ${x.number} in the log">${x.number} · ${esc(x.start || "?")}</button>`).join(" ");
  const older = c.runs_left_out ? `<div class="muted">${c.runs_left_out === 1 ? "1 older attempt is not listed here. The timeline marks its" : `${c.runs_left_out} older attempts are not listed here. The timeline marks their`} rows, if it is long enough to have them.</div>` : "";
  return `<div class="chain" id="chain-${c.number}" tabindex="-1"><b>${c.number}. ${esc(c.head)}</b><div class="muted">${esc(c.context)}</div><div>${esc(c.order)}</div><div class="muted">${esc(c.note)}</div><div class="runs">Attempts: ${runs}</div>${older}</div>`;
}
function renderChains() {
  const l = report.chains || [], more = l.slice(CHAINS_LISTED);
  $("chains").hidden = !l.length;
  $("chains").innerHTML = l.length ? `<details open><summary>Failure chains (${l.length})</summary><p class="muted">The same steps in the same order in several attempts of one app or update. This is an observed order, not a cause: what a finding follows from stands at the finding.</p>${l.slice(0, CHAINS_LISTED).map(chainHtml).join("")}${more.length ? `<details class="more"><summary>${more.length} more</summary>${more.map(chainHtml).join("")}</details>` : ""}</details>` : "";
}
function chainMark(at) {
  const c = chainOf(at);
  return c ? `<button class="chn" data-chain="${at.chain}" title="Failure chain ${at.chain}: attempt ${at.run} of ${c.runs}, step ${at.step} of ${c.steps.length}">chain ${at.chain} · ${at.run}/${c.runs}</button>` : "";
}
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-chain]");
  const el = b && document.getElementById("chain-" + b.dataset.chain);
  if (!el) return;
  for (let d = el.parentElement; d; d = d.parentElement) if (d.tagName === "DETAILS") d.open = true;
  el.scrollIntoView({ block: "nearest" });
  el.focus();
});

function renderTimeline() {
  renderRestarts();
  const q = $("tl-search").value.toLowerCase();
  const key = $("tl-kind").value === "key";
  $("tl-col-2").textContent = key ? "Kind" : "Severity";
  $("tl-col-3").textContent = key ? "Rule" : "Source";
  if (key) return renderKeyEvents(q);
  const rows = report.timeline.filter((r) => !q || (r.text + " " + r.source + " " + (r.subject || "") + onDeviceText(r)).toLowerCase().includes(q));
  $("tl-note").textContent = report.timeline_truncated || rows.length > TIMELINE_ROWS ? `Timeline shortened${(report.chains || []).length ? ", behind that only steps of the chains above" : ""}; complete in the Logs view.` : "";
  $("tl-body").innerHTML = rows.filter((r, i) => i < TIMELINE_ROWS || chainOf(r.chain)).map((r) => `<tr class="click${chainOf(r.chain) ? " ch" : ""}" data-event="${r.event}"><td>${esc(r.time || "")}</td><td><span class="sev ${esc(r.severity)}">${sevLabel(r.severity)}</span>${chainMark(r.chain)}</td><td>${esc(r.source)}</td><td>${rowSubject(r)}</td><td class="mono">${withCodes(r.text)}</td></tr>`).join("");
}
$("tl-search").addEventListener("input", renderTimeline);
$("tl-kind").addEventListener("change", renderTimeline);

// Gaps come sorted by kind: a heading where the kind changes.
const GAP_KINDS = { "missing": "Missing", "damaged": "Damaged or unreadable", "cut": "Cut off", "period": "Period not covered", "not-decoded": "Not decoded", "not-read": "Not read", "time": "Time", "collector": "Collector", "contradiction": "Contradiction in this report", "other": "Other" };
const gapHead = (g, before) => before && before.kind === g.kind ? "" : `<div class="muted">${esc(GAP_KINDS[g.kind] || g.kind || "")}</div>`;
function renderSources() {
  $("gap-cnt").textContent = report.gaps.length;
  const areas = `<p class="muted">Complete: the sources the area is judged by are in the package and were read. Sources that only add detail may still be absent.</p><table class="grid"><thead><tr><th>Area</th><th>Sources</th><th>Details</th></tr></thead><tbody>${report.areas.map((a) => `<tr><td>${esc(a.title)}</td><td>${esc(a.level)}</td><td class="muted">${esc([...a.reasons, ...a.notes].join("; "))}</td></tr>`).join("")}</tbody></table>`;
  $("gap-list").innerHTML = areas + (report.gaps.map((g, i, l) => `${gapHead(g, l[i - 1])}<div class="card warning"><h3>${esc(g.what)}</h3><div>${esc(g.why)}</div><div class="muted">${esc(g.impact)}</div></div>`).join("") || '<p class="muted">No gaps detected.</p>');
  $("time-note").textContent = report.summary.time_note || "All sources carry a time zone.";
  $("dev-cnt").textContent = report.device.length;
  $("device-list").innerHTML = report.device.map(([k, v]) => `<div><span class="muted">${esc(k)}:</span> ${esc(v)}</div>`).join("") || '<p class="muted">No device data.</p>';
  $("src-cnt").textContent = report.sources.length;
  $("src-body").innerHTML = report.sources.map((s) => `<tr><td class="mono">${esc(s.file)}</td><td>${esc(s.kind)}</td><td>${statusBadge(s.status)}</td><td>${s.events}</td><td>${esc(s.note)}</td></tr>`).join("");
  $("arch-cnt").textContent = report.archives.length;
  $("arch-list").innerHTML = report.archives.map(([n, k, c]) => `<div class="mono">${esc(n)} <span class="muted">(${esc(k)}, ${c} entries)</span></div>`).join("") || '<p class="muted">None.</p>';
}

// ---------- jump from finding/flow/timeline to the log line
document.addEventListener("click", async (e) => {
  const ref = e.target.closest("a.ref");
  if (ref) { invoke("open_url", { url: ref.dataset.url }).catch((x) => status(String(x), true)); return; }
  const ev = e.target.closest("[data-event]");
  if (!ev || e.target.closest("#log-rows, [data-chain]")) return;
  const idx = Number(ev.dataset.event);
  // Evidence of findings opens the file in the explorer; flows/timeline go to the log view.
  if (ev.classList.contains("ev") && e.target.closest("#finding-list")) {
    if (await explorerJump(idx)) return;
  }
  jumpTo(idx);
});

// ---------- scroll geometry (linear up to MAX_PX, scaled above)
function visibleCount() { return Math.ceil($("log-scroll").clientHeight / ROW_H) + 2; }
function scaled() { return log.total * ROW_H > MAX_PX; }
function topToFirst(top) {
  if (!scaled()) return Math.floor(top / ROW_H);
  const sc = $("log-scroll");
  const range = Math.max(1, MAX_PX - sc.clientHeight);
  return Math.max(0, Math.min(log.total - 1, Math.round((top / range) * Math.max(0, log.total - visibleCount() + 2))));
}
function posToTop(pos) {
  if (!scaled()) return pos * ROW_H;
  const sc = $("log-scroll");
  return (pos / Math.max(1, log.total - visibleCount() + 2)) * Math.max(1, MAX_PX - sc.clientHeight);
}
function scrollToPos(pos, where) {
  const sc = $("log-scroll");
  if (!scaled()) {
    if (where === "third") sc.scrollTop = Math.max(0, pos * ROW_H - sc.clientHeight / 3);
    else {
      if (pos * ROW_H < sc.scrollTop) sc.scrollTop = pos * ROW_H;
      if ((pos + 1) * ROW_H > sc.scrollTop + sc.clientHeight) sc.scrollTop = (pos + 1) * ROW_H - sc.clientHeight;
    }
    return;
  }
  const first = topToFirst(sc.scrollTop);
  if (where === "third" || pos < first || pos >= first + visibleCount() - 2) sc.scrollTop = posToTop(Math.max(0, pos - (where === "third" ? 5 : 0)));
}

async function jumpTo(idx) {
  show("logs");
  let pos = await invoke("log_locate", { idx });
  if (pos == null) {
    // Filtered out: clear the filters and try again.
    $("log-search").value = ""; $("log-level").value = "0"; $("log-source").value = "";
    resetLog();
    await renderLogs();
    pos = await invoke("log_locate", { idx });
  }
  if (pos == null) { status("Row is not in the Logs view.", true); return; }
  log.sel = idx;
  scrollToPos(pos, "third");
  await renderLogs();
  showDetail(idx);
}

// ---------- log viewer (virtual scrolling)
function currentQuery() {
  const src = $("log-source").value;
  return { text: $("log-search").value, sources: src ? [src] : [], min_level: Number($("log-level").value) };
}
function resetLog() {
  log.pages.clear(); log.pending.clear(); log.total = 0; log.query = null; log.gen++;
}
async function loadSources() {
  const list = await invoke("log_sources");
  $("log-source").innerHTML = '<option value="">all sources</option>' + list.map((s) => `<option value="${esc(s.source)}">${esc(s.label)} (${s.events})</option>`).join("");
}
async function fetchPage(p) {
  if (log.pages.has(p) || log.pending.has(p)) return;
  log.pending.add(p);
  const gen = log.gen;
  try {
    const page = await invoke("log_query", { q: { ...currentQuery(), offset: p * PAGE, limit: PAGE } });
    if (gen !== log.gen) return;
    log.total = page.total;
    log.pages.set(p, page.rows);
  } finally { log.pending.delete(p); }
}
let renderQueued = false;
async function renderLogs() {
  if (!report) return;
  const sc = $("log-scroll");
  if (!log.pages.size) await fetchPage(0); // learn the total first
  const first = topToFirst(sc.scrollTop);
  const count = visibleCount();
  const p0 = Math.floor(first / PAGE), p1 = Math.floor((first + count) / PAGE);
  await fetchPage(p0);
  if (p1 !== p0) await fetchPage(p1);
  $("log-spacer").style.height = Math.min(log.total * ROW_H, MAX_PX) + "px";
  $("log-count").textContent = `${log.total} rows`;
  const rows = [];
  for (let i = first; i < Math.min(first + count, log.total); i++) {
    const r = (log.pages.get(Math.floor(i / PAGE)) || [])[i % PAGE];
    if (!r) continue;
    rows.push(`<div class="row ${r.level} ${r.idx === log.sel ? "sel" : ""}" data-idx="${r.idx}" title="${esc(r.source)} · ${esc(r.file.split("/").pop())}:${r.line}"><span>${esc(r.time || "")}</span><span>${esc(r.component)}</span><span>${esc(r.thread)}</span><span>${withCodes(r.text)}</span></div>`);
  }
  const box = $("log-rows");
  box.style.transform = `translateY(${scaled() ? sc.scrollTop : first * ROW_H}px)`;
  box.innerHTML = rows.join("");
}
$("log-scroll").addEventListener("scroll", () => {
  if (renderQueued) return;
  renderQueued = true;
  requestAnimationFrame(() => { renderQueued = false; renderLogs(); });
});
window.addEventListener("resize", () => { if (current === "logs") renderLogs(); });
let searchTimer = null;
function filterChanged() {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(() => { resetLog(); $("log-scroll").scrollTop = 0; renderLogs(); }, 200);
}
$("log-search").addEventListener("input", filterChanged);
$("log-level").addEventListener("change", filterChanged);
$("log-source").addEventListener("change", filterChanged);

$("log-rows").addEventListener("click", (e) => {
  const row = e.target.closest(".row");
  if (!row) return;
  log.sel = Number(row.dataset.idx);
  for (const r of document.querySelectorAll("#log-rows .row")) r.classList.toggle("sel", r === row);
  showDetail(log.sel);
});
async function showDetail(idx) {
  try {
    const d = await invoke("event_detail", { idx });
    $("log-detail").innerHTML = `<b>${esc(d.time || "")}</b> · ${d.origin ? srcBadge(d.origin, true) : esc(d.source)} · <span class="muted">${esc(d.file)}</span>${d.subject ? " · " + esc(d.subject) : ""}\n${withCodes(d.text)}${d.codes.length ? "\n\n" + d.codes.map((c) => `${c.hex} ${c.name}: ${c.text}`).map(esc).join("\n") : ""}`;
  } catch (e) { $("log-detail").textContent = String(e); }
}
// keyboard: up/down moves the selection
$("log-scroll").addEventListener("keydown", async (e) => {
  if (!["ArrowDown", "ArrowUp"].includes(e.key) || log.sel == null) return;
  e.preventDefault();
  const pos = await invoke("log_locate", { idx: log.sel });
  if (pos == null) return;
  const np = Math.max(0, Math.min(log.total - 1, pos + (e.key === "ArrowDown" ? 1 : -1)));
  await fetchPage(Math.floor(np / PAGE));
  const r = (log.pages.get(Math.floor(np / PAGE)) || [])[np % PAGE];
  if (!r) return;
  log.sel = r.idx;
  scrollToPos(np, "near");
  await renderLogs();
  showDetail(r.idx);
});

// ---------- explorer
const XPAGE = 500;
let ex = { gres: null, items: [], id: null, meta: null, pages: new Map(), pending: new Set(), gen: 0, sel: null, selLine: null, hits: [], hitPos: -1, open: new Set([""]) };

async function loadTree() {
  ex.items = report ? await invoke("explorer_tree") : [];
  ex.id = null; ex.meta = null; ex.pages.clear(); ex.sel = null; ex.hits = []; ex.gres = null;
  $("ex-path").textContent = "Select a file on the left";
  $("ex-note").textContent = ""; $("ex-hits").textContent = "";
  $("ex-detail").innerHTML = '<p class="muted">Select a row: finding, code explanation and rule appear here.</p>';
  // open folders on the way to files with findings
  ex.open = new Set([""]);
  for (const it of ex.items) if (it.blocker || it.warning) {
    const parts = it.path.split("/");
    for (let i = 1; i < parts.length; i++) ex.open.add(parts.slice(0, i).join("/"));
  }
  renderTree();
}

function buildTree(items) {
  const root = { name: "", path: "", dirs: new Map(), files: [], b: 0, w: 0, gap: 0 };
  for (const it of items) {
    const parts = it.path.split("/");
    let n = root;
    for (let i = 0; i < parts.length - 1; i++) {
      const p = parts.slice(0, i + 1).join("/");
      if (!n.dirs.has(parts[i])) n.dirs.set(parts[i], { name: parts[i], path: p, dirs: new Map(), files: [], b: 0, w: 0, gap: 0 });
      n = n.dirs.get(parts[i]);
      n.b += it.blocker; n.w += it.warning; n.gap += it.gap ? 1 : 0;
    }
    n.files.push(it);
  }
  return root;
}

function badges(b, w, gap) {
  return (b ? `<span class="bd b" title="${b} blocker hits">${b}</span>` : "") +
    (w ? `<span class="bd w" title="${w} warning hits">${w}</span>` : "") +
    (gap ? `<span class="bd gap" title="not (fully) decoded">∅</span>` : "");
}

function renderGlobal() {
  const r = ex.gres;
  const total = r.files.reduce((n, f) => n + f.count, 0);
  let h = `<div class="gs-head"><span>${total} hit${total === 1 ? "" : "s"} in ${r.files.length} of ${r.searched} files${r.truncated ? " (list truncated)" : ""}</span> <a class="ref" id="gs-close" title="Back to the file tree">✕ tree</a></div>`;
  h += `<div class="muted gs-forms">${r.needles.map((n) => esc(n.text) + " <i>(" + esc(n.form) + ")</i>").join("<br>")}</div>`;
  for (const f of r.files) {
    h += `<div class="gs-file" title="${esc(f.path)}">${esc(f.path.split("/").pop())} <span class="muted">${f.count}</span></div>`;
    for (const [i, x] of r.hits.entries()) {
      if (x.id !== f.id) continue;
      const at = x.offset != null ? "0x" + x.offset.toString(16).toUpperCase() : "#" + x.line;
      h += `<div class="gs-hit" data-hit="${i}" title="${esc(x.how)} · ${esc(x.form)}"><span class="muted mono">${esc(at)}</span> ${esc(x.context)}</div>`;
    }
    if (f.count > r.hits.filter((x) => x.id === f.id).length) h += `<div class="muted gs-hit">… more in this file</div>`;
  }
  if (!r.files.length) h += '<p class="muted note">No hits.</p>';
  $("ex-tree").innerHTML = h;
}

async function runGlobalSearch() {
  const q = $("ex-gsearch").value.trim();
  if (!q) { ex.gres = null; renderTree(); return; }
  $("ex-tree").innerHTML = '<p class="muted note">searching all files …</p>';
  try {
    ex.gres = await invoke("explorer_search_all", { text: q });
  } catch (e) {
    ex.gres = null;
    status(String(e), true);
  }
  renderTree();
}
$("ex-gsearch").addEventListener("keydown", (e) => { if (e.key === "Enter") runGlobalSearch(); });
$("ex-gsearch").addEventListener("input", () => { if (!$("ex-gsearch").value) { ex.gres = null; renderTree(); } });

function renderTree() {
  if (ex.gres) { renderGlobal(); return; }
  const q = $("ex-filter").value.toLowerCase();
  const only = $("ex-only").checked;
  const items = ex.items.filter((it) => (!q || it.path.toLowerCase().includes(q)) && (!only || it.blocker || it.warning || it.gap));
  const root = buildTree(items);
  const forceOpen = !!q || only;
  const node = (d) => {
    const dirs = [...d.dirs.values()].sort((a, b) => a.name.localeCompare(b.name));
    const files = d.files.slice().sort((a, b) => a.path.localeCompare(b.path));
    let h = "<ul>";
    for (const c of dirs) {
      const open = forceOpen || ex.open.has(c.path);
      h += `<li><div class="tn dir" data-dir="${esc(c.path)}"><span class="tw">${open ? "▾" : "▸"}</span><span class="nm" title="${esc(c.path)}">${esc(c.name)}</span>${badges(c.b, c.w, c.gap)}</div>${open ? node(c) : ""}</li>`;
    }
    for (const f of files) {
      const name = f.path.split("/").pop();
      h += `<li><div class="tn ${f.kind === "other" ? "other" : ""} ${f.id === ex.id ? "sel" : ""}" data-id="${f.id}" title="${esc(f.path)} · ${f.size} bytes${f.status ? " · " + esc(f.status) : ""}${f.events ? " · " + f.events + " entries taken over" : ""}"><span class="tw"></span><span class="nm">${esc(name)}</span>${f.status && f.kind === "etl" ? statusBadge(f.status) : ""}${badges(f.blocker, f.warning, f.gap)}</div></li>`;
    }
    return h + "</ul>";
  };
  $("ex-tree").innerHTML = items.length ? node(root) : '<p class="muted note">No files.</p>';
}
$("ex-filter").addEventListener("input", renderTree);
$("ex-only").addEventListener("change", renderTree);
$("ex-tree").addEventListener("click", (e) => {
  const d = e.target.closest("[data-dir]");
  if (d) {
    const p = d.dataset.dir;
    if (ex.open.has(p)) ex.open.delete(p); else ex.open.add(p);
    renderTree();
    return;
  }
  if (e.target.closest("#gs-close")) { ex.gres = null; $("ex-gsearch").value = ""; renderTree(); return; }
  const g = e.target.closest("[data-hit]");
  if (g && ex.gres) {
    const x = ex.gres.hits[Number(g.dataset.hit)];
    const plain = x.form === "as typed" || x.form === "guid";
    const needle = ex.gres.needles.find((n) => n.form === x.form);
    $("ex-search").value = x.line && plain && needle ? needle.text : "";
    openFile(x.id, x.line || null).then(() => {
      if (x.offset != null) $("ex-note").textContent = `${x.how} hit at byte offset 0x${x.offset.toString(16).toUpperCase()}: ${x.context}`;
    });
    return;
  }
  const f = e.target.closest("[data-id]");
  if (f) openFile(Number(f.dataset.id));
});

async function openFile(id, line) {
  ex.gen++;
  ex.id = id; ex.pages.clear(); ex.pending.clear(); ex.sel = null; ex.hits = []; ex.hitPos = -1;
  renderTree();
  $("ex-note").textContent = "loading …";
  try {
    ex.meta = await invoke("explorer_open", { id });
  } catch (e) {
    ex.meta = null;
    $("ex-path").textContent = ex.items[id] ? ex.items[id].path : "";
    $("ex-note").textContent = String(e);
    renderReader();
    return;
  }
  $("ex-path").textContent = ex.meta.path;
  $("ex-path").title = ex.meta.path;
  $("ex-note").textContent = `${ex.meta.note || ""}${ex.meta.note ? " · " : ""}${ex.meta.total} rows${ex.meta.truncated ? " (truncated)" : ""} · ${ex.meta.marks.length} with findings`;
  $("ex-scroll").scrollTop = 0;
  if ($("ex-search").value) await runSearch();
  if (line != null) {
    const pos = await invoke("explorer_pos", { line });
    if (pos != null) { selectRow(pos); exScrollTo(pos); }
  }
  await renderReader();
  renderMap();
}

function exScaled() { return ex.meta && ex.meta.total * ROW_H > MAX_PX; }
function exVisible() { return Math.ceil($("ex-scroll").clientHeight / ROW_H) + 2; }
function exTopToFirst(top) {
  if (!exScaled()) return Math.floor(top / ROW_H);
  const range = Math.max(1, MAX_PX - $("ex-scroll").clientHeight);
  return Math.max(0, Math.min(ex.meta.total - 1, Math.round((top / range) * Math.max(0, ex.meta.total - exVisible() + 2))));
}
function exPosToTop(pos) {
  if (!exScaled()) return pos * ROW_H;
  return (pos / Math.max(1, ex.meta.total - exVisible() + 2)) * Math.max(1, MAX_PX - $("ex-scroll").clientHeight);
}
function exScrollTo(pos) {
  const sc = $("ex-scroll");
  sc.scrollTop = Math.max(0, exPosToTop(pos) - (exScaled() ? 0 : sc.clientHeight / 3));
}
async function exFetch(p) {
  if (ex.pages.has(p) || ex.pending.has(p)) return;
  ex.pending.add(p);
  const gen = ex.gen;
  try {
    const rows = await invoke("explorer_rows", { offset: p * XPAGE, limit: XPAGE });
    if (gen === ex.gen) ex.pages.set(p, rows);
  } finally { ex.pending.delete(p); }
}
let exQueued = false;
async function renderReader() {
  const sc = $("ex-scroll");
  if (!ex.meta || ex.meta.mode === "binary") {
    $("ex-spacer").style.height = "0px";
    $("ex-rows").innerHTML = "";
    $("ex-map").innerHTML = "";
    return;
  }
  const first = exTopToFirst(sc.scrollTop);
  const count = exVisible();
  const p0 = Math.floor(first / XPAGE), p1 = Math.floor((first + count) / XPAGE);
  await exFetch(p0);
  if (p1 !== p0) await exFetch(p1);
  $("ex-spacer").style.height = Math.min(ex.meta.total * ROW_H, MAX_PX) + "px";
  const hitSet = new Set(ex.hits);
  const out = [];
  for (let i = first; i < Math.min(first + count, ex.meta.total); i++) {
    const r = (ex.pages.get(Math.floor(i / XPAGE)) || [])[i % XPAGE];
    if (!r) continue;
    out.push(`<div class="xr ${r.level} ${r.mark ? "m-" + r.mark : ""} ${hitSet.has(i) ? "hit" : ""} ${i === ex.sel ? "sel" : ""}" data-pos="${i}"><span class="ln">${r.line}</span><span class="tx">${withCodes(r.text)}</span></div>`);
  }
  const box = $("ex-rows");
  box.style.transform = `translateY(${exScaled() ? sc.scrollTop : first * ROW_H}px)`;
  box.innerHTML = out.join("");
  renderViewport();
}
$("ex-scroll").addEventListener("scroll", () => {
  if (exQueued) return;
  exQueued = true;
  requestAnimationFrame(() => { exQueued = false; renderReader(); });
});
window.addEventListener("resize", () => { if (current === "explorer") renderReader(); });
// The marks are placed in pixels: again when the bar gets another height, also
// when the view is shown after a file was loaded while it was hidden.
new ResizeObserver(() => renderMap()).observe($("ex-map"));

function renderMap() {
  const map = $("ex-map");
  const h = map.clientHeight;
  if (!h || !ex.meta || !ex.meta.total) { map.innerHTML = ""; return; }
  const tot = ex.meta.total;
  const marks = new Map(); // pixel -> severity (worst wins)
  const rank = { blocker: 0, warning: 1, context: 2 };
  for (const [pos, sev] of ex.meta.marks) {
    const y = Math.floor((pos / tot) * (h - 3));
    if (!marks.has(y) || rank[sev] < rank[marks.get(y)]) marks.set(y, sev);
  }
  const hits = new Set(ex.hits.slice(0, 20000).map((p) => Math.floor((p / tot) * (h - 2))));
  map.innerHTML = '<div class="vp" id="ex-vp"></div>';
  // The policy of the window drops style attributes in HTML; element.style works.
  const add = (cls, y) => {
    const i = document.createElement("i");
    i.className = cls;
    i.style.top = y + "px";
    map.appendChild(i);
  };
  for (const y of hits) add("hit", y);
  for (const [y, sev] of marks) add(sev, y);
  renderViewport();
}
function renderViewport() {
  const vp = $("ex-vp");
  if (!vp || !ex.meta || !ex.meta.total) return;
  const h = $("ex-map").clientHeight;
  const first = exTopToFirst($("ex-scroll").scrollTop);
  vp.style.top = (first / ex.meta.total) * h + "px";
  vp.style.height = Math.max(3, (exVisible() / ex.meta.total) * h) + "px";
}
$("ex-map").addEventListener("click", (e) => {
  if (!ex.meta || !ex.meta.total) return;
  const r = $("ex-map").getBoundingClientRect();
  const pos = Math.floor(((e.clientY - r.top) / r.height) * ex.meta.total);
  // snap to the nearest mark within a few pixels
  const tol = Math.ceil((4 / r.height) * ex.meta.total);
  let best = null;
  for (const [p] of ex.meta.marks) if (Math.abs(p - pos) <= tol && (best == null || Math.abs(p - pos) < Math.abs(best - pos))) best = p;
  const target = best ?? pos;
  if (best != null) selectRow(best);
  exScrollTo(target);
  renderReader();
});

function selectRow(pos) {
  ex.sel = pos;
  invoke("explorer_detail", { pos }).then(renderRowDetail).catch((e) => { $("ex-detail").textContent = String(e); });
  for (const r of document.querySelectorAll("#ex-rows .xr")) r.classList.toggle("sel", Number(r.dataset.pos) === pos);
}
$("ex-rows").addEventListener("click", (e) => {
  const r = e.target.closest(".xr");
  if (r) selectRow(Number(r.dataset.pos));
});
$("ex-scroll").addEventListener("keydown", (e) => {
  if (!ex.meta || ex.sel == null || !["ArrowDown", "ArrowUp"].includes(e.key)) return;
  e.preventDefault();
  const np = Math.max(0, Math.min(ex.meta.total - 1, ex.sel + (e.key === "ArrowDown" ? 1 : -1)));
  selectRow(np);
  const sc = $("ex-scroll");
  const first = exTopToFirst(sc.scrollTop);
  if (np < first + 1 || np > first + exVisible() - 3) exScrollTo(np);
  renderReader();
});

function renderRowDetail(d) {
  ex.selLine = d.line;
  const fs = d.findings.map((f) => `<div class="card ${f.severity}"><h3><span class="sev ${f.severity}">${sevLabel(f.severity)}</span>${esc(f.title)}</h3>
    <dl><dt>Rule</dt><dd>${esc(f.rule_id)}${f.finding != null ? ` · <a class="ref-finding ref" data-finding="${f.finding}">go to finding</a>` : ""}</dd>
    <dt>Usual cause</dt><dd>${esc(f.cause)}</dd>${adviceHtml(f.advice)}
    ${f.refs.length ? `<dt>References</dt><dd>${refsHtml(f.refs)}</dd>` : ""}</dl></div>`).join("");
  $("ex-detail").innerHTML = `<div class="muted">Row ${d.line}${d.event != null ? ` · <a class="ref" data-log="${d.event}">in the Logs view</a>` : ""}</div>
    <pre>${withCodes(d.text)}</pre>
    ${fs || '<p class="muted">No finding on this row.</p>'}
    ${d.codes.length ? `<h2>Codes</h2>${codesHtml(d.codes)}` : ""}`;
}
$("ex-detail").addEventListener("click", (e) => {
  const l = e.target.closest("[data-log]");
  if (l) { e.stopPropagation(); jumpTo(Number(l.dataset.log)); return; }
  const f = e.target.closest("[data-finding]");
  if (f) {
    e.stopPropagation();
    revealFinding(Number(f.dataset.finding));
  }
});

async function runSearch() {
  const q = $("ex-search").value;
  ex.hits = q && ex.meta ? await invoke("explorer_search", { text: q }) : [];
  ex.hitPos = -1;
  $("ex-hits").textContent = q ? `${ex.hits.length} hits` : "";
  renderMap();
  renderReader();
}
let exSearchTimer = null;
$("ex-search").addEventListener("input", () => { clearTimeout(exSearchTimer); exSearchTimer = setTimeout(runSearch, 250); });
$("ex-search").addEventListener("keydown", (e) => {
  if (e.key !== "Enter" || !ex.hits.length) return;
  ex.hitPos = (ex.hitPos + (e.shiftKey ? -1 + ex.hits.length : 1)) % ex.hits.length;
  const pos = ex.hits[ex.hitPos];
  $("ex-hits").textContent = `${ex.hitPos + 1}/${ex.hits.length} hits`;
  selectRow(pos); exScrollTo(pos); renderReader();
});
function stepMark(dir) {
  if (!ex.meta || !ex.meta.marks.length) return;
  const cur = ex.sel ?? (dir > 0 ? -1 : ex.meta.total);
  const list = ex.meta.marks.map((m) => m[0]);
  const next = dir > 0 ? list.find((p) => p > cur) : [...list].reverse().find((p) => p < cur);
  const pos = next ?? (dir > 0 ? list[0] : list[list.length - 1]);
  selectRow(pos); exScrollTo(pos); renderReader();
}
$("ex-next").onclick = () => stepMark(1);
$("ex-prev").onclick = () => stepMark(-1);

/// Open the explorer at the file and line of an event; false if not possible.
async function explorerJump(idx) {
  const loc = await invoke("explorer_locate", { idx });
  if (!loc) return false;
  show("explorer");
  const it = ex.items[loc.id];
  if (it) {
    const parts = it.path.split("/");
    for (let i = 1; i < parts.length; i++) ex.open.add(parts.slice(0, i).join("/"));
  }
  await openFile(loc.id, loc.line);
  return true;
}

// ---------- explorer column splitters (widths are remembered)
const EX_COLS_KEY = "norn-ex-cols";
function applyExCols(c) {
  const el = $("explorer");
  el.style.setProperty("--ex-left", c.left + "px");
  el.style.setProperty("--ex-right", c.right + "px");
}
let exCols = (() => {
  try {
    const c = JSON.parse(localStorage.getItem(EX_COLS_KEY) || "null");
    if (c && c.left > 0 && c.right > 0) return c;
  } catch (_) { /* default below */ }
  return { left: 280, right: 340 };
})();
applyExCols(exCols);
for (const sp of document.querySelectorAll("#explorer .splitter")) {
  sp.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    sp.setPointerCapture(e.pointerId);
    sp.classList.add("drag");
    const right = sp.dataset.split === "1";
    const startX = e.clientX, start = right ? exCols.right : exCols.left;
    const total = $("explorer").clientWidth;
    const move = (m) => {
      const dx = m.clientX - startX;
      const other = right ? exCols.left : exCols.right;
      // keep at least 300 px for the reader in the middle
      const max = Math.max(160, total - other - 300);
      const v = Math.round(Math.max(160, Math.min(max, right ? start - dx : start + dx)));
      exCols = right ? { ...exCols, right: v } : { ...exCols, left: v };
      applyExCols(exCols);
    };
    const up = () => {
      sp.classList.remove("drag");
      sp.removeEventListener("pointermove", move);
      sp.removeEventListener("pointerup", up);
      localStorage.setItem(EX_COLS_KEY, JSON.stringify(exCols));
      renderReader(); renderMap();
    };
    sp.addEventListener("pointermove", move);
    sp.addEventListener("pointerup", up);
  });
  // double click: back to the default widths
  sp.addEventListener("dblclick", () => {
    exCols = { left: 280, right: 340 };
    applyExCols(exCols);
    localStorage.setItem(EX_COLS_KEY, JSON.stringify(exCols));
    renderReader(); renderMap();
  });
}

// ---------- Event Logs view (every evtx record, filterable and sortable)
// selection: ev.sel = focus/anchor row, ev.selSet = selected rows, ev.selAll = Ctrl+A
let ev = { loaded: false, loading: null, total: 0, pages: new Map(), pending: new Set(), gen: 0, sel: null, selSet: new Set(), selAll: false, sort: "time", desc: false, summary: null };
function evReset() {
  ev = { ...ev, loaded: false, loading: null, total: 0, pages: new Map(), pending: new Set(), gen: ev.gen + 1, sel: null, selSet: new Set(), selAll: false, summary: null };
  $("ev-rows").innerHTML = ""; $("ev-detail").textContent = ""; $("ev-count").textContent = "";
}
async function evEnter() {
  if (!report) return;
  if (!ev.loaded) {
    if (!ev.loading) {
      $("ev-count").textContent = "reading event logs …";
      ev.loading = invoke("evlog_load").then((sum) => {
        ev.summary = sum; ev.loaded = true;
        for (const el of document.querySelectorAll("#ev-levels [data-count]")) el.textContent = `(${sum.levels[Number(el.dataset.count)]})`;
        $("ev-providers").innerHTML = sum.providers.map(([p, n]) => `<option value="${esc(p)}">${n} records</option>`).join("");
      }).catch((e) => { $("ev-count").textContent = String(e); }).finally(() => { ev.loading = null; });
    }
    await ev.loading;
    if (!ev.loaded) return;
  }
  renderEv();
  $("ev-scroll").focus();
}
function evQuery() {
  return {
    levels: [...document.querySelectorAll("#ev-levels input:checked")].map((i) => Number(i.value)),
    provider: $("ev-provider").value,
    event_ids: $("ev-ids").value,
    from: $("ev-from").value,
    to: $("ev-to").value,
    text: $("ev-text").value,
    sort: ev.sort,
    desc: ev.desc,
  };
}
async function evFetch(p) {
  if (ev.pages.has(p) || ev.pending.has(p)) return true;
  ev.pending.add(p);
  const gen = ev.gen;
  try {
    const page = await invoke("evlog_query", { q: evQuery(), offset: p * PAGE, limit: PAGE });
    if (gen !== ev.gen) return true;
    ev.total = page.total;
    ev.pages.set(p, page.rows);
    $("ev-count").classList.remove("error");
    return true;
  } catch (e) {
    $("ev-count").textContent = String(e);
    $("ev-count").classList.add("error");
    return false;
  } finally { ev.pending.delete(p); }
}
function evScaled() { return ev.total * ROW_H > MAX_PX; }
function evVisible() { return Math.ceil($("ev-scroll").clientHeight / ROW_H) + 2; }
function evTopToFirst(top) {
  if (!evScaled()) return Math.floor(top / ROW_H);
  const range = Math.max(1, MAX_PX - $("ev-scroll").clientHeight);
  return Math.max(0, Math.min(ev.total - 1, Math.round((top / range) * Math.max(0, ev.total - evVisible() + 2))));
}
let evQueued = false;
async function renderEv() {
  if (!ev.loaded) return;
  const sc = $("ev-scroll");
  if (!ev.pages.size && !(await evFetch(0))) { $("ev-rows").innerHTML = ""; return; }
  const first = evTopToFirst(sc.scrollTop);
  const count = evVisible();
  const p0 = Math.floor(first / PAGE), p1 = Math.floor((first + count) / PAGE);
  await evFetch(p0);
  if (p1 !== p0) await evFetch(p1);
  $("ev-spacer").style.height = Math.min(ev.total * ROW_H, MAX_PX) + "px";
  const sum = ev.summary;
  if (!$("ev-count").classList.contains("error"))
    $("ev-count").textContent = `${ev.total} of ${sum.records} records · ${sum.files} files${sum.errors ? ` · ${sum.errors} unreadable` : ""}${sum.truncated ? " · capped" : ""}`;
  for (const h of document.querySelectorAll("#ev-head [data-sort]")) {
    h.classList.toggle("sorted", h.dataset.sort === ev.sort);
    h.dataset.dir = h.dataset.sort === ev.sort ? (ev.desc ? "▼" : "▲") : "";
  }
  const lv = { 1: "critical", 2: "error", 3: "warning", 4: "info", 5: "verbose" };
  const out = [];
  for (let i = first; i < Math.min(first + count, ev.total); i++) {
    const r = (ev.pages.get(Math.floor(i / PAGE)) || [])[i % PAGE];
    if (!r) continue;
    out.push(`<div class="evr ${lv[r.level] || "info"} ${evIsSel(i) ? "sel" : ""}${i === ev.sel ? " focus" : ""}" data-pos="${i}" title="${esc(r.file.split("/").pop())} #${r.record}"><span>${esc(r.time || "")}</span><span class="lvl">${esc(r.level_name)}</span><span>${r.event_id}</span><span>${esc(r.provider)}</span><span>${esc(r.channel)}</span><span>${withCodes(r.text)}</span></div>`);
  }
  const box = $("ev-rows");
  box.style.transform = `translateY(${evScaled() ? sc.scrollTop : first * ROW_H}px)`;
  box.innerHTML = out.join("");
  evCopyBtn();
}
$("ev-scroll").addEventListener("scroll", () => {
  if (evQueued) return;
  evQueued = true;
  requestAnimationFrame(() => { evQueued = false; renderEv(); });
});
window.addEventListener("resize", () => { if (current === "evlog") renderEv(); });
let evTimer = null;
function evChanged() {
  clearTimeout(evTimer);
  evTimer = setTimeout(() => {
    ev.pages.clear(); ev.pending.clear(); ev.gen++; ev.sel = null; ev.selSet = new Set(); ev.selAll = false; ev.total = 0;
    $("ev-scroll").scrollTop = 0;
    $("ev-count").classList.remove("error");
    renderEv();
  }, 250);
}
for (const id of ["ev-provider", "ev-ids", "ev-from", "ev-to", "ev-text"]) $(id).addEventListener("input", evChanged);
for (const i of document.querySelectorAll("#ev-levels input")) i.addEventListener("change", evChanged);
$("ev-reset").onclick = () => {
  for (const id of ["ev-provider", "ev-ids", "ev-from", "ev-to", "ev-text"]) $(id).value = "";
  for (const i of document.querySelectorAll("#ev-levels input")) i.checked = true;
  ev.sort = "time"; ev.desc = false;
  evChanged();
};
$("ev-head").addEventListener("click", (e) => {
  const h = e.target.closest("[data-sort]");
  if (!h) return;
  if (ev.sort === h.dataset.sort) ev.desc = !ev.desc; else { ev.sort = h.dataset.sort; ev.desc = false; }
  evChanged();
});
function evIsSel(i) {
  return ev.selAll ? i < ev.total : ev.selSet.has(i);
}
function evMarkSel() {
  for (const r of document.querySelectorAll("#ev-rows .evr")) {
    const p = Number(r.dataset.pos);
    r.classList.toggle("sel", evIsSel(p));
    r.classList.toggle("focus", p === ev.sel);
  }
  evCopyBtn();
}
function evCopyBtn() {
  const n = ev.selAll ? ev.total : ev.selSet.size;
  $("ev-copy").disabled = !n;
  $("ev-copy-tsv").disabled = !n;
  $("ev-copy").textContent = n > 1 ? `⧉ copy ${n}` : "⧉ copy";
}
// single selection (click, arrow keys): the detail pane follows
async function evSelect(pos, keep) {
  ev.sel = pos;
  if (!keep) { ev.selAll = false; ev.selSet = new Set([pos]); }
  evMarkSel();
  try {
    const text = await invoke("evlog_detail", { pos });
    const r = (ev.pages.get(Math.floor(pos / PAGE)) || [])[pos % PAGE];
    $("ev-detail").innerHTML = withCodes(text) + (r ? `\n<a class="ref" data-ev-file="${r.file_id}" data-ev-rec="${r.record}">open in Explorer</a>` : "");
  } catch (e) { $("ev-detail").textContent = String(e); }
}
$("ev-rows").addEventListener("click", (e) => {
  const r = e.target.closest(".evr");
  if (!r) return;
  const pos = Number(r.dataset.pos);
  const add = e.ctrlKey || e.metaKey;
  if (e.shiftKey && ev.sel != null) {
    // range from the anchor; with Ctrl added to the selection
    if (!add) { ev.selAll = false; ev.selSet = new Set(); }
    const [a, b] = ev.sel < pos ? [ev.sel, pos] : [pos, ev.sel];
    for (let i = a; i <= b; i++) ev.selSet.add(i);
    evMarkSel();
    window.getSelection()?.removeAllRanges();
    return;
  }
  if (add) {
    if (ev.selAll) { ev.selAll = false; ev.selSet = new Set(Array.from({ length: Math.min(ev.total, EV_COPY_MAX) }, (_, i) => i)); }
    if (ev.selSet.has(pos)) ev.selSet.delete(pos); else ev.selSet.add(pos);
    evSelect(pos, true);
    return;
  }
  evSelect(pos);
});

// copy the selected rows: Event Viewer "Copy details as text" or TSV for Excel.
// Mask on: masked values unless "reveal" shows the real ones.
const EV_COPY_MAX = 5000;
function evSelPositions() {
  if (ev.selAll) return Array.from({ length: Math.min(ev.total, EV_COPY_MAX) }, (_, i) => i);
  return [...ev.selSet].sort((a, b) => a - b).slice(0, EV_COPY_MAX);
}
async function evCopy(format) {
  const positions = evSelPositions();
  if (!positions.length) return;
  const total = ev.selAll ? ev.total : ev.selSet.size;
  const btn = $("ev-copy");
  let ok = false;
  try {
    const text = await invoke("evlog_copy", { positions, format, real: revealOn() });
    ok = await copyText(text);
  } catch (e) { status("Copy failed: " + e, true); }
  const old = btn.textContent;
  btn.textContent = ok ? `✓ ${positions.length}${total > positions.length ? ` of ${total}` : ""} copied${format === "tsv" ? " (TSV)" : ""}` : "copy failed";
  setTimeout(() => { btn.textContent = old; }, 1500);
}
$("ev-copy").addEventListener("click", (e) => evCopy(e.shiftKey ? "tsv" : "text"));
$("ev-copy-tsv").addEventListener("click", () => evCopy("tsv"));
$("ev-detail").addEventListener("click", async (e) => {
  const a = e.target.closest("[data-ev-file]");
  if (!a) return;
  e.stopPropagation();
  const id = Number(a.dataset.evFile), rec = Number(a.dataset.evRec);
  show("explorer");
  const it = ex.items[id];
  if (it) {
    const parts = it.path.split("/");
    for (let i = 1; i < parts.length; i++) ex.open.add(parts.slice(0, i).join("/"));
  }
  await openFile(id, rec);
});
$("ev-scroll").addEventListener("keydown", async (e) => {
  const mod = e.ctrlKey || e.metaKey;
  if (mod && (e.key === "a" || e.key === "A")) {
    e.preventDefault();
    ev.selAll = true;
    if (ev.sel == null) ev.sel = 0;
    evMarkSel();
    return;
  }
  if (mod && (e.key === "c" || e.key === "C")) {
    const ts = window.getSelection();
    if (ts && !ts.isCollapsed) return; // marked text: normal copy
    e.preventDefault();
    evCopy(e.shiftKey ? "tsv" : "text");
    return;
  }
  if (!["ArrowDown", "ArrowUp"].includes(e.key) || ev.sel == null) return;
  e.preventDefault();
  const np = Math.max(0, Math.min(ev.total - 1, ev.sel + (e.key === "ArrowDown" ? 1 : -1)));
  await evFetch(Math.floor(np / PAGE));
  const sc = $("ev-scroll");
  const first = evTopToFirst(sc.scrollTop);
  if (!evScaled() && (np < first + 1 || np > first + evVisible() - 3)) sc.scrollTop = Math.max(0, np * ROW_H - sc.clientHeight / 3);
  await renderEv();
  evSelect(np);
});

// ---------- code tooltips (from the embedded error-code database)
document.addEventListener("mouseover", async (e) => {
  const el = e.target.closest(".code");
  const tip = $("tip");
  if (!el) { tip.hidden = true; return; }
  const code = el.dataset.code;
  if (!codeCache.has(code)) codeCache.set(code, await invoke("lookup_code", { code }));
  const info = codeCache.get(code);
  tip.innerHTML = info.length ? info.slice(0, 3).map((c) => `<div><b>${esc(c.hex)}</b> ${esc(c.name)}<br>${esc(c.text)}</div>`).join("<hr>") : `<b>${esc(code)}</b> not in the database`;
  const r = el.getBoundingClientRect();
  tip.style.left = Math.min(r.left, innerWidth - 500) + "px";
  tip.style.top = r.bottom + 4 + "px";
  tip.hidden = false;
});

// ---------- start
(async () => {
  const h = await invoke("hello");
  $("version").textContent = "v" + h.version;
  $("codes-count").textContent = `Error code database: ${h.codes} codes`;
  show("empty");
  if (h.startup) openPaths([h.startup]);
})();

// ---------- detail pane splitters (Logs, Event Logs): drag, arrow keys,
// double click = default; the height is remembered per pane
const DETAIL_H = 150, DETAIL_MIN = 60;
function detailMax(pane) {
  const view = pane.closest(".view");
  return Math.max(DETAIL_MIN, (view ? view.clientHeight : window.innerHeight) - 160);
}
function setDetailH(pane, h, save) {
  const v = Math.round(Math.max(DETAIL_MIN, Math.min(detailMax(pane), h)));
  pane.style.height = v + "px";
  if (save) localStorage.setItem("norn-detail-h-" + pane.id, String(v));
  if (current === "logs") renderLogs();
  if (current === "evlog") renderEv();
}
for (const sp of document.querySelectorAll(".hsplit")) {
  const pane = $(sp.dataset.target);
  const saved = Number(localStorage.getItem("norn-detail-h-" + pane.id));
  if (saved) pane.style.height = saved + "px";
  sp.addEventListener("pointerdown", (e) => {
    e.preventDefault();
    sp.setPointerCapture(e.pointerId);
    sp.classList.add("drag");
    const y0 = e.clientY, h0 = pane.getBoundingClientRect().height;
    const move = (m) => setDetailH(pane, h0 - (m.clientY - y0), false);
    const up = () => {
      sp.classList.remove("drag");
      sp.removeEventListener("pointermove", move);
      sp.removeEventListener("pointerup", up);
      setDetailH(pane, pane.getBoundingClientRect().height, true);
    };
    sp.addEventListener("pointermove", move);
    sp.addEventListener("pointerup", up);
  });
  sp.addEventListener("keydown", (e) => {
    const step = e.shiftKey ? 80 : 20;
    const h = pane.getBoundingClientRect().height;
    if (e.key === "ArrowUp") { e.preventDefault(); setDetailH(pane, h + step, true); }
    else if (e.key === "ArrowDown") { e.preventDefault(); setDetailH(pane, h - step, true); }
  });
  sp.addEventListener("dblclick", () => setDetailH(pane, DETAIL_H, true));
}
