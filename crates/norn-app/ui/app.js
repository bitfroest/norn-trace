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
  return /^(Fehler|Download fehl|Nicht erkannt nach|Nicht behoben|Exit )/.test(o || "");
}
function sevLabel(s) {
  return { blocker: "Blocker", warning: "Warnung", context: "Kontext", noise: "Rauschen" }[s] || s;
}

// ---------- views
function show(view) {
  if (!report && view !== "empty") view = "empty";
  current = view;
  for (const v of document.querySelectorAll(".view")) v.hidden = v.id !== view;
  for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("active", b.dataset.view === view);
  if (view === "logs") { renderLogs(); $("log-scroll").focus(); }
}
for (const b of document.querySelectorAll("#nav button")) b.addEventListener("click", () => show(b.dataset.view));

// ---------- open
async function openPaths(paths) {
  if (!paths || !paths.length) return;
  status("Analysiere " + paths.join(", ") + " …");
  document.body.style.cursor = "progress";
  try {
    report = await invoke("open_paths", { args: { paths } });
    resetLog();
    await loadSources();
    renderAll();
    status(`${report.summary.events} Einträge aus ${report.summary.files} Dateien in ${(report.summary.duration_ms / 1000).toFixed(1)} s`);
    $("export-btn").disabled = false;
    show("findings");
  } catch (e) {
    status("Fehler: " + e, true);
  } finally {
    document.body.style.cursor = "";
  }
}
async function pick(folder) {
  const p = await invoke("pick_input", { folder });
  if (p) openPaths([p]);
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

// ---------- masking
$("mask").addEventListener("change", async (e) => {
  if (!report) return;
  report = await invoke("set_mask", { masked: e.target.checked });
  log.pages.clear();
  renderAll();
  if (current === "logs") renderLogs();
});

// ---------- export
$("export-btn").onclick = (e) => { e.stopPropagation(); $("export-menu").hidden = !$("export-menu").hidden; };
document.addEventListener("click", () => { $("export-menu").hidden = true; });
for (const b of document.querySelectorAll("#export-menu button")) {
  b.onclick = async () => {
    try {
      const p = await invoke("export", { format: b.dataset.fmt });
      if (p) status("Exportiert: " + p);
    } catch (e) { status("Export fehlgeschlagen: " + e, true); }
  };
}

// ---------- update
$("update-btn").onclick = async () => {
  status("Suche nach Updates …");
  try {
    const u = await invoke("check_update");
    if (!u.newer) { status(`Aktuell (${u.current}; neueste Version ${u.latest}).`); return; }
    if (!confirm(`Version ${u.latest} ist verfügbar (installiert: ${u.current}). Jetzt aktualisieren?`)) { status(""); return; }
    status("Lade Update …");
    const msg = await invoke("apply_update");
    status(msg + " Bitte norn-trace neu starten.");
  } catch (e) { status("Update: " + e, true); }
};

// ---------- theme
function setTheme(dark) {
  document.documentElement.classList.toggle("dark", dark);
  localStorage.setItem("norn-theme", dark ? "dark" : "light");
}
$("theme-btn").onclick = () => setTheme(!document.documentElement.classList.contains("dark"));
setTheme((localStorage.getItem("norn-theme") || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light")) === "dark");

// ---------- rendering of report views
function renderAll() {
  renderSummary();
  renderFindings();
  renderClusters();
  renderFlows();
  renderTimeline();
  renderSources();
}

function renderSummary() {
  const s = report.summary;
  $("summary").innerHTML = `<div class="verdict">${esc(s.verdict)}</div>
    <div class="chips">
      <span class="chip sev blocker">${s.blockers} Blocker</span>
      <span class="chip sev warning">${s.warnings} Warnungen</span>
      <span class="chip sev context">${s.context} Kontext</span>
      <span class="chip sev noise">${s.noise} Rauschen</span>
      <span class="chip">${s.flows} Abläufe (${s.flows_failed} fehlerhaft)</span>
      <span class="chip">${report.gaps.length} Lücken</span>
      <span class="chip">${esc(s.first || "?")} – ${esc(s.last || "?")}</span>
    </div>
    <div class="muted">${esc(s.time_note)}</div>`;
}

function evidenceHtml(list) {
  return list.map((e) => `<div class="ev" data-event="${e.event}"><span class="loc">${esc(e.time || "")} ${esc(e.file.split("/").pop())}:${e.line}</span>\n${withCodes(e.text)}</div>`).join("");
}
function refsHtml(refs) {
  return refs.map((r) => `<a class="ref" data-url="${esc(r)}">${esc(r)}</a>`).join("<br>");
}
function codesHtml(codes) {
  return codes.map((c) => `<div><b>${esc(c.hex)}</b> ${esc(c.name)} – ${esc(c.text)}</div>`).join("");
}

function renderFindings() {
  const on = new Set([...document.querySelectorAll("#sev-filter input:checked")].map((i) => i.value));
  const html = report.findings.filter((f) => on.has(f.severity)).map((f) => `
    <div class="card ${f.severity}">
      <h3><span class="sev ${f.severity}">${sevLabel(f.severity)}</span>${esc(f.title)}${f.subject ? " – " + esc(f.subject) : ""} <span class="muted">(${f.count}×, ${esc(f.rule_id)})</span></h3>
      <dl>
        <dt>Ursache</dt><dd>${esc(f.cause)}</dd>
        <dt>Abhilfe</dt><dd>${esc(f.fix)}</dd>
        ${f.severity_reason ? `<dt>Einstufung</dt><dd>${esc(f.severity_reason)}</dd>` : ""}
        <dt>Zeitraum</dt><dd>${esc(f.first || "?")} – ${esc(f.last || "?")}</dd>
        ${f.codes.length ? `<dt>Codes</dt><dd>${codesHtml(f.codes)}</dd>` : ""}
        ${f.refs.length ? `<dt>Quellen</dt><dd>${refsHtml(f.refs)}</dd>` : ""}
      </dl>
      ${evidenceHtml(f.evidence)}
    </div>`).join("");
  $("finding-list").innerHTML = html || '<p class="muted">Keine Befunde in den gewählten Stufen.</p>';
}
for (const i of document.querySelectorAll("#sev-filter input")) i.addEventListener("change", renderFindings);

function renderClusters() {
  $("cluster-list").innerHTML = report.clusters.map((c) => `
    <div class="card"><h3>${c.count}× <span class="muted">${esc(c.source)}</span> ${withCodes(c.pattern)}</h3>
    <div class="muted">${esc(c.first || "?")} – ${esc(c.last || "?")}</div>
    ${c.codes.length ? codesHtml(c.codes) : ""}${evidenceHtml([c.example])}</div>`).join("") || '<p class="muted">Keine.</p>';
}

function renderFlows() {
  const onlyFailed = $("flows-failed").checked;
  $("flow-list").innerHTML = report.flows.filter((f) => !onlyFailed || failedOutcome(f.outcome)).map((f) => `
    <details class="flow ${failedOutcome(f.outcome) ? "failed" : ""}">
      <summary><span class="outcome">${esc(f.outcome)}</span><b>${esc(f.name || f.id)}</b><span class="muted">${esc(f.kind)} · ${f.steps.length} Schritte${f.last_exit_code != null ? " · Exit " + f.last_exit_code : ""}</span></summary>
      <div class="steps"><table class="grid"><tbody>
      ${f.steps.map((s) => `<tr class="click" data-event="${s.event}"><td>${esc(s.time || "")}</td><td>${esc(s.kind)}</td><td>${esc(s.status)}</td><td class="mono">${withCodes(s.detail)}</td></tr>`).join("")}
      </tbody></table></div>
    </details>`).join("") || '<p class="muted">Keine Abläufe erkannt.</p>';
}
$("flows-failed").addEventListener("change", renderFlows);

function renderTimeline() {
  const q = $("tl-search").value.toLowerCase();
  const rows = report.timeline.filter((r) => !q || (r.text + " " + r.source + " " + (r.subject || "")).toLowerCase().includes(q));
  $("tl-note").textContent = report.timeline_truncated ? "Zeitachse gekürzt; vollständig in der Log-Ansicht." : "";
  $("tl-body").innerHTML = rows.slice(0, 3000).map((r) => `<tr class="click" data-event="${r.event}"><td>${esc(r.time || "")}</td><td><span class="sev ${esc(r.severity)}">${sevLabel(r.severity)}</span></td><td>${esc(r.source)}</td><td>${esc(r.subject || "")}</td><td class="mono">${withCodes(r.text)}</td></tr>`).join("");
}
$("tl-search").addEventListener("input", renderTimeline);

function renderSources() {
  $("gap-list").innerHTML = report.gaps.map((g) => `<div class="card warning"><h3>Lücke: ${esc(g.what)}</h3><div>${esc(g.why)}</div><div class="muted">${esc(g.impact)}</div></div>`).join("") || '<p class="muted">Keine Lücken erkannt.</p>';
  $("time-note").textContent = report.summary.time_note;
  $("device-list").innerHTML = report.device.map(([k, v]) => `<div><span class="muted">${esc(k)}:</span> ${esc(v)}</div>`).join("") || '<p class="muted">Keine Gerätedaten.</p>';
  $("src-body").innerHTML = report.sources.map((s) => `<tr><td class="mono">${esc(s.file)}</td><td>${esc(s.kind)}</td><td>${s.events}</td><td>${esc(s.note)}</td></tr>`).join("");
  $("arch-list").innerHTML = report.archives.map(([n, k, c]) => `<div class="mono">${esc(n)} <span class="muted">(${esc(k)}, ${c} Einträge)</span></div>`).join("");
}

// ---------- jump from finding/flow/timeline to the log line
document.addEventListener("click", async (e) => {
  const ref = e.target.closest("a.ref");
  if (ref) { invoke("open_url", { url: ref.dataset.url }).catch((x) => status(String(x), true)); return; }
  const ev = e.target.closest("[data-event]");
  if (ev && !e.target.closest("#log-rows")) jumpTo(Number(ev.dataset.event));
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
  if (pos == null) { status("Zeile ist nicht in der Log-Ansicht.", true); return; }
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
  $("log-source").innerHTML = '<option value="">alle Quellen</option>' + list.map((s) => `<option value="${esc(s.source)}">${esc(s.source)} (${s.events})</option>`).join("");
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
  $("log-count").textContent = `${log.total} Zeilen`;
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
    $("log-detail").innerHTML = `<b>${esc(d.time || "")}</b> · ${esc(d.source)} · ${esc(d.file)}:${d.line}${d.subject ? " · " + esc(d.subject) : ""}\n${withCodes(d.text)}${d.codes.length ? "\n\n" + d.codes.map((c) => `${c.hex} ${c.name}: ${c.text}`).map(esc).join("\n") : ""}`;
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

// ---------- code tooltips (from the embedded error-code database)
document.addEventListener("mouseover", async (e) => {
  const el = e.target.closest(".code");
  const tip = $("tip");
  if (!el) { tip.hidden = true; return; }
  const code = el.dataset.code;
  if (!codeCache.has(code)) codeCache.set(code, await invoke("lookup_code", { code }));
  const info = codeCache.get(code);
  tip.innerHTML = info.length ? info.slice(0, 3).map((c) => `<div><b>${esc(c.hex)}</b> ${esc(c.name)}<br>${esc(c.text)}</div>`).join("<hr>") : `<b>${esc(code)}</b> nicht in der Datenbank`;
  const r = el.getBoundingClientRect();
  tip.style.left = Math.min(r.left, innerWidth - 500) + "px";
  tip.style.top = r.bottom + 4 + "px";
  tip.hidden = false;
});

// ---------- start
(async () => {
  const h = await invoke("hello");
  $("version").textContent = "v" + h.version;
  $("codes-count").textContent = `Fehlercode-Datenbank: ${h.codes} Codes`;
  show("empty");
  if (h.startup) openPaths([h.startup]);
})();
