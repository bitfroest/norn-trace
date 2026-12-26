// Test of the window frontend in a headless Chrome, without npm packages.
//   node crates/norn-app/ui-test/run.mjs [WORD]     only tests whose name has WORD
//   node crates/norn-app/ui-test/run.mjs --browser  only say which browser is used
// Needs Node 22 or later and Chrome or Chromium (CHROME=path if it is not in
// PATH). The files of ../ui are served with the policy of tauri.conf.json, the
// Tauri side is a mock with invented data. Exit status 1 if a test fails.
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { delimiter, join } from "node:path";

const APP = join(import.meta.dirname, "..");
const CSP = JSON.parse(readFileSync(join(APP, "tauri.conf.json"), "utf8")).app.security.csp;
const PERMISSIONS = JSON.parse(readFileSync(join(APP, "capabilities/default.json"), "utf8")).permissions;
const MIN_WIDTH = JSON.parse(readFileSync(join(APP, "tauri.conf.json"), "utf8")).app.windows[0].minWidth;

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  for (const n of ["google-chrome", "chromium", "chromium-browser", "google-chrome-stable"])
    for (const d of (process.env.PATH || "").split(delimiter)) if (existsSync(join(d, n))) return join(d, n);
  // the one Playwright has brought along
  const cache = join(homedir(), ".cache", "ms-playwright");
  for (const v of existsSync(cache) ? readdirSync(cache).filter((d) => /^chromium-/.test(d)).sort().reverse() : [])
    for (const d of ["chrome-linux64", "chrome-linux"]) if (existsSync(join(cache, v, d, "chrome"))) return join(cache, v, d, "chrome");
  throw new Error("no Chrome found (set CHROME)");
}

if (process.argv[2] === "--browser") { console.log(findChrome()); process.exit(0); }

// ---------- the mock of the Tauri side; runs in the page before app.js
function mock(permissions) {
  const calls = [];
  const held = []; // open file dialogs: { cmd, args, resolve, reject }
  const total = 1000;
  const report = (name) => ({
    masked: true, coords: [], findings: [], flows: [], remediations: [], timeline: [], key_events: [], areas: [],
    gaps: [], device: [], sources: [], archives: [], clusters: [],
    summary: { verdict: name, analysed: name !== "broken.zip", events: 5, files: 1, duration_ms: 1, blockers: 0, warnings: 0, context: 0, active_blockers: 0,
      active_warnings: 0, flows_failed: 0, flows_failed_historical: 0, belonging: 0, coverage: "", time_note: "" },
  });
  let open = null;
  const cmds = {
    hello: () => ({ version: "0.0.0", startup: null, codes: 1 }),
    open_paths: ({ args }) => (open = report(args.paths[0])),
    set_mask: ({ masked }) => (open = { ...open, masked }),
    coords_real: () => [], mask_map: () => [], log_sources: () => [],
    log_query: () => ({ total: 0, offset: 0, rows: [] }),
    explorer_tree: () => [{ id: 0, path: "logs/sample.log", size: 1, kind: "text", status: "", events: 0, blocker: 1, warning: 1, gap: false }],
    explorer_open: () => ({ total, path: "logs/sample.log", mode: "text", note: "", truncated: false,
      marks: [[0, "context"], [250, "warning"], [500, "blocker"], [999, "warning"]] }),
    explorer_rows: ({ offset, limit }) => Array.from({ length: Math.min(limit, total - offset) }, (_, i) =>
      ({ line: offset + i + 1, level: "info", mark: null, text: "row " + (offset + i + 1) })),
    explorer_pos: ({ line }) => line - 1,
    explorer_detail: ({ pos }) => ({ line: pos + 1, event: null, text: "row", findings: [], codes: [] }),
    explorer_search: () => [100, 750],
    explorer_search_all: () => ({ files: [], hits: [], needles: [{ text: "x", form: "as typed" }], searched: 1, truncated: false }),
    evlog_load: () => ({ records: 0, files: 0, errors: 0, truncated: false, levels: [0, 0, 0, 0, 0, 0], providers: [] }),
    evlog_query: () => ({ total: 0, offset: 0, rows: [] }),
  };
  const DIALOGS = ["export", "pick_input", "load_names"];
  const listeners = {};
  window.__TAURI__ = {
    core: { invoke: (cmd, args) => {
      calls.push({ cmd, args });
      if (DIALOGS.includes(cmd)) return new Promise((resolve, reject) => held.push({ cmd, args, resolve, reject }));
      if (!cmds[cmd]) return Promise.reject("mock: no command " + cmd);
      return Promise.resolve().then(() => cmds[cmd](args || {}));
    } },
    event: { listen: (n, f) => { listeners[n] = f; return Promise.resolve(() => {}); } },
  };
  // as the dialog plugin does it: a promise, and only with the permission
  window.confirm = async (text) => {
    if (!permissions.includes("dialog:allow-message")) throw "Command plugin:dialog|message not allowed by ACL";
    MOCK.asked.push(text);
    return MOCK.answer;
  };
  window.MOCK = { asked: [], answer: false, calls, held, cmds, listeners, violations: [], errors: [] };
  document.addEventListener("securitypolicyviolation", (e) => MOCK.violations.push(`${e.violatedDirective} line ${e.lineNumber}`));
  window.addEventListener("error", (e) => MOCK.errors.push(e.message));
  window.addEventListener("unhandledrejection", (e) => MOCK.errors.push("unhandled: " + e.reason));
}

// ---------- helpers that run in the page
function helpers() {
  window.tick = (ms = 30) => new Promise((r) => setTimeout(r, ms));
  window.byId = (id) => document.getElementById(id);
  // opens a package; a failure in between must not go unnoticed
  window.load = async (name) => { await openPaths([name]); if (byId("status").classList.contains("error")) throw new Error(statusText()); };
  window.view = async (v) => { document.querySelector(`#nav [data-view=${v}]`).click(); await tick(60); };
  window.exportAs = async (fmt) => { byId("export-btn").click(); document.querySelector(`#export-menu [data-fmt=${fmt}]`).click(); await tick(); };
  window.statusText = () => (byId("status").hidden ? "" : byId("status").textContent);
  // marks of the jump bar: [class, distance to the place of the row in px]; a
  // mark is 3 px high and stays inside the bar, so up to 4 px are right
  window.markOffsets = () => {
    const height = byId("ex-map").clientHeight;
    const rows = { context: [0], warning: [250, 999], blocker: [500], hit: [100, 750] };
    const seen = { context: 0, warning: 0, blocker: 0, hit: 0 };
    return [...document.querySelectorAll("#ex-map i")].map((i) => {
      const row = rows[i.className][seen[i.className]++];
      return [i.className, Math.round(i.offsetTop - (row / 1000) * height)];
    });
  };
  const rgb = (c) => c.match(/[\d.]+/g).slice(0, 3).map(Number);
  const lum = (c) => rgb(c).map((v) => (v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4)
    .reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0);
  window.contrast = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
}

// ---------- tests: name -> function in the page; it returns a list of faults
const tests = {
  "marks sit at the height of their rows": { run: async () => {
    const bad = [];
    const check = (when, n) => {
      const m = markOffsets();
      if (m.length !== n) bad.push(`${when}: ${m.length} marks instead of ${n}`);
      for (const [c, d] of m) if (Math.abs(d) > 4) bad.push(`${when}: ${c} is ${d} px off`);
    };
    await load("a.zip");
    await view("explorer");
    await openFile(0);
    await tick(60);
    check("after opening", 4);
    byId("ex-search").value = "row";
    await runSearch();
    await tick(60);
    check("after a search", 6);
    // the file is opened again while another view is shown
    await view("findings");
    byId("mask").click();
    await tick(100);
    await view("explorer");
    check("after Mask in another view", 6);
    byId("explorer").querySelector(".ex-head").style.height = "300px";
    await tick(100);
    check("after the bar got smaller", 6);
    return bad;
  } },
  "short messages in the file tree keep their padding": { run: async () => {
    const bad = [];
    const check = (what) => {
      const p = document.querySelector("#ex-tree > p");
      if (!p) { bad.push(what + ": no message"); return; }
      const got = getComputedStyle(p).padding;
      if (got !== "6px") bad.push(`${what}: padding ${got}`);
    };
    await load("a.zip");
    await view("explorer");
    byId("ex-filter").value = "nothing"; renderTree(); check("No files");
    byId("ex-gsearch").value = "x";
    const done = runGlobalSearch(); check("searching");
    await done; check("No hits");
    return bad;
  } },
  "the policy blocks nothing the window writes": { run: async () => {
    await load("a.zip");
    for (const b of document.querySelectorAll("#nav button")) await view(b.dataset.view);
    await openFile(0);
    byId("ex-gsearch").value = "x"; await runGlobalSearch();
    await tick(100);
    return MOCK.violations;
  } },
  "no findings are no result when nothing could be read": { run: async () => {
    const bad = [];
    for (const [name, want] of [["a.zip", "No findings."], ["broken.zip", "No findings, because nothing could be analysed."]]) {
      await load(name);
      await view("findings");
      const got = byId("finding-list").textContent.trim();
      if (got !== want) bad.push(`${name}: ${got}`);
    }
    return bad;
  } },
  // the invented findings come in the order of the report: need, then severity
  "the overview shows what has to be done": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const f = (title, severity, action, effect, group, more) => ({ rule_id: "R-" + title, title, severity, severity_reason: "", cause: "c", fix: "f", advice: { rows: [{ label: "Fix", text: "f" }] }, cause_label: "Cause", refs: [], subject: null,
      count: 1, first: null, last: null, last_success: null, per_day: [], earlier_hits: 0, codes: [], sources: [], source_groups: [], source_line: "", evidence: [], standing: "active",
      confidence: "probable", confidence_reason: "", gaps: [], assessment: "", action, effect, action_reason: `Why ${title}.`, group, ...more });
    const open = MOCK.cmds.open_paths;
    MOCK.cmds.open_paths = async (a) => {
      const r = await open(a);
      r.findings = [f("script", "warning", "yes", "limited", "action required"), f("newer", "blocker", "check first", "none", "check first", { parts: [2] }),
        f("code", "blocker", "check first", "none", "check first", { belongs_to: { finding: 1, rule_id: "R-newer" } }),
        f("old", "blocker", "no", "blocks", "historical"), f("info", "context", "no", "none", "informational"), f("hum", "noise", "no", "none", "noise")];
      r.summary.overview = [["action required", 1], ["check first", 1], ["historical", 1], ["informational", 1]].map(([group, count]) => ({ group, count }));
      return r;
    };
    await load("a.zip");
    await view("findings");
    MOCK.cmds.open_paths = open;
    eq("overview", [...document.querySelectorAll("#summary .overview .chip")].map((c) => c.textContent), ["1 action required", "1 check first", "1 historical", "1 informational"]);
    const groups = [...document.querySelectorAll("#finding-list > details")];
    // an empty group is not shown, also the one that has no entries yet
    eq("groups", groups.map((g) => [g.querySelector(".gt").textContent, g.open, g.querySelectorAll(":scope > .grp-body > details").length]),
      [["Action required", true, 1], ["Check first", true, 1], ["Historical", false, 1], ["Informational", false, 1], ["Noise", false, 1]]);
    const cards = [...document.querySelectorAll("#finding-list .card .todo")].map((c) => c.textContent);
    eq("cards", cards.length, 6);
    eq("text", cards[0], "Action needed: yes · effect on the device: limited · Why script.");
    eq("only an open blocker that needs action is unfolded", document.querySelectorAll("#finding-list details.card[data-k^='f:'][open]").length, 0);
    document.querySelector("#summary [data-group=historical]").click();
    eq("a click opens the group", groups[2].open, true);
    return bad;
  } },
  "the timeline says whether a restart is pending": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (got !== want) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const open = MOCK.cmds.open_paths;
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), restarts: { pending: { state: "yes", text: "Asked for by <b>x</b>.", signs: [] }, left_out: 2, list: [
      { start: "2026-12-16 10:01:00 UTC", event: 3, down: "2026-12-16 10:00:00 UTC", kind: "requested", windows_update: true, text: "Asked for by <i>x.exe</i>.", updates_left_out: 1, updates: [{ name: "KB5000001 <b>", link: "recorded", needed: "09:59:50", installed: "10:01:30" }, { name: "Contoso Tool", link: "near in time only", installed: "10:04:00" }, { name: "KB5000002", link: "recorded" }] },
    ] } });
    await load("a.zip");
    await view("timeline");
    MOCK.cmds.open_paths = open;
    eq("text", document.querySelector("#restarts .line").textContent, "Restart pending: yes. Asked for by <b>x</b>.");
    eq("count", document.querySelector("#restarts summary").textContent, "Restarts in the event logs (3)");
    eq("restart", [...document.querySelectorAll("#restarts tbody td")].map((x) => x.innerHTML.replaceAll("<br>", " | ")).join(" / ").replaceAll("&lt;", "<").replaceAll("&gt;", ">"),
      "2026-12-16 10:01:00 UTC / 2026-12-16 10:00:00 UTC / Asked for by <i>x.exe</i>. / KB5000001 <b>: needed a restart (noted 09:59:50), installed 10:01:30 | Contoso Tool: near in time only (installed 10:04:00), no entry connects it with the restart | KB5000002: needed a restart, no entry before the next restart says it is installed | 1 more");
    eq("no markup of the report", document.querySelectorAll("#restarts td i, #restarts td b").length, 0);
    document.querySelector("#restarts details").open = true;
    byId("tl-search").value = "x";
    byId("tl-search").dispatchEvent(new Event("input"));
    eq("stays open", document.querySelector("#restarts details").open, true);
    return bad;
  } },
  "the bar per day names what is in no day": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const days = [["2026-12-01", 2, true], ["2026-12-02", 1, true], ["2026-12-03", 0, false]].map(([date, count, covered]) => ({ date, count, covered }));
    const f = (more) => ({ rule_id: "R", title: "t", severity: "blocker", severity_reason: "", cause: "c", fix: "f", advice: { rows: [{ label: "Fix", text: "f" }] }, cause_label: "Cause", refs: [], subject: null, count: 26, first: null, last: null, last_success: null,
      per_day: days, earlier_hits: 0, later_hits: 0, untimed_hits: 0, per_day_unit: "hits", codes: [], sources: [], source_groups: [], source_line: "", evidence: [], standing: "active",
      confidence: "probable", confidence_reason: "", gaps: [], assessment: "", action: "yes", effect: "blocks", action_reason: "", group: "action required", ...more });
    const open = MOCK.cmds.open_paths;
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), findings: [f({ untimed_hits: 23 }), f({ earlier_hits: 4, later_hits: 5, per_day_unit: "lines" }), f({ per_day: [], untimed_hits: 3 })] });
    await load("a.zip");
    await view("findings");
    MOCK.cmds.open_paths = open;
    const rows = [...document.querySelectorAll("#finding-list .perday")];
    eq("bars", rows.map((x) => [x.previousElementSibling.textContent, x.querySelector(".muted").textContent, x.querySelector("title").textContent]), [
      ["Hits per day", "2026-12-01 to 2026-12-03, most on 2026-12-01 (2), 23 without a time; hatched: its logs do not cover the day", "2026-12-01: 2 hits"],
      ["Lines per day", "2026-12-01 to 2026-12-03, most on 2026-12-01 (2), 4 before that, 5 after that; hatched: its logs do not cover the day", "2026-12-01: 2 lines"]]);
    return bad;
  } },
  "a finding keeps what it shows apart from what may have caused it": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const f = (more) => ({ rule_id: "R", title: "t", severity: "blocker", severity_reason: "", cause: "the cause", fix: "f", advice: { rows: [{ label: "Fix", text: "f" }] }, cause_label: "Possible cause", refs: [], subject: null, count: 1, first: null, last: null, last_success: null,
      per_day: [], earlier_hits: 0, later_hits: 0, untimed_hits: 0, per_day_unit: "hits", codes: [], sources: [], source_groups: [], source_line: "", evidence: [], standing: "active",
      confidence: "possible", confidence_reason: "", gaps: [], assessment: "", action: "yes", effect: "blocks", action_reason: "", group: "action required", ...more });
    const rows = [["Observation", "<b>seen</b>"], ["Interpretation", "the cause"], ["Confirmed cause in 1 of 2 cases", "disk"], ["Ruled out", "rights"]].map(([label, text]) => ({ label, text }));
    const open = MOCK.cmds.open_paths;
    const contradictions = [{ what: "Two results", subject: "<i>app</i>", count: 2, text: "Not known which.", sides: [{ says: "one", place: "a.log:1" }, { says: "other", place: "b.log:2" }] }];
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), findings: [f({ statements: { rows } }), f({})], contradictions });
    await load("a.zip");
    await view("findings");
    MOCK.cmds.open_paths = open;
    const cards = [...document.querySelectorAll("#finding-list .card")].map((c) => [...c.querySelector("dl").querySelectorAll("dt")].map((t) => `${t.textContent}: ${t.nextElementSibling.textContent}`));
    eq("with hypotheses", cards[0].slice(0, 5), ["Observation: <b>seen</b>", "Interpretation: the cause", "Confirmed cause in 1 of 2 cases: disk", "Ruled out: rights", "Fix: f"]);
    const both = [...document.querySelectorAll("#finding-list > details")].find((g) => g.querySelector(".gt").textContent === "Contradicting evidence");
    eq("both sides", both && [both.open, [...both.querySelectorAll(".line > *")].map((x) => x.textContent)], [true, ["Two results – <i>app</i>", "2×, the last one", "one: a.log:1", "other: b.log:2", "Not known which."]]);
    eq("with a cause only", cards[1].slice(0, 2), ["Possible cause: the cause", "Fix: f"]);
    // the rows of the advice as they come, in their order
    const steps = [["Answered by the package", "WinHTTP has <b>no</b> proxy"], ["Next step, plausible assumption", "Look"], ["General troubleshooting", "Try"]].map(([label, text]) => ({ label, text }));
    renderRowDetail({ line: 1, event: null, text: "x", codes: [], findings: [{ rule_id: "R", severity: "warning", title: "t", cause: "c", fix: "f", advice: steps, refs: [], finding: 0 }] });
    eq("advice in the Explorer", [...document.querySelectorAll("#ex-detail dl dt")].slice(2).map((t) => [t.textContent, t.nextElementSibling.textContent]), steps.map((x) => [x.label, x.text]));
    const card = document.createElement("div");
    card.innerHTML = findingCard(f({ advice: { rows: steps } }), 0);
    eq("advice", [...card.querySelector("dl").querySelectorAll("dt")].slice(1, 4).map((t) => [t.textContent, t.nextElementSibling.textContent]), steps.map((x) => [x.label, x.text]));
    eq("copied", findingFacts(report.findings[0]).split("\n").filter((x) => /^(Obs|Conf)/.test(x)), ["Observation: <b>seen</b>", "Confirmed cause in 1 of 2 cases: disk"]);
    return bad;
  } },
  "a question names the source it follows and the one that says otherwise": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const open = MOCK.cmds.open_paths;
    const answer = (text, notes) => ({ text, notes, disputed: notes.length > 0 });
    const order = [{ name: "First", why: "It <i>looks</i>.", in_package: true }, { name: "Second", why: "It says less.", assumed: "Not documented.", in_package: false }];
    const question = (id, answers) => ({ id, question: `Is ${id} there?`, summary: "Some answers.", order, answers });
    const side = (what, more) => ({ what, subject: "x", count: 1, text: "", sides: [], ...more });
    const questions = [question("a", [answer("<u>a</u> – yes", ["Says otherwise: b.log:2"]), ...Array(21).fill(answer("more", []))]), question("b", [answer("b – no", [])])];
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), questions, contradictions: [side("Answered", { answered_by: "a" }), side("Open")] });
    await load("a.zip");
    await view("findings");
    MOCK.cmds.open_paths = open;
    const groups = [...document.querySelectorAll("#finding-list > details")];
    const of = (title) => groups.find((g) => g.querySelector(".gt").textContent === title);
    const cards = [...of("Which source the report follows").querySelectorAll(".card")];
    eq("open where sources disagree", [of("Which source the report follows").open, ...cards.map((c) => c.open)], [true, true, false]);
    eq("first answer", [...cards[0].querySelector(".line").children].map((x) => x.textContent), ["<u>a</u> – yes", "Says otherwise: b.log:2"]);
    eq("listed", [cards[0].querySelectorAll(".line").length, cards[0].textContent.includes("2 more in the JSON report.")], [20, true]);
    // every one that stands for a contradiction is listed
    const many = Array.from({ length: 23 }, (_, i) => ({ ...answer("n" + i, ["Says otherwise"]), contradictions: i < 22 ? [i] : [] }));
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), questions: [question("c", many)] });
    await load("c.zip");
    await view("findings");
    MOCK.cmds.open_paths = open;
    const c = [...document.querySelectorAll("#finding-list > details")].find((g) => g.querySelector(".gt").textContent === "Which source the report follows").querySelector(".card");
    eq("contradictions listed", [c.querySelectorAll(".line").length, c.textContent.includes("1 more in the JSON report.")], [22, true]);
    eq("order", [...cards[1].querySelectorAll("details.sub > div")].map((x) => x.textContent), ["1. First: It <i>looks</i>.", "2. Second (not in this package): It says less. Assumption: Not documented."]);
    eq("shown once", [...of("Contradicting evidence").querySelectorAll(".line b")].map((x) => x.textContent), ["Open – x"]);
    return bad;
  } },
  "errors worth a look are no findings": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const entry = (title, more) => ({ title, events: [], tied_by: "", code: null, process: null, count: 4, first: "2026-03-10 10:00:00 UTC", last: "2026-03-11 10:00:00 UTC",
      rate: "2 per day in the 2.0 days its event log reaches", per_day: 2, why: ["names <b>Reader</b>, which failed", "repeated"], next: ["Look <i>there</i>."], effect: "unknown", example: "[EventID 1] <u>x</u>", ...more });
    const open = MOCK.cmds.open_paths;
    MOCK.cmds.open_paths = (a) => ({ ...open(a), needs_investigation: { entries: [entry("A event 1", { tied_by: "same activity ID", code: "5 X: denied", process: "a.exe" }), entry("B event 2", { first: "", last: "" })], omitted: 2 } });
    await load("a.zip");
    await view("findings");
    const chips = document.querySelector("#summary").textContent;
    const groups = [...document.querySelectorAll("#finding-list > details")];
    eq("groups", groups.map((g) => [g.querySelector(".gt").textContent, g.open]), [["Needs investigation", true]]);
    eq("no colour of a finding", groups[0].matches(".blocker, .warning") || !!groups[0].querySelector(".blocker, .warning, .sev"), false);
    const facts = [...groups[0].querySelectorAll("dl")].map((d) => [...d.querySelectorAll("dt")].map((t) => `${t.textContent}: ${t.nextElementSibling.textContent}`));
    eq("facts", facts[0], ["Seen: 4×, 2026-03-10 10:00:00 UTC to 2026-03-11 10:00:00 UTC", "Rate: 2 per day in the 2.0 days its event log reaches", "Error code: 5 X: denied", "Service or process: a.exe",
      "One entry because of: same activity ID", "Why it is here: names <b>Reader</b>, which failed; repeated", "Check next: Look <i>there</i>.", "Effect on the device: unknown", "Last entry: [EventID 1] <u>x</u>"]);
    eq("what is not known", [facts[1][0], facts[1][2], facts[1][3]], ["Seen: 4×, unknown to unknown", "Error code: not found in the entries", "Service or process: not found in the entries"]);
    if (!groups[0].textContent.includes("2 more errors with enough signs are not shown here.")) bad.push("the others are not counted");
    MOCK.cmds.open_paths = (a) => ({ ...open(a), needs_investigation: { entries: [], omitted: 0 } });
    await load("a.zip");
    eq("the numbers above", document.querySelector("#summary").textContent, chips);
    eq("empty: no group", document.querySelectorAll("#finding-list > details").length, 0);
    MOCK.cmds.open_paths = open;
    return bad;
  } },
  "a finding of several groups shows a line for each": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const f = (title, more) => ({ rule_id: "R-" + title, title, severity: "warning", severity_reason: "", cause: "Not established.", fix: "f", advice: { rows: [{ label: "Fix", text: "f" }] }, cause_label: "Root cause", refs: [], subject: null,
      count: 1, first: null, last: null, last_success: null, per_day: [], earlier_hits: 0, codes: [], sources: [], source_groups: [], source_line: "", evidence: [], standing: "active",
      confidence: "possible", confidence_reason: "", gaps: [], assessment: "", action: "check first", effect: "unknown", action_reason: "Why.", group: "check first", ...more });
    const text = (name) => ({ name, count: 2, first: null, last: null, text: `${name}: 2×, <b>here</b>` });
    const open = MOCK.cmds.open_paths;
    MOCK.cmds.open_paths = async (a) => {
      const r = await open(a);
      r.findings = [f("joint", { components: [text("One"), text("Two")], parts: [1] }), f("single", { belongs_to: { finding: 0, rule_id: "R-joint" } }),
        f("other", { parts: [3] }), f("part", { belongs_to: { finding: 2, rule_id: "R-other" } })];
      return r;
    };
    await load("a.zip");
    await view("findings");
    MOCK.cmds.open_paths = open;
    eq("lines", [...document.querySelectorAll("#finding-list ul.groups li")].map((c) => c.textContent), ["One: 2×, <b>here</b>", "Two: 2×, <b>here</b>"]);
    const cards = [...document.querySelectorAll("#finding-list .card .muted")].map((c) => c.textContent).filter((t) => t.startsWith("Also"));
    eq("what stands below", cards, ["Also a finding of its own:", "Also reported for this failed installation:"]);
    eq("copied", findingFacts(report.findings[0]).split("\n").filter((l) => l.startsWith("- ")), ["- One: 2×, <b>here</b>", "- Two: 2×, <b>here</b>"]);
    eq("a finding without groups", findingFacts(report.findings[1]).includes("- "), false);
    return bad;
  } },
  "what a list has for each device names it": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const flow = (outcome, more) => ({ id: "app", name: "Reader", kind: "win32", outcome, last_exit_code: 0, steps: [], ...more });
    const open = MOCK.cmds.open_paths;
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), flows: [flow("Failed", { device: "<b>one</b>" }), flow("Installed", { device: "two" }), flow("Detected")],
      remediations: ["one", "two", undefined].map((device) => ({ id: "22222222-aaaa", device, state: "compliant", reason: "", versions: [], execution: { account: "system" }, runs: 1, history: [], run_list: [], events: [] })),
      pmpc: { apps: [{ app: "Reader", version: "1", state: "installed", note: "", device: "<i>one</i>" }, { app: "Reader", version: "1", state: "installed", note: "" }], checks: [], runs: [], installs: [], other_logs: [] } });
    await load("a.zip");
    await view("findings");
    MOCK.cmds.open_paths = open;
    eq("overview", document.querySelector("#finding-list [data-flow] .muted:last-child").textContent, " · on <b>one</b> · win32 · Exit 0");
    await view("flows");
    const cards = [...document.querySelectorAll("#flow-list .flow")];
    eq("list", cards.map((c) => c.querySelector("summary > .muted").textContent), ["win32 · on <b>one</b> · 0 steps · Exit 0", "win32 · on two · 0 steps · Exit 0", "win32 · 0 steps · Exit 0"]);
    // one that is opened does not open the other
    eq("keys", new Set(cards.map((c) => c.dataset.k)).size, 3);
    await view("remediations");
    const rem = [...document.querySelectorAll("#rem-list details.flow")];
    eq("remediations", rem.map((c) => c.querySelector("summary > .muted").textContent.split("–")[0]), ["on one · ", "on two · ", ""]);
    eq("their keys", new Set(rem.map((c) => c.dataset.k)).size, 3);
    eq("Patch My PC", [...document.querySelectorAll("#pmpc-list tbody td:first-child")].map((c) => c.textContent), ["Reader · on <i>one</i>", "Reader"]);
    return bad;
  } },
  ...Object.fromEntries([MIN_WIDTH, 1280].map((width) => [`a timeline row names its device if there are several, at ${width} px`, { width, run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const row = (event, more) => ({ event, time: "2026-12-20 10:00:00 UTC+01:00", severity: "warning", source: "appworkload", subject: "Contoso Reader", text: "line " + event, rule: "R", ...more });
    const real = ["<b>one</b>", "two" + "_long".repeat(12)];
    const open = MOCK.cmds.open_paths, mask = MOCK.cmds.set_mask;
    let rows = [];
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), timeline: rows });
    MOCK.cmds.set_mask = async ({ masked }) => ({ ...(await open({ args: { paths: ["a.zip"] } })), masked, timeline: rows.map((r) => r.device ? { ...r, device: masked ? r.device : real[r.event % 2] } : r) });
    const cells = (n) => [...document.querySelectorAll(`#tl-body td:nth-child(${n})`)].map((c) => c.textContent);
    const search = (q) => { byId("tl-search").value = q; byId("tl-search").dispatchEvent(new Event("input")); };
    // one device: the row as it always was
    rows = [row(0), row(1, { subject: null })];
    await load("a.zip"); await view("timeline");
    eq("one device", byId("tl-body").innerHTML.includes("on "), false);
    eq("subjects of one device", cells(4), ["Contoso Reader", ""]);
    // several: behind the subject, alone without one, nothing if it is not known
    rows = [row(0, { device: "<host-1>" }), row(1, { device: "<host-2>" }), row(2, { device: "<host-1>", subject: null }), row(3)];
    await load("a.zip"); await view("timeline");
    eq("masked", cells(4), ["Contoso Reader · on <host-1>", "Contoso Reader · on <host-2>", "on <host-1>", "Contoso Reader"]);
    eq("the lines", cells(5), ["line 0", "line 1", "line 2", "line 3"]);
    search("host-1"); eq("search for a device", cells(5), ["line 0", "line 2"]);
    search("on <host-2>"); eq("search for what is shown", cells(5), ["line 1"]);
    search("");
    byId("mask").click(); await tick(100);
    eq("without Mask", cells(4), [`Contoso Reader · on ${real[0]}`, `Contoso Reader · on ${real[1]}`, `on ${real[0]}`, "Contoso Reader"]);
    if (byId("tl-body").querySelector("b")) bad.push("the name of a device is read as HTML");
    for (const theme of ["light", "dark"]) {
      document.documentElement.classList.toggle("dark", theme === "dark");
      const v = byId("timeline");
      if (v.scrollWidth > v.clientWidth) bad.push(`${theme}: the view is ${v.scrollWidth} px wide instead of ${v.clientWidth}`);
    }
    // what is marked and copied is what is shown
    getSelection().selectAllChildren(byId("tl-body").rows[0]);
    eq("copied", getSelection().toString().includes(`Contoso Reader · on ${real[0]}\tline 0`), true);
    getSelection().removeAllRanges();
    MOCK.cmds.open_paths = open; MOCK.cmds.set_mask = mask;
    return bad;
  } }])),
  "long addresses in an open remediation or flow break": { width: MIN_WIDTH, run: async () => {
    const bad = [];
    const long = "https://graph.example.com/beta/" + "deviceManagement-".repeat(12), script = "if ($true) {\n\n    Write-Output '" + long + "'  \n}";
    const open = MOCK.cmds.open_paths;
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)),
      remediations: [{ id: "22222222-aaaa", state: "script error", reason: long, versions: [], execution: { account: "system" }, runs: 1, history: [], run_list: [], events: [],
        lookup: { permission: "P", query: long, facts: long, output: long }, detect_output: script, detect_error: long, errors: [long], registry: [["K", long]],
        scripts: [{ role: "detection", version: "1", path: long, size: 1, sha256: "0a".repeat(32), head: script.split("\n") }] }],
      flows: [{ id: "app", name: "Reader", kind: "win32", outcome: "Failed", last_exit_code: 1, relations: [{ kind: "supersedes", name: long, rule: "R" }], steps: [{ event: 0, time: "10:00", kind: "k", status: "s", detail: long }] }] });
    await load("a.zip");
    for (const v of ["remediations", "flows"]) {
      await view(v);
      for (const d of byId(v).querySelectorAll("details")) d.open = true;
      for (const theme of ["light", "dark"]) {
        document.documentElement.classList.toggle("dark", theme === "dark");
        for (const e of [byId(v), ...byId(v).querySelectorAll("*")]) {
          if (e.scrollWidth > e.clientWidth && e.clientWidth) { bad.push(`${v}, ${theme}: ${e.tagName}.${e.className} is ${e.scrollWidth} px wide instead of ${e.clientWidth}`); break; }
        }
      }
    }
    // a break on the screen is none in the text
    await view("remediations");
    const pre = [...document.querySelectorAll("#rem-list pre")];
    for (const [i, want] of [[0, long], [1, script]]) {
      getSelection().selectAllChildren(pre[i]);
      if (getSelection().toString() !== want) bad.push(`copied: ${JSON.stringify(getSelection().toString())} instead of ${JSON.stringify(want)}`);
    }
    getSelection().removeAllRanges();
    document.documentElement.classList.remove("dark");
    MOCK.cmds.open_paths = open;
    return bad;
  } },
  "one file dialog at a time, the window goes on": { run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (got !== want) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const n = (cmd) => MOCK.calls.filter((c) => c.cmd === cmd).length;
    await load("a.zip");
    // second click, also on the other buttons with a dialog
    await exportAs("html");
    eq("dialogs", MOCK.held.length, 1);
    await exportAs("html"); await exportAs("json");
    byId("open-file").click(); byId("open-folder").click(); byId("names-btn").click();
    await tick();
    eq("dialogs after more clicks", MOCK.held.length, 1);
    eq("hint", statusText(), "A file dialog is already open. Finish or cancel it first.");
    eq("hint is shown", byId("status").hidden, false);
    eq("hint is no error", byId("status").classList.contains("error"), false);
    // another package while the dialog is open
    MOCK.listeners["tauri://drag-drop"]({ payload: { paths: ["b.zip"] } });
    await tick(100);
    eq("package", report.summary.verdict, "b.zip");
    // cancel: no message of its own, the next dialog opens
    const before = statusText();
    MOCK.held.pop().resolve(null); await tick();
    eq("status after cancel", statusText(), before);
    await exportAs("md");
    eq("dialogs after cancel", MOCK.held.length, 1);
    eq("format", MOCK.held[0].args.format, "md");
    // error while writing: shown, and the next try is possible
    MOCK.held.pop().reject("C:\\x.md: Access is denied."); await tick();
    eq("status after an error", statusText(), "Export failed: C:\\x.md: Access is denied.");
    eq("marked as error", byId("status").classList.contains("error"), true);
    await exportAs("json");
    MOCK.held.pop().resolve("C:\\x.json"); await tick();
    eq("status after saving", statusText(), "Exported: C:\\x.json");
    // the hint goes when the dialog is closed
    await exportAs("html"); await exportAs("html");
    MOCK.held.pop().resolve(null); await tick();
    eq("hint after the dialog", statusText(), "");
    // the other dialogs take part
    for (const [id, cmd] of [["open-file", "pick_input"], ["open-folder", "pick_input"], ["names-btn", "load_names"]]) {
      const was = n(cmd);
      byId(id).click(); await tick();
      await exportAs("html");
      eq(id + " opens", n(cmd), was + 1);
      eq(id + ": dialogs", MOCK.held.length, 1);
      MOCK.held.pop().resolve(null); await tick();
    }
    // Open reports a failure and opens what was picked
    byId("open-file").click(); await tick();
    MOCK.held.pop().reject("no dialog"); await tick();
    eq("failed Open", statusText(), "Open: no dialog");
    byId("open-folder").click(); await tick();
    eq("folder", MOCK.held[0].args.folder, true);
    MOCK.held.pop().resolve("c-folder"); await tick(100);
    eq("picked", report.summary.verdict, "c-folder");
    return bad;
  } },
  "an export is masked as shown at the click": { run: async () => {
    const bad = [];
    await load("a.zip");
    for (const want of [true, false]) {
      if (byId("mask").checked !== want) { byId("mask").click(); await tick(100); }
      await exportAs("html");
      const got = MOCK.held.pop();
      if (got.args.masked !== want) bad.push(`Mask ${want}: sent ${got.args.masked}`);
      got.resolve(null); await tick();
    }
    return bad;
  } },
  "an update is only loaded after a yes": { run: async () => {
    const bad = [];
    const loads = () => MOCK.calls.filter((c) => c.cmd === "apply_update").length;
    MOCK.cmds.check_update = () => ({ current: "1.0.0", latest: "v1.1.0", newer: true });
    MOCK.cmds.apply_update = () => "Updated.";
    for (const [answer, want] of [[false, 0], [true, 1]]) {
      MOCK.answer = answer;
      byId("update-btn").click(); await tick(60);
      if (loads() !== want) bad.push(`answer ${answer}: ${loads()} downloads instead of ${want}`);
    }
    if (MOCK.asked.length !== 2 || !MOCK.asked[0].includes("v1.1.0")) bad.push("asked: " + JSON.stringify(MOCK.asked));
    if (statusText() !== "Updated. Please restart norn-trace.") bad.push("status: " + statusText());
    return bad;
  } },
  "all fields for text look alike and are readable": { run: async () => {
    const bad = [];
    await load("a.zip");
    for (const dark of [true, false]) {
      setTheme(dark);
      const theme = dark ? "dark" : "light";
      const want = getComputedStyle(byId("ev-ids"));
      const fields = [...document.querySelectorAll("input:not([type=checkbox]), select, textarea")];
      if (fields.length < 9) bad.push(`only ${fields.length} fields found`);
      for (const f of fields) {
        const s = getComputedStyle(f);
        for (const p of ["backgroundColor", "color", "borderTopColor", "borderTopWidth", "borderTopLeftRadius", "paddingLeft"])
          if (s[p] !== want[p]) bad.push(`${theme} ${f.id}: ${p} ${s[p]} instead of ${want[p]}`);
        const c = contrast(s.color, s.backgroundColor);
        if (c < 4.5) bad.push(`${theme} ${f.id}: contrast ${c.toFixed(2)}`);
      }
    }
    return bad;
  } },
  ...Object.fromEntries([MIN_WIDTH, 1280].map((width) => [`a failure chain stands above the timeline and is marked in it at ${width} px`, { width, run: async () => {
    const bad = [];
    const eq = (what, got, want) => { if (JSON.stringify(got) !== JSON.stringify(want)) bad.push(`${what}: ${JSON.stringify(got)} instead of ${JSON.stringify(want)}`); };
    const RUNS = 12, STEPS = 3, time = (n) => `2026-12-20 ${String(n).padStart(2, "0")}:00:00 UTC+01:00`;
    const chain = (number) => ({ number, kind: "app", subject: "Contoso <b>Widget</b>", context: "for <user-1> · context system · revision 1 · install",
      steps: [{ rules: ["R"], text: "a", count: RUNS }, { rules: ["R"], text: "b", count: RUNS }, { rules: ["R"], text: "c", count: RUNS }], result: "failed with code 1603", runs: RUNS, first: time(1), last: time(RUNS), other_runs: 1, not_compared: 0, runs_left_out: 2,
      head: `App Contoso <b>Widget</b> (11111111-aaaa-4bbb-8ccc-${"0".repeat(12)}): ${RUNS} attempts with the same ${STEPS} steps`,
      order: "Access denied (0x80070005) → Disk full → " + "Installation failed ".repeat(8) + "(code 1603) → failed with code 1603", note: "The first attempt began then, the last one now.",
      run_list: Array.from({ length: RUNS - 2 }, (_, i) => ({ number: i + 3, start: time(i + 3), events: [0, 1, 2].map((s) => (i + 2) * STEPS + s) })) });
    const rows = (marked) => Array.from({ length: RUNS * STEPS }, (_, e) => ({ event: e, time: time(1 + Math.floor(e / STEPS)), severity: "warning", source: "appworkload",
      subject: "Contoso Widget", text: "line " + e, rule: "R", ...(marked ? { chain: { chain: 1, run: 1 + Math.floor(e / STEPS), step: 1 + e % STEPS } } : {}) }));
    const open = MOCK.cmds.open_paths;
    let list = [], marked = false;
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), chains: list, timeline: rows(marked) });
    const show = async (l, m) => { list = l; marked = m; await load("a.zip"); await view("timeline"); };
    await show([], false);
    if (!byId("chains").hidden) bad.push("an empty section is shown");
    const height = byId("tl-body").getBoundingClientRect().height;
    for (const theme of ["light", "dark"]) {
      document.documentElement.classList.toggle("dark", theme === "dark");
      await show([chain(1)], true);
      const box = byId("chains");
      if (!box.textContent.includes("not a cause")) bad.push("the section does not say that it is no cause");
      if (box.querySelector(".chain b b")) bad.push("the name is read as HTML");
      eq("rows", document.querySelectorAll("#tl-body tr").length, RUNS * STEPS);
      const now = byId("tl-body").getBoundingClientRect().height;
      if (now > height) bad.push(`${theme}: the timeline is ${now} px high instead of ${height}`);
      const marks = [...document.querySelectorAll("#tl-body [data-chain]")];
      eq("marks", marks.length, RUNS * STEPS);
      eq("mark", [marks[4].textContent, marks[4].title], [`chain 1 · 2/${RUNS}`, `Failure chain 1: attempt 2 of ${RUNS}, step 2 of ${STEPS}`]);
      if (document.documentElement.scrollWidth > innerWidth) bad.push(`${theme}: page is ${document.documentElement.scrollWidth} px wide`);
      for (const e of [...box.querySelectorAll("*"), ...marks]) {
        const r = e.getBoundingClientRect();
        if (r.width && r.right > innerWidth) { bad.push(`${theme}: ${e.tagName}.${e.className} ends at ${Math.round(r.right)} of ${innerWidth}`); break; }
      }
      const back = (e) => { for (; e; e = e.parentElement) { const c = getComputedStyle(e).backgroundColor; if (c !== "rgba(0, 0, 0, 0)") return c; } };
      for (const e of [marks[0], box.querySelector(".chain .muted"), box.querySelector(".chain button")]) {
        const c = contrast(getComputedStyle(e).color, back(e));
        if (c < 4.5) bad.push(`${theme}: contrast ${c.toFixed(2)} at ${e.className || e.tagName}`);
      }
      // from a row to its chain, by keyboard as well: both are buttons
      eq("tags", [marks[0].tagName, box.querySelector(".chain [data-event]").tagName], ["BUTTON", "BUTTON"]);
      box.querySelector("details").open = false;
      marks[0].focus(); marks[0].click();
      await tick(30);
      eq("focus", document.activeElement && document.activeElement.id, "chain-1");
      if (byId("timeline").hidden) bad.push("the mark opens the log instead of its chain");
      if (!box.querySelector("details").open) bad.push("the chain stays folded");
      // a new search keeps the section as it is
      byId("tl-search").value = "line 1"; byId("tl-search").dispatchEvent(new Event("input"));
      if (!box.querySelector("details").open) bad.push("a search folds the section");
      byId("tl-search").value = "";
    }
    document.documentElement.classList.remove("dark");
    // from the chain to the entry
    const run = byId("chains").querySelectorAll(".chain [data-event]");
    eq("attempts", run.length, RUNS - 2);
    MOCK.cmds.log_locate = () => 0;
    MOCK.calls.length = 0;
    run[1].click();
    await tick(30);
    eq("jump", MOCK.calls.filter((c) => c.cmd === "log_locate").map((c) => c.args.idx), [9]);
    // very many chains: the first ones, the others folded
    await show(Array.from({ length: 25 }, (_, i) => chain(i + 1)), true);
    eq("shown", [...document.querySelectorAll("#chains .chain")].filter((e) => !e.closest("details.more")).length, 20);
    // a long timeline: the steps of a chain are there behind its limit as well
    const before = Array.from({ length: 3500 }, (_, e) => ({ event: 1000 + e, time: time(1), severity: "error", source: "x", subject: "", text: "before", rule: null }));
    const steps = rows(true);
    MOCK.cmds.open_paths = async (a) => ({ ...(await open(a)), chains: [chain(1)], timeline: [...before, ...steps], timeline_truncated: false });
    await load("a.zip"); await view("timeline");
    eq("rows of a long timeline", document.querySelectorAll("#tl-body tr").length, 3000 + steps.length);
    if (!byId("tl-note").textContent.includes("only steps of the chains")) bad.push("the note does not say what is behind the limit");
    MOCK.cmds.open_paths = open;
    return bad;
  } }])),
  "every action of the header is reachable at the smallest width": { width: MIN_WIDTH, run: async () => {
    const bad = [];
    await load("a.zip");
    const inside = (e) => {
      const r = e.getBoundingClientRect();
      const name = e.id || e.dataset.view || e.dataset.fmt || e.textContent.trim();
      if (!r.width || r.left < 0 || r.right > innerWidth || r.top < 0 || r.bottom > innerHeight) { bad.push(`${name} at ${Math.round(r.left)}..${Math.round(r.right)} of ${innerWidth}`); return; }
      const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
      if (!(e === at || e.contains(at))) bad.push(`${name} is covered`);
    };
    for (const e of document.querySelectorAll(".top nav button, .actions > button, .actions > label, .menu > button")) inside(e);
    if (document.documentElement.scrollWidth > innerWidth) bad.push(`page is ${document.documentElement.scrollWidth} px wide`);
    for (const [btn, menu] of [["export-btn", "export-menu"], ["more-btn", "more-menu"]]) {
      byId(btn).focus(); byId(btn).click();
      if (byId(btn).getAttribute("aria-expanded") !== "true") bad.push(`${btn}: aria-expanded not set`);
      for (const e of byId(menu).children) inside(e);
      byId(menu).querySelector("button").focus();
      document.activeElement.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
      if (!byId(menu).hidden) bad.push(`${menu}: Escape does not close it`);
      if (byId(btn).getAttribute("aria-expanded") !== "false") bad.push(`${btn}: aria-expanded stays`);
      if (document.activeElement !== byId(btn)) bad.push(`${menu}: focus is not back on the button`);
    }
    return bad;
  } },
  "the Explorer fits the smallest width": { width: MIN_WIDTH, run: async () => {
    const bad = [];
    await load("a.zip");
    await view("explorer");
    const w = (q) => Math.round(document.querySelector(q).getBoundingClientRect().width);
    // the widths of the start, and sides that were dragged wide in a larger window
    for (const cols of [{ left: 280, right: 340 }, { left: 280, right: 700 }, { left: 700, right: 340 }]) {
      applyExCols(cols);
      const when = `${cols.left}/${cols.right}`;
      const right = Math.round(byId("ex-detail").getBoundingClientRect().right);
      if (right > innerWidth) bad.push(`${when}: details end at ${right} of ${innerWidth}`);
      if (w(".ex-reader") < 300) bad.push(`${when}: text is ${w(".ex-reader")} px wide`);
      if (w(".ex-tree") < 160 || w("#ex-detail") < 160) bad.push(`${when}: sides are ${w(".ex-tree")} and ${w("#ex-detail")} px wide`);
    }
    return bad;
  } },
  "the Explorer keeps the chosen widths where there is room": { width: 1360, run: async () => {
    await load("a.zip");
    await view("explorer");
    const got = [".ex-tree", "#ex-detail"].map((q) => document.querySelector(q).getBoundingClientRect().width).join();
    return got === "280,340" ? [] : ["sides are " + got];
  } },
  "the header stays whole at a zoom of 150 %": { width: Math.floor(MIN_WIDTH / 1.5), run: async () => {
    const bad = [];
    for (const e of document.querySelectorAll(".top button, .top label")) {
      const r = e.getBoundingClientRect();
      if (r.width && (r.left < 0 || r.right > innerWidth)) bad.push(`${e.id || e.dataset.view || e.textContent.trim()} at ${Math.round(r.left)}..${Math.round(r.right)} of ${innerWidth}`);
    }
    const h = document.querySelector(".top").getBoundingClientRect().height;
    if (h > 160) bad.push(`header is ${h} px high`);
    return bad;
  } },
  "Tab goes through the header in the order it is shown": { width: MIN_WIDTH, keys: true, run: async () => {
    // called after the Tab keys; MOCK.focus holds what had the focus
    const want = [...document.querySelectorAll(".top button, .top input")].filter((e) => !e.closest("[hidden]")).map((e) => e.id || e.dataset.view);
    const got = MOCK.focus.slice(0, want.length);
    const bad = got.join() === want.join() ? [] : [`Tab: ${got.join()} instead of ${want.join()}`];
    let last = null;
    for (const f of MOCK.focusAt.slice(0, want.length)) {
      if (last && !(f.top > last.bottom - 4 || f.left > last.left)) bad.push(`${f.name} is shown before ${last.name}`);
      last = f;
    }
    return bad;
  } },
  "a wide window keeps the header in one row": { width: 1360, run: async () => {
    const h = document.querySelector(".top").getBoundingClientRect().height;
    return h < 50 ? [] : [`header is ${h} px high`];
  } },
};

// ---------- Chrome over the DevTools protocol
class Page {
  static async open(port, url) {
    const r = await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: "PUT" });
    const p = new Page();
    p.target = await r.json();
    p.ws = new WebSocket(p.target.webSocketDebuggerUrl);
    p.id = 0; p.wait = new Map(); p.loaded = null;
    p.ws.onmessage = (m) => {
      const d = JSON.parse(m.data);
      if (d.id) { p.wait.get(d.id)(d); p.wait.delete(d.id); } else if (d.method === "Page.loadEventFired") p.loaded?.();
    };
    await new Promise((ok, no) => { p.ws.onopen = ok; p.ws.onerror = no; });
    await p.send("Page.enable");
    await p.send("Page.addScriptToEvaluateOnNewDocument", { source: `(${mock})(${JSON.stringify(PERMISSIONS)});(${helpers})();` });
    p.url = url;
    return p;
  }
  send(method, params = {}) {
    const id = ++this.id;
    return new Promise((ok, no) => {
      this.wait.set(id, (d) => (d.error ? no(new Error(`${method}: ${d.error.message}`)) : ok(d.result)));
      this.ws.send(JSON.stringify({ id, method, params }));
    });
  }
  async size(width) { await this.send("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: false }); }
  async load() {
    const done = new Promise((ok) => { this.loaded = ok; });
    await this.send("Page.navigate", { url: this.url });
    await done;
    await this.eval("tick(50)");
  }
  async eval(expression) {
    const r = await this.send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
    return r.result.value;
  }
  async close(port) { this.ws.close(); await fetch(`http://127.0.0.1:${port}/json/close/${this.target.id}`); }
}

const TYPES = { html: "text/html", css: "text/css", js: "text/javascript" };
const server = createServer((q, s) => {
  const name = q.url === "/" ? "index.html" : q.url.slice(1);
  if (!/^(index\.html|app\.css|app\.js)$/.test(name)) { s.writeHead(404).end(); return; }
  s.writeHead(200, { "content-type": TYPES[name.split(".").pop()] + "; charset=utf-8", "content-security-policy": CSP });
  s.end(readFileSync(join(APP, "ui", name)));
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const url = `http://127.0.0.1:${server.address().port}/`;
const profile = mkdtempSync(join(tmpdir(), "norn-ui-test-"));
const chrome = spawn(findChrome(), ["--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
  "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank"], { stdio: ["ignore", "ignore", "pipe"] });
let failed = 0, ran = 0;
try {
  const port = await new Promise((ok, no) => {
    let out = "";
    const late = setTimeout(() => no(new Error("Chrome did not start: " + out.slice(-400))), 30000);
    chrome.on("error", no);
    chrome.stderr.on("data", (d) => {
      out += d;
      const m = out.match(/DevTools listening on ws:\/\/[^:]+:(\d+)/);
      if (m) { clearTimeout(late); ok(Number(m[1])); }
    });
  });
  const word = process.argv[2] || "";
  for (const [name, t] of Object.entries(tests)) {
    if (!name.includes(word)) continue;
    ran++;
    const page = await Page.open(port, url);
    let faults;
    try {
      await page.size(t.width || 1360);
      await page.load();
      if (t.keys) {
        await page.eval(`(async () => { await load("a.zip"); document.activeElement.blur(); getSelection().collapse(document.body, 0);
          MOCK.focus = []; MOCK.focusAt = [];
          document.addEventListener("focusin", (e) => { const r = e.target.getBoundingClientRect(), name = e.target.id || e.target.dataset.view;
            MOCK.focus.push(name); MOCK.focusAt.push({ name, top: r.top, bottom: r.bottom, left: r.left }); }); })()`);
        for (let i = 0; i < 16; i++) for (const type of ["rawKeyDown", "keyUp"])
          await page.send("Input.dispatchKeyEvent", { type, key: "Tab", code: "Tab", windowsVirtualKeyCode: 9 });
      }
      faults = await page.eval(`(${t.run})()`);
      faults.push(...(await page.eval("MOCK.errors")));
    } catch (e) { faults = [String(e.message)]; }
    await page.close(port);
    if (faults.length) failed++;
    console.log(`${faults.length ? "FAIL" : "ok  "} ${name}`);
    for (const f of faults.slice(0, 12)) console.log("     " + f);
  }
} finally {
  const gone = new Promise((ok) => chrome.on("exit", ok));
  if (chrome.exitCode === null && chrome.kill()) await gone;
  server.close(); server.closeAllConnections();
  // helpers of Chrome may still write for a moment; a folder left behind is no fault of the window
  try { rmSync(profile, { recursive: true, force: true, maxRetries: 20, retryDelay: 200 }); } catch (e) { console.log(`(left behind: ${profile}, ${e.code})`); }
}
console.log(`${ran - failed} of ${ran} window tests passed`);
process.exitCode = failed || !ran ? 1 : 0;
