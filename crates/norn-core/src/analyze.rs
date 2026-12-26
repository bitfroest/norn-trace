//! The analysis pipeline: collect → parse → time → flows → rules/detectors → gaps.

use crate::assess::{self, boot_marker, Boots};
use crate::certainty::{self, Timed};
use crate::codes;
use crate::flows;
use crate::input::{self, FileKind};
use crate::mask::Masker;
use crate::model::{Account, Event, Flow, Gap, GapKind, Level, Severity, SourceInfo};
use crate::parse::{self, dsreg};
use crate::rules::{self, Rule};
use crate::timeline::{self, TimeJump, TzReport};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct Options {
    pub inputs: Vec<PathBuf>,
    pub rules_dir: Option<PathBuf>,
    /// Minutes east of UTC for logs without zone information.
    pub tz: Option<i32>,
    pub last_run: bool,
    pub etl: bool,
    /// Keep every line of every text log (max. 300000 per file); otherwise
    /// all lines of IME/PSADT sources, key lines of MSI logs and only
    /// warnings/errors of everything else.
    pub full_text: bool,
    /// Write every member of the package into this (new or empty) folder and
    /// keep it.
    pub keep_extracted: Option<PathBuf>,
    /// Keep the contents of all members for the Explorer view (in memory up to
    /// `mem_limit_mb`, beyond it in a temporary spill folder removed with the
    /// analysis). The CLI does not need them.
    pub extract: bool,
    /// Memory budget in MB for the Explorer contents and what the parsers wait
    /// for (one file at most a quarter of it). Default 512, environment `NORN_TRACE_MEM_LIMIT_MB`.
    pub mem_limit_mb: u64,
    /// Progress callback (window progress bar).
    pub progress: Option<crate::progress::Progress>,
    /// ETW schema tables (`norn-trace etw-dump` output of a Windows machine)
    /// for providers whose schema is neither embedded nor built in. Default:
    /// the paths in `NORN_TRACE_ETW_SCHEMAS` (separated like PATH).
    pub etw_schemas: Vec<PathBuf>,
    /// Names files (CSV/JSON id,name, e.g. a Graph export of
    /// deviceHealthScripts) for GUIDs whose name is not in the package.
    pub names: Vec<PathBuf>,
}

/// Default memory budget (MB), overridable with `NORN_TRACE_MEM_LIMIT_MB`.
pub fn default_mem_limit_mb() -> u64 {
    std::env::var("NORN_TRACE_MEM_LIMIT_MB")
        .ok()
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(512)
}

impl Default for Options {
    fn default() -> Self {
        Options {
            inputs: Vec::new(),
            rules_dir: None,
            tz: None,
            last_run: false,
            etl: true,
            full_text: false,
            keep_extracted: None,
            extract: true,
            mem_limit_mb: default_mem_limit_mb(),
            progress: None,
            etw_schemas: std::env::var_os("NORN_TRACE_ETW_SCHEMAS")
                .map(|v| std::env::split_paths(&v).collect())
                .unwrap_or_default(),
            names: Vec::new(),
        }
    }
}

/// A rule hit (before rendering).
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: usize,
    pub subject: Option<String>,
    pub events: Vec<usize>,
    pub count: usize,
    /// Severity in this package, where it differs from the one of the rule.
    pub rated: Option<Severity>,
    pub standing: crate::assess::Standing,
    /// What the hit means here, in a sentence.
    pub note: String,
    /// Why the entries cannot answer the question ("" if they can).
    pub unsure: String,
    /// How many of `events` were written during a shutdown of Windows.
    pub during_shutdown: usize,
    /// The last success of the same thing in the package, before or after.
    pub last_success: Option<usize>,
    /// The event that resolved it.
    pub proof: Option<usize>,
    /// How well this package supports the cause, where the lines decide it and
    /// not the rule.
    pub confidence: Option<crate::assess::Confidence>,
    /// Lines of a vaguer rule about the same thing: evidence, not counted.
    pub also: Vec<usize>,
    /// Rule of the more exact finding about the same failed attempts.
    pub under: Option<usize>,
    /// The hit it belongs to, see [`crate::installs`].
    pub belongs_to: Option<usize>,
    /// What it does to the device and whether it needs action.
    pub rating: Option<crate::action::Rating>,
    /// Pairs of a line of the finding and another entry whose order matters and
    /// cannot be told, see [`crate::certainty`].
    pub open_order: Vec<(usize, usize)>,
    /// The groups of a rule of the kind [`crate::together`].
    pub components: Vec<crate::together::Component>,
    /// The device, for a hit without entries that could tell it.
    pub device: Option<u32>,
}

impl Hit {
    pub fn new(rule: usize, subject: Option<String>, events: Vec<usize>, count: usize) -> Hit {
        Hit {
            rule,
            subject,
            events,
            count,
            rated: None,
            standing: Default::default(),
            note: String::new(),
            unsure: String::new(),
            during_shutdown: 0,
            last_success: None,
            proof: None,
            confidence: None,
            also: Vec::new(),
            under: None,
            belongs_to: None,
            rating: None,
            open_order: Vec::new(),
            components: Vec::new(),
            device: None,
        }
    }
    /// Every line of the finding: counted ones and those taken over.
    pub fn lines(&self) -> impl Iterator<Item = usize> + '_ {
        self.events.iter().chain(&self.also).copied()
    }
    pub fn severity(&self, rules: &[Rule]) -> Severity {
        self.rated.unwrap_or(rules[self.rule].def.severity)
    }
}

#[derive(Debug, Clone)]
pub struct Cluster {
    pub pattern: String,
    pub source: String,
    pub count: usize,
    pub first: usize,
    pub last: usize,
    pub codes: Vec<u32>,
}

/// An input nothing could be analysed of.
#[derive(Debug, Clone)]
pub struct NotAnalysed {
    pub input: String,
    pub reason: String,
}

pub struct Analysis {
    pub inputs: Vec<String>,
    /// Those of them that say nothing, with the reason.
    pub not_analysed: Vec<NotAnalysed>,
    /// Files in the others that could not be read, or not completely.
    pub incomplete_files: usize,
    pub events: Vec<Event>,
    pub flows: Vec<Flow>,
    pub subject: Vec<Option<String>>,
    pub names: BTreeMap<String, String>,
    pub rules: Vec<Rule>,
    pub hits: Vec<Hit>,
    pub clusters: Vec<Cluster>,
    pub gaps: Vec<Gap>,
    /// What the package has for each area of the analysis.
    pub areas: Vec<crate::areas::AreaLevel>,
    pub sources: Vec<SourceInfo>,
    /// Outputs of `dsregcmd /status`: file and content.
    pub dsreg: Vec<(String, dsreg::DsregState)>,
    /// Key facts of the package (host name, OS, IDs, user, period), unmasked.
    pub coords: Vec<crate::coords::Coord>,
    pub installed: Vec<(String, String)>,
    pub inventory: Vec<(String, String)>,
    pub masker: Masker,
    /// Secrets replaced in the texts that were read, per kind.
    pub secrets: crate::secrets::Hits,
    pub tz: TzReport,
    pub jumps: Vec<TimeJump>,
    pub dropped_dupes: usize,
    pub duration_ms: u128,
    pub last_run_from: Option<DateTime<Utc>>,
    pub archives: Vec<(String, String, usize)>,
    /// Every file of the unpacked package.
    pub tree: Vec<input::TreeEntry>,
    /// Per file of `tree`: its text was scanned and holds no secret.
    pub no_secrets: Vec<bool>,
    /// `--keep-extracted` folder (kept).
    pub workdir: Option<input::WorkDir>,
    /// Spill folder for members beyond the memory budget (removed on drop).
    pub spill: Option<input::WorkDir>,
    /// Explorer contents: bytes in memory, members spilled (count, bytes).
    pub held: u64,
    pub spilled: (usize, u64),
    /// Schemas embedded in the ETL files (for decoding single files later).
    pub etl_pool: crate::etw::SchemaPool,
    /// Source, first and last record of each event log, also of records that are
    /// not kept.
    pub log_spans: Vec<(String, DateTime<Utc>, DateTime<Utc>)>,
    /// App deployment state (MDM/IME registry).
    pub apps: Vec<crate::state::AppState>,
    /// OS/patch facts.
    pub os: Vec<crate::state::OsFact>,
    /// Intune Remediations (HealthScripts) per policy GUID.
    pub remediations: Vec<crate::remediations::Remediation>,
    /// Patch My PC client logs (detection checks, ScriptRunner, install logs).
    pub pmpc: crate::pmpc::Pmpc,
    /// Whether the device waits for a restart.
    pub restarts: crate::restarts::Restarts,
    /// Per hit what the entries say about the hypotheses of its rule.
    pub judged: Vec<Option<crate::evidence::Judged>>,
    /// Per hit and step of its rule the entries that answer it.
    pub answering: Vec<Vec<crate::advice::Entries>>,
    /// Settings of the device that answer a step.
    pub facts: crate::advice::facts::Facts,
    /// What the package says in two ways.
    pub contradictions: Vec<crate::contradict::Found>,
    /// Questions several sources answer, and which one is followed.
    pub answers: Vec<crate::questions::Answer>,
    /// The devices the package is of, see [`Event::device`].
    pub devices: crate::devices::Devices,
    /// The same steps in the same order in several attempts.
    pub chains: Vec<crate::chains::Found>,
}

impl Analysis {
    /// Text of file `id` of the tree without its secrets. Scanned only when the
    /// scan while reading the package found one, or did not see these bytes.
    pub(crate) fn clean_file_text(&self, id: usize, text: String) -> String {
        if self.no_secrets.get(id).copied().unwrap_or(false) {
            return text;
        }
        crate::secrets::clean_text(text).0
    }

    pub fn rule(&self, h: &Hit) -> &Rule {
        &self.rules[h.rule]
    }
    pub fn name_of(&self, id: &str) -> Option<&String> {
        self.names.get(id)
    }
    pub fn subject_label(&self, id: &str) -> String {
        match self.names.get(id) {
            Some(n) => format!("{n} ({id})"),
            None => match self.remediations.iter().find(|r| r.id == id) {
                Some(r) => format!("{} ({id})", r.label()),
                None => {
                    let flow = self.flows.iter().find(|f| f.id == id);
                    match flow.and_then(|f| Some((f, f.hint.as_ref()?))) {
                        Some((f, h)) => {
                            let kind = if f.kind == "script" { "Script" } else { "App" };
                            let short = crate::remediations::short(id);
                            format!("{kind} {short} · {} ({id})", h.text)
                        }
                        None => id.to_string(),
                    }
                }
            },
        }
    }
    /// Apply a names file (id → name) to apps, flows and remediations; names
    /// from the file win over names found in the logs.
    pub fn apply_names(&mut self, names: &BTreeMap<String, String>) {
        for (k, v) in names {
            self.names.insert(k.clone(), v.clone());
        }
        for f in self.flows.iter_mut() {
            if let Some(n) = names.get(&f.id) {
                f.name = Some(n.clone());
            }
            for x in f.relations.iter_mut() {
                if let Some(n) = names.get(&x.app) {
                    x.name = Some(n.clone());
                }
            }
        }
        crate::remediations::apply_names(&mut self.remediations, names);
    }
    pub fn count_severity(&self, s: Severity) -> usize {
        self.hits
            .iter()
            .filter(|h| h.severity(&self.rules) == s)
            .count()
    }
}

/// Memory of this process in MB: resident now and at its peak (Linux only).
fn memory_mb() -> Option<(u64, u64)> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb = |key: &str| {
        let line = status.lines().find_map(|l| l.strip_prefix(key))?;
        line.split_whitespace().next()?.parse::<u64>().ok()
    };
    Some((kb("VmRSS:")? / 1024, kb("VmHWM:")? / 1024))
}

fn phase(label: &str, t: &mut Instant) {
    if std::env::var_os("NORN_TRACE_TIMING").is_some() {
        let mem = memory_mb().map_or(String::new(), |(now, peak)| {
            format!(", {now} MB resident, peak {peak} MB")
        });
        eprintln!("[timing] {label}: {} ms{mem}", t.elapsed().as_millis());
    }
    *t = Instant::now();
}

/// What the package tells about apps and scripts whose name it does not have.
fn add_hints(
    flows: &mut [crate::model::Flow],
    events: &[Event],
    remediations: &[crate::remediations::Remediation],
) {
    let packages = flows::package_names(events);
    let scripts = crate::remediations::script_logs(events);
    let hint = |f: &mut crate::model::Flow| {
        let (text, source) = match f.kind.as_str() {
            "remediation" => {
                let own =
                    |x: &&crate::remediations::Remediation| x.id == f.id && x.device == f.device;
                let x = remediations.iter().find(own);
                (x.and_then(|x| x.script_log.as_ref()), "transcript")
            }
            "script" => (scripts.get(&f.id), "transcript"),
            _ => (packages.get(&f.id), "package log"),
        };
        f.hint = text.map(|t| crate::model::Hint {
            text: t.clone(),
            source: source.into(),
        });
    };
    for f in flows.iter_mut() {
        f.devices.values_mut().for_each(hint);
        hint(f);
    }
}

pub fn run(opts: &Options) -> Result<Analysis, String> {
    let started = Instant::now();
    let mut t = Instant::now();
    let rules = rules::load(opts.rules_dir.as_deref())?;
    let workdir = match &opts.keep_extracted {
        Some(p) => Some(input::WorkDir::keep_at(p)?),
        None => None,
    };
    let mut bundle = input::collect_into(
        &opts.inputs,
        opts.etl,
        workdir,
        opts.extract,
        input::MemLimits::from_total_mb(opts.mem_limit_mb),
        opts.progress.clone(),
    )?;
    let workdir = bundle.workdir.take();
    let spill = bundle.spill.take();
    let tree = std::mem::take(&mut bundle.tree);
    phase("collect", &mut t);
    crate::progress::report(&opts.progress, "schemas", 0, 1);
    let mut gaps = bundle.gaps.clone();
    for (w, label) in [
        (&workdir, "the --keep-extracted folder"),
        (&spill, "the spill folder"),
    ] {
        if let Some(e) = w
            .as_ref()
            .and_then(|w| w.first_error.as_ref().map(|e| (w.errors, e)))
        {
            gaps.push(Gap {
                kind: GapKind::Other,
                sources: Vec::new(),
                what: format!("{} files while writing to {label}", e.0),
                why: format!("not writable (e.g. {})", e.1),
                impact: "these files are missing from the Explorer view; the analysis itself is not affected".into(),
            });
        }
    }
    if std::env::var_os("NORN_TRACE_TIMING").is_some() {
        eprintln!(
            "[timing] explorer contents: {} MB in memory, {} files / {} MB spilled",
            bundle.held / 1_048_576,
            bundle.spilled.0,
            bundle.spilled.1 / 1_048_576
        );
    }
    let mut sources = Vec::new();
    let mut log_spans = Vec::new();
    let mut system_logs: Vec<crate::advice::facts::Span> = Vec::new();
    let mut all: Vec<Event> = Vec::new();
    let mut jumps = Vec::new();
    let mut installed: Vec<(String, String)> = Vec::new();
    let mut inventory = Vec::new();
    let mut literals: Vec<(String, String)> = Vec::new();
    let mut dsreg_out: Vec<(String, dsreg::DsregState)> = Vec::new();
    let mut dsreg_on: Vec<u32> = Vec::new();
    let mut facts = crate::coords::Facts::default();
    let mut secrets = crate::secrets::Hits::new();
    // the bytes of the text files without a secret; the tree shares them
    let mut clean = std::collections::HashSet::new();
    let mut signs = crate::together::Signs::default();
    let mut settings: Vec<crate::advice::facts::Noted> = Vec::new();
    let mut settings_on: Vec<u32> = Vec::new();
    let mut etl_count = 0usize;
    let mut etl_note = String::new();
    let mut etl_agg = EtlAggregate::default();
    let mut apps: Vec<crate::state::AppState> = Vec::new();
    let mut os: Vec<crate::state::OsFact> = Vec::new();
    // with the device
    let mut sidecar: Vec<(u32, parse::reg::RegValue)> = Vec::new();
    // names files are read first: a wrong path fails before the long parse
    let mut names_file: BTreeMap<String, String> = BTreeMap::new();
    for p in &opts.names {
        names_file.extend(crate::remediations::load_names(p)?);
    }

    // Schemas embedded in merged traces apply to every ETL file of the bundle.
    let mut pool = crate::etw::SchemaPool::default();
    if opts.etl {
        for f in (bundle.files.iter_mut()).filter(|f| f.kind == FileKind::Etl) {
            match f.content.bytes() {
                Ok(data) => pool.collect(&data),
                // without its schemas other files may miss a name: it stays lost,
                // even if it could be read again
                Err(why) => f.content = input::Content::Lost(why),
            }
        }
        for p in &opts.etw_schemas {
            let text = std::fs::read_to_string(p)
                .map_err(|e| format!("ETW schema table {}: {e}", p.display()))?;
            let (n, _) = pool.add_schema_table(&text);
            if n == 0 {
                return Err(format!(
                    "ETW schema table {}: no schemas found (expected `norn-trace etw-dump` output)",
                    p.display()
                ));
            }
        }
    }
    phase("etl-schemas", &mut t);
    let ctx = parse::Ctx {
        etl: opts.etl,
        full: opts.full_text,
        pool: &pool,
        rules: &rules,
    };
    crate::progress::report(&opts.progress, "parse", 0, bundle.files.len());
    // Where the bytes of a file are, taken while all of them are there. The tree
    // keeps its own until the end, so none of its addresses is given out again.
    let held: Vec<_> = (bundle.files.iter().map(|f| f.content.address())).collect();
    let mut held = held.into_iter();
    let parsed = parse_all(&mut bundle.files, &ctx, &opts.progress);
    phase("parse", &mut t);
    all.reserve_exact(parsed.iter().map(|p| p.events.len()).sum());
    let read: Vec<bool> = parsed.iter().map(parse::Parsed::says_something).collect();
    let failed: Vec<(String, String)> = (bundle.files.iter().zip(&parsed))
        .filter_map(|(f, p)| Some((f.path.clone(), p.why_nothing()?)))
        .collect();
    let mut not_analysed = Vec::new();
    // what belongs to such an input is not counted once more
    let mut named: BTreeSet<String> = BTreeSet::new();
    for i in &bundle.inputs {
        if let Some(reason) = i.not_analysed(&bundle, &read, &failed) {
            let input = i.path.clone();
            not_analysed.push(NotAnalysed { input, reason });
            named.extend(bundle.files[i.files.clone()].iter().map(|f| f.path.clone()));
            named.extend(bundle.gaps[i.gaps.clone()].iter().map(|g| g.what.clone()));
        }
    }
    // at most one gap per file: any other says more
    let mut cut_ends: Vec<Gap> = Vec::new();
    // what each file says about its device
    let mut named_by: Vec<Vec<crate::coords::Fact>> = vec![Vec::new(); bundle.files.len()];
    for (n, (f, mut p)) in bundle.files.iter().zip(parsed).enumerate() {
        let known = gaps.len();
        let (facts_before, events_before) = (facts.len(), all.len());
        let at = held.next().flatten();
        if p.secrets.is_empty() && !matches!(f.kind, FileKind::Evtx | FileKind::Etl) {
            clean.extend(at);
        }
        crate::secrets::add_hits(&mut secrets, std::mem::take(&mut p.secrets));
        signs.extend(n as u32, std::mem::take(&mut p.signs));
        settings.push(std::mem::take(&mut p.settings));
        settings_on.push(n as u32);
        if f.kind == FileKind::Etl {
            etl_count += 1;
            if let Some(st) = &p.etl {
                etl_agg.add(&f.path, st);
            }
            if let Some(e) = &p.error {
                if !opts.etl {
                    etl_note = e.clone();
                    sources.push(SourceInfo {
                        file: f.path.clone(),
                        source: parse::source_name(&f.path, f.kind),
                        first: None,
                        last: None,
                        kind: "etl".into(),
                        events: 0,
                        note: format!("{} KB, not decoded", f.size / 1024),
                        status: Some("not decoded".into()),
                    });
                    continue;
                }
            }
        }
        if let Some(err) = &p.error {
            gaps.push(Gap {
                kind: GapKind::Damaged,
                sources: vec![parse::source_name(&f.path, f.kind)],
                what: f.path.clone(),
                why: err.clone(),
                impact: "content is missing from the analysis".into(),
            });
        }
        if let Some(read) = p.resized {
            let cut = read < f.size;
            gaps.push(Gap {
                kind: if cut {
                    GapKind::Damaged
                } else {
                    GapKind::Other
                },
                sources: vec![parse::source_name(&f.path, f.kind)],
                what: f.path.clone(),
                why: format!(
                    "{} while the analysis ran: {read} bytes, {} when it began",
                    if cut { "cut short" } else { "written to" },
                    f.size
                ),
                impact: if cut {
                    "the part that is gone is missing from the analysis".into()
                } else {
                    "the file is analysed as it was when it was read, later than the others".into()
                },
            });
        }
        if p.undecoded > 0 {
            gaps.push(Gap {
                kind: GapKind::Damaged,
                sources: vec![parse::source_name(&f.path, f.kind)],
                what: f.path.clone(),
                why: format!("{} bytes not decodable", p.undecoded),
                impact: "this part of the file is missing from the analysis".into(),
            });
        }
        if let Some(ds) = p.dsreg.clone() {
            for (k, kind) in dsreg::SENSITIVE {
                if let Some(v) = ds.get(k) {
                    literals.push((kind.to_string(), v.to_string()));
                }
            }
            // shown with its output, without the address behind it
            literals.extend(ds.account_name().map(|a| ("account".into(), a.to_string())));
            facts.extend(crate::coords::from_dsreg(&ds));
            dsreg_out.push((f.path.clone(), ds));
            dsreg_on.push(n as u32);
        }
        if !p.reg.is_empty() {
            sidecar.extend(
                p.reg
                    .iter()
                    .filter(|v| v.key.contains("SideCarPolicies"))
                    .map(|v| (n as u32, v.clone())),
            );
            registry_facts(&p.reg, &f.path, &mut all, &mut installed);
            facts.extend(crate::coords::from_reg(&p.reg, &f.path));
        }
        facts.extend(p.facts.iter().cloned());
        apps.extend(p.apps.iter().map(|x| crate::state::AppState {
            device: n as u32,
            ..x.clone()
        }));
        os.extend(p.os.iter().cloned());
        inventory.extend(p.inventory.iter().cloned());
        jumps.extend(timeline::detect_jumps(&p.events));
        if p.corrupt > 0 {
            gaps.push(Gap {
                kind: GapKind::Damaged,
                sources: vec![parse::source_name(&f.path, f.kind)],
                what: f.path.clone(),
                // a lower bound: a block that cannot be opened counts once
                why: format!(
                    "{} part{} of the event log cannot be read (each a record or a whole block of records)",
                    p.corrupt,
                    if p.corrupt == 1 { "" } else { "s" }
                ),
                impact: "at least as many entries are missing from the analysis".into(),
            });
        }
        if let Some(cut) = p.cut.take().filter(|_| gaps.len() == known) {
            cut_ends.push(cut.gap(&f.path, parse::source_name(&f.path, f.kind)));
        }
        sources.push(SourceInfo {
            file: f.path.clone(),
            source: parse::source_name(&f.path, f.kind),
            first: None,
            last: None,
            kind: p.kind.clone(),
            events: p.events.len(),
            note: p.note.clone(),
            status: p.status.clone(),
        });
        if let Some((first, last)) = p.span {
            let name = parse::source_name(&f.path, f.kind);
            if name.starts_with("evtx:system") {
                system_logs.push((f.path.clone(), first, last));
            }
            log_spans.push((name, first, last));
        }
        all.extend(p.events);
        named_by[n].extend_from_slice(facts.since(facts_before));
        // the file for now, its device once all of them are known
        for e in &mut all[events_before..] {
            e.device = n as u32;
        }
    }

    let incomplete: BTreeSet<&str> = (gaps.iter())
        .filter(|g| matches!(g.kind, GapKind::Damaged | GapKind::NotRead))
        .map(|g| g.what.as_str())
        .filter(|&w| !named.contains(w))
        .collect();
    let incomplete_files = incomplete.len();

    // what a collector left out while building the package, and the offset of the
    // device it noted
    let mut stated = Vec::new();
    for (n, f) in bundle.files.iter().enumerate() {
        if f.kind == FileKind::Data && crate::collector::is_log(&f.path) {
            let text = crate::secrets::clean_text(crate::collector::text_of(f)).0;
            gaps.extend(crate::collector::gaps(&text));
            let at = crate::collector::offset(&text);
            stated.extend(at.map(|(local, offset_min)| timeline::Stated {
                root: crate::collector::root(&f.path).to_string(),
                // the file for now, as with the entries
                device: n as u32,
                local,
                offset_min,
                rule: None,
            }));
        }
    }
    // the collector names a file it cut itself, by its path in the package
    cut_ends.retain(|c| {
        let same = |g: &&Gap| {
            let above = c.what.strip_suffix(g.what.as_str());
            above.is_some_and(|x| x.is_empty() || x.ends_with('/'))
        };
        let mut cut = gaps.iter().filter(|g| g.kind == GapKind::Cut);
        cut.find(same).is_none()
    });
    gaps.extend(cut_ends);
    if bundle.skipped > 0 {
        let kinds: Vec<String> = bundle
            .skipped_ext
            .iter()
            .map(|(e, n)| match e.as_str() {
                "" => format!("others: {n}"),
                e => format!(".{e}: {n}"),
            })
            .collect();
        gaps.push(Gap {
            kind: GapKind::NotRead,
            sources: Vec::new(),
            what: format!("{} file(s) of a kind that is not read", bundle.skipped),
            why: format!(
                "neither a known log nor a known data format ({})",
                kinds.join(", ")
            ),
            impact: "nothing in them is part of the analysis; the Explorer lists them as \"other\""
                .into(),
        });
    }

    // what it knows about the device
    let roots = crate::collector::roots(&bundle.files);
    let mut noted: Vec<crate::restarts::Facts> = (roots.iter())
        .map(|root| crate::restarts::Facts {
            device: 0,
            root: root.clone(),
            file: None,
        })
        .collect();
    for (n, f) in bundle.files.iter().enumerate() {
        if roots
            .iter()
            .any(|r| crate::collector::is_system(&f.path, r))
        {
            let text = crate::secrets::clean_text(crate::collector::text_of(f)).0;
            let before = facts.len();
            facts.extend(crate::coords::from_system(&text));
            named_by[n].extend_from_slice(facts.since(before));
            if let Some(rule) = crate::zone::ZoneRule::read(&text) {
                let of = |s: &&mut timeline::Stated| crate::collector::is_system(&f.path, &s.root);
                // a rule that contradicts the noted offset is not the one of the device
                for s in stated.iter_mut().filter(of) {
                    s.rule = (rule.offset(s.local).fits(s.offset_min)).then(|| rule.clone());
                }
            }
            let made = (stated.iter()).find(|s| crate::collector::is_system(&f.path, &s.root));
            settings.push(crate::advice::facts::noted(&f.path, &text, made));
            settings_on.push(n as u32);
            let of =
                |p: &&mut crate::restarts::Facts| crate::collector::is_system(&f.path, &p.root);
            if let Some(p) = noted.iter_mut().find(of) {
                p.file = Some((f.path.clone(), text));
            }
        }
    }

    let mut devices = crate::devices::of(&bundle.files, &bundle.inputs, &named_by, &roots);
    for s in stated.iter_mut() {
        s.device = devices.of[s.device as usize];
    }
    for p in noted.iter_mut() {
        let own = |f: &crate::input::BundleFile| {
            crate::collector::is_log(&f.path) && crate::collector::root(&f.path) == p.root
        };
        let at = bundle.files.iter().position(own);
        p.device = at.map_or(0, |n| devices.of[n]);
    }
    let restarts = crate::restarts::Restarts {
        each: crate::restarts::pending_of_each(&noted, &stated),
        // the rest when the report is built
        ..Default::default()
    };
    drop(noted);
    for e in all.iter_mut() {
        e.device = devices.of[e.device as usize];
    }
    // two packages of one device have the same state: it is there once. One that is
    // different, because it changed in between, is an entry of its own
    let mut known: HashMap<String, usize> = HashMap::new();
    apps.retain_mut(|a| {
        let n = a.device as usize;
        let input = (bundle.inputs.iter()).position(|x| x.files.contains(&n));
        let input = input.unwrap_or_default();
        a.device = devices.of[n];
        let state = crate::state::AppState {
            file: String::new(),
            line: 0,
            ..a.clone()
        };
        *known.entry(format!("{state:?}")).or_insert(input) == input
    });
    drop(known);
    let on = sidecar.iter_mut().map(|x| &mut x.0).chain(&mut dsreg_on);
    let on = on.chain(&mut settings_on);
    on.for_each(|device| *device = devices.of[*device as usize]);
    signs.renumber(|n| devices.of[n as usize]);
    let mut scripts = Vec::new();
    for x in &bundle.inputs {
        let own = bundle.scripts[x.scripts.clone()].iter();
        scripts.extend(own.map(|s| (devices.beside(&bundle.files, x, &s.0), s)));
    }
    phase("collect results", &mut t);
    crate::progress::report(&opts.progress, "time", 0, 1);
    if etl_count > 0 && !etl_note.is_empty() {
        gaps.push(Gap {
            kind: GapKind::NotDecoded,
            sources: Vec::new(),
            what: format!("{etl_count} ETL files (e.g. Windows Update, DiagnosticLogCSP)"),
            why: etl_note,
            impact: "Windows Update/ETW activity is missing from the timeline".into(),
        });
    }
    gaps.extend(etl_agg.gaps());
    for (what, code) in &bundle.no_results {
        let expl = codes::db().explain(*code);
        let why = match expl.first() {
            Some(c) if !c.name.is_empty() => {
                format!("collection reported 0x{code:08X} ({}: {})", c.name, c.text)
            }
            Some(c) => format!("collection reported 0x{code:08X} ({})", c.text),
            None => format!("collection reported 0x{code:08X}"),
        };
        gaps.push(Gap {
            kind: GapKind::Missing,
            sources: Vec::new(),
            what: what.clone(),
            why,
            impact: "This source is missing from the diagnostics package (not present on the device or not readable).".into(),
        });
    }

    // time
    let unclear_dates = parse::msidate::resolve(&mut all, &bundle.mtimes, &devices.clocks());
    if !unclear_dates.is_empty() {
        gaps.push(Gap {
            kind: GapKind::Time,
            sources: Vec::new(),
            what: format!("Day and month of {} MSI log(s): {}", unclear_dates.len(), unclear_dates.join(", ")),
            why: "the start date can be read as month/day or day/month and nothing else in the package decides it; read as month/day".into(),
            impact: "these entries may be in the wrong place in the timeline".into(),
        });
    }
    let tz = timeline::resolve_utc(&mut all, opts.tz, &stated, &devices.clocks());
    let mut period: HashMap<&str, (DateTime<Utc>, DateTime<Utc>)> = HashMap::new();
    for (file, t) in all.iter().filter_map(|e| Some((e.file.as_str(), e.utc?))) {
        let p = period.entry(file).or_insert((t, t));
        *p = (p.0.min(t), p.1.max(t));
    }
    for s in sources.iter_mut() {
        if let Some((first, last)) = period.get(s.file.as_str()) {
            (s.first, s.last) = (Some(*first), Some(*last));
        }
    }
    drop(period);
    let several = devices.clocks().len() > 1;
    if tz.local_only && several {
        gaps.push(Gap {
            kind: GapKind::Time,
            sources: Vec::new(),
            what: "Time zone of the logs".into(),
            why: "no source of any device states a time zone; the times of each device are its own local time".into(),
            impact: "none within one device; entries of different devices may be off by hours against each other, and nothing says by how much".into(),
        });
    } else if tz.local_only {
        gaps.push(Gap {
            kind: GapKind::Time,
            sources: Vec::new(),
            what: "Time zone of the logs".into(),
            why: "no source of the package states a time zone; all times are the local time of the device".into(),
            impact: "none within this package; to compare with other sources in UTC set --tz +01:00 or similar".into(),
        });
    // of several devices the report names each one, see `report::zone_gaps`
    } else if tz.unknown_events > 0 && !several {
        gaps.push(Gap {
            kind: GapKind::Time,
            sources: Vec::new(),
            what: "Time zone of the text logs".into(),
            why: format!("{} entries without time zone and without a reference point in the package; treated as UTC", tz.unknown_events),
            impact: "offset to the event logs (UTC) may be off by hours; correct with --tz +01:00 or similar".into(),
        });
    }
    let (mut events, dropped_dupes) = timeline::merge(all);
    events.shrink_to_fit();
    let periods = periods(&events, &log_spans, &gaps);
    phase("time+merge", &mut t);
    crate::progress::report(&opts.progress, "rules", 0, 1);

    // future timestamps (relative to the newest evtx event of the device or now)
    for (f, collected) in future(&events, Utc::now()) {
        if let Some(l) = f.local {
            jumps.push(TimeJump {
                file: f.file.clone(),
                line: f.line,
                from: collected.naive_utc(),
                to: l,
            });
        }
    }

    // --last-run
    let mut last_run_from = None;
    if opts.last_run {
        let start_re = agent_start_re();
        // of each device: the last start of the agent and the last entry
        let mut last: BTreeMap<u32, [Option<DateTime<Utc>>; 2]> = BTreeMap::new();
        for e in events.iter() {
            let [start, end] = last.entry(e.device).or_default();
            *end = e.utc.max(*end);
            if e.source == "intunemanagementextension" && start_re.is_match(&e.message) {
                *start = e.utc.max(*start);
            }
        }
        let from = last.into_iter().filter_map(|(device, [start, end])| {
            Some((device, start.or(end.map(|t| t - Duration::hours(24)))?))
        });
        let from: BTreeMap<u32, DateTime<Utc>> = from.collect();
        if !from.is_empty() {
            let of = |e: &Event| from.get(&e.device).copied();
            events.retain(|e| e.utc.zip(of(e)).is_some_and(|(t, c)| t >= c));
            for (i, e) in events.iter_mut().enumerate() {
                e.idx = i;
            }
            // of several devices the first one
            last_run_from = from.into_values().min();
        }
    }

    // coordinates: period of the package and its name
    let input_names: Vec<String> = opts
        .inputs
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    facts.push(crate::coords::package_name(&input_names));
    let (first, last) = package_period(&events);
    let fmt = |t: DateTime<Utc>| t.format("%Y-%m-%d %H:%M:%S").to_string();
    facts.push(first.and_then(|t| crate::coords::Fact::new("first", 0, &fmt(t), "events")));
    facts.push(last.and_then(|t| crate::coords::Fact::new("last", 0, &fmt(t), "events")));
    facts.extend(crate::coords::collected(&stated, &input_names));
    for (k, v) in facts.sensitive().into_iter().chain(devices.literals()) {
        if !literals.iter().any(|(a, b)| *a == k && *b == v) {
            literals.push((k, v));
        }
    }
    let (hosts, accounts) = (facts.hosts(), facts.accounts());
    let mut coords = facts.resolve();
    if tz.local_only {
        for c in coords.iter_mut().filter(|c| c.key != "collected") {
            c.label = c.label.replace("(UTC)", "(local time)");
        }
    }

    // Patch My PC: computer/user accounts in the detection and runner logs
    let known: std::collections::HashSet<(String, String)> = literals.iter().cloned().collect();
    let more = crate::pmpc::sensitive(&events);
    literals.extend(more.into_iter().filter(|x| !known.contains(x)));
    // masking corpus
    let mut corpus: Vec<&str> = events.iter().map(|e| e.message.as_str()).collect();
    corpus.extend(settings.iter().flat_map(|n| n.texts()));
    let mut paths: Vec<String> = sources.iter().map(|s| s.file.clone()).collect();
    paths.extend(events.iter().map(|e| e.source.clone()));
    paths.sort();
    paths.dedup();
    // local input paths last: their folders (operator's profile, temp dir)
    // must not shift the placeholder numbers of the package
    paths.extend(input_names.iter().cloned());
    let masker = Masker::build_clean(corpus, paths.iter().map(|s| s.as_str()), &literals);
    phase("mask", &mut t);

    // flows
    let mut fr = flows::build(&events, tz.local_only);
    phase("flows", &mut t);

    // rules
    // before the rules: they can ask who ran a script
    let stored: Vec<_> = sidecar.iter().map(|(device, v)| (*device, v)).collect();
    let remediations = crate::remediations::build(&events, &stored, &scripts, &fr.names);
    flows::add_remediation_accounts(&mut fr.flows, &remediations);
    add_hints(&mut fr.flows, &events, &remediations);
    fr.accounts.add_remediations(&remediations);
    let (mut hits, unasked) = apply_rules(&rules, &events, &fr);
    crate::msi::split(&rules, &events, &mut hits);
    gaps.extend(account_gaps(&rules, &unasked));
    phase("rules", &mut t);
    crate::progress::report(&opts.progress, "rules", 2, 3);
    detectors(
        &rules,
        &events,
        &fr,
        &jumps,
        &dsreg_on
            .iter()
            .copied()
            .zip(dsreg_out.iter().map(|d| &d.1))
            .collect(),
        &mut hits,
    );
    crate::repeats::hits(&rules, &events, &fr.flows, tz.local_only, &mut hits);
    let pmpc = crate::pmpc::build(&events, &unclear_dates);
    pmpc_failures(&rules, &events, &pmpc, tz.local_only, &mut hits);
    crate::restarts::pending_hits(&rules, &restarts.each, &mut hits);
    phase("detectors", &mut t);
    remediation_hits(&rules, &events, &remediations, &mut hits);
    crate::repeats::remediation_hits(&rules, &events, &remediations, tz.local_only, &mut hits);
    link_windows(&rules, &events, &mut hits);
    let attempts = crate::installs::Attempts::of(&fr.flows, &events);
    crate::restarts::needed::hits(
        &rules,
        &events,
        &fr.flows,
        &fr.subject,
        &attempts,
        &mut hits,
    );
    crate::installs::part(&rules, &attempts, &mut hits);
    assess::assess(
        &rules,
        &events,
        &fr.flows,
        package_period(&events).1,
        tz.local_only,
        &settings_on
            .iter()
            .copied()
            .zip(&settings)
            .collect::<Vec<_>>(),
        &mut hits,
    );
    crate::msi::name_actions(&rules, &events, &mut hits);
    let end = package_period(&events).1;
    crate::together::hits(&rules, &events, &signs, end, &mut hits);
    hits.sort_by_key(|h| {
        let d = &rules[h.rule].def;
        (
            h.severity(&rules),
            h.standing.order(),
            std::cmp::Reverse(d.rank),
            std::cmp::Reverse(h.count),
        )
    });
    crate::installs::join(&rules, &attempts, &mut hits);
    crate::together::join(&rules, &mut hits);
    crate::action::apply(&rules, &attempts, &mut hits);
    crate::action::sort(&mut hits);
    phase("assessment", &mut t);
    let of_package = crate::evidence::Package {
        rules: &rules,
        events: &events,
        flows: &fr.flows,
        subject: &fr.subject,
        attempts: &attempts,
    };
    let judged = crate::evidence::judge(&of_package, &hits);
    let answering = crate::advice::entries(&of_package, &hits);
    let settings = crate::advice::facts::Facts::read(crate::advice::facts::Input {
        rules: &rules,
        hits: &hits,
        events: &events,
        flows: &fr.flows,
        noted: settings,
        collected: stated.len(),
        files: sources.iter().map(|s| s.file.as_str()).collect(),
        inputs: &opts.inputs,
        hosts,
        accounts,
        logs: system_logs,
        end,
        made: (stated.iter())
            .map(|s| s.local.and_utc() - Duration::minutes(s.offset_min.into()))
            .max(),
        mtimes: &bundle.mtimes,
    });
    phase("evidence", &mut t);

    let noise_hit: std::collections::HashSet<usize> = hits
        .iter()
        .filter(|h| h.severity(&rules) == Severity::Noise)
        .flat_map(|h| h.events.iter().copied())
        .collect();
    let clusters = error_clusters(&events, &rules, &noise_hit);
    phase("clusters", &mut t);

    // expected sources; dsregcmd counts by its content, not by the file name
    let names: Vec<&str> = sources
        .iter()
        .map(|s| s.source.as_str())
        .filter(|s| *s != "dsregcmd")
        .chain((!dsreg_out.is_empty()).then_some("dsregcmd"))
        .collect();
    // a log that begins late is the normal case (rotation) and no gap; one that
    // ends early is
    gaps.extend(periods.end_early);
    let mut areas = crate::areas::db().levels(&names, &gaps);
    crate::areas::db().note(&mut areas, &periods.start_late);
    gaps.extend(crate::areas::db().missing(&names));

    // product names of the MSI apps from the MsiInstaller events
    let names_by_code = crate::state::msi_names(&events);
    for a in apps.iter_mut() {
        if let Some(n) = names_by_code.get(&crate::state::guid_key(&a.id)) {
            a.name = n.clone();
        }
        let id = crate::state::guid_key(&a.id);
        if a.name.is_empty() {
            a.name = fr.names.get(&id).cloned().unwrap_or_default();
        }
        let flow = fr.flows.iter().find(|f| f.id == id);
        if let Some(f) = flow.and_then(|f| f.on(a.device)) {
            let last = flows::last_result(f).and_then(|s| s.time.as_deref());
            a.log_state = format!("{} ({})", f.outcome, last.unwrap_or("no time"));
        }
    }
    crate::attempts::join_stored(&mut fr.flows, &mut apps);
    flows::rate(&mut fr.flows, package_period(&events).1);
    let contradictions = crate::contradict::find(&rules, &events, &fr.flows, &apps, &hits);
    let answers = crate::questions::answers(&crate::questions::Input {
        events: &events,
        flows: &fr.flows,
        subject: &fr.subject,
        attempts: &attempts,
        apps: &apps,
        dsreg: &dsreg_out,
        dsreg_on: &dsreg_on,
        stated: &stated,
        pending: &restarts.each,
        contradictions: &contradictions,
    });
    phase("states", &mut t);
    let folders = bundle
        .inputs
        .iter()
        .filter(|x| x.folder && !x.label.is_empty());
    let folders: Vec<String> = folders.map(|x| x.label.clone()).collect();
    let chains = crate::chains::find(&crate::chains::Input {
        rules: &rules,
        events: &events,
        hits: &hits,
        flows: &fr.flows,
        subject: &fr.subject,
        attempts: &attempts,
        folders: &folders,
    });
    phase("chains", &mut t);
    crate::progress::report(&opts.progress, "done", 1, 1);
    // read again later: it may be another text then, and has no address
    let no_secrets =
        |t: &input::TreeEntry| t.content.address().is_some_and(|at| clean.contains(&at));
    let flows = flows::of_each_device(fr.flows, package_period(&events).1);
    let mut analysis = Analysis {
        no_secrets: tree.iter().map(no_secrets).collect(),
        inputs: opts
            .inputs
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        not_analysed,
        incomplete_files,
        events,
        flows,
        subject: fr.subject,
        names: fr.names,
        rules,
        hits,
        clusters,
        gaps: {
            // one kind after the other; within a kind the order they were found in
            gaps.sort_by_key(|g| g.kind);
            gaps
        },
        areas,
        sources,
        dsreg: dsreg_out,
        coords,
        installed,
        inventory,
        masker,
        secrets,
        tz,
        jumps,
        dropped_dupes,
        duration_ms: started.elapsed().as_millis(),
        last_run_from,
        archives: bundle.archives,
        tree,
        workdir,
        spill,
        held: bundle.held,
        spilled: bundle.spilled,
        etl_pool: pool,
        log_spans,
        apps,
        os,
        remediations,
        pmpc,
        restarts,
        judged,
        answering,
        facts: settings,
        contradictions,
        answers,
        devices,
        chains,
    };
    if !names_file.is_empty() {
        analysis.apply_names(&names_file);
    }
    Ok(analysis)
}

/// Events, files, first and last time of one undecoded provider.
type UndecodedStat = (usize, usize, Option<i64>, Option<i64>);

/// ETL statistics over all files, for the gap list.
#[derive(Default)]
struct EtlAggregate {
    /// (provider, kind) -> (events, files, first, last)
    undecoded: BTreeMap<(String, &'static str), UndecodedStat>,
    raw: BTreeMap<String, usize>,
    raw_files: usize,
    compressed: Vec<String>,
    /// kind -> files with undecodable events of that kind
    undecoded_files: BTreeMap<&'static str, std::collections::BTreeSet<String>>,
}

impl EtlAggregate {
    fn add(&mut self, file: &str, st: &crate::etw::FileStats) {
        use crate::etw::Kind;
        let wpp = st.count(Kind::Wpp);
        let classic = st.count(Kind::Classic);
        for (prov, n) in &st.undecoded_providers {
            let kind = if wpp >= classic { "WPP" } else { "MOF" };
            self.undecoded_files
                .entry(kind)
                .or_default()
                .insert(file.to_string());
            let e = self
                .undecoded
                .entry((prov.clone(), kind))
                .or_insert((0, 0, None, None));
            e.0 += n;
            e.1 += 1;
            e.2 = match (e.2, st.first) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            e.3 = match (e.3, st.last) {
                (Some(a), Some(b)) => Some(a.max(b)),
                (a, b) => a.or(b),
            };
        }
        if st.count(Kind::ManifestRaw) > 0 {
            self.raw_files += 1;
            *self
                .raw
                .entry(file.rsplit('/').next().unwrap_or(file).to_string())
                .or_default() += st.count(Kind::ManifestRaw);
        }
        if st.compressed_buffers > 0 {
            self.compressed.push(file.to_string());
        }
    }

    fn gaps(&self) -> Vec<Gap> {
        let mut out = Vec::new();
        let fmt = |t: Option<i64>| {
            t.and_then(crate::etw::filetime_utc)
                .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
                .unwrap_or_else(|| "?".into())
        };
        // one gap per kind; the providers with the most events are named
        const NAMED: usize = 10;
        for kind in ["WPP", "MOF"] {
            let mut provs: Vec<(&String, &UndecodedStat)> = self
                .undecoded
                .iter()
                .filter(|((_, k), _)| *k == kind)
                .map(|((p, _), v)| (p, v))
                .collect();
            if provs.is_empty() {
                continue;
            }
            provs.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(b.0)));
            let total: usize = provs.iter().map(|p| p.1 .0).sum();
            let first = provs.iter().filter_map(|p| p.1 .2).min();
            let last = provs.iter().filter_map(|p| p.1 .3).max();
            let files = self.undecoded_files.get(kind).map_or(0, |f| f.len());
            let mut list: Vec<String> = provs
                .iter()
                .take(NAMED)
                .map(|(p, (n, f, a, b))| {
                    format!("{p}: {n} in {f} file(s), {} to {}", fmt(*a), fmt(*b))
                })
                .collect();
            if provs.len() > NAMED {
                list.push(format!("and {} more providers", provs.len() - NAMED));
            }
            out.push(Gap {
                kind: GapKind::NotDecoded,
                sources: Vec::new(),
                what: format!(
                    "{total} {kind} events from {} provider(s) in {files} ETL file(s), {} to {} — {}",
                    provs.len(),
                    fmt(first),
                    fmt(last),
                    list.join("; ")
                ),
                why: if kind == "WPP" {
                    "WPP events need the vendor's TMF/PDB format files; without them only provider, time and count are known".into()
                } else {
                    "classic MOF events without class description; content not decodable".into()
                },
                impact: "content of these events is missing from timeline and rules".into(),
            });
        }
        if !self.raw.is_empty() {
            let total: usize = self.raw.values().sum();
            out.push(Gap {
                kind: GapKind::NotDecoded,
                sources: Vec::new(),
                what: format!("{total} manifest events without schema in {} ETL file(s)", self.raw_files),
                why: "no schema for these providers/event IDs, neither in the package nor in the built-in templates".into(),
                impact: "only provider, event ID, level and raw fields (strings/numbers guessed) available".into(),
            });
        }
        for f in &self.compressed {
            out.push(Gap {
                kind: GapKind::NotDecoded,
                sources: vec![parse::source_name(f, FileKind::Etl)],
                what: f.clone(),
                why: "ETL with compressed buffers (compressed mode) is not decoded".into(),
                impact: "events in these buffers are missing".into(),
            });
        }
        out
    }
}

/// First and last UTC time of the package. Events whose time zone is unknown
/// only count when no event has a known time zone.
pub(crate) fn package_period(events: &[Event]) -> (Option<DateTime<Utc>>, Option<DateTime<Utc>>) {
    let known = || {
        events
            .iter()
            .filter(|e| e.tz != crate::model::TzBasis::Unknown)
            .filter_map(|e| e.utc)
    };
    if known().next().is_some() {
        (known().min(), known().max())
    } else {
        let all = || events.iter().filter_map(|e| e.utc);
        (all().min(), all().max())
    }
}

/// The logs that are written all the time and do not cover the period of the
/// others. `logs`: event logs with their oldest and newest record (not every
/// record becomes an event). Text logs without a known time zone are left out.
fn periods(
    events: &[Event],
    logs: &[(String, DateTime<Utc>, DateTime<Utc>)],
    gaps: &[Gap],
) -> crate::areas::Periods {
    use crate::areas::Span;
    let db = crate::areas::db();
    let mut asked: HashMap<&str, bool> = HashMap::new();
    // per file; None: a time of it is not certain
    let mut files: HashMap<&str, Option<Span>> = HashMap::new();
    for e in events.iter().filter(|e| !e.source.starts_with("evtx:")) {
        let source = e.source.as_str();
        if !*asked
            .entry(source)
            .or_insert_with(|| db.is_continuous(source))
        {
            continue;
        }
        let Some(t) = e.utc else { continue };
        let span = files.entry(&e.file).or_insert(Some(Span {
            source,
            first: t,
            last: t,
        }));
        if e.tz == crate::model::TzBasis::Unknown {
            *span = None;
        }
        if let Some(s) = span {
            (s.first, s.last) = (s.first.min(t), s.last.max(t));
        }
    }
    let mut spans: Vec<Span> = files.into_values().flatten().collect();
    spans.extend(logs.iter().map(|(source, first, last)| Span {
        source,
        first: *first,
        last: *last,
    }));
    db.periods(&spans, gaps)
}

/// The first entry of each device that is more than two days after the newest one of
/// its event logs (without any: after `now`), and that time.
fn future(events: &[Event], now: DateTime<Utc>) -> Vec<(&Event, DateTime<Utc>)> {
    let mut newest: BTreeMap<u32, DateTime<Utc>> = BTreeMap::new();
    for e in events.iter().filter(|e| e.source.starts_with("evtx:")) {
        let Some(t) = e.utc else { continue };
        let last = newest.entry(e.device).or_insert(t);
        *last = t.max(*last);
    }
    let mut out: BTreeMap<u32, (&Event, DateTime<Utc>)> = BTreeMap::new();
    for e in events {
        let last = *newest.get(&e.device).unwrap_or(&now);
        if e.utc.is_some_and(|t| t > last + Duration::days(2)) {
            out.entry(e.device).or_insert((e, last));
        }
    }
    out.into_values().collect()
}

fn agent_start_re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"Agent Started in OnStart").unwrap())
}

/// Registry: installed software (Uninstall keys) and IME Win32 app state messages with error codes.
fn registry_facts(
    vals: &[parse::reg::RegValue],
    file: &str,
    events: &mut Vec<Event>,
    installed: &mut Vec<(String, String)>,
) {
    static R: OnceLock<Regex> = OnceLock::new();
    let app_re = R.get_or_init(|| {
        Regex::new(r"(?i)\\Win32Apps\\[^\\]+\\([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})_(\d+)\\(EnforcementStateMessage|ComplianceStateMessage)$").unwrap()
    });
    let mut cur_key = "";
    let mut name = String::new();
    let mut version = String::new();
    for v in vals {
        if v.key != cur_key {
            if !name.is_empty() {
                installed.push((name.clone(), version.clone()));
            }
            name.clear();
            version.clear();
            cur_key = &v.key;
        }
        if v.key.to_ascii_lowercase().contains("\\uninstall\\") {
            if v.name == "DisplayName" {
                name = v.value.clone();
            } else if v.name == "DisplayVersion" {
                version = v.value.clone();
            }
        }
        if let Some(c) = app_re.captures(&v.key) {
            if v.name == c[3]
                && (v.value.contains("\"ErrorCode\":-")
                    || v.value.contains("\"ErrorCode\":")
                        && !v.value.contains("\"ErrorCode\":0")
                        && !v.value.contains("\"ErrorCode\":null"))
            {
                let mut e = Event::new(
                    "registry",
                    file,
                    0,
                    format!(
                        "[IME-Registry] App {} (Revision {}) {}: {}",
                        c[1].to_lowercase(),
                        &c[2],
                        &c[3],
                        v.value
                    ),
                );
                e.level = Level::Warning;
                events.push(e);
            }
        }
    }
    if !name.is_empty() {
        installed.push((name, version));
    }
    installed.sort();
    installed.dedup();
}

/// Parse all files on a small worker pool; results keep input order. The bytes
/// of a file are released then, except those of the notes of a collector; what
/// the Explorer holds stays in the tree.
fn parse_all(
    files: &mut [crate::input::BundleFile],
    ctx: &parse::Ctx,
    progress: &Option<crate::progress::Progress>,
) -> Vec<parse::Parsed> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 4)
        .min(files.len().max(1));
    let next = AtomicUsize::new(0);
    let finished = AtomicUsize::new(0);
    let contents: Vec<Mutex<input::Content>> = (files.iter_mut())
        .map(|f| Mutex::new(std::mem::take(&mut f.content)))
        .collect();
    let list = &*files;
    let out: Mutex<Vec<Option<parse::Parsed>>> =
        Mutex::new((0..files.len()).map(|_| None).collect());
    std::thread::scope(|sc| {
        for _ in 0..workers {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= list.len() {
                    break;
                }
                let content = std::mem::take(&mut *contents[i].lock().expect("contents"));
                let on_disk = content.disk().is_some();
                let mut p = match content.bytes() {
                    Ok(data) => {
                        let read = data.len() as u64;
                        drop(content);
                        if crate::collector::is_note(&list[i].path) {
                            let note = input::Content::Mem(data.clone());
                            *contents[i].lock().expect("contents") = note;
                        }
                        parse::Parsed {
                            resized: (on_disk && read != list[i].size).then_some(read),
                            ..parse::parse_file(&list[i], data, ctx)
                        }
                    }
                    // not to be read (--no-etl)
                    Err(_) if matches!(content, input::Content::None) => {
                        parse::parse_file(&list[i], Default::default(), ctx)
                    }
                    Err(why) => parse::unread(&list[i], why),
                };
                // most lines of a text log are not kept, their room was
                p.events.shrink_to_fit();
                out.lock().expect("parse results")[i] = Some(p);
                let n = finished.fetch_add(1, Ordering::Relaxed) + 1;
                crate::progress::report(progress, "parse", n, list.len());
            });
        }
    });
    for (f, content) in files.iter_mut().zip(contents) {
        f.content = content.into_inner().expect("contents");
    }
    out.into_inner()
        .expect("parse results")
        .into_iter()
        .map(|p| p.unwrap_or_default())
        .collect()
}

/// Lines a rule would have hit if the package said who ran them.
fn account_gaps(rules: &[Rule], unasked: &BTreeMap<usize, usize>) -> Vec<Gap> {
    unasked
        .iter()
        .map(|(ri, n)| {
            let r = &rules[*ri];
            Gap {
                kind: GapKind::Other,
                sources: Vec::new(),
                what: format!(
                    "{n} line{} of rule {}",
                    if *n == 1 { "" } else { "s" },
                    r.def.id
                ),
                why: format!(
                    "the rule asks for the context \"{}\", which the package does not state for them",
                    r.asks().map_or("", |a| a.as_str())
                ),
                impact: "not counted as hits of this rule".into(),
            }
        })
        .collect()
}

/// The hits, and per rule the number of lines left out because the package
/// does not say who ran them.
fn apply_rules(
    rules: &[Rule],
    events: &[Event],
    fr: &flows::FlowResult,
) -> (Vec<Hit>, BTreeMap<usize, usize>) {
    let subject = &fr.subject;
    let mut unasked = BTreeMap::new();
    let line_rules: Vec<usize> = (0..rules.len())
        .filter(|i| !rules[*i].is_detector())
        .collect();
    // Rules applicable per source (source filters are evaluated once per
    // distinct source); each rule regex then runs with its own literal
    // prefilter, which is much faster than one big Unicode RegexSet.
    let mut by_source: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut map: HashMap<(usize, Option<String>), Hit> = HashMap::new();
    for e in events {
        let applicable = by_source.entry(e.source.as_str()).or_insert_with(|| {
            line_rules
                .iter()
                .copied()
                .filter(|&ri| rules[ri].source_ok(&e.source))
                .collect()
        });
        for &ri in applicable.iter() {
            if !rules[ri].matches(e) {
                continue;
            }
            if let Some(ask) = rules[ri].asks() {
                match fr.accounts.get(e.idx).and_then(|x| ask.holds(x)) {
                    Some(true) => {}
                    Some(false) => continue,
                    None => {
                        *unasked.entry(ri).or_insert(0) += 1;
                        continue;
                    }
                }
            }
            let own = rules[ri]
                .subject_re
                .as_ref()
                .and_then(|r| r.captures(&e.message))
                .and_then(|c| c.get(1).map(|m| m.as_str().to_string()));
            let subj = own.or_else(|| {
                subject
                    .get(e.idx)
                    .cloned()
                    .flatten()
                    .or_else(|| registry_subject(e))
            });
            let h = map
                .entry((ri, subj.clone()))
                .or_insert_with(|| Hit::new(ri, subj, Vec::new(), 0));
            h.count += 1;
            h.events.push(e.idx);
        }
    }
    let mut hits: Vec<Hit> = map.into_values().collect();
    // the order of the log, not of the map
    hits.sort_by_key(|h| (h.events.first().copied(), h.rule));
    (hits, unasked)
}

fn registry_subject(e: &Event) -> Option<String> {
    if e.source != "registry" {
        return None;
    }
    e.message.split_whitespace().nth(2).map(|s| s.to_string())
}

/// Findings of the remediations and of the script error streams.
pub(crate) fn remediation_hits(
    rules: &[Rule],
    events: &[Event],
    list: &[crate::remediations::Remediation],
    hits: &mut Vec<Hit>,
) {
    for (det, subject, ev) in crate::remediations::detector_hits(events, list) {
        let Some(rule) = rule_index(rules, det) else {
            continue;
        };
        let on = |ev: &[usize]| ev.first().map(|&i| events[i].device);
        let device = on(&ev);
        let last = list
            .iter()
            .find(|r| subject.as_deref() == Some(r.id.as_str()) && Some(r.device) == device);
        // a remediation with a finding of its own: one finding per script
        if det == "script_stderr" && subject.is_some() {
            let own = hits
                .iter_mut()
                .filter(|h| h.subject == subject && on(&h.events) == device)
                .find(|h| covers_stderr(rules, h, &ev));
            if let Some(h) = own {
                if h.note.is_empty() {
                    h.note = rules[h.rule].def.reason.clone();
                }
                let text = match ev.len() {
                    1 => "AgentExecutor.log has 1 entry with error output of its scripts.".into(),
                    n => format!(
                        "AgentExecutor.log has {n} entries with error output of its scripts."
                    ),
                };
                assess::push_note(h, &text);
                h.also = ev;
                continue;
            }
        }
        let n = ev.len();
        let mut h = Hit::new(rule, subject, ev, n);
        if let ("remediation_failed" | "remediation_script_error", Some(r)) = (det, last) {
            if !r.reason.is_empty() {
                h.note = format!("Last run: {}", r.reason);
                if !h.note.ends_with(['.', '!', '?']) {
                    h.note.push('.');
                }
            }
        }
        // earlier failures are over only if the last run was good, not if it
        // failed in another way
        if let ("remediation_failed_before", Some(r)) = (det, last) {
            if matches!(r.state.as_str(), "compliant" | "remediated") {
                h.standing = crate::assess::Standing::Resolved;
                h.proof = r
                    .run_list
                    .iter()
                    .rev()
                    .find(|x| x.state == r.state)
                    .and_then(|x| x.evidence);
                h.last_success = h.proof;
                if let (Some(&failed), Some(good)) = (h.events.last(), h.proof) {
                    certainty::rest_on(events, &mut h, &[(failed, good)]);
                }
            }
        }
        hits.push(h);
    }
}

/// Does this finding of a remediation say more about its scripts than their
/// error output `ev` alone? Failures that are over only up to the good run.
fn covers_stderr(rules: &[Rule], h: &Hit, ev: &[usize]) -> bool {
    match rules[h.rule].def.detector.as_deref() {
        Some("remediation_failed" | "remediation_script_error") => true,
        Some("remediation_failed_before") => {
            h.proof.is_some_and(|good| ev.iter().all(|&i| i < good))
        }
        _ => false,
    }
}

fn rule_index(rules: &[Rule], detector: &str) -> Option<usize> {
    rules
        .iter()
        .position(|r| r.def.detector.as_deref() == Some(detector))
}

/// Failed Patch My PC installations: a warning, or context when a later
/// installation succeeded or the app was found again.
pub(crate) fn pmpc_failures(
    rules: &[Rule],
    events: &[Event],
    p: &crate::pmpc::Pmpc,
    local_only: bool,
    hits: &mut Vec<Hit>,
) {
    let time = |i: usize| {
        events
            .get(i)
            .and_then(|e| e.time_text(local_only))
            .unwrap_or_else(|| "?".into())
    };
    for r in p.runs.iter().filter(|r| r.failed) {
        let detector = if r.resolved {
            "pmpc_install_failed_resolved"
        } else {
            "pmpc_install_failed"
        };
        let Some(rule) = rule_index(rules, detector) else {
            continue;
        };
        let code = r.install_exit.or(r.runner_exit).unwrap_or_default();
        let mut subject = format!("{}: exit {code} on {}", r.label(), time(r.end_event));
        if r.gone_after {
            subject.push_str("; previous version no longer detected afterwards");
            if let Some(b) = r.back_event {
                subject.push_str(&format!(" (until {})", time(b)));
            }
        }
        let mut ev = vec![r.event, r.end_event];
        ev.extend(r.back_event);
        ev.dedup();
        let mut h = Hit::new(rule, Some(subject), ev, 1);
        if r.resolved {
            h.standing = crate::assess::Standing::Resolved;
            h.proof = r.back_event;
            h.last_success = r.back_event;
            if let Some(back) = r.back_event {
                certainty::rest_on(events, &mut h, &[(r.end_event, back)]);
            }
        }
        hits.push(h);
    }
}

/// What the output of dsregcmd on this device says.
fn dsreg_hits(
    rules: &[Rule],
    events: &[Event],
    fr: &flows::FlowResult,
    device: u32,
    d: &dsreg::DsregState,
    hits: &mut Vec<Hit>,
) {
    let mut add = |detector: &str, soft: Option<(String, &str)>| {
        let Some(rule) = rule_index(rules, detector) else {
            return;
        };
        let mut h = Hit::new(rule, None, Vec::new(), 1);
        h.device = Some(device);
        if let Some((note, unsure)) = soft {
            h.rated = Some(Severity::Context);
            h.note = note;
            h.unsure = unsure.into();
        }
        hits.push(h);
    };
    let no = |k: &str| d.get(k).is_some_and(|v| v.eq_ignore_ascii_case("NO"));
    if no("AzureAdJoined") {
        add("dsreg_not_joined", None);
    }
    if no("AzureAdPrt") {
        // The user part describes the account that ran the command.
        let who = match d.execution().account == Account::System {
            true => Some("the computer account"),
            false => d.local_account().then_some("a local account of the device"),
        };
        let note = |who| {
            format!("dsregcmd ran as {who}, which never has a PRT. This says nothing about the signed-in user.")
        };
        const UNSURE: &str = "Only an output made as the signed-in Entra user can show the PRT.";
        add("dsreg_no_prt", who.map(|who| (note(who), UNSURE)));
    }
    if d.get("AzureAdJoined").is_some() && d.get("MdmUrl").is_none_or(|v| v.is_empty()) {
        let syncs = events.iter().any(|e| {
            e.device == device
                && e.source.contains("devicemanagement-enterprise")
                && e.thread == "209"
                && e.message.contains("HRESULT=0x0")
        });
        let why = match syncs {
            true => Some("its MDM sync ends without error"),
            false => (fr.flows.iter().any(|f| f.on(device).is_some()))
                .then_some("it receives apps from Intune"),
        };
        let note = |why| {
            format!("The device is managed all the same: {why}. The empty MdmUrl only concerns the automatic enrollment of this account.")
        };
        add("dsreg_no_mdm", why.map(|why| (note(why), "")));
    }
}

fn detectors(
    rules: &[Rule],
    events: &[Event],
    fr: &flows::FlowResult,
    jumps: &[TimeJump],
    // the last output of each device
    ds: &BTreeMap<u32, &dsreg::DsregState>,
    hits: &mut Vec<Hit>,
) {
    let boots = events.iter().filter(|e| boot_marker(e)).map(|e| e.idx);
    let restarts: Vec<Timed> = (fr.agent_starts.iter().copied().chain(boots))
        .filter_map(|i| Some((events.get(i)?.utc?, i)))
        .collect();
    // a restart in that time whose order with each of these entries is certain
    let sure =
        |restarts: &[Timed], ends: &[usize], from: DateTime<Utc>, to: Option<DateTime<Utc>>| {
            let told = |r: &Event| !ends.iter().any(|&e| certainty::open_order(&events[e], r));
            let mut within = (restarts.iter()).filter(|r| r.0 > from && to.is_none_or(|t| r.0 < t));
            within.any(|r| told(&events[r.1]))
        };
    // `sure`: another entry settles the order of these
    let mut add = |det: &str, subject: Option<String>, ev: Vec<usize>, sure: bool| {
        if let Some(ri) = rule_index(rules, det) {
            let pairs: Vec<_> = ev.windows(2).map(|x| (x[0], x[1])).collect();
            let same = |h: &Hit| h.rule == ri && h.subject == subject;
            let at = match hits.iter().position(same) {
                Some(at) => {
                    hits[at].count += 1;
                    hits[at].events.extend(ev);
                    at
                }
                None => {
                    hits.push(Hit::new(ri, subject, ev, 1));
                    hits.len() - 1
                }
            };
            for p in pairs.into_iter().filter(|_| !sure) {
                certainty::rest_on(events, &mut hits[at], &[p]);
            }
        }
    };
    for f in fr.flows.iter().flat_map(|f| f.on_each()) {
        // a restart of another device interrupts nothing
        let on = (f.steps.first()).map(|s| events[s.event].device);
        let restarts = (restarts.iter()).filter(|r| Some(events[r.1].device) == on);
        let restarts: Vec<Timed> = restarts.copied().collect();
        let sure = |ends: &[usize], from, to| sure(&restarts, ends, from, to);
        let mut last_success: Option<usize> = None;
        // after an uninstall "not detected" is the wanted result
        let mut uninstall = false;
        let mut open_install: Option<(usize, DateTime<Utc>)> = None;
        for s in &f.steps {
            match s.kind.as_str() {
                "execute-start" | "download-start" => {
                    last_success = None;
                    if s.kind == "execute-start" {
                        uninstall = s.status.eq_ignore_ascii_case("uninstall");
                    }
                }
                "installer-start" => {
                    if let Some(t) = s.utc {
                        open_install = Some((s.event, t));
                    }
                }
                "installer-done" | "exit-code" => {
                    if let (Some((ev0, t0)), Some(t1)) = (open_install.take(), s.utc) {
                        if let Some(r) = restarts.iter().find(|r| r.0 > t0 && r.0 < t1) {
                            add(
                                "reboot_during_install",
                                Some(f.id.clone()),
                                vec![ev0, r.1, s.event],
                                sure(&[ev0, s.event], t0, Some(t1)),
                            );
                        }
                    }
                }
                "exit-mapping" => {
                    if s.status == "Success" {
                        last_success = Some(s.event);
                    }
                }
                "detection" => {
                    if let Some(ok) = last_success.take() {
                        if s.status == "NotDetected" && !uninstall {
                            add(
                                "detection_after_success",
                                Some(f.id.clone()),
                                vec![ok, s.event],
                                false,
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        // installer started but never finished, and a restart followed
        if let Some((ev0, t0)) = open_install {
            if let Some(r) = restarts.iter().find(|r| r.0 > t0) {
                let sure = sure(&[ev0], t0, None);
                add(
                    "reboot_during_install",
                    Some(f.id.clone()),
                    vec![ev0, r.1],
                    sure,
                );
            }
        }
    }
    let by_pos: HashMap<(&str, usize), usize> = events
        .iter()
        .map(|e| ((e.file.as_str(), e.line), e.idx))
        .collect();
    // A clock that was set leaves Kernel-General 1 in the System log; a jump
    // that log rules out is only an order problem of the file.
    let sys = Boots::each(events);
    let changes: Vec<(u32, DateTime<Utc>)> = events
        .iter()
        .filter(|e| {
            e.source.starts_with("evtx:system")
                && e.component.contains("Kernel-General")
                && e.thread == "1"
        })
        .filter_map(|e| Some((e.device, e.utc?)))
        .collect();
    let day = chrono::Duration::days(1);
    let mut disorder: Vec<usize> = Vec::new();
    for j in jumps {
        let ev = by_pos.get(&(j.file.as_str(), j.line)).copied();
        // of the device; an entry that is left out does not tell it
        let own = |device: u32| ev.is_none_or(|i| events[i].device == device);
        let ruled_out = |t: DateTime<Utc>| {
            let near = |c: &(u32, DateTime<Utc>)| own(c.0) && (c.1 - t).abs() <= day;
            sys.iter().any(|(d, b)| own(*d) && b.covers(t)) && !changes.iter().any(near)
        };
        if ruled_out(j.from.and_utc()) && ruled_out(j.to.and_utc()) {
            disorder.extend(ev);
        } else {
            add("time_jump", None, ev.into_iter().collect(), true);
        }
    }
    for (device, d) in ds {
        dsreg_hits(rules, events, fr, *device, d, hits);
    }
    if let (false, Some(ri)) = (disorder.is_empty(), rule_index(rules, "time_jump")) {
        let n = disorder.len();
        let mut h = Hit::new(ri, None, disorder, n);
        h.rated = Some(Severity::Context);
        h.note = "The System event log records no change of the clock around it: the clock did not jump, the entries of this file are out of order (several writers, or parts put together).".into();
        hits.push(h);
    }
}

/// Rules, detectors and assessment over prepared events (tests).
#[cfg(test)]
pub(crate) fn judged(
    mut events: Vec<Event>,
    ds: Option<&dsreg::DsregState>,
) -> (Vec<Rule>, Vec<Event>, Vec<Hit>) {
    timeline::resolve_utc(&mut events, Some(0), &[], &[]);
    events.sort_by_key(|e| e.utc);
    for (i, e) in events.iter_mut().enumerate() {
        e.idx = i;
    }
    let rules = crate::rules::load(None).unwrap();
    let fr = flows::build(&events, false);
    let (mut hits, _) = apply_rules(&rules, &events, &fr);
    crate::msi::split(&rules, &events, &mut hits);
    let ds = ds.map(|d| (0, d)).into_iter().collect();
    detectors(&rules, &events, &fr, &[], &ds, &mut hits);
    crate::repeats::hits(&rules, &events, &fr.flows, false, &mut hits);
    link_windows(&rules, &events, &mut hits);
    let attempts = crate::installs::Attempts::of(&fr.flows, &events);
    crate::restarts::needed::hits(
        &rules,
        &events,
        &fr.flows,
        &fr.subject,
        &attempts,
        &mut hits,
    );
    crate::installs::part(&rules, &attempts, &mut hits);
    let end = package_period(&events).1;
    assess::assess(&rules, &events, &fr.flows, end, false, &[], &mut hits);
    crate::msi::name_actions(&rules, &events, &mut hits);
    crate::together::hits(&rules, &events, &Default::default(), end, &mut hits);
    crate::installs::join(&rules, &attempts, &mut hits);
    crate::together::join(&rules, &mut hits);
    crate::action::apply(&rules, &attempts, &mut hits);
    crate::action::sort(&mut hits);
    (rules, events, hits)
}

#[cfg(test)]
#[test]
fn only_times_with_a_zone_tell_the_period_of_a_log() {
    use crate::model::TzBasis;
    let at = |h: i64| DateTime::from_timestamp(1_766_000_000 + h * 3600, 0).unwrap();
    let agent = |h: i64, tz: TzBasis| {
        let mut e = Event::new("appworkload", "AppWorkload.log", 1, "x".into());
        (e.utc, e.tz) = (Some(at(h)), tz);
        e
    };
    let system = [("evtx:system".to_string(), at(0), at(900))];
    let of = |tz: TzBasis| {
        let events = [agent(300, TzBasis::Explicit), agent(400, tz)];
        let p = periods(&events, &system, &[]);
        (p.start_late.len(), p.end_early.len())
    };
    assert_eq!(of(TzBasis::Explicit), (1, 1));
    assert_eq!(of(TzBasis::Unknown), (0, 0));
    // of an event log the records count, not the entries that were kept
    let mut boot = Event::new("evtx:system", "System.evtx", 1, "x".into());
    (boot.utc, boot.tz) = (Some(at(10)), TzBasis::Explicit);
    let events = [
        agent(0, TzBasis::Explicit),
        agent(900, TzBasis::Explicit),
        boot,
    ];
    let p = periods(&events, &system, &[]);
    assert!(p.start_late.is_empty() && p.end_early.is_empty());
}

/// The same with the findings of the remediations.
#[cfg(test)]
pub(crate) fn judged_with_remediations(
    mut events: Vec<Event>,
) -> (Vec<Rule>, Vec<Event>, Vec<Hit>) {
    timeline::resolve_utc(&mut events, Some(0), &[], &[]);
    let (events, _) = timeline::merge(events);
    let rules = crate::rules::load(None).unwrap();
    let list = crate::remediations::build(&events, &[], &[], &BTreeMap::new());
    let mut hits = Vec::new();
    remediation_hits(&rules, &events, &list, &mut hits);
    crate::repeats::remediation_hits(&rules, &events, &list, false, &mut hits);
    assess::assess(
        &rules,
        &events,
        &[],
        package_period(&events).1,
        false,
        &[],
        &mut hits,
    );
    (rules, events, hits)
}

/// Hotpatch loader failure with STATUS_ALLOTTED_SPACE_EXCEEDED (known issue of
/// the November 2026 hotpatch KB5132043), correlated with Windows Installer and
/// MDM MSI failures from 2 minutes before to 15 minutes after it.
/// Generic time-window mechanisms of the rules (`correlate`, `follows`).
fn link_windows(rules: &[Rule], events: &[Event], hits: &mut [Hit]) {
    use chrono::Duration;
    // correlate: attach matching events around each hit as evidence
    for h in hits.iter_mut() {
        let r = &rules[h.rule];
        let (Some(re), Some(c)) = (&r.correlate_re, &r.def.correlate) else {
            continue;
        };
        let own: Vec<(usize, DateTime<Utc>)> = (h.events.iter())
            .filter_map(|&i| Some((i, events.get(i)?.utc?)))
            .collect();
        // time and device
        let of = |x: &(usize, DateTime<Utc>)| (x.1, events[x.0].device);
        let anchors: Vec<(DateTime<Utc>, u32)> = own.iter().map(of).collect();
        let mut extra: Vec<usize> = Vec::new();
        let close = |(a, device): &(DateTime<Utc>, u32), e: &Event| {
            let near =
                |t| t >= *a - Duration::minutes(c.before) && t <= *a + Duration::minutes(c.after);
            e.device == *device && e.utc.is_some_and(near)
        };
        if !c.found.is_empty() || !c.none.is_empty() {
            let seen: Vec<&Event> = (events.iter())
                .filter(|e| re.is_match(&e.message))
                .collect();
            let n = anchors
                .iter()
                .filter(|a| seen.iter().any(|e| close(a, e)))
                .count();
            let text = if n > 0 { &c.found } else { &c.none };
            if n == 0 && !text.is_empty() {
                let here = |e: &&&Event| anchors.iter().any(|a| a.1 == e.device);
                let like: Vec<usize> = seen.iter().filter(here).map(|e| e.idx).collect();
                certainty::doubt_each(events, h, &like);
            }
            h.note = text
                .replace("{n}", &n.to_string())
                .replace("{m}", &anchors.len().to_string());
        }
        for e in events.iter().filter(|e| re.is_match(&e.message)) {
            let near = anchors.iter().any(|a| close(a, e));
            if near && !h.events.contains(&e.idx) {
                extra.push(e.idx);
                if extra.len() >= 30 {
                    break;
                }
            }
        }
        for &e in &extra {
            let near = |x: &&(usize, DateTime<Utc>)| close(&of(x), &events[e]);
            let pairs: Vec<_> = own.iter().filter(near).map(|x| (x.0, e)).collect();
            certainty::rest_on(events, h, &pairs);
        }
        h.events.extend(extra);
    }
    // follows: name an earlier root cause
    let first_time = |h: &Hit| -> Option<Timed> {
        h.events
            .iter()
            .filter_map(|&i| Some((events.get(i)?.utc?, i)))
            .min()
    };
    let times: Vec<(String, Vec<Timed>)> = hits
        .iter()
        .map(|h| {
            let t = (h.events.iter())
                .filter_map(|&i| Some((events.get(i)?.utc?, i)))
                .collect();
            (rules[h.rule].def.id.clone(), t)
        })
        .collect();
    for h in hits.iter_mut() {
        let Some(f) = rules[h.rule].def.follows.as_ref() else {
            continue;
        };
        if h.subject.is_some() {
            continue;
        }
        let Some((first, own)) = first_time(h) else {
            continue;
        };
        let from = first - Duration::minutes(f.within);
        let before = |id: &String| -> Vec<(usize, usize)> {
            let of = times.iter().filter(|(rid, _)| rid == id);
            of.flat_map(|(_, ts)| ts)
                .filter(|(t, _)| *t >= from && *t <= first)
                .filter(|(_, i)| events[*i].device == events[own].device)
                .map(|(_, i)| (own, *i))
                .collect()
        };
        let mut causes = f.rules.iter().map(|id| (id, before(id)));
        if let Some((c, pairs)) = causes.find(|x| !x.1.is_empty()) {
            certainty::rest_on(events, h, &pairs);
            h.subject = Some(format!("probably a consequence of {c}"));
        }
    }
}

fn norm_re() -> &'static [(Regex, &'static str)] {
    static R: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    R.get_or_init(|| {
        vec![
            (
                Regex::new(
                    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}",
                )
                .unwrap(),
                "<guid>",
            ),
            (Regex::new(r"0x[0-9a-fA-F]+").unwrap(), "0x#"),
            (Regex::new(r"\d+").unwrap(), "#"),
        ]
    })
}

/// A repeated error line as shown in a masked report: `line` is the masked
/// line. Numbers are replaced as in `error_clusters`; the placeholders of the
/// masker keep theirs (`<user-2>` is not `<user-1>`).
pub fn masked_cluster_pattern(line: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| {
        Regex::new(
            r"<[a-z]{2,12}-(?:\d{1,6}|x[0-9a-f]{4})>|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|0x[0-9a-fA-F]+|\d+",
        )
        .unwrap()
    });
    let p = crate::model::cut(line, 240);
    re.replace_all(&p, |c: &regex::Captures| {
        let m = &c[0];
        if m.starts_with('<') {
            m.to_string()
        } else if m.starts_with("0x") {
            // as `error_clusters` writes it (its last step also takes the 0)
            "#x#".to_string()
        } else if m.contains('-') {
            "<guid>".to_string()
        } else {
            "#".to_string()
        }
    })
    .into_owned()
}

/// Repeated error lines (level Error), normalized; noise-rule hits excluded.
fn error_clusters(
    events: &[Event],
    _rules: &[Rule],
    noise: &std::collections::HashSet<usize>,
) -> Vec<Cluster> {
    let mut map: HashMap<(String, String), Cluster> = HashMap::new();
    for e in events
        .iter()
        .filter(|e| e.level == Level::Error && !noise.contains(&e.idx))
    {
        let mut p = crate::model::cut(e.first_line(), 240);
        for (re, rep) in norm_re() {
            p = re.replace_all(&p, *rep).into_owned();
        }
        let c = map
            .entry((e.source.clone(), p.clone()))
            .or_insert_with(|| Cluster {
                pattern: p,
                source: e.source.clone(),
                count: 0,
                first: e.idx,
                last: e.idx,
                codes: Vec::new(),
            });
        c.count += 1;
        c.last = e.idx;
        if c.codes.len() < 3 {
            for code in codes::extract_codes(e.first_line()) {
                if !c.codes.contains(&code) && c.codes.len() < 3 {
                    c.codes.push(code);
                }
            }
        }
    }
    let mut v: Vec<Cluster> = map.into_values().collect();
    // the same count: in the order of the log, not in that of the map
    v.sort_by_key(|c| (std::cmp::Reverse(c.count), c.first));
    v.truncate(25);
    v
}

#[cfg(test)]
mod tests {
    //! Every detector rule fires on synthetic input (detector rules have no
    //! YAML test lines, so they are covered here).
    use super::*;
    use crate::parse::cmtrace;

    const APP: &str = "33333333-aaaa-4bbb-8ccc-000000000003";

    /// The bytes of a file go when it is parsed; only the tree of the window
    /// still holds them, and the notes of a collector are read once more (#125).
    #[test]
    fn parsed_files_give_their_bytes_back() {
        let quiet = "2026-12-20 10:00:00 all is well\n".repeat(2000);
        let log = format!("{quiet}2026-12-20 10:00:01 Error x\n").into_bytes();
        let file = |path: &str| input::BundleFile {
            path: path.into(),
            kind: input::classify(path).unwrap(),
            size: 5,
            content: input::Content::Mem(std::sync::Arc::new(log.clone())),
        };
        let mut files = vec![
            file("p.zip/a.log"),
            file("p.zip/collector-log.json"),
            file("p.zip/system.json"),
            file("p.zip/b.txt"),
        ];
        let input::Content::Mem(tree) = files[3].content.clone() else {
            unreachable!()
        };
        let pool = Default::default();
        let ctx = parse::Ctx {
            etl: true,
            full: false,
            pool: &pool,
            rules: &[],
        };
        let parsed = parse_all(&mut files, &ctx, &None);
        assert_eq!(parsed[0].events.len(), 1);
        let held: Vec<bool> = files.iter().map(|f| f.content.in_memory()).collect();
        assert_eq!(held, [false, true, true, false]);
        assert_eq!(std::sync::Arc::strong_count(&tree), 1);
        // a log of many lines of which one is kept takes the room of one
        assert!(parsed[0].filtered > 1000);
        assert_eq!(parsed[0].events.capacity(), 1);
    }

    /// Of more groups than are kept, those with the same count stay in the
    /// order of the log: the same package gives the same report.
    #[test]
    fn repeated_errors_keep_their_order() {
        let letter = |i: usize| (b'a' + (i % 26) as u8) as char;
        let events: Vec<Event> = (0..60)
            .map(|i| {
                let text = format!("failed in zz{}{}", letter(i / 26), letter(i));
                let mut e = Event::new("x", "x.log", i + 1, text);
                e.level = Level::Error;
                e.idx = i;
                e
            })
            .collect();
        let kept = error_clusters(&events, &[], &Default::default());
        let first: Vec<usize> = kept.iter().map(|c| c.first).collect();
        assert_eq!(first, (0..25).collect::<Vec<_>>());
    }

    fn rec(msg: &str, time: &str, comp: &str) -> String {
        format!("<![LOG[{msg}]LOG]!><time=\"{time}.0000000\" date=\"3-10-2026\" component=\"{comp}\" context=\"\" type=\"1\" thread=\"7\" file=\"\">\n")
    }

    fn fired(
        events: Vec<Event>,
        jumps: &[TimeJump],
        ds: Option<&dsreg::DsregState>,
    ) -> Vec<String> {
        let mut events = events;
        timeline::resolve_utc(&mut events, Some(0), &[], &[]);
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        let rules = rules::load(None).unwrap();
        let fr = flows::build(&events, false);
        let mut hits = Vec::new();
        let ds = ds.map(|d| (0, d)).into_iter().collect();
        detectors(&rules, &events, &fr, jumps, &ds, &mut hits);
        let attempts = crate::installs::Attempts::of(&fr.flows, &events);
        crate::restarts::needed::hits(
            &rules,
            &events,
            &fr.flows,
            &fr.subject,
            &attempts,
            &mut hits,
        );
        let mut ids: Vec<String> = hits.iter().map(|h| rules[h.rule].def.id.clone()).collect();
        ids.sort();
        ids
    }

    fn handler(t: &str) -> String {
        rec(&format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1."), t, "AppWorkload")
    }

    #[test]
    fn detector_detection_after_success() {
        let s = handler("10:00:00")
            + &rec("[Win32App] lpExitCode 0", "10:01:00", "AppWorkload")
            + &rec("[Win32App] lpExitCode is defined as Success", "10:01:00", "AppWorkload")
            + &rec(&format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected."), "10:01:20", "AppWorkload");
        let ev = cmtrace::parse(&s, "appworkload", "AppWorkload.log", false);
        assert_eq!(fired(ev, &[], None), ["DETECTION-AFTER-SUCCESS"]);
    }

    #[test]
    fn detector_reboot_during_install() {
        let s = handler("10:00:00")
            + &rec(
                "[Win32App] Launch Win32AppInstaller in machine session",
                "10:00:02",
                "AppWorkload",
            );
        let mut ev = cmtrace::parse(&s, "appworkload", "AppWorkload.log", false);
        ev.extend(cmtrace::parse(
            &rec(
                "Agent Started in OnStart",
                "10:30:00",
                "IntuneManagementExtension",
            ),
            "intunemanagementextension",
            "IntuneManagementExtension.log",
            false,
        ));
        assert_eq!(fired(ev, &[], None), ["REBOOT-DURING-INSTALL"]);
    }

    #[test]
    fn detector_soft_reboot_without_reboot() {
        let s = handler("10:00:00")
            + &rec(
                "[Win32App] Launch Win32AppInstaller in machine session",
                "10:00:02",
                "AppWorkload",
            )
            + &rec(
                "[Win32App] Installation is done, collecting result",
                "10:01:00",
                "AppWorkload",
            )
            + &rec("[Win32App] lpExitCode 3010", "10:01:00", "AppWorkload");
        let mut ev = cmtrace::parse(&s, "appworkload", "AppWorkload.log", false);
        // A System event log is present, but it shows no restart afterwards.
        let mut sys = Event::new(
            "evtx:system",
            "System.evtx",
            0,
            "[EventID 7036] Service Control Manager: x".into(),
        );
        sys.local =
            chrono::NaiveDate::from_ymd_opt(2026, 3, 10).and_then(|d| d.and_hms_opt(9, 0, 0));
        sys.offset_min = Some(0);
        ev.push(sys);
        assert_eq!(fired(ev, &[], None), ["REBOOT-PENDING-3010"]);
    }

    /// The ESP policy-provider timeout names the hotpatch/MSI failure before
    /// it, and the root cause is listed first among the blockers.
    #[test]
    fn followup_and_rank() {
        let at = |msg: &str, src: &str, h: u32| {
            let mut e = Event::new(src, "x.evtx", 0, msg.into());
            e.local =
                chrono::NaiveDate::from_ymd_opt(2026, 11, 20).and_then(|d| d.and_hms_opt(h, 0, 0));
            e.offset_min = Some(0);
            e
        };
        let mut events = vec![
            at("[EventID 153] Hotpatch-Loader: Data=Hotpatching failed. ProcessName: MsiExec.exe, NtStatus: 0xc0000099", "evtx:application", 10),
            at("[EventID 11719] MsiInstaller: Data=Product: Contoso Agent -- Error 1719. The Windows Installer Service could not be accessed.; Data=", "evtx:application", 10),
            at("[EventID 62407] Microsoft-Windows-Shell-Core: Name=CommercialOOBE_ESPDevicePreparation_PolicyProvidersInstallation_TimedOut; Value={\"errorCode\":2147943860}", "evtx:microsoft-windows-shell-core/operational", 11),
        ];
        // many hits of a lower-ranked blocker must not push the root cause down
        for _ in 0..5 {
            events.push(at("[EventID 62407] Microsoft-Windows-Shell-Core: Name=CommercialOOBE_ESPDevicePreparation_PolicyProvidersInstallation_TimedOut", "evtx:microsoft-windows-shell-core/operational", 11));
        }
        timeline::resolve_utc(&mut events, Some(0), &[], &[]);
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        let rules = rules::load(None).unwrap();
        let fr = flows::build(&events, false);
        let (mut hits, _) = apply_rules(&rules, &events, &fr);
        detectors(&rules, &events, &fr, &[], &BTreeMap::new(), &mut hits);
        link_windows(&rules, &events, &mut hits);
        hits.sort_by_key(|h| {
            let d = &rules[h.rule].def;
            (
                d.severity,
                std::cmp::Reverse(d.rank),
                std::cmp::Reverse(h.count),
            )
        });
        let ids: Vec<&str> = hits.iter().map(|h| rules[h.rule].def.id.as_str()).collect();
        assert_eq!(
            ids,
            [
                "HOTPATCH-MSI-C0000099",
                "ESP-POLICY-PROVIDERS-TIMEOUT",
                "MSI-EVENTLOG-ERROR"
            ]
        );
        assert_eq!(
            hits[1].subject.as_deref(),
            Some("probably a consequence of HOTPATCH-MSI-C0000099")
        );
        // subject from the rule's own capture, correlated MSI failure attached
        assert_eq!(hits[0].subject.as_deref(), Some("MsiExec.exe"));
        assert_eq!(hits[0].events, vec![0, 1]);
    }

    #[test]
    fn a_time_in_the_future_is_one_after_the_logs_of_the_device() {
        let day = |d: u32| {
            let t = chrono::NaiveDate::from_ymd_opt(2026, 3, d).unwrap();
            t.and_hms_opt(8, 0, 0).unwrap().and_utc()
        };
        let at = |device: u32, source: &str, d: u32| {
            let mut e = Event::new(source, "x", d as usize, "x".into());
            (e.device, e.utc) = (device, Some(day(d)));
            e
        };
        let found = |events: &[Event]| -> Vec<(u32, usize)> {
            let l = future(events, day(25));
            l.iter().map(|(e, _)| (e.device, e.line)).collect()
        };
        let ev = |device: u32| {
            vec![
                at(0, "evtx:system", 5),
                at(device, "x", 10),
                at(device, "x", 12),
            ]
        };
        assert_eq!(found(&ev(0)), [(0, 10)]);
        // the logs of another device end earlier: that is no jump
        assert_eq!(found(&ev(1)), []);
        // nor does a later end there excuse one
        let later = [ev(0), vec![at(1, "evtx:system", 12)]].concat();
        assert_eq!(found(&later), [(0, 10)]);
        assert_eq!(found(&[at(1, "x", 28)]), [(1, 28)]);
    }

    /// The System log covers the jump and has no change of the clock.
    #[test]
    fn a_jump_the_system_log_rules_out_is_context() {
        let at = |d: u32, h: u32| {
            chrono::NaiveDate::from_ymd_opt(2026, 3, d)
                .and_then(|x| x.and_hms_opt(h, 0, 0))
                .unwrap()
        };
        let sys = |d: u32, id: &str| {
            let mut e = Event::new("evtx:system", "System.evtx", 0, "x".into());
            e.component = "Microsoft-Windows-Kernel-General".into();
            e.thread = id.into();
            e.local = Some(at(d, 0));
            e.utc = e.local.map(|t| t.and_utc());
            e
        };
        let jump = [TimeJump {
            file: "x.log".into(),
            line: 5,
            from: at(10, 12),
            to: at(10, 8),
        }];
        // the entry and the change of the clock can be of another device
        let of = |id: &str, entry_on: u32, change_on: u32| {
            let mut entry = Event::new("x", "x.log", 5, "later".into());
            entry.device = entry_on;
            let mut change = sys(10, id);
            change.device = change_on;
            let mut ev = vec![sys(1, "13"), change, entry, sys(20, "13")];
            for (i, e) in ev.iter_mut().enumerate() {
                e.idx = i;
            }
            let rules = rules::load(None).unwrap();
            let mut hits = Vec::new();
            detectors(
                &rules,
                &ev,
                &flows::build(&ev, false),
                &jump,
                &BTreeMap::new(),
                &mut hits,
            );
            assert_eq!(hits.len(), 1);
            hits[0].severity(&rules)
        };
        let rate = |id: &str| of(id, 0, 0);
        assert_eq!(rate("13"), Severity::Context);
        assert_eq!(rate("1"), Severity::Warning, "the clock was set");
        assert_eq!(of("13", 1, 0), Severity::Warning, "a log of another device");
        assert_eq!(
            of("1", 0, 1),
            Severity::Context,
            "the clock of another device"
        );
    }

    #[test]
    fn detector_time_jump_and_dsreg() {
        let mut ev = vec![Event::new("x", "x.log", 5, "later".into())];
        ev[0].local =
            chrono::NaiveDate::from_ymd_opt(2026, 3, 10).and_then(|d| d.and_hms_opt(8, 0, 0));
        let jump = TimeJump {
            file: "x.log".into(),
            line: 5,
            from: chrono::NaiveDate::from_ymd_opt(2026, 3, 10)
                .unwrap()
                .and_hms_opt(12, 0, 0)
                .unwrap(),
            to: chrono::NaiveDate::from_ymd_opt(2026, 3, 10)
                .unwrap()
                .and_hms_opt(8, 0, 0)
                .unwrap(),
        };
        let ds = dsreg::parse(
            "| Device State |\n             AzureAdJoined : NO\n          DomainJoined : NO\n| SSO State |\n                AzureAdPrt : NO\n",
        );
        assert_eq!(
            fired(ev, &[jump], Some(&ds)),
            [
                "DSREG-NO-MDM",
                "DSREG-NO-PRT",
                "DSREG-NOT-JOINED",
                "TIME-JUMP"
            ]
        );
    }
}
