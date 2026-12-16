//! The analysis pipeline: collect → parse → time → flows → rules/detectors → gaps.

use crate::codes;
use crate::flows;
use crate::input::{self, FileKind};
use crate::mask::Masker;
use crate::model::{Event, Flow, Gap, Level, Severity, SourceInfo};
use crate::parse::{self, dsreg};
use crate::rules::{self, Rule};
use crate::timeline::{self, TimeJump, TzReport};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Instant;

#[derive(Debug, Clone, Default)]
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
}

/// A rule hit (before rendering).
#[derive(Debug, Clone)]
pub struct Hit {
    pub rule: usize,
    pub subject: Option<String>,
    pub events: Vec<usize>,
    pub count: usize,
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

pub struct Analysis {
    pub inputs: Vec<String>,
    pub events: Vec<Event>,
    pub flows: Vec<Flow>,
    pub subject: Vec<Option<String>>,
    pub names: BTreeMap<String, String>,
    pub rules: Vec<Rule>,
    pub hits: Vec<Hit>,
    pub clusters: Vec<Cluster>,
    pub gaps: Vec<Gap>,
    pub sources: Vec<SourceInfo>,
    pub device: Vec<(String, String)>,
    pub installed: Vec<(String, String)>,
    pub inventory: Vec<(String, String)>,
    pub masker: Masker,
    pub tz: TzReport,
    pub jumps: Vec<TimeJump>,
    pub dropped_dupes: usize,
    pub duration_ms: u128,
    pub last_run_from: Option<DateTime<Utc>>,
    pub archives: Vec<(String, String, usize)>,
}

impl Analysis {
    pub fn rule(&self, h: &Hit) -> &Rule {
        &self.rules[h.rule]
    }
    pub fn name_of(&self, id: &str) -> Option<&String> {
        self.names.get(id)
    }
    pub fn subject_label(&self, id: &str) -> String {
        match self.names.get(id) {
            Some(n) => format!("{n} ({id})"),
            None => id.to_string(),
        }
    }
    pub fn count_severity(&self, s: Severity) -> usize {
        self.hits
            .iter()
            .filter(|h| self.rules[h.rule].def.severity == s)
            .count()
    }
}

fn boot_marker(e: &Event) -> bool {
    e.source.starts_with("evtx:")
        && (e.component.contains("Kernel-General") && e.thread == "12"
            || e.component.contains("EventLog") && (e.thread == "6005" || e.thread == "6008")
            || e.component.contains("Kernel-Power") && e.thread == "41")
}

fn phase(label: &str, t: &mut Instant) {
    if std::env::var_os("NORN_TRACE_TIMING").is_some() {
        eprintln!("[timing] {label}: {} ms", t.elapsed().as_millis());
    }
    *t = Instant::now();
}

pub fn run(opts: &Options) -> Result<Analysis, String> {
    let started = Instant::now();
    let mut t = Instant::now();
    let rules = rules::load(opts.rules_dir.as_deref())?;
    let bundle = input::collect(&opts.inputs, opts.etl)?;
    phase("collect", &mut t);
    let mut gaps = bundle.gaps.clone();
    let mut sources = Vec::new();
    let mut all: Vec<Event> = Vec::new();
    let mut jumps = Vec::new();
    let mut device: Vec<(String, String)> = Vec::new();
    let mut installed: Vec<(String, String)> = Vec::new();
    let mut inventory = Vec::new();
    let mut literals: Vec<(String, String)> = Vec::new();
    let mut dsreg_state: Option<dsreg::DsregState> = None;
    let mut etl_count = 0usize;
    let mut etl_note = String::new();

    let parsed = parse_all(&bundle.files, opts.etl, opts.full_text);
    for (f, p) in bundle.files.iter().zip(parsed) {
        if f.kind == FileKind::Etl {
            etl_count += 1;
            if let Some(e) = &p.error {
                etl_note = e.clone();
                sources.push(SourceInfo {
                    file: f.path.clone(),
                    kind: "etl".into(),
                    events: 0,
                    note: format!("{} KB, nicht dekodiert", f.size / 1024),
                });
                continue;
            }
        }
        if let Some(err) = &p.error {
            gaps.push(Gap {
                what: f.path.clone(),
                why: err.clone(),
                impact: "Inhalt fehlt in der Auswertung".into(),
            });
        }
        if let Some(ds) = p.dsreg.clone() {
            for (k, kind) in dsreg::SENSITIVE {
                if let Some(v) = ds.get(k) {
                    literals.push((kind.to_string(), v.to_string()));
                }
            }
            for k in dsreg::SHOWN {
                if let Some(v) = ds.get(k) {
                    device.push((format!("dsregcmd: {k}"), v.to_string()));
                }
            }
            dsreg_state = Some(ds);
        }
        if !p.reg.is_empty() {
            registry_facts(&p.reg, &f.path, &mut all, &mut installed);
        }
        inventory.extend(p.inventory.iter().cloned());
        jumps.extend(timeline::detect_jumps(&p.events));
        sources.push(SourceInfo {
            file: f.path.clone(),
            kind: p.kind.clone(),
            events: p.events.len(),
            note: p.note.clone(),
        });
        all.extend(p.events);
    }

    phase("parse", &mut t);
    if etl_count > 0 && !etl_note.is_empty() {
        gaps.push(Gap {
            what: format!("{etl_count} ETL-Dateien (z. B. Windows Update, DiagnosticLogCSP)"),
            why: etl_note,
            impact: "Windows-Update-/ETW-Ablauf fehlt in der Zeitachse".into(),
        });
    }
    for (what, code) in &bundle.no_results {
        let expl = codes::db().explain(*code);
        let why = match expl.first() {
            Some(c) if !c.name.is_empty() => {
                format!("Sammlung meldete 0x{code:08X} ({}: {})", c.name, c.text)
            }
            Some(c) => format!("Sammlung meldete 0x{code:08X} ({})", c.text),
            None => format!("Sammlung meldete 0x{code:08X}"),
        };
        gaps.push(Gap {
            what: what.clone(),
            why,
            impact: "Diese Quelle fehlt im Diagnosepaket (auf dem Gerät nicht vorhanden oder nicht lesbar).".into(),
        });
    }

    // time
    let tz = timeline::resolve_utc(&mut all, opts.tz);
    if tz.unknown_events > 0 {
        gaps.push(Gap {
            what: "Zeitzone der Textlogs".into(),
            why: format!("{} Einträge ohne Zeitzonenangabe und ohne Bezugspunkt im Paket; als UTC behandelt", tz.unknown_events),
            impact: "Abstand zu Ereignisprotokollen (UTC) kann um Stunden falsch sein; mit --tz +01:00 o. ä. korrigieren".into(),
        });
    }
    let (mut events, dropped_dupes) = timeline::merge(all);
    phase("time+merge", &mut t);

    // future timestamps (relative to the newest evtx event or now)
    let collected = events
        .iter()
        .filter(|e| e.source.starts_with("evtx:"))
        .filter_map(|e| e.utc)
        .max()
        .unwrap_or_else(Utc::now);
    let future: Vec<&Event> = events
        .iter()
        .filter(|e| e.utc.is_some_and(|t| t > collected + Duration::days(2)))
        .collect();
    if let Some(f) = future.first() {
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
        let cutoff = events
            .iter()
            .filter(|e| e.source == "intunemanagementextension" && start_re.is_match(&e.message))
            .filter_map(|e| e.utc)
            .max()
            .or_else(|| {
                events
                    .iter()
                    .filter_map(|e| e.utc)
                    .max()
                    .map(|t| t - Duration::hours(24))
            });
        if let Some(c) = cutoff {
            events.retain(|e| e.utc.is_some_and(|t| t >= c));
            for (i, e) in events.iter_mut().enumerate() {
                e.idx = i;
            }
            last_run_from = Some(c);
        }
    }

    // masking corpus
    let mut corpus: Vec<&str> = events.iter().map(|e| e.message.as_str()).collect();
    let paths: Vec<String> = sources.iter().map(|s| s.file.clone()).collect();
    corpus.extend(paths.iter().map(|s| s.as_str()));
    let masker = Masker::build(corpus, &literals);
    phase("mask", &mut t);

    // flows
    let fr = flows::build(&events);
    phase("flows", &mut t);

    // rules
    let mut hits = apply_rules(&rules, &events, &fr.subject);
    phase("rules", &mut t);
    detectors(
        &rules,
        &events,
        &fr,
        &jumps,
        dsreg_state.as_ref(),
        &mut hits,
    );
    phase("detectors", &mut t);
    hits.sort_by_key(|h| (rules[h.rule].def.severity, std::cmp::Reverse(h.count)));

    let noise_hit: std::collections::HashSet<usize> = hits
        .iter()
        .filter(|h| rules[h.rule].def.severity == Severity::Noise)
        .flat_map(|h| h.events.iter().copied())
        .collect();
    let clusters = error_clusters(&events, &rules, &noise_hit);
    phase("clusters", &mut t);

    // expected sources
    let has = |pred: &dyn Fn(&SourceInfo) -> bool| sources.iter().any(pred);
    let src_has = |s: &str| {
        sources
            .iter()
            .any(|x| x.file.to_ascii_lowercase().contains(s))
    };
    if !src_has("intunemanagementextension") && !src_has("appworkload") {
        gaps.push(Gap {
            what: "IME-Logs (IntuneManagementExtension.log, AppWorkload.log)".into(),
            why: "nicht im Paket gefunden".into(),
            impact: "Win32-/WinGet-App-Abläufe und Skripte können nicht rekonstruiert werden"
                .into(),
        });
    } else if !src_has("appworkload") {
        gaps.push(Gap {
            what: "AppWorkload.log".into(),
            why: "nicht im Paket gefunden (ältere IME-Versionen schreiben App-Abläufe ins IntuneManagementExtension.log)".into(),
            impact: "App-Abläufe nur aus IntuneManagementExtension.log".into(),
        });
    }
    if !src_has("devicemanagement-enterprise-diagnostics-provider") {
        gaps.push(Gap {
            what: "Ereignisprotokoll DeviceManagement-Enterprise-Diagnostics-Provider (Admin/Operational)".into(),
            why: "nicht im Paket gefunden (liegt bei Intune-Diagnosen meist im mdmlogs-*.cab)".into(),
            impact: "MDM-/Enrollment- und Richtlinienfehler fehlen".into(),
        });
    }
    if !has(&|s: &SourceInfo| s.kind == "evtx" && s.file.to_ascii_lowercase().contains("system")) {
        gaps.push(Gap {
            what: "System-Ereignisprotokoll".into(),
            why: "nicht im Paket gefunden".into(),
            impact: "Neustarts sind nicht erkennbar (Regeln REBOOT-PENDING-3010 und REBOOT-DURING-INSTALL nur eingeschränkt)".into(),
        });
    }
    if dsreg_state.is_none() {
        gaps.push(Gap {
            what: "dsregcmd /status".into(),
            why: "nicht im Paket gefunden".into(),
            impact: "Entra-Join- und PRT-Status unbekannt".into(),
        });
    }

    Ok(Analysis {
        inputs: opts
            .inputs
            .iter()
            .map(|p| p.display().to_string())
            .collect(),
        events,
        flows: fr.flows,
        subject: fr.subject,
        names: fr.names,
        rules,
        hits,
        clusters,
        gaps,
        sources,
        device,
        installed,
        inventory,
        masker,
        tz,
        jumps,
        dropped_dupes,
        duration_ms: started.elapsed().as_millis(),
        last_run_from,
        archives: bundle.archives,
    })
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

/// Parse all files on a small worker pool; results keep input order.
fn parse_all(files: &[crate::input::BundleFile], etl: bool, full: bool) -> Vec<parse::Parsed> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .clamp(1, 4)
        .min(files.len().max(1));
    let next = AtomicUsize::new(0);
    let out: Mutex<Vec<Option<parse::Parsed>>> =
        Mutex::new((0..files.len()).map(|_| None).collect());
    std::thread::scope(|sc| {
        for _ in 0..workers {
            sc.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= files.len() {
                    break;
                }
                let p = parse::parse_file(&files[i], etl, full);
                out.lock().expect("parse results")[i] = Some(p);
            });
        }
    });
    out.into_inner()
        .expect("parse results")
        .into_iter()
        .map(|p| p.unwrap_or_default())
        .collect()
}

fn apply_rules(rules: &[Rule], events: &[Event], subject: &[Option<String>]) -> Vec<Hit> {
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
            let subj = subject
                .get(e.idx)
                .cloned()
                .flatten()
                .or_else(|| registry_subject(e));
            let h = map.entry((ri, subj.clone())).or_insert_with(|| Hit {
                rule: ri,
                subject: subj,
                events: Vec::new(),
                count: 0,
            });
            h.count += 1;
            h.events.push(e.idx);
        }
    }
    map.into_values().collect()
}

fn registry_subject(e: &Event) -> Option<String> {
    if e.source != "registry" {
        return None;
    }
    e.message.split_whitespace().nth(2).map(|s| s.to_string())
}

fn rule_index(rules: &[Rule], detector: &str) -> Option<usize> {
    rules
        .iter()
        .position(|r| r.def.detector.as_deref() == Some(detector))
}

fn detectors(
    rules: &[Rule],
    events: &[Event],
    fr: &flows::FlowResult,
    jumps: &[TimeJump],
    ds: Option<&dsreg::DsregState>,
    hits: &mut Vec<Hit>,
) {
    let boots: Vec<DateTime<Utc>> = events
        .iter()
        .filter(|e| boot_marker(e))
        .filter_map(|e| e.utc)
        .collect();
    let have_system = events.iter().any(|e| e.source.starts_with("evtx:system"));
    let restarts: Vec<DateTime<Utc>> = fr
        .agent_starts
        .iter()
        .filter_map(|i| events.get(*i).and_then(|e| e.utc))
        .chain(boots.iter().copied())
        .collect();
    let mut add = |det: &str, subject: Option<String>, ev: Vec<usize>| {
        if let Some(ri) = rule_index(rules, det) {
            if let Some(h) = hits
                .iter_mut()
                .find(|h| h.rule == ri && h.subject == subject)
            {
                h.count += 1;
                h.events.extend(ev);
            } else {
                hits.push(Hit {
                    rule: ri,
                    subject,
                    count: 1,
                    events: ev,
                });
            }
        }
    };
    for f in &fr.flows {
        let mut last_success: Option<usize> = None;
        let mut open_install: Option<(usize, DateTime<Utc>)> = None;
        for s in &f.steps {
            match s.kind.as_str() {
                "execute-start" | "download-start" => last_success = None,
                "installer-start" => {
                    if let Some(t) = s.utc {
                        open_install = Some((s.event, t));
                    }
                }
                "installer-done" | "exit-code" => {
                    if let (Some((ev0, t0)), Some(t1)) = (open_install.take(), s.utc) {
                        if let Some(r) = restarts.iter().find(|r| **r > t0 && **r < t1) {
                            let ri = events.iter().position(|e| e.utc == Some(*r)).unwrap_or(ev0);
                            add(
                                "reboot_during_install",
                                Some(f.id.clone()),
                                vec![ev0, ri, s.event],
                            );
                        }
                    }
                    if s.kind == "exit-code" && (s.status == "3010") {
                        let t = s.utc;
                        let rebooted = t.is_some_and(|t| boots.iter().any(|b| *b > t));
                        if have_system && !rebooted {
                            add(
                                "soft_reboot_without_reboot",
                                Some(f.id.clone()),
                                vec![s.event],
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
                        if s.status == "NotDetected" {
                            add(
                                "detection_after_success",
                                Some(f.id.clone()),
                                vec![ok, s.event],
                            );
                        }
                    }
                }
                _ => {}
            }
        }
        // installer started but never finished, and a restart followed
        if let Some((ev0, t0)) = open_install {
            if let Some(r) = restarts.iter().find(|r| **r > t0) {
                let ri = events.iter().position(|e| e.utc == Some(*r)).unwrap_or(ev0);
                add("reboot_during_install", Some(f.id.clone()), vec![ev0, ri]);
            }
        }
    }
    let by_pos: HashMap<(&str, usize), usize> = events
        .iter()
        .map(|e| ((e.file.as_str(), e.line), e.idx))
        .collect();
    for j in jumps {
        let ev: Vec<usize> = by_pos
            .get(&(j.file.as_str(), j.line))
            .copied()
            .into_iter()
            .collect();
        add("time_jump", None, ev);
    }
    if let Some(d) = ds {
        let no = |k: &str| d.get(k).is_some_and(|v| v.eq_ignore_ascii_case("NO"));
        if no("AzureAdJoined") {
            add("dsreg_not_joined", None, vec![]);
        }
        if no("AzureAdPrt") {
            add("dsreg_no_prt", None, vec![]);
        }
        if d.get("AzureAdJoined").is_some() && d.get("MdmUrl").is_none_or(|v| v.is_empty()) {
            add("dsreg_no_mdm", None, vec![]);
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
        let mut p: String = e.first_line().chars().take(240).collect();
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
    v.sort_by_key(|c| std::cmp::Reverse(c.count));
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

    fn rec(msg: &str, time: &str, comp: &str) -> String {
        format!("<![LOG[{msg}]LOG]!><time=\"{time}.0000000\" date=\"3-10-2026\" component=\"{comp}\" context=\"\" type=\"1\" thread=\"7\" file=\"\">\n")
    }

    fn fired(
        events: Vec<Event>,
        jumps: &[TimeJump],
        ds: Option<&dsreg::DsregState>,
    ) -> Vec<String> {
        let mut events = events;
        timeline::resolve_utc(&mut events, Some(0));
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        let rules = rules::load(None).unwrap();
        let fr = flows::build(&events);
        let mut hits = Vec::new();
        detectors(&rules, &events, &fr, jumps, ds, &mut hits);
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
