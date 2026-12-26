//! Report model (masked or not) built from an `Analysis`, plus JSON output.

use crate::action::{Counted, Need};
use crate::analyze::Analysis;
use crate::assess::Standing;
use crate::certainty::TimeBasis;
use crate::codes;
use crate::model::{
    first_line, BelongsTo, CodeInfo, Event, Evidence, ExecContext, Finding, Flow, Gap, Level,
    Severity, SourceGroup, SourceInfo, SourceRef,
};
use serde::Serialize;

pub const MAX_EVIDENCE: usize = 6;
/// Evidence lines a finding shows of those it took over from a vaguer rule.
pub const MAX_ALSO: usize = 2;
pub const MAX_TIMELINE: usize = 4000;
/// Line numbers kept per source of a finding.
pub const MAX_SOURCE_LINES: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub verdict: String,
    /// Something of the package could be read. If not, no finding says nothing
    /// about the device.
    pub analysed: bool,
    /// The inputs nothing could be read from.
    pub not_analysed: Vec<NotAnalysed>,
    /// Files in the other inputs that are damaged, too large or nested too deep;
    /// the gaps name them.
    pub incomplete_files: usize,
    /// The numbers of findings count main findings, see `belonging`.
    pub blockers: usize,
    pub warnings: usize,
    /// Of these, the ones that are a problem now (active or recurring).
    pub active_blockers: usize,
    pub active_warnings: usize,
    pub context: usize,
    pub noise: usize,
    /// The same findings by what has to be done; empty groups and noise are
    /// left out.
    pub overview: Vec<Counted>,
    /// Findings that belong to a main finding (the same failed installation, or a
    /// finding that stands on their entries) and
    /// are in none of the numbers above.
    pub belonging: usize,
    pub flows: usize,
    pub flows_failed: usize,
    /// Of these, the ones that failed last well before the end of the package.
    pub flows_failed_historical: usize,
    /// Apps and scripts that failed lately and that no open finding is about.
    pub failed_without_finding: usize,
    pub events: usize,
    pub files: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    pub time_note: String,
    /// All times are local times of the device without a known zone.
    pub local_time: bool,
    /// The areas the package does not cover completely, in one line.
    pub coverage: String,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Serialize)]
pub struct NotAnalysed {
    pub input: String,
    pub reason: String,
}

/// Inputs that were not analysed named in the head; the others are counted.
const MAX_NOT_ANALYSED: usize = 3;

/// The head of a report without a single input that could be read.
pub fn nothing_analysed(list: &[NotAnalysed]) -> String {
    format!(
        "Nothing could be analysed, this says nothing about the device: {}.",
        with_reasons(list)
    )
}

fn some_not_analysed(list: &[NotAnalysed], of: usize) -> String {
    format!(
        "{} of {of} inputs could not be analysed: {}.",
        list.len(),
        with_reasons(list)
    )
}

/// Apps and scripts that failed lately without an open finding about them. No rule
/// knows why, so the head must not say that there is nothing.
fn failed_without_finding(a: &Analysis) -> usize {
    // by app and device; a finding without an entry is about any of them
    let mut open: std::collections::HashSet<(&str, Option<u32>)> = Default::default();
    let hits = (a.hits.iter()).filter(|h| h.rating.as_ref().is_none_or(|r| r.need != Need::No));
    for h in hits {
        let Some(app) = h.subject.as_deref() else {
            continue;
        };
        let on = h.events.iter().filter_map(|&i| a.events.get(i));
        open.extend(on.map(|e| (app, Some(e.device))));
        open.extend(h.events.is_empty().then_some((app, None)));
    }
    let known = |f: &Flow| {
        [Some(f.device), None]
            .iter()
            .any(|d| open.contains(&(f.id.as_str(), *d)))
    };
    (a.flows.iter())
        .filter(|f| crate::render::flow_failed(&f.outcome))
        .filter(|f| f.standing != Some(Standing::Historical) && !known(f))
        .count()
}

fn read_in_part(n: usize, place: &str) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} file{s}{place} could not be read completely")
}

/// Findings named in the head; the others are counted.
const MAX_NAMED: usize = 3;

/// The head of a report: blockers, then what has to be done. `limits`: what could
/// not be read and what failed without a finding. It stands in front of everything that says that nothing has to be
/// done. This is the only place that makes the sentence.
fn head(findings: &[Finding], limits: &str) -> String {
    let main = || findings.iter().filter(|f| f.belongs_to.is_none());
    let blocker = |f: &&Finding| f.severity == Severity::Blocker;
    let of = |need: Need| main().filter(move |f| f.action == need);
    let named = |list: Vec<&Finding>, of: usize| {
        let name = |f: &&Finding| match &f.subject {
            Some(s) => format!("{} – {s}", f.title),
            None => f.title.clone(),
        };
        let mut l: Vec<String> = list.iter().take(MAX_NAMED).map(name).collect();
        if of > l.len() && !l.is_empty() {
            l.push(format!("{} more", of - l.len()));
        }
        match l.is_empty() {
            true => String::new(),
            false => format!(": {}", l.join("; ")),
        }
    };
    let blockers = main().filter(blocker).count();
    let active = (main().filter(blocker).filter(|f| f.standing.is_active())).count();
    let (fix, check) = (of(Need::Yes).count(), of(Need::CheckFirst).count());
    let mut out = vec![match (active, blockers - active) {
        (0, 0) => "No blockers.".to_string(),
        (0, old) => format!("No active blockers ({old} older or undated)."),
        (n, 0) => format!("{n} active blocker(s)."),
        (n, old) => format!("{n} active blocker(s) ({old} older or undated)."),
    }];
    // only a rule somebody wrote says so of a blocker; it is still one
    let calm: Vec<&Finding> = (of(Need::No).filter(blocker))
        .filter(|f| f.standing.is_active())
        .collect();
    let calm_count = calm.len();
    if calm_count > 0 {
        let names = named(calm, calm_count);
        out.push(format!(
            "{calm_count} with a rule that asks for nothing{names}."
        ));
    }
    if fix > 0 {
        let things = if fix == 1 { "thing" } else { "things" };
        let names = named(of(Need::Yes).collect(), fix);
        out.push(format!("{fix} {things} to fix{names}."));
    }
    if check > 0 {
        // next to something to fix only a blocker is worth its name here
        let list = of(Need::CheckFirst).filter(|f| fix == 0 || blocker(f));
        let names = named(list.collect(), check);
        out.push(format!("{check} to check first{names}."));
    }
    if fix + check + calm_count == 0 {
        let open = |f: &Finding| f.severity <= Severity::Warning;
        out = match main().any(open) {
            true => [
                &out[0],
                "Nothing open that needs action in the available sources.",
            ]
            .map(String::from)
            .into(),
            false => vec!["No blockers and no warnings in the available sources.".into()],
        };
    }
    match (limits, fix) {
        ("", _) => {}
        (l, 0) => out.insert(0, l.into()),
        (l, _) => out.push(l.into()),
    }
    out.join(" ")
}

/// What an answer from the package does not cover, for the commands without a
/// report; empty if everything was read.
pub fn left_out(a: &Analysis, masked: bool) -> String {
    let list = not_analysed(a, masked);
    let mut out = Vec::new();
    if !list.is_empty() {
        out.push(some_not_analysed(&list, a.inputs.len()));
    }
    if a.incomplete_files > 0 {
        let text = read_in_part(a.incomplete_files, "");
        out.push(format!("{text}, `analyze` names the reason."));
    }
    out.join(" ")
}

fn with_reasons(list: &[NotAnalysed]) -> String {
    let mut l: Vec<String> = (list.iter().take(MAX_NOT_ANALYSED))
        .map(|x| format!("{} ({})", x.input, x.reason))
        .collect();
    if list.len() > l.len() {
        l.push(format!("{} more", list.len() - l.len()));
    }
    l.join("; ")
}

/// The inputs nothing could be read from, as the report names them.
pub fn not_analysed(a: &Analysis, masked: bool) -> Vec<NotAnalysed> {
    let out = |x: &crate::analyze::NotAnalysed| {
        let name = file_name(x.input.trim_end_matches(['/', '\\']));
        NotAnalysed {
            input: match masked {
                true => a.masker.mask_path(name),
                false => name.to_string(),
            },
            reason: match masked {
                true => a.masker.mask(&x.reason),
                false => x.reason.clone(),
            },
        }
    };
    a.not_analysed.iter().map(out).collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct ClusterOut {
    pub pattern: String,
    pub source: String,
    pub count: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    pub codes: Vec<CodeInfo>,
    pub example: Evidence,
}

#[derive(Debug, Clone, Serialize)]
pub struct TimelineRow {
    pub event: usize,
    pub time: Option<String>,
    /// What `time` rests on.
    pub time_basis: TimeBasis,
    pub severity: String,
    pub source: String,
    pub subject: Option<String>,
    /// The device it is of; "" with one device in the input.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
    pub text: String,
    pub rule: Option<String>,
    /// The chain it is a step of, see [`Report::chains`].
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain: Option<crate::chains::ChainRef>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub generated_utc: String,
    pub inputs: Vec<String>,
    pub masked: bool,
    pub masking: Vec<(String, usize)>,
    /// Secrets replaced in the logs and records that were read: kind and
    /// number of places, never a value. Empty with Mask off.
    pub secrets: Vec<(String, usize)>,
    /// Key facts (host name, OS, IDs, user, period), masked like the rest.
    pub coords: Vec<crate::coords::Coord>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    /// Success and failure of the same thing, a stored state against the logs.
    pub contradictions: Vec<crate::contradict::Contradiction>,
    /// Questions several sources answer: the order of the sources, which one is
    /// followed and which one says otherwise.
    pub questions: Vec<crate::questions::QuestionOut>,
    pub flows: Vec<Flow>,
    pub clusters: Vec<ClusterOut>,
    pub gaps: Vec<Gap>,
    /// Apps, enrollment, updates, sign-in, restarts: is what they need there?
    pub areas: Vec<crate::areas::AreaLevel>,
    pub device: Vec<(String, String)>,
    pub installed: Vec<(String, String)>,
    pub sources: Vec<SourceInfo>,
    pub archives: Vec<(String, String, usize)>,
    pub timeline: Vec<TimelineRow>,
    pub timeline_truncated: bool,
    /// The short timeline: what happened on the device, oldest first.
    pub key_events: Vec<crate::keyevents::KeyEvent>,
    /// Rows of it that are not shown: installed updates first, then the oldest.
    pub key_events_left_out: usize,
    /// The same steps in the same order in several attempts of one app or update.
    pub chains: Vec<crate::chains::Chain>,
    /// Event-log errors no rule covers (grouped, nearest to a blocker first).
    pub unmatched_errors: crate::handoff::Unmatched,
    /// The few of them that are worth a look first. No findings: they are in no
    /// number of the summary.
    pub needs_investigation: crate::investigate::Investigate,
    /// App deployment state (MDM EnterpriseDesktopAppManagement, IME Win32Apps).
    pub apps: Vec<crate::state::AppState>,
    /// OS/patch level facts.
    pub os: Vec<crate::state::OsFact>,
    /// Intune Remediations per policy GUID, failing first.
    pub remediations: Vec<crate::remediations::Remediation>,
    /// Patch My PC client logs: checks per app/version, ScriptRunner runs, install logs.
    pub pmpc: crate::pmpc::Pmpc,
    /// KB numbers mentioned in the events: kb, count, first, last, example.
    pub kbs: Vec<(String, usize, String, String, String)>,
    /// Whether the device waits for a restart.
    pub restarts: crate::restarts::Restarts,
    /// Rows of all sources around each blocker (LLM export).
    #[serde(skip)]
    pub windows: Vec<crate::handoff::Window>,
}

/// The devices of several whose text logs have no time zone, and those that have the one
/// of another. Their names are masked already.
fn zone_gaps(a: &Analysis, devices: &[String]) -> Vec<Gap> {
    let one = |(device, n): (&u32, &usize)| {
        let name = devices.get(*device as usize)?;
        Some(Gap {
            kind: crate::model::GapKind::Time,
            sources: Vec::new(),
            what: format!("Time zone of the text logs of {name}"),
            why: format!("{n} entries without time zone, and nothing of this device states one; treated as UTC, the zone of another device is not taken"),
            impact: "offset to the event logs (UTC) and to the other devices may be off by hours; to correct it read this device alone with --tz +01:00 or similar, because --tz counts for all devices".into(),
        })
    };
    let taken = |(device, from): (&u32, &u32)| {
        let (name, from) = (devices.get(*device as usize)?, devices.get(*from as usize)?);
        Some(Gap {
            kind: crate::model::GapKind::Time,
            sources: Vec::new(),
            what: format!("Time zone of the text logs of {name}"),
            why: format!("nothing of it states one; the one of {from} is taken, as files read next to a single package are most likely of the same device"),
            impact: "if they are of different devices these times may be off by hours; then read them alone with --tz +01:00 or similar".into(),
        })
    };
    match a.tz.local_only {
        true => Vec::new(),
        false => (a.tz.unknown_on.iter().filter_map(one))
            .chain(a.tz.taken_from.iter().filter_map(taken))
            .collect(),
    }
}

pub fn fmt_time(a: &Analysis, idx: usize) -> Option<String> {
    a.events.get(idx)?.time_text(a.tz.local_only)
}

/// File name of a bundle path (last component, '/' or '\\').
pub fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

fn source_kind(e: &Event) -> &'static str {
    let lower = e.file.to_ascii_lowercase();
    if lower.ends_with(".evtx") || e.source.starts_with("evtx:") {
        "evtx"
    } else if lower.ends_with(".etl") || e.source.starts_with("etl:") {
        "etl"
    } else if lower.ends_with(".reg") || e.source == "registry" {
        "registry"
    } else if lower.ends_with(".xml") {
        "xml"
    } else {
        "log"
    }
}

/// Origin of one event: file in the package, channel/provider, line.
/// `masked`: mask the path (folders) and the other texts like the report.
pub fn origin(a: &Analysis, idx: usize, masked: bool) -> SourceRef {
    let e = &a.events[idx];
    let m = |s: &str| {
        if masked {
            a.masker.mask(s)
        } else {
            s.to_string()
        }
    };
    let kind = source_kind(e);
    let name = if masked {
        a.masker.mask_file_name(file_name(&e.file))
    } else {
        file_name(&e.file).to_string()
    };
    let path = if masked {
        a.masker.mask_path(&e.file)
    } else {
        e.file.clone()
    };
    let channel = (kind == "evtx" && !e.channel.is_empty()).then(|| m(&e.channel));
    let provider =
        (matches!(kind, "evtx" | "etl") && !e.component.is_empty() && e.component != "ETW")
            .then(|| m(&e.component));
    let label = match (kind, &channel, &provider) {
        ("evtx", Some(c), _) => format!("Event log: {c}"),
        ("evtx", None, _) => format!("Event log: {name}"),
        ("etl", _, Some(p)) => format!("{name} · {p}"),
        _ => name.clone(),
    };
    let unit = match kind {
        "evtx" => "record",
        "etl" => "event",
        _ => "line",
    };
    let time = fmt_time(a, idx);
    SourceRef {
        label,
        name,
        path,
        kind: kind.into(),
        channel,
        provider,
        unit: unit.into(),
        lines: if e.line > 0 { vec![e.line] } else { Vec::new() },
        count: 1,
        first: time.clone(),
        last: time,
    }
}

/// Origins of a set of events, grouped by file and channel/provider; most
/// hits first, then by path. `idx` must be sorted (event order = time order).
pub fn origins(a: &Analysis, idx: &[usize], masked: bool) -> Vec<SourceRef> {
    let mut out: Vec<SourceRef> = Vec::new();
    // key: raw file + channel + provider (masking may merge distinct paths)
    let mut keys: Vec<(&str, &str, &str)> = Vec::new();
    for &i in idx {
        let Some(e) = a.events.get(i) else { continue };
        let key = (e.file.as_str(), e.channel.as_str(), e.component.as_str());
        let kind = source_kind(e);
        let key = if matches!(kind, "evtx" | "etl") {
            key
        } else {
            (key.0, "", "")
        };
        match keys.iter().position(|k| *k == key) {
            Some(p) => {
                let g = &mut out[p];
                g.count += 1;
                if e.line > 0 && g.lines.len() < MAX_SOURCE_LINES && !g.lines.contains(&e.line) {
                    g.lines.push(e.line);
                }
                let t = fmt_time(a, i);
                if t.is_some() {
                    if g.first.is_none() {
                        g.first = t.clone();
                    }
                    g.last = t;
                }
            }
            None => {
                keys.push(key);
                out.push(origin(a, i, masked));
            }
        }
    }
    for g in out.iter_mut() {
        g.lines.sort_unstable();
    }
    out.sort_by(|x, y| y.count.cmp(&x.count).then_with(|| x.path.cmp(&y.path)));
    out
}

/// File name without its numbers: "WindowsUpdate.20261208.112321.142.2.etl"
/// and its neighbours become "WindowsUpdate.*.etl", a GUID or a rotation date
/// likewise.
fn name_pattern(name: &str) -> String {
    let (stem, ext) = match name.rfind('.') {
        // "x.etl.003": the number is the rotation, not the extension
        Some(p) if !name[p + 1..].bytes().all(|b| b.is_ascii_digit()) => name.split_at(p),
        _ => (name, ""),
    };
    let sep = |c: char| matches!(c, '.' | '-' | '_');
    let variable = |t: &str| {
        t.bytes().any(|b| b.is_ascii_digit()) && t.bytes().all(|b| b.is_ascii_hexdigit())
            || t.len() >= 4 && t.bytes().all(|b| b.is_ascii_hexdigit())
    };
    let mut out = String::new();
    let mut rest = stem;
    let mut before = "";
    while !rest.is_empty() {
        let end = rest.find(sep).unwrap_or(rest.len());
        let token = &rest[..end];
        if variable(token) {
            if !out.ends_with('*') {
                out.push_str(before);
                out.push('*');
            }
        } else {
            out.push_str(before);
            out.push_str(token);
        }
        before = rest.get(end..end + 1).unwrap_or("");
        rest = rest.get(end + 1..).unwrap_or("");
    }
    out.push_str(ext);
    out
}

/// Origins put together: files of one kind (same name but for numbers) and
/// the same provider or channel make one group. Most hits first.
pub fn source_groups(list: &[SourceRef]) -> Vec<SourceGroup> {
    let mut out: Vec<(String, SourceGroup, std::collections::BTreeSet<&str>)> = Vec::new();
    for s in list {
        let key = match s.kind.as_str() {
            "evtx" => s.label.clone(),
            _ => match &s.provider {
                Some(p) => format!("{} · {p}", name_pattern(&s.name)),
                None => name_pattern(&s.name),
            },
        };
        match out.iter_mut().find(|(k, ..)| *k == key) {
            Some((_, g, files)) => {
                g.count += s.count;
                files.insert(&s.path);
                g.files = files.len();
                if g.files > 1 && g.kind != "evtx" {
                    g.label = key;
                }
            }
            None => out.push((
                key,
                SourceGroup {
                    label: s.label.clone(),
                    kind: s.kind.clone(),
                    files: 1,
                    count: s.count,
                },
                [s.path.as_str()].into(),
            )),
        }
    }
    let mut out: Vec<SourceGroup> = out.into_iter().map(|x| x.1).collect();
    out.sort_by_key(|g| std::cmp::Reverse(g.count));
    out
}

/// "WindowsUpdate.*.etl · WUTraceLogging, 161 files, 6313×; …" in one line.
pub fn source_line(f: &Finding) -> String {
    // one file: its lines are the shortest way to the entry
    if let [only] = f.sources.as_slice() {
        return origin_text(only);
    }
    const NAMED: usize = 3;
    let mut l: Vec<String> = f
        .source_groups
        .iter()
        .take(NAMED)
        .map(|g| {
            let files = if g.files > 1 {
                format!(", {} files", g.files)
            } else {
                String::new()
            };
            format!("{}{files}, {}×", g.label, g.count)
        })
        .collect();
    let rest = f.source_groups.len().saturating_sub(NAMED);
    if rest > 0 {
        l.push(format!("{rest} more"));
    }
    l.join("; ")
}

/// The first origins of a group of entries, the others counted.
fn place(list: &[SourceRef]) -> String {
    const NAMED: usize = 2;
    let mut l: Vec<String> = list.iter().take(NAMED).map(origin_text).collect();
    if list.len() > NAMED {
        l.push(format!("{} more", list.len() - NAMED));
    }
    l.join("; ")
}

/// One-line text of an origin for reports and the console:
/// "IntuneManagementExtension.log:12, 40 (3×)".
pub fn origin_text(s: &SourceRef) -> String {
    let mut o = s.label.clone();
    if !s.lines.is_empty() {
        let lines: Vec<String> = s.lines.iter().map(|l| l.to_string()).collect();
        let more = if s.count > s.lines.len() { ", …" } else { "" };
        match s.unit.as_str() {
            "line" => o.push_str(&format!(":{}{more}", lines.join(", "))),
            u => o.push_str(&format!(" ({u} {}{more})", lines.join(", "))),
        }
    }
    if s.count > 1 {
        o.push_str(&format!(" ({}×)", s.count));
    }
    o
}

pub fn evidence(a: &Analysis, idx: usize, masked: bool) -> Evidence {
    let e = &a.events[idx];
    // masked first: a name that is cut in two is no longer found
    let text = match masked {
        true => a.masker.mask(e.text(true)),
        false => e.text(false).to_string(),
    };
    Evidence {
        event: idx,
        file: if masked {
            a.masker.mask_path(&e.file)
        } else {
            e.file.clone()
        },
        line: e.line,
        time: fmt_time(a, idx),
        time_basis: TimeBasis::of(e),
        source: origin(a, idx, masked),
        text: crate::model::cut(&text, 1200),
    }
}

/// `11.2.1002.0`, `{GUID}`: nothing but a number or a GUID.
fn is_plain_value(s: &str) -> bool {
    let number = |s: &str| s.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    let guid = |s: &str| {
        s.len() == 36
            && s.bytes().enumerate().all(|(i, b)| match i {
                8 | 13 | 18 | 23 => b == b'-',
                _ => b.is_ascii_hexdigit(),
            })
    };
    number(s) || guid(s.trim_matches(['{', '}']))
}

/// Gaps named in one finding; the others are counted.
const MAX_FINDING_GAPS: usize = 3;

pub fn build(a: &Analysis, masked: bool) -> Report {
    let m = |s: &str| {
        if masked {
            a.masker.mask(s)
        } else {
            s.to_string()
        }
    };
    let mp = |s: &str| {
        if masked {
            a.masker.mask_path(s)
        } else {
            s.to_string()
        }
    };
    let devices = a.devices.labels(&m, &mp);
    let device = |n: u32| devices.get(n as usize).cloned().unwrap_or_default();
    // logical source names come from file names
    let ms = |s: &str| {
        if masked {
            a.masker.mask_file_name(s)
        } else {
            s.to_string()
        }
    };
    // A version, an ID or an OS fact: a number or a GUID is no name, also when
    // the same GUID stands behind "user" somewhere.
    let mv = |s: &str| {
        if is_plain_value(s) {
            s.to_string()
        } else {
            m(s)
        }
    };
    let db = codes::db();
    let mut findings = Vec::new();
    let calendar = crate::days::Calendar::new(&a.events);
    for (at, h) in a.hits.iter().enumerate() {
        let r = a.rule(h);
        let mut ev_idx: Vec<usize> = h.events.clone();
        ev_idx.sort();
        ev_idx.dedup();
        let pick: Vec<usize> = if ev_idx.len() <= MAX_EVIDENCE {
            ev_idx.clone()
        } else {
            let mut p: Vec<usize> = ev_idx[..2].to_vec();
            p.extend_from_slice(&ev_idx[ev_idx.len() - (MAX_EVIDENCE - 2)..]);
            p
        };
        let mut pick = pick;
        // every group is worth its line
        for i in crate::together::evidence(h) {
            if !pick.contains(&i) {
                pick.push(i);
            }
        }
        pick.extend(h.proof);
        pick.extend(&h.also[h.also.len().saturating_sub(MAX_ALSO)..]);
        let mut codes_found: Vec<u32> = Vec::new();
        for i in &ev_idx {
            for c in codes::extract_codes(a.events[*i].first_line()) {
                if !codes_found.contains(&c) {
                    codes_found.push(c);
                }
            }
            if codes_found.len() >= 4 {
                break;
            }
        }
        let mut code_info = Vec::new();
        for c in codes_found.iter().take(4) {
            let context = r.def.code_context.as_deref();
            let general = db.explain(*c).into_iter().next();
            // the text of the component behind it, where it says more
            let own = context
                .and_then(|x| db.explain_in(*c, Some(x)).into_iter().nth(1))
                .filter(|i| {
                    general
                        .as_ref()
                        .is_some_and(|g| g.text != i.text && !i.name.starts_with(&g.name))
                });
            code_info.extend(general);
            code_info.extend(own);
        }
        let severity = h.severity(&a.rules);
        let mut lines: Vec<usize> = h.lines().collect();
        lines.sort();
        lines.dedup();
        let mut read: Vec<&str> = (lines.iter().filter_map(|&i| a.events.get(i)))
            .map(|e| e.source.as_str())
            .collect();
        read.sort();
        read.dedup();
        let concerning = crate::areas::db().concerning(&r.def.needs_sources, &read, &a.gaps);
        let mut gaps: Vec<String> = (concerning.iter().take(MAX_FINDING_GAPS))
            .map(|g| m(&format!("{}: {}", g.what, g.why)))
            .collect();
        if concerning.len() > gaps.len() {
            gaps.push(format!("{} more", concerning.len() - gaps.len()));
        }
        let (confidence, confidence_reason) =
            crate::assess::with_gaps(crate::assess::confidence(r, h), &gaps);
        let uncertain_order = crate::certainty::uncertain_order(a, h, masked);
        let mut assessment = match h.note.is_empty() {
            true => r.def.reason.clone(),
            false => crate::later::finish(&m(&h.note)),
        };
        let on = h.device.map(device).unwrap_or_default();
        if !on.is_empty() {
            assessment = format!("On {on}: {assessment}")
                .trim_end_matches([':', ' '])
                .into();
        }
        if let Some(x) = &uncertain_order {
            let blank = if assessment.is_empty() { "" } else { " " };
            assessment.push_str(&format!("{blank}{}", x.text));
        }
        let rating = h.rating.clone();
        let rating = rating.unwrap_or_else(|| crate::action::rate(r, h));
        let sources = origins(a, &lines, masked);
        let hits: Vec<&Event> = h.events.iter().filter_map(|&i| a.events.get(i)).collect();
        let per_day = calendar.count(&hits, &read);
        findings.push(Finding {
            rule_id: r.def.id.clone(),
            severity,
            severity_reason: r.def.reason.clone(),
            title: r.def.title.clone(),
            cause: r.def.cause.clone(),
            fix: r.def.fix.text(),
            advice: crate::advice::build(a, at, masked),
            refs: r.def.refs.clone(),
            subject: h.subject.as_ref().map(|s| m(&a.subject_label(s))),
            device: on,
            on: match h.device {
                Some(d) => [d].into(),
                None => h.events.iter().map(|&i| a.events[i].device).collect(),
            },
            count: h.count,
            first: ev_idx.first().and_then(|i| fmt_time(a, *i)),
            last: ev_idx
                .iter()
                .rev()
                .find(|i| a.events[**i].utc.is_some())
                .or(ev_idx.last())
                .and_then(|i| fmt_time(a, *i)),
            last_success: h.last_success.and_then(|i| fmt_time(a, i)),
            per_day: per_day.days,
            earlier_hits: per_day.earlier,
            later_hits: per_day.later,
            untimed_hits: per_day.untimed,
            per_day_unit: crate::days::unit(h.count, h.events.len()),
            during_shutdown: h.during_shutdown,
            codes: code_info,
            source_groups: source_groups(&sources),
            source_line: String::new(),
            sources,
            evidence: pick.iter().map(|i| evidence(a, *i, masked)).collect(),
            standing: h.standing,
            confidence,
            confidence_reason,
            gaps,
            cause_label: match h.components.is_empty() {
                true => confidence.cause_label().into(),
                false => "Root cause".into(),
            },
            components: crate::together::lines(h, &|i| fmt_time(a, i), &|list| {
                place(&origins(a, list, masked))
            }),
            statements: crate::evidence::statements(a, h, a.judged[at].as_ref(), &ev_idx, masked),
            assessment,
            uncertain_order,
            effect: rating.effect,
            action: rating.need,
            action_reason: m(&rating.why),
            group: rating.group,
            belongs_to: h.belongs_to.map(|i| BelongsTo {
                finding: i,
                rule_id: a.rule(&a.hits[i]).def.id.clone(),
            }),
            parts: (0..a.hits.len())
                .filter(|&k| a.hits[k].belongs_to == Some(at))
                .collect(),
        });
        if let Some(f) = findings.last_mut() {
            f.source_line = source_line(f);
        }
    }

    let flows: Vec<Flow> = a
        .flows
        .iter()
        .map(|f| {
            let mut f = f.clone();
            f.device_name = device(f.device);
            f.name = f.name.map(|n| m(&n));
            if let Some(h) = f.hint.as_mut() {
                h.text = ms(&h.text);
            }
            if let Some(x) = f.execution.as_mut() {
                x.user_id = x.user_id.as_ref().map(|v| m(v));
            }
            for s in f.steps.iter_mut() {
                s.detail = m(&s.detail);
            }
            let attempts = f.attempts.iter_mut().flat_map(|a| &mut a.stages);
            for s in f.history.iter_mut().chain(attempts) {
                s.state = m(&s.state);
            }
            for a in f.attempts.iter_mut() {
                a.session = m(&a.session);
                if let Some(x) = a.execution.as_mut() {
                    x.user_id = x.user_id.as_ref().map(|v| m(v));
                }
            }
            f.users = Default::default();
            for x in f.still_failed.iter_mut() {
                x.session = m(&x.session);
            }
            for x in f.relations.iter_mut() {
                x.name = x.name.as_ref().map(|n| m(n));
            }
            f
        })
        .collect();
    // same definition as the flow list (render and window): "Exit N" counts
    let failed = flows
        .iter()
        .filter(|f| crate::render::flow_failed(&f.outcome))
        .count();
    let failed_historical = flows
        .iter()
        .filter(|f| f.standing == Some(Standing::Historical))
        .count();

    let clusters = a
        .clusters
        .iter()
        .map(|c| ClusterOut {
            // masked before the numbers are replaced: a name with digits
            // in it would no longer match what the masker knows
            pattern: match a.events.get(c.first) {
                Some(e) if masked => crate::analyze::masked_cluster_pattern(&m(e.first_line())),
                _ => m(&c.pattern),
            },
            source: ms(&c.source),
            count: c.count,
            first: fmt_time(a, c.first),
            last: fmt_time(a, c.last),
            codes: c
                .codes
                .iter()
                .flat_map(|x| db.explain(*x).into_iter().take(1))
                .collect(),
            example: evidence(a, c.first, masked),
        })
        .collect();

    // timeline: rule hits (non-noise), flow steps, errors/warnings of IME sources and evtx
    let mut sev: Vec<Option<(Severity, String)>> = vec![None; a.events.len()];
    for h in &a.hits {
        let r = a.rule(h);
        for i in h.lines() {
            let severity = h.severity(&a.rules);
            if sev[i].as_ref().is_none_or(|(s, _)| severity < *s) {
                sev[i] = Some((severity, r.def.id.clone()));
            }
        }
    }
    let mut in_flow = vec![false; a.events.len()];
    for f in &a.flows {
        for s in &f.steps {
            if let Some(x) = in_flow.get_mut(s.event) {
                *x = true;
            }
        }
    }
    let pmpc_label: std::collections::HashMap<usize, &String> =
        a.pmpc.labels.iter().map(|(i, l)| (*i, l)).collect();
    let in_chain = crate::chains::places(&a.chains);
    let chains = crate::chains::report(a, &devices, &m);
    let led_to = crate::chains::leads_to(&chains);
    let mut rows = Vec::new();
    let mut truncated = false;
    for e in &a.events {
        let s = &sev[e.idx];
        let keep = s.as_ref().is_some_and(|(x, _)| *x != Severity::Noise)
            || in_flow[e.idx]
            || pmpc_label.contains_key(&e.idx)
            || e.level == Level::Error;
        if !keep {
            continue;
        }
        if rows.len() >= MAX_TIMELINE {
            truncated = true;
            if !led_to.contains(&e.idx) {
                continue;
            }
        }
        let severity = match s {
            Some((x, _)) => x.as_str().to_string(),
            None if e.level == Level::Error => "error".into(),
            None => "step".into(),
        };
        rows.push(TimelineRow {
            event: e.idx,
            time: fmt_time(a, e.idx),
            time_basis: TimeBasis::of(e),
            severity,
            source: ms(&e.source),
            subject: a
                .subject
                .get(e.idx)
                .cloned()
                .flatten()
                .map(|id| m(&a.subject_label(&id)))
                .or_else(|| pmpc_label.get(&e.idx).map(|l| m(l))),
            device_name: device(e.device),
            text: crate::model::cut(&m(first_line(e.text(masked))), 400),
            rule: s.as_ref().map(|(_, id)| id.clone()),
            chain: in_chain.get(&e.idx).copied(),
        });
    }

    let (key_events, key_events_left_out) = crate::keyevents::build(a, &devices, &m);

    // main findings: what belongs to one is not counted again
    let main = || findings.iter().filter(|f| f.belongs_to.is_none());
    let number = |sev: Severity| main().filter(|f| f.severity == sev).count();
    let (blockers, warnings) = (number(Severity::Blocker), number(Severity::Warning));
    let active = |sev: Severity| {
        main()
            .filter(|f| f.severity == sev && f.standing.is_active())
            .count()
    };
    let (active_blockers, active_warnings) = (active(Severity::Blocker), active(Severity::Warning));
    let failed_without_finding = failed_without_finding(a);
    let not_analysed = not_analysed(a, masked);
    let analysed = not_analysed.len() < a.inputs.len();
    let verdict = if !analysed {
        nothing_analysed(&not_analysed)
    } else {
        let mut limits = Vec::new();
        if !not_analysed.is_empty() {
            limits.push(some_not_analysed(&not_analysed, a.inputs.len()));
        }
        if a.incomplete_files > 0 {
            let text = read_in_part(a.incomplete_files, " in the package");
            limits.push(format!("{text}, see the gaps."));
        }
        if failed_without_finding > 0 {
            limits.push(format!(
                "{failed_without_finding} {} failed without an open finding, see the failed flows.",
                match failed_without_finding {
                    1 => "app or script",
                    _ => "apps or scripts",
                }
            ));
        }
        head(&findings, &limits.join(" "))
    };
    let times: Vec<usize> = a
        .events
        .iter()
        .filter(|e| e.utc.is_some())
        .map(|e| e.idx)
        .collect();
    let tz = &a.tz;
    let mut time_note = String::new();
    if let Some(o) = tz.user_offset {
        time_note.push_str(&format!(
            "Text logs without time zone converted with --tz UTC{:+03}:{:02}. ",
            o / 60,
            (o % 60).abs()
        ));
    } else if tz.inferred_events > 0 {
        time_note.push_str(&format!(
            "{} entries without time zone: offset taken from {} (seen: {}); {}. ",
            tz.inferred_events,
            match (tz.from_logs, tz.from_collector) {
                (true, true) => {
                    "the package's PSADT/ConfigMgr timestamps or the log of the collector that built the package, whichever is nearer in time"
                }
                (false, true) => "the log of the collector that built the package",
                _ => "the package's PSADT/ConfigMgr timestamps",
            },
            tz.offsets_seen.iter().map(|o| format!("UTC{:+03}:{:02}", o / 60, (o % 60).abs())).collect::<Vec<_>>().join(", "),
            if tz.ruled_events == tz.inferred_events {
                "each entry has the offset of its own day, by the time zone rule the collector noted"
            } else if tz.from_logs || !tz.from_collector {
                "uncertain by ±1 h around DST changes"
            } else if tz.inferred_days {
                "it is the one of the day of collection, entries from before a DST change are 1 h off"
            } else {
                "it is the one of the day of collection"
            }
        ));
    }
    if tz.local_only {
        time_note
            .push_str("All times are the local time of the device; no source states a time zone. ");
    } else if tz.unknown_events > 0 {
        time_note.push_str(&format!(
            "{} entries without time zone reference shown as UTC (?). ",
            tz.unknown_events
        ));
    }
    if let Some(c) = a.last_run_from {
        time_note.push_str(&format!(
            "Only the last run from {} {} (--last-run). ",
            c.format("%Y-%m-%d %H:%M:%S"),
            if tz.local_only { "local time" } else { "UTC" }
        ));
    }
    if a.dropped_dupes > 0 {
        time_note.push_str(&format!(
            "{} duplicate entries from rotated logs merged.",
            a.dropped_dupes
        ));
    }

    let covered: std::collections::HashSet<usize> =
        (a.hits.iter().flat_map(|h| h.events.iter().copied())).collect();
    let around = crate::handoff::Around::of(a);
    let without_rule = crate::handoff::collect(&a.events, &covered, &around);
    let mut unmatched_errors =
        crate::handoff::listed(&a.events, &without_rule, &around, masked, &m);
    // named after a file, like every other source
    for g in unmatched_errors.groups.iter_mut() {
        g.source = ms(&g.source);
    }
    let needs_investigation = crate::investigate::build(a, &without_rule, &around, masked, &m);

    let summary = Summary {
        verdict: m(&verdict),
        analysed,
        not_analysed,
        incomplete_files: a.incomplete_files,
        blockers,
        warnings,
        active_blockers,
        active_warnings,
        context: number(Severity::Context),
        noise: number(Severity::Noise),
        overview: crate::action::overview(&findings),
        belonging: findings.len() - main().count(),
        flows: flows.len(),
        flows_failed: failed,
        flows_failed_historical: failed_historical,
        failed_without_finding,
        events: a.events.len(),
        files: a.sources.len(),
        first: times.first().and_then(|i| fmt_time(a, *i)),
        last: times.last().and_then(|i| fmt_time(a, *i)),
        time_note: time_note.trim().to_string(),
        local_time: tz.local_only,
        coverage: crate::areas::incomplete(&a.areas),
        duration_ms: a.duration_ms,
    };

    let mut report = Report {
        tool: "norn-trace".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated_utc: chrono::Utc::now()
            .format("%Y-%m-%d %H:%M:%S UTC")
            .to_string(),
        // a local path of the operator: with Mask only the (masked) file name
        inputs: a
            .inputs
            .iter()
            .map(|s| if masked { mp(file_name(s)) } else { s.clone() })
            .collect(),
        masked,
        masking: if masked { a.masker.stats() } else { Vec::new() },
        secrets: if masked {
            a.secrets.iter().map(|(k, n)| (k.clone(), *n)).collect()
        } else {
            Vec::new()
        },
        coords: a
            .coords
            .iter()
            .map(|c| crate::coords::Coord {
                value: match c.key.as_str() {
                    "first" | "last" | "collected" | "model" | "join" => c.value.clone(),
                    "os" | "build" => mv(&c.value),
                    _ => m(&c.value),
                },
                ..c.clone()
            })
            .collect(),
        summary,
        findings,
        flows,
        clusters,
        gaps: {
            let own = a.gaps.iter().map(|g| Gap {
                kind: g.kind,
                sources: g.sources.iter().map(|s| ms(s)).collect(),
                what: m(&g.what),
                why: m(&g.why),
                impact: g.impact.clone(),
            });
            let mut all: Vec<Gap> = own.chain(zone_gaps(a, &devices)).collect();
            all.sort_by_key(|g| g.kind);
            all
        },
        areas: a.areas.clone(),
        device: crate::parse::dsreg::rows(&a.dsreg, &m, &mp),
        installed: a.installed.iter().map(|(k, v)| (m(k), mv(v))).collect(),
        sources: a
            .sources
            .iter()
            .map(|s| SourceInfo {
                file: mp(&s.file),
                source: ms(&s.source),
                first: s.first,
                last: s.last,
                kind: s.kind.clone(),
                events: s.events,
                note: s.note.clone(),
                status: s.status.clone(),
            })
            .collect(),
        archives: a
            .archives
            .iter()
            .map(|(p, k, n)| (mp(p), k.clone(), *n))
            .collect(),
        timeline: rows,
        timeline_truncated: truncated,
        key_events,
        key_events_left_out,
        chains,
        unmatched_errors,
        needs_investigation,
        apps: a
            .apps
            .iter()
            .map(|x| crate::state::AppState {
                device_name: device(x.device),
                key: mp(&x.key),
                file: mp(&x.file),
                name: m(&x.name),
                id: mv(&x.id),
                version: mv(&x.version),
                package: mv(&x.package),
                context: m(&x.context),
                ..x.clone()
            })
            .collect(),
        os: a
            .os
            .iter()
            .map(|o| crate::state::OsFact {
                label: m(&o.label),
                value: mv(&o.value),
                source: mp(&o.source),
            })
            .collect(),
        remediations: a
            .remediations
            .iter()
            .map(|x| {
                // its texts were kept longer until the names in them are masked
                let m = |s: &str| crate::later::finish(&m(s));
                let mo = |o: &Option<String>| o.as_ref().map(|v| m(v));
                let mut r = crate::remediations::Remediation {
                    device_name: device(x.device),
                    name: mo(&x.name),
                    script_log: x.script_log.as_ref().map(|v| ms(v)),
                    execution: ExecContext {
                        user_id: mo(&x.execution.user_id),
                        ..x.execution.clone()
                    },
                    first_run: x.first_event.and_then(|i| fmt_time(a, i)),
                    last_run: x.last_event.and_then(|i| fmt_time(a, i)),
                    result_run: x.result_event.and_then(|i| fmt_time(a, i)),
                    history: x
                        .history
                        .iter()
                        .map(|h| crate::remediations::StateCount {
                            last: h.last_event.and_then(|i| fmt_time(a, i)),
                            ..h.clone()
                        })
                        .collect(),
                    run_list: x
                        .run_list
                        .iter()
                        .map(|r| {
                            let mut r = r.clone();
                            r.start = r.event.and_then(|i| fmt_time(a, i));
                            r.reason = m(&r.reason);
                            r.user_id = mo(&r.user_id);
                            r.execution.user_id = mo(&r.execution.user_id);
                            r
                        })
                        .collect(),
                    detect_output: mo(&x.detect_output),
                    detect_error: mo(&x.detect_error),
                    remediate_output: mo(&x.remediate_output),
                    remediate_error: mo(&x.remediate_error),
                    post_output: mo(&x.post_output),
                    post_error: mo(&x.post_error),
                    reason: m(&x.reason),
                    errors: x.errors.iter().map(|v| m(v)).collect(),
                    registry: x.registry.iter().map(|(k, v)| (k.clone(), m(v))).collect(),
                    scripts: x
                        .scripts
                        .iter()
                        .map(|sf| crate::remediations::ScriptFile {
                            path: mp(&sf.path),
                            head: sf.head.iter().map(|l| m(l)).collect(),
                            ..sf.clone()
                        })
                        .collect(),
                    ..x.clone()
                };
                // from the masked texts
                r.lookup = r.find_policy();
                r
            })
            .collect(),
        pmpc: a
            .pmpc
            .for_report(&|i| fmt_time(a, i), &m, &mv, &mp, &device),
        kbs: crate::state::kb_mentions(&a.events, a.tz.local_only)
            .into_iter()
            .map(|(k, n, f, l, ex)| (k, n, f, l, crate::model::cut(&m(&ex), 300)))
            .collect(),
        contradictions: crate::contradict::report(a, masked),
        questions: crate::questions::report(a, &devices, masked),
        restarts: crate::restarts::for_report(
            &a.restarts,
            &devices,
            &a.events,
            &|i| fmt_time(a, i),
            &m,
            &mp,
        ),
        windows: crate::handoff::blocker_windows(a, 15, 80, masked, &m),
    };
    let wrong = crate::check::gaps(&report);
    if !wrong.is_empty() {
        report.gaps.extend(wrong);
        report.gaps.sort_by_key(|g| g.kind);
    }
    report
}

pub fn to_json(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}

/// Suggested file name (without extension) of a saved report: host name and day
/// of the last event. With Mask on the name carries no host name, only day and
/// time, like the files of the command line.
pub fn file_stem(r: &Report) -> String {
    let get = |key: &str| {
        r.coords
            .iter()
            .find(|c| c.key == key)
            .map(|c| c.value.as_str())
    };
    stem(get("host").filter(|_| !r.masked), get("last"))
}

fn stem(host: Option<&str>, last: Option<&str>) -> String {
    let mut out = String::from("norn-trace-report");
    // the value comes from a log: only characters every file system takes
    let host: String = host
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
        .take(63)
        .collect();
    let last = last.unwrap_or_default();
    let day = last
        .get(..10)
        .filter(|d| d.chars().all(|c| c.is_ascii_digit() || c == '-'));
    if !host.is_empty() {
        out = format!("{out}_{host}");
    }
    if let Some(day) = day {
        out = format!("{out}_{day}");
        let time: String = last
            .get(11..16)
            .unwrap_or_default()
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if host.is_empty() && time.len() == 4 {
            out = format!("{out}_{time}");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src(name: &str, provider: Option<&str>, count: usize) -> SourceRef {
        SourceRef {
            label: match provider {
                Some(p) => format!("{name} · {p}"),
                None => name.into(),
            },
            name: name.into(),
            path: format!("x/{name}"),
            kind: if provider.is_some() { "etl" } else { "log" }.into(),
            channel: None,
            provider: provider.map(|p| p.into()),
            unit: "line".into(),
            lines: vec![1],
            count,
            first: None,
            last: None,
        }
    }

    /// Files of one kind are one source, however many there are.
    /// The findings of the synthetic sample as a mould for others.
    fn mould() -> Finding {
        let dir = std::env::temp_dir().join(format!("norn-head-{:?}", std::thread::current().id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("sample.zip");
        crate::sample::generate(&p, 2).unwrap();
        let a = crate::analyze::run(&crate::analyze::Options {
            inputs: vec![p],
            ..Default::default()
        });
        let r = build(&a.unwrap(), true);
        std::fs::remove_dir_all(&dir).ok();
        r.findings.into_iter().next().unwrap()
    }

    #[test]
    fn the_head_says_what_has_to_be_done() {
        let mould = mould();
        let f = |title: &str, severity, action, standing| Finding {
            title: title.into(),
            subject: None,
            severity,
            action,
            standing,
            belongs_to: None,
            parts: Vec::new(),
            ..mould.clone()
        };
        use Severity::{Blocker as B, Context as C, Warning as W};
        use Standing::{Active as A, Historical as H, Resolved as R};
        let fix = |t| f(t, W, Need::Yes, A);
        let old = f("old", W, Need::No, H);
        let part = "1 file in the package could not be read completely, see the gaps.";
        let mut app = f("fails", B, Need::Yes, A);
        app.subject = Some("Contoso".into());
        let mut below = fix("below");
        below.belongs_to = Some(BelongsTo {
            finding: 0,
            rule_id: "X".into(),
        });
        for (list, limits, want) in [
            (vec![], "", "No blockers and no warnings in the available sources."),
            (vec![f("info", C, Need::No, A)], "", "No blockers and no warnings in the available sources."),
            // a script with an error is no blocker, and the head names it
            (vec![fix("a script")], "", "No blockers. 1 thing to fix: a script."),
            (vec![app.clone(), below], "", "1 active blocker(s). 1 thing to fix: fails – Contoso."),
            (
                vec![fix("a"), fix("b"), fix("c"), fix("d"), fix("e"), f("x", W, Need::CheckFirst, A)],
                "",
                "No blockers. 5 things to fix: a; b; c; 2 more. 1 to check first.",
            ),
            (vec![f("x", W, Need::CheckFirst, A)], "", "No blockers. 1 to check first: x."),
            // a blocker is named, whatever has to be done
            (
                vec![fix("a"), f("newer", B, Need::CheckFirst, A), f("x", W, Need::CheckFirst, A)],
                "",
                "1 active blocker(s). 1 thing to fix: a. 2 to check first: newer; 1 more.",
            ),
            (vec![app, f("old", B, Need::No, H)], "", "1 active blocker(s) (1 older or undated). 1 thing to fix: fails – Contoso."),
            (vec![f("old", B, Need::No, H)], "", "No active blockers (1 older or undated). Nothing open that needs action in the available sources."),
            (vec![old.clone()], "", "No blockers. Nothing open that needs action in the available sources."),
            // a rule somebody wrote asks for nothing: an active blocker is named all the same
            (vec![f("own", B, Need::No, A)], "", "1 active blocker(s). 1 with a rule that asks for nothing: own."),
            (
                vec![fix("a"), f("own", B, Need::No, A)],
                "",
                "1 active blocker(s). 1 with a rule that asks for nothing: own. 1 thing to fix: a.",
            ),
            (vec![f("over", C, Need::No, R)], "", "No blockers and no warnings in the available sources."),
            // what was not read stands before every "nothing"
            (vec![], part, "1 file in the package could not be read completely, see the gaps. No blockers and no warnings in the available sources."),
            (vec![old], part, "1 file in the package could not be read completely, see the gaps. No blockers. Nothing open that needs action in the available sources."),
            (vec![f("x", W, Need::CheckFirst, A)], part, "1 file in the package could not be read completely, see the gaps. No blockers. 1 to check first: x."),
            (vec![fix("a")], part, "No blockers. 1 thing to fix: a. 1 file in the package could not be read completely, see the gaps."),
        ] {
            assert_eq!(head(&list, limits), want);
        }
    }

    #[test]
    fn files_of_one_kind_are_one_group() {
        let wu = Some("WUTraceLogging");
        let l = [
            src("WindowsUpdate.20260108.112321.142.2.etl", wu, 40),
            src("WindowsUpdate.20260109.082321.007.11.etl", wu, 30),
            src("AgentExecutor-20260115-165501.log", None, 5),
            src("AgentExecutor.log", None, 50),
        ];
        let g = source_groups(&l);
        assert_eq!(g[0].label, "WindowsUpdate.*.etl · WUTraceLogging");
        assert_eq!((g[0].files, g[0].count), (2, 70));
        assert_eq!(g[1].label, "AgentExecutor.log");
        // a single file keeps its name
        assert_eq!(g[2].label, "AgentExecutor-20260115-165501.log");
    }

    #[test]
    fn name_patterns() {
        for (n, p) in [
            (
                "UpdateSessionOrchestration.0f8fad5b-d9cb-469f-a165-70867728950e.3.etl",
                "UpdateSessionOrchestration.*.etl",
            ),
            (
                "CloudExperienceHostOobe.etl.003",
                "CloudExperienceHostOobe.etl.*",
            ),
            (
                "Collector_Autopilot_2026_1_2_14_18_8.etl",
                "Collector_Autopilot_*.etl",
            ),
            ("AppWorkload.log", "AppWorkload.log"),
        ] {
            assert_eq!(name_pattern(n), p);
        }
    }

    #[test]
    fn a_saved_report_is_named_after_its_host() {
        let last = Some("2026-01-02 03:04:05");
        assert_eq!(
            stem(Some("PC-0123"), last),
            "norn-trace-report_PC-0123_2026-01-02"
        );
        // Mask on: no host name
        assert_eq!(stem(None, last), "norn-trace-report_2026-01-02_0304");
        assert_eq!(stem(Some("PC-0123"), None), "norn-trace-report_PC-0123");
        assert_eq!(
            stem(Some("..\\a/b:c*"), None),
            "norn-trace-report_abc",
            "nothing a path could be made of"
        );
        assert_eq!(stem(None, None), "norn-trace-report");
        assert_eq!(stem(None, Some("unknown")), "norn-trace-report");
    }

    /// Only a number or a GUID stays as it is; a word may be a name.
    #[test]
    fn a_plain_value_is_a_number_or_a_guid() {
        let guid = "0f8fad5b-d9cb-469f-a165-70867728950e";
        for v in ["11.2.1002.0", "19045", guid, &format!("{{{guid}}}")] {
            assert!(is_plain_value(v), "{v}");
        }
        for v in [
            "bob",
            "PC0123",
            "1.2-bob",
            "10.0 (bob)",
            "{bob}",
            &guid[1..],
        ] {
            assert!(!is_plain_value(v), "{v}");
        }
    }
}
