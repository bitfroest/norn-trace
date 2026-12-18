//! Report model (masked or not) built from an `Analysis`, plus JSON output.

use crate::analyze::Analysis;
use crate::codes;
use crate::model::{
    CodeInfo, Event, Evidence, Finding, Flow, Gap, Level, Severity, SourceInfo, SourceRef,
};
use serde::Serialize;

pub const MAX_EVIDENCE: usize = 6;
pub const MAX_TIMELINE: usize = 4000;
/// Line numbers kept per source of a finding.
pub const MAX_SOURCE_LINES: usize = 5;

#[derive(Debug, Clone, Serialize)]
pub struct Summary {
    pub verdict: String,
    pub blockers: usize,
    pub warnings: usize,
    pub context: usize,
    pub noise: usize,
    pub flows: usize,
    pub flows_failed: usize,
    pub events: usize,
    pub files: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    pub time_note: String,
    pub duration_ms: u128,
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
    pub severity: String,
    pub source: String,
    pub subject: Option<String>,
    pub text: String,
    pub rule: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub tool: String,
    pub version: String,
    pub generated_utc: String,
    pub inputs: Vec<String>,
    pub masked: bool,
    pub masking: Vec<(String, usize)>,
    /// Key facts (host name, OS, IDs, user, period), masked like the rest.
    pub coords: Vec<crate::coords::Coord>,
    pub summary: Summary,
    pub findings: Vec<Finding>,
    pub flows: Vec<Flow>,
    pub clusters: Vec<ClusterOut>,
    pub gaps: Vec<Gap>,
    pub device: Vec<(String, String)>,
    pub installed: Vec<(String, String)>,
    pub sources: Vec<SourceInfo>,
    pub archives: Vec<(String, String, usize)>,
    pub timeline: Vec<TimelineRow>,
    pub timeline_truncated: bool,
    /// Event-log errors no rule covers (grouped, nearest to a blocker first).
    pub unmatched_errors: crate::handoff::Unmatched,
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
    /// Rows of all sources around each blocker (LLM export).
    #[serde(skip)]
    pub windows: Vec<crate::handoff::Window>,
}

pub fn fmt_time(a: &Analysis, idx: usize) -> Option<String> {
    let e = a.events.get(idx)?;
    let utc = e.utc?;
    let local = e.local?;
    let off = e.offset_min.unwrap_or(0);
    let tz = match e.tz {
        crate::model::TzBasis::Unknown => "?".to_string(),
        _ => format!("UTC{:+03}:{:02}", off / 60, (off % 60).abs()),
    };
    let _ = utc;
    Some(format!("{} {}", local.format("%Y-%m-%d %H:%M:%S"), tz))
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
    let text: String = e.message.chars().take(1200).collect();
    Evidence {
        event: idx,
        file: if masked {
            a.masker.mask_path(&e.file)
        } else {
            e.file.clone()
        },
        line: e.line,
        time: fmt_time(a, idx),
        source: origin(a, idx, masked),
        text: if masked { a.masker.mask(&text) } else { text },
    }
}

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
    // logical source names come from file names
    let ms = |s: &str| {
        if masked {
            a.masker.mask_file_name(s)
        } else {
            s.to_string()
        }
    };
    let db = codes::db();
    let mut findings = Vec::new();
    for h in &a.hits {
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
            code_info.extend(db.explain(*c).into_iter().take(1));
        }
        findings.push(Finding {
            rule_id: r.def.id.clone(),
            severity: r.def.severity,
            severity_reason: r.def.reason.clone(),
            title: r.def.title.clone(),
            cause: r.def.cause.clone(),
            fix: r.def.fix.clone(),
            refs: r.def.refs.clone(),
            subject: h.subject.as_ref().map(|s| m(&a.subject_label(s))),
            count: h.count,
            first: ev_idx.first().and_then(|i| fmt_time(a, *i)),
            last: ev_idx.last().and_then(|i| fmt_time(a, *i)),
            codes: code_info,
            sources: origins(a, &ev_idx, masked),
            evidence: pick.iter().map(|i| evidence(a, *i, masked)).collect(),
        });
    }

    let flows: Vec<Flow> = a
        .flows
        .iter()
        .map(|f| {
            let mut f = f.clone();
            f.name = f.name.map(|n| m(&n));
            for s in f.steps.iter_mut() {
                s.detail = m(&s.detail);
            }
            f
        })
        .collect();
    // same definition as the flow list (render and window): "Exit N" counts
    let failed = flows
        .iter()
        .filter(|f| crate::render::flow_failed(&f.outcome))
        .count();

    let clusters = a
        .clusters
        .iter()
        .map(|c| ClusterOut {
            pattern: m(&c.pattern),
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
        for i in &h.events {
            if sev[*i].as_ref().is_none_or(|(s, _)| r.def.severity < *s) {
                sev[*i] = Some((r.def.severity, r.def.id.clone()));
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
            break;
        }
        let severity = match s {
            Some((x, _)) => x.as_str().to_string(),
            None if e.level == Level::Error => "error".into(),
            None => "step".into(),
        };
        rows.push(TimelineRow {
            event: e.idx,
            time: fmt_time(a, e.idx),
            severity,
            source: ms(&e.source),
            subject: a
                .subject
                .get(e.idx)
                .cloned()
                .flatten()
                .map(|id| m(&a.subject_label(&id)))
                .or_else(|| pmpc_label.get(&e.idx).map(|l| m(l))),
            text: m(&e.first_line().chars().take(400).collect::<String>()),
            rule: s.as_ref().map(|(_, id)| id.clone()),
        });
    }

    let blockers = findings
        .iter()
        .filter(|f| f.severity == Severity::Blocker)
        .count();
    let warnings = findings
        .iter()
        .filter(|f| f.severity == Severity::Warning)
        .count();
    let verdict = if blockers > 0 {
        let top: Vec<String> = findings
            .iter()
            .filter(|f| f.severity == Severity::Blocker)
            .take(3)
            .map(|f| match &f.subject {
                Some(s) => format!("{} – {}", f.title, s),
                None => f.title.clone(),
            })
            .collect();
        format!("{blockers} blocker(s) found: {}", top.join("; "))
    } else if warnings > 0 {
        format!("No blockers, {warnings} warning(s).")
    } else {
        "No blockers and no warnings in the available sources.".into()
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
            "{} entries without time zone: offset taken from the package's PSADT/ConfigMgr timestamps (seen: {}); uncertain by ±1 h around DST changes. ",
            tz.inferred_events,
            tz.offsets_seen.iter().map(|o| format!("UTC{:+03}:{:02}", o / 60, (o % 60).abs())).collect::<Vec<_>>().join(", ")
        ));
    }
    if tz.unknown_events > 0 {
        time_note.push_str(&format!(
            "{} entries without time zone reference shown as UTC (?). ",
            tz.unknown_events
        ));
    }
    if let Some(c) = a.last_run_from {
        time_note.push_str(&format!(
            "Only the last run from {} UTC (--last-run). ",
            c.format("%Y-%m-%d %H:%M:%S")
        ));
    }
    if a.dropped_dupes > 0 {
        time_note.push_str(&format!(
            "{} duplicate entries from rotated logs merged.",
            a.dropped_dupes
        ));
    }

    let summary = Summary {
        verdict: m(&verdict),
        blockers,
        warnings,
        context: findings
            .iter()
            .filter(|f| f.severity == Severity::Context)
            .count(),
        noise: findings
            .iter()
            .filter(|f| f.severity == Severity::Noise)
            .count(),
        flows: flows.len(),
        flows_failed: failed,
        events: a.events.len(),
        files: a.sources.len(),
        first: times.first().and_then(|i| fmt_time(a, *i)),
        last: times.last().and_then(|i| fmt_time(a, *i)),
        time_note: time_note.trim().to_string(),
        duration_ms: a.duration_ms,
    };

    Report {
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
        coords: a
            .coords
            .iter()
            .map(|c| crate::coords::Coord {
                value: match c.key.as_str() {
                    "first" | "last" | "os" | "build" | "model" | "join" => c.value.clone(),
                    _ => m(&c.value),
                },
                ..c.clone()
            })
            .collect(),
        summary,
        findings,
        flows,
        clusters,
        gaps: a
            .gaps
            .iter()
            .map(|g| Gap {
                what: m(&g.what),
                why: m(&g.why),
                impact: g.impact.clone(),
            })
            .collect(),
        device: a.device.iter().map(|(k, v)| (k.clone(), m(v))).collect(),
        installed: a.installed.iter().map(|(k, v)| (m(k), v.clone())).collect(),
        sources: a
            .sources
            .iter()
            .map(|s| SourceInfo {
                file: mp(&s.file),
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
        unmatched_errors: {
            let covered: std::collections::HashSet<usize> = a
                .hits
                .iter()
                .flat_map(|h| h.events.iter().copied())
                .collect();
            crate::handoff::unmatched_errors(
                &a.events,
                &covered,
                &crate::handoff::blocker_times(a),
                &m,
            )
        },
        apps: a
            .apps
            .iter()
            .map(|x| crate::state::AppState {
                key: mp(&x.key),
                file: mp(&x.file),
                name: m(&x.name),
                ..x.clone()
            })
            .collect(),
        os: a
            .os
            .iter()
            .map(|o| crate::state::OsFact {
                source: mp(&o.source),
                ..o.clone()
            })
            .collect(),
        remediations: a
            .remediations
            .iter()
            .map(|x| {
                let mo = |o: &Option<String>| o.as_ref().map(|v| m(v));
                crate::remediations::Remediation {
                    name: mo(&x.name),
                    first_run: x.first_event.and_then(|i| fmt_time(a, i)),
                    last_run: x.last_event.and_then(|i| fmt_time(a, i)),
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
                }
            })
            .collect(),
        pmpc: {
            let p = &a.pmpc;
            crate::pmpc::Pmpc {
                checks: p
                    .checks
                    .iter()
                    .map(|c| crate::pmpc::Check {
                        app: m(&c.app),
                        context: c.context.as_ref().map(|v| m(v)),
                        hive: c.hive.as_ref().map(|v| m(v)),
                        first: fmt_time(a, c.first_event),
                        last: fmt_time(a, c.last_event),
                        ..c.clone()
                    })
                    .collect(),
                runs: p
                    .runs
                    .iter()
                    .map(|r| crate::pmpc::Run {
                        file: r.file.as_ref().map(|v| m(v)),
                        time: fmt_time(a, r.event),
                        errors: r.errors.iter().map(|v| m(v)).collect(),
                        ..r.clone()
                    })
                    .collect(),
                installs: p
                    .installs
                    .iter()
                    .map(|i| crate::pmpc::Install {
                        file: mp(&i.file),
                        product: i.product.as_ref().map(|v| m(v)),
                        time: i.event.and_then(|e| fmt_time(a, e)),
                        ..i.clone()
                    })
                    .collect(),
                runner_warnings: p.runner_warnings,
                labels: Vec::new(),
            }
        },
        kbs: crate::state::kb_mentions(&a.events)
            .into_iter()
            .map(|(k, n, f, l, ex)| (k, n, f, l, m(&ex)))
            .collect(),
        windows: crate::handoff::blocker_windows(a, 15, 80, &m),
    }
}

pub fn to_json(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}
