//! Report model (masked or not) built from an `Analysis`, plus JSON output.

use crate::analyze::Analysis;
use crate::codes;
use crate::model::{CodeInfo, Evidence, Finding, Flow, Gap, Level, Severity, SourceInfo};
use serde::Serialize;

pub const MAX_EVIDENCE: usize = 6;
pub const MAX_TIMELINE: usize = 4000;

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

pub fn evidence(a: &Analysis, idx: usize, mask: &dyn Fn(&str) -> String) -> Evidence {
    let e = &a.events[idx];
    let text: String = e.message.chars().take(1200).collect();
    Evidence {
        event: idx,
        file: mask(&e.file),
        line: e.line,
        time: fmt_time(a, idx),
        text: mask(&text),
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
            evidence: pick.iter().map(|i| evidence(a, *i, &m)).collect(),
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
            source: c.source.clone(),
            count: c.count,
            first: fmt_time(a, c.first),
            last: fmt_time(a, c.last),
            codes: c
                .codes
                .iter()
                .flat_map(|x| db.explain(*x).into_iter().take(1))
                .collect(),
            example: evidence(a, c.first, &m),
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
    let mut rows = Vec::new();
    let mut truncated = false;
    for e in &a.events {
        let s = &sev[e.idx];
        let keep = s.as_ref().is_some_and(|(x, _)| *x != Severity::Noise)
            || in_flow[e.idx]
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
            source: e.source.clone(),
            subject: a
                .subject
                .get(e.idx)
                .cloned()
                .flatten()
                .map(|id| m(&a.subject_label(&id))),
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
        inputs: a.inputs.iter().map(|s| m(s)).collect(),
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
                file: m(&s.file),
                kind: s.kind.clone(),
                events: s.events,
                note: s.note.clone(),
                status: s.status.clone(),
            })
            .collect(),
        archives: a
            .archives
            .iter()
            .map(|(p, k, n)| (m(p), k.clone(), *n))
            .collect(),
        timeline: rows,
        timeline_truncated: truncated,
    }
}

pub fn to_json(r: &Report) -> String {
    serde_json::to_string_pretty(r).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
}
