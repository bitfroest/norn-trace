//! Report sections that do not depend on a rule: event-log errors no rule
//! covers, and compact timelines around the blockers (for the LLM export).
//! Ordering is generic: closeness in time to a blocker, then frequency
//! (docs/DESIGN.md).

use crate::analyze::Analysis;
use crate::model::{first_line, Event, Level, Severity};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

/// Most groups listed in "Unmatched errors".
pub const MAX_GROUPS: usize = 50;
/// Longest example line.
const MAX_EXAMPLE: usize = 1500;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct ErrGroup {
    /// Provider/component.
    pub provider: String,
    pub event_id: String,
    /// Process name or first failure code of the entries (if any).
    pub detail: String,
    pub count: usize,
    pub first: String,
    pub last: String,
    /// Minutes to the nearest blocker evidence (None: no time or no blocker).
    pub minutes_to_blocker: Option<i64>,
    pub source: String,
    /// One complete entry.
    pub example: String,
}

#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct Unmatched {
    pub groups: Vec<ErrGroup>,
    /// Groups and entries beyond [`MAX_GROUPS`] (listed as a count, never dropped silently).
    pub omitted_groups: usize,
    pub omitted_entries: usize,
    /// All event-log error entries / of which covered by a rule.
    pub total_errors: usize,
    pub covered: usize,
}

fn fmt(t: Option<DateTime<Utc>>) -> String {
    t.map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_default()
}

fn re_id() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"^\[EventID (\d+)\]").unwrap())
}

fn re_detail() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)(?:ProcessName:\s*([^\s,;]+)|\b(0x[8C][0-9A-F]{7})\b|\bError (\d{4})\b)")
            .unwrap()
    })
}

/// Times of all blocker evidence.
pub fn blocker_times(a: &Analysis) -> Vec<DateTime<Utc>> {
    a.hits
        .iter()
        .filter(|h| h.severity(&a.rules) == Severity::Blocker)
        .flat_map(|h| h.events.iter())
        .filter_map(|&i| a.events.get(i).and_then(|e| e.utc))
        .collect()
}

/// Event-log entries (level Error, incl. Critical) that no rule covers,
/// grouped by provider + event ID (+ process/code), nearest to a blocker first.
pub fn unmatched_errors(
    events: &[Event],
    covered: &HashSet<usize>,
    blockers: &[DateTime<Utc>],
    masked: bool,
    mask: &dyn Fn(&str) -> String,
) -> Unmatched {
    let mut groups: HashMap<(String, String, String), (Vec<usize>, String)> = HashMap::new();
    let mut total = 0usize;
    let mut cov = 0usize;
    for e in events
        .iter()
        .filter(|e| e.level == Level::Error && e.source.starts_with("evtx:"))
    {
        total += 1;
        if covered.contains(&e.idx) {
            cov += 1;
            continue;
        }
        let id = re_id()
            .captures(&e.message)
            .map(|c| c[1].to_string())
            .unwrap_or_default();
        let detail = re_detail()
            .captures(&e.message)
            .and_then(|c| c.get(1).or(c.get(2)).or(c.get(3)))
            .map(|m| m.as_str().to_string())
            .unwrap_or_default();
        groups
            .entry((e.component.clone(), id, detail))
            .or_insert_with(|| (Vec::new(), e.source.clone()))
            .0
            .push(e.idx);
    }
    let dist = |t: Option<DateTime<Utc>>| -> Option<i64> {
        let t = t?;
        blockers.iter().map(|b| (t - *b).num_minutes().abs()).min()
    };
    let mut out: Vec<ErrGroup> = groups
        .into_iter()
        .map(|((provider, event_id, detail), (idx, source))| {
            let times: Vec<DateTime<Utc>> = idx.iter().filter_map(|&i| events[i].utc).collect();
            let near = times.iter().filter_map(|t| dist(Some(*t))).min();
            // example: the entry closest to a blocker, else the last one
            let ex = idx
                .iter()
                .copied()
                .min_by_key(|&i| dist(events[i].utc).unwrap_or(i64::MAX))
                .unwrap_or(idx[0]);
            let mut example = events[ex].text(masked).replace(['\r', '\n'], " ");
            if example.len() > MAX_EXAMPLE {
                let mut end = MAX_EXAMPLE;
                while !example.is_char_boundary(end) {
                    end -= 1;
                }
                example.truncate(end);
                example.push('…');
            }
            ErrGroup {
                provider: mask(&provider),
                event_id,
                detail: mask(&detail),
                count: idx.len(),
                first: fmt(times.iter().min().copied()),
                last: fmt(times.iter().max().copied()),
                minutes_to_blocker: near,
                source: source.clone(),
                example: mask(&example),
            }
        })
        .collect();
    out.sort_by(|a, b| {
        let ka = a.minutes_to_blocker.unwrap_or(i64::MAX);
        let kb = b.minutes_to_blocker.unwrap_or(i64::MAX);
        ka.cmp(&kb)
            .then(b.count.cmp(&a.count))
            .then(a.provider.cmp(&b.provider))
            .then(a.event_id.cmp(&b.event_id))
    });
    let mut u = Unmatched {
        total_errors: total,
        covered: cov,
        ..Default::default()
    };
    if out.len() > MAX_GROUPS {
        let rest = out.split_off(MAX_GROUPS);
        u.omitted_groups = rest.len();
        u.omitted_entries = rest.iter().map(|g| g.count).sum();
    }
    u.groups = out;
    u
}

/// Rows of all sources within ±`minutes` of the first evidence of each blocker.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Window {
    pub title: String,
    pub from: String,
    pub to: String,
    pub rows: Vec<String>,
    /// Rows in the window beyond the listed ones.
    pub omitted: usize,
}

pub fn blocker_windows(
    a: &Analysis,
    minutes: i64,
    max_rows: usize,
    masked: bool,
    mask: &dyn Fn(&str) -> String,
) -> Vec<Window> {
    let mut out = Vec::new();
    for h in a
        .hits
        .iter()
        .filter(|h| h.severity(&a.rules) == Severity::Blocker)
        .take(10)
    {
        let r = &a.rules[h.rule];
        let Some(anchor) = h
            .events
            .iter()
            .filter_map(|&i| a.events.get(i).and_then(|e| e.utc))
            .min()
        else {
            continue;
        };
        let from = anchor - chrono::Duration::minutes(minutes);
        let to = anchor + chrono::Duration::minutes(minutes);
        let mut inside: Vec<&Event> = a
            .events
            .iter()
            .filter(|e| e.utc.is_some_and(|t| t >= from && t <= to))
            .collect();
        inside.sort_by_key(|e| e.utc);
        // keep the rows closest to the anchor, errors first when cutting
        let omitted = inside.len().saturating_sub(max_rows);
        if omitted > 0 {
            inside.sort_by_key(|e| {
                (
                    std::cmp::Reverse(e.level),
                    (e.utc.unwrap_or(anchor) - anchor).num_seconds().abs(),
                )
            });
            inside.truncate(max_rows);
            inside.sort_by_key(|e| e.utc);
        }
        let rows = inside
            .iter()
            .map(|e| {
                let mut l: String = first_line(e.text(masked)).chars().take(400).collect();
                l = l.replace('\t', " ");
                format!(
                    "{} [{}] {}: {}",
                    e.utc
                        .map(|t| t.format("%H:%M:%S").to_string())
                        .unwrap_or_default(),
                    match e.level {
                        Level::Error => "E",
                        Level::Warning => "W",
                        Level::Info => "I",
                    },
                    mask(&e.source),
                    mask(&l)
                )
            })
            .collect();
        out.push(Window {
            title: match &h.subject {
                Some(s) => format!("{} – {}", r.def.title, mask(s)),
                None => r.def.title.clone(),
            },
            from: fmt(Some(from)),
            to: fmt(Some(to)),
            rows,
            omitted,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(i: usize, src: &str, comp: &str, lvl: Level, min: i64, msg: &str) -> Event {
        let mut e = Event::new(src, "x.evtx", i, msg.into());
        e.idx = i;
        e.level = lvl;
        e.component = comp.into();
        e.utc = Some(
            chrono::DateTime::parse_from_rfc3339("2026-03-10T10:00:00Z")
                .unwrap()
                .with_timezone(&Utc)
                + chrono::Duration::minutes(min),
        );
        e
    }

    /// Win32 app 1603 with a detection failure: the blocker is the rule hit,
    /// the cause (an Application Error of the installer and a service crash)
    /// shows up as unmatched errors, nearest first.
    #[test]
    fn unmatched_sorted_by_blocker_distance_then_count() {
        let events = vec![
            ev(0, "appworkload", "AppWorkload", Level::Error, 0, "[Win32App] lpExitCode 1603"),
            ev(1, "evtx:application", "Application Error", Level::Error, 1, "[EventID 1000] Application Error: Faulting application name: setup.exe, exception code 0xc0000005"),
            ev(2, "evtx:system", "Service Control Manager", Level::Error, 300, "[EventID 7031] Service Control Manager: The Contoso service terminated unexpectedly."),
            ev(3, "evtx:system", "Service Control Manager", Level::Error, 310, "[EventID 7031] Service Control Manager: The Contoso service terminated unexpectedly."),
            ev(4, "evtx:application", "MsiInstaller", Level::Error, 2, "[EventID 11708] MsiInstaller: Product: Contoso -- Installation failed."),
            ev(5, "evtx:system", "Disk", Level::Warning, 2, "[EventID 51] Disk: paging error"),
        ];
        let covered: HashSet<usize> = [0, 4].into_iter().collect();
        let blockers = vec![events[0].utc.unwrap()];
        let u = unmatched_errors(&events, &covered, &blockers, false, &|s: &str| {
            s.to_string()
        });
        assert_eq!(u.total_errors, 4);
        assert_eq!(u.covered, 1);
        assert_eq!(u.groups.len(), 2);
        assert_eq!(u.groups[0].provider, "Application Error");
        assert_eq!(u.groups[0].detail, "0xc0000005");
        assert_eq!(u.groups[0].minutes_to_blocker, Some(1));
        assert_eq!(u.groups[1].count, 2);
        assert!(u.groups[1].example.contains("terminated unexpectedly"));
    }

    /// ESP timeout caused by a certificate enrollment failure: no rule covers
    /// the certificate error, the unmatched list shows it next to the blocker;
    /// beyond MAX_GROUPS the rest is counted, not dropped silently.
    #[test]
    fn esp_certificate_case_and_cap() {
        let mut events = vec![
            ev(0, "evtx:microsoft-windows-moderndeployment-diagnostics-provider/autopilot", "ModernDeployment", Level::Error, 0, "[EventID 100] ModernDeployment: ESP phase DeviceSetup timed out after 60 minutes"),
            ev(1, "evtx:microsoft-windows-certificateservicesclient-lifecycle-system/operational", "CertificateServicesClient", Level::Error, -3, "[EventID 86] CertificateServicesClient: SCEP Certificate enrollment failed. Error 0x80094800"),
        ];
        for i in 0..60 {
            events.push(ev(
                2 + i,
                "evtx:system",
                &format!("Noise{i}"),
                Level::Error,
                2000,
                "[EventID 1] x",
            ));
        }
        let covered: HashSet<usize> = [0].into_iter().collect();
        let u = unmatched_errors(
            &events,
            &covered,
            &[events[0].utc.unwrap()],
            false,
            &|s: &str| s.to_string(),
        );
        assert_eq!(u.groups[0].provider, "CertificateServicesClient");
        assert_eq!(u.groups[0].detail, "0x80094800");
        assert_eq!(u.groups.len(), MAX_GROUPS);
        assert_eq!(u.omitted_groups, 61 - MAX_GROUPS);
        assert_eq!(u.omitted_entries, 61 - MAX_GROUPS);
    }
}
