//! Report sections that do not depend on a rule: event-log errors no rule
//! covers, and compact timelines around the blockers (for the LLM export).
//! Ordering is generic: age, a named app or update that failed, closeness in
//! time to a blocker, component, frequency (docs/DESIGN.md).

use crate::analyze::{Analysis, Hit};
use crate::assess::{is_historical, Standing};
use crate::model::{first_line, instant_text, Event, Level, Severity};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashSet};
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
    /// Last seen more than [`crate::assess::HISTORICAL_DAYS`] before the end of the package.
    pub historical: bool,
    /// The app or update an entry names and that failed in this package.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failed: Option<String>,
    /// The same component gave the evidence of a finding that is not resolved.
    pub in_finding: bool,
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

/// For entries of event logs, which state UTC.
fn fmt(t: Option<DateTime<Utc>>) -> String {
    t.map(|t| instant_text(t, "UTC")).unwrap_or_default()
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

/// What the order of the unmatched errors is measured by.
#[derive(Debug, Clone, Default)]
pub struct Around {
    pub blockers: Vec<DateTime<Utc>>,
    /// End of the package.
    pub end: Option<DateTime<Utc>>,
    /// Apps and updates that failed: a name or ID in lower case, and the text
    /// shown for it.
    pub failed: BTreeMap<String, String>,
    /// Components of the evidence of open blockers and warnings.
    pub components: HashSet<String>,
}

/// Shorter names of an app are too common to tell it by.
const MIN_NAME: usize = 5;

impl Around {
    pub fn of(a: &Analysis) -> Around {
        let mut r = Around {
            blockers: blocker_times(a),
            end: crate::analyze::package_period(&a.events).1,
            ..Default::default()
        };
        for f in a.flows.iter() {
            if crate::flows::failed_outcome(&f.outcome) {
                r.add_failed(&f.id, f.name.as_deref().unwrap_or_default());
            }
        }
        for x in a.apps.iter().filter(|x| x.failed()) {
            r.add_failed(&x.id, &x.name);
        }
        let open = a.hits.iter().filter(|h| {
            h.standing != Standing::Resolved
                && matches!(h.severity(&a.rules), Severity::Blocker | Severity::Warning)
        });
        for h in open {
            if let Some(s) = &h.subject {
                // other subjects (a process, a host) are no app and no update
                if re_thing().is_match(s) {
                    r.add_failed(s, a.names.get(s).map_or("", |n| n.as_str()));
                }
            }
            let of = h.events.iter().filter_map(|&i| a.events.get(i));
            r.components
                .extend(of.map(|e| e.component.clone()).filter(|c| !c.is_empty()));
        }
        r
    }

    fn add_failed(&mut self, id: &str, name: &str) {
        let label = if name.is_empty() { id } else { name };
        for key in [id, name] {
            let key = key.trim().to_lowercase();
            if key.chars().count() >= MIN_NAME && !key.bytes().all(|b| b.is_ascii_digit()) {
                self.failed.entry(key).or_insert_with(|| label.to_string());
            }
        }
    }

    /// Patterns for all names, longest first; empty when nothing failed.
    fn finder(&self) -> Vec<Regex> {
        let mut keys: Vec<&String> = self.failed.keys().collect();
        keys.sort_by_key(|k| std::cmp::Reverse(k.len()));
        // in parts: one pattern of all could exceed the size limit
        keys.chunks(200)
            .filter_map(|part| {
                let any: Vec<String> = part.iter().map(|k| regex::escape(k)).collect();
                Regex::new(&format!(r"(?:^|\W)({})(?:\W|$)", any.join("|"))).ok()
            })
            .collect()
    }
}

/// An app, product or policy ID, or the number of an update.
fn re_thing() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)^(?:KB\d{6,8}|\{?[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\}?)$")
            .unwrap()
    })
}

/// Steps of closeness, so that the component counts among errors about as near.
fn nearness(minutes: Option<i64>) -> u8 {
    match minutes {
        Some(m) if m <= 60 => 0,
        Some(m) if m <= 24 * 60 => 1,
        Some(_) => 2,
        None => 3,
    }
}

/// Entries of one provider, event ID and process or code that no rule covers.
#[derive(Debug, Clone, Default)]
pub struct Raw {
    pub provider: String,
    pub event_id: String,
    pub detail: String,
    /// Positions in the list of events, ascending.
    pub events: Vec<usize>,
    pub source: String,
    /// The first entry that names an app or update that failed, and the text
    /// shown for it.
    pub named: Option<(usize, String)>,
}

/// Every group, by provider, event ID and detail.
#[derive(Debug, Clone, Default)]
pub struct Collected {
    pub groups: Vec<Raw>,
    pub total_errors: usize,
    pub covered: usize,
}

/// Event-log entries (level Error, incl. Critical) that no rule covers,
/// grouped by provider + event ID (+ process/code). Holds positions, no text of
/// an entry.
pub fn collect(events: &[Event], covered: &HashSet<usize>, around: &Around) -> Collected {
    let finder = around.finder();
    let failed = |i: usize| -> Option<&String> {
        if finder.is_empty() {
            return None;
        }
        let text = events[i].message.to_lowercase();
        let key = finder.iter().find_map(|r| r.captures(&text))?;
        around.failed.get(&key[1])
    };
    let mut groups: BTreeMap<(String, String, String), Raw> = BTreeMap::new();
    let mut out = Collected::default();
    for e in events
        .iter()
        .filter(|e| e.level == Level::Error && e.source.starts_with("evtx:"))
    {
        out.total_errors += 1;
        if covered.contains(&e.idx) {
            out.covered += 1;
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
        let g = groups
            .entry((e.component.clone(), id, detail))
            .or_insert_with(|| Raw {
                source: e.source.clone(),
                ..Default::default()
            });
        g.events.push(e.idx);
        if g.named.is_none() {
            g.named = failed(e.idx).map(|label| (e.idx, label.clone()));
        }
    }
    out.groups = (groups.into_iter())
        .map(|((provider, event_id, detail), g)| Raw {
            provider,
            event_id,
            detail,
            ..g
        })
        .collect();
    out
}

/// [`collect`] and [`listed`] in one.
pub fn unmatched_errors(
    events: &[Event],
    covered: &HashSet<usize>,
    around: &Around,
    masked: bool,
    mask: &dyn Fn(&str) -> String,
) -> Unmatched {
    listed(
        events,
        &collect(events, covered, around),
        around,
        masked,
        mask,
    )
}

/// The groups as the report lists them. First what is not historical, then what
/// names a failed app or update, then what is nearest to a blocker.
pub fn listed(
    events: &[Event],
    all: &Collected,
    around: &Around,
    masked: bool,
    mask: &dyn Fn(&str) -> String,
) -> Unmatched {
    let dist = |t: Option<DateTime<Utc>>| -> Option<i64> {
        let t = t?;
        around
            .blockers
            .iter()
            .map(|b| (t - *b).num_minutes().abs())
            .min()
    };
    // each with the event of its example
    let mut out: Vec<(ErrGroup, usize)> = (all.groups.iter())
        .map(|g| {
            let idx = &g.events;
            let times: Vec<DateTime<Utc>> = idx.iter().filter_map(|&i| events[i].utc).collect();
            let near = times.iter().filter_map(|t| dist(Some(*t))).min();
            let historical = match (times.iter().max(), around.end) {
                (Some(last), Some(end)) => is_historical(*last, end),
                _ => false,
            };
            // example: the entry that names what failed, else the one closest to
            // a blocker
            let ex = g.named.as_ref().map(|(i, _)| *i).unwrap_or_else(|| {
                idx.iter()
                    .copied()
                    .min_by_key(|&i| dist(events[i].utc).unwrap_or(i64::MAX))
                    .unwrap_or(idx[0])
            });
            let in_finding = around.components.contains(&g.provider);
            let group = ErrGroup {
                provider: mask(&g.provider),
                event_id: g.event_id.clone(),
                detail: mask(&g.detail),
                count: idx.len(),
                first: fmt(times.iter().min().copied()),
                last: fmt(times.iter().max().copied()),
                minutes_to_blocker: near,
                historical,
                failed: g.named.as_ref().map(|(_, label)| mask(label)),
                in_finding,
                source: g.source.clone(),
                example: String::new(),
            };
            (group, ex)
        })
        .collect();
    out.sort_by(|(a, _), (b, _)| {
        let key = |g: &ErrGroup| {
            (
                g.historical,
                g.failed.is_none(),
                nearness(g.minutes_to_blocker),
                !g.in_finding,
                g.minutes_to_blocker.unwrap_or(i64::MAX),
            )
        };
        key(a)
            .cmp(&key(b))
            .then(b.count.cmp(&a.count))
            .then(a.provider.cmp(&b.provider))
            .then(a.event_id.cmp(&b.event_id))
            .then(a.detail.cmp(&b.detail))
    });
    let mut u = Unmatched {
        total_errors: all.total_errors,
        covered: all.covered,
        ..Default::default()
    };
    if out.len() > MAX_GROUPS {
        let rest = out.split_off(MAX_GROUPS);
        u.omitted_groups = rest.len();
        u.omitted_entries = rest.iter().map(|(g, _)| g.count).sum();
    }
    // only what is listed: an example is masked as a whole, and it can be long
    u.groups = (out.into_iter())
        .map(|(g, ex)| ErrGroup {
            example: example(events[ex].text(masked), mask),
            ..g
        })
        .collect();
    u
}

/// The text of an entry in one line, at most [`MAX_EXAMPLE`] bytes. Masked first: a
/// name that is cut in two is no longer found.
fn example(text: &str, mask: &dyn Fn(&str) -> String) -> String {
    let mut text = mask(&text.replace(['\r', '\n'], " "));
    if text.len() > MAX_EXAMPLE {
        let mut end = MAX_EXAMPLE;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text = crate::model::cut(&text, text[..end].chars().count());
        text.push('…');
    }
    text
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
    let blocker = |h: &&Hit| h.severity(&a.rules) == Severity::Blocker;
    let main = (a.hits.iter().enumerate())
        .filter(|(_, h)| h.belongs_to.is_none() && blocker(h))
        .take(10);
    // what belongs to it can be about a later attempt
    let list = main.flat_map(|(i, h)| {
        let parts = a.hits.iter().filter(move |x| x.belongs_to == Some(i));
        std::iter::once((i, h)).chain(parts.filter(blocker).map(move |x| (i, x)))
    });
    let mut shown: Vec<(usize, DateTime<Utc>, DateTime<Utc>)> = Vec::new();
    for (main, h) in list {
        let r = &a.rules[h.rule];
        let Some(first) = h
            .events
            .iter()
            .filter_map(|&i| a.events.get(i).filter(|e| e.utc.is_some()))
            .min_by_key(|e| e.utc)
        else {
            continue;
        };
        let zone = first.zone(a.tz.local_only);
        let Some(anchor) = first.utc else { continue };
        let from = anchor - chrono::Duration::minutes(minutes);
        let to = anchor + chrono::Duration::minutes(minutes);
        let seen = |x: &(usize, DateTime<Utc>, DateTime<Utc>)| {
            x.0 == main && (x.1..=x.2).contains(&anchor)
        };
        if shown.iter().any(seen) {
            continue;
        }
        shown.push((main, from, to));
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
                // masked first, as the example above
                let l = mask(&first_line(e.text(masked)).replace('\t', " "));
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
                    crate::model::cut(&l, 400)
                )
            })
            .collect();
        out.push(Window {
            title: match &h.subject {
                Some(s) => format!("{} – {}", r.def.title, mask(s)),
                None => r.def.title.clone(),
            },
            from: instant_text(from, zone),
            to: instant_text(to, zone),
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
        let around = Around {
            blockers: vec![events[0].utc.unwrap()],
            ..Default::default()
        };
        let u = unmatched_errors(&events, &covered, &around, false, &|s: &str| s.to_string());
        assert_eq!(u.total_errors, 4);
        assert_eq!(u.covered, 1);
        assert_eq!(u.groups.len(), 2);
        assert_eq!(u.groups[0].provider, "Application Error");
        assert_eq!(u.groups[0].detail, "0xc0000005");
        assert_eq!(u.groups[0].minutes_to_blocker, Some(1));
        assert_eq!(u.groups[1].count, 2);
        assert!(u.groups[1].example.contains("terminated unexpectedly"));
    }

    /// Age, a failed app or update and the component count next to the distance
    /// (#32).
    #[test]
    fn unmatched_by_age_failed_thing_and_component() {
        let day = 24 * 60;
        let e = |i, comp: &str, min, msg: &str| ev(i, "evtx:system", comp, Level::Error, min, msg);
        let events = vec![
            e(0, "Old", 0, "[EventID 1] x"),
            e(1, "Near", 10 * day + 2, "[EventID 1] x"),
            e(2, "Known", 10 * day + 30, "[EventID 1] x"),
            e(3, "Installer", 9 * day, "[EventID 1] x"),
            e(
                4,
                "Installer",
                9 * day + 5,
                "[EventID 1] Product: Contoso Reader -- failed",
            ),
            e(5, "Update", 8 * day, "[EventID 1] KB5000001 failed"),
            e(
                6,
                "Update",
                8 * day,
                "[EventID 2] KB50000012 failed, Contoso Readers",
            ),
            e(7, "Known", 9 * day, "[EventID 1] far, 0x80070005"),
        ];
        let mut around = Around {
            // the blocker of the old error is old as well
            blockers: vec![events[0].utc.unwrap(), events[1].utc.unwrap()],
            end: events[2].utc,
            components: ["Known".to_string()].into(),
            ..Default::default()
        };
        around.add_failed("11111111-2222-3333-4444-555555555555", "Contoso Reader");
        around.add_failed("KB5000001", "");
        around.add_failed("1234567", "App"); // a bare number and a short name tell nothing
        assert_eq!(around.failed.len(), 3);
        let u = unmatched_errors(&events, &HashSet::new(), &around, false, &|s: &str| {
            format!("<{s}>")
        });
        let order: Vec<(&str, &str)> = u
            .groups
            .iter()
            .map(|g| (g.provider.as_str(), g.failed.as_deref().unwrap_or_default()))
            .collect();
        assert_eq!(
            order,
            [
                ("<Installer>", "<Contoso Reader>"),
                ("<Update>", "<KB5000001>"),
                ("<Known>", ""), // 30 minutes, but the component of a finding
                ("<Near>", ""),
                ("<Known>", ""),
                ("<Update>", ""),
                ("<Old>", ""),
            ]
        );
        // the example is the entry that names the app
        assert!(u.groups[0].example.contains("Contoso Reader"));
        assert_eq!(u.groups[0].count, 2);
        let old: Vec<bool> = u.groups.iter().map(|g| g.historical).collect();
        assert_eq!(old, [false, false, false, false, false, false, true]);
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
            &Around {
                blockers: vec![events[0].utc.unwrap()],
                ..Default::default()
            },
            false,
            &|s: &str| s.to_string(),
        );
        assert_eq!(u.groups[0].provider, "CertificateServicesClient");
        assert_eq!(u.groups[0].detail, "0x80094800");
        assert_eq!(u.groups.len(), MAX_GROUPS);
        assert_eq!(u.omitted_groups, 61 - MAX_GROUPS);
        assert_eq!(u.omitted_entries, 61 - MAX_GROUPS);
    }

    /// Cut off first, a name loses its end and is no longer found; a placeholder
    /// that is cut in two is none (#143).
    #[test]
    fn the_example_is_masked_before_it_is_cut() {
        let mask = |s: &str| s.replace("Kim", "<user-1>");
        let example = |fill: usize| {
            let msg = format!("[EventID 1] {}Kim done", "x".repeat(fill));
            let events = [ev(0, "evtx:system", "Disk", Level::Error, 0, &msg)];
            let around = Around::default();
            let u = unmatched_errors(&events, &HashSet::new(), &around, true, &mask);
            u.groups[0].example.clone()
        };
        // 12 bytes stand before the filling
        for fill in MAX_EXAMPLE - 25..MAX_EXAMPLE {
            let e = example(fill);
            assert!(!e.contains("xK"), "{fill}: {}", &e[e.len() - 20..]);
            let open = e.rfind('<').map_or("", |n| &e[n..]);
            assert!(
                open.is_empty() || open.contains("<user-1>"),
                "{fill}: {open}"
            );
            assert!(e.len() <= MAX_EXAMPLE + '…'.len_utf8(), "{fill}");
        }
        // short enough: whole, without a mark
        let e = example(100);
        assert!(e.ends_with("<user-1> done"), "{e}");
    }

    /// Groups that differ only in the code keep their places (#127): each call
    /// has a map with an order of its own.
    #[test]
    fn the_same_errors_are_always_in_the_same_order() {
        let msg = |code: &str| format!("[EventID 1] x, {code}");
        let events = [
            ev(
                0,
                "evtx:system",
                "Disk",
                Level::Error,
                0,
                &msg("0x80070020"),
            ),
            ev(
                1,
                "evtx:system",
                "Disk",
                Level::Error,
                0,
                &msg("0x80070005"),
            ),
        ];
        for n in 0..50 {
            let around = Around::default();
            let u = unmatched_errors(&events, &HashSet::new(), &around, false, &|s| s.into());
            let codes: Vec<&str> = u.groups.iter().map(|g| g.detail.as_str()).collect();
            assert_eq!(codes, ["0x80070005", "0x80070020"], "call {n}");
        }
    }
}
