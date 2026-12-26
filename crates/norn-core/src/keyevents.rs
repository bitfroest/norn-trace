//! The short timeline: what happened on the device, in few rows. Restarts, app
//! attempts, remediation runs that changed something, MDM syncs, update
//! installations, and the first and last hit of each finding.
//!
//! Runs that repeat with the same result are one row with a count. A failure
//! and the success after it name each other. Entries without a time have no
//! place in it.

use crate::analyze::Analysis;
use crate::model::{AttemptState, Event, Severity, Stage};
use crate::remediations::Run;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const YAML: &str = include_str!("../data/key-events.yaml");

/// Rows of the timeline; those beyond it are counted, not shown (see [`limit`]).
pub const MAX_ROWS: usize = 300;

/// Entries of one start of Windows are at most so far apart.
const ONE_START_MINUTES: i64 = 10;

/// Entries of the event logs that are key events (data/key-events.yaml).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Def {
    kind: Kind,
    #[serde(deserialize_with = "regex")]
    source: Regex,
    #[serde(deserialize_with = "regex")]
    regex: Regex,
    #[serde(deserialize_with = "regex")]
    failed: Regex,
    text: String,
    #[serde(deserialize_with = "regex")]
    code: Regex,
    #[serde(default, deserialize_with = "some_regex")]
    subject: Option<Regex>,
    #[serde(default, deserialize_with = "some_regex")]
    key: Option<Regex>,
}

fn regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Regex, D::Error> {
    let s = String::deserialize(d)?;
    Regex::new(&s).map_err(serde::de::Error::custom)
}

fn some_regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Regex>, D::Error> {
    regex(d).map(Some)
}

fn defs() -> &'static [Def] {
    static DEFS: OnceLock<Vec<Def>> = OnceLock::new();
    // embedded file, loaded by the tests
    DEFS.get_or_init(|| serde_yaml::from_str(YAML).expect("embedded key-events.yaml is valid"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Restart,
    App,
    Remediation,
    Sync,
    Update,
    Finding,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Restart => "Restart",
            Kind::App => "App",
            Kind::Remediation => "Remediation",
            Kind::Sync => "MDM sync",
            Kind::Update => "Update",
            Kind::Finding => "Finding",
        }
    }
}

/// How it ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Succeeded,
    Failed,
    /// The logs do not tell, or there is nothing to tell.
    Unrated,
}

/// One row of the short timeline.
#[derive(Debug, Clone, Serialize)]
pub struct KeyEvent {
    pub kind: Kind,
    pub outcome: Outcome,
    /// Entry of the first time.
    pub event: usize,
    pub time: Option<String>,
    /// What `time` rests on.
    pub time_basis: crate::certainty::TimeBasis,
    /// How often it happened in a row with this result, and when last.
    pub count: usize,
    pub last: Option<String>,
    pub subject: Option<String>,
    pub text: String,
    /// The other half of a pair: "succeeded later: …", "failed before: …".
    #[serde(skip_serializing_if = "String::is_empty")]
    pub pair: String,
    /// Rule of a finding.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<String>,
}

/// What happened once, before repeats are put together.
#[derive(Debug, Clone)]
struct Happened {
    kind: Kind,
    event: usize,
    /// Tells one thing from another; none: stands for itself.
    key: Option<String>,
    subject: Option<String>,
    outcome: Outcome,
    text: String,
    rule: Option<String>,
}

/// A row with the entries it stands for.
#[derive(Debug, Clone)]
struct Row {
    of: Happened,
    last: usize,
    count: usize,
    /// The success after a failure: its entry.
    later: Option<usize>,
    /// The last failure before a success: its entry.
    before: Option<usize>,
}

/// Repeats become one row, failures and the next success of the same thing a pair.
fn rows(mut list: Vec<Happened>) -> Vec<Row> {
    list.sort_by_key(|h| h.event);
    let mut out: Vec<Row> = Vec::new();
    // per thing: its last row, and its failures without a success so far
    let mut seen: HashMap<(Kind, String), (usize, Vec<usize>)> = HashMap::new();
    for h in list {
        let mut row = Row {
            last: h.event,
            count: 1,
            later: None,
            before: None,
            of: h,
        };
        let Some(key) = row.of.key.clone() else {
            out.push(row);
            continue;
        };
        let (last, open) = seen
            .entry((row.of.kind, key))
            .or_insert((usize::MAX, Vec::new()));
        if let Some(x) = out.get_mut(*last) {
            if (x.of.outcome, &x.of.text) == (row.of.outcome, &row.of.text) {
                x.count += 1;
                x.last = row.of.event;
                continue;
            }
        }
        *last = out.len();
        match row.of.outcome {
            Outcome::Failed => open.push(out.len()),
            Outcome::Succeeded => {
                for i in open.drain(..) {
                    out[i].later = Some(row.of.event);
                    row.before = Some(out[i].last);
                }
            }
            Outcome::Unrated => {}
        }
        out.push(row);
    }
    out
}

/// Starts of Windows. One start leaves several entries.
fn restarts(events: &[Event], out: &mut Vec<Happened>) {
    // of each device: (time, a Kernel-General 12 was seen, its row)
    type Open = (chrono::DateTime<chrono::Utc>, bool, usize);
    let mut open: BTreeMap<u32, Open> = BTreeMap::new();
    for e in events.iter().filter(|e| crate::assess::boot_marker(e)) {
        let Some(t) = e.utc else { continue };
        let kernel = e.thread == "12";
        let unexpected = matches!(e.thread.as_str(), "41" | "6008");
        let same = open.get(&e.device).is_some_and(|&(from, had, _)| {
            t - from <= chrono::Duration::minutes(ONE_START_MINUTES) && !(kernel && had)
        });
        if !same {
            open.insert(e.device, (t, false, out.len()));
            out.push(Happened {
                kind: Kind::Restart,
                event: e.idx,
                key: None,
                subject: None,
                outcome: Outcome::Unrated,
                text: "Windows started".into(),
                rule: None,
            });
        }
        if let Some(o) = open.get_mut(&e.device) {
            o.1 |= kernel;
            if unexpected {
                out[o.2].text = "Windows started after an unexpected shutdown".into();
            }
        }
    }
}

fn logged(events: &[Event], out: &mut Vec<Happened>) {
    for e in events.iter().filter(|e| e.source.starts_with("evtx:")) {
        let fits = |d: &&Def| d.source.is_match(&e.source) && d.regex.is_match(&e.message);
        let Some(d) = defs().iter().find(fits) else {
            continue;
        };
        let group = |re: &Regex| Some(re.captures(&e.message)?.get(1)?.as_str().trim().to_string());
        let subject = d.subject.as_ref().and_then(group);
        let key = d.key.as_ref().and_then(group).or(subject.clone());
        let failed = d.failed.is_match(&e.message);
        out.push(Happened {
            kind: d.kind,
            event: e.idx,
            key: Some(format!(
                "{} {}",
                e.device,
                key.unwrap_or_default().to_lowercase()
            )),
            subject,
            outcome: if failed {
                Outcome::Failed
            } else {
                Outcome::Succeeded
            },
            text: match (failed, group(&d.code)) {
                (true, Some(code)) => format!("{} failed ({code})", d.text),
                (true, None) => format!("{} failed", d.text),
                (false, _) => format!("{} succeeded", d.text),
            },
            rule: None,
        });
    }
}

fn attempts(a: &Analysis, out: &mut Vec<Happened>) {
    for f in &a.flows {
        for x in &f.attempts {
            let what = match x.action.as_str() {
                "" => "Attempt",
                action => action,
            };
            // the exit code; the last stage where a good one is not the end of
            // it (installed, but not detected afterwards)
            let exit = x
                .stages
                .iter()
                .rev()
                .find(|s| s.name == crate::attempts::EXIT_CODE);
            let misled =
                |s: &&Stage| x.state == AttemptState::Failed && crate::flows::exit_ok(&s.state);
            let end = exit
                .filter(|s| !misled(s))
                .or(x.stages.last())
                .map(|s| format!("{}: {}", s.name, s.state));
            let (outcome, text) = match x.state {
                AttemptState::Succeeded => (Outcome::Succeeded, format!("{what} succeeded")),
                AttemptState::Failed => (Outcome::Failed, format!("{what} failed")),
                AttemptState::Unknown => (Outcome::Unrated, format!("{what}, result not known")),
            };
            out.push(Happened {
                kind: Kind::App,
                event: x.last,
                // the success of one user ends no failure of another
                // nor that of one device the one of another
                key: Some(match crate::users::of_attempt(f, x) {
                    crate::users::Owner::User(user) => format!("{} {} {user}", f.device, f.id),
                    _ => format!("{} {}", f.device, f.id),
                }),
                subject: Some(a.subject_label(&f.id)),
                outcome,
                text: match end {
                    Some(end) => format!("{text} ({end})"),
                    None => text,
                },
                rule: None,
            });
        }
    }
}

/// Runs whose remediation script ran, and the first good run after a failed one:
/// entry, run, how it ended.
fn ran(list: &[Run]) -> Vec<(usize, &Run, Outcome)> {
    let mut out = Vec::new();
    let mut failed = false;
    for x in list {
        let Some(event) = x.evidence.or(x.event) else {
            continue;
        };
        let good = matches!(x.state.as_str(), "remediated" | "compliant");
        if !(x.remediation_ran || failed && good) {
            continue;
        }
        let outcome = match x.state.as_str() {
            _ if good => Outcome::Succeeded,
            "unknown" => Outcome::Unrated,
            _ => Outcome::Failed,
        };
        // a run without a result ends no failure
        if outcome != Outcome::Unrated {
            failed = outcome == Outcome::Failed;
        }
        out.push((event, x, outcome));
    }
    out
}

fn remediations(a: &Analysis, out: &mut Vec<Happened>) {
    for r in &a.remediations {
        for (event, x, outcome) in ran(&r.run_list) {
            out.push(Happened {
                kind: Kind::Remediation,
                event,
                key: Some(format!("{} {}", r.device, r.id)),
                subject: Some(a.subject_label(&r.id)),
                outcome,
                text: match x.state.as_str() {
                    "unknown" => "Remediation ran, result not known".into(),
                    state => format!("Run: {state}"),
                },
                rule: None,
            });
        }
    }
}

/// First and last hit of every finding that is not noise, on each device it is about.
fn findings(a: &Analysis, out: &mut Vec<Happened>) {
    for h in &a.hits {
        if h.severity(&a.rules) == Severity::Noise {
            continue;
        }
        // the first and the last with a time, and how many there are
        let mut on: BTreeMap<u32, (Option<[usize; 2]>, usize)> = BTreeMap::new();
        for (&i, e) in h.events.iter().filter_map(|i| Some((i, a.events.get(*i)?))) {
            let (ends, n) = on.entry(e.device).or_default();
            *n += 1;
            if e.utc.is_some() {
                let [first, last] = ends.unwrap_or([i, i]);
                *ends = Some([first.min(i), last.max(i)]);
            }
        }
        let several = on.len() > 1;
        let def = &a.rule(h).def;
        let mut add = |event: usize, which: &str| {
            out.push(Happened {
                kind: Kind::Finding,
                event,
                key: None,
                subject: h.subject.as_ref().map(|s| a.subject_label(s)),
                outcome: Outcome::Unrated,
                text: format!("{}: {which}", def.title),
                rule: Some(def.id.clone()),
            });
        };
        for (ends, n) in on.into_values() {
            let Some([first, last]) = ends else { continue };
            let count = if several { n } else { h.count };
            if count < 2 || first == last {
                add(first, "seen");
            } else {
                add(first, "first seen");
                add(last, &format!("last seen, {count} hits"));
            }
        }
    }
}

/// At most `max` rows, and how many are left out: the oldest ones, first those of
/// updates that were simply installed. A device can have hundreds of them, and
/// what went wrong before would be gone.
fn limit(rows: Vec<Row>, max: usize) -> (Vec<Row>, usize) {
    let left_out = rows.len().saturating_sub(max);
    let plain = |r: &Row| {
        r.of.kind == Kind::Update && r.of.outcome == Outcome::Succeeded && r.before.is_none()
    };
    let updates = rows.iter().filter(|r| plain(r)).count().min(left_out);
    let (mut updates, mut others) = (updates, left_out - updates);
    let shown = rows.into_iter().filter(|r| {
        let n = if plain(r) { &mut updates } else { &mut others };
        let out = *n > 0;
        *n -= usize::from(out);
        !out
    });
    (shown.collect(), left_out)
}

/// The rows of the short timeline, oldest first, and how many are left out.
/// `names`: of the devices, empty if there is only one;
/// `mask`: applied to every text of the package.
pub fn build(
    a: &Analysis,
    names: &[String],
    mask: &dyn Fn(&str) -> String,
) -> (Vec<KeyEvent>, usize) {
    let mut list = Vec::new();
    restarts(&a.events, &mut list);
    logged(&a.events, &mut list);
    attempts(a, &mut list);
    remediations(a, &mut list);
    findings(a, &mut list);
    list.retain(|h| a.events.get(h.event).is_some_and(|e| e.utc.is_some()));
    let rows = rows(list);
    let time = |i: usize| crate::report::fmt_time(a, i);
    let (rows, left_out) = limit(rows, MAX_ROWS);
    let shown = rows.into_iter().map(|r| KeyEvent {
        kind: r.of.kind,
        outcome: r.of.outcome,
        event: r.of.event,
        time: time(r.of.event),
        time_basis: crate::certainty::TimeBasis::of(&a.events[r.of.event]),
        count: r.count,
        last: (r.count > 1).then(|| time(r.last)).flatten(),
        subject: r.of.subject.map(|s| mask(&s)),
        text: {
            let name = names.get(a.events[r.of.event].device as usize);
            mask(&r.of.text) + &crate::render::on_device(name.map_or("", String::as_str))
        },
        pair: match (r.later.and_then(time), r.before.and_then(time)) {
            (Some(t), _) => format!("succeeded later: {t}"),
            (_, Some(t)) => format!("failed before: {t}"),
            _ => String::new(),
        },
        rule: r.of.rule,
    });
    (shown.collect(), left_out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TzBasis;
    use chrono::DateTime;
    use Outcome::*;

    fn happened(event: usize, key: &str, outcome: Outcome, text: &str) -> Happened {
        Happened {
            kind: Kind::App,
            event,
            key: (!key.is_empty()).then(|| key.into()),
            subject: None,
            outcome,
            text: text.into(),
            rule: None,
        }
    }

    /// (first entry, last entry, count, success later, failure before)
    type Short = (usize, usize, usize, Option<usize>, Option<usize>);
    fn short(list: Vec<Happened>) -> Vec<Short> {
        rows(list)
            .iter()
            .map(|r| (r.of.event, r.last, r.count, r.later, r.before))
            .collect()
    }

    #[test]
    fn repeats_are_one_row_and_a_failure_finds_its_success() {
        let list = vec![
            // not in order
            happened(5, "a", Succeeded, "ok"),
            happened(1, "a", Failed, "1603"),
            happened(2, "b", Failed, "1603"),
            happened(3, "a", Failed, "1603"),
            // the same app fails in another way: a row of its own
            happened(4, "a", Failed, "1618"),
            happened(6, "a", Succeeded, "ok"),
            // fails again after the success: open
            happened(7, "a", Failed, "1603"),
        ];
        assert_eq!(
            short(list),
            [
                (1, 3, 2, Some(5), None),
                (2, 2, 1, None, None),
                (4, 4, 1, Some(5), None),
                (5, 6, 2, None, Some(4)),
                (7, 7, 1, None, None),
            ]
        );
    }

    #[test]
    fn an_unknown_result_is_no_success_and_ends_no_failure() {
        let list = vec![
            happened(1, "a", Failed, "x"),
            happened(2, "a", Unrated, "?"),
            happened(3, "a", Succeeded, "ok"),
            // without a key every one stands for itself
            happened(4, "", Unrated, "start"),
            happened(5, "", Unrated, "start"),
        ];
        assert_eq!(
            short(list),
            [
                (1, 1, 1, Some(3), None),
                (2, 2, 1, None, None),
                (3, 3, 1, None, Some(1)),
                (4, 4, 1, None, None),
                (5, 5, 1, None, None),
            ]
        );
    }

    /// A failed remediation stays open over a run without a result: the next good
    /// run closes it, also when nothing had to be remediated then.
    #[test]
    fn a_failed_remediation_waits_for_a_good_run() {
        let run = |event: usize, state: &str, script: bool| {
            let mut x = Run::default();
            (x.event, x.state, x.remediation_ran) = (Some(event), state.into(), script);
            x
        };
        let list = [
            run(0, "compliant", false),
            run(1, "failed", true),
            run(2, "unknown", true),
            run(3, "compliant", false),
            // nothing is open any more
            run(4, "compliant", false),
        ];
        let got = ran(&list);
        let short: Vec<_> = got.iter().map(|(e, _, o)| (*e, *o)).collect();
        assert_eq!(short, [(1, Failed), (2, Unrated), (3, Succeeded)]);
        let list = short
            .iter()
            .map(|(e, o)| happened(*e, "a", *o, &e.to_string()));
        assert_eq!(rows(list.collect())[0].later, Some(3));
    }

    /// Beyond the limit updates that were simply installed go first, then the oldest.
    #[test]
    fn installed_updates_do_not_push_out_what_went_wrong() {
        let update = |event: usize, key: &str, outcome: Outcome| Happened {
            kind: Kind::Update,
            ..happened(event, key, outcome, "x")
        };
        let list = vec![
            happened(0, "app", Failed, "1603"),
            update(1, "a", Failed),
            update(2, "b", Succeeded),
            // the other half of a failure
            update(3, "a", Succeeded),
            update(4, "c", Succeeded),
            happened(5, "", Unrated, "start"),
        ];
        let left = |max: usize| {
            let (shown, out) = limit(rows(list.clone()), max);
            (shown.iter().map(|r| r.of.event).collect::<Vec<_>>(), out)
        };
        assert_eq!(left(6), (vec![0, 1, 2, 3, 4, 5], 0));
        assert_eq!(left(5), (vec![0, 1, 3, 4, 5], 1));
        assert_eq!(left(4), (vec![0, 1, 3, 5], 2));
        assert_eq!(left(2), (vec![3, 5], 4));
    }

    fn system(n: usize, provider: &str, id: &str, minute: i64, text: &str) -> Event {
        let mut e = Event::new("evtx:system", "System.evtx", n, text.into());
        e.idx = n;
        (e.component, e.thread) = (provider.into(), id.into());
        e.utc = DateTime::from_timestamp(1_797_000_000 + minute * 60, 0);
        e.tz = TzBasis::Explicit;
        e
    }

    #[test]
    fn one_start_of_windows_is_one_row() {
        const KERNEL: &str = "Microsoft-Windows-Kernel-General";
        let events = [
            system(0, KERNEL, "12", 0, ""),
            system(1, "EventLog", "6005", 1, ""),
            // again within minutes
            system(2, KERNEL, "12", 4, ""),
            system(3, "EventLog", "6005", 4, ""),
            // after a crash; the shutdown (13) is no start
            system(4, KERNEL, "13", 300, ""),
            system(5, KERNEL, "12", 600, ""),
            system(6, "Microsoft-Windows-Kernel-Power", "41", 600, ""),
            system(7, "EventLog", "6008", 601, ""),
        ];
        let mut out = Vec::new();
        restarts(&events, &mut out);
        let got: Vec<_> = out.iter().map(|h| (h.event, h.text.as_str())).collect();
        assert_eq!(
            got,
            [
                (0, "Windows started"),
                (2, "Windows started"),
                (5, "Windows started after an unexpected shutdown"),
            ]
        );
    }

    #[test]
    fn starts_of_two_devices_are_two_rows() {
        const KERNEL: &str = "Microsoft-Windows-Kernel-General";
        let texts = |device: u32| -> Vec<String> {
            let mut events = [
                system(0, KERNEL, "12", 0, ""),
                system(1, KERNEL, "12", 1, ""),
                system(2, "EventLog", "6008", 2, ""),
            ];
            events[1].device = device;
            events[1].thread = "6005".into();
            events[1].component = "EventLog".into();
            let mut out = Vec::new();
            restarts(&events, &mut out);
            out.into_iter().map(|h| h.text).collect()
        };
        const CRASH: &str = "Windows started after an unexpected shutdown";
        assert_eq!(texts(0), [CRASH]);
        // the crash stays with the device it is of
        assert_eq!(texts(1), [CRASH, "Windows started"]);
    }

    #[test]
    fn syncs_and_updates_are_read_from_the_event_logs() {
        const WU: &str = "Microsoft-Windows-WindowsUpdateClient";
        const MDM: &str = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";
        let update = |n: usize, id: &str, code: &str| {
            let text = format!("[EventID {id}] {WU} (System): {code}updateTitle=Contoso Driver; updateGuid={{00000000-0000-0000-0000-00000000000A}}; updateRevisionNumber=1");
            system(n, WU, id, n as i64, &text)
        };
        let sync = |n: usize, id: &str, code: &str| {
            let text = format!("[EventID {id}] {MDM} ({MDM}/Sync): HRESULT={code}");
            let mut e = system(n, MDM, id, n as i64, &text);
            e.source =
                "evtx:microsoft-windows-devicemanagement-enterprise-diagnostics-provider-sync"
                    .into();
            e
        };
        let events = [
            update(0, "20", "errorCode=0x80240016; "),
            update(1, "19", ""),
            // the start of an installation says nothing about its end
            update(2, "43", ""),
            sync(3, "209", "0x0"),
            sync(4, "209", "0x80072ee2"),
            sync(5, "201", "0x80072ee2"),
            sync(6, "209", "0x00000000"),
        ];
        let mut out = Vec::new();
        logged(&events, &mut out);
        let got: Vec<_> = (out.iter())
            .map(|h| (h.event, h.outcome, h.text.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (0, Failed, "Update installation failed (0x80240016)"),
                (1, Succeeded, "Update installation succeeded"),
                (3, Succeeded, "MDM sync succeeded"),
                (4, Failed, "MDM sync failed (0x80072ee2)"),
                (6, Succeeded, "MDM sync succeeded"),
            ]
        );
        assert_eq!(out[0].subject.as_deref(), Some("Contoso Driver"));
        assert_eq!(out[0].key, out[1].key);
        assert_ne!(out[0].key, out[2].key);
    }
}
