//! Apps that are installed again and again. The attempts of a flow are put into
//! groups that can be repetitions of one another: the same revision for the same
//! session. An attempt only the log of the package knows has neither; it is
//! counted by the name of the package and by the account it ran with.
//!
//! What the series says depends on how the installations ended. Success over and
//! over is a question, not an error, and a wrong detection rule is only a matter
//! where a detection result is in the logs.

use crate::assess;
use crate::flows;
use crate::model::{Account, AppAttempt, Event, Flow};
use crate::rules::{Repeat, Rule};
use chrono::{DateTime, Duration, Utc};
use std::collections::{BTreeMap, BTreeSet};

/// How one installation ended.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum End {
    Detected,
    NotDetected,
    /// Success, and no result of a detection afterwards.
    NoDetection,
    /// Failed, with the exit code or the error code of the agent.
    Failed(String),
    /// The logs do not show how it ended.
    Open,
}

impl End {
    fn of(a: &AppAttempt) -> End {
        let stage = |n: &str| {
            let s = a.stages.iter().find(|s| s.name == n);
            s.map(|s| s.state.as_str())
        };
        match a.result_ok {
            None => End::Open,
            Some(true) => match stage(crate::attempts::AFTERWARDS) {
                Some("Detected") => End::Detected,
                Some("NotDetected") => End::NotDetected,
                _ => End::NoDetection,
            },
            Some(false) => End::Failed(match (stage(crate::attempts::EXIT_CODE), a.error) {
                (Some(code), _) => format!("exit code {code}"),
                (None, Some(e)) => format!("error 0x{e:08X}"),
                (None, None) => "failed".into(),
            }),
        }
    }

    fn text(&self) -> String {
        match self {
            End::Detected => "success and detected".into(),
            End::NotDetected => "success and not detected".into(),
            End::NoDetection => "success, no detection afterwards in the logs".into(),
            End::Failed(code) => code.clone(),
            End::Open => "result not in the logs".into(),
        }
    }
}

struct One {
    at: DateTime<Utc>,
    end: End,
    /// Event of the exit code.
    event: usize,
    /// The detection afterwards.
    after: Option<usize>,
}

/// What can be a repetition of one another.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Group {
    /// Revision and session.
    Agent(String, String),
    /// Name of the package and the user it ran as, if it names one.
    Package(Option<String>, Option<String>),
}

/// The installations that are part of `count` within `days`.
fn dense<'a>(all: &[&'a One], r: &Repeat) -> Vec<&'a One> {
    let span = Duration::days(r.days);
    let mut keep = BTreeSet::new();
    for (i, w) in all.windows(r.count).enumerate() {
        if w[r.count - 1].at - w[0].at <= span {
            keep.extend(i..i + r.count);
        }
    }
    keep.into_iter().map(|i| all[i]).collect()
}

/// The most installations within `days`.
fn peak(all: &[&One], days: i64) -> usize {
    let span = Duration::days(days);
    let within = |i: usize| {
        all[i..]
            .iter()
            .take_while(move |x| x.at - all[i].at <= span)
    };
    (0..all.len()).map(|i| within(i).count()).max().unwrap_or(0)
}

/// The series of a group and what all its installations have in common; none for
/// that if they ended in different ways.
fn series<'a>(all: &[&'a One], r: &Repeat) -> Option<(Vec<&'a One>, Option<End>)> {
    let whole = dense(all, r);
    let ends: BTreeSet<&End> = whole.iter().map(|x| &x.end).collect();
    if ends.len() < 2 {
        let end = ends.into_iter().next()?.clone();
        return Some((whole, Some(end)));
    }
    // one way to end that is a series of its own says more than the mixture
    let mut own = ends.into_iter().filter_map(|end| {
        let same: Vec<&One> = all.iter().copied().filter(|x| x.end == *end).collect();
        let l = dense(&same, r);
        (!l.is_empty()).then(|| (l, Some(end.clone())))
    });
    match (own.next(), own.next()) {
        (Some(one), None) => Some(one),
        _ => Some((whole, None)),
    }
}

/// The groups of an app, each cut where the app was uninstalled in between.
fn groups(
    f: &Flow,
    events: &[Event],
    packages: &BTreeMap<usize, String>,
) -> Vec<(Group, Vec<One>)> {
    // two devices are no series
    (f.on_each().into_iter())
        .flat_map(|f| groups_on_one(f, events, packages))
        .collect()
}

fn groups_on_one(
    f: &Flow,
    events: &[Event],
    packages: &BTreeMap<usize, String>,
) -> Vec<(Group, Vec<One>)> {
    let mut open: BTreeMap<Group, Vec<One>> = BTreeMap::new();
    let mut out = Vec::new();
    for a in &f.attempts {
        let Some(event) = a.ran else { continue };
        let group = if a.by_agent {
            Group::Agent(a.revision.clone(), a.session.clone())
        } else {
            let ran_as = a.execution.as_ref();
            let user = ran_as.filter(|x| x.account == Account::User);
            let user = user.and_then(|x| events.get(x.evidence?));
            Group::Package(
                packages.get(&event).cloned(),
                user.and_then(flows::package_user),
            )
        };
        if a.action.eq_ignore_ascii_case("uninstall") {
            // installed again after it was removed is no repetition
            if a.result_ok == Some(true) {
                let other = |g: &Group| match (g, &group) {
                    (Group::Agent(_, a), Group::Agent(_, b)) => a != b,
                    _ => false,
                };
                let (keep, over) = std::mem::take(&mut open)
                    .into_iter()
                    .partition(|(g, _)| other(g));
                open = keep;
                out.extend::<BTreeMap<_, _>>(over);
            }
            continue;
        }
        let (true, Some(at)) = (
            a.action.eq_ignore_ascii_case("install"),
            events.get(event).and_then(|e| e.utc),
        ) else {
            continue;
        };
        open.entry(group).or_default().push(One {
            at,
            end: End::of(a),
            event,
            after: a
                .stages
                .iter()
                .any(|s| s.name == crate::attempts::AFTERWARDS)
                .then_some(a.last),
        });
    }
    out.extend(open);
    for (_, l) in out.iter_mut() {
        l.sort_by_key(|x| x.at);
    }
    out
}

/// A series as a finding.
pub struct Found {
    pub detector: &'static str,
    pub app: String,
    /// One event per installation.
    pub events: Vec<usize>,
    /// The detections afterwards.
    pub also: Vec<usize>,
    pub note: String,
    /// Why the logs cannot tell more ("" if they can).
    pub unsure: String,
}

pub const DETECTORS: [&str; 3] = [
    "app_repeated_install",
    "app_repeated_not_detected",
    "app_repeated_failure",
];

/// `limit`: the values of the rule behind a detector.
pub fn find(
    flows: &[Flow],
    events: &[Event],
    local_only: bool,
    limit: &dyn Fn(&str) -> Option<Repeat>,
) -> Vec<Found> {
    let packages = flows::package_runs(events);
    let mut out = Vec::new();
    for f in flows {
        for (group, all) in groups(f, events, &packages) {
            let all: Vec<&One> = all.iter().collect();
            for detector in DETECTORS {
                let Some(r) = limit(detector) else { continue };
                let Some((list, end)) = series(&all, &r) else {
                    continue;
                };
                let own = match end {
                    Some(End::NotDetected) => "app_repeated_not_detected",
                    Some(End::Failed(_)) => "app_repeated_failure",
                    _ => "app_repeated_install",
                };
                if own != detector {
                    continue;
                }
                out.push(Found {
                    detector,
                    app: f.id.clone(),
                    note: note(&group, &list, &r, events, local_only),
                    unsure: match end {
                        Some(End::NoDetection) => "The logs show no detection after these installations, so they do not tell whether the app was there.".into(),
                        _ => String::new(),
                    },
                    also: list.iter().filter_map(|x| x.after).collect(),
                    events: list.iter().map(|x| x.event).collect(),
                });
            }
        }
    }
    out
}

fn note(group: &Group, list: &[&One], r: &Repeat, events: &[Event], local_only: bool) -> String {
    let time = |x: Option<&&One>| {
        x.and_then(|x| events.get(x.event)?.time_text(local_only))
            .unwrap_or_else(|| "?".into())
    };
    let mut ends: Vec<(&End, usize)> = Vec::new();
    for x in list {
        match ends.iter_mut().find(|e| *e.0 == x.end) {
            Some(e) => e.1 += 1,
            None => ends.push((&x.end, 1)),
        }
    }
    ends.sort_by_key(|e| std::cmp::Reverse(e.1));
    let ends: Vec<String> = ends
        .iter()
        .map(|(e, n)| format!("{n}× {}", e.text()))
        .collect();
    let what = match group {
        Group::Agent(revision, session) => {
            let revision = match revision.as_str() {
                "" => "a revision the logs do not name".to_string(),
                v => format!("revision {v}"),
            };
            let session = match session.as_str() {
                "" => "a session the logs do not name",
                s => s,
            };
            format!("of {revision} for {session}")
        }
        Group::Package(Some(name), _) => format!("of the package {name}"),
        Group::Package(None, _) => "of a package without a name in its log".into(),
    };
    let mut text = format!(
        "{} installations {what} from {} to {}, up to {} within {} days: {}.",
        list.len(),
        time(list.first()),
        time(list.last()),
        peak(list, r.days),
        r.days,
        ends.join(", ")
    );
    if matches!(group, Group::Package(..)) {
        text.push_str(" They stand in the log of the package only, which does not name the revision of the app: counted by the name of the package.");
    }
    text
}

/// Add the series to the hits.
pub fn hits(
    rules: &[Rule],
    events: &[Event],
    flows: &[Flow],
    local_only: bool,
    hits: &mut Vec<crate::analyze::Hit>,
) {
    let rule = |d: &str| {
        rules
            .iter()
            .position(|r| r.def.detector.as_deref() == Some(d))
    };
    let limit = |d: &str| rule(d).and_then(|i| rules[i].def.repeat.clone());
    for x in find(flows, events, local_only, &limit) {
        let Some(i) = rule(x.detector) else { continue };
        let n = x.events.len();
        let mut h = crate::analyze::Hit::new(i, Some(x.app), x.events, n);
        h.also = x.also;
        h.unsure = x.unsure;
        assess::push_note(&mut h, &x.note);
        hits.push(h);
    }
}

/// Add the remediations that succeed and are needed again on the next run.
pub fn remediation_hits(
    rules: &[Rule],
    events: &[Event],
    list: &[crate::remediations::Remediation],
    local_only: bool,
    hits: &mut Vec<crate::analyze::Hit>,
) {
    use crate::assess::Standing;
    use crate::remediations::loops::{self, End};
    for (detector, set_back) in [
        ("remediation_repeated_set_back", true),
        ("remediation_repeated_unknown", false),
    ] {
        let of = |r: &Rule| r.def.detector.as_deref() == Some(detector);
        let Some(i) = rules.iter().position(of) else {
            continue;
        };
        let Some(limit) = &rules[i].def.repeat else {
            continue;
        };
        for rem in list {
            let Some(x) = loops::find(rem, set_back, limit.count, events, local_only) else {
                continue;
            };
            let n = x.events.len();
            let mut h = crate::analyze::Hit::new(i, Some(rem.id.clone()), x.events, n);
            h.also = x.also;
            h.note = x.note;
            match x.end {
                End::Open => {}
                End::Over => h.standing = Standing::Historical,
                End::Compliant(e) => {
                    h.standing = Standing::Resolved;
                    h.rated = Some(rules[i].def.severity.max(crate::model::Severity::Context));
                    h.proof = Some(e);
                    h.last_success = Some(e);
                    if let Some(&failed) = h.events.last() {
                        crate::certainty::rest_on(events, &mut h, &[(failed, e)]);
                    }
                }
            }
            hits.push(h);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::judged;
    use crate::assess::{Confidence, Standing};
    use crate::parse::cmtrace;

    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const KIM: &str = "99999999-aaaa-4bbb-8ccc-000000000001";
    const LEE: &str = "99999999-aaaa-4bbb-8ccc-000000000002";
    const DEVICE: &str = "00000000-0000-0000-0000-000000000000";

    fn log(source: &str, day: u32, hour: u32, lines: &[String]) -> Vec<Event> {
        let text: String = (lines.iter().enumerate())
            .map(|(i, m)| format!("<![LOG[{m}]LOG]!><time=\"{hour:02}:{:02}:{:02}.0000000\" date=\"3-{day}-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\n", i / 60, i % 60))
            .collect();
        cmtrace::parse(&text, source, &format!("Logs/{source}.log"), false)
    }

    /// One installation the agent logs; `found`: the detection afterwards.
    fn run(day: u32, user: &str, rev: u32, action: &str, code: i64, found: &str) -> Vec<Event> {
        let (meaning, end) = match code {
            0 => ("Success", "Success"),
            _ => ("Failed", "Failed"),
        };
        let mut l = vec![
            format!("[Win32App] ..................... Processing user session 1, userId: {user}, userSID:  ..................... "),
            format!("[Win32App][V3Processor] Processing subgraph with app ids: {APP}"),
            format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: {action} for policy with id: {APP} and version: {rev}."),
            "[Win32App] Launch Win32AppInstaller in machine session".into(),
            format!("[Win32App] lpExitCode {code}"),
            format!("[Win32App] lpExitCode is defined as {meaning}"),
            format!("[Win32App][ExecutionActionHandler] Handler completed with action status: {end}."),
        ];
        if !found.is_empty() {
            l.push(format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: {found}."));
        }
        // the next check begins
        l.push(format!(
            "[Win32App][V3Processor] Processing subgraph with app ids: {APP}"
        ));
        log("appworkload", day, 8, &l)
    }

    /// One installation only the log of the package knows.
    fn package(day: u32, hour: u32, name: &str, user: &str, code: i64) -> Vec<Event> {
        let l = [
            "*".repeat(79),
            "*".repeat(79),
            format!("[Initialization] :: [{name}] setup started."),
            format!("[Initialization] :: Current User is [{user}] and working directory is [C:\\Windows\\IMECache\\{APP}_1]"),
            format!("[Installation] :: {name} Installation completed in [4] seconds with exit code [{code}]."),
            "-".repeat(79),
        ];
        log("psadt", day, hour, &l)
    }

    type Row = (String, usize, Standing, String);

    fn found(parts: &[Vec<Event>]) -> Vec<Row> {
        let (rules, _, hits) = judged(parts.concat(), None);
        let mut l: Vec<Row> = hits
            .into_iter()
            .map(|h| {
                (
                    rules[h.rule].def.id.clone(),
                    h.count,
                    h.standing,
                    h.note.clone(),
                )
            })
            .filter(|x| x.0.starts_with("APP-REPEATED"))
            .collect();
        l.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
        l
    }
    fn short(l: &[Row]) -> Vec<(&str, usize, Standing)> {
        l.iter().map(|x| (x.0.as_str(), x.1, x.2)).collect()
    }
    fn days(n: std::ops::Range<u32>, f: impl Fn(u32) -> Vec<Event>) -> Vec<Vec<Event>> {
        n.map(f).collect()
    }

    const AGAIN: &str = "APP-REPEATED-INSTALL";
    const MISSING: &str = "APP-REPEATED-INSTALL-NOT-DETECTED";
    const FAILS: &str = "APP-REPEATED-INSTALL-FAILURE";

    #[test]
    fn the_four_cases_are_kept_apart() {
        use Standing::*;
        for (code, state, id, says) in [
            (0, "Detected", AGAIN, "5× success and detected."),
            (0, "NotDetected", MISSING, "5× success and not detected."),
            (
                0,
                "",
                AGAIN,
                "5× success, no detection afterwards in the logs.",
            ),
            (1603, "NotDetected", FAILS, "5× exit code 1603."),
        ] {
            let l = found(&days(1..6, |d| run(d, DEVICE, 2, "Install", code, state)));
            assert_eq!(short(&l), [(id, 5, Recurring)], "{code} {state}");
            let note = &l[0].3;
            assert!(
                note.starts_with("5 installations of revision 2 for device from 2026-03-01 08:00:04 UTC+00:00 to 2026-03-05 08:00:04 UTC+00:00, up to 5 within 7 days: "),
                "{note}"
            );
            assert!(note.contains(says), "{note}");
            // a detection rule is only spoken of with a detection in the logs
            assert_eq!(
                note.contains("not detected"),
                state == "NotDetected" && code == 0
            );
        }
        // the logs cannot tell why without a detection
        let ev = days(1..6, |d| run(d, DEVICE, 2, "Install", 0, "")).concat();
        let (rules, _, hits) = judged(ev, None);
        let h = hits.iter().find(|h| rules[h.rule].def.id == AGAIN).unwrap();
        let (confidence, why) = assess::confidence(&rules[h.rule], h);
        assert_eq!(confidence, Confidence::Insufficient);
        assert!(why.contains("no detection"), "{why}");
        assert_eq!(h.severity(&rules), crate::model::Severity::Context);
    }

    #[test]
    fn only_many_within_a_week_are_a_series() {
        let ok = |d| run(d, DEVICE, 2, "Install", 0, "Detected");
        assert!(found(&days(1..5, ok)).is_empty());
        // five, but every third day
        assert!(found(&days(1..6, |i| ok(i * 3))).is_empty());
        // single ones before and after do not count
        let mut l = days(10..15, ok);
        l.extend([ok(1), ok(27)]);
        let l = found(&l);
        assert_eq!(short(&l), [(AGAIN, 5, Standing::Historical)]);
    }

    #[test]
    fn only_the_same_thing_is_a_repetition() {
        // two users, two revisions, an uninstallation in between
        let user = |d: u32| if d % 2 == 0 { KIM } else { LEE };
        assert!(found(&days(1..7, |d| run(
            d,
            user(d),
            2,
            "Install",
            0,
            "Detected"
        )))
        .is_empty());
        assert!(found(&days(1..7, |d| run(
            d,
            KIM,
            1 + d % 2,
            "Install",
            0,
            "Detected"
        )))
        .is_empty());
        let both = |d: u32| {
            let action = if d % 2 == 0 { "Uninstall" } else { "Install" };
            let state = if d % 2 == 0 {
                "NotDetected"
            } else {
                "Detected"
            };
            run(d, KIM, 2, action, 0, state)
        };
        assert!(found(&days(1..8, both)).is_empty());
        let mut l = days(1..7, |d| run(d, KIM, 2, "Install", 0, "Detected"));
        l[2] = run(3, KIM, 2, "Uninstall", 0, "NotDetected");
        assert!(found(&l).is_empty());
        // for the user the other session does not cut the series
        let mut l = days(1..6, |d| run(d, KIM, 2, "Install", 0, "Detected"));
        l.push(run(6, LEE, 2, "Uninstall", 0, "NotDetected"));
        assert_eq!(found(&l).len(), 1);
    }

    #[test]
    fn a_success_later_resolves_the_failures() {
        let mut l = days(1..7, |d| run(d, DEVICE, 2, "Install", 1603, "NotDetected"));
        l.push(run(7, DEVICE, 2, "Install", 0, "Detected"));
        assert_eq!(short(&found(&l)), [(FAILS, 6, Standing::Resolved)]);
        // in different ways: a hint with the numbers, no single cause
        let code = |d: u32| if d % 2 == 0 { 1603 } else { 1618 };
        let l = found(&days(1..7, |d| run(d, DEVICE, 2, "Install", code(d), "")));
        assert_eq!(short(&l), [(AGAIN, 6, Standing::Recurring)]);
        assert!(
            l[0].3.contains("3× exit code 1618, 3× exit code 1603."),
            "{}",
            l[0].3
        );
    }

    #[test]
    fn the_log_of_the_package_counts_by_its_name() {
        let system = "NT AUTHORITY\\SYSTEM";
        let (one, two) = (
            "Contoso_Widget_1.0_x64_EN_01",
            "Contoso_Widget_2.0_x64_EN_01",
        );
        let l = found(&days(1..6, |d| package(d, 9, one, system, 60001)));
        assert_eq!(short(&l), [(FAILS, 5, Standing::Recurring)]);
        assert!(
            l[0].3.contains(&format!("of the package {one} from")),
            "{}",
            l[0].3
        );
        assert!(l[0].3.contains("does not name the revision"), "{}", l[0].3);
        // two versions of the package, two users
        let name = |d: u32| if d % 2 == 0 { one } else { two };
        assert!(found(&days(1..7, |d| package(d, 9, name(d), system, 0))).is_empty());
        let user = |d: u32| {
            if d % 2 == 0 {
                "CONTOSO\\kim"
            } else {
                "CONTOSO\\lee"
            }
        };
        assert!(found(&days(1..7, |d| package(d, 9, one, user(d), 0))).is_empty());
        // what the agent logs as well is counted there, once
        let mut l = days(1..6, |d| run(d, DEVICE, 1, "Install", 0, "Detected"));
        for d in 1..6 {
            let mut p = package(d, 8, one, system, 0);
            p.retain(|e| e.message.contains("exit code") || e.message.contains("IMECache"));
            for e in p.iter_mut() {
                e.local = e.local.map(|t| t.with_second(3).unwrap());
            }
            l.push(p);
        }
        let l = found(&l);
        assert_eq!(short(&l), [(AGAIN, 5, Standing::Recurring)]);
        assert!(l[0].3.contains("of revision 1 for device"), "{}", l[0].3);
    }

    use chrono::Timelike;
}
