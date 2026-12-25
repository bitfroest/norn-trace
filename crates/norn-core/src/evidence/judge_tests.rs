//! Whole packages: when an entry confirms a hypothesis, and when it must not.

use super::State;
use crate::analyze::{self, Options};
use crate::model::Finding;
use std::sync::atomic::{AtomicUsize, Ordering};

const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const OTHER: &str = "11111111-aaaa-4bbb-8ccc-000000000002";

/// `DENIED` confirms the rights, `GRANTED` rules them out, `FULL` the disk.
pub(super) const RULE: &str = r"
- id: T-FAILED
  severity: warning
  title: The installer failed
  observation: The installer returned 1603
  cause: The installation ended with a fatal error
  fix: Look at the log
  match: { source: appworkload, regex: 'lpExitCode 1603' }
  hypotheses:
    - text: The account may not install
      refs: [https://example.com/rights]
      confirmed_by: { regex: 'DENIED' }
      ruled_out_by: { regex: 'GRANTED' }
      tests: { confirms: ['DENIED'], rules_out: ['GRANTED'] }
    - text: The disk is full
      refs: [https://example.com/disk]
      confirmed_by: { regex: 'FULL' }
      tests: { confirms: ['FULL'] }
  tests: { match: ['lpExitCode 1603'] }
";

pub(crate) fn line(day: u32, time: &str, text: &str) -> String {
    format!("<![LOG[{text}]LOG]!><time=\"{time}.0000000+000\" date=\"12-{day}-2026\" component=\"AppWorkload\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\n")
}
/// One installation that fails, with these lines after its start.
pub(crate) fn run(app: &str, day: u32, hour: u32, inner: &[&str]) -> String {
    let at = |m: u32| format!("{hour:02}:{m:02}:00");
    let mut s = line(day, &at(0), &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {app} and version: 1."));
    for x in inner {
        s += &line(day, &at(1), &format!("[Win32App] {x}"));
    }
    s += &line(day, &at(9), "[Win32App] lpExitCode 1603");
    s += &line(day, &at(9), "[Win32App] lpExitCode is defined as Failed");
    s += &line(
        day,
        &at(9),
        "[Win32App][ExecutionActionHandler] Handler completed with action status: Failed.",
    );
    s + &line(day, &at(10), &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {app} resulted in action status: Success and detection state: NotDetected."))
}
fn session(day: u32, time: &str, user: u32) -> String {
    line(day, time, &format!("[Win32App] ..................... Processing user session {user}, userId: 22222222-aaaa-4bbb-8ccc-{user:012}, userSID:  ..................... "))
}

pub(crate) fn report(rules: &str, files: &[(&str, String)]) -> crate::report::Report {
    static CALL: AtomicUsize = AtomicUsize::new(0);
    let call = CALL.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("norn-evidence-{}-{call}", std::process::id()));
    let (logs, own) = (dir.join("logs"), dir.join("rules"));
    std::fs::create_dir_all(&logs).unwrap();
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("t.yaml"), rules).unwrap();
    for (name, text) in files {
        std::fs::write(logs.join(name), text).unwrap();
    }
    let a = analyze::run(&Options {
        inputs: vec![logs],
        rules_dir: Some(own),
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    crate::report::build(&a.unwrap(), true)
}
fn findings(log: String) -> Vec<Finding> {
    let r = report(RULE, &[("AppWorkload.log", log)]);
    let out: Vec<_> = (r.findings.into_iter())
        .filter(|f| f.rule_id == "T-FAILED")
        .collect();
    assert!(!out.is_empty());
    out
}
/// State, cases, confirmed, ruled out and contradictory of the hypotheses.
fn states(f: &Finding) -> Vec<(State, [usize; 4])> {
    (f.statements.as_ref().unwrap().hypotheses.iter())
        .map(|h| {
            (
                h.state,
                [h.cases, h.confirmed, h.ruled_out, h.contradictory],
            )
        })
        .collect()
}
fn first(log: String) -> (State, [usize; 4]) {
    states(&findings(log)[0])[0]
}
fn labels(f: &Finding) -> Vec<String> {
    (f.statements.as_ref().unwrap().rows.iter())
        .map(|r| r.label.clone())
        .collect()
}
const OPEN: (State, [usize; 4]) = (State::Open, [1, 0, 0, 0]);

#[test]
fn an_entry_of_the_same_attempt_confirms_or_rules_out() {
    assert_eq!(first(run(APP, 20, 10, &[])), OPEN);
    let f = &findings(run(APP, 20, 10, &["DENIED"]))[0];
    assert_eq!(states(f), [(State::Confirmed, [1, 1, 0, 0]), OPEN]);
    assert_eq!(
        labels(f),
        [
            "Observation",
            "Interpretation",
            "Confirmed cause",
            "Not confirmed"
        ]
    );
    // what is not proven is the interpretation, not the cause above it
    let why = "the interpretation given is the usual one, not proven by this package";
    assert!(f.confidence_reason.contains(why), "{}", f.confidence_reason);
    let f = &findings(run(APP, 20, 10, &["GRANTED"]))[0];
    assert_eq!(states(f), [(State::RuledOut, [1, 0, 1, 0]), OPEN]);
    assert_eq!(labels(f)[2], "Ruled out");
}

#[test]
fn an_entry_of_another_app_confirms_nothing() {
    let log = run(APP, 20, 10, &[]) + &run(OTHER, 20, 11, &["DENIED"]);
    let list = findings(log);
    let of = |app: &str| {
        let f = list
            .iter()
            .find(|f| f.subject.as_ref().unwrap().contains(app));
        states(f.unwrap())[0]
    };
    assert_eq!(of(APP), OPEN);
    assert_eq!(of(OTHER), (State::Confirmed, [1, 1, 0, 0]));
}

#[test]
fn an_entry_of_another_user_confirms_nothing() {
    let log = |second: u32| {
        session(20, "09:59:00", 1)
            + &run(APP, 20, 10, &[])
            + &session(20, "10:20:00", second)
            + &run(APP, 20, 11, &["DENIED"])
    };
    // each user has an attempt of their own, and only one of them the entry
    let f = &findings(log(2))[0];
    assert_eq!(states(f)[0], (State::Confirmed, [2, 1, 0, 0]));
    assert_eq!(labels(f)[2], "Confirmed cause in 1 of 2 cases");
}

#[test]
fn a_line_about_another_user_within_the_attempt_confirms_nothing() {
    let mixed = |user: u32| {
        let whole = run(APP, 20, 10, &["DENIED"]);
        let l: Vec<&str> = whole.split_inclusive('\n').collect();
        session(20, "09:59:00", 1)
            + l[0]
            + &session(20, "10:00:30", user)
            + l[1]
            + &session(20, "10:02:00", 1)
            + &l[2..].concat()
            + &session(20, "12:00:00", 2)
            + &run(APP, 20, 12, &[])
    };
    let confirmed = |user| states(&findings(mixed(user))[0])[0].1[1];
    assert_eq!((confirmed(1), confirmed(2)), (1, 0));
}

#[test]
fn an_entry_outside_the_window_confirms_nothing() {
    let judged = |side: &str, minutes: u32, log: String| {
        let rule = RULE.replace(
            "confirmed_by: { regex: 'DENIED' }",
            &format!("{side}: {minutes}\n      confirmed_by: {{ regex: 'DENIED' }}"),
        );
        let r = report(&rule, &[("AppWorkload.log", log)]);
        let f = r.findings.iter().find(|f| f.rule_id == "T-FAILED").unwrap();
        states(f)[0]
    };
    let confirmed = (State::Confirmed, [1, 1, 0, 0]);
    // the entry is eight minutes older than the failure
    let old = |minutes| judged("before", minutes, run(APP, 20, 10, &["DENIED"]));
    assert_eq!((old(8), old(7)), (confirmed, OPEN));
    // or eight minutes younger, in the same attempt
    let whole = run(APP, 20, 10, &[]);
    let l: Vec<&str> = whole.split_inclusive('\n').collect();
    let log = l[0].to_string()
        + &line(20, "10:01:00", "[Win32App] lpExitCode 1603")
        + &line(20, "10:09:00", "[Win32App] DENIED")
        + &l[2..].concat();
    let young = |minutes| judged("after", minutes, log.clone());
    assert_eq!((young(8), young(7)), (confirmed, OPEN));
}

#[test]
fn an_entry_without_a_certain_time_confirms_nothing() {
    let whole = run(APP, 20, 10, &["DENIED"]);
    assert_eq!(first(whole.clone()).0, State::Confirmed);
    let l: Vec<&str> = whole.split_inclusive('\n').collect();
    // the same line without its zone, and without any time
    let no_zone = l[1].replace("+000", "");
    let no_time = "[Win32App] DENIED\n".to_string();
    for x in [no_zone, no_time] {
        assert_ne!(x, l[1]);
        assert_eq!(first(l[0].to_string() + &x + &l[2..].concat()), OPEN, "{x}");
    }
}

#[test]
fn an_entry_that_is_only_close_in_time_confirms_nothing() {
    let mut files = vec![("AppWorkload.log", run(APP, 20, 10, &[]))];
    files.push((
        "IntuneManagementExtension.log",
        line(20, "10:08:59", "DENIED"),
    ));
    files.push(("AgentExecutor.log", line(20, "10:09:00", "DENIED")));
    let r = report(RULE, &files);
    let f = r.findings.iter().find(|f| f.rule_id == "T-FAILED").unwrap();
    assert_eq!(states(f)[0], OPEN);
    // also in the same file, after the attempt
    let log = run(APP, 20, 10, &[]) + &line(20, "10:11:00", "DENIED");
    assert_eq!(first(log), OPEN);
}

#[test]
fn confirmed_and_ruled_out_at_once_is_a_contradiction() {
    let f = &findings(run(APP, 20, 10, &["DENIED", "GRANTED"]))[0];
    assert_eq!(states(f)[0], (State::Contradictory, [1, 0, 0, 1]));
    assert_eq!(labels(f)[2], "Contradicting entries, not confirmed");
    // the same in two attempts is none
    let log = run(APP, 20, 10, &["DENIED"]) + &run(APP, 21, 10, &["GRANTED"]);
    let f = &findings(log)[0];
    assert_eq!(states(f)[0], (State::Differs, [2, 1, 1, 0]));
    assert_eq!(
        labels(f)[2],
        "Confirmed in 1 of 2 cases, ruled out in 1 of 2 cases"
    );
}

#[test]
fn ruled_out_in_one_case_of_two_is_open() {
    let log = run(APP, 20, 10, &["GRANTED"]) + &run(APP, 21, 10, &[]);
    assert_eq!(first(log), (State::Open, [2, 0, 1, 0]));
}

#[test]
fn two_confirmed_hypotheses_are_both_listed_and_none_is_preferred() {
    let f = &findings(run(APP, 20, 10, &["DENIED", "FULL"]))[0];
    assert!(states(f).iter().all(|x| x.0 == State::Confirmed));
    assert_eq!(
        labels(f)[2..],
        ["Confirmed cause", "Confirmed cause", "Several confirmed"]
    );
}

#[test]
fn a_rule_with_only_a_cause_stays_as_it_was() {
    let start = RULE.find("  hypotheses:").unwrap();
    let end = RULE.find("  tests: { match").unwrap();
    let plain = format!("{}{}", &RULE[..start], &RULE[end..])
        .replace("  observation: The installer returned 1603\n", "");
    let log = || run(APP, 20, 10, &["DENIED"]);
    let of = |rule: &str| {
        let r = report(rule, &[("AppWorkload.log", log())]);
        let f = r.findings.iter().find(|f| f.rule_id == "T-FAILED").unwrap();
        (f.clone(), r)
    };
    let (old, r) = of(&plain);
    assert!(old.statements.is_none());
    let md = crate::render::markdown(&r);
    assert!(md.contains(&format!("- **{}:** {}", old.cause_label, old.cause)));
    assert!(!serde_json::to_string(&old).unwrap().contains("statements"));
    // with hypotheses nothing else about the finding changes, except that the reason
    // names the interpretation
    let (mut new, _) = of(RULE);
    assert!(new.statements.take().is_some());
    let given = "the interpretation given is the usual one";
    assert!(new.confidence_reason.contains(given), "{new:?}");
    assert!(old.confidence_reason.contains("the cause given is"));
    new.confidence_reason = old.confidence_reason.clone();
    let json = |f: &Finding| serde_json::to_string(f).unwrap();
    assert_eq!(json(&new), json(&old));
}

/// Lines of the Windows Installer without an attempt of an app: the run counts.
#[test]
fn a_run_of_the_windows_installer_is_an_operation() {
    let rule = RULE
        .replace(
            "source: appworkload, regex: 'lpExitCode 1603'",
            "source: msi, regex: 'Return value 3'",
        )
        .replace("match: ['lpExitCode 1603']", "match: ['Return value 3']");
    let msi = |hour: u32, inner: &str| {
        format!("=== Verbose logging started: 20.12.2026  {hour}:00:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\System32\\msiexec.exe ===\nMSI (s) (A0:B0) [{hour}:00:01:000]: {inner}\nAction ended {hour}:00:02: InstallFinalize. Return value 3.\n=== Verbose logging stopped: 20.12.2026  {hour}:00:03 ===\n")
    };
    let of = |text: String| {
        let r = report(&rule, &[("setup.log", text)]);
        let f = r.findings.iter().find(|f| f.rule_id == "T-FAILED").unwrap();
        states(f)[0]
    };
    assert_eq!(
        of(msi(10, "Error 1. DENIED")),
        (State::Confirmed, [1, 1, 0, 0])
    );
    // the entry of the run before says nothing about the next one
    assert_eq!(
        of(msi(10, "Error 1. DENIED") + &msi(11, "x")),
        (State::Confirmed, [2, 1, 0, 0])
    );
}

fn row<'a>(f: &'a Finding, label: &str) -> &'a str {
    let rows = &f.statements.as_ref().unwrap().rows;
    &rows.iter().find(|r| r.label == label).unwrap().text
}

#[test]
fn every_statement_names_its_lines_also_the_excluding_ones() {
    let f = &findings(run(APP, 20, 10, &["GRANTED", "FULL"]))[0];
    let s = f.statements.as_ref().unwrap();
    let at = |l: &[crate::model::Evidence]| -> Vec<(String, usize)> {
        l.iter().map(|e| (e.file.clone(), e.line)).collect()
    };
    let line = |n| vec![("AppWorkload.log".to_string(), n)];
    assert_eq!(at(&s.observation.lines), line(4));
    assert_eq!(at(&s.hypotheses[0].ruled_out_by), line(2));
    assert_eq!(at(&s.hypotheses[1].confirmed_by), line(3));
    let time = "2026-12-20 10:01:00 UTC+00:00";
    for (label, want) in [
        ("Observation", "The installer returned 1603. AppWorkload.log:4".to_string()),
        ("Ruled out", format!("The account may not install. Against it: AppWorkload.log:2, {time}: “[Win32App] GRANTED”")),
        ("Confirmed cause", format!("The disk is full. Shown by AppWorkload.log:3, {time}: “[Win32App] FULL”")),
    ] {
        assert_eq!(row(f, label), want);
    }
    // a contradiction names both sides
    let f = &findings(run(APP, 20, 10, &["DENIED", "GRANTED"]))[0];
    let text = row(f, "Contradicting entries, not confirmed");
    assert!(
        text.contains("Shown by AppWorkload.log:2")
            && text.contains("Against it: AppWorkload.log:3"),
        "{text}"
    );
}

#[test]
fn many_lines_are_cut_and_counted() {
    let log: String = (10..16).map(|h| run(APP, 20, h, &["DENIED"])).collect();
    let f = &findings(log)[0];
    let s = f.statements.as_ref().unwrap();
    assert_eq!((s.observation.lines.len(), s.observation.more), (3, 3));
    assert!(
        row(f, "Observation").ends_with("and 3 more"),
        "{}",
        row(f, "Observation")
    );
    let text = row(f, "Confirmed cause in all 6 cases");
    assert!(text.ends_with("and 3 more"), "{text}");
}

#[test]
fn the_same_rows_in_every_report_and_free_text_is_masked() {
    let secret = "DENIED for C:\\Users\\erika.muster\\setup.exe <b>";
    let r = report(RULE, &[("AppWorkload.log", run(APP, 20, 10, &[secret]))]);
    let f = r.findings.iter().find(|f| f.rule_id == "T-FAILED").unwrap();
    let text = row(f, "Confirmed cause");
    assert!(
        text.contains("DENIED for") && !text.contains("erika"),
        "{text}"
    );
    let json = crate::report::to_json(&r);
    let html = crate::render::html(&r);
    for x in &f.statements.as_ref().unwrap().rows {
        let md = format!("- **{}:** {}", x.label, crate::render::md_text(&x.text));
        assert!(crate::render::markdown(&r).contains(&md), "{md}");
        assert!(crate::render::llm(&r).contains(&md), "{md}");
        assert!(json.contains(&serde_json::to_string(&x.text).unwrap()));
        assert!(html.contains(&format!("<b>{}:</b> ", x.label)));
    }
    assert!(!html.contains("erika") && !json.contains("erika") && !html.contains("exe <b>”"));
}

/// What belongs to no app: the rule says which value names the same thing.
#[test]
fn the_same_thing_by_the_rule_is_an_operation() {
    let rule = RULE
        .replace("lpExitCode 1603", "job=\\w+ failed")
        .replace("match: ['job=\\w+ failed']", "match: ['job=a failed']")
        .replace("  hypotheses:", "  operation: 'job=(\\w+)'\n  hypotheses:");
    let of = |job: &str| {
        let log = line(20, "10:00:00", &format!("job={job} DENIED"))
            + &line(20, "10:01:00", "job=a failed");
        let r = report(&rule, &[("AppWorkload.log", log)]);
        let f = r.findings.iter().find(|f| f.rule_id == "T-FAILED").unwrap();
        states(f)[0]
    };
    assert_eq!(of("A"), (State::Confirmed, [1, 1, 0, 0]));
    assert_eq!(of("b"), OPEN);
}

/// The handoff has a limit: what nothing decides is written out once.
#[test]
fn the_handoff_lists_open_reasons_once() {
    let log = run(APP, 20, 10, &[]) + &run(OTHER, 20, 11, &[]);
    let r = report(RULE, &[("AppWorkload.log", log)]);
    let count = |text: String, what: &str| text.matches(what).count();
    let open = "The account may not install; The disk is full";
    assert_eq!(count(crate::render::markdown(&r), open), 2);
    assert_eq!(count(crate::render::llm(&r), open), 1);
    let short = "- **Not confirmed:** the same reasons as at the first finding of rule `T-FAILED`";
    assert_eq!(count(crate::render::llm(&r), short), 1);
}

/// Two installations at the same time: the thread says whose line it is.
#[test]
fn an_entry_of_an_installation_at_the_same_time_confirms_nothing() {
    let mine = run(APP, 20, 10, &[]);
    let other = run(OTHER, 20, 10, &["DENIED"]).replace("thread=\"5\"", "thread=\"6\"");
    let (a, b): (Vec<&str>, Vec<&str>) = (
        mine.split_inclusive('\n').collect(),
        other.split_inclusive('\n').collect(),
    );
    let log = a[0].to_string() + &b[..2].concat() + &a[1..].concat() + &b[2..].concat();
    let list = findings(log);
    let of = |app: &str| {
        let f = (list.iter()).find(|f| f.subject.as_ref().unwrap().contains(app));
        states(f.unwrap())[0]
    };
    assert_eq!(of(APP), OPEN);
    assert_eq!(of(OTHER), (State::Confirmed, [1, 1, 0, 0]));
}

/// The same so many minutes later within the hour, 20 or more.
fn later(log: String, hour: u32, minutes: u32) -> String {
    [10, 9, 1, 0].iter().fold(log, |s, m| {
        let at = |m: u32| format!("time=\"{hour:02}:{m:02}:00");
        s.replace(&at(*m), &at(m + minutes))
    })
}

/// Tried again after minutes: the entry of the first time stands in the window of
/// the second one and says nothing about it.
#[test]
fn an_entry_of_the_attempt_before_confirms_nothing() {
    let log = run(APP, 20, 10, &["DENIED"]) + &later(run(APP, 20, 10, &[]), 10, 20);
    let f = &findings(log)[0];
    assert_eq!(states(f)[0], (State::Confirmed, [2, 1, 0, 0]));
}

/// The logs show two users, and not for whom the second attempt was.
#[test]
fn an_attempt_for_a_user_nobody_names_takes_nothing_from_another() {
    let completed = |time: &str| {
        line(
            20,
            time,
            "[Win32App] ..................... Completed user session",
        )
    };
    let log = session(20, "08:59:00", 1)
        + &run(APP, 20, 9, &["DENIED"])
        + &completed("09:11:00")
        + &session(20, "09:12:00", 2)
        + &line(20, "09:12:01", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected."))
        + &completed("09:13:00")
        + &later(run(APP, 20, 9, &[]), 9, 20);
    let all: Vec<_> = (findings(log).iter()).map(|f| states(f)[0].1).collect();
    let sum = |k: usize| all.iter().map(|x| x[k]).sum::<usize>();
    assert_eq!((sum(0), sum(1)), (2, 1), "{all:?}");
}

/// The list on the command line: other rows and other reasons stay whole.
#[test]
fn a_list_names_the_same_open_reasons_once() {
    let mut once = super::Once::default();
    let row = |label: &str, text: &str| super::report::Row {
        label: label.into(),
        text: text.into(),
    };
    let open = row(super::OPEN, "a; b");
    assert_eq!(once.text(&open, "ONE"), "a; b");
    let again = "the same reasons as at the first finding of rule ONE";
    assert_eq!(once.text(&open, "TWO"), again);
    assert_eq!(once.text(&row(super::OPEN, "a"), "TWO"), "a");
    for _ in 0..2 {
        assert_eq!(once.text(&row("Ruled out", "a; b"), "TWO"), "a; b");
        assert_eq!(once.advice(&row("Fix", "Nothing"), "TWO"), "Nothing");
    }
    // advice is long and every finding of a rule has it
    let long = row("Fix", &"Look at it. ".repeat(9));
    assert_eq!(once.advice(&long, "TWO"), long.text);
    let again = "the same as at the first finding of rule TWO";
    assert_eq!(once.advice(&long, "THREE"), again);
}
