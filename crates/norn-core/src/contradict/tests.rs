use crate::evidence::judge_tests::{line, report};
use crate::report::Report;
use crate::rules::parse_rules;

const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const RULE: &str = r"
- id: T-JOB
  severity: warning
  title: A job failed
  cause: C
  fix: F
  match: { regex: 'job=\w+ failed' }
  resolved_by: { regex: 'job=\w+ done', key: 'job=(\w+)' }
  contradicted_by: { within: 5, not: 'removal' }
  tests: { match: ['job=a failed'] }
";

fn of(log: &[(&str, &str)]) -> Report {
    let text: String = log.iter().map(|(t, m)| line(20, t, m)).collect();
    report(RULE, &[("AppWorkload.log", text)])
}
/// What, how often and the lines of both sides.
fn seen(r: &Report) -> Vec<(String, usize, Vec<usize>)> {
    (r.contradictions.iter())
        .map(|c| {
            let lines = c.sides.iter().map(|s| s.line).collect();
            (c.what.clone(), c.count, lines)
        })
        .collect()
}
const SAME: &str = "Success and failure of the same thing";

#[test]
fn a_failure_right_after_a_success_is_shown_with_both_lines() {
    let r = of(&[("10:00:00", "job=a done"), ("10:05:00", "job=a failed")]);
    assert_eq!(seen(&r), [(SAME.into(), 1, vec![1, 2])]);
    let c = &r.contradictions[0];
    assert_eq!(c.subject.as_deref(), Some("a"));
    assert_eq!(c.sides[0].file, "AppWorkload.log");
    let at = r.findings.iter().position(|f| f.rule_id == "T-JOB");
    assert_eq!(c.findings, [at.unwrap()]);
    // both sides stand in every report
    for text in [
        crate::render::markdown(&r),
        crate::render::llm(&r),
        crate::render::html(&r),
    ] {
        assert!(text.contains(crate::contradict::TITLE));
        for s in &c.sides {
            assert!(
                text.contains(&format!("{}: {}", s.says, s.place)),
                "{}",
                s.place
            );
        }
    }
}

#[test]
fn a_later_success_resolves_and_does_not_contradict() {
    let r = of(&[("10:00:00", "job=a failed"), ("10:01:00", "job=a done")]);
    assert_eq!(seen(&r), []);
    let f = r.findings.iter().find(|f| f.rule_id == "T-JOB").unwrap();
    assert_eq!(f.standing, crate::assess::Standing::Resolved);
    assert!(!crate::render::markdown(&r).contains(crate::contradict::TITLE));
}

#[test]
fn another_thing_another_time_or_a_removal_is_no_contradiction() {
    for log in [
        [("10:00:00", "job=b done"), ("10:01:00", "job=a failed")],
        [("10:00:00", "job=a done"), ("10:05:01", "job=a failed")],
        [
            ("10:00:00", "job=a done"),
            ("10:01:00", "removal job=a failed"),
        ],
    ] {
        let r = of(&log);
        assert!(r.findings.iter().any(|f| f.rule_id == "T-JOB"));
        assert_eq!(seen(&r), [], "{log:?}");
    }
}

#[test]
fn a_faulty_contradicted_by_is_refused() {
    for (from, to, want) in [
        (
            "key: 'job=(\\w+)'",
            "",
            "needs resolved_by with regex and key",
        ),
        ("within: 5", "within: 61", "0 to 60 minutes"),
        ("'removal'", "'remo(val'", "contradicted_by.not"),
        ("not: 'removal'", "nor: 'removal'", "nor"),
    ] {
        let e = parse_rules(&RULE.replace(from, to)).expect_err(want);
        assert!(e.contains(want), "{e}");
    }
}

fn agent(code: &str, found: &str, day: u32) -> String {
    let text = if code == "0" { "Success" } else { "Failed" };
    line(day, "09:59:00", "[Win32App] ..................... Processing user session 1, userId: 00000000-0000-0000-0000-000000000000, userSID:  ..................... ")
        + &line(day, "10:00:00", &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1."))
        + &line(day, "10:09:00", &format!("[Win32App] lpExitCode {code}"))
        + &line(day, "10:09:01", &format!("[Win32App] lpExitCode is defined as {text}"))
        + &line(day, "10:09:02", &format!("[Win32App][ExecutionActionHandler] Handler completed with action status: {text}."))
        + &line(day, "10:10:00", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: {found}."))
}
fn registry(revision: u32, code: &str) -> String {
    stored(revision, code, if code == "0" { 1000 } else { 5000 })
}
fn stored(revision: u32, code: &str, state: u32) -> String {
    format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\Win32Apps\\00000000-0000-0000-0000-000000000000\\{APP}_{revision}\\EnforcementStateMessage]\r\n\"EnforcementStateMessage\"=\"{{\\\"EnforcementState\\\":{state},\\\"ErrorCode\\\":{code}}}\"\r\n")
}
fn state(log: String, reg: String) -> Report {
    report(RULE, &[("AppWorkload.log", log), ("ime.reg", reg)])
}

#[test]
fn a_stored_state_that_no_attempt_reports_is_shown_with_its_line() {
    let r = state(agent("0", "Detected", 20), registry(1, "1603"));
    let what = "Stored state and log do not agree";
    assert_eq!(seen(&r), [(what.into(), 1, vec![4, 3])], "{:?}", r.apps);
    let s = &r.contradictions[0].sides;
    assert_eq!(s[0].place, "ime.reg:4, without a time");
    assert!(s[0].says.contains("0x00000643") && s[1].says.contains("succeeded"));
    let r = state(agent("1603", "NotDetected", 20), registry(1, "0"));
    assert_eq!(seen(&r).len(), 1);
}

#[test]
fn a_stored_state_that_fits_or_is_about_something_else_is_none() {
    for (log, reg) in [
        (agent("0", "Detected", 20), registry(1, "0")),
        (agent("1603", "NotDetected", 20), registry(1, "1603")),
        // another revision
        (agent("0", "Detected", 20), registry(2, "1603")),
        // it reports the attempt before
        (
            agent("1603", "NotDetected", 19) + &agent("0", "Detected", 20),
            registry(1, "1603"),
        ),
        // the installer succeeded, only the detection did not find the app
        (agent("0", "NotDetected", 20), registry(1, "0")),
        // no code at all
        (agent("0", "Detected", 20), registry(1, "null")),
    ] {
        assert_eq!(seen(&state(log, reg.clone())), [], "{reg}");
    }
}

/// The toolkit in the folder of the app, a minute before the agent.
fn toolkit(code: &str) -> String {
    let l = |t: &str, m: String| line(20, t, &m).replace("AppWorkload", "Contoso_1.0");
    l("10:02:00", format!("[Initialization] :: Script [C:\\Windows\\IMECache\\{APP}_1\\Deploy-Application.ps1] dot-source invoking"))
        + &l("10:08:00", format!("[Installation] :: Contoso_1.0 Installation completed with exit code [{code}]."))
}
fn both(package: &str, log: String) -> Report {
    let files = [
        ("AppWorkload.log", log),
        (
            "Contoso_1.0_PSAppDeployToolkit_Install.log",
            toolkit(package),
        ),
    ];
    report(RULE, &files)
}

#[test]
fn package_and_agent_with_opposite_exit_codes_are_shown() {
    for (package, code, found) in [("1603", "0", "Detected"), ("0", "1603", "NotDetected")] {
        let r = both(package, agent(code, found, 20));
        assert_eq!(seen(&r), [("Two results of one run".into(), 1, vec![2, 3])]);
        let s = &r.contradictions[0].sides;
        assert!(s[0]
            .says
            .ends_with(&format!("package says exit code {package}")));
        assert!(s[1].says.ends_with(&format!("agent says exit code {code}")));
    }
    for (package, log) in [
        // a restart is a success too, and two failures do not contradict
        ("3010", agent("0", "Detected", 20)),
        ("60008", agent("1603", "NotDetected", 20)),
        // the attempt of another day
        ("1603", agent("0", "Detected", 21)),
    ] {
        assert_eq!(seen(&both(package, log)), [], "{package}");
    }
}

/// Two attempts at the same time: whose exit code it is, is not known.
#[test]
fn a_line_in_two_attempts_belongs_to_none() {
    let r = both("0", agent("1603", "NotDetected", 20));
    assert_eq!(seen(&r).len(), 1);
    let mut f = r.flows.into_iter().find(|f| f.id.contains(APP)).unwrap();
    let whole = (f.attempts[0].first, f.attempts[0].last);
    let at = |f: &crate::model::Flow, i| super::only_attempt(f)(i);
    assert_eq!((at(&f, whole.0), at(&f, whole.1)), (Some(0), Some(0)));
    assert_eq!(at(&f, whole.1 + 1), None);
    let mut inner = f.attempts[0].clone();
    (inner.first, inner.last) = (whole.0 + 1, whole.0 + 2);
    f.attempts.push(inner);
    let of: Vec<_> = (whole.0..=whole.1).map(|i| at(&f, i)).collect();
    assert_eq!(of[..4], [Some(0), None, None, Some(0)]);
}

/// The success after it resolves a failure, also one that came after a success.
#[test]
fn a_failure_between_two_successes_is_resolved() {
    let r = of(&[
        ("10:00:00", "job=a done"),
        ("10:01:00", "job=a failed"),
        ("10:02:00", "job=a done"),
        ("12:00:00", "job=a failed"),
    ]);
    let f = r.findings.iter().find(|f| f.rule_id == "T-JOB").unwrap();
    assert_ne!(f.standing, crate::assess::Standing::Resolved);
    assert_eq!(seen(&r), []);
}

/// Two entries about one failure are one contradiction.
#[test]
fn several_entries_after_one_success_count_once() {
    let r = of(&[
        ("10:00:00", "job=a done"),
        ("10:01:00", "job=a failed"),
        ("10:01:01", "job=a failed"),
    ]);
    assert_eq!(seen(&r), [(SAME.into(), 1, vec![1, 3])]);
}

/// A new attempt that is waiting or running stores no error either.
#[test]
fn a_stored_state_without_a_result_does_not_contradict() {
    let failed = || agent("1603", "NotDetected", 20);
    assert_eq!(seen(&state(failed(), stored(1, "0", 1000))).len(), 1);
    for s in [2000, 5000] {
        assert_eq!(seen(&state(failed(), stored(1, "0", s))), [], "{s}");
    }
}

/// The app was removed later: the agent looked again and stored that it is gone.
#[test]
fn a_stored_not_detected_that_a_later_check_explains_is_none() {
    let log = |found: &str| {
        agent("0", "Detected", 20) + &line(21, "09:59:00", "[Win32App] ..................... Processing user session 1, userId: 00000000-0000-0000-0000-000000000000, userSID:  ..................... ")
            + &line(21, "10:00:00", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: {found}."))
    };
    let reg = || registry(1, "-2016345060");
    assert_eq!(seen(&state(log("Detected"), reg())).len(), 1);
    assert_eq!(seen(&state(log("NotDetected"), reg())), []);
    // the check before the attempt found nothing either: that is why it ran
    let before = line(20, "09:59:30", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected."));
    let l = log("Detected");
    let (session, rest) = l.split_at(l.find('\n').unwrap() + 1);
    let all = session.to_string() + &before + rest;
    assert_eq!(seen(&state(all, reg())).len(), 1);
}

/// The package removes the old version first: that is another result.
#[test]
fn the_exit_code_of_a_removal_is_not_the_one_of_the_installation() {
    let files = [
        ("AppWorkload.log", agent("1603", "NotDetected", 20)),
        (
            "Contoso_1.0_PSAppDeployToolkit_Uninstall.log",
            toolkit("0").replace("Installation completed", "Uninstallation completed"),
        ),
    ];
    assert_eq!(seen(&report(RULE, &files)), []);
}

/// Both sides quote lines of the package: masked in every report.
#[test]
fn both_sides_are_masked() {
    let path = "C:\\Users\\erika.muster\\setup.exe";
    let (good, bad) = (format!("job=a done {path}"), format!("job=a failed {path}"));
    let r = of(&[("10:00:00", &good), ("10:01:00", &bad)]);
    let sides = &r.contradictions[0].sides;
    assert!(sides.iter().all(|s| s.place.contains("setup.exe")));
    for text in [
        crate::render::markdown(&r),
        crate::render::llm(&r),
        crate::render::html(&r),
        crate::report::to_json(&r),
    ] {
        assert!(text.contains(crate::contradict::TITLE) || text.contains("\"contradictions\""));
        assert!(!text.contains("erika"));
    }
}
