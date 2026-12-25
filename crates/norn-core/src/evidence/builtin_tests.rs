//! The built-in rules with hypotheses against whole packages.

use super::judge_tests::{line, report, run};
use super::State;
use crate::report::Report;

const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const NONE: &str = "- { id: T-NONE, severity: warning, title: T, cause: C, fix: F, match: { regex: 'never there' }, tests: { match: ['never there'] } }";

/// Hypotheses of a rule that are not open.
fn decided(r: &Report, rule: &str) -> Vec<(String, State)> {
    let f = r.findings.iter().find(|f| f.rule_id == rule);
    let f = f.unwrap_or_else(|| panic!("{rule} is no finding"));
    (f.statements.as_ref().unwrap().hypotheses.iter())
        .filter(|h| h.state != State::Open)
        .map(|h| (h.text.clone(), h.state))
        .collect()
}
fn msi(day: u32, inner: &str) -> String {
    let at = |s: u32| format!("MSI (s) (A0:B0) [10:03:{s:02}:000]:");
    format!("=== Verbose logging started: {day}.12.2026  10:03:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\System32\\msiexec.exe ===\n{} Product: Contoso Agent -- {inner}\n\nAction ended 10:03:05: InstallFinalize. Return value 3.\n{} MainEngineThread is returning 1603\n=== Verbose logging stopped: {day}.12.2026  10:03:07 ===\n", at(4), at(6))
}
/// Both logs in the local time of the device.
fn install(log: String, msi: String) -> Report {
    zoned(log.replace("+000", ""), msi)
}
fn zoned(log: String, msi: String) -> Report {
    // the attempt names the log, as with msiexec /l*v
    let log = log.replacen(
        "[Win32App] lpExitCode 1603",
        "[Win32App] lpExitCode 1603, log ContosoAgent.log",
        1,
    );
    report(NONE, &[("AppWorkload.log", log), ("ContosoAgent.log", msi)])
}

#[test]
fn a_message_of_the_windows_installer_confirms_why_an_app_ended_with_1603() {
    for (message, want) in [
        ("Error 1925. You do not have sufficient privileges to complete this installation for all users of the machine.", "The account that ran the installer has no rights to install for all users"),
        ("Error 1303. The installer has insufficient privileges to access this directory: C:\\Contoso.", "The installer may not write to a folder or a file it needs"),
        ("Error 1307. There is not enough disk space remaining to install this file: a.dll.", "The disk is full"),
        ("Error 1722. A program run as part of the setup did not finish as expected.", "A script, a program or a DLL inside the package failed"),
        ("Error 1311. Source file not found: a.cab.", "A file of the installation source is missing"),
        ("Error 1500. Another installation is in progress.", "Another installation was in progress"),
        ("Error 1719. The Windows Installer Service could not be accessed.", "The Windows Installer service could not be reached"),
    ] {
        let r = install(run(APP, 20, 10, &[]), msi(20, message));
        assert_eq!(
            decided(&r, "WIN32-EXIT-1603"),
            [(want.to_string(), State::Confirmed)],
            "{message}"
        );
        // in the finding about the MSI log as well
        assert!(decided(&r, "MSI-RETURN-VALUE-3").contains(&(want.into(), State::Confirmed)));
    }
}

#[test]
fn the_log_of_another_day_or_a_code_that_proves_nothing_confirms_nothing() {
    let full = "Error 1307. There is not enough disk space remaining to install this file: a.dll.";
    let r = install(run(APP, 20, 10, &[]), msi(19, full));
    assert_eq!(decided(&r, "WIN32-EXIT-1603"), []);
    // the MSI log has no zone, the other one has: the times cannot be compared
    let r = zoned(run(APP, 20, 10, &[]), msi(20, full));
    assert_eq!(decided(&r, "WIN32-EXIT-1603"), []);
    // 1920 names a service that did not start, not why
    let r = install(run(APP, 20, 10, &[]), msi(20, "Error 1920. Service Contoso failed to start. Verify that you have sufficient privileges."));
    assert_eq!(decided(&r, "WIN32-EXIT-1603"), []);
}

#[test]
fn only_a_check_after_the_installation_says_that_the_file_is_missing() {
    let check = "Checked under path: C:\\Contoso, file Path: C:\\Contoso\\a.exe, agent was checking under expanded: C:\\Contoso\\a.exe, applicationDetected: False.";
    let ok = |inner: &[&str]| {
        run(APP, 20, 10, inner)
            .replace("1603", "0")
            .replace("Failed", "Success")
    };
    let of = |log: String| {
        let r = report(NONE, &[("AppWorkload.log", log)]);
        decided(&r, "DETECTION-AFTER-SUCCESS").len()
    };
    assert_eq!(of(ok(&[check])), 0);
    let log = ok(&[]);
    let at = log
        .find("<![LOG[[Win32App][DetectionActionHandler]")
        .unwrap();
    let after = format!(
        "{}{}{}",
        &log[..at],
        line(20, "10:09:59", check),
        &log[at..]
    );
    assert_eq!(of(after), 1);
}

#[test]
fn a_connection_error_of_the_same_app_confirms_why_the_download_failed() {
    let log = |app: &str| {
        line(20, "10:00:00", &format!("[Win32App] Content cache miss for app (id = {APP}, name = Contoso Widget), start downloading..."))
            + &line(20, "10:00:05", &format!("[Win32App] content request of app {app} ended with 0x80072EE7"))
            + &line(20, "10:00:06", &format!("[Win32App][ReportingManager] Download state for app with id: {APP} has been updated. Report delta: {{\"EnforcementState\":{{\"OldValue\":\"InProgress\",\"NewValue\":\"ErrorDownloadingContent\"}}}}"))
    };
    let of = |app: &str| {
        decided(
            &report(NONE, &[("AppWorkload.log", log(app))]),
            "DOWNLOAD-ERROR",
        )
    };
    let name = "The name of the server could not be resolved".to_string();
    assert_eq!(of(APP), [(name, State::Confirmed)]);
    assert_eq!(of("11111111-aaaa-4bbb-8ccc-000000000002"), []);
}

/// The rule names every documented source, and no hypothesis is there twice.
#[test]
fn every_builtin_hypothesis_is_documented_by_microsoft() {
    let rules = crate::rules::load(None).unwrap();
    let with = rules.iter().filter(|r| r.evidence.is_some()).count();
    assert_eq!(with, 10);
    for h in rules.iter().flat_map(|r| &r.def.hypotheses) {
        assert!(
            h.refs
                .iter()
                .all(|x| x.starts_with("https://learn.microsoft.com/")),
            "{}",
            h.text
        );
        assert!(!h.tests.confirms.is_empty(), "{}", h.text);
    }
}

/// Lines of a Windows Installer log at 10:03 of the attempt, with this result.
fn msi_log(lines: &[&str], status: u32) -> String {
    let head = "=== Verbose logging started: 20.12.2026  10:03:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\System32\\msiexec.exe ===\n";
    let mut s = head.to_string();
    for (n, x) in lines.iter().enumerate() {
        // the result of an action stands in a line without a prefix
        if !x.starts_with("Action ") {
            s += &format!("MSI (s) (A0:B0) [10:03:{:02}:000]: ", n / 3 + 1);
        }
        s += x;
        s += "\n";
    }
    s + &format!("MSI (s) (A0:B0) [10:03:40:000]: MainEngineThread is returning {status}\n=== Verbose logging stopped: 20.12.2026  10:03:41 ===\n")
}
const PROGRAM: &str = "Product: Contoso Agent -- Error 1722. There is a problem with this Windows Installer package. A program run as part of the setup did not finish as expected.";
const FULL: &str =
    "Product: Contoso Agent -- Error 1307. There is not enough disk space remaining to install this file: a.dll.";

/// Only the message of the action the installation stopped at is its cause: not one
/// the installer went on after, and not one of the rollback.
#[test]
fn only_a_message_of_the_action_that_stopped_the_installation_confirms() {
    let of = |lines: &[&str]| {
        let r = install(run(APP, 20, 10, &[]), msi_log(lines, 1603));
        let (a, b) = (
            decided(&r, "WIN32-EXIT-1603"),
            decided(&r, "MSI-RETURN-VALUE-3"),
        );
        assert_eq!(a, b);
        a.len()
    };
    let (good, bad) = (
        "Action ended 10:03:09: One. Return value 1.",
        "Action ended 10:03:10: Two. Return value 3.",
    );
    let last = "Action ended 10:03:30: INSTALL. Return value 3.";
    assert_eq!(of(&[good, PROGRAM, bad, last]), 1);
    // the installer went on
    assert_eq!(of(&[PROGRAM, good, bad, last]), 0);
    let ignored = "CustomAction One returned actual error code 1 but will be translated to success due to continue marking";
    assert_eq!(of(&[PROGRAM, ignored, bad, last]), 0);
    // the rollback
    assert_eq!(of(&[bad, PROGRAM, last]), 0);
    // an action that began after the message, and words of the package itself
    let begun = "Action start 10:03:08: Two.";
    assert_eq!(of(&[PROGRAM, begun, bad, last]), 0);
    assert_eq!(of(&[begun, PROGRAM, bad, last]), 1);
    let words = "Property(S): TEXT = Error 1722. A program failed.";
    assert_eq!(of(&[words, bad, last]), 0);
    // a long log, of which only the lines that matter are kept
    let mut long = vec![PROGRAM];
    long.extend(["Executing op: x"; 30]);
    for next in [good, ignored, begun] {
        let l = [&long[..], &[next], &["Executing op: x"; 30], &[bad, last]].concat();
        assert_eq!(of(&l), 0, "{next}");
    }
    long.extend([bad, last]);
    assert_eq!(of(&long), 1);
}

/// Without a line about an action the result of the whole run counts.
#[test]
fn a_run_without_actions_is_judged_by_its_result() {
    let of = |status: u32| {
        let r = install(run(APP, 20, 10, &[]), msi_log(&[FULL], status));
        decided(&r, "WIN32-EXIT-1603").len()
    };
    assert_eq!((of(1603), of(0)), (1, 0));
}

/// A package can run the installer several times. Which of two failures ended it, the
/// logs do not say; each run still has its own cause.
#[test]
fn of_two_failed_runs_in_one_attempt_none_explains_the_exit_code() {
    let bad = "Action ended 10:03:10: Two. Return value 3.";
    let second = |lines: &[&str], status| msi_log(lines, status).replace("10:03:", "10:05:");
    let of = |b: String| install(run(APP, 20, 10, &[]), msi_log(&[PROGRAM, bad], 1603) + &b);
    let r = of(second(&[FULL, bad], 1603));
    assert_eq!(decided(&r, "WIN32-EXIT-1603"), []);
    let f = (r.findings.iter()).find(|f| f.rule_id == "MSI-RETURN-VALUE-3");
    let h = &f.unwrap().statements.as_ref().unwrap().hypotheses;
    let seen: Vec<_> = (h.iter().filter(|h| h.confirmed > 0))
        .map(|h| (h.cases, h.confirmed))
        .collect();
    assert_eq!(seen, [(2, 1), (2, 1)]);
    // the package went on after the failure, and the next run succeeded
    let r = of(second(&["x"], 0));
    assert_eq!(decided(&r, "WIN32-EXIT-1603"), []);
    // the other order: the last run is the one that failed
    let log = msi_log(&["x"], 0) + &second(&[FULL, bad], 1603);
    let r = install(run(APP, 20, 10, &[]), log);
    assert_eq!(decided(&r, "WIN32-EXIT-1603").len(), 1);
}

/// The agent writes of the machine session: its meaning is not documented.
#[test]
fn the_session_of_the_installer_rules_nothing_out() {
    let start = "Launch Win32AppInstaller in machine session";
    let r = report(NONE, &[("AppWorkload.log", run(APP, 20, 10, &[start]))]);
    assert_eq!(decided(&r, "WIN32-EXIT-1603"), []);
}

/// What failed after the download, or long before it, did not end it.
#[test]
fn a_connection_error_after_the_failure_or_long_before_it_confirms_nothing() {
    let of = |time: &str| {
        let error = line(
            20,
            time,
            &format!("[Win32App] content request of app {APP} ended with 0x80072EE7"),
        );
        let mut l = [
            line(20, "10:00:00", &format!("[Win32App] Content cache miss for app (id = {APP}, name = Contoso Widget), start downloading...")),
            line(20, "10:20:00", &format!("[Win32App][ReportingManager] Download state for app with id: {APP} has been updated. Report delta: {{\"EnforcementState\":{{\"OldValue\":\"InProgress\",\"NewValue\":\"ErrorDownloadingContent\"}}}}")),
            line(20, "10:21:00", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected.")),
            error,
        ];
        l.sort_by_key(|x| x.split("time=").nth(1).map(str::to_string));
        decided(
            &report(NONE, &[("AppWorkload.log", l.concat())]),
            "DOWNLOAD-ERROR",
        )
        .len()
    };
    assert_eq!([of("10:19:59"), of("10:05:00"), of("10:20:30")], [1, 0, 0]);
}
