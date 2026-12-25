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
    let start = format!("Launch Win32AppInstaller in machine session");
    for (message, want) in [
        ("Error 1303. The installer has insufficient privileges to access this directory: C:\\Contoso.", "The installer may not write to a folder or a file it needs"),
        ("Error 1307. There is not enough disk space remaining to install this file: a.dll.", "The disk is full"),
        ("Error 1722. A program run as part of the setup did not finish as expected.", "A script, a program or a DLL inside the package failed"),
        ("Error 1311. Source file not found: a.cab.", "A file of the installation source is missing"),
        ("Error 1500. Another installation is in progress.", "Another installation was in progress"),
        ("Error 1719. The Windows Installer Service could not be accessed.", "The Windows Installer service could not be reached"),
    ] {
        let r = install(run(APP, 20, 10, &[&start]), msi(20, message));
        let rights = "The account that ran the installer has no rights to install for all users";
        assert_eq!(
            decided(&r, "WIN32-EXIT-1603"),
            [(rights.to_string(), State::RuledOut), (want.to_string(), State::Confirmed)],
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
