//! Two devices in one analysis: what one of them did says nothing about the other
//! (#147). Each case is read as one device first, where the entries do belong together.

use super::*;
use crate::analyze::{judged, Hit};
use crate::assess::Standing;
use crate::parse::cmtrace;
use crate::rules::Rule;

const ERROR: &str = "WIN32-EXIT-1603";

/// Entries of this device. Both write into files with the same path.
fn on(device: u32, source: &str, text: &str) -> Vec<Event> {
    let mut l = cmtrace::parse(text, source, "Logs/x.log", false);
    l.iter_mut().for_each(|e| e.device = device);
    l
}
fn agent(device: u32, text: &str) -> Vec<Event> {
    on(device, "appworkload", text)
}
pub(super) fn failed(day: u32, hour: u32) -> String {
    run(APP, day, hour, &[])
}
pub(super) fn good(day: u32, hour: u32) -> String {
    (failed(day, hour).replace("lpExitCode 1603", "lpExitCode 0"))
        .replace("defined as Failed", "defined as Success")
        .replace("status: Failed", "status: Success")
        .replace("NotDetected", "Detected")
}
/// An entry of the System event log.
fn system_log(device: u32, id: &str, at: &str) -> Event {
    let text = line(20, at, "x");
    let mut e = on(device, "evtx:system", &text).remove(0);
    e.file = "System.evtx".into();
    e.thread = id.into();
    e.component = match id {
        "12" | "13" => "Microsoft-Windows-Kernel-General",
        "109" => "Microsoft-Windows-Kernel-Power",
        _ => "Service Control Manager",
    }
    .into();
    e
}
struct Found {
    rules: Vec<Rule>,
    hits: Vec<Hit>,
}
impl Found {
    fn all(&self, rule: &str) -> Vec<&Hit> {
        let of = |h: &&Hit| self.rules[h.rule].def.id == rule;
        self.hits.iter().filter(of).collect()
    }
}
fn found(parts: &[Vec<Event>]) -> Found {
    let (rules, _, hits) = judged(parts.concat(), None);
    Found { rules, hits }
}
/// The report of two files, of one device and of two.
fn both(rule: &str, a: &str, b: &str) -> [Value; 2] {
    let ime = "Logs/IME/IntuneManagementExtension.log";
    let (a, b) = ((LOG, a.to_string()), (ime, b.to_string()));
    let of = |inputs: &[Vec<(&str, String)>]| json_of(&analyse(rule, inputs));
    [of(&[vec![a.clone(), b.clone()]]), of(&[vec![a], vec![b]])]
}

// ---- attempts

#[test]
fn an_installation_on_another_device_does_not_end_the_attempt() {
    // it begins while the first one runs
    let log = run(APP, 20, 10, &["FULL"]);
    let other = failed(20, 10)
        .replace("10:00:00.0", "10:05:00.0")
        .replace("10:09:00.0", "10:09:20.0")
        .replace("10:10:00.0", "10:10:20.0");
    let rule = "- { id: T-ASK, severity: warning, title: T, observation: O, cause: C, fix: F, match: { source: appworkload, regex: 'lpExitCode 1603' }, hypotheses: [{ text: The disk is full, refs: ['https://example.com/disk'], confirmed_by: { regex: 'FULL' }, tests: { confirms: ['FULL'] } }], tests: { match: ['lpExitCode 1603'] } }";
    let r = json_of(&analyse(rule, &[vec![(LOG, log)], vec![(LOG, other)]]));
    let h = &finding(&r, "T-ASK")["statements"]["hypotheses"][0];
    assert_eq!(
        (&h["cases"], &h["confirmed"], &h["state"]),
        (&json!(2), &json!(1), &json!("confirmed")),
        "{h:#}"
    );
}

#[test]
fn a_start_of_the_agent_on_another_device_cuts_nothing_off() {
    let start = line(20, "10:05:00", "[Win32App] EMS Agent Started in OnStart");
    let of = |device| {
        let parts = [
            agent(
                0,
                &run(
                    APP,
                    20,
                    10,
                    &["Launch Win32AppInstaller in machine session"],
                ),
            ),
            on(device, "intunemanagementextension", &start),
        ];
        let mut events = parts.concat();
        crate::timeline::resolve_utc(&mut events, Some(0), &[], &[]);
        let (events, _) = crate::timeline::merge(events);
        let flow = crate::flows::build(&events, false).flows.remove(0);
        let codes = |a: &&crate::model::AppAttempt| crate::attempts::exit_code(a) == Some(1603);
        let whole =
            |a: &crate::model::AppAttempt| a.stages.iter().any(|s| s.name == "Installation");
        let n = flow
            .attempts
            .iter()
            .filter(codes)
            .filter(|a| whole(a))
            .count();
        let during = found(&parts).all("REBOOT-DURING-INSTALL").len();
        (n, during)
    };
    assert_eq!(of(0), (0, 1));
    assert_eq!(of(1), (1, 0));
}

/// Who runs an installation stands in the line behind its start. What another device does
/// in between changes nothing.
#[test]
fn the_account_of_an_attempt_is_the_one_of_its_device() {
    let own = run(
        APP,
        20,
        10,
        &["Launch Win32AppInstaller in machine session"],
    );
    let start = line(20, "10:00:30", "[Win32App] EMS Agent Started in OnStart");
    let other = (run(APP, 20, 10, &["Launch Win32AppInstaller in user session"]))
        .replace("10:00:00.0", "10:00:30.0")
        .replace("10:01:00.0", "10:00:40.0");
    for other in [on(1, "intunemanagementextension", &start), agent(1, &other)] {
        let mut events = [agent(0, &own), other].concat();
        crate::timeline::resolve_utc(&mut events, Some(0), &[], &[]);
        let (events, _) = crate::timeline::merge(events);
        let flow = crate::flows::build(&events, false).flows.remove(0);
        let mine = flow.attempts.iter().find(|a| a.device == 0).unwrap();
        let account = mine.execution.as_ref().map(|x| x.account);
        assert_eq!(account, Some(crate::model::Account::System));
    }
}

#[test]
fn installations_on_two_devices_are_no_series() {
    let of = |second: u32| {
        let day = |d: u32| agent(if d % 2 == 0 { 0 } else { second }, &good(d, 10));
        let days: Vec<Vec<Event>> = (10..15).map(day).collect();
        found(&days).all("APP-REPEATED-INSTALL").len()
    };
    assert_eq!((of(0), of(1)), (1, 0));
}

// ---- what is over

#[test]
fn a_success_on_another_device_resolves_nothing() {
    let of = |device| {
        let r = found(&[agent(0, &failed(20, 10)), agent(device, &good(20, 12))]);
        let l = r.all(ERROR);
        assert_eq!(l.len(), 1);
        (l[0].standing, l[0].last_success.is_some())
    };
    assert_eq!(of(0), (Standing::Resolved, true));
    assert_eq!(of(1), (Standing::Active, false));
}

#[test]
fn a_success_with_the_same_name_on_another_device_resolves_nothing() {
    let rule = "- { id: T-JOB, severity: warning, title: T, cause: C, fix: F, match: { regex: 'job \\d+ BROKE' }, resolved_by: { regex: 'job \\d+ DONE', key: 'job (\\d+)' }, tests: { match: ['job 7 BROKE'] } }";
    let [one, two] = both(
        rule,
        &line(20, "10:00:00", "job 7 BROKE"),
        &line(20, "11:00:00", "job 7 DONE"),
    );
    assert_eq!(finding(&one, "T-JOB")["standing"], "resolved");
    assert_eq!(finding(&two, "T-JOB")["standing"], "active");
    // nor the other way round: the first device has the success
    let [_, two] = both(
        rule,
        &line(20, "11:00:00", "job 7 DONE"),
        &line(20, "10:00:00", "job 7 BROKE"),
    );
    assert_eq!(finding(&two, "T-JOB")["standing"], "active");
}

#[test]
fn a_detection_on_another_device_says_nothing_about_a_success() {
    let missing = line(20, "10:20:00", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected."));
    // the detection after the success is not in the log
    let log = good(20, 10);
    let log = log.trim_end().rsplit_once('\n').unwrap().0;
    let of = |device| {
        let r = found(&[agent(0, &format!("{log}\n")), agent(device, &missing)]);
        r.all("DETECTION-AFTER-SUCCESS").len()
    };
    assert_eq!((of(0), of(1)), (1, 0));
}

// ---- restarts

#[test]
fn a_restart_of_another_device_is_none() {
    let log = failed(20, 10).replace("1603", "3010");
    let of = |device| {
        let r = found(&[
            agent(0, &log),
            vec![
                system_log(0, "7036", "08:00:00"),
                system_log(0, "7036", "20:00:00"),
                system_log(device, "12", "12:00:00"),
            ],
        ]);
        let note = r.all("WIN32-EXIT-3010")[0].note.clone();
        let needed = r.all("REBOOT-PENDING-3010").len();
        (note.contains("The restart took place"), needed)
    };
    assert_eq!(of(0), (true, 0));
    assert_eq!(of(1), (false, 1));
}

#[test]
fn a_shutdown_of_another_device_disturbs_nothing() {
    let of = |device| {
        let down = vec![
            system_log(device, "109", "10:08:00"),
            system_log(device, "12", "10:20:00"),
        ];
        let r = found(&[agent(0, &failed(20, 10)), down]);
        r.all(ERROR)[0].during_shutdown
    };
    assert_eq!((of(0), of(1)), (1, 0));
}

// ---- what a rule looks for near its lines

#[test]
fn correlate_looks_at_the_own_device() {
    let rule = "- { id: T-NEAR, severity: warning, title: T, cause: C, fix: F, match: { regex: 'BROKE' }, correlate: { regex: 'PULLED', before: 10, after: 10, found: '{n} of {m} near', none: 'nothing near' }, tests: { match: ['BROKE'] } }";
    let [one, two] = both(
        rule,
        &line(20, "10:00:00", "BROKE"),
        &line(20, "10:01:00", "PULLED"),
    );
    let of = |r: &Value| {
        let f = finding(r, "T-NEAR");
        (
            f.to_string().contains("1 of 1 near"),
            f.to_string().contains("PULLED"),
        )
    };
    assert_eq!(of(&one), (true, true));
    assert_eq!(of(&two), (false, false));
}

#[test]
fn a_consequence_is_one_on_the_same_device() {
    let rules = "
- { id: T-FIRST, severity: warning, title: A, cause: C, fix: F, match: { regex: 'PULLED' }, tests: { match: ['PULLED'] } }
- { id: T-THEN, severity: warning, title: B, cause: C, fix: F, match: { regex: 'BROKE' }, follows: { rules: [T-FIRST], within: 30 }, tests: { match: ['BROKE'] } }
";
    let [one, two] = both(
        rules,
        &line(20, "10:00:00", "BROKE"),
        &line(20, "09:50:00", "PULLED"),
    );
    let of = |r: &Value| {
        finding(r, "T-THEN")
            .to_string()
            .contains("probably a consequence")
    };
    assert_eq!((of(&one), of(&two)), (true, false));
}

#[test]
fn a_failure_on_another_device_raises_and_echoes_nothing() {
    let rules = "
- { id: T-WHOLE, severity: warning, title: A, cause: C, fix: F, match: { regex: 'ENDED' }, tests: { match: ['ENDED'] } }
- { id: T-PART, severity: warning, title: B, cause: C, fix: F, match: { regex: 'BROKE' }, needs: { rules: [T-WHOLE], within: 30, without: 'It stands alone.' }, tests: { match: ['BROKE'] } }
- { id: T-CODE, severity: warning, title: B, cause: C, fix: F, match: { regex: 'inner' }, matters_with: [T-WHOLE], tests: { match: ['inner'] } }
";
    let own = line(20, "10:00:00", "BROKE") + &line(20, "10:00:01", "inner 0x80072EE2");
    let [one, two] = both(rules, &own, &line(20, "10:05:00", "ENDED 0x80072EE2"));
    let alone = |r: &Value| {
        finding(r, "T-PART")
            .to_string()
            .contains("It stands alone.")
    };
    assert_eq!((alone(&one), alone(&two)), (false, true));
    let echo = |r: &Value| r.to_string().contains("The same code also stands in");
    assert_eq!((echo(&one), echo(&two)), (true, false));
}

#[test]
fn a_success_on_another_device_contradicts_no_failure() {
    let rule = "- { id: T-JOB, severity: warning, title: T, cause: C, fix: F, match: { regex: 'job \\d+ BROKE' }, resolved_by: { regex: 'job \\d+ DONE', key: 'job (\\d+)' }, contradicted_by: { within: 5 }, tests: { match: ['job 7 BROKE'] } }";
    let [one, two] = both(
        rule,
        &line(20, "10:00:00", "job 7 BROKE"),
        &line(20, "09:59:00", "job 7 DONE"),
    );
    let of = |r: &Value| r["contradictions"].as_array().map_or(0, |l| l.len());
    assert_eq!((of(&one), of(&two)), (1, 0));
}

// ---- questions

#[test]
fn whether_the_app_is_installed_is_a_question_for_each_device() {
    // the exit code of one device against the detection of the other
    let ran = good(20, 10);
    let ran = ran.trim_end().rsplit_once('\n').unwrap().0.to_string() + "\n";
    let missing = line(20, "10:20:00", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected."));
    let [one, two] = both("", &ran, &missing);
    let of = |r: &Value| r["questions"].to_string().contains("disagrees");
    assert_eq!(
        (of(&one), of(&two)),
        (true, false),
        "{:#}",
        one["questions"]
    );
}
