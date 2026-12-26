//! Whole packages: what the package answers, what stays to do, and in which order.
//! Read from the JSON report, as a user of it does.

use crate::analyze::{self, Analysis, Options};
use crate::evidence::judge_tests::{line, run};
use crate::model::{Event, TzBasis};
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const OTHER: &str = "11111111-aaaa-4bbb-8ccc-000000000002";
const LOG: &str = "Logs/IME/AppWorkload.log";
const NETSH: &str = "(40) Command windir_system32_netsh_exe_winhttp_show_proxy output.log";
const DIRECT: &str =
    "\r\nCurrent WinHTTP proxy settings:\r\n\r\n    Direct access (no proxy server).\r\n\r\n";
const PAC: &str = "Resolved autoconfiguration url=https://proxy.contoso.example/a.pac";
const TIMEOUT: &str = "DO download failed with 0x80072EE2";
const ANSWERED: &str = "Answered by the package";
const PROVEN: &str = "Next step, cause proven by the log";
const SUPPORTED: &str = "Next step, supported by several sources";
const ASSUMED: &str = "Next step, plausible assumption";
const GENERAL: &str = "General troubleshooting";
const ADDITION: &str = "In addition, general troubleshooting";
const MISSING: &str = "The package does not say it.";
const WINHTTP: &str = "Check which proxy WinHTTP has";
const USER: &str = "Check which proxy or proxy script the user has";
const WHICH: &str = "Find out whether the service behind this entry uses WinHTTP";

mod apart;
mod devices;
mod doubt;
mod mixed;
mod pairs;
mod zones;

/// Each list of files is an input of its own.
fn analyse(rules: &str, inputs: &[Vec<(&str, String)>]) -> Analysis {
    analyse_with(rules, inputs, false)
}
fn analyse_with(rules: &str, inputs: &[Vec<(&str, String)>], last_run: bool) -> Analysis {
    static CALL: AtomicUsize = AtomicUsize::new(0);
    let call = CALL.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("norn-advice-{}-{call}", std::process::id()));
    let own = dir.join("rules");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("t.yaml"), rules).unwrap();
    let mut paths = Vec::new();
    for (n, files) in inputs.iter().enumerate() {
        let path = dir.join(format!("d{n}.zip"));
        let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        for (name, text) in files {
            // written on 20 December, with "!" in front on the 24th, with "<" on the
            // 10th, with "?" the archive has no time for it
            let on = |day| zip::DateTime::from_date_and_time(2026, 12, day, 12, 0, 0).unwrap();
            let (name, at) = match name.split_at(1) {
                ("!", n) => (n, on(24)),
                ("<", n) => (n, on(10)),
                ("?", n) => (n, zip::DateTime::default()),
                _ => (*name, on(20)),
            };
            let of = zip::write::SimpleFileOptions::default().last_modified_time(at);
            z.start_file(name, of).unwrap();
            z.write_all(text.as_bytes()).unwrap();
        }
        z.finish().unwrap();
        paths.push(path);
    }
    let a = analyze::run(&Options {
        inputs: paths,
        rules_dir: (!rules.is_empty()).then_some(own),
        last_run,
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    a.unwrap()
}
fn json_of(a: &Analysis) -> Value {
    let r = crate::report::build(a, true);
    assert_eq!(crate::check::contradictions(&r), []);
    serde_json::from_str(&crate::report::to_json(&r)).unwrap()
}
fn one(files: Vec<(&str, String)>) -> Value {
    json_of(&analyse("", &[files]))
}
fn finding<'a>(r: &'a Value, rule: &str) -> &'a Value {
    let list = r["findings"].as_array().unwrap();
    (list.iter().find(|f| f["rule_id"] == rule)).unwrap_or_else(|| panic!("{rule} is no finding"))
}
/// Label and text of the rows of a finding.
fn rows(r: &Value, rule: &str) -> Vec<(String, String)> {
    let s = |v: &Value| v.as_str().unwrap().to_string();
    (finding(r, rule)["advice"]["rows"]
        .as_array()
        .unwrap()
        .iter())
    .map(|x| (s(&x["label"]), s(&x["text"])))
    .collect()
}
fn with<'a>(rows: &'a [(String, String)], text: &str) -> Option<&'a (String, String)> {
    rows.iter().find(|x| x.1.contains(text))
}
/// The label of the step with this text, which has to end with `why`.
fn asked<'a>(rows: &'a [(String, String)], text: &str, why: &str) -> &'a str {
    let x = with(rows, text).unwrap_or_else(|| panic!("{text} is gone: {rows:#?}"));
    assert!(x.1.ends_with(why), "{}", x.1);
    &x.0
}
fn timeout() -> String {
    run(APP, 20, 10, &[TIMEOUT])
}
fn system(more: Value, at: &str) -> Vec<(&'static str, String)> {
    let mut v = json!({"device": {"hostname": "PC-4711"}});
    for (k, x) in more.as_object().unwrap() {
        v[k] = x.clone();
    }
    let log = json!({"engine": "norn-collect", "generated": at, "steps": [], "files": []});
    vec![
        ("collector-log.json", log.to_string()),
        ("system.json", v.to_string()),
    ]
}

// ---- the examples of the issue

#[test]
fn a_timeout_next_to_two_proxy_settings_asks_which_one_is_used() {
    let log = timeout() + &line(20, "10:05:00", PAC);
    let r = one(vec![(LOG, log), (NETSH, DIRECT.into())]);
    let list = rows(&r, "DOWNLOAD-TIMEOUT");
    let answers: Vec<&str> = (list.iter().filter(|x| x.0 == ANSWERED))
        .map(|x| x.1.as_str())
        .collect();
    assert_eq!(answers.len(), 2, "{list:#?}");
    assert!(
        answers[0].starts_with("WinHTTP has no proxy server (direct access) ("),
        "{answers:?}"
    );
    assert!(answers[0].contains(":4, as it was when the package was made)"));
    assert!(answers[1].starts_with("A proxy script is set: https://"));
    assert!(answers[1].contains("AppWorkload.log:") && answers[1].contains("2026-12-20 10:05:00"));
    // the name of the proxy is masked
    assert!(!r.to_string().contains("proxy.contoso.example"));
    // the next step is what the settings leave open, and no check that is done
    assert_eq!(list[2].0, SUPPORTED);
    assert!(list[2].1.starts_with(WHICH), "{list:#?}");
    assert!(with(&list, WINHTTP).is_none() && with(&list, USER).is_none());
    let advice = &finding(&r, "DOWNLOAD-TIMEOUT")["advice"];
    assert_eq!(advice["answered"].as_array().unwrap().len(), 2);
    assert_eq!(advice["steps"][0]["level"], 2);
    // the general ones come last and only as an addition
    assert_eq!(list.last().unwrap().0, ADDITION);
}

const NEWER: &str = "=== Verbose logging started: 20.12.2026  10:03:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\System32\\msiexec.exe ===\nMSI (s) (A0:B0) [10:03:04:000]: Product: Contoso Agent -- TEXT\n\nAction ended 10:03:05: LaunchConditions. Return value 3.\nAction ended 10:03:05: INSTALL. Return value 3.\nMSI (s) (A0:B0) [10:03:06:000]: MainEngineThread is returning 1603\n=== Verbose logging stopped: 20.12.2026  10:03:07 ===\n";
/// An installation that ends with 1603, and what the installer says about it.
fn msi(text: &str) -> Value {
    let log = (run(APP, 20, 10, &[]).replace("+000", "")).replacen(
        "[Win32App] lpExitCode 1603",
        "[Win32App] lpExitCode 1603, log ContosoAgent.log",
        1,
    );
    one(vec![
        (LOG, log),
        ("Logs/IME/ContosoAgent.log", NEWER.replace("TEXT", text)),
    ])
}

#[test]
fn next_to_a_version_conflict_a_test_as_system_is_only_an_addition() {
    const SYSTEM: &str = "as SYSTEM";
    let r = msi("A newer version of Contoso Agent is already installed.");
    assert_eq!(
        finding(&r, "MSI-NEWER-VERSION")["advice"]["steps"][0]["level"],
        1
    );
    let list = rows(&r, "WIN32-EXIT-1603");
    assert_eq!(asked(&list, SYSTEM, "risk low)."), ADDITION);
    // without the conflict it is what it was
    let r = msi("Installation failed.");
    let list = rows(&r, "WIN32-EXIT-1603");
    assert_eq!(asked(&list, SYSTEM, "risk low)."), GENERAL);
    assert_eq!(list.last().unwrap().0, GENERAL);
    // a finding that is confirmed but says less about the reason changes nothing
    let toolkit = "- { id: PSADT-EXIT-60001, severity: blocker, confidence: confirmed, installation: toolkit, title: T, cause: C, fix: F, match: { regex: 'the toolkit failed' }, tests: { match: ['the toolkit failed'] } }";
    let log = run(APP, 20, 10, &["the toolkit failed"]);
    let r = json_of(&analyse(toolkit, &[vec![(LOG, log)]]));
    assert_eq!(
        finding(&r, "PSADT-EXIT-60001")["belongs_to"]["rule_id"],
        "WIN32-EXIT-1603"
    );
    let list = rows(&r, "WIN32-EXIT-1603");
    assert_eq!(asked(&list, SYSTEM, "risk low)."), GENERAL);
}

#[test]
fn what_is_over_gets_no_repair_advice() {
    let good = run(APP, 21, 10, &[])
        .replace("1603", "0")
        .replace("defined as Failed", "defined as Success")
        .replace("status: Failed", "status: Success")
        .replace("NotDetected", "Detected");
    let a = analyse("", &[vec![(LOG, run(APP, 20, 10, &[]) + &good)]]);
    let r = json_of(&a);
    let f = finding(&r, "WIN32-EXIT-1603");
    assert_eq!(f["standing"], "resolved");
    let list = rows(&r, "WIN32-EXIT-1603");
    assert_eq!(list.len(), 1);
    assert!(
        list[0]
            .1
            .starts_with("Nothing to repair: a later success is recorded (2026-12-21 10:"),
        "{list:?}"
    );
    assert_eq!(f["advice"]["resolved"], true);
    assert_eq!(f["advice"]["steps"], json!([]));
    // the text of the rule stays in its old field
    assert!(f["fix"].as_str().unwrap().contains("as SYSTEM"));
    let report = crate::report::build(&a, true);
    for text in [
        crate::render::markdown(&report),
        crate::render::html(&report),
        crate::render::llm(&report),
    ] {
        assert!(!text.contains("psexec"));
    }
}

// ---- when an answer counts

#[test]
fn what_the_package_does_not_say_is_asked() {
    let list = rows(&one(vec![(LOG, timeout())]), "DOWNLOAD-TIMEOUT");
    assert!(with(&list, WHICH).is_none());
    assert_eq!(asked(&list, WINHTTP, MISSING), ASSUMED);
    assert_eq!(asked(&list, USER, MISSING), ASSUMED);
    assert!(list.iter().all(|x| x.0 != ANSWERED));
    // one of the two: only the other one is asked for
    let list = rows(
        &one(vec![(LOG, timeout()), (NETSH, DIRECT.into())]),
        "DOWNLOAD-TIMEOUT",
    );
    assert!(with(&list, WINHTTP).is_none() && with(&list, WHICH).is_none());
    asked(&list, USER, MISSING);
}

#[test]
fn a_setting_from_long_after_the_failure_answers_nothing() {
    let old = "not for the time of the last entry.";
    // the package was made three days later
    let log = timeout() + &line(23, "10:00:00", "Something else");
    let netsh = format!("!{NETSH}");
    let files = vec![(LOG, log), (netsh.as_str(), DIRECT.into())];
    let list = rows(&one(files), "DOWNLOAD-TIMEOUT");
    assert_eq!(asked(&list, WINHTTP, old), ASSUMED);
    // the logs end with the failure, and the file is from days later
    let files = vec![(LOG, timeout()), (netsh.as_str(), DIRECT.into())];
    asked(&rows(&one(files), "DOWNLOAD-TIMEOUT"), WINHTTP, old);
    // the collector says that the package is from days later
    let mut files = system(json!({}), "2026-12-24 11:00:00 +00:00");
    let undated = format!("?{NETSH}");
    files.extend([(LOG, timeout()), (undated.as_str(), DIRECT.into())]);
    asked(&rows(&one(files), "DOWNLOAD-TIMEOUT"), WINHTTP, old);
    // an entry with a time of its own
    let log = timeout() + &line(23, "10:00:00", PAC);
    let list = rows(&one(vec![(LOG, log)]), "DOWNLOAD-TIMEOUT");
    asked(&list, USER, old);
}

#[test]
fn a_setting_of_another_device_answers_nothing() {
    let r = json_of(&analyse(
        "",
        &[vec![(LOG, timeout())], vec![(NETSH, DIRECT.into())]],
    ));
    let list = rows(&r, "DOWNLOAD-TIMEOUT");
    asked(&list, WINHTTP, "it may be about another device.");
    // two names in one package
    let mut files = system(json!({}), "2026-12-20 11:00:00 +00:00");
    let dsreg = "\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n               Device Name : PC-0815.contoso.example\r\n";
    files.extend([
        (LOG, timeout()),
        (NETSH, DIRECT.into()),
        (
            "(31) Command windir_system32_Dsregcmd_exe_status output.log",
            dsreg.into(),
        ),
    ]);
    let list = rows(&one(files), "DOWNLOAD-TIMEOUT");
    asked(&list, WINHTTP, "it may be about another device.");
}

#[test]
fn a_setting_of_a_user_answers_only_where_one_user_is_known() {
    let session = |time: &str, n: u32| {
        line(20, time, &format!("[Win32App] ..................... Processing user session {n}, userId: 22222222-aaaa-4bbb-8ccc-{n:012}, userSID:  ..................... "))
    };
    let two = session("09:59:00", 1)
        + &timeout()
        + &session("10:20:00", 2)
        + &run(OTHER, 20, 11, &[])
        + &line(20, "12:00:00", PAC);
    let list = rows(
        &one(vec![(LOG, two), (NETSH, DIRECT.into())]),
        "DOWNLOAD-TIMEOUT",
    );
    asked(&list, USER, "it knows more than one user.");
    // the setting of the device does not depend on a user
    assert!(with(&list, WINHTTP).is_none() && with(&list, WHICH).is_none());
    // the package was made with another account
    let proxy = json!({"ProxyEnable": 1, "ProxyServer": "proxy.contoso.example:8080"});
    let of = |who: &str| {
        let more = json!({"network": {"user_proxy": proxy}, "user": {"process_user": format!("CONTOSO\\{who}"), "console_user": "CONTOSO\\erika"}});
        let mut files = system(more, "2026-12-20 11:00:00 +00:00");
        files.push((LOG, timeout()));
        rows(&one(files), "DOWNLOAD-TIMEOUT")
    };
    asked(&of("admin7"), USER, "it knows more than one user.");
    let list = of("erika");
    let answer = with(&list, "The user has the proxy ").unwrap();
    assert!(
        answer.0 == ANSWERED
            && !answer.1.contains("contoso")
            && answer
                .1
                .ends_with("(system.json, noted 2026-12-20 11:00:00 UTC+00:00)."),
        "{answer:?}"
    );
}

#[test]
fn two_settings_that_differ_answer_nothing() {
    let other = "\r\nCurrent WinHTTP proxy settings:\r\n\r\n    Proxy Server(s) :  proxy.contoso.example:8080\r\n";
    let files = vec![
        (LOG, timeout()),
        (NETSH, DIRECT.into()),
        ("Logs/Other/netsh_winhttp_show_proxy.log", other.to_string()),
    ];
    let list = rows(&one(files), "DOWNLOAD-TIMEOUT");
    asked(
        &list,
        WINHTTP,
        "The package says different things about it.",
    );
}

#[test]
fn the_free_space_counts_only_shortly_after_the_failure() {
    let free = json!({"hardware": {"disks": [{"drive": "D:", "free_gb": 500.0}, {"drive": "C:", "free_gb": 4.2, "free_pct": 3.0}]}});
    let full = run(APP, 20, 10, &["Error 0x80070070 while unzipping"]);
    let of = |log: String, at: &str| {
        let mut files = system(free.clone(), at);
        files.push((LOG, log));
        rows(&one(files), "DISK-FULL")
    };
    const LOOK: &str = "Check how much space is free";
    let list = of(full.clone(), "2026-12-20 11:00:00 +00:00");
    let answer = with(&list, "C: had 4.2 GB free (3 %)").unwrap();
    assert_eq!(answer.0, ANSWERED);
    assert!(with(&list, LOOK).is_none());
    // the cause is in the log, so its fix comes first
    let first = list.iter().find(|x| x.0 != ANSWERED).unwrap();
    assert!(first.0 == PROVEN && first.1.starts_with("Free space on the system drive"));
    // three hours later there can be more or less of it
    let list = of(full, "2026-12-20 13:10:00 +00:00");
    asked(&list, LOOK, "not for the time of the last entry.");
}

#[test]
fn a_time_without_a_zone_is_not_compared_with_one_that_has_it() {
    let local = timeout().replace("+000", "");
    let files = vec![(LOG, local), (NETSH, DIRECT.into())];
    // all of it is the local time of the device
    let list = rows(&one(files.clone()), "DOWNLOAD-TIMEOUT");
    assert!(with(&list, WINHTTP).is_none());
    // the end of the package is known in UTC, the failure is not
    let mut files = files;
    let other = "2026-12-20T10:05:00Z ERROR the service failed\r\n";
    files.push(("Logs/Other/service.log", other.into()));
    let list = rows(&one(files), "DOWNLOAD-TIMEOUT");
    asked(&list, WINHTTP, "not for the time of the last entry.");
}

#[test]
fn only_an_entry_of_the_same_installation_answers_a_step() {
    const LOOK: &str = "Find out how much space the installer needs";
    let says = "Error 1601. Out of disk space -- Volume: 'C:'; required space: 900000 KB; available space: 1200 KB. Free some disk space and retry.";
    let full = "Error 0x80070070 while unzipping";
    let of = |app: &str| {
        // the installer writes into the log of the attempt that names it
        let hour = if app == APP { 10 } else { 11 };
        let mut log = run(APP, 20, 10, &[full]) + &run(OTHER, 20, 11, &[]);
        let at = format!("time=\"{hour}:09:00.0000000+000\"");
        let exit = format!("<![LOG[[Win32App] lpExitCode 1603]LOG]!><{at}");
        assert!(log.contains(&exit));
        log = log.replace(&exit, &exit.replace("1603]", "1603, log ContosoAgent.log]"));
        let msi = NEWER
            .replace("TEXT", says)
            .replace("[10:", &format!("[{hour}:"))
            .replace(" 10:", &format!(" {hour}:"));
        rows(
            &one(vec![
                (LOG, log.replace("+000", "")),
                ("Logs/IME/ContosoAgent.log", msi),
            ]),
            "DISK-FULL",
        )
    };
    let list = of(APP);
    let answer = with(&list, "required space: 900000 KB").unwrap_or_else(|| panic!("{list:#?}"));
    assert_eq!(answer.0, ANSWERED);
    assert!(answer
        .1
        .starts_with("The installer names the space it needs: ContosoAgent.log:"));
    assert!(with(&list, LOOK).is_none());
    asked(&of(OTHER), LOOK, MISSING);
}

#[test]
fn a_confirmed_reason_brings_its_own_fix() {
    const FREE: &str = "Free space on the system drive";
    let r =
        msi("Error 1307. There is not enough disk space remaining to install this file: a.dll.");
    for rule in ["WIN32-EXIT-1603", "MSI-RETURN-VALUE-3"] {
        let list = rows(&r, rule);
        assert_eq!(list[0].0, PROVEN, "{list:#?}");
        assert!(list[0].1.starts_with(FREE));
    }
    // a guess is no advice of its own
    let r = msi("Installation failed.");
    assert!(with(&rows(&r, "WIN32-EXIT-1603"), FREE).is_none());
}

// ---- restarts

/// A start of Windows at this hour of 20 December, in an event log from 08:00 on.
fn started(a: &mut Analysis, hour: u32) {
    let at = |h: u32| {
        let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
        day.and_hms_opt(h, 0, 0).unwrap().and_utc()
    };
    let mut e = Event::new("evtx:system", "System.evtx", 7, "start".into());
    (e.component, e.thread) = ("Microsoft-Windows-Kernel-General".into(), "12".into());
    (e.utc, e.local, e.tz) = (
        Some(at(hour)),
        Some(at(hour).naive_utc()),
        TzBasis::Explicit,
    );
    (e.offset_min, e.idx) = (Some(0), a.events.len());
    a.events.push(e);
    a.subject.push(None);
    (a.facts.logs).push(("System.evtx".into(), at(8), at(18)));
}

#[test]
fn a_restart_that_took_place_is_not_asked_for() {
    const AGAIN: &str = "Restart the device if the restart is still pending";
    let log = run(APP, 20, 10, &[]).replace("1603", "3010");
    let of = |hour: Option<u32>| {
        let mut a = analyse("", &[vec![(LOG, log.clone())]]);
        if let Some(h) = hour {
            started(&mut a, h);
        }
        let r = crate::report::build(&a, true);
        rows(&serde_json::to_value(&r).unwrap(), "WIN32-EXIT-3010")
    };
    let list = of(Some(11));
    let answer = with(&list, "Windows was started again at 2026-12-20 11:00:00").unwrap();
    assert!(
        answer.0 == ANSWERED && answer.1.contains("#7)"),
        "{answer:?}"
    );
    assert!(with(&list, AGAIN).is_none());
    // one before the installation is none
    let list = of(Some(9));
    asked(&list, AGAIN, "no start of Windows after the last entry.");
    asked(&of(None), AGAIN, MISSING);
}

#[test]
fn the_system_event_log_answers_only_for_the_time_it_covers() {
    const LOOK: &str = "Look at the System event log";
    let rule = "- { id: T-LOG, severity: warning, title: T, cause: C, fix: [{ step: Look at the System event log, effort: low, risk: none, answered_by: { fact: system-log } }, { step: S, effort: low, risk: none }], match: { regex: 'lpExitCode 1603' }, tests: { match: ['lpExitCode 1603'] } }";
    // the log goes from 08:00 to 18:00
    let of = |hour: u32| {
        let mut a = analyse(rule, &[vec![(LOG, run(APP, 20, hour, &[]))]]);
        started(&mut a, 8);
        let r = crate::report::build(&a, true);
        rows(&serde_json::to_value(&r).unwrap(), "T-LOG")
    };
    let list = of(10);
    assert!(with(&list, LOOK).is_none());
    assert_eq!(with(&list, "covers the time").unwrap().0, ANSWERED);
    asked(&of(20), LOOK, "does not cover the time of the last entry.");
}

// ---- the list itself

const STEPS: &str = r"
- id: T-STEPS
  severity: warning
  action: 'yes'
  title: T
  observation: O
  cause: C
  match: { source: appworkload, regex: 'lpExitCode 1603' }
  hypotheses:
    - text: H
      refs: [https://example.com]
      confirmed_by: { regex: 'WHY' }
      ruled_out_by: { regex: 'NOT-SO' }
      tests: { confirms: ['WHY'], rules_out: ['NOT-SO'] }
  fix:
    - { step: general, effort: low, risk: none, general: true }
    - { step: hard, effort: high, risk: none }
    - { step: risky, effort: low, risk: high }
    - { step: easy, effort: low, risk: none }
    - { step: around, effort: low, risk: none, workaround: true }
    - { step: around H, effort: low, risk: none, workaround: true, fixes: H }
    - { step: remove H, effort: high, risk: high, fixes: H }
  tests: { match: ['lpExitCode 1603'] }
";

#[test]
fn proven_steps_come_first_then_the_fix_then_effort_and_risk() {
    let of = |inner: &[&str]| -> Vec<(String, u64)> {
        let a = analyse(STEPS, &[vec![(LOG, run(APP, 20, 10, inner))]]);
        let r = json_of(&a);
        (finding(&r, "T-STEPS")["advice"]["steps"].as_array())
            .unwrap()
            .iter()
            .map(|s| {
                (
                    s["text"].as_str().unwrap().into(),
                    s["level"].as_u64().unwrap(),
                )
            })
            .collect()
    };
    let list = |l: &[(&str, u64)]| -> Vec<(String, u64)> {
        l.iter().map(|x| (x.0.to_string(), x.1)).collect()
    };
    let rest = [
        ("easy", 3),
        ("risky", 3),
        ("hard", 3),
        ("around", 3),
        ("general", 4),
    ];
    assert_eq!(of(&[]), list(&rest));
    let mut all = vec![("remove H", 1), ("around H", 1)];
    all.extend(rest);
    assert_eq!(of(&["WHY"]), list(&all));
    // ruled out: nothing to remove
    assert_eq!(of(&["NOT-SO"]), list(&rest));
    // the log says both: no more than an assumption
    let both = of(&["WHY", "NOT-SO"]);
    assert!(both.contains(&("remove H".into(), 3)), "{both:?}");
}

#[test]
fn a_rule_with_one_text_stays_as_it_was() {
    let rule = "- { id: T-TEXT, severity: warning, title: T, cause: C, fix: 'Look at it', match: { regex: 'lpExitCode 1603' }, tests: { match: ['lpExitCode 1603'] } }";
    let a = analyse(rule, &[vec![(LOG, run(APP, 20, 10, &[]))]]);
    let r = json_of(&a);
    assert_eq!(
        rows(&r, "T-TEXT"),
        [("Fix".to_string(), "Look at it".to_string())]
    );
    assert_eq!(finding(&r, "T-TEXT")["fix"], "Look at it");
    let md = crate::render::markdown(&crate::report::build(&a, true));
    assert!(md.contains("- **Fix:** Look at it\n"));
}

#[test]
fn a_faulty_list_is_refused_with_its_reason() {
    let rule = |fix: &str| {
        format!("- id: X\n  severity: warning\n  title: T\n  cause: C\n  match: {{ regex: abc }}\n  fix: {fix}\n")
    };
    let ok = "{ step: a, effort: low, risk: none }";
    assert!(crate::rules::parse_rules(&rule(&format!("[{ok}]"))).is_ok());
    for (fix, why) in [
        ("[]".to_string(), "no step"),
        ("[{ step: a, risk: none }]".into(), "effort"),
        ("[{ step: a, effort: low }]".into(), "risk"),
        ("[{ step: a, effort: little, risk: none }]".into(), "little"),
        (format!("[{ok}, {ok}]"), "there twice"),
        ("[{ step: a, effort: low, risk: none, answerd_by: { fact: system-log } }]".into(), "answerd_by"),
        ("[{ step: a, effort: low, risk: none, answered_by: { fact: weather } }]".into(), "weather"),
        ("[{ step: a, effort: low, risk: none, answered_by: { fact: system-log } }]".into(), "nothing may be left"),
        (format!("[{ok}, {{ step: b, effort: low, risk: none, answered_by: {{ regex: 'a*', says: s }} }}]"), "matches every line"),
        (format!("[{ok}, {{ step: b, effort: low, risk: none, answered_by: {{ regex: 'abc' }} }}]"), "says"),
        (format!("[{ok}, {{ step: b, effort: low, risk: none, answered_by: {{ }} }}]"), "either fact or regex"),
        (format!("[{ok}, {{ step: b, effort: low, risk: none, fixes: H }}]"), "no hypothesis"),
        (format!("[{ok}, {{ step: b, effort: low, risk: none, general: true, assumption: true }}]"), "only one of"),
    ] {
        let e = crate::rules::parse_rules(&rule(&fix)).err();
        let e = e.unwrap_or_else(|| panic!("{fix} is taken"));
        assert!(e.contains(why), "{fix}: {e}");
    }
}

#[test]
fn every_output_has_the_same_words_and_masks_before_it_cuts() {
    let long = "x".repeat(190);
    let rule = r"
- id: T-ASK
  severity: warning
  action: 'yes'
  title: T
  cause: C
  match: { source: appworkload, regex: 'lpExitCode 1603' }
  fix:
    - { step: 'Do <this>', effort: low, risk: none }
    - step: Ask
      effort: low
      risk: none
      answered_by: { regex: 'ANSWER', says: It says, tests: { answers: ['ANSWER'] } }
  tests: { match: ['lpExitCode 1603'] }
";
    let answer = format!("ANSWER {long} C:\\Users\\erika.muster\\setup.exe");
    let a = analyse(rule, &[vec![(LOG, run(APP, 20, 10, &[&answer]))]]);
    let r = json_of(&a);
    let list = rows(&r, "T-ASK");
    assert_eq!(list.len(), 2);
    assert!(list[0].1.starts_with("It says: AppWorkload.log:2, "));
    let report = crate::report::build(&a, true);
    let (md, llm) = (
        crate::render::markdown(&report),
        crate::render::llm(&report),
    );
    let html = crate::render::html(&report);
    for (label, text) in &list {
        let row = format!("- **{label}:** {}", crate::render::md_text(text));
        assert!(md.contains(&row) && llm.contains(&row), "{row}");
        assert!(html.contains(&format!("<b>{label}:</b> {}<br>", crate::render::esc(text))));
    }
    // half of the name stands behind the cut
    for text in [&md, &llm, &html, &r.to_string()] {
        assert!(!text.contains("erika"));
    }
}

#[test]
fn a_row_of_the_explorer_says_what_the_finding_says() {
    let log = timeout() + &line(20, "10:05:00", PAC);
    let a = analyse("", &[vec![(LOG, log), (NETSH, DIRECT.into())]]);
    let r = crate::report::build(&a, true);
    let f = (r.findings.iter()).find(|f| f.rule_id == "DOWNLOAD-TIMEOUT");
    let f = f.unwrap();
    let (id, at) = crate::explore::locate_event(&a, f.evidence[0].event).unwrap();
    let v = crate::explore::open(&a, id, true).unwrap();
    let pos = v.rows.iter().position(|x| x.line == at).unwrap();
    let d = crate::explore::row_detail(&a, &v, pos, true).unwrap();
    let d = serde_json::to_value(&d).unwrap();
    let list = d["findings"].as_array().unwrap();
    let row = (list.iter()).find(|x| x["rule_id"] == "DOWNLOAD-TIMEOUT");
    let all = serde_json::to_value(f).unwrap();
    let of = &row.unwrap()["advice"];
    assert!(of.as_array().is_some_and(|l| l.len() > 2));
    assert_eq!(*of, all["advice"]["rows"]);
}
