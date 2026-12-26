//! Where the package does not show whose a setting is or when it was read, the step
//! stays. Each of these answered once, or would without the check it names.

use super::*;
use crate::advice::facts;

const UNDATED: &str = "but not when that was so.";
const OLD: &str = "not for the time of the last entry.";
const USERS: &str = "it knows more than one user.";
const ACCOUNT: &str = "it may be about another user.";
const DEVICES: &str = "it may be about another device.";
const DIFFERS: &str = "The package says different things about it.";
const PROXY: &str = "\r\nCurrent WinHTTP proxy settings:\r\n\r\n    Proxy Server(s) :  proxy.contoso.example:8080\r\n    Bypass List     :  (none)\r\n";

fn of(files: Vec<(&str, String)>) -> Vec<(String, String)> {
    rows(&one(files), "DOWNLOAD-TIMEOUT")
}
fn session(time: &str, user: &str) -> String {
    line(20, time, &format!("[Win32App] ..................... Processing user session 1, userId: {user}, userSID:  ..................... "))
}
/// A package of the collector with these settings of the user.
fn user(proxy: Value, account: Value) -> Vec<(&'static str, String)> {
    let more = json!({"network": {"user_proxy": proxy}, "user": account});
    let mut files = system(more, "2026-12-20 11:00:00 +00:00");
    files.push((LOG, timeout()));
    files
}
const SERVER: &str = "proxy.contoso.example:8080";

// ---- time

#[test]
fn a_file_from_long_before_the_failure_answers_nothing() {
    let old = format!("<{NETSH}");
    asked(
        &of(vec![(LOG, timeout()), (&old, DIRECT.into())]),
        WINHTTP,
        OLD,
    );
    // nor where the collector says that the package itself is new
    let mut files = system(json!({}), "2026-12-20 11:00:00 +00:00");
    files.extend([(LOG, timeout()), (old.as_str(), DIRECT.into())]);
    asked(&of(files), WINHTTP, OLD);
    // some hours before it is near enough, and the answer does not say more
    let log = timeout() + &line(23, "10:00:00", "Something else");
    let list = of(vec![(LOG, log), (NETSH, DIRECT.into())]);
    let answer = with(&list, "WinHTTP has no proxy").unwrap();
    assert!(
        answer
            .1
            .ends_with(":4, as it was when the file was written)."),
        "{answer:?}"
    );
}

#[test]
fn a_file_without_any_time_answers_nothing() {
    let undated = format!("?{NETSH}");
    let files = vec![(LOG, timeout()), (undated.as_str(), DIRECT.into())];
    asked(&of(files.clone()), WINHTTP, UNDATED);
    // the collector says when the package was made
    let mut noted = system(json!({}), "2026-12-20 11:00:00 +00:00");
    noted.extend(files);
    assert!(with(&of(noted), WINHTTP).is_none());
}

#[test]
fn an_entry_without_a_time_answers_nothing() {
    let log = format!("ERROR {PAC}\r\n");
    let files = vec![(LOG, timeout()), ("Logs/Other/agent.log", log)];
    asked(&of(files), USER, UNDATED);
}

#[test]
fn a_finding_with_an_entry_without_a_time_has_no_last_one() {
    let rule = "- { id: DOWNLOAD-TIMEOUT, severity: warning, title: T, cause: C, fix: [{ step: Check which proxy WinHTTP has, effort: low, risk: none, answered_by: { fact: winhttp-proxy } }, { step: S, effort: low, risk: none }], match: { regex: 'the download stopped' }, tests: { match: ['the download stopped'] } }";
    let list = |more: &str| {
        let log = "2026-12-20T10:01:00Z ERROR the download stopped\r\n";
        let files = vec![
            ("Logs/Other/service.log", log.to_string()),
            (NETSH, DIRECT.into()),
            ("Logs/Other/agent.log", format!("ERROR {more}\r\n")),
        ];
        rows(&json_of(&analyse(rule, &[files])), "DOWNLOAD-TIMEOUT")
    };
    assert!(with(&list("something else"), WINHTTP).is_none());
    asked(
        &list("the download stopped"),
        WINHTTP,
        "carry no certain time.",
    );
}

#[test]
fn a_setting_of_unknown_time_that_differs_leaves_doubt() {
    let undated = "?Logs/Other/netsh_winhttp_show_proxy.log";
    let files = vec![
        (LOG, timeout()),
        (NETSH, DIRECT.into()),
        (undated, PROXY.into()),
    ];
    asked(&of(files), WINHTTP, DIFFERS);
}

#[test]
fn a_finding_on_two_clocks_has_no_last_one() {
    let rule = "- { id: T-TWO, severity: warning, title: T, cause: C, fix: [{ step: Check which proxy WinHTTP has, effort: low, risk: none, answered_by: { fact: winhttp-proxy } }, { step: S, effort: low, risk: none }], match: { regex: 'the download stopped' }, tests: { match: ['the download stopped'] } }";
    let list = |local: &str| {
        let files = vec![
            (
                "Logs/Other/service.log",
                "2026-12-20T10:01:00Z ERROR the download stopped\r\n".into(),
            ),
            (
                "Logs/Other/agent.log",
                format!("2026-12-20 09:00:00 ERROR {local}\r\n"),
            ),
            (NETSH, DIRECT.into()),
        ];
        rows(&json_of(&analyse(rule, &[files])), "T-TWO")
    };
    assert!(with(&list("something else"), WINHTTP).is_none());
    asked(
        &list("the download stopped"),
        WINHTTP,
        "carry no certain time.",
    );
}

// ---- users

#[test]
fn the_user_of_a_noted_setting_has_to_be_the_one_signed_in() {
    let proxy = json!({"ProxyEnable": 1, "ProxyServer": SERVER});
    let list = |account: Value| of(user(proxy.clone(), account));
    let same = json!({"process_user": "CONTOSO\\erika", "console_user": "contoso\\Erika"});
    assert!(with(&list(same), USER).is_none());
    // nobody was at the device, so the one who made the package can be anybody
    let system = json!({"process_user": "NT AUTHORITY\\SYSTEM", "console_user": null});
    asked(&list(system), USER, ACCOUNT);
    asked(
        &list(json!({"process_user": "CONTOSO\\admin7"})),
        USER,
        ACCOUNT,
    );
    asked(&list(json!({})), USER, ACCOUNT);
    // the same name on the device and in the domain are two accounts
    let local = json!({"process_user": "PC-4711\\erika", "console_user": "CONTOSO\\erika"});
    asked(&list(local), USER, USERS);
}

#[test]
fn the_agent_names_a_script_whoever_made_the_package() {
    let account = json!({"user": {"process_user": "NT AUTHORITY\\SYSTEM", "console_user": null}});
    let mut files = system(account, "2026-12-20 11:00:00 +00:00");
    files.push((LOG, timeout() + &line(20, "10:05:00", PAC)));
    assert!(with(&of(files), "A proxy script is set: ").is_some());
}

#[test]
fn a_user_of_the_agent_and_another_one_who_signed_in_are_two() {
    // the SID of an Entra ID account is its object id in four numbers
    let kim = "22222222-aaaa-4bbb-8ccc-000000000001";
    let list = |sid: &str| {
        let log = session("09:59:00", kim) + &timeout() + &line(20, "10:05:00", PAC);
        let mut a = analyse("", &[vec![(LOG, log)]]);
        let mut e = Event::new("evtx:system", "System.evtx", 9, format!("UserSid={sid}"));
        e.component = "Microsoft-Windows-Winlogon".into();
        a.events.push(e);
        facts::users(&a.events, &a.flows)
    };
    assert_eq!(list("S-1-12-1-572662306-1270590122-52364-16777216"), 1);
    assert_eq!(list("S-1-12-1-572662306-1270590122-52364-33554432"), 2);
    // of an account of the domain the numbers say nothing about the id
    assert_eq!(list("S-1-5-21-1-2-3-1104"), 1);
}

#[test]
fn two_accounts_in_the_facts_are_two_users() {
    let dsreg = "\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n               Device Name : PC-4711\r\n                 UserEmail : kim@contoso.example\r\n";
    let proxy = json!({"ProxyEnable": 0});
    let list = |upn: &str| {
        let account =
            json!({"process_user": "CONTOSO\\kim", "console_user": "CONTOSO\\kim", "upn": upn});
        let mut files = user(proxy.clone(), account);
        files.push((
            "(31) Command windir_system32_Dsregcmd_exe_status output.log",
            dsreg.into(),
        ));
        of(files)
    };
    assert!(with(&list("Kim@contoso.example"), "The user has no proxy server").is_some());
    asked(&list("lee@contoso.example"), USER, USERS);
}

// ---- devices

#[test]
fn files_next_to_the_archive_of_a_device_may_be_of_another_one() {
    let mut inner = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let at = zip::DateTime::from_date_and_time(2026, 12, 20, 12, 0, 0).unwrap();
    let opt = zip::write::SimpleFileOptions::default().last_modified_time(at);
    inner.start_file(NETSH, opt).unwrap();
    inner.write_all(DIRECT.as_bytes()).unwrap();
    let inner = inner.finish().unwrap().into_inner();
    let dir = std::env::temp_dir().join(format!("norn-advice-dir-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("Logs/IME")).unwrap();
    std::fs::write(dir.join(LOG), timeout()).unwrap();
    std::fs::write(dir.join("PC-0815.zip"), inner).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![dir.clone()],
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    let list = rows(&json_of(&a.unwrap()), "DOWNLOAD-TIMEOUT");
    asked(&list, WINHTTP, DEVICES);
}

#[test]
fn two_packages_in_a_folder_are_two_devices() {
    let pack = |files: &[(&str, String)]| {
        let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let at = zip::DateTime::from_date_and_time(2026, 12, 20, 12, 0, 0).unwrap();
        for (name, text) in files {
            let opt = zip::write::SimpleFileOptions::default().last_modified_time(at);
            z.start_file(*name, opt).unwrap();
            z.write_all(text.as_bytes()).unwrap();
        }
        z.finish().unwrap().into_inner()
    };
    let of = |files: &[(&str, Vec<u8>)]| {
        static CALL: AtomicUsize = AtomicUsize::new(0);
        let call = CALL.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("norn-advice-two-{}-{call}", std::process::id()));
        for (name, bytes) in files {
            let path = dir.join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, bytes).unwrap();
        }
        let a = analyze::run(&Options {
            inputs: vec![dir.clone()],
            ..Default::default()
        });
        std::fs::remove_dir_all(&dir).unwrap();
        rows(&json_of(&a.unwrap()), "DOWNLOAD-TIMEOUT")
    };
    let log = pack(&[(LOG, timeout())]);
    let netsh = pack(&[(NETSH, DIRECT.into())]);
    asked(&of(&[("a.zip", log), ("b.zip", netsh)]), WINHTTP, DEVICES);
    // two folders of the collector, without a name of a device
    let made = json!({"engine": "norn-collect", "generated": "2026-12-20 11:00:00 +00:00", "steps": [], "files": []});
    let made = made.to_string().into_bytes();
    let list = of(&[
        ("a/collector-log.json", made.clone()),
        ("a/system.json", b"{}".to_vec()),
        ("a/Logs/IME/AppWorkload.log", timeout().into_bytes()),
        ("b/collector-log.json", made),
        ("b/system.json", b"{}".to_vec()),
        ("b/netsh.log", DIRECT.into()),
    ]);
    asked(&list, WINHTTP, DEVICES);
}

// ---- what is a setting at all

#[test]
fn only_the_output_of_netsh_is_read_without_its_times() {
    // a script that looks for the text, notes, and a log that keeps old output
    for text in [
        "if ($out -match 'Direct access (no proxy server)') { 'WinHTTP is direct' }".to_string(),
        "WinHTTP on a good device:\r\n    Direct access (no proxy server).\r\n".into(),
        format!("Run of 2026-11-02 08:00\r\n{DIRECT}"),
        format!("{}{DIRECT}", "more text\r\n".repeat(9)),
    ] {
        let list = of(vec![
            (LOG, timeout()),
            ("Logs/Other/note.log", text.clone()),
        ]);
        assert!(with(&list, "WinHTTP has no proxy").is_none(), "{text}");
        assert!(with(&list, WINHTTP).is_some(), "{text}");
    }
    let german = "\r\nAktuelle WinHTTP-Proxyeinstellungen:\r\n\r\n    DirectAccess (kein Proxyserver).\r\n\r\n";
    let list = of(vec![(LOG, timeout()), (NETSH, german.into())]);
    assert!(with(&list, "WinHTTP has no proxy").is_some());
}

#[test]
fn a_setting_is_named_whatever_form_its_value_has() {
    let me = json!({"process_user": "CONTOSO\\erika", "console_user": "CONTOSO\\erika"});
    let answer = |proxy: Value| {
        let list = of(user(proxy, me.clone()));
        let a: Vec<String> = (list.into_iter().filter(|x| x.0 == ANSWERED))
            .map(|x| x.1)
            .collect();
        assert_eq!(a.len(), 1, "{a:?}");
        a[0].clone()
    };
    let script = answer(json!({"ProxyEnable": 0, "AutoConfigURL": "file://C:/net/a.pac"}));
    assert!(
        script.starts_with("A proxy script is set: file:"),
        "{script}"
    );
    let server =
        answer(json!({"ProxyEnable": 1, "ProxyServer": "http=10.1.2.3:80;https=10.1.2.3:81"}));
    assert!(
        server.starts_with("The user has the proxy http="),
        "{server}"
    );
}

#[test]
fn a_password_in_a_proxy_address_is_in_no_output() {
    let word = "Winter-Beispiel-77";
    let netsh = PROXY.replace(
        "proxy.contoso",
        &format!("http://erika:{word}@proxy.contoso"),
    );
    let script = PAC.replace("https://", &format!("https://erika:{word}@"));
    let files = vec![
        (LOG, timeout() + &line(20, "10:05:00", &script)),
        (NETSH, netsh),
    ];
    let a = analyse("", &[files]);
    for masked in [true, false] {
        let r = crate::report::build(&a, masked);
        let json = crate::report::to_json(&r);
        for text in [
            &json,
            &crate::render::markdown(&r),
            &crate::render::html(&r),
            &crate::render::llm(&r),
        ] {
            // unmasked the entries stand as they are in the package
            assert!(!masked || !text.contains(word) && !text.contains("contoso.example"));
        }
        assert!(
            json.contains("WinHTTP has the proxy ") && json.contains("A proxy script is set: ")
        );
    }
}

#[test]
fn the_system_event_log_that_covers_the_time_is_named() {
    let rule = "- { id: T-LOG, severity: warning, title: T, cause: C, fix: [{ step: Look at the log, effort: low, risk: none, answered_by: { fact: system-log } }, { step: S, effort: low, risk: none }], match: { regex: 'lpExitCode 1603' }, tests: { match: ['lpExitCode 1603'] } }";
    // an older one next to it, and nothing between the two
    let of = |hour: u32| {
        let mut a = analyse(rule, &[vec![(LOG, run(APP, 20, hour, &[]))]]);
        let at = |h: u32| {
            let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
            day.and_hms_opt(h, 0, 0).unwrap().and_utc()
        };
        a.facts.logs = vec![
            ("Archive-System.evtx".into(), at(1), at(6)),
            ("System.evtx".into(), at(9), at(18)),
        ];
        let r = crate::report::build(&a, true);
        rows(&serde_json::to_value(&r).unwrap(), "T-LOG")
    };
    let list = of(10);
    let answer = with(&list, "covers the time").unwrap();
    assert!(answer.1.ends_with("(System.evtx)."), "{answer:?}");
    asked(
        &of(7),
        "Look at the log",
        "does not cover the time of the last entry.",
    );
}

// ---- what a step rests on

#[test]
fn two_files_of_one_log_are_one_source() {
    let step = |pac: &str| {
        let log = timeout() + &line(20, "10:04:00", "Direct access (no proxy server)");
        let files = vec![(LOG, log), (pac, line(20, "10:05:00", PAC))];
        let r = one(files);
        let s = finding(&r, "DOWNLOAD-TIMEOUT")["advice"]["steps"].clone();
        let s = s.as_array().unwrap().iter();
        let mut s = s.filter(|x| x["text"].as_str().unwrap().starts_with(WHICH));
        s.next().unwrap()["level"].as_u64().unwrap()
    };
    assert_eq!(step("Logs/IME/AppWorkload-20261220-100600.log"), 3);
    assert_eq!(step("Logs/IME/IntuneManagementExtension.log"), 2);
}

// ---- the lists of rules

#[test]
fn a_time_limit_is_refused_where_it_means_nothing() {
    for fact in ["restart-since", "system-log"] {
        let rule = format!("- {{ id: X, severity: warning, title: T, cause: C, match: {{ regex: abc }}, fix: [{{ step: a, effort: low, risk: none }}, {{ step: b, effort: low, risk: none, answered_by: {{ fact: {fact}, within: 5 }} }}] }}");
        let e = crate::rules::parse_rules(&rule).expect_err("it is taken");
        assert!(
            e.contains("rule X") && e.contains("`b`") && e.contains("within"),
            "{e}"
        );
    }
}

#[test]
fn what_is_wrong_with_a_fix_is_said_with_the_rule_and_the_step() {
    for (fix, why) in [
        ("[]", "the list has no step"),
        ("5", "has to be a text or a list of steps"),
        ("{ step: a }", "has to be a text or a list of steps"),
        ("null", "has to be a text or a list of steps"),
        ("[Look at it]", "step 1: invalid type"),
        ("[{ step: Look at it, risk: none }]", "step `Look at it`: missing field `effort`"),
        ("[{ step: Look at it, effort: little, risk: none }]", "step `Look at it`: unknown variant `little`"),
        ("[{ step: a, effort: low, risk: none }, { step: b, effort: low, risk: none, answered_by: { fact: weather } }]", "step `b`: unknown variant `weather`"),
    ] {
        let rule = format!("- {{ id: T-ONE, severity: warning, title: T, match: {{ regex: a }} }}\n- {{ id: T-TWO, severity: warning, title: T, match: {{ regex: a }}, fix: {fix} }}");
        let e = crate::rules::parse_rules(&rule).expect_err(fix);
        assert!(e.starts_with(&format!("rule T-TWO: fix: {why}")), "{fix}: {e}");
    }
    // one text needs nothing else, as before
    let rule = "- { id: T, severity: warning, title: T, match: { regex: a }, fix: Look at it }";
    let r = crate::rules::parse_rules(rule).unwrap();
    assert!(r[0].steps.is_empty() && r[0].def.fix.text() == "Look at it");
}

// ---- the sentence next to the finding

#[test]
fn the_network_settings_of_a_finding_know_the_output_of_netsh() {
    let r = one(vec![(LOG, timeout()), (NETSH, DIRECT.into())]);
    let text = finding(&r, "DOWNLOAD-TIMEOUT").to_string();
    assert!(
        text.contains("Network settings in this package: WinHTTP without proxy."),
        "{text}"
    );
    let r = one(vec![(LOG, timeout()), (NETSH, PROXY.into())]);
    let text = finding(&r, "DOWNLOAD-TIMEOUT").to_string();
    assert!(
        text.contains("Network settings in this package: WinHTTP proxy "),
        "{text}"
    );
    assert!(!text.contains("proxy.contoso.example"));
}

// ---- the handoff

#[test]
fn the_handoff_writes_the_same_advice_once() {
    let rule = |id: &str| {
        format!("- {{ id: {id}, severity: warning, title: {id}, cause: C, fix: [{{ step: A long step that every rule of the network has, effort: low, risk: none }}, {{ step: Another one that is as long as the first one, effort: low, risk: none }}], match: {{ regex: '{id} failed' }}, tests: {{ match: ['{id} failed'] }} }}\n")
    };
    let log = run(APP, 20, 10, &["T-ONE failed", "T-TWO failed"]);
    let a = analyse(&(rule("T-ONE") + &rule("T-TWO")), &[vec![(LOG, log)]]);
    let r = crate::report::build(&a, true);
    let (llm, md) = (crate::render::llm(&r), crate::render::markdown(&r));
    let head = llm.split("## Unmatched").next().unwrap();
    assert_eq!(head.matches("A long step that every rule").count(), 1);
    assert_eq!(
        head.matches("- **Advice:** the same as at the first finding of rule `T-ONE`\n")
            .count(),
        1
    );
    assert_eq!(md.matches("A long step that every rule").count(), 2);
}

#[test]
fn the_handoff_keeps_the_steps_a_finding_does_not_share() {
    let rule = |id: &str, own: &str| {
        format!("- {{ id: {id}, severity: warning, title: {id}, cause: C, fix: [{{ step: {own}, effort: low, risk: none }}, {{ step: Ask, effort: low, risk: none, answered_by: {{ fact: winhttp-proxy }} }}], match: {{ regex: '{id} failed' }}, tests: {{ match: ['{id} failed'] }} }}\n")
    };
    let short = |id: &str| {
        format!("- {{ id: {id}, severity: warning, title: {id}, cause: C, fix: Look, match: {{ regex: '{id} failed' }}, tests: {{ match: ['{id} failed'] }} }}\n")
    };
    let rules = rule("T-ONE", "The first step") + &rule("T-TWO", "The other step");
    let rules = rules + &short("T-THREE") + &short("T-FOUR");
    let lines = [
        "T-ONE failed",
        "T-TWO failed",
        "T-THREE failed",
        "T-FOUR failed",
    ];
    let files = vec![(LOG, run(APP, 20, 10, &lines)), (NETSH, DIRECT.into())];
    let a = analyse(&rules, &[files]);
    let llm = crate::render::llm(&crate::report::build(&a, true));
    let head = llm.split("## Unmatched").next().unwrap();
    for step in ["The first step", "The other step"] {
        assert_eq!(head.matches(step).count(), 1, "{step}");
    }
    assert_eq!(head.matches("WinHTTP has no proxy server").count(), 1);
    let again = "- **Answered by the package:** the same as at the first finding of rule `T-";
    assert_eq!(head.matches(again).count(), 1);
    // a short text says as much as the reference
    assert_eq!(head.matches("- **Fix:** Look\n").count(), 2);
}

#[test]
fn an_entry_of_another_device_is_not_of_the_same_installation() {
    let rule = "- { id: T-ASK, severity: warning, title: T, cause: C, fix: [{ step: Do it, effort: low, risk: none }, { step: Ask, effort: low, risk: none, answered_by: { regex: 'ANSWER', says: It says, tests: { answers: ['ANSWER'] } } }], match: { source: appworkload, regex: 'lpExitCode 1603' }, tests: { match: ['lpExitCode 1603'] } }";
    let log = run(APP, 20, 10, &[]);
    let says = line(
        20,
        "10:05:00",
        &format!("[Win32App] ANSWER for app with id: {APP}"),
    );
    let of = |inputs: &[Vec<(&str, String)>]| rows(&json_of(&analyse(rule, inputs)), "T-ASK");
    // another log of the same device
    let ime = "Logs/IME/IntuneManagementExtension.log";
    let list = of(&[vec![(LOG, log.clone()), (ime, says.clone())]]);
    assert_eq!(with(&list, "It says").unwrap().0, ANSWERED);
    // the same app at the same time on another one
    let list = of(&[vec![(LOG, log.clone())], vec![(ime, says.clone())]]);
    asked(&list, "Ask", DEVICES);
    // two folders: the paths in them say nothing about the device
    let dir = std::env::temp_dir().join(format!("norn-advice-dirs-{}", std::process::id()));
    let mut inputs = Vec::new();
    for (n, name, text) in [("a", LOG, &log), ("b", ime, &says)] {
        let path = dir.join(n).join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
        inputs.push(dir.join(n));
    }
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::write(dir.join("rules/t.yaml"), rule).unwrap();
    let a = analyze::run(&Options {
        inputs,
        rules_dir: Some(dir.join("rules")),
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    asked(&rows(&json_of(&a.unwrap()), "T-ASK"), "Ask", DEVICES);
    // two devices, each with its own entry
    let own = run(APP, 20, 10, &["ANSWER"]);
    let other = vec![(LOG, run(OTHER, 20, 10, &[]))];
    let list = of(&[vec![(LOG, own)], other]);
    assert_eq!(with(&list, "It says").unwrap().0, ANSWERED);
}

#[test]
fn an_answer_for_one_of_two_installations_leaves_the_step() {
    let rule = "- { id: T-ASK, severity: warning, title: T, cause: C, fix: [{ step: Do it, effort: low, risk: none }, { step: Ask, effort: low, risk: none, answered_by: { regex: 'ANSWER', says: It says, tests: { answers: ['ANSWER'] } } }], match: { source: appworkload, regex: 'lpExitCode 1603' }, tests: { match: ['lpExitCode 1603'] } }";
    let of = |second: &[&str]| {
        let log = run(APP, 20, 10, &["ANSWER"]) + &run(APP, 20, 14, second);
        rows(&json_of(&analyse(rule, &[vec![(LOG, log)]])), "T-ASK")
    };
    asked(
        &of(&[]),
        "Ask",
        "The package says it only for 1 of 2 cases.",
    );
    assert_eq!(with(&of(&["ANSWER"]), "It says").unwrap().0, ANSWERED);
}

#[test]
fn which_proxy_is_used_is_asked_only_if_one_of_the_two_is_missing() {
    let list = |netsh: &str, enabled: u8| {
        let me = json!({"process_user": "CONTOSO\\erika", "console_user": "CONTOSO\\erika"});
        let mut files = user(json!({"ProxyEnable": enabled, "ProxyServer": SERVER}), me);
        files.push((NETSH, netsh.into()));
        of(files)
    };
    assert!(with(&list(DIRECT, 1), WHICH).is_some());
    // WinHTTP has a proxy as well
    let both = list(PROXY, 1);
    assert!(with(&both, WHICH).is_none());
    assert!(with(&both, "WinHTTP has the proxy ").is_some());
    // the user has none either
    let none = list(DIRECT, 0);
    assert!(with(&none, WHICH).is_none());
    assert!(with(&none, "The user has no proxy server").is_some());
}

#[test]
fn the_place_of_an_answer_is_masked() {
    let mut files = system(json!({}), "2026-12-20 11:00:00 +00:00");
    let log = "Logs/Other/PC-4711-agent.log";
    files.push((LOG, timeout()));
    files.push((log, format!("2026-12-20T10:05:00Z ERROR {PAC}\r\n")));
    let a = analyse("", &[files]);
    let answer = |masked: bool| {
        let r = crate::report::build(&a, masked);
        let f = (r.findings.iter()).find(|f| f.rule_id == "DOWNLOAD-TIMEOUT");
        f.unwrap().advice.answered[0].answer.clone()
    };
    assert!(
        answer(false).contains("PC-4711-agent.log:1"),
        "{}",
        answer(false)
    );
    assert!(!answer(true).contains("4711"), "{}", answer(true));
}
