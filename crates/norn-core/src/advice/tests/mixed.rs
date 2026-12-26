//! What a report lists by app or policy when several devices are read together
//! (#148): each device has an entry of its own.

use super::apart::{failed, good};
use super::*;
use std::collections::BTreeSet;

const IME: &str = "Logs/IME/IntuneManagementExtension.log";

type Files = Vec<(&'static str, String)>;

/// The report of two files, of one device and of two.
fn both(a: (&'static str, String), b: (&'static str, String)) -> [Value; 2] {
    [
        read(&[vec![a.clone(), b.clone()]]),
        read(&[vec![a], vec![b]]),
    ]
}
fn read(inputs: &[Files]) -> Value {
    json_of(&analyse("", inputs))
}
/// The files with a system.json of the collector that names the device.
pub(super) fn named(host: &str, mut files: Files) -> Files {
    let more = json!({ "device": { "hostname": host } });
    files.extend(system(more, "2026-12-20 15:00:00 +00:00"));
    files
}
pub(super) fn list<'a>(r: &'a Value, key: &str) -> &'a Vec<Value> {
    r[key].as_array().unwrap()
}
/// These fields of each entry of a list, sorted.
pub(super) fn fields(r: &Value, key: &str, of: &[&str]) -> Vec<Vec<String>> {
    let text = |v: &Value| v.as_str().map_or(v.to_string(), str::to_string);
    let one = |x: &Value| of.iter().map(|k| text(&x[*k])).collect();
    let mut out: Vec<Vec<String>> = list(r, key).iter().map(one).collect();
    out.sort();
    out
}
fn unmasked(inputs: &[Files]) -> crate::report::Report {
    crate::report::build(&analyse("", inputs), false)
}

// ---- apps

#[test]
fn an_app_that_is_installed_on_one_device_is_still_missing_on_the_other() {
    let [one, two] = both((LOG, failed(20, 10)), (IME, good(20, 12)));
    assert_eq!(list(&one, "flows").len(), 1);
    assert_eq!(one["flows"][0]["outcome"], "Installed");
    // nothing says "device" where there is one only
    assert_eq!(one["flows"][0]["device"], Value::Null);
    let of = ["outcome", "device", "last_exit_code"];
    let want = [
        ["Failed (Failed)", "d0.zip", "1603"],
        ["Installed", "d1.zip", "0"],
    ];
    assert_eq!(fields(&two, "flows", &of), want);
    // what failed stands first and is counted, each has its own attempt
    assert_eq!(two["flows"][0]["outcome"], "Failed (Failed)");
    assert_eq!(two["summary"]["flows"], 2);
    assert_eq!(two["summary"]["flows_failed"], 1);
    for f in list(&two, "flows") {
        assert_eq!(f["attempts"].as_array().unwrap().len(), 1, "{f:#}");
    }
    assert_eq!(list(&two, "flows")[1]["earlier"], Value::Null);
}

#[test]
fn an_app_of_a_device_is_the_same_as_if_it_was_read_alone() {
    let assigned = |intent: u32| {
        let policy = format!("Get policies = [{{\"Id\":\"{APP}\",\"Name\":\"Reader\",\"Version\":1,\"Intent\":{intent}}}]");
        line(20, "08:00:00", &policy)
    };
    let a = vec![(LOG, assigned(3) + &failed(20, 10))];
    let b = vec![(LOG, assigned(1) + &failed(20, 9) + &good(20, 12))];
    let mut two = read(&[a.clone(), b.clone()]);
    for alone in [a, b] {
        let alone = read(&[alone]);
        let mut want = alone["flows"][0].clone();
        let same = |f: &&mut Value| f["outcome"] == want["outcome"];
        let got = two["flows"].as_array_mut().unwrap();
        let mut got = got.iter_mut().find(same).unwrap().take();
        // the entries have other numbers in the longer list
        strip(&mut want);
        strip(&mut got);
        got.as_object_mut().unwrap().remove("device");
        assert_eq!(got, want);
    }
}
/// Without the numbers of entries.
fn strip(v: &mut Value) {
    if let Some(o) = v.as_object_mut() {
        for k in ["event", "evidence", "first", "last"] {
            o.remove(k);
        }
    }
    let below: Vec<&mut Value> = match v {
        Value::Object(o) => o.values_mut().collect(),
        Value::Array(l) => l.iter_mut().collect(),
        _ => Vec::new(),
    };
    below.into_iter().for_each(strip);
}

#[test]
fn two_packages_of_one_device_are_one_entry() {
    let a = || named("PC-1", vec![(LOG, failed(20, 10))]);
    let b = |host| named(host, vec![(LOG, good(20, 12))]);
    for inputs in [[a(), b("pc-1")], [b("pc-1"), a()]] {
        let r = read(&inputs);
        assert_eq!(fields(&r, "flows", &["outcome"]), [["Installed"]]);
        assert_eq!(r["flows"][0]["device"], Value::Null);
    }
    assert_eq!(list(&read(&[a(), b("PC-2")]), "flows").len(), 2);
}

#[test]
fn the_order_of_the_packages_changes_no_entry() {
    let a = || named("PC-1", vec![(LOG, failed(20, 10))]);
    let b = || named("PC-2", vec![(LOG, good(20, 12))]);
    let of = ["outcome", "device", "last_failed", "standing"];
    let of = |inputs: &[Files]| {
        let r = serde_json::to_value(unmasked(inputs)).unwrap();
        fields(&r, "flows", &of)
    };
    let got = of(&[a(), b()]);
    assert_eq!((&*got[0][1], &*got[1][1]), ("PC-1", "PC-2"));
    assert_eq!(got, of(&[b(), a()]));
}

#[test]
fn every_output_names_the_device_and_masks_it() {
    let inputs = [
        named("PC-1", vec![(LOG, failed(20, 10))]),
        named("PC-2", vec![(LOG, good(20, 12))]),
        vec![(LOG, failed(20, 14))],
    ];
    let a = analyse("", &inputs);
    let open = crate::report::build(&a, false);
    let names: BTreeSet<&str> = open.flows.iter().map(|f| f.device_name.as_str()).collect();
    assert_eq!(names, ["PC-1", "PC-2", "d2.zip"].into());
    let outputs = |r: &crate::report::Report| {
        use crate::render::{html, llm, markdown};
        [markdown(r), html(r), llm(r)]
    };
    for text in outputs(&open) {
        for name in ["on PC-1", "on PC-2", "on d2.zip"] {
            assert!(text.contains(name), "{name}");
        }
    }
    let masked = crate::report::build(&a, true);
    let names: BTreeSet<&str> = (masked.flows.iter().map(|f| &*f.device_name)).collect();
    assert_eq!(names.len(), 3, "{names:?}");
    for text in outputs(&masked) {
        assert!(!text.contains("PC-1") && !text.contains("PC-2"));
    }
}

#[test]
fn a_row_of_the_timeline_names_its_device() {
    let inputs = [
        named("PC-1", vec![(LOG, failed(20, 10))]),
        named("PC-2", vec![(LOG, good(20, 12))]),
        vec![(LOG, failed(20, 14))],
    ];
    let a = analyse("", &inputs);
    let of = |masked: bool| {
        let r = crate::report::build(&a, masked);
        let rows = r.timeline.iter();
        rows.map(|t| (a.events[t.event].device, t.device_name.clone()))
            .collect::<BTreeSet<_>>()
    };
    // one name for each device, the one its flows have
    let names = |l: &BTreeSet<(u32, String)>| l.iter().map(|x| x.1.clone()).collect::<Vec<_>>();
    assert_eq!(names(&of(false)), ["PC-1", "PC-2", "d2.zip"]);
    let masked = of(true);
    assert_eq!(masked.len(), 3, "{masked:?}");
    assert!(names(&masked).iter().all(|n| !n.contains("PC-")));
    // the HTML report has it behind the subject, as the window does
    for (masked, names) in [(false, &of(false)), (true, &of(true))] {
        let mut r = crate::report::build(&a, masked);
        // a row without a subject has the device alone
        r.timeline[0].subject = None;
        let page = crate::render::html(&r);
        for t in &r.timeline {
            let row = page.split(&format!("<tr id=\"ev-{}\"", t.event)).nth(1);
            let row = row.unwrap().split("</tr>").next().unwrap();
            let name = t.device_name.replace('<', "&lt;").replace('>', "&gt;");
            assert!(names.iter().any(|x| x.1 == t.device_name));
            let want = match t.subject {
                Some(_) => format!(" · on {name}</td>"),
                None => format!("<td>on {name}</td>"),
            };
            // a placeholder stands there as a chip
            let want = crate::render::chip_placeholders(&want);
            assert!(row.contains(&want), "{want}: {row}");
        }
    }
    let one = crate::render::html(&unmasked(&inputs[..1]));
    let rows = one.split("<h2>Timeline").nth(1).unwrap();
    assert!(!rows.split("</table>").next().unwrap().contains("on PC-1"));
    // with one device there is nothing to tell apart
    for r in [read(&inputs[..1]), read(&inputs[2..])] {
        let rows = r["timeline"].as_array().unwrap();
        assert!(!rows.is_empty() && rows.iter().all(|t| t.get("device").is_none()));
    }
}

#[test]
fn devices_that_would_be_called_the_same_get_their_package_too() {
    let of = |serial: &str, log: String| {
        let more = json!({ "device": { "hostname": "PC-1", "serial": serial } });
        let mut files = vec![(LOG, log)];
        files.extend(system(more, "2026-12-20 15:00:00 +00:00"));
        files
    };
    let r = unmasked(&[
        of("SN-000001", failed(20, 10)),
        of("SN-000002", good(20, 12)),
    ]);
    let names: Vec<&str> = r.flows.iter().map(|f| f.device_name.as_str()).collect();
    assert!(
        names[0].starts_with("PC-1 (") && names[0].ends_with("d0.zip)"),
        "{names:?}"
    );
    assert!(
        names[1].starts_with("PC-1 (") && names[1].ends_with("d1.zip)"),
        "{names:?}"
    );
}

// ---- states the registry stores

const SESSION: &str = "[Win32App] ..................... Processing user session 1, userId: 00000000-0000-0000-0000-000000000000, userSID:  ..................... ";
const REG: &str = "ime.reg";

/// The registry of the agent: state and error code of the app for the device.
fn stored(state: u32, code: &str) -> String {
    format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\Win32Apps\\00000000-0000-0000-0000-000000000000\\{APP}_1\\EnforcementStateMessage]\r\n\"EnforcementStateMessage\"=\"{{\\\"EnforcementState\\\":{state},\\\"ErrorCode\\\":{code}}}\"\r\n")
}
fn in_session(hour: u32, log: fn(u32, u32) -> String) -> String {
    line(20, &format!("{:02}:59:00", hour - 1), SESSION) + &log(20, hour)
}
fn differs(r: &Value) -> usize {
    let what = |c: &&Value| c["what"] == "Stored state and log do not agree";
    list(r, "contradictions").iter().filter(what).count()
}

#[test]
fn a_stored_state_of_another_device_contradicts_no_attempt() {
    let [one, two] = both((LOG, in_session(10, good)), (REG, stored(5000, "1603")));
    assert_eq!((differs(&one), differs(&two)), (1, 0));
    // it says nothing about the log either
    assert_ne!(one["apps"][0]["log_state"], "");
    assert_eq!(two["apps"][0]["log_state"], "");
    assert_eq!(two["apps"][0]["device"], "d1.zip");
    assert_eq!(one["apps"][0]["device"], Value::Null);
}

#[test]
fn each_stored_state_is_compared_with_the_log_of_its_device() {
    // on both devices log and registry agree, one of them failed
    let a = || vec![(LOG, in_session(10, failed)), (REG, stored(5000, "1603"))];
    let b = || vec![(LOG, in_session(12, good)), (REG, stored(1000, "0"))];
    let of = ["attempt", "last_error", "device"];
    for (inputs, first) in [([a(), b()], "d0.zip"), ([b(), a()], "d1.zip")] {
        let r = read(&inputs);
        assert_eq!(differs(&r), 0);
        let other = if first == "d0.zip" {
            "d1.zip"
        } else {
            "d0.zip"
        };
        let want = [["1 of 1", "0", other], ["1 of 1", "1603", first]];
        assert_eq!(fields(&r, "apps", &of), want);
        // the attempt shows the state of its own device
        for f in list(&r, "flows") {
            let failed = f["device"] == first;
            let error = if failed { 1603 } else { 0 };
            assert_eq!(f["attempts"][0]["stored"]["error"], error, "{f:#}");
        }
    }
    // the registries the other way round
    let a = vec![(LOG, in_session(10, failed)), (REG, stored(1000, "0"))];
    let b = vec![(LOG, in_session(12, good)), (REG, stored(5000, "1603"))];
    assert_eq!(differs(&read(&[a, b])), 2);
}

#[test]
fn a_registry_of_the_same_device_in_another_package_counts() {
    let log = || named("PC-1", vec![(LOG, in_session(10, good))]);
    let reg = |host| named(host, vec![(REG, stored(5000, "1603"))]);
    for inputs in [[log(), reg("PC-1")], [reg("PC-1"), log()]] {
        assert_eq!(differs(&read(&inputs)), 1);
    }
    assert_eq!(differs(&read(&[log(), reg("PC-2")])), 0);
}

// ---- remediations

const POLICY: &str = "22222222-aaaa-4bbb-8ccc-000000000002";
pub(super) const HS: &str = "Logs/IME/HealthScripts.log";
pub(super) const HS_OLD: &str = "Logs/IME/HealthScripts-20261220-100000.log";

/// One run of the policy: compliant, or the remediation did not help.
pub(super) fn check(hour: u32, compliant: bool) -> String {
    let (code, found) = if compliant { (0, "True") } else { (1, "False") };
    let mut lines = vec![
        format!("[HS] ProcessScript PolicyId: {POLICY}"),
        format!("[HS] Processing policy with id = {POLICY}"),
        format!("[HS] exit code of the script is {code}"),
        format!(
            "[HS] the pre-remdiation detection script compliance result for {POLICY} is {found}"
        ),
    ];
    if !compliant {
        lines.push(format!("[HS] Processing policy with id = {POLICY}"));
        lines.push("[HS] remediation script exit code is 1".into());
    }
    let one = |(i, m): (usize, &String)| line(20, &format!("{hour}:00:0{i}"), m);
    lines.iter().enumerate().map(one).collect()
}

#[test]
fn a_remediation_that_works_on_one_device_still_fails_on_the_other() {
    let (old, new) = ((HS_OLD, check(10, false)), (HS, check(12, true)));
    let of = ["state", "device", "runs"];
    let [one, two] = both(old.clone(), new.clone());
    assert_eq!(
        fields(&one, "remediations", &of),
        [["compliant", "null", "2"]]
    );
    let want = [
        ["compliant", "d1.zip", "1"],
        ["remediation failed", "d0.zip", "1"],
    ];
    assert_eq!(fields(&two, "remediations", &of), want);
    // the failure is no history: it is a finding of the last run
    let rules = |r: &Value| {
        let mut l: Vec<String> = (list(r, "findings").iter())
            .filter(|f| f["subject"].as_str().is_some_and(|s| s.contains(POLICY)))
            .map(|f| f["standing"].to_string())
            .collect();
        l.sort();
        l
    };
    assert_eq!(rules(&one), ["\"resolved\""]);
    assert_eq!(rules(&two), ["\"active\""]);
    // the list of flows says the same
    let of = ["outcome", "device"];
    let want = [["Compliant", "d1.zip"], ["Not remediated", "d0.zip"]];
    assert_eq!(fields(&two, "flows", &of), want);
    // the other way round nothing but the packages changes
    let r = read(&[vec![new], vec![old]]);
    let want = [["Compliant", "d0.zip"], ["Not remediated", "d1.zip"]];
    assert_eq!(fields(&r, "flows", &of), want);
}

#[test]
fn runs_at_the_same_time_on_two_devices_are_not_mixed() {
    // the same path, the same thread, the same seconds
    let (a, b) = (vec![(HS, check(10, false))], vec![(HS, check(10, true))]);
    for inputs in [[a.clone(), b.clone()], [b, a]] {
        let r = unmasked(&inputs);
        let mut got: Vec<(&str, usize)> = (r.remediations.iter())
            .map(|x| (x.state.as_str(), x.runs))
            .collect();
        got.sort();
        assert_eq!(got, [("compliant", 1), ("remediation failed", 1)]);
        assert!(r.remediations.iter().all(|x| x.run_list.len() == 1));
    }
}

#[test]
fn the_runs_of_two_packages_of_one_device_are_one_list() {
    let a = || named("PC-1", vec![(HS_OLD, check(10, false))]);
    let b = |host| named(host, vec![(HS, check(12, true))]);
    for inputs in [[a(), b("PC-1")], [b("PC-1"), a()]] {
        let got = read(&inputs);
        assert_eq!(
            fields(&got, "remediations", &["state", "runs"]),
            [["compliant", "2"]]
        );
    }
    let two = unmasked(&[a(), b("PC-2")]);
    assert_eq!(two.remediations.len(), 2);
    assert_eq!(two.remediations[0].device_name, "PC-1");
    use crate::render::{html, llm, markdown};
    for text in [markdown(&two), html(&two), llm(&two)] {
        assert!(text.contains("on PC-1") && text.contains("on PC-2"));
    }
}

#[test]
fn a_stored_result_and_a_cached_script_stay_with_their_device() {
    const USER: &str = "00000000-0000-0000-0000-000000000000";
    let result =
        "{\\\"RemediationStatus\\\":3,\\\"RemediationScriptErrorDetails\\\":\\\"denied\\\"}";
    let reg = || {
        format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\SideCarPolicies\\Scripts\\Reports\\{USER}\\{POLICY}\\Result]\r\n\"Result\"=\"{result}\"\r\n")
    };
    let script: &str =
        "Windows/IMECache/HealthScripts/22222222-aaaa-4bbb-8ccc-000000000002_1/detect.ps1";
    let log = || vec![(HS, check(12, true))];
    let more = || vec![(REG, reg()), (script, "exit 0".to_string())];
    let has = |r: &crate::report::Report| -> Vec<(bool, usize)> {
        let of = |x: &crate::remediations::Remediation| (x.runs == 1, x.scripts.len());
        let mut l: Vec<_> = r.remediations.iter().map(of).collect();
        l.sort();
        l
    };
    let one = unmasked(&[[log(), more()].concat()]);
    assert_eq!(has(&one), [(true, 1)]);
    assert!(one.remediations[0].remediate_error.is_some());
    for inputs in [vec![log(), more()], vec![more(), log()]] {
        let two = unmasked(&inputs);
        assert_eq!(has(&two), [(false, 1), (true, 0)]);
        let ran = two.remediations.iter().find(|x| x.runs == 1).unwrap();
        assert_eq!(ran.remediate_error, None);
    }
    // a package with nothing but the script
    let two = unmasked(&[log(), vec![(script, "exit 0".to_string())]]);
    assert_eq!(has(&two), [(false, 1), (true, 0)]);
}

// ---- what else was asked of all devices together

/// A package of norn-collect: the host, whether Windows waits for a restart, and when
/// it was made.
pub(super) fn collected(host: &str, waits: bool, at: &str) -> Files {
    let pending = json!({ "cbs_reboot_pending": waits, "wu_reboot_required": false,
        "computer_rename": false, "pending_file_rename": false });
    let more = json!({ "device": { "hostname": host },
        "reboot": { "uptime_hours": 5.0, "pending": pending } });
    system(more, at)
}

#[test]
fn a_device_waits_for_a_restart_whatever_a_newer_package_of_another_says() {
    let old = |host| collected(host, true, "2026-12-20 15:00:00 +00:00");
    let new = |host| collected(host, false, "2026-12-20 16:00:00 +00:00");
    let of = |inputs: &[Files]| {
        let r = unmasked(inputs);
        let own = |f: &&crate::model::Finding| f.rule_id == "RESTART-PENDING";
        let texts = r.findings.iter().filter(own).map(|f| f.assessment.clone());
        let p = r.restarts.pending;
        (p.state.as_str(), p.text, texts.collect::<Vec<_>>())
    };
    // the newer package of the same device says that it is over
    let (state, _, found) = of(&[old("PC-1"), new("PC-1")]);
    assert_eq!((state, found.len()), ("no sign", 0));
    for inputs in [[old("PC-1"), new("PC-2")], [new("PC-2"), old("PC-1")]] {
        let (state, text, found) = of(&inputs);
        assert_eq!(state, "yes");
        assert!(
            text.starts_with("PC-1: A restart was pending at "),
            "{text}"
        );
        assert!(text.ends_with(" No sign was set on 1 device."), "{text}");
        assert_eq!(found.len(), 1);
        assert!(found[0].starts_with("On PC-1: A restart was"), "{found:?}");
    }
    let (_, _, found) = of(&[old("PC-1"), old("PC-2")]);
    assert_eq!(found.len(), 2);
    // a device nobody collected facts of is no all-clear
    let (state, text, _) = of(&[new("PC-1"), vec![(LOG, good(20, 10))]]);
    assert_eq!(state, "unknown");
    assert!(
        text.ends_with(" The package of 1 device does not say it."),
        "{text}"
    );
    // the name is masked
    let r = read(&[old("PC-1"), new("PC-2")]);
    let text = r["restarts"]["pending"]["text"].as_str().unwrap();
    assert!(
        text.starts_with("<host-") && !text.contains("PC-1"),
        "{text}"
    );
}

/// Device and answer of every answer to the question.
fn answers(r: &Value, id: &str) -> Vec<Vec<String>> {
    let q = list(r, "questions").iter().find(|q| q["id"] == id);
    fields(q.unwrap(), "answers", &["device", "answer", "disputed"])
}

#[test]
fn each_device_answers_for_itself() {
    let [one, two] = both((LOG, failed(20, 10)), (IME, good(20, 12)));
    assert_eq!(answers(&one, "app-installed"), [["null", "yes", "false"]]);
    let want = [["d0.zip", "no", "false"], ["d1.zip", "yes", "false"]];
    assert_eq!(answers(&two, "app-installed"), want);
    let q = list(&two, "questions")
        .iter()
        .find(|q| q["id"] == "app-installed");
    let text = q.unwrap()["answers"][0]["text"].as_str().unwrap();
    assert!(text.contains(", on d0.zip – "), "{text}");
}

#[test]
fn a_token_on_one_device_is_none_on_another() {
    let of = |prt: &str| {
        let text = format!("\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n| SSO State |\r\n                AzureAdPrt : {prt}\r\n    Executing Account Name : CONTOSO\\kim\r\n");
        vec![("dsregcmd.txt", text)]
    };
    for (inputs, no) in [
        ([of("YES"), of("NO")], "d1.zip"),
        ([of("NO"), of("YES")], "d0.zip"),
    ] {
        let mut got = answers(&read(&inputs), "user-signed-in");
        got.sort_by(|a, b| a[1].cmp(&b[1]));
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0], [no, "no", "false"]);
    }
}

/// An output of dsregcmd that ran as this account.
fn dsreg(joined: &str, prt: &str, who: &str) -> Files {
    let text = format!("\r\n| Device State |\r\n\r\n             AzureAdJoined : {joined}\r\n| Tenant Details |\r\n                 MdmUrl : https://contoso.example\r\n| SSO State |\r\n                AzureAdPrt : {prt}\r\n    Executing Account Name : {who}\r\n");
    vec![("dsregcmd.txt", text)]
}
/// Severity and assessment of the findings of a rule.
fn found(inputs: &[Files], rule: &str) -> Vec<Vec<String>> {
    let mut l = fields(
        &read(inputs),
        "findings",
        &["rule_id", "severity", "assessment"],
    );
    l.retain(|x| x[0] == rule);
    l
}

#[test]
fn every_device_is_asked_whether_it_is_joined() {
    let (yes, no) = (
        || dsreg("YES", "YES", "CONTOSO\\kim"),
        || dsreg("NO", "YES", "CONTOSO\\kim"),
    );
    let rule = "DSREG-NOT-JOINED";
    assert_eq!(found(&[no()], rule)[0][2], "");
    for (inputs, name) in [([yes(), no()], "On d1.zip"), ([no(), yes()], "On d0.zip")] {
        let l = found(&inputs, rule);
        assert_eq!(l.len(), 1, "{name}");
        assert_eq!(l[0][2], name);
    }
    assert_eq!(found(&[no(), no()], rule).len(), 2);
    // of one device the last output counts
    let of = |files: Files| named("PC-1", files);
    assert_eq!(found(&[of(no()), of(yes())], rule).len(), 0);
}

#[test]
fn an_output_of_the_computer_account_excuses_no_other_device() {
    let system = || dsreg("YES", "NO", "WORKGROUP\\PC-1$");
    let user = || dsreg("YES", "NO", "CONTOSO\\kim");
    let rule = "DSREG-NO-PRT";
    assert_eq!(found(&[system()], rule)[0][1], "context");
    for inputs in [[system(), user()], [user(), system()]] {
        let l = found(&inputs, rule);
        let severe = l.iter().filter(|x| x[1] != "context").count();
        assert_eq!((l.len(), severe), (2, 1), "{l:?}");
    }
}

#[test]
fn a_proxy_of_another_device_is_no_setting_of_this_one() {
    let says = |r: &Value| {
        finding(r, "DOWNLOAD-TIMEOUT")["assessment"]
            .to_string()
            .contains("Network settings")
    };
    let [one, two] = both((LOG, timeout()), (IME, line(20, "10:05:00", PAC)));
    assert_eq!((says(&one), says(&two)), (true, false));
    let [one, two] = both((LOG, timeout()), (NETSH, DIRECT.into()));
    assert_eq!((says(&one), says(&two)), (true, false));
    // a package of the same device with the setting
    let r = read(&[
        named("PC-1", vec![(LOG, timeout())]),
        named("PC-1", vec![(NETSH, DIRECT.into())]),
    ]);
    assert!(says(&r));
}

#[test]
fn the_last_run_is_the_one_of_each_device() {
    const START: &str = "[Win32App] Agent Started in OnStart";
    let of = |day: u32| line(day, "08:00:00", START) + &failed(day, 10);
    let inputs = [vec![(IME, of(10))], vec![(IME, of(20))]];
    let r = crate::report::build(&analyse_with("", &inputs, true), false);
    let flows: Vec<&str> = r.flows.iter().map(|f| f.device_name.as_str()).collect();
    assert_eq!(flows.len(), 2, "{flows:?}");
    // of one device the older run is left out
    let one = [of(10) + &of(20)].map(|t| vec![(IME, t)]);
    let r = crate::report::build(&analyse_with("", &one, true), false);
    assert_eq!(r.flows[0].attempts.len(), 1);
}

/// Patch My PC: the check of the app at this time, and the runner that installs it.
fn checked(at: &str, found: &str) -> (&'static str, String) {
    let one = |purpose: &str, found: &str| {
        format!("12/20/2026 {at}~[Contoso Reader*  26.3.1]~[Found:{found}]~[Purpose:{purpose}]~[Context:SYSTEM)]~[Hive:HKLM:\\x]\n")
    };
    let text = one("Detection", found);
    (
        "PatchMyPCIntuneLogs/PatchMyPC-SoftwareDetectionScript.log",
        text,
    )
}
fn runner(hour: u32, code: i32) -> (&'static str, String) {
    let l = |s: u32, m: &str| line(20, &format!("{hour:02}:00:{s:02}"), m);
    let text = l(0, "Starting ScriptRunner (V2.1.67.0) with 1 argument(s)")
        + &l(
            1,
            "Vendor Name: Contoso, Version: 26.3.1, Product Name: Contoso Reader",
        )
        + &l(2, "Running update file: Reader.msi with arguments: /qn")
        + &l(30, &format!("Installation finished. Exit code: {code}"));
    ("PatchMyPCIntuneLogs/PatchMyPC-ScriptRunner.log", text)
}

#[test]
fn patch_my_pc_is_read_for_each_device() {
    // fails on one device; on the other the app is there afterwards
    let a = || vec![checked("09:00:00", "False"), runner(10, 1603)];
    let b = || vec![checked("11:00:00", "True")];
    let states = |r: &crate::report::Report| -> Vec<(String, String, Option<i64>)> {
        let of = |x: &crate::pmpc::App| (x.device_name.clone(), x.state.clone(), x.install_exit);
        let mut l: Vec<_> = r.pmpc.apps.iter().map(of).collect();
        l.sort();
        l
    };
    for (inputs, bad, fine) in [
        ([a(), b()], "d0.zip", "d1.zip"),
        ([b(), a()], "d1.zip", "d0.zip"),
    ] {
        let r = unmasked(&inputs);
        let mut want = vec![
            (bad.to_string(), "install failed".to_string(), Some(1603)),
            (fine.to_string(), "installed".to_string(), None),
        ];
        want.sort();
        assert_eq!(states(&r), want);
        assert!(!r.pmpc.runs[0].resolved);
        assert_eq!(r.pmpc.runs[0].device_name, bad);
        use crate::render::{html, markdown};
        for text in [markdown(&r), html(&r)] {
            assert!(text.contains(&format!("Contoso Reader · on {fine}")));
        }
    }
    // the same two logs of one device
    let one = unmasked(&[named("PC-1", a()), named("PC-1", b())]);
    assert_eq!(
        states(&one),
        [(String::new(), "installed".into(), Some(1603))]
    );
    assert!(one.pmpc.runs[0].resolved);
}

#[test]
fn a_run_of_another_device_does_not_end_this_one() {
    // both runners write at the same time
    let r = unmasked(&[vec![runner(10, 1603)], vec![runner(10, 0)]]);
    let mut l: Vec<_> = (r.pmpc.runs.iter())
        .map(|x| (x.device_name.as_str(), x.install_exit))
        .collect();
    l.sort();
    assert_eq!(l, [("d0.zip", Some(1603)), ("d1.zip", Some(0))]);
}

#[test]
fn a_line_two_devices_wrote_in_the_same_second_is_read_on_both() {
    let log = || vec![(LOG, failed(20, 10))];
    let attempts = |inputs: &[Files]| -> Vec<usize> {
        let r = unmasked(inputs);
        r.flows.iter().map(|f| f.attempts.len()).collect()
    };
    assert_eq!(attempts(&[log(), log()]), [1, 1]);
    // two packages of one device have the same log
    let of = |host| named(host, log());
    assert_eq!(attempts(&[of("PC-1"), of("PC-1")]), [1]);
    assert_eq!(attempts(&[of("PC-1"), of("PC-2")]), [1, 1]);
}
