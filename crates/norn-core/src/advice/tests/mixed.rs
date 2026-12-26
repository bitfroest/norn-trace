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
fn named(host: &str, mut files: Files) -> Files {
    let more = json!({ "device": { "hostname": host } });
    files.extend(system(more, "2026-12-20 15:00:00 +00:00"));
    files
}
fn list<'a>(r: &'a Value, key: &str) -> &'a Vec<Value> {
    r[key].as_array().unwrap()
}
/// These fields of each entry of a list, sorted.
fn fields(r: &Value, key: &str, of: &[&str]) -> Vec<Vec<String>> {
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
