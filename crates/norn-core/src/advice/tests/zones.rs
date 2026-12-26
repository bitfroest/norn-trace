//! Several inputs, and not every one says its time zone (#149): the times of a device
//! come from itself, or they stay unknown.

use super::apart::{failed, good};
use super::devices::{read_disk, zip_of};
use super::mixed::collected;
use super::pairs::{open, Files, WAYS};
use super::*;
use crate::model::{Gap, GapKind, TzBasis};
use crate::report::Report;

/// Time, basis and text of the entries of the logs written on this day.
type Times = Vec<(String, TzBasis, String)>;
fn times(a: &Analysis, day: u32) -> Times {
    let own = |e: &&crate::model::Event| {
        let on = e.local.map(|t| chrono::Datelike::day(&t));
        e.file.ends_with("AppWorkload.log") && on == Some(day)
    };
    let one = |e: &crate::model::Event| (e.utc.unwrap().to_rfc3339(), e.tz, e.message.clone());
    let mut out: Times = a.events.iter().filter(own).map(one).collect();
    out.sort_by(|a, b| (&a.0, &a.2).cmp(&(&b.0, &b.2)));
    assert!(!out.is_empty());
    out
}
/// The log of a device that says no zone, of the 19th.
fn silent() -> String {
    good(19, 10).replace("+000", "")
}
/// A package five hours behind UTC, with a log of the 20th.
fn behind(host: &str) -> Files {
    let log = failed(20, 10).replace("+000", "");
    let mut out = collected(host, false, "2026-12-20 15:00:00 -05:00");
    out.push((LOG, log));
    out
}
/// What dsregcmd says about the name of its device.
fn dsreg(host: &str) -> String {
    format!("\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n               Device Name : {host}\r\n")
}
fn zone_gaps(a: &Analysis) -> Vec<Gap> {
    let mut l = open(a).gaps;
    l.retain(|g| g.kind == GapKind::Time);
    l
}
fn hours(t: &Times) -> Vec<&str> {
    let mut l: Vec<&str> = t.iter().map(|x| &x.0[11..13]).collect();
    l.dedup();
    l
}

#[test]
fn a_package_without_a_zone_takes_none_of_another_device() {
    let (a, b): (Files, Files) = (behind("PC-1"), vec![(LOG, silent())]);
    let alone = |f: &Files| read_disk(&[("x.zip", zip_of(f))], &["x.zip"]);
    let (of_a, of_b) = (times(&alone(&a), 20), times(&alone(&b), 19));
    assert_eq!((hours(&of_a), hours(&of_b)), (vec!["15"], vec!["10"]));
    assert!(of_b.iter().all(|t| t.1 == TzBasis::Unknown));
    for read in WAYS {
        for x in [read(&a, &b), read(&b, &a)] {
            assert_eq!(times(&x, 20), of_a);
            assert_eq!(times(&x, 19), of_b);
            // the report names the device, and the time says that it is not known
            let l = zone_gaps(&x);
            assert_eq!(l.len(), 1, "{l:?}");
            let r = open(&x);
            let silent = r.flows.iter().find(|f| f.device_name != "PC-1").unwrap();
            let what = format!("Time zone of the text logs of {}", silent.device_name);
            assert_eq!(l[0].what, what);
            let n = format!("{} entries without time zone", of_b.len());
            assert!(l[0].why.starts_with(&n), "{}", l[0].why);
            let row = r.timeline.iter().find(|t| {
                let at = t.time.as_deref();
                at.is_some_and(|x| x.starts_with("2026-12-19"))
            });
            assert!(row.unwrap().time.as_ref().unwrap().ends_with(" ?"));
        }
    }
}

#[test]
fn an_offset_in_a_log_is_not_the_one_of_another_device() {
    // the log says it itself, no collector
    let a = |bias: &str| vec![(LOG, failed(20, 10).replace("+000", bias))];
    let b = vec![(LOG, silent())];
    for read in WAYS {
        for x in [read(&a("+300"), &b), read(&b, &a("+300"))] {
            assert_eq!(hours(&times(&x, 20)), ["15"]);
            assert_eq!(hours(&times(&x, 19)), ["10"]);
        }
        // no zone at all: one gap that says what it means between two devices
        let l = zone_gaps(&read(&a(""), &b));
        assert_eq!(l.len(), 1, "{l:?}");
        assert!(l[0].impact.contains("different devices"), "{}", l[0].impact);
    }
}

#[test]
fn two_packages_of_one_device_share_the_zone() {
    let b = vec![(LOG, silent()), ("dsregcmd.txt", dsreg("PC-1"))];
    for read in WAYS {
        for x in [read(&behind("PC-1"), &b), read(&b, &behind("PC-1"))] {
            assert_eq!(hours(&times(&x, 19)), ["15"]);
            assert!(zone_gaps(&x).is_empty());
        }
        // the same package of a device with another name
        for x in [read(&behind("PC-2"), &b), read(&b, &behind("PC-2"))] {
            assert_eq!(hours(&times(&x, 19)), ["10"]);
            assert_eq!(hours(&times(&x, 20)), ["15"]);
        }
    }
}

#[test]
fn a_log_next_to_a_single_package_takes_its_zone() {
    let pack = ("p.zip", zip_of(&behind("PC-1")));
    let log = ("AppWorkload.log", silent().into_bytes());
    let hour = |files: &[(&str, Vec<u8>)]| {
        let inputs: Vec<&str> = files.iter().map(|f| f.0).collect();
        let mut back = inputs.clone();
        back.reverse();
        let of = |inputs: &[&str]| hours(&times(&read_disk(files, inputs), 19)).join(",");
        let got = of(&inputs);
        assert_eq!(got, of(&back));
        got
    };
    assert_eq!(hour(&[pack.clone(), log.clone()]), "15");
    // the same next to a folder
    let folder: Vec<(String, Vec<u8>)> = (behind("PC-1").into_iter())
        .map(|(n, t)| (format!("p/{n}"), t.into_bytes()))
        .collect();
    let mut files: Vec<(&str, Vec<u8>)> = folder
        .iter()
        .map(|(n, t)| (n.as_str(), t.clone()))
        .collect();
    files.push(log.clone());
    for inputs in [["p", "AppWorkload.log"], ["AppWorkload.log", "p"]] {
        assert_eq!(hours(&times(&read_disk(&files, &inputs), 19)), ["15"]);
    }
    // two packages of one device are one
    let again = (
        "q.zip",
        zip_of(&collected("PC-1", false, "2026-12-20 16:00:00 -05:00")),
    );
    assert_eq!(hour(&[pack.clone(), again, log.clone()]), "15");
    // nobody knows of which of two devices it is, or it says that it is of another one
    let other = ("q.zip", zip_of(&behind("PC-2")));
    assert_eq!(hour(&[pack.clone(), other, log.clone()]), "10");
    let name = ("dsregcmd.txt", dsreg("PC-2").into_bytes());
    assert_eq!(hour(&[pack, log, name]), "10");
}

/// A file that names the device of a package is of it; the package stays one.
#[test]
fn a_named_file_next_to_its_package_brings_no_other_one_its_clock() {
    let files = [
        ("p.zip", zip_of(&behind("PC-1"))),
        ("dsregcmd.txt", dsreg("PC-1").into_bytes()),
        ("q.zip", zip_of(&[(LOG, silent())])),
    ];
    for inputs in [
        ["p.zip", "dsregcmd.txt", "q.zip"],
        ["q.zip", "dsregcmd.txt", "p.zip"],
    ] {
        let x = read_disk(&files, &inputs);
        assert_eq!(hours(&times(&x, 19)), ["10"]);
        assert_eq!(hours(&times(&x, 20)), ["15"]);
    }
}

#[test]
fn a_file_of_another_device_was_not_made_when_this_package_was() {
    // the paths of the only folder begin with nothing, so its root fits every file
    let who = "\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n\r\n| SSO State |\r\n\r\n                AzureAdPrt : YES\r\n\r\n| Diagnostic Data |\r\n\r\n    Executing Account Name : CONTOSO\\kim\r\n";
    let mut files: Vec<(String, Vec<u8>)> = (behind("PC-1").into_iter())
        .map(|(n, t)| (format!("p/{n}"), t.into_bytes()))
        .collect();
    let b = zip_of(&[(LOG, silent()), ("dsregcmd.txt", who.into())]);
    files.push(("q.zip".into(), b));
    let files: Vec<(&str, Vec<u8>)> = files.iter().map(|(n, t)| (n.as_str(), t.clone())).collect();
    let r = open(&read_disk(&files, &["p", "q.zip"]));
    let text = serde_json::to_string(&r.questions).unwrap();
    assert!(text.contains("(dsregcmd.txt, without a time)"), "{text}");
}

/// "(see RULE)" leads to the finding of the same device (its own anchor), and to the
/// anchor of the rule where there is one device only.
#[test]
fn a_link_to_a_rule_leads_to_the_finding_of_the_same_device() {
    const OTHER: &str = "22222222-aaaa-4bbb-8ccc-000000000002";
    let log = |app: &str| vec![(LOG, failed(20, 10).replace(APP, app))];
    // the links of a finding with this text, by the device it is about
    let link = |r: &Report, rule: &str, device: u32| {
        let mut r = r.clone();
        let mut own = r
            .findings
            .iter()
            .find(|f| f.rule_id == rule)
            .unwrap()
            .clone();
        own.rule_id = "T-SEE".into();
        own.on = [device].into();
        own.assessment = format!("The same code (see {rule}).");
        r.findings.push(own);
        let page = crate::render::html(&r);
        let to = page.split("(see <a href=\"#").nth(1).unwrap();
        let to = to.split('"').next().unwrap().to_string();
        assert_eq!(page.matches(&format!(" id=\"{to}\"")).count(), 1, "{to}");
        // the card with this anchor
        let card = page.split(&format!(" id=\"{to}\"")).nth(1).unwrap();
        let card = card.split("</h3>").next().unwrap().to_string();
        (to, card)
    };
    let two = open(&analyse("", &[log(APP), log(OTHER)]));
    let mut rules: Vec<&str> = two.findings.iter().map(|f| f.rule_id.as_str()).collect();
    rules.sort();
    let rule = rules
        .windows(2)
        .find(|w| w[0] == w[1])
        .expect("one per app")[0];
    let of: Vec<_> = (two.findings.iter())
        .filter(|f| f.rule_id == rule)
        .collect();
    assert_eq!(of.len(), 2);
    for f in &of {
        let device = *f.on.first().unwrap();
        assert_eq!(f.on.len(), 1);
        let (_, card) = link(&two, rule, device);
        let app = if f.subject.as_ref().unwrap().contains(APP) {
            APP
        } else {
            OTHER
        };
        assert!(card.contains(app), "{device}: {card}");
    }
    assert_eq!(
        link(&two, rule, *of[0].on.first().unwrap()).0,
        format!("f-{rule}")
    );
    assert_eq!(
        link(&two, rule, *of[1].on.first().unwrap()).0,
        format!("f-{rule}.2")
    );
    // both apps on one device: no other anchor than before
    let both = failed(20, 10) + &failed(20, 14).replace(APP, OTHER);
    let one = vec![(LOG, both)];
    let one = open(&analyse("", &[one]));
    let ids: Vec<&str> = one.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert!(ids.iter().filter(|x| **x == rule).count() > 1, "{ids:?}");
    assert_eq!(link(&one, rule, 0).0, format!("f-{rule}"));
    assert!(!crate::render::html(&one).contains(&format!("id=\"f-{rule}.")));
}
