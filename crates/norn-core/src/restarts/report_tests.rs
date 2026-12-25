//! Whole packages: what the reports say about restarts.

use crate::action::{Group, Need};
use crate::analyze::{self, Analysis, Options};
use crate::model::Severity;
use crate::report::Report;
use serde_json::{json, Value};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

const HOST: &str = "PC-4711";

fn package(files: &[(&str, String)]) -> Analysis {
    static CALL: AtomicUsize = AtomicUsize::new(0);
    let call = CALL.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("norn-restarts-{}-{call}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("d.zip");
    let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    for (name, text) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(text.as_bytes()).unwrap();
    }
    z.finish().unwrap();
    let a = analyze::run(&Options {
        inputs: vec![path],
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    a.unwrap()
}

/// The report with Mask on, without a contradiction, and all its texts.
fn report(a: &Analysis) -> (Report, [(&'static str, String); 4]) {
    let r = crate::report::build(a, true);
    assert_eq!(crate::check::contradictions(&r), []);
    let views = [
        ("json", crate::report::to_json(&r)),
        ("markdown", crate::render::markdown(&r)),
        ("html", crate::render::html(&r)),
        ("llm", crate::render::llm(&r)),
    ];
    (r, views)
}

fn collected(pending: Option<Value>) -> Vec<(&'static str, String)> {
    let log = json!({"engine": "norn-collect", "generated": "2026-12-20 11:00:00 +01:00", "steps": [], "files": []});
    let mut system = json!({"device": {"hostname": HOST}, "reboot": {"uptime_hours": 5.0}});
    if let Some(p) = pending {
        system["reboot"]["pending"] = p;
    }
    vec![
        ("collector-log.json", log.to_string()),
        ("system.json", system.to_string()),
        (
            "Logs/IME/IntuneManagementExtension.log",
            format!("<![LOG[Sync done on {HOST}]LOG]!><time=\"10:00:00.0000000-060\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n"),
        ),
    ]
}

#[test]
fn a_pending_restart_stands_in_every_output() {
    let base = json!({"cbs_reboot_pending": false, "wu_reboot_required": false, "pending_file_rename": false});
    let with = |ids: &[&str]| {
        let mut v = base.clone();
        for id in ids {
            v[*id] = json!(true);
        }
        Some(v)
    };
    let own = format!("sign_of_{HOST}");
    let own = with(&[&format!("{HOST} {own}")]);
    // pending, state, rule of the finding, whether it asks for something
    let cases = [
        (
            with(&["cbs_reboot_pending"]),
            "yes",
            "RESTART-PENDING",
            Need::Yes,
        ),
        (
            with(&["pending_file_rename"]),
            "weak sign",
            "RESTART-FILE-RENAMES",
            Need::No,
        ),
        (own, "yes", "RESTART-PENDING", Need::Yes),
        (with(&[]), "no sign", "", Need::No),
        (None, "unknown", "", Need::No),
        (
            Some(json!({"pending_file_rename": false})),
            "unknown",
            "",
            Need::No,
        ),
    ];
    for (pending, state, rule, need) in cases {
        let (r, views) = report(&package(&collected(pending)));
        assert_eq!(r.restarts.pending.state.as_str(), state);
        for (name, text) in &views {
            let want = match *name {
                "json" => format!("\"state\": \"{state}\""),
                _ => format!("Restart pending: {state}."),
            };
            assert!(text.contains(&want), "{state} missing in {name}");
            assert!(!text.contains(HOST), "{state}: {HOST} in {name}");
        }
        let found = r.findings.iter().find(|f| f.rule_id.contains("RESTART-"));
        assert_eq!(found.map_or("", |f| &f.rule_id), rule, "{state}");
        if let Some(f) = found {
            assert_eq!(f.action, need);
            assert_eq!(f.assessment, r.restarts.pending.text);
            let (severity, group) = match need {
                Need::Yes => (Severity::Warning, Group::ActionRequired),
                _ => (Severity::Context, Group::Informational),
            };
            assert_eq!((f.severity, f.group), (severity, group));
        }
    }
}

/// A package of another tool, or of an old collector, says nothing about it.
#[test]
fn a_package_without_the_facts_is_no_all_clear() {
    let mut other = collected(None);
    other.retain(|(name, _)| name.starts_with("Logs/"));
    // the file alone is not one of norn-collect
    let mut stray = collected(Some(
        json!({"cbs_reboot_pending": false, "wu_reboot_required": false}),
    ));
    stray.retain(|(name, _)| *name != "collector-log.json");
    let mut old = collected(None);
    old.retain(|(name, _)| *name != "system.json");
    for files in [other, stray, old] {
        let (r, views) = report(&package(&files));
        let text = &r.restarts.pending.text;
        assert_eq!(r.restarts.pending.state.as_str(), "unknown", "{text}");
        assert!(views[1]
            .1
            .contains("**Restart pending: unknown.** The package "));
        assert!(!views.iter().any(|(_, t)| t.contains("No sign was set")));
    }
}

/// Every report names the restart, who asked for it and its update; the host
/// and the user of the entry are in none.
#[test]
fn restarts_and_their_updates_are_in_every_report() {
    use super::list::tests::{installed, restart, servicing};
    let mut a = package(&collected(None));
    let agent = r"C:\Windows\System32\MoUsoCoreWorker.exe";
    let mut events = restart(10, agent, "0x80020010");
    events.push(servicing("4", "16 09:59:00", "KB5000001"));
    events.push(servicing("2", "16 10:01:30", "KB5000001"));
    events.push(installed(
        "16 10:04:00",
        "Update of PC-4711 | <b> (KB5000001)",
    ));
    // none of these entries is a finding
    let (_, _, hits) = crate::analyze::judged(events.clone(), None);
    assert_eq!(hits.len(), 0);
    let (r, views) = report(&a);
    assert_eq!((r.restarts.list.len(), r.restarts.left_out), (0, 0));
    for (name, text) in &views[1..] {
        assert!(
            text.contains("No start of Windows is in the event logs"),
            "{name}"
        );
    }
    // in the order of time, as the analysis leaves them
    events.append(&mut a.events);
    events.sort_by_key(|e| e.utc);
    for (i, e) in events.iter_mut().enumerate() {
        e.idx = i;
    }
    a.events = events;
    let (r, views) = report(&a);
    assert_eq!(r.restarts.list.len(), 1);
    for (name, text) in &views {
        for want in [
            "Asked for by MoUsoCoreWorker.exe (Windows Update).",
            "2026-12-16 10:01:00",
            "KB5000001",
        ] {
            assert!(text.contains(want), "{name}: {want}");
        }
        let at = text.find("Asked for by MoUso").unwrap();
        let section = text[at..].split("\n#").next().unwrap();
        let section = section.split("</table>").next().unwrap();
        assert!(
            !section.contains(HOST) && !section.contains("bob"),
            "{name}: {section}"
        );
        if *name != "json" {
            assert!(
                section.contains("needed a restart (noted 2026-12-16 09:59:00"),
                "{name}"
            );
            assert!(!section.contains("| <b>"), "{name}: {section}");
        }
    }
    // the handoff has a limited size: its newest ones, the rest is counted
    let mut r = r;
    r.restarts.left_out = 2;
    r.restarts.list = (0..12)
        .map(|i| super::list::Restart {
            text: format!("Restart number {i}."),
            updates: vec![r.restarts.list[0].updates[0].clone(); 8],
            updates_left_out: 2,
            ..r.restarts.list[0].clone()
        })
        .collect();
    let llm = crate::render::llm(&r);
    assert_eq!(llm.matches("Restart number").count(), 10);
    assert!(llm.contains("Restart number 11.") && !llm.contains("Restart number 1."));
    assert!(llm.contains("4 older restarts are not in this list."));
    let md = crate::render::markdown(&r);
    assert_eq!(md.matches("Restart number").count(), 12);
    // three updates of each restart, the others are counted
    let row = |t: &str| {
        t.lines()
            .find(|l| l.contains("Restart number 11."))
            .unwrap()
            .to_string()
    };
    assert_eq!(row(&llm).matches("needed a restart").count(), 3);
    assert!(row(&llm).contains("; 7 more |"), "{}", row(&llm));
    assert_eq!(row(&md).matches("needed a restart").count(), 8);
    assert!(row(&md).contains("; 2 more |"));
    assert!(md.contains("2 older restarts are not in this list."));
}
