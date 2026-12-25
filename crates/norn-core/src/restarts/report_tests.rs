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
        assert!(text.starts_with("Unknown"), "{text}");
        assert!(views[1].1.contains("**Restart pending: unknown.**"));
        assert!(!views.iter().any(|(_, t)| t.contains("No sign of")));
    }
}
