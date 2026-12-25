use super::*;
use crate::analyze::{self, Options};
use crate::e2e_tests::{checked_report, ime_at, tmp, zip_with};
use crate::report::Report;

/// Fails with "job X failed", over with "job X done".
const RULES: &str = "\
- id: JOB-FAILED
  severity: warning
  title: A job failed
  cause: C
  fix: F
  match:
    regex: 'job \\w+ failed'
  resolved_by:
    regex: 'job \\w+ done'
    key: 'job (\\w+)'
";
const AGENT: &str = "Logs/IME/AppWorkload.log";
const SERVICE: &str = "Logs/Other/service.log";
const TOOLKIT: &str = "Logs/Contoso_PSAppDeployToolkit_Install.log";

/// The report over a package of these files, every line kept.
fn report(name: &str, files: &[(&str, Vec<u8>)], tz: Option<i32>) -> Report {
    let dir = tmp(name);
    let rules = dir.join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(rules.join("x.yaml"), RULES).unwrap();
    let input = dir.join("d.zip");
    std::fs::write(&input, zip_with(files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        rules_dir: Some(rules),
        tz,
        full_text: true,
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    std::fs::remove_dir_all(&dir).ok();
    r
}

/// A line of the agent, which states no zone.
fn agent(time: &str, text: &str) -> Vec<u8> {
    ime_at(time, "AppWorkload", text).into_bytes()
}
/// A line of a service that states UTC.
fn service(time: &str, text: &str) -> Vec<u8> {
    format!("2026-12-20T{time}Z {text}\r\n").into_bytes()
}

/// Each line of the evidence and of both timelines says what its time rests on.
#[test]
fn what_the_time_of_an_entry_rests_on() {
    use TimeBasis::*;
    let toolkit = ime_at("10:00:00", "PSADT", "started").replace(".0000000", ".000+60");
    for (name, tz, with_toolkit, want) in [
        ("basis-none", None, false, Unknown),
        ("basis-user", Some(60), false, AssumedUser),
        ("basis-package", None, true, AssumedPackage),
        ("basis-both", Some(60), true, AssumedUser),
    ] {
        let mut files = vec![
            (AGENT, agent("10:00:00", "job a failed")),
            (SERVICE, service("12:00:00", "job b failed")),
            ("Logs/Other/notes.log", b"job c failed\r\n".to_vec()),
        ];
        if with_toolkit {
            files.push((TOOLKIT, toolkit.clone().into_bytes()));
        }
        let r = report(name, &files, tz);
        let wanted = |text: &str| match text {
            t if t.contains("job a") => want,
            t if t.contains("job b") => Stated,
            t if t.contains("job c") => NoTime,
            t => panic!("{t}"),
        };
        let mut seen = 0;
        for f in r.findings.iter().filter(|f| f.rule_id == "JOB-FAILED") {
            for e in &f.evidence {
                assert_eq!(e.time_basis, wanted(&e.text), "{name}: {}", e.text);
                assert_eq!(e.time.is_none(), e.time_basis == NoTime);
                seen += 1;
            }
        }
        assert_eq!(seen, 3, "{name}");
        let rows = r.timeline.iter().filter(|x| x.text.contains(" failed"));
        let rows: Vec<_> = rows.map(|x| (x.time_basis, wanted(&x.text))).collect();
        assert_eq!(rows.len(), 3, "{name}");
        assert!(rows.iter().all(|x| x.0 == x.1), "{name}: {rows:?}");
        let short = r.key_events.iter().map(|x| (x.event, x.time_basis));
        for (event, basis) in short {
            let row = r.timeline.iter().find(|x| x.event == event);
            assert_eq!(row.map(|x| x.time_basis), Some(basis), "{name}");
        }
        let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
        let word = |x: &serde_json::Value| x["time_basis"].as_str().map(String::from);
        let words: Vec<_> = (json["timeline"].as_array().unwrap().iter())
            .filter(|x| x["text"].as_str().unwrap().contains("job a"))
            .map(word)
            .collect();
        let want = match want {
            Unknown => "unknown",
            AssumedUser => "assumed_user",
            _ => "assumed_package",
        };
        assert_eq!(words, [Some(want.to_string())], "{name}");
    }
}
