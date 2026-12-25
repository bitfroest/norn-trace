use super::*;
use crate::analyze::{self, Options};
use crate::e2e_tests::{checked_report, evtx_with, ime_at, tmp, zip_with};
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

/// Only what is not whole in its own form counts: a missing line break does not.
#[test]
fn a_text_that_ends_in_an_entry() {
    let record = |t: &str| ime_at("10:00:00", "AppWorkload", t);
    let (one, two) = (record("first"), record("second\nline"));
    let both = format!("{one}{two}");
    let entry = |line, kept| Some(CutEnd::Entry { line, kept });
    let ends = |upto: &str| both.find(upto).unwrap();
    for (text, want) in [
        (both.as_str(), None),
        (both.trim_end(), None),
        (one.trim_end(), None),
        // in the message, in the end of it, in the attributes
        (&both[..ends("line]")], entry(2, false)),
        (&both[..ends("\nline") + 1], entry(2, false)),
        (&both[..ends("line]") + 9], entry(2, false)),
        (&both[..both.len() - 14], entry(2, true)),
        // the first characters of the next one
        (&both[..one.len() + 4], entry(2, false)),
        // a record that quotes one
        (&record("a <![LOG[ b"), None),
        // other text behind the records
        (&format!("{both}the end"), None),
    ] {
        assert_eq!(cut_text(text, true), want, "{text}");
    }
    // a log that holds nothing but the begin of a record
    assert_eq!(cut_text("<![LOG[first", false), entry(1, false));

    let iso = "2026-12-20 10:00:00 a\n2026-12-20 10:00:05 b";
    let us = "12/20/2026 9:00:00 AM a\r\n";
    let msi = "MSI (s) (A8:BC) [10:08:00:000]: a\r\n";
    for (text, want) in [
        (String::new(), None),
        ("\u{feff}".into(), None),
        (iso.into(), None),
        (format!("{iso}\n"), None),
        (format!("{iso}\n  more of it"), None),
        (format!("{iso}\n2026-12-20 10:0"), entry(3, true)),
        (format!("{iso}\n2026-12-20T1"), entry(3, true)),
        (format!("{iso}\n2026-12-20 10:00:0"), entry(3, true)),
        (format!("{us}12/20/2026 9:0"), entry(2, true)),
        // the time is whole, or it is no time at all
        (format!("{iso}\n2026-12-20 10:00:06"), None),
        (format!("{iso}\n2026-12-20"), None),
        (format!("{iso}\n10.0.26100"), None),
        (format!("{iso}\n2025-01-01 3"), None),
        ("2026-12-20 10:0".into(), None),
        // a line break ends it, whatever it says
        (format!("{iso}\n2026-12-20 10:0\r\n"), None),
        (msi.trim_end().into(), None),
        (format!("{msi}MSI (s) (A8:BC) [10:08:0"), entry(2, true)),
        (format!("{msi}MSI (s) (A8"), entry(2, true)),
        (format!("{msi}=== Verbose logging stopped"), None),
    ] {
        assert_eq!(cut_text(&text, false), want, "{text}");
    }
}

/// The end of a file in the report: one gap with file, line and what it means, none
/// for a file that is whole, and no number and no finding is another one.
#[test]
fn a_cut_end_is_one_gap() {
    let failed = agent("10:00:00", "job a failed");
    let cut = [failed.clone(), b"<![LOG[job b fai".to_vec()].concat();
    let gaps = |r: &Report| -> Vec<Gap> {
        let of = |g: &&Gap| g.kind == GapKind::Cut;
        r.gaps.iter().filter(of).cloned().collect()
    };
    let whole = report(
        "cut-none",
        &[(AGENT, failed.clone()), (SERVICE, vec![])],
        None,
    );
    assert!(gaps(&whole).is_empty(), "{:?}", whole.gaps);
    // the rotated log and the one written to
    let old = "Logs/IME/AppWorkload-20261219-100000.log";
    let part = report(
        "cut-one",
        &[(old, failed.clone()), (AGENT, cut.clone())],
        None,
    );
    let found = gaps(&part);
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].what.ends_with(AGENT), "{found:?}");
    assert_eq!(
        found[0].why,
        "the file ends in the middle of its last entry (line 2)"
    );
    assert!(found[0]
        .impact
        .contains("is normal for a log that was written to"));
    let part = report("cut-same", &[(AGENT, cut.clone())], None);
    let of = |r: &Report| {
        let f = &r.findings[0];
        let rated = (f.severity, f.standing, f.confidence, f.count, f.gaps.len());
        let s = &r.summary;
        (rated, s.incomplete_files, s.verdict.clone(), s.warnings)
    };
    assert_eq!(of(&part), of(&whole));
    for text in [
        crate::render::markdown(&part),
        crate::render::html(&part),
        crate::render::llm(&part),
    ] {
        assert!(
            text.contains("in the middle of its last entry (line 2)"),
            "{text}"
        );
    }
    // the collector cut the file itself and says so
    let log = r#"{"engine":"norn-collect","files":[{"path":"Logs/IME/AppWorkload.log","note":"cut to 64 MB"}]}"#;
    let files = [(AGENT, cut), ("collector-log.json", log.into())];
    let found = gaps(&report("cut-collector", &files, None));
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].why, "cut to 64 MB");
}

/// An event log without its last blocks was read without a word.
#[test]
fn an_event_log_without_its_end() {
    let whole = evtx_with(&[Some(1_797_000_000)]);
    assert_eq!(cut_event_log(&whole), None);
    // room for more blocks than are in use, no event log, nothing
    assert_eq!(
        cut_event_log(&[whole.clone(), vec![0; 65536]].concat()),
        None
    );
    assert_eq!(cut_event_log(b"no event log"), None);
    assert_eq!(cut_event_log(b"ElfFile\0"), None);
    assert_eq!(cut_event_log(&[]), None);
    let mut two = whole.clone();
    two[42] = 2;
    let ends = CutEnd::Blocks {
        size: 4096 + 65536,
        promised: 4096 + 2 * 65536,
    };
    assert_eq!(cut_event_log(&two), Some(ends));
    let file = "EventLogs/System.evtx";
    let r = report("cut-evtx", &[(file, two.clone())], None);
    let found: Vec<&Gap> = r.gaps.iter().filter(|g| g.what.ends_with(file)).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(
        (found[0].kind, &found[0].sources[..]),
        (GapKind::Cut, &["evtx:system".to_string()][..])
    );
    assert!(
        found[0].why.contains("69632 of the 135168 bytes"),
        "{found:?}"
    );
    // a block that cannot be read says more: that one gap is enough
    let mut damaged = evtx_with(&[None]);
    damaged[42] = 2;
    let r = report("cut-evtx-damaged", &[(file, damaged)], None);
    let found: Vec<&Gap> = r.gaps.iter().filter(|g| g.what.ends_with(file)).collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].kind, GapKind::Damaged);
}
