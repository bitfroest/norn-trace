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
- id: NEAR-FOUND
  severity: warning
  title: Something near it
  cause: C
  fix: F
  match:
    regex: 'look around'
  correlate:
    regex: 'other thing'
    before: 5
    after: 5
    found: found
    none: none
- id: JOB-AFTER
  severity: warning
  title: After a job
  cause: C
  fix: F
  match:
    regex: 'also broken'
  follows:
    rules: [JOB-FAILED]
    within: 60
- id: JOB-NEEDED
  severity: warning
  title: Counts near a job
  cause: C
  fix: F
  match:
    regex: 'counts if'
  needs:
    rules: [JOB-FAILED]
    within: 60
    without: No job failed.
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
/// A line of a tool that states no zone either.
fn tool(time: &str, text: &str) -> Vec<u8> {
    format!("2026-12-20 {time} {text}\r\n").into_bytes()
}
const TOOL: &str = "Logs/Other/tool.log";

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

/// The pairs of the finding of `rule`, none if it says nothing about an order.
fn open(r: &Report, rule: &str) -> Vec<usize> {
    let of = r.findings.iter().filter(|f| f.rule_id == rule);
    of.flat_map(|f| {
        let x = f.uncertain_order.as_ref();
        assert_eq!(
            x.is_some(),
            f.assessment.contains("came first is not certain")
        );
        x.map(|x| x.pairs)
    })
    .collect()
}

/// A failure and the success after it, over every pair of clocks.
#[test]
fn an_order_two_clocks_do_not_give() {
    use crate::assess::Standing::{Active, Resolved};
    let toolkit = || {
        let line = ime_at("08:00:00", "PSADT", "started").replace(".0000000", ".000+60");
        (TOOLKIT, line.into_bytes())
    };
    let failed = || (AGENT, agent("10:00:00", "job a failed"));
    let done = |t: &str| (SERVICE, service(t, "job a done"));
    let other = || ("Logs/Other/more.log", service("11:00:00", "nothing"));
    let days = |list: &[&str]| -> (&'static str, Vec<u8>) {
        let line = |t: &&str| format!("{t}Z job a done\r\n");
        (
            SERVICE,
            list.iter().map(line).collect::<String>().into_bytes(),
        )
    };
    for (name, files, tz, standing, want) in [
        // both state their zone
        (
            "certain",
            vec![
                (TOOL, service("10:00:00", "job a failed")),
                done("12:00:00"),
            ],
            None,
            Resolved,
            0,
        ),
        (
            "one-unknown",
            vec![failed(), done("12:00:00")],
            None,
            Resolved,
            1,
        ),
        // the same the other way round
        (
            "other-unknown",
            vec![
                (TOOL, service("10:00:00", "job a failed")),
                (AGENT, agent("12:00:00", "job a done")),
            ],
            None,
            Resolved,
            1,
        ),
        // the lines of one file have their order
        (
            "same-file",
            vec![
                (
                    AGENT,
                    [failed().1, agent("10:10:00", "job a done")].concat(),
                ),
                other(),
            ],
            None,
            Resolved,
            0,
        ),
        // also where only some of them state a zone
        (
            "same-file-two-clocks",
            vec![(
                TOOL,
                [
                    tool("10:00:00", "job a failed"),
                    service("12:00:00", "job a done"),
                ]
                .concat(),
            )],
            None,
            Resolved,
            0,
        ),
        // both are the local time of the device
        (
            "both-unknown",
            vec![failed(), (TOOL, tool("10:10:00", "job a done")), other()],
            None,
            Resolved,
            0,
        ),
        (
            "only-local",
            vec![failed(), (TOOL, tool("10:10:00", "job a done"))],
            None,
            Resolved,
            0,
        ),
        (
            "user",
            vec![failed(), done("12:00:00")],
            Some(60),
            Resolved,
            0,
        ),
        (
            "inferred",
            vec![failed(), done("12:00:00"), toolkit()],
            None,
            Resolved,
            0,
        ),
        // no zone moves a time so far
        (
            "at-the-span",
            vec![failed(), days(&["2026-12-21T00:00:00"])],
            None,
            Resolved,
            1,
        ),
        (
            "beyond",
            vec![failed(), days(&["2026-12-21T00:00:01"])],
            None,
            Resolved,
            0,
        ),
        // a later success leaves no doubt
        (
            "later-one",
            vec![
                failed(),
                days(&["2026-12-20T12:00:00", "2026-12-21T12:00:00"]),
            ],
            None,
            Resolved,
            0,
        ),
        // nor does one behind it in the same file, or on the same clock
        (
            "later-in-the-file",
            vec![
                (
                    AGENT,
                    [failed().1, agent("13:00:00", "job a done")].concat(),
                ),
                done("12:00:00"),
            ],
            None,
            Resolved,
            0,
        ),
        (
            "later-on-the-clock",
            vec![
                failed(),
                (TOOL, tool("13:00:00", "job a done")),
                done("12:00:00"),
            ],
            None,
            Resolved,
            0,
        ),
        // one of the same file that is before it settles nothing
        (
            "earlier-in-the-file",
            vec![
                (
                    AGENT,
                    [agent("09:00:00", "job a done"), failed().1].concat(),
                ),
                done("12:00:00"),
            ],
            None,
            Resolved,
            1,
        ),
        // the success before it could be after it
        ("open", vec![failed(), done("09:00:00")], None, Active, 1),
        (
            "open-certain",
            vec![failed(), days(&["2026-12-19T09:00:00"])],
            None,
            Active,
            0,
        ),
        (
            "open-user",
            vec![failed(), done("09:00:00")],
            Some(0),
            Active,
            0,
        ),
        // a failure on the clock of the success, which is certainly behind it
        (
            "open-both-clocks",
            vec![
                failed(),
                done("09:00:00"),
                (TOOL, service("09:30:00", "job a failed")),
            ],
            None,
            Active,
            0,
        ),
        // that one could be before a success on the clock of the device
        (
            "open-both-unsure",
            vec![
                failed(),
                done("09:00:00"),
                (TOOL, service("09:30:00", "job a failed")),
                ("Logs/Other/more.log", tool("08:00:00", "job a done")),
            ],
            None,
            Active,
            1,
        ),
        // that one is over, and one of another job says nothing
        (
            "open-one-of-two",
            vec![
                failed(),
                done("09:00:00"),
                (
                    TOOL,
                    [
                        service("08:30:00", "job a failed"),
                        service("09:30:00", "job b failed"),
                    ]
                    .concat(),
                ),
            ],
            None,
            Active,
            1,
        ),
        // of another job: says nothing about this one
        (
            "open-other",
            vec![failed(), (SERVICE, service("09:00:00", "job b done"))],
            None,
            Active,
            0,
        ),
    ] {
        let r = report(&format!("order-{name}"), &files, tz);
        let f = r
            .findings
            .iter()
            .find(|f| f.rule_id == "JOB-FAILED")
            .unwrap();
        assert_eq!(f.standing, standing, "{name}: {}", f.assessment);
        assert_eq!(
            open(&r, "JOB-FAILED").len(),
            want,
            "{name}: {}",
            f.assessment
        );
    }
    // without a time there is no order
    let notes = ("Logs/Other/notes.log", b"job a failed\r\n".to_vec());
    let r = report("order-no-time", &[notes, done("12:00:00")], None);
    assert!(open(&r, "JOB-FAILED").is_empty());
}

/// The other statements about time: near something, after something, nothing near.
#[test]
fn a_connection_in_time_two_clocks_do_not_give() {
    let log = |lines: &[(&str, &str)]| -> Vec<u8> {
        lines.iter().flat_map(|(t, l)| agent(t, l)).collect()
    };
    let own = [
        ("10:00:00", "look around"),
        ("10:00:00", "also broken"),
        ("10:00:00", "counts if"),
    ];
    for (name, other, zone, want) in [
        // within the minutes of the rules, before the lines
        ("near", "09:58:00", None, [1, 1, 1]),
        ("near-user", "09:58:00", Some(0), [0, 0, 0]),
        // not near as it looks, but it could be; nothing is said to follow
        ("far", "13:00:00", None, [1, 0, 1]),
        ("far-user", "13:00:00", Some(0), [0, 0, 0]),
    ] {
        let lines = [
            service(other, "other thing"),
            service(other, "job a failed"),
        ]
        .concat();
        let r = report(
            &format!("time-{name}"),
            &[(AGENT, log(&own)), (SERVICE, lines)],
            zone,
        );
        let got = ["NEAR-FOUND", "JOB-AFTER", "JOB-NEEDED"].map(|x| open(&r, x).len());
        assert_eq!(got, want, "{name}");
        let near = r
            .findings
            .iter()
            .find(|f| f.rule_id == "NEAR-FOUND")
            .unwrap();
        let word = if name.starts_with("near") {
            "found"
        } else {
            "none"
        };
        assert!(
            near.assessment.starts_with(word),
            "{name}: {}",
            near.assessment
        );
    }
    // of many lines the closest one is named, on whichever side it is
    for (other, line) in [("13:00:00", 2), ("13:20:00", 3), ("20:00:00", 3)] {
        let own = [("10:00:00", "a"), ("10:30:00", "b"), ("16:00:00", "c")]
            .map(|(t, x)| agent(t, &format!("look around {x}")));
        let files = [
            (AGENT, own.concat()),
            (SERVICE, service(other, "other thing")),
        ];
        let r = report("time-closest", &files, None);
        let near = r.findings.iter().find(|f| f.rule_id == "NEAR-FOUND");
        let x = near.unwrap().uncertain_order.as_ref().unwrap();
        let place = format!("AppWorkload.log:{line} (");
        assert!(x.text.contains(&place), "{other}: {}", x.text);
        assert_eq!(x.pairs, 1);
    }
    // one that is certainly near is enough
    let near = [
        service("09:58:00", "job a failed"),
        service("09:58:00", "other thing"),
    ]
    .concat();
    let mut own = log(&own);
    own.extend(log(&[
        ("09:59:00", "job b failed"),
        ("09:59:00", "other thing"),
    ]));
    let r = report("time-both", &[(AGENT, own), (SERVICE, near)], None);
    assert!(open(&r, "JOB-AFTER").is_empty());
    assert!(open(&r, "JOB-NEEDED").is_empty());
}

/// Whether Windows was restarted afterwards rests on the order as well.
#[test]
fn a_restart_two_clocks_do_not_place() {
    let at = |day: u32, hour: u32| {
        let day = chrono::NaiveDate::from_ymd_opt(2026, 12, day).unwrap();
        day.and_hms_opt(hour, 0, 0).unwrap()
    };
    let start = |day: u32, hour: u32| {
        let mut e = Event::new("evtx:system", "System.evtx", 1, "[EventID 12] x".into());
        (e.component, e.thread) = ("Microsoft-Windows-Kernel-General".into(), "12".into());
        (e.local, e.utc) = (Some(at(day, hour)), Some(at(day, hour).and_utc()));
        (e.offset_min, e.tz) = (Some(0), TzBasis::Explicit);
        e
    };
    let asked = |tz: TzBasis| {
        let mut e = Event::new("appworkload", AGENT, 1, "[Win32App] lpExitCode 3010".into());
        (e.local, e.utc, e.tz) = (Some(at(20, 10)), Some(at(20, 10).and_utc()), tz);
        e
    };
    use TzBasis::{Unknown, User};
    for (tz, starts, words, want) in [
        (Unknown, vec![(20, 12)], "The restart took place", 1),
        (User, vec![(20, 12)], "The restart took place", 0),
        // one of them is certainly later
        (
            Unknown,
            vec![(20, 12), (21, 12)],
            "The restart took place",
            0,
        ),
        // a start that could be earlier than it looks, and a certain one
        (Unknown, vec![(20, 9), (22, 0)], "The restart took place", 0),
        (Unknown, vec![(19, 9), (20, 9)], "No restart after", 1),
        (User, vec![(19, 9), (20, 9)], "No restart after", 0),
        (Unknown, vec![(18, 9), (19, 9)], "No restart after", 0),
    ] {
        let mut events: Vec<Event> = starts.iter().map(|x| start(x.0, x.1)).collect();
        events.push(asked(tz));
        // the log goes on
        let mut end = start(23, 0);
        end.thread = "1".into();
        events.push(end);
        let (rules, _, hits) = analyze::judged(events, None);
        let h = hits.iter().find(|h| rules[h.rule].def.restart).unwrap();
        assert!(h.note.contains(words), "{starts:?}: {}", h.note);
        assert_eq!(h.open_order.len(), want, "{starts:?} {tz:?}");
    }
}

/// One sentence with both places, the same words everywhere, masked before it is cut;
/// severity, state and numbers are those of the rule.
#[test]
fn the_sentence_names_both_places_in_every_output() {
    let long = format!("Logs/Other/{}.log", "x".repeat(300));
    let files = [
        (
            AGENT,
            [
                agent("10:00:00", "job a failed"),
                agent("10:01:00", "job a failed"),
            ]
            .concat(),
        ),
        (long.as_str(), service("12:00:00", "job a done")),
    ];
    let r = report("sentence", &files, None);
    let known = report("sentence-tz", &files, Some(0));
    let f = &r.findings[0];
    let x = f.uncertain_order.as_ref().unwrap();
    assert_eq!((x.pairs, x.events), (2, [1, 2]));
    let head = "Which of these two entries came first is not certain, because the time zone of the first one is not known: AppWorkload.log:2 (2026-12-20 10:01:00 ?) and xxx";
    assert!(x.text.starts_with(head), "{}", x.text);
    let end = "xxx (2026-12-20 12:00:00 UTC+00:00); the same goes for 1 more pair.";
    assert!(x.text.ends_with(end), "{}", x.text);
    assert!(x.text.len() < 450, "{}", x.text);
    assert!(f.assessment.ends_with(&x.text));
    for (what, text) in [
        ("markdown", crate::render::markdown(&r)),
        ("html", crate::render::html(&r)),
        ("json", crate::report::to_json(&r)),
    ] {
        assert!(text.contains(&x.text), "{what}");
    }
    // the handoff lists what is open
    let early = [
        files[0].clone(),
        (SERVICE, service("09:00:00", "job a done")),
    ];
    let early = report("sentence-open", &early, None);
    let x = early.findings[0].uncertain_order.as_ref().unwrap();
    assert!(crate::render::llm(&early).contains(&x.text));
    let rated = |r: &Report| {
        let f = &r.findings[0];
        let s = &r.summary;
        let numbers = (s.blockers, s.warnings, s.context, s.active_warnings);
        let rated = (f.severity, f.standing, f.confidence, f.count, f.action);
        (rated, numbers, s.verdict.clone())
    };
    assert_eq!(rated(&r), rated(&known));

    // a name in the path of the file
    let dir = "Users/kim.example/AppData/x_kim.example.log";
    let files = [
        (
            AGENT,
            agent("10:00:00", "job a failed for C:\\Users\\kim.example\\x"),
        ),
        (dir, service("12:00:00", "job a done")),
    ];
    let r = report("sentence-mask", &files, None);
    let x = r.findings[0].uncertain_order.as_ref().unwrap();
    assert!(!x.text.contains("kim.example"), "{}", x.text);
}

/// An entry so many hours after the begin of 2026-12-20, on the clock of the device or in UTC.
fn entry(source: &str, file: &str, hour: u32, tz: TzBasis, text: &str) -> Event {
    let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
    let at = day.and_hms_opt(0, 0, 0).unwrap() + Duration::hours(hour.into());
    let mut e = Event::new(source, file, hour as usize, text.into());
    (e.local, e.utc, e.tz) = (Some(at), Some(at.and_utc()), tz);
    e
}

/// A restart in the middle of an installation: its start and its end, or the start
/// alone, on another clock than the start of Windows.
#[test]
fn a_restart_during_an_installation_on_two_clocks() {
    use TzBasis::{Explicit, Unknown, User};
    let app = "11111111-aaaa-4bbb-8ccc-000000000001";
    let boot = |hour: u32| {
        let mut e = entry(
            "evtx:system",
            "System.evtx",
            hour,
            Explicit,
            "[EventID 12] x",
        );
        (e.component, e.thread) = ("Microsoft-Windows-Kernel-General".into(), "12".into());
        e
    };
    let agent = |hour: u32| {
        let text = "Agent Started in OnStart";
        entry(
            "intunemanagementextension",
            "IntuneManagementExtension.log",
            hour,
            Unknown,
            text,
        )
    };
    for (name, tz, ends, starts, want) in [
        ("one", Unknown, false, vec![boot(11)], 1),
        ("one of --tz", User, false, vec![boot(11)], 0),
        // the agent started again on its own clock
        (
            "the agent as well",
            Unknown,
            false,
            vec![agent(12), boot(11)],
            0,
        ),
        // a second start, further away than a zone can be off
        ("two starts", Unknown, false, vec![boot(11), boot(30)], 0),
        (
            "two starts, both near",
            Unknown,
            false,
            vec![boot(11), boot(20)],
            1,
        ),
        ("both ends", Unknown, true, vec![boot(11)], 2),
        ("both ends, --tz", User, true, vec![boot(11)], 0),
        ("both ends, the agent", Unknown, true, vec![agent(11)], 0),
    ] {
        let log = |hour: u32, text: &str| {
            let mut e = entry("appworkload", AGENT, hour, tz, text);
            e.thread = "7".into();
            e
        };
        let start = format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {app} and version: 1.");
        let mut events = vec![
            log(9, &start),
            log(10, "[Win32App] Launch Win32AppInstaller in machine session"),
        ];
        if ends {
            events.push(log(13, "[Win32App] lpExitCode 1603"));
        }
        let times: Vec<_> = starts.iter().map(|e| (e.utc, e.file.clone())).collect();
        events.extend(starts);
        let (rules, events, hits) = analyze::judged(events, None);
        let of = |h: &&Hit| rules[h.rule].def.detector.as_deref() == Some("reboot_during_install");
        let found: Vec<&Hit> = hits.iter().filter(of).collect();
        assert_eq!(found.len(), 1, "{name}");
        assert_eq!(found[0].open_order.len(), want, "{name}");
        // the line of the evidence is a start, not another entry of that time
        let e = &events[found[0].events[1]];
        assert!(times.contains(&(e.utc, e.file.clone())), "{name}: {e:?}");
    }
}

/// An installation of Patch My PC that failed, and the check that finds the app.
#[test]
fn a_check_of_patch_my_pc_on_another_clock() {
    use TzBasis::{Explicit, Unknown};
    let mut events = vec![
        entry("patchmypc-scriptrunner", "Runner.log", 9, Unknown, "start"),
        entry("patchmypc-scriptrunner", "Runner.log", 10, Unknown, "end"),
        entry("patchmypc-check", "Check.log", 12, Unknown, "found"),
    ];
    let run = crate::pmpc::Run {
        failed: true,
        resolved: true,
        gone_after: true,
        end_event: 1,
        back_event: Some(2),
        ..Default::default()
    };
    let list = crate::pmpc::Pmpc {
        runs: vec![run],
        ..Default::default()
    };
    let rules = crate::rules::load(None).unwrap();
    let mut open = |tz: TzBasis| {
        events[2].tz = tz;
        let mut hits = Vec::new();
        analyze::pmpc_failures(&rules, &events, &list, false, &mut hits);
        assert_eq!(hits.len(), 1);
        hits.remove(0).open_order
    };
    assert_eq!(open(Unknown), []);
    assert_eq!(open(Explicit), [(1, 2)]);
}

/// Thousands of lines near each other: the closest pair is named, not each one held.
#[test]
fn needs_with_many_lines_on_two_clocks() {
    let many = |f: &dyn Fn(&str) -> Vec<u8>| -> Vec<u8> {
        (0..60).flat_map(|s| f(&format!("10:00:{s:02}"))).collect()
    };
    let files = [
        (AGENT, many(&|t| agent(t, "counts if"))),
        (SERVICE, many(&|t| service(t, "job a failed"))),
    ];
    let r = report("needs-many", &files, None);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "JOB-NEEDED")
        .unwrap();
    let x = f.uncertain_order.as_ref().unwrap();
    assert_eq!(x.pairs, 1);
    let place = |file: &str| x.text.contains(file) && x.text.matches("10:00:00").count() == 2;
    assert!(
        place("AppWorkload.log:1 (") && place("service.log:1 ("),
        "{}",
        x.text
    );
    // one that is certainly near is enough, also where another one is closer
    let more = ("Logs/Other/more.log", tool("10:30:00", "job b failed"));
    let files = [files[0].clone(), files[1].clone(), more];
    assert!(open(&report("needs-sure", &files, None), "JOB-NEEDED").is_empty());
}
