//! End-to-end tests over synthetic packages: unpack → ETL decode → rules →
//! explorer. All content is invented.

use crate::analyze::{self, Options};
use crate::etw::synth::{self, Builder};
use crate::etw::Guid;
use crate::explore;
use crate::model::GapKind;
use std::io::Write;
use std::path::PathBuf;

pub(crate) fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "norn-e2e-{}-{}-{}",
        name,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// The report as every test here wants it: without a contradiction (#126). Only
/// a test that provokes one calls `report::build` itself.
pub(crate) fn checked_report(a: &analyze::Analysis, masked: bool) -> crate::report::Report {
    let r = crate::report::build(a, masked);
    assert_eq!(crate::check::contradictions(&r), [], "masked: {masked}");
    assert_eq!(unnamed_results(&r), Vec::<String>::new());
    r
}

const REMEDIATION_FAILED: &str =
    r"remediation script exit code is [1-9]|post detection script result for \S+ is False";

/// How an entry names the result a rule calls confirmed. Written down apart from
/// the pattern of the rule, which may ask for less.
const RESULTS: &[(&str, &str)] = &[
    ("WIN32-EXIT-1618", r"\b1618\b"),
    ("WIN32-EXIT-1638", r"\b1638\b"),
    ("WIN32-EXIT-3010", r"\b3010\b"),
    ("WIN32-EXIT-1641", r"\b1641\b"),
    (
        "DISK-FULL",
        r"(?i)0x80070070|-2147024784|DISK_FULL|(not enough|insufficient) (disk )?space",
    ),
    (
        "DOWNLOAD-HASH-MISMATCH",
        r"(?i)\bhash\b.*(fail|did not pass|mismatch|match)|failed to verify (the )?hash",
    ),
    ("ENROLL-DEVICE-NOT-SUPPORTED", r"(?i)80180014|-2145910764"),
    (
        "ENROLL-ALREADY-ENROLLED",
        r"(?i)0x8018000A|-2145910774|0x8007064C|-2147023284",
    ),
    ("ESP-POLICY-PROVIDERS-TIMEOUT", r"TimedOut|Timed out"),
    (
        "WU-EVENT-INSTALL-FAILED",
        r"\[EventID 20\] .*errorCode=0x[0-9a-fA-F]{8}\b",
    ),
    ("WU-EVENT-APP-IN-USE", r"(?i)errorCode=0x80073d02"),
    (
        "HOTPATCH-MSI-C0000099",
        r"(?is)Hotpatching failed.*0xc0000099",
    ),
    (
        "MSI-NEWER-VERSION",
        r"(?i)newer version .*already installed",
    ),
    ("REMEDIATION-FAILED", REMEDIATION_FAILED),
    (
        "REMEDIATION-SCRIPT-ERROR",
        r"ParserError|failed to get exitcode",
    ),
    ("REMEDIATION-FAILED-BEFORE", REMEDIATION_FAILED),
    ("APP-REPEATED-INSTALL-FAILURE", r"lpExitCode 1603\b"),
    (
        "PMPC-INSTALL-FAILED",
        r"(?i)exit(ing with)? code( is)?: [1-9]",
    ),
    (
        "PMPC-INSTALL-FAILED-RESOLVED",
        r"(?i)exit(ing with)? code( is)?: [1-9]",
    ),
];

fn result_of(rule: &str) -> regex::Regex {
    let (_, re) = (RESULTS.iter().find(|(id, _)| *id == rule))
        .unwrap_or_else(|| panic!("{rule} is confirmed: which words name its result?"));
    regex::Regex::new(re).unwrap()
}

/// Confirmed findings without a line of evidence that names the result.
fn unnamed_results(r: &crate::report::Report) -> Vec<String> {
    (r.findings.iter())
        .filter(|f| f.confidence == crate::assess::Confidence::Confirmed)
        .filter(|f| {
            let result = result_of(&f.rule_id);
            !f.evidence.iter().any(|e| result.is_match(&e.text))
        })
        .map(|f| {
            let lines: Vec<&str> = f.evidence.iter().map(|e| e.text.as_str()).collect();
            format!("{}: {lines:#?}", f.rule_id)
        })
        .collect()
}

fn synthetic_etl() -> Vec<u8> {
    let mut b = Builder::new(1);
    let wu = Guid::parse("00000000-1111-2222-3333-555555555555").unwrap();
    let meta = synth::tl_meta("Agent", &[("Info", 1, None, None)]);
    for (ms, text) in [
        (100, "Exit code = 0x8024402C"),
        (200, "*FAILED* [80070032] Method failed [Example::Init:1]"),
        (300, "Total download size changed from 1 to 2"),
    ] {
        let ts = b.ts(ms);
        b.event(
            wu,
            0,
            0,
            4,
            ts,
            0,
            &[(12, synth::traits("WUTraceLogging")), (11, meta.clone())],
            &synth::w(text),
        );
    }
    // ConfigManager2 (public template): Result:u32, level error
    let cm = Guid::parse("2f94e1cc-a8c5-4fe7-a1c3-53d7bda8e73e").unwrap();
    let ts = b.ts(400);
    b.event(cm, 15, 0, 2, ts, 0, &[], &0x8600_0011u32.to_le_bytes());
    // a WPP record: only counted
    let wpp = Guid::parse("00000000-1111-2222-3333-666666666666").unwrap();
    let ts = b.ts(500);
    b.message(3, wpp, ts);
    b.finish()
}

pub(crate) fn zip_with(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut buf = std::io::Cursor::new(Vec::new());
    {
        let mut w = zip::ZipWriter::new(&mut buf);
        let opt = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (n, d) in entries {
            w.start_file(*n, opt).unwrap();
            w.write_all(d).unwrap();
        }
        w.finish().unwrap();
    }
    buf.into_inner()
}

#[test]
fn etl_in_zip_is_decoded_ruled_and_explorable() {
    let dir = tmp("in");
    let zip = zip_with(&[
        (
            "(82) FoldersFiles windir_logs_WindowsUpdate/WindowsUpdate.20260101.000000.001.1.etl",
            synthetic_etl(),
        ),
        (
            "(1) FoldersFiles x/Example.log",
            b"line one\nline two failed\n".to_vec(),
        ),
        (
            "(2) FoldersFiles x/picture.png",
            vec![0x89, b'P', b'N', b'G', 0, 0, 1, 2],
        ),
    ]);
    let input = dir.join("diag.zip");
    std::fs::write(&input, zip).unwrap();
    let keep = dir.join("unpacked");
    let a = analyze::run(&Options {
        inputs: vec![input],
        keep_extracted: Some(keep.clone()),
        ..Default::default()
    })
    .unwrap();

    // ETL decoded natively, status partial (one WPP record)
    let src = a.sources.iter().find(|s| s.kind == "etl").unwrap();
    assert_eq!(src.status.as_deref(), Some("partial"), "{}", src.note);
    assert!(src.note.contains("TraceLogging 3"), "{}", src.note);
    assert!(src.note.contains("WPP"), "{}", src.note);
    assert!(a.gaps.iter().any(|g| g
        .what
        .contains(" WPP events from 1 provider(s) in 1 ETL file(s)")));
    let ids: Vec<&str> = a
        .hits
        .iter()
        .map(|h| a.rules[h.rule].def.id.as_str())
        .collect();
    assert!(ids.contains(&"ETL-WU-SCAN-FAILED"), "{ids:?}");
    assert!(ids.contains(&"ETL-WU-FAILED-CALL"), "{ids:?}");
    assert!(ids.contains(&"ETL-CSP-COMMAND-FAILED"), "{ids:?}");
    let ev = a
        .events
        .iter()
        .find(|e| e.message.contains("Exit code"))
        .unwrap();
    assert_eq!(ev.source, "etl:windowsupdate");
    assert_eq!(
        ev.utc.unwrap().to_rfc3339(),
        "2026-01-01T00:00:00.100+00:00"
    );
    // WU style codes are normalized for the code database
    assert!(a.events.iter().any(|e| e.message.contains("[0x80070032]")));

    // tree with all files (incl. the irrelevant picture), written to the
    // --keep-extracted folder
    let png = a
        .tree
        .iter()
        .find(|t| t.path.ends_with("picture.png"))
        .unwrap();
    assert_eq!(png.kind, "other");
    assert!(png.content.disk().unwrap().exists());
    assert!(png.content.disk().unwrap().starts_with(&keep));
    assert!(a.spill.is_none());
    let items = explore::tree(&a, false);
    let etl_item = items.iter().find(|t| t.kind == "etl").unwrap();
    assert!(etl_item.warning > 0, "{etl_item:?}");

    // explorer: ETL file as decoded rows with marks; detail with findings and codes
    let v = explore::open(&a, etl_item.id, false).unwrap();
    assert_eq!(v.mode, "decoded");
    assert!(v.total >= 4, "{}", v.total);
    assert!(!v.marks.is_empty());
    let pos = v
        .rows
        .iter()
        .position(|r| r.text.contains("Exit code"))
        .unwrap();
    let d = explore::row_detail(&a, &v, pos, false).unwrap();
    assert!(d.findings.iter().any(|f| f.rule_id == "ETL-WU-SCAN-FAILED"));
    assert!(d
        .codes
        .iter()
        .any(|c| c.hex.eq_ignore_ascii_case("0x8024402C")));
    let hits = explore::search(&v, "download size");
    assert_eq!(hits.len(), 1);
    // text file view
    let log = items
        .iter()
        .find(|t| t.path.ends_with("Example.log"))
        .unwrap();
    let tv = explore::open(&a, log.id, false).unwrap();
    assert_eq!(tv.mode, "text");
    assert_eq!(tv.rows[1].line, 2);
    let other = items.iter().find(|t| t.kind == "other").unwrap();
    let pv = explore::open(&a, other.id, false).unwrap();
    assert_eq!(pv.mode, "binary");
    // jump from an event to its file and line
    let (id, line) = explore::locate_event(&a, ev.idx).unwrap();
    assert_eq!(id, etl_item.id);
    assert_eq!(line, ev.line);

    drop(a);
    // --keep-extracted: kept after the analysis
    assert!(keep.exists());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn archive_members_stay_in_memory() {
    let dir = tmp("inmem");
    let zip = zip_with(&[
        ("a/b.log", b"x failed\n".to_vec()),
        ("a/c.bin", vec![0u8, 1, 2, 3, 0, 0, 0, 9]),
        (
            "a/inner.zip",
            zip_with(&[("d.log", b"inner line\n".to_vec())]),
        ),
    ]);
    let zpath = dir.join("p.zip");
    std::fs::write(&zpath, zip).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![zpath],
        ..Default::default()
    })
    .unwrap();
    assert!(a.workdir.is_none());
    assert!(a.spill.is_none(), "no spill folder below the budget");
    assert_eq!(a.spilled, (0, 0));
    for t in &a.tree {
        assert!(t.content.in_memory(), "{} not in memory", t.path);
    }
    assert!(a.held > 0);
    // Explorer reads from memory, also the member of the nested archive
    let items = explore::tree(&a, false);
    let inner = items.iter().find(|t| t.path.ends_with("d.log")).unwrap();
    let v = explore::open(&a, inner.id, false).unwrap();
    assert_eq!(v.mode, "text");
    assert_eq!(v.rows[0].text, "inner line");
    let bin = items.iter().find(|t| t.path.ends_with("c.bin")).unwrap();
    assert_eq!(explore::open(&a, bin.id, false).unwrap().mode, "binary");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn cli_mode_keeps_no_contents() {
    let dir = tmp("nocontent");
    let zip = zip_with(&[("a/b.log", b"x failed\n".to_vec()), ("a/c.bin", vec![1, 2])]);
    let zpath = dir.join("p.zip");
    std::fs::write(&zpath, zip).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![zpath],
        extract: false,
        ..Default::default()
    })
    .unwrap();
    assert!(a.spill.is_none());
    assert_eq!(a.held, 0);
    assert!(a.tree.iter().all(|t| !t.content.in_memory()));
    // the analysis itself still sees the log
    assert!(a.events.iter().any(|e| e.message.contains("x failed")));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn spill_folder_beyond_budget_is_removed() {
    let dir = tmp("spill");
    let input = dir.join("Example.log");
    std::fs::write(&input, "hello\n").unwrap();
    let zip = zip_with(&[("a/b.log", b"x failed\n".to_vec())]);
    let zpath = dir.join("p.zip");
    std::fs::write(&zpath, zip).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![zpath, input],
        mem_limit_mb: 0,
        ..Default::default()
    })
    .unwrap();
    let wd = a.spill.as_ref().unwrap().path.clone();
    assert!(wd.exists());
    let member = wd.join("p.zip").join("a").join("b.log");
    assert!(member.exists());
    assert_eq!(a.spilled.0, 1);
    let t = a.tree.iter().find(|t| t.path.ends_with("b.log")).unwrap();
    assert_eq!(t.content.disk(), Some(member.as_path()));
    let items = explore::tree(&a, false);
    let it = items.iter().find(|t| t.path.ends_with("b.log")).unwrap();
    assert_eq!(
        explore::open(&a, it.id, false).unwrap().rows[0].text,
        "x failed"
    );
    drop(a);
    assert!(!wd.exists(), "spill folder must be removed");
    // the input folder itself is untouched
    assert!(dir.join("Example.log").exists());
    std::fs::remove_dir_all(&dir).ok();
}

/// A file beyond the budget is on disk only until it is parsed (#125).
#[test]
fn files_beyond_the_budget_are_not_held_in_memory() {
    let dir = tmp("budget");
    let (folder, zpath) = (dir.join("in"), dir.join("p.zip"));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("c.log"), [b'c'; 300]).unwrap();
    std::fs::write(folder.join("d.log"), [b'd'; 300]).unwrap();
    std::fs::write(folder.join("e.log"), [b'e'; 401]).unwrap();
    std::fs::write(folder.join("f.log"), [b'f'; 600]).unwrap();
    let small = zip_with(&[("b.log", vec![b'b'; 300])]);
    let zip = zip_with(&[("a.log", vec![b'a'; 600]), ("small.zip", small)]);
    std::fs::write(&zpath, zip).unwrap();
    let limits = crate::input::MemLimits {
        total: 1300,
        file: 500,
    };
    let collect = |keep: Option<crate::input::WorkDir>, contents: bool| {
        let inputs = [zpath.clone(), folder.clone()];
        let b = crate::input::collect_into(&inputs, true, keep, contents, limits, None).unwrap();
        let of = |f: &crate::input::BundleFile| {
            let name = f.path.rsplit('/').next().unwrap().to_string();
            (name, f.content.in_memory())
        };
        let list: Vec<_> = b.files.iter().map(of).collect();
        (b, list)
    };
    // a and f are too large for one file, e does not fit any more
    let in_memory = ["b.log", "c.log", "d.log"];
    let list: Vec<_> = ["a.log", "b.log", "c.log", "d.log", "e.log", "f.log"]
        .map(|n| (n.to_string(), in_memory.contains(&n)))
        .into();
    // the window: the copy of the Explorer is the one the parsers read
    let (b, found) = collect(None, true);
    assert_eq!(found, list);
    assert_eq!((b.held, b.waiting, b.spilled), (300, 600, (1, 600)));
    assert!(b.files[0].content.disk().is_some());
    assert!(b.files[0]
        .content
        .bytes()
        .unwrap()
        .iter()
        .all(|x| *x == b'a'));
    // --keep-extracted: everything is on disk, the small one waits in memory
    let keep = crate::input::WorkDir::keep_at(&dir.join("keep")).unwrap();
    let (b, found) = collect(Some(keep), false);
    assert_eq!(found, list);
    assert_eq!((b.held, b.waiting), (0, 900));
    // the command line writes nothing to disk: the large one waits deflated
    let (b, found) = collect(None, false);
    assert_eq!(found, list);
    assert!(b.spill.is_none());
    assert_eq!((b.held, b.waiting), (0, 900));
    let crate::input::Content::Packed(packed, 600) = &b.files[0].content else {
        panic!("{:?}", b.files[0].content);
    };
    assert!(packed.len() < 100);
    assert!(b.files[0].content.bytes().unwrap()[..] == [b'a'; 600]);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn the_budget_does_not_change_the_result() {
    let dir = tmp("budget-same");
    let zip = dir.join("s.zip");
    crate::sample::generate(&zip, 2).unwrap();
    let result = |mem_limit_mb: u64, extract: bool| {
        let a = analyze::run(&Options {
            inputs: vec![zip.clone()],
            mem_limit_mb,
            extract,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(a.held == 0, mem_limit_mb == 0 || !extract);
        let mut r = crate::report::build(&a, false);
        r.summary.duration_ms = 0;
        r.generated_utc = String::new();
        crate::report::to_json(&r)
    };
    let whole = result(512, true);
    assert!(result(0, true) == whole);
    assert!(result(0, false) == whole && result(512, false) == whole);
    std::fs::remove_dir_all(&dir).ok();
}

/// What is gone from disk before it is parsed is named, never left out in
/// silence: a gap, and the head when nothing else was read (#125).
#[test]
fn a_file_lost_before_it_is_parsed_is_named() {
    for name in ["lost-9c41.log", "lost-9c41.etl"] {
        let dir = tmp(&format!("lost-{}", &name[10..]));
        let zpath = dir.join("p.zip");
        let zip = zip_with(&[(name, b"2026-12-20 10:00:00 Error x\n".to_vec())]);
        std::fs::write(&zpath, zip).unwrap();
        // it is there again when the parsers begin: a trace stays lost all the
        // same, as its schemas are missing
        let etl = name.ends_with(".etl");
        let remove = move |p: crate::progress::Step| {
            let back = etl && p.phase == "parse" && p.done == 0;
            if p.phase != "schemas" && !back {
                return;
            }
            let own = format!("norn-trace-{}-", std::process::id());
            let spill = std::fs::read_dir(std::env::temp_dir()).unwrap().flatten();
            for d in spill.filter(|d| d.file_name().to_string_lossy().starts_with(&own)) {
                let (from, to) = (d.path().join("p.zip").join(name), d.path().join("gone"));
                let (from, to) = if back { (to, from) } else { (from, to) };
                std::fs::rename(from, to).ok();
            }
        };
        let a = analyze::run(&Options {
            inputs: vec![zpath],
            mem_limit_mb: 0,
            progress: Some(crate::progress::Progress::new(remove)),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(a.spilled.0, 1);
        let r = crate::report::build(&a, true);
        let gap = r.gaps.iter().find(|g| g.what.ends_with(name)).unwrap();
        assert!(gap.why.starts_with("unreadable: "), "{}", gap.why);
        assert_eq!(gap.impact, "content is missing from the analysis");
        assert!(!r.summary.analysed);
        assert!(r.summary.not_analysed[0].reason.contains(name));
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// A file of a folder that is read when it is its turn may be another one by
/// then: what was cut off is a gap that counts, what was added is named (#125).
#[test]
fn a_file_that_changes_before_it_is_parsed_is_named() {
    let line = "2026-12-20 10:00:00 Error x\n";
    for (now, kind) in [
        (line.to_string(), GapKind::Damaged),
        (String::new(), GapKind::Damaged),
        (line.repeat(9), GapKind::Other),
    ] {
        let dir = tmp(&format!("changed-{}", now.len()));
        let log = dir.join("live.log");
        std::fs::write(&log, line.repeat(3)).unwrap();
        let (path, text) = (log.clone(), now.clone());
        let write = move |p: crate::progress::Step| {
            if p.phase == "schemas" {
                std::fs::write(&path, &text).unwrap();
            }
        };
        let a = analyze::run(&Options {
            inputs: vec![dir.clone()],
            mem_limit_mb: 0,
            progress: Some(crate::progress::Progress::new(write)),
            ..Default::default()
        })
        .unwrap();
        let r = crate::report::build(&a, true);
        let gap = r.gaps.iter().find(|g| g.what == "live.log").unwrap();
        assert_eq!(gap.kind, kind, "{gap:?}");
        let sizes = format!("{} bytes, {} when", now.len(), 3 * line.len());
        assert!(gap.why.contains(&sizes), "{}", gap.why);
        assert_eq!(a.events.is_empty(), now.is_empty());
        assert_eq!(r.summary.analysed, !now.is_empty());
        if now.is_empty() {
            let why = &r.summary.not_analysed[0].reason;
            assert!(why.contains("cut short"), "{why}");
        } else {
            let cut = usize::from(kind == GapKind::Damaged);
            assert_eq!(r.summary.incomplete_files, cut);
            // before the head says that there is nothing (#69)
            let part =
                "1 file in the package could not be read completely, see the gaps. No blockers";
            assert_eq!(
                r.summary.verdict.starts_with(part),
                cut == 1,
                "{}",
                r.summary.verdict
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}

/// Where a file waits for the parsers changes nothing about its secrets: held,
/// spilled or deflated, neither the report nor the Explorer shows one (#125).
#[test]
fn a_secret_is_masked_wherever_the_file_waits() {
    let dir = tmp("budget-secret");
    let zpath = dir.join("p.zip");
    let value = ["Winter", "sonne", "42x"].concat();
    let log = format!("2026-12-20 10:00:00 Error login failed, password={value}\n");
    let clean = b"2026-12-20 10:00:01 Error x\n".to_vec();
    let zip = zip_with(&[
        ("a.log", clean.clone()),
        ("b.log", log.into_bytes()),
        ("c.log", clean),
    ]);
    std::fs::write(&zpath, zip).unwrap();
    for (mem_limit_mb, extract) in [(512, true), (0, true), (512, false), (0, false)] {
        let a = analyze::run(&Options {
            inputs: vec![zpath.clone()],
            mem_limit_mb,
            extract,
            ..Default::default()
        })
        .unwrap();
        // only bytes in memory are known to be the ones that were looked at
        let held = extract && mem_limit_mb > 0;
        assert_eq!(a.no_secrets, [held, false, held]);
        let r = crate::report::build(&a, true);
        assert_eq!(r.secrets.iter().map(|s| s.1).sum::<usize>(), 1);
        let json = crate::report::to_json(&r);
        assert!(json.contains("login failed") && !json.contains(&value));
        if extract {
            let view = explore::open(&a, 1, true).unwrap();
            assert!(view.rows[0].text.contains("<redacted:"));
            assert!(!view.rows[0].text.contains(&value));
        }
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// Two members whose names differ in case only are one file on Windows: each
/// needs a name of its own in the spill folder, as the parsers read it there.
#[test]
fn members_that_differ_in_case_do_not_overwrite_each_other() {
    let dir = tmp("case");
    let zpath = dir.join("p.zip");
    let zip = zip_with(&[
        ("Logs/Tool.log", b"one\n".to_vec()),
        ("logs/tool.LOG", b"two\n".to_vec()),
        ("Logs/T\u{dc}R.log", b"three\n".to_vec()),
        ("Logs/t\u{fc}r.log", b"four\n".to_vec()),
    ]);
    std::fs::write(&zpath, zip).unwrap();
    let limits = crate::input::MemLimits::from_total_mb(0);
    let b = crate::input::collect_into(&[zpath], true, None, true, limits, None).unwrap();
    let mut on_disk = std::collections::HashSet::new();
    for f in &b.files {
        let p = f.content.disk().unwrap().to_string_lossy().to_lowercase();
        assert!(on_disk.insert(p), "{}", f.path);
    }
    let text = |i: usize| b.files[i].content.bytes().unwrap().to_vec();
    assert_eq!([text(0), text(1)], [b"one\n", b"two\n"]);
    assert_eq!(on_disk.len(), 4);
    drop(b);
    std::fs::remove_dir_all(&dir).ok();
}

/// The spill folder holds logs of a device: nobody else on the machine reads
/// it, and it goes with an analysis that fails.
#[cfg(unix)]
#[test]
fn the_spill_folder_is_private_and_goes_after_an_error() {
    use std::os::unix::fs::PermissionsExt;
    let w = crate::input::WorkDir::temp().unwrap();
    let mode = std::fs::metadata(&w.path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o700);
    drop(w);

    let dir = tmp("spill-error");
    let zpath = dir.join("p.zip");
    std::fs::write(&zpath, zip_with(&[("a.log", b"x failed\n".to_vec())])).unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let list = seen.clone();
    let look = move |p: crate::progress::Step| {
        if p.phase == "schemas" {
            let own = format!("norn-trace-{}-", std::process::id());
            let all = std::fs::read_dir(std::env::temp_dir()).unwrap().flatten();
            let mine = all.filter(|d| d.file_name().to_string_lossy().starts_with(&own));
            let mine = mine.map(|d| d.path().join("p.zip/a.log"));
            list.lock().unwrap().extend(mine.filter(|p| p.exists()));
        }
    };
    let res = analyze::run(&Options {
        inputs: vec![zpath],
        mem_limit_mb: 0,
        names: vec![dir.join("no-such-names.json")],
        progress: Some(crate::progress::Progress::new(look)),
        ..Default::default()
    });
    assert!(res.is_err());
    let seen = seen.lock().unwrap();
    assert!(!seen.is_empty());
    // others of this name may belong to a test that still runs
    let left = || seen.iter().filter(|p| p.exists()).count();
    for _ in 0..100 {
        if left() == 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    assert_eq!(left(), 0);
    std::fs::remove_dir_all(&dir).ok();
}

/// A member that cannot be written to disk is parsed all the same.
#[test]
fn a_member_that_cannot_be_written_is_still_parsed() {
    let dir = tmp("no-room");
    let zpath = dir.join("p.zip");
    // the first member stands where the second one needs a folder
    let zip = zip_with(&[("a", b"x".to_vec()), ("a/b.log", b"x failed\n".to_vec())]);
    std::fs::write(&zpath, zip).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![zpath],
        mem_limit_mb: 0,
        ..Default::default()
    })
    .unwrap();
    assert!(a.events.iter().any(|e| e.message.contains("x failed")));
    assert!((a.gaps.iter()).any(|g| g.what.contains("while writing to the spill folder")));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn stale_spill_folders_are_swept() {
    let base = tmp("sweep");
    // pid 4000000000 does not exist
    let stale = base.join("norn-trace-4000000000-abc0");
    std::fs::create_dir_all(stale.join("x")).unwrap();
    std::fs::write(stale.join(".norn-trace-workdir"), "m").unwrap();
    // without marker: never touched
    let foreign = base.join("norn-trace-foreign");
    std::fs::create_dir_all(&foreign).unwrap();
    // folder of this (running) process: kept
    let own = base.join(format!("norn-trace-{}-abc1", std::process::id()));
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join(".norn-trace-workdir"), "m").unwrap();
    let other = base.join("something-else");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join(".norn-trace-workdir"), "m").unwrap();
    // too young: kept
    assert_eq!(
        crate::input::sweep_stale(&base, std::time::Duration::from_secs(3600)),
        0
    );
    assert!(stale.exists());
    assert_eq!(
        crate::input::sweep_stale(&base, std::time::Duration::ZERO),
        1
    );
    assert!(!stale.exists());
    assert!(foreign.exists());
    assert!(other.exists());
    assert!(own.exists());
    std::fs::remove_dir_all(&base).ok();
}

#[test]
fn keep_extracted_refuses_non_empty_folder() {
    let dir = tmp("nonempty");
    std::fs::write(dir.join("x.txt"), "x").unwrap();
    let input = dir.join("x.txt");
    let err = analyze::run(&Options {
        inputs: vec![input],
        keep_extracted: Some(dir.clone()),
        ..Default::default()
    })
    .err()
    .unwrap();
    assert!(err.contains("not empty"), "{err}");
    assert!(dir.join("x.txt").exists());
    std::fs::remove_dir_all(&dir).ok();
}

/// A schema that stands in one trace names the events of another one.
#[test]
fn a_schema_embedded_in_one_trace_counts_for_all() {
    let prov = Guid::parse("00000000-1111-2222-3333-444444444446").unwrap();
    let event = |b: &mut Builder| {
        let ts = b.ts(10);
        b.event(prov, 404, 0, 2, ts, 0, &[], &synth::w("Server unreachable"));
    };
    let mut plain = Builder::new(1);
    event(&mut plain);
    let mut with_schema = Builder::new(1);
    let ts = with_schema.ts(0);
    let blob = synth::tei(
        prov,
        404,
        0,
        "Contoso-Enrollment",
        "Enroll",
        "Enrollment failed: %1",
        &[("Message", 1, 1)],
    );
    with_schema.classic(crate::etw::tdh::EVENT_METADATA_GUID, 32, ts, &blob);
    event(&mut with_schema);
    let dir = tmp("schemas");
    // the file that needs it is read first
    let inputs = [("a.etl", plain), ("b.etl", with_schema)].map(|(name, b)| {
        let p = dir.join(name);
        std::fs::write(&p, b.finish()).unwrap();
        p
    });
    let a = analyze::run(&Options {
        inputs: inputs.to_vec(),
        ..Default::default()
    })
    .unwrap();
    for file in ["a.etl", "b.etl"] {
        let named = (a.events.iter())
            .filter(|e| e.file.ends_with(file))
            .any(|e| e.message.contains("Enrollment failed: Server unreachable"));
        assert!(named, "{file}");
    }
    drop(a);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn no_etl_leaves_a_gap() {
    let dir = tmp("noetl");
    let input = dir.join("WindowsUpdate.1.etl");
    std::fs::write(&input, synthetic_etl()).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        etl: false,
        ..Default::default()
    })
    .unwrap();
    assert!(a.gaps.iter().any(|g| g.why.contains("--no-etl")));
    drop(a);
    std::fs::remove_dir_all(&dir).ok();
}

/// Enum and flag fields of the synthetic sample render as `Name (raw)` and
/// `A|B (0x..)` in the Explorer (acceptance item of TSK-351, no Windows needed).
#[test]
fn sample_enum_and_flag_fields_are_named() {
    let dir = tmp("sample");
    let p = dir.join("sample.zip");
    crate::sample::generate(&p, 2).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    let id = a
        .tree
        .iter()
        .position(|t| t.path.ends_with("SampleTrace.etl"))
        .expect("etl member");
    let v = explore::open(&a, id, true).unwrap();
    let text: Vec<&str> = v.rows.iter().map(|r| r.text.as_str()).collect();
    assert!(
        text.iter()
            .any(|t| t.contains("ShutdownRequired|RebootRequired (0x6)")),
        "bit map not named: {:?}",
        &text[..text.len().min(3)]
    );
    assert!(
        text.iter().any(|t| t.contains("DeviceAuth (2)")),
        "value map not named: {:?}",
        &text[..text.len().min(3)]
    );
    // the findings of the synthetic logs fire
    assert!(a
        .hits
        .iter()
        .any(|h| a.rules[h.rule].def.id == "WIN32-EXIT-1603"));
    drop(a);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The coordinates bar: host name, OS, IDs and user come from dsregcmd,
/// msinfo32 and the enrollment registry of the sample; masking hides the
/// identifying values but keeps OS, build and period.
#[test]
fn sample_coordinates_and_masking() {
    use crate::sample::*;
    let dir = tmp("coords");
    let p = dir.join("sample.zip");
    crate::sample::generate(&p, 2).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    let plain = checked_report(&a, false);
    let get = |r: &crate::report::Report, k: &str| {
        r.coords
            .iter()
            .find(|c| c.key == k)
            .map(|c| c.value.clone())
            .unwrap_or_default()
    };
    assert_eq!(get(&plain, "host"), SAMPLE_HOST);
    assert_eq!(
        get(&plain, "fqdn"),
        format!("{SAMPLE_HOST}.{SAMPLE_DOMAIN}")
    );
    assert_eq!(get(&plain, "os"), "Microsoft Windows 11 Enterprise");
    assert_eq!(get(&plain, "build"), "10.0.26100");
    assert_eq!(get(&plain, "upn"), SAMPLE_UPN);
    assert_eq!(get(&plain, "tenant_id"), SAMPLE_TENANT_ID);
    assert_eq!(get(&plain, "entra_device_id"), SAMPLE_DEVICE_ID);
    assert_eq!(get(&plain, "intune_device_id"), SAMPLE_INTUNE_ID);
    assert_eq!(get(&plain, "join"), "Entra joined");
    assert_eq!(get(&plain, "package"), "sample.zip");
    assert!(get(&plain, "first").starts_with("2026-12-"));
    assert!(get(&plain, "last") >= get(&plain, "first"));

    let masked = checked_report(&a, true);
    for k in [
        "host",
        "fqdn",
        "upn",
        "tenant",
        "tenant_id",
        "entra_device_id",
        "intune_device_id",
    ] {
        let v = get(&masked, k);
        assert!(
            v.starts_with('<') && v.ends_with('>'),
            "{k} not masked: {v}"
        );
    }
    assert_eq!(get(&masked, "os"), get(&plain, "os"));
    assert_eq!(get(&masked, "first"), get(&plain, "first"));
    // same value, same placeholder as in the rest of the report
    let json = crate::report::to_json(&masked);
    assert!(!json.contains(SAMPLE_HOST) && !json.contains(SAMPLE_UPN));
    assert!(!json.contains(SAMPLE_DEVICE_ID) && !json.contains(SAMPLE_INTUNE_ID));
    // the analysis keeps the real values (copy buttons of the window use them
    // with Mask on), same keys and order as the masked report
    let real: Vec<(&str, &str)> = a
        .coords
        .iter()
        .map(|c| (c.key.as_str(), c.value.as_str()))
        .collect();
    assert!(real.contains(&("host", SAMPLE_HOST)) && real.contains(&("upn", SAMPLE_UPN)));
    let keys =
        |r: &crate::report::Report| r.coords.iter().map(|c| c.key.clone()).collect::<Vec<_>>();
    assert_eq!(
        keys(&masked),
        a.coords.iter().map(|c| c.key.clone()).collect::<Vec<_>>()
    );
    drop(a);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The Event Logs view reads every record of an evtx file, not only the ones
/// the analysis keeps. Without a synthetic evtx writer this checks the empty
/// case and the error path.
#[test]
fn eventlog_collect_without_evtx_is_empty() {
    let dir = tmp("evl");
    let p = dir.join("sample.zip");
    crate::sample::generate(&p, 1).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    let l = crate::eventlog::collect(&a);
    assert_eq!((l.records.len(), l.files, l.errors), (0, 0, 0));
    let mut out = crate::eventlog::EventLogs::default();
    crate::eventlog::read_file(b"not an evtx file", 0, "x.evtx", &mut out);
    assert_eq!(out.errors, 1);
    drop(a);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Snapshot of the source fields of the JSON report (gen-sample package,
/// masked). `NORN_UPDATE_SNAPSHOTS=1 cargo test` rewrites the file.
const SOURCES_SNAPSHOT: &str = "src/snapshots/report_sources_masked.json";

fn sources_view(r: &crate::report::Report) -> serde_json::Value {
    let findings: Vec<serde_json::Value> = r
        .findings
        .iter()
        .filter(|f| f.subject.is_none())
        .map(|f| {
            serde_json::json!({
                "rule_id": f.rule_id,
                "count": f.count,
                "sources": f.sources,
                "evidence": f.evidence.iter().map(|e| &e.source).collect::<Vec<_>>(),
            })
        })
        .collect();
    // clusters with the same count come in no fixed order: sort for the snapshot
    let mut clusters: Vec<&crate::report::ClusterOut> = r.clusters.iter().collect();
    clusters.sort_by(|x, y| {
        (&x.example.source.path, &x.pattern).cmp(&(&y.example.source.path, &y.pattern))
    });
    let clusters: Vec<serde_json::Value> = clusters
        .iter()
        .map(|c| serde_json::json!({ "pattern": c.pattern, "source": c.example.source }))
        .collect();
    serde_json::json!({ "findings": findings, "clusters": clusters })
}

/// Every finding names its sources (file, line, time), grouped per file;
/// with Mask on the folders are masked and the file names stay readable.
#[test]
fn findings_name_their_sources_masked_and_unmasked() {
    use crate::sample;
    let dir = tmp("sources");
    // like a real package name: "DiagLogs-<host>-<date>.zip"
    let zip = dir.join(format!("DiagLogs-{}-20261217.zip", sample::SAMPLE_HOST));
    sample::generate(&zip, 2).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![zip],
        ..Default::default()
    })
    .unwrap();

    // unmasked: the real paths, grouped per file
    let r = checked_report(&a, false);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "WIN32-EXIT-1603" && f.subject.is_none())
        .expect("1603 without subject");
    let names: Vec<&str> = f.sources.iter().map(|s| s.name.as_str()).collect();
    assert!(
        names.contains(&"IntuneManagementExtension.log"),
        "{names:?}"
    );
    assert!(names.contains(&"AgentExecutor.log"), "{names:?}");
    assert!(names.contains(&"MSI4f2a1.LOG"), "{names:?}");
    assert_eq!(
        f.sources.iter().map(|s| s.count).sum::<usize>(),
        f.sources
            .iter()
            .map(|s| s.count)
            .sum::<usize>()
            .max(f.evidence.len())
    );
    let agent = f
        .sources
        .iter()
        .find(|s| s.name == "AgentExecutor.log")
        .unwrap();
    assert_eq!(
        agent.path,
        format!(
            "DiagLogs-{}-20261217.zip/(71) FoldersFiles Enrollments_{}/AgentExecutor.log",
            sample::SAMPLE_HOST,
            sample::SAMPLE_TENANT_ID
        )
    );
    assert_eq!((agent.kind.as_str(), agent.unit.as_str()), ("log", "line"));
    assert_eq!(agent.lines, vec![1]);
    for e in &f.evidence {
        assert_eq!(e.source.lines, vec![e.line]);
        assert_eq!(e.source.path, e.file);
    }
    let json = crate::report::to_json(&r);
    assert!(json.contains("\"sources\": ["));
    assert!(json.contains("\"source\": {"));

    // masked: no host, user or tenant in any path or source field
    let r = checked_report(&a, true);
    let json = crate::report::to_json(&r);
    for leak in [
        sample::SAMPLE_HOST,
        sample::SAMPLE_TENANT_ID,
        sample::SAMPLE_USER,
        sample::SAMPLE_UPN,
    ] {
        assert!(!json.contains(leak), "{leak} in the masked report");
    }
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "WIN32-EXIT-1603" && f.subject.is_none())
        .unwrap();
    let msi = f.sources.iter().find(|s| s.name == "MSI4f2a1.LOG").unwrap();
    assert!(
        msi.path.starts_with("DiagLogs-<host-")
            && msi
                .path
                .contains("-20261217.zip/(66) FoldersFiles Users_<user-")
            && msi.path.ends_with(">_AppData_Local_Temp/MSI4f2a1.LOG"),
        "{}",
        msi.path
    );
    assert_eq!(msi.label, "MSI4f2a1.LOG");
    // the markdown report names the sources too
    let md = crate::render::markdown(&r);
    assert!(md.contains("**Sources:** "), "{md}");
    assert!(md.contains("[AgentExecutor.log:1]"));
    let html = crate::render::html(&r);
    assert!(html.contains("<span class=\"src log\" title=\"DiagLogs-&lt;host-"));

    // snapshot of the source fields
    let view = serde_json::to_string_pretty(&sources_view(&r)).unwrap() + "\n";
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(SOURCES_SNAPSHOT);
    if std::env::var_os("NORN_UPDATE_SNAPSHOTS").is_some() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, &view).unwrap();
    }
    // a Windows checkout may turn LF into CRLF; compare the text, not the line endings
    let want = std::fs::read_to_string(&path)
        .unwrap_or_default()
        .replace("\r\n", "\n");
    assert!(
        want == view,
        "snapshot {SOURCES_SNAPSHOT} differs (NORN_UPDATE_SNAPSHOTS=1 to rewrite):\n{view}"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Event log and ETL events: channel and provider in the source label.
#[test]
fn origin_names_channel_and_provider() {
    let dir = tmp("origin");
    let zip = zip_with(&[(
        "(82) FoldersFiles windir_logs_WindowsUpdate/WindowsUpdate.20260101.000000.001.1.etl",
        synthetic_etl(),
    )]);
    let input = dir.join("diag.zip");
    std::fs::write(&input, zip).unwrap();
    let mut a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let f = r
        .findings
        .iter()
        .find(|f| f.rule_id == "ETL-WU-SCAN-FAILED")
        .unwrap();
    let s = &f.sources[0];
    assert_eq!((s.kind.as_str(), s.unit.as_str()), ("etl", "event"));
    assert_eq!(s.name, "WindowsUpdate.20260101.000000.001.1.etl");
    let provider = s.provider.as_deref().expect("ETW provider");
    assert_eq!(s.label, format!("{} · {provider}", s.name));
    assert!(s.channel.is_none());

    // an evtx event (no synthetic evtx writer: the event is rewritten in place)
    let i = f.evidence[0].event;
    {
        let e = &mut a.events[i];
        e.file = "diag.zip/(12) Events Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx".into();
        e.source =
            "evtx:Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into();
        e.channel =
            "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin".into();
        e.component = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider".into();
        e.line = 4711;
    }
    let o = crate::report::origin(&a, i, true);
    assert_eq!(o.kind, "evtx");
    assert_eq!(o.unit, "record");
    assert_eq!(
        o.label,
        "Event log: Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin"
    );
    assert_eq!(
        o.provider.as_deref(),
        Some("Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider")
    );
    assert_eq!(o.lines, vec![4711]);
    assert_eq!(
        crate::render::evidence_loc(&o),
        "Event log: Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin #4711"
    );
    assert_eq!(
        crate::report::origin_text(&o),
        "Event log: Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Admin (record 4711)"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Every leak case of the 0.5.2 review in one package (synthetic values only):
/// with Mask on, none of the planted values may reach JSON, HTML, Markdown,
/// the explorer tree or the file view.
#[test]
fn review_leak_cases_never_reach_masked_output() {
    let agent = |n: usize| {
        format!(
            "<![LOG[[Win32App] lpExitCode 1603]LOG]!><time=\"00:0{n}:00.0000000+000\" date=\"12-01-2026\" component=\"AgentExecutor\" context=\"\" type=\"3\" thread=\"7\" file=\"\">\r\n"
        )
        .into_bytes()
    };
    let text = "<![LOG[[Win32App] lpExitCode 1603 user C:\\Users\\kkuser\\x computername: KKHOST-1 \\\\\\\\fsjson01\\\\dept$ and path:\\\\fscolon01\\dept2$ copy \\\\fs01\\homes$\\amuster\\x.log]LOG]!><time=\"00:01:00.0000000+000\" date=\"12-01-2026\" component=\"AgentExecutor\" context=\"\" type=\"3\" thread=\"7\" file=\"\">\r\n";
    let msi = "=== Verbose logging started: 12/01/2026  00:05:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nMSI (s) (A8:BC) [00:05:01:000]: Product: Sample Tool -- Installation failed.\r\nMSI (s) (A8:BC) [00:05:01:010]: Windows Installer installed the product. Product Name: Sample Tool. Product Version: 1.0.0. Installation success or error status: 1603.\r\n";
    let names = [
        "(66) FoldersFiles Users_erika_beispiel_AppData_Local_Temp/a1.log",
        "(67) FoldersFiles Users_Erika Beispiel_AppData_Local_Temp/a2.log",
        "(68) FoldersFiles C_Users_ERIKAB~1_AppData/a3.log",
        "(69) FoldersFiles Users_zzuser_OneDrive - Zetacorp AG_Documents/a4.log",
        "Users/Otto Normal/AppData/a5.log",
        "share/homes/qquser/a6.log",
        "(70) FoldersFiles ProgramData_ZZHOST-777_Logs/a7.log",
        "(71) FoldersFiles x/MSI_ZZHOST-888_wwuser.log",
        "(72) FoldersFiles x/setup_11111111-2222-4333-8444-555555555555.log",
        "(73) FoldersFiles x/vvuser@zetacorp.example.log",
        "(74) FoldersFiles x/\"><img src=x onerror=alert(1)>.log",
        "(75) FoldersFiles documents and settings_yyuser_temp/a8.log",
        "(76) FoldersFiles x/intra.zetacorp.example/a9.log",
        "(1) FoldersFiles x/kkuser_install.log",
        "(2) FoldersFiles kkuser/b.log",
        "(3) FoldersFiles KKHOST-1/c.log",
        "(4) FoldersFiles x_99999999-2222-4333-8444-555555555555/d.log",
        "(5) FoldersFiles x/KKHOST-1_setup.log",
    ];
    let mut entries: Vec<(&str, Vec<u8>)> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            (
                *n,
                if i >= 13 {
                    text.as_bytes().to_vec()
                } else {
                    agent(i % 9)
                },
            )
        })
        .collect();
    entries.push((
        "(77) FoldersFiles x/ZZHOST-999_uuuser_install.LOG",
        msi.as_bytes().to_vec(),
    ));
    let dir = tmp("leaks");
    let zip = dir.join("DiagLogs-ZZHOST-555-20261217.zip");
    std::fs::write(&zip, zip_with(&entries)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![zip],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let mut outputs = vec![
        ("json", crate::report::to_json(&r)),
        ("html", crate::render::html(&r)),
        ("md", crate::render::markdown(&r)),
    ];
    let tree = explore::tree(&a, true);
    let tree_paths: Vec<String> = tree.iter().map(|t| t.path.clone()).collect();
    outputs.push(("tree", tree_paths.join("\n")));
    let views: Vec<String> = (0..tree.len())
        .filter_map(|id| explore::open(&a, id, true).ok())
        .map(|v| v.path)
        .collect();
    outputs.push(("view", views.join("\n")));
    let planted = [
        "erika",
        "beispiel",
        "erikab~1",
        "zzuser",
        "zetacorp",
        "otto normal",
        " normal/",
        "qquser",
        "zzhost",
        "wwuser",
        "11111111-2222-4333",
        "vvuser",
        "yyuser",
        "intra.",
        "uuuser",
        "kkuser",
        "kkhost",
        "fsjson01",
        "dept$",
        "fscolon01",
        "dept2$",
        "99999999-2222",
        "amuster",
        "homes$",
    ];
    for (what, out) in &outputs {
        let low = out.to_lowercase();
        for leak in planted {
            let line = low.lines().find(|l| l.contains(leak)).unwrap_or("");
            assert!(!low.contains(leak), "{leak} in masked {what}: {line}");
        }
    }
    // N1: no raw HTML from a file name in Markdown or HTML
    // (inside a code span it is inert)
    for l in outputs[2].1.lines().filter(|l| l.contains("<img")) {
        let outside: String = l.split('`').step_by(2).collect();
        assert!(!outside.contains("<img"), "raw <img in md: {l}");
    }
    assert!(!outputs[1].1.contains("<img"), "raw <img in html");
    // file names that carry no identity stay readable
    assert!(outputs[0].1.contains("a1.log") && outputs[0].1.contains("install.LOG"));
    // S3: the GUI fold key of clusters is no longer built from the source name
    let js = include_str!("../../norn-app/ui/app.js");
    assert!(!js.contains("c:${c.source}"));
}

/// The search over all files finds a value of the sample in several files and
/// masks it in the context when masking is on.
#[test]
fn search_all_files_of_sample() {
    use crate::sample::*;
    let dir = tmp("search");
    let p = dir.join("sample.zip");
    crate::sample::generate(&p, 2).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    let idx = crate::search::Index::build(&a);
    let r = crate::search::search(&a, Some(&idx), &SAMPLE_HOST.to_lowercase(), false);
    assert!(!r.hits.is_empty(), "{r:?}");
    assert!(r.hits.iter().all(|h| h
        .context
        .to_lowercase()
        .contains(&SAMPLE_HOST.to_lowercase())));
    let m = crate::search::search(&a, Some(&idx), SAMPLE_HOST, true);
    assert_eq!(m.hits.len(), r.hits.len());
    assert!(
        m.hits.iter().all(|h| !h.context.contains(SAMPLE_HOST)),
        "{:?}",
        m.hits[0]
    );
    assert!(
        crate::search::search(&a, Some(&idx), "no such text 4711", false)
            .files
            .is_empty()
    );
}

/// LLM handoff over a synthetic package: findings, app deployment state from
/// an MDM registry dump, OS/patch level and the size limit.
#[test]
fn llm_handoff_has_state_sections() {
    let reg = "Windows Registry Editor Version 5.00\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\EnterpriseDesktopAppManagement\\S-0-0\\MSI\\{12345678-9abc-def0-1234-56789abcdef0}]\r\n\
\"ProductVersion\"=\"1.2.3\"\r\n\"Status\"=dword:0000003c\r\n\"LastError\"=dword:80070643\r\n\
\"DownloadUrlList\"=\"https://cdn.example.invalid/x/Contoso.msi\"\r\n\r\n\
[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion]\r\n\
\"CurrentBuild\"=\"26200\"\r\n\"UBR\"=dword:000026af\r\n";
    let dir = tmp("llm");
    let p = dir.join("pkg.zip");
    std::fs::write(
        &p,
        zip_with(&[
            ("logs/agent.etl", synthetic_etl()),
            ("MdmDiagReport_RegistryDump.reg", reg.as_bytes().to_vec()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let out = crate::render::llm(&r);
    assert!(out.len() < 200 * 1024);
    for s in [
        "## Findings",
        "## App deployment state",
        "## OS/patch level",
        "{12345678-9abc-def0-1234-56789abcdef0}",
        "Enforcement Failed",
        "0x80070643",
        "UBR",
        "9903",
    ] {
        assert!(out.contains(s), "missing {s}:\n{out}");
    }
}

/// What a collector left out is a gap of the package: a log cut to its
/// newest part, an event log that was not readable, a step that was given up.
#[test]
fn notes_of_the_collector_become_gaps() {
    let log = serde_json::json!({
        "engine": "norn-collect",
        "generated": "2026-12-20 11:00:00 +01:00",
        "steps": [
            {"id": "device", "title": "Device", "status": "ok"},
            {"id": "updates", "title": "Updates", "status": "failed",
             "reason": format!("timed out after 120 s, {}=Zk7vQ2pLm9", "password")},
            {"id": "logs", "title": "Log folders", "status": "ok",
             "notes": ["IME: 2 files, 10 KB"],
             "problems": ["IME: 1 cut to the newest part (size limit): C:\\Users\\kkuser\\x\\AppWorkload.log"]},
            {"id": "event_logs", "title": "Event logs", "status": "needs_elevation",
             "reason": "1 event log(s) only readable elevated",
             "problems": ["System: access denied (needs elevation)"]}
        ],
        "files": [
            {"path": "Logs/IME/AppWorkload.log", "size": 100, "note": "cut to the newest 50 MB of 80 MB"},
            {"path": "EventLogs/Application.evtx", "size": 100, "note": "last 14 days"},
            {"path": "Logs/IME/Other.log", "size": 100, "note": null}
        ]
    });
    let dir = tmp("collector");
    let input = dir.join("T1.zip");
    let ime = "<![LOG[start]LOG]!><time=\"10:00:00.0000000\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n";
    std::fs::write(
        &input,
        zip_with(&[
            (
                "collector-log.json",
                serde_json::to_vec_pretty(&log).unwrap(),
            ),
            ("Logs/IME/AppWorkload.log", ime.as_bytes().to_vec()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let has = |what: &str, why: &str| {
        a.gaps
            .iter()
            .any(|g| g.what.contains(what) && g.why.contains(why))
    };
    let all = format!("{:?}", a.gaps);
    assert!(has("Updates", "failed: timed out after 120 s"), "{all}");
    // a note is derived text: without secrets, whatever the mask
    assert!(has("Updates", "<redacted:password>"), "{all}");
    assert!(!all.contains("Zk7vQ2"), "{all}");
    assert!(
        has("Event logs", "needs elevation: 1 event log(s)"),
        "{all}"
    );
    assert!(has("Event logs", "System: access denied"), "{all}");
    assert!(has("Log folders", "cut to the newest part"), "{all}");
    assert!(
        has("AppWorkload.log", "cut to the newest 50 MB of 80 MB"),
        "{all}"
    );
    // steps and files without a problem are no gap
    assert!(
        !all.contains("\\\"Device\\\"") && !all.contains("last 14 days"),
        "{all}"
    );
    assert!(
        !all.contains("Other.log") && !all.contains("2 files"),
        "{all}"
    );
    // the masked report masks the paths in these notes
    let r = checked_report(&a, true);
    let masked = format!("{:?}", r.gaps);
    assert!(
        masked.contains("cut to the newest part") && !masked.contains("kkuser"),
        "{masked}"
    );

    // the same file name from another tool is left alone
    let dir = tmp("collector-other");
    let input = dir.join("T2.zip");
    std::fs::write(
        &input,
        zip_with(&[
            (
                "collector-log.json",
                br#"{"steps": [{"title": "X", "status": "failed"}]}"#.to_vec(),
            ),
            ("x/collector-log.json", b"not json".to_vec()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    assert!(
        !a.gaps.iter().any(|g| g.what.contains("Collector step")),
        "{:?}",
        a.gaps
    );
}

/// Text logs without a time zone take the offset the collector noted (#10).
#[test]
fn offset_of_the_collector_sorts_text_logs() {
    let log = serde_json::json!({
        "engine": "norn-collect", "generated": "2026-12-20 11:00:00 +01:00", "steps": [], "files": []
    });
    let ime = |day: u8| {
        format!("<![LOG[start]LOG]!><time=\"10:30:00.0000000\" date=\"12-{day}-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n")
    };
    let run = |name: &str, text: String, tz: Option<i32>| {
        let input = tmp(name).join("T1.zip");
        let files = [
            ("collector-log.json", log.to_string().into_bytes()),
            ("Logs/IME/AppWorkload.log", text.into_bytes()),
        ];
        std::fs::write(&input, zip_with(&files)).unwrap();
        analyze::run(&Options {
            inputs: vec![input],
            tz,
            ..Default::default()
        })
        .unwrap()
    };
    let a = run("collector-offset", ime(20), None);
    assert_eq!(
        a.events[0].utc.unwrap().to_rfc3339(),
        "2026-12-20T09:30:00+00:00"
    );
    assert_eq!(a.events[0].tz, crate::model::TzBasis::Inferred);
    assert!(
        !a.gaps.iter().any(|g| g.what.starts_with("Time zone")),
        "{:?}",
        a.gaps
    );
    let note = checked_report(&a, true).summary.time_note;
    assert!(
        note.contains("the log of the collector") && note.contains("UTC+01:00"),
        "{note}"
    );
    assert!(!note.contains("DST"), "{note}");
    // more than a day: a change of daylight saving time may lie in between
    let a = run("collector-offset-days", ime(10) + &ime(20), None);
    let note = checked_report(&a, true).summary.time_note;
    assert!(note.contains("before a DST change"), "{note}");
    // --tz wins
    let a = run("collector-offset-tz", ime(20), Some(0));
    assert_eq!(
        a.events[0].utc.unwrap().to_rfc3339(),
        "2026-12-20T10:30:00+00:00"
    );
}

/// What the collector knows about the device (serial number, host, user,
/// tenant) is masked in every view of the masked report: coordinates, findings,
/// the rendered pages and the files as the Explorer shows them (#9).
#[test]
fn facts_of_the_collector_are_masked_everywhere() {
    let (host, serial, upn, tenant) = (
        "PC-4711",
        "ZX81K4711",
        "kim@contoso.example",
        "Contoso Test",
    );
    let (tenant_id, device_id) = (
        "11111111-2222-4333-8444-555555555555",
        "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    );
    let system = serde_json::json!({
        "device": {"hostname": host, "manufacturer": "Contoso", "model": "Book 5", "serial": serial},
        "windows": {"product_name": "Microsoft Windows 11 Enterprise", "build": "26100"},
        "user": {"upn": upn, "process_user": "KKCORP\\kkmeier", "console_user": "KKCORP\\vvadmin",
                 "domain": "corp.kkcorp.example"},
        "entra": {"AzureAdJoined": "YES", "DomainJoined": "NO", "TenantName": tenant,
                  "TenantId": tenant_id, "DeviceId": device_id}
    });
    let log = serde_json::json!({"engine": "norn-collect", "steps": [], "files": []});
    let device = format!("hostname: {host}\nserial: {serial}\nuser: {upn}\ntenant: {tenant} ({tenant_id})\ndevice id: {device_id}\nprocess user: KKCORP\\kkmeier\nconsole user: KKCORP\\vvadmin\ndomain: corp.kkcorp.example\n");
    let ime: String = (0..3)
        .map(|i| {
            format!("<![LOG[Sync {i} failed for {upn} on {host} (serial {serial}), tenant {tenant} {tenant_id}, device {device_id}, by KKCORP\\kkmeier, then vvadmin in corp.kkcorp.example]LOG]!><time=\"10:00:0{i}.0000000\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"3\" thread=\"5\" file=\"\">\r\n")
        })
        .collect();
    let input = tmp("collector-facts-masked").join("T1.zip");
    let files = [
        ("collector-log.json", log.to_string().into_bytes()),
        ("system.json", system.to_string().into_bytes()),
        ("Diagnostics/Device.txt", device.into_bytes()),
        ("Logs/IME/IntuneManagementExtension.log", ime.into_bytes()),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let values = [
        host,
        serial,
        upn,
        tenant,
        tenant_id,
        device_id,
        "KKCORP",
        "kkmeier",
        "vvadmin",
        "kkcorp.example",
    ];

    let plain = crate::report::to_json(&checked_report(&a, false));
    let masked = checked_report(&a, true);
    let mut views = vec![
        ("report", crate::report::to_json(&masked)),
        ("html", crate::render::html(&masked)),
        ("markdown", crate::render::markdown(&masked)),
        ("llm", crate::render::llm(&masked)),
    ];
    for t in explore::tree(&a, true) {
        let v = explore::open(&a, t.id, true).unwrap();
        let rows: Vec<&str> = v.rows.iter().map(|r| r.text.as_str()).collect();
        views.push((
            "file",
            format!("{} {}\n{}", t.path, v.note, rows.join("\n")),
        ));
    }
    assert!(views.len() >= 8, "{}", views.len());
    for v in values {
        // the test would say nothing if the value were not there in plain
        assert!(plain.contains(v), "{v} missing in the plain report");
        for (name, text) in &views {
            assert!(
                !text.contains(v),
                "{v} readable in the masked {name}:\n{text:.600}"
            );
        }
    }
    // each is a coordinate with a placeholder of its own
    for k in [
        "host",
        "serial",
        "upn",
        "tenant",
        "tenant_id",
        "entra_device_id",
    ] {
        let c = masked.coords.iter().find(|c| c.key == k);
        let v = c.map(|c| c.value.as_str()).unwrap_or_default();
        assert!(
            v.starts_with('<') && v.ends_with('>'),
            "{k} not masked: {v:?}"
        );
    }
}

/// Every finding has its hits per day, in the data and as a bar in the HTML
/// report (#50).
#[test]
fn a_finding_shows_its_hits_per_day() {
    let on = |day: &str, n: usize| -> String {
        let of = |i| cm_record("[Win32App] lpExitCode 1603", i, 3).replace("12-20-2026", day);
        (0..n).map(of).collect()
    };
    let run = |name: &str, files: &[(&str, String)]| {
        let input = tmp(name).join("d.zip");
        let files: Vec<_> = files
            .iter()
            .map(|(n, s)| (*n, s.clone().into_bytes()))
            .collect();
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        let r = checked_report(&a, true);
        (r, a)
    };
    let rotated = "Logs/IME/AppWorkload-20261217-100000.log";
    let (r, read) = run(
        "per-day",
        &[
            (rotated, on("12-15-2026", 1) + &on("12-17-2026", 3)),
            ("Logs/IME/AppWorkload.log", on("12-19-2026", 2)),
        ],
    );
    let days = |f: &crate::model::Finding| -> Vec<(String, usize, bool)> {
        let of = |d: &crate::model::DayCount| (d.date[8..].to_string(), d.count, d.covered);
        f.per_day.iter().map(of).collect()
    };
    let f = r.findings.iter().find(|f| f.count == 6).unwrap();
    let want = [
        ("15", 1, true),
        ("16", 0, true),
        ("17", 3, true),
        ("18", 0, false),
        ("19", 2, true),
    ];
    assert_eq!(days(f), want.map(|(d, n, c)| (d.to_string(), n, c)));
    let html = crate::render::html(&r);
    assert!(html.contains("<svg class=\"days\"") && html.contains("2026-12-17: 3 hits"));
    assert!(html.contains("most on 2026-12-17 (3); hatched"));
    assert!(crate::report::to_json(&r).contains("\"per_day\""));
    // the numbers of the days and those without one add up to the count
    assert!(html.contains("Hits per day, 2026-12-15 to 2026-12-19"));
    let bars = r.findings.iter().filter(|f| !f.per_day.is_empty());
    for f in bars {
        let days: usize = f.per_day.iter().map(|d| d.count).sum();
        let all = days + f.earlier_hits + f.later_hits + f.untimed_hits;
        assert_eq!(all == f.count, f.per_day_unit == "hits", "{}", f.rule_id);
    }
    // an entry without a time, and a hit that is more than one line
    let mut a = read;
    let k = a.hits.iter().position(|h| h.count == 6).unwrap();
    let first = a.hits[k].events[0];
    (a.events[first].utc, a.events[first].local) = (None, None);
    let html = crate::render::html(&crate::report::build(&a, true));
    assert!(html.contains("(3), 1 without a time; hatched"));
    a.hits[k].count = 1;
    let r = crate::report::build(&a, true);
    let f = r
        .findings
        .iter()
        .find(|f| f.per_day_unit == "lines")
        .unwrap();
    assert_eq!((f.count, f.untimed_hits), (1, 1));
    let html = crate::render::html(&r);
    assert!(html.contains("Lines per day, ") && html.contains("2026-12-17: 3 lines"));
    assert!(crate::report::to_json(&r).contains("\"per_day_unit\": \"lines\""));
    // one day is no history
    let (r, _) = run("per-day-one", &[(rotated, on("12-17-2026", 3))]);
    assert!(r.findings.iter().all(|f| f.per_day.is_empty()));
    assert!(!crate::render::html(&r).contains("<svg class=\"days\""));
}

/// "Return value 3" is the result of an MSI action: the finding names the
/// action, and nothing in the report explains the 3 as "path not found" (#115).
#[test]
fn a_failed_msi_action_is_no_error_code() {
    let msi = |action: &str| {
        format!("=== Verbose logging started: 12/16/2026  7:33:30  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nMSI (s) (A8:BC) [07:33:31:000]: Doing action: {action}\r\nAction ended 7:33:32: {action}. Return value 3.\r\nAction ended 7:33:32: INSTALL. Return value 3.\r\n")
    };
    let input = tmp("msi-action").join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/a.log", msi("NewerVersionInstalled").into_bytes()),
            ("Logs/b.log", msi("CA_WriteLicense").into_bytes()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    for (id, action) in [
        ("MSI-NEWER-VERSION", "NewerVersionInstalled"),
        ("MSI-RETURN-VALUE-3", "CA_WriteLicense"),
    ] {
        let f = r.findings.iter().find(|f| f.rule_id == id).unwrap();
        assert_eq!(f.count, 1, "{id}");
        assert!(f.codes.is_empty(), "{id}: {:?}", f.codes);
        assert!(f.assessment.contains(action), "{}", f.assessment);
        assert_eq!(f.cause_label, "Likely cause");
    }
    let json = crate::report::to_json(&r);
    let html = crate::render::html(&r);
    for text in [&json, &html] {
        assert!(!text.contains("ERROR_PATH_NOT_FOUND"));
    }
}

/// Findings of one failed installation stand under the main one; the head
/// counts main findings and says so, and the JSON keeps all of them (#118).
#[test]
fn findings_of_one_failed_installation_stand_together() {
    let app = "11111111-aaaa-4bbb-8ccc-000000000001";
    let line = |i: usize, m: &str| {
        format!("<![LOG[{m}]LOG]!><time=\"10:00:{i:02}.0000000+000\" date=\"12-16-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n")
    };
    let toolkit = [
        line(1, "[Contoso_App_1.0] install started."),
        line(2, &format!("The folder is C:\\Windows\\IMECache\\{app}_1")),
        line(
            3,
            "Executing [msiexec.exe /i \"a.msi\" /L*V \"C:\\Logs\\app_msi.log\"]",
        ),
        line(
            9,
            "[Contoso_App_1.0] install failed in [7.1] seconds with exit code [1603].",
        ),
    ]
    .concat();
    let msi = "=== Verbose logging started: 12/16/2026  10:00:04  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nAction ended 10:00:05: CA_WriteLicense. Return value 3.\r\nAction ended 10:00:05: INSTALL. Return value 3.\r\n";
    let input = tmp("one-installation").join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            (
                "Logs/Contoso_PSAppDeployToolkit_Install.log",
                toolkit.into_bytes(),
            ),
            ("Logs/app_msi.log", msi.as_bytes().to_vec()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [true, false] {
        let r = checked_report(&a, masked);
        let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
        let list = json["findings"].as_array().unwrap();
        let at = |id: &str| {
            let i = list.iter().position(|f| f["rule_id"] == id);
            i.unwrap_or_else(|| panic!("no {id}"))
        };
        let main = at("MSI-RETURN-VALUE-3");
        let parts = [at("WIN32-EXIT-1603"), at("PSADT-EXIT-FAILED")];
        assert!(list[main].get("belongs_to").is_none());
        assert_eq!(list[main]["parts"].as_array().unwrap().len(), 2);
        for i in parts {
            assert_eq!(list[i]["belongs_to"]["finding"], main);
            assert_eq!(list[i]["belongs_to"]["rule_id"], "MSI-RETURN-VALUE-3");
            assert!(list[i]["evidence"]
                .as_array()
                .is_some_and(|e| !e.is_empty()));
        }
        let s = &json["summary"];
        assert_eq!((&s["blockers"], &s["belonging"]), (&1.into(), &2.into()));

        let md = crate::render::markdown(&r);
        let html = crate::render::html(&r);
        for (name, text, says) in [
            ("md", &md, "1 blockers, 0 warnings, 0 context, 0 noise (main findings only, 2 more belong to them)"),
            ("html", &html, "Findings: main findings only, 2 more belong to them."),
            ("llm", &crate::render::llm(&r), "(main findings only, 2 more belong to them)"),
        ] {
            assert!(text.contains(says), "{name}: {text}");
            let of = |x: usize| {
                let title = list[x]["title"].as_str().unwrap();
                text.find(title).unwrap_or_else(|| panic!("{name}: {title}"))
            };
            assert!(parts.iter().all(|&p| of(p) > of(main)), "{name}");
        }
        assert_eq!(md.matches("\n### ").count(), 1, "{md}");
        assert_eq!(
            md.matches("**Also reported for this failed installation: ")
                .count(),
            2
        );
    }
}

/// An app that failed three times is one finding, and it ends where the flow of
/// the app says that it failed last. The log of the installer is there for one
/// attempt only (#138).
#[test]
fn overview_and_flows_name_the_same_last_failure() {
    let app = "11111111-aaaa-4bbb-8ccc-000000000001";
    let line = |day: u32, i: usize, m: &str| {
        format!("<![LOG[{m}]LOG]!><time=\"10:00:{i:02}.0000000+000\" date=\"12-{day}-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n")
    };
    let attempt = |day: u32| -> String {
        [
            line(day, 1, &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {app} and version: 1.")),
            line(day, 2, "[Win32App] Launch Win32AppInstaller in machine session"),
            line(day, 3, "msiexec /i a.msi /qn /l*v C:\\Logs\\app_msi.log"),
            line(day, 9, "[Win32App] lpExitCode 1603"),
            line(day, 9, "[Win32App] Admin did NOT set mapping for lpExitCode: 1603 of app: x"),
            line(day, 9, "[Win32App] Setting enforcementState as: Error with lpExitCode: 1603 without mapping"),
        ]
        .concat()
    };
    let msi = "=== Verbose logging started: 12/18/2026  10:00:04  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nAction ended 10:00:05: InstallFinalize. Return value 3.\r\nAction ended 10:00:05: INSTALL. Return value 3.\r\n";
    let input = tmp("three-attempts").join("d.zip");
    let log = [16, 17, 18].map(attempt).concat();
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/AppWorkload.log", log.into_bytes()),
            ("Logs/app_msi.log", msi.as_bytes().to_vec()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [true, false] {
        let r = checked_report(&a, masked);
        assert_eq!((r.summary.blockers, r.summary.active_blockers), (1, 1));
        let main = (r.findings.iter())
            .find(|f| f.belongs_to.is_none() && f.rule_id == "WIN32-EXIT-1603")
            .unwrap();
        let flow = r.flows.iter().find(|f| f.id == app).unwrap();
        assert_eq!(flow.attempts.len(), 3);
        assert_eq!(main.last, flow.last_failed);
        assert!(main
            .last
            .as_deref()
            .is_some_and(|t| t.starts_with("2026-12-18")));
        let of = |id: &str| (main.parts.iter()).any(|&i| r.findings[i].rule_id == id);
        assert!(of("MSI-RETURN-VALUE-3") && of("WIN32-EXIT-UNMAPPED"));
        // the attempt with the log of the installer has its rows, too
        let days: Vec<&str> = r.windows.iter().map(|w| &w.from[..10]).collect();
        assert_eq!(days, ["2026-12-16", "2026-12-18"]);
        // what the part says is not lost
        for text in [
            crate::render::markdown(&r),
            crate::render::html(&r),
            crate::render::llm(&r),
        ] {
            assert!(text.contains("Failed action: InstallFinalize."), "{text}");
        }
    }
}

/// The message of the installer that the finding quotes is masked like every
/// other line, and its line stands in the evidence (#135).
#[test]
fn the_quoted_message_of_the_installer_is_masked() {
    let device = "Device Name: PC-4711\r\n| Device State |\r\n AzureAdJoined : YES\r\n Device Name : PC-4711\r\n";
    let word = ["Zk7v", "Q2pLm9"].concat();
    let log = format!("=== Verbose logging started: 12/16/2026  7:33:30  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nError 1722. A program run as part of the setup did not finish. Action CA_Run, location: C:\\Users\\kim.example\\a.exe, command: --host PC-4711 --password={word}\r\nAction ended 7:33:32: CA_Run. Return value 3.\r\nAction ended 7:33:32: INSTALL. Return value 3.\r\n");
    let input = tmp("quoted-message").join("d.zip");
    let files = [
        ("Logs/a.log", log.into_bytes()),
        ("dsregcmd_status.txt", device.as_bytes().to_vec()),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [true, false] {
        let r = checked_report(&a, masked);
        let f = (r.findings.iter())
            .find(|f| f.rule_id == "MSI-RETURN-VALUE-3")
            .unwrap();
        assert!(
            f.assessment.contains("\"Error 1722. A program run"),
            "{}",
            f.assessment
        );
        let line = f
            .evidence
            .iter()
            .find(|e| e.text.starts_with("Error 1722."));
        assert_eq!(line.map(|e| e.line), Some(2));
        for text in [
            crate::report::to_json(&r),
            crate::render::html(&r),
            crate::render::markdown(&r),
            crate::render::llm(&r),
        ] {
            assert!(text.contains("Error 1722."));
            assert_eq!(text.contains("kim.example"), !masked);
            assert_eq!(text.contains("PC-4711"), !masked);
            assert!(!masked || !text.contains(&word));
        }
        assert!(!f.assessment.contains(&word), "{}", f.assessment);
    }
}

/// A package nothing could be read from is no healthy device, and every output
/// says so in the same words (#129).
#[test]
fn a_package_that_cannot_be_read_is_not_a_healthy_device() {
    let dir = tmp("not-analysed");
    let file = |name: &str, data: &[u8]| {
        let p = dir.join(name);
        std::fs::write(&p, data).unwrap();
        p
    };
    let log = "<![LOG[[Win32App] lpExitCode 0]LOG]!><time=\"10:00:01.0000000+000\" date=\"12-16-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n";
    let whole = zip_with(&[("Logs/AppWorkload.log", log.repeat(50).into_bytes())]);
    let folder = dir.join("folder");
    std::fs::create_dir(&folder).unwrap();
    let good = file("good.zip", &whole);
    let report = |inputs: Vec<PathBuf>, etl: bool| {
        let a = analyze::run(&Options {
            inputs,
            etl,
            ..Default::default()
        })
        .unwrap();
        [true, false].map(|masked| checked_report(&a, masked))
    };
    let value = |r: &crate::report::Report| -> serde_json::Value {
        serde_json::from_str(&crate::report::to_json(r)).unwrap()
    };
    let etl = zip_with(&[("trace.etl", synthetic_etl())]);
    for (path, why) in [
        (
            file("cut.zip", &whole[..whole.len() / 2]),
            "cut off or damaged",
        ),
        (file("zero.zip", b""), "the file is empty (0 bytes)"),
        (
            file("text.zip", &b"no archive\n".repeat(50)),
            "not a ZIP file",
        ),
        (
            file("text.cab", &b"no archive\n".repeat(50)),
            "not a CAB file",
        ),
        (file("none.zip", &zip_with(&[])), "holds no files"),
        (folder, "holds no files"),
        (
            file("other.zip", &zip_with(&[("a.png", vec![1, 2])])),
            "none of its files is of a kind that is read",
        ),
        (
            file(
                "empty.zip",
                &zip_with(&[("a.log", vec![]), ("b.log", vec![])]),
            ),
            "2 files read, none of them holds an entry",
        ),
        (file("zero.log", b""), "the file is empty (0 bytes)"),
        (file("etl.zip", &etl), "not decoded"),
    ] {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        for r in report(vec![path.clone()], name != "etl.zip") {
            let head = &r.summary.verdict;
            assert!(
                head.starts_with("Nothing could be analysed"),
                "{name}: {head}"
            );
            assert!(head.contains(&name) && head.contains(why), "{name}: {head}");
            let json = value(&r);
            let s = &json["summary"];
            assert_eq!(s["analysed"], false, "{name}");
            assert_eq!(s["not_analysed"][0]["input"], name.as_str());
            assert_eq!(
                s["not_analysed"][0]["reason"]
                    .as_str()
                    .map(|t| t.contains(why)),
                Some(true)
            );
            let html = crate::render::html(&r);
            assert!(
                html.contains("<div class=\"verdict n\">Nothing could be analysed"),
                "{name}"
            );
            assert!(!html.contains("No rule matched"), "{name}");
            for text in [html, crate::render::markdown(&r), crate::render::llm(&r)] {
                assert!(text.contains("Nothing could be analysed"), "{name}: {text}");
                assert!(!text.contains("No blockers"), "{name}: {text}");
            }
        }
    }
    // everything was read: as before
    for r in report(vec![good.clone()], true) {
        let json = value(&r);
        assert_eq!(json["summary"]["analysed"], true);
        assert_eq!(json["summary"]["not_analysed"], serde_json::json!([]));
        assert_eq!(
            r.summary.verdict,
            "No blockers and no warnings in the available sources."
        );
    }
    // the rest of several inputs is analysed, and the head names what is not
    for r in report(vec![good, dir.join("text.zip"), dir.join("zero.zip")], true) {
        let json = value(&r);
        assert_eq!(json["summary"]["analysed"], true);
        assert_eq!(
            json["summary"]["not_analysed"].as_array().map(Vec::len),
            Some(2)
        );
        assert_eq!(r.summary.verdict, "2 of 3 inputs could not be analysed: text.zip (it is not a ZIP file); zero.zip (the file is empty (0 bytes)). No blockers and no warnings in the available sources.");
        let html = crate::render::html(&r);
        assert!(
            html.contains("<div class=\"verdict w\">"),
            "not the colour of a good result"
        );
    }
}

/// A part that is missing is no proof that nothing is wrong: the head says so, in
/// every output, and the result does not have the colour of a good one (#129).
#[test]
fn a_package_read_in_part_says_so() {
    let dir = tmp("read-in-part");
    let log = "<![LOG[[Win32App] lpExitCode 0]LOG]!><time=\"10:00:01.0000000+000\" date=\"12-16-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n";
    let good = || ("Logs/AppWorkload.log", log.as_bytes().to_vec());
    let inner = zip_with(&[("a.log", log.repeat(50).into_bytes())]);
    let cut = inner[..inner.len() / 2].to_vec();
    // a CAB one level deeper than archives are opened
    let mut deep = b"MSCF".to_vec();
    let mut name = "x.cab".to_string();
    for i in 0..3 {
        deep = zip_with(&[(name.as_str(), deep)]);
        name = format!("{i}.zip");
    }
    let report = |name: &str, files: &[(&str, Vec<u8>)]| {
        let p = dir.join(name);
        std::fs::write(&p, zip_with(files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![p, dir.join("bad.zip")][..if name == "two.zip" { 2 } else { 1 }].to_vec(),
            ..Default::default()
        })
        .unwrap();
        checked_report(&a, true)
    };
    std::fs::write(dir.join("bad.zip"), b"no archive").unwrap();
    for (name, files, n) in [
        ("one.zip", vec![good(), ("mdm/logs.zip", cut.clone())], 1),
        ("cab.zip", vec![good(), ("mdm/logs.cab", cut.clone())], 1),
        (
            "log.zip",
            vec![good(), ("System.evtx", b"broken".to_vec())],
            1,
        ),
        ("deep.zip", vec![good(), ("deep.zip", deep)], 1),
        (
            "both.zip",
            vec![good(), ("a.zip", cut.clone()), ("b.zip", cut.clone())],
            2,
        ),
        // the input that says nothing at all is named, not counted again
        ("two.zip", vec![good(), ("mdm/logs.zip", cut)], 1),
        ("none.zip", vec![good()], 0),
    ] {
        let r = report(name, &files);
        let head = &r.summary.verdict;
        assert_eq!(r.summary.incomplete_files, n, "{name}: {head}");
        assert!(
            head.ends_with("No blockers and no warnings in the available sources."),
            "{name}: {head}"
        );
        let words = match n {
            1 => "1 file in the package could not be read completely, see the gaps.",
            _ => "2 files in the package could not be read completely, see the gaps.",
        };
        let html = crate::render::html(&r);
        assert_eq!(html.contains("<div class=\"verdict o\">"), n == 0, "{name}");
        for text in [html, crate::render::markdown(&r), crate::render::llm(&r)] {
            assert_eq!(text.contains(words), n > 0, "{name}: {head}");
        }
        assert_eq!(head.contains("1 of 2 inputs"), name == "two.zip", "{head}");
    }
}

/// A log of information only was read, although none of its lines is kept.
#[test]
fn a_log_without_a_warning_was_read() {
    let dir = tmp("only-information");
    let p = dir.join("setup.log");
    std::fs::write(&p, "2026-12-16 10:00:00 all is well\r\n").unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    assert!(a.events.is_empty());
    let r = checked_report(&a, true);
    assert!(
        r.summary.verdict.starts_with("No blockers"),
        "{}",
        r.summary.verdict
    );
}

/// A registry export has values and no entry, and it was read (#129).
#[test]
fn a_registry_export_alone_was_read() {
    let p = tmp("only-registry").join("export.reg");
    let text = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]\r\n\"Version\"=\"1.0\"\r\n";
    std::fs::write(&p, text).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    assert!(a.events.is_empty());
    let r = checked_report(&a, true);
    assert!(r.summary.analysed && r.summary.not_analysed.is_empty());
}

/// A confirmed cause shows the line that confirms it, also with the sequences
/// that fail behind the action (#115).
#[test]
fn a_confirmed_newer_version_shows_the_message() {
    let log = "=== Verbose logging started: 12/16/2026  7:33:30  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nMSI (s) (A8:BC) [07:33:31:000]: Product: Contoso Tool -- A newer version of Contoso Tool is already installed.\r\nAction ended 7:33:32: NewerVersionInstalled. Return value 3.\r\nAction ended 7:33:32: ExecuteAction. Return value 3.\r\nAction ended 7:33:32: INSTALL. Return value 3.\r\n";
    let input = tmp("msi-message").join("d.zip");
    std::fs::write(&input, zip_with(&[("Logs/a.log", log.as_bytes().to_vec())])).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let f = (r.findings.iter())
        .find(|f| f.rule_id == "MSI-NEWER-VERSION")
        .unwrap();
    assert_eq!(f.confidence, crate::assess::Confidence::Confirmed);
    let json = crate::report::to_json(&r);
    let part = json.split("\"MSI-NEWER-VERSION\"").nth(1).unwrap();
    let evidence = part.split("\"evidence\"").nth(1).unwrap();
    let evidence = evidence.split("\"standing\"").next().unwrap();
    assert!(evidence.contains("is already installed"), "{evidence}");
}

/// The time note names every source an offset was taken from (#61).
#[test]
fn time_note_names_both_sources() {
    let log = serde_json::json!({
        "engine": "norn-collect", "generated": "2026-12-20 11:00:00 +01:00", "steps": [], "files": []
    });
    let line = |m: &str, day: &str, bias: &str| {
        format!("<![LOG[{m}]LOG]!><time=\"10:00:00.000{bias}\" date=\"{day}\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n")
    };
    let note = |name: &str, ccm: bool, days: &[&str]| {
        let ime: String = days.iter().map(|d| line("entry", d, "0000")).collect();
        let mut files = vec![
            ("collector-log.json", log.to_string().into_bytes()),
            ("Logs/IME/IntuneManagementExtension.log", ime.into_bytes()),
        ];
        if ccm {
            // of other logs only warnings and errors are kept
            let l = line("scan", "10-19-2026", "-120").replace("type=\"1\"", "type=\"3\"");
            files.push(("Logs/CCM/WUAHandler.log", l.into_bytes()));
        }
        let input = tmp(name).join("T1.zip");
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        checked_report(&a, false).summary.time_note
    };
    let (logs, collector) = ("PSADT/ConfigMgr timestamps", "log of the collector");
    let both = note("note-both", true, &["10-20-2026", "12-19-2026"]);
    assert!(both.contains(logs) && both.contains(collector), "{both}");
    assert!(both.contains("uncertain by ±1 h"), "{both}");
    let near = note("note-logs", true, &["10-20-2026"]);
    assert!(near.contains(logs) && !near.contains(collector), "{near}");
    let only = note("note-collector", false, &["12-19-2026"]);
    assert!(!only.contains(logs) && only.contains(collector), "{only}");
}

/// The zone rule in the facts file of the collector gives entries from before a
/// change of the clock their own offset; without it, or with one that does not
/// fit the noted offset, all have the one of the day of collection (#61).
#[test]
fn zone_rule_of_the_collector() {
    let log = serde_json::json!({
        "engine": "norn-collect", "generated": "2026-12-20 11:00:00 +01:00", "steps": [], "files": []
    });
    let line = |day: &str| {
        format!("<![LOG[entry]LOG]!><time=\"10:00:00.0000000\" date=\"{day}\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n")
    };
    let run = |name: &str, system: Option<serde_json::Value>| {
        let mut files = vec![
            ("collector-log.json", log.to_string().into_bytes()),
            (
                "Logs/IME/IntuneManagementExtension.log",
                (line("8-20-2026") + &line("12-19-2026")).into_bytes(),
            ),
        ];
        files.extend(system.map(|s| ("system.json", s.to_string().into_bytes())));
        let input = tmp(name).join("T1.zip");
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        let of = a.events.iter().filter(|e| e.message == "entry");
        let hours: Vec<String> = of
            .map(|e| e.utc.unwrap().format("%H:%M").to_string())
            .collect();
        (hours, checked_report(&a, true).summary.time_note)
    };
    let north = crate::zone::tests::north();
    let (hours, note) = run("zone-rule", Some(north.clone()));
    assert_eq!(hours, ["08:00", "09:00"]);
    assert!(note.contains("by the time zone rule"), "{note}");
    assert!(note.contains("UTC+01:00, UTC+02:00"), "{note}");
    assert!(!note.contains("1 h"), "{note}");
    let mut other = north;
    other["timezone"]["bias"] = serde_json::json!(300);
    for (name, system) in [("zone-none", None), ("zone-other", Some(other))] {
        let (hours, note) = run(name, system);
        assert_eq!(hours, ["09:00", "09:00"], "{name}");
        assert!(note.contains("before a DST change are 1 h off"), "{note}");
    }
}

/// Two packages in one run, from devices in different zones (#61).
#[test]
fn packages_of_two_devices_keep_their_offsets() {
    let dir = tmp("two-devices");
    let zip = |name: &str, generated: &str, time: &str| {
        let log = serde_json::json!({
            "engine": "norn-collect", "generated": generated, "steps": [], "files": []
        });
        let ime = format!("<![LOG[entry of {name}]LOG]!><time=\"{time}.0000000\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n");
        let files = [
            ("collector-log.json", log.to_string().into_bytes()),
            ("Logs/IME/IntuneManagementExtension.log", ime.into_bytes()),
        ];
        let input = dir.join(format!("{name}.zip"));
        std::fs::write(&input, zip_with(&files)).unwrap();
        input
    };
    // each entry is nearer to the time the other package was built
    let a = analyze::run(&Options {
        inputs: vec![
            zip("A", "2026-12-20 11:00:00 +01:00", "05:01:00"),
            zip("B", "2026-12-20 05:00:00 -05:00", "10:59:00"),
        ],
        ..Default::default()
    })
    .unwrap();
    for (name, want) in [("A", "2026-12-20 04:01:00"), ("B", "2026-12-20 15:59:00")] {
        let text = format!("entry of {name}");
        let e = a.events.iter().find(|e| e.message.contains(&text)).unwrap();
        let utc = e.utc.unwrap().format("%Y-%m-%d %H:%M:%S").to_string();
        assert_eq!(utc, want, "{name}");
    }
}

/// A long line is masked before a report shortens it: of a name that is cut in two
/// the rest would stay (#143).
#[test]
fn long_lines_are_masked_before_they_are_cut() {
    let rec = |m: &str, s: usize| {
        format!("<![LOG[{m}]LOG]!><time=\"10:00:{s:02}.0000000\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"3\" thread=\"5\" file=\"\">\r\n")
    };
    // the name begins five letters before the place; the heads differ, or the lines
    // are one repeated error
    let at = |n: usize| {
        let head = format!(
            "KB5000001 {} failed ",
            if n == 400 { "row" } else { "text" }
        );
        format!("{head}{} wwolfgang done", "x".repeat(n - 6 - head.len()))
    };
    let log = [
        rec("user name is CORP\\wwolfgang", 0),
        rec("[Win32App] lpExitCode 1603", 1),
        rec(&at(400), 2),
        rec(&at(1200), 3),
        rec(&at(300), 4),
    ]
    .concat();
    let input = tmp("masked-then-cut").join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/AppWorkload.log", log.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let parts = |masked: bool| {
        let r = checked_report(&a, masked);
        let with = |l: Vec<String>| {
            let text = |t: String| t.find("KB5000001").map(|n| t[n..].to_string());
            l.into_iter().filter_map(text).collect()
        };
        let texts: [(&str, usize, Vec<String>); 4] = [
            (
                "evidence",
                1200,
                with(r.clusters.iter().map(|c| c.example.text.clone()).collect()),
            ),
            (
                "timeline",
                400,
                with(r.timeline.iter().map(|t| t.text.clone()).collect()),
            ),
            (
                "window",
                400,
                with(r.windows.iter().flat_map(|w| w.rows.clone()).collect()),
            ),
            ("kb", 300, with(r.kbs.iter().map(|k| k.4.clone()).collect())),
        ];
        texts
    };
    let cut_names = |masked: bool| {
        let all = parts(masked);
        let cut = |l: &[String]| l.iter().any(|t| t.ends_with(" wwolf"));
        all.map(|(name, _, l)| (name, cut(&l)))
    };
    // without masking the name is cut there, or this test says nothing
    for (name, cut) in cut_names(false) {
        assert!(cut, "{name}");
    }
    let left: Vec<&str> = (cut_names(true).iter())
        .filter(|(_, cut)| *cut)
        .map(|(name, _)| *name)
        .collect();
    assert!(left.is_empty(), "a part of the name is left: {left:?}");
    for (name, max, l) in parts(true) {
        assert!(!l.iter().any(|t| t.contains("wwolf")), "{name}");
        for t in l {
            assert!(t.chars().count() <= max, "{name}: {}", t.len());
            // a placeholder is whole or gone
            let open = t.rfind('<').map_or("", |n| &t[n..]);
            assert!(open.is_empty() || open.contains('>'), "{name}: {open}");
        }
    }
}

/// "Repeated errors" show a line with its numbers replaced. The names in it
/// are masked like everywhere else, also names that end in a number.
#[test]
fn repeated_errors_mask_names_with_digits() {
    let rec = |m: &str, s: usize| {
        format!("<![LOG[{m}]LOG]!><time=\"10:00:{s:02}.0000000\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"3\" thread=\"5\" file=\"\">\r\n")
    };
    let log = [
        rec("user name is CORP\\kkuser77, computername: KKHOST-0815", 0),
        rec("install 12 failed on KKHOST-0815 for vvuser2@zetacorp.example and kkuser77 with 0x80070005", 1),
        rec("install 13 failed on KKHOST-0815 for vvuser2@zetacorp.example and kkuser77 with 0x80070005", 2),
    ]
    .concat();
    let dir = tmp("clusters");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/IntuneManagementExtension.log", log.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let pattern = |masked: bool| {
        let r = checked_report(&a, masked);
        let c = r.clusters.iter().find(|c| c.count == 2).expect("cluster");
        c.pattern.clone()
    };
    assert_eq!(
        pattern(false),
        "install # failed on KKHOST-# for vvuser#@zetacorp.example and kkuser# with #x#"
    );
    // masking that text afterwards is not enough: the names no longer match
    let late = a.masker.mask(&pattern(false));
    assert!(
        late.contains("KKHOST") && late.contains("vvuser") && late.contains("kkuser#"),
        "{late}"
    );
    let p = pattern(true);
    for part in ["KKHOST", "vvuser", "kkuser", "zetacorp"] {
        assert!(!p.contains(part), "{part} left in {p}");
    }
    // the placeholders keep their numbers, everything else is counted as before
    assert!(
        p.starts_with("install # failed on <host-1> for <upn-1> and <user-1> with #x#"),
        "{p}"
    );
}

/// One line per form of a secret, each with a value of its own: (form, text,
/// parts that must never be shown). Names and values are glued together at run
/// time, so that no line of this file looks like a real secret to a scanner.
fn secret_forms() -> Vec<(&'static str, String, Vec<String>)> {
    let mut n = 0;
    // different first characters, so that a rest without its head is noticed
    let mut v = |len: usize| -> String {
        n += 1;
        let abc = b"q8Zr2LmX0vTn5KcWb7YpHd3SgJf6QeAu9RtMi4UoNx1BzVkE";
        // a small generator: no two values share a part
        let mut x = n * 7919;
        let body = (0..len).map(|_| {
            x = (x * 1_103_515_245 + 12_345) % (1 << 31);
            abc[(x >> 16) % abc.len()] as char
        });
        format!("Zk{n:02}{}", body.collect::<String>())
    };
    let (p, t, auth) = ("password", "token", "Authorization");
    let mut out: Vec<(&'static str, String, Vec<String>)> = Vec::new();
    let mut add = |form: &'static str, value: String, line: &dyn Fn(&str) -> String| {
        // the tail alone is a leak as well
        let tail = value[value.len() - 8..].to_string();
        out.push((form, line(&value), vec![value, tail]));
    };
    add("named", v(8), &|v| format!("{p}={v} for step"));
    add("quoted", v(8), &|v| format!("Db{p}: \"my {v}\" next"));
    add("json", v(8), &|v| {
        format!("{{\"client_secret\":\"{v}\",\"id\":7}}")
    });
    add("switch", v(8), &|v| format!("setup.exe --{p} {v} --quiet"));
    add("securestring", v(8), &|v| {
        format!("ConvertTo-SecureString \"{v}\" -AsPlainText")
    });
    add("tag", v(8), &|v| format!("<Password>{v}</Password>"));
    add("named tag", v(8), &|v| {
        format!("<Data Name='{p}'>{v}</Data>")
    });
    add("attribute", v(8), &|v| {
        format!("<add key=\"{p}\" value=\"{v}\"/>")
    });
    add("header", v(40), &|v| format!("{auth}: Bearer {v}"));
    add("header scheme", v(24), &|v| format!("{auth}: Custom {v}"));
    add("digest", v(28), &|v| {
        format!("{auth}: Digest username=\"x\", response=\"{v}\"")
    });
    add("cookie", v(20), &|v| {
        format!("Cookie: lang=de; sid={v}; a=b")
    });
    add("set-cookie", v(20), &|v| {
        format!("Set-Cookie: sid={v}; Path=/")
    });
    add("url password", v(8), &|v| {
        format!("GET https://bob:{v}@files.example/x")
    });
    add("url token", v(30), &|v| {
        format!("GET https://{v}@files.example/x")
    });
    add("url query", v(20), &|v| {
        format!("GET https://files.example/x?sig={v}&se=2026")
    });
    add("url encoded", v(10), &|v| format!("body {p}%3D{v}%26x%3D1"));
    add("proxy", v(8), &|v| {
        format!("proxy bob:{v}@gate.example:8080")
    });
    add("net use", v(8), &|v| {
        format!("net use Z: \\\\files.example\\share /user:bob {v}")
    });
    add("net user", v(8), &|v| format!("net user bob {v} /add"));
    add("-p", v(8), &|v| format!("tool -u bob -p {v}"));
    add("registry", v(8), &|v| {
        format!("Default{p}    REG_SZ    {v}")
    });
    add("prose", v(8), &|v| format!("the {p} is {v}"));
    add("short name", v(8), &|v| format!("pw={v}"));
    add("prefix", v(36), &|v| format!("using {}{v} now", "ghp_"));
    add("jwt", v(40), &|v| {
        format!("got {}{v}.{}{v}.{v} back", "eyJ", "eyJ")
    });
    add("cloud key", String::from("QWERTZUIOPASDFGH"), &|v| {
        format!("id {}{v} used", "AKIA")
    });
    let group = |i: usize| format!("{:06}", 700_001 + i * 11_111);
    let key: Vec<String> = (0..8).map(group).collect();
    add("recovery", key.join("-"), &|v| {
        format!("protector {v} saved")
    });
    // values below their name, and over several lines
    add("next line", v(8), &|v| format!("{p}:\n  {v}"));
    add("wrapped", v(130), &|v| {
        let pad = " ".repeat(14);
        format!("AccessToken : {}\n{pad}{}", &v[..70], &v[70..])
    });
    add("private key", v(120), &|v| {
        let (l, k) = ("-----", "PRIVATE KEY");
        format!("{l}BEGIN {k}{l}\n{}\n{}\n{l}END {k}{l}", &v[..64], &v[64..])
    });
    add("cut private key", v(120), &|v| {
        let (l, k) = ("-----", "PRIVATE KEY");
        format!("{l}BEGIN {k}{l}\n{}\n{}", &v[..64], &v[64..])
    });
    add("cut key, short end", v(120), &|v| {
        let (l, k) = ("-----", "PRIVATE KEY");
        let (a, b, c) = (&v[..56], &v[56..112], &v[112..]);
        format!("{l}BEGIN {k}{l}\n{a}\n{b}\n{c}")
    });
    // quotes that are not closed on their line
    add("open quote", v(8), &|v| format!("Db{p}: \"my {v} words"));
    add("open switch", v(8), &|v| {
        format!("setup.exe /{p} 'my {v} x")
    });
    add("quoted lines", v(8), &|v| {
        format!("{p}=\"my\n{v} long\nphrase\" next")
    });
    add("here-string", v(8), &|v| format!("${p} = @\"\n{v}\n\"@"));
    // longer than any excerpt, and at the place where excerpts end
    add("long", v(3000), &|v| format!("{t}={v}"));
    for (form, at) in [("cut 240", 233), ("cut 300", 293), ("cut 400", 393)] {
        add(form, v(40), &move |v| {
            format!("{} {t}={v}", "x".repeat(at - 1 - t.len()))
        });
    }
    // without a name in front, and cut off it is no complete token any more
    add("cut jwt", v(40), &|v| {
        format!("{} {}{v}.{}{v}.{v}", "x".repeat(320), "eyJ", "eyJ")
    });
    add("cut 1200", v(40), &|v| {
        format!("{} {t}={v}", "x".repeat(1193 - 1 - t.len()))
    });
    // the second part ends behind what an evidence line keeps
    add("cut jwt 1200", v(40), &|v| {
        format!("{} {}{v}.{}{v}.{v}", "x".repeat(1110), "eyJ", "eyJ")
    });
    out
}

fn cm_record(text: &str, i: usize, kind: u8) -> String {
    format!(
        "<![LOG[{text}]LOG]!><time=\"10:{:02}:{:02}.0000000\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"{kind}\" thread=\"5\" file=\"\">\r\n",
        i / 60 % 60,
        i % 60
    )
}

/// The forms in every kind of file norn-trace reads, next to a blocker.
fn package_with_secrets(dir: &std::path::Path) -> PathBuf {
    let forms = secret_forms();
    let blocker = |i: usize| cm_record("[Win32App] lpExitCode 1603", i, 3);
    let mut ime = blocker(0);
    let mut plain = String::new();
    // the head of a cached script is shown in lines of 200 characters: a
    // token without a name that goes on behind that
    let part = "q8Zr2LmX0vTn5KcWb7Yp".repeat(2);
    let token = format!("{}Zk98{part}.{}{part}.{part}", "eyJ", "eyJ");
    let mut script = format!("# {} {token}\n", "x".repeat(150));
    let mut etl = Builder::new(1);
    let wu = Guid::parse("00000000-1111-2222-3333-555555555555").unwrap();
    let meta = synth::tl_meta("Agent", &[("Info", 1, None, None)]);
    for (i, (form, text, _)) in forms.iter().enumerate() {
        // twice: "Repeated errors"
        ime += &cm_record(&format!("failed {text}"), 2 * i + 1, 3);
        ime += &cm_record(&format!("failed {text}"), 2 * i + 2, 3);
        plain += &format!("2026-12-20 10:00:{:02} Error {text}\r\n", i % 60);
        if i < 6 {
            script += &format!("# {text}\n");
        }
        // the size of a record is limited
        if *form != "long" {
            let ts = etl.ts(100 + i as i64);
            let data = synth::w(&format!("*FAILED* 0x80070005 {text}"));
            let head = [(12, synth::traits("WUTraceLogging")), (11, meta.clone())];
            etl.event(wu, 0, 0, 2, ts, 0, &head, &data);
        }
    }
    // in a blocker line of its own: evidence of a finding, cut at 1200 characters
    // (of the repeated errors only some are shown with an example)
    let (_, cut, _) = forms.iter().find(|f| f.0 == "cut jwt 1200").unwrap();
    let line = format!("[Win32App] lpExitCode 1603 {cut}");
    ime += &cm_record(&line, 2 * forms.len() + 1, 3);
    let hs = "IMECache/HealthScripts/33333333-aaaa-4bbb-8ccc-000000000003_1/detect.ps1";
    // a binary file: a hit of the search behind more than the part that is read
    let long = "q8Zr2LmX0vTn5KcWb7Yp".repeat(300);
    let mut binary = vec![1u8; 600];
    binary.extend(format!("{}={long}Zk97vQ2 failed tool", "token").bytes());
    binary.extend([1u8; 600]);
    let named = format!("Logs/x/tool_{}=Zk99vQ2.pLmX.log", "password");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/IME/IntuneManagementExtension.log", ime.into_bytes()),
            ("Logs/x/tool.log", plain.clone().into_bytes()),
            ("Logs/x/binary.log", binary),
            (
                "Logs/x/plain.log",
                b"2026-12-20 10:00:00 Error plain\r\n".to_vec(),
            ),
            (named.as_str(), b"2026-12-20 10:00:00 Error x\r\n".to_vec()),
            ("Logs/x/report.json", plain.into_bytes()),
            ("Logs/x/WindowsUpdate.etl", etl.finish()),
            (hs, script.into_bytes()),
        ]),
    )
    .unwrap();
    input
}

/// Everything a masked analysis can show, by name.
fn shown(a: &analyze::Analysis, masked: bool) -> Vec<(String, String)> {
    let r = checked_report(a, masked);
    let mut out = vec![
        ("json".to_string(), crate::report::to_json(&r)),
        ("html".into(), crate::render::html(&r)),
        ("md".into(), crate::render::markdown(&r)),
        ("llm".into(), crate::render::llm(&r)),
    ];
    for t in explore::tree(a, masked) {
        out.push(("tree".into(), t.path));
        if let Ok(v) = explore::open(a, t.id, masked) {
            for pos in 0..v.rows.len() {
                let d = explore::row_detail(a, &v, pos, masked).unwrap();
                out.push((format!("detail {}", v.path), d.text));
            }
            let rows: Vec<String> = v.rows.into_iter().map(|r| r.text).collect();
            out.push((format!("view {}", v.path), rows.join("\n")));
        }
    }
    out
}

/// Issue #4: a secret in the package is in no output, whole or in part, in
/// whatever form and wherever a text is cut, normalised or split.
#[test]
fn secrets_never_reach_masked_output() {
    let dir = tmp("secrets");
    let a = analyze::run(&Options {
        inputs: vec![package_with_secrets(&dir)],
        ..Default::default()
    })
    .unwrap();
    let mut out = shown(&a, true);
    assert!(out.iter().any(|(_, t)| t.contains("1603")));
    // a search for what stands next to the values, and for the values
    let forms = secret_forms();
    let mut terms = vec!["failed", "password", "token", "bearer", "sid=", "tool"];
    terms.extend(forms.iter().map(|f| &f.2[0][..4]));
    for term in terms {
        let r = crate::search::search(&a, None, term, true);
        for h in r.hits {
            // what was typed may come back, nothing next to it
            let context = h
                .context
                .replace(term, "")
                .replace(&term.to_lowercase(), "");
            out.push((format!("search {term} in {}", h.path), context));
        }
    }
    let mut leaks = Vec::new();
    for (form, _, parts) in &forms {
        for (what, text) in &out {
            for part in parts.iter().filter(|p| text.contains(p.as_str())) {
                leaks.push(format!("{form} in {what}: {:.12}…", part));
            }
        }
    }
    for (what, text) in &out {
        // digits replaced by "#" ("Repeated errors")
        for part in ["Zk99", "pLmX", "Zk#", "Zk98", "Zk97"] {
            if text.contains(part) {
                leaks.push(format!("{part} in {what}"));
            }
        }
    }
    leaks.sort();
    leaks.dedup();
    assert!(
        leaks.is_empty(),
        "{} leaks:\n{}",
        leaks.len(),
        leaks.join("\n")
    );
}

/// A file is scanned once when it holds no secret; what is shown is the same as
/// with a scan each time.
#[test]
fn files_without_a_secret_are_not_scanned_again() {
    let dir = tmp("scan-once");
    let mut a = analyze::run(&Options {
        inputs: vec![package_with_secrets(&dir)],
        ..Default::default()
    })
    .unwrap();
    let known = |a: &analyze::Analysis, name: &str| {
        let id = a.tree.iter().position(|t| t.path.ends_with(name)).unwrap();
        a.no_secrets[id]
    };
    assert_eq!(a.no_secrets.len(), a.tree.len());
    assert!(known(&a, "plain.log"));
    for name in [
        "Extension.log",
        "tool.log",
        "report.json",
        "binary.log",
        ".etl",
        ".ps1",
    ] {
        assert!(!known(&a, name), "{name}");
    }
    let hits = |a: &analyze::Analysis| {
        let r = crate::search::search(a, None, "error", true);
        serde_json::to_string(&r.hits).unwrap()
    };
    let views = |a: &analyze::Analysis| {
        let all = shown(a, true).into_iter();
        all.filter(|(what, _)| what.starts_with("view "))
            .collect::<Vec<_>>()
    };
    let once = (hits(&a), views(&a));
    a.no_secrets.fill(false);
    assert_eq!(once, (hits(&a), views(&a)));
}

/// An Event Log or a trace is never taken as scanned: what its parser cannot
/// read is searched as text, and that text was not scanned while reading.
#[test]
fn event_logs_and_traces_are_never_taken_as_scanned() {
    let dir = tmp("scan-evtx");
    let zip = zip_with(&[
        ("logs/plain.log", b"tool started\nall fine\n".to_vec()),
        ("logs/broken.evtx", b"no event log, only text\n".to_vec()),
        ("logs/broken.etl", b"no trace, only text\n".to_vec()),
    ]);
    let input = dir.join("p.zip");
    std::fs::write(&input, zip).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    assert_eq!(a.no_secrets.len(), a.tree.len());
    for (t, clean) in a.tree.iter().zip(&a.no_secrets) {
        let log = t.path.ends_with(".evtx") || t.path.ends_with(".etl");
        assert!(!(log && *clean), "{}", t.path);
    }
}

/// A file that is read again from disk (spilled, kept, a folder as input) may
/// be another text by then: it is never taken as scanned.
#[test]
fn files_read_again_from_disk_are_scanned_again() {
    let dir = tmp("scan-disk");
    let a = analyze::run(&Options {
        inputs: vec![package_with_secrets(&dir)],
        mem_limit_mb: 0,
        ..Default::default()
    })
    .unwrap();
    let mut on_disk = 0;
    for (t, clean) in a.tree.iter().zip(&a.no_secrets) {
        if t.content.disk().is_some() {
            on_disk += 1;
            assert!(!clean, "{}", t.path);
        }
    }
    assert!(on_disk > 0);
}

/// Kinds are counted, values are not kept: neither "reveal" nor the HTML file
/// can show a secret again. With Mask off the texts are shown as they are.
#[test]
fn secrets_are_counted_and_cannot_be_revealed() {
    let dir = tmp("reveal");
    let a = analyze::run(&Options {
        inputs: vec![package_with_secrets(&dir)],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let count = |k: &str| r.secrets.iter().find(|s| s.0 == k).map_or(0, |s| s.1);
    for kind in [
        "password",
        "token",
        "auth-header",
        "cookie",
        "jwt",
        "private-key",
        "recovery-password",
        "cloud-key",
        "url-password",
        "access-token",
    ] {
        assert!(count(kind) >= 4, "{kind}: {:?}", r.secrets);
    }
    let html = crate::render::html(&r);
    let line = format!("{}× cookie", count("cookie"));
    assert!(html.contains("Secrets removed") && html.contains(&line));
    let real = a.masker.reveal_map();
    let coords: Vec<String> = a.coords.iter().map(|c| c.value.clone()).collect();
    let known = format!("{real:?} {:?} {coords:?} {:?}", r.secrets, a.masker.stats());
    for (form, _, parts) in secret_forms() {
        assert!(!known.contains(&parts[0]), "{form}");
        assert!(!known.contains(&parts[1]), "{form}");
    }

    // Mask off: evidence, timeline and files as in the package
    let off = checked_report(&a, false);
    assert!(off.secrets.is_empty());
    let open = shown(&a, false);
    let text = |name: &str| {
        let of = open.iter().filter(|(n, _)| n.starts_with(name));
        of.map(|(_, t)| t.as_str()).collect::<Vec<_>>().join("\n")
    };
    let (_, line, _) = &secret_forms()[0];
    for name in ["json", "html", "llm", "view", "detail"] {
        assert!(text(name).contains(line), "{name}");
    }
    let hits = crate::search::search(&a, None, &secret_forms()[0].2[0], false).hits;
    assert!(hits.iter().any(|h| h.how == "text"));
    assert!(hits.iter().any(|h| h.how == "decoded"));
}

/// A package masked by a collector looks the same afterwards.
#[test]
fn placeholders_in_a_package_stay() {
    let line = "failed for <user-1> on <host-x01af>, password=<redacted:password>, token: <upn-3>, pwd=<id-2>";
    let dir = tmp("premasked");
    let input = dir.join("d.zip");
    let log = cm_record("[Win32App] lpExitCode 1603", 0, 3) + &cm_record(line, 1, 3);
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/IntuneManagementExtension.log", log.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    assert!(
        r.timeline.iter().any(|t| t.text == line),
        "{:?}",
        r.timeline
    );
    assert!(r.secrets.is_empty(), "{:?}", r.secrets);
}

/// Values a diagnosis needs, next to names that sound like a secret.
#[test]
fn values_of_a_diagnosis_stay_readable() {
    let lines = [
        "Failed to get AAD token: 0x80072ee7 while syncing",
        "read secret: -2147024891",
        "app aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee returned 1603, token expired",
        "product {AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE} hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "Cookie: disabled at 2026-12-20 10:00:00.123",
        "CancellationToken: System.Threading.CancellationToken",
        "AuthToken: Bearer",
        "System.Xml, Version=4.0.0.0, Culture=neutral, PublicKeyToken=b77a5c561934e089",
        "Password: C:\\ProgramData\\x\\y.txt",
        "PasswordRequired=false TokenType: none KeySignTest: PASSED",
        "msiexec /i setup.msi /qn /p patch.msp -p 8080 net use returned 2",
        "Contoso.CompanyPortal_8wekyb3d8bbwe!App version 11.2.1002.0 state=Installed",
        "Second pass: 12 files, compass: north, bypass=1",
    ];
    let log: String = lines
        .iter()
        .enumerate()
        .map(|(i, l)| cm_record(l, i, 3))
        .collect();
    let dir = tmp("harmless");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/IntuneManagementExtension.log", log.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    for l in lines {
        assert!(r.timeline.iter().any(|t| t.text == l), "changed: {l}");
    }
}

/// Event-log errors no rule covers: example, source (named after its file) and
/// the rows around the blocker.
#[test]
fn event_log_errors_are_masked() {
    let dir = tmp("evtx-errors");
    let input = dir.join("d.zip");
    let log = cm_record(
        "[Win32App] lpExitCode 1603, computername: KKHOST-0815",
        0,
        3,
    );
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/IntuneManagementExtension.log", log.into_bytes())]),
    )
    .unwrap();
    let mut a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let v = "Zk7vQ2pLm";
    let text = format!("[EventID 7] Contoso: {}\r\n{v} on KKHOST-0815", "Password:");
    let source = "evtx:kkhost-0815 application";
    let mut e = crate::model::Event::new(source, "KKHOST-0815.evtx", 1, text);
    e.hide_secrets();
    e.idx = a.events.len();
    e.level = crate::model::Level::Error;
    e.component = "Contoso".into();
    e.utc = a.events[0].utc;
    a.events.push(e);
    a.subject.push(None);
    // a token without a name, at the place where an example ends
    let part = "q8Zr2LmX0vTn5KcWb7Yp".repeat(2);
    let token = format!("{}{part}.{}{part}.{part}", "eyJ", "eyJ");
    let text = format!("[EventID 8] Contoso: {} {token}", "x".repeat(1420));
    let mut e = crate::model::Event::new(source, "KKHOST-0815.evtx", 2, text);
    e.hide_secrets();
    e.idx = a.events.len();
    e.level = crate::model::Level::Error;
    e.component = "Contoso".into();
    e.utc = a.events[0].utc;
    a.events.push(e);
    a.subject.push(None);
    let r = checked_report(&a, true);
    let g = &r.unmatched_errors.groups[0];
    assert_eq!(g.source, "evtx:<host-1> application");
    assert!(g.example.contains("<redacted:password>"), "{}", g.example);
    let cut = &r.unmatched_errors.groups[1].example;
    assert!(
        cut.contains("[EventID 8]") && !cut.contains("q8Zr2L"),
        "{cut}"
    );
    let llm = crate::render::llm(&r).to_lowercase();
    assert!(llm.contains("[eventid 7]"));
    assert!(!llm.contains("kkhost") && !llm.contains(&v.to_lowercase()));
    assert!(!llm.contains("q8zr2l"));
    let off = checked_report(&a, false);
    assert_eq!(off.unmatched_errors.groups[0].source, source);
    assert!(off.unmatched_errors.groups[0].example.contains(v));
}

/// An error that names the app whose installation failed stands before one that
/// is nearer to the blocker, and the report says why (#32).
#[test]
fn unmatched_errors_that_name_a_failed_app_come_first() {
    let app = "11111111-2222-4333-8444-555555555555";
    let lines = [
        format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {app} and version: 1."),
        format!("[Win32App] policy {{\"Id\":\"{app}\",\"Name\":\"Contoso Widget\"}}"),
        "[Win32App] lpExitCode 1603".to_string(),
        "[Win32App] lpExitCode is defined as Failed".to_string(),
    ];
    let log: String = lines
        .iter()
        .enumerate()
        .map(|(i, l)| cm_record(l, i, 1))
        .collect();
    let input = tmp("unmatched-app").join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/AppWorkload.log", log.into_bytes())]),
    )
    .unwrap();
    let mut a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    assert!(
        crate::flows::failed_outcome(&a.flows[0].outcome),
        "{:?}",
        a.flows
    );
    let start = a.events[0].utc.unwrap();
    for (provider, minutes, text) in [
        ("Other", 0, "[EventID 1] Other: something else"),
        (
            "Setup",
            50,
            "[EventID 2] Setup: Contoso Widget could not be configured",
        ),
        ("Older", -20 * 24 * 60, "[EventID 3] Older: something else"),
    ] {
        let mut e =
            crate::model::Event::new("evtx:application", "Application.evtx", 1, text.into());
        e.idx = a.events.len();
        e.level = crate::model::Level::Error;
        e.component = provider.into();
        e.utc = Some(start + chrono::Duration::minutes(minutes));
        a.events.push(e);
        a.subject.push(None);
    }
    let r = checked_report(&a, true);
    let groups = &r.unmatched_errors.groups;
    let order: Vec<&str> = groups.iter().map(|g| g.provider.as_str()).collect();
    assert_eq!(order, ["Setup", "Other", "Older"]);
    assert_eq!(groups[0].failed.as_deref(), Some("Contoso Widget"));
    let md = crate::render::markdown(&r);
    let line = |p: &str| {
        let start = format!("- **{p}**");
        md.lines()
            .find(|l| l.starts_with(&start))
            .unwrap()
            .to_string()
    };
    assert!(
        line("Setup").contains("names Contoso Widget, which failed"),
        "{md}"
    );
    assert!(line("Older").contains("historical") && !line("Other").contains("historical"));
}

/// A package in which an app failed, with four errors of the event log that name
/// it and four of another provider. `apart`: hours between them, 0 for all at once.
fn with_unmatched_errors(apart: i64) -> analyze::Analysis {
    let app = "11111111-2222-4333-8444-555555555555";
    let lines = [
        format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {app} and version: 1."),
        format!("[Win32App] policy {{\"Id\":\"{app}\",\"Name\":\"Contoso Widget\"}}"),
        "[Win32App] lpExitCode 1603".to_string(),
        "[Win32App] lpExitCode is defined as Failed".to_string(),
    ];
    let log = (lines.iter().enumerate()).map(|(i, l)| cm_record(l, i, 1));
    let input = tmp("investigate").join("d.zip");
    let log = log.collect::<String>().into_bytes();
    std::fs::write(&input, zip_with(&[("Logs/IME/AppWorkload.log", log)])).unwrap();
    let mut a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let start = a.events[0].utc.unwrap();
    let end = start + chrono::Duration::days(10);
    let mut add = |level, provider: &str, at, text: String| {
        let mut e = crate::model::Event::new("evtx:application", "Application.evtx", 1, text);
        e.idx = a.events.len();
        e.level = level;
        e.component = provider.into();
        e.tz = crate::model::TzBasis::Explicit;
        e.offset_min = Some(0);
        e.utc = Some(at);
        e.local = Some(at.naive_utc());
        a.events.push(e);
        a.subject.push(None);
    };
    use crate::model::Level;
    for n in 0..4 {
        let at = end - chrono::Duration::hours(1 + apart * n);
        let text = "[EventID 2] Contoso-Setup: Contoso Widget | errorCode=5; ProcessName=<b>.exe";
        add(Level::Error, "Contoso-Setup", at, text.into());
        add(Level::Error, "Contoso-Other", at, "[EventID 1] x".into());
    }
    add(Level::Info, "Contoso-End", end, "[EventID 9] end".into());
    a.log_spans = vec![("evtx:application".into(), start, end)];
    a
}

/// The group says the same in every output, above the full list (#70).
#[test]
fn needs_investigation_is_the_same_in_every_output() {
    use crate::{investigate, render};
    let r = checked_report(&with_unmatched_errors(1), true);
    let group = &r.needs_investigation;
    let titles: Vec<&str> = group.entries.iter().map(|e| e.title.as_str()).collect();
    assert_eq!(titles, ["Contoso-Setup event 2", "Contoso-Other event 1"]);
    assert_eq!(group.entries[0].why.len(), 3, "{group:?}");
    // the list stays complete
    assert_eq!(r.unmatched_errors.groups.len(), 2);

    // a viewer of Markdown or HTML shows the text; here it is put back
    let plain = |s: String| {
        s.replace("\\|", "|")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&#39;", "'")
            .replace("&quot;", "\"")
            .replace("&amp;", "&")
    };
    let console = investigate::console(group).join("\n");
    let (md, llm, html) = (render::markdown(&r), render::llm(&r), render::html(&r));
    assert!(!html.contains("ProcessName=<b>"));
    for (name, text) in [
        ("console", console),
        ("Markdown", plain(md)),
        ("LLM", plain(llm)),
        ("HTML", plain(html)),
    ] {
        assert!(text.contains(investigate::NOTE), "{name}");
        for e in &group.entries {
            assert!(text.contains(&e.title), "{name}: {}", e.title);
            for (label, value) in investigate::facts(e) {
                assert!(text.contains(label), "{name}: {label}");
                assert!(text.contains(&value), "{name}: {value}");
            }
        }
        if matches!(name, "Markdown" | "LLM") {
            let at = |h: &str| text.find(h).unwrap();
            assert!(at("\n## Needs investigation") < at("\n## Unmatched errors"));
        }
    }
    let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
    let first = &json["needs_investigation"]["entries"][0];
    assert_eq!(first["effect"], "unknown");
    assert_eq!(first["count"], 4);
    // the window has the same words
    let js = include_str!("../../norn-app/ui/app.js");
    for text in [
        investigate::NOTE,
        investigate::FULL_LIST,
        investigate::NOT_FOUND,
        investigate::TITLE,
    ] {
        assert!(js.contains(text), "{text}");
    }
    for (label, _) in investigate::facts(&group.entries[0]) {
        assert!(js.contains(&format!("[\"{label}\", ")), "{label}");
    }
}

/// Never a blocker, never a warning (#70): with and without the group the head,
/// the numbers (the exit code follows from them), the overview, the findings and
/// the color are the same. The same package, only that the errors came all at
/// once.
#[test]
fn needs_investigation_changes_no_number() {
    let [with, without] = [1, 0].map(|apart| checked_report(&with_unmatched_errors(apart), true));
    assert_eq!(with.needs_investigation.entries.len(), 2);
    assert!(without.needs_investigation.entries.is_empty());
    let value = |r: &crate::report::Report, part: &str| {
        let mut v = serde_json::to_value(r).unwrap()[part].take();
        if let Some(m) = v.as_object_mut() {
            m.remove("duration_ms");
        }
        v
    };
    for part in ["summary", "findings", "flows", "gaps", "areas", "clusters"] {
        assert_eq!(value(&with, part), value(&without, part), "{part}");
    }
    let color = |r| {
        let html = crate::render::html(r);
        let at = html.find("<div class=\"verdict").unwrap();
        html[at..at + 24].to_string()
    };
    assert_eq!(color(&with), color(&without));
    // no finding, no row of the short timeline is made of it
    let json = serde_json::to_string(&with.findings).unwrap();
    assert!(!json.contains("Contoso-Setup") && !json.contains("Contoso-Other"));
    assert_eq!(with.key_events.len(), without.key_events.len());
}

/// An error a rule knows is in its finding, not in the group.
#[test]
fn an_error_with_a_rule_is_not_in_the_group() {
    let mut a = with_unmatched_errors(1);
    let of = |e: &&crate::model::Event| e.component == "Contoso-Other";
    let known: Vec<usize> = a.events.iter().filter(of).map(|e| e.idx).collect();
    assert_eq!(known.len(), 4);
    a.hits[0].events.extend(known);
    let r = crate::report::build(&a, true);
    let entries = &r.needs_investigation.entries;
    let titles: Vec<&str> = entries.iter().map(|e| e.title.as_str()).collect();
    assert_eq!(titles, ["Contoso-Setup event 2"]);
}

/// An empty group is not there at all.
#[test]
fn an_empty_group_is_not_shown() {
    let mut r = checked_report(&with_unmatched_errors(1), true);
    r.needs_investigation = Default::default();
    assert!(!crate::render::llm(&r).contains("Needs investigation"));
    assert!(!crate::render::markdown(&r).contains("Needs investigation"));
    assert!(!crate::render::html(&r).contains("Needs investigation"));
    assert!(crate::investigate::console(&r.needs_investigation).is_empty());
}

/// A string value written as bytes (`hex(2)`, `hex(7)`) is text only after it
/// was decoded: what the report takes from the registry (apps, versions, OS)
/// shows no secret from it, with Mask on or off.
#[test]
fn registry_strings_written_as_bytes_lose_their_secrets() {
    let hex = |s: &str| {
        let bytes = s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes);
        let bytes: Vec<String> = bytes.map(|b| format!("{b:02x}")).collect();
        bytes.join(",")
    };
    let (p, s) = ("PASSWORD", "sig");
    let v = |i: usize| format!("Zk8{i}aQ2pLmXqZk8{i}bQ2pLmXq");
    let app = "11111111-2222-4333-8444-555555555555";
    let hklm = "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft";
    let url = format!("https://files.example/a/tool.msi?sv=1&{s}={}&se=2026", v(4));
    let reg = [
        "Windows Registry Editor Version 5.00\r\n".to_string(),
        format!("{hklm}\\Windows\\CurrentVersion\\Uninstall\\{{A}}]"),
        format!("\"DisplayName\"=hex(2):{}", hex(&format!("Tool {p}={}", v(0)))),
        format!("\"DisplayVersion\"=hex(2):{}", hex(&format!("1.0 {p}={}", v(1)))),
        // an ordinary string: found when the text of the file is read
        format!("{hklm}\\Windows\\CurrentVersion\\Uninstall\\{{B}}]"),
        format!("\"DisplayName\"=\"Other {p}={}\"", v(6)),
        format!("{hklm}\\EnterpriseDesktopAppManagement\\S-0-0-00-0000000000-0000000000-000000000-000\\MSI\\{{{app}}}]"),
        "\"Status\"=dword:0000003c".to_string(),
        "\"LastError\"=dword:00000643".to_string(),
        format!("\"DownloadUrlList\"=hex(7):{}", hex(&url)),
        format!("\"ProductCode\"=hex(2):{}", hex(&format!("{{{app}}} {p}={}", v(3)))),
        format!("{hklm}\\Windows NT\\CurrentVersion]"),
        format!("\"ProductName\"=hex(2):{}", hex(&format!("Windows {p}={}", v(5)))),
        "\"CurrentBuild\"=\"26100\"".to_string(),
    ];
    let dir = tmp("reg-bytes");
    let input = dir.join("d.zip");
    let ime = cm_record("[Win32App] lpExitCode 1603", 0, 3);
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/IME/IntuneManagementExtension.log", ime.into_bytes()),
            ("Registry/dump.reg", reg.join("\r\n").into_bytes()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    // read at all: the app from the registry is in the report
    assert!(a
        .installed
        .iter()
        .any(|(name, _)| name.starts_with("Tool ")));
    let mut leaks = Vec::new();
    for masked in [true, false] {
        for (what, text) in shown(&a, masked) {
            // the reader shows the file as it is; with Mask off also its text
            if !masked && (what.starts_with("view ") || what.starts_with("detail ")) {
                continue;
            }
            for i in 0..7 {
                if text.contains(&v(i)[..12]) {
                    leaks.push(format!("value {i} in {what}, masked {masked}"));
                }
            }
        }
    }
    assert!(leaks.is_empty(), "{}", leaks.join("\n"));
    let r = checked_report(&a, true);
    assert!(
        r.secrets.iter().map(|s| s.1).sum::<usize>() >= 5,
        "{:?}",
        r.secrets
    );
}

/// Names in the fields taken from the registry (version, app ID, package, OS)
/// are masked like the name of the app; version numbers, GUIDs and product
/// codes stay readable.
#[test]
fn names_in_versions_ids_and_packages_are_masked() {
    let app = "{11111111-2222-4333-8444-555555555555}";
    let win32 = "66666666-7777-4888-8999-aaaaaaaaaaaa";
    let hklm = "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft";
    let edam = format!(
        "{hklm}\\EnterpriseDesktopAppManagement\\S-0-0-00-0000000000-0000000000-000000000-000\\MSI"
    );
    let reg = [
        "Windows Registry Editor Version 5.00\r\n".to_string(),
        format!("{hklm}\\Windows\\CurrentVersion\\Uninstall\\{{A}}]"),
        "\"DisplayName\"=\"Tool A\"".to_string(),
        "\"DisplayVersion\"=\"1.2 built by zzperson on ZZHOST-777\"".to_string(),
        format!("{hklm}\\Windows\\CurrentVersion\\Uninstall\\{{B}}]"),
        "\"DisplayName\"=\"Tool B\"".to_string(),
        "\"DisplayVersion\"=\"11.2.1002.0\"".to_string(),
        format!("{edam}\\{app}]"),
        "\"Status\"=dword:0000003c".to_string(),
        format!("\"ProductCode\"=\"{app}\""),
        "\"ProductVersion\"=\"4.5.6-rc1\"".to_string(),
        "\"DownloadUrlList\"=\"https://files.example/a/tool-4.5.6-x64.msi\"".to_string(),
        format!("{edam}\\Other]"),
        "\"Status\"=dword:0000003c".to_string(),
        "\"ProductCode\"=\"Tool of zzperson\"".to_string(),
        "\"ProductVersion\"=\"7 (ZZHOST-777)\"".to_string(),
        "\"DownloadUrlList\"=\"https://files.example/a/tool_zzperson.msi\"".to_string(),
        format!("{hklm}\\IntuneManagementExtension\\Win32Apps\\00000000-0000-0000-0000-000000000000\\{win32}_1\\EnforcementStateMessage]"),
        "\"EnforcementStateMessage\"=\"{\\\"EnforcementState\\\":5000,\\\"ErrorCode\\\":-2147023293}\"".to_string(),
        format!("{hklm}\\Windows NT\\CurrentVersion]"),
        "\"ProductName\"=\"Windows 11 image of zzperson\"".to_string(),
        "\"DisplayVersion\"=\"25H2\"".to_string(),
        "\"CurrentBuild\"=\"26200\"".to_string(),
    ];
    // the app's GUID directly behind "user": it is an identity in texts
    let ime = cm_record("[Win32App] lpExitCode 1603", 0, 3)
        + &cm_record("C:\\Users\\zzperson\\x on computername=ZZHOST-777", 1, 3)
        + &cm_record(&format!("done for user {win32}"), 2, 3);
    let dir = tmp("b5");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/IME/IntuneManagementExtension.log", ime.into_bytes()),
            ("Registry/dump.reg", reg.join("\r\n").into_bytes()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let open = format!("{:?}", checked_report(&a, false).installed);
    assert!(open.contains("zzperson on ZZHOST-777"), "{open}");
    for (what, text) in shown(&a, true) {
        let low = text.to_lowercase();
        for name in ["zzperson", "zzhost"] {
            assert!(!low.contains(name), "{name} in {what}");
        }
    }
    let r = checked_report(&a, true);
    let version = |n: &str| &r.installed.iter().find(|i| i.0 == n).unwrap().1;
    assert_eq!(version("Tool B"), "11.2.1002.0");
    assert_eq!(version("Tool A"), "1.2 built by <user-1> on <host-1>");
    let msi = r.apps.iter().find(|x| x.id == app).expect("product code");
    assert_eq!(msi.version, "4.5.6-rc1");
    assert_eq!(msi.package, "tool-4.5.6-x64.msi");
    assert!(r.apps.iter().any(|x| x.id == win32 && x.version == "1"));
    let os = |v: &str| r.os.iter().any(|o| o.value == v);
    assert!(os("25H2") && os("26200") && os("Windows 11 image of <user-1>"));
}

/// Bytes of a log that are no text are a gap of the package that names the
/// file and their number; the entries around them are read (#7).
#[test]
fn bytes_that_are_no_text_become_a_gap() {
    let mut log = vec![0xEF, 0xBB, 0xBF];
    log.extend(cm_record("first entry", 0, 1).into_bytes());
    log.extend(
        cm_record("second \u{FFFF} entry", 1, 1)
            .replace('\u{FFFF}', "\0")
            .into_bytes(),
    );
    let at = log.iter().position(|b| *b == 0).unwrap();
    log.splice(at..=at, [0xFF, 0xFE, 0xFF]);
    log.extend(cm_record("third entry", 2, 1).into_bytes());
    let dir = tmp("undecoded");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/IntuneManagementExtension.log", log)]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let gap: Vec<_> = a
        .gaps
        .iter()
        .filter(|g| g.why.contains("not decodable"))
        .collect();
    assert_eq!(gap.len(), 1, "{:?}", a.gaps);
    assert!(
        gap[0]
            .what
            .ends_with("Logs/IME/IntuneManagementExtension.log"),
        "{}",
        gap[0].what
    );
    assert_eq!(gap[0].why, "3 bytes not decodable");
    assert_eq!(gap[0].kind, crate::model::GapKind::Damaged);
    assert_eq!(gap[0].sources, ["intunemanagementextension"]);
    let found: Vec<&str> = a.events.iter().map(|e| e.first_line()).collect();
    assert_eq!(found.len(), 3, "{found:?}");
    assert!(found[1].starts_with("second ") && found[1].ends_with(" entry"));
    // a file that is text throughout has no such gap
    let dir = tmp("decoded");
    let input = dir.join("d.zip");
    let clean = cm_record("Gr\u{F6}\u{DF}e \u{2013} gepr\u{FC}ft", 0, 1);
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/IntuneManagementExtension.log", clean.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    assert!(a.gaps.iter().all(|g| !g.why.contains("not decodable")));
}

/// Rotated logs are read, what is not read is counted, and the facts of the
/// collector fill the coordinates (#9).
#[test]
fn rotated_logs_and_facts_of_the_collector() {
    let ime = |m: &str| {
        format!("<![LOG[{m}]LOG]!><time=\"10:00:00.0000000\" date=\"12-20-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n").into_bytes()
    };
    let system = serde_json::json!({
        "device": {"hostname": "PC-4711", "manufacturer": "Contoso", "model": "Book 5", "serial": "ZX81K4711"},
        "windows": {"product_name": "Microsoft Windows 11 Enterprise", "build": "26100", "ubr": "4321", "display_version": "24H2"},
        "user": {"upn": "kim@contoso.example", "process_user": "CONTOSO\\kim"},
        "entra": {"AzureAdJoined": "YES", "DomainJoined": "NO", "TenantName": "Contoso Test"}
    });
    let updates = "history:\n  [1]\n    title: Update A\n    result: failed\n  [2]\n    title: Update B\n    result: failed\n";
    let run = |name: &str, engine: &str| {
        let log = serde_json::json!({"engine": engine, "steps": [], "files": []});
        let input = tmp(name).join("T1.zip");
        let files = [
            ("collector-log.json", log.to_string().into_bytes()),
            ("system.json", system.to_string().into_bytes()),
            (
                "Diagnostics/WindowsUpdates.txt",
                updates.as_bytes().to_vec(),
            ),
            (
                "Logs/IME/IntuneManagementExtension.log.1",
                ime("older entry"),
            ),
            ("Logs/IME/IntuneManagementExtension.log", ime("newer entry")),
            ("Screenshots/1.png", b"x".to_vec()),
            ("Logs/IME/copy.PC-4711", b"x".to_vec()),
        ];
        std::fs::write(&input, zip_with(&files)).unwrap();
        analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap()
    };
    let a = run("rotated", "norn-collect");
    let of_ime = a
        .events
        .iter()
        .filter(|e| e.source == "intunemanagementextension");
    assert_eq!(of_ime.count(), 2, "{:?}", a.sources);
    let gap = a
        .gaps
        .iter()
        .find(|g| g.what.starts_with("2 file(s)"))
        .expect("gap");
    assert!(
        gap.why.contains(".png: 1") && gap.why.contains("others: 1"),
        "{gap:?}"
    );
    assert!(!gap.why.contains("4711"), "{gap:?}");
    // the text of the update history is no log
    assert!(!a
        .events
        .iter()
        .any(|e| e.file.ends_with("WindowsUpdates.txt")));
    let tree = |n: &str| a.tree.iter().find(|t| t.path.ends_with(n)).unwrap().kind;
    assert_eq!(
        (tree("WindowsUpdates.txt"), tree(".log.1")),
        ("data", "log")
    );
    let get = |k: &str| {
        let c = a.coords.iter().find(|c| c.key == k);
        c.map(|c| c.value.as_str()).unwrap_or_default()
    };
    for (k, v) in [
        ("host", "PC-4711"),
        ("os", "Microsoft Windows 11 Enterprise"),
        ("build", "26100.4321 (24H2)"),
        ("model", "Contoso Book 5"),
        ("serial", "ZX81K4711"),
        ("upn", "kim@contoso.example"),
        ("join", "Entra joined"),
        ("tenant", "Contoso Test"),
    ] {
        assert_eq!(get(k), v, "{k}");
    }
    let masked = format!("{:?}", checked_report(&a, true).coords);
    for v in ["4711", "kim@", "Contoso Test"] {
        assert!(!masked.contains(v), "{masked}");
    }

    // the same names from another tool are left alone
    let a = run("rotated-other", "other");
    assert!(a
        .events
        .iter()
        .any(|e| e.file.ends_with("WindowsUpdates.txt")));
    assert!(
        !a.coords.iter().any(|c| c.key == "serial"),
        "{:?}",
        a.coords
    );
}

/// The device state says who ran dsregcmd, and its name stays masked (#45).
#[test]
fn the_device_state_says_who_ran_dsregcmd() {
    for (n, account, context, want) in [
        (1, "CONTOSO\\PC-7$", "", Some("system")),
        (2, "CONTOSO\\kkmeier", "", Some("user")),
        (
            3,
            "CONTOSO\\kkmeier",
            " User Context : UN-ELEVATED User\r\n",
            Some("user, not elevated"),
        ),
        (
            4,
            "",
            " User Context : SYSTEM\r\n",
            Some("unknown account, elevated"),
        ),
        (5, "", "", None),
    ] {
        let text = format!(
            "| Device State |\r\n AzureAdJoined : YES\r\n Executing Account Name : {account}\r\n{context}"
        );
        let dir = tmp(&format!("dsreg-ran-{n}"));
        let input = dir.join("d.zip");
        std::fs::write(&input, zip_with(&[("dsregcmd.txt", text.into_bytes())])).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        let r = checked_report(&a, true);
        let ran = r.device.iter().find(|(k, _)| k == "dsregcmd: ran as");
        assert_eq!(ran.map(|x| x.1.as_str()), want, "{n}");
        let md = crate::render::markdown(&r);
        if let Some(w) = want {
            assert!(md.contains(&format!("- dsregcmd: ran as: {w}\n")), "{md}");
        }
        assert!(!md.contains("kkmeier"), "{md}");
    }
}

/// Which account ran the installer is read from the session line of each
/// attempt; an attempt that names none is "unknown", never a guess.
#[test]
fn app_flows_name_the_account_of_the_last_attempt() {
    let id = |n: u32| format!("22222222-aaaa-4bbb-8ccc-{n:012}");
    let mut log = String::new();
    let mut i = 0;
    let mut attempt = |n: u32, launch: &str, exit: i32| {
        for m in [
            format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {} and version: 1.", id(n)),
            format!("[Win32App] {launch}"),
            "[Win32App] Create installer process successfully.".into(),
            "[Win32App] Installation is done, collecting result".into(),
            format!("[Win32App] lpExitCode {exit}"),
            format!("[Win32App] Setting enforcementState as: Error with lpExitCode: {exit} without mapping"),
            "[Win32App][ExecutionActionHandler] Handler completed with action status: Failed.".into(),
        ] {
            log += &cm_record(&m, i, 1);
            i += 1;
        }
    };
    let (machine, user) = (
        "Launch Win32AppInstaller in machine session",
        "Launch Win32AppInstaller in user session",
    );
    attempt(1, machine, 1603);
    attempt(2, user, 1603);
    attempt(3, "Launch Win32AppInstaller", 1603);
    // the last attempt counts, also when it names no session
    attempt(4, user, 1603);
    attempt(4, machine, 1603);
    attempt(5, user, 1603);
    attempt(5, "Launch Win32AppInstaller", 1603);
    // only looked at, nothing ran
    log += &cm_record(&format!("[Win32App] Detection for policy with id: {} resulted in action status: Success and detection state: Detected.", id(6)), i, 1);

    let dir = tmp("account");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/AppWorkload.log", log.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
    let flow = |n: u32| {
        json["flows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["id"] == id(n).as_str())
            .unwrap_or_else(|| panic!("no flow {n}"))
    };
    let md = crate::render::markdown(&r);
    let html = crate::render::html(&r);
    let html = &html[html.find("<h2>Flows").unwrap()..];
    for (n, want, elevated) in [
        (1, "system", "yes"),
        (2, "user", "unknown"),
        (3, "unknown", "unknown"),
        (4, "system", "yes"),
        (5, "unknown", "unknown"),
    ] {
        let x = &flow(n)["execution"];
        assert_eq!(x["account"], want, "app {n}");
        assert_eq!(x["elevated"], elevated, "app {n}");
        assert_eq!(x["evidence"].is_u64(), want != "unknown", "app {n}");
        let row = md
            .lines()
            .find(|l| l.starts_with("| win32 |") && l.contains(&id(n)))
            .unwrap();
        assert!(row.contains(&format!("| {want} |")), "{row}");
        let at = html.find(&id(n)).unwrap();
        assert!(
            html[at..]
                .split("</tr>")
                .next()
                .unwrap()
                .contains(&format!("<td>{want}</td>")),
            "app {n}"
        );
    }
    assert!(flow(6)["execution"].is_null());
    // each attempt keeps its own session
    let sessions: Vec<&str> = flow(4)["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| s["detail"].as_str())
        .filter(|d| d.ends_with("session"))
        .collect();
    assert_eq!(sessions, ["user session", "machine session"]);
}

/// What the package tells about apps and platform scripts without a name (#82):
/// a hint with its source in every report, never the name.
#[test]
fn apps_and_scripts_without_a_name_have_a_hint() {
    let app = |n: u32| format!("44444444-aaaa-4bbb-8ccc-{n:012}");
    let script = |n: u32| format!("55555555-aaaa-4bbb-8ccc-{n:012}");
    let user = "33333333-aaaa-4bbb-8ccc-000000000001";
    let mut i = 0;
    let mut text = |lines: &[String]| -> Vec<u8> {
        let mut o = String::new();
        for m in lines {
            i += 1;
            o += &cm_record(m, i, 1);
        }
        o.into_bytes()
    };
    let stars = "*".repeat(79);
    // 3.x starts with stars, 4.x with dashes and another word
    let session = |package: &str, how: &str, app: &str| {
        vec![
            stars.clone(),
            stars.clone(),
            format!("[Initialization] :: [{package}] {how} started."),
            stars.clone(),
            format!("[Installation] :: Working in C:\\Windows\\IMECache\\{app}_1\\Files"),
            if how == "setup" {
                format!("{package} Installation completed with exit code [0].")
            } else {
                format!("[{package}] {how} completed in [3.2] seconds with exit code [0].")
            },
            "-".repeat(79),
        ]
    };
    let start = |n: u32| {
        format!(
            "[PowerShell] Processing policy with id = {} for user {user}",
            script(n)
        )
    };
    let run = |n: u32, out: &str| {
        vec![
            format!("Adding argument powershell with value C:\\Program Files (x86)\\Microsoft Intune Management Extension\\Policies\\Scripts\\{user}_{}.ps1 to the named argument list.", script(n)),
            "Powershell exit code is 0".into(),
            format!("write output done. output = {out}\n, error = \n"),
        ]
    };
    let transcript =
        |file: &str| format!("Transcript started, output file is C:\\Logs\\{file}.log");
    // the first log holds the sessions of two apps
    let two = [
        session("Contoso_Reader_1.0_x64_EN_01", "setup", &app(1)),
        session("Contoso_Writer_2.0_x64_EN_01", "setup", &app(2)),
    ]
    .concat();
    // a later log of the first app, which names the folder of the second one
    let mut later = session("Contoso_Reader_1.1_x64_EN_01", "install", &app(1));
    let other = format!(
        "[Installation] :: Found C:\\Windows\\IMECache\\{}_1",
        app(2)
    );
    later.insert(5, other);
    let files = [
        ("Logs/A_PSAppDeployToolkit_Install.log", text(&two)),
        ("Logs/B_PSAppDeployToolkit_Install.log", text(&later)),
        // the toolkit without the data of an app
        (
            "Logs/C_PSAppDeployToolkit_Install.log",
            text(&session(
                "PSAppDeployToolkit_4.1.0_EN_01",
                "install",
                &app(3),
            )),
        ),
        (
            "Logs/D_PSAppDeployToolkit_Install.log",
            text(&session("Contoso_Named_1.0_x64_EN_01", "setup", &app(4))),
        ),
        (
            "Logs/E_PSAppDeployToolkit_Install.log",
            text(&session("kim.example_Tool_1.0", "setup", &app(5))),
        ),
        (
            "Logs/IME/IntuneManagementExtension.log",
            text(&[
                start(1),
                start(2),
                start(3),
                "opened C:\\Users\\kim.example\\Desktop".into(),
            ]),
        ),
        (
            "Logs/IME/AgentExecutor.log",
            text(
                &[
                    run(1, &transcript("Contoso_Fonts")),
                    run(2, "all fine"),
                    run(3, &transcript("kim.example_Fix")),
                ]
                .concat(),
            ),
        ),
    ];
    let input = tmp("hints").join("d.zip");
    std::fs::write(&input, zip_with(&files)).unwrap();
    let mut a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    a.apply_names(&[(app(4), "Named App".to_string())].into());
    let flow = |id: &str| a.flows.iter().find(|f| f.id == id).unwrap();
    let hint = |id: &str| {
        flow(id)
            .hint
            .as_ref()
            .map(|h| (h.text.as_str(), h.source.as_str()))
    };
    for (id, want) in [
        (
            app(1),
            Some(("Contoso_Reader_1.1_x64_EN_01", "package log")),
        ),
        (app(3), None),
        (script(1), Some(("Contoso_Fonts", "transcript"))),
        (script(2), None),
        (script(3), Some(("kim.example_Fix", "transcript"))),
    ] {
        assert_eq!(hint(&id), want, "{id}");
        assert_eq!(flow(&id).name, None);
    }
    // the second session of one log is of another app
    let names = crate::flows::package_names(&a.events);
    assert_eq!(names[&app(2)], "Contoso_Writer_2.0_x64_EN_01");
    assert_eq!(flow(&app(4)).title(), "Named App");
    assert_eq!(flow(&app(3)).title(), "(name not in the logs)");
    let label = a.subject_label(&app(1));
    assert_eq!(
        label,
        format!("App 44444444 · Contoso_Reader_1.1_x64_EN_01 ({})", app(1))
    );
    assert!(a
        .subject_label(&script(1))
        .starts_with("Script 55555555 · Contoso_Fonts ("));
    assert_eq!(a.subject_label(&app(3)), app(3));

    let r = checked_report(&a, true);
    let html = crate::render::html(&r);
    assert!(html.contains("Contoso_Reader_1.1_x64_EN_01 (from the package log)"));
    assert!(html.contains("Contoso_Fonts (from the transcript)"));
    let all = [
        html,
        crate::render::markdown(&r),
        crate::render::llm(&r),
        crate::report::to_json(&r),
    ];
    for t in &all {
        assert!(!t.contains("kim.example"));
    }
    assert!(!all[0].contains("Contoso_Named_1.0_x64_EN_01 (from"));
}

/// The agent says who runs a platform script and how it ended, in the thread of
/// the run (#45). Wording from a log quoted on Microsoft Q&A (question 111103).
#[test]
fn platform_scripts_name_their_account() {
    let id = |n: u32| format!("55555555-aaaa-4bbb-8ccc-{n:012}");
    let user = "33333333-aaaa-4bbb-8ccc-000000000001";
    let mut log = String::new();
    let mut i = 0;
    let mut add = |m: &str, thread: u32| {
        log += &cm_record(m, i, 1).replace("thread=\"5\"", &format!("thread=\"{thread}\""));
        i += 1;
    };
    let start = |n: u32| {
        format!(
            "[PowerShell] Processing policy with id = {} for user {user}",
            id(n)
        )
    };
    let end = |n: u32, how: &str| {
        format!(
            "[PowerShell] User Id = {user}, Policy id = {}, policy result = {how}",
            id(n)
        )
    };
    let run_as = |a: &str| format!("[PowerShell] The policy needs be run as {a}");
    // two runs at the same time
    add(&start(1), 11);
    add("[PowerShell] Hash validation pass.", 11);
    add(&start(2), 12);
    add(&run_as("User"), 11);
    add("[PowerShell] After impersonation: CONTOSO\\kim.example", 11);
    add(&run_as("System"), 12);
    add("PowerShell: Running mode = 1", 11);
    add("Launch powershell executor in user session", 11);
    add(&end(2, "Failed"), 12);
    add(&end(1, "Success"), 11);
    // names no account; the one of the run before does not count
    add(&start(3), 11);
    add("Powershell execution is done, exitCode = 7", 11);
    add(&end(3, "Failed"), 11);
    // the last run counts; only the start names the account
    for (session, how) in [("user", "Failed"), ("machine", "Success")] {
        add(&start(4), 11);
        add(
            &format!("Launch powershell executor in {session} session"),
            11,
        );
        add(&end(4, how), 11);
    }
    // the agent calls it failed although the exit code is 0
    add(&start(6), 11);
    add("Powershell execution is done, exitCode = 0", 11);
    add(&end(6, "Failed"), 11);
    // the run goes on in another thread, where script 6 ran before
    add(&start(7), 21);
    add("[PowerShell] Decryption is done.", 21);
    add(&run_as("System"), 11);
    add("Launch powershell executor in machine session", 11);
    add("Powershell execution is done, exitCode = 0", 11);
    add(&end(7, "Success"), 11);
    // now in the thread where script 7 began
    add(&start(8), 11);
    add(&run_as("User"), 21);
    add("Powershell execution is done, exitCode = 5", 21);
    add(&end(8, "Failed"), 21);
    // two that swap their threads
    add(&start(9), 31);
    add(&start(10), 32);
    add(&run_as("System"), 32);
    add(&run_as("User"), 31);
    add("Powershell execution is done, exitCode = 3", 32);
    add(&end(9, "Failed"), 32);
    add(&end(10, "Success"), 31);
    // a run without its result says nothing about the next one
    add(&start(11), 41);
    add(&run_as("User"), 42);
    add(&start(12), 41);
    add(&run_as("System"), 42);
    add(&end(12, "Success"), 42);
    // the line in the thread of script 13 is of script 14, whose result comes in
    // a third thread: without a result of 13 nobody knows whose it was
    add(&start(13), 51);
    add(&start(14), 52);
    add(&run_as("User"), 51);
    add("Powershell execution is done, exitCode = 9", 51);
    add(&end(14, "Failed"), 53);
    // alone, the run of a cut-off log keeps its account
    add("Agent Started in OnStart", 1);
    add(&start(15), 61);
    add(&run_as("System"), 61);
    // cut off
    add(&start(5), 11);

    let input = tmp("script-account").join("d.zip");
    let name = "Logs/IME/IntuneManagementExtension.log";
    std::fs::write(&input, zip_with(&[(name, log.into_bytes())])).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let flow = |n: u32| a.flows.iter().find(|f| f.id == id(n)).unwrap();
    for (n, account, outcome) in [
        (1, "user", "Success"),
        (2, "system", "Failed"),
        (3, "unknown", "Exit 7"),
        (4, "system", "Success"),
        (5, "unknown", "Started"),
        (6, "unknown", "Failed"),
        (7, "system", "Success"),
        (8, "user", "Exit 5"),
        (9, "system", "Exit 3"),
        (10, "user", "Success"),
        (11, "unknown", "Started"),
        (12, "system", "Success"),
        (13, "unknown", "Started"),
        (14, "unknown", "Failed"),
        (15, "system", "Started"),
    ] {
        let f = flow(n);
        let x = f.execution.as_ref().unwrap();
        assert_eq!(
            (x.account.as_str(), f.outcome.as_str()),
            (account, outcome),
            "script {n}"
        );
        assert_eq!(f.kind, "script");
        assert_eq!(x.user_id.is_some(), account == "user", "script {n}");
    }
    // one start per run, the result line is none
    let steps = |n: u32| {
        flow(n)
            .steps
            .iter()
            .map(|s| s.kind.as_str())
            .collect::<Vec<_>>()
    };
    assert_eq!(steps(1), ["start", "result"]);
    assert_eq!(steps(7), ["start", "exit", "result"]);
    assert_eq!(steps(9), ["start", "exit", "result"]);
    assert_eq!(steps(10), ["start", "result"]);
    assert_eq!(steps(4), ["start", "result", "start", "result"]);
    let r = checked_report(&a, true);
    let json = crate::report::to_json(&r);
    assert!(!json.contains(user) && !json.contains("kim.example"));
}

/// The user a remediation ran as is masked in the new field like everywhere
/// else, and its flow shows the same account.
#[test]
fn the_user_of_a_remediation_is_masked_in_its_context() {
    let (user, policy) = (
        "33333333-aaaa-4bbb-8ccc-000000000001",
        "44444444-aaaa-4bbb-8ccc-000000000001",
    );
    let log: String = [
        format!("[HS] Runner..................... Processing user session 1, userId: {user}, userSID:  ..................... "),
        format!("[HS] ProcessScript PolicyId: {policy} PolicyType: 6"),
        format!("[HS] Processing policy with id = {policy}"),
        "[HS] The policy needs be run as User".into(),
        "[HS] exit code of the script is 0".into(),
        format!("[HS] the pre-remdiation detection script compliance result for {policy} is True"),
    ]
    .iter()
    .enumerate()
    .map(|(i, m)| cm_record(m, i, 1))
    .collect();
    let dir = tmp("hs-user");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/HealthScripts.log", log.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let json = |masked: bool| -> serde_json::Value {
        let r = checked_report(&a, masked);
        serde_json::from_str(&crate::report::to_json(&r)).unwrap()
    };
    for (masked, r) in [(false, json(false)), (true, json(true))] {
        let run = &r["remediations"][0]["run_list"][0];
        for x in [
            &run["execution"],
            &r["remediations"][0]["execution"],
            &r["flows"][0]["execution"],
        ] {
            assert_eq!(x["account"], "user");
            assert_eq!(x["user_id"], run["user_id"]);
            assert_eq!(x["user_id"] == user, !masked, "{x}");
        }
    }
}

/// A PSADT log names the account of every session; an app flow takes it where
/// the agent does not say who ran the installer (#45).
#[test]
fn psadt_sessions_name_their_account() {
    use crate::model::{Account, Elevated};
    let id = |n: u32| format!("77777777-aaaa-4bbb-8ccc-{n:012}");
    let system = "NT AUTHORITY\\SYSTEM";
    // one session of a package log
    let session = |n: u32, account: Option<&str>, more: &str| -> Vec<String> {
        let mut v = vec!["*".repeat(79), "*".repeat(79)];
        v.push(format!(
            "[Initialization] :: The folder is C:\\Windows\\IMECache\\{}_1",
            id(n)
        ));
        v.extend(account.map(|a| format!("[Initialization] :: Current User is [{a}]")));
        v.push("[Initialization] :: The active logged on user is [CONTOSO\\kim].".into());
        v.push(format!("[Installation] :: {more}"));
        v.push(
            "[Installation] :: Contoso_App_1.0 Installation completed with exit code [1603]."
                .into(),
        );
        v.push("*".repeat(79));
        v
    };
    let launch = |n: u32, session: &str| -> Vec<String> {
        vec![
            format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {} and version: 1.", id(n)),
            format!("[Win32App] Launch Win32AppInstaller{session}"),
        ]
    };
    let no_admin = "[PSAppDeployToolkit] has an XML config file option [Toolkit_RequireAdmin] set to [True] so as to require Administrator rights for the toolkit to function.";
    // (app, lines of the agent, sessions of the package log)
    let apps = [
        (1, vec![], vec![session(1, Some(system), "-")]),
        (2, vec![], vec![session(2, Some("CONTOSO\\kim"), "-")]),
        // the last session counts, also when it names no account
        (
            3,
            vec![],
            vec![
                session(3, Some("CONTOSO\\kim"), "-"),
                session(3, Some("NT-AUTORITÄT\\SYSTEM"), "-"),
            ],
        ),
        (
            4,
            vec![],
            vec![session(4, Some(system), "-"), session(4, None, "-")],
        ),
        (5, vec![], vec![session(5, Some("CONTOSO\\kim"), no_admin)]),
        // the agent says that it ran, not who
        (6, launch(6, ""), vec![session(6, Some(system), "-")]),
        // the agent says it itself
        (
            7,
            launch(7, " in user session"),
            vec![session(7, Some("CONTOSO\\kim"), no_admin)],
        ),
        // neither SYSTEM nor a user
        (
            8,
            vec![],
            vec![session(8, Some("NT AUTHORITY\\LOCAL SERVICE"), "-")],
        ),
        // 4.x starts with one divider; the session before broke off
        (
            9,
            vec![],
            vec![
                session(9, Some(system), "-")[..5].to_vec(),
                session(9, Some("CONTOSO\\kim"), "-")[1..].to_vec(),
            ],
        ),
    ];
    let mut i = 0;
    let mut text = |lines: &[String]| -> String {
        lines
            .iter()
            .map(|m| {
                i += 1;
                cm_record(m, i, 1)
            })
            .collect()
    };
    let mut agent = String::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    for (n, ime, sessions) in &apps {
        agent += &text(ime);
        files.push((
            format!("Logs/App{n}_PSAppDeployToolkit_Install.log"),
            text(&sessions.concat()).into_bytes(),
        ));
    }
    files.push(("Logs/IME/AppWorkload.log".into(), agent.into_bytes()));
    let files: Vec<(&str, Vec<u8>)> = files.iter().map(|f| (f.0.as_str(), f.1.clone())).collect();

    let dir = tmp("psadt-session");
    let rules = dir.join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    std::fs::write(
        rules.join("x.yaml"),
        "- id: ASK-USER\n  severity: warning\n  title: T\n  cause: C\n  fix: F\n  match:\n    source: '^psadt$'\n    regex: 'The folder is'\n    context: user\n",
    )
    .unwrap();
    let input = dir.join("d.zip");
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        rules_dir: Some(rules),
        ..Default::default()
    })
    .unwrap();
    for (n, account, elevated) in [
        (1, Account::System, Elevated::Yes),
        (2, Account::User, Elevated::Unknown),
        (3, Account::System, Elevated::Yes),
        (4, Account::Unknown, Elevated::Unknown),
        (5, Account::User, Elevated::No),
        (6, Account::System, Elevated::Yes),
        (7, Account::User, Elevated::No),
        (8, Account::Unknown, Elevated::Unknown),
        (9, Account::User, Elevated::Unknown),
    ] {
        let f = a.flows.iter().find(|f| f.id == id(n));
        let x = f.and_then(|f| f.execution.clone()).expect("ran");
        assert_eq!((x.account, x.elevated), (account, elevated), "app {n}");
        let line = x.evidence.map(|e| a.events[e].message.as_str());
        match (n, account) {
            (_, Account::Unknown) => assert_eq!(line, None, "app {n}"),
            (7, _) => assert!(line.unwrap().contains("in user session"), "{line:?}"),
            _ => assert!(line.unwrap().contains("Current User is"), "{line:?}"),
        }
    }
    // every view says it in the same words
    let r = checked_report(&a, false);
    let (md, llm) = (crate::render::markdown(&r), crate::render::llm(&r));
    let html = crate::render::html(&r);
    for (n, want) in [
        (1, "system"),
        (2, "user"),
        (4, "unknown"),
        (5, "user, not elevated"),
        (7, "user, not elevated"),
    ] {
        for (view, text) in [("markdown", &md), ("llm", &llm)] {
            let table = text.split("## Failed flows").nth(1).expect(view);
            let row = table.lines().find(|l| l.contains(&id(n))).expect(view);
            assert!(row.contains(&format!("| {want} |")), "{view}: {row}");
        }
        let flows = html.split("<h2>Flows").nth(1).unwrap();
        let row = flows.split("<tr class").find(|l| l.contains(&id(n)));
        let row = row.unwrap_or_default();
        assert!(
            row.contains(&format!("<td>{want}</td>")),
            "app {n}: {row:.600}"
        );
    }
    // a rule can ask for it, also in the lines before the account is named
    let hits: usize = a
        .hits
        .iter()
        .filter(|h| a.rules[h.rule].def.id == "ASK-USER")
        .map(|h| h.count)
        .sum();
    assert_eq!(hits, 5);
}

/// Every session of a PSADT log keeps its own account: 4.1 divides them by
/// dashes, and two processes can write to one file at the same time (#45).
/// The reports show no name of the account when they are masked.
#[test]
fn psadt_sessions_are_not_mixed() {
    use crate::model::Account::{self, System, Unknown, User};
    let app = "77777777-aaaa-4bbb-8ccc-000000000001";
    for divider in ["*", "-"] {
        let line = divider.repeat(79);
        // (process, text, account of the line)
        let steps: Vec<(u32, String, Option<Account>)> = vec![
            (1, line.clone(), None),
            (
                1,
                format!("The folder is C:\\Windows\\IMECache\\{app}_1"),
                Some(System),
            ),
            (
                1,
                "Current User is [NT AUTHORITY\\SYSTEM]".into(),
                Some(System),
            ),
            (2, line.clone(), None),
            (2, "early, second process".into(), Some(User)),
            (1, "first process".into(), Some(System)),
            (2, "Current User is [FABRIKAM\\kimdoe]".into(), Some(User)),
            (1, "first process again".into(), Some(System)),
            (
                2,
                "Installation completed with exit code [1603].".into(),
                Some(User),
            ),
            (2, line.clone(), None),
            // the next one names no account, the id of the process is used again
            (2, line.clone(), None),
            (2, "no account".into(), Some(Unknown)),
        ];
        let log: String = steps
            .iter()
            .enumerate()
            .map(|(i, (process, m, _))| {
                cm_record(m, i, 3).replace("thread=\"5\"", &format!("thread=\"{process}\""))
            })
            .collect();
        let dir = tmp("psadt-mixed");
        let rules = dir.join("rules");
        std::fs::create_dir_all(&rules).unwrap();
        std::fs::write(
            rules.join("x.yaml"),
            "- id: SHOW\n  severity: warning\n  title: T\n  cause: C\n  fix: F\n  match:\n    source: '^psadt$'\n    regex: 'Current User'\n",
        )
        .unwrap();
        let input = dir.join("d.zip");
        let name = "Logs/App_PSAppDeployToolkit_Install.log";
        std::fs::write(&input, zip_with(&[(name, log.into_bytes())])).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            rules_dir: Some(rules),
            ..Default::default()
        })
        .unwrap();
        let accounts = crate::flows::build(&a.events, false).accounts;
        for (_, m, want) in steps.iter().filter(|s| s.2.is_some()) {
            let e = a.events.iter().find(|e| e.message == *m).unwrap();
            assert_eq!(accounts.get(e.idx).map(|x| x.account), *want, "{m}");
        }
        for masked in [false, true] {
            let r = checked_report(&a, masked);
            for text in [
                crate::report::to_json(&r),
                crate::render::markdown(&r),
                crate::render::html(&r),
                crate::render::llm(&r),
            ] {
                assert_eq!(text.contains("kimdoe"), !masked);
                assert_eq!(text.contains("FABRIKAM"), !masked);
            }
        }
    }
}

/// AgentExecutor.log names no account. The output files of a remediation script
/// carry a GUID of the process that the agent log names, too: its lines take
/// the account of that run, all others stay unknown (#45).
#[test]
fn agent_executor_lines_take_the_account_of_their_run() {
    let id = |n: u32| format!("88888888-aaaa-4bbb-8ccc-{n:012}");
    let process = |n: u32| format!("99999999-aaaa-4bbb-8ccc-{n:012}");
    let out = |n: u32, p: u32| {
        format!(
            "C:\\Windows\\IMECache\\HealthScripts\\{}_1\\{}_PreDetectScript",
            id(n),
            process(p)
        )
    };
    let text = |lines: &[String]| -> Vec<u8> {
        let l: String = (lines.iter().enumerate())
            .map(|(i, m)| cm_record(m, i, 1))
            .collect();
        l.into_bytes()
    };
    // policy 1 as system, 2 as user, then 1 again; process = number of the run
    let hs: Vec<String> = [(1, "System", 1), (2, "User", 2), (1, "System", 3), (2, "User", 4), (1, "System", 5), (2, "User", 6)]
        .iter()
        .flat_map(|(n, account, p)| {
            [
                format!("[HS] ProcessScript PolicyId: {} PolicyType: 6", id(*n)),
                format!("[HS] Processing policy with id = {}", id(*n)),
                format!("[HS] The policy needs be run as {account}"),
                format!("\"agentexecutor.exe\"  -remediationScript  \"\"x\\detect.ps1\"\" \"\"{}.output\"\"", out(*n, *p)),
                "[HS] exit code of the script is 1".into(),
                format!("[HS] the pre-remdiation detection script compliance result for {} is False", id(*n)),
            ]
        })
        .collect();
    let start = || {
        vec![
            "ExecutorLog AgentExecutor gets invoked".to_string(),
            "Creating command line parser, name delimiter is - and value separator is  .".into(),
        ]
    };
    let argument = |n: u32, p: u32| {
        vec![
            format!("Adding argument remediationScript with value C:\\Windows\\IMECache\\HealthScripts\\{}_1\\detect.ps1 to the named argument list.", id(n)),
            format!("{}.output", out(n, p)),
        ]
    };
    let end = || {
        vec![
            "Powershell exit code is 1".to_string(),
            "Agent executor completed.".into(),
        ]
    };
    let mut ae: Vec<String> = Vec::new();
    for (n, p) in [(1, 1), (2, 2)] {
        ae.extend([start(), argument(n, p), end()].concat());
    }
    // the detection script of an app, and a run the agent log does not have
    ae.extend(start());
    ae.push(format!("Adding argument powershellDetection with value C:\\x\\Content\\DetectionScripts\\{}_1.ps1 to the named argument list.", id(3)));
    ae.extend(end());
    ae.extend([start(), argument(2, 9), end()].concat());
    // a call of another kind right behind a run changes nothing for it
    ae.extend([start(), argument(2, 6), end(), start()].concat());
    ae.push("[Package Manager] Install progress - BytesRequired: 1".into());
    // two processes at the same time: which line is whose is not certain
    ae.extend(
        [
            start(),
            argument(1, 3),
            start(),
            end(),
            argument(2, 4),
            end(),
        ]
        .concat(),
    );
    ae.extend([start(), argument(1, 5), end()].concat());

    let dir = tmp("agent-executor-account");
    let rules = dir.join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    let rule = |context: &str, name: &str, regex: &str| {
        format!("- id: ASK-{name}\n  severity: warning\n  title: T\n  cause: C\n  fix: F\n  match:\n    source: '^agentexecutor$'\n    regex: '{regex}'\n    context: {context}\n")
    };
    std::fs::write(
        rules.join("x.yaml"),
        [
            rule("system", "SYSTEM-START", "gets invoked"),
            rule("system", "SYSTEM-END", "Agent executor completed"),
            rule("user", "USER-START", "gets invoked"),
            rule("user", "USER-END", "Agent executor completed"),
        ]
        .concat(),
    )
    .unwrap();
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/IME/HealthScripts.log", text(&hs)),
            ("Logs/IME/AgentExecutor.log", text(&ae)),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        rules_dir: Some(rules),
        ..Default::default()
    })
    .unwrap();
    let hits = |rule: &str| -> usize {
        a.hits
            .iter()
            .filter(|h| a.rules[h.rule].def.id == rule)
            .map(|h| h.count)
            .sum()
    };
    assert_eq!(
        [
            "ASK-SYSTEM-START",
            "ASK-SYSTEM-END",
            "ASK-USER-START",
            "ASK-USER-END"
        ]
        .map(hits),
        [2, 2, 2, 2]
    );
}

/// A log file between two others can be missing, and two processes can begin at
/// the same time: no line takes the account of another run (#45).
#[test]
fn agent_executor_lines_of_another_process_take_no_account() {
    let id = |n: u32| format!("88888888-aaaa-4bbb-8ccc-{n:012}");
    let path = |n: u32| {
        format!(
            "C:\\Windows\\IMECache\\HealthScripts\\{}_1\\99999999-aaaa-4bbb-8ccc-{n:012}_PreDetectScript.output",
            id(n)
        )
    };
    // run 1 as system, run 2 as user
    let hs: Vec<String> = [(1, "System"), (2, "User")]
        .iter()
        .flat_map(|(n, account)| {
            [
                format!("[HS] Processing policy with id = {}", id(*n)),
                format!("[HS] The policy needs be run as {account}"),
                format!(
                    "\"agentexecutor.exe\"  -remediationScript  \"\"x\\detect.ps1\"\" \"\"{}\"\"",
                    path(*n)
                ),
                format!(
                    "[HS] the pre-remdiation detection script compliance result for {} is False",
                    id(*n)
                ),
            ]
        })
        .collect();
    let begin = || vec!["ExecutorLog AgentExecutor gets invoked".to_string()];
    let argument = |n: u32| {
        vec![format!("Adding argument remediationScript with value C:\\Windows\\IMECache\\HealthScripts\\{}_1\\detect.ps1 to the named argument list.", id(n))]
    };
    let names = |n: u32| vec![path(n)];
    let end = |n: u32| {
        vec![
            format!("[Executor] created powershell with process id {n}"),
            "Powershell exit code is 1".into(),
            "Revert Wow64FsRedirection".into(),
        ]
    };
    let whole = |n: u32| [begin(), argument(n), names(n), end(n)].concat();
    // the account of every line: s(ystem), u(ser) or -
    let accounts = |name: &str, files: &[Vec<String>]| -> String {
        let mut i = 0;
        let mut text = |l: &[String]| -> Vec<u8> {
            let l: String = l
                .iter()
                .map(|m| {
                    i += 1;
                    cm_record(m, i, 1)
                })
                .collect();
            l.into_bytes()
        };
        let mut entries = vec![("Logs/IME/HealthScripts.log", text(&hs))];
        let names = [
            "Logs/IME/AgentExecutor-20261220-100030.log",
            "Logs/IME/AgentExecutor.log",
        ];
        for (n, l) in names.iter().zip(files) {
            entries.push((n, text(l)));
        }
        let input = tmp(name).join("d.zip");
        std::fs::write(&input, zip_with(&entries)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        let runs = || a.remediations.iter().flat_map(|r| &r.run_list);
        (a.events.iter().filter(|e| e.source == "agentexecutor"))
            .map(|e| {
                runs()
                    .find(|x| x.lines.contains(&e.idx))
                    .and_then(|x| x.context.as_ref()?.chars().next())
                    .unwrap_or('-')
            })
            .collect()
    };
    // the second file begins in the middle of run 2
    let rest = [names(2), end(2)].concat();
    assert_eq!(
        accounts("ae-hole-done", &[whole(1), rest.clone()]),
        "-".repeat(10)
    );
    assert_eq!(
        accounts(
            "ae-hole-open",
            &[[begin(), argument(1), names(1)].concat(), end(2)]
        ),
        "sss---"
    );
    assert_eq!(
        accounts("ae-hole-unnamed", &[[begin(), argument(1)].concat(), rest]),
        "------"
    );
    // both begin before the first one names its script
    let both = [begin(), whole(1), argument(2), names(2), end(2)].concat();
    assert_eq!(accounts("ae-two", &[both]), "-".repeat(12));
    assert_eq!(accounts("ae-plain", &[whole(1), whole(2)]), "ssssssuuuuuu");
}

/// A rule can ask who ran it: only lines of an attempt or a run whose account
/// the log states count, the others are told as a gap.
#[test]
fn a_rule_can_ask_for_the_account() {
    let id = |n: u32| format!("55555555-aaaa-4bbb-8ccc-{n:012}");
    let mut log = String::new();
    let mut i = 0;
    let mut add = |log: &mut String, m: &str| {
        *log += &cm_record(m, i, 1);
        i += 1;
    };
    let exit = "[Win32App] lpExitCode 1603";
    let attempt = |n: u32, session: &str| {
        [
            format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {} and version: 1.", id(n)),
            format!("[Win32App] Launch Win32AppInstaller{session}"),
            exit.into(),
            "[Win32App][ExecutionActionHandler] Handler completed with action status: Failed.".into(),
        ]
    };
    for (n, session) in [
        (1, " in machine session"),
        (2, " in user session"),
        (3, ""),
        // the same app with both: each attempt stands for itself
        (4, " in user session"),
        (4, " in machine session"),
    ] {
        for m in attempt(n, session) {
            add(&mut log, &m);
        }
    }
    // behind the attempt nothing says who ran it
    for m in attempt(5, " in user session") {
        add(&mut log, &m);
    }
    add(&mut log, exit);
    // an attempt that was cut off ends with the next check of the app, or
    // with the next start of the agent
    for m in &attempt(8, " in user session")[..2] {
        add(&mut log, m);
    }
    add(&mut log, &format!("[Win32App] Detection for policy with id: {} resulted in action status: Success and detection state: NotDetected.", id(8)));
    add(&mut log, exit);
    let mut agent = String::new();
    for m in &attempt(9, " in user session")[..2] {
        add(&mut log, m);
    }
    add(&mut agent, "Agent Started in OnStart");
    add(&mut log, exit);

    let mut hs = String::new();
    for (n, account) in [(6, "System"), (7, "User")] {
        for m in [
            format!("[HS] ProcessScript PolicyId: {} PolicyType: 6", id(n)),
            format!("[HS] Processing policy with id = {}", id(n)),
            format!("[HS] The policy needs be run as {account}"),
            "[HS] exit code of the script is 1".into(),
            format!(
                "[HS] the pre-remdiation detection script compliance result for {} is False",
                id(n)
            ),
        ] {
            add(&mut hs, &m);
        }
    }

    let dir = tmp("rule-context");
    let rules = dir.join("rules");
    std::fs::create_dir_all(&rules).unwrap();
    let rule = |name: &str, context: &str| {
        format!("- id: {name}\n  severity: warning\n  title: T\n  cause: C\n  fix: F\n  match:\n    regex: 'lpExitCode 1603|exit code of the script is 1'\n    context: {context}\n")
    };
    std::fs::write(
        rules.join("x.yaml"),
        ["user", "system", "elevated", "not-elevated"]
            .map(|c| rule(&format!("ASK-{}", c.to_uppercase()), c))
            .concat(),
    )
    .unwrap();
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/IME/AppWorkload.log", log.into_bytes()),
            ("Logs/IME/HealthScripts.log", hs.into_bytes()),
            ("Logs/IME/IntuneManagementExtension.log", agent.into_bytes()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        rules_dir: Some(rules),
        ..Default::default()
    })
    .unwrap();
    let hits = |rule: &str| -> Vec<(String, usize)> {
        let mut v: Vec<_> = a
            .hits
            .iter()
            .filter(|h| a.rules[h.rule].def.id == rule)
            .map(|h| (h.subject.clone().unwrap_or_default(), h.count))
            .collect();
        v.sort();
        v
    };
    let want = |l: &[u32]| l.iter().map(|n| (id(*n), 1)).collect::<Vec<_>>();
    assert_eq!(hits("ASK-USER"), want(&[2, 4, 5, 7]));
    // the table of the remediations says it like the flows do
    let r = checked_report(&a, false);
    let html = crate::render::html(&r);
    for (n, account) in [(6, "system"), (7, "user")] {
        for text in [crate::render::markdown(&r), crate::render::llm(&r)] {
            let table = text.split("| State | Problem present |").nth(1).unwrap();
            let row = table.lines().find(|l| l.contains(&id(n))).unwrap();
            assert!(row.contains(&format!("| {account} |")), "{row}");
        }
        let cell = format!("<td data-l=\"Context\">{account}</td>");
        assert!(html.contains(&cell), "{account}");
    }
    assert_eq!(hits("ASK-SYSTEM"), want(&[1, 4, 6]));
    // SYSTEM has full rights; for a user the logs do not tell
    assert_eq!(hits("ASK-ELEVATED"), want(&[1, 4, 6]));
    assert_eq!(hits("ASK-NOT-ELEVATED"), want(&[]));
    let gap = |rule: &str| {
        a.gaps
            .iter()
            .find(|g| g.what.contains(rule))
            .unwrap_or_else(|| panic!("no gap for {rule}"))
            .what
            .clone()
    };
    assert!(
        gap("ASK-USER").starts_with("4 lines"),
        "{}",
        gap("ASK-USER")
    );
    assert!(gap("ASK-NOT-ELEVATED").starts_with("8 lines"));
    let of_rules = a.gaps.iter().filter(|g| g.what.contains("ASK-"));
    assert!(of_rules
        .clone()
        .all(|g| g.kind == crate::model::GapKind::Other && g.sources.is_empty()));
    assert!(of_rules.count() > 0);
}

/// The missing sources a package of these files is told to have: what and the
/// sources of the gap.
fn missing_of(name: &str, files: &[(&str, Vec<u8>)]) -> Vec<(String, Vec<String>)> {
    let dir = tmp(name);
    let input = dir.join("d.zip");
    std::fs::write(&input, zip_with(files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    a.gaps
        .iter()
        .filter(|g| g.kind == crate::model::GapKind::Missing)
        .map(|g| (g.what.clone(), g.sources.clone()))
        .collect()
}

const NO_IME: &str = "IME-Logs (IntuneManagementExtension.log, AppWorkload.log)";
const NO_APPWORKLOAD: &str = "AppWorkload.log";
const NO_MDM: &str =
    "Event log DeviceManagement-Enterprise-Diagnostics-Provider (Admin/Operational)";
const NO_SYSTEM: &str = "System event log";
const NO_DSREG: &str = "dsregcmd /status";

/// What is said about the expected sources, for the usual cases (#44).
#[test]
fn expected_sources_that_are_missing_are_gaps() {
    let log = || cm_record("an entry", 0, 1).into_bytes();
    let evtx = evtx_with_a_corrupt_record;
    let what = |name: &str, files: &[(&str, Vec<u8>)]| -> Vec<String> {
        missing_of(name, files).into_iter().map(|g| g.0).collect()
    };
    let ds = b"| Device State |\r\n AzureAdJoined : YES\r\n".to_vec();
    assert_eq!(
        what("exp-none", &[("Logs/other.log", log())]),
        [NO_IME, NO_MDM, NO_SYSTEM, NO_DSREG]
    );
    // an older agent writes the app flows to its main log
    let mdm = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx";
    assert_eq!(
        what(
            "exp-old",
            &[
                ("IntuneManagementExtension.log", log()),
                (mdm, evtx()),
                ("(12) Events System Events.evtx", evtx()),
                ("(3) Command dsregcmd_exe_status output.log", ds.clone()),
            ]
        ),
        [NO_APPWORKLOAD]
    );
    // rotated and counted copies are the source, too
    assert!(what(
        "exp-all",
        &[
            ("AppWorkload-20261220-101500.log", log()),
            (mdm, evtx()),
            ("System~2.evtx", evtx()),
            ("dsregcmd.txt", ds),
        ]
    )
    .is_empty());
}

/// The level of the areas in every report: the ones that are not complete in the
/// head, all of them above the gaps (#44).
#[test]
fn reports_tell_the_level_of_every_area() {
    let input = tmp("area-levels").join("d.zip");
    let mdm = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx";
    let log = || cm_record("an entry", 0, 1).into_bytes();
    let ds = b"| Device State |\r\n AzureAdJoined : YES\r\n".to_vec();
    let files = [
        ("IntuneManagementExtension.log", log()),
        ("AppWorkload.log", log()),
        (mdm, evtx_with_a_corrupt_record()),
        ("dsregcmd.txt", ds),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
    let levels: Vec<String> = json["areas"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| format!("{}={}", a["id"], a["level"]).replace('"', ""))
        .collect();
    assert_eq!(
        levels,
        [
            "apps=complete",
            "enrollment=partly",
            "updates=missing",
            "sign-in=complete",
            "restarts=missing"
        ]
    );
    let restarts = "Restarts: missing (System event log: not in the package)";
    assert!(
        r.summary.coverage.ends_with(restarts),
        "{}",
        r.summary.coverage
    );
    assert!(!r.summary.coverage.contains("Apps and scripts"));
    let row = "| Restarts | missing | System event log: not in the package |";
    let md = crate::render::markdown(&r);
    assert!(
        md.contains("- Not covered completely: ") && md.contains(row),
        "{md}"
    );
    assert!(crate::render::llm(&r).contains(row));
    let html = crate::render::html(&r);
    let cells = "<td>Restarts</td><td>missing</td>";
    assert!(html.contains(cells) && html.contains("Not covered completely: "));
}

/// The period of a sound event log counts, and that of a damaged one: an agent
/// log that begins later is a note, one that ends earlier a gap (#44).
#[test]
fn an_event_log_tells_the_period_the_agent_logs_miss() {
    // the agent logs are of this day
    let day = chrono::NaiveDate::from_ymd_opt(2026, 12, 20).unwrap();
    let noon = day.and_hms_opt(12, 0, 0).unwrap().and_utc().timestamp();
    let at = |days: i64| Some(noon + days * 86_400);
    let run = |name: &str, records: &[Option<i64>]| {
        let input = tmp(name).join("d.zip");
        let log = || cm_record("an entry", 0, 1).replace(".0000000", ".0000000+000");
        let files = [
            ("IntuneManagementExtension.log", log().into_bytes()),
            ("AppWorkload.log", log().into_bytes()),
            ("System.evtx", evtx_with(records)),
        ];
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        let count = |k| a.gaps.iter().filter(|g| g.kind == k).count();
        let periods = count(crate::model::GapKind::Period);
        let r = checked_report(&a, true);
        let apps = r.areas.iter().find(|x| x.id == "apps").unwrap().clone();
        let others = r.areas.iter().filter(|x| x.id != "apps");
        assert!(others.into_iter().all(|x| x.notes.is_empty()));
        for text in [
            crate::render::markdown(&r),
            crate::render::llm(&r),
            crate::render::html(&r),
        ] {
            assert_eq!(text.contains("no entries before"), !apps.notes.is_empty());
            assert_eq!(text.contains("no entries after"), periods > 0);
        }
        (apps.level.as_str(), apps.notes, periods)
    };
    let (level, notes, gaps) = run("period-late", &[at(-49), at(-3), at(0)]);
    assert_eq!((level, gaps), ("complete", 0));
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(notes[0].contains(": no entries before 2026-12-20 "));
    let (level, notes, gaps) = run("period-early", &[at(0), at(2)]);
    assert_eq!((level, notes.len(), gaps), ("partly", 0, 1));
    let (level, notes, gaps) = run("period-damaged", &[at(-49), None, at(2)]);
    assert_eq!((level, notes.len(), gaps), ("partly", 1, 1));
    let (level, notes, gaps) = run("period-same", &[at(0)]);
    assert_eq!((level, notes.len(), gaps), ("complete", 0, 0));
}

/// A file of the archive that cannot be unpacked is damage of its source: its
/// area is not complete, and the source is not called absent (#44).
#[test]
fn a_file_that_cannot_be_unpacked_lowers_its_area() {
    let log = || cm_record("an entry", 0, 1).into_bytes();
    let run = |name: &str, broken: &str| {
        let mut zip = zip_with(&[
            ("IntuneManagementExtension.log", log()),
            ("AppWorkload.log", log()),
            ("AppWorkload-20261219-100000.log", log()),
            ("System.evtx", evtx_with_a_corrupt_record()),
        ]);
        // a wrong checksum in the directory of the archive
        let entry =
            |w: &[u8]| w.starts_with(b"PK\x01\x02") && w[46..].starts_with(broken.as_bytes());
        let at = zip.windows(46 + broken.len()).position(entry).unwrap();
        zip[at + 16] ^= 0xFF;
        let input = tmp(name).join("d.zip");
        std::fs::write(&input, zip).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        crate::areas::incomplete(&a.areas)
    };
    let rotated = run("broken-rotated", "AppWorkload-2026");
    assert!(
        rotated.contains("Apps and scripts: partly (")
            && rotated.contains("AppWorkload.log: damaged"),
        "{rotated}"
    );
    let system = run("broken-system", "System.evtx");
    assert!(
        system.contains("Restarts: missing (System event log: damaged)"),
        "{system}"
    );
}

/// A finding names the gaps of the sources it needs and is rated lower; one
/// that its own lines confirm is not (#44).
#[test]
fn findings_name_the_gaps_that_concern_them() {
    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    let app = [
        ("10:00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.")),
        ("10:00:10", "[Win32App] Launch Win32AppInstaller in machine session".to_string()),
        ("10:05:00", "[Win32App] lpExitCode 3010".to_string()),
    ]
    .iter()
    .map(|(at, m)| ime_at(at, "AppWorkload", m))
    .collect::<String>();
    let agent = ime_at("10:02:00", "IME", "Agent Started in OnStart");
    let run = |name: &str, system: Option<Vec<u8>>| {
        let input = tmp(name).join("d.zip");
        let mut files = vec![
            ("AppWorkload.log", app.clone().into_bytes()),
            ("IntuneManagementExtension.log", agent.clone().into_bytes()),
        ];
        files.extend(system.map(|s| ("System.evtx", s)));
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        checked_report(&a, true)
    };
    let none = run("finding-gaps-none", None);
    let damaged = run("finding-gaps-damaged", Some(evtx_with_a_corrupt_record()));
    for (r, want) in [
        (&none, "System event log: not found"),
        (&damaged, "cannot be read"),
    ] {
        let of = |id: &str| r.findings.iter().find(|f| f.rule_id == id).expect(id);
        let f = of("REBOOT-DURING-INSTALL");
        assert_eq!(f.confidence, crate::assess::Confidence::Possible);
        assert_eq!(f.cause_label, "Possible cause");
        assert!(
            f.gaps.len() == 1 && f.gaps[0].contains(want),
            "{:?}",
            f.gaps
        );
        assert!(
            f.confidence_reason.contains(want),
            "{}",
            f.confidence_reason
        );
        let own = of("WIN32-EXIT-3010");
        assert_eq!(own.confidence, crate::assess::Confidence::Confirmed);
        assert!(own.gaps.is_empty());
        assert!(crate::render::markdown(r).contains("- **Gaps:** "));
        assert!(crate::render::html(r).contains("Gaps: "));
    }
}

#[test]
fn a_rule_that_needs_an_unknown_source_is_an_error() {
    let rule = "- id: X\n  severity: warning\n  title: T\n  needs_sources: [no-such-log]\n  match: { regex: x }\n";
    let e = crate::rules::parse_rules(rule).err().unwrap();
    assert!(e.contains("no-such-log"), "{e}");
}

/// A folder or another file with the name of an expected source in its path is
/// not that source (#44).
#[test]
fn the_path_of_another_file_hides_no_missing_source() {
    let log = cm_record("an entry", 0, 1).into_bytes();
    let missing = missing_of(
        "exp-path",
        &[
            (
                "(1) FoldersFiles ProgramData_Microsoft_IntuneManagementExtension_Logs/AgentExecutor.log",
                log,
            ),
            ("System32/winevt/Application.evtx", evtx_with_a_corrupt_record()),
        ],
    );
    let sources = |what: &str| -> Vec<String> {
        let g = missing.iter().find(|g| g.0 == what);
        g.unwrap_or_else(|| panic!("no gap {what}: {missing:?}"))
            .1
            .clone()
    };
    assert_eq!(sources(NO_SYSTEM), ["evtx:system"]);
    assert_eq!(
        sources(NO_IME),
        ["intunemanagementextension", "appworkload"]
    );
}

/// An event log whose only record cannot be read. There is no writer for
/// event logs: a file header, and one chunk with a record of bytes that are no
/// binary XML.
fn evtx_with_a_corrupt_record() -> Vec<u8> {
    evtx_with(&[None])
}

/// An event log with an empty event at each of these times (seconds since
/// 1970); None is a record that cannot be read.
pub(crate) fn evtx_with(records: &[Option<i64>]) -> Vec<u8> {
    let put = |b: &mut [u8], at: usize, v: &[u8]| b[at..at + v.len()].copy_from_slice(v);
    let mut f = vec![0u8; 4096];
    put(&mut f, 0, b"ElfFile\0");
    let count = records.len() as u64;
    put(&mut f, 24, &(count + 1).to_le_bytes());
    put(&mut f, 32, &128u32.to_le_bytes());
    put(&mut f, 36, &1u16.to_le_bytes());
    put(&mut f, 38, &3u16.to_le_bytes());
    put(&mut f, 40, &4096u16.to_le_bytes());
    put(&mut f, 42, &1u16.to_le_bytes());
    let mut c = vec![0u8; 65536];
    put(&mut c, 0, b"ElfChnk\0");
    for (at, n) in [(8, 1), (16, count), (24, 1), (32, count)] {
        put(&mut c, at, &n.to_le_bytes());
    }
    put(&mut c, 40, &128u32.to_le_bytes());
    let mut at = 512;
    for (i, time) in records.iter().enumerate() {
        // an element with its name in place, `<Event><System/></Event>`
        let open = |name: &str, at: usize| {
            let mut b = vec![0x01, 0xFF, 0xFF, 0, 0, 0, 0];
            b.extend((at as u32 + 11).to_le_bytes());
            b.extend([0; 6]);
            b.extend((name.len() as u16).to_le_bytes());
            b.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
            b.extend([0, 0]);
            b
        };
        let mut body = vec![0xEE; 16];
        if time.is_some() {
            body = vec![0x0F, 1, 1, 0];
            body.extend(open("Event", at + 24 + body.len()));
            body.push(0x02);
            body.extend(open("System", at + 24 + body.len()));
            body.extend([0x03, 0x04, 0x00]);
        }
        let size = (24 + body.len() + 4) as u32;
        let filetime = time.map_or(0, |t| (t + 11_644_473_600) * 10_000_000);
        put(&mut c, 44, &(at as u32).to_le_bytes());
        put(&mut c, at, &[0x2a, 0x2a, 0, 0]);
        put(&mut c, at + 4, &size.to_le_bytes());
        put(&mut c, at + 8, &(i as u64 + 1).to_le_bytes());
        put(&mut c, at + 16, &filetime.to_le_bytes());
        put(&mut c, at + 24, &body);
        at += size as usize;
        put(&mut c, at - 4, &size.to_le_bytes());
    }
    put(&mut c, 48, &(at as u32).to_le_bytes());
    f.extend(c);
    f
}

/// Every gap says of what kind it is and which sources it concerns; damaged
/// files stand together, and a source says which period its entries cover
/// (#44).
#[test]
fn gaps_have_a_kind_and_sources_a_period() {
    let log = [
        cm_record("first entry", 0, 1),
        cm_record("second entry", 75, 1),
    ]
    .concat();
    let dir = tmp("gap-kinds");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/IME/IntuneManagementExtension.log", log.into_bytes()),
            ("EventLogs/System.evtx", evtx_with_a_corrupt_record()),
            ("EventLogs/Application.evtx", b"no event log".to_vec()),
            ("Logs/trace.xyz", b"something else".to_vec()),
        ]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [false, true] {
        let r = checked_report(&a, masked);
        let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
        let gaps = json["gaps"].as_array().unwrap();
        let gap = |what: &str| {
            gaps.iter()
                .find(|g| g["what"].as_str().unwrap().contains(what))
                .unwrap_or_else(|| panic!("no gap {what}: {gaps:#?}"))
        };
        let sources = |g: &serde_json::Value| -> Vec<String> {
            let list = g["sources"].as_array().expect("sources");
            list.iter().map(|s| s.as_str().unwrap().into()).collect()
        };
        // a record that cannot be read is a gap, not only a note of the source
        let g = gap("System.evtx");
        assert_eq!(g["kind"], "damaged");
        // the reader counts a block it cannot open once, whatever it holds
        assert_eq!(
            g["why"],
            "1 part of the event log cannot be read (each a record or a whole block of records)"
        );
        assert_eq!(sources(g), ["evtx:system"]);
        let g = gap("Application.evtx");
        assert_eq!(g["kind"], "damaged");
        assert_eq!(sources(g), ["evtx:application"]);
        let g = gap("AppWorkload.log");
        assert_eq!(g["kind"], "missing");
        assert_eq!(sources(g), ["appworkload"]);
        assert_eq!(gap("dsregcmd")["kind"], "missing");
        assert_eq!(gap("Time zone")["kind"], "time");
        assert_eq!(gap("not read")["kind"], "not-read");
        assert!(sources(gap("not read")).is_empty());
        // one kind after the other, none twice
        let mut kinds: Vec<&str> = gaps.iter().map(|g| g["kind"].as_str().unwrap()).collect();
        kinds.dedup();
        assert_eq!(kinds, ["missing", "damaged", "not-read", "time"]);

        let src = |file: &str| {
            let list = json["sources"].as_array().unwrap();
            list.iter()
                .find(|s| s["file"].as_str().unwrap().ends_with(file))
                .unwrap_or_else(|| panic!("no source {file}"))
        };
        let ime = src("IntuneManagementExtension.log");
        assert_eq!(ime["source"], "intunemanagementextension");
        assert_eq!(ime["first"], "2026-12-20T10:00:00Z");
        assert_eq!(ime["last"], "2026-12-20T10:01:15Z");
        let sys = src("System.evtx");
        assert_eq!(sys["source"], "evtx:system");
        assert!(sys["first"].is_null() && sys["last"].is_null());

        // the views name the kinds, in the same order
        let md = crate::render::markdown(&r);
        let md = &md[md.find("## Gaps").unwrap()..];
        let html = crate::render::html(&r);
        let html = &html[html.find("<h2>Gaps").unwrap()..];
        let llm = crate::render::llm(&r);
        let llm = &llm[llm.find("## Gaps").unwrap()..];
        for text in [md, html, llm] {
            let at: Vec<usize> = ["Missing", "Damaged or unreadable", "Not read", "Time"]
                .iter()
                .map(|l| text.find(l).unwrap_or_else(|| panic!("no {l} in {text}")))
                .collect();
            assert!(at.is_sorted(), "{at:?}");
            let damaged = &text[at[1]..at[2]];
            assert!(damaged.contains("System.evtx") && damaged.contains("Application.evtx"));
        }
    }
}

/// The transcript of a script stands next to the id of a remediation without a
/// name in every view, and a user in its file name is masked (#74).
#[test]
fn the_transcript_of_a_remediation_is_shown_and_masked() {
    let policy = "66666666-aaaa-4bbb-8ccc-000000000001";
    let log: String = [
        format!("[HS] ProcessScript PolicyId: {policy} PolicyType: 6"),
        format!("[HS] Processing policy with id = {policy}"),
        r"[HS] std output = Transcript stopped, output file is C:\Users\kkmeier\Logs\Contoso_Fonts_kkmeier.log".into(),
        "[HS] exit code of the script is 1".into(),
        format!("[HS] the pre-remdiation detection script compliance result for {policy} is False"),
    ]
    .iter()
    .enumerate()
    .map(|(i, m)| cm_record(m, i, 1))
    .collect();
    let dir = tmp("hs-transcript");
    let input = dir.join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/HealthScripts.log", log.into_bytes())]),
    )
    .unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [false, true] {
        let r = checked_report(&a, masked);
        let hint = r.remediations[0].script_log.clone().expect("a hint");
        assert!(hint.starts_with("Contoso_Fonts_"), "{hint}");
        assert_eq!(hint.contains("kkmeier"), !masked, "{hint}");
        let md = crate::render::markdown(&r);
        assert!(md.contains("Remediation 66666666 · Contoso"), "{md}");
        assert!(crate::render::html(&r).contains("Remediation 66666666 · Contoso"));
        if masked {
            assert!(!md.contains("kkmeier"), "{md}");
        }
    }
}

/// Line of an IME log at a local time without a zone.
pub(crate) fn ime_at(time: &str, component: &str, msg: &str) -> String {
    format!("<![LOG[{msg}]LOG]!><time=\"{time}.0000000\" date=\"12-20-2026\" component=\"{component}\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n")
}

/// Every date with a time in `text` that does not name its zone.
fn times_without_zone(text: &str) -> Vec<String> {
    let re = regex::Regex::new(r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d(.{0,8})").unwrap();
    re.captures_iter(text)
        .filter(|c| ![" UTC", " local", " ?"].iter().any(|z| c[1].starts_with(z)))
        .map(|c| c[0].to_string())
        .collect()
}

/// Every time of the report names its zone, and the head tells when the
/// package was collected, where the package tells it (#65).
#[test]
fn times_of_the_report_name_their_zone() {
    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    let log = serde_json::json!({
        "engine": "norn-collect", "generated": "2026-12-20 11:00:00 +01:00", "steps": [], "files": []
    });
    let ime = [
        ("10:00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.")),
        ("10:01:00", "[Win32App] lpExitCode 1603".to_string()),
        ("10:01:20", format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected.")),
        ("10:05:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.")),
        ("10:06:00", "[Win32App] lpExitCode 0".to_string()),
        ("10:06:20", format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: Detected.")),
    ]
    .iter()
    .map(|(t, m)| ime_at(t, "AppWorkload", m))
    .collect::<String>();
    let reg = format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\Win32Apps\\00000000-0000-0000-0000-000000000000\\{APP}_1\\EnforcementStateMessage]\r\n\"EnforcementStateMessage\"=\"{{\\\"EnforcementState\\\":5000,\\\"ErrorCode\\\":-2147023293}}\"\r\n");
    let run = |name: &str, zip: &str, with_log: bool| {
        let input = tmp(name).join(zip);
        let mut files = vec![
            ("Logs/IME/AppWorkload.log", ime.clone().into_bytes()),
            ("export.reg", reg.clone().into_bytes()),
        ];
        if with_log {
            files.push(("collector-log.json", log.to_string().into_bytes()));
        }
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        checked_report(&a, false)
    };
    let collected = |r: &crate::report::Report| {
        r.coords
            .iter()
            .find(|c| c.key == "collected")
            .map(|c| format!("{}: {}", c.label, c.value))
    };

    let r = run("zones", "T1.zip", true);
    assert_eq!(crate::check::contradictions(&r), []);
    let md = crate::render::markdown(&r);
    assert!(
        md.contains("(2026-12-20 10:06:20 UTC+01:00)"),
        "app log without zone:\n{md}"
    );
    let html = crate::render::html(&r);
    assert!(html.contains("Earlier, resolved since"), "{html}");
    for (name, text) in [
        ("markdown", &md),
        ("html", &html),
        ("llm", &crate::render::llm(&r)),
    ] {
        // the coordinates have the zone in their label
        let text: String = text
            .replace("</div>", "</div>\n")
            .lines()
            .filter(|l| !l.contains("First event (UTC)") && !l.contains("Last event (UTC)"))
            .filter(|l| !l.contains("Collected (UTC)"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(times_without_zone(&text), Vec::<String>::new(), "{name}");
    }
    assert_eq!(
        collected(&r).as_deref(),
        Some("Collected (UTC): 2026-12-20 10:00:00")
    );
    assert!(
        md.contains("Collected (UTC): `2026-12-20 10:00:00`"),
        "{md}"
    );

    // Intune writes the time into the name of the package; it is UTC, also
    // where every other time is a local one
    let r = run(
        "zones-name",
        "DiagLogs-PC-CONTOSO-20261220T100102Z.zip",
        false,
    );
    assert!(r.summary.local_time);
    assert_eq!(
        collected(&r).as_deref(),
        Some("Collected (UTC): 2026-12-20 10:01:02")
    );
    assert!(crate::render::markdown(&r).contains("(2026-12-20 10:06:20 local)"));
    // nothing tells it
    assert_eq!(collected(&run("zones-none", "T1.zip", false)), None);
}

/// A package without any zone: the assessment, the KB list and the timelines
/// around the blockers call its times local, too (#83). With `--tz` the list and
/// the timelines are UTC; the assessment has the zone of the finding (#113).
#[test]
fn local_times_are_never_called_utc() {
    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    let ime = [
        ("10:00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.")),
        ("10:01:00", "[Win32App] lpExitCode 1603".to_string()),
        ("10:01:20", format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected.")),
        ("10:02:00", "Update KB5099999 was requested".to_string()),
    ]
    .iter()
    .map(|(t, m)| ime_at(t, "AppWorkload", m))
    .collect::<String>();
    let input = tmp("local-only").join("T1.zip");
    let files = [("Logs/IME/AppWorkload.log", ime.into_bytes())];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let run = |tz: Option<i32>| {
        let a = analyze::run(&Options {
            inputs: vec![input.clone()],
            tz,
            ..Default::default()
        })
        .unwrap();
        checked_report(&a, false)
    };
    let re = regex::Regex::new(r"2026-12-20 \d\d:\d\d:\d\d UTC").unwrap();
    for (tz, seen, kb, from) in [
        (None, "10:01:00 local", "10:02:00 local", "09:46:00 local"),
        (
            Some(60),
            "10:01:00 UTC+01:00",
            "09:02:00 UTC",
            "08:46:00 UTC",
        ),
    ] {
        let r = run(tz);
        assert_eq!(r.summary.local_time, tz.is_none());
        let day = |t: &str| format!("2026-12-20 {t}");
        let json = crate::report::to_json(&r);
        // assess.rs, state.rs, handoff.rs
        assert!(json.contains(&format!("last seen {}", day(seen))), "{json}");
        let exit = r.findings.iter().find(|f| f.rule_id == "WIN32-EXIT-1603");
        assert_eq!(exit.unwrap().last, Some(day(seen)));
        assert_eq!((&r.kbs[0].2, &r.kbs[0].3), (&day(kb), &day(kb)));
        assert_eq!(r.windows[0].from, day(from));
        if tz.is_none() {
            let llm = crate::render::llm(&r);
            let found = re.find(&llm).map(|m| m.as_str());
            assert_eq!(found, None, "{llm}");
        }
    }
}

/// The success that resolves a finding is named with the same zone, and with a
/// source that states UTC next to logs without a zone those are "?" (#83).
#[test]
fn notes_name_the_zone_of_their_entry() {
    let app = |n: u8| format!("11111111-aaaa-4bbb-8ccc-00000000000{n}");
    let ran = |n: u8, min: u8, code: u32, state: &str| {
        let id = app(n);
        [
            (0, format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {id} and version: 1.")),
            (10, format!("[Win32App] lpExitCode {code}")),
            (15, format!("[Win32App] lpExitCode is defined as {}", if code == 0 { "Success" } else { "Failed" })),
            (20, format!("[Win32App][DetectionActionHandler] Detection for policy with id: {id} resulted in action status: Success and detection state: {state}.")),
        ]
        .iter()
        .map(|(s, m)| ime_at(&format!("10:{min:02}:{s:02}"), "AppWorkload", m))
        .collect::<String>()
    };
    let ime = ran(1, 0, 1603, "NotDetected")
        + &ran(2, 10, 1603, "NotDetected")
        + &ran(2, 20, 0, "Detected")
        + &ime_at("10:30:00", "AppWorkload", "Update KB5099999 was requested");
    let run = |name: &str, utc_log: bool| {
        let mut files = vec![("Logs/IME/AppWorkload.log", ime.clone().into_bytes())];
        if utc_log {
            let l = "2026-12-20T12:00:00.000Z ERROR the service failed\r\n";
            files.push(("Logs/Other/service.log", l.as_bytes().to_vec()));
        }
        let input = tmp(name).join("T1.zip");
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        checked_report(&a, false)
    };
    let re = regex::Regex::new(r"2026-12-20 10:\d\d:\d\d UTC").unwrap();
    for (name, utc_log, zone) in [("zone-local", false, "local"), ("zone-mixed", true, "?")] {
        let r = run(name, utc_log);
        assert_eq!(r.summary.local_time, !utc_log);
        let json = crate::report::to_json(&r);
        let day = |t: &str| format!("2026-12-20 {t} {zone}");
        for want in [
            format!("last seen {}", day("10:00:10")),
            format!("at {}.", day("10:20:20")),
        ] {
            assert!(json.contains(&want), "{want}: {json}");
        }
        assert_eq!(r.kbs[0].3, day("10:30:00"));
        assert!(!r.windows.is_empty());
        assert!(r.windows.iter().all(|w| w.from.ends_with(zone)));
        assert_eq!(re.find(&json).map(|m| m.as_str()), None);
    }
}

/// Text of a Markdown file outside of code: what a viewer reads as Markdown and
/// HTML. A blank line ends a code span, a lone CR is a line end.
fn outside_code(md: &str) -> String {
    let md = md.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::new();
    let mut fenced = false;
    let mut block = String::new();
    let span = regex::Regex::new(r"`[^`]*`").unwrap();
    for l in md.lines().chain([""]) {
        if l.starts_with("```") {
            fenced = !fenced;
        } else if !fenced {
            block.push_str(l);
            block.push('\n');
        }
        if fenced || l.trim().is_empty() {
            out.push_str(&span.replace_all(&block, "`"));
            block.clear();
        }
    }
    out
}

/// A viewer takes `<domain-1>` outside of code for an HTML tag and drops it:
/// every text of a report that can hold a token keeps it readable (#66).
#[test]
fn tokens_stay_visible_in_rendered_markdown() {
    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    // line ends within a value must not end the code span around it
    const T: &str =
        "https://<domain-6>/pac/<domain-2>.pac | C:\\<user-2>\\x\r\n\r\n`a` <redacted:password> [b]";
    let t = || T.to_string();
    let some = || Some(t());
    let ime = [
        ("10:00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.")),
        ("10:01:00", "[Win32App] lpExitCode 1603".to_string()),
        ("10:01:20", format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected.")),
        ("10:01:30", "[Win32App] lpExitCode 3010".to_string()),
    ]
    .iter()
    .map(|(at, m)| ime_at(at, "AppWorkload", m))
    .collect::<String>();
    let input = tmp("tokens").join("T1.zip");
    let files = [("Logs/IME/AppWorkload.log", ime.into_bytes())];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let mut r = checked_report(&a, true);

    // a token in every text that comes from the package
    r.summary.verdict = t();
    for c in r.coords.iter_mut() {
        c.value = t();
    }
    let mut f = r.findings[0].clone();
    for v in [
        &mut f.title,
        &mut f.cause,
        &mut f.fix,
        &mut f.assessment,
        &mut f.confidence_reason,
    ] {
        *v = t();
    }
    f.gaps = vec![t()];
    f.subject = some();
    f.codes = vec![crate::model::CodeInfo {
        hex: "0x1".into(),
        dec: 1,
        name: t(),
        text: t(),
        source_url: "https://example.invalid".into(),
    }];
    for s in f.sources.iter_mut() {
        (s.label, s.path) = (t(), t());
    }
    r.findings = [
        crate::model::Severity::Blocker,
        crate::model::Severity::Warning,
        crate::model::Severity::Context,
    ]
    .map(|severity| crate::model::Finding {
        severity,
        ..f.clone()
    })
    .to_vec();
    r.flows[0].outcome = "Install failed".into();
    r.flows[0].name = some();
    assert!(!r.flows[0].history.is_empty());
    for h in r.flows[0].history.iter_mut() {
        h.state = t();
    }
    for h in r.flows[0].attempts.iter_mut().flat_map(|a| &mut a.stages) {
        h.state = t();
    }
    r.flows[0].attempts[0].session = t();
    r.flows[0].relations = vec![crate::model::AppRelation {
        kind: "dependency".into(),
        rule: t(),
        app: APP.into(),
        name: some(),
    }];
    r.clusters = vec![crate::report::ClusterOut {
        pattern: t(),
        source: t(),
        count: 2,
        first: None,
        last: None,
        codes: vec![],
        example: f.evidence[0].clone(),
    }];
    r.clusters[0].example.source.label = t();
    r.gaps = vec![crate::model::Gap {
        kind: crate::model::GapKind::Other,
        sources: vec![],
        what: t(),
        why: t(),
        impact: t(),
    }];
    r.device = vec![("dsregcmd: MdmUrl".into(), t())];
    r.remediations = vec![crate::remediations::Remediation {
        id: APP.into(),
        name: some(),
        state: "script error".into(),
        reason: t(),
        remediation_note: some(),
        detect_output: some(),
        errors: vec![t()],
        scripts: vec![crate::remediations::ScriptFile {
            head: vec![t()],
            ..Default::default()
        }],
        ..Default::default()
    }];
    // (these two have private fields)
    let mut check = crate::pmpc::Check::default();
    (check.app, check.version, check.install_exit) = (t(), t(), Some(1));
    let mut install = crate::pmpc::Install::default();
    (install.product, install.version, install.file) = (some(), some(), t());
    r.pmpc = crate::pmpc::Pmpc {
        apps: vec![crate::pmpc::App {
            app: t(),
            version: t(),
            note: t(),
            ..Default::default()
        }],
        checks: vec![check],
        runs: vec![crate::pmpc::Run {
            product: some(),
            file: some(),
            errors: vec![t()],
            ..Default::default()
        }],
        installs: vec![install],
        other_logs: vec![(t(), 1)],
        ..Default::default()
    };
    r.unmatched_errors.groups = vec![crate::handoff::ErrGroup {
        provider: t(),
        event_id: "1".into(),
        detail: t(),
        count: 1,
        first: String::new(),
        last: String::new(),
        minutes_to_blocker: None,
        historical: false,
        failed: some(),
        in_finding: false,
        source: t(),
        example: t(),
    }];
    r.apps = vec![crate::state::AppState {
        line: 0,
        kind: "MSI",
        id: t(),
        name: t(),
        version: t(),
        status: None,
        status_text: String::new(),
        last_error: Some(1),
        last_error_text: t(),
        created: String::new(),
        package: t(),
        key: t(),
        file: t(),
        device: 0,
        device_name: t(),
        context: t(),
        log_state: t(),
        attempt: String::new(),
    }];
    r.os = vec![crate::state::OsFact {
        label: t(),
        value: t(),
        source: t(),
    }];
    r.kbs = vec![("KB1".into(), 1, String::new(), String::new(), t())];
    assert!(!r.windows.is_empty());
    for w in r.windows.iter_mut() {
        w.title = t();
    }

    let bare = regex::Regex::new(r"<[a-z]+[-:][^>]*>").unwrap();
    let single = regex::Regex::new(r"(?:^|[^\\])\\&lt;").unwrap();
    for (name, md) in [
        ("markdown", crate::render::markdown(&r)),
        ("llm", crate::render::llm(&r)),
    ] {
        let text = outside_code(&md);
        let lost: Vec<&str> = text.lines().filter(|l| bare.is_match(l)).collect();
        assert!(lost.is_empty(), "{name}: {}\n{lost:#?}", lost.len());
        // "\&lt;" would show the entity itself
        assert!(!single.is_match(&text), "{name}:\n{text}");
        assert!(
            text.contains(
                r"https://&lt;domain-6&gt;/pac/&lt;domain-2&gt;.pac \| C:\\&lt;user-2&gt;\x"
            ),
            "{name}:\n{text}"
        );
        // and the reader learns what a token is
        assert!(md.contains("`<domain-1>`"), "{name}");
    }
}

/// Several outputs of dsregcmd: equal ones once with their files, of another
/// one only the lines that differ, with file and account (#67).
#[test]
fn equal_dsregcmd_outputs_are_listed_once() {
    let out = |account: &str, prt: &str, more: &str| {
        format!("| Device State |\r\n\r\n             AzureAdJoined : YES\r\n              DomainJoined : NO\r\n               Device Name : PC-CONTOSO-7\r\n                AzureAdPrt : {prt}\r\n{more}    Executing Account Name : {account}\r\n")
            .into_bytes()
    };
    let system = "CONTOSO\\PC-CONTOSO-7$, PC-CONTOSO-7$@contoso.example";
    let user = "CONTOSO\\kim.muster, kim.muster@contoso.example";
    let run = |name: &str, files: &[(&str, Vec<u8>)], masked: bool| {
        let input = tmp(name).join("T1.zip");
        std::fs::write(&input, zip_with(files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        checked_report(&a, masked)
    };
    let pairs = |r: &crate::report::Report| -> Vec<String> {
        r.device.iter().map(|(k, v)| format!("{k}: {v}")).collect()
    };

    // the same twice, and a third time as the user
    let files = [
        ("a/dsregcmd.txt", out(system, "NO", "")),
        ("b/dsregcmd.txt", out(system, "NO", "")),
        (
            "c/dsregcmd.txt",
            out(user, "YES", "             WamDefaultSet : YES\r\n"),
        ),
    ];
    let r = run("dsreg", &files, false);
    assert_eq!(
        pairs(&r),
        [
            "dsregcmd: Source: T1.zip/a/dsregcmd.txt (as CONTOSO\\PC-CONTOSO-7$); T1.zip/b/dsregcmd.txt (as CONTOSO\\PC-CONTOSO-7$)".to_string(),
            "dsregcmd: ran as: system".into(),
            "dsregcmd: AzureAdJoined: YES".into(),
            "dsregcmd: DomainJoined: NO".into(),
            "dsregcmd: AzureAdPrt: NO".into(),
            "dsregcmd, other output: Source: T1.zip/c/dsregcmd.txt (as CONTOSO\\kim.muster)".into(),
            "dsregcmd, other output: ran as: user".into(),
            "dsregcmd, other output: AzureAdPrt: YES".into(),
            "dsregcmd, other output: WamDefaultSet: YES".into(),
        ]
    );
    let md = crate::render::markdown(&r);
    assert_eq!(md.matches("AzureAdJoined: YES").count(), 1, "{md}");
    // a line the other output does not have is a difference too
    let mut rev = files.to_vec();
    rev.swap(0, 2);
    let r = run("dsreg-rev", &rev, false);
    let p = pairs(&r);
    assert!(
        p.contains(&"dsregcmd, other output: WamDefaultSet: (not in this output)".into()),
        "{p:?}"
    );

    // accounts and paths are masked, whatever form the name has
    for account in [
        user,
        "CONTOSO\\kim.muster",
        "AzureAD\\KimMuster, kim.muster@contoso.example",
        "contoso.example\\kim muster, kim.muster@contoso.example",
        "PC-CONTOSO-7\\kim",
    ] {
        let domain = "                DomainName : CONTOSO\r\n";
        let mut files = files.to_vec();
        files[2] = ("Users/kim.muster/dsregcmd.txt", out(account, "YES", domain));
        let r = run("dsreg-mask", &files, true);
        let p = pairs(&r).join("\n");
        assert!(p.contains("other output"), "{p}");
        assert_eq!(p.matches("(as <").count(), 3, "{account}: {p}");
        for v in ["kim", "PC-CONTOSO-7", "contoso.example"] {
            assert!(!p.to_lowercase().contains(&v.to_lowercase()), "{v}: {p}");
        }
    }
    // one output without the account
    let one = "| Device State |\r\n\r\n             AzureAdJoined : YES\r\n";
    let r = run("dsreg-one", &[("dsregcmd.txt", one.into())], false);
    assert_eq!(
        pairs(&r),
        [
            "dsregcmd: Source: T1.zip/dsregcmd.txt",
            "dsregcmd: AzureAdJoined: YES"
        ]
    );
}

/// The reports show every attempt, what is missing in it, the app it depends on
/// and the stored state; the name of a user in none of it with Mask on (#39).
#[test]
fn reports_show_every_attempt() {
    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const NEEDED: &str = "11111111-aaaa-4bbb-8ccc-000000000002";
    const KIM: &str = "99999999-aaaa-4bbb-8ccc-000000000001";
    let start = format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 2.");
    let lines = [
        "[Win32App] profile C:\\Users\\kimdoe\\AppData".to_string(),
        format!("Get policies = [{{\"Id\":\"{APP}\",\"Name\":\"Widget of kimdoe\",\"Version\":2,\"Intent\":3,\"FlatDependencies\":[{{\"Action\":10,\"AppId\":\"{APP}\",\"ChildId\":\"{NEEDED}\",\"Type\":0,\"Level\":0}}]}},{{\"Id\":\"{NEEDED}\",\"Name\":\"Runtime of kimdoe\",\"Version\":1,\"Intent\":0}}]"),
        format!("[Win32App] ..................... Processing user session 1, userId: {KIM}, userSID:  ..................... "),
        start.clone(),
        "[Win32App] Launch Win32AppInstaller in machine session".into(),
        "[Win32App] lpExitCode 1603".into(),
        "[Win32App] lpExitCode is defined as Failed".into(),
        format!("[Win32App][V3Processor] Processing subgraph with app ids: {APP}"),
        start,
        "[Win32App] Launch Win32AppInstaller in machine session".into(),
        format!("[Win32App][V3Processor] Processing subgraph with app ids: {APP}"),
        format!("[Win32App][ActionProcessor] App with id: {APP} to install is blocked on dependency app with id: {NEEDED}. The app will not be enforced."),
    ];
    let log: String = lines
        .iter()
        .enumerate()
        .map(|(i, l)| cm_record(l, i, 1))
        .collect();
    let reg = format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\Win32Apps\\{KIM}\\{APP}_2\\EnforcementStateMessage]\r\n\"EnforcementStateMessage\"=\"{{\\\"EnforcementState\\\":5000,\\\"ErrorCode\\\":-2147023293,\\\"TargetingMethod\\\":0}}\"\r\n");
    let input = tmp("attempts").join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[
            ("Logs/IME/AppWorkload.log", log.into_bytes()),
            ("Registry/ime.reg", reg.into_bytes()),
        ]),
    )
    .unwrap();
    let mut a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [false, true] {
        let r = checked_report(&a, masked);
        let json = crate::report::to_json(&r);
        let html = crate::render::html(&r);
        let md = crate::render::markdown(&r);
        let llm = crate::render::llm(&r);
        for text in [&html, &md, &llm] {
            for want in [
                "Attempt 1 of 2: failed",
                "Attempt 2 of 2: unknown, not in the logs: Exit code",
                "registry: state 5000, error 0x80070643",
                "dependency: ",
                "installed first",
            ] {
                assert!(text.contains(want), "{want}\n{text}");
            }
        }
        // the earlier one is folded, the last one is open
        assert!(html.contains("<summary>1 earlier attempt</summary>"));
        assert!(md.contains("blocked by "));
        assert!(json.contains("\"attempt\": \"1 of 2\""), "{json}");
        for text in [&json, &html, &md, &llm] {
            assert_eq!(text.contains("kimdoe"), !masked);
        }
        let x = &r.flows[0].attempts[0];
        assert_eq!(x.session.contains(KIM), !masked, "{}", x.session);
    }
    // a names file reaches the relations too
    a.apply_names(&[(NEEDED.to_string(), "Fabrikam Runtime".to_string())].into());
    let md = crate::render::markdown(&checked_report(&a, true));
    assert!(md.contains("dependency: Fabrikam Runtime (installed first)"));
}

/// The short timeline of a package: repeats are one row, a failure and its later
/// success name each other, and every report shows it (#71).
#[test]
fn key_events_tell_what_happened() {
    let id = |n: u8| format!("11111111-aaaa-4bbb-8ccc-00000000000{n}");
    let attempt = |n: u8, hour: u8, code: u32, state: &str| {
        let means = if code == 0 { "Success" } else { "Failed" };
        [
            ("00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {} and version: 1.", id(n))),
            ("01:00", format!("[Win32App] lpExitCode {code}")),
            ("01:10", format!("[Win32App] lpExitCode is defined as {means}")),
            ("01:20", format!("[Win32App][DetectionActionHandler] Detection for policy with id: {} resulted in action status: Success and detection state: {state}.", id(n))),
        ]
        .iter()
        .map(|(t, m)| ime_at(&format!("{hour:02}:{t}"), "AppWorkload", m))
        .collect::<String>()
    };
    let apps = ime_at("00:30:00", "AppWorkload", "[Win32App] profile C:\\Users\\kimdoe\\AppData")
        + &ime_at("00:31:00", "AppWorkload", &format!("Get policies = [{{\"Id\":\"{}\",\"Name\":\"Widget of kimdoe\",\"Version\":1,\"Intent\":3}}]", id(1)))
        + &attempt(1, 1, 1603, "NotDetected")
        + &attempt(1, 2, 1603, "NotDetected")
        + &attempt(1, 3, 0, "Detected")
        + &attempt(2, 6, 0, "NotDetected");
    let run = |hour: u8, code: u8, after: &str| {
        [
            (0, format!("[HS] Processing policy with id = {}", id(8))),
            (1, "[HS] exit code of the script is 1".into()),
            (
                2,
                format!(
                    "[HS] the pre-remdiation detection script compliance result for {} is False",
                    id(8)
                ),
            ),
            (5, format!("[HS] remediation script exit code is {code}")),
            (
                7,
                format!(
                    "[HS] the post detection script result for {} is {after}",
                    id(8)
                ),
            ),
        ]
        .iter()
        .map(|(s, m)| ime_at(&format!("{hour:02}:30:0{s}"), "HealthScripts", m))
        .collect::<String>()
    };
    let health = run(4, 0, "False") + &run(5, 0, "True");
    let input = tmp("key-events").join("d.zip");
    let files = [
        ("Logs/IME/AppWorkload.log", apps.into_bytes()),
        ("Logs/IME/HealthScripts.log", health.into_bytes()),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [true, false] {
        let r = checked_report(&a, masked);
        let at = |t: &str| format!("2026-12-20 {t} local");
        let of = |kind: crate::keyevents::Kind| -> Vec<_> {
            (r.key_events.iter().filter(|x| x.kind == kind))
                .map(|x| {
                    (
                        x.time.clone().unwrap_or_default(),
                        x.count,
                        x.text.clone(),
                        x.pair.clone(),
                    )
                })
                .collect()
        };
        let row = |t: &str, n: usize, text: &str, pair: String| (at(t), n, text.to_string(), pair);
        assert_eq!(
            of(crate::keyevents::Kind::App),
            [
                row(
                    "01:01:20",
                    2,
                    "Install failed (Exit code: 1603)",
                    format!("succeeded later: {}", at("03:01:20"))
                ),
                row(
                    "03:01:20",
                    1,
                    "Install succeeded (Exit code: 0)",
                    format!("failed before: {}", at("02:01:20"))
                ),
                // a good exit code is not what failed
                row(
                    "06:01:20",
                    1,
                    "Install failed (Detection afterwards: NotDetected)",
                    String::new()
                ),
            ]
        );
        let ran = of(crate::keyevents::Kind::Remediation);
        assert_eq!(ran.len(), 2, "{ran:?}");
        assert!(
            ran[0].3.starts_with("succeeded later: 2026-12-20 05:30:0"),
            "{ran:?}"
        );
        assert!(
            ran[1].3.starts_with("failed before: 2026-12-20 04:30:0"),
            "{ran:?}"
        );
        assert!(!of(crate::keyevents::Kind::Finding).is_empty());
        // oldest first, every row with its time
        assert!(r.key_events.windows(2).all(|w| w[0].event <= w[1].event));
        assert!(r.key_events.iter().all(|x| x.time.is_some()));
        assert_eq!(r.key_events_left_out, 0);
        for text in [crate::render::markdown(&r), crate::render::html(&r)] {
            assert!(text.contains("Key events"), "{text}");
            assert!(
                text.contains(&format!("2× until {}", at("02:01:20"))),
                "{text}"
            );
            assert_eq!(text.contains("kimdoe"), !masked);
        }
        assert_eq!(
            times_without_zone(&serde_json::to_string(&r.key_events).unwrap()),
            Vec::<String>::new()
        );
    }
}

/// A remediation without a name shows the query for its id and what tells it
/// apart (#74): in the reports the ones that failed, in the data every one.
#[test]
fn a_remediation_without_a_name_tells_how_to_find_it() {
    let id = |n: u32| format!("33333333-aaaa-4bbb-8ccc-{n:012}");
    let run = |n: u32, exits: [i64; 3], out: &str| {
        let ok = |c: i64| if c == 0 { "True" } else { "False" };
        let result = |c: i64, out: &str| {
            vec![
                format!("[HS] std output = {out}"),
                format!("[HS] Returned exitcode from child process is {c}"),
            ]
        };
        let mut l = vec![
            format!("[HS] Processing policy with id = {}", id(n)),
            "[HS] The policy needs be run as System".into(),
        ];
        l.extend(result(exits[0], out));
        l.push(format!("[HS] exit code of the script is {}", exits[0]));
        l.push(format!(
            "[HS] the pre-remdiation detection script compliance result for {} is {}",
            id(n),
            ok(exits[0])
        ));
        if exits[0] != 0 {
            l.push("[HS] remediation is not optional, kick off remediation script".into());
            l.push(format!("[HS] Processing policy with id = {}", id(n)));
            l.extend(result(exits[1], ""));
            l.push(format!("[HS] remediation script exit code is {}", exits[1]));
            l.push(format!("[HS] Processing policy with id = {}", id(n)));
            l.extend(result(exits[2], ""));
            l.push(format!(
                "[HS] the post detection script result for {} is {}",
                id(n),
                ok(exits[2])
            ));
        }
        l
    };
    let mut lines = run(
        1,
        [1, 1, 1],
        "\n old cache in C:\\Users\\kim.example\\AppData, password=Zk7vQ2pLm9",
    );
    lines.extend(run(2, [0, 0, 0], "all fine"));
    lines.extend(run(3, [1, 1, 1], "still there"));
    lines.extend(run(4, [1, 1, 1], ""));
    let log: String = lines
        .iter()
        .enumerate()
        .map(|(i, l)| cm_record(l, i, 1))
        .collect();
    let input = tmp("find-policy").join("d.zip");
    std::fs::write(
        &input,
        zip_with(&[("Logs/IME/HealthScripts.log", log.into_bytes())]),
    )
    .unwrap();
    let mut a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    a.apply_names(&[(id(3), "Contoso Clean Cache".to_string())].into());
    let r = checked_report(&a, true);
    let of = |n: u32| r.remediations.iter().find(|x| x.id == id(n)).unwrap();
    let l = of(1).lookup.as_ref().unwrap();
    assert_eq!(
        l.query,
        format!("GET https://graph.microsoft.com/beta/deviceManagement/deviceHealthScripts/{}?$select=id,displayName", id(1))
    );
    for fact in [
        "context system",
        "1 run ",
        "last state: remediation failed",
        "detection exit 1",
    ] {
        assert!(l.facts.contains(fact), "{fact}: {}", l.facts);
    }
    let out = l.output.as_deref().unwrap();
    assert!(out.starts_with("old cache in "), "{out}");
    assert!(
        !out.contains("kim.example") && !out.contains("Zk7vQ2pLm9"),
        "{out}"
    );
    assert!(of(2).lookup.is_some());
    // the name is known: nothing to look up
    assert_eq!(of(3).lookup, None);
    assert_eq!(of(4).lookup.as_ref().unwrap().output, None);
    for text in [crate::render::markdown(&r), crate::render::html(&r)] {
        let shown = |n: u32| text.contains(&format!("deviceHealthScripts/{}?", id(n)));
        assert_eq!([1, 2, 3, 4].map(shown), [true, false, false, true]);
        assert_eq!(text.matches("detection output, not its name").count(), 1);
        assert!(!text.contains("kim.example") && !text.contains("Zk7vQ2pLm9"));
    }
    let json = crate::report::to_json(&r);
    assert!(json.contains("\"lookup\"") && json.contains("DeviceManagementScripts.Read.All"));
}

/// A failed flow says when it failed last and has the standing of the findings
/// (#113). The time is the one of the last failed attempt: a later check that
/// only finds the app still missing makes an old failure no current one.
#[test]
fn failed_flows_have_a_time_and_a_standing() {
    let id = |n: u8| format!("11111111-aaaa-4bbb-8ccc-00000000000{n}");
    let line = |component: &str, date: &str, time: &str, m: &str| {
        format!("<![LOG[{m}]LOG]!><time=\"{time}.0000000\" date=\"{date}\" component=\"{component}\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n")
    };
    let app = |date: &str, time: &str, m: &str| line("AppWorkload", date, time, m);
    let check = |n: u8, date: &str, time: &str, state: &str| {
        app(date, time, &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {} resulted in action status: Success and detection state: {state}.", id(n)))
    };
    // hour of the day `n`: the apps do not mix
    let attempt = |n: u8, date: &str, code: u32, state: &str| {
        let means = if code == 0 { "Success" } else { "Failed" };
        app(date, &format!("0{n}:00:00"), &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {} and version: 1.", id(n)))
            + &app(date, &format!("0{n}:01:00"), &format!("[Win32App] lpExitCode {code}"))
            + &app(date, &format!("0{n}:01:10"), &format!("[Win32App] lpExitCode is defined as {means}"))
            + &check(n, date, &format!("0{n}:01:20"), state)
    };
    let mut apps = String::new();
    // 1: failed long ago
    apps += &attempt(1, "11-10-2026", 1603, "NotDetected");
    // 2: failed within the limit
    apps += &attempt(2, "12-15-2026", 1603, "NotDetected");
    // 3: failed, the entries have no time
    apps += &attempt(3, "", 1603, "NotDetected");
    // 4: failed long ago, installed later
    apps += &attempt(4, "11-10-2026", 1603, "NotDetected");
    apps += &attempt(4, "11-12-2026", 0, "Detected");
    // 5: failed long ago, only checked since; the check is told in full, so
    // that it is a step of its own
    apps += &attempt(5, "11-10-2026", 0, "NotDetected");
    apps += &app("12-19-2026", "05:00:00", &format!("[Win32App][ApplicabilityActionHandler] Applicability check for policy with id: {} resulted in action status: Success and applicability state: Applicable.", id(5)));
    apps += &check(5, "12-19-2026", "05:00:10", "NotDetected");
    // 6: failed on two days
    apps += &attempt(6, "12-15-2026", 0, "NotDetected");
    apps += &attempt(6, "12-18-2026", 0, "NotDetected");
    // 7: failed again after a success
    apps += &attempt(7, "12-15-2026", 1603, "NotDetected");
    apps += &attempt(7, "12-16-2026", 0, "Detected");
    apps += &attempt(7, "12-18-2026", 1603, "NotDetected");
    // the end of the package
    apps += &app("12-20-2026", "12:00:00", "[Win32App] idle");

    // 8: a remediation that failed long ago
    let hs = |time: &str, m: &str| line("HealthScripts", "11-10-2026", time, m);
    let health = hs(
        "08:00:00",
        &format!("[HS] Processing policy with id = {}", id(8)),
    ) + &hs("08:00:01", "[HS] exit code of the script is 1")
        + &hs(
            "08:00:02",
            &format!(
                "[HS] the pre-remdiation detection script compliance result for {} is False",
                id(8)
            ),
        )
        + &hs("08:00:05", "[HS] remediation script exit code is 0")
        + &hs(
            "08:00:07",
            &format!(
                "[HS] the post detection script result for {} is False",
                id(8)
            ),
        );
    // 9: a platform script that failed within the limit
    let ps = |time: &str, m: &str| line("IntuneManagementExtension", "12-18-2026", time, m);
    let agent = ps("09:00:00", &format!("[PowerShell] Processing policy with id = {} for user 00000000-0000-0000-0000-000000000000", id(9)))
        + &ps("09:00:05", "Powershell execution is done, exitCode = 1");

    let input = tmp("flow-standing").join("d.zip");
    let files = [
        ("Logs/IME/AppWorkload.log", apps.into_bytes()),
        ("Logs/IME/HealthScripts.log", health.into_bytes()),
        ("Logs/IME/IntuneManagementExtension.log", agent.into_bytes()),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
    let flows = json["flows"].as_array().unwrap();
    let mut wrong = Vec::new();
    for (n, outcome, standing, last) in [
        (
            1,
            "Failed (Failed)",
            Some("historical"),
            Some("2026-11-10 01:01:10 local"),
        ),
        (
            2,
            "Failed (Failed)",
            Some("active"),
            Some("2026-12-15 02:01:10 local"),
        ),
        (3, "Failed (Failed)", Some("unknown"), None),
        (4, "Installed", None, None),
        (
            5,
            "Not detected after install",
            Some("historical"),
            Some("2026-11-10 05:01:20 local"),
        ),
        (
            6,
            "Not detected after install",
            Some("recurring"),
            Some("2026-12-18 06:01:20 local"),
        ),
        (
            7,
            "Failed (Failed)",
            Some("active"),
            Some("2026-12-18 07:01:10 local"),
        ),
        (
            8,
            "Not remediated",
            Some("historical"),
            Some("2026-11-10 08:00:07 local"),
        ),
        (
            9,
            "Exit 1",
            Some("active"),
            Some("2026-12-18 09:00:05 local"),
        ),
    ] {
        let f = flows.iter().find(|f| f["id"] == id(n)).expect("flow");
        assert_eq!(f["outcome"], outcome, "{n}");
        let found = (f["standing"].as_str(), f["last_failed"].as_str());
        if found != (standing, last) {
            wrong.push(format!("{n}: {found:?}, not {:?}", (standing, last)));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    // the check of 5 is a step of its own, later than its failure
    let last = flows.iter().find(|f| f["id"] == id(5)).unwrap();
    let last = last["steps"].as_array().unwrap().last().unwrap();
    assert_eq!(last["time"], "2026-12-19 05:00:10 local");

    // the count stays what it was and says how many are old
    assert_eq!(json["summary"]["flows_failed"], 8);
    assert_eq!(json["summary"]["flows_failed_historical"], 3);
    // old ones behind the current ones, everything else behind both
    let rank = |f: &serde_json::Value| match f["standing"].as_str() {
        Some("active" | "recurring") => 0,
        Some("unknown") => 1,
        Some(_) => 2,
        None => 3,
    };
    assert!(flows.windows(2).all(|w| rank(&w[0]) <= rank(&w[1])));

    for (view, text) in [
        ("markdown", crate::render::markdown(&r)),
        ("llm", crate::render::llm(&r)),
    ] {
        let table = text.split("## Failed flows").nth(1).expect(view);
        let row = |n: u8| table.lines().find(|l| l.contains(&id(n))).expect(view);
        assert!(row(1).contains("| historical | 2026-11-10 01:01:10 local |"));
        assert!(row(3).contains("| unknown | no time |"), "{}", row(3));
    }
    let md = crate::render::markdown(&r);
    assert!(md.contains("(failed: 8, 3 of them historical)"), "{md}");
    let html = crate::render::html(&r);
    assert!(html.contains("historical · last failed: 2026-11-10 01:01:10 local"));
    assert!(html.contains("3 of them historical"));
}

/// An app that failed without a line any rule knows: the head must not say that
/// there is nothing (#69).
#[test]
fn a_failure_without_a_finding_is_not_nothing() {
    let dir = tmp("silent-failure");
    let id = "11111111-aaaa-4bbb-8ccc-000000000001";
    let line = |day: u32, m: &str| {
        format!("<![LOG[{m}]LOG]!><time=\"10:00:00.0000000+000\" date=\"12-{day:02}-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n")
    };
    let start = format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {id} and version: 1.");
    let end = "[Win32App][ExecutionActionHandler] Handler completed with action status: Failed.";
    let log = dir.join("AppWorkload.log");
    for (last, open) in [(3, 1), (20, 0)] {
        let text = [line(2, &start), line(2, end), line(last, "x")].concat();
        std::fs::write(&log, text).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![log.clone()],
            ..Default::default()
        });
        let r = checked_report(&a.unwrap(), true);
        assert_eq!(r.summary.flows_failed, 1);
        assert!(r.findings.is_empty(), "{:?}", r.findings[0].rule_id);
        assert_eq!(r.summary.failed_without_finding, open);
        let words = "1 app or script failed without an open finding, see the failed flows. No blockers and no warnings in the available sources.";
        assert_eq!(
            r.summary.verdict == words,
            open == 1,
            "{}",
            r.summary.verdict
        );
        let html = crate::render::html(&r);
        let color = if open == 1 { "w" } else { "o" };
        assert!(html.contains(&format!("<div class=\"verdict {color}\">")));
    }
    // a finding that says nothing about the failure does not cover it
    std::fs::write(&log, [line(2, &start), line(2, end)].concat()).unwrap();
    let rules = dir.join("rules");
    std::fs::create_dir(&rules).unwrap();
    for (action, open) in [("no", 1), ("check first", 0), ("yes", 0)] {
        std::fs::write(rules.join("own.yaml"), format!("- id: OWN\n  title: t\n  severity: context\n  reason: r\n  action: {action}\n  match: {{ regex: 'action status: Failed' }}\n")).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![log.clone()],
            rules_dir: Some(rules.clone()),
            ..Default::default()
        });
        let r = checked_report(&a.unwrap(), true);
        assert!(r.findings[0].subject.is_some());
        assert_eq!(r.summary.failed_without_finding, open, "{action}");
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// Background that asks for a look does not stand under a green head (#69).
#[test]
fn the_color_of_the_head_follows_what_has_to_be_done() {
    let dir = tmp("head-color");
    let log = dir.join("AppWorkload.log");
    std::fs::write(&log, "<![LOG[[Win32App] lpExitCode 4712]LOG]!><time=\"10:00:00.0000000+000\" date=\"12-16-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n").unwrap();
    let rules = dir.join("rules");
    std::fs::create_dir(&rules).unwrap();
    for (action, color) in [("check first", "w"), ("yes", "w"), ("no", "o")] {
        std::fs::write(rules.join("own.yaml"), format!("- id: OWN\n  title: t\n  severity: context\n  reason: r\n  action: {action}\n  match: {{ regex: 'lpExitCode 4712' }}\n")).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![log.clone()],
            rules_dir: Some(rules.clone()),
            ..Default::default()
        });
        let r = checked_report(&a.unwrap(), true);
        let html = crate::render::html(&r);
        assert!(
            html.contains(&format!("<div class=\"verdict {color}\">")),
            "{action}: {}",
            r.summary.verdict
        );
    }
    std::fs::remove_dir_all(&dir).ok();
}

/// No section stands twice in a report (#72).
#[test]
fn every_section_of_a_report_stands_once() {
    let dir = tmp("sections");
    let p = dir.join("sample.zip");
    crate::sample::generate(&p, 2).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![p],
        ..Default::default()
    })
    .unwrap();
    let r = checked_report(&a, true);
    let h2 = regex::Regex::new(r"(?m)^## (.+)$|<h2>(.*?)</h2>").unwrap();
    for (name, text) in [
        ("markdown", crate::render::markdown(&r)),
        ("html", crate::render::html(&r)),
        ("llm", crate::render::llm(&r)),
    ] {
        let mut seen = std::collections::HashSet::new();
        for c in h2.captures_iter(&text) {
            assert!(seen.insert(c[0].to_string()), "{name}: {} twice", &c[0]);
        }
        assert!(seen.len() >= 3, "{name}: {seen:?}");
        // the sample fills the LLM export up to its size limit: the head says what
        // is cut, the completeness and the gaps stay (#142)
        if name == "llm" {
            assert!(text.len() <= 190_000, "{}", text.len());
            let head = text.split("\n## ").next().unwrap();
            assert!(head.contains("- Cut at the size limit: "), "{head}");
            let end = &text[text.find("## Completeness of the package").unwrap()..];
            assert!(end.contains("## Gaps") && !end.contains("size limit"));
        }
    }
    drop(a);
    std::fs::remove_dir_all(&dir).ok();
}

/// A log whose clock runs ahead of the collection is named with the gaps, in
/// every report (#72).
#[test]
fn an_entry_after_the_collection_is_a_contradiction() {
    let log = serde_json::json!({
        "engine": "norn-collect", "generated": "2026-12-20 11:00:00 +01:00", "steps": [], "files": []
    });
    let run = |name: &str, time: &str| {
        let input = tmp(name).join("T1.zip");
        let ime = ime_at("10:00:00", "AppWorkload", "[Win32App] idle")
            + &ime_at(time, "AppWorkload", "[Win32App] lpExitCode 1603");
        let files = [
            ("Logs/IME/AppWorkload.log", ime.into_bytes()),
            ("collector-log.json", log.to_string().into_bytes()),
        ];
        std::fs::write(&input, zip_with(&files)).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![input],
            ..Default::default()
        })
        .unwrap();
        crate::report::build(&a, true)
    };
    let r = run("clock-right", "11:10:00");
    assert_eq!(crate::check::contradictions(&r), []);

    let r = run("clock-ahead", "14:00:00");
    let want = "last entry 2026-12-20 14:00:00 UTC+01:00, but the package was collected at 2026-12-20 10:00:00 UTC";
    let found: Vec<_> = (r.gaps.iter())
        .filter(|g| g.kind == crate::model::GapKind::Contradiction)
        .collect();
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].why, want);
    for text in [
        crate::render::markdown(&r),
        crate::render::html(&r),
        crate::render::llm(&r),
    ] {
        assert!(text.contains("Contradiction in this report"), "{text}");
        assert!(text.contains(want), "{text}");
    }
}

/// "Confirmed" says that the entries name the result. The report cannot tell
/// whether they do, so each such rule shows it with its example (#126).
#[test]
fn confirmed_rules_have_an_example_with_the_result() {
    let rules = crate::rules::load(None).unwrap();
    let confirmed =
        (rules.iter()).filter(|r| r.def.confidence == Some(crate::assess::Confidence::Confirmed));
    let (by_text, by_code): (Vec<_>, Vec<_>) = confirmed.partition(|r| !r.is_detector());
    assert!(!by_text.is_empty() && !by_code.is_empty());

    for r in by_text {
        let id = r.def.id.as_str();
        let result = result_of(id);
        assert!(!r.def.tests.should_match.is_empty(), "{id}");
        for line in &r.def.tests.should_match {
            assert!(result.is_match(line), "{id}: no result in {line}");
            // and without it the rule says nothing
            let source = r.def.tests.source.as_deref().unwrap_or("appworkload");
            let entry = |text: String| {
                let mut e = crate::model::Event::new(source, "x.log", 1, text);
                e.level = crate::model::Level::Error;
                e
            };
            assert!(r.matches(&entry(line.clone())), "{id}: {line}");
            let without = result.replace_all(line, "").into_owned();
            assert!(!r.matches(&entry(without.clone())), "{id}: {without}");
        }
    }

    // rules in code have no example line: a package with a case of each
    let id = |n: u8| format!("11111111-aaaa-4bbb-8ccc-00000000000{n}");
    let line = |component: &str, day: u8, time: &str, m: &str| {
        format!("<![LOG[{m}]LOG]!><time=\"{time}.0000000\" date=\"12-{day:02}-2026\" component=\"{component}\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n")
    };
    let mut apps = String::new();
    for day in 14..20 {
        for (time, m) in [
            ("08:00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {} and version: 1.", id(1))),
            ("08:01:00", "[Win32App] lpExitCode 1603".into()),
            ("08:01:10", "[Win32App] lpExitCode is defined as Failed".into()),
            ("08:01:20", format!("[Win32App][DetectionActionHandler] Detection for policy with id: {} resulted in action status: Success and detection state: NotDetected.", id(1))),
        ] {
            apps += &line("AppWorkload", day, time, &m);
        }
    }
    let run = |n: u8, day: u8, error: &str, good: bool| {
        let means = if good { "True" } else { "False" };
        let mut l = vec![
            format!("[HS] Processing policy with id = {}", id(n)),
            format!("[HS] err output = {error}"),
            format!("[HS] exit code of the script is {}", u8::from(!good)),
            format!(
                "[HS] the pre-remdiation detection script compliance result for {} is {means}",
                id(n)
            ),
        ];
        if !good {
            l.push("[HS] remediation script exit code is 0".into());
            l.push(format!(
                "[HS] the post detection script result for {} is False",
                id(n)
            ));
        }
        (l.iter().enumerate())
            .map(|(s, m)| line("HealthScripts", day, &format!("09:0{n}:0{s}"), m))
            .collect::<String>()
    };
    let syntax = &format!("At C:\\Windows\\IMECache\\HealthScripts\\{}_1\\detect.ps1:16 char:1\n+ }}\n+ ~\nUnexpected token '}}' in expression or statement.\n    + CategoryInfo          : ParserError: (:) [], ParentContainsErrorRecordException\n    + FullyQualifiedErrorId : UnexpectedToken", id(3));
    let health = run(2, 18, "", false)
        + &run(3, 18, syntax, false)
        + &run(4, 18, "", false)
        + &run(4, 19, "", true);
    let pmpc = |day: u8, product: &str, exit: u8| {
        [
            "Starting ScriptRunner (V2.2.96.0) with 1 argument(s)".to_string(),
            "Update installation mode requested.".into(),
            "MainFile is: Setup.exe".into(),
            format!("Vendor Name: Contoso Systems, Inc., Version: 26.1, Product Name: {product}"),
            format!("Exiting With code: {exit}"),
            format!("Installation finished. Exit code: {exit}"),
            format!("End of installation. Exit code is: {exit}"),
            format!("End of Script Runner. Exit code is: {exit}"),
        ]
        .iter()
        .map(|m| line("ScriptRunner", day, "10:00:00", m))
        .collect::<String>()
    };
    let runner = pmpc(17, "Contoso Reader", 1)
        + &pmpc(17, "Fabrikam Graphics", 1)
        + &pmpc(18, "Contoso Reader", 0);
    let msi = "=== Verbose logging started: 12/16/2026  7:33:30  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nMSI (s) (A8:BC) [07:33:31:000]: Product: Contoso Tool -- A newer version of Contoso Tool is already installed.\r\nAction ended 7:33:32: NewerVersionInstalled. Return value 3.\r\nAction ended 7:33:32: INSTALL. Return value 3.\r\n";
    let input = tmp("confirmed").join("d.zip");
    let files = [
        ("Logs/IME/AppWorkload.log", apps.into_bytes()),
        ("Logs/IME/HealthScripts.log", health.into_bytes()),
        (
            "PatchMyPCIntuneLogs/PatchMyPC-ScriptRunner.log",
            runner.into_bytes(),
        ),
        ("Logs/a.log", msi.as_bytes().to_vec()),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    for masked in [true, false] {
        // checks that each confirmed finding shows its result
        let r = checked_report(&a, masked);
        let shown = |id: &str| {
            (r.findings.iter())
                .any(|f| f.rule_id == id && f.confidence == crate::assess::Confidence::Confirmed)
        };
        // the last one is confirmed by the message, not by its rule
        let ids = by_code.iter().map(|r| r.def.id.as_str());
        let missing: Vec<&str> = ids
            .chain(["MSI-NEWER-VERSION"])
            .filter(|id| !shown(id))
            .collect();
        assert!(missing.is_empty(), "no case of {missing:?} in the package");
    }
}

/// Texts that are shortened while the package is read, before the names in it are
/// known (#146): the report cuts them behind the masking.
#[test]
fn texts_kept_from_reading_are_masked_before_they_are_cut() {
    let id = |n: u32| format!("{n}1111111-2222-3333-4444-555555555555");
    // the name begins five letters before the place
    let at = |n: usize| format!("{} wwolfgang done", "x".repeat(n - 6));
    let start = |n: u32| format!("[HS] Processing policy with id = {}", id(n));
    let mut log = vec!["user name is CORP\\wwolfgang".to_string()];
    // outputs of a script and an error line of its own
    log.extend([
        start(1),
        format!("[HS] std output = {}", at(600)),
        format!("[HS] err output = {}", at(600)),
        "[HS] exit code of the script is 1".into(),
        format!("[HS] failed {}", at(300 - 12)),
        // a timeout, whose line is part of the reason
        start(2),
        format!("[HS] Script execution timed out after {}", at(300 - 38)),
        // PowerShell could not read the script
        start(3),
        format!("[HS] err output = At C:\\Windows\\IMECache\\HealthScripts\\{}_1\\detect.ps1:1 char:1\n{}\n    + CategoryInfo          : ParserError: (:) []", id(3), at(200)),
        "[HS] exit code of the script is 1".into(),
    ]);
    let log: String = (log.iter().enumerate())
        .map(|(i, l)| cm_record(l, i, if l.contains("failed") { 3 } else { 1 }))
        .collect();
    let key = |n: u32| {
        format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\SideCarPolicies\\Scripts\\Execution\\00000000-0000-0000-0000-000000000000\\{}", id(n))
    };
    let reg = format!(
        "Windows Registry Editor Version 5.00\r\n\r\n[{}]\r\n\"LastText\"=\"{}\"\r\n",
        key(1),
        at(200)
    );
    let msi = format!("=== Verbose logging started: 12/16/2026  7:33:30  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nMSI (s) (A8:BC) [07:33:31:000]: Doing action: CA_WriteLicense\r\nAction start 7:33:31: CA_WriteLicense.\r\nError 1722. {}\r\nAction ended 7:33:32: CA_WriteLicense. Return value 3.\r\nAction ended 7:33:32: INSTALL. Return value 3.\r\n", at(300 - 12));
    let script = format!("Windows/IMECache/HealthScripts/{}_1/detect.ps1", id(1));
    let input = tmp("kept-then-cut").join("d.zip");
    let files: [(&str, Vec<u8>); 4] = [
        ("Logs/HealthScripts.log", log.into_bytes()),
        ("Logs/ime.reg", reg.into_bytes()),
        ("Logs/app_msi.log", msi.into_bytes()),
        (&script, format!("# {}", at(198)).into_bytes()),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let texts = |masked: bool| -> Vec<(&str, usize, String)> {
        let r = checked_report(&a, masked);
        let of = |n: u32| r.remediations.iter().find(|x| x.id == id(n)).unwrap();
        let note = |id: &str| {
            let f = r.findings.iter().find(|f| f.rule_id == id);
            f.map_or(String::new(), |f| f.assessment.clone())
        };
        let value = of(1).registry.iter().find(|x| x.0.contains("LastText"));
        vec![
            ("output", 602, of(1).detect_output.clone().unwrap()),
            ("error output", 602, of(1).detect_error.clone().unwrap()),
            ("error", 300, of(1).errors.last().unwrap().clone()),
            ("registry", 200, value.unwrap().1.clone()),
            ("script", 200, of(1).scripts[0].head[0].clone()),
            ("timeout", 400, of(2).reason.clone()),
            ("run", 400, of(2).run_list[0].reason.clone()),
            ("syntax", 400, of(3).reason.clone()),
            ("installer", 600, note("MSI-RETURN-VALUE-3")),
        ]
    };
    // names shown: cut in the middle, as before
    for (name, max, t) in texts(false) {
        assert!(t.contains(" wwolf") && !t.contains("wwolfg"), "{name}: {t}");
        assert!(t.chars().count() <= max, "{name}: {}", t.len());
    }
    for (name, max, t) in texts(true) {
        assert!(t.contains("xxx") && !t.contains("wwo"), "{name}: {t}");
        assert!(t.chars().count() <= max, "{name}: {}", t.len());
    }
    // no mark is left anywhere
    for masked in [true, false] {
        let json = crate::report::to_json(&checked_report(&a, masked));
        assert!(!json.contains(|c: char| c as u32 >= 0x10_0000));
    }
}

/// The text around a hit of the search is cut at both ends behind the masking.
#[test]
fn the_text_around_a_hit_is_masked_before_it_is_cut() {
    let fill = |n: usize| "x".repeat(n);
    // the name reaches over the place on either side, near and far from the hit
    let line = |n: usize| format!("wwolfgang {} needle {} wwolfgang", fill(n), fill(n));
    let long = |n: usize| {
        let names = "wwolfgang ".repeat(200);
        format!("{names}{} needle {} {names}", fill(n), fill(n))
    };
    let mut log = cm_record("user name is CORP\\wwolfgang", 0, 1);
    let mut lines = Vec::new();
    for n in 60..100 {
        lines.push(line(n));
    }
    for n in [0, 3, 40, 85] {
        lines.push(long(n));
        lines.push(long(n).replace(' ', ";"));
    }
    log.extend(lines.iter().enumerate().map(|(i, l)| cm_record(l, i, 1)));
    let binary = format!("\0\u{1}{}\0", line(84));
    let input = tmp("hit-then-cut").join("d.zip");
    let files = [
        ("Logs/AppWorkload.log", log.into_bytes()),
        ("Logs/b.bin", [&[0u8; 600][..], binary.as_bytes()].concat()),
    ];
    std::fs::write(&input, zip_with(&files)).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![input],
        ..Default::default()
    })
    .unwrap();
    let cut = |t: &str| t.contains("wwo") || t.contains("gang");
    let hits = |q: &str, masked: bool| crate::search::search(&a, None, q, masked).hits;
    let raw = hits("needle", false);
    assert!(raw.len() > 45 && raw.iter().any(|h| h.how.starts_with("raw")));
    assert!(raw.iter().filter(|h| cut(&h.context)).count() > 20);
    let shown = hits("needle", true);
    assert_eq!(shown.len(), raw.len());
    for h in &shown {
        let t = &h.context;
        assert!(t.contains("needle") && !cut(t), "{t}");
        assert!(t.chars().count() < 200, "{t}");
        // a placeholder is whole or gone
        let bare = t.replace("<user-1>", "");
        assert!(!bare.contains("user") && !bare.contains("-1>"), "{t}");
    }
    // the hit is inside a name
    for h in hits("wolfg", true) {
        assert!(!cut(&h.context), "{}", h.context);
        assert!(h.context.chars().count() < 200, "{}", h.context);
    }
}
