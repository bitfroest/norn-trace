//! End-to-end tests over synthetic packages: unpack → ETL decode → rules →
//! explorer. All content is invented.

use crate::analyze::{self, Options};
use crate::etw::synth::{self, Builder};
use crate::etw::Guid;
use crate::explore;
use std::io::Write;
use std::path::PathBuf;

fn tmp(name: &str) -> PathBuf {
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

fn zip_with(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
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
    assert_eq!(src.status.as_deref(), Some("teilweise"), "{}", src.note);
    assert!(src.note.contains("TraceLogging 3"), "{}", src.note);
    assert!(src.note.contains("WPP"), "{}", src.note);
    assert!(a.gaps.iter().any(|g| g
        .what
        .contains(" WPP-Ereignisse von 1 Provider(n) in 1 ETL-Datei(en)")));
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

    // tree with all files (incl. the irrelevant picture), unpacked to disk
    let png = a
        .tree
        .iter()
        .find(|t| t.path.ends_with("picture.png"))
        .unwrap();
    assert_eq!(png.kind, "other");
    assert!(png.disk.as_ref().unwrap().exists());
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
fn temporary_workdir_is_removed() {
    let dir = tmp("tmpwd");
    let input = dir.join("Example.log");
    std::fs::write(&input, "hello\n").unwrap();
    let zip = zip_with(&[("a/b.log", b"x failed\n".to_vec())]);
    let zpath = dir.join("p.zip");
    std::fs::write(&zpath, zip).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![zpath, input],
        ..Default::default()
    })
    .unwrap();
    let wd = a.workdir.as_ref().unwrap().path.clone();
    assert!(wd.exists());
    assert!(wd.join("p.zip").join("a").join("b.log").exists());
    drop(a);
    assert!(!wd.exists(), "temporary work directory must be removed");
    // the input folder itself is untouched
    assert!(dir.join("Example.log").exists());
    std::fs::remove_dir_all(&dir).ok();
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
    assert!(err.contains("nicht leer"), "{err}");
    assert!(dir.join("x.txt").exists());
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
