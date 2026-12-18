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
    let plain = crate::report::build(&a, false);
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

    let masked = crate::report::build(&a, true);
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
    let r = crate::report::build(&a, false);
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
    let r = crate::report::build(&a, true);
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
    let r = crate::report::build(&a, true);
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
    let r = crate::report::build(&a, true);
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
    let r = crate::report::build(&a, true);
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
