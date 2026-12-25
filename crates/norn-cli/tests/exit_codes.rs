//! What a script can tell from the exit code (#129). All content is invented.

use std::path::{Path, PathBuf};
use std::process::Command;

const EXE: &str = env!("CARGO_BIN_EXE_norn-trace");

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("norn-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn file(&self, name: &str, data: &[u8]) -> PathBuf {
        let p = self.0.join(name);
        std::fs::write(&p, data).unwrap();
        p
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(args: &[&str], paths: &[&Path]) -> (Option<i32>, String, String) {
    let o = Command::new(EXE).args(args).args(paths).output().unwrap();
    let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
    (o.status.code(), text(&o.stdout), text(&o.stderr))
}

fn line(text: &str) -> Vec<u8> {
    format!("<![LOG[{text}]LOG]!><time=\"10:00:00.0000000+000\" date=\"12-16-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n").into_bytes()
}

/// End of an archive without entries.
fn empty_zip() -> Vec<u8> {
    [b"PK\x05\x06".as_slice(), &[0; 18]].concat()
}

#[test]
fn a_script_can_tell_not_analysed_from_nothing_found() {
    let d = Dir::new("codes");
    let whole = d.0.join("whole.zip");
    let made = Command::new(EXE)
        .args(["gen-sample", "--size-mb", "1", "--out"])
        .arg(&whole)
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
    let whole = std::fs::read(whole).unwrap();
    let folder = d.0.join("empty-folder");
    std::fs::create_dir(&folder).unwrap();
    let out = d.0.join("out");
    let out = ["analyze", "--out", out.to_str().unwrap()];
    for (path, reason) in [
        (d.file("cut.zip", &whole[..whole.len() / 2]), "cut off"),
        (d.file("zero.zip", b""), "empty (0 bytes)"),
        (
            d.file("text.zip", b"this is no archive\n"),
            "not a ZIP file",
        ),
        (d.file("no-entries.zip", &empty_zip()), "holds no files"),
        (folder, "holds no files"),
        (d.file("zero.log", b""), "empty (0 bytes)"),
    ] {
        let (code, stdout, _) = run(&out, &[&path]);
        assert_eq!(code, Some(3), "{path:?}: {stdout}");
        let head = stdout.lines().next().unwrap_or_default();
        assert!(head.starts_with("Nothing could be analysed"), "{head}");
        assert!(head.contains(reason), "{head}");
        assert!(!stdout.contains("No blockers"), "{stdout}");
    }
    // the drop mode, too
    let text = d.0.join("text.zip");
    let (code, _, _) = run(&[], &[&text]);
    assert_eq!(code, Some(3));
    // the records of the event logs and the search: the same
    let (code, _, stderr) = run(&["events"], &[&text]);
    assert_eq!(code, Some(3), "{stderr}");
    assert!(stderr.contains("Nothing could be analysed"), "{stderr}");
    let (code, stdout, stderr) = run(&["search"], &[&text, Path::new("1603")]);
    assert_eq!(code, Some(3), "{stdout}{stderr}");

    let good = d.file("AppWorkload.log", &line("[Win32App] lpExitCode 0"));
    let bad = d.file(
        "IntuneManagementExtension.log",
        &line("[Win32App] lpExitCode 1603"),
    );
    let (code, stdout, _) = run(&out, &[&good]);
    assert_eq!(code, Some(0), "{stdout}");
    assert!(
        stdout.starts_with("No blockers and no warnings"),
        "{stdout}"
    );
    let (code, _, _) = run(&["events"], &[&good]);
    assert_eq!(
        code,
        Some(0),
        "a package without event logs has none, that is no error"
    );
    // one input of two is not readable: the head says so
    let (code, stdout, _) = run(&out, &[&good, &text]);
    assert_eq!(code, Some(3), "{stdout}");
    let head = stdout.lines().next().unwrap_or_default();
    // before it says that there is nothing
    assert!(
        head.starts_with("1 of 2 inputs could not be analysed: text.zip"),
        "{head}"
    );
    assert!(
        head.ends_with("No blockers and no warnings in the available sources."),
        "{head}"
    );
    // the other commands say that something is missing from their answer, too
    for args in [vec!["events"], vec!["events", "--json"]] {
        let (code, _, stderr) = run(&args, &[&good, &text]);
        assert_eq!(code, Some(0), "{stderr}");
        assert!(
            stderr.contains("1 of 2 inputs") && stderr.contains("text.zip"),
            "{stderr}"
        );
    }
    let part = d.0.join("part");
    std::fs::create_dir(&part).unwrap();
    std::fs::copy(&good, part.join("AppWorkload.log")).unwrap();
    std::fs::copy(&text, part.join("inner.zip")).unwrap();
    let (code, stdout, stderr) = run(&["search"], &[&part, Path::new("4711")]);
    assert_eq!(code, Some(1), "{stdout}{stderr}");
    assert!(
        stderr.contains("1 file could not be read completely"),
        "{stderr}"
    );
    // a file the analysis does not read can be searched all the same
    let script = d.0.join("scripts");
    std::fs::create_dir(&script).unwrap();
    std::fs::write(script.join("a.ps1"), "exit 4711").unwrap();
    let (code, stdout, stderr) = run(&["search"], &[&script, Path::new("4711")]);
    assert_eq!(code, Some(0), "{stdout}{stderr}");
    assert!(!stderr.contains("Nothing could be analysed"), "{stderr}");
    let (code, stdout, _) = run(&out, &[&part]);
    assert_eq!(code, Some(0), "{stdout}");
    assert!(
        stdout.contains("1 file in the package could not be read completely"),
        "{stdout}"
    );
    // a blocker is one, whatever else was not readable
    let (code, stdout, _) = run(&out, &[&bad, &text]);
    assert_eq!(code, Some(1), "{stdout}");
    let head = stdout.lines().next().unwrap_or_default();
    assert!(head.contains("1603") && head.contains("text.zip"), "{head}");
    // mistakes of the call
    for (args, path) in [
        (vec!["analyze"], d.0.join("missing.zip")),
        (vec!["analyze", "--no-such-option"], good.clone()),
        (vec!["analyze", "--format", "pdf"], good.clone()),
    ] {
        assert_eq!(run(&args, &[&path]).0, Some(2), "{args:?}");
    }
}

/// What has to be done does not move the exit code: it follows the blockers (#69).
#[test]
fn the_need_for_action_changes_no_exit_code() {
    let d = Dir::new("action");
    let log = d.file("AppWorkload.log", &line("[Win32App] lpExitCode 4711"));
    let rules = d.0.join("rules");
    std::fs::create_dir(&rules).unwrap();
    let out = d.0.join("out");
    let args = [
        "analyze",
        "--out",
        out.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ];
    for (severity, action, code, words) in [
        (
            "warning",
            "yes",
            0,
            "No blockers. 1 thing to fix: Own rule.",
        ),
        (
            "blocker",
            "yes",
            1,
            "1 active blocker(s). 1 thing to fix: Own rule.",
        ),
        ("blocker", "no", 1, "1 active blocker(s)."),
    ] {
        let rule = format!("- id: OWN\n  title: Own rule\n  severity: {severity}\n  action: {action}\n  effect: limited\n  match: {{ regex: 'lpExitCode 4711' }}\n");
        std::fs::write(rules.join("own.yaml"), rule).unwrap();
        let (got, stdout, stderr) = run(&args, &[&log]);
        assert_eq!(got, Some(code), "{severity} {action}: {stdout}{stderr}");
        assert!(stdout.starts_with(words), "{stdout}");
        assert!(stdout.contains("\nOverview: 1 "), "{stdout}");
        assert!(
            stdout.contains(&format!(
                "Action needed: {action} · effect on the device: limited"
            )),
            "{stdout}"
        );
    }
}

/// The list on the command line is short, and it says so (#69).
#[test]
fn what_the_list_leaves_out_is_counted() {
    let d = Dir::new("more");
    let log = d.file("AppWorkload.log", &line("[Win32App] lpExitCode 4711"));
    let rules = d.0.join("rules");
    std::fs::create_dir(&rules).unwrap();
    let out = d.0.join("out");
    let args = [
        "analyze",
        "--out",
        out.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ];
    for (n, more) in [(10, false), (12, true)] {
        let text: String = (0..n)
            .map(|i| format!("- id: OWN-{i}\n  title: Own rule {i}\n  severity: warning\n  action: yes\n  match: {{ regex: 'lpExitCode 4711' }}\n"))
            .collect();
        std::fs::write(rules.join("own.yaml"), text).unwrap();
        let stdout = run(&args, &[&log]).1;
        assert_eq!(stdout.matches("\n  [WARNING, ").count(), 10, "{stdout}");
        assert_eq!(stdout.contains("\n  2 more in the report\n"), more);
    }
}

/// An event log of one provider with errors: event ID, time (seconds since 1970)
/// and activity ID. There is no writer for event logs: a file header, and
/// one chunk whose records name their elements in place.
fn event_log(records: &[(u16, i64, u8)]) -> Vec<u8> {
    fn put(b: &mut [u8], at: usize, v: &[u8]) {
        b[at..at + v.len()].copy_from_slice(v);
    }
    // a name stands where its offset points to
    fn name(b: &mut Vec<u8>, base: usize, name: &str) {
        b.extend((base as u32 + b.len() as u32 + 4).to_le_bytes());
        b.extend([0; 6]);
        b.extend((name.len() as u16).to_le_bytes());
        b.extend(name.encode_utf16().flat_map(u16::to_le_bytes));
        b.extend([0, 0]);
    }
    fn open(b: &mut Vec<u8>, base: usize, token: u8, element: &str) {
        b.extend([token, 0xFF, 0xFF, 0, 0, 0, 0]);
        name(b, base, element);
    }
    let mut f = vec![0u8; 4096];
    let count = records.len() as u64;
    put(&mut f, 0, b"ElfFile\0");
    put(&mut f, 24, &(count + 1).to_le_bytes());
    put(&mut f, 32, &128u32.to_le_bytes());
    put(&mut f, 36, &[1, 0, 3, 0, 0, 16, 1, 0]);
    let mut c = vec![0u8; 65536];
    put(&mut c, 0, b"ElfChnk\0");
    for (at, n) in [(8, 1), (16, count), (24, 1), (32, count)] {
        put(&mut c, at, &n.to_le_bytes());
    }
    put(&mut c, 40, &128u32.to_le_bytes());
    let mut at = 512;
    for (i, (event_id, time, activity)) in records.iter().enumerate() {
        let (mut b, base) = (vec![0x0F, 1, 1, 0], at + 24);
        open(&mut b, base, 0x01, "Event");
        b.push(0x02);
        open(&mut b, base, 0x01, "System");
        b.push(0x02);
        open(&mut b, base, 0x41, "Provider");
        b.extend([0; 4]);
        b.push(0x06);
        name(&mut b, base, "Name");
        let provider = "Contoso-Disk";
        b.extend([0x05, 0x01, provider.len() as u8, 0]);
        b.extend(provider.encode_utf16().flat_map(u16::to_le_bytes));
        b.push(0x03);
        open(&mut b, base, 0x01, "EventID");
        b.extend([0x02, 0x05, 0x06]);
        b.extend(event_id.to_le_bytes());
        b.push(0x04);
        open(&mut b, base, 0x01, "Level");
        b.extend([0x02, 0x05, 0x04, 2, 0x04]);
        open(&mut b, base, 0x41, "Correlation");
        b.extend([0; 4]);
        b.push(0x06);
        name(&mut b, base, "ActivityID");
        b.extend([0x05, 0x0F]);
        b.extend([*activity; 16]);
        b.push(0x03);
        b.extend([0x04, 0x04, 0x00]);
        let size = (24 + b.len() + 4) as u32;
        put(&mut c, 44, &(at as u32).to_le_bytes());
        put(&mut c, at, &[0x2a, 0x2a, 0, 0]);
        put(&mut c, at + 4, &size.to_le_bytes());
        put(&mut c, at + 8, &(i as u64 + 1).to_le_bytes());
        let filetime = (time + 11_644_473_600) * 10_000_000;
        put(&mut c, at + 16, &filetime.to_le_bytes());
        put(&mut c, at + 24, &b);
        at += size as usize;
        put(&mut c, at - 4, &size.to_le_bytes());
    }
    put(&mut c, 48, &(at as u32).to_le_bytes());
    f.extend(c);
    f
}

/// Errors worth a look are no findings: the exit code follows the blockers, with
/// and without them. An error a rule knows is a finding and not among them (#70).
#[test]
fn errors_worth_a_look_change_no_exit_code() {
    let d = Dir::new("investigate");
    let log = d.file("AppWorkload.log", &line("[Win32App] lpExitCode 4711"));
    let start = 1_797_408_000;
    // two event IDs of each request, 20 seconds apart
    let records = |apart: i64| -> Vec<(u16, i64, u8)> {
        let of = |n: u8| {
            let at = start + apart * i64::from(n);
            [(7, at, n + 1), (8, at + 20, n + 1)]
        };
        (0..3).flat_map(of).collect()
    };
    let apart = d.file("System.evtx", &event_log(&records(600)));
    let other = Dir::new("investigate-once");
    let once = other.file("System.evtx", &event_log(&records(0)));
    let rules = d.0.join("rules");
    std::fs::create_dir(&rules).unwrap();
    let out = d.0.join("out");
    let args = [
        "analyze",
        "--out",
        out.to_str().unwrap(),
        "--rules",
        rules.to_str().unwrap(),
    ];
    for (regex, severity, code) in [
        ("lpExitCode 4711", "warning", 0),
        ("lpExitCode 4711", "blocker", 1),
        ("EventID [78]. Contoso-Disk", "warning", 0),
    ] {
        let rule = format!("- id: OWN\n  title: Own rule\n  severity: {severity}\n  action: yes\n  match: {{ regex: '{regex}' }}\n");
        std::fs::write(rules.join("own.yaml"), rule).unwrap();
        for (events, repeated) in [(&apart, true), (&once, false)] {
            let (got, stdout, stderr) = run(&args, &[&log, events]);
            assert_eq!(got, Some(code), "{regex} {severity}: {stdout}{stderr}");
            assert!(stdout.contains("Own rule"), "{stdout}");
            let there = repeated && regex.starts_with("lpExitCode");
            let group = "\nNeeds investigation: ";
            assert_eq!(stdout.contains(group), there, "{regex}: {stdout}");
            let entry = "\n  Contoso-Disk event 7 (3×) + event 8 (3×)\n      Seen: 6×, ";
            assert_eq!(stdout.contains(entry), there, "{regex}: {stdout}");
            let tied = "\n      One entry because of: same activity ID\n";
            assert_eq!(stdout.contains(tied), there, "{regex}: {stdout}");
        }
    }
}
