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
