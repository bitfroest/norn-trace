//! Patch My PC client logs from the package to the report. Synthetic data in
//! the exact line format of the client (UTF-16 with BOM, CRLF, rotated `.lo_`).
//! The tests read the JSON report only, so they also run on older versions.

use norn_core::{analyze, render, report};
use serde_json::Value;
use std::io::Write;

const DET: &str = "PatchMyPCIntuneLogs/PatchMyPC-SoftwareUpdateDetectionScript";
const RUN: &str = "PatchMyPCIntuneLogs/PatchMyPC-ScriptRunner.log";

fn utf16(s: &str) -> Vec<u8> {
    let mut o = vec![0xFF, 0xFE];
    o.extend(s.encode_utf16().flat_map(|u| u.to_le_bytes()));
    o
}

/// "2026-07-30 07:53:37" -> ("07/30/2026", "07:53:37")
fn us(t: &str) -> (String, &str) {
    (format!("{}/{}/{}", &t[5..7], &t[8..10], &t[..4]), &t[11..])
}

/// One check. `name` as in the log: "Contoso Reader*  26.1" (not found) or
/// "Contoso Reader 26.1" (found).
fn check(t: &str, name: &str, found: bool, purpose: &str) -> String {
    let (d, h) = us(t);
    format!("{d} {h}~[{name}]~[Found:{}]~[Purpose:{purpose}]~[Context:PC-CONTOSO01$)]~[Hive:HKLM:\\software\\microsoft\\windows\\currentversion\\uninstall\\*]\r\n", if found { "True" } else { "False" })
}

/// Detection and requirement of one pass.
fn pass(t: &str, app: &str, ver: &str, det: bool, req: bool) -> String {
    let n = |f: bool| match f {
        true => format!("{app} {ver}"),
        false => format!("{app}*  {ver}"),
    };
    check(t, &n(det), det, "Detection") + &check(t, &n(req), req, "Requirement")
}

fn rec(t: &str, m: &str, ty: u8) -> String {
    let (d, h) = us(t);
    format!("<![LOG[{m}]LOG]!><time=\"{h}.123456\" date=\"{}\" component=\"ScriptRunner\" context=\"\" type=\"{ty}\" thread=\"1\" file=\"\">\r\n", d.replace('/', "-"))
}

const NEW: &str = "2.2.96.0";
const OLD: &str = "2.1.33.36";

/// A run of the ScriptRunner in the old (2.1.33) or new line format.
fn runner(t: &str, runner: &str, product: &str, ver: &str, file: &str, exit: i64) -> String {
    let mut l = vec![
        format!("Starting ScriptRunner (V{runner}) with 1 argument(s)"),
        "Running as NT AUTHORITY\\SYSTEM (Admin)".into(),
        "Device name: PC-CONTOSO01\tDomain name: WORKGROUP".into(),
        "Working directory: C:\\WINDOWS\\IMECache\\11111111-2222-4333-8444-555555555555_1".into(),
        "Update installation mode requested.".into(),
        format!("Argument #1 is: \"/MainFile={file}\""),
        format!("MainFile is: {file}"),
        format!("Vendor Name: Contoso Systems, Inc., Version: {ver}, Product Name: {product}"),
    ];
    if runner == OLD {
        l.push(format!(
            "Running update file: {file} with arguments: -silent"
        ));
        l.push(format!("Update file has run, exit code is: {exit}"));
        l.push(format!("Running update file: {file} with arguments: -silent finished with Elapsed Time: 00 minutes 55 seconds 856 milliseconds"));
    } else {
        for x in [
            "InstallPackage = False",
            "UninstallPackage = False",
            "UpdatePackage = True",
        ] {
            l.push(x.into());
        }
        l.push(format!("Ready to install: [Contoso Systems, Inc.] - [{product}] - [{ver}] - [Package ID: ] - [Update ID: 00000000-0000-0000-0000-000000000000] - [Sdp Title: ]"));
        l.push(format!("Starting to install using [MainFile: {file}] "));
        l.push(format!("Exiting With code: {exit}"));
        l.push(format!("Installation finished. Exit code: {exit}"));
    }
    l.push(format!("End of installation. Exit code is: {exit}"));
    l.push(format!("End of Script Runner. Exit code is: {exit}"));
    l.iter().map(|m| rec(t, m, 1)).collect()
}

fn noise(t: &str) -> String {
    rec(t, "Unable to get the module name for process 1692 in session 0.", 2)
        + &rec(t, "An error occurred while getting the main module name for process 4711 in session 0.: Access is denied [System.ComponentModel.Win32Exception]", 2)
}

fn msi(date: &str, start: &str, end: &str, product: &str, ver: &str) -> Vec<u8> {
    utf16(&format!("=== Verbose logging started: {date}  {start}  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\WINDOWS\\System32\\MsiExec.exe ===\r\nMSI (c) (94:CC) [{start}:635]: Resetting cached policy values\r\nMSI (s) (94:A4) [{end}:368]: Product: {product} -- Update '{product} ({ver})' installed successfully.\r\nMSI (s) (94:A4) [{end}:369]: Windows Installer installed an update. Product Name: {product}. Product Version: {ver}. Product Language: 1033. Manufacturer: Contoso Systems Incorporated. Update Name: {product} ({ver}). Installation success or error status: 0.\r\n"))
}

struct Out {
    json: Value,
    rep: report::Report,
}

fn analyze_with(files: &[(&str, Vec<u8>)], opts: analyze::Options, masked: bool) -> Out {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static N: AtomicUsize = AtomicUsize::new(0);
    let n = N.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("norn-pmpc-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("p.zip");
    let mut w = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
    // no usable file time: 1980-01-01
    let o = zip::write::SimpleFileOptions::default().last_modified_time(zip::DateTime::default());
    for (name, data) in files {
        w.start_file(*name, o).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap();
    let a = analyze::run(&analyze::Options {
        inputs: vec![path],
        ..opts
    });
    std::fs::remove_dir_all(&dir).unwrap();
    let rep = report::build(&a.unwrap(), masked);
    // no test here provokes one (#126)
    assert_eq!(norn_core::check::contradictions(&rep), []);
    Out {
        json: serde_json::from_str(&report::to_json(&rep)).unwrap(),
        rep,
    }
}

fn run(files: &[(&str, Vec<u8>)]) -> Out {
    analyze_with(files, analyze::Options::default(), false)
}

impl Out {
    fn list(&self, k: &str) -> &[Value] {
        self.json["pmpc"][k].as_array().map_or(&[], |v| v)
    }
    fn check(&self, app: &str, ver: &str) -> &Value {
        let mut hit = self
            .list("checks")
            .iter()
            .filter(|c| c["app"] == app && c["version"] == ver);
        let c = hit.next().unwrap_or_else(|| panic!("no row {app} {ver}"));
        assert!(hit.next().is_none(), "{app} {ver} listed twice");
        c
    }
    fn app(&self, app: &str) -> &Value {
        let l = self.list("apps");
        l.iter().find(|a| a["app"] == app).unwrap_or(&Value::Null)
    }
}

fn det(text: &str) -> (&'static str, Vec<u8>) {
    (
        "PatchMyPCIntuneLogs/PatchMyPC-SoftwareUpdateDetectionScript.log",
        utf16(text),
    )
}

/// Points 1 and 2: file, product and version of a run in both line formats,
/// and its exit code at the checked version although file and app names differ.
#[test]
fn runs_name_product_and_version() {
    let app = "Fabrikam Graphics";
    let mut d = String::new();
    let mut r = String::new();
    // the runner calls the product "Fabrikam", the checks "Fabrikam Graphics"
    for (day, v, ver, p) in [
        ("2026-02-11", OLD, "12.1.26", "Fabrikam"),
        ("2026-03-05", "2.1.67.0", "12.2.19", "Fabrikam"),
        ("2026-09-21", NEW, "12.3.50", app),
    ] {
        let t = |h: &str| format!("{day} {h}");
        d += &pass(&t("08:10:00"), app, ver, false, true);
        r += &runner(
            &t("08:13:26"),
            v,
            p,
            ver,
            "Fabrikam USB Software for Windows12-EXE.exe",
            0,
        );
        d += &pass(&t("08:20:00"), app, ver, true, false);
    }
    let o = run(&[det(&d), (RUN, r.into_bytes())]);
    let runs = o.list("runs");
    assert_eq!(runs.len(), 3);
    for (run, ver) in runs.iter().zip(["12.1.26", "12.2.19", "12.3.50"]) {
        assert_eq!(run["file"], "Fabrikam USB Software for Windows12-EXE.exe");
        assert_eq!(run["install_exit"], 0);
        assert_eq!(o.check(app, ver)["install_exit"], 0, "{ver}");
        assert_eq!(run["version"], ver);
        assert_eq!(run["vendor"], "Contoso Systems, Inc.");
        assert_eq!(run["action"], "update");
        assert_eq!(run["app"], app);
        assert_eq!(run["app_id"], "11111111-2222-4333-8444-555555555555");
    }
    assert_eq!(o.app(app)["version"], "12.3.50");
    assert_eq!(o.app(app)["state"], "installed");
}

/// Point 3: the same version digits do not make "Contoso Reader" and
/// "Contoso" the same app.
#[test]
fn install_belongs_to_the_named_product() {
    let mut d = pass(
        "2026-07-07 18:32:35",
        "Contoso",
        "26.001.21691",
        false,
        false,
    );
    d += &pass(
        "2026-07-07 18:32:37",
        "Contoso Reader",
        "26.001.21691",
        false,
        true,
    );
    d += &pass(
        "2026-07-07 18:43:10",
        "Contoso Reader",
        "26.001.21691",
        true,
        false,
    );
    d += &pass(
        "2026-07-07 18:43:20",
        "Contoso",
        "26.001.21691",
        false,
        false,
    );
    let r = runner(
        "2026-07-07 18:39:06",
        NEW,
        "Contoso Reader",
        "26.001.21691",
        "ReaderUpd2600121691.msp",
        0,
    );
    let log = msi(
        "07/07/2026",
        "18:39:06",
        "18:42:48",
        "Contoso Reader",
        "26.001.21691",
    );
    let o = run(&[
        det(&d),
        (RUN, r.into_bytes()),
        ("PatchMyPCInstallLogs/ReaderUpd2600121691.msp.log", log),
    ]);
    assert_eq!(o.check("Contoso Reader", "26.001.21691")["install_exit"], 0);
    assert_eq!(
        o.check("Contoso", "26.001.21691")["install_exit"],
        Value::Null
    );
    assert_eq!(
        o.check("Contoso", "26.001.21691")["state"],
        "not applicable"
    );
}

/// Point 4: day/month order of the MSI header.
#[test]
fn msi_log_with_day_first_date_has_a_time() {
    let f = |date: &str| {
        let r = runner(
            "2026-08-05 07:59:23",
            NEW,
            "Contoso Reader",
            "26.2",
            "Upd262.msp",
            0,
        );
        let name = "PatchMyPCInstallLogs/Upd262.msp.log";
        let o = run(&[
            (RUN, r.into_bytes()),
            (
                name,
                msi(date, "07:59:23", "08:02:26", "Contoso Reader", "26.2"),
            ),
        ]);
        o.list("installs")[0]["time"]
            .as_str()
            .unwrap_or("")
            .to_string()
    };
    // the runner log of the same minute decides
    assert!(
        f("05/08/2026").starts_with("2026-08-05 08:02:26"),
        "{}",
        f("05/08/2026")
    );
    assert!(f("08/05/2026").starts_with("2026-08-05 08:02:26"));
    assert!(f("30/07/2026").starts_with("2026-07-30 08:02:26"));
    // nothing decides: marked, not silently wrong
    let log = msi(
        "05/08/2026",
        "07:59:23",
        "08:02:26",
        "Contoso Reader",
        "26.2",
    );
    let o = run(&[("PatchMyPCInstallLogs/Upd262.msp.log", log)]);
    assert_eq!(o.list("installs")[0]["date_unclear"], true);
    let gaps = o.json["gaps"].to_string();
    assert!(gaps.contains("Day and month of 1 MSI log"), "{gaps}");
}

/// Point 5: product code in the detection line only.
#[test]
fn product_code_is_no_part_of_the_name() {
    let code = "{05e24ae4-e917-4fab-b378-06303b99a61b}";
    let t = "2026-11-26 07:30:06";
    let d = check(
        t,
        &format!("Tailspin Safe 2* {code} 2.62.0"),
        false,
        "Detection",
    ) + &check(t, "Tailspin Safe 2*  2.62.0", false, "Requirement");
    let o = run(&[det(&d)]);
    assert_eq!(o.list("checks").len(), 1);
    let c = o.check("Tailspin Safe 2", "2.62.0");
    assert_eq!(c["state"], "not applicable");
    assert_eq!(c["product_codes"][0], code);
}

fn failed_update(later: bool) -> Out {
    let app = "Fabrikam Graphics";
    let mut d = pass("2025-06-18 08:24:42", app, "11.7.52", true, false);
    d += &pass("2025-07-02 08:31:40", app, "11.7.54", false, true);
    let mut r = noise("2025-07-02 08:32:05");
    r = runner(
        "2025-07-02 08:32:03",
        OLD,
        "Fabrikam",
        "11.7.54",
        "Setup11.exe",
        1,
    ) + &r;
    d += &pass("2025-07-02 08:37:20", app, "11.7.54", false, false);
    d += &pass("2025-07-03 09:17:50", app, "11.7.54", false, false);
    if later {
        d += &pass("2026-02-11 09:47:47", app, "12.1.26", false, true);
        r += &runner(
            "2026-02-11 09:48:53",
            NEW,
            "Fabrikam",
            "12.1.26",
            "Setup12.exe",
            0,
        );
        d += &pass("2026-02-11 09:50:02", app, "12.1.26", true, false);
    }
    run(&[det(&d), (RUN, r.into_bytes())])
}

/// Point 6: a failed installation is a finding; solved later it is context.
#[test]
fn failed_installation_is_reported() {
    for (later, sev) in [(false, "warning"), (true, "context")] {
        let o = failed_update(later);
        let f = o.json["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| {
                f["rule_id"]
                    .as_str()
                    .unwrap()
                    .starts_with("PMPC-INSTALL-FAILED")
            })
            .unwrap_or_else(|| panic!("no finding, later={later}"));
        assert_eq!(f["severity"], sev);
        let s = f["subject"].as_str().unwrap();
        assert!(
            s.starts_with("Fabrikam Graphics 11.7.54: exit 1 on 2025-07-02 08:32:03 local"),
            "{s}"
        );
        assert!(
            s.contains("previous version no longer detected afterwards"),
            "{s}"
        );
        assert_eq!(
            s.contains("(until 2026-02-11 09:47:47 local)"),
            later,
            "{s}"
        );
        assert_eq!(
            o.check("Fabrikam Graphics", "11.7.54")["state"],
            "install failed"
        );
    }
    assert_eq!(
        failed_update(false).app("Fabrikam Graphics")["state"],
        "install failed"
    );
    assert_eq!(
        failed_update(true).app("Fabrikam Graphics")["state"],
        "installed"
    );
}

/// Points 7 and 8: an app that disappears, and history apart from the present.
#[test]
fn vanished_app_and_history() {
    let app = "Contoso Reader";
    let mut d = pass("2026-07-30 07:53:37", app, "26.1.45", false, true);
    d += &pass("2026-07-30 09:00:18", app, "26.1.45", true, false);
    d += &pass("2026-08-05 14:28:12", app, "26.1.45", true, false);
    let gone = pass("2026-08-05 15:37:31", app, "26.1.45", false, false);
    let o = run(&[det(&(d.clone() + &gone))]);
    assert_eq!(o.check(app, "26.1.45")["state"], "no longer found");
    // a newer version is checked afterwards, another app no longer
    let old = pass("2026-07-29 06:36:38", "Zip*x64", "25.00", false, false);
    let new = pass("2026-08-07 04:25:51", app, "26.1.71", false, false);
    // rotated part in the .lo_ file
    let o = run(&[
        (&format!("{DET}.lo_"), utf16(&(old + &d))),
        (&format!("{DET}.log"), utf16(&(gone + &new))),
    ]);
    assert_eq!(o.list("apps").len(), 2);
    let a = o.app(app);
    assert_eq!(a["version"], "26.1.71");
    assert_eq!(a["state"], "not applicable");
    let n = a["note"].as_str().unwrap();
    assert!(
        n.starts_with("26.1.45 no longer found since 2026-08-05 15:37:31"),
        "{n}"
    );
    assert!(n.contains("(last found 2026-08-05 14:28:12"), "{n}");
    let c = o.check(app, "26.1.45");
    assert_eq!(c["current"], false);
    assert_eq!(c["superseded_by"], "26.1.71");
    let z = o.app("Zip x64");
    assert_eq!(z["stale"], true);
    assert!(z["note"]
        .as_str()
        .unwrap()
        .starts_with("not checked since 2026-07-29"));
}

/// Point 9: harmless warnings are counted apart.
#[test]
fn module_name_warnings_are_noise() {
    let t = "2026-02-11 09:48:53";
    let r = runner(t, NEW, "Contoso", "1.0", "a.exe", 0)
        + &noise(t)
        + &rec(t, "Disk is almost full", 2);
    let o = run(&[(RUN, r.into_bytes())]);
    assert_eq!(o.json["pmpc"]["runner_warnings"], 1);
    assert_eq!(o.json["pmpc"]["runner_noise"], 2);
}

/// Point 10: a package with local times only says so; the constant "+000" of
/// the branding script is no zone.
#[test]
fn local_times_are_labelled() {
    let b = "\u{feff}<![LOG[Success]LOG]!><time=\"11:13:51.553+000\" date=\"04-08-2025\" component=\"PMPC Notification Branding\" context=\"\" type=\"1\" thread=\"1\" file=\"\">\r\n";
    let d = pass("2026-07-30 09:00:18", "Contoso Reader", "26.1", true, false);
    let o = run(&[
        det(&d),
        (
            "PatchMyPC/Notification/PatchMyPC-NotificationBranding.log",
            b.into(),
        ),
    ]);
    let s = &o.json["summary"];
    assert_eq!(s["first"], "2025-04-08 11:13:51 local");
    assert_eq!(s["last"], "2026-07-30 09:00:18 local");
    let c = o.json["coords"].as_array().unwrap();
    let last = c.iter().find(|c| c["key"] == "last").unwrap();
    assert_eq!(last["value"], "2026-07-30 09:00:18");
    assert_eq!(last["label"], "Last event (local time)");
}

/// Point 11: logs of other scripts in the folder stay readable but are not
/// presented as Patch My PC.
#[test]
fn foreign_log_in_the_folder() {
    let x = "2026-02-24 12:57:28 | === Cleanup Start ===\r\n2026-02-24 12:57:28 | Tool stopped\r\n";
    let d = pass("2026-07-30 09:00:18", "Contoso Reader", "26.1", true, false);
    let o = run(&[det(&d), ("PatchMyPCIntuneLogs/ToolCleanup.log", utf16(x))]);
    assert_eq!(o.list("other_logs").len(), 1);
    assert_eq!(o.list("other_logs")[0][1], 2);
    let html = render::html(&o.rep);
    assert!(html.contains("not written by Patch My PC: ToolCleanup.log (2 entries)"));
}

/// Versions with letters, user context, `--last-run`.
#[test]
fn letters_users_and_last_run() {
    let t = "2026-07-30 09:00:18";
    let d = pass(t, "Tailspin Tool", "r45", false, true)
        + &pass(t, "Fabrikam", "1.2b-rc1", true, false)
        + &pass(t, "Wingtip", "3.0", false, false)
        + &pass(t, "Wingtip", "3.0", true, false).replace("PC-CONTOSO01$)", "CONTOSO\\jdoe)");
    let o = run(&[det(&d)]);
    assert_eq!(o.check("Tailspin Tool", "r45")["state"], "update needed");
    assert_eq!(o.check("Fabrikam", "1.2b-rc1")["state"], "installed");
    // device and user are two answers, not one that flips
    let w: Vec<_> = o
        .list("apps")
        .iter()
        .filter(|a| a["app"] == "Wingtip")
        .collect();
    assert_eq!(w.len(), 2);

    let app = "Contoso Reader";
    let d = pass("2026-07-30 07:53:37", app, "26.1", true, false)
        + &pass("2026-08-20 09:00:18", app, "26.2", false, true);
    let last = analyze::Options {
        last_run: true,
        ..Default::default()
    };
    let o = analyze_with(&[det(&d)], last, false);
    assert_eq!(o.list("checks").len(), 1);
    assert_eq!(o.app(app)["state"], "update needed");
    let n = o.json["summary"]["time_note"].as_str().unwrap();
    assert!(n.contains("local time (--last-run)"), "{n}");
}

/// Masked: device and user names of the logs in no output format.
#[test]
fn masked_report_names_nobody() {
    let d = pass("2026-07-30 09:00:18", "Contoso Reader", "26.1", true, false)
        + &pass("2026-07-30 09:00:19", "Wingtip", "3.0", true, false)
            .replace("PC-CONTOSO01$)", "CONTOSO\\jdoe)");
    let r = runner(
        "2026-07-30 08:59:23",
        NEW,
        "Contoso Reader",
        "26.1",
        "a.msp",
        0,
    );
    let o = analyze_with(&[det(&d), (RUN, r.into_bytes())], Default::default(), true);
    for (k, t) in [
        ("json", report::to_json(&o.rep)),
        ("html", render::html(&o.rep)),
        ("md", render::markdown(&o.rep)),
        ("llm", render::llm(&o.rep)),
    ] {
        assert!(!t.contains("PC-CONTOSO01"), "{k}");
        assert!(!t.contains("jdoe"), "{k}");
        assert!(t.contains("Contoso Reader"), "{k}");
    }
}
