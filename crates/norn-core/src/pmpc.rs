//! Patch My PC client logs (Intune apps and updates published by Patch My PC).
//!
//! Locations and file names (Patch My PC, "Log Reference Guide",
//! <https://docs.patchmypc.com/get-help/log-reference-guide>):
//! `%ProgramData%\PatchMyPCIntuneLogs\PatchMyPC-ScriptRunner.log`,
//! `PatchMyPC-SoftwareDetectionScript.log`,
//! `PatchMyPC-SoftwareUpdateDetectionScript.log` (user-based apps:
//! `%LocalAppData%\PatchMyPCIntuneLogs` and `%Temp%`), rotated to `.lo_`;
//! install logs (`/l*v`) in `%ProgramData%\PatchMyPCInstallLogs`.
//!
//! Formats as observed in client packages (tests use synthetic re-creations):
//! - detection scripts, one line per check:
//!   `MM/dd/yyyy HH:mm:ss~[<app>*  <version>]~[Found:True|False]~[Purpose:Detection|Requirement]~[Context:<account>)]~[Hive:<registry path>]`.
//!   `Purpose:Detection` = is the target version installed; `Purpose:Requirement`
//!   = is an older version installed (the update applies).
//! - `PatchMyPC-ScriptRunner.log` (CMTrace): `Starting ScriptRunner (V…)`,
//!   `Running update file: <file> with arguments: …`, `Installation finished.
//!   Exit code: N`, `End of Script Runner. Exit code is: N`, `Device name: …`.
//! - install logs: MSI verbose logs (`Product: … -- …`, `… success or error
//!   status: N`).

use crate::model::{Event, Level};
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// Path parts that mark Patch My PC client logs (every line is kept).
pub const PATH_MARKERS: &[&str] = &["patchmypc"];

/// Whether a package path belongs to the Patch My PC client logs.
pub fn is_pmpc_path(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.split(['/', '\\'])
        .any(|p| PATH_MARKERS.iter().any(|m| p.starts_with(m)))
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Check {
    pub app: String,
    pub version: String,
    /// Last result of `Purpose:Detection` (target version found).
    pub detection: Option<bool>,
    /// Last result of `Purpose:Requirement` (older version found).
    pub requirement: Option<bool>,
    pub checks: usize,
    pub context: Option<String>,
    pub hive: Option<String>,
    /// not found after install | update needed | not installed | unknown |
    /// up to date | not applicable
    pub state: String,
    pub first: Option<String>,
    pub last: Option<String>,
    pub first_event: usize,
    pub last_event: usize,
    /// Events where a result changed (timeline).
    pub changes: Vec<usize>,
    /// Install run (ScriptRunner/install log) matched to this app: exit code.
    pub install_exit: Option<i64>,
    /// Event of the last `Purpose:Detection` line.
    #[serde(skip)]
    pub last_detection: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Run {
    /// ScriptRunner version.
    pub runner: Option<String>,
    /// Update file that was run.
    pub file: Option<String>,
    pub install_exit: Option<i64>,
    pub runner_exit: Option<i64>,
    pub time: Option<String>,
    pub event: usize,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Install {
    pub file: String,
    pub product: Option<String>,
    pub status: Option<i64>,
    pub time: Option<String>,
    pub event: Option<usize>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Pmpc {
    pub checks: Vec<Check>,
    pub runs: Vec<Run>,
    pub installs: Vec<Install>,
    /// Warnings/errors of the ScriptRunner (count).
    pub runner_warnings: usize,
    /// Event index → label (app and version) for timeline rows.
    pub labels: Vec<(usize, String)>,
}

impl Pmpc {
    pub fn is_empty(&self) -> bool {
        self.checks.is_empty() && self.runs.is_empty() && self.installs.is_empty()
    }
}

struct Re {
    check: Regex,
    field: Regex,
    app_ver: Regex,
    start: Regex,
    file: Regex,
    inst_exit: Regex,
    runner_exit: Regex,
    device: Regex,
    product: Regex,
    status: Regex,
}

fn re() -> &'static Re {
    static R: OnceLock<Re> = OnceLock::new();
    R.get_or_init(|| {
        let r = |s: &str| Regex::new(s).unwrap();
        Re {
            check: r(r"~\[([^\]]+)\]~\[Found:(True|False)\]"),
            field: r(r"\[(\w+):([^\]]*)\]"),
            app_ver: r(r"^(.*?)\*?\s+v?(\d[\w.\-+]*)$"),
            start: r(r"Starting ScriptRunner \(V?([\d.]+)\)"),
            file: r(r"Running (?:update|install(?:ation)?) file: (.+?)(?: with arguments|$)"),
            inst_exit: r(r"(?i)(?:Installation finished\. Exit code:|End of installation\. Exit code is:)\s*(-?\d+)"),
            runner_exit: r(r"(?i)End of Script Runner\. Exit code is:\s*(-?\d+)"),
            device: r(r"Device name:\s*([^\s\t]+)"),
            product: r(r"Product: (.+?) -- "),
            status: r(r"(?:success or error status|Installation operation completed with status|exit status):?\s*(-?\d+)"),
        }
    })
}

/// Sensitive values in Patch My PC lines for the masker: the computer account
/// in `Context:<host>$` and `Device name: <host>`, a user account in
/// `Context:<domain>\<user>`.
pub fn sensitive(events: &[Event]) -> Vec<(String, String)> {
    let r = re();
    let mut out: Vec<(String, String)> = Vec::new();
    let mut add = |k: &str, v: &str| {
        let v = v.trim().trim_end_matches(')').trim();
        if v.len() >= 2 && !out.iter().any(|(a, b)| a == k && b == v) {
            out.push((k.to_string(), v.to_string()));
        }
    };
    for e in events.iter().filter(|e| is_pmpc_path(&e.file)) {
        let m = e.first_line();
        if let Some(c) = r.device.captures(m) {
            add("host", &c[1]);
        }
        if !m.contains("~[") {
            continue;
        }
        for c in r.field.captures_iter(m) {
            if &c[1] != "Context" {
                continue;
            }
            let v = c[2].trim().trim_end_matches(')');
            if let Some(h) = v.strip_suffix('$') {
                add("host", h);
            } else if let Some((_, u)) = v.rsplit_once('\\') {
                let skip = ["system", "local service", "network service"];
                if !skip.contains(&u.to_ascii_lowercase().as_str()) {
                    add("user", u);
                }
            } else if !v.eq_ignore_ascii_case("system") && !v.is_empty() {
                add("user", v);
            }
        }
    }
    out
}

/// App name without the wildcard `*` of the registry match.
fn clean_app(s: &str) -> String {
    s.replace('*', " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>()
        .to_lowercase()
}

pub fn build(events: &[Event]) -> Pmpc {
    let r = re();
    let mut checks: BTreeMap<(String, String), Check> = BTreeMap::new();
    let mut runs: Vec<Run> = Vec::new();
    let mut installs: BTreeMap<String, Install> = BTreeMap::new();
    let mut warnings = 0usize;
    let mut labels = Vec::new();
    for e in events.iter().filter(|e| is_pmpc_path(&e.file)) {
        let m = e.first_line();
        if let Some(c) = r.check.captures(m) {
            let raw = c[1].trim();
            let (app, ver) = match r.app_ver.captures(raw) {
                Some(v) => (clean_app(&v[1]), v[2].to_string()),
                None => (clean_app(raw), String::new()),
            };
            let found = &c[2] == "True";
            let mut purpose = String::new();
            let mut ctx = None;
            let mut hive = None;
            for f in r.field.captures_iter(m) {
                match &f[1] {
                    "Purpose" => purpose = f[2].trim().to_string(),
                    "Context" => ctx = Some(f[2].trim().trim_end_matches(')').to_string()),
                    "Hive" => hive = Some(f[2].trim().to_string()),
                    _ => {}
                }
            }
            let ch = checks
                .entry((app.clone(), ver.clone()))
                .or_insert_with(|| Check {
                    app: app.clone(),
                    version: ver.clone(),
                    first_event: e.idx,
                    ..Default::default()
                });
            ch.checks += 1;
            ch.last_event = e.idx;
            let slot = if purpose.eq_ignore_ascii_case("Requirement") {
                &mut ch.requirement
            } else {
                ch.last_detection = Some(e.idx);
                &mut ch.detection
            };
            if *slot != Some(found) {
                ch.changes.push(e.idx);
                labels.push((e.idx, format!("{app} {ver}").trim().to_string()));
            }
            *slot = Some(found);
            if ctx.is_some() {
                ch.context = ctx;
            }
            if hive.is_some() {
                ch.hive = hive;
            }
            continue;
        }
        let lower_file = e.file.to_ascii_lowercase();
        if lower_file.contains("scriptrunner") {
            if let Some(c) = r.start.captures(m) {
                runs.push(Run {
                    runner: Some(c[1].to_string()),
                    event: e.idx,
                    ..Default::default()
                });
                labels.push((e.idx, "Patch My PC ScriptRunner".into()));
            } else if let Some(run) = runs.last_mut() {
                if let Some(c) = r.file.captures(m) {
                    run.file = Some(c[1].trim().to_string());
                } else if let Some(c) = r.inst_exit.captures(m) {
                    run.install_exit = c[1].parse().ok();
                    labels.push((
                        e.idx,
                        run.file
                            .clone()
                            .unwrap_or_else(|| "Patch My PC ScriptRunner".into()),
                    ));
                } else if let Some(c) = r.runner_exit.captures(m) {
                    run.runner_exit = c[1].parse().ok();
                    labels.push((
                        e.idx,
                        run.file
                            .clone()
                            .unwrap_or_else(|| "Patch My PC ScriptRunner".into()),
                    ));
                }
                if e.level == Level::Error && run.errors.len() < 5 {
                    run.errors.push(m.chars().take(300).collect());
                }
            }
            if e.level >= Level::Warning {
                warnings += 1;
            }
            continue;
        }
        if e.source == "msi" || lower_file.contains("installlogs") {
            let ins = installs.entry(e.file.clone()).or_insert_with(|| Install {
                file: e.file.clone(),
                ..Default::default()
            });
            if let Some(c) = r.product.captures(m) {
                ins.product.get_or_insert_with(|| c[1].trim().to_string());
            }
            if let Some(c) = r.status.captures(m) {
                ins.status = c[1].parse().ok();
                ins.event = Some(e.idx);
                labels.push((
                    e.idx,
                    ins.product
                        .clone()
                        .unwrap_or_else(|| crate::report::file_name(&e.file).to_string()),
                ));
            } else if m.contains("Return value 3") && ins.status.is_none() {
                ins.event = Some(e.idx);
            }
        }
    }
    let installs: Vec<Install> = installs
        .into_values()
        .filter(|i| i.event.is_some() || i.product.is_some())
        .collect();
    let mut checks: Vec<Check> = checks.into_values().collect();
    for ch in checks.iter_mut() {
        // An install run / install log for this app and version: between the
        // first check of this version and its last detection, matched by
        // name (update file / MSI product starts with the app name) or by the
        // version digits in the file name.
        let key = norm(&ch.app);
        let ver: String = ch.version.chars().filter(|c| c.is_ascii_digit()).collect();
        let matches = |name: &str| {
            let n = norm(name);
            (!key.is_empty() && (n.starts_with(&key) || key.starts_with(&n) && n.len() >= 6))
                || (ver.len() >= 6 && n.contains(&ver))
        };
        let (from, to) = (ch.first_event, ch.last_detection.unwrap_or(0));
        let run_exit = runs
            .iter()
            .filter(|r| r.file.as_deref().is_some_and(matches))
            .filter_map(|r| r.install_exit.or(r.runner_exit).map(|x| (r.event, x)))
            .chain(
                installs
                    .iter()
                    .filter(|i| {
                        i.product.as_deref().is_some_and(matches)
                            || matches(crate::report::file_name(&i.file))
                    })
                    .filter_map(|i| Some((i.event?, i.status?))),
            )
            .filter(|(ev, _)| *ev >= from && *ev < to)
            .max_by_key(|(ev, _)| *ev);
        ch.install_exit = run_exit.map(|x| x.1);
        ch.state = match (ch.detection, ch.requirement) {
            (Some(true), _) => "up to date",
            // an update only applies while an older version is present
            (Some(false), r) if run_exit.is_some() && r != Some(false) => "not found after install",
            (_, Some(true)) => "update needed",
            (Some(false), Some(false)) | (None, Some(false)) => "not applicable",
            (Some(false), None) => "not installed",
            _ => "unknown",
        }
        .to_string();
    }
    checks.sort_by_key(|c| (state_rank(&c.state), std::cmp::Reverse(c.last_event)));
    Pmpc {
        checks,
        runs,
        installs,
        runner_warnings: warnings,
        labels,
    }
}

pub fn state_rank(s: &str) -> u8 {
    match s {
        "not found after install" => 0,
        "update needed" => 1,
        "not installed" => 2,
        "unknown" => 3,
        "up to date" => 4,
        _ => 5,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::plain;

    const DIR: &str = "pkg.zip/PatchMyPCIntuneLogs/";

    fn events(text: &str, file: &str, source: &str) -> Vec<Event> {
        plain::parse(text, source, &format!("{DIR}{file}"))
    }

    #[test]
    fn detection_lines() {
        let t = "11/26/2026 07:29:12~[Contoso Reader*  26.3.1]~[Found:False]~[Purpose:Detection]~[Context:PC-CONTOSO01$)]~[Hive:HKLM:\\SOFTWARE\\x\\uninstall\\*]\n\
                 11/26/2026 07:29:14~[Contoso Reader*  26.3.1]~[Found:True]~[Purpose:Requirement]~[Context:PC-CONTOSO01$)]~[Hive:HKLM:\\SOFTWARE\\x\\uninstall\\*]\n\
                 11/26/2026 07:29:25~[Fabrikam Graphics 12.3.5]~[Found:True]~[Purpose:Detection]~[Context:PC-CONTOSO01$)]~[Hive:HKLM:\\software\\uninstall\\*]\n\
                 11/26/2026 07:29:27~[Fabrikam Graphics*  12.3.5]~[Found:False]~[Purpose:Requirement]~[Context:PC-CONTOSO01$)]~[Hive:HKLM:\\software\\uninstall\\*]\n\
                 11/26/2026 08:29:25~[Tailspin Tool 1.0]~[Found:False]~[Purpose:Detection]~[Context:CONTOSO\\jdoe)]~[Hive:HKCU:\\x]\n\
                 11/26/2026 08:29:26~[Tailspin Tool 1.0]~[Found:False]~[Purpose:Requirement]~[Context:CONTOSO\\jdoe)]~[Hive:HKCU:\\x]\n";
        let mut ev = events(
            t,
            "PatchMyPC-SoftwareUpdateDetectionScript.log",
            "patchmypc-softwareupdatedetectionscript",
        );
        for (i, e) in ev.iter_mut().enumerate() {
            e.idx = i;
        }
        assert_eq!(ev.len(), 6);
        assert!(ev[0].local.is_some());
        let p = build(&ev);
        assert_eq!(p.checks.len(), 3);
        assert_eq!(p.checks[0].app, "Contoso Reader");
        assert_eq!(p.checks[0].version, "26.3.1");
        assert_eq!(p.checks[0].state, "update needed");
        assert_eq!(p.checks[0].context.as_deref(), Some("PC-CONTOSO01$"));
        let fab = p
            .checks
            .iter()
            .find(|c| c.app == "Fabrikam Graphics")
            .unwrap();
        assert_eq!(fab.state, "up to date");
        assert_eq!(fab.checks, 2);
        let tt = p.checks.iter().find(|c| c.app == "Tailspin Tool").unwrap();
        assert_eq!(tt.state, "not applicable");
        let s = sensitive(&ev);
        assert!(s.contains(&("host".into(), "PC-CONTOSO01".into())));
        assert!(s.contains(&("user".into(), "jdoe".into())));
    }

    #[test]
    fn script_runner_and_install_log() {
        let rec = |m: &str, t: &str, ty: u8| {
            format!("<![LOG[{m}]LOG]!><time=\"{t}.000+60\" date=\"11-26-2026\" component=\"ScriptRunner\" context=\"\" type=\"{ty}\" thread=\"1\" file=\"\">\n")
        };
        let mut s = String::new();
        s += &rec(
            "Starting ScriptRunner (V2.1.0.0) with 1 argument(s)",
            "09:00:00",
            1,
        );
        s += &rec(
            "Device name: PC-CONTOSO01\tDomain name: WORKGROUP",
            "09:00:00",
            1,
        );
        s += &rec(
            "Running update file: ContosoReaderUpd.msp with arguments: /qn",
            "09:00:01",
            1,
        );
        s += &rec("Installation finished. Exit code: 1603", "09:00:30", 3);
        s += &rec("End of Script Runner. Exit code is: 1603", "09:00:31", 1);
        let f = format!("{DIR}PatchMyPC-ScriptRunner.log");
        let det = |t: &str| {
            format!("11/26/2026 {t}~[Contoso Reader Upd*  26.3.1]~[Found:False]~[Purpose:Detection]~[Context:PC-CONTOSO01$)]~[Hive:HKLM:\\x]\n")
        };
        let lo = "PatchMyPC-SoftwareUpdateDetectionScript.lo_";
        let src = "patchmypc-softwareupdatedetectionscript";
        // order of the merged timeline: check, runner, install log, check again
        let mut ev = events(&det("08:59:00"), lo, src);
        ev.extend(crate::parse::cmtrace::parse(
            &s,
            "patchmypc-scriptrunner",
            &f,
            false,
        ));
        let msi = "=== Verbose logging started: 11/26/2026  09:00:02  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\n\
                   MSI (s) (A0:B4) [09:00:29:001]: Product: Contoso Reader -- Installation operation failed.\n\
                   MSI (s) (A0:B4) [09:00:29:002]: Windows Installer installed the product. Product Name: Contoso Reader. Product Version: 26.3.1. Installation success or error status: 1603.\n";
        ev.extend(plain::parse(
            msi,
            "msi",
            "pkg.zip/PatchMyPCInstallLogs/ContosoReaderUpd.msp.log",
        ));
        ev.extend(events(&det("09:10:00"), lo, src));
        for (i, e) in ev.iter_mut().enumerate() {
            e.idx = i;
        }
        let p = build(&ev);
        assert_eq!(p.runs.len(), 1);
        assert_eq!(p.runs[0].runner.as_deref(), Some("2.1.0.0"));
        assert_eq!(p.runs[0].file.as_deref(), Some("ContosoReaderUpd.msp"));
        assert_eq!(p.runs[0].install_exit, Some(1603));
        assert_eq!(p.runs[0].runner_exit, Some(1603));
        assert_eq!(p.installs.len(), 1);
        assert_eq!(p.installs[0].product.as_deref(), Some("Contoso Reader"));
        assert_eq!(p.installs[0].status, Some(1603));
        assert_eq!(p.checks[0].state, "not found after install");
        assert_eq!(p.checks[0].install_exit, Some(1603));
        assert!(sensitive(&ev).contains(&("host".into(), "PC-CONTOSO01".into())));
        assert!(is_pmpc_path(
            "C:/Users/x/AppData/Local/Temp/PatchMyPC-SoftwareDetectionScript.log"
        ));
        assert!(!is_pmpc_path("Logs/IntuneManagementExtension.log"));
    }
}
