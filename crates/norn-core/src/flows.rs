//! Reconstruction of flows: per Win32/WinGet app (download → install → exit code → detection)
//! and per PowerShell script / remediation. Attribution of lines without an id uses the
//! last id seen on the same thread of the same file.

use crate::model::{Event, Flow, FlowStep};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const G: &str = r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})";

struct Re {
    app_ctx: Regex,
    imecache: Regex,
    hs_policy: Regex,
    ps_policy: Regex,
    name_json: Regex,
    name_paren: Regex,
    name_paren2: Regex,
    name_appjson: Regex,
    exec_start: Regex,
    installer_start: Regex,
    installer_done: Regex,
    exit_code: Regex,
    exit_mapping: Regex,
    no_mapping: Regex,
    detection: Regex,
    applicability: Regex,
    download_start: Regex,
    hash_ok: Regex,
    hash_fail: Regex,
    download_ok: Regex,
    download_handler: Regex,
    exec_result: Regex,
    state_delta: Regex,
    winget: Regex,
    hs_detect_exit: Regex,
    hs_pre: Regex,
    hs_rem_exit: Regex,
    hs_post: Regex,
    ps_exit: Regex,
    agent_start: Regex,
    psadt_exit: Regex,
}

fn re() -> &'static Re {
    static R: OnceLock<Re> = OnceLock::new();
    R.get_or_init(|| {
        let r = |s: &str| Regex::new(&s.replace("GUID", G)).unwrap();
        Re {
            app_ctx: r(r"(?i)(?:policy with id|app with id|for app|of app|app id|App: |AppId\W{1,4}|ApplicationId\W{1,4}|application id)\s*:?\s*GUID"),
            imecache: r(r"(?i)IMECache\\+GUID_\d+"),
            hs_policy: r(r"(?i)\[HS\] Processing policy with id = GUID"),
            ps_policy: r(r"(?i)\[PowerShell\][^\n]*?(?:Processing policy with id|policy id|for policy)\s*=?\s*GUID"),
            name_json: r(r#""Id":"GUID","Name":"([^"]+)""#),
            name_paren: r(r"\(id = GUID, name =? ?([^)]+?)\)"),
            name_paren2: r(r"\(name\s*=\s*'([^']+)',\s*id\s*=\s*'GUID'\)"),
            name_appjson: r(r#""ApplicationId":"GUID"[^}]{0,200}?"ApplicationName":"([^"]+)""#),
            exec_start: r(r"Handler invoked with execution type: (\w+) for policy with id: GUID"),
            installer_start: r(r"(?i)^\[Win32App\] (Launch Win32AppInstaller|Create installer process successfully)"),
            installer_done: r(r"(?i)^\[Win32App\] Installation is done, collecting result"),
            exit_code: r(r"^\[Win32App\] lpExitCode (-?\d+)\s*$"),
            exit_mapping: r(r"^\[Win32App\] lpExitCode is defined as (\w+)"),
            no_mapping: r(r"Setting enforcementState as: (\w+) with lpExitCode: (-?\d+) without mapping"),
            detection: r(r"Detection for policy with id: GUID resulted in action status: (\w+) and detection state: (\w+)"),
            applicability: r(r"Applicability check for policy with id: GUID resulted in action status: (\w+) and applicability state: (\w+)"),
            download_start: r(r"(?i)(Content cache miss for app \(id = GUID|Downloading app on session \d+\. App: GUID)"),
            hash_ok: r(r"(?i)file hash validation pass"),
            hash_fail: r(r"(?i)hash (validation|verification) (fail|did not pass)|hash mismatch"),
            download_ok: r(r"(?i)DO download and decryption is successfully done|Download is done|Decryption is done successfully"),
            download_handler: r(r"\[DownloadActionHandler\] Handler completed with action status: (\w+)"),
            exec_result: r(r"\[ExecutionActionHandler\] Handler completed with action status: (\w+)"),
            state_delta: r(r#"(Download|Execution|Detection) state for app with id: GUID has been updated\. Report delta: \{"EnforcementState":\{"OldValue":"?(\w+)"?,"NewValue":"?(\w+)"?"#),
            winget: r(r"\[WinGetApp\]|WinGetMessageProcessor|\[WinGet\]"),
            hs_detect_exit: r(r"\[HS\] exit code of the script is (-?\d+)"),
            hs_pre: r(r"pre-remdiation detection script compliance result for GUID is (True|False)"),
            hs_rem_exit: r(r"\[HS\] remediation script exit code is (-?\d+)"),
            hs_post: r(r"post detection script result for GUID is (True|False)"),
            ps_exit: r(r"Powershell execution is done, exitCode = (-?\d+)"),
            agent_start: r(r"Agent Started in OnStart|Agent StartWork"),
            psadt_exit: r(r"(?i)\b(?:installation|uninstallation|repair|install|uninstall)\s+(?:failed|completed)(?:\s+in\s+\[[\d.,]+\]\s+seconds)?\s+with exit code \[(-?\d+)\]"),
        }
    })
}

pub struct FlowResult {
    pub flows: Vec<Flow>,
    /// Flow id per event index (attribution).
    pub subject: Vec<Option<String>>,
    /// Names found for GUIDs.
    pub names: BTreeMap<String, String>,
    /// Event indexes of IME agent starts.
    pub agent_starts: Vec<usize>,
}

fn is_app_source(src: &str) -> bool {
    matches!(
        src,
        "appworkload" | "intunemanagementextension" | "appactionprocessor"
    )
}

pub fn build(events: &[Event]) -> FlowResult {
    let r = re();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    for e in events {
        let m = e.message.as_str();
        if !m.contains("Name") && !m.contains("name") {
            continue;
        }
        for c in r.name_json.captures_iter(m) {
            names
                .entry(c[1].to_lowercase())
                .or_insert_with(|| c[2].trim().to_string());
        }
        for c in r.name_paren.captures_iter(m) {
            let n = c[2].trim().trim_end_matches(')').to_string();
            if !n.is_empty() && n != "null" {
                names.entry(c[1].to_lowercase()).or_insert(n);
            }
        }
        for c in r.name_paren2.captures_iter(m) {
            names
                .entry(c[2].to_lowercase())
                .or_insert_with(|| c[1].to_string());
        }
        for c in r.name_appjson.captures_iter(m) {
            names
                .entry(c[1].to_lowercase())
                .or_insert_with(|| c[2].to_string());
        }
    }

    let mut flows: BTreeMap<String, Flow> = BTreeMap::new();
    let mut subject: Vec<Option<String>> = vec![None; events.len()];
    let mut ctx: HashMap<(String, String), String> = HashMap::new();
    let mut agent_starts = Vec::new();
    // PSADT logs: the IMECache folder in the log names the app
    let mut psadt_app: HashMap<String, String> = HashMap::new();
    for e in events.iter().filter(|e| e.source == "psadt") {
        if psadt_app.contains_key(&e.file) {
            continue;
        }
        if let Some(c) = r.imecache.captures(&e.message) {
            psadt_app.insert(e.file.clone(), c[1].to_lowercase());
        }
    }

    for e in events {
        let m = e.first_line();
        let full = e.message.as_str();
        if e.source == "intunemanagementextension" && r.agent_start.is_match(full) {
            agent_starts.push(e.idx);
        }
        let key = (e.file.clone(), e.thread.clone());
        let src = e.source.as_str();
        let is_hs = src == "healthscripts";
        let is_ime = src == "intunemanagementextension";
        if src == "psadt" {
            if let Some(id) = psadt_app.get(&e.file).cloned() {
                subject[e.idx] = Some(id.clone());
                if let Some(c) = r.psadt_exit.captures(m) {
                    step(&mut flows, &id, "win32", e, "psadt-exit", &c[1], "");
                }
            }
            continue;
        }

        // --- remediation / scripts
        if is_hs {
            if let Some(c) = r.hs_policy.captures(m) {
                let id = c[1].to_lowercase();
                ctx.insert(key.clone(), id.clone());
                step(&mut flows, &id, "remediation", e, "start", "", "");
                subject[e.idx] = Some(id);
                continue;
            }
            let Some(id) = ctx
                .get(&key)
                .cloned()
                .or_else(|| guid_in(&r.hs_pre, m).or_else(|| guid_in(&r.hs_post, m)))
            else {
                continue;
            };
            subject[e.idx] = Some(id.clone());
            if let Some(c) = r.hs_detect_exit.captures(m) {
                step(&mut flows, &id, "remediation", e, "detect-exit", &c[1], "");
            } else if let Some(c) = r.hs_pre.captures(m) {
                let ok = &c[2] == "True";
                step(
                    &mut flows,
                    &id,
                    "remediation",
                    e,
                    "pre-detect",
                    if ok { "compliant" } else { "not compliant" },
                    "",
                );
            } else if let Some(c) = r.hs_rem_exit.captures(m) {
                step(
                    &mut flows,
                    &id,
                    "remediation",
                    e,
                    "remediate-exit",
                    &c[1],
                    "",
                );
            } else if let Some(c) = r.hs_post.captures(m) {
                let ok = &c[2] == "True";
                step(
                    &mut flows,
                    &id,
                    "remediation",
                    e,
                    "post-detect",
                    if ok { "compliant" } else { "not compliant" },
                    "",
                );
            }
            continue;
        }
        if is_ime {
            if let Some(c) = r.ps_policy.captures(m) {
                let id = c[1].to_lowercase();
                ctx.insert(key.clone(), id.clone());
                subject[e.idx] = Some(id.clone());
                if !flows.contains_key(&id) || flows[&id].kind == "script" {
                    step(&mut flows, &id, "script", e, "start", "", "");
                }
                continue;
            }
            if let Some(c) = r.ps_exit.captures(m) {
                if let Some(id) = ctx.get(&key).cloned() {
                    if flows.get(&id).is_some_and(|f| f.kind == "script") {
                        subject[e.idx] = Some(id.clone());
                        step(&mut flows, &id, "script", e, "exit", &c[1], "");
                    }
                }
                continue;
            }
        }
        if !is_app_source(src) {
            continue;
        }

        // --- apps: establish id context
        let mut id: Option<String> = None;
        if let Some(c) = r.app_ctx.captures(m) {
            id = Some(c[1].to_lowercase());
        } else if let Some(c) = r.imecache.captures(m) {
            id = Some(c[1].to_lowercase());
        } else if let Some(c) = r.download_start.captures(m) {
            id = c.get(2).or(c.get(3)).map(|x| x.as_str().to_lowercase());
        }
        if let Some(i) = &id {
            ctx.insert(key.clone(), i.clone());
        }
        let Some(id) = id.or_else(|| ctx.get(&key).cloned()) else {
            continue;
        };
        subject[e.idx] = Some(id.clone());
        if r.winget.is_match(m) {
            flows
                .entry(id.clone())
                .or_insert_with(|| new_flow(&id, "winget"))
                .kind = "winget".into();
        }
        if let Some(c) = r.exec_start.captures(m) {
            step(&mut flows, &id, "win32", e, "execute-start", &c[1], "");
        } else if r.installer_start.is_match(m) {
            step(&mut flows, &id, "win32", e, "installer-start", "", "");
        } else if r.installer_done.is_match(m) {
            step(&mut flows, &id, "win32", e, "installer-done", "", "");
        } else if let Some(c) = r.exit_code.captures(m) {
            step(&mut flows, &id, "win32", e, "exit-code", &c[1], "");
            if let Some(f) = flows.get_mut(&id) {
                f.last_exit_code = c[1].parse().ok();
            }
        } else if let Some(c) = r.exit_mapping.captures(m) {
            step(&mut flows, &id, "win32", e, "exit-mapping", &c[1], "");
        } else if let Some(c) = r.no_mapping.captures(m) {
            step(
                &mut flows,
                &id,
                "win32",
                e,
                "exit-mapping",
                "no mapping",
                &format!("{} (Exit {})", &c[1], &c[2]),
            );
        } else if let Some(c) = r.detection.captures(m) {
            step(&mut flows, &id, "win32", e, "detection", &c[3], &c[2]);
        } else if let Some(c) = r.applicability.captures(m) {
            step(&mut flows, &id, "win32", e, "applicability", &c[3], &c[2]);
        } else if r.download_start.is_match(m) {
            step(&mut flows, &id, "win32", e, "download-start", "", "");
        } else if r.hash_fail.is_match(m) {
            step(&mut flows, &id, "win32", e, "hash", "failed", "");
        } else if r.hash_ok.is_match(m) {
            step(&mut flows, &id, "win32", e, "hash", "ok", "");
        } else if r.download_ok.is_match(m) {
            step(&mut flows, &id, "win32", e, "download-ok", "", "");
        } else if let Some(c) = r.download_handler.captures(m) {
            step(&mut flows, &id, "win32", e, "download", &c[1], "");
        } else if let Some(c) = r.exec_result.captures(m) {
            step(&mut flows, &id, "win32", e, "execute-result", &c[1], "");
        } else if let Some(c) = r.state_delta.captures(m) {
            step(
                &mut flows,
                &id,
                "win32",
                e,
                "state",
                &c[4],
                &format!("{}: {} → {}", &c[1], &c[3], &c[4]),
            );
        }
    }

    let mut out: Vec<Flow> = flows.into_values().collect();
    for f in out.iter_mut() {
        f.name = names.get(&f.id).cloned();
        dedupe_steps(f);
        f.outcome = outcome(f);
    }
    out.retain(|f| !f.steps.is_empty());
    out.sort_by_key(|f| (outcome_rank(&f.outcome), std::cmp::Reverse(f.steps.len())));
    FlowResult {
        flows: out,
        subject,
        names,
        agent_starts,
    }
}

fn guid_in(re: &Regex, m: &str) -> Option<String> {
    re.captures(m).map(|c| c[1].to_lowercase())
}

fn new_flow(id: &str, kind: &str) -> Flow {
    Flow {
        id: id.to_string(),
        name: None,
        kind: kind.to_string(),
        outcome: String::new(),
        last_exit_code: None,
        steps: Vec::new(),
    }
}

fn step(
    flows: &mut BTreeMap<String, Flow>,
    id: &str,
    kind: &str,
    e: &Event,
    what: &str,
    status: &str,
    detail: &str,
) {
    let f = flows
        .entry(id.to_string())
        .or_insert_with(|| new_flow(id, kind));
    if f.kind == "script" && kind != "script" {
        f.kind = kind.to_string();
    }
    f.steps.push(FlowStep {
        time: e.local.map(|t| t.format("%Y-%m-%d %H:%M:%S").to_string()),
        utc: e.utc,
        kind: what.to_string(),
        status: status.to_string(),
        detail: detail.to_string(),
        event: e.idx,
    });
}

/// Collapse consecutive identical detection/applicability steps (they repeat every sync).
fn dedupe_steps(f: &mut Flow) {
    let mut out: Vec<FlowStep> = Vec::with_capacity(f.steps.len());
    let mut repeats = 0usize;
    for s in f.steps.drain(..) {
        if let Some(last) = out.last_mut() {
            if matches!(
                s.kind.as_str(),
                "detection" | "applicability" | "pre-detect" | "detect-exit" | "start"
            ) && last.kind == s.kind
                && last.status == s.status
                && last.detail.split(" (×").next() == Some(s.detail.as_str())
            {
                repeats += 1;
                last.detail = format!("{} (×{})", s.detail, repeats + 1);
                continue;
            }
        }
        repeats = 0;
        out.push(s);
    }
    f.steps = out;
}

/// Outcome of the last attempt, as shown in the report.
pub fn outcome(f: &Flow) -> String {
    match f.kind.as_str() {
        "remediation" => {
            let last = |k: &str| f.steps.iter().rev().find(|s| s.kind == k);
            if let Some(p) = last("post-detect") {
                if p.status == "compliant" {
                    "Remediated".into()
                } else {
                    "Not remediated".into()
                }
            } else if let Some(p) = last("pre-detect") {
                if p.status == "compliant" {
                    "Compliant".into()
                } else {
                    "Not compliant".into()
                }
            } else {
                "Ran".into()
            }
        }
        "script" => match f.steps.iter().rev().find(|s| s.kind == "exit") {
            Some(s) if s.status == "0" => "Success".into(),
            Some(s) => format!("Exit {}", s.status),
            None => "Started".into(),
        },
        _ => {
            let mut out = String::from("Checked only");
            let mut after_success = false;
            for s in &f.steps {
                match s.kind.as_str() {
                    "execute-start" | "download-start" => {
                        out = "Started".into();
                        after_success = false;
                    }
                    "hash" if s.status != "ok" => out = "Download failed".into(),
                    "exit-mapping" => {
                        if s.status == "Success"
                            || s.status == "SoftReboot"
                            || s.status == "HardReboot"
                        {
                            out = "Installed".into();
                            after_success = true;
                        } else {
                            out = format!("Failed ({})", s.status);
                        }
                    }
                    // PSADT result; an IME exit-code mapping later in time overrides it.
                    "psadt-exit" => {
                        if matches!(s.status.as_str(), "0" | "3010" | "1641") {
                            out = "Installed".into();
                            after_success = true;
                        } else {
                            out = format!("Failed (PSADT {})", s.status);
                            after_success = false;
                        }
                    }
                    "execute-result" if s.status == "Failed" => {
                        if !out.starts_with("Failed") && !out.starts_with("Not detected") {
                            out = "Failed".into();
                        }
                    }
                    "state" if s.status == "ErrorDownloadingContent" => {
                        out = "Download failed".into()
                    }
                    "detection" => {
                        if after_success && s.status == "NotDetected" {
                            out = "Not detected after install".into();
                        } else if out == "Checked only"
                            || out == "Detected"
                            || out == "Not detected"
                        {
                            out = match s.status.as_str() {
                                "Detected" => "Detected".into(),
                                "NotDetected" => "Not detected".into(),
                                other => other.to_string(),
                            };
                        } else if after_success && s.status == "Detected" {
                            out = "Installed".into();
                        }
                        after_success = false;
                    }
                    _ => {}
                }
            }
            out
        }
    }
}

fn outcome_rank(o: &str) -> u8 {
    if o.starts_with("Failed")
        || o.starts_with("Download failed")
        || o.starts_with("Not detected after")
        || o == "Not remediated"
        || o.starts_with("Exit ")
    {
        0
    } else if o == "Installed" || o == "Started" || o == "Remediated" {
        1
    } else {
        2
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::cmtrace;

    fn rec(msg: &str, time: &str, thread: &str) -> String {
        format!("<![LOG[{msg}]LOG]!><time=\"{time}.0000000\" date=\"1-15-2026\" component=\"AppWorkload\" context=\"\" type=\"1\" thread=\"{thread}\" file=\"\">\n")
    }

    #[test]
    fn psadt_only_flow_outcome() {
        let st = |status: &str| FlowStep {
            time: None,
            utc: None,
            kind: "psadt-exit".into(),
            status: status.into(),
            detail: String::new(),
            event: 0,
        };
        let mut f = Flow {
            id: "x".into(),
            name: None,
            kind: "win32".into(),
            outcome: String::new(),
            last_exit_code: None,
            steps: vec![st("1603")],
        };
        assert_eq!(outcome(&f), "Failed (PSADT 1603)");
        f.steps.push(st("0"));
        assert_eq!(outcome(&f), "Installed");
    }

    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";

    pub fn synthetic_failed_install() -> String {
        let mut s = String::new();
        s += &rec(
            &format!(
                "Get policies = [{{\"Id\":\"{APP}\",\"Name\":\"Contoso Widget\",\"Version\":1}}]"
            ),
            "10:00:00",
            "4",
        );
        s += &rec(&format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1."), "10:00:01", "5");
        s += &rec(
            &format!("[Win32App] SetCurrentDirectory: C:\\Windows\\IMECache\\{APP}_1"),
            "10:00:02",
            "5",
        );
        s += &rec(
            "[Win32App] Launch Win32AppInstaller in machine session",
            "10:00:02",
            "5",
        );
        s += &rec(
            "[Win32App] Installation is done, collecting result",
            "10:01:00",
            "5",
        );
        s += &rec("[Win32App] lpExitCode 1603", "10:01:00", "5");
        s += &rec(
            &format!("[Win32App] Admin did NOT set mapping for lpExitCode: 1603 of app: {APP}"),
            "10:01:00",
            "5",
        );
        s += &rec(
            "[Win32App] Setting enforcementState as: Error with lpExitCode: 1603 without mapping",
            "10:01:00",
            "5",
        );
        s += &rec(
            "[Win32App][ExecutionActionHandler] Handler completed with action status: Failed.",
            "10:01:05",
            "5",
        );
        s
    }

    #[test]
    fn failed_install_flow() {
        let mut ev = cmtrace::parse(
            &synthetic_failed_install(),
            "appworkload",
            "AppWorkload.log",
            false,
        );
        for (i, e) in ev.iter_mut().enumerate() {
            e.idx = i;
        }
        let r = build(&ev);
        assert_eq!(r.flows.len(), 1);
        let f = &r.flows[0];
        assert_eq!(f.name.as_deref(), Some("Contoso Widget"));
        assert_eq!(f.last_exit_code, Some(1603));
        assert!(f.outcome.starts_with("Failed"), "{}", f.outcome);
        // the bare "lpExitCode" line is attributed via thread context
        assert_eq!(r.subject[5].as_deref(), Some(APP));
    }

    #[test]
    fn not_detected_after_success() {
        let mut s = String::new();
        s += &rec(&format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1."), "10:00:01", "5");
        s += &rec("[Win32App] lpExitCode 0", "10:01:00", "5");
        s += &rec(
            "[Win32App] lpExitCode is defined as Success",
            "10:01:00",
            "5",
        );
        s += &rec(&format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: NotDetected."), "10:01:20", "5");
        let mut ev = cmtrace::parse(&s, "appworkload", "AppWorkload.log", false);
        for (i, e) in ev.iter_mut().enumerate() {
            e.idx = i;
        }
        let r = build(&ev);
        assert_eq!(r.flows[0].outcome, "Not detected after install");
    }

    #[test]
    fn remediation_flow() {
        let pol = "22222222-aaaa-4bbb-8ccc-000000000002";
        let mut s = String::new();
        let h = |m: &str, t: &str| rec(m, t, "9").replace("AppWorkload", "HealthScripts");
        s += &h(
            &format!("[HS] Processing policy with id = {pol}"),
            "11:00:00",
        );
        s += &h("[HS] exit code of the script is 1", "11:00:01");
        s += &h(
            &format!(
                "[HS] the pre-remdiation detection script compliance result for {pol} is False"
            ),
            "11:00:01",
        );
        s += &h("[HS] remediation script exit code is 0", "11:00:05");
        s += &h(
            &format!("[HS] the post detection script result for {pol} is False"),
            "11:00:07",
        );
        let mut ev = cmtrace::parse(&s, "healthscripts", "HealthScripts.log", false);
        for (i, e) in ev.iter_mut().enumerate() {
            e.idx = i;
        }
        let r = build(&ev);
        assert_eq!(r.flows.len(), 1);
        assert_eq!(r.flows[0].kind, "remediation");
        assert_eq!(r.flows[0].outcome, "Not remediated");
    }
}
