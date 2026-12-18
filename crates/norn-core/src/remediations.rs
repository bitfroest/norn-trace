//! Intune Remediations ("proactive remediations", IME HealthScripts): one
//! summary per policy GUID from what the client keeps.
//!
//! What a Windows client keeps about a remediation (see docs/DESIGN.md,
//! "Remediations"):
//! - `HealthScripts.log` (IME, CMTrace format): one run starts with
//!   `[HS] Processing policy with id = <policy>`; the detection exit code
//!   (`[HS] exit code of the script is N`), the compliance result before
//!   remediation (`[HS] the pre-remdiation detection script compliance result
//!   for <policy> is True|False`, typo as written by the IME), the remediation
//!   exit code (`[HS] remediation script exit code is N`) and the result of
//!   the detection after remediation (`[HS] the post detection script result
//!   for <policy> is True|False`). Output lines (`std output = …`,
//!   `err output = …`), versions (`IMECache\HealthScripts\<policy>_<ver>`),
//!   run context and errors/timeouts are taken when present; their wording
//!   varies between IME versions, so the patterns are lenient.
//! - Registry `HKLM\SOFTWARE\Microsoft\IntuneManagementExtension\SideCarPolicies\Scripts\Reports\<user>\<policy>\Result`,
//!   value `Result`: JSON of the last reported result with
//!   `PreRemediationDetectScriptOutput/Error`, `RemediationScriptErrorDetails`,
//!   `PostRemediationDetectScriptOutput/Error` and exit codes (`Info`).
//!   `<user>` 00000000-0000-0000-0000-000000000000 means system context.
//!   Sources: <https://scloud.work/en/how-to-troubleshoot-intune-remediation-scripts-locally/>,
//!   <https://learn.microsoft.com/en-us/intune/device-management/tools/deploy-remediations>
//!   (output is truncated to 2048 characters by the IME).
//! - `C:\Windows\IMECache\HealthScripts\<policy>_<ver>\` with the detection and
//!   remediation script in clear text, when a package contains that folder.
//!
//! The display name of a remediation is not part of these sources (the client
//! only knows the policy GUID); it is taken from a JSON fragment in a log line
//! when one carries it, otherwise from a names file (`--names`).

use crate::model::{Event, Level};
use crate::parse::reg::RegValue;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const G: &str = r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})";
/// Characters kept of one script output / error text.
pub const MAX_OUTPUT: usize = 600;
/// Lines shown of a cached script.
pub const SCRIPT_HEAD_LINES: usize = 12;
const MAX_ERRORS: usize = 6;
const MAX_REGISTRY: usize = 16;
const SYSTEM_USER: &str = "00000000-0000-0000-0000-000000000000";

/// A detection or remediation script found in the package (IMECache).
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct ScriptFile {
    /// detect | remediate | other
    pub role: String,
    pub path: String,
    pub version: Option<String>,
    pub size: usize,
    pub sha256: String,
    pub head: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Remediation {
    pub id: String,
    pub name: Option<String>,
    /// log | names file | registry
    pub name_source: Option<String>,
    pub versions: Vec<String>,
    /// system | user
    pub context: Option<String>,
    pub schedule: Option<String>,
    /// Runs seen in the logs (`Processing policy with id`).
    pub runs: usize,
    /// Time of the first and last run (filled by the report).
    pub first_run: Option<String>,
    pub last_run: Option<String>,
    /// Event index of the start of the first/last run.
    pub first_event: Option<usize>,
    pub last_event: Option<usize>,
    pub detect_exit: Option<i64>,
    /// Compliance result before remediation (true = compliant).
    pub pre_detect: Option<bool>,
    pub remediation_ran: bool,
    pub remediate_exit: Option<i64>,
    pub post_exit: Option<i64>,
    /// Compliance result after remediation.
    pub post_detect: Option<bool>,
    pub detect_output: Option<String>,
    pub detect_error: Option<String>,
    pub remediate_output: Option<String>,
    pub remediate_error: Option<String>,
    pub post_output: Option<String>,
    pub post_error: Option<String>,
    /// Errors and timeouts (first line, newest last, max. a few).
    pub errors: Vec<String>,
    pub timeout: bool,
    /// error | failing | issue | unknown | remediated | ok
    pub state: String,
    /// Why the state was chosen (one line).
    pub reason: String,
    /// All events attributed to this policy (timeline links).
    pub events: Vec<usize>,
    /// Further registry values (`Reports`/`Execution` keys, `Result` fields).
    pub registry: Vec<(String, String)>,
    pub scripts: Vec<ScriptFile>,
    /// The last run carried an error/timeout line.
    #[serde(skip)]
    pub last_run_error: bool,
}

impl Remediation {
    fn new(id: &str) -> Self {
        Remediation {
            id: id.to_string(),
            ..Default::default()
        }
    }
    /// Short label for timeline rows: name or "Remediation 1a2b3c4d".
    pub fn label(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("Remediation {}", short(&self.id)),
        }
    }
}

pub fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

struct Re {
    start: Regex,
    for_user: Regex,
    detect_exit: Regex,
    pre: Regex,
    rem_exit: Regex,
    post: Regex,
    stdout: Regex,
    stderr: Regex,
    version_path: Regex,
    version_kv: Regex,
    context: Regex,
    run_as: Regex,
    schedule: Regex,
    name_after: Regex,
    name_before: Regex,
    timeout: Regex,
    failure: Regex,
    reg_key: Regex,
    script_path: Regex,
}

fn re() -> &'static Re {
    static R: OnceLock<Re> = OnceLock::new();
    R.get_or_init(|| {
        let r = |s: &str| Regex::new(&s.replace("GUID", G)).unwrap();
        Re {
            start: r(r"(?i)\[HS\]\s*Processing policy with id\s*=\s*GUID"),
            for_user: r(r"(?i)\bfor user(?: id)?\s*[=:]?\s*GUID"),
            detect_exit: r(r"(?i)\[HS\]\s*exit code of the (?:detection )?script is (-?\d+)"),
            pre: r(r"(?i)pre-?rem[e]?diation detection script compliance result for GUID is (True|False)"),
            rem_exit: r(r"(?i)\[HS\]\s*remediation script exit code is (-?\d+)"),
            post: r(r"(?i)post(?:-remediation)? detection script (?:compliance )?result for GUID is (True|False)"),
            stdout: r(r"(?is)\[HS\]\s*(?:std(?:out)?|standard) ?output\s*(?:=|:|is)\s*(.*)"),
            stderr: r(r"(?is)\[HS\]\s*(?:err(?:or)?|stderr|std ?err) ?output\s*(?:=|:|is)\s*(.*)"),
            version_path: r(r"(?i)HealthScripts[\\/]+GUID_(\d+)"),
            version_kv: r(r#"(?i)(?:policy ?version\s*(?:=|:|is)\s*|"(?:Policy)?Version"\s*:\s*"?)(\d+)"#),
            context: r(r"(?i)\b(?:run(?:s|ning)?\s+(?:as|in)\s+(?:the\s+)?(system|user)\b|\b(system|user)\s+context)"),
            run_as: r(r#"(?i)"(?:RunAsAccount|ExecutionContext)"\s*:\s*"?(\w+)"?"#),
            schedule: r(r#"(?i)"RunSchedule"\s*:\s*(\{[^{}]*\})"#),
            name_after: r(r#"(?i)"(?:PolicyId|Id)"\s*:\s*"GUID"[^{}]{0,600}?"(?:PolicyName|DisplayName|Name)"\s*:\s*"([^"]+)""#),
            name_before: r(r#"(?i)"(?:PolicyName|DisplayName|Name)"\s*:\s*"([^"]+)"[^{}]{0,600}?"(?:PolicyId|Id)"\s*:\s*"GUID""#),
            timeout: r(r"(?i)\btim(?:ed|e)[ -]?out\b|\btimeout\b"),
            failure: r(r"(?i)\b(?:exception|failed|failure|error)\b"),
            reg_key: r(r"(?i)\\SideCarPolicies\\Scripts\\(Reports|Execution)\\GUID\\GUID(?:\\(.+))?$"),
            script_path: r(r"(?i)(?:^|[\\/])HealthScripts[\\/]+GUID_(\d+)[\\/]+([^\\/]+\.ps1)$"),
        }
    })
}

/// Whether a package member is a cached remediation script
/// (`IMECache\HealthScripts\<policy>_<ver>\*.ps1`).
pub fn is_script_path(path: &str) -> bool {
    path.len() < 1024 && re().script_path.is_match(path)
}

fn is_hs(e: &Event) -> bool {
    e.source == "healthscripts" || e.message.trim_start().starts_with("[HS]")
}

fn clip(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() <= MAX_OUTPUT {
        t.to_string()
    } else {
        let mut o: String = t.chars().take(MAX_OUTPUT).collect();
        o.push_str(" …");
        o
    }
}

fn push_error(r: &mut Remediation, s: &str) {
    let line: String = s.lines().next().unwrap_or("").chars().take(300).collect();
    if line.is_empty() || r.errors.contains(&line) {
        return;
    }
    if r.errors.len() >= MAX_ERRORS {
        r.errors.remove(0);
    }
    r.errors.push(line);
}

fn set_context(r: &mut Remediation, v: &str) {
    let v = v.to_ascii_lowercase();
    let c = match v.as_str() {
        "system" | "0" => "system",
        "user" | "1" => "user",
        _ => return,
    };
    r.context = Some(c.to_string());
}

fn add_version(r: &mut Remediation, v: &str) {
    if !r.versions.iter().any(|x| x == v) {
        r.versions.push(v.to_string());
    }
}

/// Per-run position: 0 detection, 1 remediation, 2 detection after
/// remediation. The IME writes `std output`/`err output` after the exit code
/// of the same script, so output lines belong to the phase of the last exit
/// code seen.
#[derive(Default, Clone, Copy)]
struct RunPos {
    phase: u8,
}

/// Build the remediation summaries from the events (HealthScripts and [HS]
/// lines), registry values and cached scripts. `names` are names known from
/// other sources (logs); a names file is applied later with [`apply_names`].
pub fn build(
    events: &[Event],
    reg: &[RegValue],
    scripts: &[(String, Vec<u8>)],
    names: &BTreeMap<String, String>,
) -> Vec<Remediation> {
    let r = re();
    let mut out: BTreeMap<String, Remediation> = BTreeMap::new();
    let mut pos: HashMap<String, RunPos> = HashMap::new();
    let mut ctx: HashMap<(String, String), String> = HashMap::new();

    for e in events.iter().filter(|e| is_hs(e)) {
        let m = e.message.as_str();
        let first = e.first_line();
        let key = (e.file.clone(), e.thread.clone());
        // names and versions may sit in any [HS] line (JSON fragments)
        for c in r.name_after.captures_iter(m) {
            let rem = out
                .entry(c[1].to_lowercase())
                .or_insert_with(|| Remediation::new(&c[1].to_lowercase()));
            if rem.name.is_none() {
                rem.name = Some(c[2].trim().to_string());
                rem.name_source = Some("log".into());
            }
        }
        for c in r.name_before.captures_iter(m) {
            let rem = out
                .entry(c[2].to_lowercase())
                .or_insert_with(|| Remediation::new(&c[2].to_lowercase()));
            if rem.name.is_none() {
                rem.name = Some(c[1].trim().to_string());
                rem.name_source = Some("log".into());
            }
        }
        for c in r.version_path.captures_iter(m) {
            let id = c[1].to_lowercase();
            add_version(
                out.entry(id.clone())
                    .or_insert_with(|| Remediation::new(&id)),
                &c[2],
            );
        }

        let id = if let Some(c) = r.start.captures(first) {
            let id = c[1].to_lowercase();
            ctx.insert(key.clone(), id.clone());
            let rem = out
                .entry(id.clone())
                .or_insert_with(|| Remediation::new(&id));
            rem.runs += 1;
            if rem.first_event.is_none() {
                rem.first_event = Some(e.idx);
            }
            rem.last_event = Some(e.idx);
            rem.last_run_error = false;
            // a new run: results of the previous run no longer describe the state
            rem.detect_exit = None;
            rem.pre_detect = None;
            rem.remediation_ran = false;
            rem.remediate_exit = None;
            rem.post_exit = None;
            rem.post_detect = None;
            pos.insert(id.clone(), RunPos::default());
            if let Some(u) = r.for_user.captures(first) {
                set_context(
                    rem,
                    if u[1].eq_ignore_ascii_case(SYSTEM_USER) {
                        "system"
                    } else {
                        "user"
                    },
                );
            }
            id
        } else if let Some(c) = r.pre.captures(first).or_else(|| r.post.captures(first)) {
            c[1].to_lowercase()
        } else if let Some(id) = ctx.get(&key) {
            id.clone()
        } else {
            continue;
        };
        let rem = out
            .entry(id.clone())
            .or_insert_with(|| Remediation::new(&id));
        if rem.events.last() != Some(&e.idx) {
            rem.events.push(e.idx);
        }
        let p = pos.entry(id.clone()).or_default();

        let mut is_output = false;
        if let Some(c) = r.detect_exit.captures(first) {
            let v = c[1].parse().ok();
            // output lines follow their exit-code line: after the remediation
            // exit code, the next script exit code is the detection afterwards
            if p.phase >= 2 || (p.phase == 1 && rem.remediation_ran) {
                rem.post_exit = v;
                p.phase = 2;
            } else {
                rem.detect_exit = v;
            }
        } else if let Some(c) = r.pre.captures(first) {
            rem.pre_detect = Some(c[2].eq_ignore_ascii_case("true"));
            p.phase = 1;
        } else if let Some(c) = r.rem_exit.captures(first) {
            rem.remediation_ran = true;
            rem.remediate_exit = c[1].parse().ok();
            p.phase = 1;
        } else if let Some(c) = r.post.captures(first) {
            rem.post_detect = Some(c[2].eq_ignore_ascii_case("true"));
            p.phase = 2;
        } else if let Some(c) = r.stderr.captures(m) {
            is_output = true;
            let t = clip(&c[1]);
            if !t.is_empty() {
                match p.phase {
                    0 => rem.detect_error = Some(t),
                    1 => rem.remediate_error = Some(t),
                    _ => rem.post_error = Some(t),
                }
            }
        } else if let Some(c) = r.stdout.captures(m) {
            is_output = true;
            let t = clip(&c[1]);
            if !t.is_empty() {
                match p.phase {
                    0 => rem.detect_output = Some(t),
                    1 => rem.remediate_output = Some(t),
                    _ => rem.post_output = Some(t),
                }
            }
        }
        if let Some(c) = r.version_kv.captures(first) {
            add_version(rem, &c[1]);
        }
        if let Some(c) = r.context.captures(first) {
            set_context(rem, c.get(1).or(c.get(2)).map_or("", |x| x.as_str()));
        }
        if let Some(c) = r.run_as.captures(m) {
            set_context(rem, &c[1]);
        }
        if let Some(c) = r.schedule.captures(m) {
            rem.schedule = Some(c[1].chars().take(200).collect());
        }
        // script output is shown as such; it does not make the run an error
        if is_output {
        } else if r.timeout.is_match(first) {
            rem.timeout = true;
            rem.last_run_error = true;
            push_error(rem, first);
        } else if e.level == Level::Error
            || (e.level == Level::Warning && r.failure.is_match(first))
        {
            rem.last_run_error = true;
            push_error(rem, first);
        }
        if m.contains("PreRemediationDetectScript") || m.contains("RemediationScriptErrorDetails") {
            for v in json_objects(m) {
                apply_result(rem, &v);
            }
        }
    }

    // registry: last reported results (Reports) and execution state
    for v in reg {
        let Some(c) = r.reg_key.captures(&v.key) else {
            continue;
        };
        let user = c[2].to_lowercase();
        let id = c[3].to_lowercase();
        let sub = c.get(4).map(|x| x.as_str()).unwrap_or("");
        let json: Option<serde_json::Value> = (v.value.trim_start().starts_with('{'))
            .then(|| serde_json::from_str(v.value.trim()).ok())
            .flatten();
        let is_remediation_json = json.as_ref().is_some_and(|j| {
            [
                "PreRemediationDetectScriptOutput",
                "RemediationStatus",
                "RemediationScriptErrorDetails",
            ]
            .iter()
            .any(|k| find_key(j, k).is_some())
        });
        if !out.contains_key(&id) && !is_remediation_json {
            // a platform script (same registry tree) or nothing remediation-specific
            continue;
        }
        let rem = out
            .entry(id.clone())
            .or_insert_with(|| Remediation::new(&id));
        if rem.context.is_none() {
            set_context(
                rem,
                if user == SYSTEM_USER {
                    "system"
                } else {
                    "user"
                },
            );
        }
        match json {
            Some(j) if is_remediation_json || v.name.eq_ignore_ascii_case("Result") => {
                apply_result(rem, &j);
            }
            _ => {
                if rem.registry.len() < MAX_REGISTRY {
                    let label =
                        format!("{}{}{}", &c[1], if sub.is_empty() { "" } else { "\\" }, sub);
                    rem.registry.push((
                        format!("{label} · {}", v.name),
                        v.value.chars().take(200).collect(),
                    ));
                }
            }
        }
    }

    // cached scripts
    for (path, data) in scripts {
        let Some(c) = r.script_path.captures(path) else {
            continue;
        };
        let id = c[1].to_lowercase();
        // scripts of policies without any other trace still form an entry
        let rem = out
            .entry(id.clone())
            .or_insert_with(|| Remediation::new(&id));
        add_version(rem, &c[2]);
        let sf = script_file(path, &c[2], &c[3], data);
        if !rem.scripts.contains(&sf) {
            rem.scripts.push(sf);
        }
    }

    let mut list: Vec<Remediation> = out.into_values().collect();
    for rem in list.iter_mut() {
        if rem.name.is_none() {
            if let Some(n) = names.get(&rem.id) {
                rem.name = Some(n.clone());
                rem.name_source = Some("log".into());
            }
        }
        rem.versions.sort_by_key(|v| v.parse::<u64>().unwrap_or(0));
        rem.scripts
            .sort_by(|a, b| (&a.version, &a.role).cmp(&(&b.version, &b.role)));
        let (s, why) = state(rem);
        rem.state = s.into();
        rem.reason = why;
    }
    list.sort_by_key(|x| (state_rank(&x.state), std::cmp::Reverse(x.runs)));
    list
}

fn script_file(path: &str, ver: &str, file: &str, data: &[u8]) -> ScriptFile {
    use sha2::{Digest, Sha256};
    let lower = file.to_ascii_lowercase();
    let role = if lower.contains("detect") {
        "detect"
    } else if lower.contains("remed") {
        "remediate"
    } else {
        "other"
    };
    let text = crate::text::decode(data);
    let hash = Sha256::digest(data);
    ScriptFile {
        role: role.into(),
        path: path.to_string(),
        version: Some(ver.to_string()),
        size: data.len(),
        sha256: hash.iter().map(|b| format!("{b:02x}")).collect(),
        head: text
            .lines()
            .take(SCRIPT_HEAD_LINES)
            .map(|l| l.trim_end().chars().take(200).collect())
            .collect(),
    }
}

/// JSON objects embedded in a log line (outermost braces).
fn json_objects(m: &str) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let b = m.as_bytes();
    let mut i = 0;
    while let Some(off) = m[i..].find('{') {
        let s = i + off;
        let mut depth = 0i32;
        let mut in_str = false;
        let mut esc = false;
        let mut end = None;
        for (j, &ch) in b.iter().enumerate().skip(s) {
            if in_str {
                if esc {
                    esc = false;
                } else if ch == b'\\' {
                    esc = true;
                } else if ch == b'"' {
                    in_str = false;
                }
                continue;
            }
            match ch {
                b'"' => in_str = true,
                b'{' => depth += 1,
                b'}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(j);
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(e) = end else { break };
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&m[s..=e]) {
            out.push(v);
        }
        i = e + 1;
    }
    out
}

/// Value of a key anywhere in the JSON (case-insensitive, depth-first).
fn find_key<'a>(v: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    match v {
        serde_json::Value::Object(o) => {
            for (k, x) in o {
                if k.eq_ignore_ascii_case(key) && !x.is_null() {
                    return Some(x);
                }
            }
            o.values().find_map(|x| find_key(x, key))
        }
        _ => None,
    }
}

fn text_of(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) if s.trim().is_empty() => None,
        serde_json::Value::String(s) => Some(clip(s)),
        other => Some(clip(&other.to_string())),
    }
}

fn int_of(v: &serde_json::Value) -> Option<i64> {
    v.as_i64()
        .or_else(|| v.as_str().and_then(|s| s.trim().parse().ok()))
}

/// Apply a result JSON (registry `Result` value or a log fragment). Values
/// from the logs win; the JSON fills what the logs did not show.
fn apply_result(rem: &mut Remediation, j: &serde_json::Value) {
    let t = |k: &str| find_key(j, k).and_then(text_of);
    let n = |k: &str| find_key(j, k).and_then(int_of);
    fn fill<T>(slot: &mut Option<T>, v: Option<T>) {
        if slot.is_none() {
            *slot = v;
        }
    }
    fill(
        &mut rem.detect_output,
        t("PreRemediationDetectScriptOutput"),
    );
    fill(&mut rem.detect_error, t("PreRemediationDetectScriptError"));
    fill(&mut rem.remediate_error, t("RemediationScriptErrorDetails"));
    fill(&mut rem.post_output, t("PostRemediationDetectScriptOutput"));
    fill(&mut rem.post_error, t("PostRemediationDetectScriptError"));
    fill(
        &mut rem.detect_exit,
        n("FirstDetectExitCode").or_else(|| n("DetectionScriptExitCode")),
    );
    let rx = n("RemediationExitCode").or_else(|| n("RemediationScriptExitCode"));
    if rem.remediate_exit.is_none() && rx.is_some() {
        rem.remediate_exit = rx;
        rem.remediation_ran = true;
    }
    fill(&mut rem.post_exit, n("LastDetectExitCode"));
    if rem.name.is_none() {
        if let Some(nm) = t("PolicyName").or_else(|| t("DisplayName")) {
            rem.name = Some(nm);
            rem.name_source = Some("registry".into());
        }
    }
    if let Some(ec) = n("ErrorCode").filter(|c| *c != 0) {
        push_error(
            rem,
            &format!(
                "ErrorCode {ec} (0x{:08X}) in the reported result",
                ec as u32
            ),
        );
        rem.last_run_error = true;
    }
    if let Some(d) = t("ErrorDetails") {
        push_error(rem, &d);
    }
    for k in [
        "Result",
        "ResultType",
        "RemediationStatus",
        "ComplianceStateLastSync",
        "InternalVersion",
    ] {
        if let Some(v) = find_key(j, k).filter(|v| !v.is_object() && !v.is_array()) {
            if rem.registry.len() < MAX_REGISTRY {
                rem.registry.push((
                    format!("Result · {k}"),
                    v.to_string().trim_matches('"').to_string(),
                ));
            }
        }
    }
}

/// State of the last known run, with a one-line reason.
fn state(r: &Remediation) -> (&'static str, String) {
    let ex = |c: Option<i64>| c.map(|c| format!(" (exit {c})")).unwrap_or_default();
    if r.last_run_error || r.timeout {
        let what = if r.timeout { "timeout" } else { "error" };
        return (
            "error",
            format!(
                "{what} in the last run: {}",
                r.errors.last().cloned().unwrap_or_default()
            ),
        );
    }
    if r.remediation_ran {
        if r.post_detect == Some(false) {
            return (
                "failing",
                format!(
                    "remediation ran{}, detection afterwards still not compliant{}",
                    ex(r.remediate_exit),
                    ex(r.post_exit)
                ),
            );
        }
        if r.remediate_exit.is_some_and(|c| c != 0) {
            return (
                "failing",
                format!("remediation script failed{}", ex(r.remediate_exit)),
            );
        }
        if r.post_detect == Some(true) || r.post_exit == Some(0) {
            return (
                "remediated",
                format!(
                    "not compliant before, compliant after remediation{}",
                    ex(r.remediate_exit)
                ),
            );
        }
        return (
            "unknown",
            format!(
                "remediation ran{}, no detection result afterwards",
                ex(r.remediate_exit)
            ),
        );
    }
    match (r.pre_detect, r.detect_exit) {
        (Some(true), _) => ("ok", format!("detection compliant{}", ex(r.detect_exit))),
        (Some(false), _) => (
            "issue",
            format!(
                "detection not compliant{}, no remediation run seen",
                ex(r.detect_exit)
            ),
        ),
        (None, Some(0)) => ("ok", "detection exit 0".into()),
        (None, Some(c)) => ("issue", format!("detection exit {c}")),
        (None, None) if r.detect_error.is_some() || r.remediate_error.is_some() => {
            ("error", "script error output reported".into())
        }
        _ => ("unknown", "no result in the sources".into()),
    }
}

pub fn state_rank(s: &str) -> u8 {
    match s {
        "error" => 0,
        "failing" => 1,
        "issue" => 2,
        "unknown" => 3,
        "remediated" => 4,
        _ => 5,
    }
}

// ---------------------------------------------------------------- names file

fn is_guid(s: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(&format!("^{G}$")).unwrap())
        .is_match(s.trim().trim_matches(|c| c == '{' || c == '}'))
}

fn norm_id(s: &str) -> String {
    s.trim()
        .trim_matches(|c| c == '{' || c == '}')
        .to_lowercase()
}

const ID_KEYS: &[&str] = &[
    "id",
    "policyid",
    "scriptid",
    "appid",
    "applicationid",
    "objectid",
    "remediationid",
    "guid",
];
const NAME_KEYS: &[&str] = &[
    "displayname",
    "name",
    "policyname",
    "scriptname",
    "appname",
    "applicationname",
    "title",
];

fn canon(h: &str) -> String {
    h.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

/// Parse a names file: JSON (array of objects, Graph `{"value": [...]}`,
/// or an `{id: name}` map) or CSV/TSV (header with an id and a name column,
/// or two columns GUID and name without header). Only GUID ids are kept.
pub fn parse_names(text: &str) -> Result<BTreeMap<String, String>, String> {
    let t = text.trim_start_matches('\u{feff}').trim();
    let mut out = BTreeMap::new();
    if t.starts_with('{') || t.starts_with('[') {
        let v: serde_json::Value =
            serde_json::from_str(t).map_err(|e| format!("names file: invalid JSON: {e}"))?;
        names_from_json(&v, &mut out);
    } else {
        names_from_csv(t, &mut out);
    }
    if out.is_empty() {
        return Err("names file: no id/name pairs with a GUID id found (expected CSV id,name or JSON with id and displayName)".into());
    }
    Ok(out)
}

fn names_from_json(v: &serde_json::Value, out: &mut BTreeMap<String, String>) {
    match v {
        serde_json::Value::Array(a) => a.iter().for_each(|x| names_from_json(x, out)),
        serde_json::Value::Object(o) => {
            let get = |keys: &[&str]| {
                keys.iter().find_map(|k| {
                    o.iter()
                        .find(|(n, _)| canon(n) == *k)
                        .and_then(|(_, x)| x.as_str())
                })
            };
            if let (Some(id), Some(name)) = (get(ID_KEYS), get(NAME_KEYS)) {
                if is_guid(id) && !name.trim().is_empty() {
                    out.insert(norm_id(id), name.trim().to_string());
                }
            }
            for (k, x) in o {
                match x {
                    serde_json::Value::String(s) if is_guid(k) && !s.trim().is_empty() => {
                        out.insert(norm_id(k), s.trim().to_string());
                    }
                    serde_json::Value::Array(_) | serde_json::Value::Object(_) => {
                        names_from_json(x, out)
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn csv_split(line: &str, sep: char) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut it = line.chars().peekable();
    while let Some(c) = it.next() {
        if q {
            if c == '"' {
                if it.peek() == Some(&'"') {
                    cur.push('"');
                    it.next();
                } else {
                    q = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' {
            q = true;
        } else if c == sep {
            out.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    out.push(cur);
    out.into_iter().map(|s| s.trim().to_string()).collect()
}

fn names_from_csv(t: &str, out: &mut BTreeMap<String, String>) {
    let mut lines = t.lines().filter(|l| !l.trim().is_empty());
    let Some(first) = lines.next() else { return };
    let sep = [',', ';', '\t']
        .into_iter()
        .max_by_key(|s| first.matches(*s).count())
        .unwrap_or(',');
    let head = csv_split(first, sep);
    let find = |keys: &[&str]| head.iter().position(|h| keys.contains(&canon(h).as_str()));
    let (idc, namec, rest_has_first) = match (find(ID_KEYS), find(NAME_KEYS)) {
        (Some(i), Some(n)) => (Some(i), Some(n), false),
        _ => (None, None, true),
    };
    let rows: Vec<&str> = if rest_has_first {
        std::iter::once(first).chain(lines).collect()
    } else {
        lines.collect()
    };
    for l in rows {
        let cols = csv_split(l, sep);
        let pair = match (idc, namec) {
            (Some(i), Some(n)) => cols
                .get(i)
                .zip(cols.get(n))
                .map(|(a, b)| (a.clone(), b.clone())),
            _ => {
                // no header: the GUID column is the id, the first other non-empty column the name
                let gi = cols.iter().position(|c| is_guid(c));
                gi.and_then(|g| {
                    cols.iter()
                        .enumerate()
                        .find(|(i, c)| *i != g && !c.is_empty() && !is_guid(c))
                        .map(|(_, c)| (cols[g].clone(), c.clone()))
                })
            }
        };
        if let Some((id, name)) = pair {
            if is_guid(&id) && !name.is_empty() {
                out.insert(norm_id(&id), name);
            }
        }
    }
}

pub fn load_names(path: &std::path::Path) -> Result<BTreeMap<String, String>, String> {
    let data = std::fs::read(path).map_err(|e| format!("names file {}: {e}", path.display()))?;
    parse_names(&crate::text::decode(&data)).map_err(|e| format!("{} ({})", e, path.display()))
}

/// Apply names (names file wins over names from the logs) to remediations.
pub fn apply_names(list: &mut [Remediation], names: &BTreeMap<String, String>) {
    for r in list.iter_mut() {
        if let Some(n) = names.get(&r.id) {
            r.name = Some(n.clone());
            r.name_source = Some("names file".into());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::cmtrace;

    const P1: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const P2: &str = "22222222-aaaa-4bbb-8ccc-000000000002";
    const P3: &str = "33333333-aaaa-4bbb-8ccc-000000000003";
    const U1: &str = "99999999-aaaa-4bbb-8ccc-000000000009";

    fn rec(msg: &str, time: &str, thread: &str, ty: u8) -> String {
        format!("<![LOG[{msg}]LOG]!><time=\"{time}.0000000\" date=\"11-25-2026\" component=\"HealthScripts\" context=\"\" type=\"{ty}\" thread=\"{thread}\" file=\"\">\n")
    }

    fn events(s: &str) -> Vec<Event> {
        let mut ev = cmtrace::parse(s, "healthscripts", "HealthScripts.log", false);
        for (i, e) in ev.iter_mut().enumerate() {
            e.idx = i;
        }
        ev
    }

    fn sample() -> String {
        let mut s = String::new();
        // P1: fails – remediation runs, detection afterwards still not compliant
        s += &rec(
            &format!("[HS] Processing policy with id = {P1} for user {SYSTEM_USER}"),
            "10:00:00",
            "5",
            1,
        );
        s += &rec(&format!("[HS] Script will run from C:\\Windows\\IMECache\\HealthScripts\\{P1}_3\\detect.ps1"), "10:00:00", "5", 1);
        s += &rec("[HS] exit code of the script is 1", "10:00:01", "5", 1);
        s += &rec(
            "[HS] std output = Printer spooler not running",
            "10:00:01",
            "5",
            1,
        );
        s += &rec(
            &format!(
                "[HS] the pre-remdiation detection script compliance result for {P1} is False"
            ),
            "10:00:01",
            "5",
            1,
        );
        s += &rec("[HS] err output = Access is denied.", "10:00:02", "5", 3);
        s += &rec("[HS] remediation script exit code is 1", "10:00:03", "5", 1);
        s += &rec("[HS] exit code of the script is 1", "10:00:04", "5", 1);
        s += &rec(
            &format!("[HS] the post detection script result for {P1} is False"),
            "10:00:04",
            "5",
            1,
        );
        // P2: compliant, user context, name in a JSON fragment
        s += &rec(
            &format!("[HS] Processing policy with id = {P2} for user {U1}"),
            "10:01:00",
            "7",
            1,
        );
        s += &rec(&format!("[HS] policy = {{\"PolicyId\":\"{P2}\",\"PolicyName\":\"Contoso Cleanup\",\"PolicyVersion\":2,\"RunSchedule\":{{\"Interval\":1,\"Time\":null}}}}"), "10:01:00", "7", 1);
        s += &rec("[HS] exit code of the script is 0", "10:01:01", "7", 1);
        s += &rec(
            &format!("[HS] the pre-remdiation detection script compliance result for {P2} is True"),
            "10:01:01",
            "7",
            1,
        );
        // P3: timeout
        s += &rec(
            &format!("[HS] Processing policy with id = {P3}"),
            "10:02:00",
            "9",
            1,
        );
        s += &rec(
            "[HS] Script execution timed out after 3600 seconds",
            "10:02:00",
            "9",
            3,
        );
        s
    }

    #[test]
    fn log_lines_build_states() {
        let ev = events(&sample());
        let list = build(&ev, &[], &[], &BTreeMap::new());
        assert_eq!(list.len(), 3);
        assert_eq!(list[0].id, P3);
        assert_eq!(list[0].state, "error");
        assert!(list[0].timeout);
        let p1 = list.iter().find(|r| r.id == P1).unwrap();
        // the error line of P1 makes the run an error: it is shown first after the timeout
        assert_eq!(p1.detect_exit, Some(1));
        assert_eq!(p1.pre_detect, Some(false));
        assert!(p1.remediation_ran);
        assert_eq!(p1.remediate_exit, Some(1));
        assert_eq!(p1.post_exit, Some(1));
        assert_eq!(p1.post_detect, Some(false));
        assert_eq!(
            p1.detect_output.as_deref(),
            Some("Printer spooler not running")
        );
        assert_eq!(p1.remediate_error.as_deref(), Some("Access is denied."));
        assert_eq!(p1.versions, vec!["3".to_string()]);
        assert_eq!(p1.context.as_deref(), Some("system"));
        assert_eq!(p1.runs, 1);
        assert_eq!(p1.events.len(), 9);
        let p2 = list.iter().find(|r| r.id == P2).unwrap();
        assert_eq!(p2.state, "ok");
        assert_eq!(p2.name.as_deref(), Some("Contoso Cleanup"));
        assert_eq!(p2.context.as_deref(), Some("user"));
        assert_eq!(p2.versions, vec!["2".to_string()]);
        assert!(p2.schedule.as_deref().unwrap().contains("Interval"));
        assert_eq!(p2.label(), "Contoso Cleanup");
    }

    #[test]
    fn failing_without_error_line_and_new_run_resets() {
        let mut s = String::new();
        s += &rec(
            &format!("[HS] Processing policy with id = {P1}"),
            "09:00:00",
            "5",
            1,
        );
        s += &rec("[HS] exit code of the script is 1", "09:00:01", "5", 1);
        s += &rec(
            &format!(
                "[HS] the pre-remdiation detection script compliance result for {P1} is False"
            ),
            "09:00:01",
            "5",
            1,
        );
        s += &rec("[HS] remediation script exit code is 0", "09:00:02", "5", 1);
        s += &rec(
            &format!("[HS] the post detection script result for {P1} is True"),
            "09:00:03",
            "5",
            1,
        );
        let ev = events(&s);
        let l = build(&ev, &[], &[], &BTreeMap::new());
        assert_eq!(l[0].state, "remediated");
        s += &rec(
            &format!("[HS] Processing policy with id = {P1}"),
            "10:00:00",
            "5",
            1,
        );
        s += &rec("[HS] exit code of the script is 1", "10:00:01", "5", 1);
        s += &rec(
            &format!(
                "[HS] the pre-remdiation detection script compliance result for {P1} is False"
            ),
            "10:00:01",
            "5",
            1,
        );
        s += &rec("[HS] remediation script exit code is 0", "10:00:02", "5", 1);
        s += &rec(
            &format!("[HS] the post detection script result for {P1} is False"),
            "10:00:03",
            "5",
            1,
        );
        let ev = events(&s);
        let l = build(&ev, &[], &[], &BTreeMap::new());
        assert_eq!(l[0].runs, 2);
        assert_eq!(l[0].state, "failing");
        assert_eq!(l[0].label(), "Remediation 11111111");
        // detection-only (no remediation script)
        let mut s = String::new();
        s += &rec(
            &format!("[HS] Processing policy with id = {P2}"),
            "09:00:00",
            "5",
            1,
        );
        s += &rec("[HS] exit code of the script is 1", "09:00:01", "5", 1);
        s += &rec(
            &format!(
                "[HS] the pre-remdiation detection script compliance result for {P2} is False"
            ),
            "09:00:01",
            "5",
            1,
        );
        let l = build(&events(&s), &[], &[], &BTreeMap::new());
        assert_eq!(l[0].state, "issue");
    }

    #[test]
    fn registry_result_json() {
        let key = format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\SideCarPolicies\\Scripts\\Reports\\{SYSTEM_USER}\\{P1}\\Result");
        let json = format!("{{\"PolicyId\":\"{P1}\",\"UserId\":\"{SYSTEM_USER}\",\"Result\":3,\"ErrorCode\":0,\"PreRemediationDetectScriptOutput\":\"Not compliant: value missing\",\"PreRemediationDetectScriptError\":null,\"RemediationScriptErrorDetails\":\"Set-ItemProperty : Access denied\",\"PostRemediationDetectScriptOutput\":\"Not compliant: value missing\",\"RemediationStatus\":4,\"Info\":{{\"RemediationExitCode\":1,\"FirstDetectExitCode\":1,\"LastDetectExitCode\":1}}}}");
        let reg = vec![
            RegValue { key: key.clone(), name: "Result".into(), value: json },
            // a platform script in the same tree: ignored
            RegValue {
                key: format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\SideCarPolicies\\Scripts\\Execution\\{SYSTEM_USER}\\{P2}"),
                name: "LastExecution".into(),
                value: "x".into(),
            },
        ];
        let l = build(&[], &reg, &[], &BTreeMap::new());
        assert_eq!(l.len(), 1);
        let r = &l[0];
        assert_eq!(r.context.as_deref(), Some("system"));
        assert_eq!(
            r.detect_output.as_deref(),
            Some("Not compliant: value missing")
        );
        assert_eq!(
            r.remediate_error.as_deref(),
            Some("Set-ItemProperty : Access denied")
        );
        assert_eq!(r.remediate_exit, Some(1));
        assert_eq!(r.detect_exit, Some(1));
        assert_eq!(r.post_exit, Some(1));
        assert_eq!(r.state, "failing");
        assert!(r
            .registry
            .iter()
            .any(|(k, v)| k == "Result · RemediationStatus" && v == "4"));
    }

    #[test]
    fn cached_scripts_hash_and_head() {
        let path = format!("DiagLogs-x.zip/Windows/IMECache/HealthScripts/{P1}_3/detect.ps1");
        assert!(is_script_path(&path));
        assert!(is_script_path(&format!(
            "C:\\Windows\\IMECache\\HealthScripts\\{P1}_3\\RemediationScript.ps1"
        )));
        assert!(!is_script_path("IMECache/HealthScripts/readme.ps1"));
        let body = b"# detect spooler\r\n$s = Get-Service Spooler\r\nif ($s.Status -ne 'Running') { exit 1 }\r\n".to_vec();
        let rem_path = format!("x/IMECache/HealthScripts/{P1}_3/RemediationScript.ps1");
        let l = build(
            &[],
            &[],
            &[
                (path.clone(), body),
                (rem_path, b"Start-Service Spooler".to_vec()),
            ],
            &BTreeMap::new(),
        );
        let r = &l[0];
        assert_eq!(r.scripts.len(), 2);
        assert_eq!(r.scripts[0].role, "detect");
        assert_eq!(r.scripts[1].role, "remediate");
        assert_eq!(r.scripts[0].head[0], "# detect spooler");
        assert_eq!(r.scripts[0].sha256.len(), 64);
        assert_eq!(r.versions, vec!["3".to_string()]);
    }

    #[test]
    fn names_files() {
        // Graph export of deviceHealthScripts
        let g = format!("{{\"@odata.context\":\"x\",\"value\":[{{\"id\":\"{P1}\",\"displayName\":\"Contoso Spooler\"}},{{\"id\":\"not-a-guid\",\"displayName\":\"x\"}}]}}");
        let n = parse_names(&g).unwrap();
        assert_eq!(n.len(), 1);
        assert_eq!(n[P1], "Contoso Spooler");
        // map
        let n = parse_names(&format!("{{\"{}\":\"Contoso Map\"}}", P2.to_uppercase())).unwrap();
        assert_eq!(n[P2], "Contoso Map");
        // CSV with header (portal export), quoted, semicolon
        let c = format!(
            "\u{feff}\"Script name\";\"Description\";\"Id\"\n\"Contoso; Fix\";\"d\";\"{P1}\"\n"
        );
        let n = parse_names(&c).unwrap();
        assert_eq!(n[P1], "Contoso; Fix");
        // CSV without header
        let n = parse_names(&format!("{P2},Contoso Two\n{P3}\tbad\n")).unwrap();
        assert_eq!(n[P2], "Contoso Two");
        assert!(parse_names("a,b\n1,2").is_err());
        let mut l = vec![Remediation::new(P1)];
        apply_names(&mut l, &parse_names(&g).unwrap());
        assert_eq!(l[0].label(), "Contoso Spooler");
        assert_eq!(l[0].name_source.as_deref(), Some("names file"));
    }

    #[test]
    fn json_in_log_line() {
        let mut s = String::new();
        s += &rec(
            &format!("[HS] Processing policy with id = {P1}"),
            "09:00:00",
            "5",
            1,
        );
        s += &rec(&format!("[HS] new result = {{\"PolicyId\":\"{P1}\",\"PreRemediationDetectScriptOutput\":\"found {{x}}\",\"Info\":{{\"FirstDetectExitCode\":1}}}}"), "09:00:01", "5", 1);
        let l = build(&events(&s), &[], &[], &BTreeMap::new());
        assert_eq!(l[0].detect_output.as_deref(), Some("found {x}"));
        assert_eq!(l[0].detect_exit, Some(1));
        assert_eq!(l[0].state, "issue");
    }
}
