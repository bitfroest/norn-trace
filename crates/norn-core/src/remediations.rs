//! Intune Remediations ("proactive remediations", IME HealthScripts): one
//! summary per policy GUID from what the client keeps.
//!
//! What a Windows client keeps about a remediation (see docs/DESIGN.md,
//! "Remediations"):
//! - `HealthScripts.log` (IME, CMTrace format). One run of a policy starts with
//!   `[HS] ProcessScript PolicyId: <policy>`. Inside it every script start
//!   writes `[HS] Processing policy with id = <policy>`: detection, then (not
//!   compliant) the remediation script, then the detection afterwards. That
//!   line is a script start, not a run; only logs without `ProcessScript` lines
//!   use it as the start of a run. Results: `[HS] exit code of the script is N`,
//!   `[HS] the pre-remdiation detection script compliance result for <policy>
//!   is True|False` (typo as written by the IME), `[HS] remediation script exit
//!   code is N`, `[HS] the post detection script result for <policy> is
//!   True|False`. After a remediation script with an exit code other than 0 the
//!   IME runs no detection.
//! - `AgentExecutor.log`: every script process with its real exit code and its
//!   error stream. Both logs name the output files of one process
//!   (`<guid>_PreDetectScript.output`), which connects them.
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
//! when one carries it, otherwise from a names file (`--names`). Without a name
//! the file of the transcript a script writes tells what it is about.

use crate::later::{cut_later, finish};
use crate::model::{Account, Event, ExecContext, Level};
use crate::parse::reg::RegValue;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::OnceLock;

pub mod loops;

const G: &str = r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})";
/// Characters kept of one script output / error text.
pub const MAX_OUTPUT: usize = 600;
/// Characters kept of an output that AgentExecutor.log has in full.
const MAX_FULL_OUTPUT: usize = 2048;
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
    /// The device it ran on ([`crate::devices`]).
    #[serde(skip)]
    pub device: u32,
    /// Its name; "" with one device in the input. Filled by the report.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
    pub name: Option<String>,
    /// log | names file | registry
    pub name_source: Option<String>,
    /// Name of the transcript its scripts write, without folder and extension:
    /// a hint at what it does, not its name.
    pub script_log: Option<String>,
    pub versions: Vec<String>,
    /// system | user
    pub context: Option<String>,
    /// The same with the line it rests on; unknown if nothing says so.
    pub execution: ExecContext,
    pub schedule: Option<String>,
    /// Runs seen in the logs.
    pub runs: usize,
    /// Runs of them with a result.
    pub complete_runs: usize,
    /// Time of the first and last run (filled by the report).
    pub first_run: Option<String>,
    pub last_run: Option<String>,
    /// Event index of the start of the first/last run.
    pub first_event: Option<usize>,
    pub last_event: Option<usize>,
    /// Start of the last run with a result; everything below describes it.
    pub result_run: Option<String>,
    pub result_event: Option<usize>,
    pub duration_s: Option<f64>,
    pub detect_exit: Option<i64>,
    /// Compliance result before remediation (true = compliant).
    pub pre_detect: Option<bool>,
    pub remediation_ran: bool,
    /// Why no remediation script ran, or that it has no result.
    pub remediation_note: Option<String>,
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
    /// Error lines of that run (first line, newest last, max. a few).
    pub errors: Vec<String>,
    pub timeout: bool,
    /// compliant | not compliant | remediated | remediation failed |
    /// script error | timeout | unknown, from the last run with a result.
    pub state: String,
    /// Why the state was chosen (one line).
    pub reason: String,
    /// Whether the problem was still there after that run (none: not known).
    pub problem_present: Option<bool>,
    /// Number of runs per state, with the last time of each.
    pub history: Vec<StateCount>,
    /// Every run, oldest first.
    pub run_list: Vec<Run>,
    /// All events attributed to this policy (timeline links).
    pub events: Vec<usize>,
    /// Further registry values (`Reports`/`Execution` keys, `Result` fields).
    pub registry: Vec<(String, String)>,
    pub scripts: Vec<ScriptFile>,
    /// How to find its name, if it has none here (filled by the report).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lookup: Option<Lookup>,
}

/// What somebody with access to the tenant needs to find a policy whose name is
/// not in the package.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Lookup {
    /// Graph query for exactly this policy; the answer is its name.
    pub query: String,
    pub permission: String,
    /// What the package knows about it, to recognise it in a list.
    pub facts: String,
    /// First line of the detection output: no name.
    pub output: Option<String>,
}

/// How often a state occurred over all runs.
#[derive(Debug, Clone, Serialize, Default, PartialEq)]
pub struct StateCount {
    pub state: String,
    pub count: usize,
    pub last_event: Option<usize>,
    /// Filled by the report.
    pub last: Option<String>,
}

/// One run of a remediation: detection, remediation, detection afterwards.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Run {
    /// log | reported result
    pub source: String,
    /// Filled by the report.
    pub start: Option<String>,
    pub event: Option<usize>,
    /// The log begins within this run: `start` is its first line there.
    pub cut: bool,
    pub duration_s: Option<f64>,
    pub version: Option<String>,
    /// system | user: the account the scripts ran with.
    pub context: Option<String>,
    /// The same with the line it rests on; unknown if nothing says so.
    pub execution: ExecContext,
    /// User id of the session the runner worked on.
    pub user_id: Option<String>,
    pub detect_exit: Option<i64>,
    pub pre_detect: Option<bool>,
    pub remediation_ran: bool,
    pub remediation_note: Option<String>,
    pub remediate_exit: Option<i64>,
    pub post_exit: Option<i64>,
    pub post_detect: Option<bool>,
    /// The run has a result (see [`Run::finish`]).
    pub complete: bool,
    pub state: String,
    pub reason: String,
    /// The line the state rests on.
    #[serde(skip)]
    pub evidence: Option<usize>,
    /// The lines of the run, those of its processes in AgentExecutor.log too.
    #[serde(skip)]
    pub lines: Vec<usize>,
    #[serde(skip)]
    w: Work,
}

/// What is only needed while a run is read.
#[derive(Debug, Clone, Default)]
struct Work {
    key: (String, String),
    /// 0 detection, 1 remediation, 2 detection afterwards
    phase: usize,
    /// a script start was seen
    started: bool,
    remediation_started: bool,
    no_script: bool,
    first: Option<DateTime<Utc>>,
    /// event that names the account
    account: Option<usize>,
    /// output and error text per phase
    out: [Option<String>; 3],
    err: [Option<String>; 3],
    exit_event: [Option<usize>; 3],
    /// (event, line) of an exit code that could not be read, per phase
    unread: [Option<usize>; 3],
    /// exit code of the process ("Powershell execution is done"), per phase
    done: [Option<i64>; 3],
    /// first message line of a syntax error, per phase
    syntax: [Option<(Option<usize>, String)>; 3],
    /// process id (output file GUID) per phase
    process: [Option<String>; 3],
    timeout: Option<(usize, String)>,
    errors: Vec<(Option<usize>, String)>,
    /// a result JSON was applied
    reported: bool,
}

impl Remediation {
    fn new(id: &str) -> Self {
        Remediation {
            id: id.to_string(),
            ..Default::default()
        }
    }
    /// Short label for timeline rows: name or "Remediation 1a2b3c4d", with
    /// the transcript of its scripts when that is known.
    pub fn label(&self) -> String {
        match (&self.name, &self.script_log) {
            (Some(n), _) => n.clone(),
            (None, Some(l)) => format!("Remediation {} · {l}", short(&self.id)),
            (None, None) => format!("Remediation {}", short(&self.id)),
        }
    }

    /// The query for its name and what tells it apart; None if it has a name.
    pub fn find_policy(&self) -> Option<Lookup> {
        if self.name.is_some() {
            return None;
        }
        let mut facts = vec![
            format!("context {}", self.execution.label()),
            format!("{} run{}", self.runs, if self.runs == 1 { "" } else { "s" }),
            format!("last state: {}", self.state),
        ];
        let exits = [
            ("detection", self.detect_exit),
            ("remediation", self.remediate_exit),
            ("detection afterwards", self.post_exit),
        ];
        facts.extend(
            exits
                .iter()
                .filter_map(|(k, c)| Some(format!("{k} exit {}", (*c)?))),
        );
        let lines = self.detect_output.iter().flat_map(|t| t.lines());
        Some(Lookup {
            query: format!(
                "GET https://graph.microsoft.com/beta/deviceManagement/deviceHealthScripts/{}?$select=id,displayName",
                self.id
            ),
            permission: "DeviceManagementScripts.Read.All".into(),
            facts: facts.join(" · "),
            // of a report: its texts are masked
            output: (lines.map(str::trim).find(|l| !l.is_empty())).map(|l| finish(&clip(l))),
        })
    }
}

pub fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

struct Re {
    run_start: Regex,
    script_start: Regex,
    for_user: Regex,
    process: Regex,
    session: Regex,
    kick_off: Regex,
    no_script: Regex,
    run_over: Regex,
    detect_exit: Regex,
    pre: Regex,
    rem_exit: Regex,
    post: Regex,
    returned: Regex,
    process_done: Regex,
    unread_exit: Regex,
    detect_stderr: Regex,
    new_result: Regex,
    syntax: Regex,
    stdout: Regex,
    stderr: Regex,
    version_path: Regex,
    version_kv: Regex,
    context: Regex,
    schedule: Regex,
    name_after: Regex,
    name_before: Regex,
    timeout: Regex,
    no_timeout: Regex,
    failure: Regex,
    reg_key: Regex,
    script_path: Regex,
    rotated: Regex,
    agent_arg: Regex,
    agent_start: Regex,
    agent_args: Regex,
    agent_id: Regex,
    guid: Regex,
    agent_exit: Regex,
    agent_stderr: Regex,
    agent_output: Regex,
}

fn re() -> &'static Re {
    static R: OnceLock<Re> = OnceLock::new();
    R.get_or_init(|| {
        let r = |s: &str| Regex::new(&s.replace("GUID", G)).unwrap();
        Re {
            run_start: r(r"(?i)\[HS\]\s*ProcessScript PolicyId:\s*GUID"),
            script_start: r(r"(?i)\[HS\]\s*Processing policy with id\s*=\s*GUID"),
            for_user: r(r"(?i)\bfor user(?: id)?\s*[=:]?\s*GUID"),
            process: r(r"(?i)[\\/]GUID_(?:PreDetect|Remediation|PostDetect)Script\.output"),
            session: r(r"(?i)\bProcessing user session \d+, userId:\s*GUID"),
            kick_off: r(r"(?i)\[HS\].*\bkick off remediation script"),
            no_script: r(r"(?i)\[HS\]\s*no remediation script"),
            // the runner goes on with the next policy or sends the results
            run_over: r(r"(?i)^\s*\[HS\]\s*(?:inspect \w+ schedule|\w+ handler: last execution|(?:Runner|Scheduler)\b|ProcessScripts\b|starting to send report|There is no report to send|(?:new|old) result\s*=|Load \w+ user|script GUID needs)"),
            detect_exit: r(r"(?i)\[HS\]\s*exit code of the (?:detection )?script is (-?\d+)"),
            pre: r(r"(?i)pre-?rem[e]?diation detection script compliance result for GUID is (True|False)"),
            rem_exit: r(r"(?i)\[HS\]\s*remediation script exit code is (-?\d+)"),
            post: r(r"(?i)post(?:-remediation)? detection script (?:compliance )?result for GUID is (True|False)"),
            returned: r(r"(?i)\[HS\]\s*Returned exit ?code from child process is (-?\d+)"),
            process_done: r(r"(?i)^\s*Powershell execution is done, exitCode = (-?\d+)"),
            unread_exit: r(r"(?i)\[HS\]\s*failed to (?:get|read) exit ?code"),
            detect_stderr: r(r"(?i)\[HS\]\s*Detect error even if exit code is"),
            new_result: r(r"(?i)^\s*\[HS\]\s*new result\s*="),
            // the script did not run at all: PowerShell could not parse it
            syntax: r(r"(?is)HealthScripts[\\/]+GUID_\d+[\\/]+[^\\/:]+\.ps1:\d+.*CategoryInfo\s*:\s*ParserError"),
            stdout: r(r"(?is)\[HS\]\s*(?:std(?:out)?|standard) ?output\s*(?:=|:|is)\s*(.*)"),
            stderr: r(r"(?is)\[HS\]\s*(?:err(?:or)?|stderr|std ?err) ?output\s*(?:=|:|is)\s*(.*)"),
            version_path: r(r"(?i)HealthScripts[\\/]+GUID_(\d+)"),
            version_kv: r(r#"(?i)(?:policy ?version\s*(?:=|:|is)\s*|"(?:Policy)?Version"\s*:\s*"?)(\d+)"#),
            context: r(r"(?i)\b(?:run(?:s|ning)?\s+(?:as|in)\s+(?:the\s+)?(system|user)\b|\b(system|user)\s+context)"),
            schedule: r(r#"(?i)"RunSchedule"\s*:\s*(\{[^{}]*\})"#),
            name_after: r(r#"(?i)"(?:PolicyId|Id)"\s*:\s*"GUID"[^{}]{0,600}?"(?:PolicyName|DisplayName|Name)"\s*:\s*"([^"]+)""#),
            name_before: r(r#"(?i)"(?:PolicyName|DisplayName|Name)"\s*:\s*"([^"]+)"[^{}]{0,600}?"(?:PolicyId|Id)"\s*:\s*"GUID""#),
            // an event, not the word: every call of agentexecutor.exe carries
            // the path of a file `<guid>_PreDetectScript.timeout`
            timeout: r(r"(?i)\b(?:script|powershell|executor|execution|process)\b.*\b(?:timed[ -]?out|time-?out (?:was |has been )?(?:reached|expired|occurred|exceeded|hit)|exceeded the (?:time ?-?out|time ?limit))\b"),
            no_timeout: r(r"(?i)-remediationScript\b|agentexecutor\.exe|\b(?:not|never|n't)(?: \w+)? timed[ -]?out|\btimed[ -]?out\s*[=:]\s*(?:false|no|0)\b"),
            failure: r(r"(?i)\b(?:exception|failed|failure|error)\b"),
            reg_key: r(r"(?i)\\SideCarPolicies\\Scripts\\(Reports|Execution)\\GUID\\GUID(?:\\(.+))?$"),
            script_path: r(r"(?i)(?:^|[\\/])HealthScripts[\\/]+GUID_(\d+)[\\/]+([^\\/]+\.ps1)$"),
            rotated: r(r"(?i)-\d{8}-\d{6}(\.log)$"),
            agent_arg: r(r"(?i)^\s*Adding argument (remediationScript|powershellDetection|powershell) with value (.*)"),
            agent_start: r(r"(?i)^\s*ExecutorLog AgentExecutor gets invoked"),
            // what a process writes before the line that names its script
            agent_args: r(r"(?i)^\s*(?:Creating command line parser|Getting Ordered Parameters|Parsing Ordered Parameters|Adding argument )"),
            agent_id: r(r"(?i)GUID_\d+(?:[\\/]|\.ps1)"),
            guid: r("GUID"),
            agent_exit: r(r"(?i)^\s*Powershell exit code is (-?\d+)"),
            agent_output: r(r"(?is)^\s*write output done\. output =(.*)"),
            agent_stderr: r(r"(?i)error from script =\s*\S"),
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

/// The names in it are not known yet: the report cuts it, see [`crate::later`].
fn clip(s: &str) -> String {
    clip_to(s, MAX_OUTPUT)
}

fn clip_to(s: &str, max: usize) -> String {
    cut_later(s.trim(), max, " …")
}

fn error_line(s: &str) -> String {
    cut_later(s.lines().next().unwrap_or(""), 300, "")
}

fn is_timeout(line: &str) -> bool {
    let r = re();
    r.timeout.is_match(line) && !r.no_timeout.is_match(line)
}

/// One log over its rotated files, and the thread: the lines of one run. The logs of
/// two devices can have the same path.
fn log_key(e: &Event) -> (String, String) {
    let log = re().rotated.replace(&e.file, "$1").to_lowercase();
    (format!("{}/{log}", e.device), e.thread.clone())
}

/// `RunAsAccount` of a result: 1 system, 2 user (the same policies write
/// "needs be run as System" / "as User").
fn account(v: &serde_json::Value) -> Option<&'static str> {
    match v.as_str().map(|s| s.to_ascii_lowercase()).as_deref() {
        Some("system" | "1") => Some("system"),
        Some("user" | "2") => Some("user"),
        Some(_) => None,
        None => match v.as_i64() {
            Some(1) => Some("system"),
            Some(2) => Some("user"),
            _ => None,
        },
    }
}

/// One script process of AgentExecutor.log.
#[derive(Debug, Clone, Default)]
struct AgentRun {
    /// policy or app the script belongs to
    id: Option<String>,
    /// every id in the path of the script: the file of a platform script is
    /// named after two of them, one is the script
    ids: Vec<String>,
    /// GUID of the output files (remediation scripts)
    process: Option<String>,
    exit: Option<i64>,
    stderr: Option<usize>,
    /// everything the script wrote; HealthScripts.log has the last line only
    output: Option<String>,
    timeout: Option<(usize, String)>,
    /// lines of another process in between: which line belongs to which
    /// process is not certain
    unsure: bool,
    /// the log file it began in: whether what the next file begins with is
    /// still of it is not certain, a file between them can be missing
    file: String,
    /// its lines in that file; empty when another process wrote between them
    lines: Vec<usize>,
}

fn agent_runs(events: &[Event]) -> Vec<AgentRun> {
    let r = re();
    let mut out: Vec<AgentRun> = Vec::new();
    // log -> open process
    let mut open: HashMap<(String, String), usize> = HashMap::new();
    // file -> lines of a process that has not named its script yet, and whether
    // one of them is not from its start
    let mut starting: HashMap<(String, String), (Vec<usize>, bool)> = HashMap::new();
    // processes whose lines are mixed with those of another one
    let mut mixed: HashSet<usize> = HashSet::new();
    for e in events.iter().filter(|e| e.source == "agentexecutor") {
        let line = e.first_line();
        let key = log_key(e);
        let names_script = r.agent_arg.is_match(line);
        let in_file = (format!("{}/{}", e.device, e.file), e.thread.clone());
        if r.agent_start.is_match(line) {
            starting.insert(in_file.clone(), Default::default());
        }
        if let Some((l, other)) = starting.get_mut(&in_file) {
            l.push(e.idx);
            *other |= !r.agent_start.is_match(line) && !r.agent_args.is_match(line);
        } else if let Some(&i) = open.get(&key).filter(|_| !names_script) {
            if out[i].file == e.file {
                out[i].lines.push(e.idx);
            }
        }
        if let Some(c) = r.agent_arg.captures(line) {
            let unsure = match open.get(&key) {
                Some(&i) if out[i].exit.is_none() && out[i].timeout.is_none() => {
                    out[i].unsure = true;
                    true
                }
                _ => false,
            };
            // a second script without a start of its own: two processes began at
            // the same time
            let (lines, other) = starting.remove(&in_file).unwrap_or_else(|| {
                let two = open.get(&key).is_some_and(|&i| out[i].file == e.file);
                (vec![e.idx], two)
            });
            if other {
                // the process before was still writing. Without a script behind
                // it such a line is from another kind of call (WinGet).
                mixed.extend(open.get(&key));
                mixed.insert(out.len());
            }
            open.insert(key, out.len());
            out.push(AgentRun {
                id: r.agent_id.captures(&c[2]).map(|c| c[1].to_lowercase()),
                ids: (r.guid.captures_iter(&c[2]))
                    .map(|c| c[1].to_lowercase())
                    .collect(),
                unsure,
                file: e.file.clone(),
                lines,
                ..Default::default()
            });
            continue;
        }
        if let Some(c) = r.agent_output.captures(&e.message) {
            if let Some(&i) = open.get(&key) {
                // "output = …, error = …"; the error stream has its own line
                let text = c[1].rsplit_once(", error =").map_or(&c[1], |x| x.0);
                let t = clip_to(text, MAX_FULL_OUTPUT);
                if !t.is_empty() && out[i].exit.is_some() {
                    out[i].output.get_or_insert(t);
                }
            }
            continue;
        }
        let exit = r.agent_exit.captures(line);
        let stderr = exit.is_none() && r.agent_stderr.is_match(&e.message);
        let timeout = is_timeout(line);
        let process = r.process.captures(line);
        if exit.is_none() && !stderr && !timeout && process.is_none() {
            continue;
        }
        let done =
            |a: &AgentRun| a.exit.is_some() && exit.is_some() || a.stderr.is_some() && stderr;
        let i = match open.get(&key) {
            Some(&i) if !done(&out[i]) => i,
            // a call without a known argument line
            _ => {
                open.insert(key, out.len());
                out.push(AgentRun {
                    file: e.file.clone(),
                    ..Default::default()
                });
                out.len() - 1
            }
        };
        let a = &mut out[i];
        if let Some(c) = exit {
            a.exit = c[1].parse().ok();
        } else if let Some(c) = process {
            let id = c[1].to_lowercase();
            if a.file != e.file || a.process.as_ref().is_some_and(|p| *p != id) {
                mixed.insert(i);
            }
            a.process = Some(id);
        } else if stderr {
            a.stderr = Some(e.idx);
        } else if timeout {
            a.timeout = Some((e.idx, error_line(line)));
        }
    }
    for (i, a) in out.iter_mut().enumerate() {
        if a.unsure || mixed.contains(&i) {
            a.lines.clear();
        }
    }
    out
}

/// Name of the transcript a platform script writes, per id in the path of the
/// script (its own and another one); the newest one wins.
pub fn script_logs(events: &[Event]) -> BTreeMap<String, String> {
    let runs = agent_runs(events).into_iter();
    runs.filter(|x| !x.unsure)
        .filter_map(|x| Some((transcript_name(&x.output?)?, x.ids)))
        .flat_map(|(name, ids)| ids.into_iter().map(move |id| (id, name.clone())))
        .collect()
}

impl Run {
    /// State of this run with a one-line reason. `complete` is set when the run
    /// has a result: compliant; not compliant and no remediation script
    /// started; a remediation script that failed or was followed by a
    /// detection; a script error or a timeout.
    fn finish(&mut self) {
        const WHAT: [&str; 3] = [
            "detection script",
            "remediation script",
            "detection script after the remediation",
        ];
        let ex = |c: Option<i64>| c.map(|c| format!(" (exit {c})")).unwrap_or_default();
        let exits = [self.detect_exit, self.remediate_exit, self.post_exit];
        let post = self.post_detect.or(self.post_exit.map(|c| c == 0));
        let pre = self.pre_detect.or(self.detect_exit.map(|c| c == 0));
        let unread = (0..3).find_map(|p| self.w.unread[p].map(|e| (p, e)));
        let syntax = (0..3)
            .filter(|p| exits[*p].is_some_and(|c| c != 0))
            .find_map(|p| self.w.syntax[p].clone().map(|(e, t)| (p, e, t)));
        let (state, reason, evidence, complete) = if let Some((e, t)) = &self.w.timeout {
            ("timeout", format!("script timed out: {t}"), Some(*e), true)
        } else if let Some((p, e)) = unread {
            let real = exits[p]
                .map(|c| format!("; the process ended with exit {c}"))
                .unwrap_or_default();
            (
                "script error",
                format!(
                    "the result of the {} could not be read, the exit code 0 in HealthScripts.log is not its result{real}",
                    WHAT[p]
                ),
                Some(e),
                true,
            )
        } else if let Some((p, e, t)) = syntax {
            (
                "script error",
                format!(
                    "the {} has a syntax error and did not run{}: {t}",
                    WHAT[p],
                    ex(exits[p])
                ),
                e,
                true,
            )
        } else if self.remediation_ran && self.remediate_exit.is_some_and(|c| c != 0) {
            let after = match post {
                Some(true) => ", detection afterwards compliant",
                Some(false) => ", detection afterwards still not compliant",
                None => ", no detection afterwards",
            };
            (
                "remediation failed",
                format!(
                    "remediation script failed{}{after}",
                    ex(self.remediate_exit)
                ),
                self.w.exit_event[1],
                true,
            )
        } else if self.remediation_ran && post == Some(false) {
            (
                "remediation failed",
                format!(
                    "remediation ran{}, detection afterwards still not compliant{}",
                    ex(self.remediate_exit),
                    ex(self.post_exit)
                ),
                self.w.exit_event[2],
                true,
            )
        } else if self.remediation_ran && post == Some(true) {
            (
                "remediated",
                format!(
                    "not compliant before, compliant after remediation{}",
                    ex(self.remediate_exit)
                ),
                self.w.exit_event[2],
                true,
            )
        } else if self.remediation_ran {
            (
                "unknown",
                format!(
                    "remediation ran{}, no detection result afterwards",
                    ex(self.remediate_exit)
                ),
                None,
                false,
            )
        } else if self.w.remediation_started {
            (
                "unknown",
                "remediation script started, no result in the log".into(),
                None,
                false,
            )
        } else if pre == Some(true) {
            (
                "compliant",
                format!("detection compliant{}", ex(self.detect_exit)),
                self.w.exit_event[0],
                true,
            )
        } else if pre == Some(false) {
            let why = if self.w.no_script {
                "the policy has no remediation script"
            } else {
                "no remediation run seen"
            };
            (
                "not compliant",
                format!("detection not compliant{}, {why}", ex(self.detect_exit)),
                self.w.exit_event[0],
                true,
            )
        } else if let Some((e, t)) = self.w.errors.last() {
            (
                "script error",
                format!("no result, error in the run: {t}"),
                *e,
                true,
            )
        } else {
            (
                "unknown",
                "the run has no result in the log".into(),
                None,
                false,
            )
        };
        self.remediation_note = if self.remediation_ran {
            None
        } else if self.w.remediation_started {
            Some("started, no result".into())
        } else if pre == Some(true) && unread.is_none() {
            Some("not needed".into())
        } else if self.w.no_script {
            Some("no remediation script".into())
        } else {
            Some("not run".into())
        };
        self.state = state.into();
        self.reason = reason;
        self.evidence = evidence;
        self.complete = complete;
    }

    /// Whether the problem was still there after this run.
    fn problem_present(&self) -> Option<bool> {
        match self.state.as_str() {
            "compliant" | "remediated" => Some(false),
            "not compliant" => Some(true),
            "remediation failed" => {
                Some(self.post_detect.or(self.post_exit.map(|c| c == 0)) != Some(true))
            }
            _ => None,
        }
    }

    /// Fill what the log lines did not show from a result JSON.
    fn apply_result(&mut self, j: &serde_json::Value) {
        self.w.reported = true;
        let t = |k: &str| find_key(j, k).and_then(text_of);
        let n = |k: &str| find_key(j, k).and_then(int_of);
        fn fill<T>(slot: &mut Option<T>, v: Option<T>) {
            if slot.is_none() {
                *slot = v;
            }
        }
        fill(&mut self.w.out[0], t("PreRemediationDetectScriptOutput"));
        fill(&mut self.w.err[0], t("PreRemediationDetectScriptError"));
        fill(&mut self.w.out[1], t("RemediationScriptOutputDetails"));
        fill(&mut self.w.err[1], t("RemediationScriptErrorDetails"));
        fill(&mut self.w.out[2], t("PostRemediationDetectScriptOutput"));
        fill(&mut self.w.err[2], t("PostRemediationDetectScriptError"));
        if self.complete {
            return;
        }
        for (p, k) in [
            "PreRemediationDetectScriptError",
            "RemediationScriptErrorDetails",
            "PostRemediationDetectScriptError",
        ]
        .into_iter()
        .enumerate()
        {
            if let Some(v) = find_key(j, k).and_then(|v| v.as_str()) {
                if re().syntax.is_match(v) {
                    self.w.syntax[p] = Some((self.event, syntax_message(v)));
                }
            }
        }
        fill(
            &mut self.detect_exit,
            n("FirstDetectExitCode").or_else(|| n("DetectionScriptExitCode")),
        );
        fill(&mut self.post_exit, n("LastDetectExitCode"));
        if let Some(rx) = n("RemediationExitCode").or_else(|| n("RemediationScriptExitCode")) {
            self.remediation_ran = true;
            // RemediationStatus 2 (detection afterwards still not compliant)
            // comes with RemediationExitCode 1 also when the script ended with
            // exit 0: not the exit code of the script
            if n("RemediationStatus") != Some(2) {
                fill(&mut self.remediate_exit, Some(rx));
            }
        }
        if let Some(ec) = n("ErrorCode").filter(|c| *c != 0) {
            let line = format!(
                "ErrorCode {ec} (0x{:08X}) in the reported result",
                ec as u32
            );
            self.w.errors.push((self.event, line));
        }
        fill(
            &mut self.context,
            find_key(j, "RunAsAccount")
                .and_then(account)
                .map(|s| s.to_string()),
        );
    }
}

fn set_context(r: &mut Remediation, v: &str) {
    let v = v.to_ascii_lowercase();
    let c = match v.as_str() {
        "system" => "system",
        "user" => "user",
        _ => return,
    };
    r.context = Some(c.to_string());
}

fn entry<'a>(
    out: &'a mut BTreeMap<(u32, String), Remediation>,
    device: u32,
    id: &str,
) -> &'a mut Remediation {
    let id = id.to_lowercase();
    out.entry((device, id.clone()))
        .or_insert_with(|| Remediation {
            device,
            ..Remediation::new(&id)
        })
}

fn set_log_name(r: &mut Remediation, n: &str) {
    if r.name.is_none() {
        r.name = Some(n.trim().to_string());
        r.name_source = Some("log".into());
    }
}

fn add_version(r: &mut Remediation, v: &str) {
    if !r.versions.iter().any(|x| x == v) {
        r.versions.push(v.to_string());
    }
}

/// Build the remediation summaries from the events (HealthScripts and [HS]
/// lines), registry values and cached scripts, for each device its own. `names` are
/// names known from other sources (logs); a names file is applied later with
/// [`apply_names`].
pub fn build(
    events: &[Event],
    reg: &[(u32, &RegValue)],
    scripts: &[(u32, &(String, Vec<u8>))],
    names: &BTreeMap<String, String>,
) -> Vec<Remediation> {
    let r = re();
    let mut out: BTreeMap<(u32, String), Remediation> = BTreeMap::new();
    let agent: HashMap<String, AgentRun> = agent_runs(events)
        .into_iter()
        .filter(|a| !a.unsure)
        .filter_map(|a| a.process.clone().map(|p| (p, a)))
        .collect();
    // log and thread -> policy of the run that is open there
    let mut open: HashMap<(String, String), String> = HashMap::new();
    let mut session: HashMap<(String, String), String> = HashMap::new();

    for e in events.iter().filter(|e| is_hs(e)) {
        let m = e.message.as_str();
        let first = e.first_line();
        let key = log_key(e);
        if let Some(c) = r.session.captures(first) {
            session.insert(key.clone(), c[1].to_lowercase());
        }
        // names and versions may sit in any [HS] line (JSON fragments)
        for c in r.name_after.captures_iter(m) {
            set_log_name(entry(&mut out, e.device, &c[1]), &c[2]);
        }
        for c in r.name_before.captures_iter(m) {
            set_log_name(entry(&mut out, e.device, &c[2]), &c[1]);
        }
        for c in r.version_path.captures_iter(m) {
            add_version(entry(&mut out, e.device, &c[1]), &c[2]);
        }

        // results are written for all policies after the last run: each one
        // belongs to the policy it names, not to the run before it
        if m.contains("PreRemediationDetectScript") || m.contains("RemediationScriptErrorDetails") {
            for v in json_objects(m) {
                let id = find_key(&v, "PolicyId")
                    .and_then(|x| x.as_str())
                    .map(|s| s.to_lowercase())
                    .or_else(|| open.get(&key).cloned());
                let Some(id) = id.filter(|i| is_guid(i)) else {
                    continue;
                };
                let rem = entry(&mut out, e.device, &id);
                if rem.events.last() != Some(&e.idx) {
                    rem.events.push(e.idx);
                }
                // `old result` and sent reports describe earlier runs
                if !r.new_result.is_match(first) {
                    continue;
                }
                if rem.run_list.is_empty() {
                    rem.run_list.push(Run {
                        source: "reported result".into(),
                        event: Some(e.idx),
                        ..Default::default()
                    });
                }
                if let Some(run) = rem.run_list.last_mut().filter(|x| !x.w.reported) {
                    run.finish();
                    run.apply_result(&v);
                }
            }
            open.remove(&key);
            continue;
        }

        let run_start = r.run_start.captures(first).map(|c| c[1].to_lowercase());
        let script_start = r.script_start.captures(first).map(|c| c[1].to_lowercase());
        if let Some(id) = run_start.clone().or_else(|| script_start.clone()) {
            let rem = entry(&mut out, e.device, &id);
            let goes_on = run_start.is_none()
                && open.get(&key) == Some(&id)
                && rem.run_list.last().is_some_and(|x| {
                    // the first script of a run, or the next one after a
                    // detection that was not compliant
                    x.w.key == key && (!x.w.started || x.w.phase > 0)
                });
            if !goes_on {
                if rem.first_event.is_none() {
                    rem.first_event = Some(e.idx);
                }
                rem.last_event = Some(e.idx);
                rem.runs += 1;
                rem.run_list.push(Run {
                    source: "log".into(),
                    event: Some(e.idx),
                    user_id: session.get(&key).cloned(),
                    w: Work {
                        key: key.clone(),
                        first: e.utc,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                open.insert(key.clone(), id.clone());
            }
            if let Some(x) = rem.run_list.last_mut() {
                x.w.started |= script_start.is_some();
            }
        } else if r.run_over.is_match(first) {
            open.remove(&key);
            continue;
        }

        let named = r.pre.captures(first).or_else(|| r.post.captures(first));
        let id = match (open.get(&key), &named) {
            (Some(id), None) => id.clone(),
            (Some(id), Some(c)) if c[1].eq_ignore_ascii_case(id) => id.clone(),
            // the start of the run is not in the log
            (_, Some(c)) => {
                let id = c[1].to_lowercase();
                let rem = entry(&mut out, e.device, &id);
                rem.first_event.get_or_insert(e.idx);
                rem.last_event = Some(e.idx);
                rem.runs += 1;
                rem.run_list.push(Run {
                    source: "log".into(),
                    event: Some(e.idx),
                    cut: true,
                    user_id: session.get(&key).cloned(),
                    w: Work {
                        key: key.clone(),
                        started: true,
                        ..Default::default()
                    },
                    ..Default::default()
                });
                open.insert(key.clone(), id.clone());
                id
            }
            (None, None) => continue,
        };
        let rem = entry(&mut out, e.device, &id);
        if rem.events.last() != Some(&e.idx) {
            rem.events.push(e.idx);
        }
        if let Some(c) = r.version_kv.captures(first) {
            add_version(rem, &c[1]);
        }
        if let Some(c) = r.schedule.captures(m) {
            rem.schedule = Some(crate::model::cut(&c[1], 200));
        }
        let Some(x) = rem.run_list.last_mut() else {
            continue;
        };
        if x.lines.last() != Some(&e.idx) {
            x.lines.push(e.idx);
        }
        if let (Some(a), Some(b)) = (x.w.first, e.utc) {
            x.duration_s = Some((b - a).num_milliseconds() as f64 / 1000.0);
        }
        if let Some(c) = r.for_user.captures(first) {
            let system = c[1].eq_ignore_ascii_case(SYSTEM_USER);
            x.context = Some(if system { "system" } else { "user" }.into());
            x.w.account = Some(e.idx);
        }
        if let Some(c) = r.context.captures(first) {
            let v = c.get(1).or(c.get(2)).map_or("", |x| x.as_str());
            x.context = Some(v.to_ascii_lowercase());
            x.w.account = Some(e.idx);
        }
        if let Some(c) = r.version_path.captures(first) {
            x.version.get_or_insert_with(|| c[2].to_string());
        }
        if let Some(c) = r.process.captures(first) {
            x.w.process[x.w.phase] = Some(c[1].to_lowercase());
        }

        let p = x.w.phase;
        if let Some(c) = r.pre.captures(first) {
            let ok = c[2].eq_ignore_ascii_case("true");
            x.pre_detect = Some(ok);
            x.w.exit_event[0] = Some(e.idx);
            if ok {
                open.remove(&key);
            } else {
                x.w.phase = 1;
            }
        } else if let Some(c) = r.post.captures(first) {
            x.post_detect = Some(c[2].eq_ignore_ascii_case("true"));
            x.remediation_ran = true;
            x.w.exit_event[2] = Some(e.idx);
            open.remove(&key);
        } else if r.no_script.is_match(first) {
            x.w.no_script = true;
            open.remove(&key);
        } else if r.kick_off.is_match(first) {
            x.w.remediation_started = true;
        } else if let Some(c) = r.rem_exit.captures(first) {
            x.remediation_ran = true;
            x.remediate_exit = c[1].parse().ok();
            x.w.exit_event[1] = Some(e.idx);
            x.w.phase = 2;
        } else if let Some(c) = r.detect_exit.captures(first) {
            let v = c[1].parse().ok();
            if x.remediation_ran {
                x.post_exit = v;
                x.w.exit_event[2] = Some(e.idx);
            } else {
                x.detect_exit = v;
                x.w.exit_event[0] = Some(e.idx);
            }
        } else if let Some(c) = r.returned.captures(first) {
            // the only exit code the IME writes for the detection afterwards
            if p == 2 {
                x.post_exit = c[1].parse().ok();
                x.w.exit_event[2] = Some(e.idx);
            }
        } else if let Some(c) = r.process_done.captures(first) {
            x.w.done[p] = c[1].parse().ok();
        } else if r.unread_exit.is_match(first) {
            x.w.unread[p] = Some(e.idx);
            x.w.errors.push((Some(e.idx), error_line(first)));
        } else if let Some(c) = r.stderr.captures(m) {
            if r.syntax.is_match(m) {
                x.w.syntax[p] = Some((Some(e.idx), syntax_message(&c[1])));
            }
            let t = clip(&c[1]);
            if !t.is_empty() {
                x.w.err[p] = Some(t);
            }
        } else if let Some(c) = r.stdout.captures(m) {
            let t = clip(&c[1]);
            if !t.is_empty() {
                x.w.out[p] = Some(t);
            }
        } else if r.detect_stderr.is_match(first) {
            // the error stream again; no error of the run
        } else if is_timeout(first) {
            x.w.timeout = Some((e.idx, error_line(first)));
            x.w.errors.push((Some(e.idx), error_line(first)));
        } else if e.level == Level::Error
            || (e.level == Level::Warning && r.failure.is_match(first))
        {
            x.w.errors.push((Some(e.idx), error_line(first)));
        }
    }

    // what AgentExecutor.log knows about the processes of a run
    for x in out.values_mut().flat_map(|r| r.run_list.iter_mut()) {
        for p in 0..3 {
            let a = x.w.process[p].as_ref().and_then(|g| agent.get(g));
            x.lines.extend(a.iter().flat_map(|a| &a.lines));
            if let Some(t) = a.and_then(|a| a.timeout.clone()) {
                x.w.timeout.get_or_insert(t);
            }
            if let Some(t) = a.and_then(|a| a.output.clone()) {
                x.w.out[p] = Some(t);
            }
            if x.w.unread[p].is_none() {
                continue;
            }
            // without its exit code file the IME goes on with 0: right when the
            // process did end with 0, otherwise no result
            let real = a.and_then(|a| a.exit).or(x.w.done[p]);
            if real == Some(0) {
                x.w.unread[p] = None;
            } else {
                x.set_exit(p, real);
            }
        }
    }

    // registry: last reported results (Reports) and execution state
    for &(device, v) in reg {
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
        if !out.contains_key(&(device, id.clone())) && !is_remediation_json {
            // a platform script (same registry tree) or nothing remediation-specific
            continue;
        }
        let rem = entry(&mut out, device, &id);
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
                registry_result(rem, &j);
            }
            _ => {
                if rem.registry.len() < MAX_REGISTRY {
                    let label =
                        format!("{}{}{}", &c[1], if sub.is_empty() { "" } else { "\\" }, sub);
                    rem.registry.push((
                        format!("{label} · {}", v.name),
                        cut_later(&v.value, 200, ""),
                    ));
                }
            }
        }
    }

    // cached scripts
    for &(device, (path, data)) in scripts {
        let Some(c) = r.script_path.captures(path) else {
            continue;
        };
        let id = c[1].to_lowercase();
        // scripts of policies without any other trace still form an entry
        let rem = entry(&mut out, device, &id);
        add_version(rem, &c[2]);
        let sf = script_file(path, &c[2], &c[3], data);
        if !rem.scripts.contains(&sf) {
            rem.scripts.push(sf);
        }
    }

    let mut list: Vec<Remediation> = out.into_values().collect();
    // a policy has one name, whichever device has the line with it
    let named = (list.iter()).filter_map(|x| Some((x.id.clone(), x.name.clone()?)));
    let named: HashMap<String, String> = named.collect();
    for rem in list.iter_mut() {
        if rem.name.is_none() {
            if let Some(n) = named.get(&rem.id).or_else(|| names.get(&rem.id)) {
                rem.name = Some(n.clone());
                rem.name_source = Some("log".into());
            }
        }
        rem.versions.sort_by_key(|v| v.parse::<u64>().unwrap_or(0));
        rem.scripts
            .sort_by(|a, b| (&a.version, &a.role).cmp(&(&b.version, &b.role)));
        conclude(rem);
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
    // before the lines are cut
    let (text, _) = crate::secrets::clean_text(crate::text::decode(data));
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
            .map(|l| cut_later(l.trim_end(), 200, ""))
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

/// The last reported result in the registry: its fields, and the only run when
/// the logs have none. A run in the logs keeps its own result; only output
/// texts are filled, when the registry shows the same exit codes.
fn registry_result(rem: &mut Remediation, j: &serde_json::Value) {
    let t = |k: &str| find_key(j, k).and_then(text_of);
    let n = |k: &str| find_key(j, k).and_then(int_of);
    if rem.name.is_none() {
        if let Some(nm) = t("PolicyName").or_else(|| t("DisplayName")) {
            rem.name = Some(finish(&nm));
            rem.name_source = Some("registry".into());
        }
    }
    if rem.run_list.is_empty() {
        rem.run_list.push(Run {
            source: "reported result".into(),
            ..Default::default()
        });
    }
    if let Some(x) = rem.run_list.last_mut() {
        x.finish();
        let same = n("FirstDetectExitCode").is_none_or(|c| Some(c) == x.detect_exit)
            && n("LastDetectExitCode").is_none_or(|c| Some(c) == x.post_exit);
        if !x.complete || same {
            x.apply_result(j);
        }
    }
    for k in [
        "Result",
        "ResultType",
        "RemediationStatus",
        "ComplianceStateLastSync",
        "InternalVersion",
        "ErrorCode",
        "ErrorDetails",
    ] {
        if let Some(v) = find_key(j, k).filter(|v| !v.is_object() && !v.is_array()) {
            if rem.registry.len() < MAX_REGISTRY {
                rem.registry
                    .push((format!("Result · {k}"), text_of(v).unwrap_or_default()));
            }
        }
    }
}

impl Run {
    fn set_exit(&mut self, phase: usize, v: Option<i64>) {
        match phase {
            0 => {
                self.detect_exit = v;
                if self.w.unread[0].is_some() {
                    self.pre_detect = None;
                }
            }
            1 => self.remediate_exit = v,
            _ => {
                self.post_exit = v;
                if self.w.unread[2].is_some() {
                    self.post_detect = None;
                }
            }
        }
    }
}

/// Message of a syntax error: the line before `CategoryInfo`.
fn syntax_message(t: &str) -> String {
    let lines: Vec<&str> = t.lines().map(|l| l.trim()).collect();
    let at = lines.iter().position(|l| l.contains("CategoryInfo"));
    let line = at.and_then(|i| i.checked_sub(1)).map(|i| lines[i]);
    cut_later(line.unwrap_or_default(), 200, "")
}

/// Name of the transcript a script writes (`Start-Transcript` prints its path),
/// without folder, extension and a time at the end. None for the name
/// PowerShell gives by itself: it holds only the host and random letters. The word
/// has to stand before any path: a folder named "Transcripts" is no message.
fn transcript_name(output: &str) -> Option<String> {
    static R: OnceLock<(Regex, Regex)> = OnceLock::new();
    let (path, time) = R.get_or_init(|| {
        // constant patterns, covered by the tests
        (
            Regex::new(r#"(?im)^[^\\/\r\n]*(?:transcript|aufzeichnung)[^\r\n]*?[\\/]([^\\/\r\n"<>|:*?]+)\.(?:log|txt)\b"#).unwrap(),
            Regex::new(r"[-_. ]*(?:\d{4}[-_.]?\d{2}[-_.]?\d{2}|\d{2}[-_.]\d{2}[-_.]\d{4})(?:[-_T. ]?\d+)*$").unwrap(),
        )
    });
    path.captures_iter(&finish(output)).find_map(|c| {
        let name = time.replace(c[1].trim(), "").into_owned();
        let lower = name.to_ascii_lowercase();
        let own = lower.starts_with("powershell_transcript") || lower == "transcript";
        (!own && !name.is_empty()).then_some(name)
    })
}

/// State of the policy from its last run with a result; the other runs are
/// history.
fn conclude(rem: &mut Remediation) {
    for x in rem.run_list.iter_mut() {
        x.finish();
        if let Some(c) = &x.context {
            x.execution = ExecContext::named(c, x.w.account);
            // the session is the account only where the user ran the script
            if x.execution.account == Account::User {
                x.execution.user_id = x.user_id.clone();
            }
        }
    }
    // the detection script first: it runs every time
    rem.script_log = (0..3).find_map(|phase| {
        rem.run_list
            .iter()
            .rev()
            .filter_map(|x| x.w.out[phase].as_deref())
            .find_map(transcript_name)
    });
    for x in &rem.run_list {
        match rem.history.iter_mut().find(|h| h.state == x.state) {
            Some(h) => {
                h.count += 1;
                h.last_event = x.event;
            }
            None => rem.history.push(StateCount {
                state: x.state.clone(),
                count: 1,
                last_event: x.event,
                last: None,
            }),
        }
    }
    rem.history.sort_by_key(|h| std::cmp::Reverse(h.count));
    rem.complete_runs = rem
        .run_list
        .iter()
        .filter(|x| x.complete && x.source == "log")
        .count();
    if let Some(x) = rem.run_list.iter().rev().find(|x| x.context.is_some()) {
        rem.context = x.context.clone();
        rem.execution = x.execution.clone();
    } else if let Some(c) = &rem.context {
        rem.execution = ExecContext::named(c, None);
    }
    let pick = rem
        .run_list
        .iter()
        .rposition(|x| x.complete)
        .or(rem.run_list.len().checked_sub(1));
    let Some(i) = pick else {
        rem.state = "unknown".into();
        rem.reason = "no run in the sources".into();
        return;
    };
    let x = &rem.run_list[i];
    rem.result_event = x.event;
    rem.duration_s = x.duration_s;
    rem.detect_exit = x.detect_exit;
    rem.pre_detect = x.pre_detect;
    rem.remediation_ran = x.remediation_ran;
    rem.remediation_note = x.remediation_note.clone();
    rem.remediate_exit = x.remediate_exit;
    rem.post_exit = x.post_exit;
    rem.post_detect = x.post_detect;
    [rem.detect_output, rem.remediate_output, rem.post_output] = x.w.out.clone();
    [rem.detect_error, rem.remediate_error, rem.post_error] = x.w.err.clone();
    let mut errors: Vec<String> = Vec::new();
    for (_, t) in &x.w.errors {
        if !errors.contains(t) {
            errors.push(t.clone());
        }
    }
    errors.drain(..errors.len().saturating_sub(MAX_ERRORS));
    rem.errors = errors;
    rem.timeout = x.state == "timeout";
    rem.problem_present = x.problem_present();
    rem.state = x.state.clone();
    rem.reason = x.reason.clone();
    if x.source != "log" {
        rem.reason += " (last reported result, no run in the logs)";
    } else if i + 1 < rem.run_list.len() {
        rem.reason += "; a later run has no result in the log";
    }
}

pub fn is_failed(state: &str) -> bool {
    matches!(state, "timeout" | "script error" | "remediation failed")
}

pub fn state_rank(s: &str) -> u8 {
    match s {
        "timeout" | "script error" => 0,
        "remediation failed" => 1,
        "not compliant" => 2,
        "unknown" => 3,
        "remediated" => 4,
        _ => 5,
    }
}

/// `54 of 55 runs compliant (last 2026-12-18 …)`, most frequent state first.
pub fn history_text(x: &Remediation) -> String {
    let n = x.run_list.len();
    x.history
        .iter()
        .map(|h| {
            let last = h.last.as_ref().map(|t| format!(", last {t}"));
            format!(
                "{} in {} of {n} runs{}",
                h.state,
                h.count,
                last.unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

/// Detector hits: (detector, subject, events). A failure of the last run with a
/// result is reported as such, failures before it as history. Error stream
/// output counts by the exit code of its script.
pub fn detector_hits(
    events: &[Event],
    list: &[Remediation],
) -> Vec<(&'static str, Option<String>, Vec<usize>)> {
    let mut out = Vec::new();
    for x in list {
        let of = |s: &dyn Fn(&str) -> bool| -> Vec<usize> {
            x.run_list
                .iter()
                .filter(|r| s(&r.state))
                .filter_map(|r| r.evidence)
                .collect()
        };
        let id = Some(x.id.clone());
        for (state, det) in [
            ("remediation failed", "remediation_failed"),
            ("script error", "remediation_script_error"),
        ] {
            let ev = of(&|s| s == state);
            if !ev.is_empty() && x.state == state {
                out.push((det, id.clone(), ev));
            }
        }
        let before = of(&|s| is_failed(s) && s != x.state);
        if !before.is_empty() {
            out.push(("remediation_failed_before", id, before));
        }
    }
    // by device
    let mut std: BTreeMap<(u32, &'static str, Option<String>), Vec<usize>> = BTreeMap::new();
    for a in agent_runs(events) {
        let Some(e) = a.stderr else { continue };
        let det = if a.exit == Some(0) {
            "script_stderr_exit_0"
        } else {
            "script_stderr"
        };
        let id = a.id.filter(|_| !a.unsure);
        let device = events.get(e).map_or(0, |e| e.device);
        std.entry((device, det, id)).or_default().push(e);
    }
    out.extend(std.into_iter().map(|((_, d, i), v)| (d, i, v)));
    out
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

    fn on_one<T>(list: &[T]) -> Vec<(u32, &T)> {
        list.iter().map(|x| (0, x)).collect()
    }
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
        assert_eq!(list[0].state, "timeout");
        assert!(list[0].timeout);
        let p1 = list.iter().find(|r| r.id == P1).unwrap();
        // the error stream is no error of its own
        assert_eq!(p1.state, "remediation failed");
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
        assert_eq!(p2.state, "compliant");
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
        assert_eq!(l[0].state, "remediation failed");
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
        assert_eq!(l[0].state, "not compliant");
    }

    #[test]
    fn registry_result_json() {
        let key = format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\SideCarPolicies\\Scripts\\Reports\\{SYSTEM_USER}\\{P1}\\Result");
        let json = format!("{{\"PolicyId\":\"{P1}\",\"UserId\":\"{SYSTEM_USER}\",\"Result\":3,\"ErrorCode\":0,\"PreRemediationDetectScriptOutput\":\"Not compliant: value missing\",\"PreRemediationDetectScriptError\":null,\"RemediationScriptErrorDetails\":\"Set-ItemProperty : Access denied\",\"PostRemediationDetectScriptOutput\":\"Not compliant: value missing\",\"RemediationStatus\":4,\"Info\":{{\"RemediationExitCode\":1,\"FirstDetectExitCode\":1,\"LastDetectExitCode\":1}}}}");
        let reg = vec![
            RegValue { key: key.clone(), name: "Result".into(), value: json, line: 1 },
            // a platform script in the same tree: ignored
            RegValue {
                key: format!("HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\SideCarPolicies\\Scripts\\Execution\\{SYSTEM_USER}\\{P2}"),
                name: "LastExecution".into(),
                value: "x".into(),
                line: 2,
            },
        ];
        let l = super::build(&[], &on_one(&reg), &[], &BTreeMap::new());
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
        assert_eq!(r.state, "remediation failed");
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
            &on_one(&[
                (path.clone(), body),
                (rem_path, b"Start-Service Spooler".to_vec()),
            ]),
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
        assert_eq!(l[0].state, "not compliant");
    }

    // ---- runs in the line format of the current IME

    /// Lines of one log with a running clock; `t` is seconds after 10:00:00.
    struct Log {
        source: &'static str,
        s: String,
        t: u32,
    }
    impl Log {
        fn new(source: &'static str) -> Log {
            Log {
                source,
                s: String::new(),
                t: 0,
            }
        }
        fn add(&mut self, msg: &str) -> &mut Log {
            self.typed(msg, 1)
        }
        fn typed(&mut self, msg: &str, ty: u8) -> &mut Log {
            let (h, m, sec) = (10 + self.t / 3600, self.t / 60 % 60, self.t % 60);
            self.s += &rec(msg, &format!("{h:02}:{m:02}:{sec:02}"), "10", ty);
            self
        }
        fn wait(&mut self, s: u32) -> &mut Log {
            self.t += s;
            self
        }
        /// Start of a run up to the first script.
        fn run(&mut self, id: &str) -> &mut Log {
            self.add(&format!(
                "[HS] inspect hourly schedule for policy {id}: UTC = False, Interval = 1, Time = "
            ));
            self.add(&format!(
                "[HS] Runner: script {id} will try to execute now."
            ));
            self.add("[HS] ProcessScripts: EnableUserSessionFix = False");
            self.add(&format!("[HS] ProcessScript PolicyId: {id} PolicyType: 6"))
        }
        /// One script of a run: detect | remediate, process number, exit code.
        fn script(&mut self, id: &str, file: &str, n: u32, exit: i64, err: &str) -> &mut Log {
            let dir = format!("C:\\Windows\\IMECache\\HealthScripts\\{id}_3");
            let kind = if file == "detect" {
                "PreDetectScript"
            } else {
                "RemediationScript"
            };
            let out = format!("{dir}\\{}_{kind}", process(n));
            self.add(&format!("[HS] Processing policy with id = {id}"));
            self.add("[HS] The policy needs be run as System");
            self.add(&format!("\"C:\\Program Files (x86)\\Microsoft Intune Management Extension\\agentexecutor.exe\"  -remediationScript  \"\"{dir}\\{file}.ps1\"\" \"\"{out}.output\"\" \"\"{out}.error\"\" \"\"{out}.timeout\"\" 3600 \"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\" 0 \"\"{out}.exit\"\""));
            self.wait(4);
            self.add(&format!("Powershell execution is done, exitCode = {exit}"));
            self.wait(5);
            self.add(&format!("[HS] err output = {err}"));
            self.add(&format!("[HS] std output = output {n}"));
            self.add(&format!("[HS] {kind} parsing result is done "));
            self.add(&format!(
                "[HS] Returned exitcode from child process is {exit}"
            ))
        }
        fn pre(&mut self, id: &str, n: u32, exit: i64, err: &str) -> &mut Log {
            self.script(id, "detect", n, exit, err);
            self.add(&format!("[HS] exit code of the script is {exit}"));
            let ok = if exit == 0 { "True" } else { "False" };
            self.add(&format!(
                "[HS] the pre-remdiation detection script compliance result for {id} is {ok}"
            ))
        }
        fn remediate(&mut self, id: &str, n: u32, exit: i64) -> &mut Log {
            self.add("[HS] remediation is not optional, kick off remediation script");
            self.script(id, "remediate", n, exit, "");
            self.add(&format!("[HS] remediation script exit code is {exit}"))
        }
        fn post(&mut self, id: &str, n: u32, exit: i64, err: &str) -> &mut Log {
            self.script(id, "detect", n, exit, err);
            let ok = if exit == 0 { "True" } else { "False" };
            self.add(&format!(
                "[HS] the post detection script result for {id} is {ok}"
            ))
        }
        fn events(&self) -> Vec<Event> {
            let mut ev =
                cmtrace::parse(&self.s, self.source, &format!("{}.log", self.source), false);
            for (i, e) in ev.iter_mut().enumerate() {
                e.idx = i;
                e.utc = e.local.map(|t| t.and_utc());
            }
            ev
        }
        fn build(&self) -> Vec<Remediation> {
            build(&self.events(), &[], &[], &BTreeMap::new())
        }
    }

    fn process(n: u32) -> String {
        format!("77777777-aaaa-4bbb-8ccc-{n:012}")
    }

    fn result(id: &str, status: i64, first: i64, rem: &str, last: &str, account: u8) -> String {
        format!("[HS] new result = {{\"PolicyId\":\"{id}\",\"UserId\":\"{U1}\",\"Result\":4,\"ErrorCode\":0,\"PreRemediationDetectScriptOutput\":\"json\",\"PreRemediationDetectScriptError\":\"\",\"RemediationScriptErrorDetails\":null,\"RemediationStatus\":{status},\"Info\":{{\"RemediationExitCode\":{rem},\"FirstDetectExitCode\":{first},\"LastDetectExitCode\":{last}}},\"RunAsAccount\":{account}}}")
    }

    /// The client has no name for a remediation, but many scripts write a
    /// transcript whose file is named after them (#74).
    #[test]
    fn the_transcript_of_a_script_tells_what_a_remediation_is() {
        let hint = |id: &str, n: u32, lines: &[&str]| {
            let mut g = Log::new("healthscripts");
            for (i, line) in lines.iter().enumerate() {
                g.run(id).pre(id, n + i as u32, 0, "");
                g.s = g.s.replace(
                    &format!("std output = output {}]", n + i as u32),
                    &format!("std output = {line}]"),
                );
            }
            one(&g.build(), id).clone()
        };
        let r = hint(
            P1,
            1,
            &[
                r"Transcript stopped, output file is C:\Users\bob\AppData\Local\Logs\Contoso_CleanCacheV1.log",
            ],
        );
        assert_eq!(r.script_log.as_deref(), Some("Contoso_CleanCacheV1"));
        assert_eq!(r.label(), "Remediation 11111111 · Contoso_CleanCacheV1");
        // it is a hint, never the name
        assert_eq!((r.name.as_deref(), r.name_source.as_deref()), (None, None));
        // an older run tells it when the last one was silent
        let r = hint(
            P1,
            1,
            &[
                r"Transcript started, output file is C:\\Windows\\Logs\\Fix.Fonts.txt",
                "all fine",
            ],
        );
        assert_eq!(r.script_log.as_deref(), Some("Fix.Fonts"));
        // German Windows; the time in the file name differs with every run
        let r = hint(P1, 1, &["Die Aufzeichnung wurde beendet. Die Ausgabedatei ist \"C:\\Logs\\Contoso Fonts_20261218-101500.log\"."]);
        assert_eq!(r.script_log.as_deref(), Some("Contoso Fonts"));
        let r = hint(
            P1,
            1,
            &[r"Transcript started, output file is C:\Logs\Fix_18-12-2026.log"],
        );
        assert_eq!(r.script_log.as_deref(), Some("Fix"));
        for silent in [
            // the name PowerShell gives by itself: host and random letters
            r"Transcript stopped, output file is C:\Temp\PowerShell_transcript.HOST1.a1B2c3D4.20261218101500.txt",
            r"Transcript stopped, output file is C:\Temp\20261218101500.txt",
            r"copied C:\Temp\other.log",
            r"copied C:\Transcripts\other.log",
            r"Transcript started, output file is C:\Temp\transcript.txt",
            "Transcript stopped",
        ] {
            let r = hint(P1, 1, &[silent]);
            assert_eq!(r.script_log, None, "{silent}");
            assert_eq!(r.label(), "Remediation 11111111");
        }
    }

    fn one<'a>(l: &'a [Remediation], id: &str) -> &'a Remediation {
        l.iter().find(|r| r.id == id).unwrap()
    }

    #[test]
    fn call_with_timeout_file_is_no_timeout() {
        let mut g = Log::new("healthscripts");
        g.run(P1).pre(P1, 1, 0, "");
        let l = g.build();
        assert_eq!(l[0].state, "compliant");
        assert!(!l[0].timeout);
        assert!(l[0].errors.is_empty());
        assert_eq!(l[0].problem_present, Some(false));
        assert_eq!(l[0].remediation_note.as_deref(), Some("not needed"));
        // only an event counts
        assert!(is_timeout(
            "[HS] Script execution timed out after 3600 seconds"
        ));
        assert!(is_timeout(
            "Powershell script timeout reached, killing the process"
        ));
        assert!(!is_timeout(
            "[HS] failed to get timeout info, ex = System.IO.IOException"
        ));
        assert!(!is_timeout("script timed out = False"));
        assert!(!is_timeout("the script has not timed out"));
        assert!(!is_timeout("[HS] script timeout is 3600"));
        let mut g = Log::new("healthscripts");
        g.run(P1);
        g.add(&format!("[HS] Processing policy with id = {P1}"));
        g.typed("[HS] Script execution timed out after 3600 seconds", 3);
        assert_eq!(g.build()[0].state, "timeout");
    }

    #[test]
    fn three_script_starts_are_one_run() {
        let mut g = Log::new("healthscripts");
        g.run(P1)
            .pre(P1, 1, 1, "")
            .remediate(P1, 2, 0)
            .post(P1, 3, 1, "");
        g.add(&format!("[HS] Runner..................... Processing user session 1, userId: {U1}, userSID:  ..................... "));
        g.run(P2).pre(P2, 4, 0, "");
        g.wait(3600);
        g.run(P1)
            .pre(P1, 5, 1, "")
            .remediate(P1, 6, 0)
            .post(P1, 7, 0, "");
        let l = g.build();
        let x = one(&l, P1);
        assert_eq!((x.runs, x.complete_runs), (2, 2));
        let a = &x.run_list[0];
        assert_eq!(a.state, "remediation failed");
        assert_eq!((a.detect_exit, a.pre_detect), (Some(1), Some(false)));
        assert_eq!((a.remediation_ran, a.remediate_exit), (true, Some(0)));
        assert_eq!((a.post_exit, a.post_detect), (Some(1), Some(false)));
        assert_eq!(a.duration_s, Some(27.0));
        assert_eq!(a.version.as_deref(), Some("3"));
        assert_eq!(a.context.as_deref(), Some("system"));
        // the last run counts, the failure before it is history
        assert_eq!(x.state, "remediated");
        assert_eq!(x.problem_present, Some(false));
        assert_eq!(x.detect_output.as_deref(), Some("output 5"));
        assert_eq!(x.remediate_output.as_deref(), Some("output 6"));
        assert_eq!(x.post_output.as_deref(), Some("output 7"));
        assert_eq!(x.history.len(), 2);
        let hits = detector_hits(&g.events(), &l);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].0, "remediation_failed_before");
        assert_eq!(hits[0].1.as_deref(), Some(P1));
        assert_eq!(one(&l, P2).runs, 1);
        assert_eq!(one(&l, P2).run_list[0].user_id.as_deref(), Some(U1));
        assert_eq!(one(&l, P2).state, "compliant");
    }

    #[test]
    fn results_belong_to_the_policy_they_name() {
        let mut g = Log::new("healthscripts");
        g.run(P1)
            .pre(P1, 1, 1, "Get-Item : x")
            .remediate(P1, 2, 0)
            .post(P1, 3, 1, "");
        g.run(P2).pre(P2, 4, 0, "");
        // all results are written after the last run
        g.add("[HS] starting to send report");
        g.add(
            &result(P1, 2, 1, "1", "1", 1)
                .replace("ScriptError\":\"\"", "ScriptError\":\"Get-Item : x\""),
        );
        g.add(&result(P2, 4, 0, "null", "null", 1));
        let l = g.build();
        let b = one(&l, P2);
        assert_eq!(b.state, "compliant");
        assert!(!b.remediation_ran);
        assert_eq!((b.remediate_exit, b.post_exit), (None, None));
        // nor the error text of another script (#21)
        assert_eq!((&b.detect_error, &b.post_error), (&None, &None));
        assert_eq!(one(&l, P1).detect_error.as_deref(), Some("Get-Item : x"));
        let a = one(&l, P1);
        // the log has the exit code of the script, the JSON has not
        assert_eq!(a.remediate_exit, Some(0));
        assert_eq!(a.state, "remediation failed");
        assert_eq!(a.problem_present, Some(true));
        assert_eq!(a.context.as_deref(), Some("system"));
        // without a run in the log: from the result alone
        let mut g = Log::new("healthscripts");
        g.add(&result(P3, 2, 1, "1", "1", 2));
        let l = g.build();
        assert_eq!(l[0].state, "remediation failed");
        assert_eq!(l[0].remediate_exit, None);
        assert_eq!(l[0].context.as_deref(), Some("user"));
        assert_eq!(l[0].runs, 0);
        // the result names the account, but no line of a run does
        assert_eq!(l[0].execution, ExecContext::named("user", None));
    }

    #[test]
    fn the_account_of_a_run_keeps_its_line_and_its_user() {
        let mut g = Log::new("healthscripts");
        g.add(&format!("[HS] Runner..................... Processing user session 1, userId: {U1}, userSID:  ..................... "));
        // SYSTEM within the session of a user is still SYSTEM
        g.run(P1).pre(P1, 1, 0, "");
        g.run(P2);
        g.add(&format!("[HS] Processing policy with id = {P2}"));
        g.add("[HS] The policy needs be run as User");
        g.add("[HS] exit code of the script is 0");
        let (ev, l) = (g.events(), g.build());
        let a = &one(&l, P1).run_list[0];
        assert_eq!(a.user_id.as_deref(), Some(U1));
        assert_eq!(a.execution.account, Account::System);
        assert_eq!(a.execution.user_id, None);
        let b = one(&l, P2);
        assert_eq!(b.execution, b.run_list[0].execution);
        assert_eq!(b.execution.account, Account::User);
        assert_eq!(b.execution.elevated, crate::model::Elevated::Unknown);
        assert_eq!(b.execution.user_id.as_deref(), Some(U1));
        let line = b.execution.evidence.expect("a line names the account");
        assert!(ev[line].message.contains("run as User"));
        // a run without such a line
        let mut g = Log::new("healthscripts");
        g.run(P3).add("[HS] exit code of the script is 0");
        assert_eq!(one(&g.build(), P3).execution, ExecContext::default());
    }

    #[test]
    fn unfinished_run_does_not_replace_the_last_result() {
        let mut g = Log::new("healthscripts");
        g.run(P1).pre(P1, 1, 0, "");
        g.wait(3600);
        g.run(P1).pre(P1, 2, 1, "");
        g.add("[HS] remediation is not optional, kick off remediation script");
        let l = g.build();
        assert_eq!((l[0].runs, l[0].complete_runs), (2, 1));
        assert_eq!(l[0].state, "compliant");
        assert!(l[0].reason.contains("a later run has no result"));
        assert_eq!(l[0].run_list[1].state, "unknown");
        // the log begins within a run
        let mut g = Log::new("healthscripts");
        g.add(&format!(
            "[HS] the pre-remdiation detection script compliance result for {P1} is True"
        ));
        let l = g.build();
        assert_eq!(l[0].state, "compliant");
        assert!(l[0].run_list[0].cut);
        assert_eq!(l[0].duration_s, None);
        // alone it is unknown
        let mut g = Log::new("healthscripts");
        g.run(P1);
        let l = g.build();
        assert_eq!(l[0].state, "unknown");
        assert_eq!(l[0].problem_present, None);
    }

    #[test]
    fn failed_script_and_detection_only() {
        let mut g = Log::new("healthscripts");
        g.run(P1).pre(P1, 1, 1, "").remediate(P1, 2, 1);
        g.run(P2).pre(P2, 3, 1, "");
        g.add("[HS] no remediation script, skip remediation script");
        g.run(P3).pre(P3, 4, 0, "Get-Item : Cannot find path");
        g.typed(
            "[HS] Detect error even if exit code is 0, error = Get-Item : Cannot find path",
            3,
        );
        let l = g.build();
        assert_eq!(one(&l, P1).state, "remediation failed");
        assert!(one(&l, P1).reason.contains("no detection afterwards"));
        assert_eq!(one(&l, P2).state, "not compliant");
        assert_eq!(
            one(&l, P2).remediation_note.as_deref(),
            Some("no remediation script")
        );
        assert_eq!(one(&l, P2).problem_present, Some(true));
        // error stream alone
        assert_eq!(one(&l, P3).state, "compliant");
        assert!(one(&l, P3).errors.is_empty());
        assert_eq!(
            one(&l, P3).detect_error.as_deref(),
            Some("Get-Item : Cannot find path")
        );
    }

    #[test]
    fn syntax_error_is_a_script_error() {
        let err = format!("At C:\\Windows\\IMECache\\HealthScripts\\{P1}_3\\detect.ps1:16 char:1\n+ }}\n+ ~\nUnexpected token '}}' in expression or statement.\n    + CategoryInfo          : ParserError: (:) [], ParentContainsErrorRecordException\n    + FullyQualifiedErrorId : UnexpectedToken");
        let mut g = Log::new("healthscripts");
        g.run(P1)
            .pre(P1, 1, 1, &err)
            .remediate(P1, 2, 0)
            .post(P1, 3, 1, &err);
        let l = g.build();
        assert_eq!(l[0].state, "script error");
        assert!(
            l[0].reason.contains("Unexpected token '}'"),
            "{}",
            l[0].reason
        );
        assert_eq!(l[0].problem_present, None);
        assert_eq!((l[0].detect_exit, l[0].post_exit), (Some(1), Some(1)));
        let h = detector_hits(&g.events(), &l);
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].0, "remediation_script_error");
    }

    #[test]
    fn unreadable_exit_code_is_not_compliant_by_default() {
        let run = |real: i64| {
            let mut g = Log::new("healthscripts");
            g.run(P1);
            let dir = format!("C:\\Windows\\IMECache\\HealthScripts\\{P1}_3");
            g.add(&format!("[HS] Processing policy with id = {P1}"));
            g.add(&format!("\"agentexecutor.exe\"  -remediationScript  \"\"{dir}\\detect.ps1\"\" \"\"{dir}\\{}_PreDetectScript.output\"\"", process(1)));
            g.typed(&format!("[HS] failed to get exitcode, ex = System.IO.DirectoryNotFoundException: Could not find a part of the path '{dir}\\{}_PreDetectScript.exit'.", process(1)), 3);
            g.add("[HS] Returned exitcode from child process is 0");
            g.add("[HS] exit code of the script is 0");
            g.add(&format!(
                "[HS] the pre-remdiation detection script compliance result for {P1} is True"
            ));
            let mut a = Log::new("agentexecutor");
            a.add(&format!("Adding argument remediationScript with value {dir}\\detect.ps1 to the named argument list."));
            a.add(&format!("{dir}\\{}_PreDetectScript.output", process(1)));
            a.add(&format!("Powershell exit code is {real}"));
            a.add("write output done. output = [NOK] first\n[OK] last\n, error = \n");
            let mut ev = g.events();
            ev.extend(a.events());
            for (i, e) in ev.iter_mut().enumerate() {
                e.idx = i;
            }
            build(&ev, &[], &[], &BTreeMap::new())
        };
        let l = run(-196608);
        assert_eq!(l[0].state, "script error");
        assert_eq!((l[0].detect_exit, l[0].pre_detect), (Some(-196608), None));
        // the whole output, not only its last line
        assert_eq!(
            l[0].detect_output.as_deref(),
            Some("[NOK] first\n[OK] last")
        );
        // the script did end with 0: the result is right
        assert_eq!(run(0)[0].state, "compliant");
    }

    #[test]
    fn run_over_a_rotated_log() {
        let mut g = Log::new("healthscripts");
        g.run(P1)
            .pre(P1, 1, 1, "")
            .remediate(P1, 2, 0)
            .post(P1, 3, 0, "");
        let mut ev = g.events();
        let n = ev.len() / 2;
        for e in ev[..n].iter_mut() {
            e.file = "x/HealthScripts-20261214-052434.log".into();
        }
        for e in ev[n..].iter_mut() {
            e.file = "x/HealthScripts.log".into();
        }
        let l = build(&ev, &[], &[], &BTreeMap::new());
        assert_eq!(l[0].runs, 1);
        assert_eq!(l[0].state, "remediated");
    }

    #[test]
    fn error_stream_by_exit_code() {
        let mut a = Log::new("agentexecutor");
        for (id, exit, err) in [
            (P1, 0, "Get-Item : x"),
            (P2, 1, "Get-Item : y"),
            (P3, 1, "\n"),
        ] {
            a.add(&format!("Adding argument remediationScript with value C:\\Windows\\IMECache\\HealthScripts\\{id}_1\\detect.ps1 to the named argument list."));
            a.add(&format!("Powershell exit code is {exit}"));
            a.add(&format!("error from script ={err}"));
        }
        let h = detector_hits(&a.events(), &[]);
        let h: Vec<_> = h
            .iter()
            .map(|(d, s, e)| (*d, s.as_deref(), e.len()))
            .collect();
        assert_eq!(
            h,
            vec![
                ("script_stderr", Some(P2), 1),
                ("script_stderr_exit_0", Some(P1), 1)
            ]
        );
    }

    /// Findings of the series: (rule, count, standing, note).
    fn loops(ev: Vec<Event>) -> Vec<(String, usize, crate::assess::Standing, String)> {
        let (rules, _, hits) = crate::analyze::judged_with_remediations(ev);
        let of = |h: &crate::analyze::Hit| {
            let id = rules[h.rule].def.id.clone();
            assert!(
                !id.contains("REPEATED") || h.severity(&rules) >= crate::model::Severity::Warning
            );
            (id, h.count, h.standing, h.note.clone())
        };
        let mut l: Vec<_> = hits.iter().map(of).collect();
        l.retain(|x| x.0.starts_with("REMEDIATION-REPEATED"));
        l
    }
    const BACK: &str = "REMEDIATION-REPEATED-NONCOMPLIANCE";
    const OPEN: &str = "REMEDIATION-REPEATED-EFFECT-UNKNOWN";

    /// Runs one hour apart, one letter each: r remediated, u without a detection
    /// afterwards, c compliant, d detection only, f still not compliant after it.
    fn hourly(g: &mut Log, runs: &str) {
        for (n, x) in runs.chars().enumerate() {
            let n = 10 * n as u32;
            g.run(P1);
            match x {
                'c' => g.pre(P1, n, 0, ""),
                'd' => g
                    .pre(P1, n, 1, "")
                    .add("[HS] no remediation script for this policy"),
                _ => g.pre(P1, n, 1, "").remediate(P1, n + 1, 0),
            };
            match x {
                'r' => g.post(P1, n + 2, 0, ""),
                'f' => g.post(P1, n + 2, 1, ""),
                _ => g,
            };
            g.wait(1800);
        }
    }

    #[test]
    fn a_remediation_that_is_needed_again_and_again() {
        use crate::assess::Standing::*;
        for (runs, want) in [
            // three cycles need a fourth run that is not compliant again
            ("rrrr", Some((BACK, 3, Active))),
            ("rrr", None),
            ("crrrrr", Some((BACK, 4, Active))),
            // compliant in between: the runs do not follow each other
            ("rrcrrcrr", None),
            // no detection afterwards: the effect is not known, not failed
            ("uuuu", Some((OPEN, 3, Active))),
            ("ruru", Some((OPEN, 3, Active))),
            ("rrrur", Some((BACK, 4, Active))),
            // over
            ("rrrrc", Some((BACK, 3, Resolved))),
            ("uuuucc", Some((OPEN, 3, Resolved))),
            ("rrrrf", Some((BACK, 4, Historical))),
            ("dddd", None),
            ("cccc", None),
            // that one is reported by its own rule
            ("ffff", None),
        ] {
            let mut g = Log::new("healthscripts");
            hourly(&mut g, runs);
            let l = loops(g.events());
            let got: Vec<_> = l.iter().map(|x| (x.0.as_str(), x.1, x.2)).collect();
            assert_eq!(got, want.into_iter().collect::<Vec<_>>(), "{runs}");
            for x in &l {
                assert!(
                    !x.3.contains("fail") || runs.ends_with('f'),
                    "{runs}: {}",
                    x.3
                );
            }
        }
        let mut g = Log::new("healthscripts");
        hourly(&mut g, "rrrr");
        let note = &loops(g.events())[0].3;
        for part in [
            "3 times in a row for a session the log does not name, from 2026-",
            "each time compliant right after it",
            "Exit codes of the last one: detection 1, remediation 0, detection right after it 0, next run 1.",
            "Output of the remediation: \"output 21\". Output of the detection on the next run: \"output 30\".",
        ] {
            assert!(note.contains(part), "{part}: {note}");
        }
    }

    /// Failures that a later good run ends: with its result on another clock the order
    /// is told as open, in both kinds of findings.
    #[test]
    fn a_good_run_on_another_clock() {
        use crate::analyze::Hit;
        type Add = fn(&[crate::rules::Rule], &[Event], &[Remediation], &mut Vec<Hit>);
        let single: Add = crate::analyze::remediation_hits;
        let series: Add = |r, e, l, h| crate::repeats::remediation_hits(r, e, l, false, h);
        let rules = crate::rules::load(None).unwrap();
        for (runs, rule, add) in [
            ("fc", "remediation_failed_before", single),
            ("rrrrc", "remediation_repeated_set_back", series),
        ] {
            let mut g = Log::new("healthscripts");
            hourly(&mut g, runs);
            let mut ev = g.events();
            crate::timeline::resolve_utc(&mut ev, None, &[], &[]);
            let list = build(&ev, &[], &[], &BTreeMap::new());
            let found = |ev: &[Event]| {
                let mut hits = Vec::new();
                add(&rules, ev, &list, &mut hits);
                hits.retain(|h| rules[h.rule].def.detector.as_deref() == Some(rule));
                assert_eq!(hits.len(), 1, "{rule}");
                hits.remove(0)
            };
            let h = found(&ev);
            let good = h.proof.unwrap();
            assert_eq!(h.open_order, [], "{rule}: one file");
            ev[good].file = "Other.log".into();
            assert_eq!(found(&ev).open_order, [], "{rule}: one clock");
            ev[good].tz = crate::model::TzBasis::Explicit;
            let failed = *h.events.last().unwrap();
            assert_eq!(found(&ev).open_order, [(failed, good)], "{rule}");
        }
    }

    #[test]
    fn runs_of_two_users_are_no_series() {
        let user = |n: u32| format!("99999999-aaaa-4bbb-8ccc-00000000000{n}");
        let runs = |who: &[u32]| {
            let mut g = Log::new("healthscripts");
            for n in who {
                g.add(&format!(
                    "[HS] Processing user session 1, userId: {}, userSID: S-1",
                    user(*n)
                ));
                hourly(&mut g, "r");
            }
            loops(g.events())
        };
        assert_eq!(runs(&[1, 1, 1, 1]).len(), 1);
        assert!(runs(&[1, 2, 1, 2, 1, 2]).is_empty());
        // each of them has one of its own, still one finding per remediation
        let l = runs(&[1, 2, 1, 2, 1, 2, 1, 2]);
        assert_eq!((l.len(), l[0].1), (1, 3));
        assert!(
            l[0].3.contains("The same for 1 more session(s)."),
            "{}",
            l[0].3
        );
    }

    /// A script a more exact rule already names is one finding: its error output
    /// goes there as evidence (#68).
    #[test]
    fn error_output_belongs_to_the_finding_of_its_script() {
        let err = format!("At C:\\Windows\\IMECache\\HealthScripts\\{P1}_3\\detect.ps1:16 char:1\n+ }}\n+ ~\nUnexpected token '}}' in expression or statement.\n    + CategoryInfo          : ParserError: (:) [], ParentContainsErrorRecordException\n    + FullyQualifiedErrorId : UnexpectedToken");
        let agent = |a: &mut Log, id: &str, text: &str| {
            a.add(&format!("Adding argument remediationScript with value C:\\Windows\\IMECache\\HealthScripts\\{id}_3\\detect.ps1 to the named argument list."));
            a.add("Powershell exit code is 1");
            a.add(&format!("error from script ={text}"));
        };
        // (rule, subject, count, active, error output taken over)
        let found = |g: &Log, a: &Log| {
            let mut ev = g.events();
            ev.extend(a.events());
            let (rules, ev, hits) = crate::analyze::judged_with_remediations(ev);
            let mut l: Vec<_> = hits
                .iter()
                .filter(|h| {
                    rules[h.rule].def.id.contains("SCRIPT")
                        || rules[h.rule].def.id.contains("REMEDIATION")
                })
                .map(|h| {
                    assert!(h.also.iter().all(|&i| ev[i].source == "agentexecutor"));
                    // said in the finding, next to what it says itself
                    let n = h.also.len();
                    assert_eq!(h.note.contains("AgentExecutor.log has "), n > 0);
                    assert!(n == 0 || !h.note.starts_with("AgentExecutor"), "{}", h.note);
                    (
                        rules[h.rule].def.id.clone(),
                        h.subject.clone().unwrap_or_default(),
                        h.count,
                        h.standing.is_active(),
                        h.also.len(),
                    )
                })
                .collect();
            l.sort();
            l
        };
        let row = |id: &str, subject: &str, n, active, also| {
            (id.to_string(), subject.to_string(), n, active, also)
        };

        // syntax error in P1, plain error output of P2 without a finding of its own
        let mut g = Log::new("healthscripts");
        g.run(P1).pre(P1, 1, 1, &err);
        let mut a = Log::new("agentexecutor");
        agent(&mut a, P1, &err);
        agent(&mut a, P1, &err);
        agent(&mut a, P2, "Get-Item : y");
        assert_eq!(
            found(&g, &a),
            [
                // the count stays the number of runs
                row("REMEDIATION-SCRIPT-ERROR", P1, 1, true, 2),
                row("SCRIPT-STDERR", P2, 1, true, 0),
            ]
        );

        // a remediation that failed
        let mut g = Log::new("healthscripts");
        g.run(P1)
            .pre(P1, 1, 1, "")
            .remediate(P1, 2, 0)
            .post(P1, 3, 1, "");
        let mut a = Log::new("agentexecutor");
        agent(&mut a, P1, "Get-Item : x");
        assert_eq!(found(&g, &a), [row("REMEDIATION-FAILED", P1, 1, true, 1)]);

        // failed before, compliant now: the output of that time is over, too
        let mut g = Log::new("healthscripts");
        g.run(P1).pre(P1, 1, 1, &err);
        g.wait(3600);
        g.run(P1).pre(P1, 2, 0, "");
        let mut a = Log::new("agentexecutor");
        agent(&mut a, P1, &err);
        assert_eq!(
            found(&g, &a),
            [row("REMEDIATION-FAILED-BEFORE", P1, 1, false, 1)]
        );
        // but not output after the good run
        a.wait(7200);
        agent(&mut a, P1, &err);
        assert_eq!(
            found(&g, &a),
            [
                row("REMEDIATION-FAILED-BEFORE", P1, 1, false, 0),
                row("SCRIPT-STDERR", P1, 2, true, 0),
            ]
        );
    }
}
