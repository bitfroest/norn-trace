//! Reconstruction of flows: per Win32/WinGet app (download → install → exit code → detection)
//! and per PowerShell script / remediation. Attribution of lines without an id uses the
//! last id seen on the same thread of the same file.

use crate::attempts::{self, Noted, Signal};
use crate::model::{
    Account, AppAttempt, AppRelation, AttemptState, Elevated, Event, ExecContext, Flow, FlowStep,
    Stage,
};
use crate::users::{self, Owner};
use chrono::{DateTime, Utc};
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, OnceLock};

const G: &str = r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})";

struct Re {
    app_ctx: Regex,
    imecache: Regex,
    hs_policy: Regex,
    ps_policy: Regex,
    ps_start: Regex,
    ps_result: Regex,
    ps_account: Regex,
    ps_line: Regex,
    name_json: Regex,
    name_paren: Regex,
    name_paren2: Regex,
    name_appjson: Regex,
    exec_start: Regex,
    installer_start: Regex,
    installer_session: Regex,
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
    session_start: Regex,
    session_end: Regex,
    subgraph: Regex,
    guid: Regex,
    revision: Regex,
    intent: Regex,
    error_code: Regex,
    agent_step: Regex,
    relation: Regex,
    blocked: Regex,
    targeted: Regex,
    by_rule: Regex,
    requirement: Regex,
    requirement_rule: Regex,
    psadt_exit: Regex,
    psadt_divider: Regex,
    psadt_user: Regex,
    psadt_start: Regex,
    psadt_no_admin: Regex,
    policy: Regex,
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
            ps_start: r(r"(?i)^\[PowerShell\] Processing policy with id\s*=?\s*GUID(?: for user GUID)?"),
            ps_result: r(r"(?i)^\[PowerShell\](?: User Id\s*=\s*GUID,)?.*\bPolicy id\s*=\s*GUID, policy result\s*=\s*(\w+)"),
            ps_account: r(r"(?i)^\[PowerShell\] The policy needs be run as (user|system)\b|^Launch powershell executor in (user|machine|system) session"),
            ps_line: r(r"(?i)^(?:\[PowerShell\]|PowerShell: |Launch powershell executor|Powershell execution is done|\S.*\bagentexecutor\.exe\W+\s*-powershell\b)"),
            name_json: r(r#""Id":"GUID","Name":"([^"]+)""#),
            name_paren: r(r"\(id = GUID, name =? ?([^)]+?)\)"),
            name_paren2: r(r"\(name\s*=\s*'([^']+)',\s*id\s*=\s*'GUID'\)"),
            name_appjson: r(r#""ApplicationId":"GUID"[^}]{0,200}?"ApplicationName":"([^"]+)""#),
            exec_start: r(r"Handler invoked with execution type: (\w+) for policy with id: GUID"),
            installer_start: r(r"(?i)^\[Win32App\] (Launch Win32AppInstaller|Create installer process successfully)"),
            installer_session: r(r"(?i)^\[Win32App\] Launch Win32AppInstaller(?: in (machine|system|user) session)?"),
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
            policy: r(r#""Id":"GUID","Name":"[^"]*","Version":(\d+),"Intent":(\d+)"#),
            agent_start: r(r"Agent Started in OnStart|Agent StartWork"),
            session_start: r(r"\bProcessing user session \d+, userId: GUID"),
            session_end: r(r"\bCompleted user session \d+"),
            subgraph: r(r"\[V3Processor\] Processing subgraph with app ids: "),
            guid: r("GUID"),
            revision: r(r"Handler invoked (?:with execution type: \w+ )?for policy with id: GUID and version: (\d+)|(?i:IMECache\\+GUID)_(\d+)"),
            intent: r(r"===Step=== InstallBehavior \w+, Intent (\d+)"),
            error_code: r(r#""EnforcementErrorCode":\{"OldValue":[^,]*,"NewValue":(-?\d+)|Set EnforcementStateMessage\.ErrorCode (-?\d+)"#),
            relation: r(r#"\{"Action":(\d+),"AppId":"GUID","ChildId":"GUID","Type":(\d+)"#),
            blocked: r(r"^\[Win32App\]\[ActionProcessor\] (?:App with id: GUID to \w+ is (blocked) on dependency app with id: GUID|Marking app with id: GUID as executed\b.*? since child dependency app with id: GUID has (failed))"),
            agent_step: r(r"^\[Win32App\] ===Step=== (.+)"),
            targeted: r(r"\[Win32App\] ExecManager: processing targeted app \(.*\bid='GUID'\)(?: with intent=(\d+))?|===Step=== Start to \w+ app GUID"),
            by_rule: r(r"^\[Win32App\] Completed detectionManager (\w+), applicationDetectedByCurrentRule: (True|False)"),
            requirement: r(r"^\[Win32App\] (?:applicationRequirementMetadata[. ])?(\w+)\b.*?applicability: (\w+?)(?:Build: |\W|$)"),
            requirement_rule: r(r"^\[Win32App\] Checked ([\w ]+?)(?: exitCode| result)?[:,].*\bresult of requirementMet: False"),
            psadt_exit: r(r"(?i)\b(?:installation|uninstallation|repair|install|uninstall)\s+(?:failed|completed)(?:\s+in\s+\[[\d.,]+\]\s+seconds)?\s+with exit code \[(-?\d+)\]"),
            // stars in 3.x, dashes in 4.1
            psadt_divider: r(r"(?:^|\s)(?:\*{20,}|-{20,})\s*$"),
            // 3.x and 4.x; "The active logged on user is" names somebody else
            psadt_user: r(r"\bCurrent User is \[([^\]]+)\]"),
            // "[Vendor_App_1.0_x64_EN_01] setup started." (3.x), "install started." (4.x)
            psadt_start: r(r"(?i)\[([^\[\]\r\n]+)\] (?:setup|install|uninstall|repair) started\."),
            psadt_no_admin: r(r"so as to require Administrator rights for the toolkit to function|the current user is not an Administrator, or PowerShell is not elevated"),
        }
    })
}

/// Who ran what a line is about, as far as its attempt or run says so.
#[derive(Debug, Clone, Default)]
pub struct Accounts {
    list: Vec<ExecContext>,
    /// Index into `list` per event.
    of: BTreeMap<usize, usize>,
}

impl Accounts {
    pub fn get(&self, event: usize) -> Option<&ExecContext> {
        self.of.get(&event).and_then(|i| self.list.get(*i))
    }
    fn open(&mut self) -> usize {
        self.list.push(ExecContext::default());
        self.list.len() - 1
    }
    /// The lines of remediation runs.
    pub fn add_remediations(&mut self, list: &[crate::remediations::Remediation]) {
        for x in list.iter().flat_map(|r| &r.run_list) {
            let i = self.list.len();
            self.list.push(x.execution.clone());
            self.of.extend(x.lines.iter().map(|e| (*e, i)));
        }
    }
}

/// Run of a platform script in one thread, up to its result.
struct ScriptRun {
    device: u32,
    /// Index into `Accounts::list`.
    account: usize,
    /// None when the run began in another thread.
    policy: Option<String>,
    /// The user it is for.
    user_id: Option<String>,
    /// The lines with its account and its exit code.
    lines: Vec<usize>,
    exit: Option<(usize, String)>,
    /// Another run waited for its account when this one got it: only the own
    /// result tells whose line it was.
    doubtful: bool,
}

impl ScriptRun {
    fn new(accounts: &mut Accounts, device: u32) -> Self {
        ScriptRun {
            device,
            account: accounts.open(),
            policy: None,
            user_id: None,
            lines: Vec::new(),
            exit: None,
            doubtful: false,
        }
    }

    /// The run is over without its result.
    fn cut_off(&self, flows: &mut BTreeMap<String, Flow>) {
        if self.doubtful {
            self.take_back(flows);
        }
    }

    /// The run is of another script than the one that began in its thread: that
    /// one gets back what these lines said.
    fn take_back(&self, flows: &mut BTreeMap<String, Flow>) {
        let Some(f) = self.policy.as_ref().and_then(|p| flows.get_mut(p)) else {
            return;
        };
        f.steps.retain(|s| !self.lines.contains(&s.event));
        let evidence = f.execution.as_ref().and_then(|x| x.evidence);
        if evidence.is_some_and(|i| self.lines.contains(&i)) {
            f.execution = Some(ExecContext::default());
        }
    }
}

/// Reading position in the log of a package (PSAppDeployToolkit), one per
/// process: the thread field holds the process id, and two installations can
/// write to one file at the same time.
#[derive(Default)]
struct PackageLog {
    /// Index into `Accounts::list`.
    session: Option<usize>,
    /// The line before was a divider.
    divider: bool,
    /// The lines since a single divider: they belong to a new session if one
    /// names its account.
    since: Option<Vec<usize>>,
}

impl PackageLog {
    /// Follow the sessions of the file. A session names its account some lines
    /// after its start, and one file can hold several. 3.x starts with two
    /// dividers, 4.x with one; both end with one.
    fn read(&mut self, e: &Event, accounts: &mut Accounts) -> Option<usize> {
        let (r, m) = (re(), e.first_line());
        if r.psadt_divider.is_match(m) {
            if self.divider {
                self.session = Some(accounts.open());
                self.since = None;
            } else {
                self.since = Some(Vec::new());
            }
            self.divider = true;
            return self.session;
        }
        self.divider = false;
        if let Some(c) = r.psadt_user.captures(m) {
            let since = self.since.take();
            let open = self
                .session
                .filter(|i| since.is_none() && accounts.list[*i].evidence.is_none());
            let i = open.unwrap_or_else(|| accounts.open());
            let lines = since.into_iter().flatten();
            accounts.of.extend(lines.map(|x| (x, i)));
            accounts.list[i] = ExecContext::of_account(&c[1], e.idx);
            self.session = Some(i);
        }
        if let Some(i) = self.session {
            accounts.of.insert(e.idx, i);
            let x = &mut accounts.list[i];
            if x.account == Account::User && r.psadt_no_admin.is_match(m) {
                x.elevated = Elevated::No;
            }
        }
        if let Some(v) = &mut self.since {
            v.push(e.idx);
        }
        self.session
    }
}

/// An attempt of an app that is still going on.
struct Attempt {
    account: usize,
    /// its installer was started
    launched: bool,
}

pub struct FlowResult {
    pub flows: Vec<Flow>,
    /// Flow id per event index (attribution).
    pub subject: Vec<Option<String>>,
    /// Who ran it, for the lines of an app attempt.
    pub accounts: Accounts,
    /// Names found for GUIDs.
    pub names: BTreeMap<String, String>,
    /// Event indexes of IME agent starts.
    pub agent_starts: Vec<usize>,
}

pub(crate) fn is_app_source(src: &str) -> bool {
    matches!(
        src,
        "appworkload" | "intunemanagementextension" | "appactionprocessor"
    )
}

/// Checks of an agent that writes no handler lines (before AppWorkload.log):
/// `===Step===` lines begin them, the lines below have one result per rule.
#[derive(Default)]
struct OldCheck {
    id: String,
    /// "detection" or "applicability"; none between the checks.
    kind: Option<&'static str>,
    /// Result so far and its last line. Every rule has to be met.
    result: Option<(bool, usize)>,
}

fn not_met(what: Option<String>) -> String {
    what.map(|w| format!("not met: {w}")).unwrap_or_default()
}

/// The requirement a line of the agent reports: its name and whether it is met.
fn requirement(m: &str) -> Option<(String, bool)> {
    let r = re();
    if let Some(c) = r.requirement_rule.captures(m) {
        return Some((format!("requirement rule: {}", &c[1]), false));
    }
    let c = r.requirement.captures(m)?;
    let name = match &c[1] {
        "expected" => "client version",
        x => x,
    };
    Some((name.to_string(), &c[2] == "Applicable"))
}

/// Lines of one log and of its rotated files stand under one name: the device, whose
/// files can have the paths of another one, the folder and the source.
fn log_of(e: &Event) -> String {
    let dir = e.file.rsplit_once(['/', '\\']).map_or("", |(d, _)| d);
    format!("{}/{dir}/{}", e.device, e.source)
}

/// `local_only`: no source states a time zone (see [`Event::time_text`]).
pub fn build(events: &[Event], local_only: bool) -> FlowResult {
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

    // last assignment per device and app: revision, intent, time
    let mut assigned: HashMap<(u32, String), Stage> = HashMap::new();
    let mut relations: HashMap<(u32, String), Vec<AppRelation>> = HashMap::new();
    for e in events
        .iter()
        .filter(|e| is_app_source(&e.source) && e.message.starts_with("Get policies = ["))
    {
        for c in r.policy.captures_iter(&e.message) {
            let app = (e.device, c[1].to_lowercase());
            relations.remove(&app);
            assigned.insert(
                app,
                Stage {
                    name: "Assignment".into(),
                    state: format!("{} (revision {})", intent_text(&c[3]), &c[2]),
                    time: e.time_text(local_only),
                },
            );
        }
        for c in r.relation.captures_iter(&e.message) {
            let x = relation(&c[4], &c[1], c[3].to_lowercase(), &names);
            let list = relations
                .entry((e.device, c[2].to_lowercase()))
                .or_default();
            if !list.contains(&x) {
                list.push(x);
            }
        }
    }

    // each device has flows of its own
    let mut on_devices: BTreeMap<u32, BTreeMap<String, Flow>> = BTreeMap::new();
    let mut subject: Vec<Option<String>> = vec![None; events.len()];
    let mut ctx: HashMap<(String, String), String> = HashMap::new();
    let mut agent_starts = Vec::new();
    let mut accounts = Accounts::default();
    // per device and app
    let mut attempts: HashMap<(u32, String), Attempt> = HashMap::new();
    // PSADT logs: the IMECache folder in the log names the app
    let mut psadt_app: HashMap<(u32, &str), String> = HashMap::new();
    for e in events.iter().filter(|e| e.source == "psadt") {
        let file = (e.device, e.file.as_str());
        if psadt_app.contains_key(&file) {
            continue;
        }
        if let Some(c) = r.imecache.captures(&e.message) {
            psadt_app.insert(file, c[1].to_lowercase());
        }
    }

    let mut packages: HashMap<Process, PackageLog> = HashMap::new();
    // the run of a platform script per thread
    let mut scripts: HashMap<(String, String), ScriptRun> = HashMap::new();
    // what the lines say about the attempts, per app
    let mut noted: BTreeMap<String, Vec<Noted>> = BTreeMap::new();
    // the session the agent works for, per thread
    let mut sessions: HashMap<(String, String), Arc<str>> = HashMap::new();
    // the same per line of an app
    let mut lines: HashMap<String, BTreeMap<usize, Arc<str>>> = HashMap::new();
    let mut old: HashMap<(String, String), OldCheck> = HashMap::new();
    // the requirement that was not met, per thread, until the check ends
    let mut unmet: HashMap<(String, String), String> = HashMap::new();

    for e in events {
        let m = e.first_line();
        let full = e.message.as_str();
        let flows = on_devices.entry(e.device).or_default();
        if e.source == "intunemanagementextension" && r.agent_start.is_match(full) {
            agent_starts.push(e.idx);
            // on this device
            let device = format!("{}/", e.device);
            let other = |k: &(String, String)| !k.0.starts_with(&device);
            attempts.retain(|k, _| k.0 != e.device);
            // the numbers of the threads are given anew
            ctx.retain(|k, _| other(k));
            scripts.retain(|k, run| {
                let keep = other(k);
                if !keep {
                    run.cut_off(flows);
                }
                keep
            });
            sessions.retain(|k, _| other(k));
            old.retain(|k, _| other(k));
            unmet.retain(|k, _| other(k));
        }
        let key = (log_of(e), e.thread.clone());
        let src = e.source.as_str();
        let is_hs = src == "healthscripts";
        let is_ime = src == "intunemanagementextension";
        if src == "psadt" {
            let log = packages.entry(process(e)).or_default();
            let session = log.read(e, &mut accounts).map(|i| &accounts.list[i]);
            if let Some(id) = psadt_app.get(&(e.device, e.file.as_str())).cloned() {
                subject[e.idx] = Some(id.clone());
                if let Some(c) = r.psadt_exit.captures(m) {
                    step(flows, &id, "win32", e, "psadt-exit", &c[1], "");
                    let what = c[0].to_lowercase();
                    let action = match what.split_whitespace().next() {
                        Some("uninstallation" | "uninstall") => "Uninstall",
                        Some("installation" | "install") => "Install",
                        _ => "",
                    };
                    noted.entry(id.clone()).or_default().push(Noted {
                        event: e.idx,
                        user: None,
                        package: true,
                        signal: Signal::Step("psadt-exit".into(), c[1].into(), action.into()),
                    });
                    ran(flows, &id, None);
                }
                if let (Some(f), Some(x)) = (flows.get_mut(&id), session) {
                    package_account(f, x, events);
                }
            }
            continue;
        }

        // --- remediation / scripts
        if is_hs {
            if let Some(c) = r.hs_policy.captures(m) {
                let id = c[1].to_lowercase();
                ctx.insert(key.clone(), id.clone());
                step(flows, &id, "remediation", e, "start", "", "");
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
                step(flows, &id, "remediation", e, "detect-exit", &c[1], "");
            } else if let Some(c) = r.hs_pre.captures(m) {
                let ok = &c[2] == "True";
                step(
                    flows,
                    &id,
                    "remediation",
                    e,
                    "pre-detect",
                    if ok { "compliant" } else { "not compliant" },
                    "",
                );
            } else if let Some(c) = r.hs_rem_exit.captures(m) {
                step(flows, &id, "remediation", e, "remediate-exit", &c[1], "");
            } else if let Some(c) = r.hs_post.captures(m) {
                let ok = &c[2] == "True";
                step(
                    flows,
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
            if let Some(c) = r.ps_start.captures(m) {
                let run = ScriptRun {
                    policy: Some(c[1].to_lowercase()),
                    user_id: c.get(2).map(|u| u.as_str().to_lowercase()),
                    ..ScriptRun::new(&mut accounts, e.device)
                };
                if let Some(before) = scripts.insert(key.clone(), run) {
                    before.cut_off(flows);
                }
            }
            let named = r.ps_account.captures(m);
            // the run may go on in another thread than the one of its start: this
            // line opens it there, its result says which script it was
            if named.as_ref().is_some_and(|c| c.get(1).is_some()) {
                let open = scripts.get(&key);
                if open.is_none_or(|run| accounts.list[run.account].evidence.is_some()) {
                    let run = ScriptRun::new(&mut accounts, e.device);
                    if let Some(before) = scripts.insert(key.clone(), run) {
                        before.cut_off(flows);
                    }
                }
            }
            let waiting = named.is_some()
                && scripts.iter().any(|(k, run)| {
                    k.0 == key.0
                        && *k != key
                        && run.policy.is_some()
                        && accounts.list[run.account].evidence.is_none()
                });
            if let Some(run) = scripts.get_mut(&key).filter(|_| r.ps_line.is_match(m)) {
                accounts.of.insert(e.idx, run.account);
                if let Some(c) = named {
                    run.lines.push(e.idx);
                    subject[e.idx].clone_from(&run.policy);
                    let x = &mut accounts.list[run.account];
                    // the decision and the start say the same: the first one stands
                    if x.evidence.is_none() {
                        run.doubtful = waiting;
                        let named = c.get(1).or(c.get(2)).map_or("", |a| a.as_str());
                        *x = ExecContext::named(&named.to_lowercase(), Some(e.idx));
                        if x.account == Account::User {
                            x.user_id.clone_from(&run.user_id);
                        }
                        if let Some(f) = run.policy.as_ref().and_then(|id| flows.get_mut(id)) {
                            if f.kind == "script" {
                                f.execution = Some(x.clone());
                            }
                        }
                    }
                    continue;
                }
                if let Some(c) = r.ps_exit.captures(m) {
                    run.lines.push(e.idx);
                    run.exit = Some((e.idx, c[1].to_string()));
                    if run.policy.is_none() {
                        continue; // until the result names the script
                    }
                }
            }
            if let Some(c) = r.ps_result.captures(m) {
                let user_id = c.get(1).map(|u| u.as_str().to_lowercase());
                let id = c[2].to_lowercase();
                subject[e.idx] = Some(id.clone());
                let run = scripts.remove(&key);
                // the start in another thread belongs to this run
                let same = |s: &ScriptRun| {
                    s.policy.as_ref() == Some(&id)
                        && (s.user_id.is_none() || user_id.is_none() || s.user_id == user_id)
                };
                let mut begun = None;
                if !run.as_ref().is_some_and(same) {
                    let other = scripts.iter_mut().filter(|(k, s)| k.0 == key.0 && same(s));
                    if let Some((k, s)) = other.max_by_key(|(_, s)| s.account) {
                        if s.lines.is_empty() {
                            begun = Some((k.clone(), s.account));
                        } else {
                            // that thread is at the run of another script
                            s.take_back(flows);
                            s.policy = None;
                        }
                    }
                }
                let begun = begun.map(|(k, account)| {
                    scripts.remove(&k);
                    account
                });
                let is_script = flows.get(&id).is_none_or(|f| f.kind == "script");
                let moved = run.filter(|run| run.policy.as_ref() != Some(&id));
                if let Some(run) = &moved {
                    run.take_back(flows);
                    for line in &run.lines {
                        subject[*line] = Some(id.clone());
                    }
                    let x = &mut accounts.list[run.account];
                    x.user_id = user_id.filter(|_| x.account == Account::User);
                    if let (Some((at, code)), true) = (&run.exit, is_script) {
                        step(flows, &id, "script", &events[*at], "exit", code, "");
                    }
                }
                if is_script {
                    step(flows, &id, "script", e, "result", &c[3], "");
                    ran(flows, &id, None);
                }
                if let Some(run) = moved {
                    let x = accounts.list[run.account].clone();
                    if x.evidence.is_some() {
                        if is_script {
                            ran(flows, &id, Some(x.clone()));
                        }
                        let begun = begun.map(|i| &mut accounts.list[i]);
                        if let Some(b) = begun.filter(|b| b.evidence.is_none()) {
                            *b = x;
                        }
                    }
                }
                continue;
            }
            if let Some(c) = r.ps_policy.captures(m) {
                let id = c[1].to_lowercase();
                ctx.insert(key.clone(), id.clone());
                subject[e.idx] = Some(id.clone());
                // any other line about the script is no new run
                let start = r.ps_start.is_match(m);
                let known = flows.get(&id).map(|f| f.kind == "script");
                if known.is_none() || known == Some(true) && start {
                    step(flows, &id, "script", e, "start", "", "");
                    ran(flows, &id, Some(ExecContext::default()));
                }
                continue;
            }
            if let Some(c) = r.ps_exit.captures(m) {
                if let Some(id) = ctx.get(&key).cloned() {
                    if flows.get(&id).is_some_and(|f| f.kind == "script") {
                        subject[e.idx] = Some(id.clone());
                        step(flows, &id, "script", e, "exit", &c[1], "");
                    }
                }
                continue;
            }
        }
        if !is_app_source(src) {
            continue;
        }

        if let Some(c) = r.session_start.captures(m) {
            sessions.insert(key.clone(), session_text(&c[1]).into());
        } else if r.session_end.is_match(m) {
            sessions.remove(&key);
        }
        let user = sessions.get(&key).cloned();
        let mut note_at = |event: usize, id: &str, signal: Signal| {
            noted.entry(id.to_string()).or_default().push(Noted {
                event,
                user: user.as_deref().map(str::to_string),
                package: false,
                signal,
            })
        };
        if let Some(x) = r.subgraph.find(m) {
            for g in r.guid.find_iter(&m[x.end()..]) {
                note_at(e.idx, &g.as_str().to_lowercase(), Signal::Processing);
            }
            unmet.remove(&key);
            continue;
        }
        let targeted = r.targeted.captures(m);
        let new_step = r.agent_step.captures(m);
        if targeted.is_some() || new_step.is_some() {
            // the check before this line is over
            if let Some(o) = old.get_mut(&key) {
                let result = o.result.take();
                if let (Some(kind), Some((ok, at))) = (o.kind.take(), result) {
                    let (status, detail) = match (kind, ok) {
                        ("detection", true) => ("Detected", String::new()),
                        ("detection", false) => ("NotDetected", String::new()),
                        (_, true) => ("Applicable", String::new()),
                        _ => ("NotApplicable", not_met(unmet.remove(&key))),
                    };
                    step(flows, &o.id, "win32", &events[at], kind, status, &detail);
                    let s = Signal::Step(kind.into(), status.into(), detail);
                    note_at(at, &o.id, s);
                }
            }
        }
        if let Some(c) = &targeted {
            if let Some(g) = c.get(1).or(c.get(3)) {
                let id = g.as_str().to_lowercase();
                if old.get(&key).is_none_or(|o| o.id != id) {
                    note_at(e.idx, &id, Signal::Processing);
                }
                ctx.insert(key.clone(), id.clone());
                let o = OldCheck {
                    id,
                    ..Default::default()
                };
                old.insert(key.clone(), o);
            }
        }
        if let (Some(c), Some(o)) = (&new_step, old.get_mut(&key)) {
            let what = c[1].to_lowercase();
            o.kind = match () {
                _ if what.starts_with("skip") => None,
                _ if what.contains("detection") => Some("detection"),
                _ if what.contains("applicability") => Some("applicability"),
                // the extended rules belong to the applicability
                _ if what.contains("requirement") => Some("applicability"),
                _ => None,
            };
        }
        if let Some((name, met)) = requirement(m) {
            if !met {
                unmet.entry(key.clone()).or_insert(name);
            }
            if let Some(o) = old.get_mut(&key) {
                if o.kind == Some("applicability") {
                    let ok = o.result.is_none_or(|x| x.0) && met;
                    o.result = Some((ok, e.idx));
                }
            }
        }
        if let (Some(c), Some(o)) = (r.by_rule.captures(m), old.get_mut(&key)) {
            if o.kind == Some("detection") {
                let ok = o.result.is_none_or(|x| x.0) && &c[2] == "True";
                o.result = Some((ok, e.idx));
            }
        }
        let mut note = |id: &str, signal: Signal| note_at(e.idx, id, signal);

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
        if let Some(u) = &user {
            lines
                .entry(id.clone())
                .or_default()
                .insert(e.idx, u.clone());
        }
        if let Some(c) = r.revision.captures(m) {
            if let Some(v) = c.get(2).or(c.get(4)) {
                note(&id, Signal::Revision(v.as_str().into()));
            }
        }
        match r.intent.captures(m).as_ref().map(|c| &c[1]) {
            Some("3") => note(&id, Signal::Action("Install")),
            Some("4") => note(&id, Signal::Action("Uninstall")),
            _ => {}
        }
        let before = flows.get(&id).map_or(0, |f| f.steps.len());
        if r.winget.is_match(m) {
            flows
                .entry(id.clone())
                .or_insert_with(|| new_flow(&id, "winget"))
                .kind = "winget".into();
        }
        // An attempt goes from the start of the execution (or the launch, if
        // the log begins later) to its result. Lines before and after it do
        // not say who ran them. One that was cut off ends with the next check
        // or download of the app, or the next start of the agent.
        let launch = r.installer_session.captures(m);
        let here = (e.device, id.clone());
        let start = r.exec_start.is_match(m);
        if start || launch.is_some() && attempts.get(&here).is_none_or(|a| a.launched) {
            let account = accounts.open();
            attempts.insert(
                here.clone(),
                Attempt {
                    account,
                    launched: false,
                },
            );
        }
        if [&r.detection, &r.applicability, &r.download_start]
            .iter()
            .any(|x| x.is_match(m))
        {
            attempts.remove(&here);
        }
        if let Some(a) = attempts.get_mut(&here) {
            accounts.of.insert(e.idx, a.account);
            if let Some(c) = &launch {
                a.launched = true;
                if let Some(s) = c.get(1) {
                    accounts.list[a.account] = ExecContext::named(s.as_str(), Some(e.idx));
                }
            }
        }
        if r.exec_result.is_match(m) {
            attempts.remove(&here);
        }
        if let Some(c) = r.exec_start.captures(m) {
            step(flows, &id, "win32", e, "execute-start", &c[1], "");
            ran(flows, &id, Some(ExecContext::default()));
        } else if r.installer_start.is_match(m) {
            // "Create installer process" follows the launch and names nothing
            let session = launch.as_ref().and_then(|c| c.get(1)).map(|c| c.as_str());
            let detail = session.map(|s| format!("{} session", s.to_lowercase()));
            step(
                flows,
                &id,
                "win32",
                e,
                "installer-start",
                "",
                detail.as_deref().unwrap_or(""),
            );
            ran(
                flows,
                &id,
                launch.as_ref().map(|_| match session {
                    Some(s) => ExecContext::named(s, Some(e.idx)),
                    None => ExecContext::default(),
                }),
            );
        } else if r.installer_done.is_match(m) {
            step(flows, &id, "win32", e, "installer-done", "", "");
        } else if let Some(c) = r.exit_code.captures(m) {
            step(flows, &id, "win32", e, "exit-code", &c[1], "");
            if let Some(f) = flows.get_mut(&id) {
                f.last_exit_code = c[1].parse().ok();
            }
        } else if let Some(c) = r.exit_mapping.captures(m) {
            step(flows, &id, "win32", e, "exit-mapping", &c[1], "");
        } else if let Some(c) = r.no_mapping.captures(m) {
            step(
                flows,
                &id,
                "win32",
                e,
                "exit-mapping",
                "no mapping",
                &format!("{} (Exit {})", &c[1], &c[2]),
            );
        } else if let Some(c) = r.detection.captures(m) {
            step(flows, &id, "win32", e, "detection", &c[3], &c[2]);
        } else if let Some(c) = r.applicability.captures(m) {
            let detail = match (&c[3], unmet.remove(&key)) {
                ("Applicable", _) | (_, None) => c[2].to_string(),
                (_, what) => format!("{}; {}", &c[2], not_met(what)),
            };
            step(flows, &id, "win32", e, "applicability", &c[3], &detail);
        } else if r.download_start.is_match(m) {
            step(flows, &id, "win32", e, "download-start", "", "");
        } else if r.hash_fail.is_match(m) {
            step(flows, &id, "win32", e, "hash", "failed", "");
        } else if r.hash_ok.is_match(m) {
            step(flows, &id, "win32", e, "hash", "ok", "");
        } else if r.download_ok.is_match(m) {
            step(flows, &id, "win32", e, "download-ok", "", "");
        } else if let Some(c) = r.download_handler.captures(m) {
            step(flows, &id, "win32", e, "download", &c[1], "");
        } else if let Some(c) = r.exec_result.captures(m) {
            step(flows, &id, "win32", e, "execute-result", &c[1], "");
        } else if let Some(c) = r.blocked.captures(m) {
            // (app, state, dependency) of the one or the other line
            let i = if c.get(1).is_some() { 2 } else { 4 };
            let (what, by) = match i {
                2 => (&c[2], &c[3]),
                _ => (&c[6], &c[5]),
            };
            let by = format!("by app {}", by.to_lowercase());
            step(flows, &id, "win32", e, "dependency", what, &by);
        } else if let Some(c) = r.state_delta.captures(m) {
            step(
                flows,
                &id,
                "win32",
                e,
                "state",
                &c[4],
                &format!("{}: {} → {}", &c[1], &c[3], &c[4]),
            );
        }
        if let Some(s) = flows.get(&id).and_then(|f| f.steps.get(before)) {
            let status = match launch.is_some() {
                true => "launch".to_string(),
                false => s.status.clone(),
            };
            note(&id, Signal::Step(s.kind.clone(), status, s.detail.clone()));
        }
        if let Some(c) = r.error_code.captures(m) {
            let code = c.get(1).or(c.get(2));
            if let Some(v) = code.and_then(|v| v.as_str().parse::<i64>().ok()) {
                note(&id, Signal::Error(v as i32 as u32));
            }
        }
    }
    for run in scripts.values() {
        if let Some(flows) = on_devices.get_mut(&run.device) {
            run.cut_off(flows);
        }
    }

    let of = |event: usize| events.get(event).map_or(0, |e| e.device);
    let several = events.iter().any(|e| e.device != events[0].device);
    // the steps by time, users apart, and how it ended
    let read = |f: &mut Flow, lines: Option<BTreeMap<usize, Arc<str>>>| {
        if let Some(of_users) = lines.filter(|_| is_app(f)) {
            users::split(f, of_users);
        }
        dedupe_steps(f);
        for s in f.steps.iter_mut() {
            s.time = events.get(s.event).and_then(|e| e.time_text(local_only));
        }
        f.outcome = outcome(f);
    };
    let mut apps: BTreeMap<String, BTreeMap<u32, Flow>> = BTreeMap::new();
    for (device, flows) in on_devices {
        for (id, mut f) in flows {
            f.device = device;
            apps.entry(id).or_default().insert(device, f);
        }
    }
    let mut out: Vec<Flow> = Vec::with_capacity(apps.len());
    for (id, mut each) in apps {
        let mut attempts = Vec::new();
        if let Some(list) = noted.get_mut(&id).filter(|_| each.values().any(is_app)) {
            list.extend(agent_starts.iter().map(|i| Noted {
                event: *i,
                user: None,
                package: false,
                signal: Signal::AgentStart,
            }));
            list.sort_by_key(|n| n.event);
            attempts = attempts::build(list, events, local_only, &|e| accounts.get(e).cloned());
        }
        let name = names.get(&id).cloned();
        let lines = lines.remove(&id);
        for (&device, f) in each.iter_mut() {
            f.attempts = match several {
                true => (attempts.iter().filter(|a| a.device == device).cloned()).collect(),
                false => std::mem::take(&mut attempts),
            };
            f.name.clone_from(&name);
            let mut own = lines.clone();
            own.iter_mut()
                .for_each(|l| l.retain(|i, _| of(*i) == device));
            read(f, own);
            if is_app(f) {
                f.still_failed = users::still_failed(f, &|i| events[i].time_text(local_only));
                let app = (device, id.clone());
                f.relations = relations.remove(&app).unwrap_or_default();
                history(f, assigned.get(&app), &names);
            }
        }
        if !several {
            out.extend(each.into_values());
            continue;
        }
        // all devices in one, for what asks by app; the lists show each of them
        let kind = each.values().map(|f| &f.kind);
        let kind = kind.max_by_key(|k| (*k != "script", *k == "winget"));
        let mut f = new_flow(&id, kind.map_or("", |k| k));
        f.steps = each.values().flat_map(|x| x.steps.clone()).collect();
        f.steps.sort_by_key(|s| s.event);
        f.attempts = attempts;
        f.name = name;
        read(&mut f, lines);
        f.devices = each;
        out.push(f);
    }
    out.retain(|f| !f.steps.is_empty());
    crate::installs::assign_msi_logs(events, &out, &mut subject);
    out.sort_by_key(|f| (outcome_rank(&f.outcome), std::cmp::Reverse(f.steps.len())));
    FlowResult {
        flows: out,
        subject,
        accounts,
        names,
        agent_starts,
    }
}

/// User of a session of the agent; the zero GUID is the device.
pub(crate) fn session_text(user: &str) -> String {
    match user.bytes().all(|b| b == b'0' || b == b'-') {
        true => "device".into(),
        false => format!("user {}", user.to_lowercase()),
    }
}

fn guid_in(re: &Regex, m: &str) -> Option<String> {
    re.captures(m).map(|c| c[1].to_lowercase())
}

pub(crate) fn new_flow(id: &str, kind: &str) -> Flow {
    Flow {
        id: id.to_string(),
        name: None,
        hint: None,
        kind: kind.to_string(),
        outcome: String::new(),
        standing: None,
        last_failed: None,
        last_exit_code: None,
        execution: None,
        history: Vec::new(),
        attempts: Vec::new(),
        relations: Vec::new(),
        still_failed: Vec::new(),
        users: Default::default(),
        devices: Default::default(),
        device: 0,
        device_name: String::new(),
        earlier: String::new(),
        steps: Vec::new(),
    }
}

/// What the logs of the packages (PSAppDeployToolkit) call their apps, per app
/// id; the newest log wins. A log can hold the sessions of several apps: the
/// name counts from the start of a session to its exit code.
pub fn package_names(events: &[Event]) -> BTreeMap<String, String> {
    package_sessions(events).0
}

/// The name of the package per event with the exit code of a session.
pub fn package_runs(events: &[Event]) -> BTreeMap<usize, String> {
    package_sessions(events).1
}

/// A process that writes a log of a package: device, file, process.
pub(crate) type Process<'a> = (u32, &'a str, &'a str);

pub(crate) fn process(e: &Event) -> Process<'_> {
    (e.device, &e.file, &e.thread)
}

/// Per line with the exit code of a package the line its session begins with.
pub(crate) fn package_starts(events: &[Event]) -> HashMap<usize, usize> {
    let r = re();
    // file and process -> first line, and whether the start itself was seen
    let mut open: HashMap<Process, (usize, bool)> = HashMap::new();
    let mut out = HashMap::new();
    for e in events.iter().filter(|e| e.source == "psadt") {
        let key = process(e);
        if r.psadt_exit.is_match(e.first_line()) {
            out.extend(open.remove(&key).map(|(start, _)| (e.idx, start)));
        } else if r.psadt_start.is_match(&e.message) {
            let start = open.get(&key).filter(|(_, seen)| !seen);
            open.insert(key, (start.map_or(e.idx, |s| s.0), true));
        } else if r.psadt_divider.is_match(e.first_line()) {
            open.insert(key, (e.idx, false));
        }
    }
    out
}

/// The apps whose package folder a text names.
pub(crate) fn package_folders(text: &str) -> Vec<String> {
    // cheap test first: the logs of the Windows Installer are long
    if !text.contains("IMECache") && !text.contains("imecache") {
        return Vec::new();
    }
    let all = re().imecache.captures_iter(text);
    all.map(|c| c[1].to_lowercase()).collect()
}

/// The user a line of a package log names as the one it runs as.
pub(crate) fn package_user(e: &Event) -> Option<String> {
    let c = re().psadt_user.captures(e.first_line())?;
    Some(c[1].to_lowercase())
}

fn package_sessions(events: &[Event]) -> (BTreeMap<String, String>, BTreeMap<usize, String>) {
    #[derive(Default)]
    struct Session {
        name: Option<String>,
        app: Option<String>,
    }
    let r = re();
    let mut open: HashMap<Process, Session> = HashMap::new();
    let mut out = BTreeMap::new();
    let mut runs = BTreeMap::new();
    for e in events.iter().filter(|e| e.source == "psadt") {
        let key = process(e);
        let s = open.entry(key).or_default();
        if let Some(c) = r.psadt_start.captures(&e.message) {
            let lower = c[1].to_ascii_lowercase();
            // the toolkit called without the data of an app
            let own = ["psappdeploytoolkit", "ps_appdeploytoolkit"];
            // lines before the start belong to it if no session was open
            if s.name.is_some() {
                s.app = None;
            }
            s.name = Some(c[1].trim().to_string())
                .filter(|n| !n.is_empty() && !own.iter().any(|o| lower.starts_with(o)));
        } else if r.psadt_exit.is_match(&e.message) {
            if let Some(n) = s.name.take() {
                runs.insert(e.idx, n);
            }
            *s = Session::default();
        }
        // the first folder is its own; a later one can be of another app
        if let Some(c) = r.imecache.captures(&e.message) {
            s.app.get_or_insert_with(|| c[1].to_lowercase());
        }
        if let (Some(n), Some(app)) = (&s.name, &s.app) {
            out.insert(app.clone(), n.clone());
        }
    }
    (out, runs)
}

fn is_app(f: &Flow) -> bool {
    matches!(f.kind.as_str(), "win32" | "winget")
}

/// `Intent` of an IME policy; other values stay as they are.
fn intent_text(v: &str) -> String {
    match v {
        "1" => "Available".into(),
        "3" => "Required".into(),
        "4" => "Uninstall".into(),
        _ => format!("intent {v}"),
    }
}

pub(crate) fn exit_ok(code: &str) -> bool {
    matches!(code, "0" | "3010" | "1641")
}

/// Whether the exit line of the toolkit is about a removal: a package can remove
/// another version first, with a line of its own.
pub(crate) fn package_removal(e: &Event) -> bool {
    let line = re().psadt_exit.find(e.first_line());
    line.is_some_and(|m| m.as_str().to_lowercase().starts_with("uninstall"))
}

/// Step in words, for notes.
pub fn step_text(s: &FlowStep) -> String {
    match s.kind.as_str() {
        "detection" => format!("detection: {}", s.status),
        "psadt-exit" | "exit-code" => format!("exit code {}", s.status),
        "exit-mapping" => format!("exit code means {}", s.status),
        k => format!("{k} {}", s.status),
    }
}

/// The last step that shows the app in the wanted state.
pub fn last_success(f: &Flow) -> Option<&FlowStep> {
    if !is_app(f) {
        return None;
    }
    let uninstall = matches!(
        f.outcome.as_str(),
        "Uninstalled" | "Still detected after uninstall"
    );
    f.steps.iter().rev().find(|s| {
        s.utc.is_some()
            && match s.kind.as_str() {
                "detection" => (s.status == "Detected") != uninstall && s.status != "NotComputed",
                "psadt-exit" => exit_ok(&s.status),
                "exit-mapping" => {
                    matches!(s.status.as_str(), "Success" | "SoftReboot" | "HardReboot")
                }
                _ => false,
            }
    })
}

/// The last step that shows the app in the wanted state, if it is later than
/// `t` (any time for a hit without one) and nothing failed after it. Only what
/// counts for the user `event` is about.
pub fn success_after(f: &Flow, event: usize, t: Option<DateTime<Utc>>) -> Option<&FlowStep> {
    let f = users::view(f, event);
    if !is_app(f) || !matches!(f.outcome.as_str(), "Installed" | "Detected" | "Uninstalled") {
        return None;
    }
    let st = last_success(f)?;
    match t {
        Some(t) if st.utc? <= t => None,
        _ => Some(st),
    }
}

/// The user an attempt was for; "" for the device and if the logs do not tell.
pub fn user_of(a: &AppAttempt) -> &str {
    match a.session.starts_with("user ") {
        true => &a.session,
        false => "",
    }
}

/// Event of the last time the app was in the wanted state, whatever happened
/// after it: found by a detection, or installed as only the log of its package
/// tells. The detection before an uninstallation finds the app
/// without a success, so with one only the attempts count. `of`: only what counts
/// for them.
pub fn last_time_good(f: &Flow, of: Owner) -> Option<usize> {
    if !is_app(f) {
        return None;
    }
    let uninstall = |a: &AppAttempt| a.action.eq_ignore_ascii_case("uninstall");
    let removed = f.attempts.iter().any(uninstall);
    let found = (f.steps.iter())
        .filter(|s| !removed && s.kind == "detection" && s.status == "Detected")
        .map(|s| s.event)
        .filter(|&e| of.helped_by(users::of_line(f, e)));
    let done = (f.attempts.iter())
        .filter(|a| of.helped_by(users::of_attempt(f, a)))
        .filter(|a| match a.state {
            AttemptState::Succeeded => true,
            AttemptState::Failed => false,
            // the log of a package alone never shows the detection
            AttemptState::Unknown => !a.by_agent && a.result_ok == Some(true),
        })
        .map(|a| a.last);
    found.chain(done).max()
}

/// The last step of the app itself; a dependency that blocks it is none.
pub fn last_result(f: &Flow) -> Option<&FlowStep> {
    f.steps.iter().rev().find(|s| s.kind != "dependency")
}

/// A relation as the policy writes it. The numbers are those seen in logs
/// next to what the agent did with them, others stay as they are.
fn relation(
    kind: &str,
    action: &str,
    app: String,
    names: &BTreeMap<String, String>,
) -> AppRelation {
    let kind = match kind {
        "0" => "dependency".to_string(),
        "1" => "supersedence".to_string(),
        n => format!("type {n}"),
    };
    let rule = match (kind.as_str(), action) {
        ("dependency", "0") => "has to be there".to_string(),
        ("dependency", "10") => "installed first".to_string(),
        ("supersedence", "100") => "update".to_string(),
        (_, n) => format!("action {n}"),
    };
    AppRelation {
        kind,
        rule,
        name: names.get(&app).cloned(),
        app,
    }
}

/// The stages of the last attempt (of the last check if there was none), and
/// the failures before a later success.
fn history(f: &mut Flow, assigned: Option<&Stage>, names: &BTreeMap<String, String>) {
    let steps = &f.steps;
    let mut out: Vec<Stage> = assigned.cloned().into_iter().collect();
    match f.attempts.last() {
        Some(a) => out.extend(a.stages.iter().cloned()),
        None => {
            for (kind, name) in [
                ("detection", attempts::DETECTION),
                ("applicability", attempts::APPLICABILITY),
            ] {
                if let Some(s) = steps.iter().rev().find(|s| s.kind == kind) {
                    out.push(Stage {
                        name: name.into(),
                        state: attempts::with_reason(&s.status, &s.detail),
                        time: s.time.clone(),
                    });
                }
            }
        }
    }
    // a dependency that stands in the way since the last attempt or check
    let checked = steps.iter().rev().find(|s| s.kind == "detection");
    let since = f.attempts.last().map(|a| a.last);
    let since = since.max(checked.map(|s| s.event));
    if let Some(s) = steps.iter().rev().find(|s| s.kind == "dependency") {
        if Some(s.event) > since {
            let id = s.detail.split_whitespace().nth(2).unwrap_or_default();
            out.push(Stage {
                name: "Dependency".into(),
                state: format!("blocked by {}", names.get(id).map_or(id, |n| n.as_str())),
                time: s.time.clone(),
            });
        }
    }
    if let Some(l) = last_result(f) {
        out.push(Stage {
            name: "Final state".into(),
            state: f.outcome.clone(),
            time: l.time.clone(),
        });
    }
    // failures that a later success cleared
    let mut failed: Vec<String> = Vec::new();
    if !failed_outcome(&f.outcome) {
        for s in steps {
            let what = match s.kind.as_str() {
                "exit-code" | "psadt-exit" if !exit_ok(&s.status) => format!("exit {}", s.status),
                "hash" if s.status != "ok" => "download failed".into(),
                "state" if s.status == "ErrorDownloadingContent" => "download failed".into(),
                _ => continue,
            };
            // it is not over for the user it was for
            if !f.users.is_one() && success_after(f, s.event, s.utc).is_none() {
                continue;
            }
            let line = format!("{what} at {}", s.time.as_deref().unwrap_or("?"));
            if !failed.contains(&line) {
                failed.push(line);
            }
        }
    }
    let n = failed.len();
    if n > 3 {
        failed.drain(..n - 3);
        failed.insert(0, format!("{} more", n - 3));
    }
    f.earlier = failed.join(", ");
    f.history = out;
}

pub fn failed_outcome(o: &str) -> bool {
    o.starts_with("Failed")
        || o.starts_with("Download failed")
        || o.starts_with("Not detected after")
        || o.starts_with("Still detected after")
        || o == "Not remediated"
        || o.starts_with("Exit ")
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
        time: None, // set by `build`
        utc: e.utc,
        kind: what.to_string(),
        status: status.to_string(),
        detail: detail.to_string(),
        event: e.idx,
    });
}

/// Something ran: `new` replaces what an earlier attempt said, without it the
/// attempt goes on.
fn ran(flows: &mut BTreeMap<String, Flow>, id: &str, new: Option<ExecContext>) {
    if let Some(f) = flows.get_mut(id) {
        match new {
            Some(x) => f.execution = Some(x),
            None => {
                f.execution.get_or_insert_with(ExecContext::default);
            }
        }
    }
}

/// The account the log of a package names, for the flow of its app. What the
/// agent said about the attempt stays; the log only adds to it.
fn package_account(f: &mut Flow, new: &ExecContext, events: &[Event]) {
    let from_agent = |x: &ExecContext| {
        x.evidence
            .and_then(|i| events.get(i))
            .is_some_and(|e| e.source != "psadt")
    };
    match &mut f.execution {
        Some(x) if from_agent(x) => {
            if x.account == new.account && x.elevated == Elevated::Unknown {
                x.elevated = new.elevated;
            }
        }
        Some(x) => *x = new.clone(),
        // it ran, although no line of the agent says so
        None if new.evidence.is_some() => f.execution = Some(new.clone()),
        None => {}
    }
}

/// Remediation flows take the account from the remediation of the same id,
/// which reads more of the log.
pub fn add_remediation_accounts(flows: &mut [Flow], list: &[crate::remediations::Remediation]) {
    let each = flows.iter_mut().flat_map(|f| match f.devices.is_empty() {
        true => vec![f],
        false => f.devices.values_mut().collect(),
    });
    for f in each.filter(|f| f.kind == "remediation") {
        f.execution = list
            .iter()
            .find(|x| x.id == f.id && x.device == f.device)
            .map(|x| x.execution.clone());
    }
}

/// Collapse consecutive identical detection/applicability steps (they repeat every sync).
pub(crate) fn dedupe_steps(f: &mut Flow) {
    let mut out: Vec<FlowStep> = Vec::with_capacity(f.steps.len());
    let mut repeats = 0usize;
    for s in f.steps.drain(..) {
        if let Some(last) = out.last_mut() {
            if matches!(
                s.kind.as_str(),
                "detection"
                    | "applicability"
                    | "dependency"
                    | "pre-detect"
                    | "detect-exit"
                    | "start"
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
    outcomes(f).pop().unwrap_or_default()
}

/// The outcome before the first step and after each one.
fn outcomes(f: &Flow) -> Vec<String> {
    let mut all = Vec::with_capacity(f.steps.len() + 1);
    match f.kind.as_str() {
        // steps in time order: the last result stands, an earlier run does not
        // override it
        "remediation" => {
            let mut out = "Ran";
            all.push(out.into());
            for s in &f.steps {
                out = match (s.kind.as_str(), s.status.as_str()) {
                    ("pre-detect", "compliant") => "Compliant",
                    ("pre-detect", _) => "Not compliant",
                    ("post-detect", "compliant") => "Remediated",
                    ("post-detect", _) => "Not remediated",
                    ("remediate-exit", c) if c != "0" => "Not remediated",
                    _ => out,
                };
                all.push(out.into());
            }
        }
        // the exit code of a failure says more than the result the agent makes of
        // it; after exit code 0 the agent can still call the run failed
        "script" => {
            let mut out = "Started".to_string();
            all.push(out.clone());
            for s in &f.steps {
                out = match s.kind.as_str() {
                    "start" => "Started".into(),
                    "exit" if s.status == "0" => "Success".into(),
                    "exit" => format!("Exit {}", s.status),
                    "result" if !out.starts_with("Exit ") => s.status.clone(),
                    _ => out,
                };
                all.push(out.clone());
            }
        }
        _ => {
            let mut out = String::from("Checked only");
            let mut after_success = false;
            let mut uninstall = false;
            all.push(out.clone());
            let done = |u: bool| if u { "Uninstalled" } else { "Installed" }.to_string();
            for s in &f.steps {
                match s.kind.as_str() {
                    "execute-start" | "download-start" => {
                        if s.kind == "execute-start" {
                            uninstall = s.status.eq_ignore_ascii_case("uninstall");
                        }
                        out = "Started".into();
                        after_success = false;
                    }
                    "hash" if s.status != "ok" => out = "Download failed".into(),
                    "exit-mapping" => {
                        if s.status == "Success"
                            || s.status == "SoftReboot"
                            || s.status == "HardReboot"
                        {
                            out = done(uninstall);
                            after_success = true;
                        } else {
                            out = format!("Failed ({})", s.status);
                            after_success = false;
                        }
                    }
                    // PSADT result; an IME exit-code mapping later in time overrides it.
                    "psadt-exit" => {
                        if exit_ok(&s.status) {
                            out = done(uninstall);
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
                        let found = s.status == "Detected";
                        let missing = s.status == "NotDetected";
                        if after_success && !uninstall && missing {
                            out = "Not detected after install".into();
                        } else if after_success && uninstall && found {
                            out = "Still detected after uninstall".into();
                        } else if after_success && (found || missing) {
                            out = done(uninstall);
                        } else if found && !matches!(out.as_str(), "Installed" | "Started") {
                            // whatever failed before: the app is there now
                            // (a running attempt is not judged by it)
                            out = "Detected".into();
                        } else if missing && out == "Installed" {
                            out = "No longer detected".into();
                        } else if missing && out == "Still detected after uninstall" {
                            out = "Uninstalled".into();
                        } else if matches!(
                            out.as_str(),
                            "Checked only" | "Detected" | "Not detected"
                        ) {
                            out = match s.status.as_str() {
                                "Detected" => "Detected".into(),
                                "NotDetected" => "Not detected".into(),
                                other => other.to_string(),
                            };
                        }
                        after_success = false;
                    }
                    _ => {}
                }
                all.push(out.clone());
            }
        }
    }
    all
}

/// Whether a step itself says that something failed.
fn states_failure(s: &FlowStep) -> bool {
    match s.kind.as_str() {
        "exit" | "remediate-exit" => s.status != "0",
        "post-detect" => s.status != "compliant",
        "psadt-exit" => !exit_ok(&s.status),
        "exit-mapping" => !matches!(s.status.as_str(), "Success" | "SoftReboot" | "HardReboot"),
        "hash" => s.status != "ok",
        "state" => s.status == "ErrorDownloadingContent",
        "execute-result" | "result" => failed_outcome(&s.status),
        _ => false,
    }
}

/// The steps with which a failed flow failed since its last success. A step
/// counts if it makes the outcome a failure or states one itself; a detection
/// that only finds the app still missing is no new failure.
pub fn failures(f: &Flow) -> Vec<&FlowStep> {
    const GOOD: [&str; 6] = [
        "Installed",
        "Uninstalled",
        "Detected",
        "Remediated",
        "Compliant",
        "Success",
    ];
    let all = outcomes(f);
    if !all.last().is_some_and(|o| failed_outcome(o)) {
        return Vec::new();
    }
    let mut out = Vec::new();
    for (s, o) in f.steps.iter().zip(all.windows(2)) {
        let (before, after) = (o[0].as_str(), o[1].as_str());
        // an exit code alone can still turn out "Not detected after install"
        let succeeded = match GOOD.contains(&after) {
            true => s.kind == "detection",
            false => GOOD.contains(&before),
        };
        if failed_outcome(after) {
            // straight from a success: the same attempt, judged again
            if before != after || states_failure(s) {
                out.push(s);
            }
        } else if succeeded {
            out.clear();
        }
    }
    out
}

/// Standing and time of the last failure of the failed flows, with the limit
/// of the findings; the historical ones go behind the current ones. `end`: end
/// of the package.
pub fn rate(flows: &mut [Flow], end: Option<DateTime<Utc>>) {
    for f in flows.iter_mut() {
        let failed = failures(f);
        let Some(last) = failed.last() else { continue };
        let times: Vec<DateTime<Utc>> = match last.utc {
            Some(_) => failed.iter().filter_map(|s| s.utc).collect(),
            // when it failed last is not known, however old the others are
            None => Vec::new(),
        };
        let time = last.time.clone();
        f.standing = Some(crate::assess::standing_of(&times, end));
        f.last_failed = time;
    }
    flows.sort_by_key(|f| (outcome_rank(&f.outcome), f.standing.map(|s| s.order())));
}

/// The list as it is shown: an app that several devices have is an entry for each of
/// them, so a success on one does not hide the failure on another.
pub fn of_each_device(flows: Vec<Flow>, end: Option<DateTime<Utc>>) -> Vec<Flow> {
    if flows.iter().all(|f| f.devices.is_empty()) {
        return flows;
    }
    let mut out: Vec<Flow> = Vec::new();
    for mut f in flows {
        match std::mem::take(&mut f.devices) {
            each if each.is_empty() => out.push(f),
            each => out.extend(each.into_values()),
        }
    }
    out.sort_by_key(|f| (outcome_rank(&f.outcome), std::cmp::Reverse(f.steps.len())));
    rate(&mut out, end);
    out
}

fn outcome_rank(o: &str) -> u8 {
    if failed_outcome(o) {
        0
    } else if o == "Installed"
        || o == "Uninstalled"
        || o == "No longer detected"
        || o == "Started"
        || o == "Remediated"
    {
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
            hint: None,
            kind: "win32".into(),
            outcome: String::new(),
            standing: None,
            last_failed: None,
            last_exit_code: None,
            execution: None,
            history: Vec::new(),
            attempts: Vec::new(),
            relations: Vec::new(),
            still_failed: Vec::new(),
            users: Default::default(),
            devices: Default::default(),
            device: 0,
            device_name: String::new(),
            earlier: String::new(),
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
        let r = build(&ev, false);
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
        let r = build(&ev, false);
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
        let r = build(&ev, false);
        assert_eq!(r.flows.len(), 1);
        assert_eq!(r.flows[0].kind, "remediation");
        assert_eq!(r.flows[0].outcome, "Not remediated");
    }
}
