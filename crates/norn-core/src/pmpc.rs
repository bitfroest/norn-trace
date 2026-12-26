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
//!   `MM/dd/yyyy HH:mm:ss~[<app>*  <version>]~[Found:True|False]~[Purpose:Detection|Requirement]~[Context:<account>)]~[Hive:<registry path>]`,
//!   MSI products also `[<app>* {product code} <version>]`.
//!   `Purpose:Detection` = is the target version installed; `Purpose:Requirement`
//!   = is an older version installed (the update applies).
//! - `PatchMyPC-ScriptRunner.log` (CMTrace, local time without zone):
//!   `Starting ScriptRunner (V…)`, `Working directory: …\IMECache\<app id>_<n>`,
//!   `MainFile is: <file>`, `Vendor Name: …, Version: …, Product Name: …`,
//!   `Full logging path is: …`, 2.1.33: `Running update file: <file> with
//!   arguments: …` / `Update file has run, exit code is: N`, 2.1.67 and later:
//!   `Starting to install using [MainFile: <file>]` / `Installation finished.
//!   Exit code: N`, both `End of installation. Exit code is: N` and `End of
//!   Script Runner. Exit code is: N`.
//! - install logs: MSI verbose logs (`Product: … -- …`, `Product Name: ….
//!   Product Version: ….`, `… success or error status: N`).
//!
//! An installation belongs to the app whose checked version equals the version
//! of the run and whose name fits best. Without a version in the log the file
//! name or the time decides (the update applied just before the run).

use crate::model::{Event, Level};
use regex::Regex;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// Path parts that mark Patch My PC client logs (every line is kept).
pub const PATH_MARKERS: &[&str] = &["patchmypc"];

/// Whether a package path belongs to the Patch My PC client logs.
pub fn is_pmpc_path(path: &str) -> bool {
    let l = path.to_ascii_lowercase();
    l.split(['/', '\\'])
        .any(|p| PATH_MARKERS.iter().any(|m| p.starts_with(m)))
}

/// An app not checked for this long before the newest check counts as "no
/// longer checked" (the checks run several times a day).
const STALE_DAYS: i64 = 7;
/// An update that applied this long before a run can still be its reason.
const WINDOW_HOURS: i64 = 24;

/// A result that changed (or the first `found`).
#[derive(Debug, Clone, Serialize, Default)]
pub struct Change {
    pub event: usize,
    pub time: Option<String>,
    /// detection | requirement
    pub purpose: String,
    pub found: bool,
}

/// One app and version as checked by the detection scripts.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Check {
    pub app: String,
    pub version: String,
    /// MSI product codes named in the check.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub product_codes: Vec<String>,
    /// Last result of `Purpose:Detection` (target version found).
    pub detection: Option<bool>,
    /// Last result of `Purpose:Requirement` (older version found).
    pub requirement: Option<bool>,
    pub checks: usize,
    pub context: Option<String>,
    pub hive: Option<String>,
    /// See [`state_rank`]; for older versions the state at their last check.
    pub state: String,
    /// The version checked now; all others are history.
    pub current: bool,
    /// Version that replaced this one in the checks.
    pub superseded_by: Option<String>,
    pub first: Option<String>,
    pub last: Option<String>,
    pub first_event: usize,
    pub last_event: usize,
    /// Last time the target version was found.
    pub last_found: Option<String>,
    pub last_found_event: Option<usize>,
    /// First check after that which did not find it.
    pub lost: Option<String>,
    pub lost_event: Option<usize>,
    pub changes: Vec<Change>,
    /// Exit code of the last installation of this app and version.
    pub install_exit: Option<i64>,
    pub install_time: Option<String>,
    pub install_event: Option<usize>,
    /// Number of the device.
    #[serde(skip)]
    pub device: u32,
    /// Its name, only with several devices.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
    /// User the check ran for (empty: the device).
    #[serde(skip)]
    who: String,
    /// Every check: event, detection (else requirement), found.
    #[serde(skip)]
    obs: Vec<(usize, bool, bool)>,
}

/// Current situation of one app (all versions together).
#[derive(Debug, Clone, Serialize, Default)]
pub struct App {
    pub app: String,
    /// Version checked now.
    pub version: String,
    pub state: String,
    pub context: Option<String>,
    /// Number of versions checked in the period of the logs.
    pub versions: usize,
    pub last: Option<String>,
    pub last_event: usize,
    /// No longer checked at the end of the logs.
    pub stale: bool,
    /// Last installation of any version of this app.
    pub install_version: Option<String>,
    pub install_exit: Option<i64>,
    pub install_time: Option<String>,
    pub install_event: Option<usize>,
    /// Installed version (or an older one) seen last, when it is gone now.
    pub lost_version: Option<String>,
    pub last_found: Option<String>,
    pub last_found_event: Option<usize>,
    pub lost: Option<String>,
    pub lost_event: Option<usize>,
    /// The points above in one sentence.
    pub note: String,
    /// Number of the device.
    #[serde(skip)]
    pub device: u32,
    /// Its name, only with several devices.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
}

/// One start of the ScriptRunner.
#[derive(Debug, Clone, Serialize, Default)]
pub struct Run {
    /// ScriptRunner version.
    pub runner: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    /// install | update | uninstall
    pub action: Option<String>,
    /// Setup file that was run.
    pub file: Option<String>,
    /// Intune app ID (folder in `IMECache`).
    pub app_id: Option<String>,
    /// Install log written by the setup.
    pub log: Option<String>,
    pub install_exit: Option<i64>,
    pub runner_exit: Option<i64>,
    /// The installation failed.
    pub failed: bool,
    /// Checked app and version this run belongs to.
    pub app: Option<String>,
    pub app_version: Option<String>,
    /// A later installation succeeded or the app was found later.
    pub resolved: bool,
    /// The app was found before the failed run and no longer after it.
    pub gone_after: bool,
    /// First check that found the app again.
    pub back: Option<String>,
    pub back_event: Option<usize>,
    pub time: Option<String>,
    pub event: usize,
    pub end: Option<String>,
    pub end_event: usize,
    pub errors: Vec<String>,
    /// Number of the device.
    #[serde(skip)]
    pub device: u32,
    /// Its name, only with several devices.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Install {
    pub file: String,
    pub product: Option<String>,
    pub version: Option<String>,
    pub status: Option<i64>,
    pub time: Option<String>,
    pub event: Option<usize>,
    /// Day and month of the log could be swapped (no evidence in the package).
    pub date_unclear: bool,
    /// Number of the device.
    #[serde(skip)]
    pub device: u32,
    /// Its name, only with several devices.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
    #[serde(skip)]
    start_event: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Pmpc {
    /// One row per app: what applies now.
    pub apps: Vec<App>,
    /// Per app and version, current versions first.
    pub checks: Vec<Check>,
    pub runs: Vec<Run>,
    pub installs: Vec<Install>,
    /// Warnings/errors of the ScriptRunner, without the harmless ones.
    pub runner_warnings: usize,
    /// Harmless warnings (module name of a protected process not readable).
    pub runner_noise: usize,
    /// Logs in the same folders that Patch My PC did not write: file, entries.
    pub other_logs: Vec<(String, usize)>,
    /// Event index → label (app and version) for timeline rows.
    #[serde(skip)]
    pub labels: Vec<(usize, String)>,
}

impl Pmpc {
    pub fn is_empty(&self) -> bool {
        self.checks.is_empty() && self.runs.is_empty() && self.installs.is_empty()
    }

    /// Copy for the report: times filled in, texts through `text`,
    /// versions and IDs through `value`, paths through `path` (masking). `device`: the
    /// name of each.
    pub fn for_report(
        &self,
        time: &dyn Fn(usize) -> Option<String>,
        text: &dyn Fn(&str) -> String,
        value: &dyn Fn(&str) -> String,
        path: &dyn Fn(&str) -> String,
        device: &dyn Fn(u32) -> String,
    ) -> Pmpc {
        let mut p = self.clone();
        let own = p.checks.iter_mut().map(|x| (&mut x.device_name, x.device));
        let own = own.chain(p.apps.iter_mut().map(|x| (&mut x.device_name, x.device)));
        let own = own.chain(p.runs.iter_mut().map(|x| (&mut x.device_name, x.device)));
        let own = own.chain((p.installs.iter_mut()).map(|x| (&mut x.device_name, x.device)));
        own.for_each(|(name, n)| *name = device(n));
        let mo = |v: &mut Option<String>| *v = v.as_deref().map(text);
        let vo = |v: &mut Option<String>| *v = v.as_deref().map(value);
        let at = |e: Option<usize>| e.and_then(time);
        for c in p.checks.iter_mut() {
            c.app = text(&c.app);
            c.version = value(&c.version);
            vo(&mut c.superseded_by);
            for x in c.product_codes.iter_mut() {
                *x = value(x);
            }
            mo(&mut c.context);
            mo(&mut c.hive);
            c.first = time(c.first_event);
            c.last = time(c.last_event);
            c.last_found = at(c.last_found_event);
            c.lost = at(c.lost_event);
            c.install_time = at(c.install_event);
            for x in c.changes.iter_mut() {
                x.time = time(x.event);
            }
        }
        for a in p.apps.iter_mut() {
            a.app = text(&a.app);
            a.version = value(&a.version);
            vo(&mut a.install_version);
            vo(&mut a.lost_version);
            mo(&mut a.context);
            a.last = time(a.last_event);
            a.last_found = at(a.last_found_event);
            a.lost = at(a.lost_event);
            a.install_time = at(a.install_event);
            a.note = note(a);
        }
        for r in p.runs.iter_mut() {
            for v in [&mut r.vendor, &mut r.product, &mut r.file, &mut r.app] {
                mo(v);
            }
            for v in [&mut r.version, &mut r.app_version, &mut r.app_id] {
                vo(v);
            }
            r.log = r.log.as_deref().map(path);
            r.time = time(r.event);
            r.end = time(r.end_event);
            r.back = at(r.back_event);
            for e in r.errors.iter_mut() {
                *e = crate::model::cut(&text(e), 300);
            }
        }
        for i in p.installs.iter_mut() {
            i.file = path(&i.file);
            mo(&mut i.product);
            vo(&mut i.version);
            i.time = at(i.event);
        }
        for o in p.other_logs.iter_mut() {
            o.0 = path(&o.0);
        }
        p.labels.clear();
        p
    }
}

/// The remarks of one app row in one sentence.
fn note(a: &App) -> String {
    let mut out: Vec<String> = Vec::new();
    let t = |v: &Option<String>| v.clone().unwrap_or_else(|| "?".into());
    if a.stale {
        out.push(format!("not checked since {}", t(&a.last)));
    }
    if a.lost_event.is_some() {
        out.push(format!(
            "{} no longer found since {} (last found {})",
            a.lost_version.as_deref().unwrap_or("an older version"),
            t(&a.lost),
            t(&a.last_found)
        ));
    }
    if let Some(x) = a.install_exit {
        out.push(format!(
            "last installation {} on {}: exit {x}{}",
            a.install_version.as_deref().unwrap_or("?"),
            t(&a.install_time),
            if exit_ok(x) { "" } else { " (failed)" }
        ));
    }
    out.join("; ")
}

/// Installer results that mean success (1641/3010: restart started/needed).
pub fn exit_ok(code: i64) -> bool {
    matches!(code, 0 | 1641 | 3010)
}

/// Results that mean "later": user cancelled/deferred, another setup runs.
fn exit_later(code: i64) -> bool {
    matches!(code, 1602 | 1618)
}

struct Re {
    check: Regex,
    field: Regex,
    star_ver: Regex,
    app_ver: Regex,
    letter_ver: Regex,
    code: Regex,
    start: Regex,
    file: Regex,
    vendor: Regex,
    ready: Regex,
    cache: Regex,
    log: Regex,
    action: Regex,
    inst_exit: Regex,
    runner_exit: Regex,
    noise: Regex,
    device: Regex,
    product: Regex,
    product_ver: Regex,
    status: Regex,
}

fn re() -> &'static Re {
    static R: OnceLock<Re> = OnceLock::new();
    R.get_or_init(|| {
        let r = |s: &str| Regex::new(s).unwrap();
        Re {
            check: r(r"~\[([^\]]+)\]~\[Found:(True|False)\]"),
            field: r(r"\[(\w+):([^\]]*)\]"),
            // "<app>*  <version>": the last star ends the name
            star_ver: r(r"^(.*\*)\s+v?(\w[\w.\-+]*)$"),
            app_ver: r(r"^(.*?)\s+v?(\d[\w.\-+]*)$"),
            letter_ver: r(r"^(.*?)\s{2,}([A-Za-z]{1,4}[\-.]?\d[\w.\-+]*)$"),
            code: r(r"\s*(\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\})\s*"),
            start: r(r"Starting ScriptRunner \(V?([\d.]+)\)"),
            file: r(r"^(?:MainFile is: (.+)|Starting to (?:un)?install using \[MainFile: (.+?)\]\s*$|Running (?:update|install(?:ation)?) file: (.+?)(?: with arguments|$))"),
            // vendors contain commas ("Contoso, Inc.")
            vendor: r(r"^Vendor Name: (.*), Version: (.*?), Product Name: (.*)$"),
            ready: r(r"^Ready to install: \[(.*?)\] - \[(.*?)\] - \[(\d[^\]]*)\] - \[Package ID"),
            cache: r(r"(?i)^Working directory: .*\\IMECache\\([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})"),
            log: r(r"^Full logging path is: (.+)$"),
            action: r(r"(?i)^(?:(install|uninstall|update)Package = True|(install|uninstall|update)(?:ation)? mode requested|(install|update|uninstall) installation mode requested|Argument #\d+ is: /(install|uninstall|update)Package)\b"),
            inst_exit: r(r"(?i)(?:Installation finished\. Exit code:|End of installation\. Exit code is:|file has run, exit code is:)\s*(-?\d+)"),
            runner_exit: r(r"(?i)End of Script Runner\. Exit code is:\s*(-?\d+)"),
            noise: r(r"^(?:Unable to get the module name for process|An error occurred while getting the main module name for process)\b"),
            device: r(r"Device name:\s*([^\s\t]+)"),
            product: r(r"Product: (.+?) -- "),
            product_ver: r(r"Product Name: (.+?)\. Product Version: ([\w.\-]+?)\. "),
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
    let mut seen = std::collections::HashSet::new();
    let mut add = |k: &str, v: &str| {
        let v = v.trim().trim_end_matches(')').trim();
        let entry = (k.to_string(), v.to_string());
        if v.len() >= 2 && seen.insert(entry.clone()) {
            out.push(entry);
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

/// App, version and product code of the first field of a check.
fn split_app(raw: &str) -> (String, String, Option<String>) {
    let r = re();
    let code = r.code.captures(raw).map(|c| c[1].to_string());
    let s = r.code.replace(raw, "  ");
    let s = s.trim();
    for re in [&r.star_ver, &r.app_ver, &r.letter_ver] {
        if let Some(v) = re.captures(s) {
            let arch = ["x64", "x86", "arm64"].contains(&&v[2]);
            if !arch && v[2].bytes().any(|b| b.is_ascii_digit()) && !clean_app(&v[1]).is_empty() {
                return (clean_app(&v[1]), v[2].to_string(), code);
            }
        }
    }
    (clean_app(s), String::new(), code)
}

fn norm(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_alphanumeric())
        .collect::<String>()
        .to_lowercase()
}

/// Compare versions by their parts, numbers as numbers; trailing zeros do not
/// count ("1.2" = "1.2.0.0").
pub fn cmp_version(a: &str, b: &str) -> Ordering {
    let parts = |s: &str| -> Vec<(u64, String)> {
        let mut v: Vec<(u64, String)> = s
            .split(|c: char| !c.is_alphanumeric())
            .filter(|p| !p.is_empty())
            .map(|p| {
                let n = p.bytes().take_while(|b| b.is_ascii_digit()).count();
                (p[..n].parse().unwrap_or(0), p[n..].to_lowercase())
            })
            .collect();
        while v.last().is_some_and(|x| x.0 == 0 && x.1.is_empty()) {
            v.pop();
        }
        v
    };
    parts(a).cmp(&parts(b))
}

/// How well a product or file name fits an app name: 3 = the same,
/// 2 = one begins with the other, 0 = different.
fn name_fit(name: &str, app: &str) -> u8 {
    let (n, a) = (norm(name), norm(app));
    if n.is_empty() || a.is_empty() {
        0
    } else if n == a {
        3
    } else if n.starts_with(&a) || n.len() >= 6 && a.starts_with(&n) {
        2
    } else {
        0
    }
}

/// What is known about one installation.
struct Attempt<'a> {
    product: Option<&'a str>,
    version: Option<&'a str>,
    file: Option<&'a str>,
    start: usize,
}

/// The update applied (older version present, target missing) in the last
/// checks before the start.
fn applied_before(c: &Check, start: usize, events: &[Event]) -> bool {
    let before = |det: bool| c.obs.iter().rfind(|o| o.1 == det && o.0 < start);
    let Some(req) = before(false).filter(|o| o.2) else {
        return false;
    };
    let near = match (events[req.0].utc, events[start].utc) {
        (Some(a), Some(b)) => b - a <= chrono::Duration::hours(WINDOW_HOURS),
        _ => true,
    };
    near && before(true).is_none_or(|o| !o.2)
}

/// The check (app and version) an installation belongs to.
fn find_check(checks: &[Check], a: &Attempt, events: &[Event]) -> Option<usize> {
    let same = |c: &Check| {
        a.version
            .is_some_and(|v| cmp_version(v, &c.version) == Ordering::Equal)
    };
    let known = checks.iter().any(same);
    let mut best: Option<((u8, bool, usize), usize)> = None;
    let mut by_time: Vec<usize> = Vec::new();
    for (i, c) in checks.iter().enumerate() {
        if known && !same(c) {
            continue;
        }
        let applied = applied_before(c, a.start, events);
        if applied {
            by_time.push(i);
        }
        let fit = match (a.product, a.file) {
            (Some(p), _) => name_fit(p, &c.app),
            (None, Some(f)) => {
                let digits: String = c.version.chars().filter(char::is_ascii_digit).collect();
                let in_name = digits.len() >= 6 && norm(f).contains(&digits);
                name_fit(f, &c.app).max(u8::from(in_name && applied))
            }
            _ => 0,
        };
        let last = c.obs.iter().rfind(|o| o.0 < a.start).map(|o| o.0 + 1);
        // without the version the check must at least have run before
        if fit == 0 || !known && !applied && (last.is_none() || a.version.is_some()) {
            continue;
        }
        let key = (fit, applied, last.unwrap_or(0));
        if best.is_none_or(|b| key > b.0) {
            best = Some((key, i));
        }
    }
    best.map(|b| b.1).or(match by_time[..] {
        // names differ: only the time is left, and it must be unambiguous
        [one] => Some(one),
        _ => None,
    })
}

type AppKey = (String, String, Option<String>);

/// App, version and product code per distinct first field. A line without the
/// star ("Contoso Tool r45") is read like its counterpart with it.
fn app_names(events: &[Event]) -> HashMap<String, AppKey> {
    let mut names: HashMap<String, AppKey> = HashMap::new();
    for e in events.iter().filter(|e| is_pmpc_path(&e.file)) {
        if let Some(c) = re().check.captures(e.first_line()) {
            if !names.contains_key(&c[1]) {
                names.insert(c[1].to_string(), split_app(c[1].trim()));
            }
        }
    }
    let full: HashMap<String, AppKey> = names
        .values()
        .filter(|n| !n.1.is_empty())
        .map(|n| (format!("{} {}", n.0, n.1).to_lowercase(), n.clone()))
        .collect();
    for n in names.values_mut().filter(|n| n.1.is_empty()) {
        if let Some(f) = full.get(&n.0.to_lowercase()) {
            *n = f.clone();
        }
    }
    names
}

fn read_check(
    m: &str,
    e: &Event,
    names: &HashMap<String, AppKey>,
    checks: &mut BTreeMap<(String, String, String), Check>,
) -> bool {
    let r = re();
    let Some(c) = r.check.captures(m) else {
        return false;
    };
    let (app, ver, code) = names
        .get(&c[1])
        .cloned()
        .unwrap_or_else(|| split_app(c[1].trim()));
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
    // the same app can be checked for the device and for a user
    let who = match ctx.as_deref() {
        Some(c) if !c.ends_with('$') && !c.to_ascii_lowercase().ends_with("system") => {
            c.to_lowercase()
        }
        _ => String::new(),
    };
    let ch = checks
        .entry((app.to_lowercase(), ver.clone(), who.clone()))
        .or_insert_with(|| Check {
            who,
            app,
            version: ver,
            first_event: e.idx,
            ..Default::default()
        });
    ch.checks += 1;
    ch.last_event = e.idx;
    if let Some(p) = code {
        if !ch.product_codes.contains(&p) {
            ch.product_codes.push(p);
        }
    }
    let det = !purpose.eq_ignore_ascii_case("Requirement");
    let slot = if det {
        &mut ch.detection
    } else {
        &mut ch.requirement
    };
    if *slot != Some(found) && (slot.is_some() || found) {
        ch.changes.push(Change {
            event: e.idx,
            time: None,
            purpose: if det { "detection" } else { "requirement" }.into(),
            found,
        });
    }
    *slot = Some(found);
    ch.obs.push((e.idx, det, found));
    if det && found {
        ch.last_found_event = Some(e.idx);
        ch.lost_event = None;
    } else if det && ch.last_found_event.is_some() && ch.lost_event.is_none() {
        ch.lost_event = Some(e.idx);
    }
    if ctx.is_some() {
        ch.context = ctx;
    }
    if hive.is_some() {
        ch.hive = hive;
    }
    true
}

fn read_runner(m: &str, e: &Event, runs: &mut Vec<Run>) {
    let r = re();
    if let Some(c) = r.start.captures(m) {
        runs.push(Run {
            runner: Some(c[1].to_string()),
            event: e.idx,
            end_event: e.idx,
            ..Default::default()
        });
        return;
    }
    // the end of a run whose start is no longer in the log
    let Some(run) = runs.last_mut() else {
        return;
    };
    let some = |s: &str| Some(s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(c) = r.file.captures(m) {
        if let Some(f) = c.get(1).or(c.get(2)).or(c.get(3)) {
            run.file = some(f.as_str());
        }
    } else if let Some(c) = r.vendor.captures(m).or_else(|| {
        // same order as in the other line: vendor, version, product
        r.ready.captures(m).filter(|_| run.product.is_none())
    }) {
        let swap = m.starts_with("Ready");
        run.vendor = some(&c[1]);
        run.version = some(&c[if swap { 3 } else { 2 }]);
        run.product = some(&c[if swap { 2 } else { 3 }]);
    } else if let Some(c) = r.cache.captures(m) {
        run.app_id = Some(c[1].to_lowercase());
    } else if let Some(c) = r.log.captures(m) {
        run.log = some(&c[1]);
    } else if let Some(c) = r.action.captures(m) {
        run.action = (1..5)
            .find_map(|i| c.get(i))
            .map(|x| x.as_str().to_lowercase());
    } else if let Some(c) = r.inst_exit.captures(m) {
        run.install_exit = c[1].parse().ok();
        run.end_event = e.idx;
    } else if let Some(c) = r.runner_exit.captures(m) {
        run.runner_exit = c[1].parse().ok();
        run.end_event = e.idx;
    }
    if e.level == Level::Error && run.errors.len() < 5 {
        // whole: a report masks it before it is shortened
        run.errors.push(m.to_string());
    }
}

/// Files Patch My PC writes itself (all others in its folders are foreign).
fn is_own_log(file: &str) -> bool {
    let name = crate::report::file_name(file).to_ascii_lowercase();
    PATH_MARKERS.iter().any(|m| name.starts_with(m))
        || ["scriptrunner", "detectionscript"]
            .iter()
            .any(|m| name.contains(m))
}

/// `unclear_dates`: MSI logs whose day and month could be swapped. Each device is read
/// alone: the same app is checked and installed on many of them.
pub fn build(events: &[Event], unclear_dates: &[String]) -> Pmpc {
    let own = events.iter().filter(|e| is_pmpc_path(&e.file));
    let devices: BTreeSet<u32> = own.map(|e| e.device).collect();
    let mut p = Pmpc::default();
    for &device in &devices {
        let x = of_device(events, device, unclear_dates);
        p.apps.extend(x.apps);
        p.checks.extend(x.checks);
        p.runs.extend(x.runs);
        p.installs.extend(x.installs);
        p.runner_warnings += x.runner_warnings;
        p.runner_noise += x.runner_noise;
        p.other_logs.extend(x.other_logs);
        p.labels.extend(x.labels);
    }
    if devices.len() > 1 {
        sort_apps(&mut p.apps);
        sort_checks(&mut p.checks);
        p.runs.sort_by_key(|r| r.event);
    }
    p
}

fn of_device(events: &[Event], device: u32, unclear_dates: &[String]) -> Pmpc {
    let r = re();
    let names = app_names(events);
    let mut checks = BTreeMap::new();
    let mut runs: Vec<Run> = Vec::new();
    let mut installs: BTreeMap<String, Install> = BTreeMap::new();
    let mut other: BTreeMap<String, usize> = BTreeMap::new();
    let mut p = Pmpc::default();
    let mut status_events: Vec<(usize, String)> = Vec::new();
    let own = events.iter().filter(|e| e.device == device);
    for e in own.filter(|e| is_pmpc_path(&e.file)) {
        let m = e.first_line();
        if is_own_log(&e.file) {
            if read_check(m, e, &names, &mut checks) {
                continue;
            }
            let lower = crate::report::file_name(&e.file).to_ascii_lowercase();
            if lower.contains("scriptrunner") {
                read_runner(m, e, &mut runs);
                if e.level >= Level::Warning {
                    if r.noise.is_match(m) {
                        p.runner_noise += 1;
                    } else {
                        p.runner_warnings += 1;
                    }
                }
            }
            continue;
        }
        if e.source != "msi" && !e.file.to_ascii_lowercase().contains("installlogs") {
            *other.entry(e.file.clone()).or_default() += 1;
            continue;
        }
        let ins = installs.entry(e.file.clone()).or_insert_with(|| Install {
            file: e.file.clone(),
            start_event: e.idx,
            date_unclear: unclear_dates.contains(&e.file),
            ..Default::default()
        });
        if let Some(c) = r.product_ver.captures(m) {
            ins.product = Some(c[1].trim().to_string());
            ins.version = Some(c[2].to_string());
        } else if let Some(c) = r.product.captures(m) {
            ins.product.get_or_insert_with(|| c[1].trim().to_string());
        }
        if let Some(c) = r.status.captures(m) {
            ins.status = c[1].parse().ok();
            ins.event = Some(e.idx);
            status_events.push((e.idx, e.file.clone()));
        } else if crate::msi::is_failure(m) && ins.status.is_none() {
            ins.event = Some(e.idx);
        }
    }
    let mut checks: Vec<Check> = checks.into_values().collect();
    let installs: Vec<Install> = installs
        .into_values()
        .filter(|i| i.event.is_some() || i.product.is_some())
        .collect();

    // installations per check: (end event, exit code)
    let mut done: Vec<Vec<(usize, i64)>> = vec![Vec::new(); checks.len()];
    let mut linked = vec![false; installs.len()];
    for run in runs.iter_mut() {
        // the install log of this run gives the result if the runner has none
        let base = |s: &str| crate::report::file_name(s).to_ascii_lowercase();
        let own = run
            .log
            .as_deref()
            .map(base)
            .or_else(|| run.file.as_deref().map(|f| format!("{}.log", base(f))));
        for (i, ins) in installs.iter().enumerate() {
            if own.as_deref() == Some(&base(&ins.file)) {
                linked[i] = true;
                run.install_exit = run.install_exit.or(ins.status);
            }
        }
        let exit = run.install_exit.or(run.runner_exit);
        run.failed = exit.is_some_and(|x| !exit_ok(x) && !exit_later(x));
        let hit = find_check(
            &checks,
            &Attempt {
                product: run.product.as_deref(),
                version: run.version.as_deref(),
                file: run.file.as_deref(),
                start: run.event,
            },
            events,
        );
        if let Some(i) = hit {
            run.app = Some(checks[i].app.clone());
            run.app_version = Some(checks[i].version.clone());
            if run.action.as_deref() != Some("uninstall") {
                done[i].extend(exit.map(|x| (run.end_event, x)));
            }
        }
    }
    for (ins, _) in installs.iter().zip(&linked).filter(|(_, l)| !**l) {
        let hit = find_check(
            &checks,
            &Attempt {
                product: ins.product.as_deref(),
                version: ins.version.as_deref(),
                file: Some(crate::report::file_name(&ins.file)),
                start: ins.start_event,
            },
            events,
        );
        if let (Some(i), Some(ev), Some(x)) = (hit, ins.event, ins.status) {
            done[i].push((ev, x));
        }
    }
    for (c, done) in checks.iter_mut().zip(done.iter_mut()) {
        done.sort_unstable();
        let last = done.last().copied();
        c.install_event = last.map(|x| x.0);
        c.install_exit = last.map(|x| x.1);
        c.state = state_of(c).to_string();
    }
    mark_current(&mut checks, events);
    p.apps = apps_of(&checks, events);
    judge_failures(&mut runs, &checks);

    // timeline labels
    for c in &checks {
        let l = format!("{} {}", c.app, c.version).trim().to_string();
        p.labels
            .extend(c.changes.iter().map(|x| (x.event, l.clone())));
    }
    for run in &runs {
        let l = run.label();
        p.labels.push((run.event, l.clone()));
        if run.end_event != run.event {
            p.labels.push((run.end_event, l));
        }
    }
    for (ev, f) in status_events {
        let ins = installs.iter().find(|i| i.file == f);
        let name = ins.and_then(|i| i.product.clone());
        p.labels.push((
            ev,
            name.unwrap_or_else(|| crate::report::file_name(&f).into()),
        ));
    }
    sort_checks(&mut checks);
    p.checks = checks;
    p.runs = runs;
    p.installs = installs;
    p.other_logs = other.into_iter().collect();
    p.checks.iter_mut().for_each(|x| x.device = device);
    p.apps.iter_mut().for_each(|x| x.device = device);
    p.runs.iter_mut().for_each(|x| x.device = device);
    p.installs.iter_mut().for_each(|x| x.device = device);
    p
}

fn sort_checks(checks: &mut [Check]) {
    checks.sort_by(|a, b| {
        (!a.current, state_rank(&a.state), &a.app)
            .cmp(&(!b.current, state_rank(&b.state), &b.app))
            .then(b.last_event.cmp(&a.last_event))
    });
}

fn sort_apps(apps: &mut [App]) {
    apps.sort_by(|a, b| {
        (a.stale, state_rank(&a.state), a.app.to_lowercase()).cmp(&(
            b.stale,
            state_rank(&b.state),
            b.app.to_lowercase(),
        ))
    });
}

impl Run {
    /// Product and version, else the file.
    pub fn label(&self) -> String {
        match (&self.app, &self.product, &self.file) {
            (Some(a), ..) => {
                let v = self.version.as_ref().or(self.app_version.as_ref());
                format!("{a} {}", v.map_or("", |v| v)).trim().to_string()
            }
            (_, Some(p), _) => format!("{p} {}", self.version.as_deref().unwrap_or(""))
                .trim()
                .to_string(),
            (_, _, Some(f)) => f.clone(),
            _ => "Patch My PC ScriptRunner".into(),
        }
    }
}

fn state_of(c: &Check) -> &'static str {
    if c.detection == Some(true) {
        return "installed";
    }
    // an installation after the last time the version was there
    let run = c
        .install_event
        .zip(c.install_exit)
        .filter(|(ev, _)| c.last_found_event.is_none_or(|f| f < *ev));
    if let Some((ev, x)) = run {
        if !exit_ok(x) && !exit_later(x) {
            return "install failed";
        }
        if exit_ok(x) {
            return match c.obs.iter().any(|o| o.1 && o.0 > ev) {
                true => "not found after install",
                false => "not checked after install",
            };
        }
    }
    if c.last_found_event.is_some() {
        return "no longer found";
    }
    match (c.detection, c.requirement) {
        (_, Some(true)) => "update needed",
        (_, Some(false)) => "not applicable",
        (Some(false), None) => "not installed",
        _ => "unknown",
    }
}

/// Same app and same user context.
fn same_app(a: &Check, b: &Check) -> bool {
    a.app.eq_ignore_ascii_case(&b.app) && a.who == b.who
}

fn mark_current(checks: &mut [Check], events: &[Event]) {
    for i in 0..checks.len() {
        let group: Vec<usize> = (0..checks.len())
            .filter(|&j| same_app(&checks[i], &checks[j]))
            .collect();
        let mut cur = i;
        for &j in &group {
            let (a, b) = (&checks[cur], &checks[j]);
            // two versions checked side by side (app and update): the higher
            // one; otherwise the one checked last
            let overlap = a.first_event < b.last_event && b.first_event < a.last_event;
            let close = match (events[a.last_event].utc, events[b.last_event].utc) {
                (Some(x), Some(y)) => (x - y).num_hours().abs() < WINDOW_HOURS,
                _ => false,
            };
            let better = if overlap && close {
                cmp_version(&b.version, &a.version) == Ordering::Greater
            } else {
                b.last_event > a.last_event
            };
            if better {
                cur = j;
            }
        }
        checks[i].current = cur == i;
        checks[i].superseded_by = (cur != i).then(|| checks[cur].version.clone());
    }
}

fn apps_of(checks: &[Check], events: &[Event]) -> Vec<App> {
    let newest = checks.iter().filter_map(|c| events[c.last_event].utc).max();
    let mut out: Vec<App> = Vec::new();
    for cur in checks.iter().filter(|c| c.current) {
        let group: Vec<&Check> = checks.iter().filter(|c| same_app(c, cur)).collect();
        let last_event = group.iter().map(|c| c.last_event).max().unwrap_or(0);
        let mut a = App {
            app: cur.app.clone(),
            version: cur.version.clone(),
            state: cur.state.clone(),
            context: cur.context.clone(),
            versions: group.len(),
            last_event,
            stale: match (newest, events[last_event].utc) {
                (Some(n), Some(t)) => n - t > chrono::Duration::days(STALE_DAYS),
                _ => false,
            },
            ..Default::default()
        };
        let install = group
            .iter()
            .filter(|c| c.install_event.is_some())
            .max_by_key(|c| c.install_event);
        if let Some(c) = install {
            a.install_version = Some(c.version.clone());
            a.install_event = c.install_event;
            a.install_exit = c.install_exit;
        }
        // last sign of any version, and the first check that misses it
        let seen = group
            .iter()
            .flat_map(|c| c.obs.iter().filter(|o| o.2).map(move |o| (o.0, o.1, c)))
            .max_by_key(|x| x.0);
        if let Some((ev, det, c)) = seen {
            let gone = group
                .iter()
                .flat_map(|c| c.obs.iter())
                .filter(|o| o.0 > ev && o.1 == det && !o.2)
                .map(|o| o.0)
                .min();
            // "older version not found" right after "found" is no loss
            if a.state != "installed" && gone.is_some() {
                a.last_found_event = Some(ev);
                a.lost_event = gone;
                a.lost_version = det.then(|| c.version.clone());
            }
        }
        out.push(a);
    }
    sort_apps(&mut out);
    out
}

/// Failed runs: solved later? Was the app gone afterwards?
fn judge_failures(runs: &mut [Run], checks: &[Check]) {
    for i in 0..runs.len() {
        if !runs[i].failed {
            continue;
        }
        let Some(app) = runs[i].app.clone() else {
            let p = runs[i].product.clone();
            runs[i].resolved = runs[i + 1..]
                .iter()
                .any(|r| p.is_some() && r.product == p && r.install_exit.is_some_and(exit_ok));
            continue;
        };
        let (start, end) = (runs[i].event, runs[i].end_event);
        let obs = || {
            checks
                .iter()
                .filter(|c| c.app.eq_ignore_ascii_case(&app))
                .flat_map(|c| c.obs.iter())
        };
        let before = obs().any(|o| o.0 < start && o.2);
        let back = obs().filter(|o| o.0 > end && o.2).map(|o| o.0).min();
        let gone = obs().any(|o| o.0 > end && !o.1 && !o.2 && back.is_none_or(|b| o.0 < b));
        let found = obs().any(|o| o.0 > end && o.1 && o.2);
        let later = runs[i + 1..].iter().any(|r| {
            r.app.as_deref() == Some(&app)
                && r.action.as_deref() != Some("uninstall")
                && r.install_exit.is_some_and(exit_ok)
        });
        let run = &mut runs[i];
        run.gone_after = before && gone;
        run.back_event = back.filter(|_| run.gone_after);
        run.resolved = found || later;
    }
}

/// Order of the states, problems first.
pub fn state_rank(s: &str) -> u8 {
    match s {
        "install failed" => 0,
        "not found after install" => 1,
        "update needed" => 2,
        "no longer found" => 3,
        "not installed" => 4,
        "unknown" => 5,
        "not checked after install" => 6,
        "installed" => 7,
        _ => 8,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::plain;

    fn no_name(_: u32) -> String {
        String::new()
    }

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
        let p = build(&ev, &[]);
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
        assert_eq!(fab.state, "installed");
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
        let p = build(&ev, &[]);
        assert_eq!(p.runs.len(), 1);
        assert_eq!(p.runs[0].runner.as_deref(), Some("2.1.0.0"));
        assert_eq!(p.runs[0].file.as_deref(), Some("ContosoReaderUpd.msp"));
        assert_eq!(p.runs[0].install_exit, Some(1603));
        assert_eq!(p.runs[0].runner_exit, Some(1603));
        assert_eq!(p.installs.len(), 1);
        assert_eq!(p.installs[0].product.as_deref(), Some("Contoso Reader"));
        assert_eq!(p.installs[0].status, Some(1603));
        assert_eq!(p.checks[0].state, "install failed");
        assert_eq!(p.checks[0].install_exit, Some(1603));
        assert!(sensitive(&ev).contains(&("host".into(), "PC-CONTOSO01".into())));
        // an error is masked before it is shortened (#143)
        let mut p = p;
        p.runs[0].errors = vec![format!("{} Kim", "x".repeat(297))];
        let same = |s: &str| s.to_string();
        let mask = |s: &str| s.replace("Kim", "<user-1>");
        let errors = p
            .for_report(&|_| None, &mask, &same, &same, &no_name)
            .runs
            .remove(0);
        assert_eq!(errors.errors, ["x".repeat(297) + " "]);
        assert!(is_pmpc_path(
            "C:/Users/x/AppData/Local/Temp/PatchMyPC-SoftwareDetectionScript.log"
        ));
        assert!(!is_pmpc_path("Logs/IntuneManagementExtension.log"));
    }
}
