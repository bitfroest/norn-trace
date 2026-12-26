//! What each source of the table says, read from the analysis. Of every source only
//! its last result about a thing and a user.

use super::{judge, table, Answer, Claim, Place, Question, Remark, Stands, Subject};
use crate::assess::boot_marker;
use crate::contradict::Found;
use crate::evidence::clock;
use crate::flows::{self, exit_ok};
use crate::installs::Attempts;
use crate::model::{Account, Elevated, Event, Flow, FlowStep};
use crate::parse::dsreg::DsregState;
use crate::restarts::{needed, Pending, State};
use crate::state::{guid_key, AppState};
use crate::timeline::Stated;
use crate::users;
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// The sources that are read here and not by a pattern of the table.
#[cfg(test)]
pub(super) const BY_CODE: &[(&str, &str)] = &[
    ("app-installed", "detection"),
    ("app-installed", "agent-exit"),
    ("app-installed", "package-exit"),
    ("app-installed", "msi-events"),
    ("app-installed", "msi-log"),
    ("app-installed", "stored-state"),
    ("user-signed-in", "dsregcmd"),
    ("user-signed-in", "mdm-token"),
    ("user-signed-in", "agent-session"),
    ("restart-due", "signs-set"),
    ("restart-due", "start"),
    ("restart-due", "windows-asks"),
    ("restart-due", "exit-3010"),
    ("restart-due", "signs-none"),
];

/// The parts of the analysis that are asked. Each device answers for itself.
pub struct Input<'a> {
    pub events: &'a [Event],
    pub flows: &'a [Flow],
    /// App per event.
    pub subject: &'a [Option<String>],
    pub attempts: &'a Attempts,
    pub apps: &'a [AppState],
    /// Outputs of `dsregcmd /status`: file and content.
    pub dsreg: &'a [(String, DsregState)],
    /// The device of each of them.
    pub dsreg_on: &'a [u32],
    /// When the packages were made.
    pub stated: &'a [Stated],
    /// By device.
    pub pending: &'a [(u32, Pending)],
    pub contradictions: &'a [Found],
}

/// What one device says.
struct On<'a> {
    all: &'a Input<'a>,
    device: u32,
}

impl<'a> std::ops::Deref for On<'a> {
    type Target = Input<'a>;
    fn deref(&self) -> &Input<'a> {
        self.all
    }
}

impl<'a> On<'a> {
    fn entries(&self) -> impl Iterator<Item = &'a Event> {
        let device = self.device;
        self.all.events.iter().filter(move |e| e.device == device)
    }
}

/// The answers to every question the package says something about.
pub fn answers(p: &Input) -> Vec<Answer> {
    let mut devices: BTreeSet<u32> = p.events.iter().map(|e| e.device).collect();
    devices.extend(p.apps.iter().map(|a| a.device).chain(p.dsreg_on.to_vec()));
    devices.extend(p.pending.iter().map(|x| x.0));
    let mut out = Vec::new();
    for device in devices {
        let on = &On { all: p, device };
        let from = out.len();
        out.extend(apps(on));
        out.extend(updates(p.events, device));
        out.extend(signed_in(on));
        out.extend(restart(on));
        out[from..].iter_mut().for_each(|a| a.device = device);
    }
    for (i, c) in p.contradictions.iter().enumerate() {
        if let Some(a) = out.iter_mut().find(|a| covers(a, c)) {
            a.contradictions.push(i);
        }
    }
    out
}

/// Whether the answer shows both sides of the contradiction.
fn covers(a: &Answer, c: &Found) -> bool {
    if a.device != c.device {
        return false;
    }
    let shown = |side: &Place| {
        a.claims.iter().find(|x| match (side, &x.place) {
            (Place::Entry(i, _), Place::Entry(e, also)) => e == i || also.contains(i),
            (side, place) => side == place,
        })
    };
    let [one, other] = c.places();
    match (shown(&one), shown(&other)) {
        // one that a newer result replaced stands in no report but JSON
        (Some(x), Some(y)) => {
            let listed = |c: &Claim| c.stands != Stands::Earlier;
            a.disputed() && x.yes != y.yes && listed(x) && listed(y)
        }
        // the log side of a stored state is an attempt, whichever line stands for it
        (Some(x), None) if matches!(one, Place::File(..)) => {
            x.stands == Stands::Disagrees && c.app().is_some_and(|id| a.subject.is_app(id))
        }
        _ => false,
    }
}

impl Subject {
    fn is_app(&self, id: &str) -> bool {
        matches!(self, Subject::App(x) if x == id)
    }
}

/// The last result of every source. One with a time, one without and one whose zone
/// is not known cannot be put in an order: each stays (`Claim::at`).
struct Last<'a> {
    q: &'a Question,
    list: BTreeMap<(usize, Option<bool>), Claim>,
}

impl<'a> Last<'a> {
    fn new(q: &'a Question) -> Self {
        let list = BTreeMap::new();
        Last { q, list }
    }
    /// Asked with an id of the table; the tests compare both lists.
    fn put(&mut self, id: &str, yes: bool, says: String, place: Place, at: Time) {
        self.of_attempt(id, yes, says, place, at, None);
    }
    fn of_attempt(
        &mut self,
        id: &str,
        yes: bool,
        says: String,
        place: Place,
        at: Time,
        attempt: Option<usize>,
    ) {
        let Some(source) = self.q.sources.iter().position(|s| s.id == id) else {
            return;
        };
        let key = (source, at.map(|t| t.0));
        if (self.list.get(&key)).is_some_and(|old| old.at > at) {
            return;
        }
        let claim = Claim {
            source,
            yes,
            says,
            place,
            at,
            attempt,
            stands: Stands::Agrees,
        };
        self.list.insert(key, claim);
    }
    /// The claim of the source that rests on this entry.
    fn get(&mut self, id: &str, event: usize) -> Option<&mut Claim> {
        let source = self.q.sources.iter().position(|s| s.id == id)?;
        (self.list.values_mut()).find(|c| {
            c.source == source
                && matches!(&c.place, Place::Entry(i, also) if *i == event || also.contains(&event))
        })
    }
    fn answer(self, subject: Subject, user: String) -> Option<Answer> {
        let question = table().iter().position(|q| std::ptr::eq(q, self.q))?;
        let claims: Vec<Claim> = self.list.into_values().collect();
        (!claims.is_empty()).then(|| judge(question, subject, user, claims))
    }
}

type Time = Option<(bool, DateTime<Utc>)>;

fn question(id: &str) -> &'static Question {
    let mut all = table().iter();
    // the ids are the ones of the embedded table, see the tests
    all.find(|q| q.id == id).expect("a question of the table")
}

fn entry(i: usize) -> Place {
    Place::Entry(i, Vec::new())
}

fn apps(p: &On) -> Vec<Answer> {
    let q = question("app-installed");
    let mut out = Vec::new();
    let mut states: BTreeMap<String, Vec<&AppState>> = BTreeMap::new();
    for x in p.apps.iter().filter(|x| x.device == p.device) {
        states.entry(guid_key(&x.id)).or_default().push(x);
    }
    let installers = installer_logs(p);
    for whole in p.flows {
        let Some(f) = whole.on(p.device) else {
            continue;
        };
        if !matches!(f.kind.as_str(), "win32" | "winget") {
            continue;
        }
        let mut stored = states.remove(&f.id).unwrap_or_default();
        for (user, view) in users::sessions(f) {
            let mut last = Last::new(q);
            steps(p, whole, view, &mut last);
            if user.is_empty() {
                for &(i, code) in installers.get(f.id.as_str()).into_iter().flatten() {
                    let says = format!("an installer returned {code}");
                    let attempt = p.attempts.operation(&f.id, i);
                    let at = clock(&p.events[i]);
                    let ok = exit_ok(code);
                    last.of_attempt("msi-log", ok, says, entry(i), at, attempt);
                }
            }
            if let Some(n) = stored.iter().position(|x| same_target(f, user, x)) {
                let x = stored.remove(n);
                let removed = f.attempts.last().is_some_and(is_removal);
                // one that reports an attempt of the logs adds nothing to it
                if x.attempt.is_empty() {
                    state(x, removed, &mut last);
                }
            }
            if let Some(mut a) = last.answer(Subject::App(f.id.clone()), user.to_string()) {
                a.remarks.extend(unfinished(view, &a));
                out.push(a);
            }
        }
        out.extend(stored.into_iter().filter_map(|x| alone(p, x)));
    }
    out.extend(states.into_values().flatten().filter_map(|x| alone(p, x)));
    out
}

/// Whether the flow has a start without a result where the answer has one.
fn unfinished(view: &Flow, a: &Answer) -> Option<Remark> {
    let starts = |s: &&FlowStep| matches!(s.kind.as_str(), "execute-start" | "download-start");
    let start = view.steps.iter().filter(starts).map(|s| s.event).max();
    let entry = |c: &Claim| match &c.place {
        Place::Entry(i, also) => also.iter().chain([i]).max().copied(),
        Place::File(..) => None,
    };
    let last = a.claims.iter().filter_map(entry).max()?;
    match start {
        Some(s) if s > last => Some(Remark::NewerAttempt(s)),
        _ => (view.outcome == "Started").then_some(Remark::CalledStarted),
    }
}

fn is_removal(a: &crate::model::AppAttempt) -> bool {
    a.action.eq_ignore_ascii_case("uninstall")
}

/// Whether a stored state is about what the logs show for this user: the revision
/// of the last attempt and a session of the app, as far as both are known.
fn same_target(f: &Flow, user: &str, x: &AppState) -> bool {
    let revision = f.attempts.last().map_or("", |a| a.revision.as_str());
    let of_revision = revision.is_empty() || x.version.is_empty() || revision == x.version;
    let sessions: BTreeSet<&str> = match user {
        "" => f.attempts.iter().map(|a| a.session.as_str()).collect(),
        one => [one].into(),
    };
    let known = sessions.iter().any(|s| !s.is_empty()) && !x.context.is_empty();
    of_revision && (!known || sessions.iter().any(|s| s.eq_ignore_ascii_case(&x.context)))
}

/// A stored state no log is about.
fn alone(p: &On, x: &AppState) -> Option<Answer> {
    let mut last = Last::new(question("app-installed"));
    state(x, false, &mut last);
    if x.kind.starts_with("MSI") {
        product(p, &guid_key(&x.id), &mut last);
    }
    let user = match (x.context.as_str(), x.kind.starts_with("MSI")) {
        (who, true) => who.to_string(),
        ("", _) => format!("revision {}", x.version),
        (who, _) => format!("{who}, revision {}", x.version),
    };
    last.answer(Subject::App(guid_key(&x.id)), user)
}

fn state(x: &AppState, removed: bool, last: &mut Last) {
    let ok = match (x.last_error, x.status) {
        (Some(0), Some(60)) => false,
        (Some(0), Some(s)) if x.kind.starts_with("MSI") && s != 70 => return,
        // a new attempt that waits or runs has no error either (contradict.rs)
        (Some(code), s) if exit_ok(&code.to_string()) => {
            if !x.kind.starts_with("MSI") && !s.is_some_and(|s| (1000..2000).contains(&s)) {
                return;
            }
            true
        }
        (Some(_), _) => false,
        (None, Some(70)) => true,
        (None, Some(60)) => false,
        _ => return,
    };
    let says = match x.last_error {
        Some(0) | None => match x.status_text.as_str() {
            "" => "no error is stored".to_string(),
            text => format!("status {text}"),
        },
        Some(code) => format!("error code 0x{code:08X} is stored"),
    };
    let place = Place::File(x.file.clone(), x.line);
    last.put("stored-state", ok != removed, says, place, None);
}

/// Detection and exit codes from the logs of the agent and of the package. `f` is the
/// flow of all devices: `Attempts` counts the attempts in it.
fn steps(p: &Input, f: &Flow, view: &Flow, last: &mut Last) {
    let mut removal = false;
    let mut exit: Option<&FlowStep> = None;
    // the code behind the claims of the agent and of the package
    let (mut agent, mut package) = (None, None);
    for s in &view.steps {
        let at = clock(&p.events[s.event]);
        let attempt = p.attempts.operation(&f.id, s.event);
        let action = attempt.and_then(|n| f.attempts.get(n));
        let removes = match action.filter(|a| !a.action.is_empty()) {
            Some(a) => is_removal(a),
            None => removal,
        };
        match s.kind.as_str() {
            "execute-start" => {
                removal = s.status.eq_ignore_ascii_case("uninstall");
                exit = None;
            }
            "detection" if s.status == "Detected" || s.status == "NotDetected" => {
                let yes = s.status == "Detected";
                let says = match s.detail.split_once(" (×") {
                    Some((_, n)) => {
                        let n = n.trim_end_matches(')');
                        format!("{}, the first of {n} equal results in a row", s.status)
                    }
                    None => s.status.clone(),
                };
                last.of_attempt("detection", yes, says, entry(s.event), at, attempt);
            }
            "exit-code" => {
                exit = Some(s);
                agent = Some((s.status.as_str(), attempt, s.event));
                let yes = exit_ok(&s.status) != removes;
                let says = format!("exit code {}", s.status);
                last.of_attempt("agent-exit", yes, says, entry(s.event), at, attempt);
            }
            "exit-mapping" => {
                let ok = matches!(s.status.as_str(), "Success" | "SoftReboot" | "HardReboot");
                let (says, place) = match exit {
                    Some(x) => (
                        format!("exit code {}, defined as {}", x.status, s.status),
                        Place::Entry(x.event, vec![s.event]),
                    ),
                    None => (format!("defined as {}", s.status), entry(s.event)),
                };
                last.of_attempt("agent-exit", ok != removes, says, place, at, attempt);
            }
            "execute-result" if exit.is_none() => {
                let ok = match s.status.as_str() {
                    "Success" => true,
                    "Failed" => false,
                    _ => continue,
                };
                let says = format!("result {}", s.status);
                last.of_attempt(
                    "agent-exit",
                    ok != removes,
                    says,
                    entry(s.event),
                    at,
                    attempt,
                );
            }
            "psadt-exit" => {
                let line = flows::package_removal(&p.events[s.event]);
                let known = action.filter(|a| !a.action.is_empty());
                if known.is_some_and(|a| is_removal(a) != line) {
                    continue;
                }
                let removes = line;
                package = Some((s.status.as_str(), attempt, s.event));
                let yes = exit_ok(&s.status) != removes;
                let says = format!("exit code {}", s.status);
                last.of_attempt("package-exit", yes, says, entry(s.event), at, attempt);
            }
            _ => {}
        }
    }
    // the same code of the same attempt: the assignment says what it means
    if let (Some((code, of, a)), Some((same, run, b))) = (agent, package) {
        let yes = last.get("agent-exit", a).map(|c| c.yes);
        if let (Some(yes), true) = (yes, code == same && of == run) {
            if let Some(c) = last.get("package-exit", b) {
                c.yes = yes;
            }
        }
    }
}

/// Per app the results in the logs of the Windows Installer: entry and code.
fn installer_logs<'a>(p: &On<'a>) -> HashMap<&'a str, Vec<(usize, &'a str)>> {
    static R: OnceLock<Regex> = OnceLock::new();
    // Always valid: a constant pattern, used by the tests.
    let r =
        R.get_or_init(|| Regex::new(r"(?i)\bInstallation success or error status: (\d+)").unwrap());
    let mut out: HashMap<&str, Vec<(usize, &str)>> = HashMap::new();
    for e in p.entries().filter(|e| e.source == "msi") {
        let Some(app) = p.subject.get(e.idx).and_then(|s| s.as_deref()) else {
            continue;
        };
        if let Some(code) = r.captures(&e.message).and_then(|c| c.get(1)) {
            out.entry(app).or_default().push((e.idx, code.as_str()));
        }
    }
    out
}

/// What Windows Installer wrote about a product in the Application log.
fn product(p: &On, code: &str, last: &mut Last) {
    static R: OnceLock<Regex> = OnceLock::new();
    // Always valid: a constant pattern, used by the tests.
    let r = R.get_or_init(|| {
        Regex::new(r"\[EventID (11707|11708|11724|1033|1034)\] MsiInstaller(?: \([^)]*\))?:(?: Data=[^;]*; Data=[^;]*; Data=[^;]*; Data=(\d+);)?").unwrap()
    });
    for e in p.entries().filter(|e| e.message.contains("MsiInstaller")) {
        let Some(c) = r.captures(&e.message) else {
            continue;
        };
        if crate::state::msi_product(e).is_none_or(|(id, _)| id != code) {
            continue;
        }
        let status = c.get(2).map(|m| m.as_str());
        let yes = match (&c[1], status) {
            ("11707", _) => true,
            ("11708" | "11724", _) => false,
            ("1033", Some(s)) => exit_ok(s),
            ("1034", Some(s)) => !exit_ok(s),
            _ => continue,
        };
        let says = match status.filter(|_| c[1].len() == 4) {
            Some(s) => format!("event {}, status {s}", &c[1]),
            None => format!("event {}", &c[1]),
        };
        last.put("msi-events", yes, says, entry(e.idx), clock(e));
    }
}

pub(super) fn updates(events: &[Event], device: u32) -> Vec<Answer> {
    static R: OnceLock<[Regex; 3]> = OnceLock::new();
    // Always valid: constant patterns, used by the tests.
    let [kb, title, code] = R.get_or_init(|| {
        [
            r"\bKB\d{6,8}\b",
            r"\bupdateTitle=([^;\n]+)",
            r"(?i)\b(?:errorCode|hr|hresult|installResult)=(0x[0-9a-f]+)",
        ]
        .map(|r| Regex::new(r).unwrap())
    });
    let q = question("update-installed");
    let mut asked: HashMap<&str, Vec<usize>> = HashMap::new();
    // source, result, key, entry
    let mut found: Vec<(usize, bool, String, usize)> = Vec::new();
    // an update is named by its id or its KB number; an entry with both ties them
    let mut number: HashMap<String, String> = HashMap::new();
    let mut titles: HashMap<String, String> = HashMap::new();
    for e in events.iter().filter(|e| e.device == device) {
        let by = asked.entry(e.source.as_str()).or_insert_with(|| {
            let of = |s: &super::Source| {
                (s.entries.as_ref()).is_some_and(|x| x.source.is_match(&e.source))
            };
            (0..q.sources.len())
                .filter(|&i| of(&q.sources[i]))
                .collect()
        });
        for &source in by.iter() {
            let Some(x) = &q.sources[source].entries else {
                continue;
            };
            let yes = x.yes.is_match(&e.message);
            if !yes && !x.no.is_match(&e.message) {
                continue;
            }
            let Some(key) = x.key.captures(&e.message).and_then(|c| c.get(1)) else {
                continue;
            };
            let key = key.as_str().to_lowercase();
            let named = title.captures(&e.message).map(|c| c[1].trim().to_string());
            if let Some(t) = named {
                let numbers: BTreeSet<&str> = kb.find_iter(&t).map(|m| m.as_str()).collect();
                if let (Some(one), 1) = (numbers.first(), numbers.len()) {
                    number.insert(key.clone(), one.to_lowercase());
                }
                titles.insert(key.clone(), t);
            }
            found.push((source, yes, key, e.idx));
        }
    }
    let mut by_update: BTreeMap<String, (Last, Option<String>)> = BTreeMap::new();
    for (source, yes, key, i) in found {
        let name = titles.get(&key).cloned();
        let key = number.get(&key).cloned().unwrap_or(key);
        let (last, of) = by_update.entry(key).or_insert_with(|| (Last::new(q), None));
        *of = name.or(of.take());
        let says = match code.captures(&events[i].message).filter(|_| !yes) {
            Some(c) => format!("failed with {}", &c[1]),
            None if yes => "installed".into(),
            None => "failed".into(),
        };
        last.put(
            &q.sources[source].id,
            yes,
            says,
            entry(i),
            clock(&events[i]),
        );
    }
    (by_update.into_iter())
        .filter_map(|(key, (last, title))| {
            let name = title.unwrap_or_else(|| match key.starts_with("kb") {
                true => key.to_uppercase(),
                false => format!("update {key}"),
            });
            last.answer(Subject::Named(name), String::new())
        })
        .collect()
}

/// UTC of a time the collector noted for the package a file is in. The paths alone do
/// not tell it: those of a folder read next to an archive begin with nothing.
fn made(p: &On, file: &str) -> Time {
    let own = p.stated.iter().filter(|s| s.device == p.device);
    let of = own.filter(|s| file.starts_with(&s.root));
    let s = of.max_by_key(|s| s.root.len())?;
    Some((
        false,
        (s.local - Duration::minutes(s.offset_min.into())).and_utc(),
    ))
}

/// Whom an entry without a name can be about, where there are several.
const NOT_NAMED: &str = "a user the entry does not name";

fn signed_in(p: &On) -> Vec<Answer> {
    static R: OnceLock<[Regex; 2]> = OnceLock::new();
    // Always valid: constant patterns, used by the tests.
    let [session, token] = R.get_or_init(|| {
        [
            r"\bProcessing user session \d+, userId: ([0-9a-fA-F-]{36})",
            r"\[EventID 224\][^\n]*DeviceManagement-Enterprise-Diagnostics-Provider[^\n]*HRESULT=(0x[8C][0-9A-Fa-f]{7})",
        ]
        .map(|r| Regex::new(r).unwrap())
    });
    let q = question("user-signed-in");
    let mut accounts: BTreeMap<String, Last> = BTreeMap::new();
    let mut elevated = false;
    let own = p.dsreg.iter().zip(p.dsreg_on);
    for (file, s) in own.filter(|x| *x.1 == p.device).map(|x| x.0) {
        let who = s.execution();
        // a local account never has a token, and no Entra ID user is meant by it
        let (Some(name), false) = (s.account_name(), s.local_account()) else {
            continue;
        };
        let yes = match s.get("AzureAdPrt") {
            Some("YES") => true,
            Some("NO") => false,
            _ => continue,
        };
        if who.account != Account::User {
            continue;
        }
        elevated |= who.elevated == Elevated::Yes;
        let time = s.get("Client Time").and_then(|t| {
            let t = t.trim_end_matches("UTC").trim();
            NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M:%S%.f").ok()
        });
        let at = time.map(|t| (false, t.and_utc()));
        let says = format!("AzureAdPrt: {}", if yes { "YES" } else { "NO" });
        let last = accounts.entry(name.to_string());
        let last = last.or_insert_with(|| Last::new(q));
        let at = at.or_else(|| made(p, file));
        last.put("dsregcmd", yes, says, Place::File(file.clone(), 0), at);
    }
    let mut sessions: BTreeMap<String, usize> = BTreeMap::new();
    let mut refused: Vec<(usize, &str)> = Vec::new();
    for e in p.entries() {
        if flows::is_app_source(&e.source) {
            let user = session.captures(&e.message);
            let user = user.map(|c| flows::session_text(&c[1]));
            if let Some(user) = user.filter(|u| u != "device") {
                sessions.insert(user, e.idx);
            }
        } else if e.message.contains("[EventID 224]") {
            let c = token.captures(&e.message);
            refused.extend(c.and_then(|c| c.get(1)).map(|m| (e.idx, m.as_str())));
        }
    }
    let of_session = |last: &mut Last, i: usize| {
        let at = clock(&p.events[i]);
        last.put(
            "agent-session",
            true,
            "it works for a user".into(),
            entry(i),
            at,
        );
    };
    let refuse = |last: &mut Last| {
        for &(i, code) in &refused {
            let says = format!("no token, {code}");
            last.put("mdm-token", false, says, entry(i), clock(&p.events[i]));
        }
    };
    // the logs know a user by an id, dsregcmd by a name: only where there is one of
    // each can they be the same. One with raised rights can be somebody else.
    let one = accounts.len() <= 1 && sessions.len() <= 1;
    if one && !(elevated && !sessions.is_empty()) {
        let (name, mut last) = (accounts.pop_first()).unwrap_or((String::new(), Last::new(q)));
        let (user, i) = sessions.pop_first().unzip();
        i.into_iter().for_each(|i| of_session(&mut last, i));
        refuse(&mut last);
        let both = !name.is_empty() && user.is_some();
        let user = if name.is_empty() { user } else { Some(name) };
        let mut answer = last.answer(Subject::Device, user.unwrap_or_default());
        if let Some(a) = answer.as_mut().filter(|_| both) {
            a.remarks.push(Remark::OneUser);
        }
        return answer.into_iter().collect();
    }
    for (user, i) in sessions {
        let last = accounts.entry(user).or_insert_with(|| Last::new(q));
        of_session(last, i);
    }
    let mut nobody = Last::new(q);
    refuse(&mut nobody);
    (accounts.into_iter())
        .chain([(NOT_NAMED.to_string(), nobody)])
        .filter_map(|(user, last)| last.answer(Subject::Device, user))
        .collect()
}

fn restart(p: &On) -> Option<Answer> {
    let mut last = Last::new(question("restart-due"));
    let put = |last: &mut Last, id: &str, yes: bool, says: String, i: usize| {
        last.put(id, yes, says, entry(i), clock(&p.events[i]));
    };
    let flows = p.flows.iter().filter_map(|f| f.on(p.device));
    let codes = (flows.flat_map(|f| &f.steps))
        .filter(|s| s.kind == "exit-code" && s.status == "3010")
        .map(|s| s.event);
    let lines = (p.entries())
        .filter(|e| needed::toolkit_line(e) || needed::installer_line(e))
        .map(|e| e.idx);
    for i in codes.chain(lines) {
        put(&mut last, "exit-3010", true, "exit code 3010".into(), i);
    }
    let mut start = None;
    for e in p.entries().filter(|e| e.source.starts_with("evtx:")) {
        let waits = match e.thread.as_str() {
            "21" | "22" => e.component.contains("WindowsUpdateClient"),
            "4" => e.component.ends_with("Windows-Servicing"),
            _ => false,
        };
        if waits {
            let says = format!("event {} asks for one", e.thread);
            put(&mut last, "windows-asks", true, says, e.idx);
        } else if boot_marker(e) && e.utc.is_some() {
            start = start.max(Some((e.utc, e.idx)));
        }
    }
    if let Some((_, i)) = start.filter(|_| !last.list.is_empty()) {
        put(&mut last, "start", false, "Windows started".into(), i);
    }
    let own = p.pending.iter().find(|x| x.0 == p.device).map(|x| &x.1);
    if let Some((pending, file)) = own.and_then(|x| Some((x, x.file.as_ref()?))) {
        let place = Place::File(file.clone(), 0);
        let at = made(p, file);
        let strong = pending.signs.iter();
        let strong = strong.filter(|s| s.set == Some(true) && !s.weak);
        let names: Vec<&str> = strong.map(|s| s.text.as_str()).collect();
        match pending.state {
            State::Yes => {
                let says = format!("set: {}", names.join(", "));
                last.put("signs-set", true, says, place, at);
            }
            State::Weak => {
                let says = "only files to be renamed or deleted at the next start".into();
                last.put("signs-none", false, says, place, at);
            }
            State::NoSign => last.put("signs-none", false, "none is set".into(), place, at),
            State::Unknown => {}
        }
    }
    last.answer(Subject::Device, String::new())
}
