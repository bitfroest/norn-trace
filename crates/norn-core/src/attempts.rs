//! The attempts of an app, one by one. The steps of `flows.rs` are read as a
//! state machine: an attempt goes from its check (detection, applicability)
//! over download and installation to the detection afterwards. A stage that has
//! to be there and is not in the logs makes the attempt `unknown`; nothing is
//! filled in.

use crate::model::{AppAttempt, AttemptState, Event, ExecContext, Flow, Stage, StoredState};
use crate::state::AppState;
use std::collections::BTreeMap;

pub const DETECTION: &str = "Detection";
pub const APPLICABILITY: &str = "Applicability";
pub const DOWNLOAD: &str = "Download";
pub const INSTALLATION: &str = "Installation";
pub const EXIT_CODE: &str = "Exit code";
pub const RESULT: &str = "Result";
pub const AFTERWARDS: &str = "Detection afterwards";

/// What a line says about an app.
#[derive(Debug, Clone, PartialEq)]
pub enum Signal {
    /// The agent begins to process the app: whatever was open is over.
    Processing,
    /// The agent started anew (concerns every app).
    AgentStart,
    /// Revision of the app the agent works on.
    Revision(String),
    /// Error code the agent reports for the attempt.
    Error(u32),
    /// Install or uninstall, where the start itself does not say it.
    Action(&'static str),
    /// A step of the flow: kind, status, detail.
    Step(String, String, String),
}

#[derive(Debug, Clone)]
pub struct Noted {
    pub event: usize,
    /// User of the session the agent processed; none if the log does not say.
    pub user: Option<String>,
    /// From the log of the package, not of the agent.
    pub package: bool,
    pub signal: Signal,
}

/// Where an attempt stands. The order is the order of the stages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum At {
    /// checked only; not an attempt yet
    Check,
    Download,
    Installation,
    Result,
    Afterwards,
}

impl At {
    /// Whether a line of stage `next` can continue an attempt that stands here:
    /// only forwards, everything else begins a new one. A stage may be skipped
    /// (its lines are not in the log), then the attempt is judged as unknown.
    /// The detection afterwards needs a result before it.
    fn leads_to(self, next: At) -> bool {
        match next {
            At::Afterwards => self == At::Result,
            _ => self < next,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Verdict {
    Open,
    Good,
    Bad,
}

#[derive(Debug, Clone)]
struct Open {
    at: At,
    first: usize,
    last: usize,
    user: Option<String>,
    revision: Option<String>,
    error: Option<u32>,
    action: String,
    /// (stage, state, event)
    stages: Vec<(&'static str, String, usize)>,
    download: Option<Verdict>,
    /// The start of the installation is in the log.
    started: bool,
    /// The launch behind the start was seen; the next one is a retry.
    launched: bool,
    /// The agent closed the execution; a later launch is no retry of it.
    complete: bool,
    result: Verdict,
    /// The result comes from the log of the package alone.
    package: bool,
    /// No line of the agent is part of it.
    package_only: bool,
    /// Detected afterwards; none if it was not or could not be checked.
    after: Option<bool>,
    /// A detection between download and installation. It belongs to the next
    /// check if no installation follows.
    recheck: Option<(String, usize)>,
}

impl Open {
    fn new(n: &Noted) -> Open {
        Open {
            at: At::Check,
            first: n.event,
            last: n.event,
            user: n.user.clone(),
            revision: None,
            error: None,
            action: String::new(),
            stages: Vec::new(),
            download: None,
            started: false,
            launched: false,
            complete: false,
            result: Verdict::Open,
            package: false,
            package_only: n.package,
            after: None,
            recheck: None,
        }
    }

    fn put(&mut self, stage: &'static str, state: &str, event: usize) {
        self.last = self.last.max(event);
        match self.stages.iter_mut().find(|s| s.0 == stage) {
            Some(s) => (s.1, s.2) = (state.into(), event),
            None => self.stages.push((stage, state.into(), event)),
        }
    }

    fn uninstall(&self) -> bool {
        self.action.eq_ignore_ascii_case("uninstall")
    }

    /// State and the stage that is missing.
    fn judge(&self) -> (AttemptState, &'static str) {
        use AttemptState::*;
        if self.at == At::Download {
            return match self.download {
                Some(Verdict::Bad) => (Failed, ""),
                Some(Verdict::Good) => (Unknown, INSTALLATION),
                _ => (Unknown, "Download result"),
            };
        }
        if !self.started {
            return (Unknown, INSTALLATION);
        }
        match (self.result, self.after) {
            (Verdict::Open, _) => (Unknown, EXIT_CODE),
            (Verdict::Bad, _) => (Failed, ""),
            (Verdict::Good, None) => (Unknown, AFTERWARDS),
            (Verdict::Good, Some(_)) if self.action.is_empty() => {
                (Unknown, "Action (install or uninstall)")
            }
            (Verdict::Good, Some(found)) if found != self.uninstall() => (Succeeded, ""),
            (Verdict::Good, Some(_)) => (Failed, ""),
        }
    }
}

/// Who ran what a line is about.
pub type Who<'a> = &'a dyn Fn(usize) -> Option<ExecContext>;

fn done(o: Open, events: &[Event], local_only: bool, who: Who) -> Option<AppAttempt> {
    if o.at == At::Check {
        return None;
    }
    let (state, missing) = o.judge();
    let ran = |s: &&(&str, String, usize)| matches!(s.0, INSTALLATION | EXIT_CODE | RESULT);
    let execution = o.stages.iter().find(ran).map(|s| who(s.2));
    // the exit code or result, else the start
    let ran_at = o.stages.iter().rev().find(ran).map(|s| s.2);
    Some(AppAttempt {
        state,
        missing: missing.into(),
        action: o.action,
        revision: o.revision.unwrap_or_default(),
        session: o.user.unwrap_or_default(),
        execution: execution.map(Option::unwrap_or_default),
        error: o.error,
        stored: None,
        device: events.get(o.first).map_or(0, |e| e.device),
        first: o.first,
        last: o.last,
        ran: ran_at,
        by_agent: !o.package_only,
        result_ok: match o.result {
            Verdict::Open => None,
            v => Some(v == Verdict::Good),
        },
        stages: o
            .stages
            .into_iter()
            .map(|(name, state, event)| Stage {
                name: name.into(),
                state,
                time: events.get(event).and_then(|e| e.time_text(local_only)),
            })
            .collect(),
    })
}

/// Key of the attempts nobody else can be told for: lines of a package log
/// without exactly one running installation. User, whether it is one of these, and
/// the device.
type Slot = (Option<String>, bool, u32);

/// The agent and the package write the exit code of one run at most this far apart.
const SAME_EXIT_SECONDS: i64 = 60;
/// The agent gives an installer an hour unless the app says otherwise.
const LONGEST_RUN_MINUTES: i64 = 60;

#[derive(Default)]
struct Machine<'a> {
    events: &'a [Event],
    open: BTreeMap<Slot, Open>,
    out: Vec<Open>,
    /// Index into `out` of installations that ran when the agent was started
    /// anew: only the log of the package can still tell how they ended. By device.
    cut: BTreeMap<u32, Vec<usize>>,
}

impl Machine<'_> {
    /// Time from one event to a later one; none if a time is not known.
    fn between(&self, from: usize, to: usize) -> Option<chrono::Duration> {
        Some(self.events.get(to)?.utc? - self.events.get(from)?.utc?)
    }

    fn device(&self, n: &Noted) -> u32 {
        self.events.get(n.event).map_or(0, |e| e.device)
    }

    /// An exit code of the package that no running installation of the agent
    /// can take: the installation the agent lost by its restart, if there is
    /// exactly one.
    fn end_cut(&mut self, n: &Noted, code: &str) -> bool {
        let device = self.device(n);
        let Some(&[i]) = self.cut.get(&device).map(|l| &l[..]) else {
            return false;
        };
        let longest = chrono::Duration::minutes(LONGEST_RUN_MINUTES);
        if !self
            .between(self.out[i].last, n.event)
            .is_some_and(|d| d <= longest)
        {
            return false;
        }
        self.cut.remove(&device);
        let o = &mut self.out[i];
        o.at = At::Result;
        o.package = true;
        o.result = by_code(code);
        o.put(EXIT_CODE, code, n.event);
        true
    }

    /// The agent tells an exit code of an installation whose start is not in its
    /// log. The package may have told the same one just before.
    fn adopt(&mut self, slot: &Slot, n: &Noted, code: &str) {
        let known = self.open.get(slot);
        if slot.1 || known.is_some_and(|o| o.at > At::Check) {
            return;
        }
        let from: Slot = (None, true, slot.2);
        let same = self.open.get(&from).is_some_and(|o| {
            let limit = chrono::Duration::seconds(SAME_EXIT_SECONDS);
            o.at == At::Result
                && o.stages.iter().any(|s| s.0 == EXIT_CODE && s.1 == code)
                && self.between(o.last, n.event).is_some_and(|d| d <= limit)
        });
        if !same {
            return;
        }
        let before = self.open.remove(slot);
        if let Some(mut o) = self.open.remove(&from) {
            o.user = n.user.clone();
            o.package_only = false;
            if let Some(b) = before {
                o.first = o.first.min(b.first);
                o.revision = o.revision.or(b.revision);
                if o.action.is_empty() {
                    o.action = b.action;
                }
                o.stages.splice(0..0, b.stages);
            }
            self.open.insert(slot.clone(), o);
        }
    }

    fn close(&mut self, slot: &Slot) -> Option<Open> {
        let o = self.open.remove(slot)?;
        if o.at != At::Check {
            self.out.push(o.clone());
        }
        Some(o)
    }

    /// The open attempt, moved on to `next`; a new one if it cannot go there.
    fn go(&mut self, slot: &Slot, n: &Noted, next: At) -> &mut Open {
        let fits = self.open.get(slot).is_some_and(|o| o.at.leads_to(next));
        if !fits {
            self.close(slot);
        }
        let o = self
            .open
            .entry(slot.clone())
            .or_insert_with(|| Open::new(n));
        if next > At::Download {
            // the check right before the installation adds nothing
            o.recheck = None;
        }
        o.at = next;
        o.last = o.last.max(n.event);
        o
    }

    fn feed(&mut self, n: &Noted) {
        let device = self.device(n);
        let mut slot: Slot = (n.user.clone(), n.package, device);
        if n.package {
            // the package says nothing about the session: it belongs to the
            // installation of the agent that is running, if there is exactly one
            let running: Vec<&Slot> = self
                .open
                .iter()
                .filter(|(k, _)| k.2 == device)
                .filter(|(k, o)| !k.1 && matches!(o.at, At::Installation | At::Result))
                .map(|(k, _)| k)
                .collect();
            match running[..] {
                [one] => slot = one.clone(),
                [] => {
                    if let Signal::Step(kind, code, _) = &n.signal {
                        if kind == "psadt-exit" && self.end_cut(n, code) {
                            return;
                        }
                    }
                }
                // it is one of them; the agent tells its exit code itself
                _ => return,
            }
        }
        match &n.signal {
            Signal::AgentStart => {
                let mine = |k: &&Slot| k.2 == device;
                let all: Vec<Slot> = self.open.keys().filter(mine).cloned().collect();
                let mut cut = Vec::new();
                for s in all {
                    if let Some(o) = self.close(&s) {
                        if o.at == At::Installation && o.started {
                            cut.push(self.out.len() - 1);
                        }
                    }
                }
                self.cut.insert(device, cut);
            }
            Signal::Processing => {
                self.close(&slot);
            }
            Signal::Revision(v) => {
                if self
                    .open
                    .get(&slot)
                    .is_some_and(|o| o.revision.as_ref().is_some_and(|r| r != v))
                {
                    self.close(&slot);
                }
                self.open
                    .entry(slot)
                    .or_insert_with(|| Open::new(n))
                    .revision = Some(v.clone());
            }
            Signal::Error(v) => {
                if let Some(o) = self.open.get_mut(&slot).filter(|o| o.at != At::Check) {
                    o.error = Some(*v);
                }
            }
            Signal::Action(a) => {
                let o = self.open.entry(slot).or_insert_with(|| Open::new(n));
                if o.action.is_empty() {
                    o.action = (*a).into();
                }
            }
            Signal::Step(kind, status, detail) => self.step(&slot, n, kind, status, detail),
        }
    }

    fn step(&mut self, slot: &Slot, n: &Noted, kind: &str, status: &str, detail: &str) {
        let e = n.event;
        let at = self.open.get(slot).map(|o| o.at);
        match kind {
            "detection" => self.detection(slot, n, status),
            "applicability" => {
                let mut o = match at {
                    Some(At::Check) => self.open.remove(slot),
                    // no installation followed: the detection before this line
                    // was the first step of the next check
                    Some(_) => self.close(slot).and_then(|old| {
                        old.recheck.map(|(state, at)| {
                            let mut o = Open::new(n);
                            o.first = at;
                            o.put(DETECTION, &state, at);
                            o
                        })
                    }),
                    None => None,
                }
                .unwrap_or_else(|| Open::new(n));
                o.put(APPLICABILITY, &with_reason(status, detail), e);
                self.open.insert(slot.clone(), o);
            }
            "download-start" => {
                let same = self
                    .open
                    .get(slot)
                    .is_some_and(|o| o.at == At::Download && o.download == Some(Verdict::Open));
                if !same {
                    let o = self.go(slot, n, At::Download);
                    o.download = Some(Verdict::Open);
                    o.put(DOWNLOAD, "Started", e);
                }
            }
            "hash" if status == "ok" => {}
            "hash" => self.download(slot, n, Verdict::Bad, "Failed"),
            "state" if status == "ErrorDownloadingContent" => {
                self.download(slot, n, Verdict::Bad, "Failed")
            }
            "download-ok" => self.download(slot, n, Verdict::Good, "Done"),
            "download" => match status {
                "Success" => self.download(slot, n, Verdict::Good, "Done"),
                "Failed" => self.download(slot, n, Verdict::Bad, "Failed"),
                // e.g. Timeout: the download goes on in the background
                other => self.download(slot, n, Verdict::Open, other),
            },
            "execute-start" => {
                let o = self.go(slot, n, At::Installation);
                (o.started, o.launched) = (true, false);
                o.action = status.into();
                o.put(INSTALLATION, status, e);
            }
            "installer-start" => {
                // "Create installer process" follows the launch
                let launch = !detail.is_empty() || status == "launch";
                match self.open.get_mut(slot) {
                    Some(o) if o.at == At::Installation && !(launch && o.launched) => {
                        o.launched = true;
                        o.last = e;
                    }
                    before => {
                        // a retry of the same start keeps its action
                        let kept = before
                            .filter(|o| !o.complete)
                            .map(|o| (o.action.clone(), o.revision.clone()));
                        let o = self.go(slot, n, At::Installation);
                        (o.started, o.launched) = (true, true);
                        if let Some((action, revision)) = kept {
                            if o.action.is_empty() {
                                o.action = action;
                            }
                            o.revision = o.revision.take().or(revision);
                        }
                        let text = match o.action.as_str() {
                            "" => "Started".to_string(),
                            a => a.to_string(),
                        };
                        o.put(INSTALLATION, &text, e);
                    }
                }
            }
            "exit-code" => {
                self.adopt(slot, n, status);
                // the package may have told its exit code before the agent did
                if !self
                    .open
                    .get(slot)
                    .is_some_and(|o| o.at == At::Result && o.package)
                {
                    self.go(slot, n, At::Result);
                }
                if let Some(o) = self.open.get_mut(slot) {
                    o.package = false;
                    o.result = by_code(status);
                    o.put(EXIT_CODE, status, e);
                }
            }
            "psadt-exit" => {
                // what the agent says about the exit code stands; a second
                // line of the package replaces the first
                let agent = !slot.1 && at == Some(At::Result);
                if agent && self.open.get(slot).is_some_and(|o| !o.package) {
                    return;
                }
                let o = match self.open.get_mut(slot) {
                    Some(o) if agent => o,
                    _ => self.go(slot, n, At::Result),
                };
                if !o.started {
                    // the log of the package is the installation itself
                    o.started = true;
                    o.put(INSTALLATION, "Package log", e);
                }
                if o.action.is_empty() {
                    o.action = detail.into();
                }
                o.package = true;
                o.result = by_code(status);
                o.put(EXIT_CODE, status, e);
            }
            "exit-mapping" => {
                let o = match at {
                    Some(At::Result) => self.open.get_mut(slot),
                    _ => Some(self.go(slot, n, At::Result)),
                };
                if let Some(o) = o {
                    o.last = e;
                    o.result = match status {
                        "Success" | "SoftReboot" | "HardReboot" => Verdict::Good,
                        _ => Verdict::Bad,
                    };
                }
            }
            "execute-result" => {
                let o = match at {
                    Some(At::Result) => self.open.get_mut(slot),
                    _ => Some(self.go(slot, n, At::Result)),
                };
                let Some(o) = o else { return };
                (o.last, o.complete) = (e, true);
                let has_code = o.stages.iter().any(|s| s.0 == EXIT_CODE);
                match status {
                    "Success" if o.result == Verdict::Open => o.result = Verdict::Good,
                    "Failed" => o.result = Verdict::Bad,
                    _ => {}
                }
                if !has_code {
                    // WinGet apps have no exit code
                    o.put(RESULT, status, e);
                }
            }
            _ => {}
        }
    }

    fn download(&mut self, slot: &Slot, n: &Noted, v: Verdict, text: &str) {
        let at = self.open.get(slot).map(|o| o.at);
        if at.is_some_and(|a| a > At::Download) {
            // a late line of the download says nothing about the installation
            return;
        }
        let o = match at {
            Some(At::Download) => self.open.get_mut(slot),
            _ => Some(self.go(slot, n, At::Download)),
        };
        if let Some(o) = o {
            // a failure stays, however the handler ends
            if o.download != Some(Verdict::Bad) {
                o.download = Some(v);
                o.put(DOWNLOAD, text, n.event);
            }
        }
    }

    fn detection(&mut self, slot: &Slot, n: &Noted, status: &str) {
        let e = n.event;
        match self.open.get_mut(slot) {
            Some(o) if o.at == At::Result => {
                o.at = At::Afterwards;
                o.after = match status {
                    "Detected" => Some(true),
                    "NotDetected" => Some(false),
                    _ => None,
                };
                o.put(AFTERWARDS, status, e);
                self.close(slot);
            }
            Some(o) if o.at == At::Download && o.download != Some(Verdict::Bad) => {
                o.recheck = Some((status.into(), e));
            }
            _ => {
                let known = self
                    .close(slot)
                    .filter(|o| o.at == At::Check && o.stages.is_empty());
                let mut o = known.unwrap_or_else(|| Open::new(n));
                o.put(DETECTION, status, e);
                self.open.insert(slot.clone(), o);
            }
        }
    }
}

/// The state of the applicability with the requirement that was not met.
pub fn with_reason(status: &str, detail: &str) -> String {
    match detail.split_once("not met: ") {
        Some((_, what)) => format!("{status} ({})", what.split(" (×").next().unwrap_or(what)),
        None => status.to_string(),
    }
}

fn by_code(code: &str) -> Verdict {
    match crate::flows::exit_ok(code) {
        true => Verdict::Good,
        false => Verdict::Bad,
    }
}

/// The attempts of one app in the order they began.
pub fn build(noted: &[Noted], events: &[Event], local_only: bool, who: Who) -> Vec<AppAttempt> {
    let mut m = Machine {
        events,
        ..Default::default()
    };
    for n in noted {
        m.feed(n);
    }
    let rest = std::mem::take(&mut m.open);
    m.out.extend(rest.into_values());
    m.out.sort_by_key(|o| o.first);
    m.out
        .into_iter()
        .filter_map(|o| done(o, events, local_only, who))
        .collect()
}

/// Exit code of the installer, else the error code the agent reported. An
/// HRESULT_FROM_WIN32 is the code in it.
pub fn exit_code(a: &AppAttempt) -> Option<u32> {
    let stage = a.stages.iter().find(|s| s.name == EXIT_CODE);
    let exit = stage.and_then(|s| s.state.parse::<i64>().ok());
    exit.map(|c| c as u32).or(a.error).map(|c| match c >> 16 {
        0x8007 => c & 0xFFFF,
        _ => c,
    })
}

/// The installer succeeded and the detection afterwards does not find the app.
pub fn not_found(a: &AppAttempt) -> bool {
    let after = a.stages.iter().find(|s| s.name == AFTERWARDS);
    a.result_ok == Some(true)
        && !a.action.eq_ignore_ascii_case("uninstall")
        && after.is_some_and(|s| s.state == "NotDetected")
}

/// "Not detected after a successful installation", as the agent stores it.
pub(crate) const NOT_DETECTED: u32 = 0x87D1_041C;

/// Whether both are about the same revision for the same session, as far as known.
pub(crate) fn same_target(a: &AppAttempt, x: &AppState) -> bool {
    !a.revision.is_empty()
        && a.revision == x.version
        && !a.session.is_empty()
        && a.session.eq_ignore_ascii_case(&x.context)
}

/// Whether a stored state can be the report of this attempt: revision, session
/// and error code have to be known on both sides and agree.
fn reports(a: &AppAttempt, x: &AppState) -> bool {
    let Some(code) = x.last_error.filter(|_| same_target(a, x)) else {
        return false;
    };
    let stage = |n: &str| a.stages.iter().find(|s| s.name == n);
    let exit = stage(EXIT_CODE).and_then(|s| s.state.parse::<i64>().ok());
    let exit = exit.map(|c| c as u32);
    let missing = stage(AFTERWARDS).is_some_and(|s| s.state == "NotDetected");
    match code {
        NOT_DETECTED => a.state == AttemptState::Failed && missing && exit == Some(0),
        0 => a.state != AttemptState::Failed && (exit == Some(0) || a.error == Some(0)),
        // the exit code itself or as HRESULT_FROM_WIN32
        _ => {
            a.error == Some(code)
                || exit == Some(code)
                || code >> 16 == 0x8007 && exit == Some(code & 0xFFFF)
        }
    }
}

/// Connect the enforcement states of the registry with the attempts they
/// report: the last one that fits, on the device of the state. A state without one
/// stays alone.
pub fn join_stored(flows: &mut [Flow], apps: &mut [AppState]) {
    for x in apps.iter_mut() {
        let id = crate::state::guid_key(&x.id);
        let flow = flows.iter_mut().find(|f| f.id == id);
        let Some(f) = flow.and_then(|f| f.on_mut(x.device)) else {
            continue;
        };
        let n = f.attempts.len();
        if let Some(i) = f.attempts.iter().rposition(|a| reports(a, x)) {
            f.attempts[i].stored = Some(StoredState {
                state: x.status,
                error: x.last_error,
            });
            x.attempt = format!("{} of {n}", i + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Account;
    use crate::parse::cmtrace;
    use AttemptState::*;

    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const KIM: &str = "99999999-aaaa-4bbb-8ccc-000000000001";
    const LEE: &str = "99999999-aaaa-4bbb-8ccc-000000000002";

    /// Records of one log: (thread, text), one second apart from `from` on.
    fn log(source: &str, file: &str, from: usize, lines: &[(u32, String)]) -> Vec<Event> {
        let text: String = lines
            .iter()
            .enumerate()
            .map(|(i, (thread, m))| {
                let t = from + i;
                format!("<![LOG[{m}]LOG]!><time=\"{:02}:{:02}:{:02}.0000000\" date=\"1-15-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"{thread}\" file=\"\">\n", 8 + t / 3600, t / 60 % 60, t % 60)
            })
            .collect();
        cmtrace::parse(&text, source, file, false)
    }

    fn flow(mut events: Vec<Event>) -> Flow {
        for e in events.iter_mut() {
            e.utc = e.local.map(|t| t.and_utc());
        }
        events.sort_by_key(|e| e.utc);
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        let r = crate::flows::build(&events, false);
        assert_eq!(r.flows.len(), 1, "{:?}", r.flows);
        r.flows.into_iter().next().unwrap()
    }

    fn agent(thread: u32, lines: &[String]) -> Flow {
        let lines: Vec<(u32, String)> = lines.iter().map(|l| (thread, l.clone())).collect();
        flow(log("appworkload", "Logs/AppWorkload.log", 0, &lines))
    }

    fn cat(parts: &[Vec<String>]) -> Vec<String> {
        parts.concat()
    }
    fn session(user: &str) -> Vec<String> {
        vec![format!("[Win32App] ..................... Processing user session 1, userId: {user}, userSID:  ..................... ")]
    }
    fn detection(state: &str) -> String {
        format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: {state}.")
    }
    fn check() -> Vec<String> {
        vec![
            format!("[Win32App][V3Processor] Processing subgraph with app ids: {APP}"),
            detection("NotDetected"),
            format!("[Win32App][ApplicabilityActionHandler] Applicability check for policy with id: {APP} resulted in action status: Success and applicability state: Applicable."),
        ]
    }
    fn download() -> Vec<String> {
        vec![
            format!("[Win32App][DownloadActionHandler] Handler invoked for policy with id: {APP} and version: 2"),
            format!("[Win32App] Downloading app on session 1. App: {APP}"),
            format!("[Win32App] Content cache miss for app (id = {APP}, name = Contoso Widget), start downloading..."),
            "[Win32App] file hash validation pass, starts decrypting".into(),
            "[Win32App DO] DO download and decryption is successfully done".into(),
            "[Win32App][DownloadActionHandler] Handler completed with action status: Success.".into(),
            // the agent looks again before it installs
            detection("NotDetected"),
        ]
    }
    fn start(action: &str) -> Vec<String> {
        vec![
            format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: {action} for policy with id: {APP} and version: 2."),
            "[Win32App] ===Step=== Execute retry 0".into(),
            "[Win32App] Launch Win32AppInstaller in machine session".into(),
            "[Win32App] Create installer process successfully.".into(),
        ]
    }
    fn exit(code: i64, meaning: &str) -> Vec<String> {
        vec![
            "[Win32App] Installation is done, collecting result".into(),
            format!("[Win32App] lpExitCode {code}"),
            format!("[Win32App] Set EnforcementStateMessage.ErrorCode {code}"),
            format!("[Win32App] lpExitCode is defined as {meaning}"),
        ]
    }
    fn end(status: &str) -> Vec<String> {
        vec![format!(
            "[Win32App][ExecutionActionHandler] Handler completed with action status: {status}."
        )]
    }
    fn names(a: &AppAttempt) -> Vec<String> {
        a.stages
            .iter()
            .map(|s| format!("{}={}", s.name, s.state))
            .collect()
    }
    fn states(f: &Flow) -> Vec<(AttemptState, &str)> {
        f.attempts
            .iter()
            .map(|a| (a.state, a.missing.as_str()))
            .collect()
    }

    #[test]
    fn every_attempt_stands_for_itself() {
        let f = agent(
            5,
            &cat(&[
                session(KIM),
                check(),
                download(),
                start("Install"),
                exit(1603, "Failed"),
                end("Failed"),
                check(),
                download(),
                start("Install"),
                exit(0, "Success"),
                end("Success"),
                vec![detection("Detected")],
                // later checks are no attempts
                check(),
                check(),
            ]),
        );
        assert_eq!(states(&f), [(Failed, ""), (Succeeded, "")]);
        let (a, b) = (&f.attempts[0], &f.attempts[1]);
        let head = [
            "Detection=NotDetected",
            "Applicability=Applicable",
            "Download=Done",
            "Installation=Install",
        ];
        assert_eq!(names(a), [&head[..], &["Exit code=1603"]].concat());
        assert_eq!(
            names(b),
            [&head[..], &["Exit code=0", "Detection afterwards=Detected"]].concat()
        );
        assert_eq!((a.error, b.error), (Some(1603), Some(0)));
        for x in [a, b] {
            assert_eq!((x.revision.as_str(), x.action.as_str()), ("2", "Install"));
            assert_eq!(x.session, format!("user {KIM}"));
            assert_eq!(x.execution.as_ref().unwrap().account, Account::System);
            assert!(x.stages.iter().all(|s| s.time.is_some()));
        }
        assert!(a.last < b.first);
    }

    #[test]
    fn two_users_are_two_attempts() {
        let one = |user: &str, thread: u32| -> Vec<(u32, String)> {
            cat(&[session(user), check(), download(), start("Install")])
                .into_iter()
                .map(|l| (thread, l))
                .collect()
        };
        let mut lines = one(KIM, 5);
        // the second user while the first installation runs
        lines.extend(one(LEE, 6));
        let mut rest = |thread: u32, code: i64, meaning: &str, found: &str| {
            for l in cat(&[exit(code, meaning), end("Success"), vec![detection(found)]]) {
                lines.push((thread, l));
            }
        };
        rest(5, 0, "Success", "Detected");
        rest(6, 0, "Success", "NotDetected");
        let f = flow(log("appworkload", "Logs/AppWorkload.log", 0, &lines));
        assert_eq!(states(&f), [(Succeeded, ""), (Failed, "")]);
        assert_eq!(f.attempts[0].session, format!("user {KIM}"));
        assert_eq!(f.attempts[1].session, format!("user {LEE}"));
    }

    #[test]
    fn a_restart_in_the_middle_is_unknown() {
        for (before, missing) in [
            (cat(&[check(), download()]), INSTALLATION),
            (cat(&[check(), download(), start("Install")]), EXIT_CODE),
            (
                cat(&[
                    check(),
                    start("Install"),
                    exit(0, "Success"),
                    end("Success"),
                ]),
                AFTERWARDS,
            ),
        ] {
            let mut events = log(
                "appworkload",
                "Logs/AppWorkload.log",
                0,
                &before.iter().map(|l| (5, l.clone())).collect::<Vec<_>>(),
            );
            events.extend(log(
                "intunemanagementextension",
                "Logs/IntuneManagementExtension.log",
                100,
                &[(1, "Agent Started in OnStart".into())],
            ));
            // what comes behind the restart does not complete the attempt
            events.extend(log(
                "appworkload",
                "Logs/AppWorkload.log",
                200,
                &[(5, detection("Detected"))],
            ));
            let f = flow(events);
            assert_eq!(states(&f), [(Unknown, missing)]);
        }
    }

    #[test]
    fn a_missing_start_is_unknown_and_never_failed() {
        for (code, meaning) in [(1603, "Failed"), (0, "Success")] {
            let f = agent(
                5,
                &cat(&[
                    // the last line the rotation left of the start
                    vec![format!(
                        "[Win32App] SetCurrentDirectory: C:\\Windows\\IMECache\\{APP}_2"
                    )],
                    exit(code, meaning),
                    end("Success"),
                    vec![detection("Detected")],
                ]),
            );
            assert_eq!(states(&f), [(Unknown, INSTALLATION)]);
            assert_eq!(f.attempts[0].revision, "2");
            assert_eq!(names(&f.attempts[0])[0], format!("Exit code={code}"));
        }
    }

    #[test]
    fn a_rotation_in_the_middle_does_not_cut_the_attempt() {
        let part = |lines: Vec<String>| lines.into_iter().map(|l| (5, l)).collect::<Vec<_>>();
        let mut events = log(
            "appworkload",
            "Logs/AppWorkload-20260115-080100.log",
            0,
            &part(cat(&[session(KIM), check(), start("Install")])),
        );
        events.extend(log(
            "appworkload",
            "Logs/AppWorkload.log",
            60,
            &part(cat(&[
                exit(0, "Success"),
                end("Success"),
                vec![detection("Detected")],
            ])),
        ));
        let f = flow(events);
        assert_eq!(states(&f), [(Succeeded, "")]);
        assert_eq!(f.attempts[0].session, format!("user {KIM}"));
    }

    #[test]
    fn a_thread_number_means_nothing_after_a_restart() {
        let bare = "[Win32App] lpExitCode is defined as Success!".to_string();
        let part = |file, from, lines: Vec<String>| {
            let lines: Vec<(u32, String)> = lines.into_iter().map(|l| (5, l)).collect();
            log("appworkload", file, from, &lines)
        };
        let old = part("Logs/AppWorkload-20260115-080100.log", 0, check());
        let new = part("Logs/AppWorkload.log", 90, vec![bare]);
        let last = |f: &Flow| f.steps.last().unwrap().kind.clone();
        let same = flow([old.clone(), new.clone()].concat());
        assert_eq!(last(&same), "exit-mapping");
        let start = log(
            "intunemanagementextension",
            "Logs/IntuneManagementExtension.log",
            60,
            &[(1, "Agent Started in OnStart".into())],
        );
        let restarted = flow([old, start, new].concat());
        assert_ne!(last(&restarted), "exit-mapping");
    }

    #[test]
    fn a_retry_inside_the_handler_is_an_attempt_of_its_own() {
        let launch = vec![
            "[Win32App] ===Step=== Execute retry 1".to_string(),
            "[Win32App] Launch Win32AppInstaller in machine session".to_string(),
            "[Win32App] Create installer process successfully.".to_string(),
        ];
        let f = agent(
            5,
            &cat(&[
                check(),
                start("Install"),
                exit(1618, "Retry"),
                launch,
                exit(0, "Success"),
                end("Success"),
                vec![detection("Detected")],
            ]),
        );
        assert_eq!(states(&f), [(Failed, ""), (Succeeded, "")]);
        assert_eq!(f.attempts[1].action, "Install");
        assert_eq!(f.attempts[1].revision, "2");
    }

    #[test]
    fn downloads_without_an_installation() {
        let failed = format!("[Win32App][ReportingManager] Download state for app with id: {APP} has been updated. Report delta: {{\"EnforcementState\":{{\"OldValue\":\"InProgress\",\"NewValue\":\"ErrorDownloadingContent\"}},\"EnforcementErrorCode\":{{\"OldValue\":null,\"NewValue\":-2016214939}}}}");
        let begun = download()[..3].to_vec();
        let handler = |s: &str| {
            vec![format!(
                "[Win32App][DownloadActionHandler] Handler completed with action status: {s}."
            )]
        };
        let f = agent(
            5,
            &cat(&[
                check(),
                begun.clone(),
                vec![failed],
                handler("Failed"),
                check(),
                begun,
                handler("Timeout"),
                check(),
                download(),
                // the detection of the next check is no part of the attempt
                check()[1..].to_vec(),
            ]),
        );
        assert_eq!(
            states(&f),
            [
                (Failed, ""),
                (Unknown, "Download result"),
                (Unknown, INSTALLATION)
            ]
        );
        assert_eq!(f.attempts[0].error, Some(0x87D3_0065_u32));
        assert_eq!(names(&f.attempts[1])[2], "Download=Timeout");
        assert!(f.attempts.iter().all(|a| a.execution.is_none()));
    }

    #[test]
    fn an_uninstallation_wants_the_app_gone() {
        let run = |found: &str| {
            let f = agent(
                5,
                &cat(&[
                    check(),
                    start("Uninstall"),
                    exit(0, "Success"),
                    end("Success"),
                    vec![detection(found)],
                ]),
            );
            f.attempts[0].state
        };
        assert_eq!(run("NotDetected"), Succeeded);
        assert_eq!(run("Detected"), Failed);
        // the check itself failed: nobody knows
        assert_eq!(run("NotComputed"), Unknown);
    }

    /// Not found afterwards is a failure of an installation only.
    #[test]
    fn only_an_installed_app_can_be_missing() {
        let run = |action: &str, code: i64, state: &str, found: &str| {
            let lines = [
                check(),
                start(action),
                exit(code, state),
                end(state),
                vec![detection(found)],
            ];
            not_found(&agent(5, &cat(&lines)).attempts[0])
        };
        assert!(run("Install", 0, "Success", "NotDetected"));
        assert!(!run("Install", 0, "Success", "Detected"));
        assert!(!run("Install", 1603, "Failed", "NotDetected"));
        assert!(!run("Uninstall", 0, "Success", "NotDetected"));
    }

    /// The agent writes a code of Windows as HRESULT, the installer as it is.
    #[test]
    fn the_same_code_in_both_ways_of_writing() {
        let code = |c: i64| {
            let lines = [check(), start("Install"), exit(c, "Failed"), end("Failed")];
            exit_code(&agent(5, &cat(&lines)).attempts[0])
        };
        assert_eq!(code(1603), Some(1603));
        assert_eq!(code(-2147023293), Some(1603));
        assert_eq!(code(-2016345060), Some(0x87D1_041C));
    }

    #[test]
    fn a_package_log_belongs_to_the_running_installation() {
        let text = |m: &str| (77, m.to_string());
        let package = |from: usize, line: &str| {
            log(
                "psadt",
                "Logs/Contoso_PSAppDeployToolkit_Install.log",
                from,
                &[
                    text(&format!("The folder is C:\\Windows\\IMECache\\{APP}_2")),
                    text(line),
                ],
            )
        };
        let ok = "Installation completed in [4] seconds with exit code [0].";
        let lines = |l: Vec<String>| l.into_iter().map(|l| (5, l)).collect::<Vec<_>>();
        let mut events = log(
            "appworkload",
            "Logs/AppWorkload.log",
            0,
            &lines(cat(&[check(), start("Install")])),
        );
        events.extend(package(20, ok));
        events.extend(log(
            "appworkload",
            "Logs/AppWorkload.log",
            30,
            &lines(cat(&[
                exit(0, "Success"),
                end("Success"),
                vec![detection("Detected")],
            ])),
        ));
        assert_eq!(states(&flow(events)), [(Succeeded, "")]);

        // alone it tells the installation, but not whether the app is there
        assert_eq!(states(&flow(package(0, ok))), [(Unknown, AFTERWARDS)]);
        let bad = "Installation failed with exit code [1603].";
        let f = flow(package(0, bad));
        assert_eq!(states(&f), [(Failed, "")]);
        assert_eq!(names(&f.attempts[0])[0], "Installation=Package log");
    }

    /// One installation is one attempt, whichever logs it stands in (#117).
    #[test]
    fn an_installation_in_two_logs_counts_once() {
        let lines = |thread: u32, l: Vec<String>| -> Vec<(u32, String)> {
            l.into_iter().map(|l| (thread, l)).collect()
        };
        let work =
            |from: usize, l: &[(u32, String)]| log("appworkload", "Logs/AppWorkload.log", from, l);
        let package = |from: usize, code: i64| {
            log(
                "psadt",
                "Logs/Contoso_Install.log",
                from,
                &lines(
                    77,
                    vec![
                        format!("The folder is C:\\Windows\\IMECache\\{APP}_2"),
                        format!("Installation completed in [4] seconds with exit code [{code}]."),
                    ],
                ),
            )
        };
        let result = |code: i64, meaning: &str, status: &str, found: &str| {
            cat(&[exit(code, meaning), end(status), vec![detection(found)]])
        };
        let restart = |from: usize| {
            log(
                "intunemanagementextension",
                "Logs/IntuneManagementExtension.log",
                from,
                &[(1, "Agent Started in OnStart".into())],
            )
        };

        // two users at the same time: the agent tells whose result it is
        let run = |user: &str| cat(&[session(user), check(), start("Install")]);
        let both = [
            work(0, &lines(5, run(KIM))),
            work(20, &lines(6, run(LEE))),
            package(40, 0),
            work(50, &lines(5, result(0, "Success", "Success", "Detected"))),
            package(60, 1603),
            work(
                70,
                &lines(6, result(1603, "Failed", "Failed", "NotDetected")),
            ),
        ];
        assert_eq!(
            states(&flow(both.concat())),
            [(Succeeded, ""), (Failed, "")]
        );

        // the start is not in the log of the agent any more
        let tail = |code, meaning: &str, status: &str| {
            let head = format!("[Win32App] SetCurrentDirectory: C:\\Windows\\IMECache\\{APP}_2");
            let l = cat(&[vec![head], result(code, meaning, status, "Detected")]);
            work(10, &lines(5, l))
        };
        let f = flow([package(8, 0), tail(0, "Success", "Success")].concat());
        assert_eq!(states(&f), [(Succeeded, "")]);
        assert_eq!(f.attempts[0].revision, "2");
        // another code is another installation
        let f = flow([package(8, 1603), tail(0, "Success", "Success")].concat());
        assert_eq!(f.attempts.len(), 2);

        // the agent was restarted while the installer went on
        let cut = work(0, &lines(5, cat(&[check(), start("Install")])));
        let f = flow([cut.clone(), restart(20), package(60, 1603)].concat());
        assert_eq!(states(&f), [(Failed, "")]);
        assert_eq!(f.attempts[0].revision, "2");
        let f = flow([cut.clone(), restart(20), package(60, 0)].concat());
        assert_eq!(states(&f), [(Unknown, AFTERWARDS)]);
        // only its own one: the second, or one much later, stands for itself
        let two = [cut.clone(), restart(20), package(60, 0), package(90, 0)];
        assert_eq!(flow(two.concat()).attempts.len(), 2);
        let late = [cut, restart(20), package(3 * 3600, 0)];
        assert_eq!(flow(late.concat()).attempts.len(), 2);
    }

    #[test]
    fn the_history_is_the_last_attempt() {
        let f = agent(
            5,
            &cat(&[
                check(),
                download(),
                start("Install"),
                exit(0, "Success"),
                end("Success"),
                vec![detection("Detected")],
                check(),
            ]),
        );
        let of = |f: &Flow| -> Vec<String> {
            f.history
                .iter()
                .map(|s| format!("{}={}", s.name, s.state))
                .collect()
        };
        let mut want = names(&f.attempts[0]);
        want.push(format!("Final state={}", f.outcome));
        assert_eq!(of(&f), want);
        assert!(want.contains(&"Applicability=Applicable".to_string()));

        // an app that was only checked has these stages too
        let f = agent(5, &check());
        assert!(f.attempts.is_empty());
        assert_eq!(
            of(&f),
            [
                "Detection=NotDetected",
                "Applicability=Applicable",
                "Final state=Not detected"
            ]
        );
    }

    #[test]
    fn applicability_names_the_requirement_that_is_not_met() {
        let state = |line: &str| {
            let f = agent(
                5,
                &[
                    detection("NotDetected"),
                    "[Win32App] RequiredOSArchitecture: 32,is64BitOperatingSystem: True,AllowedArchitectures: X64,applicability: ApplicableBuild: 26300.".into(),
                    line.into(),
                    format!("[Win32App][ApplicabilityActionHandler] Applicability check for policy with id: {APP} resulted in action status: Success and applicability state: NotApplicable."),
                    // of another app
                    "[Win32App] Checked Powershell script exitCode: 0 Operator: 1, result of requirementMet: False".into(),
                ],
            );
            assert_eq!(f.history[1].name, APPLICABILITY);
            f.history[1].state.clone()
        };
        assert_eq!(
            state("[Win32App] Checked Powershell script exitCode: 0 EnforceSignatureCheck: 0 RunAs32Bit: 0 InstallExRunAs: 1, Operator: 1, result of requirementMet: False"),
            "NotApplicable (requirement rule: Powershell script)"
        );
        assert_eq!(
            state("[Win32App] applicationRequirementMetadata RequiredFreespace: 11.00, availableFreeSpaceInMB: 1.00 on Drive C:\\, applicability: NotApplicable."),
            "NotApplicable (RequiredFreespace)"
        );
        // nothing says which one: nothing is named
        assert_eq!(
            state("[Win32App] applicationRequirementMetadata.RequiredMemory is , skip check."),
            "NotApplicable"
        );
    }

    /// Before AppWorkload.log the agent wrote its steps to its main log and
    /// without the handlers.
    #[test]
    fn the_older_dialect_has_the_same_stages() {
        let steps = |applicable: &str, found: [&str; 2]| {
            let by_rule = |state: &str| {
                format!("[Win32App] Completed detectionManager SideCarRegistryDetectionManager, applicationDetectedByCurrentRule: {state}")
            };
            let head = vec![
                format!("[Win32App] ExecManager: processing targeted app (name='Contoso Widget', id='{APP}') with intent=3 for user session 1"),
                format!("[Win32App] ===Step=== Start to Present app {APP}"),
                "[Win32App] ===Step=== Detection rules".into(),
                by_rule("True"),
                // every rule has to be met
                by_rule("False"),
                "[Win32App] ===Step=== Check applicability".into(),
                format!("[Win32App] applicationRequirementMetadata RequiredFreespace: 11.00, availableFreeSpaceInMB: 12.00 on Drive C:\\, applicability: {applicable}."),
                "[Win32App] ===Step=== Check Extended requirement rules".into(),
                "[Win32App] ===Step=== Check detection without existing AppResult".into(),
            ];
            let run = cat(&[
                vec![
                    "[Win32App] ===Step=== Download".into(),
                    format!("[Win32App] Downloading app on session 1. App: {APP}"),
                    "[Win32App] file hash validation pass, starts decrypting".into(),
                    "[Win32App] Decryption is done successfully.".into(),
                    "[Win32App] ===Step=== ExecuteWithRetry".into(),
                    "[Win32App] ===Step=== Execute retry 0".into(),
                    "[Win32App] ===Step=== InstallBehavior RegularWin32App, Intent 3, UninstallCommandLine x.exe".into(),
                    format!("[Win32App] SetCurrentDirectory: C:\\Windows\\IMECache\\{APP}_2"),
                    "[Win32App] Launch Win32AppInstaller in machine session".into(),
                    "[Win32App] Create installer process successfully.".into(),
                ],
                exit(0, "Success"),
                vec![
                    "[Win32App] ===Step=== Detection rules after Execution".into(),
                    by_rule(found[0]),
                    by_rule(found[1]),
                    "[Win32App] ===Step=== Set ComplianceStateMessage with applicationDetectedAfterExecution".into(),
                    "[Win32App] ===Step=== Set EnforcementStateMessage".into(),
                ],
            ]);
            let lines = match applicable {
                "Applicable" => cat(&[head, run]),
                _ => head,
            };
            let lines: Vec<(u32, String)> = lines.into_iter().map(|l| (5, l)).collect();
            flow(log(
                "intunemanagementextension",
                "Logs/IntuneManagementExtension.log",
                0,
                &lines,
            ))
        };
        let f = steps("Applicable", ["True", "True"]);
        assert_eq!(states(&f), [(Succeeded, "")]);
        assert_eq!(
            names(&f.attempts[0]),
            [
                "Detection=NotDetected",
                "Applicability=Applicable",
                "Download=Done",
                "Installation=Install",
                "Exit code=0",
                "Detection afterwards=Detected"
            ]
        );
        assert_eq!(f.attempts[0].revision, "2");
        assert_eq!(f.outcome, "Installed");

        let f = steps("Applicable", ["True", "False"]);
        assert_eq!(states(&f), [(Failed, "")]);
        assert_eq!(f.outcome, "Not detected after install");

        let f = steps("NotApplicable", ["", ""]);
        assert!(f.attempts.is_empty());
        assert_eq!(f.history[1].state, "NotApplicable (RequiredFreespace)");
    }

    const NEEDED: &str = "11111111-aaaa-4bbb-8ccc-000000000002";
    const OLDER: &str = "11111111-aaaa-4bbb-8ccc-000000000003";

    fn policies(relations: &str) -> String {
        format!("Get policies = [{{\"Id\":\"{APP}\",\"Name\":\"Contoso Widget\",\"Version\":2,\"Intent\":3,\"FlatDependencies\":{relations}}},{{\"Id\":\"{NEEDED}\",\"Name\":\"Contoso Runtime\",\"Version\":1,\"Intent\":0,\"FlatDependencies\":null}}]")
    }

    #[test]
    fn relations_come_from_the_last_policy() {
        let one = |action: u32, child: &str, kind: u32| {
            format!("{{\"Action\":{action},\"AppId\":\"{APP}\",\"ChildId\":\"{child}\",\"Type\":{kind},\"Level\":0}}")
        };
        let list = |x: &[String]| policies(&format!("[{}]", x.join(",")));
        let last = [
            one(10, NEEDED, 0),
            one(100, OLDER, 1),
            one(0, OLDER, 0),
            one(110, OLDER, 1),
            one(7, OLDER, 9),
        ];
        let f = agent(
            5,
            &cat(&[vec![list(&[one(0, NEEDED, 0)]), list(&last)], check()]),
        );
        let got: Vec<(&str, &str, &str, Option<&str>)> = f
            .relations
            .iter()
            .map(|r| {
                (
                    r.kind.as_str(),
                    r.rule.as_str(),
                    r.app.as_str(),
                    r.name.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            got,
            [
                (
                    "dependency",
                    "installed first",
                    NEEDED,
                    Some("Contoso Runtime")
                ),
                ("supersedence", "update", OLDER, None),
                ("dependency", "has to be there", OLDER, None),
                // what is not known stays a number
                ("supersedence", "action 110", OLDER, None),
                ("type 9", "action 7", OLDER, None),
            ]
        );
    }

    #[test]
    fn a_dependency_that_blocks_is_a_stage() {
        let blocked = |id: &str| {
            vec![
            format!("[Win32App][ActionProcessor] Marking app with id: {APP} as executed to prevent execution attempts in this processing cycle since child dependency app with id: {id} has failed processing."),
            format!("[Win32App][ActionProcessor] App with id: {APP} to install is blocked on dependency app with id: {id}. The app will not be enforced."),
        ]
        };
        let f = agent(5, &cat(&[vec![policies("null")], check(), blocked(NEEDED)]));
        let last = |f: &Flow| {
            let n = f.history.len();
            format!("{}={}", f.history[n - 2].name, f.history[n - 2].state)
        };
        assert_eq!(last(&f), "Dependency=blocked by Contoso Runtime");
        assert!(f.attempts.is_empty());
        assert_eq!(f.outcome, "Not detected");
        assert_eq!(f.steps.last().unwrap().detail, format!("by app {NEEDED}"));

        // a check that came later without a block: nothing stands in the way
        let f = agent(5, &cat(&[check(), blocked(NEEDED), check()]));
        assert!(f.history.iter().all(|s| s.name != "Dependency"));

        // an attempt that came later is not blocked any more
        let f = agent(
            5,
            &cat(&[
                check(),
                blocked(NEEDED),
                check(),
                start("Install"),
                exit(0, "Success"),
                vec![detection("Detected")],
            ]),
        );
        assert_eq!(last(&f), "Detection afterwards=Detected");
        assert_eq!(states(&f), [(Succeeded, "")]);
    }

    #[test]
    fn the_stored_state_belongs_to_the_attempt_it_reports() {
        let run = |code: i64, meaning: &str, found: &str| {
            cat(&[
                check(),
                start("Install"),
                exit(code, meaning),
                end("Success"),
                vec![detection(found)],
            ])
        };
        let mut flows = vec![agent(
            5,
            &cat(&[
                session(KIM),
                run(1603, "Failed", "NotDetected"),
                run(0, "Success", "NotDetected"),
                run(0, "Success", "Detected"),
            ]),
        )];
        assert_eq!(
            states(&flows[0]),
            [(Failed, ""), (Failed, ""), (Succeeded, "")]
        );
        let stored =
            |user: &str, version: &str, status: i64, error: Option<i64>| crate::state::AppState {
                kind: "Win32 (IME)",
                id: APP.into(),
                version: version.into(),
                status: Some(status),
                last_error: error.map(|e| e as i32 as u32),
                context: user.into(),
                ..Default::default()
            };
        let kim = format!("user {KIM}");
        for (user, version, status, error, want) in [
            // as HRESULT and as the plain exit code
            (kim.as_str(), "2", 5000, Some(-2147023293), Some(0)),
            (&kim, "2", 5000, Some(1603), Some(0)),
            // not detected after the installation
            (&kim, "2", 5000, Some(-2016345060), Some(1)),
            (&kim, "2", 1000, Some(0), Some(2)),
            // another user, revision or code; no code at all
            ("device", "2", 1000, Some(0), None),
            (&kim, "1", 1000, Some(0), None),
            (&kim, "2", 5000, Some(1618), None),
            (&kim, "2", 1000, None, None),
        ] {
            let mut apps = vec![stored(user, version, status, error)];
            for a in flows[0].attempts.iter_mut() {
                a.stored = None;
            }
            join_stored(&mut flows, &mut apps);
            let got = flows[0].attempts.iter().position(|a| a.stored.is_some());
            assert_eq!(got, want, "{user} {version} {status} {error:?}");
            let text = want.map_or(String::new(), |i| format!("{} of 3", i + 1));
            assert_eq!(apps[0].attempt, text);
        }
    }
}
