//! Failure chains: the same steps in the same order in several attempts.
//!
//! A step is an entry a rule reports. The entries of one attempt of one app, or of
//! one installation of one update, in the order of their times are its signature.
//! The same signature in two attempts or more is a chain. Nothing is searched for
//! between things that share no subject: a pattern found there would be a link
//! nobody wrote down.
//!
//! A chain is an order that was observed and no cause. What a finding follows from is
//! said by `follows` ([`crate::rules`]) and the hypotheses ([`crate::evidence`]).
//!
//! An attempt that cannot be read as a whole is not compared: in doubt there is no
//! chain. See docs/DESIGN.md, "Failure chains".

use crate::analyze::{Analysis, Hit};
use crate::attempts;
use crate::certainty::TimeBasis;
use crate::flows;
use crate::installs::Attempts;
use crate::model::{cut, AppAttempt, AttemptState, Event, Flow, Severity, TzBasis};
use crate::msi;
use crate::rules::Rule;
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// So many steps make an order.
const MIN_STEPS: usize = 2;
/// So many attempts make a repetition.
const MIN_RUNS: usize = 2;
/// The end of an attempt that did not fail.
const SUCCEEDED: &str = "succeeded";

pub const TITLE: &str = "Failure chains";
pub const INTRO: &str = "The same steps in the same order in several attempts of one app or update. This is an observed order, not a cause: what a finding follows from stands at the finding.";

/// Chains a report lists; the others are counted.
pub const LISTED: usize = 20;
/// The same on the command line and in the handoff.
pub const LISTED_SHORT: usize = 5;
/// Attempts a chain names one by one: the newest ones.
pub const MAX_RUNS: usize = 10;
/// Longest name of an action of an installer.
const MAX_DETAIL: usize = 80;

// ---- what is found, with indexes and without masking

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    App,
    Update,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::App => "App",
            Kind::Update => "Update",
        }
    }
}

/// What a rule reports at one entry: index of the rule, and the code or the action in
/// the entry. The same rule with another code is another step.
type Part = (usize, String);
/// The parts of one step: of one entry, or of entries whose order nobody can tell.
type Step = BTreeSet<Part>;

/// Attempts that can be repetitions of one another. Whatever differs here keeps them
/// apart: another device, user, account, revision or clock.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Target {
    kind: Kind,
    id: String,
    device: u32,
    /// The part of the package its log is in, see [`Homes::part`].
    part: String,
    session: String,
    account: String,
    revision: String,
    action: String,
    /// The time zone of its entries is not known.
    local: bool,
}

#[derive(Debug, Clone)]
struct Run {
    first: usize,
    /// The entries of each step.
    entries: Vec<Vec<usize>>,
}

#[derive(Debug, Clone)]
pub struct Found {
    target: Target,
    /// Name of an update; the one of an app is looked up for the report.
    name: Option<String>,
    steps: Vec<Step>,
    end: String,
    runs: Vec<Run>,
    /// Attempts for the same target with other steps or another end.
    others: usize,
    /// Attempts of the app or update that were not compared.
    not_compared: usize,
}

/// One attempt that can be compared.
struct Case {
    target: Target,
    name: Option<String>,
    steps: Vec<Step>,
    end: String,
    run: Run,
}

pub struct Input<'a> {
    pub rules: &'a [Rule],
    pub events: &'a [Event],
    pub hits: &'a [Hit],
    pub flows: &'a [Flow],
    pub subject: &'a [Option<String>],
    pub attempts: &'a Attempts,
    /// What the paths of an input that is a folder begin with, where there are several.
    pub folders: &'a [String],
}

/// The chains of a package: those that fail before those that end well, then the one with
/// the most attempts first.
pub fn find(x: &Input) -> Vec<Found> {
    let reported = reported(x);
    let mut cases = Vec::new();
    let mut left = HashMap::new();
    apps(x, &reported, &mut cases, &mut left);
    updates(x, &reported, &mut cases, &mut left);
    group(cases, &left)
}

type Reported = HashMap<usize, Vec<(usize, bool)>>;

/// Per entry the rules that report it, and whether only the last entry of an attempt
/// counts for them. Noise is none; nor is a finding about a series of attempts, which
/// depends on how many there are.
fn reported(x: &Input) -> Reported {
    let mut out = Reported::new();
    for h in x.hits {
        let d = &x.rules[h.rule].def;
        // its lines are the beginning and the end of one thing
        let whole = match d.detector.as_deref() {
            None => false,
            Some(msi::NEWER_VERSION) => false,
            Some("detection_after_success" | "reboot_during_install") => true,
            Some(_) => continue,
        };
        // several things at once are no step of one of them
        if d.severity == Severity::Noise || !h.components.is_empty() {
            continue;
        }
        for &e in &h.events {
            let of = out.entry(e).or_default();
            if !of.contains(&(h.rule, whole)) {
                of.push((h.rule, whole));
            }
        }
    }
    out
}

/// The code in an entry, or the action of an installer that failed.
fn detail(e: &Event) -> String {
    if let Some(name) = msi::action(&e.message) {
        return format!("action {name}");
    }
    let codes = crate::codes::extract_codes(e.first_line());
    let text = codes.iter().map(|&c| code_text(c));
    text.collect::<Vec<_>>().join(", ")
}

fn code_text(c: u32) -> String {
    match c >> 16 {
        0 => format!("code {c}"),
        _ => format!("0x{c:08X}"),
    }
}

/// The steps of one attempt. `lines`: its entries that are reported, in their order.
/// None if that order is not certain.
fn steps(x: &Input, reported: &Reported, lines: &[usize]) -> Option<(Vec<Step>, Vec<Vec<usize>>)> {
    let second = |i: usize| x.events[i].utc.map(|t| t.timestamp());
    // a rule about the whole attempt: at its last entry
    let mut last: HashMap<usize, usize> = HashMap::new();
    for &i in lines {
        last.extend(reported[&i].iter().filter(|r| r.1).map(|r| (r.0, i)));
    }
    let parts = |i: usize| -> Step {
        let text = detail(&x.events[i]);
        let of = reported[&i].iter();
        of.filter(|r| !r.1 || last.get(&r.0) == Some(&i))
            .map(|r| (r.0, text.clone()))
            .collect()
    };
    // a file that goes back to an earlier line has another order than its times
    let mut line_of: HashMap<&str, usize> = HashMap::new();
    let mut out: Vec<Step> = Vec::new();
    let mut entries: Vec<Vec<usize>> = Vec::new();
    for moment in lines.chunk_by(|&a, &b| second(a) == second(b)) {
        for &i in moment {
            let e = &x.events[i];
            // the records of event logs and traces are in no order
            if !e.source.starts_with("evtx:") && !e.source.starts_with("etl:") {
                let before = line_of.insert(&e.file, e.line);
                if before.is_some_and(|l| l > e.line) {
                    return None;
                }
            }
        }
        let file = &x.events[moment[0]].file;
        let one_file = moment.iter().all(|&i| x.events[i].file == *file);
        // logs write seconds: which of two files was first in one is not known
        let size = if one_file { 1 } else { moment.len() };
        for list in moment.chunks(size) {
            let step: Step = list.iter().flat_map(|&i| parts(i)).collect();
            if step.is_empty() {
                continue;
            }
            match (out.last_mut(), entries.last_mut()) {
                // the same again, or with more or fewer words, is no new step
                (Some(s), Some(l)) if s.is_subset(&step) || step.is_subset(s) => {
                    s.extend(step);
                    l.extend(list);
                }
                _ => {
                    out.push(step);
                    entries.push(list.to_vec());
                }
            }
        }
    }
    Some((out, entries))
}

// ---- the places of the logs

/// The folder of a file in its package: the same for two packages of one device.
/// `folders`: packages that are given as a folder.
fn home<'a>(path: &'a str, folders: &[String]) -> &'a str {
    let of = |f: &String| path.strip_prefix(f.as_str())?.strip_prefix('/');
    let path = folders.iter().find_map(of).unwrap_or(path);
    let dir = path.rsplit_once(['/', '\\']).map_or("", |(d, _)| d);
    // an archive with nothing but the file is a folder as well
    let zip = |n: usize| dir[..n].to_ascii_lowercase().ends_with(".zip");
    let ends = dir.match_indices('/').map(|x| x.0).chain([dir.len()]);
    let package = ends.into_iter().find(|&n| zip(n));
    package.map_or(dir, |n| dir[n..].trim_start_matches('/'))
}

/// Length of the folder two folders are in.
fn shared(a: &str, b: &str) -> usize {
    let mut n = 0;
    for (x, y) in a.split_inclusive('/').zip(b.split_inclusive('/')) {
        if x != y || !x.ends_with('/') {
            break;
        }
        n += x.len();
    }
    n
}

/// Whether a folder is in an archive of the package: that is of its device.
fn packed(home: &str) -> bool {
    let is = |x: &str| x.ends_with(".zip") || x.ends_with(".cab");
    home.to_ascii_lowercase().split('/').any(is)
}

/// The logs of this kind. Whose an entry is says [`Event::device`]. Packages that lie
/// unpacked side by side and do not name their devices count as one there, so that a
/// single folder loses nothing. A chain would then put two devices together: it
/// stays in one part of the package.
struct Homes<'a> {
    /// First and last entry of each log of a device. A rotated one counts for itself:
    /// nothing says that it begins where the one before it ends.
    logs: HashMap<(u32, &'a str), (usize, usize)>,
    /// Devices with such logs in several folders, and how long the path is that these
    /// have in common.
    several: BTreeMap<u32, usize>,
    folders: &'a [String],
}

impl<'a> Homes<'a> {
    fn of(events: &'a [Event], folders: &'a [String], is: impl Fn(&Event) -> bool) -> Homes<'a> {
        let mut logs: HashMap<(u32, &str), (usize, usize)> = HashMap::new();
        for e in events.iter().filter(|e| e.utc.is_some() && is(e)) {
            let log = logs.entry((e.device, &e.file)).or_insert((e.idx, e.idx));
            log.1 = e.idx;
        }
        let mut homes: BTreeMap<u32, BTreeSet<&str>> = BTreeMap::new();
        for (device, file) in logs.keys() {
            let home = home(file, folders);
            if !packed(home) {
                homes.entry(*device).or_default().insert(home);
            }
        }
        let common = |l: &BTreeSet<&str>| {
            let (first, last) = (l.first()?, l.last()?);
            // in the order of the names these two have the least in common
            (l.len() > 1).then(|| shared(first, last))
        };
        Homes {
            several: (homes.iter())
                .filter_map(|(d, l)| Some((*d, common(l)?)))
                .collect(),
            logs,
            folders,
        }
    }

    /// The folder that tells the logs of one device apart from others that can be of
    /// another one; "" if there is no doubt.
    fn part<'b>(&self, e: &'b Event) -> &'b str {
        let Some(&n) = self.several.get(&e.device) else {
            return "";
        };
        let home = home(&e.file, self.folders);
        let rest = home.get(n..).unwrap_or_default();
        rest.split_once('/').map_or(rest, |x| x.0)
    }

    /// Whether the log with this entry goes on before it, and behind it.
    fn goes_on(&self, events: &[Event], event: usize) -> Option<(bool, bool)> {
        let e = events.get(event)?;
        let (from, to) = *self.logs.get(&(e.device, e.file.as_str()))?;
        Some((from < event, to > event))
    }
}

/// Whether all entries have a time on the same clock: the zone of all of them is
/// known, or of none.
fn one_clock(events: &[Event], mut list: impl Iterator<Item = usize>) -> Option<bool> {
    let clock = |i: usize| {
        let e = events.get(i)?;
        e.utc.map(|_| e.tz == TzBasis::Unknown)
    };
    let first = clock(list.next()?)?;
    list.all(|i| clock(i) == Some(first)).then_some(first)
}

// ---- attempts of apps

fn apps(x: &Input, reported: &Reported, cases: &mut Vec<Case>, left: &mut Left) {
    let homes = Homes::of(x.events, x.folders, |e| flows::is_app_source(&e.source));
    // the lines of each attempt: once over the package, not once per attempt
    let mut lines: HashMap<(&str, usize), Vec<usize>> = HashMap::new();
    // a reported entry without a time can belong to any of them on its device
    let mut timeless: BTreeSet<(u32, &str)> = BTreeSet::new();
    for (i, app) in x.subject.iter().enumerate() {
        let Some(app) = app.as_deref() else { continue };
        if x.events[i].utc.is_none() {
            if reported.contains_key(&i) {
                timeless.insert((x.events[i].device, app));
            }
            continue;
        }
        if let Some(n) = x.attempts.at(app, i) {
            lines.entry((app, n)).or_default().push(i);
        }
    }
    for f in x.flows {
        let alone = alone(&f.attempts);
        for (n, a) in f.attempts.iter().enumerate() {
            let of = lines.get(&(f.id.as_str(), n)).map_or(&[][..], |l| l);
            let case = (alone[n] && !timeless.contains(&(a.device, f.id.as_str())))
                .then(|| attempt(x, reported, &homes, f, a, of))
                .flatten();
            match case {
                Some(c) => cases.push(c),
                None => *left.entry((Kind::App, f.id.clone(), a.device)).or_default() += 1,
            }
        }
    }
}

/// Per attempt whether no other one of the app was under way on the device: with two at
/// once a line belongs to none.
fn alone(list: &[AppAttempt]) -> Vec<bool> {
    let mut out = vec![true; list.len()];
    let mut order: Vec<usize> = (0..list.len()).collect();
    order.sort_by_key(|&i| (list[i].device, list[i].first, i));
    // the one that ends last so far
    let mut open: Option<usize> = None;
    for i in order {
        open = open.filter(|&o| list[o].device == list[i].device);
        if let Some(o) = open.filter(|&o| list[o].last >= list[i].first) {
            (out[o], out[i]) = (false, false);
        }
        if open.is_none_or(|o| list[o].last < list[i].last) {
            open = Some(i);
        }
    }
    out
}

/// None if the attempt is not in the logs from its beginning to its end, or if it is
/// not certain whose it is.
fn attempt(
    x: &Input,
    reported: &Reported,
    homes: &Homes,
    f: &Flow,
    a: &AppAttempt,
    lines: &[usize],
) -> Option<Case> {
    if !a.by_agent || a.state == AttemptState::Unknown {
        return None;
    }
    // the log of the agent goes on before and behind it, or it has the stage an
    // attempt begins or ends with
    let stage = |s: Option<&crate::model::Stage>, name: &str| s.is_some_and(|s| s.name == name);
    let begins =
        homes.goes_on(x.events, a.first)?.0 || stage(a.stages.first(), attempts::DETECTION);
    let ends = homes.goes_on(x.events, a.last)?.1 || stage(a.stages.last(), attempts::AFTERWARDS);
    if !begins || !ends {
        return None;
    }
    // with several users an attempt has to say whose it is
    let users = &f.on(a.device)?.users;
    if a.session.is_empty() && !users.is_one() {
        return None;
    }
    let mine = |i: &usize| users.session(*i).is_none_or(|s| s == flows::user_of(a));
    let lines: Vec<usize> = lines.iter().copied().filter(mine).collect();
    let part = homes.part(x.events.get(a.first)?);
    // one beside it can be of another device
    let beside = |&i: &usize| homes.part(&x.events[i]) != part;
    if lines.iter().any(beside) {
        return None;
    }
    let local = one_clock(x.events, lines.iter().copied().chain([a.first, a.last]))?;
    let hits: Vec<usize> = (lines.into_iter())
        .filter(|i| reported.contains_key(i))
        .collect();
    let (steps, entries) = steps(x, reported, &hits)?;
    Some(Case {
        target: Target {
            kind: Kind::App,
            id: f.id.clone(),
            device: a.device,
            part: part.to_string(),
            session: a.session.clone(),
            account: a.execution.as_ref().map_or(String::new(), |c| c.label()),
            revision: a.revision.clone(),
            action: a.action.to_lowercase(),
            local,
        },
        name: None,
        steps,
        end: end_of(a),
        run: Run {
            first: a.first,
            entries,
        },
    })
}

fn end_of(a: &AppAttempt) -> String {
    if a.state == AttemptState::Succeeded {
        return SUCCEEDED.into();
    }
    match (a.result_ok, attempts::exit_code(a)) {
        (Some(true), _) if a.action.eq_ignore_ascii_case("uninstall") => {
            "failed, still detected afterwards".into()
        }
        (Some(true), _) => "failed, not detected afterwards".into(),
        (_, Some(c)) if c != 0 => format!("failed with {}", code_text(c)),
        _ => match a.stages.last() {
            Some(s) => format!("failed at the stage {}", s.name.to_lowercase()),
            None => "failed".into(),
        },
    }
}

// ---- installations of updates

/// The update an entry names: `updateGuid={…}` of the System event log,
/// `updateId = ….200` and `update={…}:1` of the traces.
fn update_id(text: &str) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    // Always valid: a constant pattern, used by the tests.
    let re = R.get_or_init(|| {
        Regex::new(
            r"(?i)\bupdate(?:guid|id)?\s*=\s*\{?([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\b",
        )
        .unwrap()
    });
    Some(re.captures(text)?[1].to_lowercase())
}

fn update_title(text: &str) -> Option<String> {
    let from = text.split_once("updateTitle=")?.1;
    let title = from.split([';', '\n']).next()?.trim();
    (!title.is_empty()).then(|| title.to_string())
}

/// Windows says how an installation ended (19, 20) but its beginning is no entry that
/// is kept. So one goes from the result before it to its own, and the first one of each
/// update on a device is not compared: nobody knows what is missing in front of it.
fn updates(x: &Input, reported: &Reported, cases: &mut Vec<Case>, left: &mut Left) {
    let is_system = |e: &Event| e.source.starts_with("evtx:system");
    let ends = |e: &Event| {
        let own = is_system(e) && e.component.ends_with("WindowsUpdateClient");
        own && matches!(e.thread.as_str(), "19" | "20")
    };
    let homes = Homes::of(x.events, x.folders, is_system);
    let mut lines: BTreeMap<(String, u32, &str), Vec<usize>> = BTreeMap::new();
    for e in x.events {
        if (reported.contains_key(&e.idx) || ends(e)) && e.utc.is_some() {
            if let Some(id) = update_id(&e.message) {
                let part = homes.part(e);
                lines.entry((id, e.device, part)).or_default().push(e.idx);
            }
        }
    }
    for ((id, device, part), lines) in lines {
        let mut begun = false;
        for list in lines.split_inclusive(|&i| ends(&x.events[i])) {
            let Some(&last) = list.last().filter(|&&i| ends(&x.events[i])) else {
                continue; // no result yet
            };
            let case = begun
                .then(|| update(x, reported, (&id, part), list, last))
                .flatten();
            begun = true;
            match case {
                Some(c) => cases.push(c),
                None => *left.entry((Kind::Update, id.clone(), device)).or_default() += 1,
            }
        }
    }
}

fn update(
    x: &Input,
    reported: &Reported,
    (id, part): (&str, &str),
    list: &[usize],
    last: usize,
) -> Option<Case> {
    let result = &x.events[last];
    let local = one_clock(x.events, list.iter().copied())?;
    let hits: Vec<usize> = (list.iter().copied())
        .filter(|i| reported.contains_key(i))
        .collect();
    let (steps, entries) = steps(x, reported, &hits)?;
    let code = crate::codes::extract_codes(result.first_line());
    Some(Case {
        target: Target {
            kind: Kind::Update,
            id: id.to_string(),
            device: result.device,
            part: part.to_string(),
            session: String::new(),
            account: String::new(),
            revision: String::new(),
            action: String::new(),
            local,
        },
        name: update_title(&result.message),
        steps,
        end: match (result.thread.as_str(), code.first()) {
            ("19", _) => SUCCEEDED.into(),
            (_, Some(&c)) => format!("failed with {}", code_text(c)),
            _ => "failed".into(),
        },
        run: Run {
            first: list[0],
            entries,
        },
    })
}

// ---- attempts with the same steps

/// Attempts that were not compared, per app or update and device.
type Left = HashMap<(Kind, String, u32), usize>;

fn group(cases: Vec<Case>, left: &Left) -> Vec<Found> {
    let mut all: BTreeMap<Target, usize> = BTreeMap::new();
    let mut same: BTreeMap<(Target, Vec<Step>, String), Found> = BTreeMap::new();
    for c in cases {
        *all.entry(c.target.clone()).or_default() += 1;
        if c.steps.len() < MIN_STEPS {
            continue;
        }
        let key = (c.target.clone(), c.steps.clone(), c.end.clone());
        let f = same.entry(key).or_insert_with(|| Found {
            target: c.target,
            name: None,
            steps: c.steps,
            end: c.end,
            runs: Vec::new(),
            others: 0,
            not_compared: 0,
        });
        f.name = c.name.or(f.name.take());
        f.runs.push(c.run);
    }
    let mut out: Vec<Found> = (same.into_values())
        .filter(|f| f.runs.len() >= MIN_RUNS)
        .collect();
    for f in &mut out {
        f.runs.sort_by_key(|r| r.first);
        f.others = all[&f.target] - f.runs.len();
        let key = (f.target.kind, f.target.id.clone(), f.target.device);
        f.not_compared = left.get(&key).copied().unwrap_or(0);
    }
    let last = |f: &Found| f.runs.last().map(|r| r.first);
    out.sort_by(|a, b| {
        use std::cmp::Reverse;
        let by = |f: &Found| (f.end == SUCCEEDED, Reverse(f.runs.len()), Reverse(last(f)));
        by(a).cmp(&by(b)).then_with(|| a.target.cmp(&b.target))
    });
    out
}

// ---- the report

/// A chain as every output shows it.
#[derive(Debug, Clone, Serialize)]
pub struct Chain {
    /// From 1; the rows of the timeline name it.
    pub number: usize,
    pub kind: Kind,
    /// The app or the update.
    pub subject: String,
    /// Name of the device, only with several of them.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub device: String,
    /// For whom, on which device, with which account, revision and action, and from which
    /// logs if they could be of several devices; "" if the logs do not tell.
    pub context: String,
    pub steps: Vec<ChainStep>,
    /// How each of the attempts ended.
    pub result: String,
    /// Number of attempts.
    pub runs: usize,
    /// Beginning of the first and of the last attempt.
    pub first: Option<String>,
    pub last: Option<String>,
    pub time_basis: TimeBasis,
    /// Attempts for the same target with other steps or another end.
    pub other_runs: usize,
    /// Attempts of the app or update that were not compared.
    pub not_compared: usize,
    /// The newest attempts, oldest first.
    pub run_list: Vec<ChainRun>,
    /// Older ones that are not in `run_list`.
    pub runs_left_out: usize,
    /// "App Contoso Widget (…): 3 attempts with the same 3 steps".
    pub head: String,
    /// The steps and the end in one line.
    pub order: String,
    /// When, and what else there was.
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainStep {
    /// The rules that report it: several for one entry, or for entries of the same
    /// second in different files.
    pub rules: Vec<String>,
    pub text: String,
    /// Entries of all attempts.
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ChainRun {
    /// From 1, the oldest attempt.
    pub number: usize,
    pub start: Option<String>,
    /// The first entry of each step.
    pub events: Vec<usize>,
}

/// Which chain an entry of the timeline belongs to, all from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ChainRef {
    pub chain: usize,
    pub run: usize,
    pub step: usize,
}

/// The places of the entries, for the timeline.
pub fn places(list: &[Found]) -> HashMap<usize, ChainRef> {
    let mut out = HashMap::new();
    for (c, f) in list.iter().enumerate() {
        for (r, run) in f.runs.iter().enumerate() {
            for (s, entries) in run.entries.iter().enumerate() {
                let at = ChainRef {
                    chain: c + 1,
                    run: r + 1,
                    step: s + 1,
                };
                out.extend(entries.iter().map(|&e| (e, at)));
            }
        }
    }
    out
}

/// The entries the attempts a report names one by one lead to. The timeline has them also
/// behind its limit, or a chain at the end of a long package would not be in it.
pub fn leads_to(list: &[Chain]) -> std::collections::HashSet<usize> {
    let runs = list.iter().take(LISTED).flat_map(|c| &c.run_list);
    runs.flat_map(|r| r.events.iter().copied()).collect()
}

/// `devices`: their names ([`crate::devices::Devices::labels`]).
pub fn report(a: &Analysis, devices: &[String], mask: &dyn Fn(&str) -> String) -> Vec<Chain> {
    // one device whose logs lie in several places: that can be more than one
    let several = |t: &Target| {
        let own = a.chains.iter().map(|f| &f.target);
        own.filter(|x| x.device == t.device)
            .any(|x| x.part != t.part)
    };
    let one = |(i, f): (usize, &Found)| {
        let device = devices.get(f.target.device as usize);
        let device = device.cloned().unwrap_or_default();
        chain(a, mask, i + 1, f, device, several(&f.target))
    };
    a.chains.iter().enumerate().map(one).collect()
}

/// `several`: there can be more than one device behind this one, so the chain says which
/// logs it is from.
fn chain(
    a: &Analysis,
    mask: &dyn Fn(&str) -> String,
    number: usize,
    f: &Found,
    device: String,
    several: bool,
) -> Chain {
    let time = |i: usize| crate::report::fmt_time(a, i);
    let t = &f.target;
    let subject = mask(&match (&f.name, t.kind) {
        (Some(n), _) => format!("{n} ({})", t.id),
        (None, Kind::App) => a.subject_label(&t.id),
        (None, Kind::Update) => t.id.clone(),
    });
    let steps: Vec<ChainStep> = (f.steps.iter().enumerate())
        .map(|(i, s)| ChainStep {
            rules: (s.iter())
                .map(|p| p.0)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|r| a.rules[r].def.id.clone())
                .collect(),
            text: step_text(a, mask, s),
            count: f.runs.iter().map(|r| r.entries[i].len()).sum(),
        })
        .collect();
    let context: Vec<String> = [
        (!t.session.is_empty()).then(|| format!("for {}", mask(&t.session))),
        (!device.is_empty()).then(|| format!("on {device}")),
        (!t.account.is_empty()).then(|| format!("context {}", t.account)),
        (!t.revision.is_empty()).then(|| format!("revision {}", t.revision)),
        (!t.action.is_empty()).then(|| t.action.clone()),
        several.then(|| {
            let file = &a.events[f.runs[0].first].file;
            let folder = file.rsplit_once(['/', '\\']).map_or(file.as_str(), |x| x.0);
            format!("logs in {}", mask(folder))
        }),
    ]
    .into_iter()
    .flatten()
    .collect();
    let left = f.runs.len().saturating_sub(MAX_RUNS);
    let newest = f.runs.iter().enumerate().skip(left);
    let (first, last) = (f.runs.first(), f.runs.last());
    let start = |r: Option<&Run>| r.and_then(|r| time(r.first));
    let (first_time, last_time) = (start(first), start(last));
    let order: Vec<&str> = (steps.iter().map(|s| s.text.as_str()))
        .chain([f.end.as_str()])
        .collect();
    Chain {
        number,
        kind: t.kind,
        head: format!(
            "{} {subject}: {} attempts with the same {} steps{}",
            t.kind.label(),
            f.runs.len(),
            steps.len(),
            match f.end == SUCCEEDED {
                true => ", all of them succeeded in the end",
                false => "",
            }
        ),
        order: order.join(" → "),
        note: note(f, first_time.as_deref(), last_time.as_deref()),
        subject,
        device,
        context: context.join(" · "),
        result: f.end.clone(),
        runs: f.runs.len(),
        time_basis: first.map_or(TimeBasis::NoTime, |r| TimeBasis::of(&a.events[r.first])),
        first: first_time,
        last: last_time,
        other_runs: f.others,
        not_compared: f.not_compared,
        run_list: newest
            .map(|(i, r)| ChainRun {
                number: i + 1,
                start: time(r.first),
                events: r
                    .entries
                    .iter()
                    .filter_map(|e| e.first().copied())
                    .collect(),
            })
            .collect(),
        runs_left_out: left,
        steps,
    }
}

/// The titles of the rules with what the entry adds. A title several rules share, or
/// rules with the same code, are said once, and so is a code a title names already.
fn step_text(a: &Analysis, mask: &dyn Fn(&str) -> String, s: &Step) -> String {
    let mut by_detail: Vec<(&str, Vec<&str>)> = Vec::new();
    for (r, detail) in s {
        let title = a.rules[*r].def.title.as_str();
        match by_detail.iter_mut().find(|x| x.0 == detail) {
            Some((_, l)) if !l.contains(&title) => l.push(title),
            Some(_) => {}
            None => by_detail.push((detail, vec![title])),
        }
    }
    let one = |(detail, titles): (&str, Vec<&str>)| {
        let named = |d: &str| {
            let word = d.rsplit(' ').next().unwrap_or(d);
            let is = |w: &str| w.eq_ignore_ascii_case(word);
            let mut words = titles
                .iter()
                .flat_map(|t| t.split(|c: char| !c.is_ascii_alphanumeric()));
            words.any(is)
        };
        // an action is said in any case: its name can be a common word
        let known =
            detail.is_empty() || !detail.starts_with("action ") && detail.split(", ").all(named);
        match known {
            true => titles.join(" + "),
            // masked first: a name that is cut in two is no longer found
            false => format!(
                "{} ({})",
                titles.join(" + "),
                cut(&mask(detail), MAX_DETAIL)
            ),
        }
    };
    let all: Vec<String> = by_detail.into_iter().map(one).collect();
    all.join(" + ")
}

fn note(f: &Found, first: Option<&str>, last: Option<&str>) -> String {
    let attempts = |n: usize| match n {
        1 => "1 attempt".to_string(),
        n => format!("{n} attempts"),
    };
    let mut o = format!(
        "The first attempt began {}, the last one {}.",
        first.unwrap_or("?"),
        last.unwrap_or("?")
    );
    if f.others > 0 {
        o.push_str(&format!(
            " {} for the same target had other steps or another end.",
            attempts(f.others)
        ));
    }
    if f.not_compared > 0 {
        let of = match f.target.kind {
            Kind::App => "app",
            Kind::Update => "update",
        };
        let was = if f.not_compared == 1 { "was" } else { "were" };
        o.push_str(&format!(
            " {} of this {of} {was} not compared: beginning, end, order or owner is not certain in the logs.",
            attempts(f.not_compared)
        ));
    }
    o
}

impl ChainRef {
    /// "chain 1 · 2/3": which attempt of how many.
    pub fn short(&self, c: &Chain) -> String {
        format!("chain {} · {}/{}", self.chain, self.run, c.runs)
    }

    /// The same in words.
    pub fn title(&self, c: &Chain) -> String {
        format!(
            "Failure chain {}: attempt {} of {}, step {} of {}",
            self.chain,
            self.run,
            c.runs,
            self.step,
            c.steps.len()
        )
    }
}

/// Behind the attempts a chain names.
pub fn older(n: usize) -> String {
    match n {
        1 => "1 older attempt is not listed here. The timeline marks its rows, if it is long enough to have them.".into(),
        n => format!(
            "{n} older attempts are not listed here. The timeline marks their rows, if it is long enough to have them."
        ),
    }
}

/// The sentence behind the chains a list shows.
pub fn left_out(n: usize) -> String {
    let s = if n == 1 { "" } else { "s" };
    format!("{n} more chain{s}, all of them are in the JSON report.")
}

/// The lines for the command line; empty without a chain.
pub fn console(list: &[Chain]) -> Vec<String> {
    let mut out = Vec::new();
    if list.is_empty() {
        return out;
    }
    out.push(format!("{TITLE} (an observed order, not a cause):"));
    for c in list.iter().take(LISTED_SHORT) {
        out.push(format!("  {}. {}", c.number, c.head));
        if !c.context.is_empty() {
            out.push(format!("      {}", c.context));
        }
        out.push(format!("      {}", c.order));
        out.push(format!("      {}", c.note));
    }
    if list.len() > LISTED_SHORT {
        out.push(format!("  {}", left_out(list.len() - LISTED_SHORT)));
    }
    out
}

#[cfg(test)]
mod tests;
