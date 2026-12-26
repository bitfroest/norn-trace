//! What a finding observes, how it is read, what may have caused it and what a
//! line of the package proves.
//!
//! A rule can say `observation` (what its lines show), `cause` (how that is read)
//! and `hypotheses`: possible reasons, each with a pattern that confirms it, one that
//! rules it out, or both. A hypothesis stays one until an entry of the same
//! operation decides it. The same operation is the same attempt of the same app for
//! the same user, the same run in a log of the Windows Installer, or the same thing
//! by the `operation` pattern of the rule. That something stands close in time is
//! never enough, and an entry without a certain time decides nothing. An entry that
//! is a hit itself speaks for itself. With several packages in the input each device
//! ([`crate::devices`]) has operations of its own: what one of them says decides
//! nothing for another.
//!
//! A message in a log of the Windows Installer counts only where the installation
//! stopped at the action it is about: the installer goes on after some errors, and it
//! writes others while it takes everything back. Where more than one run of the
//! installer failed in an attempt, or the package ran it again after the failure, each
//! run is an operation of its own: what ended the attempt, the logs do not say.
//!
//! What is confirmed and ruled out for the same operation is a contradiction and no
//! confirmed cause.

use crate::analyze::Hit;
use crate::installs::Attempts;
use crate::model::{Event, Flow, TzBasis};
use crate::parse::msidate;
use crate::rules::{MatchSpec, Rule, RuleDef};
use crate::users;
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

/// Longest window around a hit, in minutes.
const MAX_WINDOW: i64 = 24 * 60;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HypothesisDef {
    /// One sentence, as it stands behind "Confirmed cause" or "Hypothesis".
    pub text: String,
    /// Where it is documented that this leads to what the rule observes.
    #[serde(default)]
    pub refs: Vec<String>,
    pub confirmed_by: Option<MatchSpec>,
    pub ruled_out_by: Option<MatchSpec>,
    /// Minutes before and after a hit in which such an entry can stand.
    #[serde(default = "an_hour")]
    pub before: i64,
    #[serde(default = "an_hour")]
    pub after: i64,
    #[serde(default)]
    pub tests: HypothesisTests,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct HypothesisTests {
    #[serde(default)]
    pub confirms: Vec<String>,
    #[serde(default)]
    pub rules_out: Vec<String>,
    /// Lines that decide nothing.
    #[serde(default)]
    pub neither: Vec<String>,
    /// Source of the lines (default: "appworkload").
    pub source: Option<String>,
}

fn an_hour() -> i64 {
    60
}

/// The checked and compiled fields of a rule.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub hypotheses: Vec<Hypothesis>,
    pub operation: Option<Regex>,
}

#[derive(Debug, Clone)]
pub struct Hypothesis {
    pub def: HypothesisDef,
    confirms: Option<Rule>,
    rules_out: Option<Rule>,
}

impl Hypothesis {
    /// A question that only an entry with this pattern answers ([`crate::advice`]).
    pub(crate) fn confirmed_by(pattern: Rule, before: i64, after: i64) -> Hypothesis {
        Hypothesis {
            def: HypothesisDef {
                text: String::new(),
                refs: Vec::new(),
                confirmed_by: None,
                ruled_out_by: None,
                before,
                after,
                tests: Default::default(),
            },
            confirms: Some(pattern),
            rules_out: None,
        }
    }
}

/// A pattern as a rule of its own, so that it reads a line as every rule does.
pub(crate) fn pattern(id: &str, m: &MatchSpec) -> Result<Rule, String> {
    let mut def: RuleDef = serde_yaml::from_str("{ id: x, severity: warning, title: x }")
        .map_err(|e| format!("{id}: {e}"))?;
    (def.id, def.matcher) = (id.into(), Some(m.clone()));
    let r = Rule::compile(def)?;
    // it would turn every guess into a proof
    if m.regex
        .as_deref()
        .and_then(|p| Regex::new(p).ok())
        .is_some_and(|p| p.is_match(""))
    {
        return Err(format!("rule {id}: the pattern matches every line"));
    }
    if m.context.is_some() {
        return Err(format!("rule {id}: context is not known here"));
    }
    Ok(r)
}

/// The compiled fields of `def`, none if it has none, or what is wrong with them.
pub fn compile(def: &RuleDef) -> Result<Option<Box<Compiled>>, String> {
    let err = |why: String| Err(format!("rule {}: {why}", def.id));
    if def
        .observation
        .as_ref()
        .is_some_and(|o| o.trim().is_empty())
    {
        return err("observation is empty".into());
    }
    let Some(operation) = &def.operation else {
        return match def.hypotheses.is_empty() {
            true => Ok(None),
            false => hypotheses(def, None),
        };
    };
    if def.hypotheses.is_empty() {
        return err("operation without hypotheses".into());
    }
    let re = Regex::new(operation).map_err(|e| format!("rule {}: operation: {e}", def.id))?;
    if re.captures_len() < 2 {
        return err("operation needs a capture group that names the thing".into());
    }
    hypotheses(def, Some(re))
}

fn hypotheses(def: &RuleDef, operation: Option<Regex>) -> Result<Option<Box<Compiled>>, String> {
    let err = |why: String| Err(format!("rule {}: {why}", def.id));
    if def.observation.is_none() {
        return err("hypotheses need an observation: what do the lines show?".into());
    }
    let mut out: Vec<Hypothesis> = Vec::new();
    for h in &def.hypotheses {
        let text = h.text.trim();
        if text.is_empty() || out.iter().any(|x| x.def.text.trim() == text) {
            return err(format!("hypothesis `{text}` is empty or there twice"));
        }
        if h.refs.iter().all(|r| r.trim().is_empty()) {
            return err(format!("hypothesis `{text}` needs a source (refs)"));
        }
        if !(0..=MAX_WINDOW).contains(&h.before) || !(0..=MAX_WINDOW).contains(&h.after) {
            return err(format!(
                "hypothesis `{text}`: before and after have to be 0 to {MAX_WINDOW} minutes"
            ));
        }
        let of = |what: &str, m: &Option<MatchSpec>| {
            let id = format!("{}: hypothesis `{text}`: {what}", def.id);
            m.as_ref().map(|m| pattern(&id, m)).transpose()
        };
        let (confirms, rules_out) = (
            of("confirmed_by", &h.confirmed_by)?,
            of("ruled_out_by", &h.ruled_out_by)?,
        );
        if confirms.is_none() && rules_out.is_none() {
            return err(format!(
                "hypothesis `{text}` needs confirmed_by or ruled_out_by: nothing could ever decide it"
            ));
        }
        out.push(Hypothesis {
            def: h.clone(),
            confirms,
            rules_out,
        });
    }
    Ok(Some(Box::new(Compiled {
        hypotheses: out,
        operation,
    })))
}

/// Run the test lines of the hypotheses. Returns failures.
pub fn self_test(r: &Rule) -> Vec<String> {
    let mut fails = Vec::new();
    for h in r.evidence.iter().flat_map(|c| &c.hypotheses) {
        let t = &h.def.tests;
        let name = format!("{}: hypothesis `{}`", r.def.id, h.def.text);
        let source = t.source.as_deref().unwrap_or("appworkload");
        let says = |line: &String| {
            let mut e = Event::new(source, "test.log", 1, line.clone());
            e.level = crate::model::Level::Error;
            let hit = |p: &Option<Rule>| p.as_ref().is_some_and(|p| p.matches(&e));
            (hit(&h.confirms), hit(&h.rules_out))
        };
        for (what, there, lines, want) in [
            ("confirms", h.confirms.is_some(), &t.confirms, (true, false)),
            (
                "rules_out",
                h.rules_out.is_some(),
                &t.rules_out,
                (false, true),
            ),
            ("neither", false, &t.neither, (false, false)),
        ] {
            if there && lines.is_empty() {
                fails.push(format!("{name}: no test case (tests.{what})"));
            }
            for line in lines.iter().filter(|l| says(l) != want) {
                fails.push(format!("{name}: tests.{what}: wrong for \"{line}\""));
            }
        }
    }
    fails
}

// ---- what the package says

/// What the entries say about the hypotheses of a hit.
#[derive(Debug, Clone, Default)]
pub struct Judged {
    /// Operations the hit is about: attempts of an app, runs of the Windows
    /// Installer, else single entries.
    pub cases: usize,
    /// In the order of the rule.
    pub verdicts: Vec<Verdict>,
    /// Cases for which more than one hypothesis is confirmed.
    pub several: usize,
}

#[derive(Debug, Clone, Default)]
pub struct Verdict {
    /// Cases with an entry for it, against it, and with both.
    pub confirmed: usize,
    pub ruled_out: usize,
    pub both: usize,
    /// Those entries, one per case.
    pub for_it: Vec<usize>,
    pub against_it: Vec<usize>,
    /// Nothing decides one of the cases, but an entry about the same thing on another
    /// device would.
    pub elsewhere: bool,
}

/// Where a hypothesis stands for a whole finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum State {
    /// An entry of the same operation says so, none speaks against it.
    #[serde(rename = "confirmed")]
    Confirmed,
    #[serde(rename = "ruled out")]
    RuledOut,
    /// For the same operation one entry confirms it and another rules it out.
    #[serde(rename = "contradictory")]
    Contradictory,
    /// Confirmed for one operation and ruled out for another.
    #[serde(rename = "differs")]
    Differs,
    /// Nothing decides it, or not for every operation.
    #[serde(rename = "open")]
    Open,
}

impl Verdict {
    pub fn state(&self, cases: usize) -> State {
        match (self.confirmed, self.ruled_out) {
            _ if self.both > 0 => State::Contradictory,
            (1.., 1..) => State::Differs,
            (1.., 0) => State::Confirmed,
            (0, n) if n > 0 && n == cases => State::RuledOut,
            _ => State::Open,
        }
    }
}

/// What a line belongs to, on its device.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Operation<'a> {
    device: u32,
    what: What<'a>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum What<'a> {
    /// An attempt of an app, for one user.
    Attempt(&'a str, usize),
    /// A run in a log of the Windows Installer that belongs to no app.
    Run(usize),
    /// What the rule calls the same thing.
    Named(usize, String),
}

impl Operation<'_> {
    /// The app or the name, which is the same on every device.
    fn thing(&self) -> Option<&str> {
        match &self.what {
            What::Attempt(app, _) => Some(app),
            What::Named(_, name) => Some(name),
            What::Run(_) => None,
        }
    }
}

struct Case<'a> {
    /// None: only the lines themselves are known.
    operation: Option<Operation<'a>>,
    lines: Vec<usize>,
}

/// Rule, hypothesis and whether the pattern speaks for it.
type Side = (usize, usize, bool);

/// An entry on its clock: whether its zone is unknown, time, event.
type Timed = (bool, DateTime<Utc>, usize);

/// The entries that decide something, by operation and pattern.
type Decisive<'k, 'a> = HashMap<(&'k Operation<'a>, Side), Vec<Timed>>;

/// The devices with such an entry, by app or name of the thing and pattern.
type Devices = HashMap<(String, Side), BTreeSet<u32>>;

/// The analysis as far as it is needed here.
pub struct Package<'a> {
    pub rules: &'a [Rule],
    pub events: &'a [Event],
    pub flows: &'a [Flow],
    /// App of a line.
    pub subject: &'a [Option<String>],
    pub attempts: &'a Attempts,
}

/// Times are compared only where both stand on the same clock: with a known zone,
/// or both as the local time of the device.
pub(crate) fn clock(e: &Event) -> Option<(bool, DateTime<Utc>)> {
    Some((e.tz == TzBasis::Unknown, e.utc?))
}

impl<'a> Package<'a> {
    /// The operation on the device of this line.
    fn on(&self, i: usize, what: What<'a>) -> Operation<'a> {
        let device = self.events[i].device;
        Operation { device, what }
    }

    /// The attempt a line belongs to, if it is about the user of that attempt.
    fn attempt(&self, by_id: &HashMap<&str, &'a Flow>, i: usize) -> Option<Operation<'a>> {
        let app = self.subject.get(i)?.as_deref()?;
        let n = self.attempts.operation(app, i)?;
        let flow = by_id.get(app)?;
        let own = flow.on(self.events[i].device)?;
        let same_user = users::of_line(own, i) == users::of_attempt(own, flow.attempts.get(n)?);
        same_user.then(|| self.on(i, What::Attempt(app, n)))
    }

    /// The runs in the logs of the Windows Installer.
    fn runs(&self, by_id: &HashMap<&str, &'a Flow>) -> Runs<'a> {
        // two folders can hold files with the same path
        let mut by_file: BTreeMap<(&str, u32), Vec<usize>> = BTreeMap::new();
        for e in self.events.iter().filter(|e| e.source == "msi") {
            let file = (e.file.as_str(), e.device);
            by_file.entry(file).or_default().push(e.idx);
        }
        let mut out = Runs::default();
        // per attempt the failed runs, and whether the last run is one of them
        let mut ends: HashMap<Operation, (usize, usize, bool)> = HashMap::new();
        let mut run = 0;
        for list in by_file.values_mut() {
            list.sort_by_key(|&i| (self.events[i].line, i));
            let head = |i: &usize| msidate::header(&self.events[*i].message).is_some();
            for one in list.chunk_by(|_, next| !head(next)) {
                run += 1;
                out.of.extend(one.iter().map(|&i| (i, run)));
                let stop = self.stop(one);
                let at = stop.as_ref().map_or(one[0], |s| one[s.end]);
                if let Some(s) = &stop {
                    out.stopped.extend(&one[s.clone()]);
                }
                if let Some(o) = self.attempt(by_id, at) {
                    let x = ends.entry(o).or_insert((0, at, stop.is_some()));
                    x.0 += usize::from(stop.is_some());
                    if at > x.1 {
                        (x.1, x.2) = (at, stop.is_some());
                    }
                }
            }
        }
        out.unclear = (ends.into_iter())
            .filter(|(_, (failed, _, last))| *failed > 1 || *failed == 1 && !last)
            .map(|x| x.0)
            .collect();
        out
    }

    /// The lines about the action a run of the Windows Installer stopped at: those
    /// between the result before it and its own. None if the run did not fail, empty
    /// if the installer went on after an error there.
    fn stop(&self, run: &[usize]) -> Option<std::ops::Range<usize>> {
        let mut from = 0;
        for (n, &i) in run.iter().enumerate() {
            match result(&self.events[i].message) {
                Some(Outcome::Good) => from = n + 1,
                Some(Outcome::Bad) => {
                    // what stands before its start is not about this action
                    let name = crate::msi::action(&self.events[i].message);
                    let start = run[from..n].iter().rposition(|&i| {
                        let begun = crate::msi::started_name(&self.events[i].message);
                        begun.is_some() && begun == name
                    });
                    return Some(start.map_or(from, |k| from + k + 1)..n);
                }
                // whose error it was is not certain, so none of these lines counts
                Some(Outcome::Ignored) => {
                    let rest = run[n..].iter().position(|&i| {
                        !matches!(
                            result(&self.events[i].message),
                            None | Some(Outcome::Ignored)
                        )
                    })?;
                    let end = n + rest;
                    if matches!(result(&self.events[run[end]].message), Some(Outcome::Bad)) {
                        return Some(end..end);
                    }
                }
                None => {}
            }
        }
        None
    }

    /// The attempt or the run a line belongs to.
    fn operation(
        &self,
        by_id: &HashMap<&str, &'a Flow>,
        runs: &Runs<'a>,
        i: usize,
    ) -> Option<Operation<'a>> {
        let run = runs.of.get(&i).map(|&n| self.on(i, What::Run(n)));
        (self.attempt(by_id, i))
            .filter(|o| run.is_none() || !runs.unclear.contains(o))
            .or(run)
    }

    /// Whether a line can decide something: a message of the Windows Installer only
    /// where the installation stopped at it.
    fn counts(&self, runs: &Runs, i: usize) -> bool {
        static NUMBER: OnceLock<Regex> = OnceLock::new();
        let number = NUMBER.get_or_init(|| Regex::new(r"\b(?:Error|Fehler) \d{4}\b").unwrap());
        let text = &self.events[i].message;
        !runs.of.contains_key(&i)
            || !number.is_match(text)
            || runs.stopped.contains(&i) && crate::msi::numbered(text).is_some()
    }
}

/// What the logs of the Windows Installer say about their runs.
#[derive(Default)]
struct Runs<'a> {
    /// Line -> number of its run.
    of: HashMap<usize, usize>,
    /// Lines about the action a run stopped at.
    stopped: HashSet<usize>,
    /// Attempts with more than one failed run, or that went on after it.
    unclear: HashSet<Operation<'a>>,
}

/// What a line of the Windows Installer says about an action or the whole run.
pub(crate) enum Outcome {
    Good,
    Bad,
    /// An action failed and the installer went on.
    Ignored,
}

pub(crate) fn result(line: &str) -> Option<Outcome> {
    static RE: OnceLock<Regex> = OnceLock::new();
    // cheap test first: these logs have tens of thousands of lines
    if !["alue ", "wert ", "status: ", "returning ", "translated"]
        .iter()
        .any(|x| line.contains(x))
    {
        return None;
    }
    let re = RE.get_or_init(|| {
        Regex::new(r"(?:Return value|Rückgabewert) (\d)\b|(?:error status: |MainEngineThread is returning )(\d+)|(will be translated to success)").unwrap()
    });
    let c = re.captures(line)?;
    Some(match (c.get(1), c.get(2)) {
        (Some(v), _) if v.as_str() == "3" => Outcome::Bad,
        (None, Some(v)) if !crate::flows::exit_ok(v.as_str()) => Outcome::Bad,
        (None, None) => Outcome::Ignored,
        _ => Outcome::Good,
    })
}

/// Judge the hypotheses of every hit. The result has one entry per hit, none where
/// the rule has no hypotheses. One pass over the events, which are not copied.
pub fn judge(p: &Package, hits: &[Hit]) -> Vec<Option<Judged>> {
    let of = |h: &Hit| p.rules[h.rule].evidence.as_deref();
    if hits.iter().all(|h| of(h).is_none()) {
        return vec![None; hits.len()];
    }
    let by_id: HashMap<&str, &Flow> = p.flows.iter().map(|f| (f.id.as_str(), f)).collect();
    let asked = || hits.iter().filter(|h| of(h).is_some());
    let runs = p.runs(&by_id);
    let name = |rule: usize, i: usize| {
        let re = p.rules[rule].evidence.as_ref()?.operation.as_ref()?;
        let c = re.captures(&p.events[i].message)?;
        Some(p.on(i, What::Named(rule, c.get(1)?.as_str().to_lowercase())))
    };
    let cases: Vec<Vec<Case>> = (hits.iter())
        .map(|h| of(h).map_or(Vec::new(), |_| cases(p, h, &by_id, &runs, &name)))
        .collect();

    // the operations in question, and the patterns asked for them
    let mut wanted: HashMap<&Operation, BTreeSet<usize>> = HashMap::new();
    let mut apps: HashSet<&str> = HashSet::new();
    let mut named: BTreeSet<usize> = BTreeSet::new();
    let mut of_runs: HashSet<usize> = HashSet::new();
    for (h, list) in hits.iter().zip(&cases) {
        for o in list.iter().filter_map(|c| c.operation.as_ref()) {
            wanted.entry(o).or_default().insert(h.rule);
            match &o.what {
                What::Attempt(app, _) => _ = apps.insert(app),
                What::Named(rule, _) => _ = named.insert(*rule),
                What::Run(n) => _ = of_runs.insert(*n),
            }
        }
    }
    let rules: BTreeSet<usize> = asked().map(|h| h.rule).collect();
    let mut by_source: HashMap<&str, Vec<(Side, &Rule)>> = HashMap::new();
    let mut found: Decisive = HashMap::new();
    let several = p.events.iter().any(|e| e.device != p.events[0].device);
    let mut devices = Devices::new();
    for e in p.events {
        let app = p.subject.get(e.idx).and_then(|s| s.as_deref());
        let of_app = app.is_some_and(|a| apps.contains(a));
        let run = runs.of.get(&e.idx).filter(|n| of_runs.contains(n));
        if !of_app && run.is_none() && named.is_empty() {
            continue;
        }
        let Some((zone, time)) = clock(e) else {
            continue;
        };
        let patterns = by_source
            .entry(e.source.as_str())
            .or_insert_with(|| patterns(p.rules, &rules, &e.source));
        for &(side, pattern) in patterns.iter() {
            let by_name = named.contains(&side.0);
            if !(of_app || run.is_some() || by_name)
                || !pattern.matches(e)
                || !p.counts(&runs, e.idx)
            {
                continue;
            }
            let operations = [
                p.operation(&by_id, &runs, e.idx),
                by_name.then(|| name(side.0, e.idx)).flatten(),
            ];
            if several {
                let name = operations[1].as_ref().and_then(|o| o.thing());
                let things = app.filter(|_| of_app).into_iter().chain(name);
                for x in things {
                    let on = devices.entry((x.to_string(), side)).or_default();
                    on.insert(e.device);
                }
            }
            for o in operations.iter().flatten() {
                if let Some((o, _)) = wanted.get_key_value(o).filter(|x| x.1.contains(&side.0)) {
                    (found.entry((*o, side)).or_default()).push((zone, time, e.idx));
                }
            }
        }
    }
    for list in found.values_mut() {
        list.sort_unstable();
    }
    (hits.iter().zip(&cases))
        .map(|(h, list)| Some(verdicts(p, h.rule, of(h)?, list, &found, &devices)))
        .collect()
}

/// The patterns of these rules that can match an entry of `source`.
fn patterns<'a>(rules: &'a [Rule], of: &BTreeSet<usize>, source: &str) -> Vec<(Side, &'a Rule)> {
    let mut out = Vec::new();
    for &r in of {
        for (n, h) in rules[r]
            .evidence
            .iter()
            .flat_map(|c| &c.hypotheses)
            .enumerate()
        {
            for (speaks_for, pattern) in [(true, &h.confirms), (false, &h.rules_out)] {
                let there = pattern.as_ref().filter(|x| x.source_ok(source));
                out.extend(there.map(|x| ((r, n, speaks_for), x)));
            }
        }
    }
    out
}

/// The operations a hit is about, in the order of its lines.
fn cases<'a>(
    p: &Package<'a>,
    h: &Hit,
    by_id: &HashMap<&str, &'a Flow>,
    runs: &Runs<'a>,
    name: &dyn Fn(usize, usize) -> Option<Operation<'a>>,
) -> Vec<Case<'a>> {
    let mut out: Vec<Case> = Vec::new();
    let mut at: HashMap<Operation, usize> = HashMap::new();
    for &i in &h.events {
        if let Some(o) = p.operation(by_id, runs, i) {
            let k = *at.entry(o.clone()).or_insert(out.len());
            if k == out.len() {
                out.push(Case {
                    operation: Some(o),
                    lines: Vec::new(),
                });
            }
            out[k].lines.push(i);
            continue;
        }
        // the same thing can fail again later: each entry is a case of its own
        out.push(Case {
            operation: name(h.rule, i),
            lines: vec![i],
        });
    }
    out
}

fn verdicts(
    p: &Package,
    rule: usize,
    c: &Compiled,
    cases: &[Case],
    found: &Decisive,
    devices: &Devices,
) -> Judged {
    let mut out = Judged {
        cases: cases.len(),
        verdicts: vec![Verdict::default(); c.hypotheses.len()],
        several: 0,
    };
    for case in cases {
        let mut confirmed = 0;
        for (n, h) in c.hypotheses.iter().enumerate() {
            let decides = |speaks_for: bool, pattern: &Option<Rule>| {
                let pattern = pattern.as_ref()?;
                // an entry that is a hit itself needs no other one
                let own = (case.lines.iter()).find(|&&i| pattern.matches(&p.events[i]));
                own.copied().or_else(|| {
                    let list = found.get(&(case.operation.as_ref()?, (rule, n, speaks_for)))?;
                    near(p.events, &case.lines, list, h.def.before, h.def.after)
                })
            };
            let v = &mut out.verdicts[n];
            let (yes, no) = (decides(true, &h.confirms), decides(false, &h.rules_out));
            match (yes, no) {
                (Some(_), Some(_)) => v.both += 1,
                (Some(_), None) => (v.confirmed, confirmed) = (v.confirmed + 1, confirmed + 1),
                (None, Some(_)) => v.ruled_out += 1,
                (None, None) => {}
            }
            v.elsewhere |= yes.is_none() && no.is_none() && {
                let other = |o: &Operation, speaks_for: bool| {
                    let on = devices.get(&(o.thing()?.to_string(), (rule, n, speaks_for)))?;
                    Some(on.iter().any(|d| *d != o.device))
                };
                (case.operation.iter())
                    .any(|o| [true, false].iter().any(|s| other(o, *s) == Some(true)))
            };
            v.for_it.extend(yes);
            v.against_it.extend(no);
        }
        out.several += usize::from(confirmed > 1);
    }
    out
}

/// The first of these entries (sorted) in the window around one of the lines.
fn near(
    events: &[Event],
    lines: &[usize],
    list: &[Timed],
    before: i64,
    after: i64,
) -> Option<usize> {
    lines.iter().find_map(|&i| {
        let (zone, time) = clock(&events[i])?;
        let from = (zone, time - Duration::minutes(before), 0);
        let k = list.partition_point(|x| *x < from);
        let (z, t, e) = *list.get(k)?;
        (z == zone && t <= time + Duration::minutes(after)).then_some(e)
    })
}

mod report;
pub(crate) use report::place;
pub use report::{cause_rows, statements, Once, Row, Statements, OPEN};

#[cfg(test)]
mod builtin_tests;
#[cfg(test)]
pub(crate) mod judge_tests;
#[cfg(test)]
mod tests;
