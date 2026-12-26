//! What to do about a finding, from the data of the package.
//!
//! The `fix` of a rule is one text or a list of steps. A step says how much work it
//! is and what it can break, and it can name what answers it: a fact of the package
//! ([`facts`]) or an entry of the same operation ([`crate::evidence`]). What the
//! package answers is shown with its place instead of the advice. In doubt a step
//! stays: an answer needs the same device, the same user where it is about one, and a
//! time that fits the failure.
//!
//! The steps stand in the order of what they rest on ([`Level`]), then the fix of the
//! cause before a workaround, then by effort and risk. General troubleshooting is an
//! addition as soon as a step rests on more than an assumption. What is over needs no
//! repair. Nothing here changes a finding: severity, state, numbers and the text of
//! the rule stay as they are.

use crate::analyze::{Analysis, Hit};
use crate::assess::{Confidence, Standing};
use crate::evidence::{self, Hypothesis, Package, Row, State};
use crate::model::{cut, Severity};
use crate::rules::{MatchSpec, Rule, RuleDef};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;

pub mod facts;
use facts::{Fact, Told};

/// Label of what the package answers.
pub const ANSWERED: &str = "Answered by the package";
/// Longest answer in a row, without its place.
const TEXT: usize = 200;
/// Entries that are written out per answer; the number of the others is given.
const ENTRIES: usize = 2;
/// Longest time between a failure and what answers a step, in minutes.
const MAX_WITHIN: i64 = 7 * 24 * 60;

/// `fix` of a rule.
#[derive(Debug, Clone, Default)]
pub struct Fix {
    /// The text, if it is no list.
    text: String,
    pub steps: Vec<StepDef>,
    /// What is wrong with it. Kept, because only the rule knows its name.
    problem: Option<String>,
}

impl Fix {
    /// The advice of the rule without a look at the package: the steps that need
    /// nothing particular.
    pub fn text(&self) -> String {
        match self.steps.is_empty() {
            true => self.text.clone(),
            false => {
                let always = self.steps.iter().filter(|s| !s.conditional());
                let list: Vec<&str> = always.map(|s| s.step.trim()).collect();
                list.join(" ")
            }
        }
    }
}

impl<'de> Deserialize<'de> for Fix {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_yaml::Value::deserialize(d)?;
        let mut fix = Fix::default();
        match read(v) {
            Ok((text, steps)) => (fix.text, fix.steps) = (text, steps),
            Err(why) => fix.problem = Some(why),
        }
        Ok(fix)
    }
}

/// The text or the steps, or what is wrong, with the step.
fn read(v: serde_yaml::Value) -> Result<(String, Vec<StepDef>), String> {
    use serde_yaml::Value;
    let list = match v {
        Value::String(text) => return Ok((text, Vec::new())),
        Value::Sequence(list) if list.is_empty() => return Err("the list has no step".into()),
        Value::Sequence(list) => list,
        _ => return Err("has to be a text or a list of steps".into()),
    };
    let mut steps = Vec::new();
    for (n, x) in list.into_iter().enumerate() {
        let name = match x.get("step").and_then(Value::as_str) {
            Some(text) => format!("`{}`", text.trim()),
            None => (n + 1).to_string(),
        };
        steps.push(serde_yaml::from_value(x).map_err(|e| format!("step {name}: {e}"))?);
    }
    Ok((String::new(), steps))
}

/// How much work a step is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    Low,
    Medium,
    High,
}

impl Effort {
    pub fn as_str(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
        }
    }
}

/// What a step can break; a look at something breaks nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    None,
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::None => "none",
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "high",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDef {
    /// What to do, in one or two sentences.
    pub step: String,
    pub effort: Effort,
    pub risk: Risk,
    /// It goes around the cause and does not remove it.
    #[serde(default)]
    pub workaround: bool,
    /// Troubleshooting that would fit many failures ("test it as SYSTEM").
    #[serde(default)]
    pub general: bool,
    /// It looks for the cause: no more than an assumption, also where the finding
    /// itself is confirmed.
    #[serde(default)]
    pub assumption: bool,
    /// Text of the hypothesis it removes. Listed only where an entry confirms that one.
    pub fixes: Option<String>,
    /// Listed only where the package has all of these facts.
    #[serde(default)]
    pub only_with: Vec<Fact>,
    pub answered_by: Option<AnswerDef>,
}

impl StepDef {
    fn conditional(&self) -> bool {
        self.fixes.is_some() || !self.only_with.is_empty()
    }
}

/// What answers a step: a fact, or an entry of the same operation.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerDef {
    pub fact: Option<Fact>,
    /// Minutes between the last entry of the finding and the fact (default: a day).
    /// Not for a restart or a log, which come after that entry or cover it.
    pub within: Option<i64>,
    pub regex: Option<String>,
    #[serde(rename = "not")]
    pub not_regex: Option<String>,
    pub source: Option<String>,
    pub component: Option<String>,
    /// What such an entry says, in front of its text.
    #[serde(default)]
    pub says: String,
    /// Minutes before and after an entry of the finding.
    #[serde(default = "an_hour")]
    pub before: i64,
    #[serde(default = "an_hour")]
    pub after: i64,
    #[serde(default)]
    pub tests: AnswerTests,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnswerTests {
    #[serde(default)]
    pub answers: Vec<String>,
    #[serde(default)]
    pub neither: Vec<String>,
    /// Source of the lines (default: "appworkload").
    pub source: Option<String>,
}

fn an_hour() -> i64 {
    60
}

/// A checked step.
#[derive(Debug, Clone)]
pub struct Step {
    pub def: StepDef,
    /// Position of the hypothesis it removes.
    hypothesis: Option<usize>,
    /// The entry that answers it.
    entry: Option<Rule>,
}

/// The steps of `def`, or what is wrong with them.
pub fn compile(def: &RuleDef) -> Result<Vec<Step>, String> {
    if let Some(why) = &def.fix.problem {
        return Err(format!("rule {}: fix: {why}", def.id));
    }
    let mut out: Vec<Step> = Vec::new();
    for s in &def.fix.steps {
        let text = s.step.trim();
        let err = |why: &str| Err(format!("rule {}: fix: step `{text}` {why}", def.id));
        if text.is_empty() || out.iter().any(|x| x.def.step.trim() == text) {
            return err("is empty or there twice");
        }
        if usize::from(s.general) + usize::from(s.assumption) + usize::from(s.fixes.is_some()) > 1 {
            return err("can have only one of general, assumption and fixes");
        }
        let hypothesis = match &s.fixes {
            None => None,
            Some(of) => {
                let k = (def.hypotheses.iter()).position(|h| h.text.trim() == of.trim());
                if k.is_none() {
                    return err(&format!("fixes `{of}`, which is no hypothesis of the rule"));
                }
                k
            }
        };
        let entry = match &s.answered_by {
            None => None,
            Some(a) => match (&a.fact, &a.regex) {
                (Some(f), None) => {
                    if a.within.is_some() && !f.has_distance() {
                        return err("cannot have within: this fact has no distance in time");
                    }
                    if !(1..=MAX_WITHIN).contains(&a.within.unwrap_or(facts::DAY)) {
                        return err(&format!("needs within from 1 to {MAX_WITHIN} minutes"));
                    }
                    None
                }
                (None, Some(_)) => {
                    let window = 0..=facts::DAY;
                    if !window.contains(&a.before) || !window.contains(&a.after) {
                        return err("needs before and after from 0 to 1440 minutes");
                    }
                    if a.says.trim().is_empty() {
                        return err("needs says: what does such an entry tell?");
                    }
                    let m = MatchSpec {
                        regex: a.regex.clone(),
                        not_regex: a.not_regex.clone(),
                        source: a.source.clone(),
                        component: a.component.clone(),
                        ..Default::default()
                    };
                    let id = format!("{}: fix: step `{text}`: answered_by", def.id);
                    Some(evidence::pattern(&id, &m)?)
                }
                _ => return err("needs either fact or regex in answered_by"),
            },
        };
        out.push(Step {
            def: s.clone(),
            hypothesis,
            entry,
        });
    }
    // whatever the package says, something is left to do
    let stays = |s: &Step| !s.def.conditional() && s.def.answered_by.is_none();
    if !out.is_empty() && !out.iter().any(stays) {
        return Err(format!(
            "rule {}: fix: one step has to be without fixes, only_with and answered_by, or nothing may be left",
            def.id
        ));
    }
    Ok(out)
}

/// Run the test lines of the answers. Returns failures.
pub fn self_test(r: &Rule) -> Vec<String> {
    let mut fails = Vec::new();
    for s in &r.steps {
        let (Some(pattern), Some(a)) = (&s.entry, &s.def.answered_by) else {
            continue;
        };
        let name = format!("{}: step `{}`", r.def.id, s.def.step);
        let source = a.tests.source.as_deref().unwrap_or("appworkload");
        let hit = |line: &String| {
            pattern.matches(&crate::model::Event::new(
                source,
                "test.log",
                1,
                line.clone(),
            ))
        };
        if a.tests.answers.is_empty() {
            fails.push(format!("{name}: no test case (tests.answers)"));
        }
        for (lines, want) in [(&a.tests.answers, true), (&a.tests.neither, false)] {
            for line in lines.iter().filter(|l| hit(l) != want) {
                fails.push(format!("{name}: wrong for \"{line}\""));
            }
        }
    }
    fails
}

// ---- what the entries answer

/// The entries that answer a step, one per case of the finding.
#[derive(Debug, Clone, Default)]
pub struct Entries {
    pub cases: usize,
    pub found: Vec<usize>,
    /// Another device has one.
    pub elsewhere: bool,
}

/// Per hit and step the entries that answer it. The operations are those of the
/// hypotheses: the same attempt of an app for the same user, the same run of the
/// Windows Installer, or `operation` of the rule.
pub fn entries(p: &Package, hits: &[Hit]) -> Vec<Vec<Entries>> {
    let asks = |h: &Hit| p.rules[h.rule].steps.iter().any(|s| s.entry.is_some());
    if !hits.iter().any(asks) {
        return vec![Vec::new(); hits.len()];
    }
    // each pattern as a hypothesis that only an entry can confirm
    let mut rules = p.rules.to_vec();
    for r in rules.iter_mut() {
        let operation = r.evidence.as_ref().and_then(|e| e.operation.clone());
        let list: Vec<Hypothesis> = (r.steps.iter())
            .filter_map(|s| Some((s.entry.clone()?, s.def.answered_by.as_ref()?)))
            .map(|(pattern, a)| Hypothesis::confirmed_by(pattern, a.before, a.after))
            .collect();
        r.evidence = (!list.is_empty()).then(|| {
            Box::new(evidence::Compiled {
                hypotheses: list,
                operation,
            })
        });
    }
    let judged = evidence::judge(
        &Package {
            rules: &rules,
            ..*p
        },
        hits,
    );
    (hits.iter().zip(judged))
        .map(|(h, j)| {
            let Some(j) = j else { return Vec::new() };
            let mut verdicts = j.verdicts.into_iter();
            (p.rules[h.rule].steps.iter())
                .map(|s| match &s.entry {
                    None => Entries::default(),
                    Some(_) => {
                        let v = verdicts.next().unwrap_or_default();
                        Entries {
                            cases: j.cases,
                            found: v.for_it,
                            elsewhere: v.elsewhere,
                        }
                    }
                })
                .collect()
        })
        .collect()
}

// ---- the advice for a finding

/// What a step rests on, best first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    /// An entry shows the cause.
    Proven = 1,
    /// Facts of several sources lead to it.
    Supported = 2,
    /// The usual cause, not proven by the package.
    Assumed = 3,
    /// Fits many failures.
    General = 4,
}

impl Level {
    pub fn basis(self) -> &'static str {
        match self {
            Level::Proven => "cause proven by the log",
            Level::Supported => "supported by several sources",
            Level::Assumed => "plausible assumption",
            Level::General => "general troubleshooting",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Advice {
    /// A later success is recorded: there is nothing to repair.
    pub resolved: bool,
    /// What is left to do, in this order.
    pub steps: Vec<StepOut>,
    /// Steps the package answers.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub answered: Vec<Answered>,
    /// The same for a person, as every report shows it.
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepOut {
    pub text: String,
    /// 1 to 4, see `basis`.
    pub level: u8,
    pub basis: &'static str,
    /// Not known for a rule with one text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effort: Option<Effort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<Risk>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub workaround: bool,
    /// Only an addition to better steps, here or at a finding of the same failed
    /// installation.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub addition: bool,
    /// Why the package does not answer it, if it could.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub open_because: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Answered {
    /// The advice that is not needed.
    pub step: String,
    /// What the package says, with its place.
    pub answer: String,
}

/// One step before it is written out.
struct Open<'a> {
    step: &'a StepDef,
    level: Level,
    why: Option<String>,
}

/// The steps that are left for a hit, and those the package answers.
fn sorted<'a>(
    a: &'a Analysis,
    at: usize,
    masked: bool,
) -> (Vec<Open<'a>>, Vec<(&'a StepDef, String)>) {
    let h = &a.hits[at];
    let r = a.rule(h);
    let base = base_level(r, h);
    let (mut open, mut answered) = (Vec::new(), Vec::new());
    for (n, s) in r.steps.iter().enumerate() {
        let mut level = match () {
            _ if s.def.general => Level::General,
            _ if s.def.assumption => Level::Assumed,
            _ => base,
        };
        if let Some(k) = s.hypothesis {
            let judged = a.judged.get(at).and_then(|j| j.as_ref());
            let state = judged.and_then(|j| Some(j.verdicts.get(k)?.state(j.cases)));
            level = match state {
                Some(State::Confirmed | State::Differs) => Level::Proven,
                Some(State::Contradictory) => Level::Assumed,
                _ => continue,
            };
        }
        if !s.def.only_with.is_empty() {
            let told = |f: &Fact| a.facts.tell(*f, h, a, facts::DAY).ok();
            let Some(list) = (s.def.only_with.iter().map(told)).collect::<Option<Vec<Told>>>()
            else {
                continue;
            };
            let sources: BTreeSet<&str> = list.iter().map(|t| t.source(a)).collect();
            if !s.def.general && s.hypothesis.is_none() {
                level = match sources.len() {
                    2.. => Level::Supported,
                    _ => Level::Assumed,
                };
            }
        }
        let answer = s.def.answered_by.as_ref().map(|q| match q.fact {
            Some(f) => (a.facts.tell(f, h, a, q.within.unwrap_or(facts::DAY)))
                .map(|t| t.text(a, masked))
                .map_err(str::to_string),
            None => by_entry(a, at, n, q, masked),
        });
        match answer {
            Some(Ok(text)) => answered.push((&s.def, text)),
            other => open.push(Open {
                step: &s.def,
                level,
                why: other.and_then(Result::err),
            }),
        }
    }
    open.sort_by_key(|o| (o.level, o.step.workaround, o.step.effort, o.step.risk));
    (open, answered)
}

/// The answer of the entries, or why there is none.
fn by_entry(
    a: &Analysis,
    at: usize,
    step: usize,
    q: &AnswerDef,
    masked: bool,
) -> Result<String, String> {
    let none = Entries::default();
    let e = a.answering.get(at).and_then(|l| l.get(step));
    let e = e.unwrap_or(&none);
    match e.found.len() {
        0 if e.elsewhere => return Err(facts::DEVICES.into()),
        0 => return Err(facts::MISSING.into()),
        n if n < e.cases => {
            return Err(format!(
                "The package says it only for {n} of {} cases.",
                e.cases
            ))
        }
        _ => {}
    }
    // the last ones, each text once
    let mut seen = BTreeSet::new();
    let list: Vec<usize> = (e.found.iter().rev().copied())
        .filter(|&i| seen.insert(a.events[i].message.as_str()))
        .collect();
    let mut places: Vec<String> = (list.iter().take(ENTRIES))
        .map(|&i| evidence::place(&crate::report::evidence(a, i, masked), true))
        .collect();
    if list.len() > ENTRIES {
        places.push(format!("and {} more", list.len() - ENTRIES));
    }
    let says = q.says.trim().trim_end_matches('.');
    Ok(format!("{says}: {}", places.join("; ")))
}

/// What the text of the rule rests on.
fn base_level(r: &Rule, h: &Hit) -> Level {
    match crate::assess::confidence(r, h).0 {
        Confidence::Confirmed => Level::Proven,
        _ => Level::Assumed,
    }
}

/// Whether a finding has a step that rests on more than an assumption.
fn is_strong(a: &Analysis, at: usize) -> bool {
    let h = &a.hits[at];
    let r = a.rule(h);
    if h.standing == Standing::Resolved || h.severity(&a.rules) > Severity::Warning {
        return false;
    }
    match r.steps.is_empty() {
        true => base_level(r, h) <= Level::Supported && !r.def.fix.text.trim().is_empty(),
        false => (sorted(a, at, true).0.iter()).any(|o| o.level <= Level::Supported),
    }
}

/// Whether a finding that says more exactly why the same installation failed has
/// such a step.
fn strong_beside(a: &Analysis, at: usize) -> bool {
    let main = a.hits[at].belongs_to.unwrap_or(at);
    // a joint finding stands on several things, and not on one installation
    if !a.hits[main].components.is_empty() {
        return false;
    }
    let exact = |k: usize| a.rule(&a.hits[k]).def.installation;
    let same = |k: &usize| *k == main || a.hits[*k].belongs_to == Some(main);
    (0..a.hits.len())
        .filter(|k| *k != at && same(k) && exact(*k).is_some() && exact(*k) < exact(at))
        .any(|k| is_strong(a, k))
}

/// What to do about the finding at position `at`.
pub fn build(a: &Analysis, at: usize, masked: bool) -> Advice {
    let h = &a.hits[at];
    let r = a.rule(h);
    let row = |label: String, text: String| Row { label, text };
    if h.standing == Standing::Resolved {
        let time = h.proof.and_then(|i| crate::report::fmt_time(a, i));
        let when = time.map_or(String::new(), |t| format!(" ({t})"));
        let text = format!("Nothing to repair: a later success is recorded{when}. It matters again only if it comes back.");
        return Advice {
            resolved: true,
            rows: vec![row("Fix".into(), text)],
            ..Default::default()
        };
    }
    if r.steps.is_empty() {
        let level = base_level(r, h);
        return Advice {
            steps: vec![StepOut {
                text: r.def.fix.text(),
                level: level as u8,
                basis: level.basis(),
                effort: None,
                risk: None,
                workaround: false,
                addition: false,
                open_because: None,
            }],
            rows: vec![row("Fix".into(), r.def.fix.text())],
            ..Default::default()
        };
    }
    let (open, answered) = sorted(a, at, masked);
    let general = open.iter().any(|o| o.level == Level::General);
    let strong =
        general && (open.iter().any(|o| o.level <= Level::Supported) || strong_beside(a, at));
    let mut rows: Vec<Row> = Vec::new();
    for (_, answer) in &answered {
        let x = row(ANSWERED.into(), answer.clone());
        if !rows.contains(&x) {
            rows.push(x);
        }
    }
    let mut steps = Vec::new();
    for o in open {
        let addition = strong && o.level == Level::General;
        let label = match (o.level, addition) {
            (Level::General, true) => format!("In addition, {}", o.level.basis()),
            (Level::General, false) => "General troubleshooting".into(),
            (level, _) => format!("Next step, {}", level.basis()),
        };
        let s = o.step;
        let kind = if s.workaround { "workaround, " } else { "" };
        let why = o.why.as_ref().map_or(String::new(), |w| format!(" {w}"));
        rows.push(row(
            label,
            format!(
                "{} ({kind}effort {}, risk {}).{why}",
                s.step.trim().trim_end_matches('.'),
                s.effort.as_str(),
                s.risk.as_str()
            ),
        ));
        steps.push(StepOut {
            text: s.step.trim().into(),
            level: o.level as u8,
            basis: o.level.basis(),
            effort: Some(s.effort),
            risk: Some(s.risk),
            workaround: s.workaround,
            addition,
            open_because: o.why,
        });
    }
    Advice {
        resolved: false,
        steps,
        answered: (answered.into_iter())
            .map(|(s, answer)| Answered {
                step: s.step.trim().into(),
                answer,
            })
            .collect(),
        rows,
    }
}

/// A value of the package in a sentence. `text` is masked already.
fn value(text: &str) -> String {
    let short = cut(text, TEXT);
    match short.len() < text.len() {
        true => format!("{short} …"),
        false => short,
    }
}

#[cfg(test)]
mod tests;
