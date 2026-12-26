//! What the package says in two ways: success and failure of the same thing, and a
//! stored state that does not fit the logs. Both sides are named with file and
//! line. Neither is preferred, and which of them carries more weight is not said.
//!
//! A success after a failure is no contradiction: it resolves the failure, as in
//! `assess.rs`. Not to be confused with `check.rs`, which looks for statements of
//! the report itself that do not fit together.

use crate::analyze::{Analysis, Hit};
use crate::assess::{key_of, Key, Standing};
use crate::attempts::NOT_DETECTED;
use crate::evidence::clock;
use crate::flows::exit_ok;
use crate::model::{AttemptState, Event, Flow, FlowStep};
use crate::questions::Place;
use crate::rules::Rule;
use crate::state::AppState;
use crate::users;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Rule field: a hit so soon after a success of the same thing (`resolved_by`)
/// contradicts it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContradictedBy {
    /// Minutes between the success and the hit.
    pub within: i64,
    /// Hits that are about something else, such as a removal.
    #[serde(rename = "not")]
    pub not_regex: Option<String>,
}

/// What is wrong with the field, if anything.
pub fn check(d: &ContradictedBy, keyed: bool) -> Result<Option<regex::Regex>, String> {
    if !keyed {
        return Err("contradicted_by needs resolved_by with regex and key".into());
    }
    if !(0..=60).contains(&d.within) {
        return Err("contradicted_by.within has to be 0 to 60 minutes".into());
    }
    (d.not_regex.as_deref().map(regex::Regex::new).transpose())
        .map_err(|e| format!("contradicted_by.not: {e}"))
}

/// One contradiction with indexes, as long as nothing is masked.
#[derive(Debug, Clone)]
pub struct Found {
    what: What,
    /// App or product.
    subject: Subject,
    /// The device of both sides.
    pub(crate) device: u32,
    sides: [Side; 2],
    /// How often the same is there; the sides are those of the last time.
    count: usize,
    /// Rule of the finding it is about.
    rule: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum What {
    ExitCodes,
    Entries,
    Stored,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Subject {
    App(String),
    Named(String),
}

#[derive(Debug, Clone)]
struct Side {
    says: String,
    at: At,
}

#[derive(Debug, Clone)]
enum At {
    Event(usize),
    Registry(String, usize),
}

/// A contradiction as the reports show it.
#[derive(Debug, Clone, Serialize)]
pub struct Contradiction {
    pub what: String,
    pub subject: Option<String>,
    pub sides: Vec<Statement>,
    /// What follows from it, and what does not.
    pub text: String,
    pub count: usize,
    /// Positions of the findings it is about.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<usize>,
    /// Question that shows it and says which side the report follows. The other
    /// reports leave it out of this list then.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub answered_by: Option<String>,
}

/// Those no question of `questions.rs` answers: each is shown in one place.
pub fn open(list: &[Contradiction]) -> Vec<&Contradiction> {
    list.iter().filter(|c| c.answered_by.is_none()).collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Statement {
    pub says: String,
    pub file: String,
    /// 0 if not known.
    pub line: usize,
    pub time: Option<String>,
    /// Place, time and text in one line.
    pub place: String,
}

pub const TITLE: &str = "Contradicting evidence";
pub const INTRO: &str = "The package says two different things about the same thing. Neither side is preferred, and the order is no ranking.";

pub fn find(
    rules: &[Rule],
    events: &[Event],
    flows: &[Flow],
    apps: &[AppState],
    hits: &[Hit],
) -> Vec<Found> {
    let each = flows.iter().flat_map(|f| f.on_each());
    let mut out: Vec<Found> = each.filter_map(|f| exit_codes(events, f)).collect();
    out.extend(entries(rules, events, hits));
    let by_id: HashMap<&str, &Flow> = flows.iter().map(|f| (f.id.as_str(), f)).collect();
    out.extend(apps.iter().filter_map(|x| {
        let id = crate::state::guid_key(&x.id);
        stored(by_id.get(id.as_str())?.on(x.device)?, x)
    }));
    out
}

/// The attempt a line is in, if it is in one only: where attempts overlap, a line
/// may be about another one.
fn only_attempt(f: &Flow) -> impl Fn(usize) -> Option<usize> + '_ {
    let mut order: Vec<usize> = (0..f.attempts.len()).collect();
    order.sort_by_key(|&n| f.attempts[n].first);
    // per attempt the two latest ends so far, and whose the later one is
    let mut ends: Vec<(usize, usize, Option<usize>)> = Vec::new();
    for &n in &order {
        let last = f.attempts[n].last;
        ends.push(match ends.last() {
            Some(&(top, ..)) if last > top => (last, n, Some(top)),
            Some(&(top, of, next)) => (top, of, next.max(Some(last))),
            None => (last, n, None),
        });
    }
    move |event| {
        let k = order.partition_point(|&n| f.attempts[n].first <= event);
        let (top, n, next) = *ends[..k].last()?;
        (top >= event && next.is_none_or(|e| e < event)).then_some(n)
    }
}

/// One run, two results: the toolkit of the package writes its exit code, and the
/// agent after it the one it got.
fn exit_codes(events: &[Event], f: &Flow) -> Option<Found> {
    if !f.steps.iter().any(|s| s.kind == "psadt-exit") {
        return None;
    }
    let attempt = only_attempt(f);
    // per attempt the last code of the agent and the one of the package before it
    let mut package: HashMap<usize, &FlowStep> = HashMap::new();
    let mut both: BTreeMap<usize, (&FlowStep, &FlowStep)> = BTreeMap::new();
    let mut steps: Vec<&FlowStep> = (f.steps.iter())
        .filter(|s| s.kind == "psadt-exit" || s.kind == "exit-code")
        .collect();
    steps.sort_by_key(|s| s.event);
    for s in steps {
        let Some(n) = attempt(s.event) else { continue };
        if s.kind == "psadt-exit" {
            // the package can remove another version first, with a log of its own
            let line = events[s.event].first_line().to_lowercase();
            let removal = line.contains("uninstall");
            if removal == f.attempts[n].action.eq_ignore_ascii_case("uninstall") {
                package.insert(n, s);
            }
        } else if let Some(&p) = package.get(&n) {
            both.insert(n, (p, s));
        }
    }
    both.retain(|_, (p, a)| {
        exit_ok(&p.status) != exit_ok(&a.status)
            && users::of_line(f, p.event) == users::of_line(f, a.event)
    });
    let (_, (package, agent)) = both.last_key_value()?;
    let side = |who: &str, s: &FlowStep| Side {
        says: format!("{who} exit code {}", s.status),
        at: At::Event(s.event),
    };
    Some(Found {
        what: What::ExitCodes,
        subject: Subject::App(f.id.clone()),
        device: f.device,
        sides: [
            side("the log of the package says", package),
            side("the agent says", agent),
        ],
        count: both.len(),
        rule: None,
    })
}

/// A failure right after a success of the same thing, by the rules that ask for it.
fn entries(rules: &[Rule], events: &[Event], hits: &[Hit]) -> Vec<Found> {
    let mut asked: BTreeMap<usize, Vec<&Hit>> = BTreeMap::new();
    for h in hits {
        if rules[h.rule].def.contradicted_by.is_some() && h.standing != Standing::Resolved {
            asked.entry(h.rule).or_default().push(h);
        }
    }
    let mut out: Vec<Found> = Vec::new();
    for (rule, list) in asked {
        let r = &rules[rule];
        let (Some(d), Some(success), Some(key)) =
            (&r.def.contradicted_by, &r.success_re, &r.success_key_re)
        else {
            continue;
        };
        // the same thing is one of the same device
        let name = |i: usize| Some((events[i].device, key_of(key, &events[i].message)?));
        let mut lines: Vec<usize> = (list.iter().flat_map(|h| &h.events).copied())
            .filter(|&i| !(r.contradicted_not.iter()).any(|x| x.is_match(&events[i].message)))
            .collect();
        lines.sort_by_key(|&i| (events[i].utc, i));
        let names: HashSet<Key> = lines.iter().filter_map(|&i| name(i)).collect();
        let mut done: HashMap<Key, Vec<(bool, DateTime<Utc>, usize)>> = HashMap::new();
        for e in events.iter().filter(|e| success.is_match(&e.message)) {
            if let (Some(k), Some((zone, t))) = (name(e.idx), clock(e)) {
                if names.contains(&k) {
                    done.entry(k).or_default().push((zone, t, e.idx));
                }
            }
        }
        done.values_mut().for_each(|l| l.sort_unstable());
        let mut at: HashMap<Key, usize> = HashMap::new();
        for i in lines {
            let (Some(k), Some((zone, t))) = (name(i), clock(&events[i])) else {
                continue;
            };
            let Some(before) = done.get(&k).and_then(|l| {
                let n = l.partition_point(|x| *x <= (zone, t, usize::MAX));
                let x = l[..n].last()?;
                (x.0 == zone && t - x.1 <= Duration::minutes(d.within)).then_some(x.2)
            }) else {
                continue;
            };
            let sides = [
                ("one entry says success", before),
                ("another says failure", i),
            ];
            let sides = sides.map(|(says, i)| Side {
                says: says.into(),
                at: At::Event(i),
            });
            match at.get(&k) {
                Some(&n) => {
                    // several entries report one failure
                    let same = matches!(out[n].sides[0].at, At::Event(x) if x == before);
                    out[n].count += usize::from(!same);
                    out[n].sides = sides;
                }
                None => {
                    at.insert(k.clone(), out.len());
                    out.push(Found {
                        what: What::Entries,
                        subject: Subject::Named(k.1),
                        device: k.0,
                        sides,
                        count: 1,
                        rule: Some(rule),
                    });
                }
            }
        }
    }
    out
}

/// The state the registry stores for an app against its last attempt in the logs.
/// Revision and session have to be the same. A state that fits an attempt is none.
fn stored(f: &Flow, x: &AppState) -> Option<Found> {
    let code = x.last_error.filter(|_| x.attempt.is_empty())?;
    let a = (f.attempts.iter()).rfind(|a| crate::attempts::same_target(a, x))?;
    // the agent looked again later and did not find it any more
    let gone = |s: &FlowStep| s.kind == "detection" && s.status == "NotDetected";
    if code == NOT_DETECTED && f.steps.iter().any(|s| s.event > a.last && gone(s)) {
        return None;
    }
    let ok = exit_ok(&code.to_string());
    // 1xxx is a success; a new attempt that waits or runs has no error either
    if ok && !x.status.is_some_and(|s| (1000..2000).contains(&s)) {
        return None;
    }
    let differs = match a.state {
        AttemptState::Succeeded => !ok,
        // the installer itself failed; if only the detection did, a stored 0 is right
        AttemptState::Failed => ok && a.result_ok == Some(false),
        AttemptState::Unknown => false,
    };
    if !differs {
        return None;
    }
    let says = match code {
        0 => "the registry stores no error for it".to_string(),
        _ => format!("the registry stores error code 0x{code:08X} for it"),
    };
    Some(Found {
        what: What::Stored,
        subject: Subject::App(f.id.clone()),
        device: f.device,
        sides: [
            Side {
                says,
                at: At::Registry(x.file.clone(), x.line),
            },
            Side {
                says: format!("in the log its last attempt {}", a.state.as_str()),
                at: At::Event(a.ran.unwrap_or(a.last)),
            },
        ],
        count: 1,
        rule: None,
    })
}

impl Found {
    /// Both sides, for `questions.rs`.
    pub(crate) fn places(&self) -> [Place; 2] {
        self.sides.each_ref().map(|s| match &s.at {
            At::Event(i) => Place::Entry(*i, Vec::new()),
            At::Registry(file, line) => Place::File(file.clone(), *line),
        })
    }
    /// What it adds where `questions.rs` shows both sides and follows one.
    pub(crate) fn remark(&self) -> String {
        let count = match self.count {
            1 => String::new(),
            n => format!(" ({n}×, the last one)"),
        };
        let text = match self.what {
            What::ExitCodes => "compare the wrapper script of the package and what it returns",
            What::Entries => "one entry follows the other within minutes",
            What::Stored => "the stored state may be older or newer than the attempt in the log",
        };
        format!("{}{count}: {text}", self.what.title())
    }
    /// The app it is about.
    pub(crate) fn app(&self) -> Option<&str> {
        match &self.subject {
            Subject::App(id) => Some(id),
            Subject::Named(_) => None,
        }
    }
}

impl What {
    fn title(self) -> &'static str {
        match self {
            What::ExitCodes => "Two results of one run",
            What::Entries => "Success and failure of the same thing",
            What::Stored => "Stored state and log do not agree",
        }
    }
    fn text(self) -> &'static str {
        match self {
            What::ExitCodes => "Which of them is the result of the installation, these lines do not say. Compare the wrapper script of the package and what it returns.",
            What::Entries => "Whether it was tried again or one of the entries is wrong, they do not say.",
            What::Stored => "The registry gives no time for its state: it may be older or newer than the attempt in the log.",
        }
    }
}

/// The contradictions for the report, masked like the rest of it.
pub fn report(a: &Analysis, masked: bool) -> Vec<Contradiction> {
    let m = |s: &str| match masked {
        true => a.masker.mask(s),
        false => s.to_string(),
    };
    let side = |s: &Side| match &s.at {
        At::Event(i) => {
            let e = crate::report::evidence(a, *i, masked);
            Statement {
                says: s.says.clone(),
                place: crate::evidence::place(&e, true),
                file: e.file,
                line: e.line,
                time: e.time,
            }
        }
        At::Registry(file, line) => {
            let file = match masked {
                true => a.masker.mask_path(file),
                false => file.clone(),
            };
            let name = crate::report::file_name(&file);
            Statement {
                says: s.says.clone(),
                place: match line {
                    0 => format!("{name}, without a time"),
                    n => format!("{name}:{n}, without a time"),
                },
                file: file.clone(),
                line: *line,
                time: None,
            }
        }
    };
    let answered = |n: usize| {
        let x = a.answers.iter().find(|x| x.contradictions.contains(&n))?;
        Some(crate::questions::table()[x.question].id.clone())
    };
    (a.contradictions.iter().enumerate())
        .map(|(n, c)| {
            let here = |h: &Hit| {
                let on = |&i: &usize| a.events.get(i).is_some_and(|e| e.device == c.device);
                h.events.is_empty() || h.events.iter().any(on)
            };
            let app = |h: &Hit| matches!(&c.subject, Subject::App(id) if h.subject.as_ref() == Some(id) && here(h));
            let failure = match c.sides[1].at {
                At::Event(i) => i,
                At::Registry(..) => usize::MAX,
            };
            let about = |h: &Hit| match c.rule {
                Some(r) => h.rule == r && h.events.contains(&failure),
                None => app(h),
            };
            Contradiction {
                what: c.what.title().into(),
                subject: Some(m(&match &c.subject {
                    Subject::App(id) => a.subject_label(id),
                    Subject::Named(name) => name.clone(),
                })),
                sides: c.sides.iter().map(side).collect(),
                text: c.what.text().into(),
                count: c.count,
                findings: (0..a.hits.len()).filter(|&i| about(&a.hits[i])).collect(),
                answered_by: answered(n),
            }
        })
        .collect()
}

impl Contradiction {
    /// Heading for every report.
    pub fn head(&self) -> String {
        let subject = self.subject.as_ref().map(|s| format!(" – {s}"));
        let count = match self.count {
            1 => String::new(),
            n => format!(" ({n}×, the last one)"),
        };
        format!("{}{}{count}", self.what, subject.unwrap_or_default())
    }
}

#[cfg(test)]
mod tests;
