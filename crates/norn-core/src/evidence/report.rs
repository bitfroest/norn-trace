//! Observation, interpretation and hypotheses of a finding for the reports.

use super::{Judged, State, Verdict};
use crate::analyze::{Analysis, Hit};
use crate::model::Evidence;
use serde::Serialize;

/// Lines that are written out per statement; the number of the others is given.
const LINES: usize = 3;
/// Characters of a line in a row.
const TEXT: usize = 200;

/// Label of the hypotheses nothing decides.
pub const OPEN: &str = "Not confirmed";

#[derive(Debug, Clone, Serialize)]
pub struct Statements {
    /// What the entries say.
    pub observation: Observation,
    /// What the rule makes of it, the same as `cause` of the finding.
    pub interpretation: String,
    /// In the order of the rule.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hypotheses: Vec<Hypothesis>,
    /// The same for a person, as every report shows it.
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Observation {
    pub text: String,
    pub lines: Vec<Evidence>,
    /// Lines that are not listed.
    pub more: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hypothesis {
    pub text: String,
    pub state: State,
    /// Operations the finding is about, and for how many of them an entry
    /// confirms it, rules it out or both.
    pub cases: usize,
    pub confirmed: usize,
    pub ruled_out: usize,
    pub contradictory: usize,
    /// The first entries for it and against it, one per case.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub confirmed_by: Vec<Evidence>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ruled_out_by: Vec<Evidence>,
    pub refs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Row {
    pub label: String,
    pub text: String,
}

/// None for a rule without an observation of its own: it has only a cause.
pub fn statements(
    a: &Analysis,
    h: &Hit,
    judged: Option<&Judged>,
    lines: &[usize],
    masked: bool,
) -> Option<Statements> {
    let r = a.rule(h);
    let observation = r.def.observation.clone()?;
    let list = |of: &[usize]| -> Vec<Evidence> {
        (of.iter().take(LINES))
            .map(|&i| crate::report::evidence(a, i, masked))
            .collect()
    };
    let observation = Observation {
        text: observation,
        lines: list(lines),
        more: lines.len().saturating_sub(LINES),
    };
    let hypotheses: Vec<Hypothesis> = (r.evidence.iter().flat_map(|c| &c.hypotheses))
        .zip(judged.iter().flat_map(|j| &j.verdicts))
        .map(|(x, v)| Hypothesis {
            text: x.def.text.clone(),
            state: v.state(judged.map_or(0, |j| j.cases)),
            cases: judged.map_or(0, |j| j.cases),
            confirmed: v.confirmed,
            ruled_out: v.ruled_out,
            contradictory: v.both,
            confirmed_by: list(&v.for_it),
            ruled_out_by: list(&v.against_it),
            refs: x.def.refs.clone(),
        })
        .collect();
    let mut out = Statements {
        observation,
        interpretation: r.def.cause.clone(),
        hypotheses,
        rows: Vec::new(),
    };
    out.rows = rows(&out, judged);
    Some(out)
}

fn rows(s: &Statements, judged: Option<&Judged>) -> Vec<Row> {
    let row = |label: &str, text: String| Row {
        label: label.into(),
        text,
    };
    let mut out = vec![
        row(
            "Observation",
            sentence(
                &s.observation.text,
                "",
                &places(&s.observation.lines, s.observation.more, false),
            ),
        ),
        row("Interpretation", s.interpretation.clone()),
    ];
    let verdicts = judged.iter().flat_map(|j| &j.verdicts);
    let mut listed: Vec<(&Hypothesis, &Verdict)> = s.hypotheses.iter().zip(verdicts).collect();
    listed.sort_by_key(|(h, _)| match h.state {
        State::Confirmed => 0,
        State::Contradictory => 1,
        State::Differs => 2,
        State::RuledOut => 3,
        State::Open => 4,
    });
    for (h, v) in listed.iter().filter(|(h, _)| h.state != State::Open) {
        let of = |n: usize| match h.cases {
            1 => String::new(),
            all if n == all => format!(" in all {all} cases"),
            all => format!(" in {n} of {all} cases"),
        };
        let label = match h.state {
            State::Confirmed => format!("Confirmed cause{}", of(h.confirmed)),
            State::RuledOut => "Ruled out".into(),
            State::Differs => format!("Confirmed{}, ruled out{}", of(h.confirmed), of(h.ruled_out)),
            _ => format!(
                "Contradicting entries{}, not confirmed",
                of(h.contradictory)
            ),
        };
        let shown =
            |list: &[Evidence], all: usize| places(list, all.saturating_sub(list.len()), true);
        let text = sentence(
            &h.text,
            "Shown by ",
            &shown(&h.confirmed_by, v.for_it.len()),
        );
        let against = shown(&h.ruled_out_by, v.against_it.len());
        out.push(row(&label, sentence(&text, "Against it: ", &against)));
    }
    if let Some(n) = judged.map(|j| j.several).filter(|&n| n > 0) {
        let cases = match judged.map_or(0, |j| j.cases) {
            1 => "".into(),
            all => format!(" for {n} of {all} cases"),
        };
        out.push(row(
            "Several confirmed",
            format!("The entries confirm more than one hypothesis{cases}. They do not say which of them decided it."),
        ));
    }
    let open: Vec<String> = (listed.iter())
        .filter(|(h, _)| h.state == State::Open)
        .map(|(h, _)| match h.ruled_out {
            0 => h.text.clone(),
            n => format!("{} (ruled out in {n} of {} cases)", h.text, h.cases),
        })
        .collect();
    if !open.is_empty() {
        let text = format!(
            "{}. No entry of the same operation decides it.",
            open.join("; ")
        );
        out.push(row(OPEN, text));
    }
    out
}

/// Where findings stand in one list, the same undecided reasons are written out
/// once and named after that.
#[derive(Default)]
pub struct Once(std::collections::HashMap<String, String>);

impl Once {
    pub fn text(&mut self, x: &Row, rule: &str) -> String {
        match x.label == OPEN {
            true => self.first(x, rule, "the same reasons as"),
            false => x.text.clone(),
        }
    }

    /// The same for advice, which every finding of a rule has.
    pub fn advice(&mut self, x: &Row, rule: &str) -> String {
        self.first(x, rule, "the same as")
    }

    fn first(&mut self, x: &Row, rule: &str, same: &str) -> String {
        let again = |first: &String| format!("{same} at the first finding of rule {first}");
        match self.0.get(&x.text).map(again) {
            // a short text says as much as the reference to it
            Some(text) => match x.label != OPEN && x.text.len() <= text.len() {
                true => x.text.clone(),
                false => text,
            },
            None => {
                self.0.insert(x.text.clone(), rule.into());
                x.text.clone()
            }
        }
    }
}

/// File and line of these entries, with time and text on request.
fn places(list: &[Evidence], more: usize, quoted: bool) -> String {
    let mut out: Vec<String> = list.iter().map(|e| place(e, quoted)).collect();
    if more > 0 {
        out.push(format!("and {more} more"));
    }
    out.join("; ")
}

pub(crate) fn place(e: &Evidence, quoted: bool) -> String {
    let at = crate::render::evidence_loc(&e.source);
    if !quoted {
        return at;
    }
    let words: Vec<&str> = e.text.split_whitespace().collect();
    let whole = words.join(" ");
    let text = crate::model::cut(&whole, TEXT);
    let end = if text.len() < whole.len() { " …" } else { "" };
    let time = e.time.as_ref().map(|t| format!(", {t}"));
    format!("{at}{}: “{text}{end}”", time.unwrap_or_default())
}

fn sentence(text: &str, head: &str, places: &str) -> String {
    match places {
        "" => text.into(),
        _ => format!("{}. {head}{places}", text.trim_end_matches('.')),
    }
}

/// The heading of `cause`: next to hypotheses it is what the rule makes of the
/// lines, and not one of the causes that an entry can confirm.
pub fn cause_rows(f: &crate::model::Finding) -> Vec<Row> {
    match &f.statements {
        Some(s) => s.rows.clone(),
        None => vec![Row {
            label: f.cause_label.clone(),
            text: f.cause.clone(),
        }],
    }
}
