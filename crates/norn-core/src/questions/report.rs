//! The answers as the reports show them. Every report writes the same lines
//! ([`AnswerOut::text`], [`AnswerOut::notes`]); only how many it lists differs.

use super::{table, Answer, Claim, Kind, Place, Remark, Stands, Subject};
use crate::analyze::Analysis;
use crate::model::cut;
use serde::Serialize;

pub const TITLE: &str = "Which source the report follows";
pub const INTRO: &str = "Several sources can answer the same question. Of results about the same thing, the same user and the same moment the first source in the order counts; further apart, the newer result does. A state without a time never stands against an entry with one. No finding changes because of it.";

/// Behind the order of the sources, for the ones with a star.
const ASSUMED: &str = " (* rests on an assumption, see docs/RULES.md)";

/// Longest name of a thing and longest text of a source in a line.
const MAX_NAME: usize = 120;
const MAX_SAYS: usize = 200;
/// Answers per question in the Markdown and the HTML report and in the window.
pub const LISTED: usize = 20;
/// The same on the command line and in the handoff: only those where sources
/// disagree.
pub const LISTED_SHORT: usize = 10;

#[derive(Debug, Clone, Serialize)]
pub struct QuestionOut {
    pub id: String,
    pub question: String,
    /// Minutes in which two results are about the same moment.
    pub within_minutes: i64,
    /// The sources, best one first.
    pub order: Vec<SourceOut>,
    /// The order in one line.
    pub order_text: String,
    /// How many answers there are, and what is missing in the package.
    pub summary: String,
    /// Those where sources disagree come first.
    pub answers: Vec<AnswerOut>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceOut {
    pub id: String,
    pub name: String,
    pub why: String,
    pub refs: Vec<String>,
    /// What no documentation says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub assumed: Option<String>,
    /// state | change
    pub kind: Kind,
    /// Followed only where no other source answers.
    pub weak: bool,
    pub in_package: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AnswerOut {
    /// App or update; none for the device.
    pub subject: Option<String>,
    /// Whom it holds for, as far as the package says it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Name of the device, only with several of them.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub device: String,
    /// yes | no | not certain
    pub answer: String,
    /// Sources disagree about the same moment.
    pub disputed: bool,
    /// What each source says, best one first.
    pub sources: Vec<ClaimOut>,
    /// Better sources than the one that is followed that say nothing about it.
    pub better_without: Vec<String>,
    /// The answer and the source it follows, in one line.
    pub text: String,
    /// The sources that say otherwise, and what else has to be known.
    pub notes: Vec<String>,
    /// Positions in the list of contradictions that are shown here.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub contradictions: Vec<usize>,
    /// Positions of the findings that rest on a source that is not followed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub findings: Vec<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ClaimOut {
    pub source: String,
    /// followed | agrees | disagrees | earlier
    pub stands: Stands,
    pub answer: String,
    pub says: String,
    pub file: String,
    /// 0 if not known.
    pub line: usize,
    /// Time of the entry.
    pub time: Option<String>,
    /// When a file without entries was made, as it or the collector says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub noted: Option<String>,
    /// File, line and time in one text.
    pub place: String,
}

impl QuestionOut {
    /// The answers a report lists, and how many it leaves out. `disputed`: only
    /// those where sources disagree. One that stands for a contradiction is always
    /// listed: no other section has it.
    pub fn listed(&self, max: usize, disputed: bool) -> (&[AnswerOut], usize) {
        let all = match disputed {
            true => self.answers.partition_point(|a| a.disputed),
            false => self.answers.len(),
        };
        let max = max.max(
            self.answers
                .partition_point(|a| !a.contradictions.is_empty()),
        );
        (&self.answers[..all.min(max)], all.saturating_sub(max))
    }
}

/// What stands behind the list where answers are left out.
pub fn left_out(n: usize) -> String {
    format!("{n} more in the JSON report.")
}

fn yes_no(yes: bool) -> &'static str {
    match yes {
        true => "yes",
        false => "no",
    }
}

fn claim(a: &Analysis, question: usize, c: &Claim, masked: bool) -> ClaimOut {
    let says = match masked {
        true => a.masker.mask(&c.says),
        false => c.says.clone(),
    };
    let (file, line, time, noted, at) = match &c.place {
        Place::Entry(i, _) => {
            let e = crate::report::evidence(a, *i, masked);
            let at = crate::evidence::place(&e, false);
            (e.file, e.line, e.time, None, at)
        }
        Place::File(file, line) => {
            let file = match masked {
                true => a.masker.mask_path(file),
                false => file.clone(),
            };
            let name = crate::report::file_name(&file);
            let at = match line {
                0 => name.to_string(),
                n => format!("{name}:{n}"),
            };
            let noted = c.at.map(|(_, t)| crate::model::instant_text(t, "UTC"));
            (file, *line, None, noted, at)
        }
    };
    let when = match (&time, &noted) {
        (Some(t), _) => t.clone(),
        (None, Some(t)) => format!("made {t}"),
        _ => "without a time".into(),
    };
    ClaimOut {
        source: table()[question].sources[c.source].name.clone(),
        stands: c.stands,
        answer: yes_no(c.yes).into(),
        place: format!("{at}, {when}"),
        says: cut(&says, MAX_SAYS),
        file,
        line,
        time,
        noted,
    }
}

impl ClaimOut {
    fn text(&self) -> String {
        format!("{}: {} ({})", self.source, self.says, self.place)
    }
}

/// The answers for the report, masked like the rest of it. `devices`: their names
/// ([`crate::devices::Devices::labels`]).
pub fn report(a: &Analysis, devices: &[String], masked: bool) -> Vec<QuestionOut> {
    let known = |x: &(u32, crate::restarts::Pending)| x.1.file.is_some();
    let facts = a.restarts.each.iter().any(known).then_some("system.json");
    let dsreg = (!a.dsreg.is_empty()).then_some("dsregcmd");
    let there = |s: &super::Source| {
        let names = a.sources.iter().map(|x| x.source.as_str());
        let mut names = names.chain(facts).chain(dsreg);
        names.any(|n| s.package.is_match(n))
    };
    let mut out = Vec::new();
    for (n, q) in table().iter().enumerate() {
        let own: Vec<&Answer> = a.answers.iter().filter(|x| x.question == n).collect();
        if own.is_empty() {
            continue;
        }
        let order: Vec<SourceOut> = (q.sources.iter())
            .map(|s| SourceOut {
                id: s.id.clone(),
                name: s.name.clone(),
                why: s.why.clone(),
                refs: s.refs.clone(),
                assumed: s.assumed.clone(),
                kind: s.kind,
                weak: s.weak,
                in_package: there(s),
            })
            .collect();
        let own = own.into_iter();
        let mut answers: Vec<AnswerOut> =
            own.map(|x| answer(a, x, &order, devices, masked)).collect();
        // a contradiction is always one between sources that disagree
        answers.sort_by_key(|x| (x.contradictions.is_empty(), !x.disputed));
        let names = order.iter().enumerate();
        let mark = |s: &SourceOut| if s.assumed.is_some() { "*" } else { "" };
        let names = names.map(|(i, s)| format!("{}. {}{}", i + 1, s.name, mark(s)));
        let mut order_text = names.collect::<Vec<_>>().join("; ");
        if order.iter().any(|s| s.assumed.is_some()) {
            order_text += ASSUMED;
        }
        out.push(QuestionOut {
            id: q.id.clone(),
            question: q.question.clone(),
            within_minutes: q.within,
            order_text,
            summary: summary(&answers, &order),
            order,
            answers,
        });
    }
    out
}

fn summary(answers: &[AnswerOut], order: &[SourceOut]) -> String {
    let all = answers.len();
    let disputed = answers.iter().filter(|a| a.disputed).count();
    let mut text = format!(
        "{all} answer{}, sources disagree in {disputed}.",
        if all == 1 { "" } else { "s" }
    );
    let weaker = answers.iter().filter(|a| !a.better_without.is_empty());
    let weaker = weaker.count();
    if weaker > 0 {
        text += &format!(" In {weaker} a better source says nothing about it.");
    }
    let missing: Vec<&str> = (order.iter().filter(|s| !s.in_package))
        .map(|s| s.name.as_str())
        .collect();
    if !missing.is_empty() {
        text += &format!(" Not in this package: {}.", missing.join("; "));
    }
    text
}

fn answer(
    a: &Analysis,
    x: &Answer,
    order: &[SourceOut],
    devices: &[String],
    masked: bool,
) -> AnswerOut {
    let q = &table()[x.question];
    let m = |s: &str| match masked {
        true => a.masker.mask(s),
        false => s.to_string(),
    };
    // masked first, then shortened
    let subject = match &x.subject {
        Subject::App(id) => Some(cut(&m(&a.subject_label(id)), MAX_NAME)),
        Subject::Named(name) => Some(cut(&m(name), MAX_NAME)),
        Subject::Device => None,
    };
    let user = (!x.user.is_empty()).then(|| cut(&m(&x.user), MAX_NAME));
    let claims = x.claims.iter();
    let claims: Vec<ClaimOut> = claims.map(|c| claim(a, x.question, c, masked)).collect();
    let followed = x.followed();
    let better_without: Vec<String> = (order.iter().enumerate())
        .filter(|(i, _)| followed.is_some_and(|f| *i < f.source))
        .filter(|(i, _)| x.claims.iter().all(|c| c.source != *i))
        .map(|(_, s)| match s.in_package {
            true => s.name.clone(),
            false => format!("{} (not in this package)", s.name),
        })
        .collect();
    let device = devices.get(x.device as usize).cloned().unwrap_or_default();
    let on = (!device.is_empty()).then(|| format!("on {device}"));
    let whom = [subject.as_deref(), user.as_deref(), on.as_deref()];
    let whom: Vec<&str> = whom.into_iter().flatten().collect();
    let head = match whom.is_empty() {
        true => String::new(),
        false => format!("{} – ", whom.join(", ")),
    };
    let lead = claims.iter().find(|c| c.stands == Stands::Followed);
    let text = match (x.yes, lead) {
        (Some(yes), Some(c)) => {
            let words = if yes { &q.yes } else { &q.no };
            format!("{head}{words}. Followed: {}", c.text())
        }
        _ => format!("{head}not certain. No source is followed: they disagree, and the time zone of one of them is not known."),
    };
    let who = |stands: Stands, words: &str| -> Vec<String> {
        let same = claims.iter().filter(|c| c.stands == stands);
        same.map(|c| format!("{words}: {}", c.text())).collect()
    };
    let mut notes = who(Stands::Disagrees, "Says otherwise");
    if !notes.is_empty() {
        notes.extend(who(Stands::Agrees, "Says the same"));
    }
    // the order would have preferred it: say that the time decided
    let replaced = x.replaced().map(|i| claims[i].text());
    notes.extend(replaced.map(|t| format!("A better source said otherwise earlier: {t}")));
    for r in &x.remarks {
        notes.push(match r {
            Remark::NewerAttempt(i) => {
                let e = crate::report::evidence(a, *i, masked);
                let at = crate::evidence::place(&e, false);
                let when = e.time.as_deref().unwrap_or("without a time");
                format!("A newer attempt started after that and has no result in the logs ({at}, {when})")
            }
            Remark::CalledStarted => "The flow of the app is called \"Started\": the logs have this result and no line that ends the attempt".into(),
            Remark::OneUser => "The agent knows the user by an id, dsregcmd by a name: taken for the same user, as the package has one of each".into(),
        });
    }
    if !better_without.is_empty() {
        let names = better_without.join("; ");
        notes.push(format!("Better sources without an entry about it: {names}"));
    }
    let known = x.contradictions.iter();
    notes.extend(known.filter_map(|&i| Some(a.contradictions.get(i)?.remark())));
    let against: Vec<usize> = (x.claims.iter())
        .filter(|c| c.stands == Stands::Disagrees && followed.is_some())
        .flat_map(|c| match &c.place {
            Place::Entry(i, also) => [&[*i], also.as_slice()].concat(),
            Place::File(..) => Vec::new(),
        })
        .collect();
    let rests = |h: &crate::analyze::Hit| h.events.iter().any(|i| against.contains(i));
    let findings: Vec<usize> = match against.is_empty() {
        true => Vec::new(),
        false => (0..a.hits.len()).filter(|&n| rests(&a.hits[n])).collect(),
    };
    if !findings.is_empty() {
        let mut rules: Vec<&str> = Vec::new();
        for &i in &findings {
            let id = a.rules[a.hits[i].rule].def.id.as_str();
            if !rules.contains(&id) {
                rules.push(id);
            }
        }
        let rules = rules.join(", ");
        notes.push(format!(
            "Findings that rest on a source not followed here: {rules}"
        ));
    }
    AnswerOut {
        subject,
        user,
        device,
        answer: x.yes.map_or("not certain", yes_no).into(),
        disputed: x.disputed(),
        sources: claims,
        better_without,
        text,
        notes,
        contradictions: x.contradictions.clone(),
        findings,
    }
}

/// The lines for the command line; empty without an answer.
pub fn console(list: &[QuestionOut]) -> Vec<String> {
    let mut out = Vec::new();
    if !list.is_empty() {
        out.push(format!("{TITLE}:"));
    }
    for q in list {
        out.push(format!("  {} {}", q.question, q.summary));
        let (answers, more) = q.listed(LISTED_SHORT, true);
        for a in answers {
            out.push(format!("      {}", a.text));
            out.extend(a.notes.iter().map(|n| format!("        {n}")));
        }
        if more > 0 {
            out.push(format!("      {}", left_out(more)));
        }
    }
    out
}
