//! One question, several sources: which one the report follows and which one says
//! otherwise. The order of the sources and the reason for it are data
//! (data/source-order.yaml); the readers are in `questions/read.rs`.
//!
//! The order decides only between results about the same thing, the same user and
//! a comparable time. A newer result of the same source replaces the older one,
//! and one that is clearly newer counts whatever its source is. A state without a
//! time never stands against an entry that has one.
//!
//! Nothing here changes a finding. A contradiction that is answered here is
//! marked in the list of `contradict.rs` and shown in one place only.

mod read;
mod report;

pub use read::{answers, Input};
pub use report::{
    console, left_out, report, AnswerOut, ClaimOut, QuestionOut, SourceOut, INTRO, LISTED,
    LISTED_SHORT, TITLE,
};

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const YAML: &str = include_str!("../data/source-order.yaml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub id: String,
    pub question: String,
    /// The answers in words.
    pub yes: String,
    pub no: String,
    /// Minutes in which results are about the same moment.
    pub within: i64,
    /// Best one first.
    pub sources: Vec<Source>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// Followed only where no other source answers.
    #[serde(default)]
    pub weak: bool,
    /// Logical names of the sources it is read from.
    #[serde(deserialize_with = "regex")]
    pub package: Regex,
    pub why: String,
    #[serde(default)]
    pub refs: Vec<String>,
    pub assumed: Option<String>,
    pub entries: Option<Entries>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// How it was when the source looked.
    State,
    /// Something was done, and this is its result.
    Change,
}

/// A source that is read by pattern.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entries {
    #[serde(deserialize_with = "regex")]
    pub source: Regex,
    #[serde(deserialize_with = "regex")]
    pub yes: Regex,
    #[serde(deserialize_with = "regex")]
    pub no: Regex,
    #[serde(deserialize_with = "regex")]
    pub key: Regex,
}

fn regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Regex, D::Error> {
    let s = String::deserialize(d)?;
    Regex::new(&s).map_err(serde::de::Error::custom)
}

/// The questions in the order of the report.
pub fn table() -> &'static [Question] {
    static T: OnceLock<Vec<Question>> = OnceLock::new();
    // embedded file, loaded by the tests
    T.get_or_init(|| serde_yaml::from_str(YAML).expect("embedded source-order.yaml is valid"))
}

/// Where a result stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// The entry, and others that say the same thing with it.
    Entry(usize, Vec<usize>),
    /// A file without entries, and the line if it is known.
    File(String, usize),
}

/// What one source says.
#[derive(Debug, Clone)]
pub struct Claim {
    /// Position in the order of the question.
    pub source: usize,
    pub yes: bool,
    /// Its value in its own words.
    pub says: String,
    pub place: Place,
    /// Time, and whether its zone is not known (see `evidence::clock`).
    pub at: Option<(bool, DateTime<Utc>)>,
    /// Attempt of the app it belongs to.
    pub attempt: Option<usize>,
    /// How it stands to the source that is followed.
    pub stands: Stands,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Stands {
    Followed,
    Agrees,
    /// It says otherwise about the same moment, or gives no time.
    Disagrees,
    /// It says otherwise, but about an earlier moment. No contradiction.
    Earlier,
}

/// What a question is about.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Subject {
    App(String),
    Named(String),
    Device,
}

/// What has to be known next to an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Remark {
    /// An attempt began after the last result, with the line of its start.
    NewerAttempt(usize),
    /// The flow is called "Started", although its last attempt has a result.
    CalledStarted,
    /// A name and an id are taken for the same user.
    OneUser,
}

/// The answer for one thing and one user.
#[derive(Debug, Clone)]
pub struct Answer {
    /// Position in [`table`].
    pub question: usize,
    pub subject: Subject,
    /// Whom it holds for, "" for the device or where the package does not say it.
    pub user: String,
    /// Set by [`answers`].
    pub device: u32,
    /// The last result of each source that has one, best source first.
    pub claims: Vec<Claim>,
    /// None: the times cannot be compared.
    pub yes: Option<bool>,
    /// Contradictions of the package that are answered here.
    pub contradictions: Vec<usize>,
    pub remarks: Vec<Remark>,
}

impl Answer {
    pub fn followed(&self) -> Option<&Claim> {
        self.claims.iter().find(|c| c.stands == Stands::Followed)
    }
    /// Results a newer one of a weaker source replaced. Not those that a change
    /// made out of date: a check before an installation finds no app.
    pub fn replaced(&self) -> impl Iterator<Item = usize> + '_ {
        let q = &table()[self.question];
        let lead = self.followed();
        (0..self.claims.len()).filter(move |&i| {
            let c = &self.claims[i];
            c.stands == Stands::Earlier
                && lead.is_some_and(|l| c.source < l.source && !outdated(q, c, l))
        })
    }
    /// The package says two things about the same moment.
    pub fn disputed(&self) -> bool {
        self.claims.iter().any(|c| c.stands == Stands::Disagrees)
    }
}

/// Whether both are about the same moment.
fn same_moment(q: &Question, a: &Claim, b: &Claim) -> bool {
    if a.attempt.is_some() && b.attempt.is_some() {
        return a.attempt == b.attempt;
    }
    match (a.at, b.at) {
        (Some((x, s)), Some((y, t))) => x == y && (s - t).abs() <= Duration::minutes(q.within),
        _ => false,
    }
}

/// `old` looked at the device before `new` changed it.
fn outdated(q: &Question, old: &Claim, new: &Claim) -> bool {
    let kind = |c: &Claim| q.sources[c.source].kind;
    kind(old) == Kind::State && kind(new) == Kind::Change && earlier(old, new)
}

fn earlier(a: &Claim, b: &Claim) -> bool {
    matches!((a.at, b.at), (Some(x), Some(y)) if x.0 == y.0 && x.1 < y.1)
}

/// The claim to follow; none if the times of different answers cannot be compared.
fn follow(q: &Question, claims: &[Claim]) -> Option<usize> {
    let best = |list: &mut dyn Iterator<Item = usize>| list.min_by_key(|&i| claims[i].source);
    let strong = |i: &usize| !q.sources[claims[*i].source].weak;
    let all = || 0..claims.len();
    let timed: Vec<usize> = all()
        .filter(|&i| claims[i].at.is_some())
        .filter(strong)
        .collect();
    let Some(&first) = timed.first() else {
        // an entry of a weak source has a time, a stored state has none
        return best(&mut all().filter(|&i| claims[i].at.is_some())).or_else(|| best(&mut all()));
    };
    let clock = |i: usize| claims[i].at.map(|t| t.0);
    if timed.iter().any(|&i| clock(i) != clock(first)) {
        let same = timed.iter().all(|&i| claims[i].yes == claims[first].yes);
        return same.then(|| best(&mut timed.into_iter())).flatten();
    }
    let newest = (timed.iter().copied()).max_by_key(|&i| {
        (
            claims[i].at.map(|t| t.1),
            std::cmp::Reverse(claims[i].source),
        )
    })?;
    let new = &claims[newest];
    // of the same moment the best source, unless something was done after it
    best(&mut timed.into_iter().filter(|&i| {
        let c = &claims[i];
        i == newest || same_moment(q, c, new) && !outdated(q, c, new)
    }))
}

/// Judge what the sources say about one thing. `claims`: the last one per source
/// and clock.
fn judge(question: usize, subject: Subject, user: String, mut claims: Vec<Claim>) -> Answer {
    let q = &table()[question];
    claims.sort_by_key(|c| c.source);
    let followed = follow(q, &claims);
    let lead = followed.map(|i| claims[i].clone());
    for (i, c) in claims.iter_mut().enumerate() {
        c.stands = match &lead {
            _ if followed == Some(i) => Stands::Followed,
            // which of them is the later one is not known
            None => Stands::Disagrees,
            Some(l) if c.yes == l.yes => Stands::Agrees,
            Some(l) if earlier(c, l) && (outdated(q, c, l) || !same_moment(q, c, l)) => {
                Stands::Earlier
            }
            Some(_) => Stands::Disagrees,
        };
    }
    Answer {
        question,
        subject,
        user,
        device: 0,
        claims,
        yes: lead.map(|c| c.yes),
        contradictions: Vec::new(),
        remarks: Vec::new(),
    }
}

#[cfg(test)]
mod tests;
