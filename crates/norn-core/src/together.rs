//! Rules of the kind `together`: entries of several components that point at the
//! same problem only when they stand together. A rule lists groups of evidence;
//! enough different groups within a time window, for the same user, are one
//! finding with a line per group.
//!
//! Standing close together in time is no cause. The finding says so, it is at most
//! a warning and never more than possible. An entry whose time or user is not
//! certain does not count, and the finding tells how many were left out.
//!
//! Who an entry is about: the user the record itself names, else the one user who
//! was signed in at that time ([`StateDef`]). Both stand in fields of the event log
//! the analysis does not keep, [`read`] takes them while the file is parsed.

use crate::analyze::Hit;
use crate::assess::{self, Boots, Confidence, Standing};
use crate::model::{Event, Severity, TzBasis};
use crate::rules::{MatchSpec, Rule, RuleDef, RuleTests};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Longest window a rule can ask for, in minutes.
const MAX_WITHIN: i64 = 24 * 60;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Def {
    /// Different groups that have to stand together.
    #[serde(default = "two")]
    pub at_least: usize,
    /// Minutes from the first to the last of them.
    #[serde(default = "an_hour")]
    pub within: i64,
    /// All of it has to be about the same user. What tells who was signed in.
    pub user: Option<StateDef>,
    /// An entry does not count while one of these is known to be missing.
    #[serde(default)]
    pub only_while: Vec<StateDef>,
    pub groups: Vec<GroupDef>,
    /// What passes by itself is no warning.
    pub passing: Option<PassingDef>,
    /// Needed for groups that are `supporting`.
    pub linked_by: Option<LinkDef>,
}

/// If every entry has only such codes and none of it goes on for longer than the
/// window, however often it comes, the finding is context, with `text`.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct PassingDef {
    pub codes: Vec<u32>,
    pub text: String,
}

/// Something that comes and goes, by the entries of an event log that say so: a
/// user who signs in, a network connection. `field` names the thing.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct StateDef {
    /// What is there, for the sentence: "a network connection".
    pub name: String,
    /// Regex on the logical source name.
    pub source: String,
    pub provider: String,
    /// Event IDs with which it begins and ends. A start of Windows ends it, too.
    pub begin: Vec<u64>,
    pub end: Vec<u64>,
    pub field: String,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct GroupDef {
    pub name: String,
    /// The hits of these rules, unless they are resolved, noise or cannot answer
    /// the question.
    #[serde(default)]
    pub rules: Vec<String>,
    #[serde(rename = "match")]
    pub matcher: Option<MatchSpec>,
    /// Only entries with one of these codes.
    #[serde(default)]
    pub codes: Vec<u32>,
    /// An entry up to so many minutes before a user signs in is about this user.
    #[serde(default)]
    pub before_sign_in: i64,
    /// About the device, not a user: it counts only with a link to the other
    /// groups ([`LinkDef`]), and without them there is no finding.
    #[serde(default)]
    pub supporting: bool,
    /// For a supporting group: what an entry has to name to be linked by it,
    /// in capture group 1.
    pub names: Option<String>,
    /// Test lines for `match`.
    #[serde(default)]
    pub tests: RuleTests,
}

/// What ties an entry of a supporting group to those of the others, besides what
/// it names. That it stands close to one of them is not enough.
#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct LinkDef {
    /// Codes for the same error; an entry with one of them is linked to an entry
    /// with one of the same list in the window.
    pub same_codes: Vec<Vec<u32>>,
    /// A sequence: so many times within so many minutes in the same order, and
    /// at least half of the entries of the group are part of it.
    pub times: usize,
    pub minutes: i64,
}

fn two() -> usize {
    2
}
fn an_hour() -> i64 {
    60
}

/// The checked and compiled form of a [`Def`].
#[derive(Debug, Clone)]
pub struct Together {
    at_least: usize,
    within: Duration,
    user: Option<State>,
    only_while: Vec<State>,
    groups: Vec<Group>,
    passing: Option<PassingDef>,
    linked_by: Option<LinkDef>,
}

#[derive(Debug, Clone)]
struct State {
    def: StateDef,
    source: Regex,
    /// The name of the field as it stands in a block of the file.
    bytes: regex::bytes::Regex,
}

#[derive(Debug, Clone)]
struct Group {
    def: GroupDef,
    pattern: Option<Box<Rule>>,
    names: Option<Regex>,
}

/// One group of a finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub name: String,
    pub events: Vec<usize>,
    /// Of these, how many got their user from the sign-ins.
    pub by_sign_in: usize,
    /// What ties a supporting group to the others; empty for the others.
    pub link: String,
}

/// The same in the report. `text` is the line every output shows.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ComponentOut {
    pub name: String,
    pub count: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    pub text: String,
}

/// A record that begins or ends a [`StateDef`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Seen {
    /// Set when the file is taken over ([`Signs::extend`]).
    pub device: u32,
    pub time: DateTime<Utc>,
    pub provider: String,
    pub id: u64,
    /// Name of the field and what it says.
    pub field: String,
    pub value: String,
}

/// What [`read`] takes from the event logs.
#[derive(Debug, Clone, Default)]
pub struct Signs {
    pub seen: Vec<Seen>,
    /// Device, file and line of an entry, and the SID of the user it names.
    pub users: Vec<(u32, String, usize, String)>,
}

impl Signs {
    /// Take over those of a file of this device.
    pub fn extend(&mut self, device: u32, other: Signs) {
        let seen = other.seen.into_iter();
        self.seen.extend(seen.map(|x| Seen { device, ..x }));
        let users = other.users.into_iter();
        self.users
            .extend(users.map(|(_, file, line, sid)| (device, file, line, sid)));
    }
    /// Give the devices other numbers.
    pub fn renumber(&mut self, device: impl Fn(u32) -> u32) {
        let seen = self.seen.iter_mut().map(|x| &mut x.device);
        let users = self.users.iter_mut().map(|x| &mut x.0);
        seen.chain(users).for_each(|d| *d = device(*d));
    }
}

// ---- loading

impl State {
    fn compile(d: &StateDef) -> Result<State, String> {
        let text = [&d.name, &d.source, &d.provider, &d.field];
        if text.iter().any(|s| s.trim().is_empty()) || d.begin.is_empty() || d.end.is_empty() {
            return Err(format!(
                "`{}` needs name, source, provider, begin, end and field",
                d.name
            ));
        }
        if !d.field.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(format!("`{}`: field `{}` is no name", d.name, d.field));
        }
        if let Some(id) = d.begin.iter().find(|id| d.end.contains(id)) {
            return Err(format!("`{}`: {id} is both begin and end", d.name));
        }
        // UTF-16, as the file holds it
        let wide: String = d.field.chars().map(|c| format!("{c}\\x00")).collect();
        let bad = |e: regex::Error| format!("`{}`: {e}", d.name);
        Ok(State {
            source: Regex::new(&d.source).map_err(bad)?,
            bytes: regex::bytes::Regex::new(&format!("(?-u){wide}")).map_err(bad)?,
            def: d.clone(),
        })
    }
}

/// The compiled form of `def.together`, or why it is wrong.
pub fn compile(def: &RuleDef) -> Result<Option<Together>, String> {
    let Some(t) = &def.together else {
        return Ok(None);
    };
    let err = |why: String| Err(format!("rule {}: together: {why}", def.id));
    let single = [
        ("match", def.matcher.is_some()),
        ("detector", def.detector.is_some()),
        ("subject", def.subject.is_some()),
        ("correlate", def.correlate.is_some()),
        ("follows", def.follows.is_some()),
        ("resolved_by", def.resolved_by.is_some()),
        ("needs", def.needs.is_some()),
        ("matters_with", !def.matters_with.is_empty()),
        ("repeat", def.repeat.is_some()),
        ("installation", def.installation.is_some()),
        ("restart", def.restart),
        ("observation", def.observation.is_some()),
        ("hypotheses", !def.hypotheses.is_empty()),
        ("operation", def.operation.is_some()),
        ("contradicted_by", def.contradicted_by.is_some()),
    ];
    if let Some((name, _)) = single.iter().find(|x| x.1) {
        return err(format!("does not go with `{name}`"));
    }
    // what stands close together proves nothing
    if !matches!(def.severity, Severity::Warning | Severity::Context) {
        return err("severity has to be warning or context".into());
    }
    if def.confidence != Some(Confidence::Possible) {
        return err("confidence has to be possible".into());
    }
    if t.at_least < 2 {
        return err("at_least has to be 2 or more".into());
    }
    let own = t.groups.iter().filter(|g| !g.supporting).count();
    if own < t.at_least {
        let (n, m) = (own, t.at_least);
        return err(format!("{n} groups, but at_least is {m}"));
    }
    if !(1..=MAX_WITHIN).contains(&t.within) {
        return err(format!("within has to be 1 to {MAX_WITHIN} minutes"));
    }
    let mut names = BTreeSet::new();
    let mut groups = Vec::new();
    for g in &t.groups {
        if g.name.trim().is_empty() || !names.insert(&g.name) {
            return err(format!("group name `{}` is empty or there twice", g.name));
        }
        if g.rules.is_empty() && g.matcher.is_none() {
            return err(format!("group `{}` needs rules or match", g.name));
        }
        if g.matcher.is_none() && !g.codes.is_empty() {
            return err(format!("group `{}`: codes without match", g.name));
        }
        if !(0..=t.within).contains(&g.before_sign_in) || g.before_sign_in > 0 && t.user.is_none() {
            let name = &g.name;
            return err(format!(
                "group `{name}`: before_sign_in needs `user` and at most `within` minutes"
            ));
        }
        if !g.supporting && g.names.is_some() || g.supporting && g.before_sign_in > 0 {
            return err(format!(
                "group `{}`: names is for a supporting group, before_sign_in for the others",
                g.name
            ));
        }
        let names = g.names.as_deref().map(Regex::new).transpose();
        let names = names.map_err(|e| format!("rule {} ({}): {e}", def.id, g.name))?;
        if names.as_ref().is_some_and(|n| n.captures_len() < 2) {
            return err(format!(
                "group `{}`: names has no group for the name",
                g.name
            ));
        }
        let pattern = match &g.matcher {
            None => None,
            Some(m) => {
                let mut one = def.clone();
                one.id = format!("{} ({})", def.id, g.name);
                (one.together, one.matcher) = (None, Some(m.clone()));
                Some(Box::new(Rule::compile(one)?))
            }
        };
        groups.push(Group {
            def: g.clone(),
            pattern,
            names,
        });
    }
    if (t.passing.iter()).any(|p| p.codes.is_empty() || p.text.trim().is_empty()) {
        return err("passing needs codes and text".into());
    }
    let whole = |l: &LinkDef| {
        l.times > 1
            && (1..=t.within).contains(&l.minutes)
            && l.same_codes.iter().all(|c| c.len() > 1)
    };
    if own < t.groups.len() && t.linked_by.is_none() {
        return err("a supporting group needs linked_by".into());
    }
    if !t.linked_by.iter().all(whole) {
        return err("linked_by needs times (2 or more), minutes (at most `within`) and lists of at least two same_codes".into());
    }
    let state = |d: &StateDef| State::compile(d);
    let fail = |e| format!("rule {}: together: {e}", def.id);
    Ok(Some(Together {
        at_least: t.at_least,
        within: Duration::minutes(t.within),
        user: t.user.as_ref().map(state).transpose().map_err(fail)?,
        only_while: (t.only_while.iter().map(state).collect::<Result<_, _>>()).map_err(fail)?,
        groups,
        passing: t.passing.clone(),
        linked_by: t.linked_by.clone(),
    }))
}

/// The rules a group names have to be there, once all files are loaded.
pub fn check(rules: &[Rule]) -> Result<(), String> {
    for r in rules {
        for id in r.together.iter().flat_map(|t| t.rule_ids()) {
            match rules.iter().find(|x| x.def.id == *id) {
                Some(x) if x.together.is_none() => {}
                Some(_) => {
                    return Err(format!(
                        "rule {}: together: {id} is such a rule itself",
                        r.def.id
                    ))
                }
                None => return Err(format!("rule {}: together: unknown rule {id}", r.def.id)),
            }
        }
    }
    Ok(())
}

/// Run the test lines of the groups. Returns failures.
pub fn self_test(r: &Rule) -> Vec<String> {
    let mut fails = Vec::new();
    for g in r.together.iter().flat_map(|t| &t.groups) {
        if g.pattern.is_none() {
            continue;
        }
        let t = &g.def.tests;
        let name = format!("{} ({})", r.def.id, g.def.name);
        if t.should_match.is_empty() {
            fails.push(format!("{name}: no test case (tests.match)"));
        }
        let hit = |line: &String| {
            let source = t.source.as_deref().unwrap_or("appworkload");
            let mut e = Event::new(source, "test.log", 1, line.clone());
            e.level = crate::model::Level::Error;
            e.component = t.component.clone().unwrap_or_default();
            g.matches(&e)
        };
        for line in t.should_match.iter().filter(|l| !hit(l)) {
            fails.push(format!("{name}: does not match \"{line}\""));
        }
        for line in t.no_match.iter().filter(|l| hit(l)) {
            fails.push(format!("{name}: wrongly matches \"{line}\""));
        }
    }
    fails
}

impl Group {
    fn matches(&self, e: &Event) -> bool {
        self.pattern.as_ref().is_some_and(|p| p.matches(e))
            && (self.def.codes.is_empty()
                || (crate::codes::extract_codes(&e.message).iter())
                    .any(|c| self.def.codes.contains(c)))
    }
}

impl Together {
    fn rule_ids(&self) -> impl Iterator<Item = &String> {
        self.groups.iter().flat_map(|g| &g.def.rules)
    }
    fn states(&self) -> impl Iterator<Item = &State> {
        self.user.iter().chain(&self.only_while)
    }
    /// The patterns for the entries of `source` whose user has to be known.
    fn asking<'a>(&'a self, source: &str, rules: &'a [Rule]) -> Vec<&'a Rule> {
        let of_user = || self.groups.iter().filter(|g| !g.def.supporting);
        let named = |r: &&Rule| of_user().any(|g| g.def.rules.contains(&r.def.id));
        let own =
            (self.groups.iter().filter(|g| !g.def.supporting)).filter_map(|g| g.pattern.as_deref());
        (own.chain(rules.iter().filter(named)))
            .filter(|r| self.user.is_some() && r.source_ok(source))
            .collect()
    }
}

// ---- reading

/// The ID of a record that begins or ends one of the states, with its field.
fn seen_in(r: &Value, time: DateTime<Utc>, states: &[&State]) -> Option<Seen> {
    let sys = &r["Event"]["System"];
    let provider = sys["Provider"]["#attributes"]["Name"].as_str()?;
    let id = &sys["EventID"];
    let id = id.as_u64().or_else(|| id["#text"].as_u64())?;
    let of = |s: &&&State| {
        s.def.provider == provider && (s.def.begin.contains(&id) || s.def.end.contains(&id))
    };
    let field = &states.iter().find(of)?.def.field;
    let event = &r["Event"];
    let value = ["EventData", "UserData"].iter().find_map(|d| {
        let d = &event[*d];
        let below = d
            .as_object()?
            .values()
            .find_map(|v| v[field.as_str()].as_str());
        d[field.as_str()].as_str().or(below)
    })?;
    Some(Seen {
        device: 0,
        time,
        provider: provider.into(),
        id,
        field: field.clone(),
        value: value.into(),
    })
}

/// The SID behind a record, if it is the one of a person.
fn user_of(r: &Value) -> Option<&str> {
    let sid = r["Event"]["System"]["Security"]["#attributes"]["UserID"].as_str()?;
    is_person(sid).then_some(sid)
}

/// An account of a domain or the device, or one of Entra ID. The others, SYSTEM
/// and the like, are no users.
fn is_person(sid: &str) -> bool {
    ["S-1-5-21-", "S-1-12-1-"]
        .iter()
        .any(|p| sid.starts_with(p))
}

/// What the rules need of an event log and the analysis does not keep. `events`:
/// the entries of this file. A block of the file is decoded once more only if it
/// can hold something of it.
pub fn read(data: &[u8], source: &str, events: &[Event], rules: &[Rule]) -> Signs {
    let mut out = Signs::default();
    let all = || rules.iter().filter_map(|r| r.together.as_ref());
    let states: Vec<&State> = (all().flat_map(Together::states))
        .filter(|s| s.source.is_match(source))
        .collect();
    // two records of one moment have the same time: then neither is used
    let mut lines: HashMap<DateTime<Utc>, Vec<&Event>> = HashMap::new();
    let asking: Vec<&Rule> = all().flat_map(|t| t.asking(source, rules)).collect();
    for e in events.iter().filter(|_| !asking.is_empty()) {
        if asking.iter().any(|r| r.matches(e)) {
            lines.entry(e.utc.unwrap_or_default()).or_default().push(e);
        }
    }
    if states.is_empty() && lines.is_empty() {
        return out;
    }
    let Ok(mut parser) = evtx::EvtxParser::from_read_seek(std::io::Cursor::new(data)) else {
        return out;
    };
    let settings = std::sync::Arc::new(evtx::ParserSettings::default());
    let mut users: HashMap<DateTime<Utc>, Vec<(u64, Option<String>)>> = HashMap::new();
    for chunk in parser.chunks() {
        let Ok(mut chunk) = chunk else { continue };
        // the name of a field stands in every block with a record that has it
        let named = states.iter().any(|s| s.bytes.is_match(&chunk.data));
        if !named && lines.is_empty() {
            continue;
        }
        let Ok(mut chunk) = chunk.parse(settings.clone()) else {
            continue;
        };
        for record in chunk.iter().flatten() {
            let time = record.timestamp;
            let asked = lines.contains_key(&time);
            if !named && !asked {
                continue;
            }
            let Ok(r) = record.into_json_value() else {
                continue;
            };
            if named {
                out.seen.extend(seen_in(&r.data, time, &states));
            }
            if asked {
                let id = &r.data["Event"]["System"]["EventID"];
                let id = id.as_u64().or_else(|| id["#text"].as_u64());
                let user = user_of(&r.data).map(String::from);
                users.entry(time).or_default().push((id.unwrap_or(0), user));
            }
        }
    }
    for (time, list) in lines {
        for e in list {
            let same = users.get(&time).into_iter().flatten();
            let named: BTreeSet<&Option<String>> = same
                .filter(|(id, _)| id.to_string() == e.thread)
                .map(|(_, user)| user)
                .collect();
            if let (1, Some(Some(user))) = (named.len(), named.first()) {
                out.users.push((0, e.file.clone(), e.line, user.clone()));
            }
        }
    }
    out
}

// ---- judging

/// What was there at a time on one device, from the entries that say so.
struct Presence {
    /// From when on what was there; nothing is known before the first.
    steps: Vec<(DateTime<Utc>, BTreeSet<String>)>,
}

impl Presence {
    fn of(s: &State, signs: &Signs, device: u32, boots: &[DateTime<Utc>]) -> Presence {
        let d = &s.def;
        let mine = |x: &&Seen| {
            x.device == device
                && x.provider == d.provider
                && x.field == d.field
                && (d.begin.contains(&x.id) || d.end.contains(&x.id))
        };
        // a package can hold the same log twice
        let seen: BTreeSet<&Seen> = signs.seen.iter().filter(mine).collect();
        let Some(first) = seen.first().map(|x| x.time) else {
            return Presence { steps: Vec::new() };
        };
        // what ends without a begin was there before
        let mut met = BTreeSet::new();
        let mut now = BTreeSet::new();
        for x in &seen {
            if met.insert(&x.value) && d.end.contains(&x.id) {
                now.insert(x.value.clone());
            }
        }
        // at the same moment the start of Windows comes first
        let boots = boots.iter().filter(|b| **b >= first).map(|b| (*b, None));
        let mut all: Vec<(DateTime<Utc>, Option<&Seen>)> = boots
            .chain(seen.iter().map(|x| (x.time, Some(*x))))
            .collect();
        all.sort_by_key(|(t, x)| (*t, x.is_some()));
        let mut steps: Vec<(DateTime<Utc>, BTreeSet<String>)> = Vec::new();
        for (t, x) in all {
            match x {
                None => now.clear(),
                Some(x) if d.begin.contains(&x.id) => {
                    now.insert(x.value.clone());
                }
                Some(x) => {
                    now.remove(&x.value);
                }
            }
            if steps.last().is_none_or(|(_, s)| *s != now) {
                steps.push((t, now.clone()));
            }
        }
        Presence { steps }
    }

    /// None if the log does not tell.
    fn at(&self, t: DateTime<Utc>) -> Option<&BTreeSet<String>> {
        let i = self.steps.partition_point(|(from, _)| *from <= t);
        Some(&self.steps[i.checked_sub(1)?].1)
    }

    /// What comes within `span` after `t` and was not there at `t`.
    fn coming(&self, t: DateTime<Utc>, span: Duration) -> BTreeSet<&String> {
        let i = self.steps.partition_point(|(from, _)| *from <= t);
        let there = self.at(t);
        let soon = self.steps[i..]
            .iter()
            .take_while(|(from, _)| *from - t <= span);
        soon.flat_map(|(_, set)| set)
            .filter(|x| there.is_none_or(|s| !s.contains(*x)))
            .collect()
    }
}

/// Why an entry does not count.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum LeftOut {
    User,
    Time,
    /// Nobody was signed in.
    Nobody,
    /// Something of `only_while` was missing.
    Missing(String),
}

impl LeftOut {
    fn text(&self) -> String {
        match self {
            LeftOut::User => "the user is not known".into(),
            LeftOut::Time => "the time is not certain".into(),
            LeftOut::Nobody => "nobody was signed in".into(),
            LeftOut::Missing(what) => format!("the device was without {what}"),
        }
    }
}

/// An entry of a group. `user`: "" where the rule does not ask for one.
#[derive(Debug, Clone)]
struct Line {
    at: DateTime<Utc>,
    event: usize,
    group: usize,
    by_sign_in: bool,
}

/// The entries of the groups, by device and user, and those that do not count.
#[derive(Default)]
struct Lines {
    of: BTreeMap<(u32, String), Vec<Line>>,
    /// Those of the supporting groups, about the device.
    device: BTreeMap<u32, Vec<Line>>,
    /// With the device they are of.
    out: Vec<(u32, Option<DateTime<Utc>>, LeftOut)>,
    /// Rules of the groups whose hits name no entry.
    bare: BTreeSet<String>,
}

impl Together {
    /// Who was signed in on the device, and what of `only_while` it had.
    fn there(&self, signs: &Signs, device: u32, boots: &BTreeMap<u32, Boots>) -> There<'_> {
        let boots = boots.get(&device).map_or(&[][..], |b| &b.starts);
        let presence = |s: &State| Presence::of(s, signs, device, boots);
        There {
            signed_in: self.user.as_ref().map(presence),
            needed: (self.only_while.iter())
                .map(|s| (s.def.name.as_str(), presence(s)))
                .collect(),
        }
    }

    /// `boots`: the starts of Windows of each device.
    fn lines(
        &self,
        rules: &[Rule],
        events: &[Event],
        boots: &BTreeMap<u32, Boots>,
        signs: &Signs,
        hits: &[Hit],
    ) -> Lines {
        let mut there: BTreeMap<u32, There> = BTreeMap::new();
        let named: HashMap<(u32, &str, usize), &str> = (signs.users.iter())
            .filter(|(_, _, _, sid)| is_person(sid))
            .map(|(device, file, line, sid)| ((*device, file.as_str(), *line), sid.as_str()))
            .collect();
        let mut out = Lines::default();
        // the entries of the rules a group names
        let mut by_rule: HashMap<usize, usize> = HashMap::new();
        for h in hits {
            let id = &rules[h.rule].def.id;
            let Some(g) = self.groups.iter().position(|g| g.def.rules.contains(id)) else {
                continue;
            };
            let over = h.standing == Standing::Resolved || h.severity(rules) == Severity::Noise;
            if over || !h.unsure.is_empty() {
                continue;
            }
            if h.events.is_empty() && !self.groups[g].def.supporting {
                out.bare.insert(id.clone());
            }
            for &i in &h.events {
                by_rule.entry(i).or_insert(g);
            }
        }
        let mut by_source: HashMap<&str, Vec<usize>> = HashMap::new();
        for e in events {
            let patterns = by_source.entry(e.source.as_str()).or_insert_with(|| {
                let ok = |g: &Group| g.pattern.as_ref().is_some_and(|p| p.source_ok(&e.source));
                (0..self.groups.len())
                    .filter(|&g| ok(&self.groups[g]))
                    .collect()
            });
            let by_pattern = patterns
                .iter()
                .copied()
                .find(|&g| self.groups[g].matches(e));
            let Some(group) = by_pattern.or_else(|| by_rule.get(&e.idx).copied()) else {
                continue;
            };
            let at = e.utc.filter(|_| e.tz != TzBasis::Unknown);
            if self.groups[group].def.supporting {
                let device = out.device.entry(e.device).or_default();
                device.extend(at.map(|at| Line {
                    at,
                    event: e.idx,
                    group,
                    by_sign_in: false,
                }));
                continue;
            }
            let Some(at) = at else {
                out.out.push((e.device, None, LeftOut::Time));
                continue;
            };
            let of_device = || self.there(signs, e.device, boots);
            let There { signed_in, needed } = there.entry(e.device).or_insert_with(of_device);
            let missing = |p: &Presence| p.at(at).is_some_and(BTreeSet::is_empty);
            if let Some((name, _)) = needed.iter().find(|(_, p)| missing(p)) {
                let why = LeftOut::Missing(name.to_string());
                out.out.push((e.device, Some(at), why));
                continue;
            }
            let own = named.get(&(e.device, e.file.as_str(), e.line)).copied();
            let user = match signed_in {
                None => Ok((String::new(), false)),
                Some(p) => self.user_at(p, own, at, group),
            };
            match user {
                Ok((user, by_sign_in)) => out.of.entry((e.device, user)).or_default().push(Line {
                    at,
                    event: e.idx,
                    group,
                    by_sign_in,
                }),
                Err(why) => out.out.push((e.device, Some(at), why)),
            }
        }
        for l in out.of.values_mut().chain(out.device.values_mut()) {
            l.sort_by_key(|x| (x.at, x.event));
        }
        out
    }

    /// Whom an entry is about, and whether the sign-ins had to tell it. With
    /// `before_sign_in` those who sign in right after it count, too: the entry can
    /// be about their attempt, whoever is signed in already.
    fn user_at(
        &self,
        signed_in: &Presence,
        own: Option<&str>,
        at: DateTime<Utc>,
        group: usize,
    ) -> Result<(String, bool), LeftOut> {
        let there = signed_in.at(at);
        let coming = match self.groups[group].def.before_sign_in {
            0 => BTreeSet::new(),
            m => signed_in.coming(at, Duration::minutes(m)),
        };
        let mine = |user: &&String| own.is_none_or(|o| o == user.as_str());
        if there.is_some_and(BTreeSet::is_empty) && !coming.iter().any(mine) {
            return Err(LeftOut::Nobody);
        }
        if let Some(user) = own {
            return Ok((user.into(), false));
        }
        let can_be: Vec<&String> = there.into_iter().flatten().chain(coming).collect();
        match can_be[..] {
            [user] if there.is_some() && is_person(user) => Ok((user.clone(), true)),
            _ => Err(LeftOut::User),
        }
    }

    /// Those of the entries, sorted by time, that stand in a window with enough
    /// different groups.
    fn close(&self, lines: &[Line]) -> Vec<Line> {
        let mut inside = vec![0usize; self.groups.len()];
        let (mut from, mut taken) = (0, 0);
        let mut out = Vec::new();
        for (i, l) in lines.iter().enumerate() {
            inside[l.group] += 1;
            while l.at - lines[from].at > self.within {
                inside[lines[from].group] -= 1;
                from += 1;
            }
            if inside.iter().filter(|n| **n > 0).count() >= self.at_least {
                out.extend_from_slice(&lines[from.max(taken)..=i]);
                taken = i + 1;
            }
        }
        out
    }

    /// The entries of the supporting groups that are tied to `mine`, with what
    /// ties them, by group. Both lists are sorted by time.
    fn linked(&self, mine: &[Line], device: &[Line], events: &[Event]) -> Linked {
        let mut out = Linked::default();
        let Some(by) = &self.linked_by else {
            return out;
        };
        let near = |t: DateTime<Utc>, span: Duration| {
            let i = mine.partition_point(|l| l.at < t - span);
            mine.get(i).is_some_and(|l| l.at - t <= span)
        };
        // which list a code is of
        let list: HashMap<u32, usize> = (by.same_codes.iter().enumerate())
            .flat_map(|(i, codes)| codes.iter().map(move |c| (*c, i)))
            .collect();
        let codes = |l: &Line| {
            let codes = crate::codes::extract_codes(&events[l.event].message);
            let of = |c: u32| list.get(&c).map(|i| (*i, c));
            codes.into_iter().filter_map(of).collect::<Vec<_>>()
        };
        let mut said: HashMap<usize, Vec<(DateTime<Utc>, u32, usize)>> = HashMap::new();
        for l in mine {
            for (i, c) in codes(l) {
                said.entry(i).or_default().push((l.at, c, l.group));
            }
        }
        for (g, group) in self.groups.iter().enumerate() {
            let own: Vec<&Line> = device.iter().filter(|l| l.group == g).collect();
            let mut why = BTreeSet::new();
            let mut taken = BTreeSet::new();
            for l in &own {
                for (i, _) in codes(l) {
                    let there = said.get(&i).map_or(&[][..], Vec::as_slice);
                    let k = there.partition_point(|x| x.0 < l.at - self.within);
                    if let Some((_, c, of)) = there.get(k).filter(|x| x.0 - l.at <= self.within) {
                        let of = &self.groups[*of].def.name;
                        why.insert(format!("same error as 0x{c:08X} in {of}"));
                        taken.insert((l.at, l.event));
                    }
                }
                let text = &events[l.event].message;
                let named = group
                    .names
                    .as_ref()
                    .and_then(|n| n.captures(text))
                    .and_then(|c| c.get(1));
                if let Some(m) = named.filter(|_| near(l.at, self.within)) {
                    why.insert(format!("names {}", m.as_str().to_lowercase()));
                    taken.insert((l.at, l.event));
                }
            }
            if let Some((text, part)) = sequence(by, mine, &own) {
                why.insert(text);
                taken.extend(part);
            }
            let of_group = |l: &&&Line| taken.contains(&(l.at, l.event));
            out.lines
                .extend(own.iter().filter(of_group).map(|l| (*l).clone()));
            if !why.is_empty() {
                // the first ones are enough
                let why: Vec<String> = why.into_iter().take(3).collect();
                out.why.insert(g, why.join(", "));
            }
        }
        out.lines.sort_by_key(|l| (l.at, l.event));
        out
    }

    /// The sentence for what passes by itself, if `lines` are nothing else and it
    /// did pass: each time it was over within the window.
    fn passes(&self, lines: &[Line], events: &[Event]) -> Option<&str> {
        let p = self.passing.as_ref()?;
        let mut from = lines.first()?.at;
        let over = lines.windows(2).all(|l| {
            if l[1].at - l[0].at > self.within {
                from = l[1].at;
            }
            l[1].at - from <= self.within
        });
        let only = |l: &Line| {
            let codes = crate::codes::extract_codes(&events[l.event].message);
            !codes.is_empty() && codes.iter().all(|c| p.codes.contains(c))
        };
        (over && lines.iter().all(only)).then_some(p.text.trim())
    }

    /// The sentence for a finding of which too few groups are left without those
    /// whose entries passed by themselves: one group alone is none. If each of them
    /// passed, but not all of it together, it took longer than that and stays.
    fn too_few_left(&self, lines: &[Line], events: &[Event]) -> Option<String> {
        let mut passed = Vec::new();
        let mut left = 0;
        for (g, group) in self.groups.iter().enumerate() {
            let own: Vec<Line> = lines.iter().filter(|l| l.group == g).cloned().collect();
            match self.passes(&own, events) {
                _ if own.is_empty() => {}
                Some(_) => passed.push(group.def.name.as_str()),
                None => left += 1,
            }
        }
        if passed.is_empty() || left == 0 || left >= self.at_least {
            return None;
        }
        let left = match left {
            1 => "one component is".to_string(),
            n => format!("{n} components are"),
        };
        Some(format!(
            "{}: nothing but errors that pass by themselves, each time over within {} minutes; without them {left} left, too little for a warning.",
            passed.join(", "),
            self.within.num_minutes()
        ))
    }

    fn components(&self, lines: &[Line], why: &BTreeMap<usize, String>) -> Vec<Component> {
        let of = |g: usize| lines.iter().filter(move |l| l.group == g);
        (0..self.groups.len())
            .map(|g| Component {
                name: self.groups[g].def.name.clone(),
                events: of(g).map(|l| l.event).collect(),
                by_sign_in: of(g).filter(|l| l.by_sign_in).count(),
                link: why.get(&g).cloned().unwrap_or_default(),
            })
            .filter(|c| !c.events.is_empty())
            .collect()
    }

    fn note(&self, parts: usize, all: &Lines, device: u32, mine: &[Line]) -> String {
        let user = match self.user {
            Some(_) => " and the same user",
            None => "",
        };
        let mut out = format!(
            "Root cause: not established. {parts} different groups of entries stand within {} minutes{user}; that they stand together does not show that one led to the other.",
            self.within.num_minutes()
        );
        let near = |t: &DateTime<Utc>| {
            let i = mine.partition_point(|l| l.at < *t - self.within);
            mine.get(i).is_some_and(|l| l.at - *t <= self.within)
        };
        let mut left: BTreeMap<&LeftOut, usize> = BTreeMap::new();
        for (_, t, why) in all.out.iter().filter(|x| x.0 == device) {
            if t.as_ref().is_none_or(near) {
                *left.entry(why).or_default() += 1;
            }
        }
        let n: usize = left.values().sum();
        let reasons: Vec<String> = (left.iter())
            .map(|(why, k)| match left.len() {
                1 => why.text(),
                _ => format!("{} ({k})", why.text()),
            })
            .collect();
        if n > 0 {
            let what = if n == 1 { "entry is" } else { "entries are" };
            out.push_str(&format!(
                " {n} more {what} not counted: {}.",
                reasons.join("; ")
            ));
        }
        for id in &all.bare {
            out.push_str(&format!(
                " A finding without a time is not counted either (see {id})."
            ));
        }
        out
    }
}

/// What was there on one device ([`Together::there`]).
struct There<'a> {
    signed_in: Option<Presence>,
    needed: Vec<(&'a str, Presence)>,
}

/// What [`Together::linked`] finds.
#[derive(Default)]
struct Linked {
    lines: Vec<Line>,
    /// By group, in words.
    why: BTreeMap<usize, String>,
}

/// Time and position of an entry that is linked.
type Taken = (DateTime<Utc>, usize);

/// A sequence of one group and the entries of the others that comes again and
/// again in the same order, with the entries that are part of it.
fn sequence(by: &LinkDef, mine: &[Line], own: &[&Line]) -> Option<(String, Vec<Taken>)> {
    let span = Duration::minutes(by.minutes);
    // entries before one of `mine`, and those after one
    let (mut before, mut after) = (Vec::new(), Vec::new());
    for l in own {
        let i = mine.partition_point(|m| m.at < l.at);
        let next = mine.get(i).is_some_and(|m| m.at - l.at <= span);
        let last = i.checked_sub(1).is_some_and(|i| l.at - mine[i].at <= span);
        // with one on either side there is no order
        match (next, last) {
            (true, false) => before.push(*l),
            (false, true) => after.push(*l),
            _ => {}
        }
    }
    let (order, part) = match before.len() >= after.len() {
        true => ("before", before),
        false => ("after", after),
    };
    // what stands close together is one time
    let mut times = 0;
    let mut end = None;
    for l in &part {
        if end.is_none_or(|e| l.at > e) {
            times += 1;
            end = Some(l.at + span * 2);
        }
    }
    if times < by.times || part.len() * 2 < own.len() {
        return None;
    }
    let text = format!(
        "{times} times within {} minutes {order} an entry of the sign-in",
        by.minutes
    );
    Some((text, part.iter().map(|l| (l.at, l.event)).collect()))
}

/// The findings of the rules of this kind, after the other hits are judged.
pub fn hits(
    rules: &[Rule],
    events: &[Event],
    signs: &Signs,
    end: Option<DateTime<Utc>>,
    hits: &mut Vec<Hit>,
) {
    let mut new = Vec::new();
    let boots = Boots::each(events);
    for (i, r) in rules.iter().enumerate() {
        let Some(t) = &r.together else { continue };
        let all = t.lines(rules, events, &boots, signs, hits);
        for ((device, user), lines) in &all.of {
            let of_device = all.device.get(device).map_or(&[][..], Vec::as_slice);
            let mut close = t.close(lines);
            // one group of the user alone: the others are the background at most
            let alone = close.is_empty();
            // a link names entries of the finding, not others of the same user
            let own = if alone { lines } else { &close };
            let linked = t.linked(own, of_device, events);
            if alone {
                let mut both = [lines.as_slice(), &linked.lines].concat();
                both.sort_by_key(|l| (l.at, l.event));
                close = t.close(&both);
            } else {
                close.extend(linked.lines);
                close.sort_by_key(|l| (l.at, l.event));
            }
            let of_user = |l: &&Line| !t.groups[l.group].def.supporting;
            let mine: Vec<Line> = close.iter().filter(of_user).cloned().collect();
            if mine.is_empty() {
                continue;
            }
            let components = t.components(&close, &linked.why);
            let mut lines: Vec<usize> = close.iter().map(|l| l.event).collect();
            lines.sort_unstable();
            let subject = (!user.is_empty()).then(|| user.clone());
            let mut h = Hit::new(i, subject, lines, close.len());
            h.note = t.note(components.len(), &all, *device, &mine);
            let times: Vec<DateTime<Utc>> = close.iter().map(|l| l.at).collect();
            h.standing = assess::standing_of(&times, end);
            h.components = components;
            if alone {
                h.rated = Some(Severity::Context);
                h.note
                    .push_str(" There are not two components of the sign-in among them.");
            } else if let Some(text) = t.passes(&mine, events) {
                h.rated = Some(Severity::Context);
                h.note = format!("{} {text}", h.note);
            } else if let Some(text) = t.too_few_left(&mine, events) {
                h.rated = Some(Severity::Context);
                h.note = format!("{} {text}", h.note);
            }
            new.push(h);
        }
    }
    hits.extend(new);
}

/// A finding all of whose entries stand in such a finding is not counted once
/// more. One that is more severe, or open while the other is over, stays apart.
pub fn join(rules: &[Rule], hits: &mut [Hit]) {
    let of: Vec<(usize, HashSet<usize>)> = (hits.iter().enumerate())
        .filter(|(_, h)| !h.components.is_empty())
        .map(|(i, h)| (i, h.events.iter().copied().collect()))
        .collect();
    let mains: HashSet<usize> = hits.iter().filter_map(|h| h.belongs_to).collect();
    for k in 0..hits.len() {
        let h = &hits[k];
        let taken = h.belongs_to.is_some() || mains.contains(&k);
        if taken || !h.components.is_empty() || h.events.is_empty() {
            continue;
        }
        let main = of.iter().find(|(i, events)| {
            let m = &hits[*i];
            m.severity(rules) <= h.severity(rules)
                && (m.standing.is_active() || !h.standing.is_active())
                && h.events.iter().all(|e| events.contains(e))
        });
        hits[k].belongs_to = main.map(|(i, _)| *i);
    }
}

// ---- the report

/// The entries that stand for the finding: the last of each group.
pub fn evidence(h: &Hit) -> Vec<usize> {
    let last = |c: &Component| c.events.iter().max().copied();
    h.components.iter().filter_map(last).collect()
}

/// The groups of a finding, a line for each with the place it comes from.
/// `place` names the origin of entries the way the rest of the report does.
pub fn lines(
    h: &Hit,
    time: &dyn Fn(usize) -> Option<String>,
    place: &dyn Fn(&[usize]) -> String,
) -> Vec<ComponentOut> {
    let one = |c: &Component| {
        let mut events = c.events.clone();
        events.sort_unstable();
        let (first, last) = (events.first(), events.last());
        let (first, last) = (first.and_then(|&i| time(i)), last.and_then(|&i| time(i)));
        let t = |t: &Option<String>| t.clone().unwrap_or_else(|| "?".into());
        let when = match first == last {
            true => t(&first),
            false => format!("{} to {}", t(&first), t(&last)),
        };
        let user = match (h.subject.is_some(), c.by_sign_in) {
            _ if !c.link.is_empty() => " · about the device, not one user",
            (false, _) => "",
            (_, 0) => " · user named in the entry",
            (_, n) if n == events.len() => {
                " · names no user, the only one signed in or signing in then"
            }
            _ => " · user named in the entry, or the only one signed in or signing in then",
        };
        let n = events.len();
        let link = match c.link.as_str() {
            "" => String::new(),
            why => format!(" · linked: {why}"),
        };
        let text = format!("{}: {n}×, {when} · {}{user}{link}", c.name, place(&events));
        ComponentOut {
            name: c.name.clone(),
            count: n,
            first,
            last,
            text,
        }
    };
    h.components.iter().map(one).collect()
}

#[cfg(test)]
mod sign_in;
#[cfg(test)]
mod tests;
