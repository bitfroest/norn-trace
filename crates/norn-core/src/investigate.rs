//! "Needs investigation": the few of the unmatched errors that are worth a look
//! first. No rule knows them, so nothing here is a finding, a warning or a cause.
//!
//! An entry needs two signs that do not rest on the same thing. How often it was
//! seen is one of them, never two, and an error that comes all the time is at
//! the end of the package because of its number.

use crate::action::Effect;
use crate::analyze::Analysis;
use crate::assess::{is_historical, Standing};
use crate::codes;
use crate::handoff::{Around, Collected, Raw};
use crate::model::{cut, instant_text, CodeInfo, Event, Severity};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::OnceLock;

const YAML: &str = include_str!("../data/investigate.yaml");

/// Most entries of the group; the others are counted.
pub const MAX_ENTRIES: usize = 5;
/// Seen so shortly before the end of the package: still active.
const ACTIVE_HOURS: i64 = 24;
/// With so many entries in these hours it is there at the end because of its
/// number, that is no sign of its own.
const FLOOD: usize = 100;
/// Seen in so many different minutes: repeated. An operation that writes three
/// lines at once is not.
const REPEATED: usize = 3;
/// Values listed of one kind (codes, processes); the others are counted.
const MAX_VALUES: usize = 3;
/// Longest name of a process.
const MAX_NAME: usize = 200;

/// The heading in every output.
pub const TITLE: &str = "Needs investigation";
/// What the group means, below its heading in every output.
pub const NOTE: &str = "Repeated errors no rule knows, with more than one sign that a look is worth it. They are no findings and in none of the numbers of the report. What they do to the device is not known, and being close in time does not make one thing the cause of another.";
/// In place of a value the entries do not give.
pub const NOT_FOUND: &str = "not found in the entries";
const UNKNOWN: &str = "unknown";

/// data/investigate.yaml
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Known {
    #[serde(deserialize_with = "regex")]
    reporters: Regex,
    #[serde(deserialize_with = "regexes")]
    processes: Vec<Regex>,
    parts: Vec<Part>,
}

/// A part of Windows, see data/investigate.yaml.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Part {
    name: String,
    #[serde(deserialize_with = "regex")]
    providers: Regex,
    rules: Vec<String>,
    /// Findings that stand on the same entries and do not say that the part fails:
    /// no second sign beside one of `rules`.
    #[serde(default)]
    possible: Vec<String>,
}

fn regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Regex, D::Error> {
    let s = String::deserialize(d)?;
    Regex::new(&s).map_err(serde::de::Error::custom)
}

fn regexes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Regex>, D::Error> {
    let l = Vec::<String>::deserialize(d)?;
    let one = |s: &String| Regex::new(s).map_err(serde::de::Error::custom);
    l.iter().map(one).collect()
}

fn known() -> &'static Known {
    static K: OnceLock<Known> = OnceLock::new();
    // embedded file, loaded by the tests
    K.get_or_init(|| serde_yaml::from_str(YAML).expect("embedded investigate.yaml is valid"))
}

/// The entries of one event ID in an entry of the group.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Events {
    pub provider: String,
    pub event_id: String,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Entry {
    /// Provider and event IDs in one line.
    pub title: String,
    pub events: Vec<Events>,
    /// What ties several event IDs together ("" for a single one).
    pub tied_by: String,
    /// The error codes with their meaning; none if the entries name none.
    pub code: Option<String>,
    /// Service or process; none if the entries name none.
    pub process: Option<String>,
    pub count: usize,
    pub first: String,
    pub last: String,
    /// In words, with the time its log reaches; "unknown" without it.
    pub rate: String,
    /// None if the log reaches less than a day or it is not known.
    pub per_day: Option<f64>,
    /// The signs, at least two.
    pub why: Vec<String>,
    /// What to check next.
    pub next: Vec<String>,
    pub effect: Effect,
    pub example: String,
}

#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Investigate {
    pub entries: Vec<Entry>,
    /// Errors with enough signs beyond [`MAX_ENTRIES`].
    pub omitted: usize,
}

/// The values of an entry as label and text, the same in every output. The title
/// and the example are not among them.
pub fn facts(x: &Entry) -> Vec<(&'static str, String)> {
    let or_not = |v: &Option<String>| v.clone().unwrap_or_else(|| NOT_FOUND.into());
    let time = |t: &str| match t {
        "" => UNKNOWN.to_string(),
        t => t.to_string(),
    };
    let mut l = vec![
        (
            "Seen",
            format!("{}×, {} to {}", x.count, time(&x.first), time(&x.last)),
        ),
        ("Rate", x.rate.clone()),
        ("Error code", or_not(&x.code)),
        ("Service or process", or_not(&x.process)),
    ];
    if !x.tied_by.is_empty() {
        l.push(("One entry because of", x.tied_by.clone()));
    }
    l.push(("Why it is here", x.why.join("; ")));
    l.push(("Check next", x.next.join(" ")));
    l.push(("Effect on the device", x.effect.as_str().into()));
    l
}

/// How many more there are ("" if none).
pub fn omitted_text(x: &Investigate) -> String {
    match x.omitted {
        0 => String::new(),
        1 => "1 more error with enough signs is not shown here.".into(),
        n => format!("{n} more errors with enough signs are not shown here."),
    }
}

/// Where the outputs without the list of unmatched errors send the reader.
pub const FULL_LIST: &str =
    "All errors without a rule are in the Markdown and the JSON report (unmatched errors).";

/// The group on the command line; nothing if it is empty.
pub fn console(x: &Investigate) -> Vec<String> {
    if x.entries.is_empty() {
        return Vec::new();
    }
    let mut out = vec![format!("{TITLE}: {NOTE}")];
    for e in &x.entries {
        out.push(format!("  {}", e.title));
        out.extend(facts(e).iter().map(|(k, v)| format!("      {k}: {v}")));
    }
    let more = omitted_text(x);
    if !more.is_empty() {
        out.push(format!("  {more}"));
    }
    out.push(format!("  {FULL_LIST}"));
    out
}

/// An open finding an error can be connected to.
#[derive(Debug, Clone, Default)]
struct Open {
    rule: String,
    title: String,
    /// The failed app or update it is about, as [`Around::failed`] names it.
    about: Option<String>,
    /// Providers and activity IDs of its evidence.
    providers: HashSet<String>,
    activities: HashSet<u128>,
}

/// What the choice rests on.
struct Input<'a> {
    events: &'a [Event],
    groups: &'a [Raw],
    end: Option<DateTime<Utc>>,
    /// First and last record of each file of an event log, with its source.
    logs: &'a [(String, DateTime<Utc>, DateTime<Utc>)],
    /// Entries before this were left out (`--last-run`).
    from: Option<DateTime<Utc>>,
    open: Vec<Open>,
    /// Entries a finding shows already without counting them.
    shown: HashSet<usize>,
}

/// Those of the IDs that belong to one request, not to a service that lasts.
fn of_one_request(events: &[Event], mut ids: HashSet<u128>) -> HashSet<u128> {
    let mut spans: BTreeMap<u128, (DateTime<Utc>, DateTime<Utc>)> = BTreeMap::new();
    for e in events {
        if let (Some(&id), Some(t)) = (e.activity.as_deref(), e.utc) {
            if ids.contains(&id) {
                let s = spans.entry(id).or_insert((t, t));
                *s = (s.0.min(t), s.1.max(t));
            }
        }
    }
    let lasts = |(a, b): &(DateTime<Utc>, DateTime<Utc>)| *b - *a > ONE_REQUEST;
    ids.retain(|id| !spans.get(id).is_some_and(lasts));
    ids
}

/// The group for a report.
pub fn build(
    a: &Analysis,
    all: &Collected,
    around: &Around,
    masked: bool,
    mask: &dyn Fn(&str) -> String,
) -> Investigate {
    let open = a.hits.iter().filter(|h| {
        !matches!(h.standing, Standing::Resolved | Standing::Historical)
            && matches!(h.severity(&a.rules), Severity::Blocker | Severity::Warning)
    });
    let open = open.map(|h| {
        let r = &a.rule(h).def;
        let lines = || h.lines().filter_map(|i| a.events.get(i));
        Open {
            rule: r.id.clone(),
            title: r.title.clone(),
            about: (h.subject.as_ref())
                .and_then(|s| around.failed.get(&s.trim().to_lowercase()).cloned()),
            providers: lines()
                .filter(|e| e.source.starts_with("evtx:") && !e.component.is_empty())
                .map(|e| e.component.clone())
                .collect(),
            activities: lines()
                .filter_map(|e| e.activity.as_deref().copied())
                .collect(),
        }
    });
    let mut open: Vec<Open> = open.collect();
    let ids = open.iter().flat_map(|f| f.activities.iter().copied());
    let ids = of_one_request(&a.events, ids.collect());
    for f in open.iter_mut() {
        f.activities.retain(|id| ids.contains(id));
    }
    let input = Input {
        events: &a.events,
        groups: &all.groups,
        end: around.end,
        logs: &a.log_spans,
        from: a.last_run_from,
        open,
        shown: a.hits.iter().flat_map(|h| h.also.iter().copied()).collect(),
    };
    choose(&input, masked, mask)
}

/// An error with what speaks for it.
struct Candidate {
    tied: Tied,
    events: Vec<usize>,
    first: Option<DateTime<Utc>>,
    last: Option<DateTime<Utc>>,
    active: bool,
    flood: bool,
    historical: bool,
    repeated: bool,
    failed: Option<Failed>,
    /// Position of an open finding that rests on something else.
    finding: Option<(usize, &'static str)>,
}

/// What failed and has to do with an error.
enum Failed {
    /// The entries name this app or update.
    Named(String),
    /// It belongs to a part of Windows that fails according to a finding.
    Part(&'static Part, usize),
}

impl Candidate {
    /// Being there at the end is no sign of its own if it comes all the time.
    fn still_active(&self) -> bool {
        self.active && !self.flood
    }
    fn signs(&self) -> usize {
        [
            self.still_active(),
            self.repeated,
            self.failed.is_some(),
            self.finding.is_some(),
        ]
        .into_iter()
        .filter(|x| *x)
        .count()
    }
}

fn candidate(x: &Input, tied: Tied) -> Option<Candidate> {
    let groups = || tied.groups.iter().map(|&g| &x.groups[g]);
    let events: Vec<usize> = groups().flat_map(|g| g.events.iter().copied()).collect();
    // the entries of one operation are no repetition of one another
    let runs = |g: &Raw| {
        let times = g.events.iter().map(|&i| x.events[i].utc);
        let known: BTreeSet<i64> = times
            .clone()
            .flatten()
            .map(|t| t.timestamp() / 60)
            .collect();
        known.len() + times.filter(Option::is_none).count()
    };
    let runs = groups().map(runs).max().unwrap_or(0);
    if runs < 2 || events.iter().all(|i| x.shown.contains(i)) {
        return None;
    }
    let times = || events.iter().filter_map(|&i| x.events[i].utc);
    let (first, last) = (times().min(), times().max());
    let recent = |t: &DateTime<Utc>| {
        x.end
            .is_some_and(|end| end - *t <= Duration::hours(ACTIVE_HOURS))
    };

    // times, not entries: neither the lines of one operation nor a second copy of
    // the log make a flood
    let in_last_day = |g: &Raw| {
        let times = g.events.iter().filter_map(|&i| x.events[i].utc);
        times.filter(recent).collect::<BTreeSet<_>>().len()
    };

    let provider = |r: &Regex| groups().any(|g| r.is_match(&g.provider));
    let named = groups().find_map(|g| g.named.as_ref()).map(|(_, n)| n);
    let failed = match named {
        Some(n) => Some(Failed::Named(n.clone())),
        None => known().parts.iter().find_map(|p| {
            let f = (x.open.iter()).position(|f| p.rules.contains(&f.rule))?;
            provider(&p.providers).then_some(Failed::Part(p, f))
        }),
    };
    // a finding about the same app, one that does not say what it is about, or
    // one that says too that the part fails is no second sign
    let other = |i: usize| match &failed {
        Some(Failed::Named(n)) => x.open[i].about.as_ref().is_some_and(|a| a != n),
        Some(Failed::Part(p, _)) => {
            let rule = &x.open[i].rule;
            !p.rules.contains(rule) && !p.possible.contains(rule)
        }
        None => true,
    };
    let historical = matches!((last, x.end), (Some(l), Some(e)) if is_historical(l, e));
    let request = |f: &Open| {
        let ids = events
            .iter()
            .filter_map(|&i| x.events[i].activity.as_deref());
        !f.activities.is_empty() && ids.into_iter().any(|id| f.activities.contains(id))
    };
    // an error that ended long ago is not the one of an open finding
    let same_provider = |f: &Open| {
        !historical
            && groups().any(|g| {
                f.providers.contains(&g.provider) && !known().reporters.is_match(&g.provider)
            })
    };
    let find =
        |fits: &dyn Fn(&Open) -> bool| (0..x.open.len()).find(|&i| other(i) && fits(&x.open[i]));
    let finding = find(&request)
        .map(|i| (i, "same activity ID as an entry of"))
        .or_else(|| find(&same_provider).map(|i| (i, "same provider as an entry of")));
    let c = Candidate {
        active: last.as_ref().is_some_and(recent),
        flood: groups().any(|g| in_last_day(g) >= FLOOD),
        historical,
        repeated: runs >= REPEATED,
        failed,
        finding,
        first,
        last,
        events,
        tied,
    };
    (c.signs() >= 2).then_some(c)
}

fn choose(x: &Input, masked: bool, mask: &dyn Fn(&str) -> String) -> Investigate {
    let mut list: Vec<Candidate> = (tie(x.events, x.groups).into_iter())
        .filter_map(|t| candidate(x, t))
        .collect();
    // never by the number. Of two with the same signs the one that began later
    // is more likely to be something new; the groups are in a fixed order.
    list.sort_by_key(|c| {
        (
            c.flood,
            c.historical,
            Reverse(c.signs()),
            c.failed.is_none(),
            c.finding.is_none(),
            Reverse(c.first),
            c.tied.groups[0],
        )
    });
    // the same event ID with another code or process waits until each of the
    // others had a place
    let mut seen = HashSet::new();
    let mut list: Vec<(bool, Candidate)> = (list.into_iter())
        .map(|c| {
            let ids: BTreeSet<_> = (c.tied.groups.iter())
                .map(|&g| (&x.groups[g].provider, &x.groups[g].event_id))
                .collect();
            (!seen.insert(ids), c)
        })
        .collect();
    list.sort_by_key(|(again, c)| (c.flood, *again));
    Investigate {
        omitted: list.len().saturating_sub(MAX_ENTRIES),
        entries: (list.iter().take(MAX_ENTRIES))
            .map(|(_, c)| entry(x, c, masked, mask))
            .collect(),
    }
}

fn entry(x: &Input, c: &Candidate, masked: bool, mask: &dyn Fn(&str) -> String) -> Entry {
    let time = |t: Option<DateTime<Utc>>| t.map(|t| instant_text(t, "UTC")).unwrap_or_default();
    let of = || c.events.iter().map(|&i| &x.events[i]);

    let mut count: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for g in c.tied.groups.iter().map(|&g| &x.groups[g]) {
        *count.entry((&g.provider, &g.event_id)).or_default() += g.events.len();
    }
    let events: Vec<Events> = (count.into_iter())
        .map(|((provider, id), count)| Events {
            provider: mask(provider),
            event_id: id.into(),
            count,
        })
        .collect();

    let codes: BTreeSet<u32> = of().filter_map(code_of).collect();
    let meaning = |c: u32| codes::db().explain(c).into_iter().next();
    let with_meaning = |c: &u32| match meaning(*c) {
        Some(CodeInfo { name, text, .. }) => format!("{} {name}: {text}", code_text(*c)),
        None => code_text(*c),
    };
    let processes: BTreeSet<&str> = of()
        .filter_map(|e| {
            let r = known().processes.iter();
            r.filter_map(|r| r.captures(&e.message)?.get(1)).next()
        })
        .map(|m| m.as_str().trim())
        .filter(|p| !p.is_empty())
        .collect();

    let (rate, per_day) = rate(x, c);
    let mut why = Vec::new();
    let mut next = Vec::new();
    match &c.failed {
        Some(Failed::Named(n)) => {
            let n = mask(n);
            why.push(format!("names {n}, which failed"));
            next.push(format!(
                "Compare its times with the failed attempts of {n}."
            ));
        }
        Some(Failed::Part(part, f)) => {
            let title = &x.open[*f].title;
            let part = &part.name;
            why.push(format!("belongs to {part}, which fails (\"{title}\")"));
            next.push(format!("Compare its times with the finding \"{title}\"."));
        }
        None => {}
    }
    if let Some((f, how)) = &c.finding {
        let title = &x.open[*f].title;
        why.push(format!("{how} the finding \"{title}\""));
        next.push(format!("Read the finding \"{title}\" first."));
    }
    if c.still_active() {
        why.push(format!(
            "still active, last seen in the {ACTIVE_HOURS} hours before the end of the package"
        ));
    }
    if c.repeated {
        why.push("repeated".into());
    }
    // the last entry; the text decides between two at the same time
    let shown = of().max_by_key(|e| (e.utc, &e.message));
    let mut example = String::new();
    if let Some(e) = shown {
        let log = if e.channel.is_empty() {
            &e.source
        } else {
            &e.channel
        };
        let at = match c.last {
            Some(t) => format!("at {}", time(Some(t))),
            None => "at its entries".into(),
        };
        next.push(format!(
            "Open the event log {} {at} and read what stands before it, warnings included.",
            mask(log)
        ));
        if codes.is_empty() {
            next.push("Look up the event ID with its provider.".into());
        } else if codes
            .iter()
            .all(|&c| codes::db().lookup(c).entries.is_empty())
        {
            next.push("Look up the error code, it is not in the database.".into());
        }
        // masked first: a name that is cut in two is no longer found
        example = cut(&mask(&e.text(masked).replace(['\r', '\n'], " ")), 600);
    }
    Entry {
        title: title(&events),
        tied_by: c.tied.by.clone(),
        code: values(codes.iter().map(with_meaning).collect()),
        process: values(processes.iter().map(|p| cut(&mask(p), MAX_NAME)).collect()),
        count: c.events.len(),
        first: time(c.first),
        last: time(c.last),
        rate,
        per_day,
        why,
        next,
        effect: Effect::Unknown,
        example,
        events,
    }
}

/// "Contoso-Remote event 142 (4×) + event 161 (4×)"
fn title(events: &[Events]) -> String {
    let mut out = String::new();
    let mut before = None;
    for e in events {
        if before.is_some() {
            out.push_str(" + ");
        }
        if before != Some(&e.provider) {
            let name = match e.provider.as_str() {
                "" => "Provider not named",
                p => p,
            };
            out.push_str(&format!("{name} "));
        }
        let id = match e.event_id.as_str() {
            "" => "?",
            id => id,
        };
        out.push_str(&format!("event {id}"));
        if events.len() > 1 {
            out.push_str(&format!(" ({}×)", e.count));
        }
        before = Some(&e.provider);
    }
    out
}

fn values(mut l: Vec<String>) -> Option<String> {
    let more = l.len().saturating_sub(MAX_VALUES);
    l.truncate(MAX_VALUES);
    if more > 0 {
        l.push(format!("{more} more"));
    }
    (!l.is_empty()).then(|| l.join("; "))
}

/// How often it comes in the time its logs reach. The time between its first and
/// its last entry would make a short burst look like a steady stream.
fn rate(x: &Input, c: &Candidate) -> (String, Option<f64>) {
    let sources: BTreeSet<&str> = (c.events.iter())
        .map(|&i| x.events[i].source.as_str())
        .collect();
    let spans = |s: &str| -> Vec<(DateTime<Utc>, DateTime<Utc>)> {
        (x.logs.iter().filter(|l| l.0 == s))
            .map(|l| (x.from.map_or(l.1, |f| f.max(l.1)), l.2))
            .filter(|(a, b)| a < b)
            .collect()
    };
    let mut all = Vec::new();
    for s in sources {
        let l = spans(s);
        // the reach of one of its logs is not known
        if l.is_empty() {
            return (UNKNOWN.into(), None);
        }
        all.extend(l);
    }
    if c.events.iter().any(|&i| x.events[i].utc.is_none()) {
        return (UNKNOWN.into(), None);
    }
    all.sort();
    // several files of one log overlap, and between them can be a hole
    let mut reach = Duration::zero();
    let mut until = None;
    for (a, b) in all {
        let from = until.map_or(a, |u| a.max(u));
        reach += (b - from).max(Duration::zero());
        until = until.max(Some(b));
    }
    let hours = reach.num_seconds() as f64 / 3600.0;
    // a second copy of the log holds the same records
    let n = match x.logs.len() {
        1 => c.events.len(),
        _ => (c.events.iter().map(|&i| &x.events[i]))
            .map(|e| (e.utc, &e.component, &e.message))
            .collect::<HashSet<_>>()
            .len(),
    };
    if hours < 24.0 {
        return (
            format!("{n} in the {hours:.1} hours its event log reaches"),
            None,
        );
    }
    let days = hours / 24.0;
    let per_day = (n as f64 / days * 10.0).round() / 10.0;
    let text = match per_day {
        x if x < 0.1 => "less than 0.1".to_string(),
        x => format!("{x}"),
    };
    (
        format!("{text} per day in the {days:.1} days its event log reaches"),
        Some(per_day),
    )
}

/// Entries of one provider with one code are one operation when they are at most
/// so far apart.
const TOGETHER_SECONDS: i64 = 5;
/// An activity ID seen for longer than this is the one of a service, not of one
/// request.
const ONE_REQUEST: Duration = Duration::minutes(10);
/// An activity ID or a code in more groups than this ties nothing together.
const MAX_TIED: usize = 8;

/// The one error code of an entry, if it has one: the first it names.
fn code_of(e: &Event) -> Option<u32> {
    static R: OnceLock<Regex> = OnceLock::new();
    let line = e.first_line();
    if let Some(c) = codes::extract_codes(line).first() {
        return Some(*c);
    }
    // "errorCode=2150859027" of an event log, "Error 1920"
    let r = R.get_or_init(|| {
        Regex::new(r"(?i)\b(?:(?:error|status|result|return)_?code=|error )(\d{1,10})\b").unwrap()
    });
    let code = r.captures_iter(line).find_map(|c| c[1].parse().ok());
    code.filter(|&c| c != 0)
}

/// Groups that are one entry (positions in the list, ascending) and what ties
/// them together ("" for a group of its own).
#[derive(Debug, Clone, PartialEq)]
pub struct Tied {
    pub groups: Vec<usize>,
    pub by: String,
}

/// Two event IDs that stand right behind each other so often, and never alone.
const NEXT_TIMES: usize = 3;

/// Put groups together whose entries belong to the same operations. Both sides
/// must agree: more than half of the entries of each group have their
/// counterpart in the other one. In doubt they stay apart.
pub fn tie(events: &[Event], groups: &[Raw]) -> Vec<Tied> {
    let mut by: BTreeMap<(usize, usize), String> = BTreeMap::new();
    for pair in same_request(events, groups) {
        by.insert(pair, "same activity ID".into());
    }
    for (pair, code) in same_code(events, groups) {
        by.entry(pair).or_insert_with(|| {
            format!(
                "same provider and code ({}) within {TOGETHER_SECONDS} seconds",
                code_text(code)
            )
        });
    }
    for pair in right_behind(events, groups) {
        by.entry(pair)
            .or_insert_with(|| "same provider, always one right behind the other".into());
    }
    // the lowest position stands for all that are tied to it
    let mut root: Vec<usize> = (0..groups.len()).collect();
    fn top(root: &[usize], mut i: usize) -> usize {
        while root[i] != i {
            i = root[i];
        }
        i
    }
    for &(a, b) in by.keys() {
        let (a, b) = (top(&root, a), top(&root, b));
        root[a.max(b)] = a.min(b);
    }
    let mut out: BTreeMap<usize, (Vec<usize>, BTreeSet<&str>)> = BTreeMap::new();
    for i in 0..groups.len() {
        out.entry(top(&root, i)).or_default().0.push(i);
    }
    for ((a, _), text) in &by {
        out.entry(top(&root, *a)).or_default().1.insert(text);
    }
    (out.into_values())
        .map(|(groups, by)| Tied {
            groups,
            by: by.into_iter().collect::<Vec<_>>().join("; "),
        })
        .collect()
}

/// "0x80338113"; a small number stays as Windows writes it.
fn code_text(code: u32) -> String {
    match code {
        0x1_0000.. => format!("0x{code:08X}"),
        c => c.to_string(),
    }
}

/// Pairs of groups most of whose entries share their activity ID.
fn same_request(events: &[Event], groups: &[Raw]) -> Vec<(usize, usize)> {
    // one small row per entry, sorted: a map of requests would take several
    // times the room
    let mut rows: Vec<(u128, DateTime<Utc>, usize)> = Vec::new();
    for (g, group) in groups.iter().enumerate() {
        let of = group.events.iter().map(|&i| &events[i]);
        rows.extend(of.filter_map(|e| Some((*e.activity.as_deref()?, e.utc?, g))));
    }
    rows.sort_unstable();
    // entries of the first group that have a counterpart in the second one
    let mut shared: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for request in rows.chunk_by(|a, b| a.0 == b.0) {
        let (Some(first), Some(last)) = (request.first(), request.last()) else {
            continue;
        };
        if last.1 - first.1 > ONE_REQUEST {
            continue;
        }
        let mut entries: BTreeMap<usize, usize> = BTreeMap::new();
        for row in request {
            *entries.entry(row.2).or_default() += 1;
        }
        if entries.len() > MAX_TIED {
            continue;
        }
        for (&a, &n) in &entries {
            for &b in entries.keys().filter(|&&b| b != a) {
                *shared.entry((a, b)).or_default() += n;
            }
        }
    }
    let most = |a: usize, b: usize| {
        let n = shared.get(&(a, b)).copied().unwrap_or(0);
        n * 2 > groups[a].events.len()
    };
    (shared.keys().copied())
        .filter(|&(a, b)| a < b && most(a, b) && most(b, a))
        .collect()
}

/// Pairs of groups of one provider, all with the same code, most of whose
/// entries stand close to one of the other group.
fn same_code(events: &[Event], groups: &[Raw]) -> Vec<((usize, usize), u32)> {
    let mut by: BTreeMap<(&str, u32), Vec<usize>> = BTreeMap::new();
    for (g, group) in groups.iter().enumerate() {
        let mut codes = group.events.iter().map(|&i| code_of(&events[i]));
        let Some(Some(code)) = codes.next() else {
            continue;
        };
        if codes.all(|c| c == Some(code)) {
            by.entry((&group.provider, code)).or_default().push(g);
        }
    }
    let times = |g: usize| -> Vec<_> {
        let mut l: Vec<_> = (groups[g].events.iter())
            .filter_map(|&i| events[i].utc)
            .collect();
        l.sort();
        l
    };
    let mut out = Vec::new();
    for ((_, code), list) in by {
        if list.len() < 2 || list.len() > MAX_TIED {
            continue;
        }
        let at: Vec<Vec<_>> = list.iter().map(|&g| times(g)).collect();
        // most of `a` have one of `b` at most so far away
        let most = |a: usize, b: usize| {
            let span = Duration::seconds(TOGETHER_SECONDS);
            let near = at[a].iter().filter(|&&t| {
                let next = at[b].partition_point(|&x| x < t - span);
                at[b].get(next).is_some_and(|&x| x <= t + span)
            });
            near.count() * 2 > groups[list[a]].events.len()
        };
        for a in 0..list.len() {
            for b in a + 1..list.len() {
                let (x, y) = (&groups[list[a]], &groups[list[b]]);
                let other_process = process_of(&x.detail).is_some()
                    && process_of(&y.detail).is_some()
                    && x.detail != y.detail;
                if !other_process && most(a, b) && most(b, a) {
                    out.push(((list[a], list[b]), code));
                }
            }
        }
    }
    out
}

/// Pairs of groups of one provider that carry no ID of a request: each entry of
/// the one has an entry of the other as the next or the last record of the same
/// log, within a second. One entry without it, and they stay apart.
fn right_behind(events: &[Event], groups: &[Raw]) -> Vec<(usize, usize)> {
    let logs = |g: &Raw| {
        g.events
            .iter()
            .all(|&i| events[i].source.starts_with("evtx:"))
    };
    // record -> group and position
    let mut at: BTreeMap<(&str, usize), (usize, usize)> = BTreeMap::new();
    for (g, group) in groups.iter().enumerate() {
        // a flood has everything next to it
        if (NEXT_TIMES..FLOOD).contains(&group.events.len()) && logs(group) {
            let place = |i: usize| (&*events[i].file, events[i].line);
            at.extend(group.events.iter().map(|&i| (place(i), (g, i))));
        }
    }
    let mut near: BTreeMap<(usize, usize), HashSet<(&str, usize)>> = BTreeMap::new();
    for (&(file, line), &(a, i)) in &at {
        let next = (file, line + 1);
        let Some(&(b, k)) = at.get(&next) else {
            continue;
        };
        let close = (events[i].utc.zip(events[k].utc))
            .is_some_and(|(t, u)| (u - t).abs() <= Duration::seconds(1));
        if a != b && close && groups[a].provider == groups[b].provider {
            let l = near.entry((a.min(b), a.max(b))).or_default();
            l.extend([(file, line), next]);
        }
    }
    let one_code = |g: usize| groups[g].events.iter().find_map(|&i| code_of(&events[i]));
    (near.into_iter())
        .filter(|&((a, b), ref lines)| {
            let (x, y) = (&groups[a], &groups[b]);
            let other = |p: Option<&str>, q: Option<&str>| p.is_some() && q.is_some() && p != q;
            let codes = (one_code(a), one_code(b));
            x.event_id != y.event_id
                && lines.len() == x.events.len() + y.events.len()
                && !other(process_of(&x.detail), process_of(&y.detail))
                && !matches!(codes, (Some(p), Some(q)) if p != q)
        })
        .map(|(pair, _)| pair)
        .collect()
}

/// The detail of a group is a process or a code.
fn process_of(detail: &str) -> Option<&str> {
    let code = detail.starts_with("0x") || detail.bytes().all(|b| b.is_ascii_digit());
    (!code).then_some(detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handoff::collect;
    use crate::model::Level;

    fn start() -> DateTime<Utc> {
        "2026-03-10T10:00:00Z".parse().unwrap()
    }

    /// Entries in the order of time, as the analysis has them.
    #[derive(Default)]
    struct Log(Vec<Event>);

    impl Log {
        fn add(&mut self, provider: &str, second: i64, text: &str) -> &mut Event {
            let mut e = Event::new("evtx:system", "System.evtx", 1, text.into());
            e.component = provider.into();
            e.level = Level::Error;
            e.utc = Some(start() + Duration::seconds(second));
            self.0.push(e);
            self.0.last_mut().unwrap()
        }
        fn done(mut self) -> Vec<Event> {
            self.0.sort_by_key(|e| e.utc);
            for (i, e) in self.0.iter_mut().enumerate() {
                e.idx = i;
            }
            self.0
        }
    }

    /// Event IDs of what became one entry, and what ties it.
    fn tied(events: &[Event]) -> Vec<(Vec<String>, String)> {
        let all = collect(events, &HashSet::new(), &Around::default());
        let ids = |t: &Tied| {
            let id = |&g: &usize| all.groups[g].event_id.clone();
            t.groups.iter().map(id).collect()
        };
        let l = tie(events, &all.groups);
        l.iter().map(|t| (ids(t), t.by.clone())).collect()
    }

    const RM: &str = "Contoso-Remote";

    #[test]
    fn entries_of_one_request_are_one_entry() {
        let mut l = Log::default();
        for n in 0..4 {
            let at = n * 3600;
            l.add(RM, at, "[EventID 142] x: errorCode=2150859027")
                .activity = Some(Box::new(n as u128 + 1));
            l.add(RM, at + 20, "[EventID 161] x: cannot connect")
                .activity = Some(Box::new(n as u128 + 1));
            // at the same time, but of another request
            l.add(RM, at + 20, "[EventID 170] x: other").activity = Some(Box::new(n as u128 + 100));
        }
        let got = tied(&l.done());
        assert_eq!(got.len(), 2, "{got:?}");
        assert_eq!(got[0].0, ["142", "161"]);
        assert_eq!(got[0].1, "same activity ID");
        assert_eq!(got[1], (vec!["170".to_string()], String::new()));
    }

    #[test]
    fn an_id_that_lasts_or_is_everywhere_ties_nothing() {
        let mut l = Log::default();
        for n in 0..4 {
            for id in [142, 161] {
                let text = format!("[EventID {id}] x");
                l.add(RM, n * 3600, &text).activity = Some(Box::new(7));
            }
        }
        assert_eq!(tied(&l.done()).len(), 2);
        let mut l = Log::default();
        for id in 0..9 {
            l.add(RM, id, &format!("[EventID {id}] x")).activity = Some(Box::new(7));
        }
        assert_eq!(tied(&l.done()).len(), 9);
    }

    /// One of many entries that shares a request does not tie the groups.
    #[test]
    fn both_sides_must_agree() {
        for (a, b, together) in [(4, 3, true), (4, 2, false), (2, 4, false)] {
            let mut l = Log::default();
            for n in 0..4 {
                for (id, have) in [(142, a), (161, b)] {
                    let text = format!("[EventID {id}] x");
                    let of = if n < have { n } else { id * 10 + n };
                    l.add(RM, n * 3600, &text).activity = Some(Box::new(of as u128 + 1));
                }
            }
            assert_eq!(tied(&l.done()).len() == 1, together, "{a} {b}");
        }
        // all of the small group, but little of the large one
        let mut l = Log::default();
        for n in 0..10u128 {
            for (id, have) in [(142, 10), (161, 2)] {
                if n < have {
                    let text = format!("[EventID {id}] x");
                    l.add(RM, n as i64 * 3600, &text).activity = Some(Box::new(n + 1));
                }
            }
        }
        assert_eq!(tied(&l.done()).len(), 2);
    }

    #[test]
    fn the_same_code_within_seconds_is_one_entry() {
        let run = |gap: i64, other: &str, code: &str| {
            let mut l = Log::default();
            for n in 0..3 {
                l.add(RM, n * 600, "[EventID 1] x failed, 0x80070005");
                l.add(other, n * 600 + gap, &format!("[EventID 2] y failed{code}"));
            }
            tied(&l.done())
        };
        let one = run(5, RM, ", 0x80070005");
        assert_eq!(one.len(), 1, "{one:?}");
        assert_eq!(
            one[0].1,
            "same provider and code (0x80070005) within 5 seconds"
        );
        assert_eq!(run(6, RM, ", 0x80070005").len(), 2);
        assert_eq!(run(1, "Fabrikam", ", 0x80070005").len(), 2);
        assert_eq!(run(1, RM, ", 0x80070002").len(), 2);
        assert_eq!(run(1, RM, "").len(), 2);
    }

    /// WinRM 142 and 161 as a real log has them: no ID of the request, and only one
    /// of them names a code.
    #[test]
    fn what_is_always_right_behind_the_other_is_one_entry() {
        let run = |times: i64, gap: i64, second: &str, change: &dyn Fn(&mut Event, i64)| {
            let mut l = Log::default();
            for n in 0..times {
                for (k, text) in ["[EventID 161] x: cannot connect", second]
                    .iter()
                    .enumerate()
                {
                    let e = l.add(RM, n * 600 + k as i64 * gap, text);
                    e.line = (n * 10) as usize + k + 1;
                    if k == 1 {
                        change(e, n);
                    }
                }
            }
            tied(&l.done())
        };
        let code = "[EventID 142] x: errorCode=2150858770";
        let as_is = |_: &mut Event, _: i64| {};
        let one = run(3, 1, code, &as_is);
        assert_eq!(one.len(), 1, "{one:?}");
        assert_eq!(one[0].1, "same provider, always one right behind the other");
        // too few, too late, once with a record between them, once alone in another file
        assert_eq!(run(2, 1, code, &as_is).len(), 2);
        assert_eq!(run(3, 2, code, &as_is).len(), 2);
        assert_eq!(
            run(4, 1, code, &|e, n| e.line += usize::from(n == 3)).len(),
            2
        );
        let other = |e: &mut Event, n: i64| {
            if n == 3 {
                e.file = "Other.evtx".into();
            }
        };
        assert_eq!(run(4, 1, code, &other).len(), 2);
        // another provider
        assert_eq!(
            run(3, 1, code, &|e, _| e.component = "Fabrikam".into()).len(),
            2
        );
        // the same event ID, there all the time
        let same = "[EventID 161] x failed, 0x80070005";
        assert_eq!(run(3, 1, same, &as_is).len(), 2);
        let flood = FLOOD as i64;
        assert_eq!(run(flood - 1, 1, code, &as_is).len(), 1);
        assert_eq!(run(flood, 1, code, &as_is).len(), 2);
        // two codes are two errors
        let mut l = Log::default();
        for n in 0..3 {
            for (k, code) in ["0x80070005", "0x80070002"].iter().enumerate() {
                let text = format!("[EventID {}] x failed, {code}", k + 1);
                l.add(RM, n * 600, &text).line = (n * 10) as usize + k + 1;
            }
        }
        assert_eq!(tied(&l.done()).len(), 2);
    }

    /// Two processes with the same error at the same time are two things.
    #[test]
    fn different_processes_stay_apart() {
        let mut l = Log::default();
        for n in 0..3 {
            for (id, p) in [(1, "a.exe"), (2, "b.exe")] {
                let text = format!("[EventID {id}] x ProcessName: {p}; code 0x80070005");
                l.add(RM, n * 600, &text).line = (n * 10 + id) as usize;
            }
        }
        assert_eq!(tied(&l.done()).len(), 2);
    }

    const DAY: i64 = 24 * 3600;
    const NOISE: &str = "[EventID 610] x: no reader";

    /// What the tests vary; the event log reaches from the start to the end.
    struct Case {
        events: Vec<Event>,
        around: Around,
        open: Vec<Open>,
        logs: Vec<(String, DateTime<Utc>, DateTime<Utc>)>,
    }

    impl Case {
        /// A package that ends after so many days.
        fn new(days: i64, log: Log) -> Case {
            let end = start() + Duration::days(days);
            Case {
                events: log.done(),
                around: Around {
                    end: Some(end),
                    ..Default::default()
                },
                open: Vec::new(),
                logs: vec![("evtx:system".into(), start(), end)],
            }
        }
        /// An app that failed.
        fn failed(mut self, name: &str) -> Case {
            let key = name.to_lowercase();
            self.around.failed.insert(key, name.into());
            self
        }
        fn open(mut self, rule: &str, provider: &str, about: Option<&str>) -> Case {
            self.open.push(Open {
                rule: rule.into(),
                title: format!("Title of {rule}"),
                about: about.map(String::from),
                providers: [provider.to_string()].into(),
                ..Default::default()
            });
            self
        }
        fn run_with(&self, shown: &[usize], from: Option<DateTime<Utc>>) -> Investigate {
            let all = collect(&self.events, &HashSet::new(), &self.around);
            let input = Input {
                events: &self.events,
                groups: &all.groups,
                end: self.around.end,
                logs: &self.logs,
                from,
                open: self.open.clone(),
                shown: shown.iter().copied().collect(),
            };
            choose(&input, true, &|s| s.replace("Kim", "<user-1>"))
        }
        fn run(&self) -> Investigate {
            self.run_with(&[], None)
        }
        fn titles(&self) -> Vec<String> {
            self.run().entries.into_iter().map(|e| e.title).collect()
        }
    }

    /// `n` entries, evenly from `from` to `to` (seconds).
    fn many(l: &mut Log, provider: &str, n: i64, from: i64, to: i64, text: &str) {
        for i in 0..n {
            l.add(provider, from + (to - from) * i / (n - 1).max(1), text);
        }
    }

    #[test]
    fn the_embedded_file_is_valid_and_names_real_rules() {
        let rules = crate::rules::load(None).unwrap();
        for r in known().parts.iter().flat_map(|p| &p.rules) {
            assert!(rules.iter().any(|x| x.def.id == *r), "{r}");
        }
        assert!(known().reporters.is_match("MsiInstaller"));
    }

    /// The number alone is no reason, whether it goes on until the end or not.
    #[test]
    fn a_flood_is_not_in_the_group() {
        for to in [5 * DAY, 10 * DAY] {
            let mut l = Log::default();
            many(&mut l, "Contoso-Card", 16_000, 0, to, NOISE);
            assert_eq!(Case::new(10, l).run(), Investigate::default(), "{to}");
        }
        // the limit counts the last day only
        for (n, there) in [(99, true), (100, false)] {
            let mut l = Log::default();
            many(&mut l, "Contoso-Card", 16_000, 0, 5 * DAY, NOISE);
            many(&mut l, "Contoso-Card", n, 9 * DAY, 10 * DAY, NOISE);
            assert_eq!(Case::new(10, l).run().entries.len() == 1, there, "{n}");
        }
    }

    /// It does not count as the first of its event ID either: the one that is no
    /// flood keeps its place.
    #[test]
    fn a_flood_takes_no_place_from_its_event_id() {
        let mut l = Log::default();
        let (from, to) = (9 * DAY, 10 * DAY);
        let flood = "[EventID 7] x 0x80041001: Contoso Reader";
        many(&mut l, "Contoso-Card", 200, from, to, flood);
        many(
            &mut l,
            "Contoso-Card",
            3,
            from,
            to,
            "[EventID 7] x 0x80041002",
        );
        many(&mut l, "Contoso-Disk", 3, DAY, to, "[EventID 9] x");
        let c = Case::new(10, l).failed("Contoso Reader");
        assert_eq!(
            c.titles(),
            [
                "Contoso-Card event 7",
                "Contoso-Disk event 9",
                "Contoso-Card event 7"
            ]
        );
        assert_eq!(c.run().entries[2].count, 200);
    }

    /// With a second reason it is there, but never in front of the others.
    #[test]
    fn a_flood_does_not_lead() {
        let mut l = Log::default();
        many(
            &mut l,
            "Contoso-Card",
            16_000,
            0,
            10 * DAY,
            "[EventID 610] x: Contoso Reader",
        );
        many(
            &mut l,
            "Contoso-Disk",
            3,
            9 * DAY,
            10 * DAY,
            "[EventID 7] x",
        );
        let c = Case::new(10, l).failed("Contoso Reader");
        assert_eq!(
            c.titles(),
            ["Contoso-Disk event 7", "Contoso-Card event 610"]
        );
        let flood = &c.run().entries[1];
        assert_eq!(
            flood.why,
            ["names Contoso Reader, which failed", "repeated"]
        );
    }

    #[test]
    fn what_has_one_sign_only_is_not_in_the_group() {
        // a single entry at the end, even of what failed
        let mut l = Log::default();
        l.add("A", 10 * DAY, "[EventID 1] Contoso Reader");
        assert!(Case::new(10, l)
            .failed("Contoso Reader")
            .titles()
            .is_empty());
        // over long before the end
        let mut l = Log::default();
        many(&mut l, "A", 20, 0, 8 * DAY, "[EventID 1] x");
        assert!(Case::new(10, l).titles().is_empty());
        // three lines at once are no repetition
        let mut l = Log::default();
        many(&mut l, "A", 3, 10 * DAY - 5, 10 * DAY - 3, "[EventID 1] x");
        assert!(Case::new(10, l).titles().is_empty());
        // two are none, either
        let mut l = Log::default();
        many(&mut l, "A", 2, 9 * DAY, 10 * DAY, "[EventID 1] x");
        assert!(Case::new(10, l).titles().is_empty());
    }

    #[test]
    fn still_active_is_the_last_day() {
        for (last, there) in [(9 * DAY, true), (9 * DAY - 1, false)] {
            let mut l = Log::default();
            many(&mut l, "A", 3, 0, last, "[EventID 1] x");
            assert_eq!(Case::new(10, l).titles().len() == 1, there, "{last}");
        }
    }

    /// The finding about the app an error names says nothing new; the one about
    /// another thing does.
    #[test]
    fn two_signs_of_the_same_thing_are_one() {
        let of = |n: i64, about: &str| {
            let mut l = Log::default();
            many(&mut l, "A", n, 0, DAY, "[EventID 1] Contoso Reader");
            let c = Case::new(5, l).failed("Contoso Reader");
            c.open("WU-ERROR", "A", Some(about)).run().entries
        };
        assert!(of(2, "Contoso Reader").is_empty());
        let l = of(2, "Contoso Writer");
        assert_eq!(
            l[0].why,
            [
                "names Contoso Reader, which failed",
                "same provider as an entry of the finding \"Title of WU-ERROR\""
            ]
        );
        let l = of(3, "Contoso Reader");
        assert_eq!(l[0].why, ["names Contoso Reader, which failed", "repeated"]);
    }

    #[test]
    fn a_part_of_windows_that_fails() {
        let aad = "Microsoft-Windows-AAD";
        let of = |n: i64, rule: &str, provider: &str| {
            let mut l = Log::default();
            many(&mut l, provider, n, 0, DAY, "[EventID 1098] x");
            Case::new(5, l).open(rule, aad, None).run().entries
        };
        let l = of(3, "DSREG-NO-PRT", aad);
        // the finding that says so is no second connection
        assert_eq!(
            l[0].why,
            [
                "belongs to sign-in, which fails (\"Title of DSREG-NO-PRT\")",
                "repeated"
            ]
        );
        assert!(of(2, "DSREG-NO-PRT", aad).is_empty());
        // nor is the one that stands on the entries around the sign-in
        let mut l = Log::default();
        many(&mut l, aad, 2, 0, DAY, "[EventID 1098] x");
        let c = Case::new(5, l).open("DSREG-NO-PRT", aad, None);
        let c = c.open("SIGN-IN-USER", aad, None);
        assert!(c.run().entries.is_empty());
        // which does not say that the sign-in fails
        let why = of(3, "SIGN-IN-USER", aad)[0].why.join("; ");
        assert!(!why.contains("fails"), "{why}");
        assert!(of(3, "DSREG-NO-PRT", "Other").is_empty());
        // another finding: its provider only
        assert_eq!(of(3, "DISK-FULL", aad)[0].why.len(), 2);
        assert!(of(3, "DISK-FULL", aad)[0].why[0].starts_with("same provider"));
    }

    /// The service manager writes about every service.
    #[test]
    fn a_provider_that_reports_about_others_connects_nothing() {
        let of = |provider: &str, days: i64| {
            let mut l = Log::default();
            many(&mut l, provider, 5, 0, DAY, "[EventID 7031] x");
            let c = Case::new(days, l).open("DISK-FULL", provider, None);
            c.titles().len()
        };
        assert_eq!(of("Contoso-Disk", 5), 1);
        assert_eq!(of("Service Control Manager", 5), 0);
        let mdm = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";
        assert_eq!(of(mdm, 5), 0);
        assert_eq!(of("Microsoft-Windows-AppXDeployment-Server", 5), 0);
        // over for more than a week
        assert_eq!(of("Contoso-Disk", 9), 0);
    }

    #[test]
    fn a_request_a_finding_rests_on() {
        let mut l = Log::default();
        for n in 0..3 {
            l.add("A", n * 3600, "[EventID 1] x").activity = Some(Box::new(n as u128 + 1));
        }
        let mut c = Case::new(20, l).open("DISK-FULL", "B", None);
        assert!(c.titles().is_empty());
        c.open[0].activities.insert(2);
        assert_eq!(
            c.run().entries[0].why[0],
            "same activity ID as an entry of the finding \"Title of DISK-FULL\""
        );
    }

    #[test]
    fn what_a_finding_shows_already_is_left_out() {
        let mut l = Log::default();
        many(&mut l, "A", 3, 9 * DAY, 10 * DAY, "[EventID 1] x");
        let c = Case::new(10, l);
        assert_eq!(c.run_with(&[0, 1], None).entries.len(), 1);
        assert!(c.run_with(&[0, 1, 2], None).entries.is_empty());
    }

    /// The number of an error is no part of the order, the rest is counted, and
    /// the order of the files does not matter.
    #[test]
    fn five_entries_in_a_fixed_order() {
        let build = |turned: bool| {
            let mut l = Log::default();
            // the same signs: the one that began later stands first
            for (k, p) in ["A", "B", "C", "D", "E", "F", "G"].iter().enumerate() {
                let from = [1, 2, 3, 4, 5, 5, 6][k] * DAY;
                let n = [90, 9, 8, 7, 6, 50, 3][k];
                many(&mut l, p, n, from, 10 * DAY, "[EventID 1] x");
            }
            many(&mut l, "Old", 4, 0, DAY, "[EventID 1] Contoso Reader");
            if turned {
                l.0.reverse();
            }
            Case::new(10, l).failed("Contoso Reader")
        };
        let (a, b) = (build(false).run(), build(true).run());
        assert_eq!(a, b);
        let order: Vec<&str> = a.entries.iter().map(|e| &e.title[..1]).collect();
        // E and F began at the same time: by name
        assert_eq!(order, ["G", "E", "F", "D", "C"]);
        assert_eq!(a.omitted, 3);
        assert!(omitted_text(&a).starts_with("3 more errors"));
    }

    #[test]
    fn an_entry_says_what_is_known_and_what_is_not() {
        let mut l = Log::default();
        for n in 0..3 {
            let at = 7 * DAY + n * DAY;
            let mut add = |id: u32, s: i64, text: &str| {
                let text = format!("[EventID {id}] {RM}: {text}");
                l.add(RM, at + s, &text).activity = Some(Box::new(n as u128 + 1));
            };
            add(142, 0, "ProcessName=C:\\Users\\Kim\\a.exe; errorCode=5");
            add(161, 1, "x");
        }
        many(&mut l, "Plain", 3, 8 * DAY, 9 * DAY, "[EventID 9] y Kim");
        let r = Case::new(10, l).run();
        let [plain, x] = &r.entries[..] else {
            panic!("{r:?}")
        };
        assert_eq!(x.title, "Contoso-Remote event 142 (3×) + event 161 (3×)");
        assert_eq!(x.count, 6);
        assert_eq!(x.tied_by, "same activity ID");
        assert_eq!(x.first, "2026-03-17 10:00:00 UTC");
        assert_eq!(x.last, "2026-03-19 10:00:01 UTC");
        assert_eq!(x.process.as_deref(), Some("C:\\Users\\<user-1>\\a.exe"));
        assert!(x.code.as_ref().unwrap().starts_with("5 "), "{:?}", x.code);
        assert_eq!(x.per_day, Some(0.6));
        assert_eq!(x.rate, "0.6 per day in the 10.0 days its event log reaches");
        assert!(
            !x.next.iter().any(|n| n.contains("Look up")),
            "{:?}",
            x.next
        );
        assert!(plain.code.is_none() && plain.process.is_none());
        assert_eq!(plain.example, "[EventID 9] y <user-1>");
        let f = facts(plain);
        let of = |k: &str| f.iter().find(|x| x.0 == k).unwrap().1.as_str();
        assert_eq!(of("Error code"), NOT_FOUND);
        assert_eq!(of("Service or process"), NOT_FOUND);
        assert_eq!(of("Effect on the device"), "unknown");
        for e in &r.entries {
            let all: String = facts(e).iter().map(|f| f.1.to_lowercase()).collect();
            assert!(!all.contains("cause"), "{all}");
        }
    }

    /// Two findings of one part that fails are one sign.
    #[test]
    fn two_findings_of_one_part_are_one_sign() {
        let wu = "Microsoft-Windows-WindowsUpdateClient";
        let of = |second: &str| {
            let mut l = Log::default();
            many(&mut l, wu, 2, 0, DAY, "[EventID 25] x");
            let c = Case::new(5, l).open("WU-ERROR", wu, None);
            c.open(second, wu, None).titles().len()
        };
        assert_eq!(of("WU-EVENT-INSTALL-FAILED"), 0);
        assert_eq!(of("DISK-FULL"), 1);
    }

    /// A finding that does not say which app it is about can be about the one the
    /// error names.
    #[test]
    fn a_finding_about_nothing_known_is_no_second_sign() {
        let mut l = Log::default();
        many(&mut l, "A", 2, 0, DAY, "[EventID 1] Contoso Reader");
        let c = Case::new(5, l).failed("Contoso Reader");
        assert!(c.open("MSI-FAILED", "A", None).titles().is_empty());
    }

    /// The ID of a service is in entries of many requests.
    #[test]
    fn an_id_that_lasts_connects_with_no_finding() {
        let mut l = Log::default();
        for (id, second) in [(1, 0), (1, 601), (2, 0), (2, 600), (3, 5)] {
            l.add("A", second, "[EventID 1] x").activity = Some(Box::new(id));
        }
        let ids = HashSet::from([1, 2, 3, 4]);
        assert_eq!(of_one_request(&l.done(), ids), HashSet::from([2, 3, 4]));
    }

    /// 60 requests with two entries each are 60, and a second copy of the log
    /// adds none.
    #[test]
    fn the_limit_counts_operations() {
        for (n, there) in [(60, 1), (100, 0)] {
            let mut l = Log::default();
            for k in 0..n {
                for (id, s) in [(142, 0), (161, 1), (161, 1)] {
                    let at = 9 * DAY + 600 * k + s;
                    l.add(RM, at, &format!("[EventID {id}] x")).activity =
                        Some(Box::new(k as u128 + 1));
                }
            }
            assert_eq!(Case::new(10, l).titles().len(), there, "{n}");
        }
    }

    /// One event ID with many codes does not take all places.
    #[test]
    fn one_event_id_does_not_fill_the_group() {
        let mut l = Log::default();
        for k in 0..6 {
            let text = format!("[EventID 5858] x 0x8004100{k}");
            many(&mut l, "Wmi", 3, 9 * DAY + 60 * k, 10 * DAY, &text);
        }
        many(&mut l, "Disk", 3, DAY, 10 * DAY, "[EventID 7] x");
        let flood = "[EventID 5858] x Contoso Reader";
        many(&mut l, "Card", 200, 9 * DAY, 10 * DAY, flood);
        let c = Case::new(10, l).failed("Contoso Reader");
        let r = c.run();
        let t: Vec<&str> = r.entries.iter().map(|e| e.title.as_str()).collect();
        assert_eq!(t[..2], ["Wmi event 5858", "Disk event 7"]);
        assert_eq!((t.len(), r.omitted), (5, 3));
        // what comes all the time is still behind the others
        assert!(!t.contains(&"Card event 5858"), "{t:?}");
    }

    /// Cut off first, a name loses its end and is no longer found.
    #[test]
    fn the_example_is_masked_before_it_is_cut() {
        let mut l = Log::default();
        let text = format!("[EventID 1] {}Kim", "x".repeat(586));
        many(&mut l, "A", 3, 9 * DAY, 10 * DAY, &text);
        let e = Case::new(10, l).run().entries.remove(0);
        assert!(!e.example.contains("xK"), "{}", e.example);
    }

    #[test]
    fn copies_of_a_log_do_not_raise_the_rate() {
        let mut l = Log::default();
        for _ in 0..2 {
            many(&mut l, "A", 20, 0, 10 * DAY, "[EventID 1] x");
        }
        let mut c = Case::new(10, l);
        c.logs.push(c.logs[0].clone());
        let e = c.run().entries.remove(0);
        assert_eq!((e.count, e.per_day), (40, Some(2.0)));
    }

    #[test]
    fn a_code_that_is_not_known_has_to_be_looked_up() {
        for (code, known) in [("0x80070005", true), ("0x80338113", false)] {
            let mut l = Log::default();
            many(
                &mut l,
                "A",
                3,
                9 * DAY,
                10 * DAY,
                &format!("[EventID 1] x {code}"),
            );
            let e = Case::new(10, l).run().entries.remove(0);
            assert!(e.code.unwrap().starts_with(code));
            let look = e
                .next
                .iter()
                .any(|n| n.starts_with("Look up the error code"));
            assert_eq!(look, !known, "{code}");
        }
    }

    #[test]
    fn the_rate_needs_the_time_the_log_reaches() {
        let mut l = Log::default();
        many(&mut l, "A", 20, 9 * DAY, 10 * DAY, "[EventID 1] x");
        let mut c = Case::new(10, l);
        let rate = |c: &Case, from| {
            let e = c.run_with(&[], from).entries.remove(0);
            (e.rate, e.per_day)
        };
        // not 20 per day: the log reaches further than the entries
        assert_eq!(rate(&c, None).1, Some(2.0));
        // files that overlap count once, a hole between them does not count
        let at = |d: i64| start() + Duration::days(d);
        let log = |a, b| ("evtx:system".to_string(), at(a), at(b));
        c.logs = vec![log(6, 10), log(0, 1), log(5, 7)];
        assert_eq!(rate(&c, None).1, Some(3.3));
        // --last-run leaves out what was before
        assert_eq!(rate(&c, Some(at(8))).1, Some(10.0));
        let short = rate(&c, Some(at(10) - Duration::hours(6)));
        assert_eq!(short.0, "20 in the 6.0 hours its event log reaches");
        assert_eq!(short.1, None);
        c.logs[0].0 = "evtx:application".into();
        c.logs.truncate(1);
        assert_eq!(rate(&c, None), ("unknown".into(), None));
        c.logs = vec![log(0, 10)];
        c.events[0].utc = None;
        assert_eq!(rate(&c, None), ("unknown".into(), None));
    }
}
