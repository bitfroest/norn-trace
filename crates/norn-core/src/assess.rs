//! What a hit means for this package: still open, resolved later, a stored
//! state without time, or an echo that matters only next to a real failure.
//!
//! The mechanisms are generic and driven by rule fields (`resolved_by`,
//! `matters_with`, `restart`, `correlate.found`/`none`); nothing here knows a
//! provider or a code. A resolved hit is never dropped: it moves to Context
//! and names the event that resolved it.

use crate::advice::facts::Noted;
use crate::analyze::Hit;
use crate::certainty;
use crate::codes;
use crate::flows;
use crate::model::{instant_text, offset_text, Event, Flow, Severity, TzBasis};
use crate::restarts::shutdown::{self, Shutdown};
use crate::rules::Rule;
use crate::users::{self, Owner};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// Lifecycle of a finding, from the times of its hits and later successes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Standing {
    /// Seen in the last days of the package, no later success known.
    #[default]
    Active,
    /// Active and seen on several days, or back after a success.
    Recurring,
    /// Last seen well before the end of the package, no success known.
    Historical,
    /// A later event shows success for the same thing.
    Resolved,
    /// Taken from entries without a time.
    Unknown,
}

impl Standing {
    pub fn as_str(self) -> &'static str {
        match self {
            Standing::Active => "active",
            Standing::Recurring => "recurring",
            Standing::Historical => "historical",
            Standing::Resolved => "resolved",
            Standing::Unknown => "unknown",
        }
    }
    /// Counts as a problem of today.
    pub fn is_active(self) -> bool {
        matches!(self, Standing::Active | Standing::Recurring)
    }
    /// Position within one severity: what is a problem now comes first.
    pub fn order(self) -> u8 {
        match self {
            Standing::Active | Standing::Recurring => 0,
            Standing::Unknown => 1,
            Standing::Historical => 2,
            Standing::Resolved => 3,
        }
    }
}

/// How well the package supports what a finding says about the cause.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// The entries themselves name the result and its reason.
    Confirmed,
    /// The entries show the failure; the cause is the usual one.
    #[default]
    Probable,
    /// The entries carry a code or a symptom only.
    Possible,
    /// The entries cannot answer the question.
    #[serde(rename = "insufficient evidence")]
    Insufficient,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::Confirmed => "confirmed",
            Confidence::Probable => "probable",
            Confidence::Possible => "possible",
            Confidence::Insufficient => "insufficient evidence",
        }
    }
    /// Heading of the cause: only a confirmed one is called the cause.
    pub fn cause_label(self) -> &'static str {
        match self {
            Confidence::Confirmed => "Cause",
            Confidence::Probable => "Likely cause",
            _ => "Possible cause",
        }
    }
}

/// Confidence of a hit and the reason for it in one sentence.
pub fn confidence(r: &Rule, h: &Hit) -> (Confidence, String) {
    if !h.unsure.is_empty() {
        return (Confidence::Insufficient, h.unsure.clone());
    }
    let base = h.confidence.or(r.def.confidence).unwrap_or_default();
    if h.standing == Standing::Unknown && base != Confidence::Insufficient {
        return (
            Confidence::Possible,
            "The entries carry no time; whether this still applies cannot be told.".into(),
        );
    }
    let why = match base {
        Confidence::Confirmed => "The entries themselves name the result and its reason.",
        // a cause confirmed by an entry can stand above it: it is not what is meant
        Confidence::Probable if r.def.observation.is_some() => {
            "The entries show what happened; the interpretation given is the usual one, not proven by this package."
        }
        Confidence::Probable => {
            "The entries show what happened; the cause given is the usual one, not proven by this package."
        }
        Confidence::Possible => {
            "The entries carry an error code or a symptom; they do not show what it led to."
        }
        Confidence::Insufficient => "The entries cannot answer this question.",
    };
    (base, why.into())
}

/// The same with the gaps that concern the finding: one level lower, never
/// below possible. What the entries themselves prove stays confirmed.
pub fn with_gaps(rated: (Confidence, String), gaps: &[String]) -> (Confidence, String) {
    let (base, why) = rated;
    if gaps.is_empty() {
        return (base, why);
    }
    let gaps = gaps.join("; ");
    match base {
        Confidence::Confirmed | Confidence::Insufficient => (base, why),
        Confidence::Probable => (
            Confidence::Possible,
            format!("{why} Rated one level lower, a source is not complete: {gaps}."),
        ),
        Confidence::Possible => (
            base,
            format!("{why} Also, a source is not complete: {gaps}."),
        ),
    }
}

/// Last seen longer than this before the end of the package: historical.
pub const HISTORICAL_DAYS: i64 = 7;

/// Whether something last seen at `last` is too old to be a problem of today.
pub fn is_historical(last: DateTime<Utc>, end: DateTime<Utc>) -> bool {
    end - last > chrono::Duration::days(HISTORICAL_DAYS)
}

/// Active, recurring, historical or unknown, from the times something was seen
/// without a later success and the end of the package.
pub fn standing_of(times: &[DateTime<Utc>], end: Option<DateTime<Utc>>) -> Standing {
    let (Some(last), Some(end)) = (times.iter().max(), end) else {
        return Standing::Unknown;
    };
    let days: BTreeSet<_> = times.iter().map(|t| t.date_naive()).collect();
    match () {
        _ if is_historical(*last, end) => Standing::Historical,
        _ if days.len() > 1 => Standing::Recurring,
        _ => Standing::Active,
    }
}

/// The standing of a hit that is not resolved.
fn lifecycle(events: &[Event], end: Option<DateTime<Utc>>, h: &mut Hit) {
    if h.standing != Standing::Active || h.events.is_empty() {
        return;
    }
    let times: Vec<DateTime<Utc>> = h.events.iter().filter_map(|&i| events[i].utc).collect();
    h.standing = standing_of(&times, end);
}

/// System starts and the part of the time the System event log covers.
#[derive(Default)]
pub struct Boots {
    pub starts: Vec<DateTime<Utc>>,
    /// The clean shutdowns whose begin and end are in the log.
    pub down: Vec<Shutdown>,
    pub log: Option<(DateTime<Utc>, DateTime<Utc>)>,
}

/// Start of Windows: Kernel-General 12, event log service 6005.
pub fn boot_marker(e: &Event) -> bool {
    e.source.starts_with("evtx:")
        && (e.component.contains("Kernel-General") && e.thread == "12"
            || e.component.contains("EventLog") && (e.thread == "6005" || e.thread == "6008")
            || e.component.contains("Kernel-Power") && e.thread == "41")
}

impl Boots {
    pub fn of(events: &[Event]) -> Boots {
        Boots::on(events, None)
    }
    /// Each device by itself: that one was restarted says nothing about another.
    pub fn each(events: &[Event]) -> BTreeMap<u32, Boots> {
        let system = events.iter().filter(|e| e.source.starts_with("evtx:"));
        let devices: BTreeSet<u32> = system.map(|e| e.device).collect();
        let on = |d| (d, Boots::on(events, Some(d)));
        devices.into_iter().map(on).collect()
    }
    fn on(events: &[Event], device: Option<u32>) -> Boots {
        let here = |e: &&Event| device.is_none_or(|d| d == e.device);
        let mut starts: Vec<DateTime<Utc>> = events
            .iter()
            .filter(here)
            .filter(|e| boot_marker(e))
            .filter_map(|e| e.utc)
            .collect();
        starts.sort();
        let sys = || {
            events
                .iter()
                .filter(here)
                .filter(|e| e.source.starts_with("evtx:system"))
                .filter_map(|e| e.utc)
        };
        Boots {
            starts,
            down: (shutdown::starts_on(events, device).iter())
                .filter_map(|s| s.shutdown)
                .collect(),
            log: sys().min().zip(sys().max()),
        }
    }
    pub fn next(&self, t: DateTime<Utc>) -> Option<DateTime<Utc>> {
        let i = self.starts.partition_point(|b| *b <= t);
        self.starts.get(i).copied()
    }
    /// The System log covers `t`, so a missing start afterwards means none.
    pub fn covers(&self, t: DateTime<Utc>) -> bool {
        self.log.is_some_and(|(a, b)| a <= t && t <= b)
    }
}

/// A time of the System event log, which states UTC, in the zone in which the
/// report shows the time of `e`.
fn at(t: DateTime<Utc>, e: &Event) -> String {
    match e.offset_min {
        Some(off) if e.tz != TzBasis::Unknown => {
            instant_text(t + chrono::Duration::minutes(off.into()), &offset_text(off))
        }
        _ => instant_text(t, "UTC"),
    }
}

fn s(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

/// First capture group that took part in the match (the whole match without
/// groups), lower case.
pub(crate) fn key_of(re: &Regex, text: &str) -> Option<String> {
    let c = re.captures(text)?;
    let m = c.iter().skip(1).flatten().next().or_else(|| c.get(0))?;
    Some(m.as_str().trim().to_lowercase())
}

/// A device and what a success names on it.
pub(crate) type Key = (u32, String);

/// Success events of one `resolved_by`: by key, or by file.
#[derive(Default)]
struct Successes {
    by_key: HashMap<Key, Vec<usize>>,
    by_file: HashMap<(u32, String), Vec<usize>>,
    /// The last one of each file and clock, by key: whether a later success is certain
    /// is told by these alone.
    ends: HashMap<Key, Vec<usize>>,
}

fn successes(r: &Rule, events: &[Event]) -> Successes {
    let mut out = Successes::default();
    let Some(d) = &r.def.resolved_by else {
        return out;
    };
    for e in events {
        if let (Some(re), Some(key)) = (&r.success_re, &r.success_key_re) {
            if re.is_match(&e.message) {
                if let Some(k) = key_of(key, &e.message) {
                    out.by_key.entry((e.device, k)).or_default().push(e.idx);
                }
            }
        } else if let (Some(re), None) = (&r.success_re, &d.key) {
            if re.is_match(&e.message) {
                let key = (e.device, String::new());
                out.by_key.entry(key).or_default().push(e.idx);
            }
        }
        if let Some(re) = &r.success_file_re {
            if re.is_match(&e.message) {
                let file = (e.device, e.file.clone());
                out.by_file.entry(file).or_default().push(e.idx);
            }
        }
    }
    for (key, all) in &out.by_key {
        let mut last: BTreeMap<(&str, bool), usize> = BTreeMap::new();
        for &x in all.iter().filter(|&&x| events[x].utc.is_some()) {
            let of = (events[x].file.as_str(), events[x].tz == TzBasis::Unknown);
            let l = last.entry(of).or_insert(x);
            if (events[x].utc, x) > (events[*l].utc, *l) {
                *l = x;
            }
        }
        out.ends.insert(key.clone(), last.into_values().collect());
    }
    out
}

/// The event that shows success after hit `i`, with the words for the note.
fn resolution(
    r: &Rule,
    events: &[Event],
    flow: Option<&Flow>,
    ok: &Successes,
    local_only: bool,
    i: usize,
) -> Option<(usize, String)> {
    let d = r.def.resolved_by.as_ref()?;
    let e = events.get(i)?;
    if d.app {
        if let Some(f) = flow.and_then(|f| f.on(e.device)) {
            if let Some(st) = flows::success_after(f, i, e.utc) {
                return Some((
                    st.event,
                    format!(
                        "the app log shows \"{}\" at {}",
                        flows::step_text(st),
                        events[st.event].time_text(local_only).unwrap_or_default()
                    ),
                ));
            }
        }
    }
    let t = e.utc;
    let later = |x: &&usize| match (t, events[**x].utc) {
        (Some(a), Some(b)) => (b, **x) > (a, i),
        _ => false,
    };
    if let Some(x) = success_key(r, e)
        .and_then(|k| ok.by_key.get(&k))
        .and_then(|v| v.iter().find(later))
    {
        return Some((
            *x,
            format!(
                "success for the same item at {}",
                events[*x].time_text(local_only).unwrap_or_default()
            ),
        ));
    }
    // the file's own result: by line, it may have no time
    ok.by_file
        .get(&(e.device, e.file.clone()))
        .and_then(|v| v.iter().find(|x| events[**x].line > e.line))
        .map(|x| (*x, "the same log ends with success".to_string()))
}

/// What a success has to name to be one of this line.
fn success_key(r: &Rule, e: &Event) -> Option<Key> {
    let name = match &r.success_key_re {
        Some(k) => key_of(k, &e.message)?,
        None => String::new(),
    };
    Some((e.device, name))
}

/// The successes of the same thing as line `i` that carry a time, out of `by`: all
/// of them or the last ones.
fn same_successes<'a>(
    r: &Rule,
    events: &'a [Event],
    flow: Option<&Flow>,
    by: &'a HashMap<Key, Vec<usize>>,
    i: usize,
) -> impl Iterator<Item = usize> + 'a {
    let key = success_key(r, &events[i]);
    let by_key = key.and_then(|k| by.get(&k)).into_iter().flatten();
    let app = r.def.resolved_by.as_ref().is_some_and(|d| d.app);
    let own = flow.filter(|_| app).and_then(|f| f.on(events[i].device));
    let of_app = own.and_then(|f| flows::last_success(users::view(f, i)));
    (by_key.copied())
        .chain(of_app.map(|s| s.event))
        .filter(|&x| events[x].utc.is_some())
}

/// Judge every hit; may split one into an open and a resolved part.
/// `local_only`: no source states a time zone (see [`Event::zone`]).
pub fn assess(
    rules: &[Rule],
    events: &[Event],
    flows: &[Flow],
    end: Option<DateTime<Utc>>,
    local_only: bool,
    outputs: &[(u32, &Noted)],
    hits: &mut Vec<Hit>,
) {
    let by_id: HashMap<&str, &Flow> = flows.iter().map(|f| (f.id.as_str(), f)).collect();
    let boots = Boots::each(events);
    let mut extra: Vec<Hit> = Vec::new();
    for h in hits.iter_mut() {
        let r = &rules[h.rule];
        if r.def.resolved_by.is_some() {
            if let Some(resolved) = split_resolved(r, events, &by_id, local_only, h) {
                extra.push(resolved);
            }
        }
        if r.def.restart {
            restart_note(events, &boots, local_only, h);
        }
        if h.standing == Standing::Active
            && !h.events.is_empty()
            && h.events.iter().all(|&i| events[i].source == "registry")
        {
            h.standing = Standing::Unknown;
            if h.severity(rules) == Severity::Blocker {
                h.rated = Some(Severity::Warning);
            }
            push_note(h, "The registry keeps the last reported result without a time: it does not show when this happened or whether it still applies.");
        }
    }
    hits.extend(extra);
    let facts = network_facts(events, outputs);
    for h in hits.iter_mut().filter(|h| rules[h.rule].def.network) {
        let mut on: BTreeSet<u32> = h.events.iter().map(|&i| events[i].device).collect();
        if on.is_empty() {
            on.extend(facts.keys());
        }
        let own: BTreeSet<&str> = (on.iter())
            .map(|d| facts.get(d).map_or("", String::as_str))
            .collect();
        // where the devices of the finding differ it does not say whose they are
        match own.into_iter().collect::<Vec<_>>()[..] {
            [""] | [] => {}
            [one] => push_note(h, &format!("Network settings in this package: {one}.")),
            _ => push_note(
                h,
                "The devices of this finding do not have the same network settings.",
            ),
        }
    }
    needs(rules, events, hits);
    echoes(rules, events, hits);
    // last: an echo gets a note of its own
    let down = boots.iter().map(|(d, b)| (*d, &b.down[..])).collect();
    shutdown::note(rules, events, &down, &at, hits);
    for h in hits.iter_mut() {
        lifecycle(events, end, h);
    }
}

/// Proxy settings the package itself shows (agent logs, output of netsh: `outputs`
/// has the one whose lines are no entries), by device.
fn network_facts(events: &[Event], outputs: &[(u32, &Noted)]) -> BTreeMap<u32, String> {
    static R: OnceLock<[Regex; 3]> = OnceLock::new();
    let [direct, server, pac] = R.get_or_init(|| {
        [
            Regex::new(r"(?i)Direct access \(no proxy server\)").unwrap(),
            Regex::new(r"(?i)Proxy Server\(s\)\s*:\s*(\S+)").unwrap(),
            Regex::new(r"(?i)autoconfiguration url\s*[=:]\s*(https?://\S+)").unwrap(),
        ]
    });
    // WinHTTP and the script of each device
    let mut found: BTreeMap<u32, [Option<String>; 2]> = BTreeMap::new();
    for e in events {
        if e.source.starts_with("evtx:") || e.source.starts_with("etl:") {
            continue;
        }
        if let Some(c) = server.captures(&e.message) {
            found.entry(e.device).or_default()[0] = Some(format!("WinHTTP proxy {}", &c[1]));
        } else if direct.is_match(&e.message) {
            found.entry(e.device).or_default()[0] = Some("WinHTTP without proxy".to_string());
        }
        if let Some(c) = pac.captures(&e.message) {
            let url = c[1].trim_end_matches([',', ';', '.', ']']);
            found.entry(e.device).or_default()[1] = Some(format!("proxy script {url}"));
        }
    }
    for (device, x) in outputs {
        let Some(proxy) = x.winhttp() else { continue };
        let winhttp = &mut found.entry(*device).or_default()[0];
        winhttp.get_or_insert_with(|| match proxy {
            Some(proxy) => format!("WinHTTP proxy {proxy}"),
            None => "WinHTTP without proxy".to_string(),
        });
    }
    let text = |x: [Option<String>; 2]| x.into_iter().flatten().collect::<Vec<_>>().join(", ");
    found.into_iter().map(|(d, x)| (d, text(x))).collect()
}

/// `needs`: the severity of the rule holds only near a hit of the named
/// rules, which show that the whole operation failed.
fn needs(rules: &[Rule], events: &[Event], hits: &mut [Hit]) {
    let times = |h: &Hit| -> Vec<(usize, DateTime<Utc>)> {
        let timed = |&i: &usize| Some((i, events[i].utc?));
        h.events.iter().filter_map(timed).collect()
    };
    for k in 0..hits.len() {
        let Some(n) = &rules[hits[k].rule].def.needs else {
            continue;
        };
        // on the same device
        let own = times(&hits[k]);
        let devices: BTreeSet<u32> = own.iter().map(|t| events[t.0].device).collect();
        let failed: Vec<(usize, DateTime<Utc>)> = hits
            .iter()
            .filter(|h| {
                n.rules.contains(&rules[h.rule].def.id) && h.severity(rules) <= Severity::Warning
            })
            .flat_map(times)
            .filter(|f| devices.contains(&events[f.0].device))
            .collect();
        let same = |x: &(&(usize, _), &(usize, _))| {
            devices.len() == 1 || events[x.0 .0].device == events[x.1 .0].device
        };
        let all = || (own.iter().flat_map(|t| failed.iter().map(move |f| (t, f)))).filter(same);
        let pair = |(t, f): (&(usize, _), &(usize, _))| (t.0, f.0);
        let near = || {
            all()
                .filter(|(t, f)| (f.1 - t.1).num_minutes().abs() <= n.within)
                .map(pair)
        };
        // thousands of lines on both sides are millions of pairs: they are never held
        let open = |p: &(usize, usize)| certainty::open_order(&events[p.0], &events[p.1]);
        let closest = |p: &(usize, usize)| certainty::apart(events, *p);
        if near().next().is_none() {
            let others = all().map(pair).filter(open).min_by_key(closest);
            certainty::doubt(events, &mut hits[k], others.as_slice());
            hits[k].rated = Some(Severity::Context);
            push_note(&mut hits[k], &n.without);
        } else if near().all(|p| open(&p)) {
            let near = near().min_by_key(closest);
            certainty::rest_on(events, &mut hits[k], near.as_slice());
        }
    }
}

pub(crate) fn push_note(h: &mut Hit, text: &str) {
    if !h.note.is_empty() {
        h.note.push(' ');
    }
    h.note.push_str(text);
}

/// A failed installation that is over although the app failed again: every hit is
/// from before the last success. What came after it is judged on its own.
fn earlier_failure(
    r: &Rule,
    events: &[Event],
    flow: Option<&Flow>,
    local_only: bool,
    h: &Hit,
) -> Option<(usize, String)> {
    let app = r.def.resolved_by.as_ref().is_some_and(|d| d.app);
    if !app || r.def.installation.is_none() {
        return None;
    }
    let flow = flow?;
    let mut goods: BTreeMap<(u32, Owner), Option<usize>> = BTreeMap::new();
    for &i in &h.events {
        let device = events[i].device;
        let own = flow.on(device)?;
        let of = users::of_line(own, i);
        let good = *(goods.entry((device, of))).or_insert_with(|| flows::last_time_good(own, of));
        let (e, g) = (&events[i], &events[good?]);
        // at the same moment only the order in one file says what came first
        let before = e.utc? < g.utc? || e.utc == g.utc && e.file == g.file && i < good?;
        if !before {
            return None;
        }
    }
    let good = goods.into_values().flatten().max()?;
    let at = events[good].time_text(local_only).unwrap_or_default();
    let words = format!(
        "the app was installed or found at {at}; what came after that is judged on its own"
    );
    Some((good, words))
}

fn split_resolved(
    r: &Rule,
    events: &[Event],
    by_id: &HashMap<&str, &Flow>,
    local_only: bool,
    h: &mut Hit,
) -> Option<Hit> {
    let flow = h.subject.as_deref().and_then(|x| by_id.get(x)).copied();
    let ok = successes(r, events);
    let none_at_all = flow.is_none() && ok.by_key.is_empty() && ok.by_file.is_empty();
    let app = r.def.resolved_by.as_ref().is_some_and(|d| d.app);
    let mut good: Vec<usize> = Vec::new();
    // whose the lines are: each user has a last success of its own, on each device
    let mut owners: BTreeMap<(u32, Owner), Vec<usize>> = BTreeMap::new();
    let on = |i: usize| flow.and_then(|f| f.on(events[i].device));
    for &i in &h.events {
        let of = on(i).map_or(Owner::Unknown, |f| users::of_line(f, i));
        owners.entry((events[i].device, of)).or_default().push(i);
    }
    if app {
        let last = |l: &Vec<usize>| flows::last_success(users::view(on(l[0])?, l[0]));
        good.extend(owners.values().filter_map(last).map(|s| s.event));
    }
    let keys: BTreeSet<Key> = (h.events.iter())
        .filter_map(|&i| success_key(r, &events[i]))
        .collect();
    good.extend(keys.iter().filter_map(|k| ok.by_key.get(k)).flatten());
    h.last_success = good
        .into_iter()
        .filter(|&i| events[i].utc.is_some())
        .max_by_key(|&i| events[i].utc);
    // hits of a detector carry several events per case; the last one decides
    // (a failed MSI action is one line, each a case of its own)
    let per_case = r.is_detector() && r.def.detector.as_deref() != Some(crate::msi::NEWER_VERSION);
    // the line that decides, with the lines it decides for
    let judge: Vec<(usize, Vec<usize>)> = if per_case {
        let last = |l: Vec<usize>| Some((*l.iter().max()?, l));
        owners.into_values().filter_map(last).collect()
    } else {
        h.events.iter().map(|&i| (i, vec![i])).collect()
    };
    let lines = if per_case {
        (h.events.len() / h.count.max(1)).max(1)
    } else {
        1
    };
    let mut open = Vec::new();
    let mut done = Vec::new();
    let mut proof: Option<(usize, String)> = None;
    let earlier = earlier_failure(r, events, flow, local_only, h);
    let later = |i: usize, x: usize| (events[x].utc, x) > (events[i].utc, i);
    for (i, all) in judge {
        match resolution(r, events, flow, &ok, local_only, i).or_else(|| earlier.clone()) {
            Some(p) => {
                if certainty::open_order(&events[i], &events[p.0]) {
                    let settled = same_successes(r, events, flow, &ok.ends, i)
                        .any(|x| later(i, x) && !certainty::open_order(&events[i], &events[x]));
                    if !settled {
                        certainty::doubt(events, h, &[(i, p.0)]);
                    }
                }
                done.extend(all);
                if proof
                    .as_ref()
                    .is_none_or(|q| events[p.0].utc >= events[q.0].utc)
                {
                    proof = Some(p);
                }
            }
            None => open.extend(all),
        }
    }
    // no later success: one that seems to be earlier could be it, unless a failure of
    // the same thing on another clock is certainly behind all of them
    if let Some(&i) = open.iter().max_by_key(|&&i| events[i].utc) {
        let pairs = |i: usize| -> Vec<(usize, usize)> {
            same_successes(r, events, flow, &ok.by_key, i)
                .filter(|&x| !later(i, x))
                .map(|x| (i, x))
                .collect()
        };
        let unsure = |p: &(usize, usize)| certainty::open_order(&events[p.0], &events[p.1]);
        let own = pairs(i);
        if own.iter().any(unsure) {
            let (zone, key) = (events[i].tz == TzBasis::Unknown, success_key(r, &events[i]));
            let other = open.iter().copied().filter(|&k| {
                let e = &events[k];
                e.utc.is_some() && (e.tz == TzBasis::Unknown) != zone && success_key(r, e) == key
            });
            let last = other.max_by_key(|&k| events[k].utc);
            if last.is_none_or(|k| pairs(k).iter().any(unsure)) {
                certainty::doubt(events, h, &own);
            }
        }
    }
    let last = |v: &[usize]| v.iter().filter_map(|&i| events[i].utc).max();
    let seen = |v: &[usize]| {
        let e = v.iter().map(|&i| &events[i]).max_by_key(|e| e.utc)?;
        e.time_text(local_only)
    };
    let Some((ev, words)) = proof else {
        if let Some(t) = seen(&h.events) {
            push_note(
                h,
                &if none_at_all {
                    format!("Last seen {t}. The package records no success of this kind at all, so whether it was solved later cannot be told.")
                } else {
                    format!("Open: no later success in this package (last seen {t}).")
                },
            );
        }
        return None;
    };
    let mark = |h: &mut Hit| {
        h.standing = Standing::Resolved;
        h.rated = Some(h.rated.unwrap_or(r.def.severity).max(Severity::Context));
        let undated = h.events.iter().all(|&i| events[i].utc.is_none());
        push_note(
            h,
            &if undated {
                format!("Not current: the stored state carries no time, and {words}.")
            } else {
                format!("Resolved: {words}.")
            },
        );
        if !h.events.contains(&ev) {
            h.proof = Some(ev);
        }
    };
    if open.is_empty() {
        mark(h);
        return None;
    }
    let mut old = h.clone();
    old.events = done;
    old.count = old.events.len().div_ceil(lines);
    mark(&mut old);
    let n = old.count;
    h.events = open;
    h.count = h.events.len().div_ceil(lines);
    let t = seen(&h.events).unwrap_or_else(|| "?".into());
    let back = match (last(&h.events), last(&old.events)) {
        (Some(a), Some(b)) => a > b,
        _ => false,
    };
    push_note(
        h,
        &format!("Open: no later success for these in this package (last seen {t}). {n} more hit{} {} resolved later (see Context).{}",
            s(n),
            if n == 1 { "was" } else { "were" },
            if back { " It came back after a success." } else { "" }
        ),
    );
    Some(old)
}

/// Did the restart that was asked for happen?
fn restart_note(events: &[Event], boots: &BTreeMap<u32, Boots>, local_only: bool, h: &mut Hit) {
    let asked = h.events.iter().map(|&i| &events[i]).max_by_key(|e| e.utc);
    let Some((e, t)) = asked.and_then(|e| Some((e, e.utc?))) else {
        return;
    };
    let none = Boots::default();
    let boots = boots.get(&e.device).unwrap_or(&none);
    let text = match boots.next(t) {
        Some(b) => format!(
            "The restart took place: Windows started at {} ({} after the request).",
            at(b, e),
            span(b - t)
        ),
        None if boots.covers(t) => format!(
            "No restart after {} in the System event log: it is still pending.",
            e.time_text(local_only).unwrap_or_default()
        ),
        None => "Whether the restart took place cannot be told: the System event log of that time is not in the package.".into(),
    };
    push_note(h, &text);
    let starts = (events.iter()).filter(|x| x.device == e.device && boot_marker(x));
    let (after, before): (Vec<&Event>, Vec<&Event>) =
        (starts.filter(|x| x.utc.is_some())).partition(|x| x.utc > Some(t));
    let pairs = |l: Vec<&Event>| l.iter().map(|x| (e.idx, x.idx)).collect::<Vec<_>>();
    match after.is_empty() {
        false => certainty::rest_on(events, h, &pairs(after)),
        true if boots.covers(t) => certainty::doubt(events, h, &pairs(before)),
        true => {}
    }
}

fn span(d: chrono::Duration) -> String {
    let m = d.num_minutes();
    if m < 1 {
        format!("{} s", d.num_seconds())
    } else if m < 120 {
        format!("{m} min")
    } else if m < 48 * 60 {
        format!("{} h", m / 60)
    } else {
        format!("{} days", m / (24 * 60))
    }
}

/// `matters_with`: internal messages count only when a real failure of the
/// named rules carries the same code; the others are noise.
fn echoes(rules: &[Rule], events: &[Event], hits: &mut Vec<Hit>) {
    let codes_of = |i: usize| codes::extract_codes(&events[i].message);
    let mut extra = Vec::new();
    for k in 0..hits.len() {
        let def = &rules[hits[k].rule].def;
        if def.matters_with.is_empty() {
            continue;
        }
        // device and code -> rule that failed with it
        let mut failed: HashMap<(u32, u32), &str> = HashMap::new();
        for h in hits.iter() {
            let id = rules[h.rule].def.id.as_str();
            if def.matters_with.iter().any(|m| m == id) {
                for &i in &h.events {
                    for c in codes_of(i) {
                        failed.entry((events[i].device, c)).or_insert(id);
                    }
                }
            }
        }
        let (mut same, mut rest) = (Vec::new(), Vec::new());
        let mut shared: BTreeSet<(u32, &str)> = BTreeSet::new();
        for &i in &hits[k].events {
            let on = events[i].device;
            let c: Vec<u32> = codes_of(i)
                .into_iter()
                .filter(|c| failed.contains_key(&(on, *c)))
                .collect();
            if c.is_empty() {
                rest.push(i);
            } else {
                shared.extend(c.iter().map(|c| (*c, failed[&(on, *c)])));
                same.push(i);
            }
        }
        let what = if def.matters_with_text.is_empty() {
            "failure"
        } else {
            def.matters_with_text.as_str()
        };
        let noise = |h: &mut Hit| {
            h.rated = Some(Severity::Noise);
            h.note = format!("Nothing to do: no {what} with these codes in this package.");
        };
        if same.is_empty() {
            noise(&mut hits[k]);
            continue;
        }
        let list: Vec<String> = shared
            .iter()
            .take(6)
            .map(|(c, id)| format!("0x{c:08X} (see {id})"))
            .collect();
        let mut echo = hits[k].clone();
        echo.note = format!(
            "The same code also stands in a {what}: {}. Look at that finding first; these lines alone need nothing.",
            list.join(", ")
        );
        echo.events = same;
        echo.count = echo.events.len();
        if rest.is_empty() {
            hits[k] = echo;
        } else {
            hits[k].events = rest;
            hits[k].count = hits[k].events.len();
            noise(&mut hits[k]);
            extra.push(echo);
        }
    }
    hits.extend(extra);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::judged;
    use crate::parse::{cmtrace, dsreg};

    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const UPD: &str = "00000000-0000-0000-0000-000000000001";

    fn at(source: &str, component: &str, id: &str, day: u32, hm: (u32, u32), msg: &str) -> Event {
        let mut e = Event::new(source, "x.log", 0, msg.into());
        e.component = component.into();
        e.thread = id.into();
        e.level = crate::model::Level::Error;
        e.local = chrono::NaiveDate::from_ymd_opt(2026, 3, day)
            .and_then(|d| d.and_hms_opt(hm.0, hm.1, 0));
        e.offset_min = Some(0);
        e
    }
    /// A start at the very moment of a hit is not the next one after it.
    #[test]
    fn the_next_start_is_a_later_one() {
        let t: DateTime<Utc> = "2026-03-10T10:00:00Z".parse().unwrap();
        let later = t + chrono::Duration::minutes(5);
        let boots = Boots {
            starts: vec![t, later],
            down: Vec::new(),
            log: None,
        };
        assert_eq!(boots.next(t), Some(later));
        assert_eq!(boots.next(later), None);
    }

    fn wu(day: u32, h: u32, msg: &str) -> Event {
        at("etl:windowsupdate", "WUTraceLogging", "", day, (h, 0), msg)
    }
    fn ime(day: u32, t: &str, msg: &str) -> Vec<Event> {
        cmtrace::parse(
            &format!("<![LOG[{msg}]LOG]!><time=\"{t}.0000000\" date=\"3-{day}-2026\" component=\"AppWorkload\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\n"),
            "appworkload",
            "AppWorkload.log",
            false,
        )
    }
    fn attempt(day: u32, kind: &str, exit: &str, detected: &str) -> Vec<Event> {
        let mut v = ime(day, "10:00:00", &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: {kind} for policy with id: {APP} and version: 1."));
        v.extend(ime(
            day,
            "10:01:00",
            &format!("[Win32App] lpExitCode {exit}"),
        ));
        if exit == "0" {
            v.extend(ime(
                day,
                "10:01:00",
                "[Win32App] lpExitCode is defined as Success",
            ));
        }
        v.extend(ime(day, "10:01:20", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: {detected}.")));
        v
    }
    /// (rule, severity, standing, note) of every hit.
    type Row = (String, Severity, Standing, String);
    fn rows(ev: Vec<Event>, ds: Option<&dsreg::DsregState>) -> Vec<Row> {
        let (rules, _, hits) = judged(ev, ds);
        hits.iter()
            .map(|h| {
                (
                    rules[h.rule].def.id.clone(),
                    h.severity(&rules),
                    h.standing,
                    h.note.clone(),
                )
            })
            .collect()
    }
    fn of<'a>(r: &'a [Row], id: &str) -> Vec<&'a Row> {
        r.iter().filter(|x| x.0 == id).collect()
    }

    /// A failure at the moment of the success is over only if it is above it in
    /// the same file; of two files nobody knows what came first.
    #[test]
    fn a_failure_at_the_moment_of_the_success() {
        let run = |file: &str| {
            let mut ev = attempt(16, "Install", "0", "Detected");
            let mut line = ime(16, "10:01:20", "a failure");
            line[0].file = file.into();
            ev.splice(ev.len() - 1..ev.len() - 1, line);
            crate::timeline::resolve_utc(&mut ev, Some(0), &[], &[]);
            for (i, e) in ev.iter_mut().enumerate() {
                e.idx = i;
            }
            let flows = crate::flows::build(&ev, false).flows;
            let flow = flows.iter().find(|f| f.id == APP).unwrap();
            let rules = crate::rules::load(None).unwrap();
            let rule = (rules.iter().position(|r| r.def.id == "WIN32-EXIT-1603")).unwrap();
            let h = Hit::new(rule, Some(APP.into()), vec![ev.len() - 2], 1);
            earlier_failure(&rules[rule], &ev, Some(flow), false, &h).is_some()
        };
        assert!(run("AppWorkload.log"));
        assert!(!run("App_Install.log"));
    }

    #[test]
    fn later_success_resolves_and_stays_visible() {
        let mut ev = attempt(3, "Install", "1603", "NotDetected");
        ev.extend(attempt(5, "Install", "0", "Detected"));
        let r = rows(ev, None);
        let h = of(&r, "WIN32-EXIT-1603");
        assert_eq!(h.len(), 1, "{r:?}");
        assert_eq!((h[0].1, h[0].2), (Severity::Context, Standing::Resolved));
        assert!(
            h[0].3.starts_with("Resolved: the app log shows"),
            "{}",
            h[0].3
        );
        // without a later success it stays what it is
        let r = rows(attempt(3, "Install", "1603", "NotDetected"), None);
        let h = of(&r, "WIN32-EXIT-1603");
        assert_eq!((h[0].1, h[0].2), (Severity::Blocker, Standing::Active));
        // a success before the failure resolves nothing
        let mut ev = attempt(3, "Install", "0", "Detected");
        ev.extend(attempt(5, "Install", "1603", "NotDetected"));
        let r = rows(ev, None);
        assert_eq!(of(&r, "WIN32-EXIT-1603")[0].1, Severity::Blocker);
    }

    #[test]
    fn uninstall_wants_not_detected() {
        let r = rows(attempt(3, "Uninstall", "0", "NotDetected"), None);
        assert!(of(&r, "DETECTION-AFTER-SUCCESS").is_empty(), "{r:?}");
        let r = rows(attempt(3, "Install", "0", "NotDetected"), None);
        assert_eq!(of(&r, "DETECTION-AFTER-SUCCESS").len(), 1);
    }

    #[test]
    fn age_decides_between_active_recurring_and_historical() {
        let fail = |d| {
            wu(d, 8, &format!("[ETW] WUTraceLogging · DownloadManager: Info=DO job {{9}} failed, updateId = {UPD}.200, hr = 0x80190193"))
        };
        let end = |d| wu(d, 23, "[ETW] WUTraceLogging · Agent: Info=idle");
        let standing = |ev| of(&rows(ev, None), "ETL-WU-DOWNLOAD-FAILED")[0].2;
        assert_eq!(standing(vec![fail(10), end(11)]), Standing::Active);
        assert_eq!(
            standing(vec![fail(9), fail(10), end(11)]),
            Standing::Recurring
        );
        assert_eq!(standing(vec![fail(1), end(20)]), Standing::Historical);
    }

    /// The start of Windows stands in the zone of the entry that asked for it.
    #[test]
    fn a_start_of_windows_has_the_zone_of_the_request() {
        let mut e = Event::new("appworkload", "x.log", 1, "x".into());
        let t = DateTime::from_timestamp(1_766_000_000, 0).unwrap();
        assert_eq!(super::at(t, &e), "2025-12-17 19:33:20 UTC");
        (e.offset_min, e.tz) = (Some(60), TzBasis::Explicit);
        assert_eq!(super::at(t, &e), "2025-12-17 20:33:20 UTC+01:00");
    }

    #[test]
    fn success_counts_only_for_the_same_update() {
        let fail = wu(2, 8, &format!("[ETW] WUTraceLogging · DownloadManager: Info=DO job {{9}} failed, updateId = {UPD}.200, hr = 0x80190193"));
        let ok = |id: &str| {
            at("etl:updatesessionorchestration", "Microsoft.Windows.Update.Orchestrator.WuProvider", "", 3, (8, 0), &format!("[ETW] Microsoft.Windows.Update.Orchestrator.WuProvider · Commit: wilActivity.hresult=0; update={id}:1; scenario=Completed; disposition=succeeded"))
        };
        let r = rows(vec![fail.clone(), ok(UPD)], None);
        assert_eq!(of(&r, "ETL-WU-DOWNLOAD-FAILED")[0].2, Standing::Resolved);
        let r = rows(vec![fail, ok("00000000-0000-0000-0000-000000000002")], None);
        assert_eq!(of(&r, "ETL-WU-DOWNLOAD-FAILED")[0].1, Severity::Warning);
    }

    #[test]
    fn back_after_a_success_is_split() {
        let fail = |d| {
            at("evtx:system", "Microsoft-Windows-WindowsUpdateClient", "20", d, (8, 0), &format!("[EventID 20] Microsoft-Windows-WindowsUpdateClient (System): errorCode=0x80240016; updateTitle=Contoso Driver; updateGuid={UPD}; updateRevisionNumber=1"))
        };
        let ok = at("evtx:system", "Microsoft-Windows-WindowsUpdateClient", "19", 4, (8, 0), &format!("[EventID 19] Microsoft-Windows-WindowsUpdateClient (System): updateTitle=Contoso Driver; updateGuid={UPD}; updateRevisionNumber=1"));
        let r = rows(vec![fail(3), ok, fail(5)], None);
        let h = of(&r, "WU-EVENT-INSTALL-FAILED");
        assert_eq!(h.len(), 2, "{r:?}");
        assert_eq!((h[0].1, h[1].1), (Severity::Warning, Severity::Context));
        assert!(
            h[0].3.contains("It came back after a success"),
            "{}",
            h[0].3
        );
        assert_eq!(h[0].2, Standing::Active);
    }

    #[test]
    fn internal_call_is_noise_without_a_failure_of_the_same_code() {
        let call = |c: &str| {
            wu(
                3,
                8,
                &format!(
                    "[ETW] WUTraceLogging · Handler: Info=*FAILED* [{c}] Method failed [X::Y:1]"
                ),
            )
        };
        let r = rows(vec![call("0x80070032")], None);
        let h = of(&r, "ETL-WU-FAILED-CALL");
        assert_eq!(h[0].1, Severity::Noise);
        assert!(h[0]
            .3
            .starts_with("Nothing to do: no failed scan, download or installation"));
        let scan = wu(
            3,
            9,
            "[ETW] WUTraceLogging · Agent: Info=Exit code = 0x8024402C",
        );
        let r = rows(vec![call("0x80070032"), call("0x8024402C"), scan], None);
        let h = of(&r, "ETL-WU-FAILED-CALL");
        assert_eq!(h.len(), 2, "{r:?}");
        assert!(h.iter().any(
            |x| x.1 == Severity::Context && x.3.contains("0x8024402C (see ETL-WU-SCAN-FAILED)")
        ));
    }

    #[test]
    fn stopped_service_is_compared_with_the_shutdown() {
        let stop = wu(3, 8, "[ETW] WUTraceLogging · ComApi: Info=*FAILED* [0x8024001E] Download call for ClientId Contoso");
        let off = at(
            "evtx:system",
            "User32",
            "1074",
            3,
            (7, 58),
            "[EventID 1074] User32 (System): param1=x; param5=restart",
        );
        let r = rows(vec![stop.clone(), off], None);
        let h = of(&r, "ETL-WU-SERVICE-STOP");
        assert!(
            h[0].3.starts_with("1 of 1 calls lie within 10 minutes"),
            "{r:?}"
        );
        assert!(of(&r, "ETL-WU-DOWNLOAD-FAILED").is_empty());
        let r = rows(vec![stop], None);
        assert!(of(&r, "ETL-WU-SERVICE-STOP")[0]
            .3
            .contains("no shutdown within 10 minutes"));
    }

    #[test]
    fn autopilot_error_blocks_only_next_to_a_failed_enrollment() {
        let err = |h| {
            at("etl:diagnosticlogcsp_collector_autopilot", "Microsoft-Windows-ModernDeployment-Diagnostics-Provider", "1005", 3, (h, 0), "[EventID 1005] Microsoft-Windows-ModernDeployment-Diagnostics-Provider: HRESULT=0x80070774")
        };
        let esp = at("evtx:microsoft-windows-shell-core/operational", "Microsoft-Windows-Shell-Core", "62407", 3, (9, 30), "[EventID 62407] Microsoft-Windows-Shell-Core: Name=CommercialOOBE_ESPDevicePreparation_PolicyProvidersInstallation_TimedOut; Value={\"errorCode\":2147943860}");
        let r = rows(vec![err(9)], None);
        let h = of(&r, "ETL-AUTOPILOT-ERROR");
        assert_eq!(h[0].1, Severity::Context);
        assert!(h[0].3.contains("does not show that Autopilot failed"));
        let r = rows(vec![err(9), esp.clone()], None);
        assert_eq!(of(&r, "ETL-AUTOPILOT-ERROR")[0].1, Severity::Blocker);
        // hours away is not the same run
        let r = rows(vec![err(20), esp], None);
        assert_eq!(of(&r, "ETL-AUTOPILOT-ERROR")[0].1, Severity::Context);
    }

    #[test]
    fn dsregcmd_as_computer_account_says_nothing_about_the_user() {
        let out = |who: &str| {
            dsreg::parse(&format!("| Device State |\n AzureAdJoined : YES\n MdmUrl : https://contoso.example\n AzureAdPrt : NO\n Executing Account Name : {who}\n"))
        };
        let (rules, _, hits) = judged(
            vec![],
            Some(&out("WORKGROUP\\PC-CONTOSO$, PC-CONTOSO$@WORKGROUP")),
        );
        assert_eq!(hits[0].severity(&rules), Severity::Context);
        let (c, why) = confidence(&rules[hits[0].rule], &hits[0]);
        assert_eq!(c, Confidence::Insufficient);
        assert!(why.contains("signed-in Entra user"));
        // a local account of the device has no PRT either
        let local = dsreg::parse("| Device State |\n AzureAdJoined : YES\n Device Name : PC-CONTOSO\n MdmUrl : https://contoso.example\n AzureAdPrt : NO\n Executing Account Name : PC-CONTOSO\\localadmin\n");
        let (rules, _, hits) = judged(vec![], Some(&local));
        assert_eq!(hits[0].severity(&rules), Severity::Context);
        assert!(hits[0].note.contains("local account"), "{}", hits[0].note);
        let (rules, _, hits) = judged(vec![], Some(&out("CONTOSO\\user, user@contoso.example")));
        assert_eq!(hits[0].severity(&rules), Severity::Warning);
    }

    #[test]
    fn a_gap_lowers_the_confidence_by_one_level() {
        use Confidence::*;
        let gap = ["System event log: not found".to_string()];
        for (base, want, named) in [
            (Confirmed, Confirmed, false),
            (Probable, Possible, true),
            (Possible, Possible, true),
            (Insufficient, Insufficient, false),
        ] {
            let (c, why) = with_gaps((base, "Why.".into()), &gap);
            assert_eq!((c, why.contains(&gap[0])), (want, named), "{base:?}");
            assert!(why.starts_with("Why."));
            assert_eq!(with_gaps((base, "Why.".into()), &[]), (base, "Why.".into()));
        }
    }

    #[test]
    fn registry_state_without_time_is_no_blocker() {
        let ev = Event::new("registry", "x.reg", 0, format!("[IME-Registry] App {APP} (Revision 1) EnforcementStateMessage: {{\"EnforcementState\":5000,\"ErrorCode\":-2016345060}} 0x87D1041C"));
        let r = rows(vec![ev], None);
        let h = of(&r, "INSTALL-NOT-DETECTED");
        assert_eq!(
            (h[0].1, h[0].2),
            (Severity::Warning, Standing::Unknown),
            "{r:?}"
        );
    }

    #[test]
    fn unreachable_sync_is_over_after_the_next_good_one() {
        let sync = |id: &str, h, hr: &str| {
            at("evtx:microsoft-windows-devicemanagement-enterprise-diagnostics-provider-sync", "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider", id, 3, (h, 0), &format!("[EventID {id}] Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider (Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider/Sync): HRESULT={hr}"))
        };
        let r = rows(
            vec![sync("201", 8, "0x80072ee2"), sync("209", 9, "0x0")],
            None,
        );
        assert_eq!(of(&r, "MDM-SYNC-NETWORK")[0].2, Standing::Resolved);
        let r = rows(
            vec![sync("209", 7, "0x0"), sync("201", 8, "0x80072ee2")],
            None,
        );
        let h = of(&r, "MDM-SYNC-NETWORK");
        assert_eq!((h[0].1, h[0].2), (Severity::Warning, Standing::Active));
        assert!(h[0].3.starts_with("Open:"), "{}", h[0].3);
        // no success anywhere: the note does not claim that it is open
        let r = rows(vec![sync("201", 8, "0x80072ee2")], None);
        assert!(of(&r, "MDM-SYNC-NETWORK")[0].3.contains("cannot be told"));
    }

    #[test]
    fn restart_after_3010_is_named() {
        let mut ev = attempt(3, "Install", "3010", "Detected");
        ev.push(at(
            "evtx:system",
            "Microsoft-Windows-Kernel-General",
            "12",
            3,
            (11, 0),
            "[EventID 12] Microsoft-Windows-Kernel-General (System): x",
        ));
        let r = rows(ev.clone(), None);
        let h = of(&r, "WIN32-EXIT-3010");
        assert!(h[0].3.starts_with("The restart took place"), "{r:?}");
        ev.pop();
        assert!(of(&rows(ev, None), "WIN32-EXIT-3010")[0]
            .3
            .contains("cannot be told"));
    }

    #[test]
    fn only_a_confirmed_cause_is_called_the_cause() {
        assert_eq!(Confidence::Confirmed.cause_label(), "Cause");
        assert_eq!(Confidence::Probable.cause_label(), "Likely cause");
        assert_eq!(Confidence::Possible.cause_label(), "Possible cause");
        assert_eq!(
            serde_json::to_string(&Confidence::Insufficient).unwrap(),
            "\"insufficient evidence\""
        );
    }
}
