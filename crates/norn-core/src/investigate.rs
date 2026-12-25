//! "Needs investigation": the few of the unmatched errors that are worth a look
//! first. No rule knows them, so nothing here is a finding, a warning or a cause.

use crate::codes;
use crate::handoff::Raw;
use crate::model::Event;
use chrono::Duration;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// Entries of one provider with one code are one operation when they are at most
/// so far apart.
const TOGETHER_SECONDS: i64 = 5;
/// An activity ID seen for longer than this is the one of a service, not of one
/// request.
const ONE_REQUEST_MINUTES: i64 = 10;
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
    #[derive(Default)]
    struct Request {
        first: Option<chrono::DateTime<chrono::Utc>>,
        last: Option<chrono::DateTime<chrono::Utc>>,
        /// Entries per group.
        entries: BTreeMap<usize, usize>,
    }
    let mut requests: HashMap<u128, Request> = HashMap::new();
    for (g, group) in groups.iter().enumerate() {
        for e in group.events.iter().map(|&i| &events[i]) {
            let (Some(id), Some(t)) = (&e.activity, e.utc) else {
                continue;
            };
            let r = requests.entry(**id).or_default();
            r.first = Some(r.first.map_or(t, |x| x.min(t)));
            r.last = Some(r.last.map_or(t, |x| x.max(t)));
            *r.entries.entry(g).or_default() += 1;
        }
    }
    // entries of the first group that have a counterpart in the second one
    let mut shared: BTreeMap<(usize, usize), usize> = BTreeMap::new();
    for r in requests.into_values() {
        let short = match (r.first, r.last) {
            (Some(a), Some(b)) => b - a <= Duration::minutes(ONE_REQUEST_MINUTES),
            _ => false,
        };
        if !short || r.entries.len() > MAX_TIED {
            continue;
        }
        for (&a, &n) in &r.entries {
            for &b in r.entries.keys().filter(|&&b| b != a) {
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

/// The detail of a group is a process or a code.
fn process_of(detail: &str) -> Option<&str> {
    let code = detail.starts_with("0x") || detail.bytes().all(|b| b.is_ascii_digit());
    (!code).then_some(detail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handoff::{collect, Around};
    use crate::model::Level;
    use chrono::{DateTime, Utc};
    use std::collections::HashSet;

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

    /// Two processes with the same error at the same time are two things.
    #[test]
    fn different_processes_stay_apart() {
        let mut l = Log::default();
        for n in 0..3 {
            for (id, p) in [(1, "a.exe"), (2, "b.exe")] {
                let text = format!("[EventID {id}] x ProcessName: {p}; code 0x80070005");
                l.add(RM, n * 600, &text);
            }
        }
        assert_eq!(tied(&l.done()).len(), 2);
    }
}
