//! Remediations that succeed and are needed again on the next run. A cycle is a
//! remediation script that ended with exit code 0 and a next run that is not
//! compliant again. Only what the logs show counts: a detection that is missing
//! after the remediation leaves its effect open, it is no failed one.

use super::{Remediation, Run};
use crate::model::Event;
use std::collections::BTreeMap;

/// How a series ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// It goes on up to the last run with a result.
    Open,
    /// The remediation did not run again, or it failed.
    Over,
    /// A later run was compliant: event of its result.
    Compliant(usize),
}

pub struct Loop {
    /// Compliant right after the remediation; if not, the effect is not known.
    pub set_back: bool,
    /// The detection that was not compliant again, one per cycle.
    pub events: Vec<usize>,
    /// The remediation and the detection after it.
    pub also: Vec<usize>,
    pub end: End,
    pub note: String,
}

struct Cycle<'a> {
    fixed: &'a Run,
    next: &'a Run,
}

impl Run {
    /// Not compliant before anything was done, and the script did say so.
    fn needed(&self) -> bool {
        let pre = self.pre_detect.or(self.detect_exit.map(|c| c == 0));
        pre == Some(false) && !matches!(self.state.as_str(), "script error" | "timeout")
    }
    /// The remediation ended with success and nothing says it had no effect.
    fn fixed(&self) -> bool {
        self.needed()
            && self.remediation_ran
            && self.remediate_exit == Some(0)
            && matches!(self.state.as_str(), "remediated" | "unknown")
    }
}

/// The last series of `count` cycles or more per user, the one that matters
/// most first: open before over, then the newest.
fn series<'a>(rem: &'a Remediation, count: usize) -> Vec<(Vec<Cycle<'a>>, End)> {
    let mut users: BTreeMap<Option<&str>, Vec<&Run>> = BTreeMap::new();
    for x in rem.run_list.iter().filter(|x| x.source == "log") {
        users.entry(x.user_id.as_deref()).or_default().push(x);
    }
    let mut out = Vec::new();
    for runs in users.values() {
        // first and last run of the last series
        let mut last: Option<(usize, usize)> = None;
        let mut start = 0;
        for i in 0..runs.len() {
            let goes_on = runs.get(i + 1).is_some_and(|next| {
                let (a, b) = (&runs[i].version, &next.version);
                // another version is another script
                let same = a.is_none() || b.is_none() || a == b;
                runs[i].fixed() && next.needed() && same
            });
            if !goes_on {
                if i - start >= count {
                    last = Some((start, i));
                }
                start = i + 1;
            }
        }
        let Some((a, b)) = last else { continue };
        let good = runs[b..].iter().find(|x| x.state == "compliant");
        let over = |x: &&Run| matches!(x.state.as_str(), "not compliant" | "remediation failed");
        let end = match good.and_then(|x| x.evidence) {
            Some(e) => End::Compliant(e),
            None if runs[b..].iter().any(over) => End::Over,
            None => End::Open,
        };
        let cycle = |i: usize| Cycle {
            fixed: runs[i],
            next: runs[i + 1],
        };
        out.push(((a..b).map(cycle).collect::<Vec<_>>(), end));
    }
    out.sort_by_key(|(l, end)| {
        let newest = l.last().and_then(|c| c.next.event);
        (*end != End::Open, std::cmp::Reverse(newest))
    });
    out
}

/// The series of a remediation with one of the two endings of a cycle.
pub fn find(
    rem: &Remediation,
    set_back: bool,
    count: usize,
    events: &[Event],
    local_only: bool,
) -> Option<Loop> {
    // of a mixture the case is known if there are enough cycles of it
    let known = |l: &[Cycle]| l.iter().filter(|c| c.fixed.state == "remediated").count() >= count;
    let mut all = series(rem, count);
    all.retain(|(l, _)| known(l) == set_back);
    let more = all.len().saturating_sub(1);
    let (cycles, end) = all.into_iter().next()?;
    let time = |i: Option<usize>| {
        i.and_then(|i| events.get(i)?.time_text(local_only))
            .unwrap_or_else(|| "?".into())
    };
    let (first, last) = (cycles.first()?, cycles.last()?);
    let user = match first.fixed.user_id.as_deref() {
        Some(u) => crate::flows::session_text(u),
        None => "a session the log does not name".into(),
    };
    let compliant = |c: &&Cycle| c.fixed.state == "remediated";
    let good = cycles.iter().filter(compliant).count();
    let after = match cycles.len() - good {
        0 => "each time compliant right after it".to_string(),
        n if n == cycles.len() => "no detection right after it in the log".into(),
        n => format!("compliant right after it in {good}, no detection after it in the log in {n}"),
    };
    let mut note = format!(
        "{} times in a row for {user}, from {} to {}: not compliant, remediation with exit code 0, {after}, and not compliant again on the next run.",
        cycles.len(),
        time(first.fixed.event),
        time(last.next.event),
    );
    let exit = |c: Option<i64>| c.map_or("not in the log".to_string(), |c| c.to_string());
    note.push_str(&format!(
        " Exit codes of the last one: detection {}, remediation {}, detection right after it {}, next run {}.",
        exit(last.fixed.detect_exit),
        exit(last.fixed.remediate_exit),
        exit(last.fixed.post_exit),
        exit(last.next.detect_exit),
    ));
    for (what, text) in [
        ("remediation", &last.fixed.w.out[1]),
        ("detection on the next run", &last.next.w.out[0]),
    ] {
        if let Some(t) = text {
            let line = t.split_whitespace().collect::<Vec<_>>().join(" ");
            note.push_str(&format!(
                " Output of the {what}: \"{}\".",
                super::clip_to(&line, 200)
            ));
        }
    }
    if more > 0 {
        note.push_str(&format!(" The same for {more} more session(s)."));
    }
    match end {
        End::Open => {}
        End::Over => note
            .push_str(" The series is over: a later run failed or did not start the remediation."),
        End::Compliant(e) => note.push_str(&format!(" Resolved: compliant at {}.", time(Some(e)))),
    }
    let of = |c: &Cycle| c.next.w.exit_event[0].or(c.next.event);
    Some(Loop {
        set_back,
        events: cycles.iter().filter_map(of).collect(),
        also: cycles
            .iter()
            .flat_map(|c| [c.fixed.w.exit_event[1], c.fixed.w.exit_event[2]])
            .flatten()
            .collect(),
        end,
        note,
    })
}
