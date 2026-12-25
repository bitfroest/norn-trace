//! How certain a statement of the report is: what the time of an entry rests on,
//! whether a file ends in the middle of an entry, and whether the order a finding
//! rests on can be told at all.
//!
//! An order is open only between two entries on different clocks (the zone of one is
//! known, that of the other is not) that stand no further apart than a zone can move
//! them. Within one file the lines have their order. Two times without a zone are
//! both the local time of the device, as everywhere in the analysis, see
//! `evidence::clock`.

use crate::analyze::{Analysis, Hit};
use crate::evidence::clock;
use crate::model::{cut, Event, Gap, GapKind, TzBasis};
use crate::render::evidence_loc;
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

/// A local time taken for UTC can be off by so many hours: the zones of the world go
/// from UTC-12:00 to UTC+14:00.
pub const ZONE_SPAN_HOURS: i64 = 14;

// ---- the time of an entry

/// What the time of an entry rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeBasis {
    /// The entry states UTC or its offset.
    Stated,
    /// The offset is the one of `--tz`.
    AssumedUser,
    /// The offset comes from other sources of the package.
    AssumedPackage,
    /// Nobody knows the zone: the time is the local one of the device.
    Unknown,
    /// The entry carries no time.
    NoTime,
}

impl TimeBasis {
    pub fn of(e: &Event) -> TimeBasis {
        match e.tz {
            _ if e.utc.is_none() => TimeBasis::NoTime,
            TzBasis::Explicit => TimeBasis::Stated,
            TzBasis::User => TimeBasis::AssumedUser,
            TzBasis::Inferred => TimeBasis::AssumedPackage,
            TzBasis::Unknown => TimeBasis::Unknown,
        }
    }
}

// ---- the end of a file

/// A file that ends in the middle of an entry or of a block of entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutEnd {
    /// The last entry begins in this line. `kept`: what is there of it was read.
    Entry { line: usize, kept: bool },
    /// The header of an event log promises more bytes than there are.
    Blocks { size: u64, promised: u64 },
}

const RECORD: &str = "<![LOG[";
const RECORD_ATTRS: &str = "]LOG]!><";

/// Whether the last entry of a text log is cut off. A file without a line break at
/// its end is whole: only an entry whose own form is not complete counts. `raw`: the
/// text as it stands in the file; `cmtrace`: it is a log of such records.
pub fn cut_text(raw: &str, cmtrace: bool) -> Option<CutEnd> {
    if raw.ends_with(['\n', '\r']) && !cmtrace {
        return None;
    }
    let from = raw.rfind('\n').map_or(0, |i| i + 1);
    let last = raw[from..].trim_start_matches('\u{feff}');
    let (at, kept) = if cmtrace || raw.trim_start_matches('\u{feff}').starts_with(RECORD) {
        cut_record(raw, from, last)?
    } else {
        (from, cut_line(&raw[..from], last).then_some(true)?)
    };
    let line = raw[..at].bytes().filter(|b| *b == b'\n').count() + 1;
    Some(CutEnd::Entry { line, kept })
}

/// Where the last record begins if it has no end, and whether it was read. `last`:
/// the last line, which begins at `from`.
fn cut_record(raw: &str, from: usize, last: &str) -> Option<(usize, bool)> {
    // the first characters of the next record
    if last.len() > 2 && last.len() < RECORD.len() && RECORD.starts_with(last) {
        return Some((from, false));
    }
    let at = raw.rfind(RECORD)?;
    match raw[at..].split_once(RECORD_ATTRS) {
        None => Some((at, false)),
        Some((_, attrs)) => (!attrs.contains('>')).then_some((at, true)),
    }
}

/// Does the last line end in the time it begins with? Told by the entry before it: the
/// same date in the same form.
fn cut_line(before: &str, last: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    // Always valid: a constant pattern, used by the tests.
    let stamp = R.get_or_init(|| {
        Regex::new(r"^(\[?\d{1,4}[-/.]\d{1,2}[-/.]\d{1,4})[ T,]+\d{1,2}(:\d{0,2}(:\d?)?)?$")
            .unwrap()
    });
    // a line of the Windows Installer: "MSI (s) (A8:BC) [10:08:0"
    if ["MSI (s) (", "MSI (c) ("]
        .iter()
        .any(|x| last.starts_with(x))
    {
        return !last.contains(']');
    }
    let Some(date) = stamp.captures(last).and_then(|c| c.get(1)) else {
        return false;
    };
    let mut lines = before.lines().rev();
    lines.any(|l| {
        l.strip_prefix(date.as_str())
            .is_some_and(|rest| rest.starts_with([' ', 'T', ',']))
            && crate::parse::plain::line_timestamp(l).is_some()
    })
}

/// Whether an event log ends before the last block its header names. One that
/// is longer is whole: Windows makes room before it writes the header again.
pub fn cut_event_log(bytes: &[u8]) -> Option<CutEnd> {
    const BLOCK: u64 = 65536;
    let number = |at: usize| Some(u16::from_le_bytes([*bytes.get(at)?, *bytes.get(at + 1)?]));
    let head = bytes.starts_with(b"ElfFile\0").then(|| number(40))??;
    let promised = u64::from(head) + u64::from(number(42)?) * BLOCK;
    let size = bytes.len() as u64;
    (size < promised).then_some(CutEnd::Blocks { size, promised })
}

impl CutEnd {
    /// The gap for it. One entry that is not whole says nothing about the others, so
    /// it names no source: a named one lowers what rests on it. Lost blocks do.
    pub fn gap(&self, file: &str, source: String) -> Gap {
        let (sources, why, impact) = match *self {
            CutEnd::Entry { line, kept } => (
                Vec::new(),
                format!("the file ends in the middle of its last entry (line {line})"),
                match kept {
                    true => "only the beginning of this entry was read; that is normal for a log that was written to while it was copied",
                    false => "this entry is missing from the analysis; that is normal for a log that was written to while it was copied",
                },
            ),
            CutEnd::Blocks { size, promised } => (
                vec![source],
                format!("the event log ends after {size} of the {promised} bytes its header names"),
                "the entries behind that point are missing from the analysis",
            ),
        };
        Gap {
            kind: GapKind::Cut,
            sources,
            what: file.into(),
            why,
            impact: impact.into(),
        }
    }
}

// ---- the order of two entries

/// An entry with its time.
pub(crate) type Timed = (DateTime<Utc>, usize);

/// Which of two entries came first cannot be told.
pub(crate) fn open_order(a: &Event, b: &Event) -> bool {
    let (Some((x, s)), Some((y, t))) = (clock(a), clock(b)) else {
        return false;
    };
    x != y && a.file != b.file && (s - t).abs() <= Duration::hours(ZONE_SPAN_HOURS)
}

/// The finding says something about the order of an entry of its own and another one,
/// which holds if one of these pairs is as it looks. Noted if none is certain.
pub(crate) fn rest_on(events: &[Event], h: &mut Hit, pairs: &[(usize, usize)]) {
    let open = |p: &(usize, usize)| open_order(&events[p.0], &events[p.1]);
    if pairs.iter().all(open) {
        doubt(events, h, pairs);
    }
}

/// The finding says that something is not there before or after an entry of its own:
/// each of these pairs could show otherwise. The closest open one is noted.
pub(crate) fn doubt(events: &[Event], h: &mut Hit, pairs: &[(usize, usize)]) {
    let open = pairs
        .iter()
        .copied()
        .filter(|p| open_order(&events[p.0], &events[p.1]));
    if let Some(p) = open.min_by_key(|p| apart(events, *p)) {
        h.open_order.push(p);
    }
}

/// [`doubt`] for each of `others` with every line of the finding, without a look at
/// each pair: of the lines of one file and clock only the closest ones count.
pub(crate) fn doubt_each(events: &[Event], h: &mut Hit, others: &[usize]) {
    let mut own: BTreeMap<(bool, &str), Vec<Timed>> = BTreeMap::new();
    for &i in &h.events {
        if let Some((zone, t)) = events.get(i).and_then(clock) {
            let of = own.entry((zone, &events[i].file)).or_default();
            of.push((t, i));
        }
    }
    own.values_mut().for_each(|l| l.sort_unstable());
    for &x in others {
        let Some(t) = events[x].utc else { continue };
        let pairs: Vec<_> = (own.values())
            .flat_map(|l| {
                let at = l.partition_point(|y| y.0 < t);
                [at.checked_sub(1), Some(at)].map(|k| Some((l.get(k?)?.1, x)))
            })
            .flatten()
            .collect();
        doubt(events, h, &pairs);
    }
}

/// How far two entries are apart.
pub(crate) fn apart(events: &[Event], (a, b): (usize, usize)) -> Option<Duration> {
    Some((events[a].utc? - events[b].utc?).abs())
}

/// Longest name of a place in the sentence.
const MAX_PLACE: usize = 160;

/// What a finding says about an order that cannot be told.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UncertainOrder {
    /// The sentence, which stands at the end of `assessment` as well.
    pub text: String,
    /// How many pairs of entries it is about.
    pub pairs: usize,
    /// The pair in the sentence: the entry without a known zone, the other one.
    pub events: [usize; 2],
}

pub fn uncertain_order(a: &Analysis, h: &Hit, masked: bool) -> Option<UncertainOrder> {
    // a finding that was split keeps the pairs of its own lines
    let own: BTreeSet<usize> = h.lines().collect();
    let mut pairs = h.open_order.clone();
    pairs.retain(|p| own.contains(&p.0));
    pairs.sort_unstable();
    pairs.dedup();
    let (x, y) = (pairs.iter().copied()).min_by_key(|p| apart(&a.events, *p))?;
    let events = match a.events[x].tz {
        TzBasis::Unknown => [x, y],
        _ => [y, x],
    };
    let [first, second] = events.map(|i| {
        let at = cut(
            &evidence_loc(&crate::report::origin(a, i, masked)),
            MAX_PLACE,
        );
        format!(
            "{at} ({})",
            crate::report::fmt_time(a, i).unwrap_or_default()
        )
    });
    let more = match pairs.len() - 1 {
        0 => String::new(),
        1 => "; the same goes for 1 more pair".into(),
        n => format!("; the same goes for {n} more pairs"),
    };
    Some(UncertainOrder {
        text: format!("Which of these two entries came first is not certain, because the time zone of the first one is not known: {first} and {second}{more}."),
        pairs: pairs.len(),
        events,
    })
}

#[cfg(test)]
mod tests;
