//! How certain a statement of the report is: what the time of an entry rests on,
//! and whether a file ends in the middle of an entry.

use crate::model::{Event, Gap, GapKind, TzBasis};
use regex::Regex;
use serde::Serialize;
use std::sync::OnceLock;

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

#[cfg(test)]
mod tests;
