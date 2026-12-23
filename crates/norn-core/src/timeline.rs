//! Time normalization (time zones), merging, de-duplication and time-jump detection.

use crate::model::{Event, TzBasis};
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

/// A detected backwards jump within one file.
#[derive(Debug, Clone)]
pub struct TimeJump {
    pub file: String,
    pub line: usize,
    pub from: NaiveDateTime,
    pub to: NaiveDateTime,
}

/// How unknown offsets were resolved.
#[derive(Debug, Clone, Default)]
pub struct TzReport {
    pub user_offset: Option<i32>,
    pub samples: usize,
    pub inferred_events: usize,
    pub unknown_events: usize,
    pub offsets_seen: Vec<i32>,
    /// An entry took the offset of a log that states one.
    pub from_logs: bool,
    /// An entry took the offset a collector of the package noted.
    pub from_collector: bool,
    /// The entries with an inferred offset cover more than a day.
    pub inferred_days: bool,
    /// No source of the package states a zone: every time is the local time
    /// of the device.
    pub local_only: bool,
}

/// Backward steps up to this size are not reported (end of daylight saving
/// time moves local clocks back by 60 minutes; writers with several threads
/// flush late).
pub const JUMP_TOLERANCE_MIN: i64 = 90;

/// Detect backwards jumps (more than `JUMP_TOLERANCE_MIN` behind the maximum
/// seen so far) in file order. Event logs are skipped: their record order is
/// not chronological.
pub fn detect_jumps(events: &[Event]) -> Vec<TimeJump> {
    let mut out = detect_jumps_raw(events);
    // A file with many backward jumps is not a chronological log at all
    // (event dumps such as MPOperationalEvents.txt, appended setup sessions);
    // reporting each jump there would only be noise.
    if out.len() > MAX_JUMPS_PER_FILE {
        out.clear();
    }
    out
}

/// More backward jumps than this in one file means "not chronological".
pub const MAX_JUMPS_PER_FILE: usize = 3;

fn detect_jumps_raw(events: &[Event]) -> Vec<TimeJump> {
    let mut out = Vec::new();
    let mut max: Option<NaiveDateTime> = None;
    for e in events {
        if e.source.starts_with("evtx:") {
            return out;
        }
        let Some(t) = e.local else { continue };
        if let Some(m) = max {
            if t + Duration::minutes(JUMP_TOLERANCE_MIN) < m {
                out.push(TimeJump {
                    file: e.file.clone(),
                    line: e.line,
                    from: m,
                    to: t,
                });
                // re-anchor so a single jump is reported once
                max = Some(t);
                continue;
            }
        }
        if max.is_none_or(|m| t > m) {
            max = Some(t);
        }
    }
    out
}

/// Resolve UTC for all events. `user_offset`: minutes east of UTC from --tz.
/// `stated`: local times and offsets a collector noted for the device; unlike
/// one in a log an offset of 0 counts here.
pub fn resolve_utc(
    events: &mut [Event],
    user_offset: Option<i32>,
    stated: &[(NaiveDateTime, i32)],
) -> TzReport {
    let mut rep = TzReport {
        user_offset,
        ..Default::default()
    };
    // samples of explicit offsets (local time, offset)
    // Only local-time logs that state their offset are evidence for the device
    // zone (PSADT/ConfigMgr bias, "+0100" suffixes); UTC logs ("Z") are not.
    let mut samples: Vec<Sample> = events
        .iter()
        .filter(|e| e.utc.is_none())
        .filter(|e| {
            e.offset_min.is_some_and(|o| o != 0) || e.source == "psadt" && e.offset_min.is_some()
        })
        .filter_map(|e| Some((e.local?, e.offset_min?, false)))
        .collect();
    samples.extend(stated.iter().map(|&(local, off)| (local, off, true)));
    samples.sort();
    rep.samples = samples.len();
    let mut seen: Vec<i32> = samples.iter().map(|s| s.1).collect();
    seen.sort();
    seen.dedup();
    rep.offsets_seen = seen;
    let mut known = false;
    let mut inferred: Option<(NaiveDateTime, NaiveDateTime)> = None;
    for e in events.iter_mut() {
        if e.utc.is_some() {
            known = true;
            continue;
        }
        let Some(local) = e.local else { continue };
        if let Some(off) = e.offset_min {
            e.utc = Some(to_utc(local, off));
            e.tz = TzBasis::Explicit;
        } else if let Some(off) = user_offset {
            e.utc = Some(to_utc(local, off));
            e.offset_min = Some(off);
            e.tz = TzBasis::User;
        } else if let Some((_, off, collector)) = nearest(&samples, local) {
            rep.from_collector |= collector;
            rep.from_logs |= !collector;
            e.utc = Some(to_utc(local, off));
            e.offset_min = Some(off);
            e.tz = TzBasis::Inferred;
            rep.inferred_events += 1;
            let (from, to) = inferred.unwrap_or((local, local));
            inferred = Some((from.min(local), to.max(local)));
        } else {
            e.utc = Some(to_utc(local, 0));
            e.tz = TzBasis::Unknown;
            rep.unknown_events += 1;
        }
        known |= e.tz != TzBasis::Unknown;
    }
    rep.inferred_days = inferred.is_some_and(|(from, to)| to - from > Duration::days(1));
    rep.local_only = rep.unknown_events > 0 && !known;
    rep
}

fn to_utc(local: NaiveDateTime, off_min: i32) -> DateTime<Utc> {
    DateTime::<Utc>::from_naive_utc_and_offset(local - Duration::minutes(off_min as i64), Utc)
}

/// A local time, its offset, and whether a collector noted it (else a log).
type Sample = (NaiveDateTime, i32, bool);

fn nearest(samples: &[Sample], t: NaiveDateTime) -> Option<Sample> {
    if samples.is_empty() {
        return None;
    }
    let i = samples.partition_point(|s| s.0 < t);
    let mut best: Option<(i64, Sample)> = None;
    for j in [i.wrapping_sub(1), i] {
        if let Some(s) = samples.get(j) {
            let d = (s.0 - t).num_seconds().abs();
            if best.is_none_or(|b| d < b.0) {
                best = Some((d, *s));
            }
        }
    }
    best.map(|b| b.1)
}

/// Sort by UTC (events without time last), drop exact duplicates of rotated logs,
/// and assign indexes. Equal lines within one file are real repetitions and stay:
/// the n-th of them in one file is the copy of the n-th in another.
pub fn merge(mut events: Vec<Event>) -> (Vec<Event>, usize) {
    events.sort_by(|a, b| match (a.utc, b.utc) {
        (Some(x), Some(y)) => x
            .cmp(&y)
            .then_with(|| a.file.cmp(&b.file))
            .then(a.line.cmp(&b.line)),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => a.file.cmp(&b.file).then(a.line.cmp(&b.line)),
    });
    let mut seen: HashSet<u64> = HashSet::new();
    let before = events.len();
    // equal lines have the same time, so the counts of earlier times can go
    let mut nth: HashMap<(u64, String), usize> = HashMap::new();
    let mut now = None;
    events.retain(|e| {
        if e.utc.is_none() {
            return true;
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        e.source.hash(&mut h);
        e.utc.hash(&mut h);
        e.thread.hash(&mut h);
        e.message.hash(&mut h);
        if now != e.utc {
            nth.clear();
            now = e.utc;
        }
        let n = nth.entry((h.finish(), e.file.clone())).or_default();
        *n += 1;
        n.hash(&mut h);
        seen.insert(h.finish())
    });
    let dropped = before - events.len();
    for (i, e) in events.iter_mut().enumerate() {
        e.idx = i;
    }
    (events, dropped)
}

/// Parse a --tz value: "+01:00", "-0530", "UTC", "Z", "+2".
pub fn parse_tz(s: &str) -> Option<i32> {
    let t = s.trim();
    if t.eq_ignore_ascii_case("utc") || t == "Z" {
        return Some(0);
    }
    let (sign, rest) = match t.as_bytes().first()? {
        b'+' => (1, &t[1..]),
        b'-' => (-1, &t[1..]),
        _ => (1, t),
    };
    let (h, m) = if let Some((h, m)) = rest.split_once(':') {
        (h.parse::<i32>().ok()?, m.parse::<i32>().ok()?)
    } else if rest.len() == 4 {
        (rest[..2].parse().ok()?, rest[2..].parse().ok()?)
    } else {
        (rest.parse().ok()?, 0)
    };
    if h > 14 || m > 59 {
        return None;
    }
    Some(sign * (h * 60 + m))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::NaiveDate;

    fn ev(file: &str, local: &str, off: Option<i32>) -> Event {
        let mut e = Event::new("s", file, 1, "m".into());
        e.local = Some(NaiveDateTime::parse_from_str(local, "%Y-%m-%d %H:%M:%S").unwrap());
        e.offset_min = off;
        e
    }

    #[test]
    fn tz_inference_and_user() {
        let mut v = vec![
            ev("psadt.log", "2026-08-01 12:00:00", Some(120)),
            ev("ime.log", "2026-08-01 12:30:00", None),
        ];
        let rep = resolve_utc(&mut v, None, &[]);
        assert_eq!(rep.inferred_events, 1);
        assert_eq!(v[1].utc.unwrap().to_rfc3339(), "2026-08-01T10:30:00+00:00");
        let mut v = vec![ev("ime.log", "2026-12-01 12:30:00", None)];
        let rep = resolve_utc(&mut v, Some(60), &[]);
        assert_eq!(rep.inferred_events, 0);
        assert_eq!(v[0].tz, TzBasis::User);
        assert_eq!(v[0].utc.unwrap().to_rfc3339(), "2026-12-01T11:30:00+00:00");
        let mut v = vec![ev("ime.log", "2026-12-01 12:30:00", None)];
        let rep = resolve_utc(&mut v, None, &[]);
        assert_eq!(rep.unknown_events, 1);
    }

    /// The offset a collector noted (#10): for logs without one, also when it is 0.
    #[test]
    fn offset_of_a_collector() {
        let at = |s: &str| NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S").unwrap();
        for (off, want) in [
            (60, "2026-12-19T09:30:00+00:00"),
            (0, "2026-12-19T10:30:00+00:00"),
        ] {
            let stated = [(at("2026-12-20 11:00:00"), off)];
            let mut v = vec![ev("ime.log", "2026-12-19 10:30:00", None)];
            let rep = resolve_utc(&mut v, None, &stated);
            assert_eq!(v[0].utc.unwrap().to_rfc3339(), want);
            assert_eq!(v[0].tz, TzBasis::Inferred);
            assert_eq!((rep.inferred_events, rep.unknown_events), (1, 0));
            assert!(rep.from_collector && !rep.from_logs);
            assert!(!rep.local_only && !rep.inferred_days);
            assert_eq!(rep.offsets_seen, [off]);
            // --tz wins
            let mut v = vec![ev("ime.log", "2026-12-19 10:30:00", None)];
            resolve_utc(&mut v, Some(120), &stated);
            assert_eq!(v[0].tz, TzBasis::User);
            assert_eq!(v[0].utc.unwrap().to_rfc3339(), "2026-12-19T08:30:00+00:00");
        }
        // a log that states its offset decides near its own time
        let mut v = vec![
            ev("psadt.log", "2026-10-20 12:00:00", Some(120)),
            ev("ime.log", "2026-10-20 12:30:00", None),
            ev("ime.log", "2026-12-19 10:30:00", None),
        ];
        let rep = resolve_utc(&mut v, None, &[(at("2026-12-20 11:00:00"), 60)]);
        assert_eq!(v[1].utc.unwrap().to_rfc3339(), "2026-10-20T10:30:00+00:00");
        assert_eq!(v[2].utc.unwrap().to_rfc3339(), "2026-12-19T09:30:00+00:00");
        // each source gave an entry its offset
        assert!(rep.from_logs && rep.from_collector && rep.inferred_days);
        // a collector whose offset no entry took is not named
        let mut v = vec![
            ev("psadt.log", "2026-12-20 10:00:00", Some(60)),
            ev("ime.log", "2026-12-20 10:01:00", None),
        ];
        let rep = resolve_utc(&mut v, None, &[(at("2026-12-20 11:00:00"), 60)]);
        assert!(rep.from_logs && !rep.from_collector);
    }

    #[test]
    fn jumps_and_dedupe() {
        let v = vec![
            ev("a.log", "2026-01-01 10:00:00", None),
            ev("a.log", "2026-01-01 10:01:00", None),
            ev("a.log", "2026-01-01 09:10:00", None),
            ev("a.log", "2026-01-01 07:00:00", None),
            ev("a.log", "2026-01-01 07:01:00", None),
        ];
        let j = detect_jumps(&v);
        assert_eq!(j.len(), 1);
        assert_eq!(j[0].to.date(), NaiveDate::from_ymd_opt(2026, 1, 1).unwrap());
        // An unordered dump (newest first) is not reported jump by jump.
        let dump: Vec<Event> = (0..10)
            .map(|i| ev("dump.txt", &format!("2026-01-{:02} 10:00:00", 20 - i), None))
            .collect();
        assert!(detect_jumps(&dump).is_empty());
        let mut d = vec![
            ev("a-1.log", "2026-01-01 10:00:00", Some(0)),
            ev("a.log", "2026-01-01 10:00:00", Some(0)),
        ];
        resolve_utc(&mut d, None, &[]);
        let (m, dropped) = merge(d);
        assert_eq!(dropped, 1);
        assert_eq!(m.len(), 1);
    }

    /// A line written twice in one log is a repetition; only the second copy of
    /// the log is dropped.
    #[test]
    fn repetitions_in_one_file_stay() {
        let t = "2026-01-01 10:00:00";
        let mut d: Vec<Event> = ["a.log", "a.log", "a-1.log", "a-1.log", "a-1.log"]
            .iter()
            .map(|f| ev(f, t, Some(0)))
            .collect();
        resolve_utc(&mut d, None, &[]);
        let (m, dropped) = merge(d);
        assert_eq!((m.len(), dropped), (3, 2));
    }

    #[test]
    fn tz_parse() {
        assert_eq!(parse_tz("+01:00"), Some(60));
        assert_eq!(parse_tz("-0530"), Some(-330));
        assert_eq!(parse_tz("UTC"), Some(0));
        assert_eq!(parse_tz("2"), Some(120));
        assert_eq!(parse_tz("x"), None);
    }
}
