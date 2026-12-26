//! Time normalization (time zones), merging, de-duplication and time-jump detection.

use crate::model::{Event, TzBasis};
use crate::zone::{Offset, ZoneRule};
use chrono::{DateTime, Datelike, Duration, NaiveDateTime, Timelike, Utc, Weekday};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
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
    /// The same by device (see [`Event::device`]).
    pub unknown_on: BTreeMap<u32, usize>,
    /// Devices that say no zone and have the one of another, see
    /// [`crate::devices::Devices::clocks`], with that other one.
    pub taken_from: BTreeMap<u32, u32>,
    pub offsets_seen: Vec<i32>,
    /// An entry took the offset of a log that states one.
    pub from_logs: bool,
    /// An entry took the offset a collector of the package noted.
    pub from_collector: bool,
    /// Entries whose offset follows the zone rule of the collector.
    pub ruled_events: usize,
    /// The other entries with an inferred offset cover more than a day.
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
/// one in a log an offset of 0 counts here. Only what is of the same device says
/// something about an entry; `clocks` ([`crate::devices::Devices::clocks`]) names the
/// one whose clock each device has, a device beyond it has its own. With packages of
/// several collectors on one device every file takes its offset from its own package.
pub fn resolve_utc(
    events: &mut [Event],
    user_offset: Option<i32>,
    stated: &[Stated],
    clocks: &[u32],
) -> TzReport {
    let mut rep = TzReport {
        user_offset,
        ..Default::default()
    };
    // samples of explicit offsets (local time, offset)
    // Only local-time logs that state their offset are evidence for the device
    // zone (PSADT/ConfigMgr bias, "+0100" suffixes); UTC logs ("Z") are not.
    let says = |e: &&Event| {
        e.utc.is_none()
            && (e.offset_min.is_some_and(|o| o != 0)
                || e.source == "psadt" && e.offset_min.is_some())
    };
    // the offsets each device says itself
    let mut own: BTreeMap<u32, BTreeSet<i32>> = BTreeMap::new();
    let logs = (events.iter().filter(says)).filter_map(|e| Some((e.device, e.offset_min?)));
    for (device, off) in logs.chain(stated.iter().map(|s| (s.device, s.offset_min))) {
        own.entry(device).or_default().insert(off);
    }
    let clocks = one_zone(clocks, &own);
    let stated = OfDevices::new(stated, &clocks);
    let mut samples: Vec<(Package, Sample)> = (events.iter().filter(says))
        .filter_map(|e| {
            let at = (e.local?, e.offset_min?, false);
            Some((stated.package(e.device, &e.file), at))
        })
        .collect();
    samples.extend(stated.by_clock.values().flatten().map(|s| {
        let at = (s.local, s.offset_min, true);
        (stated.package(s.device, &s.root), at)
    }));
    samples.sort();
    rep.samples = samples.len();
    let mut seen: Vec<i32> = samples.iter().map(|s| s.1 .1).collect();
    seen.sort();
    seen.dedup();
    rep.offsets_seen = seen;
    let inferred_offsets = match user_offset {
        Some(_) => vec![None; events.len()],
        None => infer(events, &samples, &stated),
    };
    let mut known = false;
    let mut inferred: Option<(NaiveDateTime, NaiveDateTime)> = None;
    for (e, found) in events.iter_mut().zip(inferred_offsets) {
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
        } else if let Some(((_, off, collector), ruled)) = found {
            rep.from_collector |= collector;
            rep.from_logs |= !collector;
            e.utc = Some(to_utc(local, off));
            e.offset_min = Some(off);
            e.tz = TzBasis::Inferred;
            rep.inferred_events += 1;
            if !own.contains_key(&e.device) {
                let mut others = own.keys().copied();
                let from = others.find(|d| stated.clock(*d) == stated.clock(e.device));
                rep.taken_from.extend(from.map(|d| (e.device, d)));
            }
            if ruled {
                rep.ruled_events += 1;
                rep.offsets_seen.push(off);
            } else {
                let (from, to) = inferred.unwrap_or((local, local));
                inferred = Some((from.min(local), to.max(local)));
            }
        } else {
            e.utc = Some(to_utc(local, 0));
            e.tz = TzBasis::Unknown;
            rep.unknown_events += 1;
            *rep.unknown_on.entry(e.device).or_default() += 1;
        }
        known |= e.tz != TzBasis::Unknown;
    }
    rep.offsets_seen.sort();
    rep.offsets_seen.dedup();
    rep.inferred_days = inferred.is_some_and(|(from, to)| to - from > Duration::days(1));
    rep.local_only = rep.unknown_events > 0 && !known;
    rep
}

/// `clocks` without those two devices share although they say offsets more than an hour
/// apart: that is not summer and winter of one zone.
fn one_zone(clocks: &[u32], own: &BTreeMap<u32, BTreeSet<i32>>) -> Vec<u32> {
    let near = |a: &BTreeSet<i32>, b: &BTreeSet<i32>| {
        a.iter().any(|x| b.iter().any(|y| (x - y).abs() <= 60))
    };
    let of = |(device, &clock): (usize, &u32)| {
        let device = device as u32;
        match (own.get(&device), own.get(&clock)) {
            (Some(a), Some(b)) if !near(a, b) => device,
            _ => clock,
        }
    };
    clocks.iter().enumerate().map(of).collect()
}

fn to_utc(local: NaiveDateTime, off_min: i32) -> DateTime<Utc> {
    DateTime::<Utc>::from_naive_utc_and_offset(local - Duration::minutes(off_min as i64), Utc)
}

/// What a collector noted: the local time of the device when it built the
/// package in the folder `root`, and the offset in minutes east of UTC.
#[derive(Debug, Clone, PartialEq)]
pub struct Stated {
    pub root: String,
    /// The device the package is of.
    pub device: u32,
    pub local: NaiveDateTime,
    pub offset_min: i32,
    /// The rule of the zone, if the collector noted one that fits the offset.
    pub rule: Option<ZoneRule>,
}

/// A local time, its offset, and whether a collector noted it (else a log).
type Sample = (NaiveDateTime, i32, bool);
/// The reference points before and behind the clock was set back.
type SetBack = (Sample, Sample);

/// A package: the device whose clock it has, and its folder. No folder with one
/// package of the device only (what lies next to it is about the same one), and for a
/// file outside of all of them.
type Package<'a> = (u32, Option<&'a str>);

/// What the collectors noted, by the device whose clock it is.
struct OfDevices<'a> {
    clocks: &'a [u32],
    by_clock: BTreeMap<u32, Vec<&'a Stated>>,
}

impl<'a> OfDevices<'a> {
    fn new(stated: &'a [Stated], clocks: &'a [u32]) -> Self {
        let by_clock = BTreeMap::new();
        let mut out = OfDevices { clocks, by_clock };
        for s in stated {
            let own = out.by_clock.entry(out.clock(s.device)).or_default();
            own.push(s);
        }
        out
    }
    fn clock(&self, device: u32) -> u32 {
        (self.clocks.get(device as usize).copied()).unwrap_or(device)
    }
    fn of(&self, clock: u32) -> &[&'a Stated] {
        self.by_clock.get(&clock).map_or(&[], Vec::as_slice)
    }
    /// The package a file of this device belongs to.
    fn package(&self, device: u32, file: &str) -> Package<'a> {
        let clock = self.clock(device);
        let own = self.of(clock);
        let several = own.iter().any(|s| s.root != own[0].root);
        let roots = own.iter().map(|s| s.root.as_str());
        let root = roots.filter(|r| several && file.starts_with(r));
        (clock, root.max_by_key(|r| r.len()))
    }
    /// The zone rule for the files of a package.
    fn rule(&self, (clock, root): Package) -> Option<&'a ZoneRule> {
        let own = self.of(clock);
        let first = own.first()?.root.as_str();
        let single = own.iter().all(|s| s.root == first);
        // outside of several packages: nobody knows which one it belongs to
        let root = root.or(single.then_some(first))?;
        own.iter().find(|s| s.root == root)?.rule.as_ref()
    }
}

/// The offset of `t` by the rule instead of the one of its reference point, and
/// whether the rule decided. A log with an offset the zone does not have was
/// written elsewhere (a device that travels): then the nearest one stands.
fn by_rule(rule: Option<&ZoneRule>, s: Sample, t: NaiveDateTime) -> (Sample, bool) {
    let Some(rule) = rule.filter(|r| r.offset(s.0).fits(s.1)) else {
        return (s, false);
    };
    match rule.offset(t) {
        Offset::One(off) if off != s.1 => ((s.0, off, true), true),
        // in the repeated hour the nearest point is the best guess, if it is
        // one of the two
        Offset::Either(_, second) if !rule.offset(t).fits(s.1) => ((s.0, second, true), true),
        _ => (s, true),
    }
}

/// Where the rule sets the clock back in the years of `file`: the last second
/// before and the first one behind.
fn set_back_by_rule(rule: &ZoneRule, file: &[Event]) -> Vec<SetBack> {
    let mut years: Vec<i32> = file
        .iter()
        .filter_map(|e| Some(e.local?.date().year()))
        .collect();
    years.sort();
    years.dedup();
    let local = |c: DateTime<Utc>, off: i32| (c + Duration::minutes(off.into())).naive_utc();
    years
        .into_iter()
        .flat_map(|y| rule.changes(y))
        .filter(|c| c.behind < c.before)
        .map(|c| {
            let last = c.at - Duration::seconds(1);
            (
                (local(last, c.before), c.before, true),
                (local(c.at, c.behind), c.behind, true),
            )
        })
        .collect()
}

/// The reference point each event without a zone takes its offset from, and
/// whether the zone rule decided: the nearest one of its package, and at the end
/// of daylight saving time the one before or behind the step of the clock in its
/// file.
fn infer(
    events: &[Event],
    samples: &[(Package, Sample)],
    stated: &OfDevices,
) -> Vec<Option<(Sample, bool)>> {
    let mut sets: HashMap<Package, (Vec<Sample>, Vec<SetBack>)> = HashMap::new();
    let mut out = Vec::with_capacity(events.len());
    // the events of one file stand together, in the order of the file
    for file in events.chunk_by(|a, b| (a.device, &a.file) == (b.device, &b.file)) {
        let own = stated.package(file[0].device, &file[0].file);
        let (points, ends) = sets.entry(own).or_insert_with(|| {
            // a file outside of all packages goes by every one of its device
            let of =
                (samples.iter()).filter(|s| s.0 .0 == own.0 && (own.1.is_none() || s.0 == own));
            let mut points: Vec<Sample> = of.map(|s| s.1).collect();
            points.sort();
            let ends = clock_set_back(&points);
            (points, ends)
        });
        let from = out.len();
        let open = |e: &Event| {
            e.local
                .filter(|_| e.utc.is_none() && e.offset_min.is_none())
        };
        let rule = stated.rule(own);
        out.extend(file.iter().map(|e| {
            let t = open(e)?;
            Some(by_rule(rule, nearest(points, t)?, t))
        }));
        // the step of the rule for the entries the rule decides, the one between
        // two reference points for the others
        let by_rule = rule.map_or(Vec::new(), |r| set_back_by_rule(r, file));
        let steps = (ends.iter().map(|s| (s, false))).chain(by_rule.iter().map(|s| (s, true)));
        for ((before, behind), ruled) in steps {
            let Some(step) = step_back(file, before, behind) else {
                continue;
            };
            // near the change only: further away the nearest one is right
            let near = Duration::hours(3);
            for (i, e) in file.iter().enumerate() {
                let Some(t) = open(e) else { continue };
                if out[from + i].is_some_and(|x| x.1 != ruled) {
                    continue;
                }
                if i < step && to_utc(t, before.1) > utc_of(before) - near {
                    out[from + i] = Some((*before, ruled));
                } else if i >= step && to_utc(t, behind.1) < utc_of(behind) + near {
                    out[from + i] = Some((*behind, ruled));
                }
            }
        }
    }
    out
}

fn utc_of(s: &Sample) -> DateTime<Utc> {
    to_utc(s.0, s.1)
}

/// Neighbouring reference points between which the clock was set back an hour.
fn clock_set_back(points: &[Sample]) -> Vec<SetBack> {
    // by UTC: in the repeated hour the local times say nothing about the order
    let mut p = points.to_vec();
    p.sort_by_key(|s| (utc_of(s), s.1));
    p.windows(2)
        .filter(|w| w[0].1 - w[1].1 == 60)
        .map(|w| (w[0], w[1]))
        .collect()
}

/// Index of the entry with which the clock of `file` is an hour behind, when it
/// was set back between the two points. None when no entry or more than one
/// steps back like that, or when the file goes back further somewhere (logs put
/// together, no order at all): then it does not tell.
fn step_back(file: &[Event], before: &Sample, behind: &Sample) -> Option<usize> {
    let mut last: Option<NaiveDateTime> = None;
    let mut found = None;
    for (i, e) in file.iter().enumerate() {
        let Some(t) = e.local else { continue };
        if let Some(l) = last.filter(|l| *l > t) {
            // the pause between the two entries shortens the step
            let back = (l - t).num_minutes();
            if back > 62 {
                return None;
            }
            let about_an_hour = back >= 30 && night_of_change(l) && night_of_change(t);
            let between =
                to_utc(l, before.1) < utc_of(behind) && to_utc(t, behind.1) > utc_of(before);
            if about_an_hour && between && found.replace(i).is_some() {
                return None;
            }
        }
        last = Some(t);
    }
    found
}

/// Daylight saving time ends in the night to a Sunday, between 23:00 and 04:00
/// on nearly every clock. Any other step back is one of the log, not of the clock.
fn night_of_change(t: NaiveDateTime) -> bool {
    match t.weekday() {
        Weekday::Sat => t.hour() == 23,
        Weekday::Sun => t.hour() < 4,
        _ => false,
    }
}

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
/// the n-th of them in one file is the copy of the n-th in another. On another device
/// the same line is an entry of its own.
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
        e.device.hash(&mut h);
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

    fn stated(root: &str, local: &str, offset_min: i32) -> Stated {
        let local = NaiveDateTime::parse_from_str(local, "%Y-%m-%d %H:%M:%S").unwrap();
        Stated {
            root: root.into(),
            device: 0,
            local,
            offset_min,
            rule: None,
        }
    }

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
        let rep = resolve_utc(&mut v, None, &[], &[]);
        assert_eq!(rep.inferred_events, 1);
        assert_eq!(v[1].utc.unwrap().to_rfc3339(), "2026-08-01T10:30:00+00:00");
        let mut v = vec![ev("ime.log", "2026-12-01 12:30:00", None)];
        let rep = resolve_utc(&mut v, Some(60), &[], &[]);
        assert_eq!(rep.inferred_events, 0);
        assert_eq!(v[0].tz, TzBasis::User);
        assert_eq!(v[0].utc.unwrap().to_rfc3339(), "2026-12-01T11:30:00+00:00");
        let mut v = vec![ev("ime.log", "2026-12-01 12:30:00", None)];
        let rep = resolve_utc(&mut v, None, &[], &[]);
        assert_eq!(rep.unknown_events, 1);
    }

    /// The offset a collector noted (#10): for logs without one, also when it is 0.
    #[test]
    fn offset_of_a_collector() {
        for (off, want) in [
            (60, "2026-12-19T09:30:00+00:00"),
            (0, "2026-12-19T10:30:00+00:00"),
        ] {
            let stated = [stated("", "2026-12-20 11:00:00", off)];
            let mut v = vec![ev("ime.log", "2026-12-19 10:30:00", None)];
            let rep = resolve_utc(&mut v, None, &stated, &[]);
            assert_eq!(v[0].utc.unwrap().to_rfc3339(), want);
            assert_eq!(v[0].tz, TzBasis::Inferred);
            assert_eq!((rep.inferred_events, rep.unknown_events), (1, 0));
            assert!(rep.from_collector && !rep.from_logs);
            assert!(!rep.local_only && !rep.inferred_days);
            assert_eq!(rep.offsets_seen, [off]);
            // --tz wins
            let mut v = vec![ev("ime.log", "2026-12-19 10:30:00", None)];
            resolve_utc(&mut v, Some(120), &stated, &[]);
            assert_eq!(v[0].tz, TzBasis::User);
            assert_eq!(v[0].utc.unwrap().to_rfc3339(), "2026-12-19T08:30:00+00:00");
        }
        // a log that states its offset decides near its own time
        let mut v = vec![
            ev("psadt.log", "2026-10-20 12:00:00", Some(120)),
            ev("ime.log", "2026-10-20 12:30:00", None),
            ev("ime.log", "2026-12-19 10:30:00", None),
        ];
        let rep = resolve_utc(&mut v, None, &[stated("", "2026-12-20 11:00:00", 60)], &[]);
        assert_eq!(v[1].utc.unwrap().to_rfc3339(), "2026-10-20T10:30:00+00:00");
        assert_eq!(v[2].utc.unwrap().to_rfc3339(), "2026-12-19T09:30:00+00:00");
        // each source gave an entry its offset
        assert!(rep.from_logs && rep.from_collector && rep.inferred_days);
        // a collector whose offset no entry took is not named
        let mut v = vec![
            ev("psadt.log", "2026-12-20 10:00:00", Some(60)),
            ev("ime.log", "2026-12-20 10:01:00", None),
        ];
        let rep = resolve_utc(&mut v, None, &[stated("", "2026-12-20 11:00:00", 60)], &[]);
        assert!(rep.from_logs && !rep.from_collector);
    }

    /// UTC of the entries without an offset, as "HH:MM".
    fn times(v: &[Event]) -> Vec<String> {
        v.iter()
            .filter(|e| e.tz == TzBasis::Inferred)
            .map(|e| e.utc.unwrap().format("%H:%M").to_string())
            .collect()
    }

    /// The clock goes back from 03:00 to 02:00: the order of the file tells which
    /// of the two hours an entry belongs to (#61).
    #[test]
    fn the_repeated_hour_follows_the_order_of_the_file() {
        let day = |t: &str| format!("2026-10-25 {t}:00");
        let run = |points: &[(&str, i32)], lines: &[&str]| {
            let mut v: Vec<Event> = points
                .iter()
                .map(|(t, off)| ev("psadt.log", &day(t), Some(*off)))
                .collect();
            v.extend(lines.iter().map(|t| ev("ime.log", &day(t), None)));
            resolve_utc(&mut v, None, &[], &[]);
            times(&v)
        };
        // points on both sides of the step, in the repeated hour itself
        assert_eq!(
            run(
                &[("02:50", 120), ("02:10", 60)],
                &["01:58", "02:12", "02:55", "02:01", "02:49", "03:10"]
            ),
            ["23:58", "00:12", "00:55", "01:01", "01:49", "02:10"]
        );
        // points hours away
        assert_eq!(
            run(
                &[("00:30", 120), ("07:00", 60)],
                &["02:10", "02:50", "02:05", "02:55", "03:20"]
            ),
            ["00:10", "00:50", "01:05", "01:55", "02:20"]
        );
        // no step (nothing was written in one of the hours), or several of them
        // (no order to go by): the nearest point, as before
        assert_eq!(
            run(&[("00:30", 120), ("07:00", 60)], &["01:50", "04:30"]),
            ["23:50", "03:30"]
        );
        assert_eq!(
            run(
                &[("00:30", 120), ("07:00", 60)],
                &["02:50", "02:05", "02:55", "02:10"]
            ),
            ["00:50", "00:05", "00:55", "00:10"]
        );
        // a step of an hour where the offset did not change is none of the clock
        assert_eq!(
            run(&[("00:30", 120), ("07:00", 120)], &["02:50", "02:00"]),
            ["00:50", "00:00"]
        );
    }

    /// Entries out of order and logs put together are no change of the clock: the
    /// nearest point decides, also between points that are months apart (#61).
    #[test]
    fn a_step_of_the_log_is_no_change_of_the_clock() {
        let run = |lines: &[&str]| {
            let mut v = vec![
                ev("psadt.log", "2026-10-20 12:00:00", Some(120)),
                ev("psadt.log", "2026-12-20 12:00:00", Some(60)),
            ];
            v.extend(
                lines
                    .iter()
                    .map(|t| ev("ime.log", &format!("2026-{t}:00"), None)),
            );
            resolve_utc(&mut v, None, &[], &[]);
            times(&v)
        };
        // a late entry on a working day
        assert_eq!(
            run(&["12-09 09:00", "12-10 10:45", "12-10 10:00", "12-10 10:50"]),
            ["08:00", "09:45", "09:00", "09:50"]
        );
        // the second log begins again before the change
        assert_eq!(
            run(&["10-25 02:50", "10-25 02:05", "12-19 08:00", "10-21 08:00"]),
            ["00:50", "00:05", "07:00", "06:00"]
        );
        // the change itself
        assert_eq!(
            run(&["10-24 08:00", "10-25 02:50", "10-25 02:05", "10-26 08:00"]),
            ["06:00", "00:50", "01:05", "07:00"]
        );
    }

    /// Packages of two devices: each file takes the offset of its own (#61).
    #[test]
    fn two_packages_keep_their_offsets() {
        let both = [
            stated("A.zip/", "2026-12-20 11:00:00", 60),
            stated("B.zip/", "2026-12-20 05:00:00", -300),
        ];
        let mut v = vec![
            ev("A.zip/ime.log", "2026-12-20 05:01:00", None),
            ev("B.zip/psadt.log", "2026-12-20 10:58:00", Some(-300)),
            ev("B.zip/ime.log", "2026-12-20 10:59:00", None),
            // outside of both: the nearest one
            ev("ime.log", "2026-12-20 05:01:00", None),
        ];
        resolve_utc(&mut v, None, &both, &[]);
        assert_eq!(times(&v), ["04:01", "15:59", "10:01"]);
        // one package: a log next to it is about the same device
        let mut v = vec![
            ev("psadt.log", "2026-10-20 12:00:00", Some(120)),
            ev("A.zip/ime.log", "2026-10-20 12:30:00", None),
        ];
        resolve_utc(&mut v, None, &both[..1], &[]);
        assert_eq!(times(&v), ["10:30"]);
    }

    /// With the rule of the zone every entry has the offset of its own day, also
    /// when only the collector's offset is known (#61).
    #[test]
    fn the_zone_rule_gives_each_entry_the_offset_of_its_day() {
        let rule = ZoneRule::read(&crate::zone::tests::north().to_string());
        assert!(rule.is_some());
        let with = |root: &str, local: &str, off: i32| Stated {
            rule: rule.clone(),
            ..stated(root, local, off)
        };
        let run = |points: Vec<Event>, lines: &[&str], stated: &[Stated]| {
            let mut v = points;
            v.extend(
                lines
                    .iter()
                    .map(|t| ev("ime.log", &format!("2026-{t}:00"), None)),
            );
            let rep = resolve_utc(&mut v, None, stated, &[]);
            (times(&v), rep)
        };
        let winter = [with("", "2026-12-20 11:00:00", 60)];
        let lines = ["08-01 12:00", "10-24 12:00", "10-26 12:00", "12-19 12:00"];
        let (got, rep) = run(vec![], &lines, &winter);
        assert_eq!(got, ["10:00", "10:00", "11:00", "11:00"]);
        assert_eq!((rep.inferred_events, rep.ruled_events), (4, 4));
        assert_eq!(rep.offsets_seen, [60, 120]);
        assert!(rep.from_collector && !rep.inferred_days);
        // without the rule: the offset of the day of collection
        let (got, rep) = run(vec![], &lines, &[stated("", "2026-12-20 11:00:00", 60)]);
        assert_eq!(got, ["11:00", "11:00", "11:00", "11:00"]);
        assert!(rep.ruled_events == 0 && rep.inferred_days);
        // the repeated hour follows the order of the file
        let night = ["10-25 01:58", "10-25 02:50", "10-25 02:05", "10-25 03:10"];
        let (got, _) = run(vec![], &night, &winter);
        assert_eq!(got, ["23:58", "00:50", "01:05", "02:10"]);
        // a log written in another zone stands for its time
        let away = vec![ev("psadt.log", "2026-08-01 12:00:00", Some(-300))];
        let (got, rep) = run(away, &["08-01 12:30", "12-19 12:00"], &winter);
        assert_eq!(got, ["17:30", "11:00"]);
        assert_eq!((rep.inferred_events, rep.ruled_events), (2, 1));
        // also in the night of the change, when its file goes back an hour
        let away = vec![ev("psadt.log", "2026-10-25 01:00:00", Some(-300))];
        let (got, rep) = run(away, &["10-25 02:50", "10-25 02:05"], &winter);
        assert_eq!(got, ["07:50", "07:05"]);
        assert_eq!((rep.inferred_events, rep.ruled_events), (2, 0));
        // two packages: each file has the rule of its own, a file outside none
        let both = [
            with("A.zip/", "2026-12-20 11:00:00", 60),
            stated("B.zip/", "2026-12-20 11:00:00", 60),
        ];
        let mut v: Vec<Event> = ["A.zip/ime.log", "B.zip/ime.log", "ime.log"]
            .iter()
            .map(|f| ev(f, "2026-08-01 12:00:00", None))
            .collect();
        resolve_utc(&mut v, None, &both, &[]);
        assert_eq!(times(&v), ["10:00", "11:00", "11:00"]);
    }

    /// What is known of one device says nothing about another (#149): neither its zone
    /// nor its rule, its reference points or the step of its clock.
    #[test]
    fn a_device_has_only_its_own_zone() {
        let on = |mut e: Event, device: u32| {
            e.device = device;
            e
        };
        let rule = ZoneRule::read(&crate::zone::tests::north().to_string());
        let north = Stated {
            rule: rule.clone(),
            ..stated("", "2026-12-20 11:00:00", 60)
        };
        let night = |device: u32| -> Vec<Event> {
            ["00:30", "02:50", "02:05", "07:00"]
                .iter()
                .map(|t| on(ev("b.log", &format!("2026-10-25 {t}:00"), None), device))
                .collect()
        };
        let known = |at: &str, off: i32, device: u32| on(ev("psadt.log", at, Some(off)), device);
        let of = |mut v: Vec<Event>, stated: &[Stated], tz: Option<i32>, clocks: &[u32]| {
            let rep = resolve_utc(&mut v, tz, stated, clocks);
            let own = v.iter().filter(|e| e.file == "b.log");
            let utc = own.map(|e| e.utc.unwrap().format("%H:%M").to_string());
            (utc.collect::<Vec<_>>(), rep)
        };
        let local = ["00:30", "02:50", "02:05", "07:00"];
        let ruled = ["22:30", "00:50", "01:05", "06:00"];
        // the rule of the device, and the one of another
        let one = std::slice::from_ref(&north);
        assert_eq!(of(night(0), one, None, &[]).0, ruled);
        let (got, rep) = of(night(1), one, None, &[]);
        assert_eq!(got, local);
        assert_eq!((rep.unknown_events, rep.inferred_events), (4, 0));
        assert_eq!(rep.unknown_on, BTreeMap::from([(1, 4)]));
        // unless both have one clock
        assert_eq!(of(night(1), one, None, &[0, 0]).0, ruled);
        // points on both sides of the step, with those of another device in between
        let points = |device: u32| {
            vec![
                known("2026-10-25 00:10:00", 120, device),
                known("2026-10-25 08:00:00", 60, device),
            ]
        };
        let far = || {
            vec![
                known("2026-10-25 00:30:00", -300, 0),
                known("2026-10-25 02:40:00", -300, 0),
                known("2026-10-25 07:00:00", -300, 0),
            ]
        };
        assert_eq!(of([points(1), night(1)].concat(), &[], None, &[]).0, ruled);
        let both = [far(), points(1), night(1)].concat();
        let west = [stated("", "2026-12-20 11:00:00", -300)];
        assert_eq!(of(both.clone(), &west, None, &[]).0, ruled);
        // --tz is for every device
        let (got, rep) = of(both, &west, Some(60), &[]);
        assert_eq!(got, ["23:30", "01:50", "01:05", "06:00"]);
        assert_eq!((rep.unknown_events, rep.inferred_events), (0, 0));
        // two devices with packages in folders of the same name: the device decides
        let two = [
            stated("A/", "2026-12-20 11:00:00", 60),
            Stated {
                device: 1,
                ..stated("A/", "2026-12-20 11:00:00", -300)
            },
        ];
        let at = |device| on(ev("A/ime.log", "2026-12-20 10:00:00", None), device);
        let mut v = vec![at(0), at(1)];
        resolve_utc(&mut v, None, &two, &[]);
        assert_eq!(times(&v), ["09:00", "15:00"]);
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
        resolve_utc(&mut d, None, &[], &[]);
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
        resolve_utc(&mut d, None, &[], &[]);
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
