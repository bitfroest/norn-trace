//! Day/month order of the MSI log header.
//!
//! Windows Installer writes `=== Verbose logging started: 30/07/2026  07:59:23`
//! in the short date format of the system: month first (en-US) or day first
//! (en-GB, en-CH, fr-FR …), both with `/`. The order of one header is taken from
//!
//! 1. the file itself (a part above 12, a dot or a dash means day first),
//! 2. other logs of the package that run at that minute (ScriptRunner, IME),
//! 3. the modification time of the file,
//! 4. the other MSI logs of the package with `/`. Logs with dots do not count:
//!    system and user can have different formats, and packages with both
//!    `16.12.2026` and `10/27/2026` exist.
//!
//! With several devices only the logs of the same one count.
//!
//! Without any of these the month is read first and the file is reported as
//! unclear, never silently.

use crate::model::Event;
use chrono::{Duration, NaiveDate, NaiveDateTime, NaiveTime};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Range;
use std::sync::OnceLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Order {
    MonthFirst,
    DayFirst,
}

/// Date and time of one "logging started" header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    a: u32,
    b: u32,
    year: i32,
    time: NaiveTime,
    /// Order stated by the date itself.
    own: Option<Order>,
    /// Written with `/`, the only form with two readings.
    slash: bool,
    /// Both orders give a valid but different date.
    pub ambiguous: bool,
}

fn re() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"=== (?:Verbose )?[Ll]ogging started: (\d{1,4})([/.\-])\s?(\d{1,2})[/.\-]\s?(\d{1,4})\s+(\d{1,2}):(\d{2}):(\d{2})").unwrap()
    })
}

/// The header in `line`, if any.
pub fn header(line: &str) -> Option<Header> {
    // cheap test first: MSI logs have tens of thousands of lines
    if !line.contains("ogging started: ") {
        return None;
    }
    let c = re().captures(line)?;
    let n = |i: usize| c[i].parse::<u32>().ok();
    let time = NaiveTime::from_hms_opt(n(5)?, n(6)?, n(7)?)?;
    // year first (sv-SE, ISO): month follows
    if c[1].len() == 4 {
        return Some(Header {
            a: n(3)?,
            b: n(4)?,
            year: c[1].parse().ok()?,
            time,
            own: Some(Order::MonthFirst),
            slash: false,
            ambiguous: false,
        });
    }
    if c[1].len() > 2 || c[4].len() != 4 {
        return None;
    }
    let (a, b) = (n(1)?, n(3)?);
    let own = if &c[2] != "/" || a > 12 {
        Some(Order::DayFirst)
    } else if b > 12 {
        Some(Order::MonthFirst)
    } else {
        None
    };
    Some(Header {
        a,
        b,
        year: c[4].parse().ok()?,
        time,
        own,
        slash: &c[2] == "/",
        ambiguous: own.is_none() && a != b,
    })
}

impl Header {
    pub fn at(&self, o: Order) -> Option<NaiveDateTime> {
        let (m, d) = match self.own.unwrap_or(o) {
            Order::MonthFirst => (self.a, self.b),
            Order::DayFirst => (self.b, self.a),
        };
        Some(NaiveDate::from_ymd_opt(self.year, m, d)?.and_time(self.time))
    }
}

/// Order stated by a header of the same file; month first if none does.
pub fn file_order(headers: impl Iterator<Item = Header>) -> Order {
    headers
        .filter_map(|h| h.own)
        .next()
        .unwrap_or(Order::MonthFirst)
}

/// Headers of one file with their event index.
type Headers = Vec<(usize, Header)>;

/// Another log runs within this many minutes of the MSI start.
const NEAR_MIN: i64 = 5;

/// Correct the dates of ambiguous MSI logs with the evidence of the package.
/// `mtimes`: modification time per file. `clocks`: with several devices the one whose
/// logs count for each ([`crate::devices::Devices::clocks`]); a log of another one says
/// nothing (#149). Returns the files that stay unclear.
pub fn resolve(
    events: &mut [Event],
    mtimes: &HashMap<String, NaiveDateTime>,
    clocks: &[u32],
) -> Vec<String> {
    let of = |e: &Event| (clocks.get(e.device as usize).copied()).unwrap_or(e.device);
    // files in input order: index range and headers
    let mut files: Vec<(Range<usize>, Headers)> = Vec::new();
    let mut start = 0;
    while start < events.len() {
        let mut end = start + 1;
        while end < events.len()
            && (events[end].device, &events[end].file)
                == (events[start].device, &events[start].file)
        {
            end += 1;
        }
        if events[start].source == "msi" {
            let h: Vec<_> = (start..end)
                .filter_map(|i| Some((i, header(&events[i].message)?)))
                .collect();
            if !h.is_empty() {
                files.push((start..end, h));
            }
        }
        start = end;
    }
    let open = |h: &[(usize, Header)]| {
        h.iter().any(|(_, h)| h.ambiguous) && h.iter().all(|(_, h)| h.own.is_none())
    };
    if !files.iter().any(|(_, h)| open(h)) {
        return Vec::new();
    }
    let mut others: Vec<(u32, NaiveDateTime)> = events
        .iter()
        .filter(|e| e.source != "msi" && !e.source.starts_with("evtx:"))
        .filter(|e| !e.source.starts_with("etl:"))
        .filter_map(|e| Some((of(e), e.local?)))
        .collect();
    others.sort_unstable();
    let near = |device: u32, t: Option<NaiveDateTime>| {
        t.is_some_and(|t| {
            let i = others.partition_point(|x| *x < (device, t - Duration::minutes(NEAR_MIN)));
            others
                .get(i)
                .is_some_and(|x| *x <= (device, t + Duration::minutes(NEAR_MIN)))
        })
    };
    let one_of = |month: bool, day: bool| match (month, day) {
        (true, false) => Some(Order::MonthFirst),
        (false, true) => Some(Order::DayFirst),
        _ => None,
    };
    let by_logs = |device: u32, h: &[(usize, Header)]| {
        let hit = |o| h.iter().any(|(_, h)| h.ambiguous && near(device, h.at(o)));
        one_of(hit(Order::MonthFirst), hit(Order::DayFirst))
    };
    let by_mtime = |file: &str, h: &[(usize, Header)]| {
        let m = mtimes.get(file)?;
        let hit = |o| {
            h.iter().any(|(_, h)| {
                h.at(o)
                    .is_some_and(|t| (*m - t).num_minutes().abs() <= 24 * 60)
            })
        };
        one_of(hit(Order::MonthFirst), hit(Order::DayFirst))
    };
    let mut orders: Vec<Option<Order>> = files
        .iter()
        .map(|(range, h)| {
            if !open(h) {
                // no question here, but an answer for the others
                return h.iter().filter(|(_, h)| h.slash).find_map(|(_, h)| h.own);
            }
            let first = &events[range.start];
            by_logs(of(first), h).or_else(|| by_mtime(&first.file, h))
        })
        .collect();
    let devices: Vec<u32> = (files.iter())
        .map(|(range, _)| of(&events[range.start]))
        .collect();
    let known: HashSet<(u32, Order)> = (devices.iter().zip(&orders))
        .filter_map(|(device, order)| Some((*device, (*order)?)))
        .collect();
    let mut unclear = Vec::new();
    for (((range, h), order), device) in files.iter().zip(orders.iter_mut()).zip(devices) {
        if order.is_none() && open(h) {
            let seen = |o: Order| known.contains(&(device, o));
            let package = one_of(seen(Order::MonthFirst), seen(Order::DayFirst));
            *order = package;
            if package.is_none() {
                unclear.push(events[range.start].file.clone());
            }
        }
    }
    for ((range, h), order) in files.iter().zip(&orders) {
        if *order != Some(Order::DayFirst) || !open(h) {
            continue;
        }
        // read as month first so far: move every section by the difference
        let starts: BTreeMap<usize, Duration> = h
            .iter()
            .filter_map(|(i, h)| Some((*i, h.at(Order::DayFirst)? - h.at(Order::MonthFirst)?)))
            .collect();
        for (i, e) in events
            .iter_mut()
            .enumerate()
            .take(range.end)
            .skip(range.start)
        {
            if let (Some((_, d)), Some(l)) = (starts.range(..=i).next_back(), e.local) {
                e.local = Some(l + *d);
            }
        }
    }
    unclear
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::plain;

    fn msi(date: &str, file: &str) -> Vec<Event> {
        let t = format!("=== Verbose logging started: {date}  07:59:23  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\WINDOWS\\System32\\MsiExec.exe ===\r\nMSI (s) (94:A4) [08:02:26:368]: Product: Contoso Reader -- Update 'x' installed successfully.\r\n");
        plain::parse(&t, "msi", file)
    }
    fn log(line: &str) -> Vec<Event> {
        plain::parse(line, "patchmypc-scriptrunner", "PatchMyPC-ScriptRunner.log")
    }
    fn day(e: &[Event], file: &str) -> String {
        let e = e.iter().rfind(|e| e.file == file).unwrap();
        e.local.map(|t| t.to_string()).unwrap_or_default()
    }

    #[test]
    fn day_first_is_read_from_the_header() {
        let e = msi("30/07/2026", "a.log");
        assert_eq!(day(&e, "a.log"), "2026-07-30 08:02:26.368");
        let e = msi("07/30/2026", "a.log");
        assert_eq!(day(&e, "a.log"), "2026-07-30 08:02:26.368");
        let e = msi("2026-07-30", "a.log");
        assert_eq!(day(&e, "a.log"), "2026-07-30 08:02:26.368");
        let e = msi("5-8-2026", "a.log");
        assert_eq!(day(&e, "a.log"), "2026-08-05 08:02:26.368");
    }

    #[test]
    fn package_decides_unclear_dates() {
        let none = HashMap::new();
        // another MSI log of the package has a day above 12
        let mut e = msi("05/08/2026", "a.log");
        e.extend(msi("30/07/2026", "b.log"));
        assert!(resolve(&mut e, &none, &[]).is_empty());
        assert_eq!(day(&e, "a.log"), "2026-08-05 08:02:26.368");
        assert_eq!(day(&e, "b.log"), "2026-07-30 08:02:26.368");
        // … or a month-first date
        let mut e = msi("05/08/2026", "a.log");
        e.extend(msi("07/30/2026", "b.log"));
        assert!(resolve(&mut e, &none, &[]).is_empty());
        assert_eq!(day(&e, "a.log"), "2026-05-08 08:02:26.368");
        // the runner log runs at that minute
        let mut e = msi("05/08/2026", "a.log");
        e.extend(log("2026-08-05 07:59:22 Starting"));
        assert!(resolve(&mut e, &none, &[]).is_empty());
        assert_eq!(day(&e, "a.log"), "2026-08-05 08:02:26.368");
        // file time
        let mut e = msi("05/08/2026", "a.log");
        let t = NaiveDate::from_ymd_opt(2026, 8, 5)
            .and_then(|d| d.and_hms_opt(6, 2, 28))
            .unwrap();
        assert!(resolve(&mut e, &HashMap::from([("a.log".to_string(), t)]), &[]).is_empty());
        assert_eq!(day(&e, "a.log"), "2026-08-05 08:02:26.368");
    }

    #[test]
    fn files_of_one_path_on_two_devices_are_two() {
        let mut e = msi("05/08/2026", "a.log");
        let mut other = msi("30/07/2026", "a.log");
        other.iter_mut().for_each(|e| e.device = 1);
        e.extend(other);
        assert_eq!(resolve(&mut e, &HashMap::new(), &[]), ["a.log"]);
    }

    #[test]
    fn no_evidence_is_reported() {
        let mut e = msi("05/08/2026", "a.log");
        assert_eq!(resolve(&mut e, &HashMap::new(), &[]), ["a.log"]);
        assert_eq!(day(&e, "a.log"), "2026-05-08 08:02:26.368");
        // a log with dots says nothing about one with slashes
        let mut e = msi("05/08/2026", "a.log");
        e.extend(msi("16.12.2026", "b.log"));
        assert_eq!(resolve(&mut e, &HashMap::new(), &[]), ["a.log"]);
        // the same number twice is no question
        let mut e = msi("07/07/2026", "a.log");
        assert!(resolve(&mut e, &HashMap::new(), &[]).is_empty());
    }
}
