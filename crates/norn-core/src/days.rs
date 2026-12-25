//! Hits of a finding per day, with the days no log covers.

use crate::model::{DayCount, Event, TzBasis};
use chrono::{DateTime, Days, Duration, NaiveDate, Utc};
use std::collections::HashMap;

/// Days shown at most, up to the last one of the package.
const MAX_DAYS: u64 = 60;

/// The days of a package and the ones each of its logs covers.
pub struct Calendar<'a> {
    period: Option<(NaiveDate, NaiveDate)>,
    /// First and last day of every file, per source.
    logs: HashMap<&'a str, Vec<(NaiveDate, NaiveDate)>>,
    clock: Clock,
}

/// The offsets of the device (minutes east of UTC) as its text logs tell them,
/// in the order of time. Event logs and traces carry UTC only.
struct Clock(Vec<(DateTime<Utc>, i32)>);

impl Clock {
    fn new(events: &[Event]) -> Self {
        let tells = |e: &&Event| match e.tz {
            TzBasis::Unknown => false,
            // 0 can stand for a log in UTC; the toolkit writes the one of the device
            TzBasis::Explicit => e.offset_min != Some(0) || e.source == "psadt",
            _ => true,
        };
        let of = |e: &Event| Some((e.utc?, e.offset_min?));
        let mut all: Vec<_> = events.iter().filter(tells).filter_map(of).collect();
        all.sort();
        Clock(all)
    }

    /// The date on the device.
    fn day(&self, e: &Event) -> Option<NaiveDate> {
        let local = e.local?;
        let utc = e
            .utc
            .filter(|_| e.tz == TzBasis::Explicit && e.offset_min == Some(0));
        let Some(utc) = utc else {
            return Some(local.date());
        };
        // the nearest log line that states an offset
        let i = self.0.partition_point(|s| s.0 < utc);
        let near = [i.checked_sub(1), Some(i)];
        let near = near.into_iter().flatten().filter_map(|i| self.0.get(i));
        let offset = near.min_by_key(|s| (s.0 - utc).abs()).map_or(0, |s| s.1);
        Some((local + Duration::minutes(offset.into())).date())
    }
}

/// The counted lines of a finding over the days of the package.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PerDay {
    /// The days shown; empty if there is nothing to compare.
    pub days: Vec<DayCount>,
    /// Lines before the first and after the last of these days.
    pub earlier: usize,
    pub later: usize,
    /// Lines without a time: they are in no day.
    pub untimed: usize,
}

/// What the numbers count: "hits", or "lines" where a hit of the finding is not
/// one line, so that the days do not add up to its count.
pub fn unit(count: usize, lines: usize) -> &'static str {
    if count == lines {
        "hits"
    } else {
        "lines"
    }
}

impl<'a> Calendar<'a> {
    pub fn new(events: &'a [Event]) -> Self {
        let clock = Clock::new(events);
        let mut files: HashMap<(&str, &str), (NaiveDate, NaiveDate)> = HashMap::new();
        // as for the period of the report: a time without a zone only counts
        // when there is no other
        let zone = events
            .iter()
            .any(|e| e.tz != TzBasis::Unknown && e.utc.is_some());
        let mut period: Option<(NaiveDate, NaiveDate)> = None;
        for e in events {
            let Some(d) = clock.day(e) else { continue };
            let f = files.entry((&e.source, &e.file)).or_insert((d, d));
            *f = (f.0.min(d), f.1.max(d));
            if !zone || e.tz != TzBasis::Unknown {
                period = Some(period.map_or((d, d), |(a, b)| (a.min(d), b.max(d))));
            }
        }
        let mut logs: HashMap<&str, Vec<_>> = HashMap::new();
        for ((source, _), span) in files {
            logs.entry(source).or_default().push(span);
        }
        Calendar {
            period,
            logs,
            clock,
        }
    }

    /// The hits per day and those in none of the days shown. `hits`: the counted
    /// lines, `sources`: the logs the finding was read from.
    pub fn count(&self, hits: &[&Event], sources: &[&str]) -> PerDay {
        let dates: Vec<NaiveDate> = hits.iter().filter_map(|e| self.clock.day(e)).collect();
        let none = PerDay {
            untimed: hits.len() - dates.len(),
            ..Default::default()
        };
        let Some((first, last)) = self.period else {
            return none;
        };
        let from = last
            .checked_sub_days(Days::new(MAX_DAYS - 1))
            .map_or(first, |d| d.max(first));
        if first == last {
            return none;
        }
        let mut per: HashMap<NaiveDate, usize> = HashMap::new();
        for d in dates {
            *per.entry(d).or_default() += 1;
        }
        // no hit with a time: a bar without one would say there was none
        if per.is_empty() {
            return none;
        }
        let spans: Vec<_> = sources
            .iter()
            .filter_map(|s| self.logs.get(s))
            .flatten()
            .collect();
        let days = from.iter_days().take_while(|d| *d <= last).map(|d| {
            let count = per.get(&d).copied().unwrap_or(0);
            DayCount {
                date: d.to_string(),
                count,
                covered: count > 0 || spans.iter().any(|(a, b)| *a <= d && d <= *b),
            }
        });
        let outside = |f: &dyn Fn(NaiveDate) -> bool| -> usize {
            per.iter().filter(|(d, _)| f(**d)).map(|(_, n)| n).sum()
        };
        PerDay {
            days: days.collect(),
            earlier: outside(&|d| d < from),
            later: outside(&|d| d > last),
            ..none
        }
    }
}

/// The bar in words: period, busiest day, what is in none of the days, what the
/// hatching means. `outside`: hits before, after and without a day.
pub fn legend(days: &[DayCount], outside: [usize; 3]) -> String {
    let (Some(first), Some(last)) = (days.first(), days.last()) else {
        return String::new();
    };
    let mut o = format!("{} to {}", first.date, last.date);
    // the first of the busiest days
    if let Some(m) = days
        .iter()
        .rev()
        .max_by_key(|d| d.count)
        .filter(|d| d.count > 0)
    {
        o += &format!(", most on {} ({})", m.date, m.count);
    }
    for (n, what) in (outside.into_iter()).zip(["before that", "after that", "without a time"]) {
        if n > 0 {
            o += &format!(", {n} {what}");
        }
    }
    if days.iter().any(|d| !d.covered) {
        o += "; hatched: its logs do not cover the day";
    }
    o
}

/// "Hits per day", or "Lines per day".
pub fn head(unit: &str) -> &'static str {
    match unit {
        "lines" => "Lines per day",
        _ => "Hits per day",
    }
}

/// The bar as SVG, one column per day.
pub fn svg(days: &[DayCount], unit: &str) -> String {
    const HIGH: usize = 24;
    const STEP: usize = 6;
    let max = days.iter().map(|d| d.count).max().unwrap_or(0).max(1);
    let width = days.len() * STEP;
    let mut o = format!("<svg class=\"days\" width=\"{width}\" height=\"{HIGH}\" viewBox=\"0 0 {width} {HIGH}\" role=\"img\" aria-label=\"{}\">", head(unit));
    for (i, d) in days.iter().enumerate() {
        let x = i * STEP;
        let tip = if d.covered {
            format!(
                "{}: {} {}",
                d.date,
                d.count,
                match d.count {
                    1 => unit.trim_end_matches('s'),
                    _ => unit,
                }
            )
        } else {
            format!("{}: no log of this day", d.date)
        };
        o += &format!("<g><title>{tip}</title>");
        if !d.covered {
            o += &format!("<path class=\"nolog\" d=\"M{x} {HIGH}l{STEP} -12M{x} 12l{STEP} -12\"/>");
        } else {
            // one hit next to hundreds is still seen
            let h = if d.count == 0 {
                1
            } else {
                (d.count * HIGH).div_ceil(max).max(3)
            };
            let class = if d.count == 0 { "none" } else { "hit" };
            o += &format!(
                "<rect class=\"{class}\" x=\"{x}\" y=\"{}\" width=\"{}\" height=\"{h}\"/>",
                HIGH - h,
                STEP - 1
            );
        }
        o += "</g>";
    }
    o + "</svg>"
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(source: &str, file: &str, day: &str) -> Event {
        let mut e = Event::new(source, file, 1, "x".into());
        let t = format!("{day} 23:30:00");
        e.local = chrono::NaiveDateTime::parse_from_str(&t, "%Y-%m-%d %H:%M:%S").ok();
        // the day is the one of the device, not of UTC
        e.offset_min = Some(-60);
        e.utc = e.local.map(|t| t.and_utc() + chrono::Duration::hours(1));
        e.tz = TzBasis::Explicit;
        e
    }

    #[test]
    fn hits_per_day_and_days_without_a_log() {
        let ev = [
            at("system", "s", "2026-12-01"),
            at("ime", "a", "2026-12-03"),
            at("ime", "a", "2026-12-05"),
            at("ime", "a", "2026-12-05"),
            at("ime", "b", "2026-12-07"),
            at("system", "s", "2026-12-08"),
        ];
        let c = Calendar::new(&ev);
        let mut open = ev[1].clone();
        (open.local, open.utc) = (None, None);
        let got = c.count(&[&ev[1], &ev[2], &open, &ev[3]], &["ime"]);
        let days = &got.days;
        let text = |l: &[DayCount]| -> String {
            let of = |d: &DayCount| {
                if d.covered {
                    d.count.to_string()
                } else {
                    "/".into()
                }
            };
            l.iter().map(of).collect()
        };
        // a gap between two files is no quiet day
        assert_eq!(text(days), "//102/0/");
        // the one without a time is in no day, and is not lost
        assert_eq!((got.earlier, got.later, got.untimed), (0, 0, 1));
        assert_eq!(
            (days[0].date.as_str(), days[7].date.as_str()),
            ("2026-12-01", "2026-12-08")
        );
        assert_eq!(
            legend(days, [0; 3]),
            "2026-12-01 to 2026-12-08, most on 2026-12-05 (2); hatched: its logs do not cover the day"
        );
        assert!(legend(days, [2, 3, 23])
            .contains("(2), 2 before that, 3 after that, 23 without a time; hatched"));
        let s = svg(days, "hits");
        assert_eq!(s.matches("class=\"hit\"").count(), 2);
        assert_eq!(s.matches("class=\"none\"").count(), 2);
        assert_eq!(s.matches("class=\"nolog\"").count(), 4);
        assert!(s.contains("2026-12-05: 2 hits") && s.contains("2026-12-03: 1 hit<"));
        assert!(s.contains("aria-label=\"Hits per day\""));
        let s = svg(days, "lines");
        assert!(s.contains("2026-12-05: 2 lines") && s.contains("2026-12-03: 1 line<"));
        assert!(s.contains("aria-label=\"Lines per day\""));
        // hits without a time give no bar
        let none = PerDay {
            untimed: 1,
            ..Default::default()
        };
        assert_eq!(c.count(&[&open], &["ime"]), none);
        // the other log covers all of it
        let days = c.count(&[&ev[0]], &["system", "ime"]).days;
        assert_eq!(text(&days), "10000000");
        assert!(!legend(&days, [0; 3]).contains("hatched"));
    }

    /// An event log has UTC only: its entries belong to the day of the device, as
    /// the text logs around it tell the offset, also after the clock was changed.
    #[test]
    fn entries_in_utc_belong_to_the_day_of_the_device() {
        let text = |local: &str, offset: i32| {
            let mut e = at("ime", "a", "2026-10-20");
            e.local = chrono::NaiveDateTime::parse_from_str(local, "%Y-%m-%d %H:%M:%S").ok();
            e.offset_min = Some(offset);
            e.utc = e
                .local
                .map(|t| t.and_utc() - Duration::minutes(offset.into()));
            e
        };
        let system = |utc: &str| {
            let mut e = text(utc, 0);
            (e.source, e.file) = ("evtx:system".into(), "s".into());
            e
        };
        let ev = [
            text("2026-10-23 12:00:00", 120),
            system("2026-10-23 22:30:00"),
            text("2026-10-24 12:00:00", 120),
            text("2026-10-26 12:00:00", 60),
            system("2026-10-26 22:30:00"),
            system("2026-10-26 23:30:00"),
        ];
        let c = Calendar::new(&ev);
        let days = c.count(&[&ev[1], &ev[4], &ev[5]], &["evtx:system"]).days;
        let hits = days.iter().filter(|d| d.count > 0);
        assert_eq!(
            hits.map(|d| d.date.as_str()).collect::<Vec<_>>(),
            ["2026-10-24", "2026-10-26", "2026-10-27"]
        );
        // no log tells an offset: UTC
        let c = Calendar::new(&ev[4..]);
        let day = |e| c.clock.day(e).unwrap().to_string();
        assert_eq!(
            (day(&ev[4]), day(&ev[5])),
            ("2026-10-26".into(), "2026-10-26".into())
        );
    }

    #[test]
    fn long_periods_show_their_last_days() {
        let ev = [
            at("system", "s", "2026-06-01"),
            at("system", "s", "2026-10-25"),
            at("system", "s", "2026-10-26"),
            at("system", "s", "2026-12-24"),
        ];
        let c = Calendar::new(&ev);
        let got = c.count(&ev.iter().collect::<Vec<_>>(), &["system"]);
        let days = got.days;
        assert_eq!((days.len(), got.earlier, got.later), (60, 2, 0));
        assert_eq!(days[0].date, "2026-10-26");
        assert!(legend(&days, [got.earlier, 0, 0]).contains(", 2 before that"));
        // one day only, or no time at all
        let c = Calendar::new(&ev[..1]);
        assert_eq!(c.count(&[&ev[0]], &["system"]), PerDay::default());
        assert_eq!(Calendar::new(&[]).count(&[], &[]), PerDay::default());
        assert_eq!(legend(&[], [0; 3]), "");
        // a time without a zone does not stretch the period
        let mut old = at("other", "o", "2020-01-01");
        old.tz = TzBasis::Unknown;
        let ev = [
            old,
            at("ime", "a", "2026-12-01"),
            at("ime", "a", "2026-12-02"),
        ];
        // and is counted outside of it, before or after
        let mut new = ev[0].clone();
        new.local = ev[2].local.map(|t| t + Duration::days(9));
        let got = Calendar::new(&ev).count(&[&ev[0], &ev[1], &new], &["ime"]);
        assert_eq!(got.days.len(), 2);
        assert_eq!((got.earlier, got.later, got.untimed), (1, 1, 0));
    }
}
