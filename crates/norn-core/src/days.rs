//! Hits of a finding per day, with the days no log covers.

use crate::model::{DayCount, Event, TzBasis};
use chrono::{Days, NaiveDate};
use std::collections::HashMap;

/// Days shown at most, up to the last one of the package.
const MAX_DAYS: u64 = 60;

/// The days of a package and the ones each of its logs covers.
pub struct Calendar<'a> {
    period: Option<(NaiveDate, NaiveDate)>,
    /// First and last day of every file, per source.
    logs: HashMap<&'a str, Vec<(NaiveDate, NaiveDate)>>,
}

fn day(e: &Event) -> Option<NaiveDate> {
    Some(e.local?.date())
}

impl<'a> Calendar<'a> {
    pub fn new(events: &'a [Event]) -> Self {
        let mut files: HashMap<(&str, &str), (NaiveDate, NaiveDate)> = HashMap::new();
        // as for the period of the report: a time without a zone only counts
        // when there is no other
        let zone = events
            .iter()
            .any(|e| e.tz != TzBasis::Unknown && e.utc.is_some());
        let mut period: Option<(NaiveDate, NaiveDate)> = None;
        for e in events {
            let Some(d) = day(e) else { continue };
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
        Calendar { period, logs }
    }

    /// The hits per day and how many lie before the first day shown. `hits`:
    /// the counted lines, `sources`: the logs the finding was read from.
    pub fn count(&self, hits: &[&Event], sources: &[&str]) -> (Vec<DayCount>, usize) {
        let Some((first, last)) = self.period else {
            return (Vec::new(), 0);
        };
        let from = last
            .checked_sub_days(Days::new(MAX_DAYS - 1))
            .map_or(first, |d| d.max(first));
        if first == last {
            return (Vec::new(), 0);
        }
        let mut per: HashMap<NaiveDate, usize> = HashMap::new();
        for d in hits.iter().filter_map(|e| day(e)) {
            *per.entry(d).or_default() += 1;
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
        let earlier = per.iter().filter(|(d, _)| **d < from).map(|(_, n)| n).sum();
        (days.collect(), earlier)
    }
}

/// The bar in words: period, busiest day, what the hatching means.
pub fn legend(days: &[DayCount], earlier: usize) -> String {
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
    if earlier > 0 {
        o += &format!(", {earlier} before that");
    }
    if days.iter().any(|d| !d.covered) {
        o += "; hatched: its logs do not cover the day";
    }
    o
}

/// The bar as SVG, one column per day.
pub fn svg(days: &[DayCount]) -> String {
    const HIGH: usize = 24;
    const STEP: usize = 6;
    let max = days.iter().map(|d| d.count).max().unwrap_or(0).max(1);
    let width = days.len() * STEP;
    let mut o = format!("<svg class=\"days\" width=\"{width}\" height=\"{HIGH}\" viewBox=\"0 0 {width} {HIGH}\" role=\"img\" aria-label=\"Hits per day\">");
    for (i, d) in days.iter().enumerate() {
        let x = i * STEP;
        let tip = if d.covered {
            format!(
                "{}: {} hit{}",
                d.date,
                d.count,
                if d.count == 1 { "" } else { "s" }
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
        let (days, earlier) = c.count(&[&ev[1], &ev[2], &ev[3]], &["ime"]);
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
        assert_eq!((text(&days).as_str(), earlier), ("//102/0/", 0));
        assert_eq!(
            (days[0].date.as_str(), days[7].date.as_str()),
            ("2026-12-01", "2026-12-08")
        );
        assert_eq!(
            legend(&days, 0),
            "2026-12-01 to 2026-12-08, most on 2026-12-05 (2); hatched: its logs do not cover the day"
        );
        let s = svg(&days);
        assert_eq!(s.matches("class=\"hit\"").count(), 2);
        assert_eq!(s.matches("class=\"none\"").count(), 2);
        assert_eq!(s.matches("class=\"nolog\"").count(), 4);
        assert!(s.contains("2026-12-05: 2 hits") && s.contains("2026-12-03: 1 hit<"));
        // the other log covers all of it
        let (days, _) = c.count(&[&ev[0]], &["system", "ime"]);
        assert_eq!(text(&days), "10000000");
        assert!(!legend(&days, 0).contains("hatched"));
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
        let (days, earlier) = c.count(&ev.iter().collect::<Vec<_>>(), &["system"]);
        assert_eq!((days.len(), earlier), (60, 2));
        assert_eq!(days[0].date, "2026-10-26");
        assert!(legend(&days, earlier).contains(", 2 before that"));
        // one day only, or no time at all
        let c = Calendar::new(&ev[..1]);
        assert_eq!(c.count(&[&ev[0]], &["system"]), (vec![], 0));
        assert_eq!(Calendar::new(&[]).count(&[], &[]), (vec![], 0));
        assert_eq!(legend(&[], 0), "");
        // a time without a zone does not stretch the period
        let mut old = at("other", "o", "2020-01-01");
        old.tz = TzBasis::Unknown;
        let ev = [
            old,
            at("ime", "a", "2026-12-01"),
            at("ime", "a", "2026-12-02"),
        ];
        let (days, _) = Calendar::new(&ev).count(&[&ev[1]], &["ime"]);
        assert_eq!(days.len(), 2);
    }
}
