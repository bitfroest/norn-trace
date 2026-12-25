//! The rule of the device's time zone: standard offset, offset in daylight
//! saving time and the two dates of the change, as Windows keeps them. The
//! collector notes it in the section `timezone` of its `system.json`; with it a
//! local time gets the offset of its own day, not the one of the day of
//! collection.
//!
//! Windows changes the rule of a zone now and then; the noted one is that of the
//! year of collection and is used for all years.

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveDateTime, Utc, Weekday};
use serde::Deserialize;

/// Section of the collector's facts file.
const SECTION: &str = "timezone";

#[derive(Deserialize)]
struct Noted {
    bias: i32,
    #[serde(default)]
    standard_bias: i32,
    #[serde(default)]
    daylight_bias: i32,
    standard_date: Option<Date>,
    daylight_date: Option<Date>,
    #[serde(default)]
    dynamic_dst_disabled: bool,
}

/// Date of a change as in `SYSTEMTIME`: the `week`-th `weekday` (0 = Sunday)
/// of `month`, 5 = the last one. Month 0: there is no change.
#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
struct Date {
    month: u32,
    #[serde(default)]
    week: u8,
    #[serde(default)]
    weekday: u8,
    #[serde(default)]
    hour: u32,
    #[serde(default)]
    minute: u32,
    /// Not 0: a fixed date of this one year.
    #[serde(default)]
    year: i32,
}

impl Date {
    /// The local time of the change in `year`.
    fn at(&self, year: i32) -> Option<NaiveDateTime> {
        // chrono counts from Monday
        let day = Weekday::try_from((self.weekday % 7 + 6) % 7).ok()?;
        let nth = |n| NaiveDate::from_weekday_of_month_opt(year, self.month, day, n);
        // 5 is the last one, also in a month with four
        let date = nth(self.week).or_else(|| nth(4).filter(|_| self.week == 5))?;
        date.and_hms_opt(self.hour, self.minute, 0)
    }

    fn valid(&self) -> bool {
        self.year == 0
            && self.weekday < 7
            && (1..=5).contains(&self.week)
            && self.at(2026).is_some()
    }
}

/// Offsets in minutes east of UTC.
#[derive(Debug, Clone, PartialEq)]
pub struct ZoneRule {
    standard: i32,
    /// Offset in daylight saving time, its first and its last moment.
    daylight: Option<(i32, Date, Date)>,
}

/// A change of the clock: its moment, the offset before and behind it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Change {
    pub at: DateTime<Utc>,
    pub before: i32,
    pub behind: i32,
}

/// What the rule says about a local time.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Offset {
    One(i32),
    /// In the hour that is repeated: the first and the second time.
    Either(i32, i32),
}

impl Offset {
    pub fn fits(self, offset: i32) -> bool {
        match self {
            Offset::One(a) => a == offset,
            Offset::Either(a, b) => a == offset || b == offset,
        }
    }
}

impl ZoneRule {
    /// The rule in the facts file of a collector. None without the section, and
    /// for a rule that does not hold for every year (a change on a fixed date)
    /// or makes no sense: then the offset of the day of collection is all there is.
    pub fn read(text: &str) -> Option<ZoneRule> {
        let v: serde_json::Value =
            serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        let n = Noted::deserialize(v.get(SECTION)?).ok()?;
        let offset = |bias: i32| {
            let o = n.bias.checked_add(bias)?.checked_neg()?;
            (o.abs() <= 15 * 60).then_some(o)
        };
        let (standard, daylight) = (offset(n.standard_bias)?, offset(n.daylight_bias)?);
        let change = |d: Option<Date>| d.filter(|d| d.month != 0);
        let dates = (change(n.daylight_date), change(n.standard_date));
        if n.dynamic_dst_disabled {
            return Some(ZoneRule {
                standard,
                daylight: None,
            });
        }
        let daylight = match dates {
            (None, None) => None,
            (Some(from), Some(to)) if from.valid() && to.valid() => Some((daylight, from, to)),
            _ => return None,
        };
        Some(ZoneRule { standard, daylight })
    }

    /// The changes of the clock in `year`, in the order of time.
    pub fn changes(&self, year: i32) -> Vec<Change> {
        let Some((daylight, from, to)) = &self.daylight else {
            return Vec::new();
        };
        // each date is in the local time before the change
        let change = |date: &Date, before: i32, behind: i32| {
            let at = (date.at(year)? - Duration::minutes(before.into())).and_utc();
            Some(Change { at, before, behind })
        };
        let mut out: Vec<Change> = [
            change(from, self.standard, *daylight),
            change(to, *daylight, self.standard),
        ]
        .into_iter()
        .flatten()
        .collect();
        out.sort_by_key(|c| c.at);
        out
    }

    fn at_utc(&self, t: DateTime<Utc>) -> i32 {
        (t.year() - 1..=t.year() + 1)
            .flat_map(|y| self.changes(y))
            .rfind(|c| c.at <= t)
            .map_or(self.standard, |c| c.behind)
    }

    /// The offset of a local time. The hour that is skipped does not exist; a
    /// clock not yet set forward shows it, so it is standard time.
    pub fn offset(&self, local: NaiveDateTime) -> Offset {
        let Some((daylight, ..)) = self.daylight else {
            return Offset::One(self.standard);
        };
        let holds =
            |off: i32| self.at_utc((local - Duration::minutes(off.into())).and_utc()) == off;
        match (holds(daylight), holds(self.standard)) {
            (true, true) => {
                Offset::Either(daylight.max(self.standard), daylight.min(self.standard))
            }
            (true, false) => Offset::One(daylight),
            _ => Offset::One(self.standard),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{json, Value};

    /// UTC+01:00, daylight saving time from the last Sunday of March to that of
    /// October.
    pub(crate) fn north() -> Value {
        json!({ "timezone": {
            "bias": -60, "standard_bias": 0, "daylight_bias": -60,
            "standard_date": {"month": 10, "week": 5, "weekday": 0, "hour": 3},
            "daylight_date": {"month": 3, "week": 5, "weekday": 0, "hour": 2},
            "dynamic_dst_disabled": false
        }})
    }

    fn rule(v: &Value) -> Option<ZoneRule> {
        ZoneRule::read(&v.to_string())
    }

    fn at(r: &ZoneRule, t: &str) -> Offset {
        r.offset(NaiveDateTime::parse_from_str(t, "%Y-%m-%d %H:%M").unwrap())
    }

    #[test]
    fn offset_of_the_day_north_and_south() {
        use Offset::*;
        let r = rule(&north()).unwrap();
        for (t, want) in [
            ("2026-01-15 12:00", One(60)),
            ("2026-03-29 01:59", One(60)),
            // skipped
            ("2026-03-29 02:30", One(60)),
            ("2026-03-29 03:00", One(120)),
            ("2026-10-25 01:59", One(120)),
            // repeated
            ("2026-10-25 02:00", Either(120, 60)),
            ("2026-10-25 02:59", Either(120, 60)),
            ("2026-10-25 03:00", One(60)),
            // another year has other days; the turn of the year is no change
            ("2025-10-26 01:59", One(120)),
            ("2025-10-26 03:00", One(60)),
            ("2027-01-01 00:10", One(60)),
        ] {
            assert_eq!(at(&r, t), want, "{t}");
        }
        // south, half an hour, not the last week: summer over the turn of the year
        let r = rule(&json!({ "timezone": {
            "bias": -570, "daylight_bias": -60,
            "standard_date": {"month": 4, "week": 1, "weekday": 0, "hour": 3},
            "daylight_date": {"month": 10, "week": 1, "weekday": 0, "hour": 2}
        }}))
        .unwrap();
        for (t, want) in [
            ("2025-12-31 23:50", One(630)),
            ("2026-01-01 00:10", One(630)),
            ("2026-04-05 02:30", Either(630, 570)),
            ("2026-07-01 12:00", One(570)),
            ("2026-10-04 03:00", One(630)),
        ] {
            assert_eq!(at(&r, t), want, "{t}");
        }
    }

    #[test]
    fn a_zone_without_a_change() {
        // month 0, no dates at all, or switched off
        let mut off = north();
        off["timezone"]["dynamic_dst_disabled"] = json!(true);
        let none = json!({"month": 0, "week": 0, "weekday": 0, "hour": 0});
        for (v, want) in [
            (
                json!({ "timezone": { "bias": 300, "standard_date": none, "daylight_date": none } }),
                -300,
            ),
            (json!({ "timezone": { "bias": 0 } }), 0),
            // as norn-collect writes a zone without a change
            (
                json!({ "timezone": { "bias": -330, "standard_bias": 0, "daylight_bias": 0,
                    "standard_date": null, "daylight_date": null, "dynamic_dst_disabled": false } }),
                330,
            ),
            (off, 60),
        ] {
            let r = rule(&v).unwrap();
            assert_eq!(at(&r, "2026-07-01 12:00"), Offset::One(want), "{v}");
            assert!(r.changes(2026).is_empty());
        }
    }

    #[test]
    fn a_rule_that_does_not_hold_is_none() {
        let with = |path: &str, value: Value| {
            let mut v = north();
            *v.pointer_mut(path).unwrap() = value;
            v
        };
        for v in [
            json!({}),
            json!({ "timezone": null }),
            json!({ "timezone": { "bias": "x" } }),
            with("/timezone/bias", json!(100000)),
            with("/timezone/bias", json!(i32::MIN)),
            with("/timezone/standard_date/month", json!(13)),
            with("/timezone/standard_date/week", json!(0)),
            with("/timezone/standard_date/weekday", json!(255)),
            with("/timezone/daylight_date/hour", json!(24)),
            // only one of the two
            with("/timezone/daylight_date/month", json!(0)),
            // a fixed date
            with(
                "/timezone/daylight_date",
                json!({"year": 2026, "month": 3, "week": 5, "weekday": 0, "hour": 2}),
            ),
            // the same as norn-collect writes it: a day and no week
            json!({ "timezone": {
                "bias": -60, "standard_bias": 0, "daylight_bias": -60,
                "standard_date": {"year": 2026, "month": 10, "day": 25, "hour": 3},
                "daylight_date": {"year": 2026, "month": 3, "day": 29, "hour": 2},
                "dynamic_dst_disabled": false
            }}),
        ] {
            assert_eq!(rule(&v), None, "{v}");
        }
    }
}
