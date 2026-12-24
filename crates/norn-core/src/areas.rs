//! Expected sources of a package and the areas that need them
//! (data/areas.yaml).

use crate::model::{Gap, GapKind};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const YAML: &str = include_str!("../data/areas.yaml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Areas {
    pub sources: Vec<Expected>,
    pub areas: Vec<Area>,
}

/// A source that is expected in a package.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Expected {
    pub id: String,
    #[serde(deserialize_with = "regex")]
    pub source: Regex,
    pub names: Vec<String>,
    pub gap: Option<Text>,
    /// Written all the time: its first and last entry tell what it covers.
    #[serde(default)]
    pub continuous: bool,
}

/// What the report says when it is missing.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Text {
    pub unless_missing: Option<String>,
    pub what: String,
    pub why: String,
    pub impact: String,
}

/// A part of the analysis and the `Expected::id`s it needs.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Area {
    pub id: String,
    pub title: String,
    pub required: Vec<String>,
    #[serde(default)]
    pub helpful: Vec<String>,
}

/// What the levels say, above the table.
pub const MEANING: &str = "Complete: the sources the area is judged by are in the package and were read. Sources that only add detail may still be absent.";

/// How much of what an area needs is in the package. No percentage: it would
/// look more exact than it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Complete,
    Partly,
    Missing,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Complete => "complete",
            Level::Partly => "partly",
            Level::Missing => "missing",
        }
    }
}

/// An area and what the package has for it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AreaLevel {
    pub id: String,
    pub title: String,
    pub level: Level,
    /// The sources that decide it, each with its state; empty if complete.
    pub reasons: Vec<String>,
    /// From when on its sources have entries, if one begins late. That is
    /// normal with rotation and does not change the level.
    pub notes: Vec<String>,
}

impl AreaLevel {
    /// The reasons and the notes in one line.
    pub fn details(&self) -> String {
        let all = self.reasons.iter().chain(&self.notes);
        all.map(String::as_str).collect::<Vec<_>>().join("; ")
    }
}

/// The areas that are not complete, in one line ("" if all are).
pub fn incomplete(areas: &[AreaLevel]) -> String {
    let open = areas.iter().filter(|a| a.level != Level::Complete);
    let text = |a: &AreaLevel| {
        let level = a.level.as_str();
        format!("{}: {level} ({})", a.title, a.reasons.join("; "))
    };
    open.map(text).collect::<Vec<_>>().join(" · ")
}

/// The time one file covers.
pub struct Span<'a> {
    pub source: &'a str,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
}

/// Difference between two logs that says nothing.
const TOLERANCE_HOURS: i64 = 24;

/// Logs that do not cover the period of the others.
#[derive(Default)]
pub struct Periods {
    /// `Expected::id` and what is to be said about it.
    pub start_late: Vec<(String, String)>,
    pub end_early: Vec<Gap>,
}

fn regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Regex, D::Error> {
    let s = String::deserialize(d)?;
    Regex::new(&s).map_err(serde::de::Error::custom)
}

pub fn db() -> &'static Areas {
    static DB: OnceLock<Areas> = OnceLock::new();
    // embedded file, loaded by the tests
    DB.get_or_init(|| serde_yaml::from_str(YAML).expect("embedded areas.yaml is valid"))
}

impl Areas {
    /// Is a log of this name written all the time?
    pub fn is_continuous(&self, source: &str) -> bool {
        self.sources
            .iter()
            .any(|x| x.continuous && x.source.is_match(source))
    }

    /// The logs that are written all the time, compared with each other. A
    /// single old or wrong date in another file does not count.
    pub fn periods(&self, spans: &[Span], gaps: &[Gap]) -> Periods {
        let logs = self
            .sources
            .iter()
            .filter(|x| x.continuous)
            .filter_map(|x| {
                let of = || spans.iter().filter(|s| x.source.is_match(s.source));
                let first = of().map(|s| s.first).min()?;
                Some((x, first, of().map(|s| s.last).max()?))
            });
        let logs: Vec<_> = logs.collect();
        let mut out = Periods::default();
        let (Some(start), Some(end)) = (
            logs.iter().map(|l| l.1).min(),
            logs.iter().map(|l| l.2).max(),
        ) else {
            return out;
        };
        let time = |t: DateTime<Utc>| t.format("%Y-%m-%d %H:%M:%S UTC").to_string();
        let what = |x: &Expected| x.gap.as_ref().map_or(&x.names[0], |g| &g.what).clone();
        for (x, first, last) in logs {
            if first - start > Duration::hours(TOLERANCE_HOURS) {
                let more = |s: &Span| {
                    x.source.is_match(s.source)
                        && spans.iter().filter(|o| o.source == s.source).count() > 1
                };
                let cut = |g: &Gap| {
                    g.kind == GapKind::Cut && g.sources.iter().any(|s| x.source.is_match(s))
                };
                let why = if spans.iter().any(more) || gaps.iter().any(cut) {
                    " (older entries were overwritten or cut)"
                } else {
                    ""
                };
                let note = format!("{}: no entries before {}{why}", what(x), time(first));
                out.start_late.push((x.id.clone(), note));
            }
            if end - last > Duration::hours(TOLERANCE_HOURS) {
                out.end_early.push(Gap {
                    kind: GapKind::Period,
                    sources: x.names.clone(),
                    what: what(x),
                    why: format!(
                        "no entries after {}, other logs go on until {}",
                        time(last),
                        time(end)
                    ),
                    impact: "the latest state is not in this log".into(),
                });
            }
        }
        out
    }

    /// Is there a source of this id whose absence is a gap?
    pub fn is_reported(&self, id: &str) -> bool {
        self.sources.iter().any(|x| x.id == id && x.gap.is_some())
    }

    /// The gaps that concern a finding. `needs`: ids of the sources its
    /// conclusion needs; `read`: names of the sources its entries come from.
    /// A missing source counts only if it is needed: the entries are there, so
    /// another file that could have held them says nothing against them.
    pub fn concerning<'a>(&self, needs: &[String], read: &[&str], gaps: &'a [Gap]) -> Vec<&'a Gap> {
        let needed: Vec<&Expected> = self
            .sources
            .iter()
            .filter(|x| needs.contains(&x.id))
            .collect();
        gaps.iter()
            .filter(|g| match g.kind {
                GapKind::Missing => needed
                    .iter()
                    .any(|x| x.names.iter().all(|n| g.sources.contains(n))),
                GapKind::Damaged | GapKind::Cut => g.sources.iter().any(|s| {
                    read.contains(&s.as_str()) || needed.iter().any(|x| x.source.is_match(s))
                }),
                _ => false,
            })
            .collect()
    }

    /// The level of every area. `names`: the logical names of the sources that
    /// were found; `gaps`: what is wrong with them.
    pub fn levels(&self, names: &[&str], gaps: &[Gap]) -> Vec<AreaLevel> {
        self.areas
            .iter()
            .map(|a| self.level(a, names, gaps))
            .collect()
    }

    /// Say from when on the logs an area is judged by have entries.
    pub fn note(&self, levels: &mut [AreaLevel], start_late: &[(String, String)]) {
        for l in levels {
            let area = self.areas.iter().find(|a| a.id == l.id);
            let of = |id: &String| area.is_some_and(|a| a.required.contains(id));
            let notes = start_late.iter().filter(|(id, _)| of(id));
            l.notes.extend(notes.map(|(_, text)| text.clone()));
        }
    }

    fn level(&self, area: &Area, names: &[&str], gaps: &[Gap]) -> AreaLevel {
        let get = |id: &String| self.sources.iter().find(|x| x.id == *id);
        let there = |x: &Expected| names.iter().any(|n| x.source.is_match(n));
        let mut reasons = Vec::new();
        for (id, required) in
            (area.required.iter().map(|x| (x, true))).chain(area.helpful.iter().map(|x| (x, false)))
        {
            let Some(x) = get(id) else { continue };
            let label = x.gap.as_ref().map_or(&x.names[0], |g| &g.what);
            let mut say = |state: &str| {
                let reason = format!("{label}: {state}");
                if !reasons.contains(&reason) {
                    reasons.push(reason);
                }
            };
            // a file that could not be read is no source of the package, but it was there
            let mut found = there(x);
            for g in gaps
                .iter()
                .filter(|g| g.sources.iter().any(|s| x.source.is_match(s)))
            {
                let state = match g.kind {
                    GapKind::Damaged => "damaged",
                    GapKind::Cut => "cut off",
                    GapKind::NotRead => "not read",
                    GapKind::Period => "ends early",
                    _ => continue,
                };
                say(state);
                found = true;
            }
            if !found {
                // a missing source inside of another one that is missing says nothing new
                let inside = x.gap.as_ref().and_then(|g| g.unless_missing.as_ref());
                let said = inside.and_then(get).is_some_and(|o| !there(o));
                if (required || x.gap.is_some()) && !said {
                    say("not in the package");
                }
            }
        }
        let any = area.required.iter().filter_map(get).any(there);
        AreaLevel {
            id: area.id.clone(),
            title: area.title.clone(),
            level: match (any, reasons.is_empty()) {
                (false, _) => Level::Missing,
                (true, true) => Level::Complete,
                (true, false) => Level::Partly,
            },
            reasons,
            notes: Vec::new(),
        }
    }

    /// A gap for every expected source that none of these logical names is.
    pub fn missing(&self, names: &[&str]) -> Vec<Gap> {
        let there = |x: &Expected| names.iter().any(|n| x.source.is_match(n));
        let missing = |id: &str| self.sources.iter().any(|x| x.id == id && !there(x));
        self.sources
            .iter()
            .filter(|x| !there(x))
            .filter_map(|x| Some((x, x.gap.as_ref()?)))
            .filter(|(_, g)| !g.unless_missing.as_deref().is_some_and(missing))
            .map(|(x, g)| Gap {
                kind: GapKind::Missing,
                sources: x.names.clone(),
                what: g.what.clone(),
                why: g.why.clone(),
                impact: g.impact.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reference_of_the_file_exists() {
        let db = db();
        let known = |id: &String| db.sources.iter().any(|x| x.id == *id);
        for x in &db.sources {
            // the names a gap carries are names the source would have
            for n in &x.names {
                assert!(x.source.is_match(n), "{}: {n}", x.id);
            }
            if let Some(o) = x.gap.as_ref().and_then(|g| g.unless_missing.as_ref()) {
                assert!(known(o), "{}: {o}", x.id);
            }
        }
        for a in &db.areas {
            assert!(!a.required.is_empty(), "{}", a.id);
            for id in a.required.iter().chain(&a.helpful) {
                assert!(known(id), "{}: {id}", a.id);
            }
        }
        let mut ids: Vec<&str> = db.sources.iter().map(|x| x.id.as_str()).collect();
        ids.extend(db.areas.iter().map(|a| a.id.as_str()));
        ids.sort();
        let n = ids.len();
        ids.dedup();
        assert_eq!(ids.len(), n, "an id is used twice: {ids:?}");
    }

    /// "id: level (reasons)" of every area.
    fn levels(names: &[&str], gaps: &[(GapKind, &str)]) -> Vec<String> {
        let gap = |(kind, source): &(GapKind, &str)| Gap {
            kind: *kind,
            sources: vec![source.to_string()],
            what: "x".into(),
            why: String::new(),
            impact: String::new(),
        };
        let gaps: Vec<Gap> = gaps.iter().map(gap).collect();
        let text = |a: AreaLevel| {
            let level = a.level.as_str();
            format!("{}: {level} ({})", a.id, a.reasons.join("; "))
        };
        db().levels(names, &gaps).into_iter().map(text).collect()
    }

    const MDM: &str =
        "evtx:microsoft-windows-devicemanagement-enterprise-diagnostics-provider/admin";

    #[test]
    fn level_of_an_area() {
        let all = [
            "intunemanagementextension",
            "appworkload",
            MDM,
            "evtx:system",
            "dsregcmd",
        ];
        let complete = [
            "apps: complete ()",
            "enrollment: complete ()",
            "updates: complete ()",
            "sign-in: complete ()",
            "restarts: complete ()",
        ];
        assert_eq!(levels(&all, &[]), complete);
        // nothing at all: each names what it needs, AppWorkload.log not on its own
        let none = levels(&[], &[]);
        assert!(none.iter().all(|x| x.contains(": missing (")), "{none:?}");
        assert!(!none[0].contains("; "), "{}", none[0]);
        // no agent log: only the apps
        let no_ime = levels(&all[2..], &[]);
        assert!(
            no_ime[0].starts_with("apps: missing (IME-Logs"),
            "{}",
            no_ime[0]
        );
        assert_eq!(no_ime[1..], complete[1..]);
        // an older agent
        let old = levels(&[all[0], all[2], all[3], all[4]], &[]);
        assert_eq!(old[0], "apps: partly (AppWorkload.log: not in the package)");
        // damaged and cut sources count for every area that uses them, once
        let bad = levels(
            &all,
            &[
                (GapKind::Damaged, "evtx:system"),
                (GapKind::Damaged, "evtx:system"),
                (GapKind::Cut, "appworkload"),
                (GapKind::Time, "dsregcmd"),
                (GapKind::NotRead, "evtx:security"),
                (GapKind::Damaged, "another.log"),
            ],
        );
        assert_eq!(bad[2], "updates: partly (System event log: damaged)");
        assert_eq!(bad[4], "restarts: partly (System event log: damaged)");
        assert!(
            bad[0].starts_with("apps: partly (") && bad[0].contains("AppWorkload.log: cut off")
        );
        assert_eq!(bad[3], complete[3]);
        // the only file of a source could not be read: it is not "not in the package"
        let lost = levels(&all[..3], &[(GapKind::Damaged, "evtx:system")]);
        assert_eq!(lost[4], "restarts: missing (System event log: damaged)");
        let large = levels(&all, &[(GapKind::NotRead, "evtx:system")]);
        assert_eq!(large[4], "restarts: partly (System event log: not read)");
    }

    #[test]
    fn logs_that_do_not_cover_the_period() {
        let at = |d: i64| DateTime::from_timestamp(1_766_000_000 + d * 3600, 0).unwrap();
        let span = |source: &'static str, first: i64, last: i64| Span {
            source,
            first: at(first),
            last: at(last),
        };
        let ime = "intunemanagementextension";
        let of = |spans: &[Span]| {
            let p = db().periods(spans, &[]);
            let early = p.end_early.into_iter();
            let early = early.map(|g| (g.sources[0].clone(), g.why));
            (p.start_late, early.collect::<Vec<_>>())
        };
        let none = (vec![], vec![]);
        // two entries at both ends: quiet, not incomplete; a day says nothing
        assert_eq!(of(&[span("evtx:system", 0, 500), span(ime, 20, 480)]), none);
        // nothing to compare with
        assert_eq!(of(&[span(ime, 0, 5)]), none);
        assert_eq!(of(&[]), none);
        // a log that is not written all the time does not count
        assert_eq!(of(&[span(ime, 400, 500), span("dism", 0, 900)]), none);
        // the agent logs begin later; with a rotated file entries are lost
        let (late, early) = of(&[span("evtx:system", 0, 500), span(ime, 300, 500)]);
        assert!(late.len() == 1 && early.is_empty());
        assert!(
            late[0].0 == "ime" && !late[0].1.contains("overwritten"),
            "{late:?}"
        );
        let (late, _) = of(&[
            span("evtx:system", 0, 500),
            span(ime, 300, 400),
            span(ime, 400, 500),
        ]);
        assert!(late[0].1.contains("overwritten or cut"), "{late:?}");
        // the agent stopped: the newest of its files counts
        let spans = [
            span("evtx:system", 0, 500),
            span(ime, 0, 100),
            span("appworkload", 50, 200),
        ];
        let (late, early) = of(&spans);
        assert!(late.is_empty() && early.len() == 1, "{early:?}");
        assert!(early[0].1.starts_with("no entries after "));
        // that lowers the level of the area
        let all = [ime, "appworkload", MDM, "evtx:system", "dsregcmd"];
        let areas = db().levels(&all, &db().periods(&spans, &[]).end_early);
        assert_eq!(areas[0].level, Level::Partly);
        assert!(areas[0].reasons[0].ends_with(": ends early"));
        assert!(areas[1..].iter().all(|a| a.level == Level::Complete));
    }

    #[test]
    fn gaps_that_concern_a_finding() {
        let gap = |kind, sources: &[&str]| Gap {
            kind,
            sources: sources.iter().map(|s| s.to_string()).collect(),
            what: sources.join("+"),
            why: String::new(),
            impact: String::new(),
        };
        let gaps = [
            gap(GapKind::Missing, &["evtx:system"]),
            gap(GapKind::Missing, &["appworkload"]),
            gap(GapKind::Damaged, &["healthscripts"]),
            gap(GapKind::Cut, &["evtx:system"]),
            gap(GapKind::NotDecoded, &["healthscripts"]),
        ];
        let of = |needs: &[&str], read: &[&str]| -> Vec<(GapKind, String)> {
            let needs: Vec<String> = needs.iter().map(|s| s.to_string()).collect();
            let found = db().concerning(&needs, read, &gaps);
            found.iter().map(|g| (g.kind, g.what.clone())).collect()
        };
        assert_eq!(of(&[], &["intunemanagementextension"]), []);
        // missing: only if needed; an older agent has the main log
        assert_eq!(of(&["ime"], &["appworkload"]), []);
        let system = "evtx:system".to_string();
        assert_eq!(
            of(&["system-log"], &[]),
            [(GapKind::Missing, system.clone()), (GapKind::Cut, system)]
        );
        // damaged: the source its lines are from
        assert_eq!(
            of(&[], &["healthscripts"]),
            [(GapKind::Damaged, "healthscripts".to_string())]
        );
    }

    #[test]
    fn a_source_without_a_text_is_not_reported() {
        let names = ["appworkload", "evtx:system", "dsregcmd"];
        let gaps = db().missing(&names);
        let what: Vec<&str> = gaps.iter().map(|g| g.what.as_str()).collect();
        assert_eq!(gaps.len(), 1, "{what:?}");
        assert!(what[0].starts_with("Event log DeviceManagement"));
    }
}
