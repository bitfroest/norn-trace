//! Expected sources of a package and the areas that need them
//! (data/areas.yaml).

use crate::model::{Gap, GapKind};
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
