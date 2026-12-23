//! Expected sources of a package and the areas that need them
//! (data/areas.yaml).

use crate::model::{Gap, GapKind};
use regex::Regex;
use serde::Deserialize;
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

    #[test]
    fn a_source_without_a_text_is_not_reported() {
        let names = ["appworkload", "evtx:system", "dsregcmd"];
        let gaps = db().missing(&names);
        let what: Vec<&str> = gaps.iter().map(|g| g.what.as_str()).collect();
        assert_eq!(gaps.len(), 1, "{what:?}");
        assert!(what[0].starts_with("Event log DeviceManagement"));
    }
}
