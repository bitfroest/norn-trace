//! One question, several sources: the order in which they are followed and the
//! reason for each place are data (data/source-order.yaml).

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

const YAML: &str = include_str!("../data/source-order.yaml");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Question {
    pub id: String,
    pub question: String,
    /// The answers in words.
    pub yes: String,
    pub no: String,
    /// Minutes in which results are about the same moment.
    pub within: i64,
    /// Best one first.
    pub sources: Vec<Source>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub id: String,
    pub name: String,
    pub kind: Kind,
    /// Followed only where no other source answers.
    #[serde(default)]
    pub weak: bool,
    /// Logical names of the sources it is read from.
    #[serde(deserialize_with = "regex")]
    pub package: Regex,
    pub why: String,
    #[serde(default)]
    pub refs: Vec<String>,
    pub assumed: Option<String>,
    pub entries: Option<Entries>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// How it was when the source looked.
    State,
    /// Something was done, and this is its result.
    Change,
}

/// A source that is read by pattern.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entries {
    #[serde(deserialize_with = "regex")]
    pub source: Regex,
    #[serde(deserialize_with = "regex")]
    pub yes: Regex,
    #[serde(deserialize_with = "regex")]
    pub no: Regex,
    #[serde(deserialize_with = "regex")]
    pub key: Regex,
}

fn regex<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Regex, D::Error> {
    let s = String::deserialize(d)?;
    Regex::new(&s).map_err(serde::de::Error::custom)
}

/// The questions in the order of the report.
pub fn table() -> &'static [Question] {
    static T: OnceLock<Vec<Question>> = OnceLock::new();
    // embedded file, loaded by the tests
    T.get_or_init(|| serde_yaml::from_str(YAML).expect("embedded source-order.yaml is valid"))
}

#[cfg(test)]
mod tests;
