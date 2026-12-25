//! What a finding observes, how it is read, what may have caused it and what a
//! line of the package proves.
//!
//! A rule can say `observation` (what its lines show), `cause` (how that is read)
//! and `hypotheses`: possible reasons, each with a pattern that confirms it, one that
//! rules it out, or both. A hypothesis stays one until an entry of the same
//! operation decides it. The same operation is the same attempt of the same app for
//! the same user, the same run in a log of the Windows Installer, or the same thing
//! by the `operation` pattern of the rule. That something stands close in time is
//! never enough, and an entry without a certain time decides nothing. An entry that
//! is a hit itself speaks for itself.
//!
//! What is confirmed and ruled out for the same operation is a contradiction and no
//! confirmed cause.

use crate::model::Event;
use crate::rules::{MatchSpec, Rule, RuleDef};
use regex::Regex;
use serde::Deserialize;

/// Longest window around a hit, in minutes.
const MAX_WINDOW: i64 = 24 * 60;

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct HypothesisDef {
    /// One sentence, as it stands behind "Confirmed cause" or "Hypothesis".
    pub text: String,
    /// Where it is documented that this leads to what the rule observes.
    #[serde(default)]
    pub refs: Vec<String>,
    pub confirmed_by: Option<MatchSpec>,
    pub ruled_out_by: Option<MatchSpec>,
    /// Minutes before and after a hit in which such an entry can stand.
    #[serde(default = "an_hour")]
    pub before: i64,
    #[serde(default = "an_hour")]
    pub after: i64,
    #[serde(default)]
    pub tests: HypothesisTests,
}

#[derive(Debug, Deserialize, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct HypothesisTests {
    #[serde(default)]
    pub confirms: Vec<String>,
    #[serde(default)]
    pub rules_out: Vec<String>,
    /// Lines that decide nothing.
    #[serde(default)]
    pub neither: Vec<String>,
    /// Source of the lines (default: "appworkload").
    pub source: Option<String>,
}

fn an_hour() -> i64 {
    60
}

/// The checked and compiled fields of a rule.
#[derive(Debug, Clone)]
pub struct Compiled {
    pub hypotheses: Vec<Hypothesis>,
    pub operation: Option<Regex>,
}

#[derive(Debug, Clone)]
pub struct Hypothesis {
    pub def: HypothesisDef,
    confirms: Option<Rule>,
    rules_out: Option<Rule>,
}

/// A pattern as a rule of its own, so that it reads a line as every rule does.
fn pattern(id: &str, m: &MatchSpec) -> Result<Rule, String> {
    let mut def: RuleDef = serde_yaml::from_str("{ id: x, severity: warning, title: x }")
        .map_err(|e| format!("{id}: {e}"))?;
    (def.id, def.matcher) = (id.into(), Some(m.clone()));
    let r = Rule::compile(def)?;
    // it would turn every guess into a proof
    if m.regex
        .as_deref()
        .and_then(|p| Regex::new(p).ok())
        .is_some_and(|p| p.is_match(""))
    {
        return Err(format!("rule {id}: the pattern matches every line"));
    }
    if m.context.is_some() {
        return Err(format!("rule {id}: context is not known here"));
    }
    Ok(r)
}

/// The compiled fields of `def`, none if it has none, or what is wrong with them.
pub fn compile(def: &RuleDef) -> Result<Option<Box<Compiled>>, String> {
    let err = |why: String| Err(format!("rule {}: {why}", def.id));
    if def
        .observation
        .as_ref()
        .is_some_and(|o| o.trim().is_empty())
    {
        return err("observation is empty".into());
    }
    let Some(operation) = &def.operation else {
        return match def.hypotheses.is_empty() {
            true => Ok(None),
            false => hypotheses(def, None),
        };
    };
    if def.hypotheses.is_empty() {
        return err("operation without hypotheses".into());
    }
    let re = Regex::new(operation).map_err(|e| format!("rule {}: operation: {e}", def.id))?;
    if re.captures_len() < 2 {
        return err("operation needs a capture group that names the thing".into());
    }
    hypotheses(def, Some(re))
}

fn hypotheses(def: &RuleDef, operation: Option<Regex>) -> Result<Option<Box<Compiled>>, String> {
    let err = |why: String| Err(format!("rule {}: {why}", def.id));
    if def.observation.is_none() {
        return err("hypotheses need an observation: what do the lines show?".into());
    }
    let mut out: Vec<Hypothesis> = Vec::new();
    for h in &def.hypotheses {
        let text = h.text.trim();
        if text.is_empty() || out.iter().any(|x| x.def.text.trim() == text) {
            return err(format!("hypothesis `{text}` is empty or there twice"));
        }
        if h.refs.iter().all(|r| r.trim().is_empty()) {
            return err(format!("hypothesis `{text}` needs a source (refs)"));
        }
        if !(0..=MAX_WINDOW).contains(&h.before) || !(0..=MAX_WINDOW).contains(&h.after) {
            return err(format!(
                "hypothesis `{text}`: before and after have to be 0 to {MAX_WINDOW} minutes"
            ));
        }
        let of = |what: &str, m: &Option<MatchSpec>| {
            let id = format!("{}: hypothesis `{text}`: {what}", def.id);
            m.as_ref().map(|m| pattern(&id, m)).transpose()
        };
        let (confirms, rules_out) = (
            of("confirmed_by", &h.confirmed_by)?,
            of("ruled_out_by", &h.ruled_out_by)?,
        );
        if confirms.is_none() && rules_out.is_none() {
            return err(format!(
                "hypothesis `{text}` needs confirmed_by or ruled_out_by: nothing could ever decide it"
            ));
        }
        out.push(Hypothesis {
            def: h.clone(),
            confirms,
            rules_out,
        });
    }
    Ok(Some(Box::new(Compiled {
        hypotheses: out,
        operation,
    })))
}

/// Run the test lines of the hypotheses. Returns failures.
pub fn self_test(r: &Rule) -> Vec<String> {
    let mut fails = Vec::new();
    for h in r.evidence.iter().flat_map(|c| &c.hypotheses) {
        let t = &h.def.tests;
        let name = format!("{}: hypothesis `{}`", r.def.id, h.def.text);
        let source = t.source.as_deref().unwrap_or("appworkload");
        let says = |line: &String| {
            let mut e = Event::new(source, "test.log", 1, line.clone());
            e.level = crate::model::Level::Error;
            let hit = |p: &Option<Rule>| p.as_ref().is_some_and(|p| p.matches(&e));
            (hit(&h.confirms), hit(&h.rules_out))
        };
        for (what, there, lines, want) in [
            ("confirms", h.confirms.is_some(), &t.confirms, (true, false)),
            (
                "rules_out",
                h.rules_out.is_some(),
                &t.rules_out,
                (false, true),
            ),
            ("neither", false, &t.neither, (false, false)),
        ] {
            if there && lines.is_empty() {
                fails.push(format!("{name}: no test case (tests.{what})"));
            }
            for line in lines.iter().filter(|l| says(l) != want) {
                fails.push(format!("{name}: tests.{what}: wrong for \"{line}\""));
            }
        }
    }
    fails
}

#[cfg(test)]
mod tests;
