//! What to do about a finding.
//!
//! The `fix` of a rule is one text or a list of steps. A step says how much work it
//! is and what it can break. Nothing here changes a finding: severity, state, numbers
//! and the text of the rule stay as they are.

use crate::analyze::Analysis;
use crate::evidence::Row;
use crate::rules::RuleDef;
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};

/// `fix` of a rule.
#[derive(Debug, Clone, Default)]
pub struct Fix {
    /// The text, if it is no list.
    text: String,
    pub steps: Vec<StepDef>,
}

impl Fix {
    /// The steps in one text.
    pub fn text(&self) -> String {
        match self.steps.is_empty() {
            true => self.text.clone(),
            false => {
                let list: Vec<&str> = self.steps.iter().map(|s| s.step.trim()).collect();
                list.join(" ")
            }
        }
    }
}

impl<'de> Deserialize<'de> for Fix {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let v = serde_yaml::Value::deserialize(d)?;
        if !v.is_sequence() {
            let text = serde_yaml::from_value(v).map_err(|e| D::Error::custom(e.to_string()))?;
            return Ok(Fix {
                text,
                steps: Vec::new(),
            });
        }
        let steps: Vec<StepDef> =
            serde_yaml::from_value(v).map_err(|e| D::Error::custom(format!("fix: {e}")))?;
        if steps.is_empty() {
            return Err(D::Error::custom("fix: the list has no step"));
        }
        Ok(Fix {
            text: String::new(),
            steps,
        })
    }
}

/// How much work a step is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effort {
    Low,
    Medium,
    High,
}

impl Effort {
    pub fn as_str(self) -> &'static str {
        match self {
            Effort::Low => "low",
            Effort::Medium => "medium",
            Effort::High => "high",
        }
    }
}

/// What a step can break; a look at something breaks nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Risk {
    None,
    Low,
    Medium,
    High,
}

impl Risk {
    pub fn as_str(self) -> &'static str {
        match self {
            Risk::None => "none",
            Risk::Low => "low",
            Risk::Medium => "medium",
            Risk::High => "high",
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepDef {
    /// What to do, in one or two sentences.
    pub step: String,
    pub effort: Effort,
    pub risk: Risk,
}

/// A checked step.
#[derive(Debug, Clone)]
pub struct Step {
    pub def: StepDef,
}

/// The steps of `def`, or what is wrong with them.
pub fn compile(def: &RuleDef) -> Result<Vec<Step>, String> {
    let mut out: Vec<Step> = Vec::new();
    for s in &def.fix.steps {
        let text = s.step.trim();
        let err = |why: &str| Err(format!("rule {}: fix: step `{text}` {why}", def.id));
        if text.is_empty() || out.iter().any(|x| x.def.step.trim() == text) {
            return err("is empty or there twice");
        }
        out.push(Step { def: s.clone() });
    }
    Ok(out)
}

// ---- the advice for a finding

#[derive(Debug, Clone, Default, Serialize)]
pub struct Advice {
    /// What is left to do, in this order.
    pub steps: Vec<StepOut>,
    /// The same for a person, as every report shows it.
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepOut {
    pub text: String,
    /// Not known for a rule with one text.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effort: Option<Effort>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk: Option<Risk>,
}

/// What to do about the finding at position `at`.
pub fn build(a: &Analysis, at: usize) -> Advice {
    let h = &a.hits[at];
    let r = a.rule(h);
    let row = |label: String, text: String| Row { label, text };
    if r.steps.is_empty() {
        return Advice {
            steps: vec![StepOut {
                text: r.def.fix.text(),
                effort: None,
                risk: None,
            }],
            rows: vec![row("Fix".into(), r.def.fix.text())],
        };
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut steps = Vec::new();
    for s in r.steps.iter().map(|s| &s.def) {
        rows.push(row(
            "Next step".into(),
            format!(
                "{} (effort {}, risk {}).",
                s.step.trim().trim_end_matches('.'),
                s.effort.as_str(),
                s.risk.as_str()
            ),
        ));
        steps.push(StepOut {
            text: s.step.trim().into(),
            effort: Some(s.effort),
            risk: Some(s.risk),
        });
    }
    Advice { steps, rows }
}

#[cfg(test)]
mod tests;
