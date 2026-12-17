//! Progress reporting of the analysis pipeline (progress bar of the window).
//!
//! The pipeline calls [`Progress::report`] with a phase name and a counter;
//! the phase decides which part of the overall bar the counter fills.

use serde::Serialize;
use std::sync::Arc;

/// One progress update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Step {
    /// Phase key, see [`PHASES`].
    pub phase: &'static str,
    /// Human-readable phase label.
    pub label: &'static str,
    pub done: usize,
    /// 0 if unknown.
    pub total: usize,
    /// Overall progress 0..=100.
    pub percent: u8,
}

/// Phases in pipeline order: key, label, start and end of their share (percent).
pub const PHASES: &[(&str, &str, u8, u8)] = &[
    ("collect", "Unpacking", 0, 40),
    ("schemas", "Reading ETW schemas", 40, 45),
    ("parse", "Parsing logs", 45, 85),
    ("time", "Merging timeline", 85, 88),
    ("rules", "Applying rules", 88, 99),
    ("done", "Done", 100, 100),
];

/// Overall percentage for `done` of `total` within `phase`. With an unknown
/// total the bar stays at the start of the phase.
pub fn percent(phase: &str, done: usize, total: usize) -> u8 {
    let Some(&(_, _, from, to)) = PHASES.iter().find(|p| p.0 == phase) else {
        return 0;
    };
    if total == 0 {
        return from;
    }
    let frac = (done.min(total) as f64) / (total as f64);
    (from as f64 + frac * (to - from) as f64).floor() as u8
}

/// Callback for progress updates; cheap to clone.
#[derive(Clone)]
pub struct Progress(Arc<dyn Fn(Step) + Send + Sync>);

impl std::fmt::Debug for Progress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Progress(..)")
    }
}

impl Progress {
    pub fn new(f: impl Fn(Step) + Send + Sync + 'static) -> Self {
        Progress(Arc::new(f))
    }

    pub fn report(&self, phase: &'static str, done: usize, total: usize) {
        let label = PHASES
            .iter()
            .find(|p| p.0 == phase)
            .map(|p| p.1)
            .unwrap_or(phase);
        (self.0)(Step {
            phase,
            label,
            done,
            total,
            percent: percent(phase, done, total),
        });
    }
}

/// Report to an optional callback.
pub fn report(p: &Option<Progress>, phase: &'static str, done: usize, total: usize) {
    if let Some(p) = p {
        p.report(phase, done, total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    #[test]
    fn percent_maps_phase_shares() {
        assert_eq!(percent("collect", 0, 10), 0);
        assert_eq!(percent("collect", 10, 10), 40);
        assert_eq!(percent("parse", 1, 2), 65);
        assert_eq!(percent("parse", 5, 0), 45);
        assert_eq!(percent("done", 0, 0), 100);
        assert_eq!(percent("unknown", 1, 1), 0);
        // done beyond total is clamped
        assert_eq!(percent("collect", 20, 10), 40);
    }

    #[test]
    fn callback_receives_steps() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s2 = seen.clone();
        let p = Some(Progress::new(move |s| s2.lock().unwrap().push(s)));
        report(&p, "parse", 3, 4);
        report(&None, "parse", 4, 4);
        let v = seen.lock().unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].label, "Parsing logs");
        assert_eq!(v[0].percent, 75);
    }
}
