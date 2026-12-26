//! norn-trace engine: offline analysis of Microsoft Intune / Windows endpoint
//! management diagnostics (IME logs, CMTrace logs, PSADT/MSI logs, evtx, registry
//! exports, dsregcmd), with rules, an error-code database and masking.

pub mod action;
pub mod advice;
pub mod analyze;
pub mod areas;
pub mod assess;
pub mod attempts;
pub mod cabx;
pub mod certainty;
pub mod chains;
pub mod check;
pub mod codes;
pub mod collector;
pub mod contradict;
pub mod coords;
pub mod days;
pub mod devices;
pub mod etw;
pub mod eventlog;
pub mod evidence;
pub mod explore;
pub mod flows;
pub mod handoff;
pub mod input;
pub mod installs;
pub mod investigate;
pub mod keyevents;
pub mod later;
pub mod mask;
pub mod model;
pub mod msi;
pub mod parse;
pub mod pmpc;
pub mod progress;
pub mod questions;
pub mod remediations;
pub mod render;
pub mod repeats;
pub mod report;
pub mod restarts;
pub mod rules;
pub mod sample;
pub mod search;
pub mod secrets;
pub mod state;
pub mod text;
pub mod timeline;
pub mod together;
pub mod update;
pub mod users;
pub mod zone;

#[cfg(test)]
mod e2e_tests;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
