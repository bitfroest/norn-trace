//! Load a package the way the window does (Explorer contents kept: in memory
//! up to the budget, beyond it in the spill folder) and print timing and
//! memory figures only, no content.
//!
//! cargo run --release -p norn-core --example explorer_load -- <zip|dir>...
//! NORN_TRACE_MEM_LIMIT_MB sets the budget (default 512).
//! NORN_TRACE_TIMING=1 prints time and memory after each phase.
//! EXPLORER_LOAD_REPORT=FILE writes the masked JSON report, to compare two versions.
//!
//! A large made-up package to measure with: `norn-trace gen-sample --out big.zip
//! --size-mb 2048` (the same bytes every time).

use norn_core::analyze::{self, Options};
use norn_core::model::Event;
use std::time::Instant;

/// Bytes the texts of the events take, and how many of them the same texts
/// would take if each was held once: (message and its other forms, the texts
/// that repeat, those held once).
fn text_bytes(events: &[Event]) -> (usize, usize, usize) {
    let other = |s: &Option<String>| s.as_ref().map_or(0, String::capacity);
    let mut seen = std::collections::HashSet::new();
    let (mut own, mut repeated, mut once) = (0, 0, 0);
    for e in events {
        own += e.message.capacity() + other(&e.original) + other(&e.raw_message);
        for s in [&e.source, &e.file, &e.component, &e.channel, &e.thread] {
            repeated += s.capacity();
            if seen.insert(s.as_str()) {
                once += s.len();
            }
        }
    }
    (own, repeated, once)
}

fn main() {
    let inputs: Vec<_> = std::env::args().skip(1).map(Into::into).collect();
    let t = Instant::now();
    let a = analyze::run(&Options {
        inputs,
        ..Default::default()
    })
    .expect("analysis");
    let ms = t.elapsed().as_millis();
    let in_mem = a.tree.iter().filter(|t| t.content.in_memory()).count();
    let (own, repeated, once) = text_bytes(&a.events);
    println!(
        "ms={ms} events={} files={} in_memory={} held_mb={} spilled_files={} spilled_mb={} event_mb={} message_mb={} repeated_mb={} repeated_once_kb={}",
        a.events.len(),
        a.tree.len(),
        in_mem,
        a.held / 1_048_576,
        a.spilled.0,
        a.spilled.1 / 1_048_576,
        std::mem::size_of_val(&a.events[..]) / 1_048_576,
        own / 1_048_576,
        repeated / 1_048_576,
        once / 1024,
    );
    if let Some(out) = std::env::var_os("EXPLORER_LOAD_REPORT") {
        let report = norn_core::report::build(&a, true);
        std::fs::write(out, norn_core::report::to_json(&report)).expect("report");
    }
}
