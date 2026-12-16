//! Load a package the way the window does (Explorer contents kept: in memory
//! up to the budget, beyond it in the spill folder) and print timing and
//! memory figures only, no content.
//!
//! cargo run --release -p norn-core --example explorer_load -- <zip|dir>...
//! NORN_TRACE_MEM_LIMIT_MB sets the budget (default 512).

use norn_core::analyze::{self, Options};
use std::time::Instant;

fn main() {
    let inputs: Vec<_> = std::env::args().skip(1).map(Into::into).collect();
    let t = Instant::now();
    let a = analyze::run(&Options {
        inputs,
        ..Default::default()
    })
    .expect("analysis");
    let in_mem = a.tree.iter().filter(|t| t.content.in_memory()).count();
    println!(
        "ms={} events={} files={} in_memory={} held_mb={} spilled_files={} spilled_mb={}",
        t.elapsed().as_millis(),
        a.events.len(),
        a.tree.len(),
        in_mem,
        a.held / 1_048_576,
        a.spilled.0,
        a.spilled.1 / 1_048_576
    );
}
