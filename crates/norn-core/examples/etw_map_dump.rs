//! Generator of the built-in value map table (`data/etw-maps.tsv`, format in
//! `src/etw/bundled.rs`). Windows only: reads the manifests installed on the
//! machine with the public TDH API (TdhEnumerateProviders,
//! TdhEnumerateManifestProviderEvents, TdhGetManifestEventInformation,
//! TdhGetEventMapInformation). Runs on GitHub Windows runners (workflow
//! `etw-maps.yml`); no trace data is involved.
//!
//! cargo run --release -p norn-core --example etw_map_dump -- <out.tsv> [--messages]
//! The table carries value maps (`M`/`F` lines) and complete schemas (`S`
//! lines, see `etw::tdh::schema_line`); message texts only with `--messages`.
//! The Windows build is taken from NORN_OS_BUILD (set by the workflow).
//!
//! Providers: all providers of the built-in templates plus the installed
//! manifest providers whose name matches one of `etw::live::DUMP_NAME_PARTS`.

#[cfg(not(windows))]
fn main() {
    eprintln!("etw_map_dump needs Windows (TDH)");
    std::process::exit(1);
}

#[cfg(windows)]
fn main() {
    let mut out = None;
    let mut messages = false;
    for a in std::env::args().skip(1) {
        if a == "--messages" {
            messages = true;
        } else {
            out = Some(a);
        }
    }
    let out = out.expect("output path");
    let build = std::env::var("NORN_OS_BUILD").unwrap_or_else(|_| "unknown".into());
    let (text, summary) = norn_core::etw::live::dump_table(&build, messages, &[]);
    std::fs::write(&out, text).expect("write output");
    eprintln!("{summary}");
}
