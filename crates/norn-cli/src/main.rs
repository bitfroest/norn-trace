//! norn-trace command line.

use clap::{Parser, Subcommand};
use norn_core::{analyze, codes, eventlog, render, report, rules, sample, timeline, update};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "norn-trace",
    version,
    about = "Offline analysis of Intune / Windows endpoint diagnostics (IME, CMTrace, PSADT, MSI logs, evtx, ETL, registry, dsregcmd)",
    after_help = "Without a subcommand and with exactly one path (e.g. a ZIP dropped onto the exe): same as `analyze <path>`, report next to the input."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analyse ZIP files, folders or single logs and write reports.
    Analyze {
        /// Inputs: Intune diagnostics ZIP, MDMDiagReport folder, single logs, .evtx, .cab
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Output folder (default: next to the first input)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Formats, comma-separated: html,md,json
        #[arg(long, default_value = "html,md,json")]
        format: String,
        /// Do NOT mask personal data
        #[arg(long)]
        no_mask: bool,
        /// Only the last run (from the last IME start, otherwise the last 24 h)
        #[arg(long)]
        last_run: bool,
        /// Additional rules folder (*.yaml); the same id replaces a built-in rule
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Time zone of text logs without zone information, e.g. +01:00 (default: inferred from the package)
        #[arg(long)]
        tz: Option<String>,
        /// Do NOT decode ETL files (default: native ETL reader on every platform)
        #[arg(long)]
        no_etl: bool,
        /// No effect (ETL is the default since 0.2.0), kept for old invocations
        #[arg(long, hide = true)]
        etl: bool,
        /// Write the unpacked package into this (new or empty) folder and keep it
        #[arg(long, value_name = "DIR")]
        keep_extracted: Option<PathBuf>,
        /// Keep every log line (default: info lines only from core sources; max. 300000 per file)
        #[arg(long)]
        full: bool,
        /// Do not print the summary to the console
        #[arg(long, short)]
        quiet: bool,
    },
    /// List the records of all event logs (.evtx) of a package, filtered and sorted
    Events {
        /// Inputs: Intune diagnostics ZIP, folder or .evtx files
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Levels, comma-separated: critical,error,warning,information,verbose
        #[arg(long)]
        level: Option<String>,
        /// Provider name contains this text (case-insensitive)
        #[arg(long)]
        provider: Option<String>,
        /// Event IDs: "4624,1000-1010,!7036" ("!" excludes)
        #[arg(long, value_name = "IDS")]
        id: Option<String>,
        /// From (UTC): YYYY-MM-DD or "YYYY-MM-DD HH:MM[:SS]"
        #[arg(long)]
        from: Option<String>,
        /// To (UTC), inclusive
        #[arg(long)]
        to: Option<String>,
        /// Full-text filter over provider, channel, file and message
        #[arg(long, short = 'g')]
        grep: Option<String>,
        /// Sort by: time, level, provider, event_id, channel, file
        #[arg(long, default_value = "time")]
        sort: String,
        /// Descending order
        #[arg(long)]
        desc: bool,
        /// Show at most this many records (0 = all)
        #[arg(long, default_value_t = 200)]
        limit: usize,
        /// JSON lines instead of a table
        #[arg(long)]
        json: bool,
        /// Do NOT mask personal data
        #[arg(long)]
        no_mask: bool,
    },
    /// Write a synthetic diagnostics package (load test; contains no real data)
    GenSample {
        /// Output ZIP file
        #[arg(long, default_value = "norn-trace-sample.zip")]
        out: PathBuf,
        /// Approximate size in MB
        #[arg(long, default_value_t = 600)]
        size_mb: u64,
    },
    /// Look up an error code (0x87D1041C, -2016345060, 1603)
    Codes { code: String },
    /// Check built-in (and optionally external) rules against their test cases
    Rules {
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Update norn-trace from the GitHub releases (bitfroest/norn-trace)
    SelfUpdate {
        /// Only check, replace nothing
        #[arg(long)]
        check: bool,
    },
    /// Show the version
    Version,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();
    // Drag & drop / "Open with": exactly one existing path and no subcommand.
    if args.len() == 2
        && !args[1].starts_with('-')
        && !is_subcommand(&args[1])
        && Path::new(&args[1]).exists()
    {
        let code = drop_mode(PathBuf::from(&args[1]));
        pause_if_own_console();
        return code;
    }
    if args.len() == 1 && own_console() {
        println!("norn-trace {}\n\nDrop an Intune diagnostics ZIP (or a log folder) onto norn-trace-cli.exe.\nThe report (HTML, Markdown, JSON) is written next to the file.\n\nCommand line: norn-trace analyze <zip|folder|file...> [--out DIR]", norn_core::VERSION);
        pause_if_own_console();
        return ExitCode::SUCCESS;
    }
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Analyze {
            inputs,
            out,
            format,
            no_mask,
            last_run,
            rules,
            tz,
            no_etl,
            etl: _,
            keep_extracted,
            full,
            quiet,
        } => {
            let tz = match tz.as_deref().map(timeline::parse_tz) {
                Some(None) => {
                    eprintln!("Error: --tz not readable (example: +01:00)");
                    return ExitCode::from(2);
                }
                Some(Some(t)) => Some(t),
                None => None,
            };
            let opts = analyze::Options {
                inputs,
                rules_dir: rules,
                tz,
                last_run,
                etl: !no_etl,
                full_text: full,
                keep_extracted,
                // the CLI writes reports only; the Explorer contents are not needed
                extract: false,
                ..Default::default()
            };
            run_analyze(&opts, out, &format, !no_mask, quiet)
        }
        Cmd::Events {
            inputs,
            level,
            provider,
            id,
            from,
            to,
            grep,
            sort,
            desc,
            limit,
            json,
            no_mask,
        } => {
            let levels = match parse_levels(level.as_deref().unwrap_or("")) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("Error: {e}");
                    return ExitCode::from(2);
                }
            };
            let q = eventlog::Query {
                levels,
                provider: provider.unwrap_or_default(),
                event_ids: id.unwrap_or_default(),
                from: from.unwrap_or_default(),
                to: to.unwrap_or_default(),
                text: grep.unwrap_or_default(),
                sort,
                desc,
            };
            events(inputs, &q, limit, json, !no_mask)
        }
        Cmd::GenSample { out, size_mb } => gen_sample(&out, size_mb),
        Cmd::Codes { code } => lookup(&code),
        Cmd::Rules { rules } => check_rules(rules.as_deref()),
        Cmd::SelfUpdate { check } => self_update(check),
        Cmd::Version => {
            let db = codes::db();
            println!(
                "norn-trace {} ({} error codes, {} built-in rules)",
                norn_core::VERSION,
                db.distinct_codes(),
                rules::parse_rules(rules::BUILTIN_YAML)
                    .map(|r| r.len())
                    .unwrap_or(0)
            );
            ExitCode::SUCCESS
        }
    }
}

fn is_subcommand(s: &str) -> bool {
    matches!(
        s,
        "analyze"
            | "events"
            | "gen-sample"
            | "codes"
            | "rules"
            | "self-update"
            | "version"
            | "help"
    )
}

fn drop_mode(path: PathBuf) -> ExitCode {
    println!(
        "norn-trace {}: analysing {} …",
        norn_core::VERSION,
        path.display()
    );
    let opts = analyze::Options {
        inputs: vec![path],
        ..Default::default()
    };
    run_analyze(&opts, None, "html,md,json", true, false)
}

fn base_name(p: &Path) -> String {
    p.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "norn-trace".into())
}

fn run_analyze(
    opts: &analyze::Options,
    out: Option<PathBuf>,
    format: &str,
    mask: bool,
    quiet: bool,
) -> ExitCode {
    let a = match analyze::run(opts) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(2);
        }
    };
    let rep = report::build(&a, mask);
    let first = &opts.inputs[0];
    let dir = out.unwrap_or_else(|| {
        first
            .canonicalize()
            .ok()
            .and_then(|p| {
                if p.is_dir() {
                    p.parent().map(|x| x.to_path_buf())
                } else {
                    p.parent().map(|x| x.to_path_buf())
                }
            })
            .unwrap_or_else(|| PathBuf::from("."))
    });
    if let Err(e) = std::fs::create_dir_all(&dir) {
        eprintln!("Error: {}: {e}", dir.display());
        return ExitCode::from(2);
    }
    // with Mask the output file name carries no device or user name either
    let base = if mask {
        a.masker
            .mask_file_name(&base_name(first))
            .replace(['<', '>'], "")
    } else {
        base_name(first)
    };
    let stem = format!("{base}.norn-trace");
    let mut written = Vec::new();
    for f in format.split(',').map(|s| s.trim().to_ascii_lowercase()) {
        let (ext, body) = match f.as_str() {
            "html" => ("html", render::html(&rep)),
            "md" | "markdown" => ("md", render::markdown(&rep)),
            "json" => ("json", report::to_json(&rep)),
            "" => continue,
            other => {
                eprintln!("Error: unknown format {other}");
                return ExitCode::from(2);
            }
        };
        let p = dir.join(format!("{stem}.{ext}"));
        if let Err(e) = std::fs::write(&p, body) {
            eprintln!("Error: {}: {e}", p.display());
            return ExitCode::from(2);
        }
        written.push(p);
    }
    if !quiet {
        let s = &rep.summary;
        println!("{}", s.verdict);
        println!(
            "Blockers {} · warnings {} · context {} · noise {} · flows {} (failed {}) · gaps {} · {} entries from {} files in {} ms",
            s.blockers, s.warnings, s.context, s.noise, s.flows, s.flows_failed, rep.gaps.len(), s.events, s.files, s.duration_ms
        );
        for f in rep
            .findings
            .iter()
            .filter(|f| f.severity == norn_core::model::Severity::Blocker)
            .take(10)
        {
            println!(
                "  [BLOCKER] {}{} ({}×)",
                f.title,
                f.subject
                    .as_ref()
                    .map(|x| format!(" – {x}"))
                    .unwrap_or_default(),
                f.count
            );
            let src: Vec<String> = f.sources.iter().map(report::origin_text).collect();
            if !src.is_empty() {
                println!("      source: {}", src.join("; "));
            }
        }
        if !mask {
            println!("WARNING: the report is NOT masked.");
        }
        for p in &written {
            println!("→ {}", p.display());
        }
    }
    if rep.summary.blockers > 0 {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

fn parse_levels(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for p in s.split(',').map(|x| x.trim().to_ascii_lowercase()) {
        let l = match p.as_str() {
            "" => continue,
            "critical" | "1" => 1,
            "error" | "2" => 2,
            "warning" | "3" => 3,
            "information" | "info" | "4" => 4,
            "verbose" | "5" => 5,
            other => return Err(format!("unknown level '{other}'")),
        };
        out.push(l);
    }
    Ok(out)
}

fn events(
    inputs: Vec<PathBuf>,
    q: &eventlog::Query,
    limit: usize,
    json: bool,
    mask: bool,
) -> ExitCode {
    let opts = analyze::Options {
        inputs,
        // the event logs are read again from the kept contents
        extract: true,
        ..Default::default()
    };
    let a = match analyze::run(&opts) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(2);
        }
    };
    let logs = eventlog::collect(&a);
    let hits = match eventlog::query(&logs.records, q) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(2);
        }
    };
    let m = |t: &str| {
        if mask {
            a.masker.mask(t)
        } else {
            t.to_string()
        }
    };
    let take = if limit == 0 { hits.len() } else { limit };
    for &i in hits.iter().take(take) {
        let r = &logs.records[i];
        let time = r
            .time
            .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
            .unwrap_or_default();
        if json {
            let v = serde_json::json!({
                "time": time,
                "level": eventlog::level_name(r.level),
                "provider": r.provider,
                "channel": r.channel,
                "event_id": r.event_id,
                "file": if mask { a.masker.mask_path(&r.file) } else { r.file.clone() },
                "record": r.record,
                "message": m(&r.message),
            });
            println!("{v}");
        } else {
            println!(
                "{time}  {:<11} {:>6}  {}  {}",
                eventlog::level_name(r.level),
                r.event_id,
                r.provider,
                m(&r.message)
            );
        }
    }
    eprintln!(
        "{} of {} records from {} event log files{}{}",
        hits.len().min(take),
        logs.records.len(),
        logs.files,
        if hits.len() > take {
            format!(" ({} matching, --limit {take})", hits.len())
        } else {
            String::new()
        },
        if logs.truncated { ", list capped" } else { "" }
    );
    if !mask {
        eprintln!("WARNING: output is NOT masked.");
    }
    ExitCode::SUCCESS
}

fn gen_sample(out: &Path, size_mb: u64) -> ExitCode {
    let t = std::time::Instant::now();
    match sample::generate(out, size_mb) {
        Ok(s) => {
            println!(
                "{}: {} MB, {} members ({} MB logs with {} lines, {} ETL events, {} MB binary filler) in {:.1} s",
                out.display(),
                s.bytes / 1_048_576,
                s.members,
                s.log_bytes / 1_048_576,
                s.log_lines,
                s.etl_events,
                s.blob_bytes / 1_048_576,
                t.elapsed().as_secs_f64()
            );
            println!(
                "Synthetic content only. Open it with: norn-trace analyze {}",
                out.display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(2)
        }
    }
}

fn lookup(s: &str) -> ExitCode {
    let Some(code) = codes::parse_code(s) else {
        eprintln!("Error: '{s}' is not a code (examples: 0x87D1041C, -2016345060, 1603)");
        return ExitCode::from(2);
    };
    let db = codes::db();
    let l = db.lookup(code);
    println!("0x{:08X} = {} (signed {})", code, code, code as i32);
    if l.entries.is_empty() {
        println!("Not in the database.");
    }
    for e in &l.entries {
        println!(
            "\n{} {}\n  {}\n  Source: {}",
            if e.name.is_empty() { "-" } else { &e.name },
            format_args!("[{}]", e.category),
            e.text,
            db.source_url(&e.source)
        );
    }
    if let Some(h) = l.hresult {
        println!(
            "\nHRESULT breakdown: failure, facility {} ({}), code 0x{:04X} ({}){}",
            h.facility,
            h.facility_name.as_deref().unwrap_or("unknown"),
            h.code,
            h.code,
            if h.customer { ", customer bit set" } else { "" }
        );
    }
    ExitCode::SUCCESS
}

fn check_rules(dir: Option<&Path>) -> ExitCode {
    match rules::load(dir) {
        Ok(r) => {
            let fails = rules::self_test(&r);
            println!(
                "{} rules loaded ({} detectors).",
                r.len(),
                r.iter().filter(|x| x.is_detector()).count()
            );
            if fails.is_empty() {
                println!("All test cases passed.");
                ExitCode::SUCCESS
            } else {
                for f in &fails {
                    println!("FAILED: {f}");
                }
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("Error: {e}");
            ExitCode::from(2)
        }
    }
}

fn self_update(check_only: bool) -> ExitCode {
    let av = match update::check(update::Role::Cli) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(2);
        }
    };
    println!(
        "Installed: {} · latest release: {}",
        norn_core::VERSION,
        av.tag
    );
    if !av.newer {
        println!("Already up to date.");
        return ExitCode::SUCCESS;
    }
    if check_only {
        println!("Update available: norn-trace self-update");
        return ExitCode::SUCCESS;
    }
    match update::apply(&av) {
        Ok(t) => {
            println!("Updated to {t} (checksum verified).");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(2)
        }
    }
}

/// True if this process owns its console window (started by double-click or drop).
#[cfg(windows)]
fn own_console() -> bool {
    let mut ids = [0u32; 4];
    // SAFETY: valid buffer and length are passed.
    let n = unsafe {
        windows_sys::Win32::System::Console::GetConsoleProcessList(
            ids.as_mut_ptr(),
            ids.len() as u32,
        )
    };
    n == 1
}

#[cfg(not(windows))]
fn own_console() -> bool {
    false
}

fn pause_if_own_console() {
    if own_console() {
        println!("\nPress Enter to close …");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    }
}
