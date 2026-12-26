//! norn-trace command line.

use clap::{Parser, Subcommand};
use norn_core::{
    action, analyze, codes, eventlog, render, report, rules, sample, timeline, update,
};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "norn-trace",
    version,
    about = "Offline analysis of Intune / Windows endpoint diagnostics (IME, CMTrace, PSADT, MSI logs, evtx, ETL, registry, dsregcmd)",
    after_help = "Exit codes of `analyze`: 0 no blocker found (the head says if a file in the package was not readable), 1 blockers found, 2 the call is wrong or a file is missing or cannot be written, 3 no blocker found, but an input could not be analysed (damaged, empty, no archive).\n\nWithout a subcommand and with exactly one path (e.g. a ZIP dropped onto the exe): same as `analyze <path>`, report next to the input."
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
        /// Formats, comma-separated: html,md,json,llm (llm = Markdown for an AI assistant)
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
        /// ETW schema table written by `etw-dump` on a Windows machine (repeatable);
        /// decodes manifest events whose schema is neither embedded nor built in
        #[arg(long, value_name = "FILE")]
        etw_schemas: Vec<PathBuf>,
        /// Names for GUIDs (repeatable): CSV id,name or JSON, e.g. a Graph export of
        /// deviceHealthScripts (id, displayName) or mobileApps; shown for remediations,
        /// apps and scripts whose name is not in the package
        #[arg(long, value_name = "FILE")]
        names: Vec<PathBuf>,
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
    /// Full-text search over every file of a package (text, registry, XML, decoded
    /// evtx/ETL, raw ASCII/UTF-16 strings in binaries). GUIDs also match without
    /// dashes, URL-encoded and in the Windows Installer packed form.
    Search {
        /// Input: Intune diagnostics ZIP/CAB, folder or single file
        input: PathBuf,
        /// Search term, e.g. an MSI ProductCode {…}
        term: String,
        /// Do NOT mask personal data
        #[arg(long)]
        no_mask: bool,
        /// JSON instead of a list
        #[arg(long)]
        json: bool,
        /// ETW schema table(s) from `etw-dump` (see analyze)
        #[arg(long, value_name = "FILE")]
        etw_schemas: Vec<PathBuf>,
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
    /// Windows: write the ETW schemas and value maps of the installed Autopilot/Intune
    /// related providers to a table for `analyze --etw-schemas` (no trace data)
    EtwDump {
        /// Output file
        #[arg(default_value = "norn-trace-etw-schemas.tsv")]
        out: PathBuf,
        /// Leave out the message texts of the manifests
        #[arg(long)]
        no_messages: bool,
        /// Further providers: GUID or name fragment (repeatable)
        #[arg(long, value_name = "GUID|NAME")]
        provider: Vec<String>,
        /// Also every manifest provider used in the ETL files of this package
        #[arg(long, value_name = "PACKAGE")]
        from: Option<PathBuf>,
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
            etw_schemas,
            names,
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
                etw_schemas: if etw_schemas.is_empty() {
                    analyze::Options::default().etw_schemas
                } else {
                    etw_schemas
                },
                names,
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
                unmasked: no_mask,
            };
            events(inputs, &q, limit, json, !no_mask)
        }
        Cmd::GenSample { out, size_mb } => gen_sample(&out, size_mb),
        Cmd::Codes { code } => lookup(&code),
        Cmd::Rules { rules } => check_rules(rules.as_deref()),
        Cmd::SelfUpdate { check } => self_update(check),
        Cmd::Search {
            input,
            term,
            no_mask,
            json,
            etw_schemas,
        } => search(input, &term, !no_mask, json, etw_schemas),
        Cmd::EtwDump {
            out,
            no_messages,
            mut provider,
            from,
        } => {
            if let Some(p) = from {
                match package_providers(&p) {
                    Ok(v) => {
                        eprintln!(
                            "{} manifest provider(s) in the ETL files of the package",
                            v.len()
                        );
                        provider.extend(v);
                    }
                    Err(e) => {
                        eprintln!("Error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            etw_dump(&out, !no_messages, &provider)
        }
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
            | "search"
            | "etw-dump"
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
            // "<redacted:KIND>": no colon in a file name on Windows
            .replace(':', "-")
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
            "llm" => ("llm.md", render::llm(&rep)),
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
        if !s.overview.is_empty() {
            println!("Overview: {}", action::overview_text(&s.overview));
        }
        println!(
            "Active: {} blockers, {} warnings · all: {} blockers, {} warnings, {} context · noise {}{} · flows {} (failed {}) · gaps {} · {} entries from {} files in {} ms",
            s.active_blockers, s.active_warnings, s.blockers, s.warnings, s.context, s.noise, match norn_core::render::counted(s).as_str() { "" => String::new(), t => format!(" ({t})") }, s.flows, norn_core::render::failed_count(s), rep.gaps.len(), s.events, s.files, s.duration_ms
        );
        println!(
            "Restart pending: {}. {}",
            rep.restarts.pending.state.as_str(),
            rep.restarts.pending.text
        );
        if let Some(x) = rep.restarts.list.last() {
            println!(
                "Restarts: {} in the package, the last {}. {}",
                rep.restarts.list.len() + rep.restarts.left_out,
                x.start.as_deref().unwrap_or("?"),
                x.text
            );
            for u in x.updates_text(usize::MAX) {
                println!("  Windows update {u}");
            }
        } else {
            println!("Restarts: {}", render::NO_RESTART);
        }
        for x in rep
            .remediations
            .iter()
            .filter(|x| norn_core::remediations::state_rank(&x.state) < 2)
        {
            let on = render::on_device(&x.device_name);
            println!(
                "  [{}] {} ({}){on} – {}",
                x.state,
                x.label(),
                x.id,
                x.reason
            );
        }
        let named = |f: &&norn_core::model::Finding| {
            let blocker = f.severity == norn_core::model::Severity::Blocker;
            (blocker || f.action == action::Need::Yes) && f.belongs_to.is_none()
        };
        const MAX_LISTED: usize = 10;
        let mut once = norn_core::evidence::Once::default();
        for f in rep.findings.iter().filter(named).take(MAX_LISTED) {
            println!(
                "  [{}, {}] {}{} ({}×)",
                f.severity.as_str().to_uppercase(),
                f.standing.as_str(),
                f.title,
                f.subject
                    .as_ref()
                    .map(|x| format!(" – {x}"))
                    .unwrap_or_default(),
                f.count
            );
            println!("      {}", render::action_text(f));
            if !f.assessment.is_empty() {
                println!("      {}", f.assessment);
            }
            for c in &f.components {
                println!("      - {}", c.text);
            }
            for x in f.statements.iter().flat_map(|s| &s.rows) {
                println!("      {}: {}", x.label, once.text(x, &f.rule_id));
            }
            for x in &f.advice.rows {
                println!("      {}: {}", x.label, once.advice(x, &f.rule_id));
            }
            if !f.sources.is_empty() {
                println!("      source: {}", report::source_line(f));
            }
            for x in f.parts.iter().filter_map(|&i| rep.findings.get(i)) {
                println!("      also reported: {} ({}×)", x.title, x.count);
                if !x.assessment.is_empty() {
                    println!("        {}", x.assessment);
                }
                for row in x.statements.iter().flat_map(|s| &s.rows) {
                    println!("        {}: {}", row.label, once.text(row, &x.rule_id));
                }
                for row in &x.advice.rows {
                    println!("        {}: {}", row.label, once.advice(row, &x.rule_id));
                }
            }
        }
        let more = rep.findings.iter().filter(named).count();
        if more > MAX_LISTED {
            println!("  {} more in the report", more - MAX_LISTED);
        }
        for line in norn_core::questions::console(&rep.questions) {
            println!("{line}");
        }
        let open = norn_core::contradict::open(&rep.contradictions);
        if !open.is_empty() {
            println!("{}:", norn_core::contradict::TITLE);
        }
        for c in open {
            println!("  {}", c.head());
            for s in &c.sides {
                println!("      {}: {}", s.says, s.place);
            }
            println!("      {}", c.text);
        }
        for line in norn_core::chains::console(&rep.chains) {
            println!("{line}");
        }
        for line in norn_core::investigate::console(&rep.needs_investigation) {
            println!("{line}");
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
    } else if !rep.summary.not_analysed.is_empty() {
        ExitCode::from(NOT_ANALYSED)
    } else {
        ExitCode::SUCCESS
    }
}

/// Exit code when an input could not be analysed. Apart from 0 (everything was
/// read, no blocker), 1 (blockers) and 2 (a mistake of the call, a file that is
/// not there or cannot be written).
const NOT_ANALYSED: u8 = 3;

/// Says it and returns the exit code if nothing at all could be read.
/// Otherwise says what the answer does not cover.
fn nothing_read(a: &analyze::Analysis, mask: bool) -> Option<ExitCode> {
    let list = report::not_analysed(a, mask);
    if list.len() < a.inputs.len() {
        say_left_out(a, mask);
        return None;
    }
    eprintln!("{}", report::nothing_analysed(&list));
    Some(ExitCode::from(NOT_ANALYSED))
}

fn say_left_out(a: &analyze::Analysis, mask: bool) {
    let text = report::left_out(a, mask);
    if !text.is_empty() {
        eprintln!("{text}");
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
    if let Some(code) = nothing_read(&a, mask) {
        return code;
    }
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
                "provider": m(&r.provider),
                "channel": m(&r.channel),
                "event_id": r.event_id,
                "file": if mask { a.masker.mask_path(&r.file) } else { r.file.clone() },
                "record": r.record,
                "message": norn_core::later::finish(&m(r.text(mask))),
            });
            println!("{v}");
        } else {
            println!(
                "{time}  {:<11} {:>6}  {}  {}",
                eventlog::level_name(r.level),
                r.event_id,
                m(&r.provider),
                norn_core::later::finish(&m(r.text(mask)))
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

#[cfg(windows)]
fn etw_dump(out: &Path, messages: bool, extra: &[String]) -> ExitCode {
    let build = windows_build();
    let (text, summary) = norn_core::etw::live::dump_table(&build, messages, extra);
    if let Err(e) = std::fs::write(out, text) {
        eprintln!("Error: {}: {e}", out.display());
        return ExitCode::from(2);
    }
    eprintln!("{summary}");
    println!("→ {}", out.display());
    ExitCode::SUCCESS
}

/// "Windows 11 Pro 26200.1234" from the registry (reg.exe, no extra crate).
#[cfg(windows)]
fn windows_build() -> String {
    let q = |v: &str| -> Option<String> {
        let o = std::process::Command::new("reg")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "/v",
                v,
            ])
            .output()
            .ok()?;
        let t = String::from_utf8_lossy(&o.stdout).to_string();
        let line = t.lines().find(|l| l.trim_start().starts_with(v))?;
        Some(
            line.split_whitespace()
                .skip(2)
                .collect::<Vec<_>>()
                .join(" "),
        )
    };
    let ubr = q("UBR")
        .and_then(|h| u32::from_str_radix(h.trim_start_matches("0x"), 16).ok())
        .map(|n| n.to_string())
        .unwrap_or_default();
    format!(
        "{} {}.{}",
        q("ProductName").unwrap_or_else(|| "Windows".into()),
        q("CurrentBuild").unwrap_or_default(),
        ubr
    )
}

#[cfg(not(windows))]
fn etw_dump(_out: &Path, _messages: bool, _extra: &[String]) -> ExitCode {
    eprintln!("Error: etw-dump needs Windows (it reads the provider manifests installed there)");
    ExitCode::from(2)
}

fn search(input: PathBuf, term: &str, masked: bool, json: bool, etw: Vec<PathBuf>) -> ExitCode {
    let mut opts = analyze::Options {
        inputs: vec![input],
        // the search reads every member: keep the contents
        extract: true,
        ..Default::default()
    };
    if !etw.is_empty() {
        opts.etw_schemas = etw;
    }
    let a = match analyze::run(&opts) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("Error: {e}");
            return ExitCode::from(2);
        }
    };
    // the search also reads files the analysis does not
    if !a.tree.is_empty() {
        say_left_out(&a, masked);
    } else if let Some(code) = nothing_read(&a, masked) {
        return code;
    }
    let r = norn_core::search::search(&a, None, term, masked);
    if json {
        println!("{}", serde_json::to_string_pretty(&r).unwrap_or_default());
    } else {
        let forms: Vec<String> = r
            .needles
            .iter()
            .map(|n| format!("{} ({})", n.text, n.form))
            .collect();
        println!("Searching: {}", forms.join(", "));
        for f in &r.files {
            println!("\n{}  [{}] {} hit(s)", f.path, f.kind, f.count);
            for h in r.hits.iter().filter(|h| h.id == f.id) {
                let at = match h.offset {
                    Some(o) => format!("offset 0x{o:X}"),
                    None => format!("line {}", h.line),
                };
                println!("  {at:<16} {:<10} {}", h.how, h.context);
            }
        }
        println!(
            "\n{} hit(s) in {} of {} file(s){}{}",
            r.files.iter().map(|f| f.count).sum::<usize>(),
            r.files.len(),
            r.searched,
            if r.unreadable > 0 {
                format!(", {} not readable", r.unreadable)
            } else {
                String::new()
            },
            if r.truncated { " (list truncated)" } else { "" }
        );
    }
    if r.files.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// Manifest providers used in the ETL files of a package (GUIDs).
fn package_providers(p: &Path) -> Result<Vec<String>, String> {
    use norn_core::{etw, input};
    let b = input::collect(&[p.to_path_buf()], true)?;
    let etls: Vec<_> = b
        .files
        .iter()
        .filter(|f| f.kind == input::FileKind::Etl)
        .collect();
    let mut pool = etw::SchemaPool::default();
    for f in &etls {
        pool.collect(&f.content.bytes()?);
    }
    let mut set = std::collections::BTreeSet::new();
    for f in &etls {
        set.extend(etw::manifest_providers(&f.content.bytes()?, &pool));
    }
    Ok(set.into_iter().map(|g| g.to_string()).collect())
}
