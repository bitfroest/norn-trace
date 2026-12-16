//! norn-trace command line.

use clap::{Parser, Subcommand};
use norn_core::{analyze, codes, render, report, rules, timeline, update};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "norn-trace",
    version,
    about = "Offline-Analyse von Intune-/Windows-Endpoint-Diagnosen (IME-, CMTrace-, PSADT-, MSI-Logs, evtx, ETL, Registry, dsregcmd)",
    after_help = "Ohne Unterbefehl mit genau einem Pfad (z. B. ZIP auf die exe gezogen): wie `analyze <pfad>`, Bericht neben die Eingabe."
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Analysiert ZIP-Dateien, Ordner oder einzelne Logs und schreibt Berichte.
    Analyze {
        /// Eingaben: Intune-Diagnose-ZIP, MDMDiagReport-Ordner, einzelne Logs, .evtx, .cab
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Zielordner (Standard: neben der ersten Eingabe)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Formate, kommagetrennt: html,md,json
        #[arg(long, default_value = "html,md,json")]
        format: String,
        /// Personenbezogene Daten NICHT maskieren
        #[arg(long)]
        no_mask: bool,
        /// Nur den letzten Lauf (ab dem letzten IME-Start, sonst letzte 24 h)
        #[arg(long)]
        last_run: bool,
        /// Zusätzlicher Regelordner (*.yaml), gleiche ID ersetzt eingebaute Regel
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Zeitzone der Textlogs ohne Zeitzonenangabe, z. B. +01:00 (Standard: aus dem Paket geschätzt)
        #[arg(long)]
        tz: Option<String>,
        /// ETL-Dateien NICHT dekodieren (Standard: nativer ETL-Leser auf jeder Plattform)
        #[arg(long)]
        no_etl: bool,
        /// Ohne Wirkung (ETL ist seit 0.2.0 Standard), für alte Aufrufe
        #[arg(long, hide = true)]
        etl: bool,
        /// Entpacktes Paket in diesen (neuen oder leeren) Ordner schreiben und behalten
        #[arg(long, value_name = "DIR")]
        keep_extracted: Option<PathBuf>,
        /// Alle Logzeilen übernehmen (Standard: Info-Zeilen nur aus Kernquellen; max. 300000 je Datei)
        #[arg(long)]
        full: bool,
        /// Kurzfassung nicht auf der Konsole ausgeben
        #[arg(long, short)]
        quiet: bool,
    },
    /// Schlägt einen Fehlercode nach (0x87D1041C, -2016345060, 1603)
    Codes { code: String },
    /// Prüft eingebaute (und optional externe) Regeln gegen ihre Testfälle
    Rules {
        #[arg(long)]
        rules: Option<PathBuf>,
    },
    /// Aktualisiert norn-trace aus den GitHub-Releases (bitfroest/norn-trace)
    SelfUpdate {
        /// Nur prüfen, nichts ersetzen
        #[arg(long)]
        check: bool,
    },
    /// Zeigt die Version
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
        println!("norn-trace {}\n\nZiehen Sie ein Intune-Diagnose-ZIP (oder einen Log-Ordner) auf norn-trace-cli.exe.\nDer Bericht (HTML, Markdown, JSON) wird neben die Datei geschrieben.\n\nKommandozeile: norn-trace analyze <zip|ordner|datei...> [--out DIR]", norn_core::VERSION);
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
                    eprintln!("Fehler: --tz nicht lesbar (Beispiel: +01:00)");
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
        Cmd::Codes { code } => lookup(&code),
        Cmd::Rules { rules } => check_rules(rules.as_deref()),
        Cmd::SelfUpdate { check } => self_update(check),
        Cmd::Version => {
            let db = codes::db();
            println!(
                "norn-trace {} ({} Fehlercodes, {} Regeln eingebaut)",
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
        "analyze" | "codes" | "rules" | "self-update" | "version" | "help"
    )
}

fn drop_mode(path: PathBuf) -> ExitCode {
    println!(
        "norn-trace {}: analysiere {} …",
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
            eprintln!("Fehler: {e}");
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
        eprintln!("Fehler: {}: {e}", dir.display());
        return ExitCode::from(2);
    }
    let stem = format!("{}.norn-trace", base_name(first));
    let mut written = Vec::new();
    for f in format.split(',').map(|s| s.trim().to_ascii_lowercase()) {
        let (ext, body) = match f.as_str() {
            "html" => ("html", render::html(&rep)),
            "md" | "markdown" => ("md", render::markdown(&rep)),
            "json" => ("json", report::to_json(&rep)),
            "" => continue,
            other => {
                eprintln!("Fehler: unbekanntes Format {other}");
                return ExitCode::from(2);
            }
        };
        let p = dir.join(format!("{stem}.{ext}"));
        if let Err(e) = std::fs::write(&p, body) {
            eprintln!("Fehler: {}: {e}", p.display());
            return ExitCode::from(2);
        }
        written.push(p);
    }
    if !quiet {
        let s = &rep.summary;
        println!("{}", s.verdict);
        println!(
            "Blocker {} · Warnungen {} · Kontext {} · Rauschen {} · Abläufe {} (fehlerhaft {}) · Lücken {} · {} Einträge aus {} Dateien in {} ms",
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
        }
        if !mask {
            println!("ACHTUNG: Bericht ist NICHT maskiert.");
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

fn lookup(s: &str) -> ExitCode {
    let Some(code) = codes::parse_code(s) else {
        eprintln!("Fehler: «{s}» ist kein Code (Beispiele: 0x87D1041C, -2016345060, 1603)");
        return ExitCode::from(2);
    };
    let db = codes::db();
    let l = db.lookup(code);
    println!(
        "0x{:08X} = {} (vorzeichenbehaftet {})",
        code, code, code as i32
    );
    if l.entries.is_empty() {
        println!("Nicht in der Datenbank.");
    }
    for e in &l.entries {
        println!(
            "\n{} {}\n  {}\n  Quelle: {}",
            if e.name.is_empty() { "-" } else { &e.name },
            format_args!("[{}]", e.category),
            e.text,
            db.source_url(&e.source)
        );
    }
    if let Some(h) = l.hresult {
        println!(
            "\nHRESULT-Zerlegung: Fehler, Facility {} ({}), Code 0x{:04X} ({}){}",
            h.facility,
            h.facility_name.as_deref().unwrap_or("unbekannt"),
            h.code,
            h.code,
            if h.customer {
                ", Kundenbit gesetzt"
            } else {
                ""
            }
        );
    }
    ExitCode::SUCCESS
}

fn check_rules(dir: Option<&Path>) -> ExitCode {
    match rules::load(dir) {
        Ok(r) => {
            let fails = rules::self_test(&r);
            println!(
                "{} Regeln geladen ({} Detektoren).",
                r.len(),
                r.iter().filter(|x| x.is_detector()).count()
            );
            if fails.is_empty() {
                println!("Alle Testfälle bestanden.");
                ExitCode::SUCCESS
            } else {
                for f in &fails {
                    println!("FEHLER: {f}");
                }
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("Fehler: {e}");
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
        "Installiert: {} · Neuestes Release: {}",
        norn_core::VERSION,
        av.tag
    );
    if !av.newer {
        println!("Bereits aktuell.");
        return ExitCode::SUCCESS;
    }
    if check_only {
        println!("Update verfügbar: norn-trace self-update");
        return ExitCode::SUCCESS;
    }
    match update::apply(&av) {
        Ok(t) => {
            println!("Aktualisiert auf {t} (Prüfsumme geprüft).");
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
        println!("\nTaste Enter drücken zum Schliessen …");
        let mut s = String::new();
        let _ = std::io::stdin().read_line(&mut s);
    }
}
