//! Format detection and dispatch.

pub mod cmtrace;
pub mod dsreg;
pub mod etl;
pub mod evtx;
pub mod msidate;
pub mod plain;
pub mod reg;

use crate::input::{BundleFile, FileKind};
use crate::model::{Event, Level};
use regex::Regex;
use std::sync::{Arc, OnceLock};

/// Sources whose every line is kept; for all others only warnings/errors are kept.
pub const KEEP_ALL: &[&str] = &[
    "intunemanagementextension",
    "appworkload",
    "agentexecutor",
    "appactionprocessor",
    "healthscripts",
    "psadt",
    "evtx",
    "registry",
    "dsregcmd",
];

#[derive(Debug, Default)]
pub struct Parsed {
    /// Settings of the device that can answer a step ([`crate::advice`]).
    pub settings: crate::advice::facts::Noted,
    pub events: Vec<Event>,
    pub kind: String,
    pub note: String,
    pub dsreg: Option<dsreg::DsregState>,
    pub reg: Vec<reg::RegValue>,
    pub inventory: Vec<(String, String)>,
    pub error: Option<String>,
    /// Parts of an event log that could not be read: single records and
    /// whole blocks, each counted once.
    pub corrupt: usize,
    /// Oldest and newest record of an event log, also of those not kept.
    pub span: Option<(chrono::DateTime<chrono::Utc>, chrono::DateTime<chrono::Utc>)>,
    /// Bytes of a text file that are no text in any encoding tried.
    pub undecoded: usize,
    /// Bytes read, where that is another number than when the package was
    /// listed: the file waited on disk and was changed there.
    pub resized: Option<u64>,
    /// The file ends in the middle of an entry.
    pub cut: Option<crate::certainty::CutEnd>,
    /// Events dropped by the keep filter.
    pub filtered: usize,
    /// Decoding status for binary formats (ETL): decoded / partial / WPP gap.
    pub status: Option<String>,
    /// ETL statistics.
    pub etl: Option<crate::etw::FileStats>,
    /// Key facts for the coordinates bar (host name, OS, ...).
    pub facts: Vec<crate::coords::Fact>,
    /// App deployment state (registry exports).
    pub apps: Vec<crate::state::AppState>,
    /// OS/patch facts.
    pub os: Vec<crate::state::OsFact>,
    /// Secrets replaced in the text of this file, per kind.
    pub secrets: crate::secrets::Hits,
    /// What rules of the kind `together` need of an event log.
    pub signs: crate::together::Signs,
}

impl Parsed {
    /// The file held an entry, also one that is not kept, or a state the rules
    /// read. The list of what was collected and a report file are none.
    pub fn says_something(&self) -> bool {
        !self.events.is_empty()
            || self.filtered > 0
            || self.span.is_some()
            || self.dsreg.is_some()
            || !(self.reg.is_empty() && self.apps.is_empty() && self.os.is_empty())
    }

    /// Why a file that was opened says nothing, where that is known.
    pub fn why_nothing(&self) -> Option<String> {
        if self.says_something() {
            return None;
        }
        let undecoded = self.etl.as_ref().filter(|s| s.events() > 0);
        (self.error.clone())
            .or_else(|| undecoded.map(|s| format!("its {} events cannot be decoded", s.events())))
            .or_else(|| (self.corrupt > 0).then(|| "the event log is damaged".into()))
            .or_else(|| (self.undecoded > 0).then(|| "it is no text".into()))
            .or_else(|| {
                // one that grew is no reason to say nothing
                (self.resized == Some(0)).then(|| "it was cut short while the analysis ran".into())
            })
    }
}

fn etl_note(r: &etl::EtlResult) -> String {
    use crate::etw::Kind;
    if r.method == "tracerpt" {
        return format!("decoded via tracerpt.exe, {} entries", r.events.len());
    }
    let s = &r.stats;
    let mut parts = Vec::new();
    for (k, label) in [
        (Kind::TraceLogging, "TraceLogging"),
        (Kind::ManifestEmbedded, "manifest (schema in package)"),
        (Kind::ManifestTemplate, "manifest (built-in template)"),
        (Kind::ManifestRaw, "manifest without schema (raw fields)"),
        (Kind::Wpp, "WPP (not decodable)"),
        (Kind::Classic, "MOF (not decodable)"),
    ] {
        let n = s.count(k);
        if n > 0 {
            parts.push(format!("{label} {n}"));
        }
    }
    let mut note = format!(
        "native: {} events ({}), {} kept",
        s.events(),
        if parts.is_empty() {
            "none".to_string()
        } else {
            parts.join(", ")
        },
        r.events.len()
    );
    if s.incomplete > 0 {
        note.push_str(&format!(", {} only partially decoded", s.incomplete));
    }
    if s.compressed_buffers > 0 {
        note.push_str(&format!(
            ", {} compressed buffers unreadable",
            s.compressed_buffers
        ));
    }
    if s.header.events_lost > 0 || s.header.buffers_lost > 0 {
        note.push_str(&format!(
            ", lost during recording: {} events, {} buffers",
            s.header.events_lost, s.header.buffers_lost
        ));
    }
    note
}

fn re_rot() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"-\d{8}-\d{6}$").unwrap())
}
/// "name~2": the copy a collector counts when the name is taken.
fn re_copy() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"~\d+$").unwrap())
}
fn re_prefix() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)^\(\d+\) (?:Events |Command |RegistryKey |FoldersFiles )?").unwrap()
    })
}

/// Logical source name for a bundle path.
pub fn source_name(path: &str, kind: FileKind) -> String {
    let lower = path.to_ascii_lowercase();
    let base = lower.rsplit('/').next().unwrap_or(&lower).to_string();
    if lower.contains("psappdeploytoolkit") {
        return "psadt".into();
    }
    if lower.contains("dsregcmd") {
        return "dsregcmd".into();
    }
    match kind {
        FileKind::Evtx => {
            let s = base.trim_end_matches(".evtx").replace("%4", "/");
            let s = re_copy().replace(&s, "");
            let s = re_prefix().replace(&s, "").to_string();
            format!("evtx:{}", s.trim_end_matches(" events"))
        }
        FileKind::Reg => "registry".into(),
        FileKind::ResultsXml => "results".into(),
        FileKind::Data => "data".into(),
        FileKind::Etl => format!("etl:{}", etl_source(&lower)),
        FileKind::Log => {
            if lower.contains("/(") && lower.contains(") command ")
                || lower.starts_with("(") && lower.contains(") command ")
            {
                let first = path
                    .split('/')
                    .find(|p| p.contains(") Command "))
                    .unwrap_or(&base);
                return format!(
                    "cmd:{}",
                    re_prefix()
                        .replace(first, "")
                        .trim_end_matches(" output.log")
                        .to_ascii_lowercase()
                );
            }
            let base = crate::input::unrotated(&base);
            let stem = base.rsplit_once('.').map(|x| x.0).unwrap_or(base);
            let stem = re_copy().replace(stem, "");
            re_rot().replace(&stem, "").to_string()
        }
    }
}

/// Logical name of an ETL trace: file stem without rotation numbers, dates or
/// GUIDs ("windowsupdate", "updatesessionorchestration",
/// "diagnosticlogcsp_collector_autopilot"); the folder name if nothing is left.
fn etl_source(lower: &str) -> String {
    static R: OnceLock<Regex> = OnceLock::new();
    let tail = R.get_or_init(|| Regex::new(r"[._-](\d|[0-9a-f]{8}-[0-9a-f]{4}-).*$").unwrap());
    let base = lower.rsplit('/').next().unwrap_or(lower);
    // "name.etl" or a rotated "name.etl.003"
    let stem = match base.rsplit_once(".etl.") {
        Some((s, n)) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => s,
        _ => base.trim_end_matches(".etl"),
    };
    let cut = tail.replace(stem, "").to_string();
    let guid_like = cut.len() >= 8 && cut.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
    if cut.is_empty() || guid_like {
        let parent = lower.rsplit('/').nth(1).unwrap_or("");
        return re_prefix().replace(parent, "").to_string();
    }
    cut
}

pub fn keep_all(source: &str) -> bool {
    KEEP_ALL.contains(&source) || source.starts_with("evtx:")
}

/// Parse one bundle file.
/// Upper bound of lines kept per file when every line is kept (`full`).
pub const FULL_CAP: usize = 300_000;

/// Settings shared by all files of one run.
pub struct Ctx<'a> {
    pub etl: bool,
    pub full: bool,
    /// Schemas embedded in the ETL files of the bundle.
    pub pool: &'a crate::etw::SchemaPool,
    /// Rules that ask for more than the entries hold, see [`crate::together`].
    pub rules: &'a [crate::rules::Rule],
}

/// The result of a file that was on disk and could not be read when it was its
/// turn: a gap of the report, and why the file says nothing.
pub fn unread(f: &BundleFile, why: String) -> Parsed {
    Parsed {
        kind: crate::input::kind_label(Some(f.kind)).into(),
        note: "not analysed".into(),
        status: Some("unreadable".into()),
        error: Some(why),
        ..Default::default()
    }
}

/// `data`: the bytes of the file. A text file gives them back once it is
/// decoded: the text, the text without secrets and the events come on top.
pub fn parse_file(f: &BundleFile, data: Arc<Vec<u8>>, ctx: &Ctx) -> Parsed {
    let source = source_name(&f.path, f.kind);
    let mut p = Parsed::default();
    let t0 = std::time::Instant::now();
    parse_inner(f, data, ctx, source, &mut p);
    if std::env::var_os("NORN_TRACE_TIMING").is_some() && t0.elapsed().as_millis() > 300 {
        eprintln!("[timing]   {} ms {}", t0.elapsed().as_millis(), f.path);
    }
    p
}

fn parse_inner(f: &BundleFile, data: Arc<Vec<u8>>, ctx: &Ctx, source: String, p: &mut Parsed) {
    let full = ctx.full;
    match f.kind {
        FileKind::Evtx => {
            p.kind = "evtx".into();
            p.cut = crate::certainty::cut_event_log(&data);
            match evtx::parse(&data, &source, &f.path) {
                Ok(r) => {
                    p.note = format!("{} entries read, {} kept", r.total, r.events.len());
                    p.span = r.span;
                    if r.errors > 0 {
                        p.note.push_str(&format!(", {} corrupt", r.errors));
                        p.corrupt = r.errors;
                    }
                    p.signs = crate::together::read(&data, &source, &r.events, ctx.rules);
                    p.events = r.events;
                    p.secrets = r.secrets;
                    p.facts.extend(r.computer.and_then(|c| {
                        crate::coords::Fact::new("host", 3, &c, crate::coords::SRC_EVTX)
                    }));
                }
                Err(e) => p.error = Some(format!("evtx unreadable: {e}")),
            }
        }
        FileKind::Reg => {
            p.kind = "reg".into();
            let text = clean_text(data, p);
            p.reg = reg::parse_counted(&text, &mut p.secrets);
            p.note = format!("{} values", p.reg.len());
            p.apps = crate::state::apps_from_reg(&p.reg, &f.path);
            p.os = crate::state::os_from_reg(&p.reg, &f.path);
        }
        FileKind::Data => {
            p.kind = "data".into();
            let text = clean_text(data, p);
            p.os = crate::state::os_from_text(&text, &f.path);
            p.note = "report file (no events; searchable)".into();
        }
        FileKind::ResultsXml => {
            p.kind = "results.xml".into();
            let text = clean_text(data, p);
            p.inventory = parse_results_xml(&text);
            p.note = format!("{} collection items", p.inventory.len());
        }
        FileKind::Etl => {
            p.kind = "etl".into();
            if !ctx.etl {
                p.error = Some("ETL not decoded (option --no-etl set)".into());
            } else {
                match etl::decode(&data, ctx.pool, &source, &f.path, full, FULL_CAP) {
                    Ok(r) => {
                        p.filtered = r.filtered;
                        p.note = etl_note(&r);
                        p.status = Some(if r.method == "tracerpt" {
                            "decoded (tracerpt)".into()
                        } else {
                            r.stats.status().into()
                        });
                        let lost = (r.stats.header.events_lost, r.stats.header.buffers_lost);
                        let last = r.stats.last;
                        p.etl = Some(r.stats);
                        p.events = r.events;
                        p.secrets = r.secrets;
                        if lost.0 > 0 || lost.1 > 0 {
                            let mut ev = Event::new(
                                &source,
                                &f.path,
                                0,
                                format!(
                                    "[ETL] Session: lost during recording: {} events, {} buffers",
                                    lost.0, lost.1
                                ),
                            );
                            if let Some(t) = last.and_then(crate::etw::filetime_utc) {
                                ev.utc = Some(t);
                                ev.local = Some(t.naive_utc());
                                ev.offset_min = Some(0);
                                ev.tz = crate::model::TzBasis::Explicit;
                            }
                            ev.level = Level::Warning;
                            ev.component = "ETW".into();
                            p.events.push(ev);
                        }
                    }
                    Err(e) => {
                        p.status = Some("unreadable".into());
                        p.error = Some(e);
                    }
                }
            }
        }
        FileKind::Log => {
            // the whole file at once: a value may stand in the line below its name
            let (raw, undecoded) = crate::text::decode_counted(&data);
            drop(data);
            p.undecoded = undecoded;
            let (text, hits) = crate::secrets::mask_text(&raw);
            let secret = !hits.is_empty();
            p.secrets = hits;
            if source == "dsregcmd" || dsreg::looks_like(&text) {
                p.kind = "dsregcmd".into();
                p.dsreg = Some(dsreg::parse(&text));
                p.note = "dsregcmd /status".into();
                return;
            }
            if crate::coords::looks_like_msinfo(&f.path, &text) {
                p.facts = crate::coords::from_msinfo(&text);
            }
            p.settings = crate::advice::facts::winhttp(&f.path, &text);
            let src = if plain::is_msi_log(&text) {
                "msi".to_string()
            } else {
                source
            };
            let records = cmtrace::looks_like(&text);
            p.cut = crate::certainty::cut_text(&raw, records);
            if records {
                p.kind = "cmtrace".into();
                p.events = cmtrace::parse(&text, &src, &f.path, src == "psadt");
                if secret {
                    let raw = cmtrace::parse(&raw, &src, &f.path, src == "psadt");
                    keep_original(&mut p.events, raw);
                }
            } else {
                p.kind = if src == "msi" {
                    "msi".into()
                } else {
                    "text".into()
                };
                p.events = plain::parse(&text, &src, &f.path);
                if secret {
                    keep_original(&mut p.events, plain::parse(&raw, &src, &f.path));
                }
            }
            if full {
                if p.events.len() > FULL_CAP {
                    p.filtered = p.events.len() - FULL_CAP;
                    p.events.truncate(FULL_CAP);
                }
            } else if src == "msi" {
                let before = p.events.len();
                p.events = plain::msi_keep(std::mem::take(&mut p.events));
                p.filtered = before - p.events.len();
            } else if !keep_all(&src) && !crate::pmpc::is_pmpc_path(&f.path) {
                let before = p.events.len();
                p.events.retain(|e| e.level >= Level::Warning);
                p.filtered = before - p.events.len();
            }
            p.note = format!("{} entries", p.events.len());
            if p.filtered > 0 && full {
                p.note.push_str(&format!(
                    " (capped at {FULL_CAP} lines, {} omitted)",
                    p.filtered
                ));
            } else if p.filtered > 0 {
                p.note.push_str(&format!(
                    " (only {} kept, {} info lines omitted)",
                    if src == "msi" {
                        "key lines, warnings/errors and context before \"Return value 3\""
                    } else {
                        "warnings/errors"
                    },
                    p.filtered
                ));
            }
        }
    }
}

/// Text of a file without its secrets; what was replaced is counted in `p`.
fn clean_text(data: Arc<Vec<u8>>, p: &mut Parsed) -> String {
    let (raw, undecoded) = crate::text::decode_counted(&data);
    drop(data);
    p.undecoded = undecoded;
    let (text, hits) = crate::secrets::clean_text(raw);
    p.secrets = hits;
    text
}

/// Give the events of a cleaned text their original message (for Mask off).
/// `raw`: the events of the text before; both have the same line numbers. An
/// event without a counterpart keeps the clean text alone.
fn keep_original(events: &mut [Event], raw: Vec<Event>) {
    let mut raw = raw.into_iter().peekable();
    for e in events {
        while raw.next_if(|r| r.line < e.line).is_some() {}
        if let Some(r) = raw.next_if(|r| r.line == e.line) {
            if r.message != e.message {
                e.original = Some(r.message);
            }
        }
    }
}

/// results.xml of Intune "Collect diagnostics": (type, target) per collected item.
pub fn parse_results_xml(text: &str) -> Vec<(String, String)> {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| {
        Regex::new(r#"<(RegistryKey|Command|Events|FoldersFiles)\b[^>]*>([^<]*)</"#).unwrap()
    });
    re.captures_iter(text)
        .map(|c| (c[1].to_string(), c[2].trim().trim_matches('"').to_string()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An event log whose records are all unremarkable was read: its time span
    /// is all that is left of it. The same goes for the state of dsregcmd (#129).
    #[test]
    fn a_file_without_a_kept_entry_was_read() {
        let t = chrono::DateTime::<chrono::Utc>::UNIX_EPOCH;
        let quiet = Parsed {
            span: Some((t, t)),
            ..Default::default()
        };
        assert!(quiet.says_something());
        assert_eq!(quiet.why_nothing(), None);
        let state = Parsed {
            dsreg: Some(Default::default()),
            ..Default::default()
        };
        assert!(state.says_something());
        assert!(!Parsed::default().says_something());
        let damaged = Parsed {
            corrupt: 2,
            ..Default::default()
        };
        assert_eq!(
            damaged.why_nothing().as_deref(),
            Some("the event log is damaged")
        );
    }

    /// Mask off shows the line of the package for each entry, also when the
    /// clean text has fewer entries: a key takes the lines between its head
    /// and its end, and they are entries of their own in the text before.
    #[test]
    fn an_entry_keeps_its_own_original() {
        let (p, l) = ("password", "-----");
        let body = "q8Zr2LmX0vTn5KcWb7Yp".repeat(3);
        let lines = [
            format!("2026-12-20 10:00:00 Error first {l}BEGIN PRIVATE KEY{l}"),
            format!("2026-12-20 10:00:01 {body}"),
            format!("2026-12-20 10:00:02 {body} {l}END PRIVATE KEY{l} second"),
            format!("2026-12-20 10:00:03 Error third {p}=Zk7vQ2pLm9"),
            "2026-12-20 10:00:04 Error fourth".to_string(),
        ];
        let text = lines.join("\r\n");
        let f = BundleFile {
            path: "Logs/x/tool.log".into(),
            kind: FileKind::Log,
            size: text.len() as u64,
            content: Default::default(),
        };
        let pool = crate::etw::SchemaPool::default();
        let ctx = Ctx {
            etl: false,
            full: true,
            pool: &pool,
            rules: &[],
        };
        let p = parse_file(&f, Arc::new(text.into_bytes()), &ctx);
        let at = |line: usize| p.events.iter().find(|e| e.line == line).unwrap();
        let first = at(1).text(true);
        assert!(first.contains("<redacted:private-key>"), "{first}");
        assert!(p.events.iter().all(|e| !e.text(true).contains("q8Zr2L")));
        assert_eq!(at(1).text(false), lines[0]);
        let third = "2026-12-20 10:00:03 Error third password=<redacted:password>";
        assert_eq!(at(4).text(true), third);
        assert_eq!(at(4).text(false), lines[3]);
        assert_eq!(at(5).text(false), lines[4]);
    }

    /// A log that goes on in another encoding gives the entries of both parts (#7).
    #[test]
    fn a_cmtrace_log_in_two_encodings() {
        let part = |from: usize| -> String {
            let record = |i| {
                format!("<![LOG[entry {i}]LOG]!><time=\"10:00:0{i}.000+000\" date=\"12-18-2026\" component=\"X\" context=\"\" type=\"1\" thread=\"1\" file=\"\">\r\n")
            };
            (from..from + 4).map(record).collect()
        };
        let wide = |s: String| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let pool = crate::etw::SchemaPool::default();
        let ctx = Ctx {
            etl: false,
            full: true,
            pool: &pool,
            rules: &[],
        };
        for data in [
            [vec![0xFF, 0xFE], wide(part(0)), part(4).into_bytes()].concat(),
            [part(0).into_bytes(), wide(part(4))].concat(),
        ] {
            let f = BundleFile {
                path: "Logs/x/tool.log".into(),
                kind: FileKind::Log,
                size: data.len() as u64,
                content: Default::default(),
            };
            let p = parse_file(&f, Arc::new(data), &ctx);
            assert_eq!(p.kind, "cmtrace");
            let found: Vec<&str> = p.events.iter().map(|e| e.message.as_str()).collect();
            let want: Vec<String> = (0..8).map(|i| format!("entry {i}")).collect();
            assert_eq!(found, want);
            assert_eq!(p.undecoded, 0);
        }
    }

    #[test]
    fn source_names() {
        assert_eq!(source_name("x.zip/(64) FoldersFiles ProgramData_Microsoft_IntuneManagementExtension_Logs/agentexecutor-20261116-070028.log", FileKind::Log), "agentexecutor");
        assert_eq!(source_name("AppWorkload.log", FileKind::Log), "appworkload");
        assert_eq!(
            source_name("x/(45) Events Application Events.evtx", FileKind::Evtx),
            "evtx:application"
        );
        assert_eq!(
            source_name("m.cab/Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx", FileKind::Evtx),
            "evtx:microsoft-windows-devicemanagement-enterprise-diagnostics-provider/admin"
        );
        assert_eq!(
            source_name(
                "x/(31) Command windir_system32_Dsregcmd_exe_status output.log",
                FileKind::Log
            ),
            "dsregcmd"
        );
        assert_eq!(
            source_name(
                "x/Contoso_Tool_1.0_x64_MUI_01_PSAppDeployToolkit_Install.log",
                FileKind::Log
            ),
            "psadt"
        );
        assert_eq!(
            source_name(
                "x/(32) Command windir_system32_ipconfig_exe_all output.log",
                FileKind::Log
            ),
            "cmd:windir_system32_ipconfig_exe_all"
        );
    }

    /// A collector that finds a name taken writes "name~2.log": still the same source.
    #[test]
    fn a_counted_copy_keeps_its_source_name() {
        let n = |p: &str| source_name(p, FileKind::Log);
        assert_eq!(
            n("Logs/IME/IntuneManagementExtension~2.log"),
            "intunemanagementextension"
        );
        assert_eq!(
            n("Logs/IME/AgentExecutor-20261116-070028~3.log"),
            "agentexecutor"
        );
        assert_eq!(
            source_name("EventLogs/System~2.evtx", FileKind::Evtx),
            "evtx:system"
        );
        // rotated and renamed logs (#9)
        for l in [
            "IntuneManagementExtension.log.1",
            "IntuneManagementExtension~2.log.old",
        ] {
            assert_eq!(n(&format!("Logs/IME/{l}")), "intunemanagementextension");
        }
        // only a number at the very end counts
        assert_eq!(n("Logs/x/setup~beta.log"), "setup~beta");
        assert_eq!(n("Logs/x/PROGRA~1.log"), "progra");
    }

    #[test]
    fn etl_source_names() {
        let n = |p: &str| source_name(p, FileKind::Etl);
        assert_eq!(n("x.zip/(82) FoldersFiles windir_logs_WindowsUpdate/WindowsUpdate.20260101.000000.001.1.etl"), "etl:windowsupdate");
        assert_eq!(n("x/(67) FoldersFiles programdata_usoshared_logs_System/UpdateSessionOrchestration.00000000-1111-2222-3333-444444444444.4.etl"), "etl:updatesessionorchestration");
        assert_eq!(
            n("m.cab/DiagnosticLogCSP_Collector_Autopilot_2026_1_2_3_4_5.etl"),
            "etl:diagnosticlogcsp_collector_autopilot"
        );
        assert_eq!(
            n("x/(85) FoldersFiles some_Folder/00000000-1111-2222-3333-444444444444.etl"),
            "etl:some_folder"
        );
        assert_eq!(
            n("a.cab/CloudExperienceHostOobe.etl.003"),
            "etl:cloudexperiencehostoobe"
        );
    }

    #[test]
    fn results_xml() {
        let x = r#"<Collection HRESULT="0"><ID>x</ID><RegistryKey HRESULT="0">HKLM\Software\Contoso</RegistryKey><Command HRESULT="0">%windir%\system32\ipconfig.exe /all</Command></Collection>"#;
        let v = parse_results_xml(x);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].0, "Command");
    }
}
