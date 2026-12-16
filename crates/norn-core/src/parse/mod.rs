//! Format detection and dispatch.

pub mod cmtrace;
pub mod dsreg;
pub mod etl;
pub mod evtx;
pub mod plain;
pub mod reg;

use crate::input::{BundleFile, FileKind};
use crate::model::{Event, Level};
use regex::Regex;
use std::sync::OnceLock;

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
    pub events: Vec<Event>,
    pub kind: String,
    pub note: String,
    pub dsreg: Option<dsreg::DsregState>,
    pub reg: Vec<reg::RegValue>,
    pub inventory: Vec<(String, String)>,
    pub error: Option<String>,
    /// Events dropped by the keep filter.
    pub filtered: usize,
}

fn re_rot() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"-\d{8}-\d{6}$").unwrap())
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
            let s = re_prefix().replace(&s, "").to_string();
            format!("evtx:{}", s.trim_end_matches(" events"))
        }
        FileKind::Reg => "registry".into(),
        FileKind::ResultsXml => "results".into(),
        FileKind::Etl => {
            let parent = lower.rsplit('/').nth(1).unwrap_or("");
            format!("etl:{}", re_prefix().replace(parent, ""))
        }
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
            let stem = base.rsplit_once('.').map(|x| x.0).unwrap_or(&base);
            re_rot().replace(stem, "").to_string()
        }
    }
}

pub fn keep_all(source: &str) -> bool {
    KEEP_ALL.contains(&source) || source.starts_with("evtx:")
}

/// Parse one bundle file.
/// Upper bound of lines kept per file when every line is kept (`full`).
pub const FULL_CAP: usize = 300_000;

pub fn parse_file(f: &BundleFile, etl: bool, full: bool) -> Parsed {
    let source = source_name(&f.path, f.kind);
    let mut p = Parsed::default();
    let t0 = std::time::Instant::now();
    parse_inner(f, etl, full, source, &mut p);
    if std::env::var_os("NORN_TRACE_TIMING").is_some() && t0.elapsed().as_millis() > 300 {
        eprintln!("[timing]   {} ms {}", t0.elapsed().as_millis(), f.path);
    }
    p
}

fn parse_inner(f: &BundleFile, etl: bool, full: bool, source: String, p: &mut Parsed) {
    match f.kind {
        FileKind::Evtx => {
            p.kind = "evtx".into();
            match evtx::parse(f.data.clone(), &source, &f.path) {
                Ok(r) => {
                    p.note = format!(
                        "{} Einträge gelesen, {} übernommen",
                        r.total,
                        r.events.len()
                    );
                    if r.errors > 0 {
                        p.note.push_str(&format!(", {} beschädigt", r.errors));
                    }
                    p.events = r.events;
                }
                Err(e) => p.error = Some(format!("evtx nicht lesbar: {e}")),
            }
        }
        FileKind::Reg => {
            p.kind = "reg".into();
            let text = crate::text::decode(&f.data);
            p.reg = reg::parse(&text);
            p.note = format!("{} Werte", p.reg.len());
        }
        FileKind::ResultsXml => {
            p.kind = "results.xml".into();
            let text = crate::text::decode(&f.data);
            p.inventory = parse_results_xml(&text);
            p.note = format!("{} Sammelpunkte", p.inventory.len());
        }
        FileKind::Etl => {
            p.kind = "etl".into();
            if !etl {
                p.error = Some(if etl::platform_supported() {
                    "ETL nicht dekodiert (Option --etl nicht gesetzt)".into()
                } else {
                    "ETL (ETW-Binärformat) wird nur unter Windows mit --etl über tracerpt.exe dekodiert".into()
                });
            } else {
                match etl::decode(&f.data, &source, &f.path) {
                    Ok(ev) => {
                        p.note = format!("über tracerpt.exe dekodiert, {} Einträge", ev.len());
                        p.events = ev;
                    }
                    Err(e) => p.error = Some(e),
                }
            }
        }
        FileKind::Log => {
            let text = crate::text::decode(&f.data);
            if source == "dsregcmd" || dsreg::looks_like(&text) {
                p.kind = "dsregcmd".into();
                p.dsreg = Some(dsreg::parse(&text));
                p.note = "dsregcmd /status".into();
                return;
            }
            let src = if plain::is_msi_log(&text) {
                "msi".to_string()
            } else {
                source
            };
            if cmtrace::looks_like(&text) {
                p.kind = "cmtrace".into();
                p.events = cmtrace::parse(&text, &src, &f.path, src == "psadt");
            } else {
                p.kind = if src == "msi" {
                    "msi".into()
                } else {
                    "text".into()
                };
                p.events = plain::parse(&text, &src, &f.path);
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
            } else if !keep_all(&src) {
                let before = p.events.len();
                p.events.retain(|e| e.level >= Level::Warning);
                p.filtered = before - p.events.len();
            }
            p.note = format!("{} Einträge", p.events.len());
            if p.filtered > 0 && full {
                p.note.push_str(&format!(
                    " (auf {FULL_CAP} Zeilen begrenzt, {} ausgelassen)",
                    p.filtered
                ));
            } else if p.filtered > 0 {
                p.note.push_str(&format!(
                    " (nur {} übernommen, {} Info-Zeilen ausgelassen)",
                    if src == "msi" {
                        "Kernzeilen, Warnungen/Fehler und Kontext vor «Return value 3»"
                    } else {
                        "Warnungen/Fehler"
                    },
                    p.filtered
                ));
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

    #[test]
    fn results_xml() {
        let x = r#"<Collection HRESULT="0"><ID>x</ID><RegistryKey HRESULT="0">HKLM\Software\Contoso</RegistryKey><Command HRESULT="0">%windir%\system32\ipconfig.exe /all</Command></Collection>"#;
        let v = parse_results_xml(x);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1].0, "Command");
    }
}
