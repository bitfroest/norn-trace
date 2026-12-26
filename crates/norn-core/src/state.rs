//! Device state taken from the package (not from log lines): app deployment
//! state of the MDM/IME registry, OS and patch level, KB numbers.
//!
//! Generic on purpose: every app and every status value is listed, nothing is
//! filtered by a known problem (see docs/DESIGN.md).

use crate::model::Event;
use crate::parse::reg::RegValue;
use regex::Regex;
use serde::Serialize;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// One app of the deployment state.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct AppState {
    /// "MSI (EnterpriseDesktopAppManagement)" | "Win32 (IME)"
    pub kind: &'static str,
    /// ProductCode (MSI) or app ID (Win32).
    pub id: String,
    /// Product name if the package names it (MsiInstaller events).
    pub name: String,
    pub version: String,
    pub status: Option<i64>,
    pub status_text: String,
    pub last_error: Option<u32>,
    /// Name and text of the error code (code table).
    pub last_error_text: String,
    /// CreationTime (UTC) of the MSI job.
    pub created: String,
    /// File name of the download URL (e.g. the .msi).
    pub package: String,
    /// Registry key (path inside the dump).
    pub key: String,
    pub file: String,
    /// Line of the value in it, 0 if not known.
    #[serde(skip)]
    pub line: usize,
    /// The device it is stored on ([`crate::devices`]).
    #[serde(skip)]
    pub device: u32,
    /// Its name; "" with one device in the input. Filled by the report.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
    /// Who the state belongs to: "device" or "user <id>" (IME), "" if unknown.
    pub context: String,
    /// Outcome in the app log with its time, "" if the log does not name the app.
    pub log_state: String,
    /// The attempt in the log this state reports ("2 of 3"), "" if none fits.
    pub attempt: String,
}

impl AppState {
    /// The registry holds an error or a failed enforcement for the app.
    pub fn failed(&self) -> bool {
        self.last_error.is_some_and(|e| e != 0) || self.status == Some(60)
    }
}

/// One OS/patch fact.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct OsFact {
    pub label: String,
    pub value: String,
    pub source: String,
}

/// EnterpriseDesktopAppManagement CSP, MSI/{ProductID}/Status (Microsoft Learn).
pub fn edam_status_text(v: i64) -> &'static str {
    match v {
        10 => "Initialized",
        20 => "Download In Progress",
        25 => "Pending Download Retry",
        30 => "Download Failed",
        40 => "Download Completed",
        48 => "Pending User Session",
        50 => "Enforcement In Progress",
        55 => "Pending Enforcement Retry",
        60 => "Enforcement Failed",
        70 => "Enforcement Completed",
        _ => "",
    }
}

pub const EDAM_STATUS_REF: &str =
    "https://learn.microsoft.com/en-us/windows/client-management/mdm/enterprisedesktopappmanagement-csp";

fn code_text(code: u32) -> String {
    // the general meaning, as everywhere in the report
    match crate::codes::db().lookup(code).entries.is_empty() {
        true => String::new(),
        false => crate::codes::db()
            .explain(code)
            .first()
            .map(|c| format!("{}: {}", c.name, c.text))
            .unwrap_or_default(),
    }
}

fn filetime_utc(v: &str) -> String {
    let Ok(ft) = v.trim().parse::<u64>() else {
        return String::new();
    };
    if ft == 0 {
        return String::new();
    }
    let secs = (ft / 10_000_000) as i64 - 11_644_473_600;
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|t| t.format("%Y-%m-%d %H:%M:%S UTC").to_string())
        .unwrap_or_default()
}

fn num(v: &str) -> Option<i64> {
    let v = v.trim();
    v.strip_prefix("0x")
        .map(|h| i64::from_str_radix(h, 16).ok())
        .unwrap_or_else(|| v.parse().ok())
}

/// Apps of the MDM (EnterpriseDesktopAppManagement) and IME (Win32Apps)
/// registry in a registry export.
pub fn apps_from_reg(vals: &[RegValue], file: &str) -> Vec<AppState> {
    static MSI: OnceLock<Regex> = OnceLock::new();
    static W32: OnceLock<Regex> = OnceLock::new();
    static ENF: OnceLock<Regex> = OnceLock::new();
    let msi = MSI.get_or_init(|| {
        Regex::new(r"(?i)\\EnterpriseDesktopAppManagement\\[^\\]+\\MSI\\([^\\]+)$").unwrap()
    });
    let w32 = W32.get_or_init(|| {
        Regex::new(r"(?i)\\Win32Apps\\([^\\]+)\\([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})_(\d+)\\EnforcementStateMessage$").unwrap()
    });
    let enf = ENF.get_or_init(|| {
        Regex::new(r#"(?i)"EnforcementState"\s*:\s*(-?\d+).*?"ErrorCode"\s*:\s*(null|-?\d+)"#)
            .unwrap()
    });
    let mut by_key: BTreeMap<&str, Vec<&RegValue>> = BTreeMap::new();
    for v in vals {
        by_key.entry(v.key.as_str()).or_default().push(v);
    }
    let mut out = Vec::new();
    for (key, vs) in by_key {
        let get = |n: &str| {
            vs.iter()
                .find(|v| v.name.eq_ignore_ascii_case(n))
                .map(|v| v.value.clone())
                .unwrap_or_default()
        };
        if let Some(c) = msi.captures(key) {
            let status = num(&get("Status"));
            let last_error = num(&get("LastError")).map(|v| v as u32);
            let url = get("DownloadUrlList");
            let package = url
                .split(';')
                .next()
                .unwrap_or("")
                .rsplit('/')
                .next()
                .unwrap_or("")
                .to_string();
            let id = {
                let p = get("ProductCode");
                if p.is_empty() {
                    c[1].to_string()
                } else {
                    p
                }
            };
            out.push(AppState {
                kind: "MSI (EnterpriseDesktopAppManagement)",
                id,
                name: String::new(),
                version: get("ProductVersion"),
                status,
                status_text: status
                    .map(|s| edam_status_text(s).to_string())
                    .unwrap_or_default(),
                last_error,
                last_error_text: last_error
                    .filter(|e| *e != 0)
                    .map(code_text)
                    .unwrap_or_default(),
                created: filetime_utc(&get("CreationTime")),
                package,
                key: key.to_string(),
                file: file.to_string(),
                line: 0,
                device: 0,
                device_name: String::new(),
                context: String::new(),
                log_state: String::new(),
                attempt: String::new(),
            });
        } else if let Some(c) = w32.captures(key) {
            for v in &vs {
                let Some(m) = enf.captures(&v.value) else {
                    continue;
                };
                let status = m[1].parse::<i64>().ok();
                let last_error = m[2].parse::<i64>().ok().map(|e| e as i32 as u32);
                out.push(AppState {
                    kind: "Win32 (IME)",
                    id: c[2].to_string(),
                    name: String::new(),
                    version: c[3].to_string(),
                    status,
                    status_text: String::new(),
                    last_error,
                    last_error_text: last_error
                        .filter(|e| *e != 0)
                        .map(code_text)
                        .unwrap_or_default(),
                    created: String::new(),
                    package: String::new(),
                    key: key.to_string(),
                    file: file.to_string(),
                    line: v.line,
                    device: 0,
                    device_name: String::new(),
                    context: crate::flows::session_text(&c[1]),
                    log_state: String::new(),
                    attempt: String::new(),
                });
            }
        }
    }
    out
}

/// ProductCode and name of the product a MsiInstaller event is about ("Product:
/// NAME --" or 1033 "Data=NAME;" with the ProductCode in the binary data).
pub(crate) fn msi_product(e: &Event) -> Option<(String, String)> {
    static R: OnceLock<[Regex; 3]> = OnceLock::new();
    // Always valid: constant patterns, used by the tests below.
    let [prod, bin, guid] = R.get_or_init(|| {
        [
            r"MsiInstaller[^:]*: Data=(?:Product: )?([^;]+?)(?: -- [^;]*)?;",
            r"Binary=([0-9A-Fa-f]{76,})",
            r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}",
        ]
        .map(|r| Regex::new(r).unwrap())
    });
    let (p, b) = (prod.captures(&e.message)?, bin.captures(&e.message)?);
    let bytes: Vec<u8> = (0..b[1].len() / 2)
        .filter_map(|i| u8::from_str_radix(&b[1][2 * i..2 * i + 2], 16).ok())
        .collect();
    let text = String::from_utf8_lossy(&bytes);
    let code = guid_key(guid.find(&text)?.as_str());
    Some((code, p[1].trim().to_string()))
}

/// Product names by ProductCode from MsiInstaller events.
pub fn msi_names(events: &[Event]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for e in events.iter().filter(|e| e.message.contains("MsiInstaller")) {
        if let Some((code, name)) = msi_product(e) {
            if !name.starts_with("C:\\") && !name.is_empty() {
                out.entry(code).or_insert(name);
            }
        }
    }
    out
}

/// Lower-case GUID without braces ("{{x}}" and "{x}" give the same key).
pub fn guid_key(s: &str) -> String {
    s.trim_matches(|c| c == '{' || c == '}')
        .to_ascii_lowercase()
}

/// OS facts of a registry export: CurrentVersion values and every value whose
/// key or name mentions hotpatching.
pub fn os_from_reg(vals: &[RegValue], file: &str) -> Vec<OsFact> {
    let mut out = Vec::new();
    for v in vals {
        let k = v.key.to_ascii_lowercase();
        let cv = k.ends_with("\\windows nt\\currentversion")
            && [
                "ProductName",
                "DisplayVersion",
                "CurrentBuild",
                "UBR",
                "EditionID",
                "LCUVer",
            ]
            .iter()
            .any(|n| v.name.eq_ignore_ascii_case(n));
        let hp = k.contains("hotpatch") || v.name.to_ascii_lowercase().contains("hotpatch");
        if cv || hp {
            let tail: Vec<&str> = v.key.rsplit('\\').take(2).collect();
            out.push(OsFact {
                label: format!("{}\\{}\\{}", tail.get(1).unwrap_or(&""), tail[0], v.name),
                value: v.value.clone(),
                source: file.to_string(),
            });
        }
    }
    out
}

/// OS facts of an XML/JSON report (`<OSVersion>`, `"OSVersion": "…"`).
pub fn os_from_text(text: &str, file: &str) -> Vec<OsFact> {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| {
        Regex::new(r#"(?i)(?:<(OSVersion|OsBuild|BuildBranch)>([^<]{1,80})</|"(OSVersion|OsBuild)"\s*:\s*"([^"]{1,80})")"#)
            .unwrap()
    });
    let mut out: Vec<OsFact> = Vec::new();
    for c in re.captures_iter(text) {
        let (label, value) = match (c.get(1), c.get(2), c.get(3), c.get(4)) {
            (Some(l), Some(v), _, _) | (_, _, Some(l), Some(v)) => (l.as_str(), v.as_str()),
            _ => continue,
        };
        let f = OsFact {
            label: label.to_string(),
            value: value.trim().to_string(),
            source: file.to_string(),
        };
        if !out.contains(&f) {
            out.push(f);
        }
        if out.len() >= 20 {
            break;
        }
    }
    out
}

/// KB numbers mentioned in the events: (KB, count, first, last, example). The example
/// is the whole line: a report masks it before it is shortened.
/// `local_only`: no source states a time zone (see [`Event::zone`]).
pub fn kb_mentions(
    events: &[Event],
    local_only: bool,
) -> Vec<(String, usize, String, String, String)> {
    static R: OnceLock<Regex> = OnceLock::new();
    let re = R.get_or_init(|| Regex::new(r"\bKB\d{6,8}\b").unwrap());
    let mut m: BTreeMap<String, (usize, Option<usize>, Option<usize>)> = BTreeMap::new();
    for e in events {
        for k in re.find_iter(&e.message) {
            let ent = m.entry(k.as_str().to_string()).or_insert((0, None, None));
            ent.0 += 1;
            let t = |i: Option<usize>| i.and_then(|i| events.get(i)).and_then(|x| x.utc);
            if ent.1.is_none() || e.utc < t(ent.1) {
                ent.1 = Some(e.idx);
            }
            if ent.2.is_none() || e.utc > t(ent.2) {
                ent.2 = Some(e.idx);
            }
        }
    }
    let fmt = |i: Option<usize>| {
        i.and_then(|i| events.get(i))
            .and_then(|e| e.utc_text(local_only))
            .unwrap_or_default()
    };
    let mut v: Vec<_> = m
        .into_iter()
        .map(|(k, (n, a, b))| {
            let ex = b
                .and_then(|i| events.get(i))
                .map(|e| e.first_line().to_string())
                .unwrap_or_default();
            (k, n, fmt(a), fmt(b), ex)
        })
        .collect();
    v.sort_by(|a, b| b.3.cmp(&a.3));
    v.truncate(30);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rv(k: &str, n: &str, v: &str) -> RegValue {
        RegValue {
            key: k.into(),
            name: n.into(),
            value: v.into(),
            line: 0,
        }
    }

    #[test]
    fn edam_and_win32_apps() {
        let k = r"HKEY_LOCAL_MACHINE\software\microsoft\enterprisedesktopappmanagement\S-0-0\MSI\{12345678-9abc-def0-1234-56789abcdef0}";
        let vals = vec![
            rv(k, "ProductCode", "{12345678-9abc-def0-1234-56789abcdef0}"),
            rv(k, "ProductVersion", "1.2.3"),
            rv(k, "Status", "60"),
            rv(k, "LastError", &0x80070643u32.to_string()),
            rv(k, "CreationTime", "134100000000000000"),
            rv(
                k,
                "DownloadUrlList",
                "https://cdn.example.invalid/x/Contoso.msi",
            ),
            rv(
                r"HKLM\SOFTWARE\Microsoft\IntuneManagementExtension\Win32Apps\00000000-0000-0000-0000-000000000000\aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee_1\EnforcementStateMessage",
                "EnforcementStateMessage",
                r#"{"EnforcementState":5000,"ErrorCode":-2147023293,"TargetingMethod":0}"#,
            ),
        ];
        let a = apps_from_reg(&vals, "dump.reg");
        assert_eq!(a.len(), 2, "{a:?}");
        assert_eq!(a[0].status_text, "Enforcement Failed");
        assert_eq!(a[0].package, "Contoso.msi");
        assert_eq!(a[0].last_error, Some(0x80070643));
        assert!(a[0].last_error_text.contains("1603") || !a[0].last_error_text.is_empty());
        assert!(a[0].created.starts_with("2025-") || a[0].created.starts_with("2026-"));
        assert_eq!(a[1].kind, "Win32 (IME)");
        assert_eq!(a[1].status, Some(5000));
        assert_eq!(a[1].last_error, Some(0x80070643));
    }

    #[test]
    fn os_facts() {
        let vals = vec![
            rv(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "UBR",
                "1234",
            ),
            rv(
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "Other",
                "x",
            ),
            rv(
                r"HKLM\software\policies\System\HotpatchSetting",
                "value",
                "1",
            ),
        ];
        let f = os_from_reg(&vals, "r.reg");
        assert_eq!(f.len(), 2);
        let t = os_from_text("<a><OSVersion>10.0.26100.1234</OSVersion></a>", "m.xml");
        assert_eq!(t[0].value, "10.0.26100.1234");
    }

    #[test]
    fn names_from_msiinstaller() {
        let hex: String = "{12345678-9ABC-DEF0-1234-56789ABCDEF0}"
            .bytes()
            .map(|b| format!("{b:02X}"))
            .collect();
        let mut e = Event::new(
            "evtx:application",
            "a.evtx",
            1,
            format!("[EventID 11708] MsiInstaller (Application): Data=Product: Contoso Agent -- Installation failed.; Data=(NULL); Binary={hex}"),
        );
        e.idx = 0;
        let n = msi_names(&[e]);
        assert_eq!(
            n.get("12345678-9abc-def0-1234-56789abcdef0")
                .map(|s| s.as_str()),
            Some("Contoso Agent")
        );
    }
}
