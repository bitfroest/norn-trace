//! Embedded error-code database (data/error-codes.yaml) and code extraction.

use crate::model::CodeInfo;
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const DB_YAML: &str = include_str!("../data/error-codes.yaml");

#[derive(Debug, Deserialize)]
struct RawDb {
    sources: BTreeMap<String, RawSource>,
    codes: Vec<RawCode>,
    facilities: Vec<RawFacility>,
}

#[derive(Debug, Deserialize, Clone)]
pub struct RawSource {
    pub title: String,
    pub url: String,
    pub retrieved: String,
}

#[derive(Debug, Deserialize)]
struct RawCode {
    hex: String,
    dec: i64,
    name: String,
    text: String,
    cat: String,
    src: String,
}

#[derive(Debug, Deserialize)]
struct RawFacility {
    num: u32,
    name: String,
    text: String,
}

#[derive(Debug, Clone)]
pub struct CodeEntry {
    pub code: u32,
    pub dec: i64,
    pub name: String,
    pub text: String,
    pub category: String,
    pub source: String,
}

pub struct CodeDb {
    pub entries: Vec<CodeEntry>,
    index: HashMap<u32, Vec<usize>>,
    pub sources: BTreeMap<String, RawSource>,
    facilities: HashMap<u32, (String, String)>,
}

/// Result of looking up one numeric code.
#[derive(Debug, Clone)]
pub struct Lookup {
    pub code: u32,
    pub entries: Vec<CodeEntry>,
    /// Generic HRESULT decomposition (always filled for values with the severity bit).
    pub hresult: Option<HresultParts>,
}

#[derive(Debug, Clone)]
pub struct HresultParts {
    pub severity_failure: bool,
    pub customer: bool,
    pub facility: u32,
    pub facility_name: Option<String>,
    pub facility_text: Option<String>,
    pub code: u32,
}

static DB: OnceLock<CodeDb> = OnceLock::new();

pub fn db() -> &'static CodeDb {
    DB.get_or_init(|| CodeDb::load(DB_YAML).expect("embedded error-code database is valid"))
}

/// Parameter message strings of `msobjs.dll` used by
/// Microsoft-Windows-Security-Auditing. Only values with an exact public
/// source: TokenElevationType of event 4688, see
/// <https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688>
/// ("%%1936: Type 1 is a full token…", "%%1937: Type 2 is an elevated token…",
/// "%%1938: Type 3 is a limited token…").
const MSOBJS: &[(u32, &str)] = &[
    (
        1936,
        "TokenElevationTypeDefault (1): full token, no privileges removed",
    ),
    (1937, "TokenElevationTypeFull (2): elevated token"),
    (
        1938,
        "TokenElevationTypeLimited (3): limited token, admin privileges removed",
    ),
];

/// Event log insertion strings "%%<n>" refer to message strings of the
/// provider's parameter message file, which differs per provider. Resolved
/// only where the meaning is known: Service Control Manager uses the Win32
/// system messages; Security-Auditing uses `msobjs.dll` (small sourced table).
/// Everything else stays as it is: wrong text is worse than none.
pub fn resolve_param_refs<'a>(s: &'a str, provider: &str) -> std::borrow::Cow<'a, str> {
    static RE: OnceLock<Regex> = OnceLock::new();
    enum Table {
        Win32,
        Msobjs,
    }
    let table = if provider.eq_ignore_ascii_case("Service Control Manager") {
        Table::Win32
    } else if provider.eq_ignore_ascii_case("Microsoft-Windows-Security-Auditing") {
        Table::Msobjs
    } else {
        return std::borrow::Cow::Borrowed(s);
    };
    if !s.contains("%%") {
        return std::borrow::Cow::Borrowed(s);
    }
    let re = RE.get_or_init(|| Regex::new(r"%%(\d{1,5})\b").unwrap());
    re.replace_all(s, |c: &regex::Captures| {
        let n: u32 = c[1].parse().unwrap_or(0);
        let text = match table {
            Table::Win32 => db()
                .index
                .get(&n)
                .and_then(|ix| {
                    ix.iter()
                        .map(|i| &db().entries[*i])
                        .find(|e| e.category == "win32" && e.code == n)
                })
                .map(|e| e.text.trim().to_string()),
            Table::Msobjs => MSOBJS
                .iter()
                .find(|(k, _)| *k == n)
                .map(|(_, t)| t.to_string()),
        };
        match text {
            Some(t) if n != 0 && !t.is_empty() => format!("{n} ({t})"),
            _ => c[0].to_string(),
        }
    })
}

impl CodeDb {
    pub fn load(yaml: &str) -> Result<CodeDb, String> {
        let raw: RawDb = serde_yaml::from_str(yaml).map_err(|e| e.to_string())?;
        let mut entries = Vec::with_capacity(raw.codes.len());
        let mut index: HashMap<u32, Vec<usize>> = HashMap::new();
        for c in raw.codes {
            let code = u32::from_str_radix(c.hex.trim_start_matches("0x"), 16)
                .map_err(|e| format!("{}: {e}", c.hex))?;
            if !raw.sources.contains_key(&c.src) {
                return Err(format!("{}: unknown source {}", c.hex, c.src));
            }
            index.entry(code).or_default().push(entries.len());
            entries.push(CodeEntry {
                code,
                dec: c.dec,
                name: c.name,
                text: c.text,
                category: c.cat,
                source: c.src,
            });
        }
        let facilities = raw
            .facilities
            .into_iter()
            .map(|f| (f.num, (f.name, f.text)))
            .collect();
        Ok(CodeDb {
            entries,
            index,
            sources: raw.sources,
            facilities,
        })
    }

    pub fn distinct_codes(&self) -> usize {
        self.index.len()
    }

    pub fn source_url(&self, src: &str) -> String {
        self.sources
            .get(src)
            .map(|s| s.url.clone())
            .unwrap_or_default()
    }

    /// Look up a code. Also tries the Win32 ⇄ HRESULT_FROM_WIN32 mapping.
    pub fn lookup(&self, code: u32) -> Lookup {
        let mut entries: Vec<CodeEntry> = Vec::new();
        let mut push = |c: u32| {
            if let Some(ix) = self.index.get(&c) {
                for i in ix {
                    entries.push(self.entries[*i].clone());
                }
            }
        };
        push(code);
        if code & 0xFFFF_0000 == 0x8007_0000 {
            push(code & 0xFFFF);
        } else if code < 0x1_0000 && code != 0 {
            push(0x8007_0000 | code);
        }
        let hresult = if code & 0x8000_0000 != 0 {
            let facility = (code >> 16) & 0x7FF;
            let f = self.facilities.get(&facility);
            Some(HresultParts {
                severity_failure: true,
                customer: code & 0x2000_0000 != 0,
                facility,
                facility_name: f.map(|x| x.0.clone()),
                facility_text: f.map(|x| x.1.clone()),
                code: code & 0xFFFF,
            })
        } else {
            None
        };
        Lookup {
            code,
            entries,
            hresult,
        }
    }

    /// Compact explanation for reports (max 3): the general meaning first.
    pub fn explain(&self, code: u32) -> Vec<CodeInfo> {
        self.explain_in(code, None)
    }

    /// Like [`CodeDb::explain`] for a code found in `context` (a category of
    /// the table, e.g. `windows-update`). The general meaning always comes
    /// first; the text of a component ("this error occurs during driver
    /// installation …") only where the code comes from that component.
    pub fn explain_in(&self, code: u32, context: Option<&str>) -> Vec<CodeInfo> {
        let mut l = self.lookup(code);
        let from_win32 = code & 0xFFFF_0000 == 0x8007_0000;
        let general = |e: &CodeEntry| matches!(e.category.as_str(), "win32" | "wininet");
        let component = |e: &CodeEntry| {
            matches!(
                e.category.as_str(),
                "windows-update" | "mdm-enrollment" | "winget"
            )
        };
        // HRESULT_FROM_WIN32: the component text must not stand alone when the
        // system message is known
        if from_win32 && l.entries.iter().any(general) {
            l.entries
                .retain(|e| !component(e) || Some(e.category.as_str()) == context);
        }
        l.entries.sort_by_key(|e| {
            if e.category.contains("iOS") || e.category.contains("Android") {
                4
            } else if from_win32 && general(e) {
                0
            } else if e.code == code {
                1
            } else {
                2
            }
        });
        let mut out = Vec::new();
        for e in l.entries.iter().take(3) {
            let text: String = if e.text.chars().count() > 320 {
                format!("{} …", e.text.chars().take(320).collect::<String>())
            } else {
                e.text.clone()
            };
            out.push(CodeInfo {
                // the code as it stands in the log, not the entry it maps to
                hex: format!("0x{code:08X}"),
                dec: if e.code == code {
                    e.dec
                } else {
                    code as i32 as i64
                },
                name: e.name.clone(),
                text,
                source_url: self.source_url(&e.source),
            });
        }
        if out.is_empty() {
            if let Some(h) = l.hresult {
                out.push(CodeInfo {
                    hex: format!("0x{:08X}", code),
                    dec: code as i32 as i64,
                    name: h.facility_name.clone().unwrap_or_default(),
                    text: format!(
                        "Not in the database. HRESULT breakdown: facility {} ({}), code 0x{:04X} ({}).",
                        h.facility,
                        h.facility_name.as_deref().unwrap_or("unknown"),
                        h.code,
                        h.code
                    ),
                    source_url: "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/0642cb2f-2075-4469-918c-4441e69c548a".into(),
                });
            }
        }
        out
    }
}

/// Parse a user-supplied code: `0x87D1041C`, `87D1041C` (8 hex digits), `-2016345060`, `1603`.
pub fn parse_code(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return u32::from_str_radix(h, 16).ok();
    }
    if let Ok(v) = t.parse::<i64>() {
        if v < 0 && v >= i32::MIN as i64 {
            return Some(v as i32 as u32);
        }
        if (0..=u32::MAX as i64).contains(&v) {
            return Some(v as u32);
        }
    }
    if t.len() == 8 && t.chars().all(|c| c.is_ascii_hexdigit()) {
        return u32::from_str_radix(t, 16).ok();
    }
    None
}

fn re_hex() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\b0x([0-9a-f]{8})\b").unwrap())
}

fn re_neg() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)(?:code|hresult|hr|error|result)[^0-9\-]{0,20}(-2[01]\d{8})\b").unwrap()
    })
}

fn re_exit() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"(?i)(?:lpExitCode|exit ?code|exitCode|return value)\s*(?:is|=|:)?\s*\[?(-?\d{1,10})\]?").unwrap()
    })
}

/// Extract error/exit codes mentioned in a message. Success values (0) are skipped.
pub fn extract_codes(msg: &str) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for c in re_hex().captures_iter(msg) {
        if let Ok(v) = u32::from_str_radix(&c[1], 16) {
            if v != 0 && !out.contains(&v) {
                out.push(v);
            }
        }
    }
    for c in re_neg().captures_iter(msg) {
        if let Ok(v) = c[1].parse::<i64>() {
            if v >= i32::MIN as i64 {
                let u = v as i32 as u32;
                if !out.contains(&u) {
                    out.push(u);
                }
            }
        }
    }
    for c in re_exit().captures_iter(msg) {
        // the result of an MSI action: 3 is "failed", not "path not found"
        if c.get(0)
            .is_some_and(|m| crate::msi::is_action_result(msg, m.start()))
        {
            continue;
        }
        if let Ok(v) = c[1].parse::<i64>() {
            if v != 0 && v >= i32::MIN as i64 && v <= u32::MAX as i64 {
                let u = if v < 0 { v as i32 as u32 } else { v as u32 };
                if !out.contains(&u) {
                    out.push(u);
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn db_loads_and_is_large_enough() {
        let d = db();
        assert!(
            d.distinct_codes() >= 300,
            "only {} codes",
            d.distinct_codes()
        );
        for e in &d.entries {
            assert!(d.sources.contains_key(&e.source));
            assert!(!d.source_url(&e.source).is_empty());
        }
    }

    #[test]
    fn known_codes() {
        let d = db();
        let l = d.lookup(0x87D1_041C);
        assert!(l.entries.iter().any(|e| e.text.contains("not detected")));
        let l = d.lookup(1603);
        assert!(l.entries.iter().any(|e| e.name == "ERROR_INSTALL_FAILURE"));
        // HRESULT_FROM_WIN32(1603)
        let l = d.lookup(0x8007_0643);
        assert!(l.entries.iter().any(|e| e.name == "ERROR_INSTALL_FAILURE"));
        let l = d.lookup(0x8018_0014);
        assert!(l
            .entries
            .iter()
            .any(|e| e.name == "MENROLL_E_DEVICENOTSUPPORTED"));
    }

    /// A Win32 code wrapped in an HRESULT means what the system says; texts of
    /// one component only stand behind it, and only in that component.
    #[test]
    fn general_text_before_component_text() {
        let d = db();
        let first = |c: u32| d.explain(c)[0].clone();
        let e = first(0x8007_0032);
        assert_eq!(
            (e.hex.as_str(), e.name.as_str(), e.text.as_str()),
            (
                "0x80070032",
                "ERROR_NOT_SUPPORTED",
                "The request is not supported."
            )
        );
        assert_eq!(first(0x8007_0490).text, "Element not found.");
        assert!(d
            .explain(0x8007_0490)
            .iter()
            .all(|e| !e.text.contains("driver")));
        let wu = d.explain_in(0x8007_0490, Some("windows-update"));
        assert_eq!(wu[0].text, "Element not found.");
        assert!(wu[1].text.contains("driver installation"));
        for (code, text) in [
            (0x8007_0003, "cannot find the path"),
            (0x8007_000E, "Not enough"),
            (0x8007_0020, "cannot access the file"),
            (0x8007_0422, "service cannot be started"),
            (0x8007_05B4, "timeout period expired"),
        ] {
            assert!(first(code).text.contains(text), "{:?}", first(code));
        }
        // the hex value is the one of the log
        assert_eq!(first(0x8007_0002).hex, "0x80070002");
        // a component's own codes keep their text everywhere
        assert_eq!(first(0x8024_0007).name, "WU_E_INVALIDINDEX");
    }

    #[test]
    fn hresult_fallback() {
        let d = db();
        let l = d.lookup(0x8DEA_BEEF);
        let h = l.hresult.unwrap();
        assert!(h.severity_failure);
        assert_eq!(h.code, 0xBEEF);
        assert!(!d.explain(0x8DEA_BEEF).is_empty());
    }

    #[test]
    fn parse_variants() {
        assert_eq!(parse_code("0x87D1041C"), Some(0x87D1_041C));
        assert_eq!(parse_code("87d1041c"), Some(0x87D1_041C));
        assert_eq!(parse_code("-2016345060"), Some(0x87D1_041C));
        assert_eq!(parse_code("1603"), Some(1603));
        assert_eq!(parse_code("zz"), None);
    }

    #[test]
    fn extract() {
        let v = extract_codes("[Win32App] lpExitCode 1603");
        assert_eq!(v, vec![1603]);
        let v = extract_codes("Set EnforcementStateMessage.ErrorCode -2016345060 and 0x80070002");
        assert!(v.contains(&0x87D1_041C) && v.contains(&0x8007_0002));
        assert!(extract_codes("lpExitCode 0").is_empty());
        let v = extract_codes("Installation completed with exit code [3010].");
        assert_eq!(v, vec![3010]);
        // the result of an MSI action is no error code, at the start of a
        // record or in a line of it
        for n in 1..=3 {
            let line = format!("Action ended 7:33:32: NewerVersionInstalled. Return value {n}.");
            assert!(extract_codes(&line).is_empty(), "{line}");
            assert_eq!(
                extract_codes(&format!("exit code 5\n{line}\nexit code 3")),
                [5, 3]
            );
        }
        assert!(extract_codes("Return value 3.").is_empty());
        assert_eq!(
            extract_codes("Action ended 7:33:32: X. Return value 3. exit code 1603"),
            [1603]
        );
        // these are
        assert_eq!(extract_codes("Action ended: return value 1603"), [1603]);
        assert_eq!(
            extract_codes("Action ended 7:33:32: X. Return value 3. exit code 3"),
            [3]
        );
        assert_eq!(extract_codes("Installer ended with exit code 3"), [3]);
        assert_eq!(extract_codes("lpExitCode 3"), [3]);
        assert_eq!(extract_codes("return value: 1603"), [1603]);
        assert_eq!(
            extract_codes("CustomAction X returned actual error code 1603 (exit code 1603)"),
            [1603]
        );
    }

    #[test]
    fn event_param_refs_resolve_per_provider() {
        const SCM: &str = "Service Control Manager";
        const SEC: &str = "Microsoft-Windows-Security-Auditing";
        assert_eq!(
            resolve_param_refs("param1=ExampleSvc; param2=%%1069", SCM),
            "param1=ExampleSvc; param2=1069 (The service did not start due to a logon failure.)"
        );
        // Security-Auditing: msobjs strings, never Win32 codes
        assert_eq!(
            resolve_param_refs("TokenElevationType=%%1938", SEC),
            "TokenElevationType=1938 (TokenElevationTypeLimited (3): limited token, admin privileges removed)"
        );
        assert_eq!(resolve_param_refs("x=%%1842", SEC), "x=%%1842");
        // other providers: untouched
        assert_eq!(resolve_param_refs("x=%%1069", "Some-Provider"), "x=%%1069");
        // unknown or zero: unchanged; no reference: borrowed as is
        assert_eq!(resolve_param_refs("x=%%99999", SCM), "x=%%99999");
        assert_eq!(resolve_param_refs("x=%%0", SCM), "x=%%0");
        assert!(matches!(
            resolve_param_refs("plain", SCM),
            std::borrow::Cow::Borrowed(_)
        ));
    }
}
