//! Key facts of a package ("coordinates"): host name, OS and build, device and
//! tenant IDs, enrolled user, period of the package. Shown as a bar at the top of
//! the window and at the top of the reports.
//!
//! Every value is offered by one or more sources with a priority; the best
//! (lowest) priority wins. Values that no source provides are left out.

use crate::parse::{dsreg::DsregState, reg::RegValue};
use chrono::{Duration, NaiveDateTime};
use regex::Regex;
use serde::Serialize;
use std::sync::OnceLock;

/// One coordinate as shown in the window and the reports.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Coord {
    /// Stable key (`host`, `os`, `build`, `upn`, ...).
    pub key: String,
    pub label: String,
    pub value: String,
    /// Where the value comes from (e.g. `dsregcmd /status`).
    pub source: String,
}

/// Order and labels of the coordinates.
pub const KEYS: &[(&str, &str)] = &[
    ("host", "Host name"),
    ("fqdn", "FQDN"),
    ("os", "OS"),
    ("build", "Build"),
    ("model", "Model"),
    ("serial", "Serial number"),
    ("join", "Join type"),
    ("upn", "User (UPN)"),
    ("enrollment", "Enrollment"),
    ("tenant", "Tenant"),
    ("tenant_id", "Tenant ID"),
    ("entra_device_id", "Entra device ID"),
    ("intune_device_id", "Intune device ID"),
    ("first", "First event (UTC)"),
    ("last", "Last event (UTC)"),
    ("collected", "Collected (UTC)"),
    ("package", "Package"),
];

/// Keys of facts that are masked but not shown as a coordinate.
const ACCOUNT: &str = "account";
const DOMAIN: &str = "domain";

/// Candidate value of one source.
#[derive(Debug, Clone, PartialEq)]
pub struct Fact {
    pub key: &'static str,
    pub prio: u8,
    pub value: String,
    pub source: String,
}

impl Fact {
    pub fn new(key: &'static str, prio: u8, value: &str, source: &str) -> Option<Fact> {
        let v = value.trim().trim_matches('"').trim();
        if v.is_empty() || v.eq_ignore_ascii_case("n/a") || v == "-" {
            return None;
        }
        Some(Fact {
            key,
            prio,
            value: v.to_string(),
            source: source.to_string(),
        })
    }
}

/// Collects candidates and picks the best per key.
#[derive(Debug, Default, Clone)]
pub struct Facts {
    all: Vec<Fact>,
}

impl Facts {
    pub fn push(&mut self, f: Option<Fact>) {
        if let Some(f) = f {
            self.all.push(f);
        }
    }
    pub fn extend<I: IntoIterator<Item = Fact>>(&mut self, it: I) {
        self.all.extend(it);
    }
    pub fn best(&self, key: &str) -> Option<&Fact> {
        self.all
            .iter()
            .filter(|f| f.key == key)
            .min_by_key(|f| f.prio)
    }

    pub fn len(&self) -> usize {
        self.all.len()
    }
    pub fn is_empty(&self) -> bool {
        self.all.is_empty()
    }
    /// Those that were added after the first `n`.
    pub fn since(&self, n: usize) -> &[Fact] {
        &self.all[n..]
    }

    /// How many devices the sources name.
    pub fn hosts(&self) -> usize {
        let short = |v: &str| v.split('.').next().unwrap_or(v).to_lowercase();
        self.differ("host", short)
    }

    /// How many accounts the sources name.
    pub fn accounts(&self) -> usize {
        let real = |v: &str| (!is_placeholder_upn(v)).then(|| v.to_lowercase());
        self.differ("upn", |v| real(v).unwrap_or_default())
    }

    fn differ(&self, key: &str, name: impl Fn(&str) -> String) -> usize {
        let names = self.all.iter().filter(|f| f.key == key);
        let names: std::collections::BTreeSet<String> = names.map(|f| name(&f.value)).collect();
        names.iter().filter(|n| !n.is_empty()).count()
    }

    /// Final list in display order. A host name with dots is split into the
    /// short name (`host`) and the full name (`fqdn`).
    pub fn resolve(&self) -> Vec<Coord> {
        let mut out = Vec::new();
        let mut host: Option<(String, String)> = None;
        let mut fqdn: Option<(String, String)> = None;
        if let Some(h) = self.best("host") {
            if let Some((short, _)) = h.value.split_once('.') {
                host = Some((short.to_string(), h.source.clone()));
                fqdn = Some((h.value.clone(), h.source.clone()));
            } else {
                host = Some((h.value.clone(), h.source.clone()));
                // a full name from another source that matches the short name
                fqdn = self
                    .all
                    .iter()
                    .filter(|f| f.key == "host")
                    .filter(|f| {
                        f.value
                            .split_once('.')
                            .is_some_and(|(s, _)| s.eq_ignore_ascii_case(&h.value))
                    })
                    .min_by_key(|f| f.prio)
                    .map(|f| (f.value.clone(), f.source.clone()));
            }
        }
        // an Autopilot placeholder account ("fooUser@", "autopilot@") is no user:
        // a real UPN of any source wins; without one the enrollment is device-only
        let upn = self
            .all
            .iter()
            .filter(|f| f.key == "upn" && !is_placeholder_upn(&f.value))
            .min_by_key(|f| f.prio)
            .map(|f| (f.value.clone(), f.source.clone()));
        let enrollment = match &upn {
            Some(_) => None,
            None => self
                .all
                .iter()
                .filter(|f| f.key == "upn" && is_placeholder_upn(&f.value))
                .min_by_key(|f| f.prio)
                .map(|f| {
                    (
                        format!(
                            "device only, Autopilot placeholder account {} (pre-provisioning or self-deploying)",
                            f.value
                        ),
                        f.source.clone(),
                    )
                }),
        };
        for (key, label) in KEYS {
            let picked = match *key {
                "host" => host.clone(),
                "fqdn" => fqdn.clone(),
                "upn" => upn.clone(),
                "enrollment" => enrollment.clone(),
                k => self.best(k).map(|f| (f.value.clone(), f.source.clone())),
            };
            if let Some((value, source)) = picked {
                out.push(Coord {
                    key: key.to_string(),
                    label: label.to_string(),
                    value,
                    source,
                });
            }
        }
        out
    }

    /// Values that identify the device, the tenant or the user; they feed the
    /// masker as literals (kind, value).
    pub fn sensitive(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for c in self.resolve() {
            let kind = match c.key.as_str() {
                "host" | "fqdn" => "host",
                "upn" => "upn",
                "enrollment" => {
                    // the placeholder names no person; its domain is the tenant's
                    if let Some(dom) = self
                        .all
                        .iter()
                        .filter(|f| f.key == "upn")
                        .filter_map(|f| f.value.split_once('@').map(|x| x.1))
                        .find(|d| !d.is_empty())
                    {
                        out.push(("domain".to_string(), dom.to_string()));
                    }
                    continue;
                }
                "tenant" => "tenant",
                "tenant_id" | "entra_device_id" | "intune_device_id" | "serial" => "id",
                _ => continue,
            };
            out.push((kind.to_string(), c.value));
        }
        // no coordinates, but names all the same
        for f in &self.all {
            let found = match f.key {
                ACCOUNT => crate::mask::account_literals(&f.value),
                DOMAIN => crate::mask::domain_literal(&f.value).into_iter().collect(),
                _ => continue,
            };
            for (kind, v) in found {
                // the domain of a local account is the computer
                if !out.iter().any(|(_, x)| x.eq_ignore_ascii_case(&v)) {
                    out.push((kind, v));
                }
            }
        }
        out
    }
}

pub const SRC_DSREG: &str = "dsregcmd /status";
pub const SRC_MSINFO: &str = "msinfo32 (system summary)";
pub const SRC_EVTX: &str = "event logs (Computer field)";
pub const SRC_COLLECTOR: &str = "collector (system.json)";

/// Facts from `dsregcmd /status`.
pub fn from_dsreg(ds: &DsregState) -> Vec<Fact> {
    let mut v = Vec::new();
    let mut add = |key, prio, k: &str| {
        if let Some(f) = ds.get(k).and_then(|x| Fact::new(key, prio, x, SRC_DSREG)) {
            v.push(f);
        }
    };
    add("host", 0, "Device Name");
    add("entra_device_id", 0, "DeviceId");
    add("tenant", 0, "TenantName");
    add("tenant_id", 0, "TenantId");
    add("upn", 1, "UserEmail");
    v.extend(join_type(|k| ds.get(k)).and_then(|j| Fact::new("join", 0, j, SRC_DSREG)));
    v
}

/// Join type from the fields of `dsregcmd /status`.
fn join_type<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Option<&'static str> {
    let yes = |k: &str| get(k).is_some_and(|x| x.eq_ignore_ascii_case("YES"));
    if get("AzureAdJoined").is_none() {
        None
    } else if yes("AzureAdJoined") && yes("DomainJoined") {
        Some("Hybrid Entra joined")
    } else if yes("AzureAdJoined") {
        Some("Entra joined")
    } else if yes("DomainJoined") {
        Some("Domain joined")
    } else if yes("WorkplaceJoined") {
        Some("Entra registered")
    } else {
        Some("not joined")
    }
}

/// Facts from the `system.json` of norn-collect. They fill what `dsregcmd`,
/// the registry and msinfo32 leave open.
pub fn from_system(text: &str) -> Vec<Fact> {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}'))
    else {
        return Vec::new();
    };
    let get = |section: &str, key: &str| {
        v.get(section)
            .and_then(|s| s.get(key))
            .and_then(|x| x.as_str())
            .map(str::trim)
            .filter(|x| !x.is_empty())
    };
    let mut out = Vec::new();
    let mut add = |key, prio, v: Option<&str>| {
        out.extend(v.and_then(|v| Fact::new(key, prio, v, SRC_COLLECTOR)));
    };
    add("host", 2, get("device", "hostname"));
    add("os", 1, get("windows", "product_name"));
    let build = get("windows", "build").map(|b| {
        let ubr = get("windows", "ubr").map_or(String::new(), |u| format!(".{u}"));
        let name = get("windows", "display_version").map_or(String::new(), |d| format!(" ({d})"));
        format!("{b}{ubr}{name}")
    });
    // more exact than msinfo32, which has no revision
    add("build", 0, build.as_deref());
    let model = full_model(get("device", "manufacturer"), get("device", "model"));
    add("model", 1, model.as_deref());
    add(
        "serial",
        0,
        get("device", "serial").filter(|s| is_serial(s)),
    );
    add("upn", 2, get("user", "upn"));
    add(ACCOUNT, 0, get("user", "process_user"));
    add(ACCOUNT, 0, get("user", "console_user"));
    add(DOMAIN, 0, get("user", "domain"));
    add(DOMAIN, 0, get("device", "domain"));
    add("join", 1, join_type(|k| get("entra", k)));
    add("tenant", 1, get("entra", "TenantName"));
    add("tenant_id", 1, get("entra", "TenantId"));
    add("entra_device_id", 1, get("entra", "DeviceId"));
    out
}

/// Not a text the maker left in ("Default string", "To be filled by O.E.M.").
fn is_serial(s: &str) -> bool {
    s.len() >= 5
        && !s.contains(char::is_whitespace)
        && s.bytes().any(|b| b.is_ascii_digit())
        && s.bytes().any(|b| b.is_ascii_alphanumeric() && b != b'0')
}

fn full_model(maker: Option<&str>, model: Option<&str>) -> Option<String> {
    match (maker, model) {
        (Some(m), Some(d)) if !d.to_lowercase().contains(&m.to_lowercase()) => {
            Some(format!("{m} {d}"))
        }
        (_, Some(d)) => Some(d.to_string()),
        (Some(m), None) => Some(m.to_string()),
        _ => None,
    }
}

/// Facts from registry exports: enrollments (UPN, Intune device ID, tenant ID),
/// `Windows NT\CurrentVersion` (build) and `ComputerName`.
pub fn from_reg(vals: &[RegValue], file: &str) -> Vec<Fact> {
    let src = format!("registry ({})", short_name(file));
    let mut out = Vec::new();
    // group values per key (exports list each key once, values follow)
    let mut i = 0;
    while i < vals.len() {
        let key = &vals[i].key;
        let mut j = i;
        while j < vals.len() && vals[j].key == *key {
            j += 1;
        }
        let group = &vals[i..j];
        let get = |n: &str| {
            group
                .iter()
                .find(|v| v.name.eq_ignore_ascii_case(n))
                .map(|v| v.value.as_str())
        };
        let k = key.to_ascii_lowercase();
        let tail: Vec<&str> = k.rsplit('\\').take(3).collect();
        if tail.len() >= 2 && tail[1] == "enrollments" && is_guid(tail[0]) {
            // MDM enrollment of Intune first, other providers after
            let prio = match get("ProviderID") {
                Some(p) if p.eq_ignore_ascii_case("MS DM Server") => 0,
                _ => 5,
            };
            if let Some(u) = get("UPN") {
                out.extend(Fact::new("upn", prio, clean_upn(u), &src));
            }
            if let Some(t) = get("AADTenantID") {
                out.extend(Fact::new("tenant_id", 2 + prio, t, &src));
            }
        }
        if k.ends_with("\\dmclient\\ms dm server") {
            if let Some(id) = get("EntDMID") {
                out.extend(Fact::new("intune_device_id", 0, id, &src));
            }
        }
        if k.ends_with("\\microsoft\\windows nt\\currentversion") {
            if let Some(b) = get("CurrentBuild").or(get("CurrentBuildNumber")) {
                let mut s = b.to_string();
                if let Some(u) = get("UBR") {
                    s = format!("{s}.{u}");
                }
                if let Some(d) = get("DisplayVersion").or(get("ReleaseId")) {
                    s = format!("{s} ({d})");
                }
                out.extend(Fact::new("build", 0, &s, &src));
            }
            if let Some(p) = get("ProductName") {
                // ProductName says "Windows 10" on Windows 11 too; msinfo32 wins
                out.extend(Fact::new("os", 2, p, &src));
            }
        }
        if k.ends_with("\\control\\computername\\computername") {
            if let Some(c) = get("ComputerName") {
                out.extend(Fact::new("host", 1, c, &src));
            }
        }
        i = j;
    }
    out
}

/// Placeholder accounts of Windows Autopilot pre-provisioning and
/// self-deploying mode ("fooUser@<tenant>", "autopilot@<tenant>"): the device
/// enrolls without a user.
pub fn is_placeholder_upn(upn: &str) -> bool {
    match upn.split_once('@') {
        Some((local, _)) => {
            local.eq_ignore_ascii_case("foouser") || local.eq_ignore_ascii_case("autopilot")
        }
        None => false,
    }
}

fn clean_upn(u: &str) -> &str {
    // some enrollments store "user@domain@<id>"; keep the address
    match u.match_indices('@').nth(1) {
        Some((p, _)) => &u[..p],
        None => u,
    }
}

fn is_guid(s: &str) -> bool {
    let s = s.trim_matches(|c| c == '{' || c == '}');
    s.len() == 36
        && s.chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

fn short_name(path: &str) -> String {
    let n = path.rsplit(['/', '\\']).next().unwrap_or(path);
    // "(7) RegistryKey HKLM_Software_Microsoft_Enrollments export.reg" -> key name
    let n = n.trim_end_matches(" export.reg").trim_end_matches(".reg");
    let n = match n.split_once(") ") {
        Some((a, b)) if a.starts_with('(') => b,
        _ => n,
    };
    n.trim_start_matches("RegistryKey ").to_string()
}

/// True if the text looks like an msinfo32 text report.
pub fn looks_like_msinfo(path: &str, text: &str) -> bool {
    let head: String = text.chars().take(300).collect();
    path.to_ascii_lowercase().contains("msinfo32")
        && (head.contains("System Information report")
            || head.contains("Systeminformationsbericht")
            || head.contains("[System Summary]")
            || head.contains("[Systemübersicht]"))
}

/// Facts from the system summary of an msinfo32 text report (English or German).
pub fn from_msinfo(text: &str) -> Vec<Fact> {
    const MAP: &[(&str, &[&str])] = &[
        (
            "os",
            &["OS Name", "Betriebsystemname", "Betriebssystemname"],
        ),
        ("build", &["Version"]),
        ("host", &["System Name", "Systemname"]),
        ("manufacturer", &["System Manufacturer", "Systemhersteller"]),
        ("model", &["System Model", "Systemmodell"]),
    ];
    let mut found: Vec<(&str, String)> = Vec::new();
    let mut sections = 0;
    for line in text.lines() {
        let l = line.trim_end_matches('\r');
        if l.starts_with('[') && l.ends_with(']') {
            sections += 1;
            if sections > 1 {
                break; // only the system summary
            }
            continue;
        }
        let Some((k, v)) = l.split_once('\t') else {
            continue;
        };
        let k = k.trim();
        for (key, names) in MAP {
            if names.iter().any(|n| n.eq_ignore_ascii_case(k))
                && !found.iter().any(|(a, _)| a == key)
            {
                found.push((key, v.trim().to_string()));
            }
        }
    }
    let get = |k: &str| found.iter().find(|(a, _)| *a == k).map(|(_, v)| v.as_str());
    let mut out = Vec::new();
    for key in ["os", "host"] {
        if let Some(v) = get(key) {
            out.extend(Fact::new(
                key,
                if key == "os" { 0 } else { 2 },
                v,
                SRC_MSINFO,
            ));
        }
    }
    if let Some(v) = get("build") {
        out.extend(Fact::new("build", 1, &msinfo_build(v), SRC_MSINFO));
    }
    if let Some(m) = full_model(get("manufacturer"), get("model")) {
        out.extend(Fact::new("model", 0, &m, SRC_MSINFO));
    }
    out
}

/// msinfo32 writes the version as "10.0.26100 Build 26100"; the build number
/// is already the last part of the version, so it is dropped. Other forms are
/// kept as they are.
fn msinfo_build(v: &str) -> String {
    let v = v.trim();
    let lower = v.to_ascii_lowercase();
    if let Some(p) = lower.rfind(" build ") {
        let (ver, num) = (v[..p].trim(), v[p + 7..].trim());
        if !num.is_empty()
            && num.chars().all(|c| c.is_ascii_digit())
            && ver.rsplit('.').next() == Some(num)
        {
            return ver.to_string();
        }
    }
    v.to_string()
}

/// Package name(s) from the input paths (file or folder name).
pub fn package_name(inputs: &[String]) -> Option<Fact> {
    let names: Vec<String> = inputs
        .iter()
        .map(|p| {
            let t = p.trim_end_matches(['/', '\\']);
            t.rsplit(['/', '\\']).next().unwrap_or(t).to_string()
        })
        .filter(|n| !n.is_empty())
        .collect();
    Fact::new("package", 0, &names.join(", "), "input")
}

/// When the package was built: from the log of its collector (local time and
/// offset), else from the name Intune gives a download
/// (`DiagLogs-HOST-20260102T030405Z.zip`). The newest one of several packages.
pub fn collected(stated: &[crate::timeline::Stated], inputs: &[String]) -> Vec<Fact> {
    static R: OnceLock<Regex> = OnceLock::new();
    let name = R.get_or_init(|| Regex::new(r"(?i)^DiagLogs-.*-(\d{8}T\d{6})Z\b").unwrap());
    let log = stated
        .iter()
        .map(|s| s.local - Duration::minutes(i64::from(s.offset_min)))
        .max();
    let named = inputs
        .iter()
        .filter_map(|p| name.captures(p.rsplit(['/', '\\']).next()?))
        .filter_map(|c| NaiveDateTime::parse_from_str(&c[1], "%Y%m%dT%H%M%S").ok())
        .max();
    [
        (0, log, "log of the collector"),
        (1, named, "name of the package"),
    ]
    .into_iter()
    .filter_map(|(prio, t, source)| {
        let t = t?.format("%Y-%m-%d %H:%M:%S").to_string();
        Fact::new("collected", prio, &t, source)
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::{dsreg, reg};

    const DSREG: &str = "+----------------------------------------------------------------------+\n| Device State                                                         |\n+----------------------------------------------------------------------+\n\n             AzureAdJoined : YES\n          EnterpriseJoined : NO\n              DomainJoined : NO\n               Device Name : PC-CONTOSO-7.contoso.example\n\n+----------------------------------------------------------------------+\n| Device Details                                                       |\n+----------------------------------------------------------------------+\n\n                  DeviceId : 11111111-2222-4333-8444-555555555555\n\n+----------------------------------------------------------------------+\n| Tenant Details                                                       |\n+----------------------------------------------------------------------+\n\n                TenantName : Contoso AG\n                  TenantId : aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\n    Executing Account Name : CONTOSO\\PC-CONTOSO-7$, PC-CONTOSO-7$@contoso.example\n";

    const REG: &str = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\software\\microsoft\\enrollments\\0F0F0F0F-1111-4222-8333-444444444444]\r\n\"EnrollmentType\"=dword:0000001a\r\n\"ProviderID\"=\"Microsoft Device Management\"\r\n\"UPN\"=\"svc@contoso.example@99999999-0000-4000-8000-000000000000\"\r\n\r\n[HKEY_LOCAL_MACHINE\\software\\microsoft\\enrollments\\1A1A1A1A-1111-4222-8333-444444444444]\r\n\"EnrollmentType\"=dword:00000006\r\n\"ProviderID\"=\"MS DM Server\"\r\n\"UPN\"=\"anna.muster@contoso.example\"\r\n\"AADTenantID\"=\"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee\"\r\n\r\n[HKEY_LOCAL_MACHINE\\software\\microsoft\\enrollments\\1A1A1A1A-1111-4222-8333-444444444444\\DMClient\\MS DM Server]\r\n\"EntDMID\"=\"22222222-3333-4444-8555-666666666666\"\r\n";

    const MSINFO_DE: &str = "Systeminformationsbericht erstellt am: 12/16/26 14:09:16\r\nSystemname: PC-CONTOSO-7\r\n[Systemübersicht]\r\n\r\nElement\tWert\t\r\nBetriebsystemname\tMicrosoft Windows 11 Enterprise\t\r\nVersion\t10.0.26100 Build 26100\t\r\nSystemname\tPC-CONTOSO-7\t\r\nSystemhersteller\tContoso Devices\t\r\nSystemmodell\tModel 7\t\r\nBIOS-Version/-Datum\tContoso 1.0, 01.01.2026\t\r\n\r\n[Hardwareressourcen]\r\n\r\nVersion\t99\t\r\n";

    #[test]
    fn dsreg_reg_and_msinfo_make_coordinates() {
        let mut f = Facts::default();
        f.extend(from_dsreg(&dsreg::parse(DSREG)));
        f.extend(from_reg(
            &reg::parse(REG),
            "x.zip/(7) RegistryKey HKLM_Software_Microsoft_Enrollments export.reg",
        ));
        f.extend(from_msinfo(MSINFO_DE));
        f.push(package_name(&["C:\\Temp\\DiagLogs-sample.zip".to_string()]));
        let c = f.resolve();
        let get = |k: &str| c.iter().find(|x| x.key == k).map(|x| x.value.as_str());
        assert_eq!(get("host"), Some("PC-CONTOSO-7"));
        assert_eq!(get("fqdn"), Some("PC-CONTOSO-7.contoso.example"));
        assert_eq!(get("os"), Some("Microsoft Windows 11 Enterprise"));
        assert_eq!(get("build"), Some("10.0.26100"));
        assert_eq!(get("model"), Some("Contoso Devices Model 7"));
        assert_eq!(get("join"), Some("Entra joined"));
        assert_eq!(get("upn"), Some("anna.muster@contoso.example"));
        assert_eq!(get("tenant"), Some("Contoso AG"));
        assert_eq!(
            get("tenant_id"),
            Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")
        );
        assert_eq!(
            get("entra_device_id"),
            Some("11111111-2222-4333-8444-555555555555")
        );
        assert_eq!(
            get("intune_device_id"),
            Some("22222222-3333-4444-8555-666666666666")
        );
        assert_eq!(get("package"), Some("DiagLogs-sample.zip"));
        // display order follows KEYS
        let keys: Vec<&str> = c.iter().map(|x| x.key.as_str()).collect();
        assert_eq!(&keys[..3], &["host", "fqdn", "os"]);
        // sources are named
        assert_eq!(c[0].source, SRC_DSREG);
        assert!(c
            .iter()
            .find(|x| x.key == "upn")
            .unwrap()
            .source
            .contains("HKLM_Software_Microsoft_Enrollments"));
        let s = f.sensitive();
        assert!(s.contains(&("host".into(), "PC-CONTOSO-7".into())));
        assert!(s.contains(&("upn".into(), "anna.muster@contoso.example".into())));
    }

    #[test]
    fn missing_values_are_left_out_and_fallbacks_apply() {
        let mut f = Facts::default();
        f.push(Fact::new("host", 3, "pc-contoso-9", SRC_EVTX));
        f.push(Fact::new("upn", 0, "  ", "x"));
        f.push(Fact::new("os", 0, "n/a", "x"));
        let c = f.resolve();
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].key, "host");
        assert_eq!(c[0].source, SRC_EVTX);
        // registry build beats msinfo32 version
        let reg = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion]\r\n\"ProductName\"=\"Windows 10 Enterprise\"\r\n\"CurrentBuild\"=\"26100\"\r\n\"DisplayVersion\"=\"24H2\"\r\n\"UBR\"=dword:00000a2d\r\n";
        let mut f = Facts::default();
        f.extend(from_reg(&reg::parse(reg), "CurrentVersion.reg"));
        f.extend(from_msinfo("System Information report written at: x\r\n[System Summary]\r\nItem\tValue\r\nOS Name\tMicrosoft Windows 11 Enterprise\r\nVersion\t10.0.26100 Build 26100\r\n"));
        let c = f.resolve();
        let get = |k: &str| c.iter().find(|x| x.key == k).map(|x| x.value.as_str());
        assert_eq!(get("build"), Some("26100.2605 (24H2)"));
        assert_eq!(get("os"), Some("Microsoft Windows 11 Enterprise"));
        assert_eq!(get("host"), None);
    }

    #[test]
    fn msinfo_build_has_no_duplicate_build_number() {
        assert_eq!(msinfo_build("10.0.26300 Build 26300"), "10.0.26300");
        assert_eq!(msinfo_build("10.0.22631 build 22631 "), "10.0.22631");
        // unknown forms stay untouched
        assert_eq!(
            msinfo_build("10.0.26300 Build 26301"),
            "10.0.26300 Build 26301"
        );
        assert_eq!(msinfo_build("10.0.26300"), "10.0.26300");
        let f = from_msinfo("System Information report written at: x\r\n[System Summary]\r\nItem\tValue\r\nVersion\t10.0.26300 Build 26300\r\n");
        assert_eq!(
            f.iter()
                .find(|x| x.key == "build")
                .map(|x| x.value.as_str()),
            Some("10.0.26300")
        );
    }

    #[test]
    fn msinfo_detection() {
        assert!(looks_like_msinfo(
            "x/(75) FoldersFiles temp_MDMDiagnostics_msinfo32_log/msinfo32.log",
            MSINFO_DE
        ));
        assert!(!looks_like_msinfo("x/other.log", MSINFO_DE));
        assert!(!looks_like_msinfo(
            "x/msinfo32 output.log",
            "The operation completed"
        ));
    }

    /// Autopilot pre-provisioning / self-deploying: "fooUser@" and "autopilot@"
    /// are placeholder accounts, not the user.
    #[test]
    fn autopilot_placeholder_is_no_user() {
        assert!(is_placeholder_upn("fooUser@contoso.example"));
        assert!(is_placeholder_upn("AUTOPILOT@contoso.example"));
        assert!(!is_placeholder_upn("foouser2@contoso.example"));
        assert!(!is_placeholder_upn("anna.muster@contoso.example"));

        // only the placeholder: no UPN, a device-only enrollment note instead
        let mut f = Facts::default();
        f.push(Fact::new(
            "upn",
            0,
            "fooUser@contoso.example",
            "registry (x)",
        ));
        let c = f.resolve();
        assert!(c.iter().all(|x| x.key != "upn"));
        let e = c.iter().find(|x| x.key == "enrollment").unwrap();
        assert!(e.value.contains("fooUser@contoso.example"), "{}", e.value);
        assert!(e.value.starts_with("device only"), "{}", e.value);
        assert_eq!(e.source, "registry (x)");
        // the domain still identifies the tenant: it is masked, the account is no person
        let s = f.sensitive();
        assert!(
            s.contains(&("domain".into(), "contoso.example".into())),
            "{s:?}"
        );
        assert!(s.iter().all(|(k, _)| k != "upn"), "{s:?}");
        let m = crate::mask::Masker::build([e.value.as_str()], &s);
        let o = m.mask(&e.value);
        assert!(
            o.contains("fooUser@<domain-1>") && !o.contains("contoso"),
            "{o}"
        );

        // a real UPN of another source (even with a worse priority) wins
        f.push(Fact::new(
            "upn",
            1,
            "anna.muster@contoso.example",
            SRC_DSREG,
        ));
        let c = f.resolve();
        let u = c.iter().find(|x| x.key == "upn").unwrap();
        assert_eq!(u.value, "anna.muster@contoso.example");
        assert_eq!(u.source, SRC_DSREG);
        assert!(c.iter().all(|x| x.key != "enrollment"));
    }

    #[test]
    fn system_json_of_the_collector() {
        let of = |v: serde_json::Value| from_system(&v.to_string());
        for s in [
            "Default string",
            "To be filled by O.E.M.",
            "None",
            "0000000",
            "0",
        ] {
            assert!(
                of(serde_json::json!({"device": {"serial": s}})).is_empty(),
                "{s}"
            );
        }
        assert!(from_system("x").is_empty() && of(serde_json::json!([1])).is_empty());
        assert!(of(serde_json::json!({"user": {"upn": null}, "device": 5})).is_empty());
        // dsregcmd wins
        let mut f = Facts::default();
        f.extend(of(
            serde_json::json!({"device": {"hostname": "PC-NEW"}, "entra": {"TenantId": "b"}}),
        ));
        f.extend(from_dsreg(&crate::parse::dsreg::parse(
            "| Device State |\n  AzureAdJoined : YES\n  Device Name : PC-1.contoso.example\n  TenantId : a\n",
        )));
        assert_eq!(f.best("host").unwrap().source, SRC_DSREG);
        assert_eq!(f.best("tenant_id").unwrap().source, SRC_DSREG);
    }
}
