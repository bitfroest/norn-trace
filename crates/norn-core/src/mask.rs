//! Stable masking of personal and tenant data (UPN/e-mail, SID, tenant/device/user IDs,
//! serial numbers, host and user names, user profile paths).
//!
//! Same value → same placeholder within one analysis. App/policy GUIDs are kept
//! because they are needed to correlate flows; only GUIDs seen in an identity
//! context (tenant, device, user, account, enrollment) are masked everywhere.
//!
//! File paths (`mask_path`) are stricter: every GUID and the user/host part of
//! a folder is masked, only the file name stays readable.

use regex::{Captures, Regex};
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const GUID: &str = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";

struct Patterns {
    email: Regex,
    sid: Regex,
    user_path: Regex,
    domain_user: Regex,
    id_guid: Regex,
    telemetry: Regex,
    any_guid: Regex,
    serial: Regex,
    host: Regex,
    unc: Regex,
    home: Regex,
    mdm_user: Regex,
}

fn pats() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        email: Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}").unwrap(),
        sid: Regex::new(r"\bS-1-(?:5-21|12-1)(?:-\d+){3,5}\b").unwrap(),
        user_path: Regex::new(r#"(?i)\b([A-Z]:(?:\\+|/+)Users(?:\\+|/+))([^\\/"'\s<>:|?*]+)"#).unwrap(),
        domain_user: Regex::new(
            r"(?i)((?:user name is|user ?name\s*[:=]|impersonation:|logged[- ]on user\s*[:=]?|account\s*[:=]|run as\s*[:=]?|for user)\s*)([A-Za-z0-9][A-Za-z0-9_.\-]{0,30}\\[A-Za-z0-9_.\-$]{1,64})",
        )
        .unwrap(),
        id_guid: Regex::new(&format!(
            r#"(?i)(?:tenant ?id|aadtenantid|tenant|device ?id|aaddeviceid|intunedeviceid|entdmid|account ?id|user ?id|userid|for user|user with id|user|enrollment ?id|object ?id|session id|accountid|deviceid)["'\s:=\[{{]{{0,8}}(?:is\s+|=\s*)?\{{?({GUID})"#
        ))
        .unwrap(),
        telemetry: Regex::new(r#"Colmetadata"#).unwrap(),
        any_guid: Regex::new(GUID).unwrap(),
        serial: Regex::new(r#"(?i)\b(serial ?number|serialnumber|systemserialnumber|serial)(\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9\-]{4,40})"#).unwrap(),
        host: Regex::new(r#"(?i)\b(computer ?name|device ?name|host ?name|machine ?name|computername|devicename|hostname)(\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9][A-Za-z0-9\-]{1,62})"#).unwrap(),
        // \\server\share (not \\?\ or \\.\, not the doubled backslash of "C:\\dir")
        unc: Regex::new(r#"(^|[\s"'=(\[,;])(\\\\|//)([A-Za-z0-9][A-Za-z0-9.\-]{0,62})(?:([\\/])([^\\/\s"'<>|]+))?"#).unwrap(),
        // profile folder anywhere in a path: "/home/<name>", "Users/<name>", "Users\<name>"
        home: Regex::new(r#"(?i)(^|[\s"'=(\[,;/\\])(home|Users)([/\\]+)([^/\\\s"'<>|]+)"#).unwrap(),
        // folder names of MDM diagnostics packages: "(66) FoldersFiles Users_<name>_AppData_..."
        mdm_user: Regex::new(r#"(?i)((?:^|[\s/\\_])Users_)([^_/\\\s]+)"#).unwrap(),
    })
}

#[derive(Debug, Default, Clone)]
pub struct Masker {
    enabled: bool,
    map: HashMap<(String, String), String>,
    counters: HashMap<String, usize>,
    sensitive_guids: HashSet<String>,
    literals: Vec<(String, String)>,
    literal_re: Option<Regex>,
}

impl Masker {
    pub fn disabled() -> Self {
        Masker::default()
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Build from the corpus (all messages and file paths), in order.
    /// `literals`: known sensitive values (kind, value), e.g. device name from dsregcmd.
    pub fn build<'a, I: IntoIterator<Item = &'a str>>(
        texts: I,
        literals: &[(String, String)],
    ) -> Self {
        let mut m = Masker {
            enabled: true,
            ..Default::default()
        };
        for (kind, v) in literals {
            let v = v.trim();
            if v.len() >= 3 {
                let ph = m.assign(kind, v);
                m.literals.push((v.to_lowercase(), ph));
            }
        }
        let p = pats();
        for t in texts {
            for c in p.id_guid.captures_iter(t) {
                let g = c[1].to_lowercase();
                if m.sensitive_guids.insert(g.clone()) {
                    m.assign("id", &g);
                }
            }
            if p.telemetry.is_match(t) {
                for g in p.any_guid.find_iter(t) {
                    let g = g.as_str().to_lowercase();
                    if m.sensitive_guids.insert(g.clone()) {
                        m.assign("id", &g);
                    }
                }
            }
            for x in p.email.find_iter(t) {
                m.assign("upn", x.as_str());
            }
            for x in p.sid.find_iter(t) {
                m.assign("sid", x.as_str());
            }
            for c in p.user_path.captures_iter(t) {
                if !is_builtin_profile(&c[2]) {
                    m.assign("user", &c[2]);
                }
            }
            for c in p.mdm_user.captures_iter(t) {
                if !is_builtin_profile(&c[2]) {
                    m.assign("user", &c[2]);
                }
            }
            for c in p.domain_user.captures_iter(t) {
                m.assign("account", &c[2]);
            }
            for c in p.serial.captures_iter(t) {
                m.assign("serial", &c[3]);
            }
            for c in p.host.captures_iter(t) {
                m.assign("host", &c[3]);
            }
            for c in p.unc.captures_iter(t) {
                m.assign("host", &c[3]);
                if let Some(share) = c.get(5) {
                    m.assign("share", share.as_str());
                }
            }
        }
        if !m.literals.is_empty() {
            let mut lits: Vec<&String> = m.literals.iter().map(|x| &x.0).collect();
            lits.sort_by_key(|s| std::cmp::Reverse(s.len()));
            let alt: Vec<String> = lits.iter().map(|s| regex::escape(s)).collect();
            m.literal_re = Regex::new(&format!("(?i){}", alt.join("|"))).ok();
        }
        m
    }

    fn assign(&mut self, kind: &str, value: &str) -> String {
        let key = (kind.to_string(), value.to_lowercase());
        if let Some(p) = self.map.get(&key) {
            return p.clone();
        }
        let n = self.counters.entry(kind.to_string()).or_insert(0);
        *n += 1;
        let ph = format!("<{kind}-{n}>");
        self.map.insert(key, ph.clone());
        ph
    }

    fn get(&self, kind: &str, value: &str) -> String {
        match self.map.get(&(kind.to_string(), value.to_lowercase())) {
            Some(p) => p.clone(),
            None => format!("<{kind}-x{:04x}>", fnv(&value.to_lowercase()) & 0xffff),
        }
    }

    /// Number of distinct masked values per kind.
    pub fn stats(&self) -> Vec<(String, usize)> {
        let mut v: Vec<(String, usize)> =
            self.counters.iter().map(|(k, n)| (k.clone(), *n)).collect();
        v.sort();
        v
    }

    pub fn mask(&self, s: &str) -> String {
        if !self.enabled {
            return s.to_string();
        }
        let p = pats();
        let mut out = s.to_string();
        if let Some(re) = &self.literal_re {
            out = re
                .replace_all(&out, |c: &Captures| {
                    let v = c[0].to_lowercase();
                    self.literals
                        .iter()
                        .find(|(l, _)| *l == v)
                        .map(|(_, ph)| ph.clone())
                        .unwrap_or_else(|| "<masked>".into())
                })
                .into_owned();
        }
        out = p
            .email
            .replace_all(&out, |c: &Captures| self.get("upn", &c[0]))
            .into_owned();
        out = p
            .sid
            .replace_all(&out, |c: &Captures| self.get("sid", &c[0]))
            .into_owned();
        out = p
            .user_path
            .replace_all(&out, |c: &Captures| {
                if is_builtin_profile(&c[2]) {
                    c[0].to_string()
                } else {
                    format!("{}{}", &c[1], self.get("user", &c[2]))
                }
            })
            .into_owned();
        out = p
            .domain_user
            .replace_all(&out, |c: &Captures| {
                format!("{}{}", &c[1], self.get("account", &c[2]))
            })
            .into_owned();
        out = p
            .serial
            .replace_all(&out, |c: &Captures| {
                format!("{}{}{}", &c[1], &c[2], self.get("serial", &c[3]))
            })
            .into_owned();
        out = p
            .host
            .replace_all(&out, |c: &Captures| {
                format!("{}{}{}", &c[1], &c[2], self.get("host", &c[3]))
            })
            .into_owned();
        out = p
            .unc
            .replace_all(&out, |c: &Captures| {
                let share = match (c.get(4), c.get(5)) {
                    (Some(sep), Some(share)) => {
                        format!("{}{}", sep.as_str(), self.get("share", share.as_str()))
                    }
                    _ => String::new(),
                };
                format!("{}{}{}{share}", &c[1], &c[2], self.get("host", &c[3]))
            })
            .into_owned();
        if !self.sensitive_guids.is_empty() {
            out = p
                .any_guid
                .replace_all(&out, |c: &Captures| {
                    let g = c[0].to_lowercase();
                    if self.sensitive_guids.contains(&g) {
                        self.get("id", &g)
                    } else {
                        c[0].to_string()
                    }
                })
                .into_owned();
        }
        out
    }

    /// Mask a file path (inside the package or on disk): the folder part gets
    /// the normal masking (user profile, UNC host and share, known host and
    /// tenant names) plus every GUID, the user of a home directory and the
    /// "Users_<name>_" folders of MDM diagnostics packages; the file name only the normal masking, so
    /// it stays readable ("IntuneManagementExtension.log").
    pub fn mask_path(&self, path: &str) -> String {
        if !self.enabled {
            return path.to_string();
        }
        let p = pats();
        let cut = path.rfind(['/', '\\']).map(|i| i + 1).unwrap_or(0);
        let (dir, name) = path.split_at(cut);
        if dir.is_empty() {
            return self.mask(name);
        }
        let mut d = self.mask(dir);
        d = p
            .home
            .replace_all(&d, |c: &Captures| {
                if is_builtin_profile(&c[4]) {
                    c[0].to_string()
                } else {
                    format!("{}{}{}{}", &c[1], &c[2], &c[3], self.get("user", &c[4]))
                }
            })
            .into_owned();
        d = p
            .mdm_user
            .replace_all(&d, |c: &Captures| {
                if is_builtin_profile(&c[2]) {
                    c[0].to_string()
                } else {
                    format!("{}{}", &c[1], self.get("user", &c[2]))
                }
            })
            .into_owned();
        d = p
            .any_guid
            .replace_all(&d, |c: &Captures| self.get("id", &c[0].to_lowercase()))
            .into_owned();
        format!("{d}{}", self.mask(name))
    }
}

fn is_builtin_profile(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "public"
            | "default"
            | "default user"
            | "all users"
            | "defaultuser0"
            | "<user"
            | "%username%"
    ) || name.starts_with('<')
}

fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    h
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_and_complete() {
        let lines = [
            r#"User account retrieval for anna.muster@contoso.example in C:\Users\amuster\AppData"#,
            r#"{"UserId":"11111111-2222-3333-4444-555555555555","AppId":"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"}"#,
            "SID S-1-12-1-1111111111-2222222222-3333333333-4444444444 again anna.muster@contoso.example",
            "After impersonation: CONTOSO\\amuster",
            "SerialNumber: ABC123XYZ and ComputerName=PC-CONTOSO-01",
            "Processing app aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee for user 11111111-2222-3333-4444-555555555555",
        ];
        let m = Masker::build(
            lines.iter().copied(),
            &[("tenant".into(), "Contoso AG".into())],
        );
        let out: Vec<String> = lines.iter().map(|l| m.mask(l)).collect();
        assert!(out[0].contains("<upn-1>") && out[0].contains(r"C:\Users\<user-1>\AppData"));
        assert!(!out[1].contains("11111111-2222") && out[1].contains("aaaaaaaa-bbbb"));
        assert!(out[2].contains("<sid-1>") && out[2].contains("<upn-1>"));
        assert!(out[3].contains("<account-1>") && !out[3].contains("amuster"));
        assert!(out[4].contains("<serial-1>") && out[4].contains("<host-1>"));
        assert!(out[5].contains("<id-1>") && out[5].contains("aaaaaaaa-bbbb"));
        assert_eq!(m.mask("Firma Contoso AG"), "Firma <tenant-1>");
        // stable: same value same placeholder
        assert_eq!(m.mask("anna.muster@contoso.example"), "<upn-1>");
    }

    #[test]
    fn disabled_passes_through() {
        let m = Masker::disabled();
        assert_eq!(m.mask("a@b.example"), "a@b.example");
        let p = r"\\fs01\homes$\amuster\IntuneManagementExtension.log";
        assert_eq!(m.mask_path(p), p);
    }

    /// Source paths: folders are masked (profile, UNC host and share, GUIDs,
    /// known host and tenant names), the file name stays readable.
    #[test]
    fn paths_mask_folders_keep_file_name() {
        let tenant = "00000000-aaaa-4bbb-8ccc-000000000001";
        let paths = [
            r"C:\Users\amuster\AppData\Local\Temp\MSI4f2a1.LOG".to_string(),
            r"\\fs01.contoso.example\homes$\IntuneManagementExtension.log".to_string(),
            format!("DiagLogs-PC-CONTOSO-01-20261217.zip/(71) FoldersFiles Enrollments_{tenant}/AgentExecutor.log"),
            "diag.zip/(66) FoldersFiles Users_amuster_AppData_Local_Temp/MSI4f2a1.LOG".to_string(),
            "/home/amuster/Downloads/diag.zip".to_string(),
            "logs/Users/amuster/AppData/Local/Temp/setup.log".to_string(),
            "C:/Users/amuster/Desktop/Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx".to_string(),
            "(12) Events Application.evtx".to_string(),
            "diag.zip/C_Users_Public_Documents/x.log".to_string(),
        ];
        let m = Masker::build(
            paths.iter().map(|s| s.as_str()),
            &[("host".into(), "PC-CONTOSO-01".into())],
        );
        let out: Vec<String> = paths.iter().map(|p| m.mask_path(p)).collect();
        for o in &out {
            for leak in ["amuster", "fs01", "homes$", tenant, "PC-CONTOSO-01"] {
                assert!(!o.contains(leak), "{leak} in {o}");
            }
        }
        assert_eq!(out[0], r"C:\Users\<user-1>\AppData\Local\Temp\MSI4f2a1.LOG");
        assert!(
            out[1].starts_with(r"\\<host-") && out[1].ends_with(r"\IntuneManagementExtension.log"),
            "{}",
            out[1]
        );
        assert!(out[1].contains("<share-"), "{}", out[1]);
        assert!(
            out[2].starts_with("DiagLogs-<host-1>-20261217.zip/(71) FoldersFiles Enrollments_<id-"),
            "{}",
            out[2]
        );
        assert!(out[2].ends_with("/AgentExecutor.log"), "{}", out[2]);
        assert_eq!(
            out[3],
            "diag.zip/(66) FoldersFiles Users_<user-1>_AppData_Local_Temp/MSI4f2a1.LOG"
        );
        assert_eq!(out[4], "/home/<user-1>/Downloads/diag.zip");
        assert_eq!(out[5], "logs/Users/<user-1>/AppData/Local/Temp/setup.log");
        assert!(out[6].ends_with(
            "/Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider%4Admin.evtx"
        ));
        // nothing personal: unchanged
        assert_eq!(out[7], paths[7]);
        assert_eq!(out[8], paths[8]);
        // the same UNC host in a message is masked with the same placeholder
        let host_ph = out[1][2..].split('\\').next().unwrap().to_string();
        let msg = m.mask(r"copy from \\fs01.contoso.example\homes$ failed");
        assert!(
            msg.contains(&host_ph) && !msg.contains("fs01") && !msg.contains("homes$"),
            "{msg}"
        );
        // a local path with doubled backslashes is no UNC path
        assert_eq!(
            m.mask(r#"path "C:\\Windows\\Temp""#),
            r#"path "C:\\Windows\\Temp""#
        );
    }
}
