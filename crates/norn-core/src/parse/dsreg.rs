//! `dsregcmd /status` output: join and PRT state.

/// Keys shown in the report (values of other keys may be personal data).
pub const SHOWN: &[&str] = &[
    "AzureAdJoined",
    "EnterpriseJoined",
    "DomainJoined",
    "Virtual Desktop",
    "DeviceAuthStatus",
    "TpmProtected",
    "DeviceCertificateValidity",
    "KeyProvider",
    "MdmUrl",
    "MdmComplianceUrl",
    "WorkplaceJoined",
    "AzureAdPrt",
    "AzureAdPrtUpdateTime",
    "AzureAdPrtExpiryTime",
    "EnterprisePrt",
    "NgcSet",
    "WamDefaultSet",
    "IsDeviceJoined",
    "IsUserAzureAD",
    "PolicyEnabled",
    "DeviceEligible",
    "SessionIsNotRemote",
    "CertEnrollment",
    "PreReqResult",
    "Client ErrorCode",
    "Server ErrorCode",
    "Attempt Status",
    "Server Message",
];

/// Keys whose values are sensitive and feed the masker as literals.
pub const SENSITIVE: &[(&str, &str)] = &[
    ("Device Name", "host"),
    ("DomainName", "domain"),
    ("TenantName", "tenant"),
    ("Executing Account Name", "account"),
];

#[derive(Debug, Default, Clone)]
pub struct DsregState {
    pub values: Vec<(String, String)>,
}

impl DsregState {
    pub fn get(&self, k: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }
    /// Account that ran the command: `DOMAIN\name` of "DOMAIN\name, name@domain".
    pub fn account(&self) -> Option<&str> {
        let a = self
            .get("Executing Account Name")?
            .split(", ")
            .next()?
            .trim();
        (!a.is_empty()).then_some(a)
    }
}

/// Rows of the report for the outputs of a package (file, state): the first in
/// full with its file and account, files with the same values next to it; of
/// any other output only the values that differ from the first.
/// `text` and `path` mask values and file paths.
pub fn rows(
    outputs: &[(String, DsregState)],
    text: &dyn Fn(&str) -> String,
    path: &dyn Fn(&str) -> String,
) -> Vec<(String, String)> {
    let shown = |s: &DsregState| -> Vec<Option<String>> {
        SHOWN.iter().map(|k| s.get(k).map(String::from)).collect()
    };
    // values shown -> the outputs that have them, in the order of the package
    let mut groups: Vec<(Vec<Option<String>>, Vec<String>)> = Vec::new();
    for (file, state) in outputs {
        let source = match state.account() {
            Some(a) => format!("{} (as {})", path(file), text(a)),
            None => path(file),
        };
        let values = shown(state);
        match groups.iter_mut().find(|g| g.0 == values) {
            Some(g) => g.1.push(source),
            None => groups.push((values, vec![source])),
        }
    }
    let mut out = Vec::new();
    for (n, (values, sources)) in groups.iter().enumerate() {
        let name = match n {
            0 => "dsregcmd".to_string(),
            1 => "dsregcmd, other output".to_string(),
            n => format!("dsregcmd, other output {n}"),
        };
        out.push((format!("{name}: Source"), sources.join("; ")));
        for (i, key) in SHOWN.iter().enumerate() {
            let value = match &values[i] {
                same if n > 0 && *same == groups[0].0[i] => continue,
                Some(v) => text(v),
                None if n > 0 => "(not in this output)".to_string(),
                None => continue,
            };
            out.push((format!("{name}: {key}"), value));
        }
    }
    out
}

pub fn looks_like(text: &str) -> bool {
    text.contains("AzureAdJoined :")
        || text.contains("Device State") && text.contains("AzureAdJoined")
}

pub fn parse(text: &str) -> DsregState {
    let mut s = DsregState::default();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(" : ") else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        if k.is_empty() || k.len() > 40 {
            continue;
        }
        if s.values.iter().any(|(a, _)| a == k) {
            continue;
        }
        s.values.push((k.to_string(), v.to_string()));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_status() {
        let t = "+----------------------------------------------------------------------+\n| Device State                                                         |\n+----------------------------------------------------------------------+\n\n             AzureAdJoined : YES\n          EnterpriseJoined : NO\n              DomainJoined : NO\n               Device Name : PC-CONTOSO-7\n                    MdmUrl : https://enrollment.manage.microsoft.com/enrollmentserver/discovery.svc\n                AzureAdPrt : NO\n";
        assert!(looks_like(t));
        let s = parse(t);
        assert_eq!(s.get("AzureAdJoined"), Some("YES"));
        assert_eq!(s.get("AzureAdPrt"), Some("NO"));
        assert_eq!(s.get("Device Name"), Some("PC-CONTOSO-7"));
    }
}
