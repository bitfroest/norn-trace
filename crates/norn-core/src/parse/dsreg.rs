//! `dsregcmd /status` output: join and PRT state.

use crate::model::{is_authority, is_system_name, Account, Elevated, ExecContext};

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
    /// Who ran the command. The user part of the output describes this account.
    pub fn execution(&self) -> ExecContext {
        let (owner, name) = self.account();
        let built_in = is_authority(owner);
        let context = self.get("User Context").unwrap_or("").to_ascii_uppercase();
        let mut x = if name.ends_with('$')
            || name.eq_ignore_ascii_case("SYSTEM")
            || built_in && is_system_name(name)
        {
            ExecContext::named("system", None)
        } else if !name.is_empty() && !built_in || name.is_empty() && context.ends_with(" USER") {
            ExecContext::named("user", None)
        } else {
            ExecContext::default()
        };
        // Only there when a hybrid join failed. "SYSTEM" is how the diagnostics
        // ran: a user gets it, too, from an elevated prompt, so it tells the
        // rights and not the account.
        if x.account != Account::System {
            x.elevated = match context.as_str() {
                "SYSTEM" | "ELEVATED USER" => Elevated::Yes,
                "UN-ELEVATED USER" => Elevated::No,
                _ => Elevated::Unknown,
            };
        }
        x
    }

    /// A local account of the device ran the command.
    pub fn local_account(&self) -> bool {
        let (owner, _) = self.account();
        !owner.is_empty()
            && self
                .get("Device Name")
                .is_some_and(|n| n.eq_ignore_ascii_case(owner))
    }

    /// Domain or device and name of "CONTOSO\\kim, kim@contoso.example".
    fn account(&self) -> (&str, &str) {
        let account = self.get("Executing Account Name").unwrap_or("");
        let first = account.split(',').next().unwrap_or("").trim();
        first.split_once('\\').unwrap_or(("", first))
    }

    pub fn get(&self, k: &str) -> Option<&str> {
        self.values
            .iter()
            .find(|(a, _)| a == k)
            .map(|(_, v)| v.as_str())
    }

    /// Account that ran the command: `DOMAIN\name` of "DOMAIN\name, name@domain".
    pub fn account_name(&self) -> Option<&str> {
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
    // who ran it, then the values shown
    let shown = |s: &DsregState| -> Vec<Option<String>> {
        std::iter::once(s.execution().text())
            .chain(SHOWN.iter().map(|k| s.get(k).map(String::from)))
            .collect()
    };
    // values shown -> the outputs that have them, in the order of the package
    let mut groups: Vec<(Vec<Option<String>>, Vec<String>)> = Vec::new();
    for (file, state) in outputs {
        let source = match state.account_name() {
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
        for (i, key) in std::iter::once(&"ran as").chain(SHOWN).enumerate() {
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

    /// Who ran the command, from the account name; the elevation only from
    /// "User Context", which is there when a hybrid join failed (#45).
    #[test]
    fn says_who_ran_it() {
        use Account::{System, Unknown as NoAccount, User};
        use Elevated::{No, Unknown, Yes};
        let ran = |account: &str, context: &str| {
            let mut t = String::from("| Device State |\n AzureAdJoined : YES\n");
            for (k, v) in [
                ("Executing Account Name", account),
                ("User Context", context),
            ] {
                if !v.is_empty() {
                    t += &format!(" {k} : {v}\n");
                }
            }
            let x = parse(&t).execution();
            (x.account, x.elevated)
        };
        let computer = "CONTOSO\\PC-CONTOSO-7$, PC-CONTOSO-7$@contoso.example";
        let user = "CONTOSO\\kim, kim@contoso.example";
        for (account, context, want) in [
            (computer, "", (System, Yes)),
            ("NT AUTHORITY\\SYSTEM", "", (System, Yes)),
            ("NT-AUTORITÄT\\SYSTEM", "", (System, Yes)),
            ("AUTORITE NT\\Système", "", (System, Yes)),
            ("NT AUTHORITY\\SISTEMA", "", (System, Yes)),
            // a person can have that name
            ("CONTOSO\\sistema", "", (User, Unknown)),
            (user, "", (User, Unknown)),
            ("kim@contoso.example", "", (User, Unknown)),
            ("NT AUTHORITY\\LOCAL SERVICE", "", (NoAccount, Unknown)),
            ("", "", (NoAccount, Unknown)),
            (user, "UN-ELEVATED User", (User, No)),
            (user, "ELEVATED User", (User, Yes)),
            ("", "UN-ELEVATED User", (User, No)),
            // the diagnostics run as SYSTEM when a user starts the command
            // from an elevated prompt: that names no account
            (user, "SYSTEM", (User, Yes)),
            ("", "SYSTEM", (NoAccount, Yes)),
            (computer, "SYSTEM", (System, Yes)),
        ] {
            assert_eq!(ran(account, context), want, "{account:?} {context:?}");
        }
    }
}
