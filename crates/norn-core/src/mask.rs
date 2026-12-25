//! Stable masking of personal and tenant data (UPN/e-mail, SID, tenant/device/user IDs,
//! serial numbers, host and user names, user profile paths).
//!
//! Same value → same placeholder within one analysis. App/policy GUIDs are kept
//! because they are needed to correlate flows; only GUIDs seen in an identity
//! context (tenant, device, user, account, enrollment) are masked everywhere.
//!
//! File paths (`mask_path`) are stricter: every GUID and the user/host part of
//! a folder is masked, only the file name stays readable.
//!
//! Parts learned only from an identity-bearing file name (kind `name`, e.g. the
//! other parts of "Tool_1.0_XYZ_<host>.log") are masked in file and folder names
//! only, not in free text: they are usually packaging or product words that
//! would otherwise make every message unreadable.
//!
//! Secrets (passwords, tokens, keys: [`crate::secrets`]) go first. They get no
//! number and are not remembered: nothing can turn `<redacted:KIND>` back.

use crate::secrets::mask_secrets;
use regex::{Captures, Regex};
use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const GUID: &str = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";

struct Patterns {
    email: Regex,
    sid: Regex,
    user_path: Regex,
    domain_user: Regex,
    psadt_user: Regex,
    switch_user: Regex,
    id_guid: Regex,
    telemetry: Regex,
    any_guid: Regex,
    serial: Regex,
    host: Regex,
    unc: Regex,
    unc_home: Regex,
    home: Regex,
    mdm_user: Regex,
    onedrive: Regex,
    host_like: Regex,
    diaglogs: Regex,
    device_hash: Regex,
    fqdn_dir: Regex,
    evt_user: Regex,
    placeholder: Regex,
    after_secret: Regex,
    cloud_host: Regex,
    proxy_value: Regex,
    proxy_host: Regex,
}

const NAME: &str = r#"[^\\/"'\s<>:|?*]+"#;

fn pats() -> &'static Patterns {
    static P: OnceLock<Patterns> = OnceLock::new();
    P.get_or_init(|| Patterns {
        email: Regex::new(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,}").unwrap(),
        sid: Regex::new(r"\bS-1-(?:5-21|12-1)(?:-\d+){3,5}\b").unwrap(),
        // "C:\Users\<name>": a name with spaces only when a separator follows
        user_path: Regex::new(&format!(
            r#"(?i)\b([A-Z]:(?:\\+|/+)Users(?:\\+|/+))(?:({NAME}(?: {NAME}){{1,3}})([\\/])|({NAME}))"#
        ))
        .unwrap(),
        domain_user: Regex::new(
            r"(?i)((?:user name is|user ?name\s*[:=]|impersonation:|logged[- ]on user\s*[:=]?|account\s*[:=]|run as\s*[:=]?|for user)\s*)([A-Za-z0-9][A-Za-z0-9_.\-]{0,30}\\[A-Za-z0-9_.\-$]{1,64})",
        )
        .unwrap(),
        // PSAppDeployToolkit: "Current User is [CONTOSO\kim]", "The active logged
        // on user [CONTOSO\kim]", "NTAccount : CONTOSO\kim"; the name can hold blanks
        psadt_user: Regex::new(
            r"(?i)(\b(?:users?|account)\b[^\[\]\r\n]{0,60}\[|\bNTAccount\s*:\s*)([\w.\-]{1,64})\\([^\[\]\\/:;,\r\n]{1,64})(\]|[\r\n]|$)",
        )
        .unwrap(),
        // "net use X: \\\\srv\\share /user:CONTOSO\\kim", "/u:kim@contoso", in quotes too
        // the command may go on in the next line there
        switch_user: Regex::new(r#"(?i)(?:^|[\s"'`(\[{,;=>|&])/(?:user|u):(?:[\^`]\r?\n[ \t]*){0,8}"#).unwrap(),
        id_guid: Regex::new(&format!(
            r#"(?i)(?:tenant ?id|aadtenantid|tenant|device ?id|aaddeviceid|intunedeviceid|entdmid|account ?id|user ?id|userid|for user|user with id|user|enrollment ?id|object ?id|session id|accountid|deviceid)["'\s:=\[{{]{{0,8}}(?:is\s+|=\s*)?\{{?({GUID})"#
        ))
        .unwrap(),
        telemetry: Regex::new(r#"Colmetadata"#).unwrap(),
        any_guid: Regex::new(GUID).unwrap(),
        serial: Regex::new(r#"(?i)\b(serial ?number|serialnumber|systemserialnumber|serial)(\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9\-]{4,40})"#).unwrap(),
        host: Regex::new(r#"(?i)\b(computer ?name|device ?name|host ?name|machine ?name|computername|devicename|hostname)(\s*["']?\s*[:=]\s*["']?)([A-Za-z0-9][A-Za-z0-9\-]{1,62})"#).unwrap(),
        // \\server\share (not \\?\ or \\.\, not the doubled backslash of "C:\\dir"),
        // also JSON-escaped (\\\\server\\share) and after "word:" or ">"
        unc: Regex::new(r#"(^|[\s"'=(\[,;>]|[A-Za-z0-9_]{2}:)(\\\\\\\\|\\\\|//)([A-Za-z0-9][A-Za-z0-9.\-]{0,62})(?:(\\\\|[\\/])([^\\/\s"'<>|]+))?"#).unwrap(),
        // \\server\homes$\<name>: the folder below a home/users/profile share is a user
        unc_home: Regex::new(r#"(?i)((?:\\\\|//)[A-Za-z0-9][A-Za-z0-9.\-]*[\\/]+(?:home|users|profile)[^\\/\s]*[\\/]+)([^\\/"'<>|]+)"#).unwrap(),
        // profile folder anywhere in a path: "/home/<name>", "Users/<name>", "Users\<name>"
        // (a path segment: the name runs up to the next separator, spaces included)
        home: Regex::new(r#"(?i)(^|[\s"'=(\[,;/\\])(home|homes|Users|Documents and Settings)([/\\]+)([^/\\"'<>|]+)"#).unwrap(),
        // folder names of MDM diagnostics packages: "(66) FoldersFiles Users_<name>_AppData_...";
        // the name runs up to a known profile subfolder, else to the end of the folder name
        mdm_user: Regex::new(r#"(?i)((?:^|[\s/\\_])(?:Users|Documents and Settings)_)([^/\\]+?)(_(?:AppData|Desktop|Documents|Downloads|OneDrive|Temp|Pictures|Music|Videos|Favorites|Links|Contacts|Searches|Saved Games|NTUSER|Local|Roaming)(?:[_/\\ ]|$)|[/\\]|$)"#).unwrap(),
        // "OneDrive - <company>"
        onedrive: Regex::new(r#"(?i)(OneDrive - )([^_/\\]+)"#).unwrap(),
        // device names in path parts: "ZZHOST-777", "PC-CONTOSO-01", "DESKTOP-AB12CD"
        host_like: Regex::new(r#"(^|[^A-Za-z0-9<])([A-Z][A-Z0-9]{1,14}(?:-[A-Z0-9]{1,15})+)"#).unwrap(),
        // Intune standard package name "DiagLogs-<device>-<timestamp>.zip"
        diaglogs: Regex::new(r#"(?i)DiagLogs-([A-Za-z0-9][A-Za-z0-9\-]{0,62}?)-\d{8}(?:[-T_]?\d{4,6})?"#).unwrap(),
        // "DeviceHash_<device>.csv"
        device_hash: Regex::new(r#"(?i)DeviceHash_([^._/\\]+)"#).unwrap(),
        // a folder named like a DNS name: "intra.contoso.example"
        // event data "SubjectUserName=x", "TargetUserName=x", "AccountName=x",
        // "SamAccountName=x" as rendered from EventData (key=value; key=value)
        evt_user: Regex::new(r"(?i)\b([A-Za-z]*UserName|AccountName|SamAccountName)=([^;\r\n]+)").unwrap(),
        // a placeholder written by an earlier masking run: "<user-3>"
        placeholder: Regex::new(r"<([a-z]{2,12})-(\d{1,5})>").unwrap(),
        // "https://name:<redacted:url-password>@host.example"
        after_secret: Regex::new(r"(<redacted:url-(?:password|token)>@)([A-Za-z0-9\-]+(?:\.[A-Za-z0-9\-]+)*\.[A-Za-z]{2,})").unwrap(),
        // cloud resources carry a name the customer chose: "contoso.sharepoint.com"
        cloud_host: Regex::new(r"(?i)\b[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.(?:(?:blob|file|queue|table|dfs|web)\.core\.windows\.net|vault\.azure\.net|azurewebsites\.net|azurefd\.net|azureedge\.net|azure-api\.net|cloudapp\.azure\.com|sharepoint\.com)\b").unwrap(),
        // the value of a proxy setting: "Proxy Server(s) : proxy.contoso.example:8080",
        // "ProxyServer=http=web-gw:3128", "autoconfiguration url=https://…"
        proxy_value: Regex::new(r#"(?i)(?:auto ?config(?:uration)?[ _]?url|proxy(?:[ _\-]?(?:server|override|bypass|address|url|list))?(?:\(s\))?)["']?\s*[:=]\s*["']?([^\s"'<>]+)"#).unwrap(),
        // a host in it: with a domain, or with a port
        proxy_host: Regex::new(r"(?i)^([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)*\.[a-z][a-z0-9\-]+|[a-z][a-z0-9\-]*)(:\d{2,5})?[.\])]*$").unwrap(),
        fqdn_dir: Regex::new(r#"(?i)(^|[/\\])([a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+\.([a-z]{2,10}))([/\\])"#).unwrap(),
    })
}

/// Kinds whose values, once found anywhere, are masked as words everywhere.
const LIT_KINDS: &[&str] = &[
    "user", "host", "share", "account", "org", "domain", "serial", "upn", "tenant",
];

/// Kinds whose values are masked as words in file and folder names only.
const PATH_LIT_KINDS: &[&str] = &["name"];

/// Words that are never treated as identity literals (they would mask the whole report).
const STOP_WORDS: &[&str] = &[
    "windows",
    "microsoft",
    "system",
    "system32",
    "programdata",
    "program files",
    "users",
    "user",
    "appdata",
    "local",
    "roaming",
    "temp",
    "logs",
    "log",
    "intune",
    "http",
    "https",
    "www",
    "localhost",
    "admin$",
    "ipc$",
    "home",
    "homes",
    "public",
    "default",
];

/// Legal forms at the end of a company name, in lower case and without dots.
const LEGAL_FORMS: &[&str] = &[
    "a/s",
    "ab",
    "ag",
    "aps",
    "as",
    "asa",
    "bv",
    "corp",
    "corporation",
    "eg",
    "gesmbh",
    "gmbh",
    "inc",
    "kg",
    "kgaa",
    "limited",
    "llc",
    "llp",
    "ltd",
    "nv",
    "ohg",
    "oy",
    "oyj",
    "plc",
    "pty",
    "sa",
    "sarl",
    "sas",
    "se",
    "spa",
    "srl",
    "sàrl",
    "ug",
];

/// Ordinary words company names are made of. A short form of nothing but these
/// would be replaced all over the logs.
const COMPANY_WORDS: &[&str] = &[
    "academy",
    "agency",
    "analytics",
    "application",
    "applications",
    "automation",
    "bridge",
    "building",
    "business",
    "capital",
    "central",
    "client",
    "cloud",
    "commerce",
    "communication",
    "communications",
    "company",
    "computer",
    "computers",
    "computing",
    "connect",
    "consulting",
    "container",
    "control",
    "corporate",
    "customer",
    "customers",
    "database",
    "delivery",
    "deployment",
    "design",
    "desktop",
    "development",
    "device",
    "devices",
    "digital",
    "distribution",
    "document",
    "documents",
    "education",
    "electronics",
    "energie",
    "energy",
    "engineering",
    "enterprise",
    "enterprises",
    "europe",
    "express",
    "factory",
    "finance",
    "financial",
    "foundation",
    "general",
    "germany",
    "global",
    "group",
    "gruppe",
    "hardware",
    "health",
    "holding",
    "holdings",
    "hosting",
    "industrial",
    "industrie",
    "industries",
    "industry",
    "informatik",
    "information",
    "innovation",
    "innovations",
    "insurance",
    "integration",
    "intelligence",
    "international",
    "internet",
    "investment",
    "laboratories",
    "library",
    "logistics",
    "logistik",
    "machine",
    "maintenance",
    "management",
    "manufacturing",
    "marketing",
    "medical",
    "mobile",
    "monitoring",
    "national",
    "network",
    "networks",
    "office",
    "operations",
    "package",
    "packaging",
    "partner",
    "partners",
    "performance",
    "personal",
    "platform",
    "portal",
    "power",
    "printing",
    "production",
    "products",
    "professional",
    "program",
    "programs",
    "project",
    "projects",
    "provider",
    "public",
    "quality",
    "remote",
    "research",
    "resources",
    "schweiz",
    "science",
    "secure",
    "security",
    "server",
    "service",
    "services",
    "session",
    "software",
    "solution",
    "solutions",
    "standard",
    "storage",
    "strategy",
    "studio",
    "studios",
    "support",
    "switzerland",
    "system",
    "systeme",
    "systems",
    "team",
    "technik",
    "technologies",
    "technology",
    "telecom",
    "trading",
    "training",
    "transport",
    "update",
    "updates",
    "utilities",
    "verlag",
    "version",
    "versicherung",
    "versicherungen",
    "virtual",
    "windows",
    "workplace",
    "workspace",
    "worldwide",
];

/// Words the logs need. A company or an account of just one of them is not
/// replaced everywhere; two of them in a row (`Explorer Record`) are a name.
const LOG_WORDS: &[&str] = &[
    "access",
    "account",
    "administration",
    "administrator",
    "advanced",
    "agent",
    "android",
    "apple",
    "archive",
    "assembly",
    "assignment",
    "assistant",
    "authentication",
    "autopilot",
    "background",
    "browser",
    "catalog",
    "center",
    "certificate",
    "channel",
    "collection",
    "command",
    "commercial",
    "compliance",
    "component",
    "components",
    "configuration",
    "connection",
    "connector",
    "console",
    "content",
    "context",
    "controller",
    "cookies",
    "coverage",
    "defender",
    "dependency",
    "detection",
    "diagnostic",
    "diagnostics",
    "directory",
    "discovery",
    "download",
    "driver",
    "drivers",
    "dynamic",
    "dynamics",
    "encryption",
    "endpoint",
    "engine",
    "enrollment",
    "environment",
    "event",
    "events",
    "exchange",
    "execution",
    "explorer",
    "extension",
    "feature",
    "features",
    "firewall",
    "folder",
    "framework",
    "function",
    "functions",
    "gateway",
    "graphics",
    "identity",
    "installation",
    "installer",
    "interface",
    "inventory",
    "launcher",
    "license",
    "licensing",
    "local",
    "location",
    "manager",
    "message",
    "metadata",
    "module",
    "modules",
    "notification",
    "notifications",
    "object",
    "objects",
    "outlook",
    "parameter",
    "password",
    "payload",
    "permission",
    "permissions",
    "policies",
    "policy",
    "process",
    "processing",
    "processor",
    "profile",
    "property",
    "protection",
    "protocol",
    "proxy",
    "python",
    "record",
    "recovery",
    "registry",
    "release",
    "remediation",
    "report",
    "reporting",
    "reports",
    "repository",
    "requirement",
    "resource",
    "response",
    "restart",
    "result",
    "results",
    "return",
    "runtime",
    "scheduler",
    "script",
    "scripts",
    "sensor",
    "sequence",
    "settings",
    "share",
    "source",
    "staging",
    "start",
    "state",
    "status",
    "store",
    "summary",
    "surface",
    "target",
    "template",
    "terminal",
    "toolkit",
    "transaction",
    "trusted",
    "uninstall",
    "universal",
    "upgrade",
    "validation",
    "vendor",
    "verification",
    "visual",
    "warning",
    "website",
    "worker",
    "workflow",
];

/// A word that stands in logs whatever the company or the user is called.
fn is_log_word(word: &str) -> bool {
    let w = word.to_lowercase();
    let lists = [COMPANY_WORDS, LOG_WORDS, STOP_WORDS, STD_NAME_PARTS];
    lists.iter().any(|l| l.contains(&w.as_str()))
}

/// Shortest name without its legal form that counts as a name of its own.
const MIN_COMPANY: usize = 7;

/// `Fabrikam Tools` of `Fabrikam Tools AG`: texts leave the legal form out in the
/// names of files, services and products. None without a known legal form, for a
/// short name and for one that is made of ordinary words only.
fn without_legal_form(company: &str) -> Option<&str> {
    let is_form = |w: &str| {
        let w = w.replace('.', "").to_lowercase();
        LEGAL_FORMS.contains(&w.as_str())
    };
    let blank = |c: char| c.is_whitespace() || c == ',';
    let mut name = company.trim();
    // `GmbH & Co. KG`
    if let Some((first, last)) = name.split_once('&') {
        let last = last.replace('.', "").to_lowercase();
        if matches!(
            last.split_whitespace().collect::<Vec<_>>()[..],
            ["co", "kg" | "kgaa" | "ohg"]
        ) {
            name = first.trim_end();
        }
    }
    let (rest, form) = name.rsplit_once(blank)?;
    if !is_form(form) {
        return None;
    }
    let short = rest.trim_end_matches(blank);
    let ordinary = |w: &str| {
        let w = w.to_lowercase();
        w.chars().nth(3).is_none()
            || COMPANY_WORDS.contains(&w.as_str())
            || STOP_WORDS.contains(&w.as_str())
            || STD_NAME_PARTS.contains(&w.as_str())
    };
    let own = short
        .split(|c: char| !c.is_alphanumeric())
        .any(|w| !w.is_empty() && !ordinary(w));
    (short.chars().count() >= MIN_COMPANY && own && !is_log_word(short)).then_some(short)
}

/// Parts of file names that carry no identity.
const STD_NAME_PARTS: &[&str] = &[
    "msi",
    "setup",
    "install",
    "installer",
    "uninstall",
    "log",
    "logs",
    "trace",
    "debug",
    "verbose",
    "devicehash",
    "intune",
    "app",
    "apps",
    "error",
    "errors",
    "output",
    "result",
    "results",
    "update",
    "upgrade",
    "x64",
    "x86",
    "arm64",
    "report",
    "diag",
    "diaglogs",
    "temp",
    "tmp",
    "user",
    "machine",
    "system",
    "admin",
    "old",
    "new",
    "bak",
    "backup",
    "current",
    "device",
    "devicelink",
    "policy",
    "policies",
    "settings",
    "hardware",
];

/// Public mail domains that are not the customer's.
const PUBLIC_DOMAINS: &[&str] = &[
    "microsoft.com",
    "microsoftonline.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "gmail.com",
    "windows.net",
    "onmicrosoft.com",
    "example.com",
];

/// A host of Microsoft's own services, the same for every customer.
fn vendor_host(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "localhost"
        || PUBLIC_DOMAINS
            .iter()
            .chain(&["windowsupdate.com", "office.com", "windows.com"])
            .any(|d| h == *d || h.strip_suffix(d).is_some_and(|x| x.ends_with('.')))
}

/// "ZZHOST-555-20261217" -> "ZZHOST-555": a host-like token without a trailing timestamp,
/// only when it contains a digit and is long enough.
fn host_token(tok: &str) -> Option<&str> {
    let mut t = tok;
    if let Some(i) = t.rfind('-') {
        let tail = &t[i + 1..];
        if tail.len() >= 8 && tail.bytes().all(|b| b.is_ascii_digit()) {
            t = &t[..i];
        }
    }
    (t.len() >= 5 && t.contains('-') && t.bytes().any(|b| b.is_ascii_digit())).then_some(t)
}

/// Split "name.ext" (ext up to 5 alphanumerics) so the extension is never eaten
/// by a pattern ("user@x.example.log").
fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i)
            if i > 0
                && name.len() - i - 1 <= 5
                && name.len() - i > 1
                && name[i + 1..].bytes().all(|b| b.is_ascii_alphanumeric()) =>
        {
            name.split_at(i)
        }
        _ => (name, ""),
    }
}

/// Value of an event data user field: `None` for well-known principals,
/// `Some(("host", name))` for machine accounts ("PC-1$"), else a user.
fn evt_user_value(v: &str) -> Option<(&'static str, &str)> {
    let v = v.trim();
    let u = v.to_ascii_uppercase();
    if v.is_empty()
        || v == "-"
        || v.starts_with('<')
        || matches!(
            u.as_str(),
            "SYSTEM" | "LOCAL SERVICE" | "NETWORK SERVICE" | "ANONYMOUS LOGON" | "LOCALSYSTEM"
        )
        || u.starts_with("DWM-")
        || u.starts_with("UMFD-")
        || u.starts_with("%%")
    {
        return None;
    }
    match v.strip_suffix('$') {
        Some(h) if !h.is_empty() => Some(("host", h)),
        Some(_) => None,
        None => Some(("user", v)),
    }
}

/// The same for an account "CONTOSO\kim"; "NT-AUTORITÄT\SYSTEM" stays readable,
/// and "HKCU\Software" is no account.
fn psadt_user_value<'a>(domain: &str, name: &'a str) -> Option<(&'static str, &'a str)> {
    match domain.to_lowercase().as_str() {
        "nt-autorität" | "hkcu" | "hklm" | "hku" => None,
        _ => evt_user_value(name),
    }
}

/// Words behind `/user:` that name no account.
const NO_ACCOUNT: &[&str] = &[
    "all", "current", "false", "machine", "no", "none", "null", "off", "on", "true", "yes",
];

/// More bytes than a domain and an account name have together.
const ACCOUNT_LEN: usize = 1024;

/// The account behind a switch `/user:`, `/u:` or `/ru`: where it stands, its kind and
/// the value as it is known elsewhere in the logs.
struct SwitchUser<'a> {
    start: usize,
    end: usize,
    kind: &'static str,
    value: Cow<'a, str>,
}

/// Every account given to a switch, from left to right. A path (`/user:a/b`), a
/// variable (`%USERNAME%`, `$user`), a built-in account and a placeholder are
/// none.
fn switch_users(s: &str) -> Vec<SwitchUser<'_>> {
    let mut found = Vec::new();
    for m in pats().switch_user.find_iter(s) {
        // the quote of the value (`/user:"a b"`, `/user:\"a b\"`), or the one
        // around the whole argument (`"/user:a b"`)
        let rest = &s[m.end()..];
        let own = rest.trim_start_matches('\\');
        let quotes = ['"', '\''];
        let (skip, quote) = if own.starts_with(quotes) {
            (rest.len() - own.len() + 1, own.chars().next())
        } else {
            (0, m.as_str().chars().next().filter(|c| quotes.contains(c)))
        };
        let start = m.end() + skip;
        // no further than an account can reach: a long line is not read to its
        // end for every switch on it
        let mut to = s.len().min(start + ACCOUNT_LEN);
        while !s.is_char_boundary(to) {
            to -= 1;
        }
        let value = &s[start..to];
        let mut line = &value[..value.find(['\r', '\n']).unwrap_or(value.len())];
        let quoted = quote.and_then(|q| line.find(q));
        // the mark at the end of the line is the one of the shell
        if quoted.is_none() && crate::secrets::ends_line(&s[start + line.len()..]) {
            line = line.strip_suffix(['^', '`']).unwrap_or(line);
        }
        let value = match quoted {
            Some(end) => line[..end].trim_end_matches('\\'),
            None => bare_account(line),
        };
        let lead = value.len() - value.trim_start().len();
        // a mark of the shell with a blank behind it is no account
        let account = Some(value.trim()).filter(|v| !matches!(*v, "^" | "`"));
        if let Some(mut u) = account.and_then(switch_account) {
            u.start += start + lead;
            u.end += start + lead;
            found.push(u);
        }
    }
    let tasks = task_users(s);
    if !tasks.is_empty() {
        found.extend(tasks);
        found.sort_by_key(|u| u.start);
    }
    // `/user:"CONTOSO\a /user:b"`: the first one holds the second
    let mut end = 0;
    found.retain(|u| {
        let apart = u.start >= end;
        if apart {
            end = u.end;
        }
        apart
    });
    found
}

/// Accounts without a domain of their own a scheduled task often runs as, and
/// what the help of the command writes in their place.
const TASK_ACCOUNTS: &[&str] = &[
    "administratoren",
    "administrators",
    "authenticated users",
    "authentifizierte benutzer",
    "benutzer",
    "everyone",
    "gast",
    "guest",
    "guests",
    "gäste",
    "hauptbenutzer",
    "interactive",
    "interaktiv",
    "jeder",
    "local service",
    "localservice",
    "lokaler dienst",
    "network service",
    "networkservice",
    "netzwerkdienst",
    "power users",
    "runasuser",
    "username",
];

/// The accounts behind `schtasks /ru`, in order. `-ru` is a switch of other
/// tools, too: something else of the command has to tell it, on
/// the same line or on one it goes on with. A word of
/// every log is none, not even where it stands.
fn task_users(s: &str) -> Vec<SwitchUser<'_>> {
    let mut found = Vec::new();
    // the end of the line that was looked at last, and whether it holds the command
    let (mut line_end, mut is_task) = (0, false);
    for v in crate::secrets::task_accounts(s) {
        let (start, switch) = (v.start, v.switch);
        if switch >= line_end {
            line_end = s[switch..].find('\n').map_or(s.len(), |n| switch + n);
            is_task = crate::secrets::is_task_line(&s[crate::secrets::command_lines(s, switch)]);
        }
        if !is_task {
            continue;
        }
        let mut to = s.len().min(start + ACCOUNT_LEN);
        while !s.is_char_boundary(to) {
            to -= 1;
        }
        // the account can stand on a line below its switch
        let near = s[start..to].split('\n').next().unwrap_or_default();
        let mut near = near.trim_end_matches('\r');
        // the mark at the end of the line is the one of the shell
        if v.quote.is_none() && crate::secrets::ends_line(&s[start + near.len()..]) {
            near = near.strip_suffix(['^', '`']).unwrap_or(near);
        }
        let quoted = v.quote.map(|q| near.find(q).unwrap_or(near.len()));
        let value = quoted.map_or_else(|| bare_account(near), |end| &near[..end]);
        // `/ru NT AUTHORITY\SYSTEM` without its quotes; in quotes all of it is
        // the name (`"Interactive Kiosk"`)
        let low = near.to_lowercase();
        let whole = quoted.map(|_| value.trim().to_lowercase());
        let built_in = TASK_ACCOUNTS.iter().any(|n| match &whole {
            Some(name) => name == n,
            None => starts_with_word(&low, n),
        });
        let mut domains = BUILTIN_DOMAINS.iter();
        let domain = domains.any(|n| low.strip_prefix(n).is_some_and(|r| r.starts_with('\\')));
        if built_in || domain {
            continue;
        }
        let lead = value.len() - value.trim_start().len();
        if let Some(mut u) = switch_account(value.trim()) {
            let option = quoted.is_none() && value.starts_with('-');
            if option || (u.kind == "user" && is_log_word(&u.value)) {
                continue;
            }
            u.start += start + lead;
            u.end += start + lead;
            found.push(u);
        }
    }
    found
}

/// Does `text` begin with `word` as a whole, not as a part of a longer name or as
/// the domain before one?
fn starts_with_word(text: &str, word: &str) -> bool {
    text.strip_prefix(word).is_some_and(|r| {
        let part = |c: char| c.is_alphanumeric() || "-_.@$".contains(c);
        let name = r.trim_start_matches('\\');
        !name.starts_with(part)
    })
}

/// An account without quotes: up to a blank or a character no account name can
/// have. A placeholder at its start belongs to it (`<domain-1>\kim`).
fn bare_account(line: &str) -> &str {
    let from = crate::secrets::masked_len(line).unwrap_or(0);
    let mut chars = line[from..].char_indices().peekable();
    let mut end = line.len();
    while let Some((i, c)) = chars.next() {
        // `CONTOSO\o'neil`: an apostrophe inside the name
        let inside = c == '\'' && chars.peek().is_some_and(|(_, n)| n.is_alphanumeric());
        if c.is_whitespace() || "\"<>|,;[]*?&".contains(c) || (c == '\'' && !inside) {
            end = from + i;
            break;
        }
    }
    line[..end].trim_end_matches(['.', ':', ')', '}', '!', '\\'])
}

/// The account in the value of a switch; `start` and `end` count from its start.
fn switch_account(v: &str) -> Option<SwitchUser<'_>> {
    let (domain, name) = match v.split_once('\\') {
        // `CONTOSO\\kim` in JSON
        Some((d, n)) => (Some(d), n.trim_start_matches('\\')),
        None => (None, v),
    };
    let variable = (name.starts_with('%') && name.ends_with('%'))
        || name.strip_prefix('$').is_some_and(|n| {
            n.starts_with(|c: char| c.is_ascii_alphabetic() || c == '(' || c == '{')
        })
        || name.starts_with('{');
    let number = name.bytes().all(|b| b.is_ascii_digit());
    let sid = name
        .get(..4)
        .is_some_and(|n| n.eq_ignore_ascii_case("S-1-"));
    let low = name.to_ascii_lowercase();
    let word = domain.is_none()
        && (number
            || sid
            || name.contains('/')
            || NO_ACCOUNT.contains(&low.as_str())
            || pats().any_guid.is_match(name));
    if name.is_empty() || variable || word {
        return None;
    }
    let whole = |kind, value| {
        Some(SwitchUser {
            start: 0,
            end: v.len(),
            kind,
            value,
        })
    };
    let name_only = |kind, name: &str| {
        // `.\ kim`: the blank is no part of the name
        let name = name.trim_start();
        let start = v.len() - name.len();
        let kind_and_name = evt_user_value(name)?;
        let kind = if kind_and_name.0 == "host" {
            "host"
        } else {
            kind
        };
        let value = &v[start..start + kind_and_name.1.len()];
        Some(SwitchUser {
            start,
            end: start + value.len(),
            kind,
            value: Cow::Borrowed(value),
        })
    };
    match domain {
        None if name.contains('@') => {
            // the placeholder account of Autopilot is left to the step for addresses
            (!name.starts_with('<') && !crate::coords::is_placeholder_upn(name))
                .then(|| whole("upn", Cow::Borrowed(name)))
                .flatten()
        }
        // `.\kim`: the device itself; `<domain-1>\kim`: masked by a collector
        None => name_only("user", name),
        Some(d) if d == "." || d.starts_with('<') => name_only("user", name),
        Some(d) => {
            evt_user_value(name)?;
            let own = !BUILTIN_DOMAINS.contains(&d.to_lowercase().as_str());
            own.then(|| whole("account", Cow::Owned(format!("{d}\\{name}"))))
                .flatten()
        }
    }
}

/// Domains of built-in accounts, as Windows names them in English and German.
const BUILTIN_DOMAINS: &[&str] = &[
    "nt authority",
    "nt-autorität",
    "nt service",
    "nt-dienst",
    "builtin",
    "vordefiniert",
    "font driver host",
    "window manager",
];

/// Name and domain of an account a source states as such ("CONTOSO\\kim"), as
/// literals; none for built-in accounts. A domain that is the same everywhere
/// ("AzureAD", "WORKGROUP") stays readable.
pub(crate) fn account_literals(account: &str) -> Vec<(String, String)> {
    let (domain, name) = account.split_once('\\').unwrap_or(("", account));
    let (domain, name) = (domain.trim(), name.trim());
    let own = !BUILTIN_DOMAINS.contains(&domain.to_lowercase().as_str());
    let Some((kind, name)) = evt_user_value(name).filter(|_| own) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    if !is_builtin_profile(name) && !STOP_WORDS.contains(&name.to_lowercase().as_str()) {
        out.push((kind.to_string(), name.to_string()));
    }
    out.extend(domain_literal(domain));
    out
}

/// A domain a source states as such, as a literal; none for one that is the same
/// everywhere or an ordinary word of the logs.
pub(crate) fn domain_literal(domain: &str) -> Option<(String, String)> {
    let d = domain.trim();
    let low = d.to_lowercase();
    let common = ["", ".", "azuread", "workgroup", "microsoftaccount"].contains(&low.as_str())
        || BUILTIN_DOMAINS.contains(&low.as_str())
        || STOP_WORDS.contains(&low.as_str());
    (!common).then(|| ("domain".to_string(), d.to_string()))
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
}

#[derive(Debug, Default, Clone)]
pub struct Masker {
    enabled: bool,
    map: HashMap<(String, String), String>,
    counters: HashMap<String, usize>,
    /// last number used per kind, by this run or by placeholders that were
    /// already in the text
    last: HashMap<String, usize>,
    sensitive_guids: HashSet<String>,
    literals: Words,
    /// word literals for file and folder names only (kind `name`)
    path_literals: Words,
    /// companies without their legal form, with the placeholder of the whole name
    companies: Words,
    /// placeholder -> value as first seen (original case), for "reveal"
    orig: HashMap<String, String>,
    salt: u64,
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
        Self::build_with_paths(texts, std::iter::empty(), literals)
    }

    /// Like `build`, with the file paths (package paths and input files) given
    /// separately: path parts get the stricter path patterns. Every user, host,
    /// share, account, company and domain value found anywhere becomes a literal
    /// that is masked as a word everywhere (text, folder and file names).
    ///
    /// Secrets are removed before a text is read: the host of
    /// `scheme://name:secret@host` must not become a name that "reveal" shows.
    pub fn build_with_paths<'a, 'b, I, P>(texts: I, paths: P, literals: &[(String, String)]) -> Self
    where
        I: IntoIterator<Item = &'a str>,
        P: IntoIterator<Item = &'b str>,
    {
        let clean = texts.into_iter().map(|t| mask_secrets(t).0);
        let clean: Vec<String> = clean.collect();
        Self::build_clean(clean.iter().map(String::as_str), paths, literals)
    }

    /// Like `build_with_paths` for texts that went through [`crate::secrets`]
    /// already.
    pub fn build_clean<'a, 'b, I, P>(texts: I, paths: P, literals: &[(String, String)]) -> Self
    where
        I: IntoIterator<Item = &'a str>,
        P: IntoIterator<Item = &'b str>,
    {
        use std::hash::{BuildHasher, Hasher};
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(0x6e6f726e);
        let mut m = Masker {
            enabled: true,
            salt: h.finish(),
            ..Default::default()
        };
        // Text that was masked before (a package of a collector that uses this
        // masker) holds placeholders of its own: their numbers are taken.
        let texts: Vec<&str> = texts.into_iter().collect();
        let paths: Vec<String> = paths.into_iter().map(clean_path).collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        let given = literals.iter().map(|(_, v)| v.as_str());
        for t in texts.iter().chain(&paths).copied().chain(given) {
            m.reserve_placeholders(t);
        }
        let mut lits: Vec<(String, String)> = Vec::new();
        for (kind, v) in literals {
            let v = v.trim();
            if v.len() >= 3 {
                m.assign(kind, v);
                lits.push((kind.clone(), v.to_string()));
            }
        }
        for t in texts {
            m.scan_text(t);
        }
        for t in &paths {
            m.scan_text(t);
            m.scan_path(t);
        }
        // the literal set so far: needed to tell identity-bearing file names
        m.make_literals(&lits);
        for t in &paths {
            m.scan_file_name(t);
        }
        m.make_literals(&lits);
        m
    }

    fn reserve_placeholders(&mut self, t: &str) {
        if !t.contains('<') {
            return;
        }
        for c in pats().placeholder.captures_iter(t) {
            if let Ok(n) = c[2].parse::<usize>() {
                let last = self.last.entry(c[1].to_string()).or_insert(0);
                *last = n.max(*last);
            }
        }
    }

    fn scan_text(&mut self, t: &str) {
        let p = pats();
        for c in p.id_guid.captures_iter(t) {
            let g = c[1].to_lowercase();
            if self.sensitive_guids.insert(g.clone()) {
                self.assign("id", &g);
            }
        }
        if p.telemetry.is_match(t) {
            for g in p.any_guid.find_iter(t) {
                let g = g.as_str().to_lowercase();
                if self.sensitive_guids.insert(g.clone()) {
                    self.assign("id", &g);
                }
            }
        }
        for x in p.email.find_iter(t) {
            // a file name "user@x.example.log": without the extension
            let v = x.as_str();
            let v = if x.end() == t.len() || t[x.end()..].starts_with(['/', '\\']) {
                split_ext(v).0
            } else {
                v
            };
            let v = if v.contains('@') { v } else { x.as_str() };
            // Autopilot placeholder account: no person, only the domain is masked
            if !crate::coords::is_placeholder_upn(v) {
                self.assign("upn", v);
            }
            if let Some((_, dom)) = v.split_once('@') {
                if !PUBLIC_DOMAINS.contains(&dom.to_ascii_lowercase().as_str()) {
                    self.assign("domain", dom);
                }
            }
        }
        for c in p.after_secret.captures_iter(t) {
            if !PUBLIC_DOMAINS.contains(&c[2].to_ascii_lowercase().as_str()) {
                self.assign("domain", &c[2]);
            }
        }
        for x in p.cloud_host.find_iter(t) {
            self.assign("domain", x.as_str());
        }
        for c in p.proxy_value.captures_iter(t) {
            // one or more of "http=host:port", "*.host", "https://host/path"
            for part in c[1].split([';', ',', '=']) {
                let part = part.split_once("://").map_or(part, |x| x.1);
                let part = part.split('/').next().unwrap_or(part);
                let part = part.trim_start_matches(['*', '.', '[', '(']);
                if let Some(h) = p.proxy_host.captures(part) {
                    let file = matches!(
                        h[1].rsplit('.').next().unwrap_or(""),
                        "dll" | "exe" | "log" | "pac" | "json" | "xml" | "ps1" | "cs" | "cpp"
                    );
                    if (h[1].contains('.') || h.get(2).is_some()) && !file && !vendor_host(&h[1]) {
                        self.assign("domain", &h[1]);
                    }
                }
            }
        }
        for x in p.sid.find_iter(t) {
            self.assign("sid", x.as_str());
        }
        for c in p.user_path.captures_iter(t) {
            if let Some(n) = c.get(2).or(c.get(4)) {
                if !is_builtin_profile(n.as_str()) {
                    self.assign("user", n.as_str());
                }
            }
        }
        for c in p.domain_user.captures_iter(t) {
            self.assign("account", &c[2]);
            if let Some((_, u)) = c[2].split_once('\\') {
                self.assign("user", u);
            }
        }
        for c in p.psadt_user.captures_iter(t) {
            if let Some((kind, v)) = psadt_user_value(&c[2], &c[3]) {
                self.assign("account", &format!("{}\\{}", &c[2], c[3].trim()));
                self.assign(kind, v);
            }
        }
        for u in switch_users(t) {
            // an account named like a word of every log (`/user:install`) goes
            // where it stands, but it is no name to look for everywhere
            if u.kind == "user" && is_log_word(&u.value) {
                continue;
            }
            self.assign(u.kind, &u.value);
            if u.kind == "account" {
                if let Some((_, name)) = u.value.split_once('\\') {
                    let known = evt_user_value(name).filter(|(_, n)| !is_log_word(n));
                    if let Some((kind, name)) = known {
                        self.assign(kind, name);
                    }
                }
            }
        }
        for c in p.evt_user.captures_iter(t) {
            if let Some((kind, v)) = evt_user_value(&c[2]) {
                self.assign(kind, v);
            }
        }
        for c in p.serial.captures_iter(t) {
            self.assign("serial", &c[3]);
        }
        for c in p.host.captures_iter(t) {
            self.assign("host", &c[3]);
        }
        for c in p.unc.captures_iter(t) {
            if c[1].ends_with(':') && &c[2] == "//" {
                continue; // URL scheme
            }
            self.assign("host", &c[3]);
            if let Some(share) = c.get(5) {
                self.assign("share", share.as_str());
            }
        }
        for c in p.unc_home.captures_iter(t) {
            if !is_builtin_profile(&c[2]) {
                self.assign("user", &c[2]);
            }
        }
    }

    fn scan_path(&mut self, t: &str) {
        let p = pats();
        let cut = t.rfind(['/', '\\']).map(|i| i + 1).unwrap_or(0);
        let dir = &t[..cut];
        for c in p.home.captures_iter(dir) {
            if !is_builtin_profile(&c[4]) {
                self.assign("user", &c[4]);
            }
        }
        for c in p.mdm_user.captures_iter(t) {
            if !is_builtin_profile(&c[2]) {
                self.assign("user", &c[2]);
            }
        }
        for c in p.onedrive.captures_iter(t) {
            self.assign("org", c[2].trim());
        }
        for c in p.diaglogs.captures_iter(t) {
            self.assign("host", &c[1]);
        }
        for c in p.device_hash.captures_iter(t) {
            self.assign("host", &c[1]);
        }
        for c in p.host_like.captures_iter(t) {
            if let Some(h) = host_token(&c[2]) {
                self.assign("host", h);
            }
        }
        for c in p.fqdn_dir.captures_iter(dir) {
            if fqdn_ok(&c[2], &c[3]) {
                self.assign("domain", &c[2]);
            }
        }
        for g in p.any_guid.find_iter(t) {
            self.assign("id", &g.as_str().to_lowercase());
        }
    }

    /// A file name that carries an identity (host, user, GUID): every other
    /// part that is not a standard word is masked as well.
    fn scan_file_name(&mut self, t: &str) {
        let name = t.rsplit(['/', '\\']).next().unwrap_or(t);
        let (stem, _) = split_ext(name);
        let masked = self.mask_literals(stem);
        let has_id = masked != stem || pats().any_guid.is_match(stem) || stem.contains('@');
        if !has_id {
            return;
        }
        let parts: Vec<String> = stem.split(['_', ' ']).map(str::to_string).collect();
        for part in parts {
            let lower = part.to_ascii_lowercase();
            if part.len() < 3
                || STD_NAME_PARTS.contains(&lower.as_str())
                || part
                    .split('.')
                    .next()
                    .unwrap_or("")
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b == b'-')
                || pats().any_guid.is_match(&part)
                || part.contains('@')
                || self.mask_literals(&part) != part
            {
                continue;
            }
            self.assign("name", &part);
        }
    }

    /// (Re)build the word literals from the coordinates and every value found:
    /// the global ones (`LIT_KINDS`, all given coordinates) and the ones for
    /// file and folder names only (`PATH_LIT_KINDS`).
    fn make_literals(&mut self, given: &[(String, String)]) {
        let mut seen = HashSet::new();
        let mut out: Vec<(String, String)> = Vec::new();
        for (kind, v) in given {
            let lv = v.to_lowercase();
            if seen.insert(lv.clone()) {
                out.push((lv, self.get(kind, v)));
            }
        }
        let mut found: Vec<(&(String, String), &String)> = self
            .map
            .iter()
            .filter(|((k, _), _)| LIT_KINDS.contains(&k.as_str()))
            .collect();
        found.sort_by(|a, b| a.1.cmp(b.1));
        for ((_, v), ph) in found {
            let v = v.trim();
            if v.len() < 3
                || v.starts_with('<')
                || is_builtin_profile(v)
                || STOP_WORDS.contains(&v)
                || v.bytes().all(|b| b.is_ascii_digit())
            {
                continue;
            }
            if seen.insert(v.to_string()) {
                out.push((v.to_string(), ph.clone()));
            }
        }
        let mut path_found: Vec<(&(String, String), &String)> = self
            .map
            .iter()
            .filter(|((k, _), _)| PATH_LIT_KINDS.contains(&k.as_str()))
            .collect();
        path_found.sort_by(|a, b| a.1.cmp(b.1));
        let mut path_out: Vec<(String, String)> = Vec::new();
        for ((_, v), ph) in path_found {
            let v = v.trim();
            if v.len() < 3 || STOP_WORDS.contains(&v) || seen.contains(v) {
                continue;
            }
            path_out.push((v.to_string(), ph.clone()));
        }
        // the whole names in their order: of two with the same short form
        // (`Fabrikam AG`, `Fabrikam GmbH`) the first one gives the placeholder
        let short = |(v, ph): &(String, String)| {
            let company = ph.starts_with("<org-") || ph.starts_with("<tenant-");
            let short = without_legal_form(v).filter(|s| company && !seen.contains(*s))?;
            Some((short.to_string(), ph.clone()))
        };
        self.companies = Words::new(out.iter().filter_map(short).collect());
        self.literals = Words::new(out);
        self.path_literals = Words::new(path_out);
    }

    /// Replace known literals as words (not inside a longer word or a placeholder).
    fn mask_literals(&self, s: &str) -> String {
        self.literals.replace(s)
    }

    /// File and folder names: the global literals plus the file-name-only ones.
    fn mask_path_literals(&self, s: &str) -> String {
        self.path_literals.replace(s)
    }

    /// Placeholder -> real value (original case as first seen) of every value
    /// assigned while building. Used by the app's "reveal"; never part of a
    /// report or an export.
    pub fn reveal_map(&self) -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = self
            .orig
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        v.sort();
        v
    }
}

/// Known values (lower case) with their placeholders, found as words in a text.
///
/// A lookup, not one large pattern: a pattern of many thousand names cannot be
/// built any more (and nothing was masked then), and long before that its time
/// grows with the number of names. Here a name is looked up at the start of a
/// word only, in the lengths that names with the same first three bytes have.
#[derive(Debug, Default, Clone)]
struct Words {
    map: HashMap<String, String>,
    /// first three bytes -> lengths in bytes, longest first
    lengths: HashMap<[u8; 3], Vec<usize>>,
}

/// Lower case as used for the lookup, one character at a time.
fn fold(c: char) -> impl Iterator<Item = char> {
    // characters that are equal without regard to case, but not after to_lowercase
    let c = match c {
        'ς' => 'σ',
        'ſ' => 's',
        'ẞ' => 'ß',
        // the micro sign and the letter forms used as symbols
        '\u{b5}' => 'μ',
        'ϐ' => 'β',
        'ϑ' => 'θ',
        'ϕ' => 'φ',
        'ϖ' => 'π',
        'ϰ' => 'κ',
        'ϱ' => 'ρ',
        'ϵ' => 'ε',
        'ẛ' => 'ṡ',
        '\u{1fbe}' => 'ι',
        c => c,
    };
    c.to_lowercase()
}

impl Words {
    fn new(literals: Vec<(String, String)>) -> Self {
        let mut w = Words::default();
        for (value, ph) in literals {
            let value: String = value.chars().flat_map(fold).collect();
            let Some(first) = value.as_bytes().first_chunk::<3>() else {
                continue; // callers leave out values this short
            };
            let lengths = w.lengths.entry(*first).or_default();
            if let Err(i) = lengths.binary_search_by(|l| value.len().cmp(l)) {
                lengths.insert(i, value.len());
            }
            w.map.entry(value).or_insert(ph);
        }
        w
    }

    /// Replace the values as words: not inside a longer word or a placeholder.
    /// Of several that fit at one place the longest counts. An escape in front
    /// of a value (`\nPC-01`, `%20PC-01`) is no part of the word.
    fn replace(&self, s: &str) -> String {
        if self.map.is_empty() {
            return s.to_string();
        }
        // `low` is `s` in lower case; `at` gives the position in `s` where a
        // change of case changed the length of a character
        let (low, at) = lower(s);
        let pos = |i: usize| at.as_ref().map_or(i, |at| at[i]);
        let b = low.as_bytes();
        // A word goes on across a place when the text itself has a letter or a
        // digit on both sides: `ſ` and `İ` are none, though they become `s`
        // and `i` in lower case.
        let text = s.as_bytes();
        let joined = |i: usize| {
            let p = pos(i);
            p > 0 && is_word_byte(text[p - 1]) && text.get(p).copied().is_some_and(is_word_byte)
        };
        let mut out = String::with_capacity(s.len());
        let (mut copied, mut i) = (0, 0);
        while i + 3 <= b.len() {
            if b[i] == b'<' {
                // as it is written: `<HOST-1>` is a name, `<host-1>` a placeholder
                if let Some(n) = crate::secrets::masked_len(&s[pos(i)..]) {
                    i += n;
                    continue;
                }
            }
            let inside = joined(i) && !ends_with_escape(&text[..pos(i)]);
            let found = self.find(&low, i, &joined).filter(|(len, _)| {
                let (start, end) = (pos(i), pos(i + len));
                let bracket = i > 0 && b[i - 1] == b'<';
                !inside && !(bracket && begins_placeholder(&s[start..end], &text[end..]))
            });
            match found {
                Some((len, ph)) => {
                    out.push_str(&s[copied..pos(i)]);
                    out.push_str(ph);
                    i += len;
                    copied = pos(i);
                }
                None => i += 1,
            }
        }
        out.push_str(&s[copied..]);
        out
    }

    /// The longest value at `i` that ends with a word: length and placeholder.
    /// `joined`: does a word go on across this place of `low`?
    fn find(&self, low: &str, i: usize, joined: &dyn Fn(usize) -> bool) -> Option<(usize, &str)> {
        let b = low.as_bytes();
        let lengths = self.lengths.get(b[i..].first_chunk::<3>()?)?;
        lengths.iter().find_map(|&len| {
            let ph = self.map.get(low.get(i..i + len)?)?;
            (!joined(i + len)).then_some((len, ph.as_str()))
        })
    }
}

/// Behind `<`: is `word`, a known name, the kind of a placeholder here? One of
/// ours, also cut (`<host-`, `<redacted:`), or one of another program (`<token-1>`).
fn begins_placeholder(word: &str, rest: &[u8]) -> bool {
    if crate::secrets::is_placeholder_kind(word) && matches!(rest, [b'-' | b':', ..]) {
        return true;
    }
    let digits = rest.iter().skip(1);
    let digits = digits.take_while(|b| b.is_ascii_digit()).count();
    word.bytes().all(|b| b.is_ascii_lowercase())
        && rest.first() == Some(&b'-')
        && (1..=5).contains(&digits)
        && rest.get(digits + 1) == Some(&b'>')
}

/// Does the text end with an escape that is written out: `\n`, `\r`, `\t`,
/// `\u003c`, `%20`?
fn ends_with_escape(text: &[u8]) -> bool {
    let hex = |d: &[u8]| d.iter().all(u8::is_ascii_hexdigit);
    match text {
        [.., b'\\', b'n' | b'r' | b't'] => true,
        [.., b'\\', b'u', a, b, c, d] => hex(&[*a, *b, *c, *d]),
        [.., b'%', x, y] => hex(&[*x, *y]),
        _ => false,
    }
}

/// `s` in lower case and, unless every byte kept its place, the position in `s`
/// for each byte of it (and for its end).
fn lower(s: &str) -> (String, Option<Vec<usize>>) {
    if s.is_ascii() {
        return (s.to_ascii_lowercase(), None);
    }
    let mut low = String::with_capacity(s.len());
    let mut at = Vec::with_capacity(s.len() + 1);
    for (i, c) in s.char_indices() {
        low.extend(fold(c));
        at.resize(low.len(), i);
    }
    at.push(s.len());
    (low, Some(at))
}

/// A path without secrets in its folder and file names, one name at a time: the
/// separators stay.
fn clean_path(path: &str) -> String {
    path.split_inclusive(['/', '\\'])
        .map(|part| {
            let name = part.trim_end_matches(['/', '\\']);
            mask_secrets(name).0 + &part[name.len()..]
        })
        .collect()
}

impl Masker {
    fn assign(&mut self, kind: &str, value: &str) -> String {
        let key = (kind.to_string(), value.to_lowercase());
        if let Some(p) = self.map.get(&key) {
            return p.clone();
        }
        *self.counters.entry(kind.to_string()).or_insert(0) += 1;
        let n = self.last.entry(kind.to_string()).or_insert(0);
        *n += 1;
        let ph = format!("<{kind}-{n}>");
        self.map.insert(key, ph.clone());
        self.orig.insert(ph.clone(), value.to_string());
        ph
    }

    /// Placeholder of a value; a value not seen while building gets a salted
    /// hash (stable within this analysis, not usable to confirm a guessed name).
    fn get(&self, kind: &str, value: &str) -> String {
        match self.map.get(&(kind.to_string(), value.to_lowercase())) {
            Some(p) => p.clone(),
            None => format!(
                "<{kind}-x{:04x}>",
                fnv(&value.to_lowercase(), self.salt) & 0xffff
            ),
        }
    }

    /// Number of distinct masked values per kind.
    pub fn stats(&self) -> Vec<(String, usize)> {
        let mut v: Vec<(String, usize)> =
            self.counters.iter().map(|(k, n)| (k.clone(), *n)).collect();
        v.sort();
        v
    }

    /// Text for a masked output: first the secrets, then the names. A secret may
    /// hold what looks like a name (and the rest of it would stay). Placeholders
    /// stay as they are, so masking twice is the same as masking once.
    pub fn mask(&self, s: &str) -> String {
        if !self.enabled {
            return s.to_string();
        }
        self.mask_names(&mask_secrets(s).0)
    }

    /// Only the names, for text whose secrets are gone already (whole files).
    pub(crate) fn mask_names(&self, s: &str) -> String {
        if !self.enabled {
            return s.to_string();
        }
        self.companies.replace(&self.mask_whole_names(s))
    }

    /// Without the short forms of companies: those come last, when nothing looks
    /// for an account or a host around them any more (`FABRIKAM\\kim`).
    fn mask_whole_names(&self, s: &str) -> String {
        let p = pats();
        let mut out = p
            .after_secret
            .replace_all(s, |c: &Captures| {
                if PUBLIC_DOMAINS.contains(&c[2].to_ascii_lowercase().as_str()) {
                    c[0].to_string()
                } else {
                    format!("{}{}", &c[1], self.get("domain", &c[2]))
                }
            })
            .into_owned();
        // before the addresses and the known names: they would take a part of an
        // account and leave the rest (`CONTOSO\<user-1>`)
        let mut accounts = String::new();
        let mut copied = 0;
        for u in switch_users(&out) {
            accounts.push_str(&out[copied..u.start]);
            accounts.push_str(&self.get(u.kind, &u.value));
            copied = u.end;
        }
        if copied > 0 {
            accounts.push_str(&out[copied..]);
            out = accounts;
        }
        out = p
            .email
            .replace_all(&out, |c: &Captures| {
                let v = &c[0];
                match v.split_once('@') {
                    Some((local, dom)) if crate::coords::is_placeholder_upn(v) => {
                        if PUBLIC_DOMAINS.contains(&dom.to_ascii_lowercase().as_str()) {
                            v.to_string()
                        } else {
                            format!("{local}@{}", self.get("domain", dom))
                        }
                    }
                    _ => self.get("upn", v),
                }
            })
            .into_owned();
        out = p
            .sid
            .replace_all(&out, |c: &Captures| self.get("sid", &c[0]))
            .into_owned();
        out = self.mask_literals(&out);
        out = p
            .user_path
            .replace_all(&out, |c: &Captures| {
                let (n, sep) = match c.get(2) {
                    Some(n) => (n.as_str(), c.get(3).map_or("", |x| x.as_str())),
                    None => (c.get(4).map_or("", |x| x.as_str()), ""),
                };
                if is_builtin_profile(n) {
                    c[0].to_string()
                } else {
                    format!("{}{}{sep}", &c[1], self.get("user", n))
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
            .psadt_user
            .replace_all(&out, |c: &Captures| {
                if psadt_user_value(&c[2], &c[3]).is_none() {
                    return c[0].to_string();
                }
                let name = c[3].trim_end();
                let account = self.get("account", &format!("{}\\{name}", &c[2]));
                format!("{}{account}{}{}", &c[1], &c[3][name.len()..], &c[4])
            })
            .into_owned();
        out = p
            .evt_user
            .replace_all(&out, |c: &Captures| {
                let raw = &c[2];
                let lead = raw.len() - raw.trim_start().len();
                let trail = raw.trim_end().len();
                match evt_user_value(raw) {
                    Some(("host", h)) => {
                        format!("{}={}{}$", &c[1], &raw[..lead], self.get("host", h))
                            + &raw[trail..]
                    }
                    Some((kind, v)) => {
                        format!("{}={}{}", &c[1], &raw[..lead], self.get(kind, v)) + &raw[trail..]
                    }
                    None => c[0].to_string(),
                }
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
                if c[1].ends_with(':') && &c[2] == "//" {
                    return c[0].to_string();
                }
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

    /// Mask a file name: the normal masking, every known literal, every GUID
    /// and host-like token; the extension is kept and standard names stay
    /// readable ("IntuneManagementExtension.log").
    pub fn mask_file_name(&self, name: &str) -> String {
        if !self.enabled {
            return name.to_string();
        }
        let p = pats();
        // before the extension is split off: a dot may be part of the secret
        let name = &mask_secrets(name).0;
        let (stem, ext) = split_ext(name);
        let mut s = self.mask_whole_names(&mask_secrets(stem).0);
        s = self.mask_path_literals(&s);
        s = p
            .device_hash
            .replace_all(&s, |c: &Captures| {
                if c[1].starts_with('<') {
                    c[0].to_string()
                } else {
                    format!("DeviceHash_{}", self.get("host", &c[1]))
                }
            })
            .into_owned();
        s = self.mask_host_like(&s);
        s = p
            .any_guid
            .replace_all(&s, |c: &Captures| self.get("id", &c[0].to_lowercase()))
            .into_owned();
        format!("{}{ext}", self.companies.replace(&s))
    }

    fn mask_host_like(&self, s: &str) -> String {
        pats()
            .host_like
            .replace_all(s, |c: &Captures| match host_token(&c[2]) {
                Some(h) => format!("{}{}{}", &c[1], self.get("host", h), &c[2][h.len()..]),
                None => c[0].to_string(),
            })
            .into_owned()
    }

    /// Mask a file path (inside the package or on disk): the folder part gets
    /// the normal masking (user profile, UNC host and share, known host and
    /// tenant names) plus every GUID, the user of a home directory or home share,
    /// the "Users_<name>_" folders of MDM diagnostics packages, "OneDrive - <company>",
    /// host-like and DNS-like folder names; the file name `mask_file_name`.
    pub fn mask_path(&self, path: &str) -> String {
        if !self.enabled {
            return path.to_string();
        }
        let p = pats();
        let path = &clean_path(path);
        let cut = path.rfind(['/', '\\']).map(|i| i + 1).unwrap_or(0);
        let (dir, name) = path.split_at(cut);
        let name = self.mask_file_name(name);
        if dir.is_empty() {
            return name;
        }
        let mut d = p
            .unc_home
            .replace_all(dir, |c: &Captures| {
                if is_builtin_profile(&c[2]) {
                    c[0].to_string()
                } else {
                    format!("{}{}", &c[1], self.get("user", &c[2]))
                }
            })
            .into_owned();
        d = self.mask_whole_names(&mask_secrets(&d).0);
        d = self.mask_path_literals(&d);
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
                    format!("{}{}{}", &c[1], self.get("user", &c[2]), &c[3])
                }
            })
            .into_owned();
        d = p
            .onedrive
            .replace_all(&d, |c: &Captures| {
                if c[2].starts_with('<') {
                    c[0].to_string()
                } else {
                    format!("{}{}", &c[1], self.get("org", c[2].trim()))
                }
            })
            .into_owned();
        d = p
            .diaglogs
            .replace_all(&d, |c: &Captures| {
                let h = c.get(1).unwrap();
                if h.as_str().starts_with('<') {
                    c[0].to_string()
                } else {
                    let all = c.get(0).unwrap();
                    format!(
                        "{}{}{}",
                        &d[all.start()..h.start()],
                        self.get("host", h.as_str()),
                        &d[h.end()..all.end()]
                    )
                }
            })
            .into_owned();
        d = self.mask_host_like(&d);
        loop {
            // adjacent DNS-like folders share a separator: repeat until stable
            let next = p
                .fqdn_dir
                .replace_all(&d, |c: &Captures| {
                    if fqdn_ok(&c[2], &c[3]) {
                        format!("{}{}{}", &c[1], self.get("domain", &c[2]), &c[4])
                    } else {
                        c[0].to_string()
                    }
                })
                .into_owned();
            if next == d {
                break;
            }
            d = next;
        }
        d = p
            .any_guid
            .replace_all(&d, |c: &Captures| self.get("id", &c[0].to_lowercase()))
            .into_owned();
        format!("{}{name}", self.companies.replace(&d))
    }
}

/// A DNS-like folder name, not an archive ("x.tar.gz") or a vendor folder.
fn fqdn_ok(name: &str, tld: &str) -> bool {
    let l = name.to_ascii_lowercase();
    !matches!(
        tld.to_ascii_lowercase().as_str(),
        "zip" | "gz" | "cab" | "7z" | "tar" | "log" | "etl" | "evtx" | "txt" | "xml" | "json"
    ) && !l.starts_with("microsoft.")
        && !l.starts_with("windows.")
        && !l.starts_with("system.")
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

fn fnv(s: &str, salt: u64) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325 ^ salt;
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
    fn proxy_and_cloud_hosts_are_masked() {
        let t = [
            "autoconfiguration url=https://zzcontosoproxypac.blob.core.windows.net/proxypac/zz.pac",
            "Proxy Server(s) :  proxy.zzcorp.example:8080",
            "ProxyServer=http=web-gw:3128;https=zzc2.corp.example:3128 ProxyOverride=*.zzc3.example;zzc4.example;<local>",
            "\"AutoConfigURL\"=\"http://wpad.zzintra.example/proxy.pac\"",
            "GET https://zzcontoso.sharepoint.com/sites/it and https://zz-kv.vault.azure.net/keys",
            "Proxy Server(s) : none, proxy: disabled, proxy=login.microsoftonline.com, proxy=10.1.2.3:80, proxy: winhttp.dll",
        ];
        let m = Masker::build(t, &[]);
        let out = t.map(|x| m.mask(x)).join("\n");
        for gone in ["zzc", "zzi", "web-gw", "zz-kv"] {
            assert!(!out.contains(gone), "{gone}: {out}");
        }
        assert!(out.contains("/proxypac/"), "{out}");
        assert!(out.contains(":8080") && out.contains(":3128"), "{out}");
        assert!(out.ends_with(t[5]), "{out}");
        assert_eq!(
            m.mask("none disabled https://learn.microsoft.com/x"),
            "none disabled https://learn.microsoft.com/x"
        );
        // the note of a finding is written from the log line
        let n =
            m.mask("proxy script https://zzcontosoproxypac.blob.core.windows.net/proxypac/zz.pac.");
        assert!(!n.contains("zzcontoso"), "{n}");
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
    /// Text logs of a package that was masked before (by a collector using
    /// this masker) already hold placeholders. A value found now must not get
    /// a number that is taken: two different users would share one name.
    #[test]
    fn numbers_of_placeholders_in_the_text_are_not_given_again() {
        let m = Masker::build_with_paths(
            [
                "start for <user-1> and <user-7> on <host-2>",
                r"failed for C:\Users\asmith\x computername: ZZPC-0815",
            ],
            ["Logs/x/_host-1_.log"],
            &[("host".to_string(), "ZZPC-0815".to_string())],
        );
        assert_eq!(
            m.mask(r"C:\Users\asmith\x for <user-1> on <host-2>, computername: ZZPC-0815"),
            r"C:\Users\<user-8>\x for <user-1> on <host-2>, computername: <host-3>"
        );
        // a number too large to be one of ours is no reason to overflow
        let m = Masker::build(
            ["<user-999999> <user-18446744073709551616> jdoe@corp.example"],
            &[],
        );
        assert_eq!(m.mask("jdoe@corp.example"), "<upn-1>");
    }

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

    /// B1: a user or host found in a message is masked as a word in folder
    /// and file names too, with the same placeholder.
    #[test]
    fn found_values_are_literals_everywhere() {
        let msg = r"user C:\Users\kkuser\x computername: KKHOST-1";
        let paths = [
            "t2.zip/(1) FoldersFiles x/kkuser_install.log",
            "t2.zip/(2) FoldersFiles kkuser/b.log",
            "t2.zip/(3) FoldersFiles KKHOST-1/c.log",
            "t2.zip/(5) FoldersFiles x/KKHOST-1_setup.log",
        ];
        let m = Masker::build_with_paths([msg], paths, &[]);
        let t = m.mask(msg);
        assert_eq!(t, r"user C:\Users\<user-1>\x computername: <host-1>");
        let out: Vec<String> = paths.iter().map(|p| m.mask_path(p)).collect();
        assert_eq!(out[0], "t2.zip/(1) FoldersFiles x/<user-1>_install.log");
        assert_eq!(out[1], "t2.zip/(2) FoldersFiles <user-1>/b.log");
        assert_eq!(out[2], "t2.zip/(3) FoldersFiles <host-1>/c.log");
        assert_eq!(out[3], "t2.zip/(5) FoldersFiles x/<host-1>_setup.log");
        // a literal is a word: not inside a longer one, not inside a placeholder
        assert_eq!(m.mask("kkusers KKHOST-10"), "kkusers KKHOST-10");
    }

    /// B2: profile names with blanks or underscores are masked in full.
    #[test]
    fn profile_names_with_blanks_and_underscores() {
        let paths = [
            "p.zip/(66) FoldersFiles Users_erika_beispiel_AppData_Local_Temp/a1.log",
            "p.zip/(67) FoldersFiles Users_Erika Beispiel_AppData_Local_Temp/a2.log",
            "p.zip/Users/Otto Normal/AppData/a5.log",
            "p.zip/(75) FoldersFiles documents and settings_yyuser_temp/a8.log",
            "p.zip/(78) FoldersFiles Users_Erika Beispiel/a9.log",
        ];
        let m = Masker::build_with_paths(std::iter::empty(), paths, &[]);
        for p in paths {
            let o = m.mask_path(p);
            for leak in [
                "erika", "Erika", "beispiel", "Beispiel", "Otto", "Normal", "yyuser",
            ] {
                assert!(!o.contains(leak), "{leak} in {o}");
            }
        }
        assert!(m
            .mask_path(paths[0])
            .contains("Users_<user-1>_AppData_Local_Temp/a1.log"));
        // free text: "C:\Users\First Last\..." up to the separator
        assert_eq!(
            m.mask(r"in C:\Users\Otto Normal\AppData x"),
            format!(r"in C:\Users\{}\AppData x", m.get("user", "Otto Normal"))
        );
    }

    /// S1/N5: the device in "DiagLogs-<device>-<timestamp>.zip" is a host everywhere.
    #[test]
    fn diaglogs_package_name_is_a_host() {
        let p = "DiagLogs-ZZHOST-555-20261217.zip/(12) Events/x.evtx";
        let m = Masker::build_with_paths(std::iter::empty(), [p], &[]);
        assert_eq!(
            m.mask_path(p),
            "DiagLogs-<host-1>-20261217.zip/(12) Events/x.evtx"
        );
        assert_eq!(
            m.mask_file_name("DiagLogs-ZZHOST-555-20261217.zip"),
            "DiagLogs-<host-1>-20261217.zip"
        );
        assert_eq!(m.mask("device zzhost-555 seen"), "device <host-1> seen");
    }

    /// S4: identity-bearing file names: host, GUID and the other non-standard
    /// parts are masked; standard names stay readable.
    #[test]
    fn file_names_with_identity() {
        let paths = [
            "x/MSI_ZZHOST-888_wwuser.log",
            "x/ZZHOST-999_uuuser_install.LOG",
            "x/setup_11111111-2222-4333-8444-555555555555.log",
            "x/DeviceHash_PC1.csv",
            "x/IntuneManagementExtension.log",
            "x/MSI4f2a1.LOG",
        ];
        let m = Masker::build_with_paths(std::iter::empty(), paths, &[]);
        let out: Vec<String> = paths.iter().map(|p| m.mask_path(p)).collect();
        for o in &out {
            for leak in ["ZZHOST", "wwuser", "uuuser", "11111111", "PC1"] {
                assert!(!o.contains(leak), "{leak} in {o}");
            }
        }
        assert!(
            out[0].starts_with("x/MSI_<host-") && out[0].ends_with(".log"),
            "{}",
            out[0]
        );
        assert!(out[1].ends_with("_install.LOG"), "{}", out[1]);
        assert!(out[2].starts_with("x/setup_<id-1>"), "{}", out[2]);
        assert_eq!(out[4], paths[4]);
        assert_eq!(out[5], paths[5]);
    }

    /// S5: folder parts without a profile pattern.
    #[test]
    fn folder_parts_company_home_share_domain_host() {
        let paths = [
            "p.zip/(69) FoldersFiles Users_zzuser_OneDrive - Zetacorp AG_Documents/a4.log",
            "p.zip/share/homes/qquser/a6.log",
            "p.zip/(76) FoldersFiles x/intra.zetacorp.example/a9.log",
            "p.zip/(70) FoldersFiles ProgramData_ZZHOST-777_Logs/a7.log",
            r"\\fs01\homes$\amuster\x.log",
        ];
        let m = Masker::build_with_paths(std::iter::empty(), paths, &[]);
        for p in paths {
            let o = m.mask_path(p);
            for leak in [
                "zzuser", "Zetacorp", "qquser", "zetacorp", "intra", "ZZHOST", "amuster", "fs01",
                "homes$",
            ] {
                assert!(!o.contains(leak), "{leak} in {o}");
            }
        }
        assert!(
            m.mask_path(paths[0])
                .contains("Users_<user-1>_OneDrive - <org-1>_Documents/"),
            "{}",
            m.mask_path(paths[0])
        );
        // an unseen home share user is masked as well
        let o = m.mask_path(r"\\fs02\users\bmuster\y.log");
        assert!(!o.contains("bmuster") && !o.contains("fs02"), "{o}");
        assert_eq!(m.mask("Zetacorp AG"), m.mask_literals("Zetacorp AG"));
        assert!(!m.mask("Zetacorp AG").contains("Zetacorp"));
    }

    /// S6: UNC paths after "word:" or ">" and JSON-escaped; no URL schemes.
    #[test]
    fn unc_after_colon_and_json_escaped() {
        let t = r#"x \\\\fsjson01\\dept$ and path:\\fscolon01\dept2$ <a>\\fsgt01\s$"#;
        let m = Masker::build([t], &[]);
        let o = m.mask(t);
        for leak in ["fsjson01", "dept$", "fscolon01", "dept2$", "fsgt01"] {
            assert!(!o.contains(leak), "{leak} in {o}");
        }
        let url = "see https://login.example.net/x and C:\\\\Windows\\\\Temp";
        assert_eq!(Masker::build([url], &[]).mask(url), url);
    }

    /// N2: the e-mail pattern does not eat the extension of a file name.
    #[test]
    fn email_file_name_keeps_extension() {
        let p = "x/vvuser@zetacorp.example.log";
        let m = Masker::build_with_paths(std::iter::empty(), [p], &[]);
        assert_eq!(m.mask_path(p), "x/<upn-1>.log");
        assert!(!m.mask("host intra.zetacorp.example").contains("zetacorp"));
    }

    /// N3: home users and path GUIDs are assigned while building (counted,
    /// sequential); unseen values get a salted hash, not a plain one.
    #[test]
    fn home_and_path_guids_are_counted_and_hash_is_salted() {
        let p = "/home/kkuser/x_99999999-2222-4333-8444-555555555555/d.log";
        let m = Masker::build_with_paths(std::iter::empty(), [p], &[]);
        assert_eq!(m.mask_path(p), "/home/<user-1>/x_<id-1>/d.log");
        let st = m.stats();
        assert!(
            st.contains(&("user".into(), 1)) && st.contains(&("id".into(), 1)),
            "{st:?}"
        );
        let unsalted = format!("<user-x{:04x}>", fnv("otheruser", 0) & 0xffff);
        let a = Masker::build_with_paths(std::iter::empty(), ["a/b"], &[]);
        let b = Masker::build_with_paths(std::iter::empty(), ["a/b"], &[]);
        let ha = a.mask_path("/home/otheruser/x.log");
        let hb = b.mask_path("/home/otheruser/x.log");
        assert!(
            !(ha.contains(&unsalted) && hb.contains(&unsalted)),
            "{ha} {hb}"
        );
    }

    /// Parts learned only from an identity-bearing file name are masked in
    /// file and folder names, not in free text.
    #[test]
    fn file_name_parts_stay_readable_in_text() {
        let paths = [
            "pkg.zip/IME/ACME_Tool_1.0_XYZ_001_ZZHOST-321.log",
            "pkg.zip/XYZ/other.log",
        ];
        let msg = "Installed ACME_Tool_1.0_XYZ_001 on computername: ZZHOST-321";
        let m = Masker::build_with_paths([msg], paths, &[]);
        let f = m.mask_path(paths[0]);
        for leak in ["ACME", "Tool", "XYZ", "ZZHOST"] {
            assert!(!f.contains(leak), "{leak} in {f}");
        }
        assert!(f.starts_with("pkg.zip/IME/<name-"), "{f}");
        assert!(f.ends_with("_<host-1>.log"), "{f}");
        // the same parts as folder names: masked as well
        assert!(
            !m.mask_path(paths[1]).contains("XYZ"),
            "{}",
            m.mask_path(paths[1])
        );
        // free text: only the real identity is masked
        assert_eq!(
            m.mask(msg),
            "Installed ACME_Tool_1.0_XYZ_001 on computername: <host-1>"
        );
    }

    /// The reveal map gives the value as first seen (original case).
    #[test]
    fn reveal_map_keeps_original_case() {
        let msg = r"user C:\Users\KkUser\x computername: KKHOST-1 anna.Muster@Contoso.example";
        let m = Masker::build([msg], &[]);
        let r = m.reveal_map();
        let get = |ph: &str| r.iter().find(|(p, _)| p == ph).map(|(_, v)| v.as_str());
        assert_eq!(get("<user-1>"), Some("KkUser"));
        assert_eq!(get("<host-1>"), Some("KKHOST-1"));
        assert_eq!(get("<upn-1>"), Some("anna.Muster@Contoso.example"));
        assert!(Masker::disabled().reveal_map().is_empty());
    }

    /// The Autopilot placeholder account keeps its name, its domain is masked.
    #[test]
    fn autopilot_placeholder_masks_domain_only() {
        let t = "Enrollment UPN fooUser@zetacorp.example, user anna@zetacorp.example";
        let m = Masker::build([t], &[]);
        assert_eq!(m.mask(t), "Enrollment UPN fooUser@<domain-1>, user <upn-1>");
    }

    /// Event data user fields are users (machine accounts: hosts); well-known
    /// principals stay readable.
    #[test]
    fn event_data_user_fields() {
        let t = "SubjectUserSid=S-1-5-18; SubjectUserName=10012345; SubjectDomainName=EXAMPLE; TargetUserName=jdoe; TargetOutboundUserName=-; AccountName=PC-EXAMPLE-9$; SamAccountName=svc_example";
        let w = "SubjectUserName=SYSTEM; TargetUserName=LOCAL SERVICE; AccountName=DWM-3; TargetUserName=ANONYMOUS LOGON";
        let m = Masker::build([t, w], &[]);
        let o = m.mask(t);
        for leak in ["10012345", "jdoe", "PC-EXAMPLE-9", "svc_example"] {
            assert!(!o.contains(leak), "{leak} in {o}");
        }
        assert!(o.contains("SubjectUserName=<user-1>"), "{o}");
        assert!(o.contains("TargetOutboundUserName=-"), "{o}");
        assert!(o.contains("AccountName=<host-1>$"), "{o}");
        assert_eq!(m.mask(w), w);
        // learned as literals: the same user elsewhere in text
        assert_eq!(m.mask("logon by jdoe"), "logon by <user-2>");
    }

    /// The account lines of a PSAppDeployToolkit log (#45): nothing else in the
    /// package has to name the user.
    #[test]
    fn psadt_accounts() {
        for (domain, user) in [
            ("CONTOSO", "kimdoe"),
            ("contoso", "kim.doe"),
            ("AzureAD", "KimDoe"),
            ("CONTOSO", "Kim Doe"),
            ("ZZHOST-777", "müllerkim"),
        ] {
            for line in [
                format!("[Initialization] :: Current User is [{domain}\\{user}]."),
                format!("The active logged on user [{domain}\\{user}] has a session"),
                format!("The following users are logged on to the system: [{domain}\\{user}]."),
                format!("NTAccount           : {domain}\\{user} "),
            ] {
                let o = Masker::build([line.as_str()], &[]).mask(&line);
                assert!(!o.contains(user) && !o.contains(domain), "{o}");
                assert!(o.contains("<account-"), "{o}");
                // not learned before: masked all the same
                let o = Masker::build(["other"], &[]).mask(&line);
                assert!(!o.contains(user) && !o.contains(domain), "{o}");
            }
        }
        for line in [
            "Current User is [NT AUTHORITY\\SYSTEM]",
            "Current User is [NT-AUTORITÄT\\SYSTEM]",
            "the user [Install] has no\\path",
            "for the user [HKCU\\Software]",
            "for the user [C:\\Temp] and [HKLM\\SOFTWARE\\Contoso]",
        ] {
            assert_eq!(Masker::build([line], &[]).mask(line), line);
        }
    }

    /// A company without its legal form reads as the same company (#128).
    #[test]
    fn companies_without_their_legal_form() {
        let given = [
            ("tenant".to_string(), "Fabrikam Tools AG".to_string()),
            ("org".to_string(), "Zetacorp GmbH & Co. KG".to_string()),
            ("org".to_string(), "Zetacorp GmbH".to_string()),
        ];
        let m = Masker::build([], &given);
        for (text, want) in [
            ("Fabrikam Tools AG", "<tenant-1>"),
            ("the Fabrikam Tools Agent", "the <tenant-1> Agent"),
            ("FABRIKAM TOOLS_x", "<tenant-1>_x"),
            ("Zetacorp GmbH & Co. KG", "<org-1>"),
            ("Zetacorp GmbH", "<org-2>"),
            (r"C:\ProgramData\zetacorp\x", r"C:\ProgramData\<org-1>\x"),
            (r"ran as ZETACORP\", r"ran as <org-1>\"),
            // no word of its own, and half of the name
            ("Zetacorporation MyZetacorp", "Zetacorporation MyZetacorp"),
            ("Fabrikam", "Fabrikam"),
        ] {
            assert_eq!(m.mask(text), want);
            assert_eq!(m.mask(want), want, "second pass");
        }
        assert_eq!(
            m.mask_path("Logs/Zetacorp/Zetacorp_Tool.log"),
            "Logs/<org-1>/<org-1>_Tool.log"
        );
        // reveal gives the name as it is known
        let known = m.reveal_map();
        assert!(known.contains(&("<org-1>".into(), "Zetacorp GmbH & Co. KG".into())));
        // an account of the company is masked as a whole
        let m = Masker::build(["Current User is [ZETACORP\\kim]"], &given);
        let out = m.mask("Current User is [ZETACORP\\lee]");
        assert!(!out.contains("lee") && !out.contains("ZETA"), "{out}");
    }

    #[test]
    fn ordinary_words_are_no_company() {
        for (name, short) in [
            ("Fabrikam AG", Some("Fabrikam")),
            ("Fabrikam, Inc.", Some("Fabrikam")),
            ("Fabrikam S.A.", Some("Fabrikam")),
            (
                "Fabrikam Software Solutions Ltd",
                Some("Fabrikam Software Solutions"),
            ),
            ("Zürichsee A/S", Some("Zürichsee")),
            // short, ordinary, no legal form, nothing left
            ("Post AG", None),
            ("Tailsp AG", None),
            ("Bridge Ltd", None),
            ("Bridge IT Ltd", None),
            ("Business Solutions GmbH", None),
            ("Software AG", None),
            ("Update Service Inc.", None),
            ("Explorer AG", None),
            ("Manager GmbH", None),
            ("Explorer Record GmbH", Some("Explorer Record")),
            ("Fabrikam SE & Co. KGaA", Some("Fabrikam")),
            ("Fabrikam KGaA", Some("Fabrikam")),
            ("Fabrikam", None),
            ("Fabrikam Tools", None),
            ("Fabrikam & Partner", None),
            ("AG", None),
            ("", None),
        ] {
            assert_eq!(without_legal_form(name), short, "{name}");
        }
        // hosts and users are no companies
        let given = [("user".to_string(), "Fabrikam AG".to_string())];
        assert_eq!(Masker::build([], &given).mask("Fabrikam"), "Fabrikam");
    }

    /// The domain can be masked already; the name behind it is known all the same.
    #[test]
    fn an_account_begins_with_a_placeholder() {
        assert_eq!(bare_account(r"<domain-1>\kimxy /y"), r"<domain-1>\kimxy");
        let m = Masker::build([r"net use X: \\zzfs\zz /user:<domain-1>\kimxy z"], &[]);
        let out = m.mask("profile of kimxy");
        assert!(!out.contains("kimxy"), "{out}");
    }

    /// The account a command line names with `/user:` or `/u:` (#136).
    #[test]
    fn accounts_behind_a_user_switch() {
        let known = [
            r"net use X: \\zzfs\zzdata /user:CONTOSO\svc-share <redacted:password>",
            "runas /user:kim@contoso.example cmd",
        ];
        let forms = [
            (r"/user:CONTOSO\svc-share x", "/user:<account-1> x"),
            (r"/USER:contoso\SVC-Share", "/USER:<account-1>"),
            (r"/u:CONTOSO\svc-share.", "/u:<account-1>."),
            (r"(/U:CONTOSO\svc-share)", "(/U:<account-1>)"),
            (r#"/user:"CONTOSO\svc-share" x"#, r#"/user:"<account-1>" x"#),
            (r"/user:'CONTOSO\svc-share' x", "/user:'<account-1>' x"),
            (r#""/user:CONTOSO\svc-share" x"#, r#""/user:<account-1>" x"#),
            (
                r#"\"/user:CONTOSO\\svc-share\" x"#,
                r#"\"/user:<account-1>\" x"#,
            ),
            (
                r#"/user:\"CONTOSO\\svc-share\" x"#,
                r#"/user:\"<account-1>\" x"#,
            ),
            ("/user:kim@contoso.example", "/user:<upn-1>"),
            (r"/user:.\svc-share", r"/user:.\<user-1>"),
            ("/user:svc-share x", "/user:<user-1> x"),
            ("/u:\"svc-share\"", "/u:\"<user-1>\""),
            (
                r"/user:<domain-9>\svc-share x",
                r"/user:<domain-9>\<user-1> x",
            ),
            ("ran svc-share", "ran <user-1>"),
            (r"as CONTOSO\svc-share", "as <account-1>"),
        ];
        let m = Masker::build(known, &[]);
        for (text, want) in forms {
            assert_eq!(m.mask(text), want, "{text}");
            assert_eq!(m.mask(want), want, "second pass");
        }
        // nothing known before: the whole account goes, also with blanks, an
        // apostrophe, an umlaut, and without a dot in the domain
        for (text, start, end) in [
            (
                r#"/user:"FABRIKAM\ann lee" x"#,
                "/user:\"<account-x",
                ">\" x",
            ),
            (
                r#""/user:FABRIKAM\ann lee" x"#,
                "\"/user:<account-x",
                ">\" x",
            ),
            (r"/user:FABRIKAM\o'neil x", "/user:<account-x", "> x"),
            (r"/user:FABRIKAM\jürg x", "/user:<account-x", "> x"),
            ("/user:jürg@fabrikam.example x", "/user:<upn-x", "> x"),
            ("/u:ann@fabrikam x", "/u:<upn-x", "> x"),
            ("/u:ann, x", "/u:<user-x", ">, x"),
            ("/user:ZZPC-1$ x", "/user:<host-x", ">$ x"),
        ] {
            let out = Masker::build([], &[]).mask(text);
            assert!(out.starts_with(start) && out.ends_with(end), "{out}");
            assert_eq!(out.len(), start.len() + 4 + end.len(), "{out}");
        }
    }

    /// An account named like a word of every log is masked where it is given only.
    #[test]
    fn an_account_named_like_an_ordinary_word_is_no_literal() {
        for name in ["install", "Service", "setup"] {
            let text = format!("runas /user:{name} x");
            let m = Masker::build([text.as_str()], &[]);
            assert!(!m.mask(&text).contains(name), "{}", m.mask(&text));
            let log = format!("the {name} failed");
            assert_eq!(m.mask(&log), log);
            // with its domain it is known as a whole
            let text = format!(r"runas /user:CONTOSO\{name} x");
            let m = Masker::build([text.as_str()], &[]);
            assert_eq!(m.mask(&text), "runas /user:<account-1> x");
            assert_eq!(m.mask(&log), log);
        }
    }

    /// A switch inside the quoted value of another one: the ranges overlap, which
    /// ended the program.
    #[test]
    fn a_user_switch_inside_the_account_of_another_one() {
        for text in [
            r#"/user:"FABRIKAM\ann /user:bob" x"#,
            r#""/user:FABRIKAM\ann /u:CONTOSO\kim" x"#,
            r#"schtasks /ru "FABRIKAM\ann /user:bob" x"#,
        ] {
            let out = Masker::build([text], &[]).mask(text);
            assert!(!out.contains("ann") && !out.contains("FABRIKAM"), "{out}");
            assert!(out.ends_with(">\" x"), "{out}");
        }
    }

    /// A blank between the backslash and the name: the range was off by it and
    /// could end inside a letter.
    #[test]
    fn a_blank_before_the_name_of_an_account() {
        for (text, want) in [
            (r#"/user:".\ éé" x"#, r#"/user:".\ <user-1>" x"#),
            (
                r#"/user:"<domain-1>\ zoé" x"#,
                r#"/user:"<domain-1>\ <user-1>" x"#,
            ),
            (
                r#"schtasks /ru ".\  ößü" x"#,
                r#"schtasks /ru ".\  <user-1>" x"#,
            ),
        ] {
            assert_eq!(Masker::build([text], &[]).mask(text), want);
        }
        // longer than an account can be, cut inside a letter or not
        for switch in ["/user:", "/user:a", "schtasks /ru ", "schtasks /ru a"] {
            let text = format!("{switch}{}", "é".repeat(600));
            assert_eq!(switch_users(&text).len(), 1);
        }
    }

    /// Switches, quotes and letters of several bytes in any order: every range
    /// that is cut out begins and ends between two letters.
    #[test]
    fn switches_and_quotes_in_any_order_end_no_program() {
        const BEFORE: &[&str] = &[
            "",
            "",
            " ",
            "é",
            "€",
            "\n",
            "\r\n",
            "\n😀",
            "<redacted:password>",
            "ß ",
            "|",
            "\u{a0}",
        ];
        const SWITCH: &[&str] = &[
            "/user:",
            "/u:",
            "/ru ",
            "-ru:",
            "/rp ",
            "/rp:",
            "/p ",
            "\"/rp\" ",
            "'/ru','",
            "\"/rp:",
            "schtasks /create /ru ",
            "net use x ",
            "net user ",
            "password=",
            "token: ",
            "pwd is ",
            "ConvertTo-SecureString ",
            "Bearer ",
            "PASSWORD.1A2B3C4D_0001_4AAA_8BBB_0123456789AB=",
            "\"DbPassword\" value=",
            "password%3D",
        ];
        const QUOTE: &[&str] = &["", "\"", "'", "\\\"", "`\"", "\"\""];
        const LEAD: &[&str] = &[
            "",
            "",
            " ",
            ".\\",
            ".\\ ",
            "<domain-1>\\ ",
            "FABRIKAM\\",
            "\u{a0}",
            "<redacted:",
            "$",
            "-",
        ];
        const WORD: &[&str] = &[
            "",
            "é",
            "zoé",
            "ÄÖ ü",
            "Zk7#vQ2pLm",
            "😀İ",
            "a",
            "€uro€ x",
            "*",
        ];
        const AFTER: &[&str] = &[
            "", "\"", "'", "\\\"", " ", "\\", "\n", ";", "\u{a0}", ", ", "]LOG]!>", "/f ",
        ];
        let mut seed = 141_u64;
        let mut pick = |from: &[&'static str]| {
            // xorshift, always the same texts
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            from[(seed % from.len() as u64) as usize]
        };
        for _ in 0..250 {
            let mut text = String::new();
            for _ in 0..4 {
                for from in [BEFORE, SWITCH, QUOTE, LEAD, WORD, AFTER] {
                    text.push_str(pick(from));
                }
            }
            let mut end = 0;
            for u in switch_users(&text) {
                assert!(end <= u.start && u.start < u.end, "{text:?}");
                end = u.end;
            }
            let shown =
                std::panic::catch_unwind(|| Masker::build([text.as_str()], &[]).mask(&text));
            assert!(shown.is_ok(), "{text:?}");
        }
    }

    #[test]
    fn a_user_switch_whose_account_stands_on_the_next_line() {
        for (before, after) in [
            (
                "net use X: \\\\srv\\share /user:^\r\n  ",
                "^\r\n /persistent:no",
            ),
            ("tool /u:`\n", " `\n /quiet"),
            ("tool /user:^\n ^\n\"", "\" /quiet"),
            ("tool /user:", "^\n/quiet"),
        ] {
            let text = |name: &str| format!("{before}{name}{after}");
            let line = text("wwolfgang");
            let m = Masker::build([line.as_str(), "seen: wwolfgang"], &[]);
            let shown = m.mask(&line);
            assert!(!shown.contains("wwolfgang"), "{shown}");
            assert!(shown.ends_with(&format!(">{after}")), "{shown}");
            assert_eq!(m.mask("seen: wwolfgang"), "seen: <user-1>", "{line}");
        }
        // only the end of a line, or code in Markdown
        for text in ["tool /user:\nquite", "tool /user:^ \nquite"] {
            assert_eq!(Masker::build([text], &[]).mask(text), text);
        }
    }

    #[test]
    fn a_user_switch_without_an_account_stays() {
        let texts = [
            "gpresult /scope user /user and gpupdate /target:user /force",
            "https://contoso.example/user:list and docs/user:guide",
            "GET /user:list/items HTTP/1.1",
            r"C:\tools/u:x",
            r"net use Z: \\?\x /user:%USERDOMAIN%\%USERNAME% *",
            r"/user:$env:USERNAME /user:{0} /user: x /user:",
            r"/user:SYSTEM /user:NT-AUTORITÄT",
            "/user:\"NT AUTHORITY\\SYSTEM\" /user:true /u:0 /u:1033",
            "/user:<user-3> /user:<redacted:password> /username:x /url:x",
            r"/user:BUILTIN\Zzbatch x",
        ];
        let m = Masker::build(texts, &[]);
        for t in [0, 1, 2, 3, 5, 7, 8, 9] {
            assert_eq!(m.mask(texts[t]), texts[t]);
        }
        assert!(m
            .mask(texts[4])
            .contains(r"/user:%USERDOMAIN%\%USERNAME% *"));
        assert!(m.mask(texts[6]).starts_with("/user:SYSTEM "));
    }

    /// The account a scheduled task runs as (`schtasks /ru`), given behind a blank
    /// or a colon (#141).
    #[test]
    fn accounts_of_scheduled_tasks() {
        let known = r"schtasks /create /tn Demo /ru CONTOSO\svc-share /rp <redacted:password>";
        let m = Masker::build([known], &[]);
        for (text, want) in [
            (
                r"schtasks /create /RU CONTOSO\svc-share /f",
                "schtasks /create /RU <account-1> /f",
            ),
            (
                r"schtasks -create -ru contoso\svc-share -f",
                "schtasks -create -ru <account-1> -f",
            ),
            (
                r"/create /ru:CONTOSO\svc-share /sc daily",
                "/create /ru:<account-1> /sc daily",
            ),
            (
                r#"schtasks /ru "CONTOSO\svc-share" /f"#,
                r#"schtasks /ru "<account-1>" /f"#,
            ),
            (
                r"/rp <redacted:password> /ru 'CONTOSO\svc-share'",
                "/rp <redacted:password> /ru '<account-1>'",
            ),
            (
                r#"schtasks /ru \"CONTOSO\\svc-share\" /f"#,
                r#"schtasks /ru \"<account-1>\" /f"#,
            ),
            (
                r"schtasks '/ru','CONTOSO\svc-share','/f'",
                "schtasks '/ru','<account-1>','/f'",
            ),
            (
                r#"schtasks "/ru:CONTOSO\svc-share" /f"#,
                r#"schtasks "/ru:<account-1>" /f"#,
            ),
            ("schtasks /ru svc-share /f", "schtasks /ru <user-1> /f"),
            (
                r"net use /user:CONTOSO\svc-share & schtasks /ru svc-share",
                "net use /user:<account-1> & schtasks /ru <user-1>",
            ),
            ("ran svc-share", "ran <user-1>"),
        ] {
            assert_eq!(m.mask(text), want, "{text}");
            assert_eq!(m.mask(want), want, "second pass");
        }
        // written over several lines, with the mark of either shell
        for mark in ["^\r\n", "`\n"] {
            let text = |who: &str| {
                format!("schtasks /create {mark}  /tn Demo {mark}  /ru {who} {mark}  /f")
            };
            let known = text(r"FABRIKAM\ann");
            let m = Masker::build([known.as_str()], &[]);
            assert_eq!(m.mask(&text(r"FABRIKAM\ann")), text("<account-1>"));
            let apart = text(r"FABRIKAM\ann").replace(mark, "\n");
            assert_eq!(Masker::build([apart.as_str()], &[]).mask(&apart), apart);
            // the account on the line below its switch, seven more above it, and
            // the mark right behind it
            for (before, after) in [
                (format!("schtasks /create /ru {mark}  "), " /f"),
                (format!("schtasks /create /ru:{mark}{mark}"), " /f"),
                (
                    format!(
                        "schtasks /create{}/ru {mark}",
                        format!(" {mark}/f").repeat(7) + " " + mark
                    ),
                    "",
                ),
                ("schtasks /create /ru ".into(), mark),
            ] {
                let text = |who: &str| format!("{before}{who}{after}");
                let known = text(r"FABRIKAM\ann");
                let m = Masker::build([known.as_str()], &[]);
                assert_eq!(m.mask(&known), text("<account-1>"));
            }
        }
        let out = Masker::build([], &[]).mask("schtasks /ru \"FABRIKAM\\ann lee\" /f");
        assert!(out.starts_with("schtasks /ru \"<account-x"), "{out}");
        let upn = Masker::build([], &[]).mask("schtasks /ru ann@fabrikam /f");
        assert!(upn.starts_with("schtasks /ru <upn-x"), "{upn}");
    }

    /// Built-in accounts, words of every log and the same letters elsewhere.
    #[test]
    fn a_scheduled_task_without_an_account_of_its_own_stays() {
        let accounts = [
            "SYSTEM",
            "system",
            "\"\"",
            "''",
            "\"SYSTEM\"",
            r#""NT AUTHORITY\SYSTEM""#,
            r"NT AUTHORITY\SYSTEM",
            r#""NT AUTHORITY\LOCAL SERVICE""#,
            r#""NT-AUTORITÄT\NETZWERKDIENST""#,
            r"NT-AUTORITÄT\SYSTEM",
            r"BUILTIN\Administrators",
            "LOCALSERVICE",
            "NETWORKSERVICE",
            "\"LOCAL SERVICE\"",
            "NETWORK SERVICE",
            "INTERACTIVE",
            "Administrators",
            "Administrator",
            "Administratoren",
            "Benutzer",
            "Jeder",
            "Everyone",
            "Guests",
            "Gast",
            "Gäste",
            "\"Power Users\"",
            "\"LOKALER DIENST\"",
            "LOKALER DIENST",
            "LocalSystem",
            r"VORDEFINIERT\Benutzer",
            r#""NT AUTHORITY\NetworkService""#,
            "Users",
            "\"Authenticated Users\"",
            "install",
            "Service",
            "Agent",
            "%USERNAME%",
            "$env:USERNAME",
            "S-1-5-18",
            "/rp",
            "/sc daily",
            "<user-3>",
        ];
        let texts: Vec<String> = accounts
            .iter()
            .map(|a| format!("schtasks /create /tn Demo /ru {a} /f"))
            .collect();
        let others = [
            "Can be combined with /RU and /RP switches.",
            "schtasks: /ru is set, /ru must be given",
            "/ru zzword and nothing of a task",
            "grep -ru zzword folder",
            "setup.exe /ru zzword",
            "https://contoso.example/ru zzword /tn",
        ];
        let texts: Vec<&str> = texts.iter().map(String::as_str).chain(others).collect();
        let m = Masker::build(texts.iter().copied(), &[]);
        for t in &texts {
            assert_eq!(m.mask(t), *t);
        }
        for log in ["the install failed", "Users and Service", "zzword"] {
            assert_eq!(m.mask(log), log);
        }
        // a name that only begins like a built-in one is an account
        for (text, want) in [
            (
                r#"schtasks /ru "Interactive Kiosk" /f"#,
                r#"schtasks /ru "<user-1>" /f"#,
            ),
            (
                r#"schtasks /ru "Benutzer Zwei" /f"#,
                r#"schtasks /ru "<user-1>" /f"#,
            ),
            (r"schtasks /ru jeder\zoe /f", "schtasks /ru <account-1> /f"),
        ] {
            assert_eq!(Masker::build([text], &[]).mask(text), want);
        }
        // with a domain of its own the account goes, its name is no literal
        let text = r"schtasks /ru CONTOSO\install /f";
        let m = Masker::build([text], &[]);
        assert_eq!(m.mask(text), "schtasks /ru <account-1> /f");
        assert_eq!(m.mask("the install failed"), "the install failed");
    }

    /// One line of `n` of these switches takes about as long as 32 lines that share
    /// them, up to 32 times as long if it is read to its end for every switch. Both
    /// sides are the same amount of work, so a busy machine slows both down, and what
    /// it adds goes away with the best of several rounds. Only a factor that stays
    /// through them fails: three at least, no more once they took half a minute.
    ///
    /// Measured on a busy machine: 0.9 to 1.2, one time 1.9. Without the limit of
    /// `ACCOUNT_LEN`: 3 for 16 000 tasks, 9 for 64 000, 26 for 1000 accounts.
    fn takes_linear_time(switch: &str, n: usize) {
        let (short, long) = (switch.repeat(n / 32), switch.repeat(n / 32 * 32));
        let time = |text: &str, n: usize, times: usize| {
            let t0 = std::time::Instant::now();
            for _ in 0..times {
                assert_eq!(switch_users(text).len(), n);
            }
            t0.elapsed()
        };
        let (mut many, mut one) = (std::time::Duration::MAX, std::time::Duration::MAX);
        let began = std::time::Instant::now();
        for round in 1..=8 {
            many = many.min(time(&short, n / 32, 32));
            one = one.min(time(&long, n / 32 * 32, 1));
            // not before the short side had its chance as well
            if round >= 3 && one < many * 3 {
                return;
            }
            if round >= 3 && began.elapsed().as_secs() >= 30 {
                break;
            }
        }
        panic!("32 short lines {many:?}, one long line {one:?}");
    }

    #[test]
    fn accounts_of_scheduled_tasks_on_a_long_line_take_linear_time() {
        takes_linear_time(r"/tn a /ru CONTOSO\kim /rp none ", 48_000);
    }

    /// A long line is not read to its end for every switch on it.
    #[test]
    fn user_switches_on_a_long_line_take_linear_time() {
        takes_linear_time(r"/user:CONTOSO\kim password=none ", 2_000);
    }

    #[test]
    fn stated_accounts_as_literals() {
        let of = |a: &str| {
            let l = account_literals(a);
            let l: Vec<String> = l.iter().map(|(k, v)| format!("{k}={v}")).collect();
            l.join(" ")
        };
        for (account, want) in [
            ("CONTOSO\\kim", "user=kim domain=CONTOSO"),
            ("kim", "user=kim"),
            ("CONTOSO\\PC-1$", "host=PC-1 domain=CONTOSO"),
            // the same on every device
            ("AzureAD\\kim", "user=kim"),
            ("WORKGROUP\\kim", "user=kim"),
            ("NT AUTHORITY\\SYSTEM", ""),
            ("NT-AUTORITÄT\\Netzwerkdienst", ""),
            ("Window Manager\\DWM-1", ""),
            ("CONTOSO\\defaultuser0", "domain=CONTOSO"),
            ("Local\\kim", "user=kim"),
            ("\\", ""),
        ] {
            assert_eq!(of(account), want, "{account}");
        }
    }

    #[test]
    fn stated_domains_as_literals() {
        let of = |d: &str| domain_literal(d).map(|(_, v)| v);
        assert_eq!(of(" CONTOSO ").as_deref(), Some("CONTOSO"));
        assert_eq!(of("contoso.example").as_deref(), Some("contoso.example"));
        // USERDOMAIN of a process that runs as SYSTEM, and words of the logs
        for d in [
            "NT AUTHORITY",
            "NT-AUTORITÄT",
            "WORKGROUP",
            "Intune",
            "",
            ".",
        ] {
            assert_eq!(of(d), None, "{d}");
        }
    }

    /// Issue #11: with many names the pattern of all of them could not be built,
    /// and no known name was masked any more.
    #[test]
    fn many_names_are_all_masked() {
        let names: Vec<String> = (0..20_000).map(|i| format!("kk{i:05}zz")).collect();
        let lines: Vec<String> = names
            .iter()
            .map(|n| format!(r"C:\Users\{n}\AppData"))
            .collect();
        let m = Masker::build(
            lines.iter().map(String::as_str),
            &[("host".into(), "QQHOST-0815".into())],
        );
        assert_eq!(
            m.mask("logon on qqhost-0815, twice"),
            "logon on <host-1>, twice"
        );
        for (i, n) in names.iter().enumerate().step_by(997) {
            let upper = n.to_uppercase();
            assert_eq!(
                m.mask(&format!("({upper}) and x{n} and {n}")),
                format!("(<user-{}>) and x{n} and <user-{}>", i + 1, i + 1)
            );
        }
        // file and folder names have their own list
        let path = format!("Logs/Tool_{}_QQHOST-0815.log", names[19_999]);
        assert_eq!(m.mask_path(&path), "Logs/Tool_<user-20000>_<host-1>.log");
    }

    /// The time depends on the text, not on the number of names.
    #[test]
    fn many_names_take_no_longer() {
        let text = "logon of kk00001zz from here, nothing else to see\n".repeat(20_000);
        let time = |n: usize| {
            let names: Vec<(String, String)> = (0..n)
                .map(|i| ("user".to_string(), format!("kk{i:05}zz")))
                .collect();
            let m = Masker::build([], &names);
            let t0 = std::time::Instant::now();
            assert!(!m.mask_literals(&text).contains("kk0"));
            t0.elapsed()
        };
        time(50);
        let (few, many) = (time(50), time(20_000));
        let limit = few * 20 + std::time::Duration::from_millis(200);
        assert!(many < limit, "{few:?} -> {many:?}");
    }

    #[test]
    fn words_are_found_like_before() {
        let lit = |v: &str, k: &str| (k.to_string(), v.to_string());
        let m = Masker::build(
            [],
            &[
                lit("Jörg Müller", "user"),
                lit("jörg", "user"),
                lit("PC-1", "host"),
                lit("PC-1-A", "host"),
                lit("token", "share"),
                lit("dept$", "share"),
                lit("\u{b5}lab1", "host"),
            ],
        );
        for (text, want) in [
            ("JÖRG MÜLLER, Jörg M", "<user-1>, <user-2> M"),
            (
                "pc-1 pc-1-a pc-1-b pc-12",
                "<host-1> <host-2> <host-1>-b pc-12",
            ),
            // a longer name that does not fit does not hide the shorter one
            ("pc-1-abc", "<host-1>-abc"),
            // a name that is also the kind of a placeholder
            (
                "token=<redacted:token> <token-1>",
                "<share-1>=<redacted:token> <token-1>",
            ),
            (r"x\DEPT$\y dept$1", r"x\<share-2>\y <share-2>1"),
            ("İx Jörg ẞ", "İx <user-2> ẞ"),
            // letters that turn into ASCII in lower case are no part of a word
            ("JÖRGſ pc-1İ ſPC-1", "<user-2>ſ <host-1>İ ſ<host-1>"),
            // the micro sign and the Greek letter
            ("\u{39c}LAB1 \u{3bc}lab1", "<host-3> <host-3>"),
        ] {
            assert_eq!(m.mask_literals(text), want);
        }
    }

    /// A bracket or an escape in front of a name is no part of it (#124).
    #[test]
    fn names_behind_a_bracket_or_an_escape() {
        let lit = |v: &str, k: &str| (k.to_string(), v.to_string());
        let m = Masker::build(
            [],
            &[
                lit("PC-01", "host"),
                lit("host", "org"),
                lit("adia", "user"),
                lit("nadia", "user"),
            ],
        );
        let mut wrong = Vec::new();
        for (text, want) in [
            ("<PC-01>", "<<host-1>>"),
            ("<pc-01 a=1></pc-01>", "<<host-1> a=1></<host-1>>"),
            (
                r"a\nPC-01\r\nPC-01\tPC-01",
                r"a\n<host-1>\r\n<host-1>\t<host-1>",
            ),
            (
                "x%20PC-01%3aPC-01%2FPC-01",
                "x%20<host-1>%3a<host-1>%2F<host-1>",
            ),
            (r"\u003cPC-01\u003E", r"\u003c<host-1>\u003E"),
            // a line feed as such
            ("a\nPC-01", "a\n<host-1>"),
            // the longer name counts, not the one behind an escape
            (r"C:\nadia\x", r"C:\<user-2>\x"),
            // a name that is also the kind of a placeholder, but none here
            (
                "<host> <host a-1> <HOST-1>",
                "<<org-1>> <<org-1> a-1> <<org-1>-1>",
            ),
            // characters that change their length before the place
            (r"İ\nPC-01 <PC-01>", r"İ\n<host-1> <<host-1>>"),
        ] {
            let once = m.mask(text);
            if once != want {
                wrong.push(format!("{text}: {once}"));
            }
            assert_eq!(m.mask(&once), once, "second run: {text}");
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        for text in [
            // placeholders, also of another kind of value, and cut ones
            "<user-3> <host-x01af> <redacted:host> <host-1",
            "<host-",
            // inside another word
            "nPC-01 20PC-01 xPC-01 PC-012",
            r"\NPC-01 \xPC-01 \u03cPC-01 %2PC-01 %2gPC-01 <xPC-01>",
        ] {
            assert_eq!(m.mask(text), text);
        }
    }

    /// Secrets go first, and a second run finds nothing to do.
    #[test]
    fn secrets_before_names_and_only_once() {
        let value = "Zk7vQ2pLm";
        let (p, t) = ("password", "token");
        let lines = [
            format!("{p}={value}@corp.example for anna@corp.example"),
            format!("GET https://anna:{value}@srv1.corp.example/x"),
            format!("--{p} CORP\\{value} user name is CORP\\anna"),
            format!("{t}: S-1-5-21-1-2-3-1001 {p}: \\\\srv9\\{value}"),
            format!("{t}=DOE and C:\\Users\\doe\\x, computername: PC-0815"),
            "SubjectUserName=doe; deviceId: 11111111-2222-4333-8444-555555555555".to_string(),
        ];
        let m = Masker::build(lines.iter().map(String::as_str), &[]);
        for l in &lines {
            let once = m.mask(l);
            assert!(!once.contains(value), "{once}");
            assert!(!once.to_lowercase().contains("corp"), "{once}");
            assert_eq!(m.mask(&once), once);
        }
        assert_eq!(m.mask(&lines[0]), format!("{p}=<redacted:{p}> for <upn-1>"));
        let real = format!("{:?}", m.reveal_map());
        assert!(!real.contains(value), "{real}");
        // Mask off: nothing is touched
        assert_eq!(Masker::disabled().mask(&lines[0]), lines[0]);
    }

    #[test]
    fn secrets_in_file_and_folder_names() {
        let m = Masker::build([], &[]);
        let n = format!("{}=", "password");
        assert_eq!(
            m.mask_path(&format!("a/{n}Zk7vQ2pLm/x_{n}Zk7v.Q2pLm")),
            format!("a/{n}<redacted:password>/x_{n}<redacted:password>")
        );
        // a name alone, as the list of sources and the name of the report use it
        assert_eq!(
            m.mask_file_name(&format!("x_{n}Zk7v.Q2pLm")),
            format!("x_{n}<redacted:password>")
        );
    }
}
