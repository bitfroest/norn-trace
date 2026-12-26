//! Facts of the package that can answer a step, and when they count.
//!
//! The output of a tool has no time: it was read when the package was made, or when its
//! file was written, if that is earlier. It says something about a failure only if that
//! is known and not long ago, on the same clock and for a package of one device; a
//! setting of a user only if the package knows one user, and that it is this one's.

use crate::analyze::{Analysis, Hit};
use crate::assess::boot_marker;
use crate::certainty::ZONE_SPAN_HOURS;
use crate::evidence::clock;
use crate::model::{instant_text, offset_text, Event, Flow};
use crate::rules::Rule;
use chrono::{DateTime, Datelike, Duration, NaiveDateTime, Utc};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

pub(super) const DAY: i64 = 24 * 60;

pub(super) const MISSING: &str = "The package does not say it.";
const NO_TIME: &str =
    "The package says something about it, but the entries of the finding carry no certain time.";
pub(super) const DEVICES: &str =
    "The package says something about it, but it may be about another device.";
const USERS: &str = "The package says something about it, but it knows more than one user.";
const ACCOUNT: &str = "The package says something about it, but it may be about another user.";
const UNDATED: &str = "The package says something about it, but not when that was so.";
const OTHER_TIME: &str =
    "The package says something about it, but not for the time of the last entry.";
const SEVERAL: &str = "The package says different things about it.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Fact {
    /// Which proxy WinHTTP has, or that it has none.
    WinhttpProxy,
    /// WinHTTP has no proxy.
    WinhttpDirect,
    /// Which proxy or proxy script the user has, or that there is none.
    UserProxy,
    /// The user has one.
    UserProxySet,
    /// Free space on the system drive.
    FreeDiskSpace,
    /// Windows was started after the last entry of the finding.
    RestartSince,
    /// The System event log covers the last entry of the finding.
    SystemLog,
}

impl Fact {
    /// Whether it counts only within some time of the failure.
    pub(super) fn has_distance(self) -> bool {
        !matches!(self, Fact::RestartSince | Fact::SystemLog)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Winhttp,
    User,
    Disk,
}

#[derive(Debug, Clone, PartialEq)]
enum From {
    /// An entry of the package.
    Entry(usize),
    /// A line of a file without times, which is no entry.
    Line(usize),
    /// A file a collector wrote, with the time it noted.
    Noted {
        utc: Option<DateTime<Utc>>,
        time: Option<String>,
    },
}

/// A setting as the package has it.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Setting {
    kind: Kind,
    /// None: it is known that there is none.
    value: Option<String>,
    file: String,
    from: From,
}

/// What the facts file of a collector says.
#[derive(Debug, Clone, Default)]
pub struct Noted {
    settings: Vec<Setting>,
    /// Whose settings of a user these are.
    account: Account,
}

impl Noted {
    /// The settings with their names: they are no entries, and what they name has to be
    /// masked wherever it stands.
    pub fn texts(&self) -> impl Iterator<Item = &str> {
        self.settings.iter().filter_map(|s| s.value.as_deref())
    }

    /// What is said about WinHTTP: its proxy, or that it has none.
    pub fn winhttp(&self) -> Option<Option<&str>> {
        let s = self.settings.iter().rfind(|s| s.kind == Kind::Winhttp)?;
        Some(s.value.as_deref().map(|v| v.trim_start_matches(SERVER)))
    }
}

/// Whether the settings of a user in a facts file are those of the one signed in.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
enum Account {
    #[default]
    SignedIn,
    /// It does not name both, or nobody was signed in at the device.
    Unknown,
    Other,
}

/// In front of the proxy of WinHTTP: the name tells the masking what stands behind it.
const SERVER: &str = "Proxy Server(s) : ";
const SCRIPT: &str = "autoconfiguration url=";
const OWN: &str = "ProxyServer=";

/// `text`: the facts file, without its secrets; `made`: when the package was made.
pub fn noted(file: &str, text: &str, made: Option<&crate::timeline::Stated>) -> Noted {
    let Ok(v) = serde_json::from_str::<serde_json::Value>(text.trim_start_matches('\u{feff}'))
    else {
        return Noted::default();
    };
    let from = From::Noted {
        utc: made.map(|s| s.local.and_utc() - Duration::minutes(s.offset_min.into())),
        time: made.map(|s| instant_text(s.local.and_utc(), &offset_text(s.offset_min))),
    };
    let mut settings = Vec::new();
    let mut add = |kind, value| {
        settings.push(Setting {
            kind,
            value,
            file: file.into(),
            from: from.clone(),
        })
    };
    let system = v["windows"]["system_drive"].as_str().unwrap_or("C:");
    let disks = v["hardware"]["disks"].as_array();
    let disk = disks.and_then(|l| {
        l.iter()
            .find(|d| (d["drive"].as_str()).is_some_and(|x| x.eq_ignore_ascii_case(system)))
    });
    if let Some(gb) = disk.and_then(|d| d["free_gb"].as_f64()) {
        let share = disk.and_then(|d| d["free_pct"].as_f64());
        let share = share.map_or(String::new(), |p| format!(" ({p:.0} %)"));
        add(
            Kind::Disk,
            Some(format!("{system} had {gb:.1} GB free{share}")),
        );
    }
    let proxy = &v["network"]["user_proxy"];
    let text = |key: &str| {
        let s = proxy[key].as_str().map(str::trim);
        s.filter(|s| !s.is_empty()).map(str::to_string)
    };
    let on = match &proxy["ProxyEnable"] {
        serde_json::Value::Number(n) => n.as_i64().map(|n| n != 0),
        serde_json::Value::String(s) => s.trim().parse::<i64>().ok().map(|n| n != 0),
        _ => None,
    };
    match (text("AutoConfigURL"), text("ProxyServer"), on) {
        (Some(url), ..) => add(Kind::User, Some(format!("{SCRIPT}{url}"))),
        (None, Some(server), Some(true)) => add(Kind::User, Some(format!("{OWN}{server}"))),
        // off, and no script
        (None, _, Some(false)) => add(Kind::User, None),
        // on without a server, or not read
        _ => {}
    }
    // the domain, if it is named, and the name
    let name = |key: &str| {
        let s = v["user"][key].as_str()?.trim().to_lowercase();
        let (domain, name) = s.rsplit_once('\\').unwrap_or(("", &s));
        (!name.is_empty()).then(|| (domain.to_string(), name.to_string()))
    };
    let account = match (name("process_user"), name("console_user")) {
        (Some(a), Some(b)) => {
            let domains = a.0.is_empty() || b.0.is_empty() || a.0 == b.0;
            match domains && a.1 == b.1 {
                true => Account::SignedIn,
                false => Account::Other,
            }
        }
        _ => Account::Unknown,
    };
    Noted { settings, account }
}

/// What a file says that holds the output of `netsh winhttp show proxy` and nothing
/// else. Its lines have no time and are no entries of the analysis. A log or a script
/// with the same words is no such file: they can be old, or an example.
pub fn winhttp(file: &str, text: &str) -> Noted {
    static R: OnceLock<[Regex; 4]> = OnceLock::new();
    const MAX: usize = 16 * 1024;
    /// The output has five lines at most, some collectors write the command above it.
    const LINES: usize = 8;
    if text.len() > MAX || !text.contains("WinHTTP") {
        return Noted::default();
    }
    let [head, none, server, date] = R.get_or_init(|| {
        [
            r"(?i)^\s*(?:Current WinHTTP proxy settings|Aktuelle WinHTTP-Proxyeinstellungen)\s*:?\s*$",
            r"(?i)^\s*(?:Direct access \(no proxy server\)|(?:Direct ?Access|Direkt\w* ?Zugriff) \(kein Proxyserver\))\.?\s*$",
            r"(?i)^\s*Proxy Server\(s\)\s*:\s*(\S+)",
            r"\b\d{4}-\d\d?-\d\d?\b|\b\d\d?[./]\d\d?[./]\d{4}\b",
        ]
        .map(|p| Regex::new(p).unwrap())
    });
    let lines = || text.lines().filter(|l| !l.trim().is_empty());
    if lines().count() > LINES || !lines().any(|l| head.is_match(l)) || date.is_match(text) {
        return Noted::default();
    }
    let of = |(n, line): (usize, &str)| {
        let value = match server.captures(line) {
            Some(c) => Some(format!("{SERVER}{}", clean(&c[1]))),
            None if none.is_match(line) => None,
            None => return None,
        };
        Some(Setting {
            kind: Kind::Winhttp,
            value,
            file: file.into(),
            from: From::Line(n + 1),
        })
    };
    Noted {
        settings: text.lines().enumerate().filter_map(of).collect(),
        ..Default::default()
    }
}

/// The facts of a package, and what limits them.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    settings: Vec<Setting>,
    /// All of it is about one device, as far as the package tells.
    one_device: bool,
    /// The path of a file tells which package it is of.
    apart: bool,
    one_user: bool,
    account: Account,
    /// The last time of the package.
    end: Option<DateTime<Utc>>,
    /// When a collector says it made the package.
    made: Option<DateTime<Utc>>,
    /// The earliest and the latest time a file with a setting can have been written, by
    /// its path.
    written: HashMap<String, (DateTime<Utc>, DateTime<Utc>)>,
    /// The System event logs, with the time they cover.
    pub(super) logs: Vec<Span>,
}

/// A log file and the time it covers.
pub type Span = (String, DateTime<Utc>, DateTime<Utc>);

/// What the facts are read from.
pub struct Input<'a> {
    pub rules: &'a [Rule],
    pub hits: &'a [Hit],
    pub events: &'a [Event],
    pub flows: &'a [Flow],
    pub noted: Vec<Noted>,
    /// Packages of a collector in the input.
    pub collected: usize,
    /// Files of the package, by their path in it.
    pub files: Vec<&'a str>,
    pub inputs: &'a [std::path::PathBuf],
    /// Host names the package names.
    pub hosts: usize,
    /// Accounts the package names.
    pub accounts: usize,
    pub logs: Vec<Span>,
    pub end: Option<DateTime<Utc>>,
    /// When a collector says it made the package.
    pub made: Option<DateTime<Utc>>,
    /// Local time of the files, as the archive or the disk states it.
    pub mtimes: &'a HashMap<String, NaiveDateTime>,
}

impl Facts {
    pub fn read(x: Input) -> Facts {
        // without a rule that asks nothing has to be read
        let asks = |h: &Hit| {
            let steps = &x.rules[h.rule].steps;
            (steps.iter()).any(|s| s.def.answered_by.is_some() || !s.def.only_with.is_empty())
        };
        if !x.hits.iter().any(asks) {
            return Facts::default();
        }
        let packages: BTreeSet<&str> = x.files.iter().filter_map(|f| archive(f)).collect();
        // a ZIP file with others beside it is the package of a device, they can be of
        // another one; the tools of Windows put a CAB file next to their own output
        let zip = |f: &&str| f.to_ascii_lowercase().ends_with(".zip");
        let beside = packages.iter().any(zip) && x.files.iter().any(|f| archive(f).is_none());
        let account = x.noted.iter().map(|n| n.account).max().unwrap_or_default();
        let one_device = x.inputs.len() == 1
            && x.hosts <= 1
            && packages.len() <= 1
            && !beside
            && x.collected <= 1;
        let mut settings: Vec<Setting> = x.noted.into_iter().flat_map(|n| n.settings).collect();
        settings.extend(x.events.iter().filter_map(setting));
        // the zone of these times is not known
        let span = Duration::hours(ZONE_SPAN_HOURS);
        // an archive that knows no time says 1980
        let known = |t: &&NaiveDateTime| t.year() >= 2000;
        let written = (settings.iter())
            .filter_map(|s| {
                let t = x.mtimes.get(&s.file).filter(known)?.and_utc();
                Some((s.file.clone(), (t - span, t + span)))
            })
            .collect();
        Facts {
            settings,
            one_device,
            apart: apart(x.inputs),
            one_user: account != Account::Other && x.accounts <= 1 && users(x.events, x.flows) <= 1,
            account,
            // the logs can end long before the package was made
            end: x.end.max(x.made),
            made: x.made,
            written,
            logs: x.logs,
        }
    }

    /// What the package says about `fact` for the failure in `h`, or why that does
    /// not count.
    pub(super) fn tell(
        &self,
        fact: Fact,
        h: &Hit,
        a: &Analysis,
        within: i64,
    ) -> Result<Told, &'static str> {
        let last = last(h, a);
        match fact {
            Fact::RestartSince => return self.restart(last, a),
            Fact::SystemLog => return self.system_log(last),
            _ => {}
        }
        let kind = match fact {
            Fact::WinhttpProxy | Fact::WinhttpDirect => Kind::Winhttp,
            Fact::FreeDiskSpace => Kind::Disk,
            _ => Kind::User,
        };
        let known: Vec<&Setting> = self.settings.iter().filter(|s| s.kind == kind).collect();
        if known.is_empty() {
            return Err(MISSING);
        }
        if !self.one_device {
            return Err(DEVICES);
        }
        if kind == Kind::User && !self.one_user {
            return Err(USERS);
        }
        let Some((unknown_zone, last)) = last else {
            return Err(NO_TIME);
        };
        // the settings of a user in a facts file are those of the one who wrote it
        let noted = |s: &&&Setting| matches!(s.from, From::Noted { .. });
        if kind == Kind::User
            && self.account != Account::SignedIn
            && known.iter().any(|s| noted(&s))
        {
            return Err(ACCOUNT);
        }
        // on the clock of the failure, else nobody knows how far apart they are
        let at = |s: &Setting| match &s.from {
            From::Entry(i) if a.events[*i].utc.is_some() => {
                clock(&a.events[*i]).filter(|x| x.0 == unknown_zone)
            }
            // it can be as old as its file
            From::Entry(_) => None,
            From::Line(_) if unknown_zone && !a.tz.local_only => None,
            From::Line(_) => Some((unknown_zone, self.read_at(&s.file)?)),
            From::Noted { utc, .. } => utc.filter(|_| !unknown_zone).map(|t| (false, t)),
        };
        let near = |s: &&&Setting| {
            at(s).is_some_and(|(_, t)| (t - last).abs() <= Duration::minutes(within))
        };
        let fits: Vec<&Setting> = known.iter().filter(near).copied().collect();
        let Some(newest) = fits.iter().max_by_key(|s| at(s)) else {
            // one without a time says no more than that there is something
            let dated = |s: &&Setting| match &s.from {
                From::Entry(i) => a.events[*i].utc.is_some(),
                From::Line(_) => self.read_at(&s.file).is_some(),
                From::Noted { utc, .. } => utc.is_some(),
            };
            return Err(match known.iter().any(dated) {
                true => OTHER_TIME,
                false => UNDATED,
            });
        };
        // one whose time is not known can be the one that counts
        let counts = |s: &&&Setting| near(s) || at(s).is_none();
        if known.iter().filter(counts).any(|s| s.value != newest.value) {
            return Err(SEVERAL);
        }
        match (fact, &newest.value) {
            (Fact::WinhttpDirect, Some(_)) | (Fact::UserProxySet, None) => Err(MISSING),
            _ => Ok(Told::Setting((*newest).clone())),
        }
    }

    /// Whether these files are of one device: the same app can fail on two of them at
    /// the same time.
    pub(super) fn same_device<'a>(&self, files: impl Iterator<Item = &'a str>) -> bool {
        let package = |f: &'a str| archive(f).or_else(|| f.split('/').next());
        self.one_device || self.apart && files.map(package).collect::<BTreeSet<_>>().len() <= 1
    }

    /// When the output of a tool in this file was read. Without a time of the file or
    /// of the collector nobody knows: the logs can end long before.
    fn read_at(&self, file: &str) -> Option<DateTime<Utc>> {
        match self.written.get(file) {
            Some((from, to)) => Some(self.end.max(Some(*from))?.min(*to)),
            None => self.made.and(self.end),
        }
    }

    /// The first start of Windows after the last entry.
    fn restart(
        &self,
        last: Option<(bool, DateTime<Utc>)>,
        a: &Analysis,
    ) -> Result<Told, &'static str> {
        let starts = || a.events.iter().filter(|e| boot_marker(e));
        if starts().next().is_none() {
            return Err(MISSING);
        }
        // the event log states UTC
        let Some((false, last)) = last else {
            return Err(NO_TIME);
        };
        if !self.one_device {
            return Err(DEVICES);
        }
        let after = starts().filter(|e| clock(e).is_some_and(|(unknown, t)| !unknown && t > last));
        match after.min_by_key(|e| (e.utc, e.idx)) {
            Some(e) => Ok(Told::Start(e.idx)),
            None => Err("The package has no start of Windows after the last entry."),
        }
    }

    fn system_log(&self, last: Option<(bool, DateTime<Utc>)>) -> Result<Told, &'static str> {
        if self.logs.is_empty() {
            return Err("It is not in the package.");
        }
        let Some(t) = last.filter(|x| !x.0).map(|x| x.1) else {
            return Err(NO_TIME);
        };
        if !self.one_device {
            return Err(DEVICES);
        }
        match self.logs.iter().find(|s| s.1 <= t && t <= s.2) {
            Some(s) => Ok(Told::Log(s.0.clone())),
            None => Err("The one in the package does not cover the time of the last entry."),
        }
    }
}

/// The last entry of a finding, and whether its zone is unknown. None where one of the
/// entries has no time or another clock: that one can be the last.
fn last(h: &Hit, a: &Analysis) -> Option<(bool, DateTime<Utc>)> {
    let times: Vec<_> = (h.events.iter())
        .map(|&i| clock(a.events.get(i)?))
        .collect::<Option<_>>()?;
    let last = times.iter().max_by_key(|x| x.1).copied()?;
    times.iter().all(|x| x.0 == last.0).then_some(last)
}

/// An answer that counts.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Told {
    Setting(Setting),
    /// A start of Windows.
    Start(usize),
    /// The System event log.
    Log(String),
}

impl Told {
    /// What it comes from. The files of one log are one source, as is all a collector
    /// notes: they say the same thing once.
    pub(super) fn source<'a>(&'a self, a: &'a Analysis) -> &'a str {
        match self {
            Told::Setting(s) => match &s.from {
                From::Entry(i) => &a.events[*i].source,
                From::Line(_) => "netsh",
                From::Noted { .. } => "collector",
            },
            Told::Start(..) | Told::Log(_) => "evtx:system",
        }
    }

    /// One sentence with the place.
    pub(super) fn text(&self, a: &Analysis, masked: bool) -> String {
        let place = |i: usize| crate::render::evidence_loc(&crate::report::origin(a, i, masked));
        let path = |f: &str| {
            let name = crate::report::file_name(f);
            match masked {
                true => a.masker.mask_path(name),
                false => name.to_string(),
            }
        };
        let s = match self {
            Told::Setting(s) => s,
            Told::Start(i) => {
                let time = crate::report::fmt_time(a, *i).unwrap_or_default();
                return format!("Windows was started again at {time} ({}).", place(*i));
            }
            Told::Log(f) => {
                return format!(
                    "The System event log is in the package and covers the time ({}).",
                    path(f)
                )
            }
        };
        let says = s.says(a, masked);
        // a file can be older than the package
        let read = |file: &str| match (a.facts.written.get(file), a.facts.end) {
            (Some((_, to)), Some(end)) if *to < end => "the file was written",
            _ => "the package was made",
        };
        let from = match &s.from {
            From::Entry(i) => match crate::report::fmt_time(a, *i) {
                Some(t) => format!("{}, {t}", place(*i)),
                None => place(*i),
            },
            From::Line(n) => format!("{}:{n}, as it was when {}", path(&s.file), read(&s.file)),
            From::Noted { time, .. } => {
                let time = (time.as_ref()).map_or(String::new(), |t| format!(", noted {t}"));
                format!("{}{time}", path(&s.file))
            }
        };
        format!("{says} ({from}).")
    }
}

impl Setting {
    fn says(&self, a: &Analysis, masked: bool) -> String {
        let shown = |t: &str| match masked {
            true => a.masker.mask(t),
            false => t.to_string(),
        };
        // the name of the setting tells the masking what stands behind it
        let (whole, kind) = match (&self.from, self.kind, &self.value) {
            (_, Kind::Winhttp, None) => {
                return "WinHTTP has no proxy server (direct access)".into();
            }
            (_, Kind::User, None) => {
                return "The user has no proxy server and no proxy script set".into();
            }
            (_, Kind::Disk, v) => return super::value(&shown(v.as_deref().unwrap_or_default())),
            (From::Entry(i), k, _) => (shown(a.events[*i].text(masked)), k),
            (From::Noted { .. } | From::Line(_), k, v) => {
                (shown(v.as_deref().unwrap_or_default()), k)
            }
        };
        // of a setting the package keeps with its name, all that stands behind that
        let [server, script] = res();
        let of = |re: &Regex, name: &str| match re.captures(&whole) {
            Some(c) => Some(clean(&c[1]).to_string()),
            None => whole.strip_prefix(name).map(str::to_string),
        };
        let named = |says: &str, value: Option<String>| match value.filter(|v| !v.is_empty()) {
            Some(v) => format!("{says}{}", super::value(&v)),
            None => says.trim_end_matches([':', ' ']).to_string(),
        };
        if kind == Kind::Winhttp {
            return named("WinHTTP has the proxy ", of(server, SERVER));
        }
        match whole.strip_prefix(OWN) {
            Some(own) => named("The user has the proxy ", Some(clean(own).to_string())),
            None => named("A proxy script is set: ", of(script, SCRIPT)),
        }
    }
}

fn res() -> &'static [Regex; 2] {
    static R: OnceLock<[Regex; 2]> = OnceLock::new();
    R.get_or_init(|| {
        [
            r"(?i)Proxy Server\(s\)\s*:\s*(\S+)",
            r"(?i)autoconfiguration url\s*[=:]\s*(https?://\S+)",
        ]
        .map(|p| Regex::new(p).unwrap())
    })
}

fn clean(url: &str) -> &str {
    url.trim_end_matches([',', ';', '.', ']'])
}

/// The setting an entry states: output of `netsh winhttp show proxy`, or the script
/// an agent names.
fn setting(e: &Event) -> Option<Setting> {
    static ANY: OnceLock<Regex> = OnceLock::new();
    if e.source.starts_with("evtx:") || e.source.starts_with("etl:") {
        return None;
    }
    let any = ANY.get_or_init(|| {
        Regex::new(r"(?i)Direct access \(no proxy server\)|Proxy Server\(s\)|autoconfiguration url")
            .unwrap()
    });
    let found = any.find(&e.message)?.as_str().to_ascii_lowercase();
    let [server, script] = res();
    let of = |re: &Regex| Some(clean(&re.captures(&e.message)?[1]).to_string());
    let (kind, value) = match found.as_str() {
        "proxy server(s)" => (Kind::Winhttp, Some(format!("{SERVER}{}", of(server)?))),
        "autoconfiguration url" => (Kind::User, Some(format!("{SCRIPT}{}", of(script)?))),
        _ => (Kind::Winhttp, None),
    };
    Some(Setting {
        kind,
        value,
        file: e.file.clone(),
        from: From::Entry(e.idx),
    })
}

/// Whether paths of several inputs differ: those of the files in a folder start below
/// it, and two archives can have the same name.
pub(crate) fn apart(inputs: &[std::path::PathBuf]) -> bool {
    let names: BTreeSet<_> = inputs.iter().filter_map(|p| p.file_name()).collect();
    inputs.len() == 1 || names.len() == inputs.len() && !inputs.iter().any(|p| p.is_dir())
}

/// The outermost archive a file came in.
fn archive(path: &str) -> Option<&str> {
    let mut end = 0;
    for part in path.split('/') {
        end += part.len();
        let lower = part.to_ascii_lowercase();
        if lower.ends_with(".zip") || lower.ends_with(".cab") {
            return Some(&path[..end]);
        }
        end += 1;
    }
    None
}

/// How many users the package knows: sessions of the agent, and sign-ins of the
/// System event log. The agent names the object id of Entra ID, which the SID of such
/// an account is made of; other SIDs cannot be compared with it.
pub(super) fn users(events: &[Event], flows: &[Flow]) -> usize {
    static SID: OnceLock<Regex> = OnceLock::new();
    let mut known: BTreeSet<String> = (flows.iter().flat_map(|f| &f.attempts))
        .filter_map(|x| Some(x.session.strip_prefix("user ")?.to_string()))
        .collect();
    let sid = SID.get_or_init(|| Regex::new(r"UserSid=(S-1-(?:5-21|12-1)-[0-9-]+)").unwrap());
    let signed_in: BTreeSet<String> = (events.iter())
        .filter(|e| e.source.starts_with("evtx:system") && e.component.contains("Winlogon"))
        .filter_map(|e| Some(sid.captures(&e.message)?[1].to_string()))
        .collect();
    known.extend(signed_in.iter().filter_map(|s| object_id(s)));
    known.len().max(signed_in.len())
}

/// The object id in the SID of an Entra ID account.
fn object_id(sid: &str) -> Option<String> {
    let parts: Vec<u32> = (sid.strip_prefix("S-1-12-1-")?.split('-'))
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    let [a, b, c, d] = parts[..] else { return None };
    let (c, d) = (c.to_le_bytes(), d.to_le_bytes());
    let tail: String = c[2..]
        .iter()
        .chain(&d)
        .map(|x| format!("{x:02x}"))
        .collect();
    Some(format!(
        "{a:08x}-{:04x}-{:04x}-{:02x}{:02x}-{tail}",
        b & 0xffff,
        b >> 16,
        c[0],
        c[1]
    ))
}
