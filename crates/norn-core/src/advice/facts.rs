//! Facts of the package that can answer a step, and when they count.
//!
//! A setting that is read without a time was read when the package was made. It says
//! something about a failure only if that is not long ago, on the same clock and for a
//! package of one device; a setting of a user only if the package knows one user.

use crate::analyze::{Analysis, Hit};
use crate::assess::boot_marker;
use crate::certainty::ZONE_SPAN_HOURS;
use crate::evidence::clock;
use crate::model::{instant_text, offset_text, Event, Flow};
use crate::rules::Rule;
use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

pub(super) const DAY: i64 = 24 * 60;

pub(super) const MISSING: &str = "The package does not say it.";
const NO_TIME: &str =
    "The package says something about it, but the entries of the finding carry no certain time.";
const DEVICES: &str = "The package says something about it, but it may be about another device.";
const USERS: &str = "The package says something about it, but it knows more than one user.";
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
    /// The package was made by another account than the one signed in.
    other_user: bool,
}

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
        (Some(url), ..) => add(Kind::User, Some(format!("autoconfiguration url={url}"))),
        (None, Some(server), Some(true)) => add(Kind::User, Some(format!("ProxyServer={server}"))),
        // off, and no script
        (None, _, Some(false)) => add(Kind::User, None),
        // on without a server, or not read
        _ => {}
    }
    let name = |key: &str| {
        let s = v["user"][key].as_str()?.rsplit('\\').next()?.trim();
        (!s.is_empty()).then(|| s.to_lowercase())
    };
    let other_user =
        matches!((name("process_user"), name("console_user")), (Some(a), Some(b)) if a != b);
    Noted {
        settings,
        other_user,
    }
}

/// What a small text file says about WinHTTP: the output of `netsh winhttp show
/// proxy`. Its lines have no time and are no entries of the analysis.
pub fn winhttp(file: &str, text: &str) -> Noted {
    static NONE: OnceLock<Regex> = OnceLock::new();
    const MAX: usize = 16 * 1024;
    if text.len() > MAX || !text.contains("WinHTTP") {
        return Noted::default();
    }
    let none = NONE.get_or_init(|| {
        Regex::new(r"(?i)Direct access \(no proxy server\)|Direkt\w* ?Zugriff \(kein Proxyserver\)")
            .unwrap()
    });
    let [server, ..] = res();
    let of = |(n, line): (usize, &str)| {
        let value = match server.captures(line) {
            Some(c) => Some(format!("Proxy Server(s) : {}", clean(&c[1]))),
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
        other_user: false,
    }
}

/// The facts of a package, and what limits them.
#[derive(Debug, Clone, Default)]
pub struct Facts {
    settings: Vec<Setting>,
    /// All of it is about one device, as far as the package tells.
    one_device: bool,
    one_user: bool,
    /// The last time of the package.
    end: Option<DateTime<Utc>>,
    /// The earliest time a file with a setting can have been written, by its path.
    written: HashMap<String, DateTime<Utc>>,
}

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
    pub inputs: usize,
    /// Host names the package names.
    pub hosts: usize,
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
        let other_user = x.noted.iter().any(|n| n.other_user);
        let one_device = x.inputs == 1 && x.hosts <= 1 && packages.len() <= 1 && x.collected <= 1;
        let mut settings: Vec<Setting> = x.noted.into_iter().flat_map(|n| n.settings).collect();
        settings.extend(x.events.iter().filter_map(setting));
        // the zone of these times is not known
        let earliest = |t: &NaiveDateTime| t.and_utc() - Duration::hours(ZONE_SPAN_HOURS);
        let written = (settings.iter())
            .filter_map(|s| Some((s.file.clone(), earliest(x.mtimes.get(&s.file)?))))
            .collect();
        Facts {
            settings,
            one_device,
            one_user: !other_user && users(x.events, x.flows) <= 1,
            // the logs can end long before the package was made
            end: x.end.max(x.made),
            written,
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
        let last = (h.events.iter())
            .filter_map(|&i| clock(a.events.get(i)?))
            .max_by_key(|x| x.1);
        match fact {
            Fact::RestartSince => return self.restart(last, a),
            Fact::SystemLog => return self.system_log(last, a),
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
        // on the clock of the failure, else nobody knows how far apart they are
        let at = |s: &Setting| match &s.from {
            From::Entry(i) if a.events[*i].utc.is_some() => {
                clock(&a.events[*i]).filter(|x| x.0 == unknown_zone)
            }
            From::Entry(_) | From::Line(_) if unknown_zone && !a.tz.local_only => None,
            From::Entry(_) | From::Line(_) => {
                let written = self.written.get(&s.file).copied();
                Some((unknown_zone, self.end.max(written)?))
            }
            From::Noted { utc, .. } => utc.filter(|_| !unknown_zone).map(|t| (false, t)),
        };
        let near = |s: &&&Setting| {
            at(s).is_some_and(|(_, t)| (t - last).abs() <= Duration::minutes(within))
        };
        let fits: Vec<&Setting> = known.iter().filter(near).copied().collect();
        let Some(newest) = fits.iter().max_by_key(|s| at(s)) else {
            return Err(OTHER_TIME);
        };
        if fits.iter().any(|s| s.value != newest.value) {
            return Err(SEVERAL);
        }
        match (fact, &newest.value) {
            (Fact::WinhttpDirect, Some(_)) | (Fact::UserProxySet, None) => Err(MISSING),
            _ => Ok(Told::Setting((*newest).clone())),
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
            Some(e) => Ok(Told::Start(e.idx, e.file.clone())),
            None => Err("The package has no start of Windows after the last entry."),
        }
    }

    fn system_log(
        &self,
        last: Option<(bool, DateTime<Utc>)>,
        a: &Analysis,
    ) -> Result<Told, &'static str> {
        let log = |s: &str| s.starts_with("evtx:system");
        let mut spans = a.log_spans.iter().filter(|s| log(&s.0)).peekable();
        if spans.peek().is_none() {
            return Err("It is not in the package.");
        }
        let covers = |t: DateTime<Utc>| {
            move |s: &(String, DateTime<Utc>, DateTime<Utc>)| s.1 <= t && t <= s.2
        };
        let Some(t) = last.filter(|x| !x.0).map(|x| x.1) else {
            return Err(NO_TIME);
        };
        if !self.one_device {
            return Err(DEVICES);
        }
        if !spans.any(covers(t)) {
            return Err("The one in the package does not cover the time of the last entry.");
        }
        let file = a.sources.iter().find(|s| log(&s.source));
        Ok(Told::Log(file.map(|s| s.file.clone()).unwrap_or_default()))
    }
}

/// An answer that counts.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum Told {
    Setting(Setting),
    /// A start of Windows, and its file.
    Start(usize, String),
    /// The System event log.
    Log(String),
}

impl Told {
    pub(super) fn file(&self) -> &str {
        match self {
            Told::Setting(s) => &s.file,
            Told::Start(_, f) | Told::Log(f) => f,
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
            Told::Start(i, _) => {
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
        let from = match &s.from {
            From::Entry(i) => match crate::report::fmt_time(a, *i) {
                Some(t) => format!("{}, {t}", place(*i)),
                None => format!("{}, as it was when the package was made", place(*i)),
            },
            From::Line(n) => format!("{}:{n}, as it was when the package was made", path(&s.file)),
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
        let [server, script, own] = res();
        let of = |re: &Regex| Some(clean(&re.captures(&whole)?[1]).to_string());
        match kind {
            Kind::Winhttp => format!(
                "WinHTTP has the proxy {}",
                super::value(&of(server).unwrap_or_default())
            ),
            _ => match of(script) {
                Some(url) => format!("A proxy script is set: {}", super::value(&url)),
                None => format!(
                    "The user has the proxy {}",
                    super::value(&of(own).unwrap_or_default())
                ),
            },
        }
    }
}

fn res() -> &'static [Regex; 3] {
    static R: OnceLock<[Regex; 3]> = OnceLock::new();
    R.get_or_init(|| {
        [
            r"(?i)Proxy Server\(s\)\s*:\s*(\S+)",
            r"(?i)autoconfiguration url\s*[=:]\s*(https?://\S+)",
            r"^ProxyServer=(.+)",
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
    let [server, script, _] = res();
    let of = |re: &Regex| Some(clean(&re.captures(&e.message)?[1]).to_string());
    let (kind, value) = match found.as_str() {
        "proxy server(s)" => (
            Kind::Winhttp,
            Some(format!("Proxy Server(s) : {}", of(server)?)),
        ),
        "autoconfiguration url" => (
            Kind::User,
            Some(format!("autoconfiguration url={}", of(script)?)),
        ),
        _ => (Kind::Winhttp, None),
    };
    Some(Setting {
        kind,
        value,
        file: e.file.clone(),
        from: From::Entry(e.idx),
    })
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
/// System event log.
fn users(events: &[Event], flows: &[Flow]) -> usize {
    static SID: OnceLock<Regex> = OnceLock::new();
    let sessions: BTreeSet<&str> = (flows.iter().flat_map(|f| &f.attempts))
        .filter_map(|x| x.session.strip_prefix("user "))
        .collect();
    let sid = SID.get_or_init(|| Regex::new(r"UserSid=(S-1-(?:5-21|12-1)-[0-9-]+)").unwrap());
    let signed_in: BTreeSet<String> = (events.iter())
        .filter(|e| e.source.starts_with("evtx:system") && e.component.contains("Winlogon"))
        .filter_map(|e| Some(sid.captures(&e.message)?[1].to_string()))
        .collect();
    sessions.len().max(signed_in.len())
}
