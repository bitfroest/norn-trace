//! The restarts of the device: who asked for them, and which Windows updates
//! belong to them.
//!
//! An update belongs to a restart only if Windows wrote before it that this
//! update needs one. An update that was merely installed around the same time is
//! named as that; it is never called the reason.

use super::shutdown::{starts_on, Start};
use crate::model::{cut, Event};
use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

const YAML: &str = include_str!("../../data/restarts.yaml");
/// Restarts shown, the newest ones.
const MAX_RESTARTS: usize = 50;
/// Updates named with one restart.
const MAX_UPDATES: usize = 10;
/// Updates that are only near in time.
const MAX_NEAR: usize = 3;
/// How long after the start an update still counts as near.
const NEAR_MINUTES: i64 = 30;
const NO_NAME: &str = "a program the entry does not name";
/// Longest name of an update.
const MAX_NAME: usize = 160;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Defs {
    programs: Vec<String>,
    reasons: Vec<u32>,
    no_restart: Vec<String>,
}

fn defs() -> &'static Defs {
    static D: OnceLock<Defs> = OnceLock::new();
    D.get_or_init(|| serde_yaml::from_str(YAML).expect("embedded restarts.yaml is valid"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// A program asked for it.
    Requested,
    /// Windows was not shut down cleanly before.
    Unexpected,
    /// The log does not say.
    Unknown,
}

/// What connects an update with a restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Link {
    /// Windows wrote before the restart that the update needs one.
    #[serde(rename = "recorded")]
    Recorded,
    /// Nothing but the time.
    #[serde(rename = "near in time only")]
    Near,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Update {
    pub name: String,
    pub link: Link,
    /// When Windows wrote that it needs a restart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub needed: Option<String>,
    /// When Windows wrote, after the restart, that it is installed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installed: Option<String>,
}

impl Update {
    pub fn text(&self) -> String {
        let done = self.installed.as_deref();
        match self.link {
            Link::Recorded => format!(
                "{}: needed a restart{}, {}",
                self.name,
                (self.needed.as_ref()).map_or(String::new(), |t| format!(" (noted {t})")),
                done.map_or(
                    "no entry before the next restart says it is installed".into(),
                    |t| format!("installed {t}")
                )
            ),
            Link::Near => format!(
                "{}: near in time only (installed {}), no entry connects it with the restart",
                self.name,
                done.unwrap_or("?")
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Restart {
    /// Windows started.
    pub start: Option<String>,
    /// The entry of the start.
    pub event: usize,
    /// It began to shut down; none if the log does not show it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub down: Option<String>,
    pub kind: Kind,
    /// The program that asked for it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requested_by: Option<String>,
    /// The reason that program gave.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason_code: Option<String>,
    /// Asked for by Windows Update, by the program or by the reason it gave.
    pub windows_update: bool,
    pub updates: Vec<Update>,
    /// Recorded updates beyond those in `updates`.
    pub updates_left_out: usize,
    /// How it came about, in a sentence.
    pub text: String,
}

impl Restart {
    /// Its updates, one text each, at most `max`; the others are counted.
    pub fn updates_text(&self, max: usize) -> Vec<String> {
        let mut l: Vec<String> = self.updates.iter().take(max).map(Update::text).collect();
        let more = self.updates.len() - l.len() + self.updates_left_out;
        if more > 0 {
            l.push(format!("{more} more"));
        }
        l
    }
}

/// Value of a named field in the text of an event-log entry.
fn field<'a>(message: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=");
    let at = message
        .match_indices(&key)
        .find(|(i, _)| message[..*i].ends_with([' ', ';']))?;
    let value = &message[at.0 + key.len()..];
    let value = value.split("; ").next().unwrap_or(value).trim();
    (!value.is_empty()).then_some(value)
}

fn kbs(text: &str) -> Vec<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"(?i)\bKB\d{6,8}\b").unwrap());
    let mut out: Vec<String> = Vec::new();
    for x in r.find_iter(text) {
        let kb = x.as_str().to_ascii_uppercase();
        if !out.contains(&kb) {
            out.push(kb);
        }
    }
    out
}

/// The updates in the list of Windows Update 21 and 22: one per line, by number or
/// else by title. The reader cuts a long list; a number at its very end may be
/// half of one and names nothing.
fn listed(list: &str) -> Vec<String> {
    let whole = list.chars().count() < crate::parse::evtx::MAX_FIELD;
    let mut out: Vec<String> = Vec::new();
    let mut lines = list.lines().peekable();
    while let Some(line) = lines.next() {
        let line = line.trim();
        let title = line.strip_prefix("- ").unwrap_or(line);
        let mut found = kbs(title);
        if !whole && lines.peek().is_none() {
            let last = title.to_ascii_uppercase();
            found.retain(|kb| !last.ends_with(kb.as_str()));
        } else if found.is_empty() && !title.is_empty() {
            found.push(cut(title, MAX_NAME));
        }
        out.extend(found);
    }
    out
}

/// Base name of the program in User32 1074: "C:\…\x.exe (HOST)".
fn program(e: &Event) -> Option<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r"(?i)([^\\/]{1,80}\.exe)\b").unwrap());
    let c = r.captures(field(&e.message, "param1")?)?;
    Some(c[1].to_string())
}

/// The reason in User32 1074 and whether it stands for an update of Windows.
fn reason(e: &Event) -> Option<(String, bool)> {
    let text = field(&e.message, "param4")?;
    let hex = text.strip_prefix("0x").or(text.strip_prefix("0X"))?;
    let code = u32::from_str_radix(hex, 16).ok()?;
    let system = (code >> 16) & 0xff == 2;
    let update = system && defs().reasons.contains(&(code & 0xffff));
    Some((format!("0x{code:08X}"), update))
}

type Time = DateTime<Utc>;

/// What Windows wrote about its updates, each list in the order of time.
#[derive(Default)]
struct Updates {
    /// It needs a restart: time, entry, key.
    needed: Vec<(Time, usize, String)>,
    /// Installed, as Windows Update says: time, entry, key.
    installed: Vec<(Time, usize, String)>,
    /// The same by key, also as servicing says.
    done: HashMap<String, Vec<(Time, usize)>>,
    /// Title of an update by its KB number.
    titles: HashMap<String, String>,
}

impl Updates {
    fn of(events: &[Event], device: u32) -> Updates {
        let mut u = Updates::default();
        let own = events.iter().filter(|e| e.device == device);
        for e in own.filter(|e| e.source.starts_with("evtx:")) {
            let servicing = e.component.ends_with("Windows-Servicing");
            let agent = e.component.contains("WindowsUpdateClient");
            let Some(t) = e.utc.filter(|_| servicing || agent) else {
                continue;
            };
            let id = e.thread.as_str();
            let value = |name| field(&e.message, name).unwrap_or_default();
            let keys = |text: &str| match kbs(text) {
                l if l.is_empty() && !text.is_empty() => vec![cut(text, MAX_NAME)],
                l => l,
            };
            if servicing && (id == "4" || id == "2") {
                let whole = value("IntendedPackageStateTextized") == "Installed"
                    && value("ErrorCode").trim_start_matches("0x") == "0";
                for k in keys(value("PackageIdentifier")) {
                    if id == "4" {
                        u.needed.push((t, e.idx, k));
                    } else if whole {
                        u.done.entry(k).or_default().push((t, e.idx));
                    }
                }
            } else if agent && (id == "21" || id == "22") {
                for k in listed(value("updatelist")) {
                    u.needed.push((t, e.idx, k));
                }
            } else if agent && id == "19" {
                let title = value("updateTitle");
                for k in keys(title) {
                    u.titles.insert(k.clone(), cut(title, MAX_NAME));
                    u.done.entry(k.clone()).or_default().push((t, e.idx));
                    u.installed.push((t, e.idx, k));
                }
            }
        }
        u.needed.sort();
        u.installed.sort();
        u.done.values_mut().for_each(|l| l.sort());
        u
    }

    /// The entries from `from` on and before `to`.
    fn between(
        l: &[(Time, usize, String)],
        from: Option<Time>,
        to: Time,
    ) -> &[(Time, usize, String)] {
        let a = from.map_or(0, |f| l.partition_point(|x| x.0 < f));
        let b = l.partition_point(|x| x.0 < to);
        &l[a.min(b)..b]
    }

    fn name(&self, key: &str) -> String {
        self.titles.get(key).cloned().unwrap_or(key.to_string())
    }

    /// The updates of the start at `at`, and how many more there are. `before`,
    /// `next`: the starts around it.
    fn with(
        &self,
        at: Time,
        before: Option<Time>,
        next: Option<Time>,
        asked: bool,
        time: &dyn Fn(usize) -> Option<String>,
    ) -> (Vec<Update>, usize) {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut more = 0;
        // the last entry of each update
        for (_, i, key) in Self::between(&self.needed, before, at).iter().rev() {
            if !seen.insert(key.as_str()) {
                continue;
            }
            if out.len() == MAX_UPDATES {
                more += 1;
                continue;
            }
            let after = self.done.get(key).and_then(|l| {
                let x = l.get(l.partition_point(|x| x.0 < at))?;
                next.is_none_or(|n| x.0 < n).then_some(x.1)
            });
            out.push(Update {
                name: self.name(key),
                link: Link::Recorded,
                needed: time(*i),
                installed: after.and_then(time),
            });
        }
        if !out.is_empty() || !asked {
            return (out, more);
        }
        let to = at + Duration::minutes(NEAR_MINUTES);
        let to = next.map_or(to, |n| to.min(n));
        for (_, i, key) in Self::between(&self.installed, Some(at), to) {
            let never = defs().no_restart.contains(key);
            if !never && out.len() < MAX_NEAR && seen.insert(key.as_str()) {
                out.push(Update {
                    name: self.name(key),
                    link: Link::Near,
                    needed: None,
                    installed: time(*i),
                });
            }
        }
        (out, 0)
    }
}

/// The restarts in the order of time, the newest ones, and how many older ones
/// are left out. `names`: of the devices, empty if there is only one; `time`: the
/// time of an entry as the report shows it, `m` masks. Shutdown, request and updates
/// are those of the device that started.
pub fn of(
    events: &[Event],
    names: &[String],
    time: &dyn Fn(usize) -> Option<String>,
    m: &dyn Fn(&str) -> String,
) -> (Vec<Restart>, usize) {
    let logs = events.iter().filter(|e| e.source.starts_with("evtx:"));
    let devices: BTreeSet<u32> = logs.map(|e| e.device).collect();
    let mut left_out = 0;
    let mut all: Vec<Restart> = Vec::new();
    for device in devices {
        let (mut own, more) = on(events, device, time, m);
        if let Some(name) = names.get(device as usize) {
            own.iter_mut()
                .for_each(|r| r.text = format!("On {name}: {}", r.text));
        }
        all.extend(own);
        left_out += more;
    }
    // the events are in the order of time
    all.sort_by_key(|r| r.event);
    let more = all.len().saturating_sub(MAX_RESTARTS);
    (all.split_off(more), left_out + more)
}

fn on(
    events: &[Event],
    device: u32,
    time: &dyn Fn(usize) -> Option<String>,
    m: &dyn Fn(&str) -> String,
) -> (Vec<Restart>, usize) {
    let all = starts_on(events, Some(device));
    let updates = Updates::of(events, device);
    let skip = all.len().saturating_sub(MAX_RESTARTS);
    let one = |(i, s): (usize, &Start)| {
        let asked = s.request.map(|i| &events[i]);
        let by = asked.and_then(program);
        let reason = asked.and_then(reason);
        let is_agent = |p: &String| (defs().programs.iter()).any(|x| x.eq_ignore_ascii_case(p));
        let agent = by.as_ref().is_some_and(is_agent);
        let windows_update = agent || reason.as_ref().is_some_and(|r| r.1);
        let kind = match (s.unexpected, asked) {
            (true, _) => Kind::Unexpected,
            (_, Some(_)) => Kind::Requested,
            _ => Kind::Unknown,
        };
        let text = match kind {
            Kind::Unexpected => {
                "Windows was not shut down cleanly before: a crash, a power loss or a reset.".into()
            }
            Kind::Unknown if s.shutdown.is_some() => match s.older_request {
                Some(i) => format!(
                    "Shut down cleanly. The last request before it is from {}, by {}; the log does not say whether it is the one.",
                    time(i).unwrap_or_default(),
                    program(&events[i]).as_deref().unwrap_or(NO_NAME)
                ),
                None => "Shut down cleanly. The log does not say who asked for it.".into(),
            },
            Kind::Unknown => "The log does not show how Windows went down before.".into(),
            Kind::Requested => format!(
                "Asked for by {}{}.",
                by.as_deref().unwrap_or(NO_NAME),
                match (agent, windows_update) {
                    (true, _) => " (Windows Update)",
                    (_, true) => ", with an update of Windows as the reason",
                    _ => "",
                }
            ),
        };
        let before = i.checked_sub(1).map(|i| all[i].at);
        let next = all.get(i + 1).map(|s| s.at);
        let (mut list, more) = updates.with(s.at, before, next, windows_update, time);
        list.iter_mut().for_each(|u| u.name = m(&u.name));
        Restart {
            start: time(s.event),
            event: s.event,
            down: s.begin.and_then(time),
            kind,
            requested_by: by.as_deref().map(m),
            reason_code: reason.map(|r| r.0),
            windows_update,
            updates: list,
            updates_left_out: more,
            text: m(&text),
        }
    };
    (all.iter().enumerate().skip(skip).map(one).collect(), skip)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::TzBasis;

    const WU: &str = "Microsoft-Windows-WindowsUpdateClient";
    const SERVICING: &str = "Microsoft-Windows-Servicing";
    const AGENT: &str = r"C:\Windows\uus\AMD64\MoNotificationUx.exe";
    const TITLE: &str = "2026-12 Cumulative Update for Windows 11 (KB5000001)";

    /// An entry of an event log, `at`: "16 10:00:00" in December 2026, UTC.
    pub fn entry(provider: &str, id: &str, at: &str, data: &str) -> Event {
        let (source, channel) = match provider {
            SERVICING => ("evtx:setup", "Setup"),
            _ => ("evtx:system", "System"),
        };
        let text = format!("[EventID {id}] {provider} ({channel}): {data}");
        let mut e = Event::new(source, &format!("{channel}.evtx"), 1, text);
        let t = format!("2026-12-{at}");
        let t = chrono::NaiveDateTime::parse_from_str(&t, "%Y-%m-%d %H:%M:%S").unwrap();
        (e.local, e.utc) = (Some(t), Some(t.and_utc()));
        (e.offset_min, e.tz) = (Some(0), TzBasis::Explicit);
        (e.component, e.thread) = (provider.into(), id.into());
        e
    }
    fn asked(at: &str, program: &str, reason: &str) -> Event {
        entry("User32", "1074", at, &format!("param1={program} (PC-4711); param2=PC-4711; param3=No title; param4={reason}; param5=restart; param6=; param7=CONTOSO\\bob"))
    }
    pub fn restart(hour: u32, program: &str, reason: &str) -> Vec<Event> {
        let at = |t: &str| format!("16 {hour:02}:{t}");
        let kernel = "Microsoft-Windows-Kernel-General";
        vec![
            asked(&at("00:00"), program, reason),
            entry("EventLog", "6006", &at("00:10"), ""),
            entry(kernel, "13", &at("00:20"), ""),
            entry(kernel, "12", &at("01:00"), ""),
            entry("EventLog", "6005", &at("01:20"), ""),
        ]
    }
    pub fn servicing(id: &str, at: &str, kb: &str) -> Event {
        entry(SERVICING, id, at, &format!("PackageIdentifier={kb}; IntendedPackageState=5112; IntendedPackageStateTextized=Installed; ErrorCode=0x0; Client=UpdateAgentLCU"))
    }
    pub fn installed(at: &str, title: &str) -> Event {
        entry(WU, "19", at, &format!("updateTitle={title}; updateGuid={{11111111-aaaa-4bbb-8ccc-000000000001}}; updateRevisionNumber=1"))
    }
    fn list(parts: &[Vec<Event>]) -> Vec<Restart> {
        let mut events = parts.concat();
        events.sort_by_key(|e| e.utc);
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        let time = |i: usize| events[i].utc.map(|t| t.format("%H:%M:%S").to_string());
        let names = match events.iter().any(|e| e.device > 0) {
            true => vec!["PC-1".to_string(), "PC-2".to_string()],
            false => Vec::new(),
        };
        of(&events, &names, &time, &|s| s.to_string()).0
    }
    fn update(name: &str, link: Link, needed: Option<&str>, installed: Option<&str>) -> Update {
        Update {
            name: name.into(),
            link,
            needed: needed.map(String::from),
            installed: installed.map(String::from),
        }
    }

    #[test]
    fn a_restart_of_another_device_has_nothing_to_do_with_the_update() {
        let needs = || vec![servicing("4", "16 09:59:50", "KB5000001")];
        let on = |mut l: Vec<Event>| {
            l.iter_mut().for_each(|e| e.device = 1);
            l
        };
        let one = list(&[restart(10, AGENT, "0x80020010"), needs()]);
        assert_eq!((one.len(), one[0].updates.len()), (1, 1));
        let two = list(&[on(restart(10, AGENT, "0x80020010")), needs()]);
        assert_eq!((two.len(), two[0].updates.len()), (1, 0));
        assert!(two[0].text.starts_with("On PC-2: Asked for by "));
        // two that restart in the same minute are two restarts, each with its program
        let other = on(restart(10, r"C:\x\setup.exe", "0x0"));
        let two = list(&[restart(10, AGENT, "0x80020010"), other]);
        let by: Vec<_> = two.iter().map(|r| r.requested_by.as_deref()).collect();
        assert_eq!(by, [Some("MoNotificationUx.exe"), Some("setup.exe")]);
    }

    #[test]
    fn an_update_that_needed_the_restart_is_named_with_it() {
        let l = list(&[
            restart(10, AGENT, "0x80020010"),
            vec![
                servicing("4", "16 09:59:50", "KB5000001"),
                servicing("2", "16 10:01:30", "KB5000001"),
                installed("16 10:04:00", TITLE),
                // another one of the same minutes: nothing connects it
                installed("16 10:05:00", "Contoso Driver"),
            ],
        ]);
        assert_eq!(l.len(), 1);
        let r = &l[0];
        assert_eq!(r.start.as_deref(), Some("10:01:00"));
        assert_eq!(r.down.as_deref(), Some("10:00:00"));
        assert_eq!((r.kind, r.windows_update), (Kind::Requested, true));
        assert_eq!(r.requested_by.as_deref(), Some("MoNotificationUx.exe"));
        assert_eq!(r.reason_code.as_deref(), Some("0x80020010"));
        assert_eq!(
            r.text,
            "Asked for by MoNotificationUx.exe (Windows Update)."
        );
        let want = update(TITLE, Link::Recorded, Some("09:59:50"), Some("10:01:30"));
        assert_eq!(r.updates, [want]);
    }

    #[test]
    fn the_agent_names_updates_that_wait_for_a_restart() {
        let waits =
            "restarttime=x; updatelist=- 2026-12 Update (KB5000001) - Contoso Tool (KB5000002)";
        let l = list(&[
            restart(10, r"C:\Windows\explorer.exe", "0x0"),
            vec![entry(WU, "22", "16 09:00:00", waits)],
        ]);
        let names: Vec<_> = l[0].updates.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["KB5000002", "KB5000001"]);
        // a user restarted: the update is there, the reason is not called one
        assert!(!l[0].windows_update);
        assert_eq!(l[0].text, "Asked for by explorer.exe.");
        assert_eq!(
            l[0].updates[0].text(),
            "KB5000002: needed a restart (noted 09:00:00), no entry before the next restart says it is installed"
        );
    }

    /// Windows Update writes one line per update. One without a number is named as
    /// well, and a number cut off at the end of a long list is none.
    #[test]
    fn a_list_of_updates_is_read_line_by_line() {
        let waits = "updatelist=- 2026-12 Update (KB5000001)\n- Contoso - Firmware - 1.2.3";
        let l = list(&[
            restart(10, AGENT, "0x80020010"),
            vec![
                entry(WU, "21", "16 09:00:00", waits),
                installed("16 10:04:00", "Contoso - Firmware - 1.2.3"),
            ],
        ]);
        let mut names: Vec<_> = (l[0].updates.iter())
            .map(|u| (u.name.as_str(), u.installed.is_some()))
            .collect();
        names.sort();
        assert_eq!(
            names,
            [("Contoso - Firmware - 1.2.3", true), ("KB5000001", false)]
        );
        let long = format!("- {} (KB5000001)\n- Update (KB500000", "x".repeat(467));
        assert_eq!(long.chars().count(), crate::parse::evtx::MAX_FIELD);
        let waits = entry(WU, "21", "16 09:00:00", &format!("updatelist={long}"));
        let l = list(&[restart(10, AGENT, "0x80020010"), vec![waits]]);
        let names: Vec<_> = l[0].updates.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["KB5000001"]);
    }

    /// Updates that are configured on the way down can take longer than a request
    /// counts: it is named, and not called the one.
    #[test]
    fn a_request_long_before_the_shutdown_is_named_as_that() {
        let mut slow = restart(10, AGENT, "0x80020010");
        slow.remove(0);
        slow.push(asked("16 09:40:00", AGENT, "0x80020010"));
        let l = list(&[slow]);
        assert_eq!((l[0].kind, l[0].windows_update), (Kind::Unknown, false));
        assert_eq!(l[0].down.as_deref(), Some("10:00:10"));
        assert_eq!(l[0].text, "Shut down cleanly. The last request before it is from 09:40:00, by MoNotificationUx.exe; the log does not say whether it is the one.");
        // the day before: no word of it
        let mut old = restart(10, AGENT, "0x0");
        old.remove(0);
        old.push(asked("15 09:40:00", AGENT, "0x0"));
        let want = "Shut down cleanly. The log does not say who asked for it.";
        assert_eq!(list(&[old])[0].text, want);
    }

    #[test]
    fn the_time_alone_connects_nothing() {
        let after = || installed("16 10:04:00", TITLE);
        // Windows Update asked: the update is named as near in time
        let l = list(&[restart(10, AGENT, "0x0"), vec![after()]]);
        let want = update(TITLE, Link::Near, None, Some("10:04:00"));
        assert_eq!(l[0].updates, std::slice::from_ref(&want));
        assert!(want.text().contains("near in time only"));
        assert!(want.text().contains("no entry connects it"));
        // somebody else asked, or nobody
        let l = list(&[restart(10, r"C:\Contoso\agent.exe", "0x0"), vec![after()]]);
        assert_eq!((l[0].updates.len(), l[0].windows_update), (0, false));
        let mut none = restart(10, "", "0x0");
        none.remove(0);
        let l = list(&[none, vec![after()]]);
        assert_eq!((l[0].updates.len(), l[0].kind), (0, Kind::Unknown));
        // too late, before the start, and definitions that need no restart
        for u in [
            installed("16 10:31:00", TITLE),
            installed("16 09:59:00", TITLE),
            installed("16 10:04:00", "Security Intelligence Update (KB2267602)"),
        ] {
            let l = list(&[restart(10, AGENT, "0x0"), vec![u]]);
            assert_eq!(l[0].updates, []);
        }
    }

    #[test]
    fn an_update_belongs_to_the_next_restart_only() {
        let l = list(&[
            restart(10, AGENT, "0x80020010"),
            restart(11, AGENT, "0x80020010"),
            vec![
                servicing("4", "16 10:30:00", "KB5000001"),
                servicing("2", "16 12:30:00", "KB5000001"),
            ],
            restart(12, AGENT, "0x80020010"),
        ]);
        let count: Vec<_> = l.iter().map(|r| r.updates.len()).collect();
        assert_eq!(count, [0, 1, 0]);
        // installed only after one more restart: not by this one
        assert_eq!(l[1].updates[0].installed, None);
        // failed, or taken away: not installed
        for (a, b) in [
            ("ErrorCode=0x0", "ErrorCode=0x800f0922"),
            ("=Installed", "=Absent"),
        ] {
            let mut done = servicing("2", "16 10:02:00", "KB5000001");
            done.message = done.message.replace(a, b);
            let needed = servicing("4", "16 09:59:00", "KB5000001");
            let l = list(&[restart(10, AGENT, "0x0"), vec![needed, done]]);
            assert_eq!(l[0].updates[0].installed, None, "{b}");
        }
    }

    #[test]
    fn many_updates_of_one_restart_are_counted() {
        let needed = |i: u32| servicing("4", "16 09:59:00", &format!("KB50000{i:02}"));
        let l = list(&[restart(10, AGENT, "0x0"), (0..13).map(needed).collect()]);
        assert_eq!((l[0].updates.len(), l[0].updates_left_out), (10, 3));
        assert_eq!(l[0].updates_text(usize::MAX).last().unwrap(), "3 more");
        assert_eq!(l[0].updates_text(4).last().unwrap(), "9 more");
    }

    #[test]
    fn a_crash_was_asked_for_by_nobody() {
        let crash = entry("EventLog", "6008", "16 10:01:20", "");
        let l = list(&[restart(10, AGENT, "0x80020010"), vec![crash]]);
        assert_eq!((l[0].kind, l[0].windows_update), (Kind::Unexpected, false));
        assert_eq!((&l[0].requested_by, &l[0].down), (&None, &None));
        assert!(l[0].text.contains("not shut down cleanly"));
    }

    #[test]
    fn a_reason_code_is_read_as_what_it_is() {
        let of = |code: &str| {
            let l = list(&[restart(10, r"C:\Contoso\agent.exe", code)]);
            (l[0].windows_update, l[0].text.clone())
        };
        for code in ["0x80020010", "0x80020011", "0x20012"] {
            assert!(of(code).0, "{code}");
            assert!(of(code)
                .1
                .contains("agent.exe, with an update of Windows as the reason"));
        }
        // an application, the system for another reason, none
        for code in ["0x80040010", "0x80020003", "0x0", "x"] {
            assert_eq!(
                of(code),
                (false, "Asked for by agent.exe.".into()),
                "{code}"
            );
        }
        assert!(defs().programs.len() > 3);
    }

    #[test]
    fn only_the_newest_restarts_are_shown() {
        let mut events = Vec::new();
        for i in 0..60 {
            let at = format!("{:02} {:02}:00:00", 1 + i / 20, i % 20);
            let mut e = entry("Microsoft-Windows-Kernel-General", "12", &at, "");
            e.idx = i;
            events.push(e);
        }
        let time = |i: usize| Some(i.to_string());
        let (l, left_out) = of(&events, &[], &time, &|s| s.to_string());
        assert_eq!((l.len(), left_out), (50, 10));
        assert_eq!(l[49].start.as_deref(), Some("59"));
    }
}
