//! Restarts of the device: does Windows wait for one when the package was made?
//!
//! The answer comes from the facts file of norn-collect (`system.json`, section
//! `reboot`). A package that does not say it is no package that says no: without
//! the two signs of Windows itself, or with a sign the collector could not read
//! (null), the state is unknown.

pub mod list;
pub mod needed;
pub mod shutdown;

use crate::analyze::Hit;
use crate::model::{instant_text, offset_text, Event};
use crate::rules::Rule;
use crate::timeline::Stated;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeMap;

/// Detector: a sign that Windows or an installer waits for a restart.
pub const PENDING: &str = "restart_pending";
/// Detector: only files that are renamed at the next start.
pub const FILE_RENAMES: &str = "restart_file_renames";

/// Longest name of a sign this program does not know.
const MAX_NAME: usize = 60;

/// What is known about one sign, by its name in `reboot.pending`.
struct Known {
    id: &'static str,
    text: &'static str,
    /// Set as well where nobody needs a restart.
    weak: bool,
    /// Windows itself keeps it: without it nothing can be ruled out.
    needed: bool,
}

const fn known(id: &'static str, text: &'static str, weak: bool, needed: bool) -> Known {
    Known {
        id,
        text,
        weak,
        needed,
    }
}

const SIGNS: &[Known] = &[
    known(
        "cbs_reboot_pending",
        "Windows servicing (CBS RebootPending)",
        false,
        true,
    ),
    known(
        "wu_reboot_required",
        "Windows Update (RebootRequired)",
        false,
        true,
    ),
    known(
        "computer_rename",
        "a new computer name that is not in use yet",
        false,
        false,
    ),
    known(
        "update_exe_volatile",
        "an update installer (UpdateExeVolatile)",
        false,
        false,
    ),
    known(
        "config_manager",
        "Configuration Manager (RebootData)",
        false,
        false,
    ),
    known(
        "pending_file_rename",
        "files to be renamed or deleted at the next start (PendingFileRenameOperations)",
        true,
        false,
    ),
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub enum State {
    #[serde(rename = "yes")]
    Yes,
    /// Nothing but files that are renamed at the next start.
    #[serde(rename = "weak sign")]
    Weak,
    /// The signs were read and none was set.
    #[serde(rename = "no sign")]
    NoSign,
    /// The package does not tell.
    #[default]
    #[serde(rename = "unknown")]
    Unknown,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::Yes => "yes",
            State::Weak => "weak sign",
            State::NoSign => "no sign",
            State::Unknown => "unknown",
        }
    }
}

/// One sign of a pending restart.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Sign {
    pub id: String,
    pub text: String,
    /// Says little on its own.
    pub weak: bool,
    /// None: the package does not say it.
    pub set: Option<bool>,
}

/// Whether the device waited for a restart when the package was made.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Pending {
    pub state: State,
    /// What it follows from; the state itself is not repeated.
    pub text: String,
    pub signs: Vec<Sign>,
    /// The file that tells it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// When the package was made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub noted: Option<String>,
}

/// The section of the report.
#[derive(Debug, Clone, PartialEq, Default, Serialize)]
pub struct Restarts {
    /// With several devices what holds for all of them ([`overall`]).
    pub pending: Pending,
    /// What each device says, by its number.
    #[serde(skip)]
    pub each: Vec<(u32, Pending)>,
    /// The starts of Windows in the System log, the newest ones in the order of
    /// time.
    pub list: Vec<list::Restart>,
    /// Older ones that are not in the list.
    pub left_out: usize,
}

/// The facts file of one package of norn-collect.
#[derive(Clone)]
pub struct Facts {
    /// The device of the package.
    pub device: u32,
    /// Folder of the package.
    pub root: String,
    /// Path and text; none if the package has no such file.
    pub file: Option<(String, String)>,
}

/// The signs in the text of a facts file; empty if it has none.
fn signs(text: &str) -> Vec<Sign> {
    let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).unwrap_or_default();
    let Some(list) = v["reboot"]["pending"].as_object() else {
        return Vec::new();
    };
    let mut out: Vec<Sign> = (SIGNS.iter())
        // Configuration Manager is asked for only where it is installed; null: it
        // was asked for and could not be read
        .filter(|k| {
            k.needed
                || list
                    .get(k.id)
                    .is_some_and(|v| v.is_boolean() || v.is_null())
        })
        .map(|k| Sign {
            id: k.id.into(),
            text: k.text.into(),
            weak: k.weak,
            set: list.get(k.id).and_then(Value::as_bool),
        })
        .collect();
    // a sign a newer collector knows
    for (id, set) in list {
        let says = set.is_boolean() || set.is_null();
        if says && SIGNS.iter().all(|k| k.id != id) {
            let id = crate::model::cut(id, MAX_NAME);
            out.push(Sign {
                text: format!("{id} (a sign this version does not know)"),
                id,
                weak: false,
                set: set.as_bool(),
            });
        }
    }
    out
}

/// The state from the newest package: what an older one says is over.
pub fn pending(packages: &[Facts], stated: &[Stated]) -> Pending {
    let made = |p: &Facts| stated.iter().find(|s| s.root == p.root);
    let utc = |s: &Stated| s.local - chrono::Duration::minutes(s.offset_min.into());
    let Some(newest) = packages.iter().max_by_key(|p| made(p).map(utc)) else {
        return Pending {
            text: "The package does not say it; norn-collect notes it in system.json.".into(),
            ..Default::default()
        };
    };
    let signs = newest.file.as_ref().map_or(Vec::new(), |(_, t)| signs(t));
    let noted = made(newest).map(|s| instant_text(s.local.and_utc(), &offset_text(s.offset_min)));
    let at = (noted.as_ref()).map_or("when the package was made".into(), |t| format!("at {t}"));
    let named = |weak: bool| -> Vec<&str> {
        let set = |s: &&Sign| s.set == Some(true) && s.weak == weak;
        signs.iter().filter(set).map(|s| s.text.as_str()).collect()
    };
    let (strong, weak) = (named(false), named(true));
    let mut missing: Vec<&str> = (signs.iter().filter(|s| s.set.is_none()))
        .map(|s| s.text.as_str())
        .collect();
    if signs.is_empty() {
        missing = (SIGNS.iter().filter(|k| k.needed))
            .map(|k| k.text)
            .collect();
    }
    let (state, text) = if !strong.is_empty() {
        let also = match weak.is_empty() {
            true => String::new(),
            false => format!(" Also: {}.", weak.join(", ")),
        };
        (
            State::Yes,
            format!("A restart was pending {at}: {}.{also}", strong.join(", ")),
        )
    } else if !missing.is_empty() {
        let also = match weak.is_empty() {
            true => String::new(),
            false => format!(" A weak sign is there: {}.", weak.join(", ")),
        };
        let what = match newest.file {
            None => "The package does not say it: it has no system.json".to_string(),
            Some(_) => format!("system.json does not say it for {}", missing.join(" and ")),
        };
        (State::Unknown, format!("{what}.{also}"))
    } else if !weak.is_empty() {
        (
            State::Weak,
            format!("Only a weak sign of a pending restart {at}: {}. Many programs leave such an entry, also without the need of a restart. Windows servicing and Windows Update asked for none.", weak.join(", ")),
        )
    } else {
        (
            State::NoSign,
            format!("No sign was set {at}. norn-collect before its first release also wrote \"not set\" where it could not read a sign."),
        )
    };
    Pending {
        state,
        text,
        file: newest.file.as_ref().map(|(p, _)| p.clone()),
        signs,
        noted,
    }
}

/// The state of each device with a package of norn-collect; at least one entry.
pub fn pending_of_each(packages: &[Facts], stated: &[Stated]) -> Vec<(u32, Pending)> {
    let mut by_device: BTreeMap<u32, Vec<Facts>> = BTreeMap::new();
    for p in packages {
        by_device.entry(p.device).or_default().push(p.clone());
    }
    if by_device.is_empty() {
        by_device.insert(0, Vec::new());
    }
    let each = by_device.into_iter();
    each.map(|(device, own)| (device, pending(&own, stated)))
        .collect()
}

/// One state for the head of the section. `names`: of all devices, empty if there is
/// only one. One device that waits for a restart decides it, whatever the others say;
/// the text names every device that has a sign and counts the others.
fn overall(each: &[(u32, Pending)], names: &[String]) -> Pending {
    let rank = |s: State| match s {
        State::Yes => 0,
        State::Weak => 1,
        State::Unknown => 2,
        State::NoSign => 3,
    };
    let mut list: Vec<&(u32, Pending)> = each.iter().collect();
    list.sort_by_key(|x| rank(x.1.state));
    let Some((_, first)) = list.first() else {
        return Pending::default();
    };
    let mut out = first.clone();
    if names.len() < 2 {
        return out;
    }
    let of = |s: State| list.iter().filter(move |x| x.1.state == s);
    let signs = of(State::Yes).chain(of(State::Weak));
    let named = |(d, p): &(u32, Pending)| {
        let name = names.get(*d as usize).map_or("", String::as_str);
        format!("{name}: {}", p.text)
    };
    let mut text: Vec<String> = signs.map(|x| named(x)).collect();
    let none = of(State::NoSign).count();
    let unknown = names.len() - none - text.len();
    let count = |n: usize| {
        if n == 1 {
            "1 device".into()
        } else {
            format!("{n} devices")
        }
    };
    if none > 0 {
        text.push(format!("No sign was set on {}.", count(none)));
    }
    if unknown > 0 {
        text.push(format!(
            "The package of {} does not say it.",
            count(unknown)
        ));
        if rank(out.state) > rank(State::Unknown) {
            out.state = State::Unknown;
        }
    }
    out.text = text.join(" ");
    out
}

/// The finding for a restart that is pending, or for a weak sign of it. One for each
/// device.
pub fn pending_hits(rules: &[Rule], each: &[(u32, Pending)], hits: &mut Vec<Hit>) {
    for (device, p) in each {
        pending_hit(rules, *device, p, hits);
    }
}

fn pending_hit(rules: &[Rule], device: u32, p: &Pending, hits: &mut Vec<Hit>) {
    let detector = match p.state {
        State::Yes => PENDING,
        State::Weak => FILE_RENAMES,
        State::NoSign | State::Unknown => return,
    };
    let of = |r: &Rule| r.def.detector.as_deref() == Some(detector);
    if let Some(rule) = rules.iter().position(of) {
        let mut h = Hit::new(rule, None, Vec::new(), 1);
        h.note = p.text.clone();
        h.device = Some(device);
        hits.push(h);
    }
}

/// The section as the report shows it. `names`: of the devices, as it shows them;
/// `time`: the time of an entry, `m` masks a text, `path` a path.
pub fn for_report(
    r: &Restarts,
    names: &[String],
    events: &[Event],
    time: &dyn Fn(usize) -> Option<String>,
    m: &dyn Fn(&str) -> String,
    path: &dyn Fn(&str) -> String,
) -> Restarts {
    let mut r = r.clone();
    for (_, p) in r.each.iter_mut() {
        p.text = m(&p.text);
    }
    r.pending = overall(&r.each, names);
    r.pending.file = r.pending.file.as_deref().map(path);
    for s in r.pending.signs.iter_mut() {
        (s.id, s.text) = (m(&s.id), m(&s.text));
    }
    (r.list, r.left_out) = list::of(events, names, time, m);
    r
}

#[cfg(test)]
mod report_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn stated(root: &str, day: u32, offset_min: i32) -> Stated {
        let day = chrono::NaiveDate::from_ymd_opt(2026, 12, day).unwrap();
        Stated {
            root: root.into(),
            local: day.and_hms_opt(11, 0, 0).unwrap(),
            device: 0,
            offset_min,
            rule: None,
        }
    }
    fn facts(root: &str, pending: Value) -> Facts {
        let text = json!({"reboot": {"uptime_hours": 5.0, "pending": pending}}).to_string();
        Facts {
            device: 0,
            root: root.into(),
            file: Some((format!("{root}system.json"), text)),
        }
    }
    fn of(pending_: Value) -> Pending {
        pending(&[facts("", pending_)], &[stated("", 20, 60)])
    }

    #[test]
    fn each_strong_sign_asks_for_a_restart() {
        for id in [
            "cbs_reboot_pending",
            "wu_reboot_required",
            "computer_rename",
            "update_exe_volatile",
            "config_manager",
            "something_new",
        ] {
            let mut v = json!({"cbs_reboot_pending": false, "wu_reboot_required": false, "pending_file_rename": true});
            v[id] = json!(true);
            let p = of(v);
            assert_eq!(p.state, State::Yes, "{id}");
            assert!(p.text.contains("2026-12-20 11:00:00 UTC+01:00"));
            assert!(p.text.contains("PendingFileRenameOperations"));
        }
        // a sign that is set stays one where another cannot be read
        assert_eq!(of(json!({"cbs_reboot_pending": true})).state, State::Yes);
    }

    #[test]
    fn renamed_files_alone_are_a_weak_sign() {
        let p = of(
            json!({"cbs_reboot_pending": false, "wu_reboot_required": false, "pending_file_rename": true}),
        );
        assert_eq!(p.state, State::Weak);
        assert!(p.text.starts_with("Only a weak sign"), "{}", p.text);
        let p = of(
            json!({"cbs_reboot_pending": false, "wu_reboot_required": false, "pending_file_rename": false}),
        );
        assert_eq!(p.state, State::NoSign);
    }

    /// What the package does not say is never "no restart needed".
    #[test]
    fn a_missing_value_is_unknown() {
        assert_eq!(pending(&[], &[]).state, State::Unknown);
        let none = Facts {
            device: 0,
            root: String::new(),
            file: None,
        };
        assert_eq!(pending(&[none], &[]).state, State::Unknown);
        for v in [
            Value::Null,
            json!({}),
            json!({"wu_reboot_required": false}),
            json!({"cbs_reboot_pending": false}),
            json!({"cbs_reboot_pending": null, "wu_reboot_required": false}),
            json!({"cbs_reboot_pending": "no", "wu_reboot_required": false}),
            json!({"cbs_reboot_pending": false, "pending_file_rename": true}),
        ] {
            let p = of(v.clone());
            assert_eq!(p.state, State::Unknown, "{v}");
            assert!(p.text.contains("does not say it"), "{}", p.text);
            // the state stands in front of it
            assert!(!p.text.to_lowercase().contains("unknown"), "{}", p.text);
        }
        for text in ["", "{", "[1]", r#"{"reboot": 5}"#] {
            let f = Facts {
                device: 0,
                root: String::new(),
                file: Some(("system.json".into(), text.into())),
            };
            assert_eq!(pending(&[f], &[]).state, State::Unknown, "{text}");
        }
    }

    /// A collector that could not read a sign says null: that rules nothing out,
    /// whichever sign it is.
    #[test]
    fn a_sign_that_could_not_be_read_is_unknown() {
        for id in [
            "computer_rename",
            "update_exe_volatile",
            "config_manager",
            "pending_file_rename",
            "something_new",
        ] {
            let mut v = json!({"cbs_reboot_pending": false, "wu_reboot_required": false});
            v[id] = Value::Null;
            let p = of(v.clone());
            assert_eq!(p.state, State::Unknown, "{id}");
            assert!(p.text.contains("does not say it for"), "{}", p.text);
            let sign = p.signs.iter().find(|s| s.id == id);
            assert_eq!(sign.map(|s| s.set), Some(None), "{id}");
            // one that is set is enough
            v["wu_reboot_required"] = json!(true);
            assert_eq!(of(v).state, State::Yes, "{id}");
        }
        // not asked for, by an old collector or without Configuration Manager
        let p = of(json!({"cbs_reboot_pending": false, "wu_reboot_required": false}));
        assert_eq!((p.state, p.signs.len()), (State::NoSign, 2));
    }

    #[test]
    fn the_newest_package_decides() {
        let yes = || facts("a/", json!({"cbs_reboot_pending": true}));
        let no = || {
            facts(
                "b/",
                json!({"cbs_reboot_pending": false, "wu_reboot_required": false}),
            )
        };
        let at = |a, b| [stated("a/", a, 60), stated("b/", b, 60)];
        let of = |l: &[Facts], s: &[Stated]| pending(l, s).state;
        assert_eq!(of(&[yes(), no()], &at(20, 21)), State::NoSign);
        assert_eq!(of(&[yes(), no()], &at(21, 20)), State::Yes);
        assert_eq!(of(&[no(), yes()], &at(21, 20)), State::Yes);
        // the newest says nothing: the older one is no answer
        let silent = Facts {
            device: 0,
            root: "b/".into(),
            file: None,
        };
        assert_eq!(of(&[yes(), silent], &at(20, 21)), State::Unknown);
        // by the instant, not by the local time
        let s = [stated("a/", 20, -600), stated("b/", 20, 60)];
        assert_eq!(of(&[yes(), no()], &s), State::Yes);
    }
}
