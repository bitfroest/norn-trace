//! Notes of a collector that built the package (`collector-log.json` of
//! norn-collect): what the collector left out, cut or could not read
//! is a gap of the package, not a finding about the device.

use crate::model::{Gap, GapKind};
use chrono::{DateTime, NaiveDateTime};
use serde_json::Value;

/// File name of the collector's log at any level of the package.
pub const LOG_NAME: &str = "collector-log.json";
/// Value of `engine` in a log this reader understands.
pub const ENGINE: &str = "norn-collect";
/// Gaps listed one by one; the rest is counted.
pub const MAX_GAPS: usize = 40;

const STEP_IMPACT: &str =
    "the collector did not deliver this data or only part of it; no statement about the device";
const CUT_IMPACT: &str =
    "the beginning of this log is missing; earlier entries are not in the timeline";

/// Facts of the device in the folder of the log.
pub const SYSTEM_NAME: &str = "system.json";
/// Texts below `Diagnostics` that repeat a section of [`SYSTEM_NAME`].
const SYSTEM_TEXTS: &[&str] = &[
    "device.txt",
    "windows.txt",
    "hardware.txt",
    "network.txt",
    "intunestatus.txt",
    "security.txt",
    "windowsupdates.txt",
    "restart.txt",
];

/// Folders ("" or with '/' at the end) of the packages a known collector built.
pub fn roots(files: &[crate::input::BundleFile]) -> Vec<String> {
    files
        .iter()
        .filter(|f| is_log(&f.path) && read(&text_of(f)).is_some())
        .map(|f| root(&f.path).to_string())
        .collect()
}

/// The text of a file of a package, "" if it cannot be read.
pub fn text_of(f: &crate::input::BundleFile) -> String {
    (f.content.bytes()).map_or(String::new(), |d| crate::text::decode(&d))
}

/// A file the analysis reads again after the parsers are done with it.
pub fn is_note(path: &str) -> bool {
    is_log(path) || {
        let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
        name.eq_ignore_ascii_case(SYSTEM_NAME)
    }
}

/// The folder of a package, from the path of its log.
pub fn root(log: &str) -> &str {
    &log[..log.len() - LOG_NAME.len()]
}

/// The facts file of the package in `root`.
pub fn is_system(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .is_some_and(|p| p.eq_ignore_ascii_case(SYSTEM_NAME))
}

/// A text that only repeats a section of the facts file of `root`.
pub fn is_system_text(path: &str, root: &str) -> bool {
    path.strip_prefix(root)
        .and_then(|p| p.split_once('/'))
        .is_some_and(|(dir, name)| {
            dir.eq_ignore_ascii_case("Diagnostics")
                && SYSTEM_TEXTS.iter().any(|t| t.eq_ignore_ascii_case(name))
        })
}

pub fn is_log(path: &str) -> bool {
    path.rsplit(['/', '\\'])
        .next()
        .is_some_and(|n| n.eq_ignore_ascii_case(LOG_NAME))
}

/// The log as JSON, when it is one of a collector this reader knows.
fn read(text: &str) -> Option<Value> {
    let v: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
    (v.get("engine").and_then(Value::as_str) == Some(ENGINE)).then_some(v)
}

/// Local time of the device when the package was built, and its offset in minutes
/// east of UTC (`"generated": "2026-12-20 11:00:00 +01:00"`).
pub fn offset(text: &str) -> Option<(NaiveDateTime, i32)> {
    let v = read(text)?;
    let at = v.get("generated")?.as_str()?.trim();
    let t = DateTime::parse_from_str(at, "%Y-%m-%d %H:%M:%S %:z")
        .or_else(|_| DateTime::parse_from_rfc3339(at))
        .ok()?;
    Some((t.naive_local(), t.offset().local_minus_utc() / 60))
}

/// Logical source of a file the collector names, as far as its name tells.
fn source_of(path: &str) -> Vec<String> {
    use crate::input::FileKind;
    let lower = path.to_ascii_lowercase();
    let kind = if lower.ends_with(".evtx") {
        FileKind::Evtx
    } else if lower.ends_with(".etl") {
        FileKind::Etl
    } else {
        FileKind::Log
    };
    if path.trim().is_empty() {
        return Vec::new();
    }
    vec![crate::parse::source_name(&path.replace('\\', "/"), kind)]
}

/// Gaps from the collector's log: steps that did not end `ok`, the problems
/// noted per step and files cut to their newest part. Anything else in the
/// file (and a file of another tool) is ignored.
pub fn gaps(text: &str) -> Vec<Gap> {
    let Some(v) = read(text) else {
        return Vec::new();
    };
    let list = |v: &Value, key: &str| {
        v.get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let text_of =
        |v: &Value, key: &str| v.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let mut out = Vec::new();
    for step in list(&v, "steps") {
        let title = match text_of(&step, "title") {
            t if t.is_empty() => text_of(&step, "id"),
            t => t,
        };
        let what = format!("Collector step \"{title}\"");
        let status = text_of(&step, "status");
        if !status.is_empty() && status != "ok" {
            let status = status.replace('_', " ");
            let reason = text_of(&step, "reason");
            out.push(Gap {
                kind: GapKind::Collector,
                sources: Vec::new(),
                what: what.clone(),
                why: if reason.is_empty() {
                    status
                } else {
                    format!("{status}: {reason}")
                },
                impact: STEP_IMPACT.into(),
            });
        }
        for p in list(&step, "problems") {
            if let Some(p) = p.as_str().filter(|p| !p.trim().is_empty()) {
                out.push(Gap {
                    kind: GapKind::Collector,
                    sources: Vec::new(),
                    what: what.clone(),
                    why: p.to_string(),
                    impact: STEP_IMPACT.into(),
                });
            }
        }
    }
    for f in list(&v, "files") {
        let note = text_of(&f, "note");
        if note.starts_with("cut to ") {
            out.push(Gap {
                kind: GapKind::Cut,
                sources: source_of(&text_of(&f, "path")),
                what: text_of(&f, "path"),
                why: note,
                impact: CUT_IMPACT.into(),
            });
        }
    }
    if out.len() > MAX_GAPS {
        let more = out.len() - MAX_GAPS;
        out.truncate(MAX_GAPS);
        out.push(Gap {
            kind: GapKind::Collector,
            sources: Vec::new(),
            what: format!("{more} more notes of the collector"),
            why: format!(
                "only the first {MAX_GAPS} are listed here; all of them are in {LOG_NAME}"
            ),
            impact: STEP_IMPACT.into(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn more_notes_than_the_limit_are_counted() {
        let problems: Vec<String> = (0..MAX_GAPS + 5).map(|i| format!("problem {i}")).collect();
        let log = serde_json::json!({"engine": ENGINE, "steps": [{"id": "logs", "status": "ok", "problems": problems}]});
        let g = gaps(&log.to_string());
        assert_eq!(g.len(), MAX_GAPS + 1);
        assert_eq!(g[0].what, "Collector step \"logs\"");
        assert!(
            g[MAX_GAPS].what.starts_with("5 more notes"),
            "{:?}",
            g[MAX_GAPS]
        );
    }

    #[test]
    fn offset_of_the_device() {
        let of = |engine: &str, at: &str| {
            let log = serde_json::json!({"engine": engine, "generated": at});
            offset(&log.to_string()).map(|(t, o)| (t.to_string(), o))
        };
        let t = "2026-12-20 11:00:00".to_string();
        for (at, min) in [
            ("2026-12-20 11:00:00 +01:00", 60),
            ("2026-12-20 11:00:00 -03:30", -210),
            ("2026-12-20 11:00:00 +00:00", 0),
            ("2026-12-20T11:00:00+01:00", 60),
        ] {
            assert_eq!(of(ENGINE, at), Some((t.clone(), min)), "{at}");
        }
        assert_eq!(of(ENGINE, "2026-12-20 11:00:00"), None);
        assert_eq!(of("other", "2026-12-20 11:00:00 +01:00"), None);
        assert_eq!(
            offset(r#"{"engine": "norn-collect", "generated": 5}"#),
            None
        );
    }

    #[test]
    fn only_the_log_of_a_known_collector_is_read() {
        assert!(is_log("T1.zip/collector-log.json") && is_log("Collector-Log.JSON"));
        assert!(!is_log("T1.zip/collector-log.json.txt") && !is_log("x/system.json"));
        assert!(gaps("").is_empty() && gaps("[1, 2]").is_empty());
        assert!(gaps(r#"{"engine": "other", "steps": [{"status": "failed"}]}"#).is_empty());
        assert!(
            gaps(r#"{"engine": "norn-collect", "steps": 5, "files": [3, {"note": 7}]}"#).is_empty()
        );
    }
}
