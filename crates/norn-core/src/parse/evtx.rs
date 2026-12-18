//! Windows event logs (.evtx) via the `evtx` crate.

use crate::model::{Event, Level, TzBasis};
use evtx::EvtxParser;
use serde_json::Value;

/// Channels/providers whose events are all kept (all levels).
const KEEP_ALL: &[&str] = &[
    "DeviceManagement-Enterprise-Diagnostics-Provider",
    "ModernDeployment-Diagnostics-Provider",
    "Microsoft-Windows-AAD",
    "MsiInstaller",
    "Microsoft-Windows-User Device Registration",
    "Microsoft-Windows-Provisioning-Diagnostics-Provider",
    "Microsoft-Windows-Shell-Core",
];

/// System events kept regardless of level (boot/shutdown markers).
const SYSTEM_IDS: &[u64] = &[12, 13, 41, 109, 1074, 6005, 6006, 6008];

pub struct EvtxResult {
    pub events: Vec<Event>,
    pub total: usize,
    pub errors: usize,
    /// Most frequent `Computer` value of the records (host name).
    pub computer: Option<String>,
}

pub fn parse(bytes: &[u8], source: &str, file: &str) -> Result<EvtxResult, String> {
    parse_ext(bytes, source, file, false)
}

/// `all`: keep every record (file reader of the window); `line` is the record
/// number in the file, the same in both modes.
pub fn parse_ext(bytes: &[u8], source: &str, file: &str, all: bool) -> Result<EvtxResult, String> {
    // Read+Seek over the bytes in memory, no copy.
    let mut parser =
        EvtxParser::from_read_seek(std::io::Cursor::new(bytes)).map_err(|e| e.to_string())?;
    let mut events = Vec::new();
    let mut total = 0usize;
    let mut errors = 0usize;
    let mut computers: Vec<(String, usize)> = Vec::new();
    for rec in parser.records_json_value() {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        total += 1;
        let sys = &rec.data["Event"]["System"];
        if let Some(c) = sys["Computer"].as_str() {
            if let Some(x) = computers.iter_mut().find(|(n, _)| n == c) {
                x.1 += 1;
            } else if computers.len() < 16 {
                computers.push((c.to_string(), 1));
            }
        }
        let provider = sys["Provider"]["#attributes"]["Name"]
            .as_str()
            .unwrap_or("")
            .to_string();
        let channel = sys["Channel"].as_str().unwrap_or("").to_string();
        let event_id = match &sys["EventID"] {
            Value::Number(n) => n.as_u64().unwrap_or(0),
            Value::Object(o) => o
                .get("#text")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
                })
                .unwrap_or(0),
            Value::String(s) => s.parse().unwrap_or(0),
            _ => 0,
        };
        let level_num = sys["Level"].as_u64().unwrap_or(4);
        let keep_all = KEEP_ALL
            .iter()
            .any(|k| provider.contains(k) || channel.contains(k));
        let is_boot = (provider.contains("Kernel-General")
            || provider.contains("Kernel-Power")
            || provider.contains("EventLog")
            || provider == "User32")
            && SYSTEM_IDS.contains(&event_id);
        if !(all || keep_all || is_boot || (1..=3).contains(&level_num)) {
            continue;
        }
        let mut msg = format!("[EventID {event_id}] {provider}");
        if !channel.is_empty() {
            msg.push_str(&format!(" ({channel})"));
        }
        let data = if rec.data["Event"]["EventData"].is_null() {
            &rec.data["Event"]["UserData"]
        } else {
            &rec.data["Event"]["EventData"]
        };
        let mut parts = Vec::new();
        flatten(data, "", &mut parts);
        if !parts.is_empty() {
            msg.push_str(": ");
            msg.push_str(&crate::codes::resolve_param_refs(
                &parts.join("; "),
                &provider,
            ));
        }
        let mut ev = Event::new(source, file, total, msg);
        ev.utc = Some(rec.timestamp);
        ev.local = Some(rec.timestamp.naive_utc());
        ev.offset_min = Some(0);
        ev.tz = TzBasis::Explicit;
        ev.component = provider;
        ev.channel = channel;
        ev.thread = event_id.to_string();
        ev.level = match level_num {
            1 | 2 => Level::Error,
            3 => Level::Warning,
            _ => Level::Info,
        };
        events.push(ev);
    }
    let computer = computers
        .into_iter()
        .filter(|(n, _)| !n.trim().is_empty())
        .max_by_key(|(_, k)| *k)
        .map(|(n, _)| n);
    Ok(EvtxResult {
        events,
        total,
        errors,
        computer,
    })
}

pub(crate) fn flatten(v: &Value, prefix: &str, out: &mut Vec<String>) {
    if out.len() > 40 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if k == "#attributes" {
                    continue;
                }
                let key = if prefix.is_empty() || k == "#text" {
                    if k == "#text" {
                        prefix.to_string()
                    } else {
                        k.clone()
                    }
                } else {
                    k.clone()
                };
                flatten(val, &key, out);
            }
        }
        Value::Array(a) => {
            for val in a {
                flatten(val, prefix, out);
            }
        }
        Value::Null => {}
        other => {
            let s = match other {
                Value::String(s) => s.clone(),
                o => o.to_string(),
            };
            let s = s.trim();
            if !s.is_empty() {
                let s: String = s.chars().take(500).collect();
                if prefix.is_empty() {
                    out.push(s);
                } else {
                    out.push(format!("{prefix}={s}"));
                }
            }
        }
    }
}
