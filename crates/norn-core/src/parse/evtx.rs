//! Windows event logs (.evtx) via the `evtx` crate.

use crate::model::{Event, Level, TzBasis};
use crate::secrets::{part_text, Part};
use chrono::{DateTime, Utc};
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

/// "Installation successful" of Windows Update, level Information: without it a
/// failed update stays open although it was installed later.
const UPDATE_INSTALLED: u64 = 19;

/// What connects an update with a restart, level Information or none: Windows
/// Update waits for one (21, 22), servicing needs one before a package can be
/// changed (4) and has changed it (2).
const UPDATE_WAITS: &[u64] = &[21, 22];
const SERVICED: &[u64] = &[2, 4];

/// Does the analysis need this record?
fn kept(provider: &str, channel: &str, event_id: u64, level: u64) -> bool {
    let keep_all = KEEP_ALL
        .iter()
        .any(|k| provider.contains(k) || channel.contains(k));
    let is_boot = (provider.contains("Kernel-General")
        || provider.contains("Kernel-Power")
        || provider.contains("EventLog")
        || provider == "User32")
        && SYSTEM_IDS.contains(&event_id);
    let update = provider.contains("WindowsUpdateClient")
        && (event_id == UPDATE_INSTALLED || UPDATE_WAITS.contains(&event_id))
        || provider == "Microsoft-Windows-Servicing" && SERVICED.contains(&event_id);
    keep_all || is_boot || update || (1..=3).contains(&level)
}

pub struct EvtxResult {
    pub events: Vec<Event>,
    pub total: usize,
    pub errors: usize,
    /// Time of the oldest and the newest record, also of those not kept.
    pub span: Option<(DateTime<Utc>, DateTime<Utc>)>,
    /// Most frequent `Computer` value of the records (host name).
    pub computer: Option<String>,
    /// Secrets replaced in the messages, per kind.
    pub secrets: crate::secrets::Hits,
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
    let mut span: Option<(DateTime<Utc>, DateTime<Utc>)> = None;
    let mut computers: Vec<(String, usize)> = Vec::new();
    let mut secrets = crate::secrets::Hits::new();
    for rec in parser.records_json_value() {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                errors += 1;
                continue;
            }
        };
        total += 1;
        let t = rec.timestamp;
        span = Some(span.map_or((t, t), |(a, b)| (a.min(t), b.max(t))));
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
        if !(all || kept(&provider, &channel, event_id, level_num)) {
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
        let (data, original) = data_text(data, &provider, &mut secrets);
        let full = |data: &str| match data {
            "" => msg.clone(),
            d => format!("{msg}: {d}"),
        };
        let original = original.map(|o| full(&o));
        let msg = full(&data);
        let mut ev = Event::new(source, file, total, msg);
        ev.original = original;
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
        if ev.level != Level::Info {
            ev.activity = activity(sys).map(Box::new);
        }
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
        span,
        computer,
        secrets,
    })
}

/// The activity ID of a record: entries of one operation carry the same.
fn activity(sys: &Value) -> Option<u128> {
    let id = sys["Correlation"]["#attributes"]["ActivityID"].as_str()?;
    let hex: String = (id.chars())
        .filter(|c| !matches!(c, '{' | '}' | '-'))
        .collect();
    let id = (hex.len() == 32).then(|| u128::from_str_radix(&hex, 16).ok())?;
    id.filter(|&x| x != 0)
}

/// Longest value kept of one field.
pub(crate) const MAX_FIELD: usize = 500;

/// The data of a record as one line: without its secrets, and as it is when
/// that differs. Secrets are replaced before anything is cut: the head of a
/// token would no longer look like one.
pub(crate) fn data_text(
    data: &Value,
    provider: &str,
    secrets: &mut crate::secrets::Hits,
) -> (String, Option<String>) {
    let mut parts = Vec::new();
    flatten(data, "", &mut parts);
    let line = |texts: Vec<String>| {
        let cut = |(text, (name, _)): (String, &Part)| {
            // the name does not count
            let from = crate::secrets::split_part(&text, name).0.len();
            match text[from..].char_indices().nth(MAX_FIELD) {
                Some((i, _)) => text[..from + i].to_string(),
                None => text,
            }
        };
        let texts: Vec<String> = texts.into_iter().zip(&parts).map(cut).collect();
        crate::codes::resolve_param_refs(&texts.join("; "), provider).into_owned()
    };
    let plain = || line(parts.iter().map(part_text).collect());
    match crate::secrets::mask_parts(&parts) {
        Some((clean, hits)) => {
            crate::secrets::add_hits(secrets, hits);
            (line(clean), Some(plain()))
        }
        None => (plain(), None),
    }
}

/// Field values of a record, one entry each, uncut.
fn flatten(v: &Value, prefix: &str, out: &mut Vec<Part>) {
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
                out.push((prefix.to_string(), s.to_string()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// What the analysis needs of the records that are mere information (#71).
    #[test]
    fn records_that_are_kept() {
        const WU: &str = "Microsoft-Windows-WindowsUpdateClient";
        const MDM: &str = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";
        for (provider, id, level, want) in [
            // installed; the start of an installation is not needed
            (WU, 19, 4, true),
            (WU, 43, 4, false),
            // waits for a restart; servicing writes without a level
            (WU, 21, 4, true),
            (WU, 22, 4, true),
            ("Microsoft-Windows-Servicing", 4, 0, true),
            ("Microsoft-Windows-Servicing", 2, 0, true),
            ("Microsoft-Windows-Servicing", 1, 0, false),
            ("Contoso Agent", 4, 0, false),
            (WU, 20, 2, true),
            (MDM, 209, 4, true),
            ("Microsoft-Windows-Kernel-General", 12, 4, true),
            ("Microsoft-Windows-Kernel-General", 19, 4, false),
            ("Contoso Agent", 19, 4, false),
            ("Contoso Agent", 19, 3, true),
        ] {
            let got = kept(provider, "System", id, level);
            assert_eq!(got, want, "{provider} {id} {level}");
        }
    }

    /// Only a real ID ties entries together (#70).
    #[test]
    fn activity_ids() {
        let of = |v: Value| activity(&json!({ "Correlation": v }));
        let id = |s: &str| of(json!({ "#attributes": { "ActivityID": s } }));
        let want = Some(0x0000_0001_0002_4003_8004_0000_0000_0005);
        assert_eq!(id("00000001-0002-4003-8004-000000000005"), want);
        assert_eq!(id("{00000001-0002-4003-8004-000000000005}"), want);
        assert_eq!(id("00000000-0000-0000-0000-000000000000"), None);
        assert_eq!(id("0002-4003"), None);
        assert_eq!(id("0000000g-0002-4003-8004-000000000005"), None);
        assert_eq!(of(Value::Null), None);
    }

    /// Records as the event logs hold them: named fields, insertion strings,
    /// a command line, a script block, a value longer than what is kept.
    #[test]
    fn records_lose_their_secrets_before_they_are_cut() {
        let v = "Zk7vQ2pLm";
        let long: String = "q8Zr2LmX0vTn5KcWb7Yp".repeat(40);
        let (p, l) = ("Password", "-----");
        let jwt = format!("{}{long}.{}{long}.{long}", "eyJ", "eyJ");
        let key = format!("{l}BEGIN PRIVATE KEY{l}\n{long}\n{long}\n{l}END PRIVATE KEY{l}");
        let named = |k: &str, v: String| json!({ k: v });
        for data in [
            named(p, v.into()),
            named(p, format!("two words; {v}")),
            named("CommandLine", format!("net use \\\\srv\\x /user:bob {v}")),
            named("ScriptBlockText", format!("$a = 1\n$x{p} = '{v}'\nrun")),
            named(
                "ScriptBlockText",
                format!("{}\n{key}\nrun", "x ".repeat(230)),
            ),
            named("Message", format!("{} {jwt}", "x".repeat(480))),
            json!({ "Data": { "#text": ["Logon", format!("{p}:"), v, "7"] } }),
            json!({ "Data": { "#text": format!("Its {p} is {v}7#; retry") } }),
        ] {
            let mut hits = crate::secrets::Hits::new();
            let (clean, original) = data_text(&data, "X", &mut hits);
            for part in [v, "q8Zr2L", "words", "eyJ"] {
                assert!(!clean.contains(part), "{part} in {clean}");
            }
            assert!(clean.contains("<redacted:"), "{clean}");
            assert_eq!(hits.values().sum::<usize>(), 1, "{hits:?}");
            let original = original.unwrap();
            assert!(original.contains(v) || original.contains("q8Zr2L"));
        }
        let data =
            json!({ "TokenElevationType": "%%1936", "ErrorCode": "0x80070005", "Data": "x" });
        let (clean, original) = data_text(&data, "X", &mut Default::default());
        assert!(
            original.is_none() && clean.contains("0x80070005"),
            "{clean}"
        );
        // a long field is cut as before
        let data = json!({ "Text": "ab ".repeat(400) });
        let (clean, _) = data_text(&data, "X", &mut Default::default());
        assert_eq!(clean.len(), "Text=".len() + MAX_FIELD);
    }

    /// A key without its end takes what looks like more of it, also the name
    /// of the next field. The record is still read, and nothing of the key
    /// shows.
    #[test]
    fn a_field_whose_name_went_with_a_secret() {
        let long: String = "q8Zr2LmX0vTn5KcWb7Yp".repeat(3);
        let l = "-----";
        let data = json!({
            "ScriptBlockText": format!("run\n{l}BEGIN PRIVATE KEY{l}\n{long}"),
            "Zone9Id": "abcDEF123456",
            "Zone9Path": "x",
        });
        let mut hits = crate::secrets::Hits::new();
        let (clean, original) = data_text(&data, "X", &mut hits);
        assert!(
            !clean.contains("q8Zr2L") && clean.contains("<redacted:private-key>"),
            "{clean}"
        );
        assert!(clean.ends_with("Zone9Path=x"), "{clean}");
        assert!(original.unwrap().contains("Zone9Id=abcDEF123456"));
    }
}
