//! ETL (ETW binary traces): native decoding with [`crate::etw`] on every
//! platform. On Windows, `tracerpt.exe` stays available as fallback for files
//! the native reader cannot frame.

use crate::etw::value::shown;
use crate::etw::{self, EtwEvent, FileStats, Kind, SchemaPool};
use crate::model::{Event, Level, TzBasis};
use crate::secrets::{add_hits, mask_parts, part_text, split_part, Hits, Part};
use regex::Regex;
use std::sync::OnceLock;

/// Result of decoding one ETL file.
pub struct EtlResult {
    pub events: Vec<Event>,
    pub stats: FileStats,
    /// Events not taken over by the keep filter.
    pub filtered: usize,
    /// "native" or "tracerpt"
    pub method: &'static str,
    /// Secrets replaced in the messages, per kind.
    pub secrets: Hits,
}

/// Fields that carry no information for the analysis.
fn noise_field(name: &str) -> bool {
    name.starts_with("PartA_") || name.starts_with("__TlgCV__") || name == "wilActivity"
}

/// Render one decoded ETW event as a normalized event, secrets replaced
/// (counted in `secrets`).
pub fn to_event(e: &EtwEvent, source: &str, file: &str, secrets: &mut Hits) -> Event {
    let mut ev = to_event_with(e, source, file, &e.fields, Some(secrets));
    if !e.raw_values.is_empty() {
        // same rendering with the raw values, for rules written against them
        let mut raw = e.fields.clone();
        for (i, v) in &e.raw_values {
            if let Some(f) = raw.get_mut(*i) {
                f.1 = v.clone();
            }
        }
        ev.raw_message = Some(to_event_with(e, source, file, &raw, None).message);
    }
    ev
}

/// `secrets`: where to count what is replaced; `None` leaves the text as it is.
fn to_event_with(
    e: &EtwEvent,
    source: &str,
    file: &str,
    fields: &[(String, String)],
    secrets: Option<&mut Hits>,
) -> Event {
    let mut msg = String::with_capacity(160);
    if e.kind == Kind::ManifestRaw
        || e.kind == Kind::ManifestEmbedded
        || e.kind == Kind::ManifestTemplate
        || e.id != 0
    {
        msg.push_str(&format!("[EventID {}] ", e.id));
    } else {
        msg.push_str("[ETW] ");
    }
    msg.push_str(&e.provider_label());
    if !e.event_name.is_empty() {
        msg.push_str(" · ");
        msg.push_str(&e.event_name);
    }
    let text = e.message.as_ref().filter(|m| !m.is_empty());
    let mut parts: Vec<Part> = text
        .map(|t| (String::new(), t.clone()))
        .into_iter()
        .collect();
    parts.extend(
        fields
            .iter()
            .filter(|(k, v)| !v.is_empty() && !noise_field(k))
            .take(40)
            .map(|(k, v)| (k.clone(), hex_codes(v).into_owned())),
    );
    let head = msg;
    let render = |texts: &[String]| {
        let mut body = Vec::new();
        let mut fields = Vec::new();
        for (text, (name, _)) in texts.iter().zip(&parts) {
            if name.is_empty() {
                let words: Vec<&str> = text.split_whitespace().collect();
                body.push(shown(&words.join(" ")));
            } else {
                let (name, value) = split_part(text, name);
                fields.push(format!("{name}{}", shown(value)));
            }
        }
        if !fields.is_empty() {
            body.push(fields.join("; "));
        }
        let mut msg = head.clone();
        if !body.is_empty() {
            msg.push_str(": ");
            msg.push_str(&body.join(" | "));
        }
        match e.kind {
            Kind::ManifestRaw => msg.push_str(" (no schema, raw fields)"),
            Kind::Wpp => msg.push_str(" (WPP, not decodable without TMF)"),
            Kind::Classic => msg.push_str(" (classic MOF event, not decodable)"),
            _ if !e.complete => msg.push_str(" (payload only partially decoded)"),
            _ => {}
        }
        msg
    };
    let plain: Vec<String> = parts.iter().map(part_text).collect();
    let clean = secrets.and_then(|all| {
        let (clean, hits) = mask_parts(&parts)?;
        add_hits(all, hits);
        Some(render(&clean))
    });
    let (msg, original) = match clean {
        Some(clean) => (clean, Some(render(&plain))),
        None => (render(&plain), None),
    };
    let mut ev = Event::new(source, file, e.ordinal, msg);
    ev.original = original;
    if let Some(t) = e.filetime.and_then(etw::filetime_utc) {
        ev.utc = Some(t);
        ev.local = Some(t.naive_utc());
        ev.offset_min = Some(0);
        ev.tz = TzBasis::Explicit;
    }
    ev.component = e.provider_label();
    ev.thread = if e.event_name.is_empty() {
        e.id.to_string()
    } else {
        e.event_name.clone()
    };
    ev.level = match e.level {
        1 | 2 => Level::Error,
        3 => Level::Warning,
        _ => Level::Info,
    };
    ev
}

/// Windows Update writes codes as "[80070005]"; render them as "[0x80070005]"
/// so that rules and the code database see the usual form.
fn hex_codes(v: &str) -> std::borrow::Cow<'_, str> {
    static R: OnceLock<Regex> = OnceLock::new();
    if !v.contains('[') {
        return std::borrow::Cow::Borrowed(v);
    }
    let re = R.get_or_init(|| Regex::new(r"\[([8C][0-9A-Fa-f]{7})\]").unwrap());
    re.replace_all(v, "[0x$1]")
}

/// Milestones by event name (provider · event).
fn re_keep_head() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(fail|error|exception|abort|timeout|denied|rollback|reboot|restart|",
            r"installresult|downloadresult|scanresult|commit|enroll|autopilot|\besp\b|ztd|oobe)"
        ))
        .unwrap()
    })
}

/// Milestones and problems by message text.
fn re_keep_text() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(concat!(
            r"(?i)(\*failed\*|\bfatal\b|\bfail(ed|ure|s)?\b|\berror\b|exception|timed? ?out|",
            r"access (is )?denied|rollback|reboot (is )?required|restart (is )?required|",
            r"install(ation)? (started|succeeded|successful|failed|complete)|exit code = |title = )"
        ))
        .unwrap()
    })
}

fn re_bad_hr() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"\b0x[8C][0-9A-F]{7}\b").unwrap())
}

/// Default keep filter (without `--full`): warnings/errors, failing status codes,
/// milestone events (install result, reboot, enrollment, Autopilot, ...) and
/// messages that report a failure.
pub fn keep(e: &EtwEvent, ev: &Event) -> bool {
    if matches!(e.kind, Kind::Wpp | Kind::Classic) {
        return false;
    }
    if ev.level >= Level::Warning {
        return true;
    }
    let (head, body) = ev.message.split_once(": ").unwrap_or((&ev.message, ""));
    re_keep_head().is_match(head) || re_bad_hr().is_match(body) || body_reports_failure(body)
}

/// The text of an event reports a failure. Field names ("Error Code=0x0")
/// say nothing; only the values and message text count.
fn body_reports_failure(body: &str) -> bool {
    re_keep_text().is_match(&re_field_name().replace_all(body, " "))
}

/// "Name=" at the start of a rendered field ("A=1; Error Code=0").
fn re_field_name() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?:^|; )[\w .\-\[\]]{1,64}=").unwrap())
}

/// Decode an ETL file natively (all platforms); tracerpt fallback on Windows.
pub fn decode(
    data: &[u8],
    pool: &SchemaPool,
    source: &str,
    file: &str,
    full: bool,
    cap: usize,
) -> Result<EtlResult, String> {
    let mut events = Vec::new();
    let mut filtered = 0usize;
    let mut secrets = Hits::new();
    let res = etw::decode_file(data, Some(pool), |e| {
        if matches!(e.kind, Kind::Wpp | Kind::Classic) {
            return;
        }
        // most events are dropped: only the kept ones are searched for secrets
        let ev = to_event_with(&e, source, file, &e.fields, None);
        if (full && events.len() < cap) || (!full && keep(&e, &ev)) {
            events.push(to_event(&e, source, file, &mut secrets));
        } else {
            filtered += 1;
        }
    });
    match res {
        Ok(stats) => Ok(EtlResult {
            events,
            stats,
            filtered,
            method: "native",
            secrets,
        }),
        Err(native) => match imp::decode(data, source, file) {
            Ok(mut events) => Ok(EtlResult {
                secrets: hide_all(&mut events),
                events,
                stats: FileStats::default(),
                filtered: 0,
                method: "tracerpt",
            }),
            Err(fallback) => Err(format!("ETL unreadable: {native} ({fallback})")),
        },
    }
}

/// Replace the secrets of finished events.
fn hide_all(events: &mut [Event]) -> Hits {
    let mut all = Hits::new();
    for e in events {
        add_hits(&mut all, e.hide_secrets());
    }
    all
}

/// Decode every event of an ETL file (for the file reader of the window).
pub fn decode_all(
    data: &[u8],
    pool: Option<&SchemaPool>,
    source: &str,
    file: &str,
) -> Result<(Vec<Event>, FileStats), String> {
    let mut events = Vec::new();
    let stats = etw::decode_file(data, pool, |e| {
        events.push(to_event(&e, source, file, &mut Hits::new()))
    })?;
    Ok((events, stats))
}

/// Parse tracerpt CSV output (exported for tests).
pub fn parse_tracerpt_csv(csv: &str, source: &str, file: &str) -> Vec<Event> {
    let mut lines = csv.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let cols: Vec<String> = split_csv(header)
        .into_iter()
        .map(|c| c.trim().to_string())
        .collect();
    let pos = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
    let i_name = pos("Event Name");
    let i_type = pos("Type");
    let i_level = pos("Level");
    let i_clock = pos("Clock-Time");
    let mut out = Vec::new();
    for (n, line) in lines.enumerate() {
        let f = split_csv(line);
        if f.len() < 2 {
            continue;
        }
        let get = |i: Option<usize>| i.and_then(|i| f.get(i)).map(|s| s.trim()).unwrap_or("");
        let rest: Vec<&str> = f
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != i_clock && Some(*i) != i_name && Some(*i) != i_type)
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
            .collect();
        let msg = format!("{} {}: {}", get(i_name), get(i_type), rest.join(" | "));
        let mut ev = Event::new(source, file, n + 2, msg);
        if let Ok(ft) = get(i_clock).parse::<i64>() {
            // FILETIME: 100 ns since 1601-01-01 UTC
            let secs = ft / 10_000_000 - 11_644_473_600;
            let nanos = (ft % 10_000_000) * 100;
            if let Some(t) = chrono::DateTime::from_timestamp(secs, nanos as u32) {
                ev.utc = Some(t);
                ev.local = Some(t.naive_utc());
                ev.offset_min = Some(0);
                ev.tz = TzBasis::Explicit;
            }
        }
        ev.level = match get(i_level).to_ascii_lowercase().as_str() {
            "error" | "critical" | "2" | "1" => Level::Error,
            "warning" | "3" => Level::Warning,
            _ => Level::Info,
        };
        out.push(ev);
    }
    out
}

fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if q && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => q = !q,
            ',' if !q => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::process::Command;
    use std::time::{Duration, Instant};

    pub fn decode(data: &[u8], source: &str, file: &str) -> Result<Vec<Event>, String> {
        let dir = std::env::temp_dir().join(format!(
            "norn-trace-etl-{}-{}",
            std::process::id(),
            fastrand()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let res = run(&dir, data, source, file);
        // only our own temp folder is removed
        let _ = std::fs::remove_dir_all(&dir);
        res
    }

    fn run(
        dir: &std::path::Path,
        data: &[u8],
        source: &str,
        file: &str,
    ) -> Result<Vec<Event>, String> {
        let input = dir.join("in.etl");
        let output = dir.join("out.csv");
        std::fs::write(&input, data).map_err(|e| e.to_string())?;
        let mut child = Command::new("tracerpt.exe")
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .arg("-of")
            .arg("CSV")
            .arg("-y")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("tracerpt.exe could not be started: {e}"))?;
        let start = Instant::now();
        loop {
            if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
                if !st.success() {
                    return Err(format!("tracerpt.exe exited with {st}"));
                }
                break;
            }
            if start.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                return Err("tracerpt.exe aborted after 120 s".into());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let bytes = std::fs::read(&output).map_err(|e| e.to_string())?;
        let text = crate::text::decode(&bytes);
        Ok(parse_tracerpt_csv(&text, source, file))
    }

    fn fastrand() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn decode(_data: &[u8], _source: &str, _file: &str) -> Result<Vec<Event>, String> {
        Err("no tracerpt fallback outside Windows".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_names_do_not_keep() {
        assert!(!body_reports_failure(
            "Error Code=0x00000000; Status Information=1"
        ));
        assert!(!body_reports_failure("LastError=0; Fail Count=0"));
        assert!(body_reports_failure(
            "Error Code=0; Text=Installation failed"
        ));
        assert!(body_reports_failure("The download failed after 3 retries"));
    }

    #[test]
    fn csv_parse() {
        let csv = "Event Name, Type, Event ID, Version, Channel, Level, Opcode, Task, Keyword, PID, TID, Processor Number, Instance ID, Parent Instance ID, Activity ID, Related Activity ID, Clock-Time, Kernel(ms), User(ms), User Data\nWUAgent, Info, 1, 0, 0, Error, 0, 0, 0x0, 100, 200, 0, , , {0}, , 134100000000000000, 0, 0, \"Scan failed, 0x8024402C\"\n";
        let ev = parse_tracerpt_csv(csv, "windowsupdate", "x.etl");
        assert_eq!(ev.len(), 1);
        assert!(ev[0].message.contains("0x8024402C"));
        assert_eq!(ev[0].level, Level::Error);
        assert!(ev[0].utc.is_some());
    }
}
