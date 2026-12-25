//! Plain-text logs with a timestamp at line start (ISO, US, German formats),
//! MSI verbose logs (`MSI (s) (A8:BC) [14:09:16:123]: ...`) and timestamp-less text.

use crate::model::{Event, Level};
use crate::parse::msidate;
use chrono::{NaiveDate, NaiveDateTime, NaiveTime};
use regex::Regex;
use std::sync::OnceLock;

const MAX_CONT_LINES: usize = 200;

fn re_iso() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^\[?(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})[ T,](\d{1,2}):(\d{2}):(\d{2})(?:[.,:](\d{1,7}))?(Z|[+-]\d{2}:?\d{2})?").unwrap()
    })
}
fn re_us() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^\[?(\d{1,2})([/.])(\d{1,2})[/.](\d{4}),?\s+(\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d{1,7}))?\s*([AaPp][Mm])?").unwrap()
    })
}
fn re_msi_line() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^(?:MSI \([sc]\) \([0-9A-Fa-f]{2}[:!][0-9A-Fa-f]{2}\) |Action |Property)?.*?\[(\d{1,2}):(\d{2}):(\d{2})(?::(\d{1,3}))?\]").unwrap()
    })
}
fn re_level() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"(?i)\b(error|fatal|failed|failure|exception)\b|(?:return value|rückgabewert) 3\b",
        )
        .unwrap()
    })
}
fn re_warn() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)\bwarn(ing)?\b").unwrap())
}

pub fn is_msi_log(text: &str) -> bool {
    let head = crate::text::head(text, 2048);
    head.lines().any(|l| msidate::header(l).is_some())
        || head.contains("MSI (s) (")
        || head.contains("MSI (c) (")
}

/// Parse a timestamp at the start of `line`. Returns (local time, explicit offset east in minutes).
pub fn line_timestamp(line: &str) -> Option<(NaiveDateTime, Option<i32>)> {
    let l = line.trim_start_matches('\u{feff}');
    // Windows Update ReportingEvents.log: "{GUID}<TAB>2026-12-09 08:44:19:639+0100<TAB>..."
    // (one prefix only: a line of "{<TAB>{<TAB>…" must not be read once per pair)
    let l = match l.strip_prefix('{').and_then(|r| r.split_once('\t')) {
        Some((_, rest)) => rest,
        None => l,
    };
    if let Some(c) = re_iso().captures(l) {
        let d =
            NaiveDate::from_ymd_opt(c[1].parse().ok()?, c[2].parse().ok()?, c[3].parse().ok()?)?;
        let nanos = c.get(7).map(|m| frac(m.as_str())).unwrap_or(0);
        let t = NaiveTime::from_hms_nano_opt(
            c[4].parse().ok()?,
            c[5].parse().ok()?,
            c[6].parse().ok()?,
            nanos,
        )?;
        let off = c.get(8).and_then(|m| parse_off(m.as_str()));
        return Some((NaiveDateTime::new(d, t), off));
    }
    if let Some(c) = re_us().captures(l) {
        let a: u32 = c[1].parse().ok()?;
        let b: u32 = c[3].parse().ok()?;
        let (m, d) = if &c[2] == "." { (b, a) } else { (a, b) };
        let date = NaiveDate::from_ymd_opt(c[4].parse().ok()?, m, d)?;
        let mut h: u32 = c[5].parse().ok()?;
        if let Some(ap) = c.get(9) {
            let pm = ap.as_str().eq_ignore_ascii_case("pm");
            if pm && h < 12 {
                h += 12;
            } else if !pm && h == 12 {
                h = 0;
            }
        }
        let nanos = c.get(8).map(|m| frac(m.as_str())).unwrap_or(0);
        let t = NaiveTime::from_hms_nano_opt(h, c[6].parse().ok()?, c[7].parse().ok()?, nanos)?;
        return Some((NaiveDateTime::new(date, t), None));
    }
    None
}

fn parse_off(s: &str) -> Option<i32> {
    if s == "Z" {
        return Some(0);
    }
    let sign = if s.starts_with('-') { -1 } else { 1 };
    let digits: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() != 4 {
        return None;
    }
    let h: i32 = digits[..2].parse().ok()?;
    let m: i32 = digits[2..].parse().ok()?;
    Some(sign * (h * 60 + m))
}

fn frac(s: &str) -> u32 {
    let d: String = s.chars().take(9).collect();
    let v: u32 = d.parse().unwrap_or(0);
    v * 10u32.pow(9 - d.len() as u32)
}

fn level_of(msg: &str) -> Level {
    if re_level().is_match(msg) {
        Level::Error
    } else if re_warn().is_match(msg) {
        Level::Warning
    } else {
        Level::Info
    }
}

/// Generic line-oriented parser. Lines without timestamp continue the previous event.
pub fn parse(text: &str, source: &str, file: &str) -> Vec<Event> {
    if is_msi_log(text) {
        return parse_msi(text, source, file);
    }
    let mut out: Vec<Event> = Vec::new();
    let mut cont = 0usize;
    let mut any_ts = false;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if let Some((ts, off)) = line_timestamp(line) {
            any_ts = true;
            let mut ev = Event::new(source, file, i + 1, line.to_string());
            ev.local = Some(ts);
            ev.offset_min = off;
            ev.level = level_of(line);
            out.push(ev);
            cont = 0;
        } else if line.trim().is_empty() {
            continue;
        } else if let Some(last) = out.last_mut().filter(|_| any_ts) {
            if cont < MAX_CONT_LINES {
                last.message.push('\n');
                last.message.push_str(line);
                if last.level != Level::Error {
                    let l = level_of(line);
                    if l > last.level {
                        last.level = l;
                    }
                }
            }
            cont += 1;
        } else {
            let mut ev = Event::new(source, file, i + 1, line.to_string());
            ev.level = level_of(line);
            out.push(ev);
        }
    }
    out
}

/// MSI verbose log: date from the "Logging started" header, time per line.
/// Day and month in unclear order: see `msidate`.
pub fn parse_msi(text: &str, source: &str, file: &str) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::new();
    let order = msidate::file_order(text.lines().filter_map(msidate::header));
    let mut date: Option<NaiveDate> = None;
    let mut last_time: Option<NaiveTime> = None;
    for (i, line) in text.lines().enumerate() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        if let Some(h) = msidate::header(line) {
            let t = h.at(order);
            date = t.map(|t| t.date());
            last_time = t.map(|t| t.time());
        }
        let mut ev = Event::new(source, file, i + 1, line.to_string());
        ev.component = "MSI".into();
        if let Some(c) = re_msi_line().captures(line) {
            let ms: u32 = c.get(4).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            if let Some(t) = NaiveTime::from_hms_milli_opt(
                c[1].parse().unwrap_or(0),
                c[2].parse().unwrap_or(0),
                c[3].parse().unwrap_or(0),
                ms,
            ) {
                // midnight rollover
                if let (Some(lt), Some(d)) = (last_time, date) {
                    if t < lt && (lt - t).num_hours() >= 12 {
                        date = d.succ_opt();
                    }
                }
                last_time = Some(t);
            }
        }
        if let (Some(d), Some(t)) = (date, last_time) {
            ev.local = Some(NaiveDateTime::new(d, t));
        }
        ev.level = if crate::msi::is_failure(line) || line.contains("Installation failed") {
            Level::Error
        } else {
            level_of(line).min(Level::Warning)
        };
        if line.contains("error status: 0") || line.contains("completed successfully") {
            ev.level = Level::Info;
        }
        out.push(ev);
    }
    out
}

fn re_msi_key() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(
            r"^=== (Verbose logging|Logging st)|Product: |Windows Installer (installed|reconfigured|removed|requires)|MainEngineThread is returning|Installation success or error status|Note: 1: |Return value 3|Rückgabewert 3|exit code|Calling custom action|CommandLine: ",
        )
        .unwrap()
    })
}

/// Lines of context kept before each "Return value 3".
pub const MSI_CONTEXT: usize = 25;

/// Reduce an MSI verbose log to its key lines: header/result lines,
/// warnings/errors, the lines leading up to every failed action and, after a
/// numbered message, whether the installer went on.
pub fn msi_keep(events: Vec<Event>) -> Vec<Event> {
    let mut keep = vec![false; events.len()];
    let mut asked = false;
    for (i, e) in events.iter().enumerate() {
        if e.level >= Level::Warning || re_msi_key().is_match(&e.message) {
            keep[i] = true;
        }
        asked |= crate::msi::numbered(&e.message).is_some();
        if asked {
            let result = crate::evidence::result(&e.message).is_some();
            keep[i] |= result || crate::msi::started_name(&e.message).is_some();
            asked = !result;
        }
        if crate::msi::is_failure(&e.message) {
            for k in keep.iter_mut().take(i).skip(i.saturating_sub(MSI_CONTEXT)) {
                *k = true;
            }
        }
    }
    events
        .into_iter()
        .zip(keep)
        .filter_map(|(e, k)| k.then_some(e))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps() {
        let (t, o) = line_timestamp("2026-12-02 08:24:10.621 [CORE] hi").unwrap();
        assert_eq!(t.to_string(), "2026-12-02 08:24:10.621");
        assert_eq!(o, None);
        let (_, o) = line_timestamp("2026-12-02T08:24:10Z x").unwrap();
        assert_eq!(o, Some(0));
        let (t, o) = line_timestamp(
            "{00000000-0000-0000-0000-000000000001}\t2026-12-09 08:44:19:639+0100\t1\t161",
        )
        .unwrap();
        assert_eq!(o, Some(60));
        assert_eq!(t.to_string(), "2026-12-09 08:44:19.639");
        let (t, _) = line_timestamp("12/16/2026 2:09:16 PM something").unwrap();
        assert_eq!(t.to_string(), "2026-12-16 14:09:16");
        let (t, _) = line_timestamp("16.12.2026 14:09:16 etwas").unwrap();
        assert_eq!(t.to_string(), "2026-12-16 14:09:16");
        assert!(line_timestamp("no time here").is_none());
    }

    /// A line made of "{<TAB>" pairs must not be read once per pair: on the
    /// small stack of a parser thread that ended the whole program.
    #[test]
    fn a_line_of_braces_and_tabs_is_read_once() {
        let line = "{\t".repeat(200_000);
        let r = std::thread::Builder::new()
            .stack_size(256 * 1024)
            .spawn(move || line_timestamp(&line))
            .unwrap()
            .join()
            .unwrap();
        assert!(r.is_none());
        // one prefix in braces is still skipped
        assert!(line_timestamp("{x}\t2026-12-09 08:44:19 a").is_some());
    }

    #[test]
    fn msi_reduction_keeps_failure_context() {
        let mut t = String::from("=== Verbose logging started: 1/2/2026  10:00:00  Build type: SHIP UNICODE 5.00.10011.00 ===\n");
        for i in 0..200 {
            t.push_str(&format!(
                "MSI (s) (AA:BB) [10:00:01:000]: Doing action {i}\n"
            ));
        }
        t.push_str("Action ended 10:00:02: InstallFiles. Return value 3.\n");
        for i in 0..100 {
            t.push_str(&format!("MSI (s) (AA:BB) [10:00:03:000]: Cleanup {i}\n"));
        }
        t.push_str(
            "MSI (s) (AA:BB) [10:00:04:000]: Product: Contoso Tool -- Installation failed.\n",
        );
        let all = parse_msi(&t, "msi", "x.log");
        let kept = msi_keep(all.clone());
        assert!(kept.len() < 40, "{}", kept.len());
        assert!(kept.iter().any(|e| e.message.contains("Doing action 199")));
        assert!(!kept
            .iter()
            .any(|e| e.message.contains("Doing action 10\n") || e.message.ends_with("action 10")));
        assert!(kept.iter().any(|e| e.message.contains("Product: Contoso")));
    }

    /// The log is written in the language of the system.
    #[test]
    fn a_failed_action_of_a_german_log_is_kept_with_its_context() {
        let mut t = String::new();
        for i in 0..100 {
            t.push_str(&format!("MSI (s) (AA:BB) [10:00:01:000]: Schritt {i}\n"));
        }
        t.push_str("Aktion beendet um 10:00:02: InstallFiles. Rückgabewert 3.\n");
        let kept = msi_keep(parse_msi(&t, "msi", "x.log"));
        assert_eq!(kept.len(), MSI_CONTEXT + 1);
        assert_eq!(kept.last().map(|e| e.level), Some(Level::Error));
    }

    #[test]
    fn continuation_lines() {
        let t = "2026-01-01 10:00:00 start\n  detail one\n2026-01-01 10:00:05 Error: broken\n";
        let ev = parse(t, "x", "x.log");
        assert_eq!(ev.len(), 2);
        assert!(ev[0].message.contains("detail one"));
        assert_eq!(ev[1].level, Level::Error);
    }

    #[test]
    fn msi_log() {
        let t = "=== Verbose logging started: 12/16/2026  23:59:58  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\nMSI (s) (A8:BC) [23:59:59:100]: Product: Contoso Tool -- Installation failed.\nAction ended 0:00:01: InstallFinalize. Return value 3.\nMSI (s) (A8:BC) [00:00:01:000]: Windows Installer installed the product. Product Name: Contoso Tool. Installation success or error status: 1603.\n";
        assert!(is_msi_log(t));
        let ev = parse(t, "msi", "contoso.log");
        assert_eq!(ev.len(), 4);
        assert_eq!(ev[1].level, Level::Error);
        assert_eq!(ev[3].local.unwrap().to_string(), "2026-12-17 00:00:01");
    }
}
