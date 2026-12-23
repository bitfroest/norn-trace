//! CMTrace / ConfigMgr log format:
//! `<![LOG[message]LOG]!><time="HH:MM:SS.fff+BBB" date="MM-DD-YYYY" component="X" context="" type="1" thread="12" file="">`

use crate::model::{Event, Level};
use chrono::{NaiveDate, NaiveDateTime, NaiveTime};

const START: &str = "<![LOG[";
const MID: &str = "]LOG]!><";

pub fn looks_like(text: &str) -> bool {
    let head = crate::text::head(text, 4096);
    head.contains(START) && head.contains(MID)
}

/// Parse all records. `psadt_hint`: file belongs to PSAppDeployToolkit (bias sign convention differs).
pub fn parse(text: &str, source: &str, file: &str, psadt_hint: bool) -> Vec<Event> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut line_no = 1usize;
    let mut counted_to = 0usize;
    let pmpc = crate::pmpc::is_pmpc_path(file);
    while let Some(rel) = text[pos..].find(START) {
        let start = pos + rel;
        line_no += text[counted_to..start]
            .bytes()
            .filter(|b| *b == b'\n')
            .count();
        counted_to = start;
        let msg_start = start + START.len();
        let Some(mrel) = text[msg_start..].find(MID) else {
            break;
        };
        let msg_end = msg_start + mrel;
        let attr_start = msg_end + MID.len();
        let attr_end = text[attr_start..]
            .find('>')
            .map(|e| attr_start + e)
            .unwrap_or(text.len());
        let attrs = &text[attr_start..attr_end];
        let message = text[msg_start..msg_end].trim_end().to_string();
        let mut ev = Event::new(source, file, line_no, message);
        let time = attr(attrs, "time").unwrap_or("");
        let date = attr(attrs, "date").unwrap_or("");
        ev.component = attr(attrs, "component").unwrap_or("").to_string();
        ev.thread = attr(attrs, "thread").unwrap_or("").to_string();
        ev.level = match attr(attrs, "type").unwrap_or("1") {
            "3" => Level::Error,
            "2" => Level::Warning,
            _ => Level::Info,
        };
        let psadt = psadt_hint || is_psadt_component(&ev.component);
        if let Some((t, off)) = parse_time(time, psadt) {
            if let Some(d) = parse_date(date) {
                ev.local = Some(NaiveDateTime::new(d, t));
                // the branding script of Patch My PC writes a constant "+000"
                // behind the local time: no statement about the zone
                ev.offset_min = off.filter(|o| *o != 0 || !pmpc);
            }
        }
        out.push(ev);
        pos = attr_end.min(text.len());
        if pos == start {
            pos += START.len();
        }
    }
    out
}

fn is_psadt_component(c: &str) -> bool {
    c.starts_with("PSAppDeployToolkit")
        || c.contains("-ADT")
        || c.starts_with("Deploy-Application")
        || c.starts_with("Invoke-AppDeployToolkit")
}

fn attr<'a>(attrs: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=\"");
    let mut search = 0;
    while let Some(p) = attrs[search..].find(&key) {
        let at = search + p;
        // must be at start or preceded by whitespace/'<'
        if at == 0 || matches!(attrs.as_bytes()[at - 1], b' ' | b'<' | b'\t') {
            let v = at + key.len();
            let end = attrs[v..].find('"')?;
            return Some(&attrs[v..v + end]);
        }
        search = at + key.len();
    }
    None
}

/// Returns (time, offset east of UTC in minutes).
pub fn parse_time(s: &str, psadt: bool) -> Option<(NaiveTime, Option<i32>)> {
    let (hms, rest) = match s.find('.') {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => {
            // "HH:MM:SS+BBB" without fraction
            let cut = s.find(['+', '-']).unwrap_or(s.len());
            (&s[..cut], &s[cut..])
        }
    };
    let mut it = hms.split(':');
    let h: u32 = it.next()?.trim().parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let sec: u32 = it.next()?.parse().ok()?;
    let sign_pos = rest.find(['+', '-']);
    let (frac, bias): (&str, Option<i32>) = match sign_pos {
        Some(p) => {
            let b: i32 = rest[p..].trim_start_matches('+').parse().ok()?;
            (&rest[..p], Some(b))
        }
        None => {
            if psadt && rest.len() > 3 && rest.chars().all(|c| c.is_ascii_digit()) {
                // PSADT v3: 3 digits milliseconds followed by the UTC offset (unsigned = east)
                let b: i32 = rest[3..].parse().ok()?;
                (&rest[..3], Some(b))
            } else {
                (rest, None)
            }
        }
    };
    let nanos = frac_to_nanos(frac);
    let t = NaiveTime::from_hms_nano_opt(h, m, sec, nanos)?;
    let off = bias.map(|b| if psadt { b } else { -b });
    // sanity: offsets beyond ±14h are not offsets
    let off = off.filter(|o| o.abs() <= 14 * 60);
    Some((t, off))
}

fn frac_to_nanos(f: &str) -> u32 {
    let digits: String = f
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .take(9)
        .collect();
    if digits.is_empty() {
        return 0;
    }
    let v: u32 = digits.parse().unwrap_or(0);
    v * 10u32.pow(9 - digits.len() as u32)
}

/// CMTrace dates are `M-D-YYYY` (also seen with '/' or '.').
pub fn parse_date(s: &str) -> Option<NaiveDate> {
    let parts: Vec<&str> = s.split(['-', '/', '.']).collect();
    if parts.len() != 3 {
        return None;
    }
    let m: u32 = parts[0].parse().ok()?;
    let d: u32 = parts[1].parse().ok()?;
    let y: i32 = parts[2].parse().ok()?;
    NaiveDate::from_ymd_opt(y, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "<![LOG[[Win32App] lpExitCode 1603\nsecond line]LOG]!><time=\"06:42:08.3134804\" date=\"3-9-2026\" component=\"AppWorkload\" context=\"\" type=\"3\" thread=\"5\" file=\"\">\r\n<![LOG[next]LOG]!><time=\"06:42:09.0000000\" date=\"03-09-2026\" component=\"AppWorkload\" context=\"\" type=\"1\" thread=\"7\" file=\"\">\r\n";

    #[test]
    fn parses_records_multiline() {
        assert!(looks_like(SAMPLE));
        let ev = parse(SAMPLE, "appworkload", "AppWorkload.log", false);
        assert_eq!(ev.len(), 2);
        assert_eq!(ev[0].level, Level::Error);
        assert!(ev[0].message.contains("second line"));
        assert_eq!(ev[0].thread, "5");
        assert_eq!(ev[1].line, 3);
        assert_eq!(
            ev[0].local.unwrap().to_string(),
            "2026-03-09 06:42:08.313480400"
        );
        assert_eq!(ev[0].offset_min, None);
    }

    #[test]
    fn bias_conventions() {
        // ConfigMgr: Windows bias, UTC = local + bias
        let (_, o) = parse_time("10:00:00.123-060", false).unwrap();
        assert_eq!(o, Some(60));
        // PSADT v3: ms + unsigned east offset
        let (t, o) = parse_time("16:48:05.73260", true).unwrap();
        assert_eq!(o, Some(60));
        assert_eq!(t.to_string(), "16:48:05.732");
        // PSADT v4: signed east offset
        let (_, o) = parse_time("13:42:00.054+60", true).unwrap();
        assert_eq!(o, Some(60));
        // IME ticks: no offset
        let (_, o) = parse_time("12:44:44.3124761", false).unwrap();
        assert_eq!(o, None);
    }
}
