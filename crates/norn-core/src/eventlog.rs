//! Event Logs view: every record of every .evtx file of the package in one
//! table, with filters (level, provider, event ID, time range, full text)
//! and sorting.
//!
//! The analysis keeps only the relevant evtx records; this module reads all
//! of them again from the package contents when the view is first opened.

use crate::analyze::Analysis;
use chrono::{DateTime, NaiveDate, NaiveDateTime, Utc};
use evtx::EvtxParser;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::borrow::Cow;
use std::cmp::Ordering;

/// Most records kept for the view (all files together).
pub const MAX_RECORDS: usize = 1_000_000;
/// Longest message shown per record, in characters.
pub const MAX_MESSAGE: usize = 4000;

/// One evtx record.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Record {
    /// Explorer tree id of the file.
    pub file_id: usize,
    pub file: String,
    /// Record number within the file (1-based, same as the Explorer row).
    pub record: usize,
    pub time: Option<DateTime<Utc>>,
    /// Normalized level: 1 critical, 2 error, 3 warning, 4 information, 5 verbose
    /// (0 = "LogAlways" is shown as information).
    pub level: u8,
    pub provider: String,
    pub channel: String,
    pub event_id: u64,
    /// Text of the record, secrets replaced.
    pub message: String,
    /// The text as it stands in the package, only where it differs (Mask off).
    #[serde(skip)]
    pub original: Option<String>,
    /// System fields for "copy details": computer, user SID, task, keywords.
    #[serde(default)]
    pub computer: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub task: u64,
    #[serde(default)]
    pub keywords: String,
}

impl Record {
    /// Text to show: without secrets with Mask on, as in the package with Mask off.
    /// A long one has to go through [`crate::later::finish`] behind the masking of
    /// the names.
    pub fn text(&self, masked: bool) -> &str {
        match &self.original {
            Some(o) if !masked => o,
            _ => &self.message,
        }
    }
}

/// One record in the layout of Event Viewer's "Copy details as text".
/// The description is the full message (insertion strings one per line).
/// `masked`: without secrets. Names are left to the caller, "reveal" shows them,
/// and so is [`crate::later::finish`] behind that.
pub fn details_text(r: &Record, masked: bool) -> String {
    let na = |s: &str| {
        if s.trim().is_empty() {
            "N/A".to_string()
        } else {
            s.to_string()
        }
    };
    format!(
        "Log Name:      {}\nSource:        {}\nDate:          {}\nEvent ID:      {}\nTask Category: {}\nLevel:         {}\nKeywords:      {}\nUser:          {}\nComputer:      {}\nDescription:\n{}\n",
        na(&r.channel),
        na(&r.provider),
        r.time
            .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f UTC").to_string())
            .unwrap_or_else(|| "N/A".into()),
        r.event_id,
        if r.task == 0 { "None".to_string() } else { r.task.to_string() },
        level_name(r.level),
        na(&r.keywords),
        na(&r.user),
        na(&r.computer),
        r.text(masked).replace("; ", "\n"),
    )
}

/// Column header of `tsv_line`.
pub const TSV_HEADER: &str = "Time (UTC)\tLevel\tEvent ID\tProvider\tChannel\tComputer\tMessage";

/// One record as a tab-separated line (tabs and line breaks become blanks);
/// `masked` as in [`details_text`].
pub fn tsv_line(r: &Record, masked: bool) -> String {
    let c = |s: &str| s.replace(['\t', '\r', '\n'], " ");
    format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}",
        r.time
            .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
            .unwrap_or_default(),
        level_name(r.level),
        r.event_id,
        c(&r.provider),
        c(&r.channel),
        c(&r.computer),
        c(r.text(masked))
    )
}

/// All records of the package.
#[derive(Debug, Default)]
pub struct EventLogs {
    pub records: Vec<Record>,
    /// Files read, corrupt records skipped, cap reached.
    pub files: usize,
    pub errors: usize,
    pub truncated: bool,
}

pub fn level_name(l: u8) -> &'static str {
    match l {
        1 => "Critical",
        2 => "Error",
        3 => "Warning",
        5 => "Verbose",
        _ => "Information",
    }
}

fn normalize_level(raw: u64) -> u8 {
    match raw {
        1..=5 => raw as u8,
        _ => 4,
    }
}

/// The names are masked when a record is shown; it is cut behind that. Only the
/// edge is kept on top: there may be a million of them.
fn cut(s: String) -> String {
    match s.len() <= MAX_MESSAGE {
        // a character that looks like a mark would take the records copied behind it
        true if s.as_bytes().contains(&0xF4) => crate::later::cut_later(&s, MAX_MESSAGE, ""),
        true => s,
        false => crate::later::cut_later_within(&s, MAX_MESSAGE, 1, "…"),
    }
}

/// What is shown of a message, for the search. Only a long one holds marks, and a
/// million short ones are not copied.
fn shown(text: &str) -> Cow<'_, str> {
    match text.len() <= MAX_MESSAGE {
        true => Cow::Borrowed(text),
        false => Cow::Owned(crate::later::finish(text)),
    }
}

/// Read every record of one evtx file.
pub fn read_file(bytes: &[u8], file_id: usize, file: &str, out: &mut EventLogs) {
    let Ok(mut parser) = EvtxParser::from_read_seek(std::io::Cursor::new(bytes)) else {
        out.errors += 1;
        return;
    };
    out.files += 1;
    let mut n = 0usize;
    for rec in parser.records_json_value() {
        let rec = match rec {
            Ok(r) => r,
            Err(_) => {
                out.errors += 1;
                continue;
            }
        };
        n += 1;
        if out.records.len() >= MAX_RECORDS {
            out.truncated = true;
            return;
        }
        let sys = &rec.data["Event"]["System"];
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
        let level = normalize_level(sys["Level"].as_u64().unwrap_or(4));
        let text = |v: &Value| match v {
            Value::String(s) => s.clone(),
            Value::Number(n) => n.to_string(),
            Value::Object(o) => o
                .get("#text")
                .map(|t| t.to_string().trim_matches('"').to_string())
                .unwrap_or_default(),
            _ => String::new(),
        };
        let computer = text(&sys["Computer"]);
        let user = text(&sys["Security"]["#attributes"]["UserID"]);
        let task = text(&sys["Task"]).parse().unwrap_or(0);
        let keywords = text(&sys["Keywords"]);
        let data = if rec.data["Event"]["EventData"].is_null() {
            &rec.data["Event"]["UserData"]
        } else {
            &rec.data["Event"]["EventData"]
        };
        // secrets go before the text is cut
        let mut hits = crate::secrets::Hits::new();
        let (message, original) = crate::parse::evtx::data_text(data, &provider, &mut hits);
        let (message, original) = (cut(message), original.map(cut));
        out.records.push(Record {
            file_id,
            file: file.to_string(),
            record: n,
            time: Some(rec.timestamp),
            level,
            provider,
            channel,
            event_id,
            message,
            original,
            computer,
            user,
            task,
            keywords,
        });
    }
}

/// Read all evtx files of an analysis (contents kept for the Explorer).
pub fn collect(a: &Analysis) -> EventLogs {
    let mut out = EventLogs::default();
    for (id, t) in a.tree.iter().enumerate() {
        if t.kind != "evtx" {
            continue;
        }
        match t.content.bytes() {
            Ok(b) => read_file(&b, id, &t.path, &mut out),
            Err(_) => out.errors += 1,
        }
        if out.truncated {
            break;
        }
    }
    out
}

/// Filter and sort settings of the view.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Query {
    /// Levels to show (1..=5); empty = all.
    pub levels: Vec<u8>,
    /// Provider: substring, case-insensitive; empty = all.
    pub provider: String,
    /// Event IDs: "4624, 1000-1010, !7036" (ranges; "!" excludes).
    pub event_ids: String,
    /// Time range in UTC, "YYYY-MM-DD[ HH:MM[:SS]]"; empty = open.
    pub from: String,
    pub to: String,
    /// Full text over provider, channel, file and message; case-insensitive.
    pub text: String,
    /// time | level | provider | event_id | channel | file
    pub sort: String,
    pub desc: bool,
    /// Mask is off: search the text as it stands in the package. Set by the
    /// program, not by the request.
    #[serde(skip)]
    pub unmasked: bool,
}

/// Parsed event ID filter.
#[derive(Debug, Default, PartialEq)]
pub struct IdFilter {
    pub include: Vec<(u64, u64)>,
    pub exclude: Vec<(u64, u64)>,
}

impl IdFilter {
    pub fn parse(s: &str) -> Result<IdFilter, String> {
        let mut f = IdFilter::default();
        for part in s.split([',', ';', ' ']).map(str::trim) {
            if part.is_empty() {
                continue;
            }
            let (neg, body) = match part.strip_prefix('!') {
                Some(b) => (true, b),
                None => (false, part),
            };
            let num = |x: &str| {
                x.trim()
                    .parse::<u64>()
                    .map_err(|_| format!("event ID filter: '{part}' is not a number or range"))
            };
            let range = match body.split_once('-') {
                Some((a, b)) => (num(a)?, num(b)?),
                None => {
                    let v = num(body)?;
                    (v, v)
                }
            };
            let range = (range.0.min(range.1), range.0.max(range.1));
            if neg {
                f.exclude.push(range);
            } else {
                f.include.push(range);
            }
        }
        Ok(f)
    }

    pub fn matches(&self, id: u64) -> bool {
        let inside = |r: &(u64, u64)| id >= r.0 && id <= r.1;
        (self.include.is_empty() || self.include.iter().any(inside))
            && !self.exclude.iter().any(inside)
    }
}

/// Parse a UTC time bound; `end` rounds a date-only or minute value up.
pub fn parse_time(s: &str, end: bool) -> Result<Option<DateTime<Utc>>, String> {
    let s = s.trim().replace('T', " ");
    let s = s.trim_end_matches('Z');
    if s.is_empty() {
        return Ok(None);
    }
    for (fmt, pad) in [
        ("%Y-%m-%d %H:%M:%S%.f", 0i64),
        ("%Y-%m-%d %H:%M:%S", 0),
        ("%Y-%m-%d %H:%M", 59),
    ] {
        if let Ok(t) = NaiveDateTime::parse_from_str(s, fmt) {
            let t = if end {
                t + chrono::Duration::seconds(pad) + chrono::Duration::milliseconds(999)
            } else {
                t
            };
            return Ok(Some(t.and_utc()));
        }
    }
    if let Ok(d) = NaiveDate::parse_from_str(s, "%Y-%m-%d") {
        let t = if end {
            d.and_hms_milli_opt(23, 59, 59, 999)
        } else {
            d.and_hms_opt(0, 0, 0)
        };
        return Ok(t.map(|t| t.and_utc()));
    }
    Err(format!(
        "time '{s}' not readable (expected YYYY-MM-DD or YYYY-MM-DD HH:MM[:SS], UTC)"
    ))
}

type Cmp = Box<dyn Fn(&Record, &Record) -> Ordering>;

/// Indices into `records` matching the query, in the requested order.
pub fn query(records: &[Record], q: &Query) -> Result<Vec<usize>, String> {
    let ids = IdFilter::parse(&q.event_ids)?;
    let from = parse_time(&q.from, false)?;
    let to = parse_time(&q.to, true)?;
    let provider = q.provider.to_lowercase();
    let text = q.text.to_lowercase();
    let mut out: Vec<usize> = records
        .iter()
        .enumerate()
        .filter(|(_, r)| q.levels.is_empty() || q.levels.contains(&r.level))
        .filter(|(_, r)| provider.is_empty() || r.provider.to_lowercase().contains(&provider))
        .filter(|(_, r)| ids.matches(r.event_id))
        .filter(|(_, r)| from.is_none_or(|f| r.time.is_some_and(|t| t >= f)))
        .filter(|(_, r)| to.is_none_or(|e| r.time.is_some_and(|t| t <= e)))
        .filter(|(_, r)| {
            text.is_empty()
                || shown(r.text(!q.unmasked)).to_lowercase().contains(&text)
                || r.provider.to_lowercase().contains(&text)
                || r.channel.to_lowercase().contains(&text)
                || r.file.to_lowercase().contains(&text)
        })
        .map(|(i, _)| i)
        .collect();
    let by_time = |a: &Record, b: &Record| a.time.cmp(&b.time);
    let cmp: Cmp = match q.sort.as_str() {
        "level" => Box::new(move |a, b| a.level.cmp(&b.level).then_with(|| by_time(a, b))),
        "provider" => Box::new(move |a, b| {
            a.provider
                .to_lowercase()
                .cmp(&b.provider.to_lowercase())
                .then_with(|| by_time(a, b))
        }),
        "event_id" => Box::new(move |a, b| a.event_id.cmp(&b.event_id).then_with(|| by_time(a, b))),
        "channel" => Box::new(move |a, b| a.channel.cmp(&b.channel).then_with(|| by_time(a, b))),
        "file" => Box::new(move |a, b| a.file.cmp(&b.file).then_with(|| a.record.cmp(&b.record))),
        _ => Box::new(by_time),
    };
    // stable sort: equal keys keep file/record order
    out.sort_by(|&a, &b| cmp(&records[a], &records[b]));
    if q.desc {
        out.reverse();
    }
    Ok(out)
}

/// Provider names with record counts (for the filter list), by name.
pub fn providers(records: &[Record]) -> Vec<(String, usize)> {
    let mut m: std::collections::BTreeMap<&str, usize> = Default::default();
    for r in records {
        *m.entry(r.provider.as_str()).or_default() += 1;
    }
    m.into_iter().map(|(k, v)| (k.to_string(), v)).collect()
}

/// Record counts per level 1..=5 (index 0 unused).
pub fn level_counts(records: &[Record]) -> [usize; 6] {
    let mut c = [0usize; 6];
    for r in records {
        c[r.level.min(5) as usize] += 1;
    }
    c
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn rec(level: u8, provider: &str, id: u64, min: u32, msg: &str) -> Record {
        Record {
            file_id: 0,
            file: "Logs/System.evtx".into(),
            record: min as usize + 1,
            time: Some(Utc.with_ymd_and_hms(2026, 12, 1, 10, min, 0).unwrap()),
            level,
            provider: provider.into(),
            channel: "System".into(),
            event_id: id,
            message: msg.into(),
            ..Default::default()
        }
    }

    fn sample() -> Vec<Record> {
        vec![
            rec(
                4,
                "Service Control Manager",
                7036,
                0,
                "service entered running",
            ),
            rec(2, "Microsoft-Windows-AAD", 1098, 5, "error 0xCAA2000C"),
            rec(
                3,
                "Microsoft-Windows-Time-Service",
                129,
                10,
                "time sync failed",
            ),
            rec(
                1,
                "Microsoft-Windows-Kernel-Power",
                41,
                20,
                "rebooted without clean shutdown",
            ),
            rec(4, "MsiInstaller", 1033, 30, "Product: Contoso Tool"),
        ]
    }

    /// A long record is cut when it is shown, behind the masking of the names.
    #[test]
    fn a_long_message_is_masked_before_it_is_cut() {
        use crate::later::finish;
        let mask = |s: &str| s.replace("wwolfgang", "<user-1>");
        let head = "x".repeat(MAX_MESSAGE - 6);
        let message = |tail: usize| cut(format!("{head} wwolfgang{}", " tail".repeat(tail)));
        for tail in [0, 1, 1000] {
            let r = rec(4, "Contoso", 1, 0, &message(tail));
            // not much more than is shown: there may be a million of them
            assert!(r.message.len() <= MAX_MESSAGE + crate::later::EDGE + 16);
            for text in [tsv_line(&r, true), details_text(&r, true)] {
                let shown = finish(&mask(&text));
                assert!(shown.contains("xxx …") && !shown.contains("ww"));
                assert!(finish(&text).contains("xxx wwolf…"));
            }
            // the search finds what is shown
            let of = |text: &str| Query {
                text: text.into(),
                ..Default::default()
            };
            assert_eq!(query(std::slice::from_ref(&r), &of("wwolf")).unwrap(), [0]);
            assert!(query(std::slice::from_ref(&r), &of("wwolfg"))
                .unwrap()
                .is_empty());
        }
        assert_eq!(cut("short".into()), "short");
        // rows copied together: a character of one log takes nothing of the next
        let odd = cut("a\u{100005}b".into());
        let rows = format!("{odd}\nnext row\n{}", message(1));
        assert!(finish(&rows).starts_with("ab\nnext row\nxxx"));
    }

    #[test]
    fn id_filter_ranges_and_exclusions() {
        let f = IdFilter::parse("1000-1100, 41 !1098").unwrap();
        assert!(f.matches(41) && f.matches(1033) && !f.matches(1098) && !f.matches(7036));
        let ex = IdFilter::parse("!7036").unwrap();
        assert!(ex.matches(41) && !ex.matches(7036));
        assert!(IdFilter::parse("abc").is_err());
        assert!(IdFilter::parse("").unwrap().matches(1));
    }

    #[test]
    fn time_bounds() {
        let t = parse_time("2026-12-01", true).unwrap().unwrap();
        assert_eq!(t.format("%H:%M:%S").to_string(), "23:59:59");
        let t = parse_time("2026-12-01 10:05", false).unwrap().unwrap();
        assert_eq!(t.format("%H:%M:%S").to_string(), "10:05:00");
        assert!(parse_time("01.12.2026", false).is_err());
        assert!(parse_time(" ", false).unwrap().is_none());
    }

    #[test]
    fn filters_combine() {
        let r = sample();
        let q = |f: fn(&mut Query)| {
            let mut q = Query::default();
            f(&mut q);
            query(&r, &q).unwrap()
        };
        assert_eq!(q(|_| {}), vec![0, 1, 2, 3, 4]);
        assert_eq!(q(|q| q.levels = vec![1, 2, 3]), vec![1, 2, 3]);
        assert_eq!(
            q(|q| q.provider = "microsoft-windows".into()),
            vec![1, 2, 3]
        );
        assert_eq!(q(|q| q.event_ids = "41,1033".into()), vec![3, 4]);
        assert_eq!(
            q(|q| {
                q.from = "2026-12-01 10:05".into();
                q.to = "2026-12-01 10:20".into();
            }),
            vec![1, 2, 3]
        );
        assert_eq!(q(|q| q.text = "contoso".into()), vec![4]);
        assert_eq!(
            q(|q| q.text = "SYSTEM".into()).len(),
            5,
            "channel/file match"
        );
    }

    #[test]
    fn sorting() {
        let r = sample();
        let q = Query {
            sort: "level".into(),
            ..Default::default()
        };
        assert_eq!(query(&r, &q).unwrap(), vec![3, 1, 2, 0, 4]);
        let q = Query {
            sort: "event_id".into(),
            desc: true,
            ..Default::default()
        };
        assert_eq!(query(&r, &q).unwrap(), vec![0, 1, 4, 2, 3]);
        let q = Query {
            sort: "time".into(),
            desc: true,
            ..Default::default()
        };
        assert_eq!(query(&r, &q).unwrap(), vec![4, 3, 2, 1, 0]);
        assert!(query(
            &r,
            &Query {
                from: "x".into(),
                ..Default::default()
            }
        )
        .is_err());
    }

    #[test]
    fn counts() {
        let r = sample();
        assert_eq!(level_counts(&r), [0, 1, 1, 1, 2, 0]);
        let p = providers(&r);
        assert_eq!(p.len(), 5);
        assert_eq!(p[0].0, "Microsoft-Windows-AAD");
        assert_eq!(level_name(0), "Information");
        assert_eq!(level_name(1), "Critical");
    }

    #[test]
    fn copy_details_and_tsv() {
        let mut r = rec(
            2,
            "Service Control Manager",
            7000,
            3,
            "param1=ExampleSvc; param2=1069 (x)",
        );
        r.computer = "PC-EXAMPLE-1".into();
        r.keywords = "0x8080000000000000".into();
        let d = details_text(&r, true);
        assert!(d.starts_with("Log Name:      System\nSource:        Service Control Manager\nDate:          2026-12-01 10:03:00.000 UTC\nEvent ID:      7000\nTask Category: None\nLevel:         Error\n"), "{d}");
        assert!(d.contains("User:          N/A\nComputer:      PC-EXAMPLE-1\nDescription:\nparam1=ExampleSvc\nparam2=1069 (x)\n"), "{d}");
        let t = tsv_line(&r, true);
        assert_eq!(t.split('\t').count(), TSV_HEADER.split('\t').count());
        assert!(
            t.starts_with("2026-12-01 10:03:00.000\tError\t7000\t"),
            "{t}"
        );
    }

    /// Copy (also with "reveal"), list and search see the text without secrets;
    /// Mask off brings the text of the record back.
    #[test]
    fn secrets_only_with_mask_off() {
        let v = "Zk7vQ2pLm";
        let mut r = rec(2, "Contoso Service", 7, 0, "logon with <redacted:password>");
        r.original = Some(format!("logon with {v}"));
        for text in [details_text(&r, true), tsv_line(&r, true)] {
            assert!(text.contains("<redacted:password>") && !text.contains(v));
        }
        for text in [details_text(&r, false), tsv_line(&r, false)] {
            assert!(text.contains(v));
        }
        assert!(!serde_json::to_string(&r).unwrap().contains(v));
        let records = [r];
        let found = |unmasked: bool| {
            let q = Query {
                text: v.to_lowercase(),
                unmasked,
                ..Default::default()
            };
            query(&records, &q).unwrap().len()
        };
        assert_eq!((found(false), found(true)), (0, 1));
    }
}
