//! A last look at the finished report: does it contradict itself?
//!
//! [`contradictions`] reads only the [`Report`], as a reader would, and knows
//! nothing of how it was made. A contradiction is a mistake of this program or a
//! package whose times cannot be right; it is listed with the gaps, never hidden.

use crate::assess::{Confidence, Standing};
use crate::model::{Finding, Gap, GapKind, Severity};
use crate::report::Report;
use chrono::{Duration, NaiveDateTime};
use regex::Regex;
use serde_json::Value;
use std::collections::HashSet;
use std::sync::OnceLock;

/// So long after the package was collected an entry may be: the collector
/// writes its own log last, but clocks and the name of a package are not exact.
const AFTER_COLLECTION: i64 = 30;

/// Fields of the report that hold a time and nothing else.
const TIME_FIELDS: &[&str] = &[
    "back",
    "down",
    "end",
    "first",
    "first_run",
    "install_time",
    "last",
    "last_failed",
    "last_found",
    "last_run",
    "last_success",
    "lost",
    "result_run",
    "start",
    "time",
];

/// Something in the report that cannot be true together with the rest of it.
#[derive(Debug, Clone, PartialEq)]
pub struct Contradiction {
    pub what: String,
    /// The first case and how many more there are.
    pub why: String,
}

/// Everything in the report that contradicts the rest of it; empty as it should be.
pub fn contradictions(r: &Report) -> Vec<Contradiction> {
    let mut out = Vec::new();
    let mut add = |what: &str, cases: Vec<String>| {
        let Some(first) = cases.first() else { return };
        out.push(Contradiction {
            what: what.into(),
            why: match cases.len() {
                1 => first.clone(),
                n => format!("{first}; {} more", n - 1),
            },
        });
    };
    add("Numbers that do not match the lists", numbers(r));
    add("The same entry listed twice", repeated(r));
    add("One subject judged differently by two findings", judged(r));
    add("Confirmed without evidence", unproven(r));

    let (mut no_zone, mut late, mut cut) = (Vec::new(), Vec::new(), Vec::new());
    let end = r.summary.last.as_deref().and_then(time);
    sections(r, &mut |section, json| {
        let mut texts = Vec::new();
        collect(json, section, section, &mut texts);
        times(&texts, &end, &mut no_zone, &mut late);
        if r.masked {
            cut.extend(tokens(&texts));
        }
    });
    package_times(r, &end, &mut no_zone, &mut late);
    add("Time without a zone", no_zone);
    add("Entry later than the end of the package", late);
    add("Replaced value that is not complete", cut);
    out
}

/// The same as gaps of the report.
pub fn gaps(r: &Report) -> Vec<Gap> {
    let gap = |c: Contradiction| Gap {
        kind: GapKind::Contradiction,
        sources: Vec::new(),
        what: c.what,
        why: c.why,
        impact: "the report contradicts itself here; check this point in the log".into(),
    };
    contradictions(r).into_iter().map(gap).collect()
}

fn numbers(r: &Report) -> Vec<String> {
    let s = &r.summary;
    // the head counts main findings, the others belong to one of them
    let main = || r.findings.iter().filter(|f| f.belongs_to.is_none());
    let of = |sev: Severity| main().filter(move |f| f.severity == sev);
    let active = |sev| of(sev).filter(|f| f.standing.is_active()).count();
    let failed = || {
        r.flows
            .iter()
            .filter(|f| crate::render::flow_failed(&f.outcome))
    };
    let old = |f: &&crate::model::Flow| f.standing == Some(Standing::Historical);
    let mut out: Vec<String> = [
        ("blockers", s.blockers, of(Severity::Blocker).count()),
        ("warnings", s.warnings, of(Severity::Warning).count()),
        ("context", s.context, of(Severity::Context).count()),
        ("noise", s.noise, of(Severity::Noise).count()),
        (
            "findings that belong to another",
            s.belonging,
            r.findings.len() - main().count(),
        ),
        (
            "active blockers",
            s.active_blockers,
            active(Severity::Blocker),
        ),
        (
            "active warnings",
            s.active_warnings,
            active(Severity::Warning),
        ),
        ("flows", s.flows, r.flows.len()),
        ("failed flows", s.flows_failed, failed().count()),
        (
            "historical failed flows",
            s.flows_failed_historical,
            failed().filter(old).count(),
        ),
    ]
    .into_iter()
    .filter(|(_, head, listed)| head != listed)
    .map(|(what, head, listed)| format!("{what}: {head} in the head, {listed} listed"))
    .collect();
    let groups = crate::action::overview(&r.findings);
    if s.overview != groups {
        let text = crate::action::overview_text;
        out.push(format!(
            "overview: {} in the head, {} listed",
            text(&s.overview),
            text(&groups)
        ));
    }
    for x in &r.remediations {
        let states: usize = x.history.iter().map(|h| h.count).sum();
        if states != x.run_list.len() {
            out.push(format!(
                "{}: {states} runs in its history, {} listed",
                x.label(),
                x.run_list.len()
            ));
        }
    }
    out
}

fn name(f: &Finding) -> String {
    match &f.subject {
        Some(s) => format!("{} ({s})", f.rule_id),
        None => f.rule_id.clone(),
    }
}

fn repeated(r: &Report) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for f in &r.findings {
        // two parts of one rule (open and resolved) rest on other entries
        let events: Vec<usize> = f.evidence.iter().map(|e| e.event).collect();
        if !seen.insert((&f.rule_id, &f.subject, &f.device, f.severity, events)) {
            out.push(format!("finding {}", name(f)));
        }
    }
    // an app is there once for each device
    let one = String::new();
    let ids = (r.flows.iter().map(|f| ("flow", &f.id, &f.device_name)))
        .chain((r.remediations.iter()).map(|x| ("remediation", &x.id, &x.device_name)))
        .chain((r.device.iter()).map(|(k, _)| ("device state", k, &one)));
    let mut seen = HashSet::new();
    for x in ids {
        if !seen.insert(x) {
            out.push(format!("{} {}", x.0, x.1));
        }
    }
    out
}

/// The same entry of the same subject is over for one finding and open for
/// another. Other entries may differ: an app can be installed and still wait
/// for a restart.
fn judged(r: &Report) -> Vec<String> {
    let at = |t: &Option<String>| t.as_deref().and_then(time);
    let mut out = Vec::new();
    for good in &r.findings {
        if good.standing != Standing::Resolved || good.subject.is_none() {
            continue;
        }
        let Some(success) = at(&good.last_success) else {
            continue;
        };
        for open in &r.findings {
            let counts = matches!(open.severity, Severity::Blocker | Severity::Warning)
                && open.standing.is_active();
            if !counts || open.subject != good.subject || open.rule_id == good.rule_id {
                continue;
            }
            // the success itself is evidence, too
            let shared = open.evidence.iter().find(|e| {
                good.evidence.iter().any(|g| g.event == e.event)
                    && at(&e.time).is_some_and(|t| t.before(&success, Duration::zero()))
            });
            if let Some(e) = shared {
                out.push(format!(
                    "{} is {}, but {} calls the same entry ({}) resolved",
                    name(open),
                    open.standing.as_str(),
                    good.rule_id,
                    e.time.as_deref().unwrap_or_default()
                ));
            }
        }
    }
    out
}

/// "Confirmed" means that the entries themselves name the result.
fn unproven(r: &Report) -> Vec<String> {
    let confirmed = |f: &&Finding| f.confidence == Confidence::Confirmed;
    (r.findings.iter().filter(confirmed))
        .filter(|f| {
            f.standing == Standing::Unknown || f.evidence.iter().all(|e| e.text.trim().is_empty())
        })
        .map(name)
        .collect()
}

/// The report as JSON, one part after the other and the flows one by one: a
/// tree of the whole takes several times the room of the report itself. In the
/// order of the report; a new field of the report does not compile without its
/// place here.
fn sections(r: &Report, see: &mut dyn FnMut(&str, &Value)) {
    macro_rules! parts {
        ([$($before:ident)*] $list:ident [$($after:ident)*]) => {
            // the windows are no part of the JSON report
            let Report { windows: _, $($before,)* $list, $($after,)* } = r;
            $(see(stringify!($before), &serde_json::to_value($before).unwrap_or_default());)*
            for x in $list {
                see(stringify!($list), &serde_json::to_value(x).unwrap_or_default());
            }
            $(see(stringify!($after), &serde_json::to_value($after).unwrap_or_default());)*
        };
    }
    parts!(
        [tool version generated_utc inputs masked masking secrets coords summary findings contradictions questions]
        flows
        [clusters gaps areas device installed sources archives timeline timeline_truncated
         key_events key_events_left_out chains unmatched_errors needs_investigation apps os remediations pmpc kbs restarts]
    );
}

/// A text of the report: section, field, value.
type Text<'a> = (&'a str, &'a str, &'a str);

fn collect<'a>(v: &'a Value, section: &'a str, field: &'a str, out: &mut Vec<Text<'a>>) {
    match v {
        Value::String(s) => out.push((section, field, s)),
        Value::Array(l) => l.iter().for_each(|x| collect(x, section, field, out)),
        Value::Object(m) => {
            for (k, x) in m {
                collect(x, section, k, out);
            }
        }
        _ => {}
    }
}

/// What a time is measured in. Times of different kinds cannot be compared.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Zone {
    Utc,
    /// Local time of the device, no source states a zone.
    Local,
    /// The source states no zone, others do.
    Unsure,
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Time {
    at: NaiveDateTime,
    zone: Zone,
}

impl Time {
    /// Earlier than `other` by more than `by`; never where that cannot be told.
    fn before(&self, other: &Time, by: Duration) -> bool {
        self.zone == other.zone && self.zone != Zone::Unsure && other.at - self.at > by
    }
}

/// A time as the report writes it, see [`crate::model::Event::time_text`]. None
/// if it does not name its zone.
fn time(s: &str) -> Option<Time> {
    let at = NaiveDateTime::parse_from_str(s.get(..19)?, "%Y-%m-%d %H:%M:%S").ok()?;
    let (zone, offset) = match s.get(19..)? {
        " UTC" => (Zone::Utc, 0),
        " local" => (Zone::Local, 0),
        " ?" => (Zone::Unsure, 0),
        z => (Zone::Utc, offset(z.strip_prefix(" UTC")?)?),
    };
    Some(Time {
        at: at - Duration::minutes(offset),
        zone,
    })
}

/// "+01:00" in minutes.
fn offset(s: &str) -> Option<i64> {
    let (h, m) = s.get(1..)?.split_once(':')?;
    let minutes = h.parse::<i64>().ok()? * 60 + m.parse::<i64>().ok()?;
    match s.get(..1)? {
        "+" => Some(minutes),
        "-" => Some(-minutes),
        _ => None,
    }
}

/// Times without a zone, and times after the end of the package.
fn times(texts: &[Text], end: &Option<Time>, no_zone: &mut Vec<String>, late: &mut Vec<String>) {
    for &(section, field, text) in texts {
        // the coordinates name the zone in their label, the sources have ISO
        // times ("…T…Z"), the KB list is rows without field names
        let is_time = match section {
            "coords" | "sources" => false,
            "kbs" => text.len() < 32 && time(text).is_some(),
            _ => TIME_FIELDS.contains(&field),
        };
        if !is_time || text.is_empty() {
            continue;
        }
        match (time(text), end) {
            (None, _) => no_zone.push(format!("{section}: {text}")),
            (Some(t), Some(end)) if end.before(&t, Duration::zero()) => {
                late.push(format!("{section}: {text}"));
            }
            _ => {}
        }
    }
}

/// The same for the first and last entry and the time of the collection.
fn package_times(
    r: &Report,
    end: &Option<Time>,
    no_zone: &mut Vec<String>,
    late: &mut Vec<String>,
) {
    let coord = |key: &str| r.coords.iter().find(|c| c.key == key);
    for c in ["first", "last", "collected"].into_iter().filter_map(coord) {
        if !c.label.ends_with("(UTC)") && !c.label.ends_with("(local time)") {
            no_zone.push(format!("{}: {}", c.label, c.value));
        }
    }
    let collected = coord("collected").and_then(|c| time(&format!("{} UTC", c.value)));
    if let (Some(collected), Some(end)) = (collected, end) {
        if collected.before(end, Duration::minutes(AFTER_COLLECTION)) {
            late.push(format!(
                "last entry {}, but the package was collected at {} UTC",
                r.summary.last.as_deref().unwrap_or_default(),
                collected.at
            ));
        }
    }
}

/// Tokens of the masking that were cut (`<redacted:passw`, `<user-`): a reader
/// cannot tell that a value was replaced there. The kinds are those of
/// `secrets::IDENTITY_KINDS`.
fn tokens(texts: &[Text]) -> Vec<String> {
    static R: OnceLock<Regex> = OnceLock::new();
    // Always valid: a constant pattern, used by the tests below.
    let cut = R.get_or_init(|| {
        Regex::new(concat!(
            r"<redacted(?:$|:[a-z-]*(?:$|[^a-z>-]))",
            r"|<(?:account|domain|host|id|name|org|serial|share|sid|tenant|upn|user)-(?:\d{0,6}|x[0-9a-f]{0,4})(?: …)?$"
        ))
        .unwrap()
    });
    texts
        .iter()
        .filter_map(|(section, field, text)| {
            let m = cut.find(text)?;
            Some(format!("{section}, {field}: {}", m.as_str().trim_end()))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::{self, Options};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The report of the synthetic sample.
    fn sample(masked: bool) -> Report {
        // tests run side by side: a folder of its own for each call
        static CALL: AtomicUsize = AtomicUsize::new(0);
        let call = CALL.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("norn-check-{}-{call}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("sample.zip");
        crate::sample::generate(&p, 2).unwrap();
        let a = analyze::run(&Options {
            inputs: vec![p],
            ..Default::default()
        })
        .unwrap();
        let r = crate::report::build(&a, masked);
        drop(a);
        std::fs::remove_dir_all(&dir).ok();
        r
    }

    fn found(r: &Report) -> Vec<String> {
        contradictions(r).into_iter().map(|c| c.what).collect()
    }

    #[test]
    fn a_sound_report_has_no_contradiction() {
        for masked in [true, false] {
            let r = sample(masked);
            assert!(!r.findings.is_empty() && !r.flows.is_empty());
            assert_eq!(contradictions(&r), []);
            assert!(r.gaps.iter().all(|g| g.kind != GapKind::Contradiction));
        }
    }

    /// Part by part the check sees the same texts in the same order as in the
    /// whole report, and every field of it.
    #[test]
    fn the_parts_are_the_whole_report() {
        let r = sample(true);
        let whole = serde_json::to_value(&r).unwrap();
        let mut want = Vec::new();
        for (k, v) in whole.as_object().unwrap() {
            collect(v, k, k, &mut want);
        }
        let (mut names, mut found) = (Vec::new(), Vec::new());
        sections(&r, &mut |section, json| {
            names.push(section.to_string());
            let mut texts = Vec::new();
            collect(json, section, section, &mut texts);
            found.extend(
                texts
                    .iter()
                    .map(|t| (t.0.to_string(), t.1.to_string(), t.2.to_string())),
            );
        });
        names.dedup();
        let keys: Vec<_> = whole.as_object().unwrap().keys().cloned().collect();
        assert_eq!(names, keys);
        assert!(want.len() > 1000);
        let found: Vec<Text> = (found.iter()).map(|t| (&*t.0, &*t.1, &*t.2)).collect();
        assert!(want == found);
    }

    /// Each kind of contradiction is found, and nothing else with it.
    #[test]
    fn every_contradiction_is_found() {
        type Break = fn(&mut Report);
        let cases: [(&str, Break); 14] = [
            ("Numbers that do not match the lists", |r| {
                r.summary.overview.pop();
            }),
            ("Numbers that do not match the lists", |r| {
                r.summary.warnings += 1
            }),
            ("Numbers that do not match the lists", |r| {
                r.summary.flows_failed += 1
            }),
            ("Numbers that do not match the lists", |r| {
                r.remediations = vec![crate::remediations::Remediation {
                    history: vec![crate::remediations::StateCount {
                        count: 2,
                        ..Default::default()
                    }],
                    ..Default::default()
                }]
            }),
            ("The same entry listed twice", |r| {
                let f = r.findings[0].clone();
                r.summary.noise += usize::from(f.severity == Severity::Noise);
                r.summary.context += usize::from(f.severity == Severity::Context);
                r.summary.warnings += usize::from(f.severity == Severity::Warning);
                r.summary.blockers += usize::from(f.severity == Severity::Blocker);
                let active = usize::from(f.standing.is_active());
                r.summary.active_warnings += active * usize::from(f.severity == Severity::Warning);
                r.summary.active_blockers += active * usize::from(f.severity == Severity::Blocker);
                r.findings.push(f);
                r.summary.overview = crate::action::overview(&r.findings);
            }),
            ("The same entry listed twice", |r| {
                r.device = vec![("a".into(), "1".into()), ("a".into(), "2".into())]
            }),
            ("Confirmed without evidence", |r| {
                r.findings[0].confidence = Confidence::Confirmed;
                r.findings[0].evidence.clear();
            }),
            ("Time without a zone", |r| {
                r.timeline[0].time = Some("2026-12-01 10:00:00".into())
            }),
            ("Time without a zone", |r| {
                for c in r.coords.iter_mut().filter(|c| c.key == "last") {
                    c.label = "Last event".into();
                }
            }),
            ("Entry later than the end of the package", |r| {
                r.summary.last = Some("2198-01-01 12:00:00 UTC".into());
                r.timeline[0].time = Some("2198-01-01 13:00:01 UTC+01:00".into());
            }),
            ("Entry later than the end of the package", |r| {
                r.summary.last = Some("2198-01-01 12:31:00 UTC+01:00".into());
                r.coords.push(crate::coords::Coord {
                    key: "collected".into(),
                    label: "Collected (UTC)".into(),
                    value: "2198-01-01 11:00:00".into(),
                    source: String::new(),
                });
            }),
            ("Replaced value that is not complete", |r| {
                r.timeline[0].text = "PWD=<redacted:passw".into()
            }),
            ("Replaced value that is not complete", |r| {
                r.timeline[0].text = "for <user-1 …".into()
            }),
            ("Replaced value that is not complete", |r| {
                r.timeline[0].text = "a <redacted:tok b".into()
            }),
        ];
        let whole = sample(true);
        for (n, (want, change)) in cases.into_iter().enumerate() {
            let mut r = whole.clone();
            change(&mut r);
            assert_eq!(found(&r), [want], "case {n}: {:?}", contradictions(&r));
            let g = gaps(&r);
            assert_eq!(
                (g[0].kind, g[0].what.as_str()),
                (GapKind::Contradiction, want)
            );
        }
    }

    /// A finding that belongs to another one is not in the numbers of the head
    /// (#118); its own number is checked as well.
    #[test]
    fn a_part_of_a_finding_is_not_counted_again() {
        let mut r = sample(true);
        let (main, mut part) = (r.findings[0].clone(), r.findings[0].clone());
        part.rule_id = "PART".into();
        part.belongs_to = Some(crate::model::BelongsTo {
            finding: 0,
            rule_id: main.rule_id,
        });
        r.findings[0].parts = vec![r.findings.len()];
        r.findings.push(part);
        assert_eq!(found(&r), ["Numbers that do not match the lists"]);
        r.summary.belonging += 1;
        assert_eq!(contradictions(&r), []);
    }

    /// Complete tokens, tags and signs that only look like one are none.
    #[test]
    fn whole_tokens_are_no_contradiction() {
        let mut r = sample(true);
        for text in [
            "<redacted:password>",
            "<redacted:url-password>@<host-1>",
            "<user-3>, <host-x01af>",
            "a <b",
            "<user-name>x",
            "<id",
            "<redacted>, <redacted value>",
        ] {
            r.timeline[0].text = text.into();
            assert_eq!(contradictions(&r), [], "{text}");
        }
    }

    fn f_event(f: &Finding) -> usize {
        f.evidence[0].event
    }

    #[test]
    fn one_subject_is_judged_once() {
        let mut r = sample(true);
        let mut f = r.findings[0].clone();
        f.evidence.truncate(1);
        f.subject = Some("App (11111111-aaaa-4bbb-8ccc-000000000001)".into());
        let mut good = f.clone();
        (good.rule_id, good.severity) = ("A".into(), Severity::Context);
        good.standing = Standing::Resolved;
        good.last_success = Some("2026-12-10 12:00:00 UTC+01:00".into());
        let mut open = f;
        (open.rule_id, open.severity) = ("B".into(), Severity::Warning);
        open.standing = Standing::Active;
        let same = f_event(&good);
        // the shared entry, its time, contradiction
        for (event, time, wrong) in [
            (same, "2026-12-10 10:59:00 UTC", true),
            // the success, a failure after it
            (same, "2026-12-10 11:00:00 UTC", false),
            (same, "2026-12-10 11:01:00 UTC", false),
            // cannot be compared
            (same, "2026-12-10 09:00:00 ?", false),
            // another entry of the subject
            (same + 1, "2026-12-10 10:59:00 UTC", false),
        ] {
            (open.evidence[0].event, open.evidence[0].time) = (event, Some(time.into()));
            r.findings = vec![good.clone(), open.clone()];
            assert_eq!(!judged(&r).is_empty(), wrong, "{event} {time}");
        }
        // another subject, or the open part of the same rule
        open.evidence[0].event = same;
        for (rule, subject) in [("B", Some("other")), ("A", good.subject.as_deref())] {
            let mut open = open.clone();
            (open.rule_id, open.subject) = (rule.into(), subject.map(String::from));
            r.findings = vec![good.clone(), open];
            assert_eq!(judged(&r), Vec::<String>::new());
        }
    }

    #[test]
    fn times_are_compared_in_utc() {
        let at = |s: &str| time(s).unwrap();
        let later = |a: &str, b: &str| at(a).before(&at(b), Duration::zero());
        assert!(later(
            "2026-12-10 12:00:00 UTC+01:00",
            "2026-12-10 11:00:01 UTC"
        ));
        assert!(!later(
            "2026-12-10 12:00:00 UTC-05:30",
            "2026-12-10 17:29:00 UTC"
        ));
        assert!(!later(
            "2026-12-10 12:00:00 local",
            "2026-12-11 12:00:00 UTC"
        ));
        for s in ["", "2026-12-10 12:00:00", "2026-12-10 12:00:00 CET", "ä"] {
            assert_eq!(time(s), None, "{s}");
        }
    }
}
