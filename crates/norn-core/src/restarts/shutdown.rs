//! Starts of Windows and the shutdowns before them, from the System event log.
//!
//! A shutdown is a span of time only where the log has both ends of it: Windows
//! wrote that it goes down (Kernel-Power 109, event log service 6006,
//! Kernel-General 13) and later that it started (Kernel-General 12). After a crash
//! (6008, 41), with fast startup or hibernation (no 12) and where the log is cut
//! off there is none, and nothing is made up.

use crate::analyze::Hit;
use crate::assess::{push_note, Standing};
use crate::model::{Event, Severity, TzBasis};
use crate::rules::Rule;
use chrono::{DateTime, Duration, Utc};
use std::collections::BTreeMap;

/// The request (User32 1074) is the begin of a shutdown if the shutdown follows
/// within this time. `shutdown /t` announces it long before.
const REQUEST_MINUTES: i64 = 5;
/// An older request is named, but it is not known to be the one: updates that are
/// configured on the way down take their time, and a request can be called off.
const LATE_MINUTES: i64 = 120;
/// The entries of one shutdown are at most so far apart.
const DOWN_MINUTES: i64 = 30;
/// The entries of one start are at most so far apart.
const START_MINUTES: i64 = 10;

/// A clean shutdown up to the next start.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Shutdown {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
}

/// A start of Windows.
#[derive(Debug, Clone, PartialEq)]
pub struct Start {
    pub event: usize,
    pub at: DateTime<Utc>,
    /// Windows says that it was not shut down cleanly before.
    pub unexpected: bool,
    pub shutdown: Option<Shutdown>,
    /// The entry that asked for the shutdown.
    pub request: Option<usize>,
    /// The last request before the shutdown, too old to be known as the one.
    pub older_request: Option<usize>,
    /// The entry the shutdown begins with.
    pub begin: Option<usize>,
}

#[derive(Clone, Copy, PartialEq)]
enum Mark {
    Request,
    Down,
    Start,
    /// It started, and the shutdown before was no clean one.
    Crash,
}

fn mark(e: &Event) -> Option<Mark> {
    if !e.source.starts_with("evtx:") {
        return None;
    }
    let is = |provider: &str| e.component.contains(provider);
    match e.thread.as_str() {
        "1074" if is("User32") => Some(Mark::Request),
        "109" if is("Kernel-Power") => Some(Mark::Down),
        "13" if is("Kernel-General") => Some(Mark::Down),
        "6006" if is("EventLog") => Some(Mark::Down),
        "12" if is("Kernel-General") => Some(Mark::Start),
        "6005" if is("EventLog") => Some(Mark::Start),
        "41" if is("Kernel-Power") => Some(Mark::Crash),
        "6008" if is("EventLog") => Some(Mark::Crash),
        _ => None,
    }
}

/// The starts in the order of time.
pub fn starts(events: &[Event]) -> Vec<Start> {
    starts_on(events, None)
}

/// Those of one device, or of all of them.
pub fn starts_on(events: &[Event], device: Option<u32>) -> Vec<Start> {
    let mut marks: Vec<(DateTime<Utc>, usize, Mark)> = (events.iter())
        .filter(|e| device.is_none_or(|d| d == e.device))
        .filter_map(|e| Some((e.utc?, e.idx, mark(e)?)))
        .collect();
    marks.sort_by_key(|m| (m.0, m.1));
    let mut out: Vec<Start> = Vec::new();
    let mut request: Option<(DateTime<Utc>, usize)> = None;
    // the shutdown Windows is in, and its last entry
    struct Down {
        from: DateTime<Utc>,
        last: DateTime<Utc>,
        request: Option<usize>,
        older: Option<usize>,
        first: usize,
    }
    let mut down: Option<Down> = None;
    // the last start has its Kernel-General 12
    let mut kernel = false;
    for (t, event, mark) in marks {
        match mark {
            Mark::Request => {
                // still running: what looked like a shutdown was none
                down = None;
                request = Some((t, event));
            }
            Mark::Down => match &mut down {
                Some(d) if t - d.last <= Duration::minutes(DOWN_MINUTES) => d.last = t,
                _ => {
                    let within = |m| request.filter(|r| t - r.0 <= Duration::minutes(m));
                    let asked = within(REQUEST_MINUTES);
                    let older = within(LATE_MINUTES).filter(|_| asked.is_none());
                    let (from, first) = asked.unwrap_or((t, event));
                    down = Some(Down {
                        from,
                        last: t,
                        request: asked.map(|r| r.1),
                        older: older.map(|r| r.1),
                        first,
                    });
                    request = None;
                }
            },
            Mark::Start | Mark::Crash => {
                let twelve = events[event].thread == "12";
                let went_down = down.take();
                let same = out.last().is_some_and(|s| {
                    t - s.at <= Duration::minutes(START_MINUTES)
                        && went_down.is_none()
                        && !(twelve && kernel)
                });
                if !same {
                    // only the kernel itself tells when Windows was there again
                    let whole = went_down.filter(|_| twelve);
                    out.push(Start {
                        event,
                        at: t,
                        unexpected: false,
                        shutdown: whole.as_ref().map(|d| Shutdown {
                            from: d.from,
                            to: t,
                        }),
                        request: whole.as_ref().and_then(|d| d.request),
                        older_request: whole.as_ref().and_then(|d| d.older),
                        begin: whole.map(|d| d.first),
                    });
                    kernel = false;
                    request = None;
                }
                kernel |= twelve;
                if let (Mark::Crash, Some(s)) = (mark, out.last_mut()) {
                    s.unexpected = true;
                    (s.shutdown, s.request, s.begin) = (None, None, None);
                    s.older_request = None;
                }
            }
        }
    }
    out
}

/// The shutdown a line falls into. A time without a zone can be hours off and is
/// in none.
fn within(down: &[Shutdown], e: &Event) -> Option<Shutdown> {
    let t = e.utc.filter(|_| e.tz != TzBasis::Unknown)?;
    let i = down.partition_point(|d| d.from <= t).checked_sub(1)?;
    Some(down[i]).filter(|d| t < d.to)
}

/// Whether a shutdown can be the reason for what a rule reports: network errors
/// and failed installations. The restart itself and hits put together by a
/// detector are not asked.
fn concerned(r: &Rule) -> bool {
    let d = &r.def;
    let app = d.resolved_by.as_ref().is_some_and(|x| x.app);
    (d.network || d.installation.is_some() || app) && !d.restart && !r.is_detector()
}

/// Say which lines of the hits fall into a shutdown. That changes neither the
/// severity nor the state: a failure is over only when a later success of the
/// same thing says so (`resolved_by`), whatever Windows did at that moment.
/// `at`: a time as the report shows it for a line.
/// `down`: the shutdowns of each device.
pub fn note(
    rules: &[Rule],
    events: &[Event],
    down: &BTreeMap<u32, &[Shutdown]>,
    at: &dyn Fn(DateTime<Utc>, &Event) -> String,
    hits: &mut [Hit],
) {
    if down.values().all(|d| d.is_empty()) {
        return;
    }
    for h in hits.iter_mut() {
        if !concerned(&rules[h.rule]) || h.severity(rules) == Severity::Noise {
            continue;
        }
        let found = h.events.iter().filter_map(|&i| {
            let e = &events[i];
            Some((within(down.get(&e.device)?, e)?, e))
        });
        let found: Vec<(Shutdown, &Event)> = found.collect();
        let Some((d, e)) = found.last() else { continue };
        h.during_shutdown = found.len();
        let which = match (found.len(), h.events.len()) {
            (1, 1) => "It happened".to_string(),
            (n, all) if n == all => format!("All {n} entries were written"),
            (n, all) => format!("{n} of {all} entries were written"),
        };
        let mut text = format!(
            "{which} during a shutdown of Windows ({}{} to {}).",
            if found.len() > 1 { "the last: " } else { "" },
            at(d.from, e),
            at(d.to, e)
        );
        if h.standing != Standing::Resolved {
            text.push_str(" The shutdown may be the reason, nothing here proves it.");
        }
        push_note(h, &text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::judged;
    use crate::parse::cmtrace;

    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const OTHER: &str = "11111111-aaaa-4bbb-8ccc-000000000002";
    const TIMEOUT: &str = "DOWNLOAD-TIMEOUT";
    const CODE: &str = "WIN32-EXIT-1603";

    /// "16 10:00:00": day and time in December 2026, UTC.
    fn time(s: &str) -> DateTime<Utc> {
        let t = format!("2026-12-{s}");
        let t = chrono::NaiveDateTime::parse_from_str(&t, "%Y-%m-%d %H:%M:%S");
        t.unwrap().and_utc()
    }
    fn system(id: &str, at: &str) -> Vec<Event> {
        let provider = match id {
            "12" | "13" => "Microsoft-Windows-Kernel-General",
            "41" | "109" | "42" => "Microsoft-Windows-Kernel-Power",
            "1074" => "User32",
            _ => "EventLog",
        };
        let mut e = Event::new("evtx:system", "System.evtx", 1, format!("[EventID {id}] x"));
        e.component = provider.into();
        e.thread = id.into();
        e.utc = Some(time(at));
        e.local = e.utc.map(|t| t.naive_utc());
        (e.offset_min, e.tz) = (Some(0), TzBasis::Explicit);
        vec![e]
    }
    fn restart(day: u32, hour: u32) -> Vec<Event> {
        let at = |id: &str, t: &str| system(id, &format!("{day} {hour:02}:{t}"));
        [
            at("1074", "00:00"),
            at("6006", "00:10"),
            at("109", "00:20"),
            at("13", "00:22"),
            at("12", "02:00"),
            at("6005", "02:20"),
        ]
        .concat()
    }
    fn numbered(parts: &[Vec<Event>]) -> Vec<Event> {
        let mut events = parts.concat();
        events.sort_by_key(|e| e.utc);
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        events
    }
    /// The spans as "from-to", without the day.
    fn spans(parts: &[Vec<Event>]) -> Vec<String> {
        let down = starts(&numbered(parts));
        let down = down.iter().filter_map(|s| s.shutdown);
        down.map(|d| format!("{}-{}", d.from.format("%H:%M:%S"), d.to.format("%H:%M:%S")))
            .collect()
    }

    #[test]
    fn a_shutdown_goes_from_the_request_to_the_start() {
        assert_eq!(spans(&[restart(16, 10)]), ["10:00:00-10:02:00"]);
        // two in a row are two
        let two = [restart(16, 10), restart(16, 10 + 1)];
        assert_eq!(spans(&two), ["10:00:00-10:02:00", "11:00:00-11:02:00"]);
        let quick = [
            restart(16, 10),
            system("109", "16 10:04:00"),
            system("12", "16 10:05:00"),
        ];
        assert_eq!(spans(&quick), ["10:00:00-10:02:00", "10:04:00-10:05:00"]);
        // a shutdown between two starts makes them two, also without the entry of
        // the kernel for the second
        let quick = [
            restart(16, 10),
            system("109", "16 10:04:00"),
            system("6005", "16 10:05:00"),
        ];
        assert_eq!(starts(&numbered(&quick)).len(), 2);
        // announced an hour before: the device was still in use
        let l = [
            system("1074", "16 09:00:00"),
            system("13", "16 10:00:00"),
            system("12", "16 10:01:00"),
        ];
        assert_eq!(spans(&l), ["10:00:00-10:01:00"]);
        // an entry like one of a shutdown, and Windows still ran: the request counts
        let l = [
            system("109", "16 09:50:00"),
            system("1074", "16 10:00:00"),
            system("13", "16 10:00:20"),
            system("12", "16 10:01:00"),
        ];
        assert_eq!(spans(&l), ["10:00:00-10:01:00"]);
        // off for the night
        let l = [system("13", "16 18:00:00"), system("12", "17 07:00:00")];
        assert_eq!(spans(&l), ["18:00:00-07:00:00"]);
    }

    #[test]
    fn without_both_ends_there_is_no_shutdown() {
        let none: [&[(&str, &str)]; 9] = [
            // asked for, and nothing more: fast startup, or called off
            &[("1074", "16 10:00:00")],
            &[("1074", "16 10:00:00"), ("12", "17 10:00:00")],
            // the log ends, or begins, in the middle
            &[("1074", "16 10:00:00"), ("109", "16 10:00:20")],
            &[("12", "16 10:02:00"), ("6005", "16 10:02:20")],
            // a crash on the way down, seen by either entry
            &[
                ("1074", "16 10:00:00"),
                ("6006", "16 10:00:10"),
                ("12", "16 10:02:00"),
                ("41", "16 10:02:05"),
            ],
            &[
                ("109", "16 10:00:00"),
                ("12", "16 10:02:00"),
                ("6005", "16 10:02:20"),
                ("6008", "16 10:02:20"),
            ],
            &[("109", "16 10:00:00"), ("41", "16 10:02:05")],
            // the start of the kernel is missing
            &[("109", "16 10:00:00"), ("6005", "16 10:02:20")],
            // sleep is no shutdown
            &[("42", "16 10:00:00"), ("12", "16 12:00:00")],
        ];
        for l in none {
            let parts: Vec<_> = l.iter().map(|(id, at)| system(id, at)).collect();
            assert_eq!(spans(&parts), Vec::<String>::new(), "{l:?}");
        }
        // hibernation that began like a shutdown, a day of work, then a restart
        let l = [system("109", "15 18:00:00"), restart(16, 10)];
        assert_eq!(spans(&l), ["10:00:00-10:02:00"]);
        let l = [
            system("109", "15 18:00:00"),
            system("13", "16 10:00:00"),
            system("12", "16 10:01:00"),
        ];
        assert_eq!(spans(&l), ["10:00:00-10:01:00"]);
    }

    fn log(lines: &[(&str, String)]) -> Vec<Event> {
        let text: String = (lines.iter())
            .map(|(at, m)| {
                let (day, t) = at.split_once(' ').unwrap();
                format!("<![LOG[{m}]LOG]!><time=\"{t}.0000000+000\" date=\"12-{day}-2026\" component=\"AppWorkload\" context=\"\" type=\"3\" thread=\"5\" file=\"\">\n")
            })
            .collect();
        cmtrace::parse(&text, "appworkload", "AppWorkload.log", false)
    }
    /// An installation that ends at `at` with `code`, in the session of `user`
    /// (0: for the device).
    fn install(app: &str, user: u32, at: &str, code: u32) -> Vec<Event> {
        let (result, found) = match code {
            0 => ("Success", "Detected"),
            _ => ("Failed", "NotDetected"),
        };
        let account = if user > 0 { "user" } else { "machine" };
        let mut l = Vec::new();
        if user > 0 {
            l.push((at, format!("[Win32App] ..................... Processing user session {user}, userId: 22222222-aaaa-4bbb-8ccc-{user:012}, userSID:  ..................... ")));
        }
        l.push((at, format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {app} and version: 1.")));
        l.push((
            at,
            format!("[Win32App] Launch Win32AppInstaller in {account} session"),
        ));
        l.push((at, format!("[Win32App] lpExitCode {code}")));
        l.push((at, format!("[Win32App] lpExitCode is defined as {result}")));
        l.push((at, format!("[Win32App][DetectionActionHandler] Detection for policy with id: {app} resulted in action status: Success and detection state: {found}.")));
        if user > 0 {
            l.push((
                at,
                "[Win32App] ..................... Completed user session".into(),
            ));
        }
        log(&l)
    }
    /// Severity, state, need, lines in a shutdown and note of each hit of a rule.
    type Row = (Severity, Standing, crate::action::Need, usize, String);
    fn of(rule: &str, parts: &[Vec<Event>]) -> Vec<Row> {
        let (rules, _, hits) = judged(parts.concat(), None);
        (hits.iter())
            .filter(|h| rules[h.rule].def.id == rule)
            .map(|h| {
                let need = h.rating.as_ref().unwrap().need;
                let severity = h.severity(&rules);
                (
                    severity,
                    h.standing,
                    need,
                    h.during_shutdown,
                    h.note.clone(),
                )
            })
            .collect()
    }
    /// The one hit of the failed installation is still a blocker to look at.
    fn open(parts: &[Vec<Event>], during: usize) {
        let rows = of(CODE, parts);
        let open: Vec<_> = (rows.iter())
            .filter(|r| r.1 != Standing::Resolved)
            .collect();
        assert_eq!(open.len(), 1, "{rows:?}");
        let (severity, standing, need, n, note) = open[0];
        assert_eq!(
            (*severity, *standing, *n),
            (Severity::Blocker, Standing::Active, during)
        );
        assert_ne!(*need, crate::action::Need::No);
        assert_eq!(note.contains("during a shutdown"), during > 0, "{note}");
        assert_eq!(note.contains("nothing here proves it"), during > 0);
    }

    #[test]
    fn a_failure_in_a_shutdown_stays_open_without_a_success() {
        let fail = install(APP, 0, "16 10:00:15", 1603);
        open(&[restart(16, 10), fail.clone()], 1);
        // what proves nothing: another app, another user, a success before it
        let ok = install(OTHER, 0, "16 11:00:00", 0);
        open(&[restart(16, 10), fail.clone(), ok], 1);
        let ok = install(APP, 0, "16 09:00:00", 0);
        open(&[restart(16, 10), fail, ok], 1);
        let fail = install(APP, 1, "16 10:00:15", 1603);
        let ok = install(APP, 2, "16 11:00:00", 0);
        open(&[restart(16, 10), fail.clone(), ok], 1);
        // the same user: over, and the shutdown is still named
        let ok = install(APP, 1, "16 11:00:00", 0);
        let other = install(APP, 2, "16 11:30:00", 0);
        let rows = of(CODE, &[restart(16, 10), fail, ok, other]);
        assert_eq!(rows.len(), 1);
        let (severity, standing, need, n, note) = &rows[0];
        assert_eq!(
            (*severity, *standing, *n),
            (Severity::Context, Standing::Resolved, 1)
        );
        assert_eq!(*need, crate::action::Need::No);
        assert!(note.contains("during a shutdown"), "{note}");
        assert!(!note.contains("nothing here proves"), "{note}");
    }

    #[test]
    fn a_failure_close_to_a_shutdown_is_not_in_it() {
        for at in ["16 09:59:59", "16 10:02:00", "16 10:02:30"] {
            open(&[restart(16, 10), install(APP, 0, at, 1603)], 0);
        }
        for at in ["16 10:00:00", "16 10:01:59"] {
            open(&[restart(16, 10), install(APP, 0, at, 1603)], 1);
        }
        // between two restarts, and in the second one
        let two = |at: &str| {
            let fail = install(APP, 0, at, 1603);
            [restart(16, 10), restart(16, 11), fail]
        };
        open(&two("16 10:30:00"), 0);
        open(&two("16 11:01:00"), 1);
        // no System log, and one without an end
        let fail = install(APP, 0, "16 10:00:15", 1603);
        open(std::slice::from_ref(&fail), 0);
        let mut crash = restart(16, 10);
        crash.extend(system("41", "16 10:02:05"));
        open(&[crash, fail], 0);
    }

    #[test]
    fn network_errors_name_the_shutdown_and_count_its_lines() {
        let line = |at: &str| {
            log(&[(
                at,
                "[Win32App DO] DO download timed out, error 0x800705b4".into(),
            )])
        };
        let l = [restart(16, 10), line("16 10:00:15"), line("16 12:00:00")];
        let rows = of(TIMEOUT, &l);
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!((rows[0].0, rows[0].3), (Severity::Warning, 1));
        let want = "1 of 2 entries were written during a shutdown of Windows (2026-12-16 10:00:00";
        assert!(rows[0].4.contains(want), "{}", rows[0].4);
    }

    #[test]
    fn a_time_without_a_zone_is_in_no_shutdown() {
        let down = [Shutdown {
            from: time("16 10:00:00"),
            to: time("16 10:02:00"),
        }];
        let mut e = system("7036", "16 10:01:00").remove(0);
        assert_eq!(within(&down, &e), Some(down[0]));
        e.tz = TzBasis::Unknown;
        assert_eq!(within(&down, &e), None);
    }

    /// Ten times the restarts and lines must not take a hundred times as long.
    #[test]
    #[ignore = "a measurement, run by hand"]
    fn time_for_many_restarts_and_hits() {
        for n in [20_000i64, 200_000] {
            let from = time("01 00:00:00");
            let mut events = Vec::new();
            for i in 0..n {
                let t = from + Duration::minutes(20 * i);
                for (id, s) in [("109", 0), ("12", 60), ("7", 30), ("7", 90)] {
                    let mut e = system(id, "01 00:00:00").remove(0);
                    (e.idx, e.utc) = (events.len(), Some(t + Duration::seconds(s)));
                    events.push(e);
                }
            }
            let rules = crate::rules::load(None).unwrap();
            let rule = rules.iter().position(|r| r.def.id == CODE).unwrap();
            let lines = events.iter().filter(|e| e.thread == "7").map(|e| e.idx);
            let mut hits: Vec<Hit> = lines.map(|i| Hit::new(rule, None, vec![i], 1)).collect();
            let began = std::time::Instant::now();
            let down: Vec<_> = (starts(&events).iter())
                .filter_map(|s| s.shutdown)
                .collect();
            note(
                &rules,
                &events,
                &BTreeMap::from([(0, &down[..])]),
                &|t, _| t.to_string(),
                &mut hits,
            );
            let ms = began.elapsed().as_millis();
            let found = hits.iter().filter(|h| h.during_shutdown > 0).count();
            println!(
                "{n} restarts, {} hits, {found} in a shutdown: {ms} ms",
                hits.len()
            );
            assert_eq!(found, n as usize);
        }
    }
}
