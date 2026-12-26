//! Installations that ended with 3010 (restart required) without a restart after
//! it. The agent, the deployment toolkit and the Windows Installer each write the
//! code into a log of their own: that is one installation and one hit, with the
//! lines of every log as evidence. Two lines are put together only where they are
//! in the same attempt of an app, in the same run of the toolkit, or where the
//! toolkit names the log of the installer. The time alone joins nothing.

use crate::analyze::Hit;
use crate::assess::Boots;
use crate::certainty::ZONE_SPAN_HOURS;
use crate::flows;
use crate::installs::{self, Attempts};
use crate::model::{Event, Flow, TzBasis};
use crate::parse::msidate;
use crate::rules::Rule;
use chrono::Duration;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// Detector of the rule.
const DETECTOR: &str = "soft_reboot_without_reboot";

/// The installation a line belongs to.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Of {
    /// App and number of the attempt.
    Attempt(String, usize),
    /// First line of a run of the toolkit.
    Run(usize),
    /// A log of the toolkit without the start of the run: file, process.
    Toolkit(String, String),
    /// A log of the Windows Installer and which installation in it.
    Installer(String, usize),
    /// Nothing but the line itself.
    Line(usize),
}

pub(crate) fn toolkit_line(e: &Event) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    // Always valid: a constant pattern, used by the tests below.
    let re = R.get_or_init(|| Regex::new(r"(?i)\bexit code \[3010\]").unwrap());
    e.source == "psadt" && e.message.contains("3010") && re.is_match(&e.message)
}

pub(crate) fn installer_line(e: &Event) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    // Always valid: a constant pattern, used by the tests below.
    let re = R.get_or_init(|| {
        Regex::new(r"MainEngineThread is returning 3010\b|(?i:success or error status: 3010\b)")
            .unwrap()
    });
    e.source == "msi" && e.message.contains("3010") && re.is_match(&e.message)
}

/// Runs of the toolkit per log and process: first and last line, in order.
type Runs<'a> = HashMap<flows::Process<'a>, Vec<(usize, usize)>>;

fn runs(events: &[Event]) -> Runs<'_> {
    let mut out: Runs = HashMap::new();
    for (end, start) in flows::package_starts(events) {
        let e = &events[end];
        out.entry(flows::process(e)).or_default().push((start, end));
    }
    for list in out.values_mut() {
        list.sort_unstable();
    }
    out
}

/// The run a line of the toolkit is in.
fn run_of(runs: &Runs, e: &Event) -> Option<(usize, usize)> {
    let list = runs.get(&flows::process(e))?;
    let at = list.partition_point(|r| r.0 <= e.idx).checked_sub(1)?;
    Some(list[at]).filter(|r| e.idx <= r.1)
}

/// Per line of an installer log with the code: which installation of its file it
/// is in, and the first and last line of that one.
fn installations(
    events: &[Event],
    files: &BTreeSet<&str>,
) -> HashMap<usize, (usize, usize, usize)> {
    let mut by_file: BTreeMap<(u32, &str), Vec<usize>> = BTreeMap::new();
    for e in events.iter().filter(|e| e.source == "msi") {
        if files.contains(e.file.as_str()) {
            let file = (e.device, e.file.as_str());
            by_file.entry(file).or_default().push(e.idx);
        }
    }
    let mut out = HashMap::new();
    for list in by_file.values_mut() {
        list.sort_by_key(|&i| events[i].line);
        let begins = |i: &usize| msidate::header(&events[*i].message).is_some();
        let mut parts: Vec<Vec<usize>> = Vec::new();
        for i in list.iter().copied() {
            match parts.last_mut() {
                Some(p) if !begins(&i) => p.push(i),
                _ => parts.push(vec![i]),
            }
        }
        for (n, part) in parts.iter().enumerate() {
            let timed = || part.iter().filter(|&&i| events[i].utc.is_some());
            let (Some(&from), Some(&to)) = (timed().min(), timed().max()) else {
                continue;
            };
            let code = part.iter().filter(|&&i| installer_line(&events[i]));
            out.extend(code.map(|&i| (i, (n, from, to))));
        }
    }
    out
}

/// The hits of the rule: per app the installations that still need a restart.
pub fn hits(
    rules: &[Rule],
    events: &[Event],
    list: &[Flow],
    subject: &[Option<String>],
    attempts: &Attempts,
    hits: &mut Vec<Hit>,
) {
    let of = |r: &Rule| r.def.detector.as_deref() == Some(DETECTOR);
    let Some(rule) = rules.iter().position(of) else {
        return;
    };
    // without this log nobody knows whether there was a restart
    if !events.iter().any(|e| e.source.starts_with("evtx:system")) {
        return;
    }
    let boots = Boots::each(events);
    let last = |e: &Event| boots.get(&e.device)?.starts.last().copied();
    let open = |e: &Event| {
        let unsure = Duration::hours(match e.tz {
            TzBasis::Unknown => ZONE_SPAN_HOURS,
            _ => 0,
        });
        e.utc
            .is_some_and(|t| last(e).is_none_or(|b| b <= t - unsure))
    };
    let mut lines: BTreeMap<usize, Option<String>> = BTreeMap::new();
    for f in list {
        let code = (f.steps.iter()).filter(|s| s.kind == "exit-code" && s.status == "3010");
        lines.extend(code.map(|s| (s.event, Some(f.id.clone()))));
    }
    for e in events
        .iter()
        .filter(|e| toolkit_line(e) || installer_line(e))
    {
        let app = subject.get(e.idx).cloned().flatten();
        lines.entry(e.idx).or_insert(app);
    }
    lines.retain(|&i, _| open(&events[i]));
    if lines.is_empty() {
        return;
    }

    let runs = runs(events);
    let logs = |i: &&usize| events[**i].source == "msi";
    let files: BTreeSet<&str> = (lines.keys().filter(logs))
        .map(|&i| events[i].file.as_str())
        .collect();
    let installations = installations(events, &files);
    let base = |f: &str| crate::report::file_name(f).to_lowercase();
    let named = installs::naming(events, &files.iter().map(|f| base(f)).collect());
    // the one run of the toolkit that names the log and spans the installation
    let caller = |i: usize| -> Option<&Event> {
        let (_, from, to) = *installations.get(&i)?;
        let mut found: BTreeMap<(usize, usize), &Event> = BTreeMap::new();
        let namers = named.get(&base(&events[i].file))?.iter();
        for &e in namers.filter(|e| e.device == events[i].device) {
            let run = (e.source == "psadt").then(|| run_of(&runs, e)).flatten();
            if let Some(run) = run.filter(|r| r.0 <= from && to <= r.1) {
                found.entry(run).or_insert(e);
            }
        }
        let mut found = found.into_values();
        found.next().filter(|_| found.next().is_none())
    };
    // the app of a line and the installation it reports
    let place = |i: usize, app: &Option<String>| -> (Option<String>, Of) {
        let e = &events[i];
        // what the toolkit called has the app of its run
        let by = (e.source == "msi").then(|| caller(i)).flatten();
        let app = app
            .clone()
            .or_else(|| subject.get(by?.idx).cloned().flatten());
        let attempt = (app.as_deref()).and_then(|a| Some((a, attempts.at(a, i)?)));
        if let Some((a, n)) = attempt {
            return (app.clone(), Of::Attempt(a.to_string(), n));
        }
        let of = match (by.or(Some(e).filter(|e| e.source == "psadt")), e) {
            (Some(p), _) => match run_of(&runs, p) {
                Some(run) => Of::Run(run.0),
                None => Of::Toolkit(p.file.clone(), p.thread.clone()),
            },
            (None, e) => match installations.get(&i) {
                Some(&(n, ..)) => Of::Installer(e.file.clone(), n),
                None => Of::Line(i),
            },
        };
        (app, of)
    };
    let mut found: BTreeMap<Option<String>, BTreeMap<Of, Vec<usize>>> = BTreeMap::new();
    for (&i, app) in &lines {
        let (app, of) = place(i, app);
        let cases = found.entry(app).or_default();
        cases.entry(of).or_default().push(i);
    }
    for (app, cases) in found {
        let count = cases.len();
        let mut lines: Vec<usize> = cases.into_values().flatten().collect();
        lines.sort_unstable();
        hits.push(Hit::new(rule, app, lines, count));
    }
}

#[cfg(test)]
mod tests {
    use crate::analyze::judged;
    use crate::installs::Attempts;
    use crate::model::{Event, TzBasis};
    use crate::parse::{cmtrace, plain};

    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";

    fn agent(day: u32, code: u32) -> Vec<Event> {
        let lines = [
            ("10:00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.")),
            ("10:00:01", "[Win32App] Launch Win32AppInstaller in machine session".into()),
            ("10:09:00", format!("[Win32App] lpExitCode {code}")),
            ("10:09:01", "[Win32App] lpExitCode is defined as Success".into()),
            ("10:10:00", format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: Detected.")),
        ];
        log(day, &lines, "AppWorkload", "AppWorkload.log")
    }
    fn log(day: u32, lines: &[(&str, String)], component: &str, file: &str) -> Vec<Event> {
        let text: String = (lines.iter())
            .map(|(t, m)| format!("<![LOG[{m}]LOG]!><time=\"{t}.0000000+000\" date=\"12-{day}-2026\" component=\"{component}\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\n"))
            .collect();
        let source = match component {
            "AppWorkload" => "appworkload",
            _ => "psadt",
        };
        cmtrace::parse(&text, source, file, false)
    }
    /// A run of the toolkit: the installer ended with 3010, the run with `end`.
    /// `more`: another line of it.
    fn toolkit(day: u32, file: &str, more: &str, end: u32) -> Vec<Event> {
        let lines = [
            ("10:01:00", "[Contoso_Tool_1.0] install started.".to_string()),
            ("10:01:01", more.to_string()),
            ("10:08:01", "Execution completed successfully with exit code [3010]. A reboot is required.".into()),
            ("10:08:30", format!("[Contoso_Tool_1.0] installation completed in [450] seconds with exit code [{end}].")),
        ];
        log(day, &lines, "PSADT", file)
    }
    fn installer(day: u32, hour: u32, file: &str) -> Vec<Event> {
        let text = format!(
            "=== Verbose logging started: 12/{day}/2026  {hour}:02:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\n\
             MSI (s) (A8:BC) [{hour}:08:00:000]: Windows Installer installed the product. Product Name: Contoso Tool. Installation success or error status: 3010.\r\n\
             MSI (s) (A8:BC) [{hour}:08:00:100]: MainEngineThread is returning 3010\r\n"
        );
        plain::parse_msi(&text, "msi", file)
    }
    fn system(day: u32, hour: u32, id: &str) -> Vec<Event> {
        let mut e = Event::new("evtx:system", "System.evtx", 1, format!("[EventID {id}] x"));
        e.component = "Microsoft-Windows-Kernel-General".into();
        e.thread = id.into();
        e.local =
            chrono::NaiveDate::from_ymd_opt(2026, 12, day).and_then(|d| d.and_hms_opt(hour, 0, 0));
        e.offset_min = Some(0);
        vec![e]
    }
    /// App, count and lines of every hit.
    fn pending(parts: &[Vec<Event>]) -> Vec<(bool, usize, usize)> {
        let (rules, _, hits) = judged(parts.concat(), None);
        let mine = |h: &&crate::analyze::Hit| rules[h.rule].def.id == "REBOOT-PENDING-3010";
        let of = |h: &crate::analyze::Hit| (h.subject.is_some(), h.count, h.events.len());
        hits.iter().filter(mine).map(of).collect()
    }
    fn cache() -> String {
        format!("Executing [C:\\Windows\\IMECache\\{APP}_1\\Files\\setup.msi]")
    }
    const NAMES: &str =
        "Executing [msiexec.exe /i setup.msi /L*v \"C:\\Windows\\Logs\\Tool_Install.log\"]...";
    const MSI: &str = "Logs/Tool_Install.log";

    #[test]
    fn one_installation_in_three_logs_is_one_hit() {
        let sys = system(16, 8, "7036");
        let all = [
            sys.clone(),
            agent(16, 3010),
            toolkit(16, "Tool.log", &cache(), 3010),
            installer(16, 10, MSI),
        ];
        // the log of the installer names no app here
        assert_eq!(pending(&all[..3]), [(true, 1, 3)]);
        let names = format!("{} {NAMES}", cache());
        let mut named = all.clone();
        named[2] = toolkit(16, "Tool.log", &names, 3010);
        assert_eq!(pending(&named), [(true, 1, 5)]);
        // the same again the next day is a second one
        let mut two = named.to_vec();
        two.extend([
            agent(17, 3010),
            toolkit(17, "Tool.log", &names, 3010),
            installer(17, 10, "Logs/x/Tool_Install.log"),
        ]);
        assert_eq!(pending(&two), [(true, 2, 10)]);
    }

    /// Minutes apart, in the same logs, by the same process: still two.
    #[test]
    fn two_installations_in_a_row_are_two() {
        let run = |m: u32| {
            [
                (format!("10:{m:02}:00"), "[Contoso_Tool_1.0] install started.".to_string()),
                (format!("10:{m:02}:20"), "Execution completed successfully with exit code [3010]. A reboot is required.".into()),
                (format!("10:{m:02}:30"), "[Contoso_Tool_1.0] installation completed in [30] seconds with exit code [3010].".into()),
            ]
        };
        let two = [run(1), run(2)].concat();
        let two: Vec<_> = two.iter().map(|(t, m)| (t.as_str(), m.clone())).collect();
        let sys = system(16, 8, "7036");
        let logs = log(16, &two, "PSADT", "Tool.log");
        assert_eq!(pending(&[sys.clone(), logs]), [(false, 2, 4)]);
        // one log of the installer, written on
        let run = |m: u32| {
            format!(
                "=== Verbose logging started: 12/16/2026  10:{m:02}:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\n\
                 MSI (s) (A8:BC) [10:{m:02}:20:000]: MainEngineThread is returning 3010\r\n"
            )
        };
        let logs = plain::parse_msi(&(run(1) + &run(2)), "msi", MSI);
        assert_eq!(pending(&[sys.clone(), logs]), [(false, 2, 2)]);
        // two attempts of the agent
        let mut late = agent(16, 3010);
        for e in &mut late {
            let by = chrono::Duration::minutes(11);
            (e.utc, e.local) = (e.utc.map(|t| t + by), e.local.map(|t| t + by));
            e.line += 5;
        }
        assert_eq!(pending(&[sys, agent(16, 3010), late]), [(true, 2, 2)]);
    }

    /// The toolkit can keep the code to itself: Intune hears of a success.
    #[test]
    fn a_code_the_toolkit_keeps_back_still_needs_a_restart() {
        let l = [
            system(16, 8, "7036"),
            agent(16, 0),
            toolkit(16, "Tool.log", &cache(), 0),
        ];
        assert_eq!(pending(&l), [(true, 1, 1)]);
    }

    #[test]
    fn a_log_without_an_app_counts_as_well() {
        let sys = system(16, 8, "7036");
        let msi = installer(16, 10, MSI);
        assert_eq!(pending(&[sys.clone(), msi.clone()]), [(false, 1, 2)]);
        let named = toolkit(16, "Tool.log", NAMES, 3010);
        assert_eq!(pending(&[sys.clone(), named.clone()]), [(false, 1, 2)]);
        // the toolkit names the log: one installation
        assert_eq!(
            pending(&[sys.clone(), named.clone(), msi.clone()]),
            [(false, 1, 4)]
        );
        // the same time alone joins nothing
        let other = toolkit(16, "Tool.log", "Executing [setup.exe]", 3010);
        assert_eq!(pending(&[sys.clone(), other, msi]), [(false, 2, 4)]);
        // named, but at another time: not this run
        let late = installer(16, 14, MSI);
        assert_eq!(pending(&[sys, named, late]), [(false, 2, 4)]);
    }

    #[test]
    fn a_restart_after_it_ends_it() {
        let logs = [
            toolkit(16, "Tool.log", NAMES, 3010),
            installer(16, 10, MSI),
            agent(16, 3010),
        ];
        let with = |more: &[Vec<Event>]| pending(&[&logs[..], more].concat());
        assert_eq!(with(&[system(16, 12, "12")]), []);
        // before it, or none at all
        assert_eq!(with(&[system(16, 9, "12")]).len(), 2);
        // without the System log nobody knows
        assert_eq!(with(&[]), []);
        // another code asks for nothing
        let l = [system(16, 8, "7036"), agent(16, 0)];
        assert_eq!(pending(&l), []);
    }

    /// A local time without a zone is hours off at worst: a restart that may be
    /// after it is no proof that none was.
    #[test]
    fn a_time_without_a_zone_claims_nothing_close_to_a_restart() {
        let count = |hour: u32, tz: TzBasis| {
            let mut events = [installer(16, 10, MSI), system(16, hour, "12")].concat();
            for (i, e) in events.iter_mut().enumerate() {
                (e.idx, e.tz) = (i, tz);
                e.utc = e.local.map(|t| t.and_utc());
            }
            let rules = crate::rules::load(None).unwrap();
            let mut hits = Vec::new();
            let attempts = Attempts::of(&[], &events);
            super::hits(&rules, &events, &[], &[], &attempts, &mut hits);
            hits.len()
        };
        assert_eq!(count(9, TzBasis::Explicit), 1);
        assert_eq!(count(9, TzBasis::Unknown), 0);
        assert_eq!(count(11, TzBasis::Unknown), 0);
    }
}
