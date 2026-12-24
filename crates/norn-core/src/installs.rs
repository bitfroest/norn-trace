//! What belongs to one failed installation. The Windows Installer, the exit code
//! and the deployment toolkit each report the same failure, each with a finding
//! of its own. They are joined only where the lines belong to the same attempt
//! of the same app; that something happened at the same time is not enough.
//! Where that cannot be told, the findings stay apart.

use crate::analyze::Hit;
use crate::flows;
use crate::model::{Event, Flow};
use crate::parse::msidate;
use crate::rules::{Exactness, Rule};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The lines of one attempt.
#[derive(Debug, Clone, PartialEq)]
struct Span {
    from: usize,
    to: usize,
    /// The installer reported a failure.
    failed: bool,
}

impl Span {
    fn has(&self, event: usize) -> bool {
        (self.from..=self.to).contains(&event)
    }
}

/// The attempts of every app.
pub struct Attempts(HashMap<String, Vec<Span>>);

impl Attempts {
    pub fn of(flows: &[Flow], events: &[Event]) -> Attempts {
        let starts = flows::package_starts(events);
        let span = |a: &crate::model::AppAttempt| Span {
            // an attempt only the package knows is its exit code: it goes back
            // to the line where the package says that it started
            from: match starts.get(&a.last) {
                Some(&start) if !a.by_agent => start.min(a.first),
                _ => a.first,
            },
            to: a.last,
            failed: a.result_ok == Some(false),
        };
        let list = flows.iter().filter(|f| !f.attempts.is_empty());
        Attempts(
            list.map(|f| (f.id.clone(), f.attempts.iter().map(span).collect()))
                .collect(),
        )
    }

    /// The attempt of the app a line is in; none if it can be more than one.
    fn at(&self, app: &str, event: usize) -> Option<usize> {
        let spans = self.0.get(app)?;
        let mut all = (0..spans.len()).filter(|&i| spans[i].has(event));
        let one = all.next()?;
        all.next().is_none().then_some(one)
    }

    /// The same, if it failed.
    fn failed_at(&self, app: &str, event: usize) -> Option<usize> {
        self.at(app, event).filter(|&i| self.0[app][i].failed)
    }
}

fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Lines that name one of the files: file name in lower case -> lines.
fn naming<'a>(events: &'a [Event], files: &BTreeSet<String>) -> HashMap<String, Vec<&'a Event>> {
    let mut out: HashMap<String, Vec<&Event>> = HashMap::new();
    if files.is_empty() {
        return out;
    }
    let names: Vec<String> = files.iter().map(|n| regex::escape(n)).collect();
    // the whole name: `b.log` is not named by `a_b.log` or `b.log.old`
    let re = Regex::new(&format!(
        r#"(?i)(?:^|[\\/\s"'=])({})(?:$|["'\s\],;)]|\.(?:\s|$))"#,
        names.join("|")
    ));
    let Ok(re) = re else { return out };
    for e in events {
        // a policy names the command lines of every app
        let of_an_app = e.source == "psadt"
            || flows::is_app_source(&e.source)
                && !e.message.starts_with("Get policies")
                && !e.message.contains("InstallCommandLine");
        if !of_an_app {
            continue;
        }
        for c in re.captures_iter(&e.message) {
            out.entry(c[1].to_lowercase()).or_default().push(e);
        }
    }
    out
}

/// Give the lines of a Windows Installer log the app they belong to. The log
/// names the package folder of the app, or a line of an attempt names the log
/// and the whole installation in it happened during that attempt.
pub fn assign_msi_logs(events: &[Event], flows: &[Flow], subject: &mut [Option<String>]) {
    let mut logs: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for e in events.iter().filter(|e| e.source == "msi") {
        logs.entry(e.file.as_str()).or_default().push(e.idx);
    }
    if logs.is_empty() {
        return;
    }
    let attempts = Attempts::of(flows, events);
    let files: BTreeSet<String> = logs.keys().map(|f| base_name(f).to_lowercase()).collect();
    let named = naming(events, &files);
    for (file, mut lines) in logs {
        lines.sort_by_key(|&i| events[i].line);
        let namers = named.get(&base_name(file).to_lowercase());
        // a log can hold several installations, each with a header
        let mut one: Vec<usize> = Vec::new();
        let mut all: Vec<Vec<usize>> = Vec::new();
        for i in lines {
            if msidate::header(&events[i].message).is_some() && !one.is_empty() {
                all.push(std::mem::take(&mut one));
            }
            one.push(i);
        }
        all.push(one);
        for list in all {
            let folders: BTreeSet<String> = list
                .iter()
                .flat_map(|&i| flows::package_folders(&events[i].message))
                .collect();
            let app = match folders.len() {
                0 => named_by(&attempts, events, subject, namers, &list),
                1 => folders.into_iter().find(|id| attempts.0.contains_key(id)),
                _ => None,
            };
            for i in list {
                if subject[i].is_none() {
                    subject[i].clone_from(&app);
                }
            }
        }
    }
}

/// The app with the one attempt that names the log and spans these lines.
fn named_by(
    attempts: &Attempts,
    events: &[Event],
    subject: &[Option<String>],
    namers: Option<&Vec<&Event>>,
    list: &[usize],
) -> Option<String> {
    let timed = list.iter().filter(|&&i| events[i].utc.is_some());
    let (from, to) = (timed.clone().min()?, timed.max()?);
    let found: BTreeSet<(&str, usize)> = namers?
        .iter()
        .filter_map(|e| {
            let app = subject[e.idx].as_deref()?;
            let i = attempts.at(app, e.idx)?;
            let span = &attempts.0[app][i];
            (span.has(*from) && span.has(*to)).then_some((app, i))
        })
        .collect();
    let mut found = found.into_iter();
    match (found.next(), found.next()) {
        (Some((app, _)), None) => Some(app.to_string()),
        _ => None,
    }
}

/// Part the hits so that the lines of a failed attempt a more exact finding
/// explains stand in a hit of their own. Before the assessment: each part is
/// judged by its own lines.
pub fn part(rules: &[Rule], attempts: &Attempts, hits: &mut Vec<Hit>) {
    // the main finding of an attempt: the most severe ones, of these the most
    // exact, of these the first
    let mut main: HashMap<(&str, usize), (crate::model::Severity, Exactness, usize)> =
        HashMap::new();
    for h in hits.iter() {
        let (Some(app), Some(level)) = (&h.subject, rules[h.rule].def.installation) else {
            continue;
        };
        for i in h.events.iter().filter_map(|&e| attempts.failed_at(app, e)) {
            let Some((app, _)) = attempts.0.get_key_value(app.as_str()) else {
                continue;
            };
            let own = (h.severity(rules), level, h.rule);
            let best = main.entry((app.as_str(), i)).or_insert(own);
            *best = own.min(*best);
        }
    }
    let mut parts = Vec::new();
    for h in hits.iter_mut() {
        let (Some(app), Some(level)) = (h.subject.clone(), rules[h.rule].def.installation) else {
            continue;
        };
        let (severity, rule) = (h.severity(rules), h.rule);
        let under = |e: usize| {
            let i = attempts.failed_at(&app, e)?;
            let (s, l, r) = main.get(&(app.as_str(), i))?;
            // something more exact than the main finding is not hidden behind it
            (*r != rule && *l <= level && *s <= severity).then_some(*r)
        };
        let mut by_main: BTreeMap<Option<usize>, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
        for &e in &h.events {
            by_main.entry(under(e)).or_default().0.push(e);
        }
        if by_main.keys().all(Option::is_none) {
            continue;
        }
        for &e in &h.also {
            let key = Some(under(e)).filter(|k| by_main.contains_key(k));
            let key = key.or_else(|| by_main.keys().next().copied());
            if let Some(p) = key.and_then(|k| by_main.get_mut(&k)) {
                p.1.push(e);
            }
        }
        let mut list = by_main.into_iter().map(|(under, (events, also))| Hit {
            count: events.len(),
            events,
            also,
            under,
            ..h.clone()
        });
        let Some(first) = list.next() else { continue };
        parts.extend(list);
        *h = first;
    }
    hits.extend(parts);
}

/// Say which finding every part belongs to. After the assessment and in the
/// final order.
pub fn join(rules: &[Rule], attempts: &Attempts, hits: &mut [Hit]) {
    let of = |h: &Hit| -> Option<BTreeSet<usize>> {
        let app = h.subject.as_ref()?;
        let all = h.events.iter().map(|&e| attempts.failed_at(app, e));
        all.collect()
    };
    // a main finding can have lines outside of a failed attempt as well
    let some_of = |h: &Hit| -> BTreeSet<usize> {
        let app = h.subject.as_deref().unwrap_or_default();
        let all = h.events.iter();
        all.filter_map(|&e| attempts.failed_at(app, e)).collect()
    };
    for k in 0..hits.len() {
        let h = &hits[k];
        let (Some(rule), Some(own)) = (h.under, of(h)) else {
            continue;
        };
        let main = hits.iter().position(|m| {
            m.rule == rule
                && m.under.is_none()
                && m.subject == h.subject
                // what is open is not put away under something that is over
                && m.severity(rules) <= h.severity(rules)
                && (m.standing.is_active() || !h.standing.is_active())
                && own.is_subset(&some_of(m))
        });
        hits[k].belongs_to = main;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyze::judged;
    use crate::assess::Standing;
    use crate::parse::{cmtrace, plain};

    fn app(n: u32) -> String {
        format!("11111111-aaaa-4bbb-8ccc-{n:012}")
    }

    /// Lines of a log in CMTrace format, one per second from `hm` on.
    fn log(source: &str, file: &str, day: u32, hm: &str, lines: &[String]) -> Vec<Event> {
        let text: String = lines
            .iter()
            .enumerate()
            .map(|(i, m)| format!("<![LOG[{m}]LOG]!><time=\"{hm}:{i:02}.0000000+000\" date=\"12-{day}-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"{day}\" file=\"\">\n"))
            .collect();
        cmtrace::parse(&text, source, file, false)
    }

    fn agent_start(n: u32, day: u32) -> Vec<Event> {
        log("appworkload", "AppWorkload.log", day, "10:00", &[
            format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {} and version: 1.", app(n)),
            "[Win32App] Launch Win32AppInstaller in machine session".into(),
        ])
    }
    fn agent_end(day: u32, exit: u32, result: &str) -> Vec<Event> {
        log("appworkload", "AppWorkload.log", day, "10:09", &[
            format!("[Win32App] lpExitCode {exit}"),
            format!("[Win32App] Admin did NOT set mapping for lpExitCode: {exit} of app: x"),
            format!("[Win32App] lpExitCode is defined as {result}"),
            format!("[Win32App][ExecutionActionHandler] Handler completed with action status: {result}."),
        ])
    }
    /// `names`: a file the toolkit gives the installer for its log.
    fn toolkit(n: u32, day: u32, names: &str, exit: u32) -> Vec<Event> {
        let file = format!("App{n}_Install.log");
        let mut v = log(
            "psadt",
            &file,
            day,
            "10:01",
            &[
                format!("[Contoso_App{n}_1.0] install started."),
                format!("The folder is C:\\Windows\\IMECache\\{}_1", app(n)),
                format!("Executing [msiexec.exe /i \"app.msi\" /qn /L*V \"C:\\Logs\\{names}\"]"),
            ],
        );
        v.extend(log(
            "psadt",
            &file,
            day,
            "10:08",
            &[format!(
                "[Contoso_App{n}_1.0] install failed in [7.1] seconds with exit code [{exit}]."
            )],
        ));
        v
    }
    fn msi(file: &str, day: u32, hm: &str, line: &str) -> Vec<Event> {
        plain::parse_msi(&format!("=== Verbose logging started: 12/{day}/2026  {hm}:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\n{line}Action ended {hm}:02: CA_WriteLicense. Return value 3.\nAction ended {hm}:02: INSTALL. Return value 3.\n"), "msi", file)
    }

    #[derive(Debug, PartialEq, Clone)]
    struct Row {
        rule: String,
        app: Option<String>,
        count: usize,
        standing: Standing,
        main: Option<String>,
    }
    /// The findings about failed installations, by rule and number of hits.
    fn rows(parts: Vec<Vec<Event>>) -> Vec<Row> {
        let (rules, _, hits) = judged(parts.concat(), None);
        let id = |h: &Hit| rules[h.rule].def.id.clone();
        let mut out: Vec<Row> = hits
            .iter()
            .filter(|h| rules[h.rule].def.installation.is_some())
            .map(|h| Row {
                rule: id(h),
                app: h.subject.clone(),
                count: h.count,
                standing: h.standing,
                main: h.belongs_to.map(|i| {
                    assert_eq!(hits[i].belongs_to, None, "one level only");
                    assert_eq!(hits[i].subject, h.subject);
                    id(&hits[i])
                }),
            })
            .collect();
        out.sort_by(|a, b| (&a.rule, a.count, &a.main).cmp(&(&b.rule, b.count, &b.main)));
        out
    }
    /// Rule, count and rule of the main finding.
    fn short(rows: &[Row]) -> Vec<(&str, usize, Option<&str>)> {
        rows.iter()
            .map(|r| (r.rule.as_str(), r.count, r.main.as_deref()))
            .collect()
    }

    const ACTION: &str = "MSI-RETURN-VALUE-3";
    const CODE: &str = "WIN32-EXIT-1603";
    const TOOLKIT: &str = "PSADT-EXIT-FAILED";
    const AGENT: &str = "WIN32-EXIT-UNMAPPED";

    #[test]
    fn the_failed_action_is_the_main_finding_of_its_attempt() {
        // the toolkit names the log of the installer
        let r = rows(vec![
            agent_start(1, 16),
            toolkit(1, 16, "app_msi.log", 1603),
            msi("Logs/app_msi.log", 16, "10:02", ""),
            agent_end(16, 1603, "Failed"),
        ]);
        assert_eq!(
            short(&r),
            [
                (ACTION, 1, None),
                (TOOLKIT, 1, Some(ACTION)),
                (CODE, 3, Some(ACTION)),
                (AGENT, 1, Some(ACTION)),
            ]
        );
        assert!(r.iter().all(|x| x.app == Some(app(1))), "{r:?}");
        // without the log of the agent: the log names the folder of the app
        let folder = format!(
            "MSI (s) (A8:BC) [10:02:01:000]: Product: C:\\Windows\\IMECache\\{}_1\\app.msi\n",
            app(1)
        );
        let r = rows(vec![
            toolkit(1, 16, "other.log", 1603),
            msi("Logs/app_msi.log", 16, "10:02", &folder),
        ]);
        assert_eq!(
            short(&r),
            [
                (ACTION, 1, None),
                (TOOLKIT, 1, Some(ACTION)),
                (CODE, 1, Some(ACTION))
            ]
        );
    }

    /// Another attempt of the same app has a main finding of its own.
    #[test]
    fn every_attempt_has_its_own_main_finding() {
        let mut all = Vec::new();
        for day in [16, 18, 20] {
            all.push(agent_start(1, day));
            all.push(toolkit(1, day, "app_msi.log", 1603));
            all.push(agent_end(day, 1603, "Failed"));
        }
        // only the first one left its log
        all.push(msi("Logs/app_msi.log", 16, "10:02", ""));
        let r = rows(all);
        assert_eq!(
            short(&r),
            [
                (ACTION, 1, None),
                (TOOLKIT, 1, Some(ACTION)),
                (TOOLKIT, 2, Some(CODE)),
                (CODE, 3, Some(ACTION)),
                (CODE, 6, None),
                (AGENT, 1, Some(ACTION)),
                (AGENT, 2, Some(CODE)),
            ]
        );
        // each part is judged by its own lines
        let code: Vec<Standing> = (r.iter().filter(|x| x.rule == CODE))
            .map(|x| x.standing)
            .collect();
        assert_eq!(code, [Standing::Active, Standing::Recurring]);
    }

    #[test]
    fn the_same_time_alone_joins_nothing() {
        let apart = |name: &str, r: Vec<Row>| {
            let action = r.iter().find(|x| x.rule == ACTION).expect(name);
            assert_eq!(action.main, None, "{name}");
            assert!(
                r.iter().all(|x| x.main.as_deref() != Some(ACTION)),
                "{name}: {r:?}"
            );
        };
        // nothing says whose log it is
        let other = msi("Logs/other.log", 16, "10:02", "");
        let one = vec![
            agent_start(1, 16),
            toolkit(1, 16, "app_msi.log", 1603),
            agent_end(16, 1603, "Failed"),
        ];
        let with = |more: Vec<Event>| [one.clone(), vec![more]].concat();
        apart("a log nobody names", rows(with(other)));
        // `app_msi.log` is named, `my_app_msi.log` is not
        apart(
            "a longer name",
            rows(with(msi("Logs/my_app_msi.log", 16, "10:02", ""))),
        );
        // the log of another app
        let folder = format!("Product: C:\\Windows\\IMECache\\{}_1\\b.msi\n", app(2));
        apart(
            "another app",
            rows(with(msi("Logs/app_msi.log", 16, "10:02", &folder))),
        );
        // the log of the app, but of another day
        let folder = format!("Product: C:\\Windows\\IMECache\\{}_1\\a.msi\n", app(1));
        let r = rows(with(msi("Logs/app_msi.log", 17, "10:02", &folder)));
        assert!(r.iter().any(|x| x.rule == ACTION && x.app == Some(app(1))));
        apart("another day", r);
        // named, but it began before the attempt
        apart(
            "another time",
            rows(with(msi("Logs/app_msi.log", 16, "09:58", ""))),
        );
    }

    /// A step that failed in an installation that succeeded explains no failure.
    #[test]
    fn an_attempt_that_succeeded_joins_nothing() {
        let r = rows(vec![
            agent_start(1, 16),
            toolkit(1, 16, "app_msi.log", 1603),
            msi("Logs/app_msi.log", 16, "10:02", ""),
            agent_end(16, 0, "Success"),
        ]);
        assert!(r.iter().any(|x| x.rule == ACTION), "{r:?}");
        assert!(r.iter().all(|x| x.main.is_none()), "{r:?}");
    }

    /// The code says more than the toolkit, but it is only a warning: what stops
    /// the app is not put away under it.
    #[test]
    fn a_blocker_does_not_belong_to_a_warning() {
        let r = rows(vec![
            agent_start(1, 16),
            toolkit(1, 16, "app_msi.log", 1618),
            agent_end(16, 1618, "Failed"),
        ]);
        let of = |id: &str| r.iter().find(|x| x.rule == id).unwrap().main.clone();
        assert_eq!(of("WIN32-EXIT-1618"), None);
        assert_eq!(of(TOOLKIT), None);
        assert_eq!(of(AGENT), Some(TOOLKIT.into()));
    }

    /// The agent only says that it does not know the code; it parts no series of
    /// the toolkit, which says what failed.
    #[test]
    fn the_message_of_the_agent_is_the_least_exact() {
        let r = rows(vec![
            toolkit(1, 16, "a.log", 60001),
            agent_start(1, 18),
            toolkit(1, 18, "a.log", 60001),
            agent_end(18, 60001, "Failed"),
        ]);
        let script = "PSADT-EXIT-60001";
        assert_eq!(short(&r)[0], (script, 4, None));
        assert_eq!(short(&r)[1..], [(AGENT, 1, Some(script))]);
    }
}
