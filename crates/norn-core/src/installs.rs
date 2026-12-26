//! What belongs to one failed installation. The Windows Installer, the exit code
//! and the deployment toolkit each report the same failure, each with a finding
//! of its own. They are joined only where the lines belong to the same attempt
//! of the same app; that something happened at the same time is not enough.
//! Where that cannot be told, the findings stay apart.
//!
//! Attempts of one app that failed with the same exit code, without a success in
//! between, are the same failure again and have one main finding. Two users are
//! two failures.

use crate::analyze::Hit;
use crate::flows;
use crate::model::{Event, Flow};
use crate::parse::msidate;
use crate::rules::{Exactness, Rule};
use crate::users;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// The lines of one attempt.
#[derive(Debug, Clone, PartialEq)]
struct Span {
    from: usize,
    to: usize,
    /// The installer reported a failure.
    failed: bool,
    /// The installer succeeded, but the app was not found afterwards.
    missing: bool,
    /// What it failed with; none if the logs do not tell.
    code: Option<u32>,
    /// The app was installed or found later on.
    over: bool,
    /// The user it was for; "" if the logs do not tell.
    user: String,
    device: u32,
}

impl Span {
    fn has(&self, event: usize) -> bool {
        (self.from..=self.to).contains(&event)
    }
}

/// Finds the attempt of a line without a look at each one: an app can have
/// thousands, and every line of every hit is asked for.
#[derive(Default)]
struct Order {
    /// Where the set of attempts a line is in changes, and from there on the only
    /// one; none if it is no or more than one. In the order of the lines.
    only: Vec<(usize, Option<usize>)>,
    /// How many there are from there on.
    count: Vec<usize>,
    /// By the last line: that line, and the attempt that ends there. Of several
    /// the one that comes last in the list.
    ends: Vec<(usize, usize)>,
}

impl Order {
    /// The order on one device.
    fn of(spans: &[Span], device: u32) -> Order {
        let mine = || (spans.iter().enumerate()).filter(|(_, s)| s.device == device);
        let mut marks: BTreeMap<usize, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
        for (i, s) in mine().filter(|(_, s)| s.from <= s.to) {
            marks.entry(s.from).or_default().0.push(i);
            marks.entry(s.to + 1).or_default().1.push(i);
        }
        let mut out = Order::default();
        let mut open: BTreeSet<usize> = BTreeSet::new();
        for (at, (begin, end)) in marks {
            open.extend(begin);
            for i in end {
                open.remove(&i);
            }
            let one = open.first().copied().filter(|_| open.len() == 1);
            out.only.push((at, one));
            out.count.push(open.len());
        }
        out.ends = mine().map(|(i, s)| (s.to, i)).collect();
        out.ends.sort_unstable();
        out
    }
    /// How many attempts the line is in, and which one if it is one.
    fn at(&self, event: usize) -> (usize, Option<usize>) {
        match self.only.partition_point(|x| x.0 <= event) {
            0 => (0, None),
            n => (self.count[n - 1], self.only[n - 1].1),
        }
    }
    /// The last one that is over before the line.
    fn before(&self, event: usize) -> Option<usize> {
        let n = self.ends.partition_point(|x| x.0 < event);
        Some(self.ends[..n].last()?.1)
    }
}

/// The attempts of every app.
pub struct Attempts {
    spans: HashMap<String, Vec<Span>>,
    /// The same by app and device, in the order they are asked for.
    order: HashMap<String, BTreeMap<u32, Order>>,
    /// Per line whether it has a time, so that its place in the order means
    /// something.
    timed: Vec<bool>,
    /// The device of each line; empty if there is only one.
    device: Vec<u32>,
}

impl Attempts {
    fn new(spans: HashMap<String, Vec<Span>>, timed: Vec<bool>) -> Attempts {
        let order = |(app, l): (&String, &Vec<Span>)| {
            let devices: BTreeSet<u32> = l.iter().map(|s| s.device).collect();
            let each = devices.into_iter().map(|d| (d, Order::of(l, d)));
            (app.clone(), each.collect())
        };
        Attempts {
            order: spans.iter().map(order).collect(),
            spans,
            timed,
            device: Vec::new(),
        }
    }

    pub fn of(flows: &[Flow], events: &[Event]) -> Attempts {
        let starts = flows::package_starts(events);
        let span = |a: &crate::model::AppAttempt, success: Option<usize>| Span {
            // an attempt only the package knows is its exit code: it goes back
            // to the line where the package says that it started
            from: match starts.get(&a.last) {
                Some(&start) if !a.by_agent => start.min(a.first),
                _ => a.first,
            },
            to: a.last,
            failed: a.result_ok == Some(false),
            missing: crate::attempts::not_found(a),
            code: crate::attempts::exit_code(a),
            over: success.is_some_and(|s| s >= a.last),
            user: flows::user_of(a).to_string(),
            device: a.device,
        };
        let list = flows.iter().filter(|f| !f.attempts.is_empty());
        let spans: HashMap<String, Vec<Span>> = list
            .map(|f| {
                let mut good = HashMap::new();
                let mut spans = Vec::new();
                for a in &f.attempts {
                    let success = f.on(a.device).and_then(|own| {
                        let of = users::of_attempt(own, a);
                        let last = || flows::last_time_good(own, of);
                        *(good.entry((a.device, of))).or_insert_with(last)
                    });
                    spans.push(span(a, success));
                }
                (f.id.clone(), spans)
            })
            .collect();
        let mut out = Attempts::new(spans, events.iter().map(|e| e.utc.is_some()).collect());
        if events.iter().any(|e| e.device > 0) {
            out.device = events.iter().map(|e| e.device).collect();
        }
        out
    }

    /// The attempts of the app on the device of a line.
    fn order(&self, app: &str, event: usize) -> Option<&Order> {
        let device = self.device.get(event).copied().unwrap_or(0);
        self.order.get(app)?.get(&device)
    }

    /// The attempt of the app a line is in; none if it can be more than one.
    pub(crate) fn at(&self, app: &str, event: usize) -> Option<usize> {
        self.order(app, event)?.at(event).1
    }

    /// The attempt a line belongs to, also as the report of the agent after it.
    pub(crate) fn operation(&self, app: &str, event: usize) -> Option<usize> {
        self.at(app, event)
            .or_else(|| self.reported_after(app, event))
    }

    /// The failed attempt a rule of this exactness reports with a line.
    fn failed_at(&self, app: &str, event: usize, level: Exactness) -> Option<usize> {
        let spans = self.spans.get(app)?;
        let i = self.at(app, event);
        if level != Exactness::Detection {
            // a step that failed does not say why the app is not found
            return i.filter(|&i| spans[i].failed);
        }
        i.filter(|&i| spans[i].failed || spans[i].missing)
            .or_else(|| self.reported_after(app, event))
    }

    /// The last failed attempt a hit reports.
    pub fn last_failed(&self, rules: &[Rule], h: &Hit) -> Option<usize> {
        let (app, level) = (h.subject.as_deref()?, rules[h.rule].def.installation?);
        let at = h
            .events
            .iter()
            .filter_map(|&e| self.failed_at(app, e, level));
        at.max()
    }

    /// The agent reports that the app is not there when the attempt is over: the
    /// last one before the line, unless another one has begun.
    fn reported_after(&self, app: &str, event: usize) -> Option<usize> {
        let (spans, order) = (self.spans.get(app)?, self.order(app, event)?);
        if !*self.timed.get(event)? || order.at(event).0 > 0 {
            return None;
        }
        order.before(event).filter(|&i| spans[i].missing)
    }
}

fn base_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Lines that name one of the files: file name in lower case -> lines.
pub(crate) fn naming<'a>(
    events: &'a [Event],
    files: &BTreeSet<String>,
) -> HashMap<String, Vec<&'a Event>> {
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
    let mut logs: BTreeMap<(u32, &str), Vec<usize>> = BTreeMap::new();
    for e in events.iter().filter(|e| e.source == "msi") {
        let file = (e.device, e.file.as_str());
        logs.entry(file).or_default().push(e.idx);
    }
    if logs.is_empty() {
        return;
    }
    let attempts = Attempts::of(flows, events);
    let files: BTreeSet<String> = logs.keys().map(|f| base_name(f.1).to_lowercase()).collect();
    let named = naming(events, &files);
    for ((_, file), mut lines) in logs {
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
                1 => folders
                    .into_iter()
                    .find(|id| attempts.spans.contains_key(id)),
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
        .filter(|e| e.device == events[*from].device)
        .filter_map(|e| {
            let app = subject[e.idx].as_deref()?;
            let i = attempts.at(app, e.idx)?;
            let span = &attempts.spans[app][i];
            (span.has(*from) && span.has(*to)).then_some((app, i))
        })
        .collect();
    let mut found = found.into_iter();
    match (found.next(), found.next()) {
        (Some((app, _)), None) => Some(app.to_string()),
        _ => None,
    }
}

/// What a hit is worth as the main finding: the most severe one, of these the
/// most exact, of these the first rule.
type Worth = (crate::model::Severity, Exactness, usize);

/// The main finding of one attempt.
struct Main {
    worth: Worth,
    /// Rules that report only some of the attempts it stands for.
    partly: BTreeSet<usize>,
}

/// The main finding per app and failed attempt. Attempts that failed the same way
/// have one together: the best of those that report every one of them, so that it
/// ends where the app failed last.
fn mains<'a>(
    rules: &[Rule],
    attempts: &'a Attempts,
    hits: &[Hit],
) -> HashMap<(&'a str, usize), Main> {
    // app -> what is reported, with the attempts it is reported for
    let mut reports: BTreeMap<&str, BTreeMap<Worth, BTreeSet<usize>>> = BTreeMap::new();
    for h in hits {
        let (Some(app), Some(level)) = (&h.subject, rules[h.rule].def.installation) else {
            continue;
        };
        let Some((app, _)) = attempts.spans.get_key_value(app.as_str()) else {
            continue;
        };
        let own: BTreeSet<usize> = (h.events.iter())
            .filter_map(|&e| attempts.failed_at(app, e, level))
            .collect();
        if !own.is_empty() {
            let worth = (h.severity(rules), level, h.rule);
            let of_app = reports.entry(app.as_str()).or_default();
            of_app.entry(worth).or_default().extend(own);
        }
    }
    let mut out = HashMap::new();
    for (app, reports) in reports {
        let spans = &attempts.spans[app];
        // with one user an attempt that does not say whose it is, is theirs, too
        let users: BTreeSet<&str> = (reports.values().flatten())
            .map(|&i| spans[i].user.as_str())
            .filter(|u| !u.is_empty())
            .collect();
        let mut series: BTreeMap<_, BTreeSet<usize>> = BTreeMap::new();
        for &i in reports.values().flatten() {
            // without a code nothing says that it is the same failure
            let alone = spans[i].code.is_none().then_some(i);
            let user = (users.len() > 1).then_some(spans[i].user.as_str());
            let key = (spans[i].code, spans[i].over, alone, user);
            series.entry(key).or_default().insert(i);
        }
        for all in series.into_values() {
            let partly = |of: &BTreeSet<usize>| !of.is_disjoint(&all) && !all.is_subset(of);
            let together = reports.iter().find(|(_, of)| all.is_subset(of));
            for &i in &all {
                let own = || reports.iter().find(|(_, of)| of.contains(&i));
                let Some((&worth, _)) = together.or_else(own) else {
                    continue;
                };
                let partly = (reports.iter())
                    .filter(|(_, of)| together.is_some() && partly(of))
                    .map(|(w, _)| w.2)
                    .collect();
                out.insert((app, i), Main { worth, partly });
            }
        }
    }
    out
}

/// Part the hits so that the lines of a failed attempt another finding explains
/// stand in a hit of their own. Before the assessment: each part is judged by its
/// own lines.
pub fn part(rules: &[Rule], attempts: &Attempts, hits: &mut Vec<Hit>) {
    let main = mains(rules, attempts, hits);
    let mut parts = Vec::new();
    for h in hits.iter_mut() {
        let (Some(app), Some(level)) = (h.subject.clone(), rules[h.rule].def.installation) else {
            continue;
        };
        let (severity, rule) = (h.severity(rules), h.rule);
        let under = |e: usize| {
            let i = attempts.failed_at(&app, e, level)?;
            let m = main.get(&(app.as_str(), i))?;
            let (s, l, r) = m.worth;
            // something more exact than the main finding is not hidden behind it,
            // unless it knows only some of the attempts
            (r != rule && s <= severity && (l <= level || m.partly.contains(&rule))).then_some(r)
        };
        // a failure before the last success is another one than what came after it
        let over = |e: usize| {
            let i = attempts.failed_at(&app, e, level);
            i.is_some_and(|i| attempts.spans[&app][i].over)
        };
        let key = |e: usize| (under(e), over(e));
        let mut by_main: BTreeMap<_, (Vec<usize>, Vec<usize>)> = BTreeMap::new();
        for &e in &h.events {
            by_main.entry(key(e)).or_default().0.push(e);
        }
        if by_main.len() == 1 && by_main.keys().all(|k| k.0.is_none()) {
            continue;
        }
        for &e in &h.also {
            let key = Some(key(e)).filter(|k| by_main.contains_key(k));
            let key = key.or_else(|| by_main.keys().next().copied());
            if let Some(p) = key.and_then(|k| by_main.get_mut(&k)) {
                p.1.push(e);
            }
        }
        // a detector can have several lines per case
        let lines = (h.events.len() / h.count.max(1)).max(1);
        let mut list = by_main.into_iter().map(|((under, _), (events, also))| Hit {
            count: events.len().div_ceil(lines),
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
    // the failed attempt of every line, once per hit
    let of = |h: &Hit| -> BTreeSet<Option<usize>> {
        let app = h.subject.as_deref().unwrap_or_default();
        let level = rules[h.rule].def.installation;
        let at = |&e: &usize| attempts.failed_at(app, e, level?);
        h.events.iter().map(at).collect()
    };
    let mut known: HashMap<usize, BTreeSet<Option<usize>>> = HashMap::new();
    for k in 0..hits.len() {
        let h = &hits[k];
        let Some(rule) = h.under else { continue };
        let own = of(h);
        let main = hits.iter().enumerate().position(|(n, m)| {
            m.rule == rule
                && m.under.is_none()
                && m.subject == h.subject
                // what is open is not put away under something that is over
                && m.severity(rules) <= h.severity(rules)
                && (m.standing.is_active() || !h.standing.is_active())
                // it can have lines outside of a failed attempt as well
                && !own.contains(&None)
                && own.is_subset(known.entry(n).or_insert_with(|| of(m)))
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
        let mut lines = vec![format!("[Win32App] lpExitCode {exit}")];
        if exit != 0 {
            lines.push(format!(
                "[Win32App] Admin did NOT set mapping for lpExitCode: {exit} of app: x"
            ));
        }
        lines.push(format!("[Win32App] lpExitCode is defined as {result}"));
        lines.push(format!(
            "[Win32App][ExecutionActionHandler] Handler completed with action status: {result}."
        ));
        log("appworkload", "AppWorkload.log", day, "10:09", &lines)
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

    /// The attempts that failed with the same code are one finding, although only
    /// one of them left the log of the installer (#138).
    #[test]
    fn the_same_failure_again_is_one_finding() {
        for with_log in [16, 18, 20] {
            let mut all = Vec::new();
            for day in [16, 18, 20] {
                all.push(agent_start(1, day));
                all.push(toolkit(1, day, "app_msi.log", 1603));
                all.push(agent_end(day, 1603, "Failed"));
            }
            all.push(msi("Logs/app_msi.log", with_log, "10:02", ""));
            let r = rows(all);
            assert_eq!(
                short(&r),
                [
                    (ACTION, 1, Some(CODE)),
                    (TOOLKIT, 3, Some(CODE)),
                    (CODE, 9, None),
                    (AGENT, 3, Some(CODE)),
                ],
                "{with_log}"
            );
            let code = r.iter().find(|x| x.rule == CODE).unwrap();
            assert_eq!(code.standing, Standing::Recurring);
        }
        // every attempt has its log: the failed action explains them all
        let mut all = Vec::new();
        for day in [16, 18] {
            let name = format!("app_{day}.log");
            all.push(agent_start(1, day));
            all.push(toolkit(1, day, &name, 1603));
            all.push(agent_end(day, 1603, "Failed"));
            all.push(msi(&format!("Logs/{name}"), day, "10:02", ""));
        }
        let r = rows(all);
        assert_eq!(short(&r)[0], (ACTION, 2, None));
        assert!(r[1..].iter().all(|x| x.main.as_deref() == Some(ACTION)));
    }

    /// The advice reads the parts, too: where a newer version is there already, no
    /// finding of this failure asks for a repair (#69).
    #[test]
    fn a_newer_version_under_the_exit_code_asks_for_no_repair() {
        use crate::action::{Effect, Need};
        const NEWER: &str = "MSI-NEWER-VERSION";
        // the attempts with a log of the installer, and the action that failed
        let of = |logs: &[(u32, &str)]| {
            let mut all = Vec::new();
            for day in [16, 18, 20] {
                all.push(agent_start(1, day));
                all.push(toolkit(1, day, &format!("app_{day}.log"), 1603));
                all.push(agent_end(day, 1603, "Failed"));
            }
            for (day, action) in logs {
                let mut log = msi(&format!("Logs/app_{day}.log"), *day, "10:02", "");
                for e in log.iter_mut() {
                    e.message = e.message.replace("CA_WriteLicense", action);
                }
                all.push(log);
            }
            let (rules, _, hits) = judged(all.concat(), None);
            let rated = hits
                .iter()
                .filter(|h| rules[h.rule].def.installation.is_some());
            let list: Vec<_> = rated
                .map(|h| {
                    let x = h.rating.clone().unwrap();
                    let id = rules[h.rule].def.id.clone();
                    (id, h.belongs_to.is_none(), x.effect, x.need, x.why)
                })
                .collect();
            list
        };
        for logs in [
            vec![(20, "NewerVersionInstalled")],
            vec![(16, "NewerVersionInstalled")],
            vec![(16, "CA_WriteLicense"), (18, "NewerVersionInstalled")],
        ] {
            let list = of(&logs);
            let main = list.iter().find(|x| x.1).unwrap();
            assert_eq!(
                (main.0.as_str(), main.2, main.3),
                (CODE, Effect::None, Need::CheckFirst),
                "{list:?}"
            );
            assert!(main.4.contains("newer version"), "{}", main.4);
            assert!(list.iter().any(|x| x.0 == NEWER && !x.1));
            assert!(list.iter().all(|x| x.3 == Need::CheckFirst), "{list:?}");
        }
        // the log of the installer is left of an attempt more than a week ago: the
        // failure of today is not over because that part of it is old
        for action in ["CA_WriteLicense", "NewerVersionInstalled"] {
            let mut all = Vec::new();
            for day in [2, 20] {
                let two = format!("{day:02}").parse().unwrap();
                all.push(agent_start(1, two));
                all.push(toolkit(1, two, &format!("app_{day}.log"), 1603));
                all.push(agent_end(two, 1603, "Failed"));
            }
            let mut log = msi("Logs/app_2.log", 2, "10:02", "");
            for e in log.iter_mut() {
                e.message = e.message.replace("CA_WriteLicense", action);
            }
            all.push(log);
            let (_, _, hits) = judged(all.concat(), None);
            let part = |h: &&Hit| h.belongs_to.is_some() && h.standing == Standing::Historical;
            assert!(hits.iter().any(|h| part(&h)), "{action}");
            let main = hits.iter().find(|h| h.belongs_to.is_none()).unwrap();
            assert_eq!(main.standing, Standing::Recurring);
            let rating = main.rating.as_ref().unwrap();
            assert_eq!(
                (rating.effect, rating.need),
                (Effect::Blocks, Need::Yes),
                "{action}: {}",
                rating.why
            );
        }
        // it is the main finding itself
        let days = [16, 18, 20].map(|d| (d, "NewerVersionInstalled"));
        let list = of(&days);
        assert!(list.iter().any(|x| x.0 == NEWER && x.1), "{list:?}");
        assert!(list.iter().all(|x| x.3 == Need::CheckFirst), "{list:?}");
        // the last attempt failed for another reason
        let list = of(&[(16, "NewerVersionInstalled"), (20, "CA_WriteLicense")]);
        let main = list.iter().find(|x| x.1).unwrap();
        assert_eq!((main.2, main.3), (Effect::Blocks, Need::Yes), "{list:?}");
        assert!(main.4.contains("rolled back"), "{}", main.4);
        // no log of the installer at all
        let main = of(&[]).into_iter().find(|x| x.1).unwrap();
        assert_eq!((main.2, main.3), (Effect::Blocks, Need::Yes));
    }

    /// Other codes are other failures, also between two equal ones.
    #[test]
    fn another_exit_code_is_another_finding() {
        let mut all = Vec::new();
        for (day, code) in [(16, 1603), (18, 60001), (20, 1603)] {
            all.push(agent_start(1, day));
            all.push(toolkit(1, day, "app_msi.log", code));
            all.push(agent_end(day, code, "Failed"));
        }
        all.push(msi("Logs/app_msi.log", 20, "10:02", ""));
        let r = rows(all);
        assert_eq!(
            short(&r),
            [
                (ACTION, 1, Some(CODE)),
                ("PSADT-EXIT-60001", 3, None),
                (TOOLKIT, 2, Some(CODE)),
                (CODE, 6, None),
                (AGENT, 1, Some("PSADT-EXIT-60001")),
                (AGENT, 2, Some(CODE)),
            ]
        );
    }

    /// The same code of two apps is two findings.
    #[test]
    fn two_apps_stay_apart() {
        let mut all = Vec::new();
        for (n, day) in [(1, 16), (2, 18), (1, 20)] {
            all.push(agent_start(n, day));
            all.push(toolkit(n, day, &format!("app{n}_msi.log"), 1603));
            all.push(agent_end(day, 1603, "Failed"));
        }
        all.push(msi("Logs/app1_msi.log", 20, "10:02", ""));
        let r = rows(all);
        let main = |n: u32| -> Vec<(&str, usize)> {
            let own = (r.iter()).filter(|x| x.app == Some(app(n)) && x.main.is_none());
            own.map(|x| (x.rule.as_str(), x.count)).collect()
        };
        assert_eq!(main(1), [(CODE, 6)]);
        assert_eq!(main(2), [(CODE, 3)]);
    }

    /// What failed before a success is over, what failed after it is new.
    #[test]
    fn a_success_in_between_keeps_them_apart() {
        let found = |day: u32| {
            log("appworkload", "AppWorkload.log", day, "10:10", &[format!("[Win32App][DetectionActionHandler] Detection for policy with id: {} resulted in action status: Success and detection state: Detected.", app(1))])
        };
        let mut all = vec![found(18), msi("Logs/app_msi.log", 20, "10:02", "")];
        for (day, code, result) in [
            (16, 1603, "Failed"),
            (18, 0, "Success"),
            (20, 1603, "Failed"),
        ] {
            all.push(agent_start(1, day));
            all.push(toolkit(1, day, "app_msi.log", code));
            all.push(agent_end(day, code, result));
        }
        let r = rows(all);
        assert_eq!(
            short(&r),
            [
                (ACTION, 1, None),
                (TOOLKIT, 1, Some(ACTION)),
                (TOOLKIT, 1, Some(CODE)),
                (CODE, 3, None),
                (CODE, 3, Some(ACTION)),
                (AGENT, 1, Some(ACTION)),
                (AGENT, 1, Some(CODE)),
            ]
        );
        for x in &r {
            let old = x.main.as_deref() == Some(CODE) || x.rule == CODE && x.main.is_none();
            assert_eq!(x.standing == Standing::Resolved, old, "{x:?}");
        }
    }

    /// Without an exit code nothing says that it is the same failure.
    #[test]
    fn failures_without_a_code_stay_apart() {
        const NEWER: &str = "MSI-NEWER-VERSION";
        let newer = "MSI (s) (A8:BC) [10:02:01:000]: Product: Contoso Tool -- A newer version of Contoso Tool is already installed.\nAction ended 10:02:01: NewerVersionInstalled. Return value 3.\n";
        let mut all = Vec::new();
        for day in [16, 18] {
            let name = format!("app_{day}.log");
            all.push(agent_start(1, day));
            all.push(toolkit(1, day, &name, 0)[..3].to_vec());
            all.push(msi(&format!("Logs/{name}"), day, "10:02", newer));
            all.push(log("appworkload", "AppWorkload.log", day, "10:09", &[
                "[Win32App][ExecutionActionHandler] Handler completed with action status: Failed.".into(),
            ]));
        }
        // the first one ran a second package, and that failed for another reason
        all.push(toolkit(1, 16, "second.log", 0)[..3].to_vec());
        all.push(msi("Logs/second.log", 16, "10:04", ""));
        assert_eq!(
            short(&rows(all)),
            [
                (NEWER, 1, None),
                (NEWER, 1, Some(ACTION)),
                (ACTION, 1, None),
            ]
        );
    }

    /// The detection before an uninstallation finds the app, and that is no
    /// success: the same uninstallation failed twice.
    #[test]
    fn the_app_an_uninstallation_finds_is_no_success() {
        let mut all = Vec::new();
        for day in [16, 18] {
            let mut start = agent_start(1, day);
            for e in &mut start {
                e.message = e.message.replace("type: Install", "type: Uninstall");
            }
            let found = log("appworkload", "AppWorkload.log", day, "09:50", &[format!("[Win32App][DetectionActionHandler] Detection for policy with id: {} resulted in action status: Success and detection state: Detected.", app(1))]);
            all.extend([found, start, agent_end(day, 1603, "Failed")]);
        }
        let r = rows(all);
        assert_eq!(short(&r), [(CODE, 4, None), (AGENT, 2, Some(CODE))]);
        assert!(r.iter().all(|x| x.standing.is_active()), "{r:?}");
    }

    /// A success only the log of the package tells parts them as well.
    #[test]
    fn a_success_the_agent_does_not_show_keeps_them_apart() {
        let mut good = toolkit(1, 18, "app_msi.log", 0);
        for e in &mut good {
            e.message = e.message.replace("install failed", "install completed");
        }
        let r = rows(vec![
            toolkit(1, 16, "app_msi.log", 1603),
            good,
            toolkit(1, 20, "app_msi.log", 1603),
        ]);
        let code: Vec<_> = (r.iter())
            .filter(|x| x.main.is_none())
            .map(|x| (x.rule.as_str(), x.count, x.standing))
            .collect();
        assert_eq!(
            code,
            [(CODE, 1, Standing::Active), (CODE, 1, Standing::Resolved)]
        );
    }

    /// A part stands under the finding of its own attempt, not under the other
    /// one of the same rule.
    #[test]
    fn a_part_belongs_to_the_finding_with_its_attempt() {
        let mut good = toolkit(1, 18, "app_msi.log", 0);
        for e in &mut good {
            e.message = e.message.replace("install failed", "install completed");
        }
        let all = [
            toolkit(1, 16, "app_msi.log", 1603),
            good,
            toolkit(1, 20, "app_msi.log", 1603),
        ];
        let (rules, _, hits) = judged(all.concat(), None);
        let parts: Vec<&Hit> = (hits.iter())
            .filter(|h| rules[h.rule].def.id == TOOLKIT)
            .collect();
        assert_eq!(parts.len(), 2);
        for h in parts {
            let main = &hits[h.belongs_to.expect("a main finding")];
            assert_eq!(main.events, h.events);
            assert_eq!(main.standing, h.standing);
        }
    }

    fn user(n: u32, day: u32) -> Vec<Event> {
        log("appworkload", "AppWorkload.log", day, "09:59", &[format!("[Win32App] ..................... Processing user session {n}, userId: 22222222-aaaa-4bbb-8ccc-{n:012}, userSID:  ..................... ")])
    }

    /// The same code for two users is not the same failure again: what only the
    /// log of one of them shows is not put under the other one.
    #[test]
    fn two_users_stay_apart() {
        let fail = |u: u32, day: u32| {
            let names = format!("app_{day}.log");
            let parts = [
                user(u, day),
                agent_start(1, day),
                toolkit(1, day, &names, 1603),
                agent_end(day, 1603, "Failed"),
            ];
            parts.concat()
        };
        let log = msi("Logs/app_18.log", 18, "10:02", "");
        let r = rows(vec![fail(1, 16), fail(2, 18), log.clone()]);
        let main: Vec<_> = (r.iter().filter(|x| x.main.is_none()))
            .map(|x| (x.rule.as_str(), x.count))
            .collect();
        assert_eq!(main, [(ACTION, 1), (CODE, 3)]);
        // the same user: one finding, also when one attempt does not say whose it is
        let r = rows(vec![fail(2, 16), fail(2, 18), log.clone()]);
        assert_eq!(r.iter().filter(|x| x.main.is_none()).count(), 1, "{r:?}");
        let nobody = fail(2, 16).split_off(1);
        let r = rows(vec![nobody, fail(2, 18), log]);
        assert_eq!(r.iter().filter(|x| x.main.is_none()).count(), 1, "{r:?}");
    }

    /// That another user got the app does not end the failure of the first one,
    /// when it failed again later; for an app installed for the device it does.
    #[test]
    fn the_success_of_another_user_ends_nothing() {
        let run = |account: &str, u: u32, day: u32, code: u32, result: &str| {
            let mut start = agent_start(1, day);
            start[1].message = start[1].message.replace("machine", account);
            let mut v = [user(u, day), start, agent_end(day, code, result)].concat();
            if code == 0 {
                v.extend(detection(1, day, "Detected"));
            }
            v
        };
        let r = |account: &str, second: u32| {
            rows(vec![
                run(account, 1, 16, 1603, "Failed"),
                run(account, second, 18, 0, "Success"),
                run(account, second, 20, 1603, "Failed"),
            ])
        };
        let done = |r: &[Row]| {
            r.iter()
                .filter(|x| x.standing == Standing::Resolved)
                .count()
        };
        assert_eq!(done(&r("user", 2)), 0, "{:?}", r("user", 2));
        assert_ne!(done(&r("user", 1)), 0, "{:?}", r("user", 1));
        assert_ne!(done(&r("machine", 2)), 0, "{:?}", r("machine", 2));
    }

    const REPORTED: &str = "INSTALL-NOT-DETECTED";
    const SEEN: &str = "DETECTION-AFTER-SUCCESS";

    fn detection(n: u32, day: u32, state: &str) -> Vec<Event> {
        log("appworkload", "AppWorkload.log", day, "10:10", &[format!("[Win32App][DetectionActionHandler] Detection for policy with id: {} resulted in action status: Success and detection state: {state}.", app(n))])
    }
    /// The agent reports the state of the app when the attempt is over.
    fn report(n: u32, day: u32, hm: &str, code: i64) -> Vec<Event> {
        log("appworkload", "AppWorkload.log", day, hm, &[format!("[Win32App][ReportingManager] Execution state for app with id: {} has been updated. Report delta: {{\"EnforcementErrorCode\":{{\"OldValue\":0,\"NewValue\":{code}}}}}", app(n))])
    }
    /// The installer succeeded and the app is not there afterwards.
    fn missing(n: u32, day: u32, reported: bool) -> Vec<Event> {
        let mut v = [
            agent_start(n, day),
            agent_end(day, 0, "Success"),
            detection(n, day, "NotDetected"),
        ]
        .concat();
        if reported {
            v.extend(report(n, day, "10:11", -2016345060));
        }
        v
    }

    /// What the agent reports and what its detection found are one failure (#134).
    #[test]
    fn an_app_that_is_not_found_afterwards_is_one_finding() {
        let r = rows(vec![missing(1, 16, true)]);
        assert_eq!(short(&r), [(SEEN, 1, Some(REPORTED)), (REPORTED, 1, None)]);
        // each of them alone says it, too
        let r = rows(vec![missing(1, 16, false)]);
        assert_eq!(short(&r), [(SEEN, 1, None)]);
        let r = rows(vec![report(1, 16, "10:11", -2016345060)]);
        assert_eq!(short(&r), [(REPORTED, 1, None)]);
        // several attempts: the one that knows all of them
        let r = rows(vec![missing(1, 16, false), missing(1, 18, true)]);
        assert_eq!(short(&r), [(SEEN, 2, None), (REPORTED, 1, Some(SEEN))]);
        assert!(r.iter().all(|x| x.standing.is_active()), "{r:?}");
        let r = rows(vec![missing(1, 16, true), missing(1, 18, true)]);
        assert_eq!(short(&r), [(SEEN, 2, Some(REPORTED)), (REPORTED, 2, None)]);
    }

    #[test]
    fn a_report_about_something_else_is_not_joined() {
        // another app
        let r = rows(vec![
            missing(1, 16, false),
            report(2, 16, "10:11", -2016345060),
        ]);
        assert_eq!(short(&r), [(SEEN, 1, None), (REPORTED, 1, None)]);
        // the next attempt has begun
        let r = rows(vec![
            missing(1, 16, false),
            agent_start(1, 18),
            report(1, 18, "10:05", -2016345060),
            agent_end(18, 0, "Success"),
            detection(1, 18, "Detected"),
        ]);
        assert!(r.iter().all(|x| x.main.is_none()), "{r:?}");
        // an attempt that found the app
        let r = rows(vec![
            agent_start(1, 16),
            agent_end(16, 0, "Success"),
            detection(1, 16, "Detected"),
            report(1, 16, "10:11", -2016345060),
        ]);
        assert_eq!(short(&r), [(REPORTED, 1, None)]);
    }

    /// A failed step does not say why the app of a successful installer is not
    /// found, and a report after a failed installer is not about that failure.
    #[test]
    fn a_missing_app_and_a_failed_installer_stay_apart() {
        let r = rows(vec![
            missing(1, 16, true),
            toolkit(1, 16, "app_msi.log", 0),
            msi("Logs/app_msi.log", 16, "10:02", ""),
        ]);
        assert_eq!(
            short(&r),
            [
                (SEEN, 1, Some(REPORTED)),
                (REPORTED, 1, None),
                (ACTION, 1, None)
            ]
        );
        let r = rows(vec![
            agent_start(1, 16),
            agent_end(16, 1603, "Failed"),
            report(1, 16, "10:11", -2016345060),
        ]);
        assert_eq!(
            short(&r),
            [(REPORTED, 1, None), (CODE, 2, None), (AGENT, 1, Some(CODE))]
        );
    }

    /// An attempt after which the app was not found.
    fn span(from: usize, to: usize) -> Span {
        Span {
            from,
            to,
            failed: false,
            missing: true,
            code: Some(0),
            over: false,
            user: String::new(),
            device: 0,
        }
    }

    /// Asked by its index, an attempt is the one a look at each of them finds:
    /// attempts that overlap, hold each other, end together, or are empty.
    #[test]
    fn the_index_finds_what_a_look_at_every_attempt_finds() {
        let mut seed = 7usize;
        let mut next = |n: usize| {
            seed = (seed * 1_103_515_245 + 12_345) % (1 << 31);
            (seed >> 8) % n
        };
        for _ in 0..300 {
            let count = next(8);
            let spans = (0..count).map(|_| {
                let from = 1 + next(20);
                span(from, (from + next(8)).saturating_sub(next(3)))
            });
            let spans: Vec<Span> = spans.collect();
            let a = Attempts::new(HashMap::from([(app(1), spans.clone())]), vec![true; 40]);
            for line in 0..40 {
                let all = (0..count).filter(|&i| spans[i].has(line));
                let all: Vec<usize> = all.collect();
                let one = (all.len() == 1).then(|| all[0]);
                assert_eq!(a.at(&app(1), line), one, "{line} {spans:?}");
                let ended = (0..count).filter(|&i| spans[i].to < line);
                let last = ended.max_by_key(|&i| spans[i].to);
                let after = last.filter(|_| all.is_empty());
                assert_eq!(a.reported_after(&app(1), line), after, "{line} {spans:?}");
            }
        }
        let a = Attempts::new(HashMap::new(), vec![true]);
        assert_eq!((a.at("x", 0), a.reported_after("x", 0)), (None, None));
    }

    /// A line without a time stands anywhere in the order: "after the attempt"
    /// means nothing for it.
    #[test]
    fn a_report_without_a_time_belongs_to_no_attempt() {
        let attempts = |timed: bool| {
            let spans = HashMap::from([(app(1), vec![span(0, 1)])]);
            Attempts::new(spans, vec![true, true, timed])
        };
        let of = |timed| attempts(timed).failed_at(&app(1), 2, Exactness::Detection);
        assert_eq!(of(true), Some(0));
        assert_eq!(of(false), None);
    }

    /// The part of a finding counts attempts, not the lines it shows for them.
    #[test]
    fn a_success_in_between_parts_the_missing_app() {
        let r = rows(vec![
            missing(1, 16, false),
            agent_start(1, 18),
            agent_end(18, 0, "Success"),
            detection(1, 18, "Detected"),
            missing(1, 20, true),
        ]);
        assert_eq!(
            short(&r),
            [
                (SEEN, 1, None),
                (SEEN, 1, Some(REPORTED)),
                (REPORTED, 1, None)
            ]
        );
        assert_eq!(r[0].standing, Standing::Resolved);
        assert!(r[1..].iter().all(|x| x.standing == Standing::Active));
    }

    /// The installer failed: that the app is not there follows from it.
    #[test]
    fn not_found_after_a_failed_installer_belongs_to_the_failure() {
        let r = rows(vec![
            agent_start(1, 16),
            report(1, 16, "10:08", -2016345060),
            agent_end(16, 1603, "Failed"),
        ]);
        assert_eq!(
            short(&r),
            [
                (REPORTED, 1, Some(CODE)),
                (CODE, 2, None),
                (AGENT, 1, Some(CODE))
            ]
        );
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
