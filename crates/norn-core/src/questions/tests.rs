use super::*;
use std::collections::BTreeSet;

#[test]
fn every_source_has_a_reason_and_says_what_is_assumed() {
    let mut ids = BTreeSet::new();
    for q in table() {
        assert!(ids.insert(&q.id), "{}", q.id);
        assert!(q.question.ends_with('?') && q.yes != q.no, "{}", q.id);
        assert!((0..=60).contains(&q.within), "{}", q.id);
        assert!(q.sources.len() > 1, "{}", q.id);
        let mut own = BTreeSet::new();
        for s in &q.sources {
            assert!(own.insert(&s.id), "{} {}", q.id, s.id);
            assert!(s.why.ends_with('.'), "{}", s.id);
            assert!(!s.refs.is_empty() || s.assumed.is_some(), "{}", s.id);
            let learn = |r: &String| r.starts_with("https://learn.microsoft.com/en-us/");
            assert!(s.refs.iter().all(learn), "{}", s.id);
        }
    }
    let asked: Vec<&str> = table().iter().map(|q| q.id.as_str()).collect();
    assert_eq!(
        asked,
        [
            "app-installed",
            "update-installed",
            "user-signed-in",
            "restart-due"
        ]
    );
}

/// A source without a reader would be promised and never read.
#[test]
fn every_source_is_read() {
    let listed: Vec<(&str, &str)> = (table().iter())
        .flat_map(|q| q.sources.iter().map(|s| (q.id.as_str(), s)))
        .filter(|(_, s)| s.entries.is_none())
        .map(|(q, s)| (q, s.id.as_str()))
        .collect();
    let read: BTreeSet<_> = super::read::BY_CODE.iter().copied().collect();
    assert_eq!(listed.iter().copied().collect::<BTreeSet<_>>(), read);
}

// ---- one question, by hand

const Q: usize = 0; // is the app installed

/// A result of the source at this place, with its minute; none without a time.
fn says(source: &str, yes: bool, minute: Option<i64>) -> Claim {
    let at = |m| (false, DateTime::<Utc>::UNIX_EPOCH + Duration::minutes(m));
    Claim {
        source: (table()[Q].sources.iter().position(|s| s.id == source)).unwrap(),
        yes,
        says: String::new(),
        place: Place::Entry(0, Vec::new()),
        at: minute.map(at),
        attempt: None,
        stands: Stands::Agrees,
    }
}
/// The answer and how each source stands to it, best source first.
fn judged(claims: &[Claim]) -> (Option<bool>, Vec<(&'static str, Stands)>) {
    let a = judge(Q, Subject::Device, String::new(), claims.to_vec());
    let of = |c: &Claim| (table()[Q].sources[c.source].id.as_str(), c.stands);
    (a.yes, a.claims.iter().map(of).collect())
}
use Stands::{Agrees, Disagrees, Earlier, Followed};

#[test]
fn sources_that_agree_follow_the_best_one() {
    let l = [
        says("package-exit", true, Some(9)),
        says("detection", true, Some(10)),
    ];
    let want = vec![("detection", Followed), ("package-exit", Agrees)];
    assert_eq!(judged(&l), (Some(true), want));
}

#[test]
fn the_order_decides_at_the_same_moment_only() {
    // the package wrote last, but within the minutes of the question
    let l = [
        says("agent-exit", false, Some(10)),
        says("package-exit", true, Some(15)),
    ];
    let want = vec![("agent-exit", Followed), ("package-exit", Disagrees)];
    assert_eq!(judged(&l), (Some(false), want));
    // a newer result of the weaker source is another moment
    let l = [
        says("agent-exit", false, Some(10)),
        says("package-exit", true, Some(16)),
    ];
    let want = vec![("agent-exit", Earlier), ("package-exit", Followed)];
    assert_eq!(judged(&l), (Some(true), want));
    // in one attempt it is the same moment, however long it took
    let mut l = l;
    l.iter_mut().for_each(|c| c.attempt = Some(3));
    let want = vec![("agent-exit", Followed), ("package-exit", Disagrees)];
    assert_eq!(judged(&l), (Some(false), want));
    // and in two attempts it is not
    l[1].attempt = Some(4);
    assert_eq!(judged(&l).0, Some(true));
}

/// The check before the installation says nothing about what came of it.
#[test]
fn a_look_before_a_change_is_out_of_date() {
    let mut l = [
        says("detection", false, Some(9)),
        says("agent-exit", true, Some(10)),
    ];
    let want = vec![("detection", Earlier), ("agent-exit", Followed)];
    assert_eq!(judged(&l), (Some(true), want.clone()));
    l.iter_mut().for_each(|c| c.attempt = Some(0));
    assert_eq!(judged(&l), (Some(true), want));
}

#[test]
fn a_state_without_a_time_stands_against_no_entry() {
    for source in ["detection", "stored-state"] {
        let l = [
            says(source, false, None),
            says("package-exit", true, Some(1)),
        ];
        let (yes, mut stands) = judged(&l);
        stands.sort_by_key(|x| x.1 == Disagrees);
        assert_eq!(yes, Some(true), "{source}");
        assert_eq!(stands, [("package-exit", Followed), (source, Disagrees)]);
    }
    // also not against a weak one, and alone it is all there is
    let l = [
        says("stored-state", false, None),
        says("msi-log", true, Some(1)),
    ];
    assert_eq!(judged(&l).0, Some(true));
    let l = [says("stored-state", false, None)];
    assert_eq!(judged(&l), (Some(false), vec![("stored-state", Followed)]));
}

#[test]
fn a_weak_source_is_followed_only_alone() {
    let l = [
        says("msi-log", false, Some(500)),
        says("package-exit", true, Some(1)),
    ];
    let want = vec![("package-exit", Followed), ("msi-log", Disagrees)];
    assert_eq!(judged(&l), (Some(true), want));
    assert_eq!(judged(&l[..1]).0, Some(false));
}

#[test]
fn clocks_that_cannot_be_compared_leave_it_open() {
    let mut l = [
        says("agent-exit", false, Some(10)),
        says("package-exit", true, Some(10)),
    ];
    l[1].at = l[1].at.map(|(_, t)| (true, t));
    let want = vec![("agent-exit", Disagrees), ("package-exit", Disagrees)];
    assert_eq!(judged(&l), (None, want));
    l[1].yes = false;
    assert_eq!(judged(&l).0, Some(false));
}

#[test]
fn results_at_the_very_same_time() {
    // both sides stand there, the order decides
    let l = [
        says("detection", false, Some(10)),
        says("agent-exit", true, Some(10)),
    ];
    let want = vec![("detection", Followed), ("agent-exit", Disagrees)];
    assert_eq!(judged(&l), (Some(false), want.clone()));
    // neither is the earlier one, not even in two attempts
    let mut l = l;
    (l[0].attempt, l[1].attempt) = (Some(1), Some(2));
    assert_eq!(judged(&l), (Some(false), want));
}

#[test]
fn a_better_source_that_an_older_result_has_is_named() {
    let a = |l: &[Claim]| judge(Q, Subject::Device, String::new(), l.to_vec());
    let of = |a: &Answer| a.replaced().collect::<Vec<_>>();
    let l = [
        says("agent-exit", false, Some(10)),
        says("package-exit", true, Some(60)),
    ];
    assert_eq!(of(&a(&l)), [0]);
    // a check before the installation is no other opinion, nor is a weaker source
    let l = [
        says("detection", false, Some(9)),
        says("agent-exit", true, Some(60)),
        says("package-exit", false, Some(1)),
    ];
    assert_eq!(a(&l).yes, Some(true));
    assert!(of(&a(&l)).is_empty());
}

// ---- whole packages

use crate::evidence::judge_tests::{line, report};
use crate::report::Report;

const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const OTHER: &str = "11111111-aaaa-4bbb-8ccc-000000000002";
const DEVICE: &str = "00000000-0000-0000-0000-000000000000";
const KIM: &str = "22222222-aaaa-4bbb-8ccc-000000000001";
const LEE: &str = "22222222-aaaa-4bbb-8ccc-000000000002";
/// A rule nothing matches; the built-in ones are there as always.
const NO_RULE: &str = r"
- { id: T-NONE, severity: context, reason: r, title: t, cause: c, fix: f, match: { regex: 'nothing like it' }, tests: { match: ['nothing like it'] } }
";

fn session(user: &str, day: u32, time: &str) -> String {
    line(day, time, &format!("[Win32App] ..................... Processing user session 1, userId: {user}, userSID:  ..................... "))
}
fn detection(app: &str, day: u32, time: &str, found: &str) -> String {
    line(day, time, &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {app} resulted in action status: Success and detection state: {found}."))
}
/// An installation in the session of a user, up to the result of the agent.
fn agent(app: &str, user: &str, day: u32, code: &str) -> String {
    let text = if code == "0" { "Success" } else { "Failed" };
    let account = if user == DEVICE { "machine" } else { "user" };
    session(user, day, "09:59:00")
        + &line(day, "10:00:00", &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {app} and version: 1."))
        + &line(day, "10:00:01", &format!("[Win32App] Launch Win32AppInstaller in {account} session"))
        + &line(day, "10:09:00", &format!("[Win32App] lpExitCode {code}"))
        + &line(day, "10:09:01", &format!("[Win32App] lpExitCode is defined as {text}"))
        + &line(day, "10:09:02", &format!("[Win32App][ExecutionActionHandler] Handler completed with action status: {text}."))
}
fn toolkit(app: &str, day: u32, time: &str, code: &str) -> String {
    let l = |t: &str, m: String| line(day, t, &m).replace("AppWorkload", "Contoso_1.0");
    l("10:02:00", format!("[Initialization] :: Script [C:\\Windows\\IMECache\\{app}_1\\Deploy-Application.ps1] dot-source invoking"))
        + &l(time, format!("[Installation] :: Contoso_1.0 Installation completed with exit code [{code}]."))
}
fn registry(app: &str, revision: u32, code: &str) -> String {
    format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\IntuneManagementExtension\\Win32Apps\\{DEVICE}\\{app}_{revision}\\EnforcementStateMessage]\r\n\"EnforcementStateMessage\"=\"{{\\\"EnforcementState\\\":5000,\\\"ErrorCode\\\":{code}}}\"\r\n")
}
const LOG: &str = "AppWorkload.log";
const TOOLKIT: &str = "Contoso_1.0_PSAppDeployToolkit_Install.log";

fn package(files: &[(&str, String)]) -> Report {
    let r = report(NO_RULE, files);
    assert_eq!(crate::check::contradictions(&r), []);
    r
}
/// The answers to a question.
fn asked<'a>(r: &'a Report, id: &str) -> &'a [AnswerOut] {
    let q = r.questions.iter().find(|q| q.id == id);
    q.map_or(&[], |q| &q.answers)
}
/// Answer, then line of the source and how it stands, best source first.
fn seen(a: &AnswerOut) -> (&str, Vec<(usize, Stands)>) {
    let of = |c: &ClaimOut| (c.line, c.stands);
    (a.answer.as_str(), a.sources.iter().map(of).collect())
}
fn texts(r: &Report) -> [(&'static str, String); 4] {
    [
        ("markdown", crate::render::markdown(r)),
        ("html", crate::render::html(r)),
        ("handoff", crate::render::llm(r)),
        ("console", console(&r.questions).join("\n")),
    ]
}

#[test]
fn both_sides_stand_in_every_report_and_only_once() {
    // the agent does not hear of the failure the package wrote down
    let log = agent(APP, DEVICE, 20, "0") + &detection(APP, 20, "10:10:00", "Detected");
    let r = package(&[(LOG, log), (TOOLKIT, toolkit(APP, 20, "10:08:00", "1603"))]);
    let [a] = asked(&r, "app-installed") else {
        panic!("{:?}", r.questions);
    };
    assert_eq!(
        seen(a),
        ("yes", vec![(7, Followed), (4, Agrees), (2, Disagrees)])
    );
    assert!(a.text.contains("installed. Followed: Detection by the agent: Detected (AppWorkload.log:7, 2026-12-20 10:10:00"), "{}", a.text);
    let other = "Says otherwise: Exit code in the log of the package: exit code 1603 (Contoso_1.0_PSAppDeployToolkit_Install.log:2, 2026-12-20 10:08:00";
    assert!(a.notes[0].starts_with(other), "{:?}", a.notes);
    let same = "Says the same: Exit code the agent got: exit code 0, defined as Success (AppWorkload.log:4, ";
    assert!(a.notes[1].starts_with(same), "{:?}", a.notes);
    // the same contradiction is not listed a second time
    assert_eq!(r.contradictions.len(), 1);
    assert_eq!(
        r.contradictions[0].answered_by.as_deref(),
        Some("app-installed")
    );
    assert_eq!(a.contradictions, [0]);
    for (what, text) in texts(&r) {
        let other = "Says otherwise: Exit code in the log of the package: exit code 1603 (";
        assert_eq!(text.matches(other).count(), 1, "{what}");
        assert!(!text.contains("the log of the package says"), "{what}");
        assert!(text.contains(TITLE), "{what}");
        assert!(!text.contains(crate::contradict::TITLE), "{what}");
        assert!(text.contains("compare the wrapper script"), "{what}");
    }
    // the finding of the package log rests on the other side
    assert!(!a.findings.is_empty());
    let last = a.notes.last().unwrap();
    assert!(
        last.contains("not followed here: ") && last.contains("1603"),
        "{last}"
    );
}

#[test]
fn a_better_source_that_is_missing_is_named() {
    let r = package(&[(TOOLKIT, toolkit(APP, 20, "10:08:00", "0"))]);
    let a = &asked(&r, "app-installed")[0];
    assert_eq!(seen(a), ("yes", vec![(2, Followed)]));
    let missing = "Detection by the agent (not in this package)";
    assert_eq!(a.better_without[0], missing);
    assert!(a.notes[0].contains(missing), "{:?}", a.notes);
    let q = &r.questions[0];
    assert!(q
        .summary
        .contains("Not in this package: Detection by the agent;"));
    // the log is there, and says nothing about it
    let r = package(&[(LOG, agent(APP, DEVICE, 20, "0"))]);
    let a = &asked(&r, "app-installed")[0];
    assert_eq!(a.better_without, ["Detection by the agent"]);
}

#[test]
fn a_stored_state_never_beats_the_log() {
    let log = agent(APP, DEVICE, 20, "0");
    let r = package(&[(LOG, log.clone()), ("ime.reg", registry(APP, 1, "1603"))]);
    let a = &asked(&r, "app-installed")[0];
    assert_eq!(seen(a), ("yes", vec![(4, Followed), (4, Disagrees)]));
    assert!(
        a.notes
            .iter()
            .any(|n| n.contains("error code 0x00000643 is stored (ime.reg:4, without a time)")),
        "{:?}",
        a.notes
    );
    // of another revision or app it says nothing about this one
    for reg in [registry(APP, 2, "1603"), registry(OTHER, 1, "1603")] {
        let r = package(&[(LOG, log.clone()), ("ime.reg", reg)]);
        let l = asked(&r, "app-installed");
        assert_eq!(l.len(), 2);
        assert!(
            l.iter().all(|a| !a.disputed && a.sources.len() == 1),
            "{l:?}"
        );
    }
    // it reports the attempt before: that is no other opinion
    let log = agent(APP, DEVICE, 19, "1603") + &agent(APP, DEVICE, 20, "0");
    let r = package(&[(LOG, log), ("ime.reg", registry(APP, 1, "1603"))]);
    assert_eq!(seen(&asked(&r, "app-installed")[0]).1, [(10, Followed)]);
}

#[test]
fn users_and_apps_are_answered_apart() {
    let log = agent(APP, KIM, 19, "1603")
        + &detection(APP, 19, "10:10:00", "NotDetected")
        + &agent(APP, LEE, 20, "0")
        + &detection(APP, 20, "10:10:00", "Detected");
    let r = package(&[(LOG, log)]);
    let l = asked(&r, "app-installed");
    assert_eq!(l.len(), 2, "{l:?}");
    let answers: Vec<&str> = l.iter().map(|a| a.answer.as_str()).collect();
    assert_eq!(answers, ["no", "yes"]);
    assert!(l.iter().all(|a| !a.disputed && a.user.is_some()));
    // masked like every id of a user
    assert!(texts(&r)
        .iter()
        .all(|(_, t)| !t.contains(KIM) && !t.contains(LEE)));
    let log = agent(APP, DEVICE, 20, "0") + &agent(OTHER, DEVICE, 20, "1603").replace("10:", "11:");
    let r = package(&[(LOG, log)]);
    let l = asked(&r, "app-installed");
    assert_eq!((l.len(), l.iter().filter(|a| a.disputed).count()), (2, 0));
}

#[test]
fn a_newer_result_of_the_package_counts() {
    let log = agent(APP, DEVICE, 19, "1603") + &detection(APP, 19, "10:10:00", "NotDetected");
    let r = package(&[(LOG, log), (TOOLKIT, toolkit(APP, 20, "10:08:00", "0"))]);
    let a = &asked(&r, "app-installed")[0];
    assert_eq!(
        seen(a),
        ("yes", vec![(7, Earlier), (4, Earlier), (2, Followed)])
    );
    assert!(!a.disputed);
}

#[test]
fn an_uninstallation_that_worked_leaves_no_app() {
    let log = agent(APP, DEVICE, 20, "0").replace("type: Install", "type: Uninstall");
    let r = package(&[(LOG, log.clone())]);
    assert_eq!(asked(&r, "app-installed")[0].answer, "no");
    let r = package(&[(LOG, log + &detection(APP, 20, "10:10:00", "Detected"))]);
    let a = &asked(&r, "app-installed")[0];
    assert_eq!(seen(a), ("yes", vec![(7, Followed), (4, Disagrees)]));
}

/// The assignment can define a code as a success; the package writes the same one.
#[test]
fn a_code_means_what_the_assignment_says() {
    let log = agent(APP, DEVICE, 20, "5").replace("defined as Failed", "defined as Success");
    let r = package(&[(LOG, log), (TOOLKIT, toolkit(APP, 20, "10:08:00", "5"))]);
    let a = &asked(&r, "app-installed")[0];
    assert_eq!(seen(a), ("yes", vec![(4, Followed), (2, Agrees)]));
}

/// A contradiction of an earlier attempt: the answer follows a newer result and
/// does not list one of the sides.
#[test]
fn a_contradiction_the_answer_does_not_list_stays() {
    let start = format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.");
    let log = agent(APP, DEVICE, 19, "0")
        + &line(20, "10:59:00", &start)
        + &detection(APP, 20, "11:00:00", "Detected");
    let r = package(&[
        (LOG, log),
        (TOOLKIT, toolkit(APP, 19, "10:08:00", "1603")),
        ("ime.reg", registry(APP, 1, "1618")),
    ]);
    let a = &asked(&r, "app-installed")[0];
    assert!(a.disputed, "{a:?}");
    let c = r.contradictions.iter();
    let c: Vec<_> = c.filter(|c| c.sides[0].says.contains("package")).collect();
    assert_eq!(c.len(), 1);
    assert_eq!(c[0].answered_by, None);
    for (what, text) in texts(&r).iter().take(3) {
        assert!(text.contains("the log of the package says"), "{what}");
    }
}

/// The package removes the old version first; its exit code says nothing about the
/// new one.
#[test]
fn the_removal_of_another_version_is_no_installation() {
    let away = toolkit(APP, 20, "10:03:00", "0")
        .replace("Installation completed", "Uninstallation completed");
    let r = package(&[
        (LOG, agent(APP, DEVICE, 20, "1603")),
        (TOOLKIT, away.clone()),
    ]);
    let a = &asked(&r, "app-installed")[0];
    assert_eq!(seen(a), ("no", vec![(4, Followed)]));
    // alone it says that the app was removed
    let r = package(&[(TOOLKIT, away)]);
    assert_eq!(asked(&r, "app-installed")[0].answer, "no");
}

/// Two installations run at the same time, of one the log does not say for whom: the
/// line of the package belongs to neither, but it says itself that it is a removal.
#[test]
fn a_removal_that_belongs_to_no_attempt() {
    let start = |time: &str| {
        line(20, time, &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1."))
            + &line(20, time, "[Win32App] Launch Win32AppInstaller in machine session")
    };
    let of = |what: &str| {
        let own = toolkit(APP, 20, "10:03:00", "0").replace("Installation completed", what);
        let log = start("09:58:00") + &session(KIM, 20, "09:59:00") + &start("10:00:00");
        let r = package(&[(LOG, log), (TOOLKIT, own)]);
        let a = asked(&r, "app-installed").iter();
        a.map(|a| a.answer.clone()).collect::<Vec<_>>()
    };
    assert_eq!(of("Installation completed"), ["yes"]);
    assert_eq!(of("Uninstallation completed"), ["no"]);
}

/// A new attempt that waits or runs has error code 0 in the registry as well.
#[test]
fn a_stored_state_without_a_result_says_nothing() {
    let of = |state: &str| {
        let reg = registry(APP, 1, "0").replace("5000", state);
        let r = package(&[(LOG, agent(APP, DEVICE, 20, "1603")), ("ime.reg", reg)]);
        asked(&r, "app-installed")[0].sources.len()
    };
    assert_eq!((of("2000"), of("5000"), of("1000")), (1, 1, 2));
    // an installer that asks for a restart has installed the app
    let r = package(&[("ime.reg", registry(APP, 1, "3010").replace("5000", "1003"))]);
    assert_eq!(asked(&r, "app-installed")[0].answer, "yes");
}

#[test]
fn a_newer_attempt_without_a_result_is_named() {
    let start = |day| {
        line(day, "12:00:00", &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1."))
    };
    let of = |log: String| {
        let r = package(&[(LOG, log)]);
        asked(&r, "app-installed")[0].notes.join("\n")
    };
    let note = "A newer attempt started after that and has no result in the logs (AppWorkload.log:7, 2026-12-21 12:00:00";
    let notes = of(agent(APP, DEVICE, 20, "0") + &start(21));
    assert!(notes.contains(note), "{notes}");
    assert!(!of(agent(APP, DEVICE, 20, "0")).contains("attempt"));
    // the exit code is the last line of the attempt
    let cut: String = agent(APP, DEVICE, 20, "0")
        .lines()
        .take(4)
        .map(|l| format!("{l}\n"))
        .collect();
    let notes = of(cut);
    assert!(
        notes.contains("The flow of the app is called \"Started\""),
        "{notes}"
    );
}

/// The short lists end after ten answers, a contradiction does not.
#[test]
fn every_contradiction_is_listed() {
    let id = |n: usize| format!("11111111-aaaa-4bbb-8ccc-0000000001{n:02}");
    let mut log = String::new();
    let mut files = Vec::new();
    for n in 0..12 {
        log += &agent(&id(n), DEVICE, 20, "0").replace("\"10:", &format!("\"{:02}:", n + 10));
        let own =
            toolkit(&id(n), 20, "10:08:00", "1603").replace("\"10:", &format!("\"{:02}:", n + 10));
        files.push((format!("App{n}_PSAppDeployToolkit_Install.log"), own));
    }
    let mut all = vec![(LOG, log)];
    all.extend(files.iter().map(|(n, t)| (n.as_str(), t.clone())));
    let r = package(&all);
    assert_eq!(r.contradictions.len(), 12);
    assert!(r.contradictions.iter().all(|c| c.answered_by.is_some()));
    for (what, text) in texts(&r) {
        assert_eq!(
            text.matches("compare the wrapper script").count(),
            12,
            "{what}"
        );
    }
}

/// Without a dispute the handoff has one line per question.
#[test]
fn the_handoff_is_short_where_sources_agree() {
    let r = package(&[(LOG, agent(APP, DEVICE, 20, "0"))]);
    let text = crate::render::llm(&r);
    assert!(text.contains("- Is the app installed? 1 answer, sources disagree in 0."));
    assert!(!text.contains(INTRO) && !text.contains("Order: 1."));
    let text = crate::render::markdown(&r);
    assert!(text.contains(INTRO));
    assert!(text.contains("3. Exit code in the log of the package*; "));
    assert!(text.contains("(* rests on an assumption, see docs/RULES.md)"));
}

// ---- updates

use crate::model::Event;
use crate::restarts::list::tests::{entry, installed, servicing};

const TITLE_OF: &str = "2026-12 Cumulative Update for Windows 11 (KB5000001)";
fn failed(at: &str) -> Event {
    entry("Microsoft-Windows-WindowsUpdateClient", "20", at, &format!("errorCode=0x800f0922; updateTitle={TITLE_OF}; updateGuid={{11111111-aaaa-4bbb-8ccc-000000000001}}; updateRevisionNumber=1"))
}
fn trace(at: &str, text: &str) -> Event {
    let mut e = entry("x", "0", at, "");
    e.source = "etl:windowsupdate".into();
    e.message = format!("[ETW] Microsoft.Windows.Update.Orchestrator.WuProvider · {text}");
    e
}
/// Subject, answer and how each source stands.
type Judged = (Subject, Option<bool>, Vec<(usize, Stands)>);
fn updates(events: Vec<Event>) -> Vec<Judged> {
    let mut events = events;
    for (i, e) in events.iter_mut().enumerate() {
        e.idx = i;
    }
    let of = |a: Answer| {
        let l = a.claims.iter().map(|c| (c.source, c.stands)).collect();
        (a.subject, a.yes, l)
    };
    super::read::updates(&events, 0)
        .into_iter()
        .map(of)
        .collect()
}

#[test]
fn servicing_and_windows_update_are_tied_by_the_kb_number() {
    let title = Subject::Named(TITLE_OF.into());
    let l = updates(vec![
        failed("16 10:05:00"),
        servicing("2", "16 10:00:00", "KB5000001"),
    ]);
    let want = vec![(0, Followed), (1, Disagrees)];
    assert_eq!(l, [(title.clone(), Some(true), want)]);
    // days later it is another installation
    let l = updates(vec![
        failed("18 10:05:00"),
        servicing("2", "16 10:00:00", "KB5000001"),
    ]);
    assert_eq!(l, [(title, Some(false), vec![(0, Earlier), (1, Followed)])]);
    // another update
    let l = updates(vec![
        failed("16 10:05:00"),
        servicing("2", "16 10:00:00", "KB5000002"),
    ]);
    assert_eq!(l.len(), 2);
}

#[test]
fn the_last_entry_of_a_source_counts() {
    let l = updates(vec![
        failed("16 09:00:00"),
        installed("16 09:01:00", TITLE_OF),
    ]);
    assert_eq!(
        (l[0].1, l[0].2.as_slice()),
        (Some(true), &[(1, Followed)][..])
    );
}

/// One source with two clocks: which entry is the newer one is not known.
#[test]
fn a_source_with_two_clocks_is_not_put_in_an_order() {
    let mut later = installed("16 11:00:00", TITLE_OF);
    later.tz = crate::model::TzBasis::Unknown;
    let l = updates(vec![failed("16 09:00:00"), later]);
    assert_eq!(l[0].1, None);
    assert_eq!(l[0].2, [(1, Disagrees), (1, Disagrees)]);
}

#[test]
fn a_step_of_the_trace_stands_below_the_event_log() {
    let id = "11111111-aaaa-4bbb-8ccc-000000000001";
    let ok = format!(
        "Commit: wilActivity.hresult=0; update={id}:1; scenario=Completed; disposition=succeeded"
    );
    let l = updates(vec![trace("16 10:01:00", &ok), failed("16 10:00:00")]);
    assert_eq!(
        (l[0].1, l[0].2.as_slice()),
        (Some(false), &[(1, Followed), (2, Disagrees)][..])
    );
    let bad = format!("DriverInstallResult: updateId={id}; hr=0x800F0922");
    let l = updates(vec![trace("16 10:01:00", &bad)]);
    assert_eq!(
        (l[0].1, l[0].2.as_slice()),
        (Some(false), &[(2, Followed)][..])
    );
}

// ---- sign-in and restart

fn dsreg(account: &str, prt: &str, more: &str) -> String {
    format!("| Device State |\r\n AzureAdJoined : YES\r\n Device Name : PC-4711\r\n Executing Account Name : {account}\r\n AzureAdPrt : {prt}\r\n{more}")
}
const KIM_NAME: &str = "CONTOSO\\kim, kim@contoso.example";

#[test]
fn the_token_says_whether_the_user_is_signed_in() {
    let log = session(KIM, 20, "10:00:00");
    let of = |status: String| {
        let r = package(&[(LOG, log.clone()), ("dsregcmd_status.txt", status)]);
        let l = asked(&r, "user-signed-in").to_vec();
        assert!(texts(&r).iter().all(|(_, t)| !t.contains("kim")));
        l
    };
    // with a time next to the session: the better source
    let time = " Client Time : 2026-12-20 10:02:00.000 UTC\r\n";
    let l = of(dsreg(KIM_NAME, "NO", time));
    assert_eq!(seen(&l[0]), ("no", vec![(0, Followed), (1, Disagrees)]));
    let one = "The agent knows the user by an id, dsregcmd by a name";
    assert!(l[0].notes.iter().any(|n| n.starts_with(one)), "{l:?}");
    // a later session does not hide that there was no token
    let l = of(dsreg(
        KIM_NAME,
        "NO",
        " Client Time : 2026-12-20 08:00:00.000 UTC\r\n",
    ));
    assert_eq!(seen(&l[0]), ("yes", vec![(0, Earlier), (1, Followed)]));
    let before =
        "A better source said otherwise earlier: dsregcmd /status, run as the user: AzureAdPrt: NO";
    assert!(l[0].notes.iter().any(|n| n.starts_with(before)), "{l:?}");
    // without one it does not stand against the log
    let l = of(dsreg(KIM_NAME, "NO", ""));
    assert_eq!(seen(&l[0]), ("yes", vec![(0, Disagrees), (1, Followed)]));
    // run as SYSTEM it is about nobody
    let l = of(dsreg("NT AUTHORITY\\SYSTEM, ", "NO", time));
    assert_eq!(seen(&l[0]), ("yes", vec![(1, Followed)]));
    assert_eq!(l[0].better_without.len(), 2);
}

#[test]
fn several_users_are_not_taken_for_one() {
    let log = session(KIM, 20, "10:00:00") + &session(LEE, 20, "11:00:00");
    let r = package(&[
        (LOG, log),
        ("dsregcmd_status.txt", dsreg(KIM_NAME, "NO", "")),
    ]);
    let l = asked(&r, "user-signed-in");
    assert_eq!(l.len(), 3);
    assert!(
        l.iter().all(|a| !a.disputed && a.sources.len() == 1),
        "{l:?}"
    );
}

fn facts(set: bool) -> String {
    format!("{{\"reboot\": {{\"pending\": {{\"cbs_reboot_pending\": {set}, \"wu_reboot_required\": false}}}}}}")
}

#[test]
fn a_restart_that_was_asked_for() {
    let log = agent(APP, DEVICE, 20, "3010").replace("defined as Failed", "defined as SoftReboot");
    let of = |set: bool| {
        let made = r#"{"engine": "norn-collect", "generated": "2026-12-20 13:00:00 +01:00", "steps": [], "files": []}"#;
        let r = package(&[
            (LOG, log.clone()),
            ("collector-log.json", made.into()),
            ("system.json", facts(set)),
        ]);
        asked(&r, "restart-due").to_vec()
    };
    // no sign is no proof
    assert_eq!(
        seen(&of(false)[0]),
        ("yes", vec![(4, Followed), (0, Disagrees)])
    );
    // the signs are the latest look at the device
    let a = &of(true)[0];
    assert_eq!(seen(a), ("yes", vec![(0, Followed), (4, Agrees)]));
    assert!(
        a.text
            .ends_with("(system.json, made 2026-12-20 12:00:00 UTC)"),
        "{}",
        a.text
    );
    // nothing asked for one
    let r = package(&[(LOG, agent(APP, DEVICE, 20, "0"))]);
    assert_eq!(asked(&r, "restart-due").len(), 0);
}
