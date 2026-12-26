//! For whom an attempt of an app counts. An app that is installed for the device
//! is there for everyone. One that is installed in the session of a user is there
//! for this user only: that somebody else got it says nothing about the others.
//!
//! What decides is the account of the attempt ([`crate::model::ExecContext`]), not
//! the session alone: the agent works for a user also when it installs for the
//! device. Where no line names the account, the users are kept apart. A success of
//! somebody else is then no proof, and a failure that may still be there is not
//! called resolved.
//!
//! All of this matters only if the logs show the app for two users or more.

use crate::flows;
use crate::model::{Account, AppAttempt, Flow, FlowStep};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

/// Whose a line or an attempt is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Owner<'a> {
    /// Installed for the device: counts for everyone.
    Device,
    /// The session of one user, "user <id>".
    User(&'a str),
    /// Installed in the session of a user the logs do not name.
    SomeUser,
    /// The logs do not tell, or they show one user at most.
    Unknown,
}

impl Owner<'_> {
    /// Whether a success of `by` ends a failure of this one. Of several users, a
    /// success nobody can be told for proves nothing for a certain one.
    pub fn helped_by(self, by: Owner) -> bool {
        match self {
            _ if by == Owner::Device => true,
            Owner::Device | Owner::Unknown => true,
            Owner::User(_) => self == by,
            Owner::SomeUser => false,
        }
    }
}

/// What the logs show per user; empty unless there are two or more.
#[derive(Debug, Clone, Default)]
pub struct Users {
    /// Line -> session of the user the agent worked for.
    lines: BTreeMap<usize, Arc<str>>,
    /// The flow as it was for each user, with what was done for the device.
    /// Behind "" what was done for the device alone.
    views: BTreeMap<String, Flow>,
}

impl Users {
    /// The logs show the app for one user at most.
    pub fn is_one(&self) -> bool {
        self.lines.is_empty()
    }

    /// The session a line of the app stands in; none with one user, or if no line
    /// names it.
    pub fn session(&self, event: usize) -> Option<&str> {
        self.lines.get(&event).map(|s| &**s)
    }
}

/// A user for whom the last attempt failed.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StillFailed {
    /// Session, "user <id>".
    pub session: String,
    pub outcome: String,
    /// Time of the last failure; none if the logs give no time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failed: Option<String>,
}

/// Take the flow apart by user, before its steps are put together. `lines`: the
/// session of each of its lines.
pub fn split(f: &mut Flow, mut lines: BTreeMap<usize, Arc<str>>) {
    lines.retain(|_, s| s.starts_with("user "));
    let names: BTreeSet<Arc<str>> = lines.values().cloned().collect();
    if names.len() < 2 {
        return;
    }
    f.users.lines = lines;
    let mut views = BTreeMap::new();
    for name in names.iter().map(|n| &**n).chain([""]) {
        let mine = |s: &&FlowStep| match of_line(f, s.event) {
            Owner::Device => true,
            Owner::User(u) => u == name,
            _ => false,
        };
        let mut view = flows::new_flow(&f.id, &f.kind);
        view.steps = f.steps.iter().filter(mine).cloned().collect();
        flows::dedupe_steps(&mut view);
        view.outcome = flows::outcome(&view);
        views.insert(name.to_string(), view);
    }
    f.users.views = views;
}

/// The users for whom the app failed last, where the outcome of the flow does not
/// say it: it is the one of the last attempt, whoever that was for.
pub fn still_failed(f: &Flow, time: &dyn Fn(usize) -> Option<String>) -> Vec<StillFailed> {
    let views = f.users.views.iter().filter(|(name, _)| !name.is_empty());
    let out: Vec<StillFailed> = views
        .filter(|(_, v)| flows::failed_outcome(&v.outcome))
        .map(|(name, v)| StillFailed {
            session: name.clone(),
            outcome: v.outcome.clone(),
            last_failed: flows::failures(v).last().and_then(|s| time(s.event)),
        })
        .collect();
    match flows::failed_outcome(&f.outcome) && out.len() < 2 {
        true => Vec::new(),
        false => out,
    }
}

pub fn of_attempt<'a>(f: &'a Flow, a: &'a AppAttempt) -> Owner<'a> {
    if f.users.lines.is_empty() {
        return Owner::Unknown;
    }
    let account = a.execution.as_ref().map(|x| x.account);
    match (account, flows::user_of(a)) {
        (Some(Account::System), _) => Owner::Device,
        (Some(Account::User), "") => Owner::SomeUser,
        (_, "") => Owner::Unknown,
        (_, user) => Owner::User(user),
    }
}

/// Whose a line of the flow is: the one of its attempt. What the agent writes
/// about the app between two attempts belongs to the last one of that session.
pub fn of_line(f: &Flow, event: usize) -> Owner<'_> {
    if f.users.lines.is_empty() {
        return Owner::Unknown;
    }
    let session = f.users.lines.get(&event).map(|s| &**s);
    let same = |a: &&AppAttempt| session.is_none_or(|s| flows::user_of(a) == s);
    let within = |a: &&AppAttempt| (a.first..=a.last).contains(&event);
    let owners: BTreeSet<Owner> = (f.attempts.iter().filter(within).filter(same))
        .map(|a| of_attempt(f, a))
        .collect();
    match (owners.first(), owners.len()) {
        (Some(one), 1) => return *one,
        (Some(_), _) => return Owner::SomeUser,
        _ => {}
    }
    let Some(session) = session else {
        return Owner::Unknown;
    };
    let before = f.attempts.iter().filter(|a| a.last < event).filter(same);
    match before.max_by_key(|a| a.last) {
        Some(a) => of_attempt(f, a),
        None => Owner::User(session),
    }
}

/// The flow for each user the logs show, with the session of the user; one with ""
/// if they show one at most. Lines nobody can be told for are in none of them.
pub(crate) fn sessions(f: &Flow) -> Vec<(&str, &Flow)> {
    if f.users.is_one() {
        return vec![("", f)];
    }
    let views = f.users.views.iter().filter(|(name, _)| !name.is_empty());
    views.map(|(name, view)| (name.as_str(), view)).collect()
}

/// The part of the flow that says whether what a line reports is over.
pub fn view(f: &Flow, event: usize) -> &Flow {
    let name = match of_line(f, event) {
        Owner::User(name) => name,
        Owner::SomeUser => "",
        Owner::Device | Owner::Unknown => return f,
    };
    f.users.views.get(name).unwrap_or(f)
}

#[cfg(test)]
mod tests {
    use crate::analyze::judged;
    use crate::assess::Standing;
    use crate::model::{Event, Severity};
    use crate::parse::cmtrace;

    const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
    const CODE: &str = "WIN32-EXIT-1603";

    /// A success nobody can be told for proves nothing for a certain user.
    #[test]
    fn a_success_without_an_owner_helps_no_certain_user() {
        use super::Owner::{Device, SomeUser, Unknown, User};
        for (by, helps) in [
            (User("user 1"), true),
            (Device, true),
            (User("user 2"), false),
            (SomeUser, false),
            (Unknown, false),
        ] {
            assert_eq!(User("user 1").helped_by(by), helps, "{by:?}");
        }
    }

    fn log(day: u32, lines: &[(&str, String)]) -> Vec<Event> {
        let text: String = lines
            .iter()
            .map(|(t, m)| format!("<![LOG[{m}]LOG]!><time=\"{t}.0000000+000\" date=\"12-{day}-2026\" component=\"AppWorkload\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\n"))
            .collect();
        cmtrace::parse(&text, "appworkload", "AppWorkload.log", false)
    }
    fn session(user: u32) -> String {
        format!("[Win32App] ..................... Processing user session {user}, userId: 22222222-aaaa-4bbb-8ccc-{user:012}, userSID:  ..................... ")
    }
    fn detection(state: &str) -> String {
        format!("[Win32App][DetectionActionHandler] Detection for policy with id: {APP} resulted in action status: Success and detection state: {state}.")
    }
    /// One installation. `user`: whose session, 0 for none; `account`: "user",
    /// "machine", "" if no line names it.
    fn run(user: u32, account: &str, day: u32, code: u32) -> Vec<Event> {
        let (result, found) = match code {
            0 => ("Success", "Detected"),
            _ => ("Failed", "NotDetected"),
        };
        let mut l = Vec::new();
        if user > 0 {
            l.push(("09:59:00", session(user)));
        }
        l.push(("10:00:00", format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {APP} and version: 1.")));
        if !account.is_empty() {
            let m = format!("[Win32App] Launch Win32AppInstaller in {account} session");
            l.push(("10:00:01", m));
        }
        l.push(("10:09:00", format!("[Win32App] lpExitCode {code}")));
        l.push((
            "10:09:01",
            format!("[Win32App] lpExitCode is defined as {result}"),
        ));
        l.push(("10:09:02", format!("[Win32App][ExecutionActionHandler] Handler completed with action status: {result}.")));
        l.push(("10:10:00", detection(found)));
        if user > 0 {
            l.push((
                "10:11:00",
                "[Win32App] ..................... Completed user session".into(),
            ));
        }
        log(day, &l)
    }
    /// What the agent finds when it checks for a user, without an installation.
    fn check(user: u32, day: u32, state: &str) -> Vec<Event> {
        log(
            day,
            &[("12:00:00", session(user)), ("12:00:01", detection(state))],
        )
    }
    /// (day of the last hit, resolved) of each finding of a rule, oldest first.
    fn of(rule: &str, parts: &[Vec<Event>]) -> Vec<(u32, bool)> {
        let (rules, events, hits) = judged(parts.concat(), None);
        let day = |i: usize| events[i].local.map_or(0, |t| chrono::Datelike::day(&t));
        let mut out: Vec<_> = hits
            .iter()
            .filter(|h| rules[h.rule].def.id == rule)
            .map(|h| {
                let resolved = h.standing == Standing::Resolved;
                assert_eq!(resolved, h.severity(&rules) >= Severity::Context);
                (h.events.iter().map(|&i| day(i)).max().unwrap(), resolved)
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }
    fn codes(parts: &[Vec<Event>]) -> Vec<(u32, bool)> {
        of(CODE, parts)
    }

    #[test]
    fn only_the_same_user_ends_a_failure_in_the_user_context() {
        let fail = run(1, "user", 16, 1603);
        assert_eq!(codes(&[fail.clone(), run(2, "user", 18, 0)]), [(16, false)]);
        assert_eq!(codes(&[fail.clone(), run(1, "user", 18, 0)]), [(16, true)]);
        // both orders: user 2 got it, then user 1 did
        let both = [fail.clone(), run(2, "user", 18, 0), run(1, "user", 19, 0)];
        assert_eq!(codes(&both), [(16, true)]);
        // a check finds it for one of them
        assert_eq!(
            codes(&[
                fail.clone(),
                check(1, 18, "Detected"),
                check(2, 19, "NotDetected")
            ]),
            [(16, true)]
        );
        assert_eq!(codes(&[fail, check(2, 18, "Detected")]), [(16, false)]);
    }

    #[test]
    fn each_user_is_judged_alone() {
        // the failure of user 2 comes last and does not keep the one of user 1 open
        let l = [
            run(1, "user", 16, 1603),
            run(1, "user", 17, 0),
            run(2, "user", 18, 1603),
        ];
        assert_eq!(codes(&l), [(16, true), (18, false)]);
        let l = [
            run(1, "user", 16, 1603),
            run(2, "user", 17, 1603),
            run(2, "user", 18, 0),
        ];
        assert_eq!(codes(&l), [(16, false), (17, true)]);
    }

    #[test]
    fn an_app_for_the_device_is_there_for_everyone() {
        let fail = run(1, "machine", 16, 1603);
        assert_eq!(
            codes(&[fail.clone(), run(2, "machine", 18, 0)]),
            [(16, true)]
        );
        assert_eq!(
            codes(&[fail.clone(), check(2, 18, "Detected")]),
            [(16, true)]
        );
        // what the agent finds between two attempts is for the device like the one before
        let l = [
            run(1, "machine", 15, 1603),
            run(2, "user", 16, 1603),
            check(1, 18, "Detected"),
        ];
        assert_eq!(codes(&l), [(16, true)]);
        // it failed again later: the first failure is still over
        let l = [fail, run(2, "machine", 18, 0), run(2, "machine", 20, 1603)];
        assert_eq!(codes(&l), [(16, true), (20, false)]);
        // installed for the device after it failed for a user
        let l = [run(1, "user", 16, 1603), run(2, "machine", 18, 0)];
        assert_eq!(codes(&l), [(16, true)]);
    }

    /// Nobody says whether it counts for the other user: it is not called over.
    #[test]
    fn an_account_no_line_names_proves_nothing_for_another_user() {
        let fail = run(1, "", 16, 1603);
        assert_eq!(codes(&[fail.clone(), run(2, "", 18, 0)]), [(16, false)]);
        assert_eq!(codes(&[fail.clone(), run(1, "", 18, 0)]), [(16, true)]);
        assert_eq!(
            codes(&[fail.clone(), run(2, "machine", 18, 0)]),
            [(16, true)]
        );
        // one user, a success without a session
        assert_eq!(codes(&[fail.clone(), run(0, "", 18, 0)]), [(16, true)]);
        // of two users, it can be the success of the other one
        let two = [fail, check(2, 17, "NotDetected"), run(0, "user", 18, 0)];
        assert_eq!(codes(&two), [(16, false)]);
        // neither user nor account of the success
        let two = [
            run(1, "user", 16, 1603),
            check(2, 17, "NotDetected"),
            run(0, "", 18, 0),
        ];
        assert_eq!(codes(&two), [(16, false)]);
        // a failure in the session of somebody: whose success is it?
        let l = [
            run(0, "user", 16, 1603),
            run(1, "user", 17, 0),
            run(2, "user", 18, 0),
        ];
        assert_eq!(codes(&l), [(16, false)]);
        // neither user nor account: as before, any success counts
        let l = [
            run(0, "", 16, 1603),
            run(1, "user", 17, 0),
            run(2, "user", 18, 0),
        ];
        assert_eq!(codes(&l), [(16, true)]);
    }

    /// A finding with several lines per case is judged per user, too.
    #[test]
    fn a_missing_app_is_missing_for_its_user() {
        let missing = |user: u32, day: u32| {
            let mut v = run(user, "user", day, 0);
            v.pop();
            v.pop();
            v.extend(log(day, &[("10:10:00", detection("NotDetected"))]));
            v
        };
        let l = [missing(1, 16), missing(2, 17), run(2, "user", 18, 0)];
        assert_eq!(of("DETECTION-AFTER-SUCCESS", &l), [(16, false), (17, true)]);
        let l = [missing(1, 16), run(1, "user", 18, 0)];
        assert_eq!(of("DETECTION-AFTER-SUCCESS", &l), [(16, true)]);
        // one finding with the cases of both; the restart in it names nobody
        let cut = |user: u32, day: u32| {
            let mut v = run(user, "user", day, 1603);
            let mut boot = log(day, &[("10:05:00", "The operating system started".into())]);
            boot[0].source = "evtx:system".into();
            boot[0].component = "Microsoft-Windows-Kernel-General".into();
            boot[0].thread = "12".into();
            v.extend(boot);
            v
        };
        let rule = "REBOOT-DURING-INSTALL";
        let l = [cut(1, 16), cut(2, 17)];
        assert_eq!(of(rule, &l), [(17, false)]);
        let l = [cut(1, 16), cut(2, 17), run(2, "user", 18, 0)];
        assert_eq!(of(rule, &l), [(16, false), (17, true)]);
        let l = [cut(1, 16), cut(2, 17), run(1, "user", 18, 0)];
        assert_eq!(of(rule, &l), [(16, true), (17, false)]);
    }

    /// Whoever has it from the device does not still need it.
    #[test]
    fn an_installation_for_the_device_ends_it_for_the_user() {
        let open = |parts: &[Vec<Event>]| {
            let mut events = parts.concat();
            crate::timeline::resolve_utc(&mut events, Some(0), &[], &[]);
            for (i, e) in events.iter_mut().enumerate() {
                e.idx = i;
            }
            let flows = crate::flows::build(&events, false).flows;
            assert_eq!(flows.len(), 1);
            flows[0].still_failed.len()
        };
        let fail = run(1, "user", 16, 1603);
        assert_eq!(open(&[fail.clone(), run(2, "user", 18, 0)]), 1);
        assert_eq!(open(&[fail, run(2, "machine", 18, 0)]), 0);
    }

    /// The outcome of the app is the one of the last attempt. For whom it does not
    /// hold is said next to it, and no success of somebody else is paired with it.
    #[test]
    fn the_app_says_for_whom_it_is_not_over() {
        let parts = [
            run(1, "user", 16, 1603),
            run(3, "user", 17, 1618),
            run(3, "user", 18, 0),
            run(2, "user", 19, 0),
        ];
        let text = |l: &[Vec<Event>]| {
            let of_day = |e: &Event| e.local.map(|t| t.format("%m-%d-%Y").to_string()).unwrap();
            let time = |e: &Event| e.local.map(|t| t.format("%H:%M:%S").to_string()).unwrap();
            l.iter()
                .flatten()
                .map(|e| format!("<![LOG[{}]LOG]!><time=\"{}.0000000+000\" date=\"{}\" component=\"AppWorkload\" context=\"\" type=\"1\" thread=\"5\" file=\"\">\r\n", e.message, time(e), of_day(e)))
                .collect::<String>()
        };
        let dir = std::env::temp_dir().join(format!("norn-users-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("AppWorkload.log");
        std::fs::write(&file, text(&parts)).unwrap();
        let a = crate::analyze::run(&crate::analyze::Options {
            inputs: vec![file],
            ..Default::default()
        });
        std::fs::remove_dir_all(&dir).unwrap();
        let a = a.unwrap();
        let clear = crate::report::build(&a, false);
        let f = &clear.flows[0];
        assert_eq!(f.outcome, "Installed");
        let open: Vec<_> = (f.still_failed.iter())
            .map(|x| {
                (
                    x.session.as_str(),
                    x.outcome.as_str(),
                    x.last_failed.is_some(),
                )
            })
            .collect();
        let user = "user 22222222-aaaa-4bbb-8ccc-000000000001";
        assert_eq!(open, [(user, "Failed (Failed)", true)]);
        // what is not over is not listed as resolved
        assert!(f.earlier.contains("exit 1618"), "{}", f.earlier);
        assert!(!f.earlier.contains("1603"), "{}", f.earlier);
        let pair = |code: &str| {
            let app = |x: &&crate::keyevents::KeyEvent| x.kind == crate::keyevents::Kind::App;
            let mut rows = clear.key_events.iter().filter(app);
            let row = rows.find(|x| x.text.contains(code));
            row.map(|x| x.pair.clone()).unwrap()
        };
        assert_eq!(pair("1603"), "");
        assert!(pair("1618").contains("succeeded"), "{}", pair("1618"));
        for r in [&clear, &crate::report::build(&a, true)] {
            let want = format!("Not over for {}: ", r.flows[0].still_failed[0].session);
            assert_eq!(want.contains(user), !r.masked, "{want}");
            let html = crate::render::html(r);
            assert_eq!(html.contains("22222222-aaaa"), !r.masked);
            assert!(html.contains("Not over for "));
            assert!(crate::render::markdown(r).contains("Not over for "));
        }
    }
}
