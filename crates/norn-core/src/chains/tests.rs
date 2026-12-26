//! Chains over invented packages, from the files to the report.

use super::*;
use crate::analyze::{run, Options};
use crate::e2e_tests::{checked_report, tmp, zip_with};
use crate::report::Report;
use std::path::PathBuf;

const KIM: &str = "99999999-aaaa-4bbb-8ccc-000000000001";
const LEE: &str = "99999999-aaaa-4bbb-8ccc-000000000002";
/// What the agent writes for three rules: access denied, disk full, exit code 1603.
const A: &str = "[Win32App] the cache cannot be opened, access denied (0x80070005)";
const B: &str = "[Win32App] the content cannot be unpacked, not enough disk space";
const C: &str = "[Win32App] lpExitCode 1603";

fn app(n: u32) -> String {
    format!("11111111-aaaa-4bbb-8ccc-{n:012}")
}

/// One attempt: seconds after midnight, thread, line.
#[derive(Clone)]
struct Try {
    app: u32,
    user: &'static str,
    at: u32,
    /// Seconds from one line to the next.
    every: u32,
    revision: u32,
    lines: Vec<String>,
}

fn attempt(app: u32, at: u32, lines: &[&str]) -> Try {
    Try {
        app,
        user: KIM,
        at,
        every: 2,
        revision: 1,
        lines: lines.iter().map(|l| l.to_string()).collect(),
    }
}

fn detection(n: u32, state: &str) -> String {
    format!("[Win32App][DetectionActionHandler] Detection for policy with id: {} resulted in action status: Success and detection state: {state}.", app(n))
}

fn record(at: u32, thread: u32, text: &str) -> String {
    format!(
        "<![LOG[{text}]LOG]!><time=\"{:02}:{:02}:{:02}.0000000\" date=\"12-20-2026\" component=\"AppWorkload\" context=\"\" type=\"1\" thread=\"{thread}\" file=\"\">\r\n",
        at / 3600, at / 60 % 60, at % 60
    )
}

impl Try {
    /// Time, thread and text of its lines.
    fn records(&self) -> Vec<(u32, u32, String)> {
        let id = app(self.app);
        let mut l = vec![
            format!("[Win32App] ..................... Processing user session 1, userId: {}, userSID:  ..................... ", self.user),
            format!("[Win32App][V3Processor] Processing subgraph with app ids: {id}"),
            detection(self.app, "NotDetected"),
            format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {id} and version: {}.", self.revision),
            "[Win32App] Launch Win32AppInstaller in machine session".into(),
        ];
        l.extend(self.lines.iter().cloned());
        let fails = !self.lines.iter().any(|l| l.ends_with("lpExitCode 0"));
        l.push(format!(
            "[Win32App] lpExitCode is defined as {}",
            if fails { "Failed" } else { "Success" }
        ));
        if !fails {
            l.push(detection(self.app, "Detected"));
        }
        let at = |i: usize| self.at + self.every * i as u32;
        // each app in a thread of its own, each user as well
        let thread = 10 * self.app + if self.user == KIM { 1 } else { 2 };
        l.into_iter()
            .enumerate()
            .map(|(i, t)| (at(i), thread, t))
            .collect()
    }
}

/// The log of the agent, with a line before and behind the attempts.
fn log(tries: &[Try]) -> String {
    let mut l: Vec<_> = tries.iter().flat_map(|t| t.records()).collect();
    l.push((0, 1, "[Win32App] agent is idle".into()));
    l.push((86_000, 1, "[Win32App] agent is idle".into()));
    l.sort_by_key(|x| x.0);
    l.iter().map(|(at, t, m)| record(*at, *t, m)).collect()
}

const LOG: &str = "Logs/IME/AppWorkload.log";

fn package(name: &str, files: &[(&str, String)]) -> PathBuf {
    let path = tmp("chains").join(format!("{name}.zip"));
    let files: Vec<(&str, Vec<u8>)> = (files.iter())
        .map(|(n, t)| (*n, t.clone().into_bytes()))
        .collect();
    std::fs::write(&path, zip_with(&files)).unwrap();
    path
}

fn analysed(inputs: Vec<PathBuf>) -> Analysis {
    run(&Options {
        inputs,
        ..Default::default()
    })
    .unwrap()
}

fn read(inputs: Vec<PathBuf>) -> Report {
    checked_report(&analysed(inputs), false)
}

fn of(tries: &[Try]) -> Vec<Chain> {
    read(vec![package("d", &[(LOG, log(tries))])]).chains
}

fn rules(c: &Chain) -> Vec<String> {
    c.steps.iter().map(|s| s.rules.join("+")).collect()
}

const ABC: [&str; 3] = ["ACCESS-DENIED", "DISK-FULL", "WIN32-EXIT-1603"];

#[test]
fn the_same_steps_in_three_attempts_are_one_chain() {
    let tries = [3600, 7200, 10800].map(|at| attempt(1, at, &[A, B, C]));
    let l = of(&tries);
    assert_eq!(l.len(), 1, "{l:#?}");
    let c = &l[0];
    assert_eq!(rules(c), ABC);
    assert_eq!((c.runs, c.other_runs, c.not_compared), (3, 0, 0));
    assert_eq!(c.result, "failed with code 1603");
    assert_eq!(c.first.as_deref(), Some("2026-12-20 01:00:04 local"));
    assert_eq!(c.last.as_deref(), Some("2026-12-20 03:00:04 local"));
    assert_eq!(c.run_list.len(), 3);
    assert!(c.run_list.iter().all(|r| r.events.len() == 3));
    assert!(
        c.head.ends_with("3 attempts with the same 3 steps"),
        "{}",
        c.head
    );
    assert!(
        c.order
            .ends_with("1603 (fatal error) → failed with code 1603"),
        "{}",
        c.order
    );
}

#[test]
fn another_order_is_another_chain() {
    let l = of(&[
        attempt(1, 3600, &[A, B, C]),
        attempt(1, 7200, &[B, A, C]),
        attempt(1, 10800, &[A, B, C]),
    ]);
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!(
        (rules(&l[0]), l[0].runs, l[0].other_runs),
        (ABC.map(String::from).to_vec(), 2, 1)
    );
    assert!(
        l[0].note
            .contains("1 attempt for the same target had other steps"),
        "{}",
        l[0].note
    );
    // twice in either order: two chains
    let l = of(&[
        attempt(1, 3600, &[A, B, C]),
        attempt(1, 7200, &[B, A, C]),
        attempt(1, 10800, &[A, B, C]),
        attempt(1, 14400, &[B, A, C]),
    ]);
    assert_eq!(l.iter().map(|c| c.runs).collect::<Vec<_>>(), [2, 2]);
}

#[test]
fn an_attempt_without_one_of_the_steps_is_none_of_the_chain() {
    let l = of(&[
        attempt(1, 3600, &[A, B, C]),
        attempt(1, 7200, &[A, C]),
        attempt(1, 10800, &[A, B, C]),
    ]);
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!((l[0].runs, l[0].other_runs), (2, 1));
    assert_eq!(
        l[0].run_list[1].start.as_deref(),
        Some("2026-12-20 03:00:04 local")
    );
}

/// The same rule with another code, or another end, is something else.
#[test]
fn another_code_is_another_step() {
    let other = "[Win32App] lpExitCode 1618";
    assert!(of(&[
        attempt(1, 3600, &[A, B, C]),
        attempt(1, 7200, &[A, B, other])
    ])
    .is_empty());
    let path = "[Win32App] access denied, 0x80070002 before";
    assert!(of(&[attempt(1, 3600, &[A, C]), attempt(1, 7200, &[path, C])]).is_empty());
}

#[test]
fn one_attempt_or_one_step_is_no_chain() {
    assert!(of(&[attempt(1, 3600, &[A, B, C])]).is_empty());
    let one = [3600, 7200, 10800].map(|at| attempt(1, at, &[C]));
    assert!(of(&one).is_empty());
    // the same step again in one attempt is one step, however often
    let l = of(&[attempt(1, 3600, &[A, A, A, C]), attempt(1, 7200, &[A, C])]);
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!(l[0].steps[0].count, 4);
    // but a step that comes back is another order
    assert!(of(&[
        attempt(1, 3600, &[A, B, A, C]),
        attempt(1, 7200, &[A, B, C])
    ])
    .is_empty());
}

/// Two apps at the same time: each has a chain of its own, no step of the other.
#[test]
fn two_apps_at_the_same_time_stay_apart() {
    let tries = [
        attempt(1, 3600, &[A, B, C]),
        attempt(2, 3601, &[B, A, C]),
        attempt(1, 7200, &[A, B, C]),
        attempt(2, 7201, &[B, A, C]),
    ];
    let l = of(&tries);
    assert_eq!(l.len(), 2, "{l:#?}");
    for (n, want) in [(1, ABC), (2, [ABC[1], ABC[0], ABC[2]])] {
        let c = l.iter().find(|c| c.subject.contains(&app(n))).unwrap();
        assert_eq!((rules(c), c.runs), (want.map(String::from).to_vec(), 2));
    }
    // one attempt each is no repetition, whatever they share
    assert!(of(&[attempt(1, 3600, &[A, B, C]), attempt(2, 3601, &[A, B, C])]).is_empty());
}

#[test]
fn two_users_and_two_revisions_stay_apart() {
    let lee = |at| Try {
        user: LEE,
        ..attempt(1, at, &[A, B, C])
    };
    assert!(of(&[attempt(1, 3600, &[A, B, C]), lee(7200)]).is_empty());
    let l = of(&[
        attempt(1, 3600, &[A, B, C]),
        lee(7200),
        attempt(1, 10800, &[A, B, C]),
        lee(14400),
    ]);
    assert_eq!(l.iter().map(|c| c.runs).collect::<Vec<_>>(), [2, 2]);
    assert!(l.iter().any(|c| c.context.contains(LEE)), "{l:#?}");
    let second = Try {
        revision: 2,
        ..attempt(1, 7200, &[A, B, C])
    };
    assert!(of(&[attempt(1, 3600, &[A, B, C]), second]).is_empty());
}

/// Attempts of one app that overlap: a line can belong to either.
#[test]
fn attempts_at_the_same_time_are_not_compared() {
    let lee = |at| Try {
        user: LEE,
        ..attempt(1, at, &[A, B, C])
    };
    let l = of(&[
        attempt(1, 3600, &[A, B, C]),
        lee(3601),
        attempt(1, 7200, &[A, B, C]),
        attempt(1, 10800, &[A, B, C]),
    ]);
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!((l[0].runs, l[0].not_compared), (2, 2));
    assert!(
        l[0].note
            .contains("2 attempts of this app were not compared"),
        "{}",
        l[0].note
    );
}

/// The same app on two devices, in two packages and in two folders of one.
#[test]
fn two_devices_stay_apart() {
    let one = |at| log(&[attempt(1, at, &[A, B, C])]);
    let both = vec![
        package("one", &[(LOG, one(3600))]),
        package("two", &[(LOG, one(7200))]),
    ];
    assert!(read(both).chains.is_empty());
    let both = package(
        "d",
        &[
            ("PC1/IME/AppWorkload.log", one(3600)),
            ("PC2/IME/AppWorkload.log", one(7200)),
        ],
    );
    assert!(read(vec![both]).chains.is_empty());
    // each with a chain of its own
    let two = |at| {
        log(&[
            attempt(1, at, &[A, B, C]),
            attempt(1, at + 3600, &[A, B, C]),
        ])
    };
    // an equal line of both would count as a copy
    let other = two(20000).replace("agent is idle", "agent waits");
    let both = vec![
        package("one", &[(LOG, two(3600))]),
        package("two", &[(LOG, other)]),
    ];
    let l = read(both).chains;
    assert_eq!(l.iter().map(|c| c.runs).collect::<Vec<_>>(), [2, 2]);
    // each says which device it is from
    let from: Vec<_> = l
        .iter()
        .map(|c| {
            (
                c.device.as_str(),
                c.context.contains(&format!("on {} · ", c.device)),
            )
        })
        .collect();
    assert_eq!(from, [("two.zip", true), ("one.zip", true)]);
    // two folders with the same paths in them
    let dir = tmp("chains").join("same-paths");
    let folder = |name: &str, text: String| {
        let path = dir.join(name).join("AppWorkload.log");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
        dir.join(name)
    };
    let inputs = vec![folder("a", one(3600)), folder("b", one(7200))];
    assert!(read(inputs).chains.is_empty());
}

/// Packages side by side that do not name their devices: what lies in the folder of one is
/// of that one only.
#[test]
fn the_folder_above_two_devices_is_not_theirs() {
    let same = |logs: &[String], own: &str, file: &str| {
        let one = |(i, f): (usize, &String)| {
            let mut e = Event::new("appworkload", f, 1, String::new());
            (e.idx, e.utc) = (i, chrono::DateTime::from_timestamp(i as i64, 0));
            e
        };
        let events: Vec<Event> = logs.iter().enumerate().map(one).collect();
        let homes = Homes::of(&events, &[], |_| true);
        let at = |file: &str| Event::new("x", file, 1, String::new());
        homes.part(&at(own)) == homes.part(&at(file))
    };
    for top in ["", "all/", "d.zip/", "d.zip/all/", "d.zip/all/new/"] {
        let of = |n: u32| format!("{top}PC{n}/IME/a.log");
        for logs in [vec![of(1), of(2)], vec![of(1), of(2), of(3)]] {
            assert!(same(&logs, &of(1), &format!("{top}PC1/x/S.evtx")), "{top}");
            assert!(!same(&logs, &of(1), &format!("{top}PC2/x/S.evtx")), "{top}");
            assert!(!same(&logs, &of(1), &format!("{top}S.evtx")), "{top}");
        }
    }
    // what the package packs itself is of its device
    let logs = ["d.zip/Logs/a.log", "d.zip/Support/x.cab/Logs/a.log"].map(String::from);
    assert!(same(&logs, &logs[0], &logs[1]));
    assert!(same(&logs, &logs[0], "d.zip/Events/S.evtx"));
    // the logs in one folder: everything is of their device
    let one = ["d.zip/Logs/IME/a.log".to_string()];
    assert!(same(&one, &one[0], "d.zip/Events/S.evtx"));
    // where a package begins does not count: which one it is says the device
    let of = |file| home(file, &[]);
    assert_eq!(of("d.zip/Logs/a.log"), "Logs");
    assert_eq!((of("d.zip/a.log"), of("a.log")), ("", ""));
    assert_eq!(of("in/d.ZIP/x.zip/Logs/a.log"), "x.zip/Logs");
    let folders = ["a".to_string(), "x/b".to_string()];
    let of = |file| home(file, &folders);
    assert_eq!((of("a/Logs/a.log"), of("x/b/Logs/a.log")), ("Logs", "Logs"));
    assert_eq!(of("ab/Logs/a.log"), "ab/Logs");
}

/// A step out of the log of an installer: in the folder of the attempt it counts, in the one
/// beside it nobody knows whose it is.
#[test]
fn a_step_from_the_folder_beside_is_none_of_the_attempt() {
    let one = log(&[attempt(1, 3600, &[A, B, C]), attempt(1, 7200, &[A, B, C])]);
    let two = log(&[attempt(1, 20000, &[A, B, C])]).replace("agent is idle", "agent waits");
    let both = package(
        "d",
        &[
            ("PC1/IME/AppWorkload.log", one),
            ("PC2/IME/AppWorkload.log", two),
        ],
    );
    let mut a = analysed(vec![both]);
    let subject = flows::build(&a.events, true).subject;
    let mut of = |folder: &str| {
        for e in a.events.iter_mut().filter(|e| e.message == B) {
            e.source = "psadt".into();
            e.file = format!("d.zip/{folder}/Software/app.log");
        }
        let attempts = Attempts::of(&a.flows, &a.events);
        let l = find(&Input {
            rules: &a.rules,
            events: &a.events,
            hits: &a.hits,
            flows: &a.flows,
            subject: &subject,
            attempts: &attempts,
            folders: &[],
        });
        l.iter().map(|f| f.runs.len()).collect::<Vec<_>>()
    };
    assert_eq!(of("PC1"), [2]);
    assert!(of("PC2").is_empty());
}

/// Two users on one device do not make the user of an attempt on another one unclear.
#[test]
fn the_users_of_another_device_do_not_count() {
    let nobody: String = log(&[3600, 7200].map(|at| attempt(1, at, &[A, B, C])))
        .lines()
        .filter(|l| !l.contains("Processing user session"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    let two = [KIM, LEE].map(|user| Try {
        user,
        ..attempt(1, if user == KIM { 20000 } else { 24000 }, &[A, B, C])
    });
    let two = log(&two).replace("agent is idle", "agent waits");
    let both = vec![
        package("one", &[(LOG, nobody)]),
        package("two", &[(LOG, two)]),
    ];
    let l = read(both).chains;
    assert_eq!(l.iter().map(|c| c.runs).collect::<Vec<_>>(), [2], "{l:#?}");
}

/// Two packages of one device, made one after the other, are one row of attempts.
#[test]
fn two_packages_of_one_device_are_one() {
    let pack = |name: &str, host: &str, at: u32| {
        let tries = [at, at + 3600].map(|at| attempt(1, at, &[A, B, C]));
        let text = log(&tries).replace("agent is idle", &format!("agent {name} is idle"));
        package(name, &[(LOG, text), (DSREG, dsreg(host))])
    };
    let of = |b: &str| {
        let l = read(vec![pack("one", "PC-4711", 3600), pack("two", b, 20000)]).chains;
        // the device stands there only if there are several
        let said = l.iter().filter(|c| !c.device.is_empty());
        (l.iter().map(|c| c.runs).collect::<Vec<_>>(), said.count())
    };
    assert_eq!(of("PC-4711"), (vec![4], 0));
    assert_eq!(of("PC-4712"), (vec![2, 2], 2));
}

const DSREG: &str = "(31) Command windir_system32_Dsregcmd_exe_status output.log";

fn dsreg(name: &str) -> String {
    format!("\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n               Device Name : {name}\r\n")
}

/// One user on each of two devices, and an entry without a time on one of them: the
/// other one is judged by itself.
#[test]
fn a_device_is_judged_by_itself() {
    let two = |user, at| {
        [at, at + 3600].map(|at| Try {
            user,
            ..attempt(1, at, &[A, B, C])
        })
    };
    let first = log(&two(KIM, 3600));
    let second = log(&two(LEE, 3601)).replace("agent is idle", "agent waits");
    let of = |first: String| {
        let both = vec![
            package("one", &[(LOG, first)]),
            package("two", &[(LOG, second.clone())]),
        ];
        let l = read(both).chains;
        l.iter()
            .map(|c| (c.runs, c.not_compared))
            .collect::<Vec<_>>()
    };
    // at the same time as well
    assert_eq!(of(first.clone()), [(2, 0), (2, 0)]);
    let old = format!("<![LOG[{B}]LOG]!><time=\"02:00:12.0000000\" date=\"12-20-2026\"");
    assert!(first.contains(&old), "{first}");
    let without = first.replace(&old, &format!("<![LOG[{B}]LOG]!><time=\"\" date=\"\""));
    // what is not compared there is no attempt of this one
    assert_eq!(of(without), [(2, 0)]);
}

/// An entry without a time can belong to any attempt.
#[test]
fn an_entry_without_a_time_makes_no_chain() {
    let whole = log(&[attempt(1, 3600, &[A, B, C]), attempt(1, 7200, &[A, B, C])]);
    let old = format!("<![LOG[{B}]LOG]!><time=\"02:00:12.0000000\" date=\"12-20-2026\"");
    assert!(whole.contains(&old), "{whole}");
    let without = whole.replace(&old, &format!("<![LOG[{B}]LOG]!><time=\"\" date=\"\""));
    let a = analysed(vec![package("d", &[(LOG, without)])]);
    let timeless = a.events.iter().filter(|e| e.utc.is_none()).count();
    assert_eq!((timeless, a.chains.len()), (1, 0));
}

/// The rotated file repeats attempts of the newer one: they count once.
#[test]
fn a_rotated_copy_counts_once() {
    let tries = [attempt(1, 3600, &[A, B, C]), attempt(1, 7200, &[A, B, C])];
    let files = |old: &[Try]| {
        vec![package(
            "d",
            &[
                (LOG, log(&tries)),
                ("Logs/IME/AppWorkload-20261220-030000.log", log(old)),
            ],
        )]
    };
    let l = read(files(&tries)).chains;
    assert_eq!((l.len(), l[0].runs), (1, 2), "{l:#?}");
    assert_eq!(
        l[0].steps.iter().map(|s| s.count).collect::<Vec<_>>(),
        [2, 2, 2]
    );
    // a copy of one attempt is no second one
    let one = &tries[..1];
    let both = package(
        "d",
        &[
            (LOG, log(one)),
            ("Logs/IME/AppWorkload-20261220-030000.log", log(one)),
        ],
    );
    assert!(read(vec![both]).chains.is_empty());
}

/// An attempt the log begins or ends in may lack steps.
#[test]
fn an_attempt_the_log_cuts_off_is_not_compared() {
    let tries = [3600, 7200, 10800, 14400].map(|at| attempt(1, at, &[A, B, C]));
    let whole = log(&tries);
    let lines: Vec<&str> = whole.lines().collect();
    // behind the idle line, the beginning and the detection of the first attempt; and
    // before the idle line at the end
    let cut = lines[4..lines.len() - 1].join("\r\n") + "\r\n";
    let l = read(vec![package("d", &[(LOG, cut)])]).chains;
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!((l[0].runs, l[0].not_compared), (2, 2));
    // the detection is the first stage: nothing is missing in front of it
    let from_detection: String = (lines[3..].iter())
        .filter(|l| !l.contains("Processing user session"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    let l = read(vec![package("d", &[(LOG, from_detection)])]).chains;
    assert_eq!((l[0].runs, l[0].not_compared), (4, 0));
}

/// Another log of the agent that goes back further says nothing about what is missing
/// at the beginning or the end of this one.
#[test]
fn another_log_does_not_make_a_cut_attempt_whole() {
    let tries = [3600, 7200, 10800, 14400].map(|at| attempt(1, at, &[A, B, C]));
    let whole = log(&tries);
    let lines: Vec<&str> = whole.lines().collect();
    let cut = lines[4..lines.len() - 1].join("\r\n") + "\r\n";
    let l = read(vec![package(
        "d",
        &[
            (LOG, cut),
            ("Logs/IME/IntuneManagementExtension.log", log(&[])),
        ],
    )])
    .chains;
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!((l[0].runs, l[0].not_compared), (2, 2));
}

/// Two files that write in the same second: nobody knows which one was first.
#[test]
fn entries_of_the_same_second_in_two_files_are_one_step() {
    let at = |file: &str, line: usize, ms: i64| {
        let mut e = Event::new("x", file, line, String::new());
        e.utc = chrono::DateTime::from_timestamp_millis(1_766_000_000_000 + ms);
        e
    };
    let rules = crate::rules::load(None).unwrap();
    let run = |events: Vec<Event>| {
        let reported: Reported = (0..events.len()).map(|i| (i, vec![(i, false)])).collect();
        let lines: Vec<usize> = (0..events.len()).collect();
        let x = Input {
            rules: &rules,
            events: &events,
            hits: &[],
            flows: &[],
            subject: &[],
            attempts: &Attempts::of(&[], &[]),
            folders: &[],
        };
        steps(&x, &reported, &lines).map(|(_, entries)| entries)
    };
    let two = run(vec![at("a", 1, 0), at("b", 1, 500), at("a", 2, 1200)]);
    assert_eq!(two, Some(vec![vec![0, 1], vec![2]]));
    let one = run(vec![at("a", 1, 0), at("a", 2, 500)]);
    assert_eq!(one, Some(vec![vec![0], vec![1]]));
    // a file whose lines go back: its times and its lines say different things
    assert_eq!(run(vec![at("a", 5, 0), at("a", 2, 3000)]), None);
}

#[test]
fn one_clock_only() {
    let at = |tz, time: bool| {
        let mut e = Event::new("x", "a", 1, String::new());
        (e.tz, e.utc) = (tz, chrono::DateTime::from_timestamp(0, 0).filter(|_| time));
        e
    };
    use TzBasis::{Explicit, Inferred, Unknown};
    for (list, want) in [
        (vec![at(Unknown, true), at(Unknown, true)], Some(true)),
        (vec![at(Explicit, true), at(Inferred, true)], Some(false)),
        (vec![at(Explicit, true), at(Unknown, true)], None),
        (vec![at(Explicit, true), at(Explicit, false)], None),
        (vec![], None),
    ] {
        assert_eq!(one_clock(&list, 0..list.len()), want);
    }
}

// ---- updates

const UPD: &str = "00000000-1111-4222-8333-000000000001";
const FAILED: &str = "ETL-WU-DOWNLOAD-FAILED";

fn wu(at: i64, id: &str, upd: &str) -> Event {
    let code = if id == "20" {
        "errorCode=0x80240016; "
    } else {
        ""
    };
    let mut e = Event::new("evtx:system", "EventLogs/System.evtx", 1, format!("[EventID {id}] Microsoft-Windows-WindowsUpdateClient (System): {code}updateTitle=Contoso Driver; updateGuid={{{upd}}}; updateRevisionNumber=1"));
    e.component = "Microsoft-Windows-WindowsUpdateClient".into();
    timed(e, at, id)
}
fn trace(at: i64, upd: &str) -> Event {
    let mut e = Event::new("etl:windowsupdate", "ETL/WindowsUpdate.1.etl", 1, format!("[ETW] WUTraceLogging · DownloadManager: Info=DO job {{9}} failed, updateId = {upd}.200, hr = 0x80190193"));
    e.component = "WUTraceLogging".into();
    timed(e, at, "")
}
fn timed(mut e: Event, at: i64, id: &str) -> Event {
    e.thread = id.into();
    e.offset_min = Some(0);
    e.tz = TzBasis::Explicit;
    e.utc = chrono::DateTime::from_timestamp(1_766_000_000 + at, 0);
    e.local = e.utc.map(|t| t.naive_utc());
    e
}

fn of_updates(events: Vec<Event>) -> Vec<Found> {
    let (rules, events, hits) = crate::analyze::judged(events, None);
    find(&Input {
        rules: &rules,
        events: &events,
        hits: &hits,
        flows: &[],
        subject: &[],
        attempts: &Attempts::of(&[], &events),
        folders: &[],
    })
}

/// The first installation has no beginning, so it does not count.
#[test]
fn an_update_that_fails_the_same_way_is_a_chain() {
    let round = |at| [trace(at, UPD), wu(at + 60, "20", UPD)];
    let rounds = |n: i64| (0..n).flat_map(|i| round(i * 3600)).collect::<Vec<_>>();
    assert!(of_updates(rounds(2)).is_empty());
    let l = of_updates(rounds(3));
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!(
        (l[0].runs.len(), l[0].steps.len(), l[0].not_compared),
        (2, 2, 1)
    );
    assert_eq!(l[0].end, "failed with 0x80240016");
    assert_eq!(l[0].name.as_deref(), Some("Contoso Driver"));
    // the same rule with another code is another step
    let mut code = rounds(3);
    code[4].message = code[4].message.replace("0x80190193", "0x80190194");
    assert!(of_updates(code).is_empty());
    // the trace of another update is no step of this one
    let mut other = rounds(3);
    other[4] = trace(7200, "00000000-1111-4222-8333-000000000002");
    assert!(of_updates(other).is_empty(), "{FAILED}");
}

/// Two devices install the same update: the result of one is not the beginning on the
/// other, and does not cut its installation in two.
#[test]
fn updates_of_two_devices_stay_apart() {
    // a device of its own, or a folder of its own in one package that names no device
    for by_number in [true, false] {
        updates_apart(by_number);
    }
}

fn updates_apart(by_number: bool) {
    let on = |name: &str, list: Vec<Event>| -> Vec<Event> {
        let place = |mut e: Event| {
            match by_number {
                true => e.device = u32::from(name == "two"),
                false => e.file = format!("all/{name}/{}", e.file),
            }
            e
        };
        list.into_iter().map(place).collect()
    };
    let round = |at| vec![trace(at, UPD), wu(at + 60, "20", UPD)];
    // two on the second device: one of them has no beginning
    let mut events = on("one", vec![wu(0, "20", UPD)]);
    events.extend(on("two", [round(3600), round(7200)].concat()));
    let l = of_updates(events);
    assert!(l.is_empty(), "{l:#?}");
    // three on each, one between the steps of the other
    let mut events = Vec::new();
    for at in [0, 3600, 7200] {
        let (a, b) = (on("one", round(at)), on("two", round(at + 30)));
        events.extend([a[0].clone(), b[0].clone(), a[1].clone(), b[1].clone()]);
    }
    let l = of_updates(events);
    let runs: Vec<_> = l.iter().map(|f| (f.runs.len(), f.not_compared)).collect();
    // the first one of each; in one package nobody knows whose it is
    let first = if by_number { 1 } else { 2 };
    assert_eq!(runs, [(2, first), (2, first)], "{l:#?}");
}

// ---- the reports

/// The first and the last attempt and the words are the same in every output, and a
/// name is masked in all of them.
#[test]
fn every_output_shows_the_same_chain() {
    let policy = format!("[Win32App] profile C:\\Users\\kimdoe\\AppData\nGet policies = [{{\"Id\":\"{}\",\"Name\":\"Widget of kimdoe\",\"Version\":1,\"Intent\":3}}]", app(1));
    let mut text: String = (policy.lines().enumerate())
        .map(|(i, l)| record(10 + i as u32, 1, l))
        .collect();
    text += &log(&(1..=12)
        .map(|h| attempt(1, h * 3600, &[A, B, C]))
        .collect::<Vec<_>>());
    let a = analysed(vec![package("d", &[(LOG, text)])]);
    for masked in [true, false] {
        let r = checked_report(&a, masked);
        let c = &r.chains[0];
        assert_eq!((r.chains.len(), c.runs, c.runs_left_out), (1, 12, 2));
        // the newest attempts, with the number they have among all
        let numbers: Vec<usize> = c.run_list.iter().map(|x| x.number).collect();
        assert_eq!(numbers, (3..=12).collect::<Vec<_>>());
        assert_eq!(c.head.contains("kimdoe"), !masked, "{}", c.head);
        assert_eq!(c.context.contains(KIM), !masked, "{}", c.context);
        let json = crate::report::to_json(&r);
        for text in [crate::render::markdown(&r), crate::render::llm(&r)] {
            for want in [&c.head, &c.context, &c.order, &c.note] {
                let want = crate::render::md_text(want);
                assert!(text.contains(&want), "{want}\n{text}");
            }
            assert!(text.contains(INTRO));
        }
        let lines = console(&r.chains).join("\n");
        for want in [&c.head, &c.context, &c.order, &c.note] {
            assert!(lines.contains(want.as_str()), "{want}\n{lines}");
            let want = serde_json::to_string(want).unwrap();
            assert!(json.contains(&want), "{want}");
        }
        assert_eq!(lines.contains("kimdoe"), !masked);
        // every row of a step names it, and there are no more rows than before
        let marked: Vec<ChainRef> = r.timeline.iter().filter_map(|x| x.chain).collect();
        assert_eq!(marked.len(), 36);
        assert_eq!(
            (marked[35].chain, marked[35].run, marked[35].step),
            (1, 12, 3)
        );
        for run in &c.run_list {
            for (step, event) in run.events.iter().enumerate() {
                let row = r.timeline.iter().find(|x| x.event == *event).unwrap();
                let at = row.chain.unwrap();
                assert_eq!((at.run, at.step), (run.number, step + 1));
            }
        }
    }
    assert!(console(&[]).is_empty());
}

/// A code the title of the rule has already is not said again.
#[test]
fn a_code_is_said_once_in_a_step() {
    let c = &of(&[3600, 7200].map(|at| attempt(1, at, &[A, B, C])))[0];
    assert_eq!(c.order.matches("0x80070005").count(), 1, "{}", c.order);
    assert_eq!(c.steps[2].text.matches("1603").count(), 1, "{}", c.order);
}

/// The same steps, but one attempt ends well: no repetition of the failure.
#[test]
fn another_end_is_another_chain() {
    let fails = |at| attempt(1, at, &[A, B]);
    let works = attempt(1, 7200, &[A, B, "[Win32App] lpExitCode 0"]);
    assert!(of(&[fails(3600), works.clone()]).is_empty());
    let l = of(&[fails(3600), works, fails(10800)]);
    assert_eq!(l.len(), 1, "{l:#?}");
    assert_eq!((l[0].runs, l[0].other_runs), (2, 1));
}

/// Attempts that end well can have steps as well: the chain says so in its first line and
/// stands behind those that fail, however often there are.
#[test]
fn a_chain_that_ends_well_says_so_and_comes_last() {
    let mut tries = [3600, 7200, 10800]
        .map(|at| attempt(1, at, &[A, B, "[Win32App] lpExitCode 0"]))
        .to_vec();
    tries.extend([3700, 7300].map(|at| attempt(2, at, &[A, B, C])));
    let l = of(&tries);
    let told: Vec<_> = l.iter().map(|c| (c.runs, c.result.as_str())).collect();
    assert_eq!(told, [(2, "failed with code 1603"), (3, "succeeded")]);
    assert!(
        l[0].head.ends_with("with the same 3 steps"),
        "{}",
        l[0].head
    );
    let want = "with the same 2 steps, all of them succeeded in the end";
    assert!(l[1].head.ends_with(want), "{}", l[1].head);
}

/// The log goes on, but nothing says how the attempts ended.
#[test]
fn an_attempt_without_a_result_is_not_compared() {
    let whole = log(&[3600, 7200, 10800].map(|at| attempt(1, at, &[A, B])));
    let open: String = (whole.lines())
        .filter(|l| !l.contains("lpExitCode is defined"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    let chains = |t: String| read(vec![package("d", &[(LOG, t)])]).chains;
    assert_eq!(chains(whole).len(), 1);
    assert!(chains(open).is_empty());
    // the exit code is there, but not whether the app was found afterwards: here the
    // steps are inside of the attempt
    let ends = [A, B, "[Win32App] lpExitCode 0"];
    let whole = log(&[3600, 7200, 10800].map(|at| attempt(1, at, &ends)));
    let open: String = (whole.lines())
        .filter(|l| !l.contains("detection state: Detected"))
        .map(|l| format!("{l}\r\n"))
        .collect();
    assert_eq!(chains(whole).len(), 1);
    assert!(chains(open).is_empty());
}

/// A name in an action: masked, and before it is cut.
#[test]
fn a_name_in_an_action_is_masked() {
    let a = analysed(vec![package("d", &[(LOG, log(&[]))])]);
    let mask = |t: &str| t.replace("kimdoe", "<user-1>");
    let text = |action: String| step_text(&a, &mask, &Step::from([(0, action)]));
    assert!(text("action SetPathOfkimdoe".into()).ends_with("(action SetPathOf<user-1>)"));
    let long = format!("action {}kimdoe", "x".repeat(MAX_DETAIL - 10));
    let long = text(long);
    assert!(!long.contains("kim"), "{long}");
    // nothing to add: no empty brackets
    assert_eq!(text(String::new()), a.rules[0].def.title);
}

/// No word of a chain names a cause.
#[test]
fn a_chain_is_no_cause() {
    let c = &of(&[3600, 7200, 10800].map(|at| attempt(1, at, &[A, B, C])))[0];
    for text in [&c.head, &c.order, &c.note, &c.context] {
        for word in ["because", "leads to", "due to", "caused"] {
            assert!(!text.contains(word), "{text}");
        }
    }
    assert!(INTRO.contains("not a cause"));
}

/// Of many chains a report lists some and counts the others.
#[test]
fn chains_beyond_the_limit_are_counted() {
    let tries: Vec<Try> = (1..=25)
        .flat_map(|n| [3600, 7200].map(|at| attempt(n, at + n, &[A, B, C])))
        .collect();
    let r = read(vec![package("d", &[(LOG, log(&tries))])]);
    assert_eq!(r.chains.len(), 25);
    let md = crate::render::markdown(&r);
    assert!(md.contains(&left_out(5)) && md.contains("- **20. "), "{md}");
    assert!(crate::render::llm(&r).contains(&left_out(20)));
    assert!(console(&r.chains).last().unwrap().contains(&left_out(20)));
}

/// The HTML report: every attempt leads to its rows, every row back to its chain, and
/// the timeline has as many rows as without chains.
#[test]
fn the_timeline_of_the_html_report_marks_the_chains() {
    let tries: Vec<Try> = (1..=12).map(|h| attempt(1, h * 3600, &[A, B, C])).collect();
    let mut r = read(vec![package("d", &[(LOG, log(&tries))])]);
    let html = crate::render::html(&r);
    let c = r.chains[0].clone();
    for want in [&c.head, &c.order, &c.note] {
        let want = crate::render::esc(want);
        assert!(html.contains(&want), "{want}");
    }
    assert!(html.contains("id=\"chain-1\""));
    for run in &c.run_list {
        let (to, row) = (
            format!("href=\"#ev-{}\"", run.events[0]),
            format!("id=\"ev-{}\"", run.events[0]),
        );
        assert!(html.contains(&to) && html.contains(&row), "{to}");
    }
    assert_eq!(html.matches("href=\"#chain-1\"").count(), 36);
    assert!(html.contains("title=\"Failure chain 1: attempt 12 of 12, step 3 of 3\""));
    assert!(html
        .contains("2 older attempts are not listed here. The timeline marks their rows, if it is long enough to have them."));
    let rows = |html: &str| html.matches("<tr id=\"ev-").count();
    let with = rows(&html);
    // rows behind the limit of the timeline: the attempt stands there without a link
    let last = c.run_list[9].events[0];
    r.timeline.retain(|x| x.event < last);
    let html = crate::render::html(&r);
    assert!(!html.contains(&format!("href=\"#ev-{last}\"")));
    assert!(html.contains(c.run_list[9].start.as_deref().unwrap()));
    // without chains nothing of it is there
    r.chains.clear();
    r.timeline.iter_mut().for_each(|x| x.chain = None);
    let html = crate::render::html(&r);
    assert!(!html.contains("Failure chain"), "{html}");
    assert_eq!(with, analysed_rows(&tries));
}

/// A package with more errors than the timeline has rows, and the chain behind them.
#[test]
fn a_chain_behind_the_limit_of_the_timeline_is_in_it() {
    let before: String = (0..crate::report::MAX_TIMELINE + 50)
        .map(|i| {
            record(10 + i as u32 / 10, 1, &format!("line {i}")).replace("type=\"1\"", "type=\"3\"")
        })
        .collect();
    let tries: Vec<Try> = (1..=12).map(|h| attempt(1, h * 3600, &[A, B, C])).collect();
    let r = read(vec![package("d", &[(LOG, before + &log(&tries))])]);
    assert!(r.timeline_truncated);
    let c = &r.chains[0];
    assert_eq!(c.run_list.len(), 10);
    for e in c.run_list.iter().flat_map(|x| &x.events) {
        assert!(r
            .timeline
            .iter()
            .any(|t| t.event == *e && t.chain.is_some()));
    }
    assert_eq!(r.timeline.len(), crate::report::MAX_TIMELINE + 30);
    let html = crate::render::html(&r);
    let last = &c.run_list[9];
    assert!(html.contains(&format!("href=\"#ev-{}\"", last.events[0])));
    assert!(html.contains("(truncated; behind that only steps of the chains above)"));
}

fn analysed_rows(tries: &[Try]) -> usize {
    let mut a = analysed(vec![package("d", &[(LOG, log(tries))])]);
    a.chains.clear();
    checked_report(&a, false).timeline.len()
}
