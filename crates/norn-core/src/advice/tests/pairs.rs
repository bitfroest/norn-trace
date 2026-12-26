//! Two inputs with the same names in them (#148): packages somebody unpacked, archives of
//! the same name from two folders, packages that are masked already, and a log next to
//! its package.

use super::apart::{failed, good};
use super::devices::{read_disk, zip_of};
use super::mixed::{check, collected, fields, list, named, HS, HS_OLD};
use super::*;
use crate::report::Report;

const IME: &str = "Logs/IME/IntuneManagementExtension.log";
type Files = Vec<(&'static str, String)>;

fn open(a: &Analysis) -> Report {
    crate::report::build(a, false)
}
/// The same files in the folders a and b.
fn folders(a: &Files, b: &Files) -> Analysis {
    let of = |dir: &str, l: &Files| -> Vec<(String, Vec<u8>)> {
        let one = |(n, t): &(&str, String)| (format!("{dir}/{n}"), t.clone().into_bytes());
        l.iter().map(one).collect()
    };
    let all = [of("a", a), of("b", b)].concat();
    let all: Vec<(&str, Vec<u8>)> = all.iter().map(|(n, t)| (n.as_str(), t.clone())).collect();
    read_disk(&all, &["a", "b"])
}
/// The same as two archives of one name.
fn archives(a: &Files, b: &Files) -> Analysis {
    let all = [("a/logs.zip", zip_of(a)), ("b/logs.zip", zip_of(b))];
    read_disk(&all, &["a/logs.zip", "b/logs.zip"])
}
type Read = fn(&Files, &Files) -> Analysis;
const WAYS: [Read; 2] = [folders, archives];

#[test]
fn a_pending_restart_is_of_the_package_that_says_it() {
    let yes = |host| collected(host, true, "2026-12-20 15:00:00 +00:00");
    let no = |host| collected(host, false, "2026-12-20 16:00:00 +00:00");
    for read in WAYS {
        for (a, b) in [(yes("PC-1"), no("PC-2")), (no("PC-2"), yes("PC-1"))] {
            let r = open(&read(&a, &b));
            let p = &r.restarts.pending;
            assert_eq!(p.state.as_str(), "yes", "{}", p.text);
            assert!(
                p.text
                    .starts_with("PC-1: A restart was pending at 2026-12-20 15:00:00"),
                "{}",
                p.text
            );
            assert!(
                p.text.ends_with(" No sign was set on 1 device."),
                "{}",
                p.text
            );
        }
    }
}

#[test]
fn a_time_without_a_zone_takes_the_one_of_its_package() {
    let log = |t: String| vec![(LOG, t.replace("+000", ""))];
    let of = |host, at: &str, t: String| [collected(host, false, at), log(t)].concat();
    let a = of("PC-1", "2026-12-20 15:00:00 +01:00", failed(20, 10));
    let b = of("PC-2", "2026-12-20 15:00:00 -05:00", good(20, 10));
    for read in WAYS {
        for x in [read(&a, &b), read(&b, &a)] {
            let mut got: Vec<(String, u32)> = (x.events.iter())
                .filter(|e| e.file.ends_with("AppWorkload.log"))
                .map(|e| {
                    (
                        e.message.contains("lpExitCode 0").to_string(),
                        chrono::Timelike::hour(&e.utc.unwrap()),
                    )
                })
                .collect();
            got.sort();
            got.dedup_by_key(|x| x.1);
            let hours: Vec<u32> = got.iter().map(|x| x.1).collect();
            assert!(hours.contains(&9) && hours.contains(&15), "{hours:?}");
        }
    }
}

#[test]
fn an_entry_says_which_of_two_inputs_it_is_from() {
    let (a, b) = (vec![(LOG, failed(20, 10))], vec![(LOG, good(20, 10))]);
    for read in WAYS {
        let x = read(&a, &b);
        let mut of: std::collections::BTreeMap<u32, std::collections::BTreeSet<&str>> =
            Default::default();
        for e in &x.events {
            of.entry(e.device).or_default().insert(&e.file);
        }
        assert_eq!(of.len(), 2);
        assert!(of[&0].is_disjoint(&of[&1]), "{of:?}");
        let r = open(&x);
        let names: Vec<&str> = r.flows.iter().map(|f| f.device_name.as_str()).collect();
        assert!(
            names[0].contains('a') && names[1].contains('b'),
            "{names:?}"
        );
    }
}

#[test]
fn placeholders_of_a_masked_package_name_no_device() {
    let of = |log: String| named("<host-1>", vec![(LOG, log)]);
    let r = open(&analyse("", &[of(failed(20, 10)), of(good(20, 12))]));
    let v = serde_json::to_value(&r).unwrap();
    let want = [["Failed (Failed)", "d0.zip"], ["Installed", "d1.zip"]];
    assert_eq!(fields(&v, "flows", &["outcome", "device"]), want);
    // one that is masked and one that is not
    let r = open(&analyse(
        "",
        &[of(failed(20, 10)), named("PC-1", vec![(LOG, good(20, 12))])],
    ));
    assert_eq!(r.flows.len(), 2);
}

#[test]
fn a_log_next_to_its_package_counts_for_itself() {
    let log = failed(20, 10);
    let pack = zip_of(&[(LOG, log.clone())]);
    let files = [("a.zip", pack), ("AppWorkload.log", log.into_bytes())];
    let r = open(&read_disk(&files, &["a.zip", "AppWorkload.log"]));
    let names: Vec<&str> = r.flows.iter().map(|f| f.device_name.as_str()).collect();
    assert_eq!(names, ["a.zip", "single files"]);
    assert!(r.flows.iter().all(|f| f.attempts.len() == 1));
}

#[test]
fn copies_of_a_rotated_log_are_read_once_on_each_device() {
    let one = || check(10, false);
    let both = || vec![(HS_OLD, one()), (HS, one() + &check(12, true))];
    let r = open(&analyse("", &[both()]));
    assert_eq!((r.remediations.len(), r.remediations[0].runs), (1, 2));
    for read in WAYS {
        let r = open(&read(&both(), &both()));
        let runs: Vec<usize> = r.remediations.iter().map(|x| x.runs).collect();
        assert_eq!(runs, [2, 2]);
        let r = open(&read(&named("PC-1", both()), &named("PC-1", both())));
        let runs: Vec<usize> = r.remediations.iter().map(|x| x.runs).collect();
        assert_eq!(runs, [2]);
    }
}

#[test]
fn a_platform_script_and_its_user_stay_with_their_device() {
    const ID: &str = "33333333-aaaa-4bbb-8ccc-000000000003";
    const USER: &str = "44444444-aaaa-4bbb-8ccc-000000000004";
    let log = |result: &str, code: i32| -> String {
        let l = [
            format!("[PowerShell] Processing policy with id = {ID} for user {USER}"),
            format!("[PowerShell] Powershell exit code is {code}"),
            format!("[PowerShell] User Id = {USER}, Policy id = {ID}, policy result = {result}"),
        ];
        let one = |(i, m): (usize, &String)| line(20, &format!("10:00:0{i}"), m);
        l.iter().enumerate().map(one).collect()
    };
    let (bad, fine) = (
        vec![(IME, log("Failed", 1))],
        vec![(IME, log("Success", 0))],
    );
    for read in WAYS {
        for (a, b, failed) in [(&bad, &fine, 'a'), (&fine, &bad, 'b')] {
            let r = open(&read(a, b));
            let l: Vec<_> = r
                .flows
                .iter()
                .map(|f| (f.outcome.as_str(), f.steps.len(), f.device_name.as_str()))
                .collect();
            assert_eq!(l.len(), 2, "{l:?}");
            assert_eq!(l[0].1, l[1].1, "{l:?}");
            assert!(
                l[0].0.starts_with("Failed") && l[0].2.contains(failed),
                "{l:?}"
            );
            assert!(!l[1].0.starts_with("Failed"), "{l:?}");
        }
    }
}

#[test]
fn a_page_has_every_anchor_once() {
    let of = |f: Files| [f, vec![(HS, check(10, false))]].concat();
    let r = open(&folders(
        &of(vec![(LOG, failed(20, 10))]),
        &of(vec![(LOG, failed(20, 10))]),
    ));
    let page = crate::render::html(&r);
    let ids: Vec<&str> = page
        .split(" id=\"")
        .skip(1)
        .filter_map(|x| x.split('"').next())
        .collect();
    let once: std::collections::BTreeSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), once.len(), "{ids:?}");
    for to in page
        .split("href=\"#")
        .skip(1)
        .filter_map(|x| x.split('"').next())
    {
        assert!(once.contains(to), "{to}");
    }
}

/// Two attempts with the same two steps, and one more that is cut off.
#[test]
fn a_chain_names_its_device_and_counts_only_its_attempts() {
    let runs = |hours: &[u32]| -> Files {
        let around = |h: u32| {
            line(
                20,
                &format!("{h:02}:00:00"),
                &format!("[Win32App] {hours:?}"),
            )
        };
        let l: String = hours.iter().map(|&h| run(APP, 20, h, &[TIMEOUT])).collect();
        vec![(LOG, around(1) + &l + &around(23))]
    };
    let alone = open(&analyse("", &[runs(&[8, 10])]));
    assert_eq!(alone.chains.len(), 1, "{:?}", alone.chains);
    assert!(
        !alone.chains[0].context.contains("· on ") && alone.chains[0].device.is_empty(),
        "{}",
        alone.chains[0].context
    );
    for read in WAYS {
        let r = open(&read(&runs(&[8, 10]), &runs(&[8, 10, 12])));
        let mut l: Vec<_> = r
            .chains
            .iter()
            .map(|c| (c.runs, c.not_compared, c.context.clone()))
            .collect();
        l.sort();
        assert_eq!(l.len(), 2);
        assert_eq!((l[0].0, l[1].0), (2, 3));
        let name = |n: usize| {
            r.flows
                .iter()
                .find(|f| f.attempts.len() == n)
                .unwrap()
                .device_name
                .clone()
        };
        assert!(l[0].2.contains(&format!("on {}", name(2))), "{l:?}");
        assert!(l[1].2.contains(&format!("on {}", name(3))), "{l:?}");
        // two packages of one device: its attempts are one series
        let (a, b) = (named("PC-1", runs(&[8])), named("PC-1", runs(&[10])));
        let r = open(&read(&a, &b));
        assert_eq!(r.chains.len(), 1);
        assert_eq!(r.chains[0].runs, 2);
    }
}

#[test]
fn a_masked_report_shows_no_name_of_a_device() {
    let host = "PC-<b>&1";
    let files = |h| named(h, vec![(LOG, failed(20, 10)), (HS, check(10, false))]);
    let a = analyse("", &[files(host), files("PC-2")]);
    let page = crate::render::html(&open(&a));
    assert!(!page.contains(host) && page.contains("PC-&lt;b&gt;&amp;1"));
    let a = analyse("", &[files("PC-1"), files("PC-2")]);
    let r = crate::report::build(&a, true);
    use crate::render::{html, llm, markdown};
    for text in [markdown(&r), html(&r), llm(&r), crate::report::to_json(&r)] {
        assert!(!text.contains("PC-1") && !text.contains("PC-2"));
        assert!(text.contains("host-1") && text.contains("host-2"));
    }
    let v = serde_json::to_value(&r).unwrap();
    assert_eq!(list(&v, "flows").len(), 2 * 2);
}

#[test]
fn a_later_success_in_the_short_timeline_is_one_of_the_same_device() {
    let a = || vec![(LOG, failed(20, 10)), (HS, check(10, false))];
    let b = || vec![(IME, good(20, 12)), (HS_OLD, check(12, true))];
    let pairs = |r: &Report| r.key_events.iter().filter(|k| !k.pair.is_empty()).count();
    let one = open(&analyse("", &[[a(), b()].concat()]));
    assert!(pairs(&one) >= 4, "{:#?}", one.key_events);
    for read in WAYS {
        let r = open(&read(&a(), &b()));
        assert_eq!(pairs(&r), 0, "{:#?}", r.key_events);
        // each row says where it was
        let named = |k: &&crate::keyevents::KeyEvent| k.text.contains(" · on ");
        assert_eq!(
            r.key_events.iter().filter(named).count(),
            r.key_events.len()
        );
    }
}

#[test]
fn the_error_output_of_a_script_is_no_part_of_a_failure_elsewhere() {
    const POLICY: &str = "22222222-aaaa-4bbb-8ccc-000000000002";
    const AGENT: &str = "Logs/IME/AgentExecutor.log";
    let output = || {
        let l = [
            "ExecutorLog AgentExecutor gets invoked".to_string(),
            format!("Adding argument remediationScript with value C:\\Windows\\IMECache\\HealthScripts\\{POLICY}_1\\detect.ps1"),
            "error from script =denied".to_string(),
        ];
        let one = |(i, m): (usize, &String)| line(20, &format!("10:00:0{i}"), m);
        l.iter().enumerate().map(one).collect::<String>()
    };
    let rules = |r: &Report| {
        let l = r.findings.iter().filter(|f| f.rule_id.contains("STDERR"));
        l.count()
    };
    let (failure, script) = (vec![(HS, check(10, false))], vec![(AGENT, output())]);
    let alone = open(&analyse("", &[script.clone()]));
    assert_eq!(
        rules(&alone),
        1,
        "{:?}",
        alone
            .findings
            .iter()
            .map(|f| &f.rule_id)
            .collect::<Vec<_>>()
    );
    // one finding for each script on one device
    let one = open(&analyse("", &[[failure.clone(), script.clone()].concat()]));
    assert_eq!(rules(&one), 0);
    for read in WAYS {
        assert_eq!(rules(&open(&read(&failure, &script))), 1);
        assert_eq!(rules(&open(&read(&script, &failure))), 1);
    }
}
