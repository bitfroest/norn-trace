//! Whole packages: the advice of a finding.
//! Read from the JSON report, as a user of it does.

use crate::analyze::{self, Analysis, Options};
use crate::evidence::judge_tests::run;
use serde_json::Value;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

const APP: &str = "11111111-aaaa-4bbb-8ccc-000000000001";
const LOG: &str = "Logs/IME/AppWorkload.log";

/// Each list of files is an input of its own.
fn analyse(rules: &str, inputs: &[Vec<(&str, String)>]) -> Analysis {
    static CALL: AtomicUsize = AtomicUsize::new(0);
    let call = CALL.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("norn-advice-{}-{call}", std::process::id()));
    let own = dir.join("rules");
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join("t.yaml"), rules).unwrap();
    let mut paths = Vec::new();
    for (n, files) in inputs.iter().enumerate() {
        let path = dir.join(format!("d{n}.zip"));
        let mut z = zip::ZipWriter::new(std::fs::File::create(&path).unwrap());
        for (name, text) in files {
            // a name with "!" in front: written on 24 December
            let late = zip::DateTime::from_date_and_time(2026, 12, 24, 9, 0, 0).unwrap();
            let of = zip::write::SimpleFileOptions::default();
            let (name, of) = match name.strip_prefix('!') {
                Some(n) => (n, of.last_modified_time(late)),
                None => (*name, of),
            };
            z.start_file(name, of).unwrap();
            z.write_all(text.as_bytes()).unwrap();
        }
        z.finish().unwrap();
        paths.push(path);
    }
    let a = analyze::run(&Options {
        inputs: paths,
        rules_dir: (!rules.is_empty()).then_some(own),
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    a.unwrap()
}
fn json_of(a: &Analysis) -> Value {
    let r = crate::report::build(a, true);
    assert_eq!(crate::check::contradictions(&r), []);
    serde_json::from_str(&crate::report::to_json(&r)).unwrap()
}
fn finding<'a>(r: &'a Value, rule: &str) -> &'a Value {
    let list = r["findings"].as_array().unwrap();
    (list.iter().find(|f| f["rule_id"] == rule)).unwrap_or_else(|| panic!("{rule} is no finding"))
}
/// Label and text of the rows of a finding.
fn rows(r: &Value, rule: &str) -> Vec<(String, String)> {
    let s = |v: &Value| v.as_str().unwrap().to_string();
    (finding(r, rule)["advice"]["rows"]
        .as_array()
        .unwrap()
        .iter())
    .map(|x| (s(&x["label"]), s(&x["text"])))
    .collect()
}

// ---- the list itself

#[test]
fn a_rule_with_one_text_stays_as_it_was() {
    let rule = "- { id: T-TEXT, severity: warning, title: T, cause: C, fix: 'Look at it', match: { regex: 'lpExitCode 1603' }, tests: { match: ['lpExitCode 1603'] } }";
    let a = analyse(rule, &[vec![(LOG, run(APP, 20, 10, &[]))]]);
    let r = json_of(&a);
    assert_eq!(
        rows(&r, "T-TEXT"),
        [("Fix".to_string(), "Look at it".to_string())]
    );
    assert_eq!(finding(&r, "T-TEXT")["fix"], "Look at it");
    let md = crate::render::markdown(&crate::report::build(&a, true));
    assert!(md.contains("- **Fix:** Look at it\n"));
}

#[test]
fn a_faulty_list_is_refused_with_its_reason() {
    let rule = |fix: &str| {
        format!("- id: X\n  severity: warning\n  title: T\n  cause: C\n  match: {{ regex: abc }}\n  fix: {fix}\n")
    };
    let ok = "{ step: a, effort: low, risk: none }";
    assert!(crate::rules::parse_rules(&rule(&format!("[{ok}]"))).is_ok());
    for (fix, why) in [
        ("[]".to_string(), "no step"),
        ("[{ step: a, risk: none }]".into(), "effort"),
        ("[{ step: a, effort: low }]".into(), "risk"),
        ("[{ step: a, effort: little, risk: none }]".into(), "little"),
        (format!("[{ok}, {ok}]"), "there twice"),
        (
            "[{ step: a, effort: low, risk: none, answerd_by: { fact: system-log } }]".into(),
            "answerd_by",
        ),
    ] {
        let e = crate::rules::parse_rules(&rule(&fix)).err();
        let e = e.unwrap_or_else(|| panic!("{fix} is taken"));
        assert!(e.contains(why), "{fix}: {e}");
    }
}
