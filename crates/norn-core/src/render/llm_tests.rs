//! The LLM export at its size limit (#142).

use crate::analyze::{self, Options};
use crate::handoff::Window;
use crate::model::{Gap, GapKind};
use crate::render::llm;
use crate::report::Report;

const LIMIT: usize = 190_000;
const AREAS: &str = "## Completeness of the package\n";
const GAPS: &str = "## Gaps (what norn-trace could not read)\n";

/// The report of a small log with one failed app.
fn small(name: &str) -> Report {
    let dir = std::env::temp_dir().join(format!("norn-llm-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("AppWorkload.log");
    let line = "<![LOG[[Win32App] lpExitCode 1603]LOG]!><time=\"10:00:00.0000000\" date=\"12-20-2026\" component=\"AppWorkload\" context=\"\" type=\"3\" thread=\"5\" file=\"\">\r\n";
    std::fs::write(&path, line).unwrap();
    let a = analyze::run(&Options {
        inputs: vec![path],
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    let mut r = crate::report::build(&a.unwrap(), true);
    r.windows = Vec::new();
    r.gaps = gaps(3, 20);
    assert!(!r.areas.is_empty() && !r.findings.is_empty());
    r
}

fn gaps(n: usize, len: usize) -> Vec<Gap> {
    let gap = |i| Gap {
        kind: GapKind::NotRead,
        sources: Vec::new(),
        what: format!("Demo {i:05}"),
        why: "ä".repeat(len),
        impact: String::new(),
    };
    (0..n).map(gap).collect()
}

fn windows(n: usize, rows: usize, len: usize) -> Vec<Window> {
    let window = |i| Window {
        title: format!("Blocker {i}"),
        from: "2026-12-20 09:45:00".into(),
        to: "2026-12-20 10:15:00".into(),
        rows: (0..rows)
            .map(|k| format!("row-{i}-{k} {}", "ü".repeat(len)))
            .collect(),
        omitted: 5,
    };
    (0..n).map(window).collect()
}

/// Text from the completeness on: it must be the same as without a limit.
fn end(text: &str) -> &str {
    &text[text.find(AREAS).expect("completeness")..]
}

fn fences_are_closed(text: &str) {
    let marks = text.lines().filter(|l| l.starts_with("```")).count();
    assert_eq!(marks % 2, 0);
}

#[test]
fn below_the_limit_everything_is_there() {
    let mut r = small("below");
    let plain = llm(&r);
    assert!(plain.contains(AREAS) && plain.contains(GAPS));
    r.windows = windows(3, 80, 100);
    let out = llm(&r);
    assert!(out.len() < LIMIT);
    assert_eq!(out.matches("\nrow-").count(), 240);
    assert_eq!(
        out.matches("(5 more rows in this window not shown)")
            .count(),
        3
    );
    assert_eq!(end(&out), end(&plain));
    assert!(!out.contains("size limit"), "nothing was cut");
}

#[test]
fn the_rows_of_the_timelines_make_room_for_the_gaps() {
    let mut r = small("rows");
    let plain = llm(&r);
    for (n, rows, len) in [
        (12, 80, 200),
        (1, 2000, 200),
        (400, 3, 200),
        (12, 80, 90_000),
    ] {
        r.windows = windows(n, rows, len);
        let out = llm(&r);
        let case = format!("{n} windows of {rows} rows with {len}");
        assert!(out.len() <= LIMIT, "{case}: {}", out.len());
        assert_eq!(end(&out), end(&plain), "{case}");
        fences_are_closed(&out);
        // every row is there, or counted at the head
        let shown = out.matches("\nrow-").count();
        let cut = n * rows - shown;
        let head = out.split("- Result: ").next().unwrap();
        assert!(head.contains("Cut at the size limit"), "{case}: {head}");
        assert!(head.contains(&format!(" {cut} rows")), "{case}: {head}");
        // no more than one row less than there is room for
        if len == 200 {
            assert!(out.len() > LIMIT - 3_000, "{case}: {}", out.len());
            assert!(out.contains("\nrow-0-0 "), "{case}");
        }
    }
}

/// Exactly full is not cut, one byte more is.
#[test]
fn the_limit_is_the_length_of_the_whole_text() {
    let mut r = small("edge");
    r.windows = windows(1, 1, 0);
    let free = LIMIT - llm(&r).len();
    r.windows[0].rows[0] += &"x".repeat(free);
    let out = llm(&r);
    assert_eq!(out.len(), LIMIT);
    assert!(!out.contains("size limit"));
    r.windows[0].rows[0] += "x";
    let out = llm(&r);
    assert!(out.len() <= LIMIT && out.contains("size limit"));
    assert!(out.contains(GAPS));
}

/// Without any timeline there is nothing to shorten but the sections themselves.
#[test]
fn long_sections_are_cut_before_the_completeness() {
    let mut r = small("sections");
    let plain = llm(&r);
    let mut group = crate::handoff::ErrGroup {
        provider: "Demo".into(),
        event_id: "1".into(),
        detail: String::new(),
        count: 1,
        first: String::new(),
        last: String::new(),
        minutes_to_blocker: None,
        historical: false,
        failed: None,
        in_finding: false,
        source: "evtx:system".into(),
        example: "é".repeat(700),
    };
    r.unmatched_errors.groups = vec![group.clone(); 200];
    group.example = "é".repeat(150_000);
    for groups in [vec![group.clone(); 200], vec![group]] {
        for with in [0, 2] {
            r.unmatched_errors.groups = groups.clone();
            r.windows = windows(with, 10, 10);
            let out = llm(&r);
            assert!(out.len() <= LIMIT, "{}", out.len());
            assert_eq!(end(&out), end(&plain));
            assert!(out.contains("## Findings"));
            let head = out.split("- Result: ").next().unwrap();
            assert!(head.contains("Cut at the size limit"), "{head}");
            // the timelines get what a very long entry leaves free
            let shown = out.matches("\nrow-").count();
            let cut = 10 * with - shown;
            assert_eq!(head.contains(&format!(" {cut} rows")), cut > 0, "{head}");
        }
    }
}

/// The cut can fall into the lines of evidence: what follows is no part of them.
#[test]
fn a_cut_in_the_evidence_closes_its_block() {
    let mut r = small("evidence");
    let plain = llm(&r);
    let line = r.findings[0].evidence[0].clone();
    r.findings[0].evidence = vec![line; 5_000];
    let out = llm(&r);
    assert!(out.len() <= LIMIT && out.contains("size limit"));
    assert_eq!(end(&out), end(&plain));
    fences_are_closed(&out);
}

/// More gaps than half of the export: the findings keep the other half, the rest
/// is counted.
#[test]
fn a_flood_of_gaps_leaves_room_for_the_findings() {
    let mut r = small("flood");
    r.gaps = gaps(3_000, 50);
    r.windows = windows(12, 80, 200);
    let out = llm(&r);
    assert!(out.len() <= LIMIT, "{}", out.len());
    assert!(out.contains("## Findings") && out.contains("\nrow-0-0 "));
    let listed = out.matches("\n- Demo ").count();
    assert!((500..3_000).contains(&listed), "{listed}");
    let rest = 3_000 - listed;
    assert!(out.ends_with(&format!(
        "- … {rest} more, all of them are in the Markdown report.\n"
    )));
    let head = out.split("- Result: ").next().unwrap();
    assert!(head.contains(&format!("{rest} gaps")), "{head}");
}

/// Many gaps in an export that is short otherwise: all of it fits, nothing is counted.
#[test]
fn gaps_that_fit_are_all_there() {
    let mut r = small("fit");
    r.gaps = gaps(1_000, 50);
    let out = llm(&r);
    assert!(out.len() > LIMIT / 2 && out.len() <= LIMIT, "{}", out.len());
    assert_eq!(out.matches("\n- Demo ").count(), 1_000);
    assert!(!out.contains("size limit") && !out.contains("- … "));
}
