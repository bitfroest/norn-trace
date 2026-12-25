use crate::rules::{parse_rules, self_test};

const BASE: &str = "- id: X\n  severity: warning\n  title: T\n  cause: C\n  match: { regex: 'abc' }\n  tests: { match: ['abc'] }\n";
const HYPOTHESIS: &str = "  observation: O\n  hypotheses:\n    - text: H\n      refs: [https://example.com]\n      confirmed_by: { regex: 'yes' }\n      ruled_out_by: { regex: 'no' }\n      tests: { confirms: ['yes'], rules_out: ['no'], neither: ['abc'] }\n";

#[test]
fn a_rule_can_have_hypotheses_and_needs_none() {
    let r = parse_rules(BASE).unwrap();
    assert!(r[0].evidence.is_none() && r[0].def.observation.is_none());
    let r = parse_rules(&format!("{BASE}  observation: O\n")).unwrap();
    assert!(r[0].evidence.is_none());
    let r = parse_rules(&format!("{BASE}{HYPOTHESIS}")).unwrap();
    assert_eq!(r[0].evidence.as_ref().unwrap().hypotheses.len(), 1);
    assert_eq!(self_test(&r), Vec::<String>::new());
}

#[test]
fn a_faulty_hypothesis_is_an_error_that_names_it() {
    let bad = |from: &str, to: &str, want: &str| {
        let text = format!("{BASE}{HYPOTHESIS}").replacen(from, to, 1);
        let e = parse_rules(&text).expect_err(want);
        assert!(e.contains(want), "{want}: {e}");
    };
    bad(
        "  observation: O\n",
        "",
        "rule X: hypotheses need an observation",
    );
    bad(
        "observation: O",
        "observation: ' '",
        "rule X: observation is empty",
    );
    bad("text: H", "text: ' '", "is empty or there twice");
    bad(
        "refs: [https://example.com]",
        "refs: []",
        "hypothesis `H` needs a source",
    );
    bad(
        "      confirmed_by: { regex: 'yes' }\n      ruled_out_by: { regex: 'no' }\n",
        "",
        "needs confirmed_by or ruled_out_by",
    );
    bad("'yes'", "'ye(s'", "hypothesis `H`: confirmed_by");
    bad(
        "{ regex: 'no' }",
        "{ regex: 'n(o' }",
        "hypothesis `H`: ruled_out_by",
    );
    bad(
        "{ regex: 'yes' }",
        "{ source: 'msi' }",
        "match without regex",
    );
    bad("'yes'", "'y?'", "matches every line");
    bad(
        "{ regex: 'yes' }",
        "{ regex: 'yes', context: user }",
        "context is not known here",
    );
    bad("confirmed_by", "confirmed", "unknown field `confirmed`");
    bad(
        "tests: { confirms",
        "after: -1\n      tests: { confirms",
        "0 to 1440 minutes",
    );
    bad(
        "tests: { confirms",
        "before: 1441\n      tests: { confirms",
        "0 to 1440 minutes",
    );
    bad(
        "  observation: O\n",
        "  observation: O\n  operation: 'id=\\d+'\n",
        "operation needs a capture group",
    );
    bad(
        HYPOTHESIS,
        "  operation: 'id=(\\d+)'\n",
        "operation without hypotheses",
    );
    let twice = HYPOTHESIS.split_once("    - ").unwrap().1;
    bad(
        HYPOTHESIS,
        &format!("{HYPOTHESIS}    - {twice}"),
        "hypothesis `H` is empty or there twice",
    );
}

#[test]
fn the_test_lines_of_a_hypothesis_are_checked() {
    let fails = |from: &str, to: &str| {
        let text = format!("{BASE}{HYPOTHESIS}").replacen(from, to, 1);
        self_test(&parse_rules(&text).unwrap())
    };
    assert!(fails("confirms: ['yes'], ", "")[0].contains("no test case (tests.confirms)"));
    assert!(fails("rules_out: ['no'], ", "")[0].contains("no test case (tests.rules_out)"));
    assert!(fails("neither: ['abc']", "neither: ['no']")[0].contains("wrong for \"no\""));
    // a line that says both proves nothing about the pattern
    assert_eq!(fails("confirms: ['yes']", "confirms: ['yes no']").len(), 1);
}
