//! What a finding does to the device and whether somebody has to do something,
//! apart from its severity: a script with an error stops nothing, and still
//! somebody has to correct it. There is no score. Both values follow from the
//! rule (`effect`, `action`) and from the state of the finding; what is over
//! needs no action, and what cannot be told stays unknown.

use crate::analyze::Hit;
use crate::assess::Standing;
use crate::installs::Attempts;
use crate::model::{Finding, Severity};
use crate::rules::Rule;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;

/// What it does to the device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Effect {
    None,
    /// Something does not work as it should, the rest goes on.
    Limited,
    /// An app, a script or the enrollment does not get through.
    Blocks,
    #[default]
    Unknown,
}

impl Effect {
    pub fn as_str(self) -> &'static str {
        match self {
            Effect::None => "none",
            Effect::Limited => "limited",
            Effect::Blocks => "blocks",
            Effect::Unknown => "unknown",
        }
    }
}

/// Whether somebody has to do something. In the order of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub enum Need {
    #[serde(rename = "yes")]
    Yes,
    /// Whether anything has to be done shows only after a look at it.
    #[default]
    #[serde(rename = "check first", alias = "check-first")]
    CheckFirst,
    #[serde(rename = "no")]
    No,
}

impl Need {
    pub fn as_str(self) -> &'static str {
        match self {
            Need::Yes => "yes",
            Need::CheckFirst => "check first",
            Need::No => "no",
        }
    }
}

/// Group of the overview, from the need and the state. In the order of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
pub enum Group {
    #[serde(rename = "action required")]
    ActionRequired,
    /// Nothing is in it: errors no rule knows are no findings and have a group of
    /// their own outside of the overview (investigate.rs, #70).
    #[serde(rename = "investigation recommended")]
    Investigate,
    /// Not known whether something has to be done: a group of its own, not a
    /// part of another one.
    #[serde(rename = "check first")]
    CheckFirst,
    #[serde(rename = "historical")]
    Historical,
    #[serde(rename = "resolved")]
    Resolved,
    #[serde(rename = "informational")]
    Informational,
    /// Known harmless messages; not in the overview.
    #[serde(rename = "noise")]
    Noise,
}

impl Group {
    /// The groups of the overview.
    pub const ALL: [Group; 6] = [
        Group::ActionRequired,
        Group::Investigate,
        Group::CheckFirst,
        Group::Historical,
        Group::Resolved,
        Group::Informational,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Group::ActionRequired => "action required",
            Group::Investigate => "investigation recommended",
            Group::CheckFirst => "check first",
            Group::Historical => "historical",
            Group::Resolved => "resolved",
            Group::Informational => "informational",
            Group::Noise => "noise",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Group::ActionRequired => "Action required",
            Group::Investigate => "Investigation recommended",
            Group::CheckFirst => "Check first",
            Group::Historical => "Historical",
            Group::Resolved => "Resolved",
            Group::Informational => "Informational",
            Group::Noise => "Noise",
        }
    }
    /// What the group stands for.
    pub fn note(self) -> &'static str {
        match self {
            Group::ActionRequired => "open, somebody has to do something",
            Group::Investigate => "repeated errors without a rule, their effect is not known",
            Group::CheckFirst => "not known whether anything has to be done",
            Group::Historical => "last seen well before the end of the package",
            Group::Resolved => "a later success is recorded",
            Group::Informational => "background, nothing to do",
            Group::Noise => "known harmless messages",
        }
    }
}

/// How many findings are in a group. Only main findings count, as in the numbers
/// per severity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Counted {
    pub group: Group,
    pub count: usize,
}

/// The groups that are not empty.
pub fn overview(findings: &[Finding]) -> Vec<Counted> {
    let main = || findings.iter().filter(|f| f.belongs_to.is_none());
    Group::ALL
        .into_iter()
        .map(|group| Counted {
            group,
            count: main().filter(|f| f.group == group).count(),
        })
        .filter(|c| c.count > 0)
        .collect()
}

/// The overview in one line; "" without findings.
pub fn overview_text(list: &[Counted]) -> String {
    let one = |c: &Counted| format!("{} {}", c.count, c.group.as_str());
    list.iter().map(one).collect::<Vec<_>>().join(" · ")
}

/// Both values of a finding and the reason for them in one sentence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rating {
    pub effect: Effect,
    pub need: Need,
    pub why: String,
    pub group: Group,
}

/// What the rule says, whatever the state is. A rule without the fields says
/// nothing about it: that is told and not guessed from its severity. Only what a
/// rule calls context or noise needs nothing, it has to give a reason for that.
fn by_rule(r: &Rule) -> (Effect, Need, String) {
    let d = &r.def;
    let calm = matches!(d.severity, Severity::Context | Severity::Noise);
    let need = d.action.unwrap_or(match calm {
        true => Need::No,
        false => Need::CheckFirst,
    });
    let why = match () {
        _ if !d.action_reason.is_empty() => d.action_reason.clone(),
        _ if d.action.is_none() && calm => d.reason.clone(),
        _ if d.action.is_none() => "The rule does not say whether something has to be done.".into(),
        _ => match need {
            Need::Yes => "The rule asks for it.".into(),
            Need::CheckFirst => "The rule asks for a look at it first.".into(),
            Need::No => "The rule says that nothing has to be done.".into(),
        },
    };
    (d.effect.unwrap_or_default(), need, why)
}

/// The rating of one hit by its rule and its own state.
pub fn rate(r: &Rule, h: &Hit) -> Rating {
    let (effect, need, why) = by_rule(r);
    let rating = |effect, need, why: &str, group| Rating {
        effect,
        need,
        why: why.to_string(),
        group,
    };
    let lowered = h.rated.filter(|s| *s > r.def.severity);
    match () {
        _ if h.standing == Standing::Resolved => rating(
            Effect::None,
            Need::No,
            "A later success is recorded.",
            Group::Resolved,
        ),
        _ if h.rated.unwrap_or(r.def.severity) == Severity::Noise => match need {
            Need::No => rating(effect, need, &why, Group::Noise),
            _ => rating(
                Effect::None,
                Need::No,
                "Known harmless in this package.",
                Group::Noise,
            ),
        },
        _ if !h.unsure.is_empty() => rating(
            Effect::Unknown,
            Need::CheckFirst,
            &h.unsure,
            Group::CheckFirst,
        ),
        // rated as background here: the operation it is a part of did not fail
        _ if lowered == Some(Severity::Context) => rating(
            Effect::None,
            Need::No,
            "Nothing in the package shows that it led to a failure.",
            Group::Informational,
        ),
        _ if need == Need::No => rating(effect, need, &why, Group::Informational),
        _ if h.standing == Standing::Historical => rating(
            effect,
            Need::No,
            "Last seen well before the end of the package; it matters again only if it comes back.",
            Group::Historical,
        ),
        _ if h.standing == Standing::Unknown => rating(
            Effect::Unknown,
            Need::CheckFirst,
            "The entries carry no time, so whether it still applies cannot be told.",
            Group::CheckFirst,
        ),
        _ if need == Need::Yes => rating(effect, need, &why, Group::ActionRequired),
        _ => rating(effect, need, &why, Group::CheckFirst),
    }
}

/// Rate every hit. One failed installation gets one answer: of the findings under
/// the main one, the most exact about its last attempts decides. "Exit code 1603"
/// must not ask for a repair where the log of the installer says that a newer
/// version is there. A part decides only if it is open and says what it means: one
/// that is old, background or undated is no reason to leave a failure alone that
/// is still there. After [`crate::installs::join`].
pub fn apply(rules: &[Rule], attempts: &Attempts, hits: &mut [Hit]) {
    let own: Vec<Rating> = hits.iter().map(|h| rate(&rules[h.rule], h)).collect();
    let exactness = |h: &Hit| rules[h.rule].def.installation;
    let tells = |r: &Rating| {
        matches!(r.group, Group::ActionRequired | Group::CheckFirst) && r.effect != Effect::Unknown
    };
    let mut rated = own.clone();
    for k in (0..hits.len()).filter(|&k| own[k].need == Need::Yes) {
        let cause = (0..hits.len())
            .filter(|&p| hits[p].belongs_to == Some(k) && tells(&own[p]))
            .filter(|&p| exactness(&hits[p]) < exactness(&hits[k]))
            .max_by_key(|&p| {
                let last = attempts.last_failed(rules, &hits[p]);
                (last, Reverse(exactness(&hits[p])), Reverse(own[p].need))
            });
        if let Some(p) = cause {
            rated[k] = own[p].clone();
        }
    }
    for k in 0..hits.len() {
        // what stands under it does not ask for more
        let main = hits[k]
            .belongs_to
            .filter(|&m| rated[k].need < rated[m].need);
        hits[k].rating = Some(rated[main.unwrap_or(k)].clone());
    }
}

/// Put the hits that need action first. Within the same need the order stays, so
/// that the most severe one leads.
pub fn sort(hits: &mut Vec<Hit>) {
    let need = |h: &Hit| h.rating.as_ref().map(|r| r.need);
    let mut order: Vec<usize> = (0..hits.len()).collect();
    order.sort_by_key(|&i| need(&hits[i]));
    let mut place = vec![0; hits.len()];
    for (new, &old) in order.iter().enumerate() {
        place[old] = new;
    }
    let mut sorted: Vec<Hit> = order.iter().map(|&i| hits[i].clone()).collect();
    for h in sorted.iter_mut() {
        h.belongs_to = h.belongs_to.map(|i| place[i]);
    }
    *hits = sorted;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::{load, parse_rules};

    fn rule(yaml: &str) -> Rule {
        let text = format!(
            "- id: X-1\n  title: t\n  match: {{ regex: x }}\n  tests: {{ match: [x] }}\n  {yaml}\n"
        );
        parse_rules(&text).unwrap().remove(0)
    }
    fn hit() -> Hit {
        Hit::new(0, None, vec![0], 1)
    }
    fn words(r: &Rule, h: &Hit) -> (&'static str, &'static str, &'static str) {
        let x = rate(r, h);
        assert!(!x.why.is_empty());
        (x.effect.as_str(), x.need.as_str(), x.group.as_str())
    }

    /// Every built-in rule says both, with one sentence, and it fits its severity.
    #[test]
    fn every_built_in_rule_says_what_it_does_and_what_to_do() {
        let rules = load(None).unwrap();
        assert!(rules.len() >= 84);
        for r in &rules {
            let d = &r.def;
            let (Some(effect), Some(need)) = (d.effect, d.action) else {
                panic!("{}: effect or action is missing", d.id);
            };
            let why = &d.action_reason;
            let ends = why.matches(". ").count() == 0 && why.ends_with('.');
            assert!(ends && why.len() > 20, "{}: one sentence: {why:?}", d.id);
            match d.severity {
                Severity::Blocker => assert_ne!(need, Need::No, "{}", d.id),
                Severity::Warning => assert_ne!(need, Need::No, "{}", d.id),
                Severity::Context => assert_ne!(need, Need::Yes, "{}", d.id),
                Severity::Noise => assert_eq!((effect, need), (Effect::None, Need::No)),
            }
            if need == Need::Yes {
                assert!(
                    matches!(effect, Effect::Limited | Effect::Blocks),
                    "{}",
                    d.id
                );
            }
        }
        // an error in a script stops nothing, and somebody has to correct it
        for id in [
            "REMEDIATION-SCRIPT-ERROR",
            "SCRIPT-STDERR",
            "REMEDIATION-FAILED",
        ] {
            let r = rules.iter().find(|r| r.def.id == id).unwrap();
            assert_eq!(r.def.severity, Severity::Warning);
            assert_eq!(words(r, &hit()), ("limited", "yes", "action required"));
        }
    }

    #[test]
    fn the_state_decides_with_the_rule() {
        let r = rule("severity: blocker\n  effect: blocks\n  action: yes\n  action_reason: Do it.");
        let with = |f: &dyn Fn(&mut Hit)| {
            let mut h = hit();
            f(&mut h);
            words(&r, &h)
        };
        assert_eq!(with(&|_| ()), ("blocks", "yes", "action required"));
        assert_eq!(rate(&r, &hit()).why, "Do it.");
        let of = |s: Standing| with(&|h| h.standing = s);
        assert_eq!(
            of(Standing::Recurring),
            ("blocks", "yes", "action required")
        );
        assert_eq!(of(Standing::Historical), ("blocks", "no", "historical"));
        assert_eq!(of(Standing::Resolved), ("none", "no", "resolved"));
        // unknown stays unknown
        assert_eq!(
            of(Standing::Unknown),
            ("unknown", "check first", "check first")
        );
        let unsure = |h: &mut Hit| h.unsure = "Asked as SYSTEM.".into();
        assert_eq!(with(&unsure), ("unknown", "check first", "check first"));
        // rated lower in this package
        let lower = |s| with(&move |h: &mut Hit| h.rated = Some(s));
        assert_eq!(
            lower(Severity::Warning),
            ("blocks", "yes", "action required")
        );
        assert_eq!(lower(Severity::Context), ("none", "no", "informational"));
        assert_eq!(lower(Severity::Noise), ("none", "no", "noise"));
    }

    /// Background stays background, however old it is.
    #[test]
    fn what_needs_nothing_is_informational() {
        let r = rule("severity: context\n  reason: r\n  effect: limited\n  action: no\n  action_reason: Fine.");
        for s in [Standing::Active, Standing::Historical, Standing::Unknown] {
            let mut h = hit();
            h.standing = s;
            assert_eq!(words(&r, &h), ("limited", "no", "informational"), "{s:?}");
        }
    }

    /// A rule of the user without the new fields still loads; it is not guessed
    /// what it means.
    #[test]
    fn a_rule_without_the_fields_is_not_guessed() {
        for severity in ["blocker", "warning"] {
            let r = rule(&format!("severity: {severity}"));
            assert_eq!(words(&r, &hit()), ("unknown", "check first", "check first"));
            assert!(rate(&r, &hit()).why.contains("does not say"));
        }
        let r = rule("severity: context\n  reason: Only a hint.");
        assert_eq!(words(&r, &hit()), ("unknown", "no", "informational"));
        assert_eq!(rate(&r, &hit()).why, "Only a hint.");
        let r = rule("severity: noise\n  reason: Harmless.");
        assert_eq!(words(&r, &hit()), ("unknown", "no", "noise"));
        // both ways of writing it, no reason needed
        for text in ["check first", "check-first"] {
            let r = rule(&format!("severity: context\n  reason: r\n  action: {text}"));
            assert_eq!(rate(&r, &hit()).need, Need::CheckFirst);
        }
        let wrong =
            "- id: X\n  title: t\n  severity: blocker\n  action: maybe\n  match: { regex: x }\n";
        assert!(parse_rules(wrong).is_err());
    }

    /// What is over under a finding is no reason to leave the finding alone.
    #[test]
    fn a_resolved_part_does_not_decide() {
        let main = "severity: blocker\n  installation: exit-code\n  effect: blocks\n  action: yes";
        let part =
            "severity: blocker\n  installation: action\n  effect: none\n  action: check first";
        let rules = [rule(main), rule(part)];
        let rate = |standing| {
            let mut hits = [hit(), Hit::new(1, None, vec![0], 1)];
            (hits[1].belongs_to, hits[1].standing) = (Some(0), standing);
            apply(&rules, &Attempts::of(&[], &[]), &mut hits);
            hits.map(|h| h.rating.unwrap().need)
        };
        assert_eq!(rate(Standing::Active), [Need::CheckFirst; 2]);
        assert_eq!(rate(Standing::Resolved), [Need::Yes, Need::No]);
    }

    /// Only a part that is open and says what it means can change the advice of the
    /// finding above it. An old one, one without a time and one of a rule without
    /// the fields say nothing about a failure that is still there.
    #[test]
    fn a_part_that_tells_nothing_does_not_decide() {
        let main = "severity: blocker\n  installation: exit-code\n  effect: blocks\n  action: yes";
        let need = |part: &str, f: &dyn Fn(&mut Hit)| {
            let rules = [rule(main), rule(part)];
            let mut hits = [hit(), Hit::new(1, None, vec![0], 1)];
            hits[1].belongs_to = Some(0);
            f(&mut hits[1]);
            apply(&rules, &Attempts::of(&[], &[]), &mut hits);
            let r = hits[0].rating.clone().unwrap();
            (r.effect, r.need, r.group)
        };
        let open = (Effect::Blocks, Need::Yes, Group::ActionRequired);
        let action = "severity: blocker\n  installation: action\n  effect: blocks\n  action: yes";
        let newer =
            "severity: blocker\n  installation: action\n  effect: none\n  action: check first";
        assert_eq!(need(newer, &|_| ()).1, Need::CheckFirst);
        for part in [action, newer] {
            for s in [Standing::Historical, Standing::Unknown] {
                assert_eq!(need(part, &|h| h.standing = s), open, "{s:?}");
            }
            let background = |h: &mut Hit| h.rated = Some(Severity::Context);
            assert_eq!(need(part, &background), open);
            let unsure = |h: &mut Hit| h.unsure = "Nobody knows.".into();
            assert_eq!(need(part, &unsure), open);
        }
        let bare = "severity: blocker\n  installation: action";
        assert_eq!(need(bare, &|_| ()), open);
    }

    /// Of parts that contradict each other the more exact one decides, of two
    /// equal ones the one that asks for more.
    #[test]
    fn of_two_parts_the_one_that_asks_for_more_decides() {
        let text = |level: &str, effect: &str, action: &str| {
            rule(&format!("severity: blocker\n  installation: {level}\n  effect: {effect}\n  action: {action}"))
        };
        let calm = text("action", "none", "check first");
        let main = text("agent", "blocks", "yes");
        for (other, want) in [
            (text("action", "blocks", "yes"), Need::Yes),
            (text("exit-code", "blocks", "yes"), Need::CheckFirst),
        ] {
            for swap in [false, true] {
                let mut rules = vec![main.clone(), calm.clone(), other.clone()];
                if swap {
                    rules.swap(1, 2);
                }
                let mut hits = [0, 1, 2].map(|i| Hit::new(i, None, vec![0], 1));
                (hits[1].belongs_to, hits[2].belongs_to) = (Some(0), Some(0));
                apply(&rules, &Attempts::of(&[], &[]), &mut hits);
                assert_eq!(hits[0].rating.as_ref().unwrap().need, want, "{swap}");
            }
        }
    }

    #[test]
    fn what_needs_action_comes_first() {
        let rating = |need| Rating {
            effect: Effect::Limited,
            need,
            why: "x".into(),
            group: Group::Informational,
        };
        // in the order of the severity; the third belongs to the first
        let needs = [Need::No, Need::Yes, Need::CheckFirst, Need::Yes, Need::No];
        let mut hits: Vec<Hit> = (needs.iter().enumerate())
            .map(|(i, &n)| Hit {
                rating: Some(rating(n)),
                belongs_to: (i == 2).then_some(0),
                ..Hit::new(i, None, vec![0], 1)
            })
            .collect();
        sort(&mut hits);
        let rules: Vec<usize> = hits.iter().map(|h| h.rule).collect();
        assert_eq!(rules, [1, 3, 2, 0, 4]);
        let main = hits.iter().find_map(|h| h.belongs_to).unwrap();
        assert_eq!(hits[main].rule, 0);
    }

    fn folder(name: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("norn-action-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// JSON, Markdown, HTML and the LLM export carry the same values, each at its
    /// finding; so does the window, which shows the JSON in the same words.
    #[test]
    fn every_output_has_the_same_values() {
        use crate::render::{action_text, esc, html, llm, markdown};
        let dir = folder("outputs");
        let line = |day: u32, t: &str, m: &str| {
            format!("<![LOG[{m}]LOG]!><time=\"{t}.0000000+000\" date=\"12-{day}-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n")
        };
        // one finding for every group: 1603 stays open, 1618 has to be watched, an
        // old one, one with a later success of the app, and background
        let run = |app: u32, day: u32, code: u32| {
            let id = format!("11111111-aaaa-4bbb-8ccc-{app:012}");
            let (word, state) = match code {
                0 => ("Success", "Detected"),
                _ => ("Failed", "NotDetected"),
            };
            [
                line(day, "10:00:00", &format!("[Win32App][ExecutionActionHandler] Handler invoked with execution type: Install for policy with id: {id} and version: 1.")),
                line(day, "10:09:00", &format!("[Win32App] lpExitCode {code}")),
                line(day, "10:09:01", &format!("[Win32App] lpExitCode is defined as {word}")),
                line(day, "10:10:00", &format!("[Win32App][DetectionActionHandler] Detection for policy with id: {id} resulted in action status: Success and detection state: {state}.")),
            ]
            .concat()
        };
        let log = [
            run(1, 2, 1603),
            run(2, 17, 1603),
            run(2, 18, 0),
            run(3, 19, 1603),
            run(4, 20, 1618),
            run(5, 21, 3010),
            // for a rule that calls it background and asks for a look
            run(6, 22, 4712),
        ];
        std::fs::write(dir.join("AppWorkload.log"), log.concat()).unwrap();
        // the log of the installer: a finding under the exit code of app 3
        let msi = "=== Verbose logging started: 12/19/2026  10:02:00  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\r\nMSI (s) (58:1C) [10:02:01:000]: Original package ==> C:\\Windows\\IMECache\\11111111-aaaa-4bbb-8ccc-000000000003_1\\app.msi\r\nAction ended 10:02:02: CA_WriteLicense. Return value 3.\r\nAction ended 10:02:02: INSTALL. Return value 3.\r\n";
        std::fs::write(dir.join("app_install.log"), msi).unwrap();
        let rules = folder("outputs-rules");
        std::fs::write(rules.join("own.yaml"), "- id: OWN\n  title: t\n  severity: context\n  reason: r\n  action: check first\n  match: { regex: 'lpExitCode 4712' }\n").unwrap();
        let a = crate::analyze::run(&crate::analyze::Options {
            inputs: vec![dir.clone()],
            rules_dir: Some(rules.clone()),
            ..Default::default()
        });
        std::fs::remove_dir_all(&dir).unwrap();
        std::fs::remove_dir_all(&rules).unwrap();
        let r = crate::report::build(&a.unwrap(), true);
        assert!(r.findings.iter().any(|f| f.belongs_to.is_some()));
        let look = |f: &Finding| f.severity == Severity::Context && f.action == Need::CheckFirst;
        assert!(r.findings.iter().any(look));
        let seen: Vec<Group> = r.summary.overview.iter().map(|c| c.group).collect();
        let want: Vec<Group> = (Group::ALL.into_iter())
            .filter(|g| *g != Group::Investigate)
            .collect();
        assert_eq!(seen, want);

        let json: serde_json::Value = serde_json::from_str(&crate::report::to_json(&r)).unwrap();
        let (md, page, handoff) = (markdown(&r), html(&r), llm(&r));
        let line = overview_text(&r.summary.overview);
        assert!(
            line.starts_with("1 action required · 2 check first"),
            "{line}"
        );
        assert!(md.contains(&format!("**Overview:** {line}\n")), "{md}");
        assert!(handoff.contains(&format!("- Overview: {line}\n")));
        for (i, c) in r.summary.overview.iter().enumerate() {
            assert_eq!(json["summary"]["overview"][i]["group"], c.group.as_str());
            assert_eq!(json["summary"]["overview"][i]["count"], c.count);
            assert!(page.contains(&format!("<b>{}</b> {}</span>", c.count, c.group.as_str())));
            let (title, n) = (c.group.title(), c.count);
            assert!(page.contains(&format!("<summary>{title} ({n})")), "{title}");
            assert!(md.contains(&format!("## {title} ({n})\n")), "{title}");
        }
        let plain = |s: &str| s.replace('\\', "");
        for (i, f) in r.findings.iter().enumerate() {
            let j = &json["findings"][i];
            assert_eq!(j["effect"], f.effect.as_str());
            assert_eq!(j["action"], f.action.as_str());
            assert_eq!(j["action_reason"], f.action_reason.as_str());
            assert_eq!(j["group"], f.group.as_str());
            let text = action_text(f);
            // as often as there are findings that say so
            let same = |f: &&Finding| action_text(f) == text;
            let n = r.findings.iter().filter(same).count();
            assert_eq!(page.matches(&esc(&text)).count(), n, "{text}");
            assert_eq!(plain(&md).matches(&text).count(), n, "{text}");
            let shown = |f: &&Finding| f.severity <= Severity::Warning || f.action != Need::No;
            let n = r.findings.iter().filter(same).filter(shown).count();
            assert_eq!(plain(&handoff).matches(&text).count(), n, "{text}");
        }
        // the findings stand in the order of the need
        let needs: Vec<Need> = (r.findings.iter())
            .filter(|f| f.belongs_to.is_none())
            .map(|f| f.action)
            .collect();
        assert!(needs.is_sorted(), "{needs:?}");
        // the window has the words of the groups in its own list
        let window = include_str!("../../norn-app/ui/app.js");
        for g in Group::ALL.into_iter().chain([Group::Noise]) {
            let (id, title, note) = (g.as_str(), g.title(), g.note());
            let start = format!("{{ id: \"{id}\", ");
            let line = window
                .lines()
                .find(|l| l.trim().starts_with(&start))
                .unwrap();
            let words = format!("title: \"{title}\", note: \"{note}\"");
            assert!(line.contains(&words), "{line}");
        }
        assert!(window.contains(
            "`Action needed: ${f.action} · effect on the device: ${f.effect} · ${f.action_reason}`"
        ));
    }

    /// The reason of a rule somebody wrote can hold a name; it is masked like the
    /// rest.
    #[test]
    fn the_reason_is_masked() {
        let dir = folder("masked");
        let rules = dir.join("rules");
        std::fs::create_dir(&rules).unwrap();
        std::fs::write(rules.join("own.yaml"), "- id: OWN\n  title: t\n  severity: warning\n  action: \"yes\"\n  action_reason: Ask kim.meier@contoso.example first.\n  match: { regex: 'lpExitCode 4711' }\n").unwrap();
        let log = dir.join("AppWorkload.log");
        std::fs::write(&log, "<![LOG[[Win32App] lpExitCode 4711]LOG]!><time=\"10:00:01.0000000+000\" date=\"12-16-2026\" component=\"x\" context=\"\" type=\"1\" thread=\"4\" file=\"\">\r\n").unwrap();
        let a = crate::analyze::run(&crate::analyze::Options {
            inputs: vec![log],
            rules_dir: Some(rules),
            ..Default::default()
        });
        std::fs::remove_dir_all(&dir).unwrap();
        let a = a.unwrap();
        for masked in [true, false] {
            let r = crate::report::build(&a, masked);
            let f = r.findings.iter().find(|f| f.rule_id == "OWN").unwrap();
            assert_eq!((f.action, f.effect), (Need::Yes, Effect::Unknown));
            assert_eq!(f.action_reason.contains("kim.meier"), !masked);
            for text in [
                crate::render::html(&r),
                crate::render::markdown(&r),
                crate::render::llm(&r),
                crate::report::to_json(&r),
            ] {
                assert_eq!(text.contains("kim.meier"), !masked);
            }
        }
    }
}
