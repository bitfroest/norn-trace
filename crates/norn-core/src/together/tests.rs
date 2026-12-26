//! Invented entries, invented users.

use super::*;
use crate::rules::parse_rules;
use chrono::TimeZone;

pub(super) const KIM: &str = "S-1-12-1-1111111111-2222222222-3333333333-4444444444";
pub(super) const ALEX: &str = "S-1-12-1-5555555555-6666666666-7777777777-8888888888";

const RULES: &str = r#"
- id: ONE
  severity: context
  reason: "r"
  title: "One"
  match: { regex: 'gamma failed', source: '^evtx:gamma' }
- id: JOINT
  severity: warning
  confidence: possible
  title: "Something of the user"
  cause: "Not established."
  fix: "Look."
  together:
    at_least: 2
    within: 60
    user: { name: "a signed-in user", source: '^evtx:system', provider: Contoso-Logon, begin: [1], end: [2], field: UserSid }
    only_while:
      - { name: "a network connection", source: '^evtx:net', provider: Contoso-Net, begin: [10], end: [11], field: Guid }
    groups:
      - name: "Alpha"
        match: { regex: 'alpha failed', source: '^evtx:alpha' }
        codes: [0xCAA20003, 0xCAA82EE7]
        before_sign_in: 2
        tests: { source: 'evtx:alpha', match: ['alpha failed 0xCAA20003'], no_match: ['alpha failed 0xCAA10001'] }
      - name: "Beta"
        match: { regex: 'beta failed', source: '^evtx:beta' }
        tests: { source: 'evtx:beta', match: ['beta failed'] }
      - name: "Gamma"
        rules: [ONE]
"#;

fn at(minute: i64) -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 14, 8, 0, 0).unwrap() + Duration::minutes(minute)
}

/// Entries and what the event logs say about users and connections.
#[derive(Default, Clone)]
pub(super) struct Package {
    pub events: Vec<Event>,
    pub signs: Signs,
    /// The one the next entries are of.
    pub device: u32,
}

impl Package {
    pub fn entry(mut self, source: &str, minute: i64, text: &str, user: Option<&str>) -> Self {
        let line = self.events.len() + 1;
        let mut e = Event::new(source, &format!("{source}.evtx"), line, text.into());
        e.device = self.device;
        e.utc = Some(at(minute));
        e.local = Some(at(minute).naive_utc());
        (e.offset_min, e.tz) = (Some(0), TzBasis::Explicit);
        e.level = crate::model::Level::Error;
        if let Some(u) = user {
            let named = (e.device, e.file.clone(), line, u.into());
            self.signs.users.push(named);
        }
        self.events.push(e);
        self
    }
    /// What follows is of this device.
    fn on(mut self, device: u32) -> Self {
        self.device = device;
        self
    }
    pub fn last(&mut self) -> &mut Event {
        self.events.last_mut().unwrap()
    }
    pub fn seen(mut self, provider: &str, id: u64, field: &str, value: &str, minute: i64) -> Self {
        self.signs.seen.push(Seen {
            device: self.device,
            time: at(minute),
            provider: provider.into(),
            id,
            field: field.into(),
            value: value.into(),
        });
        self
    }
    fn logon(self, user: &str, minute: i64) -> Self {
        self.seen("Contoso-Logon", 1, "UserSid", user, minute)
    }
    fn logoff(self, user: &str, minute: i64) -> Self {
        self.seen("Contoso-Logon", 2, "UserSid", user, minute)
    }
    fn net(self, id: u64, guid: &str, minute: i64) -> Self {
        self.seen("Contoso-Net", id, "Guid", guid, minute)
    }
    fn alpha(self, minute: i64, user: Option<&str>) -> Self {
        self.entry("evtx:alpha", minute, "alpha failed 0xCAA20003", user)
    }
    fn beta(self, minute: i64, user: Option<&str>) -> Self {
        self.entry("evtx:beta", minute, "beta failed", user)
    }
    fn gamma(self, minute: i64, user: Option<&str>) -> Self {
        self.entry("evtx:gamma", minute, "gamma failed", user)
    }

    /// The findings of all rules, the way `analyze` makes them.
    pub fn judge(&self, rules: &[Rule]) -> (Vec<Event>, Vec<Hit>) {
        let mut events = self.events.clone();
        events.sort_by_key(|e| e.utc);
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        let mut list: Vec<Hit> = Vec::new();
        for (i, r) in rules.iter().enumerate() {
            let lines: Vec<usize> = (events.iter().filter(|e| r.matches(e)))
                .map(|e| e.idx)
                .collect();
            if !lines.is_empty() {
                let n = lines.len();
                list.push(Hit::new(i, None, lines, n));
            }
        }
        let end = events.iter().filter_map(|e| e.utc).max();
        hits(rules, &events, &self.signs, end, &mut list);
        join(rules, &mut list);
        (events, list)
    }
}

fn joint(p: &Package) -> Vec<Hit> {
    let rules = parse_rules(RULES).unwrap();
    check(&rules).unwrap();
    let (_, list) = p.judge(&rules);
    (list
        .into_iter()
        .filter(|h| rules[h.rule].together.is_some()))
    .collect()
}

/// The names of the groups of the only finding; empty without one.
fn groups(p: &Package) -> Vec<String> {
    let mut list = joint(p);
    assert!(list.len() < 2, "{list:?}");
    let parts = list.pop().map(|h| h.components).unwrap_or_default();
    parts.into_iter().map(|c| c.name).collect()
}

fn none(p: &Package) -> bool {
    groups(p).is_empty()
}

#[test]
fn two_groups_of_one_user_stand_together() {
    let p = Package::default().alpha(0, Some(KIM)).beta(60, Some(KIM));
    let h = joint(&p).remove(0);
    assert_eq!(h.components.len(), 2);
    assert_eq!((h.count, h.events.len()), (2, 2));
    assert_eq!(h.subject.as_deref(), Some(KIM));
    assert_eq!(h.standing, Standing::Active);
    assert!(h.note.contains("Root cause: not established"), "{}", h.note);
    // read in another order, from other files
    let other = Package::default().beta(60, Some(KIM)).alpha(0, Some(KIM));
    assert_eq!(groups(&other), groups(&p));
    // the hits of a rule are a group like any other
    let p = Package::default().gamma(3, Some(KIM)).alpha(1, Some(KIM));
    assert_eq!(groups(&p), ["Alpha", "Gamma"]);
}

#[test]
fn one_group_alone_says_nothing() {
    for one in [Package::alpha, Package::beta, Package::gamma] {
        let p = one(Package::default(), 0, Some(KIM));
        assert!(none(&p));
        assert!(
            none(&one(one(p, 5, Some(KIM)), 6, Some(KIM))),
            "twice the same group"
        );
    }
}

#[test]
fn too_far_apart() {
    let p = Package::default().alpha(0, Some(KIM));
    assert!(none(&p.clone().beta(61, Some(KIM))));
    assert!(none(&p.clone().beta(300, Some(KIM))));
    // what lies in between is of the same group and does not carry it over
    let chain = p.alpha(50, Some(KIM)).alpha(100, Some(KIM));
    let h = joint(&chain.beta(150, Some(KIM))).remove(0);
    assert_eq!(
        h.components[0].events.len(),
        1,
        "only the one within the hour"
    );
    assert_eq!(h.count, 2);
}

#[test]
fn different_users_are_not_put_together() {
    let p = Package::default().alpha(0, Some(KIM)).beta(5, Some(ALEX));
    assert!(none(&p));
    // each of them on his own
    let p = p.beta(6, Some(KIM)).alpha(7, Some(ALEX));
    let users: BTreeSet<_> = joint(&p).into_iter().filter_map(|h| h.subject).collect();
    assert_eq!(users, BTreeSet::from([KIM.into(), ALEX.into()]));
}

#[test]
fn an_unknown_user_is_not_the_same_user() {
    assert!(none(&Package::default().alpha(0, None).beta(5, None)));
    assert!(none(&Package::default().alpha(0, Some(KIM)).beta(5, None)));
    // SYSTEM is no user
    let p = Package::default()
        .alpha(0, Some("S-1-5-18"))
        .beta(5, Some("S-1-5-18"));
    assert!(none(&p));
    // the finding tells what it left out
    let p = Package::default()
        .alpha(0, Some(KIM))
        .beta(5, Some(KIM))
        .beta(6, None);
    let h = joint(&p).remove(0);
    assert_eq!(h.count, 2);
    assert!(
        h.note
            .contains("1 more entry is not counted: the user is not known"),
        "{}",
        h.note
    );
}

#[test]
fn who_was_signed_in_tells_the_user() {
    let p = Package::default().logon(KIM, 0);
    let two = |p: Package| p.alpha(10, Some(KIM)).beta(12, None);
    let h = joint(&two(p.clone())).remove(0);
    let by: Vec<usize> = h.components.iter().map(|c| c.by_sign_in).collect();
    assert_eq!(by, [0, 1]);
    // two users: it could be either
    assert!(none(&two(p.clone().logon(ALEX, 5))));
    // the other one has left again
    assert_eq!(
        groups(&two(p.clone().logon(ALEX, 5).logoff(ALEX, 6))).len(),
        2
    );
    // before the log begins nothing is known
    assert!(none(
        &Package::default()
            .alpha(-5, Some(KIM))
            .beta(-4, None)
            .logon(KIM, 0)
    ));
    // somebody whose sign-in is older than the log
    let p = Package::default().logon(KIM, 0).logoff(ALEX, 30);
    assert!(none(&two(p)));
}

#[test]
fn nobody_signed_in() {
    let p = Package::default().logon(KIM, -60).logoff(KIM, -10);
    assert!(none(&p.clone().alpha(0, Some(KIM)).beta(1, None)));
    assert!(none(&p.clone().alpha(0, Some(KIM)).beta(1, Some(KIM))));
    // a start of Windows ends every sign-in
    let boot = "[EventID 12] Microsoft-Windows-Kernel-General (System): x";
    let mut p = Package::default()
        .logon(KIM, -60)
        .entry("evtx:system", -5, boot, None);
    p.last().component = "Microsoft-Windows-Kernel-General".into();
    p.last().thread = "12".into();
    assert!(none(&p.clone().alpha(0, None).beta(1, None)));
    assert_eq!(
        groups(&p.logon(KIM, -4).alpha(0, None).beta(1, None)).len(),
        2
    );
}

#[test]
fn right_before_the_sign_in() {
    // Alpha may stand up to 2 minutes before, Beta not
    let p = Package::default().logon(ALEX, -90).logoff(ALEX, -80);
    let p = p.logon(KIM, 10).beta(11, None);
    assert_eq!(groups(&p.clone().alpha(8, None)), ["Alpha", "Beta"]);
    assert!(none(&p.clone().alpha(7, None)));
    let p = Package::default().logon(ALEX, -90).logoff(ALEX, -80);
    assert!(none(&p.logon(KIM, 10).beta(9, None).alpha(11, None)));
    // before the first record of the log somebody else can be there
    let p = Package::default().logon(KIM, 10);
    assert!(none(&p.alpha(8, None).beta(11, None)));
}

/// The others who sign in right after it make the user of an entry uncertain.
#[test]
fn several_sign_ins_right_after_an_entry() {
    let gone = || Package::default().logon(ALEX, -90).logoff(ALEX, -80);
    let two = |p: Package| p.alpha(9, None).beta(12, None);
    let who = |p: &Package| joint(p).into_iter().next().and_then(|h| h.subject);
    assert_eq!(who(&two(gone().logon(KIM, 10))).as_deref(), Some(KIM));
    // both within two minutes, or at the same moment
    for other in [10, 11] {
        let p = gone().logon(KIM, 10).logon(ALEX, other).logoff(ALEX, 12);
        assert!(none(&two(p)), "{other}");
    }
    // later than that it is no longer about this entry
    let p = gone().logon(KIM, 10).logon(ALEX, 13);
    assert_eq!(who(&two(p)).as_deref(), Some(KIM));
}

/// The switch to another user: Kim is signed in, Alex signs in at the lock
/// screen. An attempt right before it can be about either.
#[test]
fn a_fast_switch_to_another_user() {
    let p = Package::default().logon(KIM, 0).logon(ALEX, 20);
    let left = |p: Package| joint(&p).into_iter().next().map(|h| h.note);
    assert!(left(p.clone().alpha(18, None).beta(15, Some(KIM))).is_none());
    // the record names its user, or it is long before
    assert!(left(p.clone().alpha(18, Some(KIM)).beta(15, None)).is_some());
    assert!(left(p.clone().alpha(17, None).beta(15, None)).is_some());
    // Beta fails in the session, not at the sign-in
    assert!(left(p.beta(19, None).alpha(15, None)).is_some());
    // the same user once more is nobody else
    let p = Package::default().logon(KIM, 0).logon(KIM, 20);
    assert!(left(p.alpha(18, None).beta(15, None)).is_some());
    let p = Package::default().logon(KIM, 0).logoff(KIM, 19);
    assert!(left(p.logon(KIM, 20).alpha(18, None).beta(15, None)).is_some());
}

#[test]
fn at_the_very_moment_of_a_sign_in_or_sign_out() {
    let two = |p: Package, m: i64| groups(&p.beta(m, None).alpha(m, None)).len();
    let p = Package::default().logon(KIM, 0).logoff(KIM, 30);
    assert_eq!([0, 29, 30].map(|m| two(p.clone(), m)), [2, 2, 0]);
}

/// Without the record of the sign-out both are there, so it can be either; a
/// start of Windows clears it up.
#[test]
fn a_sign_out_that_is_not_in_the_log() {
    let p = Package::default().logon(KIM, 0).logon(ALEX, 60);
    assert!(none(&p.clone().alpha(90, None).beta(91, None)));
    let boot = "[EventID 12] Microsoft-Windows-Kernel-General (System): x";
    let mut p = p.entry("evtx:system", 100, boot, None).logon(ALEX, 101);
    p.last().component = "Microsoft-Windows-Kernel-General".into();
    p.last().thread = "12".into();
    let h = joint(&p.alpha(102, None).beta(103, None)).remove(0);
    assert_eq!(h.subject.as_deref(), Some(ALEX));
}

/// The clock is set back while Kim leaves and Alex comes: by their times both
/// are there, and no entry goes to the wrong one.
#[test]
fn a_clock_that_is_set_back() {
    // in the order they were written: Kim 0 to 100, back by 95, Alex from 6
    let p = Package::default()
        .logon(KIM, 0)
        .logoff(KIM, 100)
        .logon(ALEX, 6);
    assert!(none(&p.clone().alpha(20, None).beta(21, None)));
    let h = joint(&p.alpha(20, Some(ALEX)).beta(21, Some(ALEX))).remove(0);
    assert_eq!(h.subject.as_deref(), Some(ALEX));
}

#[test]
fn without_a_network() {
    let both = |p: Package| p.alpha(10, Some(KIM)).beta(11, Some(KIM));
    let p = Package::default().net(10, "{a}", 0);
    assert_eq!(groups(&both(p.clone())).len(), 2);
    let off = p.clone().net(11, "{a}", 5);
    assert!(none(&both(off.clone())));
    // back again, or still connected another way
    assert_eq!(groups(&both(off.clone().net(10, "{a}", 6))).len(), 2);
    assert_eq!(groups(&both(off.net(10, "{b}", 1))).len(), 2);
    // connected since before the log begins
    let p = p.net(11, "{a}", 5).net(11, "{b}", 30);
    assert_eq!(groups(&both(p)).len(), 2);
}

#[test]
fn an_entry_without_a_certain_time_does_not_count() {
    for unsure in [(|e: &mut Event| e.utc = None) as fn(&mut Event), |e| {
        e.tz = TzBasis::Unknown
    }] {
        let mut p = Package::default().alpha(0, Some(KIM)).beta(1, Some(KIM));
        unsure(p.last());
        assert!(none(&p));
        let h = joint(&p.beta(2, Some(KIM))).remove(0);
        assert_eq!(h.count, 2);
        assert!(h.note.contains("the time is not certain"), "{}", h.note);
    }
}

/// The finding of the rule stays; if all its entries stand in the joint one, it
/// is not counted once more.
#[test]
fn single_findings_stay_and_do_not_count_twice() {
    let rules = parse_rules(RULES).unwrap();
    let p = Package::default().alpha(0, Some(KIM)).gamma(1, Some(KIM));
    let below = |p: &Package| -> Vec<Option<usize>> {
        let (_, list) = p.judge(&rules);
        assert_eq!(list.len(), 2);
        assert!(rules[list[1].rule].together.is_some());
        list.iter().map(|h| h.belongs_to).collect()
    };
    assert_eq!(below(&p), [Some(1), None]);
    // it has an entry of its own
    assert_eq!(below(&p.clone().gamma(500, Some(KIM))), [None, None]);
}

#[test]
fn what_a_rule_says_is_over_does_not_count() {
    let rules = parse_rules(RULES).unwrap();
    let p = Package::default().alpha(0, Some(KIM)).gamma(1, Some(KIM));
    let (events, list) = p.judge(&rules);
    let judge = |change: fn(&mut Hit)| {
        let mut l = vec![list[0].clone()];
        change(&mut l[0]);
        hits(&rules, &events, &p.signs, None, &mut l);
        l.len() - 1
    };
    assert_eq!(judge(|_| {}), 1);
    assert_eq!(judge(|h| h.standing = Standing::Resolved), 0);
    assert_eq!(judge(|h| h.rated = Some(Severity::Noise)), 0);
    assert_eq!(judge(|h| h.unsure = "ran as another account".into()), 0);
}

#[test]
fn a_wrong_rule_is_refused_with_the_reason() {
    let e = |from: &str, to: &str| {
        assert!(RULES.contains(from), "{from}");
        let r = parse_rules(&RULES.replacen(from, to, 1));
        match r.and_then(|r| check(&r)) {
            Err(e) => e,
            Ok(()) => panic!("accepted: {from} -> {to}"),
        }
    };
    for (from, to, why) in [
        (
            "severity: warning",
            "severity: blocker",
            "severity has to be",
        ),
        (
            "confidence: possible",
            "confidence: probable",
            "confidence has to be",
        ),
        ("  confidence: possible\n", "", "confidence has to be"),
        ("at_least: 2", "at_least: 1", "at_least has to be 2"),
        ("at_least: 2", "at_least: 4", "3 groups, but at_least is 4"),
        ("within: 60", "within: 0", "within has to be"),
        ("within: 60", "within: 2000", "within has to be"),
        ("name: \"Beta\"", "name: \"Alpha\"", "there twice"),
        ("rules: [ONE]", "rules: []", "needs rules or match"),
        ("rules: [ONE]", "rules: [TWO]", "unknown rule TWO"),
        ("rules: [ONE]", "rules: [JOINT]", "such a rule itself"),
        (
            "rules: [ONE]",
            "rules: [ONE]\n        codes: [1]",
            "codes without match",
        ),
        ("'beta failed', source", "'beta (', source", "(Beta)"),
        ("before_sign_in: 2", "before_sign_in: 90", "before_sign_in"),
        ("within: 60", "whithin: 60", "whithin"),
        ("end: [2]", "end: [1]", "both begin and end"),
        ("begin: [1]", "begin: []", "needs name"),
        (
            "rules: [ONE]",
            "rules: [ONE]\n        supporting: true",
            "needs linked_by",
        ),
        (
            "rules: [ONE]",
            "rules: [ONE]\n        names: 'x'",
            "names is for",
        ),
        (
            "rules: [ONE]",
            "rules: [ONE]\n        supporting: true\n        names: 'x'",
            "names has no group",
        ),
        (
            "    groups:\n",
            "    linked_by: { same_codes: [], times: 1, minutes: 5 }\n    groups:\n",
            "linked_by needs",
        ),
        (
            "    groups:\n",
            "    passing: { codes: [], text: x }\n    groups:\n",
            "passing needs",
        ),
        ("field: Guid", "field: 'G-u'", "is no name"),
        (
            "  title: \"Something",
            "  match: { regex: x }\n  title: \"Something",
            "`match`",
        ),
        (
            "  title: \"Something",
            "  subject: x\n  title: \"Something",
            "`subject`",
        ),
        (
            "  title: \"Something",
            "  observation: x\n  title: \"Something",
            "does not go with `observation`",
        ),
        (
            "  title: \"Something",
            "  operation: 'a(b)'\n  title: \"Something",
            "does not go with `operation`",
        ),
        (
            "  title: \"Something",
            "  contradicted_by: { within: 5 }\n  title: \"Something",
            "does not go with `contradicted_by`",
        ),
        (
            "  title: \"Something",
            "  hypotheses: [{ text: H, refs: [x], confirmed_by: { regex: 'y' } }]\n  title: \"Something",
            "does not go with `hypotheses`",
        ),
    ] {
        let got = e(from, to);
        assert!(got.contains(why), "{to}: {got}");
        assert!(got.contains("JOINT") || got.contains(why), "{got}");
    }
}

#[test]
fn the_test_lines_of_the_groups_are_run() {
    let rules = parse_rules(RULES).unwrap();
    assert_eq!(self_test(&rules[1]), Vec::<String>::new());
    let bad = RULES.replacen("['alpha failed 0xCAA20003']", "['alpha failed']", 1);
    assert_eq!(self_test(&parse_rules(&bad).unwrap()[1]).len(), 1);
    let bad = RULES.replacen("match: ['beta failed']", "no_match: ['beta failed']", 1);
    assert_eq!(self_test(&parse_rules(&bad).unwrap()[1]).len(), 2);
}

/// What is taken from a record, in the layout the parser gives it.
#[test]
fn fields_of_a_record() {
    let rules = parse_rules(RULES).unwrap();
    let t = rules[1].together.as_ref().unwrap();
    let states: Vec<&State> = t.states().collect();
    let record = |provider: &str, id: Value| {
        serde_json::json!({ "Event": {
            "System": { "Provider": { "#attributes": { "Name": provider } }, "EventID": id,
                "Security": { "#attributes": { "UserID": KIM } } },
            "EventData": { "TSId": 1, "UserSid": ALEX } } })
    };
    let r = record("Contoso-Logon", 1.into());
    let s = seen_in(&r, at(0), &states).unwrap();
    assert_eq!(
        (s.id, s.field.as_str(), s.value.as_str()),
        (1, "UserSid", ALEX)
    );
    assert_eq!(user_of(&r), Some(KIM));
    let with_attributes = serde_json::json!({ "#attributes": { "Qualifiers": 1 }, "#text": 2 });
    assert_eq!(
        seen_in(&record("Contoso-Logon", with_attributes), at(0), &states)
            .unwrap()
            .id,
        2
    );
    assert_eq!(
        seen_in(&record("Contoso-Logon", 3.into()), at(0), &states),
        None
    );
    assert_eq!(seen_in(&record("Netwtw14", 1.into()), at(0), &states), None);
    // the name is searched as the file holds it
    let wide: Vec<u8> = "xUserSid"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    assert!(states[0].bytes.is_match(&wide) && !states[1].bytes.is_match(&wide));
}

const PLAIN: &str = r#"
- id: LONE
  severity: context
  reason: "r"
  title: "Lone"
  match: { regex: 'uno failed' }
- id: BOTH
  severity: warning
  confidence: possible
  action: check first
  title: "Two parts"
  cause: "Not established."
  fix: "Look."
  together:
    groups:
      - { name: "Uno", rules: [LONE] }
      - { name: "Due", match: { regex: 'due failed' }, tests: { match: ['due failed'] } }
"#;

/// A package read from disk, with a rule of its own: every output shows the same
/// lines, the numbers count it once.
#[test]
fn every_output_shows_the_same_lines() {
    let dir = std::env::temp_dir().join(format!("norn-together-{}", std::process::id()));
    let (logs, own) = (dir.join("in"), dir.join("rules"));
    for d in [&logs, &own] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(own.join("own.yaml"), PLAIN).unwrap();
    let line = |text: &str, minute: u32| {
        format!("<![LOG[{text} for kim.muster@contoso.example]LOG]!><time=\"08:{minute:02}:00.0000000\" date=\"12-14-2026\" component=\"Test\" context=\"\" type=\"3\" thread=\"1\" file=\"\">\n")
    };
    let write = |name: &str, text: String| std::fs::write(logs.join(name), text).unwrap();
    write(
        "AppWorkload.log",
        line("due failed", 9) + &line("due failed", 12),
    );
    write("IntuneManagementExtension.log", line("uno failed", 3));
    let a = crate::analyze::run(&crate::analyze::Options {
        inputs: vec![logs.clone()],
        rules_dir: Some(own.clone()),
        tz: Some(0),
        ..Default::default()
    })
    .unwrap();
    // the user of a finding, as an account of Entra ID and of a domain
    let mut a = a;
    let at = |h: &Hit| !h.components.is_empty();
    let i = a.hits.iter().position(at).unwrap();
    for sid in [KIM, "S-1-5-21-1111111111-2222222222-3333333333-1234"] {
        a.hits[i].subject = Some(sid.into());
        for masked in [true, false] {
            let r = crate::report::build(&a, masked);
            let json = serde_json::to_string(&r).unwrap();
            let (md, html) = (crate::render::markdown(&r), crate::render::html(&r));
            for out in [md, html, crate::render::llm(&r), json] {
                assert_eq!(out.contains(sid), !masked, "{sid}");
                assert_eq!(out.contains("kim.muster"), !masked);
            }
        }
    }
    a.hits[i].subject = None;
    for masked in [true, false] {
        let r = crate::report::build(&a, masked);
        assert_eq!(crate::check::contradictions(&r), []);
        let at = |id: &str| r.findings.iter().position(|f| f.rule_id == id).unwrap();
        let (f, lone) = (&r.findings[at("BOTH")], &r.findings[at("LONE")]);
        assert_eq!((f.count, f.components.len(), f.evidence.len()), (3, 2, 3));
        assert_eq!(f.cause_label, "Root cause");
        assert_eq!(
            lone.belongs_to.as_ref().map(|b| b.finding),
            Some(at("BOTH"))
        );
        assert_eq!((r.summary.warnings, r.summary.belonging), (1, 1));
        let due = &f.components[1];
        assert_eq!((due.name.as_str(), due.count), ("Due", 2));
        assert!(
            due.text.starts_with("Due: 2×, ") && due.text.contains("AppWorkload.log:1, 2"),
            "{}",
            due.text
        );
        let md = crate::render::markdown(&r);
        let html = crate::render::html(&r);
        for (what, out) in [("md", &md), ("llm", &crate::render::llm(&r))] {
            for c in &f.components {
                assert!(out.contains(&format!("- {}", c.text)), "{what}: {}", c.text);
            }
            assert!(out.contains("Root cause: not established"), "{what}");
            assert!(out.contains("Also a finding of its own: Lone"), "{what}");
        }
        for c in &f.components {
            assert!(html.contains(&format!("<li>{}</li>", c.text)), "{}", c.text);
        }
        assert!(html.contains("Root cause: not established"));
        let json = serde_json::to_value(&r).unwrap();
        let of = |i: usize| json["findings"][i].get("components").cloned();
        assert_eq!(of(at("BOTH")).unwrap()[1]["text"], due.text.as_str());
        assert_eq!(of(at("LONE")), None, "only where there are any");
        assert_eq!(md.contains("kim.muster"), !masked);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

// ---- several devices (#148)

#[test]
fn groups_of_two_devices_are_not_put_together() {
    let p = Package::default().alpha(0, Some(KIM));
    assert!(!none(&p.clone().beta(5, Some(KIM))));
    assert!(none(&p.clone().on(1).beta(5, Some(KIM))));
    // each device has a finding of its own, whichever is read first
    let both = |first: u32, second: u32| {
        let p = Package::default().on(first);
        let p = p.alpha(0, Some(KIM)).beta(5, Some(KIM)).on(second);
        joint(&p.alpha(1, Some(KIM)).beta(6, Some(KIM)))
    };
    for list in [both(0, 1), both(1, 0)] {
        let counts: Vec<usize> = list.iter().map(|h| h.count).collect();
        assert_eq!(counts, [2, 2]);
    }
}

#[test]
fn who_signs_in_on_another_device_says_nothing() {
    // the entries name nobody: the sign-ins have to tell it
    let two = |p: Package| p.alpha(0, None).beta(5, None);
    assert!(!none(&two(Package::default().logon(KIM, -10))));
    assert!(none(&two(Package::default().on(1).logon(KIM, -10).on(0))));
    // Alex on the other one makes Kim no less certain
    let p = Package::default().logon(KIM, -10).on(1).logon(ALEX, -9);
    let list = joint(&two(p.on(0)));
    assert_eq!(list[0].subject.as_deref(), Some(KIM));
    // nor does it end her session, or a start of Windows there
    for (own, other) in [(0, 1), (1, 0)] {
        let p = Package::default().on(own).logon(KIM, -10);
        let p = p.on(other).logoff(KIM, -5);
        let mut p = two(p.entry("evtx:system", -4, "x", None).on(own));
        let start = &mut p.events[0];
        (start.component, start.thread) = ("Microsoft-Windows-Kernel-General".into(), "12".into());
        assert!(!none(&p), "{own}");
        p.events[0].device = own;
        assert!(none(&p), "{own}");
    }
}

#[test]
fn the_network_of_another_device_does_not_count() {
    let two = |p: Package| p.on(0).alpha(0, Some(KIM)).beta(5, Some(KIM));
    let gone = |p: Package| p.net(10, "{a}", -20).net(11, "{a}", -10);
    assert!(none(&two(gone(Package::default()))));
    assert!(!none(&two(gone(Package::default().on(1)))));
}

#[test]
fn what_is_left_out_is_counted_for_its_device() {
    let p = Package::default().alpha(0, Some(KIM)).beta(5, Some(KIM));
    let more = |device: u32| joint(&p.clone().on(device).alpha(3, None)).remove(0).note;
    assert!(
        more(0).contains("1 more entry is not counted"),
        "{}",
        more(0)
    );
    assert!(!more(1).contains("not counted"), "{}", more(1));
}

#[test]
fn the_signs_of_two_packages_of_one_device_belong_together() {
    let of = |p: Package| p.logon(KIM, -10).net(10, "{a}", -20).signs;
    let users = |sid: &str| Package::default().alpha(0, Some(sid)).signs;
    // package 1 is read first, package 2 is the same device
    let mut all = Signs::default();
    for (n, s) in [of(Package::default()), users(KIM), users(ALEX)]
        .into_iter()
        .enumerate()
    {
        all.extend(n as u32, s);
    }
    all.renumber(|n| [4, 4, 7][n as usize]);
    assert_eq!(all.seen.len(), 2);
    assert!(all.seen.iter().all(|x| x.device == 4));
    let users: Vec<(u32, &str)> = all.users.iter().map(|x| (x.0, x.3.as_str())).collect();
    assert_eq!(users, [(4, KIM), (7, ALEX)]);
}
