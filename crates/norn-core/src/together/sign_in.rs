//! The built-in rule SIGN-IN-USER, with invented entries.

use super::tests::{Package, ALEX, KIM};
use super::*;

const AAD: &str = "evtx:microsoft-windows-aad-operational";
const SYNC: &str = "evtx:microsoft-windows-devicemanagement-enterprise-diagnostics-provider-sync";

fn wam(p: Package, minute: i64, code: &str, user: Option<&str>) -> Package {
    let text = format!("[EventID 1098] Microsoft-Windows-AAD (Microsoft-Windows-AAD/Operational): Error={code}; ErrorMessage=x; AdditionalInformation=y");
    p.entry(AAD, minute, &text, user)
}

fn prt(p: Package, minute: i64, user: Option<&str>) -> Package {
    let text = "[EventID 1081] Microsoft-Windows-AAD (Microsoft-Windows-AAD/Operational): Error=invalid_grant; ErrorDescription=AADSTS50155";
    p.entry(AAD, minute, text, user)
}

/// The two tokens of a sync, with their results.
fn sync(p: Package, minute: i64, user: &str, device: &str) -> Package {
    let provider = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";
    let text =
        format!("[EventID 212] {provider} ({provider}/Sync): HRESULT1={user}; HRESULT2={device}");
    p.entry(SYNC, minute, &text, None)
}

fn mdm(p: Package, minute: i64) -> Package {
    sync(p, minute, "0xcaa20003", "0x0")
}

const LOGON: &str = "Microsoft-Windows-Winlogon";
const NET: &str = "Microsoft-Windows-NetworkProfile";

/// Kim has been signed in for an hour.
fn kim() -> Package {
    Package::default().seen(LOGON, 7001, "UserSid", KIM, -60)
}

/// The groups of the only finding of the rule, and the finding.
fn found(p: &Package) -> Option<(Vec<String>, Hit, Vec<Rule>)> {
    let rules = crate::rules::load(None).unwrap();
    let (_, list) = p.judge(&rules);
    let mut of = (list.into_iter()).filter(|h| rules[h.rule].def.id == "SIGN-IN-USER");
    let h = of.next()?;
    assert!(of.next().is_none(), "more than one finding");
    let names = h.components.iter().map(|c| c.name.clone()).collect();
    Some((names, h, rules))
}

fn none(p: &Package) -> bool {
    found(p).is_none()
}

#[test]
fn two_components_of_one_user() {
    let p = mdm(wam(kim(), 0, "0xCAA20003", Some(KIM)), 20);
    let (names, h, rules) = found(&p).unwrap();
    assert_eq!(names.len(), 2, "{names:?}");
    assert_eq!(h.severity(&rules), Severity::Warning);
    assert_eq!(rules[h.rule].def.confidence, Some(Confidence::Possible));
    assert!(h.note.contains("Root cause: not established"), "{}", h.note);
    // read in another order
    let other = wam(mdm(kim(), 20), 0, "0xCAA20003", Some(KIM));
    assert_eq!(found(&other).unwrap().0, names);
    // each pair of them, and all three
    assert_eq!(found(&mdm(prt(kim(), 0, None), 5)).unwrap().0.len(), 2);
    let p = prt(wam(kim(), 0, "0xCAA20004", Some(KIM)), 5, None);
    assert_eq!(found(&p).unwrap().0.len(), 2);
    assert_eq!(found(&mdm(p, 9)).unwrap().0.len(), 3);
}

#[test]
fn one_component_alone() {
    let twice = |f: &dyn Fn(Package, i64) -> Package| f(f(kim(), 0), 5);
    assert!(none(&twice(&|p, m| wam(p, m, "0xCAA20003", Some(KIM)))));
    assert!(none(&twice(&|p, m| prt(p, m, None))));
    assert!(none(&twice(&mdm)));
}

#[test]
fn hours_apart_or_another_user() {
    let p = wam(kim(), 0, "0xCAA20003", Some(KIM));
    assert!(none(&mdm(p.clone(), 180)));
    // Alex works, the entry of the token broker is about Kim
    let p = Package::default().seen(LOGON, 7001, "UserSid", ALEX, -60);
    assert!(none(&mdm(wam(p, 0, "0xCAA20003", Some(KIM)), 5)));
}

#[test]
fn the_token_of_the_device_is_not_the_one_of_the_user() {
    let p = wam(kim(), 0, "0xCAA20003", Some(KIM));
    assert!(none(&sync(p.clone(), 5, "0x0", "0xcaa20003")));
    let provider = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";
    let one = |device: &str| {
        let text = format!("[EventID 224] {provider} ({provider}/Sync): HexInt1=0x0; HexInt2={device}; HexInt3=0x5; HexInt4=0xcaa20003; HRESULT=0xcaa20003");
        p.clone().entry(SYNC, 5, &text, None)
    };
    assert!(none(&one("0x1")));
    assert_eq!(found(&one("0x0")).unwrap().0.len(), 2);
    // as the trace writes it
    let text = format!(
        "[EventID 224] {provider}: HexInt1=0x00000000; HexInt2=0x00000000; HRESULT=0xCAA20003"
    );
    let mut etl = p.clone().entry("etl:trace", 5, &text, None);
    etl.last().component = provider.into();
    assert_eq!(found(&etl).unwrap().0.len(), 2);
}

/// 0x80070520: there is no such session.
#[test]
fn nobody_signed_in_is_no_failed_sign_in() {
    let gone = || kim().seen(LOGON, 7002, "UserSid", KIM, -10);
    let two = |p: Package| prt(sync(p, 0, "0x80070520", "0x0"), 5, None);
    assert!(none(&two(gone())));
    // the logs do not tell who was signed in
    assert!(none(&two(Package::default())));
    assert_eq!(found(&two(kim())).unwrap().0.len(), 2);
}

#[test]
fn prompts_are_no_failure() {
    for code in ["0xCAA10001", "0xCAA2000C"] {
        assert!(none(&mdm(wam(kim(), 0, code, Some(KIM)), 5)), "{code}");
    }
}

/// dsregcmd states no time and, run as the computer account, nothing about a user.
#[test]
fn what_dsregcmd_says_does_not_count() {
    let rules = crate::rules::load(None).unwrap();
    let id = |id: &str| rules.iter().position(|r| r.def.id == id).unwrap();
    let no_prt = Hit::new(id("DSREG-NO-PRT"), None, Vec::new(), 1);
    let as_computer = Hit {
        unsure: "ran as the computer account".into(),
        ..no_prt.clone()
    };
    let judge = |p: &Package, extra: &Hit| {
        let (events, _) = p.judge(&rules);
        let mut l = vec![extra.clone()];
        hits(&rules, &events, &p.signs, None, &mut l);
        l.into_iter().nth(1)
    };
    let one = wam(kim(), 0, "0xCAA20003", Some(KIM));
    for dsreg in [&no_prt, &as_computer] {
        assert!(judge(&one, dsreg).is_none());
    }
    // where there is a finding, it names the one that states no time
    let both = mdm(one, 5);
    let told = |h: &Hit| judge(&both, h).unwrap().note.contains("(see DSREG-NO-PRT)");
    assert!(told(&no_prt) && !told(&as_computer));
}

#[test]
fn an_entry_without_a_certain_time() {
    let mut p = mdm(wam(kim(), 0, "0xCAA20003", Some(KIM)), 5);
    p.last().tz = TzBasis::Unknown;
    assert!(none(&p));
}

/// The sign-in itself fails: Windows notes the user only after it.
#[test]
fn a_token_that_fails_right_before_the_desktop() {
    let p = Package::default()
        .seen(LOGON, 7001, "UserSid", ALEX, -90)
        .seen(LOGON, 7002, "UserSid", ALEX, -80)
        .seen(LOGON, 7001, "UserSid", KIM, 1);
    let (names, h, _) = found(&mdm(prt(p, 0, None), 10)).unwrap();
    assert_eq!((names.len(), h.subject.as_deref()), (2, Some(KIM)));
}

#[test]
fn without_a_network_nothing_is_said_about_the_sign_in() {
    let p = kim()
        .seen(NET, 10000, "Guid", "{a}", -50)
        .seen(NET, 10001, "Guid", "{a}", -1);
    let two = |p: Package| mdm(wam(p, 0, "0xCAA82EE7", Some(KIM)), 5);
    assert!(none(&two(p.clone())));
    assert!(!none(&two(p.seen(NET, 10000, "Guid", "{b}", 0))));
}

/// Nothing but errors of the connection for a while: the device had none.
#[test]
fn a_short_loss_of_the_connection_is_no_warning() {
    let two = |p: Package, m: i64| {
        let p = wam(p, m, "0xCAA82EE7", Some(KIM));
        sync(p, m + 5, "0xcaa82ee2", "0xcaa82ee2")
    };
    let rated = |p: &Package| {
        let (_, h, rules) = found(p).unwrap();
        (h.severity(&rules), h.note)
    };
    let (severity, note) = rated(&two(kim(), 0));
    assert_eq!(severity, Severity::Context);
    assert!(note.contains("errors of the connection"), "{note}");
    // again hours later, or one of them says something else
    assert_eq!(rated(&two(two(kim(), 0), 200)).0, Severity::Warning);
    assert_eq!(rated(&mdm(two(kim(), 0), 9)).0, Severity::Warning);
}
