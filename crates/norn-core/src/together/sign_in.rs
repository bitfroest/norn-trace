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
        // the sync asks the same broker
        let p = prt(sync(kim(), 0, code, "0x0"), 5, None);
        assert!(none(&p), "{code}");
        let provider = "Microsoft-Windows-DeviceManagement-Enterprise-Diagnostics-Provider";
        let text = format!("[EventID 224] {provider} ({provider}/Sync): HexInt1=0x0; HexInt2=0x0; HexInt3=0x3; HexInt4={code}; HRESULT={code}");
        let p = prt(kim(), 5, None).entry(SYNC, 0, &text, None);
        assert!(none(&p), "{code}");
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
    // offline once more hours later is no more than that
    assert_eq!(rated(&two(two(kim(), 0), 200)).0, Severity::Context);
    // it does not pass, or one of them says something else
    let hours = (0..4).fold(kim(), |p, k| two(p, k * 40));
    assert_eq!(rated(&hours).0, Severity::Warning);
    // each component alone passes, all of it together goes on for too long
    let lost = |p, m| wam(p, m, "0xCAA82EE7", Some(KIM));
    let turns = sync(lost(kim(), 0), 40, "0xcaa82ee2", "0xcaa82ee2");
    assert_eq!(rated(&lost(turns, 100)).0, Severity::Warning);
    let real = |p: Package, m: i64| prt(mdm(p, m), m + 1, None);
    assert_eq!(
        rated(&real(two(two(kim(), 0), 200), 205)).0,
        Severity::Warning
    );
    assert_eq!(rated(&real(two(kim(), 0), 9)).0, Severity::Warning);
}

/// One component is no finding by itself; a device that was offline for a moment
/// is no second one.
#[test]
fn a_short_loss_of_the_connection_is_no_second_component() {
    let p = |minutes: &[i64]| {
        let lost = |p, m: &i64| wam(p, *m, "0xCAA82EE7", Some(KIM));
        sync(minutes.iter().fold(kim(), lost), 40, "0x80070520", "0x0")
    };
    let (names, h, rules) = found(&p(&[0, 1])).unwrap();
    assert_eq!((names.len(), h.severity(&rules)), (2, Severity::Context));
    assert!(h.note.contains("without them one component"), "{}", h.note);
    // it did not pass
    let (_, h, rules) = found(&p(&[0, 40, 80])).unwrap();
    assert_eq!(h.severity(&rules), Severity::Warning);
    // two components are left without it
    let (_, h, rules) = found(&prt(p(&[0]), 41, None)).unwrap();
    assert_eq!(h.severity(&rules), Severity::Warning);
}

// ---- network, proxy, DNS and certificates

fn dns(p: Package, minute: i64, name: &str) -> Package {
    let text = format!("[EventID 1014] Microsoft-Windows-DNS-Client (System): QueryName={name}; AddressLength=16; Address=02");
    p.entry("evtx:system", minute, &text, None)
}

fn service(p: Package, minute: i64, code: &str) -> Package {
    let text = format!("[EventID 7] Contoso-Agent (Application): request failed {code}");
    p.entry("evtx:application", minute, &text, None)
}

fn schannel(p: Package, minute: i64) -> Package {
    let text = "[EventID 36882] Schannel (System): CallerProcessImageName=agent";
    p.entry("evtx:system", minute, text, None)
}

/// The line of the group, if it is one of the finding.
fn line<'a>(h: &'a Hit, name: &str) -> Option<&'a Component> {
    h.components.iter().find(|c| c.name.starts_with(name))
}

#[test]
fn a_shared_error_code_is_a_link() {
    let two = mdm(wam(kim(), 0, "0xCAA82EE7", Some(KIM)), 5);
    // the same error, once as the token broker writes it
    let (names, h, rules) = found(&service(two.clone(), 8, "0x80072EE7")).unwrap();
    assert_eq!(names.len(), 3, "{names:?}");
    // offline for a moment, as DNS says too: one component is left
    assert_eq!(h.severity(&rules), Severity::Context);
    let c = line(&h, "DNS").unwrap();
    assert_eq!(
        c.link,
        "same error as 0xCAA82EE7 in Web Account Manager (token broker)"
    );
    assert_eq!(c.events.len(), 1);
    // another error, or hours away
    for p in [
        service(two.clone(), 8, "0x80072F05"),
        service(two.clone(), 200, "0x80072EE7"),
        service(two.clone(), -200, "0x80072EE7"),
    ] {
        assert_eq!(found(&p).unwrap().0.len(), 2);
    }
}

#[test]
fn a_named_sign_in_server_is_a_link() {
    let two = mdm(wam(kim(), 0, "0xCAA20003", Some(KIM)), 5);
    let (_, h, _) = found(&dns(two.clone(), 7, "login.microsoftonline.com")).unwrap();
    assert_eq!(
        line(&h, "DNS").unwrap().link,
        "names login.microsoftonline.com"
    );
    for other in [
        "www.contoso.example",
        "login.microsoftonline.com.contoso.example",
    ] {
        assert_eq!(found(&dns(two.clone(), 7, other)).unwrap().0.len(), 2);
    }
}

#[test]
fn a_repeated_sequence_is_a_link() {
    let turn = |p: Package, m: i64| wam(schannel(p, m), m + 2, "0xCAA20003", Some(KIM));
    let twice = mdm(turn(turn(kim(), 0), 20), 45);
    assert_eq!(found(&twice).unwrap().0.len(), 2, "twice can be chance");
    let three = turn(twice, 40);
    let (_, h, _) = found(&three).unwrap();
    let c = line(&h, "Certificates").unwrap();
    assert_eq!(c.events.len(), 3);
    assert_eq!(
        c.link,
        "3 times within 5 minutes before an entry of the sign-in"
    );
    // there all the time: that some of them stand near says nothing
    let all = (0..12).fold(three, |p, k| schannel(p, -300 + k * 7));
    assert_eq!(found(&all).unwrap().0.len(), 2);
    // near each other once, though many
    let once = (0..6).fold(mdm(wam(kim(), 0, "0xCAA20003", Some(KIM)), 30), |p, _| {
        schannel(p, 1)
    });
    assert_eq!(found(&once).unwrap().0.len(), 2);
}

/// Without a second component of the sign-in it is no warning, without a link and
/// without the sign-in nothing at all.
#[test]
fn trouble_of_the_network_is_no_sign_in_problem() {
    let one = wam(kim(), 0, "0xCAA82EE7", Some(KIM));
    let (names, h, rules) = found(&dns(one.clone(), 3, "login.microsoftonline.com")).unwrap();
    assert_eq!(names.len(), 2);
    assert_eq!(h.severity(&rules), Severity::Context);
    assert!(
        h.note.contains("not two components of the sign-in"),
        "{}",
        h.note
    );
    assert!(none(&dns(one.clone(), 3, "www.contoso.example")));
    assert!(none(&dns(one, 90, "login.microsoftonline.com")));
    // four groups of them, no sign-in
    let p = dns(kim(), 0, "login.microsoftonline.com");
    let p = service(service(p, 1, "0x80072F86"), 2, "0x80072F05");
    assert!(none(&service(p, 3, "0x80072EE7")));
}

#[test]
fn a_proxy_that_wants_a_sign_in() {
    let two = mdm(wam(kim(), 0, "0xCAA20003", Some(KIM)), 5);
    let p = two.entry(
        "evtx:application",
        6,
        "[EventID 7] Contoso-Agent (Application): login.microsoftonline.com: 407 Proxy Authentication Required",
        None,
    );
    let (_, h, _) = found(&p).unwrap();
    assert_eq!(line(&h, "Proxy").unwrap().events.len(), 1);
}

/// Entries of the sign-in all the time: everything stands near one of them, before
/// and after, and that is no order.
#[test]
fn no_order_among_entries_that_come_all_the_time() {
    let often = |step: i64| {
        let p = (0..40).fold(kim(), |p, k| wam(p, k * step, "0xCAA20003", Some(KIM)));
        [9, 41, 73].iter().fold(p, |p, m| schannel(p, *m))
    };
    assert!(none(&often(4)));
}

/// What the line of a supporting group says is about entries of this finding.
#[test]
fn a_link_to_an_entry_outside_the_finding_does_not_count() {
    // the same code, but 50 minutes before the first of the two that stand together
    let p = wam(kim(), 0, "0xCAA82EE7", Some(KIM));
    let p = mdm(wam(p, 100, "0xCAA20003", Some(KIM)), 105);
    assert_eq!(found(&service(p, 50, "0x80072EE7")).unwrap().0.len(), 2);
}

/// Trouble of the network, a proxy, DNS and certificates at once, all of it tied
/// to the sign-in: with one component it is never a warning, without one nothing.
#[test]
fn all_of_the_background_with_one_component() {
    let all = |p: Package, m: i64| {
        let p = dns(p, m, "login.microsoftonline.com");
        let p = service(p, m + 1, "0x80072EE7 login.microsoftonline.com");
        let p = service(p, m + 2, "0x80072F87 login.microsoftonline.com");
        service(
            schannel(p, m + 3),
            m + 3,
            "0x80072F8F login.microsoftonline.com",
        )
    };
    let often = |p: Package| (0..4).fold(p, |p, k| all(p, k * 100));
    assert!(none(&often(kim())));
    let one: [&dyn Fn(Package, i64) -> Package; 3] = [
        &|p, m| wam(p, m, "0xCAA20003", Some(KIM)),
        &|p, m| prt(p, m, None),
        &mdm,
    ];
    for f in one {
        let p = (0..4).fold(often(kim()), |p, k| f(p, k * 100 + 4));
        let (names, h, rules) = found(&p).unwrap();
        assert!(names.len() > 2, "{names:?}");
        assert_eq!(h.severity(&rules), Severity::Context);
    }
}
