//! Several packages in one analysis: an entry decides only for its own device (#147).

use super::*;

const IME: &str = "Logs/IME/IntuneManagementExtension.log";
/// Asks whether the disk is full, and has a step for that case.
const DISK: &str = "- { id: T-ASK, severity: warning, title: T, observation: O, cause: C, fix: [{ step: Do it, effort: low, risk: none }, { step: Free space, effort: low, risk: none, fixes: The disk is full }], match: { source: appworkload, regex: 'lpExitCode 1603' }, hypotheses: [{ text: The disk is full, refs: ['https://example.com/disk'], confirmed_by: { regex: 'FULL' }, ruled_out_by: { regex: 'ROOM' }, tests: { confirms: ['FULL'], rules_out: ['ROOM'] } }], tests: { match: ['lpExitCode 1603'] } }";

type Files<'a> = Vec<(&'a str, String)>;

/// An entry about the app.
fn says(time: &str, what: &str) -> String {
    line(
        20,
        time,
        &format!("[Win32App] {what} for app with id: {APP}"),
    )
}
fn failed() -> String {
    run(APP, 20, 10, &[])
}
/// State of the only hypothesis of the only finding of the rule.
fn state(r: &Value) -> &Value {
    &finding(r, "T-ASK")["statements"]["hypotheses"][0]["state"]
}
/// The same for these ZIP files.
fn disk(inputs: &[Files]) -> Value {
    state(&json_of(&analyse(DISK, inputs))).clone()
}
/// Files on the disk; `inputs` are given to the analysis, with "" for all of them.
fn on_disk(files: &[(&str, Vec<u8>)], inputs: &[&str]) -> Value {
    state(&json_of(&read_disk(files, inputs))).clone()
}
/// How many devices these files are of. Each of them has to have an entry: a file without
/// one would say nothing here.
fn count(files: &[(&str, Vec<u8>)], inputs: &[&str]) -> usize {
    let a = read_disk(files, inputs);
    let of = |f: &dyn Fn(&crate::model::Event) -> String| -> std::collections::BTreeSet<String> {
        a.events.iter().map(f).collect()
    };
    assert_eq!(of(&|e| e.file.clone()).len(), files.len());
    of(&|e| e.device.to_string()).len()
}
pub(super) fn read_disk(files: &[(&str, Vec<u8>)], inputs: &[&str]) -> Analysis {
    static CALL: AtomicUsize = AtomicUsize::new(0);
    let call = CALL.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("norn-devices-{}-{call}", std::process::id()));
    let logs = dir.join("logs");
    for (name, bytes) in files {
        let path = logs.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, bytes).unwrap();
    }
    std::fs::create_dir_all(dir.join("rules")).unwrap();
    std::fs::write(dir.join("rules/t.yaml"), DISK).unwrap();
    let a = analyze::run(&Options {
        inputs: inputs.iter().map(|x| logs.join(x)).collect(),
        rules_dir: Some(dir.join("rules")),
        ..Default::default()
    });
    std::fs::remove_dir_all(&dir).unwrap();
    a.unwrap()
}
pub(super) fn zip_of(files: &[(&str, String)]) -> Vec<u8> {
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, text) in files {
        z.start_file(*name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(text.as_bytes()).unwrap();
    }
    z.finish().unwrap().into_inner()
}
/// A package of the collector that names its device.
fn device(host: &str, serial: Option<&str>) -> Files<'static> {
    let more = json!({"device": {"hostname": host, "serial": serial}});
    system(more, "2026-12-20 11:00:00 +00:00")
}
fn plus<'a>(mut a: Files<'a>, name: &'a str, text: String) -> Files<'a> {
    a.push((name, text));
    a
}

// ---- hypotheses

#[test]
fn an_entry_of_another_device_confirms_no_hypothesis() {
    let full = says("10:05:00", "FULL");
    // another log of the same device
    let same = disk(&[vec![(LOG, failed()), (IME, full.clone())]]);
    assert_eq!(same, "confirmed");
    // the same app at the same time on another one
    for inputs in [
        [vec![(LOG, failed())], vec![(IME, full.clone())]],
        [vec![(IME, full)], vec![(LOG, failed())]],
    ] {
        assert_eq!(disk(&inputs), "open");
    }
}

#[test]
fn a_whole_run_of_another_device_confirms_no_hypothesis() {
    // both devices install the app at the same time, the disk is full on one of them
    let full = run(APP, 20, 10, &["FULL"]).replace("lpExitCode 1603", "lpExitCode 1618");
    assert_eq!(
        disk(&[vec![(LOG, failed())], vec![(LOG, full.clone())]]),
        "open"
    );
    // some seconds later, so that no line is the same
    let later = full.replace(":00.0000000", ":20.0000000");
    assert_eq!(disk(&[vec![(LOG, failed())], vec![(LOG, later)]]), "open");
}

#[test]
fn the_right_entry_behind_one_of_another_device_counts() {
    let own = vec![(LOG, failed()), (IME, says("10:05:00", "FULL"))];
    let other = vec![(IME, says("10:02:00", "FULL"))];
    for (inputs, place) in [
        ([own.clone(), other.clone()], "d0.zip"),
        ([other, own], "d1.zip"),
    ] {
        let r = json_of(&analyse(DISK, &inputs));
        assert_eq!(state(&r), "confirmed");
        let by = &finding(&r, "T-ASK")["statements"]["hypotheses"][0]["confirmed_by"];
        assert_eq!(by.as_array().unwrap().len(), 1, "{by:#}");
        assert!(by.to_string().contains(place), "{by:#}");
    }
}

#[test]
fn an_entry_of_another_device_rules_nothing_out() {
    let room = says("10:05:00", "ROOM");
    let same = vec![(LOG, failed()), (IME, room.clone())];
    assert_eq!(disk(std::slice::from_ref(&same)), "ruled out");
    assert_eq!(
        disk(&[vec![(LOG, failed())], vec![(IME, room.clone())]]),
        "open"
    );
    // nor does it contradict what the own device says
    let own = vec![(LOG, failed()), (IME, says("10:05:00", "FULL"))];
    assert_eq!(disk(&[own, vec![(IME, room)]]), "confirmed");
}

#[test]
fn a_cause_on_another_device_brings_no_fix() {
    let full = says("10:05:00", "FULL");
    let of = |inputs: &[Files]| rows(&json_of(&analyse(DISK, inputs)), "T-ASK");
    let list = of(&[vec![(LOG, failed()), (IME, full.clone())]]);
    assert_eq!(with(&list, "Free space").unwrap().0, PROVEN);
    let list = of(&[vec![(LOG, failed())], vec![(IME, full)]]);
    assert_eq!(with(&list, "Free space"), None);
}

#[test]
fn a_named_operation_is_one_of_one_device() {
    let rule = "- { id: T-ASK, severity: warning, title: T, observation: O, cause: C, fix: F, operation: 'job (\\d+)', match: { regex: 'job \\d+ BROKE' }, hypotheses: [{ text: The disk is full, refs: ['https://example.com/disk'], confirmed_by: { regex: 'FULL' }, tests: { confirms: ['FULL'] } }], tests: { match: ['job 7 BROKE'] } }";
    let of = |inputs: &[Files]| state(&json_of(&analyse(rule, inputs))).clone();
    let broke = line(20, "10:00:00", "job 7 BROKE");
    let full = line(20, "09:59:00", "job 7 FULL");
    assert_eq!(
        of(&[vec![(LOG, broke.clone()), (IME, full.clone())]]),
        "confirmed"
    );
    assert_eq!(of(&[vec![(LOG, broke)], vec![(IME, full)]]), "open");
}

// ---- what one device is

#[test]
fn two_packages_that_name_one_device_belong_together() {
    let full = || says("10:05:00", "FULL");
    let two = |a: Files<'static>, b: Files<'static>| {
        disk(&[plus(a, LOG, failed()), plus(b, IME, full())])
    };
    let of = |host| device(host, None);
    assert_eq!(
        two(of("PC-4711"), of("pc-4711.contoso.example")),
        "confirmed"
    );
    assert_eq!(two(of("PC-4711"), of("PC-4712")), "open");
    // one of them does not say whose it is
    assert_eq!(two(of("PC-4711"), Vec::new()), "open");
    // the serial number says more than the name
    let of = |host, serial| device(host, Some(serial));
    assert_eq!(
        two(of("PC-4711", "SN-1001"), of("PC-4712", "SN-1001")),
        "confirmed"
    );
    assert_eq!(
        two(of("PC-4711", "SN-1001"), of("PC-4711", "SN-1002")),
        "open"
    );
}

#[test]
fn files_given_one_by_one_are_of_one_device() {
    let log = failed().into_bytes();
    let full = says("10:05:00", "FULL").into_bytes();
    let (a, b) = ("AppWorkload.log", "IntuneManagementExtension.log");
    assert_eq!(
        on_disk(&[(a, log.clone()), (b, full.clone())], &[a, b]),
        "confirmed"
    );
    // logs of the agent out of two folders can be of two
    let (a, b) = ("a/AppWorkload.log", "b/IntuneManagementExtension.log");
    let files = [(a, log.clone()), (b, full.clone())];
    assert_eq!(on_disk(&files, &[a, b]), "open");
    // as can one next to a package
    let pack = zip_of(&[(LOG, failed())]);
    assert_eq!(
        on_disk(&[("a.zip", pack), (b, full)], &["a.zip", b]),
        "open"
    );
}

#[test]
fn a_folder_is_one_device_unless_it_holds_several_packages() {
    let log = failed().into_bytes();
    let full = says("10:05:00", "FULL");
    // one package, its logs in several folders and archives
    let (a, b) = (
        "(5) FolderFiles Logs/AppWorkload.log",
        "(6) Other/IntuneManagementExtension.log",
    );
    let bytes = full.clone().into_bytes();
    assert_eq!(on_disk(&[(a, log.clone()), (b, bytes)], &[""]), "confirmed");
    let two = |a: Files, b: Files| on_disk(&[("a.zip", zip_of(&a)), ("b.zip", zip_of(&b))], &[""]);
    let (own, other) = (vec![(LOG, failed())], vec![(IME, full.clone())]);
    assert_eq!(two(own.clone(), other.clone()), "open");
    // both packed into one more archive
    let (x, y) = (zip_of(&own), zip_of(&other));
    let mut z = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, bytes) in [("a.zip", x), ("b.zip", y)] {
        z.start_file(name, zip::write::SimpleFileOptions::default())
            .unwrap();
        z.write_all(&bytes).unwrap();
    }
    let both = z.finish().unwrap().into_inner();
    assert_eq!(on_disk(&[("all.zip", both)], &["all.zip"]), "open");
    // as two inputs with the same paths in them
    let (a, b) = (
        "a/Logs/AppWorkload.log",
        "b/Logs/IntuneManagementExtension.log",
    );
    let files = [(a, log), (b, full.into_bytes())];
    assert_eq!(on_disk(&files, &["a", "b"]), "open");
}

#[test]
fn unpacked_packages_side_by_side_are_two_devices_if_they_say_so() {
    let dsreg = |name: &str| {
        format!("\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n               Device Name : {name}\r\n").into_bytes()
    };
    const CMD: &str = "(31) Command windir_system32_Dsregcmd_exe_status output.log";
    let (a, b) = (format!("logs/a/{CMD}"), format!("logs/b/{CMD}"));
    let of = |first: &str, second: &str| {
        let files = [
            ("logs/a/AppWorkload.log", failed().into_bytes()),
            (a.as_str(), dsreg(first)),
            (
                "logs/b/IntuneManagementExtension.log",
                says("10:05:00", "FULL").into_bytes(),
            ),
            (b.as_str(), dsreg(second)),
        ];
        on_disk(&files, &[""])
    };
    assert_eq!(of("PC-4711", "PC-4712"), "open");
    assert_eq!(of("PC-4711", "PC-4711"), "confirmed");
}

/// A log of something else in another folder, or next to the only package, is of the device.
#[test]
fn what_lies_next_to_the_logs_of_one_device_is_of_it() {
    // an error: of such a log nothing else is kept
    let other = line(20, "10:05:00", "something else").replace("type=\"1\"", "type=\"3\"");
    let other = other.into_bytes();
    let (a, b) = ("a/AppWorkload.log", "b/setup.log");
    let files = [(a, failed().into_bytes()), (b, other.clone())];
    assert_eq!(count(&files, &[a, b]), 1);
    let pack = |day| zip_of(&[(LOG, run(APP, day, 10, &[]))]);
    let files = [("a.zip", pack(20)), ("setup.log", other.clone())];
    assert_eq!(count(&files, &[""]), 1);
    // of two packages nobody knows which one it belongs to
    let files = [
        ("a.zip", pack(20)),
        ("b.zip", pack(21)),
        ("setup.log", other),
    ];
    assert_eq!(count(&files, &[""]), 3);
}

/// An event log can still have the name of the image, and two devices are installed from
/// one: that both know it does not make them the same.
#[test]
fn the_name_of_an_image_is_not_the_one_of_a_device() {
    const CMD: &str = "(31) Command windir_system32_Dsregcmd_exe_status output.log";
    let of = |host, also: &str| {
        let text = format!("\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n               Device Name : {also}\r\n");
        plus(device(host, None), CMD, text)
    };
    let two = |a: Files<'static>, b: Files<'static>| {
        disk(&[
            plus(a, LOG, failed()),
            plus(b, IME, says("10:05:00", "FULL")),
        ])
    };
    assert_eq!(
        two(of("PC-4711", "IMAGE-01"), of("PC-4712", "IMAGE-01")),
        "open"
    );
    // renamed between the two packages: the second one knows both names
    assert_eq!(
        two(of("PC-4711", "PC-4711"), of("PC-4712", "PC-4711")),
        "confirmed"
    );
    // a third package that has the name of two devices is of neither for certain
    let mut list = [
        plus(of("PC-4711", "IMAGE-01"), LOG, failed()),
        plus(device("IMAGE-01", None), IME, says("10:05:00", "FULL")),
        of("PC-4712", "IMAGE-01"),
    ];
    assert_eq!(disk(&list), "open");
    list.swap(1, 2);
    assert_eq!(disk(&list), "open");
}

#[test]
fn a_renamed_device_is_still_one() {
    let dsreg = "\r\n| Device State |\r\n\r\n             AzureAdJoined : YES\r\n               Device Name : PC-4711\r\n";
    let mut files = device("DESKTOP-0815", None);
    files.push((
        "(31) Command windir_system32_Dsregcmd_exe_status output.log",
        dsreg.into(),
    ));
    files.extend([(LOG, failed()), (IME, says("10:05:00", "FULL"))]);
    assert_eq!(disk(&[files]), "confirmed");
}
