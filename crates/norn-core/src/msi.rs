//! Failed actions in the verbose log of the Windows Installer.
//!
//! "Action ended 10:00:01: Name. Return value 3." is the result of one action
//! (1 = done, 2 = canceled, 3 = failed), no system error code. The first action
//! that fails in an installation says why; `ExecuteAction` and `INSTALL` around
//! it fail after it.

use crate::analyze::Hit;
use crate::assess::{self, Confidence};
use crate::model::Event;
use crate::rules::Rule;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::OnceLock;

/// The rule whose lines are sorted here.
pub const FAILED_ACTION: &str = "MSI-RETURN-VALUE-3";
/// The detector for an action that stops because of a newer version.
pub const NEWER_VERSION: &str = "msi_newer_version";

/// Lines before a failed action that can hold the message of the installer.
const BEFORE: usize = crate::parse::plain::MSI_CONTEXT;
/// The same behind it: the message can come after the result of the action.
const AFTER: usize = 5;
/// Action names in the note of a finding.
const MAX_NAMES: usize = 5;

struct Re {
    failed: Regex,
    ended: Regex,
    any_end: Regex,
    result: Regex,
    bare: Regex,
    started: Regex,
    newer_name: Regex,
    not_blocking: Regex,
    newer_text: Regex,
    asks: Regex,
    denies: Regex,
}

fn re() -> &'static Re {
    static R: OnceLock<Re> = OnceLock::new();
    R.get_or_init(|| {
        // fixed patterns, the tests of this module compile them all
        let r = |s: &str| Regex::new(s).unwrap();
        Re {
            failed: r(r"(?:Return value|Rückgabewert) 3\b"),
            // the log is written in the language of the system
            ended: r(r"(?:Action ended|Aktion beendet)[^:]{0,20}\d{1,2}:\d{2}:\d{2}: (.+?)\. (?:Return value|Rückgabewert) 3\b"),
            any_end: r(r"^(?:Action ended|Aktion beendet)\b"),
            // one digit: a longer number behind it is a code
            result: r(r"(?i)^return value \d\b"),
            // without its action, as MSI-RETURN-VALUE-3 reads it, too
            bare: r(r"(?i)^return value 3\b"),
            started: r(r"^(?:Action start|Aktion gestartet)[^:]{0,20}\d{1,2}:\d{2}:\d{2}: (.+?)\.?\s*$"),
            newer_name: r(r"(?i)newer_?(?:version|product|found|installed)|(?:later|higher)_?version|older_?over_?newer|downgrad"),
            not_blocking: r(r"(?i)^(?:remove|uninstall|backup)|allow_?downgrad"),
            newer_text: r(concat!(
                r"(?i)\b(?:(?:newer|later|higher|more recent) version\b(.{0,200}?)\b(?:installed|present|exists|found)\b",
                r"|(?:neuere|höhere|spätere|aktuellere) version\b(.{0,200}?)\b(?:installiert|vorhanden|gefunden)\b)"
            )),
            // a question, a search or a requirement, up to the words above
            asks: r(concat!(
                r"(?i)\b(?:no|not|for|or|keine|oder)\s+(?:(?:an?|any|eine?)\s+)?$",
                r"|\b(?:whether|if|check(?:s|ing)?|search(?:es|ing)?|looks?|looking|requires?|needs?",
                r"|ob|falls|wenn|prüf\w*|such\w*|erfordert|benötigt)\b"
            )),
            // between them: denied, demanded, still to come or another sentence
            denies: r(concat!(
                r"(?i)\b(?:not|no|be|must|should|needs?|required|if|successfully",
                r"|nicht|kein\w*|muss|müssen|soll\w*|wird|kann|erfolgreich)\b|n't\b|[.!?;]\s"
            )),
        }
    })
}

/// The line says that an action failed.
pub fn is_failure(line: &str) -> bool {
    // most lines of a log have neither word
    (line.contains("Return value 3") || line.contains("Rückgabewert 3"))
        && re().failed.is_match(line)
}

/// "return value N" at byte `at` of `text` is the result of an MSI action.
pub fn is_action_result(text: &str, at: usize) -> bool {
    let line = text[..at].rfind('\n').map_or(0, |i| i + 1);
    let word = text[at..]
        .get(.."return value".len())
        .is_some_and(|w| w.eq_ignore_ascii_case("return value"));
    let rest = &text[at..];
    word && (text[line..at].contains("Action ended") && re().result.is_match(rest)
        || re().bare.is_match(rest))
}

/// Name of the action a result line is about.
fn action(line: &str) -> Option<&str> {
    let c = re().ended.captures(line)?;
    c.get(1).map(|m| m.as_str().trim())
}

/// The sequences around the actions: they fail because an action in them did.
fn is_outer(name: &str) -> bool {
    matches!(name, "INSTALL" | "ExecuteAction" | "ADMIN" | "ADVERTISE")
}

/// "=== Verbose logging started: ... ===", in any language, and its end.
fn is_frame(line: &str) -> bool {
    line.trim_start_matches('\u{feff}').starts_with("=== ")
}

fn is_result(line: &str) -> bool {
    line.contains("MainEngineThread is returning") || line.contains("success or error status")
}

/// The message that a newer version is there. The properties in a log hold the
/// texts of the package, shown or not.
fn says_newer(line: &str) -> bool {
    if line.contains("Property(") || line.contains("PROPERTY CHANGE") {
        return false;
    }
    let says = |c: regex::Captures| {
        let Some(m) = c.get(0) else { return false };
        let before = &line[..m.start()];
        let sentence = [". ", "! ", "? ", "-- ", "\n"]
            .iter()
            .filter_map(|end| before.rfind(end).map(|i| i + end.len()))
            .max()
            .unwrap_or(0);
        let between = c.get(1).or(c.get(2)).map_or("", |g| g.as_str());
        !re().asks.is_match(&before[sentence..]) && !re().denies.is_match(between)
    };
    re().newer_text.captures_iter(line).any(says)
}

/// A failed installation: the action that failed first and what followed.
struct Failure {
    first: usize,
    later: Vec<usize>,
    /// It stopped because of a newer version.
    newer: bool,
    /// The line of the installer that says so.
    message: Option<usize>,
}

fn failures(events: &[Event], lines: &HashSet<usize>) -> Vec<Failure> {
    let files: HashSet<&str> = lines.iter().map(|&i| events[i].file.as_str()).collect();
    let mut by_file: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for e in events.iter().filter(|e| files.contains(e.file.as_str())) {
        by_file.entry(e.file.as_str()).or_default().push(e.idx);
    }
    let mut out: Vec<Failure> = Vec::new();
    for list in by_file.values_mut() {
        list.sort_by_key(|&i| (events[i].line, i));
        // index in `out` of the installation the line is in
        let mut open: Option<usize> = None;
        let mut ended = false;
        for (p, &i) in list.iter().enumerate() {
            let line = events[i].message.as_str();
            if !lines.contains(&i) {
                if is_frame(line) {
                    (open, ended) = (None, false);
                } else if is_result(line) {
                    ended = true;
                }
                continue;
            }
            let name = action(line);
            // the client writes its sequences after the result of the service
            let goes_on = name.is_some_and(|n| !ended || is_outer(n));
            if let Some(k) = open.filter(|_| goes_on) {
                out[k].later.push(i);
                continue;
            }
            let message = message(events, list, p, name);
            let by_name =
                name.is_some_and(|n| re().newer_name.is_match(n) && !re().not_blocking.is_match(n));
            open = Some(out.len());
            ended = false;
            out.push(Failure {
                first: i,
                later: Vec::new(),
                newer: by_name || message.is_some(),
                message,
            });
        }
    }
    out
}

/// The message about a newer version beside the failed action at `p`.
fn message(events: &[Event], list: &[usize], p: usize, name: Option<&str>) -> Option<usize> {
    let line = |i: usize| events[i].message.as_str();
    let name = name?;
    // the log is thinned out: near in the list can be far away in the file
    let at = events[list[p]].line;
    let near = |i: usize| events[i].line.abs_diff(at) <= BEFORE;
    for &i in list[..p].iter().rev().take_while(|&&i| near(i)) {
        // what stands before the end of another action is about that one
        let other = !is_outer(name) && re().any_end.is_match(line(i));
        if is_frame(line(i)) || is_result(line(i)) || other {
            break;
        }
        if says_newer(line(i)) {
            return Some(i);
        }
        // what stands before its start is not about this action
        let start = re().started.captures(line(i));
        if start.is_some_and(|c| &c[1] == name) {
            break;
        }
    }
    (list[p + 1..].iter().take(AFTER))
        .take_while(|&&i| near(i) && !is_frame(line(i)) && !is_result(line(i)))
        .find(|&&i| says_newer(line(i)))
        .copied()
}

/// Count installations instead of lines, and give those that stopped because
/// of a newer version a finding of their own.
pub fn split(rules: &[Rule], events: &[Event], hits: &mut Vec<Hit>) {
    let Some(base) = rules.iter().position(|r| r.def.id == FAILED_ACTION) else {
        return;
    };
    let newer = rules
        .iter()
        .position(|r| r.def.detector.as_deref() == Some(NEWER_VERSION));
    let mut subject: HashMap<usize, Option<String>> = HashMap::new();
    hits.retain(|h| {
        if h.rule == base {
            subject.extend(h.events.iter().map(|&i| (i, h.subject.clone())));
        }
        h.rule != base
    });
    if subject.is_empty() {
        return;
    }
    let lines: HashSet<usize> = subject.keys().copied().collect();
    // rule and subject -> hit and the messages of the installer
    let mut found: BTreeMap<(usize, Option<String>), (Hit, Vec<usize>)> = BTreeMap::new();
    for f in failures(events, &lines) {
        let rule = newer.filter(|_| f.newer).unwrap_or(base);
        let about = subject.get(&f.first).cloned().flatten();
        let (h, messages) = found
            .entry((rule, about.clone()))
            .or_insert_with(|| (Hit::new(rule, about, Vec::new(), 0), Vec::new()));
        h.events.push(f.first);
        h.also.extend(f.later);
        messages.extend(f.message);
    }
    for ((rule, _), (mut h, mut messages)) in found {
        h.events.sort_unstable();
        h.also.sort_unstable();
        h.count = h.events.len();
        // one per failed action, or the cause is not confirmed for all of them
        let all = messages.len() == h.count;
        // a report shows the last ones: the message, not INSTALL
        messages.sort_unstable();
        messages.dedup();
        h.also.extend(messages);
        if Some(rule) == newer {
            h.confidence = Some(if all {
                Confidence::Confirmed
            } else {
                Confidence::Probable
            });
        }
        hits.push(h);
    }
}

/// Say which action failed. After the assessment, which may part a hit into
/// what is open and what is over.
pub fn name_actions(rules: &[Rule], events: &[Event], hits: &mut [Hit]) {
    for h in hits.iter_mut() {
        let d = &rules[h.rule].def;
        if d.id != FAILED_ACTION && d.detector.as_deref() != Some(NEWER_VERSION) {
            continue;
        }
        let mut names: BTreeMap<&str, usize> = BTreeMap::new();
        for name in h.events.iter().filter_map(|&i| action(&events[i].message)) {
            // a sequence alone does not say what failed in it
            if !is_outer(name) {
                *names.entry(name).or_default() += 1;
            }
        }
        if names.is_empty() {
            continue;
        }
        let order: BTreeSet<(std::cmp::Reverse<usize>, &str)> = names
            .iter()
            .map(|(name, n)| (std::cmp::Reverse(*n), *name))
            .collect();
        let mut list: Vec<String> = order
            .iter()
            .take(MAX_NAMES)
            .map(|(n, name)| match n.0 {
                1 => name.to_string(),
                n => format!("{name} ({n} times)"),
            })
            .collect();
        if order.len() > MAX_NAMES {
            list.push(format!("{} more", order.len() - MAX_NAMES));
        }
        let rest = std::mem::take(&mut h.note);
        h.note = format!(
            "Failed action{}: {}.",
            if order.len() == 1 { "" } else { "s" },
            list.join(", ")
        );
        if !rest.is_empty() {
            assess::push_note(h, &rest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str = "=== Verbose logging started: 12/16/2026  7:33:30  Build type: SHIP UNICODE 5.00.10011.00  Calling process: C:\\Windows\\system32\\msiexec.exe ===\n";
    const AROUND: &str = "Action ended 7:33:32: ExecuteAction. Return value 3.\nAction ended 7:33:32: INSTALL. Return value 3.\n";

    /// Rule, count, confidence, note and evidence taken over, per finding of
    /// the two rules.
    fn found(logs: &[&str]) -> Vec<(String, usize, Confidence, String, usize)> {
        let mut events = Vec::new();
        for (i, l) in logs.iter().enumerate() {
            events.extend(crate::parse::plain::parse_msi(
                l,
                "msi",
                &format!("{i}.log"),
            ));
        }
        let (rules, _, hits) = crate::analyze::judged(events, None);
        let mut out: Vec<_> = hits
            .iter()
            .filter(|h| rules[h.rule].def.id.starts_with("MSI-"))
            .map(|h| {
                let r = &rules[h.rule];
                (
                    r.def.id.clone(),
                    h.count,
                    assess::confidence(r, h).0,
                    h.note.clone(),
                    h.also.len(),
                )
            })
            .collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    }

    fn one(log: &str) -> (String, usize, Confidence, String, usize) {
        let mut f = found(&[&format!("{HEAD}{log}")]);
        assert_eq!(f.len(), 1, "{f:?}");
        f.remove(0)
    }

    #[test]
    fn the_first_failed_action_counts() {
        let f = one(&format!(
            "Action ended 7:33:31: CostFinalize. Return value 1.\nAction ended 7:33:32: CA_WriteLicense. Return value 3.\n{AROUND}"
        ));
        assert_eq!((f.0.as_str(), f.1, f.4), (FAILED_ACTION, 1, 2));
        assert_eq!(f.2, Confidence::Probable);
        assert!(
            f.3.starts_with("Failed action: CA_WriteLicense."),
            "{}",
            f.3
        );
        assert!(!f.3.contains("INSTALL"), "{}", f.3);
        // the sequences alone name nothing
        let f = one(AROUND);
        assert_eq!((f.0.as_str(), f.1), (FAILED_ACTION, 1));
        assert!(!f.3.contains("Failed action"), "{}", f.3);
        // nothing failed
        let ok = format!("{HEAD}Action ended 7:33:32: InstallFiles. Return value 1.\nAction ended 7:33:32: Cleanup. Return value 30.\n");
        assert!(found(&[&ok]).is_empty());
    }

    #[test]
    fn a_newer_version_is_likely_by_name_and_confirmed_by_the_message() {
        let failed = "Action ended 7:33:32: NewerVersionInstalled. Return value 3.\n";
        let f = one(&format!("{failed}{AROUND}"));
        assert_eq!(f.0, "MSI-NEWER-VERSION");
        assert_eq!((f.1, f.2), (1, Confidence::Probable));
        assert!(f.3.starts_with("Failed action: NewerVersionInstalled."));

        let start = "Action start 7:33:32: NewerVersionInstalled.\n";
        let text = "MSI (s) (A8:BC) [07:33:32:100]: Product: Contoso Tool -- A newer version of Contoso Tool is already installed.\n";
        for log in [
            format!("{start}{text}{failed}{AROUND}"),
            format!("{start}{failed}{text}{AROUND}"),
        ] {
            let f = one(&log);
            assert_eq!(f.0, "MSI-NEWER-VERSION");
            assert_eq!((f.1, f.2), (1, Confidence::Confirmed), "{log}");
        }
        // the message alone is enough, whatever the vendor calls the action
        let f = one(&format!(
            "{text}Action ended 7:33:32: LaunchConditions. Return value 3.\n{AROUND}"
        ));
        assert_eq!(
            (f.0.as_str(), f.2),
            ("MSI-NEWER-VERSION", Confidence::Confirmed)
        );
    }

    #[test]
    fn a_text_that_is_not_the_message_confirms_nothing() {
        let failed = "Action ended 7:33:32: CA_WriteLicense. Return value 3.\n";
        for text in [
            // the texts of the package stand in every log
            "Property(S): NEWERMSG = A newer version of Contoso Tool is already installed.\n",
            "MSI (s) (A8:BC) [07:33:32:100]: Checking whether a newer version is installed\n",
            "MSI (s) (A8:BC) [07:33:32:100]: No newer version found\n",
            // about an action before this one
            "A newer version of Contoso Runtime is already installed.\nAction start 7:33:32: CA_WriteLicense.\n",
        ] {
            for log in [format!("{text}{failed}"), format!("{failed}{text}")] {
                if log.starts_with("Action ended") && text.contains("Action start") {
                    continue;
                }
                let f = one(&log);
                assert_eq!((f.0.as_str(), f.2), (FAILED_ACTION, Confidence::Probable), "{log}");
            }
        }
        // the older over the newer one stops, the newer over the older does not
        let f = one("Action ended 7:33:32: StopOlderOverNewer. Return value 3.\n");
        assert_eq!(
            (f.0.as_str(), f.2),
            ("MSI-NEWER-VERSION", Confidence::Probable)
        );
        let f = one("Action ended 7:33:32: StopNewerOverOlder. Return value 3.\n");
        assert_eq!(f.0, FAILED_ACTION);
        // an action that removes the newer version does not stop because of it
        let f = one("Action ended 7:33:32: RemoveNewerVersion. Return value 3.\n");
        assert_eq!(f.0, FAILED_ACTION);
    }

    #[test]
    fn only_a_statement_is_the_message() {
        for yes in [
            "Product: Contoso Tool -- A newer version of Contoso Tool is already installed.",
            "Product: Contoso Tool -- This version cannot be installed. A later version of Contoso Tool 4.2 is already installed. Setup will now exit.",
            "Setup could not be completed because a more recent version is present",
            "Newer version already installed",
            "Produkt: Contoso Tool -- Eine höhere Version ist bereits vorhanden.",
        ] {
            assert!(says_newer(yes), "{yes}");
        }
        for no in [
            "Contoso Tool requires Contoso Runtime 4.8 or later version to be installed.",
            "A later version of Contoso Runtime must be installed first.",
            "A newer version of Contoso Runtime will be installed.",
            "A newer version was not found.",
            "A newer version of Contoso Tool is not installed.",
            "Newer version isn't installed",
            "Checking whether there is a newer version installed",
            "A newer version is available. Installed version: 1.2",
            "MSI (s) (A8:BC) [07:33:32:100]: PROPERTY CHANGE: Adding NEWERMSG property. Its value is 'A newer version is already installed.'.",
            "Es wurde keine neuere Version gefunden.",
            "Eine neuere Version von Contoso Runtime muss installiert sein.",
        ] {
            assert!(!says_newer(no), "{no}");
        }
    }

    #[test]
    fn a_message_of_an_earlier_action_confirms_nothing() {
        let text = "MSI (s) (A8:BC) [07:33:31:100]: Product: Contoso Runtime -- A newer version of Contoso Runtime is already installed.\n";
        let failed = "Action ended 7:33:32: CA_WriteLicense. Return value 3.\n";
        let f = one(&format!(
            "{text}Action ended 7:33:31: CA_Runtime. Return value 1.\n{failed}{AROUND}"
        ));
        assert_eq!((f.0.as_str(), f.1), (FAILED_ACTION, 1));
        // far away in the file, near in the thinned out list
        let steps = "MSI (s) (A8:BC) [07:33:31:200]: Step\n".repeat(60);
        let log = format!("{HEAD}{text}{steps}{failed}{AROUND}");
        let kept = crate::parse::plain::msi_keep(crate::parse::plain::parse_msi(&log, "msi", "a"));
        assert!(kept.iter().any(|e| says_newer(&e.message)));
        let mut events = kept;
        for (i, e) in events.iter_mut().enumerate() {
            e.idx = i;
        }
        let lines = events
            .iter()
            .filter(|e| is_failure(&e.message))
            .map(|e| e.idx)
            .collect();
        let f = failures(&events, &lines);
        assert_eq!((f.len(), f[0].newer, f[0].later.len()), (1, false, 2));
    }

    #[test]
    fn a_record_of_several_lines_names_the_action_that_failed() {
        let text = "Action ended 7:33:31: CostFinalize. Return value 1.\nAction ended 7:33:32: CA_WriteLicense. Return value 3.";
        assert_eq!(action(text), Some("CA_WriteLicense"));
    }

    #[test]
    fn installations_are_kept_apart() {
        let failed =
            |name: &str| format!("Action ended 7:33:32: {name}. Return value 3.\n{AROUND}");
        let status = "MSI (s) (A8:BC) [07:33:33:000]: MainEngineThread is returning 1603\n";
        // two in one file, the second without a header of its own; the client
        // ends its sequences after the result of the service
        let two = format!(
            "{HEAD}{}{status}{AROUND}{}",
            failed("CA_One"),
            failed("CA_Two")
        );
        let f = found(&[&two]);
        assert_eq!((f.len(), f[0].1), (1, 2), "{f:?}");
        assert!(
            f[0].3.starts_with("Failed actions: CA_One, CA_Two."),
            "{}",
            f[0].3
        );
        // several files, one of them without the message
        let newer = failed("NewerVersionInstalled");
        let text =
            "Product: Contoso Tool -- A newer version of Contoso Tool is already installed.\n";
        let f = found(&[
            &format!("{HEAD}{text}{newer}"),
            &format!("{HEAD}{newer}"),
            &format!("{HEAD}{}", failed("CA_One")),
        ]);
        assert_eq!(f.len(), 2, "{f:?}");
        assert_eq!(
            (f[0].0.as_str(), f[0].1, f[0].2),
            ("MSI-NEWER-VERSION", 2, Confidence::Probable)
        );
        assert!(f[0]
            .3
            .starts_with("Failed action: NewerVersionInstalled (2 times)."));
        assert_eq!((f[1].0.as_str(), f[1].1), (FAILED_ACTION, 1));
    }

    #[test]
    fn a_success_later_in_the_same_log_settles_only_what_is_before_it() {
        let ok = "MSI (s) (A8:BC) [07:34:00:000]: MainEngineThread is returning 0\n";
        let newer = "Action ended 7:33:32: NewerVersionInstalled. Return value 3.\n";
        let (_, _, hits) = crate::analyze::judged(
            [format!("{HEAD}{newer}{ok}"), format!("{HEAD}{newer}")]
                .iter()
                .enumerate()
                .flat_map(|(i, l)| crate::parse::plain::parse_msi(l, "msi", &format!("{i}.log")))
                .collect(),
            None,
        );
        let mut standing: Vec<_> = hits
            .iter()
            .filter(|h| h.note.contains("NewerVersionInstalled"))
            .map(|h| (h.standing == assess::Standing::Resolved, h.count))
            .collect();
        standing.sort();
        assert_eq!(standing, [(false, 1), (true, 1)]);
    }

    #[test]
    fn a_german_log_is_read_the_same() {
        let log = "Aktion gestartet um 7:33:32: NewerVersionInstalled.\nMSI (s) (A8:BC) [07:33:32:100]: Produkt: Contoso Tool -- Eine neuere Version von Contoso Tool ist bereits installiert.\nAktion beendet um 7:33:32: NewerVersionInstalled. Rückgabewert 3.\nAktion beendet um 7:33:32: INSTALL. Rückgabewert 3.\n";
        let f = one(log);
        assert_eq!(
            (f.0.as_str(), f.1, f.2),
            ("MSI-NEWER-VERSION", 1, Confidence::Confirmed)
        );
        assert!(
            f.3.starts_with("Failed action: NewerVersionInstalled."),
            "{}",
            f.3
        );
        let f = one("Aktion beendet um 7:33:32: InstallFiles. Rückgabewert 3.\n");
        assert_eq!(f.0, FAILED_ACTION);
        assert!(f.3.starts_with("Failed action: InstallFiles."), "{}", f.3);
        // English log, German text of the package
        let f = one("Product: Contoso Tool -- Eine neuere Version ist bereits installiert.\nAction ended 7:33:32: LaunchConditions. Return value 3.\n");
        assert_eq!(
            (f.0.as_str(), f.2),
            ("MSI-NEWER-VERSION", Confidence::Confirmed)
        );
    }
}
