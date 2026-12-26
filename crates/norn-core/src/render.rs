//! Markdown and self-contained HTML output.

use crate::action::{overview_text, Counted, Group, Need};
use crate::assess::Standing;
use crate::chains;
use crate::contradict;
use crate::investigate;
use crate::keyevents::{KeyEvent, Outcome};
use crate::model::{Finding, Flow, Gap, GapKind, Severity, SourceRef};
use crate::questions;
use crate::report::Report;
use std::fmt::Write;

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Text within a code span. A line end in it (also a lone CR) could end the
/// paragraph and with it the span.
fn md_code(s: &str) -> String {
    s.replace("\r\n", " ")
        .replace(['\r', '\n'], " ")
        .replace('|', "\\|")
        .replace('`', "'")
}

/// Text outside of a code span, no raw HTML or link syntax: a viewer would drop
/// a token such as `<domain-1>` as an unknown tag. A backslash before
/// punctuation is doubled, else it would escape the character behind it.
pub(crate) fn md_text(s: &str) -> String {
    let s = s.replace("\r\n", " ");
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '\r' | '\n' => o.push(' '),
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '[' | ']' | '|' => o.extend(['\\', c]),
            '`' => o.push('\''),
            '\\' if it.peek().is_some_and(char::is_ascii_punctuation) => o.push_str("\\\\"),
            _ => o.push(c),
        }
    }
    o
}

/// What the numbers of findings leave out ("" if nothing).
pub fn counted(s: &crate::report::Summary) -> String {
    match s.belonging {
        0 => String::new(),
        1 => "main findings only, 1 more belongs to one of them".into(),
        n => format!("main findings only, {n} more belong to them"),
    }
}

fn in_brackets(text: &str) -> String {
    match text {
        "" => String::new(),
        t => format!(" ({t})"),
    }
}

/// Every finding that belongs to no other one.
fn main_findings(r: &Report) -> impl Iterator<Item = &Finding> {
    r.findings.iter().filter(|f| f.belongs_to.is_none())
}

/// The findings that belong to `f`.
fn parts<'a>(r: &'a Report, f: &'a Finding) -> impl Iterator<Item = &'a Finding> {
    f.parts.iter().filter_map(|&i| r.findings.get(i))
}

/// What has to be done, in the words every output uses.
pub fn action_text(f: &Finding) -> String {
    format!(
        "Action needed: {} · effect on the device: {} · {}",
        f.action.as_str(),
        f.effect.as_str(),
        f.action_reason
    )
}

/// Findings worth all their details: open ones, and those that need a look
/// whatever their severity is.
fn in_full(f: &Finding) -> bool {
    f.severity <= Severity::Warning || f.action != Need::No
}

/// The main findings of a group.
fn group_of(r: &Report, group: Group) -> Vec<&Finding> {
    main_findings(r).filter(|f| f.group == group).collect()
}

/// What stands in front of the findings that belong to `f`.
fn parts_title(f: &Finding) -> &'static str {
    match f.components.is_empty() {
        true => "Also reported for this failed installation",
        false => "Also a finding of its own",
    }
}

/// The groups a finding stands on, a line for each.
fn md_components(o: &mut String, f: &Finding, indent: &str) {
    for c in &f.components {
        let _ = writeln!(o, "{indent}- {}", md_text(&c.text));
    }
}

/// Markdown: suitable as ticket text.
pub fn markdown(r: &Report) -> String {
    let mut o = String::new();
    let s = &r.summary;
    let _ = writeln!(o, "# norn-trace report\n");
    let _ = writeln!(o, "**Result:** {}\n", md_text(&s.verdict));
    if !s.overview.is_empty() {
        let _ = writeln!(o, "**Overview:** {}\n", overview_text(&s.overview));
    }
    if !r.coords.is_empty() {
        let line: Vec<String> = r
            .coords
            .iter()
            .map(|c| format!("{}: `{}`", c.label, md_code(&c.value)))
            .collect();
        let _ = writeln!(o, "{}\n", line.join(" · "));
    }
    let _ = writeln!(
        o,
        "- Active: {} blockers, {} warnings · All: {} blockers, {} warnings, {} context, {} noise{}",
        s.active_blockers, s.active_warnings, s.blockers, s.warnings, s.context, s.noise,
        in_brackets(&counted(s))
    );
    let _ = writeln!(o, "- Flows: {} (failed: {})", s.flows, failed_count(s));
    let _ = writeln!(
        o,
        "- Period: {} to {}",
        s.first.as_deref().unwrap_or("?"),
        s.last.as_deref().unwrap_or("?")
    );
    if !s.time_note.is_empty() {
        let _ = writeln!(o, "- Time: {}", s.time_note);
    }
    if !s.coverage.is_empty() {
        let _ = writeln!(o, "- Not covered completely: {}", md_text(&s.coverage));
    }
    let _ = writeln!(
        o,
        "- Generated: {} with norn-trace {}{}\n",
        r.generated_utc,
        r.version,
        if r.masked {
            ", personal data masked: a token such as `<domain-1>` stands for a value that was replaced, `<redacted:…>` for a removed secret"
        } else {
            ", UNMASKED"
        }
    );
    if !r.secrets.is_empty() {
        let _ = writeln!(o, "Secrets removed: {}\n", counts(&r.secrets));
    }
    for group in Group::ALL {
        let list = group_of(r, group);
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(o, "## {} ({})\n", group.title(), list.len());
        let _ = writeln!(o, "{}.\n", group.note());
        let (full, short): (Vec<_>, Vec<_>) = list.into_iter().partition(|f| in_full(f));
        for f in full {
            md_finding(&mut o, r, f);
        }
        for f in &short {
            md_short(&mut o, r, f);
        }
        if !short.is_empty() {
            let _ = writeln!(o);
        }
    }
    md_questions(&mut o, r, questions::LISTED, false);
    md_contradictions(&mut o, r);
    md_restarts(&mut o, r, usize::MAX, usize::MAX);
    md_key_events(&mut o, r);
    md_chains(&mut o, r, chains::LISTED);
    md_failed_flows(&mut o, r);
    md_attempts(&mut o, r);
    md_state(&mut o, r);
    if !r.clusters.is_empty() {
        let _ = writeln!(o, "## Repeated error lines\n");
        for c in r.clusters.iter().take(10) {
            let _ = writeln!(
                o,
                "- {}× `{}` ({})",
                c.count,
                md_code(&c.pattern),
                md_text(&c.example.source.label)
            );
        }
        let _ = writeln!(o);
    }
    md_areas(&mut o, r);
    if !r.gaps.is_empty() {
        let _ = writeln!(o, "## Gaps\n");
        for (kind, list) in gaps_by_kind(&r.gaps) {
            let _ = writeln!(o, "{}:\n", kind.label());
            for g in list {
                let _ = writeln!(
                    o,
                    "- **{}**: {} → {}",
                    md_text(&g.what),
                    md_text(&g.why),
                    md_text(&g.impact)
                );
            }
            let _ = writeln!(o);
        }
    }
    if !r.device.is_empty() {
        let _ = writeln!(o, "## Device state\n");
        for (k, v) in &r.device {
            let _ = writeln!(o, "- {}: {}", k, md_text(v));
        }
    }
    o
}

fn yes_no(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "compliant",
        Some(false) => "not compliant",
        None => "–",
    }
}

/// Runs shown per remediation in the reports (all are in the JSON).
const MAX_RUNS_SHOWN: usize = 10;

fn result_cell(ok: Option<bool>, exit: Option<i64>) -> String {
    match (ok, exit) {
        (None, None) => "–".into(),
        (None, Some(c)) => format!("exit {c}"),
        (Some(_), None) => yes_no(ok).into(),
        (Some(_), Some(c)) => format!("{}, exit {c}", yes_no(ok)),
    }
}

fn ran_cell(ran: bool, exit: Option<i64>, note: Option<&str>) -> String {
    match exit {
        Some(c) if ran => format!("ran, exit {c}"),
        _ if ran => "ran".into(),
        _ => note.unwrap_or("not run").into(),
    }
}

/// Detection/remediation/post columns of one remediation as short texts.
pub fn remediation_cells(x: &crate::remediations::Remediation) -> (String, String, String) {
    (
        result_cell(x.pre_detect, x.detect_exit),
        ran_cell(
            x.remediation_ran,
            x.remediate_exit,
            x.remediation_note.as_deref(),
        ),
        result_cell(x.post_detect, x.post_exit),
    )
}

/// The same columns for one run.
pub fn run_cells(x: &crate::remediations::Run) -> (String, String, String) {
    (
        result_cell(x.pre_detect, x.detect_exit),
        ran_cell(
            x.remediation_ran,
            x.remediate_exit,
            x.remediation_note.as_deref(),
        ),
        result_cell(x.post_detect, x.post_exit),
    )
}

/// Is the problem still there after the last run with a result?
pub fn problem_text(x: &crate::remediations::Remediation) -> &'static str {
    match x.problem_present {
        Some(true) => "yes",
        Some(false) => "no",
        None => "not known",
    }
}

fn seconds(d: Option<f64>) -> String {
    d.map(|d| format!("{d:.0} s")).unwrap_or_default()
}

/// "19 remediations: 17 compliant, 1 remediation failed", failing first.
pub fn remediation_summary(list: &[crate::remediations::Remediation]) -> String {
    let mut n: Vec<(&str, usize)> = Vec::new();
    for x in list {
        match n.iter_mut().find(|(s, _)| *s == x.state) {
            Some(c) => c.1 += 1,
            None => n.push((&x.state, 1)),
        }
    }
    n.sort_by_key(|(s, _)| crate::remediations::state_rank(s));
    let t: Vec<String> = n.iter().map(|(s, c)| format!("{c} {s}")).collect();
    t.join(", ")
}

/// How to find the name of a remediation: in the reports only for the ones that
/// have to be repaired. The window shows it at each one.
fn lookup_shown(x: &crate::remediations::Remediation) -> Option<&crate::remediations::Lookup> {
    let failed = crate::remediations::is_failed(&x.state);
    x.lookup.as_ref().filter(|_| failed)
}

/// Output/error texts of one remediation: (label, text).
pub fn remediation_texts(x: &crate::remediations::Remediation) -> Vec<(&'static str, &str)> {
    [
        ("Detection output", &x.detect_output),
        ("Detection error", &x.detect_error),
        ("Remediation output", &x.remediate_output),
        ("Remediation error", &x.remediate_error),
        ("Detection after remediation output", &x.post_output),
        ("Detection after remediation error", &x.post_error),
    ]
    .into_iter()
    .filter_map(|(k, v)| v.as_deref().map(|v| (k, v)))
    .collect()
}

fn found(b: Option<bool>) -> &'static str {
    match b {
        Some(true) => "found",
        Some(false) => "not found",
        None => "–",
    }
}

/// State of one checked version: older versions are history.
fn pmpc_state(c: &crate::pmpc::Check) -> String {
    if c.current {
        c.state.clone()
    } else {
        format!("superseded ({})", c.state)
    }
}

/// Something happened with this version (found, applied or installed).
fn pmpc_active(c: &crate::pmpc::Check) -> bool {
    !c.changes.is_empty() || c.install_exit.is_some()
}

fn opt(v: Option<i64>) -> String {
    v.map(|v| v.to_string()).unwrap_or_else(|| "–".into())
}

/// "Contoso Reader 26.1 (update)" of one ScriptRunner start.
fn pmpc_run_name(x: &crate::pmpc::Run) -> String {
    let name = match &x.action {
        Some(a) => format!("{} ({a})", x.label()),
        None => x.label(),
    };
    name + &on_device(&x.device_name)
}

/// What followed a failed run.
fn pmpc_run_note(x: &crate::pmpc::Run) -> String {
    let mut out: Vec<String> = Vec::new();
    if x.failed {
        out.push("failed".into());
    }
    if x.gone_after {
        out.push(match &x.back {
            Some(b) => format!("previous version no longer detected afterwards (until {b})"),
            None => "previous version no longer detected afterwards".into(),
        });
    }
    if x.failed && x.resolved {
        out.push("found or installed again later".into());
    }
    if let Some(e) = x.errors.first() {
        out.push(e.clone());
    }
    out.join("; ")
}

const PMPC_LEGEND: &str = "installed = the checked version is there; update needed = an older version is there; not applicable = neither this nor an older version is there, so nothing is installed.";

fn pmpc_noise(p: &crate::pmpc::Pmpc) -> String {
    let mut o = format!("{} warnings/errors", p.runner_warnings);
    if p.runner_noise > 0 {
        let _ = write!(
            o,
            ", {} harmless lines (module name of a process not readable)",
            p.runner_noise
        );
    }
    o
}

fn md_pmpc(o: &mut String, r: &Report) {
    let p = &r.pmpc;
    if p.is_empty() {
        return;
    }
    let _ = writeln!(o, "## Patch My PC\n");
    if !p.apps.is_empty() {
        let _ = writeln!(
            o,
            "| App | Checked version | State | Last check | Remark |\n|---|---|---|---|---|"
        );
        for a in &p.apps {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} |",
                md_text(&(a.app.clone() + &on_device(&a.device_name))),
                md_text(&a.version),
                a.state,
                a.last.as_deref().unwrap_or(""),
                md_text(&a.note)
            );
        }
        let _ = writeln!(o, "\n{PMPC_LEGEND}\n");
    }
    if !p.runs.is_empty() {
        let _ = writeln!(
            o,
            "Installations by the ScriptRunner ({}; {}):\n",
            p.runs.len(),
            pmpc_noise(p)
        );
        for x in p.runs.iter().rev() {
            let note = pmpc_run_note(x);
            let _ = writeln!(
                o,
                "- {} · {} · exit {} · `{}`{}",
                x.time.as_deref().unwrap_or("?"),
                md_text(&pmpc_run_name(x)),
                opt(x.install_exit.or(x.runner_exit)),
                md_code(x.file.as_deref().unwrap_or("no setup file in the log")),
                if note.is_empty() {
                    String::new()
                } else {
                    format!(" · **{}**", md_text(&note))
                }
            );
        }
        let _ = writeln!(o);
    }
    if !p.installs.is_empty() {
        let _ = writeln!(o, "Install logs:\n");
        for i in &p.installs {
            let _ = writeln!(
                o,
                "- {}{} · {} {} · status {} · {}",
                i.time.as_deref().unwrap_or("?"),
                if i.date_unclear {
                    " (day/month unclear)"
                } else {
                    ""
                },
                md_text(i.product.as_deref().unwrap_or("")),
                md_text(&(i.version.clone().unwrap_or_default() + &on_device(&i.device_name))),
                opt(i.status),
                md_text(crate::report::file_name(&i.file))
            );
        }
        let _ = writeln!(o);
    }
    let old: Vec<_> = p.checks.iter().filter(|c| !c.current).collect();
    if !old.is_empty() {
        let active: Vec<_> = old.iter().filter(|c| pmpc_active(c)).collect();
        let _ = writeln!(
            o,
            "Earlier versions: {} checked, {} of them never applied to this device.",
            old.len(),
            old.len() - active.len()
        );
        if !active.is_empty() {
            let _ = writeln!(
                o,
                "\n| App | Version | State | Install exit | Last found | Last check |\n|---|---|---|---|---|---|"
            );
        }
        for c in active {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} |",
                md_text(&(c.app.clone() + &on_device(&c.device_name))),
                md_text(&c.version),
                pmpc_state(c),
                opt(c.install_exit),
                c.last_found.as_deref().unwrap_or("–"),
                c.last.as_deref().unwrap_or("")
            );
        }
        let _ = writeln!(o);
    }
    if !p.other_logs.is_empty() {
        let _ = writeln!(
            o,
            "Other logs in these folders, not written by Patch My PC: {}\n",
            pmpc_others(p, &|s| md_text(s))
        );
    }
}

fn pmpc_others(p: &crate::pmpc::Pmpc, f: &dyn Fn(&str) -> String) -> String {
    p.other_logs
        .iter()
        .map(|(n, c)| format!("{} ({c} entries)", f(crate::report::file_name(n))))
        .collect::<Vec<_>>()
        .join(", ")
}

/// CSS class of a state.
fn pmpc_class(state: &str) -> &'static str {
    match crate::pmpc::state_rank(state) {
        0..=2 => "bad",
        7 => "good",
        _ => "",
    }
}

fn html_pmpc(o: &mut String, r: &Report) {
    let p = &r.pmpc;
    if p.is_empty() {
        return;
    }
    // one remark for the section instead of "local" behind every time
    let plain = |s: &str| match r.summary.local_time {
        true => s.replace(" local", ""),
        false => s.to_string(),
    };
    let t = |v: &Option<String>| esc(&plain(v.as_deref().unwrap_or("–")));
    let _ = write!(o, "<h2 id=\"pmpc\">Patch My PC</h2>");
    if r.summary.local_time {
        let _ = write!(
            o,
            "<p class=\"muted\">All times are local times of the device.</p>"
        );
    }
    for x in p.runs.iter().filter(|x| x.failed && !x.resolved) {
        let _ = write!(
            o,
            "<p class=\"bad\">{} · {} · exit {} · {}</p>",
            t(&x.end),
            esc(&pmpc_run_name(x)),
            opt(x.install_exit.or(x.runner_exit)),
            esc(&plain(&pmpc_run_note(x)))
        );
    }
    if !p.apps.is_empty() {
        let _ = write!(o, "<table class=\"stack\"><tr><th>App</th><th>Checked version</th><th>State</th><th>Last check</th><th>Remark</th></tr>");
        for a in &p.apps {
            let _ = write!(
                o,
                "<tr{}><td data-l=\"App\"><b>{}</b></td><td data-l=\"Version\" class=\"mono\">{}</td><td data-l=\"State\" class=\"nw {}\">{}</td><td data-l=\"Last check\" class=\"nw\">{}</td><td data-l=\"Remark\" class=\"muted\">{}</td></tr>",
                if a.stale { " class=\"old\"" } else { "" },
                esc(&(a.app.clone() + &on_device(&a.device_name))),
                esc(&a.version),
                pmpc_class(&a.state),
                esc(&a.state),
                t(&a.last),
                esc(&plain(&a.note))
            );
        }
        let _ = write!(o, "</table><p class=\"muted\">{PMPC_LEGEND}</p>");
    }
    if !p.runs.is_empty() {
        let failed = p.runs.iter().filter(|x| x.failed).count();
        let _ = write!(
            o,
            "<details><summary>Installations ({}, {failed} failed)</summary><p class=\"muted\">ScriptRunner log: {}.</p><table class=\"stack\"><tr><th>Start</th><th>App</th><th>Exit</th><th>Setup file</th><th>Remark</th></tr>",
            p.runs.len(),
            pmpc_noise(p)
        );
        for x in p.runs.iter().rev() {
            let _ = write!(
                o,
                "<tr><td data-l=\"Start\" class=\"nw\">{}</td><td data-l=\"App\">{}</td><td data-l=\"Exit\" class=\"{}\">{}</td><td data-l=\"Setup file\" class=\"mono\">{}</td><td data-l=\"Remark\">{}</td></tr>",
                t(&x.time),
                esc(&pmpc_run_name(x)),
                if x.failed { "bad" } else { "" },
                opt(x.install_exit.or(x.runner_exit)),
                t(&x.file),
                esc(&plain(&pmpc_run_note(x)))
            );
        }
        let _ = write!(o, "</table></details>");
    }
    if !p.installs.is_empty() {
        let _ = write!(o, "<details><summary>Install logs ({})</summary><table class=\"stack\"><tr><th>End</th><th>Product</th><th>Status</th><th>File</th></tr>", p.installs.len());
        for i in &p.installs {
            let bad = i.status.is_some_and(|v| !crate::pmpc::exit_ok(v));
            let _ = write!(
                o,
                "<tr><td data-l=\"End\">{}{}</td><td data-l=\"Product\">{} {}</td><td data-l=\"Status\" class=\"{}\">{}</td><td data-l=\"File\" class=\"mono\">{}</td></tr>",
                t(&i.time),
                if i.date_unclear { " (day/month unclear)" } else { "" },
                esc(i.product.as_deref().unwrap_or("")),
                esc(&(i.version.clone().unwrap_or_default() + &on_device(&i.device_name))),
                if bad { "bad" } else { "" },
                opt(i.status),
                esc(&i.file)
            );
        }
        let _ = write!(o, "</table></details>");
    }
    if !p.checks.is_empty() {
        let mut list: Vec<_> = p.checks.iter().collect();
        list.sort_by_key(|c| std::cmp::Reverse(c.last_event));
        let _ = write!(o, "<details><summary>History: all checked versions ({})</summary><p class=\"muted\">Detection = target version found; Requirement = older version found (the update applies).</p><table class=\"stack\"><tr><th>App</th><th>Version</th><th>State</th><th>Detection</th><th>Requirement</th><th>Checks</th><th>First / last check</th><th>Last found</th><th>Install exit</th></tr>", list.len());
        for c in list {
            let codes = if c.product_codes.is_empty() {
                String::new()
            } else {
                format!(
                    "<div class=\"muted mono\">{}</div>",
                    esc(&c.product_codes.join(" "))
                )
            };
            let _ = write!(
                o,
                "<tr{}><td data-l=\"App\">{}{codes}</td><td data-l=\"Version\" class=\"mono\">{}</td><td data-l=\"State\">{}</td><td data-l=\"Detection\">{}</td><td data-l=\"Requirement\">{}</td><td data-l=\"Checks\">{}</td><td data-l=\"First / last check\" class=\"muted\">{} – {}</td><td data-l=\"Last found\" class=\"muted\">{}</td><td data-l=\"Install exit\" class=\"{}\">{}</td></tr>",
                if pmpc_active(c) { "" } else { " class=\"old\"" },
                esc(&(c.app.clone() + &on_device(&c.device_name))),
                esc(&c.version),
                esc(&pmpc_state(c)),
                found(c.detection),
                found(c.requirement),
                c.checks,
                t(&c.first),
                t(&c.last),
                t(&c.last_found),
                if c.install_exit.is_some_and(|v| !crate::pmpc::exit_ok(v)) { "bad" } else { "" },
                opt(c.install_exit)
            );
        }
        let _ = write!(o, "</table></details>");
    }
    if !p.other_logs.is_empty() {
        let _ = write!(
            o,
            "<p class=\"muted\">Other logs in these folders, not written by Patch My PC: {}</p>",
            pmpc_others(p, &esc)
        );
    }
}

/// What the short timeline holds, above its table.
const KEY_EVENTS: &str = "What happened on the device, oldest first: restarts, app attempts, remediation runs that changed something, MDM syncs, update installations, first and last hit of each finding. Repeats with the same result are one row.";

/// Behind the number of rows beyond the limit.
const LEFT_OUT: &str = "older rows not listed, successful update installations first.";

/// "12× until 2026-12-20 10:00:00 UTC+01:00" of a row that stands for several.
fn key_repeats(x: &KeyEvent) -> String {
    match &x.last {
        Some(last) => format!("{}× until {last}", x.count),
        None => String::new(),
    }
}

pub const NO_RESTART: &str = "No start of Windows is in the event logs of this package.";
const RESTARTS_LEFT_OUT: &str = "older restarts are not in this list.";

/// Restarts in the handoff, which has a limited size: the newest ones, and so many
/// updates of each. What stands behind them is cut first.
const LLM_RESTARTS: usize = 10;
const LLM_UPDATES: usize = 3;

fn md_contradictions(o: &mut String, r: &Report) {
    let open = contradict::open(&r.contradictions);
    if open.is_empty() {
        return;
    }
    let _ = writeln!(o, "## {}\n\n{}\n", contradict::TITLE, contradict::INTRO);
    for c in open {
        let _ = writeln!(o, "- **{}**", md_text(&c.head()));
        for s in &c.sides {
            let _ = writeln!(o, "  - {}: {}", md_text(&s.says), md_text(&s.place));
        }
        let _ = writeln!(o, "  - {}{}", c.text, md_text(&about(r, c)));
    }
    let _ = writeln!(o);
}

/// `disputed`: only the answers where sources disagree.
fn md_questions(o: &mut String, r: &Report, max: usize, disputed: bool) {
    if r.questions.is_empty() {
        return;
    }
    let _ = writeln!(o, "## {}\n", questions::TITLE);
    // the handoff has little room: without a dispute one line per question
    let short = |q: &&questions::QuestionOut| disputed && !q.answers.iter().any(|a| a.disputed);
    let (quiet, full): (Vec<_>, Vec<_>) = r.questions.iter().partition(short);
    for q in &quiet {
        let _ = writeln!(o, "- {} {}", q.question, md_text(&q.summary));
    }
    if !quiet.is_empty() {
        let _ = writeln!(o);
    }
    if !full.is_empty() {
        let _ = writeln!(o, "{}\n", questions::INTRO);
    }
    for q in full {
        let _ = writeln!(
            o,
            "**{}** Order: {}.\n\n{}\n",
            q.question,
            q.order_text,
            md_text(&q.summary)
        );
        let (list, more) = q.listed(max, disputed);
        for a in list {
            let _ = writeln!(o, "- {}", md_text(&a.text));
            for n in &a.notes {
                let _ = writeln!(o, "  - {}", md_text(n));
            }
        }
        if more > 0 {
            let _ = writeln!(o, "- {}", questions::left_out(more));
        }
        if more > 0 || !list.is_empty() {
            let _ = writeln!(o);
        }
    }
}

fn html_questions(o: &mut String, r: &Report) {
    if r.questions.is_empty() {
        return;
    }
    let _ = write!(
        o,
        "<h2>{}</h2><p>{}</p>",
        questions::TITLE,
        questions::INTRO
    );
    for q in &r.questions {
        let _ = write!(
            o,
            "<h3>{}</h3><p>Order: {}.</p><p>{}</p><ul>",
            esc(&q.question),
            esc(&q.order_text),
            esc(&q.summary)
        );
        let (list, more) = q.listed(questions::LISTED, false);
        for a in list {
            let _ = write!(o, "<li>{}", esc(&a.text));
            if !a.notes.is_empty() {
                let notes = a.notes.iter().map(|n| format!("<li>{}</li>", esc(n)));
                let _ = write!(o, "<ul>{}</ul>", notes.collect::<String>());
            }
            let _ = write!(o, "</li>");
        }
        if more > 0 {
            let _ = write!(o, "<li>{}</li>", questions::left_out(more));
        }
        let _ = write!(o, "</ul>");
    }
}

/// The rules of the findings a contradiction is about.
fn about(r: &Report, c: &contradict::Contradiction) -> String {
    let rules: Vec<&str> = (c.findings.iter())
        .filter_map(|&i| r.findings.get(i))
        .map(|f| f.rule_id.as_str())
        .collect();
    match rules.is_empty() {
        true => String::new(),
        false => format!(" Rules: {}.", rules.join(", ")),
    }
}

fn html_contradictions(o: &mut String, r: &Report) {
    let open = contradict::open(&r.contradictions);
    if open.is_empty() {
        return;
    }
    let _ = write!(
        o,
        "<h2>{}</h2><p>{}</p><ul>",
        contradict::TITLE,
        contradict::INTRO
    );
    for c in open {
        let _ = write!(o, "<li><b>{}</b><ul>", esc(&c.head()));
        for s in &c.sides {
            let _ = write!(o, "<li>{}: {}</li>", esc(&s.says), esc(&s.place));
        }
        let _ = write!(o, "</ul>{}{}</li>", c.text, esc(&about(r, c)));
    }
    let _ = write!(o, "</ul>");
}

fn md_restarts(o: &mut String, r: &Report, max: usize, updates: usize) {
    let p = &r.restarts.pending;
    let _ = writeln!(
        o,
        "## Restarts\n\n**Restart pending: {}.** {}\n",
        p.state.as_str(),
        md_text(&p.text)
    );
    let l = &r.restarts.list;
    if l.is_empty() {
        let _ = writeln!(o, "{NO_RESTART}\n");
        return;
    }
    let skip = l.len().saturating_sub(max);
    if r.restarts.left_out + skip > 0 {
        let _ = writeln!(o, "{} {RESTARTS_LEFT_OUT}\n", r.restarts.left_out + skip);
    }
    let _ = writeln!(
        o,
        "| Windows started | Went down | How | Windows updates |\n|---|---|---|---|"
    );
    for x in &l[skip..] {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} |",
            x.start.as_deref().unwrap_or(""),
            x.down.as_deref().unwrap_or(""),
            md_text(&x.text),
            md_text(&x.updates_text(updates).join("; "))
        );
    }
    let _ = writeln!(o);
}

fn html_restarts(o: &mut String, r: &Report) {
    let p = &r.restarts.pending;
    let _ = write!(
        o,
        "<h2>Restarts</h2><p><b>Restart pending: {}.</b> {}</p>",
        p.state.as_str(),
        esc(&p.text)
    );
    let l = &r.restarts.list;
    if l.is_empty() {
        let _ = write!(o, "<p>{NO_RESTART}</p>");
        return;
    }
    if r.restarts.left_out > 0 {
        let _ = write!(o, "<p>{} {RESTARTS_LEFT_OUT}</p>", r.restarts.left_out);
    }
    let _ = write!(o, "<table><tr><th>Windows started</th><th>Went down</th><th>How</th><th>Windows updates</th></tr>");
    for x in l {
        let updates: Vec<String> = x.updates_text(usize::MAX).iter().map(|t| esc(t)).collect();
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(x.start.as_deref().unwrap_or("")),
            esc(x.down.as_deref().unwrap_or("")),
            esc(&x.text),
            updates.join("<br>")
        );
    }
    let _ = write!(o, "</table>");
}

fn md_key_events(o: &mut String, r: &Report) {
    if r.key_events.is_empty() {
        return;
    }
    let _ = writeln!(o, "## Key events\n\n{KEY_EVENTS}\n");
    if r.key_events_left_out > 0 {
        let _ = writeln!(o, "{} {LEFT_OUT}\n", r.key_events_left_out);
    }
    let _ = writeln!(
        o,
        "| Time | Kind | What | Subject | Repeats | Pair |\n|---|---|---|---|---|---|"
    );
    for x in &r.key_events {
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} |",
            x.time.as_deref().unwrap_or(""),
            x.kind.label(),
            md_text(&x.text),
            md_text(x.subject.as_deref().unwrap_or("")),
            key_repeats(x),
            x.pair
        );
    }
    let _ = writeln!(o);
}

/// `max`: chains listed; the others are counted.
fn md_chains(o: &mut String, r: &Report, max: usize) {
    if r.chains.is_empty() {
        return;
    }
    let _ = writeln!(o, "## {}\n\n{}\n", chains::TITLE, chains::INTRO);
    for c in r.chains.iter().take(max) {
        let _ = writeln!(o, "- **{}. {}**", c.number, md_text(&c.head));
        if !c.context.is_empty() {
            let _ = writeln!(o, "  - {}", md_text(&c.context));
        }
        let _ = writeln!(o, "  - {}", md_text(&c.order));
        let _ = writeln!(o, "  - {}", c.note);
    }
    if r.chains.len() > max {
        let _ = writeln!(o, "- {}", chains::left_out(r.chains.len() - max));
    }
    let _ = writeln!(o);
}

/// The chains above the timeline. Every attempt leads to its first row there.
fn html_chains(o: &mut String, r: &Report) {
    if r.chains.is_empty() {
        return;
    }
    let rows: std::collections::HashSet<usize> = r.timeline.iter().map(|t| t.event).collect();
    let _ = write!(
        o,
        "<h2>{} ({})</h2><p class=\"muted\">{}</p>",
        chains::TITLE,
        r.chains.len(),
        chains::INTRO
    );
    for (i, c) in r.chains.iter().enumerate() {
        if i == chains::LISTED {
            let _ = write!(o, "<details><summary>{} more</summary>", r.chains.len() - i);
        }
        let _ = write!(
            o,
            "<div class=\"chain\" id=\"chain-{}\"><b>{}. {}</b><div class=\"muted\">{}</div><div>{}</div><div class=\"muted\">{}</div><div>Attempts:",
            c.number,
            c.number,
            esc(&c.head),
            esc(&c.context),
            esc(&c.order),
            esc(&c.note)
        );
        for run in &c.run_list {
            let text = format!("{} · {}", run.number, run.start.as_deref().unwrap_or("?"));
            let _ = match run.events.iter().find(|e| rows.contains(e)) {
                Some(e) => write!(o, " <a href=\"#ev-{e}\">{}</a>", esc(&text)),
                // behind the limit of the timeline
                None => write!(o, " <span>{}</span>", esc(&text)),
            };
        }
        let _ = write!(o, "</div>");
        if c.runs_left_out > 0 {
            let _ = write!(
                o,
                "<div class=\"muted\">{}</div>",
                chains::older(c.runs_left_out)
            );
        }
        let _ = write!(o, "</div>");
    }
    if r.chains.len() > chains::LISTED {
        let _ = write!(o, "</details>");
    }
}

/// The mark of a row that is a step of a chain.
fn html_chain_mark(r: &Report, row: &crate::report::TimelineRow) -> String {
    let of = |at: &chains::ChainRef| Some((*at, r.chains.get(at.chain.checked_sub(1)?)?));
    match row.chain.as_ref().and_then(of) {
        Some((at, c)) => format!(
            "<a class=\"chn\" href=\"#chain-{}\" title=\"{}\">{}</a>",
            at.chain,
            at.title(c),
            at.short(c)
        ),
        None => String::new(),
    }
}

fn html_key_events(o: &mut String, r: &Report) {
    if r.key_events.is_empty() {
        return;
    }
    let _ = write!(
        o,
        "<h2>Key events</h2><p class=\"muted\">{}</p>",
        esc(KEY_EVENTS)
    );
    if r.key_events_left_out > 0 {
        let _ = write!(
            o,
            "<p class=\"muted\">{} {LEFT_OUT}</p>",
            r.key_events_left_out
        );
    }
    let _ = write!(o, "<table><tr><th>Time</th><th>Kind</th><th>What</th><th>Subject</th><th>Repeats</th><th>Pair</th></tr>");
    for x in &r.key_events {
        let class = match x.outcome {
            Outcome::Succeeded => "good",
            Outcome::Failed => "bad",
            Outcome::Unrated => "",
        };
        let _ = write!(
            o,
            "<tr><td class=\"muted\">{}</td><td>{}</td><td class=\"{class}\">{}</td><td>{}</td><td class=\"muted\">{}</td><td class=\"muted\">{}</td></tr>",
            esc(x.time.as_deref().unwrap_or("")),
            x.kind.label(),
            esc(&x.text),
            esc(x.subject.as_deref().unwrap_or("")),
            esc(&key_repeats(x)),
            esc(&x.pair)
        );
    }
    let _ = write!(o, "</table>");
}

/// Number of the failed flows, and how many of them are historical.
pub fn failed_count(s: &crate::report::Summary) -> String {
    match s.flows_failed_historical {
        0 => s.flows_failed.to_string(),
        n => format!("{}, {n} of them historical", s.flows_failed),
    }
}

/// The flows that failed, one row each, with the account they ran with and the
/// time of the last failure.
fn md_failed_flows(o: &mut String, r: &Report) {
    let failed: Vec<_> = r.flows.iter().filter(|f| flow_failed(&f.outcome)).collect();
    if !failed.is_empty() {
        let _ = writeln!(o, "## Failed flows\n");
        let _ = writeln!(
            o,
            "| Kind | App/script | Context | Outcome | Standing | Last failed | Last exit code | Last attempt |\n|---|---|---|---|---|---|---|---|"
        );
        for f in failed {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                f.kind,
                md_text(
                    &(match (&f.name, &f.hint) {
                        (Some(n), _) => n.clone(),
                        (None, Some(_)) => format!("{} {}", f.title(), f.id),
                        (None, None) => f.id.clone(),
                    } + &on_device(&f.device_name))
                ),
                flow_context(f),
                md_text(&f.outcome),
                f.standing.map_or("", |x| x.as_str()),
                f.last_failed.as_deref().unwrap_or("no time"),
                f.last_exit_code.map(|c| c.to_string()).unwrap_or_default(),
                f.history
                    .iter()
                    .map(|g| format!("{}: {}", g.name, md_text(&g.state)))
                    .collect::<Vec<_>>()
                    .join(" → ")
            );
        }
        let _ = writeln!(o);
    }
}

fn md_remediations(o: &mut String, r: &Report) {
    if r.remediations.is_empty() {
        return;
    }
    let _ = writeln!(
        o,
        "## Remediations ({})
",
        r.remediations.len()
    );
    let _ = writeln!(
        o,
        "{}. State, detection and remediation are those of the last run with a result.\n",
        remediation_summary(&r.remediations)
    );
    let _ = writeln!(
        o,
        "| State | Problem present | Remediation | Version | Context | Runs | Last result | Detection | Remediation | Detection afterwards |\n|---|---|---|---|---|---|---|---|---|---|"
    );
    for x in &r.remediations {
        let (d, m, p) = remediation_cells(x);
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            x.state,
            problem_text(x),
            md_text(&format!(
                "{} ({}){}",
                x.label(),
                x.id,
                on_device(&x.device_name)
            )),
            x.versions.join(", "),
            x.execution.label(),
            x.runs,
            x.result_run.as_deref().unwrap_or(""),
            md_text(&d),
            md_text(&m),
            md_text(&p)
        );
    }
    let _ = writeln!(o);
    for x in r
        .remediations
        .iter()
        .filter(|x| crate::remediations::state_rank(&x.state) < 3)
    {
        let _ = writeln!(
            o,
            "### {}{} – {}
",
            md_text(&x.label()),
            md_text(&on_device(&x.device_name)),
            x.state
        );
        let _ = writeln!(o, "- Policy: `{}` · {}", x.id, md_text(&x.reason));
        let _ = writeln!(
            o,
            "- History: {}",
            md_text(&crate::remediations::history_text(x))
        );
        if let Some(l) = lookup_shown(x) {
            let _ = writeln!(
                o,
                "- Find this policy: `{}` in Graph Explorer (permission `{}`); the answer is its name",
                l.query, l.permission
            );
            let _ = writeln!(o, "- Known about it: {}", md_text(&l.facts));
            if let Some(t) = &l.output {
                let _ = writeln!(
                    o,
                    "- First line of its detection output, not its name: `{}`",
                    md_code(t)
                );
            }
        }
        for (k, v) in remediation_texts(x) {
            let _ = writeln!(o, "- {k}: `{}`", md_code(v));
        }
        for e in &x.errors {
            let _ = writeln!(o, "- Error: `{}`", md_code(e));
        }
        for sf in &x.scripts {
            let _ = writeln!(
                o,
                "- Script {} ({} bytes, SHA-256 {}): `{}`",
                sf.role,
                sf.size,
                sf.sha256,
                md_code(sf.head.first().map(|s| s.as_str()).unwrap_or(""))
            );
        }
        let _ = writeln!(o);
    }
}

/// The few errors without a rule that are worth a look first, above all of them.
fn md_investigate(o: &mut String, r: &Report) {
    let x = &r.needs_investigation;
    if x.entries.is_empty() {
        return;
    }
    let _ = writeln!(o, "## {}\n\n{}\n", investigate::TITLE, investigate::NOTE);
    for e in &x.entries {
        let _ = writeln!(o, "- **{}**", md_text(&e.title));
        for (label, text) in investigate::facts(e) {
            let _ = writeln!(o, "  - {label}: {}", md_text(&text));
        }
        let _ = writeln!(o, "  - Last entry: `{}`", md_code(&e.example));
    }
    let more = investigate::omitted_text(x);
    if !more.is_empty() {
        let _ = writeln!(o, "\n{more}");
    }
    let _ = writeln!(o);
}

fn html_investigate(o: &mut String, r: &Report) {
    let x = &r.needs_investigation;
    if x.entries.is_empty() {
        return;
    }
    let _ = write!(
        o,
        "<h2>{}</h2><p class=\"muted\">{} {}</p>",
        investigate::TITLE,
        esc(investigate::NOTE),
        investigate::FULL_LIST
    );
    for e in &x.entries {
        let _ = write!(o, "<div class=\"card\"><h3>{}</h3>", esc(&e.title));
        for (label, text) in investigate::facts(e) {
            let _ = write!(
                o,
                "<div><span class=\"muted\">{label}:</span> {}</div>",
                esc(&text)
            );
        }
        let _ = write!(o, "<pre>{}</pre></div>", esc(&e.example));
    }
    let more = investigate::omitted_text(x);
    if !more.is_empty() {
        let _ = write!(o, "<p class=\"muted\">{more}</p>");
    }
}

/// Sections that do not depend on a rule: unmatched errors, app deployment
/// state, OS/patch level.
fn md_state(o: &mut String, r: &Report) {
    md_remediations(o, r);
    md_pmpc(o, r);
    md_investigate(o, r);
    let u = &r.unmatched_errors;
    if !u.groups.is_empty() {
        let _ = writeln!(
            o,
            "## Unmatched errors\n\nEvent-log entries with level Error/Critical that no rule covers ({} of {} error entries; {} covered by findings), grouped by provider and event ID. First what names a failed app or update, then nearest to a blocker; errors last seen more than {} days before the end of the package come last.\n",
            u.total_errors - u.covered,
            u.total_errors,
            u.covered,
            crate::assess::HISTORICAL_DAYS
        );
        for g in &u.groups {
            let _ = writeln!(
                o,
                "- **{}** event {}{} · {}× · {} to {}{}{}{}{} · `{}`\n  `{}`",
                md_text(&g.provider),
                if g.event_id.is_empty() {
                    "?"
                } else {
                    &g.event_id
                },
                if g.detail.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", md_text(&g.detail))
                },
                g.count,
                g.first,
                g.last,
                g.minutes_to_blocker
                    .map(|m| format!(" · {m} min from a blocker"))
                    .unwrap_or_default(),
                g.failed
                    .as_ref()
                    .map(|f| format!(" · names {}, which failed", md_text(f)))
                    .unwrap_or_default(),
                if g.in_finding {
                    " · same component as a finding"
                } else {
                    ""
                },
                if g.historical { " · historical" } else { "" },
                md_code(&g.source),
                md_code(&g.example)
            );
        }
        if u.omitted_groups > 0 {
            let _ = writeln!(
                o,
                "- … {} more groups ({} entries) not listed (limit {}).",
                u.omitted_groups,
                u.omitted_entries,
                crate::handoff::MAX_GROUPS
            );
        }
        let _ = writeln!(o);
    }
    if !r.apps.is_empty() {
        let _ = writeln!(
            o,
            "## App deployment state\n\nFrom the registry of the package (MDM EnterpriseDesktopAppManagement, IME Win32Apps). MSI status values: {}\n",
            crate::state::EDAM_STATUS_REF
        );
        let _ = writeln!(
            o,
            "| Kind | ID | Name | For | Version / revision | Status | Last error | Created | Package | App log |\n|---|---|---|---|---|---|---|---|---|---|"
        );
        for a in &r.apps {
            let _ = writeln!(
                o,
                "| {} | `{}` | {} | {} | {} | {} | {} | {} | {} | {} |",
                a.kind,
                md_code(&a.id),
                md_text(&a.name),
                md_text(&app_for(a)),
                md_text(&a.version),
                app_status(a),
                md_text(&app_error(a)),
                a.created,
                md_text(&a.package),
                md_text(&app_log(a))
            );
        }
        let _ = writeln!(o);
    }
    if !r.os.is_empty() || !r.kbs.is_empty() {
        let _ = writeln!(o, "## OS/patch level\n");
        for f in &r.os {
            let _ = writeln!(
                o,
                "- {}: `{}` ({})",
                md_text(&f.label),
                md_code(&f.value),
                md_text(crate::report::file_name(&f.source))
            );
        }
        for (kb, n, first, last, ex) in &r.kbs {
            let _ = writeln!(
                o,
                "- {kb}: mentioned {n}× ({first} to {last}), e.g. `{}`",
                md_code(ex)
            );
        }
        let _ = writeln!(o);
    }
}

/// Markdown for handing the package over to an LLM (`--format llm`): rule
/// findings, unmatched errors, app state, OS/patch level and a compact
/// timeline around each blocker. Size-limited, masked like the report: the rows
/// of the timelines make room for what stands behind them (completeness, gaps).
pub fn llm(r: &Report) -> String {
    const LIMIT: usize = 190_000;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# norn-trace handoff: Intune/Windows diagnostics package\n\n\
         > Instructions for the assistant: this is an offline analysis of a device diagnostics package by norn-trace {}. \
         Findings come from rules with sources; \"Unmatched errors\" are event-log errors no rule explains, \
         sorted by closeness in time to a blocker.{} \"Action needed\" says whether somebody has to do something, apart from the severity; \"check first\" means that it is not known. Explain the most likely root cause and the order of events, \
         name the evidence (file, event ID, time) for every claim, separate facts from assumptions, \
         and propose concrete next steps. Personal data is {}.\n",
        r.version,
        match r.needs_investigation.entries.is_empty() {
            true => "",
            false => " \"Needs investigation\" names the few of them with several signs that a look is worth it: no findings, effect unknown, no causes.",
        },
        if r.masked { "masked (`<user-1>`, `<domain-1>` and the like stand for a replaced value), secrets are replaced by `<redacted:KIND>`" } else { "NOT masked" }
    );
    let s = &r.summary;
    let _ = writeln!(
        o,
        "- Result: {}\n- Overview: {}\n- Period: {} to {}\n- Active now: {} blockers, {} warnings\n- All: {} blockers, {} warnings, {} context{}\n",
        md_text(&s.verdict),
        match overview_text(&s.overview).as_str() {
            "" => "no findings",
            text => text,
        },
        s.first.as_deref().unwrap_or("?"),
        s.last.as_deref().unwrap_or("?"),
        s.active_blockers,
        s.active_warnings,
        s.blockers,
        s.warnings,
        s.context,
        in_brackets(&counted(s))
    );
    if !r.secrets.is_empty() {
        let _ = writeln!(o, "- Secrets removed: {}\n", counts(&r.secrets));
    }
    if !r.coords.is_empty() {
        for c in &r.coords {
            let _ = writeln!(o, "- {}: {}", c.label, md_text(&c.value));
        }
        let _ = writeln!(o);
    }
    let _ = writeln!(o, "## Findings\n");
    // the room is limited: reasons nothing decides are listed once
    let mut listed: std::collections::HashMap<String, &str> = Default::default();
    let mut advised = Advised::default();
    for f in main_findings(r).filter(|f| in_full(f)) {
        let mut text = String::new();
        md_finding(&mut text, r, f);
        advised.shorten(&mut text, f);
        let rows = f.statements.iter().flat_map(|s| &s.rows);
        for x in rows.filter(|x| x.label == crate::evidence::OPEN) {
            let line = format!("- **{}:** {}\n", x.label, md_text(&x.text));
            if let Some(rule) = listed.get(&line) {
                let short = format!(
                    "- **{}:** the same reasons as at the first finding of rule `{rule}`\n",
                    x.label
                );
                text = text.replacen(&line, &short, 1);
            } else {
                listed.insert(line, &f.rule_id);
            }
        }
        o.push_str(&text);
    }
    md_questions(&mut o, r, questions::LISTED_SHORT, true);
    md_contradictions(&mut o, r);
    md_restarts(&mut o, r, LLM_RESTARTS, LLM_UPDATES);
    md_chains(&mut o, r, chains::LISTED_SHORT);
    md_failed_flows(&mut o, r);
    md_attempts(&mut o, r);
    md_state(&mut o, r);
    let (rows, _) = llm_windows(r, usize::MAX);
    let (tail, _) = llm_tail(r, usize::MAX);
    if o.len() + rows.len() + tail.len() <= LIMIT {
        return o + &rows + &tail;
    }
    let (tail, gaps) = llm_tail(r, LIMIT / 2);
    let mut room = LIMIT.saturating_sub(tail.len() + LLM_NOTES);
    let mut cut = Vec::new();
    if o.len() > room {
        while !o.is_char_boundary(room) {
            room -= 1;
        }
        // whole lines: a placeholder or a table row is not cut in two
        o.truncate(o[..room].rfind('\n').map_or(0, |n| n + 1));
        if o.lines().filter(|l| l.starts_with("```")).count() % 2 == 1 {
            o.push_str("```\n");
        }
        o.push_str("\n[cut at the size limit of the LLM export]\n\n");
        cut.push("the end of the sections before the completeness".to_string());
    }
    let (rows, left) = llm_windows(r, room.saturating_sub(o.len()));
    if left > 0 {
        cut.push(format!("{left} rows of the timelines around the blockers"));
    }
    if gaps > 0 {
        cut.push(format!("{gaps} gaps"));
    }
    // whoever reads the head must know what is missing
    let note = format!(
        "- Cut at the size limit: {} not shown. The Markdown report has all sections and gaps, the rows are in the logs of the package.\n- Result: ",
        cut.join(", ")
    );
    o.replacen("- Result: ", &note, 1) + &rows + &tail
}

/// Advice the handoff has written out already. Its room is limited, and findings with
/// the same cause have the same steps and answers.
#[derive(Default)]
struct Advised {
    /// All rows of a finding, and the rule of the first one with them.
    all: std::collections::HashMap<String, String>,
    /// What the package answers, which findings with other steps share.
    answers: std::collections::HashMap<String, String>,
}

impl Advised {
    /// `text`: the finding in Markdown. Only what is longer than the reference to it is
    /// replaced, and every step a finding does not share stays with its words.
    fn shorten(&mut self, text: &mut String, f: &Finding) {
        const ANSWER: &str = crate::advice::ANSWERED;
        let line = |x: &crate::evidence::Row| format!("- **{}:** {}\n", x.label, md_text(&x.text));
        let mut again = |known: &mut std::collections::HashMap<String, String>,
                         label: &str,
                         old: String| {
            if old.is_empty() {
                return false;
            }
            let Some(rule) = known.get(&old) else {
                known.insert(old, f.rule_id.clone());
                return false;
            };
            let new = format!("- **{label}:** the same as at the first finding of rule `{rule}`\n");
            let shorter = new.len() < old.len() && text.contains(&old);
            if shorter {
                *text = text.replacen(&old, &new, 1);
            }
            shorter
        };
        let rows = &f.advice.rows;
        if again(&mut self.all, "Advice", rows.iter().map(line).collect()) {
            return;
        }
        let answers = rows.iter().filter(|x| x.label == ANSWER);
        again(&mut self.answers, ANSWER, answers.map(line).collect());
    }
}

/// Room for the notes on what the size limit cut off.
const LLM_NOTES: usize = 1_000;

/// The timelines around the blockers in at most `room` bytes (apart from the title
/// and the last note), and how many of their rows are missing for it. The first
/// blockers come first.
fn llm_windows(r: &Report, room: usize) -> (String, usize) {
    let mut o = String::new();
    if r.windows.is_empty() {
        return (o, 0);
    }
    let _ = writeln!(
        o,
        "## Timeline around each blocker (±15 min, all sources, {})\n",
        if r.summary.local_time {
            "local time"
        } else {
            "UTC"
        }
    );
    let mut left = 0;
    for (i, w) in r.windows.iter().enumerate() {
        let head = format!(
            "### {}\n\n{} to {}\n\n```text\n",
            md_text(&w.title),
            w.from,
            w.to
        );
        // with the end of the block and the count of the rows
        let mut used = o.len() + head.len() + 80;
        let fits = |row: &&String| {
            used = used.saturating_add(row.len() + 1);
            used <= room
        };
        let shown = w.rows.iter().take_while(fits).count();
        if shown == 0 && !w.rows.is_empty() {
            let rest = &r.windows[i..];
            let rows: usize = rest.iter().map(|w| w.rows.len()).sum();
            let _ = writeln!(
                o,
                "({} more timelines with {rows} rows not shown: size limit)\n",
                rest.len()
            );
            return (o, left + rows);
        }
        o.push_str(&head);
        for row in &w.rows[..shown] {
            let _ = writeln!(o, "{row}");
        }
        let _ = writeln!(o, "```");
        let cut = w.rows.len() - shown;
        left += cut;
        if w.omitted + cut > 0 {
            let _ = writeln!(
                o,
                "\n({} more rows in this window not shown)",
                w.omitted + cut
            );
        }
        let _ = writeln!(o);
    }
    (o, left)
}

/// Completeness and gaps, and how many gaps are only counted: a package with
/// very many of them must leave room for the findings.
fn llm_tail(r: &Report, room: usize) -> (String, usize) {
    let mut o = String::new();
    md_areas(&mut o, r);
    if r.gaps.is_empty() {
        return (o, 0);
    }
    let _ = writeln!(o, "## Gaps (what norn-trace could not read)\n");
    let mut listed = 0;
    'all: for (kind, list) in gaps_by_kind(&r.gaps) {
        let mut label = format!("{}:\n", kind.label());
        for g in list {
            let line = format!("{label}- {}: {}\n", md_text(&g.what), md_text(&g.why));
            if o.len() + line.len() > room {
                break 'all;
            }
            o.push_str(&line);
            label.clear();
            listed += 1;
        }
    }
    let rest = r.gaps.len() - listed;
    if rest > 0 {
        let _ = writeln!(
            o,
            "- … {rest} more, all of them are in the Markdown report."
        );
    }
    (o, rest)
}

fn app_status(a: &crate::state::AppState) -> String {
    match (a.status, a.status_text.is_empty()) {
        (Some(v), false) => format!("{v} {}", a.status_text),
        (Some(v), true) => v.to_string(),
        _ => String::new(),
    }
}

fn app_error(a: &crate::state::AppState) -> String {
    match a.last_error {
        Some(0) => "0".to_string(),
        Some(e) => format!("0x{e:08X} {}", a.last_error_text),
        None => String::new(),
    }
}

/// Stored deployment states with an error, one row per user, revision and app.
fn html_apps(o: &mut String, r: &Report) {
    let bad: Vec<_> = r.apps.iter().filter(|a| a.failed()).collect();
    if bad.is_empty() {
        return;
    }
    let _ = write!(
        o,
        "<h2>Stored app errors ({})</h2><p class=\"muted\">Last results in the registry of the package, one row per user and revision. They carry no time; the last column is what the app log shows.</p><table><tr><th>App</th><th>For</th><th>Revision</th><th>State</th><th>Last error</th><th>App log</th></tr>",
        bad.len()
    );
    for a in bad {
        let _ = write!(
            o,
            "<tr><td>{}<div class=\"muted mono\">{}</div></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(if a.name.is_empty() { "(name not in the logs)" } else { &a.name }),
            esc(&a.id),
            esc(&app_for(a)),
            esc(&a.version),
            esc(&app_status(a)),
            esc(&app_error(a)),
            esc(&if a.log_state.is_empty() { "–".to_string() } else { app_log(a) })
        );
    }
    let _ = write!(o, "</table>");
}

fn md_evidence(o: &mut String, f: &Finding) {
    let _ = writeln!(o, "\nEvidence:\n```");
    for e in &f.evidence {
        let first = crate::model::cut(crate::model::first_line(&e.text), 300);
        let _ = writeln!(
            o,
            "{} [{}] {}",
            e.time.as_deref().unwrap_or(""),
            evidence_loc(&e.source),
            first
        );
    }
    let _ = writeln!(o, "```");
}

/// A finding of the background in one line.
fn md_short(o: &mut String, r: &Report, f: &Finding) {
    let _ = writeln!(
        o,
        "- **{}**{} ({}×): {} {}",
        md_text(&f.title),
        f.subject
            .as_ref()
            .map(|x| format!(" – {}", md_text(x)))
            .unwrap_or_default(),
        f.count,
        md_text(&f.assessment),
        md_text(&action_text(f))
    );
    md_components(o, f, "  ");
    for x in parts(r, f) {
        let _ = writeln!(
            o,
            "  - {}: {} (`{}`, {}×)",
            parts_title(f),
            md_text(&x.title),
            x.rule_id,
            x.count
        );
    }
}

/// A finding that belongs to the one above it: what it says, without the links.
fn md_part(o: &mut String, main: &Finding, f: &Finding) {
    let _ = writeln!(
        o,
        "\n**{}: {}** · {} · {} · Rule `{}` · {}× · {} to {}\n",
        parts_title(main),
        md_text(&f.title),
        f.severity.as_str(),
        f.standing.as_str(),
        f.rule_id,
        f.count,
        f.first.as_deref().unwrap_or("?"),
        f.last.as_deref().unwrap_or("?")
    );
    if !f.assessment.is_empty() {
        let _ = writeln!(o, "{}\n", md_text(&f.assessment));
    }
    let _ = writeln!(o, "- {}", md_text(&action_text(f)));
    for c in &f.codes {
        let _ = writeln!(
            o,
            "- Code {} ({}) {}: {}",
            c.hex,
            c.dec,
            md_text(&c.name),
            md_text(&c.text)
        );
    }
    for x in crate::evidence::cause_rows(f) {
        let _ = writeln!(o, "- {}: {}", x.label, md_text(&x.text));
    }
    for x in &f.advice.rows {
        let _ = writeln!(o, "- {}: {}", x.label, md_text(&x.text));
    }
    if !f.evidence.is_empty() {
        md_evidence(o, f);
    }
}

fn md_finding(o: &mut String, r: &Report, f: &Finding) {
    let _ = writeln!(
        o,
        "### {}{}\n",
        md_text(&f.title),
        f.subject
            .as_ref()
            .map(|x| format!(" – {}", md_text(x)))
            .unwrap_or_default()
    );
    if !f.assessment.is_empty() {
        let _ = writeln!(o, "{}\n", md_text(&f.assessment));
    }
    if !f.components.is_empty() {
        md_components(o, f, "");
        let _ = writeln!(o);
    }
    let _ = writeln!(
        o,
        "- **{}**\n- **{}** · {} · Rule `{}` · {}× · {} to {}{}",
        md_text(&action_text(f)),
        f.severity.as_str(),
        f.standing.as_str(),
        f.rule_id,
        f.count,
        f.first.as_deref().unwrap_or("?"),
        f.last.as_deref().unwrap_or("?"),
        f.last_success
            .as_ref()
            .map(|t| format!(" · last success {t}"))
            .unwrap_or_default()
    );
    if !f.sources.is_empty() {
        let path = match f.sources.as_slice() {
            [only] => format!(" (`{}`)", md_code(&only.path)),
            _ => String::new(),
        };
        let _ = writeln!(
            o,
            "- **{}:** {}{path}",
            if f.sources.len() == 1 {
                "Source"
            } else {
                "Sources"
            },
            md_text(&crate::report::source_line(f))
        );
    }
    for c in &f.codes {
        let _ = writeln!(
            o,
            "- Code {} ({}) {}: {} – Source: {}",
            c.hex,
            c.dec,
            md_text(&c.name),
            md_text(&c.text),
            c.source_url
        );
    }
    for x in crate::evidence::cause_rows(f) {
        let _ = writeln!(o, "- **{}:** {}", x.label, md_text(&x.text));
    }
    let _ = writeln!(
        o,
        "- **Evidence:** {}. {}",
        f.confidence.as_str(),
        md_text(&f.confidence_reason)
    );
    if !f.gaps.is_empty() {
        let _ = writeln!(o, "- **Gaps:** {}", md_text(&f.gaps.join("; ")));
    }
    for x in &f.advice.rows {
        let _ = writeln!(o, "- **{}:** {}", x.label, md_text(&x.text));
    }
    if !f.evidence.is_empty() {
        md_evidence(o, f);
    }
    for x in parts(r, f) {
        md_part(o, f, x);
    }
    if !f.refs.is_empty() {
        let _ = writeln!(o, "\nReferences: {}", f.refs.join(", "));
    }
    let _ = writeln!(o);
}

/// Location of one evidence line: "IntuneManagementExtension.log:12",
/// "Event log: Application #4711", "trace.etl · Provider #170".
pub fn evidence_loc(s: &SourceRef) -> String {
    match (s.unit.as_str(), s.lines.first()) {
        (_, None) => s.label.clone(),
        ("line", Some(l)) => format!("{}:{l}", s.label),
        (_, Some(l)) => format!("{} #{l}", s.label),
    }
}

/// Source badge for HTML: short label, full path and numbers in the tooltip.
fn html_badge(s: &SourceRef, loc: bool) -> String {
    let mut tip = s.path.clone();
    if let Some(c) = &s.channel {
        tip.push_str(&format!("\nChannel: {c}"));
    }
    if let Some(p) = &s.provider {
        tip.push_str(&format!("\nProvider: {p}"));
    }
    if !s.lines.is_empty() {
        let l: Vec<String> = s.lines.iter().map(|x| x.to_string()).collect();
        tip.push_str(&format!("\n{}: {}", s.unit, l.join(", ")));
    }
    if s.count > 1 {
        tip.push_str(&format!("\n{} hits", s.count));
    }
    let text = if loc {
        evidence_loc(s)
    } else if s.count > 1 {
        format!("{} ×{}", s.label, s.count)
    } else {
        s.label.clone()
    };
    format!(
        "<span class=\"src {}\" title=\"{}\">{}</span>",
        esc(&s.kind),
        esc(&tip),
        esc(&text)
    )
}

/// " · on <device>" behind what a device has; "" with one device in the input.
pub fn on_device(name: &str) -> String {
    match name {
        "" => String::new(),
        name => format!(" · on {name}"),
    }
}

/// The account a flow ran with ("" if nothing ran).
pub fn flow_context(f: &Flow) -> String {
    f.execution.as_ref().map(|x| x.label()).unwrap_or_default()
}

/// Attempts of one app a Markdown report lists; the others are counted.
const MAX_ATTEMPTS: usize = 10;

/// One attempt in words, without its stages.
pub fn attempt_text(f: &Flow, i: usize) -> String {
    let a = &f.attempts[i];
    let mut o = format!(
        "Attempt {} of {}: {}",
        i + 1,
        f.attempts.len(),
        a.state.as_str()
    );
    if !a.missing.is_empty() {
        let _ = write!(o, ", not in the logs: {}", a.missing);
    }
    if !a.revision.is_empty() {
        let _ = write!(o, " · revision {}", a.revision);
    }
    if !a.session.is_empty() {
        let _ = write!(o, " · for {}", a.session);
    }
    if let Some(x) = &a.execution {
        let _ = write!(o, " · context {}", x.label());
    }
    if let Some(s) = &a.stored {
        let state = s.state.map_or("?".to_string(), |v| v.to_string());
        let _ = write!(o, " · registry: state {state}");
        if let Some(e) = s.error {
            let _ = write!(o, ", error 0x{e:08X}");
        }
    }
    o
}

/// The users the outcome of the app does not hold for, one text each.
fn still_failed_texts(f: &Flow) -> Vec<String> {
    let text = |x: &crate::users::StillFailed| {
        let at = x.last_failed.as_deref().unwrap_or("no time");
        format!("Not over for {}: {} ({at})", x.session, x.outcome)
    };
    f.still_failed.iter().map(text).collect()
}

/// The other apps the policy names, one text each.
pub fn relation_texts(f: &Flow) -> Vec<String> {
    f.relations
        .iter()
        .map(|x| {
            let name = x.name.as_deref().unwrap_or(&x.app);
            format!("{}: {name} ({})", x.kind, x.rule)
        })
        .collect()
}

/// Every app with an attempt, a relation or a dependency in its way.
fn md_attempts(o: &mut String, r: &Report) {
    let apps: Vec<&Flow> = r
        .flows
        .iter()
        .filter(|f| !f.attempts.is_empty() || !f.relations.is_empty())
        .collect();
    if apps.is_empty() {
        return;
    }
    let _ = writeln!(
        o,
        "## App attempts\n\nEvery attempt to install or uninstall an app, oldest first. `unknown` means that a stage is not in the logs; it does not mean failed.\n"
    );
    for f in apps {
        let _ = writeln!(
            o,
            "- **{}** `{}`{}: {}",
            md_text(&f.title()),
            f.id,
            md_text(&on_device(&f.device_name)),
            md_text(&f.outcome)
        );
        for x in still_failed_texts(f).into_iter().chain(relation_texts(f)) {
            let _ = writeln!(o, "  - {}", md_text(&x));
        }
        if let Some(d) = f.history.iter().find(|s| s.name == "Dependency") {
            let at = d.time.as_deref().unwrap_or("no time");
            let _ = writeln!(o, "  - {} ({at})", md_text(&d.state));
        }
        let skip = f.attempts.len().saturating_sub(MAX_ATTEMPTS);
        if skip > 0 {
            let _ = writeln!(o, "  - … {skip} earlier attempts not listed");
        }
        for (i, a) in f.attempts.iter().enumerate().skip(skip) {
            let stages: Vec<String> = a
                .stages
                .iter()
                .map(|g| format!("{}: {}", g.name, md_text(&g.state)))
                .collect();
            let at = a.stages.first().and_then(|g| g.time.as_deref());
            let _ = writeln!(
                o,
                "  - {} ({}): {}",
                md_text(&attempt_text(f, i)),
                at.unwrap_or("no time"),
                stages.join(" → ")
            );
        }
    }
    let _ = writeln!(o);
}

/// Who a stored state is for: the user, and the device where there are several.
fn app_for(a: &crate::state::AppState) -> String {
    let text = a.context.clone() + &on_device(&a.device_name);
    text.trim_start_matches(" · ").into()
}

/// The stored state names the attempt it reports.
fn app_log(a: &crate::state::AppState) -> String {
    match a.attempt.is_empty() {
        true => a.log_state.clone(),
        false => format!("{}, reports attempt {}", a.log_state, a.attempt),
    }
}

fn html_stages(stages: &[crate::model::Stage]) -> String {
    let mut o = String::new();
    for g in stages {
        let _ = write!(
            o,
            "<span title=\"{}\"><i>{}</i> {}</span>",
            esc(g.time.as_deref().unwrap_or("no time")),
            esc(&g.name),
            esc(&g.state)
        );
    }
    match o.is_empty() {
        true => o,
        false => format!("<div class=\"stages\">{o}</div>"),
    }
}

/// What the package has for each area of the analysis.
fn md_areas(o: &mut String, r: &Report) {
    if r.areas.is_empty() {
        return;
    }
    let _ = writeln!(o, "## Completeness of the package\n");
    let _ = writeln!(o, "{}\n", crate::areas::MEANING);
    let _ = writeln!(o, "| Area | Sources | Details |\n|---|---|---|");
    for a in &r.areas {
        let why = md_text(&a.details());
        let _ = writeln!(o, "| {} | {} | {why} |", a.title, a.level.as_str());
    }
    let _ = writeln!(o);
}

/// The gaps of each kind, in the order of the report.
pub fn gaps_by_kind(gaps: &[Gap]) -> Vec<(GapKind, Vec<&Gap>)> {
    let mut out: Vec<(GapKind, Vec<&Gap>)> = Vec::new();
    for g in gaps {
        match out.iter_mut().find(|(k, _)| *k == g.kind) {
            Some((_, list)) => list.push(g),
            None => out.push((g.kind, vec![g])),
        }
    }
    out.sort_by_key(|(k, _)| *k);
    out
}

pub fn flow_failed(o: &str) -> bool {
    crate::flows::failed_outcome(o)
}

const CSS: &str = r#"
:root{--bg:#fbfaf7;--fg:#1d1f24;--mut:#5b6270;--card:#fff;--line:#e3e1dc;--blk:#b3261e;--wrn:#a15c00;--ctx:#2d5fa6;--noi:#7a7f87;--ok:#1f7a3a;--code:#f2f0ea}
@media (prefers-color-scheme:dark){:root{--bg:#15171b;--fg:#e6e6e3;--mut:#9aa1ad;--card:#1d2026;--line:#2e323a;--blk:#ff6b5f;--wrn:#f0a63b;--ctx:#79a8ff;--noi:#8d929a;--ok:#5fd08a;--code:#23262d}}
html[data-theme=light]{--bg:#fbfaf7;--fg:#1d1f24;--mut:#5b6270;--card:#fff;--line:#e3e1dc;--code:#f2f0ea;--blk:#b3261e;--wrn:#a15c00;--ctx:#2d5fa6;--ok:#1f7a3a}
html[data-theme=dark]{--bg:#15171b;--fg:#e6e6e3;--mut:#9aa1ad;--card:#1d2026;--line:#2e323a;--code:#23262d;--blk:#ff6b5f;--wrn:#f0a63b;--ctx:#79a8ff;--ok:#5fd08a}
.ph{display:inline-block;padding:0 5px;margin:0 1px;border-radius:8px;background:var(--code);border:1px solid var(--line);color:var(--mut);font-size:.82em;line-height:1.3;font-style:normal;white-space:nowrap}span.ph>i{font-size:0;font-style:normal}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
header{padding:18px 28px;border-bottom:1px solid var(--line);display:flex;gap:16px;align-items:center;flex-wrap:wrap}
header h1{font-size:18px;margin:0}header .meta{color:var(--mut);font-size:12px}
main{padding:20px 28px;max-width:1400px}
.coords{display:flex;flex-wrap:wrap;gap:4px 16px;margin:0 0 12px;font-size:12.5px}.coords i{color:var(--mut);font-style:normal}.coords code{background:var(--code);padding:0 4px;border-radius:3px}
h2{font-size:16px;margin:28px 0 10px;border-bottom:1px solid var(--line);padding-bottom:4px}
.verdict{font-size:16px;font-weight:600;padding:14px 16px;border-radius:8px;background:var(--card);border:1px solid var(--line)}
.verdict.b{border-left:6px solid var(--blk)}.verdict.w{border-left:6px solid var(--wrn)}.verdict.o{border-left:6px solid var(--ok)}.verdict.n{border:2px solid var(--blk)}
.overview{display:flex;flex-wrap:wrap;gap:4px 18px;margin:10px 0 0}.overview b{font-size:16px}.todo{margin:4px 0 8px}ul.groups{margin:4px 0;padding-left:18px;overflow-wrap:anywhere}
.kpis{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0}.kpi{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 12px;min-width:110px}
.kpi b{display:block;font-size:20px}.kpi span{color:var(--mut);font-size:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:10px 0}
.say{margin:4px 0 8px;font-weight:600}td.mono,.src{overflow-wrap:anywhere}.say.ok{color:var(--ok)}.srcl summary{overflow-wrap:anywhere;color:var(--mut);font-size:12.5px}.srcl .srcs{margin-top:6px}
.perday{margin:6px 0;overflow-x:auto}.perday svg{display:block}.days .hit{fill:var(--blk)}.days .none{fill:var(--mut)}.days .nolog{stroke:var(--mut);stroke-width:1;opacity:.6}
.fgrp{margin:12px 0}.fgrp>summary{cursor:pointer;font-weight:600}
.stages{display:flex;flex-wrap:wrap;gap:4px 14px;font-size:12.5px;margin-top:4px}.stages i{color:var(--mut);font-style:normal}
.card.blocker{border-left:5px solid var(--blk)}.card.warning{border-left:5px solid var(--wrn)}.card.context{border-left:5px solid var(--ctx)}.card.noise{border-left:5px solid var(--noi);opacity:.85}
.card{overflow-wrap:anywhere}.card h3{margin:0 0 6px;font-size:15px}.sev{font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 6px;border-radius:4px;margin-right:6px;color:#fff}
.sev.blocker{background:var(--blk)}.sev.warning{background:var(--wrn)}.sev.context{background:var(--ctx)}.sev.noise{background:var(--noi)}.sev.error{background:var(--blk)}.sev.step{background:var(--mut)}
.muted{color:var(--mut);font-size:12px}pre{background:var(--code);padding:8px 10px;border-radius:6px;overflow:auto;font:12px/1.4 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-word;margin:6px 0}
.scroll{overflow-x:auto}.rem .scroll table{width:auto}.rem .scroll td:first-child{white-space:nowrap}.rem tr.head>td{border-bottom:0;padding-bottom:0}.rem tr.more>td{padding-top:0}@media(max-width:760px){.rem>tbody>tr:first-child{display:none}.rem,.rem>tbody,.rem>tbody>tr,.rem>tbody>tr>td{display:block}.rem>tbody>tr.head>td{padding:1px 0}.rem>tbody>tr.head>td[data-l]:before{content:attr(data-l) ": ";color:var(--mut)}.rem>tbody>tr.more>td{padding:0 0 10px}}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;border-bottom:1px solid var(--line);padding:5px 6px;vertical-align:top}th{color:var(--mut);font-weight:600}
td.mono,span.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.bad{color:var(--blk);font-weight:600}.good{color:var(--ok)}
.filters{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:8px 0}.filters input[type=search]{padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);min-width:260px}
details>summary{cursor:pointer;color:var(--ctx)}button{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:4px 10px;cursor:pointer}
a{color:var(--ctx)}.code{font-family:ui-monospace,Consolas,monospace}
.srcs{display:flex;flex-wrap:wrap;gap:4px;margin:0 0 4px}.src{display:inline-block;max-width:46em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;font:11.5px/1.5 ui-monospace,Consolas,monospace;padding:0 6px;border-radius:4px;border:1px solid var(--line);background:var(--code);color:var(--fg);cursor:help}
.chain{background:var(--card);border:1px solid var(--line);border-left:5px double var(--ctx);border-radius:8px;padding:8px 12px;margin:8px 0;overflow-wrap:anywhere}.chain a{display:inline-block;margin-right:8px}.chain:target,tr:target{outline:2px solid var(--ctx);outline-offset:-2px}
tr.ch>td:first-child{border-left:5px double var(--ctx)}.chn{display:block;width:0;min-width:100%;font-size:11px;line-height:1.2}
tr.old td{color:var(--mut)}td.nw{white-space:nowrap}
@media (max-width:700px){main{padding:14px}table:not(.stack){display:block;overflow-x:auto}table.stack td:empty{display:none!important}table.stack tr:first-child{display:none}table.stack tr{display:block;border-bottom:1px solid var(--line);padding:6px 0}table.stack td{display:flex;gap:8px;border:0;padding:1px 0;overflow-wrap:anywhere}table.stack td::before{content:attr(data-l);flex:0 0 92px;color:var(--mut);font:12px/1.6 system-ui,sans-serif}}
.src.evtx{border-color:var(--ctx)}.src.etl{border-color:var(--wrn)}@media(max-width:700px){.src{white-space:normal}}
"#;

const JS: &str = r#"
(function(){
 var root=document.documentElement;
 document.getElementById('theme').onclick=function(){var t=root.getAttribute('data-theme');root.setAttribute('data-theme',t==='dark'?'light':(t==='light'?'':'dark'));};
 function apply(){
  var on={};document.querySelectorAll('input.sevf').forEach(function(c){on[c.value]=c.checked;});
  var q=(document.getElementById('q').value||'').toLowerCase();
  document.querySelectorAll('[data-sev]').forEach(function(el){
   var s=el.getAttribute('data-sev');var vis=on[s]!==false;
   if(vis&&q&&el.tagName==='TR'){vis=el.textContent.toLowerCase().indexOf(q)>=0;}
   el.style.display=vis?'':'none';});
 }
 document.querySelectorAll('input.sevf').forEach(function(c){c.onchange=apply;});
 document.getElementById('q').oninput=apply;apply();
 // a link to a row the filter hides, or to a chain that is folded, shows it
 document.addEventListener('click',function(e){
  var a=e.target.closest&&e.target.closest('a[href]');var to=a&&a.hash&&document.getElementById(a.hash.slice(1));if(!to)return;
  to.style.display='';for(var d=to.parentElement;d;d=d.parentElement){if(d.tagName==='DETAILS')d.open=true;}
 });
})();
"#;

pub fn html(r: &Report) -> String {
    let s = &r.summary;
    let mut o = String::with_capacity(256 * 1024);
    let cls = if !s.analysed {
        "n"
    } else if s.blockers > 0 {
        "b"
    } else if s.warnings > 0
        || s.incomplete_files > 0
        || !s.not_analysed.is_empty()
        || s.failed_without_finding > 0
        || (s.overview.iter()).any(|c| matches!(c.group, Group::ActionRequired | Group::CheckFirst))
    {
        "w"
    } else {
        "o"
    };
    let _ = write!(
        o,
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>norn-trace report</title><style>{CSS}</style></head><body>"
    );
    let _ = write!(
        o,
        "<header><h1>norn-trace report</h1><span class=\"meta\">Version {} · generated {} · {} · {} entries from {} files in {} ms</span><button id=\"theme\" title=\"Light/dark\">◐</button></header><main>",
        esc(&r.version),
        esc(&r.generated_utc),
        if r.masked { "masked" } else { "<b class=\"bad\">UNMASKED</b>" },
        s.events,
        s.files,
        s.duration_ms
    );
    if !r.coords.is_empty() {
        let _ = write!(o, "<div class=\"coords\">");
        for c in &r.coords {
            let _ = write!(
                o,
                "<span title=\"{}\"><i>{}</i> <code>{}</code></span>",
                esc(&c.source),
                esc(&c.label),
                esc(&c.value)
            );
        }
        let _ = write!(o, "</div>");
    }
    let _ = write!(o, "<div class=\"verdict {cls}\">{}</div>", esc(&s.verdict));
    if !s.overview.is_empty() {
        let one = |c: &Counted| {
            let (n, g) = (c.count, c.group);
            format!(
                "<span title=\"{}\"><b>{n}</b> {}</span>",
                g.note(),
                g.as_str()
            )
        };
        let list: Vec<String> = s.overview.iter().map(one).collect();
        let _ = write!(o, "<div class=\"overview\">{}</div>", list.join(""));
    }
    let failed_old = match s.flows_failed_historical {
        0 => String::new(),
        n => format!("<br>{n} of them historical"),
    };
    let _ = write!(
        o,
        "<div class=\"kpis\"><div class=\"kpi\"><b class=\"bad\">{}</b><span>Active blockers<br>{} in all</span></div><div class=\"kpi\"><b>{}</b><span>Active warnings<br>{} in all</span></div><div class=\"kpi\"><b>{}</b><span>Context</span></div><div class=\"kpi\"><b>{}</b><span>Noise</span></div><div class=\"kpi\"><b>{} / {}</b><span>Flows failed / total{}</span></div><div class=\"kpi\"><b>{}</b><span>Gaps</span></div></div>{}",
        s.active_blockers, s.blockers, s.active_warnings, s.warnings, s.context, s.noise, s.flows_failed, s.flows, failed_old, r.gaps.len(),
        match counted(s).as_str() {
            "" => String::new(),
            text => format!("<p class=\"muted\">Findings: {text}.</p>"),
        }
    );
    let _ = write!(
        o,
        "<p class=\"muted\">Period {} to {}. {}</p>",
        esc(s.first.as_deref().unwrap_or("?")),
        esc(s.last.as_deref().unwrap_or("?")),
        esc(&s.time_note)
    );
    if !s.coverage.is_empty() {
        let _ = write!(
            o,
            "<p class=\"muted\">Not covered completely: {}</p>",
            esc(&s.coverage)
        );
    }
    let _ = write!(o, "<div class=\"filters\"><b>Filter:</b>");
    for (v, l) in [
        ("blocker", "Blocker"),
        ("warning", "Warning"),
        ("context", "Context"),
        ("noise", "Noise"),
        ("error", "Error line"),
        ("step", "Flow step"),
    ] {
        let checked = if v == "noise" { "" } else { " checked" };
        let _ = write!(
            o,
            "<label><input type=\"checkbox\" class=\"sevf\" value=\"{v}\"{checked}> {l}</label>"
        );
    }
    let _ = write!(
        o,
        "<input id=\"q\" type=\"search\" placeholder=\"Search timeline …\"></div>"
    );

    let _ = write!(o, "<h2>Findings</h2>");
    if !s.analysed {
        let _ = write!(o, "<p>None, because nothing could be analysed.</p>");
    } else if r.findings.is_empty() {
        let _ = write!(o, "<p>No rule matched.</p>");
    }
    // what needs action or a look stands open; the rest is folded
    for group in Group::ALL.into_iter().chain([Group::Noise]) {
        let list = group_of(r, group);
        if list.is_empty() {
            continue;
        }
        let open = match group {
            Group::ActionRequired | Group::CheckFirst => " open",
            _ => "",
        };
        let _ = write!(
            o,
            "<details class=\"fgrp\"{open}><summary>{} ({}) <span class=\"muted\">{}</span></summary>",
            group.title(),
            list.len(),
            group.note()
        );
        for f in list {
            html_finding(&mut o, r, f);
        }
        let _ = write!(o, "</details>");
    }

    html_questions(&mut o, r);
    html_contradictions(&mut o, r);
    html_restarts(&mut o, r);
    html_key_events(&mut o, r);
    html_investigate(&mut o, r);

    if !r.clusters.is_empty() {
        let _ = write!(o, "<h2>Repeated error lines</h2><table><tr><th>Count</th><th>Pattern</th><th>Source</th><th>Period</th><th>Code</th></tr>");
        for c in &r.clusters {
            let code = c
                .codes
                .iter()
                .map(|x| {
                    format!(
                        "<span class=\"code\" title=\"{}\">{}</span>",
                        esc(&format!("{} {}", x.name, x.text)),
                        esc(&x.hex)
                    )
                })
                .collect::<Vec<_>>()
                .join(" ");
            let _ = write!(
                o,
                "<tr><td><b>{}</b></td><td class=\"mono\">{}</td><td>{}</td><td class=\"muted\">{} – {}</td><td>{}</td></tr>",
                c.count,
                esc(&c.pattern),
                html_badge(&c.example.source, false),
                esc(c.first.as_deref().unwrap_or("")),
                esc(c.last.as_deref().unwrap_or("")),
                code
            );
        }
        let _ = write!(o, "</table>");
    }

    html_remediations(&mut o, r);
    html_pmpc(&mut o, r);
    html_apps(&mut o, r);
    let _ = write!(o, "<h2>Flows ({})</h2>", r.flows.len());
    let _ = write!(o, "<table><tr><th>Kind</th><th>App / script</th><th>Context</th><th>Outcome</th><th>Exit</th><th>Steps</th></tr>");
    for f in &r.flows {
        let bad = flow_failed(&f.outcome);
        let standing = f.standing.map_or(String::new(), |x| {
            format!(
                "<div class=\"muted\">{} · last failed: {}</div>",
                x.as_str(),
                esc(f.last_failed.as_deref().unwrap_or("no time"))
            )
        });
        let mut steps = String::new();
        for st in &f.steps {
            let _ = write!(
                steps,
                "<tr><td class=\"muted\">{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                esc(st.time.as_deref().unwrap_or("")),
                esc(&st.kind),
                esc(&st.status),
                esc(&st.detail)
            );
        }
        let mut past = String::new();
        for x in still_failed_texts(f).into_iter().chain(relation_texts(f)) {
            let _ = write!(past, "<div class=\"muted\">{}</div>", esc(&x));
        }
        // the last attempt is open, the ones before it are folded
        if let Some(last) = f.attempts.len().checked_sub(1) {
            if last > 0 {
                let s = if last == 1 { "" } else { "s" };
                let _ = write!(
                    past,
                    "<details><summary>{last} earlier attempt{s}</summary>"
                );
                for (i, a) in f.attempts[..last].iter().enumerate() {
                    let _ = write!(
                        past,
                        "<div class=\"muted\">{}</div>{}",
                        esc(&attempt_text(f, i)),
                        html_stages(&a.stages)
                    );
                }
                let _ = write!(past, "</details>");
            }
            let _ = write!(
                past,
                "<div class=\"muted\">{}</div>",
                esc(&attempt_text(f, last))
            );
        }
        past += &html_stages(&f.history);
        if !f.earlier.is_empty() {
            let _ = write!(
                past,
                "<div class=\"muted\">Earlier, resolved since: {}</div>",
                esc(&f.earlier)
            );
        }
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}<div class=\"muted mono\">{}</div>{past}</td><td>{}</td><td><span class=\"{}\">{}</span>{standing}</td><td class=\"mono\">{}</td><td><details><summary>{} steps</summary><table>{}</table></details></td></tr>",
            esc(&f.kind),
            esc(&f.title()),
            esc(&(f.id.clone() + &on_device(&f.device_name))),
            flow_context(f),
            match f.standing {
                Some(Standing::Historical) => "muted",
                _ if bad => "bad",
                _ => "",
            },
            esc(&f.outcome),
            f.last_exit_code.map(|c| c.to_string()).unwrap_or_default(),
            f.steps.len(),
            steps
        );
    }
    let _ = write!(o, "</table>");

    if !r.areas.is_empty() {
        let _ = write!(o, "<h2>Completeness of the package</h2><p class=\"muted\">{}</p><table><tr><th>Area</th><th>Sources</th><th>Details</th></tr>", esc(crate::areas::MEANING));
        for a in &r.areas {
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td class=\"muted\">{}</td></tr>",
                esc(&a.title),
                a.level.as_str(),
                esc(&a.details())
            );
        }
        let _ = write!(o, "</table>");
    }
    let _ = write!(o, "<h2>Gaps ({})</h2>", r.gaps.len());
    if r.gaps.is_empty() {
        let _ = write!(o, "<p>No gaps detected.</p>");
    } else {
        let _ = write!(
            o,
            "<table><tr><th>What is missing</th><th>Reason</th><th>Impact</th></tr>"
        );
        for (kind, list) in gaps_by_kind(&r.gaps) {
            let _ = write!(o, "<tr><th colspan=\"3\">{}</th></tr>", kind.label());
            for g in list {
                let _ = write!(
                    o,
                    "<tr><td>{}</td><td>{}</td><td class=\"muted\">{}</td></tr>",
                    esc(&g.what),
                    esc(&g.why),
                    esc(&g.impact)
                );
            }
        }
        let _ = write!(o, "</table>");
    }

    if !r.device.is_empty() {
        let _ = write!(o, "<h2>Device state</h2><table>");
        for (k, v) in &r.device {
            let _ = write!(o, "<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v));
        }
        let _ = write!(o, "</table>");
    }

    html_chains(&mut o, r);
    let _ = write!(
        o,
        "<h2>Timeline{}</h2><table><tr><th>Time</th><th>Kind</th><th>Source</th><th>App / script</th><th>Text</th></tr>",
        match (r.timeline_truncated, r.chains.is_empty()) {
            (true, true) => " (truncated)",
            (true, false) => " (truncated; behind that only steps of the chains above)",
            (false, _) => "",
        }
    );
    for row in &r.timeline {
        let _ = write!(
            o,
            "<tr id=\"ev-{}\"{} data-sev=\"{}\"><td class=\"muted\">{}</td><td><span class=\"sev {}\">{}</span>{}</td><td>{}{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
            row.event,
            if row.chain.is_some() { " class=\"ch\"" } else { "" },
            esc(&row.severity),
            esc(row.time.as_deref().unwrap_or("")),
            esc(&row.severity),
            esc(&row.severity),
            row.rule.as_ref().map(|x| format!("<div class=\"muted\">{}</div>", esc(x))).unwrap_or_default(),
            esc(&row.source),
            // below the source: the kind has two lines already, so no row gets higher
            html_chain_mark(r, row),
            esc(&match (&row.subject, on_device(&row.device_name)) {
                (Some(subject), on) => format!("{subject}{on}"),
                // without a subject the device stands alone
                (None, on) => on.trim_start_matches(" · ").to_string(),
            }),
            esc(&row.text)
        );
    }
    let _ = write!(o, "</table>");

    let _ = write!(o, "<h2>Sources</h2><details><summary>{} files, {} archives</summary><table><tr><th>File</th><th>Format</th><th>Status</th><th>Entries</th><th>Note</th></tr>", r.sources.len(), r.archives.len());
    for src in &r.sources {
        let _ = write!(
            o,
            "<tr><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"muted\">{}</td></tr>",
            esc(&src.file),
            esc(&src.kind),
            esc(src.status.as_deref().unwrap_or("")),
            src.events,
            esc(&src.note)
        );
    }
    let _ = write!(o, "</table></details>");
    if !r.installed.is_empty() {
        let _ = write!(
            o,
            "<h2>Installed software (registry)</h2><details><summary>{} entries</summary><table>",
            r.installed.len()
        );
        for (n, v) in &r.installed {
            let _ = write!(
                o,
                "<tr><td>{}</td><td class=\"mono\">{}</td></tr>",
                esc(n),
                esc(v)
            );
        }
        let _ = write!(o, "</table></details>");
    }
    if r.masked && !r.masking.is_empty() {
        let _ = write!(
            o,
            "<p class=\"muted\">Masked: {}</p>",
            esc(&counts(&r.masking))
        );
    }
    if !r.secrets.is_empty() {
        let _ = write!(
            o,
            "<p class=\"muted\">Secrets removed (places in the logs and records read): {}</p>",
            esc(&counts(&r.secrets))
        );
    }
    let _ = write!(o, "</main><script>{JS}</script></body></html>");
    chip_placeholders(&o)
}

/// "3× password, 1× jwt"
fn counts(list: &[(String, usize)]) -> String {
    let one = |(k, n): &(String, usize)| format!("{n}× {k}");
    list.iter().map(one).collect::<Vec<_>>().join(", ")
}

/// Mask placeholders (`<kind-N>`, `<kind-xHHHH>`) in the text of escaped HTML
/// as small chips. Tags, attribute values, `<script>`, `<style>` and `<title>`
/// stay as they are. The brackets stay in the text (hidden), so copy and search
/// still see `<kind-N>`.
pub fn chip_placeholders(html: &str) -> String {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| {
        regex::Regex::new(r"&lt;([a-z]{2,12})-(\d{1,6}|x[0-9a-f]{4})&gt;").unwrap()
    });
    let mut out = String::with_capacity(html.len() + html.len() / 16);
    let mut rest = html;
    while !rest.is_empty() {
        // text up to the next tag
        let t = rest.find('<').unwrap_or(rest.len());
        let text = &rest[..t];
        out.push_str(&re.replace_all(text, |c: &regex::Captures| {
            format!(
                "<span class=\"ph\" title=\"masked value ({k})\"><i>&lt;</i>{k}-{n}<i>&gt;</i></span>",
                k = &c[1],
                n = &c[2]
            )
        }));
        rest = &rest[t..];
        if rest.is_empty() {
            break;
        }
        // the tag itself; raw-text elements up to their end tag
        let end = rest.find('>').map(|i| i + 1).unwrap_or(rest.len());
        let tag = &rest[..end];
        let lower = tag.to_ascii_lowercase();
        let raw = ["script", "style", "title", "textarea"]
            .into_iter()
            .find(|n| lower.starts_with(&format!("<{n}")));
        let end = match raw {
            Some(n) => {
                let close = format!("</{n}>");
                rest.to_ascii_lowercase()
                    .find(&close)
                    .map(|i| i + close.len())
                    .unwrap_or(rest.len())
            }
            None => end,
        };
        out.push_str(&rest[..end]);
        rest = &rest[end..];
    }
    out
}

fn html_remediations(o: &mut String, r: &Report) {
    if r.remediations.is_empty() {
        return;
    }
    let in_tl: std::collections::HashSet<usize> = r.timeline.iter().map(|t| t.event).collect();
    let _ = write!(
        o,
        "<h2>Remediations ({})</h2><p><b>{}</b></p><p class=\"muted\">Intune Remediations (IME HealthScripts) per policy, failing first. State, detection and remediation are those of the last run with a result; earlier runs are listed as history. The name is not stored on the device: it comes from a log line or a names file (--names), otherwise the short GUID is shown.</p><table class=\"rem\"><tr><th>State</th><th>Remediation</th><th>Version</th><th>Context</th><th>Runs</th><th>Last result</th><th>Detection</th><th>Remediation</th><th>Detection afterwards</th></tr>",
        r.remediations.len(),
        esc(&remediation_summary(&r.remediations))
    );
    for x in &r.remediations {
        let (d, m, p) = remediation_cells(x);
        let bad = crate::remediations::state_rank(&x.state) < 2;
        let mut more = String::new();
        let _ = write!(
            more,
            "<div>{}</div><div>Problem still present: <b>{}</b></div><div class=\"muted\">History: {}</div>",
            esc(&x.reason),
            problem_text(x),
            esc(&crate::remediations::history_text(x))
        );
        if let Some(l) = lookup_shown(x) {
            let _ = write!(
                more,
                "<div><b>Find this policy</b> <span class=\"muted\">in Graph Explorer, permission {}; the answer is its name</span><pre class=\"mono\">{}</pre><div class=\"muted\">{}</div>",
                esc(&l.permission),
                esc(&l.query),
                esc(&l.facts)
            );
            if let Some(t) = &l.output {
                let _ = write!(
                    more,
                    "<div class=\"muted\">First line of its detection output, not its name: <span class=\"mono\">{}</span></div>",
                    esc(t)
                );
            }
            let _ = write!(more, "</div>");
        }
        let from = x.run_list.len().saturating_sub(MAX_RUNS_SHOWN);
        if !x.run_list.is_empty() {
            let _ = write!(
                more,
                "<div><b>Runs (last {} of {})</b></div><div class=\"scroll\"><table><tr><th>Start</th><th>Duration</th><th>Context</th><th>Detection</th><th>Remediation</th><th>Detection afterwards</th><th>Result</th></tr>",
                x.run_list.len() - from,
                x.run_list.len()
            );
            for run in x.run_list[from..].iter().rev() {
                let (d, m, p) = run_cells(run);
                let _ = write!(
                    more,
                    "<tr><td class=\"muted\">{}{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"{}\">{}</td></tr>",
                    esc(run.start.as_deref().unwrap_or(&run.source)),
                    if run.cut { " (start not in the log)" } else { "" },
                    seconds(run.duration_s),
                    esc(&run.execution.label()),
                    esc(&d),
                    esc(&m),
                    esc(&p),
                    if crate::remediations::is_failed(&run.state) {
                        "bad"
                    } else {
                        ""
                    },
                    esc(&run.state)
                );
            }
            let _ = write!(more, "</table></div>");
        }
        for (k, v) in remediation_texts(x) {
            let _ = write!(
                more,
                "<div><b>{}</b><pre class=\"mono\">{}</pre></div>",
                esc(k),
                esc(v)
            );
        }
        for e in &x.errors {
            let _ = write!(more, "<div class=\"bad mono\">{}</div>", esc(e));
        }
        if let Some(sc) = &x.schedule {
            let _ = write!(more, "<div class=\"muted mono\">schedule {}</div>", esc(sc));
        }
        for (k, v) in &x.registry {
            let _ = write!(
                more,
                "<div class=\"muted mono\">{} = {}</div>",
                esc(k),
                esc(v)
            );
        }
        for sf in &x.scripts {
            let _ = write!(
                more,
                "<div><b>Script {} v{}</b> <span class=\"muted mono\">{} · {} bytes · SHA-256 {}</span><pre class=\"mono\">{}</pre></div>",
                esc(&sf.role),
                esc(sf.version.as_deref().unwrap_or("")),
                esc(&sf.path),
                sf.size,
                esc(&sf.sha256),
                esc(&sf.head.join("\n"))
            );
        }
        let shown: Vec<usize> = x
            .events
            .iter()
            .copied()
            .filter(|i| in_tl.contains(i))
            .collect();
        let links: Vec<String> = shown[shown.len().saturating_sub(12)..]
            .iter()
            .map(|i| format!("<a href=\"#ev-{i}\">#{i}</a>"))
            .collect();
        if !links.is_empty() {
            let _ = write!(
                more,
                "<div class=\"muted\">Timeline ({} lines, last {}): {}</div>",
                x.events.len(),
                links.len(),
                links.join(" ")
            );
        }
        let _ = write!(
            o,
            "<tr class=\"head\"><td class=\"{}\">{}<div class=\"muted\">problem present: {}</div></td><td>{}<div class=\"muted mono\">{}</div></td><td data-l=\"Version\">{}</td><td data-l=\"Context\">{}</td><td data-l=\"Runs\">{}</td><td class=\"muted\" data-l=\"Last result\">{}</td><td data-l=\"Detection\">{}</td><td data-l=\"Remediation\">{}</td><td data-l=\"Detection afterwards\">{}</td></tr><tr class=\"more\"><td colspan=\"9\"><details><summary>details</summary>{}</details></td></tr>",
            if bad { "bad" } else { "" },
            esc(&x.state),
            problem_text(x),
            esc(&x.label()),
            esc(&(x.id.clone() + &on_device(&x.device_name))),
            esc(&x.versions.join(", ")),
            esc(&x.execution.label()),
            x.runs,
            esc(x.result_run.as_deref().unwrap_or("")),
            esc(&d),
            esc(&m),
            esc(&p),
            more
        );
    }
    let _ = write!(o, "</table>");
}

fn standing_class(f: &Finding) -> &'static str {
    use crate::assess::Standing;
    match f.standing {
        Standing::Resolved => "ok",
        Standing::Unknown | Standing::Historical => "old",
        Standing::Active | Standing::Recurring => "",
    }
}

/// The anchor of a finding; a page has each once. The first finding of a rule has the
/// name of the rule. A later one has its own only where a link can lead to it: it is
/// about a device that those before it are not about.
fn anchor(r: &Report, f: &Finding) -> Option<String> {
    let mut before = std::collections::BTreeSet::new();
    let of_rule = r.findings.iter().filter(|x| x.rule_id == f.rule_id);
    for (n, x) in of_rule.enumerate() {
        if std::ptr::eq(x, f) {
            return match n {
                0 => Some(format!("f-{}", f.rule_id)),
                _ if x.on.is_subset(&before) => None,
                // no rule has a dot in its ID where a text refers to it
                _ => Some(format!("f-{}.{}", f.rule_id, n + 1)),
            };
        }
        before.extend(&x.on);
    }
    None
}

/// "(see RULE-ID)" in the assessment of `f` becomes a link to that finding, of several
/// to the first one about a device `f` is about.
fn link_rules(html: &str, r: &Report, f: &Finding) -> String {
    static R: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    R.get_or_init(|| regex::Regex::new(r"\(see ([A-Z0-9-]+)\)").unwrap())
        .replace_all(html, |c: &regex::Captures| {
            let rule = &c[1];
            let mut of_rule = r.findings.iter().filter(|x| x.rule_id == rule);
            let to = of_rule.find(|x| !x.on.is_disjoint(&f.on));
            let to = to.and_then(|x| anchor(r, x));
            let to = to.unwrap_or_else(|| format!("f-{rule}"));
            format!("(see <a href=\"#{to}\">{rule}</a>)")
        })
        .into_owned()
}

fn html_finding(o: &mut String, r: &Report, f: &Finding) {
    let sev = f.severity.as_str();
    let anchor = anchor(r, f).map_or(String::new(), |id| format!(" id=\"{}\"", esc(&id)));
    let _ = write!(
        o,
        "<div class=\"card {sev}\" data-sev=\"{sev}\"{anchor}><h3><span class=\"sev {sev}\">{}</span>{}{}</h3>",
        f.severity.label(),
        esc(&f.title),
        f.subject.as_ref().map(|s| format!(" – {}", esc(s))).unwrap_or_default()
    );
    if !f.assessment.is_empty() {
        let _ = write!(
            o,
            "<p class=\"say {}\">{}</p>",
            standing_class(f),
            link_rules(&esc(&f.assessment), r, f)
        );
    }
    if !f.components.is_empty() {
        let line = |c: &crate::together::ComponentOut| format!("<li>{}</li>", esc(&c.text));
        let lines: String = f.components.iter().map(line).collect();
        let _ = write!(o, "<ul class=\"groups\">{lines}</ul>");
    }
    let _ = write!(o, "<p class=\"todo\">{}</p>", esc(&action_text(f)));
    let _ = write!(
        o,
        "<div class=\"muted\"><b>{}</b> · evidence: <span title=\"{}\">{}</span> · Rule {} · {}× · {} to {}{}</div>",
        f.standing.as_str(),
        esc(&f.confidence_reason),
        f.confidence.as_str(),
        esc(&f.rule_id),
        f.count,
        esc(f.first.as_deref().unwrap_or("?")),
        esc(f.last.as_deref().unwrap_or("?")),
        f.last_success
            .as_ref()
            .map(|t| format!(" · last success {}", esc(t)))
            .unwrap_or_default()
    );
    if !f.per_day.is_empty() {
        let _ = write!(
            o,
            "<div class=\"perday\">{}<span class=\"muted\">{}, {}</span></div>",
            crate::days::svg(&f.per_day, f.per_day_unit),
            crate::days::head(f.per_day_unit),
            esc(&crate::days::legend(
                &f.per_day,
                [f.earlier_hits, f.later_hits, f.untimed_hits]
            ))
        );
    }
    if let [only] = f.sources.as_slice() {
        let _ = write!(o, "<div class=\"srcs\">{}</div>", html_badge(only, false));
    } else if !f.sources.is_empty() {
        // what it is made of in one line, the single files folded
        let _ = write!(
            o,
            "<details class=\"srcl\"><summary>{}</summary><div class=\"srcs\">{}</div></details>",
            esc(&crate::report::source_line(f)),
            f.sources
                .iter()
                .map(|s| html_badge(s, false))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    for c in &f.codes {
        let _ = write!(
            o,
            "<div><span class=\"code\">{}</span> ({}) <b>{}</b> {} <a href=\"{}\">Source</a></div>",
            esc(&c.hex),
            c.dec,
            esc(&c.name),
            esc(&c.text),
            esc(&c.source_url)
        );
    }
    let _ = write!(o, "<p>");
    for x in crate::evidence::cause_rows(f) {
        let _ = write!(o, "<b>{}:</b> {}<br>", esc(&x.label), esc(&x.text));
    }
    for x in &f.advice.rows {
        let _ = write!(o, "<b>{}:</b> {}<br>", esc(&x.label), esc(&x.text));
    }
    let _ = write!(
        o,
        "<span class=\"muted\">Evidence {}: {}</span></p>",
        f.confidence.as_str(),
        esc(&f.confidence_reason)
    );
    if !f.gaps.is_empty() {
        let _ = write!(
            o,
            "<div class=\"muted\">Gaps: {}</div>",
            esc(&f.gaps.join("; "))
        );
    }
    if !f.evidence.is_empty() {
        let _ = write!(
            o,
            "<details><summary>Evidence lines ({})</summary>",
            f.evidence.len()
        );
        for e in &f.evidence {
            let _ = write!(
                o,
                "<div class=\"muted\">{} · {}</div><pre>{}</pre>",
                esc(e.time.as_deref().unwrap_or("")),
                html_badge(&e.source, true),
                esc(&e.text)
            );
        }
        let _ = write!(o, "</details>");
    }
    if !f.parts.is_empty() {
        let _ = write!(
            o,
            "<details open><summary>{} ({})</summary>",
            parts_title(f),
            f.parts.len()
        );
        for x in parts(r, f) {
            html_finding(o, r, x);
        }
        let _ = write!(o, "</details>");
    }
    if !f.refs.is_empty() {
        let _ = write!(
            o,
            "<div class=\"muted\">References: {}</div>",
            f.refs
                .iter()
                .map(|u| format!("<a href=\"{0}\">{0}</a>", esc(u)))
                .collect::<Vec<_>>()
                .join(" · ")
        );
    }
    let _ = write!(o, "</div>");
}

#[cfg(test)]
mod llm_tests;

#[cfg(test)]
mod chip_tests {
    use super::*;

    #[test]
    fn placeholders_become_chips_in_text_only() {
        let h = format!(
            "<title>{t}</title><p title=\"{t}\">{t}_Tool_{u}</p><script>var a='&lt;host-1&gt;';</script>",
            t = esc("<domain-2>"),
            u = esc("<user-x1a2b>")
        );
        let o = chip_placeholders(&h);
        assert_eq!(
            o,
            "<title>&lt;domain-2&gt;</title><p title=\"&lt;domain-2&gt;\"><span class=\"ph\" title=\"masked value (domain)\"><i>&lt;</i>domain-2<i>&gt;</i></span>_Tool_<span class=\"ph\" title=\"masked value (user)\"><i>&lt;</i>user-x1a2b<i>&gt;</i></span></p><script>var a='&lt;host-1&gt;';</script>"
        );
        // no placeholder: unchanged
        let plain = "<p>a &lt;b&gt; c</p>";
        assert_eq!(chip_placeholders(plain), plain);
    }
}
