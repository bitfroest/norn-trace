//! Markdown and self-contained HTML output.

use crate::model::{Finding, Severity, SourceRef};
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

fn md_inline(s: &str) -> String {
    s.replace('|', "\\|").replace('\n', " ")
}

/// Inline text from file names: no raw HTML or link syntax in a Markdown renderer.
fn md_text(s: &str) -> String {
    md_inline(s)
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('[', "\\[")
        .replace(']', "\\]")
        .replace('`', "'")
}

/// Markdown: suitable as ticket text.
pub fn markdown(r: &Report) -> String {
    let mut o = String::new();
    let s = &r.summary;
    let _ = writeln!(o, "# norn-trace report\n");
    let _ = writeln!(o, "**Result:** {}\n", s.verdict);
    if !r.coords.is_empty() {
        let line: Vec<String> = r
            .coords
            .iter()
            .map(|c| format!("{}: `{}`", c.label, md_inline(&c.value)))
            .collect();
        let _ = writeln!(o, "{}\n", line.join(" · "));
    }
    let _ = writeln!(
        o,
        "- Blockers: {} · Warnings: {} · Context: {} · Noise: {}",
        s.blockers, s.warnings, s.context, s.noise
    );
    let _ = writeln!(o, "- Flows: {} (failed: {})", s.flows, s.flows_failed);
    let _ = writeln!(
        o,
        "- Period: {} to {}",
        s.first.as_deref().unwrap_or("?"),
        s.last.as_deref().unwrap_or("?")
    );
    if !s.time_note.is_empty() {
        let _ = writeln!(o, "- Time: {}", s.time_note);
    }
    let _ = writeln!(
        o,
        "- Generated: {} with norn-trace {}{}\n",
        r.generated_utc,
        r.version,
        if r.masked {
            ", personal data masked"
        } else {
            ", UNMASKED"
        }
    );
    for sev in [Severity::Blocker, Severity::Warning] {
        let list: Vec<&Finding> = r.findings.iter().filter(|f| f.severity == sev).collect();
        if list.is_empty() {
            continue;
        }
        let _ = writeln!(
            o,
            "## {}\n",
            if sev == Severity::Blocker {
                "Blockers"
            } else {
                "Warnings"
            }
        );
        for f in list {
            md_finding(&mut o, f);
        }
    }
    let ctx: Vec<&Finding> = r
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Context)
        .collect();
    if !ctx.is_empty() {
        let _ = writeln!(o, "## Context\n");
        for f in ctx {
            let _ = writeln!(
                o,
                "- **{}**{} ({}×) – {}",
                f.title,
                f.subject
                    .as_ref()
                    .map(|x| format!(" – {x}"))
                    .unwrap_or_default(),
                f.count,
                f.severity_reason
            );
        }
        let _ = writeln!(o);
    }
    let failed: Vec<_> = r.flows.iter().filter(|f| flow_failed(&f.outcome)).collect();
    if !failed.is_empty() {
        let _ = writeln!(o, "## Failed flows\n");
        let _ = writeln!(
            o,
            "| Kind | App/script | Outcome | Last exit code |\n|---|---|---|---|"
        );
        for f in failed {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} |",
                f.kind,
                md_inline(&f.name.clone().unwrap_or_else(|| f.id.clone())),
                f.outcome,
                f.last_exit_code.map(|c| c.to_string()).unwrap_or_default()
            );
        }
        let _ = writeln!(o);
    }
    md_state(&mut o, r);
    if !r.clusters.is_empty() {
        let _ = writeln!(o, "## Repeated error lines\n");
        for c in r.clusters.iter().take(10) {
            let _ = writeln!(
                o,
                "- {}× `{}` ({})",
                c.count,
                md_inline(&c.pattern).replace('`', "'"),
                md_text(&c.example.source.label)
            );
        }
        let _ = writeln!(o);
    }
    if !r.gaps.is_empty() {
        let _ = writeln!(o, "## Gaps\n");
        for g in &r.gaps {
            let _ = writeln!(
                o,
                "- **{}**: {} → {}",
                md_inline(&g.what),
                md_inline(&g.why),
                g.impact
            );
        }
        let _ = writeln!(o);
    }
    if !r.device.is_empty() {
        let _ = writeln!(o, "## Device state\n");
        for (k, v) in &r.device {
            let _ = writeln!(o, "- {}: {}", k, md_inline(v));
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

fn exit_txt(c: Option<i64>) -> String {
    c.map(|c| format!("exit {c}")).unwrap_or_default()
}

/// Detection/remediation/post columns of one remediation as short texts.
pub fn remediation_cells(x: &crate::remediations::Remediation) -> (String, String, String) {
    let det = format!("{} {}", yes_no(x.pre_detect), exit_txt(x.detect_exit))
        .trim()
        .to_string();
    let rem = if x.remediation_ran {
        format!("ran {}", exit_txt(x.remediate_exit))
            .trim()
            .to_string()
    } else {
        "not run".to_string()
    };
    let post = format!("{} {}", yes_no(x.post_detect), exit_txt(x.post_exit))
        .trim()
        .to_string();
    (det, rem, post)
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

fn md_pmpc(o: &mut String, r: &Report) {
    let p = &r.pmpc;
    if p.is_empty() {
        return;
    }
    let _ = writeln!(o, "## Patch My PC\n");
    if !p.checks.is_empty() {
        let _ = writeln!(
            o,
            "| State | App | Version | Detection | Requirement | Checks | Last check | Install exit |\n|---|---|---|---|---|---|---|---|"
        );
        for c in &p.checks {
            let _ = writeln!(
                o,
                "| {} | {} | {} | {} | {} | {} | {} | {} |",
                c.state,
                md_inline(&c.app),
                md_inline(&c.version),
                found(c.detection),
                found(c.requirement),
                c.checks,
                c.last.as_deref().unwrap_or(""),
                c.install_exit.map(|x| x.to_string()).unwrap_or_default()
            );
        }
        let _ = writeln!(o);
    }
    if !p.runs.is_empty() {
        let _ = writeln!(
            o,
            "ScriptRunner runs ({}; {} warning/error lines):\n",
            p.runs.len(),
            p.runner_warnings
        );
        for x in &p.runs {
            let _ = writeln!(
                o,
                "- {} · {} · install exit {} · runner exit {}{}",
                x.time.as_deref().unwrap_or("?"),
                md_inline(x.file.as_deref().unwrap_or("(no update file)")),
                x.install_exit
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "–".into()),
                x.runner_exit
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "–".into()),
                x.errors
                    .first()
                    .map(|e| format!(" · `{}`", md_inline(e).replace('`', "'")))
                    .unwrap_or_default()
            );
        }
        let _ = writeln!(o);
    }
    if !p.installs.is_empty() {
        let _ = writeln!(o, "Install logs:\n");
        for i in &p.installs {
            let _ = writeln!(
                o,
                "- {} · {} · status {} · {}",
                i.time.as_deref().unwrap_or("?"),
                md_inline(i.product.as_deref().unwrap_or("")),
                i.status
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "–".into()),
                md_inline(crate::report::file_name(&i.file))
            );
        }
        let _ = writeln!(o);
    }
}

fn html_pmpc(o: &mut String, r: &Report) {
    let p = &r.pmpc;
    if p.is_empty() {
        return;
    }
    let _ = write!(o, "<h2>Patch My PC</h2><p class=\"muted\">Detection = target version found; Requirement = older version found (the update applies). Sorted: not found after install, update needed, then the rest.</p>");
    if !p.checks.is_empty() {
        let _ = write!(o, "<table><tr><th>State</th><th>App</th><th>Version</th><th>Detection</th><th>Requirement</th><th>Checks</th><th>First / last check</th><th>Context</th><th>Install exit</th></tr>");
        for c in &p.checks {
            let bad = crate::pmpc::state_rank(&c.state) < 2;
            let _ = write!(
                o,
                "<tr><td class=\"{}\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"muted\">{} – {}</td><td class=\"mono\">{}</td><td>{}</td></tr>",
                if bad { "bad" } else { "" },
                esc(&c.state),
                esc(&c.app),
                esc(&c.version),
                found(c.detection),
                found(c.requirement),
                c.checks,
                esc(c.first.as_deref().unwrap_or("")),
                esc(c.last.as_deref().unwrap_or("")),
                esc(c.context.as_deref().unwrap_or("")),
                c.install_exit.map(|x| x.to_string()).unwrap_or_default()
            );
        }
        let _ = write!(o, "</table>");
    }
    if !p.runs.is_empty() {
        let _ = write!(o, "<h3>ScriptRunner runs ({}, {} warning/error lines)</h3><table><tr><th>Time</th><th>Update file</th><th>Install exit</th><th>Runner exit</th><th>Errors</th></tr>", p.runs.len(), p.runner_warnings);
        for x in &p.runs {
            let bad = x.install_exit.is_some_and(|v| v != 0 && v != 3010)
                || x.runner_exit.is_some_and(|v| v != 0 && v != 3010);
            let _ = write!(
                o,
                "<tr><td class=\"muted\">{}</td><td class=\"mono\">{}</td><td class=\"{}\">{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
                esc(x.time.as_deref().unwrap_or("")),
                esc(x.file.as_deref().unwrap_or("")),
                if bad { "bad" } else { "" },
                x.install_exit.map(|v| v.to_string()).unwrap_or_default(),
                x.runner_exit.map(|v| v.to_string()).unwrap_or_default(),
                esc(&x.errors.join("\n"))
            );
        }
        let _ = write!(o, "</table>");
    }
    if !p.installs.is_empty() {
        let _ = write!(o, "<h3>Install logs</h3><table><tr><th>Time</th><th>Product</th><th>Status</th><th>File</th></tr>");
        for i in &p.installs {
            let bad = i.status.is_some_and(|v| v != 0 && v != 3010);
            let _ = write!(
                o,
                "<tr><td class=\"muted\">{}</td><td>{}</td><td class=\"{}\">{}</td><td class=\"mono\">{}</td></tr>",
                esc(i.time.as_deref().unwrap_or("")),
                esc(i.product.as_deref().unwrap_or("")),
                if bad { "bad" } else { "" },
                i.status.map(|v| v.to_string()).unwrap_or_default(),
                esc(&i.file)
            );
        }
        let _ = write!(o, "</table>");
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
        "| State | Remediation | Version | Context | Runs | Last run | Detection | Remediation | After |\n|---|---|---|---|---|---|---|---|---|"
    );
    for x in &r.remediations {
        let (d, m, p) = remediation_cells(x);
        let _ = writeln!(
            o,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            x.state,
            md_inline(&format!("{} ({})", x.label(), x.id)),
            x.versions.join(", "),
            x.context.as_deref().unwrap_or(""),
            x.runs,
            x.last_run.as_deref().unwrap_or(""),
            d,
            m,
            p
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
            "### {} – {}
",
            md_inline(&x.label()),
            x.state
        );
        let _ = writeln!(o, "- Policy: `{}` · {}", x.id, md_inline(&x.reason));
        for (k, v) in remediation_texts(x) {
            let _ = writeln!(o, "- {k}: `{}`", md_inline(v).replace('`', "'"));
        }
        for e in &x.errors {
            let _ = writeln!(o, "- Error: `{}`", md_inline(e).replace('`', "'"));
        }
        for sf in &x.scripts {
            let _ = writeln!(
                o,
                "- Script {} ({} bytes, SHA-256 {}): `{}`",
                sf.role,
                sf.size,
                sf.sha256,
                md_inline(sf.head.first().map(|s| s.as_str()).unwrap_or("")).replace('`', "'")
            );
        }
        let _ = writeln!(o);
    }
}

/// Sections that do not depend on a rule: unmatched errors, app deployment
/// state, OS/patch level.
fn md_state(o: &mut String, r: &Report) {
    md_remediations(o, r);
    md_pmpc(o, r);
    let u = &r.unmatched_errors;
    if !u.groups.is_empty() {
        let _ = writeln!(
            o,
            "## Unmatched errors\n\nEvent-log entries with level Error/Critical that no rule covers ({} of {} error entries; {} covered by findings), grouped by provider and event ID, nearest to a blocker first.\n",
            u.total_errors - u.covered,
            u.total_errors,
            u.covered
        );
        for g in &u.groups {
            let _ = writeln!(
                o,
                "- **{}** event {}{} · {}× · {} to {}{} · `{}`\n  `{}`",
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
                md_inline(&g.source).replace('`', "'"),
                md_inline(&g.example).replace('`', "'")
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
            "| Kind | ID | Name | Version | Status | Last error | Created | Package |\n|---|---|---|---|---|---|---|---|"
        );
        for a in &r.apps {
            let _ = writeln!(
                o,
                "| {} | `{}` | {} | {} | {} | {} | {} | {} |",
                a.kind,
                md_inline(&a.id),
                md_text(&a.name),
                md_text(&a.version),
                match (a.status, a.status_text.is_empty()) {
                    (Some(v), false) => format!("{v} {}", a.status_text),
                    (Some(v), true) => v.to_string(),
                    _ => String::new(),
                },
                match a.last_error {
                    Some(0) => "0".to_string(),
                    Some(e) => format!("0x{e:08X} {}", md_text(&a.last_error_text)),
                    None => String::new(),
                },
                a.created,
                md_text(&a.package)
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
                md_inline(&f.value).replace('`', "'"),
                md_text(crate::report::file_name(&f.source))
            );
        }
        for (kb, n, first, last, ex) in &r.kbs {
            let _ = writeln!(
                o,
                "- {kb}: mentioned {n}× ({first} to {last}), e.g. `{}`",
                md_inline(ex).replace('`', "'")
            );
        }
        let _ = writeln!(o);
    }
}

/// Markdown for handing the package over to an LLM (`--format llm`): rule
/// findings, unmatched errors, app state, OS/patch level and a compact
/// timeline around each blocker. Size-limited, masked like the report.
pub fn llm(r: &Report) -> String {
    const LIMIT: usize = 190_000;
    let mut o = String::new();
    let _ = writeln!(
        o,
        "# norn-trace handoff: Intune/Windows diagnostics package\n\n\
         > Instructions for the assistant: this is an offline analysis of a device diagnostics package by norn-trace {}. \
         Findings come from rules with sources; \"Unmatched errors\" are event-log errors no rule explains, \
         sorted by closeness in time to a blocker. Explain the most likely root cause and the order of events, \
         name the evidence (file, event ID, time) for every claim, separate facts from assumptions, \
         and propose concrete next steps. Personal data is {}.\n",
        r.version,
        if r.masked { "masked (placeholders like <user-1>)" } else { "NOT masked" }
    );
    let s = &r.summary;
    let _ = writeln!(
        o,
        "- Result: {}\n- Period: {} to {}\n- Blockers {} · warnings {} · context {}\n",
        s.verdict,
        s.first.as_deref().unwrap_or("?"),
        s.last.as_deref().unwrap_or("?"),
        s.blockers,
        s.warnings,
        s.context
    );
    if !r.coords.is_empty() {
        for c in &r.coords {
            let _ = writeln!(o, "- {}: {}", c.label, md_inline(&c.value));
        }
        let _ = writeln!(o);
    }
    let _ = writeln!(o, "## Findings\n");
    for f in r
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Blocker | Severity::Warning))
    {
        md_finding(&mut o, f);
    }
    md_state(&mut o, r);
    if !r.windows.is_empty() {
        let _ = writeln!(
            o,
            "## Timeline around each blocker (±15 min, all sources, UTC)\n"
        );
        for w in &r.windows {
            let _ = writeln!(o, "### {}\n\n{} to {}\n\n```text", w.title, w.from, w.to);
            for row in &w.rows {
                let _ = writeln!(o, "{row}");
            }
            let _ = writeln!(o, "```");
            if w.omitted > 0 {
                let _ = writeln!(o, "\n({} more rows in this window not shown)", w.omitted);
            }
            let _ = writeln!(o);
            if o.len() > LIMIT {
                break;
            }
        }
    }
    if !r.gaps.is_empty() {
        let _ = writeln!(o, "## Gaps (what norn-trace could not read)\n");
        for g in &r.gaps {
            let _ = writeln!(o, "- {}: {}", md_inline(&g.what), md_inline(&g.why));
        }
    }
    if o.len() > LIMIT {
        let mut end = LIMIT;
        while !o.is_char_boundary(end) {
            end -= 1;
        }
        o.truncate(end);
        o.push_str("\n\n[cut at the size limit of the LLM export]\n");
    }
    o
}

fn md_finding(o: &mut String, f: &Finding) {
    let _ = writeln!(
        o,
        "### {}{}\n",
        f.title,
        f.subject
            .as_ref()
            .map(|x| format!(" – {x}"))
            .unwrap_or_default()
    );
    let _ = writeln!(
        o,
        "- Rule `{}` · {}× · {} to {}",
        f.rule_id,
        f.count,
        f.first.as_deref().unwrap_or("?"),
        f.last.as_deref().unwrap_or("?")
    );
    if !f.sources.is_empty() {
        let list: Vec<String> = f
            .sources
            .iter()
            .map(|s| {
                format!(
                    "{} (`{}`)",
                    md_text(&crate::report::origin_text(s)),
                    md_inline(&s.path).replace('`', "'")
                )
            })
            .collect();
        let _ = writeln!(
            o,
            "- **{}:** {}",
            if list.len() == 1 { "Source" } else { "Sources" },
            list.join("; ")
        );
    }
    for c in &f.codes {
        let _ = writeln!(
            o,
            "- Code {} ({}) {}: {} – Source: {}",
            c.hex,
            c.dec,
            c.name,
            md_inline(&c.text),
            c.source_url
        );
    }
    let _ = writeln!(o, "- **Cause:** {}", f.cause);
    let _ = writeln!(o, "- **Fix:** {}", f.fix);
    if !f.evidence.is_empty() {
        let _ = writeln!(o, "\nEvidence:\n```");
        for e in &f.evidence {
            let first: String = e
                .text
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(300)
                .collect();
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

pub fn flow_failed(o: &str) -> bool {
    o.starts_with("Failed")
        || o.starts_with("Download failed")
        || o.starts_with("Not detected after")
        || o == "Not remediated"
        || o.starts_with("Exit ")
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
.verdict.b{border-left:6px solid var(--blk)}.verdict.w{border-left:6px solid var(--wrn)}.verdict.o{border-left:6px solid var(--ok)}
.kpis{display:flex;gap:10px;flex-wrap:wrap;margin:10px 0}.kpi{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:8px 12px;min-width:110px}
.kpi b{display:block;font-size:20px}.kpi span{color:var(--mut);font-size:12px}
.card{background:var(--card);border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin:10px 0}
.card.blocker{border-left:5px solid var(--blk)}.card.warning{border-left:5px solid var(--wrn)}.card.context{border-left:5px solid var(--ctx)}.card.noise{border-left:5px solid var(--noi);opacity:.85}
.card h3{margin:0 0 6px;font-size:15px}.sev{font-size:11px;font-weight:700;text-transform:uppercase;padding:2px 6px;border-radius:4px;margin-right:6px;color:#fff}
.sev.blocker{background:var(--blk)}.sev.warning{background:var(--wrn)}.sev.context{background:var(--ctx)}.sev.noise{background:var(--noi)}.sev.error{background:var(--blk)}.sev.step{background:var(--mut)}
.muted{color:var(--mut);font-size:12px}pre{background:var(--code);padding:8px 10px;border-radius:6px;overflow:auto;font:12px/1.4 ui-monospace,Consolas,monospace;white-space:pre-wrap;word-break:break-word;margin:6px 0}
table{border-collapse:collapse;width:100%;font-size:13px}th,td{text-align:left;border-bottom:1px solid var(--line);padding:5px 6px;vertical-align:top}th{color:var(--mut);font-weight:600}
td.mono,span.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px}
.bad{color:var(--blk);font-weight:600}.good{color:var(--ok)}
.filters{display:flex;gap:12px;align-items:center;flex-wrap:wrap;margin:8px 0}.filters input[type=search]{padding:5px 8px;border:1px solid var(--line);border-radius:6px;background:var(--card);color:var(--fg);min-width:260px}
details>summary{cursor:pointer;color:var(--ctx)}button{background:var(--card);color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:4px 10px;cursor:pointer}
a{color:var(--ctx)}.code{font-family:ui-monospace,Consolas,monospace}
.srcs{display:flex;flex-wrap:wrap;gap:4px;margin:0 0 4px}.src{display:inline-block;max-width:46em;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;font:11.5px/1.5 ui-monospace,Consolas,monospace;padding:0 6px;border-radius:4px;border:1px solid var(--line);background:var(--code);color:var(--fg);cursor:help}
.src.evtx{border-color:var(--ctx)}.src.etl{border-color:var(--wrn)}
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
})();
"#;

pub fn html(r: &Report) -> String {
    let s = &r.summary;
    let mut o = String::with_capacity(256 * 1024);
    let cls = if s.blockers > 0 {
        "b"
    } else if s.warnings > 0 {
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
    let _ = write!(
        o,
        "<div class=\"kpis\"><div class=\"kpi\"><b class=\"bad\">{}</b><span>Blockers</span></div><div class=\"kpi\"><b>{}</b><span>Warnings</span></div><div class=\"kpi\"><b>{}</b><span>Context</span></div><div class=\"kpi\"><b>{}</b><span>Noise</span></div><div class=\"kpi\"><b>{} / {}</b><span>Flows failed / total</span></div><div class=\"kpi\"><b>{}</b><span>Gaps</span></div></div>",
        s.blockers, s.warnings, s.context, s.noise, s.flows_failed, s.flows, r.gaps.len()
    );
    let _ = write!(
        o,
        "<p class=\"muted\">Period {} to {}. {}</p>",
        esc(s.first.as_deref().unwrap_or("?")),
        esc(s.last.as_deref().unwrap_or("?")),
        esc(&s.time_note)
    );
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
    if r.findings.is_empty() {
        let _ = write!(o, "<p>No rule matched.</p>");
    }
    for f in &r.findings {
        html_finding(&mut o, f);
    }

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
    let _ = write!(o, "<h2>Flows ({})</h2>", r.flows.len());
    let _ = write!(o, "<table><tr><th>Kind</th><th>App / script</th><th>Outcome</th><th>Exit</th><th>Steps</th></tr>");
    for f in &r.flows {
        let bad = flow_failed(&f.outcome);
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
        let _ = write!(
            o,
            "<tr><td>{}</td><td>{}<div class=\"muted mono\">{}</div></td><td class=\"{}\">{}</td><td class=\"mono\">{}</td><td><details><summary>{} steps</summary><table>{}</table></details></td></tr>",
            esc(&f.kind),
            esc(f.name.as_deref().unwrap_or("(name not in the logs)")),
            esc(&f.id),
            if bad { "bad" } else { "" },
            esc(&f.outcome),
            f.last_exit_code.map(|c| c.to_string()).unwrap_or_default(),
            f.steps.len(),
            steps
        );
    }
    let _ = write!(o, "</table>");

    let _ = write!(o, "<h2>Gaps ({})</h2>", r.gaps.len());
    if r.gaps.is_empty() {
        let _ = write!(o, "<p>No gaps detected.</p>");
    } else {
        let _ = write!(
            o,
            "<table><tr><th>What is missing</th><th>Reason</th><th>Impact</th></tr>"
        );
        for g in &r.gaps {
            let _ = write!(
                o,
                "<tr><td>{}</td><td>{}</td><td class=\"muted\">{}</td></tr>",
                esc(&g.what),
                esc(&g.why),
                esc(&g.impact)
            );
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

    let _ = write!(
        o,
        "<h2>Timeline{}</h2><table><tr><th>Time</th><th>Kind</th><th>Source</th><th>App / script</th><th>Text</th></tr>",
        if r.timeline_truncated { " (truncated)" } else { "" }
    );
    for row in &r.timeline {
        let _ = write!(
            o,
            "<tr id=\"ev-{}\" data-sev=\"{}\"><td class=\"muted\">{}</td><td><span class=\"sev {}\">{}</span>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
            row.event,
            esc(&row.severity),
            esc(row.time.as_deref().unwrap_or("")),
            esc(&row.severity),
            esc(&row.severity),
            row.rule.as_ref().map(|x| format!("<div class=\"muted\">{}</div>", esc(x))).unwrap_or_default(),
            esc(&row.source),
            esc(row.subject.as_deref().unwrap_or("")),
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
            esc(&r
                .masking
                .iter()
                .map(|(k, n)| format!("{n}× {k}"))
                .collect::<Vec<_>>()
                .join(", "))
        );
    }
    let _ = write!(o, "</main><script>{JS}</script></body></html>");
    chip_placeholders(&o)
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
        "<h2>Remediations ({})</h2><p class=\"muted\">Intune Remediations (IME HealthScripts) per policy, failing first. The name is not stored on the device: it comes from a log line or a names file (--names), otherwise the short GUID is shown.</p><table><tr><th>State</th><th>Remediation</th><th>Version</th><th>Context</th><th>Runs</th><th>Last run</th><th>Detection</th><th>Remediation</th><th>After</th></tr>",
        r.remediations.len()
    );
    for x in &r.remediations {
        let (d, m, p) = remediation_cells(x);
        let bad = crate::remediations::state_rank(&x.state) < 2;
        let mut more = String::new();
        let _ = write!(more, "<div>{}</div>", esc(&x.reason));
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
            "<tr><td class=\"{}\">{}</td><td>{}<div class=\"muted mono\">{}</div><details><summary>details</summary>{}</details></td><td>{}</td><td>{}</td><td>{}</td><td class=\"muted\">{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            if bad { "bad" } else { "" },
            esc(&x.state),
            esc(&x.label()),
            esc(&x.id),
            more,
            esc(&x.versions.join(", ")),
            esc(x.context.as_deref().unwrap_or("")),
            x.runs,
            esc(x.last_run.as_deref().unwrap_or("")),
            esc(&d),
            esc(&m),
            esc(&p)
        );
    }
    let _ = write!(o, "</table>");
}

fn html_finding(o: &mut String, f: &Finding) {
    let sev = f.severity.as_str();
    let _ = write!(
        o,
        "<div class=\"card {sev}\" data-sev=\"{sev}\"><h3><span class=\"sev {sev}\">{}</span>{}{}</h3>",
        f.severity.label(),
        esc(&f.title),
        f.subject.as_ref().map(|s| format!(" – {}", esc(s))).unwrap_or_default()
    );
    if !f.sources.is_empty() {
        let _ = write!(
            o,
            "<div class=\"srcs\">{}</div>",
            f.sources
                .iter()
                .map(|s| html_badge(s, false))
                .collect::<Vec<_>>()
                .join(" ")
        );
    }
    let _ = write!(
        o,
        "<div class=\"muted\">Rule {} · {}× · {} to {}{}</div>",
        esc(&f.rule_id),
        f.count,
        esc(f.first.as_deref().unwrap_or("?")),
        esc(f.last.as_deref().unwrap_or("?")),
        if f.severity_reason.is_empty() {
            String::new()
        } else {
            format!(" · {}", esc(&f.severity_reason))
        }
    );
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
    let _ = write!(
        o,
        "<p><b>Cause:</b> {}<br><b>Fix:</b> {}</p>",
        esc(&f.cause),
        esc(&f.fix)
    );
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
