//! Markdown and self-contained HTML output.

use crate::model::{Finding, Severity};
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

/// Markdown: suitable as ticket text.
pub fn markdown(r: &Report) -> String {
    let mut o = String::new();
    let s = &r.summary;
    let _ = writeln!(o, "# norn-trace Befund\n");
    let _ = writeln!(o, "**Ergebnis:** {}\n", s.verdict);
    let _ = writeln!(
        o,
        "- Blocker: {} · Warnungen: {} · Kontext: {} · Rauschen: {}",
        s.blockers, s.warnings, s.context, s.noise
    );
    let _ = writeln!(
        o,
        "- Abläufe: {} (davon fehlerhaft: {})",
        s.flows, s.flows_failed
    );
    let _ = writeln!(
        o,
        "- Zeitraum: {} bis {}",
        s.first.as_deref().unwrap_or("?"),
        s.last.as_deref().unwrap_or("?")
    );
    if !s.time_note.is_empty() {
        let _ = writeln!(o, "- Zeit: {}", s.time_note);
    }
    let _ = writeln!(
        o,
        "- Erstellt: {} mit norn-trace {}{}\n",
        r.generated_utc,
        r.version,
        if r.masked {
            ", personenbezogene Daten maskiert"
        } else {
            ", UNMASKIERT"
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
                "Blocker"
            } else {
                "Warnungen"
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
        let _ = writeln!(o, "## Kontext\n");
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
        let _ = writeln!(o, "## Fehlerhafte Abläufe\n");
        let _ = writeln!(
            o,
            "| Art | App/Skript | Ergebnis | Letzter Exit-Code |\n|---|---|---|---|"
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
    if !r.clusters.is_empty() {
        let _ = writeln!(o, "## Häufungen von Fehlerzeilen\n");
        for c in r.clusters.iter().take(10) {
            let _ = writeln!(
                o,
                "- {}× `{}` ({})",
                c.count,
                md_inline(&c.pattern).replace('`', "'"),
                c.source
            );
        }
        let _ = writeln!(o);
    }
    if !r.gaps.is_empty() {
        let _ = writeln!(o, "## Lücken\n");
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
        let _ = writeln!(o, "## Gerätestatus\n");
        for (k, v) in &r.device {
            let _ = writeln!(o, "- {}: {}", k, md_inline(v));
        }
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
        "- Regel `{}` · {}× · {} bis {}",
        f.rule_id,
        f.count,
        f.first.as_deref().unwrap_or("?"),
        f.last.as_deref().unwrap_or("?")
    );
    for c in &f.codes {
        let _ = writeln!(
            o,
            "- Code {} ({}) {}: {} – Quelle: {}",
            c.hex,
            c.dec,
            c.name,
            md_inline(&c.text),
            c.source_url
        );
    }
    let _ = writeln!(o, "- **Ursache:** {}", f.cause);
    let _ = writeln!(o, "- **Lösung:** {}", f.fix);
    if !f.evidence.is_empty() {
        let _ = writeln!(o, "\nBelege:\n```");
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
                "{} {}:{} {}",
                e.time.as_deref().unwrap_or(""),
                short_path(&e.file),
                e.line,
                first
            );
        }
        let _ = writeln!(o, "```");
    }
    if !f.refs.is_empty() {
        let _ = writeln!(o, "\nReferenzen: {}", f.refs.join(", "));
    }
    let _ = writeln!(o);
}

fn short_path(p: &str) -> String {
    p.rsplit('/').next().unwrap_or(p).to_string()
}

pub fn flow_failed(o: &str) -> bool {
    o.starts_with("Fehler")
        || o.starts_with("Download fehl")
        || o.starts_with("Nicht erkannt nach")
        || o == "Nicht behoben"
        || o.starts_with("Exit ")
}

const CSS: &str = r#"
:root{--bg:#fbfaf7;--fg:#1d1f24;--mut:#5b6270;--card:#fff;--line:#e3e1dc;--blk:#b3261e;--wrn:#a15c00;--ctx:#2d5fa6;--noi:#7a7f87;--ok:#1f7a3a;--code:#f2f0ea}
@media (prefers-color-scheme:dark){:root{--bg:#15171b;--fg:#e6e6e3;--mut:#9aa1ad;--card:#1d2026;--line:#2e323a;--blk:#ff6b5f;--wrn:#f0a63b;--ctx:#79a8ff;--noi:#8d929a;--ok:#5fd08a;--code:#23262d}}
html[data-theme=light]{--bg:#fbfaf7;--fg:#1d1f24;--mut:#5b6270;--card:#fff;--line:#e3e1dc;--code:#f2f0ea;--blk:#b3261e;--wrn:#a15c00;--ctx:#2d5fa6;--ok:#1f7a3a}
html[data-theme=dark]{--bg:#15171b;--fg:#e6e6e3;--mut:#9aa1ad;--card:#1d2026;--line:#2e323a;--code:#23262d;--blk:#ff6b5f;--wrn:#f0a63b;--ctx:#79a8ff;--ok:#5fd08a}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif}
header{padding:18px 28px;border-bottom:1px solid var(--line);display:flex;gap:16px;align-items:center;flex-wrap:wrap}
header h1{font-size:18px;margin:0}header .meta{color:var(--mut);font-size:12px}
main{padding:20px 28px;max-width:1400px}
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
        "<!doctype html><html lang=\"de\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>norn-trace Befund</title><style>{CSS}</style></head><body>"
    );
    let _ = write!(
        o,
        "<header><h1>norn-trace Befund</h1><span class=\"meta\">Version {} · erstellt {} · {} · {} Einträge aus {} Dateien in {} ms</span><button id=\"theme\" title=\"Hell/Dunkel\">◐</button></header><main>",
        esc(&r.version),
        esc(&r.generated_utc),
        if r.masked { "maskiert" } else { "<b class=\"bad\">UNMASKIERT</b>" },
        s.events,
        s.files,
        s.duration_ms
    );
    let _ = write!(o, "<div class=\"verdict {cls}\">{}</div>", esc(&s.verdict));
    let _ = write!(
        o,
        "<div class=\"kpis\"><div class=\"kpi\"><b class=\"bad\">{}</b><span>Blocker</span></div><div class=\"kpi\"><b>{}</b><span>Warnungen</span></div><div class=\"kpi\"><b>{}</b><span>Kontext</span></div><div class=\"kpi\"><b>{}</b><span>Rauschen</span></div><div class=\"kpi\"><b>{} / {}</b><span>Abläufe fehlerhaft / gesamt</span></div><div class=\"kpi\"><b>{}</b><span>Lücken</span></div></div>",
        s.blockers, s.warnings, s.context, s.noise, s.flows_failed, s.flows, r.gaps.len()
    );
    let _ = write!(
        o,
        "<p class=\"muted\">Zeitraum {} bis {}. {}</p>",
        esc(s.first.as_deref().unwrap_or("?")),
        esc(s.last.as_deref().unwrap_or("?")),
        esc(&s.time_note)
    );
    let _ = write!(o, "<div class=\"filters\"><b>Filter:</b>");
    for (v, l) in [
        ("blocker", "Blocker"),
        ("warning", "Warnung"),
        ("context", "Kontext"),
        ("noise", "Rauschen"),
        ("error", "Fehlerzeile"),
        ("step", "Ablaufschritt"),
    ] {
        let checked = if v == "noise" { "" } else { " checked" };
        let _ = write!(
            o,
            "<label><input type=\"checkbox\" class=\"sevf\" value=\"{v}\"{checked}> {l}</label>"
        );
    }
    let _ = write!(
        o,
        "<input id=\"q\" type=\"search\" placeholder=\"Zeitachse durchsuchen …\"></div>"
    );

    let _ = write!(o, "<h2>Befunde</h2>");
    if r.findings.is_empty() {
        let _ = write!(o, "<p>Keine Regel hat angeschlagen.</p>");
    }
    for f in &r.findings {
        html_finding(&mut o, f);
    }

    if !r.clusters.is_empty() {
        let _ = write!(o, "<h2>Häufungen von Fehlerzeilen</h2><table><tr><th>Anzahl</th><th>Muster</th><th>Quelle</th><th>Zeitraum</th><th>Code</th></tr>");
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
                esc(&c.source),
                esc(c.first.as_deref().unwrap_or("")),
                esc(c.last.as_deref().unwrap_or("")),
                code
            );
        }
        let _ = write!(o, "</table>");
    }

    let _ = write!(o, "<h2>Abläufe ({})</h2>", r.flows.len());
    let _ = write!(o, "<table><tr><th>Art</th><th>App / Skript</th><th>Ergebnis</th><th>Exit</th><th>Schritte</th></tr>");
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
            "<tr><td>{}</td><td>{}<div class=\"muted mono\">{}</div></td><td class=\"{}\">{}</td><td class=\"mono\">{}</td><td><details><summary>{} Schritte</summary><table>{}</table></details></td></tr>",
            esc(&f.kind),
            esc(f.name.as_deref().unwrap_or("(Name nicht in den Logs)")),
            esc(&f.id),
            if bad { "bad" } else { "" },
            esc(&f.outcome),
            f.last_exit_code.map(|c| c.to_string()).unwrap_or_default(),
            f.steps.len(),
            steps
        );
    }
    let _ = write!(o, "</table>");

    let _ = write!(o, "<h2>Lücken ({})</h2>", r.gaps.len());
    if r.gaps.is_empty() {
        let _ = write!(o, "<p>Keine Lücken erkannt.</p>");
    } else {
        let _ = write!(
            o,
            "<table><tr><th>Was fehlt</th><th>Grund</th><th>Folge</th></tr>"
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
        let _ = write!(o, "<h2>Gerätestatus</h2><table>");
        for (k, v) in &r.device {
            let _ = write!(o, "<tr><th>{}</th><td>{}</td></tr>", esc(k), esc(v));
        }
        let _ = write!(o, "</table>");
    }

    let _ = write!(
        o,
        "<h2>Zeitachse{}</h2><table><tr><th>Zeit</th><th>Art</th><th>Quelle</th><th>App / Skript</th><th>Text</th></tr>",
        if r.timeline_truncated { " (gekürzt)" } else { "" }
    );
    for row in &r.timeline {
        let _ = write!(
            o,
            "<tr data-sev=\"{}\"><td class=\"muted\">{}</td><td><span class=\"sev {}\">{}</span>{}</td><td>{}</td><td>{}</td><td class=\"mono\">{}</td></tr>",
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

    let _ = write!(o, "<h2>Quellen</h2><details><summary>{} Dateien, {} Archive</summary><table><tr><th>Datei</th><th>Format</th><th>Status</th><th>Einträge</th><th>Hinweis</th></tr>", r.sources.len(), r.archives.len());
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
        let _ = write!(o, "<h2>Installierte Software (Registry)</h2><details><summary>{} Einträge</summary><table>", r.installed.len());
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
            "<p class=\"muted\">Maskiert: {}</p>",
            esc(&r
                .masking
                .iter()
                .map(|(k, n)| format!("{n}× {k}"))
                .collect::<Vec<_>>()
                .join(", "))
        );
    }
    let _ = write!(o, "</main><script>{JS}</script></body></html>");
    o
}

fn html_finding(o: &mut String, f: &Finding) {
    let sev = f.severity.as_str();
    let _ = write!(
        o,
        "<div class=\"card {sev}\" data-sev=\"{sev}\"><h3><span class=\"sev {sev}\">{}</span>{}{}</h3>",
        f.severity.label_de(),
        esc(&f.title),
        f.subject.as_ref().map(|s| format!(" – {}", esc(s))).unwrap_or_default()
    );
    let _ = write!(
        o,
        "<div class=\"muted\">Regel {} · {}× · {} bis {}{}</div>",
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
            "<div><span class=\"code\">{}</span> ({}) <b>{}</b> {} <a href=\"{}\">Quelle</a></div>",
            esc(&c.hex),
            c.dec,
            esc(&c.name),
            esc(&c.text),
            esc(&c.source_url)
        );
    }
    let _ = write!(
        o,
        "<p><b>Ursache:</b> {}<br><b>Lösung:</b> {}</p>",
        esc(&f.cause),
        esc(&f.fix)
    );
    if !f.evidence.is_empty() {
        let _ = write!(
            o,
            "<details><summary>Belegzeilen ({})</summary>",
            f.evidence.len()
        );
        for e in &f.evidence {
            let _ = write!(
                o,
                "<div class=\"muted\">{} · {}:{}</div><pre>{}</pre>",
                esc(e.time.as_deref().unwrap_or("")),
                esc(&e.file),
                e.line,
                esc(&e.text)
            );
        }
        let _ = write!(o, "</details>");
    }
    if !f.refs.is_empty() {
        let _ = write!(
            o,
            "<div class=\"muted\">Referenzen: {}</div>",
            f.refs
                .iter()
                .map(|u| format!("<a href=\"{0}\">{0}</a>", esc(u)))
                .collect::<Vec<_>>()
                .join(" · ")
        );
    }
    let _ = write!(o, "</div>");
}
