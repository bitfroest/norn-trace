//! Explorer: the unpacked package as a file tree, a reader for single files
//! (text as is, evtx/ETL as decoded rows) and the findings attached to rows.

use crate::analyze::Analysis;
use crate::codes;
use crate::input::TreeEntry;
use crate::model::{CodeInfo, Level, Severity};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};

/// Most rows the reader keeps for one file.
pub const MAX_ROWS: usize = 400_000;
/// Longest row text.
pub const MAX_ROW: usize = 4000;

#[derive(Debug, Clone, Serialize)]
pub struct TreeItem {
    pub id: usize,
    pub path: String,
    pub size: u64,
    pub kind: &'static str,
    /// Decoding status from the sources list (ETL: decoded/partial/WPP gap).
    pub status: Option<String>,
    pub blocker: usize,
    pub warning: usize,
    pub context: usize,
    /// File could not be decoded / is a gap.
    pub gap: bool,
    pub events: usize,
}

fn severity_counts(a: &Analysis) -> HashMap<&str, [usize; 3]> {
    let mut m: HashMap<&str, [usize; 3]> = HashMap::new();
    for h in &a.hits {
        let k = match h.severity(&a.rules) {
            Severity::Blocker => 0,
            Severity::Warning => 1,
            Severity::Context => 2,
            Severity::Noise => continue,
        };
        for i in h.lines() {
            if let Some(e) = a.events.get(i) {
                m.entry(e.file.as_str()).or_default()[k] += 1;
            }
        }
    }
    m
}

/// All files of the package with finding counts and gap marks.
pub fn tree(a: &Analysis, masked: bool) -> Vec<TreeItem> {
    let counts = severity_counts(a);
    let sources: HashMap<&str, &crate::model::SourceInfo> =
        a.sources.iter().map(|s| (s.file.as_str(), s)).collect();
    let gap_files: std::collections::HashSet<&str> =
        a.gaps.iter().map(|g| g.what.as_str()).collect();
    a.tree
        .iter()
        .enumerate()
        .map(|(id, t)| {
            let c = counts.get(t.path.as_str()).copied().unwrap_or_default();
            let src = sources.get(t.path.as_str());
            let status = src.and_then(|s| s.status.clone());
            let undecodable = matches!(
                status.as_deref(),
                Some("WPP gap") | Some("unreadable") | Some("not decoded")
            );
            TreeItem {
                id,
                path: if masked {
                    a.masker.mask_path(&t.path)
                } else {
                    t.path.clone()
                },
                size: t.size,
                kind: t.kind,
                status,
                blocker: c[0],
                warning: c[1],
                context: c[2],
                gap: undecodable || gap_files.contains(t.path.as_str()),
                events: src.map(|s| s.events).unwrap_or(0),
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Row {
    /// Line number (text) or record number (evtx/ETL).
    pub line: usize,
    pub level: &'static str,
    pub text: String,
    /// Highest severity of the findings on this row ("" if none).
    pub mark: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileView {
    pub id: usize,
    pub path: String,
    pub kind: &'static str,
    /// "text" | "decoded" | "binary"
    pub mode: &'static str,
    pub note: String,
    pub total: usize,
    pub truncated: bool,
    /// Row positions with findings: (position, severity).
    pub marks: Vec<(usize, &'static str)>,
    #[serde(skip)]
    pub rows: Vec<Row>,
}

fn level_str(l: Level) -> &'static str {
    match l {
        Level::Info => "info",
        Level::Warning => "warning",
        Level::Error => "error",
    }
}

fn cut(s: &str) -> String {
    let s = s.replace(['\r', '\n'], " ");
    if s.len() <= MAX_ROW {
        return s;
    }
    let mut end = MAX_ROW;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// Row marks of one file: line → highest severity.
fn marks_for(a: &Analysis, path: &str) -> HashMap<usize, Severity> {
    let mut m: HashMap<usize, Severity> = HashMap::new();
    for h in &a.hits {
        let sev = h.severity(&a.rules);
        if sev == Severity::Noise {
            continue;
        }
        for i in h.lines() {
            if let Some(e) = a.events.get(i) {
                if e.file == path && e.line > 0 {
                    let cur = m.entry(e.line).or_insert(sev);
                    if sev < *cur {
                        *cur = sev;
                    }
                }
            }
        }
    }
    m
}

pub fn looks_binary(d: &[u8]) -> bool {
    let n = d.len().min(4096);
    if n == 0 {
        return false;
    }
    let s = &d[..n];
    let text = crate::text::decode(s);
    let ctrl = text
        .chars()
        .filter(|c| (*c as u32) < 0x20 && !matches!(c, '\n' | '\r' | '\t'))
        .count();
    let repl = text.chars().filter(|c| *c == '\u{FFFD}').count();
    (ctrl + repl) * 20 > text.chars().count().max(1)
}

/// A row of a decoded file: number, text without secrets, and the text as it
/// stands in the file where that differs.
pub(crate) type DecodedRow = (usize, String, Option<String>);

/// Rows of an evtx or ETL file for the search; `None`: another kind of file,
/// or not readable.
pub(crate) fn decoded_rows(a: &Analysis, id: usize) -> Option<Vec<DecodedRow>> {
    let t = a.tree.get(id)?;
    let data = t.content.bytes().ok()?;
    let source = crate::parse::source_name(&t.path, kind_of(t.kind));
    let events = match t.kind {
        "evtx" => {
            crate::parse::evtx::parse_ext(&data, &source, &t.path, true)
                .ok()?
                .events
        }
        "etl" => {
            let (mut evs, _) =
                crate::parse::etl::decode_all(&data, Some(&a.etl_pool), &source, &t.path).ok()?;
            evs.sort_by_key(|e| e.line);
            evs
        }
        _ => return None,
    };
    let plain = |s: &str| s.to_string();
    let rows = events.iter().take(MAX_ROWS).map(|e| {
        let original = e.original.is_some();
        (
            e.line,
            event_row(e, true, &plain).text,
            original.then(|| event_row(e, false, &plain).text),
        )
    });
    Some(rows.collect())
}

/// Read and render one file of the package.
pub fn open(a: &Analysis, id: usize, masked: bool) -> Result<FileView, String> {
    let t: &TreeEntry = a.tree.get(id).ok_or("unknown file")?;
    // memory, spill folder, --keep-extracted folder or the original input file
    let data = t.content.bytes()?;
    let data: &[u8] = &data;
    let mask = |s: &str| {
        if masked {
            // the secrets are gone already, see below
            a.masker.mask_names(s)
        } else {
            s.to_string()
        }
    };
    let marks = marks_for(a, &t.path);
    let mut rows: Vec<Row> = Vec::new();
    let mut note = String::new();
    let mode;
    let source = crate::parse::source_name(&t.path, kind_of(t.kind));
    match t.kind {
        "evtx" => {
            mode = "decoded";
            let r = crate::parse::evtx::parse_ext(data, &source, &t.path, true)?;
            note = format!("{} records decoded", r.total);
            if r.errors > 0 {
                note.push_str(&format!(", {} corrupt", r.errors));
            }
            for e in r.events.iter().take(MAX_ROWS) {
                rows.push(event_row(e, masked, &mask));
            }
        }
        "etl" => {
            mode = "decoded";
            let (evs, st) =
                crate::parse::etl::decode_all(data, Some(&a.etl_pool), &source, &t.path)?;
            note = format!("{} events, status: {}", st.events(), st.status());
            let mut evs = evs;
            evs.sort_by_key(|e| e.line);
            for e in evs.iter().take(MAX_ROWS) {
                rows.push(event_row(e, masked, &mask));
            }
        }
        _ if looks_binary(data) => {
            mode = "binary";
            note = format!("binary file ({} bytes), no text view", data.len());
        }
        _ => {
            mode = "text";
            let mut text = crate::text::decode(data);
            if masked {
                // the whole file, before it is cut into lines: a value may
                // stand in the line below its name
                text = a.clean_file_text(id, text);
            }
            for (i, l) in text.lines().enumerate().take(MAX_ROWS) {
                rows.push(Row {
                    line: i + 1,
                    level: text_level(l),
                    text: cut(&mask(l)),
                    mark: "",
                });
            }
        }
    }
    let truncated = rows.len() >= MAX_ROWS;
    let mut mk = Vec::new();
    for (pos, r) in rows.iter_mut().enumerate() {
        if let Some(sev) = marks.get(&r.line) {
            r.mark = sev.as_str();
            mk.push((pos, sev.as_str()));
        }
    }
    Ok(FileView {
        id,
        path: if masked {
            a.masker.mask_path(&t.path)
        } else {
            t.path.clone()
        },
        kind: t.kind,
        mode,
        note,
        total: rows.len(),
        truncated,
        marks: mk,
        rows,
    })
}

fn kind_of(k: &str) -> crate::input::FileKind {
    use crate::input::FileKind;
    match k {
        "evtx" => FileKind::Evtx,
        "etl" => FileKind::Etl,
        "reg" => FileKind::Reg,
        "results.xml" => FileKind::ResultsXml,
        "data" => FileKind::Data,
        _ => FileKind::Log,
    }
}

fn text_level(l: &str) -> &'static str {
    // CMTrace type="3"/"2"
    if l.contains("type=\"3\"") {
        "error"
    } else if l.contains("type=\"2\"") {
        "warning"
    } else {
        "info"
    }
}

fn event_row(e: &crate::model::Event, masked: bool, mask: &dyn Fn(&str) -> String) -> Row {
    let time = e
        .utc
        .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f").to_string())
        .unwrap_or_default();
    Row {
        line: e.line,
        level: level_str(e.level),
        text: cut(&mask(&format!("{time}  {}", e.text(masked)))),
        mark: "",
    }
}

/// Row positions whose text contains `needle` (case-insensitive).
pub fn search(v: &FileView, needle: &str) -> Vec<usize> {
    let n = needle.to_lowercase();
    if n.is_empty() {
        return Vec::new();
    }
    v.rows
        .iter()
        .enumerate()
        .filter(|(_, r)| r.text.to_lowercase().contains(&n))
        .map(|(i, _)| i)
        .take(100_000)
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct RowFinding {
    pub rule_id: String,
    pub severity: &'static str,
    pub title: String,
    pub cause: String,
    pub fix: String,
    /// What to do in this package, as the finding says it.
    pub advice: Vec<crate::evidence::Row>,
    pub refs: Vec<String>,
    /// Index of the finding in the report (same order as `report.findings`).
    pub finding: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RowDetail {
    pub line: usize,
    pub text: String,
    /// Event of the analysis on this row (if the row was taken over).
    pub event: Option<usize>,
    pub findings: Vec<RowFinding>,
    pub codes: Vec<CodeInfo>,
}

/// Findings and code explanations for one row of a file view.
pub fn row_detail(a: &Analysis, v: &FileView, pos: usize, masked: bool) -> Option<RowDetail> {
    let row = v.rows.get(pos)?;
    let t = a.tree.get(v.id)?;
    let ev = a
        .events
        .iter()
        .find(|e| e.file == t.path && e.line == row.line && row.line > 0)
        .map(|e| e.idx);
    let mut findings = Vec::new();
    if let Some(i) = ev {
        for (k, h) in a.hits.iter().enumerate() {
            if !h.lines().any(|x| x == i) {
                continue;
            }
            let r = &a.rules[h.rule].def;
            let severity = h.severity(&a.rules);
            if severity == Severity::Noise {
                continue;
            }
            findings.push(RowFinding {
                rule_id: r.id.clone(),
                severity: severity.as_str(),
                title: r.title.clone(),
                cause: r.cause.clone(),
                fix: r.fix.text(),
                advice: crate::advice::build(a, k, masked).rows,
                refs: r.refs.clone(),
                // report::build keeps the order of `hits`
                finding: Some(k),
            });
        }
    }
    let raw = match ev {
        Some(i) => a.events[i].text(masked).to_string(),
        None => row.text.clone(),
    };
    let mut seen = BTreeMap::new();
    for c in codes::extract_codes(&raw) {
        for info in codes::db().explain(c) {
            seen.entry((info.hex.clone(), info.name.clone()))
                .or_insert(info);
        }
    }
    Some(RowDetail {
        line: row.line,
        text: if masked { a.masker.mask(&raw) } else { raw },
        event: ev,
        findings,
        codes: seen.into_values().collect(),
    })
}

/// Tree id and row line of an event (jump from findings into the explorer).
pub fn locate_event(a: &Analysis, idx: usize) -> Option<(usize, usize)> {
    let e = a.events.get(idx)?;
    let id = a.tree.iter().position(|t| t.path == e.file)?;
    Some((id, e.line))
}
