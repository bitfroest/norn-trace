//! norn-trace window: a thin Tauri 2 shell around norn-core.
//!
//! The frontend (vanilla HTML/CSS/JS in `ui/`) asks for data page by page;
//! the analysis lives here in memory. Nothing leaves the machine except the
//! update check (GitHub releases) when the user presses the button.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use norn_core::analyze::{self, Analysis};
use norn_core::model::Level;
use norn_core::{codes, eventlog, explore, later, render, report, search, update};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{Emitter, Manager, State};
use tauri_plugin_dialog::{DialogExt, FileDialogBuilder, FilePath};

/// Longest text sent for one log row; the full record comes with `event_detail`.
const ROW_TEXT: usize = 600;
/// Largest page the frontend may request.
const MAX_PAGE: usize = 2000;

#[derive(Default)]
struct Session {
    analysis: Option<Analysis>,
    masked: bool,
    /// Cached filter: key and the matching event indices.
    filter_key: String,
    filtered: Vec<usize>,
    update: Option<update::Available>,
    /// File currently shown in the explorer.
    view: Option<explore::FileView>,
    /// Event Logs view: all evtx records (read on first use) and the
    /// current filter result.
    evlog: Option<eventlog::EventLogs>,
    ev_key: Option<eventlog::Query>,
    ev_filtered: Vec<usize>,
    /// Decoded evtx/ETL rows for the search over all files (built on first use).
    search_index: Option<std::sync::Arc<search::Index>>,
    /// Names loaded from a names file (id → name); applied to every package
    /// opened in this session.
    names: std::collections::BTreeMap<String, String>,
}

struct AppState {
    session: Mutex<Session>,
    startup: Mutex<Option<String>>,
}

fn lock(s: &AppState) -> std::sync::MutexGuard<'_, Session> {
    s.session.lock().unwrap_or_else(|e| e.into_inner())
}

#[derive(Serialize)]
struct Hello {
    version: &'static str,
    startup: Option<String>,
    codes: usize,
}

#[tauri::command]
fn hello(state: State<'_, AppState>) -> Hello {
    let startup = state
        .startup
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();
    Hello {
        version: norn_core::VERSION,
        startup,
        codes: codes::db().distinct_codes(),
    }
}

/// Show a file dialog and wait for the answer on a thread that may block.
/// Never on the main thread: the window would not answer until the dialog is
/// closed. A command that asks with it therefore has to be `async`.
async fn file_dialog(
    app: &tauri::AppHandle,
    ask: impl FnOnce(FileDialogBuilder<tauri::Wry>) -> Option<FilePath> + Send + 'static,
) -> Result<Option<PathBuf>, String> {
    let dialog = app.dialog().file();
    tauri::async_runtime::spawn_blocking(move || ask(dialog))
        .await
        .map_err(|e| e.to_string())?
        .map(|p| p.into_path().map_err(|e| e.to_string()))
        .transpose()
}

#[tauri::command]
async fn pick_input(app: tauri::AppHandle, folder: bool) -> Result<Option<String>, String> {
    let picked = file_dialog(&app, move |d| {
        if folder {
            d.blocking_pick_folder()
        } else {
            d.add_filter(
                "Intune diagnostics / logs",
                &["zip", "cab", "log", "txt", "evtx", "reg", "xml"],
            )
            .blocking_pick_file()
        }
    })
    .await?;
    Ok(picked.map(|p| p.display().to_string()))
}

#[derive(Deserialize)]
struct OpenArgs {
    paths: Vec<String>,
    #[serde(default)]
    last_run: bool,
    /// Keep every log line (max. 300000 per file) and every ETL event.
    #[serde(default)]
    full: bool,
}

/// Analyse the given paths and return the report (masked per current setting).
#[tauri::command]
async fn open_paths(app: tauri::AppHandle, args: OpenArgs) -> Result<serde_json::Value, String> {
    let emitter = app.clone();
    let last = Mutex::new((u8::MAX, std::time::Instant::now()));
    let progress = norn_core::progress::Progress::new(move |step| {
        // at most ~10 updates per second, but every change of phase or percent
        let mut l = last.lock().unwrap_or_else(|e| e.into_inner());
        if step.percent == l.0 && l.1.elapsed().as_millis() < 100 {
            return;
        }
        *l = (step.percent, std::time::Instant::now());
        let _ = emitter.emit("load-progress", step);
    });
    let opts = analyze::Options {
        inputs: args.paths.iter().map(PathBuf::from).collect(),
        last_run: args.last_run,
        full_text: args.full,
        progress: Some(progress),
        ..Default::default()
    };
    let a = tauri::async_runtime::spawn_blocking(move || analyze::run(&opts))
        .await
        .map_err(|e| format!("Analysis aborted: {e}"))??;
    let state = app.state::<AppState>();
    let mut s = lock(&state);
    if s.analysis.is_none() {
        s.masked = true;
    }
    let mut a = a;
    if !s.names.is_empty() {
        a.apply_names(&s.names);
    }
    // the previous analysis (its in-memory contents and spill folder) is dropped here
    s.analysis = Some(a);
    s.filter_key.clear();
    s.filtered.clear();
    s.view = None;
    s.evlog = None;
    s.ev_key = None;
    s.ev_filtered.clear();
    s.search_index = None;
    report_json(&s)
}

/// Load a names file (CSV/JSON id,name, e.g. a Graph export of
/// deviceHealthScripts) and apply it to the open package and every package
/// opened later in this session. Returns the report, or null when cancelled.
#[tauri::command]
async fn load_names(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    let picked = file_dialog(&app, |d| {
        d.add_filter("Names (CSV/JSON)", &["csv", "json", "txt", "tsv"])
            .blocking_pick_file()
    })
    .await?;
    let Some(path) = picked else {
        return Ok(serde_json::Value::Null);
    };
    let names = norn_core::remediations::load_names(&path)?;
    let state = app.state::<AppState>();
    let mut s = lock(&state);
    let n = names.len();
    s.names.extend(names.clone());
    if let Some(a) = s.analysis.as_mut() {
        a.apply_names(&names);
    }
    let mut v = if s.analysis.is_some() {
        report_json(&s)?
    } else {
        serde_json::json!({})
    };
    v["names_loaded"] = serde_json::json!(n);
    Ok(v)
}

#[tauri::command]
fn explorer_tree(state: State<'_, AppState>) -> Result<Vec<explore::TreeItem>, String> {
    let s = lock(&state);
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    Ok(explore::tree(a, s.masked))
}

/// Open a file of the package in the reader; rows come page by page.
#[tauri::command]
async fn explorer_open(app: tauri::AppHandle, id: usize) -> Result<explore::FileView, String> {
    let app2 = app.clone();
    let view = tauri::async_runtime::spawn_blocking(move || {
        let state = app2.state::<AppState>();
        let s = lock(&state);
        let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
        explore::open(a, id, s.masked)
    })
    .await
    .map_err(|e| e.to_string())??;
    let state = app.state::<AppState>();
    let mut s = lock(&state);
    let mut view = view;
    let rows = std::mem::take(&mut view.rows);
    let meta = view.clone();
    view.rows = rows;
    s.view = Some(view);
    Ok(meta)
}

#[tauri::command]
fn explorer_rows(
    state: State<'_, AppState>,
    offset: usize,
    limit: usize,
) -> Result<Vec<explore::Row>, String> {
    let s = lock(&state);
    let v = s.view.as_ref().ok_or("No file opened")?;
    Ok(v.rows
        .iter()
        .skip(offset)
        .take(limit.min(MAX_PAGE))
        .cloned()
        .collect())
}

#[tauri::command]
fn explorer_search(state: State<'_, AppState>, text: String) -> Vec<usize> {
    let s = lock(&state);
    s.view
        .as_ref()
        .map(|v| explore::search(v, &text))
        .unwrap_or_default()
}

/// Search every file of the package (text, registry, XML, decoded evtx/ETL,
/// raw strings in binaries).
#[tauri::command]
async fn explorer_search_all(
    app: tauri::AppHandle,
    text: String,
) -> Result<search::Results, String> {
    tauri::async_runtime::spawn_blocking(move || {
        let state = app.state::<AppState>();
        let mut s = lock(&state);
        if s.search_index.is_none() {
            let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
            s.search_index = Some(std::sync::Arc::new(search::Index::build(a)));
        }
        let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
        Ok(search::search(
            a,
            s.search_index.as_deref(),
            &text,
            s.masked,
        ))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn explorer_detail(state: State<'_, AppState>, pos: usize) -> Result<explore::RowDetail, String> {
    let s = lock(&state);
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let v = s.view.as_ref().ok_or("No file opened")?;
    explore::row_detail(a, v, pos, s.masked).ok_or_else(|| "Row not found".into())
}

#[derive(Serialize)]
struct Located {
    id: usize,
    line: usize,
}

/// Explorer file and line of an event (jump from a finding or the log view).
#[tauri::command]
fn explorer_locate(state: State<'_, AppState>, idx: usize) -> Option<Located> {
    let s = lock(&state);
    let a = s.analysis.as_ref()?;
    explore::locate_event(a, idx).map(|(id, line)| Located { id, line })
}

/// Row position of a line in the open file (nearest at or after it).
#[tauri::command]
fn explorer_pos(state: State<'_, AppState>, line: usize) -> Option<usize> {
    let s = lock(&state);
    let v = s.view.as_ref()?;
    v.rows.iter().position(|r| r.line >= line)
}

#[derive(Serialize)]
struct EvSummary {
    records: usize,
    files: usize,
    errors: usize,
    truncated: bool,
    /// Records per level 1..=5 (index 0 unused).
    levels: [usize; 6],
    providers: Vec<(String, usize)>,
}

/// Read every evtx record of the package (once) and describe the result.
#[tauri::command]
async fn evlog_load(app: tauri::AppHandle) -> Result<EvSummary, String> {
    let app2 = app.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let state = app2.state::<AppState>();
        let mut s = lock(&state);
        if s.evlog.is_none() {
            let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
            let l = eventlog::collect(a);
            s.evlog = Some(l);
            s.ev_key = None;
        }
        let l = s.evlog.as_ref().expect("event logs");
        Ok(EvSummary {
            records: l.records.len(),
            files: l.files,
            errors: l.errors,
            truncated: l.truncated,
            levels: eventlog::level_counts(&l.records),
            providers: eventlog::providers(&l.records),
        })
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
struct EvRow {
    pos: usize,
    time: Option<String>,
    level: u8,
    level_name: &'static str,
    provider: String,
    channel: String,
    event_id: u64,
    file_id: usize,
    file: String,
    record: usize,
    text: String,
}

#[derive(Serialize)]
struct EvPage {
    total: usize,
    offset: usize,
    rows: Vec<EvRow>,
}

#[tauri::command]
fn evlog_query(
    state: State<'_, AppState>,
    mut q: eventlog::Query,
    offset: usize,
    limit: usize,
) -> Result<EvPage, String> {
    let mut s = lock(&state);
    let s = &mut *s;
    q.unmasked = !s.masked;
    let l = s.evlog.as_ref().ok_or("Event logs not loaded")?;
    if s.ev_key.as_ref() != Some(&q) {
        s.ev_filtered = eventlog::query(&l.records, &q)?;
        s.ev_key = Some(q);
    }
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let mask = |t: &str| {
        if s.masked {
            a.masker.mask(t)
        } else {
            t.to_string()
        }
    };
    let rows = s
        .ev_filtered
        .iter()
        .enumerate()
        .skip(offset)
        .take(limit.min(MAX_PAGE))
        .map(|(pos, &i)| {
            let r = &l.records[i];
            EvRow {
                pos,
                time: r
                    .time
                    .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f").to_string()),
                level: r.level,
                level_name: eventlog::level_name(r.level),
                provider: mask(&r.provider),
                channel: mask(&r.channel),
                event_id: r.event_id,
                file_id: r.file_id,
                file: if s.masked {
                    a.masker.mask_path(&r.file)
                } else {
                    r.file.clone()
                },
                record: r.record,
                text: row_text(r.text(s.masked), ROW_TEXT, &|t| later::finish(&mask(t))),
            }
        })
        .collect();
    Ok(EvPage {
        total: s.ev_filtered.len(),
        offset,
        rows,
    })
}

/// Full message of one row of the current Event Logs result.
#[tauri::command]
fn evlog_detail(state: State<'_, AppState>, pos: usize) -> Result<String, String> {
    let s = lock(&state);
    let l = s.evlog.as_ref().ok_or("Event logs not loaded")?;
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let i = *s.ev_filtered.get(pos).ok_or("Row not found")?;
    let r = &l.records[i];
    let text = format!(
        "{} · {} · Event ID {} · {} · {} #{}\n{}",
        r.time
            .map(|t| t.format("%Y-%m-%d %H:%M:%S%.3f UTC").to_string())
            .unwrap_or_default(),
        eventlog::level_name(r.level),
        r.event_id,
        r.provider,
        r.file,
        r.record,
        r.text(s.masked).replace("; ", "\n")
    );
    let text = if s.masked { a.masker.mask(&text) } else { text };
    Ok(later::finish(&text))
}

/// Most rows copied at once.
const MAX_COPY: usize = 5000;

/// Selected rows of the current Event Logs result as text: `format` "text" =
/// Event Viewer "Copy details as text" (one block per event), "tsv" = tab
/// separated with a header. With Mask on the values are masked unless the
/// window shows real values ("reveal", `real`); secrets stay hidden then, too.
#[tauri::command]
fn evlog_copy(
    state: State<'_, AppState>,
    positions: Vec<usize>,
    format: String,
    real: bool,
) -> Result<String, String> {
    let s = lock(&state);
    let l = s.evlog.as_ref().ok_or("Event logs not loaded")?;
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let mut pos = positions;
    pos.sort_unstable();
    pos.dedup();
    let recs: Vec<&eventlog::Record> = pos
        .iter()
        .filter_map(|p| s.ev_filtered.get(*p))
        .take(MAX_COPY)
        .map(|&i| &l.records[i])
        .collect();
    let text = if format == "tsv" {
        let mut out = vec![eventlog::TSV_HEADER.to_string()];
        out.extend(recs.iter().map(|r| eventlog::tsv_line(r, s.masked)));
        out.join("\n") + "\n"
    } else {
        recs.iter()
            .map(|r| eventlog::details_text(r, s.masked))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let text = if s.masked && !real {
        a.masker.mask(&text)
    } else {
        text
    };
    Ok(later::finish(&text))
}

fn report_json(s: &Session) -> Result<serde_json::Value, String> {
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let r = report::build(a, s.masked);
    serde_json::to_value(&r).map_err(|e| e.to_string())
}

#[tauri::command]
fn set_mask(state: State<'_, AppState>, masked: bool) -> Result<serde_json::Value, String> {
    let mut s = lock(&state);
    s.masked = masked;
    s.view = None;
    report_json(&s)
}

/// Key facts with the real names for the coordinates bar: copy buttons and "reveal"
/// use them even with Mask on. They never go into the (masked) report JSON or
/// an export.
#[tauri::command]
fn coords_real(state: State<'_, AppState>) -> Result<Vec<norn_core::coords::Coord>, String> {
    let s = lock(&state);
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    Ok(a.coords.clone())
}

/// Placeholder -> real value of the current analysis for "reveal" in the
/// window. Never part of a report, an export or the report JSON; empty
/// with Mask off.
#[tauri::command]
fn mask_map(state: State<'_, AppState>) -> Result<Vec<(String, String)>, String> {
    let s = lock(&state);
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    Ok(a.masker.reveal_map())
}

#[derive(Deserialize)]
struct Query {
    #[serde(default)]
    text: String,
    #[serde(default)]
    sources: Vec<String>,
    /// 0 = all, 1 = warnings and errors, 2 = errors only
    #[serde(default)]
    min_level: u8,
    offset: usize,
    limit: usize,
}

#[derive(Serialize)]
struct Row {
    idx: usize,
    time: Option<String>,
    source: String,
    component: String,
    thread: String,
    level: &'static str,
    file: String,
    line: usize,
    text: String,
}

#[derive(Serialize)]
struct Page {
    total: usize,
    offset: usize,
    rows: Vec<Row>,
}

fn level_str(l: Level) -> &'static str {
    match l {
        Level::Info => "info",
        Level::Warning => "warning",
        Level::Error => "error",
    }
}

/// The first line of `s` for a row of a list, at most `max` bytes. Masked first:
/// a name that is cut in two is no longer found.
fn row_text(s: &str, max: usize, mask: &dyn Fn(&str) -> String) -> String {
    let first = s.lines().next().unwrap_or("");
    let first = mask(first);
    if first.len() <= max {
        return first;
    }
    let mut end = max;
    while !first.is_char_boundary(end) {
        end -= 1;
    }
    // a placeholder stays whole or goes
    let mut row = norn_core::model::cut(&first, first[..end].chars().count());
    row.push('…');
    row
}

fn refilter(s: &mut Session, q: &Query) {
    let key = format!(
        "{}\u{1}{}\u{1}{}\u{1}{}",
        q.text,
        q.sources.join("\u{2}"),
        q.min_level,
        s.masked
    );
    if key == s.filter_key && !s.filtered.is_empty() {
        return;
    }
    let Some(a) = s.analysis.as_ref() else { return };
    let needle = q.text.to_lowercase();
    let min = match q.min_level {
        2 => Level::Error,
        1 => Level::Warning,
        _ => Level::Info,
    };
    s.filtered = a
        .events
        .iter()
        .filter(|e| e.level >= min)
        .filter(|e| q.sources.is_empty() || q.sources.contains(&e.source))
        .filter(|e| {
            needle.is_empty()
                || e.text(s.masked).to_lowercase().contains(&needle)
                || e.component.to_lowercase().contains(&needle)
        })
        .map(|e| e.idx)
        .collect();
    s.filter_key = key;
}

#[tauri::command]
fn log_query(state: State<'_, AppState>, q: Query) -> Result<Page, String> {
    let mut s = lock(&state);
    refilter(&mut s, &q);
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let total = s.filtered.len();
    let limit = q.limit.min(MAX_PAGE);
    let mask = |t: &str| {
        if s.masked {
            a.masker.mask(t)
        } else {
            t.to_string()
        }
    };
    let rows = s
        .filtered
        .iter()
        .skip(q.offset)
        .take(limit)
        .filter_map(|&i| a.events.get(i))
        .map(|e| Row {
            idx: e.idx,
            time: report::fmt_time(a, e.idx),
            source: if s.masked {
                a.masker.mask_file_name(&e.source)
            } else {
                e.source.clone()
            },
            component: e.component.clone(),
            thread: e.thread.clone(),
            level: level_str(e.level),
            file: if s.masked {
                a.masker.mask_path(&e.file)
            } else {
                e.file.clone()
            },
            line: e.line,
            text: row_text(e.text(s.masked), ROW_TEXT, &mask),
        })
        .collect();
    Ok(Page {
        total,
        offset: q.offset,
        rows,
    })
}

/// Position of event `idx` in the current filter (None if filtered out).
#[tauri::command]
fn log_locate(state: State<'_, AppState>, idx: usize) -> Option<usize> {
    let s = lock(&state);
    if s.filter_key.is_empty() {
        return s
            .analysis
            .as_ref()
            .and_then(|a| (idx < a.events.len()).then_some(idx));
    }
    s.filtered.binary_search(&idx).ok()
}

#[derive(Serialize)]
struct SourceCount {
    source: String,
    /// Name to show; `source` is the value of the filter.
    label: String,
    events: usize,
}

#[tauri::command]
fn log_sources(state: State<'_, AppState>) -> Vec<SourceCount> {
    let s = lock(&state);
    let mut m: std::collections::BTreeMap<&str, usize> = Default::default();
    if let Some(a) = s.analysis.as_ref() {
        for e in &a.events {
            *m.entry(e.source.as_str()).or_default() += 1;
        }
    }
    m.into_iter()
        .map(|(k, v)| SourceCount {
            source: k.to_string(),
            label: match s.analysis.as_ref() {
                Some(a) if s.masked => a.masker.mask_file_name(k),
                _ => k.to_string(),
            },
            events: v,
        })
        .collect()
}

#[derive(Serialize)]
struct Detail {
    idx: usize,
    time: Option<String>,
    source: String,
    file: String,
    line: usize,
    /// File, channel/provider and line, masked like the rest.
    origin: norn_core::model::SourceRef,
    component: String,
    thread: String,
    level: &'static str,
    text: String,
    subject: Option<String>,
    codes: Vec<norn_core::model::CodeInfo>,
}

#[tauri::command]
fn event_detail(state: State<'_, AppState>, idx: usize) -> Result<Detail, String> {
    let s = lock(&state);
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let e = a.events.get(idx).ok_or("Entry not found")?;
    let mask = |t: &str| {
        if s.masked {
            a.masker.mask(t)
        } else {
            t.to_string()
        }
    };
    let mut codes_out = Vec::new();
    for c in codes::extract_codes(&e.message) {
        codes_out.extend(codes::db().explain(c).into_iter().take(3));
    }
    Ok(Detail {
        idx,
        time: report::fmt_time(a, idx),
        source: if s.masked {
            a.masker.mask_file_name(&e.source)
        } else {
            e.source.clone()
        },
        file: if s.masked {
            a.masker.mask_path(&e.file)
        } else {
            e.file.clone()
        },
        line: e.line,
        origin: report::origin(a, idx, s.masked),
        component: e.component.clone(),
        thread: e.thread.clone(),
        level: level_str(e.level),
        text: mask(e.text(s.masked)),
        subject: a
            .subject
            .get(idx)
            .cloned()
            .flatten()
            .map(|id| mask(&a.subject_label(&id))),
        codes: codes_out,
    })
}

#[tauri::command]
fn lookup_code(code: String) -> Vec<norn_core::model::CodeInfo> {
    codes::parse_code(&code)
        .map(|c| codes::db().explain(c))
        .unwrap_or_default()
}

/// A report ready to be saved.
#[derive(Debug)]
struct Export {
    body: String,
    ext: &'static str,
    file_name: String,
}

fn render_export(s: &Session, format: &str, masked: bool) -> Result<Export, String> {
    let a = s.analysis.as_ref().ok_or("Nothing opened yet")?;
    let r = report::build(a, masked);
    let (body, ext) = match format {
        "html" => (render::html(&r), "html"),
        "md" => (render::markdown(&r), "md"),
        "json" => (report::to_json(&r), "json"),
        other => return Err(format!("unknown format {other}")),
    };
    Ok(Export {
        body,
        ext,
        file_name: format!("{}.{ext}", report::file_stem(&r)),
    })
}

fn save_export(path: &std::path::Path, body: &str) -> Result<String, String> {
    std::fs::write(path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(path.display().to_string())
}

/// Save the report where the user says. It is complete before the dialog
/// opens: the file holds the package of the click, `masked` as the window
/// showed it then, whatever is opened or switched while the dialog waits.
/// Closing the window closes the dialog, too, and writes nothing. Returns the
/// path, or null when cancelled.
#[tauri::command]
async fn export(
    app: tauri::AppHandle,
    format: String,
    masked: bool,
) -> Result<Option<String>, String> {
    let app2 = app.clone();
    let x = tauri::async_runtime::spawn_blocking(move || {
        render_export(&lock(&app2.state::<AppState>()), &format, masked)
    })
    .await
    .map_err(|e| e.to_string())??;
    let (file_name, ext) = (x.file_name, x.ext);
    let picked = file_dialog(&app, move |d| {
        d.set_file_name(file_name)
            .add_filter(ext, &[ext])
            .blocking_save_file()
    })
    .await?;
    let Some(path) = picked else {
        return Ok(None);
    };
    tauri::async_runtime::spawn_blocking(move || save_export(&path, &x.body))
        .await
        .map_err(|e| e.to_string())?
        .map(Some)
}

#[derive(Serialize)]
struct UpdateInfo {
    current: &'static str,
    latest: String,
    newer: bool,
}

#[tauri::command]
async fn check_update(app: tauri::AppHandle) -> Result<UpdateInfo, String> {
    let av = tauri::async_runtime::spawn_blocking(|| update::check(update::Role::App))
        .await
        .map_err(|e| e.to_string())??;
    let info = UpdateInfo {
        current: norn_core::VERSION,
        latest: av.tag.clone(),
        newer: av.newer,
    };
    let state = app.state::<AppState>();
    lock(&state).update = Some(av);
    Ok(info)
}

#[tauri::command]
async fn apply_update(app: tauri::AppHandle) -> Result<String, String> {
    let av = {
        let state = app.state::<AppState>();
        let s = lock(&state);
        s.update.clone().ok_or("Check for updates first")?
    };
    if !av.newer {
        return Err("Already up to date".into());
    }
    tauri::async_runtime::spawn_blocking(move || update::apply(&av))
        .await
        .map_err(|e| e.to_string())?
}

/// Open a documentation link in the default browser (https only).
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c == '"') {
        return Err("https links only".into());
    }
    #[cfg(windows)]
    let r = std::process::Command::new("rundll32")
        .args(["url.dll,FileProtocolHandler", &url])
        .spawn();
    #[cfg(target_os = "macos")]
    let r = std::process::Command::new("open").arg(&url).spawn();
    #[cfg(all(unix, not(target_os = "macos")))]
    let r = std::process::Command::new("xdg-open").arg(&url).spawn();
    r.map(|_| ()).map_err(|e| e.to_string())
}

fn main() {
    // A path given on the command line (file dropped onto the exe, "Open with").
    let startup = std::env::args()
        .skip(1)
        .find(|a| !a.starts_with('-') && std::path::Path::new(a).exists());
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(AppState {
            session: Mutex::new(Session {
                masked: true,
                ..Default::default()
            }),
            startup: Mutex::new(startup),
        })
        .invoke_handler(tauri::generate_handler![
            hello,
            pick_input,
            load_names,
            open_paths,
            set_mask,
            coords_real,
            mask_map,
            evlog_copy,
            log_query,
            log_locate,
            log_sources,
            event_detail,
            lookup_code,
            export,
            check_update,
            apply_update,
            open_url,
            explorer_tree,
            explorer_open,
            explorer_rows,
            explorer_search,
            explorer_search_all,
            explorer_detail,
            explorer_locate,
            explorer_pos,
            evlog_load,
            evlog_query,
            evlog_detail
        ])
        .build(tauri::generate_context!())
        .expect("norn-trace window failed to start");
    app.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            // Drop the analysis: removes its temporary work directory.
            let state = handle.state::<AppState>();
            let mut s = lock(&state);
            s.view = None;
            s.evlog = None;
            s.search_index = None;
            s.analysis = None;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_keeps_first_line_and_char_boundary() {
        let row = |s: &str, max| row_text(s, max, &|t: &str| t.to_string());
        assert_eq!(row("a\nb", 10), "a");
        let s = "ä".repeat(10);
        assert_eq!(row(&s, 5), "ää…");
        assert_eq!(row(&s, 20), s);
    }

    /// Cut off first, a name loses its end and is no longer found (#143).
    #[test]
    fn a_row_is_masked_before_it_is_cut() {
        let mask = |s: &str| s.replace("Kim", "<user-1>");
        for fill in 0..30 {
            let row = row_text(&format!("{}Kim done", "x".repeat(fill)), 20, &mask);
            assert!(!row.contains("K") && !row.ends_with("<…"), "{row}");
            assert_eq!(row.contains('<'), row.contains("<user-1>"), "{row}");
            assert!(row.len() <= 20 + '…'.len_utf8(), "{row}");
        }
    }

    /// A command that is not `async` runs on the main thread; one that waits
    /// for a file dialog there stops the window (#131).
    #[test]
    fn file_dialogs_never_wait_on_the_main_thread() {
        let code = include_str!("main.rs")
            .split("#[cfg(test)]")
            .next()
            .unwrap_or_default();
        let mut asking = 0;
        for part in code.split("#[tauri::command]").skip(1) {
            // up to the end of the function
            let body = part.split("\n}\n").next().unwrap_or_default();
            let blocking = body.matches(".blocking_").count();
            if blocking == 0 {
                continue;
            }
            asking += blocking;
            let name = body.trim_start().lines().next().unwrap_or_default();
            assert!(name.starts_with("async fn "), "{name}");
            assert!(body.contains("file_dialog(&app, "), "{name}");
            assert!(!body.contains(".dialog()"), "{name}");
        }
        assert_eq!(asking, 4, "Open, Folder, names file, Export");
        assert_eq!(code.matches(".blocking_").count(), asking);
    }

    #[test]
    fn an_export_is_masked_as_asked_and_errors_name_the_file() {
        let dir = std::env::temp_dir().join(format!("norn-app-export-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("folder");
        let log = dir.join("sample.log");
        std::fs::write(&log, "2026-01-02 03:04:05 error 0x80070005\n").expect("log");
        let opts = analyze::Options {
            inputs: vec![log],
            ..Default::default()
        };
        let mut s = Session {
            // the setting of the window is not asked, the one of the click counts
            masked: true,
            ..Default::default()
        };
        assert!(render_export(&s, "json", true).is_err(), "nothing opened");
        s.analysis = Some(analyze::run(&opts).expect("analysis"));
        for masked in [true, false] {
            let x = render_export(&s, "json", masked).expect("json");
            let v: serde_json::Value = serde_json::from_str(&x.body).expect("valid JSON");
            assert_eq!(v["masked"], masked);
            assert!(x.file_name.ends_with(".json"), "{}", x.file_name);
        }
        assert!(render_export(&s, "html", true)
            .expect("html")
            .body
            .contains("<html"));
        assert!(render_export(&s, "md", true).expect("md").ext == "md");
        assert!(render_export(&s, "pdf", true).unwrap_err().contains("pdf"));

        let file = dir.join("out.json");
        assert_eq!(
            save_export(&file, "{}"),
            Ok(file.display().to_string()),
            "saved"
        );
        assert_eq!(std::fs::read_to_string(&file).expect("file"), "{}");
        let none = dir.join("no-folder").join("out.json");
        let err = save_export(&none, "{}").unwrap_err();
        assert!(err.starts_with(&none.display().to_string()), "{err}");
        s.analysis = None;
        let _ = std::fs::remove_dir_all(&dir);
    }
}
