//! norn-trace window: a thin Tauri 2 shell around norn-core.
//!
//! The frontend (vanilla HTML/CSS/JS in `ui/`) asks for data page by page;
//! the analysis lives here in memory. Nothing leaves the machine except the
//! update check (GitHub releases) when the user presses the button.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use norn_core::analyze::{self, Analysis};
use norn_core::model::Level;
use norn_core::{codes, explore, render, report, update};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Mutex;
use tauri::{Manager, State};
use tauri_plugin_dialog::DialogExt;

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

#[tauri::command]
fn pick_input(app: tauri::AppHandle, folder: bool) -> Option<String> {
    let d = app.dialog().file();
    let picked = if folder {
        d.blocking_pick_folder()
    } else {
        d.add_filter(
            "Intune-Diagnose / Logs",
            &["zip", "cab", "log", "txt", "evtx", "reg", "xml"],
        )
        .blocking_pick_file()
    };
    picked
        .and_then(|p| p.into_path().ok())
        .map(|p| p.display().to_string())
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
    let opts = analyze::Options {
        inputs: args.paths.iter().map(PathBuf::from).collect(),
        last_run: args.last_run,
        full_text: args.full,
        ..Default::default()
    };
    let a = tauri::async_runtime::spawn_blocking(move || analyze::run(&opts))
        .await
        .map_err(|e| format!("Analyse abgebrochen: {e}"))??;
    let state = app.state::<AppState>();
    let mut s = lock(&state);
    if s.analysis.is_none() {
        s.masked = true;
    }
    // the previous analysis (its in-memory contents and spill folder) is dropped here
    s.analysis = Some(a);
    s.filter_key.clear();
    s.filtered.clear();
    s.view = None;
    report_json(&s)
}

#[tauri::command]
fn explorer_tree(state: State<'_, AppState>) -> Result<Vec<explore::TreeItem>, String> {
    let s = lock(&state);
    let a = s.analysis.as_ref().ok_or("Noch nichts geöffnet")?;
    Ok(explore::tree(a, s.masked))
}

/// Open a file of the package in the reader; rows come page by page.
#[tauri::command]
async fn explorer_open(app: tauri::AppHandle, id: usize) -> Result<explore::FileView, String> {
    let app2 = app.clone();
    let view = tauri::async_runtime::spawn_blocking(move || {
        let state = app2.state::<AppState>();
        let s = lock(&state);
        let a = s.analysis.as_ref().ok_or("Noch nichts geöffnet")?;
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
    let v = s.view.as_ref().ok_or("keine Datei geöffnet")?;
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

#[tauri::command]
fn explorer_detail(state: State<'_, AppState>, pos: usize) -> Result<explore::RowDetail, String> {
    let s = lock(&state);
    let a = s.analysis.as_ref().ok_or("Noch nichts geöffnet")?;
    let v = s.view.as_ref().ok_or("keine Datei geöffnet")?;
    explore::row_detail(a, v, pos, s.masked).ok_or_else(|| "Zeile nicht gefunden".into())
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

fn report_json(s: &Session) -> Result<serde_json::Value, String> {
    let a = s.analysis.as_ref().ok_or("Noch nichts geöffnet")?;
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

fn cut(s: &str, max: usize) -> String {
    let first = s.lines().next().unwrap_or("");
    if first.len() <= max {
        return first.to_string();
    }
    let mut end = max;
    while !first.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &first[..end])
}

fn refilter(s: &mut Session, q: &Query) {
    let key = format!(
        "{}\u{1}{}\u{1}{}",
        q.text,
        q.sources.join("\u{2}"),
        q.min_level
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
                || e.message.to_lowercase().contains(&needle)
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
    let a = s.analysis.as_ref().ok_or("Noch nichts geöffnet")?;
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
            source: e.source.clone(),
            component: e.component.clone(),
            thread: e.thread.clone(),
            level: level_str(e.level),
            file: mask(&e.file),
            line: e.line,
            text: mask(&cut(&e.message, ROW_TEXT)),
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
    let a = s.analysis.as_ref().ok_or("Noch nichts geöffnet")?;
    let e = a.events.get(idx).ok_or("Eintrag nicht gefunden")?;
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
        source: e.source.clone(),
        file: mask(&e.file),
        line: e.line,
        component: e.component.clone(),
        thread: e.thread.clone(),
        level: level_str(e.level),
        text: mask(&e.message),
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

#[tauri::command]
fn export(app: tauri::AppHandle, format: String) -> Result<Option<String>, String> {
    let (body, ext) = {
        let state = app.state::<AppState>();
        let s = lock(&state);
        let a = s.analysis.as_ref().ok_or("Noch nichts geöffnet")?;
        let r = report::build(a, s.masked);
        match format.as_str() {
            "html" => (render::html(&r), "html"),
            "md" => (render::markdown(&r), "md"),
            "json" => (report::to_json(&r), "json"),
            other => return Err(format!("unbekanntes Format {other}")),
        }
    };
    let Some(path) = app
        .dialog()
        .file()
        .set_file_name(format!("norn-trace-report.{ext}"))
        .add_filter(ext, &[ext])
        .blocking_save_file()
    else {
        return Ok(None);
    };
    let path = path.into_path().map_err(|e| e.to_string())?;
    std::fs::write(&path, body).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(Some(path.display().to_string()))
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
        s.update.clone().ok_or("Erst nach Updates suchen")?
    };
    if !av.newer {
        return Err("Bereits aktuell".into());
    }
    tauri::async_runtime::spawn_blocking(move || update::apply(&av))
        .await
        .map_err(|e| e.to_string())?
}

/// Open a documentation link in the default browser (https only).
#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c == '"') {
        return Err("nur https-Links".into());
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
            open_paths,
            set_mask,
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
            explorer_detail,
            explorer_locate,
            explorer_pos
        ])
        .build(tauri::generate_context!())
        .expect("norn-trace window failed to start");
    app.run(|handle, event| {
        if let tauri::RunEvent::Exit = event {
            // Drop the analysis: removes its temporary work directory.
            let state = handle.state::<AppState>();
            let mut s = lock(&state);
            s.view = None;
            s.analysis = None;
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cut_keeps_first_line_and_char_boundary() {
        assert_eq!(cut("a\nb", 10), "a");
        let s = "ä".repeat(10);
        assert!(cut(&s, 5).ends_with('…'));
    }
}
