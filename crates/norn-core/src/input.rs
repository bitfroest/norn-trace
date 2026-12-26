//! Input collection: folders, single files, Intune "Collect diagnostics" ZIPs,
//! nested ZIP/CAB archives. Archives are unpacked in memory; the parsers work
//! on the bytes. Every member of the package is kept for the Explorer view:
//! in memory up to a budget ([`MemLimits`]), beyond it in a temporary spill
//! folder that is removed with the analysis; with `--keep-extracted DIR` all
//! members are written to that folder instead. The parsers use the same copy:
//! what is beyond the budget is read from disk when it is parsed (a spilled or
//! kept member, a file of an input folder). The command line without
//! `--keep-extracted` writes nothing to disk: beyond the budget it holds the
//! members of an archive deflated.

use crate::model::{Gap, GapKind};
use crate::text::decode_name;
use regex::Regex;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

/// Files larger than this are not read (reported as gap).
pub const MAX_FILE: u64 = 400 * 1024 * 1024;
/// Largest cached remediation script kept for the report.
const MAX_SCRIPT: usize = 1024 * 1024;
const MAX_DEPTH: usize = 4;

/// Memory budget for the unpacked package (Explorer contents and the bytes the
/// parsers wait for).
#[derive(Debug, Clone, Copy)]
pub struct MemLimits {
    /// All members held in memory together.
    pub total: u64,
    /// One member; larger ones go to the spill folder.
    pub file: u64,
}

impl Default for MemLimits {
    fn default() -> Self {
        MemLimits::from_total_mb(512)
    }
}

impl MemLimits {
    /// Budget of `mb` MB in total, one file at most a quarter of it.
    pub fn from_total_mb(mb: u64) -> MemLimits {
        let total = mb.saturating_mul(1024 * 1024);
        MemLimits {
            total,
            file: total / 4,
        }
    }
}

/// Bytes of a member of the package.
#[derive(Debug, Clone, Default)]
pub enum Content {
    /// Held in memory (shared with the parsers).
    Mem(Arc<Vec<u8>>),
    /// On disk: original input file, spill folder or `--keep-extracted` folder.
    Disk(PathBuf),
    /// Deflated in memory, and its size: beyond the budget where nothing is
    /// written to disk.
    Packed(Arc<Vec<u8>>, usize),
    /// Was on disk and could not be read; why.
    Lost(String),
    /// Not available (too big, unreadable, or not kept).
    #[default]
    None,
}

impl Content {
    /// Read the bytes (memory: shared, disk: read now).
    pub fn bytes(&self) -> Result<Arc<Vec<u8>>, String> {
        match self {
            Content::Mem(d) => Ok(d.clone()),
            Content::Disk(p) => std::fs::read(p)
                .map(Arc::new)
                .map_err(|e| format!("{UNREADABLE}{e}")),
            Content::Packed(packed, size) => {
                let mut data = Vec::with_capacity(*size);
                (flate2::read::DeflateDecoder::new(&packed[..]).read_to_end(&mut data))
                    .map(|_| Arc::new(data))
                    .map_err(|e| format!("{UNREADABLE}{e}"))
            }
            Content::Lost(why) => Err(why.clone()),
            Content::None => Err("content not available (too large or not extractable)".into()),
        }
    }
    pub fn disk(&self) -> Option<&Path> {
        match self {
            Content::Disk(p) => Some(p),
            _ => None,
        }
    }
    /// Where the bytes in memory are: the same for a file of the bundle and
    /// its entry in the tree.
    pub fn address(&self) -> Option<usize> {
        match self {
            Content::Mem(d) => Some(Arc::as_ptr(d) as usize),
            _ => None,
        }
    }
    pub fn in_memory(&self) -> bool {
        matches!(self, Content::Mem(_))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    Log,
    Evtx,
    Reg,
    ResultsXml,
    Etl,
    /// XML/JSON/HTML/CSV reports: no events, but state facts (OS version)
    /// and the full-text search.
    Data,
}

#[derive(Debug)]
pub struct BundleFile {
    /// Path inside the bundle, archive levels separated by '/'.
    pub path: String,
    pub kind: FileKind,
    pub size: u64,
    /// Shared with the tree entry of the Explorer (no copy). Gone after the
    /// analysis has read the file, see [`crate::analyze::run`].
    pub content: Content,
}

/// One file of the unpacked package (relevant or not).
#[derive(Debug, Clone, serde::Serialize)]
pub struct TreeEntry {
    /// Path inside the bundle, archive levels separated by '/'.
    pub path: String,
    pub size: u64,
    /// log | evtx | etl | reg | results.xml | other
    pub kind: &'static str,
    /// The bytes of the file (memory, disk or not available).
    #[serde(skip)]
    pub content: Content,
}

pub fn kind_label(k: Option<FileKind>) -> &'static str {
    match k {
        Some(FileKind::Log) => "log",
        Some(FileKind::Evtx) => "evtx",
        Some(FileKind::Etl) => "etl",
        Some(FileKind::Reg) => "reg",
        Some(FileKind::ResultsXml) => "results.xml",
        Some(FileKind::Data) => "data",
        None => "other",
    }
}

/// Folder for unpacked members: the spill folder for members beyond the
/// memory budget (temporary, removed when the value is dropped; only this
/// folder, which norn-trace created itself) or the `--keep-extracted` folder
/// (kept).
#[derive(Debug)]
pub struct WorkDir {
    pub path: std::path::PathBuf,
    pub keep: bool,
    /// Paths given out, in lower case: "A.log" and "a.log" are one file on
    /// Windows, and the parsers read the members from here.
    used: std::collections::HashSet<String>,
    pub errors: usize,
    pub first_error: Option<String>,
    pub bytes: u64,
    /// Open marker file of a temporary folder: on Windows an open file cannot
    /// be removed, so another instance never sweeps a folder still in use.
    lock: Option<std::fs::File>,
}

impl WorkDir {
    /// Fresh temporary directory below the system temp folder. Spill folders
    /// left behind by a crashed run (older than a day) are removed first.
    pub fn temp() -> Result<WorkDir, String> {
        let base = std::env::temp_dir();
        sweep_stale(&base, std::time::Duration::from_secs(24 * 3600));
        for n in 0..100u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.subsec_nanos())
                .unwrap_or(0);
            let p = base.join(format!(
                "norn-trace-{}-{:08x}{}",
                std::process::id(),
                nanos,
                n
            ));
            // create_dir fails if it exists: the directory is always our own
            if create_private_dir(&p).is_ok() {
                let marker = p.join(MARKER);
                let _ = std::fs::write(&marker, b"norn-trace spill folder\n");
                let mut w = WorkDir::new(p, false);
                w.lock = std::fs::File::open(&marker).ok();
                return Ok(w);
            }
        }
        Err("could not create a temporary working directory".into())
    }

    /// Directory given by the user: must be new or empty; never removed.
    pub fn keep_at(p: &Path) -> Result<WorkDir, String> {
        if p.exists() {
            let empty = std::fs::read_dir(p)
                .map_err(|e| format!("{}: {e}", p.display()))?
                .next()
                .is_none();
            if !empty {
                return Err(format!(
                    "--keep-extracted: folder {} is not empty",
                    p.display()
                ));
            }
        } else {
            std::fs::create_dir_all(p).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        Ok(WorkDir::new(p.to_path_buf(), true))
    }

    fn new(path: std::path::PathBuf, keep: bool) -> WorkDir {
        WorkDir {
            path,
            keep,
            used: Default::default(),
            errors: 0,
            first_error: None,
            bytes: 0,
            lock: None,
        }
    }

    /// Disk path for a bundle path (components made safe for every OS).
    fn target(&mut self, logical: &str) -> std::path::PathBuf {
        let mut p = self.path.clone();
        for c in logical.split('/').filter(|c| !c.is_empty()) {
            p.push(safe_component(c));
        }
        let mut cand = p.clone();
        let mut n = 2;
        let key = |p: &Path| p.to_string_lossy().to_lowercase();
        while self.used.contains(&key(&cand)) {
            let name = p
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            cand = p.with_file_name(format!("{name}~{n}"));
            n += 1;
        }
        self.used.insert(key(&cand));
        cand
    }

    /// Write one member; returns its disk path.
    fn write(&mut self, logical: &str, data: &[u8]) -> Option<std::path::PathBuf> {
        let t = self.target(logical);
        let res = t
            .parent()
            .map(std::fs::create_dir_all)
            .unwrap_or(Ok(()))
            .and_then(|_| std::fs::write(&t, data));
        match res {
            Ok(()) => {
                self.bytes += data.len() as u64;
                Some(t)
            }
            Err(e) => {
                self.errors += 1;
                if self.first_error.is_none() {
                    self.first_error = Some(format!("{logical}: {e}"));
                }
                None
            }
        }
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        if !self.keep {
            drop(self.lock.take());
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}

/// Create a folder only this user can open. On Windows the temp folder is
/// below the profile of the user and hands its permissions down.
fn create_private_dir(p: &Path) -> std::io::Result<()> {
    #[allow(unused_mut)]
    let mut dir = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut dir, 0o700);
    dir.create(p)
}

/// Marker file in every temporary folder of norn-trace.
const MARKER: &str = ".norn-trace-workdir";

/// Remove temporary folders of earlier runs that were not cleaned up (crash,
/// killed process): only folders named `norn-trace-*` that contain the marker
/// file and were not modified for `age`.
pub fn sweep_stale(base: &Path, age: std::time::Duration) -> usize {
    let Ok(rd) = std::fs::read_dir(base) else {
        return 0;
    };
    let mut n = 0;
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with("norn-trace-") {
            continue;
        }
        if process_alive(&name) {
            continue;
        }
        let p = e.path();
        let marker = p.join(MARKER);
        let Ok(meta) = std::fs::metadata(&marker) else {
            continue;
        };
        let old = meta
            .modified()
            .ok()
            .and_then(|m| m.elapsed().ok())
            .is_some_and(|el| el >= age);
        if old && e.file_type().is_ok_and(|t| t.is_dir()) && std::fs::remove_dir_all(&p).is_ok() {
            n += 1;
        }
    }
    n
}

/// Whether the process that created `norn-trace-<pid>-...` still runs
/// (Linux: /proc; elsewhere unknown = false, Windows protects folders in use
/// through the open marker file).
fn process_alive(name: &str) -> bool {
    let Some(pid) = name
        .strip_prefix("norn-trace-")
        .and_then(|r| r.split('-').next())
        .and_then(|p| p.parse::<u32>().ok())
    else {
        return false;
    };
    if pid == std::process::id() {
        return true;
    }
    cfg!(target_os = "linux") && Path::new(&format!("/proc/{pid}")).exists()
}

/// One path component that is valid on Windows, Linux and macOS.
fn safe_component(c: &str) -> String {
    let mut s: String = c
        .chars()
        .map(|ch| match ch {
            '<' | '>' | ':' | '"' | '|' | '?' | '*' | '\\' => '_',
            ch if (ch as u32) < 0x20 => '_',
            ch => ch,
        })
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() || s == "." || s == ".." {
        s = "_".into();
    }
    let upper = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    if matches!(upper.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (upper.len() == 4
            && (upper.starts_with("COM") || upper.starts_with("LPT"))
            && upper.as_bytes()[3].is_ascii_digit())
    {
        s.insert(0, '_');
    }
    if s.len() > 120 {
        // keep the extension, shorten the middle
        let ext = s
            .rsplit_once('.')
            .map(|x| x.1.to_string())
            .unwrap_or_default();
        let mut cut = 100;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        let h = s
            .bytes()
            .fold(0u32, |a, b| a.wrapping_mul(31).wrapping_add(b as u32));
        s = format!("{}~{h:08x}.{ext}", &s[..cut]);
    }
    s
}

/// What one input of the call brought into the bundle.
#[derive(Debug, Clone)]
pub struct InputPart {
    /// Path as given.
    pub path: String,
    /// What the paths of its files begin with ([`labels`]), "" for the only folder.
    pub label: String,
    pub folder: bool,
    /// Ranges of `Bundle::files`, `Bundle::gaps` and `Bundle::scripts`.
    pub files: std::ops::Range<usize>,
    pub gaps: std::ops::Range<usize>,
    pub scripts: std::ops::Range<usize>,
    /// Files in it that are of no known kind.
    pub skipped: usize,
}

#[derive(Debug, Default)]
pub struct Bundle {
    pub files: Vec<BundleFile>,
    pub gaps: Vec<Gap>,
    pub inputs: Vec<InputPart>,
    /// Archives that were opened (path, kind, number of members).
    pub archives: Vec<(String, String, usize)>,
    /// Members that were skipped as irrelevant (count).
    pub skipped: usize,
    /// The skipped members by file name extension ("" = none or an unusual one).
    pub skipped_ext: std::collections::BTreeMap<String, usize>,
    /// "(NN) No Results - Error [0x...] <what>" entries of an Intune diagnostics ZIP.
    pub no_results: Vec<(String, u32)>,
    /// Read ETL payloads (off with --no-etl).
    pub read_etl: bool,
    /// Every file of the unpacked package.
    pub tree: Vec<TreeEntry>,
    /// Cached remediation scripts (`IMECache\\HealthScripts\\<id>_<ver>\\*.ps1`),
    /// kept even when the Explorer contents are not.
    pub scripts: Vec<(String, Vec<u8>)>,
    /// `--keep-extracted` folder: every member is written there.
    pub workdir: Option<WorkDir>,
    /// Keep the contents of the members for the Explorer at all.
    pub keep_contents: bool,
    pub limits: MemLimits,
    /// Bytes of members held in memory for the Explorer.
    pub held: u64,
    /// Bytes held in memory for the parsers alone; the budget covers both.
    pub waiting: u64,
    /// Spill folder (created on first use).
    pub spill: Option<WorkDir>,
    /// Members written to the spill folder (count, bytes).
    pub spilled: (usize, u64),
    /// Progress callback (window progress bar).
    pub progress: Option<crate::progress::Progress>,
    /// Modification time of the log files (as stated by the archive or disk).
    pub mtimes: std::collections::HashMap<String, chrono::NaiveDateTime>,
}

impl Bundle {
    /// Count a member that is of no known kind.
    fn skip(&mut self, name: &str) {
        self.skipped += 1;
        let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
        // a long or odd one may be part of a name (host, user) and stays out
        let ext = base
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .filter(|e| (1..=5).contains(&e.len()) && e.bytes().all(|b| b.is_ascii_alphanumeric()))
            .unwrap_or_default();
        *self.skipped_ext.entry(ext).or_default() += 1;
    }

    /// The texts a collector wrote from its `system.json` are no logs.
    fn collector_texts(&mut self) {
        let roots = crate::collector::roots(&self.files);
        if roots.is_empty() {
            return;
        }
        let is_text = |p: &str| roots.iter().any(|r| crate::collector::is_system_text(p, r));
        for f in self.files.iter_mut().filter(|f| is_text(&f.path)) {
            f.kind = FileKind::Data;
        }
        for t in self.tree.iter_mut().filter(|t| is_text(&t.path)) {
            t.kind = kind_label(Some(FileKind::Data));
        }
    }

    /// Whether the bytes of an irrelevant member should be read at all.
    fn wants_contents(&self) -> bool {
        self.keep_contents || self.workdir.is_some()
    }

    /// Whether the bytes of an irrelevant member should be read: Explorer
    /// contents wanted, or a cached remediation script (small, always read).
    fn wants_member(&self, name: &str) -> bool {
        self.wants_contents() || crate::remediations::is_script_path(name)
    }

    /// Where the bytes of a member are kept: `--keep-extracted` folder, memory
    /// (within the budget) or spill folder.
    fn store(&mut self, logical: &str, data: Arc<Vec<u8>>) -> Content {
        if let Some(w) = self.workdir.as_mut() {
            return w.write(logical, &data).map_or(Content::None, Content::Disk);
        }
        if !self.keep_contents {
            return Content::None;
        }
        let n = data.len() as u64;
        if self.has_room(n) {
            self.held += n;
            return Content::Mem(data);
        }
        if self.spill.is_none() {
            match WorkDir::temp() {
                Ok(w) => self.spill = Some(w),
                Err(_) => return Content::None,
            }
        }
        let w = self.spill.as_mut().expect("spill folder");
        match w.write(logical, &data) {
            Some(p) => {
                self.spilled.0 += 1;
                self.spilled.1 += n;
                Content::Disk(p)
            }
            None => Content::None,
        }
    }

    /// Record a member of the package (and keep its bytes for the Explorer).
    /// Returns the kept copy.
    fn record(
        &mut self,
        logical: &str,
        kind: Option<FileKind>,
        data: Option<Arc<Vec<u8>>>,
        size: u64,
    ) -> Content {
        if let Some(d) = &data {
            if d.len() <= MAX_SCRIPT && crate::remediations::is_script_path(logical) {
                self.scripts.push((logical.to_string(), d.to_vec()));
            }
        }
        let content = match data {
            Some(d) => self.store(logical, d),
            None => Content::None,
        };
        self.tree.push(TreeEntry {
            path: logical.to_string(),
            size,
            kind: kind_label(kind),
            content: content.clone(),
        });
        content
    }

    /// The copy of a member the parsers read: the one that is kept. Where there
    /// is none (nothing is kept, or the disk is full) and for a member of the
    /// `--keep-extracted` folder one in memory, while the budget has room.
    fn for_parsers(&mut self, kept: Content, data: Arc<Vec<u8>>) -> Content {
        let n = data.len() as u64;
        match kept {
            Content::Mem(_) => return kept,
            Content::Disk(_) if self.workdir.is_none() || !self.has_room(n) => return kept,
            _ => {}
        }
        if self.has_room(n) {
            self.waiting += n;
            return Content::Mem(data);
        }
        let fast = flate2::Compression::fast();
        let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), fast);
        match packed.write_all(&data).and_then(|_| packed.finish()) {
            Ok(mut packed) => {
                packed.shrink_to_fit();
                Content::Packed(Arc::new(packed), data.len())
            }
            Err(_) => Content::Mem(data),
        }
    }

    fn has_room(&self, n: u64) -> bool {
        n <= self.limits.file && self.held + self.waiting + n <= self.limits.total
    }
    fn record_on_disk(&mut self, logical: &str, kind: Option<FileKind>, p: &Path, size: u64) {
        if size as usize <= MAX_SCRIPT && crate::remediations::is_script_path(logical) {
            if let Ok(d) = std::fs::read(p) {
                self.scripts.push((logical.to_string(), d));
            }
        }
        self.tree.push(TreeEntry {
            path: logical.to_string(),
            size,
            kind: kind_label(kind),
            content: Content::Disk(p.to_path_buf()),
        });
    }

    /// Record an ETL member without its payload; returns true if handled.
    fn etl_placeholder(&mut self, logical: &str, kind: FileKind, size: u64) -> bool {
        if kind == FileKind::Etl && !self.read_etl {
            self.files.push(BundleFile {
                path: logical.to_string(),
                kind,
                size,
                content: Content::None,
            });
            return true;
        }
        false
    }
}

fn re_no_results() -> &'static Regex {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| {
        Regex::new(r"^\(\d+\) No Results - Error \[(0x[0-9A-Fa-f]{1,8})\] (.+?)/?$").unwrap()
    })
}

/// Classify a member by its name. None = not relevant.
pub fn classify(name: &str) -> Option<FileKind> {
    let lower = name.to_ascii_lowercase();
    let base = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    if base == "results.xml" {
        return Some(FileKind::ResultsXml);
    }
    if base.ends_with(".evtx") {
        return Some(FileKind::Evtx);
    }
    if base.ends_with(".reg") {
        return Some(FileKind::Reg);
    }
    if base.ends_with(".etl") || is_rotated_etl(base) {
        return Some(FileKind::Etl);
    }
    let text = unrotated(base);
    if [".log", ".txt", ".lo_"].iter().any(|x| text.ends_with(x)) {
        return Some(FileKind::Log);
    }
    if [".xml", ".json", ".html", ".htm", ".csv"]
        .iter()
        .any(|x| base.ends_with(x))
    {
        return Some(FileKind::Data);
    }
    None
}

/// Name of a text log without what a rotation put behind it ("x.log.1",
/// "x.log.old", "x.txt.bak"); any other name as it is. Lower case expected.
pub fn unrotated(base: &str) -> &str {
    match base.rsplit_once('.') {
        Some((stem, n))
            if (stem.ends_with(".log") || stem.ends_with(".txt"))
                && (matches!(n, "old" | "bak")
                    || (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())) =>
        {
            stem
        }
        _ => base,
    }
}

/// Rotated ETL file of a circular/sequential session ("CloudExperienceHostOobe.etl.003").
fn is_rotated_etl(base: &str) -> bool {
    match base.rsplit_once(".etl.") {
        Some((stem, n)) => {
            !stem.is_empty() && (1..=4).contains(&n.len()) && n.bytes().all(|b| b.is_ascii_digit())
        }
        None => false,
    }
}

fn is_zip(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".zip")
}
fn is_cab(name: &str) -> bool {
    name.to_ascii_lowercase().ends_with(".cab")
}

/// Collect all inputs (contents of irrelevant members are not kept).
pub fn collect(paths: &[std::path::PathBuf], read_etl: bool) -> Result<Bundle, String> {
    collect_into(paths, read_etl, None, false, MemLimits::default(), None)
}

/// Collect all inputs. `workdir`: `--keep-extracted` folder (every member is
/// written there); otherwise with `keep_contents` every member is kept for the
/// Explorer, in memory within `limits`, beyond them in a spill folder.
pub fn collect_into(
    paths: &[std::path::PathBuf],
    read_etl: bool,
    workdir: Option<WorkDir>,
    keep_contents: bool,
    limits: MemLimits,
    progress: Option<crate::progress::Progress>,
) -> Result<Bundle, String> {
    let mut b = Bundle {
        read_etl,
        workdir,
        keep_contents,
        limits,
        progress,
        ..Default::default()
    };
    if let Some(p) = paths.iter().find(|p| !p.exists()) {
        return Err(format!("input not found: {}", p.display()));
    }
    for (p, label) in paths.iter().zip(labels(paths)) {
        let (files, gaps, skipped) = (b.files.len(), b.gaps.len(), b.skipped);
        let scripts = b.scripts.len();
        if p.is_dir() {
            walk_dir(p, p, &label, &mut b);
        } else {
            read_path_file(p, &label, &mut b, 0);
        }
        b.inputs.push(InputPart {
            path: p.display().to_string(),
            label,
            folder: p.is_dir(),
            files: files..b.files.len(),
            gaps: gaps..b.gaps.len(),
            scripts: scripts..b.scripts.len(),
            skipped: b.skipped - skipped,
        });
    }
    b.collector_texts();
    Ok(b)
}

impl InputPart {
    /// Why nothing of this input could be analysed; none if something was.
    /// `read`: per file of the bundle whether it held an entry or a state.
    /// `failed`: path of a file that was opened and why it says nothing.
    pub fn not_analysed(
        &self,
        b: &Bundle,
        read: &[bool],
        failed: &[(String, String)],
    ) -> Option<String> {
        if read[self.files.clone()].contains(&true) {
            return None;
        }
        let files = &b.files[self.files.clone()];
        // the input itself, a file in it or a file that was opened
        let gaps = b.gaps[self.gaps.clone()].iter().map(|g| (&g.what, &g.why));
        let failed = failed.iter().map(|(what, why)| (what, why));
        let mut found = gaps
            .chain(failed.filter(|x| files.iter().any(|f| f.path == *x.0)))
            .map(|(what, why)| (what, why.strip_prefix(UNREADABLE).unwrap_or(why)));
        let name = crate::report::file_name(&self.path);
        if let Some((what, why)) = found.next() {
            return Some(match (what == name, found.count()) {
                (true, _) => why.to_string(),
                (false, 0) => format!("{what}: {why}"),
                (false, n) => format!("{what}: {why}; {n} more"),
            });
        }
        Some(match files {
            [] if self.skipped > 0 => "none of its files is of a kind that is read".into(),
            [] if self.folder => "the folder holds no files".into(),
            [] => "the archive holds no files".into(),
            [f] if f.size == 0 && f.path == name => EMPTY.into(),
            [_] => "1 file read, it holds no entry".into(),
            l => format!("{} files read, none of them holds an entry", l.len()),
        })
    }
}

const EMPTY: &str = "the file is empty (0 bytes)";
const UNREADABLE: &str = "unreadable: ";

/// Why an archive cannot be opened, in plain words. `magic`: how a whole one of
/// its kind begins.
fn archive_error(kind: &str, magic: &[u8], head: &[u8], size: u64, err: &str) -> String {
    if size == 0 {
        EMPTY.into()
    } else if !head.starts_with(magic) {
        format!("it is not a {kind} file")
    } else {
        format!("the {kind} file is cut off or damaged ({err})")
    }
}

/// What the paths of the files of each input begin with: nothing for a folder, the name
/// of a file. Several folders, and files of the same name, get as much of the folders
/// above them as tells them apart. Without it a log of one package is taken for the one
/// of another. An input that is given twice stays the same one.
fn labels(paths: &[std::path::PathBuf]) -> Vec<String> {
    let folders = paths.iter().filter(|p| p.is_dir()).count();
    let parts = |p: &std::path::PathBuf| -> Vec<String> {
        let whole = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        let name = |c: std::path::Component| match c {
            std::path::Component::Normal(x) => Some(x.to_string_lossy().into_owned()),
            _ => None,
        };
        // a file is called what it was given as, a link is not followed
        let mut parts: Vec<String> = whole.components().filter_map(name).collect();
        if let (false, Some(own), Some(last)) = (p.is_dir(), p.file_name(), parts.last_mut()) {
            *last = own.to_string_lossy().into_owned();
        }
        parts
    };
    let parts: Vec<Vec<String>> = paths.iter().map(parts).collect();
    let mut take: Vec<usize> = (paths.iter())
        .map(|p| usize::from(!p.is_dir() || folders > 1))
        .collect();
    loop {
        let label = |i: usize| parts[i][parts[i].len().saturating_sub(take[i])..].join("/");
        let all: Vec<String> = (0..paths.len()).map(label).collect();
        let same = |i: &usize| {
            let other = |j: usize| all[j] == all[*i] && parts[j] != parts[*i];
            !all[*i].is_empty() && take[*i] < parts[*i].len() && (0..paths.len()).any(other)
        };
        let longer: Vec<usize> = (0..paths.len()).filter(same).collect();
        if longer.is_empty() {
            return all;
        }
        longer.into_iter().for_each(|i| take[i] += 1);
    }
}

/// `label`: what the paths in the bundle begin with.
fn walk_dir(root: &Path, dir: &Path, label: &str, b: &mut Bundle) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        b.gaps.push(Gap {
            kind: GapKind::Damaged,
            sources: Vec::new(),
            what: dir.display().to_string(),
            why: "folder not readable".into(),
            impact: "content is missing from the analysis".into(),
        });
        return;
    };
    let mut entries: Vec<_> = rd.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let p = e.path();
        let rel = p
            .strip_prefix(root)
            .map(|r| r.to_string_lossy().replace('\\', "/"))
            .unwrap_or_else(|_| p.display().to_string());
        if let Some(c) = re_no_results().captures(&rel) {
            let code = u32::from_str_radix(c[1].trim_start_matches("0x"), 16).unwrap_or(0);
            b.no_results.push((c[2].to_string(), code));
            continue;
        }
        if p.is_dir() {
            walk_dir(root, &p, label, b);
        } else {
            let path = match label {
                "" => rel,
                label => format!("{label}/{rel}"),
            };
            read_path_file(&p, &path, b, 0);
            // folder input: the total is unknown, the label shows the count
            crate::progress::report(&b.progress, "collect", b.tree.len(), 0);
        }
    }
}

fn read_path_file(p: &Path, logical: &str, b: &mut Bundle, depth: usize) {
    let meta = std::fs::metadata(p).ok();
    let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
    if let Some(t) = meta.and_then(|m| m.modified().ok()) {
        let t: chrono::DateTime<chrono::Local> = t.into();
        b.mtimes.insert(logical.to_string(), t.naive_local());
    }
    if is_zip(logical) {
        match std::fs::File::open(p) {
            Ok(f) => read_zip(
                std::io::BufReader::with_capacity(1 << 20, f),
                logical,
                b,
                depth,
            ),
            Err(e) => gap_unreadable(b, logical, &e.to_string()),
        }
        return;
    }
    let Some(kind) = classify(logical).or_else(|| is_cab(logical).then_some(FileKind::Log)) else {
        b.skip(logical);
        b.record_on_disk(logical, None, p, size);
        return;
    };
    if !is_cab(logical) {
        b.record_on_disk(logical, Some(kind), p, size);
    }
    if b.etl_placeholder(logical, kind, size) {
        return;
    }
    if size > MAX_FILE {
        gap_too_big(b, logical, size);
        return;
    }
    if is_cab(logical) {
        match std::fs::read(p) {
            Ok(data) => read_cab(&data, logical, b, depth),
            Err(e) => gap_unreadable(b, logical, &e.to_string()),
        }
        return;
    }
    // beyond the budget it is read when it is parsed; what cannot be opened is no
    // file of the bundle
    let content = if b.has_room(size) {
        std::fs::read(p).map(|d| Content::Mem(Arc::new(d)))
    } else {
        std::fs::File::open(p).map(|_| Content::Disk(p.to_path_buf()))
    };
    match content {
        Ok(content) => {
            if content.in_memory() {
                b.waiting += size;
            }
            b.files.push(BundleFile {
                path: logical.to_string(),
                kind,
                size,
                content,
            });
        }
        Err(e) => gap_unreadable(b, logical, &e.to_string()),
    }
}

fn add_member(b: &mut Bundle, logical: &str, kind: FileKind, data: Vec<u8>, depth: usize) {
    if is_cab(logical) {
        read_cab(&data, logical, b, depth);
    } else if is_zip(logical) {
        read_zip(Cursor::new(&data[..]), logical, b, depth);
    } else {
        let data = Arc::new(data);
        let size = data.len() as u64;
        let kept = b.record(logical, Some(kind), Some(data.clone()), size);
        let content = b.for_parsers(kept, data);
        b.files.push(BundleFile {
            path: logical.to_string(),
            kind,
            size,
            content,
        });
    }
}

/// The source a file that was not read would have been, for its gap.
fn source_of(member: &str) -> Vec<String> {
    let kind = classify(member);
    let name = |k| crate::parse::source_name(member, k);
    kind.map(name).into_iter().collect()
}

fn gap_unreadable(b: &mut Bundle, what: &str, err: &str) {
    b.gaps.push(Gap {
        kind: GapKind::Damaged,
        sources: source_of(what),
        what: what.to_string(),
        why: format!("{UNREADABLE}{err}"),
        impact: "content is missing from the analysis".into(),
    });
}

fn gap_too_deep(b: &mut Bundle, what: &str) {
    b.gaps.push(Gap {
        kind: GapKind::NotRead,
        sources: Vec::new(),
        what: what.into(),
        why: format!("archive nested deeper than {MAX_DEPTH} levels"),
        impact: "content not analyzed".into(),
    });
}

fn gap_too_big(b: &mut Bundle, what: &str, size: u64) {
    b.gaps.push(Gap {
        kind: GapKind::NotRead,
        sources: source_of(what),
        what: what.to_string(),
        why: format!(
            "file of {} MB exceeds the limit of {} MB",
            size / 1_048_576,
            MAX_FILE / 1_048_576
        ),
        impact: "content is missing from the analysis".into(),
    });
}

fn read_zip<R: Read + Seek>(mut reader: R, logical: &str, b: &mut Bundle, depth: usize) {
    if depth >= MAX_DEPTH {
        return gap_too_deep(b, logical);
    }
    let mut head = Vec::new();
    let size = reader.seek(SeekFrom::End(0)).unwrap_or(0);
    let _ = reader.rewind();
    let _ = reader.by_ref().take(2).read_to_end(&mut head);
    let _ = reader.rewind();
    let mut zip = match zip::ZipArchive::new(reader) {
        Ok(z) => z,
        Err(e) => {
            let why = archive_error("ZIP", b"PK", &head, size, &e.to_string());
            gap_unreadable(b, logical, &why);
            return;
        }
    };
    let n = zip.len();
    b.archives.push((logical.into(), "zip".into(), n));
    let mut seen_no_results = std::collections::BTreeSet::new();
    for i in 0..n {
        if depth == 0 && i % 16 == 0 {
            crate::progress::report(&b.progress, "collect", i, n);
        }
        let mut f = match zip.by_index(i) {
            Ok(f) => f,
            Err(e) => {
                gap_unreadable(b, &format!("{logical}/#{i}"), &format!("ZIP entry: {e}"));
                continue;
            }
        };
        let name = decode_name(f.name_raw()).replace('\\', "/");
        let member = format!("{logical}/{name}");
        // Intune diagnostics: "(NN) No Results - Error [0x...] what"
        let first = name.split('/').next().unwrap_or("");
        if let Some(c) = re_no_results().captures(first) {
            if seen_no_results.insert(first.to_string()) {
                let code = u32::from_str_radix(c[1].trim_start_matches("0x"), 16).unwrap_or(0);
                b.no_results.push((c[2].to_string(), code));
            }
            continue;
        }
        if f.is_dir() {
            continue;
        }
        if let Some(t) = f.last_modified().and_then(|t| {
            chrono::NaiveDate::from_ymd_opt(t.year().into(), t.month().into(), t.day().into())?
                .and_hms_opt(t.hour().into(), t.minute().into(), t.second().into())
        }) {
            b.mtimes.insert(member.clone(), t);
        }
        let nested = is_zip(&name) || is_cab(&name);
        let Some(kind) = classify(&name).or(nested.then_some(FileKind::Log)) else {
            b.skip(&member);
            if b.wants_member(&member) && f.size() <= MAX_FILE {
                let mut data = Vec::with_capacity(f.size() as usize);
                if f.read_to_end(&mut data).is_ok() {
                    let n = data.len() as u64;
                    b.record(&member, None, Some(Arc::new(data)), n);
                    continue;
                }
            }
            b.record(&member, None, None, f.size());
            continue;
        };
        if b.etl_placeholder(&member, kind, f.size()) {
            b.record(&member, Some(kind), None, f.size());
            continue;
        }
        if f.size() > MAX_FILE {
            gap_too_big(b, &member, f.size());
            b.record(&member, Some(kind), None, f.size());
            continue;
        }
        let mut data = Vec::with_capacity(f.size() as usize);
        let t0 = std::time::Instant::now();
        let res = f.read_to_end(&mut data);
        if std::env::var_os("NORN_TRACE_TIMING").is_some() && t0.elapsed().as_millis() > 300 {
            eprintln!(
                "[timing]   unzip {} ms {} ({} KB)",
                t0.elapsed().as_millis(),
                member,
                data.len() / 1024
            );
        }
        if let Err(e) = res {
            gap_unreadable(b, &member, &e.to_string());
            continue;
        }
        drop(f);
        add_member(b, &member, kind, data, depth + 1);
    }
}

fn read_cab(data: &[u8], logical: &str, b: &mut Bundle, depth: usize) {
    if depth >= MAX_DEPTH {
        return gap_too_deep(b, logical);
    }
    // Fast path: sequential reader, each folder decoded once.
    let fast = match crate::cabx::Cab::open(data) {
        Ok(c) => c,
        Err(_) => return read_cab_slow(data, logical, b, depth),
    };
    b.archives
        .push((logical.into(), "cab".into(), fast.members.len()));
    let mut wanted: Vec<(usize, String, FileKind)> = Vec::new();
    let mut extra: Vec<(usize, String)> = Vec::new();
    for (i, m) in fast.members.iter().enumerate() {
        let clean = m.name.replace('\\', "/");
        let member = format!("{logical}/{clean}");
        let nested = is_zip(&clean) || is_cab(&clean);
        let Some(kind) = classify(&clean).or(nested.then_some(FileKind::Log)) else {
            b.skip(&member);
            if b.wants_member(&member) && (m.size as u64) <= MAX_FILE {
                extra.push((i, member));
            } else {
                b.record(&member, None, None, m.size as u64);
            }
            continue;
        };
        if b.etl_placeholder(&member, kind, m.size as u64) {
            b.record(&member, Some(kind), None, m.size as u64);
            continue;
        }
        if m.size as u64 > MAX_FILE {
            gap_too_big(b, &member, m.size as u64);
            b.record(&member, Some(kind), None, m.size as u64);
            continue;
        }
        wanted.push((i, member, kind));
    }
    let mut idx: Vec<usize> = wanted.iter().map(|w| w.0).collect();
    idx.extend(extra.iter().map(|e| e.0));
    let mut failed: Vec<(usize, String)> = Vec::new();
    for folder in 0..fast.members.iter().map(|m| m.folder + 1).max().unwrap_or(0) {
        // each one goes on right away: together they can be hundreds of MB
        let mut done: Vec<usize> = Vec::new();
        let res = fast.extract_folder(folder, &idx, |i, d| {
            done.push(i);
            if let Some((_, member)) = extra.iter().find(|e| e.0 == i) {
                let n = d.len() as u64;
                b.record(member, None, Some(Arc::new(d)), n);
                return;
            }
            let (_, member, kind) = wanted.iter().find(|w| w.0 == i).expect("wanted");
            add_member(b, member, *kind, d, depth + 1);
        });
        let Err(e) = res else { continue };
        for &i in &idx {
            if fast.members[i].folder == folder && !done.contains(&i) {
                if let Some((_, member)) = extra.iter().find(|x| x.0 == i) {
                    b.record(member, None, None, fast.members[i].size as u64);
                } else {
                    failed.push((i, e.clone()));
                }
            }
        }
    }
    if failed.is_empty() {
        return;
    }
    // Retry the failed members with the cab crate; report what still fails.
    let names: Vec<(String, String, FileKind, String)> = failed
        .iter()
        .map(|(i, e)| {
            let m = &fast.members[*i];
            let (_, member, kind) = wanted.iter().find(|w| w.0 == *i).expect("wanted");
            let ctype = crate::cabx::ctype_name(fast.folder_ctype(m.folder));
            (
                m.name.clone(),
                member.clone(),
                *kind,
                format!("{ctype}: {e}"),
            )
        })
        .collect();
    drop(fast);
    let mut cab = cab::Cabinet::new(Cursor::new(data)).ok();
    for (name, member, kind, first_err) in names {
        let mut buf = Vec::new();
        let res = match cab.as_mut() {
            Some(c) => c
                .read_file(&name)
                .and_then(|mut r| r.read_to_end(&mut buf))
                .map_err(|e| e.to_string()),
            None => Err("CAB fallback unreadable".into()),
        };
        match res {
            Ok(_) => add_member(b, &member, kind, buf, depth + 1),
            Err(e) => b.gaps.push(Gap {
                kind: GapKind::Damaged,
                sources: source_of(&member),
                what: member,
                why: format!("CAB entry not extractable ({first_err}; fallback: {e})"),
                impact: "content is missing from the analysis".into(),
            }),
        }
    }
}

fn read_cab_slow(data: &[u8], logical: &str, b: &mut Bundle, depth: usize) {
    let mut cab = match cab::Cabinet::new(Cursor::new(data)) {
        Ok(c) => c,
        Err(e) => {
            b.gaps.push(Gap {
                kind: GapKind::Damaged,
                sources: Vec::new(),
                what: logical.into(),
                why: format!(
                    "{UNREADABLE}{}",
                    archive_error("CAB", b"MSCF", data, data.len() as u64, &e.to_string())
                ),
                impact: "archive content is missing from the analysis".into(),
            });
            return;
        }
    };
    let mut names: Vec<(String, u32, String)> = Vec::new();
    for folder in cab.folder_entries() {
        let ctype = format!("{:?}", folder.compression_type());
        for f in folder.file_entries() {
            names.push((f.name().to_string(), f.uncompressed_size(), ctype.clone()));
        }
    }
    b.archives.push((logical.into(), "cab".into(), names.len()));
    for (name, size, ctype) in names {
        let clean = name.replace('\\', "/");
        let member = format!("{logical}/{clean}");
        let nested = is_zip(&clean) || is_cab(&clean);
        let Some(kind) = classify(&clean).or(nested.then_some(FileKind::Log)) else {
            b.skip(&member);
            let mut buf = Vec::new();
            let ok = b.wants_member(&member)
                && (size as u64) <= MAX_FILE
                && cab
                    .read_file(&name)
                    .and_then(|mut r| r.read_to_end(&mut buf))
                    .is_ok();
            b.record(&member, None, ok.then(|| Arc::new(buf)), size as u64);
            continue;
        };
        if b.etl_placeholder(&member, kind, size as u64) {
            b.record(&member, Some(kind), None, size as u64);
            continue;
        }
        if size as u64 > MAX_FILE {
            gap_too_big(b, &member, size as u64);
            b.record(&member, Some(kind), None, size as u64);
            continue;
        }
        let mut buf = Vec::with_capacity(size as usize);
        match cab
            .read_file(&name)
            .and_then(|mut r| r.read_to_end(&mut buf))
        {
            Ok(_) => add_member(b, &member, kind, buf, depth + 1),
            Err(e) => b.gaps.push(Gap {
                kind: GapKind::Damaged,
                sources: source_of(&member),
                what: member,
                why: format!("CAB entry not extractable ({ctype}): {e}"),
                impact: "content is missing from the analysis".into(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inputs_with_the_same_paths_in_them_are_told_apart() {
        let dir = std::env::temp_dir().join(format!("norn-labels-{}", std::process::id()));
        for d in ["x/a/logs", "x/b/logs", "x/c"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        for f in ["x/a/p.zip", "x/b/p.zip", "x/c/q.log"] {
            std::fs::write(dir.join(f), "x").unwrap();
        }
        let of = |l: &[&str]| labels(&l.iter().map(|p| dir.join(p)).collect::<Vec<_>>());
        // one folder has no name in its paths, a file is called what it is called
        assert_eq!(of(&["x/a", "x/c/q.log"]), ["", "q.log"]);
        assert_eq!(of(&["x/a/p.zip", "x/c/q.log"]), ["p.zip", "q.log"]);
        // more than one, with as much of the folders above as it takes
        assert_eq!(of(&["x/a", "x/c"]), ["a", "c"]);
        assert_eq!(of(&["x/a/logs", "x/b/logs"]), ["a/logs", "b/logs"]);
        assert_eq!(
            of(&["x/a/p.zip", "x/b/p.zip", "x/c"]),
            ["a/p.zip", "b/p.zip", ""]
        );
        // the same input twice
        assert_eq!(of(&["x/a/p.zip", "x/a/p.zip"]), ["p.zip", "p.zip"]);
        assert_eq!(of(&["x/a", "x/a/../a"]), ["a", "a"]);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut w = zip::ZipWriter::new(&mut buf);
            let opt = zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (n, d) in entries {
                w.start_file(*n, opt).unwrap();
                w.write_all(d).unwrap();
            }
            w.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn rotated_etl_names() {
        assert_eq!(classify("a.cab/Oobe.etl.001"), Some(FileKind::Etl));
        assert_eq!(classify("a/Trace.ETL.0042"), Some(FileKind::Etl));
        assert_eq!(classify("a/Trace.etl"), Some(FileKind::Etl));
        assert_eq!(classify("a/Trace.etl.bak"), None);
        assert_eq!(classify("a/Trace.etl.12345"), None);
        assert_eq!(classify("a/.etl.001"), None);
    }

    #[test]
    fn diag_zip_with_nested_and_no_results() {
        let inner = make_zip(&[("inner/IntuneManagementExtension.log", b"x")]);
        let outer = make_zip(&[
            ("(1) FoldersFiles ProgramData_Microsoft_IntuneManagementExtension_Logs/AppWorkload.log", b"hello"),
            ("(2) No Results - Error [0x80070003] FoldersFiles windir_ccm_logs_log/", b""),
            ("(3) FoldersFiles foo/nested.zip", &inner),
            ("(4) FoldersFiles foo/picture.png", b"\x89PNG"),
            ("results.xml", b"<Collection/>"),
        ]);
        let mut b = Bundle::default();
        add_member(&mut b, "diag.zip", FileKind::Log, outer, 0);
        let paths: Vec<&str> = b.files.iter().map(|f| f.path.as_str()).collect();
        assert!(paths.iter().any(|p| p.ends_with("AppWorkload.log")));
        assert!(paths
            .iter()
            .any(|p| p.ends_with("nested.zip/inner/IntuneManagementExtension.log")));
        assert!(paths.iter().any(|p| p.ends_with("results.xml")));
        assert_eq!(b.no_results.len(), 1);
        assert_eq!(b.no_results[0].1, 0x8007_0003);
        assert_eq!(b.skipped, 1);
        assert_eq!(b.skipped_ext.get("png"), Some(&1));
    }

    #[test]
    fn rotated_log_names() {
        for n in [
            "x/Setup.log.1",
            "x.LOG.0012",
            "x.log.old",
            "x.txt.bak",
            "a.b.log.OLD",
        ] {
            assert_eq!(classify(n), Some(FileKind::Log), "{n}");
        }
        for n in [
            "x.bak",
            "x.out",
            "x.old",
            "x.dll.1",
            "x.log.12345",
            "x.log.gz",
            "x.log.",
            ".1",
        ] {
            assert_eq!(classify(n), None, "{n}");
        }
        assert_eq!(classify("x.etl.003"), Some(FileKind::Etl));
        assert_eq!(classify("x.json.old"), None);
    }

    #[test]
    fn broken_cab_is_a_gap() {
        let mut b = Bundle::default();
        add_member(
            &mut b,
            "x/mdmlogs.cab",
            FileKind::Log,
            b"not a cab".to_vec(),
            0,
        );
        assert_eq!(b.gaps.len(), 1);
        assert!(b.gaps[0].why.contains("CAB"));
    }

    /// Of a CAB that is cut off the members before the cut are taken over once,
    /// the one behind it is a gap.
    #[test]
    fn cab_cut_off_in_a_member() {
        let mut builder = cab::CabinetBuilder::new();
        let folder = builder.add_folder(cab::CompressionType::MsZip);
        folder.add_file("first.log");
        folder.add_file("second.log");
        let mut w = builder.build(Cursor::new(Vec::new())).unwrap();
        // does not compress well, so that the cut is in the second one
        let mut x = 1u32;
        let mut noise = |n: usize| -> Vec<u8> {
            let mut next = || {
                x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                b'!' + (x >> 24) as u8 % 90
            };
            (0..n).map(|_| next()).collect()
        };
        for n in [40_000, 200_000] {
            w.next_file()
                .unwrap()
                .unwrap()
                .write_all(&noise(n))
                .unwrap();
        }
        let mut data = w.finish().unwrap().into_inner();
        data.truncate(data.len() / 2);
        let mut b = Bundle::default();
        add_member(&mut b, "x.cab", FileKind::Log, data, 0);
        let names: Vec<&str> = b.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(names, ["x.cab/first.log"]);
        let gaps: Vec<&str> = b.gaps.iter().map(|g| g.what.as_str()).collect();
        assert_eq!(gaps, ["x.cab/second.log"], "{:?}", b.gaps);
    }

    #[test]
    fn cab_roundtrip() {
        let mut builder = cab::CabinetBuilder::new();
        builder
            .add_folder(cab::CompressionType::MsZip)
            .add_file("DeviceManagement.log");
        let mut w = builder.build(Cursor::new(Vec::new())).unwrap();
        while let Some(mut fw) = w.next_file().unwrap() {
            fw.write_all(b"2026-01-01 10:00:00 hello").unwrap();
        }
        let data = w.finish().unwrap().into_inner();
        let mut b = Bundle::default();
        add_member(&mut b, "mdmlogs.cab", FileKind::Log, data, 0);
        assert_eq!(b.files.len(), 1, "{:?}", b.gaps);
        assert_eq!(b.files[0].path, "mdmlogs.cab/DeviceManagement.log");
    }
}
