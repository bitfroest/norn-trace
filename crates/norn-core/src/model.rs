//! Shared data model: normalized events, findings, flows, gaps.

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::Serialize;

/// Severity classes (see docs/RULES.md).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, serde::Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Blocker,
    Warning,
    Context,
    Noise,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Blocker => "blocker",
            Severity::Warning => "warning",
            Severity::Context => "context",
            Severity::Noise => "noise",
        }
    }
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Blocker => "Blocker",
            Severity::Warning => "Warning",
            Severity::Context => "Context",
            Severity::Noise => "Noise",
        }
    }
}

/// Log level as found in the source (CMTrace type 1/2/3, evtx level).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Info,
    Warning,
    Error,
}

/// How the UTC timestamp of an event was obtained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TzBasis {
    /// Source carries UTC (evtx) or an explicit offset.
    Explicit,
    /// Offset given by the user (--tz).
    User,
    /// Offset inferred from other sources of the same bundle (PSADT/ConfigMgr bias).
    Inferred,
    /// Offset unknown, local time treated as UTC.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    /// Index in the global event list (stable after sorting).
    pub idx: usize,
    /// Logical source name (rotated files merged), e.g. "appworkload".
    pub source: String,
    /// File the event came from (path inside the bundle).
    pub file: String,
    /// 1-based line number of the record start in `file` (0 if not line based).
    pub line: usize,
    pub local: Option<NaiveDateTime>,
    /// Offset in minutes east of UTC, if known.
    pub offset_min: Option<i32>,
    pub utc: Option<DateTime<Utc>>,
    pub tz: TzBasis,
    pub component: String,
    /// Event log channel (evtx only), e.g. "Application".
    #[serde(skip_serializing_if = "String::is_empty")]
    pub channel: String,
    pub thread: String,
    pub level: Level,
    pub message: String,
    /// Message with raw values where `message` shows value-map names
    /// (ETW value maps); rules match both forms.
    #[serde(skip)]
    pub raw_message: Option<String>,
}

impl Event {
    pub fn new(source: &str, file: &str, line: usize, message: String) -> Self {
        Event {
            idx: 0,
            source: source.to_string(),
            file: file.to_string(),
            line,
            local: None,
            offset_min: None,
            utc: None,
            tz: TzBasis::Unknown,
            component: String::new(),
            channel: String::new(),
            thread: String::new(),
            level: Level::Info,
            message,
            raw_message: None,
        }
    }
    pub fn first_line(&self) -> &str {
        self.message.lines().next().unwrap_or("")
    }
}

/// Origin of an evidence line or of a group of hits: file in the package,
/// event log channel or ETW provider, line/record numbers and time span.
///
/// With Mask on, `path` is masked like every other field (user profile, UNC
/// host and share, GUIDs in folder names); `name` keeps the file name readable.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SourceRef {
    /// Short text for badges, e.g. "IntuneManagementExtension.log",
    /// "Event log: Application", "trace.etl · Microsoft-Windows-…-Provider".
    pub label: String,
    /// File name inside the package.
    pub name: String,
    /// Full path inside the package (archive levels separated by '/').
    pub path: String,
    /// log | evtx | etl | registry | xml
    pub kind: String,
    /// Event log channel (evtx).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// Event provider (evtx) or ETW provider (etl).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    /// What `lines` count: "line" (text logs), "record" (evtx), "event" (etl).
    pub unit: String,
    /// Line/record numbers of the hits from this source (first few, ascending).
    pub lines: Vec<usize>,
    /// Number of hits from this source.
    pub count: usize,
    pub first: Option<String>,
    pub last: Option<String>,
}

/// A piece of evidence: reference into the event list plus a rendered line.
#[derive(Debug, Clone, Serialize)]
pub struct Evidence {
    pub event: usize,
    pub file: String,
    pub line: usize,
    pub time: Option<String>,
    /// Where the line comes from (file, channel/provider, line).
    pub source: SourceRef,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeInfo {
    pub hex: String,
    pub dec: i64,
    pub name: String,
    pub text: String,
    pub source_url: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule_id: String,
    pub severity: Severity,
    pub severity_reason: String,
    pub title: String,
    pub cause: String,
    pub fix: String,
    pub refs: Vec<String>,
    /// App or script the finding belongs to, if any.
    pub subject: Option<String>,
    pub count: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    pub codes: Vec<CodeInfo>,
    /// Origins of all hits of this finding, grouped by file and
    /// channel/provider, most hits first.
    pub sources: Vec<SourceRef>,
    pub evidence: Vec<Evidence>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Gap {
    pub what: String,
    pub why: String,
    pub impact: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FlowStep {
    pub time: Option<String>,
    pub utc: Option<DateTime<Utc>>,
    pub kind: String,
    pub status: String,
    pub detail: String,
    pub event: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct Flow {
    pub id: String,
    pub name: Option<String>,
    /// win32 | winget | remediation | script
    pub kind: String,
    pub outcome: String,
    pub last_exit_code: Option<i64>,
    pub steps: Vec<FlowStep>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    pub file: String,
    pub kind: String,
    pub events: usize,
    pub note: String,
    /// Decoding status of binary formats (ETL: decoded / partial / WPP gap).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct DeviceState {
    pub items: Vec<(String, String)>,
}
