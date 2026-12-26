//! Shared data model: normalized events, findings, flows, gaps.

use crate::assess::Standing;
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
    /// Which device of the input it is of ([`crate::devices`]). Two devices can do
    /// the same thing at the same time.
    #[serde(skip)]
    pub device: u32,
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
    /// Text of the record with secrets replaced (`<redacted:KIND>`). Rules and
    /// everything derived from an event see this text.
    pub message: String,
    /// The text as it stands in the package, only where `message` differs from
    /// it. Shown with Mask off, see [`Event::text`].
    #[serde(skip)]
    pub original: Option<String>,
    /// Message with raw values where `message` shows value-map names
    /// (ETW value maps); rules match both forms.
    #[serde(skip)]
    pub raw_message: Option<String>,
    /// Activity ID of an error or a warning of an event log: entries of one
    /// operation carry the same. In a box, because most entries have none.
    #[serde(skip)]
    pub activity: Option<Box<u128>>,
}

/// A point in time with its zone, for texts that stand for no single entry.
/// `zone`: "UTC", or [`Event::zone`] of the entry the time comes from.
pub fn instant_text(t: DateTime<Utc>, zone: &str) -> String {
    format!("{} {zone}", t.format("%Y-%m-%d %H:%M:%S"))
}

/// "UTC+01:00" for an offset in minutes east of UTC.
pub fn offset_text(off: i32) -> String {
    format!("UTC{:+03}:{:02}", off / 60, (off % 60).abs())
}

impl Event {
    pub fn new(source: &str, file: &str, line: usize, message: String) -> Self {
        Event {
            idx: 0,
            source: source.to_string(),
            file: file.to_string(),
            line,
            device: 0,
            local: None,
            offset_min: None,
            utc: None,
            tz: TzBasis::Unknown,
            component: String::new(),
            channel: String::new(),
            thread: String::new(),
            level: Level::Info,
            message,
            original: None,
            raw_message: None,
            activity: None,
        }
    }
    /// What to call `utc`: "local" or "?" where its zone is not known (then it is
    /// the local time as it stands in the source), with the words of
    /// [`Event::time_text`].
    pub fn zone(&self, local_only: bool) -> &'static str {
        match self.tz {
            TzBasis::Unknown if local_only => "local",
            TzBasis::Unknown => "?",
            _ => "UTC",
        }
    }
    /// `utc` with its zone, see [`Event::zone`].
    pub fn utc_text(&self, local_only: bool) -> Option<String> {
        Some(instant_text(self.utc?, self.zone(local_only)))
    }
    /// Local time with its zone, as every view shows it: "… UTC+01:00", "… local"
    /// where no source of the package states a zone (`local_only`), "… ?" where
    /// only this one does not.
    pub fn time_text(&self, local_only: bool) -> Option<String> {
        self.utc?;
        let off = self.offset_min.unwrap_or(0);
        let tz = match self.tz {
            TzBasis::Unknown => self.zone(local_only).to_string(),
            _ => offset_text(off),
        };
        Some(format!("{} {tz}", self.local?.format("%Y-%m-%d %H:%M:%S")))
    }
    /// Text to show: without secrets with Mask on, as in the package with Mask off.
    pub fn text(&self, masked: bool) -> &str {
        match &self.original {
            Some(o) if !masked => o,
            _ => &self.message,
        }
    }
    /// Replace the secrets in the message; the text before stays in `original`.
    pub fn hide_secrets(&mut self) -> crate::secrets::Hits {
        let (text, hits) = crate::secrets::mask_text(&self.message);
        if !hits.is_empty() || text != self.message {
            let text = text.into_owned();
            self.original = Some(std::mem::replace(&mut self.message, text));
        }
        hits
    }
    pub fn first_line(&self) -> &str {
        first_line(&self.message)
    }
}

pub fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("")
}

/// The first `max` characters. A token of the masking (`<redacted:password>`)
/// stays whole or goes: half of one tells nobody that a value was replaced.
pub fn cut(s: &str, max: usize) -> String {
    let Some((end, _)) = s.char_indices().nth(max) else {
        return s.to_string();
    };
    let split = |at: &usize| crate::secrets::masked_len(&s[*at..]).is_some_and(|n| at + n > end);
    s[..s[..end].rfind('<').filter(split).unwrap_or(end)].to_string()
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
    /// What `time` rests on.
    pub time_basis: crate::certainty::TimeBasis,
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
    /// The text of the rule, whatever the package says; see `advice`.
    pub fix: String,
    /// What to do about it in this package.
    pub advice: crate::advice::Advice,
    pub refs: Vec<String>,
    /// App or script the finding belongs to, if any.
    pub subject: Option<String>,
    /// Name of the device, only with several of them and for a finding without entries
    /// that would tell it.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub device: String,
    /// The devices it is about, by number: for the links of a page.
    #[serde(skip)]
    pub on: std::collections::BTreeSet<u32>,
    pub count: usize,
    pub first: Option<String>,
    pub last: Option<String>,
    /// Last success of the same thing in the package, if one is recorded.
    pub last_success: Option<String>,
    /// Hits per day over the period of the package, at most its last 60 days;
    /// empty if it covers one day only or no hit has a time.
    pub per_day: Vec<DayCount>,
    /// Hits before the first of these days.
    pub earlier_hits: usize,
    /// Hits after the last of them: a time without a zone can be later than the
    /// period of the package.
    pub later_hits: usize,
    /// Hits without a time, which are in no day.
    pub untimed_hits: usize,
    /// What the numbers per day count: "hits", or "lines" if a hit of this finding
    /// is not one line and they do not add up to `count`.
    pub per_day_unit: &'static str,
    /// Hits written during a shutdown of Windows, as `assessment` says.
    pub during_shutdown: usize,
    pub codes: Vec<CodeInfo>,
    /// Origins of all hits of this finding, grouped by file and
    /// channel/provider, most hits first.
    pub sources: Vec<SourceRef>,
    /// The same origins with files of one kind put together.
    pub source_groups: Vec<SourceGroup>,
    /// The same in one line.
    pub source_line: String,
    pub evidence: Vec<Evidence>,
    /// Active, recurring, historical, resolved or unknown.
    pub standing: crate::assess::Standing,
    /// How well the package supports the cause, and why.
    pub confidence: crate::assess::Confidence,
    pub confidence_reason: String,
    /// Gaps of the package that concern it: a source it needs is missing, or
    /// one it needs or was read from is damaged or cut off.
    pub gaps: Vec<String>,
    /// "Cause" only if it is confirmed, else "Likely/Possible cause".
    pub cause_label: String,
    /// Observation, interpretation and hypotheses, if the rule keeps them apart.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub statements: Option<crate::evidence::Statements>,
    /// What the finding means for this package, in a sentence ("" if there is
    /// nothing to add to the cause).
    pub assessment: String,
    /// The order `assessment` rests on cannot be told.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uncertain_order: Option<crate::certainty::UncertainOrder>,
    /// The groups of a finding that stands on several of them, see
    /// [`crate::together`]; left out for every other finding.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<crate::together::ComponentOut>,
    /// What it does to the device: none, limited, blocks or unknown.
    pub effect: crate::action::Effect,
    /// Whether somebody has to do something: yes, no or check first.
    pub action: crate::action::Need,
    /// Why, in one sentence.
    pub action_reason: String,
    /// Group of the overview, from `action` and `standing`.
    pub group: crate::action::Group,
    /// The main finding of the same failed installation, or the one that stands on
    /// all entries of this one ([`crate::together`]); none if this is a main
    /// finding itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub belongs_to: Option<BelongsTo>,
    /// Positions of the findings that belong to this one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parts: Vec<usize>,
}

/// The main finding another one belongs to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BelongsTo {
    /// Position in the list of findings, from 0.
    pub finding: usize,
    pub rule_id: String,
}

/// Hits of a finding on one day (local date of the device).
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DayCount {
    pub date: String,
    pub count: usize,
    /// A log the finding was read from covers this day. If not, no hit says
    /// nothing.
    pub covered: bool,
}

/// Origins of one kind: "WindowsUpdate.*.etl · WUTraceLogging", 161 files.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct SourceGroup {
    pub label: String,
    pub kind: String,
    pub files: usize,
    pub count: usize,
}

/// What kind of gap it is. The order is the order of the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum GapKind {
    /// A source that is expected is not in the package.
    Missing,
    /// A file, a part of it or an archive cannot be read.
    Damaged,
    /// A file holds only a part of what was on the device.
    Cut,
    /// A log that is written all the time does not cover the period.
    Period,
    /// Read, but the content cannot be decoded.
    NotDecoded,
    /// Left out: no known format, too large, nested too deep.
    NotRead,
    /// The time of entries is not certain.
    Time,
    /// What the collector of the package left out or could not do.
    Collector,
    /// The report contradicts itself, see [`crate::check`].
    Contradiction,
    Other,
}

impl GapKind {
    pub fn label(self) -> &'static str {
        match self {
            GapKind::Missing => "Missing",
            GapKind::Damaged => "Damaged or unreadable",
            GapKind::Cut => "Cut off",
            GapKind::Period => "Period not covered",
            GapKind::NotDecoded => "Not decoded",
            GapKind::NotRead => "Not read",
            GapKind::Time => "Time",
            GapKind::Collector => "Collector",
            GapKind::Contradiction => "Contradiction in this report",
            GapKind::Other => "Other",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Gap {
    pub kind: GapKind,
    /// Logical names of the sources it concerns (for a missing source the
    /// name it would have, or the start of it); empty if it is not about
    /// particular sources.
    pub sources: Vec<String>,
    pub what: String,
    pub why: String,
    pub impact: String,
}

/// The account something ran with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Account {
    System,
    User,
    /// The package does not say.
    #[default]
    Unknown,
}

impl Account {
    pub fn as_str(self) -> &'static str {
        match self {
            Account::System => "system",
            Account::User => "user",
            Account::Unknown => "unknown",
        }
    }
}

/// Whether it ran with administrator rights. This is no account of its own: a
/// user runs with or without them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Elevated {
    Yes,
    No,
    /// The package does not say.
    #[default]
    Unknown,
}

/// Who ran an installer or a script. Only what the package states; what it
/// does not state is unknown.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct ExecContext {
    pub account: Account,
    pub elevated: Elevated,
    /// Id of the user it ran as.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// Event that states the account.
    pub evidence: Option<usize>,
}

impl ExecContext {
    /// "system", "user, not elevated"; none if nothing is known. SYSTEM has
    /// full rights, so that is not said again.
    pub fn text(&self) -> Option<String> {
        let rights = match self.elevated {
            Elevated::Yes if self.account != Account::System => ", elevated",
            Elevated::No => ", not elevated",
            _ if self.account == Account::Unknown => return None,
            _ => "",
        };
        let account = match self.account {
            Account::Unknown => "unknown account",
            x => x.as_str(),
        };
        Some(format!("{account}{rights}"))
    }

    /// [`Self::text`] as every view shows it: "unknown" if nothing is known.
    pub fn label(&self) -> String {
        self.text()
            .unwrap_or_else(|| Account::Unknown.as_str().into())
    }

    /// `name`: "system", "machine" or "user", as the logs write it.
    pub fn named(name: &str, evidence: Option<usize>) -> Self {
        let account = match name.to_ascii_lowercase().as_str() {
            "system" | "machine" => Account::System,
            "user" => Account::User,
            _ => return Self::default(),
        };
        ExecContext {
            account,
            // SYSTEM has full rights; for a user the account does not tell
            elevated: match account {
                Account::System => Elevated::Yes,
                _ => Elevated::Unknown,
            },
            user_id: None,
            evidence,
        }
    }

    /// From the name of an account, "NT AUTHORITY\SYSTEM" or "CONTOSO\kim".
    /// Service accounts are neither system nor user: unknown.
    pub fn of_account(name: &str, evidence: usize) -> Self {
        let Some((owner, account)) = name.trim().split_once('\\') else {
            return Self::default();
        };
        match (is_authority(owner), is_system_name(account)) {
            (true, true) => Self::named("system", Some(evidence)),
            (true, false) => Self::default(),
            (false, _) if account.is_empty() || account.ends_with('$') => Self::default(),
            (false, _) => Self::named("user", Some(evidence)),
        }
    }
}

/// The owner of built-in accounts, in the language of Windows: "NT AUTHORITY",
/// "NT-AUTORITÄT", "AUTORITE NT". A domain has no blank.
pub(crate) fn is_authority(owner: &str) -> bool {
    owner.contains(' ') || owner.starts_with("NT-")
}

/// Name of the SYSTEM account behind such an owner.
pub(crate) fn is_system_name(account: &str) -> bool {
    ["system", "système", "sistema"].contains(&account.to_lowercase().as_str())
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
    /// What the package tells about an app or script without a name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<Hint>,
    /// win32 | winget | remediation | script
    pub kind: String,
    pub outcome: String,
    /// Active, recurring, historical or unknown; none unless the flow failed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub standing: Option<Standing>,
    /// Time of the last failure of a failed flow: the step that ended the last
    /// failed attempt, not a check after it. None if the logs give no time.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_failed: Option<String>,
    pub last_exit_code: Option<i64>,
    /// Who ran the last attempt; none if nothing ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecContext>,
    /// The last attempt of an app in order: assignment, detection, download,
    /// installation, exit code, detection afterwards, final state. Only what
    /// the logs show.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub history: Vec<Stage>,
    /// Every attempt of an app in order, the last one at the end.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub attempts: Vec<AppAttempt>,
    /// Apps it depends on or supersedes, from the last policy in the logs.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub relations: Vec<AppRelation>,
    /// Users for whom the last attempt failed, where `outcome` does not say it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub still_failed: Vec<crate::users::StillFailed>,
    #[serde(skip)]
    pub users: crate::users::Users,
    /// The app as each device had it; empty unless there are several in the input.
    /// The list of a report has an entry for each ([`crate::flows::of_each_device`]).
    #[serde(skip)]
    pub devices: std::collections::BTreeMap<u32, Flow>,
    /// The device it is of ([`crate::devices`]), where `devices` is empty.
    #[serde(skip)]
    pub device: u32,
    /// Its name; "" with one device in the input. Filled by the report.
    #[serde(rename = "device", skip_serializing_if = "String::is_empty")]
    pub device_name: String,
    /// Attempts that failed before a later success ("" if none).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub earlier: String,
    pub steps: Vec<FlowStep>,
}

/// Something readable next to an id. It depends on how a package or a script was
/// written, so it is never shown as the display name.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Hint {
    pub text: String,
    /// package log | transcript
    pub source: String,
}

impl Flow {
    /// The app on one device; none if this one does not have it.
    pub fn on(&self, device: u32) -> Option<&Flow> {
        match self.devices.is_empty() {
            true => (self.device == device).then_some(self),
            false => self.devices.get(&device),
        }
    }
    /// The same to change it.
    pub fn on_mut(&mut self, device: u32) -> Option<&mut Flow> {
        match self.devices.is_empty() {
            true => (self.device == device).then_some(self),
            false => self.devices.get_mut(&device),
        }
    }
    /// The app on each device.
    pub fn on_each(&self) -> Vec<&Flow> {
        match self.devices.is_empty() {
            true => vec![self],
            false => self.devices.values().collect(),
        }
    }
    /// The name, or what is known instead of it.
    pub fn title(&self) -> String {
        match (&self.name, &self.hint) {
            (Some(n), _) => n.clone(),
            (None, Some(h)) => format!("{} (from the {})", h.text, h.source),
            (None, None) => "(name not in the logs)".into(),
        }
    }
}

/// How an attempt ended, as far as the logs show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum AttemptState {
    /// The exit code is a success and the detection afterwards agrees.
    Succeeded,
    Failed,
    /// A stage is not in the logs, see [`AppAttempt::missing`].
    Unknown,
}

impl AttemptState {
    pub fn as_str(self) -> &'static str {
        match self {
            AttemptState::Succeeded => "succeeded",
            AttemptState::Failed => "failed",
            AttemptState::Unknown => "unknown",
        }
    }
}

/// One attempt to install or uninstall an app.
#[derive(Debug, Clone, Serialize)]
pub struct AppAttempt {
    pub state: AttemptState,
    /// The stage that is not in the logs ("" unless the state is unknown).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub missing: String,
    /// Install | Uninstall, "" if no line says it.
    pub action: String,
    /// Revision of the app, "" if no line says it.
    pub revision: String,
    /// Session the agent worked for: "device", "user <id>" or "" if not known.
    pub session: String,
    /// Who ran the installation; none if nothing ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub execution: Option<ExecContext>,
    /// Error code the agent reported for the attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<u32>,
    /// The state stored in the registry that reports this attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored: Option<StoredState>,
    /// The device it ran on ([`crate::devices`]).
    #[serde(skip)]
    pub device: u32,
    /// First and last event.
    pub first: usize,
    pub last: usize,
    /// Event of the exit code or the result, else of the start of the
    /// installation; none if nothing ran.
    #[serde(skip)]
    pub ran: Option<usize>,
    /// Known from the log of the agent, not from the log of the package alone.
    #[serde(skip)]
    pub by_agent: bool,
    /// Whether the installer succeeded, whatever the detection says; none if the
    /// logs do not show it.
    #[serde(skip)]
    pub result_ok: Option<bool>,
    pub stages: Vec<Stage>,
}

/// Another app the policy of an app names.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct AppRelation {
    /// "dependency" | "supersedence", "type N" if the number is not known.
    pub kind: String,
    /// What the agent does with it; "action N" if the number is not known.
    pub rule: String,
    pub app: String,
    pub name: Option<String>,
}

/// Enforcement state of the registry.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct StoredState {
    pub state: Option<i64>,
    pub error: Option<u32>,
}

/// One stage of an attempt of an app.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Stage {
    pub name: String,
    pub state: String,
    pub time: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SourceInfo {
    pub file: String,
    /// Logical name of the source (rotated files have the same).
    pub source: String,
    /// Time of the first and the last entry kept; none without entries or
    /// without times.
    pub first: Option<DateTime<Utc>>,
    pub last: Option<DateTime<Utc>>,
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

#[cfg(test)]
mod tests {
    use super::*;

    /// A placeholder replaced by a more exact one counts as no secret, the new
    /// text is taken all the same.
    #[test]
    fn a_text_that_changes_without_a_hit_is_taken() {
        let text = "https://ann:<redacted:password>@h.example/x";
        let mut e = Event::new("a", "a.log", 1, text.into());
        assert!(e.hide_secrets().is_empty());
        assert_eq!(e.message, "https://ann:<redacted:url-password>@h.example/x");
        assert_eq!(e.original.as_deref(), Some(text));
    }

    #[test]
    fn a_cut_leaves_tokens_whole() {
        let s = "pwd=<redacted:password> für <user-1>";
        for (max, want) in [
            (3, "pwd"),
            (4, "pwd="),
            (5, "pwd="),
            (22, "pwd="),
            (23, "pwd=<redacted:password>"),
            (26, "pwd=<redacted:password> fü"),
            (35, "pwd=<redacted:password> für "),
            (36, s),
            (99, s),
        ] {
            assert_eq!(cut(s, max), want, "{max}");
        }
        // no token: cut where it was asked for
        assert_eq!(cut("a <b c", 4), "a <b");
        assert_eq!(cut("<<<<", 2), "<<");
    }
}
