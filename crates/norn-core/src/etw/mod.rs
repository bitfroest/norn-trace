//! Native reader for ETL files (Event Tracing for Windows), platform independent.
//!
//! * [`reader`] frames buffers and records and reads the logfile header,
//! * [`tlg`] decodes TraceLogging events (schema travels with the event),
//! * [`tdh`] decodes manifest events with embedded `TRACE_EVENT_INFO` schemas or
//!   built-in templates, otherwise renders raw fields,
//! * [`bundled`] is the built-in table of value maps (generated with TDH),
//! * WPP (`TraceMessage`) events need TMF/PDB files and are only counted.

pub mod bundled;
#[cfg(windows)]
pub mod live;
pub mod reader;
pub mod tdh;
pub mod tlg;
pub mod value;

/// Synthetic ETL images (tests and `gen-sample`).
pub mod synth;

use reader::{ClassicRecord, EventRecord, MessageRecord, RecordClass};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Arc, Mutex};
pub use value::utf16z;

/// A GUID in its in-memory (little-endian) byte order.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct Guid(pub [u8; 16]);

impl Guid {
    pub fn from_le(b: &[u8]) -> Guid {
        let mut a = [0u8; 16];
        a.copy_from_slice(&b[..16]);
        Guid(a)
    }
    /// Parse "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (braces optional).
    pub fn parse(s: &str) -> Option<Guid> {
        let s = s.trim().trim_start_matches('{').trim_end_matches('}');
        let h: String = s.chars().filter(|c| *c != '-').collect();
        if h.len() != 32 || s.len() != 36 {
            return None;
        }
        let mut be = [0u8; 16];
        for (i, b) in be.iter_mut().enumerate() {
            *b = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
        }
        let mut le = be;
        le[0..4].reverse();
        le[4..6].reverse();
        le[6..8].reverse();
        Some(Guid(le))
    }
}

impl fmt::Display for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = &self.0;
        write!(
            f,
            "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        )
    }
}

impl fmt::Debug for Guid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self}")
    }
}

/// How an event was decoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Kind {
    /// TraceLogging, schema from the event itself.
    TraceLogging,
    /// Manifest event, schema embedded in a trace of the bundle.
    ManifestEmbedded,
    /// Manifest event, built-in template.
    ManifestTemplate,
    /// Manifest event, schema of the provider installed on this Windows machine.
    ManifestLive,
    /// Manifest event without schema: provider, id, level and raw fields only.
    ManifestRaw,
    /// WPP (TraceMessage): needs TMF/PDB, not decoded.
    Wpp,
    /// Classic MOF event without class information, not decoded.
    Classic,
}

impl Kind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Kind::TraceLogging => "tracelogging",
            Kind::ManifestEmbedded => "manifest-embedded",
            Kind::ManifestTemplate => "manifest-template",
            Kind::ManifestLive => "manifest-live",
            Kind::ManifestRaw => "manifest-raw",
            Kind::Wpp => "wpp",
            Kind::Classic => "classic",
        }
    }
    /// Event content fully available.
    pub fn decoded(&self) -> bool {
        matches!(
            self,
            Kind::TraceLogging
                | Kind::ManifestEmbedded
                | Kind::ManifestTemplate
                | Kind::ManifestLive
        )
    }
}

#[derive(Debug, Clone)]
pub struct EtwEvent {
    /// 1-based position of the record in the file (record order, all classes).
    pub ordinal: usize,
    /// FILETIME (UTC).
    pub filetime: Option<i64>,
    pub provider: Guid,
    pub provider_name: String,
    pub event_name: String,
    pub id: u16,
    pub version: u8,
    pub level: u8,
    pub opcode: u8,
    pub task: u16,
    pub keyword: u64,
    pub pid: u32,
    pub tid: u32,
    pub kind: Kind,
    /// false if the payload could not be decoded completely.
    pub complete: bool,
    pub fields: Vec<(String, String)>,
    /// Rendered event message (manifest schemas with a message template).
    pub message: Option<String>,
    /// Fields rendered with a value map: (index in `fields`, raw rendering).
    /// Rules match the raw form as well.
    pub raw_values: Vec<(usize, String)>,
}

impl EtwEvent {
    pub fn provider_label(&self) -> String {
        if self.provider_name.is_empty() {
            format!("{{{}}}", self.provider)
        } else {
            self.provider_name.clone()
        }
    }
}

/// Schemas and value maps collected from all ETL files of a bundle
/// (`TRACE_EVENT_INFO` and `EVENT_MAP_INFO` blobs).
#[derive(Default)]
pub struct SchemaPool {
    map: HashMap<(Guid, u16, u8), tdh::Schema>,
    maps: HashMap<(Guid, String), Arc<tdh::EventMap>>,
    /// Maps resolved for this bundle (embedded > live > built-in table).
    /// Lives with the pool, so two bundles analysed in one process never
    /// share a map that is embedded in only one of them.
    resolved: Mutex<MapCache>,
    /// Replaces the built-in table (tests).
    table: Option<Arc<bundled::Table>>,
    /// Schemas and value maps from a supplied schema table (`--etw-schemas`,
    /// dumped with `norn-trace etw-dump` on a Windows machine).
    extra: HashMap<(Guid, u16, u8), tdh::Schema>,
    extra_maps: Option<Arc<bundled::Table>>,
}

type MapCache = HashMap<(Guid, String), Option<Arc<tdh::EventMap>>>;

impl SchemaPool {
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    /// Number of embedded value maps.
    pub fn maps_len(&self) -> usize {
        self.maps.len()
    }
    /// Embedded value map of a provider.
    pub fn event_map(&self, provider: &Guid, name: &str) -> Option<Arc<tdh::EventMap>> {
        self.maps.get(&(*provider, name.to_string())).cloned()
    }
    /// Add a schema (links its value maps that are already known).
    pub fn insert_schema(&mut self, k: (Guid, u16, u8), mut s: tdh::Schema) {
        if self.map.contains_key(&k) {
            return;
        }
        for p in s.props.iter_mut().filter(|p| !p.map_name.is_empty()) {
            if p.map.is_none() {
                p.map = self.maps.get(&(k.0, p.map_name.clone())).cloned();
            }
        }
        self.map.insert(k, s);
    }
    /// Add a schema table (`etw-dump` output: `P`, `S`, `M`, `F` lines).
    /// Returns the number of schemas and value maps read.
    pub fn add_schema_table(&mut self, text: &str) -> (usize, usize) {
        let schemas = tdh::parse_schema_table(text);
        let n = schemas.len();
        for (k, s) in schemas {
            self.extra.entry(k).or_insert(s);
        }
        let t = bundled::parse(text);
        let m = t.maps.len();
        if m > 0 {
            if let Ok(c) = self.resolved.get_mut() {
                c.clear();
            }
            self.extra_maps = Some(Arc::new(t));
        }
        (n, m)
    }
    /// Schema from a supplied schema table.
    pub fn extra_schema(&self, k: &(Guid, u16, u8)) -> Option<&tdh::Schema> {
        self.extra.get(k)
    }
    /// Use `table` instead of the built-in value map table.
    pub fn with_table(mut self, table: bundled::Table) -> SchemaPool {
        self.table = Some(Arc::new(table));
        self
    }
    /// Value map of a provider for this bundle: embedded in the bundle, else
    /// installed on this Windows machine, else the built-in table.
    pub fn resolve_map(&self, e: &EventRecord<'_>, name: &str) -> Option<Arc<tdh::EventMap>> {
        let key = (e.provider, name.to_string());
        if let Some(m) = self.maps.get(&key) {
            return Some(m.clone());
        }
        if let Some(m) = self.resolved.lock().ok().and_then(|c| c.get(&key).cloned()) {
            return m;
        }
        let table = self.table.as_deref().unwrap_or_else(|| bundled::table());
        let m = live_map(e, name)
            .or_else(|| {
                self.extra_maps
                    .as_ref()
                    .and_then(|t| t.map(&e.provider, name))
            })
            .or_else(|| table.map(&e.provider, name));
        if let Ok(mut c) = self.resolved.lock() {
            c.insert(key, m.clone());
        }
        m
    }
    /// Add a value map (links it into the schemas that are already known).
    pub fn insert_map(&mut self, k: (Guid, String), m: tdh::EventMap) {
        if self.maps.contains_key(&k) {
            return;
        }
        if let Ok(c) = self.resolved.get_mut() {
            c.remove(&k);
        }
        let m = Arc::new(m);
        for (key, s) in self.map.iter_mut().filter(|(key, _)| key.0 == k.0) {
            let _ = key;
            for p in s.props.iter_mut() {
                if p.map.is_none() && p.map_name == k.1 {
                    p.map = Some(m.clone());
                }
            }
        }
        self.maps.insert(k, m);
    }
    /// Scan one ETL image for embedded schemas and value maps.
    pub fn collect(&mut self, data: &[u8]) {
        let Ok(fr) = reader::frame(data) else {
            return;
        };
        for r in &fr.records {
            if r.class() != RecordClass::Classic {
                continue;
            }
            let Some(c) = ClassicRecord::parse(r.bytes) else {
                continue;
            };
            if c.guid != tdh::EVENT_METADATA_GUID {
                continue;
            }
            match c.class_type {
                32 => {
                    if let Some((k, s)) = tdh::parse_tei(c.user) {
                        self.insert_schema(k, s);
                    }
                }
                33 => {
                    if let Some((k, m)) = tdh::parse_map_record(c.user) {
                        self.insert_map(k, m);
                    }
                }
                _ => {}
            }
        }
    }
    pub fn get(&self, k: &(Guid, u16, u8)) -> Option<&tdh::Schema> {
        self.map.get(k)
    }
}

/// Classic record classes that are trace infrastructure, not events.
fn is_infrastructure(g: &Guid) -> bool {
    const INFRA: &[&str] = &[
        "68fdd900-4a3e-11d1-84f4-0000f80464e3", // EventTrace (header, rundown)
        "bbccf6c1-6cd1-48c4-80ff-839482e37671", // EventMetadata (embedded schemas)
        "01853a65-418f-4f36-aefc-dc0f1d2fd235", // SystemConfig
        "9b79ee91-b5fd-41c0-a243-4248e266e9d0", // SystemConfig (extended rundown)
        "b3e675d7-2554-4f18-830b-2762732560de", // KernelTraceControl ImageId
        "ce1dbfb4-137e-4da6-87b0-3f59aa102cbc", // PerfInfo
    ];
    let s = g.to_string();
    INFRA.contains(&s.as_str())
}

/// Per-file statistics.
#[derive(Debug, Clone, Default)]
pub struct FileStats {
    pub header: reader::LogHeader,
    pub buffers: usize,
    pub compressed_buffers: usize,
    pub bad_buffers: usize,
    pub records: usize,
    /// Events by decoding kind.
    pub kinds: BTreeMap<Kind, usize>,
    /// Events with an incomplete payload (schema and data disagree).
    pub incomplete: usize,
    /// WPP/classic events by provider (GUID or name).
    pub undecoded_providers: BTreeMap<String, usize>,
    /// Integer fields with a value map in their schema.
    pub map_fields: usize,
    /// ... of which the value was resolved to a name.
    pub map_resolved: usize,
    pub first: Option<i64>,
    pub last: Option<i64>,
}

impl FileStats {
    pub fn events(&self) -> usize {
        self.kinds.values().sum()
    }
    pub fn count(&self, k: Kind) -> usize {
        self.kinds.get(&k).copied().unwrap_or(0)
    }
    /// "decoded" | "partial" | "WPP gap" | "empty"
    pub fn status(&self) -> &'static str {
        let total = self.events();
        let gap = self.count(Kind::Wpp) + self.count(Kind::Classic);
        let raw = self.count(Kind::ManifestRaw) + self.incomplete;
        if total == 0 {
            "empty"
        } else if gap == total {
            "WPP gap"
        } else if gap > 0 || raw > 0 {
            "partial"
        } else {
            "decoded"
        }
    }
}

/// Providers of the manifest events of an ETL image whose schema is not
/// embedded in the bundle (candidates for `norn-trace etw-dump --from`).
pub fn manifest_providers(data: &[u8], pool: &SchemaPool) -> std::collections::BTreeSet<Guid> {
    let mut out = std::collections::BTreeSet::new();
    let _ = decode_file(data, Some(pool), |e| {
        if matches!(
            e.kind,
            Kind::ManifestTemplate | Kind::ManifestLive | Kind::ManifestRaw
        ) {
            out.insert(e.provider);
        }
    });
    out
}

/// Decode a whole ETL image. Every event is passed to `sink`.
pub fn decode_file(
    data: &[u8],
    pool: Option<&SchemaPool>,
    mut sink: impl FnMut(EtwEvent),
) -> Result<FileStats, String> {
    let fr = reader::frame(data)?;
    let hdr = fr.header.clone();
    let local;
    let pool = match pool {
        Some(p) => p,
        None => {
            local = SchemaPool::default();
            &local
        }
    };
    let mut st = FileStats {
        header: hdr.clone(),
        buffers: fr.buffers,
        compressed_buffers: fr.compressed_buffers,
        bad_buffers: fr.bad_buffers,
        records: fr.records.len(),
        ..Default::default()
    };
    let names = tdh::provider_names();
    let templates = tdh::templates();
    let mut tl_meta: HashMap<&[u8], Option<tlg::EventMeta>> = HashMap::new();
    for (n, r) in fr.records.iter().enumerate() {
        let ordinal = n + 1;
        let ev = match r.class() {
            RecordClass::Event => {
                let Some(e) = EventRecord::parse(r.bytes) else {
                    continue;
                };
                let (ev, mf, mr) = decode_event(
                    &e,
                    &hdr,
                    Some(pool),
                    names,
                    templates,
                    &mut tl_meta,
                    ordinal,
                );
                st.map_fields += mf;
                st.map_resolved += mr;
                ev
            }
            RecordClass::Classic => {
                let Some(c) = ClassicRecord::parse(r.bytes) else {
                    continue;
                };
                if is_infrastructure(&c.guid) {
                    continue;
                }
                EtwEvent {
                    ordinal,
                    filetime: hdr.to_filetime(c.ts),
                    provider: c.guid,
                    provider_name: names
                        .get(&c.guid)
                        .map(|s| s.to_string())
                        .unwrap_or_default(),
                    event_name: format!("Klasse {}", c.class_type),
                    id: c.class_type as u16,
                    version: c.version as u8,
                    level: c.level,
                    opcode: c.class_type,
                    task: 0,
                    keyword: 0,
                    pid: c.pid,
                    tid: c.tid,
                    kind: Kind::Classic,
                    complete: false,
                    fields: Vec::new(),
                    message: None,
                    raw_values: Vec::new(),
                }
            }
            RecordClass::Message => {
                let Some(m) = MessageRecord::parse(r.bytes) else {
                    continue;
                };
                let g = m.guid.unwrap_or_default();
                EtwEvent {
                    ordinal,
                    filetime: m.ts.and_then(|t| hdr.to_filetime(t)),
                    provider: g,
                    provider_name: names.get(&g).map(|s| s.to_string()).unwrap_or_default(),
                    event_name: format!("WPP-Nachricht {}", m.message_number),
                    id: m.message_number,
                    version: 0,
                    level: 0,
                    opcode: 0,
                    task: 0,
                    keyword: 0,
                    pid: m.pid.unwrap_or(0),
                    tid: m.tid.unwrap_or(0),
                    kind: Kind::Wpp,
                    complete: false,
                    fields: Vec::new(),
                    message: None,
                    raw_values: Vec::new(),
                }
            }
            _ => continue,
        };
        *st.kinds.entry(ev.kind).or_default() += 1;
        if ev.kind.decoded() && !ev.complete {
            st.incomplete += 1;
        }
        if matches!(ev.kind, Kind::Wpp | Kind::Classic) {
            *st.undecoded_providers
                .entry(ev.provider_label())
                .or_default() += 1;
        }
        if let Some(t) = ev.filetime {
            st.first = Some(st.first.map_or(t, |f| f.min(t)));
            st.last = Some(st.last.map_or(t, |l| l.max(t)));
        }
        sink(ev);
    }
    Ok(st)
}

fn decode_event<'a>(
    e: &EventRecord<'a>,
    hdr: &reader::LogHeader,
    pool: Option<&SchemaPool>,
    names: &HashMap<Guid, &'static str>,
    templates: &HashMap<(Guid, u16, u8), tdh::Schema>,
    tl_meta: &mut HashMap<&'a [u8], Option<tlg::EventMeta>>,
    ordinal: usize,
) -> (EtwEvent, usize, usize) {
    let mut map_counts = (0usize, 0usize);
    let ptr = e.pointer_size(hdr.pointer_size);
    let mut ev = EtwEvent {
        ordinal,
        filetime: hdr.to_filetime(e.ts),
        provider: e.provider,
        provider_name: String::new(),
        event_name: String::new(),
        id: e.id,
        version: e.version,
        level: e.level,
        opcode: e.opcode,
        task: e.task,
        keyword: e.keyword,
        pid: e.pid,
        tid: e.tid,
        kind: Kind::ManifestRaw,
        complete: true,
        fields: Vec::new(),
        message: None,
        raw_values: Vec::new(),
    };
    if let Some(t) = e.ext(reader::EXT_PROV_TRAITS) {
        if let Some(n) = tlg::provider_name(t) {
            ev.provider_name = n;
        }
    }
    if e.flags & reader::EH_TRACE_MESSAGE != 0 {
        ev.kind = Kind::Wpp;
        ev.complete = false;
    } else if let Some(m) = e.ext(reader::EXT_EVENT_SCHEMA_TL) {
        let meta = tl_meta.entry(m).or_insert_with(|| tlg::parse_meta(m));
        match meta {
            Some(meta) => {
                let d = tlg::decode(meta, e.user, ptr);
                ev.kind = Kind::TraceLogging;
                ev.event_name = meta.name.clone();
                ev.fields = d.fields;
                ev.complete = d.complete;
            }
            None => {
                ev.kind = Kind::TraceLogging;
                ev.complete = false;
                ev.fields = tdh::raw_fields(e.user);
            }
        }
    } else if e.flags & reader::EH_STRING_ONLY != 0 {
        ev.kind = Kind::ManifestEmbedded;
        let s = value::utf16_len(e.user);
        ev.fields.push(("Text".into(), value::clip(s)));
    } else {
        let key = (e.provider, e.id, e.version);
        // Preference: embedded in the bundle > installed on this Windows machine
        // > built-in template. A live schema that does not fit the payload
        // (other Windows build) gives way to the template.
        let embedded = pool.and_then(|p| p.get(&key));
        let live = if embedded.is_none() {
            live_schema(e)
        } else {
            None
        };
        let resolve = |name: &str| match pool {
            Some(p) => p.resolve_map(e, name),
            None => live_map(e, name).or_else(|| bundled::table().map(&e.provider, name)),
        };
        let maps: tdh::MapResolver<'_> = &resolve;
        let mut chosen: Option<(&tdh::Schema, tdh::Decoded)> = None;
        if let Some(s) = embedded {
            chosen = Some((s, tdh::decode(s, e.user, ptr, Some(maps))));
        } else {
            // Live > supplied schema table (--etw-schemas) > built-in TDH
            // schemas > built-in templates. The first one that fits the payload
            // wins; if none fits, the last candidate (most generic) is shown.
            let cands = [
                live.as_deref(),
                pool.and_then(|p| p.extra_schema(&key)),
                tdh::dumped().get(&key),
                templates.get(&key),
            ];
            let mut last: Option<(&tdh::Schema, tdh::Decoded)> = None;
            for s in cands.into_iter().flatten() {
                let d = tdh::decode(s, e.user, ptr, Some(maps));
                if d.complete {
                    chosen = Some((s, d));
                    break;
                }
                last = Some((s, d));
            }
            if chosen.is_none() {
                chosen = last;
            }
        }
        match chosen {
            Some((s, d)) => {
                ev.kind = match s.source {
                    tdh::SchemaSource::Embedded => Kind::ManifestEmbedded,
                    tdh::SchemaSource::Template => Kind::ManifestTemplate,
                    tdh::SchemaSource::Live => Kind::ManifestLive,
                };
                map_counts = (d.map_fields, d.map_resolved);
                ev.raw_values = d.raw_values;
                if ev.provider_name.is_empty() {
                    ev.provider_name = s.provider.clone();
                }
                ev.event_name = s.event_name.clone();
                ev.complete = d.complete;
                ev.message = d.message;
                ev.fields = d.fields;
                if !d.complete && ev.fields.is_empty() {
                    ev.fields = tdh::raw_fields(e.user);
                }
            }
            None => {
                ev.kind = Kind::ManifestRaw;
                ev.complete = false;
                ev.fields = tdh::raw_fields(e.user);
            }
        }
    }
    if ev.provider_name.is_empty() {
        if let Some(n) = names.get(&e.provider) {
            ev.provider_name = n.to_string();
        }
    }
    (ev, map_counts.0, map_counts.1)
}

/// Schema of the provider installed on this machine (Windows only). Not in unit
/// tests: they must give the same result on every machine.
#[cfg(all(windows, not(test)))]
fn live_schema(e: &EventRecord<'_>) -> Option<Arc<tdh::Schema>> {
    live::schema(e)
}

#[cfg(any(not(windows), test))]
fn live_schema(_e: &EventRecord<'_>) -> Option<Arc<tdh::Schema>> {
    None
}

/// Value map of the provider installed on this machine (Windows only, not in unit
/// tests).
#[cfg(all(windows, not(test)))]
fn live_map(e: &EventRecord<'_>, name: &str) -> Option<Arc<tdh::EventMap>> {
    live::map(e, name)
}

#[cfg(any(not(windows), test))]
fn live_map(_e: &EventRecord<'_>, _name: &str) -> Option<Arc<tdh::EventMap>> {
    None
}

/// FILETIME → UTC.
pub fn filetime_utc(ft: i64) -> Option<chrono::DateTime<chrono::Utc>> {
    let secs = ft.div_euclid(10_000_000) - 11_644_473_600;
    let nanos = (ft.rem_euclid(10_000_000) * 100) as u32;
    chrono::DateTime::from_timestamp(secs, nanos)
}
