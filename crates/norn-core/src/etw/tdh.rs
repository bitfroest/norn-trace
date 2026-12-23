//! Manifest-based events: schema model, decoding of the payload by schema,
//! parsing of embedded `TRACE_EVENT_INFO` blobs and of the built-in templates.
//!
//! Schemas come from three clean sources (in this order of preference):
//! 1. `TRACE_EVENT_INFO` blobs that Windows embeds when it merges a trace
//!    (classic records of the "EventMetadata" class, see [`EVENT_METADATA_GUID`]).
//!    Layout per the public tdh.h documentation (`TRACE_EVENT_INFO`,
//!    `EVENT_PROPERTY_INFO`).
//! 2. On Windows only: the manifests of the providers installed on the machine
//!    that runs norn-trace (TDH, see [`super::live`]).
//! 3. Templates generated from the manifest dumps of airbus-cert/etl-parser
//!    (Apache-2.0), see `data/etw-templates.tsv` and THIRD_PARTY_NOTICES.
//!
//! Value maps (`valueMap` / `bitMap` of a manifest) come from `EVENT_MAP_INFO`
//! blobs embedded next to the schemas ("EventMetadata" class 33), on Windows
//! from TDH, and last from the built-in table generated with TDH on Windows
//! ([`super::bundled`]; it also names the map of each template field). Mapped integers are rendered as `Name (raw)` and
//! bit maps as `A|B (0x..)`.

use super::reader::{u16_at, u32_at};
use super::value::*;
use super::Guid;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

/// Class GUID of the "EventMetadata" records that carry `TRACE_EVENT_INFO` blobs.
pub const EVENT_METADATA_GUID: Guid = Guid([
    0xc1, 0xf6, 0xcc, 0xbb, 0xd1, 0x6c, 0xc4, 0x48, 0x80, 0xff, 0x83, 0x94, 0x82, 0xe3, 0x76, 0x71,
]);

// PROPERTY_FLAGS
const PROPERTY_STRUCT: u32 = 0x1;
const PROPERTY_PARAM_LENGTH: u32 = 0x2;
const PROPERTY_PARAM_COUNT: u32 = 0x4;
const PROPERTY_PARAM_FIXED_LENGTH: u32 = 0x10;
const PROPERTY_PARAM_FIXED_COUNT: u32 = 0x20;

#[derive(Debug, Clone, Default)]
pub struct Prop {
    pub name: String,
    pub flags: u32,
    pub in_type: u16,
    pub out_type: u16,
    /// Fixed count or index of the count property.
    pub count: u16,
    /// Fixed length or index of the length property.
    pub length: u16,
    pub struct_start: u16,
    pub struct_members: u16,
    /// Multiplier for a length taken from another property (template `B2@`).
    pub len_scale: u8,
    /// Name of the value map of the manifest (empty: none).
    pub map_name: String,
    /// Resolved value map.
    pub map: Option<Arc<EventMap>>,
}

/// A value map or bit map of a manifest (`EVENT_MAP_INFO`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventMap {
    pub bitmap: bool,
    pub entries: Vec<(u32, String)>,
}

impl EventMap {
    /// Render `v` with the map; `raw` is the plain rendering of the value.
    /// None if the map has no name for the value.
    pub fn render(&self, v: u64, raw: &str) -> Option<String> {
        let v32 = u32::try_from(v).ok()?;
        if !self.bitmap || v32 == 0 {
            let name = self.entries.iter().find(|e| e.0 == v32)?;
            return Some(if self.bitmap {
                format!("{} (0x0)", name.1)
            } else {
                format!("{} ({raw})", name.1)
            });
        }
        let mut names: Vec<&str> = Vec::new();
        let mut known = 0u32;
        for (bits, name) in &self.entries {
            if *bits != 0 && v32 & bits == *bits && !names.contains(&name.as_str()) {
                names.push(name);
                known |= bits;
            }
        }
        if names.is_empty() {
            return None;
        }
        let rest = v32 & !known;
        let mut s = names.join("|");
        if rest != 0 {
            s.push_str(&format!("|0x{rest:X}"));
        }
        Some(format!("{s} (0x{v32:X})"))
    }
}

/// Map flags of `EVENT_MAP_INFO` (tdh.h `MAP_FLAGS`).
const EVENTMAP_INFO_FLAG_MANIFEST_VALUEMAP: u32 = 0x1;
const EVENTMAP_INFO_FLAG_MANIFEST_BITMAP: u32 = 0x2;
const EVENTMAP_INFO_FLAG_MANIFEST_PATTERNMAP: u32 = 0x4;
const EVENTMAP_INFO_FLAG_WBEM_VALUEMAP: u32 = 0x8;
const EVENTMAP_INFO_FLAG_WBEM_BITMAP: u32 = 0x10;

/// Parse an `EVENT_MAP_INFO` blob (offsets relative to its start).
/// Returns the map name and the map; pattern maps and string-valued maps are
/// not supported (None).
pub fn parse_map_info(b: &[u8]) -> Option<(String, EventMap)> {
    let name = str_at(b, u32_at(b, 0)?);
    let flag = u32_at(b, 4)?;
    let count = u32_at(b, 8)? as usize;
    let value_type = u32_at(b, 12)?;
    if flag & EVENTMAP_INFO_FLAG_MANIFEST_PATTERNMAP != 0 || value_type != 0 || count > 65536 {
        return None;
    }
    let bitmap = flag & (EVENTMAP_INFO_FLAG_MANIFEST_BITMAP | EVENTMAP_INFO_FLAG_WBEM_BITMAP) != 0;
    if !bitmap
        && flag & (EVENTMAP_INFO_FLAG_MANIFEST_VALUEMAP | EVENTMAP_INFO_FLAG_WBEM_VALUEMAP) == 0
    {
        return None;
    }
    if b.len() < 16 + 8 * count {
        return None;
    }
    let mut entries = Vec::with_capacity(count);
    for k in 0..count {
        let o = 16 + 8 * k;
        let text = str_at(b, u32_at(b, o)?);
        let value = u32_at(b, o + 4)?;
        if !text.is_empty() {
            entries.push((value, text));
        }
    }
    if entries.is_empty() {
        return None;
    }
    Some((name, EventMap { bitmap, entries }))
}

/// Parse the payload of an embedded map record ("EventMetadata" class 33):
/// provider GUID followed by `EVENT_MAP_INFO`.
pub fn parse_map_record(user: &[u8]) -> Option<((Guid, String), EventMap)> {
    if user.len() < 32 {
        return None;
    }
    let provider = Guid::from_le(&user[..16]);
    let (name, map) = parse_map_info(&user[16..])?;
    if name.is_empty() {
        return None;
    }
    Some(((provider, name), map))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaSource {
    /// `TRACE_EVENT_INFO` embedded in an ETL file of the same bundle.
    Embedded,
    /// Built-in template.
    Template,
    /// Manifest of the provider installed on this Windows machine (TDH).
    Live,
}

#[derive(Debug, Clone)]
pub struct Schema {
    pub provider: String,
    pub event_name: String,
    pub channel: String,
    pub message: String,
    pub props: Vec<Prop>,
    pub top: usize,
    pub source: SchemaSource,
}

pub struct Decoded {
    pub fields: Vec<(String, String)>,
    pub complete: bool,
    pub message: Option<String>,
    /// Fields rendered with a value map: (index in `fields`, raw rendering).
    pub raw_values: Vec<(usize, String)>,
    /// Integer fields that have a value map in the schema.
    pub map_fields: usize,
    /// ... of which the value was found in the map.
    pub map_resolved: usize,
}

/// Resolves a value map by name for fields whose schema has no linked map.
pub type MapResolver<'r> = &'r dyn Fn(&str) -> Option<Arc<EventMap>>;

/// Decode a payload with a schema. `maps` resolves value maps that are named
/// in the schema but not linked to it (bundle, live, built-in table).
pub fn decode(s: &Schema, data: &[u8], ptr: usize, maps: Option<MapResolver<'_>>) -> Decoded {
    let mut st = State {
        s,
        maps,
        d: data,
        cur: 0,
        ptr,
        vals: vec![None; s.props.len()],
        tops: vec![None; s.top],
        out: Vec::new(),
        raw_values: Vec::new(),
        map_fields: 0,
        map_resolved: 0,
    };
    let mut complete = true;
    for i in 0..s.top.min(s.props.len()) {
        match st.prop(i, "", true) {
            Some(v) => st.tops[i] = v,
            None => {
                complete = false;
                break;
            }
        }
    }
    if complete && st.cur < data.len() && data[st.cur..].iter().any(|&b| b != 0) {
        complete = false;
    }
    let message = (complete && !s.message.is_empty()).then(|| render_message(&s.message, &st.tops));
    Decoded {
        fields: st.out,
        complete,
        message,
        raw_values: st.raw_values,
        map_fields: st.map_fields,
        map_resolved: st.map_resolved,
    }
}

struct State<'a> {
    s: &'a Schema,
    maps: Option<MapResolver<'a>>,
    d: &'a [u8],
    cur: usize,
    ptr: usize,
    vals: Vec<Option<u64>>,
    tops: Vec<Option<String>>,
    out: Vec<(String, String)>,
    raw_values: Vec<(usize, String)>,
    map_fields: usize,
    map_resolved: usize,
}

impl State<'_> {
    fn param(&self, idx: u16) -> Option<usize> {
        self.vals
            .get(idx as usize)
            .copied()
            .flatten()
            .map(|v| v as usize)
    }

    /// Decode property `i`; returns its rendered value (for message inserts).
    fn prop(&mut self, i: usize, prefix: &str, top: bool) -> Option<Option<String>> {
        let p = self.s.props.get(i)?.clone();
        let name = if prefix.is_empty() {
            p.name.clone()
        } else {
            format!("{prefix}.{}", p.name)
        };
        let (count, array) = if p.flags & PROPERTY_PARAM_COUNT != 0 {
            (self.param(p.count)?, true)
        } else {
            let fixed = p.flags & PROPERTY_PARAM_FIXED_COUNT != 0 || p.count > 1;
            (if fixed { p.count as usize } else { 1 }, fixed)
        };
        if count > 4096 {
            return None;
        }
        if p.flags & PROPERTY_STRUCT != 0 {
            for k in 0..count {
                let sub = if array {
                    format!("{name}[{k}]")
                } else {
                    name.clone()
                };
                let start = p.struct_start as usize;
                for m in start..start + p.struct_members as usize {
                    self.prop(m, &sub, false)?;
                }
            }
            return Some(None);
        }
        let length = if p.flags & PROPERTY_PARAM_LENGTH != 0 {
            Some(self.param(p.length)? * p.len_scale.max(1) as usize)
        } else if p.flags & PROPERTY_PARAM_FIXED_LENGTH != 0 || p.length > 0 {
            Some(p.length as usize)
        } else {
            None
        };
        let mut vals = Vec::new();
        let mut raws = Vec::new();
        let mut mapped = false;
        let map = if p.map_name.is_empty() {
            None
        } else {
            p.map
                .clone()
                .or_else(|| self.maps.and_then(|f| f(&p.map_name)))
        };
        for k in 0..count {
            let (v, num) = self.element(&p, &name, length)?;
            if k == 0 && !array {
                self.vals[i] = num;
            }
            let v = match (num, p.map_name.is_empty()) {
                (Some(n), false) => {
                    self.map_fields += 1;
                    match map.as_ref().and_then(|m| m.render(n, &v)) {
                        Some(label) => {
                            self.map_resolved += 1;
                            mapped = true;
                            if k < MAX_ARRAY {
                                raws.push(v);
                            }
                            label
                        }
                        None => {
                            if k < MAX_ARRAY {
                                raws.push(v.clone());
                            }
                            v
                        }
                    }
                }
                _ => {
                    if k < MAX_ARRAY {
                        raws.push(v.clone());
                    }
                    v
                }
            };
            if k < MAX_ARRAY {
                vals.push(v);
            }
        }
        if mapped {
            let raw = if array {
                if count > MAX_ARRAY {
                    raws.push(format!("… ({count})"));
                }
                clip(format!("[{}]", raws.join(", ")))
            } else {
                raws.pop().unwrap_or_default()
            };
            self.raw_values.push((self.out.len(), raw));
        }
        let rendered = if array {
            if count > MAX_ARRAY {
                vals.push(format!("… ({count})"));
            }
            clip(format!("[{}]", vals.join(", ")))
        } else {
            vals.pop().unwrap_or_default()
        };
        let _ = top;
        self.out.push((name, rendered.clone()));
        Some(Some(rendered))
    }

    fn take(&mut self, n: usize) -> Option<&[u8]> {
        let s = self.d.get(self.cur..self.cur.checked_add(n)?)?;
        self.cur += n;
        Some(s)
    }

    fn rest(&mut self) -> &[u8] {
        let s = &self.d[self.cur.min(self.d.len())..];
        self.cur = self.d.len();
        s
    }

    fn element(
        &mut self,
        p: &Prop,
        name: &str,
        length: Option<usize>,
    ) -> Option<(String, Option<u64>)> {
        let o = p.out_type;
        let hex = matches!(o, 16..=19 | 29 | 31 | 32);
        Some(match p.in_type {
            0 => (String::new(), None),
            1 => {
                let s = match length {
                    Some(n) if n > 0 => utf16_len(self.take(n * 2)?),
                    _ => {
                        let (s, n) = utf16z(self.d.get(self.cur..)?);
                        self.cur += n;
                        s
                    }
                };
                (clip(s), None)
            }
            2 => {
                let s = match length {
                    Some(n) if n > 0 => lossy8(self.take(n)?).trim_end_matches('\0').to_string(),
                    _ => {
                        let (s, n) = ansiz(self.d.get(self.cur..)?);
                        self.cur += n;
                        s
                    }
                };
                (clip(s), None)
            }
            3 => {
                let v = self.take(1)?[0] as i8;
                (v.to_string(), Some(v as u64))
            }
            4 => {
                let v = self.take(1)?[0];
                let s = if hex {
                    format!("0x{v:02X}")
                } else if o == 13 {
                    (v != 0).to_string()
                } else {
                    v.to_string()
                };
                (s, Some(v as u64))
            }
            5 => {
                let v = u16_at(self.take(2)?, 0)? as i16;
                (v.to_string(), Some(v as u64))
            }
            6 => {
                let v = u16_at(self.take(2)?, 0)?;
                let s = if hex {
                    format!("0x{v:04X}")
                } else if o == 22 {
                    u16::from_be(v).to_string()
                } else {
                    v.to_string()
                };
                (s, Some(v as u64))
            }
            7 => {
                let v = u32_at(self.take(4)?, 0)? as i32;
                (fmt_i32(name, v, hex), Some(v as u32 as u64))
            }
            8 => {
                let v = u32_at(self.take(4)?, 0)?;
                let s = if o == 23 {
                    let b = v.to_le_bytes();
                    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
                } else if o == 13 {
                    (v != 0).to_string()
                } else {
                    fmt_u32(name, v, hex)
                };
                (s, Some(v as u64))
            }
            9 => {
                let v = u64v(self.take(8)?, 0)? as i64;
                (v.to_string(), Some(v as u64))
            }
            10 => {
                let v = u64v(self.take(8)?, 0)?;
                let s = if hex {
                    format!("0x{v:016X}")
                } else {
                    v.to_string()
                };
                (s, Some(v))
            }
            11 => {
                let b = self.take(4)?;
                (
                    f32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string(),
                    None,
                )
            }
            12 => {
                let b = self.take(8)?;
                let mut a = [0u8; 8];
                a.copy_from_slice(b);
                (f64::from_le_bytes(a).to_string(), None)
            }
            13 => {
                let v = u32_at(self.take(4)?, 0)?;
                ((v != 0).to_string(), Some(v as u64))
            }
            14 => {
                let b = match length {
                    Some(n) => self.take(n)?,
                    None => self.rest(),
                };
                if p.len_scale == 2 {
                    (clip(utf16_len(b)), None)
                } else {
                    (hex_bytes(b), None)
                }
            }
            15 => {
                let g = guid_at(self.take(16)?, 0)?;
                (g.to_string(), None)
            }
            16 | 30 => {
                if self.ptr == 4 {
                    let v = u32_at(self.take(4)?, 0)?;
                    (format!("0x{v:08X}"), Some(v as u64))
                } else {
                    let v = u64v(self.take(8)?, 0)?;
                    (format!("0x{v:016X}"), Some(v))
                }
            }
            17 => {
                let v = u64v(self.take(8)?, 0)? as i64;
                (filetime(v), None)
            }
            18 => (systemtime(self.take(16)?)?, None),
            19 => {
                let (s, n) = sid(self.d.get(self.cur..)?)?;
                self.cur += n;
                (s, None)
            }
            32 => {
                self.take(2 * self.ptr)?;
                let (s, n) = sid(self.d.get(self.cur..)?)?;
                self.cur += n;
                (s, None)
            }
            20 => {
                let v = u32_at(self.take(4)?, 0)?;
                (format!("0x{v:08X}"), Some(v as u64))
            }
            21 => {
                let v = u64v(self.take(8)?, 0)?;
                (format!("0x{v:016X}"), Some(v))
            }
            22 | 24 => {
                let raw = u16_at(self.take(2)?, 0)?;
                let n = if p.in_type == 24 {
                    raw.swap_bytes()
                } else {
                    raw
                } as usize;
                (clip(utf16_len(self.take(n)?)), None)
            }
            23 | 25 => {
                let raw = u16_at(self.take(2)?, 0)?;
                let n = if p.in_type == 25 {
                    raw.swap_bytes()
                } else {
                    raw
                } as usize;
                (clip(lossy8(self.take(n)?)), None)
            }
            26 => {
                let b = match length {
                    Some(n) => self.take(n * 2)?,
                    None => self.rest(),
                };
                (clip(utf16_len(b)), None)
            }
            27 => {
                let b = match length {
                    Some(n) => self.take(n)?,
                    None => self.rest(),
                };
                (clip(lossy8(b)), None)
            }
            28 => {
                let v = u16_at(self.take(2)?, 0)?;
                (String::from_utf16_lossy(&[v]), None)
            }
            29 => ((self.take(1)?[0] as char).to_string(), None),
            31 => {
                let n = u32_at(self.take(4)?, 0)? as usize;
                (hex_bytes(self.take(n)?), None)
            }
            _ => return None,
        })
    }
}

/// Insert values into an event message template (`%1`, `%2!s!`, `%n`, `%t`, `%%`).
pub fn render_message(tpl: &str, tops: &[Option<String>]) -> String {
    let mut out = String::with_capacity(tpl.len() + 32);
    let b = tpl.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 1 < b.len() {
            let c = b[i + 1];
            if c.is_ascii_digit() {
                let mut j = i + 1;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                let n: usize = tpl[i + 1..j].parse().unwrap_or(0);
                // optional printf-style format spec: !s!
                if j < b.len() && b[j] == b'!' {
                    if let Some(k) = tpl[j + 1..].find('!') {
                        j = j + 1 + k + 1;
                    }
                }
                if let Some(Some(v)) = n.checked_sub(1).and_then(|k| tops.get(k)) {
                    out.push_str(v);
                }
                i = j;
                continue;
            }
            match c {
                b'n' | b't' | b'r' | b'b' => {
                    out.push(' ');
                    i += 2;
                    continue;
                }
                b'%' => {
                    out.push('%');
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        let ch = tpl[i..].chars().next().unwrap_or(' ');
        out.push(ch);
        i += ch.len_utf8();
    }
    // blanks are tidied where the event is shown: a line break may tell where
    // a value ends
    clip(out)
}

fn str_at(b: &[u8], off: u32) -> String {
    if off == 0 || off as usize >= b.len() {
        return String::new();
    }
    utf16z(&b[off as usize..]).0.trim().to_string()
}

/// Parse a `TRACE_EVENT_INFO` blob; returns the key and the schema.
pub fn parse_tei(b: &[u8]) -> Option<((Guid, u16, u8), Schema)> {
    if b.len() < 0x70 {
        return None;
    }
    let provider = Guid::from_le(&b[0..16]);
    let id = u16_at(b, 0x20)?;
    let version = b[0x22];
    let decoding = u32_at(b, 0x30)?;
    let prov_name = str_at(b, u32_at(b, 0x34)?);
    let channel = str_at(b, u32_at(b, 0x3C)?);
    let task = str_at(b, u32_at(b, 0x44)?);
    let opcode = str_at(b, u32_at(b, 0x48)?);
    let message = str_at(b, u32_at(b, 0x4C)?);
    let name_off = u32_at(b, 0x5C)?;
    let count = u32_at(b, 0x64)? as usize;
    let top = u32_at(b, 0x68)? as usize;
    if count > 512 || top > count || b.len() < 0x70 + 24 * count {
        return None;
    }
    let mut props = Vec::with_capacity(count);
    for k in 0..count {
        let o = 0x70 + 24 * k;
        let flags = u32_at(b, o)?;
        let mut p = Prop {
            name: str_at(b, u32_at(b, o + 4)?),
            flags,
            count: u16_at(b, o + 16)?,
            length: u16_at(b, o + 18)?,
            len_scale: 1,
            ..Default::default()
        };
        if flags & PROPERTY_STRUCT != 0 {
            p.struct_start = u16_at(b, o + 8)?;
            p.struct_members = u16_at(b, o + 10)?;
        } else {
            p.in_type = u16_at(b, o + 8)?;
            p.out_type = u16_at(b, o + 10)?;
            p.map_name = str_at(b, u32_at(b, o + 12)?);
        }
        props.push(p);
    }
    // Event name: TraceLogging/"EventName" when present (decoding source 3),
    // otherwise task and opcode names of the manifest.
    let mut event_name = if decoding == 3 {
        str_at(b, name_off)
    } else {
        String::new()
    };
    if event_name.is_empty() {
        event_name = match (
            task.is_empty(),
            opcode.is_empty() || opcode.starts_with("win:"),
        ) {
            (false, false) => format!("{task}/{opcode}"),
            (false, true) => task,
            (true, false) => opcode,
            _ => String::new(),
        };
    }
    Some((
        (provider, id, version),
        Schema {
            provider: prov_name,
            event_name,
            channel,
            message,
            props,
            top,
            source: SchemaSource::Embedded,
        },
    ))
}

const PROVIDERS_TSV: &str = include_str!("../../data/etw-providers.tsv");
const TEMPLATES_TSV: &str = include_str!("../../data/etw-templates.tsv");
const SCHEMAS_TSV: &str = include_str!("../../data/etw-schemas.tsv");

/// Escape a text column of the schema table (tab, line breaks, `;` and `,`).
fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"),
            '\t' => o.push_str("\\t"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            ';' => o.push_str("\\s"),
            ',' => o.push_str("\\c"),
            c => o.push(c),
        }
    }
    o
}

fn unesc(s: &str) -> String {
    if !s.contains('\\') {
        return s.to_string();
    }
    let mut o = String::with_capacity(s.len());
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            o.push(c);
            continue;
        }
        match it.next() {
            Some('t') => o.push('\t'),
            Some('n') => o.push('\n'),
            Some('r') => o.push('\r'),
            Some('s') => o.push(';'),
            Some('c') => o.push(','),
            Some(x) => o.push(x),
            None => o.push('\\'),
        }
    }
    o
}

/// One line of the schema table: the complete manifest schema of an event
/// as TDH reports it (`TRACE_EVENT_INFO`), written by `etw_map_dump` /
/// `norn-trace etw-dump` on Windows.
///
/// `S <guid> <id> <version> <top> <event name> <channel> <message> <props>`;
/// props separated by `;`, each `name,flags,in,out,count,length,struct_start,struct_members,map`.
pub fn schema_line(k: &(Guid, u16, u8), s: &Schema) -> String {
    let props: Vec<String> = s
        .props
        .iter()
        .map(|p| {
            format!(
                "{},{},{},{},{},{},{},{},{}",
                esc(&p.name),
                p.flags,
                p.in_type,
                p.out_type,
                p.count,
                p.length,
                p.struct_start,
                p.struct_members,
                esc(&p.map_name)
            )
        })
        .collect();
    format!(
        "S\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        k.0,
        k.1,
        k.2,
        s.top,
        esc(&s.event_name),
        esc(&s.channel),
        esc(&s.message),
        props.join(";")
    )
}

fn parse_schema_cols(cols: &[&str]) -> Option<((Guid, u16, u8), Schema)> {
    if cols.len() < 9 || cols[0] != "S" {
        return None;
    }
    let g = Guid::parse(cols[1])?;
    let id = cols[2].parse::<u16>().ok()?;
    let ver = cols[3].parse::<u8>().ok()?;
    let top = cols[4].parse::<usize>().ok()?;
    let mut props = Vec::new();
    if !cols[8].is_empty() {
        for f in cols[8].split(';') {
            let c: Vec<&str> = f.split(',').collect();
            if c.len() != 9 {
                return None;
            }
            let n = |i: usize| c[i].parse::<u16>().ok();
            props.push(Prop {
                name: unesc(c[0]),
                flags: c[1].parse().ok()?,
                in_type: n(2)?,
                out_type: n(3)?,
                count: n(4)?,
                length: n(5)?,
                struct_start: n(6)?,
                struct_members: n(7)?,
                len_scale: 1,
                map_name: unesc(c[8]),
                map: None,
            });
        }
    }
    if top > props.len() || props.len() > 512 {
        return None;
    }
    // indices into props must stay in range
    for p in &props {
        if p.flags & PROPERTY_STRUCT != 0
            && p.struct_start as usize + p.struct_members as usize > props.len()
        {
            return None;
        }
    }
    Some((
        (g, id, ver),
        Schema {
            provider: String::new(),
            event_name: unesc(cols[5]),
            channel: unesc(cols[6]),
            message: unesc(cols[7]),
            props,
            top,
            source: SchemaSource::Template,
        },
    ))
}

/// Parse a schema table (`P` and `S` lines; other lines are ignored).
/// Provider names come from the `P` lines, else from the built-in names.
pub fn parse_schema_table(text: &str) -> HashMap<(Guid, u16, u8), Schema> {
    let mut names: HashMap<Guid, String> = HashMap::new();
    let mut m = HashMap::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.first() {
            Some(&"P") if cols.len() >= 3 => {
                if let Some(g) = Guid::parse(cols[1]) {
                    names.insert(g, cols[2].to_string());
                }
            }
            Some(&"S") => {
                if let Some((k, s)) = parse_schema_cols(&cols) {
                    m.entry(k).or_insert(s);
                }
            }
            _ => {}
        }
    }
    let builtin = provider_names();
    for ((g, _, _), s) in m.iter_mut() {
        s.provider = names
            .get(g)
            .cloned()
            .or_else(|| builtin.get(g).map(|n| n.to_string()))
            .unwrap_or_default();
    }
    m
}

/// Built-in full schemas generated with TDH on GitHub Windows runners
/// (`data/etw-schemas.tsv`). Preferred over the older templates because they
/// carry event names, messages and value map names.
pub fn dumped() -> &'static HashMap<(Guid, u16, u8), Schema> {
    static M: OnceLock<HashMap<(Guid, u16, u8), Schema>> = OnceLock::new();
    M.get_or_init(|| {
        if std::env::var_os("NORN_TRACE_NO_BUNDLED_SCHEMAS").is_some() {
            HashMap::new()
        } else {
            parse_schema_table(SCHEMAS_TSV)
        }
    })
}

/// Provider names from the built-in table.
pub fn provider_names() -> &'static HashMap<Guid, &'static str> {
    static M: OnceLock<HashMap<Guid, &'static str>> = OnceLock::new();
    M.get_or_init(|| {
        let mut m = HashMap::new();
        for line in PROVIDERS_TSV.lines() {
            let mut it = line.split('\t');
            if it.next() != Some("P") {
                continue;
            }
            if let (Some(g), Some(n)) = (it.next().and_then(Guid::parse), it.next()) {
                m.insert(g, n);
            }
        }
        // Providers that are not in the generated table but occur in Intune bundles.
        for (g, n) in EXTRA_PROVIDERS {
            if let Some(g) = Guid::parse(g) {
                m.entry(g).or_insert(*n);
            }
        }
        m
    })
}

/// Additional public provider names (documented by Microsoft).
const EXTRA_PROVIDERS: &[(&str, &str)] = &[(
    "945a8954-c147-4acd-923f-40c45405a658",
    "Microsoft-Windows-WindowsUpdateClient",
)];

/// Built-in templates keyed by (provider, event id, version).
pub fn templates() -> &'static HashMap<(Guid, u16, u8), Schema> {
    static M: OnceLock<HashMap<(Guid, u16, u8), Schema>> = OnceLock::new();
    M.get_or_init(|| {
        let names = provider_names();
        let bundled = super::bundled::table();
        let mut m = HashMap::new();
        for line in TEMPLATES_TSV.lines() {
            let cols: Vec<&str> = line.split('\t').collect();
            if cols.len() < 4 || cols[0] != "E" {
                continue;
            }
            let (Some(g), Ok(id), Ok(ver)) = (
                Guid::parse(cols[1]),
                cols[2].parse::<u16>(),
                cols[3].parse::<u8>(),
            ) else {
                continue;
            };
            let spec = cols.get(4).copied().unwrap_or("");
            if let Some(mut props) = template_props(spec) {
                if let Some(refs) = bundled.fields.get(&(g, id, ver)) {
                    link_map_names(&mut props, refs);
                }
                let top = props.len();
                m.insert(
                    (g, id, ver),
                    Schema {
                        provider: names.get(&g).map(|s| s.to_string()).unwrap_or_default(),
                        event_name: String::new(),
                        channel: String::new(),
                        message: String::new(),
                        props,
                        top,
                        source: SchemaSource::Template,
                    },
                );
            }
        }
        m
    })
}

/// Give template fields the map names of the built-in table: by field name,
/// else by position when that field is an integer.
fn link_map_names(props: &mut [Prop], refs: &[super::bundled::FieldMap]) {
    for r in refs {
        let by_name = props
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case(&r.field));
        let i = by_name.or_else(|| {
            let i = r.index as usize;
            props
                .get(i)
                .filter(|p| matches!(p.in_type, 3..=10 | 20 | 21))
                .map(|_| i)
        });
        if let Some(p) = i.and_then(|i| props.get_mut(i)) {
            if p.map_name.is_empty() && p.in_type != 14 {
                p.map_name = r.map.clone();
            }
        }
    }
}

fn template_props(spec: &str) -> Option<Vec<Prop>> {
    let mut props: Vec<Prop> = Vec::new();
    if spec.is_empty() {
        return Some(props);
    }
    for f in spec.split(',') {
        let (name, ty) = f.split_once(':')?;
        let mut p = Prop {
            name: name.to_string(),
            len_scale: 1,
            ..Default::default()
        };
        let simple = |t: &str| -> Option<u16> {
            Some(match t {
                "W" => 1,
                "A" => 2,
                "i8" => 3,
                "u8" => 4,
                "i16" => 5,
                "u16" => 6,
                "i32" => 7,
                "u32" => 8,
                "i64" => 9,
                "u64" => 10,
                "f32" => 11,
                "f64" => 12,
                "G" => 15,
                "ST" => 18,
                "SID" => 19,
                _ => return None,
            })
        };
        if let Some(t) = simple(ty) {
            p.in_type = t;
        } else if let Some(n) = ty.strip_prefix("B=") {
            p.in_type = 14;
            p.flags = PROPERTY_PARAM_FIXED_LENGTH;
            p.length = n.parse().ok()?;
        } else {
            let r = ty.strip_prefix("B@").or_else(|| ty.strip_prefix("B2@"))?;
            p.in_type = 14;
            p.flags = PROPERTY_PARAM_LENGTH;
            p.length = props.iter().position(|q| q.name == r)? as u16;
            if ty.starts_with("B2@") {
                p.len_scale = 2;
            }
        }
        props.push(p);
    }
    Some(props)
}

/// Heuristic rendering of a payload without schema: UTF-16 strings and 32-bit words.
pub fn raw_fields(d: &[u8]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut n = 0usize;
    while i < d.len() && out.len() < 24 {
        n += 1;
        // UTF-16 string: at least 3 printable units followed by a terminator
        let mut j = i;
        while j + 1 < d.len() {
            let u = u16::from_le_bytes([d[j], d[j + 1]]);
            if u == 0 || !(0x20..0xD800).contains(&u) {
                break;
            }
            j += 2;
        }
        let units = (j - i) / 2;
        if units >= 3 && j + 1 < d.len() && d[j] == 0 && d[j + 1] == 0 {
            out.push((format!("raw{n}"), clip(utf16_len(&d[i..j]))));
            i = j + 2;
            continue;
        }
        if i + 4 <= d.len() {
            let v = u32_at(d, i).unwrap_or(0);
            let s = if v >= 0x8000_0000 {
                format!("0x{v:08X}")
            } else {
                v.to_string()
            };
            out.push((format!("raw{n}"), s));
            i += 4;
        } else {
            out.push((format!("raw{n}"), hex_bytes(&d[i..])));
            break;
        }
    }
    if i < d.len() {
        out.push(("raw_rest".into(), format!("{} bytes", d.len() - i)));
    }
    out
}
