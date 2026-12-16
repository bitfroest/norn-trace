//! TraceLogging (self-describing ETW events).
//!
//! The event schema travels with every event in the extended data item
//! `EVENT_HEADER_EXT_TYPE_EVENT_SCHEMA_TL`; the provider name in
//! `EVENT_HEADER_EXT_TYPE_PROV_TRAITS`. Metadata format as documented in
//! TraceLoggingDynamic.h of microsoft/tracelogging (MIT):
//!
//! ```text
//! EventMetadata = Size:u16, Tags:u8[] (high bit = more), Name:utf8z, Fields[]
//! FieldMetadata = Name:utf8z, InMeta:u8, [OutMeta:u8 if InMeta&0x80],
//!                 [Tags:u8[] if OutMeta&0x80], [Ccount:u16 if InMeta&0x60==0x20],
//!                 [CbSchema:u16, Schema if InMeta&0x60==0x60]
//! ```

use super::reader::{i64_at, u16_at, u32_at, u64_at};
use super::value::{self, *};

const IN_CHAIN: u8 = 0x80;
const COUNT_MASK: u8 = 0x60;
const CCOUNT: u8 = 0x20;
const VCOUNT: u8 = 0x40;
const CUSTOM: u8 = 0x60;
const OUT_CHAIN: u8 = 0x80;
pub const IN_STRUCT: u8 = 24;

#[derive(Debug, Clone)]
pub struct FieldMeta {
    pub name: String,
    pub in_type: u8,
    pub out_type: u8,
    /// 0 scalar, CCOUNT, VCOUNT or CUSTOM.
    pub arity: u8,
    pub ccount: u16,
}

#[derive(Debug, Clone)]
pub struct EventMeta {
    pub name: String,
    pub fields: Vec<FieldMeta>,
}

fn utf8z(d: &[u8], p: &mut usize) -> Option<String> {
    let rest = d.get(*p..)?;
    let n = rest.iter().position(|&b| b == 0)?;
    let s = value::lossy8(&rest[..n]);
    *p += n + 1;
    Some(s)
}

fn skip_tags(d: &[u8], p: &mut usize) -> Option<()> {
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        if b & 0x80 == 0 {
            return Some(());
        }
    }
}

/// Parse the TraceLogging event metadata blob.
pub fn parse_meta(m: &[u8]) -> Option<EventMeta> {
    let size = (u16_at(m, 0)? as usize).min(m.len());
    let m = &m[..size];
    let mut p = 2;
    skip_tags(m, &mut p)?;
    let name = utf8z(m, &mut p)?;
    let mut fields = Vec::new();
    while p < m.len() {
        let fname = utf8z(m, &mut p)?;
        let in_meta = *m.get(p)?;
        p += 1;
        let mut out_type = 0;
        if in_meta & IN_CHAIN != 0 {
            let out_meta = *m.get(p)?;
            p += 1;
            out_type = out_meta & 0x7F;
            if out_meta & OUT_CHAIN != 0 {
                skip_tags(m, &mut p)?;
            }
        }
        let arity = in_meta & COUNT_MASK;
        let mut ccount = 0;
        if arity == CCOUNT {
            ccount = u16_at(m, p)?;
            p += 2;
        } else if arity == CUSTOM {
            let cb = u16_at(m, p)? as usize;
            p += 2 + cb;
        }
        fields.push(FieldMeta {
            name: fname,
            in_type: in_meta & 0x1F,
            out_type,
            arity,
            ccount,
        });
    }
    Some(EventMeta { name, fields })
}

/// Provider name from a `PROV_TRAITS` extended item (Size:u16, Name:utf8z, ...).
pub fn provider_name(traits: &[u8]) -> Option<String> {
    let mut p = 2;
    let s = utf8z(traits, &mut p)?;
    (!s.is_empty()).then_some(s)
}

pub struct Decoded {
    pub fields: Vec<(String, String)>,
    /// false if the payload did not match the schema (remaining fields missing).
    pub complete: bool,
}

/// Decode the payload of a TraceLogging event.
pub fn decode(meta: &EventMeta, data: &[u8], ptr: usize) -> Decoded {
    let mut out = Vec::new();
    let mut cur = 0usize;
    let mut i = 0usize;
    let mut complete = true;
    while i < meta.fields.len() {
        if decode_field(&meta.fields, &mut i, data, &mut cur, ptr, "", &mut out).is_none() {
            complete = false;
            break;
        }
    }
    if complete && cur < data.len() && data[cur..].iter().any(|&b| b != 0) {
        // trailing bytes: schema and data disagree
        complete = false;
    }
    Decoded {
        fields: out,
        complete,
    }
}

/// Number of metadata entries a field occupies (structs include their members).
fn span(fields: &[FieldMeta], i: usize) -> usize {
    let f = &fields[i];
    if f.in_type != IN_STRUCT {
        return 1;
    }
    let mut n = 1;
    for _ in 0..f.out_type {
        if i + n >= fields.len() {
            break;
        }
        n += span(fields, i + n);
    }
    n
}

fn decode_field(
    fields: &[FieldMeta],
    i: &mut usize,
    d: &[u8],
    cur: &mut usize,
    ptr: usize,
    prefix: &str,
    out: &mut Vec<(String, String)>,
) -> Option<()> {
    let f = &fields[*i];
    let name = if prefix.is_empty() {
        f.name.clone()
    } else {
        format!("{prefix}.{}", f.name)
    };
    let width = span(fields, *i);
    let count = match f.arity {
        CCOUNT => Some(f.ccount as usize),
        VCOUNT => {
            let n = u16_at(d, *cur)? as usize;
            *cur += 2;
            Some(n)
        }
        _ => None,
    };
    if f.arity == CUSTOM {
        let n = u16_at(d, *cur)? as usize;
        *cur += 2 + n;
        if *cur > d.len() {
            return None;
        }
        out.push((name, format!("<{n} Bytes, eigenes Schema>")));
        *i += width;
        return Some(());
    }
    if f.in_type == IN_STRUCT {
        let reps = count.unwrap_or(1);
        for r in 0..reps {
            let mut j = *i + 1;
            let sub = if count.is_some() {
                format!("{name}[{r}]")
            } else {
                name.clone()
            };
            while j < *i + width {
                decode_field(fields, &mut j, d, cur, ptr, &sub, out)?;
            }
        }
        *i += width;
        return Some(());
    }
    match count {
        None => {
            let v = scalar(f, &name, d, cur, ptr)?;
            out.push((name, v));
        }
        Some(n) => {
            let mut vals = Vec::new();
            for k in 0..n {
                let v = scalar(f, &name, d, cur, ptr)?;
                if k < MAX_ARRAY {
                    vals.push(v);
                }
            }
            if n > MAX_ARRAY {
                vals.push(format!("… ({n})"));
            }
            out.push((name, clip(format!("[{}]", vals.join(", ")))));
        }
    }
    *i += 1;
    Some(())
}

fn take<'a>(d: &'a [u8], cur: &mut usize, n: usize) -> Option<&'a [u8]> {
    let s = d.get(*cur..*cur + n)?;
    *cur += n;
    Some(s)
}

/// OutType values used for rendering (TraceLoggingDynamic.h `OutType`).
const OUT_STRING: u8 = 0x02;
const OUT_BOOLEAN: u8 = 0x03;
const OUT_HEX: u8 = 0x04;
const OUT_IPV4: u8 = 0x08;
const OUT_NTSTATUS: u8 = 0x0E;
const OUT_HRESULT: u8 = 0x0F;
const OUT_FILETIME: u8 = 0x10;

fn scalar(f: &FieldMeta, name: &str, d: &[u8], cur: &mut usize, ptr: usize) -> Option<String> {
    let o = f.out_type;
    Some(match f.in_type {
        0 => String::new(),
        1 => {
            let (s, n) = utf16z(d.get(*cur..)?);
            if n == 0 {
                return None;
            }
            *cur += n;
            clip(s)
        }
        2 => {
            let (s, n) = ansiz(d.get(*cur..)?);
            if n == 0 {
                return None;
            }
            *cur += n;
            clip(s)
        }
        3 => {
            let v = take(d, cur, 1)?[0] as i8;
            if o == OUT_STRING {
                (v as u8 as char).to_string()
            } else {
                v.to_string()
            }
        }
        4 => {
            let v = take(d, cur, 1)?[0];
            match o {
                OUT_STRING => (v as char).to_string(),
                OUT_BOOLEAN => (v != 0).to_string(),
                OUT_HEX => format!("0x{v:02X}"),
                _ => v.to_string(),
            }
        }
        5 => (u16_at(d, *cur)? as i16, *cur += 2).0.to_string(),
        6 => {
            let v = u16_at(d, *cur)?;
            *cur += 2;
            if o == OUT_HEX {
                format!("0x{v:04X}")
            } else {
                v.to_string()
            }
        }
        7 => {
            let v = u32_at(d, *cur)? as i32;
            *cur += 4;
            fmt_i32(name, v, o == OUT_HRESULT || o == OUT_HEX)
        }
        8 => {
            let v = u32_at(d, *cur)?;
            *cur += 4;
            if o == OUT_IPV4 {
                let b = v.to_le_bytes();
                format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
            } else {
                fmt_u32(
                    name,
                    v,
                    o == OUT_HEX || o == OUT_NTSTATUS || o == OUT_HRESULT,
                )
            }
        }
        9 => {
            let v = i64_at(d, *cur)?;
            *cur += 8;
            if o == OUT_FILETIME {
                filetime(v)
            } else {
                v.to_string()
            }
        }
        10 => {
            let v = u64_at(d, *cur)?;
            *cur += 8;
            if o == OUT_HEX {
                format!("0x{v:016X}")
            } else if o == OUT_FILETIME {
                filetime(v as i64)
            } else {
                v.to_string()
            }
        }
        11 => {
            let b = take(d, cur, 4)?;
            f32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string()
        }
        12 => {
            let b = take(d, cur, 8)?;
            let mut a = [0u8; 8];
            a.copy_from_slice(b);
            f64::from_le_bytes(a).to_string()
        }
        13 => {
            let v = u32_at(d, *cur)?;
            *cur += 4;
            (v != 0).to_string()
        }
        14 | 25 => {
            let n = u16_at(d, *cur)? as usize;
            *cur += 2;
            hex_bytes(take(d, cur, n)?)
        }
        15 => {
            let g = guid_at(d, *cur)?;
            *cur += 16;
            g.to_string()
        }
        16 => {
            if ptr == 4 {
                let v = u32_at(d, *cur)?;
                *cur += 4;
                format!("0x{v:08X}")
            } else {
                let v = u64_at(d, *cur)?;
                *cur += 8;
                format!("0x{v:016X}")
            }
        }
        17 => {
            let v = i64_at(d, *cur)?;
            *cur += 8;
            filetime(v)
        }
        18 => systemtime(take(d, cur, 16)?)?,
        19 => {
            let (s, n) = sid(d.get(*cur..)?)?;
            *cur += n;
            s
        }
        20 => {
            let v = u32_at(d, *cur)?;
            *cur += 4;
            format!("0x{v:08X}")
        }
        21 => {
            let v = u64_at(d, *cur)?;
            *cur += 8;
            format!("0x{v:016X}")
        }
        22 => {
            let n = u16_at(d, *cur)? as usize;
            *cur += 2;
            clip(utf16_len(take(d, cur, n)?))
        }
        23 => {
            let n = u16_at(d, *cur)? as usize;
            *cur += 2;
            clip(lossy8(take(d, cur, n)?))
        }
        _ => return None,
    })
}
