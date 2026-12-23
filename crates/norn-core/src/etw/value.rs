//! Formatting of ETW field values (shared by the TraceLogging, TDH and template decoders).

use super::reader::{u16_at, u32_at, u64_at};
use super::Guid;
use chrono::{DateTime, NaiveDate};

/// Maximum characters shown per value.
pub const MAX_VALUE: usize = 600;
/// Maximum characters kept while decoding.
const MAX_RAW: usize = 65_536;
/// Maximum elements rendered per array.
pub const MAX_ARRAY: usize = 32;

/// Read a nul-terminated UTF-16LE string; returns (text, bytes consumed incl. terminator).
pub fn utf16z(d: &[u8]) -> (String, usize) {
    let mut units = Vec::new();
    let mut i = 0;
    while i + 1 < d.len() {
        let u = u16::from_le_bytes([d[i], d[i + 1]]);
        i += 2;
        if u == 0 {
            return (String::from_utf16_lossy(&units), i);
        }
        units.push(u);
    }
    (String::from_utf16_lossy(&units), d.len())
}

/// Read a nul-terminated 8-bit string; returns (text, bytes consumed incl. terminator).
pub fn ansiz(d: &[u8]) -> (String, usize) {
    match d.iter().position(|&b| b == 0) {
        Some(n) => (lossy8(&d[..n]), n + 1),
        None => (lossy8(d), d.len()),
    }
}

/// UTF-8 if valid, otherwise Windows-1252.
pub fn lossy8(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => encoding_rs::WINDOWS_1252.decode(b).0.into_owned(),
    }
}

pub fn utf16_len(d: &[u8]) -> String {
    let units: Vec<u16> = d
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s = String::from_utf16_lossy(&units);
    s.trim_end_matches('\0').to_string()
}

/// A decoded value: whole and with its line breaks, only its size is bounded.
/// It is cut for display ([`shown`]) after secrets were removed from it.
pub fn clip(s: String) -> String {
    cut(s, MAX_RAW)
}

/// A value as events show it: cut and on one line.
pub fn shown(s: &str) -> String {
    cut(s.to_string(), MAX_VALUE).replace(['\r', '\n'], " ")
}

fn cut(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = max;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push('…');
    }
    s
}

pub fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len().min(64) * 2 + 4);
    for x in b.iter().take(64) {
        s.push_str(&format!("{x:02X}"));
    }
    if b.len() > 64 {
        s.push('…');
    }
    s
}

pub fn filetime(v: i64) -> String {
    if v <= 0 {
        return v.to_string();
    }
    let secs = v / 10_000_000 - 11_644_473_600;
    let nanos = (v % 10_000_000) * 100;
    match DateTime::from_timestamp(secs, nanos as u32) {
        Some(t) => t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string(),
        None => v.to_string(),
    }
}

pub fn systemtime(d: &[u8]) -> Option<String> {
    let y = u16_at(d, 0)? as i32;
    let mo = u16_at(d, 2)? as u32;
    let day = u16_at(d, 6)? as u32;
    let h = u16_at(d, 8)? as u32;
    let mi = u16_at(d, 10)? as u32;
    let s = u16_at(d, 12)? as u32;
    let ms = u16_at(d, 14)? as u32;
    Some(
        match NaiveDate::from_ymd_opt(y, mo, day).and_then(|x| x.and_hms_milli_opt(h, mi, s, ms)) {
            Some(t) => t.format("%Y-%m-%dT%H:%M:%S%.3f").to_string(),
            None => format!("{y:04}-{mo:02}-{day:02} {h:02}:{mi:02}:{s:02}"),
        },
    )
}

/// SID in binary form; returns (text, size).
pub fn sid(d: &[u8]) -> Option<(String, usize)> {
    let rev = *d.first()?;
    let n = *d.get(1)? as usize;
    let size = 8 + 4 * n;
    if d.len() < size || n > 15 {
        return None;
    }
    let mut auth = 0u64;
    for b in &d[2..8] {
        auth = (auth << 8) | *b as u64;
    }
    let mut s = format!("S-{rev}-{auth}");
    for i in 0..n {
        s.push_str(&format!("-{}", u32_at(d, 8 + 4 * i)?));
    }
    Some((s, size))
}

/// Field names whose 32-bit integers are status codes; rendered as hex so that
/// the error-code database and rules see them in the usual 0x8... form.
pub fn looks_like_status(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    n.contains("hresult")
        || n.contains("result")
        || n.contains("error")
        || n.contains("status")
        || n == "hr"
        || n.ends_with("hr")
        || n.ends_with("code")
        || n.contains("errorcode")
}

pub fn fmt_u32(name: &str, v: u32, hex: bool) -> String {
    if hex || (v >= 0x8000_0000 && looks_like_status(name)) {
        format!("0x{v:08X}")
    } else {
        v.to_string()
    }
}

pub fn fmt_i32(name: &str, v: i32, hex: bool) -> String {
    fmt_u32_signed(name, v, hex)
}

fn fmt_u32_signed(name: &str, v: i32, hex: bool) -> String {
    if hex || (v < 0 && looks_like_status(name)) {
        format!("0x{:08X}", v as u32)
    } else {
        v.to_string()
    }
}

pub fn guid_at(d: &[u8], o: usize) -> Option<Guid> {
    d.get(o..o + 16).map(Guid::from_le)
}

pub fn u64v(d: &[u8], o: usize) -> Option<u64> {
    u64_at(d, o)
}
