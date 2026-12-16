//! Windows only: schemas and value maps of the ETW providers installed on the
//! machine that runs norn-trace, queried with the public TDH API (tdh.dll):
//! `TdhGetManifestEventInformation` returns a `TRACE_EVENT_INFO` (same layout
//! as the blobs embedded in merged traces, parsed by [`tdh::parse_tei`]) and
//! `TdhGetEventMapInformation` an `EVENT_MAP_INFO` ([`tdh::parse_map_info`]).
//!
//! This is a fallback for events whose schema is not embedded in the bundle:
//! the installed provider may be a different build than the one that wrote the
//! trace, so `decode_event` only keeps a live schema whose layout fits the
//! payload (otherwise the built-in template wins).
//!
//! Set `NORN_TRACE_NO_LIVE_TDH=1` to switch the live lookup off.

use super::reader::EventRecord;
use super::{tdh, Guid, SchemaPool};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

const ERROR_SUCCESS: u32 = 0;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
/// EVENT_HEADER_FLAG_64_BIT_HEADER
const FLAG_64_BIT_HEADER: u16 = 0x0040;

#[repr(C)]
struct EventDescriptor {
    id: u16,
    version: u8,
    channel: u8,
    level: u8,
    opcode: u8,
    task: u16,
    keyword: u64,
}

#[link(name = "tdh", kind = "raw-dylib")]
extern "system" {
    fn TdhGetManifestEventInformation(
        provider_guid: *const [u8; 16],
        event_descriptor: *const EventDescriptor,
        buffer: *mut u8,
        buffer_size: *mut u32,
    ) -> u32;
    fn TdhGetEventMapInformation(
        event: *const u8,
        map_name: *const u16,
        buffer: *mut u8,
        buffer_size: *mut u32,
    ) -> u32;
}

type SchemaCache = HashMap<(Guid, u16, u8), Option<Arc<tdh::Schema>>>;
type MapCache = HashMap<(Guid, String), Option<Arc<tdh::EventMap>>>;

fn enabled() -> bool {
    static E: OnceLock<bool> = OnceLock::new();
    *E.get_or_init(|| std::env::var_os("NORN_TRACE_NO_LIVE_TDH").is_none())
}

fn schema_cache() -> &'static Mutex<SchemaCache> {
    static C: OnceLock<Mutex<SchemaCache>> = OnceLock::new();
    C.get_or_init(Default::default)
}

fn map_cache() -> &'static Mutex<MapCache> {
    static C: OnceLock<Mutex<MapCache>> = OnceLock::new();
    C.get_or_init(Default::default)
}

/// Call a TDH function that fills a caller-provided buffer (size query first).
/// The buffer is 8-byte aligned as TDH expects.
fn fill(mut call: impl FnMut(*mut u8, *mut u32) -> u32) -> Option<Vec<u8>> {
    let mut size: u32 = 0;
    let rc = call(std::ptr::null_mut(), &mut size);
    if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 || size > 16 * 1024 * 1024 {
        return None;
    }
    let mut buf = vec![0u64; (size as usize).div_ceil(8)];
    let rc = call(buf.as_mut_ptr() as *mut u8, &mut size);
    if rc != ERROR_SUCCESS {
        return None;
    }
    let bytes: Vec<u8> = buf.iter().flat_map(|w| w.to_le_bytes()).collect();
    Some(bytes[..(size as usize).min(bytes.len())].to_vec())
}

fn descriptor(e: &EventRecord<'_>) -> EventDescriptor {
    EventDescriptor {
        id: e.id,
        version: e.version,
        channel: e.channel,
        level: e.level,
        opcode: e.opcode,
        task: e.task,
        keyword: e.keyword,
    }
}

/// `TRACE_EVENT_INFO` of an installed manifest provider.
pub fn event_info(provider: &Guid, e: &EventRecord<'_>) -> Option<Vec<u8>> {
    let d = descriptor(e);
    // SAFETY: valid pointers to a GUID, a descriptor and a buffer of `size` bytes.
    fill(|buf, size| unsafe { TdhGetManifestEventInformation(&provider.0, &d, buf, size) })
}

/// `EVENT_MAP_INFO` of an installed manifest provider.
pub fn map_info(provider: &Guid, e: &EventRecord<'_>, name: &str) -> Option<Vec<u8>> {
    // Minimal EVENT_RECORD: TDH only needs the provider and the descriptor to
    // find the manifest. Layout (x64): EVENT_HEADER (80 bytes: size, type,
    // flags, property, tid, pid, timestamp, ProviderId @24, EventDescriptor
    // @40, times @56, ActivityId @64), BUFFER_CONTEXT @80, ext count @84,
    // user data length @86, pointers @88..112.
    let mut rec = [0u64; 16];
    {
        // SAFETY: `rec` is 128 bytes; we write inside it through a byte view.
        let b = unsafe { std::slice::from_raw_parts_mut(rec.as_mut_ptr() as *mut u8, 128) };
        b[0..2].copy_from_slice(&80u16.to_le_bytes());
        let flags = if cfg!(target_pointer_width = "64") {
            FLAG_64_BIT_HEADER
        } else {
            0
        };
        b[4..6].copy_from_slice(&flags.to_le_bytes());
        b[24..40].copy_from_slice(&provider.0);
        b[40..42].copy_from_slice(&e.id.to_le_bytes());
        b[42] = e.version;
        b[43] = e.channel;
        b[44] = e.level;
        b[45] = e.opcode;
        b[46..48].copy_from_slice(&e.task.to_le_bytes());
        b[48..56].copy_from_slice(&e.keyword.to_le_bytes());
    }
    let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: valid record, NUL-terminated map name, buffer of `size` bytes.
    fill(|buf, size| unsafe {
        TdhGetEventMapInformation(rec.as_ptr() as *const u8, wide.as_ptr(), buf, size)
    })
}

fn live_map(provider: &Guid, e: &EventRecord<'_>, name: &str) -> Option<Arc<tdh::EventMap>> {
    let key = (*provider, name.to_string());
    if let Some(m) = map_cache().lock().ok()?.get(&key) {
        return m.clone();
    }
    let m = map_info(provider, e, name)
        .and_then(|b| tdh::parse_map_info(&b))
        .map(|(_, m)| Arc::new(m));
    if let Ok(mut c) = map_cache().lock() {
        c.insert(key, m.clone());
    }
    m
}

/// Schema of an event from the installed provider manifest, with value maps
/// (embedded maps of the bundle first, then the installed ones).
pub fn schema(e: &EventRecord<'_>, pool: Option<&SchemaPool>) -> Option<Arc<tdh::Schema>> {
    if !enabled() {
        return None;
    }
    schema_inner(e, pool)
}

fn schema_inner(e: &EventRecord<'_>, pool: Option<&SchemaPool>) -> Option<Arc<tdh::Schema>> {
    let key = (e.provider, e.id, e.version);
    if let Some(s) = schema_cache().lock().ok()?.get(&key) {
        return s.clone();
    }
    let s = event_info(&e.provider, e)
        .and_then(|b| tdh::parse_tei(&b))
        .filter(|(k, _)| k.0 == e.provider && k.1 == e.id)
        .map(|(_, mut s)| {
            s.source = tdh::SchemaSource::Live;
            for p in s.props.iter_mut().filter(|p| !p.map_name.is_empty()) {
                p.map = pool
                    .and_then(|pl| pl.event_map(&e.provider, &p.map_name))
                    .or_else(|| live_map(&e.provider, e, &p.map_name));
            }
            Arc::new(s)
        });
    if let Ok(mut c) = schema_cache().lock() {
        c.insert(key, s.clone());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(provider: Guid, id: u16, version: u8) -> EventRecord<'static> {
        EventRecord {
            flags: 0,
            property: 0,
            tid: 0,
            pid: 0,
            ts: 0,
            provider,
            id,
            version,
            channel: 0,
            level: 0,
            opcode: 0,
            task: 0,
            keyword: 0,
            ext: Vec::new(),
            user: &[],
        }
    }

    /// Microsoft-Windows-Kernel-Process is installed on every Windows
    /// (also on the GitHub runners); event 1 = ProcessStart.
    #[test]
    fn installed_manifest_is_readable() {
        let g = Guid::parse("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716").unwrap();
        let e = record(g, 1, 0);
        let s = schema_inner(&e, None).expect("TdhGetManifestEventInformation");
        assert_eq!(s.source, tdh::SchemaSource::Live);
        assert!(!s.props.is_empty());
    }

    /// Value maps of installed manifests: search a few providers for a field
    /// with a value map and parse it.
    #[test]
    fn installed_value_map_is_readable() {
        let providers = [
            ("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716", 1u16..=20u16),
            ("945a8954-c147-4acd-923f-40c45405a658", 1u16..=60u16),
            ("3da494e4-0fe2-415c-b895-fb5265c5c83b", 1u16..=3000u16),
            ("dbe9b383-7cf3-4331-91cc-a3cb16a3b538", 1u16..=2000u16),
        ];
        let mut found = 0;
        'outer: for (g, ids) in providers {
            let g = Guid::parse(g).unwrap();
            for id in ids {
                for v in 0..3u8 {
                    let e = record(g, id, v);
                    let Some(b) = event_info(&g, &e) else {
                        continue;
                    };
                    let Some((_, s)) = tdh::parse_tei(&b) else {
                        continue;
                    };
                    for p in s.props.iter().filter(|p| !p.map_name.is_empty()) {
                        if let Some(m) = map_info(&g, &e, &p.map_name) {
                            let (name, map) = tdh::parse_map_info(&m).expect("EVENT_MAP_INFO");
                            assert_eq!(name, p.map_name);
                            assert!(!map.entries.is_empty());
                            found += 1;
                            if found >= 3 {
                                break 'outer;
                            }
                        }
                    }
                }
            }
        }
        eprintln!("live value maps read: {found}");
        assert!(found > 0, "no value map found on this machine");
    }
}
