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
use super::{tdh, Guid};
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
    fn TdhEnumerateProviders(buffer: *mut u8, buffer_size: *mut u32) -> u32;
    fn TdhEnumerateManifestProviderEvents(
        provider_guid: *const [u8; 16],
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

/// Value map of an installed manifest provider (cached per process: it only
/// depends on what is installed; bundle maps are resolved by the pool).
pub fn map(e: &EventRecord<'_>, name: &str) -> Option<Arc<tdh::EventMap>> {
    if !enabled() {
        return None;
    }
    let key = (e.provider, name.to_string());
    if let Some(m) = map_cache().lock().ok()?.get(&key) {
        return m.clone();
    }
    let m = map_info(&e.provider, e, name)
        .and_then(|b| tdh::parse_map_info(&b))
        .map(|(_, m)| Arc::new(m));
    if let Ok(mut c) = map_cache().lock() {
        c.insert(key, m.clone());
    }
    m
}

/// Schema of an event from the installed provider manifest. Value maps are
/// not linked here (the pool of the bundle resolves them at decode time), so
/// the per-process cache holds only facts of this machine.
pub fn schema(e: &EventRecord<'_>) -> Option<Arc<tdh::Schema>> {
    if !enabled() {
        return None;
    }
    schema_inner(e)
}

fn schema_inner(e: &EventRecord<'_>) -> Option<Arc<tdh::Schema>> {
    let key = (e.provider, e.id, e.version);
    if let Some(s) = schema_cache().lock().ok()?.get(&key) {
        return s.clone();
    }
    let s = event_info(&e.provider, e)
        .and_then(|b| tdh::parse_tei(&b))
        .filter(|(k, _)| k.0 == e.provider && k.1 == e.id)
        .map(|(_, mut s)| {
            s.source = tdh::SchemaSource::Live;
            Arc::new(s)
        });
    if let Ok(mut c) = schema_cache().lock() {
        c.insert(key, s.clone());
    }
    s
}

/// Name fragments (case-insensitive) of the providers that [`dump_table`]
/// writes besides the providers of the built-in templates.
pub const DUMP_NAME_PARTS: &[&str] = &[
    "WindowsUpdateClient",
    "UpdateOrchestrator",
    "Microsoft-Windows-USO",
    "Provisioning",
    "ModernDeployment",
    "Autopilot",
    "DeviceManagement",
    "Enterprise-Diagnostics",
    "EnrollmentClient",
    "Microsoft-Windows-AAD",
    "User Device Registration",
    "CloudAP",
    "WebAuthN",
    "HelloForBusiness",
    "ConfigManager",
    "PolicyManager",
    "-CSP",
    "Bits-Client",
    "AppXDeployment",
    "Shell-Core",
    "Winlogon",
    "LiveId",
    "Time-Service",
    "CertificateServicesClient",
    "DeviceUpdateAgent",
    "Windeploy",
    "TPM",
    "OmaDm",
    "WLAN-AutoConfig",
    "CloudExperienceHost",
    "Store",
    "Licensing",
    "Crypto-NCrypt",
    "LAPS",
];

fn clean(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ").trim_end().to_string()
}

/// Dump value maps and complete schemas of the relevant installed manifest
/// providers as a table (`B`, `P`, `M`, `F`, `S` lines; formats in
/// [`super::bundled`] and [`tdh::schema_line`]). Facts of this machine's
/// manifests only, no trace data. `messages`: keep the message texts.
/// `extra`: further providers, by GUID or name fragment.
/// Returns the table and a one-line summary.
pub fn dump_table(build: &str, messages: bool, extra: &[String]) -> (String, String) {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;

    let wanted: BTreeSet<Guid> = tdh::templates().keys().map(|k| k.0).collect();
    let installed = providers();
    let mut chosen: BTreeMap<Guid, String> = BTreeMap::new();
    for p in installed.iter().filter(|p| p.manifest) {
        let lname = p.name.to_ascii_lowercase();
        let by_name = DUMP_NAME_PARTS
            .iter()
            .copied()
            .chain(extra.iter().map(|s| s.as_str()))
            .any(|n| lname.contains(&n.to_ascii_lowercase()));
        let by_guid = extra.iter().any(|x| Guid::parse(x) == Some(p.guid));
        if wanted.contains(&p.guid) || by_name || by_guid {
            chosen.insert(p.guid, clean(&p.name));
        }
    }
    let missing = wanted.iter().filter(|g| !chosen.contains_key(g)).count();

    let mut text = String::new();
    let _ = writeln!(
        text,
        "# norn-trace ETW table, generated with TDH from the manifests installed on this\n\
         # machine (norn-trace etw-dump / examples/etw_map_dump.rs). Facts only: provider\n\
         # GUIDs/names, event ids, field names and types, map names, values and value names{}.",
        if messages { ", message texts" } else { "" }
    );
    let _ = writeln!(text, "B\t{}", clean(build));
    let (mut n_maps, mut n_fields, mut n_events, mut skipped_maps) = (0, 0, 0, 0);
    for (g, name) in &chosen {
        let _ = writeln!(text, "P\t{g}\t{name}");
        let mut maps: BTreeMap<String, String> = BTreeMap::new();
        let mut tried: BTreeSet<String> = BTreeSet::new();
        let mut fields: BTreeSet<(u16, u8, usize, String, String)> = BTreeSet::new();
        let mut schemas: BTreeMap<(u16, u8), String> = BTreeMap::new();
        for e in provider_events(g) {
            let Some(b) = event_info(g, &e) else {
                continue;
            };
            let Some((k, mut s)) = tdh::parse_tei(&b) else {
                continue;
            };
            if k.0 != *g {
                continue;
            }
            n_events += 1;
            if !messages {
                s.message.clear();
            }
            schemas.insert(
                (e.id, e.version),
                tdh::schema_line(&(*g, e.id, e.version), &s),
            );
            for (i, p) in s.props.iter().enumerate() {
                if p.map_name.is_empty() {
                    continue;
                }
                if i < s.top {
                    fields.insert((e.id, e.version, i, clean(&p.name), clean(&p.map_name)));
                }
                if !tried.insert(p.map_name.clone()) {
                    continue;
                }
                let parsed = map_info(g, &e, &p.map_name).and_then(|m| tdh::parse_map_info(&m));
                match parsed {
                    Some((_, m)) => {
                        let mut line = format!(
                            "M\t{g}\t{}\t{}",
                            clean(&p.map_name),
                            if m.bitmap { "B" } else { "V" }
                        );
                        for (v, t) in &m.entries {
                            if m.bitmap {
                                let _ = write!(line, "\t0x{v:X}={}", clean(t));
                            } else {
                                let _ = write!(line, "\t{v}={}", clean(t));
                            }
                        }
                        maps.insert(p.map_name.clone(), line);
                    }
                    None => skipped_maps += 1,
                }
            }
        }
        for line in maps.values() {
            let _ = writeln!(text, "{line}");
            n_maps += 1;
        }
        for (id, ver, i, f, m) in &fields {
            if maps.contains_key(m) {
                let _ = writeln!(text, "F\t{g}\t{id}\t{ver}\t{i}\t{f}\t{m}");
                n_fields += 1;
            }
        }
        for line in schemas.values() {
            let _ = writeln!(text, "{line}");
        }
    }
    let summary = format!(
        "build {build}: providers {} (installed {}), schemas {n_events}, maps {n_maps}, \
         field refs {n_fields}, unsupported maps {skipped_maps}, template providers not installed: {missing}",
        chosen.len(),
        installed.len(),
    );
    (text, summary)
}

/// An installed provider (`TRACE_PROVIDER_INFO`).
#[derive(Debug, Clone)]
pub struct InstalledProvider {
    pub guid: Guid,
    pub name: String,
    /// true: manifest (XML) provider, false: WMI MOF class.
    pub manifest: bool,
}

/// All providers registered on this machine (`TdhEnumerateProviders`).
pub fn providers() -> Vec<InstalledProvider> {
    // SAFETY: buffer of `size` bytes.
    let Some(b) = fill(|buf, size| unsafe { TdhEnumerateProviders(buf, size) }) else {
        return Vec::new();
    };
    // PROVIDER_ENUMERATION_INFO: count, reserved, TRACE_PROVIDER_INFO[]
    // (GUID, SchemaSource, ProviderNameOffset) = 24 bytes each.
    let n = super::reader::u32_at(&b, 0).unwrap_or(0) as usize;
    let mut out = Vec::new();
    for k in 0..n {
        let o = 8 + 24 * k;
        if o + 24 > b.len() {
            break;
        }
        let src = super::reader::u32_at(&b, o + 16).unwrap_or(1);
        let off = super::reader::u32_at(&b, o + 20).unwrap_or(0) as usize;
        let name = wide_at(&b, off);
        out.push(InstalledProvider {
            guid: Guid::from_le(&b[o..o + 16]),
            name,
            manifest: src == 0,
        });
    }
    out
}

/// Event descriptors of an installed manifest provider
/// (`TdhEnumerateManifestProviderEvents`).
pub fn provider_events(provider: &Guid) -> Vec<EventRecord<'static>> {
    // SAFETY: valid GUID pointer, buffer of `size` bytes.
    let Some(b) =
        fill(|buf, size| unsafe { TdhEnumerateManifestProviderEvents(&provider.0, buf, size) })
    else {
        return Vec::new();
    };
    // PROVIDER_EVENT_INFO: count, reserved, EVENT_DESCRIPTOR[] (16 bytes each).
    let n = super::reader::u32_at(&b, 0).unwrap_or(0) as usize;
    let mut out = Vec::new();
    for k in 0..n {
        let o = 8 + 16 * k;
        if o + 16 > b.len() {
            break;
        }
        let d = &b[o..o + 16];
        out.push(EventRecord {
            flags: 0,
            property: 0,
            tid: 0,
            pid: 0,
            ts: 0,
            provider: *provider,
            id: u16::from_le_bytes([d[0], d[1]]),
            version: d[2],
            channel: d[3],
            level: d[4],
            opcode: d[5],
            task: u16::from_le_bytes([d[6], d[7]]),
            keyword: u64::from_le_bytes(d[8..16].try_into().unwrap_or_default()),
            ext: Vec::new(),
            user: &[],
        });
    }
    out
}

fn wide_at(b: &[u8], off: usize) -> String {
    if off == 0 || off >= b.len() {
        return String::new();
    }
    let units: Vec<u16> = b[off..]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    String::from_utf16_lossy(&units)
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
        let s = schema_inner(&e).expect("TdhGetManifestEventInformation");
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

    /// Provider and event enumeration used by the map table generator.
    #[test]
    fn installed_providers_and_events() {
        let ps = providers();
        let kp = Guid::parse("22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716").unwrap();
        let p = ps
            .iter()
            .find(|p| p.guid == kp)
            .expect("Kernel-Process listed");
        assert!(p.manifest);
        assert!(p.name.contains("Kernel-Process"), "{}", p.name);
        let evs = provider_events(&kp);
        assert!(evs.iter().any(|e| e.id == 1), "ProcessStart enumerated");
        eprintln!(
            "providers: {}, Kernel-Process events: {}",
            ps.len(),
            evs.len()
        );
    }
}
