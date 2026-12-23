//! Synthetic ETL images for tests and the sample generator. Every value here is
//! invented; nothing comes from a real device.

use super::Guid;

pub struct Builder {
    pub buffer_size: usize,
    pub clock: u32,
    pub start_ft: i64,
    pub start_raw: i64,
    pub freq: i64,
    pub pointer_size: u32,
    buffers: Vec<Vec<u8>>,
    cur: Vec<u8>,
}

fn put16(v: &mut Vec<u8>, x: u16) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put32(v: &mut Vec<u8>, x: u32) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn put64(v: &mut Vec<u8>, x: u64) {
    v.extend_from_slice(&x.to_le_bytes());
}
fn pad8(v: &mut Vec<u8>) {
    while v.len() % 8 != 0 {
        v.push(0);
    }
}
pub fn w(s: &str) -> Vec<u8> {
    let mut v: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

/// 2026-01-01T00:00:00Z as FILETIME.
pub const FT_2026: i64 = 134_116_992_000_000_000;

impl Builder {
    pub fn new(clock: u32) -> Builder {
        let mut b = Builder {
            buffer_size: 4096,
            clock,
            start_ft: FT_2026,
            start_raw: if clock == 2 { FT_2026 } else { 5_000_000_000 },
            freq: 10_000_000,
            pointer_size: 8,
            buffers: Vec::new(),
            cur: Vec::new(),
        };
        b.header_buffer();
        b
    }

    fn header_buffer(&mut self) {
        let mut h = Vec::new();
        put32(&mut h, self.buffer_size as u32); // BufferSize
        put32(&mut h, 0x0105_000A); // Version
        put32(&mut h, 19041); // ProviderVersion
        put32(&mut h, 4); // NumberOfProcessors
        put64(&mut h, (self.start_ft + 600_000_000) as u64); // EndTime
        put32(&mut h, 156_250); // TimerResolution
        put32(&mut h, 0); // MaximumFileSize
        put32(&mut h, 0x0000_0002); // LogFileMode
        put32(&mut h, 2); // BuffersWritten
        put32(&mut h, 0); // StartBuffers
        put32(&mut h, self.pointer_size);
        put32(&mut h, 0); // EventsLost
        put32(&mut h, 3000); // CpuSpeedInMHz
        for _ in 0..2 {
            if self.pointer_size == 4 {
                put32(&mut h, 0);
            } else {
                put64(&mut h, 0);
            }
        }
        let tz_start = h.len();
        put32(&mut h, (-60i32) as u32); // Bias
        h.resize(tz_start + 172, 0);
        pad8(&mut h);
        put64(&mut h, (self.start_ft - 36_000_000_000) as u64); // BootTime
        put64(&mut h, self.freq as u64);
        put64(&mut h, self.start_ft as u64);
        put32(&mut h, self.clock);
        put32(&mut h, 0); // BuffersLost
        h.extend(w("Synthetic Session"));
        h.extend(w("C:\\Temp\\synthetic.etl"));
        let mut r = Vec::new();
        put16(&mut r, 2); // Version
        r.push(0x02); // SYSTEM64
        r.push(0xC0);
        put16(&mut r, (0x20 + h.len()) as u16);
        put16(&mut r, 0x0000); // HookId: logfile header
        put32(&mut r, 4); // tid
        put32(&mut r, 4); // pid
        put64(&mut r, self.start_raw as u64);
        put32(&mut r, 0);
        put32(&mut r, 0);
        r.extend(h);
        self.push_record(r);
        self.flush(4);
    }

    fn push_record(&mut self, mut r: Vec<u8>) {
        pad8(&mut r);
        if 0x48 + self.cur.len() + r.len() > self.buffer_size {
            self.flush(0);
        }
        self.cur.extend(r);
    }

    fn flush(&mut self, buffer_type: u16) {
        if self.cur.is_empty() {
            return;
        }
        let mut b = Vec::with_capacity(self.buffer_size);
        let filled = 0x48 + self.cur.len();
        put32(&mut b, self.buffer_size as u32);
        put32(&mut b, filled as u32); // SavedOffset
        put32(&mut b, filled as u32); // CurrentOffset
        put32(&mut b, 0);
        put64(&mut b, self.start_raw as u64);
        put64(&mut b, self.buffers.len() as u64);
        put64(&mut b, 0);
        put32(&mut b, 0); // processor, logger id
        put32(&mut b, 0); // state
        put32(&mut b, filled as u32); // Offset
        put16(&mut b, 0x20); // BufferFlag
        put16(&mut b, buffer_type);
        b.resize(0x48, 0);
        b.extend(std::mem::take(&mut self.cur));
        b.resize(self.buffer_size, 0xFF);
        self.buffers.push(b);
    }

    /// Raw timestamp `ms` milliseconds after the session start.
    pub fn ts(&self, ms: i64) -> i64 {
        if self.clock == 2 {
            self.start_raw + ms * 10_000
        } else {
            self.start_raw + ms * self.freq / 1000
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn event(
        &mut self,
        provider: Guid,
        id: u16,
        version: u8,
        level: u8,
        ts: i64,
        flags: u16,
        ext: &[(u16, Vec<u8>)],
        user: &[u8],
    ) {
        let mut r = Vec::new();
        put16(&mut r, 0); // size, patched below
        r.push(0x13);
        r.push(0xC0);
        let f = if ext.is_empty() { flags } else { flags | 1 };
        put16(&mut r, f | 0x40);
        put16(&mut r, 0);
        put32(&mut r, 0x1234); // tid
        put32(&mut r, 0x0abc); // pid
        put64(&mut r, ts as u64);
        r.extend_from_slice(&provider.0);
        put16(&mut r, id);
        r.push(version);
        r.push(0); // channel
        r.push(level);
        r.push(0); // opcode
        put16(&mut r, 0); // task
        put64(&mut r, 0); // keyword
        put64(&mut r, 0); // processor time
        r.extend_from_slice(&[0u8; 16]); // activity id
        for (i, (ty, data)) in ext.iter().enumerate() {
            put16(&mut r, 0);
            put16(&mut r, *ty);
            put16(&mut r, u16::from(i + 1 < ext.len()));
            put16(&mut r, data.len() as u16);
            r.extend_from_slice(data);
            pad8(&mut r);
        }
        r.extend_from_slice(user);
        let n = r.len() as u16;
        r[0..2].copy_from_slice(&n.to_le_bytes());
        self.push_record(r);
    }

    pub fn classic(&mut self, guid: Guid, class_type: u8, ts: i64, user: &[u8]) {
        let mut r = Vec::new();
        put16(&mut r, (0x30 + user.len()) as u16);
        r.push(0x14);
        r.push(0xC0);
        r.push(class_type);
        r.push(0); // level
        put16(&mut r, 0); // version
        put32(&mut r, 8);
        put32(&mut r, 4);
        put64(&mut r, ts as u64);
        r.extend_from_slice(&guid.0);
        put32(&mut r, 0);
        put32(&mut r, 0);
        r.extend_from_slice(user);
        self.push_record(r);
    }

    /// WPP `TraceMessage` record with GUID, timestamp and system info.
    pub fn message(&mut self, number: u16, guid: Guid, ts: i64) {
        let mut r = Vec::new();
        put16(&mut r, 0);
        r.push(0x00);
        r.push(0x90);
        put16(&mut r, number);
        put16(&mut r, 0x02 | 0x08 | 0x20);
        r.extend_from_slice(&guid.0);
        put64(&mut r, ts as u64);
        put32(&mut r, 0x55);
        put32(&mut r, 0x66);
        r.extend_from_slice(&[1, 0, 0, 0]);
        let n = r.len() as u16;
        r[0..2].copy_from_slice(&n.to_le_bytes());
        self.push_record(r);
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.flush(0);
        self.buffers.concat()
    }
}

/// TraceLogging event metadata: fields are (name, InMeta, OutMeta, ccount).
pub fn tl_meta(name: &str, fields: &[(&str, u8, Option<u8>, Option<u16>)]) -> Vec<u8> {
    let mut m = vec![0, 0, 0]; // size, tags=0
    m.extend_from_slice(name.as_bytes());
    m.push(0);
    for (n, inm, out, cc) in fields {
        m.extend_from_slice(n.as_bytes());
        m.push(0);
        match out {
            Some(o) => {
                m.push(inm | 0x80);
                m.push(*o);
            }
            None => m.push(*inm),
        }
        if let Some(c) = cc {
            m.extend_from_slice(&c.to_le_bytes());
        }
    }
    let n = m.len() as u16;
    m[0..2].copy_from_slice(&n.to_le_bytes());
    m
}

pub fn traits(name: &str) -> Vec<u8> {
    let mut t = vec![0, 0];
    t.extend_from_slice(name.as_bytes());
    t.push(0);
    let n = t.len() as u16;
    t[0..2].copy_from_slice(&n.to_le_bytes());
    t
}

/// Minimal `TRACE_EVENT_INFO` with top-level properties (name, InType, OutType).
pub fn tei(
    provider: Guid,
    id: u16,
    version: u8,
    provider_name: &str,
    task: &str,
    message: &str,
    props: &[(&str, u16, u16)],
) -> Vec<u8> {
    let with_maps: Vec<(&str, u16, u16, &str)> =
        props.iter().map(|p| (p.0, p.1, p.2, "")).collect();
    tei_maps(
        provider,
        id,
        version,
        provider_name,
        task,
        message,
        &with_maps,
    )
}

/// `TRACE_EVENT_INFO` whose properties may name a value map (4th element).
pub fn tei_maps(
    provider: Guid,
    id: u16,
    version: u8,
    provider_name: &str,
    task: &str,
    message: &str,
    props: &[(&str, u16, u16, &str)],
) -> Vec<u8> {
    let n = props.len();
    let fixed = 0x70 + 24 * n;
    let mut strings: Vec<u8> = Vec::new();
    let mut add = |s: &str| -> u32 {
        let off = (fixed + strings.len()) as u32;
        strings.extend(w(s));
        off
    };
    let prov_off = add(provider_name);
    let task_off = add(task);
    let msg_off = if message.is_empty() { 0 } else { add(message) };
    let name_offs: Vec<u32> = props.iter().map(|p| add(p.0)).collect();
    let map_offs: Vec<u32> = props
        .iter()
        .map(|p| if p.3.is_empty() { 0 } else { add(p.3) })
        .collect();
    let mut b = Vec::new();
    b.extend_from_slice(&provider.0);
    b.extend_from_slice(&[0u8; 16]);
    put16(&mut b, id);
    b.push(version);
    b.push(0x10);
    b.push(4);
    b.push(0);
    put16(&mut b, 1);
    put64(&mut b, 0);
    put32(&mut b, 0); // DecodingSource: XML file
    put32(&mut b, prov_off);
    put32(&mut b, 0); // level name
    put32(&mut b, 0); // channel name
    put32(&mut b, 0); // keywords
    put32(&mut b, task_off);
    put32(&mut b, 0); // opcode
    put32(&mut b, msg_off);
    put32(&mut b, 0); // provider message
    put32(&mut b, 0); // binary xml
    put32(&mut b, 0);
    put32(&mut b, 0); // event name
    put32(&mut b, 0); // attributes
    put32(&mut b, n as u32);
    put32(&mut b, n as u32);
    put32(&mut b, 0);
    for (k, (_, it, ot, _)) in props.iter().enumerate() {
        put32(&mut b, 0);
        put32(&mut b, name_offs[k]);
        put16(&mut b, *it);
        put16(&mut b, *ot);
        put32(&mut b, map_offs[k]);
        put16(&mut b, 1);
        put16(&mut b, 0);
        put32(&mut b, 0);
    }
    b.extend(strings);
    b
}

/// Payload of an embedded map record ("EventMetadata" class 33): provider
/// GUID + `EVENT_MAP_INFO` (flag 1 = value map, 2 = bit map).
pub fn map_record(provider: Guid, name: &str, flag: u32, entries: &[(u32, &str)]) -> Vec<u8> {
    let fixed = 16 + 8 * entries.len();
    let mut strings: Vec<u8> = Vec::new();
    let mut add = |s: &str| -> u32 {
        let off = (fixed + strings.len()) as u32;
        strings.extend(w(s));
        off
    };
    let name_off = add(name);
    let offs: Vec<u32> = entries.iter().map(|e| add(e.1)).collect();
    let mut b = Vec::new();
    b.extend_from_slice(&provider.0);
    put32(&mut b, name_off);
    put32(&mut b, flag);
    put32(&mut b, entries.len() as u32);
    put32(&mut b, 0);
    for (k, (v, _)) in entries.iter().enumerate() {
        put32(&mut b, offs[k]);
        put32(&mut b, *v);
    }
    b.extend(strings);
    b
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use super::*;

    fn g(s: &str) -> Guid {
        Guid::parse(s).unwrap()
    }

    #[test]
    fn guid_roundtrip() {
        let s = "945a8954-c147-4acd-923f-40c45405a658";
        assert_eq!(g(s).to_string(), s);
        assert!(Guid::parse("nope").is_none());
    }

    #[test]
    fn tracelogging_event_decoded() {
        let mut b = Builder::new(1);
        let prov = g("00000000-1111-2222-3333-444444444444");
        let meta = tl_meta(
            "ScanFailed",
            &[
                ("Reason", 1, None, None),
                ("hr", 7, Some(0x0F), None),
                ("Count", 8, None, None),
                ("Ids", 6 | 0x40, None, None),
                ("Flag", 13, None, None),
            ],
        );
        let mut user = w("No network");
        user.extend_from_slice(&0x8024_402Cu32.to_le_bytes());
        user.extend_from_slice(&3u32.to_le_bytes());
        user.extend_from_slice(&2u16.to_le_bytes());
        user.extend_from_slice(&7u16.to_le_bytes());
        user.extend_from_slice(&9u16.to_le_bytes());
        user.extend_from_slice(&1u32.to_le_bytes());
        let ts = b.ts(1500);
        b.event(
            prov,
            0,
            0,
            2,
            ts,
            0,
            &[(12, traits("Contoso.Update.Agent")), (11, meta)],
            &user,
        );
        let data = b.finish();
        let mut evs = Vec::new();
        let st = decode_file(&data, None, |e| evs.push(e)).unwrap();
        assert_eq!(st.count(Kind::TraceLogging), 1);
        assert_eq!(st.status(), "decoded");
        let e = &evs[0];
        assert_eq!(e.provider_name, "Contoso.Update.Agent");
        assert_eq!(e.event_name, "ScanFailed");
        assert!(e.complete, "{:?}", e.fields);
        let get = |k: &str| e.fields.iter().find(|f| f.0 == k).unwrap().1.clone();
        assert_eq!(get("Reason"), "No network");
        assert_eq!(get("hr"), "0x8024402C");
        assert_eq!(get("Ids"), "[7, 9]");
        assert_eq!(get("Flag"), "true");
        let t = filetime_utc(e.filetime.unwrap()).unwrap();
        assert_eq!(t.to_rfc3339(), "2026-01-01T00:00:01.500+00:00");
    }

    #[test]
    fn system_time_clock() {
        let mut b = Builder::new(2);
        let prov = g("00000000-1111-2222-3333-444444444445");
        let ts = b.ts(250);
        b.event(prov, 7, 0, 4, ts, 0, &[], &[1, 0, 0, 0]);
        let data = b.finish();
        let mut evs = Vec::new();
        decode_file(&data, None, |e| evs.push(e)).unwrap();
        let t = filetime_utc(evs[0].filetime.unwrap()).unwrap();
        assert_eq!(t.to_rfc3339(), "2026-01-01T00:00:00.250+00:00");
        assert_eq!(evs[0].kind, Kind::ManifestRaw);
        assert_eq!(evs[0].id, 7);
    }

    /// A schema table (`etw-dump` output) decodes a manifest event whose
    /// schema is neither embedded nor built in: name, message, value map.
    #[test]
    fn schema_table_decodes_unknown_provider() {
        let prov = g("00000000-1111-2222-3333-444444444450");
        let blob = tei_maps(
            prov,
            612,
            1,
            "Contoso-Provisioning",
            "Phase",
            "Phase %1 ended; state %2, tab\there, list a;b,c",
            &[("Phase", 1, 1, ""), ("State", 8, 0, "StateMap")],
        );
        let (k, mut schema) = tdh::parse_tei(&blob).unwrap();
        schema.event_name = "Phase\tend; a,b".into();
        let table = format!(
            "# test\nB\tTest build\nP\t{prov}\tContoso-Provisioning\n\
             M\t{prov}\tStateMap\tV\t2=Done\n{}\n",
            tdh::schema_line(&k, &schema)
        );
        // round trip, escapes included
        let parsed = tdh::parse_schema_table(&table);
        let back = &parsed[&k];
        assert_eq!(back.event_name, schema.event_name);
        assert_eq!(back.message, schema.message);
        assert_eq!(back.provider, "Contoso-Provisioning");
        assert_eq!(back.props.len(), 2);
        assert_eq!(back.props[1].map_name, "StateMap");

        let mut b = Builder::new(3);
        let mut user = w("ESP");
        user.extend_from_slice(&2u32.to_le_bytes());
        let ts = b.ts(5);
        b.event(prov, 612, 1, 4, ts, 0, &[], &user);
        let data = b.finish();
        // without the table: raw fields only
        let mut evs = Vec::new();
        let st = decode_file(&data, Some(&SchemaPool::default()), |e| evs.push(e)).unwrap();
        assert_eq!(st.count(Kind::ManifestRaw), 1);
        // with the table
        let mut pool = SchemaPool::default();
        assert_eq!(pool.add_schema_table(&table), (1, 1));
        let mut evs = Vec::new();
        let st = decode_file(&data, Some(&pool), |e| evs.push(e)).unwrap();
        assert_eq!(st.count(Kind::ManifestTemplate), 1);
        let e = &evs[0];
        assert!(e.complete);
        assert_eq!(e.provider_name, "Contoso-Provisioning");
        assert_eq!(e.event_name, "Phase\tend; a,b");
        assert_eq!(
            e.fields,
            vec![
                ("Phase".to_string(), "ESP".to_string()),
                ("State".to_string(), "Done (2)".to_string()),
            ]
        );
        let shown = crate::parse::etl::to_event(e, "etl:x", "x", &mut Default::default()).message;
        assert!(
            shown.contains("Phase ESP ended; state Done (2), tab here, list a;b,c"),
            "{shown}"
        );
        // a schema that does not fit the payload gives way to nothing better: shown incomplete
        let short = format!("P\t{prov}\tX\nS\t{prov}\t612\t1\t1\tP\t\t\tA,0,8,0,0,0,0,0,\n");
        let mut p2 = SchemaPool::default();
        assert_eq!(p2.add_schema_table(&short), (1, 0));
        let mut evs = Vec::new();
        decode_file(&data, Some(&p2), |e| evs.push(e)).unwrap();
        assert!(!evs[0].complete);
        // broken lines are ignored
        assert!(tdh::parse_schema_table("S\tx\t1\nS\t{0}\t1\t0\t5\t\t\t\t\n").is_empty());
    }

    #[test]
    fn manifest_with_embedded_schema_and_wpp_gap() {
        let mut b = Builder::new(1);
        let prov = g("00000000-1111-2222-3333-444444444446");
        let blob = tei(
            prov,
            404,
            0,
            "Contoso-Enrollment",
            "Enroll",
            "Enrollment failed: %1 (%2)",
            &[("Message", 1, 1), ("HResult", 8, 32)],
        );
        let meta_ts = b.ts(0);
        b.classic(tdh::EVENT_METADATA_GUID, 32, meta_ts, &blob);
        let mut user = w("Server unreachable");
        user.extend_from_slice(&0x8018_0026u32.to_le_bytes());
        let ts = b.ts(10);
        b.event(prov, 404, 0, 2, ts, 0, &[], &user);
        let wpp = g("00000000-1111-2222-3333-444444444447");
        let ts = b.ts(20);
        b.message(17, wpp, ts);
        let data = b.finish();
        let mut pool = SchemaPool::default();
        pool.collect(&data);
        assert_eq!(pool.len(), 1);
        let mut evs = Vec::new();
        let st = decode_file(&data, Some(&pool), |e| evs.push(e)).unwrap();
        assert_eq!(st.count(Kind::ManifestEmbedded), 1);
        assert_eq!(st.count(Kind::Wpp), 1);
        assert_eq!(st.status(), "partial");
        let e = evs.iter().find(|e| e.id == 404).unwrap();
        assert_eq!(e.provider_name, "Contoso-Enrollment");
        assert_eq!(e.event_name, "Enroll");
        assert_eq!(
            e.message.as_deref(),
            Some("Enrollment failed: Server unreachable (0x80180026)")
        );
        let w = evs.iter().find(|e| e.kind == Kind::Wpp).unwrap();
        assert_eq!(w.provider, wpp);
        assert_eq!(w.pid, 0x66);
        assert!(w.filetime.is_some());
    }

    #[test]
    fn embedded_value_and_bit_maps() {
        let prov = g("00000000-1111-2222-3333-444444444448");
        let mut b = Builder::new(1);
        let ts = b.ts(0);
        // map record before and after the schema: both orders must link
        b.classic(
            tdh::EVENT_METADATA_GUID,
            33,
            ts,
            &map_record(prov, "StateMap", 1, &[(0, "Unknown"), (3, "Available ")]),
        );
        let blob = tei_maps(
            prov,
            77,
            0,
            "Contoso-Deployment",
            "Profile",
            "State %1",
            &[
                ("State", 8, 0, "StateMap"),
                ("Flags", 8, 0, "FlagMap"),
                ("Other", 8, 0, "StateMap"),
                ("Code", 8, 0, "NoSuchMap"),
            ],
        );
        b.classic(tdh::EVENT_METADATA_GUID, 32, ts, &blob);
        b.classic(
            tdh::EVENT_METADATA_GUID,
            33,
            ts,
            &map_record(
                prov,
                "FlagMap",
                2,
                &[(1, "Read"), (2, "Write"), (8, "Exec")],
            ),
        );
        let mut user = Vec::new();
        for v in [3u32, 0x13, 7, 5] {
            user.extend_from_slice(&v.to_le_bytes());
        }
        let ts = b.ts(5);
        b.event(prov, 77, 0, 4, ts, 0, &[], &user);
        let data = b.finish();
        let mut pool = SchemaPool::default();
        pool.collect(&data);
        assert_eq!(pool.maps_len(), 2);
        let mut evs = Vec::new();
        let st = decode_file(&data, Some(&pool), |e| evs.push(e)).unwrap();
        let e = &evs[0];
        assert_eq!(
            e.fields,
            vec![
                ("State".to_string(), "Available (3)".to_string()),
                ("Flags".to_string(), "Read|Write|0x10 (0x13)".to_string()),
                ("Other".to_string(), "7".to_string()),
                ("Code".to_string(), "5".to_string()),
            ]
        );
        assert_eq!(e.message.as_deref(), Some("State Available (3)"));
        assert_eq!(
            e.raw_values,
            vec![(0, "3".to_string()), (1, "19".to_string())]
        );
        assert_eq!((st.map_fields, st.map_resolved), (4, 2));
        // rules still see the raw value
        let ev = crate::parse::etl::to_event(e, "etl:x", "x", &mut Default::default());
        assert!(ev.message.contains("State=Available (3)"));
        assert!(ev.raw_message.as_deref().unwrap().contains("State=3;"));
    }

    /// Map order: embedded in the bundle > built-in table; the resolution is
    /// per pool (a map embedded in one bundle never leaks into another).
    #[test]
    fn map_resolution_order_and_per_pool_cache() {
        let prov = g("00000000-1111-2222-3333-444444444449");
        let schema = tei_maps(
            prov,
            78,
            0,
            "Contoso-Deployment",
            "Profile",
            "",
            &[("State", 8, 0, "StateMap"), ("Mode", 8, 0, "ModeMap")],
        );
        let build = |with_map: bool| {
            let mut b = Builder::new(1);
            let ts = b.ts(0);
            b.classic(tdh::EVENT_METADATA_GUID, 32, ts, &schema);
            if with_map {
                b.classic(
                    tdh::EVENT_METADATA_GUID,
                    33,
                    ts,
                    &map_record(prov, "StateMap", 1, &[(3, "Embedded")]),
                );
            }
            let mut user = Vec::new();
            for v in [3u32, 1] {
                user.extend_from_slice(&v.to_le_bytes());
            }
            let ts = b.ts(5);
            b.event(prov, 78, 0, 4, ts, 0, &[], &user);
            b.finish()
        };
        let table = || {
            bundled::parse(&format!(
                "P\t{prov}\tContoso\nM\t{prov}\tStateMap\tV\t3=Bundled\n\
                 M\t{prov}\tModeMap\tV\t1=Fast\n"
            ))
        };
        let run = |data: &[u8], pool: &SchemaPool| {
            let mut evs = Vec::new();
            decode_file(data, Some(pool), |e| evs.push(e)).unwrap();
            evs.remove(0).fields
        };
        let a = build(true);
        let mut pa = SchemaPool::default().with_table(table());
        pa.collect(&a);
        assert_eq!(
            run(&a, &pa),
            vec![
                ("State".to_string(), "Embedded (3)".to_string()),
                ("Mode".to_string(), "Fast (1)".to_string()),
            ]
        );
        let b = build(false);
        let mut pb = SchemaPool::default().with_table(table());
        pb.collect(&b);
        assert_eq!(run(&b, &pb)[0].1, "Bundled (3)");
        let mut pc = SchemaPool::default().with_table(bundled::Table::default());
        pc.collect(&b);
        assert_eq!(run(&b, &pc)[0].1, "3");
    }

    /// A built-in template field that the built-in table links to a value map
    /// renders the value name (works without Windows).
    #[test]
    fn template_field_with_bundled_map() {
        let t = bundled::table();
        let found = tdh::templates().iter().find_map(|(k, s)| {
            if s.props.is_empty() || !s.props.iter().all(|p| matches!(p.in_type, 4 | 6 | 8)) {
                return None;
            }
            let i = s.props.iter().position(|p| !p.map_name.is_empty())?;
            let m = t.map(&k.0, &s.props[i].map_name)?;
            let (v, _) = m.entries.iter().find(|e| e.0 != 0)?.clone();
            Some((*k, s.clone(), i, v))
        });
        let Some((k, s, i, v)) = found else {
            assert!(
                t.maps.is_empty(),
                "table has maps but no template uses them"
            );
            return;
        };
        let mut user = Vec::new();
        for (j, p) in s.props.iter().enumerate() {
            let x = if j == i { v } else { 0 };
            match p.in_type {
                4 => user.push(x as u8),
                6 => user.extend_from_slice(&(x as u16).to_le_bytes()),
                _ => user.extend_from_slice(&x.to_le_bytes()),
            }
        }
        let mut b = Builder::new(2);
        let ts = b.ts(5);
        b.event(k.0, k.1, k.2, 4, ts, 0, &[], &user);
        let data = b.finish();
        let mut evs = Vec::new();
        let st = decode_file(&data, None, |e| evs.push(e)).unwrap();
        assert_eq!(st.count(Kind::ManifestTemplate), 1);
        assert!(st.map_resolved >= 1, "{:?}", evs[0].fields);
        assert!(evs[0].fields[i].1.contains('('), "{:?}", evs[0].fields);
    }

    #[test]
    fn map_rendering() {
        let v = tdh::EventMap {
            bitmap: false,
            entries: vec![(0x8000_1234, "Contoso failure".into())],
        };
        assert_eq!(
            v.render(0x8000_1234, "0x80001234").as_deref(),
            Some("Contoso failure (0x80001234)")
        );
        assert_eq!(v.render(1, "1"), None);
        assert_eq!(v.render(1 << 40, "x"), None);
        let b = tdh::EventMap {
            bitmap: true,
            entries: vec![(0, "None".into()), (1, "A".into()), (4, "C".into())],
        };
        assert_eq!(b.render(0, "0").as_deref(), Some("None (0x0)"));
        assert_eq!(b.render(5, "5").as_deref(), Some("A|C (0x5)"));
        assert_eq!(b.render(2, "2"), None);
    }

    #[test]
    fn builtin_template_used() {
        // ConfigManager2 event 15 v0 (public template): Result:u32
        let prov = g("2f94e1cc-a8c5-4fe7-a1c3-53d7bda8e73e");
        let mut b = Builder::new(2);
        let ts = b.ts(5);
        b.event(prov, 15, 0, 2, ts, 0, &[], &0x8007_0005u32.to_le_bytes());
        let data = b.finish();
        let mut evs = Vec::new();
        let st = decode_file(&data, None, |e| evs.push(e)).unwrap();
        assert_eq!(st.count(Kind::ManifestTemplate), 1);
        assert_eq!(
            evs[0].provider_name,
            "Microsoft-WindowsPhone-ConfigManager2"
        );
        assert_eq!(
            evs[0].fields,
            vec![("Result".to_string(), "0x80070005".to_string())]
        );
    }

    #[test]
    fn many_buffers_and_garbage() {
        let mut b = Builder::new(1);
        let prov = g("00000000-1111-2222-3333-444444444448");
        let meta = tl_meta("Tick", &[("N", 8, None, None)]);
        for i in 0..500u32 {
            let ts = b.ts(i as i64);
            b.event(
                prov,
                0,
                0,
                5,
                ts,
                0,
                &[(11, meta.clone())],
                &i.to_le_bytes(),
            );
        }
        let mut data = b.finish();
        assert!(data.len() > 4096 * 5);
        let mut n = 0;
        decode_file(&data, None, |_| n += 1).unwrap();
        assert_eq!(n, 500);
        // truncated and corrupted images must not panic
        data.truncate(data.len() - 1000);
        let len = data.len();
        for x in data[5000..len.min(9000)].iter_mut() {
            *x = 0x5A;
        }
        let _ = decode_file(&data, None, |_| {});
        assert!(decode_file(&[0u8; 10], None, |_| {}).is_err());
        assert!(decode_file(&[0xFFu8; 9000], None, |_| {}).is_err());
    }

    #[test]
    fn tl_struct_and_strings() {
        let mut b = Builder::new(2);
        let prov = g("00000000-1111-2222-3333-444444444449");
        // struct "Info" with 2 members, counted string, GUID, FILETIME
        let meta = tl_meta(
            "Op",
            &[
                ("Info", 24, Some(2), None),
                ("Name", 22, None, None),
                ("Size", 10, None, None),
                ("Id", 15, None, None),
                ("When", 17, None, None),
                ("Fixed", 4 | 0x20, None, Some(3)),
            ],
        );
        let mut user = Vec::new();
        let name: Vec<u8> = "pkg".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        user.extend_from_slice(&(name.len() as u16).to_le_bytes());
        user.extend(name);
        user.extend_from_slice(&42u64.to_le_bytes());
        user.extend_from_slice(&g("01234567-89ab-cdef-0123-456789abcdef").0);
        user.extend_from_slice(&FT_2026.to_le_bytes());
        user.extend_from_slice(&[1, 2, 3]);
        let ts = b.ts(1);
        b.event(prov, 0, 0, 4, ts, 0, &[(11, meta)], &user);
        let data = b.finish();
        let mut evs = Vec::new();
        decode_file(&data, None, |e| evs.push(e)).unwrap();
        let e = &evs[0];
        assert!(e.complete, "{:?}", e.fields);
        let get = |k: &str| e.fields.iter().find(|f| f.0 == k).unwrap().1.clone();
        assert_eq!(get("Info.Name"), "pkg");
        assert_eq!(get("Info.Size"), "42");
        assert_eq!(get("Id"), "01234567-89ab-cdef-0123-456789abcdef");
        assert_eq!(get("When"), "2026-01-01T00:00:00.000Z");
        assert_eq!(get("Fixed"), "[1, 2, 3]");
    }
}
