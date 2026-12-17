//! Low-level ETL container reader: WMI buffers, the logfile header and record framing.
//!
//! Layouts follow the public structure documentation of `WMI_BUFFER_HEADER`,
//! `TRACE_LOGFILE_HEADER`, `SYSTEM_TRACE_HEADER`, `EVENT_TRACE_HEADER`,
//! `EVENT_HEADER` and `EVENT_HEADER_EXTENDED_DATA_ITEM` (Microsoft Learn, evntcons.h /
//! evntrace.h) and Geoff Chappell's notes on the ETW buffer format. No Windows API
//! is used; everything is read from the byte image.

use super::Guid;

/// Size of `WMI_BUFFER_HEADER` at the start of every buffer.
pub const BUFFER_HEADER: usize = 0x48;
/// Size of `EVENT_HEADER` as stored in a buffer.
pub const EVENT_HEADER: usize = 0x50;
/// Size of `EVENT_TRACE_HEADER` (classic "full" header) as stored in a buffer.
pub const FULL_HEADER: usize = 0x30;

/// ETW buffer flag: buffer payload is compressed (Windows 8+ compressed mode).
pub const BUFFER_FLAG_COMPRESSED: u16 = 0x40;

/// `EVENT_HEADER.Flags` bits used here.
pub const EH_EXTENDED_INFO: u16 = 0x0001;
pub const EH_STRING_ONLY: u16 = 0x0004;
pub const EH_TRACE_MESSAGE: u16 = 0x0008;
pub const EH_32_BIT_HEADER: u16 = 0x0020;
pub const EH_64_BIT_HEADER: u16 = 0x0040;

/// Extended data item types.
pub const EXT_EVENT_SCHEMA_TL: u16 = 0x000B;
pub const EXT_PROV_TRAITS: u16 = 0x000C;

#[inline]
pub fn u16_at(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}
#[inline]
pub fn u32_at(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}
#[inline]
pub fn u64_at(d: &[u8], o: usize) -> Option<u64> {
    d.get(o..o + 8).map(|b| {
        let mut a = [0u8; 8];
        a.copy_from_slice(b);
        u64::from_le_bytes(a)
    })
}
#[inline]
pub fn i64_at(d: &[u8], o: usize) -> Option<i64> {
    u64_at(d, o).map(|v| v as i64)
}

/// Fields of `TRACE_LOGFILE_HEADER` needed for decoding.
#[derive(Debug, Clone, Default)]
pub struct LogHeader {
    pub buffer_size: u32,
    pub major_version: u8,
    pub minor_version: u8,
    pub pointer_size: u32,
    pub events_lost: u32,
    pub buffers_lost: u32,
    pub buffers_written: u32,
    pub cpu_mhz: u32,
    pub log_file_mode: u32,
    /// FILETIME (UTC).
    pub start_time: i64,
    /// FILETIME (UTC); 0 when the session was not stopped cleanly.
    pub end_time: i64,
    /// FILETIME (UTC).
    pub boot_time: i64,
    pub perf_freq: i64,
    /// 1 = QPC, 2 = system time, 3 = CPU cycle counter.
    pub clock_type: u32,
    /// Raw clock value at `start_time` (timestamp of the header record).
    pub start_raw: i64,
    /// Time zone bias of the recording machine in minutes (UTC = local + bias).
    pub tz_bias_min: i32,
    pub logger_name: String,
}

impl LogHeader {
    /// Convert a raw record timestamp into a FILETIME (100 ns since 1601, UTC).
    pub fn to_filetime(&self, raw: i64) -> Option<i64> {
        match self.clock_type {
            2 => Some(raw),
            3 if self.cpu_mhz > 0 => {
                let d = (raw as i128 - self.start_raw as i128) * 10 / self.cpu_mhz as i128;
                Some((self.start_time as i128 + d) as i64)
            }
            _ if self.perf_freq > 0 => {
                let d =
                    (raw as i128 - self.start_raw as i128) * 10_000_000 / self.perf_freq as i128;
                Some((self.start_time as i128 + d) as i64)
            }
            _ => None,
        }
    }
}

/// One framed record inside a buffer.
#[derive(Debug, Clone, Copy)]
pub struct RawRecord<'a> {
    /// `TRACE_HEADER_TYPE` (byte 2 of the marker).
    pub header_type: u8,
    /// Byte 3 of the marker (flags).
    pub marker_flags: u8,
    /// The whole record including its header.
    pub bytes: &'a [u8],
    /// Index of the buffer the record came from.
    pub buffer: usize,
}

/// Record classes, derived from the header type and marker flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordClass {
    /// SYSTEM_TRACE_HEADER (kernel events, logfile header).
    System,
    /// PERFINFO_TRACE_HEADER.
    PerfInfo,
    /// EVENT_TRACE_HEADER: classic (MOF) events.
    Classic,
    /// EVENT_HEADER: manifest, TraceLogging (and WPP when flagged).
    Event,
    /// MESSAGE_TRACE_HEADER: WPP `TraceMessage` records.
    Message,
    Unknown,
}

impl RawRecord<'_> {
    pub fn class(&self) -> RecordClass {
        // MESSAGE_TRACE_HEADER: TRACE_HEADER_FLAG | TRACE_MESSAGE in the marker,
        // without TRACE_HEADER_EVENT_TRACE.
        if self.marker_flags & 0xD0 == 0x90 {
            return RecordClass::Message;
        }
        match self.header_type {
            0x01..=0x04 => RecordClass::System,
            0x10 | 0x11 => RecordClass::PerfInfo,
            0x0A | 0x0B | 0x14 | 0x15 => RecordClass::Classic,
            0x12 | 0x13 => RecordClass::Event,
            _ => RecordClass::Unknown,
        }
    }
}

/// Result of framing a whole file.
#[derive(Debug, Default)]
pub struct Framing<'a> {
    pub header: LogHeader,
    pub records: Vec<RawRecord<'a>>,
    pub buffers: usize,
    pub compressed_buffers: usize,
    pub bad_buffers: usize,
}

/// Size of a record header kind that stores its size at offset 4.
fn size_at_4(ht: u8) -> bool {
    matches!(ht, 0x01..=0x04 | 0x10 | 0x11)
}

/// Frame all buffers and records of an ETL image.
pub fn frame(d: &[u8]) -> Result<Framing<'_>, String> {
    if d.len() < BUFFER_HEADER + 0x20 {
        return Err("file too short for an ETW buffer".into());
    }
    let first_size = u32_at(d, 0).unwrap_or(0) as usize;
    if !(BUFFER_HEADER + 0x20..=0x0400_0000).contains(&first_size) {
        return Err("no valid ETW buffer header (BufferSize)".into());
    }
    let mut out = Framing::default();
    let mut off = 0usize;
    let mut idx = 0usize;
    while off + BUFFER_HEADER <= d.len() {
        let bs = u32_at(d, off).unwrap_or(0) as usize;
        if !(BUFFER_HEADER..=0x0400_0000).contains(&bs) {
            out.bad_buffers += 1;
            // fall back to the size of the first buffer to resynchronise
            off += first_size;
            idx += 1;
            continue;
        }
        let saved = u32_at(d, off + 4).unwrap_or(0) as usize;
        let filled = u32_at(d, off + 0x30).unwrap_or(0) as usize;
        let flag = u16_at(d, off + 0x34).unwrap_or(0);
        let end_rel = if (BUFFER_HEADER..=bs).contains(&filled) {
            filled
        } else if (BUFFER_HEADER..=bs).contains(&saved) {
            saved
        } else {
            bs
        };
        let end = (off + end_rel).min(d.len());
        out.buffers += 1;
        if flag & BUFFER_FLAG_COMPRESSED != 0 {
            out.compressed_buffers += 1;
        } else {
            let mut p = off + BUFFER_HEADER;
            while p + 8 <= end {
                let w = u32_at(d, p).unwrap_or(u32::MAX);
                if w == u32::MAX || w == 0 {
                    break;
                }
                let ht = d[p + 2];
                let mf = d[p + 3];
                let size = if size_at_4(ht) && mf & 0xD0 != 0x90 {
                    u16_at(d, p + 4).unwrap_or(0)
                } else {
                    u16_at(d, p).unwrap_or(0)
                } as usize;
                if size < 8 || p + size > end {
                    break;
                }
                out.records.push(RawRecord {
                    header_type: ht,
                    marker_flags: mf,
                    bytes: &d[p..p + size],
                    buffer: idx,
                });
                p += (size + 7) & !7;
            }
        }
        off += bs;
        idx += 1;
    }
    // The logfile header is the first SYSTEM record (hook 0x0000) of the file.
    let hdr = out
        .records
        .iter()
        .find(|r| r.class() == RecordClass::System && u16_at(r.bytes, 6) == Some(0))
        .ok_or("TRACE_LOGFILE_HEADER missing")?;
    out.header = parse_log_header(hdr)?;
    Ok(out)
}

fn parse_log_header(r: &RawRecord) -> Result<LogHeader, String> {
    let b = r.bytes;
    // SYSTEM_TRACE_HEADER: 0x20 bytes for the 64-bit and 32-bit full variants,
    // 0x18 for the compact ones.
    let hlen = if matches!(r.header_type, 0x03 | 0x04) {
        0x18
    } else {
        0x20
    };
    let start_raw = i64_at(b, 0x10).unwrap_or(0);
    let h = &b[hlen.min(b.len())..];
    let err = || "TRACE_LOGFILE_HEADER too short".to_string();
    let version = u32_at(h, 4).ok_or_else(err)?;
    let pointer_size = u32_at(h, 0x2C).ok_or_else(err)?;
    let ptr = if pointer_size == 4 { 4 } else { 8 };
    // LoggerName and LogFileName pointers, then TIME_ZONE_INFORMATION (172 bytes),
    // padded to 8, then BootTime, PerfFreq, StartTime, ReservedFlags, BuffersLost.
    let tz = 0x38 + 2 * ptr;
    let after_tz = (tz + 172 + 7) & !7;
    let mut lh = LogHeader {
        buffer_size: u32_at(h, 0).ok_or_else(err)?,
        major_version: (version & 0xFF) as u8,
        minor_version: ((version >> 8) & 0xFF) as u8,
        pointer_size,
        end_time: i64_at(h, 0x10).ok_or_else(err)?,
        log_file_mode: u32_at(h, 0x20).ok_or_else(err)?,
        buffers_written: u32_at(h, 0x24).ok_or_else(err)?,
        events_lost: u32_at(h, 0x30).ok_or_else(err)?,
        cpu_mhz: u32_at(h, 0x34).ok_or_else(err)?,
        tz_bias_min: u32_at(h, tz).ok_or_else(err)? as i32,
        boot_time: i64_at(h, after_tz).ok_or_else(err)?,
        perf_freq: i64_at(h, after_tz + 8).ok_or_else(err)?,
        start_time: i64_at(h, after_tz + 16).ok_or_else(err)?,
        clock_type: u32_at(h, after_tz + 24).ok_or_else(err)?,
        buffers_lost: u32_at(h, after_tz + 28).unwrap_or(0),
        start_raw,
        logger_name: String::new(),
    };
    if lh.clock_type == 0 || lh.clock_type > 3 {
        lh.clock_type = 1;
    }
    let names = &h[(after_tz + 32).min(h.len())..];
    lh.logger_name = super::utf16z(names).0;
    Ok(lh)
}

/// Parsed `EVENT_HEADER` record (manifest, TraceLogging, WPP-as-event).
#[derive(Debug, Clone)]
pub struct EventRecord<'a> {
    pub flags: u16,
    pub property: u16,
    pub tid: u32,
    pub pid: u32,
    pub ts: i64,
    pub provider: Guid,
    pub id: u16,
    pub version: u8,
    pub channel: u8,
    pub level: u8,
    pub opcode: u8,
    pub task: u16,
    pub keyword: u64,
    pub ext: Vec<(u16, &'a [u8])>,
    pub user: &'a [u8],
}

impl<'a> EventRecord<'a> {
    pub fn parse(b: &'a [u8]) -> Option<Self> {
        if b.len() < EVENT_HEADER {
            return None;
        }
        let flags = u16_at(b, 4)?;
        let mut ev = EventRecord {
            flags,
            property: u16_at(b, 6)?,
            tid: u32_at(b, 8)?,
            pid: u32_at(b, 12)?,
            ts: i64_at(b, 16)?,
            provider: Guid::from_le(&b[0x18..0x28]),
            id: u16_at(b, 0x28)?,
            version: b[0x2A],
            channel: b[0x2B],
            level: b[0x2C],
            opcode: b[0x2D],
            task: u16_at(b, 0x2E)?,
            keyword: u64_at(b, 0x30)?,
            ext: Vec::new(),
            user: &[],
        };
        let mut p = EVENT_HEADER;
        if flags & EH_EXTENDED_INFO != 0 {
            loop {
                let et = u16_at(b, p + 2)?;
                let link = u16_at(b, p + 4)?;
                let ds = u16_at(b, p + 6)? as usize;
                let data = b.get(p + 8..p + 8 + ds)?;
                ev.ext.push((et, data));
                p += (8 + ds + 7) & !7;
                if link & 1 == 0 {
                    break;
                }
            }
        }
        ev.user = b.get(p.min(b.len())..).unwrap_or(&[]);
        Some(ev)
    }

    pub fn ext(&self, ty: u16) -> Option<&'a [u8]> {
        self.ext.iter().find(|(t, _)| *t == ty).map(|(_, d)| *d)
    }

    /// Pointer size used by the event producer.
    pub fn pointer_size(&self, default: u32) -> usize {
        if self.flags & EH_64_BIT_HEADER != 0 {
            8
        } else if self.flags & EH_32_BIT_HEADER != 0 || default == 4 {
            4
        } else {
            8
        }
    }
}

/// Parsed classic `EVENT_TRACE_HEADER` record.
#[derive(Debug, Clone)]
pub struct ClassicRecord<'a> {
    pub class_type: u8,
    pub level: u8,
    pub version: u16,
    pub tid: u32,
    pub pid: u32,
    pub ts: i64,
    pub guid: Guid,
    pub user: &'a [u8],
}

impl<'a> ClassicRecord<'a> {
    pub fn parse(b: &'a [u8]) -> Option<Self> {
        if b.len() < FULL_HEADER {
            return None;
        }
        Some(ClassicRecord {
            class_type: b[4],
            level: b[5],
            version: u16_at(b, 6)?,
            tid: u32_at(b, 8)?,
            pid: u32_at(b, 12)?,
            ts: i64_at(b, 16)?,
            guid: Guid::from_le(&b[0x18..0x28]),
            user: &b[FULL_HEADER..],
        })
    }
}

/// Parsed WPP `MESSAGE_TRACE_HEADER` record (only the parts that are
/// interpretable without TMF files).
#[derive(Debug, Clone)]
pub struct MessageRecord {
    pub message_number: u16,
    pub guid: Option<Guid>,
    pub component: Option<u32>,
    pub ts: Option<i64>,
    pub tid: Option<u32>,
    pub pid: Option<u32>,
}

/// `TRACE_MESSAGE_*` option flags.
const TM_SEQUENCE: u16 = 0x01;
const TM_GUID: u16 = 0x02;
const TM_COMPONENTID: u16 = 0x04;
const TM_TIMESTAMP: u16 = 0x08;
const TM_PERF_TIMESTAMP: u16 = 0x10;
const TM_SYSTEMINFO: u16 = 0x20;

impl MessageRecord {
    pub fn parse(b: &[u8]) -> Option<Self> {
        let number = u16_at(b, 4)?;
        let opts = u16_at(b, 6)?;
        let mut p = 8;
        let mut m = MessageRecord {
            message_number: number,
            guid: None,
            component: None,
            ts: None,
            tid: None,
            pid: None,
        };
        if opts & TM_SEQUENCE != 0 {
            p += 4;
        }
        if opts & TM_GUID != 0 {
            m.guid = Some(Guid::from_le(b.get(p..p + 16)?));
            p += 16;
        } else if opts & TM_COMPONENTID != 0 {
            m.component = Some(u32_at(b, p)?);
            p += 4;
        }
        if opts & (TM_TIMESTAMP | TM_PERF_TIMESTAMP) != 0 {
            m.ts = Some(i64_at(b, p)?);
            p += 8;
        }
        if opts & TM_SYSTEMINFO != 0 {
            m.tid = Some(u32_at(b, p)?);
            m.pid = Some(u32_at(b, p + 4)?);
        }
        Some(m)
    }
}
