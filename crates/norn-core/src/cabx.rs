//! Sequential CAB reader.
//!
//! The `cab` crate decompresses a folder from its first block for every file
//! it reads, which is quadratic for large single-folder LZX cabinets (as
//! produced by `mdmlogs-*.cab`). This reader decodes each folder exactly once
//! and hands out the wanted members while streaming. The MSZIP dictionary
//! priming follows the approach of the `cab` crate (MIT, see
//! THIRD_PARTY_NOTICES). Anything unusual (multi-cabinet sets, Quantum)
//! returns an error so the caller can fall back to the `cab` crate.

use flate2::{Decompress, FlushDecompress};

#[derive(Debug, Clone)]
pub struct Member {
    pub name: String,
    pub folder: usize,
    pub offset: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Copy)]
struct Folder {
    start: usize,
    blocks: u16,
    ctype: u16,
}

pub struct Cab<'a> {
    data: &'a [u8],
    folders: Vec<Folder>,
    data_reserve: usize,
    pub members: Vec<Member>,
}

fn u16_at(d: &[u8], o: usize) -> Result<u16, String> {
    d.get(o..o + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .ok_or_else(|| "CAB abgeschnitten".to_string())
}

fn u32_at(d: &[u8], o: usize) -> Result<u32, String> {
    d.get(o..o + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
        .ok_or_else(|| "CAB abgeschnitten".to_string())
}

fn cstr(d: &[u8], o: usize) -> Result<(&[u8], usize), String> {
    let rest = d.get(o..).ok_or("CAB abgeschnitten")?;
    let n = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or("CAB: Name ohne Ende")?;
    Ok((&rest[..n], o + n + 1))
}

pub fn ctype_name(ctype: u16) -> &'static str {
    match ctype & 0x000f {
        0 => "None",
        1 => "MSZIP",
        2 => "Quantum",
        3 => "LZX",
        _ => "unbekannt",
    }
}

impl<'a> Cab<'a> {
    pub fn open(data: &'a [u8]) -> Result<Self, String> {
        if data.get(0..4) != Some(b"MSCF") {
            return Err("keine CAB-Signatur".into());
        }
        let coff_files = u32_at(data, 16)? as usize;
        let n_folders = u16_at(data, 26)? as usize;
        let n_files = u16_at(data, 28)? as usize;
        let flags = u16_at(data, 30)?;
        let mut pos = 36;
        let (mut folder_reserve, mut data_reserve) = (0usize, 0usize);
        if flags & 4 != 0 {
            let header_reserve = u16_at(data, pos)? as usize;
            folder_reserve = *data.get(pos + 2).ok_or("CAB abgeschnitten")? as usize;
            data_reserve = *data.get(pos + 3).ok_or("CAB abgeschnitten")? as usize;
            pos += 4 + header_reserve;
        }
        if flags & 3 != 0 {
            return Err("mehrteiliges CAB-Set".into());
        }
        let mut folders = Vec::with_capacity(n_folders);
        for _ in 0..n_folders {
            folders.push(Folder {
                start: u32_at(data, pos)? as usize,
                blocks: u16_at(data, pos + 4)?,
                ctype: u16_at(data, pos + 6)?,
            });
            pos += 8 + folder_reserve;
        }
        let mut members = Vec::with_capacity(n_files);
        let mut pos = coff_files;
        for _ in 0..n_files {
            let size = u32_at(data, pos)?;
            let offset = u32_at(data, pos + 4)?;
            let folder = u16_at(data, pos + 8)? as usize;
            let attribs = u16_at(data, pos + 14)?;
            let (raw, next) = cstr(data, pos + 16)?;
            pos = next;
            if folder >= folders.len() {
                return Err("CAB-Eintrag verweist auf Folge-Cabinet".into());
            }
            let name = if attribs & 0x80 != 0 {
                String::from_utf8_lossy(raw).into_owned()
            } else {
                crate::text::decode_name(raw)
            };
            members.push(Member {
                name,
                folder,
                offset,
                size,
            });
        }
        Ok(Cab {
            data,
            folders,
            data_reserve,
            members,
        })
    }

    pub fn folder_ctype(&self, folder: usize) -> u16 {
        self.folders[folder].ctype
    }

    /// Decode `folder` once and call `emit` for every wanted member (indices
    /// into `members`) in folder order. Stops as soon as all wanted members
    /// of this folder are complete.
    pub fn extract_folder(
        &self,
        folder: usize,
        wanted: &[usize],
        mut emit: impl FnMut(usize, Vec<u8>),
    ) -> Result<(), String> {
        let f = self.folders[folder];
        let mut pending: Vec<usize> = wanted
            .iter()
            .copied()
            .filter(|&i| self.members[i].folder == folder)
            .collect();
        if pending.is_empty() {
            return Ok(());
        }
        pending.sort_by_key(|&i| (self.members[i].offset, self.members[i].size));
        let mut dec = Decoder::new(f.ctype)?;
        let mut buf: Vec<u8> = Vec::new();
        let mut base: u64 = 0; // folder offset of buf[0]
        let mut next = 0usize; // next pending member to emit
        let mut pos = f.start;
        for _ in 0..f.blocks {
            let cb_data = u16_at(self.data, pos + 4)? as usize;
            let cb_uncomp = u16_at(self.data, pos + 6)? as usize;
            let start = pos + 8 + self.data_reserve;
            let chunk = self
                .data
                .get(start..start + cb_data)
                .ok_or("CAB-Datenblock abgeschnitten")?;
            pos = start + cb_data;
            dec.block(chunk, cb_uncomp, &mut buf)?;
            let end = base + buf.len() as u64;
            while next < pending.len() {
                let m = &self.members[pending[next]];
                let (s, e) = (m.offset as u64, m.offset as u64 + m.size as u64);
                if e > end {
                    break;
                }
                let out = buf[(s - base) as usize..(e - base) as usize].to_vec();
                emit(pending[next], out);
                next += 1;
            }
            if next == pending.len() {
                return Ok(());
            }
            // Drop everything before the earliest still-needed byte.
            let keep_from = pending[next..]
                .iter()
                .map(|&i| self.members[i].offset as u64)
                .min()
                .unwrap_or(end)
                .min(end);
            if keep_from > base {
                buf.drain(..(keep_from - base) as usize);
                base = keep_from;
            }
        }
        Err(format!(
            "CAB-Folder endet vor {} Einträgen",
            pending.len() - next
        ))
    }
}

const DICT: usize = 32768;

enum Decoder {
    None,
    MsZip {
        inflate: Box<Decompress>,
        dict: Vec<u8>,
    },
    Lzx(Box<lzxd::Lzxd>),
}

impl Decoder {
    fn new(ctype: u16) -> Result<Self, String> {
        match ctype & 0x000f {
            0 => Ok(Decoder::None),
            1 => Ok(Decoder::MsZip {
                inflate: Box::new(Decompress::new(false)),
                dict: Vec::with_capacity(DICT),
            }),
            3 => {
                let w = match (ctype & 0x1f00) >> 8 {
                    15 => lzxd::WindowSize::KB32,
                    16 => lzxd::WindowSize::KB64,
                    17 => lzxd::WindowSize::KB128,
                    18 => lzxd::WindowSize::KB256,
                    19 => lzxd::WindowSize::KB512,
                    20 => lzxd::WindowSize::MB1,
                    21 => lzxd::WindowSize::MB2,
                    22 => lzxd::WindowSize::MB4,
                    23 => lzxd::WindowSize::MB8,
                    24 => lzxd::WindowSize::MB16,
                    25 => lzxd::WindowSize::MB32,
                    x => return Err(format!("ungültiges LZX-Fenster {x}")),
                };
                Ok(Decoder::Lzx(Box::new(lzxd::Lzxd::new(w))))
            }
            _ => Err(format!(
                "Kompression {} nicht unterstützt",
                ctype_name(ctype)
            )),
        }
    }

    fn block(&mut self, chunk: &[u8], cb_uncomp: usize, out: &mut Vec<u8>) -> Result<(), String> {
        match self {
            Decoder::None => {
                out.extend_from_slice(chunk);
                Ok(())
            }
            Decoder::Lzx(l) => {
                let d = l
                    .decompress_next(chunk, cb_uncomp)
                    .map_err(|e| format!("LZX: {e}"))?;
                out.extend_from_slice(d);
                Ok(())
            }
            Decoder::MsZip { inflate, dict } => {
                if chunk.len() < 2 || &chunk[..2] != b"CK" {
                    return Err("MSZIP: Blocksignatur fehlt".into());
                }
                inflate.reset(false);
                if !dict.is_empty() {
                    // Prime the window with the previous 32 KB as a stored block.
                    let n = dict.len() as u16;
                    let mut prime = Vec::with_capacity(dict.len() + 5);
                    prime.push(0);
                    prime.extend_from_slice(&n.to_le_bytes());
                    prime.extend_from_slice(&(!n).to_le_bytes());
                    prime.extend_from_slice(dict);
                    let mut sink = Vec::with_capacity(dict.len());
                    inflate
                        .decompress_vec(&prime, &mut sink, FlushDecompress::Sync)
                        .map_err(|e| format!("MSZIP: {e}"))?;
                }
                let mut block = Vec::with_capacity(cb_uncomp);
                inflate
                    .decompress_vec(&chunk[2..], &mut block, FlushDecompress::Finish)
                    .map_err(|e| format!("MSZIP: {e}"))?;
                if block.len() != cb_uncomp {
                    return Err(format!(
                        "MSZIP: Blockgrösse {} statt {cb_uncomp}",
                        block.len()
                    ));
                }
                if block.len() >= DICT {
                    dict.clear();
                    dict.extend_from_slice(&block[block.len() - DICT..]);
                } else {
                    let total = dict.len() + block.len();
                    if total > DICT {
                        dict.drain(..total - DICT);
                    }
                    dict.extend_from_slice(&block);
                }
                out.extend_from_slice(&block);
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    fn build(ctype: cab::CompressionType, files: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let mut b = cab::CabinetBuilder::new();
        {
            let folder = b.add_folder(ctype);
            for (n, _) in files {
                folder.add_file(*n);
            }
        }
        let mut w = b.build(Cursor::new(Vec::new())).unwrap();
        let mut i = 0;
        while let Some(mut fw) = w.next_file().unwrap() {
            fw.write_all(&files[i].1).unwrap();
            i += 1;
        }
        w.finish().unwrap().into_inner()
    }

    fn sample() -> Vec<(&'static str, Vec<u8>)> {
        let big: Vec<u8> = (0..200_000u32)
            .flat_map(|i| format!("line {i} synthetic payload {}\n", i % 97).into_bytes())
            .collect();
        vec![
            ("a.log", b"hello world\n".to_vec()),
            ("big.log", big),
            ("empty.txt", Vec::new()),
            ("z.log", b"tail\n".repeat(5000)),
        ]
    }

    fn roundtrip(ctype: cab::CompressionType) {
        let files = sample();
        let data = build(ctype, &files);
        let cab = Cab::open(&data).unwrap();
        assert_eq!(cab.members.len(), files.len());
        let wanted: Vec<usize> = (0..cab.members.len()).collect();
        let mut got = vec![None; files.len()];
        cab.extract_folder(0, &wanted, |i, d| got[i] = Some(d))
            .unwrap();
        for (i, (n, d)) in files.iter().enumerate() {
            assert_eq!(cab.members[i].name, *n);
            assert_eq!(got[i].as_deref(), Some(d.as_slice()), "{n}");
        }
        // Subset: only the last member.
        let mut last = None;
        cab.extract_folder(0, &[3], |_, d| last = Some(d)).unwrap();
        assert_eq!(last.unwrap(), files[3].1);
    }

    #[test]
    fn mszip_roundtrip() {
        roundtrip(cab::CompressionType::MsZip);
    }

    #[test]
    fn stored_roundtrip() {
        roundtrip(cab::CompressionType::None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(Cab::open(b"MSCF\0\0").is_err());
        assert!(Cab::open(b"PK\x03\x04").is_err());
    }
}
