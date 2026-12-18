//! Full-text search over every file of a package: text logs, registry
//! exports, XML/HTML/JSON, decoded evtx records and ETL events, and raw ASCII
//! and UTF-16 strings in binary files.
//!
//! A query that is a GUID (with or without braces, `{{…}}`, URL-encoded
//! `%7B…%7D`) is also searched without dashes and in the "packed" form the
//! Windows Installer uses in the registry (`Installer\Products\<packed>`).
//! Matching is case-insensitive (ASCII).

use crate::analyze::Analysis;
use crate::explore;
use regex::bytes::Regex;
use serde::Serialize;

/// Most hits kept per file (the count goes on).
pub const MAX_PER_FILE: usize = 50;
/// Most hits kept overall.
pub const MAX_HITS: usize = 2000;
/// Context characters on each side of a hit.
const CTX: usize = 90;

/// One form of the query that is searched.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Needle {
    /// "as typed" | "guid" | "guid without dashes" | "msi packed guid"
    pub form: &'static str,
    /// Lower-case text that is searched.
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    /// File id (as in the Explorer tree).
    pub id: usize,
    pub path: String,
    /// Line (text) or record/event number (evtx/ETL); 0 for raw hits.
    pub line: usize,
    /// "text" | "decoded" | "raw ascii" | "raw utf-16"
    pub how: &'static str,
    /// Byte offset of raw hits.
    pub offset: Option<u64>,
    /// Text around the hit (masked when masking is on).
    pub context: String,
    /// Which form of the query matched.
    pub form: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileHits {
    pub id: usize,
    pub path: String,
    pub kind: &'static str,
    /// All hits in this file (only the first [`MAX_PER_FILE`] are listed).
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct Results {
    pub query: String,
    pub needles: Vec<Needle>,
    pub hits: Vec<Hit>,
    pub files: Vec<FileHits>,
    /// Files searched / not readable.
    pub searched: usize,
    pub unreadable: usize,
    pub truncated: bool,
}

/// Decoded rows of the evtx/ETL files, built once per package.
#[derive(Default)]
pub struct Index {
    rows: Vec<Option<Vec<(usize, String)>>>,
}

impl Index {
    /// Decode every evtx and ETL file of the package (unmasked rows).
    pub fn build(a: &Analysis) -> Index {
        let rows = a
            .tree
            .iter()
            .enumerate()
            .map(|(id, t)| {
                if t.kind != "evtx" && t.kind != "etl" {
                    return None;
                }
                explore::open(a, id, false)
                    .ok()
                    .map(|v| v.rows.into_iter().map(|r| (r.line, r.text)).collect())
            })
            .collect();
        Index { rows }
    }
}

/// "{12345678-...}", "%7b12345678...%7d", "{{...}}" → canonical lower-case GUID.
fn as_guid(q: &str) -> Option<String> {
    let mut s = q.trim().to_ascii_lowercase();
    for (a, b) in [("%7b", ""), ("%7d", ""), ("%2d", "-")] {
        s = s.replace(a, b);
    }
    let s = s.trim_matches(|c| c == '{' || c == '}' || c == '"' || c == '\'');
    let hex: String = s.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    // with dashes they must sit at the GUID positions
    if s.contains('-') && (s.len() != 36 || [8, 13, 18, 23].iter().any(|&i| &s[i..i + 1] != "-")) {
        return None;
    }
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

/// Packed GUID of the Windows Installer registry keys.
fn msi_packed(g: &str) -> String {
    let h: String = g.chars().filter(|c| *c != '-').collect();
    let rev = |s: &str| s.chars().rev().collect::<String>();
    let mut o = rev(&h[0..8]) + &rev(&h[8..12]) + &rev(&h[12..16]);
    for i in (16..32).step_by(2) {
        o.push_str(&rev(&h[i..i + 2]));
    }
    o
}

/// The forms of a query that are searched.
pub fn needles(q: &str) -> Vec<Needle> {
    let q = q.trim();
    if q.is_empty() {
        return Vec::new();
    }
    if let Some(g) = as_guid(q) {
        let plain: String = g.chars().filter(|c| *c != '-').collect();
        return vec![
            Needle {
                form: "guid",
                text: g.clone(),
            },
            Needle {
                form: "guid without dashes",
                text: plain,
            },
            Needle {
                form: "msi packed guid",
                text: msi_packed(&g),
            },
        ];
    }
    vec![Needle {
        form: "as typed",
        text: q.to_lowercase(),
    }]
}

fn ctx_str(s: &str, at: usize, len: usize) -> String {
    let mut a = at.saturating_sub(CTX);
    while !s.is_char_boundary(a) {
        a -= 1;
    }
    let mut b = (at + len + CTX).min(s.len());
    while !s.is_char_boundary(b) {
        b += 1;
    }
    let mut o = String::new();
    if a > 0 {
        o.push('…');
    }
    o.push_str(&s[a..b].replace(['\r', '\n', '\t'], " "));
    if b < s.len() {
        o.push('…');
    }
    o
}

/// First match of any needle in a line: (byte position, length, form).
fn find_line(line: &str, ns: &[Needle]) -> Option<(usize, usize, &'static str)> {
    let lower = line.to_ascii_lowercase();
    ns.iter()
        .filter_map(|n| lower.find(&n.text).map(|p| (p, n.text.len(), n.form)))
        .min_by_key(|x| x.0)
}

struct RawPat {
    re: Regex,
    form: &'static str,
    utf16: bool,
}

fn raw_patterns(ns: &[Needle]) -> Vec<RawPat> {
    let mut out = Vec::new();
    for n in ns {
        // ASCII/UTF-8 bytes
        if let Ok(re) = Regex::new(&format!("(?i-u){}", regex::escape(&n.text))) {
            out.push(RawPat {
                re,
                form: n.form,
                utf16: false,
            });
        }
        // UTF-16LE: every char followed by its high byte
        let mut p = String::from("(?i-u)");
        let mut ok = true;
        for u in n.text.encode_utf16() {
            let [lo, hi] = u.to_le_bytes();
            if u < 0x80 {
                p.push_str(&regex::escape(&(lo as char).to_string()));
            } else {
                ok = false;
                break;
            }
            p.push_str(&format!("\\x{hi:02x}"));
        }
        if ok {
            if let Ok(re) = Regex::new(&p) {
                out.push(RawPat {
                    re,
                    form: n.form,
                    utf16: true,
                });
            }
        }
    }
    out
}

fn printable(b: u8) -> bool {
    (0x20..0x7f).contains(&b)
}

/// Printable text around a raw hit.
fn raw_context(d: &[u8], at: usize, len: usize, utf16: bool) -> String {
    if utf16 {
        let unit = |i: usize| -> Option<u16> {
            let b = d.get(i..i + 2)?;
            let u = u16::from_le_bytes([b[0], b[1]]);
            // ASCII and Latin letters only: misaligned bytes look like CJK
            ((0x20..0x7f).contains(&u) || (0xA0..0x180).contains(&u)).then_some(u)
        };
        let mut a = at;
        let mut n = 0;
        while a >= 2 && n < CTX && unit(a - 2).is_some() {
            a -= 2;
            n += 1;
        }
        let mut b = at + len;
        let mut n = 0;
        while n < CTX && unit(b).is_some() {
            b += 2;
            n += 1;
        }
        let units: Vec<u16> = d[a..b.min(d.len())]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        let mut a = at;
        while a > 0 && at - a < CTX && printable(d[a - 1]) {
            a -= 1;
        }
        let mut b = at + len;
        while b < d.len() && b - at - len < CTX && printable(d[b]) {
            b += 1;
        }
        String::from_utf8_lossy(&d[a..b]).to_string()
    }
}

fn push(res: &mut Results, count: &mut usize, h: Hit) {
    *count += 1;
    if *count <= MAX_PER_FILE && res.hits.len() < MAX_HITS {
        res.hits.push(h);
    } else {
        res.truncated = true;
    }
}

/// Search the package. `idx`: decoded rows from [`Index::build`] (built on
/// the fly when `None`). `masked`: mask paths and context as in the report.
pub fn search(a: &Analysis, idx: Option<&Index>, q: &str, masked: bool) -> Results {
    let ns = needles(q);
    let mut res = Results {
        query: q.to_string(),
        needles: ns.clone(),
        ..Default::default()
    };
    if ns.is_empty() {
        return res;
    }
    let built;
    let idx = match idx {
        Some(i) => i,
        None => {
            built = Index::build(a);
            &built
        }
    };
    let pats = raw_patterns(&ns);
    let mask = |s: String| if masked { a.masker.mask(&s) } else { s };
    for (id, t) in a.tree.iter().enumerate() {
        let path = if masked {
            a.masker.mask_path(&t.path)
        } else {
            t.path.clone()
        };
        let mut count = 0usize;
        let data = t.content.bytes().ok();
        let decoded = idx.rows.get(id).and_then(|r| r.as_ref());
        if data.is_none() && decoded.is_none() {
            res.unreadable += 1;
            continue;
        }
        res.searched += 1;
        if let Some(rows) = decoded {
            for (line, text) in rows {
                if let Some((p, l, form)) = find_line(text, &ns) {
                    push(
                        &mut res,
                        &mut count,
                        Hit {
                            id,
                            path: path.clone(),
                            line: *line,
                            how: "decoded",
                            offset: None,
                            context: mask(ctx_str(text, p, l)),
                            form,
                        },
                    );
                }
            }
        }
        let Some(data) = data else {
            if count > 0 {
                res.files.push(FileHits {
                    id,
                    path,
                    kind: t.kind,
                    count,
                });
            }
            continue;
        };
        let text_mode = decoded.is_none() && !explore::looks_binary(&data);
        if text_mode {
            let text = crate::text::decode(&data);
            for (i, line) in text.lines().enumerate() {
                if let Some((p, l, form)) = find_line(line, &ns) {
                    push(
                        &mut res,
                        &mut count,
                        Hit {
                            id,
                            path: path.clone(),
                            line: i + 1,
                            how: "text",
                            offset: None,
                            context: mask(ctx_str(line, p, l)),
                            form,
                        },
                    );
                }
            }
        } else if count == 0 {
            // binary file, or evtx/ETL whose decoded rows do not show the text
            let mut seen: Vec<(usize, usize)> = Vec::new();
            for p in &pats {
                for m in p.re.find_iter(&data) {
                    if seen.iter().any(|&(s, e)| m.start() < e && s < m.end()) {
                        continue;
                    }
                    seen.push((m.start(), m.end()));
                    let ctx = raw_context(&data, m.start(), m.end() - m.start(), p.utf16);
                    push(
                        &mut res,
                        &mut count,
                        Hit {
                            id,
                            path: path.clone(),
                            line: 0,
                            how: if p.utf16 { "raw utf-16" } else { "raw ascii" },
                            offset: Some(m.start() as u64),
                            context: mask(ctx.replace(['\r', '\n', '\t'], " ")),
                            form: p.form,
                        },
                    );
                }
            }
        }
        if count > 0 {
            res.files.push(FileHits {
                id,
                path,
                kind: t.kind,
                count,
            });
        }
    }
    res.hits.sort_by_key(|h| (h.id, h.line, h.offset));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_forms() {
        let g = "00000000-1111-2222-3333-444455556666";
        for q in [
            "{00000000-1111-2222-3333-444455556666}",
            "{{00000000-1111-2222-3333-444455556666}}",
            "%7B00000000-1111-2222-3333-444455556666%7D",
            "000000001111222233334444555566 66"
                .replace(' ', "")
                .as_str(),
            "00000000-1111-2222-3333-444455556666",
        ] {
            assert_eq!(as_guid(q).as_deref(), Some(g), "{q}");
        }
        assert_eq!(as_guid("not-a-guid"), None);
        assert_eq!(as_guid("0000000-01111-2222-3333-444455556666"), None);
        // Windows Installer packed form
        assert_eq!(
            msi_packed("12345678-9abc-def0-1234-56789abcdef0"),
            "87654321cba90fed21436587a9cbed0f"
        );
        let ns = needles("{12345678-9ABC-DEF0-1234-56789ABCDEF0}");
        assert_eq!(ns.len(), 3);
        assert_eq!(ns[1].text, "123456789abcdef0123456789abcdef0");
        assert_eq!(needles("  Foo Bar ")[0].text, "foo bar");
        assert!(needles(" ").is_empty());
    }

    #[test]
    fn raw_utf16_and_ascii() {
        let ns = needles("{12345678-9abc-def0-1234-56789abcdef0}");
        let pats = raw_patterns(&ns);
        let mut d = vec![0u8, 1, 2];
        for u in "Product {12345678-9ABC-DEF0-1234-56789ABCDEF0} x".encode_utf16() {
            d.extend_from_slice(&u.to_le_bytes());
        }
        d.extend_from_slice(&[0, 0, 7]);
        d.extend_from_slice(b"\x01key=87654321CBA90FED21436587A9CBED0F\x02");
        let mut found = Vec::new();
        for p in &pats {
            for m in p.re.find_iter(&d) {
                found.push((
                    p.form,
                    p.utf16,
                    raw_context(&d, m.start(), m.end() - m.start(), p.utf16),
                ));
            }
        }
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].0, "guid");
        assert!(found[0].1);
        assert_eq!(
            found[0].2,
            "Product {12345678-9ABC-DEF0-1234-56789ABCDEF0} x"
        );
        assert_eq!(found[1].0, "msi packed guid");
        assert_eq!(found[1].2, "key=87654321CBA90FED21436587A9CBED0F");
    }

    #[test]
    fn line_context() {
        let ns = needles("needle");
        let line = format!("{}NeEdLe{}", "a".repeat(200), "b".repeat(200));
        let (p, l, f) = find_line(&line, &ns).unwrap();
        assert_eq!((p, l, f), (200, 6, "as typed"));
        let c = ctx_str(&line, p, l);
        assert!(c.starts_with('…') && c.ends_with('…') && c.contains("NeEdLe"));
    }
}
