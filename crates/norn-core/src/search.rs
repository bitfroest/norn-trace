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
use crate::later::EDGE;
use regex::bytes::Regex;
use serde::Serialize;
use std::ops::Range;

/// Most hits kept per file (the count goes on).
pub const MAX_PER_FILE: usize = 50;
/// Most hits kept overall.
pub const MAX_HITS: usize = 2000;
/// Context characters on each side of a hit.
const CTX: usize = 90;
/// Kept on each side while the names are masked. Where the line goes on there, the
/// last [`EDGE`] of it may hold a part of a name and are not shown.
const WIDE_CTX: usize = CTX + 2 * EDGE;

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
    rows: Vec<Option<Vec<explore::DecodedRow>>>,
}

impl Index {
    /// Decode every evtx and ETL file of the package (names not masked yet).
    pub fn build(a: &Analysis) -> Index {
        let rows = (0..a.tree.len()).map(|id| explore::decoded_rows(a, id));
        Index {
            rows: rows.collect(),
        }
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

/// At least `max` bytes on each side of a hit.
fn around(s: &str, at: usize, len: usize, max: usize) -> Range<usize> {
    let mut a = at.saturating_sub(max);
    while !s.is_char_boundary(a) {
        a -= 1;
    }
    let mut b = (at + len + max).min(s.len());
    while !s.is_char_boundary(b) {
        b += 1;
    }
    a..b
}

fn ctx_str(s: &str, at: usize, len: usize) -> String {
    shown(s, around(s, at, len, CTX), (false, false))
}

/// A part of `s` on one line. `more`: the text goes on before and behind `s`.
fn shown(s: &str, part: Range<usize>, more: (bool, bool)) -> String {
    let mut o = String::new();
    if part.start > 0 || more.0 {
        o.push('…');
    }
    o.push_str(&s[part.clone()].replace(['\r', '\n', '\t'], " "));
    if part.end < s.len() || more.1 {
        o.push('…');
    }
    o
}

/// [`ctx_str`] with the names masked: before the text is cut, or a part of one at
/// either end is not found any more.
fn masked_ctx(s: &str, at: usize, len: usize, mask: &dyn Fn(&str) -> String) -> String {
    let wide = around(s, at, len, WIDE_CTX);
    let (before, behind) = (wide.start > 0, wide.end < s.len());
    let (at, s) = (at - wide.start, &s[wide]);
    let text = mask(s);
    let hit = &s[at..at + len];
    // the same hit in the masked text: as many before it, when none is gone
    let all: Vec<usize> = text.match_indices(hit).map(|(i, _)| i).collect();
    let (pos, len) = if text == s {
        (at, len)
    } else if all.len() == s.matches(hit).count() {
        (all[s[..at].matches(hit).count()], len)
    } else {
        // inside a name: about where that stood
        (edge(&text, mask(&s[..at]).len()), 0)
    };
    let mut part = around(&text, pos, len, CTX);
    // what was cut off here may be half a name
    if before {
        part.start = part.start.max(edge(&text, EDGE)).min(pos);
    }
    if behind {
        let last = edge(&text, text.len().saturating_sub(EDGE));
        part.end = part.end.min(last).max(pos + len);
    }
    // a placeholder stays whole or goes
    let around = |at: usize| {
        let open = text[..at].rfind('<')?;
        let end = open + crate::secrets::masked_len(&text[open..])?;
        (end > at).then_some((open, end))
    };
    if let Some((_, end)) = around(part.start) {
        part.start = end;
    }
    if let Some((open, _)) = around(part.end) {
        part.end = open;
    }
    part.end = part.end.max(part.start);
    shown(&text, part, (before, behind))
}

/// The next start of a character.
fn edge(s: &str, mut at: usize) -> usize {
    at = at.min(s.len());
    while !s.is_char_boundary(at) {
        at += 1;
    }
    at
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

/// Characters on each side of a raw hit that are searched for secrets.
const CLEAN_CTX: usize = 4096;
/// The same where the text goes on behind [`CLEAN_CTX`]: a longer value may have
/// begun there, and one with blanks is told only from its name on.
const LONG_CTX: usize = 64 * 1024;

/// Text around a raw hit without secrets; `None` when the hit is inside one.
/// Read from a wider part than shown: cut at the edge, the rest of a secret
/// has no name in front of it any more. When even [`LONG_CTX`] cuts the text,
/// the shown part may be the rest of a secret: the hit alone is shown then. So
/// it is next to a run without a blank that is longer than the first look and
/// whose end was not masked: it may be a token without a name.
fn clean_context(
    d: &[u8],
    at: usize,
    len: usize,
    utf16: bool,
    mask: &dyn Fn(&str) -> String,
) -> Option<String> {
    let hit = raw_context(d, at, len, utf16, 0).0;
    let (mut wide, mut pos, mut cut) = raw_context(d, at, len, utf16, CLEAN_CTX);
    let long = cut.0 || cut.1;
    if long {
        (wide, pos, cut) = raw_context(d, at, len, utf16, LONG_CTX);
    }
    if cut.0 || cut.1 || is_key_line(&wide) {
        return Some(mask(&hit));
    }
    let (clean, hits) = crate::secrets::mask_text(&wide);
    let shown = around(&wide, pos, hit.len(), CTX);
    let open = |i: usize| {
        let run = run_at(&wide, i);
        let tail: Vec<char> = run.chars().rev().take(8).collect();
        run.len() > CLEAN_CTX - CTX && clean.contains(&tail.iter().rev().collect::<String>())
    };
    if long && (open(shown.start) || open(shown.end)) {
        return Some(mask(&hit));
    }
    if hits.is_empty() {
        return Some(masked_ctx(&wide, pos, hit.len(), mask));
    }
    // the same hit in the clean text: as many before it, or as many behind it
    let before = wide[..pos].matches(&hit).count();
    let behind = wide[pos + hit.len()..].matches(&hit).count();
    let all: Vec<usize> = clean.match_indices(&hit).map(|(i, _)| i).collect();
    let pos = if all.len() == before + 1 + behind {
        all[before]
    } else {
        // some are gone: this one stays only when its surroundings do, a few
        // characters that tell it from another one
        let near = around(&wide, pos, hit.len(), 8);
        clean
            .find(&wide[near.clone()])
            .map(|i| i + pos - near.start)?
    };
    Some(masked_ctx(&clean, pos, hit.len(), mask))
}

/// The run of characters without a blank around a position.
fn run_at(text: &str, at: usize) -> &str {
    let blank = |c: char| c.is_whitespace();
    let start = text[..at].trim_end_matches(|c| !blank(c)).len();
    let end = text[at..].find(blank).map_or(text.len(), |i| at + i);
    &text[start..end]
}

/// A line of nothing but base64, 32 characters or more: it may be one of a
/// private key. The line break before it ends the searched part, so there is no
/// name and no BEGIN to tell it by.
fn is_key_line(line: &str) -> bool {
    let line = line.trim();
    let body = line.trim_end_matches('=');
    let digit = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    line.len() >= 32 && line.len() - body.len() <= 2 && body.bytes().all(digit)
}

/// Printable text around a raw hit, at most `max` characters on each side,
/// where the hit starts in it, and whether the text goes on before and behind.
fn raw_context(
    d: &[u8],
    at: usize,
    len: usize,
    utf16: bool,
    max: usize,
) -> (String, usize, (bool, bool)) {
    if utf16 {
        let unit = |i: usize| -> Option<u16> {
            let b = d.get(i..i + 2)?;
            let u = u16::from_le_bytes([b[0], b[1]]);
            // ASCII and Latin letters only: misaligned bytes look like CJK
            ((0x20..0x7f).contains(&u) || (0xA0..0x180).contains(&u)).then_some(u)
        };
        let mut a = at;
        let mut n = 0;
        while a >= 2 && n < max && unit(a - 2).is_some() {
            a -= 2;
            n += 1;
        }
        let mut b = at + len;
        let mut n = 0;
        while n < max && unit(b).is_some() {
            b += 2;
            n += 1;
        }
        let cut = (a >= 2 && unit(a - 2).is_some(), unit(b).is_some());
        let units: Vec<u16> = d[a..b.min(d.len())]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let text = String::from_utf16_lossy(&units);
        // every unit before the hit is one character
        let pos = text.char_indices().nth((at - a) / 2);
        let pos = pos.map_or(0, |(i, _)| i);
        (text, pos, cut)
    } else {
        let mut a = at;
        while a > 0 && at - a < max && printable(d[a - 1]) {
            a -= 1;
        }
        let mut b = at + len;
        while b < d.len() && b - at - len < max && printable(d[b]) {
            b += 1;
        }
        let cut = (
            a > 0 && printable(d[a - 1]),
            d.get(b).is_some_and(|b| printable(*b)),
        );
        (String::from_utf8_lossy(&d[a..b]).to_string(), at - a, cut)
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
    let mask = |s: &str| a.masker.mask(s);
    // the text around a hit as it is shown
    let around = |s: &str, at: usize, len: usize| match masked {
        true => masked_ctx(s, at, len, &mask),
        false => ctx_str(s, at, len),
    };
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
            for (line, clean, original) in rows {
                let text = match original {
                    Some(o) if !masked => o,
                    _ => clean,
                };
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
                            context: around(text, p, l),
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
            let mut text = crate::text::decode(&data);
            // With Mask on the text without its secrets is searched: a secret
            // is no hit, and no part of one stands next to a hit. Only files
            // with a hit at all are worth the scan.
            if masked && text.lines().any(|l| find_line(l, &ns).is_some()) {
                text = a.clean_file_text(id, text);
            }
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
                            context: around(line, p, l),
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
                    let (start, len) = (m.start(), m.end() - m.start());
                    let ctx = if !masked {
                        raw_context(&data, start, len, p.utf16, CTX).0
                    } else if count >= MAX_PER_FILE || res.hits.len() >= MAX_HITS {
                        String::new() // only counted
                    } else if decoded.is_some() {
                        // the decoded record holds the text only inside a
                        // secret, or cut: the raw bytes next to it have no
                        // name to tell a secret by
                        mask(&raw_context(&data, start, len, p.utf16, 0).0)
                    } else {
                        match clean_context(&data, start, len, p.utf16, &mask) {
                            Some(c) => c,
                            None => continue, // inside a secret
                        }
                    };
                    push(
                        &mut res,
                        &mut count,
                        Hit {
                            id,
                            path: path.clone(),
                            line: 0,
                            how: if p.utf16 { "raw utf-16" } else { "raw ascii" },
                            offset: Some(m.start() as u64),
                            context: ctx.replace(['\r', '\n', '\t'], " "),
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

    /// Long names make the text around a hit so much shorter that the ends of what
    /// was looked at come near to it.
    #[test]
    fn no_part_of_a_long_name_is_shown_next_to_a_hit() {
        let name = "w".repeat(60);
        let mask = |s: &str| s.replace(&name, "<user-1>");
        let names = format!("{name} ").repeat(20);
        for n in 0..70 {
            let fill = "x".repeat(n);
            let text = format!("{names}{fill} needle {fill} {names}");
            let shown = masked_ctx(&text, text.find("needle").unwrap(), 6, &mask);
            assert!(shown.contains("needle") && !shown.contains('w'), "{shown}");
        }
    }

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
                    raw_context(&d, m.start(), m.end() - m.start(), p.utf16, CTX).0,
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

    /// Raw strings of a binary file: what stands next to a hit loses its
    /// secrets, also when their name is further away than the shown part.
    #[test]
    fn raw_context_without_secrets() {
        let v = "Zk7vQ2pLm".repeat(20);
        let text = format!("run tool {}={v} tool end tool", "password");
        let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for (d, utf16) in [(text.as_bytes(), false), (&wide[..], true)] {
            let unit = if utf16 { 2 } else { 1 };
            let at = |i: usize| clean_context(d, i * unit, 4 * unit, utf16, &str::to_string);
            let hits: Vec<usize> = text.match_indices("tool").map(|(i, _)| i).collect();
            assert_eq!(hits.len(), 3);
            for i in hits {
                let c = at(i).unwrap();
                assert!(c.contains("tool") && !c.contains("Zk7"), "{c}");
            }
            // the value itself is no hit
            assert_eq!(at(text.find("Zk7").unwrap()), None);
        }
    }

    /// A value that began before the searched part has no name in it: the hit
    /// next to its end, or in it, shows the search term alone (#13).
    #[test]
    fn raw_context_at_the_end_of_a_very_long_value() {
        let v = "Zk7vQ2pLm".repeat(8_000);
        let blanks = "Zk7vQ2 pLm".repeat(8_000);
        let fill = "word ".repeat(1_000);
        let name = "password";
        let show = |text: &str, term: &str, utf16: bool| {
            let unit = if utf16 { 2 } else { 1 };
            let d: Vec<u8> = match utf16 {
                true => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                false => text.bytes().collect(),
            };
            let at = text.find(term).unwrap();
            clean_context(&d, at * unit, term.len() * unit, utf16, &str::to_string)
        };
        for utf16 in [false, true] {
            for text in [
                format!("{name}={v} tool"),
                format!("{name}={v} a b c tool end"),
                format!("{fill}{name}={v} tool {fill}"),
                // the beginning of one that goes on behind the searched part
                format!("tool eyJ{v}.eyJ{v}.{v}"),
                // the hit inside of it
                format!("{name}={v}tool{v}"),
                // blanks in it: its last word is no sign of where it ends
                format!("{name}=\"{blanks}\" tool end"),
                format!("tool {name}=\"{blanks}\""),
            ] {
                let c = show(&text, "tool", utf16);
                assert_eq!(c.as_deref(), Some("tool"), "{:.20}", text);
            }
            // longer than the first look, but whole in the second: masked
            for text in [
                format!("{name}={} tool end", &v[..9_000]),
                format!("{name}=\"{}\" tool end", &blanks[..9_000]),
                format!("{name}='{}' a b tool end", &blanks[..60_000]),
            ] {
                let c = show(&text, "tool", utf16).unwrap();
                assert!(
                    c.contains("<redacted:password>") && c.ends_with("tool end"),
                    "{c}"
                );
                assert!(!c.contains("pLm"), "{c}");
            }
            // no name to mask it by: the end of the run is not shown
            for text in [
                format!("\u{1}{} tool end", &v[..9_000]),
                format!("\u{1}tool {}\u{1}", &v[..9_000]),
                format!("word {} a b tool end", &v[..5_000]),
                // the value ends at a sign inside of the run
                format!("Bearer {}#{} tool end", &v[..900], &v[..3_500]),
            ] {
                let c = show(&text, "tool", utf16);
                assert_eq!(c.as_deref(), Some("tool"), "{:.20}", text);
            }
            // ordinary text up to the edge of the first look: as before
            for text in [
                format!("{fill}tool {fill}"),
                format!("\u{1}{}tool end", "x".repeat(300)),
            ] {
                let c = show(&text, "tool", utf16).unwrap();
                assert!(c.len() > 80 && !c.contains("Zk7"), "{c}");
            }
        }
    }

    /// The line breaks of a key end the searched part, so no BEGIN tells it: a
    /// hit in a line of nothing but base64 shows the search term alone.
    #[test]
    fn raw_context_in_a_line_of_a_key() {
        let line = "MIIEvQIBADANBgkqhkiG9w0BAQEFtoolSCBKcwggSjAgEAAoIBAQC7Zk7Lm2pQ";
        let show = |text: &str, utf16: bool| {
            let unit = if utf16 { 2 } else { 1 };
            let d: Vec<u8> = match utf16 {
                true => text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
                false => text.bytes().collect(),
            };
            let at = text.find("tool").unwrap();
            clean_context(&d, at * unit, 4 * unit, utf16, &str::to_string)
        };
        for utf16 in [false, true] {
            for text in [
                format!("-----BEGIN KEY-----\r\n{line}\r\n{line}\r\n"),
                format!("\n{line}==\n"),
                format!("\n  {line} \n"),
                format!("\0{}\0", &line[..32]),
                format!("\n{}\n", &line[20..52]),
            ] {
                assert_eq!(show(&text, utf16).as_deref(), Some("tool"), "{text}");
            }
            // shorter, or with something else on the line
            for text in [
                format!("\n{}\n", &line[20..51]),
                format!("\nrun {line}\n"),
                format!("\n{line}.dll\n"),
                "\nC:\\Program Files\\Some Folder\\tool\\bin\\x64\n".to_string(),
            ] {
                let c = show(&text, utf16).unwrap();
                assert_eq!(c, text.trim_matches('\n'), "{text}");
            }
        }
    }
}
