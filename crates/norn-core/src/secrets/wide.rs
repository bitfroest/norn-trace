//! UTF-16 text inside an ANSI log (`>>` in Windows PowerShell): read as ANSI,
//! `pass` is `p\0a\0s\0s\0`. A character outside Latin-1 is a pair without a NUL
//! there and belongs to the text around it: a value goes on behind it.

use std::borrow::Cow;
use std::sync::OnceLock;

/// Fewer Latin characters are no text that is worth a scan.
const MIN_LATIN: usize = 8;

/// So many characters in a row that are not Latin belong to the text around them.
const FOREIGN: usize = 64;

/// The same before there are [`MIN_LATIN`] others: binary data holds a NUL here and
/// there, and every one of them is tried.
const FOREIGN_FIRST: usize = 8;

/// So many characters in a row whose lower half is zero are no text of any script.
const SHIFTED: usize = 3;

/// The bytes 80 to FF as characters of Windows-1252; each has one of its own.
fn high_half() -> &'static [char] {
    static HIGH: OnceLock<Vec<char>> = OnceLock::new();
    HIGH.get_or_init(|| {
        let bytes: Vec<u8> = (0x80..=0xFF).collect();
        let (text, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(&bytes);
        text.chars().collect()
    })
}

fn byte_of(c: char) -> Option<u8> {
    match c as u32 {
        n @ (0..=0x7F | 0xA0..=0xFF) => Some(n as u8),
        _ => {
            let at = high_half()[..0x20].iter().position(|h| *h == c)?;
            Some(0x80 + at as u8)
        }
    }
}

fn char_of(b: u8) -> char {
    match b.checked_sub(0x80) {
        Some(n) => high_half()[usize::from(n)],
        None => char::from(b),
    }
}

/// Length of the UTF-16 text at the start of `s`, 0 for none.
fn run_len(s: &str) -> usize {
    let text = |b: u8| matches!(b, b'\t' | b'\r' | b'\n' | 0x20..=0x7E);
    let mut chars = s.char_indices();
    let mut next = || {
        let (low, high) = (chars.next()?, chars.next()?);
        let end = high.0 + high.1.len_utf8();
        Some((byte_of(low.1)?, byte_of(high.1)?, end))
    };
    let (mut end, mut latin, mut foreign, mut shifted) = (0, 0, 0, 0);
    // the first half of a surrogate pair stands before this one
    let mut half = false;
    while let Some((low, high, to)) = next() {
        if half != matches!(high, 0xDC..=0xDF) {
            break;
        }
        half = matches!(high, 0xD8..=0xDB);
        if high == 0 && matches!(low, 0x09..=0x7E | 0xA0..=0xFF) {
            (end, latin, foreign) = (to, latin + 1, 0);
            continue;
        }
        // a control character is the second half of another one where the text is
        // big endian: that is read from its second byte on
        if high == 0 && low == 0 {
            break;
        }
        let most = if latin < MIN_LATIN {
            FOREIGN_FIRST
        } else {
            FOREIGN
        };
        // two letters of 8-bit text as well, which ends with its line at the latest
        let ascii = text(low) && text(high);
        if latin == 0 || foreign == most || (ascii && matches!(high, b'\r' | b'\n')) {
            break;
        }
        // letters with their bytes swapped: a text that begins at an odd place is
        // one of its own
        shifted = if low == 0 && text(high) {
            shifted + 1
        } else {
            0
        };
        if shifted == SHIFTED {
            break;
        }
        foreign += 1;
        // nothing behind it: the file ends within the value
        if to == s.len() && !half && !ascii {
            end = to;
        }
    }
    if latin < MIN_LATIN {
        0
    } else {
        end
    }
}

/// Mask every run of UTF-16 text in `s` by itself. `mask`: the new text, None when
/// there is nothing to replace; everything else stays as it is.
pub(super) fn mask_wide<'a>(
    s: &'a str,
    mut mask: impl FnMut(&str) -> Option<String>,
) -> Cow<'a, str> {
    let mut out = String::new();
    let (mut copied, mut pos) = (0, 0);
    while let Some(nul) = s[pos..].find('\0').map(|n| pos + n) {
        let start = s[pos..nul].char_indices().next_back();
        let start = start.map_or(nul, |(n, _)| pos + n);
        let end = start + run_len(&s[start..]);
        if end == start {
            pos = nul + 1;
            continue;
        }
        pos = end;
        let mut bytes = s[start..end].chars().filter_map(byte_of);
        let unit = || Some(u16::from_le_bytes([bytes.next()?, bytes.next()?]));
        let units: Vec<u16> = std::iter::from_fn(unit).collect();
        if let Some(new) = mask(&String::from_utf16_lossy(&units)) {
            out.push_str(&s[copied..start]);
            let from = out.len();
            let bytes = new.encode_utf16().flat_map(u16::to_le_bytes);
            out.extend(bytes.map(char_of));
            // half of a character may look like the end of a line: the lines behind
            // keep their numbers
            let lines = |s: &str| s.bytes().filter(|b| *b == b'\n').count();
            let gone = lines(&s[start..end]).saturating_sub(lines(&out[from..]));
            out.push_str(&"\n\0".repeat(gone));
            copied = end;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(s);
    }
    out.push_str(&s[copied..]);
    Cow::Owned(out)
}
