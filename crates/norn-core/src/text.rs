//! Byte → text decoding for Windows log files (UTF-8, UTF-16 LE/BE, ANSI).

/// Decode bytes of a text file. Handles BOMs, BOM-less UTF-16 LE and BE (as
/// written by many Windows tools) and falls back to Windows-1252 for invalid
/// UTF-8. Text appended in another encoding (`>>` in Windows PowerShell writes
/// UTF-16 into any file) is read in its own.
pub fn decode(bytes: &[u8]) -> String {
    decode_counted(bytes).0
}

/// [`decode`], and the number of bytes that are no text in the encoding of
/// their part of the file.
pub fn decode_counted(bytes: &[u8]) -> (String, usize) {
    let mut out = Decoded::default();
    if let Some(rest) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        out.eight_bit(rest, true);
    } else if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        out.utf16(rest, true);
    } else if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        out.utf16(rest, false);
    } else if looks_utf16(bytes, true) {
        out.utf16(bytes, true);
    } else if looks_utf16(bytes, false) {
        out.utf16(bytes, false);
    } else {
        out.eight_bit(bytes, false);
    }
    (out.text, out.lost)
}

/// Text in another encoding is told by a run of at least this many characters.
const RUN: usize = 8;

#[derive(Default)]
struct Decoded {
    text: String,
    /// Bytes that could not be decoded.
    lost: usize,
}

impl Decoded {
    /// A text that begins in UTF-8 or ANSI. `utf8`: it has the mark of UTF-8.
    fn eight_bit(&mut self, bytes: &[u8], utf8: bool) {
        let mut from = 0;
        while let Some(run) = wide_run(&bytes[from..]) {
            self.narrow(&bytes[from..from + run.start], utf8);
            self.wide(&bytes[from + run.text..from + run.end], run.le);
            from += run.end;
        }
        self.narrow(&bytes[from..], utf8);
    }

    /// A text that begins in UTF-16.
    fn utf16(&mut self, bytes: &[u8], le: bool) {
        let mut from = 0;
        while let Some((start, end)) = narrow_run(&bytes[from..], le) {
            self.wide(&bytes[from..from + start], le);
            let part = &bytes[from + start..from + end];
            self.narrow(
                part.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(part),
                false,
            );
            from += end;
        }
        self.wide(&bytes[from..], le);
    }

    fn narrow(&mut self, bytes: &[u8], utf8: bool) {
        match std::str::from_utf8(bytes) {
            Ok(s) => self.text.push_str(s),
            Err(_) if utf8 => {
                for part in bytes.utf8_chunks() {
                    self.text.push_str(part.valid());
                    if !part.invalid().is_empty() {
                        self.text.push(char::REPLACEMENT_CHARACTER);
                        self.lost += part.invalid().len();
                    }
                }
            }
            Err(_) => {
                let (s, _) = encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes);
                self.text.push_str(&s);
            }
        }
    }

    /// UTF-16; the half of a character at the end was cut off and does not count.
    fn wide(&mut self, bytes: &[u8], le: bool) {
        let units = bytes.chunks_exact(2).map(|c| unit(c, le));
        for c in char::decode_utf16(units) {
            self.text.push(c.unwrap_or_else(|_| {
                self.lost += 2;
                char::REPLACEMENT_CHARACTER
            }));
        }
    }
}

fn unit(pair: &[u8], le: bool) -> u16 {
    let pair = [pair[0], pair[1]];
    if le {
        u16::from_le_bytes(pair)
    } else {
        u16::from_be_bytes(pair)
    }
}

/// A character of a log line in ASCII.
fn printable(b: u8) -> bool {
    matches!(b, b'\t' | b'\r' | b'\n' | 0x20..=0x7E)
}

/// Start and end of the first run of 8-bit text in UTF-16. Two printable bytes
/// may be one character there as well, see [`foreign`].
fn narrow_run(bytes: &[u8], le: bool) -> Option<(usize, usize)> {
    let mut at = 0;
    while at + RUN <= bytes.len() {
        let pairs = || bytes[at..].chunks_exact(2);
        let len = pairs()
            .take_while(|p| p.iter().all(|b| printable(*b)))
            .count();
        let run = &bytes[at..at + len * 2];
        // an odd number of signs: the LF stands behind the last pair
        let odd = bytes.get(at..=at + len * 2);
        let row = row_of_signs(run) || odd.is_some_and(row_of_signs);
        if len * 2 >= RUN && (foreign(run, le) || row) {
            return Some((at, at + narrow_end(&bytes[at..], le)));
        }
        at += (len + 1) * 2;
    }
    None
}

/// A row of one sign (`-----`) that ends with a line break in 8-bit text. Of its
/// different bytes there are too few for [`foreign`], but UTF-16 has no CR
/// right before a LF.
fn row_of_signs(run: &[u8]) -> bool {
    let mut other = run.iter().filter(|b| !matches!(b, b'\r' | b'\n'));
    let Some(sign) = other.next().filter(|b| b"-=*_#~+.".contains(b)) else {
        return false;
    };
    other.all(|b| b == sign) && run.windows(2).any(|w| w == b"\r\n")
}

/// Does the file begin with a line of 8-bit text? A longer part in UTF-16 behind
/// it must not decide how that line is read.
fn begins_narrow(bytes: &[u8], le: bool) -> bool {
    let near = &bytes[..bytes.len().min(512)];
    let head = &near[..narrow_end(near, le)];
    let ascii = head.iter().filter(|b| printable(**b)).count();
    head.len() >= RUN && (ascii * 4 >= head.len() * 3 && foreign(head, le) || is_utf8(head))
}

/// UTF-8 with several characters outside of ASCII and nothing that is no text:
/// the bytes of UTF-16 do not form that by chance.
fn is_utf8(bytes: &[u8]) -> bool {
    let valid = match std::str::from_utf8(bytes) {
        Ok(s) => s,
        // the last character is cut
        Err(e) if e.error_len().is_none() => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap_or_default()
        }
        Err(_) => return false,
    };
    let control = |c: char| c.is_control() && !matches!(c, '\t' | '\r' | '\n');
    valid.chars().filter(|c| !c.is_ascii()).count() >= 3 && !valid.chars().any(control)
}

/// Is this 8-bit text and not UTF-16 whose bytes all look like ASCII?
///
/// Read as UTF-16, 8-bit text has many different bytes on both sides of its
/// pairs. Text of one script, or a row of one sign, has a single high byte
/// (09 for Devanagari, 25 for box drawing, 20 for bullets). Chinese and
/// Japanese characters do vary on both sides, but their high byte is 4E and
/// above (30 for kana), while a line of a log has blanks, digits, capitals and
/// line breaks there.
fn foreign(bytes: &[u8], le: bool) -> bool {
    let pairs = || bytes.chunks_exact(2).map(|p| unit(p, le));
    let distinct = |side: fn(u16) -> u8| {
        let mut seen = [false; 256];
        pairs().for_each(|u| seen[usize::from(side(u))] = true);
        seen.iter().filter(|s| **s).count()
    };
    let n = bytes.len() / 2;
    if distinct(|u| (u >> 8) as u8) < (n / 2).clamp(3, 6) || distinct(|u| u as u8) < 3 {
        return false;
    }
    // the ellipsis stands in rows in Chinese text
    let other = pairs().filter(|u| !matches!(u >> 8, 0x30 | 0x4E..=0x7E) && *u != 0x2026);
    other.count() * 32 >= bytes.len()
}

/// Where 8-bit text goes over into UTF-16 again: at the first NUL, or one
/// byte before it when that is the first half of a character.
fn narrow_end(bytes: &[u8], le: bool) -> usize {
    match bytes.iter().position(|b| *b == 0) {
        Some(nul) => nul - usize::from(le && nul > 0),
        None => bytes.len(),
    }
}

/// A run of UTF-16 in 8-bit text.
struct Wide {
    /// Where the 8-bit text ends.
    start: usize,
    /// Start of the text, behind a byte order mark.
    text: usize,
    end: usize,
    le: bool,
}

fn wide_run(bytes: &[u8]) -> Option<Wide> {
    let mut at = 0;
    loop {
        // no NUL, no UTF-16: most files end here
        let nul = at + bytes[at..].iter().position(|b| *b == 0)?;
        let first = nul.saturating_sub(1).max(at);
        // `A\0B\0`; the byte before the first NUL may be the end of the 8-bit
        // text when the pairs are big endian (`\n\0A\0B`)
        let le = pairs_len(&bytes[first..], true);
        let be = pairs_len(&bytes[nul..], false);
        let marked = |mark: [u8; 2], i: usize| bytes[..i].ends_with(&mark);
        // UTF-16 seldom begins with a line feed of its own
        let behind_line = first < nul && bytes[first] == b'\n';
        let ends = nul + be * 2 == bytes.len();
        let big = marked([0xFE, 0xFF], nul) || le < RUN || behind_line || ends;
        // with a frame both orders can fit: the right one begins with the line
        let rows = [(nul, true), (first, false)]
            .map(|(at, le)| line_row(bytes, at, le).map(|(at, n)| (at, n, le)));
        let begins = |at: usize| at == 0 || matches!(bytes[at - 1], b'\n' | 0xFE | 0xFF);
        let row = rows.iter().flatten().find(|r| begins(r.0));
        let found = if let Some(row) = row.or(rows.iter().flatten().next()) {
            Some(*row)
        } else if be >= RUN && big {
            Some((nul, be, false))
        } else if le >= RUN {
            Some((first, le, true))
        } else {
            None
        };
        // else a line break tells it: a line without Latin characters, or a short one
        let line = || {
            let of = |at: usize, le: bool| {
                let start = bytes[at..].starts_with(line_break(le));
                let text = start.then(|| line_start(bytes, at, le)).flatten()?;
                Some((text, (at - text) / 2 + 2, le))
            };
            of(first, true).or_else(|| of(nul, false))
        };
        if let Some((text, units, le)) = found.or_else(line) {
            // what stands before the first Latin character of the line
            let text =
                line_start(bytes, text, le).map_or((text, units), |t| (t, units + (text - t) / 2));
            let (text, units) = text;
            let mark = if le { [0xFF, 0xFE] } else { [0xFE, 0xFF] };
            let start = text - if marked(mark, text) { 2 } else { 0 };
            let end = wide_end(bytes, text + units * 2, le);
            return Some(Wide {
                start,
                text,
                end,
                le,
            });
        }
        at = nul + 1;
    }
}

/// Start and length of a row of `─` at `at`, with the corners of a frame and the
/// Latin characters behind it. U+2500 has its NUL on the other side than Latin
/// characters: read with the wrong byte order the row is one of `%`, but what
/// follows it is no text then.
fn line_row(bytes: &[u8], at: usize, le: bool) -> Option<(usize, usize)> {
    let corner = |i: usize| {
        bytes
            .get(i..i + 2)
            .is_some_and(|p| unit(p, le) >> 8 == 0x25)
    };
    let pairs = bytes[at..].chunks_exact(2);
    let row = pairs.take_while(|p| unit(p, le) == 0x2500).count();
    let mut end = at + row * 2;
    end += if corner(end) { 2 } else { 0 };
    let behind = pairs_len(&bytes[end..], le);
    if row < RUN || behind == 0 {
        return None;
    }
    let before = |i: &usize| corner(*i) && (*i == 0 || bytes[i - 1] == b'\n');
    let start = at.checked_sub(2).filter(before).unwrap_or(at);
    Some((start, (end - start) / 2 + behind))
}

/// A row of one sign (bullets, an ellipsis) or of box drawing in UTF-16 whose
/// bytes are all ASCII. No line of a log has a `%` or the same two characters
/// over and over; next to UTF-16 the row belongs to it.
fn wide_row(bytes: &[u8], le: bool) -> bool {
    let units = || bytes.chunks_exact(2).map(|p| unit(p, le));
    let n = bytes.len() / 2;
    let one = |u: u16| matches!(u, 0x2010..=0x2027 | 0x2030..=0x27BF) && units().all(|v| v == u);
    n >= RUN / 2 && units().all(|u| u >> 8 == 0x25) || n >= RUN && units().next().is_some_and(one)
}

/// CR and LF in UTF-16.
fn line_break(le: bool) -> &'static [u8] {
    if le {
        b"\r\0\n\0"
    } else {
        b"\0\r\0\n"
    }
}

/// Start of the UTF-16 text that goes on at `at`: behind the last line of the
/// 8-bit text (and a byte order mark), when all of it up to `at` can be UTF-16.
/// None when nothing stands between them.
fn line_start(bytes: &[u8], at: usize, le: bool) -> Option<usize> {
    let mark: &[u8] = if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] };
    // a LF may be half of a character as well: the longest text counts
    let breaks = (0..at).rev().take(LINE).filter(|i| bytes[*i] == b'\n');
    let starts = breaks
        .take(8)
        .map(|i| i + 1)
        .chain((at <= LINE).then_some(0));
    starts
        .filter(|p| p + 2 <= at && (at - p) % 2 == 0)
        .map(|p| p + if bytes[p..at].starts_with(mark) { 2 } else { 0 })
        .filter(|p| *p < at && can_be_wide(&bytes[*p..at], le))
        .last()
}

/// Longest line in bytes that is looked at as a whole.
const LINE: usize = 4096;

/// End of the UTF-16 text whose Latin part goes up to `end`: further lines, and
/// a last one without a line break, count when they can be UTF-16.
fn wide_end(bytes: &[u8], mut end: usize, le: bool) -> usize {
    loop {
        end += wide_len(&bytes[end..], 0, le) * 2;
        let rest = &bytes[end..];
        let near = &rest[..rest.len().min(LINE)];
        let to_break = near
            .chunks_exact(2)
            .zip(near.chunks_exact(2).skip(1))
            .position(|(a, b)| [a, b].concat() == line_break(le))
            .map(|n| n * 2);
        match to_break {
            Some(n) if n > 0 && can_be_wide(&rest[..n], le) => end += n + 4,
            None if rest.len() > 1 && rest.len() <= LINE => {
                let whole = rest.len() - rest.len() % 2;
                let last = can_be_wide(&rest[..whole], le);
                return end + if last { whole } else { 0 };
            }
            _ => return end,
        }
    }
}

/// Can this part of a line be UTF-16? Only letters and signs of living scripts,
/// and it is no 8-bit text: neither UTF-8 nor, as ANSI, half of it small letters
/// and blanks. Two bytes of line breaks are an empty line of the 8-bit text
/// before it, not the letter they would be in UTF-16 (U+0A0A, U+0D0A).
fn can_be_wide(bytes: &[u8], le: bool) -> bool {
    let line_end = |b: &u8| matches!(b, b'\r' | b'\n');
    if bytes.chunks_exact(2).any(|p| p.iter().all(line_end)) {
        return false;
    }
    let small = bytes.iter().filter(|b| matches!(b, b'a'..=b'z' | b' '));
    // a control character is no text in 8 bits (a dash in UTF-16 is 13 20)
    let control = |b: &u8| b.is_ascii_control() && *b != b'\t';
    let narrow = !wide_row(bytes, le)
        && !bytes.iter().any(control)
        && (std::str::from_utf8(bytes).is_ok() || small.count() * 2 >= bytes.len());
    let letters = |c: char| {
        matches!(c, '\t' | ' '..='~' | '\u{A0}'..='\u{6FF}' | '\u{900}'..='\u{E7F}'
            | '\u{1E00}'..='\u{27BF}' | '\u{3000}'..='\u{30FF}' | '\u{4E00}'..='\u{9FFF}'
            | '\u{AC00}'..='\u{D7A3}' | '\u{FF00}'..='\u{FFEF}' | '\u{1F000}'..='\u{1FAFF}')
    };
    let units = bytes.chunks_exact(2).map(|p| unit(p, le));
    !narrow && char::decode_utf16(units).all(|c| c.is_ok_and(letters))
}

/// Number of Latin characters in UTF-16 at the start of `bytes`: pairs of one
/// printable byte and one NUL.
fn pairs_len(bytes: &[u8], le: bool) -> usize {
    let latin = |p: &[u8]| {
        let u = unit(p, le);
        u8::try_from(u).is_ok_and(|b| printable(b) || b >= 0xA0)
    };
    bytes.chunks_exact(2).take_while(|p| latin(p)).count()
}

/// Length in characters of the UTF-16 text that begins with `units` Latin ones.
/// A single other character (a dash, a typographic quote) does not end it when
/// Latin ones follow.
fn wide_len(bytes: &[u8], units: usize, le: bool) -> usize {
    let mut len = units;
    loop {
        let rest = &bytes[len * 2..];
        let other = (1..=4).find_map(|n| {
            let more = pairs_len(rest.get(n * 2..)?, le);
            (more >= 2).then_some(n + more)
        });
        match other {
            Some(n) => len += n,
            None => return len,
        }
    }
}

/// UTF-16 without a byte order mark: mostly Latin text has its NULs on one
/// side of each pair (the second byte for little endian, the first for big
/// endian) and next to none on the other.
fn looks_utf16(bytes: &[u8], le: bool) -> bool {
    let n = bytes.len().min(512);
    if n < 8 || begins_narrow(bytes, le) {
        return false;
    }
    let sample = &bytes[..n - (n % 2)];
    let zeros = |skip: usize| {
        sample
            .iter()
            .skip(skip)
            .step_by(2)
            .filter(|b| **b == 0)
            .count()
    };
    let (high, low) = if le {
        (zeros(1), zeros(0))
    } else {
        (zeros(0), zeros(1))
    };
    let pairs = sample.len() / 2;
    high * 10 >= pairs * 6 && low * 10 <= pairs
}

/// The first `max` bytes of `s`, cut at a char boundary.
pub fn head(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Decode a file name from an archive: UTF-8 if valid, otherwise CP437
/// (the ZIP default), ignoring the possibly inconsistent UTF-8 flag.
pub fn decode_name(raw: &[u8]) -> String {
    if let Ok(s) = std::str::from_utf8(raw) {
        return s.to_string();
    }
    raw.iter().map(|b| cp437(*b)).collect()
}

fn cp437(b: u8) -> char {
    const HIGH: [char; 128] = [
        'Ç', 'ü', 'é', 'â', 'ä', 'à', 'å', 'ç', 'ê', 'ë', 'è', 'ï', 'î', 'ì', 'Ä', 'Å', 'É', 'æ',
        'Æ', 'ô', 'ö', 'ò', 'û', 'ù', 'ÿ', 'Ö', 'Ü', '¢', '£', '¥', '₧', 'ƒ', 'á', 'í', 'ó', 'ú',
        'ñ', 'Ñ', 'ª', 'º', '¿', '⌐', '¬', '½', '¼', '¡', '«', '»', '░', '▒', '▓', '│', '┤', '╡',
        '╢', '╖', '╕', '╣', '║', '╗', '╝', '╜', '╛', '┐', '└', '┴', '┬', '├', '─', '┼', '╞', '╟',
        '╚', '╔', '╩', '╦', '╠', '═', '╬', '╧', '╨', '╤', '╥', '╙', '╘', '╒', '╓', '╫', '╪', '┘',
        '┌', '█', '▄', '▌', '▐', '▀', 'α', 'ß', 'Γ', 'π', 'Σ', 'σ', 'µ', 'τ', 'Φ', 'Θ', 'Ω', 'δ',
        '∞', 'φ', 'ε', '∩', '≡', '±', '≥', '≤', '⌠', '⌡', '÷', '≈', '°', '∙', '·', '√', 'ⁿ', '²',
        '■', '\u{a0}',
    ];
    if b < 0x80 {
        b as char
    } else {
        HIGH[(b - 0x80) as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_bom_and_bomless() {
        let s = "Hallo Wörld";
        let mut le: Vec<u8> = vec![0xFF, 0xFE];
        for u in s.encode_utf16() {
            le.extend_from_slice(&u.to_le_bytes());
        }
        assert_eq!(decode(&le), s);
        let bomless: Vec<u8> = le[2..].to_vec();
        assert_eq!(decode(&bomless), s);
    }

    /// Big endian without a byte order mark, as some tools write it and as a
    /// collector keeps it: the NULs sit on the even positions.
    #[test]
    fn utf16_big_endian_without_mark() {
        let s = "Hallo Wörld\r\nzweite Zeile";
        let be: Vec<u8> = s.encode_utf16().flat_map(|u| u.to_be_bytes()).collect();
        assert_eq!(decode(&be), s);
        // a cut last character must not cost the text
        let mut odd = be.clone();
        odd.push(0);
        assert_eq!(decode(&odd), s);
    }

    fn wide(s: &str, le: bool) -> Vec<u8> {
        let bytes = |u: u16| if le { u.to_le_bytes() } else { u.to_be_bytes() };
        s.encode_utf16().flat_map(bytes).collect()
    }

    /// Text appended in another encoding (#7): every line once, no NUL.
    #[test]
    fn text_appended_in_another_encoding() {
        let head = "2026-12-20 10:00:00 Start \u{2013} Prüfung\r\n2026-12-20 10:00:01 ok\r\n";
        let tail = "2026-12-20 10:00:02 Größe \u{2013} geprüft\r\n2026-12-20 10:00:03 Ende\r\n";
        let ansi: fn(&str) -> Vec<u8> = |s| encoding_rs::WINDOWS_1252.encode(s).0.into_owned();
        let utf8: fn(&str) -> Vec<u8> = |s| s.as_bytes().to_vec();
        let want = format!("{head}{tail}");
        for le in [true, false] {
            let mark: &[u8] = if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] };
            for n in [ansi, utf8] {
                for with_mark in [mark, &[]] {
                    let first = [with_mark, &wide(head, le), &n(tail)].concat();
                    assert_eq!(
                        decode_counted(&first),
                        (want.clone(), 0),
                        "UTF-16 first, {le}"
                    );
                    let last = [&n(head), with_mark, &wide(tail, le)].concat();
                    assert_eq!(
                        decode_counted(&last),
                        (want.clone(), 0),
                        "UTF-16 last, {le}"
                    );
                }
                // there and back again, with an odd number of bytes between
                let three = [mark, &wide(head, le), &n("one line!\r\n"), &wide(tail, le)].concat();
                assert_eq!(decode(&three), format!("{head}one line!\r\n{tail}"));
            }
            let marked = [&[0xEF, 0xBB, 0xBF], head.as_bytes(), &wide(tail, le)].concat();
            assert_eq!(decode(&marked), want);
        }
    }

    /// Characters whose two bytes both look like ASCII are no 8-bit text.
    #[test]
    fn chinese_and_japanese_text_stays() {
        let s = "\u{4E2D}\u{6587}\u{7528}\u{6237}\u{4E2D}\u{6587}\u{2026}\u{2026}\u{7528}\u{6237} \u{304B}\u{306A}\u{304B}\u{306A}\u{304B}\u{306A}\r\nok".repeat(20);
        for le in [true, false] {
            let mark: &[u8] = if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] };
            assert_eq!(
                decode_counted(&[mark, &wide(&s, le)].concat()),
                (s.clone(), 0)
            );
        }
    }

    /// A file that is UTF-16 throughout stays UTF-16, whatever it is written
    /// in: characters whose two bytes both look like ASCII (Devanagari, box
    /// drawing, bullets, arrows) are no 8-bit text. Every character of the
    /// BMP, in rows of 4, 8 and 40.
    #[test]
    fn utf16_throughout_is_read_as_utf16() {
        let tail =
            "\r\n2026-12-20 10:00:00 a line of an ordinary log, long enough to tell the file\r\n";
        let mut wrong = Vec::new();
        for c in (0..=0xFFFFu32).filter_map(char::from_u32) {
            let both = [c as u32 >> 8, c as u32 & 0xFF]
                .iter()
                .all(|b| printable(*b as u8));
            for n in [4, 8, 40] {
                let s = format!("Line: {}{tail}", c.to_string().repeat(n));
                for le in [true, false] {
                    let mark: &[u8] = if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] };
                    let bytes = wide(&s, le);
                    let marked = decode_counted(&[mark, &bytes].concat());
                    // without a mark only where main takes the file for UTF-16
                    let bare = both.then(|| decode_counted(&bytes));
                    if marked != (s.clone(), 0) || bare.is_some_and(|b| b != (s.clone(), 0)) {
                        wrong.push(c as u32);
                    }
                }
            }
        }
        wrong.dedup();
        assert!(
            wrong.is_empty(),
            "{} characters, first U+{:04X}, last U+{:04X}",
            wrong.len(),
            wrong[0],
            wrong[wrong.len() - 1]
        );
    }

    /// The same for lines as scripts write them.
    #[test]
    fn utf16_lines_of_one_script_or_sign_stay() {
        for s in [
            "Password: \u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\u{2022}\r\n2026-12-20 10:00:00 ok\r\n".to_string(),
            format!("{0}\r\n Title\r\n{0}\r\n2026-12-20 10:00:00 ok\r\n", "\u{2550}".repeat(60)),
            // Hindi words, Gujarati, Malayalam
            "\u{0938}\u{0902}\u{0926}\u{0947}\u{0936} \u{0935}\u{093F}\u{092B}\u{0932} \u{0930}\u{0939}\u{093E}\r\n2026-12-20 10:00:00 ok\r\n".repeat(8),
            "\u{0A97}\u{0AC1}\u{0A9C}\u{0AB0}\u{0ABE}\u{0AA4}\u{0AC0} \u{0D2E}\u{0D32}\u{0D2F}\u{0D3E}\u{0D33}\u{0D02}\r\nok\r\n".repeat(8),
            // signs of several blocks in a row
            "\u{2122}\u{2022}\u{2550}\u{2122}\u{2022}\u{2550}\u{2122}\u{2022}\u{2550} done\r\n2026-12-20 10:00:00 ok\r\n".to_string(),
        ] {
            for le in [true, false] {
                let mark: &[u8] = if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] };
                assert_eq!(
                    decode_counted(&[mark, &wide(&s, le)].concat()),
                    (s.clone(), 0),
                    "{le}"
                );
            }
        }
        // a banner at the very start, no mark
        let s = format!(
            "{}\r\n2026-12-20 10:00:00 Start of the script, with a line of text\r\n",
            "\u{2550}".repeat(12)
        );
        for le in [true, false] {
            assert_eq!(decode_counted(&wide(&s, le)), (s.clone(), 0), "{le}");
        }
    }

    /// What tells the place where the encoding changes (#7): lines without Latin
    /// characters, a part that begins with another character, short lines.
    #[test]
    fn seams_between_two_encodings() {
        let head = "2026-12-20 10:00:00 Start\r\n";
        let chinese = "\u{5B89}\u{88C5}\u{5931}\u{8D25}\u{4E0A}\u{4E0B}\u{6587}";
        let japanese = "\u{30A4}\u{30F3}\u{30B9}\u{30C8}\u{30FC}\u{30EB}\u{5931}\u{6557}\u{3002}";
        for le in [true, false] {
            let mark: &[u8] = if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] };
            for tail in [
                format!("{chinese}\r\n"),
                format!("{japanese}\r\n{chinese}\r\n2026-12-20 10:00:01 ok\r\n{japanese}"),
                // one to three other characters first
                "\u{2013} the next step\r\n".into(),
                "\u{2713}\u{2713} passed all of them\r\n".into(),
                "\u{201E}\u{4E2D}\u{201C} is a name\r\n".into(),
                // short lines
                "ok\r\n".into(),
                "ok\r\nno\r\n".into(),
            ] {
                for with_mark in [&[], mark] {
                    let bytes = [head.as_bytes(), with_mark, &wide(&tail, le)].concat();
                    let want = (format!("{head}{tail}"), 0);
                    assert_eq!(decode_counted(&bytes), want, "{le}, {with_mark:?}");
                }
            }
            // 8-bit text behind it is read again
            let there = [
                head.as_bytes(),
                &wide(&format!("{chinese}\r\n"), le),
                head.as_bytes(),
            ];
            assert_eq!(
                decode(&there.concat()),
                format!("{head}{chinese}\r\n{head}")
            );
            // a row of one sign appended to UTF-16
            for row in ["------------\r\n", "=========\r\n"] {
                let bytes = [mark, &wide(head, le), row.as_bytes()].concat();
                assert_eq!(decode_counted(&bytes), (format!("{head}{row}"), 0), "{le}");
            }
            // a first line in UTF-8 with few ASCII characters
            let first = "\u{41E}\u{448}\u{438}\u{431}\u{43A}\u{430} \u{444}\u{430}\u{439}\u{43B}\u{430}\r\n";
            let tail = "2026-12-20 10:00:02 a long line of text behind it\r\n".repeat(12);
            let bytes = [first.as_bytes(), &wide(&tail, le)].concat();
            assert_eq!(
                decode_counted(&bytes),
                (format!("{first}{tail}"), 0),
                "{le}"
            );
        }
    }

    /// UTF-16 throughout, in random words of many scripts and without a mark: no
    /// part of it is taken for 8-bit text.
    /// An empty line at the end of the 8-bit text is not the first letter of the
    /// UTF-16 text behind it (U+0A0A, U+0D0A or U+0A0D).
    #[test]
    fn an_empty_line_before_a_seam_stays() {
        let tails = [
            "2026-12-20 10:00:01 plain text\r\nnext line\r\n",
            "\u{5B89}\u{88C5}\u{5931}\u{8D25}\u{4E0A}\u{4E0B}\u{6587}\r\n",
        ];
        for head in [
            "10:00:00 Start\r\n\r\n",
            "10:00:00 Start\n\n",
            "10:00:00 Start\n\n\n",
        ] {
            for (tail, le) in tails.iter().flat_map(|t| [(t, true), (t, false)]) {
                let bytes = [head.as_bytes(), &wide(tail, le)].concat();
                let want = (format!("{head}{tail}"), 0);
                assert_eq!(decode_counted(&bytes), want, "{le}");
            }
        }
    }

    #[test]
    fn utf16_of_many_scripts_stays() {
        let scripts = [
            0x61..=0x7A,
            0xC0..=0xFF,
            0x391..=0x3C9,
            0x410..=0x44F,
            0x5D0..=0x5EA,
            0x621..=0x64A,
            0x905..=0x939,
            0xE01..=0xE2E,
            0x3041..=0x3096,
            0x30A1..=0x30FA,
            0x4E00..=0x9FA5,
            0xAC00..=0xD7A3u32,
        ];
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = |n: u32| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 20) as u32 % n
        };
        for i in 0..20_000 {
            let of = scripts[i % scripts.len()].clone();
            let mut s = "2026-12-20 10:00:00 the file is told by its start. ".repeat(6);
            for _ in 0..1 + next(4) {
                s += "\r\n";
                for _ in 0..1 + next(5) {
                    for _ in 0..1 + next(8) {
                        s.extend(char::from_u32(of.start() + next(of.end() - of.start() + 1)));
                    }
                    s += [" ", ": ", ", ", ""][next(4) as usize];
                }
            }
            for le in [true, false] {
                let bytes = wide(&s, le);
                assert_eq!(decode_counted(&bytes), (s.clone(), 0), "{i}, {le}");
            }
        }
    }

    /// 8-bit text next to NULs and UTF-16 is not taken for UTF-16.
    #[test]
    fn eight_bit_lines_stay_at_a_seam() {
        let ansi = |s: &str| encoding_rs::WINDOWS_1252.encode(s).0.into_owned();
        let tail = "2026-12-20 10:00:02 next\r\n";
        for le in [true, false] {
            for line in [
                "f\u{FC}r alle",
                "Gr\u{F6}\u{DF}e: ",
                "Done",
                "abcdef",
                "\u{A9} 2026 Contoso ",
            ] {
                // the last 8-bit line has no line break of its own
                let bytes = [ansi("Start\r\n"), ansi(line), wide(tail, le)].concat();
                assert_eq!(decode(&bytes), format!("Start\r\n{line}{tail}"), "{le}");
            }
        }
    }

    #[test]
    fn nul_bytes_are_no_utf16() {
        for s in [
            "a\0b\0c d e f g h",
            "line\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0next",
            "\0",
            "",
        ] {
            assert_eq!(decode_counted(s.as_bytes()), (s.to_string(), 0));
        }
    }

    #[test]
    fn bytes_that_are_no_text_are_counted() {
        let mut half = vec![0xFF, 0xFE];
        half.extend(wide("before ", true));
        half.extend(0xD83Du16.to_le_bytes());
        half.extend(wide(" after", true));
        assert_eq!(decode_counted(&half), ("before \u{FFFD} after".into(), 2));
        let utf8 = b"\xEF\xBB\xBFbefore \xFF\xFF after";
        assert_eq!(
            decode_counted(utf8),
            ("before \u{FFFD}\u{FFFD} after".into(), 2)
        );
    }

    #[test]
    fn ansi_fallback() {
        assert_eq!(decode(&[0x47, 0x72, 0xFC, 0xDF]), "Grüß");
    }

    #[test]
    fn cp437_names() {
        assert_eq!(decode_name(&[0x84, 0x41]), "äA");
        assert_eq!(decode_name("ä.log".as_bytes()), "ä.log");
    }

    /// A row of one sign outside ASCII among the first lines of the appended
    /// part (#7), whose bytes are letters and signs of 8-bit text.
    #[test]
    fn rows_of_a_sign_behind_a_seam() {
        for unit in [u16::to_le_bytes, u16::to_be_bytes] {
            let wide = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(unit).collect() };
            for sign in ["═", "─", "━", "█", "•", "■", "…", "–", "→"] {
                let row = sign.repeat(30);
                let mut tails = vec![
                    format!("{row}\r\nStart of the log\r\n"),
                    format!("Start of the log\r\n{row}\r\nmore lines\r\n"),
                    format!("{row} Title {row}\r\nmore lines\r\n"),
                    format!("Start of the log\r\n{row}"),
                    format!("{row}\r\n"),
                ];
                if "═─━".contains(sign) {
                    tails.extend([
                        format!("╔{row}╗\r\n║ Title\r\n╚{row}╝\r\n"),
                        format!("┌{row}┐\r\nTitle\r\n└{row}┘\r\n"),
                    ]);
                }
                for tail in tails {
                    for head in ["a line in 8 bits\r\n", "an odd line in 8 bits\n\n"] {
                        let file = [head.as_bytes(), &wide(&tail)].concat();
                        assert_eq!(decode_counted(&file), (format!("{head}{tail}"), 0));
                    }
                }
            }
            // such a row in 8 bits stays what it is
            for row in [
                "%%%%%%%%%%%%",
                "& & & & & & & & & ",
                "P%P%P%P%P%P%P%P%",
                "- - - - - - - - - -",
            ] {
                let head = format!("a line of a log in 8 bits\r\n{row}\r\n");
                let file = [
                    head.as_bytes(),
                    &wide("Start of the log\r\n%%%%%%%%%%\r\nend"),
                ]
                .concat();
                let want = format!("{head}Start of the log\r\n%%%%%%%%%%\r\nend");
                assert_eq!(decode_counted(&file), (want, 0));
            }
        }
    }
}
