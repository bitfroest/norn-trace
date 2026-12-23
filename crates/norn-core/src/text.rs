//! Byte → text decoding for Windows log files (UTF-8, UTF-16 LE/BE, ANSI).

/// Decode bytes of a text file. Handles BOMs, BOM-less UTF-16 LE and BE (as
/// written by many Windows tools) and falls back to Windows-1252 for invalid UTF-8.
pub fn decode(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return decode_utf16(&bytes[2..], true);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_utf16(&bytes[2..], false);
    }
    if looks_utf16(bytes, true) {
        return decode_utf16(bytes, true);
    }
    if looks_utf16(bytes, false) {
        return decode_utf16(bytes, false);
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_string(),
        Err(_) => {
            let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(bytes);
            cow.into_owned()
        }
    }
}

/// UTF-16 without a byte order mark: mostly Latin text has its NULs on one
/// side of each pair (the second byte for little endian, the first for big
/// endian) and next to none on the other.
fn looks_utf16(bytes: &[u8], le: bool) -> bool {
    let n = bytes.len().min(512);
    if n < 8 {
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

fn decode_utf16(bytes: &[u8], le: bool) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| {
            if le {
                u16::from_le_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], c[1]])
            }
        })
        .collect();
    String::from_utf16_lossy(&units)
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

    #[test]
    fn ansi_fallback() {
        assert_eq!(decode(&[0x47, 0x72, 0xFC, 0xDF]), "Grüß");
    }

    #[test]
    fn cp437_names() {
        assert_eq!(decode_name(&[0x84, 0x41]), "äA");
        assert_eq!(decode_name("ä.log".as_bytes()), "ä.log");
    }
}
