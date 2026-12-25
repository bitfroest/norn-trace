//! Registry exports (.reg, REGEDIT5 text) – minimal reader for string and dword values.

use crate::secrets::{add_hits, mask_parts, split_part, Hits};

#[derive(Debug, Clone, PartialEq)]
pub struct RegValue {
    pub key: String,
    pub name: String,
    pub value: String,
    /// Line in the file, from 1.
    pub line: usize,
}

pub fn parse(text: &str) -> Vec<RegValue> {
    parse_counted(text, &mut Hits::new())
}

/// Like [`parse`], for the text of a file that went through
/// [`crate::secrets`]. A string written as bytes (`hex(2)`, `hex(7)`) is text
/// only after it was decoded: its secrets are replaced here and counted in
/// `secrets`.
pub fn parse_counted(text: &str, secrets: &mut Hits) -> Vec<RegValue> {
    let mut out = Vec::new();
    let mut key = String::new();
    let mut pending = String::new();
    let mut start = 0;
    for (n, raw) in text.lines().enumerate() {
        if pending.is_empty() {
            start = n + 1;
        }
        let line = raw.trim_end_matches('\r');
        if !pending.is_empty() || line.ends_with('\\') {
            pending.push_str(line.trim_end_matches('\\').trim_start());
            if line.ends_with('\\') {
                continue;
            }
        }
        let l = if pending.is_empty() {
            line.to_string()
        } else {
            std::mem::take(&mut pending)
        };
        let t = l.trim();
        if t.starts_with('[') && t.ends_with(']') {
            key = t[1..t.len() - 1].to_string();
            continue;
        }
        if key.is_empty() || t.is_empty() || t.starts_with(';') {
            continue;
        }
        let (name, rest) = if let Some(r) = t.strip_prefix('@') {
            ("(Default)".to_string(), r.trim_start_matches('='))
        } else if let Some(stripped) = t.strip_prefix('"') {
            match find_unescaped_quote(stripped) {
                Some(end) => (
                    unescape(&stripped[..end]),
                    stripped[end + 1..].trim_start_matches('='),
                ),
                None => continue,
            }
        } else {
            continue;
        };
        let value = if let Some(s) = rest.strip_prefix('"') {
            let end = find_unescaped_quote(s).unwrap_or(s.len());
            unescape(&s[..end])
        } else if let Some(d) = strip_ci(rest, "dword:") {
            u32::from_str_radix(d.trim().trim_start_matches("0x"), 16)
                .map(|v| v.to_string())
                .unwrap_or_else(|_| d.to_string())
        } else if let Some(d) = strip_ci(rest, "qword:") {
            // MDM diagnostics dumps write QWORD:<hex>
            u64::from_str_radix(d.trim().trim_start_matches("0x"), 16)
                .map(|v| v.to_string())
                .unwrap_or_else(|_| d.to_string())
        } else if let Some(d) = strip_ci(rest, "multi_sz:") {
            // MDM diagnostics dumps write MULTI_SZ:"a","b"
            d.split("\",\"")
                .map(|x| x.trim_matches('"'))
                .collect::<Vec<_>>()
                .join("; ")
        } else if rest.starts_with("hex(2):") || rest.starts_with("hex(7):") {
            let bytes = rest.split_once(':').map(|x| x.1).unwrap_or("");
            clean(&name, decode_hex_utf16(bytes), secrets)
        } else if let Some(q) = rest.strip_prefix("hex(b):") {
            let bytes: Vec<u8> = q
                .split(',')
                .filter_map(|b| u8::from_str_radix(b.trim(), 16).ok())
                .collect();
            if bytes.len() == 8 {
                u64::from_le_bytes(bytes.try_into().unwrap_or([0; 8])).to_string()
            } else {
                String::new()
            }
        } else {
            continue; // binary values are not needed
        };
        out.push(RegValue {
            key: key.clone(),
            name,
            value,
            line: start,
        });
    }
    out
}

/// A decoded value without its secrets: told by their form, or by the name of
/// the value.
fn clean(name: &str, value: String, secrets: &mut Hits) -> String {
    let part = [(name.to_string(), value)];
    let Some((texts, hits)) = mask_parts(&part) else {
        let [(_, value)] = part;
        return value;
    };
    add_hits(secrets, hits);
    split_part(&texts[0], name).1.to_string()
}

fn strip_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    (s.len() >= prefix.len() && s[..prefix.len()].eq_ignore_ascii_case(prefix))
        .then(|| &s[prefix.len()..])
}

fn find_unescaped_quote(s: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'"' => return Some(i),
            _ => i += 1,
        }
    }
    None
}

fn unescape(s: &str) -> String {
    s.replace("\\\"", "\"").replace("\\\\", "\\")
}

fn decode_hex_utf16(s: &str) -> String {
    let bytes: Vec<u8> = s
        .split(',')
        .filter_map(|b| u8::from_str_radix(b.trim(), 16).ok())
        .collect();
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|u| *u != 0)
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_values() {
        let t = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso\\App]\r\n\"DisplayName\"=\"Contoso \\\"Tool\\\"\"\r\n\"Count\"=dword:0000000a\r\n@=\"def\"\r\n\"Multi\"=hex(7):41,00,42,00,00,00\r\n";
        let v = parse(t);
        assert_eq!(v.len(), 4);
        assert_eq!(v[0].value, "Contoso \"Tool\"");
        assert_eq!(v[1].value, "10");
        assert_eq!(v[2].name, "(Default)");
        assert_eq!(v[3].value, "AB");
    }

    /// Strings written as bytes (REG_EXPAND_SZ, REG_MULTI_SZ) are text only
    /// after decoding: their secrets go then, and are counted.
    #[test]
    fn strings_written_as_bytes_lose_their_secrets() {
        let hex = |s: &str| {
            let bytes = s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes);
            let bytes: Vec<String> = bytes.map(|b| format!("{b:02x}")).collect();
            // wrapped as an export wraps them
            bytes
                .chunks(20)
                .map(|c| c.join(","))
                .collect::<Vec<_>>()
                .join(",\\\r\n  ")
        };
        let (v, name) = ("Zk7vQ2pLm9", "password");
        let t = [
            "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]".to_string(),
            format!(
                "\"Run\"=hex(2):{}",
                hex(&format!("tool.exe /{name}={v} /q"))
            ),
            format!(
                "\"Url\"=hex(7):{}",
                hex(&format!("https://files.example/a.msi?sig={v}{v}&se=2026"))
            ),
            format!("\"Db{name}\"=hex(2):{}", hex(&format!("{v} two"))),
            format!("\"Plain\"=hex(2):{}", hex("%SystemRoot%\\x.exe /q")),
        ];
        let mut hits = Hits::new();
        let vals = parse_counted(&t.join("\r\n"), &mut hits);
        let got: Vec<&str> = vals.iter().map(|v| v.value.as_str()).collect();
        let want = [
            format!("tool.exe /{name}=<redacted:password> /q"),
            "https://files.example/a.msi?sig=<redacted:sig>&se=2026".to_string(),
            "<redacted:password>".to_string(),
            "%SystemRoot%\\x.exe /q".to_string(),
        ];
        assert_eq!(got, want);
        assert_eq!(hits.values().sum::<usize>(), 3, "{hits:?}");
    }

    #[test]
    fn reads_reg_export_variants() {
        let t = "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso]\n\"A\"=DWORD:0x0000001E\n\"B\"=qword:0000000100000000\n\"C\"=multi_sz:\"x\",\"y\"\n";
        let v = parse(t);
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].value, "30");
        assert_eq!(v[1].value, "4294967296");
        assert_eq!(v[2].value, "x; y");
    }
}
