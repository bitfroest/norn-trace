//! Registry exports (.reg, REGEDIT5 text) – minimal reader for string and dword values.

#[derive(Debug, Clone, PartialEq)]
pub struct RegValue {
    pub key: String,
    pub name: String,
    pub value: String,
}

pub fn parse(text: &str) -> Vec<RegValue> {
    let mut out = Vec::new();
    let mut key = String::new();
    let mut pending = String::new();
    for raw in text.lines() {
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
            decode_hex_utf16(rest.split_once(':').map(|x| x.1).unwrap_or(""))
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
        });
    }
    out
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
