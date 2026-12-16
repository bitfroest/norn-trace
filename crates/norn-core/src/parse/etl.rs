//! ETL (ETW binary traces). Decoded only on Windows, with the built-in `tracerpt.exe`
//! (opt-in via `--etl`). Experimental: the CSV layout of tracerpt is parsed generically.

use crate::model::{Event, Level, TzBasis};

/// Decode an ETL file. Returns events or a reason why it was not possible.
pub fn decode(data: &[u8], source: &str, file: &str) -> Result<Vec<Event>, String> {
    imp::decode(data, source, file)
}

pub fn platform_supported() -> bool {
    cfg!(windows)
}

/// Parse tracerpt CSV output (exported for tests).
pub fn parse_tracerpt_csv(csv: &str, source: &str, file: &str) -> Vec<Event> {
    let mut lines = csv.lines();
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let cols: Vec<String> = split_csv(header)
        .into_iter()
        .map(|c| c.trim().to_string())
        .collect();
    let pos = |name: &str| cols.iter().position(|c| c.eq_ignore_ascii_case(name));
    let i_name = pos("Event Name");
    let i_type = pos("Type");
    let i_level = pos("Level");
    let i_clock = pos("Clock-Time");
    let mut out = Vec::new();
    for (n, line) in lines.enumerate() {
        let f = split_csv(line);
        if f.len() < 2 {
            continue;
        }
        let get = |i: Option<usize>| i.and_then(|i| f.get(i)).map(|s| s.trim()).unwrap_or("");
        let rest: Vec<&str> = f
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != i_clock && Some(*i) != i_name && Some(*i) != i_type)
            .map(|(_, v)| v.trim())
            .filter(|v| !v.is_empty())
            .collect();
        let msg = format!("{} {}: {}", get(i_name), get(i_type), rest.join(" | "));
        let mut ev = Event::new(source, file, n + 2, msg);
        if let Ok(ft) = get(i_clock).parse::<i64>() {
            // FILETIME: 100 ns since 1601-01-01 UTC
            let secs = ft / 10_000_000 - 11_644_473_600;
            let nanos = (ft % 10_000_000) * 100;
            if let Some(t) = chrono::DateTime::from_timestamp(secs, nanos as u32) {
                ev.utc = Some(t);
                ev.local = Some(t.naive_utc());
                ev.offset_min = Some(0);
                ev.tz = TzBasis::Explicit;
            }
        }
        ev.level = match get(i_level).to_ascii_lowercase().as_str() {
            "error" | "critical" | "2" | "1" => Level::Error,
            "warning" | "3" => Level::Warning,
            _ => Level::Info,
        };
        out.push(ev);
    }
    out
}

fn split_csv(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut q = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if q && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => q = !q,
            ',' if !q => out.push(std::mem::take(&mut cur)),
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::process::Command;
    use std::time::{Duration, Instant};

    pub fn decode(data: &[u8], source: &str, file: &str) -> Result<Vec<Event>, String> {
        let dir = std::env::temp_dir().join(format!(
            "norn-trace-etl-{}-{}",
            std::process::id(),
            fastrand()
        ));
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let res = run(&dir, data, source, file);
        // only our own temp folder is removed
        let _ = std::fs::remove_dir_all(&dir);
        res
    }

    fn run(
        dir: &std::path::Path,
        data: &[u8],
        source: &str,
        file: &str,
    ) -> Result<Vec<Event>, String> {
        let input = dir.join("in.etl");
        let output = dir.join("out.csv");
        std::fs::write(&input, data).map_err(|e| e.to_string())?;
        let mut child = Command::new("tracerpt.exe")
            .arg(&input)
            .arg("-o")
            .arg(&output)
            .arg("-of")
            .arg("CSV")
            .arg("-y")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map_err(|e| format!("tracerpt.exe nicht startbar: {e}"))?;
        let start = Instant::now();
        loop {
            if let Some(st) = child.try_wait().map_err(|e| e.to_string())? {
                if !st.success() {
                    return Err(format!("tracerpt.exe endete mit {st}"));
                }
                break;
            }
            if start.elapsed() > Duration::from_secs(120) {
                let _ = child.kill();
                return Err("tracerpt.exe nach 120 s abgebrochen".into());
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        let bytes = std::fs::read(&output).map_err(|e| e.to_string())?;
        let text = crate::text::decode(&bytes);
        Ok(parse_tracerpt_csv(&text, source, file))
    }

    fn fastrand() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn decode(_data: &[u8], _source: &str, _file: &str) -> Result<Vec<Event>, String> {
        Err("ETL wird nur unter Windows (tracerpt.exe) dekodiert".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn csv_parse() {
        let csv = "Event Name, Type, Event ID, Version, Channel, Level, Opcode, Task, Keyword, PID, TID, Processor Number, Instance ID, Parent Instance ID, Activity ID, Related Activity ID, Clock-Time, Kernel(ms), User(ms), User Data\nWUAgent, Info, 1, 0, 0, Error, 0, 0, 0x0, 100, 200, 0, , , {0}, , 134100000000000000, 0, 0, \"Scan failed, 0x8024402C\"\n";
        let ev = parse_tracerpt_csv(csv, "windowsupdate", "x.etl");
        assert_eq!(ev.len(), 1);
        assert!(ev[0].message.contains("0x8024402C"));
        assert_eq!(ev[0].level, Level::Error);
        assert!(ev[0].utc.is_some());
    }
}
