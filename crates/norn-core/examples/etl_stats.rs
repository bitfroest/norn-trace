//! Decoding statistics over ETL files: counts only, no event content.
//!
//! cargo run --release -p norn-core --example etl_stats -- <file.etl|dir>...
//! Set ETL_STATS_NAMES=1 to also list event names (provider/event) by count.

use norn_core::etw::{self, Kind, SchemaPool};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

fn walk(p: &Path, out: &mut Vec<PathBuf>) {
    if p.is_dir() {
        if let Ok(rd) = std::fs::read_dir(p) {
            for e in rd.flatten() {
                walk(&e.path(), out);
            }
        }
    } else if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("etl")) {
        out.push(p.to_path_buf());
    }
}

fn main() {
    let mut files = Vec::new();
    for a in std::env::args().skip(1) {
        walk(Path::new(&a), &mut files);
    }
    let names = std::env::var_os("ETL_STATS_NAMES").is_some();
    let only_incomplete = std::env::var_os("ETL_STATS_INCOMPLETE").is_some();
    // event names and the names of fields that carry a failing status code
    let fails = std::env::var_os("ETL_STATS_FAILS").is_some();
    let mut fail_names: BTreeMap<String, usize> = BTreeMap::new();
    let mut kept: BTreeMap<String, usize> = BTreeMap::new();
    let t0 = Instant::now();
    let datas: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).unwrap()).collect();
    let bytes: usize = datas.iter().map(|d| d.len()).sum();
    let t_read = t0.elapsed();
    let t1 = Instant::now();
    let mut pool = SchemaPool::default();
    for d in &datas {
        pool.collect(d);
    }
    let t_pool = t1.elapsed();
    let t2 = Instant::now();
    let mut kinds: BTreeMap<Kind, usize> = BTreeMap::new();
    let mut status: BTreeMap<&str, usize> = BTreeMap::new();
    let mut levels: BTreeMap<u8, usize> = BTreeMap::new();
    let mut incomplete: BTreeMap<Kind, usize> = BTreeMap::new();
    let mut by_name: BTreeMap<String, usize> = BTreeMap::new();
    let mut errors = 0;
    let mut no_time = 0;
    let mut compressed = 0;
    let (mut map_fields, mut map_resolved) = (0usize, 0usize);
    for d in &datas {
        match etw::decode_file(d, Some(&pool), |e| {
            *levels.entry(e.level).or_default() += 1;
            if !e.complete {
                *incomplete.entry(e.kind).or_default() += 1;
            }
            if e.filetime.is_none() {
                no_time += 1;
            }
            if fails {
                let bad: Vec<&str> = e
                    .fields
                    .iter()
                    .filter(|(_, v)| {
                        v.len() == 10 && (v.starts_with("0x8") || v.starts_with("0xC"))
                    })
                    .map(|(k, _)| k.as_str())
                    .collect();
                if !bad.is_empty() {
                    *fail_names
                        .entry(format!(
                            "{} · {} [{}] lvl{} | {}",
                            e.provider_label(),
                            e.event_name,
                            e.id,
                            e.level,
                            bad.join(",")
                        ))
                        .or_default() += 1;
                }
            }
            let ev = norn_core::parse::etl::to_event(&e, "etl:x", "x", &mut Default::default());
            if norn_core::parse::etl::keep(&e, &ev) {
                *kept
                    .entry(format!("{} · {}", e.provider_label(), e.event_name))
                    .or_default() += 1;
            }
            if names && (!only_incomplete || !e.complete) {
                *by_name
                    .entry(format!(
                        "{} {} | {} {}",
                        e.kind.as_str(),
                        e.provider_label(),
                        e.event_name,
                        e.id
                    ))
                    .or_default() += 1;
            }
        }) {
            Ok(st) => {
                for (k, n) in &st.kinds {
                    *kinds.entry(*k).or_default() += n;
                }
                *status.entry(st.status()).or_default() += 1;
                compressed += st.compressed_buffers;
                map_fields += st.map_fields;
                map_resolved += st.map_resolved;
            }
            Err(_) => errors += 1,
        }
    }
    let t_dec = t2.elapsed();
    let total: usize = kinds.values().sum();
    println!(
        "files={} bytes={} read_ms={} pool_ms={} decode_ms={} schemas={}",
        files.len(),
        bytes,
        t_read.as_millis(),
        t_pool.as_millis(),
        t_dec.as_millis(),
        pool.len()
    );
    println!("events={total} errors={errors} no_time={no_time} compressed_buffers={compressed}");
    println!(
        "value maps: embedded={} fields_with_map={map_fields} resolved={map_resolved}",
        pool.maps_len()
    );
    for (k, n) in &kinds {
        println!(
            "  {:<18} {:>8}  {:5.1}%  incomplete={}",
            k.as_str(),
            n,
            *n as f64 * 100.0 / total.max(1) as f64,
            incomplete.get(k).copied().unwrap_or(0)
        );
    }
    println!("status per file: {status:?}");
    println!("levels: {levels:?}");
    println!("kept by default filter: {}", kept.values().sum::<usize>());
    if fails {
        let mut v: Vec<_> = fail_names.into_iter().collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (k, n) in v.iter().take(80) {
            println!("FAIL {n:>7} {k}");
        }
        let mut v: Vec<_> = kept.into_iter().collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (k, n) in v.iter().take(40) {
            println!("KEPT {n:>7} {k}");
        }
    }
    if names {
        let mut v: Vec<_> = by_name.into_iter().collect();
        v.sort_by_key(|a| std::cmp::Reverse(a.1));
        for (k, n) in v.iter().take(120) {
            println!("{n:>8} {k}");
        }
    }
}
