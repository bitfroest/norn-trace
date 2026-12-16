//! Built-in table of ETW value maps (`valueMap` / `bitMap`) and of the map
//! names per event field, generated with the public TDH API on GitHub Windows
//! runners from the manifests installed there (`examples/etw_map_dump.rs`,
//! workflow `etw-maps.yml`, merged by `tools/merge_etw_maps.py`).
//!
//! Lowest preference: a map embedded in the bundle wins, then the map of the
//! provider installed on this Windows machine, then this table. It lets Linux
//! and macOS resolve the maps too, and it gives the built-in templates (which
//! carry no map information) the map name of each field.
//!
//! File format (`data/etw-maps.tsv`, tab separated, `#` comments):
//! - `B <os build>`: Windows build(s) the table was generated on
//! - `P <guid> <provider name>`
//! - `M <guid> <map name> <V|B> <value>=<text>...` (V value map, B bit map)
//! - `F <guid> <event id> <version> <field index> <field name> <map name>`
//!
//! Set `NORN_TRACE_NO_BUNDLED_MAPS=1` to switch the table off.

use super::tdh::EventMap;
use super::Guid;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

const MAPS_TSV: &[u8] = include_bytes!("../../data/etw-maps.tsv");

/// Map name of one top-level field of an event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldMap {
    pub index: u16,
    pub field: String,
    pub map: String,
}

#[derive(Default)]
pub struct Table {
    pub builds: Vec<String>,
    pub providers: HashMap<Guid, String>,
    pub maps: HashMap<(Guid, String), Arc<EventMap>>,
    pub fields: HashMap<(Guid, u16, u8), Vec<FieldMap>>,
}

impl Table {
    pub fn map(&self, provider: &Guid, name: &str) -> Option<Arc<EventMap>> {
        self.maps.get(&(*provider, name.to_string())).cloned()
    }
}

fn enabled() -> bool {
    static E: OnceLock<bool> = OnceLock::new();
    *E.get_or_init(|| std::env::var_os("NORN_TRACE_NO_BUNDLED_MAPS").is_none())
}

/// The built-in table (empty when switched off).
pub fn table() -> &'static Table {
    static T: OnceLock<Table> = OnceLock::new();
    T.get_or_init(|| {
        if enabled() {
            parse(&String::from_utf8_lossy(MAPS_TSV))
        } else {
            Table::default()
        }
    })
}

/// Parse the table text.
pub fn parse(text: &str) -> Table {
    let mut t = Table::default();
    for line in text.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.as_slice() {
            ["B", b, ..] => t.builds.push(b.to_string()),
            ["P", g, name, ..] => {
                if let Some(g) = Guid::parse(g) {
                    t.providers.insert(g, name.to_string());
                }
            }
            ["M", g, name, kind, entries @ ..] => {
                let Some(g) = Guid::parse(g) else { continue };
                let entries: Vec<(u32, String)> = entries
                    .iter()
                    .filter_map(|e| {
                        let (v, text) = e.split_once('=')?;
                        let v = match v.strip_prefix("0x") {
                            Some(h) => u32::from_str_radix(h, 16).ok()?,
                            None => v.parse().ok()?,
                        };
                        (!text.is_empty()).then(|| (v, text.to_string()))
                    })
                    .collect();
                if entries.is_empty() {
                    continue;
                }
                let map = EventMap {
                    bitmap: *kind == "B",
                    entries,
                };
                t.maps.insert((g, name.to_string()), Arc::new(map));
            }
            ["F", g, id, ver, idx, field, map, ..] => {
                let (Some(g), Ok(id), Ok(ver), Ok(index)) = (
                    Guid::parse(g),
                    id.parse::<u16>(),
                    ver.parse::<u8>(),
                    idx.parse::<u16>(),
                ) else {
                    continue;
                };
                if map.is_empty() {
                    continue;
                }
                t.fields.entry((g, id, ver)).or_default().push(FieldMap {
                    index,
                    field: field.to_string(),
                    map: map.to_string(),
                });
            }
            _ => {}
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_maps_and_fields() {
        let t = parse(
            "# comment\nB\t20348.1\nP\t945a8954-c147-4acd-923f-40c45405a658\tWU\n\
             M\t945a8954-c147-4acd-923f-40c45405a658\tStateMap\tV\t0=Idle\t1=Busy\n\
             M\t945a8954-c147-4acd-923f-40c45405a658\tFlags\tB\t0x1=A\t0x2=B\n\
             F\t945a8954-c147-4acd-923f-40c45405a658\t19\t1\t2\tState\tStateMap\n",
        );
        let g = Guid::parse("945a8954-c147-4acd-923f-40c45405a658").unwrap();
        assert_eq!(t.builds, ["20348.1"]);
        let m = t.map(&g, "StateMap").unwrap();
        assert!(!m.bitmap);
        assert_eq!(m.render(1, "1").as_deref(), Some("Busy (1)"));
        let b = t.map(&g, "Flags").unwrap();
        assert!(b.bitmap);
        assert_eq!(b.render(3, "3").as_deref(), Some("A|B (0x3)"));
        let f = &t.fields[&(g, 19, 1)];
        assert_eq!(f[0].index, 2);
        assert_eq!(f[0].map, "StateMap");
    }

    /// The committed table parses and covers the providers it lists.
    #[test]
    fn committed_table_parses() {
        let t = parse(&String::from_utf8_lossy(MAPS_TSV));
        for (g, _) in t.maps.keys() {
            assert!(t.providers.contains_key(g), "map without provider line");
        }
    }
}
