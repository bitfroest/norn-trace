//! Which entries can be of the same device.
//!
//! Several inputs are read into one list, and two devices can install the same app at
//! the same time. An entry says something about another one only if both are of the same
//! device, and most logs do not name theirs. So it goes by where the files come from:
//!
//! - One package is one device: an archive with all that is packed in it, or a folder
//!   with all that is below it. A folder or an archive holds more than one only where it
//!   holds more than one package: ZIP files with a log of the agent in them, packages of
//!   the collector, or folders side by side that each have such a log and name different
//!   devices.
//! - Files given one by one are of one device, unless logs of the agent come from
//!   different folders: then each folder counts for itself. Next to an archive or a
//!   folder nobody knows whose they are, and they count for themselves.
//! - Two packages are of one device only if both name it: the first of serial number,
//!   Intune device ID, Entra device ID and host name that both of them state decides.
//!   Where one of them names none, they count as two, as do two that share one name while
//!   each has another one the other does not know: the name of an image is on all devices
//!   installed from it.
//!
//! Two names in one package are no two devices: a host name changes when Autopilot
//! renames the device.

use crate::coords::Fact;
use crate::input::{BundleFile, FileKind, InputPart};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// What names a device, the most certain first.
const KEYS: [&str; 4] = ["serial", "intune_device_id", "entra_device_id", "host"];

/// The names the files of one package state, by the place of their kind in [`KEYS`].
#[derive(Debug, Clone, Default)]
struct Names([BTreeSet<String>; KEYS.len()]);

impl Names {
    fn add(&mut self, f: &Fact) {
        let Some(k) = KEYS.iter().position(|k| *k == f.key) else {
            return;
        };
        let name = f.value.to_lowercase();
        let name = match f.key {
            // with or without the domain
            "host" => name.split('.').next().unwrap_or_default(),
            _ => name.trim_matches(['{', '}']),
        };
        if !name.is_empty() {
            self.0[k].insert(name.into());
        }
    }
    fn join(&mut self, other: &Names) {
        for (mine, more) in self.0.iter_mut().zip(&other.0) {
            mine.extend(more.iter().cloned());
        }
    }
    /// Whether both name the same device; none if they have no kind of name in common, or
    /// each has one the other does not know next to one they share: an event log can
    /// still have the name of the image both were installed from.
    fn same(&self, other: &Names) -> Option<bool> {
        let mut both = self.0.iter().zip(&other.0);
        let (a, b) = both.find(|(a, b)| !a.is_empty() && !b.is_empty())?;
        match a.is_disjoint(b) {
            true => Some(false),
            false => (a.is_subset(b) || b.is_subset(a)).then_some(true),
        }
    }
}

/// The device of each file, as a number. `named`: what the files say about theirs;
/// `roots`: folders of the packages of a collector ([`crate::collector::roots`]).
pub fn of(
    files: &[BundleFile],
    inputs: &[InputPart],
    named: &[Vec<Fact>],
    roots: &[String],
) -> Vec<u32> {
    // the files of each package, by input and place in it
    let mut packages: BTreeMap<(usize, String), Vec<usize>> = BTreeMap::new();
    let names = |list: &[usize]| {
        let mut out = Names::default();
        (list.iter().filter_map(|&i| named.get(i)).flatten()).for_each(|f| out.add(f));
        out
    };
    let agent = |i: &usize| of_the_agent(&files[*i]);
    // files given one by one, by folder
    let mut loose: BTreeMap<PathBuf, Vec<usize>> = BTreeMap::new();
    for (n, x) in inputs.iter().enumerate() {
        let path = x.path.replace('\\', "/");
        if !x.folder && !path.to_ascii_lowercase().ends_with(".zip") {
            let folder = Path::new(&path).parent().unwrap_or(Path::new(""));
            // "a.log" and "./a.log" are in the same one
            let folder = std::fs::canonicalize(match folder.as_os_str().is_empty() {
                true => Path::new("."),
                false => folder,
            });
            let folder = folder.unwrap_or_default();
            loose.entry(folder).or_default().extend(x.files.clone());
            continue;
        }
        // the archive itself is no part of the paths in it
        let top = match x.folder {
            true => 0,
            false => path.rsplit('/').next().map_or(0, |name| name.len() + 1),
        };
        for (place, list) in split(files, x.files.clone(), top, roots, &names) {
            packages.insert((n, place), list);
        }
    }
    let homes = loose.values().filter(|l| l.iter().any(agent)).count();
    let loose: Vec<Vec<usize>> = match homes > 1 {
        true => loose.into_values().collect(),
        false => vec![loose.into_values().flatten().collect()],
    };
    let mut out = vec![0; files.len()];
    let mut devices: Vec<Names> = Vec::new();
    let mut all: Vec<(Names, Vec<usize>)> = (packages.into_values().chain(loose))
        .filter(|list| !list.is_empty())
        .map(|list| (names(&list), list))
        .collect();
    // the one that knows most names first: whether another one fits only that one does
    // not depend on the order of the inputs
    all.sort_by_key(|x| std::cmp::Reverse(x.0 .0.iter().map(BTreeSet::len).sum::<usize>()));
    for (own, list) in all {
        let mut fits = (0..devices.len()).filter(|&d| devices[d].same(&own) == Some(true));
        // of two it is none for certain
        let known = fits.next().filter(|_| fits.next().is_none());
        let k = known.unwrap_or_else(|| {
            devices.push(Names::default());
            devices.len() - 1
        });
        devices[k].join(&own);
        list.iter().for_each(|&i| out[i] = k as u32);
    }
    out
}

/// The packages in one folder or archive, by their place in it.
fn split(
    files: &[BundleFile],
    range: std::ops::Range<usize>,
    top: usize,
    roots: &[String],
    names: &dyn Fn(&[usize]) -> Names,
) -> BTreeMap<String, Vec<usize>> {
    let inner = |i: usize| files[i].path.get(top..).unwrap_or_default();
    // ZIP files with a log of the agent: Windows and the agent pack others of their own
    let zips: BTreeSet<&str> = (range.clone())
        .filter(|&i| of_the_agent(&files[i]))
        .filter_map(|i| zip(inner(i)))
        .collect();
    let place = |i: usize| {
        let path = inner(i);
        let root = roots.iter().filter_map(|r| r.get(top..));
        let root = root.filter(|r| path.starts_with(r)).max_by_key(|r| r.len());
        zip(path)
            .filter(|z| zips.contains(z))
            .or(root)
            .unwrap_or_default()
    };
    let mut out: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for i in range {
        out.entry(place(i).to_string()).or_default().push(i);
    }
    let agent = |l: &Vec<usize>| l.iter().any(|&i| of_the_agent(&files[i]));
    let rest = out.get("").is_some_and(agent);
    if out.len() == 2 && out.contains_key("") && !(rest && out.values().all(agent)) {
        // one package and what lies next to it
        let all = std::mem::take(&mut out).into_values().flatten().collect();
        out.insert(String::new(), all);
    }
    // unpacked packages side by side
    let rest = out.get("").cloned().unwrap_or_default();
    let shared = folder(rest.iter().map(|&i| inner(i)));
    let mut below: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for &i in &rest {
        let first = inner(i)[shared..].split_once('/').map_or("", |x| x.0);
        below.entry(first).or_default().push(i);
    }
    let homes: Vec<&Vec<usize>> = below.values().filter(|l| agent(l)).collect();
    let apart = homes.iter().enumerate().any(|(n, a)| {
        let a = names(a);
        (homes[n + 1..].iter()).any(|b| a.same(&names(b)) == Some(false))
    });
    if apart {
        out.remove("");
        out.extend(below.into_iter().map(|(k, l)| (format!("{k}/"), l)));
    }
    out
}

/// Length of the folder all of these paths are in.
fn folder<'a>(mut paths: impl Iterator<Item = &'a str>) -> usize {
    let Some(first) = paths.next() else { return 0 };
    let dir = |p: &str| p.rfind('/').map_or(0, |n| n + 1);
    paths.fold(dir(first), |n, p| {
        let same = first.bytes().zip(p.bytes()).take_while(|(a, b)| a == b);
        let same = same.count().min(n);
        first.as_bytes()[..same]
            .iter()
            .rposition(|b| *b == b'/')
            .map_or(0, |n| n + 1)
    })
}

fn of_the_agent(f: &BundleFile) -> bool {
    f.kind == FileKind::Log
        && crate::flows::is_app_source(&crate::parse::source_name(&f.path, f.kind))
}

/// The outermost ZIP file a path leads through.
fn zip(path: &str) -> Option<&str> {
    let end = path.to_ascii_lowercase().find(".zip/")? + 4;
    Some(&path[..end])
}
