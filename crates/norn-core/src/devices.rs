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
/// Each in lower case, with the way it is written.
#[derive(Debug, Clone, Default)]
struct Names([BTreeMap<String, String>; KEYS.len()]);

impl Names {
    fn add(&mut self, f: &Fact) {
        let Some(k) = KEYS.iter().position(|k| *k == f.key) else {
            return;
        };
        // what a masked package has instead of a name is not one: the first device of each is
        // called the same
        if f.value.starts_with('<') && f.value.ends_with('>') {
            return;
        }
        let name = match f.key {
            // with or without the domain
            "host" => f.value.split('.').next().unwrap_or_default(),
            _ => f.value.trim_matches(['{', '}']),
        };
        if !name.is_empty() {
            let known = self.0[k].entry(name.to_lowercase());
            known.or_insert_with(|| name.into());
        }
    }
    fn join(&mut self, other: &Names) {
        for (mine, more) in self.0.iter_mut().zip(&other.0) {
            for (name, written) in more {
                mine.entry(name.clone()).or_insert_with(|| written.clone());
            }
        }
    }
    /// Whether both name the same device; none if they have no kind of name in common, or
    /// each has one the other does not know next to one they share: an event log can
    /// still have the name of the image both were installed from.
    fn same(&self, other: &Names) -> Option<bool> {
        let mut both = self.0.iter().zip(&other.0);
        let (a, b) = both.find(|(a, b)| !a.is_empty() && !b.is_empty())?;
        match a.keys().any(|name| b.contains_key(name)) {
            false => Some(false),
            true => {
                let within = |a: &BTreeMap<String, String>, b: &BTreeMap<String, String>| {
                    a.keys().all(|name| b.contains_key(name))
                };
                (within(a, b) || within(b, a)).then_some(true)
            }
        }
    }
}

/// The devices of the input.
#[derive(Debug, Clone, Default)]
pub struct Devices {
    /// Per file which one it is of, as a number.
    pub of: Vec<u32>,
    list: Vec<Device>,
}

#[derive(Debug, Clone, Default)]
struct Device {
    names: Names,
    /// Where its first package lies: the input, and the place in it.
    place: String,
    /// It is known from files given one by one only.
    loose: bool,
}

impl Devices {
    /// Per device the one whose clock it has: its own. Files given one by one next to
    /// one device count for themselves, but most likely they are of the same one or come
    /// from the same place, and mostly nothing in them says a zone. They share the clock
    /// unless both name themselves and are two. Next to several devices nobody knows
    /// which.
    pub fn clocks(&self) -> Vec<u32> {
        let mut out: Vec<u32> = (0..self.list.len() as u32).collect();
        let with_files: BTreeSet<u32> = self.of.iter().copied().collect();
        let both: Vec<u32> = with_files.into_iter().collect();
        if let [a, b] = both[..] {
            let (x, y) = (&self.list[a as usize], &self.list[b as usize]);
            if x.loose != y.loose && x.names.same(&y.names) != Some(false) {
                out[b as usize] = a;
            }
        }
        out
    }

    /// The device a file of this input belongs to that is not in the list of files, by
    /// the folder it has in common with one of them. An input without any is a device
    /// of its own.
    pub fn beside(&mut self, files: &[BundleFile], input: &InputPart, path: &str) -> u32 {
        let near = |i: &usize| folder([path, files[*i].path.as_str()].into_iter());
        // of several the first one
        if let Some(i) = input.files.clone().rev().max_by_key(near) {
            return self.of[i];
        }
        let place = input.path.replace('\\', "/");
        let known = self.list.iter().position(|d| d.place == place);
        let k = known.unwrap_or_else(|| {
            let names = Names::default();
            self.list.push(Device {
                names,
                place,
                loose: false,
            });
            self.list.len() - 1
        });
        k as u32
    }

    /// The names that tell the devices apart, with the kind the masker knows them by;
    /// none if there is only one.
    pub fn literals(&self) -> Vec<(String, String)> {
        let of = |(k, names): (usize, &BTreeMap<String, String>)| {
            let kind = if KEYS[k] == "host" { "host" } else { "id" };
            (names.values().map(|n| (kind.to_string(), n.clone()))).collect::<Vec<_>>()
        };
        let each = (self.list.iter()).filter(|_| self.list.len() > 1);
        each.flat_map(|d| d.names.0.iter().enumerate().flat_map(of))
            .collect()
    }

    /// What a report calls each of them: the host name, else another name of the
    /// device, else its package. Two that would be called the same get their package
    /// as well. Empty if there is only one. `text` and `path` mask what is shown.
    pub fn labels(
        &self,
        text: &dyn Fn(&str) -> String,
        path: &dyn Fn(&str) -> String,
    ) -> Vec<String> {
        if self.list.len() < 2 {
            return Vec::new();
        }
        let twice = |all: &[String], n: usize| all.iter().filter(|x| **x == all[n]).count() > 1;
        // the parts before they are masked decide what is needed
        let file = |d: &Device| d.place.rsplit('/').next().unwrap_or_default().to_string();
        let named = |d: &Device| -> Vec<String> {
            let kinds = [3, 0, 1, 2].map(|k| &d.names.0[k]);
            let first = kinds.into_iter().find(|names| !names.is_empty());
            first
                .into_iter()
                .flat_map(|l| l.values().cloned())
                .collect()
        };
        let names: Vec<Vec<String>> = self.list.iter().map(named).collect();
        let plain: Vec<String> = (self.list.iter().zip(&names))
            .map(|(d, n)| if n.is_empty() { file(d) } else { n.join(", ") })
            .collect();
        let full: Vec<String> = (self.list.iter().zip(&plain))
            .map(|(d, p)| format!("{p} {}", d.place))
            .collect();
        let one = |(n, d): (usize, &Device)| {
            let shown: Vec<String> = names[n].iter().map(|x| text(x)).collect();
            let more = twice(&plain, n);
            let label = match (shown.is_empty(), more) {
                (true, false) => path(&file(d)),
                (true, true) => path(&d.place),
                (false, false) => shown.join(", "),
                (false, true) => format!("{} ({})", shown.join(", "), path(&d.place)),
            };
            match twice(&full, n) {
                true => format!("{label} [{}]", n + 1),
                false => label,
            }
        };
        self.list.iter().enumerate().map(one).collect()
    }
}

/// The devices of these files. `named`: what the files say about theirs;
/// `roots`: folders of the packages of a collector ([`crate::collector::roots`]).
pub fn of(
    files: &[BundleFile],
    inputs: &[InputPart],
    named: &[Vec<Fact>],
    roots: &[String],
) -> Devices {
    // the files of each package, by input and place in it
    let mut packages: BTreeMap<(usize, String), Vec<usize>> = BTreeMap::new();
    let names = |list: &[usize]| {
        let mut out = Names::default();
        (list.iter().filter_map(|&i| named.get(i)).flatten()).for_each(|f| out.add(f));
        out
    };
    let agent = |i: &usize| of_the_agent(&files[*i]);
    let input = |n: usize| inputs[n].path.replace('\\', "/");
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
        // the input itself is no part of the paths in it
        let top = match x.label.len() {
            0 => 0,
            n => n + 1,
        };
        for (place, list) in split(files, x.files.clone(), top, roots, &names) {
            packages.insert((n, place), list);
        }
    }
    let homes = loose.values().filter(|l| l.iter().any(agent)).count();
    let loose: Vec<(String, Vec<usize>)> = match homes > 1 {
        true => (loose.into_iter())
            .map(|(folder, l)| (folder.display().to_string(), l))
            .collect(),
        false => vec![(
            "single files".into(),
            loose.into_values().flatten().collect(),
        )],
    };
    let mut out = Devices {
        of: vec![0; files.len()],
        list: Vec::new(),
    };
    let packages = packages.into_iter().map(|((n, place), list)| {
        let place = format!("{}/{place}", input(n).trim_end_matches('/'));
        (place.trim_end_matches('/').to_string(), list)
    });
    let packages = packages.map(|(place, list)| (place, list, false));
    let loose = loose.into_iter().map(|(place, list)| (place, list, true));
    let mut all: Vec<(Names, String, Vec<usize>, bool)> = (packages.chain(loose))
        .filter(|(_, list, _)| !list.is_empty())
        .map(|(place, list, loose)| (names(&list), place, list, loose))
        .collect();
    // the one that knows most names first: whether another one fits only that one does
    // not depend on the order of the inputs
    all.sort_by_key(|x| std::cmp::Reverse(x.0 .0.iter().map(BTreeMap::len).sum::<usize>()));
    for (own, place, list, loose) in all {
        let same = |d: &usize| out.list[*d].names.same(&own) == Some(true);
        let mut fits = (0..out.list.len()).filter(same);
        // of two it is none for certain
        let known = fits.next().filter(|_| fits.next().is_none());
        let k = known.unwrap_or_else(|| {
            let names = Names::default();
            out.list.push(Device {
                names,
                place,
                loose,
            });
            out.list.len() - 1
        });
        out.list[k].names.join(&own);
        out.list[k].loose &= loose;
        list.iter().for_each(|&i| out.of[i] = k as u32);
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
