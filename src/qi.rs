//! QueryInterface implementations other than ATL COM maps, by running them (`emu`).
//!
//! The unit is a class: the vftables its PDB names (`??_7CFoo@@6BIFoo@@@`) whose slot 0 is
//! a COM QueryInterface. Each vftable's slot 0 is run until it reaches the function the
//! class's vftables share; `this` there says where each vftable's subobject sits. Then
//! that QueryInterface is explored on an object holding those vftables (so its virtual
//! calls resolve), which gives the IIDs it answers and their offsets.
use crate::atl::{AtlClass, Entry, ImplDoc, ImplFile, Vft, name_only, read_vftable, vftable_for};
use crate::emu::{Emu, Outcome, Report};
use crate::model::fmt_guid;
use crate::proxy::{Image, Ordinals, pdb_ref, x64_binaries};
use crate::symbols::{self, Publics};
use anyhow::Result;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::Path;

#[derive(Serialize, Deserialize, Default)]
pub struct QiDoc {
    pub files: Vec<QiFile>,
}

#[derive(Serialize, Deserialize)]
pub struct QiFile {
    pub comp: String,
    pub path: String,
    pub classes: Vec<QiClass>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct QiClass {
    /// The class's decorated scope (`CFoo@Ns@@`).
    pub scope: String,
    pub entries: Vec<QiEntry>,
    pub vftables: Vec<QiVft>,
    /// Whom unrecognized IIDs go to.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub forwards: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored: Option<i64>,
    /// How IIDs are compared (`constant`, `immediate`, `SSE`, `memcmp`, `QISearch`, ...).
    pub styles: BTreeSet<String>,
    pub runs: usize,
    /// Why the search may have missed something (empty: it ran dry).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub gaps: BTreeSet<String>,
    pub open: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub states_cut: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub open_at: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub any_other: BTreeSet<String>,
    pub ran: usize,
    pub total: usize,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub unseen: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused: Vec<String>,
}

impl QiClass {
    /// Add a search's evidence of completeness.
    fn add(&mut self, r: &Report) {
        self.styles.extend(r.styles.iter().map(|s| s.to_string()));
        self.gaps.extend(r.gaps.iter().cloned());
        self.unseen.extend(r.unseen.iter().cloned());
        self.refused.extend(r.refused.iter().map(|g| fmt_guid(g)));
        self.runs += r.runs;
        self.open += r.open;
        self.states_cut |= r.states_cut;
        self.open_at.extend(r.open_at.iter().cloned());
        self.any_other.extend(r.any_other.iter().cloned());
        self.ran += r.ran;
        self.total += r.total;
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct QiEntry {
    pub iid: String,
    /// Bytes of the IID the code looks at, when not all (bit i = byte i).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mask: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    /// The other object returned, when the interface isn't the class's own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub conditional: bool,
    /// The virtual function answering it, when not the vftable's QueryInterface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct QiVft {
    /// Decorated name after `??_7`.
    pub sym: String,
    pub rva: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
}

const IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];

impl QiClass {
    /// Only a base of other classes: its query calls into parts of the object its own
    /// vftables don't account for.
    fn fragment(&self) -> bool {
        self.forwards.iter().any(|f| f == "this" || f.starts_with("this-")) || self.gaps.iter().any(|g| g.contains(" of this-"))
    }

    /// Nothing suggests the search missed an interface.
    fn complete(&self) -> bool {
        self.gaps.is_empty() && self.open == 0 && !self.states_cut
    }
}

/// Names the binary's symbols give IIDs: `IID_IFoo`, C++/WinRT's `guid_v<Ns::IFoo>`.
fn iid_names(img: &Image, pubs: &Publics) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for (&rva, names) in &pubs.by_rva {
        for n in names {
            let plain = n.strip_prefix('?').map(|m| m.split('@').next().unwrap_or(m)).unwrap_or(n);
            let name = if let Some(x) = plain.strip_prefix("IID_").filter(|x| !x.is_empty()) {
                x.to_string()
            } else if n.starts_with("??$guid_v@") {
                let Some(d) = name_only(n) else { continue };
                let Some(x) = d.split_once("guid_v<").and_then(|(_, x)| x.strip_suffix('>')) else { continue };
                // `struct winrt::Windows::Foundation::IAsyncOperation<struct winrt::Foo>`
                let x = x.trim().replace("struct ", "").replace("class ", "").replace("enum ", "").replace("winrt::impl::", "").replace("winrt::", "").replace("::", ".");
                x.trim().to_string()
            } else {
                continue;
            };
            if let Some(g) = img.guid(img.base + rva as u64) {
                out.entry(g).or_insert(name);
            }
        }
    }
    out
}

/// C++ name of a decorated scope; `heap_implements<T>` is T made concrete.
fn class_name(scope: &str) -> String {
    let d = name_only(&format!("??_7{scope}6B@"))
        .and_then(|n| n.rsplit_once("::`vftable'").map(|(c, _)| c.trim_start_matches("const ").to_string()))
        .unwrap_or_else(|| {
            let head = scope.split('@').next().unwrap_or(scope);
            head.strip_prefix("?$").map(|t| format!("{t}<…>")).unwrap_or_else(|| head.to_string())
        });
    let inner = d.strip_prefix("winrt::impl::heap_implements<").and_then(|x| x.strip_suffix('>'));
    inner.map(|x| x.trim().trim_start_matches("struct ").trim_start_matches("class ").to_string()).unwrap_or(d)
}

/// Scopes of framework templates that classes derive from.
fn framework(scope: &str) -> bool {
    ["?$RuntimeClass@", "?$ActivationFactory@", "?$AgileActivationFactory@", "?$implements@", "?$produce", "?$root_implements@", "?$Implements@"].iter().any(|p| scope.starts_with(p))
}

/// The file's classes in the form COM maps give (`atl::AtlClass`): complete objects only,
/// one per name, without the framework bases of classes that answer the same.
/// `mapped`: scopes of classes whose COM map was read.
pub fn implementations(img: &Image, pubs: &Publics, mapped: &BTreeSet<String>) -> Vec<AtlClass> {
    let all = read_file(img, pubs, None);
    convert(img, pubs, all.into_iter().map(|c| c.0).collect(), mapped)
}

fn convert(img: &Image, pubs: &Publics, all: Vec<QiClass>, mapped: &BTreeSet<String>) -> Vec<AtlClass> {
    let starts: BTreeSet<u32> = pubs.by_rva.keys().copied().collect();
    let names = iid_names(img, pubs);
    let iunk = fmt_guid(&IUNKNOWN);
    let keep: Vec<&QiClass> = all
        .iter()
        .filter(|c| !c.fragment() && c.entries.iter().any(|e| e.iid != iunk && e.mask.is_none()))
        .filter(|c| {
            // ATL object wrappers of classes known by their COM map.
            c.scope.strip_prefix("?$").and_then(|s| s.split_once('@')).filter(|_| c.scope.ends_with("@ATL@@")).is_none_or(|(_, arg)| {
                let inner = arg.strip_suffix("@ATL@@").and_then(|a| a.get(1..)).unwrap_or("");
                !mapped.contains(inner) && !c.scope.starts_with("?$CComContainedObject@") && !c.scope.starts_with("?$CComAggObject@") && !c.scope.starts_with("?$CComPolyObject@")
            })
        })
        .collect();
    let answers = |c: &QiClass| -> BTreeSet<(String, Option<i64>)> { c.entries.iter().map(|e| (e.iid.clone(), e.offset)).collect() };
    let own: BTreeSet<_> = keep.iter().filter(|c| !framework(&c.scope)).map(|c| answers(c)).collect();
    let mut done: BTreeSet<String> = BTreeSet::new();
    let mut out: Vec<AtlClass> = Vec::new();
    // `heap_implements<T>` before T.
    let mut keep: Vec<&QiClass> = keep.into_iter().filter(|c| !framework(&c.scope) || !own.contains(&answers(c))).collect();
    keep.sort_by_key(|c| (!c.scope.starts_with("?$heap_implements@"), c.scope.clone()));
    for c in keep {
        let name = class_name(&c.scope);
        if !done.insert(name.clone()) {
            continue;
        }
        let entries = c
            .entries
            .iter()
            .filter(|e| e.mask.is_none())
            .map(|e| {
                // Another object: made by a call (`operator new()`, ...), or held in a field.
                let made = e.other.as_deref().and_then(|o| o.split_once("()")).map(|(f, _)| f.to_string());
                Entry {
                    iid: Some(e.iid.clone()),
                    iid_name: names.get(&e.iid).cloned(),
                    kind: if e.offset.is_some() { "simple" } else if made.is_some() { "tear_off" } else { "aggregate" }.into(),
                    offset: e.offset.map(|o| o as u64),
                    handler: None,
                    via: None,
                }
            })
            .collect();
        let vftables = c
            .vftables
            .iter()
            .filter(|v| v.offset.is_some())
            .map(|v| {
                let (raw, bound) = read_vftable(img, pubs, v.rva, &c.scope, &starts);
                Vft { for_: vftable_for(&format!("??_7{}", v.sym)), offset: v.offset.map(|o| o as u64), slots: vec![], raw, raw_ix: vec![], bound, rva: v.rva }
            })
            .collect();
        let how = if c.styles.len() == 1 && c.styles.contains("QISearch") { "QISearch" } else { "code" };
        out.push(AtlClass { name, how: Some(how.into()), partial: !c.complete(), clsid: None, entries, vftables });
    }
    out
}

/// A COM-style QueryInterface: named so, taking a GUID reference and a `void**`.
fn is_qi(n: &str) -> bool {
    let name = n.trim_start_matches('?').split('@').next().unwrap_or("");
    name.contains("QueryInterface") && n.starts_with('?') && !n.starts_with("??") && (n.contains("U_GUID@@PEAPEAX@Z") || n.contains("uid@") && n.ends_with("PEAPEAX@Z"))
}

/// The QueryInterface in slot 0 of the vftable at `rva`.
fn slot0(e: &Emu, rva: u32) -> Option<u64> {
    let f = e.img.u64(e.img.base + rva as u64)?;
    e.names(f).iter().any(|n| is_qi(n)).then_some(f)
}

/// Offsets of the subobjects whose QueryInterface slots are `slots`: groups of
/// (index, offset), largest first; each group shares an implementation.
fn layout(e: &Emu, slots: &[u64]) -> Vec<Vec<(usize, i64)>> {
    let heads: Vec<Vec<(u64, i64)>> = slots.iter().map(|&s| e.heads(s)).collect();
    let mut left: BTreeSet<usize> = (0..slots.len()).collect();
    let mut out = Vec::new();
    while !left.is_empty() {
        let mut count: BTreeMap<u64, BTreeMap<usize, i64>> = BTreeMap::new();
        for &i in &left {
            for (f, d) in &heads[i] {
                count.entry(*f).or_default().entry(i).or_insert(*d);
            }
        }
        let best = count.into_values().max_by_key(|m| m.len()).unwrap();
        let low = best.values().map(|d| -d).min().unwrap();
        let g: Vec<(usize, i64)> = best.iter().map(|(i, d)| (*i, -d - low)).collect();
        for (i, _) in &g {
            left.remove(i);
        }
        out.push(g);
    }
    out
}

/// The shift that brings most of `b` onto `a`, if one stands out.
fn align(a: &BTreeSet<i64>, b: &BTreeSet<i64>) -> Option<i64> {
    let shifts: BTreeSet<i64> = a.iter().flat_map(|x| b.iter().map(move |y| x - y)).collect();
    let hits = |s: &i64| b.iter().filter(|y| a.contains(&(*y + s))).count();
    let best = shifts.iter().map(hits).max()?;
    let mut top = shifts.iter().filter(|s| hits(s) == best);
    let s = *top.next()?;
    top.next().is_none().then_some(s)
}

pub fn read_file(img: &Image, pubs: &Publics, only: Option<&str>) -> Vec<(QiClass, Vec<Report>)> {
    let mut owners: BTreeMap<&str, BTreeSet<(&str, u32)>> = BTreeMap::new();
    for (&rva, names) in &pubs.by_rva {
        for n in names {
            let Some(s) = n.strip_prefix("??_7") else { continue };
            let Some(i) = s.rfind("@@6B") else { continue };
            if only.is_none_or(|o| s.contains(o)) {
                owners.entry(&s[..i + 2]).or_default().insert((s, rva));
            }
        }
    }
    let owners: Vec<_> = owners.into_iter().collect();
    let starts: BTreeSet<u32> = pubs.by_rva.keys().copied().collect();
    // An interpreter per batch: it caches decoded code.
    owners.par_chunks(100).flat_map_iter(|o| read_classes(&Emu::new(img, pubs), o, &starts)).collect()
}

fn read_classes(e: &Emu, owners: &[(&str, BTreeSet<(&str, u32)>)], starts: &BTreeSet<u32>) -> Vec<(QiClass, Vec<Report>)> {
    let img = e.img;
    let mut out = Vec::new();
    for (scope, vfts) in owners {
        // Vftables without a QueryInterface (C++/WinRT's root_implements, non-COM bases).
        let others: Vec<u32> = vfts.iter().filter(|(_, rva)| slot0(e, *rva).is_none()).map(|v| v.1).collect();
        let vfts: Vec<(&str, u32, u64)> = vfts.iter().filter_map(|&(s, rva)| Some((s, rva, slot0(e, rva)?))).collect();
        if vfts.is_empty() {
            continue;
        }
        let groups = layout(e, &vfts.iter().map(|v| v.2).collect::<Vec<_>>());
        let mut c = QiClass {
            scope: scope.to_string(),
            entries: vec![],
            vftables: vfts.iter().map(|v| QiVft { sym: v.0.to_string(), rva: v.1, offset: None }).collect(),
            forwards: Default::default(),
            any: None,
            stored: None,
            styles: Default::default(),
            runs: 0,
            gaps: Default::default(),
            open: 0,
            states_cut: false,
            open_at: vec![],
            any_other: Default::default(),
            ran: 0,
            total: 0,
            unseen: Default::default(),
            refused: vec![],
        };
        let mut reports = Vec::new();
        let mut main: BTreeSet<i64> = BTreeSet::new();
        let mut placed: HashMap<u32, i64> = HashMap::new();
        for (gi, g) in groups.iter().enumerate().take(4) {
            let mut seeds: Vec<(i64, u64)> = g.iter().map(|&(i, o)| (o, img.base + vfts[i].1 as u64)).collect();
            let &(first, off) = g.iter().min_by_key(|x| x.1).unwrap();
            let mut r = e.explore(vfts[first].2, &seeds, off);
            // A virtual call of the object's own that took the IID: one of the other
            // vftables belongs there, the one whose slot is a query function.
            // (Or the first one of the class's other implementation.)
            let free: Vec<u32> = others.iter().copied().chain(groups.iter().skip(gi + 1).flatten().map(|&(i, _)| vfts[i].1)).collect();
            for _ in 0..3 {
                let place = r.unplaced.iter().find_map(|&(o, slot)| {
                    let fits = |rva: &&u32| {
                        let f = img.u64(img.base + (**rva + 8 * slot as u32) as u64).unwrap_or(0);
                        e.names(f).iter().any(|n| n.contains("QueryInterface") || n.contains("query_interface") || n.contains("GetInterface"))
                    };
                    // Its name may be lost to folding: then the only one long enough.
                    let long = |rva: &&u32| starts.range(**rva + 1..).next().is_none_or(|n| n - **rva > 8 * slot as u32);
                    let one = |v: Vec<&u32>| if let [x] = v[..] { Some(*x) } else { None };
                    let v = one(free.iter().filter(long).filter(fits).collect()).or_else(|| one(free.iter().filter(long).collect()))?;
                    Some((o, img.base + v as u64))
                });
                let Some(p) = place.filter(|p| !seeds.iter().any(|s| s.0 == p.0)) else { break };
                seeds.push(p);
                if gi == 0 {
                    placed.insert((p.1 - img.base) as u32, p.0);
                }
                r = e.explore(vfts[first].2, &seeds, off);
            }
            // The main group's offsets are the object's. Another implementation (an inner
            // IUnknown behind a delegating one) sits where its answers line up best.
            let shift = if gi == 0 {
                for &(i, o) in g {
                    c.vftables[i].offset = Some(o);
                    main.insert(o);
                }
                Some(0)
            } else if let Some(s) = g.iter().find_map(|&(i, o)| Some(placed.get(&vfts[i].1)? - o)) {
                Some(s)
            } else {
                // Interfaces without a vftable yet: a purely forwarding group's are there.
                let iunk = fmt_guid(&IUNKNOWN);
                let bare: BTreeSet<i64> = c.entries.iter().filter(|x| x.iid != iunk).filter_map(|x| x.offset).filter(|o| !main.contains(o)).collect();
                // (Not by IUnknown, which answers with the inner object itself.)
                let hits: BTreeSet<i64> = r.hits.iter().filter(|h| h.iid != IUNKNOWN).filter_map(|h| if let Outcome::Offset(o) = h.outcome { Some(o) } else { None }).collect();
                if hits.is_empty() { align(&bare, &g.iter().map(|x| x.1).collect()) } else { align(&main, &hits) }
            };
            for h in &r.hits {
                let (offset, other) = match &h.outcome {
                    Outcome::Offset(o) => match shift {
                        Some(s) => (Some(o + s), None),
                        None => (None, Some(format!("subobject {gi}+{o}"))),
                    },
                    Outcome::Other(w) => (None, Some(w.clone())),
                };
                let iid = fmt_guid(&h.iid);
                if !c.entries.iter().any(|x| x.iid == iid) {
                    c.entries.push(QiEntry { iid, mask: (h.mask != 0xffff).then_some(h.mask), offset, other, conditional: h.conditional, via: None });
                }
            }
            if let (Some(s), true) = (shift, gi > 0) {
                for &(i, o) in g {
                    c.vftables[i].offset = Some(o + s);
                }
            }
            c.forwards.extend(r.forwards.iter().cloned());
            c.any = c.any.or(r.any);
            c.stored = c.stored.or(r.stored);
            c.add(&r);
            reports.push(r);
        }
        // An aggregatable class hands the query to its controlling unknown; what it answers
        // itself is in another virtual function (`v_InternalQueryInterface`,
        // `PrivateQueryInterface`, `NonDelegatingQueryInterface`).
        if !c.forwards.is_empty() {
            let placed: Vec<(i64, u32)> = c.vftables.iter().filter_map(|v| Some((v.offset?, v.rva))).collect();
            let seeds: Vec<(i64, u64)> = placed.iter().map(|&(o, rva)| (o, img.base + rva as u64)).collect();
            let mut inner: BTreeMap<u64, i64> = BTreeMap::new();
            for &(o, rva) in &placed {
                let end = starts.range(rva + 1..).next().copied().unwrap_or(rva);
                for a in (rva + 8..end).step_by(8) {
                    let f = img.u64(img.base + a as u64).unwrap_or(0);
                    if e.names(f).iter().any(|n| is_qi(n)) && !vfts.iter().any(|v| v.2 == f) {
                        inner.entry(f).or_insert(o);
                    }
                }
            }
            for (f, o) in inner.into_iter().take(4) {
                let r = e.explore(f, &seeds, o);
                let name = e.names(f).iter().find(|n| is_qi(n)).map(|n| n.trim_start_matches('?').split('@').next().unwrap_or(n).to_string());
                for h in &r.hits {
                    let iid = fmt_guid(&h.iid);
                    if !c.entries.iter().any(|x| x.iid == iid) {
                        let (offset, other) = match &h.outcome {
                            Outcome::Offset(o) => (Some(*o), None),
                            Outcome::Other(w) => (None, Some(w.clone())),
                        };
                        c.entries.push(QiEntry { iid, mask: (h.mask != 0xffff).then_some(h.mask), offset, other, conditional: h.conditional, via: name.clone() });
                    }
                }
                c.add(&r);
                reports.push(r);
            }
        }
        // The object starts at its lowest vftable or interface.
        let low = c.vftables.iter().filter_map(|v| v.offset).chain(c.entries.iter().filter_map(|x| x.offset)).min().unwrap_or(0);
        for o in c.vftables.iter_mut().filter_map(|v| v.offset.as_mut()).chain(c.entries.iter_mut().filter_map(|x| x.offset.as_mut())).chain(c.any.as_mut()).chain(c.stored.as_mut()) {
            *o -= low;
        }
        c.refused.retain(|g| !c.entries.iter().any(|x| &x.iid == g));
        out.push((c, reports));
    }
    out
}

pub fn run(corpus: &Path, out: &Path, symbols_dir: &Path, file: Option<&str>, class: Option<&str>, raw: Option<&Path>) -> Result<()> {
    let files = x64_binaries(corpus)?;
    let ords = Ordinals::system(&files);
    let files: Vec<_> = files.into_iter().filter(|f| file.is_none_or(|x| f.path.to_ascii_lowercase().ends_with(x))).collect();
    let done = std::sync::atomic::AtomicUsize::new(0);
    let results: Vec<(QiFile, ImplFile)> = files
            .par_iter()
            .with_max_len(1)
            .filter_map(|f| {
                let data = fs::read(&f.file).ok()?;
                let pdb = pdb_ref(&data)?;
                let pubs = symbols::load(symbols_dir, &pdb).ok()??;
                let img = Image::parse(&data, &ords, None)?;
                let t = std::time::Instant::now();
                let classes: Vec<QiClass> = read_file(&img, &pubs, class).into_iter().map(|c| c.0).collect();
                let mut imp = ImplFile { comp: f.comp.clone(), path: f.path.clone(), classes: vec![], syms: vec![] };
                if class.is_none() {
                    imp.classes = convert(&img, &pubs, classes.clone(), &crate::atl::mapped_scopes(&pubs));
                    imp.pack();
                }
                let n = done.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if n % 500 == 499 {
                    eprintln!("  {}/{}", n + 1, files.len());
                }
                if t.elapsed().as_secs() > 20 {
                    eprintln!("  {}: {} classes, {:.0?}", f.path, classes.len(), t.elapsed());
                }
                (!classes.is_empty()).then(|| (QiFile { comp: f.comp.clone(), path: f.path.clone(), classes }, imp))
            })
            .collect();
    let (files, imps): (Vec<QiFile>, Vec<ImplFile>) = results.into_iter().unzip();
    let mut doc = QiDoc { files };
    let mut imp = ImplDoc { files: imps.into_iter().filter(|f| !f.classes.is_empty()).collect() };
    imp.files.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.comp.cmp(&b.comp)));
    doc.files.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.comp.cmp(&b.comp)));
    if class.is_some() {
        println!("{}", serde_json::to_string_pretty(&doc)?);
        return Ok(());
    }
    eprintln!("{} implementing classes ({} fully searched)", imp.files.iter().map(|f| f.classes.len()).sum::<usize>(), imp.files.iter().flat_map(|f| &f.classes).filter(|c| !c.partial).count());
    let cs = || doc.files.iter().flat_map(|f| &f.classes);
    let iids: HashMap<&str, ()> = cs().flat_map(|c| &c.entries).map(|e| (e.iid.as_str(), ())).collect();
    eprintln!(
        "{} files, {} classes ({} without gaps), {} entries ({} at an offset), {} IIDs, {} runs",
        doc.files.len(),
        cs().count(),
        cs().filter(|c| c.gaps.is_empty()).count(),
        cs().map(|c| c.entries.len()).sum::<usize>(),
        cs().flat_map(|c| &c.entries).filter(|e| e.offset.is_some()).count(),
        iids.len(),
        cs().map(|c| c.runs).sum::<usize>(),
    );
    if let Some(p) = raw {
        fs::write(p, serde_json::to_vec(&doc)?)?;
    }
    fs::write(out, serde_json::to_vec(&imp)?)?;
    Ok(())
}
