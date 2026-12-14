//! What QueryInterface implementations answer, by running them (`emu`).
//!
//! The unit is a class: the vftables its PDB names (`??_7CFoo@@6BIFoo@@@`) whose slot 0 is
//! a COM QueryInterface. Each vftable's slot 0 is run until it reaches the function the
//! class's vftables share; `this` there says where each vftable's subobject sits. Then
//! that QueryInterface is explored on an object holding those vftables (so its virtual
//! calls resolve), which gives the IIDs it answers and their offsets.
//!
//! How complete each search was is recorded with it.
use anyhow::Result;
use commie_assets::Binaries;
use commie_assets::image::Image;
use commie_assets::symbols::Publics;
use commie_core::guid;
use commie_emu::{Emu, Outcome, Report};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub const FILE: &str = "queryinterface.json";

#[derive(Serialize, Deserialize, Default)]
pub struct QiFacts {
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
    /// Base classes' QueryInterfaces in other DLLs that it goes to, and the offset of the
    /// subobject they get.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inherits: Vec<(String, i64)>,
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
        self.refused.extend(r.refused.iter().map(|g| guid::format(g)));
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
            inherits: vec![],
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
                let iunk = guid::format(&IUNKNOWN);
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
                let iid = guid::format(&h.iid);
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
            for (f, o) in &r.inherits {
                if let Some(s) = shift.filter(|_| !c.inherits.iter().any(|x| &x.0 == f)) {
                    c.inherits.push((f.clone(), o + s));
                }
            }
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
                    let iid = guid::format(&h.iid);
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
        // No object is that large: the answer was a made-up pointer or, with several, a table
        // was read past its end (whatever follows it taken for IIDs).
        let far = |x: &QiEntry| x.offset.is_some_and(|o| o.unsigned_abs() > 0x10000);
        match c.entries.iter().filter(|x| far(x)).count() {
            0 => {}
            1 | 2 => c.entries.iter_mut().filter(|x| far(x)).for_each(|x| {
                x.offset = None;
                x.other = Some("unknown address".into());
            }),
            _ => {
                c.entries.retain(|x| !far(x));
                c.gaps.insert("table of unknown length".into());
            }
        }
        // The object starts at its lowest vftable or interface.
        let low = c.vftables.iter().filter_map(|v| v.offset).chain(c.entries.iter().filter_map(|x| x.offset)).min().unwrap_or(0);
        for o in c.vftables.iter_mut().filter_map(|v| v.offset.as_mut()).chain(c.entries.iter_mut().filter_map(|x| x.offset.as_mut())).chain(c.any.as_mut()).chain(c.stored.as_mut()).chain(c.inherits.iter_mut().map(|x| &mut x.1)) {
            *o -= low;
        }
        c.refused.retain(|g| !c.entries.iter().any(|x| &x.iid == g));
        out.push((c, reports));
    }
    out
}

fn read(img: &Image, pubs: &Publics, class: Option<&str>) -> Vec<QiClass> {
    read_file(img, pubs, class).into_iter().map(|c| c.0).collect()
}

fn files(bins: &Binaries, class: Option<&str>) -> Vec<QiFile> {
    bins.scan(|f, img, pubs| {
        let t = std::time::Instant::now();
        let classes = read(img, pubs?, class);
        if t.elapsed().as_secs() > 20 {
            eprintln!("  {}: {} classes, {:.0?}", f.path, classes.len(), t.elapsed());
        }
        (!classes.is_empty()).then(|| QiFile { comp: f.comp.clone(), path: f.path.clone(), classes })
    })
}

/// Print the classes whose vftable symbols contain `class`.
pub fn show(bins: &Binaries, class: &str) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&files(bins, Some(class)))?);
    Ok(())
}

pub fn run(bins: &Binaries, out: &Path) -> Result<()> {
    let files = files(bins, None);
    let cs = || files.iter().flat_map(|f| &f.classes);
    eprintln!(
        "{} files, {} classes ({} without gaps), {} entries ({} at an offset), {} IIDs, {} runs",
        files.len(),
        cs().count(),
        cs().filter(|c| c.gaps.is_empty()).count(),
        cs().map(|c| c.entries.len()).sum::<usize>(),
        cs().flat_map(|c| &c.entries).filter(|e| e.offset.is_some()).count(),
        cs().flat_map(|c| &c.entries).map(|e| &e.iid).collect::<BTreeSet<_>>().len(),
        cs().map(|c| c.runs).sum::<usize>(),
    );
    commie_core::save(out, &QiFacts { files })
}
