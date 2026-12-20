//! The merge: from what each strategy found to one catalog of types.
//!
//! What is trusted for what, best first:
//!
//! | | Names | Vtable | Types |
//! |---|---|---|---|
//! | headers, metadata | yes | exact | declared; metadata adds parameter names |
//! | type libraries | yes | exact, perhaps of an older version | declared, with flags and DISPIDs |
//! | proxies | interfaces' (MIDL's own) | exact length; base within a file | wire types; directions |
//! | registry | interfaces' if they are identifiers | (ignored: `NumMethods` is often wrong) | |
//! | symbols near a GUID | interfaces', by calibrated patterns | | |
//! | implementing classes | methods', by vote | upper bound | the implementation's C++ types |
//!
//! Facts are only read here, never changed; registrations go into the catalog verbatim.
mod activation;
pub mod catalog;
mod classes;
mod components;
mod declared;
mod generics;
mod items;
mod link;
mod naming;
mod reconstruct;
mod registrations;
mod spelling;
mod typelibs;

use anyhow::{Context, Result};
use catalog::{Answer, Catalog, Class, Extent, Found, Interface, Item, Kind, NameEvidence, Proxy, Ref, Shape};
use commie_core::guid::IUNKNOWN;
use commie_facts as facts;
use components::Components;
use items::{Items, rank};
use rayon::prelude::*;
use reconstruct::{Known, Proxied};
use serde::de::DeserializeOwned;
use spelling::{clean, interface_like, placeholder, unqualified};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::time::Instant;

struct Facts {
    headers: facts::headers::HeaderFacts,
    /// The WDK's kernel-mode headers.
    kernel_headers: facts::headers::HeaderFacts,
    winmd: facts::winmd::WinmdFacts,
    typelibs: facts::typelib::TypelibFacts,
    components: facts::components::ComponentFacts,
    registry: facts::registry::RegistryFacts,
    proxies: facts::proxy::ProxyFacts,
    atl: facts::atl::AtlFacts,
    queries: facts::queryinterface::QiFacts,
    activation: facts::activation::ActivationFacts,
    vftables: facts::vftables::VftableFacts,
    symbols: facts::guidsymbols::GuidSymbolFacts,
    references: facts::references::ReferenceFacts,
}

/// (IID, name, why): names that override every other source.
const MANUAL: &[(&str, &str, &str)] = &[(
    commie_core::guid::IUNKNOWN_KM,
    "IUnknown (kernel, punknown.h)",
    "The WDK’s km/punknown.h, which PortCls and kernel-mode audio drivers use, defines IID_IUnknown with 0xc0 two bytes late: \
     {00000000-0000-0000-0000-C00000000046} rather than COM’s {00000000-0000-0000-C000-000000000046}.",
)];

/// A strategy's document; nothing, if it wasn't run.
fn read<T: DeserializeOwned + Default>(dir: &Path, file: &str) -> Result<T> {
    let p = dir.join(file);
    if !p.exists() {
        eprintln!("no {}: merging without it", p.display());
        return Ok(T::default());
    }
    commie_core::load(&p)
}

impl Facts {
    fn load(dir: &Path) -> Result<Facts> {
        std::thread::scope(|s| {
            let vftables = s.spawn(|| read(dir, facts::vftables::FILE));
            let queries = s.spawn(|| read(dir, facts::queryinterface::FILE));
            let references = s.spawn(|| read(dir, facts::references::FILE));
            let registry = s.spawn(|| read(dir, facts::registry::FILE));
            let headers = s.spawn(|| read(dir, facts::headers::FILE));
            Ok(Facts {
                winmd: read(dir, facts::winmd::FILE)?,
                typelibs: read(dir, facts::typelib::FILE)?,
                components: read(dir, facts::components::FILE)?,
                proxies: read(dir, facts::proxy::FILE)?,
                atl: read(dir, facts::atl::FILE)?,
                activation: read(dir, facts::activation::FILE)?,
                symbols: read(dir, facts::guidsymbols::FILE)?,
                headers: headers.join().unwrap()?,
                kernel_headers: read(dir, facts::headers::KERNEL_FILE)?,
                registry: registry.join().unwrap()?,
                queries: queries.join().unwrap()?,
                vftables: vftables.join().unwrap()?,
                references: references.join().unwrap()?,
            })
        })
    }
}

struct Clock(Instant);

impl Clock {
    fn lap(&mut self, what: &str) {
        eprintln!("[{:5.1}s] {what}", self.0.elapsed().as_secs_f64());
        self.0 = Instant::now();
    }
}

/// Sort items by kind and name, so that ids follow what people look for first.
fn sort(items: &mut Vec<Item>) {
    let mut order: Vec<usize> = (0..items.len()).collect();
    order.sort_by_cached_key(|&i| (items[i].kind(), items[i].name.to_ascii_lowercase(), items[i].name.clone(), items[i].guid.clone(), i));
    let mut to = vec![0u32; items.len()];
    for (new, &old) in order.iter().enumerate() {
        to[old] = new as u32;
    }
    let mut old: Vec<Option<Item>> = std::mem::take(items).into_iter().map(Some).collect();
    items.extend(order.iter().map(|&i| old[i].take().unwrap()));
    for e in items.iter_mut() {
        for b in e.interface.iter_mut().flat_map(|f| &mut f.bases) {
            b.item = b.item.map(|i| to[i as usize]);
        }
        e.proxy_for.iter_mut().for_each(|i| *i = to[*i as usize]);
        e.proxy_for.sort();
    }
}

/// `{iid}*` in wire types -> the interface's name, where it has one.
fn name_types(i: usize, f: &mut Interface, items: &[Item], ids: &HashMap<String, u32>, links: &mut Vec<(usize, String, u32)>) {
    for t in f.methods.iter_mut().flat_map(|m| m.params.iter_mut().map(|p| &mut p.ty).chain(&mut m.ret)) {
        let mut out = String::new();
        let mut rest = t.as_str();
        while let Some((before, after)) = rest.split_once('{') {
            out.push_str(before);
            let Some((g, after)) = after.split_once('}') else {
                out.push('{');
                rest = after;
                continue;
            };
            match ids.get(g).filter(|&&id| items[id as usize].name_rank != rank::NONE) {
                Some(&id) => {
                    out.push_str(&items[id as usize].name);
                    links.push((i, items[id as usize].name.clone(), id));
                }
                None => out.push_str(&format!("{{{g}}}")),
            }
            rest = after;
        }
        out.push_str(rest);
        *t = out;
    }
}

fn interface_ids(items: &[Item]) -> HashMap<String, u32> {
    let mut out = HashMap::new();
    for (i, e) in items.iter().enumerate().filter(|(_, e)| e.kind().is_interface()) {
        if let Some(g) = &e.guid {
            out.entry(g.clone()).or_insert(i as u32);
        }
    }
    out
}

/// Whether a reconstructed vtable can be the declared one: no method contradicts it, and at
/// least half of those the interface adds are known to agree.
fn fits_declaration(items: &[Item], declared: u32, made: u32) -> bool {
    let (Some(d), Some(m)) = (&items[declared as usize].interface, &items[made as usize].interface) else { return false };
    let length = match m.extent {
        Extent::Exact | Extent::Likely => m.slots == d.slots,
        Extent::AtMost => m.slots >= d.slots,
        Extent::Unknown => false,
    };
    let names: HashMap<u32, &str> = catalog::vtable(items, made).into_iter().filter(|(_, m)| !m.name.is_empty()).map(|(_, m)| (m.slot, m.name.as_str())).collect();
    let same = |m: &catalog::Method| names.get(&m.slot).map(|n| n.eq_ignore_ascii_case(&m.name));
    let agree = d.methods.iter().filter(|m| same(m) == Some(true)).count();
    length && agree > 0 && agree * 2 >= d.methods.len() && catalog::vtable(items, declared).iter().all(|(_, m)| same(m) != Some(false))
}

/// Declarations whose IID no header gives, and on which binaries disagree: different interfaces
/// of one name (MAPI's and CDO's `IMessage`), or one whose IID changed (`ITextHost`). Each IID of
/// that name whose reconstruction fits the declaration gets it; none is preferred, so the
/// item without an IID stays what derived interfaces refer to.
fn declare_by_shape(items: &mut [Item]) {
    let mut by_name: HashMap<&str, (Vec<u32>, Vec<u32>)> = HashMap::new();
    for (i, e) in items.iter().enumerate().filter(|(_, e)| e.kind() == Kind::Interface) {
        let Some(f) = &e.interface else { continue };
        match (&e.guid, f.shape) {
            (None, Shape::Declared) if !e.headers.is_empty() => by_name.entry(&e.name).or_default().0.push(i as u32),
            // (Only a name that the IID's own symbol gives, not one guessed by a pattern.)
            (Some(_), Shape::Proxy | Shape::Implementations) if e.name_from.as_ref().is_some_and(|n| n.rule == "symbol") => by_name.entry(&e.name).or_default().1.push(i as u32),
            _ => {}
        }
    }
    let mut found: Vec<(u32, u32)> = Vec::new();
    for (declared, made) in by_name.values() {
        if let [d] = declared[..] {
            found.extend(made.iter().filter(|&&m| fits_declaration(items, d, m)).map(|&m| (d, m)));
        }
    }
    found.sort();
    for &(d, m) in &found {
        let d = &items[d as usize];
        let (interface, headers, sources, aliases) = (d.interface.clone(), d.headers.clone(), d.sources.clone(), d.aliases.clone());
        let e = &mut items[m as usize];
        eprintln!("{} {} has the vtable that {} declares", e.name, e.guid.as_deref().unwrap_or(""), headers[0].0);
        (e.interface, e.headers) = (interface, headers);
        let own = std::mem::replace(&mut e.sources, sources);
        own.iter().for_each(|s| e.source(s));
        aliases.iter().for_each(|a| e.alias(a));
    }
}

/// Interface shapes: directions for declared ones, everything for the others.
fn shapes(items: &mut [Item], files: &[classes::File], proxies: &HashMap<&str, Proxied>, hints: &registrations::Hints, macros: &HashSet<&str>) {
    link::bases(items);
    let ids = interface_ids(items);
    // Known lengths.
    let mut len: HashMap<String, usize> = HashMap::new();
    let mut declared: Vec<reconstruct::Declared> = Vec::new();
    for (g, &i) in &ids {
        let e = &items[i as usize];
        if e.interface.as_ref().is_some_and(|f| f.slots > 0) {
            let vt = catalog::vtable(items, i);
            len.insert(g.clone(), vt.len());
            let complete = vt.iter().enumerate().all(|(k, m)| m.1.slot as usize == k);
            if complete && vt.len() > 3 && !e.headers.is_empty() {
                let base = e.interface.as_ref().and_then(|f| f.bases.first()).and_then(|b| items[b.item? as usize].guid.clone());
                declared.push((g.clone(), base, vt.iter().map(|m| (m.1.name.clone(), e.winrt.is_none().then(|| m.1.params.iter().map(|p| p.ty.clone()).collect()))).collect()));
            }
        }
    }
    for (g, p) in proxies {
        len.entry(g.to_string()).or_insert(p.iface.methods as usize);
    }
    let mut named: HashMap<String, Vec<String>> = HashMap::new();
    for (g, &i) in &ids {
        let e = &items[i as usize];
        for n in std::iter::once(&e.name).chain(&e.aliases) {
            named.entry(n.clone()).or_default().push(g.clone());
        }
    }
    let pairs = reconstruct::pairings(files, &len, &named);
    let is_winrt = |e: &Item| e.name.split_once('.').is_some() && interface_like(unqualified(&e.name)) && !unqualified(&e.name).ends_with("Handler");
    let winrt: HashSet<String> = ids.iter().filter(|(_, i)| is_winrt(&items[**i as usize])).map(|(g, _)| g.clone()).collect();
    let complete: HashSet<String> = ids
        .iter()
        .filter(|(_, i)| {
            let e = &items[**i as usize];
            e.interface.as_ref().is_some_and(|f| f.shape == Shape::Declared) && (!e.headers.is_empty() || e.winrt.is_some())
        })
        .map(|(g, _)| g.clone())
        .collect();
    let exact = HashSet::new();
    let known = Known { macros, winrt: &winrt, len: &len, registered_base: &hints.bases, complete: &complete, bounded: &exact };
    reconstruct::calibrate(&declared, proxies, &pairs, &known);

    let mut todo: Vec<(&String, u32)> = ids.iter().map(|(g, i)| (g, *i)).filter(|(_, i)| items[*i as usize].interface.is_none()).collect();
    todo.sort();
    let infer_all = |known: &Known| -> Vec<(u32, Interface)> {
        todo.par_iter().filter_map(|(g, i)| Some((*i, reconstruct::infer(g, proxies.get(g.as_str()), pairs.get(g.as_str()).map(Vec::as_slice).unwrap_or(&[]), known)?))).collect()
    };
    // A length doesn't depend on the base, so once every length is known (if only as an upper
    // bound), interfaces that share a vtable with a reconstructed one can derive from it:
    // IAllocatorMXF from IMXF, if no header said so.
    let mut len = len.clone();
    let round1 = infer_all(&known);
    for (i, f) in &round1 {
        len.entry(items[*i as usize].guid.clone().unwrap()).or_insert(f.slots as usize);
    }
    // (Proxies count exactly.)
    let bounded: HashSet<String> = round1.iter().filter(|(_, f)| f.shape == Shape::Implementations).map(|(i, _)| items[*i as usize].guid.clone().unwrap()).filter(|g| !known.len.contains_key(g)).collect();
    let first: HashMap<String, &Interface> = round1.iter().map(|(i, f)| (items[*i as usize].guid.clone().unwrap(), f)).collect();
    // A slot's name, as the first round gives it: the interface's own vote, else its base's.
    let named = |mut g: String, slot: u32| -> Option<String> {
        for _ in 0..64 {
            let Some(f) = first.get(&g) else {
                let (_, m) = catalog::vtable(items, *ids.get(&g)?).into_iter().find(|(_, m)| m.slot == slot)?;
                return Some(m.name.clone()).filter(|n| !n.is_empty());
            };
            match f.methods.iter().find(|m| m.slot == slot) {
                Some(m) => return Some(m.name.clone()).filter(|n| !n.is_empty()),
                None => g = f.bases.first()?.guid.clone()?,
            }
        }
        None
    };
    let made: Vec<(u32, Interface)> = infer_all(&Known { len: &len, bounded: &bounded, ..known })
        .into_iter()
        .map(|(i, f)| {
            let own = first[items[i as usize].guid.as_ref().unwrap()];
            // It refines the first round's base: that one is among its bases.
            let refines = |mut b: String| {
                while Some(&b) != own.bases[0].guid.as_ref() {
                    let Some(next) = first.get(&b).and_then(|f| f.bases.first()?.guid.clone()) else { return false };
                    b = next;
                }
                true
            };
            match f.bases[0].guid.clone() {
                Some(b) if first.contains_key(&b) && !(refines(b.clone()) && reconstruct::agrees(own, len[&b] as u32, |s| named(b.clone(), s))) => (i, own.clone()),
                _ => (i, f),
            }
        })
        .collect();
    let mut links = Vec::new();
    let mut counts: HashMap<(Shape, Extent), usize> = HashMap::new();
    for (i, mut f) in made {
        *counts.entry((f.shape, f.extent)).or_default() += 1;
        name_types(i as usize, &mut f, items, &ids, &mut links);
        let e = &mut items[i as usize];
        for m in f.methods.iter_mut().filter(|m| m.name == "~") {
            m.name = format!("~{}", unqualified(&e.name));
        }
        e.interface = Some(f);
    }
    for (i, n, id) in links {
        items[i].links.insert(n, id);
    }
    let mut counts: Vec<String> = counts.iter().map(|((s, e), n)| format!("{n} {s:?}/{e:?}")).collect();
    counts.sort();
    eprintln!("reconstructed: {}", counts.join(", "));

    // A base that nothing describes is at least an IUnknown.
    let based: HashSet<String> = items.iter().filter_map(|e| e.interface.as_ref()).filter(|f| f.shape != Shape::Declared).filter_map(|f| f.bases[0].guid.clone()).collect();
    for g in based {
        let Some(&i) = ids.get(&g) else { continue };
        items[i as usize].interface.get_or_insert_with(|| Interface {
            bases: vec![Ref::new("IUnknown", Some(IUNKNOWN.into()))],
            slots: 3,
            extent: Extent::Unknown,
            shape: Shape::Implementations,
            ..Default::default()
        });
    }
    // Reconstructed bases are known by IID; slots that turn out to be described there go.
    for i in 0..items.len() {
        let Some(b) = items[i].interface.as_ref().filter(|f| f.shape != Shape::Declared).and_then(|f| f.bases.first()).cloned() else { continue };
        let Some(&id) = b.guid.as_ref().and_then(|g| ids.get(g)) else { continue };
        let (name, slots) = (items[id as usize].name.clone(), items[id as usize].interface.as_ref().map_or(0, |f| f.slots));
        let f = items[i].interface.as_mut().unwrap();
        (f.bases[0].name, f.bases[0].item) = (name, Some(id));
        f.methods.retain(|m| !(m.inherited && m.slot < slots));
    }

    declare_by_shape(items);

    // The proxy knows the directions of what headers declare without annotations in the PDB.
    let mut directed = 0;
    for (g, p) in proxies {
        let Some(f) = ids.get(*g).and_then(|&i| items[i as usize].interface.as_mut()).filter(|f| f.shape == Shape::Declared) else { continue };
        if f.slots != p.iface.methods {
            continue;
        }
        for m in &mut f.methods {
            let Some(w) = (m.slot as usize).checked_sub(3).and_then(|k| p.iface.procs.get(k)?.as_ref()) else { continue };
            let types: Vec<&str> = m.params.iter().map(|q| q.ty.as_str()).collect();
            if !types.is_empty() && m.params.iter().all(|q| q.attrs.is_empty()) && !p.iface.names.contains_key(&m.slot) && reconstruct::fits_wire(&w.params, &types) {
                m.params.iter_mut().zip(&w.params).for_each(|(q, w)| q.attrs = w.attrs.clone());
                directed += 1;
            }
        }
    }
    eprintln!("{directed} declared methods got their parameters' directions from proxies");
}

/// The class table, by item ids; names for classes with a CLSID nothing else knows.
fn implementations(files: &[classes::File], made: &activation::Links, comps: &mut Components, items: &[Item]) -> Vec<Class> {
    let ids = interface_ids(items);
    let coclass: HashMap<&str, u32> = items.iter().enumerate().filter(|(_, e)| e.kind() == Kind::Coclass).filter_map(|(i, e)| Some((e.guid.as_deref()?, i as u32))).collect();
    // Names an interface may be spelled with in a vftable symbol.
    let mut out = Vec::new();
    for (fi, f) in files.iter().enumerate() {
        for (ci, c) in f.classes.iter().enumerate() {
            let at = |o: u64| -> Vec<&str> {
                let here = c.entries.iter().filter_map(|e| e.own()).filter(|e| e.1 == o).filter_map(|e| ids.get(e.0));
                here.flat_map(|&i| std::iter::once(&items[i as usize].name).chain(&items[i as usize].aliases)).map(String::as_str).collect()
            };
            let coclasses: Vec<u32> = made.clsids(fi, ci, c).into_iter().filter_map(|g| coclass.get(g)).copied().collect();
            // ATL answers IUnknown before it looks at the map, with the first entry's subobject.
            let unknown = c.entries.first().filter(|e| c.found == Found::ComMap && e.kind == "simple" && e.via.is_none());
            let unknown = unknown.filter(|_| c.entries.iter().all(|e| e.iid != Some(IUNKNOWN)));
            let unknown = unknown.map(|e| classes::Entry { iid: Some(IUNKNOWN), kind: "simple", offset: e.offset, handler: None, via: None });
            let interfaces = unknown
                .iter()
                .chain(&c.entries)
                .map(|e| {
                    let id = e.iid.and_then(|g| ids.get(g)).copied();
                    // IUnknown's slots are the wrapper's; the rest are the class's own.
                    let functions = e
                        .own()
                        .and_then(|(_, o)| c.vftable_at(o, &at(o)))
                        .map(|v| {
                            let n = id.and_then(|i| items[i as usize].interface.as_ref()).map_or(v.slots.len(), |f| f.slots as usize);
                            v.slots.iter().take(n).skip(3).map(|s| s.and_then(classes::readable)).collect()
                        })
                        .unwrap_or_default();
                    Answer { interface: id, kind: e.kind.into(), offset: e.offset, handler: e.handler.clone(), via: e.via.map(|v| if v.ends_with("@@") { classes::class_name(v) } else { v.into() }), functions }
                })
                .collect();
            out.push(Class { id: c.id.clone(), name: c.name.clone(), component: comps.get(f.comp), file: f.path.into(), vftable: c.main_vftable().map(|v| v.rva), found: c.found, coclasses, partial: c.partial, interfaces });
        }
    }
    out
}

pub fn run(dir: &Path, out: &Path) -> Result<()> {
    let start = Instant::now();
    let mut clock = Clock(start);
    let facts = Facts::load(dir).with_context(|| format!("facts in {}", dir.display()))?;
    clock.lap("facts read");
    let catalog = merge(&facts, &mut clock);
    commie_core::save(out, &catalog)?;
    clock.lap("catalog written");
    eprintln!("{} items, {} classes; {:.1}s in all", catalog.items.len(), catalog.classes.len(), start.elapsed().as_secs_f64());
    // (Dropping gigabytes of small strings takes seconds.)
    std::mem::forget((facts, catalog));
    Ok(())
}

fn merge(facts: &Facts, clock: &mut Clock) -> Catalog {
    let build = &facts.components.build;
    let source = format!("win:{build}");
    let mut comps = Components::new(&facts.components);
    let mut items = Items::default();

    // What is declared.
    declared::headers(&facts.headers, &facts.symbols, &mut items);
    declared::headers(&facts.kernel_headers, &facts.symbols, &mut items);
    declared::metadata(&facts.winmd, &facts.headers.sdk_version, &mut items);
    let mut uses: HashMap<(&str, String), u32> = HashMap::new();
    for (s, g) in facts.symbols.files.iter().flat_map(|f| &f.symbols) {
        if let Some(n) = spelling::own_name(s) {
            *uses.entry((g, n)).or_default() += 1;
        }
    }
    declared::unite(&mut items, |g, n| uses.get(&(g, n.to_string())).copied().unwrap_or(0));
    typelibs::merge(&facts.typelibs, &mut items);
    clock.lap("declared types");

    // What Windows registers and marshals.
    let hints = registrations::merge(&facts.registry, build, &mut comps, &mut items);
    let proxies = reconstruct::proxied(&facts.proxies);
    for f in &facts.proxies.files {
        for p in &f.interfaces {
            let name = p.name.as_deref().map(clean);
            let i = items.interface_called(&p.iid, name.as_deref()).unwrap_or_else(|| items.interface_or_new(&p.iid));
            let component = comps.get(&f.comp);
            let e = &mut items.all[i];
            e.source(&source);
            let row = Proxy { component, file: f.path.clone(), idl: p.idl.clone(), methods: p.methods };
            if !e.proxies.contains(&row) {
                e.proxies.push(row);
            }
            if let Some(n) = &name {
                e.propose(n, rank::PROXY);
            }
        }
    }
    declared::constants(&facts.headers, &mut items);
    declared::constants(&facts.kernel_headers, &mut items);
    clock.lap("registrations and proxies");

    // What its classes implement.
    let mut files = classes::read(&facts.atl, &facts.queries, &facts.vftables);
    let made = activation::links(&mut files, &facts.activation);
    clock.lap("classes");
    // Nameless coclasses, and what their class is called.
    let mut after_class: BTreeMap<usize, String> = BTreeMap::new();
    for (fi, f) in files.iter().enumerate() {
        for e in f.classes.iter().flat_map(|c| &c.entries) {
            if let Some(g) = e.iid {
                let i = items.interface_or_new(g);
                items.all[i].source(&source);
            }
        }
        for (ci, c) in f.classes.iter().enumerate() {
            for g in made.clsids(fi, ci, c) {
                let i = items.find(g, |k| k == Kind::Coclass).unwrap_or_else(|| items.add(Kind::Coclass, placeholder("CLSID", g), rank::NONE, Some(g.into())));
                let e = &mut items.all[i];
                e.source(&source);
                if made.unsure.contains(g) || !matches!(c.id, catalog::ClassId::Symbol(_)) {
                    continue;
                }
                let name = c.name.as_str();
                if e.name_rank == rank::NONE {
                    after_class.entry(i).or_insert_with(|| name.to_string());
                } else {
                    e.alias(name);
                }
            }
        }
    }
    let known: HashMap<String, Vec<String>> = items
        .all
        .iter()
        .filter(|e| e.kind().is_interface())
        .filter_map(|e| {
            // (Descriptions aren't names to compare with.)
            let names = std::iter::once(&e.name).chain(&e.aliases).filter(|n| e.is_named() && interface_like(unqualified(n)) || e.name_rank <= rank::TYPELIB);
            Some((e.guid.clone()?, names.cloned().collect()))
        })
        .collect();
    let mut by_symbols = [0, 0];
    for (g, n) in naming::decide(&files, &facts.symbols, &facts.references, &known) {
        let i = items.interface_or_new(&g);
        let e = &mut items.all[i];
        by_symbols[(n.rule == "symbol") as usize] += 1;
        let name = clean(&n.name);
        e.source(&source);
        e.propose(&name, rank::SYMBOLS);
        n.others.iter().for_each(|o| e.alias(o));
        if e.name == name {
            e.name_from = Some(NameEvidence { rule: n.rule, votes: n.votes, of: n.of, note: None, hints: n.hints, against: n.against });
        }
    }
    // Names their own symbols get wrong, or that would pass for another interface's.
    // (Over the header's own name, too: punknown.h calls it IUnknown.)
    for &(g, name, note) in MANUAL {
        if let Some(i) = items.interface(g) {
            let e = &mut items.all[i];
            if e.name != name {
                let old = std::mem::replace(&mut e.name, name.into());
                e.aliases.retain(|a| a != name);
                e.alias(&old);
            }
            e.name_rank = rank::DECLARED;
            e.name_from = Some(NameEvidence { rule: "manual".into(), votes: 1, of: 1, note: Some(note.into()), ..Default::default() });
        }
    }
    // Type libraries' names aren't always those that binaries use (`Recordset` / `IDAORecordsetW`).
    for (g, n) in uses.keys() {
        if let Some(i) = items.interface(g).filter(|&i| items.all[i].name_rank == rank::TYPELIB) {
            items.all[i].alias(n);
        }
    }
    // Classes that only a symbol of their CLSID names.
    for (s, g) in facts.symbols.files.iter().flat_map(|f| &f.symbols) {
        let Some(n) = s.trim_start_matches('?').strip_prefix("CLSID_") else { continue };
        if let Some(i) = items.find(g, |k| k == Kind::Coclass) {
            let e = &mut items.all[i];
            if e.name_rank == rank::NONE {
                e.propose(n.split('@').next().unwrap_or(n), rank::SYMBOLS);
            }
        }
    }
    for (i, n) in after_class {
        let e = &mut items.all[i];
        if e.name_rank == rank::NONE {
            e.propose(&n, rank::SYMBOLS);
        } else {
            e.alias(&n);
        }
    }
    generics::merge(&facts.winmd, &facts.headers.sdk_version, &mut items);
    registrations::name_stub_classes(&mut items);
    declared::fold_iids(&mut items);
    eprintln!("names from symbols: {} by the IID's own, {} by patterns", by_symbols[1], by_symbols[0]);
    clock.lap("names");

    let mut items = items.all;
    sort(&mut items);
    shapes(&mut items, &files, &proxies, &hints, &facts.headers.aw_macros.iter().map(String::as_str).collect());
    clock.lap("shapes");
    let classes = implementations(&files, &made, &mut comps, &items);
    link::signatures(&mut items);
    clock.lap("links");

    let unnamed = items.iter().filter(|e| e.kind() == Kind::Interface && e.name_rank == rank::NONE).count();
    let shapeless = items.iter().filter(|e| e.kind() == Kind::Interface && e.interface.is_none()).count();
    let total = items.iter().filter(|e| e.kind() == Kind::Interface).count();
    eprintln!("{total} interfaces: {unnamed} unnamed, {shapeless} without a vtable");
    std::mem::forget(files);
    Catalog { sdk: facts.headers.sdk_version.clone(), build: build.clone(), components: comps.used, items, classes }
}

#[cfg(test)]
mod tests {
    use super::*;
    use catalog::Method;

    fn item(guid: Option<&str>, shape: Shape, extent: Extent, slots: u32, methods: &[&str]) -> Item {
        let methods = methods.iter().enumerate().map(|(i, n)| Method { slot: 3 + i as u32, name: n.to_string(), ..Default::default() }).collect();
        Item {
            kind: Some(Kind::Interface),
            name: "IFoo".into(),
            guid: guid.map(String::from),
            headers: if guid.is_none() { vec![("um/foo.h".into(), 1)] } else { vec![] },
            name_from: guid.map(|_| NameEvidence { rule: "symbol".into(), votes: 1, of: 1, ..Default::default() }),
            interface: Some(Interface { methods, slots, extent, shape, ..Default::default() }),
            ..Default::default()
        }
    }

    /// Every IID that fits the declaration gets it, and only those.
    #[test]
    fn declared_by_shape() {
        use Extent::*;
        let made = |g, extent, slots, methods: &[&str]| item(Some(g), Shape::Implementations, extent, slots, methods);
        let mut items = vec![
            item(None, Shape::Declared, Exact, 7, &["A", "B", "C", "D"]),
            made("same", Likely, 7, &["A", "B", "C", "D"]),
            made("half", AtMost, 8, &["A", "", "C", "", "Own"]),
            made("other", Likely, 7, &["A", "B", "C", "X"]),
            made("longer", Likely, 8, &["A", "B", "C", "D", "E"]),
            made("shorter", AtMost, 6, &["A", "B", "C"]),
            made("vague", AtMost, 7, &["A", "", "", ""]),
        ];
        declare_by_shape(&mut items);
        let got: Vec<&str> = items.iter().filter(|e| !e.headers.is_empty()).filter_map(|e| e.guid.as_deref()).collect();
        assert_eq!(got, ["same", "half"]);
        assert_eq!(items[2].interface.as_ref().unwrap().slots, 7);
    }
}
