//! Merge ATL classes (`commie win-impl`) into site entities.
//!
//! A coclass whose CLSID an ATL object map names gets an `atl` list: per
//! implementing binary, the C++ class and its COM map (the interfaces its
//! QueryInterface answers, how, and at which offset), with the functions
//! implementing each interface's methods where the class's vftable is known.
//! Interfaces get `implementers`: the ATL classes whose COM map lists them.

use crate::atl::ImplDoc;
use crate::names::{self, NameDoc};
use crate::site::{Entity, slot};
use crate::winreg::WinReg;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Rows kept per interface (IUnknown-like interfaces have thousands).
const MAX_IMPLEMENTERS: usize = 300;

#[derive(Serialize)]
struct Row<'a> {
    bits: u8,
    comp: u32,
    file: &'a str,
    class: &'a str,
    interfaces: Vec<Value>,
}

fn add_source(e: &mut Entity, s: &str) {
    let s = json!(s);
    match e.body.get_mut("sources") {
        Some(Value::Array(a)) => {
            if !a.contains(&s) {
                a.push(s);
            }
        }
        _ => {
            e.body.insert("sources".into(), json!([s]));
        }
    }
}

pub fn merge(doc: &ImplDoc, names: &NameDoc, wr: &WinReg, ents: &mut Vec<Entity>, by_guid: &mut HashMap<String, usize>, by_name: &mut HashMap<String, usize>) {
    let source = format!("win:{}", wr.build);
    let comp_idx: HashMap<&str, u32> = wr.components.iter().enumerate().map(|(i, c)| (c.id.as_str(), i as u32)).collect();
    let mut iface: HashMap<String, usize> = HashMap::new();
    let mut coclass: HashMap<String, usize> = HashMap::new();
    for (i, e) in ents.iter().enumerate() {
        match (&e.guid, e.kind) {
            (Some(g), "interface" | "dispinterface") => {
                iface.entry(g.clone()).or_insert(i);
            }
            (Some(g), "coclass") => {
                coclass.entry(g.clone()).or_insert(i);
            }
            _ => {}
        }
    }
    // IIDs that nothing else describes or names: those implementations answer, and those only
    // asked for, if their symbols name them.
    let known: HashMap<String, Vec<String>> = iface
        .iter()
        .map(|(g, &i)| (g.clone(), std::iter::once(&ents[i].name).chain(&ents[i].aliases).filter(|n| !n.starts_with("IID {")).cloned().collect()))
        .collect();
    let mut named = names::decide(names, doc, &known);
    let answered: BTreeSet<&str> = doc.files.iter().flat_map(|f| &f.classes).flat_map(|c| &c.entries).filter_map(|e| e.iid.as_deref()).collect();
    let mut asked: BTreeSet<String> = named.keys().cloned().collect();
    asked.extend(answered.iter().map(|g| g.to_string()));
    let (mut new_ifaces, mut with_name, mut renamed) = (0, 0, 0);
    for g in asked {
        let n = named.remove(&g);
        let i = match iface.get(&g) {
            Some(&i) => {
                let Some(n) = &n else { continue };
                ents[i].name = n.name.clone();
                renamed += 1;
                i
            }
            None => {
                let name = n.as_ref().map(|n| n.name.clone()).unwrap_or_else(|| format!("IID {{{}}}", g.to_ascii_uppercase()));
                let mut e = Entity::new("interface", name);
                e.guid = Some(g.clone());
                e.body.insert("sources".into(), json!([source]));
                let i = ents.len();
                by_guid.entry(g.clone()).or_insert(i);
                iface.insert(g.clone(), i);
                ents.push(e);
                new_ifaces += 1;
                with_name += n.is_some() as usize;
                i
            }
        };
        by_name.entry(ents[i].name.clone()).or_insert(i);
        if let Some(n) = n {
            ents[i].body.insert("name_from".into(), json!(n));
        }
    }

    // Names an interface may be spelled with in a vftable symbol (C++ / ABI / dotted),
    // and its vtable length.
    let spell: HashMap<usize, Vec<String>> = iface
        .values()
        .map(|&i| {
            let e = &ents[i];
            let mut v = vec![e.name.clone()];
            for a in &e.aliases {
                v.push(a.strip_prefix("ABI::").map(|x| x.replace("::", ".")).unwrap_or_else(|| a.clone()));
            }
            (i, v)
        })
        .collect();
    let vtl: HashMap<usize, usize> = iface.values().filter_map(|&i| Some((i, ents[i].body.get("vtable")?.as_array()?.len()))).collect();
    let spellings = |i: usize| spell[&i].clone();
    let vt_len = |i: usize| vtl.get(&i).copied();

    let mut atl_rows: BTreeMap<usize, Vec<Row>> = BTreeMap::new();
    let mut implementers: BTreeMap<usize, Vec<Value>> = BTreeMap::new();
    let mut created = 0;
    let (mut classes, mut with_impl) = (0, 0);
    for f in &doc.files {
        let Some(&comp) = comp_idx.get(f.comp.as_str()) else { continue };
        for c in &f.classes {
            classes += 1;
            // Interface names present at each offset, to find the vftable there.
            let mut at: BTreeMap<u64, Vec<String>> = BTreeMap::new();
            for e in &c.entries {
                if let (Some(off), Some(i)) = (e.offset, e.iid.as_ref().and_then(|g| iface.get(g))) {
                    if e.kind == "simple" {
                        at.entry(off).or_default().extend(spellings(*i));
                    }
                }
            }
            let mut rows = Vec::new();
            for e in &c.entries {
                let mut m = serde_json::Map::new();
                if let Some(g) = &e.iid {
                    m.insert("iid".into(), json!(g));
                }
                m.insert("kind".into(), json!(e.kind));
                for (k, v) in [("offset", e.offset.map(|o| json!(o))), ("handler", e.handler.as_ref().map(|h| json!(h))), ("via", e.via.as_ref().map(|v| json!(v)))] {
                    if let Some(v) = v {
                        m.insert(k.into(), v);
                    }
                }
                let ii = e.iid.as_ref().and_then(|g| iface.get(g)).copied();
                if let (Some(off), "simple", Some(ii)) = (e.offset, e.kind.as_str(), ii) {
                    let names: Vec<&str> = at.get(&off).map(|v| v.iter().map(String::as_str).collect()).unwrap_or_default();
                    if let Some(v) = c.vftable_at(off, &names) {
                        let n = vt_len(ii).unwrap_or(v.slots.len()).min(v.slots.len());
                        // IUnknown's slots are the wrapper's; the rest are the class's own.
                        if n > 3 {
                            m.insert("impl".into(), json!(v.slots[3..n]));
                            with_impl += 1;
                        }
                    }
                }
                if let Some(ii) = ii {
                    let list = implementers.entry(ii).or_default();
                    let mut r = json!({"class": c.name, "file": f.path, "kind": e.kind, "how": c.how.as_deref().unwrap_or("COM map")});
                    if let Some(g) = &c.clsid {
                        r["clsid"] = json!(g);
                    }
                    list.push(r);
                }
                rows.push(Value::Object(m));
            }
            let Some(clsid) = &c.clsid else { continue };
            let ci = match coclass.get(clsid) {
                Some(&i) => i,
                None => {
                    created += 1;
                    let mut e = Entity::new("coclass", c.name.clone());
                    e.guid = Some(clsid.clone());
                    let i = ents.len();
                    by_guid.entry(clsid.clone()).or_insert(i);
                    by_name.entry(e.name.clone()).or_insert(i);
                    coclass.insert(clsid.clone(), i);
                    ents.push(e);
                    i
                }
            };
            atl_rows.entry(ci).or_default().push(Row { bits: 64, comp, file: &f.path, class: &c.name, interfaces: rows });
        }
    }
    let n_atl = atl_rows.len();
    for (i, rows) in atl_rows {
        let mut v = crate::site_reg::rows(wr, &rows, |r| r.bits, |r| r.comp);
        for r in &mut v {
            if let Value::Object(m) = r {
                m.remove("bits");
            }
        }
        let e = &mut ents[i];
        e.body.insert("atl".into(), json!(v));
        add_source(e, &source);
        if !e.aliases.contains(&rows[0].class.to_string()) && e.name != rows[0].class {
            e.aliases.push(rows[0].class.to_string());
        }
    }
    let (built, exact) = vtables(doc, ents, &iface, &vtl);
    let n_ifaces = implementers.len();
    for (i, mut list) in implementers {
        list.sort_by(|a, b| (a["clsid"].is_null(), a["class"].as_str(), a["file"].as_str()).cmp(&(b["clsid"].is_null(), b["class"].as_str(), b["file"].as_str())));
        list.dedup();
        let e = &mut ents[i];
        e.body.insert("implementers_count".into(), json!(list.len()));
        list.truncate(MAX_IMPLEMENTERS);
        e.body.insert("implementers".into(), json!(list));
    }
    eprintln!("ATL: {classes} classes; {new_ifaces} interfaces created ({with_name} named), {renamed} others named, {built} vtables built ({exact} likely exact); {n_atl} coclasses ({created} created), {n_ifaces} interfaces with implementers, {with_impl} COM map entries with method implementations");
}

/// Vtables for interfaces nothing else describes, from implementing classes' vftables.
///
/// Each class whose COM map lists the interface pairs it with the vftable at its offset.
/// A class is trusted only if every interface of known length in its map pairs with a
/// vftable at least that long.
/// The method count is the shortest such vftable. It is likely exact when some class has
/// the interface alone at a non-zero offset (only the primary vftable carries a class's own
/// virtual functions), else an upper bound. The base is the longest known interface listed
/// at the same offset; method names are voted (two thirds) from the implementing functions.
fn vtables(doc: &ImplDoc, ents: &mut [Entity], iface: &HashMap<String, usize>, vtl: &HashMap<usize, usize>) -> (usize, usize) {
    use crate::vftables::{method_of, signature};
    struct Pairing<'a> {
        len: usize,
        alone: bool,
        raw: &'a [Option<String>],
        base: Option<usize>,
    }
    let mut pairs: BTreeMap<usize, Vec<Pairing>> = BTreeMap::new();
    for c in doc.files.iter().flat_map(|f| &f.classes) {
        let simple: Vec<_> = c.entries.iter().filter(|e| e.kind == "simple" && e.offset.is_some()).collect();
        let at = |o: u64| c.vftable_at(o, &[]);
        if !c.trusted(|g| iface.get(g).and_then(|i| vtl.get(i)).copied()) {
            continue;
        }
        for e in &simple {
            let (o, Some(i)) = (e.offset.unwrap(), e.iid.as_ref().and_then(|g| iface.get(g)).copied()) else { continue };
            if ents[i].body.contains_key("vtable") {
                continue;
            }
            let Some(v) = at(o) else { continue };
            let qi = v.raw.first().and_then(|s| s.as_deref()).and_then(method_of).is_some_and(|m| m.0 == "QueryInterface");
            if !qi || v.raw.len() < 3 {
                continue;
            }
            // Known interfaces at the same offset are bases (one vptr, one chain).
            let base = simple
                .iter()
                .filter(|x| x.offset == Some(o))
                .filter_map(|x| x.iid.as_ref().and_then(|g| iface.get(g)).copied())
                .filter(|j| *j != i)
                .filter_map(|j| Some((j, *vtl.get(&j)?)))
                .filter(|(_, l)| *l < v.raw.len())
                .max_by_key(|(_, l)| *l)
                .map(|(j, _)| j);
            let alone = o > 0 && simple.iter().filter(|x| x.offset == Some(o)).count() == 1;
            pairs.entry(i).or_default().push(Pairing { len: v.raw.len(), alone, raw: &v.raw, base });
        }
    }
    let unknown_vt: Option<Vec<Value>> = iface
        .get("00000000-0000-0000-c000-000000000046")
        .and_then(|&i| ents[i].body.get("vtable"))
        .and_then(Value::as_array)
        .cloned();
    let (mut built, mut exact_n) = (0, 0);
    for (i, ps) in pairs {
        let n = ps.iter().map(|p| p.len).min().unwrap();
        let exact = ps.iter().any(|p| p.alone);
        // The base most pairings agree on (all bases are prefixes; take the longest common).
        let base = ps.iter().filter_map(|p| p.base).filter(|b| vtl.get(b).is_some_and(|&l| l <= n)).max_by_key(|b| vtl[b]);
        // WinRT interfaces whose IInspectable is answered elsewhere: by its methods.
        let says = |k: usize, m: &str| {
            let named: Vec<&str> = ps.iter().filter_map(|p| method_of(p.raw.get(k)?.as_deref()?)).map(|m| m.0).collect();
            !named.is_empty() && named.iter().all(|n| *n == m)
        };
        let base = match iface.get("af86e2e0-b12d-4c6a-9c5a-d7aa65101e90") {
            Some(&i) if n >= 6 && base.is_none_or(|b| vtl[&b] <= 3) && says(3, "GetIids") && says(4, "GetRuntimeClassName") && says(5, "GetTrustLevel") => Some(i),
            _ => base,
        };
        let mut vt: Vec<Value> = match base {
            Some(b) => ents[b].body.get("vtable").and_then(Value::as_array).cloned().unwrap_or_default(),
            None => unknown_vt.clone().unwrap_or_default(),
        };
        vt.truncate(n);
        let name = ents[i].name.clone();
        let mut methods = Vec::new();
        for k in vt.len()..n {
            let mut votes: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for p in &ps {
                if let Some(sym) = p.raw.get(k).and_then(|s| s.as_deref()) {
                    if let Some((m, _)) = method_of(sym) {
                        votes.entry(m).or_default().push(sym);
                    }
                }
            }
            let of: usize = votes.values().map(Vec::len).sum();
            let winner = votes.iter().max_by_key(|(_, v)| v.len()).filter(|(_, v)| v.len() * 3 > of * 2);
            let mut s = match winner {
                Some((m, syms)) => {
                    let sig = syms.iter().find_map(|s| signature(s, m));
                    let (ret, params) = sig.map(|(r, p)| (if r == "long" { "HRESULT".to_string() } else { r }, p)).unwrap_or(("?".into(), vec![]));
                    methods.push(m.to_string());
                    let mut s = slot(m, k as u32 * 8, &name, &ret, params.iter().map(|p| json!(p)).collect());
                    s["named"] = json!({"votes": syms.len(), "of": of});
                    s["cpp"] = json!(true);
                    s
                }
                // The interface's own virtual destructor (a C++ abstract class): its deleting
                // destructor, `void* (unsigned int flags)`.
                None if {
                    let syms: Vec<&str> = ps.iter().filter_map(|p| p.raw.get(k).and_then(|s| s.as_deref())).collect();
                    !syms.is_empty() && syms.iter().all(|s| s.starts_with("??_G") || s.starts_with("??_E"))
                } =>
                {
                    let short = name.rsplit(['.', ':']).next().unwrap_or(&name);
                    let mut s = slot(&format!("~{short}"), k as u32 * 8, &name, "void*", vec![json!("unsigned int")]);
                    s["dtor"] = json!(true);
                    s
                }
                None => slot("", k as u32 * 8, &name, "?", vec![]),
            };
            s["impl_only"] = json!(true);
            vt.push(s);
        }
        let base_info = base.map(|b| (ents[b].name.clone(), ents[b].guid.clone()));
        let e = &mut ents[i];
        if let Some((bn, bg)) = base_info {
            e.body.insert("bases".into(), json!([bn]));
            e.links.push(bn.clone());
            if let Some(g) = bg {
                e.exact.insert(bn, g);
            }
        }
        e.body.insert("vtable".into(), json!(vt));
        e.body.insert("vtable_from".into(), json!("impl"));
        e.body.insert("method_count".into(), json!({"count": n, "exact": exact, "vftables": ps.len()}));
        e.methods.extend(methods);
        built += 1;
        if exact {
            exact_n += 1;
        }
    }
    (built, exact_n)
}
