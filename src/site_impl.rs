//! Merge ATL classes (`commie win-impl`) into site entities.
//!
//! A coclass whose CLSID an ATL object map names gets an `atl` list: per
//! implementing binary, the C++ class and its COM map (the interfaces its
//! QueryInterface answers, how, and at which offset), with the functions
//! implementing each interface's methods where the class's vftable is known.
//! Interfaces get `atl_implementers`: the ATL classes whose COM map lists them.

use crate::atl::{AtlClass, ImplDoc, Vft};
use crate::site::Entity;
use crate::winreg::WinReg;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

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

/// The vftable at `offset` of the object.
fn vftable_for<'a>(c: &'a AtlClass, offset: u64, names_at: &[&str]) -> Option<&'a Vft> {
    // Subobject offset (from the QueryInterface adjustor thunk) first; the wrapper's
    // vftables come first in the list.
    c.vftables
        .iter()
        .find(|v| v.offset == Some(offset))
        .or_else(|| c.vftables.iter().find(|v| v.for_.as_deref().is_some_and(|f| names_at.contains(&f))))
}

pub fn merge(doc: &ImplDoc, wr: &WinReg, ents: &mut Vec<Entity>, by_guid: &mut HashMap<String, usize>, by_name: &mut HashMap<String, usize>) {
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
                    if let Some(v) = vftable_for(c, off, &names) {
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
                    let mut r = json!({"class": c.name, "file": f.path, "kind": e.kind});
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
    let n_ifaces = implementers.len();
    for (i, mut list) in implementers {
        list.sort_by(|a, b| (a["clsid"].is_null(), a["class"].as_str(), a["file"].as_str()).cmp(&(b["clsid"].is_null(), b["class"].as_str(), b["file"].as_str())));
        list.dedup();
        let e = &mut ents[i];
        e.body.insert("atl_implementers_count".into(), json!(list.len()));
        list.truncate(MAX_IMPLEMENTERS);
        e.body.insert("atl_implementers".into(), json!(list));
    }
    eprintln!("ATL: {classes} classes; {n_atl} coclasses ({created} created), {n_ifaces} interfaces with implementers, {with_impl} COM map entries with method implementations");
}
