//! Merge Windows registrations (`commie win-reg`) into site entities.
//!
//! Each interface, class, type library, AppID and WinRT class registered by a
//! component gets a `registry` (WinRT: `activation`) list on its entity: one
//! row per distinct registration, with the bitness views it appears in and the
//! component / features that write it. Registered objects without an entity
//! become entities named after their registry default value.

use crate::site::Entity;
use crate::winreg::{Comp, Feature, WinReg};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::HashMap;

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

fn feature(f: &Feature) -> Value {
    let mut m = Map::new();
    m.insert("kind".into(), json!(f.kind));
    m.insert("name".into(), json!(f.name));
    if let Some(d) = &f.display {
        m.insert("display".into(), json!(d));
    }
    Value::Object(m)
}

/// Rows keyed by everything but bitness, so the 64- and 32-bit copies of one
/// registration collapse into a row with `bits: [64, 32]`.
pub(crate) fn rows<T: Serialize>(wr: &WinReg, regs: &[T], bits: impl Fn(&T) -> u8, comp: impl Fn(&T) -> u32) -> Vec<Value> {
    let n_ed = wr.editions.len();
    let mut out: Vec<(Value, Vec<u8>)> = Vec::new();
    for r in regs {
        let Value::Object(mut m) = serde_json::to_value(r).unwrap() else { continue };
        m.remove("bits");
        m.remove("comp");
        let c: &Comp = &wr.components[comp(r) as usize];
        m.insert("component".into(), json!(c.name));
        // The WOW64 capability is implied by the 32-bit view; dropping it lets
        // the 64- and 32-bit copies of a registration share a row.
        let feats: Vec<Value> = c.features.iter().map(|&f| &wr.features[f as usize]).filter(|f| f.name != "Client.WOW64").map(feature).collect();
        if !feats.is_empty() {
            m.insert("features".into(), json!(feats));
        }
        if c.editions.is_empty() {
            if !c.fod.is_empty() {
                m.insert("fod".into(), json!(true));
            }
        } else if c.editions.len() < n_ed {
            m.insert("editions".into(), c.editions.iter().map(|&i| json!(wr.editions[i as usize])).collect());
        }
        let v = Value::Object(m);
        let b = bits(r);
        match out.iter_mut().find(|(x, _)| *x == v) {
            Some((_, bs)) => {
                if !bs.contains(&b) {
                    bs.push(b);
                }
            }
            None => out.push((v, vec![b])),
        }
    }
    out.into_iter()
        .map(|(mut v, mut bs)| {
            bs.sort_by(|a, b| b.cmp(a));
            if let Value::Object(m) = &mut v {
                m.insert("bits".into(), json!(bs));
            }
            v
        })
        .collect()
}

pub fn merge(wr: &WinReg, ents: &mut Vec<Entity>, by_guid: &mut HashMap<String, usize>, by_name: &mut HashMap<String, usize>) {
    let source = format!("win:{}", wr.build);
    let mut guid_ents: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, e) in ents.iter().enumerate() {
        if let Some(g) = &e.guid {
            guid_ents.entry(g.clone()).or_default().push(i);
        }
    }
    let mut counts: HashMap<&str, (usize, usize)> = HashMap::new();
    // Entity of one of `kinds` with GUID `g`, or a new one of `kinds[0]`.
    let mut target = |ents: &mut Vec<Entity>, g: &str, kinds: &[&'static str], name: &dyn Fn() -> String, label: &'static str| -> usize {
        let c = counts.entry(label).or_default();
        if let Some(&i) = guid_ents.get(g).and_then(|is| is.iter().find(|&&i| kinds.contains(&ents[i].kind))) {
            c.0 += 1;
            return i;
        }
        c.1 += 1;
        let mut e = Entity::new(kinds[0], name());
        e.guid = Some(g.to_string());
        e.body.insert("sources".into(), json!([]));
        let i = ents.len();
        by_guid.entry(g.to_string()).or_insert(i);
        by_name.entry(e.name.clone()).or_insert(i);
        guid_ents.entry(g.to_string()).or_default().push(i);
        ents.push(e);
        i
    };
    let braced = |role: &str, g: &str| format!("{role} {{{}}}", g.to_ascii_uppercase());

    for (g, regs) in &wr.interfaces {
        let reg_name = regs.iter().find_map(|r| r.name.clone().filter(|n| !n.trim().is_empty()));
        let i = target(ents, g, &["interface", "dispinterface"], &|| reg_name.clone().unwrap_or_else(|| braced("IID", g)), "interface");
        ents[i].body.insert("registry".into(), json!(rows(wr, regs, |r| r.bits, |r| r.comp)));
        add_source(&mut ents[i], &source);
    }
    // Interfaces each proxy/stub CLSID serves.
    let mut proxy_for: HashMap<&str, Vec<&str>> = HashMap::new();
    for (iid, regs) in &wr.interfaces {
        let mut ps: Vec<&str> = regs.iter().filter_map(|r| r.proxy_stub.as_deref()).collect();
        ps.sort();
        ps.dedup();
        for p in ps {
            proxy_for.entry(p).or_default().push(iid);
        }
    }
    let non_class_names: std::collections::HashSet<(String, String)> =
        ents.iter().filter(|e| e.kind != "coclass").filter_map(|e| Some((e.guid.clone()?, e.name.clone()))).collect();
    for (g, regs) in &wr.classes {
        let mut name = regs
            .iter()
            .find_map(|r| r.name.clone().filter(|n| !n.trim().is_empty()))
            .or_else(|| regs.iter().find_map(|r| r.progid.clone().or_else(|| r.vi_progid.clone())));
        // Proxy/stub classes often reuse an IID from their IDL file as CLSID
        // and name themselves after it.
        let serves = proxy_for.get(g.as_str());
        if let Some(n) = &name {
            if non_class_names.contains(&(g.clone(), n.clone())) {
                name = Some(format!("{n} {}", if serves.is_some() { "proxy/stub" } else { "class" }));
            }
        }
        let i = target(ents, g, &["coclass"], &|| name.clone().unwrap_or_else(|| braced("CLSID", g)), "class");
        let e = &mut ents[i];
        e.body.insert("registry".into(), json!(rows(wr, regs, |r| r.bits, |r| r.comp)));
        if let Some(iids) = serves {
            // Listed by IID (linked and named via `gnames`); the generic
            // marshalers serve thousands, so the list is capped.
            e.body.insert("proxy_for_count".into(), json!(iids.len()));
            e.body.insert("proxy_for".into(), json!(iids.iter().take(500).collect::<Vec<_>>()));
        }
        // ProgIDs are what scripts and CreateObject use; make them searchable.
        for p in regs.iter().flat_map(|r| [&r.progid, &r.vi_progid]).flatten() {
            if *p != e.name && !e.aliases.contains(p) {
                e.aliases.push(p.clone());
            }
        }
        add_source(e, &source);
    }
    for (g, regs) in &wr.typelibs {
        let name = regs.iter().find_map(|r| r.name.clone().filter(|n| !n.trim().is_empty()));
        let i = target(ents, g, &["typelib"], &|| name.clone().unwrap_or_else(|| braced("LIBID", g)), "typelib");
        ents[i].body.insert("registry".into(), json!(rows(wr, regs, |r| r.bits, |r| r.comp)));
        add_source(&mut ents[i], &source);
    }
    for (g, regs) in &wr.appids {
        let name = regs
            .iter()
            .find_map(|r| r.name.clone().filter(|n| !n.trim().is_empty()))
            .or_else(|| regs.iter().find_map(|r| r.exes.first().cloned()));
        let i = target(ents, g, &["appid"], &|| name.clone().unwrap_or_else(|| braced("AppID", g)), "appid");
        ents[i].body.insert("registry".into(), json!(rows(wr, regs, |r| r.bits, |r| r.comp)));
        add_source(&mut ents[i], &source);
    }

    // WinRT activation, by class name.
    let (mut hit, mut new) = (0, 0);
    for (name, regs) in &wr.winrt {
        let i = match by_name.get(name).copied().filter(|&i| ents[i].kind == "runtimeclass") {
            Some(i) => {
                hit += 1;
                i
            }
            None => {
                new += 1;
                let mut e = Entity::new("runtimeclass", name.clone());
                e.body.insert("sources".into(), json!([]));
                by_name.insert(name.clone(), ents.len());
                ents.push(e);
                ents.len() - 1
            }
        };
        let mut rs = rows(wr, regs, |r| r.bits, |r| r.comp);
        for r in &mut rs {
            let Value::Object(m) = r else { continue };
            for (k, names) in [
                ("activation", &["InProcess", "OutOfProcess"][..]),
                ("threading", &["Both", "STA", "MTA"][..]),
                ("trust", &["Base", "Partial", "Full"][..]),
            ] {
                if let Some(s) = m.get(k).and_then(|v| v.as_str()).and_then(|s| s.parse::<usize>().ok()).and_then(|n| names.get(n)) {
                    m.insert(k.into(), json!(s));
                }
            }
        }
        ents[i].body.insert("activation".into(), json!(rs));
        add_source(&mut ents[i], &source);
    }
    let mut ks: Vec<_> = counts.into_iter().collect();
    ks.sort();
    let parts: Vec<String> = ks.iter().map(|(k, (a, b))| format!("{k} {a}+{b}")).collect();
    eprintln!("registry: {} (annotated+created), winrt {hit}+{new}", parts.join(", "));
}
