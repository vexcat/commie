//! Merge type library contents into site entities.
//!
//! A type described by a header keeps its header data; the type library adds what headers
//! lack (parameter names and flags, DISPIDs, help strings, coclass interface lists,
//! dispinterface members). Types only found in type libraries become entities of their own.
//! Only types with a GUID are kept: pages are addressed by GUID.

use crate::site::{Entity, slot};
use crate::tlb::{TFunc, TLib, TType, TlbDoc};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};

const IDISPATCH: &str = "00020400-0000-0000-c000-000000000046";

/// Entity kind a type library type becomes.
fn entity_kind(t: &TType) -> &'static str {
    match t.kind.as_str() {
        "interface" => "interface",
        // Dual: the vtable interface; its dispatch view adds nothing beyond DISPIDs.
        "dispinterface" if t.flags & 0x40 != 0 => "interface",
        "dispinterface" => "dispinterface",
        "coclass" => "coclass",
        "enum" => "enum",
        "record" => "record",
        "union" => "union",
        "alias" => "alias",
        "module" => "module",
        _ => "guid",
    }
}

/// Kinds that may describe the same thing (headers declare dispinterfaces as interfaces).
fn family(k: &str) -> &str {
    match k {
        "interface" | "dispinterface" => "interface",
        "record" | "union" | "guid" => "record",
        k => k,
    }
}

fn type_attrs(flags: u32) -> Vec<&'static str> {
    const F: [(u32, &str); 12] = [
        (0x1, "appobject"),
        (0x2, "cancreate"),
        (0x4, "licensed"),
        (0x10, "hidden"),
        (0x20, "control"),
        (0x40, "dual"),
        (0x80, "nonextensible"),
        (0x100, "oleautomation"),
        (0x200, "restricted"),
        (0x400, "aggregatable"),
        (0x800, "replaceable"),
        (0x4000, "proxy"),
    ];
    F.iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| *n).collect()
}

fn param_attrs(flags: u32) -> Vec<&'static str> {
    const F: [(u32, &str); 6] = [(1, "in"), (2, "out"), (4, "lcid"), (8, "retval"), (0x10, "optional"), (0x20, "defaultvalue")];
    F.iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| *n).collect()
}

fn impl_attrs(flags: u32) -> Vec<&'static str> {
    const F: [(u32, &str); 4] = [(1, "default"), (2, "source"), (4, "restricted"), (8, "defaultvtable")];
    F.iter().filter(|(b, _)| flags & b != 0).map(|(_, n)| *n).collect()
}

fn invkind(k: u32) -> &'static str {
    match k {
        2 => "propget",
        4 => "propput",
        8 => "propputref",
        _ => "method",
    }
}

/// Per-slot type library details: DISPID, parameter names/attributes, help string.
fn slot_tlb(f: &TFunc) -> Value {
    let mut m = serde_json::Map::new();
    m.insert("dispid".into(), json!(f.memid));
    m.insert("params".into(), json!(f.params.iter().map(|p| json!({"name": p.name, "attrs": param_attrs(p.flags)})).collect::<Vec<_>>()));
    if let Some(d) = &f.doc {
        m.insert("doc".into(), json!(d));
    }
    Value::Object(m)
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

fn add_source(e: &mut Entity, lib: &TLib) {
    let s = json!(format!("tlb:{}", lib.file));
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

/// Add what a type library says about `t` to entity `e` (header data takes precedence).
fn annotate(e: &mut Entity, t: &TType, lib: &TLib) {
    add_source(e, lib);
    // stdole's dispinterface `Font` is ocidl.h's IFontDisp (same IID): keep the library's name.
    if !e.name.eq_ignore_ascii_case(&t.name) && !e.aliases.contains(&t.name) {
        e.aliases.push(t.name.clone());
    }
    if !e.body.contains_key("typelib") {
        e.body.insert("typelib".into(), json!(lib.name));
        push_unique(&mut e.links, lib.name.clone());
        if let Some(g) = &lib.libid {
            e.exact.insert(lib.name.clone(), g.clone());
        }
    }
    if let Some(d) = &t.doc {
        e.body.entry("doc").or_insert_with(|| json!(d));
    }
    let attrs = type_attrs(t.flags);
    if !attrs.is_empty() {
        e.body.entry("attrs").or_insert_with(|| json!(attrs));
    }
    // Vtable slots: match by offset and name (type libraries can carry an older version of
    // an interface, and spell names with another case).
    if let Some(Value::Array(vt)) = e.body.get_mut("vtable") {
        for f in t.funcs.iter().filter(|f| f.offset.is_some()) {
            let name = f.vtable_name();
            let hit = vt.iter_mut().find(|s| {
                s.get("offset").and_then(Value::as_u64) == f.offset.map(u64::from)
                    && s.get("name").and_then(Value::as_str).is_some_and(|n| n.eq_ignore_ascii_case(&name))
            });
            if let Some(Value::Object(s)) = hit {
                let nparams = s.get("params").and_then(Value::as_array).map_or(0, Vec::len);
                if !s.contains_key("tlb") && nparams == f.params.len() {
                    s.insert("tlb".into(), slot_tlb(f));
                }
            }
        }
    }
    match t.kind.as_str() {
        "dispinterface" if t.flags & 0x40 == 0 => {
            if !e.body.contains_key("dispatch") {
                let mut rows: Vec<Value> = t
                    .funcs
                    .iter()
                    .map(|f| {
                        json!({"dispid": f.memid, "kind": invkind(f.invkind), "name": f.name, "ret": f.ret, "doc": f.doc,
                            "params": f.params.iter().map(|p| json!({"name": p.name, "type": p.ty, "attrs": param_attrs(p.flags)})).collect::<Vec<_>>()})
                    })
                    .collect();
                rows.extend(t.vars.iter().map(|v| json!({"dispid": v.memid, "kind": "property", "name": v.name, "ret": v.ty, "doc": v.doc})));
                e.body.insert("dispatch".into(), json!(rows));
                for f in &t.funcs {
                    push_unique(&mut e.methods, f.name.clone());
                }
                for v in &t.vars {
                    push_unique(&mut e.methods, v.name.clone());
                }
            }
        }
        "coclass" => {
            if !e.body.contains_key("implements") {
                let rows: Vec<Value> = t.impls.iter().map(|(r, fl)| json!({"name": r.name, "attrs": impl_attrs(*fl)})).collect();
                e.body.insert("implements".into(), json!(rows));
                for (r, _) in &t.impls {
                    push_unique(&mut e.links, r.name.clone());
                    if let Some(g) = &r.guid {
                        e.exact.insert(r.name.clone(), g.clone());
                    }
                }
            }
        }
        "enum" | "record" | "union" | "module" => {
            if !e.body.contains_key("members") && !t.vars.is_empty() {
                let rows: Vec<Value> = t.vars.iter().map(|v| json!({"name": v.name, "type": v.ty, "value": v.value, "doc": v.doc})).collect();
                e.body.insert("members".into(), json!(rows));
                for v in &t.vars {
                    push_unique(&mut e.methods, v.name.clone());
                }
            }
            if t.kind == "module" && !e.body.contains_key("functions") && !t.funcs.is_empty() {
                let rows: Vec<Value> = t
                    .funcs
                    .iter()
                    .map(|f| json!({"name": f.name, "ret": f.ret, "doc": f.doc,
                        "params": f.params.iter().map(|p| json!({"name": p.name, "type": p.ty, "attrs": param_attrs(p.flags)})).collect::<Vec<_>>()}))
                    .collect();
                e.body.insert("functions".into(), json!(rows));
            }
        }
        "alias" => {
            if let Some(a) = &t.alias_of {
                e.body.entry("alias_of").or_insert_with(|| json!(a));
            }
        }
        _ => {}
    }
}

pub fn merge(doc: &TlbDoc, ents: &mut Vec<Entity>, by_guid: &mut HashMap<String, usize>, by_name: &mut HashMap<String, usize>) {
    let mut all: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, e) in ents.iter().enumerate() {
        if let Some(g) = &e.guid {
            all.entry(g.clone()).or_default().push(i);
        }
    }
    // Existing entity for (guid, kind, name): same kind family, preferring the same name.
    fn find(ents: &[Entity], all: &HashMap<String, Vec<usize>>, g: &str, kind: &str, name: &str) -> Option<usize> {
        let c: Vec<usize> = all.get(g)?.iter().copied().filter(|&i| family(ents[i].kind) == family(kind)).collect();
        let named = |i: &usize, eq: &dyn Fn(&str) -> bool| eq(&ents[*i].name) || ents[*i].aliases.iter().any(|a| eq(a));
        c.iter()
            .find(|i| named(i, &|n| n == name))
            .or_else(|| c.iter().find(|i| named(i, &|n| n.eq_ignore_ascii_case(name))))
            .or(c.first())
            .copied()
    }
    let (mut merged, mut created) = (0usize, 0usize);

    // Libraries: one entity per LIBID.
    for lib in &doc.libs {
        let Some(g) = &lib.libid else { continue };
        let i = match find(ents, &all, g, "typelib", &lib.name) {
            Some(i) => i,
            None => {
                let mut e = Entity::new("typelib", lib.name.clone());
                e.guid = Some(g.clone());
                e.body.insert("lcid".into(), json!(lib.lcid));
                if let Some(d) = &lib.doc {
                    e.body.insert("doc".into(), json!(d));
                }
                e.body.insert("files".into(), json!([]));
                e.body.insert("types".into(), json!([]));
                ents.push(e);
                all.entry(g.clone()).or_default().push(ents.len() - 1);
                by_guid.entry(g.clone()).or_insert(ents.len() - 1);
                by_name.insert(lib.name.clone(), ents.len() - 1);
                created += 1;
                ents.len() - 1
            }
        };
        let e = &mut ents[i];
        add_source(e, lib);
        if let Some(Value::Array(f)) = e.body.get_mut("files") {
            let row = json!({"file": lib.file, "version": lib.version});
            if !f.contains(&row) {
                f.push(row);
            }
        }
        let mut types = match e.body.remove("types") {
            Some(Value::Array(v)) => v,
            _ => vec![],
        };
        for t in lib.types.iter().filter(|t| t.guid.is_some()) {
            let row = json!([entity_kind(t), t.name]);
            if !types.contains(&row) {
                types.push(row);
                push_unique(&mut e.links, t.name.clone());
                e.exact.insert(t.name.clone(), t.guid.clone().unwrap());
            }
        }
        e.body.insert("types".into(), json!(types));
    }

    // Types already described elsewhere get annotated; the rest are created below.
    let mut pending: Vec<(&TType, &TLib)> = vec![];
    let mut pending_key: HashMap<(String, String), usize> = HashMap::new();
    let mut extra: Vec<Vec<(&TType, &TLib)>> = vec![];
    for lib in &doc.libs {
        for t in &lib.types {
            let Some(g) = &t.guid else { continue };
            if let Some(i) = find(ents, &all, g, entity_kind(t), &t.name) {
                annotate(&mut ents[i], t, lib);
                merged += 1;
                continue;
            }
            let key = (g.clone(), t.name.to_ascii_lowercase());
            match pending_key.get(&key) {
                Some(&p) => extra[p].push((t, lib)),
                None => {
                    pending_key.insert(key, pending.len());
                    pending.push((t, lib));
                    extra.push(vec![]);
                }
            }
        }
    }

    // Create in dependency order so a derived interface can copy its base's full vtable.
    let base_of = |t: &TType| -> Option<(String, Option<String>)> {
        match (t.kind.as_str(), t.impls.first()) {
            ("interface" | "dispinterface", Some((r, _))) => Some((r.name.clone(), r.guid.clone())),
            ("dispinterface", None) => Some(("IDispatch".into(), Some(IDISPATCH.into()))),
            _ => None,
        }
    };
    let pending_guids: HashSet<&str> = pending.iter().filter_map(|(t, _)| t.guid.as_deref()).collect();
    let mut done = vec![false; pending.len()];
    let mut stuck = false;
    while done.iter().any(|d| !d) {
        let mut progress = false;
        for k in 0..pending.len() {
            if done[k] {
                continue;
            }
            let (t, lib) = pending[k];
            let base = base_of(t);
            let base_ent = base.as_ref().and_then(|(n, g)| g.as_ref().and_then(|g| find(ents, &all, g, "interface", n)));
            // Wait for a base that is itself still pending (unless nothing else can move).
            let waiting = base.as_ref().is_some_and(|(_, g)| g.as_deref().is_some_and(|g| pending_guids.contains(g))) && base_ent.is_none();
            if waiting && !stuck {
                continue;
            }
            let g = t.guid.clone().unwrap();
            let kind = entity_kind(t);
            let mut e = Entity::new(kind, t.name.clone());
            e.guid = Some(g.clone());
            if let Some((bn, bg)) = &base {
                e.body.insert("bases".into(), json!([bn]));
                e.links.push(bn.clone());
                if let Some(bg) = bg {
                    e.exact.insert(bn.clone(), bg.clone());
                }
            }
            if matches!(kind, "interface" | "dispinterface") {
                let mut vt: Vec<Value> = base_ent
                    .and_then(|i| ents[i].body.get("vtable"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                let mut own: Vec<&TFunc> = t.funcs.iter().filter(|f| f.offset.is_some()).collect();
                own.sort_by_key(|f| f.offset);
                for f in own {
                    let name = f.vtable_name();
                    vt.push(slot(&name, f.offset.unwrap(), &t.name, &f.ret, f.params.iter().map(|p| json!(p.ty)).collect()));
                    if kind == "interface" {
                        push_unique(&mut e.methods, name);
                    }
                }
                e.body.insert("vtable".into(), json!(vt));
            }
            e.body.insert("sources".into(), json!([]));
            annotate(&mut e, t, lib);
            for (t2, lib2) in &extra[k] {
                annotate(&mut e, t2, lib2);
            }
            ents.push(e);
            let i = ents.len() - 1;
            all.entry(g.clone()).or_default().push(i);
            by_guid.entry(g).or_insert(i);
            by_name.entry(t.name.clone()).or_insert(i);
            done[k] = true;
            progress = true;
            created += 1;
            stuck = false;
        }
        if !progress {
            stuck = true;
        }
    }

    // "Implemented by" on interfaces named by coclasses.
    let mut implemented_by: HashMap<usize, Vec<(String, Option<String>)>> = HashMap::new();
    for e in ents.iter() {
        let Some(Value::Array(rows)) = e.body.get("implements") else { continue };
        for r in rows {
            let Some(n) = r.get("name").and_then(Value::as_str) else { continue };
            if let Some(j) = e.exact.get(n).and_then(|g| find(ents, &all, g, "interface", n)) {
                implemented_by.entry(j).or_default().push((e.name.clone(), e.guid.clone()));
            }
        }
    }
    for (j, mut v) in implemented_by {
        v.sort();
        v.dedup();
        for (n, g) in &v {
            push_unique(&mut ents[j].links, n.clone());
            if let Some(g) = g {
                ents[j].exact.insert(n.clone(), g.clone());
            }
        }
        ents[j].body.insert("implemented_by".into(), json!(v.iter().map(|(n, _)| n).collect::<Vec<_>>()));
    }
    // Inherited vtable rows were copied before their interface was annotated: copy the
    // annotation from the row in the defining interface (same name, offset and method).
    let key = |s: &Value| -> Option<(String, u64, String)> {
        Some((s.get("from")?.as_str()?.to_string(), s.get("offset")?.as_u64()?, s.get("name")?.as_str()?.to_string()))
    };
    let mut own_ann: HashMap<(String, u64, String), Value> = HashMap::new();
    for e in ents.iter() {
        for s in e.body.get("vtable").and_then(Value::as_array).into_iter().flatten() {
            if let (Some(t), Some(k)) = (s.get("tlb"), key(s)) {
                if k.0 == e.name {
                    own_ann.entry(k).or_insert_with(|| t.clone());
                }
            }
        }
    }
    let mut inherited = 0;
    for e in ents.iter_mut() {
        let Some(Value::Array(vt)) = e.body.get_mut("vtable") else { continue };
        for s in vt.iter_mut() {
            if s.get("tlb").is_none() {
                if let Some(t) = key(s).and_then(|k| own_ann.get(&k)) {
                    s.as_object_mut().unwrap().insert("tlb".into(), t.clone());
                    inherited += 1;
                }
            }
        }
    }
    eprintln!("type libraries: {inherited} inherited vtable rows annotated");
    eprintln!("type libraries: {} libraries, {merged} types merged into existing entities, {created} entities created", doc.libs.len());
}
