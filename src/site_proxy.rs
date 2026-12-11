//! Merge proxy/stub tables (`commie win-proxy`) into site entities.
//!
//! Every interface a proxy/stub DLL marshals gets a `proxy` list (file,
//! component, IDL file, method count). Interfaces no header, metadata or type
//! library describes get a vtable from the proxy: the base interface's rows,
//! then one row per own method with the NDR parameter types and directions.
//! Method names are only known where a PDB gives them (`[call_as]` local proxies,
//! implementing classes' vftables); other rows are unnamed. A row named from
//! vftables shows the implementation's C++ parameter types.

use crate::proxy::{PIface, ProxyDoc};
use crate::vftables::Mined;
use crate::site::{Entity, slot};
use crate::winreg::WinReg;
use serde::Serialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};

const IUNKNOWN: &str = "00000000-0000-0000-c000-000000000046";

#[derive(Serialize)]
struct Row<'a> {
    bits: u8,
    comp: u32,
    file: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    idl: Option<&'a str>,
    methods: u32,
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

fn is_placeholder(name: &str) -> bool {
    name.starts_with("IID {")
}

/// `{iid}*` interface pointer types -> the interface's name, where known.
fn name_types(t: &str, names: &HashMap<String, String>, refs: &mut Vec<(String, String)>) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find('}') else { break };
        let g = &rest[i + 1..i + j];
        match names.get(g) {
            Some(n) => {
                out.push_str(n);
                refs.push((n.clone(), g.to_string()));
            }
            None => out.push_str(&rest[i..i + j + 1]),
        }
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    out
}

pub fn merge(doc: &ProxyDoc, wr: &WinReg, ents: &mut Vec<Entity>, by_guid: &mut HashMap<String, usize>, by_name: &mut HashMap<String, usize>) {
    let source = format!("win:{}", wr.build);
    let comp_idx: HashMap<&str, u32> = wr.components.iter().enumerate().map(|(i, c)| (c.id.as_str(), i as u32)).collect();
    // All records of each IID; the one with the most methods (then a name) describes it.
    let mut recs: BTreeMap<&str, Vec<(&PIface, &crate::proxy::PFile)>> = BTreeMap::new();
    for f in &doc.files {
        for i in &f.interfaces {
            recs.entry(i.iid.as_str()).or_default().push((i, f));
        }
    }
    let best = |iid: &str| -> Option<&PIface> {
        recs.get(iid)?.iter().map(|(i, _)| *i).max_by_key(|i| (i.methods, i.name.is_some(), i.procs.iter().filter(|p| p.is_some()).count()))
    };

    let mut guid_iface: HashMap<String, usize> = HashMap::new();
    for (i, e) in ents.iter().enumerate() {
        if let (Some(g), "interface" | "dispinterface") = (&e.guid, e.kind) {
            guid_iface.entry(g.clone()).or_insert(i);
        }
    }
    let (mut annotated, mut created, mut renamed) = (0, 0, 0);
    let mut needs_vtable: Vec<(usize, &str)> = Vec::new();
    for (&iid, list) in &recs {
        let p = best(iid).unwrap();
        let i = match guid_iface.get(iid) {
            Some(&i) => {
                annotated += 1;
                // A registry-only entity may only have a placeholder name.
                if let Some(n) = &p.name {
                    if is_placeholder(&ents[i].name) {
                        renamed += 1;
                        ents[i].name = n.clone();
                        by_name.entry(n.clone()).or_insert(i);
                    } else if ents[i].name != *n && !ents[i].aliases.contains(n) {
                        ents[i].aliases.push(n.clone());
                    }
                }
                i
            }
            None => {
                created += 1;
                let name = p.name.clone().unwrap_or_else(|| format!("IID {{{}}}", iid.to_ascii_uppercase()));
                let mut e = Entity::new("interface", name);
                e.guid = Some(iid.to_string());
                e.body.insert("sources".into(), json!([]));
                let i = ents.len();
                by_guid.entry(iid.to_string()).or_insert(i);
                by_name.entry(e.name.clone()).or_insert(i);
                guid_iface.insert(iid.to_string(), i);
                ents.push(e);
                i
            }
        };
        let mut rows: Vec<Row> = list
            .iter()
            .filter_map(|(pi, f)| Some(Row { bits: 64, comp: *comp_idx.get(f.comp.as_str())?, file: &f.path, idl: pi.idl.as_deref(), methods: pi.methods }))
            .collect();
        rows.sort_by(|a, b| a.file.cmp(b.file));
        let e = &mut ents[i];
        let mut prow = crate::site_reg::rows(wr, &rows, |r| r.bits, |r| r.comp);
        for r in &mut prow {
            if let Value::Object(m) = r {
                m.remove("bits");
            }
        }
        e.body.insert("proxy".into(), json!(prow));
        add_source(e, &source);
        if !e.body.contains_key("vtable") {
            needs_vtable.push((i, iid));
        }
    }

    // Interface names by IID, for interface-pointer parameters.
    let names: HashMap<String, String> = ents
        .iter()
        .filter(|e| matches!(e.kind, "interface" | "dispinterface") && !is_placeholder(&e.name))
        .filter_map(|e| Some((e.guid.clone()?, e.name.clone())))
        .collect();

    // Vtables, bases first (a base built from a proxy too must come before).
    let base_of = |iid: &str| -> &str {
        let p = best(iid).unwrap();
        p.delegated.as_deref().or(p.base.as_deref()).unwrap_or(IUNKNOWN)
    };
    let pending: HashMap<&str, usize> = needs_vtable.iter().map(|&(i, g)| (g, i)).collect();
    let mut order: Vec<(usize, &str)> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = Default::default();
    for &(_, g) in &needs_vtable {
        let mut chain = Vec::new();
        let mut cur = g;
        while pending.contains_key(cur) && seen.insert(cur) {
            chain.push(cur);
            cur = base_of(cur);
        }
        order.extend(chain.into_iter().rev().map(|g| (pending[g], g)));
    }
    let mut built = 0;
    for (i, iid) in order {
        let p = best(iid).unwrap();
        let base_iid = base_of(iid);
        let base = guid_iface.get(base_iid).copied().filter(|&b| b != i);
        let base_name = base.map(|b| ents[b].name.clone());
        // Base slots come from the base's vtable (or IUnknown's, when the base has none).
        let vt_of = |j: Option<usize>| j.and_then(|j| ents[j].body.get("vtable")).and_then(Value::as_array).filter(|v| !v.is_empty()).cloned();
        let mut vt: Vec<Value> = vt_of(base).or_else(|| vt_of(guid_iface.get(IUNKNOWN).copied())).unwrap_or_default();
        vt.truncate(p.methods as usize);
        let base_count = vt.len();
        // Slots the proxy forwards to its (delegated) base come before the first own procedure.
        let own_start = p.procs.iter().position(Option::is_some).map_or(p.methods as usize, |k| k + 3);
        let name = ents[i].name.clone();
        let mut refs = Vec::new();
        let mut methods = Vec::new();
        for slot_no in base_count..p.methods as usize {
            let proc = slot_no.checked_sub(3).and_then(|k| p.procs.get(k)).and_then(Option::as_ref);
            // Names: a [call_as] local proxy's symbol, else implementing classes' vftables.
            let call_as = p.names.get(&(slot_no as u32));
            let mined = doc.mined.get(iid).and_then(|m| m.get(&(slot_no as u32)));
            let mname = call_as.cloned().or_else(|| mined.map(|m| m.name.clone())).unwrap_or_default();
            let (mut ret, mut params, attrs) = match proc {
                Some(pr) => (
                    pr.ret.clone().unwrap_or_else(|| "void".into()),
                    pr.params.iter().map(|q| json!(name_types(&q.ty, &names, &mut refs))).collect::<Vec<_>>(),
                    pr.params.iter().map(|q| json!(q.attrs)).collect::<Vec<_>>(),
                ),
                None => ("?".into(), vec![], vec![]),
            };
            // The implementation's C++ types say more than NDR wire types (when they line up).
            let mut cpp = false;
            if let (None, Some(Mined { params: Some(ps), ret: Some(r), .. })) = (call_as, mined) {
                if ps.len() == params.len() || proc.is_none() {
                    params = ps.iter().map(|t| json!(t)).collect();
                    ret = if r == "long" { "HRESULT".into() } else { r.clone() };
                    cpp = true;
                }
            }
            // Base slots the base's vtable doesn't describe (a base without a vtable).
            let from = if slot_no < own_start && proc.is_none() {
                base_name.clone().unwrap_or_else(|| format!("IID {{{}}}", base_iid.to_ascii_uppercase()))
            } else {
                name.clone()
            };
            let mut s = slot(&mname, slot_no as u32 * 8, &from, &ret, params);
            if let Value::Object(m) = &mut s {
                if !attrs.is_empty() || proc.is_some() {
                    m.insert("ndr".into(), json!(attrs));
                }
                if call_as.is_some() {
                    m.insert("named".into(), json!("call_as"));
                } else if let Some(x) = mined {
                    m.insert("named".into(), json!({"votes": x.votes, "of": x.of}));
                }
                if cpp {
                    m.insert("cpp".into(), json!(true));
                }
            }
            if !mname.is_empty() {
                methods.push(mname);
            }
            vt.push(s);
        }
        let e = &mut ents[i];
        if let Some(b) = &base_name {
            e.body.insert("bases".into(), json!([b]));
            e.links.push(b.clone());
            e.exact.insert(b.clone(), base_iid.to_string());
        }
        e.body.insert("vtable".into(), json!(vt));
        e.body.insert("vtable_from".into(), json!("proxy"));
        e.methods.extend(methods);
        for (n, g) in refs {
            if !e.links.contains(&n) {
                e.links.push(n.clone());
            }
            e.exact.insert(n, g);
        }
        built += 1;
    }
    eprintln!("proxies: {annotated} interfaces annotated ({renamed} named), {created} created, {built} vtables built");
}
