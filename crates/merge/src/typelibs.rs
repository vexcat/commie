//! Types that type libraries describe. They know what headers lack: parameter names and
//! flags, DISPIDs, help strings, coclasses' interface lists, dispinterface members. But a
//! library can carry an older version of an interface, and spells names loosely, so where a
//! header declares the type its methods only add to the header's.
use crate::catalog::{Interface, Kind, Library, Member, Method, Param, Ref};
use crate::items::{Items, rank};
use commie_core::guid::IDISPATCH;
use commie_facts::typelib::{TFunc, TLib, TParam, TType, TypelibFacts};
use std::collections::HashMap;

const DUAL: u32 = 0x40;

fn kind(t: &TType) -> Kind {
    match t.kind.as_str() {
        "interface" => Kind::Interface,
        // Dual: the vtable interface; its dispatch view adds nothing beyond DISPIDs.
        "dispinterface" if t.flags & DUAL != 0 => Kind::Interface,
        "dispinterface" => Kind::DispInterface,
        "coclass" => Kind::Coclass,
        "enum" => Kind::Enum,
        "record" => Kind::Record,
        "union" => Kind::Union,
        "alias" => Kind::Alias,
        "module" => Kind::Module,
        _ => Kind::Guid,
    }
}

/// Kinds that may describe the same thing (headers declare dispinterfaces as interfaces).
fn family(k: Kind) -> Kind {
    match k {
        Kind::DispInterface => Kind::Interface,
        Kind::Union | Kind::Guid => Kind::Record,
        k => k,
    }
}

fn flags(v: u32, names: &[(u32, &str)]) -> Vec<String> {
    names.iter().filter(|(b, _)| v & b != 0).map(|(_, n)| n.to_string()).collect()
}

const TYPE_FLAGS: [(u32, &str); 12] = [
    (0x1, "appobject"),
    (0x2, "cancreate"),
    (0x4, "licensed"),
    (0x10, "hidden"),
    (0x20, "control"),
    (DUAL, "dual"),
    (0x80, "nonextensible"),
    (0x100, "oleautomation"),
    (0x200, "restricted"),
    (0x400, "aggregatable"),
    (0x800, "replaceable"),
    (0x4000, "proxy"),
];
const PARAM_FLAGS: [(u32, &str); 6] = [(1, "in"), (2, "out"), (4, "lcid"), (8, "retval"), (0x10, "optional"), (0x20, "defaultvalue")];
const IMPL_FLAGS: [(u32, &str); 4] = [(1, "default"), (2, "source"), (4, "restricted"), (8, "defaultvtable")];

fn params(ps: &[TParam]) -> Vec<Param> {
    ps.iter().map(|p| Param { name: p.name.clone(), ty: p.ty.clone(), attrs: flags(p.flags, &PARAM_FLAGS) }).collect()
}

/// The C++ vtable name: property accessors are `get_X` / `put_X` / `putref_X`.
fn vtable_name(f: &TFunc) -> String {
    match f.invkind {
        2 => format!("get_{}", f.name),
        4 => format!("put_{}", f.name),
        8 => format!("putref_{}", f.name),
        _ => f.name.clone(),
    }
}

fn function(f: &TFunc) -> Member {
    Member { name: f.name.clone(), ty: f.ret.clone(), params: params(&f.params), doc: f.doc.clone(), ..Default::default() }
}

fn base(t: &TType) -> Option<Ref> {
    match (t.kind.as_str(), t.impls.first()) {
        ("interface" | "dispinterface", Some((r, _))) => Some(Ref::new(r.name.clone(), r.guid.clone())),
        ("dispinterface", None) => Some(Ref::new("IDispatch", Some(IDISPATCH.into()))),
        _ => None,
    }
}

/// The item that is `t` already: of its kind family, preferably of its name.
fn find(items: &Items, guid: &str, k: Kind, name: &str) -> Option<usize> {
    let c: Vec<usize> = items.with_guid(guid).iter().copied().filter(|&i| family(items.all[i].kind()) == family(k)).collect();
    let named = |i: &usize, eq: &dyn Fn(&str) -> bool| eq(&items.all[*i].name) || items.all[*i].aliases.iter().any(|a| eq(a));
    c.iter().find(|i| named(i, &|n| n == name)).or_else(|| c.iter().find(|i| named(i, &|n| n.eq_ignore_ascii_case(name)))).or(c.first()).copied()
}

/// Add what a library says about `t` to item `i`.
fn annotate(items: &mut Items, i: usize, t: &TType, lib: &TLib) {
    let e = &mut items.all[i];
    e.source(&format!("tlb:{}", lib.file));
    // stdole's dispinterface `Font` is ocidl.h's IFontDisp (same IID): keep the library's name.
    if !e.name.eq_ignore_ascii_case(&t.name) {
        e.alias(&t.name);
    }
    e.typelib.get_or_insert_with(|| Ref::new(lib.name.clone(), lib.libid.clone()));
    if e.doc.is_none() {
        e.doc = t.doc.clone();
    }
    if e.attrs.is_empty() {
        e.attrs = flags(t.flags, &TYPE_FLAGS);
    }
    // Methods match by slot, name and number of parameters.
    for f in &t.funcs {
        let Some(slot) = f.offset.map(|o| o / 8) else { continue };
        let name = vtable_name(f);
        let m = e.interface.iter_mut().flat_map(|x| &mut x.methods).find(|m| m.slot == slot && m.name.eq_ignore_ascii_case(&name));
        if let Some(m) = m.filter(|m| m.dispid.is_none() && m.params.len() == f.params.len()) {
            m.dispid = Some(f.memid);
            m.doc = f.doc.clone();
            for (p, q) in m.params.iter_mut().zip(params(&f.params)) {
                if p.name.is_empty() {
                    (p.name, p.attrs) = (q.name, q.attrs);
                }
            }
        }
    }
    match t.kind.as_str() {
        "dispinterface" if t.flags & DUAL == 0 && e.dispatch.is_empty() => {
            let kind = |k: u32| match k {
                2 => "propget",
                4 => "propput",
                8 => "propputref",
                _ => "method",
            };
            e.dispatch = t.funcs.iter().map(|f| Member { dispid: Some(f.memid), kind: Some(kind(f.invkind).into()), ..function(f) }).collect();
            e.dispatch.extend(t.vars.iter().map(|v| Member {
                name: v.name.clone(),
                dispid: Some(v.memid),
                kind: Some("property".into()),
                ty: v.ty.clone(),
                doc: v.doc.clone(),
                ..Default::default()
            }));
        }
        "coclass" if e.implements.is_empty() => {
            e.implements = t.impls.iter().map(|(r, f)| (Ref::new(r.name.clone(), r.guid.clone()), flags(*f, &IMPL_FLAGS))).collect();
        }
        "enum" | "record" | "union" | "module" => {
            if e.members.is_empty() {
                e.members = t
                    .vars
                    .iter()
                    .map(|v| Member { name: v.name.clone(), ty: v.ty.clone(), value: v.value.clone(), doc: v.doc.clone(), ..Default::default() })
                    .collect();
            }
            if t.kind == "module" && e.functions.is_empty() {
                e.functions = t.funcs.iter().map(function).collect();
            }
        }
        "alias" if e.alias_of.is_none() => e.alias_of = t.alias_of.clone(),
        _ => {}
    }
}

pub fn merge(facts: &TypelibFacts, items: &mut Items) {
    // One item per LIBID: MSMQ's three versions are one library with three files.
    for lib in &facts.libs {
        let Some(g) = &lib.libid else { continue };
        let i = items.find(g, |k| k == Kind::Typelib).unwrap_or_else(|| items.add(Kind::Typelib, lib.name.clone(), rank::TYPELIB, Some(g.clone())));
        let e = &mut items.all[i];
        e.source(&format!("tlb:{}", lib.file));
        if e.doc.is_none() {
            e.doc = lib.doc.clone();
        }
        let l = e.library.get_or_insert_with(|| Library { lcid: lib.lcid, ..Default::default() });
        let file = (lib.file.clone(), lib.version.clone());
        if !l.files.contains(&file) {
            l.files.push(file);
        }
        for t in lib.types.iter().filter(|t| t.guid.is_some()) {
            let row = (kind(t), Ref::new(t.name.clone(), t.guid.clone()));
            if !l.types.contains(&row) {
                l.types.push(row);
            }
        }
    }
    // (Types without a GUID have no identity across files; they are left out.)
    let (mut merged, mut created) = (0, 0);
    // Interfaces that libraries alone describe: own methods, base.
    let mut shapes: HashMap<usize, (&TType, Vec<Method>)> = HashMap::new();
    for lib in &facts.libs {
        for t in &lib.types {
            let Some(g) = &t.guid else { continue };
            let k = kind(t);
            let i = match find(items, g, k, &t.name) {
                Some(i) => {
                    merged += 1;
                    i
                }
                None => {
                    created += 1;
                    let i = items.add(k, t.name.clone(), rank::TYPELIB, Some(g.clone()));
                    if k.is_interface() {
                        let mut own: Vec<Method> = t
                            .funcs
                            .iter()
                            .filter_map(|f| Some(Method { slot: f.offset? / 8, name: vtable_name(f), ret: Some(f.ret.clone()), params: params(&f.params), ..Default::default() }))
                            .collect();
                        own.sort_by_key(|m| m.slot);
                        shapes.insert(i, (t, own.clone()));
                        items.all[i].interface = Some(Interface { bases: base(t).into_iter().collect(), slots: own.last().map_or(0, |m| m.slot + 1), methods: own, ..Default::default() });
                    }
                    i
                }
            };
            annotate(items, i, t, lib);
        }
    }
    // An interface that adds nothing is as long as its base.
    fn slots(items: &Items, i: usize, depth: u32) -> u32 {
        let Some(f) = &items.all[i].interface else { return 0 };
        let base = f.bases.first().and_then(|b| items.interface(b.guid.as_deref()?)).filter(|&b| b != i && depth < 32);
        f.slots.max(base.map_or(0, |b| slots(items, b, depth + 1)))
    }
    for &i in shapes.keys() {
        let n = slots(items, i, 0);
        items.all[i].interface.as_mut().unwrap().slots = n;
    }
    eprintln!("type libraries: {} libraries, {merged} descriptions of known types, {created} new types", facts.libs.len());
}
