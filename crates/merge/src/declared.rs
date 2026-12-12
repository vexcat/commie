//! Types that headers and metadata declare. Both are authoritative: names, order and number of
//! methods are taken as they are. Headers give C++ types; metadata gives the projected ones and
//! parameter names, which replace the C++ ones on the interfaces it describes.
use crate::catalog::{Interface, Item, Kind, Method, Param, Ref, WinRt};
use crate::items::{Items, rank};
use crate::spelling::{clean, clean_type};
use commie_core::guid::{IINSPECTABLE, IUNKNOWN};
use commie_facts::guidsymbols::GuidSymbolFacts;
use commie_facts::headers::{GuidSym, HeaderFacts, VType};
use commie_facts::winmd::{WMethod, WinmdFacts};
use std::collections::{HashMap, HashSet};

/// Types by identity (`VType::key`) and, for bases recorded without an IID, by name.
struct Types<'a> {
    by_key: HashMap<String, &'a VType>,
    by_name: HashMap<&'a str, &'a VType>,
}

impl<'a> Types<'a> {
    /// The primary base: exact via the IID seen in the same compilation, else by name.
    fn base(&self, t: &VType) -> Option<&'a VType> {
        let name = t.bases.first()?;
        let guid = t.base_guids.first().cloned().flatten();
        let probe = VType { name: name.clone(), guid, file: String::new(), line: 0, size: 0, bases: vec![], base_guids: vec![], methods: vec![] };
        self.by_key.get(&probe.key()).or_else(|| self.by_name.get(name.as_str())).copied()
    }

    /// The type, then its primary bases outwards.
    fn chain(&self, t: &'a VType) -> Vec<&'a VType> {
        let mut v = vec![t];
        while let Some(b) = self.base(v.last().unwrap()).filter(|_| v.len() < 32) {
            v.push(b);
        }
        v
    }
}

/// MIDL puts a WinRT generic instance's methods in a helper base of its own, `IFoo_impl<T>`.
fn is_helper(t: &str) -> bool {
    t.contains("_impl<")
}

/// `IFoo` of `IID_IFoo`, decorated or not. Not of one inside a namespace, which may be another's.
fn iid_constant(sym: &str) -> Option<&str> {
    let plain = match sym.strip_prefix('?') {
        Some(d) => d.split_once('@').filter(|(_, rest)| rest.starts_with('@'))?.0,
        None => sym,
    };
    plain.strip_prefix("IID_").or_else(|| plain.strip_prefix("DIID_")).filter(|n| !n.is_empty())
}

/// `symbols`: the binaries' GUID symbols, for IIDs whose values no header has.
pub fn headers(facts: &HeaderFacts, symbols: &GuidSymbolFacts, items: &mut Items) {
    let source = format!("sdk:{}", facts.sdk_version);
    let types = Types {
        by_key: facts.types.iter().map(|t| (t.key(), t)).collect(),
        by_name: facts.types.iter().rev().map(|t| (t.name.as_str(), t)).collect(),
    };
    // Windows headers rename what they can: a method `GetObject` is compiled as `GetObjectA`.
    let aw: HashSet<&str> = facts.aw_macros.iter().map(String::as_str).collect();
    let method_name = |n: &str| n.strip_suffix('A').filter(|b| aw.contains(b)).unwrap_or(n).to_string();

    let mut index: HashMap<String, usize> = HashMap::new();
    for t in &facts.types {
        // Templates that only inherit their uuid from a base (ATL's
        // _NoAddRefReleaseOnCComPtr<IFoo>, ...) are helpers, not interfaces.
        if is_helper(&t.name) || t.name.contains('<') && t.guid.is_some() && t.bases.iter().zip(&t.base_guids).any(|(b, g)| !b.contains('<') && *g == t.guid) {
            continue;
        }
        let chain = types.chain(t);
        let root = chain.last().unwrap();
        let com = t.guid.is_some() || root.name == "IUnknown" || root.bases.first().is_some_and(|b| b == "IUnknown");
        let i = items.add(if com { Kind::Interface } else { Kind::VClass }, t.name.clone(), rank::DECLARED, t.guid.clone());
        index.insert(t.key(), i);
        let e = &mut items.all[i];
        let name = clean(&t.name);
        if name != t.name {
            e.name = name;
            e.alias(&t.name);
        }
        e.source(&source);
        e.headers.push((t.file.clone(), t.line));
        // Helper bases are folded into the instance.
        let helpers: Vec<&VType> = chain[1..].iter().copied().take_while(|b| is_helper(&b.name)).collect();
        let shown = helpers.last().copied().unwrap_or(t);
        let mut methods: Vec<Method> = helpers
            .iter()
            .chain([&t])
            .flat_map(|t| &t.methods)
            .map(|m| Method {
                slot: m.offset / 8,
                name: method_name(&m.name),
                ret: Some(clean_type(&m.ret)),
                params: m.params.iter().map(|p| Param { ty: clean_type(p), ..Default::default() }).collect(),
                ..Default::default()
            })
            .collect();
        methods.sort_by_key(|m| m.slot);
        let slots = chain.iter().flat_map(|t| &t.methods).map(|m| m.offset / 8 + 1).max().unwrap_or(0);
        let bases = shown.bases.iter().zip(&shown.base_guids).map(|(b, g)| Ref::new(clean(b), g.clone())).collect();
        e.interface = Some(Interface { bases, methods, slots, ..Default::default() });
    }
    // Bases resolve exactly as the compiler saw them.
    for t in &facts.types {
        let Some(&i) = index.get(&t.key()) else { continue };
        let base = types.chain(t)[1..].iter().find(|b| !is_helper(&b.name)).and_then(|b| index.get(&b.key()));
        if let (Some(b), Some(r)) = (base, items.all[i].interface.as_mut().unwrap().bases.first_mut()) {
            r.item = Some(*b as u32);
        }
    }

    // Interfaces declared without a uuid (cor.h's IMetaDataImport, ...) get their IID from a
    // same-named IID_ constant, unless the interface with that IID already has the name
    // (dsound.h redeclares strmif.h's IReferenceClock without one).
    let by_name: HashMap<String, usize> =
        items.all.iter().enumerate().filter(|(_, e)| matches!(e.kind(), Kind::Interface | Kind::VClass)).map(|(i, e)| (e.name.clone(), i)).collect();
    for g in facts.guids.iter().filter(|g| g.kind == "guid") {
        let Some(name) = g.name.strip_prefix("IID_").or_else(|| g.name.strip_prefix("DIID_")) else { continue };
        let Some(&i) = by_name.get(name).filter(|&&i| items.all[i].guid.is_none()) else { continue };
        if items.with_guid(&g.guid).iter().any(|&j| items.all[j].name == name) {
            continue;
        }
        items.set_guid(i, &g.guid);
        items.all[i].kind = Some(Kind::Interface);
        items.all[i].alias(&g.name);
    }

    // Some headers only declare the constant (`EXTERN_C const IID IID_ITextServices;`): its
    // value is in the binaries. Unrelated interfaces can share a name (MAPI's and CDO's
    // IMessage), so only if all of them agree.
    let mut values: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (sym, guid) in symbols.files.iter().flat_map(|f| &f.symbols) {
        if let Some(name) = iid_constant(sym) {
            values.entry(name).or_default().insert(guid);
        }
    }
    for (name, &i) in &by_name {
        if items.all[i].guid.is_some() || items.all[i].kind() != Kind::Interface {
            continue;
        }
        let Some(guids) = values.get(name.as_str()).filter(|g| g.len() == 1) else { continue };
        let guid = guids.iter().next().unwrap();
        if items.with_guid(guid).iter().any(|&j| items.all[j].name == *name) {
            continue;
        }
        items.set_guid(i, guid);
        items.all[i].alias(&format!("IID_{name}"));
    }

    // uuid'd records without a vtable.
    let vtypes: HashSet<(&str, Option<&str>)> = facts.types.iter().map(|t| (t.name.as_str(), t.guid.as_deref())).collect();
    for u in &facts.uuids {
        // Templates that merely inherit a uuid (WRL's AggregateType<Class, IFoo>) are nothing.
        if vtypes.contains(&(u.name.as_str(), Some(u.guid.as_str()))) || vtypes.contains(&(u.name.as_str(), None)) || u.name.contains('<') {
            continue;
        }
        // MIDL declares coclasses as `class DECLSPEC_UUID(...) X;`; a uuid'd `struct` without
        // a vtable is a named GUID (ksmedia's DEFINE_GUIDSTRUCT).
        let kind = if u.tag == "struct" { Kind::Guid } else { Kind::Coclass };
        let i = items.add(kind, u.name.clone(), rank::DECLARED, Some(u.guid.clone()));
        items.all[i].source(&source);
    }
}

/// `IFoo`N` with parameters -> `IFoo<T, U>`.
fn definition(name: &str, params: &[String]) -> String {
    match params {
        [] => name.into(),
        _ => format!("{}<{}>", name.split('`').next().unwrap_or(name), params.join(", ")),
    }
}

fn winrt_method(m: &WMethod) -> Method {
    Method {
        slot: m.offset / 8,
        name: m.name.clone(),
        projected: m.projected.clone(),
        ret: Some(m.ret.clone()),
        params: m.params.iter().map(|p| Param { name: p.name.clone(), ty: p.ty.clone(), attrs: if p.out { vec!["out".into()] } else { vec![] } }).collect(),
        ..Default::default()
    }
}

pub fn metadata(facts: &WinmdFacts, sdk: &str, items: &mut Items) {
    let source = format!("winmd:{sdk}");
    for w in &facts.interfaces {
        let name = definition(&w.name, &w.generic_params);
        // The ABI header type with this IID (a delegate is `IFooHandler` there), else any
        // interface. Not just the first with the IID: some interop interfaces reuse one
        // (IRadialControllerIndependentInputSourceInterop / IRadialController2).
        let same = |e: &Item| e.kind() == Kind::Interface;
        let abi = |e: &Item| e.aliases.iter().any(|a| a.starts_with("ABI::"));
        let found = w.iid.as_ref().filter(|_| w.generic_params.is_empty()).map(|g| items.with_guid(g)).unwrap_or(&[]);
        let found = found.iter().find(|&&i| same(&items.all[i]) && abi(&items.all[i])).or_else(|| found.iter().find(|&&i| same(&items.all[i]))).copied();
        let i = found.unwrap_or_else(|| {
            let i = items.add(Kind::Interface, name.clone(), rank::DECLARED, w.iid.clone());
            let base = if w.delegate { Ref::new("IUnknown", Some(IUNKNOWN.into())) } else { Ref::new("IInspectable", Some(IINSPECTABLE.into())) };
            let first = if w.delegate { 3 } else { 6 };
            items.all[i].interface = Some(Interface { bases: vec![base], slots: first + w.methods.len() as u32, ..Default::default() });
            i
        });
        let e = &mut items.all[i];
        if e.name != name {
            let old = std::mem::replace(&mut e.name, name);
            e.alias(&old);
        }
        e.alias(&w.name);
        e.source(&source);
        if let Some(f) = &mut e.interface {
            f.methods = w.methods.iter().map(winrt_method).collect();
        }
        e.winrt = Some(WinRt { delegate: w.delegate, requires: w.requires.clone(), exclusive_to: w.exclusive_to.clone(), ..Default::default() });
    }
    for c in &facts.classes {
        let i = items.add(Kind::RuntimeClass, c.name.clone(), rank::DECLARED, None);
        let e = &mut items.all[i];
        e.source(&source);
        e.winrt = Some(WinRt {
            extends: c.extends.clone(),
            default_interface: c.default_interface.clone(),
            interfaces: c.interfaces.clone(),
            statics: c.statics.clone(),
            factories: c.factories.clone(),
            activatable: c.activatable,
            ..Default::default()
        });
    }
}

/// Header interfaces that declare the same IID more than once: the same interface under two
/// names (`IMFAsyncResult` / `IRtwqAsyncResult`) becomes one item; different ones stay.
/// `weight`: how often binaries use a name for the IID.
pub fn unite(items: &mut Items, weight: impl Fn(&str, &str) -> u32) {
    let mut dead = vec![false; items.all.len()];
    for i in 0..items.all.len() {
        let Some(g) = items.all[i].guid.clone().filter(|_| items.all[i].kind() == Kind::Interface && !dead[i]) else { continue };
        let shape = |i: usize| -> Vec<(u32, String, usize)> {
            let f = items.all[i].interface.as_ref();
            f.into_iter().flat_map(|f| &f.methods).map(|m| (m.slot, m.name.to_ascii_lowercase(), m.params.len())).collect()
        };
        let mut same: Vec<usize> = items.with_guid(&g).iter().copied().filter(|&j| !dead[j] && items.all[j].kind() == Kind::Interface && shape(j) == shape(i)).collect();
        if same.len() < 2 {
            continue;
        }
        same.sort_by_key(|&j| (items.all[j].winrt.is_none(), std::cmp::Reverse(weight(&g, &items.all[j].name)), j));
        for &j in &same[1..] {
            dead[j] = true;
            let other = std::mem::take(&mut items.all[j]);
            let e = &mut items.all[same[0]];
            e.headers.extend(other.headers);
            for n in std::iter::once(&other.name).chain(&other.aliases) {
                e.alias(n);
            }
            for s in &other.sources {
                e.source(s);
            }
            // Bases pointing there.
            for x in items.all.iter_mut().filter_map(|e| e.interface.as_mut()).flat_map(|f| &mut f.bases) {
                if x.item == Some(j as u32) {
                    x.item = Some(same[0] as u32);
                }
            }
        }
    }
    items.remove(&dead);
}

/// GUID constants: another name for an item with the GUID, else items of their own.
pub fn constants(facts: &HeaderFacts, items: &mut Items) {
    let source = format!("sdk:{}", facts.sdk_version);
    for GuidSym { name, guid, kind, pid, .. } in &facts.guids {
        if kind == "guid" {
            let bare = name.split_once('_').map(|(_, r)| r).unwrap_or("");
            let fits = |e: &Item| e.name == *name || e.name == bare || e.aliases.iter().any(|a| a == bare || a == name);
            let role = |e: &Item| match name.split('_').next().unwrap_or("") {
                "IID" | "DIID" => e.kind().is_interface(),
                "CLSID" => e.kind() == Kind::Coclass,
                "LIBID" => e.kind() == Kind::Typelib,
                _ => false,
            };
            let with = items.with_guid(guid);
            let of_role = with.iter().find(|&&i| role(&items.all[i])).copied();
            if let Some(i) = of_role.or_else(|| with.iter().find(|&&i| fits(&items.all[i])).copied()) {
                let e = &mut items.all[i];
                // (`CLSID_Foo` names a class better than a registered description does.)
                if of_role.is_some() && !e.is_named() {
                    e.propose(&clean(bare), rank::SYMBOLS);
                }
                e.alias(name);
                continue;
            }
        }
        let k = match kind.as_str() {
            "propertykey" => Kind::PropertyKey,
            "devpropkey" => Kind::DevPropKey,
            _ => Kind::Guid,
        };
        let i = items.add(k, name.clone(), rank::DECLARED, Some(guid.clone()));
        items.all[i].pid = *pid;
        items.all[i].source(&source);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use commie_facts::guidsymbols::GuidSymbolFile;

    #[test]
    fn iid_constants() {
        assert_eq!(iid_constant("IID_ITextHost"), Some("ITextHost"));
        assert_eq!(iid_constant("?IID_ITextHost@@3U_GUID@@B"), Some("ITextHost"));
        assert_eq!(iid_constant("?IID_ITextHost@Other@@3U_GUID@@B"), None);
        assert_eq!(iid_constant("CLSID_Foo"), None);
    }

    /// An interface whose IID only binaries have gets it, unless they disagree.
    #[test]
    fn iids_from_binaries() {
        let ty = |name: &str| VType {
            name: name.into(),
            file: "um/x.h".into(),
            line: 1,
            size: 8,
            guid: None,
            bases: vec!["IUnknown".into()],
            base_guids: vec![Some(IUNKNOWN.into())],
            methods: vec![],
        };
        let headers = HeaderFacts { types: vec![ty("ITextServices"), ty("IMessage")], ..Default::default() };
        let file = |symbols: &[(&str, &str)]| GuidSymbolFile {
            comp: String::new(),
            path: String::new(),
            symbols: symbols.iter().map(|(s, g)| (s.to_string(), g.to_string())).collect(),
        };
        let text = "8d33f740-cf58-11ce-a89d-00aa006cadc5";
        let symbols = GuidSymbolFacts {
            files: vec![
                file(&[("IID_ITextServices", text), ("IID_IMessage", "00020307-0000-0000-c000-000000000046")]),
                file(&[("IID_ITextServices", text), ("IID_IMessage", "cd000020-8b95-11d1-82db-00c04fb1625d")]),
            ],
        };
        let mut items = Items::default();
        super::headers(&headers, &symbols, &mut items);
        let guid = |n: &str| items.all.iter().find(|e| e.name == n).unwrap().guid.as_deref();
        assert_eq!(guid("ITextServices"), Some(text));
        assert_eq!(guid("IMessage"), None);
    }
}
