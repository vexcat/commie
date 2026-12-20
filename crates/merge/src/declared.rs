//! Types that headers and metadata declare. Both are authoritative: names, order and number of
//! methods are taken as they are. Headers give C++ types; metadata gives the projected ones and
//! parameter names, which replace the C++ ones on the interfaces it describes.
use crate::catalog::{Interface, Item, Kind, Method, Param, Ref, WinRt};
use crate::items::{Items, rank};
use crate::spelling::{clean, clean_type};
use commie_core::guid::{IINSPECTABLE, IUNKNOWN};
use commie_facts::guidsymbols::GuidSymbolFacts;
use commie_facts::headers::{GuidSym, HeaderFacts, VType};
use commie_facts::winmd::{WClass, WMethod, WinmdFacts, WinmdFile};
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

/// What a header was part of: `sdk:` or `wdk:` and the kit's version.
fn kit(facts: &HeaderFacts, file: &str) -> String {
    match &facts.wdk_version {
        Some(v) if facts.kernel || file.starts_with("wdk/") => format!("wdk:{v}"),
        _ => format!("sdk:{}", facts.sdk_version),
    }
}

/// `symbols`: the binaries' GUID symbols, for IIDs whose values no header has. Names refer to
/// what the same document declares: the SDK's and the WDK's kernel-mode headers are two, each
/// with an `IUnknown` of its own.
pub fn headers(facts: &HeaderFacts, symbols: &GuidSymbolFacts, items: &mut Items) {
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
        e.source(&kit(facts, &t.file));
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
                returns_struct: m.returns_struct,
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
    let mut ours: Vec<usize> = index.values().copied().collect();
    ours.sort();
    let by_name: HashMap<String, usize> = ours.iter().map(|&i| (items.all[i].name.clone(), i)).collect();
    // `extern "C"` takes constants out of the namespace that the interface is in (prnasntp.h).
    let mut inside: HashMap<&str, Vec<&String>> = HashMap::new();
    for n in by_name.keys() {
        if let Some((_, bare)) = n.rsplit_once("::").filter(|_| !n.contains('<')) {
            inside.entry(bare).or_default().push(n);
        }
    }
    // KS-style headers name the IID with a uuid'd struct instead (dmusicks.h's
    // `DEFINE_GUIDSTRUCT("…", IID_IMXF)`).
    let constants = facts.guids.iter().filter(|g| g.kind == "guid").map(|g| (&g.name, &g.guid));
    let structs = facts.uuids.iter().filter(|u| u.tag == "struct").map(|u| (&u.name, &u.guid));
    let mut iids: HashSet<(&str, &str)> = HashSet::new();
    for (constant, guid) in constants.chain(structs) {
        let Some(name) = constant.strip_prefix("IID_").or_else(|| constant.strip_prefix("DIID_")) else { continue };
        let name = match inside.get(name) {
            Some(n) if n.len() == 1 && !by_name.contains_key(name) => n[0].as_str(),
            _ => name,
        };
        let Some(&i) = by_name.get(name).filter(|&&i| items.all[i].guid.is_none()) else { continue };
        if items.with_guid(guid).iter().any(|&j| items.all[j].name == name) {
            continue;
        }
        items.set_guid(i, guid);
        items.all[i].kind = Some(Kind::Interface);
        items.all[i].alias(constant);
        iids.insert((constant.as_str(), guid.as_str()));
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
    let source = kit(facts, "");
    let vtypes: HashSet<(&str, Option<&str>)> = facts.types.iter().map(|t| (t.name.as_str(), t.guid.as_deref())).collect();
    for u in &facts.uuids {
        // Templates that merely inherit a uuid (WRL's AggregateType<Class, IFoo>) are nothing.
        if vtypes.contains(&(u.name.as_str(), Some(u.guid.as_str()))) || vtypes.contains(&(u.name.as_str(), None)) || u.name.contains('<') || iids.contains(&(u.name.as_str(), u.guid.as_str())) {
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

pub fn winrt_method(m: &WMethod) -> Method {
    Method {
        slot: m.offset / 8,
        name: m.name.clone(),
        projected: m.projected.clone(),
        ret: Some(m.ret.clone()),
        params: m.params.iter().map(|p| Param { name: p.name.clone(), ty: p.ty.clone(), attrs: if p.out { vec!["out".into()] } else { vec![] } }).collect(),
        ..Default::default()
    }
}

/// A class's default interface, or else the first that makes it, by IID where the file has it:
/// classes of one name that don't share it are unrelated (WinUI 2's and 3's).
fn class_identity(c: &WClass, file: &WinmdFile) -> Option<String> {
    let first = c.default_interface.as_ref().or(c.statics.first()).or(c.factories.first())?;
    let found = file.interfaces.binary_search_by(|w| w.name.as_str().cmp(first));
    Some(found.ok().and_then(|i| file.interfaces[i].iid.clone()).unwrap_or_else(|| first.clone()))
}

fn add_missing(to: &mut Vec<String>, from: &[String]) {
    for x in from {
        if !to.contains(x) {
            to.push(x.clone());
        }
    }
}

/// An IID's declaration never changes, so the first file to have it (the SDK's, if it does)
/// describes an interface. Classes grow: they have what any version of them has.
pub fn metadata(facts: &WinmdFacts, sdk: &str, items: &mut Items) {
    let of_sdk = format!("winmd:{sdk}");
    let mut interfaces: HashMap<(&Option<String>, &str), usize> = HashMap::new();
    let mut classes: HashMap<(&str, Option<String>), usize> = HashMap::new();
    for (n, file) in facts.files.iter().enumerate() {
        let source = match &file.comp {
            None => of_sdk.clone(),
            Some(_) => format!("winmd:{}", file.path.rsplit('\\').next().unwrap_or(&file.path)),
        };
        // (Windows' copy of what the SDK declares says nothing new.)
        let seen_in = |e: &mut Item| {
            if !e.sources.contains(&of_sdk) {
                e.source(&source);
            }
            e.metadata.push(n as u32);
        };
        for w in &file.interfaces {
            if let Some(&i) = interfaces.get(&(&w.iid, w.name.as_str())) {
                seen_in(&mut items.all[i]);
                continue;
            }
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
            interfaces.insert((&w.iid, &w.name), i);
            let e = &mut items.all[i];
            seen_in(e);
            // The same interface in another namespace (Windows.UI.Xaml's and Microsoft.UI.Xaml's ICommand).
            if e.winrt.is_some() {
                e.alias(&name);
                continue;
            }
            if e.name != name {
                let old = std::mem::replace(&mut e.name, name);
                e.alias(&old);
            }
            e.alias(&w.name);
            // What MIDL calls a delegate in C++, which binaries' symbols do too.
            if let Some((ns, n)) = w.name.rsplit_once('.').filter(|_| w.delegate && w.generic_params.is_empty()) {
                e.alias(&format!("{ns}.I{n}"));
            }
            if let Some(f) = &mut e.interface {
                f.methods = w.methods.iter().map(winrt_method).collect();
            }
            e.winrt = Some(WinRt { delegate: w.delegate, requires: w.requires.clone(), exclusive_to: w.exclusive_to.clone(), ..Default::default() });
        }
        for c in &file.classes {
            let i = *classes.entry((&c.name, class_identity(c, file))).or_insert_with(|| {
                let i = items.add(Kind::RuntimeClass, c.name.clone(), rank::DECLARED, None);
                items.all[i].winrt = Some(WinRt { extends: c.extends.clone(), default_interface: c.default_interface.clone(), ..Default::default() });
                i
            });
            let e = &mut items.all[i];
            seen_in(e);
            let w = e.winrt.as_mut().unwrap();
            add_missing(&mut w.interfaces, &c.interfaces);
            add_missing(&mut w.statics, &c.statics);
            add_missing(&mut w.factories, &c.factories);
            w.activatable |= c.activatable;
        }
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
            e.metadata.extend(other.metadata);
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
    let source = kit(facts, "");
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

/// IID constants left on their own because, when [`constants`] ran, only binaries had their
/// interface (portcls.h's IID_IWaveCyclicClock): another name for it now.
pub fn fold_iids(items: &mut Items) {
    let mut dead = vec![false; items.all.len()];
    for c in 0..items.all.len() {
        let e = &items.all[c];
        let (Kind::Guid, Some(guid)) = (e.kind(), &e.guid) else { continue };
        let Some(bare) = e.name.strip_prefix("IID_").or_else(|| e.name.strip_prefix("DIID_")).filter(|n| !n.is_empty()) else { continue };
        let Some(i) = items.interface_called(guid, Some(bare)) else { continue };
        let (bare, name, sources) = (clean(bare), e.name.clone(), e.sources.clone());
        let f = &mut items.all[i];
        if !f.is_named() {
            f.propose(&bare, rank::SYMBOLS);
        }
        f.alias(&name);
        sources.iter().for_each(|s| f.source(s));
        dead[c] = true;
    }
    items.remove(&dead);
}

#[cfg(test)]
mod tests {
    use super::*;
    use commie_facts::guidsymbols::GuidSymbolFile;
    use commie_facts::headers::UuidOf;

    #[test]
    fn iid_constants() {
        assert_eq!(iid_constant("IID_ITextHost"), Some("ITextHost"));
        assert_eq!(iid_constant("?IID_ITextHost@@3U_GUID@@B"), Some("ITextHost"));
        assert_eq!(iid_constant("?IID_ITextHost@Other@@3U_GUID@@B"), None);
        assert_eq!(iid_constant("CLSID_Foo"), None);
    }

    /// An IID constant becomes another name of the interface that binaries found later.
    #[test]
    fn late_iids() {
        let mut items = Items::default();
        let c = items.add(Kind::Guid, "IID_IWaveCyclicClock".into(), rank::DECLARED, Some("1".into()));
        items.all[c].source("sdk:1");
        items.add(Kind::Guid, "IID_IOther".into(), rank::DECLARED, Some("2".into()));
        items.add(Kind::Guid, "CLSID_Thing".into(), rank::DECLARED, Some("3".into()));
        let named = items.add(Kind::Interface, "IWaveCyclicClock".into(), rank::SYMBOLS, Some("1".into()));
        items.all[named].source("win:1");
        items.add(Kind::Interface, "{3}".into(), rank::NONE, Some("3".into()));
        items.add(Kind::Interface, "{4}".into(), rank::NONE, Some("4".into()));
        items.add(Kind::Guid, "DIID_IFour".into(), rank::DECLARED, Some("4".into()));
        fold_iids(&mut items);
        let names: Vec<&str> = items.all.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["IID_IOther", "CLSID_Thing", "IWaveCyclicClock", "{3}", "IFour"]);
        assert_eq!(items.all[2].aliases, ["IID_IWaveCyclicClock"]);
        assert_eq!(items.all[2].sources, ["win:1", "sdk:1"]);
        assert_eq!(items.with_guid("1"), [2]);
        assert_eq!(items.all[4].aliases, ["DIID_IFour"]);
    }

    /// Same name, other class: WinUI 2 and 3. Same class, newer: the union.
    #[test]
    fn metadata_files() {
        use commie_facts::winmd::WInterface;
        let iface = |name: &str, iid: &str| WInterface { name: name.into(), delegate: false, generic_params: vec![], iid: Some(iid.into()), requires: vec![], exclusive_to: None, methods: vec![] };
        let class = |interfaces: &[&str]| WClass {
            name: "M.Button".into(),
            extends: None,
            default_interface: Some(interfaces[0].into()),
            interfaces: interfaces.iter().map(|s| s.to_string()).collect(),
            statics: vec![],
            factories: vec![],
            activatable: false,
        };
        let file = |path: &str, interfaces, c| WinmdFile { comp: Some("c".into()), path: path.into(), interfaces, classes: vec![c], ..Default::default() };
        let facts = WinmdFacts {
            files: vec![
                file(r"three\m.winmd", vec![iface("M.IButton", "3")], class(&["M.IButton"])),
                file(r"three.new\m.winmd", vec![iface("M.IButton", "3"), iface("M.IButton2", "32")], class(&["M.IButton", "M.IButton2"])),
                file(r"two\m.winmd", vec![iface("M.IButton", "2")], class(&["M.IButton"])),
            ],
            errors: vec![],
        };
        let mut items = Items::default();
        metadata(&facts, "1", &mut items);
        crate::link::signatures(&mut items.all);
        let classes: Vec<&Item> = items.all.iter().filter(|e| e.kind() == Kind::RuntimeClass).collect();
        assert_eq!(classes.len(), 2);
        assert_eq!(classes[0].winrt.as_ref().unwrap().interfaces, ["M.IButton", "M.IButton2"]);
        let of = |e: &Item| items.all[e.links["M.IButton"] as usize].guid.clone().unwrap();
        assert_eq!((of(classes[0]), of(classes[1])), ("3".into(), "2".into()));
        assert_eq!(items.all.iter().filter(|e| e.kind() == Kind::Interface).count(), 3);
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

        // Constants that `extern "C"` took out of the interface's namespace.
        let iid = |name: &str, guid: &str| GuidSym { name: name.into(), guid: guid.into(), kind: "guid".into(), pid: None, seen_in: 1 };
        let headers = HeaderFacts {
            types: vec![ty("N::IOne"), ty("N::ITwo"), ty("N::IBoth"), ty("M::IBoth")],
            guids: vec![iid("IID_IOne", "1"), iid("IID_ITwo", "1"), iid("IID_IBoth", "2")],
            ..Default::default()
        };
        let mut items = Items::default();
        super::headers(&headers, &GuidSymbolFacts::default(), &mut items);
        let guids: Vec<_> = items.all.iter().map(|e| e.guid.as_deref()).collect();
        assert_eq!(guids, [Some("1"), Some("1"), None, None]);

        // KS-style: `DEFINE_GUIDSTRUCT("…", IID_IMXF)` is a uuid'd struct, and no item of its own.
        let uuid = |name: &str, guid: &str| UuidOf { name: name.into(), guid: guid.into(), tag: "struct".into() };
        let headers = HeaderFacts { types: vec![ty("IMXF")], uuids: vec![uuid("IID_IMXF", "3"), uuid("KSNAME_Filter", "4")], ..Default::default() };
        let mut items = Items::default();
        super::headers(&headers, &GuidSymbolFacts::default(), &mut items);
        let got: Vec<_> = items.all.iter().map(|e| (e.name.as_str(), e.guid.as_deref())).collect();
        assert_eq!(got, [("IMXF", Some("3")), ("KSNAME_Filter", Some("4"))]);
    }
}
