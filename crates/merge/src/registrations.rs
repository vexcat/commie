//! Registrations: each object's keys, unchanged, on the item they are about.
//!
//! What registrations imply is kept apart from what they say: names are used where nothing
//! better is known, ProgIDs become aliases, proxy/stub classes are tied to their interfaces.
use crate::catalog::{Key, Kind, Registration};
use crate::components::Components;
use crate::items::{Items, rank};
use crate::spelling::{clean, interface_like, placeholder, unqualified};
use commie_core::guid;
use commie_facts::registry::RegistryFacts;
use std::collections::{BTreeMap, HashMap};

/// What a key is about.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
enum Object {
    Interface(String),
    Class(String),
    Typelib(String),
    App(String),
    /// Runtime class.
    Winrt(String),
    ProgId(String),
    /// An executable's entry under AppID.
    Exe(String),
    Server(String),
    /// Anything else.
    Other,
}

/// The object a key belongs to, whether the path is explicitly the 32-bit view's, and the rest
/// of the path below the object (lowercase).
fn object(path: &str) -> (Object, bool, String) {
    let l = path.to_ascii_lowercase();
    let l = l.trim_end_matches('\\');
    let other = (Object::Other, false, String::new());
    for root in [r"hkey_local_machine\software\microsoft\windowsruntime\", r"hkey_local_machine\software\wow6432node\microsoft\windowsruntime\"] {
        let Some(rest) = l.strip_prefix(root) else { continue };
        let mut s = rest.splitn(3, '\\');
        let (what, name, below) = (s.next().unwrap_or(""), s.next(), s.next().unwrap_or("").to_string());
        // Names keep their case.
        let Some(name) = name.map(|n| path[root.len() + what.len() + 1..][..n.len()].to_string()) else { return other };
        let o = match what {
            "activatableclassid" => Object::Winrt(name),
            "server" => Object::Server(name.to_ascii_lowercase()),
            "clsid" => guid::parse(&name).map(Object::Class).unwrap_or(Object::Other),
            _ => Object::Other,
        };
        return (o, root.contains("wow6432node"), format!(r"windowsruntime\{what}\{below}"));
    }
    for root in [r"hkey_classes_root\", r"hkey_local_machine\software\classes\", r"hkey_local_machine\software\wow6432node\classes\", r"hkey_current_user\software\classes\"] {
        let Some(rest) = l.strip_prefix(root) else { continue };
        let (wow, rest) = match rest.strip_prefix(r"wow6432node\") {
            Some(r) => (true, r),
            None => (root.contains("wow6432node"), rest),
        };
        let mut s = rest.splitn(3, '\\');
        let (what, name, below) = (s.next().unwrap_or(""), s.next(), s.next().unwrap_or(""));
        let g = name.and_then(guid::parse);
        return match (what, name, g) {
            ("interface", _, Some(g)) => (Object::Interface(g), wow, below.into()),
            ("clsid", _, Some(g)) => (Object::Class(g), wow, below.into()),
            ("typelib", _, Some(g)) => (Object::Typelib(g), wow, below.into()),
            ("appid", _, Some(g)) => (Object::App(g), wow, below.into()),
            ("appid", Some(exe), None) => (Object::Exe(exe.into()), wow, below.into()),
            ("interface" | "clsid" | "typelib" | "appid" | "", ..) => (Object::Other, wow, String::new()),
            _ => (Object::ProgId(what.into()), wow, rest[what.len()..].trim_start_matches('\\').into()),
        };
    }
    other
}

/// One object's keys in one component and view.
struct Group<'a> {
    component: &'a str,
    view: u8,
    /// (path below the object, key)
    keys: Vec<(String, &'a Key)>,
}

impl Group<'_> {
    /// Data of a value (`""`: the default one) of the key `below` the object.
    fn data(&self, below: &str, name: &str) -> Option<&str> {
        let vs = self.keys.iter().filter(|(b, _)| b == below).flat_map(|(_, k)| &k.values);
        vs.filter(|v| v.name.eq_ignore_ascii_case(name)).map(|v| v.data.trim()).find(|d| !d.is_empty())
    }
    fn guid(&self, below: &str, name: &str) -> Option<String> {
        self.data(below, name).and_then(guid::parse)
    }
}

/// What other stages of the merge may want to know.
#[derive(Default)]
pub struct Hints {
    /// `BaseInterface`, by IID.
    pub bases: HashMap<String, String>,
}

pub fn merge(facts: &RegistryFacts, build: &str, comps: &mut Components, items: &mut Items) -> Hints {
    let source = format!("win:{build}");
    let mut groups: BTreeMap<Object, Vec<Group>> = BTreeMap::new();
    for (id, keys) in &facts.components {
        let of_32 = comps.is_32bit(id);
        let mut mine: BTreeMap<(Object, u8), Vec<(String, &Key)>> = BTreeMap::new();
        for k in keys {
            let (o, wow, below) = object(&k.path);
            if o != Object::Other {
                mine.entry((o, if wow || of_32 { 32 } else { 64 })).or_default().push((below, k));
            }
        }
        for ((o, view), keys) in mine {
            groups.entry(o).or_default().push(Group { component: id, view, keys });
        }
    }

    // Keys elsewhere that are about an object: a ProgID's class, an executable's AppID, the
    // server a runtime class runs in.
    let mut extra: HashMap<Object, Vec<Object>> = HashMap::new();
    let mut progids: HashMap<String, Vec<String>> = HashMap::new();
    for (o, gs) in &groups {
        let to: Vec<Object> = match o {
            Object::ProgId(_) => gs.iter().filter_map(|g| g.guid("clsid", "")).map(Object::Class).collect(),
            Object::Exe(_) => gs.iter().filter_map(|g| g.guid("", "AppID")).map(Object::App).collect(),
            Object::Winrt(_) => {
                for s in gs.iter().filter_map(|g| g.data(r"windowsruntime\activatableclassid\", "Server")) {
                    let s = Object::Server(s.to_ascii_lowercase());
                    if groups.contains_key(&s) && !extra.get(o).is_some_and(|v| v.contains(&s)) {
                        extra.entry(o.clone()).or_default().push(s);
                    }
                }
                vec![]
            }
            _ => vec![],
        };
        for t in to {
            if let (Object::ProgId(_), Object::Class(c)) = (o, &t) {
                // As written.
                let path = &gs[0].keys[0].1.path;
                let name = path.split('\\').find(|s| matches!(o, Object::ProgId(p) if s.eq_ignore_ascii_case(p)));
                progids.entry(c.clone()).or_default().extend(name.map(String::from));
            }
            let v = extra.entry(t).or_default();
            if !v.contains(o) {
                v.push(o.clone());
            }
        }
    }

    // AppIDs that only an executable's entry mentions.
    for o in extra.keys().filter(|o| matches!(o, Object::App(_))) {
        groups.entry(o.clone()).or_default();
    }

    // Proxy/stub class -> the interfaces it serves.
    let mut serves: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    let mut hints = Hints::default();
    // (Of classes sharing a name, the first: the SDK's, if it has one.)
    let runtime: HashMap<String, usize> = items.all.iter().enumerate().rev().filter(|(_, e)| e.kind() == Kind::RuntimeClass).map(|(i, e)| (e.name.clone(), i)).collect();
    let mut counts: BTreeMap<&str, (u32, u32)> = BTreeMap::new();
    for (o, gs) in &groups {
        let first = |below: &str, name: &str| gs.iter().find_map(|g| g.data(below, name));
        let (kind, g, role) = match o {
            Object::Interface(g) => (Kind::Interface, g, "IID"),
            Object::Class(g) => (Kind::Coclass, g, "CLSID"),
            Object::Typelib(g) => (Kind::Typelib, g, "LIBID"),
            Object::App(g) => (Kind::AppId, g, "AppID"),
            Object::Winrt(n) => (Kind::RuntimeClass, n, ""),
            _ => continue,
        };
        let name = match o {
            Object::Winrt(n) => Some(n.clone()),
            Object::Typelib(_) => gs.iter().flat_map(|g| &g.keys).filter(|(b, _)| !b.is_empty() && !b.contains('\\')).flat_map(|(_, k)| &k.values).find(|v| v.name.is_empty() && !v.data.trim().is_empty()).map(|v| v.data.trim().into()),
            Object::App(_) => first("", "").map(String::from).or_else(|| {
                extra.get(o).into_iter().flatten().find_map(|x| if let Object::Exe(e) = x { Some(e.clone()) } else { None })
            }),
            Object::Class(g) => first("", "")
                .or_else(|| first("progid", ""))
                .or_else(|| first("versionindependentprogid", ""))
                .map(String::from)
                .or_else(|| progids.get(g).map(|p| p[0].clone()))
                .or_else(|| first(r"windowsruntime\clsid\", "ActivatableClassId").map(String::from)),
            _ => first("", "").map(String::from),
        };
        let have = match o {
            Object::Winrt(n) => runtime.get(n).copied(),
            Object::Interface(_) => items.interface_called(g, name.as_deref().map(clean).as_deref()),
            _ => items.find(g, |k| k == kind),
        };
        let n = counts.entry(kind.name()).or_default();
        let i = match have {
            Some(i) => {
                n.0 += 1;
                i
            }
            None => {
                n.1 += 1;
                match o {
                    Object::Winrt(_) => items.add(kind, g.clone(), rank::REGISTERED, None),
                    _ => items.add(kind, placeholder(role, g), rank::NONE, Some(g.clone())),
                }
            }
        };
        items.all[i].source(&source);
        if let Some(n) = name {
            let e = &mut items.all[i];
            match kind {
                Kind::Interface => {
                    let c = clean(&n);
                    let identifier = interface_like(unqualified(&c)) && !c.contains([' ', '"']) || c.contains('<');
                    e.propose(&c, if identifier { rank::REGISTERED } else { rank::DESCRIPTION });
                    if c != n {
                        e.alias(&n);
                    }
                }
                // Other objects' registered names are usually all there is: descriptions.
                _ if e.name_rank > rank::DESCRIPTION => e.propose(&n, rank::DESCRIPTION),
                // Type libraries have only the `Random` of `System.Random`.
                Kind::Coclass if e.name_rank == rank::TYPELIB && !n.contains(' ') && n.rsplit_once('.').is_some_and(|(_, own)| own == e.name) => {
                    let short = std::mem::replace(&mut e.name, n);
                    e.alias(&short);
                }
                // "Windows Media Player" is what people look for, not `WMPLib`. (Proxies' classes all
                // are a PSFactoryBuffer.)
                Kind::Coclass | Kind::Typelib if n != "PSFactoryBuffer" => e.alias(&n),
                _ => {}
            }
        }
        match o {
            Object::Interface(iid) => {
                let mut ps: Vec<String> = gs.iter().filter_map(|g| g.guid("proxystubclsid32", "")).collect();
                ps.sort();
                ps.dedup();
                for p in ps {
                    serves.entry(p).or_default().push(i);
                }
                if let Some(b) = gs.iter().find_map(|g| g.guid("baseinterface", "")) {
                    hints.bases.insert(iid.clone(), b);
                }
            }
            Object::Class(g) => {
                // ProgIDs are what scripts and CreateObject use; make them searchable.
                let own = ["progid", "versionindependentprogid"].iter().filter_map(|k| first(k, "")).map(String::from);
                for p in own.chain(progids.get(g).into_iter().flatten().cloned()).collect::<Vec<_>>() {
                    items.all[i].alias(&p);
                }
            }
            _ => {}
        }
        // The rows: the 64- and 32-bit copies of the same keys are one.
        let mut rows: Vec<(Vec<(String, Vec<_>)>, Registration)> = Vec::new();
        let also = extra.get(o).into_iter().flatten();
        for (g, main) in gs.iter().map(|g| (g, true)).chain(also.flat_map(|x| &groups[x]).map(|g| (g, false))) {
            let component = comps.get(g.component);
            // A component's keys about related objects go with its keys about this one.
            if let Some((sig, r)) = rows.iter_mut().find(|(_, r)| !main && r.components == [component] && r.views == [g.view]) {
                r.keys.extend(g.keys.iter().map(|(_, k)| (*k).clone()));
                sig.extend(g.keys.iter().map(|(b, k)| (b.clone(), k.values.clone())));
                continue;
            }
            let sig = g.keys.iter().map(|(b, k)| (b.clone(), k.values.clone())).collect();
            rows.push((sig, Registration { views: vec![g.view], components: vec![component], keys: g.keys.iter().map(|(_, k)| (*k).clone()).collect() }));
        }
        let mut out: Vec<(Vec<(String, Vec<_>)>, Registration)> = Vec::new();
        for (mut sig, r) in rows {
            sig.sort();
            match out.iter_mut().find(|(s, _)| *s == sig) {
                Some((_, x)) => {
                    x.views.extend(r.views.iter().filter(|v| !x.views.contains(v)).copied().collect::<Vec<_>>());
                    x.views.sort_by(|a, b| b.cmp(a));
                    if !x.components.contains(&r.components[0]) {
                        x.components.push(r.components[0]);
                    }
                }
                None => out.push((sig, r)),
            }
        }
        items.all[i].registrations = out.into_iter().map(|x| x.1).collect();
    }

    for (clsid, mut of) in serves {
        of.sort();
        if let Some(i) = items.find(&clsid, |k| k == Kind::Coclass) {
            items.all[i].proxy_for = of.into_iter().map(|i| i as u32).collect();
        }
    }
    let counts: Vec<String> = counts.iter().map(|(k, (a, b))| format!("{k} {a}+{b}")).collect();
    eprintln!("registry (known+new): {}", counts.join(", "));
    hints
}

/// Proxy/stub classes often reuse an IID from their IDL file as CLSID, and its name: say what
/// they are. (Once interfaces have their final names.)
pub fn name_stub_classes(items: &mut Items) {
    for i in 0..items.all.len() {
        let e = &items.all[i];
        let Some(g) = e.guid.as_ref().filter(|_| e.kind() == Kind::Coclass && e.name_rank >= rank::DESCRIPTION) else { continue };
        let name = clean(&e.name);
        let what = if e.proxy_for.is_empty() { "class" } else { "proxy/stub" };
        let other = items.with_guid(g).iter().map(|&j| &items.all[j]).find(|o| o.kind().is_interface() && (o.name == name || o.aliases.contains(&e.name)));
        // A proxy/stub class without a name of its own: after the interface it shares its GUID with.
        let anonymous = e.name_rank == rank::NONE && !e.proxy_for.is_empty();
        let other = other.or_else(|| items.interface(g).map(|j| &items.all[j]).filter(|o| anonymous && o.is_named()));
        if let Some(n) = other.map(|o| format!("{} {what}", o.name)) {
            items.all[i].name = n;
            items.all[i].name_rank = rank::DESCRIPTION;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn objects() {
        let g = "ac889b17-df54-4854-a439-d7b68d1e16e8".to_string();
        let o = object(r"HKEY_CLASSES_ROOT\Interface\{AC889B17-df54-4854-a439-d7b68d1e16e8}\ProxyStubClsid32\");
        assert_eq!(o, (Object::Interface(g.clone()), false, "proxystubclsid32".into()));
        let o = object(r"HKEY_LOCAL_MACHINE\SOFTWARE\Classes\Wow6432Node\CLSID\{ac889b17-df54-4854-a439-d7b68d1e16e8}");
        assert_eq!(o, (Object::Class(g), true, "".into()));
        let o = object(r"HKEY_LOCAL_MACHINE\Software\Microsoft\WindowsRuntime\ActivatableClassId\Windows.Foo.Bar");
        assert_eq!(o, (Object::Winrt("Windows.Foo.Bar".into()), false, r"windowsruntime\activatableclassid\".into()));
        assert_eq!(object(r"HKEY_CLASSES_ROOT\Shell.Application\CLSID"), (Object::ProgId("shell.application".into()), false, "clsid".into()));
    }
}
