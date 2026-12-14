//! Items' and implementations' records, as `worker/render.js` renders them.
use crate::Pages;
use crate::implementations::Implementation;
use commie_merge::catalog::{Answer, Catalog, Class, Extent, Found, Item, ItemId, Kind, Named, Registration, Typed};
use rayon::prelude::*;
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, HashMap};

/// Rows per list (IUnknown-like interfaces have thousands of implementers, and the generic
/// marshalers serve thousands of interfaces).
const MAX_IMPLEMENTERS: usize = 300;
const MAX_PROXY_FOR: usize = 500;

/// Relations that items' pages show from the other end.
struct Reverse<'a> {
    /// Interface -> classes answering it, and how.
    /// (Classes are indices into [`Catalog::classes`].)
    implementers: HashMap<ItemId, Vec<(usize, &'a str)>>,
    /// Coclass -> classes implementing it.
    classes: HashMap<ItemId, Vec<usize>>,
    /// Interface -> coclasses that type libraries list it in.
    coclasses: HashMap<ItemId, Vec<ItemId>>,
    /// Interface -> runtime classes whose default one it is.
    default_for: HashMap<ItemId, Vec<ItemId>>,
    /// GUID -> item of a kind / of any.
    guids: HashMap<(&'a str, Option<Kind>), ItemId>,
}

impl<'a> Reverse<'a> {
    fn new(c: &'a Catalog) -> Self {
        let mut r = Reverse { implementers: HashMap::new(), classes: HashMap::new(), coclasses: HashMap::new(), default_for: HashMap::new(), guids: HashMap::new() };
        for (n, k) in c.classes.iter().enumerate() {
            for a in &k.interfaces {
                if let Some(i) = a.interface {
                    r.implementers.entry(i).or_default().push((n, &a.kind));
                }
            }
            for &i in &k.coclasses {
                r.classes.entry(i).or_default().push(n);
            }
        }
        for (i, e) in c.items.iter().enumerate() {
            let i = i as ItemId;
            for (x, _) in &e.implements {
                if let Some(j) = x.item {
                    r.coclasses.entry(j).or_default().push(i);
                }
            }
            if let Some(j) = e.winrt.as_ref().and_then(|w| w.default_interface.as_ref()).and_then(|d| e.links.get(d)) {
                r.default_for.entry(*j).or_default().push(i);
            }
            if let Some(g) = &e.guid {
                r.guids.entry((g, Some(e.kind()))).or_insert(i);
                r.guids.entry((g, None)).or_insert(i);
            }
        }
        for v in r.implementers.values_mut() {
            let key = |&(n, how): &(usize, &'a str)| {
                let k = &c.classes[n];
                (k.coclasses.is_empty(), &k.name, &k.file, k.vftable, &k.coclasses, how)
            };
            v.sort_by_key(key);
            v.dedup_by_key(|x| key(x));
        }
        r
    }
}

/// Every GUID in `s` (lowercase).
fn guids_in(s: &str) -> impl Iterator<Item = String> + '_ {
    s.char_indices().filter(|(_, c)| *c == '{').filter_map(|(i, _)| commie_core::guid::parse(s.get(i..i + 38)?))
}

/// The kind of object a registry key's values refer to: a proxy/stub CLSID often equals an IID
/// of the same IDL file.
fn refers_to(path: &str, value: &str) -> Option<Kind> {
    let l = path.trim_end_matches('\\').to_ascii_lowercase();
    match l.rsplit('\\').next().unwrap_or("") {
        "proxystubclsid32" | "proxystubclsid" | "treatas" | "clsid" | "autoconvertto" | "autotreatas" => Some(Kind::Coclass),
        "typelib" => Some(Kind::Typelib),
        "baseinterface" | "asynchronousinterface" | "synchronousinterface" => Some(Kind::Interface),
        _ if value.eq_ignore_ascii_case("appid") => Some(Kind::AppId),
        _ if value.eq_ignore_ascii_case("clsid") => Some(Kind::Coclass),
        _ => None,
    }
}

struct Page<'p, 'a> {
    pages: &'p Pages<'a>,
    reverse: &'p Reverse<'a>,
    /// Name -> URL.
    links: BTreeMap<&'a str, &'p str>,
    /// GUID -> name.
    gnames: BTreeMap<String, &'a str>,
}

impl<'p, 'a> Page<'p, 'a> {
    fn item(&self, i: ItemId) -> &'a Item {
        &self.pages.catalog.items[i as usize]
    }

    /// An item by name, linked if it has a page.
    fn name(&mut self, i: ItemId) -> &'a str {
        let e = self.item(i);
        if let Some(u) = &self.pages.urls[i as usize] {
            self.links.entry(&e.name).or_insert(u);
        }
        &e.name
    }

    /// An item by GUID (the client shows its name).
    fn by_guid(&mut self, i: ItemId) -> Option<&'a str> {
        let e = self.item(i);
        let g = e.guid.as_deref()?;
        self.gnames.entry(g.into()).or_insert(&e.name);
        Some(g)
    }

    fn component(&self, i: u32) -> Value {
        let c = &self.pages.catalog.components[i as usize];
        let mut m = Map::new();
        m.insert("name".into(), json!(c.name));
        if !c.features.is_empty() {
            m.insert("features".into(), json!(c.features));
        }
        if !c.editions.is_empty() {
            m.insert("editions".into(), json!(c.editions));
        }
        if c.on_demand {
            m.insert("fod".into(), json!(true));
        }
        Value::Object(m)
    }

    /// Verbatim keys, and names for the GUIDs in them.
    fn registration(&mut self, r: &'a Registration) -> Value {
        for k in &r.keys {
            for v in &k.values {
                let data = if v.data.starts_with('{') { v.data.clone() } else { format!("{{{}}}", v.data) };
                for g in guids_in(&data) {
                    let of = |kind| self.reverse.guids.get(&(g.as_str(), kind)).copied();
                    if let Some(i) = refers_to(&k.path, &v.name).and_then(|k| of(Some(k))).or_else(|| of(None)) {
                        self.by_guid(i);
                    }
                }
            }
        }
        // (The 64- and 32-bit copies of a component have one name.)
        let mut comps: Vec<Value> = r.components.iter().map(|&c| self.component(c)).collect();
        comps.dedup();
        json!({"views": r.views, "components": comps, "keys": r.keys})
    }

    fn vtable(&mut self, id: ItemId) -> Vec<Value> {
        let catalog = self.pages.catalog;
        catalog
            .vtable(id)
            .into_iter()
            .map(|(from, m)| {
                let mut v = serde_json::to_value(m).unwrap();
                let o = v.as_object_mut().unwrap();
                if m.named == Named::Declared {
                    o.remove("named");
                }
                if m.typed == Typed::Declared {
                    o.remove("typed");
                }
                if from != id {
                    o.insert("from".into(), json!(self.name(from)));
                }
                v
            })
            .collect()
    }

    /// What a class answers: a COM map in its order, anything else by offset.
    fn class(&mut self, c: &'a Class) -> Value {
        let mut answers: Vec<&Answer> = c.interfaces.iter().collect();
        if c.found != Found::ComMap {
            answers.sort_by_key(|a| (a.interface.is_none(), a.offset.is_none(), a.offset));
        }
        let rows: Vec<Value> = answers
            .into_iter()
            .map(|a| {
                let mut v = serde_json::to_value(a).unwrap();
                let o = v.as_object_mut().unwrap();
                o.remove("interface");
                if let Some(g) = a.interface.and_then(|i| self.by_guid(i)) {
                    o.insert("iid".into(), json!(g));
                }
                v
            })
            .collect();
        json!({"class": c.name, "found": c.found, "partial": c.partial, "interfaces": rows})
    }

    fn clsids(&mut self, c: &'a Class) -> Vec<&'a str> {
        c.coclasses.iter().filter_map(|&i| self.by_guid(i)).collect()
    }

    /// Classes whose vftables were folded and that answer the same are listed as one.
    fn implementation(mut self, page: usize, i: &'a Implementation<'a>) -> Value {
        let mut classes: Vec<(Vec<&str>, Vec<&str>, Value)> = Vec::new();
        for c in &i.classes {
            let mut v = self.class(c);
            v.as_object_mut().unwrap().remove("class");
            let at = classes.iter().position(|(.., same)| *same == v).unwrap_or_else(|| {
                classes.push((vec![], vec![], v));
                classes.len() - 1
            });
            let (names, clsids, _) = &mut classes[at];
            if !names.contains(&c.name.as_str()) {
                names.push(&c.name);
            }
            clsids.extend(self.clsids(c));
        }
        let classes: Vec<Value> = classes
            .into_iter()
            .map(|(names, clsids, mut v)| {
                v["names"] = json!(names);
                if !clsids.is_empty() {
                    v["clsids"] = json!(clsids);
                }
                v
            })
            .collect();
        let c = i.classes[0];
        let version = &self.pages.catalog.components[c.component as usize].version;
        json!({
            "id": page, "kind": "implementation", "name": c.name, "url": i.url,
            "component": self.component(c.component), "version": version, "file": c.file, "rva": i.rva,
            "classes": classes, "gnames": self.gnames,
        })
    }

    fn record(mut self, page: usize, id: ItemId) -> Map<String, Value> {
        let e = self.item(id);
        let reverse = self.reverse;
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| {
            let empty = match &v {
                Value::Null => true,
                Value::Array(a) => a.is_empty(),
                Value::Object(o) => o.is_empty(),
                _ => false,
            };
            if !empty {
                m.insert(k.into(), v);
            }
        };
        put("id", json!(page));
        put("kind", json!(e.kind()));
        put("name", json!(e.name));
        put("guid", json!(e.guid));
        put("aliases", json!(e.aliases));
        put("name_from", json!(e.name_from));
        put("sources", json!(e.sources));
        put("headers", json!(e.headers));
        put("doc", json!(e.doc));
        put("attrs", json!(e.attrs));
        put("pid", json!(e.pid));
        put("alias_of", json!(e.alias_of));
        put("winrt", json!(e.winrt));
        put("dispatch", json!(e.dispatch));
        put("members", json!(e.members));
        put("functions", json!(e.functions));
        put("typelib", json!(e.typelib.as_ref().map(|t| &t.name)));
        if let Some(l) = &e.library {
            let types: Vec<Value> = l.types.iter().map(|(k, r)| json!([k, r.name])).collect();
            put("library", json!({"lcid": l.lcid, "files": l.files, "types": types}));
        }
        put("implements", e.implements.iter().map(|(r, a)| json!({"name": r.name, "attrs": a})).collect());
        if let Some(f) = &e.interface {
            let bases: Vec<&str> = f.bases.iter().map(|b| b.item.map_or(b.name.as_str(), |i| self.name(i))).filter(|b| !b.is_empty()).collect();
            put("bases", json!(bases));
            put("vtable", json!(self.vtable(id)));
            put("shape", json!({"by": f.shape, "extent": f.extent, "slots": f.slots, "vftables": f.vftables}));
            debug_assert!(f.extent != Extent::Exact || f.slots > 0);
        }
        let listed = |p: &mut Self, of: &HashMap<ItemId, Vec<ItemId>>| -> Vec<&'a str> { of.get(&id).into_iter().flatten().map(|&i| p.name(i)).collect() };
        put("default_for", json!(listed(&mut self, &reverse.default_for)));
        put("implemented_by", json!(listed(&mut self, &reverse.coclasses)));
        put("registrations", e.registrations.iter().map(|r| self.registration(r)).collect());
        put("proxies", e.proxies.iter().map(|p| json!({"file": p.file, "idl": p.idl, "methods": p.methods, "component": self.component(p.component)})).collect());
        if !e.proxy_for.is_empty() {
            put("proxy_for_count", json!(e.proxy_for.len()));
            put("proxy_for", e.proxy_for.iter().take(MAX_PROXY_FOR).filter_map(|&i| self.by_guid(i)).map(|g| json!(g)).collect());
        }
        let classes = reverse.classes.get(&id).into_iter().flatten().map(|&n| {
            let c = &self.pages.catalog.classes[n];
            let mut v = self.class(c);
            v["file"] = json!(c.file);
            v["component"] = self.component(c.component);
            v["url"] = json!(self.pages.implementations.url(n));
            // It may just as well be one of these.
            let mut twins: Vec<&str> = self.pages.implementations.at(n).map(|i| i.classes.iter().map(|k| k.name.as_str()).filter(|k| *k != c.name).collect()).unwrap_or_default();
            twins.sort();
            twins.dedup();
            if !twins.is_empty() {
                v["twins"] = json!(twins);
            }
            v
        });
        put("classes", classes.collect());
        if let Some(v) = reverse.implementers.get(&id) {
            let rows = v.iter().take(MAX_IMPLEMENTERS).map(|&(n, how)| {
                let c = &self.pages.catalog.classes[n];
                let clsids = self.clsids(c);
                json!({"class": c.name, "file": c.file, "kind": how, "found": c.found, "clsids": clsids, "url": self.pages.implementations.url(n)})
            });
            put("implementers", rows.collect());
            put("implementers_count", json!(v.len()));
        }
        for (n, &i) in &e.links {
            if let Some(u) = &self.pages.urls[i as usize] {
                self.links.entry(n).or_insert(u);
            }
        }
        self.links.remove(e.name.as_str());
        put("links", json!(self.links));
        if let Some(g) = &e.guid {
            self.gnames.remove(g);
        }
        put("gnames", json!(self.gnames));
        m
    }
}

/// Serialized, in page order.
pub fn records(pages: &Pages) -> Vec<Vec<u8>> {
    let reverse = Reverse::new(pages.catalog);
    let page = || Page { pages, reverse: &reverse, links: BTreeMap::new(), gnames: BTreeMap::new() };
    let items = pages.items.par_iter().enumerate().map(|(p, &i)| serde_json::to_vec(&page().record(p, i)).unwrap());
    let first = pages.items.len();
    let implementations = pages.implementations.all.par_iter().enumerate().map(|(n, i)| serde_json::to_vec(&page().implementation(first + n, i)).unwrap());
    items.chain(implementations).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_references() {
        assert_eq!(guids_in("{00000000-0000-0000-C000-000000000046}").collect::<Vec<_>>(), [commie_core::guid::IUNKNOWN]);
        assert_eq!(refers_to(r"HKEY_CLASSES_ROOT\Interface\{x}\ProxyStubClsid32\", ""), Some(Kind::Coclass));
        assert_eq!(refers_to(r"HKEY_CLASSES_ROOT\CLSID\{x}", "AppID"), Some(Kind::AppId));
    }
}
