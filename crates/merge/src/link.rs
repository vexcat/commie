//! Which item each name in a signature or list means.
//!
//! A name can denote several items (unrelated interfaces sharing a name, each with its own
//! IID): an IID that came with the name decides, else the referring item's header or metadata file.
use crate::catalog::{Item, ItemId, Kind, Ref};
use std::collections::{BTreeMap, HashMap};

/// Qualified names in a type string, as (link key, entity name to look up):
/// a generic instantiation `A<B>` yields (`A<B>`, `A<B>`) for an exact instantiated entity and
/// (`A`, `A`N`) for its generic definition; plain names yield (`A`, `A`).
/// The scan must stay in step with typeHtml() in crates/site/web/app.js.
pub fn type_refs(s: &str) -> Vec<(String, String)> {
    let b = s.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_alphabetic() || b[i] == b'_') || (i > 0 && ident(b[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        loop {
            while i < b.len() && ident(b[i]) {
                i += 1;
            }
            if s[i..].starts_with("::") && b.get(i + 2).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
                i += 2;
            } else if b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
                i += 1;
            } else {
                break;
            }
        }
        let tok = &s[start..i];
        if b.get(i) == Some(&b'<') {
            let mut depth = 0;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    b'<' => depth += 1,
                    b'>' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            if j < b.len() {
                let inst = &s[start..=j];
                out.push((inst.to_string(), inst.to_string()));
                out.push((tok.to_string(), format!("{tok}`{}", generic_arity(&s[i + 1..j]))));
            }
        } else {
            out.push((tok.to_string(), tok.to_string()));
        }
    }
    out
}

/// Number of top-level type arguments in `<...>`.
fn generic_arity(args: &str) -> usize {
    let mut depth = 0;
    let mut n = 1;
    for c in args.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth == 0 => n += 1,
            _ => {}
        }
    }
    n
}

struct Names<'a> {
    items: &'a [Item],
    ids: HashMap<&'a str, Vec<ItemId>>,
}

impl<'a> Names<'a> {
    fn new(items: &'a [Item]) -> Self {
        let mut ids: HashMap<&str, Vec<ItemId>> = HashMap::new();
        // Names proper before aliases.
        for (i, e) in items.iter().enumerate() {
            ids.entry(&e.name).or_default().push(i as ItemId);
        }
        for (i, e) in items.iter().enumerate() {
            for a in &e.aliases {
                let v = ids.entry(a).or_default();
                if !v.contains(&(i as ItemId)) {
                    v.push(i as ItemId);
                }
            }
        }
        Names { items, ids }
    }

    fn lookup(&self, name: &str, from: &Item) -> Option<ItemId> {
        let ids = self.ids.get(name)?;
        let header = from.headers.first().map(|h| &h.0);
        let near = |i: ItemId| {
            let e = &self.items[i as usize];
            header.is_some() && e.headers.iter().any(|h| Some(&h.0) == header) || e.metadata.iter().any(|f| from.metadata.contains(f))
        };
        Some(*ids.iter().find(|&&i| ids.len() > 1 && near(i)).unwrap_or(&ids[0]))
    }

    /// `Ns.IFoo<Ns.Bar>` is the instance, or else the generic definition `Ns.IFoo`N`.
    fn resolve(&self, name: &str, from: &Item) -> Option<ItemId> {
        self.lookup(name, from).or_else(|| {
            let (base, args) = name.split_once('<')?;
            self.lookup(&format!("{base}`{}", generic_arity(args.strip_suffix('>').unwrap_or(args))), from)
        })
    }
}

/// Every type in an item's signatures.
fn signature_types(e: &Item) -> Vec<&str> {
    let mut out: Vec<&str> = Vec::new();
    for m in e.interface.iter().flat_map(|f| &f.methods) {
        out.extend(m.ret.as_deref());
        out.extend(m.params.iter().map(|p| p.ty.as_str()));
    }
    for m in e.dispatch.iter().chain(&e.members).chain(&e.functions) {
        out.push(&m.ty);
        out.extend(m.params.iter().map(|p| p.ty.as_str()));
    }
    out.extend(e.alias_of.as_deref());
    out
}

/// Point every reference with a GUID at the item that has it.
fn by_guid(items: &mut [Item]) {
    let mut first: HashMap<(String, Kind), ItemId> = HashMap::new();
    let family = |k: Kind| if k == Kind::DispInterface { Kind::Interface } else { k };
    for (i, e) in items.iter().enumerate() {
        if let Some(g) = &e.guid {
            first.entry((g.clone(), family(e.kind()))).or_insert(i as ItemId);
        }
    }
    let set = |r: &mut Ref, kind: Kind| {
        if r.item.is_none() {
            r.item = r.guid.as_ref().and_then(|g| first.get(&(g.clone(), family(kind)))).copied();
        }
    };
    for e in items {
        e.interface.iter_mut().flat_map(|f| &mut f.bases).for_each(|r| set(r, Kind::Interface));
        e.implements.iter_mut().for_each(|r| set(&mut r.0, Kind::Interface));
        e.typelib.iter_mut().for_each(|r| set(r, Kind::Typelib));
        e.library.iter_mut().flat_map(|l| &mut l.types).for_each(|(k, r)| set(r, *k));
    }
}

/// Resolve what can be, bases first (signatures don't depend on them, vtables do).
pub fn bases(items: &mut [Item]) {
    by_guid(items);
    let names = Names::new(items);
    let found: Vec<(usize, usize, ItemId)> = items
        .iter()
        .enumerate()
        .flat_map(|(i, e)| e.interface.iter().flat_map(|f| f.bases.iter().enumerate()).map(move |(k, b)| (i, k, b, e)))
        .filter(|(_, _, b, _)| b.item.is_none() && b.guid.is_none())
        .filter_map(|(i, k, b, e)| Some((i, k, names.lookup(&b.name, e)?)))
        .filter(|(i, _, id)| *i != *id as usize)
        .collect();
    for (i, k, id) in found {
        items[i].interface.as_mut().unwrap().bases[k].item = Some(id);
    }
}

pub fn signatures(items: &mut [Item]) {
    let names = Names::new(items);
    let links: Vec<BTreeMap<String, ItemId>> = items
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let mut out = e.links.clone();
            // Named where the GUID is known: what those names mean here.
            let refs = e.interface.iter().flat_map(|f| &f.bases).chain(e.implements.iter().map(|r| &r.0)).chain(&e.typelib);
            for r in refs.chain(e.library.iter().flat_map(|l| l.types.iter().map(|t| &t.1))) {
                if let Some(id) = r.item {
                    out.entry(r.name.clone()).or_insert(id);
                }
            }
            if let Some(w) = &e.winrt {
                let lists = [&w.requires, &w.interfaces, &w.statics, &w.factories].into_iter().flatten();
                for n in lists.chain(&w.exclusive_to).chain(&w.extends).chain(&w.default_interface) {
                    if let Some(id) = names.resolve(n, e) {
                        out.entry(n.clone()).or_insert(id);
                    }
                }
            }
            for t in signature_types(e) {
                for (key, name) in type_refs(t) {
                    if !out.contains_key(&key) && key != e.name {
                        if let Some(id) = names.lookup(&name, e) {
                            out.insert(key, id);
                        }
                    }
                }
            }
            out.retain(|_, id| *id as usize != i);
            out
        })
        .collect();
    for (e, l) in items.iter_mut().zip(links) {
        e.links = l;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refs() {
        let r = type_refs("const Ns::IFoo<Ns::Bar*, int>**");
        assert!(r.contains(&("Ns::IFoo<Ns::Bar*, int>".into(), "Ns::IFoo<Ns::Bar*, int>".into())));
        assert!(r.contains(&("Ns::IFoo".into(), "Ns::IFoo`2".into())));
        assert!(r.contains(&("Ns::Bar".into(), "Ns::Bar".into())));
    }
}
