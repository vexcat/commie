//! Instances of WinRT's generic interfaces (`IVector<Foo>`).
//!
//! Nothing declares most of them, but their methods are the generic definition's. And an instance's IID
//! is a hash of the definition's IID and its arguments' type signatures, so a name that gives the
//! IID is right, and IIDs without a name can be searched for.
//!
//! <https://learn.microsoft.com/en-us/uwp/winrt-cref/winrt-type-system#guid-generation-for-parameterized-types>
use crate::catalog::{Interface, Kind, NameEvidence, Ref, WinRt};
use crate::declared::winrt_method;
use crate::items::{Items, rank};
use commie_core::guid::{IINSPECTABLE, IUNKNOWN};
use commie_facts::winmd::{WInterface, WinmdFacts};
use rayon::prelude::*;
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// `NameEvidence::rule` of a name that its IID proves.
pub const BY_IID: &str = "iid";

const BASIC: [(&str, &str); 15] = [
    ("Boolean", "b1"),
    ("Char16", "c2"),
    ("Double", "f8"),
    ("Guid", "g16"),
    ("Int16", "i2"),
    ("Int32", "i4"),
    ("Int64", "i8"),
    ("Int8", "i1"),
    ("Object", "cinterface(IInspectable)"),
    ("Single", "f4"),
    ("String", "string"),
    ("UInt16", "u2"),
    ("UInt32", "u4"),
    ("UInt64", "u8"),
    ("UInt8", "u1"),
];

/// More combinations of what a name may mean aren't tried.
const MAX_MEANINGS: usize = 64;

type Iid = [u8; 16];

fn parse(guid: &str) -> Option<Iid> {
    hex::decode(guid.replace('-', "")).ok()?.try_into().ok()
}

/// The IID of a type signature: a version 5 UUID.
fn hash(signature: &str) -> Iid {
    const NAMESPACE: Iid = [0x11, 0xf4, 0x7a, 0xd5, 0x7b, 0x73, 0x42, 0xc0, 0xab, 0xae, 0x87, 0x8b, 0x1e, 0x16, 0xad, 0xee];
    let mut out: Iid = Sha1::new().chain_update(NAMESPACE).chain_update(signature).finalize()[..16].try_into().unwrap();
    out[6] = out[6] & 0x0f | 0x50;
    out[8] = out[8] & 0x3f | 0x80;
    out
}

/// `Ns.IFoo<A, Ns.IBar<B, C>>` -> (`Ns.IFoo`, [`A`, `Ns.IBar<B, C>`])
fn instance(name: &str) -> Option<(&str, Vec<&str>)> {
    let (head, rest) = name.split_once('<')?;
    let args = rest.strip_suffix('>')?;
    let (mut depth, mut start, mut out) = (0, 0, Vec::new());
    for (i, c) in args.char_indices() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth == 0 => {
                out.push(args[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(args[start..].trim());
    (depth == 0).then_some((head, out))
}

enum Type<'a> {
    /// As it is: interfaces, delegates, enums.
    Plain(String),
    Struct(&'a [String]),
    /// By its default interface.
    Class(&'a str),
}

/// What type names mean, as signatures.
struct Types<'a> {
    definitions: HashMap<&'a str, &'a WInterface>,
    /// By name, and the metadata file it is in: unrelated types can share a name.
    declared: HashMap<&'a str, Vec<(usize, Type<'a>)>>,
    /// Types no metadata has: what they may be, going by their names and those of interfaces.
    guessed: BTreeMap<String, BTreeSet<String>>,
}

fn combinations(of: &[Vec<String>]) -> Vec<String> {
    if of.iter().map(Vec::len).try_fold(1usize, |a, n| a.checked_mul(n)).is_none_or(|n| n > MAX_MEANINGS) {
        return vec![];
    }
    of.iter().fold(vec![String::new()], |all, next| all.iter().flat_map(|a| next.iter().map(move |b| format!("{a};{b}"))).collect())
}

impl<'a> Types<'a> {
    fn new(facts: &'a WinmdFacts) -> Types<'a> {
        let mut t = Types { definitions: HashMap::new(), declared: HashMap::new(), guessed: BTreeMap::new() };
        for (n, f) in facts.files.iter().enumerate() {
            for i in &f.interfaces {
                let Some(iid) = &i.iid else { continue };
                if !i.generic_params.is_empty() {
                    t.definitions.entry(i.name.split('`').next().unwrap()).or_insert(i);
                    continue;
                }
                let s = if i.delegate { format!("delegate({{{iid}}})") } else { format!("{{{iid}}}") };
                t.declared.entry(&i.name).or_default().push((n, Type::Plain(s)));
            }
            for (name, ty) in &f.enums {
                let Some(b) = BASIC.iter().find(|b| b.0 == ty) else { continue };
                t.declared.entry(name).or_default().push((n, Type::Plain(format!("enum({name};{})", b.1))));
            }
            for (name, fields) in &f.structs {
                t.declared.entry(name).or_default().push((n, Type::Struct(fields)));
            }
            for c in &f.classes {
                if let Some(d) = &c.default_interface {
                    t.declared.entry(&c.name).or_default().push((n, Type::Class(d)));
                }
            }
        }
        t
    }

    fn definition(&self, head: &str, args: usize) -> Option<&'a WInterface> {
        self.definitions.get(head).copied().filter(|d| d.generic_params.len() == args)
    }

    /// Signatures the name may have, seen from a metadata file.
    fn signatures(&self, name: &str, from: Option<usize>, depth: usize) -> Vec<String> {
        if let Some(b) = BASIC.iter().find(|b| b.0 == name) {
            return vec![b.1.into()];
        }
        // (Nothing nests deeper, unless metadata is broken.)
        if depth > 16 {
            return vec![];
        }
        let all = |names: &mut dyn Iterator<Item = &str>, from| combinations(&names.map(|n| self.signatures(n, from, depth + 1)).collect::<Vec<_>>());
        let mut out = Vec::new();
        if let Some((head, args)) = instance(name) {
            if let Some(d) = self.definition(head, args.len()) {
                let iid = d.iid.as_deref().unwrap_or_default();
                out.extend(all(&mut args.iter().copied(), from).iter().map(|a| format!("pinterface({{{iid}}}{a})")));
            }
        } else if let Some(types) = self.declared.get(name) {
            let same = types.iter().any(|t| Some(t.0) == from);
            for (file, t) in types.iter().filter(|t| !same || Some(t.0) == from) {
                match t {
                    Type::Plain(s) => out.push(s.clone()),
                    Type::Struct(fields) => out.extend(all(&mut fields.iter().map(String::as_str), Some(*file)).iter().map(|f| format!("struct({name}{f})"))),
                    Type::Class(d) => out.extend(self.signatures(d, Some(*file), depth + 1).iter().map(|d| format!("rc({name};{d})"))),
                }
            }
        } else if let Some(g) = self.guessed.get(name) {
            out.extend(g.iter().cloned());
        }
        out.sort();
        out.dedup();
        out
    }

    /// The signature that makes this instance's IID, if one does.
    fn proof(&self, name: &str, iid: &Iid) -> Option<String> {
        self.signatures(name, None, 0).into_iter().find(|s| hash(s) == *iid)
    }

    /// Private types, by the interfaces binaries have and the arguments that instances' names mention.
    fn guess(&mut self, items: &Items) {
        for e in items.all.iter().filter(|e| e.kind() == Kind::Interface) {
            for n in std::iter::once(&e.name).chain(&e.aliases) {
                let mut args = vec![n.as_str()];
                while let Some(a) = args.pop() {
                    if let Some((_, inner)) = instance(a) {
                        args.extend(inner);
                    } else if a.len() < n.len() && a.contains('.') && !a.contains(['`', ' ', '*']) && !self.declared.contains_key(a) {
                        let g = self.guessed.entry(a.into()).or_default();
                        g.extend(["i4", "u4"].map(|t| format!("enum({a};{t})")));
                    }
                }
            }
            let Some(iid) = e.guid.as_ref().filter(|_| e.winrt.is_none()) else { continue };
            for n in std::iter::once(&e.name).chain(&e.aliases).filter(|n| !n.contains(['<', ' ', '`'])) {
                let n = n.trim_start_matches("ABI::").replace("::", ".");
                let Some((ns, own)) = n.rsplit_once('.') else { continue };
                // A class by the name of its default interface: IDL's `IFoo`, C++/CX's
                // `__IFooPublicNonVirtuals`.
                let class = own.strip_prefix("__I").and_then(|x| x.strip_suffix("PublicNonVirtuals")).or_else(|| own.strip_prefix('I').filter(|x| x.starts_with(|c: char| c.is_ascii_uppercase())));
                if let Some(c) = class.map(|c| format!("{ns}.{c}")).filter(|c| !self.declared.contains_key(c.as_str())) {
                    let s = format!("rc({c};{{{iid}}})");
                    self.guessed.entry(c).or_default().insert(s);
                }
                if !self.declared.contains_key(n.as_str()) {
                    self.guessed.entry(n).or_default().extend([format!("{{{iid}}}"), format!("delegate({{{iid}}})")]);
                }
            }
        }
    }

    /// Every type there is with its signatures, the basic ones first; metadata's name if several
    /// types have one signature.
    fn universe(&self) -> Vec<(String, String)> {
        let mut names: Vec<&str> = self.declared.keys().copied().collect();
        names.sort();
        let mut seen = HashSet::new();
        let names = BASIC.iter().map(|b| b.0).chain(names).chain(self.guessed.keys().map(String::as_str));
        names.flat_map(|n| self.signatures(n, None, 0).into_iter().map(move |s| (s, n.to_string()))).filter(|x| seen.insert(x.0.clone())).collect()
    }
}

/// Instances of `definitions` with arguments from `types` that have one of the IIDs, and theirs.
struct Search<'a> {
    one: Vec<(&'a str, &'a str)>,
    two: Vec<(&'a str, &'a str)>,
    wanted: &'a HashSet<Iid>,
}

type Named = (String, String);

impl Search<'_> {
    fn check(&self, (head, iid): (&str, &str), args: &[&Named]) -> Option<(Iid, Named)> {
        let mut s = format!("pinterface({{{iid}}}");
        args.iter().for_each(|a| {
            s.push(';');
            s.push_str(&a.0);
        });
        s.push(')');
        let h = hash(&s);
        self.wanted.contains(&h).then(|| (h, (s, format!("{head}<{}>", args.iter().map(|a| a.1.as_str()).collect::<Vec<_>>().join(", ")))))
    }

    /// `near`: types that go together with one, besides the basic ones.
    fn run<'t>(&self, types: &'t [Named], near: impl Fn(&Named) -> &'t [&'t Named] + Sync) -> Vec<(Iid, Named)> {
        let basic: Vec<Named> = BASIC.iter().map(|b| (b.1.to_string(), b.0.to_string())).collect();
        types
            .par_iter()
            .flat_map_iter(|t| {
                let mut out: Vec<(Iid, Named)> = self.one.iter().filter_map(|d| self.check(*d, &[t])).collect();
                for &d in &self.two {
                    for b in &basic {
                        out.extend(self.check(d, &[t, b]));
                        out.extend(self.check(d, &[b, t]));
                    }
                    if d.0.ends_with("TypedEventHandler") {
                        out.extend(near(t).iter().filter_map(|n| self.check(d, &[t, n])));
                    }
                }
                out
            })
            .collect()
    }
}

/// Check the instances' names against their IIDs, and find names for those without a right one.
fn identify(types: &Types, items: &mut Items) {
    let hashed: Vec<(usize, Iid)> = (0..items.all.len())
        .filter(|&i| items.all[i].kind() == Kind::Interface && items.all[i].winrt.is_none())
        .filter_map(|i| Some((i, parse(items.all[i].guid.as_ref()?).filter(|g| g[6] >> 4 == 5)?)))
        .collect();
    let proofs: Vec<Option<Named>> = hashed
        .par_iter()
        .map(|(i, g)| {
            let e = &items.all[*i];
            std::iter::once(&e.name).chain(&e.aliases).find_map(|n| Some((types.proof(n, g)?, n.clone())))
        })
        .collect();
    let mut known = types.universe();
    let proven = proofs.iter().flatten().count();
    known.extend(proofs.iter().flatten().cloned());

    let wanted: HashSet<Iid> = hashed.iter().zip(&proofs).filter(|(_, p)| p.is_none()).map(|(h, _)| h.1).collect();
    let mut definitions: Vec<(&str, &WInterface)> = types.definitions.iter().map(|(h, d)| (*h, *d)).collect();
    definitions.sort_by_key(|d| d.0);
    let with = |n: usize| definitions.iter().filter(|d| d.1.generic_params.len() == n).filter_map(|d| Some((d.0, d.1.iid.as_deref()?))).collect();
    let search = Search { one: with(1), two: with(2), wanted: &wanted };
    // An event's sender and arguments are mostly of one namespace.
    let is_object = |t: &Named| t.0.starts_with("rc(") || t.0.starts_with('{');
    let namespace = |t: &Named| t.1.rsplit_once('.').map(|x| x.0.to_string()).unwrap_or_default();
    let mut near: HashMap<String, Vec<&Named>> = HashMap::new();
    known.iter().filter(|t| is_object(t) && !t.1.contains('<')).for_each(|t| near.entry(namespace(t)).or_default().push(t));
    let mut found: BTreeMap<Iid, String> = BTreeMap::new();
    let mut last = search.run(&known, |t| if is_object(t) && !t.1.contains('<') { near.get(&namespace(t)).map(Vec::as_slice).unwrap_or(&[]) } else { &[] });
    // What was found may be an argument in turn.
    while !last.is_empty() {
        let mut new = Vec::new();
        for (g, named) in last {
            if let std::collections::btree_map::Entry::Vacant(v) = found.entry(g) {
                v.insert(named.1.clone());
                new.push(named);
            }
        }
        last = search.run(&new, |_| &[]);
    }

    let mut named = 0;
    for ((i, g), proof) in hashed.iter().zip(proofs) {
        let Some(name) = proof.map(|p| p.1).or_else(|| found.get(g).cloned()) else { continue };
        let e = &mut items.all[*i];
        named += (e.name_rank == rank::NONE) as u32;
        // (Headers' and proxies' names have no need of it.)
        if e.name_from.is_some() || e.name_rank == rank::NONE {
            e.name_from = Some(NameEvidence { rule: BY_IID.into(), votes: 1, of: 1, ..Default::default() });
        }
        if e.name != name {
            // Better than any other source.
            e.name_rank = e.name_rank.max(rank::TYPELIB);
            e.propose(&name, rank::DECLARED);
        }
    }
    eprintln!("generic instances: {proven} of {} version 5 IIDs prove their names; names found for {} more, {named} of which had none", hashed.len(), found.len());
}

/// A definition's type with the arguments in place of the parameters.
fn substitute(ty: &str, params: &[String], args: &[&str]) -> String {
    let ident = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '`');
    let mut out = String::new();
    let mut rest = ty;
    while let Some(at) = rest.find(ident) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.find(|c| !ident(c)).unwrap_or(rest.len());
        let word = &rest[..end];
        out.push_str(params.iter().position(|p| p == word).map_or(word, |i| args[i]));
        rest = &rest[end..];
    }
    out + rest
}

/// Give the instances the methods of their definitions.
fn instantiate(types: &Types, source: &str, items: &mut Items) {
    let mut n = 0;
    for e in items.all.iter_mut().filter(|e| e.kind() == Kind::Interface && e.winrt.is_none() && e.guid.is_some()) {
        let name = e.name.clone();
        let Some((d, args)) = instance(&name).and_then(|(head, args)| Some((types.definition(head, args.len())?, args))) else { continue };
        let put = |t: &str| substitute(t, &d.generic_params, &args);
        let (base, first) = if d.delegate { (Ref::new("IUnknown", Some(IUNKNOWN.into())), 3) } else { (Ref::new("IInspectable", Some(IINSPECTABLE.into())), 6) };
        let mut methods: Vec<_> = d.methods.iter().map(winrt_method).collect();
        for m in &mut methods {
            m.ret = m.ret.as_deref().map(put);
            m.params.iter_mut().for_each(|p| p.ty = put(&p.ty));
        }
        e.interface = Some(Interface { bases: vec![base], slots: first + methods.len() as u32, methods, ..Default::default() });
        e.winrt = Some(WinRt { delegate: d.delegate, requires: d.requires.iter().map(|r| put(r)).collect(), ..Default::default() });
        e.source(source);
        n += 1;
    }
    eprintln!("{n} generic instances got their definitions' methods");
}

pub fn merge(facts: &WinmdFacts, sdk: &str, items: &mut Items) {
    let mut types = Types::new(facts);
    types.guess(items);
    identify(&types, items);
    instantiate(&types, &format!("winmd:{sdk}"), items);
}

#[cfg(test)]
mod tests {
    use super::*;
    use commie_facts::winmd::{WClass, WMethod, WParam, WinmdFile};

    fn facts() -> WinmdFacts {
        let method = |name: &str, ty: &str, ret: &str| WMethod { name: name.into(), projected: None, offset: 48, ret: ret.into(), params: vec![WParam { name: "value".into(), ty: ty.into(), out: false }] };
        let iface = |name: &str, params: &[&str], iid: &str, methods| WInterface {
            name: name.into(),
            delegate: name.contains("Handler"),
            generic_params: params.iter().map(|p| p.to_string()).collect(),
            iid: Some(iid.into()),
            requires: vec![],
            exclusive_to: None,
            methods,
        };
        let class = WClass {
            name: "Windows.Foundation.Uri".into(),
            extends: None,
            default_interface: Some("Windows.Foundation.IUriRuntimeClass".into()),
            interfaces: vec![],
            statics: vec![],
            factories: vec![],
            activatable: true,
        };
        let interfaces = vec![
            iface("Windows.Foundation.Collections.IIterable`1", &["T"], "faa585ea-6214-4217-afda-7f46de5869b3", vec![method("First", "T[]", "Windows.Foundation.Collections.IIterator<T>")]),
            iface("Windows.Foundation.Collections.IKeyValuePair`2", &["K", "V"], "02b51929-c1c4-4a7e-8940-0312b5c18500", vec![]),
            iface("Windows.Foundation.IUriRuntimeClass", &[], "9e365e57-48b2-4160-956f-c7385120bbfc", vec![]),
        ];
        WinmdFacts { files: vec![WinmdFile { interfaces, classes: vec![class], ..Default::default() }], errors: vec![] }
    }

    /// IIDs as windows.foundation.collections.h has them.
    const STRINGS: &str = "e2fcc7c1-3bfc-5a0b-b2b0-72e769d1cb7e";
    const URIS: &str = "b0d63b78-78ad-5e31-b6d8-e32a0e16c447";
    const PAIRS: &str = "e9bdaaf0-cbf6-5c72-be90-29cbf3a1319b";

    #[test]
    fn proofs() {
        let f = facts();
        let t = Types::new(&f);
        let proof = |n: &str, g: &str| t.proof(n, &parse(g).unwrap()).is_some();
        assert!(proof("Windows.Foundation.Collections.IIterable<String>", STRINGS));
        assert!(proof("Windows.Foundation.Collections.IIterable<Windows.Foundation.Uri>", URIS));
        assert!(proof("Windows.Foundation.Collections.IIterable<Windows.Foundation.Collections.IKeyValuePair<String, String>>", PAIRS));
        assert!(!proof("Windows.Foundation.Collections.IIterable<String>", URIS));
        assert!(!proof("Windows.Foundation.Collections.IIterable<Private.Type>", URIS));
    }

    #[test]
    fn named_and_filled_in() {
        let mut items = Items::default();
        items.interface_or_new(URIS);
        merge(&facts(), "1", &mut items);
        let e = &items.all[0];
        assert_eq!(e.name, "Windows.Foundation.Collections.IIterable<Windows.Foundation.Uri>");
        assert_eq!(e.name_from.as_ref().unwrap().rule, BY_IID);
        let m = &e.interface.as_ref().unwrap().methods[0];
        assert_eq!((m.slot, m.params[0].ty.as_str()), (6, "Windows.Foundation.Uri[]"));
        assert_eq!(m.ret.as_deref(), Some("Windows.Foundation.Collections.IIterator<Windows.Foundation.Uri>"));
    }

    #[test]
    fn names() {
        assert_eq!(instance("A<B, C<D, E>>"), Some(("A", vec!["B", "C<D, E>"])));
        assert_eq!(instance("A"), None);
        assert_eq!(substitute("X.T<T, KT>&", &["T".into()], &["Y.Z"]), "X.T<Y.Z, KT>&");
    }
}
