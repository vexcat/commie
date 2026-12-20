//! Interfaces that nothing declares, put together from what uses them.
//!
//! * **Proxies** count the methods exactly and give every parameter's direction, but only
//!   structural wire types, no names, and a base only within a file or when it is delegated.
//! * **Implementing vftables** give names and C++ types of the functions behind the slots,
//!   but a class's own virtual functions may follow the interface's, folding hides functions
//!   or shows another class's, and implementers may name a method differently. So names are
//!   voted on, and the length is the shortest vftable's: an upper bound, which is likely exact
//!   if some class has the interface alone at an offset of its own (only the primary vftable
//!   carries a class's own functions).
//! * **Interfaces at the same offset** of a class share a vtable, so a shorter one of known
//!   length is a base. The length may be another reconstruction's (see `shapes`).
//!
//! [`calibrate`] runs the same inference on interfaces that headers declare, and compares.
use crate::catalog::{Extent, Interface, Method, Named, Param, Ref, Shape, Typed};
use crate::classes::{Entry, File, Slots, slots, vftable_target};
use commie_core::guid::{IDISPATCH, IINSPECTABLE, IUNKNOWN, IUNKNOWN_KM};
use commie_core::symbol::{is_deleting_dtor, method_of, signature};
use crate::spelling::implementation_type;
use commie_facts::proxy::{PIface, PParam, ProxyFacts};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};

/// The best proxy record of an interface.
#[derive(Clone, Copy)]
pub struct Proxied<'a> {
    pub iface: &'a PIface,
}

/// The record with the most methods (then a name) describes an IID.
pub fn proxied(facts: &ProxyFacts) -> HashMap<&str, Proxied<'_>> {
    let mut out: HashMap<&str, Proxied> = HashMap::new();
    for f in &facts.files {
        for i in &f.interfaces {
            let score = |i: &PIface| (i.methods, i.name.is_some(), i.procs.iter().flatten().count());
            let p = Proxied { iface: i };
            out.entry(&i.iid).and_modify(|o| if score(i) > score(o.iface) { *o = p }).or_insert(p);
        }
    }
    out
}

/// One vftable standing for an interface.
pub struct Pairing<'a> {
    slots: Slots<'a>,
    /// The only interface at its offset, which isn't 0.
    alone: bool,
    /// The other interfaces there.
    with: Vec<&'a str>,
    /// The class answers PortCls's IUnknown.
    kernel: bool,
}

/// Vftables by the interface they implement. `len`: known vtable lengths.
pub fn pairings<'a>(files: &'a [File<'a>], len: &HashMap<String, usize>, named: &'a HashMap<String, Vec<String>>) -> HashMap<&'a str, Vec<Pairing<'a>>> {
    let is_query = |s: &Slots| s.len() >= 3 && s[0].and_then(method_of).is_some_and(|m| m.0 == "QueryInterface");
    let per_file: Vec<BTreeMap<(&str, u32), Pairing>> = files
        .par_iter()
        .with_max_len(1)
        .map(|f| {
            let mut out: BTreeMap<(&'a str, u32), Pairing<'a>> = BTreeMap::new();
            for c in &f.classes {
                let own: Vec<(&'a str, u64)> = c.entries.iter().filter_map(Entry::own).collect();
                let kernel = own.iter().any(|x| x.0 == IUNKNOWN_KM);
                // What doesn't fit its vftable makes the class's other offsets doubtful.
                let unfit: HashSet<&str> =
                    own.iter().filter(|(g, o)| matches!((len.get(*g), c.vftable_at(*o, &[])), (Some(l), Some(v)) if v.slots.len() < *l)).map(|x| x.0).collect();
                for &(g, o) in &own {
                    if g == IUNKNOWN || unfit.iter().any(|u| *u != g) {
                        continue;
                    }
                    let Some(v) = c.vftable_at(o, &[]).filter(|v| is_query(&v.slots)) else { continue };
                    let with: Vec<&str> = own.iter().filter(|x| x.1 == o && x.0 != g).map(|x| x.0).collect();
                    let alone = o > 0 && with.is_empty();
                    out.entry((g, v.rva))
                        .and_modify(|p| {
                            p.alone |= alone;
                            p.kernel |= kernel;
                        })
                        .or_insert_with(|| Pairing { slots: v.slots.clone(), alone, with, kernel });
                }
            }
            // Vftables whose symbol names an interface, if the name means one IID here.
            let Some(vf) = f.vftables else { return out };
            let here: HashSet<&str> = f.classes.iter().flat_map(|c| &c.entries).filter_map(|e| e.iid).collect();
            for v in &vf.vftables {
                let targets: Vec<(String, &str)> = v.symbols.iter().filter_map(|s| vftable_target(s)).collect();
                // Folded vftables of different interfaces can't be told apart.
                let Some((name, scope)) = targets.first().filter(|t| targets.iter().all(|u| u.0 == t.0)) else { continue };
                let Some(cands) = named.get(name) else { continue };
                let mut present = cands.iter().filter_map(|g| here.get(g.as_str()).copied());
                let g = match (present.next(), present.next()) {
                    (Some(g), None) => g,
                    (None, _) if cands.len() == 1 => cands[0].as_str(),
                    _ => continue,
                };
                if out.contains_key(&(g, v.rva)) {
                    continue;
                }
                let s = slots(&vf.functions, &v.slots, scope);
                let is = |k: usize, n: &str| s.get(k).copied().flatten().and_then(method_of).is_some_and(|m| m.0 == n);
                if is(0, "QueryInterface") && is(1, "AddRef") && is(2, "Release") {
                    out.insert((g, v.rva), Pairing { slots: s, alone: false, with: vec![], kernel: false });
                }
            }
            out
        })
        .collect();
    let mut out: HashMap<&str, Vec<Pairing>> = HashMap::new();
    for ((g, _), p) in per_file.into_iter().flatten() {
        out.entry(g).or_default().push(p);
    }
    out
}

/// What is known about other interfaces.
pub struct Known<'a> {
    /// Names that Windows headers `#define` to `...A` or `...W`, and so rename in whatever is
    /// compiled with them.
    pub macros: &'a HashSet<&'a str>,
    /// Vtable lengths, declared or counted by proxies.
    pub len: &'a HashMap<String, usize>,
    /// Interfaces (not delegates) with a WinRT name.
    pub winrt: &'a HashSet<String>,
    /// `BaseInterface` registrations.
    pub registered_base: &'a HashMap<String, String>,
    /// Interfaces whose whole vtable is known: declared by headers or metadata, which declare
    /// their bases too. (Not by type libraries alone, nor counted by proxies.)
    pub complete: &'a HashSet<String>,
    /// Interfaces whose length is only an upper bound, from the vftables that implement them.
    pub bounded: &'a HashSet<String>,
}

/// Same parameter count, and the same pointer depth wherever the wire type is a scalar.
pub fn fits_wire<S: AsRef<str>>(ndr: &[PParam], cpp: &[S]) -> bool {
    const SCALARS: [&str; 18] = [
        "byte", "char", "boolean", "unsigned char", "wchar_t", "short", "unsigned short", "long", "unsigned long", "float", "hyper", "double", "enum",
        "error_status_t", "INT_PTR", "UINT_PTR", "small", "ignore",
    ];
    ndr.len() == cpp.len()
        && ndr.iter().zip(cpp).all(|(n, c)| {
            let core = n.ty.trim_end_matches('*');
            !SCALARS.contains(&core) || n.ty.len() - core.len() == c.as_ref().chars().filter(|&ch| ch == '*' || ch == '&').count()
        })
}

/// C++/WinRT's side of the ABI has `void*` for every interface and `int` for enums and HRESULTs.
fn is_erased(sym: &str) -> bool {
    sym.contains("@impl@winrt@@")
}

fn hresult(t: &str) -> String {
    if t == "long" { "HRESULT".into() } else { t.into() }
}

/// The interface `iid`, as far as `proxy` and `pairs` tell.
pub fn infer(iid: &str, proxy: Option<&Proxied>, pairs: &[Pairing], known: &Known) -> Option<Interface> {
    let p = proxy.map(|p| p.iface);
    // A proxied interface's vftables have at least as many slots.
    let pairs: Vec<&Pairing> = pairs.iter().filter(|v| p.is_none_or(|p| v.slots.len() >= p.methods as usize)).collect();
    let (n, extent) = match p {
        Some(p) => (p.methods as usize, Extent::Exact),
        None => (pairs.iter().map(|v| v.slots.len()).min()?, if pairs.iter().any(|v| v.alone) { Extent::Likely } else { Extent::AtMost }),
    };
    let len = |g: &str| known.len.get(g).copied().filter(|&l| g != iid && l <= n);

    // The base: what the proxy says, or the longest interface that classes have in the same
    // place (most of them: one class's mistake is not a base). Markers that add no methods
    // (IAgileObject) can't be told from IUnknown.
    let mut with: BTreeMap<&str, usize> = BTreeMap::new();
    for g in pairs.iter().flat_map(|v| &v.with).filter(|g| len(g).is_some_and(|l| l > 3 && l < n)) {
        *with.entry(g).or_default() += 1;
    }
    // Interfaces at one place are prefixes of one vtable: the shorter is a base of the longer. A
    // complete one's place in the chain is known: the others there are its bases, or derive from
    // it. A bound below this one's is too: some vftable that has the base, and is shorter than all
    // of this one's, doesn't have this one, which every vftable of its descendants would. But a
    // length from a type library or a proxy says neither: if an incomplete interface there is as
    // long, either may derive from the other (IUIAutomation3 to 6 around IUIAutomation2, all on
    // one vftable of 82 slots, with the 81 that a type library gives IUIAutomation7). Unless a
    // complete one there, from the base's length to this one's bound, is as long as those: then
    // they are its prefixes, or derive from it.
    let placed = |b: &str| {
        let l = len(b).unwrap();
        known.complete.contains(b)
            || known.bounded.contains(b)
            || pairs.iter().filter(|v| v.with.contains(&b)).all(|v| {
                let covered = v.with.iter().filter(|c| known.complete.contains(**c)).filter_map(|c| known.len.get(*c).copied()).filter(|&d| d >= l && d <= n).max();
                // (An exact length that this one's bound doesn't exceed is a descendant's.)
                let blocker = |c: &&&str| **c != b && !known.complete.contains(**c);
                let lengths = v.with.iter().filter(blocker).filter_map(|c| Some((known.len.get(*c).copied()?, known.bounded.contains(*c))));
                lengths.filter(|&(m, bound)| bound || m < n).all(|(m, _)| m < l || covered.is_some_and(|d| m <= d))
            })
    };
    let shared = with.into_iter().filter(|(g, c)| c * 2 > pairs.len() && placed(g)).map(|(g, c)| (len(g).unwrap(), c, g)).max();
    let delegated = p.and_then(|p| p.delegated.as_deref());
    let names = |k: usize| pairs.iter().filter_map(move |v| method_of(v.slots.get(k).copied()??)).map(|m| m.0);
    // Slots from 3 on hold these methods: at least `least` named so, and none otherwise.
    let holds = |methods: &[&str], least: usize| {
        n >= 3 + methods.len()
            && methods.iter().enumerate().all(|(i, m)| names(3 + i).all(|x| x == *m))
            && methods.iter().enumerate().filter(|(i, _)| names(3 + i).next().is_some()).count() >= least
    };
    // Else IUnknown: PortCls's, if most classes answer that one.
    let kernel = pairs.iter().filter(|v| v.kernel).count() * 2 > pairs.len();
    let mut base = match delegated {
        Some(d) if shared.is_none_or(|s| len(d).is_none_or(|l| l >= s.0)) => d,
        _ => shared
            .map(|x| x.2)
            .or_else(|| known.registered_base.get(iid).map(String::as_str).filter(|g| len(g).is_some_and(|l| l < n)))
            .unwrap_or(if kernel { IUNKNOWN_KM } else { IUNKNOWN }),
    };
    // IInspectable and IDispatch are often answered elsewhere in the object, and their methods
    // folded: known by those that are left. All WinRT interfaces derive from the former.
    if len(base).is_some_and(|l| l <= 3) && delegated.is_none_or(|d| d == IUNKNOWN) {
        if holds(&["GetIids", "GetRuntimeClassName", "GetTrustLevel"], if known.winrt.contains(iid) { 0 } else { 1 }) {
            base = IINSPECTABLE;
        } else if holds(&["GetTypeInfoCount", "GetTypeInfo", "GetIDsOfNames", "Invoke"], 2) {
            base = IDISPATCH;
        }
    }

    fn unrenamed<'a>(m: &'a str, macros: &HashSet<&str>) -> &'a str {
        m.strip_suffix(['A', 'W']).filter(|b| macros.contains(b)).unwrap_or(m)
    }
    let plain = |m| unrenamed(m, known.macros);
    let procs = |k: usize| p.and_then(|p| p.procs.get(k.checked_sub(3)?)?.as_ref());
    // Slots the proxy forwards to its base come before the first own procedure.
    let own = p.map_or(3, |p| p.procs.iter().position(Option::is_some).map_or(n, |k| k + 3));
    let first = len(base).unwrap_or(3);
    let methods = (first..n)
        .map(|k| {
            let wire = procs(k);
            let local = p.and_then(|p| p.names.get(&(k as u32)));
            // A function whose signature can't be the procedure's is another's, folded. (Of a
            // [call_as] method, the wire signature differs.)
            let fits = |s: &&str| match (wire, local, method_of(s).and_then(|(m, _)| signature(s, m))) {
                (Some(w), None, Some((_, ps))) => fits_wire(&w.params, &ps),
                _ => true,
            };
            let syms: Vec<&str> = pairs.iter().filter_map(|v| v.slots.get(k).copied().flatten()).filter(fits).collect();
            let mut votes: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
            for s in &syms {
                if let Some((m, _)) = method_of(s) {
                    votes.entry(plain(m)).or_default().push(s);
                }
            }
            let of: usize = votes.values().map(Vec::len).sum();
            let winner = votes.iter().max_by_key(|(_, v)| v.len()).filter(|(_, v)| v.len() * 3 > of * 2);
            // The signature most of the winner's functions have, of those that keep their types.
            let sig = winner.and_then(|(_, v)| {
                let mut sigs: BTreeMap<(String, Vec<String>), (u32, u32)> = BTreeMap::new();
                for (s, sig) in v.iter().filter_map(|s| Some((s, signature(s, method_of(s)?.0)?))) {
                    let n = sigs.entry(sig).or_default();
                    *(if is_erased(s) { &mut n.1 } else { &mut n.0 }) += 1;
                }
                sigs.into_iter().max_by_key(|x| x.1).map(|x| x.0)
            });
            let mut m = Method { slot: k as u32, named: Named::Unknown, typed: Typed::Unknown, inherited: k < own && wire.is_none() && len(base).is_none(), ..Default::default() };
            if let Some((name, v)) = winner {
                m.name = name.to_string();
                m.named = Named::Votes { votes: v.len() as u32, of: of as u32 };
            }
            if let Some([n]) = local.map(Vec::as_slice) {
                m.name = n.clone();
                m.named = Named::CallAs;
            }
            if let Some(w) = wire {
                m.ret = Some(w.ret.as_deref().map_or("void".into(), hresult));
                m.params = w.params.iter().map(|q| Param { ty: q.ty.clone(), attrs: q.attrs.clone(), ..Default::default() }).collect();
                m.typed = Typed::Ndr;
            }
            if let (Some((ret, ps)), None) = (sig, local) {
                // (The wire's directions stay.)
                let attrs = |i: usize| m.params.get(i).map(|p| p.attrs.clone()).unwrap_or_default();
                m.params = ps.iter().enumerate().map(|(i, t)| Param { ty: implementation_type(t, wire.and_then(|w| w.params.get(i)).map(|p| p.ty.as_str())), attrs: attrs(i), ..Default::default() }).collect();
                m.ret = Some(hresult(&implementation_type(&ret, None)));
                m.typed = Typed::Implementation;
            }
            // The interface's own virtual destructor (a C++ abstract class): its deleting
            // destructor, `void* (unsigned int flags)`.
            if m.name.is_empty() && !syms.is_empty() && syms.iter().all(|s| is_deleting_dtor(s)) {
                m.name = "~".into();
                m.named = Named::Votes { votes: syms.len() as u32, of: syms.len() as u32 };
                m.ret = Some("void*".into());
                m.params = vec![Param { ty: "unsigned int".into(), ..Default::default() }];
                m.typed = Typed::Implementation;
            }
            m
        })
        .collect();
    Some(Interface {
        bases: vec![Ref::new("", Some(base.into()))],
        methods,
        slots: n as u32,
        extent,
        shape: if p.is_some() { Shape::Proxy } else { Shape::Implementations },
        vftables: pairs.len() as u32,
    })
}

/// Whether a base that only reconstructions describe is the prefix it seems: below `upto`, it
/// names every slot that `own` (the interface inferred without it) names, and the same. Its votes
/// may come from vftables unlike these (IDXGIAdapterInternal's slot 4), or be split where these
/// agree (DWriteCore's IFontFaceReference).
pub fn agrees(own: &Interface, upto: u32, named: impl Fn(u32) -> Option<String>) -> bool {
    own.methods.iter().filter(|m| m.slot < upto && !m.name.is_empty()).all(|m| named(m.slot).is_some_and(|n| n.eq_ignore_ascii_case(&m.name)))
}

/// How often the inference is right, on interfaces that are declared.
#[derive(Default)]
pub struct Score {
    right: usize,
    of: usize,
}

impl Score {
    fn add(&mut self, right: bool) {
        self.right += right as usize;
        self.of += 1;
    }
}

impl std::fmt::Display for Score {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}/{} ({:.2}%)", self.right, self.of, 100.0 * self.right as f64 / self.of.max(1) as f64)
    }
}

/// A declared interface, flattened: (IID, base IID, method names from slot 0 with their parameter
/// types (`None`: projected, not comparable)).
pub type Declared = (String, Option<String>, Vec<(String, Option<Vec<String>>)>);

/// Infer every declared interface as if it weren't, with its proxy and without.
pub fn calibrate(declared: &[Declared], proxies: &HashMap<&str, Proxied>, pairs: &HashMap<&str, Vec<Pairing>>, known: &Known) {
    for with_proxy in [true, false] {
        let mut s: [Score; 7] = Default::default();
        for (g, base, methods) in declared {
            let proxy = proxies.get(g.as_str()).filter(|_| with_proxy);
            if with_proxy && proxy.is_none() {
                continue;
            }
            let Some(i) = infer(g, proxy, pairs.get(g.as_str()).map(Vec::as_slice).unwrap_or(&[]), known) else { continue };
            s[match i.extent {
                Extent::AtMost => 1,
                _ => 0,
            }]
            .add(i.slots as usize == methods.len());
            if let Some(b) = base {
                s[2].add(i.bases[0].guid.as_ref() == Some(b));
            }
            for m in &i.methods {
                let Some((name, n)) = methods.get(m.slot as usize) else { continue };
                if !m.name.is_empty() {
                    s[3].add(m.name.eq_ignore_ascii_case(name) || m.name == "~");
                }
                let Some(types) = n.as_ref().filter(|_| m.ret.is_some()) else { continue };
                s[if m.typed == Typed::Ndr { 4 } else { 5 }].add(types.len() == m.params.len());
                if m.typed == Typed::Implementation && types.len() == m.params.len() {
                    for (a, b) in types.iter().zip(&m.params) {
                        s[6].add(*a == b.ty);
                    }
                }
            }
        }
        eprintln!(
            "calibration ({}): length {}{}; base {}; method names {}; parameter counts {}{}; C++ parameter types {}",
            if with_proxy { "with proxies" } else { "implementations only" },
            s[0],
            if with_proxy { String::new() } else { format!(" likely exact, {} upper bound", s[1]) },
            s[2],
            s[3],
            s[5],
            if with_proxy { format!(" C++, {} wire", s[4]) } else { String::new() },
            s[6],
        );
    }

    // Interfaces whose base nothing declares or counts, but that implementations give a length.
    // A base's own ancestor is a shorter prefix of the same vtable: right, if not as precise.
    let roots = [IUNKNOWN, IUNKNOWN_KM, IDISPATCH, IINSPECTABLE];
    let hidden: HashSet<&str> = declared.iter().map(|d| d.0.as_str()).filter(|g| !roots.iter().any(|r| r == g) && !proxies.contains_key(g)).collect();
    let without: HashMap<String, usize> = known.len.iter().filter(|(g, _)| !hidden.contains(g.as_str())).map(|(g, l)| (g.clone(), *l)).collect();
    let of = |g: &str| pairs.get(g).map(Vec::as_slice).unwrap_or(&[]);
    let mut len = without.clone();
    // The second round knows what the first reconstructs: the hidden bases, and what nothing
    // declares (marker IIDs too, bounded by the vftables that answer them).
    let complete: HashSet<String> = known.complete.iter().filter(|g| !hidden.contains(g.as_str())).cloned().collect();
    let first_round = Known { len: &without, complete: &complete, ..*known };
    let unknown = pairs.keys().copied().filter(|g| !known.len.contains_key(*g));
    let first: HashMap<&str, Interface> = hidden.iter().copied().chain(unknown).filter_map(|g| Some((g, infer(g, None, of(g), &first_round)?))).collect();
    len.extend(first.iter().map(|(g, f)| (g.to_string(), f.slots as usize)));
    let bounded: HashSet<String> = first.keys().map(|g| g.to_string()).collect();
    let declares: HashMap<&str, &Declared> = declared.iter().map(|d| (d.0.as_str(), d)).collect();
    let declared_name = |g: &str, slot: u32| declares.get(g).and_then(|d| d.2.get(slot as usize)).map(|n| n.0.clone());
    // A slot's name in a base: a reconstructed one's own vote, else what its known base declares.
    let named = |b: &str, slot: u32| match first.get(b).and_then(|f| f.methods.iter().find(|m| m.slot == slot)) {
        Some(m) => Some(m.name.clone()).filter(|n| !n.is_empty()),
        None => declared_name(b, slot),
    };
    let base_of: HashMap<&str, &str> = declared.iter().filter_map(|d| Some((d.0.as_str(), d.1.as_deref()?))).collect();
    fn is_ancestor<'a>(base_of: &HashMap<&'a str, &'a str>, mut g: &'a str, of: &str) -> bool {
        for _ in 0..32 {
            match base_of.get(g) {
                Some(&b) if b == of => return true,
                Some(&b) => g = b,
                None => return false,
            }
        }
        false
    }
    // With the first round's lengths only, and with every length (where the base agrees).
    let mut bases = [[0; 4]; 2];
    let mut slots = [[0; 3]; 2];
    for (g, base, methods) in declared {
        let Some(b) = base.as_deref().filter(|b| hidden.contains(b)) else { continue };
        let (Some(own), Some(two)) = (infer(g, None, of(g), &first_round), infer(g, None, of(g), &Known { len: &len, bounded: &bounded, ..first_round })) else { continue };
        let new = two.bases[0].guid.clone().filter(|b| first.contains_key(b.as_str()));
        // (The first round's base is among the new one's.)
        let refines = |mut b: String| {
            while Some(&b) != own.bases[0].guid.as_ref() {
                let Some(next) = first.get(b.as_str()).and_then(|f| f.bases.first()?.guid.clone()) else { return false };
                b = next;
            }
            true
        };
        let agreed = new.as_ref().is_none_or(|b| refines(b.clone()) && agrees(&own, len[b] as u32, |s| named(b, s)));
        for (k, i) in [&own, if agreed { &two } else { &own }].into_iter().enumerate() {
            let got = i.bases[0].guid.as_deref().unwrap_or_default();
            bases[k][match got {
                _ if got == b => 0,
                _ if roots.contains(&got) => 3,
                _ if is_ancestor(&base_of, b, got) => 1,
                _ => 2,
            }] += 1;
            for slot in 3..i.slots.min(methods.len() as u32) {
                let name = match i.methods.iter().find(|m| m.slot == slot) {
                    Some(m) => Some(m.name.clone()).filter(|n| !n.is_empty()),
                    None => named(got, slot),
                };
                slots[k][match name {
                    Some(n) if n.eq_ignore_ascii_case(&methods[slot as usize].0) || n.starts_with('~') => 0,
                    Some(_) => 1,
                    None => 2,
                }] += 1;
            }
        }
    }
    for (k, what) in ["first round", "second round"].iter().enumerate() {
        let [r, a, w, n] = bases[k];
        let [sr, sw, su] = slots[k];
        eprintln!("calibration (bases only reconstructed, {what}): base {r} right, {a} its ancestor, {w} wrong, {n} IUnknown or the like; slots named right {sr}, wrong {sw}, not named {su}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IID: &str = "11111111-2222-4333-8444-555555555555";
    const BASE: &str = "11111111-2222-4333-8444-666666666666";

    fn vft<'a>(methods: &[&'a str], alone: bool, with: &[&'a str]) -> Pairing<'a> {
        let mut slots: Slots = vec![Some("?QueryInterface@C@@UEAAJAEBU_GUID@@PEAPEAX@Z"), Some("?AddRef@C@@UEAAKXZ"), Some("?Release@C@@UEAAKXZ")];
        slots.extend(methods.iter().map(|m| Some(*m)));
        Pairing { slots, alone, with: with.to_vec(), kernel: false }
    }

    #[test]
    fn from_vftables() {
        let len = HashMap::from([(IUNKNOWN.to_string(), 3), (BASE.to_string(), 4)]);
        let known = Known { macros: &HashSet::new(), winrt: &HashSet::new(), len: &len, registered_base: &HashMap::new(), complete: &HashSet::new(), bounded: &HashSet::new() };
        let a = "?Open@C@@UEAAJPEBG@Z";
        let b = "?Close@C@@UEAAXXZ";
        // The second class has a virtual function of its own after the interface's.
        let i = infer(IID, None, &[vft(&[a, b], false, &[BASE]), vft(&[a, b, "?Own@C@@UEAAXXZ"], false, &[BASE])], &known).unwrap();
        assert_eq!((i.slots, i.extent, i.bases[0].guid.as_deref()), (5, Extent::AtMost, Some(BASE)));
        assert_eq!(i.methods.iter().map(|m| (m.slot, m.name.as_str())).collect::<Vec<_>>(), [(4, "Close")]);
        let i = infer(IID, None, &[vft(&[a], true, &[])], &known).unwrap();
        assert_eq!((i.slots, i.extent, i.bases[0].guid.as_deref()), (4, Extent::Likely, Some(IUNKNOWN)));
        assert_eq!(i.methods[0].params[0].ty, "const wchar_t*");
        assert_eq!(i.methods[0].ret.as_deref(), Some("HRESULT"));
    }

    /// A base whose length a type library or a proxy gives is taken only where no other incomplete
    /// interface in the same place is as long, or a complete one covers those.
    #[test]
    fn placed_bases() {
        const LONG: &str = "11111111-2222-4333-8444-777777777777";
        const LONGER: &str = "11111111-2222-4333-8444-888888888888";
        const COVER: &str = "11111111-2222-4333-8444-999999999999";
        let len = HashMap::from([(IUNKNOWN.to_string(), 3), (BASE.to_string(), 7), (LONG.to_string(), 10), (LONGER.to_string(), 11), (COVER.to_string(), 11)]);
        let own: Vec<&str> = vec!["?F@C@@UEAAXXZ"; 8];
        let base = |complete: &[&str], bounded: &[&str], with: &[&str]| {
            let complete = complete.iter().map(|g| g.to_string()).collect();
            let bounded = bounded.iter().map(|g| g.to_string()).collect();
            let known = Known { macros: &HashSet::new(), winrt: &HashSet::new(), len: &len, registered_base: &HashMap::new(), complete: &complete, bounded: &bounded };
            infer(IID, None, &[vft(&own, false, with)], &known).unwrap().bases[0].guid.clone().unwrap()
        };
        // IAllocatorMXF with IMXF, declared or reconstructed, whatever else is there.
        assert_eq!(base(&[IUNKNOWN, BASE], &[LONGER], &[IUNKNOWN, BASE, LONGER]), BASE);
        assert_eq!(base(&[IUNKNOWN], &[BASE, LONGER], &[IUNKNOWN, BASE, LONGER]), BASE);
        // IUIAutomation2 with IUIAutomation7 from a type library (shorter than the vftable), and
        // descendants that the vftable bounds (as long as this one).
        assert_eq!(base(&[IUNKNOWN], &[LONGER], &[IUNKNOWN, LONG, LONGER]), IUNKNOWN);
        assert_eq!(base(&[IUNKNOWN], &[], &[IUNKNOWN, LONG]), LONG);
        // Exact lengths beyond this one's are its descendants': IWscAVStatus3 and 4 around
        // IWscAVStatus2, with IWscAVStatus.
        const LONGEST: &str = "11111111-2222-4333-8444-aaaaaaaaaaaa";
        let len = HashMap::from([(IUNKNOWN.to_string(), 3), (BASE.to_string(), 7), (LONGEST.to_string(), 13)]);
        let known = Known { macros: &HashSet::new(), winrt: &HashSet::new(), len: &len, registered_base: &HashMap::new(), complete: &HashSet::from([IUNKNOWN.to_string()]), bounded: &HashSet::new() };
        assert_eq!(infer(IID, None, &[vft(&own, false, &[IUNKNOWN, BASE, LONGEST])], &known).unwrap().bases[0].guid.as_deref(), Some(BASE));
        // A header's IUIAutomation7 would be complete: this one is its base, or derives from it.
        assert_eq!(base(&[IUNKNOWN, LONG], &[LONGER], &[IUNKNOWN, LONG, LONGER]), LONG);
        // A complete vtable as long as the others there puts them in a known chain.
        assert_eq!(base(&[IUNKNOWN, COVER], &[LONGER], &[IUNKNOWN, BASE, LONGER, COVER]), BASE);
    }

    /// However many C++/WinRT implementations there are, one that has the types knows better.
    #[test]
    fn erased_types() {
        let known = Known { macros: &HashSet::new(), winrt: &HashSet::new(), len: &HashMap::new(), registered_base: &HashMap::new(), complete: &HashSet::new(), bounded: &HashSet::new() };
        let erased = "?Put@?$produce@UC@@UIFoo@@@impl@winrt@@UEAAHPEAX@Z";
        let typed = "?Put@C@@UEAAJPEAUIBar@@@Z";
        let param = |fs: &[&str]| infer(IID, None, &fs.iter().map(|f| vft(&[f], true, &[])).collect::<Vec<_>>(), &known).unwrap().methods[0].params[0].ty.clone();
        assert_eq!(param(&[erased, erased, typed]), "IBar*");
        assert_eq!(param(&[erased, erased]), "void*");
    }

    /// A reconstructed base must name what the interface's own vftables name, the same way.
    #[test]
    fn base_agrees() {
        let m = |slot, name: &str| Method { slot, name: name.into(), ..Default::default() };
        let own = Interface { methods: vec![m(3, "GetUMDDeviceSize"), m(4, "LoadUMD"), m(5, ""), m(6, "Own")], slots: 7, ..Default::default() };
        let base = |names: &'static [&'static str]| move |s: u32| names.get(s as usize - 3).filter(|n| !n.is_empty()).map(|n| n.to_string());
        assert!(agrees(&own, 6, base(&["getumddevicesize", "LoadUMD", "Other"])));
        assert!(!agrees(&own, 5, base(&["GetUMDDeviceSize", "SetDeleteNotifier"])));
        assert!(!agrees(&own, 5, base(&["GetUMDDeviceSize", ""])));
    }

    #[test]
    fn wire_types() {
        let p = |t: &str| PParam { ty: t.into(), attrs: vec![] };
        assert!(fits_wire(&[p("wchar_t*"), p("struct{long}*")], &["const unsigned short*", "Foo"]));
        assert!(!fits_wire(&[p("long*")], &["int"]));
    }
}
