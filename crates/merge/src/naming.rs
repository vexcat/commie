//! Names of IIDs, from symbols near them.
//!
//! A symbol often says which interface an IID is for without naming the IID itself:
//! * functions made from a template with the interface as an argument, whose code refers to
//!   one IID (`ComPtr<IBar>::As<IFoo>`, `MakeAndInitialize<CFoo, IFoo>`, WRL's
//!   `ImplementsHelper<..., IFoo, ...>::FillArrayWithIid`);
//! * vftables (`CFoo::vftable{for ImplementsHelper<..., IFoo, IBar>}`), where the class
//!   answers a single unknown IID with that vftable's address.
//!
//! Which template argument is the interface isn't written down here. Each place a name may
//! come from is a *rule* (`Microsoft::WRL::ComPtr::As#1.0`), and `decide` scores the rules
//! on the IIDs whose names are known from elsewhere: only rules that are right there name
//! the others.
use crate::catalog::NameHint;
use crate::classes::{self, Entry, File};
use crate::spelling::{bare, canon, interface_like, own_name, pretty, same};
use commie_core::msname::{self, Arg, Name};
use commie_facts::guidsymbols::GuidSymbolFacts;
use commie_facts::references::{Function, ReferenceFacts};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// Interfaces that code about any other interface mentions too.
const COMMON: [&str; 11] = [
    "00000000-0000-0000-0000-000000000000",
    "00000000-0000-0000-c000-000000000046", // IUnknown
    "00000000-0000-0000-0000-c00000000046", // IUnknown, kernel-mode (punknown.h)
    "af86e2e0-b12d-4c6a-9c5a-d7aa65101e90", // IInspectable
    "94ea2b94-e9cc-49e0-c0ff-ee64ca8f5b90", // IAgileObject
    "00000003-0000-0000-c000-000000000046", // IMarshal
    "00000038-0000-0000-c000-000000000046", // IWeakReferenceSource
    "00000037-0000-0000-c000-000000000046", // IWeakReference
    "c03f6a43-65a4-9818-987e-e0b810d2a6f2", // IAgileReference
    "00000035-0000-0000-c000-000000000046", // IActivationFactory
    "00000036-0000-0000-c000-000000000046", // IAsyncInfo
];

/// The interface types a template argument stands for: itself, or through WRL's wrappers
/// the one(s) at its start.
fn interfaces<'n>(a: &'n Arg, out: &mut Vec<&'n Name>) {
    let Arg::Type { name, en: false, ptr: 0 | 1 } = a else { return };
    at_start(name, out)
}

fn at_start<'n>(n: &'n Name, out: &mut Vec<&'n Name>) {
    let wrl = n.0.len() > 2 && n.0[0].id == "Microsoft" && n.0[1].id == "WRL";
    if !wrl {
        let root = n.0[0].id.as_str();
        let common = n.args().is_empty() && matches!(n.last().id.as_str(), "IUnknown" | "IInspectable" | "IWeakReferenceSource" | "IWeakReference" | "IActivationFactory" | "IClassFactory" | "IAgileObject" | "IMarshal" | "__abi_IUnknown") || n.is("Platform::Object");
        if !common && !matches!(root, "std" | "wil" | "wistd" | "ATL") {
            out.push(n);
        }
        return;
    }
    let args = n.args();
    let first = |skip: usize, out: &mut Vec<&'n Name>| {
        if let Some(a) = args[skip.min(args.len())..].iter().find(|a| a.class().is_some_and(|n| !n.is("Microsoft::WRL::RuntimeClassFlags"))) {
            interfaces(a, out);
        }
    };
    match n.last().id.as_str() {
        "CloakedIid" | "Implements" | "RuntimeClass" | "Selector" | "ImplementsHelper" | "RuntimeClassImpl" => first(0, out),
        "ChainInterfaces" => args.iter().for_each(|a| interfaces(a, out)),
        // `ImplementsMarker<CBase>`: a class whose own first interface isn't given here.
        _ => {}
    }
}

/// A rule name's suffix: names spelled like interfaces and classes are scored apart.
fn shape(n: &Name) -> &'static str {
    if interface_like(&n.last().id) { "" } else { " class" }
}

/// A name without template arguments (or the namespaces projections add to WinRT's).
fn heads(n: &Name) -> String {
    let abi = n.0.len() > 3 && matches!(n.0[0].id.as_str(), "ABI" | "winrt") && n.0[1].id == "Windows" && n.0[2].id == "Foundation";
    n.0[abi as usize..].iter().map(|p| if p.id.starts_with('<') { "<>" } else { p.id.as_str() }).collect::<Vec<_>>().join("::")
}

/// Every template argument in a qualified name that may be an interface: (rule, name).
fn arguments(n: &Name, what: &str, out: &mut Vec<(String, String)>) {
    let h = heads(n);
    for (k, p) in n.0.iter().enumerate() {
        let mut found = Vec::new();
        for (a, arg) in p.args.iter().flatten().enumerate() {
            let mut v = Vec::new();
            interfaces(arg, &mut v);
            if let [one] = v[..] {
                found.push((a, one));
            }
        }
        // Several interfaces to choose from: scored apart.
        let many = if found.iter().filter(|(_, n)| shape(n).is_empty()).count() > 1 { " of several" } else { "" };
        out.extend(found.iter().map(|(a, n)| (format!("{what}{h}#{k}.{a}{many}{}", shape(n)), pretty(n))));
    }
}

fn looks_like_guid(g: &str) -> bool {
    let b = g.as_bytes();
    // (UTF-16 text has a zero in every other byte.)
    g.ends_with("-c000-000000000046") || (b'1'..=b'5').contains(&b[14]) && matches!(b[19], b'8' | b'9' | b'a' | b'b') && !g.contains("-00") && !g[24..].starts_with("00")
}

/// The IID a function's code refers to, if there is one. `iids`: those known to be one.
fn single_iid<'a>(f: &'a Function, iids: &HashSet<&str>) -> Option<&'a str> {
    let known = |g: &String| iids.contains(g.as_str()) || COMMON.contains(&g.as_str());
    let (mut sure, mut maybe) = (BTreeSet::new(), BTreeSet::new());
    for r in f.guids.iter().filter(|r| !r.within.iter().any(known) && !COMMON.contains(&r.guid.as_str())) {
        if iids.contains(r.guid.as_str()) {
            sure.insert(r.guid.as_str());
        } else if looks_like_guid(&r.guid) {
            maybe.insert(r.guid.as_str());
        }
    }
    let s = if sure.is_empty() { maybe } else { sure };
    (s.len() == 1).then(|| s.into_iter().next())?
}

/// What one binary says: (rule, IID, name) -> the symbol saying it.
type Said<'a> = BTreeMap<(String, &'a str, String), &'a str>;

/// Adds what each binary says to `out`.
fn tally<'a>(out: &mut Cands<'a>, said: Vec<(&'a str, Said<'a>)>) {
    for (file, m) in said {
        for ((r, g, n), sym) in m {
            out.entry(r).or_default().entry(g).or_default().entry(n).or_default().push((file, sym));
        }
    }
}

/// What GUIDs' own symbols and template functions say: rule -> IID -> name -> binaries.
fn asked<'a>(symbols: &'a GuidSymbolFacts, refs: &'a ReferenceFacts, iids: &HashSet<&str>) -> Cands<'a> {
    let own = symbols.files.par_iter().map(|f| {
        let mut out = Said::new();
        for (s, g) in f.symbols.iter().filter(|(_, g)| iids.contains(g.as_str()) || looks_like_guid(g)) {
            if let Some(n) = own_name(s) {
                out.entry(("symbol".to_string(), g.as_str(), n)).or_insert(s.as_str());
            }
        }
        (f.path.as_str(), out)
    });
    let templates = refs.files.par_iter().map(|f| {
        let mut out = Said::new();
        for x in &f.functions {
            let Some(g) = single_iid(x, iids) else { continue };
            let Some(n) = msname::function(&x.symbol) else { continue };
            let mut v = Vec::new();
            arguments(&n, "", &mut v);
            for (r, n) in v {
                out.entry((r, g, n)).or_insert(x.symbol.as_str());
            }
        }
        (f.path.as_str(), out)
    });
    let mut out: Cands = BTreeMap::new();
    tally(&mut out, own.chain(templates).collect());
    out
}

/// Names a vftable symbol may give the interface at its address: (rule, name).
fn vftable_names(sym: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let Some((class, bases)) = msname::vftable(sym) else { return out };
    let own = |n: &Name| {
        // C++/CX's `__IFoo<T>PublicNonVirtuals` is as much the interface as `__IFooPublicNonVirtuals`.
        if n.last().args.is_none() || n.last().id.starts_with("__I") {
            "type".to_string()
        } else if n.is("Platform::IBoxArray") {
            "Platform::IBox".to_string()
        } else {
            heads(n)
        }
    };
    let mut one = |what: &str, n: &Name| {
        let mut v = Vec::new();
        at_start(n, &mut v);
        let rule = if v == [n] {
            // An ordinary type: by its template, if it is one.
            format!("{what}{}{}", own(n), shape(n))
        } else {
            format!("{what}{}{}", heads(n), if v.len() > 1 { " chain" } else { v.first().map(|n| shape(n)).unwrap_or("") })
        };
        out.extend(v.into_iter().map(|n| (rule.clone(), pretty(n))));
        // (What WRL's lists start with is found; their other interfaces sit elsewhere.)
        if !heads(n).starts_with("Microsoft::WRL::") {
            arguments(n, &format!("{what}argument "), &mut out);
        }
    };
    if bases.is_empty() {
        one("vftable of ", &class);
    } else {
        // (C++/CX: an interface's own vftable, or its `Object` part's: another's it requires.)
        let part = if bases.len() > 1 && bases[0].is("Platform::Object") { "vftable for Object in " } else { "vftable for " };
        for b in &bases {
            one(part, b);
        }
        // A C++/CX delegate is the class itself.
        if bases[0].is("__abi_IUnknown") {
            let n = pretty(&class);
            out.push((if n.contains('<') { "generic delegate" } else { "delegate" }.into(), n));
        }
    }
    for (r, n) in out.clone() {
        if r.contains("Object in ") && n.contains("IObservable") {
            out.push((r + " (plain)", n.replace("IObservable", "I")));
        }
    }
    out
}

/// A subobject of a class: the IIDs answered with it, in the order they are compared, and
/// what its vftable's symbol may name.
struct Place<'a> {
    sym: &'a str,
    iids: Vec<&'a str>,
    rules: BTreeMap<String, Vec<String>>,
}

/// Each binary's places, and every IID its classes answer.
type Places<'a> = Vec<(&'a str, Vec<Place<'a>>, BTreeSet<&'a str>)>;

fn places<'a>(files: &'a [File<'a>]) -> Places<'a> {
    files
        .par_iter()
        .map(|f| {
            let mut out = Vec::new();
            for c in &f.classes {
                let mut at: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
                for (g, o) in c.entries.iter().filter_map(Entry::own).filter(|x| !COMMON.contains(&x.0)) {
                    at.entry(o).or_default().push(g);
                }
                for v in &c.vftables {
                    let Some(gs) = at.get(&v.offset) else { continue };
                    let mut rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for (r, n) in vftable_names(v.sym) {
                        rules.entry(r).or_default().push(n);
                    }
                    out.push(Place { sym: v.sym, iids: gs.clone(), rules });
                }
            }
            let all = f.classes.iter().flat_map(|c| &c.entries).filter_map(|e| e.iid).filter(|g| !COMMON.contains(g)).collect();
            (f.path, out, all)
        })
        .collect()
}

/// rule -> IID -> name -> (binary, the symbol there that gives it).
type Cands<'a> = BTreeMap<String, BTreeMap<&'a str, BTreeMap<String, Vec<(&'a str, &'a str)>>>>;

/// What the places say about IIDs, given what is `known`: rule -> IID -> name -> binaries.
fn placed<'a>(places: &Places<'a>, known: &HashMap<&str, Vec<String>>) -> Cands<'a> {
    let from: Vec<(&str, Said)> = places
        .par_iter()
        .map(|(file, f, all)| {
            let mut out = Said::new();
            // A name another IID here has isn't this one's. (Here: anywhere in the binary, also
            // where no vftable is placed: `CStateObject` answers ID3D12StateObject at such an
            // offset, and a private IID next to its `CPrivateDataImpl<ID3D12StateObject>`.)
            let taken: HashMap<String, BTreeSet<&str>> = all.iter().fold(HashMap::new(), |mut m: HashMap<String, BTreeSet<&str>>, g| {
                for k in known.get(g).into_iter().flatten() {
                    m.entry(bare(k)).or_default().insert(g);
                }
                m
            });
            for p in f {
                for (r, all) in &p.rules {
                    let mut names = all.clone();
                    // What is known at this address goes first: an IID with one of the
                    // names, then (if all are known) the one it should have been.
                    let mut left: Vec<&str> = Vec::new();
                    for g in &p.iids {
                        let k = known.get(g).map(Vec::as_slice).unwrap_or(&[]);
                        match names.iter().position(|n| canon(n).is_some_and(|n| k.iter().any(|k| same(k, &n)))) {
                            Some(i) => {
                                out.entry((r.clone(), *g, names.remove(i))).or_insert(p.sym);
                            }
                            None => left.push(g),
                        }
                    }
                    let new: Vec<&str> = left.iter().copied().filter(|g| known.get(g).is_none_or(|k| k.is_empty())).collect();
                    match (&new[..], &names[..], &left[..]) {
                        ([g], [n], _) | ([], [n], [g]) => {
                            out.entry((r.clone(), *g, n.clone())).or_insert(p.sym);
                        }
                        _ => {}
                    }
                    // A chain is compared in the order it is declared in.
                    if all.len() > 1 && all.len() == p.iids.len() {
                        for (g, n) in p.iids.iter().zip(all) {
                            out.entry((format!("{r} order"), *g, n.clone())).or_insert(p.sym);
                        }
                    }
                }
            }
            let mut given: HashMap<(String, String), BTreeSet<&str>> = HashMap::new();
            for (r, g, n) in out.keys() {
                given.entry((r.clone(), n.clone())).or_default().insert(g);
            }
            out.retain(|(r, g, n), _| {
                let ours = canon(n).is_none_or(|n| taken.get(&bare(&n)).is_none_or(|t| t.contains(g)));
                ours && given[&(r.clone(), n.clone())].iter().filter(|g| known.get(*g).is_none_or(|k| k.is_empty())).count() <= 1
            });
            (*file, out)
        })
        .collect();
    let mut out: Cands = BTreeMap::new();
    tally(&mut out, from);
    out
}

/// XAML's classes answer an IID of their own with the object's address: the IID that only a
/// class and its descendants (which answer everything it does) know.
fn class_iids<'a>(files: &'a [File<'a>], known: &HashMap<&str, Vec<String>>) -> Vec<(&'a str, String, &'a str)> {
    let mut out = Vec::new();
    for f in files {
        let classes: Vec<(&str, BTreeSet<(&str, Option<u64>)>)> = f
            .classes
            .iter()
            .filter_map(|c| {
                let n = c.name.strip_prefix("ctl::ComObject<class ")?.strip_suffix('>')?.trim();
                // (The object itself is where its IDependencyObject is.)
                let own = c.vftables.iter().find(|v| msname::vftable(v.sym).is_some_and(|(_, b)| b.first().is_some_and(|b| b.last().id == "IDependencyObject")))?.offset;
                let interface = |o: u64| o != own;
                let set = c.entries.iter().filter_map(|e| Some((e.iid?, e.offset.filter(|o| !interface(*o))))).filter(|e| !COMMON.contains(&e.0)).collect();
                (!n.contains('<')).then_some((n, set))
            })
            .collect();
        let mut by: BTreeMap<(&str, Option<u64>), Vec<usize>> = BTreeMap::new();
        for (i, (_, s)) in classes.iter().enumerate() {
            for e in s {
                by.entry(*e).or_default().push(i);
            }
        }
        // (Another IID of the same standing makes either's meaning unclear.)
        let mut of: BTreeMap<usize, Vec<&str>> = BTreeMap::new();
        for ((g, o), who) in &by {
            let base = *who.iter().min_by_key(|&&i| classes[i].1.len()).unwrap();
            if o.is_some() && who.iter().all(|&i| classes[base].1.is_subset(&classes[i].1)) && known.get(g).is_none_or(|k| k.is_empty()) {
                of.entry(base).or_default().push(g);
            }
        }
        out.extend(of.into_iter().filter(|(_, g)| g.len() == 1).map(|(i, g)| (g[0], classes[i].0.to_string(), f.path)));
    }
    out
}

#[derive(Default, Clone, Debug)]
pub struct Score {
    pub right: u32,
    pub wrong: u32,
}

impl Score {
    /// Enough known IIDs, nearly all right.
    fn good(&self) -> bool {
        self.right >= 5 && self.right * 20 >= (self.right + self.wrong) * 19
    }
}

#[derive(Debug)]
pub struct Named {
    pub name: String,
    /// The rule most binaries used.
    pub rule: String,
    pub votes: u32,
    pub of: u32,
    /// What else its own symbols call it.
    pub others: Vec<String>,
    /// The symbols giving the name.
    pub hints: Vec<NameHint>,
    /// Symbols giving it other names.
    pub against: Vec<NameHint>,
}

fn agrees(known: &[String], name: &str) -> bool {
    canon(name).is_some_and(|n| known.iter().any(|k| same(k, &n)))
}

/// How often each rule is right on the IIDs whose names are known.
fn score(cands: &Cands, known: &HashMap<&str, Vec<String>>) -> HashMap<String, Score> {
    let mut scores: HashMap<String, Score> = HashMap::new();
    for (r, v) in cands {
        let s = scores.entry(r.clone()).or_default();
        for (g, names) in v {
            let Some(k) = known.get(g).filter(|k| !k.is_empty()) else { continue };
            // An interface counts once: right if most of its names are.
            let right: u32 = names.iter().filter(|(n, _)| agrees(k, n)).map(|x| x.1.len() as u32).sum();
            let all: u32 = names.iter().filter(|(n, _)| canon(n).is_some()).map(|x| x.1.len() as u32).sum();
            if all > 0 {
                if right * 2 > all { s.right += 1 } else { s.wrong += 1 }
            }
        }
    }
    // Classes' own IIDs aren't known from anywhere else: a template argument that is right
    // when it is an interface is trusted when it is a class, if nothing speaks against it.
    let twins: Vec<String> = scores
        .iter()
        .filter(|(r, s)| s.right + s.wrong < 5 && s.wrong == 0 && r.strip_suffix(" class").is_some_and(|t| r.contains('#') && !r.contains("vftable") && scores.get(t).is_some_and(Score::good)))
        .map(|x| x.0.clone())
        .collect();
    for r in twins {
        let t = scores[r.strip_suffix(" class").unwrap()].clone();
        scores.insert(r, t);
    }
    scores
}

/// Names for the IIDs that `known` (IID -> its names elsewhere) lacks.
pub fn decide(files: &[File], symbols: &GuidSymbolFacts, refs: &ReferenceFacts, known: &HashMap<String, Vec<String>>) -> BTreeMap<String, Named> {
    let mut iids: HashSet<&str> = files.iter().flat_map(|f| &f.classes).flat_map(|c| &c.entries).filter_map(|e| e.iid).collect();
    iids.extend(known.keys().map(String::as_str));
    let known: HashMap<&str, Vec<String>> = known.iter().map(|(g, v)| (g.as_str(), v.iter().filter_map(|n| canon(n)).collect())).collect();
    let asked = asked(symbols, refs, &iids);
    let places = places(files);
    let mut scores = score(&asked, &known);
    scores.extend(score(&placed(&places, &known), &known));
    let mut out: BTreeMap<String, Named> = BTreeMap::new();
    // Names found leave fewer unknown IIDs at an address: a few rounds.
    for round in 0..4 {
        let mut now = known.clone();
        for (g, n) in &out {
            now.insert(g, canon(&n.name).into_iter().collect());
        }
        // IID -> name -> (votes, by rule, by spelling, (rule, binary, symbol)).
        #[allow(clippy::type_complexity)]
        let mut votes: BTreeMap<&str, HashMap<String, (u32, BTreeMap<&str, u32>, BTreeMap<&str, u32>, Vec<(&str, &str, &str)>)>> = BTreeMap::new();
        let here = placed(&places, &now);
        for (r, v) in asked.iter().chain(&here) {
            if r != "symbol" && !scores.get(r).is_some_and(Score::good) {
                continue;
            }
            for (g, names) in v.iter().filter(|(g, _)| known.get(*g).is_none_or(|k| k.is_empty())) {
                for (n, seen) in names {
                    let Some(k) = canon(n) else { continue };
                    let c = seen.len() as u32;
                    let x = votes.entry(g).or_default().entry(k).or_default();
                    x.0 += c;
                    *x.1.entry(r).or_default() += c;
                    *x.2.entry(n).or_default() += c;
                    x.3.extend(seen.iter().map(|(f, s)| (r.as_str(), *f, *s)));
                }
            }
        }
        let before = out.len();
        out.clear();
        for (g, v) in votes {
            let of: u32 = v.values().map(|x| x.0).sum();
            // Over half the votes. A symbol of the IID's own settles it, the one most binaries
            // have if it has several.
            let own = v.values().any(|x| x.1.contains_key("symbol"));
            let mut v: Vec<_> = v.into_iter().collect();
            v.sort_by(|a, b| a.0.cmp(&b.0));
            let others = if own { v.iter().filter_map(|x| x.1.2.iter().next().filter(|_| x.1.1.contains_key("symbol"))).map(|x| x.0.to_string()).collect() } else { vec![] };
            let i = v.iter().enumerate().max_by_key(|(_, x)| (x.1.1.get("symbol").copied().unwrap_or(0), x.1.0)).unwrap().0;
            let best = v.swap_remove(i).1;
            if best.0 * 2 <= of && !own {
                continue;
            }
            let name = best.2.into_iter().max_by_key(|(n, c)| (n.contains('.'), *c)).unwrap().0.to_string();
            let rule = best.1.into_iter().max_by_key(|x| (own && *x.0 == *"symbol", x.1)).unwrap().0.to_string();
            let against: Vec<_> = v.iter().flat_map(|x| &x.1.3).copied().collect();
            let against = hints("", &against);
            out.insert(g.to_string(), Named { name, votes: best.0, of, others, hints: hints(&rule, &best.3), against, rule });
        }
        // A WinRT generic's IID is computed from its arguments: one name, one IID. (Unless the
        // IIDs' own symbols say otherwise: WinUI 2 and 3 have different types of one name.)
        let mut best: HashMap<String, (u32, u32)> = known.iter().filter(|(_, k)| !k.is_empty()).flat_map(|(_, k)| k).filter(|k| k.contains('<')).map(|k| (k.to_ascii_lowercase(), (u32::MAX, 1))).collect();
        let generic = |n: &Named| n.name.contains('<').then(|| canon(&n.name).map(|n| n.to_ascii_lowercase()))?;
        for n in out.values() {
            if let Some(k) = generic(n) {
                let b = best.entry(k).or_default();
                *b = match n.votes.cmp(&b.0) {
                    std::cmp::Ordering::Greater => (n.votes, 1),
                    std::cmp::Ordering::Equal => (b.0, b.1 + 1),
                    std::cmp::Ordering::Less => *b,
                };
            }
        }
        out.retain(|_, n| n.rule == "symbol" || generic(n).is_none_or(|k| best[&k] == (n.votes, 1)));
        if round > 0 && out.len() == before {
            break;
        }
    }
    // XAML classes, checked against those whose IIDs are named by now.
    let own = class_iids(files, &known);
    let of_class = |n: &str| n.rsplit([':', '.']).next().unwrap_or(n).to_string();
    let (right, wrong) = own.iter().filter_map(|(g, n, _)| out.get(*g).map(|x| of_class(&x.name) == of_class(n))).fold((0, 0), |(a, b), x| if x { (a + 1, b) } else { (a, b + 1) });
    let s = Score { right, wrong };
    if s.good() {
        for (g, n, file) in own {
            let hints = vec![NameHint { kind: "class".into(), symbol: n.clone(), files: vec![file_name(file).into()], count: 1 }];
            out.entry(g.to_string()).or_insert(Named { name: n, rule: "a class and its descendants only".into(), votes: 1, of: 1, others: vec![], hints, against: vec![] });
        }
    }
    eprintln!("names: {} patterns, {} right often enough; {} IIDs named", scores.len(), scores.values().filter(|s| s.good()).count(), out.len());
    out
}

/// `foo.dll` for `%windir%\system32\foo.dll`.
fn file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// A symbol as source code would spell it, for people.
fn readable(rule: &str, sym: &str) -> (&'static str, String) {
    if rule == "symbol" {
        let s = match sym.strip_prefix('?') {
            Some(_) if sym.starts_with("??$guid_v@") => msname::function(sym).map(|n| n.to_string()),
            Some(m) => m.split('@').next().map(String::from),
            None => None,
        };
        return ("symbol", s.unwrap_or_else(|| sym.into()));
    }
    if let Some((class, bases)) = msname::vftable(sym) {
        let of = |n: &Name| pretty(n).replace('.', "::");
        let s = if bases.is_empty() {
            format!("{}::`vftable'", of(&class))
        } else {
            format!("{}::`vftable'{{for {}}}", of(&class), bases.iter().map(|b| format!("`{}'", of(b))).collect::<Vec<_>>().join("'s "))
        };
        return ("vftable", s);
    }
    let kind = if sym.starts_with("??_7") { "vftable" } else { "function" };
    (kind, msname::function(sym).map(|n| n.to_string()).or_else(|| classes::readable(sym)).unwrap_or_else(|| sym.into()))
}

/// The symbols that give a name, from what each binary said: (rule, binary, symbol). Those
/// following `rule` (the one chosen) first, then the most widespread.
fn hints(rule: &str, said: &[(&str, &str, &str)]) -> Vec<NameHint> {
    const SYMBOLS: usize = 3;
    const FILES: usize = 4;
    let mut by: BTreeMap<(bool, &str, String), BTreeSet<&str>> = BTreeMap::new();
    for (r, f, s) in said {
        let (kind, sym) = readable(r, s);
        by.entry((*r != rule, kind, sym)).or_default().insert(file_name(f));
    }
    let mut v: Vec<_> = by.into_iter().collect();
    v.sort_by(|a, b| (a.0.0, std::cmp::Reverse(a.1.len())).cmp(&(b.0.0, std::cmp::Reverse(b.1.len()))));
    v.into_iter()
        .take(SYMBOLS)
        .map(|((_, kind, symbol), files)| NameHint { kind: kind.into(), symbol, count: files.len() as u32, files: files.into_iter().take(FILES).map(String::from).collect() })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vt(s: &str) -> Vec<(String, String)> {
        vftable_names(s)
    }

    #[test]
    fn wrl() {
        let v = vt("??_7CFoo@@6B?$ImplementsHelper@U?$RuntimeClassFlags@$02@WRL@Microsoft@@$00U?$CloakedIid@UIFooPrivate@@@23@UIBar@@@Details@WRL@Microsoft@@@");
        assert_eq!(v, [("vftable for Microsoft::WRL::Details::ImplementsHelper".to_string(), "IFooPrivate".to_string())]);
        // A class base: which interface starts it isn't said.
        assert!(vt("??_7CFoo@@6B?$ImplementsHelper@U?$RuntimeClassFlags@$02@WRL@Microsoft@@$00U?$ImplementsMarker@VCBase@@@Details@23@UIBar@@@Details@WRL@Microsoft@@@").is_empty());
        let v = vt("??_7CFoo@@6B?$ChainInterfaces@UIA@@UIB@@VNil@Details@WRL@Microsoft@@@WRL@Microsoft@@@");
        assert_eq!(v.iter().map(|x| x.1.as_str()).collect::<Vec<_>>(), ["IA", "IB"]);
    }
}
