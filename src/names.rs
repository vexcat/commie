//! Names of IIDs, from PDB symbols.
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
use crate::atl::ImplDoc;
use crate::msname::{self, Arg, Name, Part};
use crate::proxy::{Image, Ordinals, pdb_ref, x64_binaries};
use crate::symbols;
use anyhow::{Context, Result};
use iced_x86::{Decoder, DecoderOptions, OpKind};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

/// What `win-names` found: rule -> (IID, name, binaries).
#[derive(Serialize, Deserialize, Default)]
pub struct NameDoc {
    pub rules: BTreeMap<String, Vec<(String, String, u32)>>,
}

/// Interfaces that code about any other interface mentions too.
const COMMON: [&str; 10] = [
    "00000000-0000-0000-0000-000000000000",
    "00000000-0000-0000-c000-000000000046", // IUnknown
    "af86e2e0-b12d-4c6a-9c5a-d7aa65101e90", // IInspectable
    "94ea2b94-e9cc-49e0-c0ff-ee64ca8f5b90", // IAgileObject
    "00000003-0000-0000-c000-000000000046", // IMarshal
    "00000038-0000-0000-c000-000000000046", // IWeakReferenceSource
    "00000037-0000-0000-c000-000000000046", // IWeakReference
    "c03f6a43-65a4-9818-987e-e0b810d2a6f2", // IAgileReference
    "00000035-0000-0000-c000-000000000046", // IActivationFactory
    "00000036-0000-0000-c000-000000000046", // IAsyncInfo
];

/// `IFoo`, `__IFoo...`: spelled like an interface.
fn interface_like(id: &str) -> bool {
    let id = id.strip_prefix("__").unwrap_or(id);
    let mut c = id.chars();
    c.next() == Some('I') && c.next().is_some_and(|c| c.is_ascii_uppercase() || c == '_')
}

/// The ABI's names for what projections call otherwise.
fn foundation(id: &str) -> &str {
    match id {
        "IBox" => "IReference",
        "IBoxArray" => "IReferenceArray",
        "TypedEventHandler" => "ITypedEventHandler",
        "EventHandler" => "IEventHandler",
        "AsyncOperationCompletedHandler" => "IAsyncOperationCompletedHandler",
        "AsyncOperationProgressHandler" => "IAsyncOperationProgressHandler",
        "AsyncOperationWithProgressCompletedHandler" => "IAsyncOperationWithProgressCompletedHandler",
        "AsyncActionProgressHandler" => "IAsyncActionProgressHandler",
        "AsyncActionWithProgressCompletedHandler" => "IAsyncActionWithProgressCompletedHandler",
        _ => id,
    }
}

fn winrt_arg(a: &Arg) -> String {
    match a {
        Arg::Type { name, .. } => match name.to_string().as_str() {
            "HSTRING__" | "winrt::hstring" | "Platform::String" => "String".into(),
            "IInspectable" | "Platform::Object" | "winrt::Windows::Foundation::IInspectable" => "Object".into(),
            "_GUID" | "winrt::guid" | "Platform::Guid" => "Guid".into(),
            n if n.starts_with("std::chrono::time_point<winrt::clock") => "Windows.Foundation.DateTime".into(),
            n if n.starts_with("std::chrono::duration<__int64, std::ratio<1, 10000000>") => "Windows.Foundation.TimeSpan".into(),
            _ => pretty(name),
        },
        Arg::Basic { name, .. } => match *name {
            "bool" => "Boolean",
            "wchar_t" | "char16_t" => "Char16",
            "unsigned char" => "UInt8",
            "short" => "Int16",
            "unsigned short" => "UInt16",
            "int" | "long" => "Int32",
            "unsigned int" | "unsigned long" => "UInt32",
            "__int64" => "Int64",
            "unsigned __int64" => "UInt64",
            "float" => "Single",
            "double" => "Double",
            n => n,
        }
        .into(),
        Arg::Int(v) => v.to_string(),
        Arg::Addr(n) => format!("&{n}"),
    }
}

/// The name as this database spells it: WinRT names dotted, without the projection's
/// namespaces (`ABI::`, `winrt::`), generic arguments as in metadata.
pub fn pretty(n: &Name) -> String {
    let mut parts = &n.0[..];
    let root = |p: &[Part]| p.first().map(|p| p.id.clone()).unwrap_or_default();
    let mut dotted = false;
    while parts.len() > 1 && matches!(root(parts).as_str(), "ABI" | "winrt") {
        dotted = true;
        parts = &parts[1..];
        if parts.len() > 1 && root(parts) == "impl" {
            parts = &parts[1..];
        }
    }
    let hat = parts.len() == 2 && root(parts) == "Platform" && matches!(parts[1].id.as_str(), "IBox" | "IBoxArray");
    let generic = hat || parts.len() > 2 && parts[0].id == "Windows" && parts[1].id == "Foundation" && parts.last().unwrap().args.is_some();
    dotted |= generic || matches!(root(parts).as_str(), "Windows" | "WindowsUdk");
    let mut out: Vec<String> = Vec::new();
    for p in parts {
        // ATL's `IFooVtbl<CFoo>`: IFoo with typed `this`.
        if let Some(x) = p.id.strip_suffix("Vtbl").filter(|_| p.args.is_some() && interface_like(&p.id)) {
            out.push(x.to_string());
            continue;
        }
        let args = p.args.as_deref().filter(|a| !a.is_empty());
        out.push(match args {
            Some(a) if generic => format!("{}<{}>", foundation(&p.id), a.iter().map(winrt_arg).collect::<Vec<_>>().join(", ")),
            Some(a) => format!("{}<{}>", p.id, a.iter().map(|a| a.to_string()).collect::<Vec<_>>().join(", ")),
            None => p.id.clone(),
        });
    }
    if hat {
        out.splice(..1, ["Windows".to_string(), "Foundation".to_string()]);
    }
    out.join(if dotted { "." } else { "::" })
}

/// `A::B::IFoo` of a header's C name for it, `__x_ABI_CA_CB_CIFoo`.
pub fn c_name(n: &str) -> Option<String> {
    let mut out = String::new();
    let mut last = false;
    for p in n.strip_prefix("__x_")?.trim_start_matches("ABI_C").split("_C") {
        if !out.is_empty() {
            // (The interface's own name may have a `_C` too.)
            out += if last { "_C" } else { "::" };
        }
        out += p;
        last |= interface_like(p);
    }
    Some(out)
}

/// The interface an IID's own symbol names: `IID_IFoo`, C++/WinRT's `guid_v<Ns::IFoo>`.
pub fn own_name(sym: &str) -> Option<String> {
    if sym.starts_with("??$guid_v@") {
        return msname::function(sym)?.args().first()?.class().map(pretty);
    }
    let plain = sym.strip_prefix('?').map(|m| m.split('@').next().unwrap_or(m)).unwrap_or(sym);
    let x = plain.strip_prefix("IID_").or(plain.strip_prefix("DIID_")).filter(|x| !x.is_empty())?;
    Some(c_name(x).map(|x| x.replace("::", ".")).unwrap_or_else(|| x.trim_end_matches("_Deprecated").to_string()))
}

/// Comparable form of a name, whichever way it is spelled (`A.B`, `A::B`, `__x_ABI_CA_CB`).
/// `None` for names that can't be compared (`__FIIterable_1_...`).
fn canon(n: &str) -> Option<String> {
    if n.starts_with("__F") || n.starts_with("IID ") || n.contains("_1_") || n.contains("_2_") {
        return None;
    }
    if let Some(x) = c_name(n) {
        return Some(x);
    }
    let n = n.strip_prefix("IID_").unwrap_or(n);
    let mut n = n.replace("ABI::", "").replace("ABI.", "").replace('.', "::").replace([' ', '*'], "");
    while n.contains("__") {
        n = n.replace("__", "_");
    }
    Some(n)
}

/// A canonical name without any namespaces.
fn bare(n: &str) -> String {
    let mut out = String::new();
    let mut start = 0;
    for c in n.chars() {
        match c {
            ':' => out.truncate(start),
            '<' | '>' | ',' => {
                out.push(c);
                start = out.len();
            }
            c => out.push(c),
        }
    }
    // The same WinRT types, as headers, metadata and projections spell them.
    let out = out.to_ascii_lowercase().replace('_', "");
    let mut t = String::new();
    for w in out.split_inclusive(['<', '>', ',']) {
        let (w, end) = w.split_at(w.len() - w.ends_with(['<', '>', ',']) as usize);
        t += match w {
            "hstring" => "string",
            "iinspectable" => "object",
            "float" => "single",
            "bool" => "boolean",
            "byte" | "unsignedchar" => "uint8",
            "int" | "long" => "int32",
            "unsignedint" | "unsignedlong" => "uint32",
            "longlong" => "int64",
            "unsignedlonglong" => "uint64",
            "float2" => "vector2",
            "float3" => "vector3",
            "float4" => "vector4",
            // (Delegates: `IFooHandler` in the ABI, `FooHandler` elsewhere.)
            w if w.ends_with("handler") || w.ends_with("callback") => w.strip_prefix('i').unwrap_or(w),
            w => w,
        };
        t += end;
    }
    t
}

/// Whether two canonical names can be the same interface's: equal, or equal but for
/// namespaces only one of them gives.
fn same(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let scoped = |n: &str| n.split('<').next().unwrap_or(n).contains("::");
    bare(a) == bare(b) && (a.contains('<') || !scoped(a) || !scoped(b) || a.ends_with(&format!("::{b}")) || b.ends_with(&format!("::{a}")) || a.eq_ignore_ascii_case(b))
}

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

/// The IID that the code in `[va, end)` refers to, if there is one. `iids`: known ones.
fn single_iid(img: &Image, va: u64, end: u64, iids: &HashSet<String>) -> Option<String> {
    let sec = img.sec(va)?;
    let n = end.min(sec.va + sec.data.len() as u64).checked_sub(va)?.min(4096) as usize;
    let mut d = Decoder::with_ip(64, img.bytes(va, n)?, va, DecoderOptions::NONE);
    let mut refs = BTreeSet::new();
    while d.can_decode() {
        let i = d.decode();
        if i.is_invalid() || !i.is_ip_rel_memory_operand() || !(0..i.op_count()).any(|k| i.op_kind(k) == OpKind::Memory) {
            continue;
        }
        let a = i.ip_rel_memory_address();
        if img.sec(a).is_some_and(|s| !s.exec && !s.write) {
            refs.insert(a);
        }
    }
    let (mut sure, mut maybe) = (BTreeSet::new(), BTreeSet::new());
    for &a in &refs {
        // A GUID compared in parts: not another one from its middle.
        let inner = [4, 8, 12].iter().any(|d| refs.contains(&(a - d)) || img.guid(a - d).is_some_and(|g| iids.contains(&g) || COMMON.contains(&g.as_str())));
        match img.guid(a).filter(|_| !inner) {
            Some(g) if COMMON.contains(&g.as_str()) => {}
            Some(g) if iids.contains(&g) => {
                sure.insert(g);
            }
            Some(g) if looks_like_guid(&g) => {
                maybe.insert(g);
            }
            _ => {}
        }
    }
    let s = if sure.is_empty() { maybe } else { sure };
    (s.len() == 1).then(|| s.into_iter().next())?
}

pub fn run(corpus: &Path, out: &Path, symbols_dir: &Path, docs: &[&Path]) -> Result<()> {
    let mut iids: HashSet<String> = HashSet::new();
    for p in docs.iter().filter(|p| p.exists()) {
        let d: ImplDoc = serde_json::from_slice(&fs::read(p)?).with_context(|| p.display().to_string())?;
        iids.extend(d.files.into_iter().flat_map(|f| f.classes).flat_map(|c| c.entries).filter_map(|e| e.iid));
    }
    let files = x64_binaries(corpus)?;
    let ords = Ordinals::system(&files);
    let found: Vec<BTreeSet<(String, String, String)>> = files
        .par_iter()
        .with_max_len(1)
        .filter_map(|f| {
            let data = fs::read(&f.file).ok()?;
            let pubs = symbols::load(symbols_dir, &pdb_ref(&data)?).ok()??;
            let img = Image::parse(&data, &ords, None)?;
            let starts: BTreeSet<u32> = pubs.by_rva.keys().copied().collect();
            let mut out = BTreeSet::new();
            for (&rva, names) in &pubs.by_rva {
                for n in names {
                    let name = own_name(n);
                    if let (Some(name), Some(g)) = (name, img.guid(img.base + rva as u64)) {
                        if iids.contains(&g) || looks_like_guid(&g) {
                            out.insert(("symbol".to_string(), g, name));
                        }
                    }
                }
                // One name: folded functions refer to the IID for only one of theirs.
                let [name] = names.as_slice() else { continue };
                if !pubs.functions.contains(&rva) || !name.contains("?$") {
                    continue;
                }
                let end = starts.range(rva + 1..).next().copied().unwrap_or(rva + 4096);
                let Some(g) = single_iid(&img, img.base + rva as u64, img.base + end as u64, &iids) else { continue };
                let Some(f) = msname::function(name) else { continue };
                let mut v = Vec::new();
                arguments(&f, "", &mut v);
                out.extend(v.into_iter().map(|(r, n)| (r, g.clone(), n)));
            }
            Some(out)
        })
        .collect();
    let mut all: BTreeMap<(String, String, String), u32> = BTreeMap::new();
    for x in found.into_iter().flatten() {
        *all.entry(x).or_default() += 1;
    }
    let mut doc = NameDoc::default();
    for ((r, g, n), c) in all {
        doc.rules.entry(r).or_default().push((g, n, c));
    }
    let n: BTreeSet<&str> = doc.rules.values().flatten().map(|x| x.0.as_str()).collect();
    eprintln!("{} places that may name an interface, {} IIDs", doc.rules.len(), n.len());
    fs::write(out, serde_json::to_vec(&doc)?)?;
    Ok(())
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
    iids: Vec<&'a str>,
    rules: BTreeMap<String, Vec<String>>,
}

fn places(imp: &ImplDoc) -> Vec<Vec<Place<'_>>> {
    imp.files
        .par_iter()
        .map(|f| {
            let mut out = Vec::new();
            for c in &f.classes {
                let mut at: BTreeMap<u64, Vec<&str>> = BTreeMap::new();
                for e in c.entries.iter().filter(|e| e.kind == "simple") {
                    if let (Some(o), Some(g)) = (e.offset, e.iid.as_deref()) {
                        if !COMMON.contains(&g) {
                            at.entry(o).or_default().push(g);
                        }
                    }
                }
                for v in &c.vftables {
                    let (Some(sym), Some(gs)) = (&v.sym, v.offset.and_then(|o| at.get(&o))) else { continue };
                    let mut rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
                    for (r, n) in vftable_names(sym) {
                        rules.entry(r).or_default().push(n);
                    }
                    out.push(Place { iids: gs.clone(), rules });
                }
            }
            out
        })
        .collect()
}

type Cands<'a> = BTreeMap<String, BTreeMap<&'a str, BTreeMap<String, u32>>>;

/// What the places say about IIDs, given what is `known`: rule -> IID -> name -> binaries.
fn placed<'a>(places: &[Vec<Place<'a>>], known: &HashMap<&str, Vec<String>>) -> Cands<'a> {
    let from: Vec<BTreeSet<(String, &str, String)>> = places
        .par_iter()
        .map(|f| {
            let mut out = BTreeSet::new();
            // A name another IID here has isn't this one's.
            let taken: HashMap<String, BTreeSet<&str>> = f.iter().flat_map(|p| &p.iids).fold(HashMap::new(), |mut m: HashMap<String, BTreeSet<&str>>, g| {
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
                                out.insert((r.clone(), *g, names.remove(i)));
                            }
                            None => left.push(g),
                        }
                    }
                    let new: Vec<&str> = left.iter().copied().filter(|g| known.get(g).is_none_or(|k| k.is_empty())).collect();
                    match (&new[..], &names[..], &left[..]) {
                        ([g], [n], _) | ([], [n], [g]) => {
                            out.insert((r.clone(), *g, n.clone()));
                        }
                        _ => {}
                    }
                    // A chain is compared in the order it is declared in.
                    if all.len() > 1 && all.len() == p.iids.len() {
                        out.extend(p.iids.iter().zip(all).map(|(g, n)| (format!("{r} order"), *g, n.clone())));
                    }
                }
            }
            let mut given: HashMap<(String, String), BTreeSet<&str>> = HashMap::new();
            for (r, g, n) in &out {
                given.entry((r.clone(), n.clone())).or_default().insert(g);
            }
            out.retain(|(r, g, n)| {
                let ours = canon(n).is_none_or(|n| taken.get(&bare(&n)).is_none_or(|t| t.contains(g)));
                ours && given[&(r.clone(), n.clone())].iter().filter(|g| known.get(*g).is_none_or(|k| k.is_empty())).count() <= 1
            });
            out
        })
        .collect();
    let mut out: Cands = BTreeMap::new();
    for (r, g, n) in from.into_iter().flatten() {
        *out.entry(r).or_default().entry(g).or_default().entry(n).or_default() += 1;
    }
    out
}

/// XAML's classes answer an IID of their own with the object's address: the IID that only a
/// class and its descendants (which answer everything it does) know.
fn class_iids<'a>(imp: &'a ImplDoc, known: &HashMap<&str, Vec<String>>) -> Vec<(&'a str, String)> {
    let mut out = Vec::new();
    for f in &imp.files {
        let classes: Vec<(&str, BTreeSet<(&str, Option<u64>)>)> = f
            .classes
            .iter()
            .filter_map(|c| {
                let n = c.name.strip_prefix("ctl::ComObject<class ")?.strip_suffix('>')?.trim();
                // (The object itself is where its IDependencyObject is.)
                let own = c.vftables.iter().find(|v| v.sym.as_deref().and_then(msname::vftable).is_some_and(|(_, b)| b.first().is_some_and(|b| b.last().id == "IDependencyObject")))?.offset?;
                let interface = |o: u64| o != own;
                let set = c.entries.iter().filter_map(|e| Some((e.iid.as_deref()?, e.offset.filter(|o| !interface(*o))))).filter(|e| !COMMON.contains(&e.0)).collect();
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
        out.extend(of.into_iter().filter(|(_, g)| g.len() == 1).map(|(i, g)| (g[0], classes[i].0.to_string())));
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

#[derive(Debug, Serialize)]
pub struct Named {
    pub name: String,
    /// The rule most binaries used.
    pub rule: String,
    pub votes: u32,
    pub of: u32,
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
            let right: u32 = names.iter().filter(|(n, _)| agrees(k, n)).map(|x| x.1).sum();
            let all: u32 = names.iter().filter(|(n, _)| canon(n).is_some()).map(|x| x.1).sum();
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
pub fn decide(doc: &NameDoc, imp: &ImplDoc, known: &HashMap<String, Vec<String>>) -> BTreeMap<String, Named> {
    let known: HashMap<&str, Vec<String>> = known.iter().map(|(g, v)| (g.as_str(), v.iter().filter_map(|n| canon(n)).collect())).collect();
    let mut asked: Cands = BTreeMap::new();
    for (r, v) in &doc.rules {
        for (g, n, c) in v {
            *asked.entry(r.clone()).or_default().entry(g).or_default().entry(n.clone()).or_default() += c;
        }
    }
    for e in imp.files.iter().flat_map(|f| &f.classes).flat_map(|c| &c.entries) {
        if let (Some(g), Some(n)) = (&e.iid, &e.iid_name) {
            *asked.entry("symbol".into()).or_default().entry(g).or_default().entry(n.clone()).or_default() += 1;
        }
    }
    let places = places(imp);
    let mut scores = score(&asked, &known);
    scores.extend(score(&placed(&places, &known), &known));
    let mut out: BTreeMap<String, Named> = BTreeMap::new();
    // Names found leave fewer unknown IIDs at an address: a few rounds.
    for round in 0..4 {
        let mut now = known.clone();
        for (g, n) in &out {
            now.insert(g, canon(&n.name).into_iter().collect());
        }
        let mut votes: BTreeMap<&str, HashMap<String, (u32, BTreeMap<&str, u32>, BTreeMap<&str, u32>)>> = BTreeMap::new();
        let here = placed(&places, &now);
        for (r, v) in asked.iter().chain(&here) {
            if r != "symbol" && !scores.get(r).is_some_and(Score::good) {
                continue;
            }
            for (g, names) in v.iter().filter(|(g, _)| known.get(*g).is_none_or(|k| k.is_empty())) {
                for (n, c) in names {
                    let Some(k) = canon(n) else { continue };
                    let x = votes.entry(g).or_default().entry(k).or_default();
                    x.0 += c;
                    *x.1.entry(r).or_default() += c;
                    *x.2.entry(n).or_default() += c;
                }
            }
        }
        let before = out.len();
        out.clear();
        for (g, v) in votes {
            let of: u32 = v.values().map(|x| x.0).sum();
            // Over half the votes; a symbol of the IID's own settles it.
            let own = v.values().filter(|x| x.1.contains_key("symbol")).count() == 1;
            let best = v.into_values().max_by_key(|x| (own && x.1.contains_key("symbol"), x.0)).unwrap();
            if best.0 * 2 <= of && !own {
                continue;
            }
            let name = best.2.into_iter().max_by_key(|(n, c)| (n.contains('.'), *c)).unwrap().0.to_string();
            let rule = best.1.into_iter().max_by_key(|x| (own && *x.0 == *"symbol", x.1)).unwrap().0.to_string();
            out.insert(g.to_string(), Named { name, rule, votes: best.0, of });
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
    let own = class_iids(imp, &known);
    let of_class = |n: &str| n.rsplit([':', '.']).next().unwrap_or(n).to_string();
    let (right, wrong) = own.iter().filter_map(|(g, n)| out.get(*g).map(|x| of_class(&x.name) == of_class(n))).fold((0, 0), |(a, b), x| if x { (a + 1, b) } else { (a, b + 1) });
    let s = Score { right, wrong };
    if s.good() {
        for (g, n) in own {
            out.entry(g.to_string()).or_insert(Named { name: n, rule: "a class and its descendants only".into(), votes: 1, of: 1 });
        }
    }
    eprintln!("names: {} patterns, {} right often enough; {} IIDs named", scores.len(), scores.values().filter(|s| s.good()).count(), out.len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vt(s: &str) -> Vec<(String, String)> {
        vftable_names(s)
    }

    #[test]
    fn spelling() {
        let f = |s: &str| pretty(&msname::vftable(&format!("??_7C@@6B{s}@")).unwrap().1[0]);
        assert_eq!(f("IFoo@Bar@Windows@ABI@@"), "Windows.Bar.IFoo");
        assert_eq!(f("?$TypedEventHandler@PE$AAVFoo@Ns@@PE$AAVObject@Platform@@@Foundation@Windows@@"), "Windows.Foundation.ITypedEventHandler<Ns::Foo, Object>");
        assert_eq!(f("?$IBox@N@Platform@@"), "Windows.Foundation.IReference<Double>");
        assert_eq!(canon("__x_ABI_CWindows_CUI_CICoreWindow_CompositionIslands").unwrap(), "Windows::UI::ICoreWindow_CompositionIslands");
        assert!(same("Windows::Foundation::IReference<HSTRING>", "IReference<String>"));
        assert!(same("A::IFoo", "IFoo") && !same("A::IFoo", "B::IFoo"));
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
