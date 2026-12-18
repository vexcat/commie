//! Implementing classes, put together from three strategies that each see a part:
//! COM maps (exact, but only ATL's), executed QueryInterfaces (everything else, sometimes cut
//! short), and vftables (which functions are behind each interface).
use crate::catalog::{ClassId, Found};
use crate::spelling;
use commie_core::msname;
use commie_core::symbol::{is_deleting_dtor, method_of, name_only};
use commie_facts::atl::{AtlFacts, AtlFile, ComMap, How};
use commie_facts::queryinterface::{QiClass, QiFacts, QiFile};
use commie_facts::vftables::{VftFile, VftableFacts, Vftable};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};

pub struct File<'a> {
    pub comp: &'a str,
    pub path: &'a str,
    pub classes: Vec<Class<'a>>,
    /// All its COM vftables.
    pub vftables: Option<&'a VftFile>,
}

pub struct Class<'a> {
    pub id: ClassId,
    pub name: String,
    pub found: Found,
    /// The search of its QueryInterface may have missed interfaces.
    pub partial: bool,
    pub clsid: Option<&'a str>,
    pub entries: Vec<Entry<'a>>,
    /// Those of its vftables whose place in the object is known.
    pub vftables: Vec<Vft<'a>>,
}

pub struct Entry<'a> {
    /// `None`: any other (blind aggregation, or a QueryInterface that doesn't look).
    pub iid: Option<&'a str>,
    /// `simple` (the subobject at `offset`, if that is known), `aggregate`, `blind_aggregate`, `tear_off`,
    /// `cached_tear_off`, `break`, `no_interface`, `func` (`handler`).
    pub kind: &'static str,
    pub offset: Option<u64>,
    pub handler: Option<String>,
    /// The base class it is from: one whose COM map is chained, or whose QueryInterface is
    /// inherited (its scope).
    pub via: Option<&'a str>,
}

impl<'a> Entry<'a> {
    /// The interface and where it sits, when the class itself implements it.
    pub fn own(&self) -> Option<(&'a str, u64)> {
        self.iid.zip(self.offset).filter(|_| self.kind == "simple")
    }
}

pub struct Vft<'a> {
    pub rva: u32,
    pub sym: &'a str,
    /// The interface its symbol is for (`{for `IFoo'}`); `None`: the class's primary vftable.
    pub target: Option<String>,
    /// Offset of its subobject in the object.
    pub offset: u64,
    pub slots: Slots<'a>,
}

/// Decorated name of the function in each slot; `None` where folding hides it.
pub type Slots<'a> = Vec<Option<&'a str>>;

impl Class<'_> {
    /// Its main vftable: the one where the object starts. (If there are several, the one for no
    /// base in particular.)
    pub fn main_vftable(&self) -> Option<&Vft<'_>> {
        self.vftables.iter().min_by_key(|v| (v.offset, v.target.is_some()))
    }

    /// The vftable of the subobject at `offset`: the only one there, else the one named for
    /// an interface found there (`names`), else the primary vftable at offset 0.
    pub fn vftable_at(&self, offset: u64, names: &[&str]) -> Option<&Vft<'_>> {
        let mut here = self.vftables.iter().filter(|v| v.offset == offset);
        let first = here.next()?;
        if here.next().is_none() {
            return Some(first);
        }
        let all = || self.vftables.iter().filter(|v| v.offset == offset);
        all().find(|v| v.target.as_deref().is_some_and(|f| names.contains(&f))).or_else(|| all().find(|v| v.target.is_none()).filter(|_| offset == 0))
    }
}

/// The symbol naming a function: the only one at its address, or the only one of the class.
fn pick<'a>(names: &'a [String], scope: &str) -> Option<&'a str> {
    // Deleting destructors (`??_G`/`??_E` of the same class share an address).
    if !names.is_empty() && names.iter().all(|n| is_deleting_dtor(n)) {
        return names.iter().find(|n| n.starts_with("??_G")).or(names.first()).map(String::as_str);
    }
    let one = |mut it: Box<dyn Iterator<Item = &'a String> + '_>| it.next().filter(|_| it.next().is_none());
    let usable = || names.iter().filter(|n| method_of(n).is_some() || !n.starts_with('?'));
    one(Box::new(usable())).or_else(|| one(Box::new(usable().filter(|n| method_of(n).is_some_and(|(_, rest)| rest.starts_with(scope)))))).map(String::as_str)
}

/// A vftable's functions, ending where it ends: at a slot holding another QueryInterface (an
/// unnamed vftable that follows) or a deleting destructor past slot 3 (a class's own virtual
/// functions follow the interface's). A destructor at slot 3 is the interface's own: some
/// interfaces are C++ abstract classes that declare one first.
pub fn slots<'a>(functions: &'a BTreeMap<u32, Vec<String>>, table: &'a [u32], scope: &str) -> Slots<'a> {
    let names = |f: &u32| functions.get(f).map(Vec::as_slice).unwrap_or(&[]);
    // Only if every name says so: trivial functions get folded with anything.
    let all = |f: &u32, is: &dyn Fn(&str) -> bool| !names(f).is_empty() && names(f).iter().all(|n| is(n));
    let end = (1..table.len())
        .find(|&k| all(&table[k], &|n| method_of(n).is_some_and(|m| m.0 == "QueryInterface")) || k > 3 && all(&table[k], &is_deleting_dtor))
        .unwrap_or(table.len());
    let here = &table[..end];
    // A function in several slots was folded with others: its name fits at most one.
    let mut uses: HashMap<u32, u32> = HashMap::new();
    for a in here {
        *uses.entry(*a).or_default() += 1;
    }
    here.iter().enumerate().map(|(k, a)| if k >= 3 && uses[a] > 1 { None } else { pick(names(a), scope) }).collect()
}

/// What a vftable symbol says it is for, as the catalog spells it.
pub fn target(sym: &str) -> Option<String> {
    match msname::vftable(sym) {
        Some((_, bases)) => bases.last().map(spelling::pretty),
        None => vftable_target(sym).map(|t| if sym.contains("@ABI@@") { t.0 } else { t.0.replace('.', "::") }),
    }
}

/// Interface a vftable is for, as `IFoo` or `Windows.Bar.IFoo`; and the class's decorated scope
/// (`CFoo@@`). Simpler than `msname::vftable`, but copes with classes that one doesn't.
pub fn vftable_target(sym: &str) -> Option<(String, &str)> {
    let s = sym.strip_prefix("??_7")?;
    let i = s.rfind("@@6B")?;
    let class = &s[..i + 2];
    let tail = s[i + 4..].strip_suffix('@')?;
    if tail.is_empty() || tail.contains(['?', '$']) {
        return None;
    }
    // `{for A's B}`: the last scope is the subobject's interface.
    let last = tail.strip_suffix("@@").unwrap_or(tail).rsplit("@@").next()?;
    let mut parts: Vec<&str> = last.split('@').collect();
    parts.reverse();
    if parts.iter().any(|p| p.is_empty() || p.starts_with(|c: char| c.is_ascii_digit())) {
        return None;
    }
    // (Implementations may drop the `ABI` namespace.)
    if parts.first() == Some(&"ABI") {
        parts.remove(0);
    }
    Some((parts.join("."), class))
}

/// `CFoo::Bar` for a decorated function name.
pub fn readable(sym: &str) -> Option<String> {
    if !sym.starts_with('?') {
        return Some(sym.into());
    }
    let Some(n) = name_only(sym) else {
        // Undemangleable (template arguments pointing at variables): `Class<…>::Method`.
        let (m, rest) = method_of(sym)?;
        let class = match rest.strip_prefix("?$") {
            Some(t) => format!("{}<…>", t.split('@').next()?),
            None => rest.split('@').next()?.to_string(),
        };
        return Some(format!("{class}::{m}"));
    };
    // `[thunk]:CFoo::Bar`adjustor{8}'` -> `CFoo::Bar`; deleting destructors keep their
    // `CFoo::`scalar deleting dtor'` spelling.
    let n = n.strip_prefix("[thunk]:").unwrap_or(&n);
    if is_deleting_dtor(sym) {
        return Some(n.trim().to_string());
    }
    Some(n.split('`').next().unwrap_or(n).trim().to_string())
}

// ---- ATL

/// `this` adjustment of a decorated x64 member function: 0 for a plain virtual function
/// (`...@@UEAA...`), N for an adjustor thunk (`...@@W<N>EAA...`).
fn adjustor(sym: &str) -> Option<u64> {
    let b = sym.as_bytes();
    let mut i = sym.len();
    while let Some(at) = sym[..i].rfind("@@") {
        i = at;
        let mut k = at + 2;
        let Some(&c) = b.get(k) else { continue };
        k += 1;
        let value = match c {
            b'Q' | b'U' | b'E' | b'M' | b'A' | b'I' => Some(0),
            b'G' | b'H' | b'O' | b'P' | b'W' | b'X' => match b.get(k) {
                Some(d @ b'0'..=b'9') => {
                    k += 1;
                    Some((d - b'0') as u64 + 1)
                }
                _ => {
                    let mut v = 0u64;
                    let start = k;
                    while let Some(&h @ b'A'..=b'P') = b.get(k) {
                        v = v * 16 + (h - b'A') as u64;
                        k += 1;
                    }
                    (k > start && b.get(k) == Some(&b'@')).then(|| {
                        k += 1;
                        v
                    })
                }
            },
            _ => None,
        };
        // A member function's `this` qualifier follows: `E` (__ptr64) `A`/`B` ...
        if let Some(v) = value.filter(|_| sym[k..].starts_with("EAA") || sym[k..].starts_with("EBA")) {
            return Some(v);
        }
    }
    None
}

/// ATL's object wrappers, in order of preference. (Not CComPolyObject / CComAggObject: they
/// hold the class as a CComContainedObject<T> member, so their own vftables don't follow the
/// class's layout.)
const WRAPPERS: [&str; 8] = [
    "CComObject",
    "CComObjectNoLock",
    "CComObjectCached",
    "CComObjectGlobal",
    "CComObjectStack",
    "CComObjectStackEx",
    "CComContainedObject",
    "CComTearOffObject",
];

struct Atl<'a> {
    file: &'a AtlFile,
    maps: HashMap<&'a str, &'a ComMap>,
    vft: Option<&'a VftFile>,
    /// Decorated scope -> its vftables.
    owned: HashMap<&'a str, Vec<(&'a Vftable, &'a str)>>,
}

impl<'a> Atl<'a> {
    /// A map's entries, chained maps expanded (their offsets rebased).
    fn entries(&self, map: &'a ComMap, depth: u32, via: Option<&'a str>, at: u64, out: &mut Vec<Entry<'a>>) {
        for e in &map.entries {
            let mut x = Entry { iid: e.iid.as_deref(), kind: "func", offset: None, handler: None, via };
            match &e.how {
                How::Simple { offset } => (x.kind, x.offset) = ("simple", Some(at + offset)),
                How::Aggregate { offset } => (x.kind, x.offset) = (if e.iid.is_some() { "aggregate" } else { "blind_aggregate" }, Some(at + offset)),
                How::Chain { class, offset } => {
                    if let Some(m) = class.as_deref().and_then(|c| self.maps.get(c)).filter(|_| depth < 8) {
                        self.entries(m, depth + 1, Some(&m.class), at + offset, out);
                    }
                    continue;
                }
                How::TearOff => x.kind = "tear_off",
                How::CachedTearOff => x.kind = "cached_tear_off",
                How::Break => x.kind = "break",
                How::NoInterface => x.kind = "no_interface",
                How::Func { handler } => x.handler = pick(handler, "").and_then(readable),
            }
            out.push(x);
        }
    }

    /// Where the subobject of `owner`'s vftable sits: its QueryInterface's adjustment. Only the
    /// owner's own QueryInterface counts: an adjustor is relative to the class that overrides
    /// QueryInterface, which is the object only when it is the vftable's owner.
    fn subobject(&self, v: &Vftable, owner: &str) -> Option<u64> {
        let names = self.vft?.functions.get(v.slots.first()?)?;
        let mut offs = names
            .iter()
            .filter(|n| method_of(n).is_some_and(|(m, rest)| m == "QueryInterface" && rest.strip_prefix(owner).is_some_and(|r| r.starts_with(['Q', 'U', 'E', 'M', 'A', 'I', 'G', 'H', 'O', 'P', 'W', 'X']))))
            .filter_map(|n| adjustor(n));
        let first = offs.next()?;
        offs.all(|o| o == first).then_some(first)
    }

    fn class(&self, map: &'a ComMap) -> Option<Class<'a>> {
        let mut entries = Vec::new();
        self.entries(map, 0, None, 0, &mut entries);
        if entries.is_empty() {
            return None;
        }
        // ATL classes are ATL_NO_VTABLE: the COM vftables are their CComObject<T>'s (or another
        // ATL wrapper's). A class may have vftables of its own too (non-COM bases); those come
        // after the wrapper's.
        let scope = map.scope.as_str();
        let wrapper = WRAPPERS.iter().flat_map(|w| [format!("?${w}@V{scope}@ATL@@"), format!("?${w}@U{scope}@ATL@@")]).find(|o| self.owned.contains_key(o.as_str()));
        let mut vftables: Vec<Vft> = Vec::new();
        for owner in wrapper.as_deref().into_iter().chain([scope]) {
            let mut v: Vec<Vft> = self
                .owned
                .get(owner)
                .into_iter()
                .flatten()
                .filter_map(|&(v, sym)| Some(Vft { rva: v.rva, sym, target: target(sym), offset: self.subobject(v, owner)?, slots: slots(&self.vft?.functions, &v.slots, scope) }))
                .collect();
            v.sort_by(|a, b| a.target.cmp(&b.target));
            vftables.extend(v);
        }
        // Adjustors are relative to the first base that declares QueryInterface, which sits at
        // offset 0 only when the class's first polymorphic base is an interface (CAxHostWindow
        // derives from CWindowImpl first). The lowest COM map offset is that base's, unless
        // that base isn't in the map: keep whichever shift lines more map offsets up with
        // vftables.
        let map_offs: BTreeSet<u64> = entries.iter().filter(|e| e.kind == "simple").filter_map(|e| e.offset).collect();
        if let (Some(&m), Some(v)) = (map_offs.first(), vftables.iter().map(|v| v.offset).min()) {
            let hits = |d: u64| vftables.iter().filter(|v| map_offs.contains(&(v.offset + d))).count();
            if m > v && hits(m - v) > hits(0) {
                vftables.iter_mut().for_each(|t| t.offset += m - v);
            }
        }
        let short = map.class.rsplit("::").next().unwrap_or(&map.class);
        let clsid = self.file.objects.get(short).map(String::as_str);
        Some(Class { id: ClassId::Symbol(canonical(scope).into()), name: map.class.clone(), found: Found::ComMap, partial: false, clsid, entries, vftables })
    }
}

// ---- Executed QueryInterfaces

/// Only a base of other classes: its query calls into parts of the object its own vftables
/// don't account for.
fn fragment(c: &QiClass) -> bool {
    c.forwards.iter().any(|f| f == "this" || f.starts_with("this-")) || c.gaps.iter().any(|g| g.contains(" of this-"))
}

/// The scope of the class itself, of framework classes that only make it an object: ATL's
/// `CComObject<CFoo>`, C++/WinRT's `heap_implements<CFoo>` and `produce<CFoo, IBar>`.
pub fn canonical(scope: &str) -> &str {
    let inner = || {
        if let Some(s) = scope.strip_prefix("?$produce@U").filter(|s| !s.starts_with("?$")) {
            return Some(&s[..s.find("@@")? + 2]);
        }
        let s = match scope.strip_prefix("?$heap_implements@") {
            Some(s) => s.strip_suffix("@impl@winrt@@")?,
            None => {
                let s = scope.strip_prefix("?$CCom")?.split_once("Object")?.1.split_once('@')?.1;
                s.strip_suffix("@ATL@@").or_else(|| s.strip_suffix("@@"))?
            }
        };
        s.strip_prefix(['V', 'U']).filter(|s| s.ends_with("@@"))
    };
    inner().unwrap_or(scope)
}

/// C++ name of a decorated scope.
pub fn class_name(scope: &str) -> String {
    name_only(&format!("??_7{scope}6B@"))
        .and_then(|n| n.rsplit_once("::`vftable'").map(|(c, _)| c.trim_start_matches("const ").to_string()))
        .unwrap_or_else(|| {
            let head = scope.split('@').next().unwrap_or(scope);
            head.strip_prefix("?$").map(|t| format!("{t}<…>")).unwrap_or_else(|| head.to_string())
        })
}

/// Scopes of framework templates that classes derive from.
fn framework(scope: &str) -> bool {
    ["?$RuntimeClass@", "?$ActivationFactory@", "?$AgileActivationFactory@", "?$implements@", "?$produce", "?$root_implements@", "?$Implements@"].iter().any(|p| scope.starts_with(p))
}

/// Classes whose QueryInterface others in other DLLs inherit, and where they are. (What they answer
/// is fixed, and their own QueryInterface is the one of the subobject at offset 0.)
const BASES: [(&str, &str); 8] = [
    ("ElementProvider@DirectUI@@", "dui70.dll"),
    ("HWNDElementProvider@DirectUI@@", "dui70.dll"),
    ("XProvider@DirectUI@@", "dui70.dll"),
    ("DuiAccessible@DirectUI@@", "dui70.dll"),
    ("HWNDHostAccessible@DirectUI@@", "dui70.dll"),
    ("CWbemObject@@", "fastprox.dll"),
    ("CMetaData@@", "esscli.dll"),
    ("CClassFactory@@", "msdatl3.dll"),
];

/// Those bases, by the symbol of their QueryInterface.
fn bases(qi: &QiFacts) -> HashMap<String, &QiClass> {
    let named = |f: &QiFile, dll: &str| f.path.rsplit('\\').next() == Some(dll);
    let of = |&(scope, dll): &(&str, &str)| {
        let c = qi.files.iter().filter(|f| named(f, dll)).find_map(|f| f.classes.iter().find(|c| c.scope == scope))?;
        Some((format!("?QueryInterface@{scope}UEAAJAEBU_GUID@@PEAPEAX@Z"), c))
    };
    BASES.iter().filter_map(of).collect()
}

/// Complete objects only, one per class, without the framework bases of classes that answer the
/// same. `mapped`: classes whose COM map was read.
fn queried<'a>(file: &'a QiFile, vft: Option<&'a VftFile>, mapped: &BTreeSet<&str>, bases: &HashMap<String, &'a QiClass>) -> Vec<Class<'a>> {
    let by_rva: HashMap<u32, &Vftable> = vft.into_iter().flat_map(|f| &f.vftables).map(|v| (v.rva, v)).collect();
    let whole = |c: &&QiClass| !fragment(c) && (c.entries.iter().any(|e| e.iid != commie_core::guid::IUNKNOWN && e.mask.is_none()) || c.inherits.iter().any(|i| bases.contains_key(&i.0)));
    // (The rest of what goes into ATL's aggregatable objects isn't the class's.)
    let part = |c: &QiClass| c.scope.ends_with("@ATL@@") && ["?$CComContainedObject@", "?$CComAggObject@", "?$CComPolyObject@"].iter().any(|w| c.scope.starts_with(w));
    let not_mapped = |c: &&QiClass| !mapped.contains(canonical(&c.scope)) && !part(c);
    let mut keep: Vec<&'a QiClass> = file.classes.iter().filter(whole).filter(not_mapped).collect();
    fn answers(c: &QiClass) -> BTreeSet<(&str, Option<i64>)> {
        c.entries.iter().map(|e| (e.iid.as_str(), e.offset)).collect()
    }
    let own: BTreeSet<_> = keep.iter().filter(|c| !framework(&c.scope)).map(|c| answers(c)).collect();
    keep.retain(|c| !framework(&c.scope) || !own.contains(&answers(c)));
    // Objects (`CComObject<T>`) before T, which may be abstract.
    keep.sort_by_key(|c| (canonical(&c.scope) == c.scope, &c.scope));
    let mut done: BTreeSet<&str> = BTreeSet::new();
    let mut out = Vec::new();
    for c in keep {
        let scope = canonical(&c.scope);
        if !done.insert(scope) {
            continue;
        }
        let mut entries: Vec<Entry> = c
            .entries
            .iter()
            .filter(|e| e.mask.is_none())
            .map(|e| {
                // Another object: made by a call (`operator new()`, ...), or held in a field.
                let made = e.other.as_deref().is_some_and(|o| o.contains("()"));
                // (Its own, but where that part of the object sits isn't known.)
                let unplaced = e.other.as_deref().is_some_and(|o| o.starts_with("subobject "));
                let kind = if e.offset.is_some() || unplaced { "simple" } else if made { "tear_off" } else { "aggregate" };
                Entry { iid: Some(&e.iid), kind, offset: e.offset.map(|o| o as u64), handler: None, via: None }
            })
            .collect();
        for (base, at) in c.inherits.iter().filter_map(|(f, at)| Some((bases.get(f)?, at))) {
            for e in base.entries.iter().filter(|e| e.mask.is_none()) {
                if !entries.iter().any(|x| x.iid == Some(&e.iid)) {
                    let offset = e.offset.and_then(|o| u64::try_from(o + at).ok());
                    entries.push(Entry { iid: Some(&e.iid), kind: "simple", offset, handler: None, via: Some(&base.scope) });
                }
            }
        }
        if let Some(o) = c.any {
            entries.push(Entry { iid: None, kind: "simple", offset: Some(o as u64), handler: None, via: None });
        }
        let vftables = c
            .vftables
            .iter()
            .filter_map(|v| {
                let table = *by_rva.get(&v.rva)?;
                let sym = table.symbols.iter().find(|s| s.strip_prefix("??_7") == Some(&v.sym))?;
                Some(Vft { rva: v.rva, sym, target: target(sym), offset: v.offset? as u64, slots: slots(&vft?.functions, &table.slots, &c.scope) })
            })
            .collect();
        let found = if c.styles.len() == 1 && c.styles.contains("QISearch") { Found::QiSearch } else { Found::Code };
        // Nothing suggests the search missed an interface?
        let partial = !c.gaps.is_empty() || c.open > 0 || c.states_cut;
        out.push(Class { id: ClassId::Symbol(scope.into()), name: class_name(scope), found, partial, clsid: None, entries, vftables });
    }
    out
}

/// Vftables for classes whose interfaces sit where none of their own vftables are: those of a
/// wrapper that isn't ATL's (D3D's `CLayeredObject<CDevice>::CContainedObject` holds
/// `CDevice`'s). A wrapper is a class that has the class as a template argument or encloses
/// it; its vftables are placed by its QueryInterface, from wherever its object starts, so they
/// are shifted to where most of them meet the class's interfaces.
fn borrow<'a>(classes: &mut [Class<'a>], qi: &'a QiFile, vft: &'a VftFile) {
    let by_rva: HashMap<u32, &Vftable> = vft.vftables.iter().map(|v| (v.rva, v)).collect();
    for c in classes.iter_mut() {
        let ClassId::Symbol(scope) = &c.id else { continue };
        let have: BTreeSet<u64> = c.vftables.iter().map(|v| v.offset).collect();
        let offs: BTreeSet<i64> = c.entries.iter().filter_map(Entry::own).map(|x| x.1 as i64).collect();
        if offs.iter().all(|o| have.contains(&(*o as u64))) {
            continue;
        }
        let (as_arg, nested) = ([format!("V{scope}"), format!("U{scope}")], format!("@{scope}"));
        let wraps = |s: &str| s != scope && (as_arg.iter().any(|a| s.contains(a.as_str())) || s.ends_with(nested.as_str()));
        // (wrapper, shift) -> how many of its vftables land on an interface.
        let mut hits: BTreeMap<(usize, i64), usize> = BTreeMap::new();
        let wrappers: Vec<&QiClass> = qi.classes.iter().filter(|w| wraps(&w.scope)).collect();
        for (i, w) in wrappers.iter().enumerate() {
            for v in w.vftables.iter().filter_map(|v| v.offset) {
                for o in &offs {
                    *hits.entry((i, o - v)).or_default() += 1;
                }
            }
        }
        let Some(&top) = hits.values().max() else { continue };
        let mut best = hits.iter().filter(|x| *x.1 == top);
        let (&(i, shift), _) = best.next().unwrap();
        let w = wrappers[i];
        let placed: Vec<_> = w.vftables.iter().filter_map(|v| Some((v, v.offset? + shift))).collect();
        // Clearly so: several, most of the wrapper's, and no other way as good. (Vftables
        // 8 bytes apart meet interfaces 8 bytes apart at many shifts.)
        if best.next().is_some() || top < 3 || top * 2 < placed.len() || placed.iter().any(|p| p.1 < 0) {
            continue;
        }
        for (v, o) in placed {
            let Some(table) = by_rva.get(&v.rva) else { continue };
            let Some(sym) = table.symbols.iter().find(|s| s.strip_prefix("??_7") == Some(&v.sym)) else { continue };
            if !have.contains(&(o as u64)) {
                c.vftables.push(Vft { rva: v.rva, sym, target: target(sym), offset: o as u64, slots: slots(&vft.functions, &table.slots, &w.scope) });
            }
        }
        c.vftables.sort_by_key(|v| v.offset);
    }
}

/// Every binary with classes or COM vftables, in path order.
pub fn read<'a>(atl: &'a AtlFacts, qi: &'a QiFacts, vfts: &'a VftableFacts) -> Vec<File<'a>> {
    type Parts<'a> = (Option<&'a AtlFile>, Option<&'a QiFile>, Option<&'a VftFile>);
    let mut files: BTreeMap<(&str, &str), Parts> = BTreeMap::new();
    for f in &atl.files {
        files.entry((&f.path, &f.comp)).or_default().0 = Some(f);
    }
    for f in &qi.files {
        files.entry((&f.path, &f.comp)).or_default().1 = Some(f);
    }
    for f in &vfts.files {
        files.entry((&f.path, &f.comp)).or_default().2 = Some(f);
    }
    let files: Vec<_> = files.into_iter().collect();
    let bases = bases(qi);
    files
        .into_par_iter()
        .with_max_len(1)
        .map(|((path, comp), (atl, qi, vft))| {
            let mut classes = Vec::new();
            let mut mapped = BTreeSet::new();
            if let Some(file) = atl {
                let mut owned: HashMap<&str, Vec<(&Vftable, &str)>> = HashMap::new();
                for v in vft.into_iter().flat_map(|f| &f.vftables) {
                    for s in &v.symbols {
                        if let Some(i) = s.rfind("@@6B") {
                            owned.entry(&s[4..i + 2]).or_default().push((v, s));
                        }
                    }
                }
                let a = Atl { file, maps: file.maps.iter().map(|m| (m.class.as_str(), m)).collect(), vft, owned };
                classes.extend(file.maps.iter().filter_map(|m| a.class(m)));
                mapped.extend(file.maps.iter().map(|m| canonical(&m.scope)));
            }
            if let Some(f) = qi {
                classes.extend(queried(f, vft, &mapped, &bases));
                if let Some(v) = vft {
                    borrow(&mut classes, f, v);
                }
            }
            File { comp, path, classes, vftables: vft }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adjustors() {
        assert_eq!(adjustor("?QueryInterface@?$CComObject@VCMathInputControl@@@ATL@@WCA@EAAJAEBU_GUID@@PEAPEAX@Z"), Some(32));
        assert_eq!(adjustor("?QueryInterface@?$CComObject@VCMathInputControl@@@ATL@@UEAAJAEBU_GUID@@PEAPEAX@Z"), Some(0));
        assert_eq!(adjustor("?QueryInterface@CFoo@@W7EAAJAEBU_GUID@@PEAPEAX@Z"), Some(8));
    }

    #[test]
    fn wrapped() {
        assert_eq!(canonical("?$CComContainedObjectGlobal@VCActivityUnmarshal@@@ATL@@"), "CActivityUnmarshal@@");
        assert_eq!(canonical("?$CComObjectGlobalSafe@VCCManager@@@@"), "CCManager@@");
        assert_eq!(canonical("?$heap_implements@UFoo@implementation@Ns@winrt@@@impl@winrt@@"), "Foo@implementation@Ns@winrt@@");
        assert_eq!(canonical("?$produce@UFoo@implementation@winrt@@UIBar@34@@impl@winrt@@"), "Foo@implementation@winrt@@");
        assert_eq!(canonical("?$RuntimeClass@UIFoo@@@WRL@Microsoft@@"), "?$RuntimeClass@UIFoo@@@WRL@Microsoft@@");
        assert_eq!(canonical("CFoo@Ns@@"), "CFoo@Ns@@");
    }

    /// `CFoo`'s interfaces at 16..40, a wrapper's vftables placed from 0 (as D3D's
    /// `CLayeredObject<CFoo>::CContainedObject`).
    fn borrowed(wrapper: &str, at: &[i64]) -> Vec<(u64, Option<String>)> {
        let names = ["IA", "IB", "IC", "ID"];
        let vft: VftFile = serde_json::from_value(serde_json::json!({
            "comp": "", "path": "", "functions": {},
            "vftables": names.iter().enumerate().map(|(i, n)| serde_json::json!({"rva": 0x100 + 8 * i, "symbols": [format!("??_7{wrapper}6B{n}@@@")], "slots": []})).collect::<Vec<_>>(),
        }))
        .unwrap();
        let qi: QiFile = serde_json::from_value(serde_json::json!({
            "comp": "", "path": "",
            "classes": [{
                "scope": wrapper, "entries": [], "styles": [], "runs": 0, "open": 0, "ran": 0, "total": 0,
                "vftables": names.iter().zip(at).enumerate().map(|(i, (n, o))| serde_json::json!({"sym": format!("{wrapper}6B{n}@@@"), "rva": 0x100 + 8 * i, "offset": o})).collect::<Vec<_>>(),
            }],
        }))
        .unwrap();
        let entries = names.iter().enumerate().map(|(i, n)| Entry { iid: Some(n), kind: "simple", offset: Some(16 + 8 * i as u64), handler: None, via: None }).collect();
        let mut classes = vec![Class { id: ClassId::Symbol("CFoo@@".into()), name: "CFoo".into(), found: Found::ComMap, partial: false, clsid: None, entries, vftables: vec![] }];
        borrow(&mut classes, &qi, &vft);
        classes.remove(0).vftables.into_iter().map(|v| (v.offset, v.target)).collect()
    }

    #[test]
    fn borrows() {
        let v = borrowed("CContainedObject@?$CLayeredObject@VCFoo@@@@", &[0, 8, 16, 24]);
        assert_eq!(v, [(16, Some("IA".into())), (24, Some("IB".into())), (32, Some("IC".into())), (40, Some("ID".into()))]);
        // Not a wrapper of CFoo.
        assert!(borrowed("CContainedObject@?$CLayeredObject@VCFooBar@@@@", &[0, 8, 16, 24]).is_empty());
        // Too few meet the interfaces wherever they go.
        assert!(borrowed("?$CLayeredObject@VCFoo@@@@", &[0, 100, 200, 300]).is_empty());
    }

    #[test]
    fn targets() {
        assert_eq!(vftable_target("??_7CShellItem@@6BIShellItem2@@@"), Some(("IShellItem2".into(), "CShellItem@@")));
        assert_eq!(
            vftable_target("??_7AppInstance@@6BIAppInstanceStatics@Activation@ApplicationModel@Windows@ABI@@@"),
            Some(("Windows.ApplicationModel.Activation.IAppInstanceStatics".into(), "AppInstance@@"))
        );
        assert_eq!(vftable_target("??_7CPendingOperation@@6B@"), None);
    }
}
