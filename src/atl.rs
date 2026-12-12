//! ATL classes: COM maps, object map CLSIDs and vftables, from PDB publics.
//!
//! `BEGIN_COM_MAP` makes a static `_ATL_INTMAP_ENTRY` array that
//! `AtlInternalQueryInterface` walks; PDBs name it
//! `?_entries@?1??_GetEntries@CFoo@@SAPEBU_ATL_INTMAP_ENTRY@ATL@@XZ@4QBU34@B`.
//! Each entry is { const IID* piid; DWORD_PTR dw; _ATL_CREATORARGFUNC* pFunc },
//! ending in an all-zero entry. `pFunc == 1` is a plain entry (`dw` = offset of
//! the interface in the object); otherwise the function says what `dw` means
//! (`_Delegate`: aggregate, `_Chain`: a base class's map, `_Creator`/`_Cache`:
//! tear-offs, `_Break`, `_NoInterface`, or a `COM_INTERFACE_ENTRY_FUNC` handler).
//! `OBJECT_ENTRY_AUTO` adds `__objMap_CFoo`, whose first field points at the CLSID.
//! The class's vftables (`??_7CFoo@@6BIFoo@@@`) give the functions implementing
//! each interface's methods.
use crate::proxy::{Image, Ordinals, pdb_ref, x64_binaries};
use crate::symbols::{self, Publics};
use crate::vftables::method_of;
use anyhow::Result;
use msvc_demangler::DemangleFlags;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

#[derive(Serialize, Deserialize, Default)]
pub struct ImplDoc {
    pub files: Vec<ImplFile>,
}

#[derive(Serialize, Deserialize)]
pub struct ImplFile {
    pub comp: String,
    pub path: String,
    pub classes: Vec<AtlClass>,
    /// `win-qi`: the symbols its vftables' `raw_ix` index.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub syms: Vec<String>,
}

impl ImplFile {
    /// Intern the vftables' symbols (a file's classes share most of them).
    pub fn pack(&mut self) {
        let mut ix: HashMap<String, u32> = HashMap::new();
        for v in self.classes.iter_mut().flat_map(|c| &mut c.vftables) {
            v.raw_ix = std::mem::take(&mut v.raw)
                .into_iter()
                .map(|s| match s {
                    None => 0,
                    Some(s) => *ix.entry(s).or_insert_with_key(|s| {
                        self.syms.push(s.clone());
                        self.syms.len() as u32
                    }),
                })
                .collect();
            v.slots.clear();
        }
    }

    pub fn unpack(&mut self) {
        for v in self.classes.iter_mut().flat_map(|c| &mut c.vftables) {
            v.raw = v.raw_ix.iter().map(|&i| (i > 0).then(|| self.syms[i as usize - 1].clone())).collect();
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct AtlClass {
    /// C++ name (`ATL::CComClassFactory`).
    pub name: String,
    /// How its interfaces are known, when not from a COM map: `QISearch`, `code`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub how: Option<String>,
    /// The search of its QueryInterface may have missed interfaces.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub partial: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clsid: Option<String>,
    pub entries: Vec<Entry>,
    /// Vftables: interface they are for (`None`: the class's primary vftable) and
    /// the function in each slot (`CFoo::Bar`; `None` where folded or unnamed).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vftables: Vec<Vft>,
}

impl AtlClass {
    /// Whether the COM map fits the vftables: every interface of known length (`len_of`)
    /// pairs with a vftable at least that long (a safety net for offsets we got wrong).
    pub fn trusted(&self, len_of: impl Fn(&str) -> Option<usize>) -> bool {
        self.entries.iter().filter(|e| e.kind == "simple").all(|e| {
            match (e.iid.as_deref().and_then(&len_of), e.offset.and_then(|o| self.vftable_at(o, &[]))) {
                (Some(l), Some(v)) => v.raw.len() >= l,
                _ => true,
            }
        })
    }

    /// The vftable of the subobject at `offset`: the only one there, else the one named for
    /// an interface found there (`names`), else the primary vftable at offset 0.
    pub fn vftable_at(&self, offset: u64, names: &[&str]) -> Option<&Vft> {
        let here: Vec<&Vft> = self.vftables.iter().filter(|v| v.offset == Some(offset)).collect();
        match here.as_slice() {
            [one] => Some(*one),
            [] => None,
            many => many
                .iter()
                .find(|v| v.for_.as_deref().is_some_and(|f| names.contains(&f)))
                .or_else(|| (offset == 0).then(|| many.iter().find(|v| v.for_.is_none())).flatten())
                .copied(),
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    /// `None` for blind aggregation and chain entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iid: Option<String>,
    /// The IID's own symbol (`IID_IFoo` -> `IFoo`), when the binary has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iid_name: Option<String>,
    /// `simple` (offset into the object), `aggregate`, `blind_aggregate`, `tear_off`,
    /// `cached_tear_off`, `break`, `no_interface`, `func` (`handler`), `unknown`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    /// `COM_INTERFACE_ENTRY_FUNC` handler / tear-off class.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    /// Class whose chained map (`COM_INTERFACE_ENTRY_CHAIN`) supplied this entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Vft {
    #[serde(rename = "for", default, skip_serializing_if = "Option::is_none")]
    pub for_: Option<String>,
    /// Offset of the subobject in the object: the adjustor of slot 0's QueryInterface
    /// thunk (`adjustor{32}`), 0 for a plain QueryInterface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<Option<String>>,
    /// The slots' decorated symbols (C++ signatures; method names for `win-proxy`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw: Vec<Option<String>>,
    /// `raw` as indices into `ImplFile::syms`, plus 1 (0: unknown).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub raw_ix: Vec<u32>,
    /// Code pointers from the vftable's start, ignoring where it ends (an upper bound).
    #[serde(default)]
    pub bound: u32,
    /// The vftable's RVA (one vftable votes once per interface).
    #[serde(skip)]
    pub rva: u32,
}

pub(crate) fn name_only(sym: &str) -> Option<String> {
    msvc_demangler::demangle(sym, DemangleFlags::NAME_ONLY).ok()
}

/// What a vftable symbol says it is for: `{for `IFoo'}` (C++ spelling `Ns::IFoo`, dotted
/// for WinRT ABI types), or a template base spelled as demangled.
pub(crate) fn vftable_for(sym: &str) -> Option<String> {
    crate::vftables::vftable_target(sym)
        .map(|t| if sym.contains("@ABI@@") { t.0 } else { t.0.replace('.', "::") })
        .or_else(|| name_only(sym)?.split_once("{for `").map(|(_, r)| r.trim_end_matches("'}").to_string()))
}

/// `?_GetEntries@CFoo@@SAPEBU_ATL_INTMAP_ENTRY@ATL@@XZ`: the class whose map it returns.
fn get_entries_class(sym: &str) -> Option<String> {
    if !sym.starts_with("?_GetEntries@") {
        return None;
    }
    name_only(sym)?.strip_suffix("::_GetEntries").map(String::from)
}

/// `?_entries@?1??_GetEntries@CFoo@@...@4QBU34@B` -> (`CFoo`, its mangled scope `CFoo@@`).
fn map_class(sym: &str) -> Option<(String, String)> {
    let inner = sym.strip_prefix("?_entries@?1?")?;
    let inner = &inner[..inner.rfind("@4Q")?];
    let class = get_entries_class(inner)?;
    let scope = inner.strip_prefix("?_GetEntries@")?;
    let scope = &scope[..scope.find("@@SA")? + 2];
    Some((class, scope.to_string()))
}

/// Demangled function name for a vftable slot / handler (`CFoo::Bar`).
/// The symbol naming a function: the only one at its address, or the only one of the class.
fn pick_sym<'a>(names: &'a [String], class_scope: Option<&str>) -> Option<&'a String> {
    // Deleting destructors (`??_G`/`??_E` of the same class share an address).
    if !names.is_empty() && names.iter().all(|n| n.starts_with("??_G") || n.starts_with("??_E")) {
        return names.iter().find(|n| n.starts_with("??_G")).or(names.first());
    }
    let ms: Vec<&String> = names.iter().filter(|n| method_of(n).is_some() || !n.starts_with('?')).collect();
    match ms.as_slice() {
        [one] => Some(*one),
        [] => None,
        many => {
            let scope = class_scope?;
            let own: Vec<&&String> = many.iter().filter(|n| method_of(n).is_some_and(|(_, rest)| rest.starts_with(scope))).collect();
            match own.as_slice() {
                [one] => Some(**one),
                _ => None,
            }
        }
    }
}

/// Decorated scopes of the classes with a COM map.
pub(crate) fn mapped_scopes(pubs: &Publics) -> std::collections::BTreeSet<String> {
    pubs.by_rva.values().flatten().filter_map(|n| map_class(n)).map(|m| m.1).collect()
}

fn func_name(names: &[String], class_scope: Option<&str>) -> Option<String> {
    readable(pick_sym(names, class_scope)?)
}

/// `CFoo::Bar` for a decorated function name.
fn readable(pick: &String) -> Option<String> {
    if !pick.starts_with('?') {
        return Some(pick.clone());
    }
    let Some(n) = name_only(pick) else {
        // Undemangleable (template arguments pointing at variables): `Class<…>::Method`.
        let (m, rest) = method_of(pick)?;
        let class = match rest.strip_prefix("?$") {
            Some(t) => format!("{}<…>", t.split('@').next()?),
            None => rest.split('@').next()?.to_string(),
        };
        return Some(format!("{class}::{m}"));
    };
    // `[thunk]:CFoo::Bar`adjustor{8}'` -> `CFoo::Bar`; deleting destructors keep their
    // `CFoo::`scalar deleting dtor'` spelling.
    let n = n.strip_prefix("[thunk]:").unwrap_or(&n);
    if pick.starts_with("??_G") || pick.starts_with("??_E") {
        return Some(n.trim().to_string());
    }
    Some(n.split('`').next().unwrap_or(n).trim().to_string())
}

/// `this` adjustment of a decorated x64 member function: 0 for a plain virtual
/// function (`...@@UEAA...`), N for an adjustor thunk (`...@@W<N>EAA...`).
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

/// Where the subobject a vftable at `rva` belongs to sits: from slot 0's QueryInterface.
/// Only the owner's own QueryInterface counts: an adjustor is relative to the class that
/// overrides QueryInterface, which is the object only when it is the vftable's owner.
fn subobject_offset(img: &Image, pubs: &Publics, rva: u32, owner: &str) -> Option<u64> {
    let f = img.u64(img.base + rva as u64)?.checked_sub(img.base)?;
    let mut offs = pubs
        .names(u32::try_from(f).ok()?)
        .iter()
        .filter(|n| method_of(n).is_some_and(|(m, rest)| m == "QueryInterface" && rest.starts_with(owner) && rest[owner.len()..].starts_with(['Q', 'U', 'E', 'M', 'A', 'I', 'G', 'H', 'O', 'P', 'W', 'X'])))
        .filter_map(|n| adjustor(n));
    let first = offs.next()?;
    offs.all(|o| o == first).then_some(first)
}

/// Decorated names of the functions a vftable at `rva` holds, and how many code pointers
/// follow its start at all (an upper bound on its length).
///
/// The vftable ends at the next public symbol, the first slot that isn't a code pointer, a
/// slot holding another QueryInterface (an unnamed vftable that follows), or a virtual
/// destructor (`??_G`/`??_E`) past slot 3: a class's own virtual functions follow the
/// interface's. A destructor at slot 3 is the interface's own (C++ abstract classes
/// used as interfaces declare one first).
pub(crate) fn read_vftable(img: &Image, pubs: &Publics, rva: u32, scope: &str, starts: &std::collections::BTreeSet<u32>) -> (Vec<Option<String>>, u32) {
    let end = starts.range(rva + 1..).next().copied().unwrap_or(u32::MAX);
    let code_at = |k: u32| -> Option<u32> {
        let f = img.u64(img.base + (rva + 8 * k) as u64)?;
        (img.inside(f) && img.sec(f).is_some_and(|s| s.exec)).then(|| (f - img.base) as u32)
    };
    let bound = (0..4096u32).take_while(|&k| code_at(k).is_some()).count() as u32;
    let mut addrs = Vec::new();
    for k in 0..bound {
        if rva + 8 * k >= end {
            break;
        }
        let a = code_at(k).unwrap();
        let names = pubs.names(a);
        // Only if every name says so: trivial functions get folded with anything.
        let qi = !names.is_empty() && names.iter().all(|n| method_of(n).is_some_and(|m| m.0 == "QueryInterface"));
        let dtor = !names.is_empty() && names.iter().all(|n| n.starts_with("??_G") || n.starts_with("??_E"));
        if (k > 0 && qi) || (k > 3 && dtor) {
            break;
        }
        addrs.push(a);
    }
    // A function in several slots was folded with others: its name fits at most one.
    let mut uses: HashMap<u32, u32> = HashMap::new();
    for a in &addrs {
        *uses.entry(*a).or_default() += 1;
    }
    let slots = addrs.iter().enumerate().map(|(k, a)| if k >= 3 && uses[a] > 1 { None } else { pick_sym(pubs.names(*a), Some(scope)).cloned() }).collect();
    (slots, bound)
}

/// ATL's object wrappers, in order of preference.
/// (Not CComPolyObject / CComAggObject: they hold the class as a CComContainedObject<T>
/// member, so their own vftables don't follow the class's layout.)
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

struct Ctx<'i, 'a> {
    img: &'i Image<'a>,
    pubs: &'i Publics,
    /// Class -> (RVA of its map, mangled scope).
    maps: BTreeMap<String, (u32, String)>,
}

impl Ctx<'_, '_> {
    fn sym_at(&self, va: u64) -> &[String] {
        va.checked_sub(self.img.base).filter(|&r| r < u32::MAX as u64).map(|r| self.pubs.names(r as u32)).unwrap_or(&[])
    }

    /// The entries of `class`'s map, chained maps expanded (their offsets rebased).
    fn entries(&self, class: &str, depth: u32, via: Option<&str>, base_off: u64, out: &mut Vec<Entry>) {
        let img = self.img;
        let Some((rva, _)) = self.maps.get(class) else { return };
        let mut va = img.base + *rva as u64;
        let data = |v: u64| img.inside(v) && img.sec(v).is_some_and(|s| !s.exec);
        let code = |v: u64| img.inside(v) && img.sec(v).is_some_and(|s| s.exec);
        if !data(va) {
            return;
        }
        for _ in 0..512 {
            let (Some(piid), Some(dw), Some(func)) = (img.u64(va), img.u64(va + 8), img.u64(va + 16)) else { break };
            if piid == 0 && dw == 0 && func == 0 {
                break;
            }
            // Not a map after all (a symbol whose address doesn't fit the image).
            if !(piid == 0 || data(piid)) || !(func == 1 || code(func)) {
                out.clear();
                return;
            }
            va += 24;
            let iid = (piid != 0).then(|| img.guid(piid)).flatten();
            let fname = (func != 1).then(|| self.sym_at(func).iter().find_map(|n| method_of(n).map(|m| m.0.to_string()))).flatten();
            let iid_name = (piid != 0)
                .then(|| {
                    self.sym_at(piid).iter().find_map(|n| {
                        let n = n.strip_prefix('?').map(|m| m.split('@').next().unwrap_or(m)).unwrap_or(n);
                        n.strip_prefix("IID_").filter(|x| !x.is_empty()).map(String::from)
                    })
                })
                .flatten();
            let mut e = Entry { iid, iid_name, kind: "unknown".into(), offset: None, handler: None, via: via.map(String::from) };
            match (func, fname.as_deref()) {
                (1, _) => {
                    e.kind = "simple".into();
                    e.offset = Some(base_off + dw);
                }
                (_, Some("_Delegate")) => {
                    e.kind = if e.iid.is_some() { "aggregate" } else { "blind_aggregate" }.into();
                    e.offset = Some(base_off + dw);
                }
                (_, Some("_Chain")) => {
                    // dw -> _ATL_CHAINDATA { DWORD_PTR dwOffset; pFunc: the base's _GetEntries }
                    let off = img.u64(dw).unwrap_or(0);
                    let base = img.u64(dw + 8).and_then(|f| self.sym_at(f).iter().find_map(|n| get_entries_class(n)));
                    if let Some(b) = base.filter(|_| depth < 8) {
                        self.entries(&b, depth + 1, Some(&b), base_off + off, out);
                    }
                    continue;
                }
                (_, Some("_Creator")) => e.kind = "tear_off".into(),
                (_, Some("_Cache")) => e.kind = "cached_tear_off".into(),
                (_, Some("_Break")) => e.kind = "break".into(),
                (_, Some("_NoInterface")) => e.kind = "no_interface".into(),
                (_, _) => {
                    e.kind = "func".into();
                    e.handler = func_name(self.sym_at(func), None);
                }
            }
            out.push(e);
        }
    }
}

pub(crate) fn read_file(img: &Image, pubs: &Publics) -> Vec<AtlClass> {
    // Every public symbol address, to bound vftables.
    let starts: std::collections::BTreeSet<u32> = pubs.by_rva.keys().copied().collect();
    let mut maps: BTreeMap<String, (u32, String)> = BTreeMap::new();
    let mut objmap: HashMap<String, String> = HashMap::new();
    let mut vfts: HashMap<String, Vec<(Option<String>, u32)>> = HashMap::new();
    for (&rva, names) in &pubs.by_rva {
        for n in names {
            if let Some((class, scope)) = map_class(n) {
                maps.insert(class, (rva, scope));
            } else if let Some(rest) = n.strip_prefix("?__objMap_") {
                let class = rest.split('@').next().unwrap_or("").to_string();
                if let Some(g) = img.ptr(img.base + rva as u64).and_then(|p| img.guid(p)) {
                    objmap.insert(class, g);
                }
            } else if let Some(s) = n.strip_prefix("??_7") {
                if let Some(i) = s.rfind("@@6B") {
                    let owner = Some(s[..i + 2].to_string());
                    let target = vftable_for(n);
                    if let Some(owner) = owner {
                        vfts.entry(owner).or_default().push((target, rva));
                    }
                }
            }
        }
    }
    let ctx = Ctx { img, pubs, maps };
    let mut out = Vec::new();
    for (class, (_, scope)) in &ctx.maps {
        let mut entries = Vec::new();
        ctx.entries(class, 0, None, 0, &mut entries);
        if entries.is_empty() {
            continue;
        }
        let short = class.rsplit("::").next().unwrap_or(class);
        // ATL classes are ATL_NO_VTABLE: the COM vftables are their CComObject<T>'s (or another
        // ATL wrapper's). A class may have vftables of its own too (non-COM bases); those
        // come after the wrapper's.
        // Keyed by decorated scope: `CFoo@@`, `?$CComObject@VCFoo@@@ATL@@`.
        let wrapper = WRAPPERS
            .iter()
            .flat_map(|w| [format!("?${w}@V{scope}@ATL@@"), format!("?${w}@U{scope}@ATL@@")])
            .find(|o| vfts.contains_key(o));
        let mut vftables: Vec<Vft> = Vec::new();
        for owner in wrapper.iter().chain(std::iter::once(scope)) {
            let mut v: Vec<Vft> = vfts
                .get(owner)
                .into_iter()
                .flatten()
                .map(|(t, rva)| {
                    let (raw, bound) = read_vftable(img, pubs, *rva, scope, &starts);
                    Vft { for_: t.clone(), offset: subobject_offset(img, pubs, *rva, owner), slots: raw.iter().map(|s| s.as_ref().and_then(readable)).collect(), raw, raw_ix: vec![], bound, rva: *rva }
                })
                .collect();
            v.sort_by(|a, b| a.for_.cmp(&b.for_));
            vftables.extend(v);
        }
        // Adjustors are relative to the first base that declares QueryInterface, which sits
        // at offset 0 only when the class's first polymorphic base is an interface
        // (CAxHostWindow derives from CWindowImpl first). The lowest COM map offset is that
        // base's, unless that base isn't in the map: keep whichever shift lines more map
        // offsets up with vftables.
        let map_offs: std::collections::BTreeSet<u64> = entries.iter().filter(|e| e.kind == "simple").filter_map(|e| e.offset).collect();
        let vft_offs: Vec<u64> = vftables.iter().filter_map(|v| v.offset).collect();
        if let (Some(&m), Some(&v)) = (map_offs.first(), vft_offs.iter().min()) {
            let hits = |d: u64| vft_offs.iter().filter(|&&o| map_offs.contains(&(o + d))).count();
            if m > v && hits(m - v) > hits(0) {
                for t in &mut vftables {
                    if let Some(o) = &mut t.offset {
                        *o += m - v;
                    }
                }
            }
        }
        out.push(AtlClass { name: class.clone(), how: None, partial: false, clsid: objmap.get(short).cloned(), entries, vftables });
    }
    out
}

pub fn run(corpus: &Path, out: &Path, symbols_dir: &Path) -> Result<()> {
    let files = x64_binaries(corpus)?;
    let ords = Ordinals::none();
    let mut doc = ImplDoc {
        files: files
            .par_iter()
            .filter_map(|f| {
                let data = fs::read(&f.file).ok()?;
                let pdb = pdb_ref(&data)?;
                let pubs = symbols::load(symbols_dir, &pdb).ok()??;
                let img = Image::parse(&data, &ords, None)?;
                let classes = read_file(&img, &pubs);
                (!classes.is_empty()).then(|| ImplFile { comp: f.comp.clone(), path: f.path.clone(), classes, syms: vec![] })
            })
            .collect(),
    };
    doc.files.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.comp.cmp(&b.comp)));
    let classes = || doc.files.iter().flat_map(|f| &f.classes);
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    for e in classes().flat_map(|c| &c.entries) {
        *kinds.entry(e.kind.as_str()).or_default() += 1;
    }
    eprintln!(
        "{} files with ATL COM maps; {} classes ({} with a CLSID), entries {:?}",
        doc.files.len(),
        classes().count(),
        classes().filter(|c| c.clsid.is_some()).count(),
        kinds
    );
    fs::create_dir_all(out.parent().unwrap())?;
    fs::write(out, serde_json::to_vec(&doc)?)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::adjustor;

    #[test]
    fn adjustors() {
        assert_eq!(adjustor("?QueryInterface@?$CComObject@VCMathInputControl@@@ATL@@WCA@EAAJAEBU_GUID@@PEAPEAX@Z"), Some(32));
        assert_eq!(adjustor("?QueryInterface@?$CComObject@VCMathInputControl@@@ATL@@UEAAJAEBU_GUID@@PEAPEAX@Z"), Some(0));
        assert_eq!(adjustor("?QueryInterface@CFoo@@W7EAAJAEBU_GUID@@PEAPEAX@Z"), Some(8));
    }
}
