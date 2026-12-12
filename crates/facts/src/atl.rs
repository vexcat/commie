//! ATL's COM maps and object map, from PDB publics and the data they name.
//!
//! `BEGIN_COM_MAP` makes a static `_ATL_INTMAP_ENTRY` array that
//! `AtlInternalQueryInterface` walks; PDBs name it
//! `?_entries@?1??_GetEntries@CFoo@@SAPEBU_ATL_INTMAP_ENTRY@ATL@@XZ@4QBU34@B`.
//! Each entry is { const IID* piid; DWORD_PTR dw; _ATL_CREATORARGFUNC* pFunc },
//! ending in an all-zero entry. `pFunc == 1` is a plain entry (`dw` = offset of
//! the interface in the object); otherwise the function says what `dw` means.
//! `OBJECT_ENTRY_AUTO` adds `__objMap_CFoo`, whose first field points at the CLSID.
use anyhow::Result;
use commie_assets::Binaries;
use commie_assets::image::Image;
use commie_assets::symbols::Publics;
use commie_core::symbol::{method_of, name_only};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const FILE: &str = "atl.json";

#[derive(Serialize, Deserialize, Default)]
pub struct AtlFacts {
    pub files: Vec<AtlFile>,
}

#[derive(Serialize, Deserialize)]
pub struct AtlFile {
    pub comp: String,
    pub path: String,
    pub maps: Vec<ComMap>,
    /// Unqualified class name -> CLSID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub objects: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize)]
pub struct ComMap {
    /// C++ name (`ATL::CComClassFactory`).
    pub class: String,
    /// The class as symbols scope it (`CComClassFactory@ATL@@`).
    pub scope: String,
    pub entries: Vec<Entry>,
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    /// `None` for blind aggregation and chains.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iid: Option<String>,
    #[serde(flatten)]
    pub how: How,
}

/// What an entry does with a query for its IID.
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum How {
    /// Answers with the subobject at this offset.
    Simple { offset: u64 },
    /// `_Delegate`: asks the object a field points at.
    Aggregate { offset: u64 },
    /// `_Chain`: goes on with a base class's map; the base sits at `offset`.
    Chain { class: Option<String>, offset: u64 },
    /// `_Creator` / `_Cache`.
    TearOff,
    CachedTearOff,
    Break,
    NoInterface,
    /// `COM_INTERFACE_ENTRY_FUNC`: the handler's symbols.
    Func { handler: Vec<String> },
}

/// `?_GetEntries@CFoo@@SAPEBU_ATL_INTMAP_ENTRY@ATL@@XZ`: the class whose map it returns.
fn get_entries_class(sym: &str) -> Option<String> {
    if !sym.starts_with("?_GetEntries@") {
        return None;
    }
    name_only(sym)?.strip_suffix("::_GetEntries").map(String::from)
}

/// `?_entries@?1??_GetEntries@CFoo@@...@4QBU34@B` -> (`CFoo`, its scope `CFoo@@`).
fn map_class(sym: &str) -> Option<(String, String)> {
    let inner = sym.strip_prefix("?_entries@?1?")?;
    let inner = &inner[..inner.rfind("@4Q")?];
    let class = get_entries_class(inner)?;
    let scope = inner.strip_prefix("?_GetEntries@")?;
    let scope = &scope[..scope.find("@@SA")? + 2];
    Some((class, scope.to_string()))
}

/// The map at `va`; `None` if what is there isn't one (a symbol whose address doesn't fit
/// the image).
fn read_map(img: &Image, mut va: u64) -> Option<Vec<Entry>> {
    let data = |v: u64| img.inside(v) && img.sec(v).is_some_and(|s| !s.exec);
    let code = |v: u64| img.inside(v) && img.sec(v).is_some_and(|s| s.exec);
    if !data(va) {
        return None;
    }
    let mut out = Vec::new();
    for _ in 0..512 {
        let (Some(piid), Some(dw), Some(func)) = (img.u64(va), img.u64(va + 8), img.u64(va + 16)) else { break };
        if piid == 0 && dw == 0 && func == 0 {
            break;
        }
        if !(piid == 0 || data(piid)) || !(func == 1 || code(func)) {
            return None;
        }
        va += 24;
        let iid = (piid != 0).then(|| img.guid(piid)).flatten();
        let name = (func != 1).then(|| img.syms(func).iter().find_map(|n| method_of(n).map(|m| m.0))).flatten();
        let how = match (func, name) {
            (1, _) => How::Simple { offset: dw },
            (_, Some("_Delegate")) => How::Aggregate { offset: dw },
            // dw -> _ATL_CHAINDATA { DWORD_PTR dwOffset; pFunc: the base's _GetEntries }
            (_, Some("_Chain")) => How::Chain {
                class: img.u64(dw + 8).and_then(|f| img.syms(f).iter().find_map(|n| get_entries_class(n))),
                offset: img.u64(dw).unwrap_or(0),
            },
            (_, Some("_Creator")) => How::TearOff,
            (_, Some("_Cache")) => How::CachedTearOff,
            (_, Some("_Break")) => How::Break,
            (_, Some("_NoInterface")) => How::NoInterface,
            _ => How::Func { handler: img.syms(func).to_vec() },
        };
        out.push(Entry { iid, how });
    }
    Some(out)
}

fn read_file(img: &Image, pubs: &Publics) -> (Vec<ComMap>, BTreeMap<String, String>) {
    let mut maps: BTreeMap<String, ComMap> = BTreeMap::new();
    let mut objects = BTreeMap::new();
    for (&rva, names) in &pubs.by_rva {
        for n in names {
            let va = img.base + rva as u64;
            if let Some((class, scope)) = map_class(n) {
                if let Some(entries) = read_map(img, va).filter(|e| !e.is_empty()) {
                    maps.insert(class.clone(), ComMap { class, scope, entries });
                }
            } else if let Some(rest) = n.strip_prefix("?__objMap_") {
                if let Some(g) = img.ptr(va).and_then(|p| img.guid(p)) {
                    objects.insert(rest.split('@').next().unwrap_or("").to_string(), g);
                }
            }
        }
    }
    (maps.into_values().collect(), objects)
}

pub fn run(bins: &Binaries, out: &Path) -> Result<()> {
    let files = bins.scan(|f, img, pubs| {
        let (maps, objects) = read_file(img, pubs?);
        (!maps.is_empty() || !objects.is_empty()).then(|| AtlFile { comp: f.comp.clone(), path: f.path.clone(), maps, objects })
    });
    eprintln!(
        "{} files with ATL classes; {} COM maps with {} entries, {} CLSIDs",
        files.len(),
        files.iter().map(|f| f.maps.len()).sum::<usize>(),
        files.iter().flat_map(|f| &f.maps).map(|m| m.entries.len()).sum::<usize>(),
        files.iter().map(|f| f.objects.len()).sum::<usize>()
    );
    commie_core::save(out, &AtlFacts { files })
}
