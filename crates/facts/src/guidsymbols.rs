//! GUIDs that have a symbol of their own: `IID_IFoo`, `CLSID_Foo`, C++/WinRT's `guid_v<IFoo>`.
use anyhow::Result;
use commie_assets::Binaries;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const FILE: &str = "guid-symbols.json";

#[derive(Serialize, Deserialize, Default)]
pub struct GuidSymbolFacts {
    pub files: Vec<GuidSymbolFile>,
}

#[derive(Serialize, Deserialize)]
pub struct GuidSymbolFile {
    pub comp: String,
    pub path: String,
    /// (decorated name, the GUID at its address)
    pub symbols: Vec<(String, String)>,
}

fn labels_guid(sym: &str) -> bool {
    let plain = sym.strip_prefix('?').unwrap_or(sym);
    sym.starts_with("??$guid_v@") || ["IID_", "DIID_", "CLSID_", "LIBID_"].iter().any(|p| plain.starts_with(p))
}

pub fn run(bins: &Binaries, out: &Path) -> Result<()> {
    let files = bins.scan(|f, img, pubs| {
        let pubs = pubs?;
        let mut symbols: Vec<(String, String)> = pubs
            .by_rva
            .iter()
            // (A function may have such a name too. Constants can be in any section, also code.)
            .filter(|(rva, _)| !pubs.functions.contains(rva))
            .flat_map(|(rva, names)| names.iter().map(move |n| (*rva, n)))
            .filter(|(_, n)| labels_guid(n))
            .filter_map(|(rva, n)| Some((n.clone(), img.guid(img.base + rva as u64)?)))
            .collect();
        symbols.sort();
        (!symbols.is_empty()).then(|| GuidSymbolFile { comp: f.comp.clone(), path: f.path.clone(), symbols })
    });
    eprintln!("{} files; {} GUID symbols", files.len(), files.iter().map(|f| f.symbols.len()).sum::<usize>());
    commie_core::save(out, &GuidSymbolFacts { files })
}
