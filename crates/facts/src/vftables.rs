//! Vftables of COM objects: the functions in them, and what their symbols are.
//!
//! A vftable is one that PDB publics name (`??_7CFoo@@6BIFoo@@@` = `CFoo::vftable{for IFoo}`)
//! and whose first slot holds a QueryInterface (of any name: `NonDelegatingQueryInterface`). Its slots are read up to the
//! next public symbol or the first value that doesn't point at code, so a vftable whose
//! successor has no symbol reads too long. Identical functions are folded by the linker: an
//! address has every symbol that ended up there, and perhaps none that fits the class.
use anyhow::Result;
use commie_assets::Binaries;
use commie_assets::image::Image;
use commie_assets::symbols::Publics;
use commie_core::symbol::method_of;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const FILE: &str = "vftables.json";

#[derive(Serialize, Deserialize, Default)]
pub struct VftableFacts {
    pub files: Vec<VftFile>,
}

#[derive(Serialize, Deserialize)]
pub struct VftFile {
    pub comp: String,
    pub path: String,
    /// Address -> decorated names, of every function in a vftable that has any.
    pub functions: BTreeMap<u32, Vec<String>>,
    pub vftables: Vec<Vftable>,
}

#[derive(Serialize, Deserialize)]
pub struct Vftable {
    pub rva: u32,
    /// Decorated names (several: identical vftables folded).
    pub symbols: Vec<String>,
    /// Functions' addresses.
    pub slots: Vec<u32>,
}

fn read_file(img: &Image, pubs: &Publics) -> (BTreeMap<u32, Vec<String>>, Vec<Vftable>) {
    let starts: BTreeSet<u32> = pubs.by_rva.keys().copied().collect();
    let code_at = |rva: u32| -> Option<u32> {
        let f = img.u64(img.base + rva as u64)?;
        (img.inside(f) && img.sec(f).is_some_and(|s| s.exec)).then(|| (f - img.base) as u32)
    };
    let mut functions = BTreeMap::new();
    let mut vftables = Vec::new();
    for &rva in &starts {
        let symbols: Vec<String> = pubs.names(rva).iter().filter(|n| n.starts_with("??_7")).cloned().collect();
        if symbols.is_empty() || !code_at(rva).is_some_and(|f| pubs.names(f).iter().any(|n| method_of(n).is_some_and(|m| m.0.contains("QueryInterface")))) {
            continue;
        }
        let end = starts.range(rva + 1..).next().copied().unwrap_or(u32::MAX);
        let slots: Vec<u32> = (0..4096).map(|k| rva + 8 * k).take_while(|a| *a < end).map_while(code_at).collect();
        for f in &slots {
            if !pubs.names(*f).is_empty() {
                functions.entry(*f).or_insert_with(|| pubs.names(*f).to_vec());
            }
        }
        vftables.push(Vftable { rva, symbols, slots });
    }
    (functions, vftables)
}

pub fn run(bins: &Binaries, out: &Path) -> Result<()> {
    let files = bins.scan(|f, img, pubs| {
        let (functions, vftables) = read_file(img, pubs?);
        (!vftables.is_empty()).then(|| VftFile { comp: f.comp.clone(), path: f.path.clone(), functions, vftables })
    });
    eprintln!(
        "{} files; {} vftables with a QueryInterface, {} named functions",
        files.len(),
        files.iter().map(|f| f.vftables.len()).sum::<usize>(),
        files.iter().map(|f| f.functions.len()).sum::<usize>()
    );
    commie_core::save(out, &VftableFacts { files })
}
