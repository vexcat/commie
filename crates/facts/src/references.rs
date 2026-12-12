//! GUIDs that template functions' code refers to.
//!
//! The function's decorated name says what it was made for (`ComPtr<IBar>::As<IFoo>`,
//! `MakeAndInitialize<CFoo, IFoo>`), its code which constants it uses. Only functions with
//! one symbol are read (folded ones use the constant for only one of their names), and only
//! values that could be a GUID are listed: whether one is, the code doesn't say.
use anyhow::Result;
use commie_assets::Binaries;
use commie_assets::image::Image;
use commie_assets::symbols::Publics;
use iced_x86::{Decoder, DecoderOptions, OpKind};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

pub const FILE: &str = "references.json";

#[derive(Serialize, Deserialize, Default)]
pub struct ReferenceFacts {
    pub files: Vec<ReferenceFile>,
}

#[derive(Serialize, Deserialize)]
pub struct ReferenceFile {
    pub comp: String,
    pub path: String,
    pub functions: Vec<Function>,
}

#[derive(Serialize, Deserialize)]
pub struct Function {
    pub symbol: String,
    pub guids: Vec<Reference>,
}

#[derive(Serialize, Deserialize)]
pub struct Reference {
    pub guid: String,
    /// Possible GUIDs starting 4, 8 or 12 bytes earlier: when one of them is a GUID, the code
    /// may be comparing the later part of that one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub within: Vec<String>,
}

/// Not zeros, text, or a table of small numbers. (Most GUIDs also have a version and a
/// variant, but far from all.)
fn possible(b: &[u8]) -> bool {
    let well_known = b[8] == 0xc0 && b[9..15] == [0; 6] && b[15] == 0x46;
    let mut s = b.to_vec();
    s.sort();
    s.dedup();
    let text = b.iter().filter(|c| c.is_ascii_graphic() || **c == b' ').count();
    let made = matches!(b[7] >> 4, 1..=5) && matches!(b[8] >> 4, 8..=11);
    let zeros = b.iter().filter(|c| **c == 0).count();
    well_known || text < 14 && (made && zeros < 8 || s.len() >= 12 && zeros < 3)
}

/// What the code in `[va, end)` refers to in read-only data.
fn references(img: &Image, va: u64, end: u64) -> Option<Vec<Reference>> {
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
    let at = |a: u64| img.bytes(a, 16).filter(|b| possible(b)).and_then(|_| img.guid(a));
    Some(
        refs.iter()
            // A GUID compared in parts: not another one from its middle.
            .filter(|&&a| ![4, 8, 12].iter().any(|d| refs.contains(&(a - d))))
            .filter_map(|&a| Some(Reference { guid: at(a)?, within: [4, 8, 12].iter().filter_map(|d| at(a - d)).collect() }))
            .collect(),
    )
}

fn read_file(img: &Image, pubs: &Publics) -> Vec<Function> {
    let starts: BTreeSet<u32> = pubs.by_rva.keys().copied().collect();
    let mut out = Vec::new();
    for &rva in &starts {
        let [symbol] = pubs.names(rva) else { continue };
        if !pubs.functions.contains(&rva) || !symbol.contains("?$") {
            continue;
        }
        let end = starts.range(rva + 1..).next().copied().unwrap_or(rva + 4096);
        let guids = references(img, img.base + rva as u64, img.base + end as u64).unwrap_or_default();
        if !guids.is_empty() {
            out.push(Function { symbol: symbol.clone(), guids });
        }
    }
    out
}

pub fn run(bins: &Binaries, out: &Path) -> Result<()> {
    let files = bins.scan(|f, img, pubs| {
        let functions = read_file(img, pubs?);
        (!functions.is_empty()).then(|| ReferenceFile { comp: f.comp.clone(), path: f.path.clone(), functions })
    });
    eprintln!("{} files; {} template functions that refer to possible GUIDs", files.len(), files.iter().map(|f| f.functions.len()).sum::<usize>());
    commie_core::save(out, &ReferenceFacts { files })
}

#[cfg(test)]
mod tests {
    use super::possible;

    #[test]
    fn guid_like() {
        assert!(possible(&[0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46]));
        assert!(possible(&[0xe0, 0xe2, 0x86, 0xaf, 0x2d, 0xb1, 0x6a, 0x4c, 0x9c, 0x5a, 0xd7, 0xaa, 0x65, 0x10, 0x1e, 0x90]));
        assert!(!possible(b"Windows.Foundati"));
        assert!(!possible(&[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0]));
    }
}
