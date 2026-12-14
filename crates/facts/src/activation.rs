//! What the class factories of DLLs create, by running `DllGetClassObject` and then the
//! factory's `CreateInstance` (`commie_emu::activate`).
//!
//! `DllGetClassObject` itself says which CLSIDs it knows. Those that Windows registers for the
//! DLL are tried too, because some tables are only there at run time.
use anyhow::{Context, Result, ensure};
use commie_assets::Binaries;
use commie_assets::image::Image;
use commie_assets::symbols::Publics;
use commie_assets::windows::{CompFile, current_manifests};
use commie_core::guid;
use commie_emu::Emu;
use commie_emu::activate::{Activation, Made};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

pub const FILE: &str = "activation.json";

#[derive(Serialize, Deserialize, Default)]
pub struct ActivationFacts {
    pub files: Vec<ActivationFile>,
}

#[derive(Serialize, Deserialize)]
pub struct ActivationFile {
    pub comp: String,
    pub path: String,
    pub classes: Vec<Activated>,
    /// It has a factory for any CLSID. (Of those not registered, only the ones it treats
    /// differently are listed.)
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub any: bool,
    /// Symbols of the vftables, by RVA.
    pub symbols: BTreeMap<u32, Vec<String>>,
    /// Why the search for CLSIDs may have missed some.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub gaps: BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Activated {
    pub clsid: String,
    /// RVA of the factory's vftable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factory: Option<u32>,
    /// What `CreateInstance` gave, in the order it was seen. Several if it depends on something
    /// the image doesn't determine; the first is the likeliest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<Object>,
    /// Objects that come from elsewhere: `CFoo_CreateInstance()`, another DLL's function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub others: Vec<String>,
    /// How it failed, where it did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failures: Vec<String>,
    pub runs: usize,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct Object {
    /// Offset in the object, and RVA.
    pub vftables: Vec<(i64, u32)>,
    /// Offset of the IUnknown returned.
    pub at: i64,
}

/// File name (lowercase) -> CLSIDs that are registered for it.
fn registered(corpus: &Path) -> Result<HashMap<String, BTreeSet<[u8; 16]>>> {
    let mut out: HashMap<String, BTreeSet<[u8; 16]>> = HashMap::new();
    for m in current_manifests(corpus, |k| k.contains(r"\clsid\{") && k.trim_end_matches('\\').ends_with(r"\inprocserver32"))? {
        for (path, values) in &m.keys {
            let clsid = path.trim_end_matches('\\').rsplit('\\').nth(1).and_then(guid::bytes);
            let server = values.iter().find(|v| v.0.is_empty()).map(|v| v.2.trim_matches(['"', ' ']).to_ascii_lowercase());
            if let (Some(g), Some(s)) = (clsid, server) {
                out.entry(s.rsplit(['\\', '/']).next().unwrap_or("").to_string()).or_default().insert(g);
            }
        }
    }
    // It stands in for .NET classes, whose code isn't x64.
    out.remove("mscoree.dll");
    Ok(out)
}

fn fact(img: &Image, a: Activation) -> Activated {
    let rva = |v: u64| (v - img.base) as u32;
    let mut out = Activated { clsid: guid::format(&a.clsid), factory: a.factory.map(rva), objects: vec![], others: vec![], failures: vec![], runs: a.runs };
    for m in a.made {
        match m {
            Made::Object { vftables, at } => out.objects.push(Object { vftables: vftables.into_iter().map(|(o, v)| (o, rva(v))).collect(), at }),
            Made::Other(s) => out.others.push(s),
            Made::Nothing(s) => out.failures.push(s),
        }
    }
    out
}

fn read(f: &CompFile, img: &Image, pubs: &Publics, registered: &HashMap<String, BTreeSet<[u8; 16]>>) -> Option<ActivationFile> {
    let entry = img.export("DllGetClassObject")?;
    let name = f.path.rsplit('\\').next().unwrap_or(&f.path);
    let also: Vec<[u8; 16]> = registered.get(name).into_iter().flatten().copied().collect();
    let emu = Emu::new(img, pubs);
    let a = emu.activations(entry, &emu.load(), &also);
    let classes: Vec<Activated> = a.classes.into_iter().map(|c| fact(img, c)).collect();
    let vftables = classes.iter().flat_map(|c| c.factory.into_iter().chain(c.objects.iter().flat_map(|o| &o.vftables).map(|v| v.1)));
    let symbols = vftables.map(|v| (v, pubs.names(v).to_vec())).filter(|s| !s.1.is_empty()).collect();
    Some(ActivationFile { comp: f.comp.clone(), path: f.path.clone(), classes, any: a.any.is_some(), symbols, gaps: a.gaps })
}

/// Print what the factories create, and with `trace` how that goes for one CLSID.
pub fn show(bins: &Binaries, corpus: &Path, trace: Option<&str>) -> Result<()> {
    if let Some(g) = trace {
        let clsid = guid::bytes(g).with_context(|| format!("{g} is not a GUID"))?;
        bins.scan(|_, img, pubs| {
            let mut emu = Emu::new(img, pubs?);
            let loaded = emu.load();
            emu.trace = true;
            emu.activate(img.export("DllGetClassObject")?, &loaded, clsid);
            Some(())
        });
    }
    let registered = registered(corpus)?;
    let files = bins.scan(|f, img, pubs| read(f, img, pubs?, &registered));
    ensure!(!files.is_empty(), "none of these has symbols and a DllGetClassObject");
    println!("{}", serde_json::to_string_pretty(&files)?);
    Ok(())
}

pub fn run(bins: &Binaries, corpus: &Path, out: &Path) -> Result<()> {
    let registered = registered(corpus)?;
    let files = bins.scan(|f, img, pubs| read(f, img, pubs?, &registered));
    let cs = || files.iter().flat_map(|f| &f.classes);
    eprintln!("{} DLLs, {} CLSIDs with a factory, {} with an object", files.len(), cs().filter(|c| c.factory.is_some()).count(), cs().filter(|c| !c.objects.is_empty()).count());
    commie_core::save(out, &ActivationFacts { files })
}
