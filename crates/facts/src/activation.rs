//! What class factories create, by getting them and running their `CreateInstance`
//! (`commie_emu::activate`). DLLs have a `DllGetClassObject`; servers (EXEs, and the DLLs of
//! services) call `CoRegisterClassObject` (`commie_emu::server`).
//!
//! `DllGetClassObject` itself says which CLSIDs it knows. Those that Windows registers for the
//! DLL are tried too, because some tables are only there at run time.
use anyhow::{Context, Result, ensure};
use commie_assets::Binaries;
use commie_assets::image::Image;
use commie_assets::symbols::Publics;
use commie_assets::windows::{CompFile, current_manifests};
use commie_core::guid;
use commie_emu::activate::{Activation, Made, Source};
use commie_emu::{Emu, Outcome, Report};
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
    /// Symbols of the vftables and of the functions in them, by RVA.
    pub symbols: BTreeMap<u32, Vec<String>>,
    /// The functions in the objects' vftables, by RVA. (As far as there are any: without symbols
    /// nothing says where a vftable ends.)
    pub vftables: BTreeMap<u32, Vec<u32>>,
    /// Why the search for CLSIDs may have missed some.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub gaps: BTreeSet<String>,
}

#[derive(Serialize, Deserialize)]
pub struct Activated {
    pub clsid: String,
    /// A server registers the factory (`CoRegisterClassObject`), rather than `DllGetClassObject`
    /// giving it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub server: bool,
    /// RVA of the factory's vftable. A server may register an object that isn't a factory; then
    /// that is what clients get, and the only object.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factory: Option<u32>,
    /// What `CreateInstance` gave, in the order it was seen. Several if it depends on something
    /// the image doesn't determine; the first is the likeliest.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objects: Vec<Object>,
    /// What the first object answers to QueryInterface.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub query: Option<Query>,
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

/// What an object answers, right after it was created.
#[derive(Serialize, Deserialize, Default)]
pub struct Query {
    pub entries: Vec<Entry>,
    /// It answers any IID with the subobject there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub any: Option<i64>,
    /// Whom unrecognized IIDs go to.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub forwards: BTreeSet<String>,
    /// How IIDs are compared.
    pub styles: BTreeSet<String>,
    /// Why the search may have missed something.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub gaps: BTreeSet<String>,
    /// Branches on something undetermined that were only seen going one way, and whether there
    /// were more states than were tried.
    pub open: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub states_cut: bool,
    /// Symbols of the functions that made the object, the outermost first: constructors, with the
    /// offset of what they construct, and those called `CFoo_CreateInstance`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub makers: Vec<(Option<i64>, Vec<String>)>,
}

#[derive(Serialize, Deserialize)]
pub struct Entry {
    pub iid: String,
    /// Offset in the object, as in `Object`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<i64>,
    /// The other object returned; `held ...` if it was there before the query.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub other: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub conditional: bool,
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

fn query(r: Report) -> Query {
    let mut q = Query { any: r.any, forwards: r.forwards, styles: r.styles.iter().map(|s| s.to_string()).collect(), gaps: r.gaps, open: r.open, states_cut: r.states_cut, ..Default::default() };
    // (Code that looks at a part of the IID only isn't after one interface.)
    for h in r.hits.into_iter().filter(|h| h.mask == 0xffff) {
        let (offset, other) = match h.outcome {
            Outcome::Offset(o) => (Some(o), None),
            Outcome::Other(w) => (None, Some(w)),
        };
        q.entries.push(Entry { iid: guid::format(&h.iid), offset, other, conditional: h.conditional });
    }
    q
}

fn fact(emu: &Emu, a: Activation) -> Activated {
    let img = emu.img;
    let rva = |v: u64| (v - img.base) as u32;
    let mut out = Activated { clsid: guid::format(&a.clsid), server: false, factory: a.factory.map(rva), objects: vec![], query: None, others: vec![], failures: vec![], runs: a.runs };
    for m in a.made {
        match m {
            Made::Object { vftables, at } => out.objects.push(Object { vftables: vftables.into_iter().map(|(o, v)| (o, rva(v))).collect(), at }),
            Made::Other(s) => out.others.push(s),
            Made::Nothing(s) => out.failures.push(s),
        }
    }
    if let (Some(i), Some(o)) = (a.instance, out.objects.first_mut()) {
        let mut q = query(emu.answers(&i));
        q.makers = i.makers.iter().map(|&(at, f)| (at, emu.names(f).to_vec())).collect();
        // Vftables without a symbol are known by the interfaces there.
        for at in q.entries.iter().filter_map(|e| e.offset) {
            if let Some(v) = i.field(at).filter(|&v| img.inside(v) && !o.vftables.iter().any(|x| x.0 == at)) {
                o.vftables.push((at, rva(v)));
            }
        }
        o.vftables.sort();
        out.query = Some(q);
    }
    out
}

fn read(f: &CompFile, img: &Image, pubs: Option<&Publics>, registered: &HashMap<String, BTreeSet<[u8; 16]>>) -> Option<ActivationFile> {
    let entry = img.export("DllGetClassObject");
    let name = f.path.rsplit('\\').next().unwrap_or(&f.path);
    let also: Vec<[u8; 16]> = registered.get(name).into_iter().flatten().copied().collect();
    let none = Publics::default();
    let pubs = pubs.unwrap_or(&none);
    let emu = Emu::new(img, pubs);
    let t = std::time::Instant::now();
    if entry.is_none() && !emu.registers() {
        return None;
    }
    let loaded = emu.load();
    let a = entry.map(|f| emu.activations(f, &loaded, &also)).unwrap_or_default();
    let mut classes: Vec<Activated> = a.classes.into_iter().map(|c| fact(&emu, c)).collect();
    if emu.registers() {
        for (clsid, r) in emu.registrations(&loaded) {
            let c = Activated { server: true, ..fact(&emu, emu.activate(Source::Server(&r), clsid)) };
            match classes.iter_mut().find(|x| x.clsid == c.clsid) {
                Some(x) if x.objects.is_empty() => *x = c,
                Some(_) => {}
                None => classes.push(c),
            }
        }
    }
    if t.elapsed().as_secs() > 5 {
        eprintln!("  {}: {} classes, {:.0?}", f.path, classes.len(), t.elapsed());
    }
    let tables: BTreeSet<u32> = classes.iter().flat_map(|c| &c.objects).flat_map(|o| &o.vftables).map(|v| v.1).collect();
    let starts: BTreeSet<u32> = pubs.by_rva.keys().copied().chain(tables.iter().copied()).collect();
    let vftables: BTreeMap<u32, Vec<u32>> = tables.iter().map(|&v| (v, img.functions(v, starts.range(v + 1..).next().copied().unwrap_or(u32::MAX)))).collect();
    let named = classes.iter().filter_map(|c| c.factory).chain(tables.iter().copied()).chain(vftables.values().flatten().copied());
    let symbols = named.map(|v| (v, pubs.names(v).to_vec())).filter(|s| !s.1.is_empty()).collect();
    Some(ActivationFile { comp: f.comp.clone(), path: f.path.clone(), classes, any: a.any.is_some(), symbols, vftables, gaps: a.gaps })
}

/// Print what the factories create, and with `trace` how that goes for one CLSID.
pub fn show(bins: &Binaries, corpus: &Path, trace: Option<&str>) -> Result<()> {
    if let Some(g) = trace {
        let clsid = guid::bytes(g).with_context(|| format!("{g} is not a GUID"))?;
        bins.scan(|_, img, pubs| {
            let none = Publics::default();
            let mut emu = Emu::new(img, pubs.unwrap_or(&none));
            let loaded = emu.load();
            emu.trace = true;
            if let Some(f) = img.export("DllGetClassObject") {
                emu.activate(Source::Dll(f, &loaded), clsid);
            }
            if let Some(r) = emu.registers().then(|| emu.registrations(&loaded)).and_then(|mut r| r.remove(&clsid)) {
                emu.activate(Source::Server(&r), clsid);
            }
            Some(())
        });
    }
    let registered = registered(corpus)?;
    let files = bins.scan(|f, img, pubs| read(f, img, pubs, &registered));
    ensure!(!files.is_empty(), "none of these has class factories");
    println!("{}", serde_json::to_string_pretty(&files)?);
    Ok(())
}

pub fn run(bins: &Binaries, corpus: &Path, out: &Path) -> Result<()> {
    let registered = registered(corpus)?;
    let files = bins.scan(|f, img, pubs| read(f, img, pubs, &registered));
    let cs = || files.iter().flat_map(|f| &f.classes);
    eprintln!("{} files, {} CLSIDs with a factory, {} with an object, {} IIDs answered", files.len(), cs().filter(|c| c.factory.is_some()).count(), cs().filter(|c| !c.objects.is_empty()).count(), cs().flat_map(|c| &c.query).map(|q| q.entries.len()).sum::<usize>());
    eprintln!("servers register {}, {} with an object", cs().filter(|c| c.server).count(), cs().filter(|c| c.server && !c.objects.is_empty()).count());
    commie_core::save(out, &ActivationFacts { files })
}
