//! Public symbols of Microsoft's PDBs, from the public symbol server.
//!
//! A PDB is fetched once by its CodeView key (name, GUID, age), reduced to its
//! public symbols (RVA, function flag, decorated name) and deleted; the cache
//! keeps `<dir>/<pdb name>/<GUID><age>/publics.gz` (or `missing`).
use anyhow::{Context, Result};
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use pdb::FallibleIterator;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

const SERVER: &str = "https://msdl.microsoft.com/download/symbols";

/// CodeView record of a binary: the symbol server's key.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PdbRef {
    pub name: String,
    pub guid: String,
    pub age: u32,
}

#[derive(Default)]
pub struct Publics {
    /// RVA -> decorated names (several when identical code was folded).
    pub by_rva: HashMap<u32, Vec<String>>,
    pub functions: std::collections::HashSet<u32>,
}

impl Publics {
    pub fn names(&self, rva: u32) -> &[String] {
        self.by_rva.get(&rva).map(Vec::as_slice).unwrap_or(&[])
    }
}

fn key(r: &PdbRef) -> String {
    format!("{}{:X}", r.guid.replace('-', "").to_ascii_uppercase(), r.age)
}

fn dir(cache: &Path, r: &PdbRef) -> PathBuf {
    cache.join(r.name.to_ascii_lowercase()).join(key(r))
}

/// Extract (rva, is_function, name) from a PDB file.
fn read_publics(pdb_path: &Path) -> Result<Vec<(u32, bool, String)>> {
    let mut pdb = pdb::PDB::open(fs::File::open(pdb_path)?)?;
    let map = pdb.address_map()?;
    let syms = pdb.global_symbols()?;
    let mut out = Vec::new();
    let mut it = syms.iter();
    while let Some(s) = it.next()? {
        if let Ok(pdb::SymbolData::Public(p)) = s.parse() {
            if let Some(rva) = p.offset.to_rva(&map) {
                out.push((rva.0, p.function, p.name.to_string().into_owned()));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn fetch(cache: &Path, r: &PdbRef) -> Result<bool> {
    let d = dir(cache, r);
    if d.join("publics.gz").exists() {
        return Ok(true);
    }
    if d.join("missing").exists() {
        return Ok(false);
    }
    fs::create_dir_all(&d)?;
    let url = format!("{SERVER}/{}/{}/{}", r.name, key(r), r.name);
    let tmp = d.join("download.pdb");
    let resp = ureq::get(&url).header("User-Agent", "Microsoft-Symbol-Server/10.0.0.0").call();
    match resp {
        Ok(resp) => {
            let mut f = fs::File::create(&tmp)?;
            std::io::copy(&mut resp.into_body().into_reader(), &mut f).with_context(|| url.clone())?;
        }
        Err(ureq::Error::StatusCode(404)) => {
            fs::write(d.join("missing"), "")?;
            return Ok(false);
        }
        Err(e) => return Err(e).with_context(|| url.clone()),
    }
    let pubs = read_publics(&tmp).with_context(|| url.clone());
    fs::remove_file(&tmp)?;
    let pubs = pubs?;
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    for (rva, func, name) in &pubs {
        writeln!(gz, "{rva:x}\t{}\t{name}", if *func { "f" } else { "d" })?;
    }
    fs::write(d.join("publics.gz.tmp"), gz.finish()?)?;
    fs::rename(d.join("publics.gz.tmp"), d.join("publics.gz"))?;
    Ok(true)
}

/// Make sure the publics of every PDB are cached (downloading what is missing).
pub fn ensure(cache: &Path, refs: &[PdbRef], offline: bool) -> Result<()> {
    let todo: Vec<&PdbRef> = refs.iter().filter(|r| !dir(cache, r).join("publics.gz").exists() && !dir(cache, r).join("missing").exists()).collect();
    if todo.is_empty() {
        return Ok(());
    }
    if offline {
        eprintln!("{} PDBs not cached (offline)", todo.len());
        return Ok(());
    }
    eprintln!("fetching {} PDBs from the symbol server", todo.len());
    let done = AtomicUsize::new(0);
    let pool = rayon::ThreadPoolBuilder::new().num_threads(8).build()?;
    let errors: Vec<String> = pool.install(|| {
        todo.par_iter()
            .filter_map(|r| {
                let res = fetch(cache, r);
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 50 == 0 {
                    eprintln!("  {n}/{}", todo.len());
                }
                res.err().map(|e| format!("{}: {e:#}", r.name))
            })
            .collect()
    });
    for e in errors.iter().take(20) {
        eprintln!("  {e}");
    }
    if !errors.is_empty() {
        eprintln!("{} PDB fetches failed (rerun to retry)", errors.len());
    }
    Ok(())
}

/// Cached publics, if the PDB was found.
pub fn load(cache: &Path, r: &PdbRef) -> Result<Option<Publics>> {
    let p = dir(cache, r).join("publics.gz");
    if !p.exists() {
        return Ok(None);
    }
    let mut out = Publics::default();
    for line in BufReader::new(GzDecoder::new(fs::File::open(&p)?)).lines() {
        let line = line?;
        let mut it = line.splitn(3, '\t');
        let (Some(rva), Some(kind), Some(name)) = (it.next(), it.next(), it.next()) else { continue };
        let rva = u32::from_str_radix(rva, 16)?;
        if kind == "f" {
            out.functions.insert(rva);
        }
        out.by_rva.entry(rva).or_default().push(name.to_string());
    }
    Ok(Some(out))
}

/// Cache the publics of every x64 binary's PDB.
pub fn fetch_all(corpus: &Path, cache: &Path) -> Result<()> {
    let files = crate::windows::x64_binaries(corpus)?;
    let mut refs: Vec<PdbRef> = files.par_iter().filter_map(|f| crate::image::pdb_ref(&fs::read(&f.file).ok()?)).collect();
    refs.sort();
    refs.dedup();
    eprintln!("{} x64 binaries, {} PDBs", files.len(), refs.len());
    ensure(cache, &refs, false)?;
    let missing = refs.iter().filter(|r| dir(cache, r).join("missing").exists()).count();
    eprintln!("{} PDBs cached, {missing} not on the server", refs.len() - missing);
    Ok(())
}
