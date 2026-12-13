//! Whether an extracted build is what its components' manifests say: every file there, with its hash.
use super::corpus::{child, current_manifests};
use super::extract::keep_file;
use anyhow::{Context, Result, bail};
use base64::Engine;
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

pub(super) enum Hash {
    Sha256(Vec<u8>),
    /// Old Visual C++ runtimes'.
    Sha1(Vec<u8>),
}

impl Hash {
    pub fn is_of(&self, data: &[u8]) -> bool {
        match self {
            Hash::Sha256(h) => Sha256::digest(data).as_slice() == h,
            Hash::Sha1(h) => sha1::Sha1::digest(data).as_slice() == h,
        }
    }
}

/// A component's files (as `payload_name` has them) and the hash its manifest gives each.
pub(super) type Hashes = HashMap<String, Option<Hash>>;

pub(super) fn hashes(corpus: &Path, id: &str) -> Result<Hashes> {
    let path = corpus.join("manifests").join(format!("{id}.manifest"));
    let text = fs::read_to_string(&path).with_context(|| path.display().to_string())?;
    let doc = roxmltree::Document::parse_with_options(text.trim_start_matches('\u{feff}'), roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() })
        .with_context(|| path.display().to_string())?;
    let mut out = HashMap::new();
    for f in doc.root_element().children().filter(|n| n.has_tag_name("file")) {
        let Some(name) = f.attribute("name") else { continue };
        let hash = child(f, "hash").and_then(|h| {
            let inside = |tag: &str| h.descendants().find(|n| n.tag_name().name() == tag);
            let value = base64::engine::general_purpose::STANDARD.decode(inside("DigestValue")?.text()?.trim()).ok()?;
            match inside("DigestMethod")?.attribute("Algorithm")?.rsplit('#').next()? {
                "sha256" => Some(Hash::Sha256(value)),
                "sha1" => Some(Hash::Sha1(value)),
                _ => None,
            }
        });
        out.insert(name.to_ascii_lowercase(), hash);
    }
    Ok(out)
}

/// Every file below a component's directory.
pub(super) fn payload(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_dir() {
            out.extend(payload(&p)?);
        } else {
            out.push(p);
        }
    }
    Ok(out)
}

/// A file's name in the manifest, lowercased.
pub(super) fn payload_name(dir: &Path, file: &Path) -> String {
    file.strip_prefix(dir).unwrap_or(file).to_string_lossy().replace('/', "\\").to_ascii_lowercase()
}

/// Fails if a file isn't what its manifest says, or a current component has only some of its files.
/// Components without any are only counted: images keep manifests of what updates removed.
/// `all`: files of every type were extracted.
pub fn check(corpus: &Path, all: bool) -> Result<()> {
    let current: HashSet<String> = current_manifests(corpus, |_| false)?.into_iter().map(|m| m.id).collect();
    let ids: Vec<String> = fs::read_dir(corpus.join("manifests"))?
        .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
        .collect::<Result<Vec<_>>>()?
        .iter()
        .filter_map(|n| n.strip_suffix(".manifest").map(String::from))
        .collect();
    // Per component: files that are right, what is wrong, and what is missing.
    let found: Vec<(&String, usize, Vec<String>, Vec<String>)> = ids
        .par_iter()
        .map(|id| {
            let expected = hashes(corpus, id)?;
            let dir = corpus.join("components").join(id);
            let (mut right, mut wrong, mut have) = (0, Vec::new(), HashSet::new());
            for p in if dir.exists() { payload(&dir)? } else { vec![] } {
                let name = payload_name(&dir, &p);
                match expected.get(&name) {
                    None => wrong.push(format!("{name}: not in the manifest")),
                    Some(None) => wrong.push(format!("{name}: no hash in the manifest")),
                    Some(Some(h)) if !h.is_of(&fs::read(&p)?) => wrong.push(format!("{name}: not what the manifest's hash says")),
                    Some(_) => right += 1,
                }
                have.insert(name);
            }
            let mut missing: Vec<String> = expected.into_keys().filter(|n| keep_file(n, all) && !have.contains(n)).collect();
            missing.sort();
            Ok((id, right, wrong, missing))
        })
        .collect::<Result<_>>()?;

    let right: usize = found.iter().map(|f| f.1).sum();
    let mut bad = 0;
    let mut absent: BTreeMap<&str, usize> = BTreeMap::new();
    for (id, _, wrong, missing) in &found {
        let partial = corpus.join("components").join(id).exists();
        let missing = missing.iter().filter(|_| current.contains(*id));
        if !partial {
            absent.extend(Some((id.as_str(), missing.count())).filter(|x| x.1 > 0));
            continue;
        }
        for w in wrong.iter().cloned().chain(missing.map(|n| format!("{n}: missing"))) {
            eprintln!("  {id}\\{w}");
            bad += 1;
        }
    }
    eprintln!("{right} files match their manifests, {bad} don't or are missing");
    eprintln!("{} current components have none of their {} files", absent.len(), absent.values().sum::<usize>());
    if bad > 0 {
        bail!("{} isn't what its manifests say", corpus.display());
    }
    Ok(())
}
