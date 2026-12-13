//! An extracted Windows build, by component.
use super::paths::{canon, expand};
use anyhow::{Context, Result};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

pub fn attr<'a>(n: roxmltree::Node<'a, '_>, a: &str) -> &'a str {
    n.attribute(a).unwrap_or("")
}

/// (name, arch, language, token), lowercased: identity without version.
pub type Ident = (String, String, String, String);

pub fn ident(n: roxmltree::Node) -> Ident {
    let lang = attr(n, "language").to_ascii_lowercase();
    (
        attr(n, "name").to_ascii_lowercase(),
        attr(n, "processorArchitecture").to_ascii_lowercase(),
        if lang == "neutral" || lang == "*" { String::new() } else { lang },
        attr(n, "publicKeyToken").to_ascii_lowercase(),
    )
}

pub fn ver(v: &str) -> Vec<u32> {
    v.split('.').map(|x| x.parse().unwrap_or(0)).collect()
}

pub fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, tag: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.has_tag_name(tag))
}

/// One component manifest, reduced to what we need.
pub struct Manifest {
    pub id: String,
    pub ident: Ident,
    pub name: String,
    pub version: String,
    pub arch: String,
    pub lang: String,
    /// `install` dependencies (deployment components list their members so).
    pub deps: Vec<Ident>,
    /// (destinationPath, name) of each installed file.
    pub file_names: Vec<(String, String)>,
    /// (key path, values (name, type, value))
    pub keys: Vec<(String, Vec<(String, String, String)>)>,
}

impl Manifest {
    /// Which registry and file system view the component installs into.
    pub fn bits(&self) -> u8 {
        if matches!(self.arch.as_str(), "wow64" | "x86") { 32 } else { 64 }
    }

    /// Where one of its files lands, in `canon` form. A name with a directory in it says where the
    /// component keeps the file; `dest` is the whole directory it is installed to.
    pub fn installed(&self, dest: &str, name: &str) -> String {
        let name = name.rsplit('\\').next().unwrap_or(name);
        canon(&expand(&format!("{}\\{name}", dest.trim_end_matches('\\')), self.bits()), self.bits())
    }
}

fn read_manifest(path: &Path, keep: &impl Fn(&str) -> bool) -> Result<Option<Manifest>> {
    let text = fs::read_to_string(path)?;
    let text = text.trim_start_matches('\u{feff}');
    let doc = roxmltree::Document::parse_with_options(text, roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() })
        .with_context(|| path.display().to_string())?;
    let root = doc.root_element();
    let Some(ai) = child(root, "assemblyIdentity") else { return Ok(None) };
    let id = path.file_stem().unwrap().to_string_lossy().into_owned();
    let mut m = Manifest {
        id,
        ident: ident(ai),
        name: attr(ai, "name").into(),
        version: attr(ai, "version").into(),
        arch: attr(ai, "processorArchitecture").to_ascii_lowercase(),
        lang: ident(ai).2,
        deps: Vec::new(),
        file_names: Vec::new(),
        keys: Vec::new(),
    };
    for n in root.children().filter(|n| n.is_element()) {
        match n.tag_name().name() {
            "dependency" => {
                for d in n.children().filter(|d| d.has_tag_name("dependentAssembly")) {
                    if attr(d, "dependencyType") == "install" {
                        if let Some(a) = child(d, "assemblyIdentity") {
                            m.deps.push(ident(a));
                        }
                    }
                }
            }
            "file" => {
                let dir = attr(n, "destinationPath");
                if !dir.is_empty() {
                    m.file_names.push((dir.to_string(), attr(n, "name").to_string()));
                }
            }
            "registryKeys" => {
                for k in n.children().filter(|k| k.has_tag_name("registryKey")).filter(|k| keep(&attr(*k, "keyName").to_ascii_lowercase())) {
                    let vals = k
                        .children()
                        .filter(|v| v.has_tag_name("registryValue"))
                        .map(|v| (attr(v, "name").to_string(), attr(v, "valueType").to_string(), attr(v, "value").to_string()))
                        .collect();
                    m.keys.push((attr(k, "keyName").to_string(), vals));
                }
            }
            _ => {}
        }
    }
    Ok(Some(m))
}

/// Newest version of every component (name, arch, language, token), with the registry keys
/// whose (lowercase) path `keep` accepts.
pub fn current_manifests(corpus: &Path, keep: impl Fn(&str) -> bool + Sync) -> Result<Vec<Manifest>> {
    let mdir = corpus.join("manifests");
    let paths: Vec<_> = fs::read_dir(&mdir)?.map(|e| e.map(|e| e.path())).collect::<Result<_, _>>()?;
    let mut manifests: Vec<Manifest> = paths.par_iter().map(|p| read_manifest(p, &keep)).collect::<Result<Vec<_>>>()?.into_iter().flatten().collect();
    eprintln!("{} manifests", manifests.len());
    manifests.sort_by(|a, b| a.ident.cmp(&b.ident).then_with(|| ver(&b.version).cmp(&ver(&a.version))).then_with(|| a.id.cmp(&b.id)));
    manifests.dedup_by(|b, a| a.ident == b.ident);
    eprintln!("{} current components", manifests.len());
    Ok(manifests)
}

/// A file of a current component: where it lands on a system (`canon` form)
/// and where the corpus keeps it.
pub struct CompFile {
    pub comp: String,
    pub arch: String,
    pub path: String,
    pub file: PathBuf,
}

/// Every file of every current component, in component order.
pub fn current_files(corpus: &Path) -> Result<Vec<CompFile>> {
    let mut out = Vec::new();
    for m in current_manifests(corpus, |_| false)? {
        for (dest, name) in &m.file_names {
            out.push(CompFile {
                comp: m.id.clone(),
                arch: m.arch.clone(),
                path: m.installed(dest, name),
                file: corpus.join("components").join(&m.id).join(name.replace('\\', "/")),
            });
        }
    }
    Ok(out)
}

const EXTS: [&str; 9] = ["dll", "exe", "ocx", "cpl", "ax", "scr", "drv", "sys", "tsp"];

/// Every x64 PE file of the current components.
pub fn x64_binaries(corpus: &Path) -> Result<Vec<CompFile>> {
    Ok(current_files(corpus)?.into_iter().filter(|f| f.arch == "amd64" && f.path.rsplit('.').next().is_some_and(|e| EXTS.contains(&e))).collect())
}
