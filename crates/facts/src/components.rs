//! The components of a Windows build: what each one ships, and which editions, Features on
//! Demand and optional features carry it.
//!
//! Features are found by walking package -> update -> package/component -> deployment
//! dependencies from the packages nothing else contains.
use anyhow::{Context, Result};
use commie_assets::windows::{Ident, Manifest, attr, child, current_manifests, ident, ver};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

pub const FILE: &str = "components.json";

#[derive(Serialize, Deserialize, Default)]
pub struct ComponentFacts {
    pub build: String,
    pub editions: Vec<String>,
    /// Optional features and capabilities, sorted.
    pub features: Vec<Feature>,
    /// By component id (the name other strategies use).
    pub components: BTreeMap<String, Component>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Component {
    pub name: String,
    pub version: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lang: String,
    /// Indexes into `ComponentFacts::editions`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub editions: Vec<u32>,
    /// FOD cabs carrying it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fod: Vec<String>,
    /// Reached without going through a feature: part of the base install.
    #[serde(default, skip_serializing_if = "commie_core::is_false")]
    pub base: bool,
    /// Every feature that contains it (indexes into `ComponentFacts::features`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<u32>,
    /// Where its files land (lowercase, `%systemroot%` form).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Feature {
    /// `feature` (optional feature, DISM name), `capability` (FOD), or `fod`
    /// (a FOD cab package that declares no capability).
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
    /// The feature that has to be on first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
}

#[derive(Deserialize)]
struct IndexEdition {
    edition: String,
}

#[derive(Deserialize, Default)]
struct IndexMember {
    #[serde(default)]
    editions: Vec<u32>,
    #[serde(default)]
    fod: Vec<String>,
}

#[derive(Deserialize)]
struct Index {
    editions: Vec<IndexEdition>,
    #[serde(default)]
    components: HashMap<String, IndexMember>,
    #[serde(default)]
    packages: HashMap<String, IndexMember>,
}

/// Package graph node.
#[derive(Default)]
struct Pkg {
    neutral: bool,
    fod: bool,
    capability: Option<String>,
    /// (update feature label, child packages, child components)
    updates: Vec<(Option<Feature>, Vec<Ident>, Vec<Ident>)>,
}

/// Optional feature name -> (display name, parent feature).
type FeatureInfo = HashMap<String, (Option<String>, Option<String>)>;

fn read_packages(dir: &Path, index: &Index) -> Result<(HashMap<Ident, Pkg>, HashSet<Ident>, FeatureInfo)> {
    let mut pkgs: HashMap<Ident, (Vec<u32>, Pkg)> = HashMap::new();
    let mut finfo: FeatureInfo = HashMap::new();
    for e in fs::read_dir(dir)? {
        let path = e?.path();
        let text = fs::read_to_string(&path)?;
        let doc = roxmltree::Document::parse(text.trim_start_matches('\u{feff}')).with_context(|| path.display().to_string())?;
        let root = doc.root_element();
        let (Some(ai), Some(pk)) = (child(root, "assemblyIdentity"), child(root, "package")) else { continue };
        // Several versions of a package can be present; keep the newest.
        let v = ver(attr(ai, "version"));
        if pkgs.get(&ident(ai)).is_some_and(|(have, _)| *have >= v) {
            continue;
        }
        let stem = path.file_stem().unwrap().to_string_lossy().into_owned();
        let rt = attr(pk, "releaseType");
        let mut p = Pkg {
            // Rollups and language packs restate components that features
            // own; they shouldn't make those components look like base.
            neutral: matches!(rt, "Security Update" | "Update" | "Language Pack"),
            fod: index.packages.get(&stem).is_some_and(|m| !m.fod.is_empty() && m.editions.is_empty()),
            ..Default::default()
        };
        for d in pk.descendants().filter(|d| d.has_tag_name("capabilityIdentity")) {
            p.capability.get_or_insert_with(|| attr(d, "name").to_string());
        }
        for u in pk.children().filter(|u| u.has_tag_name("update")) {
            if child(u, "selectable").is_some() {
                // <applicable><detectUpdate><parent name=…/> (or <update name=…/>)
                let parent = child(u, "applicable")
                    .and_then(|a| child(a, "detectUpdate"))
                    .and_then(|d| d.children().find(|c| c.has_tag_name("parent") || c.has_tag_name("update")))
                    .and_then(|c| c.attribute("name"))
                    .map(str::to_string);
                let e = finfo.entry(attr(u, "name").to_string()).or_default();
                if e.0.is_none() {
                    e.0 = u.attribute("displayName").map(str::to_string);
                }
                if e.1.is_none() {
                    e.1 = parent;
                }
            }
            let label = child(u, "selectable").map(|_| Feature {
                kind: "feature".into(),
                name: attr(u, "name").into(),
                display: u.attribute("displayName").map(str::to_string),
                parent: None,
            });
            let (mut ps, mut cs) = (Vec::new(), Vec::new());
            for c in u.children().filter(|c| c.is_element()) {
                let Some(a) = child(c, "assemblyIdentity") else { continue };
                match c.tag_name().name() {
                    "package" => ps.push(ident(a)),
                    "component" | "driver" => cs.push(ident(a)),
                    _ => {}
                }
            }
            p.updates.push((label, ps, cs));
        }
        pkgs.insert(ident(ai), (v, p));
    }
    // Roots are packages no non-neutral package contains (the rollup
    // contains nearly everything).
    let referenced = pkgs
        .values()
        .filter(|(_, p)| !p.neutral)
        .flat_map(|(_, p)| p.updates.iter().flat_map(|(_, ps, _)| ps.iter().cloned()))
        .collect();
    Ok((pkgs.into_iter().map(|(k, (_, p))| (k, p)).collect(), referenced, finfo))
}

/// For each manifest: the features that contain it, and whether it is in the base install.
fn containers(manifests: &[Manifest], pkgs: &HashMap<Ident, Pkg>, referenced: &HashSet<Ident>) -> (Vec<BTreeSet<Feature>>, Vec<bool>) {
    let by_ident: HashMap<&Ident, usize> = manifests.iter().enumerate().map(|(i, m)| (&m.ident, i)).collect();
    let mut labels: Vec<BTreeSet<Feature>> = vec![BTreeSet::new(); manifests.len()];
    let mut base = vec![false; manifests.len()];
    let mut seen: HashSet<(Ident, Option<Feature>)> = HashSet::new();
    let mut stack: Vec<(Ident, Option<Feature>)> =
        pkgs.iter().filter(|(k, p)| !referenced.contains(*k) && !p.neutral).map(|(k, _)| (k.clone(), None)).collect();
    while let Some((id, mut label)) = stack.pop() {
        if !seen.insert((id.clone(), label.clone())) {
            continue;
        }
        let Some(p) = pkgs.get(&id) else { continue };
        if label.is_none() {
            let of = |kind: &str, name: &str| Some(Feature { kind: kind.into(), name: name.into(), display: None, parent: None });
            if let Some(c) = &p.capability {
                label = of("capability", c);
            } else if p.fod {
                label = of("fod", &id.0);
            }
        }
        for (update, ps, cs) in &p.updates {
            let l = label.as_ref().or(update.as_ref());
            stack.extend(ps.iter().map(|c| (c.clone(), l.cloned())));
            // Components, then the members of deployment components.
            let mut todo: Vec<&Ident> = cs.iter().collect();
            let mut visited = HashSet::new();
            while let Some(c) = todo.pop() {
                let Some(&i) = by_ident.get(c) else { continue };
                if !visited.insert(i) {
                    continue;
                }
                match l {
                    Some(f) => drop(labels[i].insert(f.clone())),
                    None => base[i] = true,
                }
                todo.extend(&manifests[i].deps);
            }
        }
    }
    (labels, base)
}

pub fn run(corpus: &Path, out: &Path) -> Result<()> {
    let index: Index = commie_core::load(&corpus.join("index.json"))?;
    let manifests = current_manifests(corpus, |_| false)?;
    let (pkgs, referenced, info) = read_packages(&corpus.join("packages"), &index)?;
    let (labels, base) = containers(&manifests, &pkgs, &referenced);
    // Every optional feature there is, so that parents can be looked up.
    let mut features: BTreeSet<Feature> = labels.iter().flatten().filter(|f| f.kind != "feature").cloned().collect();
    features.extend(info.into_iter().map(|(name, (display, parent))| Feature { kind: "feature".into(), name, display, parent }));
    let features: Vec<Feature> = features.into_iter().collect();
    let ix: HashMap<(&str, &str), u32> = features.iter().enumerate().map(|(i, f)| ((f.kind.as_str(), f.name.as_str()), i as u32)).collect();
    let components = manifests
        .iter()
        .zip(labels)
        .zip(base)
        .map(|((m, labels), base)| {
            let member = index.components.get(&m.id);
            let mut fs: Vec<u32> = labels.iter().map(|f| ix[&(f.kind.as_str(), f.name.as_str())]).collect();
            fs.sort();
            fs.dedup();
            let c = Component {
                name: m.name.clone(),
                version: m.version.clone(),
                arch: m.arch.clone(),
                lang: m.lang.clone(),
                editions: member.map(|x| x.editions.iter().map(|e| e - 1).collect()).unwrap_or_default(),
                fod: member.map(|x| x.fod.clone()).unwrap_or_default(),
                base,
                features: fs,
                files: m.file_names.iter().map(|(d, n)| m.installed(d, n)).collect(),
            };
            (m.id.clone(), c)
        })
        .collect();
    let facts = ComponentFacts {
        build: corpus.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        editions: index.editions.iter().map(|e| e.edition.clone()).collect(),
        features,
        components,
    };
    eprintln!("{} components, {} features", facts.components.len(), facts.features.len());
    commie_core::save(out, &facts)
}
