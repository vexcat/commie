//! Windows corpus extraction: every component in every edition of an
//! install.wim, plus the Features on Demand from a Languages and Optional
//! Features ISO, laid out by component rather than by installed path.
//!
//! Output layout under `out`:
//!   install.wim                 copied out of the ISO (reused when present)
//!   manifests/<id>.manifest     component manifests, DCM-decoded to XML
//!   components/<id>/<file>      component payload (filtered by extension), decompressed
//!   packages/<name>.mum         package manifests (image servicing + FOD cabs)
//!   index.json                  editions, and which editions / cabs carry
//!                               each component and package
//!
//! Run again with `fill`, it adds what an earlier extraction left out.
//!
//! External tools: 7z, wimlib (vendor/tools), wine and mingw for dcmdec.
use anyhow::{Context, Result, anyhow, bail};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

pub struct Cfg {
    pub iso: PathBuf,
    pub lof: Option<PathBuf>,
    pub out: PathBuf,
    pub tools: PathBuf,
    pub all_files: bool,
    /// Add to what is already extracted.
    pub fill: bool,
}

/// Payload kept by default: anything that can carry COM metadata.
const EXTS: &[&str] = &["dll", "exe", "ocx", "cpl", "ax", "scr", "drv", "sys", "tsp", "tlb", "olb", "winmd"];

#[derive(Serialize)]
struct Edition {
    index: u32,
    name: String,
    edition: String,
    build: String,
}

#[derive(Serialize, Default)]
struct Membership {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    editions: Vec<u32>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    fod: Vec<String>,
}

#[derive(Serialize)]
struct Index {
    editions: Vec<Edition>,
    lof: Option<String>,
    components: BTreeMap<String, Membership>,
    packages: BTreeMap<String, Membership>,
}

/// Component directory names: arch_name_token_version_lang_hash.  Names may
/// contain underscores, so everything but the first and last four fields.
fn is_component(id: &str) -> bool {
    let parts: Vec<&str> = id.split('_').collect();
    parts.len() >= 6
        && matches!(parts[0], "amd64" | "wow64" | "x86" | "msil" | "arm64")
        && parts[parts.len() - 4].len() == 16
        && parts[parts.len() - 3].contains('.')
}

/// Updates keep deltas from and to the first release beside a component's files. (Its own
/// subdirectories have other names.)
fn is_delta(rest: &str) -> bool {
    rest.split_once('/').is_some_and(|(dir, _)| matches!(dir, "r" | "f" | "n"))
}

pub fn keep_file(name: &str, all: bool) -> bool {
    all || name
        .rsplit_once('.')
        .is_some_and(|(_, e)| EXTS.iter().any(|x| x.eq_ignore_ascii_case(e)))
}

fn safe_rel(rel: &str) -> Result<PathBuf> {
    let p = PathBuf::from(rel.replace('\\', "/"));
    if p.components().any(|c| !matches!(c, Component::Normal(_))) {
        bail!("refusing path {rel}");
    }
    Ok(p)
}

struct Tools {
    bin: PathBuf,
    lib: PathBuf,
}

impl Tools {
    fn wim(&self, tool: &str) -> Command {
        let mut c = Command::new(self.bin.join(tool));
        c.env("LD_LIBRARY_PATH", &self.lib);
        c
    }
}

fn run(mut c: Command) -> Result<String> {
    let o = c.output().with_context(|| format!("running {c:?}"))?;
    if !o.status.success() {
        bail!("{c:?} failed: {}", String::from_utf8_lossy(&o.stderr));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

fn editions(t: &Tools, wim: &Path) -> Result<Vec<Edition>> {
    let text = run({
        let mut c = t.wim("wiminfo");
        c.arg(wim);
        c
    })?;
    let mut eds: Vec<Edition> = Vec::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else { continue };
        let v = v.trim().to_string();
        match k.trim() {
            "Index" => eds.push(Edition { index: v.parse()?, name: String::new(), edition: String::new(), build: String::new() }),
            "Name" => eds.last_mut().map(|e| e.name = v).unwrap_or(()),
            "Edition ID" => eds.last_mut().map(|e| e.edition = v).unwrap_or(()),
            "Build" => eds.last_mut().map(|e| e.build = v).unwrap_or(()),
            _ => {}
        }
    }
    if eds.is_empty() {
        bail!("no images in {}", wim.display());
    }
    Ok(eds)
}

fn wimdir(t: &Tools, wim: &Path, image: u32, path: &str) -> Result<Vec<String>> {
    let mut c = t.wim("wimdir");
    c.arg(wim).arg(image.to_string()).arg(format!("--path={path}"));
    Ok(run(c)?.lines().map(str::to_string).collect())
}

/// Files of one image worth extracting, as WIM paths, plus the components and
/// packages the image carries.
struct ImageList {
    files: Vec<String>,
    components: BTreeSet<String>,
    packages: BTreeSet<String>,
}

fn list_image(t: &Tools, wim: &Path, image: u32, all: bool) -> Result<ImageList> {
    const SXS: &str = "/Windows/WinSxS/";
    const PKG: &str = "/Windows/servicing/Packages/";
    let sxs = wimdir(t, wim, image, "/Windows/WinSxS")?;
    // A listed path is a directory when some other path lives under it.
    let dirs: BTreeSet<&str> = sxs.iter().filter_map(|p| p.rsplit_once('/').map(|(d, _)| d)).collect();
    let mut l = ImageList { files: Vec::new(), components: BTreeSet::new(), packages: BTreeSet::new() };
    for p in &sxs {
        let Some(rel) = p.strip_prefix(SXS) else { continue };
        if dirs.contains(p.as_str()) {
            continue;
        }
        let (top, rest) = rel.split_once('/').unwrap_or((rel, ""));
        if top == "Manifests" {
            if let Some(id) = rest.strip_suffix(".manifest").filter(|id| is_component(id)) {
                l.components.insert(id.to_string());
                l.files.push(p.clone());
            }
        } else if is_component(top) && !is_delta(rest) && keep_file(rest, all) {
            l.files.push(p.clone());
        }
    }
    for p in wimdir(t, wim, image, "/Windows/servicing/Packages")? {
        if let Some(name) = p.strip_prefix(PKG).and_then(|n| n.strip_suffix(".mum")) {
            l.packages.insert(name.to_string());
            l.files.push(p);
        }
    }
    Ok(l)
}

/// Where a path of the image goes.
fn place(out: &Path, p: &str) -> Option<PathBuf> {
    if let Some(f) = p.strip_prefix("/Windows/servicing/Packages/") {
        return Some(out.join("packages").join(f));
    }
    let rel = p.strip_prefix("/Windows/WinSxS/")?;
    Some(match rel.strip_prefix("Manifests/") {
        Some(f) => out.join("manifests").join(f),
        None => out.join("components").join(rel),
    })
}

/// Move `src` into `dst`, merging directories; existing files win.
fn merge_into(src: &Path, dst: &Path) -> Result<()> {
    if !dst.exists() {
        fs::create_dir_all(dst.parent().unwrap())?;
        fs::rename(src, dst)?;
        return Ok(());
    }
    if src.is_dir() {
        for e in fs::read_dir(src)? {
            let e = e?;
            merge_into(&e.path(), &dst.join(e.file_name()))?;
        }
    }
    Ok(())
}

fn extract_wim(t: &Tools, cfg: &Cfg, wim: &Path, eds: &[Edition], idx: &mut Index) -> Result<()> {
    let tmp = cfg.out.join(".wimtmp");
    let _ = fs::remove_dir_all(&tmp);
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for ed in eds {
        let l = list_image(t, wim, ed.index, cfg.all_files)?;
        for c in &l.components {
            idx.components.entry(c.clone()).or_default().editions.push(ed.index);
        }
        for p in &l.packages {
            idx.packages.entry(p.clone()).or_default().editions.push(ed.index);
        }
        // WIM resources are single-instance, so a path present in several
        // images is the same file; extract it from the first one.
        let new: Vec<&String> = l.files.iter().filter(|f| !taken.contains(*f) && !place(&cfg.out, f).is_some_and(|p| p.exists())).collect();
        eprintln!("image {} {}: {} components, {} packages, {} new files", ed.index, ed.edition, l.components.len(), l.packages.len(), new.len());
        if new.is_empty() {
            continue;
        }
        let list = cfg.out.join(".wimlist");
        fs::write(&list, new.iter().map(|f| format!("{f}\n")).collect::<String>())?;
        let mut c = t.wim("wimextract");
        c.arg(wim)
            .arg(ed.index.to_string())
            .arg(format!("@{}", list.display()))
            .arg(format!("--dest-dir={}", tmp.display()))
            .args(["--preserve-dir-structure", "--no-acls", "--no-attributes", "--no-globs"]);
        run(c)?;
        fs::remove_file(&list)?;
        taken.extend(new.into_iter().cloned());
    }
    let sxs = tmp.join("Windows/WinSxS");
    if sxs.join("Manifests").exists() {
        merge_into(&sxs.join("Manifests"), &cfg.out.join("manifests"))?;
    }
    for e in fs::read_dir(&sxs).into_iter().flatten() {
        let e = e?;
        let name = e.file_name().to_string_lossy().into_owned();
        if is_component(&name) {
            merge_into(&e.path(), &cfg.out.join("components").join(&name))?;
        }
    }
    if tmp.join("Windows/servicing/Packages").exists() {
        merge_into(&tmp.join("Windows/servicing/Packages"), &cfg.out.join("packages"))?;
    }
    if tmp.exists() {
        fs::remove_dir_all(&tmp)?;
    }
    Ok(())
}

/// FOD cabs worth keeping: drop language packs, per-language FOD satellites
/// and the metadata cabs.
fn keep_cab(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some(stem) = lower.strip_suffix(".cab") else { return false };
    if ["languagefeatures-", "language-pack", "fodmetadata"].iter().any(|s| stem.contains(s)) {
        return false;
    }
    // Name~token~arch~lang~ — keep only language-neutral packages.
    let parts: Vec<&str> = stem.split('~').collect();
    parts.len() == 5 && parts[3].is_empty()
}

fn extract_lof(cfg: &Cfg, lof: &Path, idx: &mut Index) -> Result<()> {
    let listing = run({
        let mut c = Command::new("7z");
        c.args(["l", "-ba", "-slt"]).arg(lof);
        c
    })?;
    let cabs: Vec<String> = listing
        .lines()
        .filter_map(|l| l.strip_prefix("Path = "))
        .filter(|p| p.starts_with("LanguagesAndOptionalFeatures/") && !p[29..].contains('/') && keep_cab(&p[29..]))
        .map(str::to_string)
        .collect();
    eprintln!("lof: {} feature cabs", cabs.len());
    let tmp = cfg.out.join(".loftmp");
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp)?;
    let list = cfg.out.join(".loflist");
    fs::write(&list, cabs.iter().map(|c| format!("{c}\n")).collect::<String>())?;
    run({
        let mut c = Command::new("7z");
        c.args(["e", "-y"]).arg(format!("-o{}", tmp.display())).arg(lof).arg(format!("@{}", list.display()));
        c
    })?;
    fs::remove_file(&list)?;
    let (mut files, mut comps) = (0usize, 0usize);
    for cab_path in &cabs {
        let name = &cab_path[29..];
        let stem = name.strip_suffix(".cab").unwrap_or(name).to_string();
        let path = tmp.join(name);
        let mut cab = cab::Cabinet::new(fs::File::open(&path)?).with_context(|| name.to_string())?;
        let names: Vec<String> = cab.folder_entries().flat_map(|f| f.file_entries().map(|e| e.name().to_string()).collect::<Vec<_>>()).collect();
        for n in names {
            let rel = safe_rel(&n)?;
            let parts: Vec<String> = rel.iter().map(|s| s.to_string_lossy().into_owned()).collect();
            let dest = match parts.as_slice() {
                [f] if f.ends_with(".manifest") && is_component(&f[..f.len() - 9]) => {
                    let id = &f[..f.len() - 9];
                    idx.components.entry(id.to_string()).or_default().fod.push(stem.clone());
                    comps += 1;
                    cfg.out.join("manifests").join(f)
                }
                [f] if f.ends_with(".mum") && f != "update.mum" => {
                    idx.packages.entry(f[..f.len() - 4].to_string()).or_default().fod.push(stem.clone());
                    cfg.out.join("packages").join(f)
                }
                [dir, rest @ ..] if is_component(dir) && !rest.is_empty() && !is_delta(&rest.join("/")) && keep_file(&rest[rest.len() - 1], cfg.all_files) => cfg.out.join("components").join(&rel),
                _ => continue,
            };
            // Same identity means same bits; the image copy may already exist.
            if dest.exists() {
                continue;
            }
            fs::create_dir_all(dest.parent().unwrap())?;
            let mut buf = Vec::new();
            cab.read_file(&n)?.read_to_end(&mut buf)?;
            fs::write(&dest, buf)?;
            files += 1;
        }
    }
    eprintln!("lof: {comps} component manifests, {files} files written");
    fs::remove_dir_all(&tmp)?;
    Ok(())
}

/// Decode DCM manifests in place with the image's own servicing stack.
fn decode_manifests(t: &Tools, cfg: &Cfg, wim: &Path, image: u32) -> Result<()> {
    let win = cfg.tools.join("win");
    fs::create_dir_all(&win)?;
    let exe = win.join("dcmdec.exe");
    // (The source is embedded, so any working directory will do; rebuilt when it changes.)
    let src = win.join("dcmdec.c");
    let code = include_str!("../../tools/dcmdec.c");
    if !exe.exists() || fs::read_to_string(&src).ok().as_deref() != Some(code) {
        fs::write(&src, code)?;
        run({
            let mut c = Command::new("x86_64-w64-mingw32-gcc");
            c.args(["-O2", "-municode", "-o"]).arg(&exe).arg(&src);
            c
        })?;
    }
    // Newest amd64 servicing stack in the image provides the dictionary
    // (wcp.dll) and the PA30 engine (UpdateCompression.dll).
    let ss = wimdir(t, wim, image, "/Windows/WinSxS")?
        .into_iter()
        .filter(|p| p.ends_with("/wcp.dll") && p.contains("/amd64_microsoft-windows-servicingstack_"))
        .max_by_key(|p| {
            let id = p.split('/').nth(3).unwrap_or("");
            let v = id.split('_').nth_back(2).unwrap_or("");
            v.split('.').map(|n| n.parse::<u32>().unwrap_or(0)).collect::<Vec<_>>()
        })
        .ok_or_else(|| anyhow!("no servicing stack in image {image}"))?;
    let dir = ss.rsplit_once('/').unwrap().0;
    run({
        let mut c = t.wim("wimextract");
        c.arg(wim)
            .arg(image.to_string())
            .arg(format!("{dir}/wcp.dll"))
            .arg(format!("{dir}/UpdateCompression.dll"))
            .arg(format!("--dest-dir={}", win.display()))
            .args(["--no-acls", "--no-attributes"]);
        c
    })?;
    let z = |p: &Path| -> Result<String> { Ok(format!("Z:{}", fs::canonicalize(p)?.display())) };
    let manifests = cfg.out.join("manifests");
    let mut c = Command::new("wine");
    c.env("WINEPREFIX", fs::canonicalize(&cfg.tools)?.join("wineprefix"))
        .env("WINEDEBUG", "-all")
        .arg(&exe)
        .arg(z(&win.join("wcp.dll"))?)
        .arg(z(&win.join("UpdateCompression.dll"))?)
        .arg(z(&manifests)?)
        .arg(z(&manifests)?);
    eprintln!("decoding manifests under wine ({})", dir.rsplit('/').next().unwrap_or(""));
    eprint!("{}", run(c)?);
    Ok(())
}

pub fn run_extract(cfg: &Cfg) -> Result<()> {
    let t = Tools { bin: cfg.tools.join("bin"), lib: cfg.tools.join("lib") };
    if !t.bin.join("wimextract").exists() {
        bail!("wimlib not found under {}; see README", cfg.tools.display());
    }
    if !cfg.fill && (cfg.out.join("manifests").exists() || cfg.out.join("components").exists()) {
        bail!("{} already has an extracted corpus; --fill adds what it lacks, or remove manifests/, components/ and packages/ to redo it", cfg.out.display());
    }
    fs::create_dir_all(&cfg.out)?;
    let wim = cfg.out.join("install.wim");
    if !wim.exists() {
        eprintln!("copying install.wim out of {}", cfg.iso.display());
        run({
            let mut c = Command::new("7z");
            c.args(["e", "-y"]).arg(format!("-o{}", cfg.out.display())).arg(&cfg.iso).arg("sources/install.wim");
            c
        })?;
    }
    let eds = editions(&t, &wim)?;
    let mut idx = Index { editions: Vec::new(), lof: None, components: BTreeMap::new(), packages: BTreeMap::new() };
    extract_wim(&t, cfg, &wim, &eds, &mut idx)?;
    if let Some(lof) = &cfg.lof {
        extract_lof(cfg, lof, &mut idx)?;
        idx.lof = lof.file_name().map(|n| n.to_string_lossy().into_owned());
    }
    decode_manifests(&t, cfg, &wim, eds[0].index)?;
    super::decode_payload(&cfg.out, &t.lib)?;
    idx.editions = eds;
    let only_fod = idx.components.values().filter(|m| m.editions.is_empty()).count();
    eprintln!("{} components ({} only in FOD cabs), {} packages", idx.components.len(), only_fod, idx.packages.len());
    fs::write(cfg.out.join("index.json"), serde_json::to_vec_pretty(&idx)?)?;
    super::check(&cfg.out, cfg.all_files)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deltas() {
        assert!(is_delta("r/foo.dll") && is_delta("f/sub/foo.dll"));
        assert!(!is_delta("foo.dll") && !is_delta("Amd64/UNIDRV.DLL") && !is_delta("r"));
    }
}
