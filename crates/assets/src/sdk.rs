//! The Windows SDK: headers and libraries through `xwin`, and the packages of the same
//! Visual Studio manifest that it doesn't unpack (WinRT metadata, .NET Framework SDK).

use anyhow::{Context, Result, anyhow, bail};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Deserialize)]
struct Manifest {
    packages: Vec<Package>,
}
#[derive(Deserialize)]
struct Package {
    id: String,
    #[serde(default)]
    payloads: Vec<Payload>,
}
#[derive(Deserialize, Clone)]
struct Payload {
    #[serde(rename = "fileName")]
    file_name: String,
    sha256: String,
    url: String,
}

/// MSIs carrying .winmd files.
const WINMD_MSIS: &[&str] = &[
    "Windows SDK for Windows Store Apps Metadata",
    "Windows SDK for Windows Store Apps Contracts",
    "Windows Desktop Extension SDK Contracts",
    "Windows IoT Extension SDK Contracts",
    "Windows Mobile Extension SDK Contracts",
    "Windows Team Extension SDK Contracts",
];

/// Windows SDK, CRT and ATL headers and libraries into `out` (`xwin splat`).
/// Running this accepts Microsoft's SDK license.
pub fn splat(cache: &Path, out: &Path) -> Result<()> {
    for step in [&["download"][..], &["unpack"], &["splat", "--copy", "--output"]] {
        let mut c = Command::new("xwin");
        c.args(["--accept-license", "--manifest-version", "18", "--include-atl", "--cache-dir"]).arg(cache).args(step);
        if step.len() > 1 {
            c.arg(out);
        }
        if !c.status().context("running xwin (cargo install xwin)")?.success() {
            bail!("xwin {} failed", step[0]);
        }
    }
    Ok(())
}

/// Newest vendor/netfx/.../NETFXSDK/<ver>/Include/um, if fetched.
pub fn find_netfx(base: &Path) -> Option<PathBuf> {
    let sdk = base.join("Program Files/Windows Kits/NETFXSDK");
    let mut vers: Vec<PathBuf> = fs::read_dir(&sdk).ok()?.filter_map(|e| e.ok().map(|e| e.path())).collect();
    vers.sort();
    vers.pop().map(|v| v.join("Include/um")).filter(|p| p.is_dir())
}

fn load_manifest(cache: &Path) -> Result<Manifest> {
    let dl = cache.join("dl");
    for e in fs::read_dir(&dl).with_context(|| format!("reading {}", dl.display()))? {
        let p = e?.path();
        if p.extension().is_some_and(|x| x == "vsman") {
            return Ok(serde_json::from_slice(&fs::read(&p)?)?);
        }
    }
    bail!("no .vsman in {}", dl.display())
}

fn download(p: &Payload, dest: &Path) -> Result<()> {
    if dest.exists() && sha256_file(dest)? == p.sha256.to_lowercase() {
        return Ok(());
    }
    eprintln!("download {}", p.file_name);
    let mut body = Vec::new();
    ureq::get(&p.url).call()?.into_body().into_reader().read_to_end(&mut body)?;
    let got = hex::encode(Sha256::digest(&body));
    if got != p.sha256.to_lowercase() {
        bail!("sha256 mismatch for {}", p.file_name);
    }
    fs::create_dir_all(dest.parent().unwrap())?;
    fs::File::create(dest)?.write_all(&body)?;
    Ok(())
}

fn sha256_file(p: &Path) -> Result<String> {
    Ok(hex::encode(Sha256::digest(fs::read(p)?)))
}

fn s(row: &msi::Row, col: &str) -> String {
    row[col].as_str().unwrap_or("").to_string()
}

/// "SHORT~1|Long Name" -> "Long Name"; "." stays ".".
fn long_name(n: &str) -> &str {
    let n = n.rsplit('|').next().unwrap_or(n);
    n
}

pub fn fetch_winmd(cache: &Path, out: &Path) -> Result<()> {
    let m = load_manifest(cache)?;
    let pkg = m
        .packages
        .iter()
        .filter(|p| p.id.starts_with("Win11SDK_10.") && p.id.split('_').count() == 2)
        .max_by(|a, b| a.id.cmp(&b.id))
        .ok_or_else(|| anyhow!("no Win11SDK package"))?;
    eprintln!("using {}", pkg.id);
    let by_name = payload_map(&pkg.payloads);
    let dl = cache.join("dl").join("winmd");
    for msi_title in WINMD_MSIS {
        let msi_name = format!("{msi_title}-x86_en-us.msi");
        extract_msi(&by_name, &msi_name, &dl, out, &|p| has_ext(p, &["winmd"]))?;
    }
    Ok(())
}

/// .NET Framework SDK (cor.h, metahost.h, corprof.h, ...): newest
/// Microsoft.Net.4.x.SDK / TargetingPack MSIs from the VS manifest.
pub fn fetch_netfx(cache: &Path, out: &Path) -> Result<()> {
    let m = load_manifest(cache)?;
    let ver = |id: &str| -> Option<Vec<u32>> {
        let v = id.strip_prefix("Microsoft.Net.")?;
        let v = v.strip_suffix(".SDK").or_else(|| v.strip_suffix(".TargetingPack"))?;
        v.split('.').map(|x| x.parse().ok()).collect()
    };
    let best = m.packages.iter().filter_map(|p| ver(&p.id)).max().ok_or_else(|| anyhow!("no .NET SDK"))?;
    let dl = cache.join("dl").join("netfx");
    let mut n = 0;
    for p in m.packages.iter().filter(|p| ver(&p.id).as_ref() == Some(&best)) {
        eprintln!("using {}", p.id);
        let by_name = payload_map(&p.payloads);
        for pl in p.payloads.iter().filter(|x| x.file_name.ends_with(".msi")) {
            n += extract_msi(&by_name, &pl.file_name, &dl, out, &|p| {
                p.components().any(|c| c.as_os_str() == "Include") || has_ext(p, &["tlb"])
            })?;
        }
    }
    eprintln!("{n} files");
    lowercase_links(out)
}

/// Windows includes are case-insensitive (cor.h includes "corerror.h", the file is
/// CorError.h): add a lowercase symlink next to each mixed-case file, like xwin splat.
fn lowercase_links(dir: &Path) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let ft = e.file_type()?;
        if ft.is_dir() {
            lowercase_links(&e.path())?;
        } else if ft.is_file() {
            let name = e.file_name().to_string_lossy().into_owned();
            let lower = name.to_lowercase();
            let link = dir.join(&lower);
            if lower != name && fs::symlink_metadata(&link).is_err() {
                std::os::unix::fs::symlink(&name, &link)?;
            }
        }
    }
    Ok(())
}

fn has_ext(p: &Path, exts: &[&str]) -> bool {
    p.extension().is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)))
}

fn payload_map(payloads: &[Payload]) -> HashMap<String, &Payload> {
    payloads
        .iter()
        .map(|p| (p.file_name.replace('\\', "/").rsplit('/').next().unwrap().to_string(), p))
        .collect()
}

/// Download an MSI (and its external CABs) and write files whose
/// installed relative path passes `keep` under `out`. Returns count.
fn extract_msi(
    by_name: &HashMap<String, &Payload>,
    msi_name: &str,
    dl: &Path,
    out: &Path,
    keep: &dyn Fn(&Path) -> bool,
) -> Result<usize> {
    let payload = by_name.get(msi_name).ok_or_else(|| anyhow!("missing {msi_name}"))?;
    let msi_path = dl.join(msi_name);
    download(payload, &msi_path)?;
    let mut written = 0;
    {
        let mut pkgf = msi::open(&msi_path)?;
        // Directory tree
        let mut dirs: HashMap<String, (String, String)> = HashMap::new();
        for r in pkgf.select_rows(msi::Select::table("Directory"))? {
            let default = s(&r, "DefaultDir");
            // "target:source" form: take target
            let target = default.split(':').next().unwrap().to_string();
            dirs.insert(s(&r, "Directory"), (s(&r, "Directory_Parent"), long_name(&target).to_string()));
        }
        let resolve = |mut d: String| -> PathBuf {
            let mut parts = Vec::new();
            while let Some((parent, name)) = dirs.get(&d) {
                if name != "." && d != "TARGETDIR" && name != "SourceDir" {
                    parts.push(name.clone());
                }
                if parent.is_empty() || *parent == d {
                    break;
                }
                d = parent.clone();
            }
            parts.reverse();
            parts.iter().collect()
        };
        let mut comp_dir: HashMap<String, PathBuf> = HashMap::new();
        for r in pkgf.select_rows(msi::Select::table("Component"))? {
            comp_dir.insert(s(&r, "Component"), resolve(s(&r, "Directory_")));
        }
        let mut files: HashMap<String, PathBuf> = HashMap::new();
        for r in pkgf.select_rows(msi::Select::table("File"))? {
            let dir = comp_dir.get(&s(&r, "Component_")).cloned().unwrap_or_default();
            files.insert(s(&r, "File"), dir.join(long_name(&s(&r, "FileName"))));
        }
        let cabs: Vec<String> = pkgf
            .select_rows(msi::Select::table("Media"))?
            .map(|r| s(&r, "Cabinet"))
            .filter(|c| !c.is_empty())
            .collect();

        for cab_name in cabs {
            if cab_name.starts_with('#') {
                bail!("embedded cab {cab_name} not supported");
            }
            let payload = by_name.get(&cab_name).ok_or_else(|| anyhow!("missing cab {cab_name}"))?;
            let cab_path = dl.join(&cab_name);
            download(payload, &cab_path)?;
            let mut cab = cab::Cabinet::new(fs::File::open(&cab_path)?)?;
            let names: Vec<String> = cab
                .folder_entries()
                .flat_map(|f| f.file_entries().map(|e| e.name().to_string()).collect::<Vec<_>>())
                .collect();
            for n in names {
                let Some(rel) = files.get(&n) else { continue };
                if !keep(rel) {
                    continue;
                }
                // Refuse anything escaping out dir.
                if rel.components().any(|c| !matches!(c, std::path::Component::Normal(_))) {
                    bail!("bad path {}", rel.display());
                }
                let dest = out.join(rel);
                fs::create_dir_all(dest.parent().unwrap())?;
                let mut buf = Vec::new();
                cab.read_file(&n)?.read_to_end(&mut buf)?;
                fs::write(&dest, buf)?;
                written += 1;
            }
        }
    }
    Ok(written)
}
