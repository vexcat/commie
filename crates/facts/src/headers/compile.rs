//! Compile every top-level SDK header, link to a PDB, and extract COM types and GUIDs.
//!
//! Each compilation unit (one header, or the batch of WinRT `Windows.*.h` namespace headers)
//! is compiled once, with the `commie-uuids` clang plugin listing every `__declspec(uuid)`
//! record as a by-product. The object is linked to a DLL/PDB: the PDB gives vtable types,
//! the DLL the values of `DEFINE_GUID` / `DEFINE_PROPERTYKEY` constants.

use super::{GuidSym, HeaderExtract, HeaderFacts, UuidOf, VType};
use sha2::{Digest, Sha256};
use std::sync::Mutex;
use super::pdbread::{self, PdbContents};
use super::prerequisites;
use anyhow::{Context, Result, anyhow, bail};
use rayon::prelude::*;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct Cfg {
    pub sysroot: PathBuf,
    pub out: PathBuf,
    /// Compilation units, `status.json` (what compiled, and how) and `timings.json`.
    pub work: PathBuf,
    pub sdk_version: String,
    pub keep: bool,
    pub filter: Option<String>,
    /// .NET Framework SDK include dir (cor.h, metahost.h); compiled as "netfx/...".
    pub netfx: Option<PathBuf>,
    /// Keep only every Nth header (for quick timing runs).
    pub sample: Option<usize>,
    /// Precompile the preludes.
    pub pch: bool,
    /// Compile the WinRT namespace headers as one batch.
    pub batch: bool,
    /// The Windows Driver Kit's headers: its `um/` and UMDF 1 in user mode, `km/` and `shared/`
    /// in kernel mode.
    pub wdk: Option<commie_assets::sdk::Wdk>,
    /// Compile the WDK's kernel-mode headers (`wdk/km`, `wdk/shared`) instead of the user-mode ones.
    pub kernel: bool,
}

/// Accumulated (count, nanoseconds) per phase label, for the timing report.
#[derive(Default)]
struct Stats(std::sync::Mutex<BTreeMap<&'static str, (u64, u128)>>);

impl Stats {
    fn time<T>(&self, label: &'static str, f: impl FnOnce() -> T) -> T {
        let t = std::time::Instant::now();
        let r = f();
        self.add(label, t.elapsed());
        r
    }
    fn add(&self, label: &'static str, d: std::time::Duration) {
        let mut m = self.0.lock().unwrap();
        let e = m.entry(label).or_default();
        e.0 += 1;
        e.1 += d.as_nanos();
    }
    fn report(&self, wall: std::time::Duration) -> String {
        let m = self.0.lock().unwrap();
        let total: u128 = m.values().map(|v| v.1).sum();
        let mut s = format!("wall {:.1}s, summed phase time {:.1}s\n", wall.as_secs_f64(), total as f64 / 1e9);
        for (k, (n, ns)) in m.iter() {
            s += &format!(
                "  {k:<22} {n:>6}x {:>9.1}s {:>5.1}%  avg {:>7.1}ms\n",
                *ns as f64 / 1e9,
                *ns as f64 * 100.0 / total.max(1) as f64,
                *ns as f64 / 1e6 / (*n).max(1) as f64
            );
        }
        s
    }
}

struct Header {
    rel: String,
    abs: PathBuf,
    key: String,
}

/// A directory of headers to compile; `rel` paths are "{prefix}/{file name}".
struct Root {
    prefix: &'static str,
    dir: PathBuf,
    /// Only file names starting with this (lowercase), e.g. "atl" in crt/include.
    only: &'static str,
}

fn roots(inc: &Path, sysroot: &Path, netfx: Option<&Path>, wdk: Option<&Wdk>) -> Vec<Root> {
    let mut v: Vec<Root> = ["um", "shared", "winrt"].iter().map(|d| Root { prefix: d, dir: inc.join(d), only: "" }).collect();
    let crt = sysroot.join("crt/include");
    if crt.join("atlbase.h").exists() {
        v.push(Root { prefix: "atl", dir: crt, only: "atl" });
    }
    if let Some(n) = netfx {
        v.push(Root { prefix: "netfx", dir: n.to_path_buf(), only: "" });
    }
    if let Some(w) = wdk {
        v.push(Root { prefix: "wdk/um", dir: w.um.clone(), only: "" });
        v.extend(w.umdf.iter().map(|d| Root { prefix: "wdk/umdf", dir: d.clone(), only: "" }));
    }
    v
}

/// The WDK's directories, canonical.
struct Wdk {
    km: PathBuf,
    um: PathBuf,
    shared: PathBuf,
    /// UMDF 1 (`wudfddi.h`: COM interfaces), newest version. UMDF 2 is KMDF's C API.
    umdf: Option<PathBuf>,
}

impl Wdk {
    fn new(w: &commie_assets::sdk::Wdk) -> Result<Wdk> {
        let inc = fs::canonicalize(&w.include)?;
        let umdf = fs::read_dir(w.wdf.join("umdf"))
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter_map(|n| Some((n.strip_prefix("1.")?.parse::<u32>().ok()?, n)))
            .max()
            .map(|(_, n)| fs::canonicalize(w.wdf.join("umdf").join(n)))
            .transpose()?;
        Ok(Wdk { km: inc.join("km"), um: inc.join("um"), shared: inc.join("shared"), umdf })
    }
}

fn list_headers(roots: &[Root]) -> Result<Vec<Header>> {
    let mut v = Vec::new();
    for r in roots {
        let d = r.prefix;
        for e in fs::read_dir(&r.dir)? {
            let e = e?;
            // splat adds lowercase symlinks; only take real files.
            if !e.file_type()?.is_file() {
                continue;
            }
            let name = e.file_name().to_string_lossy().into_owned();
            let lower = name.to_ascii_lowercase();
            if !lower.ends_with(".h") || !lower.starts_with(r.only) {
                continue;
            }
            let rel = format!("{d}/{name}");
            v.push(Header { key: rel.replace('/', "__"), rel, abs: fs::canonicalize(e.path())? });
        }
    }
    v.sort_by(|a, b| a.rel.to_ascii_lowercase().cmp(&b.rel.to_ascii_lowercase()));
    Ok(v)
}

/// Value of WDK_NTDDI_VERSION from sdkddkver.h (the newest NTDDI this SDK knows).
fn latest_ntddi(inc: &Path) -> Result<String> {
    let t = fs::read_to_string(inc.join("shared/sdkddkver.h"))?;
    let re = regex::Regex::new(r"(?m)^#define\s+(\w+)\s+(\S+)").unwrap();
    let defs: HashMap<&str, &str> = re.captures_iter(&t).map(|c| (c.get(1).unwrap().as_str(), c.get(2).unwrap().as_str())).collect();
    let mut v = *defs.get("WDK_NTDDI_VERSION").ok_or_else(|| anyhow!("no WDK_NTDDI_VERSION"))?;
    while let Some(n) = defs.get(v) {
        v = n;
    }
    Ok(v.to_string())
}

struct Ctx {
    /// Include directories, in order (`/imsvc`).
    dirs: Vec<PathBuf>,
    /// User or kernel mode.
    flags: &'static [&'static str],
    stats: Stats,
    /// Prelude variants, tried in order until the header compiles.
    preludes: Vec<String>,
    /// Precompiled prelude per variant (None: compile the prelude text inline).
    pch: Vec<Option<Pch>>,
    /// The commie-uuids clang plugin.
    plugin: PathBuf,
    keep: bool,
}

/// A prelude precompiled with `/Yc`. Its object carries the prelude's debug types
/// (`-fpch-debuginfo`), so it is linked into every DLL built from it.
struct Pch {
    dir: PathBuf,
    name: String,
    pch: PathBuf,
    obj: PathBuf,
    /// Every file the prelude includes. Those headers compile against the inline prelude:
    /// against the PCH their own TU would be a no-op, and forward-declared coclasses in
    /// them are not emitted into the PCH object's debug info.
    closure: HashSet<PathBuf>,
    /// The prelude's uuid records. Its types reach every PDB built with this PCH (via the PCH
    /// object), but a TU's plugin run only sees prelude declarations that TU deserialized.
    uuids: Vec<(String, String, String)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    /// `/c`: object with debug info.
    Full,
    /// `/Zs`: diagnostics only, for probing variants and pruning uuid lines.
    Syntax,
}

impl Ctx {
    fn pch_for(&self, hs: &[&Header], variant: usize) -> Option<&Pch> {
        // (A PCH is only good for the language version it was built with.)
        self.pch[variant].as_ref().filter(|p| !hs.iter().any(|h| p.closure.contains(&h.abs) || prerequisites::cpp20(&h.rel)))
    }

    /// Full mode also writes the plugin's uuid list to `uuids`.
    fn compile(&self, hs: &[&Header], cpp: &Path, obj: &Path, uuids: &Path, pch: Option<&Pch>, mode: Mode) -> Result<(bool, String)> {
        let mut c = self.clang();
        if hs.iter().any(|h| prerequisites::cpp20(&h.rel)) {
            c.arg("/std:c++20");
        }
        if let Some(p) = pch {
            c.arg("/I").arg(&p.dir).arg(format!("/Yu{}", p.name)).arg(format!("/Fp{}", p.pch.display()));
        }
        match mode {
            Mode::Full => {
                self.plugin_args(&mut c, uuids);
                c.arg("/c").arg(format!("/Fo{}", obj.display()))
            }
            Mode::Syntax => c.arg("/Zs"),
        };
        let o = c.arg(cpp).output()?;
        let log = String::from_utf8_lossy(&o.stderr).into_owned() + &String::from_utf8_lossy(&o.stdout);
        Ok((o.status.success(), log))
    }

    /// Load the commie-uuids plugin, writing its list to `out`.
    fn plugin_args(&self, c: &mut Command, out: &Path) {
        for a in ["-load".as_ref(), self.plugin.as_os_str(), "-add-plugin".as_ref(), "commie-uuids".as_ref()] {
            c.arg("-Xclang").arg(a);
        }
        c.args(["-Xclang", "-plugin-arg-commie-uuids", "-Xclang"]).arg(out);
    }

    /// Precompile prelude `variant` into `dir`; None if it doesn't build.
    fn build_pch(&self, variant: usize, dir: &Path) -> Result<Option<Pch>> {
        fs::create_dir_all(dir)?;
        let name = format!("commie_pre{variant}.h");
        fs::write(dir.join(&name), &self.preludes[variant])?;
        let cpp = dir.join(format!("pch{variant}.cpp"));
        fs::write(&cpp, format!("#include \"{name}\"\n"))?;
        let mut p = Pch {
            dir: dir.to_path_buf(),
            pch: dir.join(format!("pre{variant}.pch")),
            obj: dir.join(format!("pch{variant}.obj")),
            name,
            closure: HashSet::new(),
            uuids: Vec::new(),
        };
        let uuids = dir.join(format!("pre{variant}.uuids"));
        let mut c = self.clang();
        self.plugin_args(&mut c, &uuids);
        let o = c
            .arg("/showIncludes")
            .arg("/I").arg(dir)
            .arg("/c").arg(format!("/Yc{}", p.name)).arg(format!("/Fp{}", p.pch.display()))
            .arg(format!("/Fo{}", p.obj.display()))
            .arg(&cpp)
            .output()?;
        if !o.status.success() {
            eprintln!("prelude {variant}: PCH build failed, compiling it inline\n{}", String::from_utf8_lossy(&o.stderr).lines().take(3).collect::<Vec<_>>().join("\n"));
            return Ok(None);
        }
        let out = String::from_utf8_lossy(&o.stdout);
        p.closure = out
            .lines()
            .filter_map(|l| l.strip_prefix("Note: including file:"))
            .filter_map(|f| fs::canonicalize(f.trim()).ok())
            .collect();
        if p.closure.is_empty() {
            bail!("no /showIncludes output for prelude {variant}");
        }
        p.uuids = read_uuid_list(&uuids)?;
        Ok(Some(p))
    }

    fn clang(&self) -> Command {
        let mut c = Command::new("clang-cl");
        c.args(["--target=x86_64-pc-windows-msvc", "/nologo", "/Z7", "/Zc:threadSafeInit-"])
            .args(self.flags)
            .arg("/clang:-fpch-debuginfo")
            .args(["/clang:-fno-eliminate-unused-debug-types", "/clang:-fstandalone-debug", "/clang:-ferror-limit=0"])
            .args(["-Wno-everything", "-fdiagnostics-format=clang"])
            .args(self.dirs.iter().flat_map(|d| [std::ffi::OsStr::new("/imsvc"), d.as_os_str()]));
        c
    }

    fn link(&self, obj: &Path, pch: Option<&Pch>, dll: &Path) -> Result<()> {
        let o = Command::new("lld-link")
            .args(["/nologo", "/dll", "/noentry", "/debug:full", "/opt:noref", "/nodefaultlib", "/force:unresolved"])
            .arg(format!("/out:{}", dll.display()))
            .arg(obj)
            .args(pch.map(|p| &p.obj))
            .output()?;
        // /force:unresolved returns nonzero-free warnings; only fail if no PDB came out.
        if !dll.with_extension("pdb").exists() {
            bail!("link failed: {}", String::from_utf8_lossy(&o.stderr));
        }
        Ok(())
    }

    fn tu(&self, hs: &[&Header], variant: usize) -> String {
        let mut t = match self.pch_for(hs, variant) {
            Some(p) => format!("#include \"{}\"\n", p.name),
            None => self.preludes[variant].clone(),
        };
        for h in hs {
            t += prerequisites::of(&h.rel);
            t += &format!("#include \"{}\"\n", h.abs.display());
        }
        t
    }
}

/// What one compilation unit produced.
struct UnitOut {
    variant: usize,
    contents: PdbContents,
    guids: Vec<GuidSym>,
    /// (name, guid, tag keyword) from the plugin.
    uuids: Vec<(String, String, String)>,
}

/// Compile one unit. Tries `first` (the variant that worked last time) with a full
/// compile; if that fails, probes the other `variants` syntax-only and does the full
/// compile only for the first that passes. Err(log) if none compiles.
fn compile_unit(ctx: &Ctx, hs: &[&Header], work: &Path, variants: &[usize], first: usize) -> Result<std::result::Result<UnitOut, String>> {
    fs::create_dir_all(work)?;
    let cpp = work.join("tu.cpp");
    let obj = work.join("tu.obj");
    let uuids = work.join("uuids.txt");
    let order = std::iter::once(first).chain(variants.iter().copied().filter(|&v| v != first));
    let (mut log0, mut other_log) = (None, None);
    for (k, variant) in order.enumerate() {
        fs::write(&cpp, ctx.tu(hs, variant))?;
        let pch = ctx.pch_for(hs, variant);
        let mode = if k == 0 { Mode::Full } else { Mode::Syntax };
        let t = std::time::Instant::now();
        let (mut ok, mut log) = ctx.compile(hs, &cpp, &obj, &uuids, pch, mode)?;
        ctx.stats.add(
            match (mode, ok) {
                (Mode::Full, true) => "compile ok",
                (Mode::Full, false) => "compile fail",
                (Mode::Syntax, true) => "syntax ok",
                (Mode::Syntax, false) => "syntax fail",
            },
            t.elapsed(),
        );
        if ok && mode == Mode::Syntax {
            (ok, log) = ctx.stats.time("compile ok", || ctx.compile(hs, &cpp, &obj, &uuids, pch, Mode::Full))?;
        }
        if !ok {
            if variant == 0 {
                log0 = Some(log);
            } else {
                other_log.get_or_insert(log);
            }
            continue;
        }
        let dll = work.join("tu.dll");
        ctx.stats.time("link", || ctx.link(&obj, pch, &dll))?;
        let contents = ctx.stats.time("read pdb", || pdbread::read_pdb(&dll.with_extension("pdb")))?;
        let (guids, _) = ctx.stats.time("read guids", || pdbread::read_guids(&dll, &contents.data))?;
        let mut uuids = read_uuid_list(&uuids)?;
        if let Some(p) = pch {
            uuids.extend(p.uuids.iter().cloned());
        }
        return Ok(Ok(UnitOut { variant, contents, guids, uuids }));
    }
    // Report the error from the plain prelude: it is the most telling one.
    Ok(Err(log0.or(other_log).unwrap_or_default()))
}

/// Compile a batch of header indices; on failure split it in half and retry each half,
/// down to single headers (which then try every prelude variant).
/// Returns (header indices, result) per unit that was finally compiled.
fn compile_batch(
    ctx: &Ctx,
    headers: &[Header],
    idx: &[usize],
    work_root: &Path,
    memo: &HashMap<String, usize>,
    known_bad: &HashSet<String>,
    sink: &(dyn Fn(&[usize], Result<std::result::Result<UnitOut, String>>) + Sync),
) {
    let hs: Vec<&Header> = idx.iter().map(|&i| &headers[i]).collect();
    if idx.len() == 1 {
        let all: Vec<usize> = if known_bad.contains(&hs[0].rel) { vec![0] } else { (0..ctx.preludes.len()).collect() };
        let first = memo.get(&hs[0].rel).copied().filter(|&v| v < all.len()).unwrap_or(0);
        let work = work_root.join(&hs[0].key);
        let r = compile_unit(ctx, &hs, &work, &all, first);
        sink(idx, r);
        cleanup(&work, ctx.keep);
        return;
    }
    let work = work_root.join(format!("batch_{}_{}", hs[0].key, idx.len()));
    match compile_unit(ctx, &hs, &work, &[0], 0) {
        Ok(Ok(out)) => {
            eprintln!("batch of {} headers compiled", idx.len());
            sink(idx, Ok(Ok(out)));
            cleanup(&work, ctx.keep);
        }
        other => {
            if let Ok(Err(log)) = &other {
                let _ = fs::write(work.join("tu.log"), log);
            }
            eprintln!("batch of {} headers failed ({}); splitting", idx.len(), match &other {
                Ok(Err(log)) => first_error(log),
                Err(e) => format!("{e:#}"),
                Ok(Ok(_)) => unreachable!(),
            });
            let (a, b) = idx.split_at(idx.len() / 2);
            rayon::join(
                || compile_batch(ctx, headers, a, work_root, memo, known_bad, sink),
                || compile_batch(ctx, headers, b, work_root, memo, known_bad, sink),
            );
        }
    }
}

fn cleanup(work: &Path, keep: bool) {
    if keep {
        return;
    }
    for f in ["tu.obj", "tu.dll", "tu.pdb", "tu.lib", "tu.exp"] {
        let _ = fs::remove_file(work.join(f));
    }
}

/// WinRT namespace headers (MIDL-generated from metadata, include-guarded, mutually
/// compatible) are compiled together: each one alone re-parses ~100 dependent namespace
/// headers, so batching them cuts their cost by well over an order of magnitude.
fn is_batchable(h: &Header) -> bool {
    h.rel.strip_prefix("winrt/").is_some_and(|n| n.to_ascii_lowercase().starts_with("windows."))
}

/// The plugin's output: (name, guid, tag) per line "guid\tname\ttag". The GUID is as the header spells
/// it, which may be braced (PerceptionDevice.h).
fn read_uuid_list(path: &Path) -> Result<Vec<(String, String, String)>> {
    Ok(fs::read_to_string(path)
        .with_context(|| format!("plugin output {}", path.display()))?
        .lines()
        .filter_map(|l| {
            let mut f = l.split('\t');
            let g = commie_core::guid::parse(f.next()?)?;
            Some((f.next()?.to_string(), g, f.next()?.to_string()))
        })
        .collect())
}

/// Build the commie-uuids clang plugin (source embedded in this binary) against the
/// installed clang, so it always matches the compiler that loads it.
fn build_plugin(dir: &Path) -> Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let src = dir.join("commie_uuids.cpp");
    fs::write(&src, include_str!("../../plugin/commie_uuids.cpp"))?;
    let so = dir.join("commie_uuids.so");
    let flags = Command::new("llvm-config").arg("--cxxflags").output().context("llvm-config (install llvm-devel)")?;
    let flags = String::from_utf8(flags.stdout)?;
    let o = Command::new("clang++")
        .args(["-shared", "-fPIC", "-O2"])
        .args(flags.split_whitespace())
        .arg(&src)
        .arg("-o")
        .arg(&so)
        .output()
        .context("clang++")?;
    if !o.status.success() {
        bail!("building clang plugin failed (needs clang-devel):\n{}", String::from_utf8_lossy(&o.stderr));
    }
    Ok(so)
}

/// 0: plain. 1: plain without INITGUID (headers whose GUIDs collide when instantiated twice).
/// 2/3: the same with common prerequisites that many headers expect their includer to supply.
/// 4/5: rich plus ATL (headers built on CComPtr / ATL_NO_VTABLE). 6: rich plus cor.h.
fn preludes(ntddi: &str) -> Vec<String> {
    let ver = version(ntddi);
    // windows.h defines GetCurrentTime as a macro, which breaks the XAML ABI headers.
    let plain = "#include <windows.h>\n#undef GetCurrentTime\n";
    let atl = "#include <atlbase.h>\n#include <atlcom.h>\n";
    let rich = concat!(
        "#define SECURITY_WIN32\n",
        "#include <winsock2.h>\n#include <ws2tcpip.h>\n#include <windows.h>\n#undef GetCurrentTime\n",
        "#include <ole2.h>\n#include <richedit.h>\n#include <devpropdef.h>\n#include <lm.h>\n#include <winternl.h>\n#include <gdiplus.h>\n",
        "#include <strmif.h>\n#include <d3d9.h>\n#include <ks.h>\n#include <ksmedia.h>\n#include <wsdapi.h>\n",
        "#include <eaptypes.h>\n#include <mprapi.h>\n#include <qos.h>\n#include <sspi.h>\n",
        "#define OUR_GUID_ENTRY(name,l,w1,w2,b1,b2,b3,b4,b5,b6,b7,b8) DEFINE_GUID(name,l,w1,w2,b1,b2,b3,b4,b5,b6,b7,b8);\n",
    );
    vec![
        format!("#define INITGUID\n{ver}{plain}"),
        format!("{ver}{plain}"),
        format!("#define INITGUID\n{ver}{rich}"),
        format!("{ver}{rich}"),
        format!("#define INITGUID\n{ver}{rich}{atl}"),
        format!("{ver}{rich}{atl}"),
        // .NET metadata headers (corprof.h, cordebug.h, ...) expect cor.h first.
        format!("#define INITGUID\n{ver}{rich}#include <cor.h>\n"),
    ]
}

fn version(ntddi: &str) -> String {
    format!("#define _WIN32_WINNT 0x0A00\n#define NTDDI_VERSION {ntddi}\n#define WINVER 0x0A00\n")
}

/// Kernel mode, as a driver compiles: 0 and 1 with `ntddk.h`, with and without INITGUID; 2 and
/// 3 with `ntifs.h` (file systems' and filters'), which must come first.
fn kernel_preludes(ntddi: &str) -> Vec<String> {
    let ver = format!("#define _AMD64_ 1\n{}", version(ntddi));
    ["ntddk.h", "ntifs.h"]
        .iter()
        .flat_map(|h| [format!("#define INITGUID\n{ver}#include <{h}>\n"), format!("{ver}#include <{h}>\n")])
        .collect()
}

pub fn run(cfg: &Cfg) -> Result<()> {
    let inc = fs::canonicalize(cfg.sysroot.join("sdk/include"))?;
    let sysroot = fs::canonicalize(&cfg.sysroot)?;
    let ntddi = latest_ntddi(&inc)?;
    eprintln!("NTDDI_VERSION = {ntddi}");
    let netfx = cfg.netfx.as_deref().map(fs::canonicalize).transpose()?;
    let wdk = cfg.wdk.as_ref().map(Wdk::new).transpose()?;
    let (roots, dirs, flags, preludes): (_, Vec<PathBuf>, &[&str], _) = if cfg.kernel {
        let w = wdk.as_ref().ok_or_else(|| anyhow!("kernel-mode headers need the WDK"))?;
        let roots = vec![Root { prefix: "wdk/km", dir: w.km.clone(), only: "" }, Root { prefix: "wdk/shared", dir: w.shared.clone(), only: "" }];
        let dirs = vec![w.km.join("crt"), w.km.clone(), w.shared.clone(), inc.join("shared")];
        (roots, dirs, &["/kernel"], kernel_preludes(&ntddi))
    } else {
        let mut dirs = vec![sysroot.join("crt/include"), inc.join("ucrt"), inc.join("um"), inc.join("shared"), inc.join("winrt")];
        dirs.extend(netfx.clone());
        // After the SDK's: the WDK only adds headers.
        if let Some(w) = &wdk {
            dirs.extend([w.um.clone(), w.shared.clone()]);
            dirs.extend(w.umdf.clone());
        }
        (roots(&inc, &sysroot, netfx.as_deref(), wdk.as_ref()), dirs, &["/EHsc"], preludes(&ntddi))
    };
    let wall = std::time::Instant::now();
    let work_root = std::path::absolute(&cfg.work)?;
    // The plugin first: PCH builds run it too, to list the prelude's uuids.
    let plugin = build_plugin(&work_root.join("plugin"))?;
    let mut ctx = Ctx { dirs, flags, stats: Stats::default(), preludes, pch: Vec::new(), plugin, keep: cfg.keep };
    ctx.pch = if cfg.pch {
        let dir = work_root.join("pch");
        (0..ctx.preludes.len()).into_par_iter().map(|v| ctx.build_pch(v, &dir)).collect::<Result<_>>()?
    } else {
        (0..ctx.preludes.len()).map(|_| None).collect()
    };
    let ctx = ctx;
    eprintln!("plugin + PCH built in {:.1}s", wall.elapsed().as_secs_f64());
    // Prelude variant that worked for each header last time: tried first.
    let memo: HashMap<String, usize> = fs::read(cfg.work.join("status.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<serde_json::Value>>(&b).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|r| Some((r["header"].as_str()?.to_string(), r["prelude"].as_u64()? as usize)))
        .collect();
    // Headers that failed last time with the same contents and preludes: only the plain
    // variant is tried again (for its error message), not every fallback.
    let prev_fail: HashMap<String, String> = fs::read(cfg.work.join("status.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<serde_json::Value>>(&b).ok())
        .unwrap_or_default()
        .iter()
        .filter_map(|r| Some((r["header"].as_str()?.to_string(), r["fail_key"].as_str()?.to_string())))
        .collect();
    let mut headers = list_headers(&roots)?;
    if let Some(f) = &cfg.filter {
        let f = f.to_ascii_lowercase();
        headers.retain(|h| h.rel.to_ascii_lowercase().contains(&f));
    }
    if let Some(n) = cfg.sample.filter(|&n| n > 1) {
        headers = headers.into_iter().step_by(n).collect();
    }
    eprintln!("{} headers", headers.len());
    let prelude_hash = Sha256::digest(ctx.preludes.concat().as_bytes());
    let fail_keys: HashMap<String, String> = headers
        .par_iter()
        .map(|h| {
            let mut d = Sha256::new();
            d.update(prelude_hash);
            d.update(prerequisites::of(&h.rel));
            d.update([prerequisites::cpp20(&h.rel) as u8]);
            d.update(fs::read(&h.abs).unwrap_or_default());
            (h.rel.clone(), hex::encode(d.finalize()))
        })
        .collect();
    let known_bad: HashSet<String> =
        headers.iter().filter(|h| prev_fail.get(&h.rel).is_some_and(|k| fail_keys.get(&h.rel) == Some(k))).map(|h| h.rel.clone()).collect();
    if !known_bad.is_empty() {
        eprintln!("{} headers failed last time unchanged: trying only the plain prelude", known_bad.len());
    }

    // Units: the WinRT batch first (longest job), then every other header on its own.
    let batch: Vec<usize> = (0..headers.len()).filter(|&i| cfg.batch && is_batchable(&headers[i])).collect();
    let mut units: Vec<Vec<usize>> = Vec::new();
    if !batch.is_empty() {
        units.push(batch.clone());
    }
    units.extend((0..headers.len()).filter(|i| !batch.contains(i)).map(|i| vec![i]));

    let canon_cache = Mutex::new(HashMap::<String, Option<PathBuf>>::new());
    let canon = |s: &str| -> Option<PathBuf> {
        let mut c = canon_cache.lock().unwrap();
        c.entry(s.to_string()).or_insert_with(|| fs::canonicalize(s).ok()).clone()
    };
    let header_idx: HashMap<PathBuf, usize> = headers.iter().enumerate().map(|(i, h)| (h.abs.clone(), i)).collect();

    // Merged as units finish. A type is owned by the unit containing its defining header
    // (rank 0), else by the lowest-numbered header's unit that saw it (rank 1).
    struct Merge {
        /// name -> ((rank, header idx), type)
        types: HashMap<String, ((u8, usize), VType)>,
        /// per header: Ok(variant) / Err(message), GUID constants, uuid count
        status: Vec<Option<(std::result::Result<usize, String>, Vec<GuidSym>, usize)>>,
        /// (name, guid) -> tag. A name may carry several GUIDs (unrelated declarations in
        /// different headers); all are kept.
        uuids: BTreeMap<(String, String), String>,
    }
    let merge = Mutex::new(Merge {
        types: HashMap::new(),
        status: (0..headers.len()).map(|_| None).collect(),
        uuids: BTreeMap::new(),
    });
    let times = Mutex::new(Vec::<(String, u64)>::new());
    let sink = |idx: &[usize], r: Result<std::result::Result<UnitOut, String>>| {
        let first = idx[0];
        let out = match r {
            Ok(Ok(o)) => o,
            Ok(Err(log)) => {
                let w = work_root.join(&headers[first].key);
                let _ = fs::create_dir_all(&w);
                let _ = fs::write(w.join("tu.log"), &log);
                merge.lock().unwrap().status[first] = Some((Err(first_error(&log)), vec![], 0));
                return;
            }
            Err(e) => {
                merge.lock().unwrap().status[first] = Some((Err(format!("{e:#}")), vec![], 0));
                return;
            }
        };
        let members: HashSet<usize> = idx.iter().copied().collect();
        // Within one TU a name denotes one declaration, so its uuid is unambiguous here.
        let tu_uuid: HashMap<&str, &str> = out.uuids.iter().map(|(n, g, _)| (n.as_str(), g.as_str())).collect();
        let iid = |n: &str| tu_uuid.get(n).map(|g| g.to_string());
        let mut local: Vec<(String, (u8, usize), VType)> = Vec::new();
        for c in &out.contents.classes {
            let def = c.src.as_deref().and_then(&canon).and_then(|p| header_idx.get(&p).copied());
            let rank = match def {
                Some(d) if members.contains(&d) => (0, d),
                _ => (1, first),
            };
            let t = VType {
                name: c.name.clone(),
                file: c.src.as_deref().map(|s| rel_path(&roots, &canon, s)).unwrap_or_default(),
                line: c.line,
                size: c.size,
                guid: iid(&c.name),
                bases: c.bases.clone(),
                base_guids: c.bases.iter().map(|b| iid(b)).collect(),
                methods: c.methods.clone(),
            };
            local.push((t.key(), rank, t));
        }
        let mut m = merge.lock().unwrap();
        for (key, rank, t) in local {
            match m.types.get(&key) {
                Some((r, _)) if *r <= rank => {}
                _ => {
                    m.types.insert(key, (rank, t));
                }
            }
        }
        let n_uuids = out.uuids.len();
        for (n, g, tag) in out.uuids {
            m.uuids.entry((n, g)).or_insert(tag);
        }
        // GUID constants carry no location: attribute them to the unit's first header.
        m.status[first] = Some((Ok(out.variant), out.guids, n_uuids));
        for &i in &idx[1..] {
            m.status[i] = Some((Ok(out.variant), vec![], 0));
        }
    };
    units.par_iter().with_max_len(1).for_each(|u| {
        let t = std::time::Instant::now();
        compile_batch(&ctx, &headers, u, &work_root, &memo, &known_bad, &sink);
        let label = if u.len() > 1 { format!("batch of {} ({}..)", u.len(), headers[u[0]].rel) } else { headers[u[0]].rel.clone() };
        times.lock().unwrap().push((label, t.elapsed().as_millis() as u64));
    });
    if !cfg.keep {
        let _ = fs::remove_dir_all(work_root.join("pch"));
    }

    let m = merge.into_inner().unwrap();
    let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
    for (n, _) in m.uuids.keys() {
        *by_name.entry(n).or_default() += 1;
    }
    let shared: Vec<&str> = by_name.into_iter().filter(|(_, c)| *c > 1).map(|(n, _)| n).collect();
    if !shared.is_empty() {
        eprintln!("{} names are declared with more than one uuid (all kept): {}", shared.len(), shared.join(", "));
    }
    let mut results: Vec<HeaderExtract> = headers
        .iter()
        .zip(m.status)
        .map(|(h, st)| {
            let mut ex = HeaderExtract { header: h.rel.clone(), ..Default::default() };
            match st {
                Some((Ok(v), guids, _)) => {
                    ex.ok = true;
                    ex.variant = Some(v);
                    ex.guids = guids;
                }
                Some((Err(e), _, _)) => ex.error = Some(e),
                None => ex.error = Some("not compiled".into()),
            }
            ex
        })
        .collect();
    for (_, ((_, owner), t)) in m.types {
        results[owner].types.push(t);
    }
    for r in &mut results {
        r.types.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let uuids: Vec<UuidOf> = m.uuids.into_iter().map(|((name, guid), tag)| UuidOf { name, guid, tag }).collect();

    let report = ctx.stats.report(wall.elapsed());
    eprint!("{report}");
    let mut per = times.into_inner().unwrap();
    per.sort_by_key(|x| std::cmp::Reverse(x.1));
    fs::create_dir_all(&cfg.work)?;
    fs::write(
        cfg.work.join("timings.json"),
        serde_json::to_vec_pretty(&serde_json::json!({
            "report": report,
            "units": per.iter().map(|(h, ms)| serde_json::json!({"unit": h, "ms": ms})).collect::<Vec<_>>(),
        }))?,
    )?;
    let facts = aggregate(&cfg.work, &results, uuids, &fail_keys)?;
    let wdk_version = cfg.wdk.as_ref().map(|w| w.version.clone());
    commie_core::save(&cfg.out, &HeaderFacts { sdk_version: cfg.sdk_version.clone(), wdk_version, kernel: cfg.kernel, aw_macros: aw_macros(&inc)?, ..facts })
}

fn first_error(log: &str) -> String {
    log.lines().find(|l| l.contains("error")).unwrap_or("compile failed").chars().take(400).collect()
}

fn rel_path(roots: &[Root], canon: &dyn Fn(&str) -> Option<PathBuf>, s: &str) -> String {
    let p = canon(s).unwrap_or_else(|| PathBuf::from(s));
    let name = p.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
    match roots.iter().find(|r| p.parent() == Some(r.dir.as_path())) {
        Some(r) => format!("{}/{name}", r.prefix),
        None => name,
    }
}

/// Names `X` that headers `#define X XA` / `#define X XW`.
fn aw_macros(inc: &Path) -> Result<Vec<String>> {
    let re = regex::Regex::new(r"(?m)^\s*#\s*define\s+(\w+)\s+(\w+)[AW]\s*$").unwrap();
    let mut set = std::collections::BTreeSet::new();
    for d in ["um", "shared", "winrt", "ucrt"] {
        let Ok(rd) = fs::read_dir(inc.join(d)) else { continue };
        for e in rd.flatten() {
            if !e.file_type().map(|t| t.is_file()).unwrap_or(false) {
                continue;
            }
            let Ok(bytes) = fs::read(e.path()) else { continue };
            let text = String::from_utf8_lossy(&bytes);
            for c in re.captures_iter(&text) {
                if c[1] == c[2] {
                    set.insert(c[1].to_string());
                }
            }
        }
    }
    Ok(set.into_iter().collect())
}

/// One document from the per-header results (each type once), plus a status report.
fn aggregate(work: &Path, results: &[HeaderExtract], uuids: Vec<UuidOf>, fail_keys: &HashMap<String, String>) -> Result<HeaderFacts> {
    let mut types: BTreeMap<String, VType> = BTreeMap::new();
    let mut guids: BTreeMap<String, GuidSym> = BTreeMap::new();
    let mut status = Vec::new();
    for r in results {
        let mut st = serde_json::json!({"header": r.header, "ok": r.ok, "error": r.error, "prelude": r.variant,
            "types": r.types.len(), "guids": r.guids.len()});
        if !r.ok {
            st["fail_key"] = serde_json::json!(fail_keys.get(&r.header));
        }
        status.push(st);
        for t in &r.types {
            types.entry(t.key()).or_insert_with(|| t.clone());
        }
        for g in &r.guids {
            guids.entry(g.name.clone()).or_insert_with(|| g.clone()).seen_in += 1;
        }
    }
    fs::write(work.join("status.json"), serde_json::to_vec_pretty(&status)?)?;
    let ok = results.iter().filter(|r| r.ok).count();
    eprintln!("{ok}/{} headers ok; {} types, {} uuids, {} guid constants", results.len(), types.len(), uuids.len(), guids.len());
    Ok(HeaderFacts { types: types.into_values().collect(), uuids, guids: guids.into_values().collect(), ..Default::default() })
}
