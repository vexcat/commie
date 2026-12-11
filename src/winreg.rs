//! COM and WinRT registrations from a `win-extract` corpus.
//!
//! Component manifests carry the registry keys each component writes. We keep
//! the newest version of every component (name, arch, language), read the
//! Classes keys (CLSID, Interface, TypeLib, AppID) and the WinRT activation
//! keys, and attribute each registration to its component and to the optional
//! features / capabilities that contain the component.
use anyhow::{Context, Result};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Serialize, Deserialize, Default)]
pub struct WinReg {
    pub build: String,
    pub editions: Vec<String>,
    pub components: Vec<Comp>,
    pub features: Vec<Feature>,
    pub interfaces: BTreeMap<String, Vec<RegIface>>,
    pub classes: BTreeMap<String, Vec<RegClass>>,
    pub typelibs: BTreeMap<String, Vec<RegTlb>>,
    pub appids: BTreeMap<String, Vec<RegAppId>>,
    pub winrt: BTreeMap<String, Vec<RegWinrt>>,
    /// Canonical path (see `canon`) of every server/typelib file a
    /// registration names, to the components that ship a file there.
    pub files: BTreeMap<String, Vec<u32>>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Comp {
    pub id: String,
    pub name: String,
    pub version: String,
    pub arch: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub lang: String,
    /// Indexes into `WinReg::editions` (1-based WIM image numbers - 1).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub editions: Vec<u32>,
    /// FOD cabs carrying it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fod: Vec<String>,
    /// Features containing it; empty when it's part of the base install.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub features: Vec<u32>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Feature {
    /// `feature` (optional feature, DISM name), `capability` (FOD), or `fod`
    /// (a FOD cab package that declares no capability).
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
pub struct RegIface {
    pub bits: u8,
    pub comp: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_stub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_stub16: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub num_methods: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typelib: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typelib_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub async_iid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_iid: Option<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
pub struct RegClass {
    pub bits: u8,
    pub comp: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inproc: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub progid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vi_progid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typelib: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub appid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub treat_as: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
pub struct RegTlb {
    pub bits: u8,
    pub comp: u32,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub helpdir: Option<String>,
    /// (lcid, platform, path)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<(String, String, String)>,
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
pub struct RegAppId {
    pub bits: u8,
    pub comp: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_parameters: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dll_surrogate: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_as: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exes: Vec<String>,
}

#[derive(Serialize, Deserialize, Default, Clone, PartialEq)]
pub struct RegWinrt {
    pub bits: u8,
    pub comp: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dll: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threading: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe: Option<String>,
}

/// Lowercase GUID without braces, if `s` is a braced or bare GUID.
pub fn guid(s: &str) -> Option<String> {
    let t = s.trim().trim_start_matches('{').trim_end_matches('}');
    let ok = t.len() == 36
        && t.char_indices().all(|(i, c)| if [8, 13, 18, 23].contains(&i) { c == '-' } else { c.is_ascii_hexdigit() });
    ok.then(|| t.to_ascii_lowercase())
}

/// Expand manifest `$(runtime.*)` variables into the usual environment form.
fn expand(s: &str, bits: u8) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find("$(") {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find(')') else { break };
        let var = rest[i + 2..i + j].to_ascii_lowercase();
        let sys = if bits == 32 { "%SystemRoot%\\SysWOW64" } else { "%SystemRoot%\\System32" };
        let pf = if bits == 32 { "%ProgramFiles(x86)%" } else { "%ProgramFiles%" };
        let cf = if bits == 32 { "%CommonProgramFiles(x86)%" } else { "%CommonProgramFiles%" };
        let rep = match var.as_str() {
            "runtime.system32" => sys.to_string(),
            "runtime.windows" => "%SystemRoot%".into(),
            "runtime.wbem" => format!("{sys}\\wbem"),
            "runtime.drivers" => "%SystemRoot%\\System32\\drivers".into(),
            "runtime.programfiles" => pf.into(),
            "runtime.programfilesx86" => "%ProgramFiles(x86)%".into(),
            "runtime.commonfiles" => cf.into(),
            "runtime.bootdrive" | "runtime.systemdrive" => "%SystemDrive%".into(),
            "runtime.programdata" => "%ProgramData%".into(),
            "runtime.fonts" => "%SystemRoot%\\Fonts".into(),
            "runtime.inf" => "%SystemRoot%\\INF".into(),
            "runtime.help" => "%SystemRoot%\\Help".into(),
            _ => rest[i..i + j + 1].to_string(),
        };
        out.push_str(&rep);
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    out
}

/// Canonical lowercase form of a server path, for matching registrations to
/// the files components ship.  Bare names resolve to the system directory.
pub fn canon(path: &str, bits: u8) -> String {
    let mut p = path.trim().to_string();
    if let Some(q) = p.strip_prefix('"') {
        p = q.split('"').next().unwrap_or("").to_string();
    } else if let Some(i) = p.to_ascii_lowercase().find(".exe ") {
        p.truncate(i + 4);
    }
    let mut l = p.to_ascii_lowercase().replace('/', "\\");
    for (from, to) in [
        ("%windir%", "%systemroot%"),
        ("c:\\windows", "%systemroot%"),
        ("%systemdrive%\\windows", "%systemroot%"),
        ("c:\\program files (x86)", "%programfiles(x86)%"),
        ("c:\\program files", "%programfiles%"),
        ("%programw6432%", "%programfiles%"),
    ] {
        if let Some(r) = l.strip_prefix(from) {
            l = format!("{to}{r}");
        }
    }
    // A 32-bit process sees the WOW64 views of these.
    if bits == 32 {
        for (from, to) in [
            ("%systemroot%\\system32", "%systemroot%\\syswow64"),
            ("%commonprogramfiles%", "%commonprogramfiles(x86)%"),
            ("%programfiles%", "%programfiles(x86)%"),
        ] {
            if let Some(r) = l.strip_prefix(from) {
                l = format!("{to}{r}");
            }
        }
    }
    if !l.contains('\\') {
        l = format!("{}\\{l}", if bits == 32 { "%systemroot%\\syswow64" } else { "%systemroot%\\system32" });
    }
    while l.contains("\\\\") {
        l = l.replace("\\\\", "\\");
    }
    l
}

fn attr<'a>(n: roxmltree::Node<'a, '_>, a: &str) -> &'a str {
    n.attribute(a).unwrap_or("")
}

/// (name, arch, language, token), lowercased: identity without version.
type Ident = (String, String, String, String);

fn ident(n: roxmltree::Node) -> Ident {
    let lang = attr(n, "language").to_ascii_lowercase();
    (
        attr(n, "name").to_ascii_lowercase(),
        attr(n, "processorArchitecture").to_ascii_lowercase(),
        if lang == "neutral" || lang == "*" { String::new() } else { lang },
        attr(n, "publicKeyToken").to_ascii_lowercase(),
    )
}

fn ver(v: &str) -> Vec<u32> {
    v.split('.').map(|x| x.parse().unwrap_or(0)).collect()
}

fn child<'a, 'i>(n: roxmltree::Node<'a, 'i>, tag: &str) -> Option<roxmltree::Node<'a, 'i>> {
    n.children().find(|c| c.has_tag_name(tag))
}

/// One component manifest, reduced to what we need.
struct Manifest {
    id: String,
    ident: Ident,
    name: String,
    version: String,
    arch: String,
    lang: String,
    /// `install` dependencies (deployment components list their members so).
    deps: Vec<Ident>,
    files: Vec<String>,
    /// (destinationPath, name) of each installed file.
    file_names: Vec<(String, String)>,
    /// (key path, values (name, type, value))
    keys: Vec<(String, Vec<(String, String, String)>)>,
}

fn read_manifest(path: &Path) -> Result<Option<Manifest>> {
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
        files: Vec::new(),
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
                    m.files.push(format!("{}\\{}", dir.trim_end_matches('\\'), attr(n, "name")));
                    m.file_names.push((dir.to_string(), attr(n, "name").to_string()));
                }
            }
            "registryKeys" => {
                for k in n.children().filter(|k| k.has_tag_name("registryKey")) {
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

/// Strip a Classes root; returns (bits override, rest).
fn classes_rel(key: &str) -> Option<(bool, &str)> {
    let l = key.to_ascii_lowercase();
    for root in ["hkey_classes_root\\", "hkey_local_machine\\software\\classes\\", "hkey_local_machine\\software\\wow6432node\\classes\\"] {
        if l.starts_with(root) {
            let mut wow = root.contains("wow6432node");
            let mut rest = &key[root.len()..];
            if rest.to_ascii_lowercase().starts_with("wow6432node\\") {
                wow = true;
                rest = &rest[12..];
            }
            return Some((wow, rest));
        }
    }
    None
}

fn winrt_rel(key: &str) -> Option<(&'static str, &str)> {
    let l = key.to_ascii_lowercase();
    for (kind, root) in [
        ("class", "hkey_local_machine\\software\\microsoft\\windowsruntime\\activatableclassid\\"),
        ("server", "hkey_local_machine\\software\\microsoft\\windowsruntime\\server\\"),
    ] {
        if l.starts_with(root) {
            return Some((kind, &key[root.len()..]));
        }
    }
    None
}

fn set(f: &mut Option<String>, v: &str) {
    if !v.is_empty() && f.is_none() {
        *f = Some(v.to_string());
    }
}

fn dword(t: &str, v: &str) -> String {
    if t == "REG_DWORD" {
        if let Some(h) = v.strip_prefix("0x").or_else(|| v.strip_prefix("0X")) {
            if let Ok(n) = u32::from_str_radix(h, 16) {
                return n.to_string();
            }
        }
    }
    v.to_string()
}

#[derive(Default)]
struct Regs {
    interfaces: BTreeMap<String, RegIface>,
    classes: BTreeMap<String, RegClass>,
    typelibs: BTreeMap<(String, String), RegTlb>,
    appids: BTreeMap<String, RegAppId>,
    winrt: BTreeMap<String, RegWinrt>,
    servers: BTreeMap<String, String>,
}

/// Interpret one manifest's keys.  Values with the same object across keys
/// accumulate into one record; `bits` is per manifest (WOW6432Node keys in a
/// 64-bit component are rare and folded into the 32-bit view).
fn interpret(m: &Manifest, comp: u32) -> (u8, Regs) {
    let wow = m.keys.iter().any(|(k, _)| classes_rel(k).is_some_and(|(w, _)| w));
    let bits: u8 = if wow || matches!(m.arch.as_str(), "wow64" | "x86") { 32 } else { 64 };
    let mut r = Regs::default();
    for (key, vals) in &m.keys {
        let val = |name: &str| -> String {
            vals.iter()
                .find(|(n, _, _)| n.eq_ignore_ascii_case(name))
                .map(|(_, t, v)| if t == "REG_EXPAND_SZ" || t == "REG_SZ" { expand(v, bits) } else { dword(t, v) })
                .unwrap_or_default()
        };
        if let Some((kind, rest)) = winrt_rel(key) {
            let name = rest.trim_end_matches('\\');
            if name.contains('\\') {
                continue;
            }
            if kind == "class" {
                let e = r.winrt.entry(name.to_string()).or_insert_with(|| RegWinrt { comp, ..Default::default() });
                set(&mut e.dll, &val("DllPath"));
                set(&mut e.activation, &val("ActivationType"));
                set(&mut e.threading, &val("Threading"));
                set(&mut e.trust, &val("TrustLevel"));
                set(&mut e.server, &val("Server"));
            } else {
                r.servers.insert(name.to_string(), val("ExePath"));
            }
            continue;
        }
        let Some((_, rest)) = classes_rel(key) else { continue };
        let segs: Vec<&str> = rest.trim_end_matches('\\').split('\\').collect();
        let lower: Vec<String> = segs.iter().map(|s| s.to_ascii_lowercase()).collect();
        let def = val("");
        match lower.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
            ["clsid", g, tail @ ..] => {
                let Some(g) = guid(g) else { continue };
                let e = r.classes.entry(g).or_insert_with(|| RegClass { comp, ..Default::default() });
                match tail {
                    [] => {
                        set(&mut e.name, &def);
                        set(&mut e.appid, &val("AppID"));
                    }
                    ["inprocserver32"] => {
                        set(&mut e.inproc, &def);
                        set(&mut e.threading, &val("ThreadingModel"));
                    }
                    ["localserver32"] => set(&mut e.local, &def),
                    ["inprochandler32"] => set(&mut e.handler, &def),
                    ["progid"] => set(&mut e.progid, &def),
                    ["versionindependentprogid"] => set(&mut e.vi_progid, &def),
                    ["typelib"] => set(&mut e.typelib, &def),
                    ["treatas"] => set(&mut e.treat_as, &def),
                    ["implemented categories", cat] => {
                        if let Some(c) = guid(cat) {
                            if !e.categories.contains(&c) {
                                e.categories.push(c);
                            }
                        }
                    }
                    _ => {}
                }
            }
            ["interface", g, tail @ ..] => {
                let Some(g) = guid(g) else { continue };
                let e = r.interfaces.entry(g).or_insert_with(|| RegIface { comp, ..Default::default() });
                match tail {
                    [] => set(&mut e.name, &def),
                    ["proxystubclsid32"] => set(&mut e.proxy_stub, &def),
                    ["proxystubclsid"] => set(&mut e.proxy_stub16, &def),
                    ["nummethods"] => set(&mut e.num_methods, &def),
                    ["typelib"] => {
                        set(&mut e.typelib, &def);
                        set(&mut e.typelib_version, &val("Version"));
                    }
                    ["baseinterface"] => set(&mut e.base, &def),
                    ["asynchronousinterface"] => set(&mut e.async_iid, &def),
                    ["synchronousinterface"] => set(&mut e.sync_iid, &def),
                    _ => {}
                }
            }
            ["typelib", g, v, tail @ ..] => {
                let Some(g) = guid(g) else { continue };
                let e = r.typelibs.entry((g, v.to_string())).or_insert_with(|| RegTlb { comp, version: v.to_string(), ..Default::default() });
                match tail {
                    [] => set(&mut e.name, &def),
                    ["flags"] => set(&mut e.flags, &def),
                    ["helpdir"] => set(&mut e.helpdir, &def),
                    [lcid, plat] if !def.is_empty() => e.files.push((lcid.to_string(), plat.to_string(), def.clone())),
                    _ => {}
                }
            }
            ["appid", a] => {
                if let Some(g) = guid(a) {
                    let e = r.appids.entry(g).or_insert_with(|| RegAppId { comp, ..Default::default() });
                    set(&mut e.name, &def);
                    set(&mut e.local_service, &val("LocalService"));
                    set(&mut e.service_parameters, &val("ServiceParameters"));
                    set(&mut e.dll_surrogate, &val("DllSurrogate"));
                    set(&mut e.run_as, &val("RunAs"));
                } else if let Some(g) = guid(&val("AppID")) {
                    let e = r.appids.entry(g).or_insert_with(|| RegAppId { comp, ..Default::default() });
                    e.exes.push(segs[1].to_string());
                }
            }
            _ => {}
        }
    }
    let fix = |o: &mut Option<String>| {
        if let Some(g) = o.as_deref().and_then(guid) {
            *o = Some(g);
        }
    };
    for e in r.interfaces.values_mut() {
        e.bits = bits;
        for f in [&mut e.proxy_stub, &mut e.proxy_stub16, &mut e.typelib, &mut e.base, &mut e.async_iid, &mut e.sync_iid] {
            fix(f);
        }
    }
    for e in r.classes.values_mut() {
        e.bits = bits;
        for f in [&mut e.typelib, &mut e.appid, &mut e.treat_as] {
            fix(f);
        }
    }
    for e in r.typelibs.values_mut() {
        e.bits = bits;
    }
    for e in r.appids.values_mut() {
        e.bits = bits;
    }
    for e in r.winrt.values_mut() {
        e.bits = bits;
        if let Some(s) = &e.server {
            e.exe = r.servers.get(s).filter(|x| !x.is_empty()).cloned();
        }
    }
    (bits, r)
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

/// Newest version of every component (name, arch, language, token).
fn current_manifests(corpus: &Path) -> Result<Vec<Manifest>> {
    let mdir = corpus.join("manifests");
    let paths: Vec<_> = fs::read_dir(&mdir)?.map(|e| e.map(|e| e.path())).collect::<Result<_, _>>()?;
    let mut manifests: Vec<Manifest> = paths.par_iter().map(|p| read_manifest(p)).collect::<Result<Vec<_>>>()?.into_iter().flatten().collect();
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
    pub file: std::path::PathBuf,
}

/// Every file of every current component, in component order.
pub fn current_files(corpus: &Path) -> Result<Vec<CompFile>> {
    let mut out = Vec::new();
    for m in current_manifests(corpus)? {
        let bits = if matches!(m.arch.as_str(), "wow64" | "x86") { 32 } else { 64 };
        for (dest, name) in &m.file_names {
            out.push(CompFile {
                comp: m.id.clone(),
                arch: m.arch.clone(),
                path: canon(&expand(&format!("{}\\{name}", dest.trim_end_matches('\\')), bits), bits),
                file: corpus.join("components").join(&m.id).join(name.replace('\\', "/")),
            });
        }
    }
    Ok(out)
}

pub fn run(corpus: &Path, out: &Path) -> Result<()> {
    let index: Index = serde_json::from_slice(&fs::read(corpus.join("index.json"))?)?;
    let manifests = current_manifests(corpus)?;
    let by_ident: HashMap<Ident, usize> = manifests.iter().enumerate().map(|(i, m)| (m.ident.clone(), i)).collect();

    // Feature labels: walk the package graph from roots; a component gets the
    // labels of all paths to it, or none if any path is unlabelled (base).
    let (pkgs, referenced, finfo) = read_packages(&corpus.join("packages"), &index)?;
    let mut features: Vec<Feature> = Vec::new();
    let mut feat_idx: HashMap<Feature, u32> = HashMap::new();
    let mut labels: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); manifests.len()];
    let mut base = vec![false; manifests.len()];
    let mut seen: HashSet<(Ident, Option<u32>)> = HashSet::new();
    let mut stack: Vec<(Ident, Option<u32>)> = Vec::new();
    let mut intern = |f: Feature, features: &mut Vec<Feature>| -> u32 {
        *feat_idx.entry(f.clone()).or_insert_with(|| {
            features.push(f);
            features.len() as u32 - 1
        })
    };
    let mut roots: Vec<&Ident> = pkgs.keys().filter(|k| !referenced.contains(*k)).collect();
    roots.sort();
    for r in roots {
        if pkgs[r].neutral {
            continue;
        }
        stack.push((r.clone(), None));
    }
    while let Some((id, label)) = stack.pop() {
        if !seen.insert((id.clone(), label)) {
            continue;
        }
        let Some(p) = pkgs.get(&id) else { continue };
        let mut label = label;
        if label.is_none() {
            if let Some(c) = &p.capability {
                label = Some(intern(Feature { kind: "capability".into(), name: c.clone(), display: None }, &mut features));
            } else if p.fod {
                label = Some(intern(Feature { kind: "fod".into(), name: id.0.clone(), display: None }, &mut features));
            }
        }
        for (ul, ps, cs) in &p.updates {
            let l = match (label, ul) {
                (None, Some(f)) => Some(intern(f.clone(), &mut features)),
                (l, _) => l,
            };
            for c in ps {
                stack.push((c.clone(), l));
            }
            // Components, then the members of deployment components.
            let mut todo: Vec<Ident> = cs.clone();
            let mut visited = HashSet::new();
            while let Some(c) = todo.pop() {
                let Some(&i) = by_ident.get(&c) else { continue };
                if !visited.insert(i) {
                    continue;
                }
                match l {
                    Some(f) => {
                        labels[i].insert(f);
                    }
                    None => base[i] = true,
                }
                todo.extend(manifests[i].deps.iter().cloned());
            }
        }
    }

    // A component shared by many features (IIS's common bits are in every IIS
    // feature) is labelled with their lowest common ancestor feature, or else
    // with their top-level features.
    let chain = |name: &str| -> Vec<String> {
        let mut v = vec![name.to_string()];
        while let Some(p) = finfo.get(v.last().unwrap()).and_then(|x| x.1.clone()) {
            if v.contains(&p) {
                break;
            }
            v.push(p);
        }
        v
    };
    for set in labels.iter_mut() {
        let (feats, others): (Vec<u32>, Vec<u32>) = set.iter().partition(|&&f| features[f as usize].kind == "feature");
        if feats.len() <= 3 {
            continue;
        }
        let chains: Vec<Vec<String>> = feats.iter().map(|&f| chain(&features[f as usize].name)).collect();
        let names: BTreeSet<String> = match chains[0].iter().find(|a| chains.iter().all(|c| c.contains(a))) {
            Some(a) => [a.clone()].into(),
            None => chains.iter().map(|c| c.last().unwrap().clone()).collect(),
        };
        *set = others.into_iter().collect();
        for n in names {
            let display = finfo.get(&n).and_then(|x| x.0.clone());
            set.insert(intern(Feature { kind: "feature".into(), name: n, display }, &mut features));
        }
    }

    let mut wr = WinReg {
        build: corpus.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        editions: index.editions.iter().map(|e| e.edition.clone()).collect(),
        ..Default::default()
    };
    let regs: Vec<(u8, Regs)> = manifests.par_iter().map(|m| interpret(m, 0)).collect();
    let mut files_by_path: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, m) in manifests.iter().enumerate() {
        let bits = if matches!(m.arch.as_str(), "wow64" | "x86") { 32 } else { 64 };
        for f in &m.files {
            files_by_path.entry(canon(&expand(f, bits), bits)).or_default().push(i);
        }
    }
    let mut comp_of: HashMap<usize, u32> = HashMap::new();
    let mut add_comp = |i: usize, wr: &mut WinReg| -> u32 {
        *comp_of.entry(i).or_insert_with(|| {
            let m = &manifests[i];
            let mem = index.components.get(&m.id);
            wr.components.push(Comp {
                id: m.id.clone(),
                name: m.name.clone(),
                version: m.version.clone(),
                arch: m.arch.clone(),
                lang: m.lang.clone(),
                editions: mem.map(|x| x.editions.iter().map(|e| e - 1).collect()).unwrap_or_default(),
                fod: mem.map(|x| x.fod.clone()).unwrap_or_default(),
                features: if base[i] { Vec::new() } else { labels[i].iter().copied().collect() },
            });
            wr.components.len() as u32 - 1
        })
    };
    // Every current component is listed, so other passes (proxy/stub scan) can refer to any.
    for i in 0..manifests.len() {
        add_comp(i, &mut wr);
    }
    let mut wanted: BTreeMap<String, ()> = BTreeMap::new();
    for (i, (bits, r)) in regs.into_iter().enumerate() {
        let empty = r.interfaces.is_empty() && r.classes.is_empty() && r.typelibs.is_empty() && r.appids.is_empty() && r.winrt.is_empty();
        if empty {
            continue;
        }
        let c = add_comp(i, &mut wr);
        for (g, mut e) in r.interfaces {
            e.comp = c;
            wr.interfaces.entry(g).or_default().push(e);
        }
        for (g, mut e) in r.classes {
            e.comp = c;
            for p in [&e.inproc, &e.local, &e.handler].into_iter().flatten() {
                wanted.insert(canon(p, bits), ());
            }
            wr.classes.entry(g).or_default().push(e);
        }
        for ((g, _), mut e) in r.typelibs {
            e.comp = c;
            for (_, plat, p) in &e.files {
                wanted.insert(canon(p, if plat.eq_ignore_ascii_case("win32") { 32 } else { 64 }), ());
            }
            wr.typelibs.entry(g).or_default().push(e);
        }
        for (g, mut e) in r.appids {
            e.comp = c;
            wr.appids.entry(g).or_default().push(e);
        }
        for (n, mut e) in r.winrt {
            e.comp = c;
            for p in [&e.dll, &e.exe].into_iter().flatten() {
                wanted.insert(canon(p, 64), ());
            }
            wr.winrt.entry(n).or_default().push(e);
        }
    }
    for p in wanted.into_keys() {
        if let Some(is) = files_by_path.get(&p) {
            let mut cs: Vec<u32> = is.iter().map(|&i| add_comp(i, &mut wr)).collect();
            cs.sort();
            cs.dedup();
            wr.files.insert(p, cs);
        }
    }
    wr.features = features;
    let unresolved = wr.classes.values().flatten().filter(|c| c.inproc.as_ref().is_some_and(|p| !wr.files.contains_key(&canon(p, c.bits)))).count();
    eprintln!(
        "{} interfaces, {} classes, {} typelibs, {} appids, {} winrt classes; {} components, {} features; {} server files resolved, {} inproc servers unresolved",
        wr.interfaces.len(),
        wr.classes.len(),
        wr.typelibs.len(),
        wr.appids.len(),
        wr.winrt.len(),
        wr.components.len(),
        wr.features.len(),
        wr.files.len(),
        unresolved
    );
    fs::create_dir_all(out.parent().unwrap())?;
    fs::write(out, serde_json::to_vec(&wr)?)?;
    Ok(())
}
