//! Merge extractor outputs into entities and write compressed static assets.
//!
//! Layout under `<out>/data/`:
//!   meta.json                 counts, batch boundaries, chunk sizes (uncompressed, small)
//!   e/<n>.json.gz             entity batches: array of entity objects, ids batch_starts[n]..
//!   c/<n>.json.gz             name catalog chunks: [[name, kind, entity_id], ...]
//!   g/<xx>.json.gz            GUID index: { "guid": [entity_id, ...] }, xx = first 2 hex chars
//!   n/<xx>.json.gz            exact-name index: { "lowercase name": [entity_id, ...] }, xx = fnv1a & 0xff
//!   t/<hex>.json.gz           trigram index: { "tri": [delta-encoded name ids] },
//!                             file = hex of the trigram's first two bytes

use crate::model::VType;
use anyhow::{Context, Result};
use flate2::{Compression, write::GzEncoder};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;

pub struct Cfg<'a> {
    pub sdk: &'a Path,
    pub winmd: &'a Path,
    /// Type library extract (`commie tlb`); skipped if missing.
    pub tlb: &'a Path,
    /// Windows registrations (`commie win-reg`); skipped if missing.
    pub winreg: &'a Path,
    /// Proxy/stub tables (`commie win-proxy`); skipped if absent.
    pub proxy: &'a Path,
    /// ATL classes (`commie win-impl`); skipped if absent.
    pub implementations: &'a Path,
    pub queries: &'a Path,
    /// Evidence for IIDs' names (`commie win-names`); skipped if absent.
    pub names: &'a Path,
    pub out: &'a Path,
    pub web: &'a Path,
    /// SDK include dir, scanned for A/W name macros.
    pub include: &'a Path,
    pub sdk_version: String,
}

/// Names `X` that windows.h-style headers `#define X XA` / `#define X XW`. Without UNICODE the
/// preprocessor renames COM methods called `X` to `XA` (e.g. `GetObject`); undo that.
fn aw_macros(inc: &Path) -> Result<std::collections::HashSet<String>> {
    let re = regex::Regex::new(r"(?m)^\s*#\s*define\s+(\w+)\s+(\w+)[AW]\s*$").unwrap();
    let mut set = std::collections::HashSet::new();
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
    Ok(set)
}

#[derive(Deserialize)]
struct SdkDoc {
    types: Vec<VType>,
    /// Every `__declspec(uuid)` record; a name may appear with several GUIDs.
    uuids: Vec<SdkUuid>,
    guids: Vec<SdkGuid>,
}
#[derive(Deserialize)]
struct SdkUuid {
    name: String,
    guid: String,
    tag: String,
}
#[derive(Deserialize)]
struct SdkGuid {
    name: String,
    guid: String,
    kind: String,
    pid: Option<u32>,
}

#[derive(Deserialize)]
struct WinmdDoc {
    interfaces: Vec<WInterfaceIn>,
    classes: Vec<WClassIn>,
}
// Re-declared for Deserialize (winmd.rs types are Serialize-only).
#[derive(Deserialize)]
struct WInterfaceIn {
    name: String,
    delegate: bool,
    #[serde(default)]
    generic_params: Vec<String>,
    iid: Option<String>,
    #[serde(default)]
    requires: Vec<String>,
    exclusive_to: Option<String>,
    methods: Vec<WMethodIn>,
}
#[derive(Deserialize, Clone)]
struct WMethodIn {
    name: String,
    projected: Option<String>,
    offset: u32,
    ret: String,
    params: Vec<WParamIn>,
}
#[derive(Deserialize, Clone)]
struct WParamIn {
    name: String,
    #[serde(rename = "type")]
    ty: String,
    #[serde(default)]
    out: bool,
}
#[derive(Deserialize)]
struct WClassIn {
    name: String,
    extends: Option<String>,
    default_interface: Option<String>,
    interfaces: Vec<String>,
    #[serde(default)]
    statics: Vec<String>,
    #[serde(default)]
    factories: Vec<String>,
    activatable: bool,
}

/// One page-able record.
pub(crate) struct Entity {
    pub(crate) kind: &'static str,
    pub(crate) name: String,
    /// Extra searchable names (IID_ constants, ABI names, ...).
    pub(crate) aliases: Vec<String>,
    pub(crate) guid: Option<String>,
    pub(crate) body: serde_json::Map<String, Value>,
    /// Method names to index as `Name::Method`.
    pub(crate) methods: Vec<String>,
    /// Names of other entities referenced; resolved to ids at write time.
    pub(crate) links: Vec<String>,
    /// Referenced names whose IID is known (bases): name -> guid, for exact resolution.
    pub(crate) exact: HashMap<String, String>,
}

impl Entity {
    pub(crate) fn new(kind: &'static str, name: String) -> Self {
        Entity { kind, name, aliases: vec![], guid: None, body: Default::default(), methods: vec![], links: vec![], exact: HashMap::new() }
    }
}

const IUNKNOWN: [(&str, &str, &[&str]); 3] = [
    ("QueryInterface", "HRESULT", &["const _GUID&", "void**"]),
    ("AddRef", "unsigned long", &[]),
    ("Release", "unsigned long", &[]),
];
const IINSPECTABLE: [(&str, &str, &[&str]); 3] = [
    ("GetIids", "HRESULT", &["unsigned long*", "_GUID**"]),
    ("GetRuntimeClassName", "HRESULT", &["HSTRING__**"]),
    ("GetTrustLevel", "HRESULT", &["TrustLevel*"]),
];

pub(crate) fn slot(name: &str, offset: u32, from: &str, ret: &str, params: Vec<Value>) -> Value {
    json!({"name": name, "offset": offset, "from": from, "ret": ret, "params": params})
}

/// `ABI::Ns::IFoo<ABI::Ns::Bar *, HSTRING__ *>` -> `Ns.IFoo<Ns.Bar, String>`: the projected
/// spelling that WinRT signatures (from .winmd) use for the same instantiation.
fn abi_instance_to_projected(n: &str) -> Option<String> {
    const PRIMS: &[(&str, &str)] = &[
        ("HSTRING__ *", "String"),
        ("IInspectable *", "Object"),
        ("unsigned long long", "UInt64"),
        ("unsigned short", "UInt16"),
        ("unsigned char", "UInt8"),
        ("unsigned int", "UInt32"),
        ("long long", "Int64"),
        ("_GUID", "Guid"),
        ("double", "Double"),
        ("float", "Single"),
        ("short", "Int16"),
        ("bool", "Boolean"),
        ("int", "Int32"),
    ];
    if !n.starts_with("ABI::") || !n.contains('<') {
        return None;
    }
    let mut out = String::new();
    let mut rest = n;
    let mut at_arg = false;
    while !rest.is_empty() {
        if at_arg {
            let t = rest.trim_start();
            let end = t.find(['<', '>', ',']).unwrap_or(t.len());
            if let Some((_, p)) = PRIMS.iter().find(|(sp, _)| t[..end].trim_end() == *sp) {
                out.push_str(p);
                rest = &t[end..];
                at_arg = false;
                continue;
            }
            rest = t;
            at_arg = false;
        }
        let c = rest.chars().next().unwrap();
        if c == '<' || c == ',' {
            at_arg = true;
        }
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    Some(out.replace("ABI::", "").replace("::", ".").replace(" *", "").replace('*', "").replace(",", ", "))
}

/// `ABI::Windows::Foundation::IAsyncAction` -> `Windows.Foundation.IAsyncAction` (non-generic only).
fn abi_to_dotted(n: &str) -> Option<String> {
    let rest = n.strip_prefix("ABI::")?;
    if rest.contains('<') {
        return None;
    }
    Some(rest.replace("::", "."))
}

pub fn build(cfg: &Cfg) -> Result<()> {
    let sdk: SdkDoc = serde_json::from_slice(&fs::read(cfg.sdk).with_context(|| cfg.sdk.display().to_string())?)?;
    let wm: WinmdDoc = serde_json::from_slice(&fs::read(cfg.winmd).with_context(|| cfg.winmd.display().to_string())?)?;

    let mut sdk = sdk;
    let aw = aw_macros(cfg.include)?;
    let mut renamed = 0;
    for t in &mut sdk.types {
        for m in &mut t.methods {
            if let Some(base) = m.name.strip_suffix('A') {
                if aw.contains(base) {
                    m.name = base.to_string();
                    renamed += 1;
                }
            }
        }
    }
    eprintln!("{} A/W macros; {renamed} method names restored", aw.len());
    // Types by identity (VType::key) and, for bases recorded without an IID, by name.
    struct Types<'a> {
        by_key: HashMap<String, &'a VType>,
        by_name: HashMap<&'a str, &'a VType>,
    }
    impl<'a> Types<'a> {
        /// Base `i` of `t`: exact via the IID seen in the same TU, else by name.
        fn base(&self, t: &VType, i: usize) -> Option<&'a VType> {
            let name = t.bases.get(i)?;
            let probe = VType { name: name.clone(), guid: t.base_guids.get(i).cloned().flatten(), ..t.clone() };
            self.by_key.get(&probe.key()).or_else(|| self.by_name.get(name.as_str())).copied()
        }
    }
    let types = Types {
        by_key: sdk.types.iter().map(|t| (t.key(), t)).collect(),
        by_name: sdk.types.iter().rev().map(|t| (t.name.as_str(), t)).collect(),
    };

    // Full vtable for a type, walking primary bases.
    /// `derived`: the type the walk started below this one. Methods of a WinRT generic
    /// instance live in its `IFoo_impl<T>` base (a MIDL helper with no page of its own),
    /// so those slots are credited to the instance.
    fn vtable(t: &VType, types: &Types, depth: u32, derived: &str) -> Vec<Value> {
        let mut v = match types.base(t, 0) {
            Some(b) if depth < 32 => vtable(b, types, depth + 1, &t.name),
            _ => vec![],
        };
        let from = if t.name.contains("_impl<") { derived } else { t.name.as_str() };
        for m in &t.methods {
            v.push(slot(&m.name, m.offset, from, &m.ret, m.params.iter().map(|p| json!(p)).collect()));
        }
        v
    }
    fn root(t: &VType, types: &Types, depth: u32) -> String {
        match t.bases.first() {
            Some(b) if depth < 32 => types.base(t, 0).map(|bt| root(bt, types, depth + 1)).unwrap_or(b.clone()),
            _ => t.name.clone(),
        }
    }

    let mut ents: Vec<Entity> = Vec::new();
    let mut by_guid: HashMap<String, usize> = HashMap::new();
    let mut by_name: HashMap<String, usize> = HashMap::new();

    // ---- SDK vtable types
    for t in &sdk.types {
        let iid = t.guid.clone();
        // Templates that only inherit their uuid from a base (ATL's
        // _NoAddRefReleaseOnCComPtr<IFoo>, ...) are helpers, not interfaces.
        if t.name.contains('<') && iid.is_some() && t.bases.iter().zip(&t.base_guids).any(|(b, g)| !b.contains('<') && *g == iid) {
            continue;
        }
        let r = root(t, &types, 0);
        let is_com = iid.is_some() || r == "IUnknown";
        let mut e = Entity::new(if is_com { "interface" } else { "vclass" }, t.name.clone());
        if let Some(d) = abi_to_dotted(&t.name) {
            e.aliases.push(t.name.clone());
            e.name = d;
        }
        if let Some(p) = abi_instance_to_projected(&t.name) {
            e.aliases.push(p);
        }
        e.guid = iid;
        e.body.insert("header".into(), json!(t.file));
        e.body.insert("line".into(), json!(t.line));
        e.body.insert("bases".into(), json!(t.bases));
        e.links.extend(t.bases.iter().cloned());
        // Bases whose IID is known link to exactly that interface (names can repeat).
        for (b, g) in t.bases.iter().zip(&t.base_guids) {
            if let Some(g) = g {
                e.exact.insert(b.clone(), g.clone());
            }
        }
        e.body.insert("vtable".into(), json!(vtable(t, &types, 0, &t.name)));
        e.methods = t.methods.iter().map(|m| m.name.clone()).collect();
        e.body.insert("sources".into(), json!([format!("sdk:{}", cfg.sdk_version)]));
        let i = ents.len();
        if let Some(g) = &e.guid {
            by_guid.entry(g.clone()).or_insert(i);
        }
        by_name.insert(e.name.clone(), i);
        ents.push(e);
    }

    let abi_by_guid: HashMap<String, usize> = ents
        .iter()
        .enumerate()
        .filter(|(_, e)| e.aliases.iter().any(|a| a.starts_with("ABI::")))
        .filter_map(|(i, e)| Some((e.guid.clone()?, i)))
        .collect();
    // ---- WinRT interfaces / delegates: merge into the ABI entity by IID, else standalone.
    for w in &wm.interfaces {
        let display = if w.generic_params.is_empty() {
            w.name.clone()
        } else {
            format!("{}<{}>", windows_metadata::trim_tick(&w.name), w.generic_params.join(", "))
        };
        let winrt = json!({
            "delegate": w.delegate,
            "generic_params": w.generic_params,
            "requires": w.requires,
            "exclusive_to": w.exclusive_to,
            "methods": w.methods.iter().map(|m| json!({"name": m.name, "projected": m.projected, "offset": m.offset, "ret": m.ret,
                "params": m.params.iter().map(|p| json!({"name": p.name, "type": p.ty, "out": p.out})).collect::<Vec<_>>()})).collect::<Vec<_>>(),
        });
        // The ABI header type with this IID (delegates are `IFooHandler` there, `FooHandler`
        // in metadata), else any interface with it. Not just the first entity with the IID:
        // a few interop interfaces reuse a WinRT IID
        // (IRadialControllerIndependentInputSourceInterop / IRadialController2).
        let existing = w
            .iid
            .as_ref()
            .and_then(|g| abi_by_guid.get(g).or_else(|| by_guid.get(g)).copied())
            .filter(|&i| w.generic_params.is_empty() && ents[i].kind == "interface");
        let i = match existing {
            Some(i) => {
                let e = &mut ents[i];
                if e.name != display {
                    let old = std::mem::replace(&mut e.name, display.clone());
                    if !e.aliases.contains(&old) {
                        e.aliases.push(old);
                    }
                }
                i
            }
            None => {
                let mut e = Entity::new("interface", display.clone());
                e.guid = w.iid.clone();
                let base = if w.delegate { "IUnknown" } else { "IInspectable" };
                e.body.insert("bases".into(), json!([base]));
                e.links.push(base.into());
                let mut vt: Vec<Value> = IUNKNOWN
                    .iter()
                    .enumerate()
                    .map(|(k, (n, r, p))| slot(n, k as u32 * 8, "IUnknown", r, p.iter().map(|x| json!(x)).collect()))
                    .collect();
                if !w.delegate {
                    vt.extend(IINSPECTABLE.iter().enumerate().map(|(k, (n, r, p))| {
                        slot(n, (3 + k as u32) * 8, "IInspectable", r, p.iter().map(|x| json!(x)).collect())
                    }));
                }
                for m in &w.methods {
                    vt.push(slot(&m.name, m.offset, &display, &m.ret, m.params.iter().map(|p| json!(p.ty)).collect()));
                }
                e.body.insert("vtable".into(), json!(vt));
                e.methods = w.methods.iter().map(|m| m.name.clone()).collect();
                e.body.insert("sources".into(), json!([]));
                ents.push(e);
                ents.len() - 1
            }
        };
        let e = &mut ents[i];
        if w.name != display {
            e.aliases.push(w.name.clone());
        }
        e.links.extend(w.requires.iter().cloned());
        if let Some(x) = &w.exclusive_to {
            e.links.push(x.clone());
        }
        e.body.insert("winrt".into(), winrt);
        if let Some(Value::Array(s)) = e.body.get_mut("sources") {
            s.push(json!(format!("winmd:{}", cfg.sdk_version)));
        }
        by_name.insert(e.name.clone(), i);
        if let Some(g) = &e.guid {
            by_guid.entry(g.clone()).or_insert(i);
        }
    }

    // ---- WinRT runtime classes
    for c in &wm.classes {
        let mut e = Entity::new("runtimeclass", c.name.clone());
        e.body.insert(
            "winrt".into(),
            json!({"extends": c.extends, "default_interface": c.default_interface, "interfaces": c.interfaces,
                   "statics": c.statics, "factories": c.factories, "activatable": c.activatable}),
        );
        e.links.extend(c.interfaces.iter().chain(&c.statics).chain(&c.factories).chain(&c.extends).cloned());
        e.body.insert("sources".into(), json!([format!("winmd:{}", cfg.sdk_version)]));
        by_name.insert(e.name.clone(), ents.len());
        ents.push(e);
    }

    // ---- __uuidof results for non-vtable types (coclasses)
    let type_ids: std::collections::HashSet<(&str, Option<&str>)> = sdk.types.iter().map(|t| (t.name.as_str(), t.guid.as_deref())).collect();
    for SdkUuid { name, guid, tag } in &sdk.uuids {
        // Vtable types are already entities; templates that merely inherit a uuid (WRL's
        // Internal::AggregateType<Class, IFoo>, ComPtrRef<...>) are not coclasses.
        if type_ids.contains(&(name.as_str(), Some(guid.as_str()))) || type_ids.contains(&(name.as_str(), None)) || name.contains('<') {
            continue;
        }
        // MIDL declares coclasses as `class DECLSPEC_UUID(...) X;`; a uuid'd `struct` without
        // a vtable is a named GUID (ksmedia's DEFINE_GUIDSTRUCT).
        let kind = if tag == "struct" { "guid" } else { "coclass" };
        let mut e = Entity::new(kind, name.clone());
        e.guid = Some(guid.clone());
        e.body.insert("sources".into(), json!([format!("sdk:{}", cfg.sdk_version)]));
        by_guid.entry(guid.clone()).or_insert(ents.len());
        by_name.insert(name.clone(), ents.len());
        ents.push(e);
    }

    // ---- Type libraries
    if cfg.tlb.exists() {
        let doc: crate::tlb::TlbDoc = serde_json::from_slice(&fs::read(cfg.tlb)?).with_context(|| cfg.tlb.display().to_string())?;
        crate::site_tlb::merge(&doc, &mut ents, &mut by_guid, &mut by_name);
    } else {
        eprintln!("no {}; run `commie tlb` to include type libraries", cfg.tlb.display());
    }

    // ---- Windows registrations
    if cfg.winreg.exists() {
        let wr: crate::winreg::WinReg = serde_json::from_slice(&fs::read(cfg.winreg)?).with_context(|| cfg.winreg.display().to_string())?;
        crate::site_reg::merge(&wr, &mut ents, &mut by_guid, &mut by_name);
        if cfg.proxy.exists() {
            let doc: crate::proxy::ProxyDoc = serde_json::from_slice(&fs::read(cfg.proxy)?).with_context(|| cfg.proxy.display().to_string())?;
            crate::site_proxy::merge(&doc, &wr, &mut ents, &mut by_guid, &mut by_name);
        } else {
            eprintln!("no {}; run `commie win-proxy` to include proxy/stub tables", cfg.proxy.display());
        }
        if cfg.implementations.exists() {
            let mut doc: crate::atl::ImplDoc =
                serde_json::from_slice(&fs::read(cfg.implementations)?).with_context(|| cfg.implementations.display().to_string())?;
            if cfg.queries.exists() {
                let mut q: crate::atl::ImplDoc = serde_json::from_slice(&fs::read(cfg.queries)?).with_context(|| cfg.queries.display().to_string())?;
                for f in &mut q.files {
                    f.unpack();
                }
                doc.files.extend(q.files);
            } else {
                eprintln!("no {}; run `commie win-qi` to include other QueryInterface implementations", cfg.queries.display());
            }
            let names: crate::names::NameDoc = if cfg.names.exists() {
                serde_json::from_slice(&fs::read(cfg.names)?).with_context(|| cfg.names.display().to_string())?
            } else {
                eprintln!("no {}; run `commie win-names` to name more interfaces", cfg.names.display());
                Default::default()
            };
            crate::site_impl::merge(&doc, &names, &wr, &mut ents, &mut by_guid, &mut by_name);
        } else {
            eprintln!("no {}; run `commie win-impl` to include ATL classes", cfg.implementations.display());
        }
    } else {
        eprintln!("no {}; run `commie win-reg` to include Windows registrations", cfg.winreg.display());
    }

    // ---- Named GUID constants: alias onto a matching entity, else their own entity.
    for g in &sdk.guids {
        // Interfaces declared without MIDL_INTERFACE/uuid (cor.h's IMetaDataImport, ...)
        // get their IID from a same-named IID_ constant.
        if let Some(stripped) = g.name.strip_prefix("IID_").or_else(|| g.name.strip_prefix("DIID_")) {
            // ...unless a same-named interface already has this IID (dsound.h redeclares
            // strmif.h's IReferenceClock without a uuid): then the copy adds nothing.
            let taken = by_guid.get(&g.guid).is_some_and(|&j| ents[j].name == stripped);
            if let Some(&i) = by_name.get(stripped).filter(|_| !taken) {
                if ents[i].guid.is_none() && matches!(ents[i].kind, "interface" | "vclass") {
                    ents[i].guid = Some(g.guid.clone());
                    ents[i].kind = "interface";
                    ents[i].aliases.push(g.name.clone());
                    by_guid.entry(g.guid.clone()).or_insert(i);
                    continue;
                }
            }
        }
        if g.kind == "guid" {
            // Same name and GUID as an existing entity (DEFINE_GUID plus DEFINE_GUIDSTRUCT).
            if by_name.get(&g.name).is_some_and(|&i| ents[i].guid.as_ref() == Some(&g.guid)) {
                continue;
            }
            if let Some(&i) = by_guid.get(&g.guid) {
                let stripped = g.name.split_once('_').map(|(_, r)| r).unwrap_or("");
                // IID_IFoo / CLSID_Foo / DIID_Foo for the same GUID: an alias, not a new page.
                if g.name == ents[i].name || stripped == ents[i].name || ents[i].aliases.iter().any(|a| a == stripped) || g.name.starts_with("IID_") || g.name.starts_with("CLSID_") {
                    ents[i].aliases.push(g.name.clone());
                    continue;
                }
            }
        }
        let kind = match g.kind.as_str() {
            "propertykey" => "propertykey",
            "devpropkey" => "devpropkey",
            _ => "guid",
        };
        let mut e = Entity::new(kind, g.name.clone());
        e.guid = Some(g.guid.clone());
        if let Some(pid) = g.pid {
            e.body.insert("pid".into(), json!(pid));
        }
        e.body.insert("sources".into(), json!([format!("sdk:{}", cfg.sdk_version)]));
        ents.push(e);
    }

    write_site(cfg, ents)
}

fn kind_order(k: &str) -> u8 {
    match k {
        "interface" => 0,
        "runtimeclass" => 1,
        "coclass" => 2,
        "dispinterface" => 3,
        "typelib" => 4,
        "appid" => 5,
        "vclass" => 6,
        _ => 7,
    }
}

fn gz(path: &Path, v: &Value) -> Result<u64> {
    fs::create_dir_all(path.parent().unwrap())?;
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    serde_json::to_writer(&mut enc, v)?;
    let bytes = enc.finish()?;
    fs::write(path, &bytes)?;
    Ok(bytes.len() as u64)
}

fn url_escape(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"._~:-".contains(&b) {
            o.push(b as char);
        } else {
            o.push_str(&format!("%{b:02X}"));
        }
    }
    o
}

/// Every parameter/return type string in an entity's vtable and WinRT method list.
fn signature_types(body: &serde_json::Map<String, Value>) -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |v: Option<&Value>| {
        if let Some(s) = v.and_then(|v| v.as_str()) {
            out.push(s.to_string());
        }
    };
    if let Some(Value::Array(vt)) = body.get("vtable") {
        for slot in vt {
            push(slot.get("ret"));
            for p in slot.get("params").and_then(|p| p.as_array()).into_iter().flatten() {
                push(Some(p));
            }
        }
    }
    // Type library members: dispinterface members, enum/record members, module functions.
    for key in ["dispatch", "members", "functions"] {
        for m in body.get(key).and_then(|v| v.as_array()).into_iter().flatten() {
            push(m.get("ret"));
            push(m.get("type"));
            for p in m.get("params").and_then(|p| p.as_array()).into_iter().flatten() {
                push(p.get("type"));
            }
        }
    }
    push(body.get("alias_of"));
    if let Some(Value::Array(ms)) = body.get("winrt").and_then(|w| w.get("methods")) {
        for m in ms {
            push(m.get("ret"));
            for p in m.get("params").and_then(|p| p.as_array()).into_iter().flatten() {
                push(p.get("type"));
            }
        }
    }
    out
}

/// Qualified names in a type string, as (link key, entity name to look up):
/// a generic instantiation `A<B>` yields (`A<B>`, `A<B>`) for an exact instantiated entity and
/// (`A`, `A`N`) for its generic definition; plain names yield (`A`, `A`).
/// The scan must stay in step with typeHtml() in web/app.js.
fn type_refs(s: &str) -> Vec<(String, String)> {
    let b = s.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if !(b[i].is_ascii_alphabetic() || b[i] == b'_') || (i > 0 && ident(b[i - 1])) {
            i += 1;
            continue;
        }
        let start = i;
        loop {
            while i < b.len() && ident(b[i]) {
                i += 1;
            }
            if s[i..].starts_with("::") && b.get(i + 2).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
                i += 2;
            } else if b.get(i) == Some(&b'.') && b.get(i + 1).is_some_and(|&c| c.is_ascii_alphabetic() || c == b'_') {
                i += 1;
            } else {
                break;
            }
        }
        let tok = &s[start..i];
        if b.get(i) == Some(&b'<') {
            let mut depth = 0;
            let mut j = i;
            while j < b.len() {
                match b[j] {
                    b'<' => depth += 1,
                    b'>' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                j += 1;
            }
            if j < b.len() {
                let inst = &s[start..=j];
                out.push((inst.to_string(), inst.to_string()));
                out.push((tok.to_string(), format!("{tok}`{}", generic_arity(&s[i + 1..j]))));
            }
        } else {
            out.push((tok.to_string(), tok.to_string()));
        }
    }
    out
}

/// GUID-valued strings in `registry` rows (proxy/stub CLSIDs, type libraries, AppIDs, ...), with
/// the entity kind the field refers to: a proxy/stub CLSID often equals an IID from the same IDL.
fn registry_guids(body: &serde_json::Map<String, Value>) -> Vec<(String, &'static str)> {
    let mut out = Vec::new();
    for row in body.get("registry").and_then(|r| r.as_array()).into_iter().flatten() {
        let Some(m) = row.as_object() else { continue };
        for (k, v) in m {
            let kind = match k.as_str() {
                "proxy_stub" | "proxy_stub16" | "treat_as" => "coclass",
                "typelib" => "typelib",
                "appid" => "appid",
                "base" | "async_iid" | "sync_iid" => "interface",
                _ => "",
            };
            let vals: Vec<&Value> = match v {
                Value::Array(a) => a.iter().collect(),
                v => vec![v],
            };
            for g in vals.into_iter().filter_map(|v| v.as_str()).filter_map(crate::winreg::guid) {
                out.push((g, kind));
            }
        }
    }
    for g in body.get("proxy_for").and_then(|p| p.as_array()).into_iter().flatten().filter_map(|v| v.as_str()) {
        out.push((g.to_string(), "interface"));
    }
    // ATL COM maps (interfaces) and implementers (CLSIDs).
    for row in body.get("atl").and_then(|r| r.as_array()).into_iter().flatten() {
        for i in row.get("interfaces").and_then(|r| r.as_array()).into_iter().flatten() {
            if let Some(g) = i.get("iid").and_then(Value::as_str) {
                out.push((g.to_string(), "interface"));
            }
        }
    }
    for r in body.get("implementers").and_then(|r| r.as_array()).into_iter().flatten() {
        if let Some(g) = r.get("clsid").and_then(Value::as_str) {
            out.push((g.to_string(), "coclass"));
        }
    }
    out.sort();
    out.dedup();
    out
}

fn is_winrt(e: &Entity) -> bool {
    e.kind == "runtimeclass" || e.body.contains_key("winrt")
}

/// Canonical URL: `/g/<guid>`, or `/winrt/<name>` for GUID-less WinRT types (runtime classes are
/// identified by name). Anything else without a GUID gets no page.
fn href(e: &Entity) -> Option<String> {
    match &e.guid {
        Some(g) => Some(format!("/g/{g}")),
        None if is_winrt(e) => Some(format!("/winrt/{}", url_escape(&e.name))),
        None => None,
    }
}

/// Number of top-level type arguments in `<...>`.
fn generic_arity(args: &str) -> usize {
    let mut depth = 0;
    let mut n = 1;
    for c in args.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth -= 1,
            ',' if depth == 0 => n += 1,
            _ => {}
        }
    }
    n
}

fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 0x811c9dc5;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(0x01000193);
    }
    h
}

/// Batch entities until this many uncompressed JSON bytes.
const BATCH_BYTES: usize = 256 * 1024;
const CATALOG_CHUNK: usize = 4096;
const MAX_ASSET: u64 = 25 * 1024 * 1024;

fn write_site(cfg: &Cfg, mut ents: Vec<Entity>) -> Result<()> {
    ents.sort_by(|a, b| {
        (kind_order(a.kind), a.name.to_ascii_lowercase(), &a.name).cmp(&(kind_order(b.kind), b.name.to_ascii_lowercase(), &b.name))
    });
    let data = cfg.out.join("data");
    if data.exists() {
        fs::remove_dir_all(&data)?;
    }
    let before = ents.len();
    ents.retain(|e| href(e).is_some());
    eprintln!("{} GUID-less non-WinRT entities dropped", before - ents.len());
    let hrefs: Vec<String> = ents.iter().map(|e| href(e).unwrap()).collect();
    // A name can denote several entities (unrelated interfaces sharing a name, each with its
    // own IID): links prefer an exact IID, then one from the referring entity's header.
    let mut name_to_ids: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, e) in ents.iter().enumerate() {
        name_to_ids.entry(&e.name).or_default().push(i);
        for a in &e.aliases {
            let v = name_to_ids.entry(a).or_default();
            if v.last() != Some(&i) {
                v.push(i);
            }
        }
    }
    let header = |e: &Entity| e.body.get("header").and_then(|h| h.as_str()).map(str::to_owned);
    let pick = |ids: &[usize], from: Option<&Entity>| -> usize {
        if ids.len() > 1 {
            if let Some(f) = from {
                if let Some(g) = f.exact.get(&ents[ids[0]].name).or_else(|| ids.iter().find_map(|&i| ents[i].aliases.iter().find_map(|a| f.exact.get(a)))) {
                    if let Some(&i) = ids.iter().find(|&&i| ents[i].guid.as_ref() == Some(g)) {
                        return i;
                    }
                }
                let h = header(f);
                if let Some(&i) = ids.iter().find(|&&i| h.is_some() && header(&ents[i]) == h) {
                    return i;
                }
            }
        }
        ids[0]
    };
    let lookup = |n: &str, from: Option<&Entity>| name_to_ids.get(n).map(|ids| pick(ids, from));
    let resolve_from = |n: &str, from: Option<&Entity>| -> Option<usize> {
        lookup(n, from).or_else(|| {
            // `Ns.IFoo<Ns.Bar>` -> generic definition `Ns.IFoo`N`.
            let (base, args) = n.split_once('<')?;
            lookup(&format!("{base}`{}", generic_arity(args)), from)
        })
    };
    let resolve = |n: &str| resolve_from(n, None);
    // GUID -> first entity with it (entities are in kind order), for GUIDs
    // named in registry rows.
    let mut guid_first: HashMap<&str, usize> = HashMap::new();
    let mut guid_kind: HashMap<(&str, &str), usize> = HashMap::new();
    for (i, e) in ents.iter().enumerate() {
        if let Some(g) = &e.guid {
            guid_first.entry(g.as_str()).or_insert(i);
            guid_kind.entry((g.as_str(), e.kind)).or_insert(i);
        }
    }
    // Runtime classes listed on their default interface's page.
    let mut default_for: HashMap<usize, Vec<String>> = HashMap::new();
    for e in &ents {
        if let Some(d) = e.body.get("winrt").and_then(|w| w.get("default_interface")).and_then(|d| d.as_str()) {
            if let Some(i) = resolve(d) {
                default_for.entry(i).or_default().push(e.name.clone());
            }
        }
    }

    // Entity records.
    let mut records = Vec::with_capacity(ents.len());
    for (i, e) in ents.iter().enumerate() {
        let mut m = e.body.clone();
        m.insert("id".into(), json!(i));
        m.insert("kind".into(), json!(e.kind));
        m.insert("name".into(), json!(e.name));
        if !e.aliases.is_empty() {
            m.insert("aliases".into(), json!(e.aliases));
        }
        if let Some(g) = &e.guid {
            m.insert("guid".into(), json!(g));
        }
        let mut refs: Vec<&str> = e.links.iter().map(String::as_str).collect();
        if let Some(Value::Array(vt)) = e.body.get("vtable") {
            refs.extend(vt.iter().filter_map(|s| s.get("from").and_then(|f| f.as_str())));
        }
        if let Some(cls) = default_for.get(&i) {
            m.insert("default_for".into(), json!(cls));
            refs.extend(cls.iter().map(String::as_str));
        }
        // name -> canonical URL of the referenced entity
        let mut links: BTreeMap<String, &str> = refs
            .into_iter()
            .filter(|n| *n != e.name)
            .filter_map(|n| resolve_from(n, Some(e)).map(|id| (n.to_string(), hrefs[id].as_str())))
            .collect();
        // Names inside parameter/return types (must match typeHtml() in web/app.js).
        for t in signature_types(&e.body) {
            for (key, lookup_name) in type_refs(&t) {
                if key != e.name {
                    if let Some(id) = lookup(lookup_name.as_str(), Some(e)) {
                        links.entry(key).or_insert(hrefs[id].as_str());
                    }
                }
            }
        }
        // GUIDs in registry rows link by GUID; `gnames` gives the target's name.
        let mut gnames: BTreeMap<String, &str> = BTreeMap::new();
        for (g, kind) in registry_guids(&e.body) {
            if Some(&g) == e.guid.as_ref() {
                continue;
            }
            if let Some(&j) = guid_kind.get(&(g.as_str(), kind)).or_else(|| guid_first.get(g.as_str())) {
                links.insert(g.clone(), hrefs[j].as_str());
                gnames.insert(g, ents[j].name.as_str());
            }
        }
        if !gnames.is_empty() {
            m.insert("gnames".into(), json!(gnames));
        }
        if !links.is_empty() {
            m.insert("links".into(), json!(links));
        }
        records.push(Value::Object(m));
    }

    // Batches.
    let mut batch_starts = vec![];
    let mut total = 0u64;
    let mut files = 0usize;
    let mut cur: Vec<Value> = vec![];
    let mut cur_bytes = 0usize;
    let mut start = 0usize;
    let flush = |cur: &mut Vec<Value>, start: usize, starts: &mut Vec<usize>, total: &mut u64, files: &mut usize| -> Result<()> {
        if cur.is_empty() {
            return Ok(());
        }
        let n = starts.len();
        starts.push(start);
        let sz = gz(&data.join(format!("e/{n}.json.gz")), &Value::Array(std::mem::take(cur)))?;
        anyhow::ensure!(sz < MAX_ASSET, "batch {n} too large");
        *total += sz;
        *files += 1;
        Ok(())
    };
    for (i, r) in records.into_iter().enumerate() {
        let len = serde_json::to_vec(&r)?.len();
        if cur_bytes + len > BATCH_BYTES && !cur.is_empty() {
            flush(&mut cur, start, &mut batch_starts, &mut total, &mut files)?;
            cur_bytes = 0;
            start = i;
        }
        cur_bytes += len;
        cur.push(r);
    }
    flush(&mut cur, start, &mut batch_starts, &mut total, &mut files)?;

    // Names: entity names, aliases, Name::Method.
    let mut names: Vec<(String, &str, usize)> = Vec::new();
    for (i, e) in ents.iter().enumerate() {
        names.push((e.name.clone(), e.kind, i));
        for a in &e.aliases {
            names.push((a.clone(), "alias", i));
        }
        for m in &e.methods {
            names.push((format!("{}::{m}", e.name), "method", i));
        }
    }
    names.sort_by(|a, b| (a.0.len(), a.0.to_ascii_lowercase()).cmp(&(b.0.len(), b.0.to_ascii_lowercase())));
    names.dedup_by(|a, b| a.0 == b.0 && a.2 == b.2);
    for (n, chunk) in names.chunks(CATALOG_CHUNK).enumerate() {
        // [name, kind, url]; method rows point at the vtable row anchor.
        let v: Vec<Value> = chunk
            .iter()
            .map(|(s, k, id)| {
                let url = match (*k, s.rsplit_once("::")) {
                    ("method", Some((_, m))) => format!("{}#m-{}", hrefs[*id], m),
                    _ => hrefs[*id].clone(),
                };
                json!([s, k, url])
            })
            .collect();
        total += gz(&data.join(format!("c/{n}.json.gz")), &Value::Array(v))?;
        files += 1;
    }

    // Trigrams (over lowercase chars) -> name ids.
    let mut tri: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (nid, (s, _, _)) in names.iter().enumerate() {
        let lc: Vec<char> = s.to_lowercase().chars().collect();
        let mut seen: Vec<String> = lc.windows(3).map(|w| w.iter().collect()).collect();
        seen.sort();
        seen.dedup();
        for t in seen {
            tri.entry(t).or_default().push(nid as u32);
        }
    }
    let mut tri_shards: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    for (t, ids) in tri {
        let key = hex::encode(&t.as_bytes()[..t.char_indices().nth(2).map(|(i, _)| i).unwrap_or(t.len())]);
        let mut prev = 0u32;
        let deltas: Vec<u32> = ids
            .iter()
            .map(|&x| {
                let d = x - prev;
                prev = x;
                d
            })
            .collect();
        tri_shards.entry(key).or_default().insert(t, json!(deltas));
    }
    let n_tri = tri_shards.len();
    for (k, m) in tri_shards {
        total += gz(&data.join(format!("t/{k}.json.gz")), &Value::Object(m))?;
        files += 1;
    }

    // GUID and exact-name indexes.
    let mut gshards: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    let mut nshards: BTreeMap<u32, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (i, e) in ents.iter().enumerate() {
        if let Some(g) = &e.guid {
            gshards.entry(g[..2].to_string()).or_default().entry(g.clone()).or_default().push(i);
        }
        for n in std::iter::once(&e.name).chain(&e.aliases) {
            let lc = n.to_lowercase();
            let v = nshards.entry(fnv1a(&lc) & 0xff).or_default().entry(lc).or_default();
            if !v.contains(&i) {
                v.push(i);
            }
        }
    }
    for (k, m) in gshards {
        total += gz(&data.join(format!("g/{k}.json.gz")), &json!(m))?;
        files += 1;
    }
    for (k, m) in nshards {
        total += gz(&data.join(format!("n/{k:02x}.json.gz")), &json!(m))?;
        files += 1;
    }

    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for e in &ents {
        *counts.entry(e.kind).or_default() += 1;
    }
    let meta = json!({
        "sdk": cfg.sdk_version,
        "entities": ents.len(),
        "names": names.len(),
        "counts": counts,
        "batch_starts": batch_starts,
        "catalog_chunk": CATALOG_CHUNK,
    });
    fs::write(data.join("meta.json"), serde_json::to_vec(&meta)?)?;
    files += 1;
    let stat = cfg.out.join("static");
    fs::create_dir_all(&stat)?;
    for f in ["app.js", "app.css"] {
        fs::copy(cfg.web.join(f), stat.join(f)).with_context(|| format!("copy web/{f}"))?;
        files += 1;
    }
    eprintln!(
        "{} entities, {} names, {} trigram shards; {} files, {:.1} MiB compressed",
        ents.len(),
        names.len(),
        n_tri,
        files,
        total as f64 / 1048576.0
    );
    eprintln!("{counts:?}");
    Ok(())
}
