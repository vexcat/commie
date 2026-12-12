//! MIDL proxy/stub tables in the x64 binaries of a `win-extract` corpus.
//!
//! A MIDL-generated proxy/stub (a `*PS.dll`, or one merged into a server) keeps,
//! per IDL file, a `ProxyFileInfo`: parallel null-terminated lists of proxy
//! vtables, stub vtables and interface names. The stub header gives each
//! interface's IID and method count; its `MIDL_SERVER_INFO` points at the
//! `-Oicf` procedure format strings, which describe every parameter's
//! direction and NDR type. Delegated (inherited from another DLL's proxy) base
//! interfaces are listed in `pDelegatedIIDs`.
//!
//! No names of methods survive in the binary; NDR types are structural (a
//! struct is its member layout), except interface pointers (IID), user-marshal
//! types (named after their `<Type>_UserSize` routine) and GUIDs.
use anyhow::Result;
use commie_assets::Binaries;
use commie_assets::image::Image;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::Path;

pub const FILE: &str = "proxies.json";

#[derive(Serialize, Deserialize, Default)]
pub struct ProxyFacts {
    pub files: Vec<PFile>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PFile {
    /// Component id.
    pub comp: String,
    /// Installed path.
    pub path: String,
    pub interfaces: Vec<PIface>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PIface {
    pub iid: String,
    /// The C name MIDL gave it: from the names list (absent in Windows' own proxies) or the
    /// PDB's `_<Name>StubVtbl`. WinRT interfaces are `__x_ABI_CNamespace_CIFoo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Vtable slots including IUnknown's.
    pub methods: u32,
    /// Base interface whose proxy lives elsewhere (`pDelegatedIIDs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated: Option<String>,
    /// IDL file the proxy was generated from (PDB `<idl>_ProxyFileInfo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idl: Option<String>,
    /// Method names the PDB gives (`[call_as]` local methods: `IFoo_Bar_Proxy` in the
    /// proxy vtable), by slot. Several where the linker folded identical ones.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub names: BTreeMap<u32, Vec<String>>,
    /// `[async_uuid]` counterpart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub async_iid: Option<String>,
    /// From slot 3 on; `None` for slots the proxy forwards (delegated base methods).
    pub procs: Vec<Option<PProc>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct PProc {
    pub ret: Option<String>,
    pub params: Vec<PParam>,
    /// Where its format string is: interfaces of a file that inherit a procedure share it.
    pub fmt: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct PParam {
    #[serde(rename = "type")]
    pub ty: String,
    pub attrs: Vec<String>,
}

// ---- NDR format strings

fn base_type(fc: u8) -> Option<&'static str> {
    Some(match fc {
        0x01 => "byte",
        0x02 => "char",
        0x03 => "boolean",
        0x04 => "unsigned char",
        0x05 => "wchar_t",
        0x06 => "short",
        0x07 => "unsigned short",
        0x08 => "long",
        0x09 => "unsigned long",
        0x0a => "float",
        0x0b => "hyper",
        0x0c => "double",
        0x0d => "enum",
        0x0e => "enum",
        0x0f => "ignore",
        0x10 => "error_status_t",
        0xb8 => "INT_PTR",
        0xb9 => "UINT_PTR",
        _ => return None,
    })
}

/// String element types (conformant/fixed strings).
fn string_type(fc: u8) -> Option<&'static str> {
    Some(match fc {
        0x22 | 0x26 => "char",
        0x24 | 0x28 => "byte",
        0x25 | 0x29 => "wchar_t",
        _ => return None,
    })
}

struct Ndr<'i, 'a> {
    img: &'i Image<'a>,
    /// USER_MARSHAL_ROUTINE_QUADRUPLE array.
    umq: u64,
    /// Correlation descriptors are 6 bytes (robust) rather than 4.
    corr: u64,
}

impl Ndr<'_, '_> {
    fn user_marshal(&self, q: u16) -> String {
        let n = self.img.u64(self.umq + 32 * q as u64).and_then(|f| self.img.func_name(f));
        match n {
            Some(n) => n.trim_end_matches("64").trim_end_matches("_UserSize").to_string(),
            None => format!("user_marshal#{q}"),
        }
    }

    /// Type described at format offset `off` (an address in the type format string).
    fn ty(&self, va: u64, depth: u32) -> String {
        if depth > 12 {
            return "...".into();
        }
        let img = self.img;
        let Some(fc) = img.u8(va) else { return "?".into() };
        if let Some(b) = base_type(fc) {
            return b.into();
        }
        if let Some(s) = string_type(fc) {
            return format!("{s}[]");
        }
        match fc {
            // FC_RP, FC_UP, FC_OP, FC_FP
            0x11..=0x14 => {
                let attr = img.u8(va + 1).unwrap_or(0);
                let target = if attr & 0x08 != 0 {
                    let b = img.u8(va + 2).unwrap_or(0);
                    base_type(b).map(String::from).or_else(|| string_type(b).map(|s| format!("{s}[]"))).unwrap_or("?".into())
                } else {
                    let rel = img.i16(va + 2).unwrap_or(0);
                    self.ty(va.wrapping_add(2).wrapping_add(rel as i64 as u64), depth + 1)
                };
                ptr_to(&target)
            }
            // FC_IP
            0x2f => match img.u8(va + 1) {
                Some(0x5a) => format!("{{{}}}*", img.guid(va + 2).unwrap_or_default()),
                _ => "void*".into(),
            },
            // FC_USER_MARSHAL
            0xb4 => self.user_marshal(img.u16(va + 2).unwrap_or(0)),
            // FC_RANGE
            0xb7 => base_type(img.u8(va + 1).unwrap_or(0) & 0x0f).unwrap_or("?").into(),
            // FC_STRUCT .. FC_BOGUS_STRUCT, FC_FORCED_BOGUS_STRUCT
            0x15..=0x1a | 0xb1 => self.strukt(va, fc, depth),
            // FC_SYSTEM_HANDLE
            0x3c => "HANDLE".into(),
            // FC_SUPPLEMENT: a [range] on a string
            0xb6 => format!("{}[]", string_type(img.u8(va + 1).unwrap_or(0)).unwrap_or("?")),
            // FC_SMFARRAY / FC_LGFARRAY: fixed arrays
            0x1d | 0x1e => {
                let (total, at) = if fc == 0x1d { (img.u16(va + 2).unwrap_or(0) as u64, va + 4) } else { (img.u32(va + 2).unwrap_or(0) as u64, va + 6) };
                let (el, size) = self.element(at, depth);
                match size {
                    Some(s) if s > 0 => format!("{el}[{}]", total / s),
                    _ => format!("{el}[]"),
                }
            }
            // FC_CARRAY, FC_CVARRAY, FC_BOGUS_ARRAY: conformant arrays
            0x1b | 0x1c | 0x21 => {
                let at = match fc {
                    0x1b => va + 4 + self.corr,
                    0x1c => va + 4 + 2 * self.corr,
                    _ => va + 4 + 2 * self.corr,
                };
                format!("{}[]", self.element(at, depth).0)
            }
            // FC_SMVARRAY / FC_LGVARRAY
            0x1f | 0x20 => {
                let at = if fc == 0x1f { va + 8 + self.corr } else { va + 14 + self.corr };
                format!("{}[]", self.element(at, depth).0)
            }
            0x2a | 0x2b => "union".into(),
            0x2d | 0x2e | 0xb2 | 0xb3 => "transmit_as".into(),
            0x30 => "context_handle".into(),
            0xb5 => "pipe".into(),
            _ => format!("fc#{fc:02x}"),
        }
    }

    /// An array element layout: skips a pointer layout, returns (type, size if simple).
    fn element(&self, mut at: u64, depth: u32) -> (String, Option<u64>) {
        let img = self.img;
        at = skip_pp(img, at);
        // Element: base type or embedded complex.
        match img.u8(at) {
            Some(0x4c) => {
                let rel = img.i16(at + 2).unwrap_or(0);
                let t = at.wrapping_add(2).wrapping_add(rel as i64 as u64);
                let size = match img.u8(t) {
                    Some(0x15 | 0x16 | 0x1a | 0xb1) => img.u16(t + 2).map(u64::from),
                    _ => None,
                };
                (self.ty(t, depth + 1), size)
            }
            Some(b) => match base_type(b) {
                Some(n) => (n.into(), base_size(b)),
                None => (self.ty(at, depth + 1), None),
            },
            None => ("?".into(), None),
        }
    }

    fn strukt(&self, va: u64, fc: u8, depth: u32) -> String {
        let img = self.img;
        let size = img.u16(va + 2).unwrap_or(0);
        let (mut at, mut ptrs) = match fc {
            // FC_STRUCT / FC_PSTRUCT
            0x15 | 0x16 => (va + 4, None),
            // FC_CSTRUCT / FC_CPSTRUCT / FC_CVSTRUCT
            0x17..=0x19 => (va + 6, None),
            // FC_BOGUS_STRUCT / FC_FORCED_BOGUS_STRUCT: pointer layout is separate
            _ => {
                let rel = img.i16(va + 6).unwrap_or(0);
                (va + 8, (rel != 0).then(|| (va + 6).wrapping_add(rel as i64 as u64)))
            }
        };
        at = skip_pp(img, at);
        let mut members = Vec::new();
        for _ in 0..256 {
            let Some(b) = img.u8(at) else { break };
            match b {
                0x5b => break,
                0x4c => {
                    let rel = img.i16(at + 2).unwrap_or(0);
                    members.push(self.ty(at.wrapping_add(2).wrapping_add(rel as i64 as u64), depth + 1));
                    at += 4;
                }
                // FC_POINTER: next descriptor of the pointer layout
                0x36 => {
                    match ptrs {
                        Some(p) => {
                            members.push(self.ty(p, depth + 1));
                            ptrs = Some(p + 4);
                        }
                        None => members.push("void*".into()),
                    }
                    at += 1;
                }
                // FC_ALIGNM*, FC_STRUCTPAD*, FC_PAD
                0x37..=0x39 | 0x3d..=0x43 | 0x5c => at += 1,
                _ => {
                    members.push(base_type(b).map(String::from).unwrap_or_else(|| format!("fc#{b:02x}")));
                    at += 1;
                }
            }
        }
        let body = members.join(", ");
        if size == 16 && body == "long, short, short, byte[8]" {
            return "GUID".into();
        }
        let conf = if (0x17..=0x19).contains(&fc) || (matches!(fc, 0x1a | 0xb1) && img.i16(va + 4).unwrap_or(0) != 0) { ", ...[]" } else { "" };
        format!("struct{{{body}{conf}}}")
    }
}

/// Skip an `FC_PP` pointer layout (if one starts at `at`).
fn skip_pp(img: &Image, mut at: u64) -> u64 {
    if img.u8(at) != Some(0x4b) {
        return at;
    }
    at += 2;
    for _ in 0..1024 {
        let n = |o: u64| img.u16(at + o).unwrap_or(0) as u64;
        at += match img.u8(at) {
            Some(0x46) => 10,                // FC_NO_REPEAT
            Some(0x47) => 10 + 8 * n(8),     // FC_FIXED_REPEAT
            Some(0x48) => 8 + 8 * n(6),      // FC_VARIABLE_REPEAT
            Some(0x5b) => return at + 1,     // FC_END
            _ => return at,
        };
    }
    at
}

fn base_size(fc: u8) -> Option<u64> {
    Some(match fc {
        0x01..=0x04 => 1,
        0x05..=0x07 | 0x0d => 2,
        0x08 | 0x09 | 0x0a | 0x0e | 0x10 => 4,
        0x0b | 0x0c | 0xb8 | 0xb9 => 8,
        _ => return None,
    })
}

fn ptr_to(t: &str) -> String {
    match t.strip_suffix("[]") {
        Some(el) => format!("{el}*"),
        None => format!("{t}*"),
    }
}

fn param_attrs(a: u16) -> Vec<String> {
    let mut v = Vec::new();
    if a & 0x08 != 0 {
        v.push("in".into());
    }
    if a & 0x10 != 0 {
        v.push("out".into());
    }
    if a & 0x04 != 0 {
        v.push("pipe".into());
    }
    v
}

/// One `-Oicf` procedure (object method).
fn decode_proc(img: &Image, procs: u64, off: u16, num: u32, types: u64, umq: u64) -> Option<PProc> {
    let va = procs + off as u64;
    let oi = img.u8(va + 1)?;
    let handle = img.u8(va)?;
    let mut at = va + 2 + if oi & 0x08 != 0 { 4 } else { 0 };
    let procnum = img.u16(at)?;
    if procnum as u32 != num {
        return None;
    }
    at += 4;
    if handle == 0 {
        at += match img.u8(at)? {
            0x32 => 4,
            _ => 6,
        };
    }
    let oi2 = img.u8(at + 4)?;
    let n = img.u8(at + 5)?;
    at += 6;
    let mut corr = 4;
    if oi2 & 0x40 != 0 {
        let ext = img.u8(at)?;
        // INTERPRETER_OPT_FLAGS2: HasNewCorrDesc (6-byte descriptors), HasRangeOnConformance
        // (each descriptor also carries a range: 16 bytes).
        let f2 = img.u8(at + 1)?;
        if f2 & 0x40 != 0 {
            corr = 16;
        } else if f2 & 0x01 != 0 {
            corr = 6;
        }
        at += ext as u64;
    }
    let ndr = Ndr { img, umq, corr };
    let mut p = PProc { ret: None, params: Vec::new(), fmt: va };
    for i in 0..n as u64 {
        let q = at + 6 * i;
        let attrs = img.u16(q)?;
        let ty = if attrs & 0x40 != 0 {
            let b = base_type(img.u8(q + 4)?).unwrap_or("?").to_string();
            if attrs & 0x100 != 0 { format!("{b}*") } else { b }
        } else {
            let t = ndr.ty(types + img.u16(q + 4)? as u64, 0);
            if attrs & 0x100 != 0 {
                ptr_to(&t)
            } else if let Some(el) = t.strip_suffix("[]") {
                format!("{el}*")
            } else {
                t
            }
        };
        if attrs & 0x20 != 0 {
            p.ret = Some(ty);
        } else {
            p.params.push(PParam { ty, attrs: param_attrs(attrs) });
        }
    }
    Some(p)
}

/// Find `ProxyFileInfo` tables and decode their interfaces.
fn scan(img: &Image) -> Vec<PIface> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for s in img.secs.iter().filter(|s| !s.exec) {
        let mut va = s.va;
        while va + 80 <= s.va + s.data.len() as u64 {
            let here = va;
            va += 8;
            let (Some(pl), Some(sl)) = (img.ptr(here), img.ptr(here + 8)) else { continue };
            // Windows' own proxies drop the names and the IID lookup routine (-1).
            let nl = img.ptr(here + 16);
            let lookup = img.u64(here + 32).unwrap_or(0);
            if !(lookup == u64::MAX || img.inside(lookup) && img.sec(lookup).is_some_and(|s| s.exec)) {
                continue;
            }
            if nl.is_none() && img.u64(here + 16) != Some(0) {
                continue;
            }
            let (Some(ts), Some(tv)) = (img.u16(here + 40), img.u16(here + 42)) else { continue };
            if ts == 0 || ts > 4096 || tv == 0 || tv > 0x40 {
                continue;
            }
            let ts = ts as u64;
            // Parallel lists; each proxy vtable header names the same IID as its stub.
            let lists_ok = (0..ts).all(|k| {
                let (Some(px), Some(st)) = (img.ptr(pl + 8 * k), img.ptr(sl + 8 * k)) else { return false };
                let iid = img.ptr(st);
                iid.is_some() && (img.u64(px + 8) == iid || img.u64(px) == iid) && nl.is_none_or(|nl| img.ptr(nl + 8 * k).is_some())
            }) && img.u64(sl + 8 * ts) == Some(0)
                && img.u64(pl + 8 * ts) == Some(0);
            if !lists_ok || !seen.insert(here) {
                continue;
            }
            let idl = img.sym_part(here, "", "_ProxyFileInfo").map(|n| n.replace("2E", "."));
            let deleg = img.u64(here + 24).unwrap_or(0);
            let asyncs = img.u64(here + 48).unwrap_or(0);
            let mut ifs: Vec<PIface> = Vec::new();
            for k in 0..ts {
                let stub = img.u64(sl + 8 * k).unwrap();
                let piid = img.u64(stub).unwrap_or(0);
                let raw = nl
                    .and_then(|nl| img.ident(img.u64(nl + 8 * k)?))
                    .or_else(|| img.sym_part(stub, "_", "StubVtbl"))
                    .or_else(|| img.sym_part(img.u64(pl + 8 * k).unwrap_or(0), "_", "ProxyVtbl"))
                    .or_else(|| img.sym_part(piid, "IID_", ""));
                let Some(iid) = img.ptr(stub).and_then(|p| img.guid(p)) else { continue };
                let count = img.u32(stub + 16).unwrap_or(0);
                if !(3..=4096).contains(&count) {
                    continue;
                }
                let delegated = (deleg != 0).then(|| img.ptr(deleg + 8 * k).and_then(|p| img.guid(p))).flatten();
                let async_iid = (asyncs != 0 && img.inside(asyncs)).then(|| img.ptr(asyncs + 8 * k).and_then(|p| img.guid(p))).flatten();
                // MIDL_SERVER_INFO -> stub desc, proc format string, offset table (indexed by slot).
                let mut procs = Vec::new();
                if let Some(si) = img.ptr(stub + 8) {
                    let sd = img.ptr(si);
                    let pfs = img.ptr(si + 16);
                    let fo = img.u64(si + 24).unwrap_or(0);
                    let types = sd.and_then(|d| img.ptr(d + 64)).unwrap_or(0);
                    let umq = sd.and_then(|d| img.u64(d + 104)).unwrap_or(0);
                    for m in 3..count {
                        let off = img.u16(fo.wrapping_add(2 * m as u64));
                        procs.push(match (pfs, off) {
                            (Some(pfs), Some(off)) if off != 0xffff => decode_proc(img, pfs, off, m, types, umq),
                            _ => None,
                        });
                    }
                }
                // A full proxy vtable (rather than the -1/-2 "all stubless" marker) holds
                // the `[call_as]` local proxies.
                let mut names = BTreeMap::new();
                let px = img.u64(pl + 8 * k).unwrap_or(0);
                let vt = if img.u64(px + 8) == Some(piid) { px + 16 } else { px + 8 };
                if img.u64(vt).is_some_and(|v| v < u64::MAX - 16) {
                    for m in 3..count {
                        let Some(f) = img.u64(vt + 8 * m as u64).filter(|&f| img.inside(f)) else { continue };
                        let Some(raw) = raw.as_deref() else { continue };
                        let methods = img.syms(f).iter().filter_map(|n| n.strip_prefix(raw)?.strip_prefix('_')?.strip_suffix("_Proxy"));
                        let methods: Vec<String> = methods.filter(|m| !m.is_empty()).map(String::from).collect();
                        if !methods.is_empty() {
                            names.insert(m, methods);
                        }
                    }
                }
                ifs.push(PIface { iid, name: raw, idl: idl.clone(), names, methods: count, delegated, async_iid, procs });
            }
            out.extend(ifs);
        }
    }
    out
}

pub fn run(bins: &Binaries, out: &Path) -> Result<()> {
    let files = bins.scan(|f, img, _| {
        let interfaces = scan(img);
        (!interfaces.is_empty()).then(|| PFile { comp: f.comp.clone(), path: f.path.clone(), interfaces })
    });
    let all = || files.iter().flat_map(|f| &f.interfaces);
    eprintln!(
        "{} files with proxies; {} interfaces, {} distinct IIDs, {} named, {} [call_as] method names",
        files.len(),
        all().count(),
        all().map(|i| &i.iid).collect::<HashSet<_>>().len(),
        all().filter(|i| i.name.is_some()).count(),
        all().map(|i| i.names.len()).sum::<usize>(),
    );
    commie_core::save(out, &ProxyFacts { files })
}
