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
use crate::model::fmt_guid;
use crate::symbols::{self, Publics};
use crate::vftables::{self, Mined};
use crate::winreg;
use anyhow::Result;
use object::LittleEndian as LE;
use object::Object;
use object::read::pe::{ImageNtHeaders, ImageThunkData, PeFile64};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

#[derive(Serialize, Deserialize, Default)]
pub struct ProxyDoc {
    pub files: Vec<PFile>,
    /// Method names (by IID, then slot) from implementing classes' vftables.
    #[serde(default)]
    pub mined: BTreeMap<String, BTreeMap<u32, Mined>>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PFile {
    /// Component id (`Comp::id` in winreg.json).
    pub comp: String,
    /// Installed path, `winreg::canon` form.
    pub path: String,
    /// CodeView record: PDB name, GUID and age (symbol server key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdb: Option<PdbRef>,
    pub interfaces: Vec<PIface>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PdbRef {
    pub name: String,
    pub guid: String,
    pub age: u32,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct PIface {
    pub iid: String,
    /// From the names list (absent in Windows' own proxies) or the PDB's `_<Name>StubVtbl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Vtable slots including IUnknown's.
    pub methods: u32,
    /// Base interface whose proxy lives elsewhere (`pDelegatedIIDs`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegated: Option<String>,
    /// Base interface in the same file (its procedures are a prefix of ours).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base: Option<String>,
    /// IDL file the proxy was generated from (PDB `<idl>_ProxyFileInfo`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idl: Option<String>,
    /// Method names the PDB gives (`[call_as]` local methods: `IFoo_Bar_Proxy` in the
    /// proxy vtable), by slot.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub names: BTreeMap<u32, String>,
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
    /// Procedure format string offset (in-file identity of a procedure).
    #[serde(skip)]
    pub fmt: u64,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
pub struct PParam {
    #[serde(rename = "type")]
    pub ty: String,
    pub attrs: Vec<String>,
}

pub(crate) struct Sec<'a> {
    pub(crate) va: u64,
    pub(crate) vsize: u64,
    pub(crate) data: &'a [u8],
    pub(crate) exec: bool,
    pub(crate) write: bool,
}

/// Names of functions other DLLs export by ordinal only (oleaut32's BSTR_UserSize, ...),
/// from the corpus's own copies of those DLLs.
pub(crate) struct Ordinals {
    paths: HashMap<String, std::path::PathBuf>,
    cache: std::sync::Mutex<HashMap<String, std::sync::Arc<HashMap<u16, String>>>>,
}

impl Ordinals {
    pub(crate) fn none() -> Self {
        Ordinals { paths: HashMap::new(), cache: Default::default() }
    }

    /// The corpus's system32 DLLs.
    pub(crate) fn system(files: &[winreg::CompFile]) -> Self {
        Ordinals {
            paths: files
                .iter()
                .filter_map(|f| f.path.strip_prefix("%systemroot%\\system32\\").filter(|n| !n.contains('\\')).map(|n| (n.to_string(), f.file.clone())))
                .collect(),
            cache: Default::default(),
        }
    }

    fn name(&self, dll: &str, ord: u16) -> Option<String> {
        let table = {
            let mut c = self.cache.lock().unwrap();
            c.entry(dll.to_string())
                .or_insert_with(|| {
                    let mut m = HashMap::new();
                    if let Some(data) = self.paths.get(dll).and_then(|p| fs::read(p).ok()) {
                        if let Ok(pe) = PeFile64::parse(&*data) {
                            if let Ok(Some(t)) = pe.export_table() {
                                for e in t.exports().unwrap_or_default() {
                                    if let Some(n) = e.name {
                                        m.insert(e.ordinal.0, String::from_utf8_lossy(n).into_owned());
                                    }
                                }
                            }
                        }
                    }
                    std::sync::Arc::new(m)
                })
                .clone()
        };
        table.get(&ord).cloned()
    }
}

pub(crate) struct Image<'a> {
    pub(crate) base: u64,
    end: u64,
    pub(crate) secs: Vec<Sec<'a>>,
    /// Import thunk / IAT slot VA -> imported function name.
    pub(crate) iat: HashMap<u64, String>,
    exports: HashMap<u64, String>,
    pubs: Option<&'a Publics>,
}

impl<'a> Image<'a> {
    pub(crate) fn parse(data: &'a [u8], ords: &Ordinals, pubs: Option<&'a Publics>) -> Option<Image<'a>> {
        let pe = PeFile64::parse(data).ok()?;
        let nt = pe.nt_headers();
        if nt.file_header().machine.get(LE) != object::pe::IMAGE_FILE_MACHINE_AMD64 {
            return None;
        }
        let base = nt.optional_header().image_base.get(LE);
        let size = nt.optional_header().size_of_image.get(LE) as u64;
        let mut secs = Vec::new();
        for s in pe.section_table().iter() {
            let (off, len) = s.pe_file_range();
            let data = data.get(off as usize..(off + len) as usize).unwrap_or(&[]);
            secs.push(Sec {
                va: base + s.virtual_address.get(LE) as u64,
                vsize: (s.virtual_size.get(LE) as u64).max(len as u64),
                data,
                exec: s.characteristics.get(LE).0 & 0x2000_0000 != 0,
                write: s.characteristics.get(LE).0 & 0x8000_0000 != 0,
            });
        }
        let mut img = Image { base, end: base + size, secs, iat: HashMap::new(), exports: HashMap::new(), pubs };
        if let Ok(Some(t)) = pe.import_table() {
            if let Ok(mut ds) = t.descriptors() {
                while let Ok(Some(d)) = ds.next() {
                    let first = d.first_thunk.get(LE);
                    let orig = d.original_first_thunk.get(LE);
                    let dll = t.name(d.name.get(LE)).map(|n| String::from_utf8_lossy(n).to_ascii_lowercase()).unwrap_or_default();
                    let Ok(mut th) = t.thunks(if orig != 0 { orig } else { first }) else { continue };
                    let mut k = 0u64;
                    while let Ok(Some(x)) = th.next::<object::pe::ImageNtHeaders64>() {
                        let name = if x.is_ordinal() {
                            ords.name(&dll, x.ordinal())
                        } else {
                            t.hint_name(x.address()).ok().map(|(_, n)| String::from_utf8_lossy(n).into_owned())
                        };
                        if let Some(n) = name {
                            img.iat.insert(base + first as u64 + 8 * k, n);
                        }
                        k += 1;
                    }
                }
            }
        }
        // Delay-loaded imports (Windows' proxies delay-load their user-marshal routines).
        if let Ok(Some(t)) = pe.delay_load_import_table() {
            if let Ok(mut ds) = t.descriptors() {
                while let Ok(Some(d)) = ds.next() {
                    let iat = d.import_address_table_rva.get(LE);
                    let dll = t.name(d.dll_name_rva.get(LE)).map(|n| String::from_utf8_lossy(n).to_ascii_lowercase()).unwrap_or_default();
                    let Ok(mut th) = t.thunks(d.import_name_table_rva.get(LE)) else { continue };
                    let mut k = 0u64;
                    while let Ok(Some(x)) = th.next::<object::pe::ImageNtHeaders64>() {
                        let name = if x.is_ordinal() {
                            ords.name(&dll, x.ordinal())
                        } else {
                            t.hint_name(x.address()).ok().map(|(_, n)| String::from_utf8_lossy(n).into_owned())
                        };
                        if let Some(n) = name {
                            img.iat.insert(base + iat as u64 + 8 * k, n);
                        }
                        k += 1;
                    }
                }
            }
        }
        if let Ok(Some(t)) = pe.export_table() {
            if let Ok(es) = t.exports() {
                for e in es {
                    if let (Some(n), object::read::pe::ExportTarget::Address(a)) = (e.name, e.target) {
                        img.exports.insert(base + a as u64, String::from_utf8_lossy(n).into_owned());
                    }
                }
            }
        }
        Some(img)
    }

    /// An image of one code section followed by read-only data, for tests.
    #[cfg(test)]
    pub(crate) fn synthetic(base: u64, code: &'a [u8], data: &'a [u8]) -> Self {
        let sec = |va, data: &'a [u8], exec| Sec { va, vsize: 0x1000, data, exec, write: false };
        Image { base, end: base + 0x2000, secs: vec![sec(base, code, true), sec(base + 0x1000, data, false)], iat: HashMap::new(), exports: HashMap::new(), pubs: None }
    }

    pub(crate) fn sec(&self, va: u64) -> Option<&Sec<'a>> {
        self.secs.iter().find(|s| va >= s.va && va < s.va + s.vsize)
    }
    pub(crate) fn bytes(&self, va: u64, n: usize) -> Option<&'a [u8]> {
        let s = self.sec(va)?;
        let o = (va - s.va) as usize;
        s.data.get(o..o + n)
    }
    fn u8(&self, va: u64) -> Option<u8> {
        self.bytes(va, 1).map(|b| b[0])
    }
    fn u16(&self, va: u64) -> Option<u16> {
        self.bytes(va, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    fn i16(&self, va: u64) -> Option<i16> {
        self.u16(va).map(|v| v as i16)
    }
    fn u32(&self, va: u64) -> Option<u32> {
        self.bytes(va, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    pub(crate) fn u64(&self, va: u64) -> Option<u64> {
        self.bytes(va, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    pub(crate) fn inside(&self, v: u64) -> bool {
        v >= self.base && v < self.end
    }
    /// A non-null pointer into the image.
    pub(crate) fn ptr(&self, va: u64) -> Option<u64> {
        self.u64(va).filter(|&v| self.inside(v))
    }
    pub(crate) fn guid(&self, va: u64) -> Option<String> {
        self.bytes(va, 16).map(fmt_guid)
    }
    fn ident(&self, va: u64) -> Option<String> {
        let s = self.sec(va)?;
        let o = (va - s.va) as usize;
        let rest = s.data.get(o..)?;
        let n = rest.iter().position(|&b| b == 0)?;
        let b = &rest[..n];
        let ok = (1..=256).contains(&n)
            && (b[0].is_ascii_alphabetic() || b[0] == b'_')
            && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_');
        ok.then(|| String::from_utf8_lossy(b).into_owned())
    }
    /// Name of the function at `va`: an export, or the import an import thunk jumps to.
    /// Public symbols at `va` (decorated), from the PDB.
    fn syms(&self, va: u64) -> &[String] {
        match (self.pubs, va.checked_sub(self.base)) {
            (Some(p), Some(rva)) if rva < u32::MAX as u64 => p.names(rva as u32),
            _ => &[],
        }
    }
    /// A public symbol at `va` that is `<prefix>X<suffix>`: X (C or C++ decorated).
    fn sym_part(&self, va: u64, prefix: &str, suffix: &str) -> Option<String> {
        self.syms(va).iter().find_map(|n| {
            let n = n.strip_prefix('?').map(|m| m.split('@').next().unwrap_or(m)).unwrap_or(n);
            n.strip_prefix(prefix)?.strip_suffix(suffix).filter(|x| !x.is_empty()).map(String::from)
        })
    }
    fn func_name(&self, va: u64) -> Option<String> {
        if let Some(n) = self.exports.get(&va) {
            return Some(n.clone());
        }
        if let Some(n) = self.syms(va).iter().find(|n| !n.starts_with("__imp_")) {
            return Some(n.clone());
        }
        let b = self.bytes(va, 7)?;
        let (rel, len) = match b {
            [0xff, 0x25, ..] => (i32::from_le_bytes(b[2..6].try_into().unwrap()), 6),
            [0x48, 0xff, 0x25, ..] => (i32::from_le_bytes(b[3..7].try_into().unwrap()), 7),
            _ => return None,
        };
        self.iat.get(&(va.wrapping_add(len).wrapping_add(rel as i64 as u64))).cloned()
    }
}

/// CodeView RSDS record of a PE file.
pub fn pdb_ref(data: &[u8]) -> Option<PdbRef> {
    let pe = PeFile64::parse(data).ok()?;
    let cv = pe.pdb_info().ok()??;
    Some(PdbRef {
        name: String::from_utf8_lossy(cv.path()).rsplit(['\\', '/']).next().unwrap_or("").to_string(),
        guid: fmt_guid(&cv.guid()),
        age: cv.age(),
    })
}

/// Readable form of a MIDL C name: `__x_ABI_CWindows_CFoo_CIBar` -> `Windows.Foo.IBar`.
fn midl_name(n: &str) -> String {
    match n.strip_prefix("__x_") {
        Some(r) => crate::names::c_name(n).map(|n| n.replace("::", ".")).unwrap_or_else(|| r.to_string()),
        None => n.to_string(),
    }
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
            p.ret = Some(if ty == "long" { "HRESULT".into() } else { ty });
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
                let name = raw.as_deref().map(midl_name);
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
                        let method = img.syms(f).iter().find_map(|n| n.strip_prefix(raw)?.strip_prefix('_')?.strip_suffix("_Proxy"));
                        if let Some(method) = method.filter(|m| !m.is_empty()) {
                            names.insert(m, method.to_string());
                        }
                    }
                }
                ifs.push(PIface { iid, name, idl: idl.clone(), names, methods: count, delegated, base: None, async_iid, procs });
            }
            // In-file base: the longest other interface whose procedures are a prefix of ours.
            let fmts: Vec<Vec<Option<u64>>> = ifs.iter().map(|i| i.procs.iter().map(|p| p.as_ref().map(|p| p.fmt)).collect()).collect();
            for a in 0..ifs.len() {
                let mut best: Option<usize> = None;
                for b in 0..ifs.len() {
                    let (fa, fb) = (&fmts[a], &fmts[b]);
                    if a != b && !fb.is_empty() && fb.len() < fa.len() && fb.iter().all(Option::is_some) && fa[..fb.len()] == fb[..] {
                        if best.is_none_or(|x| fmts[x].len() < fb.len()) {
                            best = Some(b);
                        }
                    }
                }
                if let Some(b) = best {
                    ifs[a].base = Some(ifs[b].iid.clone());
                }
            }
            out.extend(ifs);
        }
    }
    out
}

const EXTS: [&str; 9] = ["dll", "exe", "ocx", "cpl", "ax", "scr", "drv", "sys", "tsp"];

/// Every x64 PE file of the current components.
pub fn x64_binaries(corpus: &Path) -> Result<Vec<winreg::CompFile>> {
    Ok(winreg::current_files(corpus)?
        .into_iter()
        .filter(|f| f.arch == "amd64")
        .filter(|f| f.path.rsplit('.').next().is_some_and(|e| EXTS.contains(&e)))
        .collect())
}

pub fn run(corpus: &Path, out: &Path, symbols_dir: &Path, offline: bool) -> Result<()> {
    let files = x64_binaries(corpus)?;
    eprintln!("{} x64 binaries", files.len());
    let ords = Ordinals::system(&files);
    // Find the binaries with proxies, fetch their PDBs' publics, then decode with names.
    let found: Vec<(usize, Option<PdbRef>)> = files
        .par_iter()
        .enumerate()
        .filter_map(|(i, f)| {
            let data = fs::read(&f.file).ok()?;
            let img = Image::parse(&data, &ords, None)?;
            (!scan(&img).is_empty()).then(|| (i, pdb_ref(&data)))
        })
        .collect();
    let mut refs: Vec<PdbRef> = found.iter().filter_map(|(_, r)| r.clone()).collect();
    refs.sort();
    refs.dedup();
    symbols::ensure(symbols_dir, &refs, offline)?;
    let mut doc = ProxyDoc {
        mined: BTreeMap::new(),
        files: found
            .par_iter()
            .filter_map(|(i, pdb)| {
                let f = &files[*i];
                let data = fs::read(&f.file).ok()?;
                let pubs = pdb.as_ref().and_then(|r| symbols::load(symbols_dir, r).ok().flatten());
                let img = Image::parse(&data, &ords, pubs.as_ref())?;
                let interfaces = scan(&img);
                Some(PFile { comp: f.comp.clone(), path: f.path.clone(), pdb: pdb.clone(), interfaces })
            })
            .collect(),
    };
    doc.files.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.comp.cmp(&b.comp)));
    doc.mined = mine(&files, &doc, symbols_dir, offline)?;
    eprintln!("vftables name {} slots of {} interfaces", doc.mined.values().map(|m| m.len()).sum::<usize>(), doc.mined.len());
    let all = || doc.files.iter().flat_map(|f| &f.interfaces);
    let iids: BTreeMap<&str, ()> = all().map(|i| (i.iid.as_str(), ())).collect();
    let undecoded = all().filter(|i| i.delegated.is_none() && i.procs.iter().any(Option::is_none)).count();
    eprintln!(
        "{} files with proxies; {} interfaces, {} distinct IIDs, {} named, {} [call_as] method names; {undecoded} with undecoded procedures",
        doc.files.len(),
        all().count(),
        iids.len(),
        all().filter(|i| i.name.is_some()).count(),
        all().map(|i| i.names.len()).sum::<usize>(),
    );
    fs::create_dir_all(out.parent().unwrap())?;
    fs::write(out, serde_json::to_vec(&doc)?)?;
    Ok(())
}

/// Binaries whose data sections hold any of `iids` (16 bytes at a 4-aligned offset):
/// (file index, number of distinct IIDs found).
fn iid_holders(files: &[winreg::CompFile], iids: &HashSet<[u8; 16]>) -> Vec<(usize, HashSet<String>)> {
    files
        .par_iter()
        .enumerate()
        .filter_map(|(i, f)| {
            let data = fs::read(&f.file).ok()?;
            let pe = PeFile64::parse(&*data).ok()?;
            let mut found = HashSet::new();
            for s in pe.section_table().iter() {
                if s.characteristics.get(LE).0 & 0x2000_0000 != 0 {
                    continue;
                }
                let (off, len) = s.pe_file_range();
                let Some(d) = data.get(off as usize..(off + len) as usize) else { continue };
                for k in (0..d.len().saturating_sub(16)).step_by(4) {
                    let g: &[u8; 16] = d[k..k + 16].try_into().unwrap();
                    if iids.contains(g) {
                        found.insert(fmt_guid(g));
                    }
                }
            }
            (!found.is_empty()).then_some((i, found))
        })
        .collect()
}

fn guid_bytes(g: &str) -> Option<[u8; 16]> {
    let h = hex::decode(g.replace('-', "")).ok()?;
    let mut b = [0u8; 16];
    b[..4].copy_from_slice(&[h[3], h[2], h[1], h[0]]);
    b[4..6].copy_from_slice(&[h[5], h[4]]);
    b[6..8].copy_from_slice(&[h[7], h[6]]);
    b[8..].copy_from_slice(&h[8..16]);
    Some(b)
}

/// Method names from implementing classes' vftables (see `vftables`).
fn mine(files: &[winreg::CompFile], doc: &ProxyDoc, symbols_dir: &Path, offline: bool) -> Result<BTreeMap<String, BTreeMap<u32, Mined>>> {
    // Interface name -> (IID, method count), from the best record of each IID.
    let mut best: BTreeMap<&str, &PIface> = BTreeMap::new();
    for i in doc.files.iter().flat_map(|f| &f.interfaces) {
        let b = best.entry(&i.iid).or_insert(i);
        if (i.methods, i.name.is_some()) > (b.methods, b.name.is_some()) {
            *b = i;
        }
    }
    let mut targets: HashMap<String, Vec<(String, u32)>> = HashMap::new();
    for (iid, i) in &best {
        if let Some(n) = &i.name {
            targets.entry(n.clone()).or_default().push((iid.to_string(), i.methods));
        }
    }
    let iids: HashSet<[u8; 16]> = best.keys().filter_map(|g| guid_bytes(g)).collect();
    let holders = iid_holders(files, &iids);
    let refs: Vec<(usize, PdbRef, HashSet<String>)> =
        holders.into_iter().filter_map(|(i, found)| Some((i, pdb_ref(&fs::read(&files[i].file).ok()?)?, found))).collect();
    let mut uniq: Vec<PdbRef> = refs.iter().map(|r| r.1.clone()).collect();
    uniq.sort();
    uniq.dedup();
    eprintln!("{} binaries hold proxy IIDs; {} PDBs", refs.len(), uniq.len());
    symbols::ensure(symbols_dir, &uniq, offline)?;
    let evidence: Vec<vftables::Evidence> = refs
        .par_iter()
        .flat_map_iter(|(i, pdb, found)| {
            let ev = (|| {
                let pubs = symbols::load(symbols_dir, pdb).ok()??;
                let data = fs::read(&files[*i].file).ok()?;
                let ords = Ordinals { paths: HashMap::new(), cache: Default::default() };
                let img = Image::parse(&data, &ords, None)?;
                let mut ev = vftables::read(&pubs, |rva| img.u64(img.base + rva as u64), img.base, &targets, |g| found.contains(g));
                // COM maps and the QueryInterface code say which interfaces sit at each vftable's offset, which
                // names primary vftables (`??_7CComObject<CFoo>@@6B@`) and template-base ones.
                let seen: HashSet<(u32, String)> = ev.iter().map(|e| (e.rva, e.iid.clone())).collect();
                let mapped = crate::atl::mapped_scopes(&pubs);
                for c in crate::atl::read_file(&img, &pubs).into_iter().chain(crate::qi::implementations(&img, &pubs, &mapped)) {
                    if !c.trusted(|g| best.get(g).map(|p| p.methods as usize)) {
                        continue;
                    }
                    for v in &c.vftables {
                        let Some(off) = v.offset else { continue };
                        // Several vftables claiming this offset: only the one vftable_at picks.
                        if !c.vftable_at(off, &[]).is_some_and(|w| std::ptr::eq(w, v)) {
                            continue;
                        }
                        let qi = v.raw.first().and_then(|s| s.as_deref()).and_then(vftables::method_of).is_some_and(|m| m.0 == "QueryInterface");
                        if !qi {
                            continue;
                        }
                        for e in c.entries.iter().filter(|e| e.kind == "simple" && e.offset == Some(off)) {
                            let Some(iid) = &e.iid else { continue };
                            let Some(p) = best.get(iid.as_str()) else { continue };
                            let n = p.methods as usize;
                            if v.raw.len() < n || seen.contains(&(v.rva, iid.clone())) {
                                continue;
                            }
                            ev.push(vftables::Evidence { iid: iid.clone(), rva: v.rva, slots: v.raw[..n].to_vec() });
                        }
                    }
                }
                Some(ev)
            })();
            ev.unwrap_or_default()
        })
        .collect();
    // A slot's C++ signature must fit its NDR procedure.
    let mut evidence = evidence;
    let (mut kept, mut dropped) = (0, 0);
    for e in &mut evidence {
        let Some(p) = best.get(e.iid.as_str()) else { continue };
        for (k, slot) in e.slots.iter_mut().enumerate().skip(3) {
            let Some(sym) = slot.as_deref() else { continue };
            let Some(Some(proc)) = p.procs.get(k - 3) else { continue };
            if p.names.contains_key(&(k as u32)) {
                continue; // [call_as]: the wire procedure differs from the local method
            }
            let fits = vftables::method_of(sym).and_then(|(m, _)| vftables::signature(sym, m)).is_none_or(|(_, ps)| fits_ndr(&proc.params, &ps));
            if fits {
                kept += 1;
            } else {
                dropped += 1;
                *slot = None;
            }
        }
    }
    eprintln!("{} vftables for proxied interfaces; {kept} slot readings fit the NDR signature, {dropped} don't", evidence.len());
    Ok(vftables::decide(&evidence))
}

/// Same parameter count, and the same pointer depth wherever the wire type is a scalar.
fn fits_ndr(ndr: &[PParam], cpp: &[String]) -> bool {
    const SCALARS: [&str; 18] = [
        "byte", "char", "boolean", "unsigned char", "wchar_t", "short", "unsigned short", "long", "unsigned long", "float", "hyper", "double", "enum",
        "error_status_t", "INT_PTR", "UINT_PTR", "small", "ignore",
    ];
    if ndr.len() != cpp.len() {
        return false;
    }
    ndr.iter().zip(cpp).all(|(n, c)| {
        let core = n.ty.trim_end_matches('*');
        if !SCALARS.contains(&core) {
            return true;
        }
        let np = n.ty.len() - core.len();
        let cp = c.chars().filter(|&ch| ch == '*' || ch == '&').count();
        np == cp
    })
}
