//! Type library (MSFT format) reader: standalone .tlb/.olb files and TYPELIB resources
//! embedded in PE files (.dll/.ocx/.exe, and the .NET SDK's PE-wrapped .tlb files).
//!
//! Layout follows Wine's oleaut32 typelib.h. A library is read in two passes so references
//! into other libraries (IDispatch from stdole2, ...) resolve to names and GUIDs: first the
//! name/GUID of every typeinfo in every library, then the full extraction.

use commie_assets::windows::current_files;
use commie_core::guid;
use rayon::prelude::*;
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

pub const FILE: &str = "typelibs.json";

#[derive(Serialize, Deserialize, Debug, Default)]
pub struct TypelibFacts {
    pub libs: Vec<TLib>,
    /// Files that looked like type libraries but could not be read.
    pub errors: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TLib {
    /// File name (plus `#<resource id>` for embedded libraries other than 1).
    pub file: String,
    /// The files of Windows that have exactly this library: (component, path).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub installed: Vec<(String, String)>,
    pub libid: Option<String>,
    pub name: String,
    pub version: String,
    pub lcid: u32,
    /// `win16`, `win32`, `mac`, `win64`.
    pub syskind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    pub types: Vec<TType>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TRef {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TType {
    /// `enum`, `record`, `module`, `interface`, `dispinterface`, `coclass`, `alias`, `union`.
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// TYPEFLAGS.
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
    /// Interfaces and dispinterfaces: the base (for a dual dispinterface, the base of its
    /// vtable interface). Coclasses: implemented interfaces with IMPLTYPEFLAGS.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub impls: Vec<(TRef, u32)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub funcs: Vec<TFunc>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vars: Vec<TVar>,
    /// Aliases: the aliased type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias_of: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TFunc {
    /// As stored: property accessors share their property's name (see `invkind`).
    pub name: String,
    /// MEMBERID (the DISPID for dispatch members).
    pub memid: i32,
    /// 1 method, 2 propget, 4 propput, 8 propputref.
    pub invkind: u32,
    /// 0 virtual, 1 pure virtual, 2 nonvirtual, 3 static, 4 dispatch.
    pub funckind: u32,
    /// FUNCFLAGS.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub flags: u32,
    /// x64 vtable byte offset; none for dispatch-only members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    pub ret: String,
    pub params: Vec<TParam>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TParam {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// PARAMFLAGS: 1 in, 2 out, 4 lcid, 8 retval, 0x10 optional, 0x20 has default.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub flags: u32,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TVar {
    pub name: String,
    pub memid: i32,
    #[serde(rename = "type")]
    pub ty: String,
    /// Constants (enum members, module constants): the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

fn is_zero(v: &u32) -> bool {
    *v == 0
}

// ---------------------------------------------------------------- raw reader

const TKINDS: [&str; 8] = ["enum", "record", "module", "interface", "dispinterface", "coclass", "alias", "union"];

#[derive(Clone, Copy, Default)]
struct Seg {
    off: usize,
    len: usize,
}

struct Lib<'a> {
    d: &'a [u8],
    nti: usize,
    ptr_size: u32,
    seg: [Seg; 15],
}
const S_TYPEINFO: usize = 0;
const S_IMPINFO: usize = 1;
const S_IMPFILES: usize = 2;
const S_REFTAB: usize = 3;
const S_GUID: usize = 5;
const S_NAME: usize = 7;
const S_STRING: usize = 8;
const S_TYPDESC: usize = 9;
const S_ARRAYDESC: usize = 10;
const S_CUSTDATA: usize = 11;

/// Where a reference (HREFTYPE) points.
enum Target {
    Local(usize),
    Guid(String),
    Import { libid: Option<String>, version: u32, index: usize },
}

/// Names of every typeinfo of every library, for cross-library references.
#[derive(Default)]
pub struct Resolver {
    by_guid: HashMap<String, String>,
    /// (LIBID, version, SYSKIND) -> its types. Versions number them differently, and so can the
    /// 64- and 32-bit variants of one.
    by_lib: HashMap<(String, u32, u32), Vec<Option<TRef>>>,
}

impl Resolver {
    /// A type by its index in a library: the variant for the same system, if it was read.
    fn import(&self, libid: &str, version: u32, syskind: u32, index: usize) -> Option<&TRef> {
        let of = |s| self.by_lib.get(&(libid.to_string(), version, s));
        of(syskind).or_else(|| (0..4).rev().find_map(of))?.get(index)?.as_ref()
    }
}

impl<'a> Lib<'a> {
    fn open(d: &'a [u8]) -> Result<Self> {
        ensure!(d.len() >= 0x54 && &d[0..4] == b"MSFT", "not an MSFT type library");
        let mut l = Lib { d, nti: 0, ptr_size: 4, seg: [Seg::default(); 15] };
        let varflags = l.u32(0x14)?;
        l.ptr_size = if varflags & 0xf == 3 { 8 } else { 4 };
        l.nti = l.i32(0x20)?.max(0) as usize;
        let dir = 0x54 + l.nti * 4 + if varflags & 0x100 != 0 { 4 } else { 0 };
        for i in 0..15 {
            let off = l.i32(dir + i * 16)?;
            let len = l.i32(dir + i * 16 + 4)?;
            l.seg[i] = Seg { off: off.max(0) as usize, len: if off < 0 { 0 } else { len.max(0) as usize } };
        }
        ensure!(l.seg[S_TYPEINFO].len >= l.nti * 100, "typeinfo table too short");
        Ok(l)
    }
    fn bytes(&self, at: usize, n: usize) -> Result<&'a [u8]> {
        self.d.get(at..at + n).with_context(|| format!("read past end at {at:#x}"))
    }
    fn i32(&self, at: usize) -> Result<i32> {
        Ok(i32::from_le_bytes(self.bytes(at, 4)?.try_into().unwrap()))
    }
    fn u32(&self, at: usize) -> Result<u32> {
        Ok(self.i32(at)? as u32)
    }
    fn i16(&self, at: usize) -> Result<i16> {
        Ok(i16::from_le_bytes(self.bytes(at, 2)?.try_into().unwrap()))
    }
    fn text(b: &[u8]) -> String {
        // ANSI in the library's code page; Latin-1 is right for the ASCII that matters.
        match std::str::from_utf8(b) {
            Ok(s) => s.to_string(),
            Err(_) => b.iter().map(|&c| c as char).collect(),
        }
    }
    fn name(&self, off: i32) -> Result<String> {
        ensure!(off >= 0, "no name");
        let at = self.seg[S_NAME].off + off as usize;
        let len = (self.u32(at + 8)? & 0xff) as usize;
        Ok(Self::text(self.bytes(at + 12, len)?))
    }
    fn string(&self, off: i32) -> Result<Option<String>> {
        if off < 0 {
            return Ok(None);
        }
        let at = self.seg[S_STRING].off + off as usize;
        let len = self.i16(at)? as u16 as usize;
        Ok(Some(Self::text(self.bytes(at + 2, len)?)).filter(|s| !s.is_empty()))
    }
    fn guid(&self, off: i32) -> Result<Option<String>> {
        if off < 0 {
            return Ok(None);
        }
        let g = guid::format(self.bytes(self.seg[S_GUID].off + off as usize, 16)?);
        Ok(Some(g).filter(|g| g != "00000000-0000-0000-0000-000000000000"))
    }
    fn ti(&self, i: usize) -> usize {
        self.seg[S_TYPEINFO].off + i * 100
    }
    fn syskind(&self) -> Result<u32> {
        Ok(self.u32(0x14)? & 0xf)
    }
    fn libid(&self) -> Result<Option<String>> {
        self.guid(self.i32(0x08)?)
    }
    fn ti_name(&self, i: usize) -> Result<String> {
        self.name(self.i32(self.ti(i) + 0x34)?)
    }
    fn ti_guid(&self, i: usize) -> Result<Option<String>> {
        self.guid(self.i32(self.ti(i) + 0x2c)?)
    }

    fn target(&self, href: i32) -> Result<Target> {
        if href & 3 == 0 {
            let i = href as usize / 100;
            ensure!(i < self.nti, "hreftype {href:#x} out of range");
            return Ok(Target::Local(i));
        }
        let at = self.seg[S_IMPINFO].off + (href as usize & !3);
        let flags = self.u32(at)?;
        let o_file = self.i32(at + 4)?;
        let o_guid = self.i32(at + 8)?;
        if flags & 0x10000 != 0 {
            return Ok(Target::Guid(self.guid(o_guid)?.context("imported reference without a GUID")?));
        }
        let file = self.seg[S_IMPFILES].off + o_file as usize;
        Ok(Target::Import { libid: self.guid(self.i32(file)?)?, version: self.u32(file + 8)?, index: o_guid as usize })
    }
    fn reference(&self, href: i32, r: &Resolver) -> Result<TRef> {
        Ok(match self.target(href)? {
            Target::Local(i) => TRef { name: self.ti_name(i)?, guid: self.ti_guid(i)? },
            Target::Guid(g) => TRef { name: r.by_guid.get(&g).cloned().unwrap_or_else(|| format!("{{{g}}}")), guid: Some(g) },
            Target::Import { libid, version, index } => {
                let libid = libid.unwrap_or_default();
                r.import(&libid, version, self.syskind()?, index).cloned().unwrap_or_else(|| TRef { name: format!("{{{libid}}}#{index}"), guid: None })
            }
        })
    }

    /// TYPEDESC as a MIDL-style type string. `t` < 0: a base VARTYPE inline; else an offset
    /// into the typedesc table.
    fn tdesc(&self, t: i32, r: &Resolver, depth: u32) -> Result<String> {
        ensure!(depth < 32, "typedesc nesting too deep");
        if t < 0 {
            return Ok(vt_name(t as u32 & 0xfff));
        }
        let at = self.seg[S_TYPDESC].off + t as usize;
        let vt = self.i16(at)? as u16 as u32 & 0xfff;
        let arg = self.i32(at + 4)?;
        Ok(match vt {
            26 => format!("{}*", self.tdesc(arg, r, depth + 1)?),
            27 => format!("SAFEARRAY({})", self.tdesc(arg, r, depth + 1)?),
            29 => self.reference(arg, r)?.name,
            28 => {
                let a = self.seg[S_ARRAYDESC].off + arg as usize;
                let elem = self.tdesc(self.i32(a)?, r, depth + 1)?;
                let dims = self.i16(a + 4)?.max(0) as usize;
                let mut s = elem;
                for k in 0..dims {
                    s.push_str(&format!("[{}]", self.u32(a + 8 + k * 8)?));
                }
                s
            }
            v => vt_name(v),
        })
    }

    /// A constant's value: packed into the offset when negative, else a VARIANT in custdata.
    fn value(&self, off: i32) -> Result<String> {
        if off < 0 {
            let vt = (off as u32 & 0x7c00_0000) >> 26;
            let v = off & 0x03ff_ffff;
            return Ok(match vt {
                11 => (if v != 0 { "-1" } else { "0" }).into(),
                _ => v.to_string(),
            });
        }
        let at = self.seg[S_CUSTDATA].off + off as usize;
        let vt = self.i16(at)? as u16;
        let p = at + 2;
        Ok(match vt {
            2 => self.i16(p)?.to_string(),
            3 | 22 | 10 | 25 => self.i32(p)?.to_string(),
            16 => (self.bytes(p, 1)?[0] as i8).to_string(),
            17 => self.bytes(p, 1)?[0].to_string(),
            18 => (self.i16(p)? as u16).to_string(),
            19 | 23 => self.u32(p)?.to_string(),
            11 => (if self.i16(p)? != 0 { "-1" } else { "0" }).into(),
            4 => f32::from_le_bytes(self.bytes(p, 4)?.try_into().unwrap()).to_string(),
            5 => f64::from_le_bytes(self.bytes(p, 8)?.try_into().unwrap()).to_string(),
            20 => i64::from_le_bytes(self.bytes(p, 8)?.try_into().unwrap()).to_string(),
            21 => u64::from_le_bytes(self.bytes(p, 8)?.try_into().unwrap()).to_string(),
            8 => {
                let n = self.u32(p)? as usize;
                if n == u32::MAX as usize { "NULL".into() } else { format!("{:?}", Self::text(self.bytes(p + 4, n)?)) }
            }
            v => format!("<{}>", vt_name(v as u32)),
        })
    }

    fn typeinfo(&self, i: usize, r: &Resolver) -> Result<TType> {
        let b = self.ti(i);
        let typekind = self.u32(b)?;
        let kind = *TKINDS.get((typekind & 0xf) as usize).context("bad typekind")?;
        let memoffset = self.i32(b + 0x04)?;
        let celement = self.u32(b + 0x18)?;
        let (nfuncs, nvars) = ((celement & 0xffff) as usize, (celement >> 16) as usize);
        let flags = self.u32(b + 0x30)?;
        let nimpl = self.i16(b + 0x4c)?.max(0) as usize;
        let dt1 = self.i32(b + 0x54)?;
        let mut t = TType {
            kind: kind.into(),
            name: self.ti_name(i)?,
            guid: self.ti_guid(i)?,
            flags,
            doc: self.string(self.i32(b + 0x3c)?)?,
            impls: vec![],
            funcs: vec![],
            vars: vec![],
            alias_of: None,
        };
        match kind {
            "coclass" => {
                let mut off = dt1;
                for _ in 0..nimpl {
                    if off < 0 {
                        break;
                    }
                    let at = self.seg[S_REFTAB].off + off as usize;
                    t.impls.push((self.reference(self.i32(at)?, r)?, self.u32(at + 4)?));
                    off = self.i32(at + 12)?;
                }
            }
            "interface" | "dispinterface" if dt1 != -1 => t.impls.push((self.reference(dt1, r)?, 0)),
            "alias" => t.alias_of = Some(self.tdesc(dt1, r, 0)?),
            _ => {}
        }
        if memoffset >= 0 && (nfuncs + nvars) > 0 {
            self.members(memoffset as usize, nfuncs, nvars, r, &mut t)?;
        }
        Ok(t)
    }

    /// Function and variable records: `[infolen][records][memids][names][offsets]`.
    fn members(&self, base: usize, nf: usize, nv: usize, r: &Resolver, t: &mut TType) -> Result<()> {
        let infolen = self.i32(base)?.max(0) as usize;
        let tail = base + 4 + infolen; // memid array, then name offsets, then record offsets
        let n = nf + nv;
        let memid = |k: usize| self.i32(tail + k * 4);
        let nameoff = |k: usize| self.i32(tail + (n + k) * 4);
        let recoff = |k: usize| self.i32(tail + (2 * n + k) * 4);
        let recs = base + 4;
        for k in 0..nf {
            let at = recs + recoff(k)?.max(0) as usize;
            let reclen = (self.u32(at)? & 0xffff) as usize;
            let datatype = self.i32(at + 4)?;
            let fflags = self.u32(at + 8)? & 0xffff;
            let vtoff = self.i16(at + 0x0c)? as u16 as u32;
            let fkccic = self.u32(at + 0x10)?;
            let nargs = self.i16(at + 0x14)?.max(0) as usize;
            let mut optional = reclen.saturating_sub(nargs * 12);
            if fkccic & 0x1000 != 0 {
                optional = optional.saturating_sub(nargs * 4);
            }
            let doc = if optional > 0x1c { self.string(self.i32(at + 0x1c)?)? } else { None };
            let invkind = (fkccic >> 3) & 0xf;
            let funckind = fkccic & 7;
            let no = nameoff(k)?;
            // The second half of a propget/propput pair may omit its name.
            let name = match t.funcs.last() {
                Some(p) if no == -1 && p.invkind != 1 && invkind != 1 => p.name.clone(),
                _ => self.name(no)?,
            };
            let mut params = Vec::with_capacity(nargs);
            for j in 0..nargs {
                let p = at + reclen - (nargs - j) * 12;
                let on = self.i32(p + 4)?;
                params.push(TParam {
                    name: if on == -1 { String::new() } else { self.name(on)? },
                    ty: self.tdesc(self.i32(p)?, r, 0)?,
                    flags: self.u32(p + 8)?,
                });
            }
            t.funcs.push(TFunc {
                name,
                memid: memid(k)?,
                invkind,
                funckind,
                flags: fflags,
                offset: (funckind != 4).then(|| (vtoff & !1) / self.ptr_size * 8),
                ret: self.tdesc(datatype, r, 0)?,
                params,
                doc,
            });
        }
        for k in nf..n {
            let at = recs + recoff(k)?.max(0) as usize;
            let reclen = (self.u32(at)? & 0xff) as usize;
            let datatype = self.i32(at + 4)?;
            let varkind = self.i16(at + 0x0c)?;
            let offsvalue = self.i32(at + 0x10)?;
            let doc = if reclen > 0x18 { self.string(self.i32(at + 0x18)?)? } else { None };
            t.vars.push(TVar {
                name: self.name(nameoff(k)?)?,
                memid: memid(k)?,
                ty: self.tdesc(datatype, r, 0)?,
                // VAR_CONST
                value: if varkind == 2 { Some(self.value(offsvalue)?) } else { None },
                doc,
            });
        }
        Ok(())
    }

    fn extract(&self, file: String, r: &Resolver) -> Result<TLib> {
        let varflags = self.u32(0x14)?;
        let ver = self.u32(0x18)?;
        let mut types = Vec::with_capacity(self.nti);
        for i in 0..self.nti {
            types.push(self.typeinfo(i, r).with_context(|| format!("typeinfo {i} ({})", self.ti_name(i).unwrap_or_default()))?);
        }
        Ok(TLib {
            file,
            installed: vec![],
            libid: self.libid()?,
            name: self.name(self.i32(0x38)?)?,
            version: format!("{}.{}", ver & 0xffff, ver >> 16),
            lcid: self.u32(0x0c)?,
            syskind: ["win16", "win32", "mac", "win64"].get((varflags & 0xf) as usize).unwrap_or(&"?").to_string(),
            doc: self.string(self.i32(0x24)?)?,
            types,
        })
    }
}

fn vt_name(vt: u32) -> String {
    match vt {
        0 => "EMPTY",
        1 => "NULL",
        2 => "short",
        3 => "long",
        4 => "float",
        5 => "double",
        6 => "CURRENCY",
        7 => "DATE",
        8 => "BSTR",
        9 => "IDispatch*",
        10 => "SCODE",
        11 => "VARIANT_BOOL",
        12 => "VARIANT",
        13 => "IUnknown*",
        14 => "DECIMAL",
        16 => "char",
        17 => "unsigned char",
        18 => "unsigned short",
        19 => "unsigned long",
        20 => "int64",
        21 => "uint64",
        22 => "int",
        23 => "unsigned int",
        24 => "void",
        25 => "HRESULT",
        30 => "LPSTR",
        31 => "LPWSTR",
        36 => "RECORD",
        37 => "INT_PTR",
        38 => "UINT_PTR",
        64 => "FILETIME",
        65 => "BLOB",
        71 => "CLIPFORMAT",
        72 => "GUID",
        v => return format!("VT_{v}"),
    }
    .into()
}

// ---------------------------------------------------------------- files

/// Type libraries in a file: the file itself, or a PE file's TYPELIB resources as
/// (resource id, bytes).
fn libraries(data: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    if data.starts_with(b"MSFT") {
        return Ok(vec![(1, data)]);
    }
    if data.starts_with(b"SLTG") {
        bail!("SLTG type libraries are not supported");
    }
    if !data.starts_with(b"MZ") {
        bail!("not a type library or PE file");
    }
    use object::read::pe::{PeFile32, PeFile64, ResourceDirectory, ResourceNameOrId};
    let (dirs, sections) = match PeFile64::parse(data) {
        Ok(pe) => (pe.data_directories(), pe.section_table()),
        Err(_) => {
            let pe = PeFile32::parse(data)?;
            (pe.data_directories(), pe.section_table())
        }
    };
    let Some(rsrc): Option<ResourceDirectory> = dirs.resource_directory(data, &sections)? else {
        return Ok(vec![]);
    };
    let mut out = vec![];
    for ty in rsrc.root()?.entries {
        let is_typelib = match ty.name_or_id() {
            ResourceNameOrId::Name(n) => n.to_string_lossy(rsrc)?.eq_ignore_ascii_case("TYPELIB"),
            ResourceNameOrId::Id(_) => false,
        };
        let Some(ids) = (if is_typelib { ty.data(rsrc)?.table() } else { None }) else { continue };
        for id in ids.entries {
            let rid = id.name_or_id().id().unwrap_or(0);
            let Some(langs) = id.data(rsrc)?.table() else { continue };
            // One language is enough: localized copies describe the same types.
            if let Some(entry) = langs.entries.first().and_then(|l| l.data(rsrc).ok()).and_then(|d| d.data()) {
                let rva = entry.offset_to_data.get(object::LittleEndian);
                let size = entry.size.get(object::LittleEndian) as usize;
                let bytes = sections.pe_data_at(data, rva).context("TYPELIB resource outside sections")?;
                out.push((rid, &bytes[..size.min(bytes.len())]));
            }
        }
    }
    Ok(out)
}

fn is_pe(data: &[u8]) -> bool {
    let at = data.get(0x3c..0x40).map_or(usize::MAX, |b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    data.starts_with(b"MZ") && at.checked_add(4).and_then(|end| data.get(at..end)) == Some(b"PE\0\0")
}

fn is_candidate(p: &Path) -> bool {
    let ext = p.extension().and_then(|e| e.to_str()).map(|e| e.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("tlb" | "olb" | "dll" | "ocx" | "exe"))
}

fn collect(inputs: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = vec![];
    let mut stack: Vec<PathBuf> = inputs.to_vec();
    while let Some(p) = stack.pop() {
        let Ok(md) = std::fs::symlink_metadata(&p) else { continue };
        if md.is_dir() {
            if let Ok(rd) = std::fs::read_dir(&p) {
                stack.extend(rd.flatten().map(|e| e.path()));
            }
        } else if md.is_file() && is_candidate(&p) {
            files.push(p);
        }
    }
    files.sort();
    files
}

/// A library as it is in some file.
struct Found {
    /// File name (see `TLib::file`).
    name: String,
    installed: Option<(String, String)>,
    data: Vec<u8>,
}

/// `inputs`: the SDKs' directories. `corpus`: the Windows build, if there is one.
pub fn run(inputs: &[PathBuf], corpus: Option<&Path>, out: &Path) -> Result<()> {
    let sdk = collect(inputs).into_iter().map(|f| (f.file_name().unwrap().to_string_lossy().to_string(), None, f));
    let windows = corpus.map(current_files).transpose()?.unwrap_or_default().into_iter().filter(|f| f.file.exists());
    let windows = windows.map(|f| (f.path.rsplit('\\').next().unwrap_or_default().to_string(), Some((f.comp, f.path)), f.file));
    let files: Vec<_> = sdk.chain(windows).collect();
    let read: Vec<Result<Vec<Found>>> = files
        .par_iter()
        .map(|(name, installed, path)| {
            let data = std::fs::read(path)?;
            // (Windows has files of other kinds under these extensions: 16-bit programs, metadata.)
            if installed.is_some() && !data.starts_with(b"MSFT") && !data.starts_with(b"SLTG") && !is_pe(&data) {
                return Ok(vec![]);
            }
            let name = |rid| if rid == 1 { name.clone() } else { format!("{name}#{rid}") };
            Ok(libraries(&data)?.into_iter().map(|(rid, b)| Found { name: name(rid), installed: installed.clone(), data: b.to_vec() }).collect())
        })
        .collect();
    let mut doc = TypelibFacts::default();
    let mut found: Vec<Found> = Vec::new();
    for ((_, _, path), r) in files.iter().zip(read) {
        match r {
            Ok(f) => found.extend(f),
            Err(e) => doc.errors.push((path.display().to_string(), format!("{e:#}"))),
        }
    }
    // The same library in several files (64- and 32-bit, mostly) is read once.
    let mut first: HashMap<&[u8], usize> = HashMap::new();
    let mut copies: Vec<Vec<(String, String)>> = vec![vec![]; found.len()];
    for (i, f) in found.iter().enumerate() {
        let k = *first.entry(&f.data).or_insert(i);
        copies[k].extend(f.installed.clone());
    }
    let mut libs: Vec<(usize, Lib)> = Vec::new();
    for (i, f) in found.iter().enumerate().filter(|(i, f)| first[f.data.as_slice()] == *i) {
        match Lib::open(&f.data) {
            Ok(l) => libs.push((i, l)),
            Err(e) => doc.errors.push((f.name.clone(), format!("{e:#}"))),
        }
    }
    let mut r = Resolver::default();
    for (_, l) in &libs {
        let types: Vec<Option<TRef>> = (0..l.nti).map(|i| Some(TRef { name: l.ti_name(i).ok()?, guid: l.ti_guid(i).ok()? })).collect();
        for t in types.iter().flatten() {
            if let Some(g) = &t.guid {
                r.by_guid.entry(g.clone()).or_insert_with(|| t.name.clone());
            }
        }
        if let (Ok(Some(libid)), Ok(version), Ok(syskind)) = (l.libid(), l.u32(0x18), l.syskind()) {
            r.by_lib.entry((libid, version, syskind)).or_insert(types);
        }
    }
    for (i, l) in &libs {
        let name = &found[*i].name;
        match l.extract(name.clone(), &r) {
            Ok(lib) => doc.libs.push(TLib { installed: copies[*i].clone(), ..lib }),
            Err(e) => doc.errors.push((name.clone(), format!("{e:#}"))),
        }
    }
    let ntypes: usize = doc.libs.iter().map(|l| l.types.len()).sum();
    eprintln!("{} files scanned, {} type libraries, {} different ones ({ntypes} types), {} errors", files.len(), found.len(), doc.libs.len(), doc.errors.len());
    for (f, e) in &doc.errors {
        eprintln!("  {f}: {e}");
    }
    commie_core::save(out, &doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Types are numbered per version and variant of a library.
    #[test]
    fn imports() {
        let types = |names: &[&str]| names.iter().map(|n| Some(TRef { name: n.to_string(), guid: None })).collect::<Vec<_>>();
        let mut r = Resolver::default();
        r.by_lib.insert(("lib".into(), 1, 1), types(&["A", "B"]));
        r.by_lib.insert(("lib".into(), 1, 3), types(&["B", "A"]));
        r.by_lib.insert(("lib".into(), 2, 1), types(&["New", "A", "B"]));
        let name = |version, syskind, i| r.import("lib", version, syskind, i).map(|t| t.name.as_str());
        assert_eq!((name(1, 1, 0), name(1, 3, 0)), (Some("A"), Some("B")));
        // Only a 32-bit variant was read.
        assert_eq!(name(2, 3, 0), Some("New"));
        assert_eq!((name(3, 1, 0), name(1, 1, 2)), (None, None));
    }

    #[test]
    fn pe() {
        let mut f = vec![0u8; 0x48];
        f[..2].copy_from_slice(b"MZ");
        f[0x3c] = 0x40;
        assert!(!is_pe(&f));
        f[0x40..0x44].copy_from_slice(b"PE\0\0");
        assert!(is_pe(&f));
        f[0x3f] = 0xff;
        assert!(!is_pe(&f) && !is_pe(b"MZ"));
    }
}
