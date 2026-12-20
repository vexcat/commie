//! Read vtable-bearing types and GUID data symbols out of a linked PDB + image.

use super::{GuidSym, VMethod};
use commie_core::guid;
use anyhow::{Context, Result};
use pdb::{FallibleIterator, IdData, TypeData, TypeIndex, UserDefinedTypeSourceFileRef};
use std::collections::HashMap;
use std::fs::File;
use std::path::Path;

/// A complete class/struct with a vtable, before ownership is decided.
#[derive(Debug, Clone)]
pub struct RawClass {
    pub name: String,
    /// Source file path exactly as recorded by the compiler.
    pub src: Option<String>,
    pub line: u32,
    pub size: u64,
    pub bases: Vec<String>,
    pub methods: Vec<VMethod>,
}

#[derive(Debug, Default)]
pub struct PdbContents {
    pub classes: Vec<RawClass>,
    /// Class/struct names only seen as forward declarations (coclass candidates).
    pub forward_only: Vec<String>,
    /// Global data symbols: (name, type name, section, offset).
    pub data: Vec<(String, String, u16, u32)>,
}

fn prim_name(i: u32) -> String {
    let base = match i & 0xff {
        0x03 => "void",
        0x08 => "HRESULT",
        0x10 => "signed char",
        0x20 => "unsigned char",
        0x70 => "char",
        0x71 => "wchar_t",
        0x7a => "char16_t",
        0x7b => "char32_t",
        0x7c => "char8_t",
        0x11 | 0x72 => "short",
        0x21 | 0x73 => "unsigned short",
        0x12 => "long",
        0x22 => "unsigned long",
        0x13 | 0x76 => "__int64",
        0x23 | 0x77 => "unsigned __int64",
        0x74 => "int",
        0x75 => "unsigned int",
        0x68 => "__int8",
        0x69 => "unsigned __int8",
        0x40 => "float",
        0x41 => "double",
        0x42 => "long double",
        0x30 => "bool",
        0x14 | 0x78 => "__int128",
        0x24 | 0x79 => "unsigned __int128",
        _ => "?",
    };
    if i & 0xf00 != 0 { format!("{base}*") } else { base.to_string() }
}

pub struct Types<'a> {
    finder: pdb::TypeFinder<'a>,
}

impl<'a> Types<'a> {
    fn parse(&self, i: TypeIndex) -> Option<TypeData<'a>> {
        if i.0 < 0x1000 {
            return None;
        }
        self.finder.find(i).ok()?.parse().ok()
    }

    pub fn name(&self, i: TypeIndex, depth: u32) -> String {
        if i.0 < 0x1000 {
            return prim_name(i.0);
        }
        if depth > 12 {
            return "...".into();
        }
        match self.parse(i) {
            Some(TypeData::Class(c)) => c.name.to_string().into_owned(),
            Some(TypeData::Union(u)) => u.name.to_string().into_owned(),
            Some(TypeData::Enumeration(e)) => e.name.to_string().into_owned(),
            Some(TypeData::Modifier(m)) => {
                let inner = self.name(m.underlying_type, depth + 1);
                let mut s = String::new();
                if m.constant {
                    s.push_str("const ");
                }
                if m.volatile {
                    s.push_str("volatile ");
                }
                s + &inner
            }
            Some(TypeData::Pointer(p)) => {
                let inner = self.name(p.underlying_type, depth + 1);
                let mut s = if p.attributes.is_reference() { format!("{inner}&") } else { format!("{inner}*") };
                if p.attributes.is_const() {
                    s.push_str(" const");
                }
                s
            }
            Some(TypeData::Array(a)) => format!("{}[]", self.name(a.element_type, depth + 1)),
            Some(TypeData::Procedure(p)) => {
                let ret = p.return_type.map(|r| self.name(r, depth + 1)).unwrap_or("void".into());
                format!("{ret}(*)({})", self.args(p.argument_list, depth + 1).join(", "))
            }
            Some(TypeData::MemberFunction(_)) => "<memfn>".into(),
            Some(TypeData::Bitfield(b)) => self.name(b.underlying_type, depth + 1),
            _ => format!("<0x{:x}>", i.0),
        }
    }

    /// A struct or union (const or not), not a pointer to one.
    fn is_aggregate(&self, mut i: TypeIndex) -> bool {
        for _ in 0..4 {
            match self.parse(i) {
                Some(TypeData::Modifier(m)) => i = m.underlying_type,
                Some(TypeData::Class(_) | TypeData::Union(_)) => return true,
                _ => return false,
            }
        }
        false
    }

    pub fn args(&self, i: TypeIndex, depth: u32) -> Vec<String> {
        match self.parse(i) {
            Some(TypeData::ArgumentList(a)) => a.arguments.iter().map(|&t| self.name(t, depth)).collect(),
            _ => vec![],
        }
    }

    fn fields(&self, mut i: Option<TypeIndex>) -> Vec<TypeData<'a>> {
        let mut out = Vec::new();
        let mut guard = 0;
        while let Some(idx) = i {
            guard += 1;
            if guard > 64 {
                break;
            }
            match self.parse(idx) {
                Some(TypeData::FieldList(fl)) => {
                    i = fl.continuation;
                    out.extend(fl.fields);
                }
                _ => break,
            }
        }
        out
    }

    /// Strip modifiers and return the underlying UDT name.
    fn udt_name(&self, mut i: TypeIndex) -> Option<String> {
        for _ in 0..8 {
            match self.parse(i)? {
                TypeData::Modifier(m) => i = m.underlying_type,
                TypeData::Class(c) => return Some(c.name.to_string().into_owned()),
                _ => return None,
            }
        }
        None
    }
}

fn usable_name(n: &str) -> bool {
    !(n.is_empty()
        || n.contains("<unnamed")
        || n.contains("<anonymous")
        || n.contains("<lambda")
        || n.contains('`')
        || n.starts_with("__commie"))
}

pub fn read_pdb(pdb_path: &Path) -> Result<PdbContents> {
    let f = File::open(pdb_path).with_context(|| format!("open {}", pdb_path.display()))?;
    let mut pdb = pdb::PDB::open(f)?;
    let ti = pdb.type_information()?;
    let ii = pdb.id_information()?;
    let strings = pdb.string_table().ok();

    // Pass over types: build finder, remember classes.
    let mut finder = ti.finder();
    let mut defs: Vec<TypeIndex> = Vec::new();
    let mut fwd: HashMap<String, ()> = HashMap::new();
    let mut defined: HashMap<String, ()> = HashMap::new();
    {
        let mut it = ti.iter();
        while let Some(t) = it.next()? {
            finder.update(&it);
            if let Ok(TypeData::Class(c)) = t.parse() {
                let name = c.name.to_string().into_owned();
                if !usable_name(&name) {
                    continue;
                }
                if c.properties.forward_reference() {
                    fwd.insert(name, ());
                } else {
                    if c.vtable_shape.is_some() {
                        defs.push(t.index());
                    }
                    defined.insert(name, ());
                }
            }
        }
    }
    let types = Types { finder };

    // UDT source lines.
    let mut src: HashMap<TypeIndex, (String, u32)> = HashMap::new();
    {
        let mut id_finder = ii.finder();
        let mut it = ii.iter();
        let mut pending = Vec::new();
        while let Some(id) = it.next()? {
            id_finder.update(&it);
            if let Ok(IdData::UserDefinedTypeSource(u)) = id.parse() {
                pending.push(u);
            }
        }
        for u in pending {
            let file = match u.source_file {
                UserDefinedTypeSourceFileRef::Local(idx) => match id_finder.find(idx).and_then(|x| x.parse()) {
                    Ok(IdData::String(s)) => Some(s.name.to_string().into_owned()),
                    _ => None,
                },
                UserDefinedTypeSourceFileRef::Remote(_, sref) => strings
                    .as_ref()
                    .and_then(|st| sref.to_string_lossy(st).ok().map(|s| s.into_owned())),
            };
            if let Some(file) = file {
                src.insert(u.udt, (file, u.line));
            }
        }
    }

    let mut out = PdbContents::default();
    for idx in defs {
        let Some(TypeData::Class(c)) = types.parse(idx) else { continue };
        let mut bases = Vec::new();
        let mut methods = Vec::new();
        for f in types.fields(c.fields) {
            match f {
                TypeData::BaseClass(b) => bases.push(types.name(b.base_class, 0)),
                TypeData::Method(m) => {
                    if let (true, Some(off)) = (m.attributes.is_intro_virtual(), m.vtable_offset) {
                        methods.push(method(&types, m.name.to_string().into_owned(), off, m.method_type));
                    }
                }
                TypeData::OverloadedMethod(om) => {
                    if let Some(TypeData::MethodList(ml)) = types.parse(om.method_list) {
                        for e in ml.methods {
                            if let (true, Some(off)) = (e.attributes.is_intro_virtual(), e.vtable_offset) {
                                methods.push(method(&types, om.name.to_string().into_owned(), off, e.method_type));
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        methods.sort_by_key(|m| m.offset);
        let (file, line) = src.get(&idx).cloned().map(|(f, l)| (Some(f), l)).unwrap_or((None, 0));
        out.classes.push(RawClass {
            name: c.name.to_string().into_owned(),
            src: file,
            line,
            size: c.size,
            bases,
            methods,
        });
    }
    let mut fo: Vec<String> = fwd.into_keys().filter(|n| !defined.contains_key(n)).collect();
    fo.sort();
    out.forward_only = fo;

    // Global data symbols.
    let gs = pdb.global_symbols()?;
    let mut it = gs.iter();
    while let Some(sym) = it.next()? {
        if let Ok(pdb::SymbolData::Data(d)) = sym.parse() {
            let tn = types.udt_name(d.type_index).unwrap_or_default();
            out.data.push((d.name.to_string().into_owned(), tn, d.offset.section, d.offset.offset));
        }
    }
    Ok(out)
}

fn method(types: &Types, name: String, off: u32, mt: TypeIndex) -> VMethod {
    let (ret, params, returns_struct) = match types.parse(mt) {
        Some(TypeData::MemberFunction(f)) => (types.name(f.return_type, 0), types.args(f.argument_list, 0), types.is_aggregate(f.return_type)),
        _ => ("?".into(), vec![], false),
    };
    VMethod { name, offset: off, ret, params, returns_struct }
}

/// Resolve GUID-typed data symbols against the image bytes.
/// Returns (named GUID constants, `__commie_uuid_N` values keyed by N).
pub fn read_guids(dll: &Path, data: &[(String, String, u16, u32)]) -> Result<(Vec<GuidSym>, HashMap<usize, String>)> {
    use object::{Object, ObjectSection};
    let bytes = std::fs::read(dll)?;
    let obj = object::File::parse(&*bytes)?;
    let sections: Vec<_> = obj.sections().collect();
    let read = |sec: u16, off: u32, len: usize| -> Option<Vec<u8>> {
        let s = sections.get((sec as usize).checked_sub(1)?)?;
        let d = s.data().ok()?;
        let off = off as usize;
        d.get(off..off + len).map(|x| x.to_vec())
    };
    let mut guids = Vec::new();
    let mut uuids = HashMap::new();
    for (name, tn, sec, off) in data {
        let (kind, len) = match tn.as_str() {
            "_GUID" => ("guid", 16),
            "_tagpropertykey" | "PROPERTYKEY" => ("propertykey", 20),
            "DEVPROPKEY" => ("devpropkey", 20),
            _ => continue,
        };
        let Some(b) = read(*sec, *off, len) else { continue };
        let guid = guid::format(&b);
        if let Some(n) = name.strip_prefix("__commie_uuid_") {
            if let Ok(n) = n.parse::<usize>() {
                uuids.insert(n, guid);
            }
            continue;
        }
        let pid = (len == 20).then(|| u32::from_le_bytes(b[16..20].try_into().unwrap()));
        guids.push(GuidSym { name: name.clone(), guid, kind: kind.into(), pid, seen_in: 0 });
    }
    Ok((guids, uuids))
}
