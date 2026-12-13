//! Extract WinRT interfaces, delegates and runtime classes from .winmd (ECMA-335) files: the
//! SDK's, and those that Windows' components install.
//!
//! Files are kept apart: unrelated ones declare types of the same names (WinUI 2 and 3).

use anyhow::{Result, anyhow};
use commie_assets::windows::current_files;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::path::Path;
use windows_metadata::reader::{HasAttributes, Index, TypeCategory, TypeDef};
use windows_metadata::{Type, TypeName, Value};

pub const FILE: &str = "winmd.json";

#[derive(Serialize, Deserialize, Default)]
pub struct WinmdFacts {
    /// The SDK's first, then Windows' in component order.
    pub files: Vec<WinmdFile>,
    /// (file, error)
    pub errors: Vec<(String, String)>,
}

#[derive(Serialize, Deserialize, Default)]
pub struct WinmdFile {
    /// The component that installs it; none for the SDK's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub comp: Option<String>,
    pub path: String,
    pub interfaces: Vec<WInterface>,
    pub classes: Vec<WClass>,
    /// (name, underlying type)
    pub enums: Vec<(String, String)>,
    /// (name, types of the fields)
    pub structs: Vec<(String, Vec<String>)>,
}

#[derive(Serialize, Deserialize)]
pub struct WInterface {
    pub name: String,
    pub delegate: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generic_params: Vec<String>,
    pub iid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclusive_to: Option<String>,
    pub methods: Vec<WMethod>,
}

#[derive(Serialize, Deserialize)]
pub struct WMethod {
    /// ABI (vtable) name: the `OverloadAttribute` name when present.
    pub name: String,
    /// Projected name when it differs from the ABI name (overloads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projected: Option<String>,
    /// x64 vtable byte offset.
    pub offset: u32,
    pub ret: String,
    pub params: Vec<WParam>,
}

#[derive(Serialize, Deserialize)]
pub struct WParam {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub out: bool,
}

#[derive(Serialize, Deserialize)]
pub struct WClass {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_interface: Option<String>,
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub statics: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub factories: Vec<String>,
    pub activatable: bool,
}

pub fn fmt_name(t: &TypeName) -> String {
    let mut s = if t.namespace.is_empty() { t.name.clone() } else { format!("{}.{}", t.namespace, t.name) };
    if !t.generics.is_empty() {
        let base = windows_metadata::trim_tick(&s).to_string();
        s = format!("{base}<{}>", t.generics.iter().map(fmt_ty).collect::<Vec<_>>().join(", "));
    }
    s
}

pub fn fmt_ty(t: &Type) -> String {
    match t {
        Type::Void => "void".into(),
        Type::Bool => "Boolean".into(),
        Type::Char => "Char16".into(),
        Type::I8 => "Int8".into(),
        Type::U8 => "UInt8".into(),
        Type::I16 => "Int16".into(),
        Type::U16 => "UInt16".into(),
        Type::I32 => "Int32".into(),
        Type::U32 => "UInt32".into(),
        Type::I64 => "Int64".into(),
        Type::U64 => "UInt64".into(),
        Type::F32 => "Single".into(),
        Type::F64 => "Double".into(),
        Type::ISize => "IntPtr".into(),
        Type::USize => "UIntPtr".into(),
        Type::String => "String".into(),
        Type::Object => "Object".into(),
        Type::ClassName(n) | Type::ValueName(n) => {
            if n.namespace == "System" && n.name == "Guid" {
                "Guid".into()
            } else {
                fmt_name(n)
            }
        }
        Type::Array(e) => format!("{}[]", fmt_ty(e)),
        Type::Generic(n, _) => n.clone(),
        Type::RefMut(e) => format!("{}&", fmt_ty(e)),
        Type::RefConst(e) => format!("const {}&", fmt_ty(e)),
        Type::PtrMut(e, n) | Type::PtrConst(e, n) => format!("{}{}", fmt_ty(e), "*".repeat(*n)),
        Type::Ptr64(e, _) => format!("{}*", fmt_ty(e)),
        Type::ArrayFixed(e, n) => format!("{}[{n}]", fmt_ty(e)),
        Type::FnPtr(_) => "fnptr".into(),
    }
}

fn guid_attr(td: &TypeDef) -> Option<String> {
    let a = td.find_attribute("GuidAttribute")?;
    let v = a.value();
    let n: Vec<u64> = v
        .iter()
        .map(|(_, v)| match v {
            Value::U32(x) => *x as u64,
            Value::U16(x) => *x as u64,
            Value::U8(x) => *x as u64,
            _ => 0,
        })
        .collect();
    if n.len() != 11 {
        return None;
    }
    Some(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        n[0], n[1], n[2], n[3], n[4], n[5], n[6], n[7], n[8], n[9], n[10]
    ))
}

fn type_attr_values(td: &TypeDef, attr: &str) -> Vec<String> {
    td.attributes()
        .filter(|a| a.name() == attr)
        .flat_map(|a| {
            a.value().into_iter().filter_map(|(_, v)| match v {
                Value::TypeName(t) => Some(fmt_name(&t)),
                _ => None,
            })
        })
        .collect()
}

fn full(td: &TypeDef) -> String {
    format!("{}.{}", td.namespace(), td.name())
}

fn extract(path: &Path) -> Result<WinmdFile> {
    let index = Index::read(path).ok_or_else(|| anyhow!("cannot read {}", path.display()))?;
    let mut out = WinmdFile::default();
    for td in index.types() {
        if td.namespace().is_empty() {
            continue;
        }
        match td.category() {
            cat @ (TypeCategory::Interface | TypeCategory::Delegate) => {
                let delegate = cat == TypeCategory::Delegate;
                let gp: Vec<String> = td.generic_params().map(|g| g.name().to_string()).collect();
                let generics: Vec<Type> = gp.iter().enumerate().map(|(i, n)| Type::Generic(n.clone(), i as u16)).collect();
                // IInspectable = 6 slots; delegates derive from IUnknown = 3 slots.
                let first = if delegate { 3 } else { 6 };
                let mut methods = Vec::new();
                for m in td.methods() {
                    if delegate && m.name() != "Invoke" {
                        continue; // .ctor
                    }
                    let sig = m.signature(&generics);
                    let names: Vec<_> = m.params().filter(|p| p.sequence() > 0).map(|p| (p.name().to_string(), p.flags())).collect();
                    let params = sig
                        .types
                        .iter()
                        .enumerate()
                        .map(|(i, t)| {
                            let (name, flags) = names.get(i).cloned().unwrap_or_default();
                            let out = format!("{flags:?}").contains("Out");
                            WParam { name, ty: fmt_ty(t), out }
                        })
                        .collect();
                    let overload = m.find_attribute("OverloadAttribute").and_then(|a| {
                        a.value().into_iter().find_map(|(_, v)| match v {
                            Value::Utf8(s) | Value::Utf16(s) => Some(s),
                            _ => None,
                        })
                    });
                    let (name, projected) = match overload {
                        Some(o) if o != m.name() => (o, Some(m.name().to_string())),
                        _ => (m.name().to_string(), None),
                    };
                    methods.push(WMethod {
                        name,
                        projected,
                        offset: (first + methods.len() as u32) * 8,
                        ret: fmt_ty(&sig.return_type),
                        params,
                    });
                }
                let requires = if delegate {
                    vec![]
                } else {
                    td.interface_impls().map(|i| fmt_ty(&i.interface(&generics))).collect()
                };
                out.interfaces.push(WInterface {
                    name: full(&td),
                    delegate,
                    generic_params: gp,
                    iid: guid_attr(&td),
                    requires,
                    exclusive_to: type_attr_values(&td, "ExclusiveToAttribute").into_iter().next(),
                    methods,
                });
            }
            TypeCategory::Class => {
                let ext = td.extends().map(|e| format!("{}.{}", e.namespace(), e.name()));
                let mut default_interface = None;
                let mut interfaces = Vec::new();
                for i in td.interface_impls() {
                    let n = fmt_ty(&i.interface(&[]));
                    if i.has_attribute("DefaultAttribute") {
                        default_interface = Some(n.clone());
                    }
                    interfaces.push(n);
                }
                let activatable_attrs: Vec<_> = td.attributes().filter(|a| a.name() == "ActivatableAttribute").collect();
                out.classes.push(WClass {
                    name: full(&td),
                    extends: ext.filter(|e| e != "System.Object" && e != "System.Attribute"),
                    default_interface,
                    interfaces,
                    statics: type_attr_values(&td, "StaticAttribute"),
                    factories: type_attr_values(&td, "ActivatableAttribute")
                        .into_iter()
                        .chain(type_attr_values(&td, "ComposableAttribute"))
                        .collect(),
                    activatable: !activatable_attrs.is_empty(),
                });
            }
            TypeCategory::Enum => {
                // (`value__`, then the constants.)
                if let Some(f) = td.fields().next() {
                    out.enums.push((full(&td), fmt_ty(&f.ty())));
                }
            }
            // (API contracts are structs without fields.)
            TypeCategory::Struct if td.fields().next().is_some() => out.structs.push((full(&td), td.fields().map(|f| fmt_ty(&f.ty())).collect())),
            _ => {}
        }
    }
    out.interfaces.sort_by(|a, b| a.name.cmp(&b.name));
    out.classes.sort_by(|a, b| a.name.cmp(&b.name));
    out.enums.sort();
    out.structs.sort();
    Ok(out)
}

/// `sdk`: the SDK's metadata, all in one file. `corpus`: the Windows build, if there is one.
pub fn run(sdk: &Path, corpus: Option<&Path>, out: &Path) -> Result<()> {
    let name = sdk.file_name().unwrap().to_string_lossy();
    let mut doc = WinmdFacts { files: vec![WinmdFile { path: format!("UnionMetadata/{name}"), ..extract(sdk)? }], errors: vec![] };
    let mut files = corpus.map(current_files).transpose()?.unwrap_or_default();
    files.retain(|f| f.path.ends_with(".winmd") && f.file.exists());
    let read: Vec<_> = files.par_iter().map(|f| extract(&f.file)).collect();
    for (f, r) in files.into_iter().zip(read) {
        match r {
            Ok(w) => doc.files.push(WinmdFile { comp: Some(f.comp), path: f.path, ..w }),
            Err(e) => doc.errors.push((f.path, format!("{e:#}"))),
        }
    }
    let count = |n: fn(&WinmdFile) -> usize| doc.files.iter().map(n).sum::<usize>();
    eprintln!("{} files: {} interfaces/delegates, {} classes; {} unreadable", doc.files.len(), count(|f| f.interfaces.len()), count(|f| f.classes.len()), doc.errors.len());
    commie_core::save(out, &doc)
}
