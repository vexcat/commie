//! Intermediate records produced by extractors and consumed by `merge`.

use serde::{Deserialize, Serialize};

/// Everything extracted from compiling one SDK header.
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct HeaderExtract {
    /// Path relative to the SDK include dir, e.g. `um/ShObjIdl_core.h`.
    pub header: String,
    pub ok: bool,
    /// Which prelude variant compiled (see sdk::preludes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Classes/structs with a vtable whose definition is attributed to this header
    /// (or to a header that could not be compiled on its own).
    #[serde(default)]
    pub types: Vec<VType>,
    /// Named GUID-valued data symbols (DEFINE_GUID under INITGUID, PROPERTYKEYs, ...).
    #[serde(default)]
    pub guids: Vec<GuidSym>,
    /// Unused since uuids are collected per run (sdk.json `uuids`), kept for old files.
    #[serde(default)]
    pub uuids: Vec<UuidOf>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct VType {
    /// Fully qualified C++ name.
    pub name: String,
    /// Defining header, relative to the SDK include dir.
    pub file: String,
    pub line: u32,
    pub size: u64,
    /// IID (`__declspec(uuid)`), if declared with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guid: Option<String>,
    /// Direct non-virtual bases, in order.
    pub bases: Vec<String>,
    /// IID of each base as seen in the same translation unit (parallel to `bases`), so a base
    /// whose name is shared by unrelated interfaces resolves to the right one.
    #[serde(default)]
    pub base_guids: Vec<Option<String>>,
    /// Introduced virtual methods (not overrides), in vtable order.
    pub methods: Vec<VMethod>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct VMethod {
    pub name: String,
    /// x64 vtable byte offset (x86 = offset / 2).
    pub offset: u32,
    pub ret: String,
    pub params: Vec<String>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GuidSym {
    pub name: String,
    pub guid: String,
    /// `guid`, `propertykey` or `devpropkey`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct UuidOf {
    pub name: String,
    pub guid: String,
    /// Keyword the record was declared with: `class` (MIDL coclasses), `struct`, ...
    pub tag: String,
}

impl VType {
    /// Identity of a type across translation units: (IID, name) when it has an IID, so
    /// unrelated interfaces sharing a name (IResourceManager in strmif.h and transact.h)
    /// stay distinct; just the name otherwise, and for WinRT `ABI::` types.
    pub fn key(&self) -> String {
        match &self.guid {
            Some(g) if !self.name.starts_with("ABI::") => format!("{g}|{}", self.name),
            _ => self.name.clone(),
        }
    }
}

pub fn fmt_guid(b: &[u8]) -> String {
    let d1 = u32::from_le_bytes(b[0..4].try_into().unwrap());
    let d2 = u16::from_le_bytes(b[4..6].try_into().unwrap());
    let d3 = u16::from_le_bytes(b[6..8].try_into().unwrap());
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}
