//! SDK and WDK headers as compiled: vtable types, `__declspec(uuid)` records and GUID constants.
//!
//! Each type appears once, as its defining header declares it. Types are as CodeView has
//! them: typedefs resolved (except HRESULT), no parameter names.
mod compile;
mod pdbread;
mod prerequisites;

pub use compile::{Cfg, run};
use serde::{Deserialize, Serialize};

pub const FILE: &str = "headers.json";
/// The WDK's kernel-mode headers: apart, because they declare their own `IUnknown` and
/// `IID_IUnknown` (`km/punknown.h`), which are another interface of the same names.
pub const KERNEL_FILE: &str = "kernel-headers.json";

#[derive(Serialize, Deserialize, Default)]
pub struct HeaderFacts {
    pub sdk_version: String,
    /// The WDK package's, if its headers were compiled too (`wdk/...`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wdk_version: Option<String>,
    /// Kernel mode: the WDK's `km/` and `shared/`.
    #[serde(default)]
    pub kernel: bool,
    pub types: Vec<VType>,
    /// Every `__declspec(uuid)` record; a name may appear with several GUIDs.
    pub uuids: Vec<UuidOf>,
    pub guids: Vec<GuidSym>,
    /// Names `X` that headers `#define X XA` / `#define X XW`. The preprocessor renames COM
    /// methods called `X` too (`GetObject` is `GetObjectA` in `types`).
    pub aw_macros: Vec<String>,
}

/// What compiling one header gave.
#[derive(Debug, Default)]
pub(super) struct HeaderExtract {
    /// Path relative to the SDK include dir, e.g. `um/ShObjIdl_core.h`.
    pub header: String,
    pub ok: bool,
    /// Which prelude variant compiled (see sdk::preludes).
    pub variant: Option<usize>,
    pub error: Option<String>,
    /// Classes/structs with a vtable whose definition is attributed to this header
    /// (or to a header that could not be compiled on its own).
    pub types: Vec<VType>,
    /// Named GUID-valued data symbols (DEFINE_GUID under INITGUID, PROPERTYKEYs, ...).
    pub guids: Vec<GuidSym>,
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
    /// It returns a struct or union by value, which MSVC returns through a pointer that callers pass.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub returns_struct: bool,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct GuidSym {
    pub name: String,
    pub guid: String,
    /// `guid`, `propertykey` or `devpropkey`.
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Compilation units that defined it (constants carry no source location).
    #[serde(default)]
    pub seen_in: u32,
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

