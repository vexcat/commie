//! The COM part of the registry, as component manifests write it.
//!
//! Every key under the Classes roots (`CLSID`, `Interface`, `TypeLib`, `AppID`, ProgIDs, file
//! types, ...), WinRT's activation keys and OLE's own settings, with all their values. Nothing
//! is interpreted: `$(runtime.*)` variables stay, and so do odd or misspelled keys.
use anyhow::Result;
use commie_assets::windows::current_manifests;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

pub const FILE: &str = "registry.json";

#[derive(Serialize, Deserialize, Default)]
pub struct RegistryFacts {
    /// By component id.
    pub components: BTreeMap<String, Vec<Key>>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct Key {
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<Value>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Value {
    /// Empty: the key's default value.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub data: String,
}

const ROOTS: [&str; 8] = [
    r"hkey_classes_root\",
    r"hkey_local_machine\software\classes\",
    r"hkey_local_machine\software\wow6432node\classes\",
    r"hkey_current_user\software\classes\",
    r"hkey_local_machine\software\microsoft\windowsruntime\",
    r"hkey_local_machine\software\wow6432node\microsoft\windowsruntime\",
    r"hkey_local_machine\software\microsoft\ole\",
    r"hkey_local_machine\software\microsoft\com3\",
];

pub fn run(corpus: &Path, out: &Path) -> Result<()> {
    let manifests = current_manifests(corpus, |k| ROOTS.iter().any(|r| k.starts_with(r) || k == r.trim_end_matches('\\')))?;
    let components: BTreeMap<String, Vec<Key>> = manifests
        .into_iter()
        .filter(|m| !m.keys.is_empty())
        .map(|m| {
            let keys = m.keys.into_iter().map(|(path, vs)| Key { path, values: vs.into_iter().map(|(name, ty, data)| Value { name, ty, data }).collect() });
            (m.id, keys.collect())
        })
        .collect();
    eprintln!("{} keys from {} components", components.values().map(Vec::len).sum::<usize>(), components.len());
    commie_core::save(out, &RegistryFacts { components })
}
