//! What every stage shares: GUIDs, Microsoft decorated names, and reading/writing documents.
pub mod guid;
pub mod msname;
pub mod symbol;

use anyhow::{Context, Result};
use serde::{Serialize, de::DeserializeOwned};
use std::path::Path;

/// Read a JSON document.
pub fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let data = std::fs::read(path).with_context(|| path.display().to_string())?;
    serde_json::from_slice(&data).with_context(|| path.display().to_string())
}

/// Write a JSON document; a reader never sees half of one.
pub fn save<T: Serialize>(path: &Path, doc: &T) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = path.with_extension("tmp");
    let mut w = std::io::BufWriter::new(std::fs::File::create(&tmp).with_context(|| tmp.display().to_string())?);
    serde_json::to_writer(&mut w, doc)?;
    std::io::Write::flush(&mut w)?;
    std::fs::rename(&tmp, path).with_context(|| path.display().to_string())
}

/// For `#[serde(skip_serializing_if)]`.
pub fn is_false(v: &bool) -> bool {
    !*v
}
