//! Compressed files, within what static asset hosting takes.
use anyhow::{Result, ensure};
use flate2::{Compression, write::GzEncoder};
use rayon::prelude::*;
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Records go into a batch until it has this many uncompressed JSON bytes.
const BATCH_BYTES: usize = 256 * 1024;
const MAX_ASSET: usize = 25 * 1024 * 1024;

pub struct Writer {
    dir: PathBuf,
    pub files: usize,
    pub bytes: usize,
}

fn gzip(data: &[u8]) -> Result<Vec<u8>> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::best());
    std::io::Write::write_all(&mut enc, data)?;
    Ok(enc.finish()?)
}

impl Writer {
    pub fn new(dir: &Path) -> Result<Writer> {
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
        fs::create_dir_all(dir)?;
        Ok(Writer { dir: dir.into(), files: 0, bytes: 0 })
    }

    /// `<name>.json.gz` for each document.
    pub fn json(&mut self, docs: Vec<(String, Value)>) -> Result<()> {
        self.compressed(docs.into_par_iter().map(|(n, v)| Ok((n, serde_json::to_vec(&v)?))).collect::<Result<_>>()?)
    }

    fn compressed(&mut self, docs: Vec<(String, Vec<u8>)>) -> Result<()> {
        for (n, _) in &docs {
            fs::create_dir_all(self.dir.join(n).parent().unwrap())?;
        }
        let sizes: Vec<usize> = docs
            .par_iter()
            .map(|(n, v)| {
                let z = gzip(v)?;
                ensure!(z.len() < MAX_ASSET, "{n} is too large");
                fs::write(self.dir.join(format!("{n}.json.gz")), &z)?;
                Ok(z.len())
            })
            .collect::<Result<_>>()?;
        self.files += sizes.len();
        self.bytes += sizes.iter().sum::<usize>();
        Ok(())
    }

    /// Records (serialized) in `e/<n>`; returns the first record of each batch.
    pub fn batches(&mut self, records: Vec<Vec<u8>>) -> Result<Vec<usize>> {
        let mut starts = vec![];
        let mut docs: Vec<(String, Vec<u8>)> = vec![];
        for (i, r) in records.into_iter().enumerate() {
            if docs.last().is_none_or(|(_, d)| d.len() + r.len() > BATCH_BYTES) {
                starts.push(i);
                docs.push((format!("e/{}", docs.len()), vec![]));
            }
            let d = &mut docs.last_mut().unwrap().1;
            d.push(if d.is_empty() { b'[' } else { b',' });
            d.extend(r);
        }
        docs.iter_mut().for_each(|(_, d)| d.push(b']'));
        self.compressed(docs)?;
        Ok(starts)
    }

    pub fn plain(&mut self, name: &str, v: &Value) -> Result<()> {
        fs::write(self.dir.join(name), serde_json::to_vec(v)?)?;
        self.files += 1;
        Ok(())
    }
}

pub fn url_escape(s: &str) -> String {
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
