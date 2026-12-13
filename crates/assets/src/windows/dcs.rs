//! Payload files that components keep compressed (optional features, mostly): `DCS\x01`, the number
//! of blocks and the whole length, then blocks: their compressed length (plus 4), their length, LZMS data.
use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use libloading::{Library, Symbol};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::ffi::{c_int, c_void};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::ptr::null_mut;

const MAGIC: &[u8] = b"DCS\x01";
/// `WIMLIB_COMPRESSION_TYPE_LZMS`
const LZMS: c_int = 3;
/// More than any block has (1 MiB, so far).
const MAX_BLOCK: usize = 64 << 20;

type Create = unsafe extern "C" fn(c_int, usize, *mut *mut c_void) -> c_int;
type Decompress = unsafe extern "C" fn(*const c_void, usize, *mut c_void, usize, *mut c_void) -> c_int;
type Free = unsafe extern "C" fn(*mut c_void);

/// wimlib's decompressor.
struct Wimlib(Library);

impl Wimlib {
    fn open(dir: &Path) -> Result<Wimlib> {
        let p = fs::canonicalize(dir.join("libwim.so.15")).with_context(|| format!("wimlib in {}; see README", dir.display()))?;
        // SAFETY: wimlib's initialization has no preconditions.
        Ok(Wimlib(unsafe { Library::new(&p) }.with_context(|| p.display().to_string())?))
    }

    fn lzms(&self, data: &[u8], len: usize) -> Result<Vec<u8>> {
        ensure!(len <= MAX_BLOCK, "a block of {len} bytes");
        let mut out = vec![0u8; len];
        // SAFETY: the signatures are wimlib.h's; the lengths are those of the buffers.
        unsafe {
            let create: Symbol<Create> = self.0.get(b"wimlib_create_decompressor")?;
            let decompress: Symbol<Decompress> = self.0.get(b"wimlib_decompress")?;
            let free: Symbol<Free> = self.0.get(b"wimlib_free_decompressor")?;
            let mut d = null_mut();
            let r = create(LZMS, len, &mut d);
            ensure!(r == 0, "wimlib_create_decompressor: {r}");
            let r = decompress(data.as_ptr().cast(), data.len(), out.as_mut_ptr().cast(), len, d);
            free(d);
            ensure!(r == 0, "wimlib_decompress: {r}");
        }
        Ok(out)
    }
}

/// (compressed data, length) of each block.
fn blocks(file: &[u8]) -> Result<Vec<(&[u8], usize)>> {
    fn u32_at(b: &[u8], o: usize) -> Result<usize> {
        Ok(u32::from_le_bytes(b.get(o..o + 4).context("cut short")?.try_into().unwrap()) as usize)
    }
    ensure!(file.starts_with(MAGIC), "not DCS");
    let (count, total) = (u32_at(file, 4)?, u32_at(file, 8)?);
    let mut at = 12;
    let mut out = Vec::new();
    for _ in 0..count {
        let (size, len) = (u32_at(file, at)?, u32_at(file, at + 4)?);
        ensure!(size >= 4, "a block of {size} bytes");
        out.push((file.get(at + 8..at + 4 + size).context("cut short")?, len));
        at += 4 + size;
    }
    ensure!(at == file.len(), "{} bytes after the last block", file.len() - at);
    ensure!(out.iter().map(|b| b.1).sum::<usize>() == total, "blocks don't add up to {total} bytes");
    Ok(out)
}

/// The SHA-256 that a component's manifest has for one of its files.
fn expected_hash(manifest: &Path, name: &str) -> Result<Vec<u8>> {
    let text = fs::read_to_string(manifest).with_context(|| manifest.display().to_string())?;
    let doc = roxmltree::Document::parse_with_options(text.trim_start_matches('\u{feff}'), roxmltree::ParsingOptions { allow_dtd: true, ..Default::default() })?;
    let file = doc.root_element().children().find(|n| n.has_tag_name("file") && n.attribute("name").is_some_and(|x| x.eq_ignore_ascii_case(name))).context("not in the manifest")?;
    let inside = |tag: &str| file.descendants().find(|n| n.tag_name().name() == tag);
    let sha256 = inside("DigestMethod").and_then(|n| n.attribute("Algorithm")).is_some_and(|a| a.ends_with("#sha256"));
    let value = inside("DigestValue").and_then(|n| n.text()).filter(|_| sha256).context("no SHA-256 in the manifest")?;
    Ok(base64::engine::general_purpose::STANDARD.decode(value.trim())?)
}

fn decode(lib: &Wimlib, corpus: &Path, id: &str, path: &Path) -> Result<()> {
    let data = fs::read(path)?;
    let mut out = Vec::new();
    for (b, len) in blocks(&data)? {
        out.extend(if b.len() == len { b.to_vec() } else { lib.lzms(b, len)? });
    }
    let name = path.file_name().unwrap().to_string_lossy();
    if Sha256::digest(&out).as_slice() != expected_hash(&corpus.join("manifests").join(format!("{id}.manifest")), &name)? {
        bail!("not what the manifest's hash says");
    }
    let tmp = path.with_file_name(format!("{name}.tmp"));
    fs::write(&tmp, out)?;
    Ok(fs::rename(tmp, path)?)
}

/// Decompress every payload file of a corpus that needs it, in place. One that doesn't come out as
/// its component's manifest says stays as it was. The manifests must be decoded.
pub fn decode_payload(corpus: &Path, lib: &Path) -> Result<()> {
    let lib = Wimlib::open(lib)?;
    let dirs: Vec<PathBuf> = fs::read_dir(corpus.join("components"))?.map(|e| Ok(e?.path())).collect::<Result<_>>()?;
    let results: Vec<(PathBuf, Result<()>)> = dirs
        .par_iter()
        .map(|dir| -> Result<Vec<_>> {
            let id = dir.file_name().unwrap().to_string_lossy();
            let mut out = Vec::new();
            for e in fs::read_dir(dir)? {
                let p = e?.path();
                let mut magic = [0; 4];
                if p.is_file() && fs::File::open(&p)?.read_exact(&mut magic).is_ok() && magic == MAGIC {
                    let r = decode(&lib, corpus, &id, &p);
                    out.push((p, r));
                }
            }
            Ok(out)
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .collect();
    let failed = results.iter().filter_map(|(p, r)| Some((p, r.as_ref().err()?))).map(|(p, e)| eprintln!("  {}: {e:#}", p.display())).count();
    eprintln!("{} compressed files decoded, {failed} failed", results.len() - failed);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let mut f = MAGIC.to_vec();
        for n in [2u32, 30, 4 + 3, 20] {
            f.extend(n.to_le_bytes());
        }
        f.extend(b"abc");
        for n in [4u32 + 1, 10] {
            f.extend(n.to_le_bytes());
        }
        f.extend(b"d");
        assert_eq!(blocks(&f).unwrap(), [(&b"abc"[..], 20), (&b"d"[..], 10)]);
        assert!(blocks(&f[..f.len() - 1]).is_err());
        f.push(0);
        assert!(blocks(&f).is_err());
    }
}
