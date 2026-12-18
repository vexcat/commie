//! Windows and SDK files: getting them, and opening them.
//!
//! * [`sdk`]: the Windows SDK, CRT and ATL through `xwin`, plus the packages of the same
//!   Visual Studio manifest that it doesn't unpack (WinRT metadata, .NET Framework SDK), and
//!   the Windows Driver Kit's headers;
//! * [`windows`]: a Windows build's components out of its installation media;
//! * [`symbols`]: the public symbols of its binaries;
//! * [`image`]: a binary, opened. [`Binaries`] runs a strategy over all of them.
//!
//! Nothing here interprets what the files say about COM.
pub mod image;
pub mod sdk;
pub mod symbols;
pub mod windows;

use anyhow::Result;
use image::{Image, Ordinals, pdb_ref};
use rayon::prelude::*;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use symbols::Publics;
use windows::CompFile;

/// Every x64 binary of a Windows build, with the cached symbols.
pub struct Binaries {
    pub files: Vec<CompFile>,
    ords: Ordinals,
    symbols: PathBuf,
}

impl Binaries {
    pub fn open(corpus: &Path, symbols: &Path) -> Result<Binaries> {
        let mut files = windows::x64_binaries(corpus)?;
        files.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.comp.cmp(&b.comp)));
        eprintln!("{} x64 binaries", files.len());
        let ords = Ordinals::system(&files);
        Ok(Binaries { files, ords, symbols: symbols.into() })
    }

    /// Keep the binaries whose installed path ends with this.
    pub fn retain(&mut self, suffix: &str) {
        let s = suffix.to_ascii_lowercase();
        self.files.retain(|f| f.path.ends_with(&s));
    }

    /// Run `f` on every binary, in parallel; results are in path order.
    pub fn scan<T: Send>(&self, f: impl Fn(&CompFile, &Image, Option<&Publics>) -> Option<T> + Sync) -> Vec<T> {
        let done = AtomicUsize::new(0);
        self.files
            .par_iter()
            .with_max_len(1)
            .filter_map(|file| {
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if n % 1000 == 0 {
                    eprintln!("  {n}/{}", self.files.len());
                }
                let data = std::fs::read(&file.file).ok()?;
                let pubs = pdb_ref(&data).and_then(|r| symbols::load(&self.symbols, &r).ok().flatten());
                let img = Image::parse(&data, &self.ords, pubs.as_ref())?;
                f(file, &img, pubs.as_ref())
            })
            .collect()
    }
}
