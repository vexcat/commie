//! x64 PE images: sections, imports, exports and the symbols at an address.
use crate::symbols::{PdbRef, Publics};
use crate::windows::CompFile;
use commie_core::guid;
use object::LittleEndian as LE;
use object::Object;
use object::read::pe::{ImageNtHeaders, ImageThunkData, PeFile64};
use std::collections::HashMap;
use std::fs;

pub struct Sec<'a> {
    pub va: u64,
    pub vsize: u64,
    pub data: &'a [u8],
    pub exec: bool,
    pub write: bool,
}

/// Names of functions other DLLs export by ordinal only (oleaut32's BSTR_UserSize, ...),
/// from the corpus's own copies of those DLLs.
pub struct Ordinals {
    paths: HashMap<String, std::path::PathBuf>,
    cache: std::sync::Mutex<HashMap<String, std::sync::Arc<HashMap<u16, String>>>>,
}

impl Ordinals {
    pub fn none() -> Self {
        Ordinals { paths: HashMap::new(), cache: Default::default() }
    }

    /// The corpus's system32 DLLs.
    pub fn system(files: &[CompFile]) -> Self {
        Ordinals {
            paths: files
                .iter()
                .filter_map(|f| f.path.strip_prefix("%systemroot%\\system32\\").filter(|n| !n.contains('\\')).map(|n| (n.to_string(), f.file.clone())))
                .collect(),
            cache: Default::default(),
        }
    }

    fn name(&self, dll: &str, ord: u16) -> Option<String> {
        let table = {
            let mut c = self.cache.lock().unwrap();
            c.entry(dll.to_string())
                .or_insert_with(|| {
                    let mut m = HashMap::new();
                    if let Some(data) = self.paths.get(dll).and_then(|p| fs::read(p).ok()) {
                        if let Ok(pe) = PeFile64::parse(&*data) {
                            if let Ok(Some(t)) = pe.export_table() {
                                for e in t.exports().unwrap_or_default() {
                                    if let Some(n) = e.name {
                                        m.insert(e.ordinal.0, String::from_utf8_lossy(n).into_owned());
                                    }
                                }
                            }
                        }
                    }
                    std::sync::Arc::new(m)
                })
                .clone()
        };
        table.get(&ord).cloned()
    }
}

pub struct Image<'a> {
    pub base: u64,
    end: u64,
    /// Where the loader starts it; 0 if it has no entry point.
    pub entry: u64,
    pub dll: bool,
    pub secs: Vec<Sec<'a>>,
    /// Import thunk / IAT slot VA -> imported function name.
    pub iat: HashMap<u64, String>,
    exports: HashMap<u64, String>,
    /// Where functions start, as the exception directory says (in pieces, if they are split).
    pub unwind: Vec<u32>,
    pubs: Option<&'a Publics>,
}

impl<'a> Image<'a> {
    pub fn parse(data: &'a [u8], ords: &Ordinals, pubs: Option<&'a Publics>) -> Option<Image<'a>> {
        let pe = PeFile64::parse(data).ok()?;
        let nt = pe.nt_headers();
        if nt.file_header().machine.get(LE) != object::pe::IMAGE_FILE_MACHINE_AMD64 {
            return None;
        }
        let base = nt.optional_header().image_base.get(LE);
        let size = nt.optional_header().size_of_image.get(LE) as u64;
        let mut secs = Vec::new();
        for s in pe.section_table().iter() {
            let (off, len) = s.pe_file_range();
            let data = data.get(off as usize..(off + len) as usize).unwrap_or(&[]);
            secs.push(Sec {
                va: base + s.virtual_address.get(LE) as u64,
                vsize: (s.virtual_size.get(LE) as u64).max(len as u64),
                data,
                exec: s.characteristics.get(LE).0 & 0x2000_0000 != 0,
                write: s.characteristics.get(LE).0 & 0x8000_0000 != 0,
            });
        }
        let mut img = Image { base, end: base + size, entry: nt.optional_header().address_of_entry_point.get(LE) as u64, dll: nt.file_header().characteristics.get(LE).0 & 0x2000 != 0, secs, iat: HashMap::new(), exports: HashMap::new(), unwind: vec![], pubs };
        if let Ok(Some(t)) = pe.import_table() {
            if let Ok(mut ds) = t.descriptors() {
                while let Ok(Some(d)) = ds.next() {
                    let first = d.first_thunk.get(LE);
                    let orig = d.original_first_thunk.get(LE);
                    let dll = t.name(d.name.get(LE)).map(|n| String::from_utf8_lossy(n).to_ascii_lowercase()).unwrap_or_default();
                    let Ok(mut th) = t.thunks(if orig != 0 { orig } else { first }) else { continue };
                    let mut k = 0u64;
                    while let Ok(Some(x)) = th.next::<object::pe::ImageNtHeaders64>() {
                        let name = if x.is_ordinal() {
                            ords.name(&dll, x.ordinal())
                        } else {
                            t.hint_name(x.address()).ok().map(|(_, n)| String::from_utf8_lossy(n).into_owned())
                        };
                        if let Some(n) = name {
                            img.iat.insert(base + first as u64 + 8 * k, n);
                        }
                        k += 1;
                    }
                }
            }
        }
        // Delay-loaded imports (Windows' proxies delay-load their user-marshal routines).
        if let Ok(Some(t)) = pe.delay_load_import_table() {
            if let Ok(mut ds) = t.descriptors() {
                while let Ok(Some(d)) = ds.next() {
                    let iat = d.import_address_table_rva.get(LE);
                    let dll = t.name(d.dll_name_rva.get(LE)).map(|n| String::from_utf8_lossy(n).to_ascii_lowercase()).unwrap_or_default();
                    let Ok(mut th) = t.thunks(d.import_name_table_rva.get(LE)) else { continue };
                    let mut k = 0u64;
                    while let Ok(Some(x)) = th.next::<object::pe::ImageNtHeaders64>() {
                        let name = if x.is_ordinal() {
                            ords.name(&dll, x.ordinal())
                        } else {
                            t.hint_name(x.address()).ok().map(|(_, n)| String::from_utf8_lossy(n).into_owned())
                        };
                        if let Some(n) = name {
                            img.iat.insert(base + iat as u64 + 8 * k, n);
                        }
                        k += 1;
                    }
                }
            }
        }
        if let Ok(Some(t)) = pe.export_table() {
            if let Ok(es) = t.exports() {
                for e in es {
                    if let (Some(n), object::read::pe::ExportTarget::Address(a)) = (e.name, e.target) {
                        img.exports.insert(base + a as u64, String::from_utf8_lossy(n).into_owned());
                    }
                }
            }
        }
        if let Some(d) = pe.data_directory(object::pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) {
            let (at, size) = d.address_range();
            let all = img.bytes(base + at as u64, size as usize).unwrap_or(&[]);
            // { begin, end, unwind info }
            img.unwind = all.chunks_exact(12).map(|f| u32::from_le_bytes(f[..4].try_into().unwrap())).filter(|&f| f != 0).collect();
        }
        Some(img)
    }

    /// An image of one code section followed by read-only data (for tests).
    pub fn synthetic(base: u64, code: &'a [u8], data: &'a [u8]) -> Self {
        let sec = |va, data: &'a [u8], exec| Sec { va, vsize: 0x1000, data, exec, write: false };
        Image { base, end: base + 0x2000, entry: 0, dll: true, secs: vec![sec(base, code, true), sec(base + 0x1000, data, false)], iat: HashMap::new(), exports: HashMap::new(), unwind: vec![], pubs: None }
    }

    /// Address of an exported function.
    pub fn export(&self, name: &str) -> Option<u64> {
        self.exports.iter().find(|e| e.1 == name).map(|e| *e.0)
    }

    pub fn sec(&self, va: u64) -> Option<&Sec<'a>> {
        self.secs.iter().find(|s| va >= s.va && va < s.va + s.vsize)
    }
    pub fn bytes(&self, va: u64, n: usize) -> Option<&'a [u8]> {
        let s = self.sec(va)?;
        let o = (va - s.va) as usize;
        s.data.get(o..o + n)
    }
    pub fn u8(&self, va: u64) -> Option<u8> {
        self.bytes(va, 1).map(|b| b[0])
    }
    pub fn u16(&self, va: u64) -> Option<u16> {
        self.bytes(va, 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
    }
    pub fn i16(&self, va: u64) -> Option<i16> {
        self.u16(va).map(|v| v as i16)
    }
    pub fn u32(&self, va: u64) -> Option<u32> {
        self.bytes(va, 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn u64(&self, va: u64) -> Option<u64> {
        self.bytes(va, 8).map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    }
    pub fn inside(&self, v: u64) -> bool {
        v >= self.base && v < self.end
    }
    /// The code addresses in a row at `rva`, as a vftable has them, up to `end`.
    pub fn functions(&self, rva: u32, end: u32) -> Vec<u32> {
        let code = |a: u32| self.u64(self.base + a as u64).filter(|&f| self.sec(f).is_some_and(|s| s.exec)).map(|f| (f - self.base) as u32);
        (0..4096).map(|k| rva + 8 * k).take_while(|a| *a < end).map_while(code).collect()
    }
    /// A non-null pointer into the image.
    pub fn ptr(&self, va: u64) -> Option<u64> {
        self.u64(va).filter(|&v| self.inside(v))
    }
    pub fn guid(&self, va: u64) -> Option<String> {
        self.bytes(va, 16).map(guid::format)
    }
    pub fn ident(&self, va: u64) -> Option<String> {
        let s = self.sec(va)?;
        let o = (va - s.va) as usize;
        let rest = s.data.get(o..)?;
        let n = rest.iter().position(|&b| b == 0)?;
        let b = &rest[..n];
        let ok = (1..=256).contains(&n)
            && (b[0].is_ascii_alphabetic() || b[0] == b'_')
            && b.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_');
        ok.then(|| String::from_utf8_lossy(b).into_owned())
    }
    /// Public symbols at `va` (decorated), from the PDB.
    pub fn syms(&self, va: u64) -> &[String] {
        match (self.pubs, va.checked_sub(self.base)) {
            (Some(p), Some(rva)) if rva < u32::MAX as u64 => p.names(rva as u32),
            _ => &[],
        }
    }
    /// A public symbol at `va` that is `<prefix>X<suffix>`: X (C or C++ decorated).
    pub fn sym_part(&self, va: u64, prefix: &str, suffix: &str) -> Option<String> {
        self.syms(va).iter().find_map(|n| {
            let n = n.strip_prefix('?').map(|m| m.split('@').next().unwrap_or(m)).unwrap_or(n);
            n.strip_prefix(prefix)?.strip_suffix(suffix).filter(|x| !x.is_empty()).map(String::from)
        })
    }
    /// Name of the function at `va`: an export, a symbol, or the import an import thunk jumps to.
    pub fn func_name(&self, va: u64) -> Option<String> {
        if let Some(n) = self.exports.get(&va) {
            return Some(n.clone());
        }
        if let Some(n) = self.syms(va).iter().find(|n| !n.starts_with("__imp_")) {
            return Some(n.clone());
        }
        let b = self.bytes(va, 7)?;
        let (rel, len) = match b {
            [0xff, 0x25, ..] => (i32::from_le_bytes(b[2..6].try_into().unwrap()), 6),
            [0x48, 0xff, 0x25, ..] => (i32::from_le_bytes(b[3..7].try_into().unwrap()), 7),
            _ => return None,
        };
        self.iat.get(&(va.wrapping_add(len).wrapping_add(rel as i64 as u64))).cloned()
    }
}

/// CodeView RSDS record of a PE file.
pub fn pdb_ref(data: &[u8]) -> Option<PdbRef> {
    let pe = PeFile64::parse(data).ok()?;
    let cv = pe.pdb_info().ok()??;
    Some(PdbRef {
        name: String::from_utf8_lossy(cv.path()).rsplit(['\\', '/']).next().unwrap_or("").to_string(),
        guid: guid::format(&cv.guid()),
        age: cv.age(),
    })
}
