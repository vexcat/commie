//! The site: one JSON record per item with a page ([`pages`]) and per implementation
//! ([`implementations`]), the indexes searched (by the worker; `web/search.js`)
//! ([`index`]), the sitemap ([`sitemap`]), and the static files around them, ready to publish. The
//! worker (`worker/`) makes HTML pages of the records.
//!
//! Everything shown was decided by the merge. Here vtables are flattened, lists are turned
//! around (an interface's implementers) and cut to what a page can show.
//!
//! Layout under `<out>/data/`, all gzip'd JSON except `meta.json`:
//!   meta.json      counts, batch boundaries, chunk sizes, where the site is published
//!   e/<n>          item records, ids batch_starts[n]..
//!   c/<n>          name catalog chunks: [[name, kind, url], ...]
//!   g/<xx>         GUID -> [id, ...], xx = first 2 hex digits
//!   i/<xx>         implementations' file (component/version/path) -> {class (name, CLSID or vftable RVA): id}, xx = fnv1a & 0xff
//!   n/<xx>         lowercase exact name -> [id, ...], xx = fnv1a & 0xff
//!   t/<hex>        trigram -> delta-encoded name ids, hex = the trigram's first two characters
mod implementations;
mod index;
mod output;
mod pages;
mod sitemap;

use anyhow::Result;
use commie_merge::catalog::{Catalog, Item, Kind};
use implementations::Implementations;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

/// Static files, as the repository has them.
const STATIC: [(&str, &[u8]); 6] = [
    ("app.js", include_bytes!("../web/app.js")),
    ("common.js", include_bytes!("../web/common.js")),
    // Run by the worker; and by app.js, if it is set to search over data/ itself.
    ("search.js", include_bytes!("../web/search.js")),
    ("app.css", include_bytes!("../web/app.css")),
    ("favicon.svg", include_bytes!("../web/favicon.svg")),
    // The same at 16, 32 and 48 pixels, for what doesn't take SVG.
    ("favicon.ico", include_bytes!("../web/favicon.ico")),
];

/// Canonical URL: `/g/<guid>`, or `/winrt/<name>` for WinRT types without a GUID (runtime classes
/// are identified by name). Anything else without a GUID gets no page.
fn href(e: &Item) -> Option<String> {
    match &e.guid {
        Some(g) => Some(format!("/g/{g}")),
        None if e.kind() == Kind::RuntimeClass || e.winrt.is_some() => Some(format!("/winrt/{}", output::url_escape(&e.name))),
        None => None,
    }
}

/// Items with a page, numbered as the site numbers them.
struct Pages<'a> {
    catalog: &'a Catalog,
    /// Page -> item.
    items: Vec<u32>,
    /// Item -> URL.
    urls: Vec<Option<String>>,
    /// Their pages come after the items'.
    implementations: Implementations<'a>,
}

impl<'a> Pages<'a> {
    fn iter(&self) -> impl Iterator<Item = (usize, &'a Item, &str)> {
        self.items.iter().enumerate().map(|(p, &i)| (p, &self.catalog.items[i as usize], self.urls[i as usize].as_deref().unwrap()))
    }
}

/// `url` is where the site will be published (`https://host`), for what has to be absolute.
pub fn run(catalog: &Path, out: &Path, url: Option<&str>) -> Result<()> {
    let origin = url.map(sitemap::origin).transpose()?;
    let catalog: Catalog = commie_core::load(catalog)?;
    let urls: Vec<Option<String>> = catalog.items.iter().map(href).collect();
    let items = (0..urls.len() as u32).filter(|&i| urls[i as usize].is_some()).collect();
    let pages = Pages { catalog: &catalog, items, urls, implementations: Implementations::new(&catalog) };
    eprintln!("{} pages of items; {} types without a GUID have none", pages.items.len(), catalog.items.len() - pages.items.len());
    eprintln!("{} pages of implementations", pages.implementations.0.len());

    // Into a fresh directory, then swapped in: a failed build leaves the old site alone.
    let mut w = output::Writer::new(&out.join("data.new"))?;
    let batch_starts = w.batches(pages::records(&pages))?;
    let names = index::write(&pages, &mut w)?;
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for (_, e, _) in pages.iter() {
        *counts.entry(e.kind().name()).or_default() += 1;
    }
    counts.insert("implementation", pages.implementations.0.len());
    let meta = json!({
        "sdk": catalog.sdk,
        "windows": catalog.build,
        "items": pages.items.len(),
        "names": names,
        "counts": counts,
        "batch_starts": batch_starts,
        "catalog_chunk": index::CATALOG_CHUNK,
        "url": origin,
    });
    w.plain("meta.json", &meta)?;
    let data = out.join("data");
    if data.exists() {
        std::fs::remove_dir_all(&data)?;
    }
    std::fs::rename(out.join("data.new"), &data)?;
    std::fs::create_dir_all(out.join("static"))?;
    for (name, content) in STATIC {
        std::fs::write(out.join("static").join(name), content)?;
    }
    // (Not implementations: their pages ask not to be indexed.)
    sitemap::write(out, origin, pages.iter().map(|(_, _, url)| url).collect())?;
    eprintln!("{names} names; {} data files, {:.1} MiB compressed", w.files, w.bytes as f64 / 1048576.0);
    eprintln!("{counts:?}");
    Ok(())
}
