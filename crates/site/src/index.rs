//! What search (`web/search.js`, run by the worker) looks things up in: trigrams over a sorted name catalog, exact names, GUIDs.
use crate::Pages;
use crate::output::Writer;
use anyhow::Result;
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const CATALOG_CHUNK: usize = 4096;

pub fn fnv1a(s: &str) -> u32 {
    s.bytes().fold(0x811c9dc5, |h, b| (h ^ b as u32).wrapping_mul(0x01000193))
}

/// Writes every index; returns how many names there are.
pub fn write(pages: &Pages, w: &mut Writer) -> Result<usize> {
    // Names: items', aliases, Name::Method.
    let mut names: Vec<(String, &str, usize, String)> = Vec::new();
    for (p, e, url) in pages.iter() {
        names.push((e.name.clone(), e.kind().name(), p, url.into()));
        for a in &e.aliases {
            names.push((a.clone(), "alias", p, url.into()));
        }
        let methods = e.interface.iter().flat_map(|f| &f.methods).filter(|m| !m.inherited).map(|m| &m.name);
        for m in methods.chain(e.dispatch.iter().chain(&e.members).map(|m| &m.name)).filter(|m| !m.is_empty()) {
            // Method rows point at the vtable row's anchor.
            names.push((format!("{}::{m}", e.name), "method", p, format!("{url}#m-{m}")));
        }
    }
    // Ordered so that earlier is shorter is better.
    names.sort_by_cached_key(|n| (n.0.len(), n.0.to_ascii_lowercase(), n.0.clone(), n.2));
    names.dedup_by(|a, b| a.0 == b.0 && a.2 == b.2);
    let chunk = |(n, c): (usize, &[(String, &str, usize, String)])| (format!("c/{n}"), Value::Array(c.iter().map(|(s, k, _, url)| json!([s, k, url])).collect()));
    w.json(names.chunks(CATALOG_CHUNK).enumerate().map(chunk).collect())?;

    // Trigrams (over lowercase characters) -> name ids.
    let mut tri: BTreeMap<String, Vec<u32>> = BTreeMap::new();
    for (id, (s, ..)) in names.iter().enumerate() {
        let lc: Vec<char> = s.to_lowercase().chars().collect();
        let mut seen: Vec<String> = lc.windows(3).map(|w| w.iter().collect()).collect();
        seen.sort();
        seen.dedup();
        for t in seen {
            tri.entry(t).or_default().push(id as u32);
        }
    }
    let mut shards: BTreeMap<String, serde_json::Map<String, Value>> = BTreeMap::new();
    for (t, ids) in tri {
        let first_two = t.char_indices().nth(2).map_or(t.len(), |(i, _)| i);
        let mut prev = 0;
        let deltas: Vec<u32> = ids.iter().map(|&x| x - std::mem::replace(&mut prev, x)).collect();
        shards.entry(hex::encode(&t.as_bytes()[..first_two])).or_default().insert(t, json!(deltas));
    }
    w.json(shards.into_iter().map(|(k, m)| (format!("t/{k}"), Value::Object(m))).collect())?;

    let mut guids: BTreeMap<&str, BTreeMap<&str, Vec<usize>>> = BTreeMap::new();
    let mut exact: BTreeMap<u32, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (p, e, _) in pages.iter() {
        if let Some(g) = &e.guid {
            guids.entry(&g[..2]).or_default().entry(g).or_default().push(p);
        }
        for n in std::iter::once(&e.name).chain(&e.aliases) {
            let lc = n.to_lowercase();
            let v = exact.entry(fnv1a(&lc) & 0xff).or_default().entry(lc).or_default();
            if v.last() != Some(&p) {
                v.push(p);
            }
        }
    }
    w.json(guids.into_iter().map(|(k, m)| (format!("g/{k}"), json!(m))).collect())?;
    w.json(exact.into_iter().map(|(k, m)| (format!("n/{k:02x}"), json!(m))).collect())?;

    let mut files: BTreeMap<u32, BTreeMap<&str, BTreeMap<&str, usize>>> = BTreeMap::new();
    for (n, i) in pages.implementations.0.iter().enumerate() {
        let shard = files.entry(fnv1a(&i.file) & 0xff).or_default();
        let other = shard.entry(&i.file).or_default().insert(&i.key, pages.items.len() + n);
        anyhow::ensure!(other.is_none(), "two classes have the URL {}", i.url);
    }
    w.json(files.into_iter().map(|(k, m)| (format!("i/{k:02x}"), json!(m))).collect())?;
    Ok(names.len())
}

#[cfg(test)]
mod tests {
    #[test]
    fn hash() {
        // As web/common.js computes it.
        assert_eq!(super::fnv1a("a"), 0xe40c292c);
    }
}
