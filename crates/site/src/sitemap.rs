//! What crawlers read: `robots.txt`, and every item's page in `sitemap.xml`.
use anyhow::{Result, ensure};
use std::collections::BTreeSet;
use std::fmt::Write;
use std::fs;
use std::path::Path;

/// The protocol's limit on URLs in one file (its size limit, 50 MB, is far off).
const MAX_URLS: usize = 50_000;
const NS: &str = r#"xmlns="http://www.sitemaps.org/schemas/sitemap/0.9""#;

/// `https://host` as given, without a trailing slash.
pub fn origin(url: &str) -> Result<&str> {
    let origin = url.trim_end_matches('/');
    let host = origin.strip_prefix("https://").or(origin.strip_prefix("http://")).unwrap_or("");
    let ok = !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:".contains(&b));
    ensure!(ok, "{url}: expected a scheme and host, like https://example.com");
    Ok(origin)
}

fn document(tag: &str, entry: &str, urls: impl Iterator<Item = String>) -> String {
    let mut s = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{tag} {NS}>\n");
    for u in urls {
        // (Escaped paths have nothing that XML would want escaped.)
        writeln!(s, "<{entry}><loc>{u}</loc></{entry}>").unwrap();
    }
    s + &format!("</{tag}>\n")
}

/// `sitemap.xml` lists `sitemap/<n>.xml`, which list the pages. URLs in them must be absolute, so
/// without an origin there are none (and none are left from an earlier build).
pub fn write(out: &Path, origin: Option<&str>, paths: BTreeSet<&str>) -> Result<()> {
    let (index, dir) = (out.join("sitemap.xml"), out.join("sitemap"));
    if index.exists() {
        fs::remove_file(&index)?;
    }
    if dir.exists() {
        fs::remove_dir_all(&dir)?;
    }
    let mut robots = "User-agent: *\nDisallow: /data/\n".to_string();
    if let Some(origin) = origin {
        fs::create_dir_all(&dir)?;
        let paths: Vec<&str> = std::iter::once("/").chain(paths).collect();
        let parts = paths.chunks(MAX_URLS);
        let n = parts.len();
        for (i, part) in parts.enumerate() {
            fs::write(dir.join(format!("{i}.xml")), document("urlset", "url", part.iter().map(|p| format!("{origin}{p}"))))?;
        }
        fs::write(index, document("sitemapindex", "sitemap", (0..n).map(|i| format!("{origin}/sitemap/{i}.xml"))))?;
        write!(robots, "\nSitemap: {origin}/sitemap.xml\n")?;
        eprintln!("{} URLs in {n} sitemaps", paths.len());
    } else {
        eprintln!("no sitemap or canonical links: they need --url");
    }
    fs::write(out.join("robots.txt"), robots)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn origins() {
        assert_eq!(origin("https://example.com/").unwrap(), "https://example.com");
        assert_eq!(origin("http://localhost:8787").unwrap(), "http://localhost:8787");
        for bad in ["example.com", "https://", "https://example.com/commie", "https://a&b"] {
            assert!(origin(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn documents() {
        let s = document("urlset", "url", ["https://example.com/".to_string()].into_iter());
        assert!(s.ends_with("sitemap/0.9\">\n<url><loc>https://example.com/</loc></url>\n</urlset>\n"), "{s}");
    }
}
