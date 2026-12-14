//! Implementations: a page for every class, by the file it is in (of a version of a component) and
//! what tells it from others there ([`ClassId`]).
use crate::index::fnv1a;
use crate::output::url_escape;
use commie_merge::catalog::{Catalog, Class, ClassId};
use std::collections::{BTreeMap, HashMap};

/// Longer names are cut in URLs.
const MAX_NAME: usize = 80;

pub struct Implementation<'a> {
    pub class: &'a Class,
    /// `component/version/path`, as in the URL before escaping.
    pub file: String,
    /// Tells it from the others in the file, in lowercase.
    pub key: String,
    pub url: String,
    /// Other classes (by number) with the same main vftable.
    pub folded: Vec<usize>,
}

/// In the order of the catalog's classes.
pub struct Implementations<'a>(pub Vec<Implementation<'a>>);

/// Lowercase, with slashes, and without the `%` around the variable that installed paths start with.
fn file_key(component: &str, version: &str, path: &str) -> String {
    format!("{component}/{version}/{}", path.replace('%', "").replace('\\', "/")).to_lowercase()
}

/// What a class is called in URLs. A name that is long, or not the only one of its spelling
/// (`unique`), gets a hash of the symbol.
fn slug(id: &ClassId, name: &str, unique: bool) -> String {
    match id {
        ClassId::Symbol(_) if unique && name.len() <= MAX_NAME && !name.contains('/') => name.into(),
        ClassId::Symbol(s) => format!("{}~{:08x}", name.chars().take(MAX_NAME).collect::<String>().replace('/', "_").trim_end(), fnv1a(s)),
        ClassId::Clsid(g) => g.clone(),
        ClassId::Vftable(rva) => format!("{rva:#x}"),
    }
}

impl<'a> Implementations<'a> {
    pub fn new(c: &'a Catalog) -> Self {
        let files: Vec<String> = c.classes.iter().map(|k| (k, &c.components[k.component as usize])).map(|(k, p)| file_key(&p.name, &p.version, &k.file)).collect();
        let mut names: HashMap<(&str, String), u32> = HashMap::new();
        let mut places: BTreeMap<(&str, u32), Vec<usize>> = BTreeMap::new();
        for (n, (k, f)) in c.classes.iter().zip(&files).enumerate() {
            *names.entry((f, k.name.to_lowercase())).or_default() += 1;
            if let Some(v) = k.vftable {
                places.entry((f, v)).or_default().push(n);
            }
        }
        let all = c.classes.iter().zip(&files).enumerate().map(|(n, (k, f))| {
            let s = slug(&k.id, &k.name, names[&(f.as_str(), k.name.to_lowercase())] == 1);
            let path: Vec<String> = f.split('/').chain([s.as_str()]).map(url_escape).collect();
            let folded = k.vftable.map_or(vec![], |v| places[&(f.as_str(), v)].iter().copied().filter(|&i| i != n).collect());
            Implementation { class: k, file: f.clone(), key: s.to_lowercase(), url: format!("/impl/{}", path.join("/")), folded }
        });
        Implementations(all.collect())
    }

    pub fn url(&self, class: usize) -> &str {
        &self.0[class].url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        // As the worker normalizes them.
        assert_eq!(file_key("Microsoft-Windows-X", "10.0.1.2", r"%systemroot%\system32\x.dll"), "microsoft-windows-x/10.0.1.2/systemroot/system32/x.dll");
    }

    #[test]
    fn slugs() {
        let id = ClassId::Symbol("CFoo@@".into());
        assert_eq!(slug(&id, "CFoo", true), "CFoo");
        assert_eq!(slug(&id, "CFoo", false), format!("CFoo~{:08x}", fnv1a("CFoo@@")));
        assert_eq!(slug(&id, &"a/".repeat(100), true), format!("{}~{:08x}", "a_".repeat(40), fnv1a("CFoo@@")));
        assert_eq!(slug(&ClassId::Vftable(0x1234), "x.dll!0x1234", true), "0x1234");
    }
}
