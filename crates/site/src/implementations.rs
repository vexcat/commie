//! Implementations: classes by where they are, which is the file (of a version of a component) and
//! the RVA of the main vftable. Unlike their names, that tells them apart.
use crate::output::url_escape;
use commie_merge::catalog::{Catalog, Class};
use std::collections::BTreeMap;

pub struct Implementation<'a> {
    /// Several if the linker folded their vftables.
    pub classes: Vec<&'a Class>,
    /// `component/version/path`, as in the URL before escaping.
    pub file: String,
    pub rva: u32,
    pub url: String,
}

pub struct Implementations<'a> {
    /// By file and RVA.
    pub all: Vec<Implementation<'a>>,
    /// Class -> its implementation, if its main vftable is known.
    pub of_class: Vec<Option<u32>>,
}

/// Lowercase, with slashes, and without the `%` around the variable that installed paths start with.
fn file_key(component: &str, version: &str, path: &str) -> String {
    format!("{component}/{version}/{}", path.replace('%', "").replace('\\', "/")).to_lowercase()
}

impl<'a> Implementations<'a> {
    pub fn new(c: &'a Catalog) -> Self {
        let mut by_place: BTreeMap<(String, u32), Vec<usize>> = BTreeMap::new();
        for (i, k) in c.classes.iter().enumerate() {
            let comp = &c.components[k.component as usize];
            if let Some(rva) = k.vftable {
                by_place.entry((file_key(&comp.name, &comp.version, &k.file), rva)).or_default().push(i);
            }
        }
        let mut of_class = vec![None; c.classes.len()];
        let mut all = Vec::new();
        for ((file, rva), classes) in by_place {
            for &k in &classes {
                of_class[k] = Some(all.len() as u32);
            }
            let path: Vec<String> = file.split('/').map(url_escape).collect();
            let url = format!("/impl/{}/{rva:x}", path.join("/"));
            all.push(Implementation { classes: classes.into_iter().map(|k| &c.classes[k]).collect(), file, rva, url });
        }
        Implementations { all, of_class }
    }

    /// Where a class is, with those that are there too.
    pub fn at(&self, class: usize) -> Option<&Implementation<'a>> {
        self.of_class[class].map(|i| &self.all[i as usize])
    }

    pub fn url(&self, class: usize) -> Option<&str> {
        self.at(class).map(|i| i.url.as_str())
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
}
