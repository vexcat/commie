//! Which class implements a CLSID: the one whose vftables are in what the class factory made.
use crate::classes::{Class, File, class_name};
use commie_facts::activation::{ActivationFacts, ActivationFile, Object};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default)]
pub struct Links<'a> {
    /// Class (indices of its file and in it) -> its CLSIDs.
    of: BTreeMap<(usize, usize), Vec<&'a str>>,
    /// CLSIDs that may as well be of another class with the same vftables.
    pub unsure: HashSet<&'a str>,
}

impl<'a> Links<'a> {
    /// The CLSIDs a class is created for: what its module's object map says, then what class
    /// factories do.
    pub fn clsids(&self, file: usize, class: usize, c: &Class<'a>) -> Vec<&'a str> {
        let mut v: Vec<&str> = c.clsid.into_iter().chain(self.of.get(&(file, class)).into_iter().flatten().copied()).collect();
        let mut seen = HashSet::new();
        v.retain(|g| seen.insert(*g));
        v
    }
}

/// How well a class fits an object: whether its main vftable is there, whether that is or it has
/// the one of the pointer returned, and how many of its vftables are there.
fn fit(c: &Class, o: &Object) -> Option<(bool, bool, usize)> {
    let has = |rva: u32| o.vftables.iter().any(|v| v.1 == rva);
    let main = c.main_vftable().is_some_and(|v| has(v.rva));
    let returned = c.vftables.iter().any(|v| o.vftables.contains(&(o.at, v.rva)));
    (main || returned).then(|| (main, returned, c.vftables.iter().filter(|v| has(v.rva)).count()))
}

/// The class a vftable symbol is of; of ATL's objects that hold another class, that one.
fn owner(symbol: &str) -> Option<String> {
    let s = symbol.strip_prefix("??_7")?;
    let scope = &s[..s.rfind("@@6B")? + 2];
    let held = scope.strip_prefix("?$CCom").and_then(|s| s.split_once("Object")?.1.split_once('@')?.1.strip_suffix("@ATL@@").or_else(|| s.split_once('@')?.1.strip_suffix("@@"))?.strip_prefix(['V', 'U']));
    Some(class_name(held.unwrap_or(scope)))
}

/// What to call a coclass after its class: the class in ATL's `CComObject<class CFoo>`.
pub fn plain_name(class: &str) -> &str {
    let inner = class.strip_prefix("ATL::").unwrap_or(class);
    let inner = inner.strip_prefix("CCom").and_then(|s| s.split_once("Object")?.1.split_once('<')?.1.strip_suffix('>'));
    inner.map_or(class, |s| s.trim().trim_start_matches("class ").trim_start_matches("struct "))
}

/// Classes named by the symbols of the vftable that the returned pointer points to.
fn named(classes: &[Class], f: &ActivationFile, o: &Object) -> Vec<usize> {
    let names: Vec<String> = o.vftables.iter().filter(|v| v.0 == o.at).filter_map(|v| f.symbols.get(&v.1)).flatten().filter_map(|s| owner(s)).collect();
    classes.iter().enumerate().filter(|(_, c)| names.contains(&c.name)).map(|(k, _)| k).collect()
}

/// Identical vftables are folded into one. Of the classes it may be, one that isn't a template's
/// instance (a wrapper around it, usually) and not called a base.
fn pick(classes: &[Class], same: &[usize], clsid: &str) -> Option<usize> {
    let known = same.iter().find(|&&k| classes[k].clsid == Some(clsid));
    known.or_else(|| same.iter().min_by_key(|&&k| (classes[k].clsid.is_some(), classes[k].name.contains('<'), classes[k].name.contains("Base"), k))).copied()
}

/// A singleton's factory holds it: what comes before the object is the factory's.
fn without_factory(o: &Object, factory: Option<u32>) -> Object {
    let held = o.vftables.iter().any(|v| Some(v.1) == factory && v.0 < o.at);
    Object { vftables: o.vftables.iter().filter(|v| !held || v.0 >= o.at).copied().collect(), at: o.at }
}

pub fn links<'a>(files: &[File], facts: &'a ActivationFacts) -> Links<'a> {
    let at: HashMap<(&str, &str), usize> = files.iter().enumerate().map(|(i, f)| ((f.path, f.comp), i)).collect();
    let mut out = Links::default();
    let (mut linked, mut unknown) = (0, 0);
    let (mut agree, mut differ) = (0, 0);
    for f in &facts.files {
        let found = at.get(&(f.path.as_str(), f.comp.as_str())).copied();
        for a in &f.classes {
            // (Others come of states that may not exist.)
            let Some(o) = a.objects.first() else { continue };
            let o = &without_factory(o, a.factory);
            let Some(i) = found else {
                unknown += 1;
                continue;
            };
            let classes = &files[i].classes;
            let fits: Vec<_> = classes.iter().enumerate().filter_map(|(k, c)| Some((fit(c, o)?, k))).collect();
            let best = fits.iter().map(|x| x.0).max();
            let mut same: Vec<usize> = fits.iter().filter(|x| Some(x.0) == best).map(|x| x.1).collect();
            if same.is_empty() {
                same = named(classes, f, o);
            }
            let Some(k) = pick(classes, &same, &a.clsid) else {
                unknown += 1;
                continue;
            };
            if let Some(j) = classes.iter().position(|c| c.clsid == Some(&a.clsid)) {
                if same.contains(&j) { agree += 1 } else { differ += 1 }
            }
            linked += 1;
            if same.iter().any(|&j| plain_name(&classes[j].name) != plain_name(&classes[k].name)) && classes[k].clsid != Some(&a.clsid) {
                out.unsure.insert(&a.clsid);
            }
            out.of.entry((i, k)).or_default().push(&a.clsid);
        }
    }
    eprintln!("class factories: {linked} CLSIDs linked to classes ({} to one of several with the same vftables), {unknown} make something unknown; ATL's object maps agree on {agree}, not on {differ}", out.unsure.len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::Found;
    use crate::classes::Vft;

    fn class(name: &str, vftables: &[(u32, u64)]) -> Class<'static> {
        let vftables = vftables.iter().map(|&(rva, offset)| Vft { rva, sym: "", target: None, offset, slots: vec![] }).collect();
        Class { name: name.into(), found: Found::Code, partial: false, clsid: None, entries: vec![], vftables }
    }

    /// The whole object's class, not its member's; and a wrapped class by name.
    #[test]
    fn plain_names() {
        assert_eq!(plain_name("ATL::CComObject<class CFoo>"), "CFoo");
        assert_eq!(plain_name("CComObjectGlobalSafe<class CCManager>"), "CCManager");
        assert_eq!(plain_name("MSWB7::WordBreaker"), "MSWB7::WordBreaker");
        assert_eq!(owner("??_7?$CComContainedObjectGlobal@VCActivityUnmarshal@@@ATL@@6B@").as_deref(), Some("CActivityUnmarshal"));
        assert_eq!(owner("??_7CFoo@Ns@@6BIBar@@@").as_deref(), Some("Ns::CFoo"));
    }

    #[test]
    fn finds_the_class() {
        let files = [File { comp: "c", path: "p", classes: vec![class("Member", &[(0x30, 0)]), class("CFoo", &[(0x10, 0), (0x20, 8)]), class("CBar", &[])], vftables: None }];
        let made = |clsid: &str, vftables, at| commie_facts::activation::Activated { clsid: clsid.into(), factory: None, objects: vec![Object { vftables, at }], others: vec![], failures: vec![], runs: 1 };
        let facts = ActivationFacts {
            files: vec![ActivationFile {
                comp: "c".into(),
                path: "p".into(),
                classes: vec![made("foo", vec![(0, 0x10), (8, 0x20), (16, 0x30)], 8), made("bar", vec![(0, 0x40)], 0), made("what", vec![(0, 0x50)], 0)],
                any: false,
                symbols: [(0x40, vec!["??_7?$CComPolyObject@VCBar@@@ATL@@6B@".to_string()])].into(),
                gaps: Default::default(),
            }],
        };
        assert_eq!(links(&files, &facts).of, BTreeMap::from([((0, 1), vec!["foo"]), ((0, 2), vec!["bar"])]));
    }
}
