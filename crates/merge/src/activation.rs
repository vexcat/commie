//! Which class implements a CLSID: the one whose vftables are in what the class factory made.
//!
//! The linker folds identical vftables, so those may name another class, often a base. The
//! constructors and `CFoo_CreateInstance` that ran say which it is, and what the object answers,
//! which class it can't be. An object whose class isn't known otherwise makes one.
use crate::catalog::Found;
use crate::classes::{Class, Entry, File, Vft, class_name, slots, target};
use commie_core::guid::IUNKNOWN;
use commie_facts::activation::{Activated, ActivationFacts, ActivationFile, Object, Query};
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

/// The scope a vftable symbol is of; of ATL's objects that hold another class, that one.
fn owner(symbol: &str) -> Option<&str> {
    let s = symbol.strip_prefix("??_7")?;
    Some(held(&s[..s.rfind("@@6B")? + 2]))
}

fn held(scope: &str) -> &str {
    // C++/WinRT's vftables are those of `produce<CFoo, IBar>`.
    if let Some(s) = scope.strip_prefix("?$produce@U").filter(|s| !s.starts_with("?$")) {
        return s.find("@@").map_or(scope, |i| &s[..i + 2]);
    }
    let inner = || {
        let (_, s) = scope.strip_prefix("?$CCom")?.split_once("Object")?;
        let s = s.split_once('@')?.1;
        s.strip_suffix("@ATL@@").or_else(|| s.strip_suffix("@@"))?.strip_prefix(['V', 'U'])
    };
    inner().unwrap_or(scope)
}

/// The scope a constructor is of.
fn constructed(symbol: &str) -> Option<&str> {
    let s = symbol.strip_prefix("??0")?;
    // `??0CFoo@@QEAA@...`: the scope ends where the function's kind begins.
    let end = s.match_indices("@@").map(|(i, _)| i + 2).find(|&i| s[i..].starts_with(['Q', 'I', 'A']) && s[i + 1..].starts_with("EAA"))?;
    Some(held(&s[..end]))
}

/// The class a creating function is named after: `CFoo_CreateInstance`, `CFoo::CreateInstance`.
fn creates(symbol: &str) -> Option<String> {
    let s = symbol.trim_start_matches('?');
    if let Some(c) = s.split('@').next()?.split_once("_CreateInstance").map(|c| c.0).filter(|c| !c.is_empty() && *c != "s") {
        return Some(format!("{c}@@"));
    }
    let s = s.strip_prefix("CreateInstance@")?;
    Some(held(&s[..s.find("@@")? + 2]).to_string())
}

/// The class in ATL's `CComCreator2<CComCreator<CComObject<CFoo>>, ...>::CreateInstance`.
fn atl_creates(symbol: &str) -> Option<&str> {
    let (_, s) = symbol.strip_prefix("?CreateInstance@?$CComCreator")?.split_once("V?$CComObject@")?;
    s[..s.find("@@@ATL@@")? + 2].strip_prefix(['V', 'U'])
}

/// The `IUnknown` inside a class that can be aggregated.
fn inner_unknown(class: &str) -> bool {
    let last = class.rsplit("::").next().unwrap_or(class);
    ["UnkInner", "InnerUnk", "PrivUnk", "PrivateUnk", "_Unk"].iter().any(|p| last.contains(p))
}

/// Parts of objects that frameworks call like this, and the factories.
fn generic(scope: &str) -> bool {
    inner_unknown(scope.split('@').next().unwrap_or("")) || ["CUnknown@", "CImpUnknown@", "?$"].iter().any(|p| scope.starts_with(p)) || scope.contains("ClassFactory")
}

/// The scope of the class of an object, as far as symbols tell; and whether more than one
/// constructor says so, which may be a base's.
fn identity(f: &ActivationFile, o: &Object, q: &Query, factory: Option<u32>) -> Option<(String, bool)> {
    if let Some(c) = q.makers.iter().filter(|m| m.0.is_none()).flat_map(|m| &m.1).find_map(|s| atl_creates(s)) {
        return Some((c.to_string(), true));
    }
    // Folded functions and vftables have the names of several classes.
    let scopes = |names: &'_ [String], scope: fn(&str) -> Option<&str>| -> Vec<String> { names.iter().filter_map(|s| scope(s)).filter(|s| !generic(s)).map(String::from).collect() };
    let start = o.vftables.first().map_or(0, |v| v.0);
    let tables: Vec<Vec<String>> = [start, o.at].iter().flat_map(|&at| o.vftables.iter().filter(move |v| v.0 == at)).filter_map(|v| Some(scopes(f.symbols.get(&v.1)?, owner))).collect();
    // The outermost constructor is called first. (Inlined ones aren't seen.)
    let ctors: Vec<Vec<String>> = q.makers.iter().filter(|m| m.0 == Some(start)).map(|m| scopes(&m.1, constructed)).filter(|v| !v.is_empty()).collect();
    let creators: Vec<String> = q.makers.iter().filter(|m| m.0.is_none()).flat_map(|m| &m.1).filter_map(|s| creates(s)).collect();
    if let Some(c) = tables.iter().chain(ctors.first()).flatten().find(|c| creators.contains(c)) {
        return Some((c.clone(), true));
    }
    let one = |v: &Vec<String>| v.first().filter(|a| v.iter().all(|b| b == *a)).cloned();
    // Of several, the one that another vftable of the object is only of, or that its factory is
    // a template's instance for (`CClassFactoryT<CFoo>`).
    let others: Vec<String> = o.vftables.iter().filter_map(|v| one(&scopes(f.symbols.get(&v.1)?, owner))).collect();
    let factory: Vec<&String> = factory.and_then(|v| f.symbols.get(&v)).into_iter().flatten().collect();
    let made_for = |c: &String| factory.iter().any(|s| s.contains(&format!("@V{c}")) || s.contains(&format!("@U{c}")));
    if let Some(c) = tables.first().into_iter().flatten().find(|c| others.contains(c) || made_for(c)) {
        return Some((c.clone(), true));
    }
    let outermost = ctors.first();
    if let Some(c) = tables.iter().flatten().find(|c| outermost.is_some_and(|v| v.contains(c))) {
        return Some((c.clone(), true));
    }
    match (tables.iter().find_map(one), outermost.and_then(one)) {
        // A base's vftable.
        (Some(t), Some(c)) if ctors[1..].iter().any(|v| v.contains(&t)) => Some((c, true)),
        (Some(t), _) => Some((t, true)),
        (None, c) => Some((c?, false)),
    }
}

/// What to call a coclass after its class: the class in ATL's `CComObject<class CFoo>`.
pub fn plain_name(class: &str) -> &str {
    let inner = class.strip_prefix("ATL::").unwrap_or(class);
    let inner = inner.strip_prefix("CCom").and_then(|s| s.split_once("Object")?.1.split_once('<')?.1.strip_suffix('>'));
    inner.map_or(class, |s| s.trim().trim_start_matches("class ").trim_start_matches("struct "))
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

/// What an object answers, as a class's entries; and where the object starts.
fn entries<'a>(o: &Object, q: &'a Query) -> (Vec<Entry<'a>>, i64) {
    let low = o.vftables.iter().map(|v| v.0).chain(q.entries.iter().filter_map(|e| e.offset)).min().unwrap_or(0);
    let mut v: Vec<Entry> = q
        .entries
        .iter()
        .map(|e| {
            // Made by the query, or there before.
            let kind = if e.offset.is_some() {
                "simple"
            } else if e.other.as_deref().is_some_and(|o| o.starts_with("held ")) {
                "aggregate"
            } else {
                "tear_off"
            };
            Entry { iid: Some(&e.iid), kind, offset: e.offset.map(|o| (o - low) as u64), handler: None, via: None }
        })
        .collect();
    if let Some(o) = q.any.filter(|o| *o >= low) {
        v.push(Entry { iid: None, kind: "simple", offset: Some((o - low) as u64), handler: None, via: None });
    }
    (v, low)
}

/// Whether an object answers something that its class wouldn't.
fn contradicts(c: &Class, q: &Query) -> bool {
    let other = |g: &str| g != IUNKNOWN && !c.entries.iter().any(|e| e.iid == Some(g));
    c.entries.iter().all(|e| e.iid.is_some()) && q.entries.iter().any(|e| e.offset.is_some() && other(&e.iid))
}

/// Add what an object answers besides what is known. (Offsets only if those of both agree.)
fn supplement<'a>(c: &mut Class<'a>, o: &Object, q: &'a Query) -> bool {
    let (more, _) = entries(o, q);
    let both: Vec<(u64, u64)> = more.iter().filter_map(|e| e.own()).filter_map(|(g, o)| Some((o, c.entries.iter().find(|x| x.iid == Some(g))?.offset?))).collect();
    let agree = !both.is_empty() && both.iter().all(|(a, b)| a == b);
    let n = c.entries.len();
    let blind = c.entries.iter().any(|e| e.iid.is_none());
    for mut e in more {
        if e.iid.is_some_and(|g| g != IUNKNOWN && !c.entries.iter().any(|x| x.iid == Some(g))) && !blind {
            e.offset = e.offset.filter(|_| agree);
            c.entries.push(e);
        }
    }
    c.entries.len() > n
}

fn created<'a>(f: &'a ActivationFile, o: &Object, q: &'a Query, scope: Option<&str>) -> Option<Class<'a>> {
    let (entries, low) = entries(o, q);
    if !entries.iter().any(|e| e.iid != Some(IUNKNOWN)) {
        return None;
    }
    let own: HashSet<i64> = q.entries.iter().filter_map(|e| e.offset).chain([o.at]).collect();
    let vftables = o
        .vftables
        .iter()
        .filter(|v| own.contains(&v.0))
        .filter_map(|&(at, rva)| {
            // (A symbol of another class says nothing about this one.)
            let sym = f.symbols.get(&rva).into_iter().flatten().find(|s| owner(s).is_some() && owner(s) == scope).map_or("", String::as_str);
            Some(Vft { rva, sym, target: target(sym), offset: (at - low) as u64, slots: slots(&f.symbols, f.vftables.get(&rva)?, scope.unwrap_or("")) })
        })
        .collect::<Vec<_>>();
    let main = vftables.iter().min_by_key(|v| v.offset)?.rva;
    let name = scope.map(class_name).unwrap_or_else(|| format!("{}!{main:#x}", f.path.rsplit('\\').next().unwrap_or(&f.path)));
    let partial = !q.gaps.is_empty() || q.open > 0 || q.states_cut;
    Some(Class { name, unnamed: scope.is_none(), found: Found::Object, partial, clsid: None, entries, vftables })
}

/// Counts of what `links` did.
#[derive(Default, Debug)]
struct Tally {
    by_vftables: usize,
    by_name: usize,
    created: usize,
    unknown: usize,
    contradicted: usize,
    supplemented: usize,
    agree: usize,
    differ: usize,
}

/// Link CLSIDs to the classes of `files`, adding to those what objects show.
pub fn links<'a>(files: &mut Vec<File<'a>>, facts: &'a ActivationFacts) -> Links<'a> {
    let known: HashSet<(&str, &str)> = files.iter().map(|f| (f.path, f.comp)).collect();
    files.extend(facts.files.iter().filter(|f| f.classes.iter().any(|c| c.query.is_some()) && !known.contains(&(&f.path, &f.comp))).map(|f| File { comp: &f.comp, path: &f.path, classes: vec![], vftables: None }));
    files.sort_by_key(|f| (f.path, f.comp));
    let at: HashMap<(&str, &str), usize> = files.iter().enumerate().map(|(i, f)| ((f.path, f.comp), i)).collect();
    let mut out = Links::default();
    let mut n = Tally::default();
    for f in &facts.files {
        let Some(&i) = at.get(&(f.path.as_str(), f.comp.as_str())) else { continue };
        for a in &f.classes {
            match link(&mut files[i].classes, f, a, &mut n) {
                Some((k, sure)) => {
                    if !sure {
                        out.unsure.insert(&a.clsid);
                    }
                    out.of.entry((i, k)).or_default().push(&a.clsid);
                }
                None => n.unknown += !a.objects.is_empty() as usize,
            }
        }
    }
    eprintln!("class factories: CLSIDs linked to classes by vftables {}, by name {}, and {} to new classes; {} objects of unknown classes", n.by_vftables, n.by_name, n.created, n.unknown);
    eprintln!("  {} CLSIDs may as well be of another class with the same vftables; {} objects can't be of the class whose vftables they have; {} answer more than was known", out.unsure.len(), n.contradicted, n.supplemented);
    eprintln!("  ATL's object maps agree on {}, not on {}", n.agree, n.differ);
    out
}

/// The class of what a CLSID makes, and whether that is certain.
fn link<'a>(classes: &mut Vec<Class<'a>>, f: &'a ActivationFile, a: &'a Activated, n: &mut Tally) -> Option<(usize, bool)> {
    // (Others come of states that may not exist.)
    let o = &without_factory(a.objects.first()?, a.factory);
    let q = a.query.as_ref()?;
    let (scope, sure) = identity(f, o, q, a.factory).unzip();
    let name = scope.as_deref().map(class_name);
    let called = |c: &Class| !c.unnamed && name.as_deref() == Some(plain_name(&c.name));
    let fits: Vec<_> = classes.iter().enumerate().filter(|(_, c)| c.found != Found::Object).filter_map(|(k, c)| Some((fit(c, o)?, k))).collect();
    let best = fits.iter().map(|x| x.0).max();
    let same: Vec<usize> = fits.iter().filter(|x| Some(x.0) == best).map(|x| x.1).collect();
    let possible: Vec<usize> = same.iter().copied().filter(|&k| !contradicts(&classes[k], q) && !(name.is_some() && inner_unknown(&classes[k].name))).collect();
    let in_map = classes.iter().position(|c| c.clsid == Some(&a.clsid));
    let (k, sure) = if let Some(&k) = same.iter().find(|&&k| called(&classes[k])) {
        n.by_vftables += 1;
        (k, true)
    } else if let Some(k) = classes.iter().position(called).filter(|_| sure == Some(true) || possible.is_empty()) {
        n.by_name += 1;
        (k, true)
    } else {
        n.contradicted += (!same.is_empty() && possible.is_empty()) as usize;
        if let Some(k) = pick(classes, &possible, &a.clsid) {
            n.by_vftables += 1;
            let others = possible.iter().any(|&j| plain_name(&classes[j].name) != plain_name(&classes[k].name));
            (k, !others || classes[k].clsid == Some(&a.clsid))
        } else {
            let c = created(f, o, q, scope.as_deref())?;
            n.created += 1;
            let k = classes.iter().position(|x| x.found == Found::Object && x.name == c.name).unwrap_or(classes.len());
            if k == classes.len() {
                classes.push(c);
            }
            return Some((k, true));
        }
    };
    if let Some(j) = in_map {
        if j == k || same.contains(&j) { n.agree += 1 } else { n.differ += 1 }
    }
    if sure {
        n.supplemented += supplement(&mut classes[k], o, q) as usize;
    }
    Some((k, sure))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn class(name: &str, vftables: &[(u32, u64)]) -> Class<'static> {
        let vftables = vftables.iter().map(|&(rva, offset)| Vft { rva, sym: "", target: None, offset, slots: vec![] }).collect();
        Class { name: name.into(), unnamed: false, found: Found::Code, partial: false, clsid: None, entries: vec![], vftables }
    }

    /// The whole object's class, not its member's; and a wrapped class by name.
    #[test]
    fn plain_names() {
        assert_eq!(plain_name("ATL::CComObject<class CFoo>"), "CFoo");
        assert_eq!(plain_name("CComObjectGlobalSafe<class CCManager>"), "CCManager");
        assert_eq!(plain_name("MSWB7::WordBreaker"), "MSWB7::WordBreaker");
        assert_eq!(owner("??_7?$CComContainedObjectGlobal@VCActivityUnmarshal@@@ATL@@6B@"), Some("CActivityUnmarshal@@"));
        assert_eq!(owner("??_7CFoo@Ns@@6BIBar@@@"), Some("CFoo@Ns@@"));
        assert_eq!(constructed("??0CDrivesCleanUpCommand@@QEAA@XZ"), Some("CDrivesCleanUpCommand@@"));
        assert_eq!(constructed("??0?$CComObject@VCFoo@@@ATL@@QEAA@PEAX@Z"), Some("CFoo@@"));
        let atl = "?CreateInstance@?$CComCreator2@V?$CComCreator@V?$CComObject@VCFoo@@@ATL@@@ATL@@V?$CComFailCreator@$0?HPPLPOPA@@2@@ATL@@SAJPEAXAEBU_GUID@@PEAPEAX@Z";
        assert_eq!(atl_creates(atl), Some("CFoo@@"));
        assert_eq!(creates("CFoo_CreateInstance").as_deref(), Some("CFoo@@"));
        assert_eq!(creates("?CreateInstance@XMLHttp@@SAJHHHPEAPEAV1@@Z").as_deref(), Some("XMLHttp@@"));
    }

    #[test]
    fn finds_the_class() {
        let mut files = vec![File { comp: "c", path: "p", classes: vec![class("Member", &[(0x30, 0)]), class("CFoo", &[(0x10, 0), (0x20, 8)]), class("CBar", &[])], vftables: None }];
        let made = |clsid: &str, vftables, at| commie_facts::activation::Activated { clsid: clsid.into(), factory: None, objects: vec![Object { vftables, at }], query: Some(Query::default()), others: vec![], failures: vec![], runs: 1 };
        let facts = ActivationFacts {
            files: vec![ActivationFile {
                comp: "c".into(),
                path: "p".into(),
                classes: vec![made("foo", vec![(0, 0x10), (8, 0x20), (16, 0x30)], 8), made("bar", vec![(0, 0x40)], 0), made("what", vec![(0, 0x50)], 0)],
                any: false,
                symbols: [(0x40, vec!["??_7?$CComPolyObject@VCBar@@@ATL@@6B@".to_string()])].into(),
                vftables: Default::default(),
                gaps: Default::default(),
            }],
        };
        assert_eq!(links(&mut files, &facts).of, BTreeMap::from([((0, 1), vec!["foo"]), ((0, 2), vec!["bar"])]));
    }
}
