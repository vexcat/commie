//! Method names from the vftables of classes implementing an interface.
//!
//! An implementing DLL's public symbols include its vftables, named for the
//! interface they implement (`??_7CFoo@@6BIFoo@@@` = `CFoo::vftable{for IFoo}`),
//! and the functions in their slots (`?Bar@CFoo@@UEAAJPEAUIShellItem@@@Z`).
//! Reading the slots out of the binary and naming each slot after its function
//! gives the method names, and the demangled parameter types.
//!
//! Identical functions may be folded (one address, several names; or a
//! different class's name), so every vftable for an interface votes per slot,
//! and a slot whose function has several names counts only if exactly one of
//! them belongs to the vftable's class. A vftable counts only if its first
//! three slots are QueryInterface, AddRef and Release.
use crate::symbols::Publics;
use msvc_demangler::DemangleFlags;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Mined {
    pub name: String,
    /// Vftables naming the slot so / vftables with a usable name for it.
    pub votes: u32,
    pub of: u32,
    /// C++ parameter types, from the decorated name of a function so named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ret: Option<String>,
}

/// One vftable's reading of one interface.
pub struct Evidence {
    pub iid: String,
    /// The vftable read (one vftable votes once per interface).
    pub rva: u32,
    /// Per slot: the (decorated) symbol chosen for it, if unambiguous.
    pub slots: Vec<Option<String>>,
}

/// Interface a vftable is for, as `IFoo` or `Windows.Bar.IFoo`; and the class's
/// decorated scope (`CFoo@@`).
pub(crate) fn vftable_target(sym: &str) -> Option<(String, &str)> {
    let s = sym.strip_prefix("??_7")?;
    let i = s.rfind("@@6B")?;
    let class = &s[..i + 2];
    let tail = s[i + 4..].strip_suffix('@')?;
    if tail.is_empty() || tail.contains(['?', '$']) {
        return None;
    }
    // `{for A's B}`: the last scope is the subobject's interface.
    let last = tail.strip_suffix("@@").unwrap_or(tail).rsplit("@@").next()?;
    let mut parts: Vec<&str> = last.split('@').collect();
    parts.reverse();
    if parts.iter().any(|p| p.is_empty() || p.starts_with(|c: char| c.is_ascii_digit())) {
        return None;
    }
    // Dotted, as proxies name WinRT interfaces (`Windows.Foo.IBar`); implementations
    // may drop the `ABI` namespace.
    if parts.first() == Some(&"ABI") {
        parts.remove(0);
    }
    Some((parts.join("."), class))
}

/// Method name of a decorated member function (`?Bar@CFoo@@...` -> `Bar`) and the rest.
pub(crate) fn method_of(sym: &str) -> Option<(&str, &str)> {
    let s = sym.strip_prefix('?')?;
    if s.starts_with(['?', '$']) {
        return None;
    }
    let i = s.find('@')?;
    Some((&s[..i], &s[i + 1..]))
}

/// The slot's symbol: the only name at the address, or the only one of the vftable's class.
fn pick<'a>(names: &'a [String], class: &str) -> Option<&'a str> {
    let ms: Vec<&String> = names.iter().filter(|n| method_of(n).is_some()).collect();
    match ms.as_slice() {
        [one] => Some(one.as_str()),
        [] => None,
        many => {
            let own: Vec<&&String> = many.iter().filter(|n| method_of(n).is_some_and(|(_, rest)| rest.starts_with(class))).collect();
            let distinct: std::collections::HashSet<&str> = own.iter().filter_map(|n| method_of(n).map(|m| m.0)).collect();
            (distinct.len() == 1).then(|| own[0].as_str())
        }
    }
}

/// Read every vftable for a known interface out of one binary.
/// `read_u64(rva)` reads the image; `targets` maps interface names to (IID, method count).
pub fn read(pubs: &Publics, read_u64: impl Fn(u32) -> Option<u64>, base: u64, targets: &HashMap<String, Vec<(String, u32)>>, present: impl Fn(&str) -> bool) -> Vec<Evidence> {
    let mut by_rva: HashMap<u32, Vec<(String, &str, &str)>> = HashMap::new();
    for (&rva, names) in &pubs.by_rva {
        for n in names {
            if let Some((iface, class)) = vftable_target(n) {
                by_rva.entry(rva).or_default().push((iface, class, n));
            }
        }
    }
    let mut out = Vec::new();
    for (rva, vs) in by_rva {
        // Folded vftables for different interfaces can't be told apart.
        let ifaces: std::collections::HashSet<&str> = vs.iter().map(|v| v.0.as_str()).collect();
        if ifaces.len() != 1 {
            continue;
        }
        let (iface, class, _) = &vs[0];
        let Some(cands) = targets.get(iface) else { continue };
        // The interface of that name whose IID this binary holds (an implementation
        // needs it for QueryInterface; another interface may share the name).
        let hits: Vec<&(String, u32)> = cands.iter().filter(|(g, _)| present(g)).collect();
        let [(iid, methods)] = hits.as_slice() else { continue };
        let (iid, methods) = (iid.clone(), *methods);
        let addrs: Vec<Option<u32>> = (0..methods)
            .map(|k| read_u64(rva + 8 * k).and_then(|v| v.checked_sub(base)).filter(|&r| r < u32::MAX as u64).map(|r| r as u32))
            .collect();
        // A function in several slots was folded with others: its name fits at most one.
        let mut uses: HashMap<u32, u32> = HashMap::new();
        for a in addrs.iter().flatten() {
            *uses.entry(*a).or_default() += 1;
        }
        let slots: Vec<Option<String>> = addrs
            .iter()
            .enumerate()
            .map(|(k, a)| {
                let a = (*a)?;
                if k >= 3 && uses[&a] > 1 {
                    return None;
                }
                pick(pubs.names(a), class).map(String::from)
            })
            .collect();
        let is = |k: usize, n: &str| slots[k].as_deref().and_then(method_of).is_some_and(|m| m.0 == n);
        if slots.len() < 3 || !(is(0, "QueryInterface") && is(1, "AddRef") && is(2, "Release")) {
            continue;
        }
        out.push(Evidence { iid, rva, slots });
    }
    out
}

/// Split a demangled `ret Class::Name(params)` into (ret, params).
pub(crate) fn signature(sym: &str, name: &str) -> Option<(String, Vec<String>)> {
    let flags = DemangleFlags::NO_ACCESS_SPECIFIERS | DemangleFlags::NO_MS_KEYWORDS | DemangleFlags::NO_MEMBER_TYPE | DemangleFlags::NO_THISTYPE | DemangleFlags::NO_CLASS_TYPE;
    let d = msvc_demangler::demangle(sym, flags).ok()?;
    let needle = format!("::{name}(");
    let at = d.find(&needle)?;
    let open = at + needle.len() - 1;
    // The class's template arguments may have spaces of their own.
    let mut depth = 0i32;
    let cut = d[..at].char_indices().rev().find(|(_, c)| {
        depth += (*c == '>') as i32 - (*c == '<') as i32;
        *c == ' ' && depth == 0
    });
    let ret = cut.map(|(i, _)| &d[..i]).unwrap_or("").trim_start_matches("[thunk]:").trim().trim_start_matches("virtual ").trim().to_string();
    let mut depth = 0i32;
    let mut close = None;
    for (i, c) in d[open..].char_indices() {
        match c {
            '(' | '<' => depth += 1,
            ')' | '>' => {
                depth -= 1;
                if depth == 0 {
                    close = Some(open + i);
                    break;
                }
            }
            _ => {}
        }
    }
    let inner = &d[open + 1..close?];
    let mut params = Vec::new();
    let (mut depth, mut start) = (0i32, 0);
    for (i, c) in inner.char_indices() {
        match c {
            '(' | '<' => depth += 1,
            ')' | '>' => depth -= 1,
            ',' if depth == 0 => {
                params.push(inner[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    params.push(inner[start..].to_string());
    let params: Vec<String> = params.into_iter().map(|p| tidy(&p)).filter(|p| !p.is_empty() && p != "void").collect();
    Some((tidy(&ret), params))
}

/// `struct IFoo * __ptr64` -> `IFoo*`.
fn tidy(t: &str) -> String {
    let t = t.replace(" __ptr64", "").replace("struct ", "").replace("class ", "").replace("enum ", "").replace("union ", "");
    let t = t.trim().replace(" *", "*").replace(" &", "&");
    // `X const*` -> `const X*` (headers' spelling).
    match t.find(" const") {
        Some(i) if t[i + 6..].chars().all(|c| c == '*' || c == '&') && !t[..i].contains(['*', '&']) => format!("const {}{}", &t[..i], &t[i + 6..]),
        _ => t,
    }
}

/// Votes -> names. A slot is named when one name has over two thirds of the
/// votes of the vftables that name it unambiguously.
pub fn decide(evidence: &[Evidence]) -> BTreeMap<String, BTreeMap<u32, Mined>> {
    let mut by_iid: BTreeMap<&str, Vec<&Evidence>> = BTreeMap::new();
    for e in evidence {
        by_iid.entry(e.iid.as_str()).or_default().push(e);
    }
    let mut out = BTreeMap::new();
    for (iid, es) in by_iid {
        let n = es.iter().map(|e| e.slots.len()).max().unwrap_or(0);
        let mut slots = BTreeMap::new();
        for k in 3..n {
            let mut votes: BTreeMap<&str, (u32, Vec<&str>)> = BTreeMap::new();
            for e in &es {
                if let Some(sym) = e.slots.get(k).and_then(Option::as_deref) {
                    if let Some((m, _)) = method_of(sym) {
                        let v = votes.entry(m).or_default();
                        v.0 += 1;
                        v.1.push(sym);
                    }
                }
            }
            let of: u32 = votes.values().map(|v| v.0).sum();
            let Some((&name, (count, syms))) = votes.iter().max_by_key(|(_, v)| v.0) else { continue };
            if *count * 3 <= of * 2 {
                continue;
            }
            // Prefer a signature most of the name's symbols agree on.
            let mut sigs: BTreeMap<(String, Vec<String>), u32> = BTreeMap::new();
            for s in syms {
                if let Some(sig) = signature(s, name) {
                    *sigs.entry(sig).or_default() += 1;
                }
            }
            let sig = sigs.into_iter().max_by_key(|(_, c)| *c).map(|(s, _)| s);
            slots.insert(k as u32, Mined { name: name.to_string(), votes: *count, of, ret: sig.as_ref().map(|s| s.0.clone()), params: sig.map(|s| s.1) });
        }
        if !slots.is_empty() {
            out.insert(iid.to_string(), slots);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(vftable_target("??_7CShellItem@@6BIShellItem2@@@"), Some(("IShellItem2".into(), "CShellItem@@")));
        assert_eq!(
            vftable_target("??_7AppInstance@@6BIAppInstanceStatics@Activation@ApplicationModel@Windows@ABI@@@"),
            Some(("Windows.ApplicationModel.Activation.IAppInstanceStatics".into(), "AppInstance@@"))
        );
        assert_eq!(vftable_target("??_7CPendingOperation@@6B@"), None);
    }

    #[test]
    fn sig() {
        let (r, p) = signature("?GetDisplayName@CShellItem@@UEAAJW4_SIGDN@@PEAPEAG@Z", "GetDisplayName").unwrap();
        assert_eq!(r, "long");
        assert_eq!(p, vec!["_SIGDN", "unsigned short**"]);
        let (r, _) = signature("?GetIids@?$A@U?$B@H@@H@@WBA@EAAJPEAKPEAPEAU_GUID@@@Z", "GetIids").unwrap();
        assert_eq!(r, "long");
    }
}
