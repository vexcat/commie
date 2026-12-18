//! Fact discovery: one module per strategy.
//!
//! A strategy reads assets and writes one document with what it found, in the terms of what
//! it read: a COM map is a list of entries, a proxy is NDR types, a registry key is a key.
//! Strategies don't use each other's results, don't weigh what they find, and don't fill in
//! what they didn't see; that is the merge's job. What can make a fact misleading (folded
//! functions, searches that were cut short) is part of the fact.
//!
//! | Strategy | Reads | Finds |
//! |---|---|---|
//! | [`headers`] | SDK and WDK headers, compiled (also in kernel mode) | vtables with C++ types, uuids, GUID constants |
//! | [`winmd`] | WinRT metadata | interfaces, delegates, runtime classes |
//! | [`typelib`] | type libraries | interfaces, coclasses, enums, ... with names and help |
//! | [`components`] | component manifests | what ships a file or key, in which feature |
//! | [`registry`] | component manifests | COM registrations, verbatim |
//! | [`proxy`] | binaries' data | marshaled interfaces: method counts, NDR types |
//! | [`atl`] | binaries' data | COM maps and CLSIDs |
//! | [`queryinterface`] | binaries' code | what each class's QueryInterface answers |
//! | [`activation`] | binaries' code, component manifests | what each DLL's class factories create |
//! | [`vftables`] | binaries' data | the functions in each COM vftable |
//! | [`guidsymbols`] | binaries' symbols | GUIDs with a name of their own |
//! | [`references`] | binaries' code | GUIDs that template functions use |
pub mod activation;
pub mod atl;
pub mod components;
pub mod guidsymbols;
pub mod headers;
pub mod proxy;
pub mod queryinterface;
pub mod references;
pub mod registry;
pub mod typelib;
pub mod vftables;
pub mod winmd;

#[cfg(test)]
mod tests {
    /// Strategies may not use one another.
    #[test]
    fn strategies_are_isolated() {
        fn check(dir: &std::path::Path) {
            for e in std::fs::read_dir(dir).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    check(&p);
                } else if !p.ends_with("src/lib.rs") {
                    assert!(!std::fs::read_to_string(&p).unwrap().contains("crate::"), "{} uses another strategy", p.display());
                }
            }
        }
        check(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"));
    }
}
