//! The items found so far, by GUID.
use crate::catalog::{Item, Kind};
use crate::spelling;
use std::collections::HashMap;

/// What a name rests on, best first.
pub mod rank {
    /// A header or metadata.
    pub const DECLARED: u8 = 0;
    pub const TYPELIB: u8 = 1;
    /// MIDL's own output.
    pub const PROXY: u8 = 2;
    /// A registered name that is an identifier.
    pub const REGISTERED: u8 = 3;
    pub const SYMBOLS: u8 = 4;
    /// A registered description, or a name derived from another object's.
    pub const DESCRIPTION: u8 = 5;
    /// Only the GUID.
    pub const NONE: u8 = 9;
}

#[derive(Default)]
pub struct Items {
    pub all: Vec<Item>,
    by_guid: HashMap<String, Vec<usize>>,
}

impl Items {
    pub fn add(&mut self, kind: Kind, name: String, name_rank: u8, guid: Option<String>) -> usize {
        let i = self.all.len();
        if let Some(g) = &guid {
            self.by_guid.entry(g.clone()).or_default().push(i);
        }
        self.all.push(Item { kind: Some(kind), name, name_rank, guid, ..Default::default() });
        i
    }

    pub fn set_guid(&mut self, i: usize, guid: &str) {
        self.all[i].guid = Some(guid.into());
        self.by_guid.entry(guid.into()).or_default().push(i);
    }

    /// Drop items, fixing what refers to the others by index.
    pub fn remove(&mut self, dead: &[bool]) {
        let mut to = Vec::with_capacity(dead.len());
        let mut n = 0u32;
        for d in dead {
            to.push(n);
            n += !d as u32;
        }
        let mut i = 0;
        self.all.retain(|_| {
            i += 1;
            !dead[i - 1]
        });
        for e in &mut self.all {
            for r in e.interface.iter_mut().flat_map(|f| &mut f.bases) {
                r.item = r.item.map(|i| to[i as usize]);
            }
            // (Whatever a dead item was proxy for stays, by the item that absorbed it: not one.)
            e.proxy_for.retain(|&i| !dead[i as usize]);
            e.proxy_for.iter_mut().for_each(|i| *i = to[*i as usize]);
        }
        self.by_guid.clear();
        for (i, e) in self.all.iter().enumerate() {
            if let Some(g) = &e.guid {
                self.by_guid.entry(g.clone()).or_default().push(i);
            }
        }
    }

    pub fn with_guid(&self, guid: &str) -> &[usize] {
        self.by_guid.get(guid).map(Vec::as_slice).unwrap_or(&[])
    }

    pub fn find(&self, guid: &str, kind: impl Fn(Kind) -> bool) -> Option<usize> {
        self.with_guid(guid).iter().copied().find(|&i| kind(self.all[i].kind()))
    }

    pub fn interface(&self, guid: &str) -> Option<usize> {
        self.find(guid, Kind::is_interface)
    }

    /// The interface with this IID, preferably the one with the name (a few different
    /// interfaces have the same IID).
    pub fn interface_called(&self, guid: &str, name: Option<&str>) -> Option<usize> {
        let is = |e: &Item| e.kind().is_interface() && name.is_some_and(|n| e.name == n || e.aliases.iter().any(|a| a == n));
        self.with_guid(guid).iter().copied().find(|&i| is(&self.all[i])).or_else(|| self.interface(guid))
    }

    /// The interface with this IID, or a new one named after it for now.
    pub fn interface_or_new(&mut self, guid: &str) -> usize {
        self.interface(guid).unwrap_or_else(|| self.add(Kind::Interface, spelling::placeholder("IID", guid), rank::NONE, Some(guid.into())))
    }
}

impl Item {
    pub fn alias(&mut self, name: &str) {
        if !name.is_empty() && self.name != name && !self.aliases.iter().any(|a| a == name) {
            self.aliases.push(name.into());
        }
    }

    /// Another source's name for it: replaces the current one if the source is better.
    pub fn propose(&mut self, name: &str, rank: u8) {
        if name.is_empty() || self.name == name {
            self.name_rank = self.name_rank.min(rank);
            return;
        }
        if rank < self.name_rank {
            let old = std::mem::replace(&mut self.name, name.into());
            self.aliases.retain(|a| a != name);
            if self.name_rank != super::items::rank::NONE {
                self.alias(&old);
            }
            self.name_rank = rank;
        } else {
            self.alias(name);
        }
    }

    pub fn source(&mut self, s: &str) {
        if !self.sources.iter().any(|x| x == s) {
            self.sources.push(s.into());
        }
    }

    pub fn is_named(&self) -> bool {
        self.name_rank < rank::DESCRIPTION
    }
}
