//! Components as the catalog shows them: what has to be installed to have one.
use crate::catalog::{Component, Feature};
use commie_facts::components::ComponentFacts;
use std::collections::{BTreeSet, HashMap};

/// Components referred to so far, numbered in order of first use.
pub struct Components<'a> {
    facts: &'a ComponentFacts,
    index: HashMap<&'a str, u32>,
    pub used: Vec<Component>,
}

impl<'a> Components<'a> {
    pub fn new(facts: &'a ComponentFacts) -> Self {
        Components { facts, index: HashMap::new(), used: Vec::new() }
    }

    /// Is it a component of the 32-bit registry view?
    pub fn is_32bit(&self, id: &str) -> bool {
        self.facts.components.get(id).is_some_and(|c| matches!(c.arch.as_str(), "wow64" | "x86"))
    }

    pub fn get(&mut self, id: &str) -> u32 {
        if let Some(&i) = self.index.get(id) {
            return i;
        }
        let (id, c) = match self.facts.components.get_key_value(id) {
            Some((id, _)) => (id.as_str(), self.describe(id)),
            // (Facts from different builds: still say where it came from.)
            None => {
                // (An id ends in version, language and hash.)
                let version = id.rsplit('_').nth(2).unwrap_or("unknown").into();
                self.used.push(Component { id: id.into(), name: id.into(), version, features: vec![], editions: vec![], on_demand: false });
                return self.used.len() as u32 - 1;
            }
        };
        self.used.push(c);
        self.index.insert(id, self.used.len() as u32 - 1);
        self.used.len() as u32 - 1
    }

    fn describe(&self, id: &str) -> Component {
        let c = &self.facts.components[id];
        let all = self.facts.editions.len();
        let features = if c.base { vec![] } else { self.features(&c.features) };
        Component {
            id: id.into(),
            name: c.name.clone(),
            version: c.version.clone(),
            features,
            editions: if c.editions.len() < all { c.editions.iter().map(|&i| self.facts.editions[i as usize].clone()).collect() } else { vec![] },
            on_demand: c.editions.is_empty() && !c.fod.is_empty(),
        }
    }

    /// A component shared by many features (IIS's common bits are in every IIS feature) is
    /// labelled with the closest feature they all depend on, else with their top-level ones.
    fn features(&self, of: &[u32]) -> Vec<Feature> {
        let all = &self.facts.features;
        let show = |f: &commie_facts::components::Feature| Feature { kind: f.kind.clone(), name: f.name.clone(), display: f.display.clone() };
        let (optional, mut out): (Vec<_>, Vec<_>) = of.iter().map(|&i| &all[i as usize]).partition(|f| f.kind == "feature");
        // (The 32-bit view implies it.)
        out.retain(|f| f.name != "Client.WOW64");
        let mut out: Vec<Feature> = out.into_iter().map(show).collect();
        if optional.len() <= 3 {
            out.extend(optional.into_iter().map(show));
            return out;
        }
        let get = |name: &str| all.iter().find(|f| f.kind == "feature" && f.name == name);
        let chains: Vec<Vec<&str>> = optional
            .iter()
            .map(|f| {
                let mut v = vec![f.name.as_str()];
                while let Some(p) = get(v.last().unwrap()).and_then(|f| f.parent.as_deref()).filter(|p| !v.contains(p)) {
                    v.push(p);
                }
                v
            })
            .collect();
        let names: BTreeSet<&str> = match chains[0].iter().find(|a| chains.iter().all(|c| c.contains(a))) {
            Some(a) => [*a].into(),
            None => chains.iter().map(|c| *c.last().unwrap()).collect(),
        };
        out.extend(names.into_iter().map(|n| get(n).map(show).unwrap_or(Feature { kind: "feature".into(), name: n.into(), display: None })));
        out
    }
}
