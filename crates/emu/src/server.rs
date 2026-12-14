//! The class objects that servers register: EXEs, and the DLLs of services.
//!
//! What leads to `CoRegisterClassObject` is run: the functions that call it, those that call
//! or refer to these, and so on up to `main`. Near the top everything a factory needs was set
//! up; near the call less is in the way. What arrives there with a CLSID and an object of the
//! binary's is kept.
use super::*;
use crate::activate::{Live, Loaded, Registered};
use std::rc::Rc;

const REGISTER: &str = "CoRegisterClassObject";
/// How far up callers are looked for, and how many are run.
const LEVELS: usize = 8;
const MAX_STARTS: usize = 150;
const START_RUNS: usize = 48;
const START_BUDGET: usize = 3_000_000;
const SERVER_BUDGET: usize = 60_000_000;

/// The decorated class that a member function (not a static one) is of.
fn method_class(symbol: &str) -> Option<&str> {
    let s = symbol.strip_prefix('?').filter(|s| !s.starts_with('?'))?.split_once('@')?.1;
    let end = s.match_indices("@@").map(|(i, _)| i + 2).find(|&i| s[i..].starts_with(['A', 'E', 'I', 'M', 'Q', 'U']) && s[i + 1..].starts_with("EA"))?;
    Some(&s[..end])
}

impl Emu<'_, '_> {
    /// Whether the binary can register class objects.
    pub fn registers(&self) -> bool {
        self.img.iat.values().any(|n| n == REGISTER)
    }

    /// Function -> the vftables it is in.
    fn tables(&self) -> FxHashMap<u64, BTreeSet<u64>> {
        let mut out: FxHashMap<u64, BTreeSet<u64>> = FxHashMap::default();
        for s in self.img.secs.iter().filter(|s| !s.exec) {
            let mut start = None;
            for (k, q) in s.data.chunks_exact(8).enumerate() {
                let (at, f) = (s.va + 8 * k as u64, u64::from_le_bytes(q.try_into().unwrap()));
                if !self.is_code(f) {
                    start = None;
                    continue;
                }
                // A symbol starts another.
                if start.is_none() || !self.names(at).is_empty() {
                    start = Some(at);
                }
                out.entry(f).or_default().extend(start);
            }
        }
        out
    }

    /// Decorated class -> the global variable of it, if there is one.
    fn globals(&self) -> FxHashMap<&str, u64> {
        let mut out: FxHashMap<&str, Option<u64>> = FxHashMap::default();
        for (rva, names) in &self.pubs.by_rva {
            // `?_Module@@3VCServiceModule@@A`
            for c in names.iter().filter_map(|n| n.split_once("@3V").or_else(|| n.split_once("@3U"))?.1.strip_suffix('A')) {
                out.entry(c).and_modify(|x| *x = None).or_insert(Some(self.img.base + *rva as u64));
            }
        }
        out.into_iter().filter_map(|(c, a)| Some((c, a?))).collect()
    }

    /// Function, or anything in data -> the functions that call it or take its address.
    fn references(&self) -> FxHashMap<u64, BTreeSet<u64>> {
        let base = self.img.base;
        let mut starts: Vec<u64> = self.pubs.functions.iter().chain(&self.img.unwind).map(|&f| base + f as u64).collect();
        starts.sort();
        starts.dedup();
        let known: FxHashSet<u64> = starts.iter().copied().collect();
        let mut out: FxHashMap<u64, BTreeSet<u64>> = FxHashMap::default();
        for (k, &f) in starts.iter().enumerate() {
            let Some(s) = self.img.sec(f).filter(|s| s.exec) else { continue };
            let end = starts.get(k + 1).copied().unwrap_or(u64::MAX).min(s.va + s.data.len() as u64);
            let Some(code) = s.data.get((f - s.va) as usize..(end.max(f) - s.va) as usize) else { continue };
            for i in Decoder::with_ip(64, code, f, DecoderOptions::NONE) {
                if i.is_invalid() {
                    break;
                }
                let to = match i.flow_control() {
                    _ if i.is_ip_rel_memory_operand() => i.memory_displacement64(),
                    FlowControl::Call | FlowControl::UnconditionalBranch => i.near_branch_target(),
                    _ => continue,
                };
                if to != f && (known.contains(&to) || !self.is_code(to)) {
                    out.entry(to).or_default().insert(f);
                }
            }
        }
        out
    }

    /// The functions on the way to the registrations, those that call it first.
    fn leading(&self) -> Vec<u64> {
        let (refs, tables) = (self.references(), self.tables());
        let mut level: Vec<u64> = self.img.iat.iter().filter(|x| x.1 == REGISTER).map(|x| *x.0).collect();
        // WRL's calls the virtual function of any module that does.
        level.extend(self.pubs.by_rva.iter().filter(|(_, n)| n.iter().any(|n| n.starts_with("??$RegisterObjects@"))).map(|(rva, _)| self.img.base + *rva as u64));
        let mut out: Vec<u64> = level.iter().copied().filter(|&f| self.is_code(f)).collect();
        for _ in 0..LEVELS {
            // (A virtual function is called by those who make the object.)
            let virtually = level.iter().filter_map(|f| tables.get(f)).flatten();
            let next: BTreeSet<u64> = level.iter().chain(virtually).filter_map(|f| refs.get(f)).flatten().copied().filter(|f| !out.contains(f)).collect();
            out.extend(&next);
            level = next.into_iter().collect();
        }
        out
    }

    /// Every class object registered, by CLSID.
    pub fn registrations(&self, loaded: &Loaded) -> BTreeMap<[u8; 16], Registered> {
        let leading = self.leading();
        let through: Rc<FxHashSet<u64>> = Rc::new(leading.iter().copied().collect());
        let main = |n: &str| ["wWinMain", "WinMain", "wmain", "main", "ServiceMain"].contains(&n);
        let mains = self.pubs.by_rva.iter().filter(|(_, n)| n.iter().any(|n| main(n))).map(|(rva, _)| self.img.base + *rva as u64);
        let mut starts: Vec<u64> = mains.collect();
        starts.sort();
        if starts.is_empty() && !self.img.dll {
            starts.push(self.img.base + self.img.entry);
        }
        // From the top, where more is set up.
        starts.extend(leading.iter().rev().copied());
        let mut seen = FxHashSet::default();
        starts.retain(|f| seen.insert(*f));
        let globals = self.globals();
        let mut out = BTreeMap::new();
        let mut steps = 0;
        for f in starts.into_iter().take(MAX_STARTS) {
            if self.trace {
                eprintln!("start {:x} {:?}", f - self.img.base, self.names(f).first());
            }
            let mut s = Search::default();
            s.push(Pin { mask: 0, v: [0; 16] }, &[], 1);
            let mut runs = 0;
            while let Some(item) = s.queue.pop_front().or_else(|| s.later.pop_front()) {
                if runs >= START_RUNS || s.steps > START_BUDGET || steps + s.steps > SERVER_BUDGET {
                    break;
                }
                runs += 1;
                let mut r = self.blank(&mut s, &item, Some(Live { through: through.clone(), ..Default::default() }));
                r.adopt(&loaded.memory);
                let mut args = std::array::from_fn(|k| r.made_up(0, ["this", "argument 2", "argument 3", "argument 4"][k]));
                // The `this` of an application's or service's own class is mostly its only one.
                let this = self.names(f).iter().filter_map(|n| method_class(n)).find_map(|c| globals.get(c));
                args[0] = this.copied().unwrap_or(args[0]);
                let stop = r.call(f, args);
                if let (true, Stop::Gap(g)) = (self.trace, stop) {
                    eprintln!("stopped: {g}");
                }
                for (clsid, x) in r.live.take().unwrap().registered {
                    out.entry(clsid).or_insert(x);
                }
            }
            steps += s.steps;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `main` calls a function that registers an object it was given, with a CLSID it knows.
    #[test]
    fn registers() {
        let base = 0x1_8000_0000u64;
        let clsid: [u8; 16] = std::array::from_fn(|i| i as u8 + 1);
        let (id, object, import) = (0x1000u32, 0x1010u32, 0x1020u32);
        let mut code: Vec<u8> = vec![
            0x48, 0x8d, 0x15, 0, 0, 0, 0, // main: lea rdx, [object]
            0xe8, 0x04, 0, 0, 0, // call register
            0xc3, // ret
            0x90, 0x90, 0x90, //
            0x48, 0x83, 0xec, 0x38, // register (0x10): sub rsp, 0x38
            0x48, 0x8d, 0x0d, 0, 0, 0, 0, // lea rcx, [clsid]
            0xff, 0x15, 0, 0, 0, 0, // call [CoRegisterClassObject]
            0x48, 0x83, 0xc4, 0x38, // add rsp, 0x38
            0xc3, // ret
        ];
        for (at, target) in [(0x03, object), (0x17, id), (0x1d, import)] {
            code[at..at + 4].copy_from_slice(&(target - at as u32 - 4).to_le_bytes());
        }
        let mut data = clsid.to_vec();
        // The object, and its vftable (which would be code).
        data.extend((base + 0x1018).to_le_bytes());
        data.extend([0; 16]);
        let mut img = Image::synthetic(base, &code, &data);
        img.iat.insert(base + import as u64, REGISTER.into());
        let mut pubs = Publics::default();
        pubs.by_rva.insert(0, vec!["main".into()]);
        pubs.functions.extend([0, 0x10]);
        let emu = Emu::new(&img, &pubs);
        assert!(emu.registers());
        assert_eq!(emu.leading(), [base + 0x10, base]);
        let found = emu.registrations(&emu.load());
        assert_eq!(found.iter().map(|(g, r)| (*g, r.pointer)).collect::<Vec<_>>(), [(clsid, base + object as u64)]);
    }

    #[test]
    fn classes() {
        assert_eq!(method_class("?Run@CServiceModule@@QEAAXXZ"), Some("CServiceModule@@"));
        assert_eq!(method_class("?OnInitializing@CFoo@Ns@@MEAAXXZ"), Some("CFoo@Ns@@"));
        assert_eq!(method_class("?ServiceMain@@YAXKPEAPEAG@Z"), None);
    }
}
