//! What a DLL's class factories create, by running them.
//!
//! The DLL is set up as the loader would: its static initializers run, then `DllMain`.
//! `DllGetClassObject` is searched for the CLSIDs it compares its argument with, like a
//! QueryInterface for IIDs. For each, it runs again, and then `CreateInstance` of the
//! factory it returned. The object that yields has vftables, which say what class it is.
//!
//! Here memory that the code allocates works, and calls into other DLLs succeed, because only
//! what happens when nothing fails is of interest.
use super::*;

pub(super) const MAX_STEPS: usize = 400_000;
pub(super) const HELPER_STEPS: usize = 60_000;
/// Opaque states a class is tried in, and the instructions for all of them.
const RUNS: usize = 64;
const CLASS_BUDGET: usize = 3_000_000;
const FIND_BUDGET: usize = 20_000_000;
const LOAD_BUDGET: usize = 20_000_000;

const IUNKNOWN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
const ICLASSFACTORY: [u8; 16] = [1, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46];
/// Where the IIDs asked for are.
const RIID: u64 = IIDP + 0x1000;

/// What a function does when activating.
#[derive(Clone, Copy, PartialEq)]
pub enum Model {
    Alloc { zero: bool },
    /// Returns this.
    Is(u64),
    /// Returns its argument.
    Same,
    /// `_Init_thread_header(&guard)`
    StaticBegin,
    /// `_Init_thread_footer(&guard)`
    StaticEnd,
    /// `InitOnceExecuteOnce(once, f, parameter, context)`
    Once,
    /// `_initterm(first, last)`
    Initterm,
    /// `memcpy(to, from, n)`, `memmove`
    Copy,
    /// `memset(to, byte, n)`
    Fill,
    /// The QueryInterface of msdatl3.dll's `CClassFactory`.
    Factory,
    /// `NdrDllGetClassObject`: proxies' factories are not of interest. `CLASS_E_CLASSNOTAVAILABLE`.
    Proxies,
    /// Gives an object of another DLL: `CoCreateInstance(clsid, outer, context, iid, ppv)`,
    /// `CoCreateFreeThreadedMarshaler(outer, ppv)`. (The argument that says where.)
    Gives(u8),
    /// `CoRegisterClassObject(clsid, factory, context, flags, cookie)`
    Register,
    /// Starts a thread: the arguments with its function and that one's argument.
    Thread(u8, u8),
    /// `StartServiceCtrlDispatcher({ name, main }[])`
    Services,
    /// atl.dll's `AtlModuleInit(module, map, instance)`
    AtlInit,
    /// atl.dll's `AtlModuleGetClassObject(module, clsid, iid, ppv)`
    AtlClassObject,
}

/// A call made by a helper: the registers then, and where it returns to.
pub(super) struct Frame {
    pub depth: usize,
    pub r: [Val; 16],
    pub x: [XVal; 16],
    pub pc: u64,
}

#[derive(Default)]
pub(super) struct Live {
    /// The calls that can be left early.
    pub frames: Vec<Frame>,
    /// How deep models that run functions are in each other.
    pub nested: u32,
    /// Constructors and `CFoo_CreateInstance`s that were called, and for which object.
    pub makers: Vec<(u64, u64)>,
    /// Functions that aren't helpers.
    pub through: std::rc::Rc<FxHashSet<u64>>,
    /// What was given to `CoRegisterClassObject`.
    pub registered: Vec<([u8; 16], Registered)>,
}

fn symbol_model(names: &[String]) -> Option<Model> {
    names.iter().find_map(|n| {
        if n.starts_with("??2@") || n.starts_with("??_U@") {
            return Some(Model::Alloc { zero: false });
        }
        match n.as_str() {
            "_Init_thread_header" => Some(Model::StaticBegin),
            "_Init_thread_footer" => Some(Model::StaticEnd),
            "atexit" | "_onexit" => Some(Model::Is(0)),
            // (Its own class may be called the same.)
            n => import_model(n).filter(|m| *m != Model::Factory),
        }
    })
}

pub(super) fn import_model(n: &str) -> Option<Model> {
    // (`static void* Alloc(size_t)`)
    if n.starts_with("??2@") || n.starts_with("??_U@") || n.contains("Alloc") && n.ends_with("APEAX_K@Z") {
        return Some(Model::Alloc { zero: false });
    }
    let n = n.strip_prefix("__imp_load_").unwrap_or(n);
    let n = n.strip_prefix("_o_").unwrap_or(n);
    Some(match n {
        "CoRegisterClassObject" => Model::Register,
        "CreateThread" | "_beginthreadex" | "SHCreateThread" => if n == "SHCreateThread" { Model::Thread(1, 2) } else { Model::Thread(3, 4) },
        "QueueUserWorkItem" | "TrySubmitThreadpoolCallback" => Model::Thread(1, 2),
        "StartServiceCtrlDispatcherW" | "StartServiceCtrlDispatcherA" => Model::Services,
        // The message loop is over at once.
        "GetMessageW" | "GetMessageA" => Model::Is(0),
        "malloc" | "_malloc_base" | "CoTaskMemAlloc" | "HeapAlloc" | "RtlAllocateHeap" | "LocalAlloc" | "GlobalAlloc" | "SHAlloc" | "VirtualAlloc" => Model::Alloc { zero: !n.contains("alloc") && n != "CoTaskMemAlloc" && n != "SHAlloc" },
        "NdrDllGetClassObject" => Model::Proxies,
        "?QueryInterface@CClassFactory@@UEAAJAEBU_GUID@@PEAPEAX@Z" => Model::Factory,
        "CoCreateInstance" => Model::Gives(5),
        "CoCreateFreeThreadedMarshaler" => Model::Gives(2),
        "AtlModuleInit" => Model::AtlInit,
        "AtlModuleGetClassObject" => Model::AtlClassObject,
        "calloc" | "_calloc_base" => Model::Alloc { zero: true },
        "memcpy" | "memmove" | "RtlMoveMemory" | "RtlCopyMemory" => Model::Copy,
        "memset" => Model::Fill,
        "EncodePointer" | "DecodePointer" | "RtlEncodePointer" | "RtlDecodePointer" | "EncodeSystemPointer" | "DecodeSystemPointer" => Model::Same,
        "HeapCreate" | "RtlCreateHeap" => Model::Alloc { zero: false },
        "WaitForSingleObject" | "WaitForSingleObjectEx" => Model::Is(0),
        "_initterm" | "_initterm_e" => Model::Initterm,
        "InitOnceExecuteOnce" | "RtlRunOnceExecuteOnce" => Model::Once,
        "InitializeCriticalSectionAndSpinCount" | "InitializeCriticalSectionEx" | "TlsSetValue" | "FlsSetValue" | "DisableThreadLibraryCalls" => Model::Is(1),
        _ => return None,
    })
}

/// Functions of other DLLs that return an `HRESULT` or an error code.
pub(super) fn zero_is_success(n: &str) -> bool {
    let n = n.trim_start_matches("__imp_load_");
    let then_upper = |p: &str| n.strip_prefix(p).is_some_and(|r| r.starts_with(|c: char| c.is_ascii_uppercase()));
    ["Co", "Ole", "Reg", "Ro", "MF", "Variant", "SafeArray", "Propsys", "WindowsCreate"].iter().any(|p| then_upper(p))
}

/// How an activation ended.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Made {
    /// `CreateInstance` gave an object of the DLL's: the vftables in it (offset, address), and
    /// where the pointer points.
    Object { vftables: Vec<(i64, u64)>, at: i64 },
    /// It gave something else.
    Other(String),
    /// It failed, or the factory has none.
    Nothing(String),
}

pub struct Activation {
    pub clsid: [u8; 16],
    /// The factory's vftable.
    pub factory: Option<u64>,
    /// What came of it; the first is what happens if nothing is in the way.
    pub made: Vec<Made>,
    /// The first of `made`, if it is an object.
    pub instance: Option<Instance>,
    pub runs: usize,
}

#[derive(Default)]
pub struct Activations {
    pub classes: Vec<Activation>,
    /// What a CLSID it doesn't know gives, if it has a factory for those too.
    pub any: Option<Made>,
    pub gaps: BTreeSet<String>,
    pub runs: usize,
}

/// A class object of a server, with everything in memory when it was registered.
#[derive(Clone)]
pub struct Registered {
    pub(super) memory: Memory,
    pub(super) pointer: u64,
}

/// Where a class factory comes from.
#[derive(Clone, Copy)]
pub enum Source<'x> {
    /// `DllGetClassObject`, in a DLL that is loaded.
    Dll(u64, &'x Loaded),
    Server(&'x Registered),
}

#[derive(Clone)]
pub(super) struct Memory {
    cells: FxHashMap<u64, ([u8; 8], [u8; 8])>,
    origins: Vec<(u64, String)>,
    known: FxHashMap<u64, u64>,
}

/// Memory once the DLL is loaded.
pub struct Loaded {
    pub(super) memory: Memory,
    pub trouble: Vec<String>,
}

/// An object that `CreateInstance` gave, with everything in memory then.
pub struct Instance {
    memory: Memory,
    /// Where its allocation starts (itself, if it is static).
    start: u64,
    /// The `IUnknown` returned.
    pointer: u64,
    /// The functions that made it, the first called first: constructors (of the object at this
    /// offset) and those called `CFoo_CreateInstance`.
    pub makers: Vec<(Option<i64>, u64)>,
}

impl Instance {
    /// Whether it is (in) something that was there when the object was made.
    pub(super) fn has(&self, a: u64) -> bool {
        !(HEAP..IMPORT).contains(&a) || (a - HEAP) >> 20 <= self.memory.origins.len() as u64
    }

    /// The address kept in the object at an offset.
    pub fn field(&self, at: i64) -> Option<u64> {
        let c = self.memory.cells.get(&self.start.wrapping_add_signed(at))?;
        (c.1 == [0; 8]).then(|| u64::from_le_bytes(c.0))
    }

    /// How far its offsets go to both sides.
    fn reach(&self) -> (u64, u64) {
        if (HEAP..IMPORT).contains(&self.start) { (1, 0x100000) } else { (0x1000, 0x1000) }
    }
}

impl<'i, 'a> Emu<'i, 'a> {
    /// Run what runs when the DLL is loaded.
    pub fn load(&self) -> Loaded {
        let mut s = Search::default();
        let mut trouble = Vec::new();
        let mut r = self.blank(&mut s, &Item { pin: Pin { mask: 0, v: [0; 16] }, forced: vec![] }, Some(Live::default()));
        let sym = |n: &str| self.pubs.by_rva.iter().find(|(_, v)| v.iter().any(|x| x == n)).map(|(rva, _)| self.img.base + *rva as u64);
        if let (Some(a), Some(z)) = (sym("__xc_a"), sym("__xc_z")) {
            r.initterm(a, z, &mut trouble);
        }
        // (The entry point, if it isn't the usual one that only calls the CRT and `DllMain`.)
        let start = (self.img.entry != 0).then_some(self.img.base + self.img.entry);
        let usual = start.is_none_or(|f| self.names(f).iter().any(|n| n.contains("DllMainCRTStartup")));
        // (An EXE's runs all of it: `registrations`.)
        let start = start.filter(|_| self.img.dll);
        let main = sym("DllMain").or_else(|| sym("?DllMain@@YAHPEAUHINSTANCE__@@KPEAX@Z")).filter(|_| usual).or(start);
        if let Some(f) = main {
            if let Err(e) = r.alone(f, [self.img.base, 1, 0, 0]) {
                trouble.push(format!("DllMain: {e}"));
            }
        }
        // MFC's DllMain calls the application's, through a DLL that isn't run here.
        for (rva, names) in &self.pubs.by_rva {
            if let Some(n) = names.iter().find(|n| n.starts_with("?InitInstance@") && n.ends_with("UEAAHXZ")) {
                let this = r.made_up(0, "application");
                if let Err(e) = r.alone(self.img.base + *rva as u64, [this, 0, 0, 0]) {
                    trouble.push(format!("{n}: {e}"));
                }
            }
        }
        Loaded { memory: r.memory(), trouble }
    }

    /// Everything `DllGetClassObject` at `entry` has a factory for, and what those create.
    pub fn activations(&self, entry: u64, loaded: &Loaded, also: &[[u8; 16]]) -> Activations {
        let mut out = Activations::default();
        let mut s = Search::default();
        s.push(Pin { mask: 0, v: [0; 16] }, &[], 1);
        while let Some(item) = s.queue.pop_front().or_else(|| s.later.pop_front()) {
            if s.steps > FIND_BUDGET {
                s.gaps.insert("too many paths".into());
                break;
            }
            out.runs += 1;
            let mut r = self.blank(&mut s, &item, Some(Live::default()));
            r.adopt(&loaded.memory);
            if let Stop::Gap(g) = r.call(entry, [IIDP, RIID, PPV, 0]) {
                r.s.gaps.insert(g);
            }
        }
        let mut found: Vec<[u8; 16]> = s.seen.keys().filter(|p| p.mask == 0xffff).map(|p| p.v).chain(also.iter().copied()).collect();
        found.sort();
        found.dedup();
        out.gaps = s.gaps;
        // Some have a factory for whatever they are asked. What they compare a CLSID with
        // before says nothing then.
        let any = self.activate(Source::Dll(entry, loaded), FILL);
        out.any = any.made.first().filter(|_| any.factory.is_some()).cloned();
        for clsid in found {
            let a = self.activate(Source::Dll(entry, loaded), clsid);
            out.runs += a.runs;
            let known = a.factory.is_some() && (any.factory.is_none() || (a.factory, a.made.first()) != (any.factory, any.made.first()));
            if known || also.contains(&clsid) {
                out.classes.push(a);
            }
        }
        out
    }

    pub fn activate(&self, source: Source, clsid: [u8; 16]) -> Activation {
        let mut s = Search::default();
        let pin = Pin { mask: 0xffff, v: clsid };
        s.push(pin, &[], 1);
        let mut out = Activation { clsid, factory: None, made: vec![], instance: None, runs: 0 };
        while let Some(item) = s.queue.pop_front().or_else(|| s.later.pop_front()) {
            if out.runs >= RUNS || s.steps > CLASS_BUDGET {
                break;
            }
            out.runs += 1;
            let mut r = self.blank(&mut s, &item, Some(Live::default()));
            r.adopt(match source {
                Source::Dll(_, l) => &l.memory,
                Source::Server(s) => &s.memory,
            });
            let (factory, made) = r.activate(source);
            out.factory = out.factory.or(factory);
            if let (true, Made::Object { at, .. }) = (out.instance.is_none() && !out.made.iter().any(|m| matches!(m, Made::Object { .. })), &made) {
                out.instance = Some(r.instance(*at));
            }
            if !out.made.contains(&made) {
                out.made.push(made);
            }
        }
        out
    }

    /// Everything a created object answers. Offsets are relative to its start.
    pub fn answers(&self, o: &Instance) -> Report {
        let entry = o.memory.cells.get(&o.pointer).and_then(|c| self.img.u64(u64::from_le_bytes(c.0))).filter(|&f| self.is_code(f));
        entry.map(|f| self.search(f, &Subject::Created(o))).unwrap_or_default()
    }
}

impl Run<'_, '_, '_> {
    pub(super) fn memory(&self) -> Memory {
        Memory { cells: self.mem.clone(), origins: self.origins.clone(), known: self.known.clone() }
    }

    /// The object just returned, whose `IUnknown` is at `at`.
    fn instance(&mut self, at: i64) -> Instance {
        let pointer = self.load(PPV, 8).v;
        let mut memory = self.memory();
        // (The CLSID and locals are gone.)
        memory.cells.retain(|a, _| !(IIDP..HEAP).contains(a));
        let mut o = Instance { memory, start: pointer.wrapping_add_signed(-at), pointer, makers: vec![] };
        self.this = (o.start, o.reach().0, o.reach().1);
        let made = std::mem::take(&mut self.live.as_mut().unwrap().makers);
        for (f, this) in made {
            let ctor = self.e.names(f).iter().any(|n| n.starts_with("??0"));
            let at = self.own(this).filter(|_| ctor);
            if ctor == at.is_some() && !o.makers.contains(&(at, f)) {
                o.makers.push((at, f));
            }
        }
        o
    }

    /// Call an object's QueryInterface.
    pub(super) fn query(&mut self, o: &Instance, f: u64, ppv: bool) -> Stop {
        self.live = Some(Live::default());
        self.adopt(&o.memory);
        self.this = (o.start, o.reach().0, o.reach().1);
        self.call(f, [o.pointer, IIDP, if ppv { PPV } else { 0 }, 0])
    }

    /// Remember who makes objects.
    pub(super) fn note_maker(&mut self, f: u64) {
        let names = self.e.names(f);
        if names.iter().any(|n| n.starts_with("??0") || n.contains("CreateInstance")) {
            let this = self.r[1].v;
            self.live.as_mut().unwrap().makers.push((f, this));
        }
    }

    pub(super) fn adopt(&mut self, l: &Memory) {
        self.mem.clone_from(&l.cells);
        self.origins.clone_from(&l.origins);
        self.known.clone_from(&l.known);
        for (k, g) in [ICLASSFACTORY, IUNKNOWN].iter().enumerate() {
            self.store_bytes(RIID + 16 * k as u64, g, &[0; 16]);
        }
        self.store(PPV, Val::k(0), 8);
    }

    /// Call `f`, going on after helpers that fail.
    pub(super) fn call(&mut self, f: u64, args: [u64; 4]) -> Stop {
        self.r[4] = Val::k(STACK - 0x100);
        self.push(Val::k(RET));
        for (r, a) in [1, 2, 8, 9].into_iter().zip(args) {
            self.r[r] = Val::k(a);
        }
        self.funcs = vec![f];
        self.helper = None;
        self.live.as_mut().unwrap().frames.clear();
        self.drive(f)
    }

    /// Run, and where a helper fails, go on after it: what matters is usually elsewhere.
    fn drive(&mut self, mut pc: u64) -> Stop {
        for _ in 0..200 {
            let stop = self.go(pc);
            if self.helper.is_none() || matches!(stop, Stop::Returned) {
                return stop;
            }
            let l = self.live.as_mut().unwrap();
            // A fatal error ends the function that caused it; one that doesn't end may be in
            // any function's loop.
            let keep = if matches!(stop, Stop::Died) { l.frames.len().saturating_sub(1) } else { 0 };
            let Some(f) = l.frames.drain(keep..).next() else { return stop };
            self.funcs.truncate(f.depth);
            (self.r, self.x, pc) = (f.r, f.x, f.pc);
            if let Some(h) = &mut self.helper {
                h.2 = 0;
            }
            if self.helper.is_some_and(|h| h.0 >= f.depth && h.0 > 0) {
                self.helper = None;
            }
            self.clobber_regs();
            let v = self.made_up(0, "failed()");
            self.r[0] = Val::t(v, OPQ, 8);
        }
        Stop::Gap("too many failures".into())
    }

    /// Remember where a helper's call returns to.
    pub(super) fn frame(&mut self, pc: u64) {
        if self.helper.is_some() {
            if let Some(l) = &mut self.live {
                l.frames.push(Frame { depth: self.funcs.len(), r: self.r, x: self.x, pc });
            }
        }
    }

    /// Call a function in the state there is, without looking at alternatives.
    fn alone(&mut self, f: u64, args: [u64; 4]) -> Result<(), String> {
        let Some(l) = self.live.as_mut().filter(|l| l.nested <= 3 && self.s.steps <= LOAD_BUDGET) else { return Err("too much to run".into()) };
        l.nested += 1;
        let frames = std::mem::take(&mut l.frames);
        let (r, x, funcs, helper) = (self.r, self.x, std::mem::take(&mut self.funcs), self.helper.take());
        self.r[4] = Val::k((self.r[4].v & !15).wrapping_sub(0x100));
        if !(STACK - REGION / 4..STACK).contains(&self.r[4].v) {
            self.r[4] = Val::k(STACK - 0x100);
        }
        self.push(Val::k(RET));
        for (r, a) in [1, 2, 8, 9].into_iter().zip(args) {
            self.r[r] = Val::k(a);
        }
        self.funcs = vec![0, f];
        self.helper = Some((0, f, 0, false));
        let stop = self.drive(f);
        let rax = self.r[0];
        (self.r, self.x, self.funcs, self.helper) = (r, x, funcs, helper);
        let l = self.live.as_mut().unwrap();
        l.frames = frames;
        l.nested -= 1;
        self.r[0] = rax;
        match stop {
            Stop::Returned => Ok(()),
            Stop::Died => Err("died".into()),
            Stop::Gap(g) => Err(g),
        }
    }

    /// `(?, f, argument)`: call that.
    pub(super) fn call_back(&mut self) {
        let _ = self.alone(self.r[2].v, [self.r[8].v, 0, 0, 0]);
        self.clobber_regs();
        self.r[0] = Val::t(0, OPQ, 8);
    }

    /// What a modelled QueryInterface does with its answer. (Else the creator's `Release` would
    /// destroy the object.)
    pub(super) fn add_ref(&mut self, p: u64) {
        if self.live.is_some() && p != 0 {
            let table = self.load(p, 8).v;
            let f = self.load(table.wrapping_add(8), 8).v;
            if self.e.is_code(f) {
                let _ = self.alone(f, [p, 0, 0, 0]);
            }
        }
    }

    fn initterm(&mut self, a: u64, z: u64, trouble: &mut Vec<String>) {
        for p in (a..z.min(a + 0x10000)).step_by(8) {
            let f = self.load(p, 8).v;
            if self.e.is_code(f) {
                if let Err(e) = self.alone(f, [0; 4]) {
                    trouble.push(format!("{}: {e}", self.e.names(f).first().map(String::as_str).unwrap_or("?")));
                }
            }
        }
    }

    pub(super) fn model(&self, va: u64) -> Option<Model> {
        self.live.as_ref()?;
        *self.e.models.borrow_mut().entry(va).or_insert_with(|| symbol_model(self.e.names(va)))
    }

    /// Do what a modelled function does.
    pub(super) fn act(&mut self, m: Model, what: &str) -> Result<Option<u64>, Stop> {
        let v = match m {
            Model::Alloc { zero } => {
                let v = self.made_up(0, "new");
                if zero {
                    // HeapAlloc(heap, flags, size), LocalAlloc(flags, size), calloc(n, size)
                    let (flags, size) = match what.trim_start_matches("_o_") {
                        "HeapAlloc" | "RtlAllocateHeap" => (self.r[2].v & 8, self.r[8].v),
                        "LocalAlloc" | "GlobalAlloc" => (self.r[1].v & 0x40, self.r[2].v),
                        "VirtualAlloc" => (1, self.r[2].v),
                        _ => (1, self.r[1].v.wrapping_mul(self.r[2].v)),
                    };
                    if flags != 0 {
                        for k in 0..size.min(0x8000).div_ceil(8) {
                            self.mem.insert(v + 8 * k, ([0; 8], [0; 8]));
                        }
                    }
                }
                v
            }
            Model::Is(v) => v,
            Model::Same => self.r[1].v,
            Model::Copy | Model::Fill => {
                let (to, from, n) = (self.r[1], self.r[2], self.r[8]);
                if mix(&n.s) < OPQ && n.v <= 0x10000 {
                    self.s.steps += n.v as usize / 2;
                    for k in (0..n.v).step_by(16) {
                        let w = (n.v - k).min(16) as usize;
                        let (v, s) = if m == Model::Copy { self.load_bytes(from.v + k, w) } else { ([from.v as u8; 16], [from.s[0]; 16]) };
                        self.store_bytes(to.v + k, &v[..w], &s[..w]);
                    }
                }
                self.clobber_regs();
                self.r[0] = to;
                return Ok(None);
            }
            Model::StaticBegin => {
                let g = self.r[1].v;
                self.store(g, Val::k(0xffff_ffff), 4);
                0
            }
            Model::StaticEnd => {
                // What `live_cell` says the thread has seen: nothing to do from now on.
                let g = self.r[1].v;
                self.store(g, Val::k(0x8000_0000), 4);
                0
            }
            Model::Once => {
                let (once, f, p, ctx) = (self.r[1].v, self.r[2].v, self.r[8].v, self.r[9].v);
                if self.load(once, 8).v & 2 == 0 && self.e.is_code(f) {
                    self.store(once, Val::k(2), 8);
                    let _ = self.alone(f, [once, p, ctx, 0]);
                }
                1
            }
            Model::Proxies => 0x8004_0111,
            Model::Factory => {
                let (this, riid, ppv) = (self.r[1], self.r[2].v, self.r[8].v);
                let (want, mut hr) = (self.load_bytes(riid, 16), 0x8000_4002);
                for g in [IUNKNOWN, ICLASSFACTORY] {
                    self.compare_bytes(want, (g, [0; 16]), 16);
                    if want.0 == g {
                        self.store(ppv, this, 8);
                        self.add_ref(this.v);
                        hr = 0;
                    }
                }
                self.clobber_regs();
                self.r[0] = Val::t(hr, DER, 4);
                return Ok(None);
            }
            Model::Register => {
                let (clsid, p) = (self.load_bytes(self.r[1].v, 16), self.r[2].v);
                let table = self.load(p, 8).v;
                if mix(&clsid.1) < OPQ && clsid.0 != [0; 16] && self.e.img.inside(table) {
                    let memory = self.memory();
                    let l = self.live.as_mut().unwrap();
                    if l.registered.len() < 1000 {
                        l.registered.push((clsid.0, Registered { memory, pointer: p }));
                    }
                }
                let cookie = self.load(self.r[4].v + 0x20, 8).v;
                self.store(cookie, Val::k(1), 4);
                0
            }
            Model::Thread(f, arg) => {
                let sp = self.r[4].v;
                let mut at = |k: u8| if k <= 4 { self.r[[1, 2, 8, 9][k as usize - 1]].v } else { self.load(sp + 8 * (k as u64 - 1), 8).v };
                let (f, arg) = (at(f), at(arg));
                // (Those that objects start are of no interest, and may finish the object off.)
                if self.e.is_code(f) && !self.live.as_ref().unwrap().through.is_empty() {
                    let _ = self.alone(f, [arg, 0, 0, 0]);
                }
                self.made_up(0, what)
            }
            Model::Services => {
                let table = self.r[1].v;
                for k in 0..16 {
                    let f = self.load(table + 16 * k + 8, 8).v;
                    if !self.e.is_code(f) {
                        break;
                    }
                    let _ = self.alone(f, [0; 4]);
                }
                1
            }
            Model::Gives(arg) => {
                let to = if arg == 2 { self.r[2].v } else { self.load(self.r[4].v + 0x20, 8).v };
                let v = self.made_up(0, &format!("{what}()"));
                self.store(to, Val::t(v, OPQ, 8), 8);
                self.clobber_regs();
                // (It may fail too.)
                self.r[0] = Val::t(0, OPQ, 8);
                return Ok(None);
            }
            Model::AtlInit => {
                let (m, map, inst) = (self.r[1].v, self.r[2], self.r[8]);
                self.store(m + 8, inst, 8);
                self.store(m + 32, map, 8);
                0
            }
            Model::AtlClassObject => {
                let (m, clsid, riid, ppv) = (self.r[1].v, self.r[2].v, self.r[8], self.r[9]);
                let mut e = self.load(m + 32, 8).v;
                // Those of ATL 2 have two fields less.
                let size = if self.load(m, 4).v == 0xb0 { 56 } else { 72 };
                let want = self.load_bytes(clsid, 16);
                let mut f = 0;
                // { clsid, update registry, get class object, create instance, ... }
                for _ in 0..if e == 0 { 0 } else { 2000 } {
                    if f != 0 {
                        break;
                    }
                    let p = self.load(e, 8).v;
                    if !self.e.img.inside(p) {
                        break;
                    }
                    let g = self.load_bytes(p, 16);
                    self.compare_bytes(want, g, 16);
                    if want.0 == g.0 {
                        f = self.load(e + 16, 8).v;
                        self.r[1] = self.load(e + 24, 8);
                    }
                    e += size;
                }
                if self.e.is_code(f) {
                    (self.r[2], self.r[8]) = (riid, ppv);
                    return Ok(Some(f));
                }
                0x8004_0111
            }
            Model::Initterm => {
                let (a, z) = (self.r[1].v, self.r[2].v);
                if self.e.img.inside(a) && self.e.img.inside(z) {
                    self.initterm(a, z, &mut Vec::new());
                }
                0
            }
        };
        self.clobber_regs();
        self.r[0] = Val::k(v);
        Ok(None)
    }

    /// The thread's count of initialized statics: none yet.
    pub(super) fn live_cell(&self, a: u64) -> Option<u64> {
        self.live.as_ref()?;
        let origin = |v: u64| (HEAP..IMPORT).contains(&v).then(|| self.origins.get((((v - HEAP) >> 20) as usize).wrapping_sub(1))).flatten().map(|o| o.0).filter(|&a| a != 0);
        (origin(origin(a)?)? == TEB + 0x58).then_some(0x8000_0000_8000_0000)
    }

    /// Get the class factory, then call its `CreateInstance`: the factory's vftable, and what came
    /// of it.
    fn activate(&mut self, source: Source) -> (Option<u64>, Made) {
        let none = |s: String| Made::Nothing(s);
        let clsid = self.pin.v;
        self.store_bytes(IIDP, &clsid, &[0; 16]);
        let entry = match source {
            Source::Dll(f, _) => f,
            Source::Server(s) => {
                // What COM does with it first.
                let table = self.load(s.pointer, 8).v;
                let query = self.load(table, 8).v;
                let stop = self.call(query, [s.pointer, RIID, PPV, 0]);
                let p = self.load(PPV, 8);
                if !matches!(stop, Stop::Returned) || p.v == 0 || self.failed() {
                    // Not a factory: the object itself is what clients get.
                    self.store(PPV, Val::k(s.pointer), 8);
                    return (None, self.made());
                }
                return self.create(p);
            }
        };
        match self.call(entry, [IIDP, RIID, PPV, 0]) {
            Stop::Returned => {}
            Stop::Died => return (None, none("DllGetClassObject dies".into())),
            Stop::Gap(g) => return (None, none(format!("DllGetClassObject: {g}"))),
        }
        let p = self.load(PPV, 8);
        if p.v == 0 || self.failed() {
            return (None, none("no factory".into()));
        }
        self.create(p)
    }

    /// The factory's `CreateInstance`.
    fn create(&mut self, p: Val) -> (Option<u64>, Made) {
        let none = |s: String| Made::Nothing(s);
        let table = self.load(p.v, 8);
        if !self.e.img.inside(table.v) {
            return (None, none(format!("factory is {}", self.describe(p.v))));
        }
        let f = self.load(table.v + 24, 8).v;
        if !self.e.is_code(f) {
            return (None, none("factory without code".into()));
        }
        let factory = Some(table.v);
        self.store(PPV, Val::k(0), 8);
        match self.call(f, [p.v, 0, RIID + 16, PPV]) {
            Stop::Returned => {}
            Stop::Died => return (factory, none("CreateInstance dies".into())),
            Stop::Gap(g) => return (factory, none(format!("CreateInstance: {g}"))),
        }
        let o = self.load(PPV, 8);
        if o.v == 0 || self.failed() {
            let hr = self.r[0];
            return (factory, none(if mix(&hr.s[..4]) == 0 { format!("CreateInstance returns {:#x}", hr.v as u32) } else { "CreateInstance fails".into() }));
        }
        (factory, self.made())
    }

    /// The object at `PPV`.
    fn made(&mut self) -> Made {
        let o = self.load(PPV, 8);
        let table = self.load(o.v, 8);
        if !self.e.img.inside(table.v) {
            return Made::Other(self.describe(o.v));
        }
        // The vftables around it: in the same allocation, or a static object's own.
        let start = if self.e.img.inside(o.v) { o.v } else { o.v & !0xfffff };
        let mut vftables: Vec<(i64, u64)> = Vec::new();
        for (&a, c) in &self.mem {
            let v = u64::from_le_bytes(c.0);
            if (start..start + if start == o.v { 8 } else { 0x100000 }).contains(&a) && self.e.img.inside(v) && self.e.names(v).iter().any(|n| n.starts_with("??_7")) {
                vftables.push(((a - start) as i64, v));
            }
        }
        if !vftables.iter().any(|v| v.1 == table.v) {
            vftables.push(((o.v - start) as i64, table.v));
        }
        vftables.sort();
        Made::Object { vftables, at: (o.v - start) as i64 }
    }

    fn failed(&self) -> bool {
        let h = self.r[0];
        mix(&h.s[..4]) == 0 && h.v as u32 >> 31 == 1
    }

    pub(super) fn trace_call(&mut self, a: u64) {
        let n = self.e.names(a).first().cloned().or_else(|| self.e.img.iat.get(&a.wrapping_sub(IMPORT).wrapping_add(self.e.img.base)).cloned()).unwrap_or_else(|| self.describe(a));
        let args: Vec<String> = [1, 2, 8, 9].iter().map(|&r| if self.r[r].v == PPV { "PPV".into() } else if self.r[r].v == IIDP { "CLSID".into() } else if self.r[r].v < 0x10000 { format!("{:x}", self.r[r].v) } else { self.describe(self.r[r].v).chars().take(40).collect() }).collect();
        eprintln!("{:1$}{2} {3}({4})", "", self.funcs.len(), if self.helper.is_some() { "-" } else { "+" }, n, args.join(", "));
    }

    /// An instruction that isn't interpreted: its results are opaque.
    pub(super) fn skip(&mut self, i: &Instruction) -> Result<(), Mnemonic> {
        match i.mnemonic() {
            Mnemonic::Cpuid | Mnemonic::Xgetbv => [0, 1, 2, 3].iter().for_each(|&r| self.r[r] = Val::k(0)),
            Mnemonic::Rdtsc => [0, 2].iter().for_each(|&r| self.r[r] = Val::t(1, OPQ, 8)),
            m if i.is_string_instruction() => return Err(m),
            _ if i.op_count() > 0 && i.op_kind(0) == OpKind::Register => {
                let r = i.op_register(0);
                if r.is_gpr() {
                    self.set_reg(r, Val::t(1, OPQ, r.size()));
                }
            }
            _ if i.op_count() > 0 && i.op_kind(0) == OpKind::Memory => {
                let (a, n) = (self.ea(i), i.memory_size().size().min(32));
                self.store_bytes(a, &vec![0; n], &vec![OPQ; n]);
            }
            _ => {}
        }
        self.f.taint = OPQ;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `DllGetClassObject` that knows one CLSID, and a static factory whose `CreateInstance`
    /// allocates an object with two vftables and returns its second subobject. That has a
    /// QueryInterface, which looks at the start of the IID.
    #[test]
    fn creates() {
        let base = 0x1_8000_0000u64;
        let clsid: [u8; 16] = std::array::from_fn(|i| i as u8 + 1);
        let code: Vec<u8> = vec![
            0x48, 0x8b, 0x01, // mov rax, [rcx]
            0x48, 0x3b, 0x05, 0, 0, 0, 0, // cmp rax, [clsid]
            0x75, 0x1a, // jne no
            0x48, 0x8b, 0x41, 0x08, // mov rax, [rcx+8]
            0x48, 0x3b, 0x05, 0, 0, 0, 0, // cmp rax, [clsid+8]
            0x75, 0x0d, // jne no
            0x48, 0x8d, 0x05, 0, 0, 0, 0, // lea rax, [factory]
            0x49, 0x89, 0x00, // mov [r8], rax
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0xb8, 0x11, 0x01, 0x04, 0x80, // no: mov eax, CLASS_E_CLASSNOTAVAILABLE
            0xc3, // ret
            0x53, // CreateInstance (0x2c): push rbx
            0x48, 0x83, 0xec, 0x20, // sub rsp, 0x20
            0x4c, 0x89, 0xcb, // mov rbx, r9
            0x6a, 0x20, // push 0x20
            0x59, // pop rcx
            0xff, 0x15, 0, 0, 0, 0, // call [malloc]
            0x48, 0x85, 0xc0, // test rax, rax
            0x74, 0x1a, // je out
            0x48, 0x8d, 0x0d, 0, 0, 0, 0, // lea rcx, [first]
            0x48, 0x89, 0x08, // mov [rax], rcx
            0x48, 0x8d, 0x0d, 0, 0, 0, 0, // lea rcx, [second]
            0x48, 0x89, 0x48, 0x08, // mov [rax+8], rcx
            0x48, 0x83, 0xc0, 0x08, // add rax, 8
            0x90, // nop
            0x48, 0x89, 0x03, // out: mov [rbx], rax
            0x31, 0xc0, // xor eax, eax
            0x48, 0x83, 0xc4, 0x20, // add rsp, 0x20
            0x5b, // pop rbx
            0xc3, // ret
        ];
        let mut code = code;
        let query = code.len() as u64;
        code.extend([
            0x81, 0x3a, 0x78, 0x56, 0x34, 0x12, // cmp dword [rdx], 0x12345678
            0x75, 0x06, // jne no
            0x49, 0x89, 0x08, // mov [r8], rcx
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0xb8, 0x02, 0x40, 0x00, 0x80, // no: mov eax, E_NOINTERFACE
            0xc3, // ret
        ]);
        let (factory, table, malloc, first, second) = (0x1010u32, 0x1018, 0x1040, 0x1048, 0x1050);
        for (at, target) in [(0x06, 0x1000u32), (0x13, 0x1008), (0x1c, factory), (0x39, malloc), (0x45, first), (0x4f, second)] {
            code[at..at + 4].copy_from_slice(&(target - at as u32 - 4).to_le_bytes());
        }
        let mut data = clsid.to_vec();
        data.extend((base + table as u64).to_le_bytes());
        for f in [0u64, 0, 0, 0x2c, 0] {
            data.extend((base + f).to_le_bytes());
        }
        data.extend([0; 16]);
        data.extend((base + query).to_le_bytes());
        let mut img = Image::synthetic(base, &code, &data);
        img.iat.insert(base + malloc as u64, "malloc".into());
        let mut pubs = Publics::default();
        pubs.by_rva.insert(first, vec!["??_7CFoo@@6BIFoo@@@".into()]);
        pubs.by_rva.insert(second, vec!["??_7CFoo@@6BIBar@@@".into()]);
        let emu = Emu::new(&img, &pubs);
        let a = emu.activations(base, &emu.load(), &[]);
        assert_eq!(a.classes.len(), 1);
        let c = &a.classes[0];
        assert_eq!((c.clsid, c.factory), (clsid, Some(base + table as u64)));
        assert_eq!(c.made[0], Made::Object { vftables: vec![(0, base + first as u64), (8, base + second as u64)], at: 8 });
        let hits = emu.answers(c.instance.as_ref().unwrap()).hits;
        assert_eq!(hits.len(), 1);
        assert_eq!((hits[0].mask, &hits[0].iid[..4], &hits[0].outcome), (0xf, &[0x78, 0x56, 0x34, 0x12][..], &Outcome::Offset(8)));
    }
}
