//! Runs COM functions of x64 binaries: what a QueryInterface answers, and (`activate`) what class
//! factories create.
//!
//! A small x64 interpreter runs the function on a made-up object with an IID whose 16
//! bytes are tracked ("shadowed") through registers, memory and flags. Whenever the code
//! compares IID bytes with something - an immediate, a dword of a split constant, a
//! 16-byte `IID_IFoo`, a table row - the value that would have matched is known, so the
//! function runs again with those bytes filled in, until no comparison suggests anything
//! new. An input whose bytes were all pinned down this way and that comes back with
//! `*ppv` inside the object is an interface, and `*ppv - this` is its offset.
//!
//! Everything the image doesn't determine (fields, other objects, return values of
//! imports) is opaque: loads yield made-up pointers that remember where they came from,
//! and a branch on an opaque value is tried both ways. Image data is read as it is on
//! disk; branches on writable data are tried both ways too.
//!
//! `Report` says how far to trust the result: whether the search ran dry, what it could
//! not follow, which branches were only ever seen going one way, and how much of the code
//! that handles the IID ran.
use commie_assets::image::Image;
use commie_assets::symbols::Publics;
use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub mod activate;
pub mod server;

pub const THIS: u64 = 0x1000_0000_0000;
const IIDP: u64 = 0x2000_0000_0000;
const PPV: u64 = 0x2100_0000_0000;
const STACK: u64 = 0x2200_0000_0000;
const HEAP: u64 = 0x3000_0000_0000;
const IMPORT: u64 = 0x4000_0000_0000;
const RET: u64 = 0x5000_0000_0000;
const TEB: u64 = 0x6000_0000_0000;
const REGION: u64 = 1 << 40;

const MAX_RUNS: usize = 4000;
const MAX_STEPS: usize = 20_000;
/// Opaque states one IID is tried in.
const STATES: usize = 16;
/// Instructions per search.
const BUDGET: usize = 1_000_000;

/// Shadow byte: 0 = known, 1..=16 = IID byte n-1, then:
const GLB: u8 = 253; // initial value of writable image data
const DER: u8 = 254; // computed from IID bytes (the comparison was recorded)
const OPQ: u8 = 255; // not determined by the image

fn raw(s: u8) -> bool {
    (1..=16).contains(&s)
}

/// Taint of a computed value.
fn mix(s: &[u8]) -> u8 {
    let mut m = 0;
    for &b in s {
        m = m.max(if raw(b) { DER } else { b });
    }
    m
}

#[derive(Clone, Copy, PartialEq, Debug)]
struct Lin {
    /// Value = IID bytes [off, off+len) - delta.
    off: u8,
    len: u8,
    delta: u64,
}

#[derive(Clone, Copy, Debug)]
struct Val {
    v: u64,
    s: [u8; 8],
    lin: Option<Lin>,
}

impl Val {
    fn k(v: u64) -> Val {
        Val { v, s: [0; 8], lin: None }
    }
    fn t(v: u64, t: u8, n: usize) -> Val {
        let mut s = [0; 8];
        s[..n].fill(t);
        Val { v: v & mask(n), s, lin: None }
    }
    fn trunc(mut self, n: usize) -> Val {
        self.v &= mask(n);
        self.s[n..].fill(0);
        if self.lin.is_some_and(|l| l.len as usize > n) {
            self.lin = None;
        }
        self
    }
    /// As IID bytes minus a constant, if it is one (zero-extended).
    fn lin(&self, n: usize) -> Option<Lin> {
        if self.lin.is_some() {
            return self.lin;
        }
        if !raw(self.s[0]) {
            return None;
        }
        let len = (0..n).take_while(|&i| self.s[i] == self.s[0] + i as u8).count();
        (self.s[len..n].iter().all(|&b| b == 0) && (len == n || self.v >> (8 * len) == 0)).then_some(Lin { off: self.s[0] - 1, len: len as u8, delta: 0 })
    }
}

#[derive(Clone, Copy)]
struct XVal {
    v: [u8; 16],
    s: [u8; 16],
}

fn mask(n: usize) -> u64 {
    if n >= 8 { u64::MAX } else { (1 << (8 * n)) - 1 }
}

fn sext(v: u64, n: usize) -> i64 {
    let sh = 64 - 8 * n as u32;
    ((v << sh) as i64) >> sh
}

/// Some IID bytes pinned to values.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct Pin {
    mask: u16,
    v: [u8; 16],
}

#[derive(Clone)]
struct Item {
    pin: Pin,
    /// Directions of the first opaque branches.
    forced: Vec<bool>,
}

#[derive(Default, Clone, Copy)]
struct Flags {
    zf: bool,
    sf: bool,
    cf: bool,
    of: bool,
    pf: bool,
    taint: u8,
    /// The comparison behind them, for order branches (binary searches).
    cmp: Option<(Lin, u64)>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// `*ppv = this + offset`.
    Offset(i64),
    /// `*ppv` is another object (a tear-off, an aggregate, a member's interface).
    Other(String),
}

/// An IID (or the bytes of it the code looks at) and what it yields.
#[derive(Clone, Debug)]
pub struct Hit {
    pub mask: u16,
    pub iid: [u8; 16],
    pub outcome: Outcome,
    /// Also refused, depending on something opaque (a feature flag, the object's state).
    pub conditional: bool,
}

#[derive(Default, Debug)]
pub struct Report {
    pub hits: Vec<Hit>,
    /// IIDs compared with and refused whatever the opaque state.
    pub refused: Vec<[u8; 16]>,
    /// Whom unrecognized IIDs are forwarded to (`*(this+24)`), if anyone.
    pub forwards: BTreeSet<String>,
    /// QueryInterfaces of base classes in other DLLs that it was handed to, and the offset of
    /// the subobject they were called on.
    pub inherits: BTreeSet<(String, i64)>,
    /// Succeeds with `this + n` whatever the IID.
    pub any: Option<i64>,
    /// Answers an IID that is a run-time value (an event sink's, kept in the object).
    pub stored: Option<i64>,
    /// Like `any`, with another object.
    pub any_other: BTreeSet<String>,
    /// The open branches: `rva taint direction`.
    pub open_at: Vec<String>,
    pub runs: usize,
    /// What the interpreter could not follow: the search may have missed something.
    pub gaps: BTreeSet<String>,
    /// Branches on opaque values only seen going one way. (One on the IID is settled:
    /// each match it suggested was run, so the other way contradicts an earlier one.)
    pub open: usize,
    /// IIDs were reached in more opaque states than were tried.
    pub states_cut: bool,
    /// Instructions of the functions handling the IID: run, and reachable.
    pub ran: usize,
    pub total: usize,
    /// IID symbols referenced by code that never ran.
    pub unseen: BTreeSet<String>,
    /// How the IID was compared.
    pub styles: BTreeSet<&'static str>,
    /// Own virtual functions given the IID whose vftable isn't known: (offset, slot).
    pub unplaced: BTreeSet<(i64, u64)>,
}

/// What calling a function by name does instead of running it.
#[derive(Clone, Copy, PartialEq)]
enum Hook {
    Run,
    Nop,
    Memcmp,
    IsEqualGuid,
    QiSearch,
    AtlQi,
    /// The QueryInterface of WMI's base classes (wbemcomn.dll's `CUnk`, `CUnkInternal`): it asks
    /// the class's own virtual function at this offset, `void* GetInterface(REFIID)`.
    GetInterface(u64),
    Opaque,
    Die,
    /// Only when activating (`activate.rs`).
    Live(activate::Model),
}

fn hook(names: &[String]) -> Hook {
    let Some(n) = names.first() else { return Hook::Run };
    let base = n.trim_start_matches('?').split('@').next().unwrap_or(n);
    let is = |x: &[&str]| x.contains(&base);
    if names.iter().any(|n| n == "memcmp" || n == "RtlCompareMemory") {
        return Hook::Memcmp;
    }
    if is(&["__security_check_cookie", "__chkstk", "_chkstk", "__GSHandlerCheck", "_guard_check_icall_nop", "_RTC_CheckStackVars"]) {
        return Hook::Nop;
    }
    if is(&["_CxxThrowException", "__std_terminate", "terminate", "abort", "__fastfail", "__report_rangecheckfailure", "__report_gsfailure", "_invoke_watson"]) || ["FailFast", "_FailFast", "ReportFailFast", "RaiseFailFast", "in1diag3FailFast"].iter().any(|p| base.starts_with(p)) {
        return Hook::Die;
    }
    if names.iter().any(|n| n == "QISearch") {
        return Hook::QiSearch;
    }
    if base.starts_with("WPP_") || base.starts_with("_tlg") || is(&["Return_Hr", "Log_Hr", "ReportFailure_Hr", "ReportFailure"]) || n.starts_with("__imp_load_") {
        return Hook::Opaque;
    }
    Hook::Run
}

/// Functions that can't be given an IID: registers holding one are left over.
fn takes_no_iid(n: &str) -> bool {
    if n.starts_with('?') {
        return !n.contains("GUID") && !n.contains("uid@");
    }
    let n = n.trim_start_matches("_o_").trim_start_matches('_');
    ["GetCurrent", "GetProcessHeap", "Heap", "AcquireSRWLock", "ReleaseSRWLock", "TryAcquireSRWLock", "Tls", "Fls", "Interlocked", "LoadLibrary", "PAL_System_Atomic", "CoTaskMem", "SetLastError", "GetLastError", "GetModuleHandle", "QueryPerformance", "GetTickCount", "Sleep", "Local", "Global", "Sys", "Event", "Rtl", "Nt", "InitOnce", "SetEvent", "ResetEvent", "WaitFor", "CloseHandle", "GetProcAddress", "CoCreateFreeThreadedMarshaler", "CoGetContextToken", "CoGetApartmentType", "SwitchToThread", "MFGetCallStackTracing", "MFIsLegacy", "UMS", "Mtx_", "IsThreadpool", "DebugBreak", "OutputDebugString", "StringFrom", "UuidToString", "WindowsCreateString", "MemProtect", "wiasDebug"].iter().any(|p| n.starts_with(p))
        || ["malloc", "free", "calloc", "purecall", "QuirkIsEnabled", "memset", "memcpy", "memmove", "cexit", "errno"].contains(&n)
        || n.contains("CriticalSection")
}

fn import_hook(n: &str) -> Hook {
    match n {
        "memcmp" | "RtlCompareMemory" => Hook::Memcmp,
        "IsEqualGUID" => Hook::IsEqualGuid,
        "QISearch" => Hook::QiSearch,
        "AtlInternalQueryInterface" => Hook::AtlQi,
        "?QueryInterface@CUnk@@UEAAJAEBU_GUID@@PEAPEAX@Z" => Hook::GetInterface(0x18),
        "?QueryInterface@CUnkInternal@@UEAAJAEBU_GUID@@PEAPEAX@Z" | "?InternalQueryInterface@CUnkInternal@@QEAAJAEBU_GUID@@PEAPEAX@Z" => Hook::GetInterface(0x20),
        "RaiseException" | "RaiseFailFastException" | "TerminateProcess" | "ExitProcess" | "_CxxThrowException" | "__CxxFrameHandler3" | "terminate" | "abort" | "_o_terminate" | "_o_abort" | "_purecall" | "_o__purecall" => Hook::Die,
        _ => Hook::Opaque,
    }
}

pub struct Emu<'i, 'a> {
    pub img: &'i Image<'a>,
    pub pubs: &'i Publics,
    code: RefCell<FxHashMap<u64, Instruction>>,
    hooks: RefCell<FxHashMap<u64, Hook>>,
    /// Helpers that could not be run to their end: their results are opaque.
    hopeless: RefCell<FxHashSet<u64>>,
    models: RefCell<FxHashMap<u64, Option<activate::Model>>>,
    /// Print what activations do.
    pub trace: bool,
}

enum Stop {
    Returned,
    Died,
    Gap(String),
}

/// One run.
struct Run<'e, 'i, 'a> {
    e: &'e Emu<'i, 'a>,
    pin: Pin,
    r: [Val; 16],
    x: [XVal; 16],
    f: Flags,
    mem: FxHashMap<u64, ([u8; 8], [u8; 8])>,
    /// Made-up regions: the address their pointer was loaded from (0: a return value).
    origins: Vec<(u64, String)>,
    known: FxHashMap<u64, u64>,
    forced: Vec<bool>,
    taken: Vec<bool>,
    repeats: FxHashMap<u64, u32>,
    funcs: Vec<u64>,
    /// Function entries in order, with rcx: (address, this-relative rcx).
    heads: Vec<(u64, i64)>,
    s: &'e mut Search,
    /// The object the query (IID and `ppv`) was handed to, and what stands for its answer.
    forwarded: Option<(String, u64)>,
    /// The IID was compared with one only known at run time.
    runtime: bool,
    /// Running a helper - a function given neither the IID nor `ppv`: how deep the calls
    /// were when it started, the steps it took, and whether it saw anything opaque. It is
    /// not searched; if its course depended on something opaque, so does its result.
    helper: Option<(usize, u64, usize, bool)>,
    /// Where the object starts, and how far its addresses reach to both sides.
    this: (u64, u64, u64),
    /// Activating: allocations and statics work, and a helper that fails is left early
    /// instead of given up on.
    live: Option<activate::Live>,
}

/// The object whose QueryInterface is searched.
enum Subject<'x> {
    /// One with these vftables (offset, address), called through the one at an offset.
    MadeUp(&'x [(i64, u64)], i64),
    Created(&'x activate::Instance),
}

/// State shared by all runs of one search.
#[derive(Default)]
struct Search {
    queue: VecDeque<Item>,
    /// Opaque states to try, after the IIDs.
    later: VecDeque<Item>,
    steps: usize,
    seen: FxHashMap<Pin, Vec<Vec<bool>>>,
    edges: FxHashMap<u64, (bool, bool, u8)>,
    edge_func: FxHashMap<u64, u64>,
    forks: FxHashSet<(u64, u64, bool)>,
    ran: FxHashSet<u64>,
    iid_funcs: BTreeSet<u64>,
    gaps: BTreeSet<String>,
    styles: BTreeSet<&'static str>,
    unplaced: BTreeSet<(i64, u64)>,
    inherits: BTreeSet<(String, i64)>,
    /// What an unknown IID was compared with, in order.
    order: Vec<(u16, [u8; 16])>,
    /// An IID was not retried in every opaque state it was seen in.
    dropped: bool,
}

impl Search {
    /// Queue an input unless it ran; `cap` limits the opaque states one IID is tried in.
    fn push(&mut self, pin: Pin, forced: &[bool], cap: usize) {
        let l = self.seen.entry(pin).or_default();
        if l.iter().any(|f| f == forced) {
            return;
        }
        if l.len() >= cap {
            self.dropped = true;
        } else {
            l.push(forced.to_vec());
            let q = if cap == usize::MAX { &mut self.later } else { &mut self.queue };
            q.push_back(Item { pin, forced: forced.to_vec() });
        }
    }
}

const FILL: [u8; 16] = [0x5b, 0xd1, 0x9a, 0x37, 0xc6, 0x4e, 0xe3, 0x72, 0x1d, 0xb8, 0x65, 0xf4, 0x2c, 0x97, 0x4b, 0xa9];

impl<'i, 'a> Emu<'i, 'a> {
    pub fn new(img: &'i Image<'a>, pubs: &'i Publics) -> Self {
        Emu { img, pubs, code: Default::default(), hooks: Default::default(), hopeless: Default::default(), models: Default::default(), trace: false }
    }

    pub fn names(&self, va: u64) -> &'i [String] {
        match va.checked_sub(self.img.base) {
            Some(r) if r < u32::MAX as u64 => self.pubs.names(r as u32),
            _ => &[],
        }
    }

    fn is_code(&self, va: u64) -> bool {
        self.img.sec(va).is_some_and(|s| s.exec)
    }

    fn is_func(&self, va: u64) -> bool {
        self.is_code(va) && self.pubs.functions.contains(&((va - self.img.base) as u32))
    }

    fn decode(&self, va: u64) -> Option<Instruction> {
        if let Some(i) = self.code.borrow().get(&va) {
            return Some(*i);
        }
        let s = self.img.sec(va).filter(|s| s.exec)?;
        let d = s.data.get((va - s.va) as usize..)?;
        let mut dec = Decoder::with_ip(64, &d[..d.len().min(16)], va, DecoderOptions::NONE);
        let i = dec.decode();
        if i.is_invalid() {
            return None;
        }
        self.code.borrow_mut().insert(va, i);
        Some(i)
    }

    fn hook(&self, va: u64) -> Hook {
        *self.hooks.borrow_mut().entry(va).or_insert_with(|| hook(self.names(va)))
    }

    /// A run with nothing in memory yet.
    fn blank<'e>(&'e self, s: &'e mut Search, item: &Item, live: Option<activate::Live>) -> Run<'e, 'i, 'a> {
        let mut iid = item.pin.v;
        for i in 0..16 {
            if item.pin.mask >> i & 1 == 0 && iid[i] == 0 {
                iid[i] = FILL[i];
            }
        }
        let mut r = Run {
            e: self,
            pin: Pin { mask: item.pin.mask, v: iid },
            r: [Val::k(0); 16],
            x: [XVal { v: [0; 16], s: [OPQ; 16] }; 16],
            f: Flags::default(),
            mem: FxHashMap::default(),
            origins: Vec::new(),
            known: FxHashMap::default(),
            forced: item.forced.clone(),
            taken: Vec::new(),
            repeats: FxHashMap::default(),
            funcs: vec![],
            heads: Vec::new(),
            s,
            forwarded: None,
            runtime: false,
            helper: None,
            this: (THIS, REGION / 2, REGION / 2),
            live,
        };
        for i in 0..16 {
            r.r[i] = Val::t(0x7700 + i as u64, OPQ, 8);
        }
        r
    }

    fn run<'e>(&'e self, s: &'e mut Search, item: &Item, entry: u64, o: &Subject, ppv: bool) -> (Run<'e, 'i, 'a>, Stop) {
        let mut r = self.blank(s, item, None);
        let this = match *o {
            Subject::MadeUp(vfts, this) => {
                for &(o, v) in vfts {
                    r.store(THIS.wrapping_add_signed(o), Val::k(v), 8);
                }
                THIS.wrapping_add_signed(this)
            }
            Subject::Created(i) => {
                let stop = r.query(i, entry, ppv);
                return (r, stop);
            }
        };
        r.funcs.push(entry);
        r.r[4] = Val::k(STACK - 0x100);
        r.store(STACK - 0x100, Val::k(RET), 8);
        r.r[1] = Val::k(this);
        r.r[2] = Val::k(IIDP);
        r.r[8] = Val::k(if ppv { PPV } else { 0 });
        r.store(PPV, Val::k(0), 8);
        let stop = r.go(entry);
        (r, stop)
    }

    /// The QueryInterface functions a call to `entry` passes through, and `this` there.
    pub fn heads(&self, entry: u64) -> Vec<(u64, i64)> {
        let mut s = Search::default();
        let item = Item { pin: Pin { mask: 0, v: [0; 16] }, forced: vec![] };
        let (r, _) = self.run(&mut s, &item, entry, &Subject::MadeUp(&[], 0), true);
        let mut v = vec![(entry, 0)];
        v.extend(r.heads);
        v
    }

    /// Everything `entry` answers for an object whose vftables are `vfts` (offset, address),
    /// called through the one at `this`. Offsets are relative to the object.
    pub fn explore(&self, entry: u64, vfts: &[(i64, u64)], this: i64) -> Report {
        self.search(entry, &Subject::MadeUp(vfts, this))
    }

    fn search(&self, entry: u64, o: &Subject) -> Report {
        let mut s = Search::default();
        let mut rep = Report::default();
        s.push(Pin { mask: 0, v: [0; 16] }, &[], 1);
        // Pinned IID -> outcomes, refusals.
        let mut res: BTreeMap<(u16, [u8; 16]), (BTreeMap<Outcome, u32>, u32)> = BTreeMap::new();
        // The null-argument checks, for coverage only.
        let blank = Item { pin: Pin { mask: 0, v: [0; 16] }, forced: vec![] };
        self.run(&mut s, &blank, entry, o, false);
        s.edges.retain(|_, e| e.2 == 0);
        s.gaps.clear();
        s.queue.truncate(1);
        s.later.clear();
        s.steps = 0;
        s.dropped = false;
        s.seen = [(blank.pin, vec![vec![]])].into_iter().collect();
        s.forks.clear();
        let mut died: BTreeSet<(u16, [u8; 16])> = BTreeSet::new();
        while let Some(item) = s.queue.pop_front().or_else(|| s.later.pop_front()) {
            if rep.runs >= MAX_RUNS || s.steps > BUDGET {
                s.gaps.insert("too many paths".into());
                break;
            }
            rep.runs += 1;
            let (r, stop) = self.run(&mut s, &item, entry, o, true);
            if let (Stop::Gap(_) | Stop::Died, Some((_, f, _, opaque)), None) = (&stop, r.helper, &r.live) {
                // A helper failed, not the query: go on without it. (One that dies whatever
                // the state ends the run for real.)
                if matches!(stop, Stop::Gap(_)) || opaque {
                    if self.hopeless.borrow_mut().insert(f) {
                        s.queue.push_front(item);
                    }
                    continue;
                }
            }
            let key = {
                let mut v = r.pin.v;
                for i in 0..16 {
                    if r.pin.mask >> i & 1 == 0 {
                        v[i] = 0;
                    }
                }
                (r.pin.mask, v)
            };
            match stop {
                Stop::Returned => {}
                Stop::Died => {
                    died.insert(key);
                    continue;
                }
                Stop::Gap(g) => {
                    r.s.gaps.insert(g);
                    continue;
                }
            }
            let eax = r.r[0];
            let p = r.peek(PPV, 8);
            let failed = mix(&eax.s[..4]) < OPQ && (eax.v as u32) >> 31 == 1;
            let out = res.entry(key).or_default();
            if let Some((f, _)) = r.forwarded.as_ref().filter(|f| f.1 == p.v) {
                let f = f.clone();
                // Forwarded: nothing said about this IID here.
                if key.0 == 0 {
                    rep.forwards.insert(f);
                } else if key.0 == 0xffff {
                    *out.0.entry(Outcome::Other(f)).or_default() += 1;
                }
            } else if failed || p.v == 0 {
                out.1 += 1;
            } else if let Some(off) = r.own(p.v) {
                if key.0 == 0 && r.runtime {
                    rep.stored = Some(off);
                } else if key.0 == 0 {
                    rep.any = Some(off);
                } else {
                    *out.0.entry(Outcome::Offset(off)).or_default() += 1;
                }
            } else {
                let mut d = r.describe(p.v);
                if matches!(o, Subject::Created(i) if i.has(p.v)) {
                    d = format!("held {d}");
                }
                if key.0 == 0 {
                    rep.any_other.insert(d);
                } else {
                    *out.0.entry(Outcome::Other(d)).or_default() += 1;
                }
            }
        }
        // An IID (or the whole query) that only ever crashes was probably misread.
        if died.iter().any(|k| (k.0 == 0xffff || k.0 == 0) && !res.contains_key(k)) {
            s.gaps.insert("a path that ends in a fatal error".into());
        }
        let any = rep.any;
        for ((m, iid), (outs, refused)) in &res {
            if *m == 0 {
                continue;
            }
            // A partly pinned IID only counts if filling in more of it changes nothing.
            if *m != 0xffff && res.iter().any(|((m2, i2), _)| m2 & m == *m && m2 != m && (0..16).all(|k| m >> k & 1 == 0 || iid[k] == i2[k])) && outs.is_empty() {
                continue;
            }
            match outs.iter().max_by_key(|(o, n)| (matches!(o, Outcome::Offset(_)), **n)) {
                Some((Outcome::Offset(o), _)) if *m != 0xffff && any == Some(*o) => {}
                Some((o, _)) => {
                    // Forwarded like any unknown IID: not an answer of its own.
                    if matches!(o, Outcome::Other(f) if rep.forwards.contains(f) || rep.any_other.contains(f)) {
                        continue;
                    }
                    rep.hits.push(Hit { mask: *m, iid: *iid, outcome: o.clone(), conditional: *refused > 0 })
                }
                None if *m == 0xffff && *refused > 0 => rep.refused.push(*iid),
                None => {}
            }
        }
        // In the order the code compares them.
        let place = |h: &Hit| s.order.iter().position(|(m, v)| (0..16).all(|i| m >> i & 1 == 0 || v[i] == h.iid[i])).unwrap_or(usize::MAX);
        rep.hits.sort_by_key(place);
        rep.gaps = s.gaps;
        rep.styles = s.styles;
        rep.unplaced = s.unplaced;
        rep.inherits = s.inherits;
        rep.states_cut = s.dropped;
        for (pc, (a, b, t)) in &s.edges {
            if !(*a && *b) && (*t == OPQ || *t == GLB) && s.edge_func.get(pc).is_some_and(|f| s.iid_funcs.contains(f)) {
                rep.open += 1;
                rep.open_at.push(format!("{:x} {} {}", pc - self.img.base, if *t == GLB { "global" } else { "opaque" }, a));
            }
        }
        rep.open_at.sort();
        // Coverage of the functions the IID reached.
        for &f in &s.iid_funcs {
            let (mut todo, mut seen) = (vec![f], FxHashSet::default());
            while let Some(mut pc) = todo.pop() {
                while seen.insert(pc) && seen.len() < 5000 {
                    let Some(i) = self.decode(pc) else { break };
                    let ran = s.ran.contains(&pc);
                    rep.total += 1;
                    rep.ran += ran as usize;
                    if !ran && i.is_ip_rel_memory_operand() {
                        for n in self.names(i.memory_displacement64()) {
                            if n.contains("IID_") || n.starts_with("_GUID_") || n.contains("guid_v@") {
                                rep.unseen.insert(n.chars().take(120).collect());
                            }
                        }
                    }
                    match i.flow_control() {
                        FlowControl::ConditionalBranch => {
                            todo.push(i.near_branch_target());
                            pc = i.next_ip();
                        }
                        FlowControl::UnconditionalBranch => {
                            let t = i.near_branch_target();
                            if self.is_func(t) {
                                break;
                            }
                            pc = t;
                        }
                        FlowControl::Return | FlowControl::IndirectBranch | FlowControl::Interrupt | FlowControl::Exception => break,
                        _ => pc = i.next_ip(),
                    }
                }
            }
        }
        rep
    }
}

impl Run<'_, '_, '_> {
    // ---- memory

    /// A made-up pointer standing for the value at `at` (stable within the run).
    fn made_up(&mut self, at: u64, what: &str) -> u64 {
        if let Some(&v) = self.known.get(&at).filter(|_| at != 0) {
            return v;
        }
        if self.live.is_some() {
            // Not a failure HRESULT.
            while self.origins.len() + 1 & 0x800 != 0 {
                self.origins.push((0, String::new()));
            }
        }
        self.origins.push((at, what.to_string()));
        let v = HEAP + ((self.origins.len() as u64) << 20);
        if at != 0 {
            self.known.insert(at, v);
        }
        v
    }

    fn cell(&mut self, a: u64) -> ([u8; 8], [u8; 8]) {
        let k = a & !7;
        if let Some(c) = self.mem.get(&k) {
            return *c;
        }
        let img = self.e.img;
        let c = if img.inside(k) {
            if let Some(n) = img.iat.get(&k) {
                let _ = n;
                ((IMPORT + (k - img.base)).to_le_bytes(), [0; 8])
            } else if let Some(s) = img.sec(k) {
                let mut b = [0; 8];
                for (i, x) in b.iter_mut().enumerate() {
                    *x = s.data.get((k - s.va) as usize + i).copied().unwrap_or(0);
                }
                (b, [if s.write { GLB } else { 0 }; 8])
            } else {
                ([0; 8], [0; 8])
            }
        } else if (IIDP..IIDP + 16).contains(&k) {
            let o = (k - IIDP) as usize;
            let mut s = [0; 8];
            for (i, x) in s.iter_mut().enumerate() {
                *x = (o + i + 1) as u8;
            }
            (self.pin.v[o..o + 8].try_into().unwrap(), s)
        } else if let Some(v) = self.live_cell(k) {
            (v.to_le_bytes(), [0; 8])
        } else {
            (self.made_up(k, "").to_le_bytes(), [OPQ; 8])
        };
        self.mem.insert(k, c);
        c
    }

    fn load_bytes(&mut self, a: u64, n: usize) -> ([u8; 16], [u8; 16]) {
        let (mut v, mut s) = ([0; 16], [0; 16]);
        let mut i = 0;
        while i < n {
            let c = self.cell(a.wrapping_add(i as u64));
            let mut o = (a.wrapping_add(i as u64) & 7) as usize;
            while o < 8 && i < n {
                v[i] = c.0[o];
                s[i] = c.1[o];
                o += 1;
                i += 1;
            }
        }
        (v, s)
    }

    fn store_bytes(&mut self, a: u64, v: &[u8], s: &[u8]) {
        for i in 0..v.len() {
            let p = a.wrapping_add(i as u64);
            self.cell(p);
            let c = self.mem.get_mut(&(p & !7)).unwrap();
            c.0[(p & 7) as usize] = v[i];
            c.1[(p & 7) as usize] = s[i];
        }
    }

    fn load(&mut self, a: u64, n: usize) -> Val {
        let (v, s) = self.load_bytes(a, n);
        Val { v: u64::from_le_bytes(v[..8].try_into().unwrap()), s: s[..8].try_into().unwrap(), lin: None }
    }

    fn peek(&self, a: u64, n: usize) -> Val {
        self.mem.get(&a).map(|c| Val { v: u64::from_le_bytes(c.0), s: c.1, lin: None }.trunc(n)).unwrap_or(Val::k(0))
    }

    fn store(&mut self, a: u64, v: Val, n: usize) {
        // A subtraction of IID bytes loses its provenance in memory (its taint stays).
        self.store_bytes(a, &v.v.to_le_bytes()[..n], &v.s[..n]);
    }

    /// The offset of an address in the object.
    fn own(&self, v: u64) -> Option<i64> {
        let (start, before, after) = self.this;
        let o = v.wrapping_sub(start) as i64;
        (o > -(before as i64) && o < after as i64).then_some(o)
    }

    /// Where a made-up pointer came from: `*(this+0x18)`, `*(*(this+8)+0)`, `CoCreate…()`.
    fn describe(&self, v: u64) -> String {
        self.describe_to(v, 4)
    }

    fn describe_to(&self, v: u64, depth: u32) -> String {
        if depth == 0 {
            return "…".into();
        }
        let at = |base: &str, o: i64| if o == 0 { base.to_string() } else { format!("{base}{}{:#x}", if o < 0 { '-' } else { '+' }, o.unsigned_abs()) };
        if let Some(o) = self.own(v) {
            return at("this", o);
        }
        if self.e.img.inside(v) {
            return match self.e.names(v).first() {
                Some(n) => n.clone(),
                None => format!("image+{:#x}", v - self.e.img.base),
            };
        }
        if (STACK - REGION / 4..STACK + REGION / 4).contains(&v) {
            return "stack".into();
        }
        if v < HEAP || v >= IMPORT {
            return "?".into();
        }
        let (id, o) = (((v - HEAP) >> 20) as usize, (v & 0xfffff) as i64);
        match self.origins.get(id.wrapping_sub(1)) {
            Some((0, what)) => at(what, o),
            Some((a, _)) if id < 100_000 => at(&format!("*({})", self.describe_to(*a, depth - 1)), o),
            _ => "?".into(),
        }
    }

    /// The vtable slot and object a made-up function pointer was read from.
    fn slot_of(&self, f: u64) -> Option<(u64, u64)> {
        let origin = |v: u64| (HEAP..IMPORT).contains(&v).then(|| self.origins.get((((v - HEAP) >> 20) as usize).wrapping_sub(1))).flatten().map(|o| o.0).filter(|&a| a != 0);
        let at = origin(f)?;
        let vt = at & !0xfffff;
        let obj = origin(vt)?;
        Some((at - vt, obj))
    }

    // ---- comparisons

    fn style(&mut self, s: &'static str) {
        self.s.styles.insert(s);
    }

    /// The code compared IID bytes with `v`: try the IID that matches.
    fn suggest(&mut self, mask: u16, v: [u8; 16]) {
        if let Some(&f) = self.funcs.last() {
            self.s.iid_funcs.insert(f);
        }
        let mut pin = self.pin;
        if pin.mask == 0 && !self.s.order.contains(&(mask, v)) {
            self.s.order.push((mask, v));
        }
        for i in 0..16 {
            if mask >> i & 1 == 1 {
                if pin.mask >> i & 1 == 1 && pin.v[i] != v[i] {
                    return;
                }
                pin.v[i] = v[i];
            } else if pin.mask >> i & 1 == 0 {
                pin.v[i] = 0;
            }
        }
        if pin.mask | mask != pin.mask {
            pin.mask |= mask;
            let t = self.taken.clone();
            self.s.push(pin, &t, STATES);
        }
    }

    fn suggest_lin(&mut self, l: Lin, k: u64) {
        let want = k.wrapping_add(l.delta);
        // Zero-extended IID bytes can't equal something wider.
        if l.len < 8 && l.delta == 0 && want & !mask(l.len as usize) != 0 {
            return;
        }
        let mut v = [0; 16];
        let mut m = 0u16;
        for i in 0..l.len as usize {
            v[l.off as usize + i] = want.to_le_bytes()[i];
            m |= 1 << (l.off as usize + i);
        }
        self.suggest(m, v);
    }

    fn gap(&mut self, g: impl Into<String>) {
        self.s.gaps.insert(g.into());
    }

    /// Compare two byte strings, some of them IID bytes.
    fn runtime_value(&mut self, v: u64) {
        self.runtime = true;
        let d = self.describe(v & !0xfffff);
        self.gap(if d.contains('?') { "IID compared with a run-time value".to_string() } else { format!("IID compared with a run-time value {d}") });
    }

    fn compare_bytes(&mut self, a: ([u8; 16], [u8; 16]), b: ([u8; 16], [u8; 16]), n: usize) -> u8 {
        let (mut m, mut v) = (0u16, [0; 16]);
        let mut opaque = None;
        for i in 0..n {
            for (p, q) in [(a, b), (b, a)] {
                if raw(p.1[i]) {
                    if q.1[i] == OPQ {
                        opaque = Some(u64::from_le_bytes(q.0[i & 8..(i & 8) + 8].try_into().unwrap()));
                    } else if !raw(q.1[i]) {
                        let k = (p.1[i] - 1) as usize;
                        m |= 1 << k;
                        v[k] = q.0[i];
                    }
                }
            }
        }
        if let Some(v) = opaque {
            self.runtime_value(v);
        } else if m != 0 {
            self.suggest(m, v);
        }
        mix(&a.1[..n]).max(mix(&b.1[..n]))
    }

    /// Subtraction/comparison of IID bytes with something known.
    fn note_cmp(&mut self, a: &Val, b: &Val, n: usize) -> Option<(Lin, u64)> {
        for (p, q) in [(a, b), (b, a)] {
            if let Some(l) = p.lin(n) {
                let t = mix(&q.s[..n]);
                if t == OPQ {
                    self.runtime_value(q.v);
                } else if q.lin(n).is_none() && t != DER {
                    self.suggest_lin(l, q.v & mask(n));
                    return Some((l, (q.v & mask(n)).wrapping_add(l.delta)));
                }
                return None;
            }
        }
        None
    }

    // ---- registers and operands

    fn reg(&self, r: Register) -> Val {
        let v = self.r[r.full_register().number()];
        if matches!(r, Register::AH | Register::BH | Register::CH | Register::DH) {
            return Val { v: v.v >> 8 & 0xff, s: [v.s[1], 0, 0, 0, 0, 0, 0, 0], lin: None };
        }
        v.trunc(r.size())
    }

    fn set_reg(&mut self, r: Register, v: Val) {
        let n = r.size();
        let d = &mut self.r[r.full_register().number()];
        match n {
            8 => *d = v,
            4 => *d = v.trunc(4),
            _ => {
                let hi = matches!(r, Register::AH | Register::BH | Register::CH | Register::DH) as usize;
                let mut b = d.v.to_le_bytes();
                b[hi..hi + n].copy_from_slice(&v.v.to_le_bytes()[..n]);
                d.v = u64::from_le_bytes(b);
                d.s[hi..hi + n].copy_from_slice(&v.s[..n]);
                d.lin = None;
            }
        }
    }

    fn ea(&mut self, i: &Instruction) -> u64 {
        if i.is_ip_rel_memory_operand() {
            return i.memory_displacement64();
        }
        let mut a = i.memory_displacement64();
        for (r, k) in [(i.memory_base(), 1), (i.memory_index(), i.memory_index_scale() as u64)] {
            if r != Register::None {
                let v = self.reg(r);
                if v.s.iter().any(|&b| b != 0 && b < GLB || b == DER) {
                    self.gap("address computed from the IID");
                }
                a = a.wrapping_add(v.v.wrapping_mul(k));
            }
        }
        if matches!(i.segment_prefix(), Register::GS | Register::FS) {
            a = TEB.wrapping_add(a);
        }
        a
    }

    fn op_size(&self, i: &Instruction, k: u32) -> usize {
        match i.op_kind(k) {
            OpKind::Register => i.op_register(k).size(),
            OpKind::Memory => i.memory_size().size(),
            // `push 1`
            _ if k == 0 => 8,
            _ => self.op_size(i, 0),
        }
    }

    fn get(&mut self, i: &Instruction, k: u32) -> Val {
        match i.op_kind(k) {
            OpKind::Register => self.reg(i.op_register(k)),
            OpKind::Memory => {
                let a = self.ea(i);
                let n = i.memory_size().size().min(8);
                self.load(a, n)
            }
            _ => {
                let n = self.op_size(i, 0).min(8);
                Val::k(i.immediate(k) & mask(n))
            }
        }
    }

    fn put(&mut self, i: &Instruction, k: u32, v: Val) {
        match i.op_kind(k) {
            OpKind::Register => self.set_reg(i.op_register(k), v),
            _ => {
                let a = self.ea(i);
                let n = i.memory_size().size().min(8);
                self.store(a, v, n);
            }
        }
    }

    fn getx(&mut self, i: &Instruction, k: u32) -> XVal {
        match i.op_kind(k) {
            OpKind::Register if i.op_register(k).is_xmm() => self.x[i.op_register(k).number()],
            OpKind::Register => {
                let r = self.reg(i.op_register(k));
                let (mut v, mut s) = ([0; 16], [0; 16]);
                v[..8].copy_from_slice(&r.v.to_le_bytes());
                s[..8].copy_from_slice(&r.s);
                XVal { v, s }
            }
            _ => {
                let a = self.ea(i);
                let (v, s) = self.load_bytes(a, i.memory_size().size().min(16));
                XVal { v, s }
            }
        }
    }

    fn putx(&mut self, i: &Instruction, x: XVal) {
        match i.op_kind(0) {
            OpKind::Register if i.op_register(0).is_xmm() => self.x[i.op_register(0).number()] = x,
            OpKind::Register => {
                let n = i.op_register(0).size();
                self.set_reg(i.op_register(0), Val { v: u64::from_le_bytes(x.v[..8].try_into().unwrap()), s: x.s[..8].try_into().unwrap(), lin: None }.trunc(n));
            }
            _ => {
                let a = self.ea(i);
                let n = i.memory_size().size().min(16);
                self.store_bytes(a, &x.v[..n], &x.s[..n]);
            }
        }
    }

    fn logic_flags(&mut self, v: &Val, n: usize) {
        let x = v.v & mask(n);
        self.f = Flags { zf: x == 0, sf: x >> (8 * n - 1) & 1 == 1, pf: (x as u8).count_ones() % 2 == 0, taint: mix(&v.s[..n]), ..Default::default() };
    }

    /// a - b - borrow, setting flags.
    fn sub(&mut self, a: Val, b: Val, borrow: bool, n: usize) -> Val {
        let (x, y) = (a.v & mask(n), b.v & mask(n));
        let r = x.wrapping_sub(y).wrapping_sub(borrow as u64) & mask(n);
        let cmp = if borrow { None } else { self.note_cmp(&a, &b, n) };
        let t = mix(&a.s[..n]).max(mix(&b.s[..n]));
        let top = 8 * n - 1;
        self.f = Flags {
            zf: r == 0,
            sf: r >> top & 1 == 1,
            cf: (x as u128) < y as u128 + borrow as u128,
            of: ((x ^ y) & (x ^ r)) >> top & 1 == 1,
            pf: (r as u8).count_ones() % 2 == 0,
            taint: t,
            cmp,
        };
        let mut v = Val::t(r, t, n);
        if let (Some(l), true) = (a.lin(n), mix(&b.s[..n]) == 0) {
            if l.len as usize == n {
                v.lin = Some(Lin { delta: l.delta.wrapping_add(y) & mask(n), ..l });
            }
        }
        v
    }

    fn add(&mut self, a: Val, b: Val, carry: bool, n: usize) -> Val {
        let (x, y) = (a.v & mask(n), b.v & mask(n));
        let r = x.wrapping_add(y).wrapping_add(carry as u64) & mask(n);
        let t = mix(&a.s[..n]).max(mix(&b.s[..n]));
        let top = 8 * n - 1;
        self.f = Flags {
            zf: r == 0,
            sf: r >> top & 1 == 1,
            cf: x as u128 + y as u128 + carry as u128 > mask(n) as u128,
            of: (!(x ^ y) & (x ^ r)) >> top & 1 == 1,
            pf: (r as u8).count_ones() % 2 == 0,
            taint: t,
            cmp: None,
        };
        let mut v = Val::t(r, t, n);
        // `add ecx, -K` followed by a zero test.
        if let (Some(l), true, false) = (a.lin(n), mix(&b.s[..n]) == 0, carry) {
            if l.len as usize == n {
                let l = Lin { delta: l.delta.wrapping_sub(y) & mask(n), ..l };
                v.lin = Some(l);
                self.suggest_lin(l, 0);
            }
        }
        v
    }

    fn cond(&self, i: &Instruction) -> (bool, bool) {
        use iced_x86::ConditionCode as C;
        let f = &self.f;
        match i.condition_code() {
            C::o => (f.of, false),
            C::no => (!f.of, false),
            C::b => (f.cf, true),
            C::ae => (!f.cf, true),
            C::e => (f.zf, false),
            C::ne => (!f.zf, false),
            C::be => (f.cf || f.zf, true),
            C::a => (!f.cf && !f.zf, true),
            C::s => (f.sf, false),
            C::ns => (!f.sf, false),
            C::p => (f.pf, false),
            C::np => (!f.pf, false),
            C::l => (f.sf != f.of, true),
            C::ge => (f.sf == f.of, true),
            C::le => (f.zf || f.sf != f.of, true),
            C::g => (!f.zf && f.sf == f.of, true),
            _ => (false, false),
        }
    }

    /// Evaluate a condition; opaque ones are decided by the run's script and forked.
    fn decide(&mut self, i: &Instruction) -> bool {
        let pc = i.ip();
        let (mut c, order) = self.cond(i);
        let t = self.f.taint;
        // Once loaded, image data is what it is: tables in it end.
        let patience = if self.live.is_some() && t == GLB { 5000 } else { 6 };
        if let Some(h) = &mut self.helper {
            if t == OPQ || t == GLB {
                h.3 = true;
                let r = self.repeats.entry(pc).or_default();
                *r += 1;
                if *r > patience {
                    c = if *r > 2 * patience { *r % 2 == 0 } else { !c };
                }
            }
            return c;
        }
        if t == OPQ || t == GLB {
            let n = self.taken.len();
            let reps = {
                let r = self.repeats.entry(pc).or_default();
                *r += 1;
                *r
            };
            if let Some(&d) = self.forced.get(n) {
                c = d;
            } else {
                if reps > patience {
                    // A walk over made-up data that never ends by itself.
                    c = !c;
                    if reps > 2 * patience {
                        c = reps % 2 == 0;
                    }
                }
                if self.s.forks.insert((pc, 0, !c)) && !self.s.edges.get(&pc).is_some_and(|e| if c { e.1 } else { e.0 }) {
                    let mut f = self.taken.clone();
                    f.push(!c);
                    let pin = self.item_pin();
                    self.s.push(pin, &f, usize::MAX);
                }
            }
            self.taken.push(c);
        } else if t == DER && order {
            if let Some((l, k)) = self.f.cmp {
                // A binary search: look at both halves.
                let e = self.s.edges.get(&pc).copied().unwrap_or_default();
                if !(e.0 && e.1) || !self.s.forks.contains(&(pc, k, c)) {
                    self.s.forks.insert((pc, k, c));
                    for w in [k.wrapping_sub(1), k.wrapping_add(1)] {
                        let mut pin = self.item_pin();
                        let mut free = true;
                        for j in 0..l.len as usize {
                            let b = l.off as usize + j;
                            free &= pin.mask >> b & 1 == 0;
                            pin.v[b] = w.to_le_bytes()[j];
                        }
                        if free {
                            let t = self.taken.clone();
                            self.s.push(pin, &t, STATES);
                        }
                    }
                }
            }
        }
        if let Some(&f) = self.funcs.last() {
            self.s.edge_func.insert(pc, f);
        }
        if (t == OPQ || t == GLB) && self.e.trace && self.live.is_some() {
            eprintln!("{:1$}? {2:x} {3}{4}", "", self.funcs.len(), pc - self.e.img.base, c, if t == GLB { " global" } else { "" });
        }
        let e = self.s.edges.entry(pc).or_default();
        if c {
            e.0 = true;
        } else {
            e.1 = true;
        }
        e.2 = e.2.max(t);
        c
    }

    /// This run's pinned bytes (and unpinned ones a binary search chose).
    fn item_pin(&self) -> Pin {
        let mut p = self.pin;
        for i in 0..16 {
            if p.mask >> i & 1 == 0 && p.v[i] == FILL[i] {
                p.v[i] = 0;
            }
        }
        p
    }

    // ---- control flow

    fn pop(&mut self) -> u64 {
        let sp = self.r[4].v;
        let v = self.load(sp, 8).v;
        self.r[4] = Val::k(sp.wrapping_add(8));
        v
    }

    fn push(&mut self, v: Val) {
        let sp = self.r[4].v.wrapping_sub(8);
        self.r[4] = Val::k(sp);
        self.store(sp, v, 8);
    }

    /// After calling something not run: volatile registers are unknown, and so are the
    /// locals it was given pointers to.
    fn clobber(&mut self, what: &str) {
        let args = [self.r[1], self.r[2], self.r[8], self.r[9]];
        for a in args {
            if a.v == PPV && self.peek(PPV, 8).v != 0 {
                // Already answered: a leftover register.
            } else if a.v == PPV && self.live.is_some() && takes_no_iid(what.trim_end_matches("()")) {
                // Also left over.
            } else if a.v == PPV {
                let v = self.made_up(0, what);
                self.store(PPV, Val::t(v, OPQ, 8), 8);
            } else if (STACK - 0x100000..STACK).contains(&a.v) {
                let c = self.cell(a.v);
                // (When activating, a pointer that is already there says the register is left over.)
                let held = u64::from_le_bytes(c.0);
                let kept = self.live.is_some() && c.1.iter().all(|&b| b == 0) && (self.e.img.inside(held) || (HEAP..IMPORT).contains(&held));
                if !kept && !c.1.iter().any(|&b| raw(b)) {
                    let v = self.made_up(0, what);
                    self.store(a.v & !7, Val::t(v, OPQ, 8), 8);
                }
            }
        }
        let v = self.made_up(0, what);
        for r in [0, 1, 2, 8, 9, 10, 11] {
            self.r[r] = Val::t(v, OPQ, 8);
        }
        for x in &mut self.x[..6] {
            x.s = [OPQ; 16];
        }
    }

    /// Enter `t`; `Ok(Some(pc))` to continue there, `Ok(None)` if it was done in place.
    fn enter(&mut self, t: Val) -> Result<Option<u64>, Stop> {
        let a = t.v;
        if self.live.is_some() {
            self.note_maker(a);
            if self.e.trace {
                self.trace_call(a);
            }
        }
        let passes_iid = [1, 2, 8, 9].iter().any(|&r| self.r[r].v == IIDP || raw(self.r[r].s[0]));
        if self.e.img.inside(a) {
            if !self.e.is_code(a) {
                return Err(Stop::Gap("call into data".into()));
            }
            let h = self.model(a).map(Hook::Live).unwrap_or_else(|| self.e.hook(a));
            if h == Hook::Run {
                let rcx = self.r[1].v;
                if passes_iid {
                    self.s.iid_funcs.insert(a);
                }
                if self.own(rcx).is_some() && self.heads.len() < 16 && self.e.names(a).iter().any(|n| n.contains("QueryInterface") || n.contains("query_interface") || n.contains("AsIID")) {
                    self.heads.push((a, self.own(rcx).unwrap_or(0)));
                }
                return Ok(Some(a));
            }
            let what = self.e.names(a).first().cloned().unwrap_or_default();
            if let Hook::Live(m) = h {
                return self.act(m, &what);
            }
            return self.apply(h, &what).map(|_| None);
        }
        if (IMPORT..IMPORT + REGION).contains(&a) {
            let name = self.e.img.iat.get(&(a - IMPORT + self.e.img.base)).cloned().unwrap_or_default();
            let h = self.live.as_ref().and_then(|_| activate::import_model(&name)).map(Hook::Live).unwrap_or_else(|| import_hook(&name));
            if let Hook::Live(m) = h {
                return self.act(m, &name);
            }
            if let (true, Some(at)) = (passes_iid && name.contains("QueryInterface"), self.own(self.r[1].v)) {
                if self.heads.len() < 16 {
                    self.heads.push((a, at));
                }
                if h == Hook::Opaque {
                    self.s.inherits.insert((name.clone(), at));
                }
            }
            if h == Hook::Opaque && passes_iid && !takes_no_iid(&name) {
                if name.contains("QueryInterface") {
                    // A base class's in another DLL.
                    return self.forward(name).map(|_| None);
                } else {
                    self.gap(format!("IID passed to {name}"));
                }
            }
            return self.apply(h, &name).map(|_| None);
        }
        // A made-up function pointer: a method of another object.
        match self.slot_of(a) {
            Some((0, _)) if passes_iid => {
                let who = self.describe(self.r[1].v);
                return self.forward(who).map(|_| None);
            }
            Some((24, _)) if self.live.is_some() && self.e.is_func(self.r[2].v) => {
                // `IContextCallback::ContextCallback(f, argument, ...)`
                self.call_back();
                return Ok(None);
            }
            Some((8 | 16, _)) => {
                // AddRef/Release: nothing but `this`.
                self.clobber_regs();
                let v = self.made_up(0, "count");
                self.r[0] = Val::t(v, OPQ, 8);
                return Ok(None);
            }
            Some((slot, obj)) if passes_iid => {
                let o = self.describe(obj);
                if let Some(at) = self.own(obj) {
                    self.s.unplaced.insert((at, slot / 8));
                }
                self.gap(format!("IID passed to virtual slot {} of {o}", slot / 8));
            }
            None if passes_iid => self.gap("IID passed to an unknown function"),
            _ => {}
        }
        if a == 0 {
            return Err(Stop::Died);
        }
        self.apply(Hook::Opaque, "call()").map(|_| None)
    }

    /// Hand the query to another object's (or another DLL's) QueryInterface.
    fn forward(&mut self, who: String) -> Result<(), Stop> {
        let answer = [1, 2, 8, 9].iter().any(|&r| self.r[r].v == PPV);
        if answer {
            self.store(PPV, Val::k(0), 8);
        }
        self.clobber(&who);
        if answer {
            self.forwarded = Some((who, self.peek(PPV, 8).v));
        }
        Ok(())
    }

    fn apply(&mut self, h: Hook, what: &str) -> Result<(), Stop> {
        match h {
            Hook::Run | Hook::Nop | Hook::Live(_) => {}
            Hook::Die => return Err(Stop::Died),
            Hook::Opaque => {
                self.clobber(&format!("{what}()").replace("()()", "()"));
                if self.live.is_some() && activate::zero_is_success(what) {
                    // Opaque still: failure is looked at next.
                    self.r[0].v = 0;
                }
            }
            Hook::Memcmp | Hook::IsEqualGuid => {
                let (a, b) = (self.r[1].v, self.r[2].v);
                let n = if h == Hook::Memcmp { (self.r[8].v).min(16) as usize } else { 16 };
                let (x, y) = (self.load_bytes(a, n), self.load_bytes(b, n));
                let t = self.compare_bytes(x, y, n);
                if t == DER {
                    self.style("memcmp");
                }
                let eq = x.0[..n] == y.0[..n];
                let v = match h {
                    Hook::IsEqualGuid => eq as u64,
                    _ if what.contains("RtlCompareMemory") => (0..n).take_while(|&i| x.0[i] == y.0[i]).count() as u64,
                    _ if eq => 0,
                    _ if x.0[..n] < y.0[..n] => 0xffff_ffff,
                    _ => 1,
                };
                self.clobber(what);
                self.r[0] = Val::t(v, t, 8);
            }
            Hook::QiSearch => {
                // { const IID* piid; DWORD dwOffset; }[], ended by a null piid.
                self.style("QISearch");
                let (this, mut t, riid, ppv) = (self.r[1].v, self.r[2].v, self.r[8].v, self.r[9].v);
                let want = self.load_bytes(riid, 16);
                let unk = ([0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46], [0; 16]);
                let mut found = None;
                let mut first = None;
                for _ in 0..1024 {
                    let p = self.load(t, 8);
                    if p.v == 0 {
                        break;
                    }
                    if mix(&p.s) == OPQ {
                        self.gap("QITAB built at run time");
                        break;
                    }
                    let g = self.load_bytes(p.v, 16);
                    let off = self.load(t + 8, 4);
                    first.get_or_insert(off.v);
                    self.compare_bytes(want, g, 16);
                    if g.0 == want.0 && found.is_none() {
                        found = Some(off.v);
                    }
                    t += 16;
                }
                self.compare_bytes(want, unk, 16);
                if want.0 == unk.0 && found.is_none() {
                    found = first;
                }
                let out = found.map(|o| this.wrapping_add_signed(sext(o, 4))).unwrap_or(0);
                self.store(ppv, Val::k(out), 8);
                self.add_ref(out);
                self.clobber_regs();
                self.r[0] = Val::t(if found.is_some() { 0 } else { 0x8000_4002 }, DER, 4);
            }
            Hook::GetInterface(slot) => {
                let (this, riid, ppv) = (self.r[1], self.r[2], self.r[8].v);
                let want = self.load_bytes(riid.v, 16);
                let unk = ([0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46], [0; 16]);
                self.compare_bytes(want, unk, 16);
                let mut out = this;
                if want.0 != unk.0 {
                    let table = self.load(this.v, 8).v;
                    let f = self.load(table.wrapping_add(slot), 8);
                    let sp = self.r[4];
                    self.r[4] = Val::k(sp.v.wrapping_sub(0x28));
                    if let Some(f) = self.enter(f)? {
                        self.push(Val::k(RET));
                        self.funcs.push(f);
                        match self.go(f) {
                            Stop::Returned => {}
                            s => return Err(s),
                        }
                    }
                    self.r[4] = sp;
                    out = self.r[0];
                }
                self.store(ppv, out, 8);
                if what.contains("?QueryInterface@") {
                    self.add_ref(out.v);
                }
                self.clobber_regs();
                self.r[0] = Val::t(if out.v == 0 { 0x8000_4002 } else { 0 }, DER, 4);
            }
            Hook::AtlQi => {
                self.style("AtlInternalQueryInterface");
                let (this, mut t, riid, ppv) = (self.r[1].v, self.r[2].v, self.r[8].v, self.r[9].v);
                let want = self.load_bytes(riid, 16);
                let unk = ([0, 0, 0, 0, 0, 0, 0, 0, 0xc0, 0, 0, 0, 0, 0, 0, 0x46], [0; 16]);
                self.compare_bytes(want, unk, 16);
                let sp = self.r[4];
                let mut hr = Val::t(0x8000_4002, DER, 4);
                let mut out = 0;
                for k in 0..1024 {
                    let (p, dw, f) = (self.load(t, 8).v, self.load(t + 8, 8), self.load(t + 16, 8).v);
                    if f == 0 {
                        break;
                    }
                    let g = (p != 0).then(|| self.load_bytes(p, 16));
                    if let Some(g) = g {
                        self.compare_bytes(want, g, 16);
                    }
                    if f == 1 && (g.is_some_and(|g| g.0 == want.0) || k == 0 && want.0 == unk.0) {
                        hr = Val::t(0, DER, 4);
                        out = this.wrapping_add(dw.v);
                        break;
                    }
                    if f != 1 && g.is_none_or(|g| g.0 == want.0) {
                        // HRESULT f(void* pv, REFIID riid, LPVOID* ppv, DWORD_PTR dw)
                        self.r[1] = Val::k(this);
                        self.r[2] = Val::k(riid);
                        self.r[8] = Val::k(ppv);
                        self.r[9] = dw;
                        self.r[4] = Val::k(sp.v.wrapping_sub(0x48));
                        self.push(Val::k(RET));
                        self.funcs.push(f);
                        match self.go(f) {
                            Stop::Returned => {}
                            s => return Err(s),
                        }
                        self.r[4] = sp;
                        let h = self.r[0].trunc(4);
                        if h.v == 0 || g.is_some() && h.v >> 31 == 1 || mix(&h.s[..4]) == OPQ {
                            self.clobber_regs();
                            return Ok(());
                        }
                    }
                    t += 24;
                }
                self.store(ppv, Val::k(out), 8);
                self.add_ref(out);
                self.clobber_regs();
                self.r[0] = hr;
            }
        }
        Ok(())
    }

    /// Whether the callee can get at the IID or `ppv` through its arguments.
    fn sees_query(&mut self) -> bool {
        for r in [1, 2, 8, 9] {
            let a = self.r[r];
            if a.v == IIDP || a.v == PPV || a.s.iter().any(|&b| raw(b)) {
                return true;
            }
            if (STACK - 0x100000..STACK).contains(&a.v) {
                for k in 0..8 {
                    if let Some(c) = self.mem.get(&((a.v & !7) + 8 * k)) {
                        let v = u64::from_le_bytes(c.0);
                        if v == IIDP || v == PPV || c.1.iter().any(|&b| raw(b)) {
                            return true;
                        }
                    }
                }
            }
        }
        // Arguments five and up.
        let sp = self.r[4].v;
        (4..7).any(|k| self.mem.get(&(sp + 8 * k)).is_some_and(|c| [IIDP, PPV].contains(&u64::from_le_bytes(c.0))))
    }

    fn leave(&mut self) {
        self.funcs.pop();
        if let Some(l) = &mut self.live {
            l.frames.truncate(l.frames.partition_point(|f| f.depth < self.funcs.len()));
        }
        if let Some((depth, _, _, opaque)) = self.helper {
            if self.funcs.len() <= depth {
                self.helper = None;
                if opaque {
                    self.r[0].s = [OPQ; 8];
                    self.r[0].lin = None;
                }
            }
        }
    }

    fn clobber_regs(&mut self) {
        let v = self.made_up(0, "?");
        for r in [1, 2, 8, 9, 10, 11] {
            self.r[r] = Val::t(v, OPQ, 8);
        }
    }

    fn go(&mut self, entry: u64) -> Stop {
        let mut pc = entry;
        self.s.iid_funcs.insert(entry);
        for _ in 0..if self.live.is_some() { activate::MAX_STEPS } else { MAX_STEPS } {
            if pc == RET {
                return Stop::Returned;
            }
            let Some(i) = self.e.decode(pc) else { return Stop::Gap("ran into data or encrypted code".into()) };
            self.s.ran.insert(pc);
            self.s.steps += 1;
            if let Some(h) = &mut self.helper {
                h.2 += 1;
                if h.2 > if self.live.is_some() { activate::HELPER_STEPS } else { 3000 } {
                    return Stop::Gap("run too long".into());
                }
            }
            let next = i.next_ip();
            match i.flow_control() {
                FlowControl::Next => {
                    if let Err(m) = self.step(&i).or_else(|m| if self.live.is_some() { self.skip(&i) } else { Err(m) }) {
                        return Stop::Gap(format!("instruction {m:?}"));
                    }
                    pc = next;
                }
                FlowControl::ConditionalBranch => {
                    if matches!(i.mnemonic(), Mnemonic::Jrcxz | Mnemonic::Jecxz | Mnemonic::Loop) {
                        return Stop::Gap("instruction jrcxz/loop".into());
                    }
                    pc = if self.decide(&i) { i.near_branch_target() } else { next };
                }
                FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
                    let t = if i.flow_control() == FlowControl::UnconditionalBranch { Val::k(i.near_branch_target()) } else { self.get(&i, 0) };
                    let direct = i.flow_control() == FlowControl::UnconditionalBranch;
                    if direct && !self.e.is_func(t.v) {
                        pc = t.v;
                        continue;
                    }
                    // A tail call (or a jump table, which stays in the image).
                    match self.enter(t) {
                        Ok(Some(a)) => {
                            if let Some(f) = self.funcs.last_mut() {
                                *f = a;
                            }
                            pc = a;
                        }
                        Ok(None) => {
                            pc = self.pop();
                            self.leave();
                        }
                        Err(s) => return s,
                    }
                }
                FlowControl::Call | FlowControl::IndirectCall => {
                    let t = if i.flow_control() == FlowControl::Call { Val::k(i.near_branch_target()) } else { self.get(&i, 0) };
                    match self.enter(t) {
                        Ok(Some(a)) => {
                            if self.helper.is_none() && !self.sees_query() && !self.live.as_ref().is_some_and(|l| l.through.contains(&a)) {
                                if self.e.hopeless.borrow().contains(&a) {
                                    let n = self.e.names(a).first().map(|n| n.split('@').next().unwrap_or(n).trim_start_matches('?').to_string()).unwrap_or_default();
                                    self.clobber(&format!("{n}()"));
                                    pc = next;
                                    continue;
                                }
                                self.helper = Some((self.funcs.len(), a, 0, false));
                            }
                            self.frame(next);
                            self.push(Val::k(next));
                            self.funcs.push(a);
                            if self.funcs.len() > 64 {
                                return Stop::Gap("recursion".into());
                            }
                            pc = a;
                        }
                        Ok(None) => pc = next,
                        Err(s) => return s,
                    }
                }
                FlowControl::Return => {
                    pc = self.pop();
                    self.leave();
                }
                FlowControl::Interrupt | FlowControl::Exception => return Stop::Died,
                FlowControl::XbeginXabortXend => return Stop::Gap("instruction xbegin".into()),
            }
        }
        Stop::Gap("run too long".into())
    }

    fn packed(&mut self, i: &Instruction, f: impl Fn(&[u8; 16], &[u8; 16]) -> [u8; 16], cmp: bool) {
        let (a, b) = (self.getx(i, 0), self.getx(i, 1));
        let same = i.op_kind(1) == OpKind::Register && i.op_register(0) == i.op_register(1);
        if same && matches!(i.mnemonic(), Mnemonic::Xorps | Mnemonic::Xorpd | Mnemonic::Pxor) {
            return self.putx(i, XVal { v: [0; 16], s: [0; 16] });
        }
        if cmp && (a.s.iter().any(|&s| raw(s)) || b.s.iter().any(|&s| raw(s))) {
            self.compare_bytes((a.v, a.s), (b.v, b.s), 16);
            self.style("SSE");
        }
        let mut s = [0; 16];
        for k in 0..16 {
            s[k] = mix(&[a.s[k], b.s[k]]);
        }
        self.putx(i, XVal { v: f(&a.v, &b.v), s });
    }

    fn step(&mut self, i: &Instruction) -> Result<(), Mnemonic> {
        use Mnemonic as M;
        let m = i.mnemonic();
        let same = i.op_count() >= 2 && i.op_kind(0) == OpKind::Register && i.op_kind(1) == OpKind::Register && i.op_register(0) == i.op_register(1);
        fn lanes<const W: usize>(a: &[u8; 16], b: &[u8; 16], f: impl Fn(u64, u64) -> u64) -> [u8; 16] {
            let mut o = [0; 16];
            for k in (0..16).step_by(W) {
                let rd = |x: &[u8; 16]| (0..W).fold(0u64, |v, j| v | (x[k + j] as u64) << (8 * j));
                o[k..k + W].copy_from_slice(&f(rd(a), rd(b)).to_le_bytes()[..W]);
            }
            o
        }
        match m {
            M::Nop | M::Endbr64 | M::Prefetchw | M::Prefetcht0 | M::Pause | M::Lfence | M::Mfence | M::Sfence => {}
            M::Mov => {
                let v = self.get(i, 1);
                self.put(i, 0, v);
            }
            M::Movzx => {
                let v = self.get(i, 1);
                let n = self.op_size(i, 0);
                self.set_reg(i.op_register(0), v.trunc(n));
            }
            M::Movsx | M::Movsxd => {
                let v = self.get(i, 1);
                let (from, n) = (self.op_size(i, 1), self.op_size(i, 0));
                self.set_reg(i.op_register(0), Val::t(sext(v.v, from) as u64, mix(&v.s[..from]), n));
            }
            M::Cdqe => {
                let v = self.reg(Register::EAX);
                self.set_reg(Register::RAX, Val::t(sext(v.v, 4) as u64, mix(&v.s[..4]), 8));
            }
            M::Cwde => {
                let v = self.reg(Register::AX);
                self.set_reg(Register::EAX, Val::t(sext(v.v, 2) as u64, mix(&v.s[..2]), 4));
            }
            M::Cdq => {
                let v = self.reg(Register::EAX);
                self.set_reg(Register::EDX, Val::t((sext(v.v, 4) >> 32) as u64, mix(&v.s[..4]), 4));
            }
            M::Cqo => {
                let v = self.reg(Register::RAX);
                self.set_reg(Register::RDX, Val::t(((v.v as i64) >> 63) as u64, mix(&v.s), 8));
            }
            M::Lea => {
                let a = self.ea(i);
                let mut t = 0;
                for r in [i.memory_base(), i.memory_index()] {
                    if r != Register::None && r != Register::RIP {
                        t = t.max(mix(&self.reg(r).s));
                    }
                }
                let n = i.op_register(0).size();
                let mut v = Val::t(a, t, n);
                // `lea eax, [rcx-K]` on IID bytes.
                if i.memory_index() == Register::None && i.memory_base() != Register::None && i.memory_base() != Register::RIP {
                    if let Some(l) = self.reg(i.memory_base()).lin(n).filter(|l| l.len as usize == n) {
                        let l = Lin { delta: l.delta.wrapping_sub(i.memory_displacement64()) & mask(n), ..l };
                        v.lin = Some(l);
                    }
                }
                self.set_reg(i.op_register(0), v);
            }
            M::Push => {
                let v = self.get(i, 0);
                self.push(v);
            }
            M::Pop => {
                let sp = self.r[4].v;
                let v = self.load(sp, 8);
                self.r[4] = Val::k(sp.wrapping_add(8));
                self.put(i, 0, v);
            }
            M::Add | M::Adc => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                let n = self.op_size(i, 0);
                let (c, ft) = (m == M::Adc && self.f.cf, self.f.taint);
                let mut v = self.add(a, b, c, n);
                if m == M::Adc {
                    v = Val::t(v.v, mix(&v.s[..n]).max(ft), n);
                }
                self.put(i, 0, v);
            }
            M::Sub | M::Cmp => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                let n = self.op_size(i, 0);
                if a.lin(n).is_some() || b.lin(n).is_some() {
                    self.style(match (i.op_kind(0), i.op_kind(1)) {
                        (_, OpKind::Memory) | (OpKind::Memory, OpKind::Register) | (OpKind::Register, OpKind::Register) => "constant",
                        _ => "immediate",
                    });
                }
                if m == M::Sub && same {
                    self.put(i, 0, Val::k(0));
                    self.f = Flags { zf: true, pf: true, ..Default::default() };
                } else {
                    let v = self.sub(a, b, false, n);
                    if m == M::Sub {
                        self.put(i, 0, v);
                    }
                }
            }
            M::Sbb => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                let n = self.op_size(i, 0);
                let (c, ft) = (self.f.cf, self.f.taint);
                let v = if same {
                    // All ones or zero, from the carry alone.
                    self.f = Flags { zf: !c, sf: c, cf: c, pf: true, ..Default::default() };
                    Val::t(if c { u64::MAX } else { 0 }, ft, n)
                } else {
                    let v = self.sub(a, b, c, n);
                    Val::t(v.v, mix(&v.s[..n]).max(ft), n)
                };
                self.f.taint = self.f.taint.max(ft);
                self.put(i, 0, v);
            }
            M::Inc | M::Dec => {
                let a = self.get(i, 0);
                let n = self.op_size(i, 0);
                let cf = self.f.cf;
                let v = if m == M::Inc { self.add(a, Val::k(1), false, n) } else { self.sub(a, Val::k(1), false, n) };
                self.f.cf = cf;
                self.put(i, 0, v);
            }
            M::Neg => {
                let a = self.get(i, 0);
                let n = self.op_size(i, 0);
                let v = self.sub(Val::k(0), a, false, n);
                self.put(i, 0, v);
            }
            M::Not => {
                let a = self.get(i, 0);
                let n = self.op_size(i, 0);
                self.put(i, 0, Val::t(!a.v, mix(&a.s[..n]), n));
            }
            M::And | M::Or | M::Xor | M::Test => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                let n = self.op_size(i, 0);
                if m == M::Xor && same {
                    self.put(i, 0, Val::k(0));
                    self.f = Flags { zf: true, pf: true, ..Default::default() };
                    return Ok(());
                }
                let x = match m {
                    M::And | M::Test => a.v & b.v,
                    M::Or => a.v | b.v,
                    _ => a.v ^ b.v,
                };
                let mut v = Val::t(x, 0, n);
                for k in 0..n {
                    // A known zero (and) or all-ones (or) byte hides the other operand.
                    let hides = |p: &Val| p.s[k] == 0 && (p.v >> (8 * k)) as u8 == if matches!(m, M::And | M::Test) { 0 } else { 0xff };
                    v.s[k] = if m != M::Xor && (hides(&a) || hides(&b)) { 0 } else { mix(&[a.s[k], b.s[k]]) };
                }
                let mut cmp = None;
                if same && matches!(m, M::Test | M::And | M::Or) {
                    // A zero test.
                    cmp = self.note_cmp(&a, &Val::k(0), n);
                    v = a;
                } else if m == M::Xor {
                    cmp = self.note_cmp(&a, &b, n);
                } else if m == M::Or && (a.lin(n).is_some() || b.lin(n).is_some()) {
                    // Parts or'ed together for one zero test.
                    self.note_cmp(&a, &Val::k(0), n);
                    self.note_cmp(&b, &Val::k(0), n);
                } else if (a.s[..n].iter().any(|&s| raw(s)) || b.s[..n].iter().any(|&s| raw(s))) && mix(&v.s[..n]) != 0 {
                    self.gap("bit arithmetic on the IID");
                }
                self.logic_flags(&v, n);
                self.f.cmp = cmp;
                if m != M::Test {
                    self.put(i, 0, v);
                }
            }
            M::Shl | M::Shr | M::Sar | M::Rol | M::Ror => {
                let a = self.get(i, 0);
                let n = self.op_size(i, 0);
                let c = if i.op_count() > 1 { self.get(i, 1) } else { Val::k(1) };
                let bits = 8 * n as u32;
                let k = (c.v as u32) & if n == 8 { 63 } else { 31 };
                if k == 0 {
                    return Ok(());
                }
                let x = a.v & mask(n);
                let r = match m {
                    M::Shl => x.checked_shl(k).unwrap_or(0),
                    M::Shr => x.checked_shr(k).unwrap_or(0),
                    M::Sar => (sext(x, n) >> k.min(63)) as u64,
                    M::Rol => (x << (k % bits)) | x.checked_shr(bits - k % bits).unwrap_or(0),
                    _ => (x >> (k % bits)) | x.checked_shl(bits - k % bits).unwrap_or(0),
                };
                let mut v = Val::t(r, mix(&a.s[..n]).max(mix(&c.s[..1])), n);
                if a.s[..n].iter().any(|&s| raw(s)) {
                    if k % 8 == 0 && matches!(m, M::Shl | M::Shr) {
                        // Whole bytes move.
                        let q = (k / 8) as usize;
                        for j in 0..n {
                            v.s[j] = if m == M::Shr { *a.s[..n].get(j + q).unwrap_or(&0) } else if j >= q { a.s[j - q] } else { 0 };
                        }
                    } else {
                        self.gap("bit arithmetic on the IID");
                    }
                }
                self.logic_flags(&v, n);
                self.f.cf = match m {
                    M::Shl => x >> (bits - k.min(bits)) & 1 == 1,
                    _ => x >> (k - 1).min(63) & 1 == 1,
                };
                self.put(i, 0, v);
            }
            M::Bt | M::Bts | M::Btr => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                let n = self.op_size(i, 0);
                let k = b.v & (8 * n as u64 - 1);
                if a.lin(n).is_some() || b.lin(n).is_some() {
                    self.gap("bit arithmetic on the IID");
                }
                self.f.cf = a.v >> k & 1 == 1;
                self.f.taint = mix(&a.s[..n]).max(mix(&b.s[..n]));
                if m != M::Bt {
                    let v = if m == M::Bts { a.v | 1 << k } else { a.v & !(1 << k) };
                    self.put(i, 0, Val::t(v, mix(&a.s[..n]).max(mix(&b.s[..n])), n));
                }
            }
            M::Imul | M::Mul | M::Div | M::Idiv => {
                let n = self.op_size(i, 0);
                let mut t = 0;
                let mut vs = Vec::new();
                for k in 0..i.op_count() {
                    let v = self.get(i, k);
                    if v.lin(n).is_some() {
                        self.gap("arithmetic on the IID");
                    }
                    vs.push(v.trunc(n));
                }
                if m == M::Imul && i.op_count() >= 2 {
                    let (a, b) = if i.op_count() == 3 { (vs[1], vs[2]) } else { (vs[0], vs[1]) };
                    t = t.max(mix(&a.s[..n])).max(mix(&b.s[..n]));
                    let v = Val::t(a.v.wrapping_mul(b.v), t, n);
                    self.put(i, 0, v);
                } else {
                    let (a, d) = (self.reg(Register::RAX), self.reg(Register::RDX));
                    t = t.max(mix(&a.s)).max(mix(&d.s)).max(mix(&vs[0].s[..n]));
                    let b = vs[0].v & mask(n);
                    let (lo, hi) = match m {
                        M::Mul | M::Imul => {
                            let p = (a.v & mask(n)) as u128 * b as u128;
                            (p as u64 & mask(n), (p >> (8 * n)) as u64 & mask(n))
                        }
                        _ if b == 0 => return Err(m),
                        _ => ((a.v & mask(n)) / b, (a.v & mask(n)) % b),
                    };
                    if n >= 4 {
                        self.r[0] = Val::t(lo, t, 8);
                        self.r[2] = Val::t(hi, t, 8);
                    } else {
                        return Err(m);
                    }
                }
                self.f.taint = t;
                self.f.cmp = None;
            }
            M::Xchg => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                self.put(i, 0, b);
                self.put(i, 1, a);
            }
            M::Xadd => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                let n = self.op_size(i, 0);
                let v = self.add(a, b, false, n);
                self.put(i, 1, a);
                self.put(i, 0, v);
            }
            M::Cmpxchg => {
                let (a, b) = (self.get(i, 0), self.get(i, 1));
                let n = self.op_size(i, 0);
                let ax = self.r[0].trunc(n);
                self.sub(ax, a, false, n);
                if self.f.zf {
                    self.put(i, 0, b);
                } else {
                    let r = [Register::AL, Register::AX, Register::EAX, Register::RAX][n.trailing_zeros() as usize];
                    self.set_reg(r, a);
                }
            }
            M::Bswap => {
                let a = self.get(i, 0);
                let n = self.op_size(i, 0);
                if a.lin(n).is_some() {
                    self.gap("arithmetic on the IID");
                }
                self.put(i, 0, Val::t(a.v.swap_bytes() >> (64 - 8 * n), mix(&a.s[..n]), n));
            }
            M::Stosb | M::Stosd | M::Stosq | M::Movsb | M::Movsd | M::Movsq if i.is_string_instruction() => {
                let w = i.memory_size().size();
                let count = if i.has_rep_prefix() { self.r[1].v } else { 1 };
                if count > 4096 || mix(&self.r[1].s) == OPQ && i.has_rep_prefix() {
                    return Err(m);
                }
                if let (Some(h), true) = (&mut self.helper, self.live.is_some()) {
                    h.2 += count as usize / 2;
                    self.s.steps += count as usize / 2;
                }
                for _ in 0..count {
                    let v = if matches!(m, M::Stosb | M::Stosd | M::Stosq) { self.r[0].trunc(w) } else { self.load(self.r[6].v, w) };
                    self.store(self.r[7].v, v, w);
                    self.r[7].v += w as u64;
                    if matches!(m, M::Movsb | M::Movsd | M::Movsq) {
                        self.r[6].v += w as u64;
                    }
                }
                if i.has_rep_prefix() {
                    self.r[1] = Val::k(0);
                }
            }
            _ if i.code() != Code::INVALID && i.condition_code() != iced_x86::ConditionCode::None => {
                // cmovcc / setcc
                let c = self.decide(i);
                let t = self.f.taint;
                if i.op_count() == 1 {
                    self.put(i, 0, Val::t(c as u64, if t == OPQ || t == GLB { 0 } else { t }, 1));
                } else {
                    let v = if c { self.get(i, 1) } else { self.get(i, 0) };
                    self.put(i, 0, v);
                }
            }
            // ---- SSE
            M::Movups | M::Movaps | M::Movdqu | M::Movdqa | M::Movupd | M::Movapd | M::Lddqu => {
                let x = self.getx(i, 1);
                self.putx(i, x);
            }
            M::Movq | M::Movd | M::Movss | M::Movsd => {
                let mut x = self.getx(i, 1);
                let n = if matches!(m, M::Movq | M::Movsd) { 8 } else { 4 };
                if matches!(m, M::Movss | M::Movsd) && i.op_kind(0) == OpKind::Register && i.op_kind(1) == OpKind::Register {
                    let d = self.getx(i, 0);
                    x.v[n..].copy_from_slice(&d.v[n..]);
                    x.s[n..].copy_from_slice(&d.s[n..]);
                } else {
                    let n = if i.op_kind(1) == OpKind::Register && !i.op_register(1).is_xmm() { i.op_register(1).size() } else { n };
                    x.v[n..].fill(0);
                    x.s[n..].fill(0);
                }
                self.putx(i, x);
            }
            M::Movhps | M::Movhpd | M::Movlps | M::Movlpd | M::Movlhps | M::Movhlps | M::Punpcklqdq | M::Punpckhqdq | M::Unpcklpd => {
                let b = self.getx(i, 1);
                let hi = matches!(m, M::Movhps | M::Movhpd);
                if i.op_kind(0) == OpKind::Memory {
                    let o = if hi { 8 } else { 0 };
                    let a = self.ea(i);
                    self.store_bytes(a, &b.v[o..o + 8], &b.s[o..o + 8]);
                    return Ok(());
                }
                let mut a = self.getx(i, 0);
                let (d, s) = match m {
                    M::Movhps | M::Movhpd | M::Movlhps | M::Punpcklqdq | M::Unpcklpd => (8, 0),
                    M::Movhlps => (0, 8),
                    M::Punpckhqdq => {
                        a.v.copy_within(8.., 0);
                        a.s.copy_within(8.., 0);
                        (8, 8)
                    }
                    _ => (0, 0),
                };
                a.v[d..d + 8].copy_from_slice(&b.v[s..s + 8]);
                a.s[d..d + 8].copy_from_slice(&b.s[s..s + 8]);
                self.putx(i, a);
            }
            M::Xorps | M::Xorpd | M::Pxor => self.packed(i, |a, b| lanes::<8>(a, b, |x, y| x ^ y), true),
            M::Andps | M::Andpd | M::Pand => self.packed(i, |a, b| lanes::<8>(a, b, |x, y| x & y), false),
            M::Orps | M::Orpd | M::Por => self.packed(i, |a, b| lanes::<8>(a, b, |x, y| x | y), false),
            M::Psubb => self.packed(i, |a, b| lanes::<1>(a, b, u64::wrapping_sub), true),
            M::Psubd => self.packed(i, |a, b| lanes::<4>(a, b, u64::wrapping_sub), true),
            M::Psubq => self.packed(i, |a, b| lanes::<8>(a, b, u64::wrapping_sub), true),
            M::Pcmpeqb => self.packed(i, |a, b| lanes::<1>(a, b, |x, y| if x == y { u64::MAX } else { 0 }), true),
            M::Pcmpeqw => self.packed(i, |a, b| lanes::<2>(a, b, |x, y| if x == y { u64::MAX } else { 0 }), true),
            M::Pcmpeqd => self.packed(i, |a, b| lanes::<4>(a, b, |x, y| if x == y { u64::MAX } else { 0 }), true),
            M::Pcmpeqq => self.packed(i, |a, b| lanes::<8>(a, b, |x, y| if x == y { u64::MAX } else { 0 }), true),
            M::Pmovmskb | M::Movmskps | M::Movmskpd => {
                let x = self.getx(i, 1);
                let w = match m {
                    M::Pmovmskb => 1,
                    M::Movmskps => 4,
                    _ => 8,
                };
                let v = (0..16 / w).fold(0u64, |v, k| v | ((x.v[k * w + w - 1] >> 7) as u64) << k);
                self.set_reg(i.op_register(0), Val::t(v, mix(&x.s), 4));
            }
            M::Ptest => {
                let (a, b) = (self.getx(i, 0), self.getx(i, 1));
                if a.s.iter().any(|&s| raw(s)) {
                    self.compare_bytes((a.v, a.s), ([0; 16], [0; 16]), 16);
                }
                let zf = (0..16).all(|k| a.v[k] & b.v[k] == 0);
                let cf = (0..16).all(|k| !a.v[k] & b.v[k] == 0);
                self.f = Flags { zf, cf, taint: mix(&a.s).max(mix(&b.s)), ..Default::default() };
            }
            M::Psrldq | M::Pslldq => {
                let a = self.getx(i, 0);
                let k = (i.immediate(1) as usize).min(16);
                let (mut v, mut s) = ([0; 16], [0; 16]);
                if m == M::Psrldq {
                    v[..16 - k].copy_from_slice(&a.v[k..]);
                    s[..16 - k].copy_from_slice(&a.s[k..]);
                } else {
                    v[k..].copy_from_slice(&a.v[..16 - k]);
                    s[k..].copy_from_slice(&a.s[..16 - k]);
                }
                self.putx(i, XVal { v, s });
            }
            M::Pshufd => {
                let b = self.getx(i, 1);
                let o = i.immediate(2);
                let mut x = b;
                for k in 0..4 {
                    let q = (o >> (2 * k) & 3) as usize * 4;
                    x.v[4 * k..4 * k + 4].copy_from_slice(&b.v[q..q + 4]);
                    x.s[4 * k..4 * k + 4].copy_from_slice(&b.s[q..q + 4]);
                }
                self.putx(i, x);
            }
            // Arithmetic no QueryInterface needs: results are opaque.
            _ if i.op_count() > 0 && i.op_kind(0) == OpKind::Register && i.op_register(0).is_xmm() => {
                let x = self.getx(i, 0);
                let mut src = x.s.to_vec();
                for k in 1..i.op_count() {
                    if !matches!(i.op_kind(k), OpKind::Immediate8) {
                        src.extend(self.getx(i, k).s);
                    }
                }
                if src.iter().any(|&s| raw(s)) {
                    return Err(m);
                }
                self.putx(i, XVal { v: x.v, s: [OPQ; 16] });
                self.f.taint = OPQ;
            }
            _ => return Err(m),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A class of WMI's: its QueryInterface is another DLL's, and asks the class's own
    /// `GetInterface`, which knows one IID by its start.
    #[test]
    fn inherits() {
        let mut code: Vec<u8> = vec![
            0xff, 0x25, 0, 0, 0, 0, // jmp [CUnk::QueryInterface]
            0x90, 0x90, // GetInterface (8):
            0x81, 0x3a, 0x44, 0x33, 0x22, 0x11, // cmp dword [rdx], 0x11223344
            0x75, 0x05, // jne no
            0x48, 0x8d, 0x41, 0x10, // lea rax, [rcx+0x10]
            0xc3, // ret
            0x31, 0xc0, // no: xor eax, eax
            0xc3, // ret
        ];
        code[2..6].copy_from_slice(&(0x1020u32 - 6).to_le_bytes());
        let base = 0x1_8000_0000u64;
        let data: Vec<u8> = [base, 0, 0, base + 8, 0].iter().flat_map(|f| f.to_le_bytes()).collect();
        let mut img = Image::synthetic(base, &code, &data);
        img.iat.insert(base + 0x1020, "?QueryInterface@CUnk@@UEAAJAEBU_GUID@@PEAPEAX@Z".into());
        let pubs = Publics::default();
        let r = Emu::new(&img, &pubs).explore(base, &[(0, base + 0x1000)], 0);
        assert!(r.forwards.is_empty() && r.gaps.is_empty(), "{:?} {:?}", r.forwards, r.gaps);
        let hits: Vec<_> = r.hits.iter().map(|h| (h.mask, h.iid[0], h.outcome.clone())).collect();
        assert_eq!(hits, [(0xffff, 0, Outcome::Offset(0)), (0xf, 0x44, Outcome::Offset(16))]);
    }

    /// A QueryInterface comparing one IID as an immediate and three pieces, and another as
    /// two quadwords subtracted and or'ed into one test, the second only if a field is set.
    #[test]
    fn finds_iids() {
        let mut code: Vec<u8> = vec![
            0x49, 0x83, 0x20, 0x00, // and qword [r8], 0
            0x81, 0x3a, 0x44, 0x33, 0x22, 0x11, // cmp dword [rdx], 0x11223344
            0x75, 0x1e, // jne second
            0x8b, 0x05, 0, 0, 0, 0, // mov eax, [a+4]
            0x39, 0x42, 0x04, // cmp [rdx+4], eax
            0x75, 0x13, // jne second
            0x48, 0x8b, 0x05, 0, 0, 0, 0, // mov rax, [a+8]
            0x48, 0x3b, 0x42, 0x08, // cmp rax, [rdx+8]
            0x75, 0x06, // jne second
            0x48, 0x8d, 0x41, 0x10, // lea rax, [rcx+0x10]
            0xeb, 0x25, // jmp found
            0x48, 0x8b, 0x02, // second: mov rax, [rdx]
            0x48, 0x2b, 0x05, 0, 0, 0, 0, // sub rax, [b]
            0x75, 0x0b, // jne test
            0x48, 0x8b, 0x42, 0x08, // mov rax, [rdx+8]
            0x48, 0x2b, 0x05, 0, 0, 0, 0, // sub rax, [b+8]
            0x48, 0x85, 0xc0, // test: test rax, rax
            0x75, 0x0f, // jne no
            0x83, 0x79, 0x20, 0x00, // cmp dword [rcx+0x20], 0
            0x74, 0x09, // je no
            0x48, 0x89, 0xc8, // mov rax, rcx
            0x49, 0x89, 0x00, // found: mov [r8], rax
            0x31, 0xc0, // xor eax, eax
            0xc3, // ret
            0xb8, 0x02, 0x40, 0x00, 0x80, // no: mov eax, E_NOINTERFACE
            0xc3,
        ];
        for (at, target) in [(0x0e, 0x1004u32), (0x1a, 0x1008), (0x30, 0x1010), (0x3d, 0x1018)] {
            code[at..at + 4].copy_from_slice(&(target - at as u32 - 4).to_le_bytes());
        }
        let a: [u8; 16] = [0x44, 0x33, 0x22, 0x11, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        let b: [u8; 16] = [0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf];
        let base = 0x1_8000_0000;
        let data = [a, b].concat();
        let img = Image::synthetic(base, &code, &data);
        let pubs = Publics::default();
        let r = Emu::new(&img, &pubs).explore(base, &[], 0);
        let mut hits: Vec<_> = r.hits.iter().map(|h| (h.mask, h.iid, h.outcome.clone(), h.conditional)).collect();
        hits.sort_by_key(|h| h.1);
        assert_eq!(hits, vec![(0xffff, a, Outcome::Offset(16), false), (0xffff, b, Outcome::Offset(0), true)]);
        assert!(r.gaps.is_empty() && r.any.is_none() && r.forwards.is_empty());
        assert_eq!((r.open, r.ran), (0, r.total));
    }
}
