//! Advanced function recovery: multi-source seeds, recursive traversal, evidence-based decisions.
//!
//! The Foundation engine ([`crate::recover_metadata`]) answers from unwind tables and symbols and
//! adds call targets as unmeasured candidates. This engine keeps that answer and extends it:
//!
//! 1. **Seeds** from every source ([`FunctionSeedKind`]), each with the references that produced it.
//! 2. **Recursive traversal** from each seed that has a reason to be traced ([`traversal`]): the
//!    reachable instructions, exits, calls and address-taking.
//! 3. **Decisions by independent families** ([`evidence`]): a start is `Confirmed` by metadata, or
//!    by two independent families (a code or data reference, plus structure that checks out).
//! 4. **Ownership and conflicts** ([`ownership`], [`conflicts`]): shared blocks, alternate entries,
//!    overlapping extents are recorded, not forced into one reading.
//! 5. **Classification and thunks** ([`crate::thunks`]).
//!
//! Nothing here consults a symbol table that the analysed binary does not carry, and nothing
//! assumes that a call does not return.

pub mod boundaries;
pub mod conflicts;
pub mod evidence;
pub mod ownership;
pub mod seeds;
pub mod traversal;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rayon::prelude::*;
use rustone_binary::Binary;
use rustone_core::{Result, Va};
use serde::{Deserialize, Serialize};

use crate::model::*;
use crate::thunks::{self, ThunkClass, ThunkRecord};
use conflicts::{Conflict, ConflictKind};
use evidence::{EvidenceSet, RecoveryEvidenceKind as K, RecoveryStatus};
use ownership::{CodeOwnership, OwnedRange, OwnershipSummary};
use seeds::{FunctionSeedKind as S, RecoveryInputs, RefKind};
use traversal::{Entry, Memory, Params, Trace, flag};

#[derive(Debug, Clone)]
pub struct RecoveryConfig {
    /// Read unwind tables (the metadata table passed in decides; this only gates reporting).
    pub use_unwind: bool,
    pub use_symbols: bool,
    /// Use the vtable slots in [`RecoveryInputs`].
    pub use_vtables: bool,
    pub recover_tail_calls: bool,
    pub recover_thunks: bool,
    /// Instructions decoded in total (traversals).
    pub max_steps: usize,
    pub max_functions: usize,
    pub max_function_insns: u32,
    /// Bytes a single function may span.
    pub max_span: u64,
    pub max_rounds: u32,
    pub max_chain: usize,
    /// Trace unconfirmed targets once, to report extents of plausible candidates.
    pub trace_candidates: bool,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        RecoveryConfig {
            use_unwind: true,
            use_symbols: true,
            use_vtables: true,
            recover_tail_calls: true,
            recover_thunks: true,
            max_steps: 800_000_000,
            max_functions: 4_000_000,
            max_function_insns: 200_000,
            max_span: 1 << 20,
            max_rounds: 1024,
            max_chain: 8,
            trace_candidates: true,
            cancel: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveredFunctionKind {
    Normal,
    Leaf,
    Thunk,
    TailCallWrapper,
    ImportStub,
    ColdFragment,
    AlternateEntry,
    SharedCode,
    Unknown,
}

impl RecoveredFunctionKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Normal => "normal",
            Self::Leaf => "leaf",
            Self::Thunk => "thunk",
            Self::TailCallWrapper => "tail_call_wrapper",
            Self::ImportStub => "import_stub",
            Self::ColdFragment => "cold_fragment",
            Self::AlternateEntry => "alternate_entry",
            Self::SharedCode => "shared_code",
            Self::Unknown => "unknown",
        }
    }
}

/// Where the end of a function came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BoundaryOrigin {
    /// Unwind table or symbol size.
    Metadata,
    /// Complete traversal: every reachable path ends in a known way.
    Traversal,
    /// Traversal that met something it could not follow: the end is a lower bound.
    PartialTraversal,
    /// Only the start is known.
    StartOnly,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveredFunction {
    pub start: u64,
    /// Bytes from `start` to the end of the last reachable instruction (0 = unknown).
    pub len: u32,
    pub status: RecoveryStatus,
    pub kind: RecoveredFunctionKind,
    pub boundary: BoundaryOrigin,
    /// [`FunctionSeedKind`] bits.
    pub seeds: u16,
    pub evidence: EvidenceSet,
    /// [`traversal::flag`] bits of the traversal.
    pub trace_flags: u8,
    /// More than one disjoint range was visited.
    pub discontinuous: bool,
    /// Why this is not `Confirmed`, or what is not known.
    pub limitation: String,
}

impl RecoveredFunction {
    pub fn end(&self) -> Option<u64> {
        (self.len != 0).then(|| self.start + u64::from(self.len))
    }
    pub fn seed_names(&self) -> Vec<&'static str> {
        seeds::seed_names(self.seeds)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdvancedStats {
    pub rounds: u32,
    pub traces: u64,
    pub instructions: u64,
    pub seeds: u64,
    pub confirmed_by_metadata: u64,
    pub confirmed_by_traversal: u64,
    pub candidates: u64,
    pub ambiguous: u64,
    pub rejected: u64,
    pub interior_targets: u64,
    pub budget_exhausted: bool,
    pub cancelled: bool,
    pub refs_considered: u64,
    pub conflicts: u64,
    pub thunks: u64,
    pub retraced: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryReport {
    /// Sorted by start. `Rejected` starts are not listed (only counted).
    pub functions: Vec<RecoveredFunction>,
    pub thunks: Vec<ThunkRecord>,
    pub conflicts: Vec<Conflict>,
    pub interior: Vec<InteriorTarget>,
    pub ownership: Vec<OwnedRange>,
    pub ownership_summary: OwnershipSummary,
    pub stats: AdvancedStats,
    pub diagnostics: Vec<String>,
}

impl RecoveryReport {
    pub fn get(&self, start: u64) -> Option<&RecoveredFunction> {
        self.functions
            .binary_search_by_key(&start, |f| f.start)
            .ok()
            .map(|i| &self.functions[i])
    }
    pub fn thunk(&self, start: u64) -> Option<&ThunkRecord> {
        self.thunks
            .binary_search_by_key(&start, |t| t.address)
            .ok()
            .map(|i| &self.thunks[i])
    }

    /// The report as the table every other crate consumes: `Confirmed` and `Candidate` functions
    /// (not `Ambiguous`, not `Rejected`).
    pub fn to_table(&self) -> FunctionTable {
        let mut t = FunctionTable::default();
        for f in &self.functions {
            let class = match f.status {
                RecoveryStatus::Confirmed => FunctionClass::Confirmed,
                RecoveryStatus::Candidate => FunctionClass::Candidate,
                _ => continue,
            };
            let mut sources = 0u8;
            for (k, b) in [
                (S::Unwind, source::EH_FRAME),
                (S::Symbol, source::SYMBOL),
                (S::Export, source::SYMBOL),
                (S::EntryPoint, source::ENTRY),
                (S::DirectCall, source::DIRECT_CALL),
                (S::TailCall, source::TAIL_JUMP),
                (S::Vtable, source::VTABLE),
                (S::Relocation, source::POINTER),
                (S::FunctionPointer, source::POINTER),
                (S::InitArray, source::POINTER),
                (S::FiniArray, source::POINTER),
                (S::ThreadEntry, source::POINTER),
            ] {
                if f.seeds & k.bit() != 0 {
                    sources |= b;
                }
            }
            if f.boundary != BoundaryOrigin::Metadata && f.len != 0 {
                sources |= source::TRAVERSAL;
            }
            let len = match f.boundary {
                BoundaryOrigin::Metadata | BoundaryOrigin::Traversal => f.len,
                _ => 0,
            };
            t.functions.push(Function {
                start: f.start,
                len,
                class,
                sources,
                thunk: self.thunk(f.start).is_some_and(|x| x.class.is_adjustor()),
            });
        }
        t.thunks = self
            .thunks
            .iter()
            .map(|x| ThunkInfo {
                address: x.address,
                kind: match (x.class, x.this_adjust) {
                    (ThunkClass::DirectJump | ThunkClass::TailCallWrapper, _) => ThunkKind::Jump,
                    (ThunkClass::Virtual, _) => ThunkKind::VirtualJump,
                    (
                        ThunkClass::PltStub | ThunkClass::GotTrampoline | ThunkClass::ImportStub,
                        _,
                    ) => ThunkKind::PointerJump,
                    (_, thunks::ThisAdjust::Constant(d)) => ThunkKind::ThisAdjust { delta: d },
                    _ => ThunkKind::VirtualJump,
                },
                target: x.final_target,
            })
            .collect();
        t.interior = self.interior.clone();
        t.stats.confirmed = t
            .functions
            .iter()
            .filter(|f| f.class == FunctionClass::Confirmed)
            .count() as u64;
        t.stats.candidates = t.functions.len() as u64 - t.stats.confirmed;
        t.stats.thunks = t.thunks.len() as u64;
        t.stats.interior_targets = t.interior.len() as u64;
        t
    }
}

// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct RRef {
    /// Instruction address when known (cross-reference list); else 0.
    site: u64,
    /// Start of the traced function that made the reference; 0 = look `site` up.
    via: u64,
    kind: RefKind,
    /// The branch was taken with the stack frame released (tail-call shape).
    released: bool,
    /// The slot of a data reference is a vtable slot / init array / fini array.
    slot_class: u8,
}

const SLOT_PLAIN: u8 = 0;
const SLOT_VTABLE: u8 = 1;
const SLOT_INIT: u8 = 2;
const SLOT_FINI: u8 = 3;
/// A writable or relocation-patched data section: function-pointer tables live here.
const SLOT_DATA: u8 = 4;

#[derive(Default)]
struct Rec {
    kinds: u16,
    meta_len: u32,
    meta: bool,
    refs: Vec<RRef>,
    n_refs: u32,
    trace: Option<Box<Trace>>,
    prov: bool,
}

const MAX_KEPT_REFS: usize = 24;

impl Rec {
    fn add_ref(&mut self, r: RRef) {
        self.n_refs = self.n_refs.saturating_add(1);
        if self.refs.len() < MAX_KEPT_REFS {
            self.refs.push(r);
        } else if r.via != 0 || r.slot_class != SLOT_PLAIN {
            // keep informative references over anonymous ones
            if let Some(slot) = self
                .refs
                .iter()
                .position(|x| x.via == 0 && x.slot_class == SLOT_PLAIN)
            {
                self.refs[slot] = r;
            }
        }
    }
}

fn window_end(sections: &[(u64, u64)], a: u64, span: u64) -> Option<u64> {
    let i = sections.partition_point(|s| s.1 <= a);
    let s = sections.get(i)?;
    (s.0 <= a).then(|| s.1.min(a.saturating_add(span)))
}

struct World<'a> {
    bin: &'a Binary,
    sections: Vec<(u64, u64)>,
    recs: BTreeMap<u64, Rec>,
    /// Extents of functions believed to exist, `(lo, hi, start)`, sorted by `lo`.
    extents: Vec<(u64, u64, u64)>,
    /// Sorted starts of functions believed to exist.
    strong: Vec<u64>,
    site_refs: Vec<(u32, u32, u8)>, // (site, target, kind)
}

impl World<'_> {
    fn is_exec(&self, a: u64) -> bool {
        let i = self.sections.partition_point(|s| s.1 <= a);
        self.sections.get(i).is_some_and(|s| s.0 <= a)
    }
    fn rebuild_extents(&mut self) {
        let mut ex = Vec::new();
        let mut strong = Vec::new();
        for (&a, r) in &self.recs {
            if !(r.meta || r.prov) {
                continue;
            }
            strong.push(a);
            let hi = match (&r.trace, r.meta_len) {
                (Some(t), _) if !t.is_empty() => t.end().max(a + u64::from(r.meta_len)),
                (_, l) if l > 0 => a + u64::from(l),
                _ => a + 1,
            };
            ex.push((a, hi, a));
        }
        self.extents = ex;
        self.strong = strong;
    }
    /// The recovered function whose extent contains `addr`.
    fn containing(&self, addr: u64) -> Option<u64> {
        let i = self.extents.partition_point(|e| e.0 <= addr);
        for e in self.extents[..i].iter().rev().take(6) {
            if addr < e.1 {
                if let Some(r) = self.recs.get(&e.2)
                    && let Some(t) = &r.trace
                    && !t.is_empty()
                    && !t.covers(addr)
                    && !(r.meta_len > 0 && addr < e.0 + u64::from(r.meta_len))
                {
                    continue;
                }
                return Some(e.2);
            }
        }
        None
    }
}

fn confirmed_referrer(w: &World<'_>, r: &RRef) -> Option<u64> {
    let f = if r.via != 0 {
        r.via
    } else {
        w.containing(r.site)?
    };
    w.recs.get(&f).filter(|x| x.meta || x.prov).map(|_| f)
}

fn struct_ok(t: &Trace) -> bool {
    t.entry == Entry::Code
        && t.complete()
        && t.rets_unbalanced == 0
        && t.flags & flag::FALLS_INTO_FUNCTION == 0
}

/// Whether the record's references enable tracing it from a believed function or from data.
fn enabled(w: &World<'_>, r: &Rec) -> bool {
    if r.meta || r.kinds & (S::EntryPoint.bit() | S::ThreadEntry.bit()) != 0 {
        return true;
    }
    let mut jumpers = BTreeSet::new();
    for x in &r.refs {
        match x.kind {
            RefKind::Pointer => return true,
            RefKind::LiteralPointer => {
                if x.slot_class != SLOT_PLAIN {
                    return true;
                }
            }
            RefKind::Call | RefKind::AddressOf => {
                if confirmed_referrer(w, x).is_some() {
                    return true;
                }
            }
            RefKind::Jump | RefKind::CondJump => {
                if let Some(f) = confirmed_referrer(w, x) {
                    jumpers.insert(f);
                }
            }
        }
    }
    jumpers.len() >= 2
}

pub fn recover_advanced(
    bin: &Binary,
    base: &FunctionTable,
    inputs: &RecoveryInputs,
    cfg: &RecoveryConfig,
) -> Result<RecoveryReport> {
    let cancelled = || {
        cfg.cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
    };
    let mut stats = AdvancedStats::default();
    let mut diag: Vec<String> = Vec::new();
    let sections: Vec<(u64, u64)> = bin
        .executable_sections()
        .iter()
        .map(|s| (s.addr, s.addr + s.size))
        .collect();
    let mut w = World {
        bin,
        sections,
        recs: BTreeMap::new(),
        extents: vec![],
        strong: vec![],
        site_refs: vec![],
    };

    // ---- seeds from metadata and the entry point
    let mut metas: Vec<(u64, u64)> = Vec::new();
    for f in base
        .functions
        .iter()
        .filter(|f| f.class == FunctionClass::Confirmed)
    {
        let r = w.recs.entry(f.start).or_default();
        r.meta = f.sources & (source::EH_FRAME | source::SYMBOL) != 0;
        r.meta_len = f.len;
        if f.sources & source::EH_FRAME != 0 {
            r.kinds |= S::Unwind.bit();
        }
        if f.sources & source::SYMBOL != 0 {
            r.kinds |= S::Symbol.bit();
        }
        if f.sources & source::ENTRY != 0 {
            r.kinds |= S::EntryPoint.bit();
        }
        r.prov = true;
        if f.len > 0 && r.meta {
            metas.push((f.start, f.start + u64::from(f.len)));
        }
    }
    metas.sort_unstable();
    let in_meta_interior = |a: u64| -> bool {
        let i = metas.partition_point(|m| m.0 <= a);
        i > 0 && metas[i - 1].0 != a && a < metas[i - 1].1
    };

    // ---- seeds from references
    let vslots: Vec<u64> = if cfg.use_vtables {
        let mut v = inputs.vtable_slots.clone();
        v.sort_unstable();
        v
    } else {
        vec![]
    };
    let sec_of = |a: u64| -> u8 {
        match bin.section_at(a).map(|s| s.name.as_str()) {
            Some(".init_array") => SLOT_INIT,
            Some(".fini_array") => SLOT_FINI,
            Some(".data" | ".data.rel.ro" | ".data.rel.ro.local" | ".tm_clone_table") => SLOT_DATA,
            _ => SLOT_PLAIN,
        }
    };
    let mut interior_counts: BTreeMap<u64, u32> = BTreeMap::new();
    let mut sorted_refs = inputs.refs.clone();
    sorted_refs.par_sort_unstable_by_key(|r| (r.target, r.from));
    w.site_refs = sorted_refs
        .iter()
        .filter(|r| {
            matches!(
                r.kind,
                RefKind::Call | RefKind::Jump | RefKind::CondJump | RefKind::AddressOf
            )
        })
        .map(|r| (r.from, r.target, r.kind as u8))
        .collect();
    w.site_refs.par_sort_unstable();
    for r in &sorted_refs {
        let t = u64::from(r.target);
        if !w.is_exec(t) {
            continue;
        }
        stats.refs_considered += 1;
        if in_meta_interior(t) {
            *interior_counts.entry(t).or_insert(0) += 1;
            continue;
        }
        if !w.recs.contains_key(&t) && w.recs.len() >= cfg.max_functions {
            stats.budget_exhausted = true;
            continue;
        }
        let site = u64::from(r.from);
        if matches!(r.kind, RefKind::Jump | RefKind::CondJump)
            && bin
                .section_at(site)
                .is_some_and(|x| x.name.starts_with(".plt"))
        {
            continue; // PLT stubs jump to each other and to the resolver: not tail calls
        }
        let slot_class = match r.kind {
            RefKind::Pointer | RefKind::LiteralPointer => {
                if vslots.binary_search(&site).is_ok() {
                    SLOT_VTABLE
                } else {
                    sec_of(site)
                }
            }
            _ => SLOT_PLAIN,
        };
        let rec = w.recs.entry(t).or_default();
        rec.kinds |= match r.kind {
            RefKind::Call => S::DirectCall.bit(),
            RefKind::Jump | RefKind::CondJump => S::TailCall.bit(),
            RefKind::AddressOf => S::FunctionPointer.bit(),
            RefKind::Pointer | RefKind::LiteralPointer => match slot_class {
                SLOT_VTABLE => S::Vtable.bit(),
                SLOT_INIT => S::InitArray.bit(),
                SLOT_FINI => S::FiniArray.bit(),
                _ if r.kind == RefKind::LiteralPointer && slot_class != SLOT_DATA => 0,
                _ => S::Relocation.bit(),
            },
        };
        rec.add_ref(RRef {
            site,
            via: 0,
            kind: r.kind,
            released: false,
            slot_class,
        });
    }
    for &t in &inputs.thread_entries {
        if w.is_exec(t) && !in_meta_interior(t) {
            w.recs.entry(t).or_default().kinds |= S::ThreadEntry.bit();
        }
    }
    stats.seeds = w.recs.len() as u64;
    w.rebuild_extents();

    // ---- rounds of traversal
    let secs: Vec<(u64, u64)> = w.sections.clone();
    let mut touched: BTreeSet<u64> = w.recs.keys().copied().collect();
    let mut traced: BTreeSet<u64> = BTreeSet::new();
    let mut steps = 0usize;
    let mut round = 0u32;
    while !touched.is_empty() && round < cfg.max_rounds {
        if cancelled() {
            stats.cancelled = true;
            break;
        }
        // which touched records get traced now
        let pending: Vec<u64> = touched
            .iter()
            .copied()
            .filter(|a| {
                let r = &w.recs[a];
                !traced.contains(a) && !(r.meta && r.meta_len > 0) && enabled(&w, r)
            })
            .collect();
        touched.clear();
        if pending.is_empty() {
            break;
        }
        if steps >= cfg.max_steps {
            stats.budget_exhausted = true;
            break;
        }
        round += 1;
        let strong = w.strong.clone();
        let results: Vec<Trace> = pending
            .par_iter()
            .map(|&a| {
                let hi = window_end(&secs, a, cfg.max_span).unwrap_or(a);
                let code = bin.slice_va(Va(a), hi - a).unwrap_or(&[]);
                let mem = Memory {
                    code,
                    window_start: a,
                    bin,
                    sections: &secs,
                };
                traversal::trace(
                    &mem,
                    a,
                    Params {
                        strong: &strong,
                        forbid: &[],
                        max_insns: cfg.max_function_insns,
                    },
                )
            })
            .collect();
        let mut newly: Vec<u64> = Vec::new();
        let mut merged: Vec<u64> = Vec::new();
        for t in results {
            steps += t.insns as usize;
            stats.traces += 1;
            let a = t.start;
            traced.insert(a);
            merged.push(a);
            // edges into children
            let mut children: Vec<(u64, RRef, u16)> = Vec::new();
            for &c in &t.calls {
                children.push((
                    c,
                    RRef {
                        site: 0,
                        via: a,
                        kind: RefKind::Call,
                        released: false,
                        slot_class: SLOT_PLAIN,
                    },
                    S::DirectCall.bit(),
                ));
            }
            for &c in &t.address_taken {
                children.push((
                    c,
                    RRef {
                        site: 0,
                        via: a,
                        kind: RefKind::AddressOf,
                        released: false,
                        slot_class: SLOT_PLAIN,
                    },
                    S::FunctionPointer.bit(),
                ));
            }
            if cfg.recover_tail_calls {
                for e in &t.exits {
                    children.push((
                        e.target,
                        RRef {
                            site: e.from,
                            via: a,
                            kind: if e.conditional {
                                RefKind::CondJump
                            } else {
                                RefKind::Jump
                            },
                            released: e.sp == 0,
                            slot_class: SLOT_PLAIN,
                        },
                        S::TailCall.bit(),
                    ));
                }
            }
            let ok = struct_ok(&t);
            let rec = w.recs.get_mut(&a).expect("traced record exists");
            rec.trace = Some(Box::new(t));
            let _ = ok;
            let ids: Vec<u64> = children.iter().map(|c| c.0).collect();
            for (c, r, k) in children {
                if !w.is_exec(c) || in_meta_interior(c) {
                    continue;
                }
                if !w.recs.contains_key(&c) && w.recs.len() >= cfg.max_functions {
                    stats.budget_exhausted = true;
                    continue;
                }
                let child = w.recs.entry(c).or_default();
                child.kinds |= k;
                child.add_ref(r);
            }
            touched.extend(ids);
            // provisional confirmation: structure checks out and a reference or metadata enables it
            let r = &w.recs[&a];
            let t = r.trace.as_ref().expect("just stored");
            if !r.prov && struct_ok(t) && enabled(&w, r) {
                newly.push(a);
            }
        }
        for a in &newly {
            w.recs.get_mut(a).expect("exists").prov = true;
        }
        // every traced function that is believed (new or not) has a known extent now
        let expand: Vec<u64> = merged.iter().copied().filter(|a| w.recs[a].prov).collect();
        if !expand.is_empty() {
            w.rebuild_extents();
        }
        // children of believed functions: references found by the cross-reference pass
        for a in &expand {
            let Some(t) = w.recs[a].trace.as_ref() else {
                continue;
            };
            for &(lo, hi) in &t.ranges {
                let i = w.site_refs.partition_point(|x| u64::from(x.0) < lo);
                for x in &w.site_refs[i..] {
                    if u64::from(x.0) >= hi {
                        break;
                    }
                    touched.insert(u64::from(x.1));
                }
            }
            // a record whose extent now contains another believed start must be traced again
        }
        // dirty containers: a newly believed start inside a traced extent that is not its own start
        for a in &newly {
            if let Some(c) = w.containing(*a)
                && c != *a
                && let Some(cr) = w.recs.get(&c)
                && !(cr.meta && cr.meta_len > 0)
                && cr.trace.as_ref().is_some_and(|t| t.covers(*a))
                && traced.remove(&c)
            {
                stats.retraced += 1;
                touched.insert(c);
            }
        }
        // children created above are enabled only once the referrer is believed
        for a in &expand {
            if let Some(t) = w.recs[a].trace.as_ref() {
                touched.extend(t.calls.iter().copied());
                touched.extend(t.address_taken.iter().copied());
                touched.extend(t.exits.iter().map(|e| e.target));
            }
        }
        touched.retain(|a| w.recs.contains_key(a));
    }
    stats.rounds = round;
    stats.instructions = steps as u64;

    // ---- traverse remaining plausible candidates once
    if cfg.trace_candidates && !stats.cancelled && !stats.budget_exhausted {
        let pending: Vec<u64> = w
            .recs
            .iter()
            .filter(|(a, r)| {
                !traced.contains(a)
                    && !(r.meta && r.meta_len > 0)
                    && r.refs
                        .iter()
                        .any(|x| matches!(x.kind, RefKind::Call | RefKind::AddressOf))
            })
            .map(|(a, _)| *a)
            .collect();
        let strong = w.strong.clone();
        let results: Vec<Trace> = pending
            .par_iter()
            .map(|&a| {
                let hi = window_end(&secs, a, cfg.max_span).unwrap_or(a);
                let code = bin.slice_va(Va(a), hi - a).unwrap_or(&[]);
                let mem = Memory {
                    code,
                    window_start: a,
                    bin,
                    sections: &secs,
                };
                traversal::trace(
                    &mem,
                    a,
                    Params {
                        strong: &strong,
                        forbid: &[],
                        max_insns: cfg.max_function_insns,
                    },
                )
            })
            .collect();
        for t in results {
            stats.traces += 1;
            stats.instructions += u64::from(t.insns);
            let a = t.start;
            traced.insert(a);
            w.recs.get_mut(&a).expect("exists").trace = Some(Box::new(t));
        }
    }

    finalize(
        &mut w,
        base,
        cfg,
        stats,
        std::mem::take(&mut diag),
        interior_counts,
    )
}

fn finalize(
    w: &mut World<'_>,
    base: &FunctionTable,
    cfg: &RecoveryConfig,
    mut stats: AdvancedStats,
    mut diag: Vec<String>,
    interior_counts: BTreeMap<u64, u32>,
) -> Result<RecoveryReport> {
    let bin = w.bin;
    w.rebuild_extents();
    // ends of every believed extent, for the "preceded by a boundary" evidence
    let mut ends: Vec<u64> = w.extents.iter().map(|e| e.1).filter(|e| *e > 0).collect();
    ends.sort_unstable();
    let prev_end = |start: u64| -> Option<u64> {
        let i = ends.partition_point(|&e| e <= start);
        i.checked_sub(1).map(|j| ends[j])
    };
    let vt_slot_targets: BTreeSet<u64> = w
        .recs
        .iter()
        .filter(|(_, r)| r.kinds & S::Vtable.bit() != 0)
        .map(|(a, _)| *a)
        .collect();

    // decide, in address order (deterministic)
    struct Decided {
        rec_addr: u64,
        status: RecoveryStatus,
        ev: EvidenceSet,
        limitation: String,
    }
    let mut decided: Vec<Decided> = Vec::with_capacity(w.recs.len());
    let addrs: Vec<u64> = w.recs.keys().copied().collect();
    for a in addrs {
        let r = &w.recs[&a];
        let mut ev = EvidenceSet::default();
        if r.meta {
            ev.add(K::MetadataBoundary);
        }
        if r.kinds & S::EntryPoint.bit() != 0 {
            ev.add(K::EntryPoint);
        }
        if r.kinds & S::ThreadEntry.bit() != 0 {
            ev.add(K::ThreadEntryPoint);
        }
        let mut callers = BTreeSet::new();
        let mut jumpers = BTreeSet::new();
        let mut jump_released = false;
        for x in &r.refs {
            match x.kind {
                RefKind::Call => {
                    if let Some(f) = confirmed_referrer(w, x)
                        && f != a
                    {
                        callers.insert(f);
                    }
                }
                RefKind::AddressOf => {
                    if let Some(f) = confirmed_referrer(w, x)
                        && f != a
                    {
                        ev.add(K::AddressTaken);
                        ev.add(K::ReachableEntry);
                    }
                }
                RefKind::Jump | RefKind::CondJump => {
                    if let Some(f) = confirmed_referrer(w, x)
                        && f != a
                    {
                        jumpers.insert(f);
                        jump_released |= x.released;
                    }
                }
                RefKind::Pointer | RefKind::LiteralPointer => match x.slot_class {
                    SLOT_VTABLE => ev.add(K::VtableEntry),
                    SLOT_INIT | SLOT_FINI => ev.add(K::InitFiniEntry),
                    // a bare value in read-only data may be a switch-table entry: no family
                    SLOT_PLAIN if x.kind == RefKind::LiteralPointer => {}
                    _ => ev.add(K::RelocatedFunctionPointer),
                },
            }
        }
        if !callers.is_empty() {
            ev.add(K::DirectCallTarget);
            ev.add(K::ReachableEntry);
        }
        if jumpers.len() >= 2 || (jumpers.len() == 1 && jump_released) {
            ev.add(K::TailTransfer);
            ev.add(K::ReachableEntry);
        }
        let mut limitation = String::new();
        let mut structure_known = false;
        if let Some(t) = &r.trace
            && t.entry == Entry::Code
        {
            if t.complete() {
                ev.add(K::ValidControlFlow);
                ev.add(K::FunctionExit);
            }
            if t.rets_unbalanced == 0 && t.exited() {
                ev.add(K::ConsistentStackState);
            }
            if t.flags & flag::FALLS_INTO_FUNCTION != 0 {
                ev.add(K::SharedBlock);
            }
            structure_known = true;
            if boundaries::begins_at_boundary(bin, a, prev_end(a).filter(|e| *e <= a)) {
                ev.add(K::AlignedAfterPadding);
            }
        }
        let has_ref = ev.has_family(evidence::RecoveryFamily::CodeReference)
            || ev.has_family(evidence::RecoveryFamily::DataReference);
        let status = if r.meta {
            RecoveryStatus::Confirmed
        } else if let Some(t) = &r.trace
            && t.entry != Entry::Code
        {
            limitation = match t.entry {
                Entry::Padding => "starts with alignment filler".into(),
                _ => "does not start with a valid instruction".into(),
            };
            RecoveryStatus::Rejected
        } else if ev.family_count() >= 2 && ev.has_family(evidence::RecoveryFamily::Structure) {
            RecoveryStatus::Confirmed
        } else if ev.family_count() >= 2 && structure_known && !ev.has(K::SharedBlock) {
            // two reference families (code and data) and the traversal did not contradict
            RecoveryStatus::Confirmed
        } else if has_ref
            || r.refs
                .iter()
                .any(|x| matches!(x.kind, RefKind::Call | RefKind::AddressOf))
        {
            limitation = if !structure_known {
                "referenced, but never traversed".into()
            } else if !ev.has_family(evidence::RecoveryFamily::Structure) {
                let t = r.trace.as_ref().expect("structure known");
                format!(
                    "traversal incomplete or boundary unproven (flags {:#x}, aligned: {})",
                    t.flags,
                    ev.has(K::AlignedAfterPadding)
                )
            } else {
                "only one independent family of evidence".into()
            };
            RecoveryStatus::Candidate
        } else {
            RecoveryStatus::Rejected
        };
        decided.push(Decided {
            rec_addr: a,
            status,
            ev,
            limitation,
        });
    }

    // ---- interiors and overlaps: a start inside another believed extent is not a new function
    let believed: Vec<(u64, u64, u64)> = decided
        .iter()
        .filter(|d| d.status == RecoveryStatus::Confirmed)
        .filter_map(|d| {
            let r = &w.recs[&d.rec_addr];
            let hi = match (&r.trace, r.meta_len) {
                (Some(t), _) if !t.is_empty() => t.end().max(d.rec_addr + u64::from(r.meta_len)),
                (_, l) if l > 0 => d.rec_addr + u64::from(l),
                _ => return None,
            };
            Some((d.rec_addr, hi, d.rec_addr))
        })
        .collect();
    let cand_extents: Vec<(u64, u64)> = {
        let mut v: Vec<(u64, u64)> = decided
            .iter()
            .filter(|d| d.status == RecoveryStatus::Candidate)
            .filter_map(|d| {
                let t = w.recs[&d.rec_addr].trace.as_ref()?;
                (t.complete() && !t.is_empty()).then(|| (d.rec_addr, t.end()))
            })
            .collect();
        v.sort_unstable();
        v
    };
    let mut conflicts: Vec<Conflict> = Vec::new();
    let mut interior: Vec<InteriorTarget> = Vec::new();
    let mut by_end: Vec<(u64, u64)> = believed.iter().map(|b| (b.0, b.1)).collect();
    by_end.sort_unstable();
    let mut max_end_before: Vec<u64> = Vec::with_capacity(by_end.len());
    let mut m = 0u64;
    for b in &by_end {
        m = m.max(b.1);
        max_end_before.push(m);
    }
    for d in decided.iter_mut() {
        if d.status == RecoveryStatus::Confirmed && w.recs[&d.rec_addr].meta {
            continue;
        }
        let a = d.rec_addr;
        // a start whose only support is a bare data word, inside a complete candidate: that word
        // is a label of the candidate (a switch-table entry), not a function
        if d.status == RecoveryStatus::Candidate {
            let strong = w.recs[&a].refs.iter().any(|x| match x.kind {
                RefKind::Call | RefKind::AddressOf => true,
                RefKind::Pointer => true,
                RefKind::LiteralPointer => x.slot_class != SLOT_PLAIN,
                _ => false,
            });
            let i = cand_extents.partition_point(|c| c.0 < a);
            if !strong && cand_extents[..i].iter().rev().take(32).any(|c| c.1 > a) {
                d.status = RecoveryStatus::Rejected;
                continue;
            }
        }
        // a believed extent other than its own that strictly contains the start
        let i = by_end.partition_point(|b| b.0 < a);
        if i == 0 || max_end_before[i - 1] <= a {
            continue;
        }
        let Some(&(s, e)) = by_end[..i].iter().rev().take(64).find(|b| b.1 > a) else {
            continue;
        };
        let covered = w
            .recs
            .get(&s)
            .and_then(|r| r.trace.as_ref())
            .is_none_or(|t| t.covers(a) || t.is_empty());
        if !covered {
            continue;
        }
        let strong_refs = w.recs[&a]
            .refs
            .iter()
            .filter(|x| {
                matches!(
                    x.kind,
                    RefKind::Call | RefKind::Pointer | RefKind::LiteralPointer
                )
            })
            .count();
        interior.push(InteriorTarget {
            address: a,
            function_start: s,
            count: w.recs[&a].n_refs,
        });
        if d.status != RecoveryStatus::Rejected && strong_refs > 0 {
            d.status = RecoveryStatus::Ambiguous;
            d.limitation = format!(
                "lies inside the extent of {s:#x}..{e:#x}: an alternate entry or a separate function sharing code"
            );
            conflicts.push(Conflict {
                kind: ConflictKind::InteriorReference,
                a,
                b: s,
                detail: format!(
                    "{a:#x} has direct or data references but is inside {s:#x}..{e:#x}"
                ),
            });
        } else if d.status != RecoveryStatus::Rejected {
            d.status = RecoveryStatus::Rejected;
        }
    }
    for (addr, n) in &interior_counts {
        if let Some(c) = base.containing(*addr).filter(|c| c.exact) {
            interior.push(InteriorTarget {
                address: *addr,
                function_start: c.function.start,
                count: *n,
            });
        }
    }
    interior.sort_by_key(|i| i.address);
    interior.dedup_by_key(|i| i.address);

    // ---- build functions
    let confirmed_starts: Vec<u64> = decided
        .iter()
        .filter(|d| {
            matches!(
                d.status,
                RecoveryStatus::Confirmed | RecoveryStatus::Candidate
            )
        })
        .map(|d| d.rec_addr)
        .collect();
    let mut functions: Vec<RecoveredFunction> = Vec::new();
    for d in &decided {
        if d.status == RecoveryStatus::Rejected {
            stats.rejected += 1;
            continue;
        }
        let r = &w.recs[&d.rec_addr];
        let sec_end = w
            .sections
            .iter()
            .find(|s| s.0 <= d.rec_addr && d.rec_addr < s.1)
            .map_or(d.rec_addr, |s| s.1);
        let next_start = {
            let i = confirmed_starts.partition_point(|&x| x <= d.rec_addr);
            confirmed_starts.get(i).copied()
        };
        let (len, boundary, trace_flags, discontinuous) = if r.meta_len > 0 {
            (
                r.meta_len,
                BoundaryOrigin::Metadata,
                r.trace.as_ref().map_or(0, |t| t.flags),
                false,
            )
        } else if let Some(t) = &r.trace
            && !t.is_empty()
        {
            let closed =
                t.complete() && boundaries::end_is_closed(bin, t.end(), next_start, sec_end);
            (
                t.len().min(u64::from(u32::MAX)) as u32,
                if closed {
                    BoundaryOrigin::Traversal
                } else {
                    BoundaryOrigin::PartialTraversal
                },
                t.flags,
                t.ranges.len() > 1,
            )
        } else {
            (0, BoundaryOrigin::StartOnly, 0, false)
        };
        // fall-through into another believed function is a recorded disagreement
        if let Some(t) = &r.trace
            && let Some(into) = t.fall_into
            && !r.meta
        {
            conflicts.push(Conflict {
                kind: ConflictKind::FallThroughIntoFunction,
                a: d.rec_addr,
                b: into,
                detail: format!(
                    "execution of {:#x} runs into the entry of {into:#x}",
                    d.rec_addr
                ),
            });
        }
        if let Some(t) = &r.trace
            && r.meta_len > 0
            && !t.is_empty()
            && t.complete()
            && (t.end() > d.rec_addr + u64::from(r.meta_len)
                || d.rec_addr + u64::from(r.meta_len) > t.end() + 15)
        {
            conflicts.push(Conflict {
                kind: ConflictKind::MetadataMismatch,
                a: d.rec_addr,
                b: t.end(),
                detail: format!(
                    "metadata says {:#x}..{:#x}, traversal ends at {:#x}",
                    d.rec_addr,
                    d.rec_addr + u64::from(r.meta_len),
                    t.end()
                ),
            });
        }
        let mut ev = d.ev;
        if d.status == RecoveryStatus::Ambiguous {
            ev.add(K::ConflictingBoundary);
        }
        functions.push(RecoveredFunction {
            start: d.rec_addr,
            len,
            status: d.status,
            kind: if d.status == RecoveryStatus::Ambiguous {
                RecoveredFunctionKind::AlternateEntry
            } else {
                RecoveredFunctionKind::Normal
            },
            boundary,
            seeds: r.kinds,
            evidence: ev,
            trace_flags,
            discontinuous,
            limitation: if d.limitation.is_empty() && d.status == RecoveryStatus::Confirmed {
                if boundary == BoundaryOrigin::Metadata {
                    "start and length come from metadata; they say where, not what".into()
                } else {
                    "start and boundary established by traversal and independent evidence, not by metadata".into()
                }
            } else {
                d.limitation.clone()
            },
        });
        match d.status {
            RecoveryStatus::Confirmed if r.meta => stats.confirmed_by_metadata += 1,
            RecoveryStatus::Confirmed => stats.confirmed_by_traversal += 1,
            RecoveryStatus::Candidate => stats.candidates += 1,
            RecoveryStatus::Ambiguous => stats.ambiguous += 1,
            RecoveryStatus::Rejected => {}
        }
    }
    functions.sort_by_key(|f| f.start);

    // ---- thunks and classification
    let mut thunk_map: BTreeMap<u64, ThunkRecord> = BTreeMap::new();
    if cfg.recover_thunks {
        let candidates: Vec<(u64, Option<u32>)> = functions
            .iter()
            .filter(|f| f.status != RecoveryStatus::Ambiguous)
            .filter(|f| f.len == 0 || f.len <= 64)
            .map(|f| (f.start, (f.len != 0).then_some(f.len)))
            .collect();
        let found: Vec<ThunkRecord> = candidates
            .par_iter()
            .filter_map(|&(a, len)| {
                let plt = bin
                    .section_at(a)
                    .is_some_and(|s| s.name.starts_with(".plt"));
                thunks::analyze(bin, a, len, plt, vt_slot_targets.contains(&a))
            })
            .collect();
        for t in found {
            thunk_map.insert(t.address, t);
        }
        let exec = |a: u64| w.is_exec(a);
        thunks::resolve_chains(&mut thunk_map, &exec, cfg.max_chain);
    }
    for f in functions.iter_mut() {
        let r = &w.recs[&f.start];
        if let Some(t) = thunk_map.get(&f.start) {
            f.evidence.add(K::ThunkPattern);
            f.kind = match t.class {
                ThunkClass::DirectJump
                | ThunkClass::ArgumentAdjusting
                | ThunkClass::ThisAdjusting
                | ThunkClass::Virtual
                | ThunkClass::CovariantReturn => RecoveredFunctionKind::Thunk,
                ThunkClass::TailCallWrapper => RecoveredFunctionKind::TailCallWrapper,
                ThunkClass::PltStub | ThunkClass::GotTrampoline | ThunkClass::ImportStub => {
                    RecoveredFunctionKind::ImportStub
                }
            };
        } else if f.kind != RecoveredFunctionKind::AlternateEntry
            && let Some(t) = &r.trace
        {
            f.kind = if f.trace_flags & (flag::INVALID | flag::UNRESOLVED_INDIRECT | flag::BUDGET)
                != 0
            {
                RecoveredFunctionKind::Unknown
            } else if t.flags & flag::FALLS_INTO_FUNCTION != 0 {
                RecoveredFunctionKind::SharedCode
            } else if t.calls.is_empty() && t.rets > 0 {
                RecoveredFunctionKind::Leaf
            } else if t.rets == 0
                && t.insns <= 12
                && !t.exits.is_empty()
                && t.exits.iter().all(|e| !e.conditional)
            {
                RecoveredFunctionKind::TailCallWrapper
            } else {
                RecoveredFunctionKind::Normal
            };
        }
    }
    stats.thunks = thunk_map.len() as u64;

    // ---- ownership
    let claims: Vec<(u64, u64, u32)> = functions
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            f.status == RecoveryStatus::Confirmed || f.status == RecoveryStatus::Candidate
        })
        .flat_map(|(i, f)| {
            let r = &w.recs[&f.start];
            let mut v: Vec<(u64, u64, u32)> = Vec::new();
            if r.meta_len > 0 {
                v.push((f.start, f.start + u64::from(r.meta_len), i as u32));
            } else if let Some(t) = &r.trace {
                v.extend(t.ranges.iter().map(|x| (x.0, x.1, i as u32)));
            }
            v
        })
        .collect();
    let tables: Vec<(u64, u64)> = w
        .recs
        .values()
        .filter_map(|r| r.trace.as_ref())
        .flat_map(|t| t.tables.iter().copied())
        .filter(|t| w.is_exec(t.0))
        .collect();
    let pad = |a: u64, b: u64| {
        boundaries::is_padding(bin, a, b) || {
            // zero-filled gaps
            bin.code_bytes(Va(a), b - a)
                .is_ok_and(|x| x.iter().all(|&c| c == 0 || c == 0xCC || c == 0x90))
        }
    };
    let (ownership, summary) = ownership::build(&claims, &tables, &w.sections, &pad);
    for o in &ownership {
        if let CodeOwnership::Shared(ids) = &o.owner
            && ids.len() >= 2
            && conflicts.len() < 10_000
        {
            let (a, b) = (
                functions[ids[0] as usize].start,
                functions[ids[1] as usize].start,
            );
            conflicts.push(Conflict {
                kind: ConflictKind::OverlappingExtents,
                a,
                b,
                detail: format!(
                    "{:#x}..{:#x} is claimed by {a:#x} and {b:#x}",
                    o.start, o.end
                ),
            });
            for f in [ids[0], ids[1]] {
                let f = &mut functions[f as usize];
                f.evidence.add(K::SharedBlock);
                if f.kind == RecoveredFunctionKind::Normal || f.kind == RecoveredFunctionKind::Leaf
                {
                    f.kind = RecoveredFunctionKind::SharedCode;
                }
            }
        }
    }
    conflicts.sort_by_key(|x| (x.a, x.b, x.kind as u8));
    conflicts.dedup();
    stats.conflicts = conflicts.len() as u64;
    stats.interior_targets = interior.len() as u64;
    if stats.budget_exhausted {
        diag.push("a budget was exhausted: the result is partial, not complete".into());
    }
    if stats.cancelled {
        diag.push("cancelled: the result is partial".into());
    }
    Ok(RecoveryReport {
        functions,
        thunks: thunk_map.into_values().collect(),
        conflicts,
        interior,
        ownership,
        ownership_summary: summary,
        stats,
        diagnostics: diag,
    })
}
