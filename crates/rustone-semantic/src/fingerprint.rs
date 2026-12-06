//! Function fingerprints: six families, each a versioned, domain-separated digest plus the
//! human-readable features it was computed from.
//!
//! **An equal digest is evidence, not proof.** The digests are over a model (the lifted IR, the
//! CFG this crate builds, the data-flow facts); two functions can agree on everything modelled and
//! still differ in what is not (unmodelled instructions are hashed by mnemonic and operands, but
//! their semantics are unknown). [`AnalysisCompleteness`] says how much of a function the model
//! covered; a fingerprint with a weak completeness must be read accordingly.
//!
//! Nothing in a fingerprint depends on absolute addresses: functions, data and strings are
//! identified by content or by first-use ordinal, imports by name.

use std::collections::{BTreeMap, BTreeSet};

use rustone_cfg::{Analysis, Cfg, EdgeKind};
use rustone_ir::Op;
use serde::{Deserialize, Serialize};

use crate::dataflow::{AccessKind, DataflowResult};
use crate::hash::{DomainHasher, FingerprintHash, hash64};
use crate::normalize::{NAddr, NKind, NVal, Normalized};

/// Bumped whenever any family's definition changes. Fingerprints of different schemas are never
/// compared.
pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    /// Every instruction was lifted or has an exactly known register effect, the CFG has no
    /// unresolved control flow and the data-flow converged. "Within the model": it says nothing
    /// about the full semantics of the CPU.
    CompleteWithinModel,
    /// Something is unmodelled or unresolved (see the other fields).
    Partial,
    /// A budget was reached; fingerprint families that need the missing result are absent.
    BudgetExceeded,
    /// Nothing could be analysed (not code, no entry).
    Unsupported,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisCompleteness {
    pub level: Completeness,
    pub instructions: u32,
    /// Lifted to operations with complete semantics.
    pub fully_modelled: u32,
    /// Register effects are exact but the operation itself is not modelled (`cqo`, `xchg`…).
    pub partially_modelled: u32,
    /// Unmodelled: effects are a conservative over-approximation.
    pub unknown: u32,
    pub unresolved_indirect_jumps: u32,
    pub unknown_memory_effects: u32,
    /// Every call is an unknown callee as far as clobbers go; this is how many there are.
    pub calls: u32,
    pub dataflow_converged: bool,
    pub cfg_complete: bool,
    pub cfg_reasons: Vec<String>,
    pub limitations: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CfgFingerprint {
    pub hash: FingerprintHash,
    pub blocks: u32,
    pub edges: u32,
    pub reachable_blocks: u32,
    /// Counts per [`EdgeKind`] in declaration order.
    pub edge_kinds: [u32; 8],
    pub loops: u32,
    pub max_loop_depth: u32,
    pub sccs: u32,
    pub cyclomatic_complexity: i64,
    pub irreducible_edges: u32,
    pub tail_calls: u32,
    pub jump_tables: u32,
    pub complete: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallFingerprint {
    /// Calls in canonical order (kind and callee class each).
    pub hash: FingerprintHash,
    /// The same calls as an unordered multiset.
    pub multiset_hash: FingerprintHash,
    pub direct: u32,
    pub indirect_register: u32,
    pub indirect_memory: u32,
    pub tail_calls: u32,
    pub thunk_calls: u32,
    /// Distinct local callees (by first-use ordinal, not address).
    pub distinct_callees: u32,
    /// Hashes of imported function names called.
    pub imports: Vec<u64>,
    /// Displacements of `call [r+disp]` after a load: a *pattern* of virtual dispatch.
    pub virtual_slots: Vec<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFingerprint {
    pub hash: FingerprintHash,
    /// Hashes of the contents of referenced strings.
    pub strings: Vec<u64>,
    /// Immediate constants other than 0, 1 and -1, sorted and unique.
    pub constants: Vec<i64>,
    /// `(argument, offset, width, access)` of every access through an argument pointer.
    pub fields: Vec<(u16, i64, u16, AccessKind)>,
    pub global_refs: u32,
    pub imported_refs: u32,
    pub stack_slots: u32,
    pub memory_reads: u32,
    pub memory_writes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataFlowFingerprint {
    pub hash: FingerprintHash,
    /// Incoming arguments the function itself reads (an inference from the calling convention).
    pub args_read: Vec<u16>,
    pub args_forwarded: Vec<u16>,
    pub returns_value: bool,
    pub returns_passthrough: bool,
    pub returns_float: bool,
    /// Counts of normalized operations by kind (`NKind as u8`).
    pub operations: BTreeMap<u8, u32>,
    pub atomic_ops: u32,
    pub unknown_memory_effects: u32,
    pub phi_uses: u32,
    pub single_def_uses: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionFingerprint {
    pub schema_version: u32,
    pub raw: FingerprintHash,
    pub instructions: FingerprintHash,
    pub control_flow: CfgFingerprint,
    pub calls: CallFingerprint,
    pub data: DataFingerprint,
    /// Absent when the data-flow did not converge within its budget.
    pub dataflow: Option<DataFlowFingerprint>,
    pub completeness: AnalysisCompleteness,
}

// ---------------------------------------------------------------------------------------------

pub(crate) fn raw_hash(bytes: &[&[u8]]) -> FingerprintHash {
    let mut h = DomainHasher::new("rustone.fp.raw", SCHEMA_VERSION);
    h.u32(bytes.len() as u32);
    for b in bytes {
        h.bytes(b);
    }
    h.finish()
}

fn edge_index(k: EdgeKind) -> usize {
    match k {
        EdgeKind::Fallthrough => 0,
        EdgeKind::ConditionalTrue => 1,
        EdgeKind::ConditionalFalse => 2,
        EdgeKind::Jump => 3,
        EdgeKind::TailCall => 4,
        EdgeKind::Indirect => 5,
        EdgeKind::Exception => 6,
        EdgeKind::Unresolved => 7,
    }
}

pub(crate) fn cfg_fingerprint(
    cfg: &Cfg,
    an: &Analysis,
    norm: Option<&Normalized>,
) -> CfgFingerprint {
    let mut kinds = [0u32; 8];
    for e in &cfg.edges {
        kinds[edge_index(e.kind)] += 1;
    }
    let jump_tables = cfg
        .edges
        .iter()
        .filter_map(|e| match e.origin {
            rustone_cfg::EdgeOrigin::JumpTable { table, .. } => Some(table),
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .len() as u32;
    let mut h = DomainHasher::new("rustone.fp.cfg", SCHEMA_VERSION);
    h.u32(cfg.blocks.len() as u32).u32(cfg.edges.len() as u32);
    // fall-through vs. jump and true vs. false depend on how the compiler laid the blocks out:
    // only the layout-independent categories are hashed (the raw counts stay in `edge_kinds`)
    for k in [
        kinds[0] + kinds[3],
        kinds[1] + kinds[2],
        kinds[4],
        kinds[5],
        kinds[6],
        kinds[7],
    ] {
        h.u32(k);
    }
    h.i64(an.cyclomatic_complexity)
        .u32(an.loops.len() as u32)
        .u32(an.sccs.len() as u32)
        .u32(an.irreducible_edges.len() as u32);
    // structure in canonical block numbering, so layout does not matter
    if let Some(n) = norm {
        let canon = |b: rustone_cfg::BlockId| n.canon_index[b.0 as usize];
        let mut edges: Vec<(u32, u32, u8)> = cfg
            .edges
            .iter()
            .filter(|e| n.canon_index[e.from.0 as usize] != u32::MAX)
            .map(|e| {
                (
                    canon(e.from),
                    e.to.map_or(u32::MAX, canon),
                    edge_index(e.kind) as u8,
                )
            })
            .collect();
        // a swapped (negated) conditional branch exchanges the two edge kinds: record the
        // unordered pair of successors per block instead of the kinds
        for e in &mut edges {
            if e.2 == 1 || e.2 == 2 {
                e.2 = 9;
            } else if e.2 == 0 || e.2 == 3 {
                e.2 = 8;
            }
        }
        edges.sort_unstable();
        for e in &edges {
            h.u32(e.0).u32(e.1).u8(e.2);
        }
        let mut loops: Vec<(u32, u32, u32)> = an
            .loops
            .iter()
            .map(|l| (canon(l.header), l.blocks.len() as u32, l.depth))
            .collect();
        loops.sort_unstable();
        for l in loops {
            h.u32(l.0).u32(l.1).u32(l.2);
        }
        let mut idom: Vec<(u32, u32)> = an
            .idom
            .iter()
            .enumerate()
            .filter_map(|(i, d)| {
                let c = n.canon_index[i];
                (c != u32::MAX).then(|| (c, d.map_or(u32::MAX, canon)))
            })
            .collect();
        idom.sort_unstable();
        for d in idom {
            h.u32(d.0).u32(d.1);
        }
    }
    CfgFingerprint {
        hash: h.finish(),
        blocks: cfg.blocks.len() as u32,
        edges: cfg.edges.len() as u32,
        reachable_blocks: an.reachable_blocks,
        edge_kinds: kinds,
        loops: an.loops.len() as u32,
        max_loop_depth: an.loops.iter().map(|l| l.depth).max().unwrap_or(0),
        sccs: an.sccs.len() as u32,
        cyclomatic_complexity: an.cyclomatic_complexity,
        irreducible_edges: an.irreducible_edges.len() as u32,
        tail_calls: cfg.tail_calls().len() as u32,
        jump_tables,
        complete: cfg.completeness.is_complete(),
    }
}

fn tag_of(v: u64) -> u8 {
    (v >> 56) as u8
}

pub(crate) fn call_fingerprint(cfg: &Cfg, norm: Option<&Normalized>) -> CallFingerprint {
    let mut seq: Vec<(u8, u64)> = Vec::new();
    let (mut direct, mut ireg, mut imem, mut tails, mut thunks) = (0, 0, 0, 0, 0);
    let mut imports = BTreeSet::new();
    let mut callees = BTreeSet::new();
    if let Some(n) = norm {
        for b in &n.blocks {
            for o in &b.ops {
                let ext = |v: &NVal, seq: &mut Vec<(u8, u64)>, k: u8| -> Option<u64> {
                    if let NVal::Ext(e) | NVal::Addr(e) = v {
                        seq.push((k, *e));
                        Some(*e)
                    } else {
                        None
                    }
                };
                match o.kind {
                    NKind::Call => {
                        direct += 1;
                        if let Some(e) = ext(&o.a, &mut seq, 1) {
                            match tag_of(e) {
                                2 => {
                                    imports.insert(e & 0x00ff_ffff_ffff_ffff);
                                }
                                4 => thunks += 1,
                                _ => {
                                    callees.insert(e);
                                }
                            }
                        }
                    }
                    NKind::CallInd => {
                        if o.addr == NAddr::None {
                            ireg += 1;
                            seq.push((2, 0));
                        } else {
                            imem += 1;
                            let p = match o.addr {
                                NAddr::Class(c) => {
                                    if tag_of(c) == 2 {
                                        imports.insert(c & 0x00ff_ffff_ffff_ffff);
                                    }
                                    c
                                }
                                NAddr::Reg { disp, .. } => disp as u64,
                                NAddr::Arg { offset, .. } => offset as u64,
                                _ => 0,
                            };
                            seq.push((3, p));
                        }
                    }
                    NKind::Tail => {
                        tails += 1;
                        if let Some(e) = ext(&o.a, &mut seq, 4)
                            && tag_of(e) == 2
                        {
                            imports.insert(e & 0x00ff_ffff_ffff_ffff);
                        }
                    }
                    NKind::Branch => {
                        for v in [&o.a, &o.b] {
                            if let NVal::Ext(e) = v {
                                tails += 1;
                                seq.push((5, *e));
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let mut vslots: Vec<i64> = cfg.virtual_calls().iter().map(|v| v.slot_offset).collect();
    vslots.sort_unstable();
    let mut h = DomainHasher::new("rustone.fp.calls", SCHEMA_VERSION);
    h.u32(seq.len() as u32);
    for (k, p) in &seq {
        h.u8(*k).u64(*p);
    }
    for v in &vslots {
        h.i64(*v);
    }
    let mut sorted = seq.clone();
    sorted.sort_unstable();
    let mut m = DomainHasher::new("rustone.fp.calls.multiset", SCHEMA_VERSION);
    m.u32(sorted.len() as u32);
    for (k, p) in &sorted {
        // function ordinals are order dependent: only the *class* of a local callee is kept
        let p = if *k == 1 && !matches!(tag_of(*p), 2 | 4) {
            u64::from(tag_of(*p))
        } else {
            *p
        };
        m.u8(*k).u64(p);
    }
    for v in &vslots {
        m.i64(*v);
    }
    CallFingerprint {
        hash: h.finish(),
        multiset_hash: m.finish(),
        direct,
        indirect_register: ireg,
        indirect_memory: imem,
        tail_calls: tails,
        thunk_calls: thunks,
        distinct_callees: callees.len() as u32,
        imports: imports.into_iter().collect(),
        virtual_slots: vslots,
    }
}

pub(crate) fn data_fingerprint(df: &DataflowResult, norm: Option<&Normalized>) -> DataFingerprint {
    let mut strings = BTreeSet::new();
    let mut constants = BTreeSet::new();
    let (mut globals, mut imported) = (0u32, 0u32);
    if let Some(n) = norm {
        let mut add_addr = |v: u64| match tag_of(v) {
            1 => {
                strings.insert(v & 0x00ff_ffff_ffff_ffff);
                globals += 1;
            }
            2 => imported += 1,
            _ => globals += 1,
        };
        for b in n.blocks.iter().chain(&n.unreachable) {
            for o in &b.ops {
                for v in [&o.a, &o.b] {
                    match v {
                        NVal::Const(c) if !matches!(*c, -1..=1) => {
                            constants.insert(*c);
                        }
                        NVal::Addr(a) => add_addr(*a),
                        _ => {}
                    }
                }
                if let NAddr::Class(c) = o.addr {
                    add_addr(c);
                }
            }
        }
    }
    let (mut reads, mut writes) = (0u32, 0u32);
    for f in &df.fields {
        match f.kind {
            AccessKind::Read => reads += f.count,
            AccessKind::Write => writes += f.count,
            AccessKind::Address => {}
        }
    }
    let fields: Vec<(u16, i64, u16, AccessKind)> = df
        .fields
        .iter()
        .map(|f| (f.argument, f.offset, f.width, f.kind))
        .collect();
    let mut h = DomainHasher::new("rustone.fp.data", SCHEMA_VERSION);
    h.u32(strings.len() as u32);
    for s in &strings {
        h.u64(*s);
    }
    h.u32(constants.len() as u32);
    for c in &constants {
        h.i64(*c);
    }
    h.u32(fields.len() as u32);
    for f in &fields {
        h.u16(f.0).i64(f.1).u16(f.2).u8(f.3 as u8);
    }
    h.u32(globals)
        .u32(imported)
        .u32(df.stack_slots.len() as u32);
    DataFingerprint {
        hash: h.finish(),
        strings: strings.into_iter().collect(),
        constants: constants.into_iter().collect(),
        fields,
        global_refs: globals,
        imported_refs: imported,
        stack_slots: df.stack_slots.len() as u32,
        memory_reads: reads,
        memory_writes: writes,
    }
}

pub(crate) fn dataflow_fingerprint(
    cfg: &Cfg,
    df: &DataflowResult,
    norm: &Normalized,
) -> Option<DataFlowFingerprint> {
    if !df.converged {
        return None;
    }
    let operations = norm.kind_histogram();
    let (mut phi, mut single) = (0u32, 0u32);
    for u in &df.uses {
        match u.defs.ids() {
            Some([_]) => single += 1,
            _ => phi += 1,
        }
    }
    let _ = cfg;
    let r = &df.returns;
    let mut h = DomainHasher::new("rustone.fp.dataflow", SCHEMA_VERSION);
    h.u32(df.args_read.len() as u32);
    for a in &df.args_read {
        h.u16(*a);
    }
    h.u32(df.args_forwarded.len() as u32);
    for a in &df.args_forwarded {
        h.u16(*a);
    }
    h.u8(u8::from(r.rax_written))
        .u8(u8::from(r.rax_passthrough))
        .u8(u8::from(r.xmm0_written));
    h.u32(operations.len() as u32);
    for (k, n) in &operations {
        h.u8(*k).u32(*n);
    }
    h.u32(df.stats.atomic_ops)
        .u32(df.stats.unknown_memory_effects)
        .u32(phi)
        .u32(single);
    Some(DataFlowFingerprint {
        hash: h.finish(),
        args_read: df.args_read.clone(),
        args_forwarded: df.args_forwarded.clone(),
        returns_value: r.rax_written,
        returns_passthrough: r.rax_passthrough,
        returns_float: r.xmm0_written,
        operations,
        atomic_ops: df.stats.atomic_ops,
        unknown_memory_effects: df.stats.unknown_memory_effects,
        phi_uses: phi,
        single_def_uses: single,
    })
}

pub(crate) fn completeness(
    cfg: &Cfg,
    df: &DataflowResult,
    cfg_budget: bool,
) -> AnalysisCompleteness {
    let (mut partial, mut unknown, mut calls) = (0u32, 0u32, 0u32);
    for i in &cfg.insns {
        let mut kind = 0u8;
        for o in &i.ops {
            match o {
                Op::Unknown { exact: true, .. } => kind = kind.max(1),
                Op::Unknown { .. } => kind = kind.max(2),
                Op::Call { .. } => calls += 1,
                _ => {}
            }
        }
        match kind {
            1 => partial += 1,
            2 => unknown += 1,
            _ => {}
        }
    }
    let total = cfg.insns.len() as u32;
    let unresolved = cfg
        .completeness
        .reasons
        .iter()
        .filter(|r| matches!(r, rustone_cfg::Incomplete::UnresolvedIndirectJump { .. }))
        .count() as u32;
    let cfg_complete = cfg.completeness.is_complete();
    let mut limitations = vec![
        "equal fingerprints are evidence, not proof of equivalence".to_string(),
        "every call is modelled as an unknown callee (System V clobbers, no inter-procedural effects)".to_string(),
    ];
    if unknown > 0 {
        limitations.push(format!(
            "{unknown} instruction(s) are unmodelled: their effects are over-approximated and their operands hashed by mnemonic"
        ));
    }
    if !cfg_complete {
        limitations.push("the control-flow graph is partial".into());
    }
    if cfg
        .completeness
        .reasons
        .iter()
        .any(|r| matches!(r, rustone_cfg::Incomplete::UnreachableCode { .. }))
    {
        limitations.push(
            "unreachable code (typically landing pads) is normalized without data-flow context"
                .into(),
        );
    }
    if df.stats.stack_tracking_lost {
        limitations.push("the stack pointer stopped being a known offset: stack slots are not tracked after that".into());
    }
    if !df.converged {
        limitations.push(format!(
            "data-flow did not converge: {}",
            df.limit.clone().unwrap_or_default()
        ));
    }
    if df.stats.use_records_truncated {
        limitations.push("use-def records were truncated by the budget".into());
    }
    let level = if cfg.insns.is_empty() {
        Completeness::Unsupported
    } else if cfg_budget || !df.converged || df.stats.use_records_truncated {
        Completeness::BudgetExceeded
    } else if !cfg_complete
        || unknown > 0
        || partial > 0
        || unresolved > 0
        || df.stats.stack_tracking_lost
    {
        Completeness::Partial
    } else {
        Completeness::CompleteWithinModel
    };
    AnalysisCompleteness {
        level,
        instructions: total,
        fully_modelled: total - partial - unknown,
        partially_modelled: partial,
        unknown,
        unresolved_indirect_jumps: unresolved,
        unknown_memory_effects: df.stats.unknown_memory_effects,
        calls,
        dataflow_converged: df.converged,
        cfg_complete,
        cfg_reasons: cfg
            .completeness
            .reasons
            .iter()
            .map(|r| format!("{r:?}"))
            .collect(),
        limitations,
    }
}

// ---------------------------------------------------------------------------------------------
// interface for the matcher

/// Names of the fingerprint families.
pub const FAMILIES: [&str; 6] = [
    "raw",
    "instructions",
    "control_flow",
    "calls",
    "data",
    "dataflow",
];

/// Feature sets extracted from a fingerprint: for each named feature, sorted unique 64-bit item
/// hashes. Features are what a matcher indexes and compares; digests are what it uses for exact
/// agreement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Features {
    pub schema_version: u32,
    pub sets: BTreeMap<String, Vec<u64>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FamilyStatus {
    Identical,
    Different,
    /// One or both sides lack the family.
    Unavailable,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FamilyComparison {
    pub family: &'static str,
    pub status: FamilyStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FingerprintComparison {
    pub families: Vec<FamilyComparison>,
    /// Jaccard similarity per feature set that either side has (`1.0` when both are empty is
    /// *not* reported: an empty-vs-empty feature says nothing).
    pub feature_similarity: BTreeMap<String, f64>,
    /// Features one side has and the other lacks entirely.
    pub missing_features: Vec<String>,
    /// Similarity is not a probability.
    pub note: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompareError {
    IncompatibleSchema { left: u32, right: u32 },
}

impl std::fmt::Display for CompareError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CompareError::IncompatibleSchema { left, right } => write!(
                f,
                "fingerprint schema {left} cannot be compared with schema {right}"
            ),
        }
    }
}
impl std::error::Error for CompareError {}

fn item(domain: &str, parts: &[u64]) -> u64 {
    let mut b = Vec::with_capacity(parts.len() * 8);
    for p in parts {
        b.extend_from_slice(&p.to_le_bytes());
    }
    hash64(domain, &b)
}

fn log2_bucket(n: u32) -> u64 {
    u64::from(32 - n.leading_zeros())
}

impl FunctionFingerprint {
    pub fn features(&self) -> Features {
        let mut sets: BTreeMap<String, Vec<u64>> = BTreeMap::new();
        let mut put = |name: &str, v: Vec<u64>| {
            let mut v = v;
            v.sort_unstable();
            v.dedup();
            sets.insert(name.to_string(), v);
        };
        let c = &self.control_flow;
        put(
            "cfg.shape",
            vec![
                item("blocks", &[log2_bucket(c.blocks)]),
                item("edges", &[log2_bucket(c.edges)]),
                item("loops", &[u64::from(c.loops.min(8))]),
                item("depth", &[u64::from(c.max_loop_depth.min(8))]),
                item(
                    "cyclomatic",
                    &[log2_bucket(c.cyclomatic_complexity.max(0) as u32)],
                ),
                item("tail", &[u64::from(c.tail_calls.min(8))]),
                item("tables", &[u64::from(c.jump_tables.min(8))]),
            ],
        );
        put(
            "cfg.edge_kinds",
            c.edge_kinds
                .iter()
                .enumerate()
                .filter(|(_, n)| **n > 0)
                .map(|(i, n)| item("edge-kind", &[i as u64, log2_bucket(*n)]))
                .collect(),
        );
        let k = &self.calls;
        put("calls.imports", k.imports.clone());
        put(
            "calls.virtual_slots",
            k.virtual_slots.iter().map(|v| *v as u64).collect(),
        );
        put(
            "calls.kinds",
            vec![
                item("direct", &[log2_bucket(k.direct)]),
                item("ireg", &[log2_bucket(k.indirect_register)]),
                item("imem", &[log2_bucket(k.indirect_memory)]),
                item("tails", &[u64::from(k.tail_calls.min(8))]),
                item("thunks", &[u64::from(k.thunk_calls.min(8))]),
            ],
        );
        let d = &self.data;
        put("data.strings", d.strings.clone());
        put(
            "data.constants",
            d.constants.iter().map(|c| *c as u64).collect(),
        );
        put(
            "data.fields",
            d.fields
                .iter()
                .map(|f| {
                    item(
                        "field",
                        &[u64::from(f.0), f.1 as u64, u64::from(f.2), f.3 as u64],
                    )
                })
                .collect(),
        );
        if let Some(f) = &self.dataflow {
            put(
                "flow.operations",
                f.operations
                    .iter()
                    .map(|(k, n)| item("op", &[u64::from(*k), log2_bucket(*n)]))
                    .collect(),
            );
            put(
                "flow.args",
                f.args_read.iter().map(|a| u64::from(*a)).collect(),
            );
        }
        Features {
            schema_version: self.schema_version,
            sets,
        }
    }

    /// Compare two fingerprints. Schemas must match exactly: a different schema means a
    /// different definition of at least one family.
    pub fn compare(
        &self,
        other: &FunctionFingerprint,
    ) -> Result<FingerprintComparison, CompareError> {
        if self.schema_version != other.schema_version {
            return Err(CompareError::IncompatibleSchema {
                left: self.schema_version,
                right: other.schema_version,
            });
        }
        let cmp = |a: FingerprintHash, b: FingerprintHash| {
            if a == FingerprintHash::ZERO || b == FingerprintHash::ZERO {
                FamilyStatus::Unavailable
            } else if a == b {
                FamilyStatus::Identical
            } else {
                FamilyStatus::Different
            }
        };
        let flow = match (&self.dataflow, &other.dataflow) {
            (Some(a), Some(b)) => cmp(a.hash, b.hash),
            _ => FamilyStatus::Unavailable,
        };
        let families = vec![
            FamilyComparison {
                family: "raw",
                status: cmp(self.raw, other.raw),
            },
            FamilyComparison {
                family: "instructions",
                status: cmp(self.instructions, other.instructions),
            },
            FamilyComparison {
                family: "control_flow",
                status: cmp(self.control_flow.hash, other.control_flow.hash),
            },
            FamilyComparison {
                family: "calls",
                status: cmp(self.calls.hash, other.calls.hash),
            },
            FamilyComparison {
                family: "data",
                status: cmp(self.data.hash, other.data.hash),
            },
            FamilyComparison {
                family: "dataflow",
                status: flow,
            },
        ];
        let (fa, fb) = (self.features(), other.features());
        let mut sim = BTreeMap::new();
        let mut missing = Vec::new();
        let names: BTreeSet<&String> = fa.sets.keys().chain(fb.sets.keys()).collect();
        for n in names {
            let empty = Vec::new();
            let (a, b) = (
                fa.sets.get(n).unwrap_or(&empty),
                fb.sets.get(n).unwrap_or(&empty),
            );
            if a.is_empty() && b.is_empty() {
                continue;
            }
            if a.is_empty() != b.is_empty() {
                missing.push(n.clone());
            }
            sim.insert(n.clone(), jaccard(a, b));
        }
        Ok(FingerprintComparison {
            families,
            feature_similarity: sim,
            missing_features: missing,
            note: "similarity is a measure of overlap, not a probability; identical digests are evidence, not proof of equivalence",
        })
    }
}

/// Jaccard similarity of two sorted unique slices.
pub fn jaccard(a: &[u64], b: &[u64]) -> f64 {
    let (mut i, mut j, mut inter) = (0, 0, 0usize);
    while i < a.len() && j < b.len() {
        match a[i].cmp(&b[j]) {
            std::cmp::Ordering::Equal => {
                inter += 1;
                i += 1;
                j += 1;
            }
            std::cmp::Ordering::Less => i += 1,
            std::cmp::Ordering::Greater => j += 1,
        }
    }
    let union = a.len() + b.len() - inter;
    if union == 0 {
        0.0
    } else {
        inter as f64 / union as f64
    }
}
