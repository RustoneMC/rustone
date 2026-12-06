//! Per-function report: what was analysed, how well, and how long it took.

use std::collections::BTreeMap;

use rustone_ir::Op;
use serde::{Deserialize, Serialize};

use crate::dataflow::{DataflowStats, FieldAccess};
use crate::engine::{FunctionAnalysis, Timings};
use crate::fingerprint::{AnalysisCompleteness, FunctionFingerprint};
use crate::normalize::NormStats;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FunctionReport {
    pub entry: u64,
    pub instructions: u32,
    pub blocks: u32,
    pub reachable_blocks: u32,
    pub edges: u32,
    pub cfg_complete: bool,
    pub cyclomatic_complexity: i64,
    pub loops: u32,
    /// Share of instructions with complete semantics in the IR.
    pub lift_coverage: f64,
    pub dataflow_converged: bool,
    pub dataflow_limit: Option<String>,
    pub dataflow: DataflowStats,
    pub args_read: Vec<u16>,
    pub args_forwarded: Vec<u16>,
    pub this_fields: u32,
    pub field_accesses: u32,
    /// The most frequently accessed fields of argument 0 (`this` when a method).
    pub top_fields: Vec<FieldAccess>,
    pub calls: u32,
    pub unsupported_mnemonics: BTreeMap<String, u32>,
    pub normalization: Option<NormStats>,
    pub fingerprint: FunctionFingerprint,
    pub completeness: AnalysisCompleteness,
    pub timings: Timings,
}

impl FunctionReport {
    pub fn new(a: &FunctionAnalysis) -> FunctionReport {
        let mut unsupported: BTreeMap<String, u32> = BTreeMap::new();
        for i in &a.cfg.insns {
            for o in &i.ops {
                if let Op::Unknown { mnemonic, .. } = o {
                    *unsupported.entry(mnemonic.clone()).or_default() += 1;
                }
            }
        }
        let c = &a.fingerprint.completeness;
        let mut this: Vec<FieldAccess> = a
            .dataflow
            .fields
            .iter()
            .filter(|f| f.argument == 0)
            .copied()
            .collect();
        this.sort_by_key(|f| std::cmp::Reverse(f.count));
        FunctionReport {
            entry: a.entry,
            instructions: a.cfg.insns.len() as u32,
            blocks: a.cfg.blocks.len() as u32,
            reachable_blocks: a.analysis.reachable_blocks,
            edges: a.cfg.edges.len() as u32,
            cfg_complete: a.cfg.completeness.is_complete(),
            cyclomatic_complexity: a.analysis.cyclomatic_complexity,
            loops: a.analysis.loops.len() as u32,
            lift_coverage: if c.instructions == 0 {
                0.0
            } else {
                f64::from(c.fully_modelled) / f64::from(c.instructions)
            },
            dataflow_converged: a.dataflow.converged,
            dataflow_limit: a.dataflow.limit.clone(),
            dataflow: a.dataflow.stats.clone(),
            args_read: a.dataflow.args_read.clone(),
            args_forwarded: a.dataflow.args_forwarded.clone(),
            this_fields: this.len() as u32,
            field_accesses: a.dataflow.fields.iter().map(|f| f.count).sum(),
            top_fields: this.into_iter().take(8).collect(),
            calls: c.calls,
            unsupported_mnemonics: unsupported,
            normalization: a.normalized.as_ref().map(|n| n.stats.clone()),
            fingerprint: a.fingerprint.clone(),
            completeness: c.clone(),
            timings: a.timings,
        }
    }
}
