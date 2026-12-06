//! The per-function pipeline: CFG → data-flow → normalization → fingerprint.
//!
//! Everything is computed for one function and dropped when the caller is done with it; nothing
//! here holds on to the IR of other functions, so memory is bounded by the largest function
//! analysed at once (and, for parallel use, by the number of threads).

use std::time::Instant;

use rayon::prelude::*;
use rustone_binary::Binary;
use rustone_cfg::{Analysis, Cfg, CfgConfig, Incomplete, build_cfg};
use rustone_core::Va;
use rustone_functions::FunctionTable;
use serde::{Deserialize, Serialize};

use crate::dataflow::{DataflowConfig, DataflowResult, analyze};
use crate::fingerprint::*;
use crate::hash::FingerprintHash;
use crate::normalize::{AddressResolver, Normalized, normalize};

#[derive(Debug, Clone, Default)]
pub struct SemanticConfig {
    pub cfg: CfgConfig,
    pub dataflow: DataflowConfig,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timings {
    pub cfg_us: u64,
    pub analysis_us: u64,
    pub dataflow_us: u64,
    pub normalize_us: u64,
    pub fingerprint_us: u64,
}

impl Timings {
    pub fn total_us(&self) -> u64 {
        self.cfg_us + self.analysis_us + self.dataflow_us + self.normalize_us + self.fingerprint_us
    }
}

pub struct FunctionAnalysis {
    pub entry: u64,
    pub cfg: Cfg,
    pub analysis: Analysis,
    pub dataflow: DataflowResult,
    pub normalized: Option<Normalized>,
    pub fingerprint: FunctionFingerprint,
    pub timings: Timings,
}

fn raw_bytes<'a>(bin: &'a Binary, cfg: &Cfg) -> Vec<&'a [u8]> {
    if let Some(end) = cfg.end {
        return bin
            .slice_va(Va(cfg.entry), end - cfg.entry)
            .map(|b| vec![b])
            .unwrap_or_default();
    }
    // unknown extent: the blocks that were found, in address order
    let mut v = Vec::new();
    for b in &cfg.blocks {
        if let Ok(s) = bin.slice_va(Va(b.start), b.end - b.start) {
            v.push(s);
        }
    }
    v
}

/// Analyse the function that starts at `entry`.
pub fn analyze_function(
    bin: &Binary,
    ft: &FunctionTable,
    entry: u64,
    config: &SemanticConfig,
    res: &dyn AddressResolver,
) -> FunctionAnalysis {
    let t = Instant::now();
    let cfg = build_cfg(bin, ft, entry, &config.cfg);
    let cfg_us = t.elapsed().as_micros() as u64;
    let t = Instant::now();
    let analysis = cfg.analyse();
    let analysis_us = t.elapsed().as_micros() as u64;
    let t = Instant::now();
    let dataflow = analyze(&cfg, &analysis, &config.dataflow);
    let dataflow_us = t.elapsed().as_micros() as u64;
    let t = Instant::now();
    let normalized = normalize(&cfg, &analysis, &dataflow, res);
    let normalize_us = t.elapsed().as_micros() as u64;
    let t = Instant::now();
    let cfg_budget = cfg
        .completeness
        .reasons
        .iter()
        .any(|r| matches!(r, Incomplete::BudgetExceeded));
    let fp = FunctionFingerprint {
        schema_version: SCHEMA_VERSION,
        raw: raw_hash(&raw_bytes(bin, &cfg)),
        instructions: normalized
            .as_ref()
            .map_or(FingerprintHash::ZERO, |n| n.digest(SCHEMA_VERSION)),
        control_flow: cfg_fingerprint(&cfg, &analysis, normalized.as_ref()),
        calls: call_fingerprint(&cfg, normalized.as_ref()),
        data: data_fingerprint(&dataflow, normalized.as_ref()),
        dataflow: normalized
            .as_ref()
            .and_then(|n| dataflow_fingerprint(&cfg, &dataflow, n)),
        completeness: completeness(&cfg, &dataflow, cfg_budget),
    };
    let fingerprint_us = t.elapsed().as_micros() as u64;
    FunctionAnalysis {
        entry,
        cfg,
        analysis,
        dataflow,
        normalized,
        fingerprint: fp,
        timings: Timings {
            cfg_us,
            analysis_us,
            dataflow_us,
            normalize_us,
            fingerprint_us,
        },
    }
}

/// Fingerprint many functions in parallel. Only the fingerprints are kept; the IR of each
/// function is dropped as soon as it is fingerprinted. The result is sorted by address, so it
/// does not depend on the thread count.
pub fn fingerprint_many(
    bin: &Binary,
    ft: &FunctionTable,
    entries: &[u64],
    config: &SemanticConfig,
    res: &(dyn AddressResolver + Sync),
) -> Vec<(u64, FunctionFingerprint, Timings)> {
    let mut v: Vec<(u64, FunctionFingerprint, Timings)> = entries
        .par_iter()
        .map(|e| {
            let a = analyze_function(bin, ft, *e, config, res);
            (*e, a.fingerprint, a.timings)
        })
        .collect();
    v.sort_by_key(|x| x.0);
    v
}
