//! Evaluation harness (feature `corpus`): compile the generated corpora, recover the stripped
//! binaries with the normal pipeline, and compare a matcher's answers with the ground truth.
//!
//! **Ground truth is kept apart from the matcher.** It is the symbol *names* of the unstripped
//! twin, read here, after the fact, to score answers. The matcher only ever sees the stripped
//! binary; it is never given a name, an expected address or the manifest.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use rustone_binary::{Binary, SymbolKind};
use rustone_cfg::CallGraph;
use rustone_core::testing::{Variant, build};
use rustone_functions::{FunctionConfig, FunctionTable, recover_metadata};
use rustone_rtti::{RttiTable, recover_rtti};
use rustone_xrefs::XrefIndex;
use serde::{Deserialize, Serialize};

use crate::{
    BuildView, ContextSeeds, DeepCache, FunctionId, MatchConfig, MatchDecision, MatchReport,
    Matcher, TargetIndex,
};

pub struct Loaded {
    pub label: String,
    pub bin: Binary,
    pub ft: FunctionTable,
    pub xrefs: XrefIndex,
    pub cg: CallGraph,
    pub rtti: RttiTable,
    /// Twin symbol name -> function id. **Ground truth: used only to score.**
    pub names: HashMap<String, FunctionId>,
}

impl Loaded {
    pub fn view(&self) -> BuildView<'_> {
        BuildView::new(&self.bin, &self.ft, &self.xrefs)
            .with_callgraph(&self.cg)
            .with_rtti(&self.rtti)
    }
}

/// Compile `source` with `flags` and recover it from the **stripped** copy.
pub fn load(label: &str, source: &'static str, flags: &[&'static str]) -> Option<Loaded> {
    let b = build(&Variant::new(source, flags))?;
    let twin = Binary::open(&b.unstripped).ok()?;
    let bin = Binary::open(&b.stripped).ok()?;
    assert!(
        bin.static_symbols().is_empty(),
        "the binary given to the matcher must be stripped"
    );
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: false }).ok()?;
    let (xrefs, targets, _) = rustone_xrefs::build_index(&bin, &ft).ok()?;
    ft.refine(&bin, &targets);
    ft.classify_thunks(&bin);
    let (xrefs, _, _) =
        rustone_xrefs::build_index(&bin, &ft)
            .ok()
            .unwrap_or((xrefs, targets, Default::default()));
    let cg = CallGraph::build(&bin, &ft, &xrefs);
    let rtti = recover_rtti(&bin, &xrefs, &ft);
    let mut names = HashMap::new();
    for s in twin.static_symbols() {
        if s.defined
            && s.size > 0
            && s.kind == SymbolKind::Function
            && let Ok(i) = ft.functions.binary_search_by_key(&s.address, |f| f.start)
        {
            names.insert(s.name, i as FunctionId);
        }
    }
    Some(Loaded {
        label: label.to_string(),
        bin,
        ft,
        xrefs,
        cg,
        rtti,
        names,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Manifest {
    pub c: HashMap<String, Class>,
    pub cxx: HashMap<String, Class>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Class {
    pub kind: String,
    pub fate: String,
}

impl Manifest {
    pub fn load(role: &str) -> Manifest {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../fixtures/src/matcher_{role}.manifest.json"));
        serde_json::from_slice(&std::fs::read(p).expect("manifest")).expect("manifest json")
    }
    /// (kind, fate) of a symbol of the C or C++ file.
    pub fn class_of(&self, name: &str) -> Option<(String, String)> {
        if let Some(c) = self.c.get(name) {
            return Some((c.kind.clone(), c.fate.clone()));
        }
        if name.starts_with("_Z") && (name.contains("tmpl_") || name.contains("vm")) {
            let kind = if name.contains("tmpl_") {
                "template"
            } else {
                "virtual"
            };
            return Some((kind.to_string(), "same".to_string()));
        }
        None
    }
}

#[derive(Debug, Clone)]
pub struct Outcome {
    pub name: String,
    pub kind: String,
    pub fate: String,
    pub query: FunctionId,
    pub len: u32,
    pub truth: Option<FunctionId>,
    pub report: MatchReport,
}

impl Outcome {
    pub fn rank(&self) -> Option<usize> {
        self.truth.and_then(|t| self.report.rank_of(t))
    }
    pub fn accepted(&self) -> bool {
        matches!(
            self.report.decision,
            MatchDecision::ExactBytes | MatchDecision::StrongCandidate | MatchDecision::Candidate
        )
    }
    pub fn accepted_correct(&self) -> bool {
        self.accepted()
            && self.truth.is_some()
            && self.report.best().map(|c| c.function) == self.truth
    }
    pub fn size_class(&self) -> &'static str {
        match self.len {
            0..=47 => "tiny(<48B)",
            48..=159 => "small(<160B)",
            160..=599 => "medium(<600B)",
            _ => "large(>=600B)",
        }
    }
}

/// Match every function of `src` that the manifest knows against `tgt`.
#[allow(clippy::too_many_arguments)]
pub fn run(
    src: &Loaded,
    src_ix: &TargetIndex<'_>,
    tgt: &Loaded,
    tgt_ix: &TargetIndex<'_>,
    manifest: &Manifest,
    config: &MatchConfig,
    seeds: &ContextSeeds,
    cache: &Arc<DeepCache>,
) -> Vec<Outcome> {
    let sv = src.view();
    let m = Matcher::new(&sv, tgt_ix)
        .with_source_index(src_ix)
        .with_seeds(seeds.clone())
        .with_cache(cache.clone());
    let mut names: Vec<(&String, &FunctionId)> = src.names.iter().collect();
    names.sort();
    let mut out = Vec::new();
    for (name, &q) in names {
        let Some((kind, fate)) = manifest.class_of(name) else {
            continue;
        };
        if fate == "added" {
            continue;
        }
        let Ok(report) = m.match_inner(q, tgt_ix, config, seeds, None) else {
            continue;
        };
        out.push(Outcome {
            name: name.clone(),
            kind,
            fate,
            query: q,
            len: src.ft.functions[q as usize].len,
            truth: tgt.names.get(name).copied(),
            report,
        });
    }
    out
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Metrics {
    pub queries: usize,
    pub with_truth: usize,
    pub retrieval_recall: f64,
    pub top1: f64,
    pub top5: f64,
    pub top10: f64,
    pub mrr: f64,
    pub accepted: usize,
    pub precision: f64,
    pub recall: f64,
    pub false_acceptance_rate: f64,
    pub ambiguity_rate: f64,
    /// Ambiguous answers whose candidate list contains the truth.
    pub ambiguous_with_truth: usize,
    pub unresolved_rate: f64,
    pub exact_bytes: usize,
    pub mean_total_us: f64,
}

pub fn metrics(o: &[Outcome]) -> Metrics {
    let n = o.len();
    let with_truth: Vec<&Outcome> = o.iter().filter(|x| x.truth.is_some()).collect();
    let nt = with_truth.len().max(1) as f64;
    let frac = |c: usize| c as f64 / nt;
    let retrieved = with_truth
        .iter()
        .filter(|x| x.truth.is_some_and(|t| x.report.retrieved.contains(&t)))
        .count();
    let r = |x: &&Outcome| x.rank();
    let top = |k: usize| {
        with_truth
            .iter()
            .filter(|x| r(x).is_some_and(|v| v <= k))
            .count()
    };
    let mrr: f64 = with_truth
        .iter()
        .map(|x| r(x).map_or(0.0, |v| 1.0 / v as f64))
        .sum::<f64>()
        / nt;
    let accepted = o.iter().filter(|x| x.accepted()).count();
    let correct = o.iter().filter(|x| x.accepted_correct()).count();
    let wrong = accepted - correct;
    let amb: Vec<&Outcome> = o
        .iter()
        .filter(|x| x.report.decision == MatchDecision::Ambiguous)
        .collect();
    Metrics {
        queries: n,
        with_truth: with_truth.len(),
        retrieval_recall: frac(retrieved),
        top1: frac(top(1)),
        top5: frac(top(5)),
        top10: frac(top(10)),
        mrr,
        accepted,
        precision: if accepted == 0 {
            1.0
        } else {
            correct as f64 / accepted as f64
        },
        recall: frac(correct),
        false_acceptance_rate: wrong as f64 / n.max(1) as f64,
        ambiguity_rate: amb.len() as f64 / n.max(1) as f64,
        ambiguous_with_truth: amb.iter().filter(|x| x.rank().is_some()).count(),
        unresolved_rate: o
            .iter()
            .filter(|x| {
                matches!(
                    x.report.decision,
                    MatchDecision::NoMatch
                        | MatchDecision::InsufficientEvidence
                        | MatchDecision::Rejected
                )
            })
            .count() as f64
            / n.max(1) as f64,
        exact_bytes: o
            .iter()
            .filter(|x| x.report.decision == MatchDecision::ExactBytes)
            .count(),
        mean_total_us: o
            .iter()
            .map(|x| x.report.timings_us.total as f64)
            .sum::<f64>()
            / n.max(1) as f64,
    }
}

/// Precision and recall of acceptance as the score threshold sweeps, with the margin rule fixed.
/// Uses each query's best candidate; `ExactBytes` answers are always accepted.
pub fn curve(o: &[Outcome], margin: f64) -> Vec<(f64, f64, f64, f64)> {
    let nt = o.iter().filter(|x| x.truth.is_some()).count().max(1) as f64;
    let mut out = Vec::new();
    for t in (30..=99).step_by(3) {
        let thr = f64::from(t) / 100.0;
        let (mut acc, mut ok, mut wrong) = (0usize, 0usize, 0usize);
        for x in o {
            let Some(best) = x.report.best() else {
                continue;
            };
            let second = x
                .report
                .candidates
                .get(1)
                .map_or(0.0, |c| c.similarity.score);
            let exact = x.report.decision == MatchDecision::ExactBytes;
            let fatal = matches!(best.decision, MatchDecision::Rejected);
            if fatal {
                continue;
            }
            if exact || (best.similarity.score >= thr && best.similarity.score - second >= margin) {
                acc += 1;
                if x.truth == Some(best.function) {
                    ok += 1
                } else {
                    wrong += 1
                }
            }
        }
        out.push((
            thr,
            if acc == 0 {
                1.0
            } else {
                ok as f64 / acc as f64
            },
            ok as f64 / nt,
            wrong as f64 / o.len().max(1) as f64,
        ));
    }
    out
}

/// The target builds each source build (`-O2 -fno-pie -no-pie`) is matched against. The flags of
/// the register-allocation, scheduling and layout scenarios were checked to change the code
/// (`docs/matcher-validation.md`); the `evol-*` scenarios compile the "evolved" source in which
/// some functions are removed, some modified and some added.
pub const SOURCE_FLAGS: &[&str] = &["-O2", "-fno-pie", "-no-pie"];
pub const SCENARIOS: &[(&str, &[&str])] = &[
    ("O1", &["-O1", "-fno-pie", "-no-pie"]),
    ("O3", &["-O3", "-fno-pie", "-no-pie"]),
    ("Os", &["-Os", "-fno-pie", "-no-pie"]),
    ("O0", &["-O0", "-fno-pie", "-no-pie"]),
    ("pie", &["-O2"]),
    (
        "regalloc",
        &[
            "-O2",
            "-fno-pie",
            "-no-pie",
            "-fcall-used-rbx",
            "-fira-algorithm=priority",
        ],
    ),
    (
        "sched",
        &[
            "-O2",
            "-fno-pie",
            "-no-pie",
            "-fschedule-insns",
            "-fsched-pressure",
            "-fno-schedule-insns2",
        ],
    ),
    (
        "layout",
        &[
            "-O2",
            "-fno-pie",
            "-no-pie",
            "-freorder-blocks-algorithm=simple",
            "-falign-functions=64",
            "-falign-jumps=16",
        ],
    ),
    ("evol-O2", &["-O2", "-fno-pie", "-no-pie", "-DEVOL=1"]),
    ("evol-O3", &["-O3", "-fno-pie", "-no-pie", "-DEVOL=1"]),
];

/// `(source file, is C++)` of a role.
pub fn files(role: &str) -> [String; 2] {
    [
        format!("matcher_{role}.c"),
        format!("matcher_{role}_cxx.cpp"),
    ]
}
