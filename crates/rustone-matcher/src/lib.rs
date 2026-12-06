//! `rustone-matcher`: explainable, conservative matching of functions between builds (or inside
//! one).
//!
//! The pipeline ([`Matcher::match_function`]):
//!
//! 1. **Exact identity** — identical bytes (hash, then confirmed byte for byte).
//! 2. **Candidate retrieval** — inverted indices over rare strings, imports and type anchors,
//!    size buckets and call-graph context; never a quadratic comparison
//!    ([`retrieval`], [`index`]).
//! 3. **Structural ranking** — independent component similarities of the deep semantic analysis
//!    ([`similarity`]).
//! 4. **Contextual matching** — agreement with already-matched callers/callees
//!    ([`propagation`]).
//! 5. **Evidence validation** — mandatory constraints and explicit decision rules; ambiguity is
//!    reported, never resolved by a coin toss ([`constraints`], [`ranking`]).
//!
//! Nothing here claims equivalence of behaviour. `ExactBytes` means equal bytes; a candidate
//! means "probably the same logical function", with the evidence listed; neither is a
//! verification, and the evidence engine refuses to count similarity as identification
//! ([`integration`]).

pub mod anchors;
pub mod calibration;
pub mod candidate;
pub mod constraints;
#[cfg(any(test, feature = "corpus"))]
pub mod corpus;
pub mod explanation;
pub mod index;
pub mod integration;
pub mod propagation;
pub mod ranking;
pub mod retrieval;
pub mod similarity;

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rustone_core::Va;
use rustone_semantic::FunctionFingerprint;
use serde::{Deserialize, Serialize};

pub use calibration::{Calibration, MatchConfig, Thresholds, Weights, calibrate};
pub use candidate::{
    AnalysisCompleteness, CONFIG_VERSION, Component, ComponentScore, FeatureAvailability,
    FunctionId, MatchBudget, MatchCandidate, MatchDecision, MatchError, MatchEvidence,
    MatchEvidenceKind, MatchSimilarity, Observation, Strength,
};
pub use index::{BuildView, Cheap, IndexStats, TargetIndex};
pub use propagation::{ContextSeeds, PropagationParams, PropagationReport, SeedOrigin};
pub use retrieval::{Query, RetrievalStats};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StageCounts {
    /// Candidates whose bytes are identical to the query's.
    pub exact: u32,
    pub retrieved: u32,
    pub keys_used: u32,
    pub keys_skipped_ubiquitous: u32,
    pub size_fallback: u32,
    pub deep_analysed: u32,
    pub context_candidates: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnchorSummary {
    pub total: u32,
    pub informative: u32,
    pub exclusive: u32,
    pub ubiquitous: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StageTimings {
    pub retrieval: u64,
    pub deep: u64,
    pub rank: u64,
    pub total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MatchReport {
    pub config_version: u32,
    pub query: FunctionId,
    pub query_address: u64,
    pub query_instructions: u32,
    pub query_completeness: rustone_semantic::Completeness,
    /// The decision about the query: that of the best candidate, or `NoMatch`.
    pub decision: MatchDecision,
    pub margin: Option<f64>,
    pub stages: StageCounts,
    pub anchors: AnchorSummary,
    /// Top-k, best first (every candidate that was analysed in depth, truncated to `top_k`).
    pub candidates: Vec<MatchCandidate>,
    /// Every function retrieved by stage 2, in retrieval order (for measuring retrieval recall).
    pub retrieved: Vec<FunctionId>,
    /// The subset that received the deep analysis.
    pub analysed: Vec<FunctionId>,
    /// Copies of the query's bytes in the source build, when it is indexed.
    pub source_copies: Option<usize>,
    pub timings_us: StageTimings,
    pub notes: Vec<String>,
}

impl MatchReport {
    pub fn best(&self) -> Option<&MatchCandidate> {
        self.candidates.first()
    }
    /// 1-based rank of `f` among the reported candidates.
    pub fn rank_of(&self, f: FunctionId) -> Option<usize> {
        self.candidates
            .iter()
            .position(|c| c.function == f)
            .map(|i| i + 1)
    }
    pub fn render(&self, max_candidates: usize) -> String {
        explanation::render(self, max_candidates)
    }
}

pub trait FunctionMatcher {
    /// Stage 2 only: candidate retrieval from a fingerprint. Uses the strings and imports the
    /// fingerprint carries; without bytes there is no exact-bytes or size retrieval.
    fn retrieve_candidates(
        &self,
        query: &FunctionFingerprint,
        budget: MatchBudget,
    ) -> Result<Vec<FunctionId>, MatchError>;

    fn match_function(
        &self,
        query: FunctionId,
        target: &TargetIndex<'_>,
        config: &MatchConfig,
    ) -> Result<MatchReport, MatchError>;
}

/// Deep analyses already computed, shared between queries (and between configurations that use
/// the same semantic settings). Bounded by the number of distinct functions touched.
#[derive(Default)]
pub struct DeepCache {
    source: Mutex<HashMap<FunctionId, Arc<similarity::Deep>>>,
    target: Mutex<HashMap<FunctionId, Arc<similarity::Deep>>>,
}

impl DeepCache {
    pub fn len(&self) -> usize {
        self.source.lock().map_or(0, |m| m.len()) + self.target.lock().map_or(0, |m| m.len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Matches functions of `source` against an indexed `target`. `source_index`, when given, adds
/// the source-side facts that need a whole-executable index: duplicate counting, anchor rarity in
/// the source, and reciprocal matching.
pub struct Matcher<'a> {
    pub source: &'a BuildView<'a>,
    pub source_index: Option<&'a TargetIndex<'a>>,
    pub target: &'a TargetIndex<'a>,
    pub seeds: ContextSeeds,
    pub cache: Arc<DeepCache>,
}

fn same_bytes(a: &BuildView<'_>, fa: FunctionId, b: &BuildView<'_>, fb: FunctionId) -> bool {
    let (Some(x), Some(y)) = (
        a.ft.functions.get(fa as usize),
        b.ft.functions.get(fb as usize),
    ) else {
        return false;
    };
    if x.len != y.len || x.len == 0 {
        return false;
    }
    match (
        a.bin.slice_va(Va(x.start), u64::from(x.len)),
        b.bin.slice_va(Va(y.start), u64::from(y.len)),
    ) {
        (Ok(p), Ok(q)) => p == q,
        _ => false,
    }
}

impl<'a> Matcher<'a> {
    pub fn new(source: &'a BuildView<'a>, target: &'a TargetIndex<'a>) -> Self {
        Matcher {
            source,
            source_index: None,
            target,
            seeds: ContextSeeds::new(),
            cache: Arc::new(DeepCache::default()),
        }
    }
    pub fn with_source_index(mut self, ix: &'a TargetIndex<'a>) -> Self {
        self.source_index = Some(ix);
        self
    }
    pub fn with_cache(mut self, cache: Arc<DeepCache>) -> Self {
        self.cache = cache;
        self
    }
    fn deep_of(
        &self,
        side_source: bool,
        view: &BuildView<'_>,
        f: FunctionId,
        config: &MatchConfig,
    ) -> Result<Arc<similarity::Deep>, MatchError> {
        let m = if side_source {
            &self.cache.source
        } else {
            &self.cache.target
        };
        if let Some(d) = m.lock().ok().and_then(|g| g.get(&f).cloned()) {
            return Ok(d);
        }
        let d = Arc::new(similarity::deep(view, f, &config.semantic)?);
        if let Ok(mut g) = m.lock() {
            g.insert(f, d.clone());
        }
        Ok(d)
    }
    pub fn with_seeds(mut self, seeds: ContextSeeds) -> Self {
        self.seeds = seeds;
        self
    }

    fn check_cancel(config: &MatchConfig) -> Result<(), MatchError> {
        if config
            .budget
            .cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Relaxed))
        {
            return Err(MatchError::Cancelled);
        }
        Ok(())
    }

    /// The full pipeline for one query function. `restrict` limits the candidates (used by
    /// propagation); `seeds` supply the context.
    pub fn match_inner(
        &self,
        query: FunctionId,
        target: &TargetIndex<'_>,
        config: &MatchConfig,
        seeds: &ContextSeeds,
        restrict: Option<&[FunctionId]>,
    ) -> Result<MatchReport, MatchError> {
        if config.version != CONFIG_VERSION {
            return Err(MatchError::ConfigVersion {
                expected: CONFIG_VERSION,
                found: config.version,
            });
        }
        let t_all = Instant::now();
        let qc = self.source.cheap(query).ok_or_else(|| {
            if self.source.start(query).is_some() {
                MatchError::NoExtent(query)
            } else {
                MatchError::UnknownFunction(query)
            }
        })?;
        let qaddr = self.source.start(query).unwrap_or(0);
        let q = Query::from_cheap(&qc);
        let mut notes = Vec::new();
        // stage 1: exact identity
        let exact: Vec<FunctionId> = if config.budget.use_raw {
            target
                .with_raw(qc.raw)
                .filter(|&f| same_bytes(self.source, query, &target.view, f))
                .collect()
        } else {
            vec![]
        };
        let source_copies = self.source_index.map(|s| {
            s.with_raw(qc.raw)
                .filter(|&f| same_bytes(self.source, query, self.source, f))
                .count()
        });
        // stage 4 input: context candidates
        let ctx_cands = if config.use_context
            && !seeds.is_empty()
            && self.source.callgraph.is_some()
            && target.view.callgraph.is_some()
        {
            propagation::context_candidates(self.source, &target.view, query, seeds)
        } else {
            vec![]
        };
        // stage 2: retrieval
        let t0 = Instant::now();
        let (retrieved, rstats) = match restrict {
            Some(r) => {
                let v: Vec<retrieval::Retrieved> = r
                    .iter()
                    .map(|&function| retrieval::Retrieved {
                        function,
                        score: 0.0,
                        via: retrieval::VIA_CONTEXT,
                    })
                    .collect();
                let n = v.len() as u32;
                (
                    v,
                    RetrievalStats {
                        candidates: n,
                        ..Default::default()
                    },
                )
            }
            None => retrieval::retrieve(target, &q, &config.budget, &ctx_cands),
        };
        let retrieval_us = t0.elapsed().as_micros() as u64;
        // pre-score; exact copies always get a deep look
        let mut pre: Vec<(f64, FunctionId)> = retrieved
            .iter()
            .filter(|r| target.len_of(r.function) > 0)
            .map(|r| {
                let mut p = retrieval::prescore(target, &q, r.function);
                if r.via & retrieval::VIA_CONTEXT != 0 {
                    p += 0.15;
                }
                if exact.contains(&r.function) {
                    p += 10.0;
                }
                (p, r.function)
            })
            .collect();
        pre.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        pre.truncate(config.budget.max_deep);
        // deep analysis
        let t1 = Instant::now();
        let qd = self.deep_of(true, self.source, query, config)?;
        let anchors = anchors::query_anchors(&qc, target, self.source_index);
        let summary = AnchorSummary {
            total: anchors.len() as u32,
            informative: anchors.iter().filter(|a| a.is_informative()).count() as u32,
            exclusive: anchors
                .iter()
                .filter(|a| a.rarity == anchors::Rarity::Exclusive)
                .count() as u32,
            ubiquitous: anchors
                .iter()
                .filter(|a| a.rarity == anchors::Rarity::Ubiquitous)
                .count() as u32,
        };
        let mut scored: Vec<(ranking::Scored, Arc<similarity::Deep>)> =
            Vec::with_capacity(pre.len());
        for &(_, f) in &pre {
            Self::check_cancel(config)?;
            let cd = self.deep_of(false, &target.view, f, config)?;
            let ctx = if config.use_context && !seeds.is_empty() {
                propagation::context_agreement(self.source, &target.view, query, f, seeds)
            } else {
                None
            };
            let sim = similarity::compare_deep(
                &qd,
                &cd,
                target,
                config,
                ctx.map(|c| c.0),
                config.budget.edit_cells,
            )?;
            let ev = constraints::gather(&qd, &cd, &sim, &anchors, ctx);
            scored.push((
                ranking::Scored {
                    function: f,
                    address: cd.start,
                    len: cd.cheap.len,
                    instructions: cd.instructions,
                    completeness: AnalysisCompleteness {
                        query: qd.level,
                        candidate: cd.level,
                    },
                    supporting: ev.supporting,
                    contradictory: ev.contradictory,
                    exact: exact.contains(&f),
                    twin_key: (cd.fp.instructions, cd.fp.control_flow.hash),
                    reciprocal: None,
                    similarity: sim,
                },
                cd,
            ));
        }
        let deep_us = t1.elapsed().as_micros() as u64;
        // ranking
        let t2 = Instant::now();
        scored.sort_by(|a, b| {
            b.0.exact
                .cmp(&a.0.exact)
                .then(b.0.similarity.score.total_cmp(&a.0.similarity.score))
                .then(a.0.function.cmp(&b.0.function))
        });
        // reciprocity of the best surviving candidate
        if config.reciprocal
            && self.source_index.is_some()
            && let Some(i) = scored
                .iter()
                .position(|s| !constraints::has_fatal(&s.0.contradictory) && !s.0.exact)
        {
            {
                if scored[i].0.similarity.score >= config.thresholds.reject {
                    let r = self.reciprocal(query, &scored[i].1, &qd, config)?;
                    scored[i].0.reciprocal = r;
                    if r == Some(true) {
                        scored[i].0.supporting.push(MatchEvidence {
                            kind: MatchEvidenceKind::ReciprocalMatch,
                            strength: Strength::Weak,
                            detail:
                                "the query is also this function's best match in the source build"
                                    .into(),
                        });
                    } else if r == Some(false) {
                        scored[i].0.contradictory.push(MatchEvidence {
                            kind: MatchEvidenceKind::StructuralConflict,
                            strength: Strength::Weak,
                            detail: "another function of the source build is a better match for this candidate".into(),
                        });
                    }
                }
            }
        }
        let flat: Vec<ranking::Scored> = scored.into_iter().map(|x| x.0).collect();
        let ranked = ranking::decide(
            &flat,
            config,
            ranking::RankInput {
                query_instructions: qd.instructions,
                source_copies,
            },
        );
        let rank_us = t2.elapsed().as_micros() as u64;
        if rstats.size_fallback_added > 0 {
            notes.push(format!(
                "{} candidate(s) came from size alone (no rare anchor retrieved enough)",
                rstats.size_fallback_added
            ));
        }
        if !qd.cfg_complete {
            notes.push("the query's CFG is incomplete".into());
        }
        let candidates: Vec<MatchCandidate> = flat
            .iter()
            .zip(ranked.decisions.iter())
            .take(config.budget.top_k)
            .map(|(s, (d, reasons))| MatchCandidate {
                function: s.function,
                address: s.address,
                len: s.len,
                similarity: s.similarity.clone(),
                completeness: s.completeness,
                supporting_evidence: s.supporting.clone(),
                contradictory_evidence: s.contradictory.clone(),
                reciprocal: s.reciprocal,
                decision: *d,
                reasons: reasons.clone(),
            })
            .collect();
        let decision = candidates
            .first()
            .map_or(MatchDecision::NoMatch, |c| c.decision);
        Ok(MatchReport {
            config_version: config.version,
            query,
            query_address: qaddr,
            query_instructions: qd.instructions,
            query_completeness: qd.level,
            decision,
            margin: ranked.margin,
            stages: StageCounts {
                exact: exact.len() as u32,
                retrieved: rstats.candidates,
                keys_used: rstats.keys_used,
                keys_skipped_ubiquitous: rstats.keys_skipped_ubiquitous,
                size_fallback: rstats.size_fallback_added,
                deep_analysed: pre.len() as u32,
                context_candidates: ctx_cands.len() as u32,
            },
            anchors: summary,
            candidates,
            retrieved: retrieved.iter().map(|r| r.function).collect(),
            analysed: pre.iter().map(|p| p.1).collect(),
            source_copies,
            timings_us: StageTimings {
                retrieval: retrieval_us,
                deep: deep_us,
                rank: rank_us,
                total: t_all.elapsed().as_micros() as u64,
            },
            notes,
        })
    }

    /// Is `query` the best match of the candidate among the source build's own functions?
    fn reciprocal(
        &self,
        query: FunctionId,
        cand: &similarity::Deep,
        qd: &similarity::Deep,
        config: &MatchConfig,
    ) -> Result<Option<bool>, MatchError> {
        let Some(six) = self.source_index else {
            return Ok(None);
        };
        let cq = Query::from_cheap(&cand.cheap);
        let budget = MatchBudget {
            max_candidates: 64,
            max_deep: 8,
            size_fallback: 16,
            ..config.budget.clone()
        };
        let (r, _) = retrieval::retrieve(six, &cq, &budget, &[]);
        let mut pre: Vec<(f64, FunctionId)> = r
            .iter()
            .filter(|x| six.len_of(x.function) > 0)
            .map(|x| (retrieval::prescore(six, &cq, x.function), x.function))
            .collect();
        pre.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        pre.truncate(budget.max_deep);
        if !pre.iter().any(|p| p.1 == query) {
            // the query would not even be retrieved from the candidate's side
            return Ok(Some(false));
        }
        let mut best: Option<(f64, FunctionId)> = None;
        for (_, f) in pre {
            let d = if f == query {
                None
            } else {
                Some(self.deep_of(true, self.source, f, config)?)
            };
            let sim = similarity::compare_deep(
                cand,
                d.as_deref().unwrap_or(qd),
                six,
                config,
                None,
                config.budget.edit_cells,
            )?;
            let key = (sim.intrinsic_score, f);
            if best.is_none_or(|b| key.0 > b.0 || (key.0 == b.0 && key.1 < b.1)) {
                best = Some(key);
            }
        }
        Ok(best.map(|b| b.1 == query))
    }

    /// Experimental propagation from `initial` pairs through the call graph.
    pub fn propagate(
        &self,
        initial: &[(FunctionId, FunctionId, SeedOrigin)],
        params: PropagationParams,
        config: &MatchConfig,
    ) -> (ContextSeeds, PropagationReport) {
        let floor = config.thresholds.accept;
        propagation::propagate(
            self.source,
            &self.target.view,
            initial,
            params,
            floor,
            |n, allowed, seeds| {
                let r = self
                    .match_inner(n, self.target, config, seeds, Some(allowed))
                    .ok()?;
                let c = r.candidates.first()?;
                Some((
                    c.function,
                    c.decision,
                    c.similarity.score,
                    c.similarity.intrinsic_score,
                ))
            },
        )
    }
}

impl FunctionMatcher for Matcher<'_> {
    fn retrieve_candidates(
        &self,
        query: &FunctionFingerprint,
        budget: MatchBudget,
    ) -> Result<Vec<FunctionId>, MatchError> {
        if query.schema_version != rustone_semantic::SCHEMA_VERSION {
            return Err(MatchError::IncompatibleSchema {
                left: query.schema_version,
                right: rustone_semantic::SCHEMA_VERSION,
            });
        }
        let q = Query::from_fingerprint(query);
        let (r, _) = retrieval::retrieve(self.target, &q, &budget, &[]);
        Ok(r.into_iter().map(|x| x.function).collect())
    }

    fn match_function(
        &self,
        query: FunctionId,
        target: &TargetIndex<'_>,
        config: &MatchConfig,
    ) -> Result<MatchReport, MatchError> {
        self.match_inner(query, target, config, &self.seeds, None)
    }
}

#[cfg(test)]
mod tests;
