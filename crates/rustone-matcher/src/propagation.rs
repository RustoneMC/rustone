//! Contextual matching (stage 4) and experimental propagation.
//!
//! Context: if `A` calls `X` and `X` was matched to `X'`, a candidate for `A` that also calls `X'`
//! has that much more support. Likewise for callers. The evidence is agreement with *seeds*:
//! pairs that were established earlier.
//!
//! Safeguards against circular and amplified evidence:
//!
//! * **Intrinsic floor.** A propagated pair is accepted only if its score *without* context
//!   (`intrinsic_score`) reaches the acceptance threshold on its own. Context can break a tie or
//!   add support; it can never make a pair that does not resemble itself.
//! * **Provenance.** Every inferred pair records the seed it was reached from and the whole
//!   chain; the roots of a chain are seeds, never other inferences.
//! * **No self-support.** A pair never uses itself, or a pair inferred from it, as context.
//! * **Depth, iteration and expansion limits**; a source function is expanded once.
//! * **Conflicts.** Two sources inferred to the same target are both dropped.
//!
//! The complete cross-build propagation is the work of v0.0.3; this is experimental.

use std::collections::{BTreeMap, HashMap, HashSet};

use rustone_cfg::{CallEdgeKind, Direction};
use serde::{Deserialize, Serialize};

use crate::candidate::{FunctionId, MatchDecision};
use crate::index::BuildView;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SeedOrigin {
    /// Supplied by the caller (verified symbols, manual references).
    Given,
    /// A high-quality match of this matcher (exact bytes or strong candidate), used as an anchor.
    Anchor,
    /// Inferred by propagation: never a seed for confirming other inferences.
    Inferred,
}

#[derive(Debug, Clone, Default)]
pub struct ContextSeeds {
    map: HashMap<FunctionId, (FunctionId, SeedOrigin)>,
}

impl ContextSeeds {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn insert(&mut self, source: FunctionId, target: FunctionId, origin: SeedOrigin) {
        self.map.insert(source, (target, origin));
    }
    pub fn get(&self, source: FunctionId) -> Option<FunctionId> {
        self.map.get(&source).map(|x| x.0)
    }
    pub fn len(&self) -> usize {
        self.map.len()
    }
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
    /// Only `Given` and `Anchor` seeds may support context for a *new* inference.
    pub(crate) fn usable(&self, source: FunctionId) -> Option<FunctionId> {
        self.map
            .get(&source)
            .filter(|x| x.1 != SeedOrigin::Inferred)
            .map(|x| x.0)
    }
}

const MAX_NEIGHBOURS: usize = 64;

/// Neighbours of a function as function ids, split by direction. Imports and unresolved are not
/// included.
pub fn neighbours(view: &BuildView<'_>, f: FunctionId, dir: Direction) -> Vec<FunctionId> {
    let (Some(cg), Some(start)) = (view.callgraph, view.start(f)) else {
        return vec![];
    };
    let ns = match dir {
        Direction::Callees => cg.callees(start),
        Direction::Callers => cg.callers(start),
    };
    let mut v: Vec<FunctionId> = ns
        .into_iter()
        .filter(|n| matches!(n.kind, CallEdgeKind::Direct | CallEdgeKind::Tail))
        .filter_map(|n| n.address.and_then(|a| view.id_of(a)))
        .collect();
    v.sort_unstable();
    v.dedup();
    v.truncate(MAX_NEIGHBOURS);
    v
}

/// Target functions suggested by the seeds around `q`: callers of the image of a callee, callees
/// of the image of a caller.
pub fn context_candidates(
    source: &BuildView<'_>,
    target: &BuildView<'_>,
    q: FunctionId,
    seeds: &ContextSeeds,
) -> Vec<FunctionId> {
    let mut out = Vec::new();
    for c in neighbours(source, q, Direction::Callees) {
        if let Some(t) = seeds.usable(c) {
            out.extend(neighbours(target, t, Direction::Callers));
        }
    }
    for c in neighbours(source, q, Direction::Callers) {
        if let Some(t) = seeds.usable(c) {
            out.extend(neighbours(target, t, Direction::Callees));
        }
    }
    out.sort_unstable();
    out.dedup();
    out
}

/// Agreement of candidate `c` with the seeded neighbours of `q`: the share of the seeded callees
/// and callers of `q` whose image is a callee / caller of `c`. `None` when `q` has no seeded
/// neighbour. Returns `(agreement, neighbours considered)`.
pub fn context_agreement(
    source: &BuildView<'_>,
    target: &BuildView<'_>,
    q: FunctionId,
    c: FunctionId,
    seeds: &ContextSeeds,
) -> Option<(f64, usize)> {
    let mut expected = 0usize;
    let mut found = 0usize;
    let cc: HashSet<FunctionId> = neighbours(target, c, Direction::Callees)
        .into_iter()
        .collect();
    let cr: HashSet<FunctionId> = neighbours(target, c, Direction::Callers)
        .into_iter()
        .collect();
    for n in neighbours(source, q, Direction::Callees) {
        if n == q || Some(c) == seeds.usable(n) {
            continue; // never support a pair with itself
        }
        if let Some(t) = seeds.usable(n) {
            expected += 1;
            found += usize::from(cc.contains(&t));
        }
    }
    for n in neighbours(source, q, Direction::Callers) {
        if n == q {
            continue;
        }
        if let Some(t) = seeds.usable(n) {
            expected += 1;
            found += usize::from(cr.contains(&t));
        }
    }
    (expected > 0).then(|| (found as f64 / expected as f64, expected))
}

#[derive(Debug, Clone, Copy)]
pub struct PropagationParams {
    pub max_depth: u32,
    pub max_iterations: u32,
    /// Source functions expanded in total.
    pub max_expansions: usize,
}

impl Default for PropagationParams {
    fn default() -> Self {
        PropagationParams {
            max_depth: 3,
            max_iterations: 4,
            max_expansions: 400,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Inferred {
    pub source: FunctionId,
    pub target: FunctionId,
    pub depth: u32,
    pub decision: MatchDecision,
    pub score: f64,
    pub intrinsic_score: f64,
    /// The chain of pairs this inference was reached through, root seed first.
    pub provenance: Vec<(FunctionId, FunctionId)>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PropagationReport {
    pub inferred: Vec<Inferred>,
    pub conflicts: Vec<(FunctionId, FunctionId, FunctionId)>,
    pub expansions: usize,
    pub iterations: u32,
    pub stopped: String,
}

/// Propagate from `initial` pairs. `try_match(src, allowed_targets, seeds)` must return the
/// decision, score and intrinsic score of the best candidate among `allowed_targets` (or `None`).
pub fn propagate<F>(
    source: &BuildView<'_>,
    target: &BuildView<'_>,
    initial: &[(FunctionId, FunctionId, SeedOrigin)],
    params: PropagationParams,
    accept_floor: f64,
    mut try_match: F,
) -> (ContextSeeds, PropagationReport)
where
    F: FnMut(
        FunctionId,
        &[FunctionId],
        &ContextSeeds,
    ) -> Option<(FunctionId, MatchDecision, f64, f64)>,
{
    let mut seeds = ContextSeeds::new();
    for &(s, t, o) in initial {
        seeds.insert(s, t, o);
    }
    let mut report = PropagationReport::default();
    let mut expanded: HashSet<FunctionId> = HashSet::new();
    // pair -> provenance chain
    let mut chain: BTreeMap<FunctionId, Vec<(FunctionId, FunctionId)>> =
        initial.iter().map(|&(s, t, _)| (s, vec![(s, t)])).collect();
    let mut frontier: Vec<(FunctionId, FunctionId, u32)> =
        initial.iter().map(|&(s, t, _)| (s, t, 0)).collect();
    frontier.sort_unstable();
    report.stopped = "frontier exhausted".into();
    'outer: for it in 0..params.max_iterations {
        report.iterations = it + 1;
        let mut next: Vec<(FunctionId, FunctionId, u32)> = Vec::new();
        let mut claimed: HashMap<FunctionId, Vec<(FunctionId, Inferred)>> = HashMap::new();
        for &(s, t, depth) in &frontier {
            if depth >= params.max_depth || !expanded.insert(s) {
                continue;
            }
            if report.expansions >= params.max_expansions {
                report.stopped = "expansion budget reached".into();
                break 'outer;
            }
            report.expansions += 1;
            for dir in [Direction::Callees, Direction::Callers] {
                let src_n: Vec<FunctionId> = neighbours(source, s, dir)
                    .into_iter()
                    .filter(|n| seeds.get(*n).is_none() && !chain.contains_key(n))
                    .collect();
                let tgt_n = neighbours(target, t, dir);
                if tgt_n.is_empty() {
                    continue;
                }
                for n in src_n {
                    if let Some((tc, dec, score, intrinsic)) = try_match(n, &tgt_n, &seeds) {
                        let ok = matches!(
                            dec,
                            MatchDecision::Candidate
                                | MatchDecision::StrongCandidate
                                | MatchDecision::ExactBytes
                        ) && intrinsic >= accept_floor;
                        if ok {
                            let mut prov = chain.get(&s).cloned().unwrap_or_default();
                            prov.push((n, tc));
                            claimed.entry(tc).or_default().push((
                                n,
                                Inferred {
                                    source: n,
                                    target: tc,
                                    depth: depth + 1,
                                    decision: dec,
                                    score,
                                    intrinsic_score: intrinsic,
                                    provenance: prov,
                                },
                            ));
                        }
                    }
                }
            }
        }
        if claimed.is_empty() {
            break;
        }
        let mut keys: Vec<FunctionId> = claimed.keys().copied().collect();
        keys.sort_unstable();
        let mut any = false;
        for tc in keys {
            let mut v = claimed.remove(&tc).unwrap_or_default();
            v.sort_by_key(|x| x.0);
            v.dedup_by_key(|x| x.0);
            if v.len() > 1 {
                report.conflicts.push((tc, v[0].0, v[1].0));
                continue;
            }
            let (n, inf) = v.remove(0);
            if seeds.get(n).is_some() || report.inferred.iter().any(|x| x.target == tc) {
                continue;
            }
            seeds.insert(n, tc, SeedOrigin::Inferred);
            chain.insert(n, inf.provenance.clone());
            next.push((n, tc, inf.depth));
            report.inferred.push(inf);
            any = true;
        }
        if !any {
            break;
        }
        frontier = next;
    }
    (seeds, report)
}
