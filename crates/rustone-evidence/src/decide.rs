use serde::{Deserialize, Serialize};

use crate::model::{EvidenceId, EvidenceKind, EvidenceSet, Validation};

/// Evidence gathered for one candidate address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub address: u64,
    pub evidence: Vec<EvidenceId>,
}

/// The mandatory decision rules. Every field has a stated effect; nothing is weighed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Criteria {
    /// Independent supporting evidence needed to call a unique candidate *verified* (statically).
    pub min_independent: usize,
    /// Distinct kinds of observation (see [`Family`](crate::Family)) those must span.
    pub min_families: usize,
    /// Several surviving candidates → ambiguity, even when one has more support.
    /// When `false`, the top candidate wins only if its independent support is strictly larger.
    pub reject_ambiguous: bool,
    /// A claim needs accepted `FunctionBoundary` evidence, otherwise it is rejected.
    pub require_function_boundary: bool,
    /// A claim with *rejected* evidence of any kind is dropped before counting.
    pub drop_on_rejected_evidence: bool,
}

impl Default for Criteria {
    fn default() -> Self {
        Criteria {
            min_independent: 2,
            min_families: 2,
            reject_ambiguous: true,
            require_function_boundary: true,
            drop_on_rejected_evidence: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", rename_all = "snake_case")]
pub enum Verdict {
    /// Unique survivor with enough independent evidence.
    Verified { address: u64 },
    /// Unique survivor, but short of the required independent evidence or of its variety.
    Candidate {
        address: u64,
        have: usize,
        need: usize,
        families: usize,
        need_families: usize,
    },
    /// More than one survivor and the criteria do not allow choosing.
    Ambiguous { addresses: Vec<u64> },
    /// Every claim was invalidated.
    Rejected,
    /// No claims at all.
    NoEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Decision {
    pub verdict: Verdict,
    /// Independent supporting evidence per surviving address.
    pub support: Vec<(u64, usize)>,
    /// Distinct observation kinds per surviving address.
    pub families: Vec<(u64, usize)>,
    /// Dropped claims with the reason, for the report.
    pub dropped: Vec<(u64, String)>,
}

pub fn decide(set: &EvidenceSet, claims: &[Claim], c: &Criteria) -> Decision {
    // Claims for the same address are one claim: their evidence is pooled.
    let mut merged: std::collections::BTreeMap<u64, Vec<EvidenceId>> =
        std::collections::BTreeMap::new();
    for cl in claims {
        merged
            .entry(cl.address)
            .or_default()
            .extend(cl.evidence.iter().copied());
    }
    let claims: Vec<Claim> = merged
        .into_iter()
        .map(|(address, evidence)| Claim { address, evidence })
        .collect();
    let mut dropped = Vec::new();
    let mut alive: Vec<(u64, usize)> = Vec::new();
    let mut families: std::collections::BTreeMap<u64, usize> = std::collections::BTreeMap::new();
    for cl in &claims {
        let ev: Vec<_> = cl.evidence.iter().filter_map(|&i| set.get(i)).collect();
        if c.drop_on_rejected_evidence
            && let Some(r) = ev.iter().find(|e| e.validation == Validation::Rejected)
        {
            dropped.push((
                cl.address,
                format!(
                    "{:?} evidence rejected: {}",
                    r.kind,
                    r.reasons
                        .first()
                        .map_or("no reason recorded", String::as_str)
                ),
            ));
            continue;
        }
        if c.require_function_boundary
            && !ev.iter().any(|e| {
                e.kind == EvidenceKind::FunctionBoundary && e.validation == Validation::Accepted
            })
        {
            dropped.push((cl.address, "no accepted function-boundary evidence".into()));
            continue;
        }
        let n = set.independent_support(&cl.evidence);
        alive.push((cl.address, n));
        families.insert(cl.address, set.independent_families(&cl.evidence));
    }
    alive.sort_unstable();
    alive.dedup_by_key(|a| a.0);
    let support = alive.clone();
    let verdict = match alive.as_slice() {
        [] if claims.is_empty() => Verdict::NoEvidence,
        [] => Verdict::Rejected,
        [(a, n)] => outcome(*a, *n, families.get(a).copied().unwrap_or(0), c),
        many => {
            let top = many.iter().map(|x| x.1).max().unwrap_or(0);
            let tops: Vec<_> = many.iter().filter(|x| x.1 == top).collect();
            if !c.reject_ambiguous && tops.len() == 1 && top > 0 {
                outcome(
                    tops[0].0,
                    top,
                    families.get(&tops[0].0).copied().unwrap_or(0),
                    c,
                )
            } else {
                Verdict::Ambiguous {
                    addresses: many.iter().map(|x| x.0).collect(),
                }
            }
        }
    };
    let families: Vec<(u64, usize)> = support
        .iter()
        .map(|(a, _)| (*a, families.get(a).copied().unwrap_or(0)))
        .collect();
    Decision {
        verdict,
        support,
        families,
        dropped,
    }
}

fn outcome(address: u64, have: usize, families: usize, c: &Criteria) -> Verdict {
    if have >= c.min_independent && have > 0 && families >= c.min_families {
        Verdict::Verified { address }
    } else {
        Verdict::Candidate {
            address,
            have,
            need: c.min_independent,
            families,
            need_families: c.min_families,
        }
    }
}
