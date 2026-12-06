//! Recording a match in the evidence engine.
//!
//! A match is recorded as **cross-build similarity**, a kind that is kept for explanation and
//! never identifies (`EvidenceKind::identifies() == false`): similarity to a function of another
//! build cannot, by itself or in any number, promote a symbol to `static_verified`. Every item
//! of a match depends on one root observation (the comparison itself), so the several kinds of
//! evidence of one pair — code, strings, imports — are one independent observation, not several.
//!
//! A fatal contradiction is recorded as *rejected* evidence, which makes the evidence engine drop
//! the claim.

use rustone_core::Result;
use rustone_evidence::{EvidenceId, EvidenceKind, EvidenceSet, NewEvidence, Validation};

use crate::candidate::{MatchDecision, Strength};
use crate::{MatchCandidate, MatchReport};

/// Record `candidate` of `report` as evidence about the function at `target_address` of the
/// executable `set` belongs to. Returns the ids to put in a [`Claim`](rustone_evidence::Claim).
pub fn record_candidate(
    set: &mut EvidenceSet,
    report: &MatchReport,
    candidate: &MatchCandidate,
    config_description: &str,
) -> Result<Vec<EvidenceId>> {
    let root = set.add(NewEvidence {
        kind: EvidenceKind::CrossBuildSimilarity,
        origin: "rustone-matcher".into(),
        address: candidate.address,
        method: format!("hybrid match, configuration {config_description}"),
        description: format!(
            "query function #{} at {:#x} of the source build resembles this function: score {:.3} (ordinal), decision {:?}",
            report.query, report.query_address, candidate.similarity.score, candidate.decision
        ),
        validation: if candidate.decision == MatchDecision::Rejected { Validation::Rejected } else { Validation::Accepted },
        reasons: candidate.reasons.clone(),
        dependencies: vec![],
    })?;
    let mut ids = vec![root];
    for (list, supporting) in [
        (&candidate.supporting_evidence, true),
        (&candidate.contradictory_evidence, false),
    ] {
        for e in list {
            let validation = if supporting {
                Validation::Accepted
            } else if e.strength == Strength::Fatal {
                Validation::Rejected
            } else {
                Validation::Inconclusive
            };
            ids.push(set.add(NewEvidence {
                kind: EvidenceKind::CrossBuildSimilarity,
                origin: format!("rustone-matcher/{:?}", e.kind),
                address: candidate.address,
                method: format!("{:?}, {:?}", e.kind, e.strength),
                description: e.detail.clone(),
                validation,
                reasons: if supporting {
                    vec![]
                } else {
                    vec![e.detail.clone()]
                },
                dependencies: vec![root],
            })?);
        }
    }
    Ok(ids)
}
