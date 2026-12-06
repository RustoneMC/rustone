//! The decision rules (stage 5). Everything is explicit; nothing is learned at run time.
//!
//! A candidate is **not** accepted for being first. In order:
//!
//! 1. A fatal contradiction ([`constraints`](crate::constraints)) → `Rejected`.
//! 2. Identical bytes: unique in the target (and not duplicated in the source) → `ExactBytes`;
//!    otherwise `Ambiguous` — duplicated code is common (identical code folding, templates).
//! 3. Too little comparable information (low coverage, or a tiny function with no shared anchor)
//!    → `InsufficientEvidence`.
//! 4. Best score under `accept` → `NoMatch`.
//! 5. A second candidate within `margin` of the best, or one that is structurally identical to
//!    it → `Ambiguous` for all of them. Several equally plausible answers are reported, not
//!    resolved.
//! 6. Otherwise `Candidate`; `StrongCandidate` additionally needs the strong threshold, at least
//!    two *independent observations* (code, lexical, loader, type, graph), no moderate or worse
//!    contradiction and no failed reciprocity.
//!
//! Scores order candidates. They are not probabilities and are never shown as such.

use rustone_semantic::FingerprintHash;

use crate::calibration::MatchConfig;
use crate::candidate::{
    AnalysisCompleteness, FunctionId, MatchDecision, MatchEvidence, MatchSimilarity, Strength,
};
use crate::constraints::{has_at_least, has_fatal, independent_observations};

#[derive(Debug, Clone)]
pub struct Scored {
    pub function: FunctionId,
    pub address: u64,
    pub len: u32,
    pub instructions: u32,
    pub similarity: MatchSimilarity,
    pub completeness: AnalysisCompleteness,
    pub supporting: Vec<MatchEvidence>,
    pub contradictory: Vec<MatchEvidence>,
    /// Bytes confirmed equal to the query's.
    pub exact: bool,
    /// Structural identity key: (normalized instructions, CFG). Equal keys are interchangeable
    /// as far as the model can tell.
    pub twin_key: (FingerprintHash, FingerprintHash),
    pub reciprocal: Option<bool>,
}

#[derive(Debug, Clone, Copy)]
pub struct RankInput {
    pub query_instructions: u32,
    /// Copies of the query's bytes in the source build, when the source is indexed.
    pub source_copies: Option<usize>,
}

pub struct Ranked {
    pub decisions: Vec<(MatchDecision, Vec<String>)>,
    /// Score of the best surviving candidate minus the next one.
    pub margin: Option<f64>,
}

pub fn order(v: &mut [Scored]) {
    v.sort_by(|a, b| {
        b.exact
            .cmp(&a.exact)
            .then(b.similarity.score.total_cmp(&a.similarity.score))
            .then(a.function.cmp(&b.function))
    });
}

pub fn decide(v: &[Scored], cfg: &MatchConfig, inp: RankInput) -> Ranked {
    let t = &cfg.thresholds;
    let mut out: Vec<(MatchDecision, Vec<String>)> = v
        .iter()
        .map(|_| (MatchDecision::NoMatch, vec!["outranked".to_string()]))
        .collect();
    if v.is_empty() {
        return Ranked {
            decisions: out,
            margin: None,
        };
    }
    let mut alive: Vec<usize> = Vec::new();
    for (i, s) in v.iter().enumerate() {
        if has_fatal(&s.contradictory) {
            let why = s
                .contradictory
                .iter()
                .find(|e| e.strength == Strength::Fatal)
                .map_or(String::new(), |e| e.detail.clone());
            out[i] = (
                MatchDecision::Rejected,
                vec![format!("fatal contradiction: {why}")],
            );
        } else {
            alive.push(i);
        }
    }
    let margin = match alive.as_slice() {
        [a, b, ..] => Some(v[*a].similarity.score - v[*b].similarity.score),
        _ => None,
    };
    if alive.is_empty() {
        return Ranked {
            decisions: out,
            margin,
        };
    }
    // 2. identical bytes
    let exact: Vec<usize> = alive.iter().copied().filter(|&i| v[i].exact).collect();
    if !exact.is_empty() {
        let dup_src = inp.source_copies.is_some_and(|c| c > 1);
        if exact.len() == 1 && !dup_src {
            out[exact[0]] = (
                MatchDecision::ExactBytes,
                vec!["the bytes are equal and unique in both builds; this says nothing about logical identity or behaviour".into()],
            );
        } else {
            for &i in &exact {
                out[i] = (
                    MatchDecision::Ambiguous,
                    vec![format!(
                        "identical bytes: {} copies in the target, {} in the source",
                        exact.len(),
                        inp.source_copies
                            .map_or("unknown".to_string(), |c| c.to_string())
                    )],
                );
            }
        }
        return Ranked {
            decisions: out,
            margin,
        };
    }
    let top = alive[0];
    let s = &v[top];
    let score = s.similarity.score;
    let tiny = inp.query_instructions.min(s.instructions) < t.min_instructions;
    let anchored = s.supporting.iter().any(|e| {
        matches!(
            e.kind,
            crate::candidate::MatchEvidenceKind::StringAnchor
                | crate::candidate::MatchEvidenceKind::VtableMatch
                | crate::candidate::MatchEvidenceKind::RttiMatch
        )
    });
    let low_cov = s.similarity.coverage < t.min_coverage;
    if score < t.accept {
        out[top] = if low_cov || tiny {
            (
                MatchDecision::InsufficientEvidence,
                vec![format!(
                    "best score {score:.2} below {:.2} with {} comparable evidence",
                    t.accept,
                    if low_cov {
                        "little"
                    } else {
                        "tiny functions and little"
                    }
                )],
            )
        } else if score < t.reject {
            (
                MatchDecision::NoMatch,
                vec![format!("best score {score:.2} is below {:.2}", t.reject)],
            )
        } else {
            (
                MatchDecision::NoMatch,
                vec![format!(
                    "best score {score:.2} is below the acceptance threshold {:.2}",
                    t.accept
                )],
            )
        };
        return Ranked {
            decisions: out,
            margin,
        };
    }
    if low_cov || (tiny && !anchored) {
        out[top] = (
            MatchDecision::InsufficientEvidence,
            vec![if low_cov {
                format!(
                    "only {:.0}% of the comparable weight is available",
                    s.similarity.coverage * 100.0
                )
            } else {
                format!(
                    "functions of {} and {} instructions with no rare shared anchor",
                    inp.query_instructions, s.instructions
                )
            }],
        );
        return Ranked {
            decisions: out,
            margin,
        };
    }
    let close: Vec<usize> = alive[1..]
        .iter()
        .copied()
        .filter(|&j| {
            let o = &v[j];
            (score - o.similarity.score < t.margin && o.similarity.score >= t.accept)
                || (o.twin_key == s.twin_key && o.twin_key.0 != FingerprintHash::ZERO)
        })
        .collect();
    if !close.is_empty() {
        let reason = |i: usize| {
            if v[i].twin_key == s.twin_key && s.twin_key.0 != FingerprintHash::ZERO {
                "structurally identical to another candidate (duplicate, wrapper or template instance)".to_string()
            } else {
                format!("within {:.2} of the best score {score:.2}", t.margin)
            }
        };
        out[top] = (
            MatchDecision::Ambiguous,
            vec![format!(
                "{} other candidate(s) cannot be told apart",
                close.len()
            )],
        );
        for &j in &close {
            out[j] = (MatchDecision::Ambiguous, vec![reason(j)]);
        }
        return Ranked {
            decisions: out,
            margin,
        };
    }
    let obs = independent_observations(&s.supporting);
    let soft = has_at_least(&s.contradictory, Strength::Moderate);
    let strong = score >= t.strong && obs >= 2 && !soft && s.reciprocal != Some(false);
    let mut reasons = vec![format!(
        "score {score:.2}, {obs} independent observation(s), margin {}",
        margin.map_or("n/a".into(), |m| format!("{m:.2}"))
    )];
    if soft {
        reasons.push("a moderate contradiction prevents a strong decision".into());
    }
    if s.reciprocal == Some(false) {
        reasons.push("the opposite direction prefers a different function".into());
    }
    out[top] = (
        if strong {
            MatchDecision::StrongCandidate
        } else {
            MatchDecision::Candidate
        },
        reasons,
    );
    Ranked {
        decisions: out,
        margin,
    }
}
