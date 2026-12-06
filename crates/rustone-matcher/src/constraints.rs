//! Evidence extraction and mandatory constraints (stage 5).
//!
//! A candidate is not accepted because it scored highest. It is accepted only when nothing in
//! this module refuses it. Supporting evidence is grouped by the *observation* it rests on
//! ([`Observation`]): the normalized-instruction, CFG, dataflow and field matches are all read
//! from the same code and count once.

use rustone_semantic::FamilyStatus;

use crate::anchors::{Anchor, AnchorKind, Rarity};
use crate::candidate::{
    Component, FeatureAvailability, MatchEvidence, MatchEvidenceKind, MatchSimilarity, Strength,
};
use crate::similarity::Deep;

fn sim_of(s: &MatchSimilarity, c: Component) -> Option<f64> {
    s.get(c).and_then(|x| match x.availability {
        FeatureAvailability::Available | FeatureAvailability::Partial => x.similarity,
        _ => None,
    })
}

pub struct Evidence {
    pub supporting: Vec<MatchEvidence>,
    pub contradictory: Vec<MatchEvidence>,
}

pub fn gather(
    q: &Deep,
    c: &Deep,
    sim: &MatchSimilarity,
    anchors: &[Anchor],
    context: Option<(f64, usize)>,
) -> Evidence {
    let mut sup = Vec::new();
    let mut con = Vec::new();
    let push = |v: &mut Vec<MatchEvidence>, kind, strength, detail: String| {
        v.push(MatchEvidence {
            kind,
            strength,
            detail,
        });
    };
    // ---- supporting ----
    if q.cheap.raw == c.cheap.raw && q.cheap.len == c.cheap.len {
        push(
            &mut sup,
            MatchEvidenceKind::RawBytesMatch,
            Strength::Strong,
            "identical bytes".into(),
        );
    }
    let cmp = q.fp.compare(&c.fp).ok();
    let family = |name: &str| {
        cmp.as_ref()
            .and_then(|x| x.families.iter().find(|f| f.family == name))
            .map(|f| f.status)
    };
    if family("instructions") == Some(FamilyStatus::Identical) {
        push(
            &mut sup,
            MatchEvidenceKind::NormalizedInstructionMatch,
            Strength::Strong,
            "identical normalized instruction fingerprint".into(),
        );
    } else if let Some(s) = sim_of(sim, Component::NormalizedNgrams).filter(|s| *s >= 0.8) {
        push(
            &mut sup,
            MatchEvidenceKind::NormalizedInstructionMatch,
            Strength::Moderate,
            format!("normalized 3-gram similarity {s:.2}"),
        );
    }
    if family("control_flow") == Some(FamilyStatus::Identical) {
        push(
            &mut sup,
            MatchEvidenceKind::CfgMatch,
            Strength::Moderate,
            "identical CFG fingerprint".into(),
        );
    } else if let Some(s) = sim_of(sim, Component::CfgShape).filter(|s| *s >= 0.85) {
        push(
            &mut sup,
            MatchEvidenceKind::CfgMatch,
            Strength::Weak,
            format!("CFG refinement similarity {s:.2}"),
        );
    }
    if family("dataflow") == Some(FamilyStatus::Identical) {
        push(
            &mut sup,
            MatchEvidenceKind::DataFlowMatch,
            Strength::Moderate,
            "identical dataflow fingerprint".into(),
        );
    }
    if let Some(s) = sim_of(sim, Component::Fields).filter(|s| *s >= 0.8) {
        let n = q.features.sets.get("data.fields").map_or(0, Vec::len);
        if n >= 2 {
            push(
                &mut sup,
                MatchEvidenceKind::FieldAccessMatch,
                Strength::Weak,
                format!("{n} field accesses, similarity {s:.2}"),
            );
        }
    }
    let shared = |kind: AnchorKind, set: &[u64]| -> Vec<&Anchor> {
        anchors
            .iter()
            .filter(|a| a.kind == kind && a.is_informative() && set.binary_search(&a.key).is_ok())
            .collect()
    };
    let ss = shared(AnchorKind::String, &c.cheap.strings);
    if !ss.is_empty() {
        let excl = ss.iter().filter(|a| a.rarity == Rarity::Exclusive).count();
        let st = if excl >= 2 {
            Strength::Strong
        } else {
            Strength::Moderate
        };
        push(
            &mut sup,
            MatchEvidenceKind::StringAnchor,
            st,
            format!(
                "{} rare string(s) shared, {excl} exclusive in the target",
                ss.len()
            ),
        );
    }
    let si = shared(AnchorKind::Import, &c.cheap.imports);
    if !si.is_empty() {
        push(
            &mut sup,
            MatchEvidenceKind::ImportAnchor,
            Strength::Weak,
            format!("{} rare import(s) shared", si.len()),
        );
    }
    let st = shared(AnchorKind::Type, &c.cheap.vt);
    if !st.is_empty() {
        push(
            &mut sup,
            MatchEvidenceKind::VtableMatch,
            Strength::Moderate,
            format!(
                "{} type anchor(s) (vtable installed / virtual slot) shared",
                st.len()
            ),
        );
        push(
            &mut sup,
            MatchEvidenceKind::RttiMatch,
            Strength::Moderate,
            "same typeinfo name behind the vtable".into(),
        );
    }
    if let Some((s, n)) = context {
        if s >= 0.5 {
            push(
                &mut sup,
                MatchEvidenceKind::CallGraphMatch,
                Strength::Weak,
                format!("{n} matched neighbour(s), agreement {s:.2}"),
            );
        } else {
            push(
                &mut con,
                MatchEvidenceKind::CallGraphMatch,
                Strength::Weak,
                format!("{n} matched neighbour(s), agreement only {s:.2}"),
            );
        }
    }
    // ---- contradictions ----
    let q_rare: Vec<&Anchor> = anchors
        .iter()
        .filter(|a| a.kind == AnchorKind::String && a.is_informative())
        .collect();
    let c_rare_only: usize = c
        .cheap
        .strings
        .iter()
        .filter(|h| q.cheap.strings.binary_search(h).is_err())
        .count();
    let shared_rare = q_rare
        .iter()
        .filter(|a| c.cheap.strings.binary_search(&a.key).is_ok())
        .count();
    if q_rare.len() >= 2 && shared_rare == 0 && c_rare_only >= 2 {
        con.push(MatchEvidence {
            kind: MatchEvidenceKind::StructuralConflict,
            strength: Strength::Fatal,
            detail: format!(
                "the query owns {} rare strings, none of them in the candidate, which references {c_rare_only} others",
                q_rare.len()
            ),
        });
    } else if !q_rare.is_empty() && shared_rare == 0 && !c.cheap.strings.is_empty() {
        con.push(MatchEvidence {
            kind: MatchEvidenceKind::StructuralConflict,
            strength: Strength::Moderate,
            detail: format!(
                "{} rare string(s) of the query are absent from the candidate",
                q_rare.len()
            ),
        });
    }
    let qt = anchors
        .iter()
        .filter(|a| a.kind == AnchorKind::Type && a.is_informative())
        .count();
    if qt > 0 && !c.cheap.vt.is_empty() && st.is_empty() {
        con.push(MatchEvidence {
            kind: MatchEvidenceKind::StructuralConflict,
            strength: Strength::Strong,
            detail: "both functions carry type anchors (vtable/virtual slot) and share none".into(),
        });
    }
    if q.atomic != c.atomic {
        con.push(MatchEvidence {
            kind: MatchEvidenceKind::StructuralConflict,
            strength: Strength::Weak,
            detail: "one side has atomic instructions and the other does not".into(),
        });
    }
    let (qk, ck) = (
        q.features.sets.get("data.constants").map_or(0, Vec::len),
        c.features.sets.get("data.constants").map_or(0, Vec::len),
    );
    if qk >= 3 && ck >= 3 && sim_of(sim, Component::Constants).is_some_and(|s| s == 0.0) {
        con.push(MatchEvidence {
            kind: MatchEvidenceKind::StructuralConflict,
            strength: Strength::Moderate,
            detail: format!("{qk} and {ck} distinctive constants, none in common"),
        });
    }
    if q.fp.control_flow.loops.abs_diff(c.fp.control_flow.loops) >= 2 {
        con.push(MatchEvidence {
            kind: MatchEvidenceKind::StructuralConflict,
            strength: Strength::Weak,
            detail: format!(
                "{} vs {} loops",
                q.fp.control_flow.loops, c.fp.control_flow.loops
            ),
        });
    }
    Evidence {
        supporting: sup,
        contradictory: con,
    }
}

/// Number of distinct observations (see [`crate::candidate::Observation`]) behind the supporting
/// evidence, counting each at most once and ignoring derived evidence.
pub fn independent_observations(ev: &[MatchEvidence]) -> usize {
    let mut seen = std::collections::BTreeSet::new();
    for e in ev {
        let o = e.kind.observation();
        if o != crate::candidate::Observation::Derived {
            seen.insert(o);
        }
    }
    seen.len()
}

pub fn has_fatal(ev: &[MatchEvidence]) -> bool {
    ev.iter().any(|e| e.strength == Strength::Fatal)
}

pub fn has_at_least(ev: &[MatchEvidence], s: Strength) -> bool {
    ev.iter().any(|e| e.strength >= s)
}
