use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rustone_evidence::{Claim, Criteria, EvidenceKind, EvidenceSet, Verdict, decide};
use rustone_semantic::FingerprintHash;

use crate::calibration::{MatchConfig, Thresholds};
use crate::candidate::*;
use crate::corpus::{Loaded, SOURCE_FLAGS, load};
use crate::ranking::{RankInput, Scored, decide as rank_decide, order};
use crate::similarity::{banded_edit_similarity, multiset_ratio, weighted_jaccard};
use crate::{
    BuildView, ContextSeeds, DeepCache, FunctionMatcher, MatchReport, Matcher, PropagationParams,
    SeedOrigin, TargetIndex,
};

const ADV: &str = "matcher_adversarial.c";

fn pair(flags: &[&'static str]) -> Option<(Loaded, Loaded)> {
    Some((load("A", ADV, SOURCE_FLAGS)?, load("B", ADV, flags)?))
}

// ---- primitives -------------------------------------------------------------------------

#[test]
fn multiset_ratio_counts_multiplicity() {
    assert_eq!(multiset_ratio(&[(1, 2), (2, 2)], &[(1, 2), (2, 2)]), 1.0);
    assert_eq!(multiset_ratio(&[(1, 4)], &[(1, 2)]), 0.5);
    assert_eq!(multiset_ratio(&[(1, 1)], &[(2, 1)]), 0.0);
    assert_eq!(multiset_ratio(&[], &[]), 0.0);
}

#[test]
fn a_rare_item_weighs_more_than_a_common_one() {
    // item 1 is shared, item 2 differs. When the differing item is the rare one the similarity is lower.
    let w_rare_diff = |h: u64| if h == 2 || h == 3 { 10.0 } else { 1.0 };
    let w_common_diff = |h: u64| if h == 2 || h == 3 { 0.1 } else { 1.0 };
    let a = weighted_jaccard(&[1, 2], &[1, 3], w_rare_diff);
    let b = weighted_jaccard(&[1, 2], &[1, 3], w_common_diff);
    assert!(a < b, "{a} {b}");
}

#[test]
fn edit_distance_is_normalised_and_budgeted() {
    let a: Vec<u16> = (0..100).collect();
    let mut b = a.clone();
    assert_eq!(banded_edit_similarity(&a, &b, 1_000_000), Some(1.0));
    b[50] = 999;
    let s = banded_edit_similarity(&a, &b, 1_000_000).unwrap();
    assert!((s - 0.99).abs() < 1e-9, "{s}");
    // a table over the cell budget is refused, not approximated
    assert_eq!(banded_edit_similarity(&a, &b, 10), None);
    // very different lengths still compare
    assert!(banded_edit_similarity(&a, &a[..10], 1_000_000).unwrap() < 0.2);
}

// ---- decision rules on synthetic candidates ------------------------------------------------

fn sim(score: f64, coverage: f64) -> MatchSimilarity {
    MatchSimilarity {
        components: vec![],
        score,
        coverage,
        intrinsic_score: score,
    }
}

fn ev(kind: MatchEvidenceKind, s: Strength) -> MatchEvidence {
    MatchEvidence {
        kind,
        strength: s,
        detail: "t".into(),
    }
}

fn scored(id: u32, score: f64, instr: u32) -> Scored {
    Scored {
        function: id,
        address: 0x1000 + u64::from(id),
        len: 100,
        instructions: instr,
        similarity: sim(score, 0.9),
        completeness: AnalysisCompleteness {
            query: rustone_semantic::Completeness::CompleteWithinModel,
            candidate: rustone_semantic::Completeness::CompleteWithinModel,
        },
        supporting: vec![
            ev(
                MatchEvidenceKind::NormalizedInstructionMatch,
                Strength::Moderate,
            ),
            ev(MatchEvidenceKind::StringAnchor, Strength::Moderate),
        ],
        contradictory: vec![],
        exact: false,
        twin_key: (FingerprintHash::ZERO, FingerprintHash::ZERO),
        reciprocal: None,
    }
}

fn inp() -> RankInput {
    RankInput {
        query_instructions: 40,
        source_copies: None,
    }
}

fn decisions(v: &mut [Scored]) -> Vec<MatchDecision> {
    order(v);
    rank_decide(v, &MatchConfig::default(), inp())
        .decisions
        .into_iter()
        .map(|d| d.0)
        .collect()
}

#[test]
fn a_clear_winner_is_a_candidate_and_two_observations_make_it_strong() {
    let mut v = vec![scored(1, 0.90, 40), scored(2, 0.50, 40)];
    assert_eq!(decisions(&mut v)[0], MatchDecision::StrongCandidate);
    let mut v = vec![scored(1, 0.60, 40), scored(2, 0.30, 40)];
    assert_eq!(decisions(&mut v)[0], MatchDecision::Candidate);
}

#[test]
fn one_observation_is_never_strong() {
    let mut v = vec![scored(1, 0.95, 40), scored(2, 0.40, 40)];
    v[0].supporting = vec![
        ev(
            MatchEvidenceKind::NormalizedInstructionMatch,
            Strength::Strong,
        ),
        ev(MatchEvidenceKind::CfgMatch, Strength::Strong),
        ev(MatchEvidenceKind::DataFlowMatch, Strength::Strong),
    ];
    // normalized instructions, CFG and dataflow are all the same observation: the code
    assert_eq!(decisions(&mut v)[0], MatchDecision::Candidate);
}

#[test]
fn close_candidates_are_ambiguous_not_resolved() {
    let mut v = vec![scored(1, 0.80, 40), scored(2, 0.78, 40), scored(3, 0.2, 40)];
    let d = decisions(&mut v);
    assert_eq!(d[0], MatchDecision::Ambiguous);
    assert_eq!(d[1], MatchDecision::Ambiguous);
    assert_eq!(d[2], MatchDecision::NoMatch);
}

#[test]
fn structurally_identical_candidates_are_ambiguous_whatever_the_margin() {
    let key = (FingerprintHash([1; 16]), FingerprintHash([2; 16]));
    let mut a = scored(1, 0.90, 40);
    let mut b = scored(2, 0.50, 40);
    a.twin_key = key;
    b.twin_key = key;
    let mut v = vec![a, b];
    assert_eq!(decisions(&mut v)[0], MatchDecision::Ambiguous);
}

#[test]
fn a_fatal_contradiction_rejects_even_the_best_score() {
    let mut a = scored(1, 0.99, 40);
    a.contradictory = vec![ev(MatchEvidenceKind::StructuralConflict, Strength::Fatal)];
    let mut v = vec![a, scored(2, 0.60, 40)];
    let d = decisions(&mut v);
    // the rejected one is dropped from the contest; the other is judged on its own
    assert!(d.contains(&MatchDecision::Rejected));
    assert!(d.contains(&MatchDecision::Candidate));
    let mut only = vec![{
        let mut x = scored(1, 0.99, 40);
        x.contradictory = vec![ev(MatchEvidenceKind::StructuralConflict, Strength::Fatal)];
        x
    }];
    assert_eq!(decisions(&mut only), vec![MatchDecision::Rejected]);
}

#[test]
fn tiny_functions_without_an_anchor_are_insufficient_evidence() {
    let mut a = scored(1, 0.95, 3);
    a.supporting = vec![ev(
        MatchEvidenceKind::NormalizedInstructionMatch,
        Strength::Strong,
    )];
    let mut v = vec![a];
    assert_eq!(decisions(&mut v), vec![MatchDecision::InsufficientEvidence]);
}

#[test]
fn low_coverage_is_insufficient_evidence_and_low_score_is_no_match() {
    let mut a = scored(1, 0.9, 40);
    a.similarity.coverage = 0.1;
    assert_eq!(
        decisions(&mut [a]),
        vec![MatchDecision::InsufficientEvidence]
    );
    assert_eq!(
        decisions(&mut [scored(1, 0.1, 40)]),
        vec![MatchDecision::NoMatch]
    );
    assert_eq!(decisions(&mut []), Vec::<MatchDecision>::new());
}

#[test]
fn failed_reciprocity_blocks_strong() {
    let mut a = scored(1, 0.95, 40);
    a.reciprocal = Some(false);
    assert_eq!(
        decisions(&mut [a, scored(2, 0.2, 40)])[0],
        MatchDecision::Candidate
    );
}

#[test]
fn identical_bytes_are_exact_only_when_unique() {
    let mut a = scored(1, 0.3, 40);
    a.exact = true;
    let r = rank_decide(&[a.clone()], &MatchConfig::default(), inp());
    assert_eq!(r.decisions[0].0, MatchDecision::ExactBytes);
    let mut b = scored(2, 0.3, 40);
    b.exact = true;
    let r = rank_decide(&[a.clone(), b], &MatchConfig::default(), inp());
    assert!(r.decisions.iter().all(|d| d.0 == MatchDecision::Ambiguous));
    // duplicated in the source: many-to-one
    let r = rank_decide(
        &[a],
        &MatchConfig::default(),
        RankInput {
            query_instructions: 40,
            source_copies: Some(2),
        },
    );
    assert_eq!(r.decisions[0].0, MatchDecision::Ambiguous);
}

#[test]
fn thresholds_are_the_calibrated_ones_and_a_margin_floor_exists() {
    let t = Thresholds::default();
    assert!(t.margin >= 0.05, "the margin floor is a design rule");
    assert!(t.strong > t.accept && t.accept > t.reject);
}

// ---- evidence engine ----------------------------------------------------------------------

#[test]
fn similarity_evidence_never_verifies_and_a_fatal_one_drops_the_claim() {
    let report = MatchReport {
        config_version: CONFIG_VERSION,
        query: 1,
        query_address: 0x10,
        query_instructions: 10,
        query_completeness: rustone_semantic::Completeness::CompleteWithinModel,
        decision: MatchDecision::StrongCandidate,
        margin: Some(0.5),
        stages: Default::default(),
        anchors: Default::default(),
        candidates: vec![],
        retrieved: vec![],
        analysed: vec![],
        source_copies: None,
        timings_us: Default::default(),
        notes: vec![],
    };
    let mk = |fatal: bool| MatchCandidate {
        function: 2,
        address: 0x2000,
        len: 10,
        similarity: sim(0.99, 1.0),
        completeness: AnalysisCompleteness {
            query: rustone_semantic::Completeness::Partial,
            candidate: rustone_semantic::Completeness::Partial,
        },
        supporting_evidence: vec![
            ev(MatchEvidenceKind::StringAnchor, Strength::Strong),
            ev(
                MatchEvidenceKind::NormalizedInstructionMatch,
                Strength::Strong,
            ),
            ev(MatchEvidenceKind::RttiMatch, Strength::Strong),
        ],
        contradictory_evidence: if fatal {
            vec![ev(MatchEvidenceKind::StructuralConflict, Strength::Fatal)]
        } else {
            vec![]
        },
        reciprocal: Some(true),
        decision: MatchDecision::StrongCandidate,
        reasons: vec![],
    };
    let sha = rustone_core::Sha256Hex::parse(&"a".repeat(64)).unwrap();
    for fatal in [false, true] {
        let mut set = EvidenceSet::new(sha.clone());
        let boundary = set
            .add(rustone_evidence::NewEvidence {
                kind: EvidenceKind::FunctionBoundary,
                origin: "t".into(),
                address: 0x2000,
                method: "t".into(),
                description: "t".into(),
                validation: rustone_evidence::Validation::Accepted,
                reasons: vec![],
                dependencies: vec![],
            })
            .unwrap();
        let mut ids =
            crate::integration::record_candidate(&mut set, &report, &mk(fatal), "v1").unwrap();
        ids.push(boundary);
        assert!(
            set.all()
                .iter()
                .filter(|e| e.kind == EvidenceKind::CrossBuildSimilarity)
                .all(|e| e.dependencies.len() <= 1)
        );
        let d = decide(
            &set,
            &[Claim {
                address: 0x2000,
                evidence: ids,
            }],
            &Criteria::default(),
        );
        assert!(
            !matches!(d.verdict, Verdict::Verified { .. }),
            "similarity verified a symbol: {d:?}"
        );
        if fatal {
            assert_eq!(d.verdict, Verdict::Rejected, "{d:?}");
        }
    }
}

// ---- on compiled code ---------------------------------------------------------------------

fn run_all(a: &Loaded, b: &Loaded, cfg: &MatchConfig) -> Vec<(String, MatchReport, Option<u32>)> {
    let (sv, six, tix) = (
        a.view(),
        TargetIndex::build(a.view()),
        TargetIndex::build(b.view()),
    );
    let m = Matcher::new(&sv, &tix).with_source_index(&six);
    let mut names: Vec<_> = a
        .names
        .iter()
        .filter(|(n, _)| n.starts_with("adv_"))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|(n, &q)| {
            (
                n.clone(),
                m.match_function(q, &tix, cfg).unwrap(),
                b.names.get(n).copied(),
            )
        })
        .collect()
}

#[test]
fn adversarial_pairs_are_never_accepted_as_each_other() {
    for flags in [
        &["-O1", "-fno-pie", "-no-pie"][..],
        &["-O3", "-fno-pie", "-no-pie"],
        &["-O2"],
    ] {
        let Some((a, b)) = pair(flags) else { return };
        let cfg = MatchConfig::default();
        for (name, r, truth) in run_all(&a, &b, &cfg) {
            let accepted = matches!(
                r.decision,
                MatchDecision::ExactBytes
                    | MatchDecision::Candidate
                    | MatchDecision::StrongCandidate
            );
            if accepted {
                assert_eq!(
                    r.best().map(|c| c.function),
                    truth,
                    "{name} with {flags:?} was accepted as the wrong function:\n{}",
                    r.render(3)
                );
            }
        }
    }
}

#[test]
fn duplicates_are_reported_as_ambiguous_with_both_copies() {
    let Some((a, b)) = pair(&["-O2", "-fno-pie", "-no-pie"]) else {
        return;
    };
    for (name, r, _) in run_all(&a, &b, &MatchConfig::default()) {
        if name == "adv_dup_a" || name == "adv_dup_b" {
            assert_eq!(
                r.decision,
                MatchDecision::Ambiguous,
                "{name}\n{}",
                r.render(3)
            );
            assert!(r.source_copies.is_some_and(|c| c >= 2));
        }
    }
}

#[test]
fn identical_builds_give_exact_bytes_for_unique_functions() {
    let Some((a, b)) = pair(SOURCE_FLAGS) else {
        return;
    };
    let mut exact = 0;
    for (name, r, truth) in run_all(&a, &b, &MatchConfig::default()) {
        if r.decision == MatchDecision::ExactBytes {
            exact += 1;
            assert_eq!(r.best().map(|c| c.function), truth, "{name}");
        }
        assert!(
            r.decision != MatchDecision::NoMatch,
            "{name}: {:?}",
            r.decision
        );
    }
    assert!(exact >= 10, "{exact}");
}

#[test]
fn retrieval_finds_the_counterpart_without_the_exact_bytes_channel() {
    let Some((a, b)) = pair(&["-O3", "-fno-pie", "-no-pie"]) else {
        return;
    };
    let mut cfg = MatchConfig::default();
    cfg.budget.use_raw = false;
    let (mut found, mut total) = (0, 0);
    for (name, r, truth) in run_all(&a, &b, &cfg) {
        if let Some(t) = truth {
            total += 1;
            found += usize::from(r.retrieved.contains(&t));
            let _ = name;
        }
    }
    assert!(found * 100 >= total * 80, "{found}/{total}");
}

#[test]
fn the_index_never_enumerates_pairs_and_reports_ubiquitous_keys() {
    let Some((a, b)) = pair(SOURCE_FLAGS) else {
        return;
    };
    let (sv, tix) = (a.view(), TargetIndex::build(b.view()));
    let m = Matcher::new(&sv, &tix);
    let q = *a.names.get("adv_str_a").unwrap();
    let mut cfg = MatchConfig::default();
    cfg.budget.max_posting = 1; // every key with more than one function is "ubiquitous"
    let r = m.match_function(q, &tix, &cfg).unwrap();
    assert!(r.stages.keys_skipped_ubiquitous > 0);
    assert!(r.stages.retrieved as usize <= cfg.budget.max_candidates);
}

#[test]
fn budgets_top_k_and_cancellation_are_respected() {
    let Some((a, b)) = pair(&["-O3", "-fno-pie", "-no-pie"]) else {
        return;
    };
    let (sv, tix) = (a.view(), TargetIndex::build(b.view()));
    let m = Matcher::new(&sv, &tix);
    let q = *a.names.get("adv_cfg_a").unwrap();
    let mut cfg = MatchConfig::default();
    cfg.budget.top_k = 3;
    cfg.budget.max_deep = 5;
    let r = m.match_function(q, &tix, &cfg).unwrap();
    assert!(r.candidates.len() <= 3 && r.stages.deep_analysed <= 5);
    let cancel = Arc::new(AtomicBool::new(true));
    cfg.budget.cancel = Some(cancel);
    assert_eq!(
        m.match_function(q, &tix, &cfg).unwrap_err(),
        MatchError::Cancelled
    );
}

#[test]
fn a_foreign_configuration_version_and_unknown_functions_are_refused() {
    let Some((a, b)) = pair(SOURCE_FLAGS) else {
        return;
    };
    let (sv, tix) = (a.view(), TargetIndex::build(b.view()));
    let m = Matcher::new(&sv, &tix);
    let cfg = MatchConfig {
        version: 99,
        ..MatchConfig::default()
    };
    assert!(matches!(
        m.match_function(0, &tix, &cfg),
        Err(MatchError::ConfigVersion { .. })
    ));
    assert!(matches!(
        m.match_function(u32::MAX, &tix, &MatchConfig::default()),
        Err(MatchError::UnknownFunction(_))
    ));
}

#[test]
fn incompatible_fingerprint_schemas_are_rejected() {
    let Some((a, b)) = pair(SOURCE_FLAGS) else {
        return;
    };
    let (sv, tix) = (a.view(), TargetIndex::build(b.view()));
    let q = *a.names.get("adv_cfg_a").unwrap();
    let cfg = MatchConfig::default();
    let mut d1 = crate::similarity::deep(&sv, q, &cfg.semantic).unwrap();
    let d2 = crate::similarity::deep(&sv, q, &cfg.semantic).unwrap();
    d1.fp.schema_version = 77;
    let e = crate::similarity::compare_deep(&d1, &d2, &tix, &cfg, None, 1000).unwrap_err();
    assert!(matches!(e, MatchError::IncompatibleSchema { left: 77, .. }));
    let m = Matcher::new(&sv, &tix);
    assert!(matches!(
        m.retrieve_candidates(&d1.fp, MatchBudget::default()),
        Err(MatchError::IncompatibleSchema { .. })
    ));
}

#[test]
fn missing_features_are_reported_as_missing_not_as_a_match_or_a_mismatch() {
    let Some((a, b)) = pair(SOURCE_FLAGS) else {
        return;
    };
    let (sv, tix) = (a.view(), TargetIndex::build(b.view()));
    let m = Matcher::new(&sv, &tix);
    let r = m
        .match_function(
            *a.names.get("adv_cfg_a").unwrap(),
            &tix,
            &MatchConfig::default(),
        )
        .unwrap();
    let c = r.best().unwrap();
    let s = c.similarity.get(Component::Strings).unwrap();
    assert_eq!(
        s.availability,
        FeatureAvailability::Missing,
        "no strings on either side"
    );
    assert!(!s.contributed && s.similarity.is_none());
}

#[test]
fn matching_is_deterministic_and_the_index_does_not_depend_on_threads() {
    let Some((a, b)) = pair(&["-O3", "-fno-pie", "-no-pie"]) else {
        return;
    };
    let r1 = run_all(&a, &b, &MatchConfig::default());
    let r2 = run_all(&a, &b, &MatchConfig::default());
    for (x, y) in r1.iter().zip(&r2) {
        assert_eq!(
            serde_json::to_string(&x.1.candidates).unwrap(),
            serde_json::to_string(&y.1.candidates).unwrap(),
            "{}",
            x.0
        );
    }
    let build = |threads| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(|| TargetIndex::build(b.view()))
    };
    let (i1, i8) = (build(1), build(8));
    assert_eq!(i1.memory_bytes(), i8.memory_bytes());
    for f in 0..b.ft.functions.len() as u32 {
        assert_eq!(i1.strings_of(f), i8.strings_of(f));
        assert_eq!(i1.imms_of(f), i8.imms_of(f));
        assert_eq!(i1.raw_of(f), i8.raw_of(f));
    }
}

#[test]
fn context_from_matched_neighbours_is_used_but_cannot_create_a_match() {
    let Some((a, b)) = pair(&["-O3", "-fno-pie", "-no-pie"]) else {
        return;
    };
    let (sv, six, tix) = (
        a.view(),
        TargetIndex::build(a.view()),
        TargetIndex::build(b.view()),
    );
    let id = |l: &Loaded, n: &str| *l.names.get(n).unwrap();
    // seed: the leaf, supplied by the caller
    let mut seeds = ContextSeeds::new();
    seeds.insert(id(&a, "adv_leaf"), id(&b, "adv_leaf"), SeedOrigin::Given);
    let m = Matcher::new(&sv, &tix)
        .with_source_index(&six)
        .with_seeds(seeds.clone());
    let cfg = MatchConfig::default();
    let r = m.match_function(id(&a, "adv_mid"), &tix, &cfg).unwrap();
    assert!(r.stages.context_candidates > 0, "{}", r.render(2));
    let c = r.best().unwrap();
    assert!(
        c.similarity
            .get(Component::Context)
            .is_some_and(|x| x.contributed)
    );
    // propagation: depth limit, provenance rooted in seeds, no inferred pair of a seed itself
    let (all, rep) = m.propagate(
        &[(id(&a, "adv_leaf"), id(&b, "adv_leaf"), SeedOrigin::Given)],
        PropagationParams {
            max_depth: 2,
            max_iterations: 3,
            max_expansions: 50,
        },
        &cfg,
    );
    for inf in &rep.inferred {
        assert!(inf.depth <= 2);
        assert_eq!(
            inf.provenance.first().map(|p| p.0),
            Some(id(&a, "adv_leaf")),
            "provenance must start at a seed"
        );
        assert_ne!(inf.source, id(&a, "adv_leaf"));
        assert!(
            inf.intrinsic_score >= cfg.thresholds.accept,
            "inferred without resembling itself"
        );
    }
    assert!(!all.is_empty());
}

#[test]
fn inferred_pairs_are_not_context_for_further_inference() {
    let mut s = ContextSeeds::new();
    s.insert(1, 10, SeedOrigin::Inferred);
    s.insert(2, 20, SeedOrigin::Given);
    s.insert(3, 30, SeedOrigin::Anchor);
    assert_eq!(
        s.usable(1),
        None,
        "an inference must not support another inference"
    );
    assert_eq!(s.usable(2), Some(20));
    assert_eq!(s.usable(3), Some(30));
    assert_eq!(s.get(1), Some(10));
    assert_eq!(s.len(), 3);
}

#[test]
fn shared_cache_does_not_change_results() {
    let Some((a, b)) = pair(&["-O3", "-fno-pie", "-no-pie"]) else {
        return;
    };
    let (sv, six, tix) = (
        a.view(),
        TargetIndex::build(a.view()),
        TargetIndex::build(b.view()),
    );
    let cache = Arc::new(DeepCache::default());
    let m1 = Matcher::new(&sv, &tix)
        .with_source_index(&six)
        .with_cache(cache.clone());
    let m2 = Matcher::new(&sv, &tix).with_source_index(&six);
    let q = *a.names.get("adv_top").unwrap();
    let cfg = MatchConfig::default();
    let r1 = m1.match_function(q, &tix, &cfg).unwrap();
    let r1b = m1.match_function(q, &tix, &cfg).unwrap();
    let r2 = m2.match_function(q, &tix, &cfg).unwrap();
    assert!(!cache.is_empty());
    assert_eq!(
        serde_json::to_string(&r1.candidates).unwrap(),
        serde_json::to_string(&r2.candidates).unwrap()
    );
    assert_eq!(
        serde_json::to_string(&r1.candidates).unwrap(),
        serde_json::to_string(&r1b.candidates).unwrap()
    );
    let _ = BuildView::len;
}
