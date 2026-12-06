use rustone_core::Sha256Hex;

use crate::*;

fn sha(c: char) -> Sha256Hex {
    Sha256Hex::parse(&c.to_string().repeat(64)).unwrap()
}

fn ev(kind: EvidenceKind, addr: u64, v: Validation, deps: &[EvidenceId]) -> NewEvidence {
    NewEvidence {
        kind,
        origin: "test".into(),
        address: addr,
        method: "m".into(),
        description: "d".into(),
        validation: v,
        reasons: vec!["because".into()],
        dependencies: deps.to_vec(),
    }
}

fn add(
    s: &mut EvidenceSet,
    kind: EvidenceKind,
    addr: u64,
    v: Validation,
    deps: &[EvidenceId],
) -> EvidenceId {
    s.add(ev(kind, addr, v, deps)).unwrap()
}

use EvidenceKind::*;
use Validation::*;

#[test]
fn independence_comes_from_the_dependency_graph() {
    let mut s = EvidenceSet::new(sha('a'));
    let a = add(&mut s, StringReference, 1, Accepted, &[]);
    let b = add(&mut s, StringReference, 1, Accepted, &[]);
    let d1 = add(&mut s, DirectCaller, 1, Accepted, &[a]);
    let d2 = add(&mut s, DirectCallee, 1, Accepted, &[a]);
    let d3 = add(&mut s, DirectCaller, 1, Accepted, &[a, b]);
    assert!(s.independent(a, b));
    assert!(!s.independent(a, d1), "derived from a");
    assert!(!s.independent(d1, d2), "both rest on a");
    assert!(s.independent(d1, b));
    assert!(!s.independent(d3, a) && !s.independent(d3, b));
    assert_eq!(s.roots(d3).len(), 2);
    assert_eq!(
        s.independent_support(&[a, d1, d2]),
        1,
        "three facts, one observation"
    );
    assert_eq!(s.independent_support(&[a, b]), 2);
    assert_eq!(s.independent_support(&[d1, b]), 2);
    assert!(!s.independent(a, a));
}

#[test]
fn validating_and_rejected_evidence_never_supports() {
    let mut s = EvidenceSet::new(sha('a'));
    let f = add(&mut s, FunctionBoundary, 1, Accepted, &[]);
    let i = add(&mut s, InstructionProperty, 1, Accepted, &[]);
    let r = add(&mut s, StringReference, 1, Rejected, &[]);
    let n = add(&mut s, StringReference, 1, Inconclusive, &[]);
    assert_eq!(s.independent_support(&[f, i, r, n]), 0);
    assert!(
        !FunctionBoundary.identifies()
            && !InstructionProperty.identifies()
            && StringReference.identifies()
    );
}

#[test]
fn dependencies_must_exist_and_foreign_executables_are_refused() {
    let mut s = EvidenceSet::new(sha('a'));
    assert!(
        s.add(ev(StringReference, 1, Accepted, &[EvidenceId(7)]))
            .is_err()
    );
    let other = EvidenceSet::new(sha('b'));
    assert!(
        s.import(&other).is_err(),
        "evidence of another build must never be merged"
    );
    assert!(s.import(&EvidenceSet::new(sha('a'))).is_ok());
    let id = add(&mut s, StringReference, 1, Accepted, &[]);
    assert_eq!(s.get(id).unwrap().executable, sha('a'));
}

fn claim(addr: u64, ids: &[EvidenceId]) -> Claim {
    Claim {
        address: addr,
        evidence: ids.to_vec(),
    }
}

#[test]
fn a_unique_candidate_is_verified_only_with_enough_independent_evidence() {
    let mut s = EvidenceSet::new(sha('a'));
    let f = add(&mut s, FunctionBoundary, 0x10, Accepted, &[]);
    let a = add(&mut s, StringReference, 0x10, Accepted, &[]);
    let d = add(&mut s, DirectCaller, 0x10, Accepted, &[a]);
    let b = add(&mut s, RttiType, 0x10, Accepted, &[]);
    let c = Criteria::default();
    let one = decide(&s, &[claim(0x10, &[f, a])], &c);
    assert_eq!(
        one.verdict,
        Verdict::Candidate {
            address: 0x10,
            have: 1,
            need: 2,
            families: 1,
            need_families: 2
        }
    );
    let derived = decide(&s, &[claim(0x10, &[f, a, d])], &c);
    assert_eq!(
        derived.verdict,
        Verdict::Candidate {
            address: 0x10,
            have: 1,
            need: 2,
            families: 1,
            need_families: 2
        },
        "a derived fact adds nothing"
    );
    let two = decide(&s, &[claim(0x10, &[f, a, d, b])], &c);
    assert_eq!(two.verdict, Verdict::Verified { address: 0x10 });
    let lax = Criteria {
        min_independent: 1,
        min_families: 1,
        ..c
    };
    assert_eq!(
        decide(&s, &[claim(0x10, &[f, a])], &lax).verdict,
        Verdict::Verified { address: 0x10 }
    );
}

#[test]
fn ambiguity_is_the_default_outcome_for_several_survivors() {
    let mut s = EvidenceSet::new(sha('a'));
    let f1 = add(&mut s, FunctionBoundary, 1, Accepted, &[]);
    let f2 = add(&mut s, FunctionBoundary, 2, Accepted, &[]);
    let a1 = add(&mut s, StringReference, 1, Accepted, &[]);
    let a2 = add(&mut s, StringReference, 2, Accepted, &[]);
    let b2 = add(&mut s, BytePattern, 2, Accepted, &[]);
    let claims = [claim(1, &[f1, a1]), claim(2, &[f2, a2, b2])];
    let strict = decide(&s, &claims, &Criteria::default());
    assert_eq!(
        strict.verdict,
        Verdict::Ambiguous {
            addresses: vec![1, 2]
        },
        "address 2 has more support, but reject_ambiguous forbids picking"
    );
    assert_eq!(strict.support, vec![(1, 1), (2, 2)]);
    let lax = Criteria {
        reject_ambiguous: false,
        ..Criteria::default()
    };
    assert_eq!(
        decide(&s, &claims, &lax).verdict,
        Verdict::Verified { address: 2 }
    );
    // equal support stays ambiguous even when picking is allowed
    let tie = [claim(1, &[f1, a1]), claim(2, &[f2, a2])];
    assert!(matches!(
        decide(&s, &tie, &lax).verdict,
        Verdict::Ambiguous { .. }
    ));
}

#[test]
fn contradicting_or_missing_validation_rejects_the_claim() {
    let mut s = EvidenceSet::new(sha('a'));
    let a = add(&mut s, StringReference, 1, Accepted, &[]);
    let b = add(&mut s, BytePattern, 1, Accepted, &[]);
    let nofn = decide(&s, &[claim(1, &[a, b])], &Criteria::default());
    assert_eq!(nofn.verdict, Verdict::Rejected);
    assert!(nofn.dropped[0].1.contains("function-boundary"));
    let bad = add(&mut s, FunctionBoundary, 1, Rejected, &[]);
    let d = decide(&s, &[claim(1, &[a, b, bad])], &Criteria::default());
    assert_eq!(d.verdict, Verdict::Rejected);
    assert!(d.dropped[0].1.contains("rejected: because"));
    // A rejected claim does not poison a different, valid one.
    let f2 = add(&mut s, FunctionBoundary, 2, Accepted, &[]);
    let a2 = add(&mut s, StringReference, 2, Accepted, &[]);
    let b2 = add(&mut s, RttiType, 2, Accepted, &[]);
    let d = decide(
        &s,
        &[claim(1, &[a, b, bad]), claim(2, &[f2, a2, b2])],
        &Criteria::default(),
    );
    assert_eq!(d.verdict, Verdict::Verified { address: 2 });
    assert_eq!(d.dropped.len(), 1);
    // No boundary requirement: the unvalidated claim stands on identification alone.
    let c = Criteria {
        require_function_boundary: false,
        ..Criteria::default()
    };
    assert_eq!(
        decide(&s, &[claim(1, &[a, b])], &c).verdict,
        Verdict::Verified { address: 1 }
    );
}

#[test]
fn no_claims_is_no_evidence_not_rejection() {
    let s = EvidenceSet::new(sha('a'));
    assert_eq!(
        decide(&s, &[], &Criteria::default()).verdict,
        Verdict::NoEvidence
    );
}

#[test]
fn duplicate_claims_for_one_address_collapse() {
    let mut s = EvidenceSet::new(sha('a'));
    let f = add(&mut s, FunctionBoundary, 1, Accepted, &[]);
    let a = add(&mut s, StringReference, 1, Accepted, &[]);
    let b = add(&mut s, BytePattern, 1, Accepted, &[]);
    let d = decide(
        &s,
        &[claim(1, &[f, a]), claim(1, &[f, a, b])],
        &Criteria::default(),
    );
    assert_eq!(
        d.verdict,
        Verdict::Verified { address: 1 },
        "the evidence of both claims is pooled: two independent observations"
    );
    assert_eq!(d.support, vec![(1, 2)]);
}

#[test]
fn several_observations_of_one_kind_are_not_enough_to_verify() {
    let mut s = EvidenceSet::new(sha('a'));
    let f = add(&mut s, FunctionBoundary, 0x10, Accepted, &[]);
    let s1 = add(&mut s, StringReference, 0x10, Accepted, &[]);
    let s2 = add(&mut s, StringReference, 0x10, Accepted, &[]);
    let s3 = add(&mut s, StringReference, 0x10, Accepted, &[]);
    let c = Criteria::default();
    // three independent observations, but all of them text in the function
    assert_eq!(s.independent_support(&[s1, s2, s3]), 3);
    assert_eq!(s.independent_families(&[s1, s2, s3]), 1);
    let d = decide(&s, &[claim(0x10, &[f, s1, s2, s3])], &c);
    assert_eq!(
        d.verdict,
        Verdict::Candidate {
            address: 0x10,
            have: 3,
            need: 2,
            families: 1,
            need_families: 2
        }
    );
    // add an observation of another kind: verified
    let t = add(&mut s, RttiType, 0x10, Accepted, &[]);
    assert_eq!(
        decide(&s, &[claim(0x10, &[f, s1, s2, t])], &c).verdict,
        Verdict::Verified { address: 0x10 }
    );
    // a derived fact inherits the families of the observations it rests on, not its own kind
    let caller = add(&mut s, DirectCaller, 0x10, Accepted, &[t]);
    assert_eq!(s.independent_families(&[caller]), 1);
    assert_eq!(s.independent_families(&[s1, caller]), 2);
    // inconclusive evidence contributes nothing, so it cannot supply a second family either
    let weak = add(&mut s, Relocation, 0x10, Validation::Inconclusive, &[]);
    assert_eq!(s.independent_families(&[s1, weak]), 1);
}

#[test]
fn cross_build_similarity_is_recorded_but_never_identifies() {
    let mut set = EvidenceSet::new(sha('a'));
    let boundary = set
        .add(NewEvidence {
            kind: EvidenceKind::FunctionBoundary,
            origin: "t".into(),
            address: 0x1000,
            method: "t".into(),
            description: "d".into(),
            validation: Validation::Accepted,
            reasons: vec![],
            dependencies: vec![],
        })
        .unwrap();
    let mut ids = vec![boundary];
    for _ in 0..4 {
        ids.push(
            set.add(NewEvidence {
                kind: EvidenceKind::CrossBuildSimilarity,
                origin: "matcher".into(),
                address: 0x1000,
                method: "t".into(),
                description: "d".into(),
                validation: Validation::Accepted,
                reasons: vec![],
                dependencies: vec![],
            })
            .unwrap(),
        );
    }
    assert!(!EvidenceKind::CrossBuildSimilarity.identifies());
    assert_eq!(set.independent_support(&ids), 0);
    assert_eq!(set.independent_families(&ids), 0);
    let d = decide(
        &set,
        &[Claim {
            address: 0x1000,
            evidence: ids,
        }],
        &Criteria::default(),
    );
    assert!(!matches!(d.verdict, Verdict::Verified { .. }), "{d:?}");
}
