//! Advanced function recovery on compiled fixtures. The ground truth is the unstripped twin's
//! symbol table; the engine only ever sees the stripped copy.
//! Fixtures are skipped without a compiler unless `RUSTONE_REQUIRE_FIXTURES=1`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustone_binary::Binary;
use rustone_core::testing::{Variant, build, without_unwind};
use rustone_functions::recovery::seeds::RecoveryInputs;
use rustone_functions::validation::{evaluate, truth_from_symbols};
use rustone_functions::{
    FunctionTable, RecoveryConfig, RecoveryReport, recover_advanced, recover_metadata_with,
};
use rustone_rtti::recover_rtti;

fn run(bin: &Binary, unwind: bool, cfg: RecoveryConfig) -> RecoveryReport {
    let base = recover_metadata_with(bin, unwind, false).unwrap();
    let (xrefs, _, _) = rustone_xrefs::build_index(bin, &base).unwrap();
    let rtti = recover_rtti(bin, &xrefs, &base);
    let mut inputs = RecoveryInputs {
        refs: rustone_xrefs::recovery_refs(&xrefs, bin),
        ..Default::default()
    };
    for v in &rtti.vtables {
        for s in &v.slots {
            inputs
                .vtable_slots
                .push(v.address_point + 8 * u64::from(s.index));
        }
    }
    recover_advanced(
        bin,
        &base,
        &inputs,
        &RecoveryConfig {
            use_unwind: unwind,
            ..cfg
        },
    )
    .unwrap()
}

fn foundation(bin: &Binary, unwind: bool) -> FunctionTable {
    let mut ft = recover_metadata_with(bin, unwind, false).unwrap();
    let (_, targets, _) = rustone_xrefs::build_index(bin, &ft).unwrap();
    ft.refine(bin, &targets);
    ft.classify_thunks(bin);
    ft
}

struct Case {
    twin: Binary,
    bin: Binary,
}

fn case(flags: &[&'static str], unwind: bool) -> Option<Case> {
    let b = build(&Variant::new("functions.cpp", flags))?;
    let twin = Binary::open(&b.unstripped).unwrap();
    let path = if unwind {
        b.stripped.clone()
    } else {
        without_unwind(&b).expect("objcopy")
    };
    let bin = Binary::open(&path).unwrap();
    assert!(
        bin.static_symbols().is_empty(),
        "the engine must see a stripped binary"
    );
    Some(Case { twin, bin })
}

const OPTS: [&str; 4] = ["-O0", "-O1", "-O2", "-O3"];

fn flags(o: &'static str, pie: bool) -> Vec<&'static str> {
    let mut f = vec![o];
    if !pie {
        f.extend(["-fno-pie", "-no-pie"]);
    }
    f
}

#[test]
fn with_unwind_the_advanced_engine_keeps_perfect_precision_recall_and_boundaries() {
    for o in OPTS {
        for pie in [true, false] {
            let Some(c) = case(&flags(o, pie), true) else {
                return;
            };
            let rep = run(&c.bin, true, RecoveryConfig::default());
            let m = evaluate(&c.bin, &rep.to_table(), &truth_from_symbols(&c.twin));
            assert_eq!(m.false_positives, 0, "{o} pie={pie}");
            assert_eq!(m.false_negatives, 0, "{o} pie={pie}");
            assert_eq!(m.boundary_wrong, 0, "{o} pie={pie}");
        }
    }
}

#[test]
fn without_unwind_precision_stays_high_and_recall_beats_foundation() {
    for o in OPTS {
        for pie in [true, false] {
            let Some(c) = case(&flags(o, pie), false) else {
                return;
            };
            let truth = truth_from_symbols(&c.twin);
            let adv = evaluate(
                &c.bin,
                &run(&c.bin, false, RecoveryConfig::default()).to_table(),
                &truth,
            );
            let base = evaluate(&c.bin, &foundation(&c.bin, false), &truth);
            assert!(
                adv.precision >= 0.99,
                "{o} pie={pie}: precision {}",
                adv.precision
            );
            assert!(
                adv.recall > base.recall,
                "{o} pie={pie}: {} vs {}",
                adv.recall,
                base.recall
            );
            assert_eq!(
                adv.boundary_wrong, 0,
                "{o} pie={pie}: a recovered length was wrong"
            );
        }
    }
}

#[test]
fn thunks_are_recovered_at_o0_and_o2_without_unproven_claims() {
    for (o, expect) in [("-O0", 6), ("-O2", 2)] {
        let Some(c) = case(&flags(o, true), false) else {
            return;
        };
        let m = evaluate(
            &c.bin,
            &run(&c.bin, false, RecoveryConfig::default()).to_table(),
            &truth_from_symbols(&c.twin),
        );
        assert_eq!(m.thunks_found, expect, "{o}");
        assert_eq!(
            m.thunks_claimed, m.thunks_claimed_true,
            "{o}: a thunk claim was wrong"
        );
    }
}

#[test]
fn the_report_is_deterministic_across_runs_and_thread_counts() {
    let Some(c) = case(&flags("-O2", true), false) else {
        return;
    };
    let a = run(&c.bin, false, RecoveryConfig::default());
    let b = run(&c.bin, false, RecoveryConfig::default());
    assert_eq!(a, b);
    for n in [1, 3] {
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build()
            .unwrap();
        let r = pool.install(|| run(&c.bin, false, RecoveryConfig::default()));
        assert_eq!(a, r, "{n} threads");
    }
}

#[test]
fn rejected_starts_are_never_listed_and_no_function_overlaps_without_a_conflict() {
    let Some(c) = case(&flags("-O2", true), false) else {
        return;
    };
    let rep = run(&c.bin, false, RecoveryConfig::default());
    assert!(rep.functions.windows(2).all(|w| w[0].start < w[1].start));
    assert!(
        rep.functions
            .iter()
            .all(|f| f.status != rustone_functions::recovery::evidence::RecoveryStatus::Rejected)
    );
    // every confirmed function has evidence and a provenance
    for f in rep
        .functions
        .iter()
        .filter(|f| f.status == rustone_functions::recovery::evidence::RecoveryStatus::Confirmed)
    {
        assert!(f.evidence.0 != 0 && f.seeds != 0, "{:#x}", f.start);
    }
}

#[test]
fn a_cancelled_run_returns_a_flagged_partial_result_and_a_tiny_budget_is_reported() {
    let Some(c) = case(&flags("-O2", true), false) else {
        return;
    };
    let flag = Arc::new(AtomicBool::new(true));
    let cfg = RecoveryConfig {
        cancel: Some(Arc::clone(&flag)),
        ..Default::default()
    };
    let rep = run(&c.bin, false, cfg);
    assert!(rep.stats.cancelled);
    flag.store(false, Ordering::Relaxed);
    let rep = run(
        &c.bin,
        false,
        RecoveryConfig {
            max_steps: 50,
            ..Default::default()
        },
    );
    assert!(rep.stats.budget_exhausted);
    // nothing was invented from the truncated traversal: no confirmed start without evidence
    assert!(
        rep.functions
            .iter()
            .filter(|f| f.status == rustone_functions::recovery::evidence::RecoveryStatus::Confirmed)
            .all(|f| f.evidence.0 != 0)
    );
}

#[test]
fn a_trailing_call_is_never_assumed_noreturn_the_end_must_be_closed_by_what_follows() {
    // A path that ends at a call is flagged; its end may be called proven only when what follows
    // is filler up to another recovered start (or the section end), never because of the callee.
    let Some(c) = case(&flags("-O2", true), false) else {
        return;
    };
    let rep = run(&c.bin, false, RecoveryConfig::default());
    let starts: Vec<u64> = rep.functions.iter().map(|f| f.start).collect();
    let mut checked = 0;
    for f in &rep.functions {
        let terminal =
            f.trace_flags & rustone_functions::recovery::traversal::flag::TERMINAL_CALL != 0;
        if terminal && f.boundary == rustone_functions::recovery::BoundaryOrigin::Traversal {
            let end = f.start + u64::from(f.len);
            assert!(
                starts.iter().any(|&s| s >= end && s - end <= 15),
                "{:#x}: terminal call taken as a proven end with nothing closing it",
                f.start
            );
            checked += 1;
        }
    }
    assert!(
        checked > 0,
        "the fixture should contain at least one such function"
    );
}
