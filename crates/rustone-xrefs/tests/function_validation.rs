//! Function recovery measured against the symbol table of an unstripped twin, per build.
//!
//! No aggregate is asserted: every build must meet its own bounds, so one bad configuration cannot
//! hide behind many good ones. The bounds are what the engine does today (see docs/function-recovery.md);
//! they are not aspirational.

use rustone_binary::Binary;
use rustone_core::testing::{Variant, build, without_unwind};
use rustone_functions::validation::{Metrics, evaluate, truth_from_symbols};
use rustone_functions::{FunctionConfig, FunctionTable, recover_metadata};

fn recover(path: &std::path::Path) -> (Binary, FunctionTable) {
    let bin = Binary::open(path).unwrap();
    assert!(
        bin.static_symbols().is_empty(),
        "the analysed copy must be stripped"
    );
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: false }).unwrap();
    let (_, targets, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
    ft.refine(&bin, &targets);
    ft.classify_thunks(&bin);
    (bin, ft)
}

struct Row {
    label: String,
    unwind: bool,
    m: Metrics,
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    for clang in [false, true] {
        for o in ["-O0", "-O1", "-O2", "-O3"] {
            for pie in [true, false] {
                let mut flags = vec![o];
                if !pie {
                    flags.extend(["-fno-pie", "-no-pie"]);
                }
                let mut v = Variant::new("functions.cpp", &flags);
                if clang {
                    v = v.clang();
                }
                let Some(b) = build(&v) else { continue };
                let truth = truth_from_symbols(&Binary::open(&b.unstripped).unwrap());
                for unwind in [true, false] {
                    let path = if unwind {
                        b.stripped.clone()
                    } else {
                        without_unwind(&b).expect("objcopy")
                    };
                    let (bin, ft) = recover(&path);
                    let label = format!(
                        "{} {o} {} unwind={unwind}",
                        if clang { "clang" } else { "gcc" },
                        if pie { "pie" } else { "no-pie" }
                    );
                    out.push(Row {
                        label,
                        unwind,
                        m: evaluate(&bin, &ft, &truth),
                    });
                }
            }
        }
    }
    out
}

#[test]
fn every_build_meets_its_own_bounds() {
    let rows = rows();
    assert!(
        !rows.is_empty() || std::env::var_os("RUSTONE_REQUIRE_FIXTURES").is_none(),
        "no fixture could be built"
    );
    for r in &rows {
        let m = &r.m;
        let ctx = format!(
            "{}: truth {} recovered {} FP {:?} FN {:?}",
            r.label, m.truth, m.recovered, m.false_positive_list, m.false_negative_list
        );
        assert!(
            m.truth >= 30,
            "{ctx}: the fixture must contain a real population of functions"
        );
        // nothing may be invented, with or without unwind metadata
        assert!(m.precision >= 0.97, "{ctx}");
        // every claimed thunk is a thunk
        assert_eq!(
            m.thunks_claimed, m.thunks_claimed_true,
            "{ctx}: a function was called a thunk that is not one"
        );
        if r.unwind {
            // with .eh_frame every function is found and its extent is exact
            assert!(m.recall >= 0.99, "{ctx}");
            assert_eq!(m.boundary_wrong, 0, "{ctx}: {:?}", m.boundary_wrong_list);
            assert!(m.boundary_precision_exact >= 0.95, "{ctx}");
            assert!(
                m.covered_bytes * 100 >= m.exec_bytes * 85,
                "{ctx}: coverage {} of {}",
                m.covered_bytes,
                m.exec_bytes
            );
        } else {
            // without it only direct-call targets and the entry point are known: recall is
            // partial and no extents are known. This is the documented limit, asserted so that it
            // cannot silently get worse.
            assert!(m.recall >= 0.15, "{ctx}");
            assert_eq!(m.with_length, 0, "{ctx}: lengths cannot come from nowhere");
            assert!(
                m.confirmed_recall < 0.2,
                "{ctx}: without unwind data almost nothing is confirmed"
            );
        }
    }
}

#[test]
fn thunks_are_found_where_they_have_the_adjust_and_jump_shape() {
    for r in rows()
        .iter()
        .filter(|r| r.unwind && r.label.contains("-O0"))
    {
        // at -O0 the thunks are plain `sub rdi, N; jmp target`
        assert_eq!(r.m.truth_thunks, 6, "{}", r.label);
        assert_eq!(r.m.thunks_found, 6, "{}", r.label);
    }
    for r in rows()
        .iter()
        .filter(|r| r.unwind && !r.label.contains("-O0"))
    {
        // above -O0 the optimiser folds the target into the thunk or adds an argument setup
        // (`sub rdi,16; mov esi,32; jmp operator delete`). The classifier requires an exact
        // adjust-and-jump and says "not a thunk" otherwise: no false claim, and a documented miss.
        assert!(r.m.thunks_found <= r.m.truth_thunks, "{}", r.label);
        assert_eq!(r.m.thunks_claimed, r.m.thunks_claimed_true, "{}", r.label);
    }
}

#[test]
fn aliases_zero_size_symbols_and_plt_stubs_are_accounted_for_separately() {
    for r in rows().iter().filter(|r| r.unwind) {
        let m = &r.m;
        // identical bodies may fold into one address (same_a/same_b under -O2): counted once
        assert!(m.truth > 0);
        assert_eq!(m.true_positives + m.false_negatives, m.truth, "{}", r.label);
        // PLT stubs are functions the symbol table does not name; they are neither FP nor truth
        assert_eq!(
            m.recovered,
            m.true_positives + m.false_positives + m.zero_size_recovered,
            "{}: PLT functions {}",
            r.label,
            m.plt_functions
        );
        // the hand-written zero-size function is recovered when unwind data names it
        assert!(m.zero_size_recovered >= 1, "{}", r.label);
    }
}
