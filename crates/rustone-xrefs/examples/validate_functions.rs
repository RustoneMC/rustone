//! Function-recovery validation matrix.
//!
//! `cargo run --release -p rustone-functions --example validate [-- --lists]`
//!
//! Builds `fixtures/src/functions.cpp` for every compiler / optimisation / PIE / unwind-table
//! combination that this machine can build, recovers functions from the *stripped* copy and
//! compares with the `.symtab` of the unstripped twin. One row per build — nothing is averaged.

use rustone_binary::Binary;
use rustone_core::testing::{Variant, build, without_unwind};
use rustone_functions::validation::{evaluate, truth_from_symbols};
use rustone_functions::{FunctionConfig, recover_metadata};

fn main() {
    let lists = std::env::args().any(|a| a == "--lists");
    println!(
        "{:<7} {:<4} {:<6} {:<7} | {:>5} {:>5} {:>3} {:>3} | {:>6} {:>6} | {:>6} {:>6} | {:>9} | {:>9} | {:>7} | {:>6}",
        "cc",
        "opt",
        "pie",
        "unwind",
        "truth",
        "found",
        "FP",
        "FN",
        "prec",
        "recall",
        "c.prec",
        "c.rec",
        "bnd exact",
        "thunks",
        "zero-sz",
        "cover"
    );
    for clang in [false, true] {
        for o in ["-O0", "-O1", "-O2", "-O3"] {
            for pie in [true, false] {
                for unwind in [true, false] {
                    let mut flags = vec![o];
                    if !pie {
                        flags.extend(["-fno-pie", "-no-pie"]);
                    }
                    let mut v = Variant::new("functions.cpp", &flags);
                    if clang {
                        v = v.clang();
                    }
                    let Some(b) = build(&v) else { continue };
                    let twin = Binary::open(&b.unstripped).unwrap();
                    let path = if unwind {
                        b.stripped.clone()
                    } else {
                        without_unwind(&b).expect("objcopy")
                    };
                    let bin = Binary::open(&path).unwrap();
                    assert!(bin.static_symbols().is_empty());
                    let truth = truth_from_symbols(&twin);
                    let mut ft =
                        recover_metadata(&bin, &FunctionConfig { use_symbols: false }).unwrap();
                    let (_, targets, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
                    ft.refine(&bin, &targets);
                    ft.classify_thunks(&bin);
                    let m = evaluate(&bin, &ft, &truth);
                    println!(
                        "{:<7} {:<4} {:<6} {:<7} | {:>5} {:>5} {:>3} {:>3} | {:>6.3} {:>6.3} | {:>6.3} {:>6.3} | {:>4}/{:<4} | {:>3}/{:<3}+{:<2} | {:>3}/{:<3} | {:>5.1}%",
                        if clang { "clang" } else { "gcc" },
                        o,
                        if pie { "pie" } else { "no-pie" },
                        if unwind { "yes" } else { "no" },
                        m.truth,
                        m.recovered,
                        m.false_positives,
                        m.false_negatives,
                        m.precision,
                        m.recall,
                        m.confirmed_precision,
                        m.confirmed_recall,
                        m.boundary_exact,
                        m.with_length,
                        m.thunks_found,
                        m.truth_thunks,
                        m.truth_folded_thunks,
                        m.zero_size_recovered,
                        m.zero_size_total,
                        100.0 * m.covered_bytes as f64 / m.exec_bytes.max(1) as f64
                    );
                    if lists {
                        for t in truth.functions.iter().filter(|f| f.thunk) {
                            println!(
                                "    THUNK truth {:#x} {} -> engine: {:?}",
                                t.start,
                                t.names[0],
                                ft.get(t.start).map(|f| (f.class, f.len, f.thunk))
                            );
                        }
                        for l in &m.false_positive_list {
                            println!("    FP  {l}");
                        }
                        for l in &m.false_negative_list {
                            println!("    FN  {l}");
                        }
                        for l in &m.boundary_wrong_list {
                            println!("    BND {l}");
                        }
                    }
                }
            }
        }
    }
}
