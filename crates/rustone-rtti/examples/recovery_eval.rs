//! Function-recovery validation matrix: Foundation (v0.0.1) vs the advanced engine.
//!
//! `cargo run --release -p rustone-rtti --example recovery_eval -- [--lists] [--source file.cpp]...`
//!
//! Every build is compiled, stripped, optionally stripped of `.eh_frame`, and recovered from the
//! stripped copy only. The unstripped twin's `.symtab` is read **after** recovery, for scoring.
//! One row per build per engine; nothing is averaged across builds except where labelled.

use rustone_binary::Binary;
use rustone_core::testing::{Variant, build, without_unwind};
use rustone_functions::recovery::seeds::RecoveryInputs;
use rustone_functions::validation::{Metrics, evaluate, truth_from_symbols};
use rustone_functions::{
    FunctionConfig, FunctionTable, RecoveryConfig, recover_advanced, recover_metadata_with,
};
use rustone_rtti::recover_rtti;

pub fn foundation(bin: &Binary, unwind: bool) -> FunctionTable {
    let mut ft = recover_metadata_with(bin, unwind, false).unwrap();
    let (_, targets, _) = rustone_xrefs::build_index(bin, &ft).unwrap();
    ft.refine(bin, &targets);
    ft.classify_thunks(bin);
    ft
}

pub fn advanced(bin: &Binary, unwind: bool) -> (FunctionTable, rustone_functions::RecoveryReport) {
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
    let cfg = RecoveryConfig {
        use_unwind: unwind,
        ..Default::default()
    };
    let rep = recover_advanced(bin, &base, &inputs, &cfg).unwrap();
    (rep.to_table(), rep)
}

fn row(label: &str, engine: &str, m: &Metrics, t: &FunctionTable) {
    let (mut conf, mut cand) = (0, 0);
    for f in &t.functions {
        match f.class {
            rustone_functions::FunctionClass::Confirmed => conf += 1,
            _ => cand += 1,
        }
    }
    println!(
        "{label:<26} {engine:<10} | truth {:>3} | conf {conf:>3} cand {cand:>3} | FP {:>2} FN {:>2} | prec {:.3} rec {:.3} | c.prec {:.3} c.rec {:.3} | bnd {:>2}/{:<2} wrong {} | thunk {:>1}/{:<1} claim {}/{} | zero {}/{}",
        m.truth,
        m.false_positives,
        m.false_negatives,
        m.precision,
        m.recall,
        m.confirmed_precision,
        m.confirmed_recall,
        m.boundary_exact,
        m.with_length,
        m.boundary_wrong,
        m.thunks_found,
        m.truth_thunks,
        m.thunks_claimed_true,
        m.thunks_claimed,
        m.zero_size_recovered,
        m.zero_size_total,
    );
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let lists = args.iter().any(|a| a == "--lists");
    let only: Option<String> = args
        .iter()
        .position(|a| a == "--only")
        .and_then(|i| args.get(i + 1).cloned());
    let mut sources: Vec<&'static str> = vec![];
    let mut i = 1;
    while i < args.len() {
        if args[i] == "--source" {
            sources.push(Box::leak(args[i + 1].clone().into_boxed_str()));
            i += 1;
        }
        i += 1;
    }
    if sources.is_empty() {
        sources.push("functions.cpp");
    }
    let _ = FunctionConfig::default();
    for src in sources {
        for clang in [false, true] {
            for o in ["-O0", "-O1", "-O2", "-O3", "-Os"] {
                for pie in [true, false] {
                    for unwind in [true, false] {
                        let mut flags = vec![o];
                        if !pie {
                            flags.extend(["-fno-pie", "-no-pie"]);
                        }
                        let mut v = Variant::new(src, &flags);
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
                        let label = format!(
                            "{} {} {} {} {}",
                            src.trim_end_matches(".cpp")
                                .trim_end_matches(".c")
                                .trim_end_matches(".s"),
                            if clang { "clang" } else { "gcc" },
                            o,
                            if pie { "pie" } else { "nopie" },
                            if unwind { "uw" } else { "nouw" }
                        );
                        if only.as_ref().is_some_and(|o| !label.contains(o.as_str())) {
                            continue;
                        }
                        let f1 = foundation(&bin, unwind);
                        let m1 = evaluate(&bin, &f1, &truth);
                        row(&label, "foundation", &m1, &f1);
                        let (f2, rep) = advanced(&bin, unwind);
                        let m2 = evaluate(&bin, &f2, &truth);
                        row(&label, "advanced", &m2, &f2);
                        if args.iter().any(|a| a == "--dump") {
                            for f in &rep.functions {
                                let name = truth
                                    .functions
                                    .iter()
                                    .find(|t| t.start == f.start)
                                    .map(|t| t.names[0].as_str())
                                    .unwrap_or("?");
                                println!(
                                    "  {:#x} {:<10} {:<10} {:<16} len {:>5} flags {:#04x} {:<28} seeds {:?} ev {}",
                                    f.start,
                                    format!("{:?}", f.status),
                                    f.kind.name(),
                                    format!("{:?}", f.boundary),
                                    f.len,
                                    f.trace_flags,
                                    name,
                                    f.seed_names(),
                                    f.evidence
                                        .kinds()
                                        .iter()
                                        .map(|k| k.name())
                                        .collect::<Vec<_>>()
                                        .join(",")
                                );
                            }
                        }
                        if lists {
                            println!("    files: {}", b.unstripped.display());
                            for l in &m2.false_positive_list {
                                println!("    FP  {l}");
                            }
                            for l in &m2.false_negative_list {
                                println!("    FN  {l}");
                            }
                            for l in &m2.boundary_wrong_list {
                                println!("    BND {l}");
                                if let Some(a) = l.split_whitespace().next().and_then(|x| {
                                    u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()
                                }) && let Some(f) = rep.get(a)
                                {
                                    println!(
                                        "        {:?} {:?} {:?} len {} seeds {:?} ev {:?} flags {:#x} | {}",
                                        f.status,
                                        f.kind,
                                        f.boundary,
                                        f.len,
                                        f.seed_names(),
                                        f.evidence
                                            .kinds()
                                            .iter()
                                            .map(|k| k.name())
                                            .collect::<Vec<_>>(),
                                        f.trace_flags,
                                        f.limitation
                                    );
                                }
                            }
                            for l in m2.false_positive_list.iter().chain(&m2.false_negative_list) {
                                if let Some(a) = l.split_whitespace().next().and_then(|x| {
                                    u64::from_str_radix(x.trim_start_matches("0x"), 16).ok()
                                }) && let Some(f) = rep.get(a)
                                {
                                    println!(
                                        "        {a:#x}: {:?} {:?} {:?} len {} seeds {:?} ev {:?} flags {:#x} | {}",
                                        f.status,
                                        f.kind,
                                        f.boundary,
                                        f.len,
                                        f.seed_names(),
                                        f.evidence
                                            .kinds()
                                            .iter()
                                            .map(|k| k.name())
                                            .collect::<Vec<_>>(),
                                        f.trace_flags,
                                        f.limitation
                                    );
                                }
                            }
                            for t in truth.functions.iter().filter(|f| f.thunk) {
                                println!(
                                    "    THUNK truth {:#x} {} -> {:?}",
                                    t.start,
                                    t.names[0],
                                    rep.thunk(t.start).map(|x| (
                                        x.class.name(),
                                        x.this_adjust,
                                        x.final_target
                                    ))
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}
