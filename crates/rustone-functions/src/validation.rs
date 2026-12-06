//! Measuring function recovery against the symbol table of an unstripped twin.
//!
//! The engine only ever sees the stripped copy. The twin's `.symtab` is the reference, and the
//! rules for what counts as a function are fixed here and nowhere else:
//!
//! * **Truth** is every defined `FUNC` symbol of non-zero size. Symbols sharing an address are
//!   *aliases* of one function (identical-code folding, `ctor`/`ctor` pairs): one function, counted
//!   once.
//! * **Zero-size** function symbols (hand-written assembly without `.size`) have no stated
//!   extent. They are not in the denominators; whether they were recovered is reported on its own.
//! * **Inlined** functions have no symbol and never existed as code, so they can be neither
//!   missed nor invented; they matter only in that they must not show up as false positives.
//! * **PLT** stubs (`.plt`, `.plt.sec`, `.plt.got`) are not in the symbol table. A recovered
//!   function inside one is counted under `plt_functions`, not as a false positive: a stub *is* a
//!   function, just not one the source declares.
//! * **Boundary** accuracy is measured only for true positives whose length is known: *exact* when
//!   the recovered length equals the symbol's size, *padded* when it is longer by at most 15 bytes
//!   (alignment padding that the unwind table includes).
//!
//! The numbers are reported separately for each build; they are not averaged across builds.

use std::collections::{BTreeMap, BTreeSet};

use rustone_binary::{Binary, SymbolKind};
use serde::{Deserialize, Serialize};

use crate::model::{FunctionClass, FunctionTable};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TruthFunction {
    pub names: Vec<String>,
    pub start: u64,
    pub size: u64,
    /// Compiler-generated adjustor thunk (`_ZTh…`, `_ZTv…`, `_ZTc…`) whose body ends in a jump to
    /// the real function: what a thunk is supposed to look like.
    pub thunk: bool,
    /// Named like a thunk, but the optimiser folded the target into it (`mov eax,20; ret`). It is a
    /// plain function in every respect that matters to recovery, so it is not a thunk here.
    pub folded_thunk: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Truth {
    pub functions: Vec<TruthFunction>,
    /// Function symbols without a stated size.
    pub zero_size: Vec<(String, u64)>,
}

fn is_plt(bin: &Binary, a: u64) -> bool {
    bin.section_at(a)
        .is_some_and(|s| s.name.starts_with(".plt"))
}

/// Whether the last instruction of `[start, start+size)` is a jump. Deliberately independent of
/// the thunk classifier being measured: it looks at nothing but the final instruction.
fn ends_in_jump(bin: &Binary, start: u64, size: u64) -> bool {
    let Ok(bytes) = bin.code_bytes(rustone_core::Va(start), size) else {
        return false;
    };
    rustone_disasm::Disassembler::new(bytes, start)
        .last()
        .is_some_and(|i| matches!(i.flow, rustone_disasm::Flow::Jump(_)))
}

/// Ground truth from the symbol table of an unstripped binary.
pub fn truth_from_symbols(twin: &Binary) -> Truth {
    let mut by_addr: BTreeMap<u64, TruthFunction> = BTreeMap::new();
    let mut zero = Vec::new();
    for s in twin
        .static_symbols()
        .into_iter()
        .filter(|s| s.defined && s.kind == SymbolKind::Function)
    {
        if !twin.is_executable(s.address) || is_plt(twin, s.address) {
            continue;
        }
        if s.size == 0 {
            zero.push((s.name, s.address));
            continue;
        }
        let named =
            s.name.starts_with("_ZTh") || s.name.starts_with("_ZTv") || s.name.starts_with("_ZTc");
        let jump_form = named && ends_in_jump(twin, s.address, s.size);
        let e = by_addr.entry(s.address).or_insert(TruthFunction {
            names: vec![],
            start: s.address,
            size: s.size,
            thunk: false,
            folded_thunk: false,
        });
        e.names.push(s.name);
        e.size = e.size.max(s.size);
        e.thunk |= jump_form;
        e.folded_thunk |= named && !jump_form;
    }
    for f in by_addr.values_mut() {
        f.names.sort();
    }
    zero.sort_by_key(|z| z.1);
    Truth {
        functions: by_addr.into_values().collect(),
        zero_size: zero,
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Metrics {
    pub truth: usize,
    pub aliases: usize,
    pub recovered: usize,
    pub plt_functions: usize,
    pub true_positives: usize,
    pub false_positives: usize,
    pub false_negatives: usize,
    pub precision: f64,
    pub recall: f64,
    /// Same, counting only *confirmed* functions (unwind metadata / symbols).
    pub confirmed_precision: f64,
    pub confirmed_recall: f64,
    pub candidate_true: usize,
    pub candidate_false: usize,
    pub with_length: usize,
    pub boundary_exact: usize,
    pub boundary_padded: usize,
    pub boundary_wrong: usize,
    pub boundary_precision_exact: f64,
    pub truth_thunks: usize,
    /// Thunk-named symbols whose body was folded into a plain function; not counted as thunks.
    pub truth_folded_thunks: usize,
    pub thunks_found: usize,
    pub thunks_claimed: usize,
    pub thunks_claimed_true: usize,
    pub zero_size_total: usize,
    pub zero_size_recovered: usize,
    pub exec_bytes: u64,
    pub covered_bytes: u64,
    pub unknown_bytes: u64,
    pub padding_bytes: u64,
    /// Up to 25 of each, with names.
    pub false_positive_list: Vec<String>,
    pub false_negative_list: Vec<String>,
    pub boundary_wrong_list: Vec<String>,
}

fn ratio(a: usize, b: usize) -> f64 {
    if b == 0 { 1.0 } else { a as f64 / b as f64 }
}

/// Compare a function table (built from the stripped binary) with the truth.
pub fn evaluate(stripped: &Binary, table: &FunctionTable, truth: &Truth) -> Metrics {
    let mut m = Metrics {
        truth: truth.functions.len(),
        aliases: truth.functions.iter().map(|f| f.names.len() - 1).sum(),
        ..Default::default()
    };
    let by_start: BTreeMap<u64, &TruthFunction> =
        truth.functions.iter().map(|f| (f.start, f)).collect();
    let zero: BTreeSet<u64> = truth.zero_size.iter().map(|z| z.1).collect();
    let mut matched: BTreeSet<u64> = BTreeSet::new();
    let (mut conf_total, mut conf_true) = (0usize, 0usize);
    for f in &table.functions {
        if is_plt(stripped, f.start) {
            m.plt_functions += 1;
            continue;
        }
        m.recovered += 1;
        let confirmed = f.class == FunctionClass::Confirmed;
        conf_total += usize::from(confirmed);
        let known = by_start.contains_key(&f.start) || zero.contains(&f.start);
        if zero.contains(&f.start) {
            m.zero_size_recovered += 1;
        }
        if f.thunk {
            m.thunks_claimed += 1;
            m.thunks_claimed_true += usize::from(by_start.get(&f.start).is_some_and(|t| t.thunk));
        }
        match by_start.get(&f.start) {
            Some(t) => {
                m.true_positives += 1;
                conf_true += usize::from(confirmed);
                matched.insert(f.start);
                if !confirmed {
                    m.candidate_true += 1;
                }
                if f.len > 0 {
                    m.with_length += 1;
                    let len = u64::from(f.len);
                    if len == t.size {
                        m.boundary_exact += 1;
                    } else if len > t.size && len - t.size <= 15 {
                        m.boundary_padded += 1;
                    } else {
                        m.boundary_wrong += 1;
                        if m.boundary_wrong_list.len() < 25 {
                            m.boundary_wrong_list.push(format!(
                                "{:#x} {} recovered {} bytes, symbol says {}",
                                f.start, t.names[0], len, t.size
                            ));
                        }
                    }
                }
            }
            None if known => {}
            None => {
                m.false_positives += 1;
                if !confirmed {
                    m.candidate_false += 1;
                }
                if m.false_positive_list.len() < 25 {
                    m.false_positive_list.push(format!(
                        "{:#x} {:?} len {} sources {:?}",
                        f.start,
                        f.class,
                        f.len,
                        f.source_names()
                    ));
                }
            }
        }
    }
    for t in &truth.functions {
        if !matched.contains(&t.start) {
            m.false_negatives += 1;
            if m.false_negative_list.len() < 25 {
                m.false_negative_list
                    .push(format!("{:#x} {} ({} bytes)", t.start, t.names[0], t.size));
            }
        }
    }
    m.precision = ratio(m.true_positives, m.true_positives + m.false_positives);
    m.recall = ratio(m.true_positives, m.truth);
    m.confirmed_precision = ratio(conf_true, conf_total);
    m.confirmed_recall = ratio(conf_true, m.truth);
    m.boundary_precision_exact = ratio(m.boundary_exact, m.with_length);
    m.truth_thunks = truth.functions.iter().filter(|f| f.thunk).count();
    m.thunks_found = truth
        .functions
        .iter()
        .filter(|f| f.thunk && table.get(f.start).is_some_and(|x| x.thunk))
        .count();
    m.truth_folded_thunks = truth.functions.iter().filter(|f| f.folded_thunk).count();
    m.zero_size_total = truth.zero_size.len();
    // coverage of executable bytes (PLT excluded, as above)
    let mut ranges: Vec<(u64, u64)> = table
        .functions
        .iter()
        .filter(|f| !is_plt(stripped, f.start))
        .filter_map(|f| f.end().map(|e| (f.start, e)))
        .collect();
    ranges.sort_unstable();
    let mut covered = 0u64;
    let mut cursor = 0u64;
    for (s, e) in ranges {
        let s = s.max(cursor);
        if e > s {
            covered += e - s;
            cursor = e;
        }
    }
    m.exec_bytes = stripped
        .executable_ranges()
        .iter()
        .map(|r| r.len())
        .sum::<u64>()
        - stripped
            .sections
            .iter()
            .filter(|s| s.name.starts_with(".plt"))
            .map(|s| s.size)
            .sum::<u64>();
    m.covered_bytes = covered;
    m.unknown_bytes = table.stats.unknown_region_bytes;
    m.padding_bytes = table.stats.padding_bytes;
    m
}
