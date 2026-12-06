//! Function recovery on a real executable: Foundation vs advanced (with and without unwind).
//!
//! `bds_recover <exe> [--mode foundation|advanced|nounwind]... [--json out.json]`
//!
//! Reads the executable only. The unwind-based result is a *partial* reference, not ground truth.

use std::collections::BTreeMap;
use std::time::Instant;

use rustone_binary::Binary;
use rustone_functions::recovery::evidence::RecoveryStatus;
use rustone_functions::recovery::seeds::RecoveryInputs;
use rustone_functions::{
    FunctionClass, FunctionTable, RecoveryConfig, recover_advanced, recover_metadata_with,
};
use rustone_rtti::recover_rtti;

fn peak_rss_mib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))?
                .split_whitespace()
                .nth(1)?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0)
        / 1024
}
fn rss_mib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))?
                .split_whitespace()
                .nth(1)?
                .parse::<u64>()
                .ok()
        })
        .unwrap_or(0)
        / 1024
}

struct Summary {
    mode: String,
    seconds: f64,
    confirmed: usize,
    candidates: usize,
    thunks: usize,
    table: FunctionTable,
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let path = &a[1];
    let modes: Vec<String> = a
        .windows(2)
        .filter(|w| w[0] == "--mode")
        .map(|w| w[1].clone())
        .collect();
    let modes = if modes.is_empty() {
        vec!["foundation".into(), "advanced".into(), "nounwind".into()]
    } else {
        modes
    };
    println!(
        "loadavg {}",
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    let t = Instant::now();
    let bin = Binary::open(path).unwrap();
    println!(
        "opened in {:.2} s, RSS {} MiB",
        t.elapsed().as_secs_f64(),
        rss_mib()
    );
    let mut out: Vec<Summary> = Vec::new();
    for mode in &modes {
        let rss0 = rss_mib();
        let t = Instant::now();
        let (table, extra): (FunctionTable, String) = match mode.as_str() {
            "foundation" => {
                let mut ft = recover_metadata_with(&bin, true, true).unwrap();
                let (_, targets, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
                ft.refine(&bin, &targets);
                ft.classify_thunks(&bin);
                (ft, String::new())
            }
            m => {
                let unwind = m == "advanced";
                let t0 = Instant::now();
                let base = recover_metadata_with(&bin, unwind, true).unwrap();
                let t_meta = t0.elapsed().as_secs_f64();
                let t0 = Instant::now();
                let (xrefs, _, _) = rustone_xrefs::build_index(&bin, &base).unwrap();
                let t_xref = t0.elapsed().as_secs_f64();
                let t0 = Instant::now();
                let rtti = recover_rtti(&bin, &xrefs, &base);
                let t_rtti = t0.elapsed().as_secs_f64();
                let mut inputs = RecoveryInputs {
                    refs: rustone_xrefs::recovery_refs(&xrefs, &bin),
                    ..Default::default()
                };
                for v in &rtti.vtables {
                    for s in &v.slots {
                        inputs
                            .vtable_slots
                            .push(v.address_point + 8 * u64::from(s.index));
                    }
                }
                drop(xrefs);
                let t0 = Instant::now();
                let cfg = RecoveryConfig {
                    use_unwind: unwind,
                    ..Default::default()
                };
                let rep = recover_advanced(&bin, &base, &inputs, &cfg).unwrap();
                let t_rec = t0.elapsed().as_secs_f64();
                let s = &rep.stats;
                let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
                for f in &rep.functions {
                    *kinds.entry(f.kind.name()).or_default() += 1;
                }
                let mut tk: BTreeMap<&str, usize> = BTreeMap::new();
                for x in &rep.thunks {
                    *tk.entry(x.class.name()).or_default() += 1;
                }
                let mut st: BTreeMap<&str, usize> = BTreeMap::new();
                for f in &rep.functions {
                    *st.entry(f.status.name()).or_default() += 1;
                }
                let mut bo: BTreeMap<String, usize> = BTreeMap::new();
                for f in &rep.functions {
                    *bo.entry(format!("{:?}", f.boundary)).or_default() += 1;
                }
                let extra = format!(
                    "  stages: metadata {t_meta:.2} s, xrefs {t_xref:.2} s, rtti {t_rtti:.2} s, recovery {t_rec:.2} s\n  rounds {} traces {} instructions {} seeds {} refs {}\n  status {:?}\n  kinds {:?}\n  boundaries {:?}\n  thunk classes {:?}\n  conflicts {} interior {} rejected {} retraced {} budget_exhausted {} cancelled {}\n  ownership {:?}\n  vtable slots given {}",
                    s.rounds,
                    s.traces,
                    s.instructions,
                    s.seeds,
                    s.refs_considered,
                    st,
                    kinds,
                    bo,
                    tk,
                    s.conflicts,
                    s.interior_targets,
                    s.rejected,
                    s.retraced,
                    s.budget_exhausted,
                    s.cancelled,
                    rep.ownership_summary,
                    inputs.vtable_slots.len()
                );
                let _ = RecoveryStatus::Confirmed;
                (rep.to_table(), extra)
            }
        };
        let secs = t.elapsed().as_secs_f64();
        let confirmed = table
            .functions
            .iter()
            .filter(|f| f.class == FunctionClass::Confirmed)
            .count();
        let candidates = table.functions.len() - confirmed;
        println!(
            "\n== {mode}: {secs:.2} s (full pipeline incl. xrefs/rtti where used), RSS {} MiB (before {rss0}), peak {} MiB",
            rss_mib(),
            peak_rss_mib()
        );
        println!(
            "  confirmed {confirmed} candidates {candidates} thunks(adjustors) {}",
            table.functions.iter().filter(|f| f.thunk).count()
        );
        if !extra.is_empty() {
            println!("{extra}");
        }
        out.push(Summary {
            mode: mode.clone(),
            seconds: secs,
            confirmed,
            candidates,
            thunks: table.thunks.len(),
            table,
        });
    }
    // comparison against the first (Foundation or the unwind-based) table
    if let Some(base) = out.first() {
        for o in out.iter().skip(1) {
            let bmap: BTreeMap<u64, (u32, FunctionClass)> = base
                .table
                .functions
                .iter()
                .map(|f| (f.start, (f.len, f.class)))
                .collect();
            let omap: BTreeMap<u64, (u32, FunctionClass)> = o
                .table
                .functions
                .iter()
                .map(|f| (f.start, (f.len, f.class)))
                .collect();
            let new = omap.keys().filter(|k| !bmap.contains_key(k)).count();
            let lost = bmap.keys().filter(|k| !omap.contains_key(k)).count();
            let (mut same_len, mut diff_len, mut unk) = (0, 0, 0);
            for (k, (l, _)) in &omap {
                if let Some((bl, _)) = bmap.get(k) {
                    if *l == 0 || *bl == 0 {
                        unk += 1;
                    } else if l == bl {
                        same_len += 1;
                    } else {
                        diff_len += 1;
                    }
                }
            }
            let bconf: Vec<u64> = base
                .table
                .functions
                .iter()
                .filter(|f| f.class == FunctionClass::Confirmed)
                .map(|f| f.start)
                .collect();
            let found = bconf
                .iter()
                .filter(|a| omap.get(a).is_some_and(|x| x.1 == FunctionClass::Confirmed))
                .count();
            println!(
                "\n== {} vs {}: new {new}, missing {lost}; of {} common: same length {same_len}, different {diff_len}, one unknown {unk}; reference-confirmed starts re-found as confirmed: {found}/{} ({:.2}%); times {:.2}s vs {:.2}s",
                o.mode,
                base.mode,
                omap.len() - new,
                bconf.len(),
                100.0 * found as f64 / bconf.len().max(1) as f64,
                o.seconds,
                base.seconds
            );
            let _ = (o.confirmed, o.candidates, o.thunks);
        }
    }
    println!("\npeak RSS {} MiB", peak_rss_mib());
}
