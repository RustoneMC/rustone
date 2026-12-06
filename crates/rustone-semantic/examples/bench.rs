//! Semantic-engine benchmark on a real executable.
//!
//!   cargo run --release -p rustone-semantic --example bench -- <exe> [--json]
//!
//! Size classes (by the function's length in bytes, from the unwind table):
//!   small < 256 B · medium 256 B – 4 KiB · large 4 KiB – 64 KiB · extreme ≥ 64 KiB
//! A deterministic sample of each class is taken (every k-th function), so two runs measure the
//! same functions.

use std::time::Instant;

use rustone_binary::Binary;
use rustone_core::Va;
use rustone_disasm::Disassembler;
use rustone_functions::{FunctionConfig, recover_metadata};
use rustone_semantic::{BinaryResolver, SemanticConfig, analyze_function, fingerprint_many};

const REPS: usize = 5;

/// Current resident set, in KiB.
fn rss_now_kib() -> u64 {
    status_kib("VmRSS:")
}

fn status_kib(key: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with(key))?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

/// Restart the peak-RSS counter (Linux: write 5 to clear_refs), so a later `VmHWM` is the peak
/// *since now* and not since process start.
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))?
                .split_whitespace()
                .nth(1)?
                .parse()
                .ok()
        })
        .unwrap_or(0)
}

fn stats(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

fn main() {
    let exe = std::env::args().nth(1).expect("usage: bench <exe>");
    let json = std::env::args().any(|a| a == "--json");
    let bin = Binary::open(&exe).unwrap();
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: true }).unwrap();
    let (_, tg, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
    ft.refine(&bin, &tg);
    ft.classify_thunks(&bin);
    let res = BinaryResolver::new(&bin, &ft);
    let cfg = SemanticConfig::default();

    let classes: [(&str, u32, u32, usize); 4] = [
        ("small", 1, 256, 400),
        ("medium", 256, 4096, 400),
        ("large", 4096, 65536, 60),
        ("extreme", 65536, u32::MAX, 8),
    ];
    let mut out = Vec::new();
    let mut all_entries: Vec<u64> = Vec::new();
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    eprintln!("loadavg at start: {}", load.trim());
    for (name, lo, hi, want) in classes {
        let pool: Vec<u64> = ft
            .functions
            .iter()
            .filter(|f| f.len >= lo && f.len < hi && !f.thunk)
            .map(|f| f.start)
            .collect();
        let step = (pool.len() / want).max(1);
        let sample: Vec<u64> = pool.iter().step_by(step).take(want).copied().collect();
        if sample.is_empty() {
            continue;
        }
        all_entries.extend(&sample);
        // per-function wall time (single thread), REPS passes; the per-function figure is the
        // median over passes, then min/median/max over the functions of the class
        // memory of the single largest function of the class, analysed alone
        reset_peak();
        let base = rss_now_kib();
        let biggest = sample
            .iter()
            .max_by_key(|e| ft.get(**e).map_or(0, |f| f.len))
            .copied()
            .unwrap_or(sample[0]);
        std::hint::black_box(analyze_function(&bin, &ft, biggest, &cfg, &res));
        let mem_kib = rss_kib().saturating_sub(base);
        let mut per_fn: Vec<Vec<f64>> = vec![Vec::new(); sample.len()];
        let mut insns = Vec::new();
        let mut stage = [0f64; 5];
        for rep in 0..REPS {
            for (i, e) in sample.iter().enumerate() {
                let t = Instant::now();
                let a = analyze_function(&bin, &ft, *e, &cfg, &res);
                per_fn[i].push(t.elapsed().as_secs_f64() * 1e6);
                if rep == 0 {
                    insns.push(a.cfg.insns.len() as f64);
                    let t = a.timings;
                    stage[0] += t.cfg_us as f64;
                    stage[1] += t.analysis_us as f64;
                    stage[2] += t.dataflow_us as f64;
                    stage[3] += t.normalize_us as f64;
                    stage[4] += t.fingerprint_us as f64;
                }
            }
        }
        let med: Vec<f64> = per_fn
            .iter()
            .map(|v| {
                let mut v = v.clone();
                v.sort_by(|a, b| a.partial_cmp(b).unwrap());
                v[v.len() / 2]
            })
            .collect();
        let (mn, md, mx) = stats(med);
        let (imn, imd, imx) = stats(insns);
        // pure lifting of the same functions (decode + lift, no CFG)
        let mut lift_us = Vec::new();
        for e in &sample {
            if let Some(f) = ft.get(*e)
                && let Ok(b) = bin.slice_va(Va(*e), u64::from(f.len))
            {
                let t = Instant::now();
                let insns: Vec<_> = Disassembler::new(b, *e).collect();
                let (ir, _) = rustone_ir::lift_all(&insns);
                std::hint::black_box(ir);
                lift_us.push(t.elapsed().as_secs_f64() * 1e6);
            }
        }
        let (lmn, lmd, lmx) = stats(lift_us);
        let n = sample.len() as f64;
        println!(
            "{name:<8} n={:<4} insns {imn:>6.0}/{imd:>6.0}/{imx:>7.0}  total µs min/med/max {mn:>9.1}/{md:>9.1}/{mx:>11.1}  lift-only µs {lmn:>8.1}/{lmd:>8.1}/{lmx:>10.1}  largest-fn +{} KiB  stages(mean µs) cfg {:.0} analysis {:.0} dataflow {:.0} normalize {:.0} fingerprint {:.0}",
            sample.len(),
            mem_kib,
            stage[0] / n,
            stage[1] / n,
            stage[2] / n,
            stage[3] / n,
            stage[4] / n,
        );
        out.push(serde_json::json!({"class": name, "n": sample.len(),
            "insns": {"min": imn, "median": imd, "max": imx},
            "total_us": {"min": mn, "median": md, "max": mx},
            "lift_only_us": {"min": lmn, "median": lmd, "max": lmx},
            "stage_mean_us": {"cfg": stage[0]/n, "analysis": stage[1]/n, "dataflow": stage[2]/n, "normalize": stage[3]/n, "fingerprint": stage[4]/n}}));
    }
    // throughput of the whole sample at several thread counts
    println!(
        "\nthroughput over {} functions, {REPS} repetitions each",
        all_entries.len()
    );
    let mut scaling = Vec::new();
    let mut peaks = Vec::new();
    for threads in [1usize, 2, 4, 8, 12] {
        reset_peak();
        let base = rss_now_kib();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap();
        let mut times = Vec::new();
        let mut reference = None;
        for _ in 0..REPS {
            let t = Instant::now();
            let r = pool.install(|| fingerprint_many(&bin, &ft, &all_entries, &cfg, &res));
            times.push(t.elapsed().as_secs_f64() * 1000.0);
            let digest: Vec<_> = r.iter().map(|x| (x.0, x.1.clone())).collect();
            match &reference {
                None => reference = Some(digest),
                Some(d) => assert!(*d == digest, "result changed between repetitions"),
            }
        }
        let (mn, md, mx) = stats(times);
        let extra = rss_kib().saturating_sub(base) / 1024;
        peaks.push(extra);
        println!(
            "threads {threads:>2}: min/median/max ms {mn:>8.1}/{md:>8.1}/{mx:>8.1}   extra peak rss {extra} MiB (baseline {} MiB)",
            base / 1024
        );
        scaling.push(
            serde_json::json!({"threads": threads, "ms": {"min": mn, "median": md, "max": mx}}),
        );
    }
    let _ = peaks;
    eprintln!(
        "peak rss since start {} MiB, loadavg at end: {}",
        rss_kib() / 1024,
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(
                &serde_json::json!({"classes": out, "scaling": scaling, "peak_rss_kib": rss_kib()})
            )
            .unwrap()
        );
    }
}
