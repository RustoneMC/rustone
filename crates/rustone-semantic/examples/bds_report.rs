//! Semantic analysis of chosen functions of a real executable (read-only: the file is mapped and
//! analysed, never run).
//!
//!   cargo run --release -p rustone-semantic --example bds_report -- <exe> [--json] [--threads N] [addr…]
//!
//! The addresses are *targets* given by the caller. Nothing here discovers them.

use std::time::Instant;

use rustone_binary::Binary;
use rustone_functions::{FunctionConfig, recover_metadata};
use rustone_semantic::{
    BinaryResolver, FunctionReport, SemanticConfig, analyze_function, fingerprint_many,
};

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
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse().ok())
        })
        .unwrap_or(0)
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let json = args
        .iter()
        .position(|a| a == "--json")
        .map(|i| args.remove(i))
        .is_some();
    let threads = args
        .iter()
        .position(|a| a == "--threads")
        .map(|i| {
            args.remove(i);
            args.remove(i).parse::<usize>().unwrap_or(1)
        })
        .unwrap_or(1);
    let exe = args
        .first()
        .cloned()
        .expect("usage: bds_report <exe> [--json] [--threads N] [addr…]");
    let targets: Vec<(String, u64)> = if args.len() > 1 {
        args[1..]
            .iter()
            .map(|a| {
                let (label, addr) = a.split_once(':').unwrap_or((a.as_str(), a.as_str()));
                (
                    label.to_string(),
                    u64::from_str_radix(addr.trim_start_matches("0x"), 16).expect("hex address"),
                )
            })
            .collect()
    } else {
        Vec::new()
    };
    let t = Instant::now();
    let bin = Binary::open(&exe).expect("open");
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: true }).expect("functions");
    let (_, tg, _) = rustone_xrefs::build_index(&bin, &ft).expect("xrefs");
    ft.refine(&bin, &tg);
    ft.classify_thunks(&bin);
    eprintln!(
        "binary + function table: {:.2}s, {} functions, rss {} MiB",
        t.elapsed().as_secs_f64(),
        ft.functions.len(),
        rss_kib() / 1024
    );
    let res = BinaryResolver::new(&bin, &ft);
    let cfg = SemanticConfig::default();
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .unwrap();
    let entries: Vec<u64> = targets.iter().map(|t| t.1).collect();
    let mut reports = Vec::new();
    for (label, addr) in &targets {
        if ft.get(*addr).is_none() {
            eprintln!("{label}: {addr:#x} is not a function start in this executable");
            continue;
        }
        reset_peak();
        let before = rss_now_kib();
        let t = Instant::now();
        let a = analyze_function(&bin, &ft, *addr, &cfg, &res);
        let wall = t.elapsed();
        let r = FunctionReport::new(&a);
        let after = rss_kib(); // peak since reset_peak()
        if !json {
            println!(
                "{label:>10}  insns {:>6}  blocks {:>5} (reach {:>5})  edges {:>5}  cfg {}  lifted {:>5.1}%  df {} ({} sweeps, {} steps)  fields {:>3} (this {:>3})  calls {:>4}  unknown {:>4}  level {:?}  {:>8.2} ms  +{} KiB",
                r.instructions,
                r.blocks,
                r.reachable_blocks,
                r.edges,
                if r.cfg_complete {
                    "complete"
                } else {
                    "partial "
                },
                r.lift_coverage * 100.0,
                if r.dataflow_converged {
                    "converged"
                } else {
                    "NOT conv."
                },
                r.dataflow.sweeps,
                r.dataflow.steps,
                r.field_accesses,
                r.this_fields,
                r.calls,
                r.completeness.unknown,
                r.completeness.level,
                wall.as_secs_f64() * 1000.0,
                after.saturating_sub(before),
            );
            if std::env::var_os("SAMPLES").is_some() {
                let mut seen: std::collections::BTreeMap<String, Vec<String>> = Default::default();
                for i in &a.cfg.insns {
                    for o in &i.ops {
                        if let rustone_ir::Op::Unknown { mnemonic, .. } = o {
                            let e = seen.entry(mnemonic.clone()).or_default();
                            if e.len() < 3
                                && let Ok(b) = bin.code_bytes(rustone_core::Va(i.address), 15)
                            {
                                e.push(rustone_disasm::decode_one(b, i.address).text);
                            }
                        }
                    }
                }
                for (m, v) in seen {
                    println!("            sample {m}: {}", v.join(" | "));
                }
            }
            let mut un: Vec<_> = r.unsupported_mnemonics.iter().collect();
            un.sort_by_key(|x| std::cmp::Reverse(*x.1));
            let top: Vec<String> = un.iter().take(8).map(|(k, v)| format!("{k}×{v}")).collect();
            println!("            unsupported: {}", top.join(" "));
            println!(
                "            instr {}  cfg {}  calls {}  data {}  flow {}",
                &r.fingerprint.instructions.to_hex()[..12],
                &r.fingerprint.control_flow.hash.to_hex()[..12],
                &r.fingerprint.calls.hash.to_hex()[..12],
                &r.fingerprint.data.hash.to_hex()[..12],
                r.fingerprint
                    .dataflow
                    .as_ref()
                    .map_or("-".into(), |d| d.hash.to_hex()[..12].to_string()),
            );
        }
        reports.push((label.clone(), r));
    }
    // parallel fingerprinting of the same set, to check the result does not depend on threads
    reset_peak();
    let before_many = rss_now_kib();
    let t = Instant::now();
    let many = pool.install(|| fingerprint_many(&bin, &ft, &entries, &cfg, &res));
    let wall = t.elapsed();
    let same = many.iter().all(|(a, f, _)| {
        reports
            .iter()
            .find(|(l, _)| targets.iter().any(|t| t.0 == *l && t.1 == *a))
            .is_none_or(|(_, r)| r.fingerprint == *f)
    });
    eprintln!(
        "fingerprint_many with {threads} thread(s): {:.2} ms, identical to the sequential analysis: {same}, extra peak rss {} MiB (baseline {} MiB)",
        wall.as_secs_f64() * 1000.0,
        rss_kib().saturating_sub(before_many) / 1024,
        before_many / 1024
    );
    if json {
        let v: Vec<_> = reports
            .iter()
            .map(|(l, r)| serde_json::json!({"target": l, "report": r}))
            .collect();
        println!("{}", serde_json::to_string_pretty(&v).unwrap());
    }
}
