//! Release -> preview matching on the real Bedrock servers (EXPERIMENTAL: no ground truth).
//!
//!   bds_match <release> <preview> [--pseudo N]
//!
//! The eight query addresses select source functions only. Nothing about the preview (no address,
//! no name) is given to the matcher. Never executes anything.

use std::time::Instant;

use rustone_binary::Binary;
use rustone_cfg::CallGraph;
use rustone_functions::{FunctionConfig, FunctionTable, recover_metadata};
use rustone_matcher::{BuildView, MatchConfig, MatchDecision, Matcher, TargetIndex};
use rustone_rtti::{RttiTable, recover_rtti};
use rustone_xrefs::XrefIndex;

struct Loaded {
    bin: Binary,
    ft: FunctionTable,
    xrefs: XrefIndex,
    cg: CallGraph,
    rtti: RttiTable,
    load_ms: f64,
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

fn load(p: &str) -> Loaded {
    let t = Instant::now();
    let bin = Binary::open(p).unwrap();
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: true }).unwrap();
    let (xrefs, tg, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
    ft.refine(&bin, &tg);
    ft.classify_thunks(&bin);
    let cg = CallGraph::build(&bin, &ft, &xrefs);
    let rtti = recover_rtti(&bin, &xrefs, &ft);
    Loaded {
        bin,
        ft,
        xrefs,
        cg,
        rtti,
        load_ms: t.elapsed().as_secs_f64() * 1000.0,
    }
}

impl Loaded {
    fn view(&self) -> BuildView<'_> {
        BuildView::new(&self.bin, &self.ft, &self.xrefs)
            .with_callgraph(&self.cg)
            .with_rtti(&self.rtti)
    }
}

const QUERIES: &[(&str, u64)] = &[
    ("main", 0x4930B20),
    ("DedicatedServer::start", 0x4973590),
    ("dedicated server loop", 0x497ADB0),
    ("ServerInstance::start", 0xA136140),
    ("server thread entry", 0xA16E250),
    ("Minecraft::update", 0xB37FE20),
    ("Level::tick", 0xCE2E340),
    ("CommandRegistry ctor", 0xA0C8160),
];

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (rel_p, pre_p) = (&a[1], &a[2]);
    let pseudo: usize = a
        .iter()
        .position(|x| x == "--pseudo")
        .and_then(|i| a.get(i + 1))
        .and_then(|x| x.parse().ok())
        .unwrap_or(0);
    println!(
        "loadavg {}",
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    let rss0 = rss_mib();
    let rel = load(rel_p);
    let pre = load(pre_p);
    println!(
        "loaded: release {:.0} ms, preview {:.0} ms; RSS {} MiB (baseline before: {} MiB)",
        rel.load_ms,
        pre.load_ms,
        rss_mib(),
        rss0
    );
    let rss_a = rss_mib();
    let t = Instant::now();
    let rel_ix = TargetIndex::build(rel.view());
    let t_rel = t.elapsed();
    let t = Instant::now();
    let pre_ix = TargetIndex::build(pre.view());
    let t_pre = t.elapsed();
    println!(
        "index: release {:.2} s ({} functions, {} with extent, index {:.1} MiB), preview {:.2} s ({} / {}, {:.1} MiB); RSS growth {} MiB",
        t_rel.as_secs_f64(),
        rel_ix.stats.functions,
        rel_ix.stats.indexed,
        rel_ix.stats.memory_bytes as f64 / 1048576.0,
        t_pre.as_secs_f64(),
        pre_ix.stats.functions,
        pre_ix.stats.indexed,
        pre_ix.stats.memory_bytes as f64 / 1048576.0,
        rss_mib().saturating_sub(rss_a)
    );
    let sv = rel.view();
    let cfg = MatchConfig::default();
    let m = Matcher::new(&sv, &pre_ix).with_source_index(&rel_ix);
    println!("\n== the eight queries (experimental: no ground truth on the preview)");
    for (name, rva) in QUERIES {
        let Some(q) = sv.id_of(*rva) else {
            println!("{name}: not a function start in the release");
            continue;
        };
        let t = Instant::now();
        match m.match_inner(q, &pre_ix, &cfg, &m.seeds, None) {
            Ok(r) => {
                println!(
                    "\n### {name} ({rva:#x}) -> {:?}  [{} ms wall]",
                    r.decision,
                    t.elapsed().as_millis()
                );
                print!("{}", r.render(3));
            }
            Err(e) => println!("{name}: {e}"),
        }
    }
    if pseudo > 0 {
        // Pseudo ground truth: functions whose bytes are identical in both builds and unique in
        // both. The matcher is run with the raw channel OFF, so it must find them through
        // anchors and structure. Biased towards small stable leaf code; not ground truth.
        println!(
            "\n== pseudo-truth: byte-identical unique pairs, raw channel off ({pseudo} sampled)"
        );
        let mut pairs: Vec<(u32, u32)> = Vec::new();
        let n = rel.ft.functions.len() as u32;
        let stride = (n / (pseudo as u32 * 8)).max(1);
        let mut f = 0;
        while f < n && pairs.len() < pseudo {
            if rel_ix.len_of(f) >= 24 && rel_ix.with_raw(rel_ix.raw_of(f)).count() == 1 {
                let hits: Vec<u32> = pre_ix
                    .with_raw(rel_ix.raw_of(f))
                    .filter(|&g| pre_ix.len_of(g) == rel_ix.len_of(f))
                    .collect();
                if hits.len() == 1 {
                    pairs.push((f, hits[0]));
                }
            }
            f += stride;
        }
        let mut c2 = cfg.clone();
        c2.budget.use_raw = false;
        let (mut retr, mut top1, mut top5, mut acc, mut acc_ok, mut amb, mut t_us) =
            (0, 0, 0, 0, 0, 0, 0u64);
        for &(q, truth) in &pairs {
            let Ok(r) = m.match_inner(q, &pre_ix, &c2, &m.seeds, None) else {
                continue;
            };
            t_us += r.timings_us.total;
            retr += usize::from(r.retrieved.contains(&truth));
            top1 += usize::from(r.rank_of(truth) == Some(1));
            top5 += usize::from(r.rank_of(truth).is_some_and(|x| x <= 5));
            if matches!(
                r.decision,
                MatchDecision::Candidate | MatchDecision::StrongCandidate
            ) {
                acc += 1;
                acc_ok += usize::from(r.best().map(|c| c.function) == Some(truth));
            }
            amb += usize::from(r.decision == MatchDecision::Ambiguous);
        }
        let n = pairs.len().max(1) as f64;
        println!(
            "pairs {} | retrieval recall {:.1}% | top1 {:.1}% top5 {:.1}% | accepted {} (correct {}) | ambiguous {:.1}% | mean {:.0} µs/query",
            pairs.len(),
            retr as f64 / n * 100.0,
            top1 as f64 / n * 100.0,
            top5 as f64 / n * 100.0,
            acc,
            acc_ok,
            amb as f64 / n * 100.0,
            t_us as f64 / n
        );
    }
    println!(
        "\npeak RSS {} MiB",
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s
                .lines()
                .find(|l| l.starts_with("VmHWM:"))?
                .split_whitespace()
                .nth(1)?
                .parse::<u64>()
                .ok())
            .unwrap_or(0)
            / 1024
    );
}
