//! Evaluate the matcher on one corpus role against the ground truth of the compiled twins.
//!
//!   cargo run --release -p rustone-matcher --features corpus --example eval_corpus -- <dev|cal|eval> [--json out.json]
//!
//! `eval` must be run only after the configuration is frozen (see docs/matcher-validation.md).

use std::collections::BTreeMap;
use std::sync::Arc;

use rustone_matcher::corpus::{
    Manifest, Metrics, Outcome, SCENARIOS, SOURCE_FLAGS, curve, files, load, metrics, run,
};
use rustone_matcher::{
    Component as C, ContextSeeds, DeepCache, MatchConfig, MatchDecision, SeedOrigin, TargetIndex,
    Weights,
};

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn row(label: &str, m: &Metrics) -> String {
    format!(
        "{label:<22} q {:>4} truth {:>4} | retr {:>5.1}% | top1 {:>5.1}% top5 {:>5.1}% top10 {:>5.1}% mrr {:.3} | accepted {:>4} prec {:>5.1}% rec {:>5.1}% FAR {:>4.1}% | ambig {:>4.1}% unres {:>4.1}% | exact {:>3}",
        m.queries,
        m.with_truth,
        m.retrieval_recall * 100.0,
        m.top1 * 100.0,
        m.top5 * 100.0,
        m.top10 * 100.0,
        m.mrr,
        m.accepted,
        m.precision * 100.0,
        m.recall * 100.0,
        m.false_acceptance_rate * 100.0,
        m.ambiguity_rate * 100.0,
        m.unresolved_rate * 100.0,
        m.exact_bytes
    )
}

fn analysed_recall(o: &[Outcome]) -> f64 {
    let t: Vec<&Outcome> = o.iter().filter(|x| x.truth.is_some()).collect();
    t.iter()
        .filter(|x| x.truth.is_some_and(|f| x.report.analysed.contains(&f)))
        .count() as f64
        / t.len().max(1) as f64
}

fn rank_row(label: &str, m: &Metrics) -> String {
    format!(
        "{label:<34} top1 {:>5.1}%  top5 {:>5.1}%  top10 {:>5.1}%  mrr {:.3}",
        m.top1 * 100.0,
        m.top5 * 100.0,
        m.top10 * 100.0,
        m.mrr
    )
}

fn with_uniform(enabled: &[C]) -> MatchConfig {
    let mut c = MatchConfig::default().only(enabled);
    let mut w = Weights::uniform();
    w.set(C::RawBytes, 0.0);
    c.weights = w;
    c.use_context = false;
    c.reciprocal = false;
    c
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let role = args.get(1).map_or("dev", String::as_str).to_string();
    let json_out = args
        .iter()
        .position(|a| a == "--json")
        .and_then(|i| args.get(i + 1))
        .cloned();
    let manifest = Manifest::load(&role);
    let default = MatchConfig::default();
    println!("role {role}; configuration {}", default.describe());
    let ablations: Vec<(&str, MatchConfig)> = vec![
        (
            "byte patterns (wildcards)",
            with_uniform(&[C::ByteWildcards]),
        ),
        (
            "normalized instructions",
            with_uniform(&[C::NormalizedNgrams, C::NormalizedBag, C::EditDistance]),
        ),
        (
            "CFG alone",
            with_uniform(&[C::CfgShape, C::Branches, C::Loops]),
        ),
        ("dataflow alone", with_uniform(&[C::DataFlow])),
        ("strings+imports", with_uniform(&[C::Strings, C::Imports])),
        ("hybrid, no context", {
            let mut c = MatchConfig::default();
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - byte wildcards", {
            let mut c = MatchConfig::default().without(&[C::ByteWildcards]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - normalized (3)", {
            let mut c = MatchConfig::default().without(&[
                C::NormalizedNgrams,
                C::NormalizedBag,
                C::EditDistance,
            ]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  + edit distance", {
            let mut c = MatchConfig::default();
            c.enabled |= C::EditDistance.bit();
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - CFG (3)", {
            let mut c = MatchConfig::default().without(&[C::CfgShape, C::Branches, C::Loops]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - dataflow", {
            let mut c = MatchConfig::default().without(&[C::DataFlow]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - fields+constants", {
            let mut c = MatchConfig::default().without(&[C::Fields, C::Constants]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - strings", {
            let mut c = MatchConfig::default().without(&[C::Strings]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - imports", {
            let mut c = MatchConfig::default().without(&[C::Imports]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - calls", {
            let mut c = MatchConfig::default().without(&[C::Calls]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
        ("  - vtable", {
            let mut c = MatchConfig::default().without(&[C::Vtable]);
            c.use_context = false;
            c.reciprocal = false;
            c
        }),
    ];
    let mut all: Vec<Outcome> = Vec::new();
    let mut by_scn: BTreeMap<String, Vec<Outcome>> = BTreeMap::new();
    let mut ab_out: Vec<Vec<Outcome>> = ablations.iter().map(|_| Vec::new()).collect();
    let mut ab_scn: Vec<BTreeMap<String, Vec<Outcome>>> =
        ablations.iter().map(|_| BTreeMap::new()).collect();
    let mut ctx_out: Vec<Outcome> = Vec::new();
    let mut ctx_scn: BTreeMap<String, Vec<Outcome>> = BTreeMap::new();
    let mut nocontext_out: Vec<Outcome> = Vec::new();
    let mut by_source: BTreeMap<String, Vec<Outcome>> = BTreeMap::new();
    let mut cfg_no_raw = MatchConfig::default();
    cfg_no_raw.budget.use_raw = false;
    let mut no_raw_out: Vec<Outcome> = Vec::new();
    for file in files(&role) {
        let file = leak(file);
        let Some(src) = load("A", file, SOURCE_FLAGS) else {
            panic!("gcc is required")
        };
        let six = TargetIndex::build(src.view());
        for (name, flags) in SCENARIOS {
            let Some(tgt) = load(name, file, flags) else {
                continue;
            };
            let tix = TargetIndex::build(tgt.view());
            let cache = Arc::new(DeepCache::default());
            let o = run(
                &src,
                &six,
                &tgt,
                &tix,
                &manifest,
                &default,
                &ContextSeeds::new(),
                &cache,
            );
            // pass 2 with context: seeds are this matcher's own best answers, never the truth
            let mut seeds = ContextSeeds::new();
            for x in &o {
                if matches!(
                    x.report.decision,
                    MatchDecision::ExactBytes | MatchDecision::StrongCandidate
                ) {
                    if let Some(b) = x.report.best() {
                        seeds.insert(x.query, b.function, SeedOrigin::Anchor);
                    }
                }
            }
            let oc = run(&src, &six, &tgt, &tix, &manifest, &default, &seeds, &cache);
            let mut nc = default.clone();
            nc.use_context = false;
            let on = run(
                &src,
                &six,
                &tgt,
                &tix,
                &manifest,
                &nc,
                &ContextSeeds::new(),
                &cache,
            );
            ctx_scn
                .entry((*name).to_string())
                .or_default()
                .extend(oc.iter().cloned());
            ctx_out.extend(oc);
            nocontext_out.extend(on);
            no_raw_out.extend(run(
                &src,
                &six,
                &tgt,
                &tix,
                &manifest,
                &cfg_no_raw,
                &ContextSeeds::new(),
                &cache,
            ));
            for (i, (_, cfg)) in ablations.iter().enumerate() {
                let r = run(
                    &src,
                    &six,
                    &tgt,
                    &tix,
                    &manifest,
                    cfg,
                    &ContextSeeds::new(),
                    &cache,
                );
                ab_scn[i]
                    .entry((*name).to_string())
                    .or_default()
                    .extend(r.iter().cloned());
                ab_out[i].extend(r);
            }
            by_scn
                .entry((*name).to_string())
                .or_default()
                .extend(o.iter().cloned());
            by_source
                .entry(if file.ends_with(".c") {
                    "C".into()
                } else {
                    "C++".into()
                })
                .or_default()
                .extend(o.iter().cloned());
            all.extend(o);
        }
    }
    println!("\n== default configuration, by scenario (source -O2 -fno-pie vs target)");
    for (n, o) in &by_scn {
        println!(
            "{}  analysed-recall {:.1}%",
            row(n, &metrics(o)),
            analysed_recall(o) * 100.0
        );
    }
    let m = metrics(&all);
    println!(
        "{}  analysed-recall {:.1}%",
        row("ALL", &m),
        analysed_recall(&all) * 100.0
    );
    if std::env::var_os("SHOW_FALSE").is_some() {
        for x in all
            .iter()
            .filter(|x| x.accepted() && !x.accepted_correct())
            .take(6)
        {
            println!(
                "\n-- false acceptance: {} ({}/{}), truth {:?}",
                x.name, x.kind, x.fate, x.truth
            );
            println!("{}", x.report.render(2));
        }
    }
    println!("\n== by source language");
    for (n, o) in &by_source {
        println!("{}", row(n, &metrics(o)));
    }
    println!("\n== by function kind");
    let mut kinds: BTreeMap<String, Vec<Outcome>> = BTreeMap::new();
    for x in &all {
        kinds
            .entry(format!("{}/{}", x.kind, x.fate))
            .or_default()
            .push(x.clone());
    }
    for (n, o) in &kinds {
        println!("{}", row(n, &metrics(o)));
    }
    println!("\n== by function size (bytes in the source build)");
    let mut sizes: BTreeMap<&str, Vec<Outcome>> = BTreeMap::new();
    for x in &all {
        sizes.entry(x.size_class()).or_default().push(x.clone());
    }
    for (n, o) in &sizes {
        println!("{}", row(n, &metrics(o)));
    }
    println!("\n== by completeness of the query analysis");
    let mut comp: BTreeMap<String, Vec<Outcome>> = BTreeMap::new();
    for x in &all {
        comp.entry(format!("{:?}", x.report.query_completeness))
            .or_default()
            .push(x.clone());
    }
    for (n, o) in &comp {
        println!("{}", row(n, &metrics(o)));
    }
    println!("\n== decisions");
    let mut dec: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for x in &all {
        let e = dec.entry(format!("{:?}", x.report.decision)).or_default();
        e.0 += 1;
        if x.accepted_correct() {
            e.1 += 1;
        }
    }
    for (d, (n, c)) in &dec {
        println!("{d:<22} {n:>5}  (correct best candidate: {c})");
    }
    println!(
        "\n== precision / recall as the score threshold sweeps (margin {:.2} and 0)",
        default.thresholds.margin
    );
    for (mname, mg) in [
        ("calibrated margin", default.thresholds.margin),
        ("no margin", 0.0),
    ] {
        println!("-- {mname}");
        for (t, p, r, far) in curve(&all, mg) {
            println!(
                "  threshold {t:.2}  precision {:>6.2}%  recall {:>6.2}%  false-acc {:>5.2}%",
                p * 100.0,
                r * 100.0,
                far * 100.0
            );
        }
    }
    println!(
        "\n== ablation: ranking quality of the best candidate (threshold-free), calibrated weights unless 'alone'"
    );
    println!(
        "{}",
        rank_row("hybrid (default, context on)", &metrics(&ctx_out))
    );
    println!(
        "{}",
        rank_row("hybrid, context off", &metrics(&nocontext_out))
    );
    for (i, (n, _)) in ablations.iter().enumerate() {
        println!("{}", rank_row(n, &metrics(&ab_out[i])));
    }
    println!("\n== ablation by scenario: top-1 / MRR (threshold-free)");
    let scn_names: Vec<String> = by_scn.keys().cloned().collect();
    print!("{:<34}", "");
    for n in &scn_names {
        print!(" {n:>13}");
    }
    println!();
    let mut rows: Vec<(String, Vec<String>)> = Vec::new();
    for (i, (n, _)) in ablations.iter().enumerate() {
        rows.push((
            n.to_string(),
            scn_names
                .iter()
                .map(|k| {
                    let m = metrics(&ab_scn[i][k]);
                    format!("{:>5.1}/{:.2}", m.top1 * 100.0, m.mrr)
                })
                .collect(),
        ));
    }
    rows.push((
        "hybrid + context (default)".into(),
        scn_names
            .iter()
            .map(|k| {
                let m = metrics(&ctx_scn[k]);
                format!("{:>5.1}/{:.2}", m.top1 * 100.0, m.mrr)
            })
            .collect(),
    ));
    for (n, cells) in rows {
        print!("{n:<34}");
        for c in cells {
            print!(" {c:>13}");
        }
        println!();
    }
    let exact_ok = all
        .iter()
        .filter(|x| {
            x.report.decision == MatchDecision::ExactBytes
                && x.truth == x.report.best().map(|c| c.function)
        })
        .count();
    let exact_n = all
        .iter()
        .filter(|x| x.report.decision == MatchDecision::ExactBytes)
        .count();
    let wt = all.iter().filter(|x| x.truth.is_some()).count();
    println!(
        "{:<34} answers {exact_n} (correct {exact_ok}) of {wt} functions with a counterpart: recall {:.1}%",
        "exact bytes (raw baseline)",
        exact_ok as f64 / wt.max(1) as f64 * 100.0
    );
    println!("\n== exact-bytes channel switched off (nothing is retrieved or ranked by raw hash)");
    println!("{}", row("no raw channel", &metrics(&no_raw_out)));
    println!("{}", row("with raw channel", &m));
    println!(
        "\n== context: seeds are the matcher's own ExactBytes/Strong answers of the first pass"
    );
    println!("{}", row("context off", &metrics(&nocontext_out)));
    println!("{}", row("context on", &metrics(&ctx_out)));
    if let Some(p) = json_out {
        let j = serde_json::json!({"role": role, "overall": m, "by_scenario": by_scn.iter().map(|(k,v)| (k.clone(), metrics(v))).collect::<BTreeMap<_,_>>()});
        std::fs::write(p, serde_json::to_string_pretty(&j).unwrap()).unwrap();
    }
}
