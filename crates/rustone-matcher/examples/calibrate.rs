//! Calibrate weights and thresholds on the **calibration corpus only**.
//!
//!   cargo run --release -p rustone-matcher --features corpus --example calibrate
//!
//! Prints the calibration (to be recorded in `calibration.rs` and `docs/matcher-validation.md`).
//! The evaluation corpus is never opened by this program.

use std::sync::Arc;

use rustone_matcher::calibration::{CalibGroup, calibrate};
use rustone_matcher::corpus::{Manifest, SCENARIOS, SOURCE_FLAGS, files, load, run};
use rustone_matcher::{ContextSeeds, DeepCache, MatchConfig, TargetIndex};

fn leak(s: String) -> &'static str {
    Box::leak(s.into_boxed_str())
}

fn main() {
    let role = "cal";
    let manifest = Manifest::load(role);
    let mut groups: Vec<CalibGroup> = Vec::new();
    let mut config = MatchConfig::default();
    config.budget.top_k = config.budget.max_deep;
    config.reciprocal = false;
    config.use_context = false;
    let (mut with_truth, mut missed) = (0, 0);
    for file in files(role) {
        let file = leak(file);
        let Some(src) = load("A", file, SOURCE_FLAGS) else {
            panic!("gcc is required")
        };
        let sv = src.view();
        let six = TargetIndex::build(sv);
        for (name, flags) in SCENARIOS {
            let Some(tgt) = load(name, file, flags) else {
                continue;
            };
            let tix = TargetIndex::build(tgt.view());
            let cache = Arc::new(DeepCache::default());
            let outcomes = run(
                &src,
                &six,
                &tgt,
                &tix,
                &manifest,
                &config,
                &ContextSeeds::new(),
                &cache,
            );
            for o in outcomes {
                let cands: Vec<_> = o
                    .report
                    .candidates
                    .iter()
                    .map(|c| c.similarity.clone())
                    .collect();
                if cands.is_empty() {
                    continue;
                }
                match o.truth {
                    Some(t) => {
                        with_truth += 1;
                        match o.report.rank_of(t) {
                            Some(i) => groups.push(CalibGroup {
                                truth: Some(i - 1),
                                candidates: cands,
                            }),
                            None => {
                                missed += 1;
                                groups.push(CalibGroup {
                                    truth: None,
                                    candidates: cands,
                                });
                            }
                        }
                    }
                    None => groups.push(CalibGroup {
                        truth: None,
                        candidates: cands,
                    }),
                }
            }
        }
    }
    eprintln!(
        "groups {} (queries with truth {with_truth}, truth not among analysed candidates {missed})",
        groups.len()
    );
    let cal = calibrate(&groups, 0.995, 0.999);
    println!("{}", serde_json::to_string_pretty(&serde_json::json!({
        "weights": cal.weights.0,
        "thresholds": cal.thresholds,
        "per_component": cal.per_component.iter().map(|(c, p, n, s)| serde_json::json!({"component": c.name(), "mean_true": p, "mean_hard_negative": n, "separation": s})).collect::<Vec<_>>(),
        "groups": cal.groups, "groups_with_truth": cal.groups_with_truth,
        "chosen (accept, margin, precision, recall, false acceptance)": cal.chosen,
        "strong": cal.strong_chosen,
    })).unwrap());
}
