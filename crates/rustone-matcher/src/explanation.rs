//! Human-readable explanation of a [`MatchReport`](crate::MatchReport).

use std::fmt::Write;

use crate::MatchReport;
use crate::candidate::FeatureAvailability;

pub fn render(r: &MatchReport, max_candidates: usize) -> String {
    let mut s = String::new();
    let _ = writeln!(
        s,
        "query #{} @ {:#x}: {:?}  (scores order candidates; they are not probabilities)",
        r.query, r.query_address, r.decision
    );
    let _ = writeln!(
        s,
        "  stages: exact {} | retrieved {} (keys {} used, {} ubiquitous skipped) | analysed {} | reported {}",
        r.stages.exact,
        r.stages.retrieved,
        r.stages.keys_used,
        r.stages.keys_skipped_ubiquitous,
        r.stages.deep_analysed,
        r.candidates.len()
    );
    let _ = writeln!(
        s,
        "  anchors: {} total, {} informative; margin {}",
        r.anchors.total,
        r.anchors.informative,
        r.margin.map_or("n/a".into(), |m| format!("{m:.3}"))
    );
    let _ = writeln!(
        s,
        "  time: retrieval {} µs, analysis {} µs, ranking {} µs, total {} µs",
        r.timings_us.retrieval, r.timings_us.deep, r.timings_us.rank, r.timings_us.total
    );
    for n in &r.notes {
        let _ = writeln!(s, "  note: {n}");
    }
    for (i, c) in r.candidates.iter().take(max_candidates).enumerate() {
        let _ = writeln!(
            s,
            "  #{:<2} id {:<7} {:#x} len {:<5} {:?}  score {:.3} (intrinsic {:.3}, coverage {:.2}) reciprocal {:?}  completeness {:?}/{:?}",
            i + 1,
            c.function,
            c.address,
            c.len,
            c.decision,
            c.similarity.score,
            c.similarity.intrinsic_score,
            c.similarity.coverage,
            c.reciprocal,
            c.completeness.query,
            c.completeness.candidate
        );
        let comps: Vec<String> = c
            .similarity
            .components
            .iter()
            .map(|x| match (x.availability, x.similarity) {
                (FeatureAvailability::Available | FeatureAvailability::Partial, Some(v)) => {
                    format!(
                        "{}={:.2}{}",
                        x.component.name(),
                        v,
                        if x.contributed { "" } else { "*" }
                    )
                }
                (a, _) => format!("{}:{:?}", x.component.name(), a),
            })
            .collect();
        let _ = writeln!(s, "      {}   (* = did not contribute)", comps.join(" "));
        for e in &c.supporting_evidence {
            let _ = writeln!(s, "      + {:?} [{:?}] {}", e.kind, e.strength, e.detail);
        }
        for e in &c.contradictory_evidence {
            let _ = writeln!(s, "      - {:?} [{:?}] {}", e.kind, e.strength, e.detail);
        }
        for r in &c.reasons {
            let _ = writeln!(s, "      = {r}");
        }
    }
    s
}
