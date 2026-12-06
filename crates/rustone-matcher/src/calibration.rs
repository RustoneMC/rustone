//! Configuration (weights, thresholds) and its calibration.
//!
//! The defaults below are the output of [`calibrate`] run **on the calibration corpus only**
//! (`fixtures/src/matcher_cal.*`), recorded together with the procedure in
//! `docs/matcher-validation.md`. The evaluation corpus is never given to this module.
//!
//! The procedure is deliberately simple and inspectable:
//!
//! * a component's weight is how much better it scores the true match than the *hardest wrong
//!   candidates* of the same query (`mean(true) − mean(hard negatives)`, floored at 0),
//!   normalised so the largest weight is 1. A component that does not separate gets weight 0.
//! * the accept threshold and the margin are the grid point with the highest recall whose
//!   *precision on the calibration set* is at least the target; "strong" uses a stricter target.
//!
//! None of this makes a score a probability.

use rustone_semantic::SemanticConfig;
use serde::{Deserialize, Serialize};

use crate::candidate::{
    CONFIG_VERSION, Component, FeatureAvailability, MatchBudget, MatchSimilarity,
};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Weights(pub [f64; 16]);

impl Weights {
    pub fn get(&self, c: Component) -> f64 {
        self.0[c as usize]
    }
    pub fn set(&mut self, c: Component, w: f64) {
        self.0[c as usize] = w;
    }
    pub fn uniform() -> Self {
        let mut w = Weights([1.0; 16]);
        w.set(Component::RawBytes, 0.0);
        w
    }
}

impl Default for Weights {
    fn default() -> Self {
        // CALIBRATED on matcher_cal.* (examples/calibrate.rs, docs/matcher-validation.md).
        // Component order = `Component::ALL`. `Context` is NOT calibrated: the calibration corpus
        // has no seeds, so its 1.0 is a placeholder.
        Weights([
            0.0, 0.583, 0.307, 0.194, 0.186, 0.061, 0.025, 0.071, 0.211, 1.0, 0.0, 0.641, 0.809,
            0.003, 1.0, 1.0,
        ])
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Thresholds {
    /// Minimum score for a candidate.
    pub accept: f64,
    /// Minimum score for a *strong* candidate (also needs independent observations).
    pub strong: f64,
    /// Scores below this are "no match" rather than "not enough evidence".
    pub reject: f64,
    /// Minimum lead over the second candidate; closer than this is ambiguous.
    pub margin: f64,
    /// Minimum share of the nominal weight that must be comparable.
    pub min_coverage: f64,
    /// Functions with fewer instructions than this carry little information unless anchored.
    pub min_instructions: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        // CALIBRATED (see docs/matcher-validation.md)
        Thresholds {
            accept: 0.4,
            strong: 0.85,
            reject: 0.2,
            margin: 0.12,
            min_coverage: 0.35,
            min_instructions: 6,
        }
    }
}

#[derive(Debug, Clone)]
pub struct MatchConfig {
    pub version: u32,
    pub weights: Weights,
    pub thresholds: Thresholds,
    /// Bit set of [`Component::bit`]: which components may contribute (ablation).
    pub enabled: u32,
    pub use_context: bool,
    /// Weight multiplier for components computed from an incomplete analysis.
    pub partial_factor: f64,
    /// Check the opposite direction for the best candidate.
    pub reciprocal: bool,
    pub semantic: SemanticConfig,
    pub budget: MatchBudget,
}

impl Default for MatchConfig {
    fn default() -> Self {
        MatchConfig {
            version: CONFIG_VERSION,
            weights: Weights::default(),
            thresholds: Thresholds::default(),
            // the banded edit distance is available but off by default: on the development
            // corpus it added nothing measurable (docs/matcher-validation.md, ablation) and it is
            // the most expensive per-pair component
            enabled: Component::ALL
                .iter()
                .filter(|c| **c != Component::EditDistance)
                .fold(0, |m, c| m | c.bit()),
            use_context: true,
            partial_factor: 0.8,
            reciprocal: true,
            semantic: SemanticConfig::default(),
            budget: MatchBudget::default(),
        }
    }
}

impl MatchConfig {
    /// Only these components contribute.
    pub fn only(mut self, comps: &[Component]) -> Self {
        self.enabled = comps.iter().fold(0, |m, c| m | c.bit());
        self
    }
    /// Everything except these components.
    pub fn without(mut self, comps: &[Component]) -> Self {
        for c in comps {
            self.enabled &= !c.bit();
        }
        self
    }
    /// A stable description of the parameters, for reports.
    pub fn describe(&self) -> serde_json::Value {
        serde_json::json!({
            "config_version": self.version,
            "weights": Component::ALL.iter().map(|c| (c.name(), self.weights.get(*c))).collect::<std::collections::BTreeMap<_,_>>(),
            "thresholds": self.thresholds,
            "enabled": Component::ALL.iter().filter(|c| self.enabled & c.bit() != 0).map(|c| c.name()).collect::<Vec<_>>(),
            "use_context": self.use_context,
            "partial_factor": self.partial_factor,
            "reciprocal": self.reciprocal,
        })
    }
}

/// One query's candidates, for calibration.
#[derive(Debug, Clone)]
pub struct CalibGroup {
    /// Index of the true match among `candidates`; `None` when the function has no counterpart
    /// (removed): any acceptance is then a *false acceptance*.
    pub truth: Option<usize>,
    pub candidates: Vec<MatchSimilarity>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Calibration {
    pub weights: Weights,
    pub thresholds: Thresholds,
    pub per_component: Vec<(Component, f64, f64, f64)>,
    pub groups: usize,
    pub groups_with_truth: usize,
    /// (accept, margin, precision, recall, false acceptance) at the chosen point.
    pub chosen: (f64, f64, f64, f64, f64),
    pub strong_chosen: (f64, f64, f64, f64, f64),
}

fn score_with(sim: &MatchSimilarity, w: &Weights) -> f64 {
    let (mut n, mut d) = (0.0, 0.0);
    for c in &sim.components {
        if c.component == Component::Context {
            continue;
        }
        if matches!(
            c.availability,
            FeatureAvailability::Available | FeatureAvailability::Partial
        ) && let Some(s) = c.similarity
        {
            let ww = w.get(c.component);
            n += ww * s;
            d += ww;
        }
    }
    if d > 0.0 { n / d } else { 0.0 }
}

/// Returns (precision, recall, false acceptance rate, accepted) of acceptance at the thresholds.
fn simulate(
    groups: &[CalibGroup],
    w: &Weights,
    accept: f64,
    margin: f64,
) -> (f64, f64, f64, usize) {
    let (mut acc, mut correct, mut with_truth, mut false_acc) = (0, 0, 0, 0);
    for g in groups {
        if g.truth.is_some() {
            with_truth += 1;
        }
        let mut sc: Vec<(f64, usize)> = g
            .candidates
            .iter()
            .enumerate()
            .map(|(i, s)| (score_with(s, w), i))
            .collect();
        sc.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        let Some(&(top, ti)) = sc.first() else {
            continue;
        };
        let second = sc.get(1).map_or(0.0, |x| x.0);
        if top >= accept && top - second >= margin {
            acc += 1;
            match g.truth {
                Some(t) if t == ti => correct += 1,
                _ => false_acc += 1,
            }
        }
    }
    let p = if acc == 0 {
        1.0
    } else {
        f64::from(correct) / f64::from(acc)
    };
    let r = if with_truth == 0 {
        0.0
    } else {
        f64::from(correct) / f64::from(with_truth)
    };
    let far = if groups.is_empty() {
        0.0
    } else {
        f64::from(false_acc) / groups.len() as f64
    };
    (p, r, far, acc as usize)
}

pub fn calibrate(
    groups: &[CalibGroup],
    target_precision: f64,
    strong_precision: f64,
) -> Calibration {
    // component separation: true candidate vs the 5 hardest wrong ones (by uniform score)
    let uni = Weights::uniform();
    let mut stats: Vec<(f64, f64, usize, usize)> = vec![(0.0, 0.0, 0, 0); 16]; // sum_pos, sum_neg, n_pos, n_neg
    for g in groups {
        let Some(t) = g.truth else { continue };
        let mut neg: Vec<(f64, usize)> = g
            .candidates
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != t)
            .map(|(i, s)| (score_with(s, &uni), i))
            .collect();
        neg.sort_by(|a, b| b.0.total_cmp(&a.0).then(a.1.cmp(&b.1)));
        neg.truncate(5);
        for comp in Component::ALL {
            let val = |s: &MatchSimilarity| {
                s.get(comp).and_then(|c| match c.availability {
                    FeatureAvailability::Available | FeatureAvailability::Partial => c.similarity,
                    _ => None,
                })
            };
            if let Some(v) = val(&g.candidates[t]) {
                stats[comp as usize].0 += v;
                stats[comp as usize].2 += 1;
            }
            for (_, i) in &neg {
                if let Some(v) = val(&g.candidates[*i]) {
                    stats[comp as usize].1 += v;
                    stats[comp as usize].3 += 1;
                }
            }
        }
    }
    let mut weights = Weights([0.0; 16]);
    let mut per = Vec::new();
    let mut maxsep: f64 = 0.0;
    let mut sep = [0.0f64; 16];
    for comp in Component::ALL {
        let (sp, sn, np, nn) = stats[comp as usize];
        let pos = if np > 0 { sp / np as f64 } else { 0.0 };
        let neg = if nn > 0 { sn / nn as f64 } else { 0.0 };
        let s = if np >= 5 && nn >= 5 {
            (pos - neg).max(0.0)
        } else {
            0.0
        };
        sep[comp as usize] = s;
        maxsep = maxsep.max(s);
        per.push((comp, pos, neg, s));
    }
    if maxsep > 0.0 {
        for comp in Component::ALL {
            weights.set(
                comp,
                (sep[comp as usize] / maxsep * 1000.0).round() / 1000.0,
            );
        }
    } else {
        weights = Weights::uniform();
    }
    weights.set(Component::RawBytes, 0.0);
    // Context is not seen by calibration (no seeds): give it the weight of the strongest component
    weights.set(Component::Context, 1.0);
    // thresholds
    let grid_a: Vec<f64> = (40..=99).map(|x| f64::from(x) / 100.0).collect();
    // design rule fixed before the evaluation corpus was ever run: a lead of less than 0.05 over the
    // runner-up is never decisive, whatever the calibration set says
    let grid_m = [0.05, 0.08, 0.12, 0.2];
    let pick = |target: f64| -> (f64, f64, f64, f64, f64) {
        let mut best: Option<(f64, f64, f64, f64, f64)> = None;
        let mut fallback: Option<(f64, f64, f64, f64, f64)> = None;
        for &a in &grid_a {
            for &m in &grid_m {
                let (p, r, far, n) = simulate(groups, &weights, a, m);
                if n == 0 {
                    continue;
                }
                let cur = (a, m, p, r, far);
                if p >= target {
                    // highest recall; ties: the higher (safer) thresholds
                    if best.is_none_or(|b| r > b.3 || (r == b.3 && (a + m) > (b.0 + b.1))) {
                        best = Some(cur);
                    }
                }
                if fallback.is_none_or(|b| p > b.2 || (p == b.2 && r > b.3)) {
                    fallback = Some(cur);
                }
            }
        }
        best.or(fallback).unwrap_or((0.99, 0.2, 1.0, 0.0, 0.0))
    };
    let chosen = pick(target_precision);
    let strong = pick(strong_precision);
    let thresholds = Thresholds {
        accept: chosen.0,
        strong: strong.0.max(chosen.0),
        reject: (chosen.0 - 0.25).max(0.2),
        margin: chosen.1.max(0.05),
        ..Thresholds::default()
    };
    Calibration {
        weights,
        thresholds,
        per_component: per,
        groups: groups.len(),
        groups_with_truth: groups.iter().filter(|g| g.truth.is_some()).count(),
        chosen,
        strong_chosen: strong,
    }
}
