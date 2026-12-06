//! Deep features of one function and the independent component similarities between two.
//!
//! Every component is computed on its own and reported with its availability. The algorithms:
//!
//! * set features (`cfg.*`, `calls.*`, `data.*`, `flow.*` of [`rustone_semantic::Features`]):
//!   Jaccard;
//! * strings, imports, type anchors: **IDF-weighted Jaccard** (a rare item counts more);
//! * normalized instructions: Jaccard of 3-grams (order-sensitive inside a window), a multiset
//!   ratio (order-insensitive: robust to scheduling), and a banded edit distance with a cell
//!   budget;
//! * CFG: Weisfeiler–Lehman refinement of block labels (two rounds) compared as sets, plus the
//!   fingerprint's own shape features;
//! * baseline: instruction bytes with branch targets and RIP displacements wildcarded, as
//!   3-grams.

use std::collections::BTreeMap;
use std::time::Instant;

use rustone_cfg::{Cfg, EdgeKind};
use rustone_core::Va;
use rustone_disasm::decode_one;
use rustone_semantic::normalize::Normalized;
use rustone_semantic::{
    Completeness, Features, FunctionFingerprint, SemanticConfig, analyze_function, jaccard,
};

use crate::calibration::MatchConfig;
use crate::candidate::{
    Component, ComponentScore, FeatureAvailability, FunctionId, MatchError, MatchSimilarity,
};
use crate::index::{BuildView, Cheap, TargetIndex};

/// Everything computed on demand for one function.
pub struct Deep {
    pub function: FunctionId,
    pub start: u64,
    pub cheap: Cheap,
    pub fp: FunctionFingerprint,
    pub features: Features,
    pub level: Completeness,
    pub cfg_complete: bool,
    pub instructions: u32,
    pub blocks: u32,
    pub ngrams: Vec<u64>,
    /// `(token, count)` sorted by token.
    pub bag: Vec<(u32, u32)>,
    /// Normalized operation tokens in canonical block order (capped).
    pub seq: Vec<u16>,
    pub wl: Vec<u64>,
    pub wild: Vec<u64>,
    /// Atomic instructions present.
    pub atomic: bool,
    pub micros: u64,
}

const SEQ_CAP: usize = 6_000;

fn mix(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
fn mix2(a: u64, b: u64) -> u64 {
    mix(a ^ mix(b).rotate_left(17))
}

fn width_class(w: u16) -> u16 {
    match w {
        0 => 0,
        1..=8 => 1,
        9..=16 => 2,
        17..=32 => 3,
        33..=64 => 4,
        _ => 5,
    }
}

fn norm_tokens(n: &Normalized) -> (Vec<u16>, Vec<Vec<u16>>) {
    let mut all = Vec::new();
    let mut per_block = Vec::new();
    for b in n.blocks.iter().chain(n.unreachable.iter()) {
        let mut v = Vec::with_capacity(b.ops.len());
        for op in &b.ops {
            v.push((u16::from(op.kind as u8) << 4) | width_class(op.width));
        }
        all.extend_from_slice(&v);
        per_block.push(v);
    }
    (all, per_block)
}

fn cfg_wl(cfg: &Cfg) -> Vec<u64> {
    let n = cfg.blocks.len();
    if n == 0 {
        return vec![];
    }
    let mut out_n = vec![0u32; n];
    let mut in_n = vec![0u32; n];
    let mut term = vec![0u64; n];
    let mut succ: Vec<Vec<(usize, u8)>> = vec![vec![]; n];
    let mut pred: Vec<Vec<(usize, u8)>> = vec![vec![]; n];
    for e in &cfg.edges {
        let k = match e.kind {
            EdgeKind::Fallthrough | EdgeKind::Jump => 0u8,
            EdgeKind::ConditionalTrue | EdgeKind::ConditionalFalse => 1,
            EdgeKind::TailCall => 2,
            EdgeKind::Indirect => 3,
            _ => 4,
        };
        let f = e.from.0 as usize;
        out_n[f] += 1;
        term[f] = term[f].wrapping_add(1u64 << (k * 3));
        if let Some(t) = e.to {
            in_n[t.0 as usize] += 1;
            succ[f].push((t.0 as usize, k));
            pred[t.0 as usize].push((f, k));
        }
    }
    let mut label: Vec<u64> = (0..n)
        .map(|i| {
            mix2(
                u64::from(out_n[i]).min(8) | (u64::from(in_n[i]).min(8) << 8) | (term[i] << 16),
                u64::from(cfg.blocks[i].reachable),
            )
        })
        .collect();
    let mut set: Vec<u64> = label.clone();
    for _ in 0..2 {
        let next: Vec<u64> = (0..n)
            .map(|i| {
                let mut s: Vec<u64> = succ[i]
                    .iter()
                    .map(|&(t, k)| mix2(label[t], u64::from(k)))
                    .collect();
                let mut p: Vec<u64> = pred[i]
                    .iter()
                    .map(|&(t, k)| mix2(label[t], u64::from(k) + 16))
                    .collect();
                s.sort_unstable();
                p.sort_unstable();
                let mut h = label[i];
                for x in s {
                    h = mix2(h, x);
                }
                h = mix(h ^ 0xabcd);
                for x in p {
                    h = mix2(h, x);
                }
                h
            })
            .collect();
        label = next;
        set.extend_from_slice(&label);
    }
    set.sort_unstable();
    set.dedup();
    set
}

/// Byte-pattern baseline: per instruction, the bytes with branch targets and RIP-relative
/// displacements masked; then 3-grams of those instruction patterns.
fn wildcard_trigrams(view: &BuildView<'_>, cfg: &Cfg) -> Vec<u64> {
    let mut pats: Vec<u64> = Vec::with_capacity(cfg.insns.len());
    for i in &cfg.insns {
        let Ok(bytes) = view.bin.slice_va(Va(i.address), u64::from(i.len)) else {
            continue;
        };
        let insn = decode_one(bytes, i.address);
        let mut b = bytes.to_vec();
        let n = b.len();
        if insn.direct_target().is_some() {
            let w = if n >= 5 { 4 } else { 1 };
            for x in &mut b[n - w..] {
                *x = 0;
            }
        } else if insn.text.contains("rip") {
            // displacement position is not known without operand offsets: keep opcode bytes only
            b.truncate(n.min(3));
            b.push(n as u8);
        }
        let mut h = 0xcbf2_9ce4_8422_2325u64;
        for x in b {
            h = (h ^ u64::from(x)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        pats.push(h);
    }
    let mut v: Vec<u64> = pats
        .windows(3)
        .map(|w| mix2(mix2(w[0], w[1]), w[2]))
        .collect();
    if v.is_empty() {
        v = pats;
    }
    v.sort_unstable();
    v.dedup();
    v
}

/// Run the semantic engine on one function and derive the matcher's features.
pub fn deep(
    view: &BuildView<'_>,
    f: FunctionId,
    scfg: &SemanticConfig,
) -> Result<Deep, MatchError> {
    let t0 = Instant::now();
    let start = view.start(f).ok_or(MatchError::UnknownFunction(f))?;
    let cheap = view.cheap(f).ok_or(MatchError::NoExtent(f))?;
    let a = analyze_function(view.bin, view.ft, start, scfg, &view.resolver);
    let features = a.fingerprint.features();
    let (seq, ngrams, bag) = match &a.normalized {
        Some(n) => {
            let (all, per_block) = norm_tokens(n);
            let mut grams = Vec::new();
            for b in &per_block {
                let padded: Vec<u64> = std::iter::repeat_n(0u64, 2)
                    .chain(b.iter().map(|&x| u64::from(x) + 1))
                    .collect();
                for w in padded.windows(3) {
                    grams.push(mix2(mix2(w[0], w[1]), w[2]));
                }
            }
            grams.sort_unstable();
            grams.dedup();
            let mut counts: BTreeMap<u32, u32> = BTreeMap::new();
            for &t in &all {
                *counts.entry(u32::from(t)).or_default() += 1;
            }
            let mut seq = all;
            seq.truncate(SEQ_CAP);
            (seq, grams, counts.into_iter().collect())
        }
        None => (vec![], vec![], vec![]),
    };
    let wl = cfg_wl(&a.cfg);
    let wild = wildcard_trigrams(view, &a.cfg);
    Ok(Deep {
        function: f,
        start,
        cheap,
        level: a.fingerprint.completeness.level,
        cfg_complete: a.cfg.completeness.is_complete(),
        instructions: a.cfg.insns.len() as u32,
        blocks: a.cfg.blocks.len() as u32,
        atomic: a.cfg.insns.iter().any(|i| i.atomic),
        fp: a.fingerprint,
        features,
        ngrams,
        bag,
        seq,
        wl,
        wild,
        micros: t0.elapsed().as_micros() as u64,
    })
}

// ------------------------------------------------------------------------------------------
// primitive similarities

/// `Σ min / Σ max` over multisets given as sorted `(key, count)`.
pub fn multiset_ratio(a: &[(u32, u32)], b: &[(u32, u32)]) -> f64 {
    let (mut i, mut j, mut mn, mut mx) = (0, 0, 0u64, 0u64);
    while i < a.len() || j < b.len() {
        match (a.get(i), b.get(j)) {
            (Some(x), Some(y)) if x.0 == y.0 => {
                mn += u64::from(x.1.min(y.1));
                mx += u64::from(x.1.max(y.1));
                i += 1;
                j += 1;
            }
            (Some(x), Some(y)) if x.0 < y.0 => {
                mx += u64::from(x.1);
                i += 1;
            }
            (Some(_), Some(y)) => {
                mx += u64::from(y.1);
                j += 1;
            }
            (Some(x), None) => {
                mx += u64::from(x.1);
                i += 1;
            }
            (None, Some(y)) => {
                mx += u64::from(y.1);
                j += 1;
            }
            (None, None) => break,
        }
    }
    if mx == 0 { 0.0 } else { mn as f64 / mx as f64 }
}

/// Weighted Jaccard of two sorted unique sets with a weight per item.
pub fn weighted_jaccard(a: &[u64], b: &[u64], w: impl Fn(u64) -> f64) -> f64 {
    let (mut i, mut j, mut inter, mut uni) = (0, 0, 0.0, 0.0);
    while i < a.len() || j < b.len() {
        match (a.get(i), b.get(j)) {
            (Some(&x), Some(&y)) if x == y => {
                let v = w(x);
                inter += v;
                uni += v;
                i += 1;
                j += 1;
            }
            (Some(&x), Some(&y)) if x < y => {
                uni += w(x);
                i += 1;
            }
            (Some(_), Some(&y)) => {
                uni += w(y);
                j += 1;
            }
            (Some(&x), None) => {
                uni += w(x);
                i += 1;
            }
            (None, Some(&y)) => {
                uni += w(y);
                j += 1;
            }
            (None, None) => break,
        }
    }
    if uni == 0.0 { 0.0 } else { inter / uni }
}

/// Banded Levenshtein distance, normalised to a similarity. `None` when the table would exceed
/// `max_cells` (the caller reports the component as unsupported rather than guessing).
pub fn banded_edit_similarity(a: &[u16], b: &[u16], max_cells: usize) -> Option<f64> {
    let (n, m) = (a.len(), b.len());
    if n == 0 && m == 0 {
        return None;
    }
    let longest = n.max(m);
    let diff = n.abs_diff(m);
    let band = (longest / 5).max(16).max(diff);
    if (band * 2 + 1).saturating_mul(n.max(1)) > max_cells {
        return None;
    }
    let inf = u32::MAX / 2;
    let w = 2 * band + 1;
    let mut prev = vec![inf; w];
    let mut cur = vec![inf; w];
    // row 0: distance j for j in 0..=band
    for (k, p) in prev.iter_mut().enumerate() {
        let j = k as isize - band as isize;
        if (0..=m as isize).contains(&j) {
            *p = j as u32;
        }
    }
    for i in 1..=n {
        for x in cur.iter_mut() {
            *x = inf;
        }
        for k in 0..w {
            let j = i as isize + k as isize - band as isize;
            if j < 0 || j > m as isize {
                continue;
            }
            let j = j as usize;
            let mut best = inf;
            if j == 0 {
                best = i as u32;
            } else {
                // substitution / match: prev[k]
                let sub = prev[k].saturating_add(u32::from(a[i - 1] != b[j - 1]));
                best = best.min(sub);
                // insertion in a (cur[k-1])
                if k > 0 {
                    best = best.min(cur[k - 1].saturating_add(1));
                }
            }
            // deletion (prev[k+1])
            if k + 1 < w {
                best = best.min(prev[k + 1].saturating_add(1));
            }
            cur[k] = best;
        }
        std::mem::swap(&mut prev, &mut cur);
    }
    let k = (m as isize - n as isize + band as isize) as usize;
    let d = prev.get(k).copied().unwrap_or(inf);
    if d >= inf {
        return Some(0.0);
    }
    Some(1.0 - f64::from(d.min(longest as u32)) / longest as f64)
}

fn concat_sets(f: &Features, prefix: &str) -> Vec<u64> {
    let mut v: Vec<u64> = f
        .sets
        .iter()
        .filter(|(k, _)| k.starts_with(prefix))
        .flat_map(|(k, s)| {
            let tag = k
                .bytes()
                .fold(0u64, |h, b| h.wrapping_mul(131).wrapping_add(u64::from(b)));
            s.iter().map(move |x| mix2(*x, tag)).collect::<Vec<_>>()
        })
        .collect();
    v.sort_unstable();
    v.dedup();
    v
}

struct Cell {
    avail: FeatureAvailability,
    sim: Option<f64>,
}
fn cell(avail: FeatureAvailability, sim: Option<f64>) -> Cell {
    Cell { avail, sim }
}
fn miss() -> Cell {
    cell(FeatureAvailability::Missing, None)
}
fn unsupported() -> Cell {
    cell(FeatureAvailability::Unsupported, None)
}

fn set_cell(a: &[u64], b: &[u64], skip_both_empty: bool) -> Cell {
    if a.is_empty() && b.is_empty() && skip_both_empty {
        return miss();
    }
    cell(FeatureAvailability::Available, Some(jaccard(a, b)))
}

fn level_rank(l: Completeness) -> u8 {
    match l {
        Completeness::CompleteWithinModel => 0,
        Completeness::Partial => 1,
        Completeness::BudgetExceeded => 2,
        Completeness::Unsupported => 3,
    }
}

/// Compare two deep descriptions. `context` is the agreement with already-matched neighbours,
/// when there is any to speak of. Fails only on incompatible schemas.
pub fn compare_deep(
    q: &Deep,
    c: &Deep,
    target: &TargetIndex<'_>,
    cfg: &MatchConfig,
    context: Option<f64>,
    edit_cells: usize,
) -> Result<MatchSimilarity, MatchError> {
    // the existing comparison owns the schema check
    q.fp.compare(&c.fp)?;
    let worst = level_rank(q.level).max(level_rank(c.level));
    let dataflow_avail = match worst {
        0 => FeatureAvailability::Available,
        1 => FeatureAvailability::Partial,
        _ => FeatureAvailability::Unsupported,
    };
    let degrade = |cl: Cell| -> Cell {
        match (cl.sim, dataflow_avail) {
            (_, FeatureAvailability::Unsupported) => unsupported(),
            (Some(_), FeatureAvailability::Partial)
                if cl.avail == FeatureAvailability::Available =>
            {
                Cell {
                    avail: FeatureAvailability::Partial,
                    sim: cl.sim,
                }
            }
            _ => cl,
        }
    };
    let idf_s = |h: u64| target.idf(target.df_string(h));
    let idf_i = |h: u64| target.idf(target.df_import(h));
    let idf_v = |h: u64| target.idf(target.df_vt(h));
    let fq = &q.features;
    let fc = &c.features;
    let wl_q = merge_sorted(&q.wl, &concat_sets(fq, "cfg.shape"));
    let wl_c = merge_sorted(&c.wl, &concat_sets(fc, "cfg.shape"));
    let mut cells: Vec<(Component, Cell)> = Vec::new();
    cells.push((
        Component::RawBytes,
        cell(
            FeatureAvailability::Available,
            Some(f64::from(
                q.cheap.raw == c.cheap.raw && q.cheap.len == c.cheap.len,
            )),
        ),
    ));
    cells.push((
        Component::ByteWildcards,
        if q.wild.is_empty() && c.wild.is_empty() {
            miss()
        } else {
            set_cell(&q.wild, &c.wild, true)
        },
    ));
    let have_norm = !q.ngrams.is_empty() || !c.ngrams.is_empty();
    cells.push((
        Component::NormalizedNgrams,
        if have_norm {
            degrade(set_cell(&q.ngrams, &c.ngrams, true))
        } else {
            unsupported()
        },
    ));
    cells.push((
        Component::NormalizedBag,
        if have_norm {
            degrade(cell(
                FeatureAvailability::Available,
                Some(multiset_ratio(&q.bag, &c.bag)),
            ))
        } else {
            unsupported()
        },
    ));
    cells.push((
        Component::EditDistance,
        if have_norm {
            match banded_edit_similarity(&q.seq, &c.seq, edit_cells) {
                Some(s) => degrade(cell(FeatureAvailability::Available, Some(s))),
                None => unsupported(),
            }
        } else {
            unsupported()
        },
    ));
    cells.push((Component::CfgShape, set_cell(&wl_q, &wl_c, true)));
    cells.push((
        Component::Branches,
        set_cell(
            fq.sets.get("cfg.edge_kinds").map_or(&[][..], |v| v),
            fc.sets.get("cfg.edge_kinds").map_or(&[][..], |v| v),
            true,
        ),
    ));
    let (qc, cc) = (&q.fp.control_flow, &c.fp.control_flow);
    cells.push((
        Component::Loops,
        if qc.loops == 0 && cc.loops == 0 {
            miss()
        } else {
            let d1 = qc.loops.abs_diff(cc.loops);
            let d2 = qc.max_loop_depth.abs_diff(cc.max_loop_depth);
            cell(
                FeatureAvailability::Available,
                Some(0.5 / (1.0 + f64::from(d1)) + 0.5 / (1.0 + f64::from(d2))),
            )
        },
    ));
    cells.push((
        Component::DataFlow,
        match q.fp.dataflow.is_some() && c.fp.dataflow.is_some() {
            true => degrade(set_cell(
                &concat_sets(fq, "flow."),
                &concat_sets(fc, "flow."),
                true,
            )),
            false => unsupported(),
        },
    ));
    cells.push((
        Component::Strings,
        if q.cheap.strings.is_empty() && c.cheap.strings.is_empty() {
            miss()
        } else {
            cell(
                FeatureAvailability::Available,
                Some(weighted_jaccard(&q.cheap.strings, &c.cheap.strings, idf_s)),
            )
        },
    ));
    cells.push((
        Component::Imports,
        if q.cheap.imports.is_empty() && c.cheap.imports.is_empty() {
            miss()
        } else {
            cell(
                FeatureAvailability::Available,
                Some(weighted_jaccard(&q.cheap.imports, &c.cheap.imports, idf_i)),
            )
        },
    ));
    cells.push((
        Component::Fields,
        degrade(set_cell(
            fq.sets.get("data.fields").map_or(&[][..], |v| v),
            fc.sets.get("data.fields").map_or(&[][..], |v| v),
            true,
        )),
    ));
    cells.push((
        Component::Constants,
        degrade(set_cell(
            fq.sets.get("data.constants").map_or(&[][..], |v| v),
            fc.sets.get("data.constants").map_or(&[][..], |v| v),
            true,
        )),
    ));
    cells.push((Component::Calls, {
        let a = merge_sorted(
            &concat_sets(fq, "calls.kinds"),
            &concat_sets(fq, "calls.virtual_slots"),
        );
        let b = merge_sorted(
            &concat_sets(fc, "calls.kinds"),
            &concat_sets(fc, "calls.virtual_slots"),
        );
        set_cell(&a, &b, true)
    }));
    cells.push((
        Component::Vtable,
        if q.cheap.vt.is_empty() && c.cheap.vt.is_empty() {
            miss()
        } else {
            cell(
                FeatureAvailability::Available,
                Some(weighted_jaccard(&q.cheap.vt, &c.cheap.vt, idf_v)),
            )
        },
    ));
    cells.push((
        Component::Context,
        match context {
            Some(s) if cfg.use_context => cell(FeatureAvailability::Available, Some(s)),
            _ => miss(),
        },
    ));
    Ok(combine(cells, cfg))
}

fn merge_sorted(a: &[u64], b: &[u64]) -> Vec<u64> {
    let mut v = a.to_vec();
    v.extend_from_slice(b);
    v.sort_unstable();
    v.dedup();
    v
}

fn combine(cells: Vec<(Component, Cell)>, cfg: &MatchConfig) -> MatchSimilarity {
    let mut comps = Vec::with_capacity(cells.len());
    let (mut num, mut den, mut nominal) = (0.0, 0.0, 0.0);
    let (mut inum, mut iden) = (0.0, 0.0);
    for (comp, cl) in cells {
        let enabled = cfg.enabled & comp.bit() != 0;
        let w = cfg.weights.get(comp);
        let comparable = matches!(
            cl.avail,
            FeatureAvailability::Available | FeatureAvailability::Partial
        );
        let eff = match cl.avail {
            FeatureAvailability::Partial => w * cfg.partial_factor,
            _ => w,
        };
        let contributed = enabled && comparable && eff > 0.0;
        if enabled && (comp != Component::Context || comparable) {
            nominal += w;
        }
        if contributed {
            let s = cl.sim.unwrap_or(0.0);
            num += eff * s;
            den += eff;
            if comp != Component::Context {
                inum += eff * s;
                iden += eff;
            }
        }
        comps.push(ComponentScore {
            component: comp,
            availability: cl.avail,
            similarity: cl.sim,
            weight: w,
            contributed,
        });
    }
    MatchSimilarity {
        components: comps,
        score: if den > 0.0 { num / den } else { 0.0 },
        coverage: if nominal > 0.0 { den / nominal } else { 0.0 },
        intrinsic_score: if iden > 0.0 { inum / iden } else { 0.0 },
    }
}
