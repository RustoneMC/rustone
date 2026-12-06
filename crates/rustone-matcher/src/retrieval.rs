//! Candidate retrieval (stage 2): which functions of the target are worth comparing at all.
//!
//! A function that retrieval drops can never be matched, so the recall of this stage is measured
//! on its own (`matcher-validation.md`). Retrieval uses only the *cheap* features of the index:
//!
//! * identical bytes (hash, confirmed later);
//! * rare strings, imports and type anchors, each key contributing its IDF; keys whose posting
//!   list is longer than `max_posting` are skipped as ubiquitous;
//! * agreement with already-matched neighbours (callers of the image of a callee, …);
//! * as a last resort only, the functions of the closest size — reported as such, and never
//!   enough on its own for a decision.
//!
//! No pair of functions is ever enumerated: the work is the sum of the posting lists of the
//! query's own keys.

use std::collections::HashMap;

use rustone_semantic::FunctionFingerprint;
use serde::{Deserialize, Serialize};

use crate::candidate::{FunctionId, MatchBudget};
use crate::index::{Cheap, TargetIndex};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    pub len: Option<u32>,
    pub raw: Option<u64>,
    pub strings: Vec<u64>,
    pub imports: Vec<u64>,
    pub vt: Vec<u64>,
    pub imms: Vec<u64>,
    pub calls: u16,
}

impl Query {
    pub fn from_cheap(c: &Cheap) -> Query {
        Query {
            len: Some(c.len),
            raw: Some(c.raw),
            strings: c.strings.clone(),
            imports: c.imports.clone(),
            vt: c.vt.clone(),
            imms: c.imms.clone(),
            calls: c.calls,
        }
    }
    /// Retrieval from a fingerprint alone (no bytes, no type anchors): strings and imports.
    pub fn from_fingerprint(fp: &FunctionFingerprint) -> Query {
        let f = fp.features();
        let mut strings: Vec<u64> = f.sets.get("data.strings").cloned().unwrap_or_default();
        let mut imports: Vec<u64> = f.sets.get("calls.imports").cloned().unwrap_or_default();
        strings.sort_unstable();
        strings.dedup();
        imports.sort_unstable();
        imports.dedup();
        Query {
            len: None,
            raw: None,
            strings,
            imports,
            vt: vec![],
            imms: vec![],
            calls: 0,
        }
    }
}

pub const VIA_RAW: u8 = 1;
pub const VIA_STRING: u8 = 2;
pub const VIA_IMPORT: u8 = 4;
pub const VIA_TYPE: u8 = 8;
pub const VIA_CONTEXT: u8 = 16;
pub const VIA_SIZE: u8 = 32;
pub const VIA_IMM: u8 = 64;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Retrieved {
    pub function: FunctionId,
    pub score: f64,
    pub via: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RetrievalStats {
    pub keys_used: u32,
    pub keys_skipped_ubiquitous: u32,
    pub postings_scanned: u64,
    pub candidates_before_cap: u32,
    pub candidates: u32,
    pub size_fallback_added: u32,
    pub micros: u64,
}

/// `context`: functions of the target suggested by the neighbours of the query that were matched
/// before (callers of a callee's image, callees of a caller's image).
pub fn retrieve(
    target: &TargetIndex<'_>,
    q: &Query,
    budget: &MatchBudget,
    context: &[FunctionId],
) -> (Vec<Retrieved>, RetrievalStats) {
    let t0 = std::time::Instant::now();
    let mut st = RetrievalStats::default();
    let mut acc: HashMap<FunctionId, (f64, u8)> = HashMap::new();
    if let (Some(raw), true) = (q.raw, budget.use_raw) {
        for f in target.with_raw(raw) {
            if q.len.is_none_or(|l| target.len_of(f) == l) {
                let e = acc.entry(f).or_insert((0.0, 0));
                e.0 += 1_000.0;
                e.1 |= VIA_RAW;
            }
        }
    }
    let mut add = |post: &[(u64, u32)], via: u8, st: &mut RetrievalStats| {
        if post.is_empty() {
            return;
        }
        if post.len() > budget.max_posting {
            st.keys_skipped_ubiquitous += 1;
            return;
        }
        st.keys_used += 1;
        st.postings_scanned += post.len() as u64;
        let w = target.idf(post.len());
        for p in post {
            let e = acc.entry(p.1).or_insert((0.0, 0));
            e.0 += w;
            e.1 |= via;
        }
    };
    for &h in &q.strings {
        add(target.with_string(h), VIA_STRING, &mut st);
    }
    for &h in &q.imports {
        add(target.with_import(h), VIA_IMPORT, &mut st);
    }
    for &h in &q.vt {
        add(target.with_vt(h), VIA_TYPE, &mut st);
    }
    for &h in &q.imms {
        add(target.with_imm(h), VIA_IMM, &mut st);
    }
    for &f in context {
        let e = acc.entry(f).or_insert((0.0, 0));
        e.0 += 3.0;
        e.1 |= VIA_CONTEXT;
    }
    st.candidates_before_cap = acc.len() as u32;
    let mut v: Vec<Retrieved> = acc
        .into_iter()
        .map(|(function, (score, via))| Retrieved {
            function,
            score,
            via,
        })
        .collect();
    v.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then(a.function.cmp(&b.function))
    });
    v.truncate(budget.max_candidates);
    if v.len() < budget.size_fallback
        && let Some(len) = q.len
    {
        {
            let have: std::collections::HashSet<FunctionId> =
                v.iter().map(|r| r.function).collect();
            let want = budget.size_fallback - v.len();
            for f in target.nearest_len(len, want + have.len()) {
                if v.len() >= budget.size_fallback {
                    break;
                }
                if !have.contains(&f) {
                    v.push(Retrieved {
                        function: f,
                        score: 0.0,
                        via: VIA_SIZE,
                    });
                    st.size_fallback_added += 1;
                }
            }
        }
    }
    st.candidates = v.len() as u32;
    st.micros = t0.elapsed().as_micros() as u64;
    (v, st)
}

/// Cheap similarity of the query to one candidate, used only to decide which candidates get the
/// expensive analysis first. Components that do not exist on either side are left out.
pub fn prescore(target: &TargetIndex<'_>, q: &Query, f: FunctionId) -> f64 {
    let mut parts: Vec<f64> = Vec::with_capacity(5);
    let wj = |a: &[u64], b: &[u64], df: &dyn Fn(u64) -> usize| {
        crate::similarity::weighted_jaccard(a, b, |h| target.idf(df(h)))
    };
    let cs = target.strings_of(f);
    if !(q.strings.is_empty() && cs.is_empty()) {
        parts.push(wj(&q.strings, cs, &|h| target.df_string(h)));
    }
    let ci = target.imports_of(f);
    if !(q.imports.is_empty() && ci.is_empty()) {
        parts.push(wj(&q.imports, ci, &|h| target.df_import(h)));
    }
    let cv = target.vt_of(f);
    if !(q.vt.is_empty() && cv.is_empty()) {
        parts.push(wj(&q.vt, cv, &|h| target.df_vt(h)));
    }
    let ci2 = target.imms_of(f);
    if !(q.imms.is_empty() && ci2.is_empty()) {
        parts.push(wj(&q.imms, ci2, &|h| target.df_imm(h)));
    }
    if let Some(l) = q.len {
        let (a, b) = (f64::from(l.max(1)), f64::from(target.len_of(f).max(1)));
        parts.push((1.0 - (a / b).ln().abs() / 8f64.ln()).clamp(0.0, 1.0));
    }
    let dc = f64::from(q.calls.abs_diff(target.calls_of(f)));
    parts.push(1.0 / (1.0 + dc / (1.0 + f64::from(q.calls.max(target.calls_of(f))) / 2.0)));
    parts.iter().sum::<f64>() / parts.len() as f64
}
