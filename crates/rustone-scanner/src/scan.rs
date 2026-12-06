use memchr::memmem;
use rayon::prelude::*;
use rustone_binary::Binary;
use rustone_core::{Error, Result};
use rustone_functions::FunctionTable;
use serde::{Deserialize, Serialize};

use crate::pattern::{Pattern, Step};

/// Where to look.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Scope {
    /// Only these sections (by name). Empty = every section the filters below admit.
    pub sections: Vec<String>,
    /// Restrict to executable memory (the default; a code signature has no business in `.rodata`).
    pub executable_only: bool,
    /// Optional `[start, end)` window.
    pub range: Option<(u64, u64)>,
    /// Require the match (or its resolved target) to be the start of a function in the table.
    pub require_function_start: bool,
}

impl Default for Scope {
    fn default() -> Self {
        Scope {
            sections: vec![],
            executable_only: true,
            range: None,
            require_function_start: false,
        }
    }
}

impl Scope {
    pub fn canonical(&self) -> String {
        format!(
            "sec={:?};exec={};range={:?};fn={}",
            self.sections, self.executable_only, self.range, self.require_function_start
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Match {
    /// Address of the first matched byte.
    pub address: u64,
    /// Address after applying the pattern's resolution steps; equals `address` when there are none.
    pub resolved: u64,
    /// The resolved address is the start of a function in the supplied table.
    pub at_function_start: bool,
    /// Offset of the resolved address inside a known function (exact boundaries only).
    pub inside_function: Option<(u64, u64)>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    NotFound,
    Unique(Match),
    /// More than one match survived: the caller must decide, this crate does not.
    Ambiguous(Vec<Match>),
}

fn apply_steps(bin: &Binary, m: u64, steps: &[Step]) -> Option<u64> {
    let mut cur = m;
    for s in steps {
        match *s {
            Step::Rel32 {
                disp_offset,
                insn_end,
            } => {
                let d = bin
                    .slice_va(rustone_core::Va(m + u64::from(disp_offset)), 4)
                    .ok()?;
                let disp = i64::from(i32::from_le_bytes([d[0], d[1], d[2], d[3]]));
                cur = (m + u64::from(insn_end)).checked_add_signed(disp)?;
                if !bin.is_mapped(cur) {
                    return None;
                }
            }
            Step::Add(n) => cur = cur.checked_add_signed(n)?,
        }
    }
    Some(cur)
}

/// Every match of `pat` in scope, sorted by address. Matches whose resolution step fails
/// (target outside the image, arithmetic overflow) are dropped, not guessed.
pub fn scan(bin: &Binary, pat: &Pattern, scope: &Scope) -> Result<Vec<Match>> {
    let mut regions: Vec<(u64, &[u8])> = Vec::new();
    for sec in &bin.sections {
        if !sec.file_backed || sec.size == 0 {
            continue;
        }
        if scope.executable_only && !sec.perms.exec {
            continue;
        }
        if !scope.sections.is_empty() && !scope.sections.contains(&sec.name) {
            continue;
        }
        let (mut lo, mut hi) = (sec.addr, sec.addr + sec.size);
        if let Some((a, b)) = scope.range {
            lo = lo.max(a);
            hi = hi.min(b);
            if lo >= hi {
                continue;
            }
        }
        let data = bin
            .slice_offset(sec.offset + (lo - sec.addr), hi - lo)
            .map_err(|e| Error::Other(format!("section {}: {e}", sec.name)))?;
        regions.push((lo, data));
    }
    let (aoff, anchor) = pat.anchor();
    let finder = memmem::Finder::new(anchor);
    let plen = pat.len();
    let mut hits: Vec<u64> = regions
        .par_iter()
        .flat_map_iter(|&(base, data)| {
            let finder = &finder;
            // Chunk very large sections so the search parallelises; chunks overlap by the pattern length.
            const CHUNK: usize = 8 << 20;
            let nchunks = data.len().div_ceil(CHUNK).max(1);
            (0..nchunks)
                .into_par_iter()
                .flat_map_iter(move |c| {
                    let start = c * CHUNK;
                    let end = (start + CHUNK + plen).min(data.len());
                    let part = &data[start..end];
                    let mut v = Vec::new();
                    // `find_iter` reports non-overlapping hits and would silently drop a match that
                    // overlaps the previous one — which could make an ambiguous signature look
                    // unique. Restart one byte after every hit instead.
                    let mut from = 0;
                    while let Some(rel) = finder.find(&part[from..]) {
                        let pos = from + rel;
                        from = pos + 1;
                        // Only take hits that begin in this chunk's own range, to avoid duplicates.
                        let Some(ms) = (start + pos).checked_sub(aoff) else {
                            continue;
                        };
                        if pos >= CHUNK && c + 1 < nchunks || ms + plen > data.len() {
                            continue;
                        }
                        if pat.matches_at(&data[ms..]) {
                            v.push(base + ms as u64);
                        }
                    }
                    v
                })
                .collect::<Vec<_>>()
        })
        .collect();
    hits.sort_unstable();
    hits.dedup();
    let mut out = Vec::new();
    for h in hits {
        let Some(resolved) = apply_steps(bin, h, &pat.steps) else {
            continue;
        };
        out.push(Match {
            address: h,
            resolved,
            at_function_start: false,
            inside_function: None,
        });
    }
    Ok(out)
}

/// Attach function-boundary facts to matches.
pub fn annotate(matches: &mut [Match], ft: &FunctionTable) {
    for m in matches {
        m.at_function_start = ft.get(m.resolved).is_some();
        m.inside_function = ft
            .containing(m.resolved)
            .filter(|c| c.exact)
            .map(|c| (c.function.start, m.resolved - c.function.start));
    }
}

/// Scan, annotate, filter by scope, and decide. Never picks among several matches.
pub fn resolve(
    bin: &Binary,
    pat: &Pattern,
    scope: &Scope,
    ft: Option<&FunctionTable>,
) -> Result<Outcome> {
    let mut ms = scan(bin, pat, scope)?;
    if let Some(ft) = ft {
        annotate(&mut ms, ft);
    }
    if scope.require_function_start {
        if ft.is_none() {
            return Err(Error::Other(
                "require_function_start needs a function table".into(),
            ));
        }
        ms.retain(|m| m.at_function_start);
    }
    Ok(match ms.len() {
        0 => Outcome::NotFound,
        1 => Outcome::Unique(ms[0]),
        _ => Outcome::Ambiguous(ms),
    })
}
