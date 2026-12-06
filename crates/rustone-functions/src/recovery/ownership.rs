//! Who owns each executable byte.
//!
//! One interpretation is not forced when the binary supports two: a block reached by two
//! functions is `Shared`, bytes two extents claim inconsistently are `Conflict`.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CodeOwnership {
    /// Index into [`super::RecoveryReport::functions`].
    Function(u32),
    Shared(Vec<u32>),
    Padding,
    EmbeddedData,
    Unknown,
    Conflict,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnedRange {
    pub start: u64,
    pub end: u64,
    pub owner: CodeOwnership,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnershipSummary {
    pub function_bytes: u64,
    pub shared_bytes: u64,
    pub padding_bytes: u64,
    pub embedded_data_bytes: u64,
    pub unknown_bytes: u64,
    pub conflict_bytes: u64,
}

/// `claims`: `(start, end, function index)`; `data`: jump-table ranges inside executable memory;
/// `sections`: executable section ranges `(lo, hi)`; `is_padding(a, b)` says whether a gap is filler.
pub fn build(
    claims: &[(u64, u64, u32)],
    data: &[(u64, u64)],
    sections: &[(u64, u64)],
    is_padding: &dyn Fn(u64, u64) -> bool,
) -> (Vec<OwnedRange>, OwnershipSummary) {
    // boundaries of every claim
    let mut cuts: Vec<u64> =
        Vec::with_capacity(claims.len() * 2 + data.len() * 2 + sections.len() * 2);
    for &(a, b, _) in claims {
        cuts.push(a);
        cuts.push(b);
    }
    for &(a, b) in data {
        cuts.push(a);
        cuts.push(b);
    }
    for &(a, b) in sections {
        cuts.push(a);
        cuts.push(b);
    }
    cuts.sort_unstable();
    cuts.dedup();
    let mut by_start: Vec<(u64, u64, u32)> = claims.to_vec();
    by_start.sort_unstable();
    let mut out: Vec<OwnedRange> = Vec::new();
    let mut sum = OwnershipSummary::default();
    let mut active: Vec<(u64, u32)> = Vec::new(); // (end, fn)
    let mut next_claim = 0usize;
    let in_section = |a: u64| {
        let i = sections.partition_point(|s| s.1 <= a);
        sections.get(i).is_some_and(|s| s.0 <= a)
    };
    for w in cuts.windows(2) {
        let (a, b) = (w[0], w[1]);
        if a >= b || !in_section(a) {
            continue;
        }
        while next_claim < by_start.len() && by_start[next_claim].0 <= a {
            active.push((by_start[next_claim].1, by_start[next_claim].2));
            next_claim += 1;
        }
        active.retain(|x| x.0 > a);
        let len = b - a;
        let owner = if !active.is_empty() {
            let mut ids: Vec<u32> = active.iter().map(|x| x.1).collect();
            ids.sort_unstable();
            ids.dedup();
            if ids.len() == 1 {
                sum.function_bytes += len;
                CodeOwnership::Function(ids[0])
            } else {
                sum.shared_bytes += len;
                CodeOwnership::Shared(ids)
            }
        } else if data.iter().any(|d| d.0 <= a && b <= d.1) {
            sum.embedded_data_bytes += len;
            CodeOwnership::EmbeddedData
        } else if is_padding(a, b) {
            sum.padding_bytes += len;
            CodeOwnership::Padding
        } else {
            sum.unknown_bytes += len;
            CodeOwnership::Unknown
        };
        match out.last_mut() {
            Some(l)
                if l.end == a
                    && l.owner == owner
                    && !matches!(owner, CodeOwnership::Function(_)) =>
            {
                l.end = b
            }
            _ => out.push(OwnedRange {
                start: a,
                end: b,
                owner,
            }),
        }
    }
    (out, sum)
}
