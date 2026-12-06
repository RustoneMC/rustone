//! Anchors: the strings, imports and type facts a function carries, and how rare each is.
//!
//! Rarity is measured in the **target executable's own corpus** (document frequency over every
//! function with a known extent) and, when a source index is available, in the source too: an
//! anchor that is rare in one build and ubiquitous in the other is not exclusive. An exclusive
//! anchor shared by two functions is *evidence*, never an identification: the function may have
//! been split, merged or copied, and a string may be moved between functions by a refactoring.

use serde::{Deserialize, Serialize};

use crate::index::{Cheap, TargetIndex};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorKind {
    String,
    Import,
    /// A vtable the function installs, or the virtual slot it occupies.
    Type,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Rarity {
    /// Not in the target at all.
    Absent,
    /// Referenced by exactly one function of the target.
    Exclusive,
    /// 2–8 functions.
    Rare,
    /// 9–200.
    Common,
    /// More than 200: carries almost no information.
    Ubiquitous,
}

impl Rarity {
    pub fn from_df(df: usize) -> Rarity {
        match df {
            0 => Rarity::Absent,
            1 => Rarity::Exclusive,
            2..=8 => Rarity::Rare,
            9..=200 => Rarity::Common,
            _ => Rarity::Ubiquitous,
        }
    }
    /// Informative enough to count as supporting or contradicting evidence.
    pub fn is_informative(self) -> bool {
        matches!(self, Rarity::Exclusive | Rarity::Rare)
    }
}

/// How the function holds the anchor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Directness {
    /// The function's own instructions reference it.
    Direct,
    /// Held by a matched neighbour (contextual), not by the function itself.
    Derived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Anchor {
    pub kind: AnchorKind,
    pub key: u64,
    pub df_target: usize,
    /// Document frequency in the source build when known.
    pub df_source: Option<usize>,
    pub rarity: Rarity,
    pub directness: Directness,
}

impl Anchor {
    /// Rare in the target *and*, when known, in the source.
    pub fn is_informative(&self) -> bool {
        self.rarity.is_informative() && self.df_source.is_none_or(|d| d <= 8)
    }
}

/// Anchors of a query function, measured against `target` (and `source` when given).
pub fn query_anchors(
    q: &Cheap,
    target: &TargetIndex<'_>,
    source: Option<&TargetIndex<'_>>,
) -> Vec<Anchor> {
    let mut out = Vec::new();
    for &h in &q.strings {
        let df = target.df_string(h);
        out.push(Anchor {
            kind: AnchorKind::String,
            key: h,
            df_target: df,
            df_source: source.map(|s| s.df_string(h)),
            rarity: Rarity::from_df(df),
            directness: Directness::Direct,
        });
    }
    for &h in &q.imports {
        let df = target.df_import(h);
        out.push(Anchor {
            kind: AnchorKind::Import,
            key: h,
            df_target: df,
            df_source: source.map(|s| s.df_import(h)),
            rarity: Rarity::from_df(df),
            directness: Directness::Direct,
        });
    }
    for &h in &q.vt {
        let df = target.df_vt(h);
        out.push(Anchor {
            kind: AnchorKind::Type,
            key: h,
            df_target: df,
            df_source: source.map(|s| s.df_vt(h)),
            rarity: Rarity::from_df(df),
            directness: Directness::Direct,
        });
    }
    out
}
