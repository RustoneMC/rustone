//! Disagreements between interpretations, recorded instead of resolved by fiat.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictKind {
    /// Two functions' traced extents overlap.
    OverlappingExtents,
    /// A traced extent disagrees with the unwind metadata (end earlier or later).
    MetadataMismatch,
    /// An address with references lies inside another function.
    InteriorReference,
    /// A path runs from one function into the start of another.
    FallThroughIntoFunction,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conflict {
    pub kind: ConflictKind,
    pub a: u64,
    pub b: u64,
    pub detail: String,
}
