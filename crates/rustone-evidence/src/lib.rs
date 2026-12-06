//! Evidence for identifying a symbol in one specific executable.
//!
//! The rules, stated once:
//!
//! * Evidence belongs to **one executable** (SHA-256); a set refuses evidence from another.
//! * Some evidence *identifies* (a string reference, a byte pattern, an RTTI slot, a call relation),
//!   some only *validates* (the address is a function boundary; the instruction has a property).
//!   Validation can reject a claim but never makes it more likely to be right.
//! * Evidence is **independent** of other evidence only if their dependency roots are disjoint:
//!   two facts derived from the same observation count once. Independence is computed from the
//!   dependency graph, never asserted.
//! * Independent observations must also span at least `min_families` *kinds* of observation
//!   (text, type metadata, loader data, …): several strings in one function are one kind.
//! * The outcome comes from explicit [`Criteria`], not from a score. [`Decision`] carries counts of
//!   independent evidence — an ordinal fact, not a probability.

mod decide;
mod model;

pub use decide::{Claim, Criteria, Decision, Verdict, decide};
pub use model::{Evidence, EvidenceId, EvidenceKind, EvidenceSet, Family, NewEvidence, Validation};

#[cfg(test)]
mod tests;
