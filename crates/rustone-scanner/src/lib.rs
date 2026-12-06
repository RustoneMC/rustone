//! Byte-signature scanning.
//!
//! A signature is one *strategy* among several (strings, call relations, RTTI); it is brittle by
//! nature — any compiler or optimisation change moves bytes — and this crate is built so that
//! brittleness shows up as an explicit outcome instead of a wrong answer:
//!
//! * [`scan`] returns **every** match, sorted by address;
//! * [`resolve`] reports [`Outcome::Unique`] only when exactly one match survives the filters, and
//!   [`Outcome::Ambiguous`] otherwise — it never returns "the first one";
//! * patterns made only of wildcards, or with too few literal bytes, are rejected at parse time;
//! * a [`ScanCache`] keyed by the executable's SHA-256 can never serve one binary's matches to another.

mod cache;
mod pattern;
mod scan;

pub use cache::ScanCache;
pub use pattern::{ParseError, Pattern, Step};
pub use scan::{Match, Outcome, Scope, annotate, resolve, scan};

#[cfg(test)]
mod tests;
