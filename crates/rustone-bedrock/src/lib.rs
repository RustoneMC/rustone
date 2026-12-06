//! Bedrock Data integration.
//!
//! Rustone and Bedrock Data meet only at a **data contract**: JSON documents with published
//! schemas. This crate reads them; it does not link against Bedrock Data, does not download
//! anything, and never writes to a registry.
//!
//! * [`Registry`] reads a registry directory (layouts 1 and 2) and returns build manifests, each
//!   validated against the vendored `build.schema.json` first;
//! * [`verify_executable`] proves that a file *is* the build a manifest describes (SHA-256 is
//!   authoritative; the Build ID is a cross-check);
//! * [`events`] parses and validates registry events (schema version 1, closed schema; unknown
//!   versions are rejected) and [`AnalysisRequirement::plan`] turns the recommendation into the
//!   stages Rustone would run — for the *new* build only: no analysis data is ever carried from
//!   the previous build.
//!
//! Manifest signatures are **not** verified here; the signature status is reported as recorded.

mod events;
mod registry;
mod schema;
mod verify;

pub use events::{
    Analysis, AnalysisPlan, AnalysisRequirement, BuildRef, Event, EventKind, Stage, parse_events,
    read_events,
};
pub use registry::{BuildManifest, Registry};
pub use verify::{Check, CheckOutcome, Verification, verify_executable};

#[cfg(test)]
mod tests;
