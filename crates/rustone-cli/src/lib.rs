//! The `rustone` command-line tool, as a library so that it can be tested.
//!
//! * [`pipeline`] — runs the analysis stages on one executable, with per-stage timing;
//! * [`cache`] — the analysis database: keyed by executable SHA-256, engine version, schema version
//!   and analysis configuration; checksummed, atomically written, discarded on any doubt;
//! * [`commands`] — one function per CLI command, returning data that is rendered as text or JSON.

pub mod cache;
pub mod cli;
pub mod commands;
pub mod pipeline;
pub mod render;

/// Version of the analysis engine as recorded in cache keys and reports.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Bump when any persisted structure changes shape.
pub const CACHE_SCHEMA: u32 = 3;
/// Version of the engine *and* a digest of the sources it was built from.
pub const ENGINE_ID: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    "+",
    env!("RUSTONE_SOURCE_DIGEST")
);

#[cfg(test)]
mod tests;
