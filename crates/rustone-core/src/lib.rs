//! Types shared by every Rustone crate.
//!
//! * [`Error`] — one error type; malformed input is always an `Err`, never a panic.
//! * [`Va`], [`Rva`], [`FileOffset`] — distinct address spaces so they cannot be mixed by accident.
//! * [`Sha256Hex`], [`BinaryId`] — the identity of an executable. Everything Rustone records about
//!   a binary is keyed by it; data of different executables is never combined.

mod address;
mod error;
mod identity;
#[cfg(feature = "testing")]
pub mod testing;

pub use address::{AddrRange, FileOffset, Rva, Va};
pub use error::{Error, Result};
pub use identity::{BinaryId, Sha256Hex, sha256_hex};

/// Version of the analysis engine. Part of every cache key: bump it whenever a result could change.
pub const ENGINE_VERSION: &str = "foundation/1";
/// Version of the persisted data schemas (cache files, reports).
pub const SCHEMA_VERSION: u32 = 1;
/// Tool version as reported in reports.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
