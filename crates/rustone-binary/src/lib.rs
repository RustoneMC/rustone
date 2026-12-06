//! ELF64 binary engine.
//!
//! Loads an executable (memory-mapped, read-only), validates it as untrusted input and exposes
//! sections, segments, dynamic symbols, relocations and checked VA / RVA / file-offset translation.
//!
//! PE32+ is *detected* and rejected with [`rustone_core::Error::Unsupported`]; the
//! [`BinaryFormat`] enum and the address-space API are format-neutral so a PE loader can be added
//! without changing callers. Windows is not supported in this version.

mod backing;
mod binary;
mod model;
mod strings;

pub mod testing;

pub use binary::Binary;
pub use model::*;
pub use strings::{FoundString, find_containing_strings, find_exact_string, scan_strings};

#[cfg(test)]
mod tests;
