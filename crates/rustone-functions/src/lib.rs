//! Function recovery.
//!
//! A function is not "anything that looks like a prologue" and not "any call target". This crate
//! keeps the categories apart and records where each fact came from:
//!
//! | class | basis |
//! |---|---|
//! | **confirmed** | `.eh_frame` FDE (start *and* length), a defined function symbol, or the entry point |
//! | **candidate** | start of code that is the target of a direct `call` but that no metadata covers |
//! | **thunk** | a confirmed or candidate function whose body is only an adjust-and-jump pattern |
//! | **interior target** | a branch/call target strictly inside a confirmed function — *not* a function |
//! | **unknown region** | executable bytes that no function covers and that are not alignment padding |
//!
//! Boundaries are only exact for confirmed functions; for candidates the end is unknown and the
//! record says so.

mod fde;
mod model;
mod recover;
pub mod recovery;
mod thunk;
pub mod thunks;
pub mod validation;

pub use model::*;
pub use recover::{CallTarget, FunctionConfig, recover_metadata, recover_metadata_with};
pub use recovery::{RecoveryConfig, RecoveryReport, recover_advanced};

#[cfg(test)]
mod tests;
