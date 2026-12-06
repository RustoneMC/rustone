//! Itanium C++ RTTI recovery.
//!
//! The ABI fixes the shape of the data (`typeinfo`, vtable) so it can be found without symbols:
//!
//! ```text
//! typeinfo  : [vptr -> metatype vtable + 16][name -> "N5Level…E"] ( + base info for si/vmi )
//! vtable    : [offset_to_top][typeinfo ptr][virtual fn 0][virtual fn 1] …   (address point = +16)
//! ```
//!
//! Pointers in these structures are *relocated* in a PIE (the file holds zeros), so everything is
//! read through [`rustone_binary::Binary::pointer_at`] and the cross-reference index, never from
//! raw bytes.
//!
//! The three metatypes (`__class_type_info`, `__si_class_type_info`, `__vmi_class_type_info`) are
//! recognised without symbols by:
//! 1. a defined or imported vtable symbol, when one exists (dynamic libstdc++), or
//! 2. the self-describing typeinfo of the runtime classes embedded in the binary (static libc++),
//! 3. and, for the multiple-inheritance metatype, structural validation across every candidate.
//!
//! Anything that cannot be established is reported, not guessed: types whose metatype is unknown
//! are counted as `unclassified`, hierarchies are flagged `hierarchy_proven` only when every base
//! resolves to a recovered type, and vtable slot lists stop at the first word that is not provably
//! a code pointer.

mod model;
mod recover;

pub use model::*;
pub use recover::{PRIORITY_CLASSES, recover_rtti};

#[cfg(test)]
mod tests;
