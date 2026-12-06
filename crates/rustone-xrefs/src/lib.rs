//! Cross-reference index.
//!
//! Every reference is `(from, to, kind)` with both addresses as `u32` image offsets (images of
//! 4 GiB or more are rejected up front rather than truncated). The index is three parallel
//! arrays sorted by `(to, from, kind)`; the sort key is total, so the result is identical across
//! runs and thread counts. Lookup by target is a binary search; lookup by source uses a second,
//! lazily built ordering.
//!
//! What is indexed
//! * direct `call`, and direct `jmp`/`jcc` **that leave the function they are in** (branches inside
//!   a function are control flow, not references, and would dominate the index);
//! * RIP-relative operands: `lea` ([`XrefKind::AddressOf`]), loads/stores ([`XrefKind::DataAccess`]),
//!   `call/jmp [rip+x]` ([`XrefKind::IndirectThroughMemory`]);
//! * in **non-PIE** executables only: immediates and `[disp32]` operands whose value is an image
//!   address (reported as `AddressOf` / `DataAccess`), and 8-aligned data words whose value is an
//!   image address ([`XrefKind::LiteralPointer`]). Both are matched by value, so they are weaker
//!   evidence than RIP-relative operands and relocations; in a PIE they would be mostly noise;
//! * pointer slots resolved through the relocation table ([`XrefKind::Pointer`]) — in a PIE the
//!   bytes of such a slot in the file are zero and only the relocation knows the target.
//!
//! What is not
//! * register-indirect and computed addresses (`mov rax, imm; call rax`, jump tables addressed via
//!   a base register), unless a relocation or RIP-relative operand names the target;
//! * references found only by guessing that a number "looks like" an address.

mod build;
mod index;
mod seeds;

pub use build::{BuildStats, build_index};
pub use index::{Xref, XrefClass, XrefIndex, XrefKind};
pub use seeds::recovery_refs;

#[cfg(test)]
mod tests;
