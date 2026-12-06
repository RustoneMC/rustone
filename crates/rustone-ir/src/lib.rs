//! A compact intermediate representation of x86-64 code.
//!
//! The IR exists so that later stages (control flow, data flow, fingerprints) can reason about what
//! an instruction *does* — which registers and flags it reads and writes, whether it touches
//! memory, how control leaves it — without each of them re-parsing mnemonics.
//!
//! Rules that hold everywhere in this crate:
//!
//! * **Nothing is silently dropped.** An instruction that is not modelled becomes
//!   [`Op::Unknown`], which says that it reads and writes things this crate does not know. It is
//!   never turned into a no-op, and any function containing one is reported as not fully modelled.
//! * **Widths are explicit.** A register reference carries its width and whether it is a legacy
//!   high-byte register, so `al`, `ax`, `eax` and `rax` are distinguishable *and* known to overlap.
//! * **Flags are tracked per instruction** (read, written, undefined) so that a later pass can tell
//!   whether a flag written here is ever used.
//! * Operations are *register transfers*, not SSA. Value numbering is done by the data-flow pass,
//!   which knows where definitions merge.

mod flags;
mod ir;
mod lift;
mod reg;

pub use flags::{Cond, FlagSet};
pub use ir::{
    BinOp, CallTarget, Dst, FrameRole, IndirectTarget, IrInsn, Mem, Op, Src, UnOp, WideOp,
};
pub use lift::{LiftStats, lift, lift_all};
pub use reg::{
    RAX, RBP, RBX, RCX, RDI, RDX, RSI, RSP, RegBase, RegRef, Seg, is_untracked_register, parse_reg,
};

#[cfg(test)]
mod tests;
