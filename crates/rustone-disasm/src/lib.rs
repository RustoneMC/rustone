//! x86-64 instruction decoding.
//!
//! Two layers over `iced-x86`:
//!
//! * [`Disassembler`] — an iterator of structured [`Insn`]s, decoded on demand from a byte slice.
//!   Nothing is kept: a caller that wants the instructions of one function decodes that function;
//!   no whole-executable instruction list ever exists.
//! * [`scan`] — a lean pass for index building that reports only control-flow and RIP-relative
//!   events through a callback, without allocating per instruction.
//!
//! * [`decode_light`] — a compact, allocation-free view of one instruction for recursive traversal.
//!
//! [`InstructionDecoder`] is the seam for alternative decoders (the planned Dismorph integration):
//! anything that can turn bytes at an address into an [`Insn`] can stand in for iced.

mod decode;
mod light;
mod model;
mod scan;

pub use decode::{Disassembler, IcedDecoder, InstructionDecoder, decode_one, format_intel};
pub use light::{Aux, Gpr, LKind, Light, NO_REG, RDI, RSP, SP_UNKNOWN, decode_light};
pub use model::*;
pub use scan::{ScanEvent, ScanEventKind, ScanStats, scan};

#[cfg(test)]
mod tests;
