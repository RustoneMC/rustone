//! Where candidate function starts come from, and how much each source is worth.
//!
//! A seed is an *address plus the reasons to look at it*. Nothing here decides that an address is
//! a function: a call target can be a thunk, an alternate entry or a label inside another function.

use serde::{Deserialize, Serialize};

/// Why an address is a candidate start.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionSeedKind {
    Symbol,
    Unwind,
    EntryPoint,
    DirectCall,
    TailCall,
    /// A relocated pointer to code stored in data.
    Relocation,
    /// A slot of a recovered vtable.
    Vtable,
    /// `lea reg, [rip+code]` or a literal code pointer: the address of a function is taken.
    FunctionPointer,
    InitArray,
    FiniArray,
    /// Passed as the start routine of `pthread_create` (supplied by the caller).
    ThreadEntry,
    /// A dynamic export.
    Export,
    /// Found only by the shape of the bytes (not used as confirmation).
    StructuralCandidate,
}

impl FunctionSeedKind {
    pub const ALL: [FunctionSeedKind; 13] = [
        Self::Symbol,
        Self::Unwind,
        Self::EntryPoint,
        Self::DirectCall,
        Self::TailCall,
        Self::Relocation,
        Self::Vtable,
        Self::FunctionPointer,
        Self::InitArray,
        Self::FiniArray,
        Self::ThreadEntry,
        Self::Export,
        Self::StructuralCandidate,
    ];
    pub const fn bit(self) -> u16 {
        1 << self as u16
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Symbol => "symbol",
            Self::Unwind => "unwind",
            Self::EntryPoint => "entry_point",
            Self::DirectCall => "direct_call",
            Self::TailCall => "tail_call",
            Self::Relocation => "relocation",
            Self::Vtable => "vtable",
            Self::FunctionPointer => "function_pointer",
            Self::InitArray => "init_array",
            Self::FiniArray => "fini_array",
            Self::ThreadEntry => "thread_entry",
            Self::Export => "export",
            Self::StructuralCandidate => "structural_candidate",
        }
    }
    /// A seed that is metadata the producer wrote about functions, not an inference.
    pub const fn is_metadata(self) -> bool {
        matches!(self, Self::Symbol | Self::Unwind | Self::Export)
    }
    /// A pointer stored in data (independent of any code that may be wrong).
    pub const fn is_data_pointer(self) -> bool {
        matches!(
            self,
            Self::Relocation | Self::Vtable | Self::InitArray | Self::FiniArray
        )
    }
}

pub fn seed_names(bits: u16) -> Vec<&'static str> {
    FunctionSeedKind::ALL
        .iter()
        .filter(|k| bits & k.bit() != 0)
        .map(|k| k.name())
        .collect()
}

/// What kind of reference reaches a destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum RefKind {
    Call = 0,
    Jump = 1,
    CondJump = 2,
    /// `lea reg, [rip+x]`, or an immediate holding a code address.
    AddressOf = 3,
    /// A relocated pointer in data.
    Pointer = 4,
    /// A data word that merely *looks* like a code address (no relocation).
    LiteralPointer = 5,
}

/// One reference to a possible function start, as found by the cross-reference pass.
/// Addresses are 32-bit: images of 4 GiB or more are not supported (as in the xref index).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefSeed {
    pub target: u32,
    pub from: u32,
    pub kind: RefKind,
}

/// Everything the caller can offer beyond the executable itself.
#[derive(Debug, Clone, Default)]
pub struct RecoveryInputs {
    /// References to executable addresses (any order).
    pub refs: Vec<RefSeed>,
    /// Addresses of vtable slots (a data pointer stored in one is a [`FunctionSeedKind::Vtable`] seed).
    pub vtable_slots: Vec<u64>,
    /// Start routines passed to thread-creation functions.
    pub thread_entries: Vec<u64>,
}
