//! What supports a recovered function, and which observations are independent.
//!
//! Several pieces of evidence can rest on the *same* observation: a seed, the reference that
//! produced it and the control-flow graph derived from it are one chain, not three confirmations.
//! Evidence is therefore grouped into [`RecoveryFamily`] and **families**, not items, are counted.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum RecoveryEvidenceKind {
    /// Reached from a function that is itself recovered.
    ReachableEntry,
    DirectCallTarget,
    VtableEntry,
    RelocatedFunctionPointer,
    ConsistentStackState,
    ValidControlFlow,
    FunctionExit,
    TailTransfer,
    ThunkPattern,
    SharedBlock,
    ConflictingBoundary,
    /// Boundaries stated by `.eh_frame` or a symbol.
    MetadataBoundary,
    EntryPoint,
    /// Preceded by alignment padding or the end of another function.
    AlignedAfterPadding,
    /// Its address is taken by code (`lea`, callback).
    AddressTaken,
    InitFiniEntry,
    ThreadEntryPoint,
}

impl RecoveryEvidenceKind {
    pub const ALL: [RecoveryEvidenceKind; 17] = [
        Self::ReachableEntry,
        Self::DirectCallTarget,
        Self::VtableEntry,
        Self::RelocatedFunctionPointer,
        Self::ConsistentStackState,
        Self::ValidControlFlow,
        Self::FunctionExit,
        Self::TailTransfer,
        Self::ThunkPattern,
        Self::SharedBlock,
        Self::ConflictingBoundary,
        Self::MetadataBoundary,
        Self::EntryPoint,
        Self::AlignedAfterPadding,
        Self::AddressTaken,
        Self::InitFiniEntry,
        Self::ThreadEntryPoint,
    ];
    pub const fn bit(self) -> u32 {
        1 << self as u32
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::ReachableEntry => "reachable_entry",
            Self::DirectCallTarget => "direct_call_target",
            Self::VtableEntry => "vtable_entry",
            Self::RelocatedFunctionPointer => "relocated_function_pointer",
            Self::ConsistentStackState => "consistent_stack_state",
            Self::ValidControlFlow => "valid_control_flow",
            Self::FunctionExit => "function_exit",
            Self::TailTransfer => "tail_transfer",
            Self::ThunkPattern => "thunk_pattern",
            Self::SharedBlock => "shared_block",
            Self::ConflictingBoundary => "conflicting_boundary",
            Self::MetadataBoundary => "metadata_boundary",
            Self::EntryPoint => "entry_point",
            Self::AlignedAfterPadding => "aligned_after_padding",
            Self::AddressTaken => "address_taken",
            Self::InitFiniEntry => "init_fini_entry",
            Self::ThreadEntryPoint => "thread_entry_point",
        }
    }
    pub fn family(self) -> RecoveryFamily {
        match self {
            Self::MetadataBoundary => RecoveryFamily::Metadata,
            Self::ReachableEntry
            | Self::DirectCallTarget
            | Self::TailTransfer
            | Self::AddressTaken
            | Self::ThreadEntryPoint
            | Self::EntryPoint => RecoveryFamily::CodeReference,
            Self::VtableEntry | Self::RelocatedFunctionPointer | Self::InitFiniEntry => {
                RecoveryFamily::DataReference
            }
            Self::ConsistentStackState
            | Self::ValidControlFlow
            | Self::FunctionExit
            | Self::AlignedAfterPadding
            | Self::ThunkPattern => RecoveryFamily::Structure,
            Self::SharedBlock | Self::ConflictingBoundary => RecoveryFamily::Contradiction,
        }
    }
}

/// The kind of observation evidence rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum RecoveryFamily {
    /// A producer's statement (unwind table, symbol).
    Metadata,
    /// Another recovered function's code points here.
    CodeReference,
    /// A pointer stored in data points here (relocation, vtable, init array).
    DataReference,
    /// The bytes at the address behave like a function: valid flow, exits, balanced stack, a
    /// plausible boundary.
    Structure,
    /// Not support: evidence against.
    Contradiction,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSet(pub u32);

impl EvidenceSet {
    pub fn add(&mut self, k: RecoveryEvidenceKind) {
        self.0 |= k.bit();
    }
    pub fn has(self, k: RecoveryEvidenceKind) -> bool {
        self.0 & k.bit() != 0
    }
    pub fn kinds(self) -> Vec<RecoveryEvidenceKind> {
        RecoveryEvidenceKind::ALL
            .into_iter()
            .filter(|k| self.has(*k))
            .collect()
    }
    /// Bit set of supporting families (contradictions excluded). The *structure* family counts
    /// only when all four of its observations hold: valid flow, an exit, a balanced stack and a
    /// plausible boundary. Any one of them alone says little.
    pub fn families(self) -> u8 {
        let mut f = 0u8;
        for k in self.kinds() {
            let fam = k.family();
            if fam != RecoveryFamily::Contradiction && fam != RecoveryFamily::Structure {
                f |= 1 << fam as u8;
            }
        }
        if self.structure_complete() {
            f |= 1 << RecoveryFamily::Structure as u8;
        }
        f
    }
    pub fn structure_complete(self) -> bool {
        use RecoveryEvidenceKind as K;
        self.has(K::ValidControlFlow)
            && self.has(K::FunctionExit)
            && self.has(K::ConsistentStackState)
            && self.has(K::AlignedAfterPadding)
    }
    pub fn family_count(self) -> u32 {
        self.families().count_ones()
    }
    pub fn has_family(self, f: RecoveryFamily) -> bool {
        self.families() & (1 << f as u8) != 0
    }
}

/// How firmly a candidate start is a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryStatus {
    /// Boundaries established by metadata, or by at least two independent families with complete
    /// control flow.
    Confirmed,
    /// Plausible start, insufficient independent evidence.
    Candidate,
    /// Evidence conflicts (it also looks like the inside of another function).
    Ambiguous,
    Rejected,
}

impl RecoveryStatus {
    pub fn name(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Candidate => "candidate",
            Self::Ambiguous => "ambiguous",
            Self::Rejected => "rejected",
        }
    }
}
