use rustone_core::AddrRange;
use serde::{Deserialize, Serialize};

pub mod source {
    /// `.eh_frame` FDE (start and length).
    pub const EH_FRAME: u8 = 1;
    /// Defined function symbol (`.dynsym` or `.symtab`).
    pub const SYMBOL: u8 = 2;
    pub const ENTRY: u8 = 4;
    /// Target of a direct `call`.
    pub const DIRECT_CALL: u8 = 8;
    /// Target of a direct tail `jmp` leaving another function.
    pub const TAIL_JUMP: u8 = 16;
    /// Referenced from a recovered vtable slot.
    pub const VTABLE: u8 = 32;
    /// Address taken by code or stored in data (relocation, init array, callback).
    pub const POINTER: u8 = 64;
    /// Extent established by recursive traversal (advanced recovery).
    pub const TRAVERSAL: u8 = 128;

    pub fn names(bits: u8) -> Vec<&'static str> {
        let mut v = vec![];
        for (b, n) in [
            (EH_FRAME, "eh_frame"),
            (SYMBOL, "symbol"),
            (ENTRY, "entry_point"),
            (DIRECT_CALL, "direct_call"),
            (TAIL_JUMP, "tail_jump"),
            (VTABLE, "vtable_slot"),
            (POINTER, "pointer"),
            (TRAVERSAL, "traversal"),
        ] {
            if bits & b != 0 {
                v.push(n);
            }
        }
        v
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FunctionClass {
    /// Boundaries established by metadata.
    Confirmed,
    /// Start suggested by control-flow evidence only; end unknown.
    Candidate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Function {
    pub start: u64,
    /// 0 = unknown (candidates).
    pub len: u32,
    pub class: FunctionClass,
    /// Bit set of [`source`] flags.
    pub sources: u8,
    /// Body is an adjust-and-jump thunk (see [`ThunkInfo`]).
    pub thunk: bool,
}

impl Function {
    pub fn end(&self) -> Option<u64> {
        (self.len != 0).then(|| self.start + u64::from(self.len))
    }
    pub fn range(&self) -> Option<AddrRange> {
        self.end().map(|end| AddrRange {
            start: self.start,
            end,
        })
    }
    pub fn source_names(&self) -> Vec<&'static str> {
        source::names(self.sources)
    }
    /// Human-readable statement of what is *not* known.
    pub fn limitation(&self) -> &'static str {
        match self.class {
            FunctionClass::Confirmed if self.sources & source::EH_FRAME != 0 => {
                "start and length come from unwind metadata; the unwind table says where the function is, not what it is"
            }
            FunctionClass::Confirmed => {
                "start comes from a symbol or the entry point; the end is not known from metadata"
            }
            FunctionClass::Candidate => {
                "start inferred from direct calls only; no metadata confirms it and its end is unknown"
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThunkKind {
    /// `jmp target`.
    Jump,
    /// `add/sub rdi, imm; jmp target` — non-virtual `this` adjustment (Itanium ABI).
    ThisAdjust { delta: i64 },
    /// Loads a vtable entry and jumps through it — virtual-call thunk (target not static).
    VirtualJump,
    /// `jmp [rip+x]` / PLT-style stub through a pointer.
    PointerJump,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThunkInfo {
    pub address: u64,
    pub kind: ThunkKind,
    /// Statically known destination, when there is one.
    pub target: Option<u64>,
}

/// A branch or call destination strictly inside a function: control flow into the middle of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteriorTarget {
    pub address: u64,
    pub function_start: u64,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnknownRegion {
    pub range: AddrRange,
    pub section: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStats {
    pub fde_count: u64,
    pub fde_rejected: u64,
    pub symbol_functions: u64,
    pub confirmed: u64,
    pub candidates: u64,
    pub candidates_rejected: u64,
    pub thunks: u64,
    pub interior_targets: u64,
    pub padding_bytes: u64,
    pub unknown_region_bytes: u64,
    pub call_targets_outside_code: u64,
    /// Problems met while reading metadata (capped).
    pub anomalies: Vec<String>,
}

/// Result of function recovery for one executable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionTable {
    /// Sorted by start, no duplicate starts.
    pub functions: Vec<Function>,
    pub thunks: Vec<ThunkInfo>,
    pub interior: Vec<InteriorTarget>,
    pub unknown: Vec<UnknownRegion>,
    pub stats: RecoveryStats,
}

/// The function that contains an address, and how firmly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Containment<'a> {
    pub function: &'a Function,
    /// `true` when the address is inside a known `[start, end)`; `false` when it is only past the
    /// start of a candidate whose end is unknown.
    pub exact: bool,
}

impl FunctionTable {
    pub fn get(&self, start: u64) -> Option<&Function> {
        self.functions
            .binary_search_by_key(&start, |f| f.start)
            .ok()
            .map(|i| &self.functions[i])
    }

    /// Function containing `addr`.
    pub fn containing(&self, addr: u64) -> Option<Containment<'_>> {
        let i = self.functions.partition_point(|f| f.start <= addr);
        let f = self.functions.get(i.checked_sub(1)?)?;
        match f.end() {
            Some(end) if addr < end => Some(Containment {
                function: f,
                exact: true,
            }),
            Some(_) => None,
            None => {
                // A candidate of unknown length: accept up to the next known start, if close.
                let next = self.functions.get(i).map_or(u64::MAX, |n| n.start);
                (addr < next && addr - f.start < 0x1_0000).then_some(Containment {
                    function: f,
                    exact: false,
                })
            }
        }
    }

    pub fn thunk(&self, start: u64) -> Option<&ThunkInfo> {
        self.thunks
            .binary_search_by_key(&start, |t| t.address)
            .ok()
            .map(|i| &self.thunks[i])
    }

    pub fn confirmed(&self) -> impl Iterator<Item = &Function> {
        self.functions
            .iter()
            .filter(|f| f.class == FunctionClass::Confirmed)
    }
}
