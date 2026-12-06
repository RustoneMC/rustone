use std::sync::OnceLock;

use rustone_binary::Binary;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum XrefKind {
    Call = 0,
    Jump = 1,
    CondJump = 2,
    AddressOf = 3,
    DataAccess = 4,
    IndirectThroughMemory = 5,
    /// A pointer slot in the image whose relocation resolves to the target.
    Pointer = 6,
    /// An aligned 8-byte word in a data section whose *value* is an image address, in a non-PIE
    /// executable (where link-time addresses need no relocation). Weaker than [`XrefKind::Pointer`]:
    /// nothing but the value says that the word is a pointer.
    LiteralPointer = 7,
}

impl XrefKind {
    /// The reference is a data word holding an address (as opposed to an instruction operand).
    pub fn is_data_pointer(self) -> bool {
        matches!(self, Self::Pointer | Self::LiteralPointer)
    }
    pub fn from_u8(v: u8) -> Option<Self> {
        Some(match v {
            0 => Self::Call,
            1 => Self::Jump,
            2 => Self::CondJump,
            3 => Self::AddressOf,
            4 => Self::DataAccess,
            5 => Self::IndirectThroughMemory,
            6 => Self::Pointer,
            7 => Self::LiteralPointer,
            _ => return None,
        })
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::Jump => "jump",
            Self::CondJump => "cond_jump",
            Self::AddressOf => "address_of",
            Self::DataAccess => "data_access",
            Self::IndirectThroughMemory => "indirect_through_memory",
            Self::Pointer => "pointer",
            Self::LiteralPointer => "literal_pointer",
        }
    }
}

/// Where a reference starts and ends, by memory type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum XrefClass {
    CodeToCode,
    CodeToData,
    DataToCode,
    DataToData,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Xref {
    pub from: u64,
    pub to: u64,
    pub kind: XrefKind,
}

impl Xref {
    pub fn class(&self, bin: &Binary) -> XrefClass {
        match (bin.is_executable(self.from), bin.is_executable(self.to)) {
            (true, true) => XrefClass::CodeToCode,
            (true, false) => XrefClass::CodeToData,
            (false, true) => XrefClass::DataToCode,
            (false, false) => XrefClass::DataToData,
        }
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct XrefIndex {
    pub(crate) to: Vec<u32>,
    pub(crate) from: Vec<u32>,
    pub(crate) kind: Vec<u8>,
    #[serde(skip)]
    pub(crate) by_from: OnceLock<Vec<u32>>,
}

impl Clone for XrefIndex {
    fn clone(&self) -> Self {
        XrefIndex {
            to: self.to.clone(),
            from: self.from.clone(),
            kind: self.kind.clone(),
            by_from: OnceLock::new(),
        }
    }
}

impl PartialEq for XrefIndex {
    fn eq(&self, o: &Self) -> bool {
        self.to == o.to && self.from == o.from && self.kind == o.kind
    }
}
impl Eq for XrefIndex {}

impl XrefIndex {
    /// Build from raw triples. Sorts and removes exact duplicates.
    pub fn from_raw(mut raw: Vec<(u32, u32, u8)>) -> Self {
        use rayon::slice::ParallelSliceMut;
        raw.par_sort_unstable();
        raw.dedup();
        let mut ix = XrefIndex {
            to: Vec::with_capacity(raw.len()),
            from: Vec::with_capacity(raw.len()),
            kind: Vec::with_capacity(raw.len()),
            by_from: OnceLock::new(),
        };
        for (t, f, k) in raw {
            ix.to.push(t);
            ix.from.push(f);
            ix.kind.push(k);
        }
        ix
    }

    /// Validate the invariants of an index loaded from untrusted storage.
    pub fn validate(&self) -> Result<(), String> {
        if self.to.len() != self.from.len() || self.to.len() != self.kind.len() {
            return Err("xref arrays have different lengths".into());
        }
        if self.kind.iter().any(|&k| XrefKind::from_u8(k).is_none()) {
            return Err("xref with unknown kind".into());
        }
        let sorted = (1..self.to.len()).all(|i| {
            (self.to[i - 1], self.from[i - 1], self.kind[i - 1])
                < (self.to[i], self.from[i], self.kind[i])
        });
        if !sorted {
            return Err("xref index is not strictly sorted".into());
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.to.len()
    }
    pub fn is_empty(&self) -> bool {
        self.to.is_empty()
    }
    /// Heap bytes used by the arrays.
    pub fn memory_bytes(&self) -> usize {
        self.len() * 9
    }

    fn at(&self, i: usize) -> Xref {
        Xref {
            from: u64::from(self.from[i]),
            to: u64::from(self.to[i]),
            kind: XrefKind::from_u8(self.kind[i]).unwrap_or(XrefKind::DataAccess),
        }
    }

    /// References *to* `target`, ordered by source.
    pub fn refs_to(&self, target: u64) -> Vec<Xref> {
        let Ok(t) = u32::try_from(target) else {
            return vec![];
        };
        let lo = self.to.partition_point(|&x| x < t);
        let hi = self.to.partition_point(|&x| x <= t);
        (lo..hi).map(|i| self.at(i)).collect()
    }

    /// Number of references to `target`.
    pub fn count_to(&self, target: u64) -> usize {
        let Ok(t) = u32::try_from(target) else {
            return 0;
        };
        self.to.partition_point(|&x| x <= t) - self.to.partition_point(|&x| x < t)
    }

    fn order(&self) -> &[u32] {
        self.by_from.get_or_init(|| {
            use rayon::slice::ParallelSliceMut;
            let mut ord: Vec<u32> = (0..self.len() as u32).collect();
            ord.par_sort_unstable_by_key(|&i| {
                (
                    self.from[i as usize],
                    self.to[i as usize],
                    self.kind[i as usize],
                )
            });
            ord
        })
    }

    /// References whose source lies in `[start, end)`, ordered by source.
    pub fn refs_from(&self, start: u64, end: u64) -> Vec<Xref> {
        let ord = self.order();
        let (s, e) = (
            u32::try_from(start).unwrap_or(u32::MAX),
            u32::try_from(end).unwrap_or(u32::MAX),
        );
        let lo = ord.partition_point(|&i| self.from[i as usize] < s);
        let hi = ord.partition_point(|&i| self.from[i as usize] < e);
        ord[lo..hi].iter().map(|&i| self.at(i as usize)).collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = Xref> + '_ {
        (0..self.len()).map(|i| self.at(i))
    }

    /// Counts per kind, indexed by `XrefKind as usize`.
    pub fn kind_counts(&self) -> [u64; 8] {
        let mut c = [0u64; 8];
        for &k in &self.kind {
            if let Some(x) = c.get_mut(k as usize) {
                *x += 1;
            }
        }
        c
    }
}
