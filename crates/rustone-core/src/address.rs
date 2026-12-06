use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{Error, Result};

macro_rules! addr_type {
    ($(#[$m:meta])* $name:ident) => {
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub u64);

        impl $name {
            pub const fn get(self) -> u64 { self.0 }
            /// `self + n`, failing instead of wrapping.
            pub fn checked_add(self, n: u64) -> Result<Self> {
                self.0.checked_add(n).map($name).ok_or_else(|| Error::Overflow(format!("{self} + {n:#x}")))
            }
            /// `self - n`, failing instead of wrapping.
            pub fn checked_sub(self, n: u64) -> Result<Self> {
                self.0.checked_sub(n).map($name).ok_or_else(|| Error::Overflow(format!("{self} - {n:#x}")))
            }
            /// Signed displacement.
            pub fn checked_offset(self, d: i64) -> Result<Self> {
                self.0.checked_add_signed(d).map($name).ok_or_else(|| Error::Overflow(format!("{self} + ({d})")))
            }
        }
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{:#x}", self.0) }
        }
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "{:#x}", self.0) }
        }
        impl From<u64> for $name { fn from(v: u64) -> Self { $name(v) } }
    };
}

addr_type!(
    /// Virtual address as written in the ELF file (link-time address, image base included).
    Va
);
addr_type!(
    /// Offset from the image base. For a PIE linked at 0 — as the BDS is — equal to the [`Va`].
    Rva
);
addr_type!(
    /// Offset into the file on disk.
    FileOffset
);

/// Half-open `[start, end)` range with a checked constructor.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct AddrRange {
    pub start: u64,
    pub end: u64,
}

impl AddrRange {
    pub fn new(start: u64, len: u64) -> Result<Self> {
        let end = start
            .checked_add(len)
            .ok_or_else(|| Error::Overflow(format!("range {start:#x} + {len:#x}")))?;
        Ok(AddrRange { start, end })
    }
    pub fn len(&self) -> u64 {
        self.end - self.start
    }
    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
    pub fn contains(&self, a: u64) -> bool {
        a >= self.start && a < self.end
    }
    pub fn contains_range(&self, other: &AddrRange) -> bool {
        other.start >= self.start && other.end <= self.end
    }
    pub fn overlaps(&self, other: &AddrRange) -> bool {
        self.start < other.end && other.start < self.end
    }
}

impl fmt::Debug for AddrRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{:#x}, {:#x})", self.start, self.end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_arithmetic_never_wraps() {
        assert!(Va(u64::MAX).checked_add(1).is_err());
        assert!(Va(0).checked_sub(1).is_err());
        assert!(Va(5).checked_offset(-6).is_err());
        assert_eq!(Va(5).checked_offset(-5).unwrap(), Va(0));
        assert!(AddrRange::new(u64::MAX - 1, 2).is_err());
        assert_eq!(AddrRange::new(10, 5).unwrap().len(), 5);
    }

    #[test]
    fn ranges() {
        let a = AddrRange::new(10, 10).unwrap();
        assert!(a.contains(10) && a.contains(19) && !a.contains(20));
        assert!(a.overlaps(&AddrRange::new(19, 5).unwrap()));
        assert!(!a.overlaps(&AddrRange::new(20, 5).unwrap()));
        assert!(a.contains_range(&AddrRange::new(12, 3).unwrap()));
        assert!(AddrRange::new(5, 0).unwrap().is_empty());
    }
}
