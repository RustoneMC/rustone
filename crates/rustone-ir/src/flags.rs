use serde::{Deserialize, Serialize};

/// A set of the six arithmetic status flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct FlagSet(pub u8);

impl FlagSet {
    pub const CF: FlagSet = FlagSet(1);
    pub const PF: FlagSet = FlagSet(2);
    pub const AF: FlagSet = FlagSet(4);
    pub const ZF: FlagSet = FlagSet(8);
    pub const SF: FlagSet = FlagSet(16);
    pub const OF: FlagSet = FlagSet(32);
    pub const NONE: FlagSet = FlagSet(0);
    pub const ALL: FlagSet = FlagSet(63);
    /// Everything but CF (what `inc`/`dec` write).
    pub const ALL_BUT_CF: FlagSet = FlagSet(62);

    pub const fn union(self, o: FlagSet) -> FlagSet {
        FlagSet(self.0 | o.0)
    }
    pub const fn minus(self, o: FlagSet) -> FlagSet {
        FlagSet(self.0 & !o.0)
    }
    pub const fn intersects(self, o: FlagSet) -> bool {
        self.0 & o.0 != 0
    }
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
    pub fn names(self) -> Vec<&'static str> {
        [
            (Self::CF, "CF"),
            (Self::PF, "PF"),
            (Self::AF, "AF"),
            (Self::ZF, "ZF"),
            (Self::SF, "SF"),
            (Self::OF, "OF"),
        ]
        .iter()
        .filter(|(f, _)| self.intersects(*f))
        .map(|(_, n)| *n)
        .collect()
    }
}

/// An x86 condition code, named by the flags it tests (the canonical Intel names).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Cond {
    O,
    No,
    /// unsigned below (CF)
    B,
    Ae,
    E,
    Ne,
    Be,
    A,
    S,
    Ns,
    P,
    Np,
    /// signed less (SF != OF)
    L,
    Ge,
    Le,
    G,
}

impl Cond {
    /// Suffix after `j`, `set` or `cmov` in the decoder's mnemonic.
    pub fn from_suffix(s: &str) -> Option<Cond> {
        Some(match s {
            "o" => Cond::O,
            "no" => Cond::No,
            "b" => Cond::B,
            "ae" => Cond::Ae,
            "e" => Cond::E,
            "ne" => Cond::Ne,
            "be" => Cond::Be,
            "a" => Cond::A,
            "s" => Cond::S,
            "ns" => Cond::Ns,
            "p" => Cond::P,
            "np" => Cond::Np,
            "l" => Cond::L,
            "ge" => Cond::Ge,
            "le" => Cond::Le,
            "g" => Cond::G,
            _ => return None,
        })
    }
    pub fn flags_read(self) -> FlagSet {
        use Cond::*;
        match self {
            O | No => FlagSet::OF,
            B | Ae => FlagSet::CF,
            E | Ne => FlagSet::ZF,
            Be | A => FlagSet::CF.union(FlagSet::ZF),
            S | Ns => FlagSet::SF,
            P | Np => FlagSet::PF,
            L | Ge => FlagSet::SF.union(FlagSet::OF),
            Le | G => FlagSet::ZF.union(FlagSet::SF).union(FlagSet::OF),
        }
    }
    pub fn negate(self) -> Cond {
        use Cond::*;
        match self {
            O => No,
            No => O,
            B => Ae,
            Ae => B,
            E => Ne,
            Ne => E,
            Be => A,
            A => Be,
            S => Ns,
            Ns => S,
            P => Np,
            Np => P,
            L => Ge,
            Ge => L,
            Le => G,
            G => Le,
        }
    }
    /// Whether the condition interprets its operands as signed integers.
    pub fn is_signed(self) -> bool {
        matches!(self, Cond::L | Cond::Ge | Cond::Le | Cond::G)
    }
    pub fn is_unsigned(self) -> bool {
        matches!(self, Cond::B | Cond::Ae | Cond::Be | Cond::A)
    }
    pub fn name(self) -> &'static str {
        use Cond::*;
        match self {
            O => "O",
            No => "NO",
            B => "B",
            Ae => "AE",
            E => "E",
            Ne => "NE",
            Be => "BE",
            A => "A",
            S => "S",
            Ns => "NS",
            P => "P",
            Np => "NP",
            L => "L",
            Ge => "GE",
            Le => "LE",
            G => "G",
        }
    }
}
