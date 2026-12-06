//! The abstract domain of the dataflow engine.
//!
//! ## Lattice
//!
//! [`AbstractValue`] is a flat lattice with a few structured points:
//!
//! ```text
//!                      Unknown            (top: any value)
//!     ┌──────────┬────────┴───────┬───────────────┬──────────────┐
//!  Constant(c)  Argument(i)  StackOffset(o)  GlobalAddress(a)  ArgumentOffset{i,o}
//!     └──────────┴────────┬───────┴───────────────┴──────────────┘
//!                       Bottom            (no value: unreachable)
//! ```
//!
//! `merge` (join) is `Bottom ⊔ x = x`, `x ⊔ x = x`, anything else `Unknown`. Height 3, so every
//! register changes at most twice and the fix-point terminates; the iteration budget exists for
//! the *cost*, not for termination.
//!
//! ## Meaning of the points
//!
//! * `Constant(c)`: the full 64-bit register holds `c`.
//! * `Argument(i)`: the value the function was called with in System V integer argument `i`
//!   (rdi, rsi, rdx, rcx, r8, r9). It is an *inference from the calling convention*, never a
//!   verified signature.
//! * `ArgumentOffset{i, o}`: `Argument(i) + o` (a pointer into the object `this`/argument `i`).
//! * `StackOffset(o)`: the entry `rsp` plus `o` (entry `rsp` points at the return address).
//! * `GlobalAddress(a)`: an address inside the image (`lea reg, [rip+x]`).

use rustone_ir::{RegBase, RegRef};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AbstractValue {
    Bottom,
    Constant(u64),
    Argument(u16),
    StackOffset(i64),
    GlobalAddress(u64),
    ArgumentOffset { argument: u16, offset: i64 },
    Unknown,
}

impl AbstractValue {
    /// Least upper bound.
    pub fn merge(self, o: AbstractValue) -> AbstractValue {
        match (self, o) {
            (AbstractValue::Bottom, x) | (x, AbstractValue::Bottom) => x,
            (a, b) if a == b => a,
            _ => AbstractValue::Unknown,
        }
    }

    /// `self + c` as a 64-bit value; `Unknown` when `self` is not a constant or an address.
    pub fn add_const(self, c: i64) -> AbstractValue {
        use AbstractValue::*;
        match self {
            Constant(x) => Constant(x.wrapping_add(c as u64)),
            StackOffset(o) => StackOffset(o.wrapping_add(c)),
            GlobalAddress(a) => GlobalAddress(a.wrapping_add(c as u64)),
            Argument(i) => ArgumentOffset {
                argument: i,
                offset: c,
            },
            ArgumentOffset { argument, offset } => {
                let offset = offset.wrapping_add(c);
                if offset == 0 {
                    Argument(argument)
                } else {
                    ArgumentOffset { argument, offset }
                }
            }
            Bottom => Bottom,
            Unknown => Unknown,
        }
    }

    pub fn as_constant(self) -> Option<u64> {
        match self {
            AbstractValue::Constant(c) => Some(c),
            _ => None,
        }
    }
}

pub(crate) const NGPR: usize = 16;
/// Locations: 16 GPR, 16 XMM, then the flags as one.
pub(crate) const NLOC: usize = 33;
pub(crate) const LOC_FLAGS: usize = 32;
/// "defined before the function": the incoming value of a register.
pub const ENTRY_DEF: u32 = u32::MAX;

pub(crate) fn loc_of(b: RegBase) -> Option<usize> {
    match b {
        RegBase::Gpr(n) => Some(n as usize),
        RegBase::Xmm(n) => Some(16 + n as usize),
        RegBase::Rip => None,
    }
}

/// The instructions whose definition of one location may reach a point. At most 4 are kept; more
/// become `Many` (a sound over-approximation that the report counts).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DefSet {
    len: u8,
    ids: [u32; 4],
}

const MANY: u8 = 255;

impl DefSet {
    pub const EMPTY: DefSet = DefSet {
        len: 0,
        ids: [0; 4],
    };
    pub fn single(id: u32) -> DefSet {
        DefSet {
            len: 1,
            ids: [id, 0, 0, 0],
        }
    }
    pub fn is_many(&self) -> bool {
        self.len == MANY
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// The definitions; `None` when there were too many to keep.
    pub fn ids(&self) -> Option<&[u32]> {
        (!self.is_many()).then(|| &self.ids[..self.len as usize])
    }
    pub fn union(self, o: DefSet) -> DefSet {
        if self.is_many() || o.is_many() {
            return DefSet {
                len: MANY,
                ids: [0; 4],
            };
        }
        let mut v: [u32; 8] = [0; 8];
        let mut n = 0;
        for &x in self.ids[..self.len as usize]
            .iter()
            .chain(&o.ids[..o.len as usize])
        {
            if !v[..n].contains(&x) {
                v[n] = x;
                n += 1;
            }
        }
        if n > 4 {
            return DefSet {
                len: MANY,
                ids: [0; 4],
            };
        }
        v[..n].sort_unstable();
        DefSet {
            len: n as u8,
            ids: [v[0], v[1], v[2], v[3]],
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Slot {
    pub off: i64,
    pub width: u16,
    pub val: AbstractValue,
}

pub(crate) const NO_COPY: u8 = 255;
pub(crate) const MAX_SLOTS: usize = 128;

/// The abstract machine state at a program point.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct State {
    pub reached: bool,
    pub reg: [AbstractValue; NGPR],
    /// `copy[a] == b`: gpr `a` currently holds a copy of gpr `b` (valid until either changes).
    pub copy: [u8; NGPR],
    pub defs: [DefSet; NLOC],
    /// Known contents of stack slots, sorted by offset.
    pub stack: Vec<Slot>,
    /// The address of a stack slot has been stored in memory or passed to a call: unknown writes
    /// may then reach the stack.
    pub escaped: bool,
}

impl State {
    pub fn unreached() -> State {
        State {
            reached: false,
            reg: [AbstractValue::Bottom; NGPR],
            copy: [NO_COPY; NGPR],
            defs: [DefSet::EMPTY; NLOC],
            stack: Vec::new(),
            escaped: false,
        }
    }

    pub fn entry() -> State {
        let mut s = State::unreached();
        s.reached = true;
        s.reg.fill(AbstractValue::Unknown);
        // System V integer arguments
        for (i, g) in [7usize, 6, 2, 1, 8, 9].into_iter().enumerate() {
            s.reg[g] = AbstractValue::Argument(i as u16);
        }
        s.reg[4] = AbstractValue::StackOffset(0);
        for d in &mut s.defs {
            *d = DefSet::single(ENTRY_DEF);
        }
        s
    }

    /// Join `o` into `self`; returns whether `self` changed.
    pub fn merge(&mut self, o: &State) -> bool {
        if !o.reached {
            return false;
        }
        if !self.reached {
            *self = o.clone();
            return true;
        }
        let mut changed = false;
        for i in 0..NGPR {
            let m = self.reg[i].merge(o.reg[i]);
            if m != self.reg[i] {
                self.reg[i] = m;
                changed = true;
            }
            if self.copy[i] != o.copy[i] && self.copy[i] != NO_COPY {
                self.copy[i] = NO_COPY;
                changed = true;
            }
        }
        for i in 0..NLOC {
            let m = self.defs[i].union(o.defs[i]);
            if m != self.defs[i] {
                self.defs[i] = m;
                changed = true;
            }
        }
        let before = self.stack.len();
        let other = &o.stack;
        let mut kept: Vec<Slot> = Vec::with_capacity(self.stack.len());
        for s in &self.stack {
            if let Some(t) = other.iter().find(|t| t.off == s.off && t.width == s.width) {
                let v = s.val.merge(t.val);
                if v != AbstractValue::Unknown {
                    kept.push(Slot { val: v, ..*s });
                }
            }
        }
        if kept.len() != before || kept != self.stack {
            self.stack = kept;
            changed = true;
        }
        if o.escaped && !self.escaped {
            self.escaped = true;
            changed = true;
        }
        changed
    }
}

pub(crate) fn mask(width: u16) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

pub(crate) fn sign_extend(v: u64, width: u16) -> i64 {
    if width >= 64 {
        v as i64
    } else {
        let s = 64 - u32::from(width);
        ((v << s) as i64) >> s
    }
}

pub(crate) fn reg_is_arg(b: RegBase) -> Option<u16> {
    match b {
        RegBase::Gpr(7) => Some(0),
        RegBase::Gpr(6) => Some(1),
        RegBase::Gpr(2) => Some(2),
        RegBase::Gpr(1) => Some(3),
        RegBase::Gpr(8) => Some(4),
        RegBase::Gpr(9) => Some(5),
        _ => None,
    }
}

/// Whether an unmodelled instruction may have effects that its explicit operands do not show.
///
/// The IR lists the registers an unmodelled instruction names; `cpuid`, `rdtsc`, `rep movsb`,
/// `cmpxchg` and friends also read and write registers they do not name. For those — and for any
/// unmodelled instruction with no explicit operand at all, apart from a few known-harmless
/// barriers — the analysis assumes **every general-purpose register (including `rsp`) and all of
/// memory may change**. That costs precision, never soundness.
pub(crate) fn has_implicit_effects(
    mnemonic: &str,
    reads: &[RegRef],
    writes: &[RegRef],
    memory: bool,
    imms: &[i64],
    exact: bool,
) -> bool {
    if exact {
        return false;
    }
    const HARMLESS: &[&str] = &[
        "lfence",
        "mfence",
        "sfence",
        "pause",
        "emms",
        "vzeroupper",
        "vzeroall",
        "clc",
        "stc",
        "cmc",
        "cld",
        "std",
        "prefetcht0",
        "prefetcht1",
        "prefetcht2",
        "prefetchnta",
        "prefetchw",
        "ud1",
        "wait",
        "fwait",
        "fninit",
        "fnclex",
        "xend",
        "xtest",
    ];
    const IMPLICIT: &[&str] = &[
        "cpuid",
        "rdtsc",
        "rdtscp",
        "rdpmc",
        "rdmsr",
        "wrmsr",
        "xgetbv",
        "xsetbv",
        "syscall",
        "sysenter",
        "sysexit",
        "sysret",
        "int",
        "int1",
        "int3",
        "into",
        "iret",
        "iretq",
        "in",
        "out",
        "insb",
        "insw",
        "insd",
        "outsb",
        "outsw",
        "outsd",
        "loop",
        "loope",
        "loopne",
        "enter",
        "leave",
        "lahf",
        "sahf",
        "pushf",
        "pushfq",
        "popf",
        "popfq",
        "cmpxchg",
        "cmpxchg8b",
        "cmpxchg16b",
        "xlat",
        "xlatb",
        "movsb",
        "movsw",
        "movsd",
        "movsq",
        "stosb",
        "stosw",
        "stosd",
        "stosq",
        "lodsb",
        "lodsw",
        "lodsd",
        "lodsq",
        "scasb",
        "scasw",
        "scasd",
        "scasq",
        "cmpsb",
        "cmpsw",
        "cmpsd",
        "cmpsq",
        "xsave",
        "xsavec",
        "xsaveopt",
        "xrstor",
        "fxsave",
        "fxrstor",
        "xbegin",
        "xabort",
        "monitor",
        "mwait",
        "rdpid",
        "cbw",
        "cwd",
        "cwde",
        "cdq",
        "cdqe",
        "cqo",
        "bound",
        "daa",
        "das",
        "aaa",
        "aas",
        "aam",
        "aad",
        "pusha",
        "popa",
        "pushad",
        "popad",
        "pcmpestri",
        "pcmpestrm",
        "pcmpistri",
        "pcmpistrm",
        "maskmovdqu",
        "maskmovq",
        "lgdt",
        "lidt",
        "ltr",
        "wbinvd",
        "invd",
        "hlt",
    ];
    if HARMLESS.contains(&mnemonic) {
        return false;
    }
    if IMPLICIT.contains(&mnemonic) {
        return true;
    }
    reads.is_empty() && writes.is_empty() && !memory && imms.is_empty()
}
