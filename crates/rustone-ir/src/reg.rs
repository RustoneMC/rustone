use serde::{Deserialize, Serialize};

/// The architectural register a reference belongs to, ignoring width.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RegBase {
    /// General purpose, numbered as in the instruction encoding: rax=0, rcx=1, rdx=2, rbx=3,
    /// rsp=4, rbp=5, rsi=6, rdi=7, r8..r15 = 8..15.
    Gpr(u8),
    Xmm(u8),
    Rip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Seg {
    Fs,
    Gs,
    Other,
}

/// A register as an instruction names it: base register, width in bits, and for the legacy
/// `ah/ch/dh/bh` registers, `high8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct RegRef {
    pub base: RegBase,
    pub width: u16,
    pub high8: bool,
}

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RBP: u8 = 5;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;

impl RegRef {
    pub const fn gpr(n: u8, width: u16) -> Self {
        RegRef {
            base: RegBase::Gpr(n),
            width,
            high8: false,
        }
    }
    pub const fn rsp() -> Self {
        Self::gpr(RSP, 64)
    }
    pub fn gpr_index(&self) -> Option<u8> {
        match self.base {
            RegBase::Gpr(n) => Some(n),
            _ => None,
        }
    }
    /// Same architectural register, any width.
    pub fn same_base(&self, o: &RegRef) -> bool {
        self.base == o.base
    }
    /// Whether the two references share any bits.
    pub fn overlaps(&self, o: &RegRef) -> bool {
        if self.base != o.base {
            return false;
        }
        if let RegBase::Gpr(_) = self.base {
            // ah/ch/dh/bh occupy bits 8..16, everything else starts at bit 0
            let range = |r: &RegRef| if r.high8 { (8, 16) } else { (0, r.width) };
            let (a0, a1) = range(self);
            let (b0, b1) = range(o);
            return a0 < b1 && b0 < a1;
        }
        true
    }
    /// A write to this register replaces the whole architectural register (a 32-bit write
    /// zero-extends; an 8- or 16-bit write merges and does not).
    pub fn write_is_full(&self) -> bool {
        match self.base {
            RegBase::Gpr(_) => self.width >= 32,
            RegBase::Xmm(_) | RegBase::Rip => true,
        }
    }
    pub fn is_callee_saved(&self) -> bool {
        matches!(self.base, RegBase::Gpr(n) if matches!(n, 3 | 5 | 12..=15))
    }
    /// Registers a System V call preserves are the callee-saved ones; everything else may be
    /// overwritten by any call.
    pub fn is_caller_saved(&self) -> bool {
        match self.base {
            RegBase::Gpr(n) => matches!(n, 0 | 1 | 2 | 6..=11),
            RegBase::Xmm(_) => true,
            RegBase::Rip => false,
        }
    }
    pub fn name(&self) -> String {
        const N64: [&str; 16] = [
            "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15",
        ];
        match self.base {
            RegBase::Rip => "rip".into(),
            RegBase::Xmm(n) => format!("xmm{n}"),
            RegBase::Gpr(n) => {
                let n = usize::from(n);
                if n >= 8 {
                    let sfx = match self.width {
                        64 => "",
                        32 => "d",
                        16 => "w",
                        _ => "b",
                    };
                    return format!("{}{sfx}", N64[n]);
                }
                let r = N64[n];
                match (self.width, self.high8) {
                    (64, _) => r.to_string(),
                    (32, _) => format!("e{}", &r[1..]),
                    (16, _) => r[1..].to_string(),
                    (8, true) => format!("{}h", &r[1..2]),
                    _ => match n {
                        0..=3 => format!("{}l", &r[1..2]),
                        _ => format!("{}l", &r[1..]),
                    },
                }
            }
        }
    }
}

/// Parse an Intel-syntax register name as the decoder prints it. Registers outside the modelled
/// set (x87, MMX, control, mask, ymm/zmm) return `None`; the caller must then treat the instruction
/// as unknown.
pub fn parse_reg(name: &str) -> Option<RegRef> {
    const R64: [&str; 8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
    const R32: [&str; 8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    const R16: [&str; 8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    const R8: [&str; 8] = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil"];
    const R8H: [&str; 4] = ["ah", "ch", "dh", "bh"];
    if name == "rip" {
        return Some(RegRef {
            base: RegBase::Rip,
            width: 64,
            high8: false,
        });
    }
    for (prefix, width) in [("xmm", 128u16), ("ymm", 256)] {
        if let Some(rest) = name.strip_prefix(prefix) {
            let n: u8 = rest.parse().ok().filter(|n| *n < 16)?;
            return Some(RegRef {
                base: RegBase::Xmm(n),
                width,
                high8: false,
            });
        }
    }
    for (tab, w) in [(&R64, 64u16), (&R32, 32), (&R16, 16), (&R8, 8)] {
        if let Some(i) = tab.iter().position(|r| *r == name) {
            return Some(RegRef::gpr(i as u8, w));
        }
    }
    if let Some(i) = R8H.iter().position(|r| *r == name) {
        return Some(RegRef {
            base: RegBase::Gpr(i as u8),
            width: 8,
            high8: true,
        });
    }
    let rest = name.strip_prefix('r')?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let n: u8 = digits.parse().ok().filter(|n| (8..16).contains(n))?;
    let w = match &rest[digits.len()..] {
        "" => 64,
        "d" => 32,
        "w" => 16,
        // the decoder names the low byte of r8..r15 `r8l`, assemblers `r8b`
        "b" | "l" => 8,
        _ => return None,
    };
    Some(RegRef::gpr(n, w))
}

pub(crate) fn parse_seg(name: &str) -> Seg {
    match name {
        "fs" => Seg::Fs,
        "gs" => Seg::Gs,
        _ => Seg::Other,
    }
}

/// Registers that a name may denote and that are *not* tracked as general-purpose or xmm state:
/// x87/MMX, mask, segment, control, debug, bounds and the upper AVX-512 vectors. An unmodelled
/// instruction that names one of them cannot affect the tracked state through that operand.
pub fn is_untracked_register(name: &str) -> bool {
    let digits = |p: &str| {
        name.strip_prefix(p)
            .is_some_and(|r| !r.is_empty() && r.bytes().all(|b| b.is_ascii_digit()))
    };
    matches!(
        name,
        "es" | "cs" | "ss" | "ds" | "fs" | "gs" | "eflags" | "rflags" | "mxcsr"
    ) || [
        "st", "mm", "k", "cr", "dr", "tr", "bnd", "zmm", "ymm", "xmm",
    ]
    .iter()
    .any(|p| digits(p))
}
