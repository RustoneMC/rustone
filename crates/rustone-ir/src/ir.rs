use serde::{Deserialize, Serialize};

use crate::flags::{Cond, FlagSet};
use crate::reg::{RegBase, RegRef, Seg};

/// A memory operand, `seg:[base + index*scale + disp]`. `rip_target` is the absolute address when
/// the operand was RIP-relative (the decoder resolves it; `base` is then `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Mem {
    pub base: Option<RegRef>,
    pub index: Option<RegRef>,
    pub scale: u8,
    pub disp: i64,
    pub seg: Option<Seg>,
    pub rip_target: Option<u64>,
}

impl Mem {
    pub fn regs(&self) -> impl Iterator<Item = RegRef> {
        self.base.into_iter().chain(self.index)
    }
}

/// A source value: a register, a constant, or a temporary local to one instruction (`Load` results).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Src {
    Reg(RegRef),
    Imm(i64),
    Tmp(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Dst {
    Reg(RegRef),
    Tmp(u8),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BinOp {
    Add,
    Sub,
    And,
    Or,
    Xor,
    Shl,
    Shr,
    Sar,
    Rol,
    Ror,
    /// Truncating signed multiply (`imul r, r/m` and `imul r, r/m, imm`).
    Mul,
    /// Add with carry (also reads CF).
    Adc,
    Sbb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum UnOp {
    Neg,
    Not,
    Inc,
    Dec,
    Bswap,
}

/// One-operand multiply/divide, with their implicit `rax`/`rdx` effects.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WideOp {
    Mul,
    IMul,
    Div,
    IDiv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CallTarget {
    Direct(u64),
    Register(RegRef),
    Memory(Mem),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IndirectTarget {
    Register(RegRef),
    Memory(Mem),
}

/// Whether an instruction belongs to the stack-frame set-up or tear-down, which compilers vary
/// freely and which therefore does not take part in structural comparisons.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum FrameRole {
    #[default]
    None,
    Prologue,
    Epilogue,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Op {
    Load {
        dst: Dst,
        addr: Mem,
        width: u16,
    },
    Store {
        addr: Mem,
        src: Src,
        width: u16,
    },
    Move {
        dst: Dst,
        src: Src,
        width: u16,
    },
    Extend {
        dst: Dst,
        src: Src,
        from: u16,
        to: u16,
        signed: bool,
    },
    Lea {
        dst: Dst,
        addr: Mem,
    },
    Bin {
        dst: Dst,
        op: BinOp,
        lhs: Src,
        rhs: Src,
        width: u16,
    },
    Un {
        dst: Dst,
        op: UnOp,
        src: Src,
        width: u16,
    },
    /// `cmp` (`test == false`) or `test`: only the flags change.
    Compare {
        lhs: Src,
        rhs: Src,
        width: u16,
        test: bool,
    },
    SetCc {
        dst: Dst,
        cond: Cond,
    },
    CMov {
        dst: Dst,
        src: Src,
        cond: Cond,
        width: u16,
    },
    Push {
        src: Src,
    },
    Pop {
        dst: Dst,
    },
    Wide {
        op: WideOp,
        src: Src,
        width: u16,
    },
    Branch {
        cond: Cond,
        target: u64,
    },
    Jump {
        target: u64,
    },
    JumpIndirect {
        via: IndirectTarget,
    },
    Call {
        target: CallTarget,
    },
    Return,
    Trap,
    Nop,
    /// An instruction this crate does not model. It is **not** a no-op: it may read and write the
    /// listed registers and (if `memory`) memory, and may change flags.
    /// `exact` means the register lists are the complete architectural effect (for example
    /// `cqo`); otherwise they are a conservative over-approximation from the operands.
    Unknown {
        mnemonic: String,
        reads: Vec<RegRef>,
        writes: Vec<RegRef>,
        memory: bool,
        exact: bool,
        /// Immediate operands, in operand order (kept so that two unmodelled instructions that
        /// differ only in a constant are not mistaken for each other).
        imms: Vec<i64>,
        /// The memory operand and its width in bits, if the instruction has one.
        mem: Option<(Mem, u16)>,
    },
}

/// What the decoder-level instruction became.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrInsn {
    pub address: u64,
    pub len: u8,
    pub ops: Vec<Op>,
    pub flags_read: FlagSet,
    pub flags_written: FlagSet,
    /// Flags the architecture leaves undefined (a later read of one is a read of garbage).
    pub flags_undefined: FlagSet,
    /// `lock`-prefixed or implicitly locked: ordering matters, never merged or reordered.
    pub atomic: bool,
    pub role: FrameRole,
}

impl IrInsn {
    pub fn next_address(&self) -> u64 {
        self.address.wrapping_add(u64::from(self.len))
    }
    pub fn is_unknown(&self) -> bool {
        self.ops.iter().any(|o| matches!(o, Op::Unknown { .. }))
    }
    pub fn is_terminator(&self) -> bool {
        self.ops.iter().any(|o| {
            matches!(
                o,
                Op::Jump { .. } | Op::JumpIndirect { .. } | Op::Return | Op::Trap
            )
        })
    }
    pub fn terminator(&self) -> Option<&Op> {
        self.ops.iter().find(|o| {
            matches!(
                o,
                Op::Jump { .. }
                    | Op::JumpIndirect { .. }
                    | Op::Return
                    | Op::Trap
                    | Op::Branch { .. }
            )
        })
    }
    pub fn is_call(&self) -> bool {
        self.ops.iter().any(|o| matches!(o, Op::Call { .. }))
    }

    /// Registers read by this instruction (not counting temporaries). Implicit reads included.
    pub fn regs_read(&self) -> Vec<RegRef> {
        let mut v = Vec::new();
        for o in &self.ops {
            o.regs_read(&mut v);
        }
        v
    }
    /// Registers written, implicit writes included. Calls are not expanded here: what a call
    /// clobbers is a property of the callee and is modelled by the data-flow pass.
    pub fn regs_written(&self) -> Vec<RegRef> {
        let mut v = Vec::new();
        for o in &self.ops {
            o.regs_written(&mut v);
        }
        v
    }
    pub fn reads_memory(&self) -> bool {
        self.ops.iter().any(Op::reads_memory)
    }
    pub fn writes_memory(&self) -> bool {
        self.ops.iter().any(Op::writes_memory)
    }
}

fn src_reg(s: &Src, v: &mut Vec<RegRef>) {
    if let Src::Reg(r) = s {
        v.push(*r);
    }
}
fn dst_reg(d: &Dst, v: &mut Vec<RegRef>) {
    if let Dst::Reg(r) = d {
        v.push(*r);
    }
}

impl Op {
    pub fn regs_read(&self, v: &mut Vec<RegRef>) {
        let rsp = RegRef::rsp();
        match self {
            Op::Load { addr, .. } | Op::Lea { addr, .. } => v.extend(addr.regs()),
            Op::Store { addr, src, .. } => {
                v.extend(addr.regs());
                src_reg(src, v);
            }
            Op::Move { src, .. } | Op::Extend { src, .. } => src_reg(src, v),
            Op::Bin { lhs, rhs, .. } => {
                src_reg(lhs, v);
                src_reg(rhs, v);
            }
            Op::Un { src, .. } => src_reg(src, v),
            Op::Compare { lhs, rhs, .. } => {
                src_reg(lhs, v);
                src_reg(rhs, v);
            }
            Op::SetCc { .. } => {}
            Op::CMov { dst, src, .. } => {
                // a conditional move may leave the destination as it was: it reads it
                dst_reg(dst, v);
                src_reg(src, v);
            }
            Op::Push { src } => {
                v.push(rsp);
                src_reg(src, v);
            }
            Op::Pop { .. } => v.push(rsp),
            Op::Wide { op, src, width } => {
                src_reg(src, v);
                v.push(RegRef::gpr(0, *width));
                if matches!(op, WideOp::Div | WideOp::IDiv) && *width > 8 {
                    v.push(RegRef::gpr(2, *width));
                }
            }
            Op::JumpIndirect { via } => match via {
                IndirectTarget::Register(r) => v.push(*r),
                IndirectTarget::Memory(m) => v.extend(m.regs()),
            },
            Op::Call { target } => {
                v.push(rsp);
                match target {
                    CallTarget::Direct(_) => {}
                    CallTarget::Register(r) => v.push(*r),
                    CallTarget::Memory(m) => v.extend(m.regs()),
                }
            }
            Op::Return => v.push(rsp),
            Op::Branch { .. } | Op::Jump { .. } | Op::Trap | Op::Nop => {}
            Op::Unknown { reads, .. } => v.extend(reads.iter().copied()),
        }
    }

    pub fn regs_written(&self, v: &mut Vec<RegRef>) {
        let rsp = RegRef::rsp();
        match self {
            Op::Load { dst, .. }
            | Op::Move { dst, .. }
            | Op::Extend { dst, .. }
            | Op::Lea { dst, .. }
            | Op::Bin { dst, .. }
            | Op::Un { dst, .. }
            | Op::SetCc { dst, .. }
            | Op::CMov { dst, .. } => dst_reg(dst, v),
            Op::Push { .. } => v.push(rsp),
            Op::Pop { dst } => {
                v.push(rsp);
                dst_reg(dst, v);
            }
            Op::Wide { width, .. } => {
                v.push(RegRef::gpr(0, *width));
                if *width > 8 {
                    v.push(RegRef::gpr(2, *width));
                }
            }
            Op::Call { .. } | Op::Return => v.push(rsp),
            Op::Unknown { writes, .. } => v.extend(writes.iter().copied()),
            Op::Store { .. }
            | Op::Compare { .. }
            | Op::Branch { .. }
            | Op::Jump { .. }
            | Op::JumpIndirect { .. }
            | Op::Trap
            | Op::Nop => {}
        }
    }

    pub fn reads_memory(&self) -> bool {
        match self {
            Op::Load { .. } | Op::Pop { .. } | Op::Return => true,
            Op::JumpIndirect {
                via: IndirectTarget::Memory(_),
            }
            | Op::Call {
                target: CallTarget::Memory(_),
            } => true,
            Op::Unknown { memory, .. } => *memory,
            _ => false,
        }
    }

    pub fn writes_memory(&self) -> bool {
        match self {
            Op::Store { .. } | Op::Push { .. } | Op::Call { .. } => true,
            Op::Unknown { memory, .. } => *memory,
            _ => false,
        }
    }

    /// The architectural base of the destination register, when the operation writes one.
    pub fn dest_base(&self) -> Option<RegBase> {
        let mut v = Vec::new();
        self.regs_written(&mut v);
        v.first().map(|r| r.base)
    }
}
