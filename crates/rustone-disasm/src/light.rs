//! A compact, allocation-free decoding of one instruction, for passes that walk millions of
//! them (recursive traversal during function recovery). It sits on the same `iced-x86` decoder as
//! [`crate::Disassembler`]; it only keeps what control-flow recovery needs.

use iced_x86::{
    Code, ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind,
    Register,
};

/// What an instruction does to control flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LKind {
    Next,
    /// A no-op of any encoding: alignment filler.
    Nop,
    Int3,
    /// `call rel`: `target` is the destination.
    Call,
    CallIndirect,
    /// `jmp rel`: `target` is the destination.
    Jmp,
    /// `jmp reg` / `jmp [mem]`.
    JmpIndirect,
    /// `jcc rel`: `target` is the destination.
    Jcc,
    Ret,
    /// `ud2`, `hlt`.
    Halt,
    Invalid,
}

/// General-purpose register number (`rax`=0 … `r15`=15), 255 when not a 64-bit-addressable GPR.
pub type Gpr = u8;
pub const NO_REG: Gpr = 255;
pub const RSP: Gpr = 4;
pub const RDI: Gpr = 7;
/// `Light::sp` when the stack-pointer effect is not a known constant.
pub const SP_UNKNOWN: i32 = i32::MIN;

/// Extra facts, only for the shapes recovery recognises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aux {
    None,
    /// `lea dst, [rip + …]`.
    Lea {
        dst: Gpr,
        addr: u64,
    },
    /// `cmp reg, imm`.
    CmpImm {
        reg: Gpr,
        imm: u64,
    },
    /// `ja`/`jae` (unsigned above): `inclusive` is `jae`.
    CondAbove {
        inclusive: bool,
    },
    /// `mov/movsxd/movzx dst, [base + index*scale]` with no displacement.
    LoadIdx {
        dst: Gpr,
        base: Gpr,
        index: Gpr,
        scale: u8,
    },
    /// `add dst, src`.
    AddRR {
        dst: Gpr,
        src: Gpr,
    },
    /// `jmp reg`.
    JmpReg(Gpr),
    /// `jmp [index*scale + disp]` (absolute table, non-PIE).
    JmpMemIdx {
        disp: i64,
        index: Gpr,
        scale: u8,
    },
    /// `jmp/call [rip + disp]`: the slot address is in `target`.
    ThroughSlot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Light {
    pub len: u8,
    pub kind: LKind,
    /// Direct destination (`Call`/`Jmp`/`Jcc`), or the slot of `ThroughSlot`.
    pub target: u64,
    /// Effect on `rsp` in bytes (`push` is -8), or [`SP_UNKNOWN`].
    pub sp: i32,
    pub aux: Aux,
}

fn gpr(r: Register) -> Gpr {
    let f = r.full_register();
    if f.is_gpr64() {
        (f as u32 - Register::RAX as u32) as Gpr
    } else {
        NO_REG
    }
}

fn sp_effect(i: &Instruction) -> i32 {
    let m = i.mnemonic();
    let rsp_dst =
        i.op_count() > 0 && i.op0_kind() == OpKind::Register && gpr(i.op0_register()) == RSP;
    match m {
        Mnemonic::Push => -8,
        Mnemonic::Pop => {
            if i.op0_kind() == OpKind::Register && gpr(i.op0_register()) == RSP {
                SP_UNKNOWN
            } else {
                8
            }
        }
        Mnemonic::Pushfq => -8,
        Mnemonic::Popfq => 8,
        Mnemonic::Leave | Mnemonic::Enter => SP_UNKNOWN,
        Mnemonic::Sub if rsp_dst => match i.op1_kind() {
            OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate8 => {
                -(i.immediate(1) as i64 as i32)
            }
            _ => SP_UNKNOWN,
        },
        Mnemonic::Add if rsp_dst => match i.op1_kind() {
            OpKind::Immediate8to64 | OpKind::Immediate32to64 | OpKind::Immediate8 => {
                i.immediate(1) as i64 as i32
            }
            _ => SP_UNKNOWN,
        },
        _ if rsp_dst
            && !matches!(
                m,
                Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Bt | Mnemonic::Nop
            ) =>
        {
            SP_UNKNOWN
        }
        _ => 0,
    }
}

/// Decode the instruction at the start of `bytes` (located at `ip`).
pub fn decode_light(bytes: &[u8], ip: u64) -> Light {
    let mut d = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let i = d.decode();
    if i.code() == Code::INVALID || d.last_error() != iced_x86::DecoderError::None {
        return Light {
            len: 1,
            kind: LKind::Invalid,
            target: 0,
            sp: 0,
            aux: Aux::None,
        };
    }
    let len = i.len() as u8;
    let mut l = Light {
        len,
        kind: LKind::Next,
        target: 0,
        sp: sp_effect(&i),
        aux: Aux::None,
    };
    let direct = matches!(
        i.op0_kind(),
        OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
    );
    match i.flow_control() {
        FlowControl::Call if direct => {
            l.kind = LKind::Call;
            l.target = i.near_branch_target();
        }
        FlowControl::Call | FlowControl::IndirectCall => {
            l.kind = LKind::CallIndirect;
            if i.memory_base() == Register::RIP {
                l.target = i.ip_rel_memory_address();
                l.aux = Aux::ThroughSlot;
            }
        }
        FlowControl::UnconditionalBranch if direct => {
            l.kind = LKind::Jmp;
            l.target = i.near_branch_target();
        }
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => {
            l.kind = LKind::JmpIndirect;
            match i.op0_kind() {
                OpKind::Register => l.aux = Aux::JmpReg(gpr(i.op0_register())),
                OpKind::Memory if i.memory_base() == Register::RIP => {
                    l.target = i.ip_rel_memory_address();
                    l.aux = Aux::ThroughSlot;
                }
                OpKind::Memory if i.memory_base() == Register::None => {
                    l.aux = Aux::JmpMemIdx {
                        disp: i.memory_displacement64() as i64,
                        index: gpr(i.memory_index()),
                        scale: i.memory_index_scale() as u8,
                    };
                }
                _ => {}
            }
        }
        FlowControl::ConditionalBranch => {
            l.kind = LKind::Jcc;
            l.target = i.near_branch_target();
            l.aux = match i.condition_code() {
                ConditionCode::a => Aux::CondAbove { inclusive: false },
                ConditionCode::ae => Aux::CondAbove { inclusive: true },
                _ => Aux::None,
            };
        }
        FlowControl::Return => l.kind = LKind::Ret,
        FlowControl::Exception | FlowControl::Interrupt => {
            l.kind = if i.mnemonic() == Mnemonic::Int3 {
                LKind::Int3
            } else if matches!(
                i.mnemonic(),
                Mnemonic::Ud2 | Mnemonic::Ud1 | Mnemonic::Ud0 | Mnemonic::Hlt
            ) {
                LKind::Halt
            } else {
                LKind::Next
            }
        }
        _ => match i.mnemonic() {
            Mnemonic::Nop | Mnemonic::Fnop | Mnemonic::Pause => l.kind = LKind::Nop,
            Mnemonic::Xchg
                if i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Register
                    && i.op0_register() == i.op1_register()
                    && i.op0_register().full_register() == Register::RAX =>
            {
                l.kind = LKind::Nop
            }
            Mnemonic::Lea if i.memory_base() == Register::RIP => {
                l.aux = Aux::Lea {
                    dst: gpr(i.op0_register()),
                    addr: i.ip_rel_memory_address(),
                }
            }
            Mnemonic::Cmp
                if i.op0_kind() == OpKind::Register
                    && matches!(
                        i.op1_kind(),
                        OpKind::Immediate8to64
                            | OpKind::Immediate32to64
                            | OpKind::Immediate8
                            | OpKind::Immediate32
                    ) =>
            {
                l.aux = Aux::CmpImm {
                    reg: gpr(i.op0_register()),
                    imm: i.immediate(1),
                }
            }
            Mnemonic::Movsxd | Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx
                if i.op0_kind() == OpKind::Register
                    && i.op1_kind() == OpKind::Memory
                    && i.memory_index() != Register::None
                    && i.memory_displacement64() == 0 =>
            {
                l.aux = Aux::LoadIdx {
                    dst: gpr(i.op0_register()),
                    base: gpr(i.memory_base()),
                    index: gpr(i.memory_index()),
                    scale: i.memory_index_scale() as u8,
                }
            }
            Mnemonic::Add
                if i.op0_kind() == OpKind::Register && i.op1_kind() == OpKind::Register =>
            {
                l.aux = Aux::AddRR {
                    dst: gpr(i.op0_register()),
                    src: gpr(i.op1_register()),
                }
            }
            _ => {}
        },
    }
    l
}
