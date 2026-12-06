use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic,
    OpKind, Register,
};

use crate::model::*;

/// Anything that can decode one instruction at an address. `iced-x86` is the default; a different
/// decoder (e.g. Dismorph) can be plugged in by implementing this trait.
pub trait InstructionDecoder {
    /// Decode the instruction at the start of `bytes`, which is located at `address`.
    /// Undecodable bytes yield an [`InsnClass::Invalid`] instruction of length 1, never an error.
    fn decode(&self, bytes: &[u8], address: u64) -> Insn;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct IcedDecoder;

impl InstructionDecoder for IcedDecoder {
    fn decode(&self, bytes: &[u8], address: u64) -> Insn {
        decode_one(bytes, address)
    }
}

pub fn decode_one(bytes: &[u8], address: u64) -> Insn {
    let mut d = Decoder::with_ip(64, bytes, address, DecoderOptions::NONE);
    let i = d.decode();
    build(
        &i,
        bytes,
        address,
        d.last_error() != iced_x86::DecoderError::None,
    )
}

/// Streaming decoder over one byte range.
pub struct Disassembler<'a> {
    bytes: &'a [u8],
    dec: Decoder<'a>,
    base: u64,
}

impl<'a> Disassembler<'a> {
    /// Decode `bytes`, which start at virtual address `address`.
    pub fn new(bytes: &'a [u8], address: u64) -> Self {
        Disassembler {
            bytes,
            dec: Decoder::with_ip(64, bytes, address, DecoderOptions::NONE),
            base: address,
        }
    }
}

impl Iterator for Disassembler<'_> {
    type Item = Insn;
    fn next(&mut self) -> Option<Insn> {
        if !self.dec.can_decode() {
            return None;
        }
        let start = self.dec.position();
        let i = self.dec.decode();
        let err = self.dec.last_error() != iced_x86::DecoderError::None;
        let off = start;
        let ip = self.base.wrapping_add(off as u64);
        let insn = build(&i, &self.bytes[off..], ip, err);
        if insn.is_invalid() {
            // The decoder may have consumed several bytes before giving up. An invalid
            // instruction is exactly one byte long: resume right after its first byte so that
            // the stream stays aligned with the addresses we report.
            let _ = self.dec.set_position(off + 1);
            self.dec.set_ip(ip.wrapping_add(1));
        }
        Some(insn)
    }
}

pub fn format_intel(i: &Instruction) -> String {
    let mut f = IntelFormatter::new();
    let mut s = String::new();
    f.format(i, &mut s);
    s
}

fn reg(r: Register) -> String {
    format!("{r:?}").to_lowercase()
}

fn mem(i: &Instruction, op: u32) -> MemOperand {
    let base = i.memory_base();
    let rip = base == Register::RIP;
    MemOperand {
        base: (base != Register::None).then(|| reg(base)),
        index: (i.memory_index() != Register::None).then(|| reg(i.memory_index())),
        scale: i.memory_index_scale() as u8,
        disp: i.memory_displacement64() as i64,
        segment: (i.segment_prefix() != Register::None).then(|| reg(i.segment_prefix())),
        rip_target: rip.then(|| i.memory_displacement64()),
        size: i.memory_size().size() as u8,
    }
    .tap(op)
}

trait Tap {
    fn tap(self, _op: u32) -> Self;
}
impl Tap for MemOperand {
    fn tap(self, _op: u32) -> Self {
        self
    }
}

fn operand(i: &Instruction, n: u32) -> Option<Operand> {
    Some(match i.op_kind(n) {
        OpKind::Register => Operand::Register(reg(i.op_register(n))),
        OpKind::NearBranch64 => Operand::Branch(i.near_branch64()),
        OpKind::NearBranch32 => Operand::Branch(u64::from(i.near_branch32())),
        OpKind::NearBranch16 => Operand::Branch(u64::from(i.near_branch16())),
        OpKind::Immediate8 => Operand::Immediate(i128::from(i.immediate8())),
        OpKind::Immediate8_2nd => Operand::Immediate(i128::from(i.immediate8_2nd())),
        OpKind::Immediate16 => Operand::Immediate(i128::from(i.immediate16())),
        OpKind::Immediate32 => Operand::Immediate(i128::from(i.immediate32())),
        OpKind::Immediate64 => Operand::Immediate(i128::from(i.immediate64())),
        OpKind::Immediate8to16 => Operand::Immediate(i128::from(i.immediate8to16())),
        OpKind::Immediate8to32 => Operand::Immediate(i128::from(i.immediate8to32())),
        OpKind::Immediate8to64 => Operand::Immediate(i128::from(i.immediate8to64())),
        OpKind::Immediate32to64 => Operand::Immediate(i128::from(i.immediate32to64())),
        OpKind::Memory => Operand::Memory(mem(i, n)),
        _ => return None,
    })
}

fn class_of(i: &Instruction) -> InsnClass {
    use Mnemonic as M;
    match i.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall => return InsnClass::Call,
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => return InsnClass::Jump,
        FlowControl::ConditionalBranch => return InsnClass::CondJump,
        FlowControl::Return => return InsnClass::Return,
        FlowControl::Exception | FlowControl::Interrupt => return InsnClass::Trap,
        _ => {}
    }
    match i.mnemonic() {
        M::Nop | M::Fnop | M::Pause => InsnClass::Nop,
        M::Hlt
        | M::Ud0
        | M::Ud1
        | M::Ud2
        | M::Int3
        | M::Syscall
        | M::Sysenter
        | M::Int
        | M::Int1 => InsnClass::Trap,
        M::Lea => InsnClass::Lea,
        M::Push | M::Pop | M::Pushfq | M::Popfq | M::Enter | M::Leave => InsnClass::Stack,
        M::Cmp | M::Test | M::Cmpxchg | M::Ucomiss | M::Ucomisd | M::Comiss | M::Comisd => {
            InsnClass::Compare
        }
        M::Add
        | M::Sub
        | M::Adc
        | M::Sbb
        | M::Inc
        | M::Dec
        | M::Neg
        | M::Mul
        | M::Imul
        | M::Div
        | M::Idiv => InsnClass::Arithmetic,
        M::And
        | M::Or
        | M::Xor
        | M::Not
        | M::Shl
        | M::Shr
        | M::Sar
        | M::Sal
        | M::Rol
        | M::Ror
        | M::Andn => InsnClass::Logic,
        m if format!("{m:?}").starts_with("Mov")
            || matches!(m, M::Xchg | M::Cmove | M::Cmovne | M::Cmova | M::Cmovb) =>
        {
            InsnClass::Move
        }
        _ => InsnClass::Other,
    }
}

fn target_of(i: &Instruction) -> Target {
    match i.op0_kind() {
        OpKind::NearBranch64 => Target::Direct(i.near_branch64()),
        OpKind::NearBranch32 => Target::Direct(u64::from(i.near_branch32())),
        OpKind::NearBranch16 => Target::Direct(u64::from(i.near_branch16())),
        OpKind::Register => Target::IndirectRegister(reg(i.op0_register())),
        OpKind::Memory => Target::IndirectMemory(mem(i, 0)),
        _ => Target::IndirectRegister("?".into()),
    }
}

fn build(i: &Instruction, raw: &[u8], address: u64, error: bool) -> Insn {
    let len = i.len().max(1);
    let bytes = raw.get(..len).unwrap_or(raw).to_vec();
    if i.code() == Code::INVALID || error {
        return Insn {
            address,
            len: 1,
            bytes: raw.get(..1).unwrap_or(raw).to_vec(),
            mnemonic: "(bad)".into(),
            class: InsnClass::Invalid,
            flow: Flow::Invalid,
            operands: vec![],
            text: "(bad)".into(),
        };
    }
    let flow = match i.flow_control() {
        FlowControl::Next => Flow::Next,
        FlowControl::Call | FlowControl::IndirectCall => Flow::Call(target_of(i)),
        FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Jump(target_of(i)),
        FlowControl::ConditionalBranch => Flow::CondJump(target_of(i)),
        FlowControl::Return => Flow::Return,
        FlowControl::Exception | FlowControl::Interrupt => {
            if matches!(
                i.mnemonic(),
                Mnemonic::Ud2 | Mnemonic::Ud1 | Mnemonic::Ud0 | Mnemonic::Hlt | Mnemonic::Int3
            ) {
                Flow::Halt
            } else {
                Flow::Next
            }
        }
        _ => Flow::Next,
    };
    let operands = (0..i.op_count()).filter_map(|n| operand(i, n)).collect();
    Insn {
        address,
        len: len as u8,
        bytes,
        mnemonic: format!("{:?}", i.mnemonic()).to_lowercase(),
        class: class_of(i),
        flow,
        operands,
        text: format_intel(i),
    }
}
