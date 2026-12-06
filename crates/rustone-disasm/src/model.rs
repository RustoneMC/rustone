use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InsnClass {
    Call,
    Jump,
    CondJump,
    Return,
    Nop,
    /// `int3`, `ud2`, `hlt`, `int n`, `syscall`.
    Trap,
    Move,
    Lea,
    Stack,
    Arithmetic,
    Logic,
    Compare,
    Other,
    /// The bytes do not decode to an instruction.
    Invalid,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemOperand {
    pub base: Option<String>,
    pub index: Option<String>,
    pub scale: u8,
    pub disp: i64,
    pub segment: Option<String>,
    /// Absolute address when the operand is `[rip + disp]` (the decoder resolves it).
    pub rip_target: Option<u64>,
    pub size: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Operand {
    Register(String),
    Immediate(i128),
    Memory(MemOperand),
    /// Direct near branch target (absolute address).
    Branch(u64),
}

/// Where a control transfer goes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Target {
    Direct(u64),
    IndirectRegister(String),
    IndirectMemory(MemOperand),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Flow {
    /// Execution continues with the next instruction.
    Next,
    Call(Target),
    Jump(Target),
    CondJump(Target),
    Return,
    /// Does not return to the next instruction and is not a branch (`ud2`, `hlt`, `int3`).
    Halt,
    Invalid,
}

/// One decoded instruction. `text` is Intel syntax.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Insn {
    pub address: u64,
    pub len: u8,
    pub bytes: Vec<u8>,
    pub mnemonic: String,
    pub class: InsnClass,
    pub flow: Flow,
    pub operands: Vec<Operand>,
    pub text: String,
}

impl Insn {
    pub fn next_address(&self) -> u64 {
        self.address.wrapping_add(u64::from(self.len))
    }
    pub fn is_invalid(&self) -> bool {
        self.class == InsnClass::Invalid
    }
    /// Direct branch/call target, if any.
    pub fn direct_target(&self) -> Option<u64> {
        match &self.flow {
            Flow::Call(Target::Direct(t))
            | Flow::Jump(Target::Direct(t))
            | Flow::CondJump(Target::Direct(t)) => Some(*t),
            _ => None,
        }
    }
    /// Every `[rip + disp]` target among the operands.
    pub fn rip_targets(&self) -> Vec<u64> {
        self.operands
            .iter()
            .filter_map(|o| match o {
                Operand::Memory(m) => m.rip_target,
                _ => None,
            })
            .collect()
    }
    /// The instruction ends a basic flow: execution never falls through to the next address.
    pub fn is_terminator(&self) -> bool {
        matches!(self.flow, Flow::Jump(_) | Flow::Return | Flow::Halt)
    }
}
