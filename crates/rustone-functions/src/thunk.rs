use rustone_disasm::{Disassembler, Flow, Insn, InsnClass, Operand, Target};

use crate::model::{ThunkInfo, ThunkKind};

/// Recognise the small adjust-and-jump bodies the Itanium ABI generates for thunks.
/// Anything that does not match exactly is *not* a thunk.
pub fn classify(bytes: &[u8], address: u64) -> Option<ThunkInfo> {
    let insns: Vec<Insn> = Disassembler::new(bytes, address).take(6).collect();
    let jmp_at = insns.iter().position(|i| matches!(i.flow, Flow::Jump(_)))?;
    if jmp_at > 4 {
        return None;
    }
    let (pre, jmp) = (&insns[..jmp_at], &insns[jmp_at]);
    if pre.iter().any(|i| i.is_invalid()) {
        return None;
    }
    let mut delta: i64 = 0;
    let mut loads_vtable = false;
    for i in pre {
        match (i.mnemonic.as_str(), i.operands.as_slice()) {
            ("endbr64", _) => {}
            ("sub", [Operand::Register(r), Operand::Immediate(v)]) if r == "rdi" => {
                delta -= *v as i64
            }
            ("add", [Operand::Register(r), Operand::Immediate(v)]) if r == "rdi" => {
                delta += *v as i64
            }
            ("lea", [Operand::Register(r), Operand::Memory(m)])
                if r == "rdi" && m.base.as_deref() == Some("rdi") && m.index.is_none() =>
            {
                delta += m.disp
            }
            ("mov", [Operand::Register(_), Operand::Memory(m)])
                if matches!(m.base.as_deref(), Some("rdi" | "rax")) =>
            {
                loads_vtable = true
            }
            ("add", [Operand::Register(r), Operand::Memory(m)])
                if r == "rdi" && m.base.as_deref() == Some("rax") =>
            {
                loads_vtable = true
            }
            _ => return None,
        }
    }
    let Flow::Jump(t) = &jmp.flow else {
        return None;
    };
    let (kind, target) = match t {
        Target::Direct(a) if loads_vtable => {
            let _ = a;
            return None;
        }
        Target::Direct(a) if delta == 0 && pre.iter().all(|i| i.mnemonic == "endbr64") => {
            (ThunkKind::Jump, Some(*a))
        }
        Target::Direct(a) => (ThunkKind::ThisAdjust { delta }, Some(*a)),
        Target::IndirectMemory(m)
            if m.rip_target.is_some() && pre.iter().all(|i| i.mnemonic == "endbr64") =>
        {
            (ThunkKind::PointerJump, m.rip_target)
        }
        Target::IndirectMemory(_) | Target::IndirectRegister(_) if loads_vtable => {
            (ThunkKind::VirtualJump, None)
        }
        _ => return None,
    };
    if jmp.class != InsnClass::Jump {
        return None;
    }
    Some(ThunkInfo {
        address,
        kind,
        target,
    })
}
