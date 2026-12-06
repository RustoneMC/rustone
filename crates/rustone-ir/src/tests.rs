use rustone_disasm::decode_one;

use super::*;

fn l(bytes: &[u8]) -> IrInsn {
    lift(&decode_one(bytes, 0x1000))
}

#[test]
fn registers_know_their_overlaps_and_write_rules() {
    let rax = parse_reg("rax").unwrap();
    let eax = parse_reg("eax").unwrap();
    let al = parse_reg("al").unwrap();
    let ah = parse_reg("ah").unwrap();
    assert!(rax.overlaps(&eax) && eax.overlaps(&al) && rax.overlaps(&ah));
    assert!(!al.overlaps(&ah), "al and ah share no bits");
    assert!(!rax.overlaps(&parse_reg("rcx").unwrap()));
    assert!(eax.write_is_full(), "a 32-bit write zero-extends");
    assert!(!al.write_is_full() && !parse_reg("ax").unwrap().write_is_full());
    for n in ["r8", "r8d", "r9w", "r10b", "sil", "dil", "bpl", "xmm7"] {
        assert_eq!(parse_reg(n).unwrap().name(), n);
    }
    for n in ["rax", "eax", "ax", "al", "ah", "dh", "rsp", "esi"] {
        assert_eq!(parse_reg(n).unwrap().name(), n);
    }
    assert!(
        parse_reg("st0").is_none() && parse_reg("zmm0").is_none() && parse_reg("r16").is_none()
    );
    // ymm aliases the xmm register of the same number
    let y = parse_reg("ymm3").unwrap();
    assert_eq!((y.base, y.width), (RegBase::Xmm(3), 256));
    // the decoder's spelling of the low byte of r8..r15
    assert_eq!(parse_reg("r13l"), parse_reg("r13b"));
    assert_eq!(parse_reg("r13l").unwrap().width, 8);
}

#[test]
fn a_load_test_branch_keeps_widths_and_flag_effects() {
    // mov rax,[rdi+0x90]
    let a = l(&[0x48, 0x8b, 0x87, 0x90, 0, 0, 0]);
    let Op::Load {
        dst: Dst::Reg(d),
        addr,
        width,
    } = &a.ops[0]
    else {
        panic!("{:?}", a.ops)
    };
    assert_eq!((d.name().as_str(), *width, addr.disp), ("rax", 64, 0x90));
    assert_eq!(addr.base.unwrap().name(), "rdi");
    // test rax,rax
    let t = l(&[0x48, 0x85, 0xc0]);
    assert!(matches!(
        t.ops[0],
        Op::Compare {
            test: true,
            width: 64,
            ..
        }
    ));
    assert!(t.flags_written.intersects(FlagSet::ZF) && t.flags_undefined == FlagSet::AF);
    // je +5
    let j = l(&[0x74, 0x05]);
    assert!(matches!(
        j.ops[0],
        Op::Branch {
            cond: Cond::E,
            target: 0x1007
        }
    ));
    assert_eq!(j.flags_read, FlagSet::ZF);
}

#[test]
fn flags_differ_between_instructions_that_look_alike() {
    // inc leaves CF alone; add writes it
    let inc = l(&[0xff, 0xc0]); // inc eax
    let add = l(&[0x83, 0xc0, 0x01]); // add eax,1
    assert!(!inc.flags_written.intersects(FlagSet::CF));
    assert!(add.flags_written.intersects(FlagSet::CF));
    // adc reads CF
    assert!(l(&[0x83, 0xd0, 0x01]).flags_read.intersects(FlagSet::CF));
    // a conditional branch reads exactly what its condition tests
    assert_eq!(l(&[0x7f, 0x00]).flags_read, Cond::G.flags_read()); // jg
    assert_eq!(l(&[0x72, 0x00]).flags_read, FlagSet::CF); // jb
    // a shift by cl may leave every flag as it was: it reads them
    let shl_cl = l(&[0xd3, 0xe0]);
    assert!(
        shl_cl.flags_read.intersects(FlagSet::ZF) && shl_cl.flags_written.intersects(FlagSet::ZF)
    );
    // by an immediate it does not
    assert!(l(&[0xc1, 0xe0, 0x03]).flags_read.is_empty());
}

#[test]
fn signedness_of_the_condition_is_preserved() {
    let jl = l(&[0x7c, 0x00]);
    let jb = l(&[0x72, 0x00]);
    assert!(matches!(jl.ops[0], Op::Branch { cond, .. } if cond.is_signed()));
    assert!(matches!(jb.ops[0], Op::Branch { cond, .. } if cond.is_unsigned()));
    assert_eq!(Cond::L.negate(), Cond::Ge);
    // movsx / movzx are different operations
    let sx = l(&[0x48, 0x63, 0xc7]); // movsxd rax,edi
    let zx = l(&[0x0f, 0xb6, 0xc1]); // movzx eax,cl
    assert!(matches!(
        sx.ops[0],
        Op::Extend {
            signed: true,
            from: 32,
            to: 64,
            ..
        }
    ));
    assert!(matches!(
        zx.ops[0],
        Op::Extend {
            signed: false,
            from: 8,
            to: 32,
            ..
        }
    ));
}

#[test]
fn read_modify_write_memory_is_a_load_an_operation_and_a_store() {
    // add dword ptr [rdi+8], 1
    let i = l(&[0x83, 0x47, 0x08, 0x01]);
    assert!(matches!(
        i.ops[0],
        Op::Load {
            dst: Dst::Tmp(0),
            width: 32,
            ..
        }
    ));
    assert!(matches!(
        i.ops[1],
        Op::Bin {
            op: BinOp::Add,
            width: 32,
            ..
        }
    ));
    assert!(matches!(i.ops[2], Op::Store { width: 32, .. }));
    assert!(i.reads_memory() && i.writes_memory());
    // lock add: atomic
    assert!(l(&[0xf0, 0x83, 0x47, 0x08, 0x01]).atomic);
}

#[test]
fn stack_and_control_effects_are_explicit() {
    let push = l(&[0x53]); // push rbx
    assert!(push.regs_written().iter().any(|r| r.name() == "rsp") && push.writes_memory());
    let pop = l(&[0x5b]);
    assert!(pop.reads_memory() && pop.regs_written().iter().any(|r| r.name() == "rbx"));
    let call = l(&[0xe8, 0x00, 0x00, 0x00, 0x00]);
    assert!(matches!(
        call.ops[0],
        Op::Call {
            target: CallTarget::Direct(0x1005)
        }
    ));
    assert!(l(&[0xc3]).is_terminator());
    let jmp_reg = l(&[0xff, 0xe0]); // jmp rax
    assert!(matches!(
        jmp_reg.ops[0],
        Op::JumpIndirect {
            via: IndirectTarget::Register(_)
        }
    ));
    let leave = l(&[0xc9]);
    assert_eq!(leave.ops.len(), 2);
}

#[test]
fn unmodelled_instructions_are_unknown_never_nops() {
    // pxor xmm0,xmm1
    let p = l(&[0x66, 0x0f, 0xef, 0xc1]);
    let Op::Unknown {
        mnemonic,
        reads,
        writes,
        exact,
        ..
    } = &p.ops[0]
    else {
        panic!("{:?}", p.ops)
    };
    assert_eq!(mnemonic, "pxor");
    assert!(!exact && reads.len() == 2 && writes.len() == 1);
    assert!(p.is_unknown());
    assert_eq!(
        p.flags_undefined,
        FlagSet::ALL,
        "an unknown instruction may change every flag"
    );
    // invalid bytes are unknown too, not skipped
    let bad = lift(&decode_one(&[0x06], 0x1000));
    assert!(bad.is_unknown());
    // an exactly-known effect is marked as such
    let cqo = l(&[0x48, 0x99]);
    assert!(matches!(&cqo.ops[0], Op::Unknown { exact: true, .. }));
    // rep movsb touches memory
    let rep = l(&[0xf3, 0xa4]);
    assert!(rep.reads_memory() && rep.writes_memory());
    // a real no-op is a Nop
    assert!(matches!(l(&[0xf3, 0x0f, 0x1e, 0xfa]).ops[0], Op::Nop));
}

#[test]
fn imul_forms_and_wide_operations() {
    let two = l(&[0x0f, 0xaf, 0xc3]); // imul eax,ebx
    assert!(matches!(
        two.ops[0],
        Op::Bin {
            op: BinOp::Mul,
            width: 32,
            ..
        }
    ));
    let three = l(&[0x6b, 0xc3, 0x0a]); // imul eax,ebx,10
    assert!(
        matches!(&three.ops[0], Op::Bin { op: BinOp::Mul, rhs: Src::Imm(10), lhs: Src::Reg(r), .. } if r.name() == "ebx")
    );
    let div = l(&[0x48, 0xf7, 0xf1]); // div rcx
    assert!(matches!(
        div.ops[0],
        Op::Wide {
            op: WideOp::Div,
            width: 64,
            ..
        }
    ));
    let w: Vec<String> = div.regs_written().iter().map(RegRef::name).collect();
    assert!(w.contains(&"rax".into()) && w.contains(&"rdx".into()));
}

#[test]
fn a_function_is_reported_as_not_fully_modelled_when_it_contains_unknowns() {
    let code: Vec<_> =
        rustone_disasm::Disassembler::new(&[0x31, 0xc0, 0x66, 0x0f, 0xef, 0xc1, 0xc3], 0x1000)
            .collect();
    let (ir, st) = lift_all(&code);
    assert_eq!((ir.len(), st.instructions, st.unknown), (3, 3, 1));
    assert!(!st.is_fully_modelled());
}

/// Found by analysing the real BDS: the decoder names the low byte of r8..r15 `r13l`, which the
/// register parser did not know, so every instruction using one fell back to `Unknown` — and the
/// fallback dropped the unparsable register instead of keeping its effect.
#[test]
fn low_bytes_of_extended_registers_are_lifted() {
    use crate::{Op, RegBase};
    for (bytes, name) in [
        (&[0x45u8, 0x84, 0xed][..], "test r13b,r13b"),
        (&[0x41, 0xb4, 0x01][..], "mov r12b,1"),
        (&[0x44, 0x38, 0xd7][..], "cmp dil,r10b"),
        (&[0x41, 0x0f, 0xb6, 0xf6][..], "movzx esi,r14b"),
        (&[0x41, 0x0f, 0x94, 0xc5][..], "sete r13b"),
    ] {
        let i = rustone_disasm::decode_one(bytes, 0x1000);
        let l = crate::lift(&i);
        assert!(!l.is_unknown(), "{name} must be modelled: {:?}", l.ops);
    }
    let l = crate::lift(&rustone_disasm::decode_one(&[0x41, 0xb4, 0x01], 0));
    let w = l.regs_written();
    assert_eq!(w[0].base, RegBase::Gpr(12));
    assert_eq!(w[0].width, 8);
    assert!(matches!(l.ops[0], Op::Move { .. }));
}

#[test]
fn an_operand_that_cannot_be_named_is_never_dropped() {
    use crate::{Op, RegBase};
    // `cmpxchg16b` and friends are unmodelled; what matters is that an unparsable *register*
    // operand widens the effect to every general-purpose register instead of vanishing.
    let mut i = rustone_disasm::decode_one(&[0x0f, 0x28, 0xc1], 0x1000); // movaps xmm0,xmm1
    i.mnemonic = "frobnicate".into();
    i.operands = vec![
        rustone_disasm::Operand::Register("weird7".into()),
        rustone_disasm::Operand::Register("rax".into()),
    ];
    let l = crate::lift(&i);
    let Some(Op::Unknown { reads, writes, .. }) = l.ops.first() else {
        panic!("{:?}", l.ops)
    };
    assert!(
        reads.iter().any(|r| r.base == RegBase::Gpr(11)),
        "reads everything"
    );
    assert!(
        writes.iter().any(|r| r.base == RegBase::Gpr(3)),
        "writes everything"
    );
    // an x87 register cannot alias a general-purpose one and is ignored
    i.operands = vec![rustone_disasm::Operand::Register("st3".into())];
    let Some(Op::Unknown { reads, writes, .. }) = crate::lift(&i).ops.first().cloned() else {
        panic!()
    };
    assert!(reads.is_empty() && writes.is_empty());
}

#[test]
fn lock_xadd_is_a_modelled_atomic_read_modify_write() {
    use crate::Op;
    // lock xadd [rbx+8], rax
    let i = rustone_disasm::decode_one(&[0xf0, 0x48, 0x0f, 0xc1, 0x43, 0x08], 0x1000);
    let l = crate::lift(&i);
    assert!(l.atomic, "{:?}", l.ops);
    assert!(!l.is_unknown(), "{:?}", l.ops);
    assert!(l.reads_memory() && l.writes_memory());
    assert!(
        matches!(l.ops.last(), Some(Op::Move { .. })),
        "the old value goes to the source register"
    );
    assert_eq!(l.flags_written, crate::FlagSet::ALL);
}
