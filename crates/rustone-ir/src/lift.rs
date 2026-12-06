use rustone_disasm::{Flow, Insn, MemOperand, Operand, Target};
use serde::{Deserialize, Serialize};

use crate::flags::{Cond, FlagSet};
use crate::ir::*;
use crate::reg::{RegBase, RegRef, is_untracked_register, parse_reg, parse_seg};

/// How much of a function the IR models.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LiftStats {
    pub instructions: u32,
    /// Instructions turned into [`Op::Unknown`].
    pub unknown: u32,
    /// Instructions the decoder could not decode.
    pub invalid: u32,
}

impl LiftStats {
    /// Every instruction has a modelled meaning.
    pub fn is_fully_modelled(&self) -> bool {
        self.unknown == 0 && self.invalid == 0
    }
}

/// Lift a sequence of decoded instructions.
pub fn lift_all<'a>(insns: impl IntoIterator<Item = &'a Insn>) -> (Vec<IrInsn>, LiftStats) {
    let mut out = Vec::new();
    let mut st = LiftStats::default();
    for i in insns {
        let l = lift(i);
        st.instructions += 1;
        if l.is_unknown() {
            st.unknown += 1;
        }
        if i.is_invalid() {
            st.invalid += 1;
        }
        out.push(l);
    }
    (out, st)
}

struct Cx<'a> {
    i: &'a Insn,
    ops: Vec<Op>,
    ok: bool,
}

fn imm(v: i128) -> i64 {
    i64::try_from(v).unwrap_or(v as u64 as i64)
}

fn conv_mem(m: &MemOperand) -> Option<Mem> {
    let base = match &m.base {
        Some(b) => Some(parse_reg(b)?),
        None => None,
    };
    let index = match &m.index {
        Some(b) => Some(parse_reg(b)?),
        None => None,
    };
    Some(Mem {
        base: base.filter(|b| !matches!(b.base, RegBase::Rip)),
        index,
        scale: m.scale.max(1),
        disp: if m.rip_target.is_some() { 0 } else { m.disp },
        seg: m.segment.as_deref().map(parse_seg),
        rip_target: m.rip_target,
    })
}

impl Cx<'_> {
    fn operand(&self, n: usize) -> Option<&Operand> {
        self.i.operands.get(n)
    }
    fn push(&mut self, o: Op) {
        self.ops.push(o);
    }
    fn width_of(&self, n: usize) -> u16 {
        match self.operand(n) {
            Some(Operand::Register(r)) => parse_reg(r).map_or(64, |r| r.width),
            Some(Operand::Memory(m)) if m.size > 0 => u16::from(m.size) * 8,
            _ => 64,
        }
    }
    /// The instruction's operand width: the register operand's, or the memory operand's.
    fn op_width(&self) -> u16 {
        (0..self.i.operands.len())
            .find_map(|n| match self.operand(n) {
                Some(Operand::Register(r)) => parse_reg(r).map(|r| r.width),
                _ => None,
            })
            .or_else(|| {
                self.i.operands.iter().find_map(|o| match o {
                    Operand::Memory(m) if m.size > 0 => Some(u16::from(m.size) * 8),
                    _ => None,
                })
            })
            .unwrap_or(64)
    }
    /// A readable operand as a source, emitting a `Load` into temporary `t` when it is memory.
    fn read(&mut self, n: usize, t: u8) -> Option<Src> {
        match self.operand(n)?.clone() {
            Operand::Register(r) => Some(Src::Reg(parse_reg(&r)?)),
            Operand::Immediate(v) => Some(Src::Imm(imm(v))),
            Operand::Memory(m) => {
                let addr = conv_mem(&m)?;
                let width = if m.size > 0 {
                    u16::from(m.size) * 8
                } else {
                    64
                };
                self.push(Op::Load {
                    dst: Dst::Tmp(t),
                    addr,
                    width,
                });
                Some(Src::Tmp(t))
            }
            Operand::Branch(_) => None,
        }
    }
    fn dst(&self, n: usize) -> Option<Dst> {
        match self.operand(n)? {
            Operand::Register(r) => Some(Dst::Reg(parse_reg(r)?)),
            _ => None,
        }
    }
    fn mem(&self, n: usize) -> Option<(Mem, u16)> {
        match self.operand(n)? {
            Operand::Memory(m) => Some((
                conv_mem(m)?,
                if m.size > 0 {
                    u16::from(m.size) * 8
                } else {
                    64
                },
            )),
            _ => None,
        }
    }
}

fn binop(mn: &str) -> Option<BinOp> {
    Some(match mn {
        "add" => BinOp::Add,
        "sub" => BinOp::Sub,
        "and" => BinOp::And,
        "or" => BinOp::Or,
        "xor" => BinOp::Xor,
        "adc" => BinOp::Adc,
        "sbb" => BinOp::Sbb,
        "shl" | "sal" => BinOp::Shl,
        "shr" => BinOp::Shr,
        "sar" => BinOp::Sar,
        "rol" => BinOp::Rol,
        "ror" => BinOp::Ror,
        _ => return None,
    })
}

fn cond_of(mn: &str, prefix: &str) -> Option<Cond> {
    Cond::from_suffix(mn.strip_prefix(prefix)?)
}

/// (read, written, undefined) status flags of a mnemonic, for the ones this crate models.
fn flag_effects(mn: &str, shift_by_cl: bool) -> (FlagSet, FlagSet, FlagSet) {
    use FlagSet as F;
    match mn {
        "add" | "sub" | "cmp" | "neg" => (F::NONE, F::ALL, F::NONE),
        "adc" | "sbb" => (F::CF, F::ALL, F::NONE),
        "and" | "or" | "xor" | "test" => (F::NONE, F::ALL.minus(F::AF), F::AF),
        "inc" | "dec" => (F::NONE, F::ALL_BUT_CF, F::NONE),
        "shl" | "sal" | "shr" | "sar" => {
            // a count of zero leaves every flag unchanged, so a variable count both reads and
            // writes them
            let r = if shift_by_cl { F::ALL } else { F::NONE };
            (r, F::ALL.minus(F::AF), F::AF)
        }
        "rol" | "ror" => {
            let r = if shift_by_cl {
                F::CF.union(F::OF)
            } else {
                F::NONE
            };
            (r, F::CF.union(F::OF), F::NONE)
        }
        "imul" | "mul" => (
            F::NONE,
            F::CF.union(F::OF),
            F::SF.union(F::ZF).union(F::AF).union(F::PF),
        ),
        "div" | "idiv" => (F::NONE, F::NONE, F::ALL),
        _ => (F::NONE, F::NONE, F::NONE),
    }
}

/// An operand that could not be interpreted: every general-purpose register may be read, and (for
/// a destination) written. Never silently dropped.
fn opaque(reads: &mut Vec<RegRef>, writes: &mut Vec<RegRef>, dest: bool) {
    for n in 0..16u8 {
        reads.push(RegRef::gpr(n, 64));
        if dest {
            writes.push(RegRef::gpr(n, 64));
        }
    }
}

fn unknown(i: &Insn, exact_reads: Option<(Vec<RegRef>, Vec<RegRef>)>) -> (Vec<Op>, bool) {
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    let mut memory = false;
    let mut exact = false;
    if let Some((r, w)) = exact_reads {
        reads = r;
        writes = w;
        exact = true;
    } else {
        for (n, o) in i.operands.iter().enumerate() {
            match o {
                Operand::Register(name) => {
                    if let Some(r) = parse_reg(name) {
                        reads.push(r);
                        if n == 0 {
                            writes.push(r);
                        }
                    } else if !is_untracked_register(name) {
                        // a register this crate cannot name: assume the worst rather than drop it
                        opaque(&mut reads, &mut writes, n == 0);
                    }
                }
                Operand::Memory(m) => {
                    memory = true;
                    if let Some(mm) = conv_mem(m) {
                        reads.extend(mm.regs());
                    } else {
                        opaque(&mut reads, &mut writes, false);
                    }
                }
                _ => {}
            }
        }
        // string instructions have implicit operands
        if matches!(
            i.mnemonic.as_str(),
            "movsb"
                | "movsw"
                | "movsd"
                | "movsq"
                | "stosb"
                | "stosw"
                | "stosd"
                | "stosq"
                | "lodsb"
                | "lodsw"
                | "lodsd"
                | "lodsq"
                | "scasb"
                | "scasw"
                | "scasd"
                | "scasq"
                | "cmpsb"
                | "cmpsw"
                | "cmpsd"
                | "cmpsq"
        ) && i
            .operands
            .iter()
            .all(|o| !matches!(o, Operand::Register(_)))
        {
            memory = true;
            for n in [0u8, 1, 6, 7] {
                reads.push(RegRef::gpr(n, 64));
            }
            writes.extend([RegRef::gpr(1, 64), RegRef::gpr(6, 64), RegRef::gpr(7, 64)]);
        }
    }
    if i.text.starts_with("rep") {
        memory = true;
    }
    (
        vec![Op::Unknown {
            mnemonic: i.mnemonic.clone(),
            reads,
            writes,
            memory,
            exact,
            imms: i
                .operands
                .iter()
                .filter_map(|o| match o {
                    Operand::Immediate(v) => Some(*v as i64),
                    _ => None,
                })
                .collect(),
            mem: i.operands.iter().find_map(|o| match o {
                Operand::Memory(m) => {
                    conv_mem(m).map(|mm| (mm, if m.size > 0 { u16::from(m.size) * 8 } else { 0 }))
                }
                _ => None,
            }),
        }],
        exact,
    )
}

const SIMD_MOVES: &[&str] = &[
    "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movq", "movd", "movss", "movsd",
    "movlps", "movhps", "movntdq", "movnti",
];

/// Lift one decoded instruction.
pub fn lift(i: &Insn) -> IrInsn {
    let mn = i.mnemonic.as_str();
    let mut cx = Cx {
        i,
        ops: Vec::new(),
        ok: true,
    };
    let mut flags = flag_effects(mn, false);
    let mut atomic = i.text.starts_with("lock") || mn == "xchg" && cx.mem_operand_present();
    let modelled = lift_ops(&mut cx, mn, &mut flags, &mut atomic);
    let (ops, flags) = if modelled && cx.ok {
        (cx.ops, flags)
    } else {
        // anything that failed halfway is discarded: partial semantics would be worse than none
        let (ops, exact) = unknown(i, exact_effects(mn));
        let f = if exact {
            exact_flags(mn)
        } else {
            (FlagSet::ALL, FlagSet::NONE, FlagSet::ALL)
        };
        (ops, f)
    };
    IrInsn {
        address: i.address,
        len: i.len,
        ops,
        flags_read: flags.0,
        flags_written: flags.1,
        flags_undefined: flags.2,
        atomic,
        role: FrameRole::None,
    }
}

impl Cx<'_> {
    fn mem_operand_present(&self) -> bool {
        self.i
            .operands
            .iter()
            .any(|o| matches!(o, Operand::Memory(_)))
    }
}

fn exact_effects(mn: &str) -> Option<(Vec<RegRef>, Vec<RegRef>)> {
    let g = RegRef::gpr;
    Some(match mn {
        "cqo" => (vec![g(0, 64)], vec![g(2, 64)]),
        "cdq" => (vec![g(0, 32)], vec![g(2, 32)]),
        "cwd" => (vec![g(0, 16)], vec![g(2, 16)]),
        "cwde" => (vec![g(0, 16)], vec![g(0, 32)]),
        "cdqe" => (vec![g(0, 32)], vec![g(0, 64)]),
        "syscall" => (
            vec![
                g(0, 64),
                g(7, 64),
                g(6, 64),
                g(2, 64),
                g(10, 64),
                g(8, 64),
                g(9, 64),
            ],
            vec![g(0, 64), g(1, 64), g(11, 64)],
        ),
        _ => return None,
    })
}

fn exact_flags(mn: &str) -> (FlagSet, FlagSet, FlagSet) {
    match mn {
        "syscall" => (FlagSet::NONE, FlagSet::NONE, FlagSet::NONE),
        _ => (FlagSet::NONE, FlagSet::NONE, FlagSet::NONE),
    }
}

fn lift_ops(
    cx: &mut Cx<'_>,
    mn: &str,
    flags: &mut (FlagSet, FlagSet, FlagSet),
    atomic: &mut bool,
) -> bool {
    let i = cx.i;
    match i.flow.clone() {
        Flow::Invalid => return false,
        Flow::Return => {
            cx.push(Op::Return);
            return true;
        }
        Flow::Halt => {
            cx.push(Op::Trap);
            return true;
        }
        Flow::Call(t) => {
            let target = match t {
                Target::Direct(a) => CallTarget::Direct(a),
                Target::IndirectRegister(r) => match parse_reg(&r) {
                    Some(r) => CallTarget::Register(r),
                    None => return false,
                },
                Target::IndirectMemory(m) => match conv_mem(&m) {
                    Some(m) => CallTarget::Memory(m),
                    None => return false,
                },
            };
            cx.push(Op::Call { target });
            return true;
        }
        Flow::Jump(t) => {
            match t {
                Target::Direct(a) => cx.push(Op::Jump { target: a }),
                Target::IndirectRegister(r) => match parse_reg(&r) {
                    Some(r) => cx.push(Op::JumpIndirect {
                        via: IndirectTarget::Register(r),
                    }),
                    None => return false,
                },
                Target::IndirectMemory(m) => match conv_mem(&m) {
                    Some(m) => cx.push(Op::JumpIndirect {
                        via: IndirectTarget::Memory(m),
                    }),
                    None => return false,
                },
            }
            return true;
        }
        Flow::CondJump(t) => {
            let (Some(cond), Target::Direct(a)) = (cond_of(mn, "j"), t) else {
                return false;
            };
            cx.push(Op::Branch { cond, target: a });
            flags.0 = cond.flags_read();
            return true;
        }
        Flow::Next => {}
    }

    // ---- straight-line instructions
    match mn {
        "nop" | "endbr64" | "endbr32" | "pause" | "fnop" => {
            cx.push(Op::Nop);
            true
        }
        "int3" | "ud2" | "hlt" => {
            cx.push(Op::Trap);
            true
        }
        "mov" => lift_mov(cx),
        "movzx" | "movsx" | "movsxd" => {
            let (Some(d), true) = (cx.dst(0), cx.i.operands.len() == 2) else {
                return false;
            };
            let to = cx.width_of(0);
            let from = cx.width_of(1);
            let Some(src) = cx.read(1, 0) else {
                return false;
            };
            cx.push(Op::Extend {
                dst: d,
                src,
                from,
                to,
                signed: mn != "movzx",
            });
            true
        }
        "lea" => {
            let (Some(d), Some((m, _))) = (cx.dst(0), cx.mem(1)) else {
                return false;
            };
            cx.push(Op::Lea { dst: d, addr: m });
            true
        }
        "push" => {
            let Some(s) = cx.read(0, 0) else { return false };
            cx.push(Op::Push { src: s });
            true
        }
        "pop" => {
            if let Some(d) = cx.dst(0) {
                cx.push(Op::Pop { dst: d });
                true
            } else if let Some((m, w)) = cx.mem(0) {
                cx.push(Op::Pop { dst: Dst::Tmp(0) });
                cx.push(Op::Store {
                    addr: m,
                    src: Src::Tmp(0),
                    width: w,
                });
                true
            } else {
                false
            }
        }
        "leave" => {
            cx.push(Op::Move {
                dst: Dst::Reg(RegRef::rsp()),
                src: Src::Reg(RegRef::gpr(5, 64)),
                width: 64,
            });
            cx.push(Op::Pop {
                dst: Dst::Reg(RegRef::gpr(5, 64)),
            });
            true
        }
        "cmp" | "test" => {
            let w = cx.op_width();
            let Some(a) = cx.read(0, 0) else { return false };
            let Some(b) = cx.read(1, 1) else { return false };
            cx.push(Op::Compare {
                lhs: a,
                rhs: b,
                width: w,
                test: mn == "test",
            });
            true
        }
        "add" | "sub" | "and" | "or" | "xor" | "adc" | "sbb" | "shl" | "sal" | "shr" | "sar"
        | "rol" | "ror" => {
            let Some(op) = binop(mn) else { return false };
            let shift = matches!(
                op,
                BinOp::Shl | BinOp::Shr | BinOp::Sar | BinOp::Rol | BinOp::Ror
            );
            if cx.i.operands.len() == 1 && shift {
                // shift by one, written without an explicit count
                return lift_rmw(cx, op, Some(Src::Imm(1)), flags, atomic);
            }
            if cx.i.operands.len() != 2 {
                return false;
            }
            if shift && matches!(cx.operand(1), Some(Operand::Register(_))) {
                *flags = flag_effects(mn, true);
            }
            lift_rmw(cx, op, None, flags, atomic)
        }
        "inc" | "dec" | "neg" | "not" | "bswap" => {
            let w = cx.op_width();
            let uop = match mn {
                "inc" => UnOp::Inc,
                "dec" => UnOp::Dec,
                "neg" => UnOp::Neg,
                "not" => UnOp::Not,
                _ => UnOp::Bswap,
            };
            if let Some(d @ Dst::Reg(r)) = cx.dst(0) {
                cx.push(Op::Un {
                    dst: d,
                    op: uop,
                    src: Src::Reg(r),
                    width: w,
                });
                true
            } else if let Some((m, mw)) = cx.mem(0) {
                cx.push(Op::Load {
                    dst: Dst::Tmp(0),
                    addr: m,
                    width: mw,
                });
                cx.push(Op::Un {
                    dst: Dst::Tmp(0),
                    op: uop,
                    src: Src::Tmp(0),
                    width: mw,
                });
                cx.push(Op::Store {
                    addr: m,
                    src: Src::Tmp(0),
                    width: mw,
                });
                true
            } else {
                false
            }
        }
        "imul" | "mul" | "div" | "idiv" => lift_muldiv(cx, mn),
        "xadd" => {
            let w = cx.op_width();
            let Some(Dst::Reg(sr)) = cx.dst(1) else {
                return false;
            };
            *flags = flag_effects("add", false);
            if let Some((m, mw)) = cx.mem(0) {
                cx.push(Op::Load {
                    dst: Dst::Tmp(0),
                    addr: m,
                    width: mw,
                });
                cx.push(Op::Bin {
                    dst: Dst::Tmp(1),
                    op: BinOp::Add,
                    lhs: Src::Tmp(0),
                    rhs: Src::Reg(sr),
                    width: w,
                });
                cx.push(Op::Store {
                    addr: m,
                    src: Src::Tmp(1),
                    width: mw,
                });
                cx.push(Op::Move {
                    dst: Dst::Reg(sr),
                    src: Src::Tmp(0),
                    width: w,
                });
                true
            } else if let Some(d @ Dst::Reg(dr)) = cx.dst(0) {
                cx.push(Op::Move {
                    dst: Dst::Tmp(0),
                    src: Src::Reg(dr),
                    width: w,
                });
                cx.push(Op::Bin {
                    dst: d,
                    op: BinOp::Add,
                    lhs: Src::Reg(dr),
                    rhs: Src::Reg(sr),
                    width: w,
                });
                cx.push(Op::Move {
                    dst: Dst::Reg(sr),
                    src: Src::Tmp(0),
                    width: w,
                });
                true
            } else {
                false
            }
        }
        "xchg" => {
            // exact register effect for the register form; a memory form is also locked
            if let (Some(Dst::Reg(a)), Some(Dst::Reg(b))) = (cx.dst(0), cx.dst(1)) {
                cx.push(Op::Unknown {
                    mnemonic: "xchg".into(),
                    reads: vec![a, b],
                    writes: vec![a, b],
                    memory: false,
                    exact: true,
                    imms: Vec::new(),
                    mem: None,
                });
                true
            } else {
                false
            }
        }
        _ if mn.starts_with("set") => {
            let Some(cond) = cond_of(mn, "set") else {
                return false;
            };
            flags.0 = cond.flags_read();
            if let Some(d) = cx.dst(0) {
                cx.push(Op::SetCc { dst: d, cond });
                true
            } else if let Some((m, _)) = cx.mem(0) {
                cx.push(Op::SetCc {
                    dst: Dst::Tmp(0),
                    cond,
                });
                cx.push(Op::Store {
                    addr: m,
                    src: Src::Tmp(0),
                    width: 8,
                });
                true
            } else {
                false
            }
        }
        _ if mn.starts_with("cmov") => {
            let Some(cond) = cond_of(mn, "cmov") else {
                return false;
            };
            flags.0 = cond.flags_read();
            let w = cx.width_of(0);
            let (Some(d), Some(s)) = (cx.dst(0), cx.read(1, 0)) else {
                return false;
            };
            cx.push(Op::CMov {
                dst: d,
                src: s,
                cond,
                width: w,
            });
            true
        }
        _ if SIMD_MOVES.contains(&mn) => lift_simd_move(cx, mn),
        _ => false,
    }
}

fn lift_mov(cx: &mut Cx<'_>) -> bool {
    if cx.i.operands.len() != 2 {
        return false;
    }
    let w = cx.op_width();
    if let Some(d) = cx.dst(0) {
        match cx.operand(1).cloned() {
            Some(Operand::Register(r)) => match parse_reg(&r) {
                Some(r) => cx.push(Op::Move {
                    dst: d,
                    src: Src::Reg(r),
                    width: w,
                }),
                None => return false,
            },
            Some(Operand::Immediate(v)) => cx.push(Op::Move {
                dst: d,
                src: Src::Imm(imm(v)),
                width: w,
            }),
            Some(Operand::Memory(m)) => {
                let Some(a) = conv_mem(&m) else { return false };
                cx.push(Op::Load {
                    dst: d,
                    addr: a,
                    width: w,
                });
            }
            _ => return false,
        }
        true
    } else if let Some((m, mw)) = cx.mem(0) {
        let Some(s) = cx.read(1, 0) else { return false };
        cx.push(Op::Store {
            addr: m,
            src: s,
            width: mw,
        });
        true
    } else {
        false
    }
}

/// `op dst, src` where `dst` is a register or memory (read-modify-write).
fn lift_rmw(
    cx: &mut Cx<'_>,
    op: BinOp,
    implicit_rhs: Option<Src>,
    flags: &mut (FlagSet, FlagSet, FlagSet),
    atomic: &mut bool,
) -> bool {
    let _ = flags;
    if let Some(d @ Dst::Reg(r)) = cx.dst(0) {
        let w = r.width;
        let rhs = match implicit_rhs {
            Some(s) => s,
            None => match cx.read(1, 0) {
                Some(s) => s,
                None => return false,
            },
        };
        cx.push(Op::Bin {
            dst: d,
            op,
            lhs: Src::Reg(r),
            rhs,
            width: w,
        });
        true
    } else if let Some((m, w)) = cx.mem(0) {
        let rhs = match implicit_rhs {
            Some(s) => s,
            None => match cx.read(1, 1) {
                Some(s) => s,
                None => return false,
            },
        };
        cx.push(Op::Load {
            dst: Dst::Tmp(0),
            addr: m,
            width: w,
        });
        cx.push(Op::Bin {
            dst: Dst::Tmp(0),
            op,
            lhs: Src::Tmp(0),
            rhs,
            width: w,
        });
        cx.push(Op::Store {
            addr: m,
            src: Src::Tmp(0),
            width: w,
        });
        let _ = atomic;
        true
    } else {
        false
    }
}

fn lift_muldiv(cx: &mut Cx<'_>, mn: &str) -> bool {
    let n = cx.i.operands.len();
    if mn == "imul" && n >= 2 {
        let Some(Dst::Reg(d)) = cx.dst(0) else {
            return false;
        };
        let (a, b) = if n == 2 {
            (Src::Reg(d), cx.read(1, 0))
        } else {
            let a = cx.read(1, 0);
            (a.unwrap_or(Src::Imm(0)), cx.read(2, 1))
        };
        let Some(b) = b else { return false };
        if n == 3
            && !matches!(
                cx.operand(1),
                Some(Operand::Register(_) | Operand::Memory(_))
            )
        {
            return false;
        }
        cx.push(Op::Bin {
            dst: Dst::Reg(d),
            op: BinOp::Mul,
            lhs: a,
            rhs: b,
            width: d.width,
        });
        return true;
    }
    if n != 1 {
        return false;
    }
    let w = cx.op_width();
    let Some(s) = cx.read(0, 0) else { return false };
    let op = match mn {
        "mul" => WideOp::Mul,
        "imul" => WideOp::IMul,
        "div" => WideOp::Div,
        _ => WideOp::IDiv,
    };
    cx.push(Op::Wide {
        op,
        src: s,
        width: w,
    });
    true
}

fn lift_simd_move(cx: &mut Cx<'_>, mn: &str) -> bool {
    if cx.i.operands.len() != 2 {
        return false;
    }
    // scalar moves between two registers merge into the destination: not a plain copy
    let reg_reg = matches!(
        (cx.operand(0), cx.operand(1)),
        (Some(Operand::Register(_)), Some(Operand::Register(_)))
    );
    if reg_reg && matches!(mn, "movss" | "movsd" | "movlps" | "movhps") {
        return false;
    }
    let width = match mn {
        "movss" | "movd" => 32,
        "movsd" | "movq" | "movlps" | "movhps" => 64,
        _ => 128,
    };
    if let Some(d) = cx.dst(0) {
        match cx.operand(1).cloned() {
            Some(Operand::Register(r)) => {
                let Some(r) = parse_reg(&r) else { return false };
                cx.push(Op::Move {
                    dst: d,
                    src: Src::Reg(r),
                    width,
                });
            }
            Some(Operand::Memory(m)) => {
                let Some(a) = conv_mem(&m) else { return false };
                cx.push(Op::Load {
                    dst: d,
                    addr: a,
                    width,
                });
            }
            _ => return false,
        }
        true
    } else if let Some((m, _)) = cx.mem(0) {
        let Some(Src::Reg(r)) = cx.read(1, 0) else {
            return false;
        };
        cx.push(Op::Store {
            addr: m,
            src: Src::Reg(r),
            width,
        });
        true
    } else {
        false
    }
}
