//! Proving jump tables.
//!
//! An indirect `jmp` gets edges only when everything below can be shown on the straight-line path
//! that reaches it (the block and up to three single-predecessor ancestors):
//!
//! 1. the target is `entry(table, index)`, either
//!    * *relative*: `base + sign_extend(i32 at table + 4*index)` with `base == table`, or
//!    * *absolute*: a 64-bit pointer at `table + 8*index`;
//! 2. the index is bounded by an **unsigned** comparison against an immediate on that path, whose
//!    outcome (taken or not) is the edge the path follows, and the compared value is the one used
//!    to index, at no greater width;
//! 3. every entry read lies in the image and points inside the function.
//!
//! If any step fails the jump stays unresolved. Nothing is guessed from "a table is nearby".

use std::collections::HashMap;

use rustone_binary::Binary;
use rustone_core::Va;
use rustone_ir::{BinOp, CallTarget, Cond, Dst, Mem, Op, RegBase, RegRef, Src, UnOp};

use crate::model::{BlockId, Cfg, EdgeKind};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Table {
    /// Address of entry 0.
    pub addr: u64,
    pub targets: Vec<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Origin {
    Input(RegBase),
    Slot(RegBase, i64, u32),
}

/// `c + coef * origin`, where `origin` is known to fit in `bits` bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Lin {
    c: i128,
    t: Option<(Origin, i128, u16)>,
}

impl Lin {
    fn konst(c: i128) -> Lin {
        Lin { c, t: None }
    }
    fn add(self, o: Lin) -> Option<Lin> {
        match (self.t, o.t) {
            (Some(_), Some(_)) => None,
            (a, b) => Some(Lin {
                c: self.c.wrapping_add(o.c),
                t: a.or(b),
            }),
        }
    }
    fn mul(self, k: i128) -> Lin {
        Lin {
            c: self.c.wrapping_mul(k),
            t: self.t.map(|(o, coef, b)| (o, coef.wrapping_mul(k), b)),
        }
    }
    fn narrow(self, bits: u16) -> Lin {
        Lin {
            c: if self.t.is_none() && bits < 64 {
                self.c & ((1i128 << bits) - 1)
            } else {
                self.c
            },
            t: self.t.map(|(o, coef, b)| (o, coef, b.min(bits))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    /// Address of the element at origin value 0 of the index, i.e. `c`.
    addr: Lin,
    width: u16,
    signed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Val {
    Lin(Lin),
    Entry(Entry),
    /// `entry + base` for a relative table.
    Target {
        entry: Entry,
        base: i128,
    },
    Unknown,
}

struct Env {
    regs: HashMap<RegBase, Val>,
    slot_version: u32,
}

impl Env {
    fn new() -> Env {
        Env {
            regs: HashMap::new(),
            slot_version: 0,
        }
    }
    fn get(&self, r: &RegRef) -> Val {
        let v = self.regs.get(&r.base).copied().unwrap_or({
            Val::Lin(Lin {
                c: 0,
                t: Some((Origin::Input(r.base), 1, 64)),
            })
        });
        match v {
            Val::Lin(l) if r.width < 64 && !r.high8 => Val::Lin(l.narrow(r.width)),
            Val::Lin(_) if r.high8 => Val::Unknown,
            other if r.width < 64 => {
                let _ = other;
                Val::Unknown
            }
            other => other,
        }
    }
    fn set(&mut self, r: &RegRef, v: Val) {
        if r.write_is_full() {
            // a 32-bit write zero-extends: the value fits in 32 bits
            let v = match (v, r.width) {
                (Val::Lin(l), 32) => Val::Lin(l.narrow(32)),
                (other, 32) => other,
                (other, _) => other,
            };
            self.regs.insert(r.base, v);
        } else {
            self.regs.insert(r.base, Val::Unknown);
        }
    }
    fn clobber(&mut self, r: &RegRef) {
        self.regs.insert(r.base, Val::Unknown);
    }
    fn forget_slots(&mut self) {
        self.slot_version += 1;
    }
}

fn stack_slot(m: &Mem) -> Option<(RegBase, i64)> {
    match (m.base, m.index, m.rip_target) {
        (Some(b), None, None) if matches!(b.base, RegBase::Gpr(4) | RegBase::Gpr(5)) => {
            Some((b.base, m.disp))
        }
        _ => None,
    }
}

fn mem_lin(env: &Env, m: &Mem) -> Option<Lin> {
    if let Some(t) = m.rip_target {
        return Some(Lin::konst(i128::from(t)));
    }
    let mut acc = Lin::konst(i128::from(m.disp));
    if let Some(b) = m.base {
        match env.get(&b) {
            Val::Lin(l) => acc = acc.add(l)?,
            _ => return None,
        }
    }
    if let Some(i) = m.index {
        match env.get(&i) {
            Val::Lin(l) => acc = acc.add(l.mul(i128::from(m.scale)))?,
            _ => return None,
        }
    }
    Some(acc)
}

fn src_val(env: &Env, tmp: &HashMap<u8, Val>, s: &Src) -> Val {
    match s {
        Src::Reg(r) => env.get(r),
        Src::Imm(i) => Val::Lin(Lin::konst(i128::from(*i))),
        Src::Tmp(t) => tmp.get(t).copied().unwrap_or(Val::Unknown),
    }
}

fn set_dst(env: &mut Env, tmp: &mut HashMap<u8, Val>, d: &Dst, v: Val) {
    match d {
        Dst::Reg(r) => env.set(r, v),
        Dst::Tmp(t) => {
            tmp.insert(*t, v);
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Bound {
    lhs: Lin,
    n: i128,
    cond: Cond,
    edge: EdgeKind,
}

/// Evaluate one instruction's operations. Returns the compare seen, if any.
fn step(env: &mut Env, ops: &[Op], mnemonic_hint: Option<&str>, cmp: &mut Option<(Val, Val)>) {
    let mut tmp: HashMap<u8, Val> = HashMap::new();
    for op in ops {
        match op {
            Op::Move { dst, src, width } => {
                let v = src_val(env, &tmp, src);
                let v = match (v, *width) {
                    (Val::Lin(l), 32) => Val::Lin(l.narrow(32)),
                    (o, _) => o,
                };
                set_dst(env, &mut tmp, dst, v);
            }
            Op::Extend {
                dst,
                src,
                from,
                signed,
                ..
            } => {
                let v = match src_val(env, &tmp, src) {
                    // zero- or sign-extension of a value that is non-negative as `from` bits
                    // leaves it unchanged; the bound check later requires the bound to be small
                    Val::Lin(l) => Val::Lin(l.narrow(*from)),
                    Val::Entry(e) if *from == e.width => Val::Entry(Entry {
                        signed: *signed,
                        ..e
                    }),
                    _ => Val::Unknown,
                };
                set_dst(env, &mut tmp, dst, v);
            }
            Op::Lea { dst, addr } => {
                let v = mem_lin(env, addr).map_or(Val::Unknown, Val::Lin);
                set_dst(env, &mut tmp, dst, v);
            }
            Op::Load { dst, addr, width } => {
                let v = if let Some((b, d)) = stack_slot(addr) {
                    Val::Lin(
                        Lin {
                            c: 0,
                            t: Some((Origin::Slot(b, d, env.slot_version), 1, 64)),
                        }
                        .narrow(*width),
                    )
                } else {
                    match mem_lin(env, addr) {
                        Some(a) if a.t.is_some() && (*width == 32 || *width == 64) => {
                            Val::Entry(Entry {
                                addr: a,
                                width: *width,
                                signed: false,
                            })
                        }
                        _ => Val::Unknown,
                    }
                };
                set_dst(env, &mut tmp, dst, v);
            }
            Op::Store { .. } => env.forget_slots(),
            Op::Bin {
                dst, op, lhs, rhs, ..
            } => {
                let (a, b) = (src_val(env, &tmp, lhs), src_val(env, &tmp, rhs));
                let v = match (op, a, b) {
                    (BinOp::Add, Val::Lin(x), Val::Lin(y)) => {
                        x.add(y).map_or(Val::Unknown, Val::Lin)
                    }
                    (BinOp::Add, Val::Entry(e), Val::Lin(l))
                    | (BinOp::Add, Val::Lin(l), Val::Entry(e))
                        if l.t.is_none() && e.signed && e.width == 32 =>
                    {
                        Val::Target {
                            entry: e,
                            base: l.c,
                        }
                    }
                    (BinOp::Sub, Val::Lin(x), Val::Lin(y)) if y.t.is_none() => Val::Lin(Lin {
                        c: x.c.wrapping_sub(y.c),
                        ..x
                    }),
                    (BinOp::Shl, Val::Lin(x), Val::Lin(y))
                        if y.t.is_none() && (0..8).contains(&y.c) =>
                    {
                        Val::Lin(x.mul(1i128 << y.c))
                    }
                    (BinOp::Mul, Val::Lin(x), Val::Lin(y)) if y.t.is_none() => Val::Lin(x.mul(y.c)),
                    _ => Val::Unknown,
                };
                set_dst(env, &mut tmp, dst, v);
            }
            Op::Un { dst, op, .. } => {
                let _ = op;
                let _ = UnOp::Neg;
                set_dst(env, &mut tmp, dst, Val::Unknown);
            }
            Op::Compare { lhs, rhs, .. } => {
                *cmp = Some((src_val(env, &tmp, lhs), src_val(env, &tmp, rhs)));
            }
            Op::SetCc { dst, .. } | Op::CMov { dst, .. } => {
                set_dst(env, &mut tmp, dst, Val::Unknown);
            }
            Op::Push { .. } => {
                env.forget_slots();
                env.regs.insert(RegBase::Gpr(4), Val::Unknown);
            }
            Op::Pop { dst } => {
                set_dst(env, &mut tmp, dst, Val::Unknown);
                env.regs.insert(RegBase::Gpr(4), Val::Unknown);
            }
            Op::Wide { .. } => {
                env.regs.insert(RegBase::Gpr(0), Val::Unknown);
                env.regs.insert(RegBase::Gpr(2), Val::Unknown);
            }
            Op::Call { target } => {
                let _ = matches!(target, CallTarget::Direct(_));
                env.forget_slots();
                for n in [0u8, 1, 2, 6, 7, 8, 9, 10, 11] {
                    env.regs.insert(RegBase::Gpr(n), Val::Unknown);
                }
            }
            Op::Unknown {
                mnemonic,
                writes,
                memory,
                ..
            } => {
                // sign-extending rax from eax keeps a bounded non-negative index unchanged
                if mnemonic == "cdqe" || mnemonic == "cwde" {
                    let rax = RegRef::gpr(0, 64);
                    let v = match env.get(&RegRef::gpr(0, 32)) {
                        Val::Lin(l) => Val::Lin(l.narrow(32)),
                        _ => Val::Unknown,
                    };
                    env.set(&rax, v);
                } else {
                    for w in writes {
                        env.clobber(w);
                    }
                    if *memory {
                        env.forget_slots();
                    }
                }
            }
            Op::Branch { .. }
            | Op::Jump { .. }
            | Op::JumpIndirect { .. }
            | Op::Return
            | Op::Trap
            | Op::Nop => {}
        }
    }
    let _ = mnemonic_hint;
}

/// Try to prove the jump table of the indirect jump that ends `block`.
pub(crate) fn resolve(
    bin: &Binary,
    cfg: &Cfg,
    block: BlockId,
    internal: &dyn Fn(u64) -> bool,
    max_entries: u32,
) -> Option<Table> {
    // the single-predecessor chain ending at `block`
    let preds = cfg.predecessors();
    let mut chain: Vec<(BlockId, Option<EdgeKind>)> = vec![(block, None)];
    for _ in 0..3 {
        let cur = chain[0].0;
        let into: Vec<_> = cfg.edges.iter().filter(|e| e.to == Some(cur)).collect();
        if into.len() != 1 || preds[cur.0 as usize].len() != 1 {
            break;
        }
        let e = into[0];
        if e.from == cur || chain.iter().any(|(b, _)| *b == e.from) {
            break;
        }
        chain.insert(0, (e.from, Some(e.kind)));
    }
    // `chain[i].1` is the kind of the edge chain[i] takes to chain[i+1]
    let kinds: Vec<Option<EdgeKind>> = chain.iter().map(|c| c.1).collect();

    let mut env = Env::new();
    let mut bounds: Vec<Bound> = Vec::new();
    let mut final_target: Option<Val> = None;
    let mut mem_form: Option<Mem> = None;
    for (n, (bid, _)) in chain.iter().enumerate() {
        let b = &cfg.blocks[bid.0 as usize];
        let mut cmp: Option<(Val, Val)> = None;
        for insn in cfg.block_insns(b) {
            if n + 1 == chain.len()
                && let Some(Op::JumpIndirect { via }) = insn.ops.last()
            {
                match via {
                    rustone_ir::IndirectTarget::Register(r) => {
                        final_target = Some(env.get(r));
                    }
                    rustone_ir::IndirectTarget::Memory(m) => {
                        mem_form = Some(*m);
                    }
                }
                continue;
            }
            step(&mut env, &insn.ops, None, &mut cmp);
            if let Some(Op::Branch { cond, .. }) = insn.ops.last()
                && let (Some((Val::Lin(l), Val::Lin(r))), Some(kind)) = (cmp, kinds[n])
                && r.t.is_none()
            {
                bounds.push(Bound {
                    lhs: l,
                    n: r.c,
                    cond: *cond,
                    edge: kind,
                });
            }
        }
    }

    // what is the table?
    let (addr_lin, width, relative, base) = if let Some(m) = mem_form {
        // jmp [table + idx*8]
        let a = mem_lin(&env, &m)?;
        (a, 64u16, false, 0i128)
    } else {
        match final_target? {
            Val::Target { entry, base } => (entry.addr, entry.width, true, base),
            Val::Entry(e) if e.width == 64 => (e.addr, 64, false, 0),
            _ => return None,
        }
    };
    let (origin, coef, used_bits) = addr_lin.t?;
    if coef != i128::from(width / 8) {
        return None;
    }
    // the bound
    let mut count: Option<i128> = None;
    let mut lo_origin: i128 = 0;
    for b in &bounds {
        let Some((bo, bcoef, bbits)) = b.lhs.t else {
            continue;
        };
        if bo != origin || bcoef != 1 || used_bits > bbits {
            continue;
        }
        let hi = match (b.cond, b.edge) {
            (Cond::A, EdgeKind::ConditionalFalse) | (Cond::Be, EdgeKind::ConditionalTrue) => b.n,
            (Cond::Ae, EdgeKind::ConditionalFalse) | (Cond::B, EdgeKind::ConditionalTrue) => {
                b.n - 1
            }
            _ => continue,
        };
        // unsigned compare of (origin + c1) against n: values 0..=hi; the bound value is small
        if !(0..=i128::from(max_entries)).contains(&hi) || hi >= (1i128 << 30) {
            continue;
        }
        count = Some(hi + 1);
        lo_origin = -b.lhs.c;
        break;
    }
    let count = u32::try_from(count?).ok()?;
    // entry j is at addr_lin.c + coef * (lo_origin + j)
    let first = addr_lin.c.wrapping_add(coef.wrapping_mul(lo_origin));
    let first = u64::try_from(first & i128::from(u64::MAX)).ok()?;
    if relative && u64::try_from(base & i128::from(u64::MAX)).ok()? != first {
        return None;
    }
    let mut targets = Vec::with_capacity(count as usize);
    for j in 0..u64::from(count) {
        let slot = first.checked_add(j * u64::from(width / 8))?;
        let t = if relative {
            let v = bin.slice_va(Va(slot), 4).ok()?;
            let off = i32::from_le_bytes(v.try_into().ok()?);
            first.wrapping_add(i64::from(off) as u64)
        } else {
            match bin.pointer_at(Va(slot)).ok()? {
                rustone_binary::Pointer::Relative(v) | rustone_binary::Pointer::Literal(v) => v,
                _ => return None,
            }
        };
        if !internal(t) || !bin.is_executable(t) {
            return None;
        }
        targets.push(t);
    }
    Some(Table {
        addr: first,
        targets,
    })
}
