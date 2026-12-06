//! Forward data-flow over one function's CFG.
//!
//! One pass of abstract interpretation computes, at once, the abstract value of every register
//! ([`AbstractValue`]), the tracked stack slots, the **reaching definitions** of every register
//! and of the flags, and the available register copies. A second pass over the converged states
//! records the facts: use-def records, field accesses, stack slots, globals, calls, returns.
//! A separate backward pass computes liveness.
//!
//! ## Transfer and merge
//!
//! * A write replaces a register's value and its definition set (`{this instruction}`); an 8/16-bit
//!   write merges with the old constant (or becomes `Unknown`); a 32-bit write zero-extends.
//! * `merge` joins values with [`AbstractValue::merge`], unions definition sets (more than 4
//!   become `Many`), keeps a copy relation only when both sides have it, and keeps a stack slot
//!   only when both sides agree.
//! * A **call** (any call: nothing is known about the callee) makes every caller-saved register
//!   (`rax rcx rdx rsi rdi r8–r11`, all `xmm`) and the flags `Unknown`, defined *by the call*;
//!   callee-saved registers and `rsp` keep their values. It also clears the stack slots whose
//!   address has *escaped* (been stored in memory or passed in an argument register).
//! * A **store** through a pointer that may be the stack (`Unknown`, absolute) when a stack
//!   address has escaped clears all stack slots; a store through a known argument/global pointer
//!   cannot reach this function's frame.
//! * An **unmodelled instruction** writes `Unknown` into everything it may write, clears the stack
//!   slots when it may write memory, and defines the flags.
//!
//! Soundness is *relative to the IR*: values are only as good as the lifting, and the engine does
//! not refine values along branch conditions.
//!
//! ## Budget
//!
//! [`DataflowConfig::max_steps`] bounds the number of instruction transfers. When it is reached
//! the result has `converged == false` and **carries no facts**: a half-converged state is not a
//! fix-point and its facts would not be sound.

use std::collections::HashMap;

use rustone_cfg::{Analysis, BlockId, Cfg, EdgeKind};
use rustone_ir::{
    BinOp, CallTarget, Dst, IndirectTarget, IrInsn, Mem, Op, RegBase, RegRef, Src, UnOp,
};
use serde::{Deserialize, Serialize};

use crate::domain::*;

#[derive(Debug, Clone)]
pub struct DataflowConfig {
    /// Maximum instruction transfers across all iterations.
    pub max_steps: u64,
    /// Maximum use-def records kept.
    pub max_use_records: usize,
}

impl Default for DataflowConfig {
    fn default() -> Self {
        DataflowConfig {
            max_steps: 40_000_000,
            max_use_records: 4_000_000,
        }
    }
}

/// What the address of a memory operand is, abstractly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum MemClass {
    None,
    /// `argument + offset`: a field of `this` when `argument == 0` (an inference).
    Arg {
        argument: u16,
        offset: i64,
    },
    /// `entry_rsp + offset`
    Stack(i64),
    Global(u64),
    Absolute(u64),
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessKind {
    Read,
    Write,
    /// `lea`, or an address passed on: the address, not the content.
    Address,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FieldAccess {
    pub argument: u16,
    pub offset: i64,
    pub width: u16,
    pub kind: AccessKind,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StackSlotInfo {
    pub offset: i64,
    pub width: u16,
    pub reads: u32,
    pub writes: u32,
    pub address_taken: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobalAccess {
    pub address: u64,
    pub width: u16,
    pub kind: AccessKind,
    pub count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CallKind {
    Direct(u64),
    Register,
    Memory(MemClass),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSite {
    pub address: u64,
    pub kind: CallKind,
    /// Abstract values of rdi, rsi, rdx, rcx, r8, r9 at the call. Which of them the callee reads
    /// is unknown: this is what *could* be an argument.
    pub args: [AbstractValue; 6],
}

/// A definition reaching a use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UseRecord {
    pub insn: u32,
    pub loc: u8,
    pub defs: DefSet,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ReturnSummary {
    pub returns: u32,
    /// Distinct abstract values of `rax` at returns (at most 8).
    pub rax: Vec<AbstractValue>,
    /// On some return path `rax` was written inside the function.
    pub rax_written: bool,
    /// On some return path `rax` was *not* written (the incoming value is returned): void-like.
    pub rax_passthrough: bool,
    pub xmm0_written: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DataflowStats {
    pub steps: u64,
    pub sweeps: u32,
    pub reached_blocks: u32,
    pub use_records: u32,
    /// Uses whose reaching definitions are more than 4 (kept as "many").
    pub many_defs: u32,
    pub constant_uses: u32,
    pub copies_seen: u32,
    pub calls: u32,
    pub atomic_ops: u32,
    pub unknown_memory_effects: u32,
    /// `rsp` stopped being a known stack offset (alignment `and`, `alloca`, unmodelled write).
    pub stack_tracking_lost: bool,
    pub stack_slot_overflow: bool,
    pub use_records_truncated: bool,
}

pub struct DataflowResult {
    pub converged: bool,
    pub limit: Option<String>,
    pub stats: DataflowStats,
    /// Per instruction (index into `Cfg::insns`): class of the memory operand, if any.
    pub insn_mem: Vec<MemClass>,
    /// Use-def records, sorted by instruction; `use_start[i]..use_start[i+1]` are instruction `i`'s.
    pub uses: Vec<UseRecord>,
    pub use_start: Vec<u32>,
    pub fields: Vec<FieldAccess>,
    pub stack_slots: Vec<StackSlotInfo>,
    pub globals: Vec<GlobalAccess>,
    pub calls: Vec<CallSite>,
    /// Argument indices whose *incoming* value is read by the function itself.
    pub args_read: Vec<u16>,
    /// Argument registers that are live at entry only because a call or tail call may take them.
    pub args_forwarded: Vec<u16>,
    pub returns: ReturnSummary,
    pub liveness: Liveness,
    /// Instructions per block, for the benefit of consumers: block id -> reached by dataflow.
    pub block_reached: Vec<bool>,
}

#[derive(Debug, Clone, Default)]
pub struct Liveness {
    pub live_in: Vec<u64>,
    pub live_out: Vec<u64>,
    /// Per instruction: the flags are read before being overwritten after it.
    pub flags_live_after: Vec<bool>,
    pub converged: bool,
}

pub const LIVE_FLAGS: u64 = 1 << 32;

impl DataflowResult {
    pub fn uses_of(&self, insn: usize) -> &[UseRecord] {
        match (self.use_start.get(insn), self.use_start.get(insn + 1)) {
            (Some(&a), Some(&b)) => &self.uses[a as usize..b as usize],
            _ => &[],
        }
    }
    /// Instructions that define the value `insn` reads from `loc` (use-def chain).
    pub fn defs_for_use(&self, insn: usize, reg: RegBase) -> Option<&DefSet> {
        let loc = loc_of(reg)? as u8;
        self.uses_of(insn)
            .iter()
            .find(|u| u.loc == loc)
            .map(|u| &u.defs)
    }
    /// Instructions that read the value defined at `def` for `reg` (def-use chain). Linear scan;
    /// meant for diagnostics and tests, not for bulk use.
    pub fn uses_of_def(&self, def: u32, reg: RegBase) -> Vec<u32> {
        let Some(loc) = loc_of(reg) else {
            return vec![];
        };
        self.uses
            .iter()
            .filter(|u| u.loc as usize == loc && u.defs.ids().is_some_and(|d| d.contains(&def)))
            .map(|u| u.insn)
            .collect()
    }
}

// ---------------------------------------------------------------------------------------------
// transfer function

#[derive(Default)]
struct Collect {
    on: bool,
    cur: u32,
    stats: DataflowStats,
    insn_mem: Vec<MemClass>,
    uses: Vec<UseRecord>,
    use_start: Vec<u32>,
    max_uses: usize,
    fields: HashMap<(u16, i64, u16, AccessKind), u32>,
    slots: HashMap<(i64, u16), (u32, u32, u32)>,
    globals: HashMap<(u64, u16, AccessKind), u32>,
    calls: Vec<CallSite>,
    returns: ReturnSummary,
    args_read: Vec<u16>,
}

fn classify(v: AbstractValue) -> MemClass {
    match v {
        AbstractValue::Argument(i) => MemClass::Arg {
            argument: i,
            offset: 0,
        },
        AbstractValue::ArgumentOffset { argument, offset } => MemClass::Arg { argument, offset },
        AbstractValue::StackOffset(o) => MemClass::Stack(o),
        AbstractValue::GlobalAddress(a) => MemClass::Global(a),
        AbstractValue::Constant(c) => MemClass::Absolute(c),
        _ => MemClass::Other,
    }
}

impl Collect {
    fn access(&mut self, class: MemClass, width: u16, kind: AccessKind) {
        if !self.on {
            return;
        }
        if self.insn_mem[self.cur as usize] == MemClass::None {
            self.insn_mem[self.cur as usize] = class;
        }
        match class {
            MemClass::Arg { argument, offset } => {
                *self
                    .fields
                    .entry((argument, offset, width, kind))
                    .or_default() += 1;
            }
            MemClass::Stack(o) => {
                let e = self.slots.entry((o, width)).or_default();
                match kind {
                    AccessKind::Read => e.0 += 1,
                    AccessKind::Write => e.1 += 1,
                    AccessKind::Address => e.2 += 1,
                }
            }
            MemClass::Global(a) | MemClass::Absolute(a) => {
                *self.globals.entry((a, width, kind)).or_default() += 1;
            }
            _ => {}
        }
    }
}

fn read_reg(st: &State, r: &RegRef) -> AbstractValue {
    let RegBase::Gpr(n) = r.base else {
        return AbstractValue::Unknown;
    };
    let v = st.reg[n as usize];
    if r.width == 64 {
        return v;
    }
    match v {
        AbstractValue::Constant(c) => AbstractValue::Constant(if r.high8 {
            (c >> 8) & 0xff
        } else {
            c & mask(r.width)
        }),
        AbstractValue::Bottom => AbstractValue::Bottom,
        _ => AbstractValue::Unknown,
    }
}

fn src_val(st: &State, tmps: &[AbstractValue; 16], s: &Src) -> AbstractValue {
    match s {
        Src::Reg(r) => read_reg(st, r),
        Src::Imm(i) => AbstractValue::Constant(*i as u64),
        Src::Tmp(t) => tmps[(*t & 15) as usize],
    }
}

fn write_reg(st: &mut State, r: &RegRef, v: AbstractValue, idx: u32) {
    match r.base {
        RegBase::Gpr(n) => {
            let n = n as usize;
            let new = if r.width == 64 {
                v
            } else if r.width == 32 {
                match v {
                    AbstractValue::Constant(c) => AbstractValue::Constant(c & 0xffff_ffff),
                    AbstractValue::Bottom => AbstractValue::Bottom,
                    _ => AbstractValue::Unknown,
                }
            } else {
                match (st.reg[n], v) {
                    (AbstractValue::Constant(old), AbstractValue::Constant(c)) => {
                        AbstractValue::Constant(if r.high8 {
                            (old & !0xff00) | ((c & 0xff) << 8)
                        } else {
                            let m = mask(r.width);
                            (old & !m) | (c & m)
                        })
                    }
                    _ => AbstractValue::Unknown,
                }
            };
            st.reg[n] = new;
            st.copy[n] = NO_COPY;
            for c in &mut st.copy {
                if *c == n as u8 {
                    *c = NO_COPY;
                }
            }
            st.defs[n] = DefSet::single(idx);
        }
        RegBase::Xmm(n) => st.defs[16 + n as usize] = DefSet::single(idx),
        RegBase::Rip => {}
    }
}

fn write_dst(st: &mut State, tmps: &mut [AbstractValue; 16], d: &Dst, v: AbstractValue, idx: u32) {
    match d {
        Dst::Reg(r) => write_reg(st, r, v, idx),
        Dst::Tmp(t) => tmps[(*t & 15) as usize] = v,
    }
}

fn addr_value(st: &State, m: &Mem) -> AbstractValue {
    if let Some(t) = m.rip_target {
        return AbstractValue::GlobalAddress(t);
    }
    if m.seg.is_some() {
        return AbstractValue::Unknown;
    }
    let mut v = match m.base {
        Some(b) => read_reg(st, &b),
        None => AbstractValue::Constant(0),
    };
    if let Some(i) = m.index {
        match read_reg(st, &i) {
            AbstractValue::Constant(c) => {
                v = v.add_const((c as i64).wrapping_mul(i64::from(m.scale)));
            }
            AbstractValue::Bottom => return AbstractValue::Bottom,
            _ => return AbstractValue::Unknown,
        }
    }
    v.add_const(m.disp)
}

fn stack_read(st: &State, off: i64, width: u16) -> AbstractValue {
    st.stack
        .iter()
        .find(|s| s.off == off && s.width == width)
        .map_or(AbstractValue::Unknown, |s| s.val)
}

fn stack_write(st: &mut State, off: i64, width: u16, val: AbstractValue, c: &mut Collect) {
    let end = off.saturating_add(i64::from(width / 8));
    st.stack
        .retain(|s| s.off.saturating_add(i64::from(s.width / 8)) <= off || s.off >= end);
    if val == AbstractValue::Unknown {
        return;
    }
    if st.stack.len() >= MAX_SLOTS {
        c.stats.stack_slot_overflow = true;
        return;
    }
    let pos = st.stack.partition_point(|s| s.off < off);
    st.stack.insert(pos, Slot { off, width, val });
}

fn bin_eval(op: BinOp, a: AbstractValue, b: AbstractValue, width: u16) -> AbstractValue {
    use AbstractValue::*;
    let m = mask(width);
    if let (Constant(x), Constant(y)) = (a, b) {
        let (x, y) = (x & m, y & m);
        let cnt = |y: u64| (y & if width == 64 { 63 } else { 31 }) as u32;
        let r = match op {
            BinOp::Add => x.wrapping_add(y),
            BinOp::Sub => x.wrapping_sub(y),
            BinOp::And => x & y,
            BinOp::Or => x | y,
            BinOp::Xor => x ^ y,
            BinOp::Mul => x.wrapping_mul(y),
            BinOp::Shl => {
                let c = cnt(y);
                if c >= 64 { 0 } else { x << c }
            }
            BinOp::Shr => {
                let c = cnt(y);
                if c >= 64 { 0 } else { x >> c }
            }
            BinOp::Sar => {
                let c = cnt(y).min(63);
                (sign_extend(x, width) >> c) as u64
            }
            BinOp::Rol | BinOp::Ror => {
                let w = u32::from(width);
                let c = cnt(y) % w;
                if c == 0 {
                    x
                } else if op == BinOp::Rol {
                    (x << c) | (x >> (w - c))
                } else {
                    (x >> c) | (x << (w - c))
                }
            }
            BinOp::Adc | BinOp::Sbb => return Unknown,
        };
        return Constant(r & m);
    }
    if width == 64 {
        match (op, a, b) {
            (BinOp::Add, p, Constant(c)) | (BinOp::Add, Constant(c), p)
                if !matches!(p, Constant(_) | Unknown | Bottom) =>
            {
                return p.add_const(c as i64);
            }
            (BinOp::Sub, p, Constant(c)) if !matches!(p, Constant(_) | Unknown | Bottom) => {
                return p.add_const((c as i64).wrapping_neg());
            }
            _ => {}
        }
    }
    if a == Bottom || b == Bottom {
        return Bottom;
    }
    if op == BinOp::And && (a == Constant(0) || b == Constant(0)) {
        return Constant(0);
    }
    Unknown
}

const ARG_GPR: [usize; 6] = [7, 6, 2, 1, 8, 9];
const CALLER_SAVED_GPR: [usize; 9] = [0, 1, 2, 6, 7, 8, 9, 10, 11];

fn mem_of_call(t: &CallTarget) -> Option<&Mem> {
    match t {
        CallTarget::Memory(m) => Some(m),
        _ => None,
    }
}

fn record_uses(st: &State, insn: &IrInsn, idx: u32, c: &mut Collect) {
    while c.use_start.len() <= idx as usize {
        c.use_start.push(c.uses.len() as u32);
    }
    let mut seen: [bool; NLOC] = [false; NLOC];
    let mut add = |loc: usize, c: &mut Collect, st: &State| {
        if seen[loc] {
            return;
        }
        seen[loc] = true;
        if c.uses.len() >= c.max_uses {
            c.stats.use_records_truncated = true;
            return;
        }
        let d = st.defs[loc];
        if d.is_many() {
            c.stats.many_defs += 1;
        }
        if let Some(ids) = d.ids()
            && ids.contains(&ENTRY_DEF)
            && loc < NGPR
            && let Some(a) = reg_is_arg(RegBase::Gpr(loc as u8))
            && !c.args_read.contains(&a)
        {
            c.args_read.push(a);
        }
        if loc < NGPR && matches!(st.reg[loc], AbstractValue::Constant(_)) {
            c.stats.constant_uses += 1;
        }
        c.uses.push(UseRecord {
            insn: idx,
            loc: loc as u8,
            defs: d,
        });
    };
    for r in insn.regs_read() {
        if let Some(l) = loc_of(r.base) {
            add(l, c, st);
        }
    }
    if !insn.flags_read.is_empty() {
        add(LOC_FLAGS, c, st);
    }
}

fn clobber_for_unknown_store(st: &mut State) {
    if st.escaped {
        st.stack.clear();
    }
}

fn transfer(st: &mut State, insn: &IrInsn, idx: u32, c: &mut Collect) {
    let mut tmps = [AbstractValue::Unknown; 16];
    c.cur = idx;
    if c.on {
        record_uses(st, insn, idx, c);
    }
    if insn.atomic {
        c.stats.atomic_ops += 1;
    }
    let rsp_before = st.reg[4];
    for op in &insn.ops {
        match op {
            Op::Load { dst, addr, width } => {
                let av = addr_value(st, addr);
                c.access(classify(av), *width, AccessKind::Read);
                let v = match av {
                    AbstractValue::StackOffset(o) => stack_read(st, o, *width),
                    _ => AbstractValue::Unknown,
                };
                write_dst(st, &mut tmps, dst, v, idx);
            }
            Op::Store { addr, src, width } => {
                let av = addr_value(st, addr);
                c.access(classify(av), *width, AccessKind::Write);
                let sv = src_val(st, &tmps, src);
                let sv_t = if *width < 64 {
                    match sv {
                        AbstractValue::Constant(x) => AbstractValue::Constant(x & mask(*width)),
                        _ => AbstractValue::Unknown,
                    }
                } else {
                    sv
                };
                match av {
                    AbstractValue::StackOffset(o) => stack_write(st, o, *width, sv_t, c),
                    AbstractValue::Argument(_)
                    | AbstractValue::ArgumentOffset { .. }
                    | AbstractValue::GlobalAddress(_) => {
                        if matches!(sv, AbstractValue::StackOffset(_)) {
                            st.escaped = true;
                        }
                    }
                    _ => {
                        if matches!(sv, AbstractValue::StackOffset(_)) {
                            st.escaped = true;
                        }
                        clobber_for_unknown_store(st);
                    }
                }
            }
            Op::Move { dst, src, width } => {
                let mut v = src_val(st, &tmps, src);
                if *width < 64 {
                    v = match v {
                        AbstractValue::Constant(x) => AbstractValue::Constant(x & mask(*width)),
                        AbstractValue::Bottom => AbstractValue::Bottom,
                        _ => AbstractValue::Unknown,
                    };
                }
                let copy_src = match (dst, src) {
                    (Dst::Reg(d), Src::Reg(s))
                        if *width == 64
                            && d.width == 64
                            && s.width == 64
                            && matches!((d.base, s.base), (RegBase::Gpr(_), RegBase::Gpr(_)))
                            && d.base != s.base =>
                    {
                        s.gpr_index()
                            .map(|g| (d.gpr_index().unwrap_or(0) as usize, g))
                    }
                    _ => None,
                };
                write_dst(st, &mut tmps, dst, v, idx);
                if let Some((d, s)) = copy_src {
                    st.copy[d] = if st.copy[s as usize] != NO_COPY {
                        st.copy[s as usize]
                    } else {
                        s
                    };
                    c.stats.copies_seen += 1;
                }
            }
            Op::Extend {
                dst,
                src,
                from,
                to,
                signed,
            } => {
                let v = match src_val(st, &tmps, src) {
                    AbstractValue::Constant(x) => {
                        let x = x & mask(*from);
                        let x = if *signed {
                            sign_extend(x, *from) as u64
                        } else {
                            x
                        };
                        AbstractValue::Constant(x & mask(*to))
                    }
                    AbstractValue::Bottom => AbstractValue::Bottom,
                    _ => AbstractValue::Unknown,
                };
                write_dst(st, &mut tmps, dst, v, idx);
            }
            Op::Lea { dst, addr } => {
                let av = addr_value(st, addr);
                c.access(classify(av), 64, AccessKind::Address);
                write_dst(st, &mut tmps, dst, av, idx);
            }
            Op::Bin {
                dst,
                op,
                lhs,
                rhs,
                width,
            } => {
                let same = matches!((lhs, rhs), (Src::Reg(a), Src::Reg(b)) if a == b);
                let v = if same && matches!(op, BinOp::Xor | BinOp::Sub) {
                    AbstractValue::Constant(0)
                } else {
                    bin_eval(
                        *op,
                        src_val(st, &tmps, lhs),
                        src_val(st, &tmps, rhs),
                        *width,
                    )
                };
                write_dst(st, &mut tmps, dst, v, idx);
            }
            Op::Un {
                dst,
                op,
                src,
                width,
            } => {
                let a = src_val(st, &tmps, src);
                let m = mask(*width);
                let v = match (op, a) {
                    (UnOp::Neg, AbstractValue::Constant(x)) => {
                        AbstractValue::Constant((x & m).wrapping_neg() & m)
                    }
                    (UnOp::Not, AbstractValue::Constant(x)) => AbstractValue::Constant(!x & m),
                    (UnOp::Inc, v) => bin_eval(BinOp::Add, v, AbstractValue::Constant(1), *width),
                    (UnOp::Dec, v) => bin_eval(BinOp::Sub, v, AbstractValue::Constant(1), *width),
                    (UnOp::Bswap, AbstractValue::Constant(x)) if *width == 64 => {
                        AbstractValue::Constant(x.swap_bytes())
                    }
                    (UnOp::Bswap, AbstractValue::Constant(x)) if *width == 32 => {
                        AbstractValue::Constant(u64::from((x as u32).swap_bytes()))
                    }
                    (_, AbstractValue::Bottom) => AbstractValue::Bottom,
                    _ => AbstractValue::Unknown,
                };
                write_dst(st, &mut tmps, dst, v, idx);
            }
            Op::Compare { .. } | Op::Nop | Op::Trap | Op::Return => {
                if c.on && matches!(op, Op::Return) {
                    let r = &mut c.returns;
                    r.returns += 1;
                    let v = st.reg[0];
                    if !r.rax.contains(&v) && r.rax.len() < 8 {
                        r.rax.push(v);
                    }
                    let d = st.defs[0];
                    match d.ids() {
                        Some(ids) => {
                            if ids.iter().any(|x| *x != ENTRY_DEF) {
                                r.rax_written = true;
                            }
                            if ids.contains(&ENTRY_DEF) {
                                r.rax_passthrough = true;
                            }
                        }
                        None => {
                            r.rax_written = true;
                            r.rax_passthrough = true;
                        }
                    }
                    if st.defs[16]
                        .ids()
                        .is_none_or(|ids| ids.iter().any(|x| *x != ENTRY_DEF))
                    {
                        r.xmm0_written = true;
                    }
                }
            }
            Op::SetCc { dst, .. } => write_dst(st, &mut tmps, dst, AbstractValue::Unknown, idx),
            Op::CMov {
                dst, src, width, ..
            } => {
                let new = src_val(st, &tmps, src);
                let old = match dst {
                    Dst::Reg(r) => read_reg(st, r),
                    Dst::Tmp(t) => tmps[(*t & 15) as usize],
                };
                let mut v = old.merge(new);
                if *width < 64 && !matches!(v, AbstractValue::Constant(_)) {
                    v = AbstractValue::Unknown;
                }
                write_dst(st, &mut tmps, dst, v, idx);
            }
            Op::Push { src } => {
                let v = src_val(st, &tmps, src);
                let sp = st.reg[4].add_const(-8);
                write_reg(st, &RegRef::rsp(), sp, idx);
                match sp {
                    AbstractValue::StackOffset(o) => {
                        c.access(MemClass::Stack(o), 64, AccessKind::Write);
                        stack_write(st, o, 64, v, c);
                    }
                    _ => clobber_for_unknown_store(st),
                }
            }
            Op::Pop { dst } => {
                let sp = st.reg[4];
                let v = match sp {
                    AbstractValue::StackOffset(o) => {
                        c.access(MemClass::Stack(o), 64, AccessKind::Read);
                        stack_read(st, o, 64)
                    }
                    _ => AbstractValue::Unknown,
                };
                write_reg(st, &RegRef::rsp(), sp.add_const(8), idx);
                write_dst(st, &mut tmps, dst, v, idx);
            }
            Op::Wide { width, .. } => {
                let w = (*width).max(16);
                write_reg(st, &RegRef::gpr(0, w), AbstractValue::Unknown, idx);
                if *width > 8 {
                    write_reg(st, &RegRef::gpr(2, w), AbstractValue::Unknown, idx);
                }
            }
            Op::Branch { .. } | Op::Jump { .. } => {}
            Op::JumpIndirect { via } => {
                if let IndirectTarget::Memory(m) = via {
                    let av = addr_value(st, m);
                    c.access(classify(av), 64, AccessKind::Read);
                }
            }
            Op::Call { target } => {
                if let Some(m) = mem_of_call(target) {
                    let av = addr_value(st, m);
                    c.access(classify(av), 64, AccessKind::Read);
                }
                let mut args = [AbstractValue::Unknown; 6];
                for (i, g) in ARG_GPR.iter().enumerate() {
                    args[i] = st.reg[*g];
                    if matches!(st.reg[*g], AbstractValue::StackOffset(_)) {
                        st.escaped = true;
                    }
                }
                if c.on {
                    c.stats.calls += 1;
                    let kind = match target {
                        CallTarget::Direct(t) => CallKind::Direct(*t),
                        CallTarget::Register(_) => CallKind::Register,
                        CallTarget::Memory(m) => CallKind::Memory(classify(addr_value(st, m))),
                    };
                    c.calls.push(CallSite {
                        address: insn.address,
                        kind,
                        args,
                    });
                }
                if st.escaped {
                    st.stack.clear();
                }
                for g in CALLER_SAVED_GPR {
                    write_reg(st, &RegRef::gpr(g as u8, 64), AbstractValue::Unknown, idx);
                }
                for x in 0..16u8 {
                    st.defs[16 + x as usize] = DefSet::single(idx);
                }
            }
            Op::Unknown {
                mnemonic,
                reads,
                writes,
                memory,
                mem,
                imms,
                exact,
            } => {
                if has_implicit_effects(mnemonic, reads, writes, *memory, imms, *exact) {
                    for g in 0..NGPR as u8 {
                        write_reg(st, &RegRef::gpr(g, 64), AbstractValue::Unknown, idx);
                    }
                    st.stack.clear();
                    st.escaped = true;
                    c.stats.unknown_memory_effects += 1;
                }
                for w in writes {
                    let full = RegRef {
                        width: if matches!(w.base, RegBase::Gpr(_)) {
                            64
                        } else {
                            w.width
                        },
                        high8: false,
                        ..*w
                    };
                    // a possibly-written register is Unknown whatever the width written
                    write_reg(st, &full, AbstractValue::Unknown, idx);
                }
                if *memory {
                    c.stats.unknown_memory_effects += 1;
                    match mem {
                        // direction is inferred from operand order: a register destination
                        // means the memory operand is read
                        Some((m, wd)) => {
                            let av = addr_value(st, m);
                            let dest_mem = writes.is_empty();
                            let kind = if dest_mem {
                                AccessKind::Write
                            } else {
                                AccessKind::Read
                            };
                            c.access(classify(av), *wd, kind);
                            if dest_mem {
                                match av {
                                    AbstractValue::StackOffset(o) if *wd > 0 => {
                                        stack_write(st, o, *wd, AbstractValue::Unknown, c);
                                    }
                                    AbstractValue::StackOffset(_) => st.stack.clear(),
                                    AbstractValue::Argument(_)
                                    | AbstractValue::ArgumentOffset { .. }
                                    | AbstractValue::GlobalAddress(_) => {}
                                    _ => clobber_for_unknown_store(st),
                                }
                            }
                        }
                        None => st.stack.clear(),
                    }
                }
            }
        }
    }
    if insn.atomic {
        // ordering and visibility: whatever the lifted ops say, an atomic access may touch
        // memory another thread sees
        clobber_for_unknown_store(st);
    }
    let fw = insn.flags_written.union(insn.flags_undefined);
    if !fw.is_empty() {
        st.defs[LOC_FLAGS] = if fw == rustone_ir::FlagSet::ALL {
            DefSet::single(idx)
        } else {
            st.defs[LOC_FLAGS].union(DefSet::single(idx))
        };
    }
    if matches!(rsp_before, AbstractValue::StackOffset(_))
        && !matches!(st.reg[4], AbstractValue::StackOffset(_))
    {
        c.stats.stack_tracking_lost = true;
    }
}

// ---------------------------------------------------------------------------------------------
// liveness

const fn bit(l: usize) -> u64 {
    1 << l
}

fn mask_of(locs: &[usize]) -> u64 {
    locs.iter().fold(0, |m, l| m | bit(*l))
}

fn arg_live_mask() -> u64 {
    mask_of(&ARG_GPR) | bit(0) | mask_of(&(16..24).collect::<Vec<_>>())
}
fn callee_saved_mask() -> u64 {
    mask_of(&[3, 4, 5, 12, 13, 14, 15])
}
fn return_live_mask() -> u64 {
    bit(0) | bit(2) | bit(16) | bit(17) | callee_saved_mask()
}

/// (uses, kills) of one instruction at location granularity. `kills` only contains locations
/// that are certainly overwritten.
fn use_kill(insn: &IrInsn) -> (u64, u64) {
    let mut uses = 0u64;
    let mut kills = 0u64;
    for r in insn.regs_read() {
        if let Some(l) = loc_of(r.base) {
            uses |= bit(l);
        }
    }
    if !insn.flags_read.is_empty() {
        uses |= LIVE_FLAGS;
    }
    let exact_unknown = |op: &Op| matches!(op, Op::Unknown { exact: false, .. });
    for op in &insn.ops {
        let mut w = Vec::new();
        op.regs_written(&mut w);
        let may_only = exact_unknown(op);
        for r in w {
            if let Some(l) = loc_of(r.base) {
                if r.write_is_full() && !may_only {
                    kills |= bit(l);
                } else {
                    // partial or possible write: the old value is still needed / may survive
                    uses |= bit(l);
                }
            }
        }
        match op {
            Op::Call { .. } => {
                uses |= arg_live_mask();
                kills |= mask_of(&CALLER_SAVED_GPR) | mask_of(&(16..32).collect::<Vec<_>>());
            }
            Op::Return => uses |= return_live_mask(),
            Op::Unknown {
                mnemonic,
                reads,
                writes,
                memory,
                imms,
                exact,
                ..
            } if has_implicit_effects(mnemonic, reads, writes, *memory, imms, *exact) => {
                uses |= (1 << 16) - 1;
            }
            Op::JumpIndirect { .. } => {}
            _ => {}
        }
    }
    let fw = insn.flags_written.union(insn.flags_undefined);
    if fw == rustone_ir::FlagSet::ALL {
        kills |= LIVE_FLAGS;
    }
    if insn.ops.iter().any(|o| matches!(o, Op::Call { .. })) {
        kills |= LIVE_FLAGS;
    }
    (uses, kills)
}

fn liveness(cfg: &Cfg, an: &Analysis, budget: &mut u64) -> Liveness {
    let n = cfg.blocks.len();
    let succ = cfg.successors();
    // blocks that leave the function or cannot be followed keep more alive
    let mut extra = vec![0u64; n];
    for e in &cfg.edges {
        match e.kind {
            EdgeKind::TailCall => {
                extra[e.from.0 as usize] |= arg_live_mask() | callee_saved_mask() | bit(0)
            }
            EdgeKind::Unresolved => extra[e.from.0 as usize] |= u64::MAX >> 30,
            _ => {}
        }
    }
    let uk: Vec<(u64, u64)> = cfg.insns.iter().map(use_kill).collect();
    let mut live_in = vec![0u64; n];
    let mut live_out = vec![0u64; n];
    let order: Vec<BlockId> = an.rpo.iter().rev().copied().collect();
    let mut converged = false;
    for _ in 0..10_000 {
        let mut changed = false;
        for b in &order {
            let bi = b.0 as usize;
            let mut out = extra[bi];
            for s in &succ[bi] {
                out |= live_in[s.0 as usize];
            }
            let blk = &cfg.blocks[bi];
            let mut live = out;
            for i in (blk.first..blk.first + blk.count).rev() {
                let (u, k) = uk[i as usize];
                live = (live & !k) | u;
            }
            *budget = budget.saturating_sub(u64::from(blk.count));
            if out != live_out[bi] || live != live_in[bi] {
                live_out[bi] = out;
                live_in[bi] = live;
                changed = true;
            }
        }
        if !changed {
            converged = true;
            break;
        }
        if *budget == 0 {
            break;
        }
    }
    let mut flags_live_after = vec![true; cfg.insns.len()];
    if converged {
        for b in &order {
            let bi = b.0 as usize;
            let blk = &cfg.blocks[bi];
            let mut live = live_out[bi];
            for i in (blk.first..blk.first + blk.count).rev() {
                flags_live_after[i as usize] = live & LIVE_FLAGS != 0;
                let (u, k) = uk[i as usize];
                live = (live & !k) | u;
            }
        }
    }
    Liveness {
        live_in,
        live_out,
        flags_live_after,
        converged,
    }
}

// ---------------------------------------------------------------------------------------------

/// Run the analysis on `cfg` (with its [`Analysis`]).
pub fn analyze(cfg: &Cfg, an: &Analysis, config: &DataflowConfig) -> DataflowResult {
    let n = cfg.blocks.len();
    let ninsn = cfg.insns.len();
    let empty = |converged: bool, limit: Option<String>, stats: DataflowStats| DataflowResult {
        converged,
        limit,
        stats,
        insn_mem: vec![MemClass::None; ninsn],
        uses: vec![],
        use_start: vec![0; ninsn + 1],
        fields: vec![],
        stack_slots: vec![],
        globals: vec![],
        calls: vec![],
        args_read: vec![],
        args_forwarded: vec![],
        returns: ReturnSummary::default(),
        liveness: Liveness::default(),
        block_reached: vec![false; n],
    };
    let Some(entry) = cfg.block_at(cfg.entry).map(|b| b.id.0 as usize) else {
        return empty(
            false,
            Some("no entry block".into()),
            DataflowStats::default(),
        );
    };
    let succ = cfg.successors();
    let mut states: Vec<State> = vec![State::unreached(); n];
    states[entry] = State::entry();
    let mut dirty = vec![false; n];
    dirty[entry] = true;
    let mut sink = Collect {
        on: false,
        max_uses: config.max_use_records,
        insn_mem: vec![MemClass::None; ninsn],
        ..Default::default()
    };
    let mut steps = 0u64;
    let mut sweeps = 0u32;
    loop {
        sweeps += 1;
        let mut any = false;
        for b in &an.rpo {
            let bi = b.0 as usize;
            if !dirty[bi] {
                continue;
            }
            dirty[bi] = false;
            any = true;
            let blk = &cfg.blocks[bi];
            steps += u64::from(blk.count);
            if steps > config.max_steps {
                let s = DataflowStats {
                    steps,
                    sweeps,
                    ..Default::default()
                };
                return empty(
                    false,
                    Some(format!("step budget of {} exhausted", config.max_steps)),
                    s,
                );
            }
            let mut st = states[bi].clone();
            for i in blk.first..blk.first + blk.count {
                transfer(&mut st, &cfg.insns[i as usize], i, &mut sink);
            }
            for s in &succ[bi] {
                if states[s.0 as usize].merge(&st) {
                    dirty[s.0 as usize] = true;
                }
            }
        }
        if !any {
            break;
        }
    }
    // second pass: record facts over the fix-point
    let mut c = Collect {
        on: true,
        max_uses: config.max_use_records,
        insn_mem: vec![MemClass::None; ninsn],
        ..Default::default()
    };
    c.stats.steps = steps;
    c.stats.sweeps = sweeps;
    let mut reached = vec![false; n];
    for (bi, blk) in cfg.blocks.iter().enumerate() {
        if !states[bi].reached {
            continue;
        }
        reached[bi] = true;
        c.stats.reached_blocks += 1;
        let mut st = states[bi].clone();
        for i in blk.first..blk.first + blk.count {
            transfer(&mut st, &cfg.insns[i as usize], i, &mut c);
        }
    }
    while c.use_start.len() <= ninsn {
        c.use_start.push(c.uses.len() as u32);
    }
    c.stats.use_records = c.uses.len() as u32;

    let mut budget = config.max_steps.saturating_sub(steps).max(1_000_000);
    let liveness = liveness(cfg, an, &mut budget);
    let mut forwarded = Vec::new();
    if liveness.converged {
        let li = liveness.live_in[entry];
        for (i, g) in ARG_GPR.iter().enumerate() {
            if li & bit(*g) != 0 && !c.args_read.contains(&(i as u16)) {
                forwarded.push(i as u16);
            }
        }
    }
    c.args_read.sort_unstable();

    let mut fields: Vec<FieldAccess> = c
        .fields
        .iter()
        .map(|(k, n)| FieldAccess {
            argument: k.0,
            offset: k.1,
            width: k.2,
            kind: k.3,
            count: *n,
        })
        .collect();
    fields.sort_by_key(|f| (f.argument, f.offset, f.width, f.kind));
    let mut slots: Vec<StackSlotInfo> = c
        .slots
        .iter()
        .map(|(k, v)| StackSlotInfo {
            offset: k.0,
            width: k.1,
            reads: v.0,
            writes: v.1,
            address_taken: v.2,
        })
        .collect();
    slots.sort_by_key(|s| (s.offset, s.width));
    let mut globals: Vec<GlobalAccess> = c
        .globals
        .iter()
        .map(|(k, n)| GlobalAccess {
            address: k.0,
            width: k.1,
            kind: k.2,
            count: *n,
        })
        .collect();
    globals.sort_by_key(|g| (g.address, g.width, g.kind));
    c.returns.rax.sort_by_key(|v| format!("{v:?}"));

    DataflowResult {
        converged: true,
        limit: None,
        stats: c.stats,
        insn_mem: c.insn_mem,
        uses: c.uses,
        use_start: c.use_start,
        fields,
        stack_slots: slots,
        globals,
        calls: c.calls,
        args_read: c.args_read,
        args_forwarded: forwarded,
        returns: c.returns,
        liveness,
        block_reached: reached,
    }
}
