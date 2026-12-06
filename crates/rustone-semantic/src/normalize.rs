//! Conservative normalization.
//!
//! Goal: two compilations of the *same* code — different register allocation, different block
//! layout, different load address, different frame size — normalize to the same stream, while
//! anything that changes behaviour stays visible.
//!
//! ## What is normalized
//!
//! | Variation | How it disappears |
//! |---|---|
//! | register allocation | values are named by **where they are defined** (`T<n>`, numbered in canonical order), arguments by `ARG_i`; a use is named after its reaching definition(s) from the data-flow pass, not after its physical register |
//! | block layout | blocks are numbered in a canonical reverse post-order; a conditional branch is rewritten to its canonical condition (`jne X` + fall-through `Y` ≡ `je Y` + fall-through `X`), and fall-throughs are explicit `GOTO`s |
//! | load address / relocation | `rip`-relative and absolute addresses become a *class*: string (by content), imported symbol (by name), function / data / code (by first-seen ordinal) |
//! | frame set-up and tear-down | the leading `push callee-saved / mov rbp,rsp / sub rsp,N` and the trailing `add rsp,N / pop callee-saved / leave` are dropped; stack slots are numbered by first use |
//! | no-ops, padding | dropped |
//! | idioms | `xor r,r`, `sub r,r`, `mov r,0` → `ZERO` (the first two only when the flags they set are dead); `test r,r` ≡ `cmp r,0` |
//!
//! ## What is never normalized
//!
//! immediate operands (`cmp eax,20` ≠ `cmp eax,40`), field offsets (`[ARG_0+0x90]`), operand
//! widths and the identity of sub-registers (`al` ≠ `eax`), signed vs unsigned conditions, the
//! flags an operation writes, the mnemonic and operands of unmodelled instructions, memory
//! access direction, atomicity, and the dependency structure between values. Registers are *not*
//! interchangeable: two uses are named alike only when the same definition(s) reach them.
//!
//! Where the normalizer cannot decide, it keeps the difference — the cost is a missed match, not
//! a false equivalence.

use std::collections::HashMap;

use rustone_binary::Binary;
use rustone_cfg::{Analysis, BlockId, Cfg, EdgeKind, EdgeOrigin};
use rustone_disasm::{Flow, Target, decode_one};
use rustone_functions::FunctionTable;
use rustone_ir::{
    BinOp, CallTarget, Cond, Dst, FrameRole, IndirectTarget, IrInsn, Mem, Op, RegBase, RegRef, Src,
    UnOp, WideOp,
};
use serde::{Deserialize, Serialize};

use crate::dataflow::{DataflowResult, MemClass};
use crate::domain::{ENTRY_DEF, LOC_FLAGS, loc_of, mask, reg_is_arg, sign_extend};
use crate::hash::{DomainHasher, FingerprintHash, hash64};

/// What an address in the image is, as far as the resolver can tell without symbols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddrKind {
    /// A NUL-terminated printable string; the value is a hash of its content.
    String(u64),
    Function {
        thunk: bool,
    },
    /// An imported symbol (GOT slot or PLT stub); a hash of its name.
    Import(u64),
    Data {
        section: u8,
    },
    Code,
    Unknown,
}

pub trait AddressResolver {
    fn classify(&self, addr: u64) -> AddrKind;
    /// Whether an immediate operand of 64-bit width is an address of this image (non-PIE code
    /// that loads `mov edi, offset sym`).
    fn immediate_is_address(&self, _value: u64) -> bool {
        false
    }
}

/// Resolver that knows nothing: every address is `Unknown` and keeps no identity.
pub struct NullResolver;
impl AddressResolver for NullResolver {
    fn classify(&self, _: u64) -> AddrKind {
        AddrKind::Unknown
    }
}

/// Resolver backed by the binary and its function table. Classifies by structure only; no names
/// from `.symtab` are used.
pub struct BinaryResolver<'a> {
    bin: &'a Binary,
    ft: &'a FunctionTable,
    non_pie: bool,
}

impl<'a> BinaryResolver<'a> {
    pub fn new(bin: &'a Binary, ft: &'a FunctionTable) -> Self {
        // e_type == ET_EXEC (2): addresses are absolute in the code
        let non_pie = bin.bytes().get(16..18).is_some_and(|b| b == [2, 0]);
        BinaryResolver { bin, ft, non_pie }
    }

    fn stub_import(&self, addr: u64) -> Option<u64> {
        let bytes = self.bin.code_bytes(rustone_core::Va(addr), 15).ok()?;
        let mut i = decode_one(bytes, addr);
        if i.mnemonic == "endbr64" {
            let n = i.next_address();
            i = decode_one(self.bin.code_bytes(rustone_core::Va(n), 15).ok()?, n);
        }
        let Flow::Jump(Target::IndirectMemory(m)) = &i.flow else {
            return None;
        };
        let r = self.bin.reloc_at(m.rip_target?)?;
        Some(hash64("import", self.bin.dynsym_name(r.sym)?.as_bytes()))
    }
}

impl AddressResolver for BinaryResolver<'_> {
    fn classify(&self, addr: u64) -> AddrKind {
        let Some(sec) = self.bin.section_at(addr) else {
            return AddrKind::Unknown;
        };
        if self.bin.is_executable(addr) {
            if sec.name.starts_with(".plt") {
                return self
                    .stub_import(addr)
                    .map_or(AddrKind::Code, AddrKind::Import);
            }
            return match self.ft.get(addr) {
                Some(_) => AddrKind::Function {
                    thunk: self.ft.thunk(addr).is_some(),
                },
                None => AddrKind::Code,
            };
        }
        if let Some(r) = self.bin.reloc_at(addr)
            && r.sym != 0
            && let Some(n) = self.bin.dynsym_name(r.sym)
        {
            return AddrKind::Import(hash64("import", n.as_bytes()));
        }
        if (!sec.perms.write || sec.name.contains("rodata"))
            && let Ok(b) = self.bin.slice_va_clamped(rustone_core::Va(addr), 512)
            && let Some(n) = b.iter().position(|c| *c == 0)
        {
            let s = &b[..n];
            if n >= 2
                && s.iter()
                    .all(|c| (0x20..0x7f).contains(c) || matches!(c, b'\n' | b'\t' | b'\r'))
            {
                return AddrKind::String(hash64("string", s));
            }
        }
        let section = if sec.name.contains("rodata") {
            1
        } else if sec.name.contains("bss") {
            3
        } else if sec.name.starts_with(".data") || sec.name.contains("got") {
            2
        } else {
            4
        };
        AddrKind::Data { section }
    }

    fn immediate_is_address(&self, v: u64) -> bool {
        self.non_pie && v >= 0x1000 && self.bin.is_mapped(v)
    }
}

// ---------------------------------------------------------------------------------------------

/// A normalized value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NVal {
    None,
    Const(i64),
    /// Incoming System V argument (integer 0–5; floating point 6–13).
    Arg(u8),
    /// Incoming value of a register that is not an argument (numbered by first use).
    Entry(u8),
    /// The value defined by the n-th defining operation in canonical order.
    Def(u32),
    /// More than one definition reaches (hash of the sorted definition names).
    Phi(u64),
    /// More reaching definitions than the analysis keeps.
    Many,
    /// Defined by prologue/epilogue code that was removed.
    Frame,
    /// The stack pointer (its value is not part of the comparison).
    Sp,
    /// Instruction-local temporary.
    Tmp(u8),
    Block(u32),
    /// A target outside the function (tail call / call): class tag and identity.
    Ext(u64),
    /// An address class (string content, import name, ordinal).
    Addr(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NAddr {
    None,
    Reg {
        base: NVal,
        index: NVal,
        scale: u8,
        disp: i64,
        seg: u8,
    },
    /// `ARG_i + offset`
    Arg {
        argument: u16,
        offset: i64,
    },
    /// Local stack slot (numbered by first use).
    Stack(u32),
    Class(u64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum NKind {
    Load = 1,
    Store,
    Move,
    Zero,
    ZeroFlags,
    ZExt,
    SExt,
    Lea,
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
    Mul,
    Adc,
    Sbb,
    Neg,
    Not,
    Inc,
    Dec,
    Bswap,
    Cmp,
    Test,
    Cmp0,
    SetCc,
    CMov,
    Push,
    Pop,
    MulW,
    IMulW,
    DivW,
    IDivW,
    Call,
    CallInd,
    Branch,
    Goto,
    Table,
    IndJump,
    Tail,
    Ret,
    Trap,
    Open,
    Unknown,
}

/// One normalized operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NOp {
    pub kind: NKind,
    pub width: u16,
    /// Shape (width, high8) of the destination register; `0` for none.
    pub dst_shape: u16,
    pub dst: NVal,
    pub a: NVal,
    pub a_shape: u16,
    pub b: NVal,
    pub b_shape: u16,
    /// Previous value of a partially written destination, or a second flag/register input.
    pub c: NVal,
    pub addr: NAddr,
    pub cond: u8,
    /// Flags written (bitset) — part of the semantics: a later reader may depend on them.
    pub flags_w: u8,
    pub atomic: bool,
    /// Kind-specific payload (extension target width, mnemonic hash, jump-table digest…).
    pub aux: u64,
}

impl NOp {
    fn new(kind: NKind) -> NOp {
        NOp {
            kind,
            width: 0,
            dst_shape: 0,
            dst: NVal::None,
            a: NVal::None,
            a_shape: 0,
            b: NVal::None,
            b_shape: 0,
            c: NVal::None,
            addr: NAddr::None,
            cond: 0,
            flags_w: 0,
            atomic: false,
            aux: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct NBlock {
    pub ops: Vec<NOp>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NormStats {
    pub instructions: u32,
    pub frame_instructions: u32,
    pub nops: u32,
    pub emitted_ops: u32,
    pub canonical_blocks: u32,
    pub unreachable_blocks: u32,
    pub stack_slots: u32,
    pub idioms_rewritten: u32,
    pub branches_canonicalized: u32,
    pub unknown_ops: u32,
}

#[derive(Debug, Clone, Default)]
pub struct Normalized {
    /// Reachable blocks in canonical reverse post-order (entry first).
    pub blocks: Vec<NBlock>,
    /// Unreachable code (landing pads), each block normalized on its own, sorted by digest.
    pub unreachable: Vec<NBlock>,
    /// Canonical index of every CFG block (`u32::MAX` when unreachable).
    pub canon_index: Vec<u32>,
    /// CFG blocks in canonical order.
    pub order: Vec<BlockId>,
    pub stats: NormStats,
}

// ---------------------------------------------------------------------------------------------
// frame roles

/// Which instructions are stack-frame set-up or tear-down.
///
/// *Prologue*: the leading run of the entry block made of `endbr64`, `push <callee-saved>`,
/// `mov rbp, rsp` and `sub rsp, imm`. *Epilogue*: the run before a `ret` or a tail jump made of
/// `pop <callee-saved>`, `add rsp, imm`, `mov rsp, rbp` and nops. Anything else — including a
/// `push` after other code — stays in the stream.
pub fn frame_roles(cfg: &Cfg) -> Vec<FrameRole> {
    let mut roles = vec![FrameRole::None; cfg.insns.len()];
    let callee = |r: &RegRef| r.width == 64 && r.is_callee_saved() && r.base != RegBase::Gpr(4);
    if let Some(entry) = cfg.block_at(cfg.entry) {
        for i in entry.first..entry.first + entry.count {
            let ins = &cfg.insns[i as usize];
            let ok = ins.ops.iter().all(|o| match o {
                Op::Nop => true,
                Op::Push { src: Src::Reg(r) } => callee(r),
                Op::Move {
                    dst: Dst::Reg(d),
                    src: Src::Reg(s),
                    width: 64,
                } => d.base == RegBase::Gpr(5) && s.base == RegBase::Gpr(4),
                Op::Bin {
                    dst: Dst::Reg(d),
                    op: BinOp::Sub,
                    lhs: Src::Reg(l),
                    rhs: Src::Imm(_),
                    width: 64,
                } => d.base == RegBase::Gpr(4) && l.base == RegBase::Gpr(4),
                _ => false,
            }) && !ins.ops.is_empty();
            if !ok {
                break;
            }
            roles[i as usize] = FrameRole::Prologue;
        }
    }
    let leaves = |b: &rustone_cfg::Block| -> bool {
        let last = &cfg.insns[(b.first + b.count - 1) as usize];
        match last.ops.last() {
            Some(Op::Return) => true,
            Some(Op::Jump { .. }) => cfg
                .edges
                .iter()
                .any(|e| e.from == b.id && e.kind == EdgeKind::TailCall),
            _ => false,
        }
    };
    for b in cfg.blocks.iter().filter(|b| b.reachable && leaves(b)) {
        let mut i = b.first + b.count - 1; // the terminator
        while i > b.first {
            i -= 1;
            let ins = &cfg.insns[i as usize];
            let ok = !ins.ops.is_empty()
                && ins.ops.iter().all(|o| match o {
                    Op::Nop => true,
                    Op::Pop { dst: Dst::Reg(r) } => callee(r),
                    Op::Bin {
                        dst: Dst::Reg(d),
                        op: BinOp::Add,
                        lhs: Src::Reg(l),
                        rhs: Src::Imm(_),
                        width: 64,
                    } => d.base == RegBase::Gpr(4) && l.base == RegBase::Gpr(4),
                    Op::Move {
                        dst: Dst::Reg(d),
                        src: Src::Reg(s),
                        width: 64,
                    } => d.base == RegBase::Gpr(4) && s.base == RegBase::Gpr(5),
                    _ => false,
                });
            if !ok || roles[i as usize] == FrameRole::Prologue {
                break;
            }
            roles[i as usize] = FrameRole::Epilogue;
        }
    }
    roles
}

// ---------------------------------------------------------------------------------------------
// terminators and canonical order

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tgt {
    Block(BlockId),
    External(u64),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Term {
    Ret,
    Trap,
    Open,
    Goto(Tgt),
    Cond { cond: Cond, t: Tgt, f: Tgt },
    Table(Vec<Tgt>),
    IndirectUnresolved,
    Tail(u64),
}

fn edge_tgt(e: &rustone_cfg::Edge) -> Tgt {
    match (e.to, e.target) {
        (Some(b), _) => Tgt::Block(b),
        (None, Some(a)) if e.kind != EdgeKind::Unresolved => Tgt::External(a),
        _ => Tgt::Unknown,
    }
}

fn terminator(cfg: &Cfg, edges: &[Vec<usize>], b: &rustone_cfg::Block) -> (Term, bool) {
    let last = &cfg.insns[(b.first + b.count - 1) as usize];
    let es: Vec<&rustone_cfg::Edge> = edges[b.id.0 as usize]
        .iter()
        .map(|i| &cfg.edges[*i])
        .collect();
    match last.ops.last() {
        Some(Op::Return) => (Term::Ret, false),
        Some(Op::Trap) => (Term::Trap, false),
        Some(Op::Branch { cond, .. }) => {
            let t = es
                .iter()
                .find(|e| matches!(e.kind, EdgeKind::ConditionalTrue | EdgeKind::TailCall))
                .map_or(Tgt::Unknown, |e| edge_tgt(e));
            let f = es
                .iter()
                .find(|e| e.kind == EdgeKind::ConditionalFalse)
                .map_or(Tgt::Unknown, |e| edge_tgt(e));
            let neg = cond.negate();
            if neg < *cond {
                (
                    Term::Cond {
                        cond: neg,
                        t: f,
                        f: t,
                    },
                    true,
                )
            } else {
                (Term::Cond { cond: *cond, t, f }, false)
            }
        }
        Some(Op::Jump { .. }) => match es.first() {
            Some(e) if e.kind == EdgeKind::TailCall => (Term::Tail(e.target.unwrap_or(0)), false),
            Some(e) => (Term::Goto(edge_tgt(e)), false),
            None => (Term::Open, false),
        },
        Some(Op::JumpIndirect { .. }) => {
            let mut t: Vec<(u32, Tgt)> = es
                .iter()
                .filter_map(|e| match e.origin {
                    EdgeOrigin::JumpTable { index, .. } => Some((index, edge_tgt(e))),
                    _ => None,
                })
                .collect();
            if t.is_empty() {
                (Term::IndirectUnresolved, false)
            } else {
                t.sort_by_key(|x| x.0);
                (Term::Table(t.into_iter().map(|x| x.1).collect()), false)
            }
        }
        _ => match es.first() {
            Some(e) => (Term::Goto(edge_tgt(e)), false),
            None => (Term::Open, false),
        },
    }
}

fn succ_order(t: &Term) -> Vec<BlockId> {
    let one = |x: &Tgt| match x {
        Tgt::Block(b) => Some(*b),
        _ => None,
    };
    match t {
        Term::Goto(a) => one(a).into_iter().collect(),
        Term::Cond { t, f, .. } => one(t).into_iter().chain(one(f)).collect(),
        Term::Table(v) => v.iter().filter_map(one).collect(),
        _ => vec![],
    }
}

// ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct Scope {
    ords: HashMap<(u8, u64), u32>,
    slots: HashMap<i64, u32>,
    entry: HashMap<u8, u8>,
    /// Unreachable code only: what each location currently holds.
    local: HashMap<u8, NVal>,
    next_local: u32,
}

struct Norm<'a> {
    cfg: &'a Cfg,
    df: &'a DataflowResult,
    res: &'a dyn AddressResolver,
    roles: Vec<FrameRole>,
    edges: Vec<Vec<usize>>,
    canon: Vec<u32>,
    def_names: HashMap<(u32, u8), u32>,
    stats: NormStats,
}

fn shape(r: &RegRef) -> u16 {
    r.width | if r.high8 { 1 << 12 } else { 0 }
}

fn nval_key(v: &NVal) -> (u8, u64) {
    match v {
        NVal::None => (0, 0),
        NVal::Const(c) => (1, *c as u64),
        NVal::Arg(a) => (2, u64::from(*a)),
        NVal::Entry(a) => (3, u64::from(*a)),
        NVal::Def(d) => (4, u64::from(*d)),
        NVal::Phi(p) => (5, *p),
        NVal::Many => (6, 0),
        NVal::Frame => (7, 0),
        NVal::Sp => (8, 0),
        NVal::Tmp(t) => (9, u64::from(*t)),
        NVal::Block(b) => (10, u64::from(*b)),
        NVal::Ext(e) => (11, *e),
        NVal::Addr(a) => (12, *a),
    }
}

impl Norm<'_> {
    fn entry_name(&self, loc: usize, sc: &mut Scope) -> NVal {
        if loc < 16 {
            if let Some(a) = reg_is_arg(RegBase::Gpr(loc as u8)) {
                return NVal::Arg(a as u8);
            }
        } else if loc < 24 {
            return NVal::Arg(6 + (loc - 16) as u8);
        }
        let n = sc.entry.len() as u8;
        NVal::Entry(*sc.entry.entry(loc as u8).or_insert(n))
    }

    fn def_name(&self, insn: u32, loc: usize, reached: bool, sc: &mut Scope) -> NVal {
        if loc == 4 {
            return NVal::Sp;
        }
        if reached {
            return match self
                .def_names
                .get(&(insn, loc as u8))
                .or_else(|| self.def_names.get(&(insn, 255)))
            {
                Some(n) => NVal::Def(*n),
                None => NVal::Frame,
            };
        }
        let v = NVal::Def(1 << 30 | sc.next_local);
        sc.next_local += 1;
        sc.local.insert(loc as u8, v);
        v
    }

    fn use_name(&self, insn: u32, loc: usize, reached: bool, sc: &mut Scope) -> NVal {
        if loc == 4 {
            return NVal::Sp;
        }
        if !reached {
            return match sc.local.get(&(loc as u8)) {
                Some(v) => *v,
                None => {
                    let v = self.entry_name(loc, sc);
                    // a register nobody has written in this fragment: first-read ordinal
                    let v = if matches!(v, NVal::Arg(_)) {
                        let n = sc.entry.len() as u8;
                        NVal::Entry(*sc.entry.entry(loc as u8).or_insert(n))
                    } else {
                        v
                    };
                    sc.local.insert(loc as u8, v);
                    v
                }
            };
        }
        let Some(rec) = self
            .df
            .uses_of(insn as usize)
            .iter()
            .find(|u| u.loc as usize == loc)
        else {
            return NVal::Many;
        };
        let Some(ids) = rec.defs.ids() else {
            return NVal::Many;
        };
        let mut names: Vec<NVal> = ids
            .iter()
            .map(|id| {
                if *id == ENTRY_DEF {
                    self.entry_name(loc, sc)
                } else {
                    match self
                        .def_names
                        .get(&(*id, loc as u8))
                        .or_else(|| self.def_names.get(&(*id, 255)))
                    {
                        Some(n) => NVal::Def(*n),
                        None => NVal::Frame,
                    }
                }
            })
            .collect();
        names.sort_by_key(nval_key);
        names.dedup();
        match names.as_slice() {
            [] => NVal::Many,
            [one] => *one,
            many => {
                let mut h = DomainHasher::new("phi", 1);
                for n in many {
                    let k = nval_key(n);
                    h.u8(k.0).u64(k.1);
                }
                let d = h.finish();
                NVal::Phi(u64::from_le_bytes(d.0[..8].try_into().unwrap_or([0; 8])))
            }
        }
    }

    fn reg_use(&self, insn: u32, r: &RegRef, reached: bool, sc: &mut Scope) -> (NVal, u16) {
        match loc_of(r.base) {
            Some(l) => (self.use_name(insn, l, reached, sc), shape(r)),
            None => (NVal::None, 0),
        }
    }

    fn src(&self, insn: u32, s: &Src, width: u16, reached: bool, sc: &mut Scope) -> (NVal, u16) {
        match s {
            Src::Reg(r) => self.reg_use(insn, r, reached, sc),
            Src::Imm(i) => {
                if width == 64 && self.res.immediate_is_address(*i as u64) {
                    let c = self.class_val(*i as u64, sc);
                    return (c, 0);
                }
                let v = if width < 64 && width > 0 {
                    sign_extend(*i as u64 & mask(width), width)
                } else {
                    *i
                };
                (NVal::Const(v), 0)
            }
            Src::Tmp(t) => (NVal::Tmp(*t), 0),
        }
    }

    /// Ordinal-based identity of an address class, assigned in canonical order.
    fn class_val(&self, addr: u64, sc: &mut Scope) -> NVal {
        let (tag, payload): (u8, u64) = match self.res.classify(addr) {
            AddrKind::String(h) => (1, h),
            AddrKind::Import(h) => (2, h),
            AddrKind::Function { thunk } => {
                let n = sc.ords.len() as u32;
                let o = *sc.ords.entry((3, addr)).or_insert(n);
                (if thunk { 4 } else { 3 }, u64::from(o))
            }
            AddrKind::Data { section } => {
                let n = sc.ords.len() as u32;
                let o = *sc.ords.entry((5 + section, addr)).or_insert(n);
                (5 + section, u64::from(o))
            }
            AddrKind::Code => {
                let n = sc.ords.len() as u32;
                let o = *sc.ords.entry((20, addr)).or_insert(n);
                (20, u64::from(o))
            }
            AddrKind::Unknown => {
                let n = sc.ords.len() as u32;
                let o = *sc.ords.entry((21, addr)).or_insert(n);
                (21, u64::from(o))
            }
        };
        NVal::Addr(u64::from(tag) << 56 | (payload & 0x00ff_ffff_ffff_ffff))
    }

    fn naddr(&self, insn: u32, m: &Mem, reached: bool, sc: &mut Scope) -> NAddr {
        let class = if reached {
            self.df.insn_mem[insn as usize]
        } else {
            MemClass::Other
        };
        match class {
            MemClass::Arg { argument, offset } => NAddr::Arg { argument, offset },
            MemClass::Stack(o) => {
                let n = sc.slots.len() as u32;
                NAddr::Stack(*sc.slots.entry(o).or_insert(n))
            }
            MemClass::Global(a) | MemClass::Absolute(a) => match self.class_val(a, sc) {
                NVal::Addr(v) => NAddr::Class(v),
                _ => NAddr::None,
            },
            MemClass::None | MemClass::Other => {
                if let Some(t) = m.rip_target
                    && let NVal::Addr(v) = self.class_val(t, sc)
                {
                    return NAddr::Class(v);
                }
                let base = m
                    .base
                    .map_or(NVal::None, |b| self.reg_use(insn, &b, reached, sc).0);
                let index = m
                    .index
                    .map_or(NVal::None, |b| self.reg_use(insn, &b, reached, sc).0);
                NAddr::Reg {
                    base,
                    index,
                    scale: m.scale,
                    disp: m.disp,
                    seg: match m.seg {
                        None => 0,
                        Some(rustone_ir::Seg::Fs) => 1,
                        Some(rustone_ir::Seg::Gs) => 2,
                        Some(rustone_ir::Seg::Other) => 3,
                    },
                }
            }
        }
    }

    fn dst(&self, insn: u32, d: &Dst, reached: bool, sc: &mut Scope) -> (NVal, u16, NVal) {
        match d {
            Dst::Tmp(t) => (NVal::Tmp(*t), 0, NVal::None),
            Dst::Reg(r) => {
                let Some(loc) = loc_of(r.base) else {
                    return (NVal::None, 0, NVal::None);
                };
                // a write that keeps part of the old value depends on it
                let partial = matches!(r.base, RegBase::Gpr(_)) && !r.write_is_full();
                let old = if partial {
                    self.use_name(insn, loc, reached, sc)
                } else {
                    NVal::None
                };
                (self.def_name(insn, loc, reached, sc), shape(r), old)
            }
        }
    }

    fn flags_use(&self, insn: u32, reached: bool, sc: &mut Scope) -> NVal {
        self.use_name(insn, LOC_FLAGS, reached, sc)
    }

    fn lower_op(
        &mut self,
        idx: u32,
        insn: &IrInsn,
        op: &Op,
        reached: bool,
        sc: &mut Scope,
    ) -> Option<NOp> {
        let flags_w = insn.flags_written.0;
        let flags_dead = reached && !self.df.liveness.flags_live_after[idx as usize];
        let mut n;
        match op {
            Op::Nop => {
                self.stats.nops += 1;
                return None;
            }
            Op::Load { dst, addr, width } => {
                n = NOp::new(NKind::Load);
                n.width = *width;
                (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
                n.addr = self.naddr(idx, addr, reached, sc);
            }
            Op::Store { addr, src, width } => {
                n = NOp::new(NKind::Store);
                n.width = *width;
                (n.a, n.a_shape) = self.src(idx, src, *width, reached, sc);
                n.addr = self.naddr(idx, addr, reached, sc);
            }
            Op::Move { dst, src, width } => {
                if matches!(src, Src::Imm(0)) {
                    n = NOp::new(NKind::Zero);
                    self.stats.idioms_rewritten += u32::from(*width == 0);
                } else {
                    n = NOp::new(NKind::Move);
                    (n.a, n.a_shape) = self.src(idx, src, *width, reached, sc);
                }
                n.width = *width;
                (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
            }
            Op::Extend {
                dst,
                src,
                from,
                to,
                signed,
            } => {
                n = NOp::new(if *signed { NKind::SExt } else { NKind::ZExt });
                n.width = *from;
                n.aux = u64::from(*to);
                (n.a, n.a_shape) = self.src(idx, src, *from, reached, sc);
                (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
            }
            Op::Lea { dst, addr } => {
                n = NOp::new(NKind::Lea);
                n.addr = self.naddr(idx, addr, reached, sc);
                (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
            }
            Op::Bin {
                dst,
                op,
                lhs,
                rhs,
                width,
            } => {
                let same = matches!((lhs, rhs), (Src::Reg(a), Src::Reg(b)) if a == b);
                if same && matches!(op, BinOp::Xor | BinOp::Sub) {
                    if flags_dead {
                        n = NOp::new(NKind::Zero);
                        self.stats.idioms_rewritten += 1;
                    } else {
                        n = NOp::new(NKind::ZeroFlags);
                        n.flags_w = flags_w;
                    }
                    n.width = *width;
                    (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
                } else {
                    n = NOp::new(match op {
                        BinOp::Add => NKind::Add,
                        BinOp::Sub => NKind::Sub,
                        BinOp::And => NKind::And,
                        BinOp::Or => NKind::Or,
                        BinOp::Xor => NKind::Xor,
                        BinOp::Shl => NKind::Shl,
                        BinOp::Shr => NKind::Shr,
                        BinOp::Sar => NKind::Sar,
                        BinOp::Rol => NKind::Rol,
                        BinOp::Ror => NKind::Ror,
                        BinOp::Mul => NKind::Mul,
                        BinOp::Adc => NKind::Adc,
                        BinOp::Sbb => NKind::Sbb,
                    });
                    n.width = *width;
                    n.flags_w = flags_w;
                    (n.a, n.a_shape) = self.src(idx, lhs, *width, reached, sc);
                    (n.b, n.b_shape) = self.src(idx, rhs, *width, reached, sc);
                    if matches!(op, BinOp::Adc | BinOp::Sbb) {
                        n.c = self.flags_use(idx, reached, sc);
                    }
                    let (d, ds, old) = self.dst(idx, dst, reached, sc);
                    (n.dst, n.dst_shape) = (d, ds);
                    if n.c == NVal::None {
                        n.c = old;
                    }
                }
            }
            Op::Un {
                dst,
                op,
                src,
                width,
            } => {
                n = NOp::new(match op {
                    UnOp::Neg => NKind::Neg,
                    UnOp::Not => NKind::Not,
                    UnOp::Inc => NKind::Inc,
                    UnOp::Dec => NKind::Dec,
                    UnOp::Bswap => NKind::Bswap,
                });
                n.width = *width;
                n.flags_w = flags_w;
                (n.a, n.a_shape) = self.src(idx, src, *width, reached, sc);
                (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
            }
            Op::Compare {
                lhs,
                rhs,
                width,
                test,
            } => {
                let same = matches!((lhs, rhs), (Src::Reg(a), Src::Reg(b)) if a == b);
                if (*test && same) || (!*test && matches!(rhs, Src::Imm(0))) {
                    n = NOp::new(NKind::Cmp0);
                    self.stats.idioms_rewritten += u32::from(*test);
                    (n.a, n.a_shape) = self.src(idx, lhs, *width, reached, sc);
                } else {
                    n = NOp::new(if *test { NKind::Test } else { NKind::Cmp });
                    (n.a, n.a_shape) = self.src(idx, lhs, *width, reached, sc);
                    (n.b, n.b_shape) = self.src(idx, rhs, *width, reached, sc);
                }
                n.width = *width;
                n.flags_w = flags_w;
                // the flag definition this compare creates
                n.dst = self.def_name(idx, LOC_FLAGS, reached, sc);
            }
            Op::SetCc { dst, cond } => {
                n = NOp::new(NKind::SetCc);
                n.cond = *cond as u8;
                n.a = self.flags_use(idx, reached, sc);
                (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
            }
            Op::CMov {
                dst,
                src,
                cond,
                width,
            } => {
                n = NOp::new(NKind::CMov);
                n.width = *width;
                n.cond = *cond as u8;
                (n.a, n.a_shape) = self.src(idx, src, *width, reached, sc);
                n.b = self.flags_use(idx, reached, sc);
                let (d, ds, _) = self.dst(idx, dst, reached, sc);
                (n.dst, n.dst_shape) = (d, ds);
                if let Dst::Reg(r) = dst {
                    n.c = self.reg_use(idx, r, reached, sc).0;
                }
            }
            Op::Push { src } => {
                n = NOp::new(NKind::Push);
                (n.a, n.a_shape) = self.src(idx, src, 64, reached, sc);
                n.addr = match self.df.insn_mem[idx as usize] {
                    MemClass::Stack(o) if reached => {
                        let k = sc.slots.len() as u32;
                        NAddr::Stack(*sc.slots.entry(o).or_insert(k))
                    }
                    _ => NAddr::None,
                };
            }
            Op::Pop { dst } => {
                n = NOp::new(NKind::Pop);
                (n.dst, n.dst_shape, n.c) = self.dst(idx, dst, reached, sc);
                n.addr = match self.df.insn_mem[idx as usize] {
                    MemClass::Stack(o) if reached => {
                        let k = sc.slots.len() as u32;
                        NAddr::Stack(*sc.slots.entry(o).or_insert(k))
                    }
                    _ => NAddr::None,
                };
            }
            Op::Wide { op, src, width } => {
                n = NOp::new(match op {
                    WideOp::Mul => NKind::MulW,
                    WideOp::IMul => NKind::IMulW,
                    WideOp::Div => NKind::DivW,
                    WideOp::IDiv => NKind::IDivW,
                });
                n.width = *width;
                n.flags_w = flags_w;
                (n.a, n.a_shape) = self.src(idx, src, *width, reached, sc);
                n.b = self.use_name(idx, 0, reached, sc);
                if matches!(op, WideOp::Div | WideOp::IDiv) {
                    n.c = self.use_name(idx, 2, reached, sc);
                }
                n.dst = self.def_name(idx, 0, reached, sc);
            }
            Op::Call { target } => match target {
                CallTarget::Direct(t) => {
                    n = NOp::new(NKind::Call);
                    n.a = match self.class_val(*t, sc) {
                        NVal::Addr(v) => NVal::Ext(v),
                        o => o,
                    };
                    n.dst = self.def_name(idx, 0, reached, sc);
                }
                CallTarget::Register(r) => {
                    n = NOp::new(NKind::CallInd);
                    (n.a, n.a_shape) = self.reg_use(idx, r, reached, sc);
                    n.dst = self.def_name(idx, 0, reached, sc);
                }
                CallTarget::Memory(m) => {
                    n = NOp::new(NKind::CallInd);
                    n.addr = self.naddr(idx, m, reached, sc);
                    n.dst = self.def_name(idx, 0, reached, sc);
                }
            },
            Op::Unknown {
                mnemonic,
                reads,
                writes,
                memory,
                exact,
                imms,
                mem,
            } => {
                self.stats.unknown_ops += 1;
                n = NOp::new(NKind::Unknown);
                let mut h = DomainHasher::new("unknown-op", 1);
                h.bytes(mnemonic.as_bytes())
                    .u8(u8::from(*memory))
                    .u8(u8::from(*exact));
                for r in reads {
                    let (v, s) = self.reg_use(idx, r, reached, sc);
                    let k = nval_key(&v);
                    h.u8(1).u8(k.0).u64(k.1).u16(s);
                }
                for w in writes {
                    h.u8(2).u16(shape(w));
                    if let Some(l) = loc_of(w.base) {
                        let d = self.def_name(idx, l, reached, sc);
                        let k = nval_key(&d);
                        h.u8(k.0).u64(k.1);
                    }
                }
                for i in imms {
                    h.u8(3).i64(*i);
                }
                if let Some((m, w)) = mem {
                    n.addr = self.naddr(idx, m, reached, sc);
                    n.width = *w;
                }
                let d = h.finish();
                n.aux = u64::from_le_bytes(d.0[..8].try_into().unwrap_or([0; 8]));
                n.flags_w = flags_w | insn.flags_undefined.0;
            }
            // terminators come from the CFG edges
            Op::Branch { .. }
            | Op::Jump { .. }
            | Op::JumpIndirect { .. }
            | Op::Return
            | Op::Trap => return None,
        }
        n.atomic = insn.atomic;
        // flags the instruction leaves undefined are not part of the comparison
        Some(n)
    }

    fn lower_term(&mut self, b: &rustone_cfg::Block, reached: bool, sc: &mut Scope) -> NOp {
        let (term, swapped) = terminator(self.cfg, &self.edges, b);
        if swapped {
            self.stats.branches_canonicalized += 1;
        }
        let last_idx = b.first + b.count - 1;
        let last = &self.cfg.insns[last_idx as usize];
        let blk = |t: &Tgt, this: &Norm, sc: &mut Scope| -> NVal {
            match t {
                Tgt::Block(x) => NVal::Block(this.canon[x.0 as usize]),
                Tgt::External(a) => match this.class_val(*a, sc) {
                    NVal::Addr(v) => NVal::Ext(v),
                    o => o,
                },
                Tgt::Unknown => NVal::Many,
            }
        };
        match term {
            Term::Ret => {
                let mut n = NOp::new(NKind::Ret);
                n.a = self.use_name(last_idx, 0, reached, sc);
                n
            }
            Term::Trap => NOp::new(NKind::Trap),
            Term::Open => NOp::new(NKind::Open),
            Term::Goto(t) => {
                let mut n = NOp::new(NKind::Goto);
                n.a = blk(&t, self, sc);
                n
            }
            Term::Cond { cond, t, f } => {
                let mut n = NOp::new(NKind::Branch);
                n.cond = cond as u8;
                n.a = blk(&t, self, sc);
                n.b = blk(&f, self, sc);
                n.c = self.flags_use(last_idx, reached, sc);
                n
            }
            Term::Table(ts) => {
                let mut n = NOp::new(NKind::Table);
                let mut h = DomainHasher::new("jump-table", 1);
                for t in &ts {
                    let v = blk(t, self, sc);
                    let k = nval_key(&v);
                    h.u8(k.0).u64(k.1);
                }
                n.aux = u64::from_le_bytes(h.finish().0[..8].try_into().unwrap_or([0; 8]));
                n.width = ts.len().min(u16::MAX as usize) as u16;
                if let Some(Op::JumpIndirect { via }) = last.ops.last() {
                    n.a = match via {
                        IndirectTarget::Register(r) => self.reg_use(last_idx, r, reached, sc).0,
                        IndirectTarget::Memory(_) => NVal::None,
                    };
                }
                n
            }
            Term::IndirectUnresolved => {
                let mut n = NOp::new(NKind::IndJump);
                if let Some(Op::JumpIndirect { via }) = last.ops.last() {
                    match via {
                        IndirectTarget::Register(r) => {
                            (n.a, n.a_shape) = self.reg_use(last_idx, r, reached, sc);
                        }
                        IndirectTarget::Memory(m) => n.addr = self.naddr(last_idx, m, reached, sc),
                    }
                }
                n
            }
            Term::Tail(a) => {
                let mut n = NOp::new(NKind::Tail);
                n.a = match self.class_val(a, sc) {
                    NVal::Addr(v) => NVal::Ext(v),
                    o => o,
                };
                n
            }
        }
    }

    fn emit_block(&mut self, b: &rustone_cfg::Block, reached: bool, sc: &mut Scope) -> NBlock {
        let mut out = NBlock::default();
        for i in b.first..b.first + b.count {
            let insn = &self.cfg.insns[i as usize];
            self.stats.instructions += 1;
            if self.roles[i as usize] != FrameRole::None {
                self.stats.frame_instructions += 1;
                continue;
            }
            for op in &insn.ops {
                if let Some(n) = self.lower_op(i, insn, op, reached, sc) {
                    out.ops.push(n);
                }
            }
        }
        let t = self.lower_term(b, reached, sc);
        out.ops.push(t);
        self.stats.emitted_ops += out.ops.len() as u32;
        out
    }
}

/// Normalize `cfg`, using the data-flow facts in `df`.
///
/// `df` must be converged: with an unconverged result the reaching-definition names would be
/// missing, so the function returns `None`.
pub fn normalize(
    cfg: &Cfg,
    _an: &Analysis,
    df: &DataflowResult,
    res: &dyn AddressResolver,
) -> Option<Normalized> {
    if !df.converged || cfg.blocks.is_empty() {
        return None;
    }
    let n = cfg.blocks.len();
    let mut edges: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, e) in cfg.edges.iter().enumerate() {
        edges[e.from.0 as usize].push(i);
    }
    // canonical reverse post-order
    let entry = cfg.block_at(cfg.entry)?.id;
    let terms: Vec<Term> = cfg
        .blocks
        .iter()
        .map(|b| terminator(cfg, &edges, b).0)
        .collect();
    let mut seen = vec![false; n];
    let mut post: Vec<BlockId> = Vec::new();
    let mut stack: Vec<(BlockId, Vec<BlockId>, usize)> =
        vec![(entry, succ_order(&terms[entry.0 as usize]), 0)];
    seen[entry.0 as usize] = true;
    while let Some((v, succ, i)) = stack.last_mut() {
        if *i < succ.len() {
            let w = succ[*i];
            *i += 1;
            if !seen[w.0 as usize] {
                seen[w.0 as usize] = true;
                let so = succ_order(&terms[w.0 as usize]);
                stack.push((w, so, 0));
            }
        } else {
            post.push(*v);
            stack.pop();
        }
    }
    let order: Vec<BlockId> = post.into_iter().rev().collect();
    let mut canon = vec![u32::MAX; n];
    for (i, b) in order.iter().enumerate() {
        canon[b.0 as usize] = i as u32;
    }
    let roles = frame_roles(cfg);

    // number definitions in canonical order
    let mut def_names: HashMap<(u32, u8), u32> = HashMap::new();
    let mut counter = 0u32;
    for b in &order {
        let blk = &cfg.blocks[b.0 as usize];
        for i in blk.first..blk.first + blk.count {
            if roles[i as usize] != FrameRole::None {
                continue;
            }
            let ins = &cfg.insns[i as usize];
            if ins.ops.iter().any(|o| matches!(o, Op::Call { .. })) {
                def_names.insert((i, 255), counter);
                counter += 1;
            }
            for r in ins.regs_written() {
                if let Some(l) = loc_of(r.base)
                    && l != 4
                    && !def_names.contains_key(&(i, l as u8))
                {
                    def_names.insert((i, l as u8), counter);
                    counter += 1;
                }
            }
            if !(ins.flags_written.union(ins.flags_undefined)).is_empty() {
                def_names.insert((i, LOC_FLAGS as u8), counter);
                counter += 1;
            }
        }
    }

    let mut nm = Norm {
        cfg,
        df,
        res,
        roles,
        edges,
        canon,
        def_names,
        stats: NormStats::default(),
    };
    let mut out = Normalized::default();
    let mut sc = Scope::default();
    for b in &order {
        let blk = cfg.blocks[b.0 as usize].clone();
        let nb = nm.emit_block(&blk, true, &mut sc);
        out.blocks.push(nb);
    }
    nm.stats.stack_slots = sc.slots.len() as u32;
    nm.stats.canonical_blocks = order.len() as u32;
    // unreachable code: each block on its own, in a layout-independent order
    let mut un: Vec<(FingerprintHash, NBlock)> = Vec::new();
    let unreached: Vec<&rustone_cfg::Block> = cfg
        .blocks
        .iter()
        .filter(|b| nm.canon[b.id.0 as usize] == u32::MAX)
        .collect();
    for blk in unreached {
        let mut local = Scope::default();
        let nb = nm.emit_block(blk, false, &mut local);
        un.push((hash_blocks(std::slice::from_ref(&nb)), nb));
    }
    un.sort_by_key(|x| x.0);
    nm.stats.unreachable_blocks = un.len() as u32;
    out.unreachable = un.into_iter().map(|x| x.1).collect();
    out.canon_index = nm.canon;
    out.order = order;
    out.stats = nm.stats;
    Some(out)
}

fn put_val(h: &mut DomainHasher, v: &NVal) {
    let k = nval_key(v);
    h.u8(k.0).u64(k.1);
}

pub(crate) fn put_addr(h: &mut DomainHasher, a: &NAddr) {
    match a {
        NAddr::None => {
            h.u8(0);
        }
        NAddr::Reg {
            base,
            index,
            scale,
            disp,
            seg,
        } => {
            h.u8(1);
            put_val(h, base);
            put_val(h, index);
            h.u8(*scale).i64(*disp).u8(*seg);
        }
        NAddr::Arg { argument, offset } => {
            h.u8(2).u16(*argument).i64(*offset);
        }
        NAddr::Stack(s) => {
            h.u8(3).u32(*s);
        }
        NAddr::Class(c) => {
            h.u8(4).u64(*c);
        }
    }
}

pub(crate) fn put_op(h: &mut DomainHasher, o: &NOp) {
    h.u8(o.kind as u8).u16(o.width).u16(o.dst_shape);
    put_val(h, &o.a);
    h.u16(o.a_shape);
    put_val(h, &o.b);
    h.u16(o.b_shape);
    put_val(h, &o.c);
    put_addr(h, &o.addr);
    h.u8(o.cond).u8(o.flags_w).u8(u8::from(o.atomic)).u64(o.aux);
}

fn hash_blocks(bs: &[NBlock]) -> FingerprintHash {
    let mut h = DomainHasher::new("normalized-blocks", 1);
    for b in bs {
        h.u32(b.ops.len() as u32);
        for o in &b.ops {
            put_op(&mut h, o);
        }
    }
    h.finish()
}

impl Normalized {
    /// Digest of the normalized instruction stream (reachable blocks in canonical order, then the
    /// unreachable ones sorted by digest).
    pub fn digest(&self, schema: u32) -> FingerprintHash {
        let mut h = DomainHasher::new("rustone.fp.instructions", schema);
        h.u32(self.blocks.len() as u32);
        for b in &self.blocks {
            h.u32(b.ops.len() as u32);
            for o in &b.ops {
                put_op(&mut h, o);
            }
        }
        h.u32(self.unreachable.len() as u32);
        for b in &self.unreachable {
            h.u32(b.ops.len() as u32);
            for o in &b.ops {
                put_op(&mut h, o);
            }
        }
        h.finish()
    }

    /// Opcode histogram of the normalized stream (feature for similarity, not identity).
    pub fn kind_histogram(&self) -> std::collections::BTreeMap<u8, u32> {
        let mut m = std::collections::BTreeMap::new();
        for b in self.blocks.iter().chain(&self.unreachable) {
            for o in &b.ops {
                *m.entry(o.kind as u8).or_insert(0) += 1;
            }
        }
        m
    }

    /// Human-readable form, for diagnostics and documentation.
    pub fn render(&self) -> String {
        use std::fmt::Write;
        let mut s = String::new();
        for (i, b) in self.blocks.iter().enumerate() {
            let _ = writeln!(s, "B{i}:");
            for o in &b.ops {
                let _ = writeln!(s, "  {}", render_op(o));
            }
        }
        for (i, b) in self.unreachable.iter().enumerate() {
            let _ = writeln!(s, "U{i}:");
            for o in &b.ops {
                let _ = writeln!(s, "  {}", render_op(o));
            }
        }
        s
    }
}

fn rv(v: &NVal) -> String {
    match v {
        NVal::None => "_".into(),
        NVal::Const(c) if (-9..=9).contains(c) => format!("{c}"),
        NVal::Const(c) if *c < 0 => format!("-{:#x}", c.unsigned_abs()),
        NVal::Const(c) => format!("{c:#x}"),
        NVal::Arg(a) if *a < 6 => format!("ARG_{a}"),
        NVal::Arg(a) => format!("FARG_{}", a - 6),
        NVal::Entry(e) => format!("ENTRY_{e}"),
        NVal::Def(d) if *d >= 1 << 30 => format!("L{}", d & 0x3fff_ffff),
        NVal::Def(d) => format!("TEMP_{d}"),
        NVal::Phi(p) => format!("PHI_{:04x}", p & 0xffff),
        NVal::Many => "MANY".into(),
        NVal::Frame => "FRAME".into(),
        NVal::Sp => "SP".into(),
        NVal::Tmp(t) => format!("t{t}"),
        NVal::Block(b) if *b == u32::MAX => "B?".into(),
        NVal::Block(b) => format!("B{b}"),
        NVal::Ext(e) => format!("EXT_{:x}", e & 0xffff_ffff),
        NVal::Addr(a) => format!("ADDR_{:x}", a & 0xffff_ffff),
    }
}

fn ra(a: &NAddr) -> String {
    match a {
        NAddr::None => "".into(),
        NAddr::Arg { argument, offset } => format!("[ARG_{argument}{}]", off(*offset)),
        NAddr::Stack(s) => format!("[SLOT_{s}]"),
        NAddr::Class(c) => format!("[ADDR_{:x}]", c & 0xffff_ffff),
        NAddr::Reg {
            base,
            index,
            scale,
            disp,
            ..
        } => {
            let mut s = format!("[{}", rv(base));
            if *index != NVal::None {
                s += &format!("+{}*{scale}", rv(index));
            }
            s += &off(*disp);
            s + "]"
        }
    }
}

fn off(o: i64) -> String {
    match o {
        0 => String::new(),
        o if o < 0 => format!("-{:#x}", o.unsigned_abs()),
        o => format!("+{o:#x}"),
    }
}

fn render_op(o: &NOp) -> String {
    let w = if o.width > 0 {
        format!(".{}", o.width)
    } else {
        String::new()
    };
    let cond = || Cond::from_suffix_idx(o.cond);
    let k = format!("{:?}", o.kind).to_uppercase();
    match o.kind {
        NKind::Load => format!("{} = LOAD{w} {}", rv(&o.dst), ra(&o.addr)),
        NKind::Store => format!("STORE{w} {}, {}", ra(&o.addr), rv(&o.a)),
        NKind::Branch => format!("BRANCH IF_{} {}, {}", cond(), rv(&o.a), rv(&o.b)),
        NKind::Goto => format!("GOTO {}", rv(&o.a)),
        NKind::Cmp0 => format!("CMP0{w} {}", rv(&o.a)),
        NKind::Ret => "RET".into(),
        _ => {
            let mut s = format!("{} = {k}{w}", rv(&o.dst));
            for v in [&o.a, &o.b] {
                if *v != NVal::None {
                    s += &format!(" {}", rv(v));
                }
            }
            if o.addr != NAddr::None {
                s += &format!(" {}", ra(&o.addr));
            }
            s
        }
    }
}

trait CondIdx {
    fn from_suffix_idx(i: u8) -> String;
}
impl CondIdx for Cond {
    fn from_suffix_idx(i: u8) -> String {
        const ALL: [Cond; 16] = [
            Cond::O,
            Cond::No,
            Cond::B,
            Cond::Ae,
            Cond::E,
            Cond::Ne,
            Cond::Be,
            Cond::A,
            Cond::S,
            Cond::Ns,
            Cond::P,
            Cond::Np,
            Cond::L,
            Cond::Ge,
            Cond::Le,
            Cond::G,
        ];
        ALL.iter()
            .find(|c| **c as u8 == i)
            .map_or_else(|| format!("COND{i}"), |c| c.name().to_uppercase())
    }
}
