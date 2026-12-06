//! Thunk intelligence: what small adjust-and-transfer bodies are, where they finally go, and what
//! they do to the first argument on the way.
//!
//! A body is a thunk only if **every** instruction is modelled. One that is not modelled makes the
//! function "not a thunk" (it may still be a function that ends in a tail jump). The adjustment
//! of `rdi` is called a *this* adjustment only when the thunk is referenced from a vtable slot;
//! otherwise it is reported as an argument adjustment, because `rdi` alone does not make a
//! C++ method call. Recognising the pattern confirms no ABI.

use std::collections::BTreeMap;

use rustone_binary::Binary;
use rustone_core::Va;
use rustone_disasm::{Disassembler, Flow, Insn, Operand, Target};
use serde::{Deserialize, Serialize};

use crate::recovery::evidence::RecoveryEvidenceKind;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThunkClass {
    /// `jmp target` and nothing else.
    DirectJump,
    /// Adds a constant to `rdi`, then jumps; no vtable references it.
    ArgumentAdjusting,
    /// Adds a constant (or a vtable-derived amount) to `rdi`, then jumps; a vtable slot refers to it.
    ThisAdjusting,
    /// Loads a function from the object's vtable and jumps to it.
    Virtual,
    /// Calls the target and adjusts the returned pointer.
    CovariantReturn,
    /// A stub in `.plt*`.
    PltStub,
    /// `jmp [rip+slot]` outside the PLT.
    GotTrampoline,
    /// A trampoline whose slot is a dynamic import (name known).
    ImportStub,
    /// Sets up other argument registers, then jumps; `rdi` untouched.
    TailCallWrapper,
}

impl ThunkClass {
    /// The classes a C++ compiler emits to adjust an object pointer or a return value.
    pub fn is_adjustor(self) -> bool {
        // `ArgumentAdjusting` is deliberately not here: a constant added to `rdi` before a jump is
        // also what `f(x) { return g(x + 1); }` looks like; only a vtable reference makes it a
        // compiler adjustor.
        matches!(
            self,
            Self::ThisAdjusting | Self::Virtual | Self::CovariantReturn
        )
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::DirectJump => "direct_jump",
            Self::ArgumentAdjusting => "argument_adjusting",
            Self::ThisAdjusting => "this_adjusting",
            Self::Virtual => "virtual",
            Self::CovariantReturn => "covariant_return",
            Self::PltStub => "plt_stub",
            Self::GotTrampoline => "got_trampoline",
            Self::ImportStub => "import_stub",
            Self::TailCallWrapper => "tail_call_wrapper",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThisAdjust {
    /// `rdi` is not modified.
    None,
    /// `rdi += k`, proven.
    Constant(i64),
    /// Derived from memory (virtual base offset): the amount is not a constant.
    Dynamic,
    /// Something modifies `rdi` in a way that is not understood.
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChainStatus {
    /// The last link is a function that is not a thunk.
    Resolved,
    /// The last link transfers through a pointer or register: the destination is not static.
    Indirect,
    /// The chain ends at a dynamic import.
    Import,
    Cycle,
    DepthLimit,
    /// A link's destination is not in executable memory.
    Dangling,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThunkRecord {
    pub address: u64,
    pub class: ThunkClass,
    /// Bytes of the body that were analysed.
    pub body_len: u32,
    pub immediate_target: Option<u64>,
    /// Address of the dynamic-import slot or pointer slot, for `jmp [rip+x]`.
    pub slot: Option<u64>,
    pub import: Option<String>,
    pub this_adjust: ThisAdjust,
    /// Constant added to the returned pointer, for covariant-return thunks.
    pub return_adjust: Option<i64>,
    /// Registers (64-bit names) written other than `rdi`.
    pub clobbers: Vec<String>,
    pub reads_memory: bool,
    pub writes_memory: bool,
    pub vtable_referenced: bool,
    /// Thunks followed from this one (this first); empty until chains are resolved.
    pub chain: Vec<u64>,
    pub final_target: Option<u64>,
    pub chain_status: ChainStatus,
    /// `this_adjust` composed along the chain; `Unknown` when a link is not understood.
    pub composed_adjust: ThisAdjust,
    pub evidence: Vec<RecoveryEvidenceKind>,
    pub limitations: Vec<String>,
}

fn full(r: &str) -> String {
    let t = match r {
        "eax" | "ax" | "al" => "rax",
        "ecx" | "cx" | "cl" => "rcx",
        "edx" | "dx" | "dl" => "rdx",
        "ebx" | "bx" | "bl" => "rbx",
        "esi" | "si" | "sil" => "rsi",
        "edi" | "di" | "dil" => "rdi",
        "ebp" | "bp" | "bpl" => "rbp",
        "esp" | "sp" | "spl" => "rsp",
        o => {
            if let Some(n) = o.strip_prefix('r').or(None)
                && n.ends_with(['d', 'w', 'b'])
                && n[..n.len() - 1].chars().all(|c| c.is_ascii_digit())
            {
                return format!("r{}", &n[..n.len() - 1]);
            }
            o
        }
    };
    t.to_string()
}

#[derive(Clone, PartialEq)]
enum Rdi {
    Arg(i64),
    Dynamic,
}

/// Analyse the body at `start` (at most `len` bytes when known). `in_plt` says the address lies in
/// a `.plt*` section; `vtable_referenced` that a vtable slot points at it.
pub fn analyze(
    bin: &Binary,
    start: u64,
    len: Option<u32>,
    in_plt: bool,
    vtable_referenced: bool,
) -> Option<ThunkRecord> {
    let want = len.map_or(64, |l| u64::from(l).min(64));
    if want == 0 {
        return None;
    }
    let bytes = bin.code_bytes(Va(start), want).ok()?;
    let insns: Vec<Insn> = Disassembler::new(bytes, start).take(16).collect();
    let mut rdi = Rdi::Arg(0);
    let mut vptr: Option<String> = None;
    let mut vloads: Vec<String> = Vec::new();
    let mut clobbers: Vec<String> = Vec::new();
    let mut reads = false;
    let mut calls = 0u32;
    let mut ret_adj: Option<i64> = None;
    let mut frame = 0i64;
    let mut body_end = start;
    let mut setup_ops = 0u32;
    let mut term: Option<&Insn> = None;
    for i in &insns {
        if i.is_invalid() {
            return None;
        }
        body_end = i.next_address();
        let ops = i.operands.as_slice();
        match (i.mnemonic.as_str(), ops) {
            ("endbr64" | "nop", _) => {}
            ("bnd", _) => {}
            ("sub", [Operand::Register(r), Operand::Immediate(v)]) if full(r) == "rdi" => {
                rdi = match rdi {
                    Rdi::Arg(k) => Rdi::Arg(k - *v as i64),
                    o => o,
                }
            }
            ("add", [Operand::Register(r), Operand::Immediate(v)]) if full(r) == "rdi" => {
                rdi = match rdi {
                    Rdi::Arg(k) => Rdi::Arg(k + *v as i64),
                    o => o,
                }
            }
            ("lea", [Operand::Register(r), Operand::Memory(m)])
                if full(r) == "rdi" && m.base.as_deref() == Some("rdi") && m.index.is_none() =>
            {
                rdi = match rdi {
                    Rdi::Arg(k) => Rdi::Arg(k + m.disp),
                    o => o,
                }
            }
            // vptr = *this
            ("mov", [Operand::Register(r), Operand::Memory(m)])
                if m.base.as_deref() == Some("rdi")
                    && m.index.is_none()
                    && m.disp == 0
                    && rdi == Rdi::Arg(0) =>
            {
                vptr = Some(full(r));
                reads = true;
                clobbers.push(full(r));
            }
            // vtable load: r = [vptr + off]
            ("mov", [Operand::Register(r), Operand::Memory(m)])
                if vptr.is_some() && m.base.as_deref() == vptr.as_deref() && m.index.is_none() =>
            {
                vloads.push(full(r));
                reads = true;
                clobbers.push(full(r));
            }
            ("add", [Operand::Register(r), Operand::Register(s)])
                if full(r) == "rdi" && vloads.contains(&full(s)) =>
            {
                rdi = Rdi::Dynamic;
            }
            ("add", [Operand::Register(r), Operand::Memory(m)])
                if full(r) == "rdi" && vptr.is_some() && m.base.as_deref() == vptr.as_deref() =>
            {
                rdi = Rdi::Dynamic;
                reads = true;
            }
            // argument set-up that does not involve rdi's value
            ("mov", [Operand::Register(r), Operand::Immediate(_)])
            | ("xor", [Operand::Register(r), Operand::Register(_)])
                if full(r) != "rdi" =>
            {
                clobbers.push(full(r));
                setup_ops += 1;
            }
            ("lea", [Operand::Register(r), Operand::Memory(m)])
                if full(r) != "rdi" && m.rip_target.is_some() =>
            {
                clobbers.push(full(r));
                setup_ops += 1;
            }
            ("mov", [Operand::Register(r), Operand::Register(s)])
                if full(r) != "rdi" && full(r) != "rsp" && full(s) != "rdi" && full(s) != "rsp" =>
            {
                clobbers.push(full(r));
                setup_ops += 1;
            }
            ("push", [Operand::Register(_)]) => frame += 8,
            ("pop", [Operand::Register(_)]) => frame -= 8,
            ("sub", [Operand::Register(r), Operand::Immediate(v)]) if full(r) == "rsp" => {
                frame += *v as i64
            }
            ("add", [Operand::Register(r), Operand::Immediate(v)]) if full(r) == "rsp" => {
                frame -= *v as i64
            }
            ("add", [Operand::Register(r), Operand::Immediate(v)])
                if full(r) == "rax" && calls == 1 =>
            {
                ret_adj = Some(*v as i64)
            }
            ("lea", [Operand::Register(r), Operand::Memory(m)])
                if full(r) == "rax"
                    && calls == 1
                    && m.base.as_deref() == Some("rax")
                    && m.index.is_none() =>
            {
                ret_adj = Some(m.disp)
            }
            ("call", _) if matches!(i.flow, Flow::Call(Target::Direct(_))) => calls += 1,
            _ => match i.flow {
                Flow::Jump(_) | Flow::Return => {
                    term = Some(i);
                    break;
                }
                _ => return None,
            },
        }
        if let Flow::Jump(_) | Flow::Return = i.flow {
            term = Some(i);
            break;
        }
    }
    let term = term?;
    if let Some(l) = len
        && body_end - start != u64::from(l)
        && body_end - start > u64::from(l)
    {
        return None;
    }
    clobbers.sort();
    clobbers.dedup();
    let this_adjust = match rdi {
        Rdi::Arg(0) => ThisAdjust::None,
        Rdi::Arg(k) => ThisAdjust::Constant(k),
        Rdi::Dynamic => ThisAdjust::Dynamic,
    };
    let mut limitations: Vec<String> = vec![
        "recognising a thunk pattern does not confirm any ABI or the name of the method".into(),
    ];
    let mut rec = ThunkRecord {
        address: start,
        class: ThunkClass::DirectJump,
        body_len: (body_end - start) as u32,
        immediate_target: None,
        slot: None,
        import: None,
        this_adjust,
        return_adjust: None,
        clobbers: clobbers.clone(),
        reads_memory: reads,
        writes_memory: false,
        vtable_referenced,
        chain: vec![],
        final_target: None,
        chain_status: ChainStatus::Resolved,
        composed_adjust: this_adjust,
        evidence: vec![RecoveryEvidenceKind::ThunkPattern],
        limitations: vec![],
    };
    match (&term.flow, calls) {
        (Flow::Return, 1) => {
            // covariant-return: call F; add rax, k; ret, with a balanced frame
            if frame != 0 || ret_adj.is_none() {
                return None;
            }
            let call = insns.iter().find(|i| matches!(i.flow, Flow::Call(_)))?;
            let Flow::Call(Target::Direct(t)) = &call.flow else {
                return None;
            };
            rec.class = ThunkClass::CovariantReturn;
            rec.immediate_target = Some(*t);
            rec.return_adjust = ret_adj;
            rec.final_target = Some(*t);
        }
        (Flow::Jump(t), 0) => {
            if frame != 0 {
                limitations.push("unbalanced stack operations before the jump".into());
                return None;
            }
            match t {
                Target::Direct(a) => {
                    rec.immediate_target = Some(*a);
                    rec.final_target = Some(*a);
                    rec.class = match (&rec.this_adjust, setup_ops) {
                        (ThisAdjust::None, 0) => ThunkClass::DirectJump,
                        (ThisAdjust::None, _) => ThunkClass::TailCallWrapper,
                        (_, _) if vtable_referenced => ThunkClass::ThisAdjusting,
                        _ => ThunkClass::ArgumentAdjusting,
                    };
                    if rec.class == ThunkClass::ArgumentAdjusting {
                        limitations.push("rdi is adjusted but no vtable slot refers to this function: it is not shown to be a `this` adjustment".into());
                    }
                }
                Target::IndirectMemory(m) if m.rip_target.is_some() => {
                    if !matches!(rec.this_adjust, ThisAdjust::None) || setup_ops > 0 {
                        return None;
                    }
                    let slot = m.rip_target;
                    rec.slot = slot;
                    rec.class = if in_plt {
                        ThunkClass::PltStub
                    } else {
                        ThunkClass::GotTrampoline
                    };
                    if let Some(s) = slot
                        && let Some(r) = bin.reloc_at(s)
                        && r.sym != 0
                        && let Some(n) = bin.dynsym_name(r.sym)
                    {
                        rec.import = Some(n.to_string());
                        if !in_plt {
                            rec.class = ThunkClass::ImportStub;
                        }
                        rec.chain_status = ChainStatus::Import;
                    } else {
                        rec.chain_status = ChainStatus::Indirect;
                    }
                }
                Target::IndirectMemory(m)
                    if vptr.is_some()
                        && m.base.as_deref() == vptr.as_deref()
                        && m.index.is_none() =>
                {
                    rec.class = ThunkClass::Virtual;
                    rec.chain_status = ChainStatus::Indirect;
                    rec.reads_memory = true;
                    limitations.push("the destination is selected through the object's vtable: it is not a static address".into());
                }
                Target::IndirectRegister(r) if vloads.contains(&full(r)) => {
                    rec.class = ThunkClass::Virtual;
                    rec.chain_status = ChainStatus::Indirect;
                    rec.reads_memory = true;
                    limitations.push("the destination is selected through the object's vtable: it is not a static address".into());
                }
                _ => return None,
            }
        }
        _ => return None,
    }
    rec.limitations = limitations;
    Some(rec)
}

/// Follow every chain, composing adjustments only where every link is understood.
pub fn resolve_chains(
    thunks: &mut BTreeMap<u64, ThunkRecord>,
    is_exec: &dyn Fn(u64) -> bool,
    max_depth: usize,
) {
    let snapshot: BTreeMap<u64, ThunkRecord> = thunks.clone();
    for (addr, rec) in thunks.iter_mut() {
        let mut chain = vec![*addr];
        let mut cur = snapshot[addr].clone();
        let mut composed = rec.this_adjust;
        let status;
        loop {
            // terminal states of the current link
            match cur.chain_status {
                ChainStatus::Indirect => {
                    status = ChainStatus::Indirect;
                    rec.final_target = None;
                    break;
                }
                ChainStatus::Import => {
                    status = ChainStatus::Import;
                    rec.final_target = cur.slot;
                    break;
                }
                _ => {}
            }
            let Some(next) = cur.immediate_target else {
                status = ChainStatus::Dangling;
                break;
            };
            if cur.class == ThunkClass::CovariantReturn {
                // the callee returns here: not a transfer, the chain ends at its target
                rec.final_target = Some(next);
                status = ChainStatus::Resolved;
                break;
            }
            if !is_exec(next) {
                status = ChainStatus::Dangling;
                rec.final_target = Some(next);
                break;
            }
            match snapshot.get(&next) {
                None => {
                    rec.final_target = Some(next);
                    status = ChainStatus::Resolved;
                    break;
                }
                Some(n) => {
                    if chain.contains(&next) {
                        status = ChainStatus::Cycle;
                        rec.final_target = None;
                        break;
                    }
                    if chain.len() >= max_depth {
                        status = ChainStatus::DepthLimit;
                        rec.final_target = Some(next);
                        break;
                    }
                    chain.push(next);
                    composed = match (composed, n.this_adjust) {
                        (ThisAdjust::Constant(a), ThisAdjust::Constant(b)) => {
                            ThisAdjust::Constant(a + b)
                        }
                        (ThisAdjust::None, o) | (o, ThisAdjust::None) => o,
                        (ThisAdjust::Unknown, _) | (_, ThisAdjust::Unknown) => ThisAdjust::Unknown,
                        _ => ThisAdjust::Dynamic,
                    };
                    cur = n.clone();
                }
            }
        }
        rec.chain = chain;
        rec.chain_status = status;
        rec.composed_adjust = composed;
    }
}
