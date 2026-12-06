//! Process-startup facts that can be derived from the executable's structure, without any
//! knowledge of the program: how `main` is reached, and which functions are given to
//! `pthread_create` as thread entry points.
//!
//! Everything here is a short, explicit, local analysis (a bounded backwards scan of one straight
//! line of code). When the analysis cannot reach a conclusion it says why instead of guessing.

use std::collections::BTreeSet;

use rustone_binary::{Binary, Pointer};
use rustone_core::Va;
use rustone_disasm::{Disassembler, Flow, Insn, InsnClass, Operand, Target};
use rustone_functions::FunctionTable;
use rustone_xrefs::{XrefIndex, XrefKind};
use serde::{Deserialize, Serialize};

/// Backwards-scan budget, in instructions.
const SCAN_WINDOW: usize = 64;
/// Longest function body decoded for a call-site analysis.
const MAX_FUNCTION_BYTES: u64 = 1 << 20;

/// What the analyses need to look at.
pub struct Code<'a> {
    pub bin: &'a Binary,
    pub ft: &'a FunctionTable,
    pub xrefs: &'a XrefIndex,
}

/// A place that calls an imported function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportCall {
    /// Address of the `call` instruction.
    pub site: u64,
    /// Start of the function containing it (0 when the site is outside every recovered function).
    pub function: u64,
    /// The PLT stub called, when the call is not made through the GOT directly.
    pub stub: Option<u64>,
}

/// Every direct call, through the GOT or through a PLT stub, to the dynamic symbol `name`.
pub fn import_calls(c: &Code<'_>, name: &str) -> Vec<ImportCall> {
    let mut out = Vec::new();
    for slot in c.bin.import_slots(name) {
        for r in c
            .xrefs
            .refs_to(slot)
            .into_iter()
            .filter(|r| r.kind == XrefKind::IndirectThroughMemory)
        {
            let Some(insn) = decode_at(c.bin, r.from) else {
                continue;
            };
            let Some(owner) = c.ft.containing(r.from) else {
                continue;
            };
            match insn.flow {
                Flow::Call(_) => out.push(ImportCall {
                    site: r.from,
                    function: owner.function.start,
                    stub: None,
                }),
                Flow::Jump(_) => {
                    // A PLT stub: `jmp [slot]`, possibly after `endbr64`. The function table can
                    // not be used to find its start: `.plt` is described by one FDE for all stubs.
                    let stub = if r.from >= 4
                        && c.bin
                            .code_bytes(Va(r.from - 4), 4)
                            .is_ok_and(|b| b == [0xf3, 0x0f, 0x1e, 0xfa])
                    {
                        r.from - 4
                    } else {
                        r.from
                    };
                    for cr in c
                        .xrefs
                        .refs_to(stub)
                        .into_iter()
                        .filter(|x| x.kind == XrefKind::Call)
                    {
                        let function = c.ft.containing(cr.from).map_or(0, |f| f.function.start);
                        out.push(ImportCall {
                            site: cr.from,
                            function,
                            stub: Some(stub),
                        });
                    }
                }
                _ => {}
            }
        }
    }
    out.sort_by_key(|x| x.site);
    out.dedup();
    out
}

fn decode_at(bin: &Binary, address: u64) -> Option<Insn> {
    let bytes = bin.code_bytes(Va(address), 15).ok()?;
    Disassembler::new(bytes, address)
        .next()
        .filter(|i| !i.is_invalid())
}

// ---------------------------------------------------------------------------------------------
// register value recovery

/// General-purpose register families, by architectural number.
fn family(name: &str) -> Option<u8> {
    let fixed = match name {
        "rax" | "eax" | "ax" | "al" | "ah" => 0,
        "rcx" | "ecx" | "cx" | "cl" | "ch" => 1,
        "rdx" | "edx" | "dx" | "dl" | "dh" => 2,
        "rbx" | "ebx" | "bx" | "bl" | "bh" => 3,
        "rsp" | "esp" | "sp" | "spl" => 4,
        "rbp" | "ebp" | "bp" | "bpl" => 5,
        "rsi" | "esi" | "si" | "sil" => 6,
        "rdi" | "edi" | "di" | "dil" => 7,
        _ => 255,
    };
    if fixed != 255 {
        return Some(fixed);
    }
    let rest = name.strip_prefix('r')?;
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let suffix = &rest[digits.len()..];
    let k: u8 = digits.parse().ok()?;
    ((8..=15).contains(&k) && matches!(suffix, "" | "d" | "w" | "b")).then_some(k)
}

/// Registers the System V AMD64 ABI lets a call destroy.
fn caller_saved(f: u8) -> bool {
    matches!(f, 0 | 1 | 2 | 6 | 7 | 8..=11)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    /// The register holds this address (`lea r,[rip+X]`, `mov r,imm` in a non-PIE image, or a GOT
    /// load whose slot has a relative relocation).
    Address {
        value: u64,
        at: u64,
        how: &'static str,
    },
    /// Known not to be an address (`xor r,r`, small immediates).
    Constant { value: u64, at: u64 },
    /// No conclusion, and why.
    Unknown(String),
}

fn implicit_clobber(i: &Insn, fam: u8) -> bool {
    match i.mnemonic.as_str() {
        "mul" | "div" | "idiv" | "cqo" | "cdq" | "cwd" | "cwde" | "cdqe" | "cpuid" | "rdtsc"
        | "rdtscp" | "syscall" | "mulx" => matches!(fam, 0 | 2),
        "imul" => i.operands.len() == 1 && matches!(fam, 0 | 2),
        "rep" | "repe" | "repne" | "movsb" | "movsq" | "movsd" | "stosb" | "stosq" | "stosd"
        | "scasb" | "cmpsb" => matches!(fam, 1 | 6 | 7),
        "xchg" | "cmpxchg" | "xadd" | "cmpxchg16b" | "cmpxchg8b" => {
            i.operands
                .iter()
                .any(|o| matches!(o, Operand::Register(r) if family(r) == Some(fam)))
                || fam == 0
        }
        _ => false,
    }
}

/// Value of register family `fam` immediately before `insns[idx]`, looking backwards through one
/// straight line of code: no calls, no unconditional transfers and no point where another path can
/// merge in between. Follows register-to-register copies up to `depth` times.
pub fn reg_before(
    bin: &Binary,
    insns: &[Insn],
    idx: usize,
    fam: u8,
    depth: u8,
    branch_targets: &BTreeSet<u64>,
) -> RegValue {
    let stop = idx.saturating_sub(SCAN_WINDOW);
    let mut j = idx;
    // a merge point at the instruction itself already hides earlier definitions
    if branch_targets.contains(&insns[idx].address) && idx > 0 {
        // the instruction at `idx` is only reached from elsewhere too: definitions before it are not certain
        return RegValue::Unknown(format!(
            "another path joins at {:#x}, before the use",
            insns[idx].address
        ));
    }
    while j > stop {
        j -= 1;
        let i = &insns[j];
        // does this instruction define the register?
        if i.mnemonic != "cmp"
            && i.mnemonic != "test"
            && i.class != InsnClass::Stack
            && let Some(Operand::Register(dst)) = i.operands.first()
            && family(dst) == Some(fam)
        {
            return match (i.mnemonic.as_str(), i.operands.get(1)) {
                ("lea", Some(Operand::Memory(m))) if m.rip_target.is_some() => RegValue::Address {
                    value: m.rip_target.unwrap_or(0),
                    at: i.address,
                    how: "lea reg,[rip+disp]",
                },
                ("mov", Some(Operand::Memory(m))) if m.rip_target.is_some() => {
                    match bin.pointer_at(Va(m.rip_target.unwrap_or(0))) {
                        Ok(Pointer::Relative(v)) => RegValue::Address {
                            value: v,
                            at: i.address,
                            how: "load from a GOT slot with a relative relocation",
                        },
                        Ok(Pointer::Literal(v)) if v != 0 => RegValue::Address {
                            value: v,
                            at: i.address,
                            how: "load of a literal pointer",
                        },
                        _ => RegValue::Unknown(format!(
                            "{:#x}: loaded from memory that holds no static pointer",
                            i.address
                        )),
                    }
                }
                ("mov", Some(Operand::Immediate(v))) => {
                    let v = *v as u64;
                    if !bin.header.pie && bin.is_executable(v) {
                        RegValue::Address {
                            value: v,
                            at: i.address,
                            how: "mov reg,imm (non-PIE image)",
                        }
                    } else {
                        RegValue::Constant {
                            value: v,
                            at: i.address,
                        }
                    }
                }
                ("xor", Some(Operand::Register(s))) if family(s) == Some(fam) => {
                    RegValue::Constant {
                        value: 0,
                        at: i.address,
                    }
                }
                ("mov", Some(Operand::Register(src))) if depth > 0 => match family(src) {
                    Some(sf) => reg_before(bin, insns, j, sf, depth - 1, branch_targets),
                    None => RegValue::Unknown(format!(
                        "{:#x}: copy from a non-general register",
                        i.address
                    )),
                },
                _ => RegValue::Unknown(format!(
                    "{:#x}: `{}` writes the register in a way this analysis does not model",
                    i.address, i.text
                )),
            };
        }
        if implicit_clobber(i, fam) {
            return RegValue::Unknown(format!(
                "{:#x}: `{}` overwrites the register implicitly",
                i.address, i.text
            ));
        }
        match &i.flow {
            Flow::Call(_) if caller_saved(fam) => {
                return RegValue::Unknown(format!(
                    "{:#x}: a call between definition and use may clobber the register",
                    i.address
                ));
            }
            Flow::Jump(_) | Flow::Return | Flow::Halt | Flow::Invalid => {
                return RegValue::Unknown(format!(
                    "{:#x}: control flow cannot fall through here",
                    i.address
                ));
            }
            _ => {}
        }
        if branch_targets.contains(&i.address) {
            return RegValue::Unknown(format!(
                "another path joins at {:#x}, so earlier definitions are not certain",
                i.address
            ));
        }
    }
    RegValue::Unknown("no definition within the scan window".into())
}

/// Decode `[start, start+len)` and collect the in-range direct branch targets.
fn decode_range(bin: &Binary, start: u64, len: u64) -> Option<(Vec<Insn>, BTreeSet<u64>)> {
    let bytes = bin
        .code_bytes(Va(start), len.min(MAX_FUNCTION_BYTES))
        .ok()?;
    let insns: Vec<Insn> = Disassembler::new(bytes, start).collect();
    let end = start + bytes.len() as u64;
    let targets = insns
        .iter()
        .filter_map(Insn::direct_target)
        .filter(|t| (start..end).contains(t))
        .collect();
    Some((insns, targets))
}

// ---------------------------------------------------------------------------------------------
// main

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MainFinding {
    pub entry: u64,
    /// The `call` to `__libc_start_main` found in the entry stub.
    pub call_site: Option<u64>,
    /// Address passed as `main` (first argument, RDI).
    pub main: Option<u64>,
    /// Instruction that set RDI.
    pub rdi_set_at: Option<u64>,
    pub how: Option<String>,
    /// Why no address was produced.
    pub failure: Option<String>,
}

/// Recover `main` the way glibc's `_start` hands it over: `__libc_start_main(main, argc, argv, …)`
/// takes `main` in RDI (System V AMD64), so the instruction that sets RDI before the call in the
/// ELF entry stub names it.
///
/// Only the glibc convention is understood. An executable that does not import
/// `__libc_start_main` (static glibc, musl, a custom `_start`) gets a failure, not a guess.
pub fn find_main(c: &Code<'_>) -> MainFinding {
    let entry = c.bin.header.entry;
    let mut f = MainFinding {
        entry,
        call_site: None,
        main: None,
        rdi_set_at: None,
        how: None,
        failure: None,
    };
    let fail = |mut f: MainFinding, why: String| {
        f.failure = Some(why);
        f
    };
    if c.bin.import_slots("__libc_start_main").is_empty() {
        return fail(f, "the executable does not import `__libc_start_main` (static or non-glibc runtime): the entry stub convention is not understood".into());
    }
    if !c.bin.is_executable(entry) {
        return fail(
            f,
            format!("entry point {entry:#x} is not in executable memory"),
        );
    }
    let Some((insns, targets)) = decode_range(c.bin, entry, 256) else {
        return fail(f, "the entry stub could not be read".into());
    };
    let calls = import_calls_in(c, "__libc_start_main", &insns);
    let Some(call_idx) = calls.first().copied() else {
        return fail(
            f,
            "no call to `__libc_start_main` in the first bytes of the entry stub".into(),
        );
    };
    f.call_site = Some(insns[call_idx].address);
    match reg_before(c.bin, &insns, call_idx, 7, 2, &targets) {
        RegValue::Address { value, at, how } => {
            f.rdi_set_at = Some(at);
            f.how = Some(how.into());
            if !c.bin.is_executable(value) {
                return fail(
                    f,
                    format!("RDI is set to {value:#x}, which is not executable memory"),
                );
            }
            if c.ft.get(value).is_none() {
                return fail(
                    f,
                    format!(
                        "RDI is set to {value:#x}, which is not the start of a recovered function"
                    ),
                );
            }
            f.main = Some(value);
            f
        }
        RegValue::Constant { value, at } => {
            f.rdi_set_at = Some(at);
            fail(
                f,
                format!("RDI is set to the constant {value:#x}, not an address"),
            )
        }
        RegValue::Unknown(why) => fail(f, format!("RDI before the call is not determined: {why}")),
    }
}

/// Indices of instructions in `insns` that call the import `name` (through the GOT or a stub).
fn import_calls_in(c: &Code<'_>, name: &str, insns: &[Insn]) -> Vec<usize> {
    let slots = c.bin.import_slots(name);
    let stubs: BTreeSet<u64> = import_calls(c, name)
        .into_iter()
        .filter_map(|x| x.stub)
        .collect();
    // stubs are recorded only when something calls them from a recovered function; also accept the
    // stub when the thunk table already knows where it leads
    insns
        .iter()
        .enumerate()
        .filter(|(_, i)| match &i.flow {
            Flow::Call(Target::IndirectMemory(m)) => {
                m.rip_target.is_some_and(|t| slots.contains(&t))
            }
            Flow::Call(Target::Direct(t)) => stubs.contains(t) || stub_leads_to(c, *t, &slots),
            _ => false,
        })
        .map(|(k, _)| k)
        .collect()
}

fn stub_leads_to(c: &Code<'_>, stub: u64, slots: &[u64]) -> bool {
    decode_at(c.bin, stub).or_else(|| decode_at(c.bin, stub + 4)).is_some_and(|i| matches!(&i.flow, Flow::Jump(Target::IndirectMemory(m)) if m.rip_target.is_some_and(|t| slots.contains(&t))))
        || (c.bin.code_bytes(Va(stub), 8).is_ok_and(|b| b.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa])) && decode_at(c.bin, stub + 4).is_some_and(|i| matches!(&i.flow, Flow::Jump(Target::IndirectMemory(m)) if m.rip_target.is_some_and(|t| slots.contains(&t)))))
}

// ---------------------------------------------------------------------------------------------
// thread entry points

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadCreation {
    /// The `call` to `pthread_create` (or to its PLT stub).
    pub site: u64,
    /// Function containing the call: the code that starts the thread.
    pub creator: u64,
    /// Third argument (RDX): the start routine, when it could be determined.
    pub entry: Option<u64>,
    /// Instruction that set RDX.
    pub entry_set_at: Option<u64>,
    /// How RDX was determined, or why it was not.
    pub how: String,
    /// The entry is the start of a recovered function.
    pub entry_is_function: bool,
}

/// Every `pthread_create` call in the executable with its start routine where the third
/// argument can be established (System V AMD64: RDI, RSI, RDX, RCX → RDX is `start_routine`).
pub fn thread_creations(c: &Code<'_>) -> Vec<ThreadCreation> {
    let mut out = Vec::new();
    let mut by_function: std::collections::BTreeMap<u64, Vec<u64>> = Default::default();
    for call in import_calls(c, "pthread_create") {
        by_function
            .entry(call.function)
            .or_default()
            .push(call.site);
    }
    for (function, sites) in by_function {
        let (start, len) = match c.ft.get(function) {
            Some(f) if f.len > 0 => (f.start, u64::from(f.len)),
            _ => {
                for site in sites {
                    out.push(ThreadCreation {
                        site,
                        creator: function,
                        entry: None,
                        entry_set_at: None,
                        how: "the calling function has no known extent".into(),
                        entry_is_function: false,
                    });
                }
                continue;
            }
        };
        let Some((insns, targets)) = decode_range(c.bin, start, len) else {
            continue;
        };
        for site in sites {
            let Some(idx) = insns.iter().position(|i| i.address == site) else {
                out.push(ThreadCreation {
                    site,
                    creator: function,
                    entry: None,
                    entry_set_at: None,
                    how: "the call site is not on an instruction boundary of the linear decode"
                        .into(),
                    entry_is_function: false,
                });
                continue;
            };
            let t = match reg_before(c.bin, &insns, idx, 2, 2, &targets) {
                RegValue::Address { value, at, how } => ThreadCreation {
                    site,
                    creator: function,
                    entry: Some(value),
                    entry_set_at: Some(at),
                    how: how.into(),
                    entry_is_function: c.ft.get(value).is_some(),
                },
                RegValue::Constant { value, at } => ThreadCreation {
                    site,
                    creator: function,
                    entry: None,
                    entry_set_at: Some(at),
                    how: format!("RDX is the constant {value:#x}, not an address"),
                    entry_is_function: false,
                },
                RegValue::Unknown(why) => ThreadCreation {
                    site,
                    creator: function,
                    entry: None,
                    entry_set_at: None,
                    how: why,
                    entry_is_function: false,
                },
            };
            out.push(t);
        }
    }
    out.sort_by_key(|t| t.site);
    out
}
