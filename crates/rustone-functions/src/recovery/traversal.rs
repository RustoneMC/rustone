//! Recursive traversal of the control flow reachable from one entry.
//!
//! The traversal decodes only what is reachable. It never assumes that a call does not return: a
//! path that runs off the end of the window, into undecodable bytes or into another function's
//! entry is *reported* as such, not explained away.

use rustone_disasm::{Aux, Gpr, LKind, Light, NO_REG, SP_UNKNOWN, decode_light};

pub mod flag {
    /// Undecodable bytes were reached.
    pub const INVALID: u8 = 1;
    /// An indirect jump whose destinations are not proven.
    pub const UNRESOLVED_INDIRECT: u8 = 2;
    /// Instruction budget exhausted.
    pub const BUDGET: u8 = 4;
    /// Execution can run off the end of the readable window.
    pub const RAN_OFF_WINDOW: u8 = 8;
    /// A path continues into the entry of a function that is known to start there.
    pub const FALLS_INTO_FUNCTION: u8 = 16;
    /// A path ends in a call whose continuation is padding or another function: the callee may or
    /// may not return, and this crate does not decide.
    pub const TERMINAL_CALL: u8 = 32;
}

/// A direct branch that leaves the traced region.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exit {
    pub from: u64,
    pub target: u64,
    pub conditional: bool,
    /// Stack-pointer offset at the branch (`i32::MIN` when unknown); 0 = frame fully released.
    pub sp: i32,
}

/// What kind of first instruction an entry has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entry {
    Code,
    /// Starts with alignment filler or `int3`.
    Padding,
    Invalid,
}

#[derive(Debug, Clone)]
pub struct Trace {
    pub start: u64,
    /// Visited instruction bytes, sorted and merged where they touch.
    pub ranges: Vec<(u64, u64)>,
    pub calls: Vec<u64>,
    /// `lea reg,[rip+x]` destinations inside executable memory that are not inside the trace.
    pub address_taken: Vec<u64>,
    pub exits: Vec<Exit>,
    /// Jump-table bytes (inside the window).
    pub tables: Vec<(u64, u64)>,
    pub rets: u32,
    pub rets_balanced: u32,
    /// A `ret` reached with a known, non-zero stack offset.
    pub rets_unbalanced: u32,
    pub halts: u32,
    /// Indirect tail transfers at a released frame (`jmp [rip+slot]`, `jmp reg` with sp = 0).
    pub indirect_tails: u32,
    /// Strong entry reached by running into it.
    pub fall_into: Option<u64>,
    pub flags: u8,
    pub insns: u32,
    pub entry: Entry,
    /// Instruction count of the first straight run and its terminator (for thunk screening).
    pub first_run: u32,
    /// Internal direct branches `(from, target, sp, conditional)`, for deciding which detached
    /// blocks are really other functions entered by a tail jump.
    pub edges: Vec<(u64, u64, i32, bool)>,
    /// Addresses where a path went on through filler after a call: candidates for "the call did
    /// not return and what follows is another function".
    pub pad_calls: Vec<u64>,
}

impl Trace {
    pub fn end(&self) -> u64 {
        self.ranges.last().map_or(self.start, |r| r.1)
    }
    pub fn len(&self) -> u64 {
        self.end() - self.start
    }
    pub fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }
    /// Whether the visited bytes are one contiguous run.
    pub fn contiguous(&self) -> bool {
        self.ranges.len() <= 1
    }
    pub fn complete(&self) -> bool {
        self.flags
            & (flag::INVALID | flag::UNRESOLVED_INDIRECT | flag::BUDGET | flag::RAN_OFF_WINDOW)
            == 0
            && self.exited()
    }
    /// At least one way out: return, tail transfer or halt.
    pub fn exited(&self) -> bool {
        self.rets + self.halts + self.indirect_tails > 0 || !self.exits.is_empty()
    }
    pub fn covers(&self, a: u64) -> bool {
        let i = self.ranges.partition_point(|r| r.1 <= a);
        self.ranges.get(i).is_some_and(|r| r.0 <= a)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Params<'a> {
    /// Sorted starts of functions believed to exist: reaching one ends a path.
    pub strong: &'a [u64],
    /// Sorted targets that are treated as exits (detached tail-call targets).
    pub forbid: &'a [u64],
    pub max_insns: u32,
}

#[derive(Clone, Copy)]
struct Hist {
    ring: [Light; 10],
    n: u8,
    /// Bound from `cmp reg, imm; ja/jae` that guards the fallthrough path.
    bound: Option<(Gpr, u64, bool)>,
}

const BLANK: Light = Light {
    len: 0,
    kind: LKind::Next,
    target: 0,
    sp: 0,
    aux: Aux::None,
};

impl Hist {
    fn new() -> Self {
        Hist {
            ring: [BLANK; 10],
            n: 0,
            bound: None,
        }
    }
    fn push(&mut self, l: Light) {
        self.ring.copy_within(1.., 0);
        self.ring[9] = l;
        self.n = (self.n + 1).min(10);
    }
    fn iter_back(&self) -> impl Iterator<Item = &Light> {
        self.ring[10 - self.n as usize..].iter().rev()
    }
}

struct Bits(Vec<u64>);
impl Bits {
    fn new(n: usize) -> Self {
        Bits(vec![0; n.div_ceil(64)])
    }
    fn test_set(&mut self, i: usize) -> bool {
        let (w, b) = (i / 64, 1u64 << (i % 64));
        let was = self.0[w] & b != 0;
        self.0[w] |= b;
        was
    }
}

/// Where bytes can be read: the executable window of the trace, plus any mapped data (jump
/// tables in read-only data).
pub struct Memory<'a> {
    /// Executable bytes `[window_start, window_start + code.len())`.
    pub code: &'a [u8],
    pub window_start: u64,
    pub bin: &'a rustone_binary::Binary,
    /// Executable section ranges `(lo, hi)`, sorted.
    pub sections: &'a [(u64, u64)],
}

impl Memory<'_> {
    fn bytes(&self, a: u64, len: usize) -> Option<&[u8]> {
        if a >= self.window_start {
            let o = (a - self.window_start) as usize;
            if let Some(s) = self.code.get(o..o.checked_add(len)?) {
                return Some(s);
            }
        }
        self.bin.slice_va(rustone_core::Va(a), len as u64).ok()
    }
    fn is_exec(&self, a: u64) -> bool {
        let i = self.sections.partition_point(|s| s.1 <= a);
        self.sections.get(i).is_some_and(|s| s.0 <= a)
    }
}

fn trace_once(mem: &Memory<'_>, start: u64, p: Params<'_>) -> Trace {
    let lo = mem.window_start;
    let hi = lo + mem.code.len() as u64;
    let mut t = Trace {
        start,
        ranges: Vec::new(),
        calls: Vec::new(),
        address_taken: Vec::new(),
        exits: Vec::new(),
        tables: Vec::new(),
        rets: 0,
        rets_balanced: 0,
        rets_unbalanced: 0,
        halts: 0,
        indirect_tails: 0,
        fall_into: None,
        flags: 0,
        insns: 0,
        entry: Entry::Code,
        first_run: 0,
        edges: Vec::new(),
        pad_calls: Vec::new(),
    };
    if start < lo || start >= hi {
        t.entry = Entry::Invalid;
        t.flags |= flag::INVALID;
        return t;
    }
    let first = decode_light(&mem.code[(start - lo) as usize..], start);
    t.entry = match first.kind {
        LKind::Invalid => Entry::Invalid,
        LKind::Nop | LKind::Int3 => Entry::Padding,
        _ => Entry::Code,
    };
    if t.entry != Entry::Code {
        return t;
    }
    let mut seen = Bits::new((hi - lo) as usize);
    let mut stack: Vec<(u64, i32, Hist)> = vec![(start, 0, Hist::new())];
    let mut raw: Vec<(u64, u64)> = Vec::new();
    let strong = |a: u64| p.strong.binary_search(&a).is_ok() || p.forbid.binary_search(&a).is_ok();
    let hard_strong = |a: u64| p.strong.binary_search(&a).is_ok();
    let mut first_run_done = false;
    'paths: while let Some((mut addr, mut sp, mut hist)) = stack.pop() {
        let run_start = addr;
        let mut last_code_end = addr;
        let mut prev_kind = LKind::Next;
        let mut padded_after_call = false;
        let mut pad_resume = 0u64;
        macro_rules! close {
            ($end:expr) => {
                if $end > run_start {
                    raw.push((run_start, $end));
                }
            };
        }
        loop {
            if t.insns >= p.max_insns {
                t.flags |= flag::BUDGET;
                close!(last_code_end);
                continue 'paths;
            }
            if addr >= hi || addr < lo {
                t.flags |= flag::RAN_OFF_WINDOW;
                if prev_kind == LKind::Call {
                    t.flags |= flag::TERMINAL_CALL;
                }
                close!(last_code_end);
                continue 'paths;
            }
            if addr != start && strong(addr) {
                if hard_strong(addr) {
                    t.fall_into.get_or_insert(addr);
                    t.flags |= flag::FALLS_INTO_FUNCTION;
                }
                if prev_kind == LKind::Call {
                    t.flags |= flag::TERMINAL_CALL;
                }
                close!(last_code_end);
                continue 'paths;
            }
            if padded_after_call && addr == pad_resume {
                t.pad_calls.push(addr);
                padded_after_call = false;
            }
            let off = (addr - lo) as usize;
            if seen.test_set(off) {
                close!(last_code_end.max(addr).min(addr));
                continue 'paths;
            }
            let l = decode_light(&mem.code[off..], addr);
            t.insns += 1;
            let next = addr + u64::from(l.len);
            match l.kind {
                LKind::Invalid => {
                    t.flags |= flag::INVALID;
                    close!(last_code_end);
                    continue 'paths;
                }
                LKind::Int3 => {
                    if prev_kind == LKind::Call {
                        t.flags |= flag::TERMINAL_CALL;
                    }
                    close!(last_code_end);
                    continue 'paths;
                }
                LKind::Nop => {
                    // alignment filler is part of the run only if code follows it
                    if prev_kind == LKind::Call {
                        padded_after_call = true;
                    }
                    addr = next;
                    pad_resume = next;
                    prev_kind = if prev_kind == LKind::Call {
                        LKind::Call
                    } else {
                        LKind::Nop
                    };
                    continue;
                }
                _ => {}
            }
            last_code_end = next;
            if sp != SP_UNKNOWN {
                sp = if l.sp == SP_UNKNOWN {
                    SP_UNKNOWN
                } else {
                    sp.saturating_add(l.sp)
                };
            }
            if !first_run_done {
                t.first_run += 1;
            }
            match l.kind {
                LKind::Next => {
                    hist.push(l);
                    prev_kind = LKind::Next;
                    if let Aux::Lea { addr: a, .. } = l.aux
                        && mem.is_exec(a)
                    {
                        t.address_taken.push(a);
                    }
                    addr = next;
                }
                LKind::Call => {
                    t.calls.push(l.target);
                    hist.push(l);
                    prev_kind = LKind::Call;
                    addr = next;
                }
                LKind::CallIndirect => {
                    hist.push(l);
                    prev_kind = LKind::Next;
                    addr = next;
                }
                LKind::Jcc => {
                    first_run_done = true;
                    let mut taken = hist;
                    taken.bound = None;
                    let prev_aux = hist.iter_back().next().map(|x| x.aux);
                    if let Aux::CondAbove { inclusive } = l.aux
                        && let Some(Aux::CmpImm { reg, imm }) = prev_aux
                    {
                        hist.bound = Some((reg, imm, inclusive));
                    } else {
                        hist.bound = None;
                    }
                    hist.push(l);
                    if strong(l.target) || l.target < lo || l.target >= hi {
                        t.exits.push(Exit {
                            from: addr,
                            target: l.target,
                            conditional: true,
                            sp,
                        });
                    } else {
                        t.edges.push((addr, l.target, sp, true));
                        stack.push((l.target, sp, taken));
                    }
                    prev_kind = LKind::Next;
                    addr = next;
                }
                LKind::Jmp => {
                    first_run_done = true;
                    close!(last_code_end);
                    if strong(l.target) || l.target < lo || l.target >= hi || l.target < start {
                        t.exits.push(Exit {
                            from: addr,
                            target: l.target,
                            conditional: false,
                            sp,
                        });
                    } else {
                        t.edges.push((addr, l.target, sp, false));
                        stack.push((l.target, sp, Hist::new()));
                    }
                    continue 'paths;
                }
                LKind::JmpIndirect => {
                    first_run_done = true;
                    close!(last_code_end);
                    match l.aux {
                        Aux::ThroughSlot => {
                            t.indirect_tails += 1;
                        }
                        Aux::JmpReg(_) | Aux::JmpMemIdx { .. } => {
                            if let Some((a, b, targets)) = jump_table_in(mem, start, &hist, &l)
                                && targets.iter().all(|&x| x >= start && x < hi && x >= lo)
                            {
                                t.tables.push((a, b));
                                for x in targets {
                                    stack.push((x, sp, Hist::new()));
                                }
                            } else if sp == 0 {
                                t.indirect_tails += 1;
                            } else {
                                t.flags |= flag::UNRESOLVED_INDIRECT;
                            }
                        }
                        _ => {
                            if sp == 0 {
                                t.indirect_tails += 1;
                            } else {
                                t.flags |= flag::UNRESOLVED_INDIRECT;
                            }
                        }
                    }
                    continue 'paths;
                }
                LKind::Ret => {
                    first_run_done = true;
                    t.rets += 1;
                    match sp {
                        0 => t.rets_balanced += 1,
                        SP_UNKNOWN => {}
                        _ => t.rets_unbalanced += 1,
                    }
                    close!(last_code_end);
                    continue 'paths;
                }
                LKind::Halt => {
                    first_run_done = true;
                    t.halts += 1;
                    close!(last_code_end);
                    continue 'paths;
                }
                LKind::Invalid | LKind::Int3 | LKind::Nop => unreachable!(),
            }
            let _ = NO_REG;
        }
    }
    raw.sort_unstable();
    for r in raw {
        match t.ranges.last_mut() {
            Some(last) if r.0 <= last.1 => last.1 = last.1.max(r.1),
            _ => t.ranges.push(r),
        }
    }
    t.calls.sort_unstable();
    t.calls.dedup();
    t.address_taken.sort_unstable();
    t.address_taken.dedup();
    let ranges = t.ranges.clone();
    t.address_taken.retain(|a| {
        let i = ranges.partition_point(|r| r.1 <= *a);
        !ranges.get(i).is_some_and(|r| r.0 <= *a)
    });
    t.exits.sort_unstable_by_key(|e| (e.from, e.target));
    t.tables.sort_unstable();
    t.tables.dedup();
    t
}

fn jump_table_in(
    mem: &Memory<'_>,
    start: u64,
    hist: &Hist,
    jmp: &Light,
) -> Option<(u64, u64, Vec<u64>)> {
    let _ = start;
    let (bound_reg, bound_imm, inclusive) = hist.bound?;
    let _ = bound_reg;
    let n = bound_imm.checked_add(if inclusive { 0 } else { 1 })?;
    if n == 0 || n > 4096 {
        return None;
    }
    match jmp.aux {
        Aux::JmpReg(y) => {
            let add = hist.iter_back().find_map(|l| match l.aux {
                Aux::AddRR { dst, src } if dst == y => Some(src),
                _ => None,
            })?;
            hist.iter_back().find_map(|l| match l.aux {
                Aux::LoadIdx {
                    dst, base, scale, ..
                } if dst == y && base == add && scale == 4 => Some(()),
                _ => None,
            })?;
            let table = hist.iter_back().find_map(|l| match l.aux {
                Aux::Lea { dst, addr } if dst == add => Some(addr),
                _ => None,
            })?;
            let bytes = mem.bytes(table, 4 * n as usize)?;
            let out = (0..n as usize)
                .map(|i| {
                    let v = i32::from_le_bytes(bytes[4 * i..4 * i + 4].try_into().unwrap());
                    table.wrapping_add(v as i64 as u64)
                })
                .collect();
            Some((table, table + 4 * n, out))
        }
        Aux::JmpMemIdx { disp, scale: 8, .. } if disp > 0 => {
            let table = disp as u64;
            let bytes = mem.bytes(table, 8 * n as usize)?;
            let out = (0..n as usize)
                .map(|i| u64::from_le_bytes(bytes[8 * i..8 * i + 8].try_into().unwrap()))
                .collect();
            Some((table, table + 8 * n, out))
        }
        _ => None,
    }
}

/// Trace from `start`, then re-trace with detached tail-call targets turned into exits.
///
/// A block that is not connected to the entry's body (not touching it, not separated from it only
/// by filler) and that is entered **only** by unconditional jumps taken with the stack frame
/// released is another function reached by a tail call, not part of this one. Blocks entered by
/// conditional jumps, or by jumps with a frame still on the stack, stay: that is how cold paths
/// and switch cases look.
pub fn trace(mem: &Memory<'_>, start: u64, p: Params<'_>) -> Trace {
    let mut forbid: Vec<u64> = p.forbid.to_vec();
    for _ in 0..4 {
        let t = trace_once(
            mem,
            start,
            Params {
                forbid: &forbid,
                ..p
            },
        );
        if t.rets_unbalanced > 0 && !t.pad_calls.is_empty() {
            let mut add: Vec<u64> = t.pad_calls.clone();
            add.sort_unstable();
            add.dedup();
            add.retain(|a| forbid.binary_search(a).is_err());
            if !add.is_empty() {
                forbid.extend(add);
                forbid.sort_unstable();
                continue;
            }
        }
        if t.ranges.len() < 2 {
            return t;
        }
        // the body: the range holding `start`, plus ranges joined by filler only
        let mut body_end_idx = t
            .ranges
            .iter()
            .position(|r| r.0 <= start && start < r.1)
            .unwrap_or(0);
        let mut body = vec![body_end_idx];
        let mut hi = t.ranges[body_end_idx].1;
        while body_end_idx + 1 < t.ranges.len() {
            let n = t.ranges[body_end_idx + 1];
            let gap = n.0 - hi;
            let filler = gap <= 15
                && mem
                    .bytes(hi, gap as usize)
                    .is_some_and(|g| gap == 0 || filler_only(g, hi));
            if !filler {
                break;
            }
            body_end_idx += 1;
            body.push(body_end_idx);
            hi = n.1;
        }
        let in_body = |a: u64| {
            body.iter()
                .any(|&i| t.ranges[i].0 <= a && a < t.ranges[i].1)
        };
        let mut add: Vec<u64> = Vec::new();
        for (i, r) in t.ranges.iter().enumerate() {
            if body.contains(&i) {
                continue;
            }
            let incoming: Vec<&(u64, u64, i32, bool)> = t
                .edges
                .iter()
                .filter(|e| e.1 >= r.0 && e.1 < r.1 && !(e.0 >= r.0 && e.0 < r.1))
                .collect();
            let from_body: Vec<&&(u64, u64, i32, bool)> =
                incoming.iter().filter(|e| in_body(e.0)).collect();
            if !from_body.is_empty()
                && from_body.len() == incoming.len()
                && incoming.iter().all(|e| !e.3 && e.2 == 0)
            {
                add.extend(incoming.iter().map(|e| e.1));
            }
        }
        add.sort_unstable();
        add.dedup();
        add.retain(|a| forbid.binary_search(a).is_err());
        if add.is_empty() {
            return t;
        }
        forbid.extend(add);
        forbid.sort_unstable();
    }
    trace_once(
        mem,
        start,
        Params {
            forbid: &forbid,
            ..p
        },
    )
}

fn filler_only(g: &[u8], at: u64) -> bool {
    let mut off = 0usize;
    while off < g.len() {
        let l = decode_light(&g[off..], at + off as u64);
        if !matches!(l.kind, LKind::Nop | LKind::Int3) {
            return false;
        }
        off += usize::from(l.len);
    }
    off == g.len()
}
