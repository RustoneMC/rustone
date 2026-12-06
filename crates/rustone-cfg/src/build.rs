use std::collections::{BTreeMap, BTreeSet, HashMap};

use rustone_binary::Binary;
use rustone_core::Va;
use rustone_disasm::{Flow, InsnClass, Target, decode_one};
use rustone_functions::FunctionTable;
use rustone_ir::{IrInsn, Op, lift_all};

use crate::jumptable;
use crate::model::*;

/// Resource limits for building one CFG.
#[derive(Debug, Clone)]
pub struct CfgConfig {
    pub max_instructions: usize,
    pub max_blocks: usize,
    /// How far past the entry a function of unknown extent may reach.
    pub unknown_extent_limit: u64,
    pub max_jump_table_entries: u32,
}

impl Default for CfgConfig {
    fn default() -> Self {
        CfgConfig {
            max_instructions: 100_000,
            max_blocks: 40_000,
            unknown_extent_limit: 0x1_0000,
            max_jump_table_entries: 4096,
        }
    }
}

#[derive(Clone)]
struct Decoded {
    insn: rustone_disasm::Insn,
}

struct Builder<'a> {
    bin: &'a Binary,
    ft: &'a FunctionTable,
    cfg: &'a CfgConfig,
    entry: u64,
    end: Option<u64>,
    code: BTreeMap<u64, Decoded>,
    leaders: BTreeSet<u64>,
    /// Indirect jump address -> table that was proven for it.
    tables: HashMap<u64, jumptable::Table>,
    incomplete: Vec<Incomplete>,
    over_budget: bool,
}

impl Builder<'_> {
    fn internal(&self, t: u64) -> bool {
        match self.end {
            Some(e) => t >= self.entry && t < e,
            None => {
                t == self.entry
                    || (t > self.entry
                        && t - self.entry < self.cfg.unknown_extent_limit
                        && self.bin.is_executable(t)
                        && self.ft.get(t).is_none())
            }
        }
    }

    fn note(&mut self, i: Incomplete) {
        if !self.incomplete.contains(&i) {
            self.incomplete.push(i);
        }
    }

    /// Decode along control flow from `start`, recording every instruction reached.
    fn descend(&mut self, start: u64, record_problems: bool) {
        let mut work = vec![start];
        while let Some(mut addr) = work.pop() {
            // address and target of the call that is the previous instruction on this path
            let mut after_call: Option<(u64, Target)> = None;
            loop {
                if self.code.contains_key(&addr) {
                    break;
                }
                if self.code.len() >= self.cfg.max_instructions {
                    self.over_budget = true;
                    return;
                }
                if let Some(e) = self.end
                    && addr >= e
                {
                    // A call that is the last instruction of the function does not by itself
                    // prove that the callee never returns. Only a callee that is *known* not to
                    // return (see `callgraph::is_known_noreturn_import`) ends the path cleanly;
                    // any other terminal call keeps an unknown exit and makes the graph partial.
                    if record_problems {
                        match &after_call {
                            None => self.note(Incomplete::FallsOffEnd { at: addr }),
                            Some((at, target)) => {
                                if !self.call_is_known_noreturn(target) {
                                    self.note(Incomplete::TerminalCallMayReturn { at: *at });
                                }
                            }
                        }
                    }
                    break;
                }
                let Ok(bytes) = self.bin.code_bytes(Va(addr), 15) else {
                    if record_problems {
                        self.note(Incomplete::InvalidInstruction { at: addr });
                    }
                    break;
                };
                let insn = decode_one(bytes, addr);
                if insn.is_invalid() {
                    if record_problems {
                        self.note(Incomplete::InvalidInstruction { at: addr });
                    }
                    break;
                }
                let next = insn.next_address();
                let flow = insn.flow.clone();
                self.code.insert(addr, Decoded { insn });
                match flow {
                    Flow::Jump(Target::Direct(t)) => {
                        if self.internal(t) {
                            self.leaders.insert(t);
                            work.push(t);
                        }
                        break;
                    }
                    Flow::Jump(_) | Flow::Return | Flow::Halt => break,
                    Flow::CondJump(Target::Direct(t)) => {
                        if self.internal(t) {
                            self.leaders.insert(t);
                            work.push(t);
                        }
                        self.leaders.insert(next);
                        after_call = None;
                        addr = next;
                    }
                    Flow::CondJump(_) | Flow::Invalid => break,
                    Flow::Call(t) => {
                        after_call = Some((addr, t));
                        addr = next;
                    }
                    Flow::Next => {
                        after_call = None;
                        addr = next;
                    }
                }
            }
        }
    }

    /// True only when the call's target is a direct call to an imported function that is
    /// documented never to return (`abort`, `__cxa_throw`, ...). Nothing is inferred from the
    /// position of the call.
    fn call_is_known_noreturn(&self, target: &Target) -> bool {
        let Target::Direct(t) = target else {
            return false;
        };
        crate::callgraph::stub_import(self.bin, *t)
            .is_some_and(|n| crate::callgraph::is_known_noreturn_import(&n))
    }

    /// Partition the decoded instructions into blocks and connect them.
    fn partition(&self) -> Cfg {
        let addrs: Vec<u64> = self.code.keys().copied().collect();
        let mut starts: BTreeSet<u64> = self
            .leaders
            .iter()
            .copied()
            .filter(|a| self.code.contains_key(a))
            .collect();
        if self.code.contains_key(&self.entry) {
            starts.insert(self.entry);
        }
        let mut prev_end: Option<u64> = None;
        let mut prev_term = true;
        for a in &addrs {
            let d = &self.code[a];
            if prev_term || prev_end != Some(*a) {
                starts.insert(*a);
            }
            prev_end = Some(d.insn.next_address());
            prev_term = is_block_end(&d.insn);
        }
        let ordered: Vec<u64> = starts.iter().copied().collect();
        let (irs, mut stats) = {
            let refs: Vec<&rustone_disasm::Insn> =
                addrs.iter().map(|a| &self.code[a].insn).collect();
            lift_all(refs)
        };
        stats.invalid = 0;
        let mut insns: Vec<IrInsn> = irs;
        let index: HashMap<u64, usize> = addrs.iter().enumerate().map(|(i, a)| (*a, i)).collect();
        let mut blocks: Vec<Block> = Vec::new();
        for (bi, &s) in ordered.iter().enumerate() {
            let mut i = index[&s];
            let first = i;
            let limit = ordered.get(bi + 1).copied().unwrap_or(u64::MAX);
            let mut end = s;
            loop {
                let a = addrs[i];
                if a >= limit {
                    break;
                }
                let d = &self.code[&a];
                end = d.insn.next_address();
                i += 1;
                if is_block_end(&d.insn) || i >= addrs.len() || addrs[i] != end {
                    break;
                }
            }
            blocks.push(Block {
                id: BlockId(bi as u32),
                start: s,
                end,
                first: first as u32,
                count: (i - first) as u32,
                reachable: false,
            });
        }
        // `insns` is already in address order and blocks are contiguous in it
        let _ = &mut insns;
        let block_at = |a: u64| -> Option<BlockId> {
            let i = blocks.partition_point(|b| b.start <= a);
            let b = blocks.get(i.checked_sub(1)?)?;
            (b.start == a).then_some(b.id)
        };
        let mut edges: Vec<Edge> = Vec::new();
        for b in &blocks {
            let last_addr = addrs[(b.first + b.count - 1) as usize];
            let last = &self.code[&last_addr].insn;
            let next = last.next_address();
            let fall = |kind: EdgeKind, edges: &mut Vec<Edge>| match block_at(next) {
                Some(t) => edges.push(Edge {
                    from: b.id,
                    to: Some(t),
                    target: Some(next),
                    kind,
                    origin: EdgeOrigin::Instruction,
                }),
                None => edges.push(Edge {
                    from: b.id,
                    to: None,
                    target: Some(next),
                    kind: EdgeKind::Unresolved,
                    origin: EdgeOrigin::None,
                }),
            };
            match &last.flow {
                Flow::Jump(Target::Direct(t)) => {
                    if self.internal(*t) {
                        match block_at(*t) {
                            Some(to) => edges.push(Edge {
                                from: b.id,
                                to: Some(to),
                                target: Some(*t),
                                kind: EdgeKind::Jump,
                                origin: EdgeOrigin::Instruction,
                            }),
                            None => edges.push(Edge {
                                from: b.id,
                                to: None,
                                target: Some(*t),
                                kind: EdgeKind::Unresolved,
                                origin: EdgeOrigin::None,
                            }),
                        }
                    } else {
                        edges.push(Edge {
                            from: b.id,
                            to: None,
                            target: Some(*t),
                            kind: EdgeKind::TailCall,
                            origin: EdgeOrigin::Instruction,
                        });
                    }
                }
                Flow::Jump(_) => {
                    if let Some(tab) = self.tables.get(&last_addr) {
                        for (j, t) in tab.targets.iter().enumerate() {
                            edges.push(Edge {
                                from: b.id,
                                to: block_at(*t),
                                target: Some(*t),
                                kind: EdgeKind::Indirect,
                                origin: EdgeOrigin::JumpTable {
                                    table: tab.addr,
                                    index: j as u32,
                                },
                            });
                        }
                    } else {
                        edges.push(Edge {
                            from: b.id,
                            to: None,
                            target: None,
                            kind: EdgeKind::Unresolved,
                            origin: EdgeOrigin::None,
                        });
                    }
                }
                Flow::CondJump(Target::Direct(t)) => {
                    if self.internal(*t) {
                        edges.push(Edge {
                            from: b.id,
                            to: block_at(*t),
                            target: Some(*t),
                            kind: EdgeKind::ConditionalTrue,
                            origin: EdgeOrigin::Instruction,
                        });
                    } else {
                        edges.push(Edge {
                            from: b.id,
                            to: None,
                            target: Some(*t),
                            kind: EdgeKind::TailCall,
                            origin: EdgeOrigin::Instruction,
                        });
                    }
                    fall(EdgeKind::ConditionalFalse, &mut edges);
                }
                Flow::CondJump(_) => edges.push(Edge {
                    from: b.id,
                    to: None,
                    target: None,
                    kind: EdgeKind::Unresolved,
                    origin: EdgeOrigin::None,
                }),
                Flow::Return | Flow::Halt | Flow::Invalid => {}
                Flow::Call(_) | Flow::Next => {
                    let leaves = self.end.is_some_and(|e| next >= e);
                    if !leaves {
                        fall(EdgeKind::Fallthrough, &mut edges);
                    }
                }
            }
        }
        Cfg {
            entry: self.entry,
            end: self.end,
            blocks,
            edges,
            insns,
            completeness: Completeness::default(),
            lift: stats,
        }
    }
}

fn is_block_end(i: &rustone_disasm::Insn) -> bool {
    matches!(
        i.flow,
        Flow::Jump(_) | Flow::Return | Flow::Halt | Flow::CondJump(_) | Flow::Invalid
    )
}

fn reachable(cfg: &mut Cfg) {
    if cfg.blocks.is_empty() {
        return;
    }
    let succ = cfg.successors();
    let Some(entry) = cfg.block_at(cfg.entry).map(|b| b.id) else {
        return;
    };
    let mut stack = vec![entry];
    while let Some(b) = stack.pop() {
        if cfg.blocks[b.0 as usize].reachable {
            continue;
        }
        cfg.blocks[b.0 as usize].reachable = true;
        stack.extend(succ[b.0 as usize].iter().copied());
    }
}

/// Build the CFG of the function that starts at `entry`.
///
/// The extent comes from `ft` when it knows one. A function with no known extent (a candidate, or
/// an address the table does not list) is explored as far as control flow goes, bounded by
/// [`CfgConfig::unknown_extent_limit`], and the result says so.
pub fn build_cfg(bin: &Binary, ft: &FunctionTable, entry: u64, config: &CfgConfig) -> Cfg {
    let end = ft.get(entry).and_then(|f| f.end());
    let mut b = Builder {
        bin,
        ft,
        cfg: config,
        entry,
        end,
        code: BTreeMap::new(),
        leaders: BTreeSet::new(),
        tables: HashMap::new(),
        incomplete: Vec::new(),
        over_budget: false,
    };
    if !bin.is_executable(entry) {
        b.note(Incomplete::EntryNotExecutable);
        return Cfg {
            entry,
            end,
            blocks: vec![],
            edges: vec![],
            insns: vec![],
            completeness: Completeness {
                reasons: b.incomplete,
            },
            lift: Default::default(),
        };
    }
    if end.is_none() {
        b.note(Incomplete::UnknownExtent);
    }
    b.leaders.insert(entry);
    b.descend(entry, true);

    // prove jump tables, then follow the new targets; repeat until nothing new appears
    let mut cfg = b.partition();
    for _ in 0..8 {
        let mut progressed = false;
        let unresolved: Vec<(BlockId, u64)> = cfg
            .blocks
            .iter()
            .filter_map(|blk| {
                let last = &cfg.block_insns(blk)[blk.count as usize - 1];
                matches!(last.ops.last(), Some(Op::JumpIndirect { .. }))
                    .then_some((blk.id, last.address))
            })
            .filter(|(_, a)| !b.tables.contains_key(a))
            .collect();
        for (blk, at) in unresolved {
            let internal = |t: u64| b.internal(t);
            if let Some(t) =
                jumptable::resolve(bin, &cfg, blk, &internal, config.max_jump_table_entries)
            {
                for x in &t.targets {
                    b.leaders.insert(*x);
                }
                let targets = t.targets.clone();
                b.tables.insert(at, t);
                for x in targets {
                    b.descend(x, true);
                }
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
        cfg = b.partition();
    }

    // code inside a known extent that nothing above reached (landing pads, cold paths)
    if let Some(e) = end {
        let mut a = entry;
        while a < e && !b.over_budget {
            if let Some(d) = b.code.get(&a) {
                a = d.insn.next_address();
                continue;
            }
            let Ok(bytes) = bin.code_bytes(Va(a), 15) else {
                break;
            };
            let insn = decode_one(bytes, a);
            if insn.is_invalid() {
                a += 1;
                continue;
            }
            if matches!(insn.class, InsnClass::Nop)
                || (insn.class == InsnClass::Trap && insn.mnemonic == "int3")
            {
                a = insn.next_address();
                continue;
            }
            b.leaders.insert(a);
            b.descend(a, false);
            if !b.code.contains_key(&a) {
                a += 1;
            }
        }
    }
    let mut cfg = b.partition();
    reachable(&mut cfg);
    if cfg.blocks.len() > config.max_blocks {
        b.over_budget = true;
    }

    let mut reasons = std::mem::take(&mut b.incomplete);
    for blk in &cfg.blocks {
        if !blk.reachable {
            continue;
        }
        let last = &cfg.block_insns(blk)[blk.count as usize - 1];
        if matches!(last.ops.last(), Some(Op::JumpIndirect { .. }))
            && cfg.succs(blk.id).all(|e| e.kind == EdgeKind::Unresolved)
        {
            reasons.push(Incomplete::UnresolvedIndirectJump { at: last.address });
        }
    }
    let unreachable = cfg.blocks.iter().filter(|b| !b.reachable).count() as u32;
    if unreachable > 0 {
        reasons.push(Incomplete::UnreachableCode {
            blocks: unreachable,
        });
    }
    if cfg.lift.unknown > 0 {
        reasons.push(Incomplete::UnmodelledInstructions {
            count: cfg.lift.unknown,
        });
    }
    if b.over_budget {
        reasons.push(Incomplete::BudgetExceeded);
    }
    cfg.completeness = Completeness { reasons };
    cfg
}
