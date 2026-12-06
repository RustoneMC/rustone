use rustone_ir::IrInsn;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct BlockId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Fallthrough,
    ConditionalTrue,
    ConditionalFalse,
    Jump,
    TailCall,
    Indirect,
    /// Never produced in this version: landing pads are not linked to the code that can throw.
    Exception,
    Unresolved,
}

/// Where an edge comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeOrigin {
    /// Read off the terminating instruction (or the fall-through address after it).
    Instruction,
    /// One entry of a proven jump table.
    JumpTable { table: u64, index: u32 },
    /// The instruction could not be followed.
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edge {
    pub from: BlockId,
    /// `None` when the edge leaves the function or has no known destination.
    pub to: Option<BlockId>,
    /// Destination address when known (always set for tail calls and jump-table entries).
    pub target: Option<u64>,
    pub kind: EdgeKind,
    pub origin: EdgeOrigin,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Block {
    pub id: BlockId,
    pub start: u64,
    /// Exclusive end.
    pub end: u64,
    /// Range into [`Cfg::insns`].
    pub first: u32,
    pub count: u32,
    /// Reachable from the entry along modelled edges.
    pub reachable: bool,
}

/// Why a graph is partial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum Incomplete {
    /// An indirect jump with no proven table.
    UnresolvedIndirectJump { at: u64 },
    /// Bytes that do not decode were reached.
    InvalidInstruction { at: u64 },
    /// Control flows past the end of the function into other code.
    FallsOffEnd { at: u64 },
    /// The last instruction of the function is a call that is not to a callee known never to
    /// return: control may continue into whatever follows the function. A terminal call is *not*
    /// assumed to be `noreturn`.
    TerminalCallMayReturn { at: u64 },
    /// The function's extent is unknown (a candidate): blocks past a guess may belong elsewhere.
    UnknownExtent,
    /// Decoding or block budget exhausted.
    BudgetExceeded,
    /// Code in the function that no modelled edge reaches (typically landing pads).
    UnreachableCode { blocks: u32 },
    /// Instructions without a modelled meaning (see the IR); the graph is right, dataflow is not.
    UnmodelledInstructions { count: u32 },
    /// Entry is not executable code.
    EntryNotExecutable,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Completeness {
    pub reasons: Vec<Incomplete>,
}

impl Completeness {
    /// Control flow is fully resolved: no unresolved jump, invalid code, overrun or budget limit.
    /// Unreachable code and unmodelled instructions do not make the *graph* partial.
    pub fn is_complete(&self) -> bool {
        !self.reasons.iter().any(|r| {
            !matches!(
                r,
                Incomplete::UnreachableCode { .. } | Incomplete::UnmodelledInstructions { .. }
            )
        })
    }
}

/// A call through a vtable slot found in a function: `call [reg+disp]` whose `reg` was loaded from
/// `[this_like + 0]`. The slot is `disp / 8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtualCall {
    pub at: u64,
    pub slot_offset: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    pub entry: u64,
    /// Known end of the function (exclusive), if any.
    pub end: Option<u64>,
    /// Sorted by address; block ids are indices.
    pub blocks: Vec<Block>,
    pub edges: Vec<Edge>,
    /// All lifted instructions, grouped by block, in address order within a block.
    pub insns: Vec<IrInsn>,
    pub completeness: Completeness,
    pub lift: rustone_ir::LiftStats,
}

impl Cfg {
    pub fn block_at(&self, addr: u64) -> Option<&Block> {
        let i = self.blocks.partition_point(|b| b.start <= addr);
        self.blocks.get(i.checked_sub(1)?).filter(|b| addr < b.end)
    }
    pub fn block_insns(&self, b: &Block) -> &[IrInsn] {
        &self.insns[b.first as usize..(b.first + b.count) as usize]
    }
    pub fn succs(&self, b: BlockId) -> impl Iterator<Item = &Edge> {
        self.edges.iter().filter(move |e| e.from == b)
    }
    pub fn preds(&self, b: BlockId) -> impl Iterator<Item = &Edge> {
        self.edges.iter().filter(move |e| e.to == Some(b))
    }
    /// Internal successors (edges that stay inside the function).
    pub fn successors(&self) -> Vec<Vec<BlockId>> {
        let mut v = vec![Vec::new(); self.blocks.len()];
        for e in &self.edges {
            if let Some(t) = e.to {
                v[e.from.0 as usize].push(t);
            }
        }
        v
    }
    pub fn predecessors(&self) -> Vec<Vec<BlockId>> {
        let mut v = vec![Vec::new(); self.blocks.len()];
        for e in &self.edges {
            if let Some(t) = e.to {
                v[t.0 as usize].push(e.from);
            }
        }
        v
    }
    /// Blocks that end the function: return, trap, tail call, unresolved jump, or no successor.
    pub fn exit_blocks(&self) -> Vec<BlockId> {
        let succ = self.successors();
        self.blocks
            .iter()
            .filter(|b| succ[b.id.0 as usize].is_empty())
            .map(|b| b.id)
            .collect()
    }
    pub fn tail_calls(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self
            .edges
            .iter()
            .filter(|e| e.kind == EdgeKind::TailCall)
            .filter_map(|e| e.target)
            .collect();
        v.sort_unstable();
        v.dedup();
        v
    }
    /// Direct call targets in instruction order.
    pub fn direct_calls(&self) -> Vec<u64> {
        self.insns
            .iter()
            .flat_map(|i| i.ops.iter())
            .filter_map(|o| match o {
                rustone_ir::Op::Call {
                    target: rustone_ir::CallTarget::Direct(t),
                } => Some(*t),
                _ => None,
            })
            .collect()
    }
    /// Calls through a register or memory (virtual calls, function pointers, GOT imports).
    pub fn indirect_calls(&self) -> Vec<(u64, rustone_ir::CallTarget)> {
        self.insns
            .iter()
            .flat_map(|i| i.ops.iter().map(move |o| (i.address, o)))
            .filter_map(|(a, o)| match o {
                rustone_ir::Op::Call { target }
                    if !matches!(target, rustone_ir::CallTarget::Direct(_)) =>
                {
                    Some((a, *target))
                }
                _ => None,
            })
            .collect()
    }
}
