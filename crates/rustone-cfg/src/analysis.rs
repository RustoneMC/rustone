use serde::{Deserialize, Serialize};

use crate::model::{BlockId, Cfg, Edge, EdgeKind, VirtualCall};
use rustone_ir::{CallTarget, Dst, Op, RegBase};

/// A natural loop: the blocks that can reach a back edge's source without passing its header.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Loop {
    pub header: BlockId,
    /// Sorted, includes the header.
    pub blocks: Vec<BlockId>,
    /// Sources of the back edges into the header.
    pub latches: Vec<BlockId>,
    /// 1 for an outermost loop.
    pub depth: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    /// Reachable blocks in reverse postorder (entry first).
    pub rpo: Vec<BlockId>,
    /// Immediate dominator; `None` for the entry and for unreachable blocks.
    pub idom: Vec<Option<BlockId>>,
    /// Immediate post-dominator over the graph with a virtual exit joined to every exit block;
    /// `None` when it is that virtual exit itself, or when the block cannot reach an exit
    /// (an infinite loop).
    pub ipdom: Vec<Option<BlockId>>,
    pub loops: Vec<Loop>,
    /// A retreating edge whose target does not dominate its source: the loop is irreducible.
    pub irreducible_edges: Vec<(BlockId, BlockId)>,
    /// Strongly connected components with more than one block or a self edge (members sorted).
    pub sccs: Vec<Vec<BlockId>>,
    /// `E - N + 2` over reachable blocks and the edges between them.
    pub cyclomatic_complexity: i64,
    pub reachable_blocks: u32,
    pub internal_edges: u32,
    /// Blocks that can never reach an exit.
    pub no_exit_blocks: Vec<BlockId>,
}

fn dfs_postorder(n: usize, succ: &[Vec<BlockId>], root: usize) -> Vec<usize> {
    let mut seen = vec![false; n];
    let mut post = Vec::new();
    let mut stack: Vec<(usize, usize)> = vec![(root, 0)];
    seen[root] = true;
    while let Some(&mut (v, ref mut i)) = stack.last_mut() {
        if *i < succ[v].len() {
            let w = succ[v][*i].0 as usize;
            *i += 1;
            if !seen[w] {
                seen[w] = true;
                stack.push((w, 0));
            }
        } else {
            post.push(v);
            stack.pop();
        }
    }
    post
}

/// Cooper–Harvey–Kennedy iterative dominators on a graph given by successor lists.
/// Returns idom indexed by node (usize::MAX = none) and the reverse postorder.
fn dominators(n: usize, succ: &[Vec<BlockId>], root: usize) -> (Vec<usize>, Vec<usize>) {
    let post = dfs_postorder(n, succ, root);
    let mut order = vec![usize::MAX; n];
    for (i, v) in post.iter().enumerate() {
        order[*v] = i;
    }
    let mut pred = vec![Vec::new(); n];
    for (v, s) in succ.iter().enumerate() {
        if order[v] == usize::MAX {
            continue;
        }
        for w in s {
            pred[w.0 as usize].push(v);
        }
    }
    let mut idom = vec![usize::MAX; n];
    idom[root] = root;
    let rpo: Vec<usize> = post.iter().rev().copied().collect();
    let mut changed = true;
    let mut rounds = 0;
    while changed && rounds < 1000 {
        changed = false;
        rounds += 1;
        for &v in rpo.iter().skip(1) {
            let mut new = usize::MAX;
            for &p in &pred[v] {
                if idom[p] == usize::MAX {
                    continue;
                }
                new = if new == usize::MAX {
                    p
                } else {
                    intersect(&idom, &order, p, new)
                };
            }
            if new != usize::MAX && idom[v] != new {
                idom[v] = new;
                changed = true;
            }
        }
    }
    (idom, rpo)
}

fn intersect(idom: &[usize], order: &[usize], mut a: usize, mut b: usize) -> usize {
    while a != b {
        while order[a] < order[b] {
            a = idom[a];
        }
        while order[b] < order[a] {
            b = idom[b];
        }
    }
    a
}

fn dominates(idom: &[Option<BlockId>], a: BlockId, mut b: BlockId) -> bool {
    loop {
        if a == b {
            return true;
        }
        match idom[b.0 as usize] {
            Some(p) => b = p,
            None => return false,
        }
    }
}

impl Cfg {
    /// Every analysis in this module. `O(blocks + edges)` apart from the dominator fix-point
    /// (bounded to 1000 rounds).
    pub fn analyse(&self) -> Analysis {
        let n = self.blocks.len();
        let succ_all = self.successors();
        let Some(entry) = self.block_at(self.entry).map(|b| b.id.0 as usize) else {
            return Analysis {
                rpo: vec![],
                idom: vec![None; n],
                ipdom: vec![None; n],
                loops: vec![],
                irreducible_edges: vec![],
                sccs: vec![],
                cyclomatic_complexity: 0,
                reachable_blocks: 0,
                internal_edges: 0,
                no_exit_blocks: vec![],
            };
        };
        // only the part reachable from the entry takes part
        let reach: Vec<bool> = self.blocks.iter().map(|b| b.reachable).collect();
        let succ: Vec<Vec<BlockId>> = succ_all
            .iter()
            .enumerate()
            .map(|(v, s)| {
                if reach[v] {
                    s.iter().copied().filter(|w| reach[w.0 as usize]).collect()
                } else {
                    vec![]
                }
            })
            .collect();
        let (idom_raw, rpo) = dominators(n, &succ, entry);
        let idom: Vec<Option<BlockId>> = (0..n)
            .map(|v| {
                (v != entry && idom_raw[v] != usize::MAX).then_some(BlockId(idom_raw[v] as u32))
            })
            .collect();

        // post-dominators: virtual exit = node n
        let mut rsucc: Vec<Vec<BlockId>> = vec![Vec::new(); n + 1];
        let mut exits = Vec::new();
        for v in 0..n {
            if !reach[v] {
                continue;
            }
            if succ[v].is_empty() {
                exits.push(v);
                rsucc[n].push(BlockId(v as u32));
            }
            for w in &succ[v] {
                rsucc[w.0 as usize].push(BlockId(v as u32));
            }
        }
        let (pd_raw, _) = dominators(n + 1, &rsucc, n);
        let ipdom: Vec<Option<BlockId>> = (0..n)
            .map(|v| {
                (reach[v] && pd_raw[v] != usize::MAX && pd_raw[v] != n)
                    .then_some(BlockId(pd_raw[v] as u32))
            })
            .collect();
        let no_exit_blocks: Vec<BlockId> = (0..n)
            .filter(|&v| reach[v] && pd_raw[v] == usize::MAX)
            .map(|v| BlockId(v as u32))
            .collect();

        // loops: back edges are edges whose target dominates the source
        let mut by_header: std::collections::BTreeMap<u32, (Vec<BlockId>, Vec<BlockId>)> =
            Default::default();
        let mut pos = vec![usize::MAX; n];
        for (i, v) in rpo.iter().enumerate() {
            pos[*v] = i;
        }
        let mut irreducible = Vec::new();
        for (v, s) in succ.iter().enumerate() {
            for w in s {
                let (src, dst) = (BlockId(v as u32), *w);
                if pos[v] == usize::MAX {
                    continue;
                }
                if dominates(&idom, dst, src) {
                    by_header.entry(dst.0).or_default().1.push(src);
                } else if pos[dst.0 as usize] <= pos[v] {
                    irreducible.push((src, dst));
                }
            }
        }
        let preds_all = {
            let mut p = vec![Vec::new(); n];
            for (v, s) in succ.iter().enumerate() {
                for w in s {
                    p[w.0 as usize].push(BlockId(v as u32));
                }
            }
            p
        };
        let mut loops: Vec<Loop> = Vec::new();
        for (h, (_, latches)) in &by_header {
            let header = BlockId(*h);
            let mut body = std::collections::BTreeSet::new();
            body.insert(header);
            let mut stack: Vec<BlockId> = latches.clone();
            while let Some(b) = stack.pop() {
                if body.insert(b) {
                    stack.extend(preds_all[b.0 as usize].iter().copied());
                }
            }
            let mut l = latches.clone();
            l.sort();
            l.dedup();
            loops.push(Loop {
                header,
                blocks: body.into_iter().collect(),
                latches: l,
                depth: 1,
            });
        }
        let depths: Vec<u32> = loops
            .iter()
            .map(|l| {
                1 + loops
                    .iter()
                    .filter(|o| o.header != l.header && o.blocks.binary_search(&l.header).is_ok())
                    .count() as u32
            })
            .collect();
        for (l, d) in loops.iter_mut().zip(depths) {
            l.depth = d;
        }

        // Tarjan SCC (iterative)
        let sccs = tarjan(n, &succ, &reach);
        let internal_edges: u32 = succ.iter().map(|s| s.len() as u32).sum();
        let reachable_blocks = reach.iter().filter(|r| **r).count() as u32;
        Analysis {
            rpo: rpo.iter().map(|v| BlockId(*v as u32)).collect(),
            idom,
            ipdom,
            loops,
            irreducible_edges: irreducible,
            sccs,
            cyclomatic_complexity: i64::from(internal_edges) - i64::from(reachable_blocks) + 2,
            reachable_blocks,
            internal_edges,
            no_exit_blocks,
        }
    }

    /// Calls of the form `call [r + disp]` where `r` was loaded from memory in the same block:
    /// the shape of a virtual dispatch. A pattern, not a proof: nothing here shows `[x]` is a
    /// vtable pointer.
    pub fn virtual_calls(&self) -> Vec<VirtualCall> {
        let mut out = Vec::new();
        for b in &self.blocks {
            let mut loaded: Vec<RegBase> = Vec::new();
            for i in self.block_insns(b) {
                for op in &i.ops {
                    match op {
                        Op::Load {
                            dst: Dst::Reg(r),
                            addr,
                            ..
                        } if addr.index.is_none() && addr.rip_target.is_none() => {
                            loaded.retain(|x| *x != r.base);
                            if addr.base.is_some_and(|b| b.base != RegBase::Gpr(4)) {
                                loaded.push(r.base);
                            }
                        }
                        Op::Call {
                            target: CallTarget::Memory(m),
                        } => {
                            if let Some(base) = m.base
                                && loaded.contains(&base.base)
                                && m.index.is_none()
                                && m.disp >= 0
                            {
                                out.push(VirtualCall {
                                    at: i.address,
                                    slot_offset: m.disp,
                                });
                            }
                            loaded.clear();
                        }
                        Op::Call { .. } => loaded.clear(),
                        other => {
                            let mut w = Vec::new();
                            other.regs_written(&mut w);
                            for r in w {
                                loaded.retain(|x| *x != r.base);
                            }
                        }
                    }
                }
            }
        }
        out
    }

    pub fn edge_kind_counts(&self) -> std::collections::BTreeMap<String, u32> {
        let mut m = std::collections::BTreeMap::new();
        for e in &self.edges {
            *m.entry(format!("{:?}", e.kind)).or_insert(0) += 1;
        }
        m
    }
}

fn tarjan(n: usize, succ: &[Vec<BlockId>], reach: &[bool]) -> Vec<Vec<BlockId>> {
    let mut index = vec![usize::MAX; n];
    let mut low = vec![0usize; n];
    let mut on = vec![false; n];
    let mut stack: Vec<usize> = Vec::new();
    let mut next = 0usize;
    let mut out: Vec<Vec<BlockId>> = Vec::new();
    for root in 0..n {
        if !reach[root] || index[root] != usize::MAX {
            continue;
        }
        let mut call: Vec<(usize, usize)> = vec![(root, 0)];
        index[root] = next;
        low[root] = next;
        next += 1;
        stack.push(root);
        on[root] = true;
        while let Some(&mut (v, ref mut i)) = call.last_mut() {
            if *i < succ[v].len() {
                let w = succ[v][*i].0 as usize;
                *i += 1;
                if index[w] == usize::MAX {
                    index[w] = next;
                    low[w] = next;
                    next += 1;
                    stack.push(w);
                    on[w] = true;
                    call.push((w, 0));
                } else if on[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                call.pop();
                if let Some(&(p, _)) = call.last() {
                    low[p] = low[p].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut comp = Vec::new();
                    loop {
                        let w = stack.pop().unwrap_or(v);
                        on[w] = false;
                        comp.push(BlockId(w as u32));
                        if w == v {
                            break;
                        }
                    }
                    comp.sort();
                    let self_edge = comp.len() == 1 && succ[v].contains(&BlockId(v as u32));
                    if comp.len() > 1 || self_edge {
                        out.push(comp);
                    }
                }
            }
        }
    }
    out.sort();
    out
}

#[allow(dead_code)]
fn _kinds(_: &[Edge], _: EdgeKind) {}
