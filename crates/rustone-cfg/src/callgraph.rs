use std::collections::{BTreeMap, HashMap, VecDeque};

use rustone_binary::Binary;
use rustone_core::Va;
use rustone_disasm::{Flow, Target, decode_one};
use rustone_functions::FunctionTable;
use rustone_xrefs::{XrefIndex, XrefKind};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum CallEdgeKind {
    /// `call` to a function start.
    Direct = 0,
    /// `jmp` (or conditional `jmp`) from one function to the start of another.
    Tail = 1,
    /// `call`/`jmp` to a thunk: the edge is to the thunk, and a [`CallEdgeKind::ThunkTarget`]
    /// edge leads on from the thunk.
    ToThunk = 2,
    /// Edge from a thunk to the function it jumps to.
    ThunkTarget = 3,
    /// Call or jump to an imported function, through a PLT stub or a GOT slot.
    Import = 4,
    /// `call` to an address in the middle of a function (not a function start).
    Interior = 5,
}

impl CallEdgeKind {
    fn from_u8(v: u8) -> CallEdgeKind {
        match v {
            0 => Self::Direct,
            1 => Self::Tail,
            2 => Self::ToThunk,
            3 => Self::ThunkTarget,
            4 => Self::Import,
            _ => Self::Interior,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    Callers,
    Callees,
}

/// A neighbouring node with the number of call sites that produce the edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Neighbour {
    /// Function start, or `None` for an import.
    pub address: Option<u64>,
    /// Import name (for imports) .
    pub import: Option<String>,
    pub kind: CallEdgeKind,
    pub sites: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraphStats {
    pub functions: u32,
    pub imports: u32,
    pub edges: u32,
    pub call_sites: u64,
    pub direct: u32,
    pub tail: u32,
    pub thunk_edges: u32,
    pub import_edges: u32,
    pub interior: u32,
    /// Call/jump instructions whose target is in no function and is not an import.
    pub unresolved_sites: u64,
    /// Calls and jumps through a register or a non-GOT memory operand are *not* in the graph
    /// (they need per-function analysis: `Cfg::indirect_calls`).
    pub note: String,
}

/// Compressed sparse rows of `(neighbour, kind, sites)`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Csr {
    offsets: Vec<u32>,
    to: Vec<u32>,
    kind: Vec<u8>,
    sites: Vec<u32>,
}

impl Csr {
    fn build(n: usize, mut edges: Vec<(u32, u32, u8, u32)>) -> Csr {
        edges.sort_unstable();
        let mut offsets = vec![0u32; n + 1];
        for e in &edges {
            offsets[e.0 as usize + 1] += 1;
        }
        for i in 0..n {
            offsets[i + 1] += offsets[i];
        }
        Csr {
            offsets,
            to: edges.iter().map(|e| e.1).collect(),
            kind: edges.iter().map(|e| e.2).collect(),
            sites: edges.iter().map(|e| e.3).collect(),
        }
    }
    fn row(&self, v: usize) -> std::ops::Range<usize> {
        if v + 1 >= self.offsets.len() {
            return 0..0;
        }
        self.offsets[v] as usize..self.offsets[v + 1] as usize
    }
}

/// The call graph of a whole executable. Nodes are function starts (ids = position in the
/// function table at build time) followed by imported function names. Memory is a few bytes per
/// edge: it is not a graph of objects.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallGraph {
    starts: Vec<u64>,
    imports: Vec<String>,
    fwd: Csr,
    rev: Csr,
    pub stats: CallGraphStats,
}

/// Imports documented never to return to their caller. The list is deliberately short: libc and
/// libstdc++/libc++abi functions whose contract is `noreturn`. A name not listed is *unknown*, not
/// "returns".
pub(crate) fn is_known_noreturn_import(name: &str) -> bool {
    let name = name.split('@').next().unwrap_or(name);
    matches!(
        name,
        "abort"
            | "exit"
            | "_exit"
            | "_Exit"
            | "quick_exit"
            | "__assert_fail"
            | "__stack_chk_fail"
            | "__chk_fail"
            | "__fortify_fail"
            | "__cxa_throw"
            | "__cxa_rethrow"
            | "__cxa_bad_cast"
            | "__cxa_bad_typeid"
            | "__cxa_throw_bad_array_new_length"
            | "_Unwind_Resume"
            | "_ZSt9terminatev"
            | "pthread_exit"
            | "longjmp"
            | "__longjmp_chk"
            | "siglongjmp"
    ) || name.starts_with("_ZSt19__throw_")
        || name.starts_with("_ZSt20__throw_")
        || name.starts_with("_ZSt21__throw_")
        || name.starts_with("_ZSt24__throw_")
        || name.starts_with("_ZNSt3__120__throw_")
        || name.starts_with("_ZNSt3__119__throw_")
}

/// Name of the import a PLT stub (or any `jmp [slot]`) leads to.
pub(crate) fn stub_import(bin: &Binary, addr: u64) -> Option<String> {
    let bytes = bin.code_bytes(Va(addr), 15).ok()?;
    let mut i = decode_one(bytes, addr);
    if i.mnemonic == "endbr64" {
        let n = i.next_address();
        i = decode_one(bin.code_bytes(Va(n), 15).ok()?, n);
    }
    if i.mnemonic == "bnd" {
        return None;
    }
    let Flow::Jump(Target::IndirectMemory(m)) = &i.flow else {
        return None;
    };
    let slot = m.rip_target?;
    let r = bin.reloc_at(slot)?;
    bin.dynsym_name(r.sym).map(str::to_string)
}

impl CallGraph {
    pub fn build(bin: &Binary, ft: &FunctionTable, xrefs: &XrefIndex) -> CallGraph {
        let n = ft.functions.len();
        let starts: Vec<u64> = ft.functions.iter().map(|f| f.start).collect();
        let mut import_ids: HashMap<String, u32> = HashMap::new();
        let mut imports: Vec<String> = Vec::new();
        let mut stub_cache: HashMap<u64, Option<String>> = HashMap::new();
        let mut agg: BTreeMap<(u32, u32, u8), u32> = BTreeMap::new();
        let mut st = CallGraphStats {
            functions: n as u32,
            ..Default::default()
        };
        let mut import_node = |name: String, imports: &mut Vec<String>| -> u32 {
            let next = imports.len() as u32;
            let id = *import_ids.entry(name.clone()).or_insert_with(|| {
                imports.push(name);
                next
            });
            n as u32 + id
        };
        for x in xrefs.iter() {
            if !matches!(
                x.kind,
                XrefKind::Call
                    | XrefKind::Jump
                    | XrefKind::CondJump
                    | XrefKind::IndirectThroughMemory
            ) {
                continue;
            }
            let Some(src) = ft.containing(x.from) else {
                continue;
            };
            let Ok(s) = starts.binary_search(&src.function.start) else {
                continue;
            };
            let is_call = x.kind == XrefKind::Call;
            st.call_sites += 1;
            if x.kind == XrefKind::IndirectThroughMemory {
                // `call/jmp [rip+slot]`: an import when the slot is relocated against a symbol
                if let Some(r) = bin.reloc_at(x.to)
                    && let Some(name) = bin.dynsym_name(r.sym)
                {
                    let id = import_node(name.to_string(), &mut imports);
                    *agg.entry((s as u32, id, CallEdgeKind::Import as u8))
                        .or_default() += 1;
                }
                continue;
            }
            // a branch that stays inside its own function is control flow, not a call
            let own_start = src.function.start;
            if !is_call
                && ft
                    .containing(x.to)
                    .is_some_and(|c| c.function.start == own_start)
            {
                continue;
            }
            if let Ok(t) = starts.binary_search(&x.to) {
                let kind = if ft.thunk(x.to).is_some() {
                    CallEdgeKind::ToThunk
                } else if is_call {
                    CallEdgeKind::Direct
                } else {
                    CallEdgeKind::Tail
                };
                *agg.entry((s as u32, t as u32, kind as u8)).or_default() += 1;
                continue;
            }
            // PLT stub?
            let in_plt = bin
                .section_at(x.to)
                .is_some_and(|sec| sec.name.starts_with(".plt"));
            if in_plt {
                let name = stub_cache
                    .entry(x.to)
                    .or_insert_with(|| stub_import(bin, x.to))
                    .clone();
                if let Some(name) = name {
                    let id = import_node(name, &mut imports);
                    *agg.entry((s as u32, id, CallEdgeKind::Import as u8))
                        .or_default() += 1;
                    continue;
                }
            }
            if let Some(c) = ft.containing(x.to)
                && c.exact
                && let Ok(t) = starts.binary_search(&c.function.start)
            {
                *agg.entry((s as u32, t as u32, CallEdgeKind::Interior as u8))
                    .or_default() += 1;
                continue;
            }
            st.unresolved_sites += 1;
        }
        // thunks lead on to their targets
        for th in &ft.thunks {
            if let (Ok(a), Some(t)) = (starts.binary_search(&th.address), th.target) {
                if let Ok(b) = starts.binary_search(&t) {
                    *agg.entry((a as u32, b as u32, CallEdgeKind::ThunkTarget as u8))
                        .or_default() += 1;
                } else if let Some(name) = stub_import(bin, t) {
                    let id = import_node(name, &mut imports);
                    *agg.entry((a as u32, id, CallEdgeKind::Import as u8))
                        .or_default() += 1;
                }
            }
        }
        let total = n + imports.len();
        let edges: Vec<(u32, u32, u8, u32)> =
            agg.iter().map(|(k, v)| (k.0, k.1, k.2, *v)).collect();
        let redges: Vec<(u32, u32, u8, u32)> = edges.iter().map(|e| (e.1, e.0, e.2, e.3)).collect();
        for e in &edges {
            match CallEdgeKind::from_u8(e.2) {
                CallEdgeKind::Direct => st.direct += 1,
                CallEdgeKind::Tail => st.tail += 1,
                CallEdgeKind::ToThunk | CallEdgeKind::ThunkTarget => st.thunk_edges += 1,
                CallEdgeKind::Import => st.import_edges += 1,
                CallEdgeKind::Interior => st.interior += 1,
            }
        }
        st.edges = edges.len() as u32;
        st.imports = imports.len() as u32;
        st.note = "calls and jumps through a register or a non-GOT memory operand (virtual calls, function pointers) are not edges of this graph; use `binary cfg`/`callees --indirect` per function".into();
        CallGraph {
            starts,
            imports,
            fwd: Csr::build(total, edges),
            rev: Csr::build(total, redges),
            stats: st,
        }
    }

    pub fn node_of(&self, addr: u64) -> Option<usize> {
        self.starts.binary_search(&addr).ok()
    }

    pub fn len(&self) -> usize {
        self.starts.len()
    }
    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    fn neighbour(&self, c: &Csr, i: usize) -> Neighbour {
        let t = c.to[i] as usize;
        let (address, import) = if t < self.starts.len() {
            (Some(self.starts[t]), None)
        } else {
            (None, self.imports.get(t - self.starts.len()).cloned())
        };
        Neighbour {
            address,
            import,
            kind: CallEdgeKind::from_u8(c.kind[i]),
            sites: c.sites[i],
        }
    }

    fn neighbours(&self, addr: u64, dir: Direction) -> Vec<Neighbour> {
        let Some(v) = self.node_of(addr) else {
            return vec![];
        };
        let c = match dir {
            Direction::Callees => &self.fwd,
            Direction::Callers => &self.rev,
        };
        c.row(v).map(|i| self.neighbour(c, i)).collect()
    }

    pub fn callees(&self, addr: u64) -> Vec<Neighbour> {
        self.neighbours(addr, Direction::Callees)
    }
    pub fn callers(&self, addr: u64) -> Vec<Neighbour> {
        self.neighbours(addr, Direction::Callers)
    }

    /// Functions reachable from `from` within `max_depth` edges, with their shortest distance.
    pub fn reachable(&self, from: u64, max_depth: u32, dir: Direction) -> Vec<(u64, u32)> {
        let Some(s) = self.node_of(from) else {
            return vec![];
        };
        let c = match dir {
            Direction::Callees => &self.fwd,
            Direction::Callers => &self.rev,
        };
        let mut dist: HashMap<usize, u32> = HashMap::new();
        dist.insert(s, 0);
        let mut q = VecDeque::from([s]);
        while let Some(v) = q.pop_front() {
            let d = dist[&v];
            if d >= max_depth {
                continue;
            }
            for i in c.row(v) {
                let w = c.to[i] as usize;
                if w < self.starts.len() && !dist.contains_key(&w) {
                    dist.insert(w, d + 1);
                    q.push_back(w);
                }
            }
        }
        let mut out: Vec<(u64, u32)> = dist.into_iter().map(|(v, d)| (self.starts[v], d)).collect();
        out.sort_by_key(|x| (x.1, x.0));
        out
    }

    /// Simple paths from `from` to `to` of at most `max_depth` edges, shortest first, at most
    /// `max_paths` of them. Search is bounded: `truncated` says whether a limit cut it short.
    pub fn chains(
        &self,
        from: u64,
        to: u64,
        max_depth: u32,
        max_paths: usize,
    ) -> (Vec<Vec<u64>>, bool) {
        let (Some(s), Some(t)) = (self.node_of(from), self.node_of(to)) else {
            return (vec![], false);
        };
        // distance to `t` prunes the depth-first search
        let mut back: HashMap<usize, u32> = HashMap::new();
        back.insert(t, 0);
        let mut q = VecDeque::from([t]);
        while let Some(v) = q.pop_front() {
            let d = back[&v];
            if d >= max_depth {
                continue;
            }
            for i in self.rev.row(v) {
                let w = self.rev.to[i] as usize;
                if w < self.starts.len() && !back.contains_key(&w) {
                    back.insert(w, d + 1);
                    q.push_back(w);
                }
            }
        }
        struct Search<'a> {
            g: &'a CallGraph,
            back: &'a HashMap<usize, u32>,
            t: usize,
            max_depth: u32,
            max_paths: usize,
            path: Vec<usize>,
            out: Vec<Vec<usize>>,
            truncated: bool,
            budget: usize,
        }
        impl Search<'_> {
            fn run(&mut self) {
                let v = *self.path.last().unwrap_or(&self.t);
                if v == self.t && self.path.len() > 1 {
                    self.out.push(self.path.clone());
                    return;
                }
                if self.budget == 0 || self.out.len() >= self.max_paths {
                    self.truncated = true;
                    return;
                }
                self.budget -= 1;
                let used = self.path.len() as u32 - 1;
                for i in self.g.fwd.row(v) {
                    let w = self.g.fwd.to[i] as usize;
                    if w >= self.g.starts.len() || self.path.contains(&w) {
                        continue;
                    }
                    if let Some(d) = self.back.get(&w)
                        && used + 1 + d <= self.max_depth
                    {
                        self.path.push(w);
                        self.run();
                        self.path.pop();
                    }
                }
            }
        }
        if s == t {
            return (vec![vec![from]], false);
        }
        let mut search = Search {
            g: self,
            back: &back,
            t,
            max_depth,
            max_paths,
            path: vec![s],
            out: Vec::new(),
            truncated: false,
            budget: 200_000,
        };
        search.run();
        let (mut out, truncated) = (search.out, search.truncated);
        out.sort_by_key(Vec::len);
        (
            out.into_iter()
                .map(|p| p.into_iter().map(|v| self.starts[v]).collect())
                .collect(),
            truncated,
        )
    }

    /// Edges within `depth` of `root` in the given direction.
    pub fn subgraph(&self, root: u64, depth: u32, dir: Direction) -> Vec<(u64, Neighbour)> {
        let nodes = self.reachable(root, depth, dir);
        let mut out = Vec::new();
        for (a, d) in nodes {
            if d >= depth {
                continue;
            }
            for nb in self.neighbours(a, dir) {
                out.push((a, nb));
            }
        }
        out
    }

    /// Strongly connected components of more than one function (mutual recursion), or a function
    /// that calls itself. Iterative Tarjan over the function nodes.
    pub fn sccs(&self) -> Vec<Vec<u64>> {
        let n = self.starts.len();
        let mut index = vec![u32::MAX; n];
        let mut low = vec![0u32; n];
        let mut on = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        let mut next = 0u32;
        let mut out = Vec::new();
        for root in 0..n {
            if index[root] != u32::MAX {
                continue;
            }
            let mut call: Vec<(usize, usize)> = vec![(root, self.fwd.row(root).start)];
            index[root] = next;
            low[root] = next;
            next += 1;
            stack.push(root);
            on[root] = true;
            while let Some(&mut (v, ref mut i)) = call.last_mut() {
                if *i < self.fwd.row(v).end {
                    let w = self.fwd.to[*i] as usize;
                    *i += 1;
                    if w >= n {
                        continue;
                    }
                    if index[w] == u32::MAX {
                        index[w] = next;
                        low[w] = next;
                        next += 1;
                        stack.push(w);
                        on[w] = true;
                        call.push((w, self.fwd.row(w).start));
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
                            comp.push(w);
                            if w == v {
                                break;
                            }
                        }
                        let self_call = comp.len() == 1
                            && self.fwd.row(v).any(|i| self.fwd.to[i] as usize == v);
                        if comp.len() > 1 || self_call {
                            let mut c: Vec<u64> =
                                comp.into_iter().map(|w| self.starts[w]).collect();
                            c.sort_unstable();
                            out.push(c);
                        }
                    }
                }
            }
        }
        out.sort_by(|a, b| b.len().cmp(&a.len()).then(a.cmp(b)));
        out
    }

    /// Approximate resident size of the graph.
    pub fn memory_bytes(&self) -> usize {
        let c = |c: &Csr| c.offsets.len() * 4 + c.to.len() * 4 + c.kind.len() + c.sites.len() * 4;
        self.starts.len() * 8 + c(&self.fwd) + c(&self.rev)
    }
}
