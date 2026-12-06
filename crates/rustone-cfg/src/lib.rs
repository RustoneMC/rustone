//! Control-flow graphs and the call graph.
//!
//! ## What a CFG here is
//!
//! A [`Cfg`] is built for **one function** by recursive descent from its entry, never by sweeping
//! bytes: only code that control flow reaches is in the graph, plus (when the function's extent is
//! known) the leftover code inside that extent, marked **unreachable** — exception landing pads are
//! typically that, and their edges are not modelled.
//!
//! Every edge has a [`EdgeKind`] and an [`EdgeOrigin`]. Nothing is invented:
//!
//! * a direct branch gives an edge to its target;
//! * a branch leaving the function is a **tail call** (or, for a function of unknown extent, a
//!   branch to an already known function start);
//! * an indirect jump gets edges **only** if a jump table is *proven* — bounded by a comparison
//!   on the path that reaches it, with every entry landing inside the function — otherwise it is an
//!   `Unresolved` terminator and the CFG is reported **partial**.
//!
//! [`Completeness`] lists every reason a graph is partial. A graph with no reason is *complete
//! with respect to what this crate models* (calls do not end blocks; `noreturn` is not known).

mod analysis;
mod build;
mod callgraph;
mod export;
mod jumptable;
mod model;

pub use analysis::{Analysis, Loop};
pub use build::{CfgConfig, build_cfg};
pub use callgraph::{CallEdgeKind, CallGraph, CallGraphStats, Direction, Neighbour};
pub use export::{to_dot, to_json};
pub use model::{
    Block, BlockId, Cfg, Completeness, Edge, EdgeKind, EdgeOrigin, Incomplete, VirtualCall,
};

#[cfg(test)]
mod tests;
