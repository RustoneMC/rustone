use std::fmt::Write;

use crate::model::{Cfg, EdgeKind};
use rustone_ir::{IrInsn, Op};

fn short(i: &IrInsn) -> String {
    let s = match i.ops.first() {
        Some(Op::Unknown { mnemonic, .. }) => format!("? {mnemonic}"),
        Some(o) => format!("{o:?}"),
        None => "(none)".into(),
    };
    s.chars().take(60).collect()
}

/// Graphviz DOT. Edge style encodes the kind; unreachable blocks are dashed; edges that leave the
/// function point at an external node.
pub fn to_dot(cfg: &Cfg, name: &str) -> String {
    let mut s = String::new();
    let _ = writeln!(s, "digraph \"{name}\" {{");
    let _ = writeln!(s, "  node [shape=box, fontname=monospace, fontsize=9];");
    for b in &cfg.blocks {
        let mut label = format!("{:#x}", b.start);
        for i in cfg.block_insns(b).iter().take(6) {
            let _ = write!(label, "\\l{:#x}: {}", i.address, short(i).replace('"', "'"));
        }
        if b.count > 6 {
            let _ = write!(label, "\\l… {} more", b.count - 6);
        }
        let style = if b.reachable { "" } else { ", style=dashed" };
        let peripheries = if b.start == cfg.entry {
            ", peripheries=2"
        } else {
            ""
        };
        let _ = writeln!(
            s,
            "  b{} [label=\"{label}\\l\"{style}{peripheries}];",
            b.id.0
        );
    }
    let mut ext = std::collections::BTreeSet::new();
    for e in &cfg.edges {
        let style = match e.kind {
            EdgeKind::Fallthrough => "color=black",
            EdgeKind::ConditionalTrue => "color=darkgreen, label=T",
            EdgeKind::ConditionalFalse => "color=red, label=F",
            EdgeKind::Jump => "color=blue",
            EdgeKind::TailCall => "color=purple, style=bold, label=tail",
            EdgeKind::Indirect => "color=orange, label=ind",
            EdgeKind::Exception => "color=gray, style=dotted",
            EdgeKind::Unresolved => "color=gray, style=dotted, label=\"?\"",
        };
        match (e.to, e.target) {
            (Some(t), _) => {
                let _ = writeln!(s, "  b{} -> b{} [{style}];", e.from.0, t.0);
            }
            (None, Some(a)) => {
                ext.insert(a);
                let _ = writeln!(s, "  b{} -> x{a:x} [{style}];", e.from.0);
            }
            (None, None) => {
                let _ = writeln!(s, "  b{} -> unresolved [{style}];", e.from.0);
            }
        }
    }
    for a in ext {
        let _ = writeln!(
            s,
            "  x{a:x} [label=\"{a:#x}\", shape=ellipse, style=dotted];"
        );
    }
    if cfg
        .edges
        .iter()
        .any(|e| e.to.is_none() && e.target.is_none())
    {
        let _ = writeln!(s, "  unresolved [label=\"unresolved\", shape=plaintext];");
    }
    s.push_str("}\n");
    s
}

/// A stable JSON document: graph, analysis and completeness.
pub fn to_json(cfg: &Cfg) -> serde_json::Value {
    let a = cfg.analyse();
    serde_json::json!({
        "entry": cfg.entry,
        "end": cfg.end,
        "complete": cfg.completeness.is_complete(),
        "completeness": cfg.completeness,
        "instructions": cfg.insns.len(),
        "lift": cfg.lift,
        "blocks": cfg.blocks.iter().map(|b| serde_json::json!({
            "id": b.id.0, "start": b.start, "end": b.end, "instructions": b.count, "reachable": b.reachable,
            "idom": a.idom[b.id.0 as usize].map(|x| x.0),
            "ipdom": a.ipdom[b.id.0 as usize].map(|x| x.0),
        })).collect::<Vec<_>>(),
        "edges": cfg.edges.iter().map(|e| serde_json::json!({
            "from": e.from.0, "to": e.to.map(|b| b.0), "target": e.target, "kind": e.kind, "origin": e.origin,
        })).collect::<Vec<_>>(),
        "analysis": {
            "reachable_blocks": a.reachable_blocks,
            "internal_edges": a.internal_edges,
            "cyclomatic_complexity": a.cyclomatic_complexity,
            "loops": a.loops,
            "irreducible_edges": a.irreducible_edges.iter().map(|(x, y)| [x.0, y.0]).collect::<Vec<_>>(),
            "sccs": a.sccs,
            "no_exit_blocks": a.no_exit_blocks,
            "tail_calls": cfg.tail_calls(),
        },
    })
}
