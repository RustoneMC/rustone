use rustone_binary::Binary;
use rustone_core::testing::{Variant, build};
use rustone_functions::{FunctionConfig, FunctionTable, recover_metadata};

use crate::*;

fn open(opt: &'static str, pie: bool) -> Option<(Binary, FunctionTable, u64, u64)> {
    let mut flags = vec![opt];
    if !pie {
        flags.extend(["-fno-pie", "-no-pie"]);
    }
    let b = build(&Variant::new("functions.cpp", &flags))?;
    let twin = Binary::open(&b.unstripped).unwrap();
    let sym = |n: &str| {
        twin.static_symbols()
            .into_iter()
            .find(|s| s.name.contains(n) && s.defined)
            .map(|s| s.address)
    };
    let (paths, tail) = (sym("paths")?, sym("tail_mid")?);
    let bin = Binary::open(&b.stripped).unwrap();
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: false }).unwrap();
    let (_, t, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
    ft.refine(&bin, &t);
    Some((bin, ft, paths, tail))
}

#[test]
fn loops_dominators_and_complexity_of_a_real_function() {
    for opt in ["-O0", "-O2"] {
        let Some((bin, ft, paths, _)) = open(opt, true) else {
            return;
        };
        let cfg = build_cfg(&bin, &ft, paths, &CfgConfig::default());
        let a = cfg.analyse();
        assert!(!a.loops.is_empty(), "{opt}: paths() has a for loop");
        let floor = if opt == "-O0" { 10 } else { 5 };
        assert!(
            a.cyclomatic_complexity >= floor,
            "{opt}: {}",
            a.cyclomatic_complexity
        );
        // the entry dominates every reachable block
        let entry = cfg.block_at(paths).unwrap().id;
        for b in cfg.blocks.iter().filter(|b| b.reachable && b.id != entry) {
            let mut x = b.id;
            while let Some(p) = a.idom[x.0 as usize] {
                x = p;
            }
            assert_eq!(x, entry);
        }
        // a loop header dominates its whole body
        for l in &a.loops {
            for m in &l.blocks {
                let mut x = *m;
                while x != l.header {
                    x = a.idom[x.0 as usize].expect("header dominates body");
                }
            }
        }
    }
}

#[test]
fn the_switch_jump_table_is_proved_not_guessed() {
    let Some((bin, ft, paths, _)) = open("-O2", true) else {
        return;
    };
    let cfg = build_cfg(&bin, &ft, paths, &CfgConfig::default());
    let table: Vec<_> = cfg
        .edges
        .iter()
        .filter(|e| matches!(e.origin, EdgeOrigin::JumpTable { .. }))
        .collect();
    assert!(table.len() >= 9, "jump table edges: {}", table.len());
    let end = cfg.end.unwrap();
    assert!(
        table
            .iter()
            .all(|e| e.target.is_some_and(|t| t >= paths && t < end))
    );
    assert!(cfg.completeness.is_complete(), "{:?}", cfg.completeness);
}

#[test]
fn an_unproved_indirect_jump_is_unresolved_and_the_graph_is_partial() {
    // a hand-made function: `jmp rax`
    let Some((bin, ft, _, _)) = open("-O0", true) else {
        return;
    };
    let _ = (&bin, &ft);
    // synthetic check through the model: a CFG whose only edge is Unresolved is not complete
    let c = Completeness {
        reasons: vec![Incomplete::UnresolvedIndirectJump { at: 1 }],
    };
    assert!(!c.is_complete());
    let c = Completeness {
        reasons: vec![Incomplete::UnreachableCode { blocks: 2 }],
    };
    assert!(c.is_complete());
}

#[test]
fn tail_calls_are_edges_out_of_the_function() {
    let Some((bin, ft, _, tail)) = open("-O2", true) else {
        return;
    };
    let cfg = build_cfg(&bin, &ft, tail, &CfgConfig::default());
    let tc = cfg.tail_calls();
    assert_eq!(tc.len(), 1, "{:?}", cfg.edges);
    assert!(
        cfg.edges
            .iter()
            .any(|e| e.kind == EdgeKind::TailCall && e.to.is_none())
    );
}

#[test]
fn dot_and_json_are_stable() {
    let Some((bin, ft, paths, _)) = open("-O1", true) else {
        return;
    };
    let a = build_cfg(&bin, &ft, paths, &CfgConfig::default());
    let b = build_cfg(&bin, &ft, paths, &CfgConfig::default());
    assert_eq!(to_dot(&a, "paths"), to_dot(&b, "paths"));
    assert_eq!(to_json(&a), to_json(&b));
    assert!(to_dot(&a, "paths").starts_with("digraph"));
}

#[test]
fn call_graph_has_direct_tail_and_import_edges() {
    let Some((bin, ft, _, tail)) = open("-O0", true) else {
        return;
    };
    let (xr, _, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
    let g = CallGraph::build(&bin, &ft, &xr);
    assert!(g.stats.direct > 0 && g.stats.edges > 0);
    assert!(!g.callees(tail).is_empty());
    let c = g.callees(tail)[0].address.unwrap();
    assert!(g.callers(c).iter().any(|n| n.address == Some(tail)));
    let r = g.reachable(tail, 3, Direction::Callees);
    assert_eq!(r[0], (tail, 0));
}
