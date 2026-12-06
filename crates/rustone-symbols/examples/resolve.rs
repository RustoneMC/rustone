use rustone_symbols::*;
fn main() {
    let p = std::env::args().nth(1).unwrap();
    let b = rustone_binary::Binary::open(&p).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, targets, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &targets);
    ft.classify_thunks(&b);
    let rtti = rustone_rtti::recover_rtti(&b, &ix, &ft);
    let defs = builtin().unwrap();
    let t = std::time::Instant::now();
    let r = resolve_all(
        &Facts {
            bin: &b,
            ft: &ft,
            xrefs: &ix,
            rtti: &rtti,
        },
        &defs,
        &mut Default::default(),
    )
    .unwrap();
    println!("resolved {} symbols in {:?}", r.results.len(), t.elapsed());
    for x in &r.results {
        println!(
            "{:<44} {:<16} {}",
            x.id,
            x.status.name(),
            x.rva.map_or("-".into(), |a| format!("{a:#x}"))
        );
    }
    let refs = reference::load_reference(include_str!(
        "../../../knowledge/reference/ida-bds-1.26.66.1-linux.toml"
    ))
    .unwrap();
    println!("--- comparison with the manual IDA reference (not ground truth)");
    for c in reference::compare(&r, &refs).unwrap() {
        println!(
            "{:<28} {:<28} resolved={:<10} reference={:#x}",
            c.symbol,
            format!("{:?}", c.outcome),
            c.resolved_rva.map_or("-".into(), |a| format!("{a:#x}")),
            c.reference_rva
        );
    }
    for id in std::env::args().skip(2) {
        println!("\n{}", explain(&r, &id).unwrap().join("\n"));
    }
}
