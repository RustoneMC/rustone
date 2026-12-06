fn main() {
    let p = std::env::args().nth(1).unwrap();
    let b = rustone_binary::Binary::open(&p).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, targets, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &targets);
    ft.classify_thunks(&b);
    let t = std::time::Instant::now();
    let r = rustone_rtti::recover_rtti(&b, &ix, &ft);
    println!("rtti {:?}\n{:#?}", t.elapsed(), r.stats);
    for m in &r.metatypes {
        println!("metatype {m:?}");
    }
    println!("warnings {:?}", r.warnings);
    for e in r.priority_report(&rustone_rtti::PRIORITY_CLASSES) {
        println!(
            "{:<22} found={} ti={:x?} vtables={:x?} slots={}",
            e.class, e.found, e.typeinfo, e.vtables, e.virtual_slots
        );
    }
    if let Some(t) = r.types_named("ServerLevel").next() {
        println!(
            "ServerLevel bases {:?} proven={}",
            t.bases
                .iter()
                .map(|b| r.type_at(b.typeinfo).map(|t| t.name.clone()))
                .collect::<Vec<_>>(),
            t.hierarchy_proven
        );
    }
    if let Ok(st) = std::fs::read_to_string("/proc/self/status") {
        for l in st.lines().filter(|l| l.starts_with("VmHWM")) {
            println!("{l}");
        }
    }
}
