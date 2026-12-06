fn main() {
    let p = std::env::args().nth(1).unwrap();
    let b = rustone_binary::Binary::open(&p).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let t = std::time::Instant::now();
    let (ix, targets, st) = rustone_xrefs::build_index(&b, &ft).unwrap();
    println!(
        "xrefs {:?}: {} refs ({} MiB), {:?}",
        t.elapsed(),
        ix.len(),
        ix.memory_bytes() >> 20,
        st
    );
    println!("kinds {:?}", ix.kind_counts());
    let t = std::time::Instant::now();
    ft.refine(&b, &targets);
    ft.classify_thunks(&b);
    ft.compute_unknown(&b);
    println!(
        "refine {:?}: confirmed={} candidates={} rejected={} interior={} thunks={} unknown_regions={} unknown_bytes={} outside_code={}",
        t.elapsed(),
        ft.stats.confirmed,
        ft.stats.candidates,
        ft.stats.candidates_rejected,
        ft.stats.interior_targets,
        ft.stats.thunks,
        ft.unknown.len(),
        ft.stats.unknown_region_bytes,
        ft.stats.call_targets_outside_code
    );
    for s in ["Level - tick", "Minecraft update", "Starting Server"] {
        let addrs = rustone_binary::find_exact_string(&b, s).unwrap();
        for a in addrs {
            let refs = ix.refs_to(a.0);
            println!(
                "{s:?} @ {:#x}: refs={:?}",
                a.0,
                refs.iter()
                    .map(|r| (
                        format!("{:#x}", r.from),
                        ft.containing(r.from)
                            .map(|c| format!("{:#x}", c.function.start))
                    ))
                    .collect::<Vec<_>>()
            );
        }
    }
    if let Ok(st) = std::fs::read_to_string("/proc/self/status") {
        for l in st.lines().filter(|l| l.starts_with("VmHWM")) {
            println!("{l}");
        }
    }
}
