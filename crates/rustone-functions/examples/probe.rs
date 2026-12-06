fn main() {
    let p = std::env::args().nth(1).unwrap();
    let b = rustone_binary::Binary::open(&p).unwrap();
    let t = std::time::Instant::now();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    println!(
        "metadata {:?}: fdes={} rejected={} confirmed={}",
        t.elapsed(),
        ft.stats.fde_count,
        ft.stats.fde_rejected,
        ft.stats.confirmed
    );
    let t = std::time::Instant::now();
    ft.classify_thunks(&b);
    println!("thunks {:?}: {}", t.elapsed(), ft.stats.thunks);
    let t = std::time::Instant::now();
    ft.compute_unknown(&b);
    println!(
        "unknown {:?}: regions={} bytes={} padding={}",
        t.elapsed(),
        ft.unknown.len(),
        ft.stats.unknown_region_bytes,
        ft.stats.padding_bytes
    );
    println!("anomalies: {:?}", ft.stats.anomalies);
    for a in [
        0x4930B20u64,
        0x4973590,
        0xA136140,
        0xB37FE20,
        0xCE2E340,
        0xA0C8160,
    ] {
        println!(
            "{a:#x} -> {:?}",
            ft.get(a).map(|f| (f.len, f.source_names()))
        );
    }
}
