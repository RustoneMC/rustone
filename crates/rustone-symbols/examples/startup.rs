use rustone_symbols::startup::{Code, find_main, thread_creations};
fn main() {
    let b = rustone_binary::Binary::open(std::env::args().nth(1).unwrap()).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, t, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &t);
    ft.classify_thunks(&b);
    let c = Code {
        bin: &b,
        ft: &ft,
        xrefs: &ix,
    };
    let t0 = std::time::Instant::now();
    println!("{:#x?}", find_main(&c));
    let th = thread_creations(&c);
    println!(
        "{} pthread_create call sites in {:?}",
        th.len(),
        t0.elapsed()
    );
    for t in &th {
        println!(
            "site {:#x} creator {:#x} entry {:x?} fn={} :: {}",
            t.site, t.creator, t.entry, t.entry_is_function, t.how
        );
    }
}
