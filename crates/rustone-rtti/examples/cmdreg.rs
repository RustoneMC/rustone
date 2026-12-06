use rustone_binary::Binary;
fn main() {
    let b = Binary::open(std::env::args().nth(1).unwrap()).unwrap();
    let pat = std::env::args().nth(2).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, t, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &t);
    ft.classify_thunks(&b);
    let r = rustone_rtti::recover_rtti(&b, &ix, &ft);
    let hits: Vec<_> = r
        .types
        .iter()
        .filter(|t| t.mangled.contains(&pat) || t.name.contains(&pat))
        .collect();
    println!("{} types whose name contains {pat:?}", hits.len());
    for t in hits.iter().take(40) {
        println!(
            "{:#x} {:?} vtables={} bases={} name={}",
            t.typeinfo,
            t.metatype,
            t.vtables.len(),
            t.bases.len(),
            &t.mangled[..t.mangled.len().min(150)]
        );
        for &v in &t.vtables {
            let v = &r.vtables[v as usize];
            println!(
                "    vtable {:#x} slots={:?} installers={:x?}",
                v.start,
                v.slots
                    .iter()
                    .take(4)
                    .map(|s| &s.target)
                    .collect::<Vec<_>>(),
                v.installers
            );
        }
    }
}
