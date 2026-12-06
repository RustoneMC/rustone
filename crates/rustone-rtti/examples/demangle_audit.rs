use rustone_binary::Binary;
fn main() {
    let b = Binary::open(std::env::args().nth(1).unwrap()).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, t, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &t);
    ft.classify_thunks(&b);
    let r = rustone_rtti::recover_rtti(&b, &ix, &ft);
    let bad: Vec<_> = r.types.iter().filter(|t| t.name == t.mangled).collect();
    println!("{} not demangled", bad.len());
    let mut buckets = std::collections::BTreeMap::new();
    for t in &bad {
        *buckets.entry(t.mangled.len() / 256 * 256).or_insert(0) += 1;
    }
    println!("by mangled length bucket: {buckets:?}");
    for t in bad.iter().take(6) {
        println!(
            "{} {}",
            t.mangled.len(),
            &t.mangled[..t.mangled.len().min(160)]
        );
    }
    for len in [0usize, 1024, 2048] {
        if let Some(t) = bad.iter().find(|t| t.mangled.len() >= len) {
            let e = cpp_demangle::Symbol::new(format!("_ZTI{}", t.mangled)).err();
            println!("err for len>={len}: {e:?}");
        }
    }
    let mut tk = 0;
    let mut other = Vec::new();
    for t in &bad {
        if t.mangled.contains("Tk") {
            tk += 1
        } else {
            other.push(&t.mangled)
        }
    }
    println!(
        "failed containing the C++20 constrained-parameter marker 'Tk': {tk}; others: {}",
        other.len()
    );
    let dir = std::env::args().nth(2).unwrap_or_default();
    if !dir.is_empty() {
        std::fs::write(
            format!("{dir}/failed_names.txt"),
            bad.iter()
                .map(|t| format!("_ZTI{}\n", t.mangled.trim_start_matches('*')))
                .collect::<String>(),
        )
        .unwrap();
    }
}
