//! Strings referenced by each function in an address range (investigation aid).
use std::collections::BTreeMap;
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let b = rustone_binary::Binary::open(&a[1]).unwrap();
    let (lo, hi) = (
        u64::from_str_radix(a[2].trim_start_matches("0x"), 16).unwrap(),
        u64::from_str_radix(a[3].trim_start_matches("0x"), 16).unwrap(),
    );
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, t, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &t);
    let strings: BTreeMap<u64, String> = rustone_binary::scan_strings(&b, 4)
        .into_iter()
        .map(|s| (s.address, s.text))
        .collect();
    for f in ft.functions.iter().filter(|f| (lo..hi).contains(&f.start)) {
        let mut refs: Vec<String> = ix
            .refs_from(f.start, f.start + u64::from(f.len.max(1)))
            .into_iter()
            .filter_map(|r| {
                strings
                    .get(&r.to)
                    .map(|s| format!("{:?}", &s[..s.len().min(70)]))
            })
            .collect();
        refs.dedup();
        let callers = ix
            .refs_to(f.start)
            .into_iter()
            .filter(|r| r.kind == rustone_xrefs::XrefKind::Call)
            .count();
        println!(
            "{:#x} len={} callers={callers} {}",
            f.start,
            f.len,
            refs.join(" | ")
        );
    }
}
