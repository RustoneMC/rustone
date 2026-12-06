use rustone_xrefs::XrefKind;
fn main() {
    let p = std::env::args().nth(1).unwrap();
    let b = rustone_binary::Binary::open(&p).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, targets, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &targets);
    let strs = [
        "Starting Server",
        "Level - tick",
        "Minecraft update",
        "Server - Update",
        "MC_SERVER",
        "Register Command <{}>",
        "Register Command <{}> Alias <{}>",
        "commands.generic.invalidOrigin",
        "INVALID_CHAINED_SUBCOMMAND",
        "ScoreboardObjectives",
        "EntityPropertySelector",
    ];
    for s in strs {
        let addrs = rustone_binary::find_exact_string(&b, s).unwrap();
        print!("{s:?}: {} occurrence(s)", addrs.len());
        for a in addrs {
            let mut fs: Vec<(u64, u32)> = ix
                .refs_to(a.0)
                .iter()
                .filter(|r| matches!(r.kind, XrefKind::AddressOf | XrefKind::DataAccess))
                .filter_map(|r| {
                    ft.containing(r.from)
                        .map(|c| (c.function.start, c.function.len))
                })
                .collect();
            fs.sort();
            fs.dedup();
            print!(
                "\n   @{:#x}: refs={} funcs={:x?}",
                a.0,
                ix.count_to(a.0),
                fs
            );
        }
        println!();
    }
    // relations around the candidates
    for f in [0x497a3e0u64, 0x4973590, 0xa136140, 0xce2e340, 0xb37fe20] {
        let len = ft.get(f).map(|x| x.len as u64).unwrap_or(0);
        let calls: Vec<u64> = ix
            .refs_from(f, f + len)
            .iter()
            .filter(|r| r.kind == XrefKind::Call)
            .map(|r| r.to)
            .collect();
        let callers: Vec<u64> = ix
            .refs_to(f)
            .iter()
            .filter(|r| r.kind == XrefKind::Call)
            .filter_map(|r| ft.containing(r.from).map(|c| c.function.start))
            .collect();
        println!(
            "{f:#x} len={len} callees={}: {:x?}\n    callers={}: {:x?}",
            calls.len(),
            &calls[..calls.len().min(14)],
            callers.len(),
            &callers[..callers.len().min(8)]
        );
    }
}
