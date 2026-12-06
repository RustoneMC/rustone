//! Diagnoses every typeinfo whose hierarchy could not be proven: dumps the raw words and the
//! relocation behind each, so each failure can be classified from evidence.
use rustone_binary::{Binary, Pointer};
use rustone_core::Va;
use rustone_rtti::Metatype;

fn main() {
    let p = std::env::args().nth(1).unwrap();
    let b = Binary::open(&p).unwrap();
    let mut ft = rustone_functions::recover_metadata(&b, &Default::default()).unwrap();
    let (ix, targets, _) = rustone_xrefs::build_index(&b, &ft).unwrap();
    ft.refine(&b, &targets);
    ft.classify_thunks(&b);
    let r = rustone_rtti::recover_rtti(&b, &ix, &ft);
    println!("warnings: {:?}", r.warnings);
    let mut n = 0;
    for t in r.types.iter().filter(|t| !t.hierarchy_proven) {
        n += 1;
        println!(
            "\n{:#x} {:?} {} (mangled {})",
            t.typeinfo, t.metatype, t.name, t.mangled
        );
        let words = match t.metatype {
            Metatype::Class => 2,
            Metatype::SingleInheritance => 3,
            Metatype::MultipleInheritance => 6,
        };
        for i in 0..words {
            let a = t.typeinfo + 8 * i;
            let lit = b.read_u64_literal(Va(a)).ok();
            let ptr = b.pointer_at(Va(a)).ok();
            println!("  +{:<3} literal={:x?} ptr={:?}", 8 * i, lit, ptr);
        }
        if let Metatype::MultipleInheritance = t.metatype {
            let c = b.read_u32_literal(Va(t.typeinfo + 20)).unwrap_or(0);
            println!("  base_count={c}");
            for i in 0..u64::from(c.min(8)) {
                println!(
                    "  base[{i}] ptr={:?} flags={:x?}",
                    b.pointer_at(Va(t.typeinfo + 24 + 16 * i)).ok(),
                    b.read_u64_literal(Va(t.typeinfo + 32 + 16 * i)).ok()
                );
            }
        }
        if let Some(Pointer::Relative(v)) = b
            .pointer_at(Va(t.typeinfo + 16))
            .ok()
            .filter(|_| t.metatype == Metatype::SingleInheritance)
        {
            println!(
                "  base target {v:#x} is a known type: {}",
                r.type_at(v).is_some()
            );
        }
    }
    println!("\n{n} types with unproven hierarchy");
    // classify the unresolved base targets
    let mut classes: std::collections::BTreeMap<String, Vec<u64>> = Default::default();
    for t in r.types.iter().filter(|t| !t.hierarchy_proven) {
        let slots: Vec<u64> = match t.metatype {
            Metatype::SingleInheritance => vec![t.typeinfo + 16],
            Metatype::MultipleInheritance => {
                let c = b.read_u32_literal(Va(t.typeinfo + 20)).unwrap_or(0).min(16);
                (0..u64::from(c))
                    .map(|i| t.typeinfo + 24 + 16 * i)
                    .collect()
            }
            Metatype::Class => vec![],
        };
        for s in slots {
            let Ok(Pointer::Relative(v)) = b.pointer_at(Va(s)) else {
                classes
                    .entry("base slot not a relative pointer".into())
                    .or_default()
                    .push(t.typeinfo);
                continue;
            };
            if r.type_at(v).is_some() {
                continue;
            }
            let vptr = b.pointer_at(Va(v)).ok();
            let name = b.pointer_at(Va(v + 8)).ok();
            let nm = match name {
                Some(Pointer::Relative(n)) => b.slice_va_clamped(Va(n), 8192).ok().and_then(|x| {
                    x.iter()
                        .position(|&c| c == 0)
                        .map(|e| format!("len={e} {}", String::from_utf8_lossy(&x[..e.min(60)])))
                }),
                _ => None,
            };
            let key = format!("target vptr={:?} name_word={:?} name={:?}", vptr, name, nm);
            classes.entry(key).or_default().push(t.typeinfo);
        }
    }
    for (k, v) in &classes {
        println!("{:>3} x {k}  e.g. {:#x}", v.len(), v[0]);
    }
}
