use std::collections::HashMap;

use rustone_binary::Binary;
use rustone_core::testing::{Built, Variant, build};
use rustone_functions::{FunctionConfig, FunctionTable, ThunkKind, recover_metadata};
use rustone_xrefs::build_index;

use crate::*;

const OWN_TYPES: [&str; 6] = ["Base", "Shape", "Named", "Widget", "Pure", "Impl"];

fn variants() -> Vec<(String, Variant)> {
    vec![
        (
            "pie-O0-dynamic".into(),
            Variant::new("shapes.cpp", &["-O0"]),
        ),
        (
            "pie-O2-dynamic".into(),
            Variant::new("shapes.cpp", &["-O2"]),
        ),
        (
            "pie-O1-static-rt".into(),
            Variant::new("shapes.cpp", &["-O1"]).static_runtime(),
        ),
        (
            "nopie-O1-dynamic".into(),
            Variant::new("shapes.cpp", &["-O1", "-no-pie", "-fno-pie"]),
        ),
        (
            "nopie-O2-static-rt".into(),
            Variant::new("shapes.cpp", &["-O2", "-no-pie", "-fno-pie"]).static_runtime(),
        ),
    ]
}

struct Analysis {
    bin: Binary,
    ft: FunctionTable,
    rtti: RttiTable,
    truth: Binary,
}

fn analyze(b: &Built) -> Analysis {
    let bin = Binary::open(&b.stripped).unwrap();
    assert!(
        bin.static_symbols().is_empty(),
        "the analysed copy must be stripped"
    );
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: false }).unwrap();
    let (ix, targets, _) = build_index(&bin, &ft).unwrap();
    ft.refine(&bin, &targets);
    ft.classify_thunks(&bin);
    let rtti = recover_rtti(&bin, &ix, &ft);
    Analysis {
        bin,
        ft,
        rtti,
        truth: Binary::open(&b.unstripped).unwrap(),
    }
}

fn each(f: impl Fn(&str, &Analysis)) {
    let mut ran = 0;
    for (name, v) in variants() {
        if let Some(b) = build(&v) {
            f(&name, &analyze(&b));
            ran += 1;
        }
    }
    if ran == 0 {
        eprintln!("skipped: no C++ toolchain");
    }
}

/// `_ZT[IV]<n><name>` symbols of the fixture's own types.
fn truth_syms(a: &Analysis, prefix: &str) -> HashMap<String, (u64, u64)> {
    a.truth
        .static_symbols()
        .into_iter()
        .filter(|s| s.defined)
        .filter_map(|s| {
            let rest = s.name.strip_prefix(prefix)?;
            let name = OWN_TYPES
                .iter()
                .find(|t| rest == format!("{}{t}", t.len()))?;
            Some(((*name).to_string(), (s.address, s.size)))
        })
        .collect()
}

#[test]
fn own_types_are_found_at_exactly_the_symbol_addresses() {
    each(|v, a| {
        let truth = truth_syms(a, "_ZTI");
        assert!(!truth.is_empty(), "{v}: no ground-truth typeinfo symbols");
        for (name, (addr, _)) in &truth {
            let t = a
                .rtti
                .type_at(*addr)
                .unwrap_or_else(|| panic!("{v}: typeinfo of {name} at {addr:#x} not recovered"));
            assert_eq!(&t.name, name, "{v}");
        }
        // precision: nothing recovered under one of our names sits anywhere else
        for t in a
            .rtti
            .types
            .iter()
            .filter(|t| OWN_TYPES.contains(&t.name.as_str()))
        {
            assert_eq!(
                truth.get(&t.name).map(|x| x.0),
                Some(t.typeinfo),
                "{v}: {} is at an address the symbol table does not confirm",
                t.name
            );
        }
    });
}

#[test]
fn metatypes_and_hierarchy_match_the_source() {
    each(|v, a| {
        let ty = |n: &str| {
            a.rtti
                .types_named(n)
                .next()
                .unwrap_or_else(|| panic!("{v}: {n} missing"))
        };
        for n in ["Base", "Named", "Pure"] {
            assert_eq!(ty(n).metatype, Metatype::Class, "{v}: {n}");
            assert!(ty(n).bases.is_empty());
        }
        for (n, base) in [("Shape", "Base"), ("Impl", "Pure")] {
            let t = ty(n);
            assert_eq!(t.metatype, Metatype::SingleInheritance, "{v}: {n}");
            assert_eq!(t.bases.len(), 1);
            assert_eq!(t.bases[0].typeinfo, ty(base).typeinfo, "{v}: {n} base");
            assert!(t.hierarchy_proven);
        }
        let w = ty("Widget");
        assert_eq!(w.metatype, Metatype::MultipleInheritance, "{v}");
        assert!(w.hierarchy_proven);
        let bases: Vec<_> = w
            .bases
            .iter()
            .map(|b| {
                (
                    a.rtti.type_at(b.typeinfo).unwrap().name.as_str(),
                    b.offset,
                    b.is_public,
                    b.is_virtual,
                )
            })
            .collect();
        assert_eq!(bases[0], ("Shape", 0, true, false), "{v}");
        assert_eq!(bases[1].0, "Named");
        assert!(
            bases[1].1 > 0 && bases[1].2 && !bases[1].3,
            "{v}: Named sits at a positive offset"
        );
        let anc: Vec<_> = a
            .rtti
            .ancestors(w.typeinfo)
            .iter()
            .map(|t| a.rtti.type_at(*t).unwrap().name.clone())
            .collect();
        assert!(
            anc.contains(&"Base".into()) && anc.contains(&"Named".into()),
            "{v}: {anc:?}"
        );
    });
}

#[test]
fn vtables_match_symbol_table_and_slots_resolve_to_the_right_methods() {
    each(|v, a| {
        let truth = truth_syms(a, "_ZTV");
        let sym_at: HashMap<u64, String> = a
            .truth
            .static_symbols()
            .into_iter()
            .filter(|s| s.defined)
            .map(|s| (s.address, s.name))
            .collect();
        assert!(
            truth.contains_key("Widget") && truth.contains_key("Impl"),
            "{v}"
        );
        for (name, (addr, size)) in &truth {
            let t = a.rtti.types_named(name).next().unwrap();
            let vts: Vec<_> = a.rtti.vtables_of(t).collect();
            let primary = vts
                .iter()
                .find(|x| x.role == VtableRole::Primary)
                .unwrap_or_else(|| panic!("{v}: {name} has no primary vtable"));
            assert_eq!(primary.start, *addr, "{v}: {name} primary vtable start");
            assert_eq!(primary.address_point, addr + 16);
            for s in &vts {
                assert!(
                    s.start >= *addr && s.start < addr + size,
                    "{v}: {name} vtable outside the symbol"
                );
            }
            // every slot of every vtable is a symbol-confirmed function (or a thunk)
            for s in vts.iter().flat_map(|x| &x.slots) {
                if let SlotTarget::Function(f) = &s.target {
                    assert!(
                        sym_at.contains_key(f),
                        "{v}: {name} slot {} -> {f:#x} is not a known function",
                        s.index
                    );
                }
            }
        }
        // Widget. The ground-truth symbol size fixes the total number of words: every vtable is
        // 2 header words plus its slots, so slots = size/8 - 2 * (number of vtables).
        let w = a.rtti.types_named("Widget").next().unwrap();
        let vts: Vec<_> = a.rtti.vtables_of(w).collect();
        let total: usize = vts.iter().map(|x| x.slots.len()).sum();
        assert_eq!(
            total as u64,
            truth["Widget"].1 / 8 - 2 * vts.len() as u64,
            "{v}: slot count must tile the symbol exactly"
        );
        let p = vts.iter().find(|x| x.role == VtableRole::Primary).unwrap();
        let name_of = |s: &VSlot| match &s.target {
            SlotTarget::Function(f) => sym_at[f].clone(),
            other => format!("{other:?}"),
        };
        // Shape's slots first (D1, D0, area, label), then the overriders of Named's functions.
        assert_eq!(name_of(&p.slots[2]), "_ZNK5Shape4areaEv", "{v}");
        assert_eq!(name_of(&p.slots[3]), "_ZNK4Base5labelEv", "{v}");
        assert_eq!(name_of(&p.slots[4]), "_ZNK6Widget6tag_idEv", "{v}");
        assert_eq!(name_of(&p.slots[5]), "_ZN6Widget6renameEi", "{v}");
        // Secondary vtable of Named-in-Widget: negative offset_to_top, this-adjusting thunks.
        let s = vts
            .iter()
            .find(|x| x.role == VtableRole::Secondary)
            .unwrap_or_else(|| panic!("{v}: no secondary vtable"));
        assert!(s.offset_to_top < 0, "{v}");
        assert_eq!(s.slots.len(), 4, "{v}: D1, D0, tag_id, rename");
        let mut recognised = 0;
        for sl in &s.slots {
            let SlotTarget::Function(f) = &sl.target else {
                panic!("{v}: secondary slot is not a function")
            };
            assert!(
                sym_at[f].starts_with(&format!("_ZThn{}_", -s.offset_to_top)),
                "{v}: {} is not a non-virtual thunk of delta {}",
                sym_at[f],
                s.offset_to_top
            );
            // Precision is absolute: anything classified must carry the right delta. Recall is not:
            // at -O2 the target body may be inlined into the thunk, which is then not a bare jump.
            if let Some(t) = &sl.thunk {
                assert!(
                    matches!(&t.kind, ThunkKind::ThisAdjust { delta } if *delta == s.offset_to_top),
                    "{v}: wrong thunk classification {t:?}"
                );
                recognised += 1;
            }
        }
        // At -O1 and above GCC inlines the target into the thunk (`sub rdi,24; mov esi,40; jmp delete`), so
        // there is no adjust-and-jump left to recognise; refusing to call those thunks is correct.
        if v.contains("O0") {
            assert!(
                recognised >= 2,
                "{v}: only {recognised} of 4 this-adjusting thunks recognised"
            );
        }
        // Impl: single-inheritance primary vtable with the override in slot 2.
        let i = a.rtti.types_named("Impl").next().unwrap();
        let ip = a.rtti.vtables_of(i).next().unwrap();
        // `Pure` declares run() before its destructor, so run() is slot 0.
        assert_eq!(name_of(&ip.slots[0]), "_ZN4Impl3runEv", "{v}");
    });
}

#[test]
fn installers_are_the_constructors_and_destructors() {
    each(|v, a| {
        let sym_at: HashMap<u64, String> = a
            .truth
            .static_symbols()
            .into_iter()
            .filter(|s| s.defined)
            .map(|s| (s.address, s.name))
            .collect();
        let w = a.rtti.types_named("Widget").next().unwrap();
        let p = a
            .rtti
            .vtables_of(w)
            .find(|x| x.role == VtableRole::Primary)
            .unwrap();
        // At -O2 the constructor is inlined into make_objects; otherwise it is `_ZN6WidgetC?Ev`.
        let names: Vec<_> = p.installers.iter().filter_map(|f| sym_at.get(f)).collect();
        assert!(
            !p.installers.is_empty(),
            "{v}: no function forms the vtable address"
        );
        assert!(
            names
                .iter()
                .any(|n| n.starts_with("_ZN6Widget") || n.contains("make_objects")),
            "{v}: {names:?}"
        );
    });
}

#[test]
fn recovery_is_deterministic() {
    if let Some(b) = build(&Variant::new("shapes.cpp", &["-O1"])) {
        let (x, y) = (analyze(&b), analyze(&b));
        assert_eq!(x.rtti, y.rtti);
    }
}

#[test]
fn metatype_identification_reports_its_method() {
    each(|v, a| {
        assert!(
            a.rtti
                .metatypes
                .iter()
                .any(|m| m.metatype == Metatype::MultipleInheritance),
            "{v}: {:?}",
            a.rtti.warnings
        );
        assert!(a.rtti.metatypes.iter().all(|m| !m.method.is_empty()));
        // Runtime metatypes (pointer, fundamental, enum…) legitimately stay unclassified.
        assert!(
            a.rtti.stats.classes
                + a.rtti.stats.single_inheritance
                + a.rtti.stats.multiple_inheritance
                >= 6,
            "{v}"
        );
    });
}

#[test]
fn binaries_without_rtti_yield_an_empty_table() {
    if let Some(b) = build(&Variant::new("plain.c", &["-O1"])) {
        let a = analyze(&b);
        assert!(a.rtti.types.is_empty() && a.rtti.vtables.is_empty());
        assert!(a.rtti.priority_report(&["Level"]).iter().all(|e| !e.found));
        let _ = (&a.bin, &a.ft);
    }
}

/// Regression: typeinfo whose mangled name is longer than 256 bytes used to be dropped (reader limit),
/// which left every class deriving from one with an unresolved base ("68 unproven hierarchies" on the BDS).
#[test]
fn long_mangled_names_are_kept_and_their_derived_classes_are_proven() {
    each(|label, a| {
        let long: Vec<&RttiType> = a
            .rtti
            .types
            .iter()
            .filter(|t| t.mangled.len() > 256)
            .collect();
        assert!(!long.is_empty(), "{label}: no long-named type recovered");
        let d = a
            .rtti
            .types_named("LongDerived")
            .next()
            .unwrap_or_else(|| panic!("{label}: LongDerived missing"));
        assert!(
            d.hierarchy_proven,
            "{label}: LongDerived hierarchy not proven"
        );
        let base = a
            .rtti
            .type_at(d.bases[0].typeinfo)
            .unwrap_or_else(|| panic!("{label}: base not resolved"));
        assert!(
            base.mangled.len() > 256 && base.name.starts_with("LongNamed<"),
            "{label}: {}",
            base.name
        );
        assert!(
            a.rtti
                .warnings
                .iter()
                .all(|w| !w.contains("do not match the expected layout")),
            "{label}: {:?}",
            a.rtti.warnings
        );
    });
}
