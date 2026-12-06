use rustone_core::{Error, FileOffset, Va};

use crate::{Binary, Pointer, find_exact_string, scan_strings, testing::MiniElf};

fn mini() -> (MiniElf, Binary) {
    let m = MiniElf {
        build_id: Some(vec![1, 2, 3, 4]),
        ..MiniElf::default()
    };
    let b = Binary::from_bytes(m.build()).unwrap();
    (m, b)
}

#[test]
fn parses_a_minimal_pie() {
    let (m, b) = mini();
    let l = m.layout();
    assert!(b.header.pie && b.header.little_endian);
    assert_eq!(b.header.entry, l.text);
    assert_eq!(b.id.build_id.as_deref(), Some("01020304"));
    assert_eq!(b.id.size, b.bytes().len() as u64);
    assert_eq!(b.id.sha256, rustone_core::sha256_hex(b.bytes()));
    assert_eq!(b.header.image_base, 0);
    assert!(b.section(".text").unwrap().perms.exec);
    assert!(!b.section(".rodata").unwrap().perms.exec);
    assert!(b.section(".bss").is_some_and(|s| !s.file_backed));
    assert!(b.warnings.is_empty(), "{:?}", b.warnings);
}

#[test]
fn address_translation_round_trips_and_rejects_bss() {
    let (m, b) = mini();
    let l = m.layout();
    let va = Va(l.rodata + 3);
    let off = b.va_to_offset(va).unwrap();
    assert_eq!(b.offset_to_va(off).unwrap(), va);
    assert_eq!(b.slice_va(Va(l.rodata), 5).unwrap(), b"hello");
    assert_eq!(b.va_to_rva(va).unwrap().0, va.0);
    assert_eq!(b.rva_to_va(rustone_core::Rva(7)).unwrap(), Va(7));
    // The zero-filled tail has no file bytes.
    assert!(matches!(
        b.va_to_offset(Va(l.bss + 4)),
        Err(Error::OutOfBounds(_))
    ));
    assert!(b.is_mapped(l.bss + 4));
    assert!(matches!(
        b.slice_va(Va(l.bss), 1),
        Err(Error::OutOfBounds(_))
    ));
}

#[test]
fn bounds_are_enforced_everywhere() {
    let (m, b) = mini();
    let l = m.layout();
    assert!(b.slice_va(Va(u64::MAX - 2), 8).is_err());
    assert!(b.slice_va(Va(l.text), u64::MAX).is_err());
    assert!(
        b.slice_va(Va(l.text), (m.text.len() + 1) as u64).is_err(),
        "must not run past the segment"
    );
    assert!(b.slice_offset(u64::MAX, 2).is_err());
    assert!(b.slice_offset(0, b.bytes().len() as u64 + 1).is_err());
    assert!(b.va_to_offset(Va(0x7fff_0000_0000)).is_err());
    assert!(
        b.offset_to_va(FileOffset(b.bytes().len() as u64 + 10))
            .is_err()
    );
    assert!(b.va_to_rva(Va(0)).is_ok());
    assert_eq!(
        b.slice_va_clamped(Va(l.text), 1 << 20).unwrap().len(),
        m.text.len()
    );
    assert!(
        b.code_bytes(Va(l.rodata), 4).is_err(),
        "rodata is not executable"
    );
    assert_eq!(b.code_bytes(Va(l.text), 4).unwrap(), &[0xC3; 4]);
}

#[test]
fn relocations_provide_pointer_values_the_file_bytes_do_not() {
    let mut m = MiniElf::default();
    let l0 = m.layout();
    m.relocs = vec![(l0.data + 8, 0x1234), (l0.data, 0x5678)];
    let l = m.layout();
    // Slots live in `data`, whose address moves with the relocation table size.
    m.relocs = vec![(l.data + 8, 0x1234), (l.data, 0x5678)];
    let b = Binary::from_bytes(m.build()).unwrap();
    assert_eq!(b.relocations().len(), 2);
    assert!(
        b.relocations()
            .windows(2)
            .all(|w| w[0].offset < w[1].offset),
        "sorted"
    );
    assert_eq!(
        b.read_u64_literal(Va(l.data)).unwrap(),
        0,
        "file bytes are zero"
    );
    assert_eq!(b.pointer_at(Va(l.data)).unwrap(), Pointer::Relative(0x5678));
    assert_eq!(b.pointer_at(Va(l.data + 8)).unwrap().target(), Some(0x1234));
    assert_eq!(b.pointer_at(Va(l.data + 16)).unwrap(), Pointer::Literal(0));
    assert!(b.pointer_at(Va(l.bss)).is_err());
}

#[test]
fn strings_are_exact_and_nul_delimited() {
    let (m, b) = mini();
    let l = m.layout();
    let all = scan_strings(&b, 4);
    assert_eq!(
        all.iter()
            .map(|s| (s.address, s.text.as_str()))
            .collect::<Vec<_>>(),
        vec![(l.rodata, "hello"), (l.rodata + 6, "world")]
    );
    assert_eq!(find_exact_string(&b, "hello").unwrap(), vec![Va(l.rodata)]);
    assert!(
        find_exact_string(&b, "hell").unwrap().is_empty(),
        "a prefix is not the string"
    );
    assert!(
        find_exact_string(&b, "orld").unwrap().is_empty(),
        "a suffix is not the string"
    );
    assert!(find_exact_string(&b, "").unwrap().is_empty());
}

#[test]
fn executable_regions_and_sections() {
    let (m, b) = mini();
    let l = m.layout();
    assert_eq!(b.executable_ranges().len(), 1);
    assert!(b.is_executable(l.text) && !b.is_executable(l.rodata) && !b.is_executable(l.data));
    assert_eq!(b.section_at(l.rodata + 1).unwrap().name, ".rodata");
    assert_eq!(b.executable_sections().len(), 1);
}

// ---------------------------------------------------------------- malformed input

fn mutate(f: impl FnOnce(&mut Vec<u8>)) -> Result<Binary, Error> {
    let mut v = MiniElf::default().build();
    f(&mut v);
    Binary::from_bytes(v)
}

fn put64(v: &mut [u8], at: usize, val: u64) {
    v[at..at + 8].copy_from_slice(&val.to_le_bytes());
}

#[test]
fn rejects_non_elf_and_unsupported_formats() {
    assert!(matches!(
        Binary::from_bytes(vec![]),
        Err(Error::Malformed(_))
    ));
    assert!(matches!(
        Binary::from_bytes(b"garbage garbage garbage garbage garbage garbage garbage!!".to_vec()),
        Err(Error::Malformed(_))
    ));
    assert!(
        matches!(
            Binary::from_bytes(b"\x7fELF".to_vec()),
            Err(Error::Malformed(_))
        ),
        "truncated header"
    );
    assert!(
        matches!(mutate(|v| v[4] = 1), Err(Error::Unsupported(_))),
        "ELF32"
    );
    assert!(matches!(mutate(|v| v[4] = 7), Err(Error::Malformed(_))));
    assert!(
        matches!(mutate(|v| v[5] = 2), Err(Error::Unsupported(_))),
        "big endian"
    );
    assert!(
        matches!(mutate(|v| v[18] = 183), Err(Error::Unsupported(_))),
        "aarch64"
    );
    let pe = Binary::from_bytes(b"MZ\x90\x00 pretend this is a PE file".to_vec());
    assert!(matches!(pe, Err(Error::Unsupported(m)) if m.contains("PE")));
}

#[test]
fn rejects_corrupt_program_headers() {
    let ph = |i: usize| 64 + i * 56;
    // p_filesz beyond the end of the file
    assert!(mutate(|v| put64(v, ph(1) + 32, 1 << 40)).is_err());
    // p_offset + p_filesz overflows
    assert!(
        mutate(|v| {
            put64(v, ph(1) + 8, u64::MAX - 4);
            put64(v, ph(1) + 32, 100);
        })
        .is_err()
    );
    // p_filesz > p_memsz
    assert!(
        mutate(|v| {
            put64(v, ph(1) + 32, 32);
            put64(v, ph(1) + 40, 16);
        })
        .is_err()
    );
    // p_vaddr + p_memsz overflows
    assert!(
        mutate(|v| {
            put64(v, ph(1) + 16, u64::MAX - 2);
            put64(v, ph(1) + 40, 0x10);
            put64(v, ph(1) + 32, 0x10);
        })
        .is_err()
    );
    // overlapping loads
    assert!(mutate(|v| put64(v, ph(2) + 16, 0)).is_err());
    // vaddr/offset not congruent modulo alignment
    assert!(mutate(|v| put64(v, ph(1) + 16, 0x1000 + 0x10)).is_err());
    // alignment not a power of two
    assert!(mutate(|v| put64(v, ph(1) + 48, 3000)).is_err());
    // no PT_LOAD at all
    assert!(
        mutate(|v| {
            for i in 0..3 {
                v[ph(i)] = 0;
            }
        })
        .is_err()
    );
}

#[test]
fn rejects_corrupt_section_and_relocation_tables() {
    let mut m = MiniElf::default();
    m.relocs = vec![(m.layout().data, 5)];
    let good = m.build();
    assert!(Binary::from_bytes(good.clone()).is_ok());
    // section data outside the file
    let sh_off = u64::from_le_bytes(good[40..48].try_into().unwrap()) as usize;
    let mut v = good.clone();
    put64(&mut v, sh_off + 64 + 32, 1 << 40);
    assert!(Binary::from_bytes(v).is_err());
    // section offset + size overflow
    let mut v = good.clone();
    put64(&mut v, sh_off + 64 + 24, u64::MAX - 1);
    put64(&mut v, sh_off + 64 + 32, 16);
    assert!(Binary::from_bytes(v).is_err());
    // DT_RELASZ not a multiple of 24
    let l = m.layout();
    let mut v = good.clone();
    put64(&mut v, l.dynamic as usize + 16 + 8, 25);
    assert!(matches!(Binary::from_bytes(v), Err(Error::Malformed(_))));
    // DT_RELA pointing outside the file
    let mut v = good.clone();
    put64(&mut v, l.dynamic as usize + 8, 0xffff_0000);
    assert!(Binary::from_bytes(v).is_err());
    // implausible relocation count
    let mut v = good;
    put64(&mut v, l.dynamic as usize + 16 + 8, 24 * (1 << 30));
    assert!(Binary::from_bytes(v).is_err());
}

#[test]
fn every_truncation_is_an_error_or_a_clean_parse_never_a_panic() {
    let full = {
        let mut m = MiniElf {
            build_id: Some(vec![9; 20]),
            ..MiniElf::default()
        };
        let l = m.layout();
        m.relocs = vec![(l.data, 0x400)];
        m.build()
    };
    let mut ok = 0;
    for n in (0..full.len()).step_by(7).chain([full.len() - 1]) {
        if Binary::from_bytes(full[..n].to_vec()).is_ok() {
            ok += 1;
        }
    }
    assert!(
        ok < 5,
        "almost every truncation must be rejected, {ok} were accepted"
    );
}

#[test]
fn single_byte_corruption_never_panics() {
    let mut m = MiniElf {
        build_id: Some(vec![9; 20]),
        ..MiniElf::default()
    };
    let l = m.layout();
    m.relocs = vec![(l.data, 0x400), (l.data + 8, 0x500)];
    let good = m.build();
    for i in 0..good.len().min(0x500) {
        for x in [0x00u8, 0xff, 0x80] {
            let mut v = good.clone();
            v[i] = x;
            if let Ok(b) = Binary::from_bytes(v) {
                // Whatever parsed must also be safe to query.
                let _ = b.pointer_at(Va(l.data));
                let _ = b.slice_va(Va(l.text), 4);
                let _ = scan_strings(&b, 3);
            }
        }
    }
}

#[test]
fn sections_missing_is_a_warning_not_an_error() {
    let m = MiniElf {
        sections: false,
        ..MiniElf::default()
    };
    let b = Binary::from_bytes(m.build()).unwrap();
    assert!(b.sections.is_empty());
    assert!(b.warnings.iter().any(|w| w.contains("no section headers")));
    assert!(b.is_executable(m.layout().text));
}

#[test]
fn entry_outside_executable_region_warns() {
    let m = MiniElf {
        entry: Some(0x400),
        ..MiniElf::default()
    };
    let b = Binary::from_bytes(m.build()).unwrap();
    assert!(b.warnings.iter().any(|w| w.contains("entry point")));
}

#[test]
fn non_pie_executable_is_not_reported_as_pie() {
    let m = MiniElf {
        pie: false,
        ..MiniElf::default()
    };
    let b = Binary::from_bytes(m.build()).unwrap();
    assert!(!b.header.pie);
    assert_eq!(b.header.kind, crate::ElfKind::Executable);
}
