use rustone_binary::{Binary, testing::MiniElf};
use rustone_functions::{FunctionConfig, recover_metadata};

use crate::*;

fn build(m: &MiniElf) -> (Binary, XrefIndex) {
    let b = Binary::from_bytes(m.build()).unwrap();
    let ft = recover_metadata(&b, &FunctionConfig::default()).unwrap();
    let (ix, _, _) = build_index(&b, &ft).unwrap();
    (b, ix)
}

#[test]
fn indexes_calls_rip_relative_and_pointer_references() {
    let l0 = MiniElf::default().layout();
    // entry: call +0x20 ; lea rax,[rip+X] -> rodata "hello" ; mov rbx,[rip+Y] -> data ; ret
    let t0 = l0.text;
    let lea_next = t0 + 5 + 7;
    let mov_next = lea_next + 7;
    let mut text = vec![0xE8, 0x1B, 0, 0, 0]; // call t0+5+0x1b = t0+0x20
    text.extend_from_slice(&[0x48, 0x8D, 0x05]);
    text.extend_from_slice(&((l0.rodata as i64 - lea_next as i64) as i32).to_le_bytes());
    text.extend_from_slice(&[0x48, 0x8B, 0x1D]);
    text.extend_from_slice(&((l0.data as i64 - mov_next as i64) as i32).to_le_bytes());
    text.push(0xC3);
    text.resize(0x30, 0xCC);
    let mut m = MiniElf {
        text,
        ..MiniElf::default()
    };
    let l = m.layout();
    assert_eq!(
        l.text, t0,
        "text address must not depend on text length here"
    );
    assert_eq!(l.rodata, l0.rodata);
    m.relocs = vec![(l.data + 8, l.text as i64)];
    // adding a relocation moves .data; recompute the displacement of the mov accordingly
    let l = m.layout();
    let t = l.text;
    let mov_next = t + 5 + 7 + 7;
    let at = 5 + 7 + 3;
    m.text[at..at + 4].copy_from_slice(&((l.data as i64 - mov_next as i64) as i32).to_le_bytes());
    m.relocs = vec![(l.data + 8, t as i64)];
    let (b, ix) = build(&m);
    assert!(ix.validate().is_ok());
    let call = ix.refs_to(t + 0x20);
    assert_eq!(call.len(), 1);
    assert_eq!((call[0].from, call[0].kind), (t, XrefKind::Call));
    let s = ix.refs_to(l.rodata);
    assert_eq!(s.len(), 1);
    assert_eq!((s[0].from, s[0].kind), (t + 5, XrefKind::AddressOf));
    assert_eq!(s[0].class(&b), XrefClass::CodeToData);
    let d = ix.refs_to(l.data);
    assert_eq!((d[0].from, d[0].kind), (t + 12, XrefKind::DataAccess));
    let p = ix.refs_to(t);
    assert_eq!(p.len(), 1, "the relocation-resolved pointer");
    assert_eq!(
        (p[0].from, p[0].kind, p[0].class(&b)),
        (l.data + 8, XrefKind::Pointer, XrefClass::DataToCode)
    );
    assert_eq!(ix.refs_from(t, t + 20).len(), 3);
    assert_eq!(ix.count_to(t + 0x20), 1);
    assert!(ix.refs_to(0xffff_ffff_ffff).is_empty());
}

#[test]
fn branches_inside_a_function_are_not_references() {
    // entry function [t, t+16): jmp +0 ; je +0 ; jmp -> t+0x20 (outside) ; ret
    let mut text = vec![0xE9, 0, 0, 0, 0, 0x0F, 0x84, 0, 0, 0, 0, 0xC3];
    text.resize(0x40, 0xCC);
    let m = MiniElf {
        text,
        ..MiniElf::default()
    };
    let b = Binary::from_bytes(m.build()).unwrap();
    let mut ft = recover_metadata(&b, &FunctionConfig::default()).unwrap();
    // Give the entry an exact extent so that the branches inside it are recognisable.
    ft.functions[0].len = 16;
    let (ix, _, st) = build_index(&b, &ft).unwrap();
    assert_eq!(st.intra_function_branches_skipped, 2);
    assert_eq!(
        ix.iter()
            .filter(|x| matches!(x.kind, XrefKind::Jump | XrefKind::CondJump))
            .count(),
        0
    );
}

#[test]
fn the_index_is_deterministic_and_sorted() {
    let mut text = Vec::new();
    for i in 0..200u32 {
        text.extend_from_slice(&[0xE8]);
        text.extend_from_slice(&(((i * 7) % 90) as i32 * 5).to_le_bytes());
    }
    text.push(0xC3);
    let m = MiniElf {
        text,
        ..MiniElf::default()
    };
    let (_, a) = build(&m);
    let (_, b) = build(&m);
    assert_eq!(a, b);
    assert!(a.validate().is_ok());
    assert!(a.len() > 100);
    // from-ordering agrees with brute force
    let t = m.layout().text;
    let brute: Vec<_> = a
        .iter()
        .filter(|x| x.from >= t && x.from < t + 50)
        .map(|x| (x.from, x.to))
        .collect();
    let mut got: Vec<_> = a
        .refs_from(t, t + 50)
        .iter()
        .map(|x| (x.from, x.to))
        .collect();
    got.sort_unstable();
    let mut brute = brute;
    brute.sort_unstable();
    assert_eq!(got, brute);
}

#[test]
fn validate_rejects_corrupt_indexes() {
    let ix = XrefIndex::from_raw(vec![(5, 1, 0), (5, 2, 0), (9, 1, 3)]);
    assert!(ix.validate().is_ok());
    let mut bad = ix.clone();
    bad.kind[0] = 99;
    assert!(bad.validate().is_err());
    let mut bad = ix.clone();
    bad.to.swap(0, 2);
    assert!(bad.validate().is_err());
    let mut bad = ix;
    bad.from.pop();
    assert!(bad.validate().is_err());
}

#[test]
fn duplicates_collapse_and_kinds_roundtrip() {
    let ix = XrefIndex::from_raw(vec![(1, 2, 0), (1, 2, 0), (1, 2, 3)]);
    assert_eq!(ix.len(), 2);
    for k in 0..8u8 {
        assert_eq!(XrefKind::from_u8(k).unwrap() as u8, k);
    }
    assert!(XrefKind::from_u8(8).is_none());
}

#[test]
fn non_pie_data_pointers_are_found_by_value_and_only_there() {
    let base = MiniElf::default();
    let l = base.layout();
    // rodata: 8 bytes of text address at an 8-aligned slot
    let mut rodata = vec![0u8; 8];
    rodata.extend_from_slice(&l.text.to_le_bytes());
    let mut pie = MiniElf {
        rodata: rodata.clone(),
        ..MiniElf::default()
    };
    let l = pie.layout();
    rodata[8..16].copy_from_slice(&l.text.to_le_bytes());
    pie.rodata = rodata.clone();
    let (_, ix) = build(&pie);
    assert_eq!(
        ix.iter()
            .filter(|x| x.kind == XrefKind::LiteralPointer)
            .count(),
        0,
        "PIE: a bare value proves nothing"
    );
    let nopie = MiniElf {
        pie: false,
        rodata,
        ..MiniElf::default()
    };
    assert_eq!(nopie.layout().text, l.text);
    let (_, ix) = build(&nopie);
    let lp: Vec<_> = ix
        .iter()
        .filter(|x| x.kind == XrefKind::LiteralPointer)
        .collect();
    assert_eq!(lp.len(), 1, "{lp:?}");
    assert_eq!((lp[0].from, lp[0].to), (l.rodata + 8, l.text));
    assert!(
        XrefKind::LiteralPointer.is_data_pointer()
            && XrefKind::Pointer.is_data_pointer()
            && !XrefKind::Call.is_data_pointer()
    );
}
