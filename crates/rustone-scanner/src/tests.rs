use rustone_binary::{Binary, testing::MiniElf};
use rustone_core::testing::{Variant, build};
use rustone_functions::{FunctionConfig, recover_metadata};

use crate::*;

fn elf(text: Vec<u8>) -> (Binary, u64) {
    let m = MiniElf {
        text,
        ..MiniElf::default()
    };
    let at = m.layout().text;
    (Binary::from_bytes(m.build()).unwrap(), at)
}

#[test]
fn pattern_parsing_rejects_weak_or_malformed_patterns() {
    assert!(Pattern::parse("48 8B ?? 05 11 22").is_ok());
    assert_eq!(Pattern::parse(""), Err(ParseError::Empty));
    assert!(matches!(
        Pattern::parse("48 8B ZZ 05 11"),
        Err(ParseError::Token(_))
    ));
    assert!(
        matches!(Pattern::parse("4 8B 11 22 33"), Err(ParseError::Token(_))),
        "single digit"
    );
    assert_eq!(
        Pattern::parse("?? ?? ?? ?? ?? ??"),
        Err(ParseError::EdgeWildcard)
    );
    assert_eq!(
        Pattern::parse("48 ?? ?? ?? ?? 89"),
        Err(ParseError::TooFewLiterals(2))
    );
    assert_eq!(
        Pattern::parse("?? 48 8B 05 11"),
        Err(ParseError::EdgeWildcard)
    );
    assert_eq!(
        Pattern::parse("48 8B 05 11 ??"),
        Err(ParseError::EdgeWildcard)
    );
    assert_eq!(Pattern::parse(&"90 ".repeat(600)), Err(ParseError::TooLong));
    assert_eq!(
        Pattern::parse("48 8b ? 05 11 22").unwrap().canonical(),
        "48 8B ?? 05 11 22"
    );
    assert!(Pattern::parse_with("E8 ?? ?? ?? ?? 48 89 E5", &["rel32:1:5"]).is_ok());
    assert!(
        Pattern::parse_with("E8 ?? ?? ?? ?? 48 89 E5", &["rel32:1:40"]).is_err(),
        "end beyond pattern"
    );
    assert!(Pattern::parse_with("E8 ?? ?? ?? ?? 48 89 E5", &["rel32:1:3"]).is_err());
    assert!(Pattern::parse_with("E8 ?? ?? ?? ?? 48 89 E5", &["bogus"]).is_err());
}

#[test]
fn wildcards_match_and_the_anchor_is_the_longest_literal_run() {
    let p = Pattern::parse("48 8B ?? 05 11 22 33 ?? 99 AA").unwrap();
    assert_eq!(p.anchor(), (3, &[0x05u8, 0x11, 0x22, 0x33][..]));
    assert!(p.matches_at(&[0x48, 0x8B, 0xFF, 0x05, 0x11, 0x22, 0x33, 0x00, 0x99, 0xAA]));
    assert!(!p.matches_at(&[0x48, 0x8B, 0xFF, 0x05, 0x11, 0x22, 0x34, 0x00, 0x99, 0xAA]));
    assert!(
        !p.matches_at(&[0x48, 0x8B]),
        "haystack shorter than the pattern"
    );
}

#[test]
fn scan_finds_every_match_including_overlaps_and_edges() {
    let mut text = vec![0xCC; 64];
    for at in [0, 40, 60] {
        text[at..at + 4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    }
    text[20..25].copy_from_slice(&[0xAA; 5]); // a self-overlapping run
    let (b, base) = elf(text);
    let p = Pattern::parse("DE AD BE EF").unwrap();
    let ms = scan(&b, &p, &Scope::default()).unwrap();
    assert_eq!(
        ms.iter().map(|m| m.address - base).collect::<Vec<_>>(),
        [0, 40, 60],
        "first byte, middle, last 4 bytes"
    );
    let p = Pattern::parse("AA AA AA AA").unwrap();
    let ms = scan(&b, &p, &Scope::default()).unwrap();
    assert_eq!(
        ms.iter().map(|m| m.address - base).collect::<Vec<_>>(),
        [20, 21],
        "overlapping matches are both reported"
    );
    let p = Pattern::parse("DE AD BE EF CC").unwrap();
    assert_eq!(
        scan(&b, &p, &Scope::default()).unwrap().len(),
        2,
        "the occurrence at the very end has no following byte"
    );
}

#[test]
fn ambiguity_is_reported_never_resolved_by_taking_the_first() {
    let mut text = vec![0xCC; 64];
    text[8..12].copy_from_slice(&[1, 2, 3, 4]);
    text[40..44].copy_from_slice(&[1, 2, 3, 4]);
    text[44] = 0x77;
    let (b, base) = elf(text);
    let p = Pattern::parse("01 02 03 04").unwrap();
    match resolve(&b, &p, &Scope::default(), None).unwrap() {
        Outcome::Ambiguous(v) => assert_eq!(
            v.iter().map(|m| m.address - base).collect::<Vec<_>>(),
            [8, 40]
        ),
        other => panic!("{other:?}"),
    }
    let p = Pattern::parse("01 02 03 04 CC CC").unwrap();
    assert!(
        matches!(resolve(&b, &p, &Scope::default(), None).unwrap(), Outcome::Unique(m) if m.address == base + 8),
        "context separates the two"
    );
    let p = Pattern::parse("09 09 09 09").unwrap();
    assert_eq!(
        resolve(&b, &p, &Scope::default(), None).unwrap(),
        Outcome::NotFound
    );
    let p = Pattern::parse("01 02 03 04 77").unwrap();
    assert!(
        matches!(resolve(&b, &p, &Scope::default(), None).unwrap(), Outcome::Unique(m) if m.address == base + 40),
        "more context disambiguates"
    );
}

#[test]
fn scope_filters_sections_and_ranges() {
    let mut m = MiniElf {
        text: vec![0xCC; 32],
        rodata: vec![0; 32],
        ..MiniElf::default()
    };
    m.text[4..8].copy_from_slice(&[9, 8, 7, 6]);
    m.rodata[4..8].copy_from_slice(&[9, 8, 7, 6]);
    let l = m.layout();
    let b = Binary::from_bytes(m.build()).unwrap();
    let p = Pattern::parse("09 08 07 06").unwrap();
    assert_eq!(
        scan(&b, &p, &Scope::default()).unwrap().len(),
        1,
        "executable sections only by default"
    );
    let everywhere = Scope {
        executable_only: false,
        ..Scope::default()
    };
    assert_eq!(scan(&b, &p, &everywhere).unwrap().len(), 2);
    let ro = Scope {
        executable_only: false,
        sections: vec![".rodata".into()],
        ..Scope::default()
    };
    assert_eq!(scan(&b, &p, &ro).unwrap()[0].address, l.rodata + 4);
    let window = Scope {
        range: Some((l.text + 5, l.text + 32)),
        ..Scope::default()
    };
    assert!(
        scan(&b, &p, &window).unwrap().is_empty(),
        "the match starts before the window"
    );
    let window = Scope {
        range: Some((l.text, l.text + 8)),
        ..Scope::default()
    };
    assert_eq!(scan(&b, &p, &window).unwrap().len(), 1);
}

#[test]
fn rel32_and_rip_relative_resolution_with_adjustments() {
    // call +0x20 ; lea rax,[rip+0x100] ; padding
    let mut text = vec![0xE8, 0x1B, 0, 0, 0, 0x48, 0x8D, 0x05, 0x20, 0, 0, 0];
    text.resize(0x40, 0xCC);
    let (b, base) = elf(text);
    let call = Pattern::parse_with("E8 ?? ?? ?? ?? 48 8D 05", &["rel32:1:5"]).unwrap();
    let ms = scan(&b, &call, &Scope::default()).unwrap();
    assert_eq!((ms[0].address, ms[0].resolved), (base, base + 5 + 0x1B));
    let lea = Pattern::parse_with("48 8D 05 ?? ?? ?? ?? CC", &["rel32:3:7", "add:8"]).unwrap();
    let ms = scan(&b, &lea, &Scope::default()).unwrap();
    assert_eq!(ms[0].resolved, base + 5 + 7 + 0x20 + 8);
    // a target outside the image is dropped instead of reported
    let mut text = vec![0xE8, 0xFF, 0xFF, 0xFF, 0x7F, 0x90, 0x90, 0x90];
    text.resize(16, 0xCC);
    let (b, _) = elf(text);
    let p = Pattern::parse_with("E8 ?? ?? ?? ?? 90 90 90", &["rel32:1:5"]).unwrap();
    assert!(scan(&b, &p, &Scope::default()).unwrap().is_empty());
}

#[test]
fn function_boundary_validation_filters_matches() {
    let mut text = vec![0xCC; 64];
    text[0..5].copy_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0xC3]); // entry function start
    text[30..35].copy_from_slice(&[0x55, 0x48, 0x89, 0xE5, 0xC3]); // same bytes, not a known function
    let (b, base) = elf(text);
    let ft = recover_metadata(&b, &FunctionConfig::default()).unwrap();
    let p = Pattern::parse("55 48 89 E5").unwrap();
    let strict = Scope {
        require_function_start: true,
        ..Scope::default()
    };
    match resolve(&b, &p, &strict, Some(&ft)).unwrap() {
        Outcome::Unique(m) => assert_eq!((m.address, m.at_function_start), (base, true)),
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        resolve(&b, &p, &Scope::default(), Some(&ft)).unwrap(),
        Outcome::Ambiguous(_)
    ));
    assert!(
        resolve(&b, &p, &strict, None).is_err(),
        "strict mode without a table is an error, not a silent pass"
    );
}

#[test]
fn the_cache_is_keyed_by_executable_identity() {
    let mut a_text = vec![0xCC; 32];
    a_text[4..8].copy_from_slice(&[1, 2, 3, 4]);
    let mut b_text = a_text.clone();
    b_text[20..24].copy_from_slice(&[1, 2, 3, 4]); // a different binary: one more match
    let (a, _) = elf(a_text);
    let (b, _) = elf(b_text);
    assert_ne!(a.id.sha256, b.id.sha256);
    let p = Pattern::parse("01 02 03 04").unwrap();
    let mut c = ScanCache::default();
    assert_eq!(c.scan(&a, &p, &Scope::default(), None).unwrap().len(), 1);
    assert_eq!((c.hits, c.misses), (0, 1));
    assert_eq!(c.scan(&a, &p, &Scope::default(), None).unwrap().len(), 1);
    assert_eq!((c.hits, c.misses), (1, 1));
    assert_eq!(
        c.scan(&b, &p, &Scope::default(), None).unwrap().len(),
        2,
        "b must not see a's cached answer"
    );
    assert_eq!((c.hits, c.misses), (1, 2));
    assert_eq!(c.len(), 2);
}

#[test]
fn large_sections_are_chunked_without_losing_or_duplicating_matches() {
    // 20 MiB of text with a match straddling each 8 MiB chunk boundary and one at the very end.
    let mut text = vec![0xCCu8; 20 << 20];
    let chunk = 8 << 20;
    for at in [chunk - 2, 2 * chunk - 3, 5, text.len() - 4] {
        text[at..at + 4].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    }
    let (b, base) = elf(text);
    let p = Pattern::parse("DE AD BE EF").unwrap();
    let got: Vec<u64> = scan(&b, &p, &Scope::default())
        .unwrap()
        .iter()
        .map(|m| m.address - base)
        .collect();
    assert_eq!(
        got,
        [5, chunk as u64 - 2, 2 * chunk as u64 - 3, (20u64 << 20) - 4]
    );
}

#[test]
fn signatures_on_real_compiled_code_and_their_ambiguity() {
    let Some(built) = build(&Variant::new("shapes.cpp", &["-O1", "-fno-pie", "-no-pie"])) else {
        return;
    };
    let b = Binary::open(&built.stripped).unwrap();
    let truth = Binary::open(&built.unstripped).unwrap();
    let sym = |n: &str| {
        truth
            .static_symbols()
            .into_iter()
            .find(|s| s.name == n)
            .unwrap()
    };
    let (add, mul) = (sym("plain_add"), sym("plain_mul"));
    // Take the exact bytes of plain_add as the signature: it must find plain_add ...
    let bytes: Vec<String> = b
        .slice_va(rustone_core::Va(add.address), add.size)
        .unwrap()
        .iter()
        .map(|x| format!("{x:02X}"))
        .collect();
    let mut text = bytes.join(" ");
    if add.size < 4 {
        text += " CC CC CC CC";
    }
    let p = Pattern::parse(&text);
    if let Ok(p) = p {
        let r = resolve(&b, &p, &Scope::default(), None).unwrap();
        match r {
            Outcome::Unique(m) => assert_eq!(m.address, add.address),
            Outcome::Ambiguous(v) => assert!(
                v.iter().any(|m| m.address == add.address),
                "the true location must be among the matches"
            ),
            Outcome::NotFound => panic!("the exact bytes of a function were not found"),
        }
    }
    assert_ne!(add.address, mul.address);
}
