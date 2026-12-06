use rustone_binary::{Binary, testing::MiniElf};
use rustone_core::Va;

use crate::*;

fn bin_with(text: Vec<u8>) -> (Binary, u64) {
    let m = MiniElf {
        text,
        sections: true,
        ..MiniElf::default()
    };
    let at = m.layout().text;
    (Binary::from_bytes(m.build()).unwrap(), at)
}

fn table_of(bin: &Binary) -> FunctionTable {
    // MiniElf has no .eh_frame: metadata comes from the entry point only.
    recover_metadata(bin, &FunctionConfig::default()).unwrap()
}

#[test]
fn entry_point_is_the_only_metadata_without_unwind_tables() {
    let (b, at) = bin_with(vec![0xC3; 8]);
    let t = table_of(&b);
    assert_eq!(t.functions.len(), 1);
    let f = t.functions[0];
    assert_eq!((f.start, f.class, f.len), (at, FunctionClass::Confirmed, 0));
    assert_eq!(f.source_names(), ["entry_point"]);
    assert!(f.limitation().contains("end is not known"));
    assert!(t.stats.anomalies.iter().any(|a| a.contains("no .eh_frame")));
}

#[test]
fn call_targets_become_candidates_only_when_they_decode() {
    // entry: call +0x10 ; call +0x20 (-> padding int3) ; ret ; pad ; callee: ret ; ...
    let mut text = vec![0xE8, 0x0B, 0, 0, 0, 0xE8, 0x1B, 0, 0, 0, 0xC3];
    text.resize(0x40, 0xCC);
    text[16] = 0x55; // callee at +16: push rbp ; ret
    text[17] = 0xC3;
    // second call target (+0x20+10 = +0x25) is int3 padding
    let (b, at) = bin_with(text);
    let mut t = table_of(&b);
    let targets = [
        CallTarget {
            target: at + 16,
            calls: 1,
            jumps: 0,
        },
        CallTarget {
            target: at + 0x25,
            calls: 1,
            jumps: 0,
        },
        CallTarget {
            target: 0xdead_0000,
            calls: 1,
            jumps: 0,
        },
    ];
    t.refine(&b, &targets);
    assert_eq!(
        t.functions
            .iter()
            .map(|f| (f.start, f.class))
            .collect::<Vec<_>>(),
        vec![
            (at, FunctionClass::Confirmed),
            (at + 16, FunctionClass::Candidate)
        ]
    );
    let cand = t.get(at + 16).unwrap();
    assert_eq!(cand.len, 0);
    assert_eq!(cand.source_names(), ["direct_call"]);
    assert!(cand.limitation().contains("end is unknown"));
    assert_eq!(t.stats.candidates, 1);
    assert_eq!(t.stats.candidates_rejected, 1, "the int3 target");
    assert_eq!(t.stats.call_targets_outside_code, 1);
}

#[test]
fn jump_only_targets_do_not_create_functions() {
    let (b, at) = bin_with(vec![0x55, 0xC3, 0x90, 0x90]);
    let mut t = table_of(&b);
    t.refine(
        &b,
        &[CallTarget {
            target: at + 1,
            calls: 0,
            jumps: 3,
        }],
    );
    assert_eq!(t.functions.len(), 1);
}

#[test]
fn containing_distinguishes_exact_from_estimated() {
    let t = FunctionTable {
        functions: vec![
            Function {
                start: 100,
                len: 50,
                class: FunctionClass::Confirmed,
                sources: source::EH_FRAME,
                thunk: false,
            },
            Function {
                start: 200,
                len: 0,
                class: FunctionClass::Candidate,
                sources: source::DIRECT_CALL,
                thunk: false,
            },
            Function {
                start: 300,
                len: 10,
                class: FunctionClass::Confirmed,
                sources: source::EH_FRAME,
                thunk: false,
            },
        ],
        ..FunctionTable::default()
    };
    assert!(t.containing(99).is_none());
    assert_eq!(t.containing(100).unwrap().function.start, 100);
    assert!(t.containing(100).unwrap().exact);
    assert!(t.containing(149).unwrap().exact);
    assert!(
        t.containing(150).is_none(),
        "gap after a confirmed function"
    );
    let c = t.containing(250).unwrap();
    assert_eq!(c.function.start, 200);
    assert!(
        !c.exact,
        "a candidate of unknown length cannot give an exact answer"
    );
    assert!(t.containing(299).is_some_and(|c| c.function.start == 200));
    assert!(t.containing(310).is_none());
}

fn thunk_of(bytes: &[u8]) -> Option<ThunkInfo> {
    let mut v = bytes.to_vec();
    v.resize(24, 0xCC);
    let (b, at) = bin_with(v);
    let mut t = table_of(&b);
    t.classify_thunks(&b);
    let _ = at;
    t.thunks.first().cloned()
}

#[test]
fn thunk_patterns() {
    // jmp +0x10
    let t = thunk_of(&[0xE9, 0x10, 0, 0, 0]).unwrap();
    assert_eq!(t.kind, ThunkKind::Jump);
    assert!(t.target.is_some());
    // sub rdi, 0x10 ; jmp +0x20
    let t = thunk_of(&[0x48, 0x83, 0xEF, 0x10, 0xE9, 0x20, 0, 0, 0]).unwrap();
    assert_eq!(t.kind, ThunkKind::ThisAdjust { delta: -16 });
    // add rdi, 8 ; jmp
    let t = thunk_of(&[0x48, 0x83, 0xC7, 0x08, 0xE9, 0x20, 0, 0, 0]).unwrap();
    assert_eq!(t.kind, ThunkKind::ThisAdjust { delta: 8 });
    // mov rax,[rdi] ; jmp [rax+8]
    let t = thunk_of(&[0x48, 0x8B, 0x07, 0xFF, 0x60, 0x08]).unwrap();
    assert_eq!(t.kind, ThunkKind::VirtualJump);
    assert_eq!(t.target, None);
    // jmp [rip+0x100]
    assert_eq!(
        thunk_of(&[0xFF, 0x25, 0, 1, 0, 0]).unwrap().kind,
        ThunkKind::PointerJump
    );
    // Not thunks: arbitrary work before the jump, a return, a conditional jump.
    assert!(thunk_of(&[0x48, 0x89, 0xE5, 0xE9, 0x20, 0, 0, 0]).is_none());
    assert!(thunk_of(&[0xC3]).is_none());
    assert!(thunk_of(&[0x74, 0x05, 0xC3]).is_none());
    // A direct jump after a vtable load is not a recognised pattern.
    assert!(thunk_of(&[0x48, 0x8B, 0x07, 0xE9, 0x20, 0, 0, 0]).is_none());
}

#[test]
fn unknown_regions_exclude_padding_and_covered_code() {
    // entry fn (candidate-like, len 0 => swept to ret) ; int3 padding ; unrelated bytes
    let mut text = vec![0x55, 0xC3];
    text.extend_from_slice(&[0xCC; 14]);
    text.extend_from_slice(&[0x48, 0x89, 0xE5, 0x5D, 0xC3, 0xCC, 0xCC, 0xCC]);
    let (b, at) = bin_with(text);
    let mut t = table_of(&b);
    t.compute_unknown(&b);
    assert_eq!(t.unknown.len(), 1);
    assert_eq!(t.unknown[0].range.start, at + 16);
    assert_eq!(t.unknown[0].section, ".text");
    assert_eq!(t.stats.padding_bytes, 14 + 3);
    assert!(t.stats.unknown_region_bytes >= 5);
    let _ = Va(0);
}

#[test]
fn symbols_are_used_only_when_enabled() {
    let (b, _) = bin_with(vec![0xC3; 4]);
    let a = recover_metadata(&b, &FunctionConfig { use_symbols: false }).unwrap();
    assert_eq!(a.stats.symbol_functions, 0);
}
