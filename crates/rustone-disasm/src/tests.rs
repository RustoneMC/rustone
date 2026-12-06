use crate::*;

fn dis(bytes: &[u8], ip: u64) -> Vec<Insn> {
    Disassembler::new(bytes, ip).collect()
}

#[test]
fn decodes_calls_jumps_and_returns() {
    // call +0x10 ; jmp -2 ; je +0 ; ret ; nop ; int3 ; ud2
    let code = [
        0xE8, 0x10, 0, 0, 0, 0xEB, 0xFE, 0x74, 0x00, 0xC3, 0x90, 0xCC, 0x0F, 0x0B,
    ];
    let v = dis(&code, 0x1000);
    assert_eq!(
        v.iter().map(|i| i.class).collect::<Vec<_>>(),
        [
            InsnClass::Call,
            InsnClass::Jump,
            InsnClass::CondJump,
            InsnClass::Return,
            InsnClass::Nop,
            InsnClass::Trap,
            InsnClass::Trap
        ]
    );
    assert_eq!(v[0].direct_target(), Some(0x1000 + 5 + 0x10));
    assert_eq!(v[1].direct_target(), Some(0x1005), "jmp -2 targets itself");
    assert_eq!(v[2].direct_target(), Some(0x1009));
    assert_eq!(v[3].flow, Flow::Return);
    assert_eq!(v[5].flow, Flow::Halt);
    assert_eq!(v[6].flow, Flow::Halt);
    assert!(
        v[1].is_terminator()
            && v[3].is_terminator()
            && !v[0].is_terminator()
            && !v[2].is_terminator()
    );
    assert_eq!(v[0].address, 0x1000);
    assert_eq!(v[1].address, 0x1005);
    assert_eq!(
        v.iter().map(|i| u64::from(i.len)).sum::<u64>(),
        code.len() as u64
    );
}

#[test]
fn rip_relative_operands_are_resolved_to_absolute_addresses() {
    // lea rax, [rip+0x100] ; mov rbx, [rip-0x10]
    let code = [
        0x48, 0x8D, 0x05, 0x00, 0x01, 0, 0, 0x48, 0x8B, 0x1D, 0xF0, 0xFF, 0xFF, 0xFF,
    ];
    let v = dis(&code, 0x2000);
    assert_eq!(v[0].class, InsnClass::Lea);
    assert_eq!(v[0].rip_targets(), vec![0x2000 + 7 + 0x100]);
    assert_eq!(v[1].class, InsnClass::Move);
    assert_eq!(v[1].rip_targets(), vec![0x2007 + 7 - 0x10]);
    assert!(v[0].text.contains("lea") && v[0].text.contains("rax"));
}

#[test]
fn indirect_transfers_are_distinguished_from_direct_ones() {
    // call rax ; jmp [rip+0x20] ; call [rax+8]
    let code = [0xFF, 0xD0, 0xFF, 0x25, 0x20, 0, 0, 0, 0xFF, 0x50, 0x08];
    let v = dis(&code, 0x3000);
    assert_eq!(
        v[0].flow,
        Flow::Call(Target::IndirectRegister("rax".into()))
    );
    assert!(
        matches!(&v[1].flow, Flow::Jump(Target::IndirectMemory(m)) if m.rip_target == Some(0x3000 + 2 + 6 + 0x20))
    );
    assert!(
        matches!(&v[2].flow, Flow::Call(Target::IndirectMemory(m)) if m.base.as_deref() == Some("rax") && m.disp == 8 && m.rip_target.is_none())
    );
    assert_eq!(v[0].direct_target(), None);
}

#[test]
fn invalid_bytes_are_reported_not_fatal() {
    // 0x06 is invalid in 64-bit mode; then a ret.
    let v = dis(&[0x06, 0xC3], 0x10);
    assert!(v[0].is_invalid() && v[0].len == 1 && v[0].flow == Flow::Invalid);
    assert_eq!(v[1].class, InsnClass::Return);
    assert_eq!(v[1].address, 0x11);
    // A truncated instruction at the end of the slice.
    let v = dis(&[0xE8, 0x01], 0);
    assert!(v[0].is_invalid());
    // Empty input.
    assert!(dis(&[], 0).is_empty());
}

#[test]
fn arbitrary_bytes_never_panic_and_always_make_progress() {
    let mut seed = 0x1234_5678_9abc_def0u64;
    let mut buf = vec![0u8; 4096];
    for _ in 0..50 {
        for b in buf.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
        let v = dis(&buf, 0x400000);
        assert!(!v.is_empty());
        assert_eq!(
            v.iter().map(|i| u64::from(i.len)).sum::<u64>(),
            buf.len() as u64,
            "decoding tiles the input exactly"
        );
        let mut ev = Vec::new();
        let stats = scan(&buf, 0x400000, None, |e| ev.push(e));
        assert_eq!(
            stats.instructions,
            v.len() as u64,
            "scan and the streaming decoder see the same instructions"
        );
        assert_eq!(
            stats.invalid,
            v.iter().filter(|i| i.is_invalid()).count() as u64
        );
        let direct: Vec<u64> = v
            .iter()
            .flat_map(|i| i.direct_target().into_iter().chain(i.rip_targets()))
            .collect();
        assert_eq!(direct, ev.iter().map(|e| e.target).collect::<Vec<_>>());
    }
}

#[test]
fn scan_reports_events_with_kinds() {
    // call +0 ; jmp +0 ; je +0 ; lea rax,[rip+0] ; mov rax,[rip+0] ; call [rip+0] ; ret
    let code: Vec<u8> = [
        &[0xE8, 0, 0, 0, 0][..],
        &[0xE9, 0, 0, 0, 0],
        &[0x0F, 0x84, 0, 0, 0, 0],
        &[0x48, 0x8D, 0x05, 0, 0, 0, 0],
        &[0x48, 0x8B, 0x05, 0, 0, 0, 0],
        &[0xFF, 0x15, 0, 0, 0, 0],
        &[0xC3],
    ]
    .concat();
    let mut ev = Vec::new();
    let st = scan(&code, 0x1000, None, |e| ev.push(e));
    assert_eq!(st.instructions, 7);
    assert_eq!(st.invalid, 0);
    let kinds: Vec<_> = ev.iter().map(|e| e.kind).collect();
    assert_eq!(
        kinds,
        [
            ScanEventKind::Call,
            ScanEventKind::Jump,
            ScanEventKind::CondJump,
            ScanEventKind::AddressOf,
            ScanEventKind::DataAccess,
            ScanEventKind::IndirectThroughMemory
        ]
    );
    assert_eq!(ev[0].from, 0x1000);
    assert_eq!(ev[0].target, 0x1005);
    assert_eq!(ev[3].target, 0x1000 + 5 + 5 + 6 + 7);
    // The streaming decoder agrees with the lean scan on every target.
    let s: Vec<u64> = dis(&code, 0x1000)
        .iter()
        .flat_map(|i| i.direct_target().into_iter().chain(i.rip_targets()))
        .collect();
    assert_eq!(s, ev.iter().map(|e| e.target).collect::<Vec<_>>());
}

#[test]
fn the_decoder_trait_is_usable_as_a_plug_in_point() {
    fn first_len(d: &dyn InstructionDecoder, b: &[u8]) -> u8 {
        d.decode(b, 0).len
    }
    assert_eq!(first_len(&IcedDecoder, &[0x48, 0x89, 0xE5]), 3);
}

#[test]
fn absolute_addresses_are_matched_by_value_only_when_asked() {
    // mov edi, 0x402010 ; mov rax, [0x402020] ; mov eax, 5 ; mov [rax], 0x402030 ; ret
    let code = [
        &[0xBF, 0x10, 0x20, 0x40, 0x00][..],
        &[0x48, 0x8B, 0x04, 0x25, 0x20, 0x20, 0x40, 0x00],
        &[0xB8, 0x05, 0, 0, 0],
        &[0x48, 0xC7, 0x00, 0x30, 0x20, 0x40, 0x00],
        &[0xC3],
    ]
    .concat();
    let mut none = Vec::new();
    scan(&code, 0x401000, None, |e| none.push(e));
    assert!(
        none.is_empty(),
        "without a range nothing is matched: {none:?}"
    );
    let mut ev = Vec::new();
    scan(&code, 0x401000, Some((0x400000, 0x410000)), |e| ev.push(e));
    assert_eq!(
        ev.iter().map(|e| (e.kind, e.target)).collect::<Vec<_>>(),
        [
            (ScanEventKind::ImmediateAddress, 0x402010),
            (ScanEventKind::AbsoluteMemory, 0x402020),
            (ScanEventKind::ImmediateAddress, 0x402030)
        ]
    );
    assert_eq!(ev[0].from, 0x401000);
}
