use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Mnemonic, OpKind, Register};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanEventKind {
    /// `call rel32` (direct).
    Call,
    /// `jmp rel` (direct, unconditional).
    Jump,
    /// `jcc rel` (direct, conditional).
    CondJump,
    /// `lea reg, [rip+disp]` — an address is formed; nothing is read.
    AddressOf,
    /// Any other instruction with a `[rip+disp]` operand — the location is read or written.
    DataAccess,
    /// `call/jmp [rip+disp]` — control flows through the pointer stored there.
    IndirectThroughMemory,
    /// A 32/64-bit immediate whose value lies in the supplied absolute range (non-PIE code forms
    /// addresses this way: `mov edi, OFFSET str`). Value-matched, so weaker than a RIP-relative operand.
    ImmediateAddress,
    /// A `[disp32]` memory operand with no base, index or segment whose address lies in the range.
    AbsoluteMemory,
}

#[derive(Debug, Clone, Copy)]
pub struct ScanEvent {
    /// Address of the instruction.
    pub from: u64,
    pub kind: ScanEventKind,
    /// Absolute target (branch target or the address the RIP-relative operand designates).
    pub target: u64,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScanStats {
    pub instructions: u64,
    pub invalid: u64,
    pub bytes: u64,
}

/// Decode `code` (located at `address`) and report control-flow / RIP-relative events.
/// `absolute` is an optional `[lo, hi)` range of link-time addresses to match immediates and
/// absolute memory operands against (only meaningful for non-PIE code).
/// Allocation-free per instruction; invalid bytes are skipped one at a time and counted.
pub fn scan(
    code: &[u8],
    address: u64,
    absolute: Option<(u64, u64)>,
    mut sink: impl FnMut(ScanEvent),
) -> ScanStats {
    let mut dec = Decoder::with_ip(64, code, address, DecoderOptions::NONE);
    let mut st = ScanStats {
        bytes: code.len() as u64,
        ..ScanStats::default()
    };
    let mut i = iced_x86::Instruction::default();
    while dec.can_decode() {
        dec.decode_out(&mut i);
        st.instructions += 1;
        if i.code() == Code::INVALID {
            st.invalid += 1;
            // Resume one byte after the start of the bad instruction (see `Disassembler`).
            let resume = dec.position().min(code.len());
            let start = (i.ip().wrapping_sub(address)) as usize;
            if resume > start + 1 && start < code.len() {
                let _ = dec.set_position(start + 1);
                dec.set_ip(i.ip().wrapping_add(1));
            }
            continue;
        }
        let from = i.ip();
        let direct = matches!(
            i.op0_kind(),
            OpKind::NearBranch64 | OpKind::NearBranch32 | OpKind::NearBranch16
        );
        if direct {
            let kind = match i.flow_control() {
                FlowControl::Call => Some(ScanEventKind::Call),
                FlowControl::UnconditionalBranch => Some(ScanEventKind::Jump),
                FlowControl::ConditionalBranch => Some(ScanEventKind::CondJump),
                _ => None,
            };
            if let Some(kind) = kind {
                sink(ScanEvent {
                    from,
                    kind,
                    target: i.near_branch_target(),
                });
                continue;
            }
        }
        if let Some((lo, hi)) = absolute {
            let mut hit = false;
            for n in 0..i.op_count() {
                match i.op_kind(n) {
                    OpKind::Immediate32to64 | OpKind::Immediate32 | OpKind::Immediate64 => {
                        let v = i.immediate(n);
                        if v >= lo && v < hi && !hit {
                            sink(ScanEvent {
                                from,
                                kind: ScanEventKind::ImmediateAddress,
                                target: v,
                            });
                            hit = true;
                        }
                    }
                    OpKind::Memory
                        if i.memory_base() == Register::None
                            && i.memory_index() == Register::None
                            && i.segment_prefix() == Register::None =>
                    {
                        let v = i.memory_displacement64();
                        if v >= lo && v < hi && !hit {
                            sink(ScanEvent {
                                from,
                                kind: ScanEventKind::AbsoluteMemory,
                                target: v,
                            });
                            hit = true;
                        }
                    }
                    _ => {}
                }
            }
            if hit {
                continue;
            }
        }
        if i.memory_base() == Register::RIP && i.is_ip_rel_memory_operand() {
            let target = i.ip_rel_memory_address();
            let kind = if i.mnemonic() == Mnemonic::Lea {
                ScanEventKind::AddressOf
            } else if matches!(
                i.flow_control(),
                FlowControl::IndirectCall | FlowControl::IndirectBranch
            ) && i.memory_base() == Register::RIP
            {
                ScanEventKind::IndirectThroughMemory
            } else {
                ScanEventKind::DataAccess
            };
            sink(ScanEvent { from, kind, target });
        }
    }
    st
}
