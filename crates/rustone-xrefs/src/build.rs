use rayon::prelude::*;
use rustone_binary::{Binary, ElfKind};
use rustone_core::{Error, Result, Va};
use rustone_disasm::{ScanEventKind, scan};
use rustone_functions::{CallTarget, Function, FunctionTable};
use serde::{Deserialize, Serialize};

use crate::index::{XrefIndex, XrefKind};

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildStats {
    pub instructions: u64,
    pub invalid_instructions: u64,
    pub segments: u64,
    pub code_refs: u64,
    pub pointer_refs: u64,
    /// Relocations whose target is outside the image or imported.
    pub pointer_slots_skipped: u64,
    /// Aligned data words taken as pointers by value (non-PIE executables only).
    pub literal_pointer_refs: u64,
    pub intra_function_branches_skipped: u64,
    pub refs_outside_image: u64,
}

struct Segment {
    start: u64,
    end: u64,
    /// Function the segment is the body of, when it is one.
    func: Option<(u64, u64)>,
}

/// Decoding segments: every function body and every gap between them, per executable section.
/// Splitting at function boundaries keeps a stretch of non-code from desynchronising the decoder
/// beyond the next boundary.
fn segments(bin: &Binary, ft: &FunctionTable) -> Vec<Segment> {
    let mut out = Vec::new();
    for sec in bin.executable_sections() {
        let (lo, hi) = (sec.addr, sec.addr + sec.size);
        let mut cuts: Vec<(u64, Option<(u64, u64)>)> = Vec::new();
        let i0 = ft.functions.partition_point(|f| f.start < lo);
        let funcs: Vec<&Function> = ft.functions[i0..]
            .iter()
            .take_while(|f| f.start < hi)
            .collect();
        let mut cursor = lo;
        for f in &funcs {
            if f.start < cursor {
                continue;
            }
            if f.start > cursor {
                cuts.push((cursor, None));
            }
            // Functions of unknown length run to the next function start (or section end).
            let end = f.end().unwrap_or(hi).min(hi);
            cuts.push((f.start, Some((f.start, end))));
            cursor = end;
        }
        if cursor < hi {
            cuts.push((cursor, None));
        }
        for (i, (start, func)) in cuts.iter().enumerate() {
            let end = cuts.get(i + 1).map_or(hi, |c| c.0);
            if end > *start {
                out.push(Segment {
                    start: *start,
                    end,
                    func: *func,
                });
            }
        }
    }
    out
}

/// Build the index and, as a by-product, the direct call destinations used to refine function
/// recovery (sorted by target).
pub fn build_index(
    bin: &Binary,
    ft: &FunctionTable,
) -> Result<(XrefIndex, Vec<CallTarget>, BuildStats)> {
    if bin.header.image_end >= (1 << 32) {
        return Err(Error::Unsupported(
            "images of 4 GiB or more are not supported by the compact xref index".into(),
        ));
    }
    let segs = segments(bin, ft);
    let image = bin.image_range();
    // Non-PIE only: there, immediates and absolute operands are link-time addresses.
    let absolute = (bin.header.kind == ElfKind::Executable).then_some((image.start, image.end));
    type Part = (Vec<(u32, u32, u8)>, BuildStats);
    let parts: Vec<Part> = segs
        .par_chunks(256)
        .map(|chunk| {
            let mut raw: Vec<(u32, u32, u8)> = Vec::new();
            let mut st = BuildStats::default();
            for seg in chunk {
                let Ok(bytes) = bin.slice_va(Va(seg.start), seg.end - seg.start) else {
                    continue;
                };
                st.segments += 1;
                let s = scan(bytes, seg.start, absolute, |e| {
                    if !image.contains(e.target) {
                        st.refs_outside_image += 1;
                        return;
                    }
                    let kind = match e.kind {
                        ScanEventKind::Call => XrefKind::Call,
                        ScanEventKind::Jump => XrefKind::Jump,
                        ScanEventKind::CondJump => XrefKind::CondJump,
                        ScanEventKind::AddressOf | ScanEventKind::ImmediateAddress => {
                            XrefKind::AddressOf
                        }
                        ScanEventKind::DataAccess | ScanEventKind::AbsoluteMemory => {
                            XrefKind::DataAccess
                        }
                        ScanEventKind::IndirectThroughMemory => XrefKind::IndirectThroughMemory,
                    };
                    if matches!(
                        e.kind,
                        ScanEventKind::ImmediateAddress | ScanEventKind::AbsoluteMemory
                    ) && !bin.is_mapped(e.target)
                    {
                        return;
                    }
                    if matches!(kind, XrefKind::Jump | XrefKind::CondJump)
                        && seg.func.is_some_and(|(a, b)| e.target >= a && e.target < b)
                    {
                        st.intra_function_branches_skipped += 1;
                        return;
                    }
                    raw.push((e.target as u32, e.from as u32, kind as u8));
                    st.code_refs += 1;
                });
                st.instructions += s.instructions;
                st.invalid_instructions += s.invalid;
            }
            (raw, st)
        })
        .collect();

    let mut stats = BuildStats::default();
    let mut total = 0;
    for (r, s) in &parts {
        total += r.len();
        stats.instructions += s.instructions;
        stats.invalid_instructions += s.invalid_instructions;
        stats.segments += s.segments;
        stats.code_refs += s.code_refs;
        stats.intra_function_branches_skipped += s.intra_function_branches_skipped;
        stats.refs_outside_image += s.refs_outside_image;
    }
    let mut raw: Vec<(u32, u32, u8)> = Vec::with_capacity(total + bin.relocations().len());
    for (r, _) in parts {
        raw.extend(r);
    }

    // Pointer slots through the relocation table.
    for r in bin.relocations() {
        match bin.pointer_at(Va(r.offset)).ok().and_then(|p| p.target()) {
            Some(t) if image.contains(t) && image.contains(r.offset) => {
                raw.push((t as u32, r.offset as u32, XrefKind::Pointer as u8));
                stats.pointer_refs += 1;
            }
            _ => stats.pointer_slots_skipped += 1,
        }
    }

    // Non-PIE executables carry link-time absolute addresses in data with no relocation at all
    // (vtables and typeinfo live in `.rodata`). Without a relocation the only evidence that a word
    // is a pointer is its value, so these get their own, weaker kind and are limited to the
    // sections that hold C++ metadata and pointer tables.
    if bin.header.kind == ElfKind::Executable {
        const LITERAL_SECTIONS: [&str; 5] = [
            ".rodata",
            ".data.rel.ro",
            ".data",
            ".init_array",
            ".fini_array",
        ];
        for sec in bin.sections.iter().filter(|s| {
            s.file_backed && !s.perms.exec && LITERAL_SECTIONS.contains(&s.name.as_str())
        }) {
            let Ok(data) = bin.slice_offset(sec.offset, sec.size) else {
                continue;
            };
            let first = (8 - sec.addr % 8) % 8;
            for (i, w) in data
                .get(first as usize..)
                .unwrap_or(&[])
                .as_chunks::<8>()
                .0
                .iter()
                .enumerate()
            {
                let slot = sec.addr + first + 8 * i as u64;
                let v = u64::from_le_bytes([w[0], w[1], w[2], w[3], w[4], w[5], w[6], w[7]]);
                if v != 0
                    && image.contains(v)
                    && image.contains(slot)
                    && bin.is_mapped(v)
                    && bin.reloc_at(slot).is_none()
                {
                    raw.push((v as u32, slot as u32, XrefKind::LiteralPointer as u8));
                    stats.literal_pointer_refs += 1;
                }
            }
        }
    }

    // Direct call destinations for function refinement.
    let mut call_targets: Vec<CallTarget> = Vec::new();
    let mut calls: Vec<(u32, u32)> = raw
        .iter()
        .filter(|(_, _, k)| *k == XrefKind::Call as u8 || *k == XrefKind::Jump as u8)
        .map(|&(t, f, k)| {
            (
                t,
                (u32::from(k == XrefKind::Call as u8) << 31) | f.min(0x7fff_ffff),
            )
        })
        .collect();
    calls.sort_unstable();
    for &(t, flag) in &calls {
        let is_call = flag >> 31 == 1;
        match call_targets.last_mut() {
            Some(c) if c.target == u64::from(t) => {
                if is_call {
                    c.calls += 1
                } else {
                    c.jumps += 1
                }
            }
            _ => call_targets.push(CallTarget {
                target: u64::from(t),
                calls: u32::from(is_call),
                jumps: u32::from(!is_call),
            }),
        }
    }
    drop(calls);

    let index = XrefIndex::from_raw(raw);
    Ok((index, call_targets, stats))
}
