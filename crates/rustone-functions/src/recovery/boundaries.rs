//! Evidence about where a function begins and ends, other than "the next `ret`".

use rustone_binary::Binary;
use rustone_core::Va;
use rustone_disasm::{LKind, decode_light};

/// Whether `[from, to)` consists only of alignment filler (no-ops of any length, `int3`).
pub fn is_padding(bin: &Binary, from: u64, to: u64) -> bool {
    if to < from {
        return false;
    }
    if from == to {
        return true;
    }
    let Ok(bytes) = bin.code_bytes(Va(from), to - from) else {
        return false;
    };
    let mut off = 0usize;
    while (off as u64) < to - from {
        let l = decode_light(&bytes[off..], from + off as u64);
        if !matches!(l.kind, LKind::Nop | LKind::Int3) {
            return false;
        }
        off += usize::from(l.len);
    }
    off as u64 == to - from
}

/// Whether something that can end a function (padding, the end of known code, a section start)
/// sits immediately before `start`. `prev_end` is the end of the closest recovered function that
/// ends at or before `start`, when there is one.
pub fn begins_at_boundary(bin: &Binary, start: u64, prev_end: Option<u64>) -> bool {
    if let Some(sec) = bin.section_at(start)
        && sec.addr == start
    {
        return true;
    }
    if let Some(e) = prev_end
        && start - e <= 15
        && is_padding(bin, e, start)
    {
        return true;
    }
    // padding in front, whatever precedes it (a function not recovered yet)
    for k in 1..=15u64 {
        if start < k {
            break;
        }
        if is_padding(bin, start - k, start) {
            // the filler must itself be preceded by something that ends flow; a lone nop run
            // after arbitrary code is not evidence, so require alignment of the entry
            return start.is_multiple_of(16) || start.is_multiple_of(8);
        }
    }
    false
}

/// Whether the traced end of a function is a *closed* boundary: what follows is alignment
/// padding, the entry of another believed function, or the end of the section. Code that follows
/// directly and belongs to no known function (a landing pad, a cold tail) means the reachable
/// instructions are only part of the function.
pub fn end_is_closed(bin: &Binary, end: u64, next_start: Option<u64>, section_end: u64) -> bool {
    if end >= section_end || next_start == Some(end) {
        return true;
    }
    // at least one byte of filler right after the end
    for k in 1..=15u64 {
        let to = end + k;
        if to > section_end {
            break;
        }
        if is_padding(bin, end, to) {
            return true;
        }
    }
    false
}
