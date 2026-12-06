use std::collections::BTreeMap;

use rustone_binary::{Binary, SymbolKind};
use rustone_core::{AddrRange, Result, Va};
use rustone_disasm::{Disassembler, Flow, InsnClass};
use serde::{Deserialize, Serialize};

use crate::{FunctionTable, fde::read_fdes, model::*, source};

const MAX_ANOMALIES: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionConfig {
    /// Use `.dynsym` / `.symtab` function symbols as metadata when present.
    pub use_symbols: bool,
}

impl Default for FunctionConfig {
    fn default() -> Self {
        FunctionConfig { use_symbols: true }
    }
}

/// A direct control-flow destination collected by the cross-reference pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallTarget {
    pub target: u64,
    /// Direct `call` instructions that reach it.
    pub calls: u32,
    /// Direct unconditional `jmp`s that reach it from a *different* function (tail calls).
    pub jumps: u32,
}

/// Functions established by metadata: unwind tables, function symbols, the entry point.
pub fn recover_metadata(bin: &Binary, cfg: &FunctionConfig) -> Result<FunctionTable> {
    recover_metadata_with(bin, true, cfg.use_symbols)
}

/// Like [`recover_metadata`], choosing whether `.eh_frame` is read at all. `use_unwind = false`
/// leaves the unwind tables unread (controlled validation, or binaries that have none); the ELF
/// entry point is still a seed.
pub fn recover_metadata_with(
    bin: &Binary,
    use_unwind: bool,
    use_symbols: bool,
) -> Result<FunctionTable> {
    let cfg = &FunctionConfig { use_symbols };
    let exec = bin.executable_ranges();
    let in_exec = |start: u64, len: u64| {
        exec.iter()
            .any(|r| start >= r.start && start.checked_add(len).is_some_and(|e| e <= r.end))
    };
    let mut t = FunctionTable::default();
    let anomaly = |t: &mut FunctionTable, m: String| {
        if t.stats.anomalies.len() < MAX_ANOMALIES {
            t.stats.anomalies.push(m);
        }
    };

    // ---- unwind tables
    let fdes = if use_unwind {
        read_fdes(bin)?
    } else {
        crate::fde::Fdes::default()
    };
    for e in &fdes.errors {
        anomaly(&mut t, e.clone());
    }
    t.stats.fde_count = fdes.ranges.len() as u64;
    let mut ranges = fdes.ranges;
    ranges.sort_unstable();
    ranges.dedup();
    let mut map: BTreeMap<u64, Function> = BTreeMap::new();
    let mut prev_end = 0u64;
    for (start, len) in ranges {
        if len == 0 || len > u64::from(u32::MAX) || !in_exec(start, len) {
            t.stats.fde_rejected += 1;
            anomaly(
                &mut t,
                format!(
                    "FDE [{start:#x}+{len:#x}] is empty, too long or outside executable memory"
                ),
            );
            continue;
        }
        if start < prev_end {
            t.stats.fde_rejected += 1;
            anomaly(
                &mut t,
                format!("FDE at {start:#x} overlaps the previous one (ends {prev_end:#x})"),
            );
            continue;
        }
        prev_end = start + len;
        map.insert(
            start,
            Function {
                start,
                len: len as u32,
                class: FunctionClass::Confirmed,
                sources: source::EH_FRAME,
                thunk: false,
            },
        );
    }

    // ---- symbols
    if cfg.use_symbols {
        let mut syms: Vec<_> = bin.exports.to_vec();
        syms.extend(bin.static_symbols());
        for s in syms.into_iter().filter(|s| {
            s.defined && s.kind == SymbolKind::Function && s.address != 0 && in_exec(s.address, 1)
        }) {
            t.stats.symbol_functions += 1;
            let len = if s.size > 0 && s.size <= u64::from(u32::MAX) && in_exec(s.address, s.size) {
                s.size as u32
            } else {
                0
            };
            map.entry(s.address)
                .and_modify(|f| f.sources |= source::SYMBOL)
                .or_insert(Function {
                    start: s.address,
                    len,
                    class: FunctionClass::Confirmed,
                    sources: source::SYMBOL,
                    thunk: false,
                });
        }
    }

    // ---- entry point
    let entry = bin.header.entry;
    if entry != 0 && bin.is_executable(entry) {
        map.entry(entry)
            .and_modify(|f| f.sources |= source::ENTRY)
            .or_insert(Function {
                start: entry,
                len: 0,
                class: FunctionClass::Confirmed,
                sources: source::ENTRY,
                thunk: false,
            });
    }

    t.functions = map.into_values().collect();
    t.stats.confirmed = t.functions.len() as u64;
    Ok(t)
}

impl FunctionTable {
    /// Fold in direct call / tail-jump destinations (sorted by `target`, no duplicates).
    ///
    /// * a destination that is already a function start only gains a source flag;
    /// * a destination strictly inside a confirmed function becomes an *interior target*;
    /// * a `call` destination in executable memory that no metadata covers and whose first
    ///   instruction decodes becomes a *candidate*;
    /// * everything else is ignored and counted.
    pub fn refine(&mut self, bin: &Binary, targets: &[CallTarget]) {
        let mut candidates: Vec<Function> = Vec::new();
        let mut interior: BTreeMap<u64, InteriorTarget> = BTreeMap::new();
        let mut flag_updates: Vec<(usize, u8)> = Vec::new();
        for ct in targets {
            if !bin.is_executable(ct.target) {
                self.stats.call_targets_outside_code += 1;
                continue;
            }
            let flag = if ct.calls > 0 {
                source::DIRECT_CALL
            } else {
                source::TAIL_JUMP
            };
            if let Ok(i) = self.functions.binary_search_by_key(&ct.target, |f| f.start) {
                flag_updates.push((i, flag | if ct.jumps > 0 { source::TAIL_JUMP } else { 0 }));
                continue;
            }
            if let Some(c) = self
                .containing(ct.target)
                .filter(|c| c.exact && c.function.class == FunctionClass::Confirmed)
            {
                interior
                    .entry(ct.target)
                    .and_modify(|x| x.count = x.count.saturating_add(ct.calls + ct.jumps))
                    .or_insert(InteriorTarget {
                        address: ct.target,
                        function_start: c.function.start,
                        count: ct.calls + ct.jumps,
                    });
                continue;
            }
            if ct.calls == 0 {
                continue; // reached only by jumps: not enough to call it a function
            }
            let bytes = bin.code_bytes(Va(ct.target), 16).unwrap_or(&[]);
            match Disassembler::new(bytes, ct.target).next() {
                Some(i) if !i.is_invalid() && i.class != InsnClass::Trap => {
                    candidates.push(Function {
                        start: ct.target,
                        len: 0,
                        class: FunctionClass::Candidate,
                        sources: flag | if ct.jumps > 0 { source::TAIL_JUMP } else { 0 },
                        thunk: false,
                    });
                }
                _ => self.stats.candidates_rejected += 1,
            }
        }
        for (i, f) in flag_updates {
            self.functions[i].sources |= f;
        }
        self.stats.candidates = candidates.len() as u64;
        self.stats.interior_targets = interior.len() as u64;
        self.interior = interior.into_values().collect();
        if !candidates.is_empty() {
            self.functions.extend(candidates);
            self.functions.sort_by_key(|f| f.start);
        }
    }

    /// Mark functions whose body is a thunk and list them.
    pub fn classify_thunks(&mut self, bin: &Binary) {
        let mut found = Vec::new();
        for (i, f) in self.functions.iter().enumerate() {
            if f.len > 48 {
                continue;
            }
            let want = if f.len == 0 { 24 } else { u64::from(f.len) };
            let Ok(bytes) = bin.code_bytes(Va(f.start), want) else {
                continue;
            };
            if let Some(info) = crate::thunk::classify(bytes, f.start) {
                found.push((i, info));
            }
        }
        self.thunks = found.iter().map(|(_, t)| t.clone()).collect();
        for (i, _) in found {
            self.functions[i].thunk = true;
        }
        self.stats.thunks = self.thunks.len() as u64;
    }

    /// Executable bytes covered by no function and not alignment padding.
    ///
    /// A candidate's extent is estimated by a linear sweep to its first `ret`/`jmp`/`ud2`
    /// (at most 4 KiB), so the remainder of a multi-exit candidate may be reported as unknown.
    pub fn compute_unknown(&mut self, bin: &Binary) {
        self.unknown.clear();
        let (mut padding, mut unknown) = (0u64, 0u64);
        for sec in bin.executable_sections() {
            let (lo, hi) = (sec.addr, sec.addr + sec.size);
            let Ok(data) = bin.slice_offset(sec.offset, sec.size) else {
                continue;
            };
            // covered ranges inside this section
            let mut cover: Vec<(u64, u64)> = Vec::new();
            for f in self
                .functions
                .iter()
                .filter(|f| f.start >= lo && f.start < hi)
            {
                let end = match f.end() {
                    Some(e) => e,
                    None => estimate_end(bin, f.start),
                };
                cover.push((f.start, end.min(hi)));
            }
            cover.sort_unstable();
            let mut cursor = lo;
            let mut push_gap = |from: u64, to: u64, this: &mut Vec<UnknownRegion>| {
                if to <= from {
                    return;
                }
                let bytes = &data[(from - lo) as usize..(to - lo) as usize];
                // Alignment filler sits at the edges of a gap: trim it, report the rest.
                let pad = |b: &u8| matches!(*b, 0x00 | 0x90 | 0xCC);
                let lead = bytes.iter().take_while(|b| pad(b)).count();
                if lead == bytes.len() {
                    padding += bytes.len() as u64;
                    return;
                }
                let trail = bytes.iter().rev().take_while(|b| pad(b)).count();
                padding += (lead + trail) as u64;
                let (a, z) = (from + lead as u64, to - trail as u64);
                unknown += z - a;
                this.push(UnknownRegion {
                    range: AddrRange { start: a, end: z },
                    section: sec.name.clone(),
                });
            };
            for (s, e) in cover {
                push_gap(cursor, s.max(cursor), &mut self.unknown);
                cursor = cursor.max(e);
            }
            push_gap(cursor, hi, &mut self.unknown);
        }
        self.stats.padding_bytes = padding;
        self.stats.unknown_region_bytes = unknown;
    }
}

/// Linear sweep to the first terminator; capped.
fn estimate_end(bin: &Binary, start: u64) -> u64 {
    let Ok(bytes) = bin.code_bytes(Va(start), 4096) else {
        return start;
    };
    let mut end = start;
    for i in Disassembler::new(bytes, start) {
        end = i.next_address();
        if i.is_invalid() || matches!(i.flow, Flow::Return | Flow::Halt | Flow::Jump(_)) {
            break;
        }
    }
    end
}
