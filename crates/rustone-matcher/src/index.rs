//! Compact, whole-executable indices of **cheap** features.
//!
//! Three tiers of features, by cost:
//!
//! 1. *Cheap, global* — computed for every function when a [`TargetIndex`] is built, from the
//!    function table, the bytes and the cross-reference index only: size, raw-byte hash, the
//!    strings / imports / vtables it references, number of direct calls. No decoding beyond what
//!    xrefs already did, no IR.
//! 2. *Intermediate* — computed for candidates only (the CFG shape, instruction count).
//! 3. *Deep* — the full semantic analysis ([`crate::similarity::Deep`]), on demand for the few
//!    candidates that survive.
//!
//! Functions are identified by [`FunctionId`] (index in the sorted function table, 32 bits).
//! Posting lists are sorted `(key, function)` pairs: a lookup is two binary searches, no hash
//! maps and no per-key allocation.

use std::collections::HashMap;
use std::time::Instant;

use rayon::prelude::*;
use rustone_binary::Binary;
use rustone_cfg::CallGraph;
use rustone_core::Va;
use rustone_functions::FunctionTable;
use rustone_rtti::{RttiTable, SlotTarget};
use rustone_semantic::hash::hash64;
use rustone_semantic::normalize::{AddrKind, AddressResolver, BinaryResolver};
use rustone_xrefs::{XrefIndex, XrefKind};
use serde::{Deserialize, Serialize};

use crate::candidate::FunctionId;

/// Everything needed to read one executable: bytes, functions, references, optional call graph
/// and RTTI. Borrowed; nothing is copied.
pub struct BuildView<'a> {
    pub bin: &'a Binary,
    pub ft: &'a FunctionTable,
    pub xrefs: &'a XrefIndex,
    pub resolver: BinaryResolver<'a>,
    pub callgraph: Option<&'a CallGraph>,
    pub rtti: Option<&'a RttiTable>,
    vt_by_start: HashMap<u64, Vec<u64>>,
}

impl<'a> BuildView<'a> {
    pub fn new(bin: &'a Binary, ft: &'a FunctionTable, xrefs: &'a XrefIndex) -> Self {
        BuildView {
            bin,
            ft,
            xrefs,
            resolver: BinaryResolver::new(bin, ft),
            callgraph: None,
            rtti: None,
            vt_by_start: HashMap::new(),
        }
    }

    pub fn with_callgraph(mut self, cg: &'a CallGraph) -> Self {
        self.callgraph = Some(cg);
        self
    }

    /// Attach RTTI: functions that install a vtable, and the virtual slots that name a function,
    /// become *type anchors* (hashed by the vtable's mangled type name, never by its address).
    pub fn with_rtti(mut self, rtti: &'a RttiTable) -> Self {
        let mut m: HashMap<u64, Vec<u64>> = HashMap::new();
        for v in &rtti.vtables {
            let t = hash64("rustone.match.type", v.type_name.as_bytes());
            for &f in &v.installers {
                m.entry(f)
                    .or_default()
                    .push(hash64_pair("rustone.match.installs", t, 0));
            }
            for s in &v.slots {
                if let SlotTarget::Function(a) = s.target {
                    m.entry(a).or_default().push(hash64_pair(
                        "rustone.match.slot",
                        t,
                        u64::from(s.index),
                    ));
                }
            }
        }
        for v in m.values_mut() {
            v.sort_unstable();
            v.dedup();
        }
        self.vt_by_start = m;
        self.rtti = Some(rtti);
        self
    }

    pub fn len(&self) -> usize {
        self.ft.functions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ft.functions.is_empty()
    }
    pub fn start(&self, f: FunctionId) -> Option<u64> {
        self.ft.functions.get(f as usize).map(|x| x.start)
    }
    pub fn id_of(&self, addr: u64) -> Option<FunctionId> {
        self.ft
            .functions
            .binary_search_by_key(&addr, |f| f.start)
            .ok()
            .map(|i| i as FunctionId)
    }

    /// Distinctive immediates and displacements of the function, decoded straight from the bytes
    /// (no text, no allocation per instruction). Values below 0x100 are everywhere and say
    /// nothing; values inside the image are addresses, which move between builds.
    fn immediates(&self, bytes: &[u8], ip: u64) -> Vec<u64> {
        use iced_x86::{Decoder, DecoderOptions, Instruction, OpKind, Register};
        let image = self.bin.image_range();
        let mut out: Vec<u64> = Vec::new();
        let mut dec = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
        let mut i = Instruction::default();
        while dec.can_decode() {
            dec.decode_out(&mut i);
            if i.is_invalid() {
                break;
            }
            for k in 0..i.op_count() {
                match i.op_kind(k) {
                    OpKind::Immediate8
                    | OpKind::Immediate16
                    | OpKind::Immediate32
                    | OpKind::Immediate64
                    | OpKind::Immediate8to16
                    | OpKind::Immediate8to32
                    | OpKind::Immediate8to64
                    | OpKind::Immediate32to64 => {
                        let v = i.immediate(k) as i64;
                        let m = v.unsigned_abs();
                        if (0x100..=0xFFFF_FFFF).contains(&m)
                            && !(image.start..image.end).contains(&(v as u64))
                        {
                            out.push(m);
                        }
                    }
                    OpKind::Memory
                        if i.memory_base() != Register::RIP
                            && i.memory_base() != Register::None =>
                    {
                        let d = (i.memory_displacement64() as i64).unsigned_abs();
                        if (0x100..0x8000_0000).contains(&d) {
                            out.push(d | (1 << 40));
                        }
                    }
                    _ => {}
                }
            }
        }
        out.sort_unstable();
        out.dedup();
        out.truncate(96);
        out
    }

    /// The cheap features of one function. `None` when the function has no known extent.
    pub fn cheap(&self, f: FunctionId) -> Option<Cheap> {
        let func = self.ft.functions.get(f as usize)?;
        let end = func.end()?;
        let bytes = self
            .bin
            .slice_va(Va(func.start), u64::from(func.len))
            .ok()?;
        let mut strings = Vec::new();
        let mut imports = Vec::new();
        let mut calls = 0u32;
        for x in self.xrefs.refs_from(func.start, end) {
            match x.kind {
                XrefKind::Call | XrefKind::Jump | XrefKind::CondJump => {
                    if x.kind == XrefKind::Call {
                        calls += 1;
                    }
                    if let AddrKind::Import(h) = self.resolver.classify(x.to) {
                        imports.push(h);
                    }
                }
                XrefKind::AddressOf | XrefKind::DataAccess | XrefKind::IndirectThroughMemory => {
                    match self.resolver.classify(x.to) {
                        AddrKind::String(h) => strings.push(h),
                        AddrKind::Import(h) => imports.push(h),
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        strings.sort_unstable();
        strings.dedup();
        imports.sort_unstable();
        imports.dedup();
        let vt = self
            .vt_by_start
            .get(&func.start)
            .cloned()
            .unwrap_or_default();
        let imms = self.immediates(bytes, func.start);
        Some(Cheap {
            len: func.len,
            raw: fnv1a(bytes),
            strings,
            imports,
            vt,
            imms,
            calls: calls.min(u32::from(u16::MAX)) as u16,
        })
    }
}

fn hash64_pair(domain: &str, a: u64, b: u64) -> u64 {
    let mut v = a.to_le_bytes().to_vec();
    v.extend_from_slice(&b.to_le_bytes());
    hash64(domain, &v)
}

/// FNV-1a over the function's bytes. A fast *index key*, not an identity: equal keys are always
/// confirmed by comparing the bytes themselves before a function is called `ExactBytes`.
pub fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cheap {
    pub len: u32,
    pub raw: u64,
    pub strings: Vec<u64>,
    pub imports: Vec<u64>,
    /// Type anchors: vtables installed and virtual slots occupied.
    pub vt: Vec<u64>,
    /// Distinctive immediates and displacements (>= 0x100, not addresses of the image), sorted.
    pub imms: Vec<u64>,
    pub calls: u16,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct IndexStats {
    pub functions: u64,
    /// Functions with a known extent (the ones with bytes to compare).
    pub indexed: u64,
    pub string_postings: u64,
    pub import_postings: u64,
    pub vtable_postings: u64,
    pub immediate_postings: u64,
    pub build_ms: f64,
    pub memory_bytes: u64,
}

/// Cheap features of every function of one executable and inverted indices over them.
pub struct TargetIndex<'a> {
    pub view: BuildView<'a>,
    len: Vec<u32>,
    raw: Vec<u64>,
    calls: Vec<u16>,
    str_off: Vec<u32>,
    str_items: Vec<u64>,
    imp_off: Vec<u32>,
    imp_items: Vec<u64>,
    vt_off: Vec<u32>,
    vt_items: Vec<u64>,
    imm_off: Vec<u32>,
    imm_items: Vec<u64>,
    imm_inv: Vec<(u64, u32)>,
    str_inv: Vec<(u64, u32)>,
    imp_inv: Vec<(u64, u32)>,
    vt_inv: Vec<(u64, u32)>,
    raw_inv: Vec<(u64, u32)>,
    by_len: Vec<(u32, u32)>,
    indexed: u32,
    pub stats: IndexStats,
}

impl<'a> TargetIndex<'a> {
    pub fn build(view: BuildView<'a>) -> Self {
        let t0 = Instant::now();
        let n = view.len();
        let cheaps: Vec<Option<Cheap>> = (0..n as u32)
            .into_par_iter()
            .with_min_len(512)
            .map(|f| view.cheap(f))
            .collect();
        let mut len = vec![0u32; n];
        let mut raw = vec![0u64; n];
        let mut calls = vec![0u16; n];
        let mut str_off = Vec::with_capacity(n + 1);
        let mut imp_off = Vec::with_capacity(n + 1);
        let mut vt_off = Vec::with_capacity(n + 1);
        let mut imm_off = Vec::with_capacity(n + 1);
        let (mut str_items, mut imp_items, mut vt_items) = (Vec::new(), Vec::new(), Vec::new());
        let mut imm_items = Vec::new();
        let mut indexed = 0u32;
        for (i, c) in cheaps.iter().enumerate() {
            str_off.push(str_items.len() as u32);
            imp_off.push(imp_items.len() as u32);
            vt_off.push(vt_items.len() as u32);
            imm_off.push(imm_items.len() as u32);
            if let Some(c) = c {
                indexed += 1;
                len[i] = c.len;
                raw[i] = c.raw;
                calls[i] = c.calls;
                str_items.extend_from_slice(&c.strings);
                imp_items.extend_from_slice(&c.imports);
                vt_items.extend_from_slice(&c.vt);
                imm_items.extend_from_slice(&c.imms);
            }
        }
        str_off.push(str_items.len() as u32);
        imp_off.push(imp_items.len() as u32);
        vt_off.push(vt_items.len() as u32);
        imm_off.push(imm_items.len() as u32);
        drop(cheaps);
        let inv = |off: &[u32], items: &[u64]| -> Vec<(u64, u32)> {
            let mut v = Vec::with_capacity(items.len());
            for f in 0..n {
                for &k in &items[off[f] as usize..off[f + 1] as usize] {
                    v.push((k, f as u32));
                }
            }
            v.par_sort_unstable();
            v
        };
        let str_inv = inv(&str_off, &str_items);
        let imp_inv = inv(&imp_off, &imp_items);
        let vt_inv = inv(&vt_off, &vt_items);
        let imm_inv = inv(&imm_off, &imm_items);
        let mut raw_inv: Vec<(u64, u32)> = (0..n)
            .filter(|&i| len[i] > 0)
            .map(|i| (raw[i], i as u32))
            .collect();
        raw_inv.par_sort_unstable();
        let mut by_len: Vec<(u32, u32)> = (0..n)
            .filter(|&i| len[i] > 0)
            .map(|i| (len[i], i as u32))
            .collect();
        by_len.par_sort_unstable();
        let mut ix = TargetIndex {
            view,
            len,
            raw,
            calls,
            str_off,
            str_items,
            imp_off,
            imp_items,
            vt_off,
            vt_items,
            imm_off,
            imm_items,
            imm_inv,
            str_inv,
            imp_inv,
            vt_inv,
            raw_inv,
            by_len,
            indexed,
            stats: IndexStats::default(),
        };
        ix.stats = IndexStats {
            functions: n as u64,
            indexed: u64::from(indexed),
            string_postings: ix.str_inv.len() as u64,
            import_postings: ix.imp_inv.len() as u64,
            vtable_postings: ix.vt_inv.len() as u64,
            immediate_postings: ix.imm_inv.len() as u64,
            build_ms: t0.elapsed().as_secs_f64() * 1000.0,
            memory_bytes: ix.memory_bytes() as u64,
        };
        ix
    }

    /// Bytes held by the index itself (not by the borrowed executable).
    pub fn memory_bytes(&self) -> usize {
        use std::mem::size_of;
        self.len.capacity() * 4
            + self.raw.capacity() * 8
            + self.calls.capacity() * 2
            + (self.str_off.capacity()
                + self.imp_off.capacity()
                + self.vt_off.capacity()
                + self.imm_off.capacity())
                * 4
            + (self.str_items.capacity()
                + self.imp_items.capacity()
                + self.vt_items.capacity()
                + self.imm_items.capacity())
                * 8
            + (self.str_inv.capacity()
                + self.imp_inv.capacity()
                + self.vt_inv.capacity()
                + self.imm_inv.capacity()
                + self.raw_inv.capacity())
                * size_of::<(u64, u32)>()
            + self.by_len.capacity() * 8
    }

    /// Functions with a known extent.
    pub fn indexed(&self) -> u32 {
        self.indexed
    }
    pub fn len_of(&self, f: FunctionId) -> u32 {
        self.len.get(f as usize).copied().unwrap_or(0)
    }
    pub fn raw_of(&self, f: FunctionId) -> u64 {
        self.raw.get(f as usize).copied().unwrap_or(0)
    }
    pub fn calls_of(&self, f: FunctionId) -> u16 {
        self.calls.get(f as usize).copied().unwrap_or(0)
    }
    pub fn strings_of(&self, f: FunctionId) -> &[u64] {
        slice(&self.str_off, &self.str_items, f)
    }
    pub fn imports_of(&self, f: FunctionId) -> &[u64] {
        slice(&self.imp_off, &self.imp_items, f)
    }
    pub fn vt_of(&self, f: FunctionId) -> &[u64] {
        slice(&self.vt_off, &self.vt_items, f)
    }
    pub fn imms_of(&self, f: FunctionId) -> &[u64] {
        slice(&self.imm_off, &self.imm_items, f)
    }
    pub fn with_imm(&self, h: u64) -> &[(u64, u32)] {
        posting(&self.imm_inv, h)
    }
    pub fn df_imm(&self, h: u64) -> usize {
        self.with_imm(h).len()
    }

    /// Functions whose bytes hash to `raw` (confirm before trusting).
    pub fn with_raw(&self, raw: u64) -> impl Iterator<Item = FunctionId> + '_ {
        posting(&self.raw_inv, raw).iter().map(|p| p.1)
    }
    pub fn with_string(&self, h: u64) -> &[(u64, u32)] {
        posting(&self.str_inv, h)
    }
    pub fn with_import(&self, h: u64) -> &[(u64, u32)] {
        posting(&self.imp_inv, h)
    }
    pub fn with_vt(&self, h: u64) -> &[(u64, u32)] {
        posting(&self.vt_inv, h)
    }
    /// Document frequency of a string / import / type anchor in this executable.
    pub fn df_string(&self, h: u64) -> usize {
        self.with_string(h).len()
    }
    pub fn df_import(&self, h: u64) -> usize {
        self.with_import(h).len()
    }
    pub fn df_vt(&self, h: u64) -> usize {
        self.with_vt(h).len()
    }
    /// The `k` functions whose length is closest to `len`, nearest first (ties by id).
    pub fn nearest_len(&self, len: u32, k: usize) -> Vec<FunctionId> {
        let split = self.by_len.partition_point(|x| x.0 < len);
        let (mut lo, mut hi) = (split, split);
        let mut out = Vec::with_capacity(k);
        while out.len() < k && (lo > 0 || hi < self.by_len.len()) {
            let dl = (lo > 0).then(|| len - self.by_len[lo - 1].0);
            let dh = (hi < self.by_len.len()).then(|| self.by_len[hi].0 - len);
            match (dl, dh) {
                (Some(a), Some(b)) if a <= b => {
                    lo -= 1;
                    out.push(self.by_len[lo].1);
                }
                (_, Some(_)) => {
                    out.push(self.by_len[hi].1);
                    hi += 1;
                }
                (Some(_), None) => {
                    lo -= 1;
                    out.push(self.by_len[lo].1);
                }
                (None, None) => break,
            }
        }
        out
    }
    /// Inverse document frequency: larger = rarer = more informative.
    pub fn idf(&self, df: usize) -> f64 {
        ((f64::from(self.indexed) + 1.0) / (df as f64 + 0.5))
            .ln()
            .max(0.05)
    }
}

fn slice<'a>(off: &[u32], items: &'a [u64], f: FunctionId) -> &'a [u64] {
    match (off.get(f as usize), off.get(f as usize + 1)) {
        (Some(&a), Some(&b)) => &items[a as usize..b as usize],
        _ => &[],
    }
}

fn posting(inv: &[(u64, u32)], key: u64) -> &[(u64, u32)] {
    let a = inv.partition_point(|p| p.0 < key);
    let b = inv.partition_point(|p| p.0 <= key);
    &inv[a..b]
}
