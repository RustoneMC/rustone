//! Printable-string extraction from read-only data.

use rustone_core::{Result, Va};

use crate::Binary;

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct FoundString {
    pub address: u64,
    pub section: String,
    pub text: String,
}

/// NUL-terminated runs of printable ASCII (plus tab) of at least `min_len` bytes in the
/// non-executable, allocated, file-backed sections. Deterministic, ascending by address.
pub fn scan_strings(bin: &Binary, min_len: usize) -> Vec<FoundString> {
    let mut out = Vec::new();
    for s in bin
        .sections
        .iter()
        .filter(|s| s.alloc && s.file_backed && !s.perms.exec && !s.perms.write && s.size > 0)
    {
        let Ok(data) = bin.slice_offset(s.offset, s.size) else {
            continue;
        };
        scan_into(data, s.addr, &s.name, min_len, &mut out);
    }
    out.sort_by_key(|f| f.address);
    out
}

fn scan_into(data: &[u8], base: u64, section: &str, min_len: usize, out: &mut Vec<FoundString>) {
    let mut i = 0;
    while i < data.len() {
        let start = i;
        while i < data.len() && (data[i] == b'\t' || (0x20..0x7f).contains(&data[i])) {
            i += 1;
        }
        let terminated = i < data.len() && data[i] == 0;
        if terminated && i - start >= min_len {
            out.push(FoundString {
                address: base + start as u64,
                section: section.to_string(),
                text: String::from_utf8_lossy(&data[start..i]).into_owned(),
            });
        }
        i += 1;
    }
}

/// Every address where `needle` occurs as a complete, NUL-delimited string (exact match) in the
/// read-only sections. A substring of a longer string is *not* reported.
pub fn find_exact_string(bin: &Binary, needle: &str) -> Result<Vec<Va>> {
    let nb = needle.as_bytes();
    let mut out = Vec::new();
    if nb.is_empty() || nb.contains(&0) {
        return Ok(out);
    }
    for s in bin
        .sections
        .iter()
        .filter(|s| s.alloc && s.file_backed && !s.perms.exec && s.size > 0)
    {
        let data = bin.slice_offset(s.offset, s.size)?;
        let mut from = 0;
        while let Some(p) = memfind(&data[from..], nb) {
            let at = from + p;
            let before_ok = at == 0 || data[at - 1] == 0;
            let after_ok = data.get(at + nb.len()).is_none_or(|&c| c == 0);
            if before_ok && after_ok {
                out.push(Va(s.addr + at as u64));
            }
            from = at + 1;
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Addresses of strings that *contain* `needle` (reported at the start of the containing string).
pub fn find_containing_strings(bin: &Binary, needle: &str, min_len: usize) -> Vec<FoundString> {
    scan_strings(bin, min_len)
        .into_iter()
        .filter(|f| f.text.contains(needle))
        .collect()
}

fn memfind(h: &[u8], n: &[u8]) -> Option<usize> {
    if n.len() > h.len() {
        return None;
    }
    let first = n[0];
    let mut i = 0;
    while i + n.len() <= h.len() {
        i += h[i..=h.len() - n.len()].iter().position(|&b| b == first)?;
        if &h[i..i + n.len()] == n {
            return Some(i);
        }
        i += 1;
    }
    None
}
