use std::collections::BTreeMap;

use rustone_binary::Binary;
use rustone_core::Result;
use rustone_functions::FunctionTable;
use serde::{Deserialize, Serialize};

use crate::{Match, Pattern, Scope, scan};

/// Memoised scans, keyed by the executable's SHA-256 + canonical pattern + canonical scope.
/// Two builds with the same commercial version but different bytes have different keys.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanCache {
    entries: BTreeMap<String, Vec<Match>>,
    #[serde(skip)]
    pub hits: u64,
    #[serde(skip)]
    pub misses: u64,
}

impl ScanCache {
    fn key(sha256: &str, p: &Pattern, s: &Scope) -> String {
        format!("{sha256}|{}|{}", p.canonical(), s.canonical())
    }
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    /// Cached [`scan`]. Function annotations are re-applied every time (they depend on the
    /// function table, not on the bytes).
    pub fn scan(
        &mut self,
        bin: &Binary,
        pat: &Pattern,
        scope: &Scope,
        ft: Option<&FunctionTable>,
    ) -> Result<Vec<Match>> {
        let k = Self::key(bin.id.sha256.as_str(), pat, scope);
        let mut ms = if let Some(v) = self.entries.get(&k) {
            self.hits += 1;
            v.clone()
        } else {
            self.misses += 1;
            let v = scan::scan(bin, pat, scope)?;
            self.entries.insert(k, v.clone());
            v
        };
        if let Some(ft) = ft {
            crate::annotate(&mut ms, ft);
        }
        Ok(ms)
    }
}
