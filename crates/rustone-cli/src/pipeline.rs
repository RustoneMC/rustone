use std::path::Path;
use std::time::Instant;

use rustone_binary::Binary;
use rustone_core::Result;
use rustone_functions::{FunctionConfig, FunctionTable, recover_metadata};
use rustone_rtti::{RttiTable, recover_rtti};
use rustone_scanner::ScanCache;
use rustone_symbols::{Facts, SymbolDef, SymbolReport, SymbolStatus, resolve_all};
use rustone_xrefs::{BuildStats, XrefIndex, build_index};
use serde::{Deserialize, Serialize};

use crate::cache::{Cache, CacheKey, Lookup};

/// Everything that changes the *result* of an analysis. Part of the cache key.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisConfig {
    pub functions: FunctionConfig,
}

impl AnalysisConfig {
    pub fn canonical(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }
}

/// Functions and cross-references are computed together (call targets refine the function table).
#[derive(Debug, Serialize, Deserialize)]
pub struct CoreData {
    pub functions: FunctionTable,
    pub xrefs: XrefIndex,
    pub build_stats: BuildStats,
}

/// What a cached structure is checked against: the executable it claims to describe.
#[derive(Debug, Clone)]
pub struct Limits {
    pub lo: u64,
    pub hi: u64,
    pub exec: Vec<(u64, u64)>,
}

impl Limits {
    pub fn of(bin: &Binary) -> Self {
        Limits {
            lo: bin.header.image_base,
            hi: bin.header.image_end,
            exec: bin
                .executable_ranges()
                .iter()
                .map(|r| (r.start, r.end))
                .collect(),
        }
    }
    fn in_image(&self, a: u64) -> bool {
        (self.lo..self.hi).contains(&a)
    }
    fn is_exec(&self, a: u64) -> bool {
        self.exec.iter().any(|&(s, e)| (s..e).contains(&a))
    }
}

impl CoreData {
    /// Structural checks plus: every function starts in executable memory and every reference lies
    /// inside the image. A file from another executable, or damaged in a way that still decodes,
    /// fails here.
    pub fn validate_against(&self, l: &Limits) -> std::result::Result<(), String> {
        self.validate()?;
        if let Some(f) = self
            .functions
            .functions
            .iter()
            .find(|f| !l.is_exec(f.start))
        {
            return Err(format!(
                "function {:#x} is not in executable memory of this executable",
                f.start
            ));
        }
        if let Some(x) = self
            .xrefs
            .iter()
            .find(|x| !l.in_image(x.from) || !l.in_image(x.to))
        {
            return Err(format!(
                "reference {:#x} -> {:#x} lies outside this executable's image",
                x.from, x.to
            ));
        }
        Ok(())
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        self.xrefs.validate()?;
        if !self
            .functions
            .functions
            .windows(2)
            .all(|w| w[0].start < w[1].start)
        {
            return Err("function table is not strictly sorted".into());
        }
        if !self
            .functions
            .thunks
            .windows(2)
            .all(|w| w[0].address < w[1].address)
        {
            return Err("thunk list is not strictly sorted".into());
        }
        Ok(())
    }
}

fn validate_rtti(r: &RttiTable, l: &Limits) -> std::result::Result<(), String> {
    if let Some(t) = r
        .types
        .iter()
        .find(|t| !l.in_image(t.typeinfo) || !l.in_image(t.name_addr))
    {
        return Err(format!(
            "type {:#x} lies outside this executable's image",
            t.typeinfo
        ));
    }
    if let Some(v) = r.vtables.iter().find(|v| !l.in_image(v.start)) {
        return Err(format!(
            "vtable {:#x} lies outside this executable's image",
            v.start
        ));
    }
    if !r.types.windows(2).all(|w| w[0].typeinfo < w[1].typeinfo) {
        return Err("type table is not strictly sorted".into());
    }
    if !r.vtables.windows(2).all(|w| w[0].start < w[1].start) {
        return Err("vtable table is not strictly sorted".into());
    }
    if r.types
        .iter()
        .flat_map(|t| &t.vtables)
        .any(|&i| i as usize >= r.vtables.len())
    {
        return Err("type refers to a vtable index that does not exist".into());
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize)]
pub struct StageTiming {
    pub stage: &'static str,
    pub millis: f64,
    pub from_cache: bool,
    /// Bytes read from or written to the cache for this stage.
    pub cache_bytes: Option<u64>,
}

const KIND_CORE: u8 = 2;
const KIND_RTTI: u8 = 3;
const KIND_SYMBOLS: u8 = 4;

/// One executable, analysed on demand.
pub struct Session {
    pub bin: Binary,
    pub cfg: AnalysisConfig,
    cache: Option<(Cache, CacheKey)>,
    core: Option<CoreData>,
    rtti: Option<RttiTable>,
    pub timings: Vec<StageTiming>,
    /// Cache files that were found corrupt and recomputed.
    pub cache_problems: Vec<String>,
}

impl Session {
    pub fn open(path: &Path, cfg: AnalysisConfig, cache: Option<Cache>) -> Result<Self> {
        let t = Instant::now();
        let bin = Binary::open(path)?;
        let key = CacheKey::new(bin.id.sha256.as_str(), &cfg.canonical());
        let mut s = Session {
            bin,
            cfg,
            cache: cache.map(|c| (c, key)),
            core: None,
            rtti: None,
            timings: vec![],
            cache_problems: vec![],
        };
        s.record("open+hash", t, false, None);
        Ok(s)
    }

    fn record(
        &mut self,
        stage: &'static str,
        t: Instant,
        from_cache: bool,
        cache_bytes: Option<u64>,
    ) {
        self.timings.push(StageTiming {
            stage,
            millis: t.elapsed().as_secs_f64() * 1e3,
            from_cache,
            cache_bytes,
        });
    }

    fn cached<T: serde::de::DeserializeOwned>(
        &mut self,
        name: &str,
        kind: u8,
        check: impl FnOnce(&T) -> std::result::Result<(), String>,
    ) -> Option<(T, u64)> {
        let (c, k) = self.cache.as_ref()?;
        let size = c
            .path(k, name)
            .ok()
            .and_then(|p| std::fs::metadata(p).ok())
            .map_or(0, |m| m.len());
        match c.load(k, name, kind, check) {
            Lookup::Hit(v) => Some((v, size)),
            Lookup::Miss => None,
            Lookup::Corrupt(m) => {
                self.cache_problems.push(m);
                None
            }
        }
    }

    fn put<T: Serialize>(&mut self, name: &str, kind: u8, v: &T) -> Option<u64> {
        let (c, k) = self.cache.as_ref()?;
        match c.store(k, name, kind, v) {
            Ok(n) => Some(n),
            Err(e) => {
                self.cache_problems
                    .push(format!("could not write the cache: {e}"));
                None
            }
        }
    }

    pub fn ensure_core(&mut self) -> Result<()> {
        if self.core.is_some() {
            return Ok(());
        }
        let t = Instant::now();
        let limits = Limits::of(&self.bin);
        if let Some((c, n)) =
            self.cached::<CoreData>("core", KIND_CORE, move |c| c.validate_against(&limits))
        {
            self.core = Some(c);
            self.record("functions+xrefs", t, true, Some(n));
            return Ok(());
        }
        let mut ft = recover_metadata(&self.bin, &self.cfg.functions)?;
        let (xrefs, targets, build_stats) = build_index(&self.bin, &ft)?;
        ft.refine(&self.bin, &targets);
        ft.classify_thunks(&self.bin);
        ft.compute_unknown(&self.bin);
        let core = CoreData {
            functions: ft,
            xrefs,
            build_stats,
        };
        let compute = t.elapsed();
        let written = self.put("core", KIND_CORE, &core);
        self.core = Some(core);
        self.timings.push(StageTiming {
            stage: "functions+xrefs",
            millis: compute.as_secs_f64() * 1e3,
            from_cache: false,
            cache_bytes: written,
        });
        Ok(())
    }

    pub fn ensure_rtti(&mut self) -> Result<()> {
        if self.rtti.is_some() {
            return Ok(());
        }
        self.ensure_core()?;
        let t = Instant::now();
        let limits = Limits::of(&self.bin);
        if let Some((r, n)) =
            self.cached::<RttiTable>("rtti", KIND_RTTI, move |r| validate_rtti(r, &limits))
        {
            self.rtti = Some(r);
            self.record("rtti", t, true, Some(n));
            return Ok(());
        }
        let core = self
            .core
            .as_ref()
            .ok_or_else(|| rustone_core::Error::Other("core data missing".into()))?;
        let r = recover_rtti(&self.bin, &core.xrefs, &core.functions);
        let compute = t.elapsed();
        let written = self.put("rtti", KIND_RTTI, &r);
        self.rtti = Some(r);
        self.timings.push(StageTiming {
            stage: "rtti",
            millis: compute.as_secs_f64() * 1e3,
            from_cache: false,
            cache_bytes: written,
        });
        Ok(())
    }

    /// Read access once [`ensure_core`](Self::ensure_core) has run.
    pub fn core_data(&self) -> Result<&CoreData> {
        self.core.as_ref().ok_or_else(|| {
            rustone_core::Error::Other("functions and xrefs have not been computed".into())
        })
    }

    /// Read access once [`ensure_rtti`](Self::ensure_rtti) has run.
    pub fn rtti_data(&self) -> Result<&RttiTable> {
        self.rtti
            .as_ref()
            .ok_or_else(|| rustone_core::Error::Other("RTTI has not been computed".into()))
    }

    pub fn core(&mut self) -> Result<&CoreData> {
        self.ensure_core()?;
        self.core
            .as_ref()
            .ok_or_else(|| rustone_core::Error::Other("core data missing".into()))
    }

    pub fn rtti(&mut self) -> Result<&RttiTable> {
        self.ensure_rtti()?;
        self.rtti
            .as_ref()
            .ok_or_else(|| rustone_core::Error::Other("rtti data missing".into()))
    }

    /// Resolve symbols. The result is cached per knowledge digest (the digest covers the
    /// definitions themselves, so editing a knowledge file invalidates it).
    pub fn symbols(&mut self, defs: &[SymbolDef], use_cache: bool) -> Result<SymbolReport> {
        let digest = knowledge_digest(defs);
        let name = format!("symbols-{digest}");
        let t = Instant::now();
        if use_cache {
            let (sha, defs_owned) = (self.bin.id.sha256.clone(), defs.to_vec());
            // A stored report is believed only if it is about this executable, claims nothing this
            // version cannot know, and passes the same audit a fresh report would.
            let check = move |r: &SymbolReport| -> std::result::Result<(), String> {
                if r.executable != sha {
                    return Err("report belongs to another executable".into());
                }
                if r.results
                    .iter()
                    .any(|x| x.status == SymbolStatus::RuntimeVerified)
                {
                    return Err("report claims a runtime-verified symbol".into());
                }
                if r.results.len() != defs_owned.len()
                    || r.results.iter().zip(&defs_owned).any(|(x, d)| x.id != d.id)
                {
                    return Err("report does not match the knowledge it is stored under".into());
                }
                let failed: Vec<String> = rustone_symbols::audit(r, &defs_owned)
                    .into_iter()
                    .flat_map(|a| {
                        a.checks
                            .into_iter()
                            .filter(|c| !c.1)
                            .map(move |c| format!("{}: {}", a.id, c.0))
                    })
                    .collect();
                if failed.is_empty() {
                    Ok(())
                } else {
                    Err(format!("audit failed: {}", failed.join("; ")))
                }
            };
            if let Some((r, n)) = self.cached::<SymbolReport>(&name, KIND_SYMBOLS, check) {
                if r.executable == self.bin.id.sha256 {
                    self.record("symbols", t, true, Some(n));
                    return Ok(r);
                }
                self.cache_problems
                    .push("cached symbol report belongs to another executable".into());
            }
        }
        let need_rtti = defs.iter().any(|d| d.discovery.needs_rtti());
        self.ensure_core()?;
        if need_rtti {
            self.ensure_rtti()?;
        }
        let empty = RttiTable::default();
        let t2 = Instant::now();
        let (core, rtti) = (
            self.core
                .as_ref()
                .ok_or_else(|| rustone_core::Error::Other("core data missing".into()))?,
            self.rtti.as_ref().unwrap_or(&empty),
        );
        let report = resolve_all(
            &Facts {
                bin: &self.bin,
                ft: &core.functions,
                xrefs: &core.xrefs,
                rtti,
            },
            defs,
            &mut ScanCache::default(),
        )?;
        let compute = t2.elapsed();
        let written = self.put(&name, KIND_SYMBOLS, &report);
        self.timings.push(StageTiming {
            stage: "symbols",
            millis: compute.as_secs_f64() * 1e3,
            from_cache: false,
            cache_bytes: written,
        });
        Ok(report)
    }
}

/// Digest of the knowledge definitions (their canonical JSON form).
pub fn knowledge_digest(defs: &[SymbolDef]) -> String {
    use sha2::{Digest, Sha256};
    let json = serde_json::to_vec(defs).unwrap_or_default();
    hex::encode(&Sha256::digest(&json)[..6])
}

/// Peak resident set size of this process in bytes (Linux; `None` elsewhere).
pub fn peak_rss_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}
