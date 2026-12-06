//! The analysis database.
//!
//! Layout: `<root>/<executable sha256>/<engine>-s<schema>-<config>/<name>.rsc`, one directory per
//! (executable, engine version, schema version, configuration). Data of one executable is never
//! looked up under another's hash, so two builds that share a commercial version cannot share facts.
//!
//! Every file is
//! `magic | format | codec | kind | schema | executable sha256 | sha256(payload) | len | payload`.
//! A file that is short, too large, has the wrong magic/format/kind/schema, belongs to another
//! executable, fails its checksum, does not decode, or decodes to a structure that violates its
//! invariants is reported as [`Lookup::Corrupt`] and recomputed — never half-trusted.
//! Writes go to a temporary file in the same directory, are synced, and are renamed into place,
//! so a crash leaves the old file or none.
//!
//! Trust boundary: the checksum detects accidents (truncation, bit rot, a half-written file), not
//! an attacker who can write to the directory and recompute it. Whoever can write there can also
//! replace the `rustone` binary, so that is not defended; what *is* enforced is that nothing read
//! from the database is used without its structural invariants being re-checked, and that symbol
//! reports are re-audited before they are believed (see `Session::symbols`).

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rustone_core::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

use crate::{CACHE_SCHEMA, ENGINE_ID};

const MAGIC: &[u8; 8] = b"RSTNCACH";
const FORMAT: u8 = 2;
/// magic, format, codec, kind, schema, executable sha256, payload sha256, payload length.
const HEADER: usize = 8 + 1 + 1 + 1 + 4 + 32 + 32 + 8;
/// No entry the engine writes comes near this (the BDS needs ~60 MiB); anything larger is not read.
pub const MAX_FILE: u64 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Codec {
    Json = 0,
    Postcard = 1,
}

impl Codec {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Codec::Json),
            1 => Some(Codec::Postcard),
            _ => None,
        }
    }
    fn encode<T: Serialize>(self, v: &T) -> Result<Vec<u8>> {
        match self {
            Codec::Json => serde_json::to_vec(v).map_err(|e| Error::Other(format!("encode: {e}"))),
            Codec::Postcard => {
                postcard::to_stdvec(v).map_err(|e| Error::Other(format!("encode: {e}")))
            }
        }
    }
    fn decode<T: DeserializeOwned>(self, b: &[u8]) -> Result<T> {
        match self {
            Codec::Json => {
                serde_json::from_slice(b).map_err(|e| Error::Corrupt(format!("decode: {e}")))
            }
            Codec::Postcard => {
                postcard::from_bytes(b).map_err(|e| Error::Corrupt(format!("decode: {e}")))
            }
        }
    }
}

/// What a lookup found.
#[derive(Debug)]
pub enum Lookup<T> {
    Hit(T),
    Miss,
    /// A file exists but cannot be trusted; the reason is for the log.
    Corrupt(String),
}

/// Identifies one analysis of one executable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CacheKey {
    pub sha256: String,
    /// Hash of the canonical analysis configuration.
    pub config: String,
}

impl CacheKey {
    pub fn new(sha256: &str, config_json: &str) -> Self {
        let mut h = Sha256::new();
        h.update(config_json.as_bytes());
        CacheKey {
            sha256: sha256.to_string(),
            config: hex::encode(&h.finalize()[..6]),
        }
    }
    fn dir_name(&self, engine: &str) -> String {
        format!("{engine}-s{CACHE_SCHEMA}-{}", self.config)
    }
}

#[derive(Debug, Clone)]
pub struct Cache {
    root: PathBuf,
    codec: Codec,
    /// Engine identity in directory names (version + source digest).
    engine: String,
}

/// Default location: `$RUSTONE_CACHE_DIR`, else `$XDG_CACHE_HOME/rustone`, else `~/.cache/rustone`.
pub fn default_dir() -> PathBuf {
    if let Some(d) = std::env::var_os("RUSTONE_CACHE_DIR") {
        return d.into();
    }
    if let Some(d) = std::env::var_os("XDG_CACHE_HOME") {
        return Path::new(&d).join("rustone");
    }
    std::env::var_os("HOME").map_or_else(
        || PathBuf::from(".rustone-cache"),
        |h| Path::new(&h).join(".cache/rustone"),
    )
}

fn exe_bytes(sha256: &str) -> Result<[u8; 32]> {
    rustone_core::Sha256Hex::parse(sha256)?;
    let v = hex::decode(sha256).map_err(|e| Error::Invalid(format!("executable hash: {e}")))?;
    v.try_into()
        .map_err(|_| Error::Invalid("executable hash is not 32 bytes".into()))
}

static TMP: AtomicU64 = AtomicU64::new(0);

impl Cache {
    pub fn new(root: impl Into<PathBuf>, codec: Codec) -> Self {
        Cache {
            root: root.into(),
            codec,
            engine: ENGINE_ID.to_string(),
        }
    }
    /// A cache that behaves as another build of the engine (tests of cross-version isolation).
    pub fn with_engine(mut self, engine: &str) -> Self {
        self.engine = engine.to_string();
        self
    }
    pub fn root(&self) -> &Path {
        &self.root
    }
    pub fn codec(&self) -> Codec {
        self.codec
    }

    fn dir(&self, k: &CacheKey) -> Result<PathBuf> {
        // The hash becomes a path component: refuse anything that is not exactly 64 lower-case hex.
        rustone_core::Sha256Hex::parse(&k.sha256)?;
        Ok(self.root.join(&k.sha256).join(k.dir_name(&self.engine)))
    }

    pub fn path(&self, k: &CacheKey, name: &str) -> Result<PathBuf> {
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        {
            return Err(Error::Invalid(format!("bad cache entry name {name:?}")));
        }
        Ok(self.dir(k)?.join(format!("{name}.rsc")))
    }

    /// Store `value` under `name` (`kind` distinguishes entry types and is checked on load).
    pub fn store<T: Serialize>(
        &self,
        k: &CacheKey,
        name: &str,
        kind: u8,
        value: &T,
    ) -> Result<u64> {
        let path = self.path(k, name)?;
        let payload = self.codec.encode(value)?;
        let mut file = Vec::with_capacity(HEADER + payload.len());
        file.extend_from_slice(MAGIC);
        if payload.len() as u64 > MAX_FILE - HEADER as u64 {
            return Err(Error::Invalid(format!(
                "cache entry {name:?} would be {} bytes, over the {MAX_FILE}-byte limit",
                payload.len()
            )));
        }
        file.extend_from_slice(&[FORMAT, self.codec as u8, kind]);
        file.extend_from_slice(&CACHE_SCHEMA.to_le_bytes());
        file.extend_from_slice(&exe_bytes(&k.sha256)?);
        file.extend_from_slice(&Sha256::digest(&payload));
        file.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        file.extend_from_slice(&payload);
        let dir = path
            .parent()
            .ok_or_else(|| Error::Other("cache path has no parent".into()))?;
        std::fs::create_dir_all(dir).map_err(|e| Error::io(dir, e))?;
        let tmp = dir.join(format!(
            ".tmp-{}-{}",
            std::process::id(),
            TMP.fetch_add(1, Ordering::Relaxed)
        ));
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&file)?;
            f.sync_all()?;
            std::fs::rename(&tmp, &path)
        };
        if let Err(e) = write() {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::io(&path, e));
        }
        Ok(file.len() as u64)
    }

    /// Load and verify. `check` validates the decoded structure's own invariants.
    pub fn load<T: DeserializeOwned>(
        &self,
        k: &CacheKey,
        name: &str,
        kind: u8,
        check: impl FnOnce(&T) -> std::result::Result<(), String>,
    ) -> Lookup<T> {
        let Ok(path) = self.path(k, name) else {
            return Lookup::Miss;
        };
        let bad = |m: &str| Lookup::Corrupt(format!("{}: {m}", path.display()));
        let meta = match std::fs::metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Lookup::Miss,
            Err(e) => return bad(&e.to_string()),
        };
        if !meta.is_file() {
            return bad("not a regular file");
        }
        if meta.len() > MAX_FILE {
            return bad("larger than any entry the engine writes: not read");
        }
        let bytes = match std::fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Lookup::Miss,
            Err(e) => return bad(&e.to_string()),
        };
        if bytes.len() < HEADER || &bytes[..8] != MAGIC {
            return bad("not a cache file");
        }
        if bytes[8] != FORMAT {
            return bad("unknown cache format version");
        }
        let Some(codec) = Codec::from_u8(bytes[9]) else {
            return bad("unknown codec");
        };
        if bytes[10] != kind {
            return bad("entry kind mismatch");
        }
        if bytes[11..15] != CACHE_SCHEMA.to_le_bytes() {
            return bad("written with another schema version");
        }
        match exe_bytes(&k.sha256) {
            Ok(want) if bytes[15..47] == want => {}
            _ => return bad("belongs to another executable"),
        }
        let len = u64::from_le_bytes(bytes[79..87].try_into().unwrap_or([0; 8]));
        let payload = &bytes[HEADER..];
        if payload.len() as u64 != len {
            return bad("truncated or over-long payload");
        }
        if Sha256::digest(payload)[..] != bytes[47..79] {
            return bad("checksum mismatch");
        }
        match codec.decode::<T>(payload) {
            Err(e) => bad(&e.to_string()),
            Ok(v) => match check(&v) {
                Ok(()) => Lookup::Hit(v),
                Err(m) => bad(&format!("failed validation: {m}")),
            },
        }
    }

    /// Per-executable statistics.
    pub fn stats(&self) -> Result<CacheStats> {
        let mut st = CacheStats {
            root: self.root.display().to_string(),
            executables: vec![],
            total_bytes: 0,
            total_files: 0,
            stale_temp_files: 0,
        };
        let Ok(rd) = std::fs::read_dir(&self.root) else {
            return Ok(st);
        };
        let mut shas: Vec<_> = rd
            .filter_map(|e| e.ok())
            .filter(|e| e.path().is_dir())
            .collect();
        shas.sort_by_key(|e| e.file_name());
        for e in shas {
            let sha = e.file_name().to_string_lossy().into_owned();
            let (mut bytes, mut files, mut sets, mut stale) = (0u64, 0u64, vec![], 0u64);
            for set in std::fs::read_dir(e.path())
                .into_iter()
                .flatten()
                .flatten()
                .filter(|s| s.path().is_dir())
            {
                sets.push(set.file_name().to_string_lossy().into_owned());
                for f in std::fs::read_dir(set.path())
                    .into_iter()
                    .flatten()
                    .flatten()
                {
                    if let Ok(m) = f.metadata() {
                        if f.file_name().to_string_lossy().starts_with(".tmp-") {
                            // left behind by a process that died between writing and renaming
                            stale += 1;
                            continue;
                        }
                        bytes += m.len();
                        files += 1;
                    }
                }
            }
            sets.sort();
            st.total_bytes += bytes;
            st.total_files += files;
            st.stale_temp_files += stale;
            st.executables.push(ExecutableStats {
                sha256: sha,
                files,
                bytes,
                sets,
            });
        }
        Ok(st)
    }

    /// Remove everything, or one executable's data. Returns bytes freed.
    pub fn clear(&self, only: Option<&str>) -> Result<u64> {
        let before = self.stats()?;
        match only {
            Some(sha) => {
                rustone_core::Sha256Hex::parse(sha)?;
                let d = self.root.join(sha);
                if d.is_dir() {
                    std::fs::remove_dir_all(&d).map_err(|e| Error::io(&d, e))?;
                }
                Ok(before
                    .executables
                    .iter()
                    .find(|x| x.sha256 == sha)
                    .map_or(0, |x| x.bytes))
            }
            None => {
                for e in &before.executables {
                    let d = self.root.join(&e.sha256);
                    std::fs::remove_dir_all(&d).map_err(|e| Error::io(&d, e))?;
                }
                Ok(before.total_bytes)
            }
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecutableStats {
    pub sha256: String,
    pub files: u64,
    pub bytes: u64,
    pub sets: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CacheStats {
    pub root: String,
    pub executables: Vec<ExecutableStats>,
    pub total_bytes: u64,
    pub total_files: u64,
    /// Temporary files left by interrupted writes (they are never read).
    pub stale_temp_files: u64,
}
