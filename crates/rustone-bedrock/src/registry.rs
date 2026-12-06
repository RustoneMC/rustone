use std::path::{Path, PathBuf};

use rustone_core::{Error, Result, Sha256Hex};
use serde::Deserialize;
use serde_json::Value;

use crate::events::{Event, read_events};
use crate::schema::validate_build;

#[derive(Debug, Clone, Deserialize)]
pub struct Identity {
    pub version: String,
    pub channel: String,
    pub platform: String,
    pub architecture: String,
    pub build_id: Option<String>,
    pub executable_sha256: String,
    pub archive_sha256: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ExecutableInfo {
    pub file_name: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct SignatureInfo {
    pub status: String,
    pub reason: Option<String>,
}

/// The subset of a build manifest Rustone uses. The full document is validated against the
/// vendored schema before this is read.
#[derive(Debug, Clone, Deserialize)]
pub struct BuildManifest {
    pub identity: Identity,
    pub executable: ExecutableInfo,
    pub availability: String,
    pub signature: SignatureInfo,
}

impl BuildManifest {
    pub fn from_value(v: Value) -> Result<Self> {
        validate_build(&v)?;
        let m: BuildManifest = serde_json::from_value(v)
            .map_err(|e| Error::Invalid(format!("build manifest: {e}")))?;
        if m.identity.executable_sha256 != m.executable.sha256 {
            return Err(Error::Invalid(format!(
                "manifest is inconsistent: identity.executable_sha256 {} != executable.sha256 {}",
                m.identity.executable_sha256, m.executable.sha256
            )));
        }
        Ok(m)
    }
    pub fn sha256(&self) -> &str {
        &self.executable.sha256
    }
}

#[derive(Debug)]
pub struct Registry {
    root: PathBuf,
    layout: u32,
}

impl Registry {
    /// Open a registry directory. Supports `index.json` schema versions 1 and 2; anything else is
    /// refused rather than guessed at.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref().to_path_buf();
        let text = std::fs::read_to_string(root.join("index.json"))
            .map_err(|e| Error::io(root.join("index.json"), e))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| Error::Invalid(format!("registry index.json: {e}")))?;
        if v.get("format").and_then(Value::as_str) != Some("rustone-bedrock-data-registry") {
            return Err(Error::Invalid(
                "index.json is not a rustone-bedrock-data-registry index".into(),
            ));
        }
        let layout = match v.get("schema_version").and_then(Value::as_u64) {
            Some(n @ (1 | 2)) => n as u32,
            other => {
                return Err(Error::Unsupported(format!(
                    "registry layout {other:?} is not supported by this version (supported: 1, 2)"
                )));
            }
        };
        Ok(Registry { root, layout })
    }

    pub fn layout(&self) -> u32 {
        self.layout
    }

    fn read_manifest(&self, path: &Path) -> Result<BuildManifest> {
        let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        let v: Value = serde_json::from_str(&text)
            .map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))?;
        BuildManifest::from_value(v).map_err(|e| Error::Invalid(format!("{}: {e}", path.display())))
    }

    /// The manifest of one executable, or `None` when the registry has no record of it.
    pub fn build(&self, sha256: &str) -> Result<Option<BuildManifest>> {
        Sha256Hex::parse(sha256)?; // also keeps path separators out of the file name
        let p = self.root.join("builds").join(format!("{sha256}.json"));
        if !p.is_file() {
            return Ok(None);
        }
        let m = self.read_manifest(&p)?;
        if m.sha256() != sha256 {
            return Err(Error::Invalid(format!(
                "{} describes executable {}, not the one its file name says",
                p.display(),
                m.sha256()
            )));
        }
        Ok(Some(m))
    }

    /// Every manifest, sorted by SHA-256. Invalid files are returned as errors alongside the good ones.
    pub fn builds(&self) -> Result<(Vec<BuildManifest>, Vec<String>)> {
        let dir = self.root.join("builds");
        let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|e| Error::io(dir, e))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json"))
            .collect();
        files.sort();
        let (mut ok, mut bad) = (vec![], vec![]);
        for f in files {
            match self.read_manifest(&f) {
                Ok(m) if f.file_stem().and_then(|s| s.to_str()) != Some(m.sha256()) => {
                    bad.push(format!(
                        "{} describes executable {}, not the one its file name says",
                        f.display(),
                        m.sha256()
                    ))
                }
                Ok(m) => ok.push(m),
                Err(e) => bad.push(e.to_string()),
            }
        }
        Ok((ok, bad))
    }

    /// Registry events (layout 2). Layout 1 has none.
    pub fn events(&self) -> Result<Vec<Event>> {
        let dir = self.root.join("events");
        if self.layout < 2 || !dir.is_dir() {
            return Ok(vec![]);
        }
        read_events(&dir)
    }
}
