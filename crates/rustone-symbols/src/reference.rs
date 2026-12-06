//! Manual reference data (for example addresses found by hand in IDA) and its comparison with a
//! resolution report.
//!
//! This module is the **only** place such data is read. [`crate::resolve_all`] does not take it as
//! input, so a reference value cannot influence — or be returned in place of — a result. The data
//! is tied to one executable by SHA-256 and a comparison against any other executable is refused.

use rustone_core::{Error, Result, Sha256Hex};
use serde::{Deserialize, Serialize};

use crate::model::{SymbolReport, SymbolStatus};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefBuild {
    pub sha256: String,
    pub build_id: Option<String>,
    pub version: Option<String>,
    /// How the values were obtained, e.g. "manual reverse engineering, IDA Pro 9.5".
    pub source: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RefEntry {
    /// Symbol id in the knowledge files.
    pub symbol: String,
    pub name: Option<String>,
    /// Relative virtual address.
    pub rva: u64,
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReferenceFile {
    pub schema: Option<u32>,
    pub build: RefBuild,
    pub note: Option<String>,
    #[serde(default)]
    pub reference: Vec<RefEntry>,
}

pub fn load_reference(text: &str) -> Result<ReferenceFile> {
    let f: ReferenceFile =
        toml::from_str(text).map_err(|e| Error::Invalid(format!("reference file: {e}")))?;
    Sha256Hex::parse(&f.build.sha256)?;
    Ok(f)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Resolved address equals the reference.
    Agrees,
    /// Resolved to a different address.
    Diverges,
    /// Ambiguous, but the reference is among the candidates.
    AmbiguousIncludesReference,
    /// No address was produced.
    NotResolved,
    /// The symbol is in the reference but not in the report.
    MissingFromReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Comparison {
    pub symbol: String,
    pub status: Option<SymbolStatus>,
    pub resolved_rva: Option<u64>,
    pub reference_rva: u64,
    pub outcome: Outcome,
    pub note: Option<String>,
}

/// Compare. Fails when the reference describes a different executable.
pub fn compare(report: &SymbolReport, reference: &ReferenceFile) -> Result<Vec<Comparison>> {
    if reference.build.sha256 != report.executable.as_str() {
        return Err(Error::Invalid(format!(
            "reference data is for executable {}, the report is for {}: addresses of different builds are never compared",
            &reference.build.sha256[..12],
            report.executable.short()
        )));
    }
    Ok(reference
        .reference
        .iter()
        .map(|e| {
            let Some(r) = report.get(&e.symbol) else {
                return Comparison {
                    symbol: e.symbol.clone(),
                    status: None,
                    resolved_rva: None,
                    reference_rva: e.rva,
                    outcome: Outcome::MissingFromReport,
                    note: e.note.clone(),
                };
            };
            let outcome = match r.rva {
                Some(a) if a == e.rva => Outcome::Agrees,
                Some(_) => Outcome::Diverges,
                None if r.status == SymbolStatus::Ambiguous
                    && r.candidates.iter().any(|c| c.rva == e.rva) =>
                {
                    Outcome::AmbiguousIncludesReference
                }
                None => Outcome::NotResolved,
            };
            Comparison {
                symbol: e.symbol.clone(),
                status: Some(r.status),
                resolved_rva: r.rva,
                reference_rva: e.rva,
                outcome,
                note: e.note.clone(),
            }
        })
        .collect())
}
