use rustone_core::Sha256Hex;
use rustone_evidence::{EvidenceId, EvidenceSet};
use serde::{Deserialize, Serialize};

use crate::knowledge::AbiDecl;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SymbolStatus {
    /// Nothing found.
    Unresolved,
    /// Several candidates and the rules do not allow choosing.
    Ambiguous,
    /// A unique address with less independent evidence than the rules require.
    Candidate,
    /// A unique address with enough independent static evidence. Says nothing about the ABI.
    StaticVerified,
    /// Observed in a running server. **Never produced by this crate.**
    RuntimeVerified,
    /// Static evidence contradicts the definition.
    Rejected,
}

impl SymbolStatus {
    pub fn has_address(self) -> bool {
        matches!(
            self,
            Self::Candidate | Self::StaticVerified | Self::RuntimeVerified
        )
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Unresolved => "unresolved",
            Self::Ambiguous => "ambiguous",
            Self::Candidate => "candidate",
            Self::StaticVerified => "static_verified",
            Self::RuntimeVerified => "runtime_verified",
            Self::Rejected => "rejected",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CandidateInfo {
    pub address: u64,
    pub rva: u64,
    pub independent_evidence: usize,
    pub evidence: Vec<EvidenceId>,
    /// `(function start, length or 0, class)`.
    pub function: Option<(u64, u32, String)>,
}

/// What one discovery mechanism of a definition produced.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MechanismOutcome {
    pub label: String,
    /// Candidate addresses it proposed.
    pub candidates: usize,
    /// Why it could not run or found nothing.
    pub failure: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolResult {
    pub id: String,
    pub name: String,
    pub mangled: Option<String>,
    pub status: SymbolStatus,
    pub address: Option<u64>,
    pub rva: Option<u64>,
    pub candidates: Vec<CandidateInfo>,
    /// Why the status is what it is, one fact per line.
    pub reasons: Vec<String>,
    /// Outcome of each declared discovery mechanism, in the order they ran.
    pub mechanisms: Vec<MechanismOutcome>,
    /// Evidence of the chosen candidate (all candidates' evidence is under `candidates`).
    pub evidence: Vec<EvidenceId>,
    /// ABI exactly as declared by the knowledge author; always unverified.
    pub abi: AbiDecl,
    pub notes: Option<String>,
}

/// Result of resolving a knowledge set against one executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolReport {
    pub executable: Sha256Hex,
    pub build_id: Option<String>,
    pub image_base: u64,
    pub engine_version: String,
    pub results: Vec<SymbolResult>,
    pub evidence: EvidenceSet,
}

impl SymbolReport {
    pub fn get(&self, id: &str) -> Option<&SymbolResult> {
        self.results.iter().find(|r| r.id == id)
    }
    pub fn count(&self, s: SymbolStatus) -> usize {
        self.results.iter().filter(|r| r.status == s).count()
    }
}
