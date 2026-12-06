use std::collections::BTreeSet;

use rustone_core::{Error, Result, Sha256Hex};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    BytePattern,
    StringReference,
    FunctionBoundary,
    DirectCaller,
    DirectCallee,
    RttiType,
    VtableSlot,
    Relocation,
    InstructionProperty,
    ManualReference,
    /// A function of *another build* resembles this one (`rustone-matcher`). It is recorded so
    /// that a decision can be explained, but it **never identifies**: similarity to a function
    /// elsewhere is a lead, not an observation of this executable.
    CrossBuildSimilarity,
}

/// The kind of observation a piece of evidence ultimately rests on. Two strings in one function
/// are two independent observations, but they are the *same kind* of observation: a candidate that
/// is supported only by one family is a lead, not a verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// Text referenced by code.
    Lexical,
    /// Machine code bytes.
    Code,
    /// Compiler-emitted type metadata (typeinfo, vtables).
    Type,
    /// The dynamic loader's view: relocations, imports, the ELF entry.
    Loader,
    /// Relations between functions.
    Graph,
    /// A human's reference data.
    Manual,
    /// Checks that cannot identify anything.
    Check,
    /// Resemblance to a function of another build; never identifies.
    Similarity,
}

impl EvidenceKind {
    pub fn family(self) -> Family {
        match self {
            Self::StringReference => Family::Lexical,
            Self::BytePattern => Family::Code,
            Self::RttiType | Self::VtableSlot => Family::Type,
            Self::Relocation => Family::Loader,
            Self::DirectCaller | Self::DirectCallee => Family::Graph,
            Self::ManualReference => Family::Manual,
            Self::FunctionBoundary | Self::InstructionProperty => Family::Check,
            Self::CrossBuildSimilarity => Family::Similarity,
        }
    }
}

impl EvidenceKind {
    /// The evidence says *what* something is, not merely that its address is well-formed.
    pub fn identifies(self) -> bool {
        !matches!(
            self,
            Self::FunctionBoundary | Self::InstructionProperty | Self::CrossBuildSimilarity
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EvidenceId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Validation {
    Accepted,
    Rejected,
    /// The check could not be performed (for example: no function table was available).
    Inconclusive,
}

/// Input to [`EvidenceSet::add`].
#[derive(Debug, Clone)]
pub struct NewEvidence {
    pub kind: EvidenceKind,
    /// Component that produced it (`string-xref`, `signature-scanner`, `rtti`…).
    pub origin: String,
    pub address: u64,
    /// How it was obtained, precisely enough to repeat.
    pub method: String,
    pub description: String,
    pub validation: Validation,
    pub reasons: Vec<String>,
    /// Evidence this one was derived from. Empty = an observation of the binary itself.
    pub dependencies: Vec<EvidenceId>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub id: EvidenceId,
    pub kind: EvidenceKind,
    pub origin: String,
    pub executable: Sha256Hex,
    pub address: u64,
    pub method: String,
    pub description: String,
    pub validation: Validation,
    pub reasons: Vec<String>,
    pub dependencies: Vec<EvidenceId>,
}

impl Evidence {
    /// Counts toward identification: identifying kind and validation accepted.
    pub fn supports(&self) -> bool {
        self.kind.identifies() && self.validation == Validation::Accepted
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceSet {
    pub executable: Sha256Hex,
    items: Vec<Evidence>,
}

impl EvidenceSet {
    pub fn new(executable: Sha256Hex) -> Self {
        EvidenceSet {
            executable,
            items: vec![],
        }
    }

    pub fn add(&mut self, e: NewEvidence) -> Result<EvidenceId> {
        for d in &e.dependencies {
            if d.0 as usize >= self.items.len() {
                return Err(Error::Invalid(format!(
                    "evidence depends on unknown evidence #{}",
                    d.0
                )));
            }
        }
        let id = EvidenceId(self.items.len() as u32);
        self.items.push(Evidence {
            id,
            kind: e.kind,
            origin: e.origin,
            executable: self.executable.clone(),
            address: e.address,
            method: e.method,
            description: e.description,
            validation: e.validation,
            reasons: e.reasons,
            dependencies: e.dependencies,
        });
        Ok(id)
    }

    /// Merge evidence recorded against another executable. Always an error: evidence never
    /// transfers between binaries, even when they share a commercial version.
    pub fn import(&mut self, other: &EvidenceSet) -> Result<()> {
        if other.executable != self.executable {
            return Err(Error::Invalid(format!(
                "refusing to mix evidence of executables {} and {}",
                self.executable.short(),
                other.executable.short()
            )));
        }
        Ok(())
    }

    pub fn get(&self, id: EvidenceId) -> Option<&Evidence> {
        self.items.get(id.0 as usize)
    }
    pub fn all(&self) -> &[Evidence] {
        &self.items
    }
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// The observations (evidence without dependencies) that `id` ultimately rests on.
    pub fn roots(&self, id: EvidenceId) -> BTreeSet<EvidenceId> {
        let mut out = BTreeSet::new();
        let mut stack = vec![id];
        let mut seen = BTreeSet::new();
        while let Some(i) = stack.pop() {
            if !seen.insert(i) {
                continue;
            }
            let Some(e) = self.get(i) else { continue };
            if e.dependencies.is_empty() {
                out.insert(i);
            } else {
                stack.extend(e.dependencies.iter().copied());
            }
        }
        out
    }

    /// Two pieces of evidence are independent when they rest on disjoint observations.
    pub fn independent(&self, a: EvidenceId, b: EvidenceId) -> bool {
        a != b && self.roots(a).is_disjoint(&self.roots(b))
    }

    /// Number of distinct observation families among the roots of the *supporting* evidence in `ids`.
    pub fn independent_families(&self, ids: &[EvidenceId]) -> usize {
        let mut fams = BTreeSet::new();
        for &id in ids {
            let Some(e) = self.get(id) else { continue };
            if !e.supports() {
                continue;
            }
            for r in self.roots(id) {
                if let Some(re) = self.get(r)
                    && re.kind.identifies()
                {
                    fams.insert(re.kind.family());
                }
            }
        }
        fams.len()
    }

    /// Size of a largest pairwise-independent subset of the *supporting* evidence among `ids`
    /// (greedy in id order: a lower bound, deterministic).
    pub fn independent_support(&self, ids: &[EvidenceId]) -> usize {
        let mut used: BTreeSet<EvidenceId> = BTreeSet::new();
        let mut n = 0;
        let mut sorted: Vec<EvidenceId> = ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        for id in sorted {
            let Some(e) = self.get(id) else { continue };
            if !e.supports() {
                continue;
            }
            let r = self.roots(id);
            if r.is_disjoint(&used) {
                used.extend(r);
                n += 1;
            }
        }
        n
    }
}
