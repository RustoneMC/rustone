//! The vocabulary of the matcher: what is compared, what was found, and what was decided.
//!
//! Nothing here is a probability. `score` is an **ordinal** number in `[0, 1]`: a larger score
//! ranks first, but 0.9 does not mean "90 % likely".

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rustone_semantic::{CompareError, Completeness};
use serde::{Deserialize, Serialize};

/// Index of a function in its executable's [`FunctionTable`](rustone_functions::FunctionTable)
/// (sorted by address). 32 bits are enough: the largest image analysed has 0.6 million functions.
pub type FunctionId = u32;

/// Bump when any default weight, threshold or rule changes: results are only comparable across
/// equal versions.
pub const CONFIG_VERSION: u32 = 1;

/// What was compared. Each component is computed independently of the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Component {
    /// Equality of the function's bytes.
    RawBytes,
    /// Baseline: instruction bytes with branch/call targets and RIP displacements wildcarded.
    ByteWildcards,
    /// Normalized instructions: n-grams of (operation, width).
    NormalizedNgrams,
    /// Normalized instructions as an unordered bag (insensitive to instruction scheduling).
    NormalizedBag,
    /// Banded edit distance over the normalized operation sequence.
    EditDistance,
    /// CFG topology (blocks, edges, loops, cyclomatic complexity, dominators).
    CfgShape,
    /// Branch/edge kinds.
    Branches,
    /// Loop count and depth.
    Loops,
    /// Dataflow summary (operations, argument use, return shape).
    DataFlow,
    Strings,
    Imports,
    /// Field accesses `(argument, offset, width, direction)`.
    Fields,
    Constants,
    /// Call shapes and virtual-dispatch slots.
    Calls,
    /// Vtables installed by the function and the virtual slot it occupies.
    Vtable,
    /// Agreement with functions matched earlier (callers/callees).
    Context,
}

impl Component {
    pub const ALL: [Component; 16] = [
        Component::RawBytes,
        Component::ByteWildcards,
        Component::NormalizedNgrams,
        Component::NormalizedBag,
        Component::EditDistance,
        Component::CfgShape,
        Component::Branches,
        Component::Loops,
        Component::DataFlow,
        Component::Strings,
        Component::Imports,
        Component::Fields,
        Component::Constants,
        Component::Calls,
        Component::Vtable,
        Component::Context,
    ];
    pub fn bit(self) -> u32 {
        1 << (self as u32)
    }
    pub fn name(self) -> &'static str {
        match self {
            Component::RawBytes => "raw_bytes",
            Component::ByteWildcards => "byte_wildcards",
            Component::NormalizedNgrams => "normalized_ngrams",
            Component::NormalizedBag => "normalized_bag",
            Component::EditDistance => "edit_distance",
            Component::CfgShape => "cfg_shape",
            Component::Branches => "branches",
            Component::Loops => "loops",
            Component::DataFlow => "dataflow",
            Component::Strings => "strings",
            Component::Imports => "imports",
            Component::Fields => "fields",
            Component::Constants => "constants",
            Component::Calls => "calls",
            Component::Vtable => "vtable",
            Component::Context => "context",
        }
    }
}

/// Whether a feature could be compared. A missing feature is **not** a match and **not** a
/// mismatch: it contributes nothing and is reported as such.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FeatureAvailability {
    Available,
    /// Neither side has it (a function without strings has no string similarity).
    Missing,
    /// Computed from an analysis that was itself incomplete: counted with reduced weight.
    Partial,
    /// The analysis that would produce it hit a budget or does not model it.
    Unsupported,
    /// The two sides were produced under incompatible schemas.
    Incompatible,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ComponentScore {
    pub component: Component,
    pub availability: FeatureAvailability,
    /// `None` unless `availability` is `Available` or `Partial`.
    pub similarity: Option<f64>,
    /// Nominal weight of the component in the configuration.
    pub weight: f64,
    /// Whether the component entered the combined score (enabled and comparable).
    pub contributed: bool,
}

/// All component scores of one comparison and their ordinal combination.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchSimilarity {
    pub components: Vec<ComponentScore>,
    /// Weighted mean of the contributing components, in `[0, 1]`. **Ordinal, not a probability.**
    pub score: f64,
    /// Share of the nominal weight that was comparable (`1.0` = every enabled component).
    pub coverage: f64,
    /// Same combination without the `Context` component.
    pub intrinsic_score: f64,
}

impl MatchSimilarity {
    pub fn get(&self, c: Component) -> Option<&ComponentScore> {
        self.components.iter().find(|x| x.component == c)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchDecision {
    /// The bytes are equal. **Not** proof of the same logical function (duplicates exist) nor of
    /// the same behaviour (the same bytes behave differently with different data at the
    /// addresses they reference).
    ExactBytes,
    StrongCandidate,
    Candidate,
    /// Two or more candidates are too close to choose between them.
    Ambiguous,
    /// A candidate was examined and a mandatory constraint refused it.
    Rejected,
    /// Candidates were examined; none is similar enough.
    NoMatch,
    /// The functions carry too little comparable information to say anything.
    InsufficientEvidence,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchEvidenceKind {
    RawBytesMatch,
    NormalizedInstructionMatch,
    CfgMatch,
    DataFlowMatch,
    StringAnchor,
    ImportAnchor,
    FieldAccessMatch,
    RttiMatch,
    VtableMatch,
    CallGraphMatch,
    ReciprocalMatch,
    StructuralConflict,
}

/// The kind of observation a piece of match evidence rests on. Evidence of the same observation
/// is counted once: normalized instructions, CFG, dataflow, fields and constants are all read from
/// the *same code*; two strings are two strings of one lexical observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Observation {
    Code,
    Lexical,
    Loader,
    Type,
    Graph,
    /// Derived from other evidence (reciprocity): never an observation of its own.
    Derived,
}

impl MatchEvidenceKind {
    pub fn observation(self) -> Observation {
        match self {
            MatchEvidenceKind::RawBytesMatch
            | MatchEvidenceKind::NormalizedInstructionMatch
            | MatchEvidenceKind::CfgMatch
            | MatchEvidenceKind::DataFlowMatch
            | MatchEvidenceKind::FieldAccessMatch
            | MatchEvidenceKind::StructuralConflict => Observation::Code,
            MatchEvidenceKind::StringAnchor => Observation::Lexical,
            MatchEvidenceKind::ImportAnchor => Observation::Loader,
            MatchEvidenceKind::RttiMatch | MatchEvidenceKind::VtableMatch => Observation::Type,
            MatchEvidenceKind::CallGraphMatch => Observation::Graph,
            MatchEvidenceKind::ReciprocalMatch => Observation::Derived,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    Weak,
    Moderate,
    Strong,
    /// Contradictions only: the candidate is refused.
    Fatal,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchEvidence {
    pub kind: MatchEvidenceKind,
    pub strength: Strength,
    pub detail: String,
}

/// Completeness of the two analyses behind a comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisCompleteness {
    pub query: Completeness,
    pub candidate: Completeness,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MatchCandidate {
    pub function: FunctionId,
    pub address: u64,
    pub len: u32,
    pub similarity: MatchSimilarity,
    pub completeness: AnalysisCompleteness,
    pub supporting_evidence: Vec<MatchEvidence>,
    pub contradictory_evidence: Vec<MatchEvidence>,
    /// `true` when the query is also this candidate's best match in the opposite direction.
    /// Corroboration, never proof.
    pub reciprocal: Option<bool>,
    pub decision: MatchDecision,
    /// Why the decision is what it is, in words.
    pub reasons: Vec<String>,
}

/// Limits on one match. All defaults are finite.
#[derive(Debug, Clone)]
pub struct MatchBudget {
    /// Candidates kept after retrieval (the "initial" pool).
    pub max_candidates: usize,
    /// Candidates that receive a deep semantic analysis, best pre-score first.
    pub max_deep: usize,
    /// Candidates reported (top-k).
    pub top_k: usize,
    /// Postings longer than this are not used as retrieval keys (they are ubiquitous).
    pub max_posting: usize,
    /// Size-only fallback candidates when anchors retrieve too few.
    pub size_fallback: usize,
    /// Cells of the banded edit-distance table per comparison.
    pub edit_cells: usize,
    /// Use the exact-bytes channel (stage 1 and raw-hash retrieval). Switched off to measure the
    /// other channels on their own.
    pub use_raw: bool,
    /// Cooperative cancellation: checked between candidates.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for MatchBudget {
    fn default() -> Self {
        MatchBudget {
            max_candidates: 256,
            max_deep: 24,
            top_k: 10,
            max_posting: 4_000,
            size_fallback: 48,
            edit_cells: 2_000_000,
            use_raw: true,
            cancel: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MatchError {
    IncompatibleSchema {
        left: u32,
        right: u32,
    },
    Cancelled,
    UnknownFunction(FunctionId),
    /// The function has no known extent, so there are no bytes to compare.
    NoExtent(FunctionId),
    ConfigVersion {
        expected: u32,
        found: u32,
    },
}

impl std::fmt::Display for MatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MatchError::IncompatibleSchema { left, right } => {
                write!(
                    f,
                    "fingerprint schema {left} cannot be compared with schema {right}"
                )
            }
            MatchError::Cancelled => write!(f, "cancelled"),
            MatchError::UnknownFunction(i) => write!(f, "no function with id {i}"),
            MatchError::NoExtent(i) => write!(f, "function {i} has no known extent"),
            MatchError::ConfigVersion { expected, found } => {
                write!(f, "configuration version {found} is not {expected}")
            }
        }
    }
}
impl std::error::Error for MatchError {}

impl From<CompareError> for MatchError {
    fn from(e: CompareError) -> Self {
        match e {
            CompareError::IncompatibleSchema { left, right } => {
                MatchError::IncompatibleSchema { left, right }
            }
        }
    }
}
