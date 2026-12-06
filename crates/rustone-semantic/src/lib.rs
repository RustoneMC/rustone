//! Per-function semantic analysis.
//!
//! The IR and the lifting live in [`rustone_ir`], the control-flow graph in [`rustone_cfg`]; this
//! crate adds, on top of them and **one function at a time** (never the whole executable):
//!
//! * [`dataflow`]: abstract interpretation (constants, copies, stack, arguments, `this` fields),
//!   reaching definitions with use-def/def-use chains, and liveness;
//! * [`normalize`]: a conservative, layout- and register-allocation-independent form of the code;
//! * [`fingerprint`]: six families of versioned fingerprints, a completeness report and the
//!   interface the matcher consumes;
//! * [`engine`]: the pipeline and its parallel driver; [`diagnostics`]: the per-function report.
//!
//! Nothing here proves two functions equivalent. Equal fingerprints are *evidence*; unequal
//! fingerprints mean the functions differ in something the model sees.

pub mod dataflow;
pub mod diagnostics;
pub mod domain;
pub mod engine;
pub mod fingerprint;
pub mod hash;
pub mod normalize;

pub use dataflow::{
    AccessKind, CallKind, CallSite, DataflowConfig, DataflowResult, DataflowStats, FieldAccess,
    GlobalAccess, Liveness, MemClass, ReturnSummary, StackSlotInfo, UseRecord, analyze,
};
pub use diagnostics::FunctionReport;
pub use domain::{AbstractValue, DefSet, ENTRY_DEF};
pub use engine::{FunctionAnalysis, SemanticConfig, Timings, analyze_function, fingerprint_many};
pub use fingerprint::{
    AnalysisCompleteness, CallFingerprint, CfgFingerprint, CompareError, Completeness,
    DataFingerprint, DataFlowFingerprint, FamilyStatus, Features, FingerprintComparison,
    FunctionFingerprint, SCHEMA_VERSION, jaccard,
};
pub use hash::FingerprintHash;
pub use normalize::{AddressResolver, BinaryResolver, Normalized, NullResolver};

#[cfg(test)]
mod tests;
