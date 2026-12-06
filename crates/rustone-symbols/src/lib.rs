//! Symbol knowledge and static resolution.
//!
//! *Knowledge* says how to look for a symbol — by strings it references, by who calls it, by RTTI,
//! by a byte signature — never **where** it is: a knowledge file contains no addresses, so it cannot
//! leak one build's layout into another. *Resolution* runs that knowledge against one executable
//! and reports a [`SymbolStatus`] with the evidence behind it.
//!
//! Hard limits, enforced in code and tests:
//! * [`SymbolStatus::RuntimeVerified`] exists but is **never assigned** by this crate;
//! * a static identification says where the code is, not what its ABI is — the ABI section of a
//!   definition is carried through as *declared, unverified*;
//! * the manual reference data used for comparison lives in [`reference`] and is not an input to
//!   [`resolve_all`].

mod audit;
mod knowledge;
mod model;
mod resolve;

pub mod reference;
pub mod startup;

pub use audit::{EvidenceLine, SymbolAudit, audit};
pub use knowledge::{
    AbiDecl, ClosureRule, Discovery, KnowledgeError, SignatureDef, SymbolDef, ValidationRules,
    load_str, merge, parse_file,
};
pub use model::{CandidateInfo, MechanismOutcome, SymbolReport, SymbolResult, SymbolStatus};
pub use resolve::{Facts, explain, resolve_all};

/// Knowledge shipped with the binary.
pub const BUILTIN_KNOWLEDGE: &[(&str, &str)] = &[(
    "command_intelligence.toml",
    include_str!("../../../knowledge/symbols/command_intelligence.toml"),
)];

/// Load the built-in knowledge.
pub fn builtin() -> Result<Vec<SymbolDef>, KnowledgeError> {
    let mut files = Vec::new();
    for (name, text) in BUILTIN_KNOWLEDGE {
        files.push(load_str(name, text)?);
    }
    merge(files)
}

#[cfg(test)]
mod tests;
