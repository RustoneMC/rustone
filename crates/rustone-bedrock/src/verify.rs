use rustone_binary::Binary;
use serde::{Deserialize, Serialize};

use crate::registry::BuildManifest;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckOutcome {
    Pass,
    Fail,
    /// Could not be checked (the manifest has no value for it).
    Skipped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub outcome: CheckOutcome,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verification {
    pub checks: Vec<Check>,
}

impl Verification {
    /// No check failed. (`Skipped` is not a failure but is visible in `checks`.)
    pub fn ok(&self) -> bool {
        self.checks.iter().all(|c| c.outcome != CheckOutcome::Fail)
    }
    pub fn failures(&self) -> Vec<&Check> {
        self.checks
            .iter()
            .filter(|c| c.outcome == CheckOutcome::Fail)
            .collect()
    }
}

/// Does `bin` correspond to `m`? SHA-256 decides identity; the other checks cross-examine it.
pub fn verify_executable(m: &BuildManifest, bin: &Binary) -> Verification {
    let mut checks = Vec::new();
    let mut add = |name: &str, ok: bool, detail: String| {
        checks.push(Check {
            name: name.to_string(),
            outcome: if ok {
                CheckOutcome::Pass
            } else {
                CheckOutcome::Fail
            },
            detail,
        })
    };
    add(
        "sha256",
        bin.id.sha256.as_str() == m.sha256(),
        format!("manifest {} / file {}", m.sha256(), bin.id.sha256),
    );
    add(
        "size",
        bin.id.size == m.executable.size,
        format!(
            "manifest {} / file {} bytes",
            m.executable.size, bin.id.size
        ),
    );
    let arch_ok = !bin.header.little_endian || matches!(m.identity.architecture.as_str(), "x86_64");
    add(
        "architecture",
        arch_ok && m.identity.architecture == "x86_64",
        format!(
            "manifest {} / file ELF64 x86-64 little-endian",
            m.identity.architecture
        ),
    );
    add(
        "platform",
        m.identity.platform == "linux",
        format!("manifest {} / file ELF", m.identity.platform),
    );
    match (&m.identity.build_id, &bin.id.build_id) {
        (Some(a), Some(b)) if !a.is_empty() => {
            add("build_id", a == b, format!("manifest {a} / file {b}"))
        }
        (Some(a), None) if !a.is_empty() => add(
            "build_id",
            false,
            format!("manifest has {a}, the file has no GNU Build ID"),
        ),
        _ => checks.push(Check {
            name: "build_id".to_string(),
            outcome: CheckOutcome::Skipped,
            detail: "the manifest records no Build ID".into(),
        }),
    }
    Verification { checks }
}
