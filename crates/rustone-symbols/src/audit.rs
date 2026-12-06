//! A per-symbol account of *why* a result is what it is, recomputed from the report's own
//! evidence rather than copied from the resolver's conclusions.
//!
//! The recomputation uses the evidence graph alone (`independent_support`, `independent_families`)
//! and the thresholds in the definition, so a resolver bug that over-counted evidence would show up
//! as a failed check here.

use rustone_evidence::EvidenceKind;
use serde::{Deserialize, Serialize};

use crate::knowledge::SymbolDef;
use crate::model::{SymbolReport, SymbolResult, SymbolStatus};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceLine {
    pub id: u32,
    pub kind: String,
    /// Kind of observation the evidence ultimately rests on.
    pub families: Vec<String>,
    pub origin: String,
    pub validation: String,
    /// Counts toward identification.
    pub supports: bool,
    /// The observations it rests on.
    pub roots: Vec<u32>,
    pub description: String,
    pub reasons: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolAudit {
    pub id: String,
    pub name: String,
    pub status: SymbolStatus,
    pub rva: Option<u64>,
    pub candidates: usize,
    /// Discovery mechanisms declared by the definition.
    pub declared: Vec<String>,
    /// Mechanisms that produced candidates.
    pub succeeded: Vec<String>,
    /// Mechanisms that found nothing or could not run, with the reason.
    pub failed: Vec<String>,
    /// Evidence of the reported candidate(s) that does not support it (rejected or inconclusive).
    pub contradicting: Vec<EvidenceLine>,
    pub evidence: Vec<EvidenceLine>,
    /// Recomputed from the evidence graph.
    pub independent: usize,
    pub families: usize,
    pub required_independent: usize,
    pub required_families: usize,
    pub justification: String,
    /// `(check, passed, detail)`.
    pub checks: Vec<(String, bool, String)>,
}

fn declared(d: &SymbolDef) -> Vec<String> {
    let x = &d.discovery;
    let mut v = Vec::new();
    if !x.strings.is_empty() {
        v.push(format!("strings ({}, {})", x.strings.len(), x.strings_mode));
    }
    v.extend(
        x.signature
            .iter()
            .map(|s| format!("signature `{}`", s.pattern)),
    );
    v.extend(x.callers.iter().map(|c| format!("called by `{c}`")));
    v.extend(x.callees.iter().map(|c| format!("calls `{c}`")));
    if let (Some(r), Some(s)) = (&x.rtti, x.vtable_slot) {
        v.push(format!("vtable slot {s} of `{r}`"));
    }
    if let Some(c) = &x.closures {
        v.push(format!(
            "closures of `{}` (>= {})",
            c.enclosing, c.min_closures
        ));
    }
    if x.main_from_entry {
        v.push("main from the ELF entry stub".into());
    }
    if x.is_thread_entry {
        v.push("is a pthread_create start routine".into());
    }
    if let Some(t) = &x.creates_thread_running {
        v.push(format!("creates the thread running `{t}`"));
    }
    v
}

fn line(report: &SymbolReport, id: rustone_evidence::EvidenceId) -> Option<EvidenceLine> {
    let e = report.evidence.get(id)?;
    let mut fams: Vec<String> = report
        .evidence
        .roots(id)
        .into_iter()
        .filter_map(|r| report.evidence.get(r))
        .filter(|r| r.kind.identifies())
        .map(|r| format!("{:?}", r.kind.family()).to_lowercase())
        .collect();
    fams.sort();
    fams.dedup();
    Some(EvidenceLine {
        id: id.0,
        kind: format!("{:?}", e.kind),
        families: fams,
        origin: e.origin.clone(),
        validation: format!("{:?}", e.validation).to_lowercase(),
        supports: e.supports(),
        roots: report.evidence.roots(id).into_iter().map(|r| r.0).collect(),
        description: e.description.clone(),
        reasons: e.reasons.clone(),
    })
}

fn audit_one(report: &SymbolReport, r: &SymbolResult, d: Option<&SymbolDef>) -> SymbolAudit {
    let (req_n, req_f) = d.map_or((2, 2), |d| {
        (
            d.validation.min_independent_evidence,
            d.validation.min_evidence_families,
        )
    });
    let ev: Vec<EvidenceLine> = r.evidence.iter().filter_map(|&i| line(report, i)).collect();
    let all_cand: Vec<EvidenceLine> = r
        .candidates
        .iter()
        .flat_map(|c| c.evidence.iter())
        .filter_map(|&i| line(report, i))
        .collect();
    let contradicting: Vec<EvidenceLine> = all_cand.into_iter().filter(|l| !l.supports && !matches!(l.kind.as_str(), "FunctionBoundary" | "InstructionProperty" if l.validation == "accepted")).collect();
    let succeeded: Vec<String> = r
        .mechanisms
        .iter()
        .filter(|m| m.failure.is_none())
        .map(|m| format!("{}: {} candidate(s)", m.label, m.candidates))
        .collect();
    let mut failed: Vec<String> = r
        .mechanisms
        .iter()
        .filter_map(|m| m.failure.as_ref().map(|f| format!("{}: {f}", m.label)))
        .collect();
    if r.mechanisms.is_empty() && d.is_some_and(|d| d.pending) {
        failed.push("no discovery rule is known for this target".into());
    }
    let independent = report.evidence.independent_support(&r.evidence);
    let families = report.evidence.independent_families(&r.evidence);
    let mut checks = Vec::new();
    checks.push((
        "never runtime verified".to_string(),
        r.status != SymbolStatus::RuntimeVerified,
        "this version cannot observe a running server".to_string(),
    ));
    let has_addr = r.status.has_address();
    checks.push((
        "address presence matches status".into(),
        has_addr == r.address.is_some(),
        format!("status {} / address {:?}", r.status.name(), r.address),
    ));
    if r.status == SymbolStatus::StaticVerified {
        checks.push((
            "independent evidence meets the rule".into(),
            independent >= req_n,
            format!("{independent} recomputed from the evidence graph, {req_n} required"),
        ));
        checks.push((
            "evidence spans enough kinds of observation".into(),
            families >= req_f,
            format!("{families} recomputed, {req_f} required"),
        ));
        checks.push((
            "exactly one candidate".into(),
            r.candidates.len() == 1,
            format!("{} candidate(s)", r.candidates.len()),
        ));
        checks.push((
            "no rejected evidence".into(),
            !ev.iter().any(|l| l.validation == "rejected"),
            "the chosen candidate carries no rejected evidence".into(),
        ));
        let supports_only_checks = r
            .evidence
            .iter()
            .filter_map(|&i| report.evidence.get(i))
            .filter(|e| e.supports())
            .all(|e| {
                e.kind != EvidenceKind::FunctionBoundary
                    && e.kind != EvidenceKind::InstructionProperty
            });
        checks.push((
            "validation evidence is not counted as identification".into(),
            supports_only_checks,
            "function-boundary and instruction-property evidence never support".into(),
        ));
    }
    if r.status == SymbolStatus::Candidate {
        checks.push((
            "candidate is below the verification rule".into(),
            independent < req_n || families < req_f,
            format!(
                "{independent} independent / {families} kinds recomputed; rule {req_n} / {req_f}"
            ),
        ));
    }
    if matches!(r.status, SymbolStatus::Ambiguous) {
        checks.push((
            "ambiguity records no address".into(),
            r.address.is_none(),
            "no candidate was silently chosen".into(),
        ));
    }
    let justification = r
        .reasons
        .iter()
        .rev()
        .find(|x| {
            x.starts_with("unique candidate")
                || x.contains("candidates remain")
                || x.contains("no discovery rule")
                || x.contains("contradicts")
                || x.contains("every candidate")
                || x.contains("found nothing")
        })
        .cloned()
        .unwrap_or_else(|| r.reasons.last().cloned().unwrap_or_default());
    SymbolAudit {
        id: r.id.clone(),
        name: r.name.clone(),
        status: r.status,
        rva: r.rva,
        candidates: r.candidates.len(),
        declared: d.map(declared).unwrap_or_default(),
        succeeded,
        failed,
        contradicting,
        evidence: ev,
        independent,
        families,
        required_independent: req_n,
        required_families: req_f,
        justification,
        checks,
    }
}

/// Audit every result of `report` against the definitions that produced it.
pub fn audit(report: &SymbolReport, defs: &[SymbolDef]) -> Vec<SymbolAudit> {
    report
        .results
        .iter()
        .map(|r| audit_one(report, r, defs.iter().find(|d| d.id == r.id)))
        .collect()
}
