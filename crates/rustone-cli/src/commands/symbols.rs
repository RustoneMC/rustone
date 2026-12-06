use rustone_core::{Error, Result};
use rustone_symbols::{SymbolReport, SymbolStatus, explain, reference};
use serde_json::json;

use super::{Ctx, SHIPPED_REFERENCE, load_knowledge};
use crate::cli::{KnowledgeArgs, SymbolsCmd};
use crate::pipeline::Session;
use crate::render::{Out, hex, table};

pub fn run(ctx: &Ctx, c: &SymbolsCmd) -> Result<Out> {
    match c {
        SymbolsCmd::Scan { bin, k } => {
            let (mut s, defs) = open(ctx, &bin.binary, k)?;
            let r = s.symbols(&defs, false)?;
            Ok(summary(&s, &r, "scan"))
        }
        SymbolsCmd::List { bin, k, status } => {
            let (mut s, defs) = open(ctx, &bin.binary, k)?;
            let r = s.symbols(&defs, true)?;
            let mut out = summary(&s, &r, "list");
            if let Some(st) = status {
                let rows: Vec<Vec<String>> = r
                    .results
                    .iter()
                    .filter(|x| x.status.name() == st)
                    .map(|x| vec![x.id.clone(), x.name.clone(), x.rva.map_or("-".into(), hex)])
                    .collect();
                out.text = table(&["id", "name", "rva"], &rows);
            }
            Ok(out)
        }
        SymbolsCmd::Explain { bin, k, symbol } => {
            let (mut s, defs) = open(ctx, &bin.binary, k)?;
            let r = s.symbols(&defs, true)?;
            let lines = explain(&r, symbol).ok_or_else(|| {
                Error::NotFound(format!(
                    "no symbol with id {symbol:?} (see `rustone symbols list`)"
                ))
            })?;
            let res = r.get(symbol).map(|x| json!({ "result": x, "evidence": x.candidates.iter().flat_map(|c| &c.evidence).filter_map(|i| r.evidence.get(*i)).collect::<Vec<_>>() }));
            Ok(Out::new(lines.join("\n"), res.unwrap_or_default()))
        }
        SymbolsCmd::Audit { bin, k } => {
            let (mut s, defs) = open(ctx, &bin.binary, k)?;
            let r = s.symbols(&defs, true)?;
            let a = rustone_symbols::audit(&r, &defs);
            let failed: usize = a
                .iter()
                .map(|x| x.checks.iter().filter(|c| !c.1).count())
                .sum();
            let mut text = String::new();
            for x in &a {
                text.push_str(&format!(
                    "{} — {}
  status        {}{}
  candidates    {}
  declared      {}
",
                    x.id,
                    x.name,
                    x.status.name(),
                    x.rva.map_or(String::new(), |v| format!("  RVA {}", hex(v))),
                    x.candidates,
                    if x.declared.is_empty() {
                        "(pending: no rule)".into()
                    } else {
                        x.declared.join("; ")
                    }
                ));
                for l in &x.succeeded {
                    text.push_str(&format!(
                        "  ran           {l}
"
                    ));
                }
                for l in &x.failed {
                    text.push_str(&format!(
                        "  FAILED        {l}
"
                    ));
                }
                for e in &x.evidence {
                    text.push_str(&format!(
                        "  evidence #{:<3} {:<16} {:<12} {} [{}]
",
                        e.id,
                        e.kind,
                        e.validation,
                        e.description,
                        e.families.join("+")
                    ));
                }
                for e in &x.contradicting {
                    text.push_str(&format!(
                        "  NOT COUNTED   #{} {} {}: {}
",
                        e.id,
                        e.kind,
                        e.validation,
                        e.reasons.join("; ")
                    ));
                }
                text.push_str(&format!(
                    "  independent   {} (needs {}) across {} kind(s) (needs {})
  because       {}
",
                    x.independent,
                    x.required_independent,
                    x.families,
                    x.required_families,
                    x.justification
                ));
                for c in x.checks.iter().filter(|c| !c.1) {
                    text.push_str(&format!(
                        "  CHECK FAILED  {}: {}
",
                        c.0, c.2
                    ));
                }
                text.push('\n');
            }
            text.push_str(&format!(
                "{} symbol(s) audited, {failed} check(s) failed",
                a.len()
            ));
            Ok(
                Out::new(text, json!({ "audit": a, "failed_checks": failed }))
                    .with_status(if failed == 0 { 0 } else { 2 }),
            )
        }
        SymbolsCmd::Verify {
            bin,
            k,
            reference: refpath,
        } => verify(ctx, &bin.binary, k, refpath.as_deref()),
    }
}

fn open(
    ctx: &Ctx,
    path: &std::path::Path,
    k: &KnowledgeArgs,
) -> Result<(Session, Vec<rustone_symbols::SymbolDef>)> {
    let defs = load_knowledge(k)?;
    Ok((ctx.session(path)?, defs))
}

pub fn summary(s: &Session, r: &SymbolReport, what: &str) -> Out {
    let rows: Vec<Vec<String>> = r
        .results
        .iter()
        .map(|x| {
            vec![
                x.id.clone(),
                x.status.name().into(),
                x.rva.map_or("-".into(), hex),
                x.candidates.len().to_string(),
                x.name.clone(),
            ]
        })
        .collect();
    let counts: Vec<String> = [
        SymbolStatus::StaticVerified,
        SymbolStatus::Candidate,
        SymbolStatus::Ambiguous,
        SymbolStatus::Rejected,
        SymbolStatus::Unresolved,
    ]
    .iter()
    .map(|st| format!("{} {}", r.count(*st), st.name()))
    .collect();
    let text = format!(
        "{}\n{} symbols for executable {} — {}\n(static identification only; none is runtime verified, and ABIs are unverified)",
        table(&["id", "status", "address", "cand.", "name"], &rows),
        r.results.len(),
        r.executable.short(),
        counts.join(", ")
    );
    let _ = (s, what);
    Out::new(text, json!(r))
}

fn verify(
    ctx: &Ctx,
    path: &std::path::Path,
    k: &KnowledgeArgs,
    refpath: Option<&std::path::Path>,
) -> Result<Out> {
    let (mut s, defs) = open(ctx, path, k)?;
    let cached = s.symbols(&defs, true)?;
    // a fresh run, bypassing the database: results must be reproducible
    let fresh = s.symbols(&defs, false)?;
    let mut checks: Vec<(String, bool, String)> = Vec::new();
    checks.push((
        "reproducible".into(),
        cached == fresh,
        "a fresh resolution equals the stored/first one".into(),
    ));
    checks.push((
        "tied to this executable".into(),
        fresh.executable == s.bin.id.sha256
            && fresh
                .evidence
                .all()
                .iter()
                .all(|e| e.executable == s.bin.id.sha256),
        "report and every piece of evidence carry this SHA-256".into(),
    ));
    checks.push((
        "never runtime verified".into(),
        fresh.count(SymbolStatus::RuntimeVerified) == 0,
        "this version cannot observe a running server".into(),
    ));
    s.ensure_core()?;
    let core = s.core_data()?;
    for r in fresh.results.iter().filter(|r| r.status.has_address()) {
        let a = r.address.unwrap_or(0);
        let in_exec = s.bin.is_executable(a);
        let at_start = core.functions.get(a).is_some();
        checks.push((
            format!("{}: address valid", r.id),
            in_exec && at_start,
            format!(
                "{} executable: {in_exec}, function start: {at_start}",
                hex(a)
            ),
        ));
        let own = r
            .evidence
            .iter()
            .filter_map(|i| fresh.evidence.get(*i))
            .filter(|e| e.supports())
            .count();
        checks.push((
            format!("{}: has supporting evidence", r.id),
            own > 0,
            format!("{own} supporting item(s)"),
        ));
    }
    let mut cmp = None;
    let ref_text = match refpath {
        Some(p) => Some(std::fs::read_to_string(p).map_err(|e| Error::io(p, e))?),
        None => Some(SHIPPED_REFERENCE.to_string()),
    };
    if let Some(t) = ref_text {
        let rf = reference::load_reference(&t)?;
        if rf.build.sha256 == fresh.executable.as_str() {
            cmp = Some(reference::compare(&fresh, &rf)?);
        } else if refpath.is_some() {
            return Err(Error::Invalid(format!(
                "the reference file is for executable {}, not {}",
                &rf.build.sha256[..12],
                fresh.executable.short()
            )));
        }
    }
    let failed = checks.iter().filter(|c| !c.1).count();
    let mut text = table(
        &["check", "result", "detail"],
        &checks
            .iter()
            .map(|c| {
                vec![
                    c.0.clone(),
                    if c.1 { "pass" } else { "FAIL" }.into(),
                    c.2.clone(),
                ]
            })
            .collect::<Vec<_>>(),
    );
    if let Some(c) = &cmp {
        let rows: Vec<Vec<String>> = c
            .iter()
            .map(|x| {
                vec![
                    x.symbol.clone(),
                    format!("{:?}", x.outcome),
                    x.resolved_rva.map_or("-".into(), hex),
                    hex(x.reference_rva),
                ]
            })
            .collect();
        text.push_str(&format!("\n\ncomparison with manual reference data (an analyst's reading, not ground truth):\n{}", table(&["symbol", "outcome", "resolved", "reference"], &rows)));
    } else {
        text.push_str("\n\n(no reference data for this executable)");
    }
    text.push_str(&format!("\n\n{} check(s), {failed} failed", checks.len()));
    Ok(Out::new(text, json!({ "checks": checks.iter().map(|c| json!({"name": c.0, "pass": c.1, "detail": c.2})).collect::<Vec<_>>(), "comparison": cmp })).with_status(if failed == 0 { 0 } else { 2 }))
}
