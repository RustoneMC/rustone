use rustone_bedrock::{AnalysisRequirement, Registry, Stage, verify_executable};
use rustone_core::{Error, Result};
use rustone_symbols::{SymbolStatus, reference};
use serde_json::{Value, json};

use super::{Ctx, SHIPPED_REFERENCE, load_knowledge};
use crate::cli::AnalyzeArgs;
use crate::pipeline::peak_rss_bytes;
use crate::render::{Out, hex, human_bytes, table};
use crate::{ENGINE_VERSION, commands::symbols::summary};

pub fn run(ctx: &Ctx, a: &AnalyzeArgs) -> Result<Out> {
    let defs = load_knowledge(&a.k)?;
    let mut s = ctx.session(&a.bin.binary)?;
    let sha = s.bin.id.sha256.as_str().to_string();
    let mut notes: Vec<String> = Vec::new();

    // ---- Bedrock Data: manifest, verification, events
    let mut bedrock = Value::Null;
    let mut plan_stages: Option<Vec<Stage>> = None;
    let mut exit = 0u8;
    if let Some(rp) = &a.registry {
        let reg = Registry::open(rp)?;
        let manifest = reg.build(&sha)?;
        let events: Vec<_> = reg
            .events()?
            .into_iter()
            .filter(|e| e.build.executable_sha256.as_deref() == Some(sha.as_str()))
            .collect();
        let (verification, version) = match &manifest {
            Some(m) => {
                let v = verify_executable(m, &s.bin);
                if !v.ok() {
                    exit = 2;
                    notes.push(format!(
                        "the executable does NOT match its registry manifest: {}",
                        v.failures()
                            .iter()
                            .map(|c| c.name.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                }
                (Some(v), Some(m.identity.version.clone()))
            }
            None => {
                notes.push(format!(
                    "registry layout {} has no record of executable {}",
                    reg.layout(),
                    &sha[..12]
                ));
                (None, None)
            }
        };
        let req = events
            .iter()
            .filter_map(|e| e.requirement().map(|r| (e, r)))
            .max_by_key(|(_, r)| *r);
        if let Some((e, r)) = &req {
            let plan = r.plan();
            notes.push(format!(
                "registry event {} recommends {:?}: {}",
                e.id, r, plan.note
            ));
            plan_stages = Some(plan.stages.clone());
        }
        bedrock = json!({
            "registry_layout": reg.layout(),
            "recorded": manifest.is_some(),
            "version": version,
            "verification": verification,
            "events": events.iter().map(|e| json!({"id": e.id, "event": e.event, "requirement": e.requirement()})).collect::<Vec<_>>(),
            "plan": req.map(|(_, r)| r.plan()),
        });
    }

    // ---- pipeline, shaped by the plan when there is one
    let stages = plan_stages.unwrap_or_else(|| AnalysisRequirement::FullReanalysis.plan().stages);
    if stages == [Stage::ManualReview] {
        notes.push("manual review requested by Bedrock Data: no automatic analysis was run".into());
        let text = format!("executable {}\n{}", sha, notes.join("\n"));
        return Ok(Out::new(
            text,
            json!({ "executable": sha, "bedrock": bedrock, "notes": notes, "stages": [] }),
        )
        .with_status(exit));
    }
    if stages.is_empty() {
        notes.push("the registry says no executable analysis is needed for this build; nothing was run (use `rustone binary …` or `symbols …` to analyse anyway)".into());
        let text = format!("executable {}\n{}", sha, notes.join("\n"));
        return Ok(Out::new(
            text,
            json!({ "executable": sha, "bedrock": bedrock, "notes": notes, "stages": [] }),
        )
        .with_status(exit));
    }
    s.ensure_core()?;
    let need_rtti = stages.contains(&Stage::Rtti)
        || (stages.contains(&Stage::RttiIfNeeded) && defs.iter().any(|d| d.discovery.needs_rtti()));
    if need_rtti {
        s.ensure_rtti()?;
    }
    let report = if stages.contains(&Stage::Symbols) {
        Some(s.symbols(&defs, true)?)
    } else {
        None
    };

    // ---- reference comparison (only when the data is for this exact executable)
    let ref_text = match &a.reference {
        Some(p) => std::fs::read_to_string(p).map_err(|e| Error::io(p, e))?,
        None => SHIPPED_REFERENCE.to_string(),
    };
    let rf = reference::load_reference(&ref_text)?;
    let comparison = match &report {
        Some(r) if rf.build.sha256 == sha => Some(reference::compare(r, &rf)?),
        _ if a.reference.is_some() => {
            return Err(Error::Invalid(
                "the reference file is for a different executable".into(),
            ));
        }
        _ => None,
    };

    // ---- assemble
    let core = s.core_data()?;
    let (fs, xs) = (&core.functions.stats, &core.build_stats);
    let rt = if need_rtti {
        Some(s.rtti_data()?.stats.clone())
    } else {
        None
    };
    let peak = peak_rss_bytes();
    let json = json!({
        "tool": { "name": "rustone", "version": ENGINE_VERSION, "cache_schema": crate::CACHE_SCHEMA },
        "executable": { "sha256": sha, "build_id": s.bin.id.build_id, "size": s.bin.id.size },
        "bedrock": bedrock,
        "stages": s.timings,
        "functions": fs, "xrefs": { "total": core.xrefs.len(), "build": xs },
        "rtti": rt,
        "symbols": report,
        "comparison": comparison,
        "peak_rss_bytes": peak,
        "cache_problems": s.cache_problems,
        "notes": notes,
    });
    if let Some(p) = &a.out {
        std::fs::write(
            p,
            serde_json::to_vec_pretty(&json).map_err(|e| Error::Other(e.to_string()))?,
        )
        .map_err(|e| Error::io(p, e))?;
    }

    let mut text = format!(
        "executable   {}\nbuild id     {}\nsize         {}\n",
        sha,
        s.bin.id.build_id.as_deref().unwrap_or("(none)"),
        human_bytes(s.bin.id.size)
    );
    if !bedrock.is_null() {
        let checks = bedrock["verification"]["checks"]
            .as_array()
            .map(|c| {
                c.iter()
                    .map(|k| {
                        format!(
                            "{} {}",
                            k["name"].as_str().unwrap_or("?"),
                            k["outcome"].as_str().unwrap_or("?")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .unwrap_or_default();
        text.push_str(&format!(
            "registry     layout {}, {}{}\n",
            bedrock["registry_layout"],
            if bedrock["recorded"] == true {
                format!(
                    "recorded as version {}",
                    bedrock["version"].as_str().unwrap_or("?")
                )
            } else {
                "this build is NOT recorded".into()
            },
            if checks.is_empty() {
                String::new()
            } else {
                format!("\n             manifest check: {checks}")
            }
        ));
    }
    text.push_str(&format!("functions    {} confirmed, {} candidates, {} thunks, {} interior targets, {} unknown bytes\n", fs.confirmed, fs.candidates, fs.thunks, fs.interior_targets, fs.unknown_region_bytes));
    text.push_str(&format!(
        "xrefs        {} ({} instructions decoded, {} invalid)\n",
        core.xrefs.len(),
        xs.instructions,
        xs.invalid_instructions
    ));
    if let Some(r) = &rt {
        text.push_str(&format!(
            "rtti         {} types, {} vtables, {} slots\n",
            r.classes + r.single_inheritance + r.multiple_inheritance,
            r.vtables,
            r.vtable_slots
        ));
    }
    let rows: Vec<Vec<String>> = s
        .timings
        .iter()
        .map(|t| {
            vec![
                t.stage.into(),
                format!("{:.1} ms", t.millis),
                if t.from_cache { "database" } else { "computed" }.into(),
                t.cache_bytes.map_or("-".into(), human_bytes),
            ]
        })
        .collect();
    text.push_str(&format!(
        "\n{}\n",
        table(&["stage", "time", "source", "db file"], &rows)
    ));
    if let Some(r) = &report {
        text.push_str(&format!("\n{}\n", summary(&s, r, "analyze").text));
        let _ = SymbolStatus::Candidate;
    }
    if let Some(c) = &comparison {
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
        text.push_str(&format!(
            "\ncomparison with manual reference data (not ground truth):\n{}\n",
            table(&["symbol", "outcome", "resolved", "reference"], &rows)
        ));
    }
    if let Some(p) = peak {
        text.push_str(&format!("\npeak memory  {}\n", human_bytes(p)));
    }
    for n in notes.iter().chain(s.cache_problems.iter()) {
        text.push_str(&format!("note: {n}\n"));
    }
    Ok(Out::new(text.trim_end().to_string(), json).with_status(exit))
}
