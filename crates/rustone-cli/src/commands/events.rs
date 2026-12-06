use std::collections::BTreeMap;

use rustone_bedrock::{Registry, read_events};
use rustone_core::Result;
use serde_json::json;

use super::Ctx;
use crate::cli::EventsCmd;
use crate::render::{Out, limit_slice, table, truncated};

pub fn run(ctx: &Ctx, c: &EventsCmd) -> Result<Out> {
    let EventsCmd::Consume { path, registry } = c;
    let events = read_events(path)?;
    let reg = registry.as_ref().map(Registry::open).transpose()?;
    let mut by_req: BTreeMap<String, usize> = BTreeMap::new();
    let mut rows = Vec::new();
    let mut js = Vec::new();
    for e in &events {
        let req = e.requirement();
        let plan = req.map(|r| r.plan());
        if let Some(r) = req {
            *by_req.entry(format!("{r:?}")).or_default() += 1;
        }
        let known = match (&reg, e.build.executable_sha256.as_deref()) {
            (Some(r), Some(sha)) => Some(r.build(sha)?.is_some()),
            _ => None,
        };
        rows.push(vec![
            e.id[..12].to_string(),
            e.event.as_str().into(),
            format!(
                "{} {} {}",
                e.build.version, e.build.channel, e.build.platform
            ),
            req.map_or("-".into(), |r| format!("{r:?}")),
            plan.as_ref().map_or("-".into(), |p| {
                p.stages
                    .iter()
                    .map(|s| format!("{s:?}"))
                    .collect::<Vec<_>>()
                    .join(">")
            }),
            known.map_or("-".into(), |k| {
                if k { "in registry" } else { "NOT in registry" }.into()
            }),
        ]);
        js.push(json!({ "id": e.id, "event": e.event, "build": e.build, "previous_build": e.previous_build, "requirement": req, "plan": plan, "build_recorded": known }));
    }
    let shown = limit_slice(&rows, ctx.limit);
    let summary = by_req
        .iter()
        .map(|(k, v)| format!("{v} {k}"))
        .collect::<Vec<_>>()
        .join(", ");
    let text = format!(
        "{}{}\n{} valid event(s){}\nno analysis data is carried over from a previous build: each plan applies to the new executable only",
        table(
            &[
                "event id",
                "kind",
                "build",
                "requirement",
                "plan",
                "registry"
            ],
            shown
        ),
        truncated(shown.len(), rows.len()),
        events.len(),
        if summary.is_empty() {
            String::new()
        } else {
            format!(" — {summary}")
        }
    );
    Ok(Out::new(
        text,
        json!({ "events": limit_slice(&js, ctx.limit), "total": events.len(), "by_requirement": by_req }),
    ))
}
