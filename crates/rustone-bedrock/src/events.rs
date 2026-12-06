use std::collections::BTreeMap;
use std::path::Path;

use rustone_core::{Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schema::validate_event;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    ReleaseDiscovered,
    PreviewDiscovered,
    BuildDiscovered,
    BuildRepublished,
    ArchiveChanged,
    AvailabilityChanged,
    AnalysisRequired,
    CompatibilityChanged,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AnalysisRequirement {
    NotRequired,
    MetadataReview,
    SymbolRevalidation,
    StructuralReanalysis,
    FullReanalysis,
    ManualReview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildRef {
    pub version: String,
    pub channel: String,
    pub platform: String,
    pub architecture: String,
    pub executable_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Analysis {
    pub requirement: AnalysisRequirement,
    pub reasons: Vec<String>,
    pub rule: String,
    pub engine_version: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub schema_version: u32,
    pub id: String,
    pub event: EventKind,
    pub observed_at: String,
    pub build: BuildRef,
    pub previous_build: Option<BuildRef>,
    pub changes: Vec<String>,
    pub analysis: Option<Analysis>,
}

impl EventKind {
    /// The contract's spelling, which is also the sort key of `events export`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReleaseDiscovered => "release_discovered",
            Self::PreviewDiscovered => "preview_discovered",
            Self::BuildDiscovered => "build_discovered",
            Self::BuildRepublished => "build_republished",
            Self::ArchiveChanged => "archive_changed",
            Self::AvailabilityChanged => "availability_changed",
            Self::AnalysisRequired => "analysis_required",
            Self::CompatibilityChanged => "compatibility_changed",
        }
    }
}

impl Event {
    pub fn requirement(&self) -> Option<AnalysisRequirement> {
        self.analysis.as_ref().map(|a| a.requirement)
    }
    fn from_value(v: Value) -> Result<Event> {
        // Reject unknown versions first so the error says so instead of quoting a schema failure.
        match v.get("schema_version").and_then(Value::as_u64) {
            Some(1) => {}
            other => {
                return Err(Error::Unsupported(format!(
                    "event schema_version {other:?} is not supported (this version reads 1)"
                )));
            }
        }
        validate_event(&v)?;
        serde_json::from_value(v).map_err(|e| Error::Invalid(format!("event: {e}")))
    }
}

/// What Rustone would run for a recommendation, for the **new** build only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Identify,
    Functions,
    Xrefs,
    /// Needed only when the knowledge in use has RTTI rules; always run for structural/full.
    RttiIfNeeded,
    Rtti,
    Symbols,
    FullReport,
    ManualReview,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AnalysisPlan {
    pub requirement: AnalysisRequirement,
    pub stages: Vec<Stage>,
    /// Always `false`: facts about one executable are never reused for another.
    pub reuses_previous_build_data: bool,
    pub note: &'static str,
}

impl AnalysisRequirement {
    pub fn plan(self) -> AnalysisPlan {
        use Stage::*;
        let (stages, note): (Vec<Stage>, &'static str) = match self {
            Self::NotRequired => (
                vec![],
                "Bedrock Data reports no change that needs analysis.",
            ),
            Self::MetadataReview => (
                vec![],
                "Only metadata changed; review the manifest, no executable analysis is implied.",
            ),
            Self::SymbolRevalidation => (
                vec![Identify, Functions, Xrefs, RttiIfNeeded, Symbols],
                "Code changed in ways that can move symbols: re-resolve them on the new executable.",
            ),
            Self::StructuralReanalysis => (
                vec![Identify, Functions, Xrefs, Rtti, Symbols],
                "Structure (layout, relocations or vtables) may have changed: rebuild functions, xrefs and RTTI, then re-resolve symbols.",
            ),
            Self::FullReanalysis => (
                vec![Identify, Functions, Xrefs, Rtti, Symbols, FullReport],
                "Broad change: run the whole pipeline and produce the full report.",
            ),
            Self::ManualReview => (
                vec![ManualReview],
                "Bedrock Data asks for a person to look first; nothing is run automatically.",
            ),
        };
        AnalysisPlan {
            requirement: self,
            stages,
            reuses_previous_build_data: false,
            note,
        }
    }
}

/// Every JSON value in `text`: JSON lines, pretty-printed objects one after another (what
/// `bedrock-data` writes to `events/`), a JSON array, or any mix. Arrays are flattened.
fn json_values(text: &str, origin: &str) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for item in serde_json::Deserializer::from_str(text).into_iter::<Value>() {
        match item.map_err(|e| Error::Invalid(format!("{origin}line {}: {e}", e.line())))? {
            Value::Array(a) => out.extend(a),
            v => out.push(v),
        }
    }
    Ok(out)
}

/// Parse events from text (see [`json_values`] for the accepted shapes). Each is validated against
/// the vendored schema. Duplicate ids are accepted only when the documents are identical
/// (re-exporting is idempotent); the same id with different content is an error.
pub fn parse_events(text: &str) -> Result<Vec<Event>> {
    events_from_values(json_values(text, "")?)
}

fn events_from_values(values: Vec<Value>) -> Result<Vec<Event>> {
    let mut by_id: BTreeMap<String, (Value, Event)> = BTreeMap::new();
    for v in values {
        let ev = Event::from_value(v.clone())?;
        if let Some((old, _)) = by_id.get(&ev.id) {
            if *old != v {
                return Err(Error::Invalid(format!(
                    "event {} appears twice with different content",
                    ev.id
                )));
            }
            continue;
        }
        by_id.insert(ev.id.clone(), (v, ev));
    }
    let mut out: Vec<Event> = by_id.into_values().map(|(_, e)| e).collect();
    // The order of `bedrock-data events export`: (observed_at, kind as text, id).
    out.sort_by(|a, b| {
        (&a.observed_at, a.event.as_str(), &a.id).cmp(&(&b.observed_at, b.event.as_str(), &b.id))
    });
    Ok(out)
}

/// Read events from a file (`.json`/`.jsonl`) or every such file in a directory.
pub fn read_events(path: &Path) -> Result<Vec<Event>> {
    let mut values = Vec::new();
    if path.is_dir() {
        let mut files: Vec<_> = std::fs::read_dir(path)
            .map_err(|e| Error::io(path, e))?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x == "json" || x == "jsonl"))
            .collect();
        files.sort();
        for f in files {
            let text = std::fs::read_to_string(&f).map_err(|e| Error::io(&f, e))?;
            values.extend(json_values(&text, &format!("{}: ", f.display()))?);
        }
    } else {
        let text = std::fs::read_to_string(path).map_err(|e| Error::io(path, e))?;
        values.extend(json_values(&text, "")?);
    }
    events_from_values(values)
}
