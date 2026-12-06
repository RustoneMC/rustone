use std::collections::{BTreeMap, BTreeSet};

use rustone_scanner::Pattern;
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum KnowledgeError {
    #[error("{file}: {message}")]
    Invalid { file: String, message: String },
    #[error("{file}: {source}")]
    Parse {
        file: String,
        source: toml::de::Error,
    },
}

fn invalid(file: &str, message: impl Into<String>) -> KnowledgeError {
    KnowledgeError::Invalid {
        file: file.to_string(),
        message: message.into(),
    }
}

/// ABI as *declared* by the knowledge author. Never verified statically.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AbiDecl {
    pub calling_convention: Option<String>,
    pub return_type: Option<String>,
    #[serde(default)]
    pub parameters: Vec<String>,
    /// `unverified` (default) or `declared`. Anything claiming verification is refused on load.
    #[serde(default = "unverified")]
    pub status: String,
}

impl Default for AbiDecl {
    fn default() -> Self {
        AbiDecl {
            calling_convention: None,
            return_type: None,
            parameters: vec![],
            status: unverified(),
        }
    }
}

fn unverified() -> String {
    "unverified".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureDef {
    pub pattern: String,
    /// Resolution steps: `rel32:<disp>:<end>`, `add:<n>`.
    #[serde(default)]
    pub resolve: Vec<String>,
    /// Restrict to these sections (default: all executable sections).
    #[serde(default)]
    pub sections: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    /// Exact strings the function references.
    #[serde(default)]
    pub strings: Vec<String>,
    /// `all` (default): the function references every string. `any`: at least one.
    #[serde(default = "all")]
    pub strings_mode: String,
    /// The function is directly called by the function resolved for each of these symbols.
    #[serde(default)]
    pub callers: Vec<String>,
    /// The function directly calls the function resolved for each of these symbols.
    #[serde(default)]
    pub callees: Vec<String>,
    /// Demangled RTTI type name; with `vtable_slot`, the function in that slot of its primary vtable.
    pub rtti: Option<String>,
    pub vtable_slot: Option<u32>,
    #[serde(default)]
    pub signature: Vec<SignatureDef>,
    /// The function that creates closures (lambdas) whose RTTI names it; see [`ClosureRule`].
    pub closures: Option<ClosureRule>,
    /// The function is the start routine given to some `pthread_create` call.
    #[serde(default)]
    pub is_thread_entry: bool,
    /// Mechanisms (named after their fields: `strings`, `callers`, `closures`, …) that corroborate
    /// rather than define: they narrow and support the result when they agree, and when they find
    /// nothing or something else they are reported as failed without vetoing. At least one
    /// mechanism must stay required.
    #[serde(default)]
    pub optional: Vec<String>,
    /// `main`, as the ELF entry stub hands it to `__libc_start_main` (see `startup::find_main`).
    #[serde(default)]
    pub main_from_entry: bool,
    /// The function that passes the address of the function resolved for this symbol to
    /// `pthread_create` as its start routine (see `startup::thread_creations`).
    pub creates_thread_running: Option<String>,
}

/// Lambda closures carry the mangled name of their enclosing function in their type name
/// (`ZN15CommandRegistryC1E24CommandRegistryArgumentsE3$_0` is the first lambda of that
/// constructor). The `std::function` wrappers built from those lambdas get vtables, and the code
/// that installs those vtables is the enclosing function (or, for each wrapper, a few helpers).
/// A function installing the vtables of at least `min_closures` different wrappers is a candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosureRule {
    /// Mangled local-name prefix, exactly as it appears in the typeinfo name strings.
    pub enclosing: String,
    #[serde(default = "three")]
    pub min_closures: u32,
}

fn three() -> u32 {
    3
}

fn mechanism_declared(d: &Discovery, kind: &str) -> bool {
    match kind {
        "strings" => !d.strings.is_empty(),
        "signature" => !d.signature.is_empty(),
        "callers" => !d.callers.is_empty(),
        "callees" => !d.callees.is_empty(),
        "rtti" => d.rtti.is_some(),
        "closures" => d.closures.is_some(),
        "main_from_entry" => d.main_from_entry,
        "is_thread_entry" => d.is_thread_entry,
        "creates_thread_running" => d.creates_thread_running.is_some(),
        _ => false,
    }
}

impl Discovery {
    /// Whether resolving this definition needs the RTTI table.
    pub fn needs_rtti(&self) -> bool {
        self.rtti.is_some() || self.closures.is_some()
    }

    fn has_new_mechanism(&self) -> bool {
        self.closures.is_some()
            || self.main_from_entry
            || self.is_thread_entry
            || self.creates_thread_running.is_some()
    }
}

impl Default for Discovery {
    fn default() -> Self {
        Discovery {
            strings: vec![],
            strings_mode: all(),
            callers: vec![],
            callees: vec![],
            rtti: None,
            vtable_slot: None,
            signature: vec![],
            closures: None,
            main_from_entry: false,
            is_thread_entry: false,
            creates_thread_running: None,
            optional: vec![],
        }
    }
}

fn all() -> String {
    "all".into()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidationRules {
    #[serde(default = "yes")]
    pub require_executable_region: bool,
    #[serde(default = "yes")]
    pub require_function_boundary: bool,
    #[serde(default = "yes")]
    pub reject_ambiguous: bool,
    /// Independent evidence needed for `static_verified`.
    #[serde(default = "two")]
    pub min_independent_evidence: usize,
    /// Distinct kinds of observation (text, type metadata, loader data, call relations…) those
    /// pieces of evidence must span.
    #[serde(default = "two")]
    pub min_evidence_families: usize,
}

impl Default for ValidationRules {
    fn default() -> Self {
        ValidationRules {
            require_executable_region: true,
            require_function_boundary: true,
            reject_ambiguous: true,
            min_independent_evidence: 2,
            min_evidence_families: 2,
        }
    }
}

fn yes() -> bool {
    true
}
fn two() -> usize {
    2
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymbolDef {
    pub id: String,
    pub name: String,
    pub mangled: Option<String>,
    /// Free text: provenance, hypotheses, caveats. Not interpreted.
    pub notes: Option<String>,
    #[serde(default)]
    pub abi: AbiDecl,
    #[serde(default)]
    pub discovery: Discovery,
    #[serde(default)]
    pub validation: ValidationRules,
    /// Requested target for which no discovery rule is known; always resolves to `unresolved`.
    #[serde(skip)]
    pub pending: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingDef {
    id: String,
    name: String,
    notes: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    schema: Option<u32>,
    #[serde(default)]
    symbols: Vec<SymbolDef>,
    #[serde(default)]
    pending: Vec<PendingDef>,
}

pub fn parse_file(path: &std::path::Path) -> Result<Vec<SymbolDef>, KnowledgeError> {
    let name = path.display().to_string();
    let text = std::fs::read_to_string(path).map_err(|e| invalid(&name, e.to_string()))?;
    load_str(&name, &text)
}

pub fn load_str(file: &str, text: &str) -> Result<Vec<SymbolDef>, KnowledgeError> {
    let f: File = toml::from_str(text).map_err(|source| KnowledgeError::Parse {
        file: file.to_string(),
        source,
    })?;
    if f.schema.is_some_and(|s| s != 1) {
        return Err(invalid(
            file,
            format!("unsupported knowledge schema {}", f.schema.unwrap_or(0)),
        ));
    }
    let mut out = f.symbols;
    for s in &out {
        check(file, s)?;
    }
    for p in f.pending {
        let s = SymbolDef {
            id: p.id,
            name: p.name,
            mangled: None,
            notes: p.notes,
            abi: AbiDecl::default(),
            discovery: Discovery::default(),
            validation: ValidationRules::default(),
            pending: true,
        };
        check(file, &s)?;
        out.push(s);
    }
    Ok(out)
}

fn check(file: &str, s: &SymbolDef) -> Result<(), KnowledgeError> {
    let at = |m: String| invalid(file, format!("symbol `{}`: {m}", s.id));
    if s.id.is_empty()
        || !s
            .id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        || s.id.starts_with(|c: char| c.is_ascii_digit())
    {
        return Err(at(
            "id must be snake_case ([a-z0-9_], not starting with a digit)".into(),
        ));
    }
    if s.name.trim().is_empty() {
        return Err(at("name is empty".into()));
    }
    if !matches!(s.abi.status.as_str(), "unverified" | "declared") {
        return Err(at(format!(
            "abi.status `{}` is not allowed: static knowledge can only be `unverified` or `declared`",
            s.abi.status
        )));
    }
    if let Some(m) = &s.mangled {
        match cpp_demangle::Symbol::new(m.as_bytes()) {
            Err(e) => return Err(at(format!("mangled name does not demangle: {e}"))),
            Ok(d) => {
                let dm = d.to_string();
                if !dm.starts_with(s.name.as_str()) {
                    return Err(at(format!(
                        "mangled name demangles to `{dm}`, which does not start with the declared name `{}`",
                        s.name
                    )));
                }
            }
        }
    }
    let d = &s.discovery;
    if !matches!(d.strings_mode.as_str(), "all" | "any") {
        return Err(at(format!(
            "strings_mode `{}` must be `all` or `any`",
            d.strings_mode
        )));
    }
    if d.strings.iter().any(String::is_empty) {
        return Err(at("empty string in discovery.strings".into()));
    }
    if d.vtable_slot.is_some() && d.rtti.is_none() {
        return Err(at("vtable_slot needs rtti".into()));
    }
    if d.rtti.is_some() && d.vtable_slot.is_none() {
        return Err(at(
            "rtti needs vtable_slot (rtti alone names a type, not a function)".into(),
        ));
    }
    for sig in &d.signature {
        let refs: Vec<&str> = sig.resolve.iter().map(String::as_str).collect();
        Pattern::parse_with(&sig.pattern, &refs)
            .map_err(|e| at(format!("signature `{}`: {e}", sig.pattern)))?;
    }
    const KINDS: [&str; 9] = [
        "strings",
        "signature",
        "callers",
        "callees",
        "rtti",
        "closures",
        "main_from_entry",
        "is_thread_entry",
        "creates_thread_running",
    ];
    for o in &d.optional {
        if !KINDS.contains(&o.as_str()) {
            return Err(at(format!(
                "optional names unknown mechanism `{o}` (known: {})",
                KINDS.join(", ")
            )));
        }
    }
    if !d.optional.is_empty()
        && !s.pending
        && KINDS
            .iter()
            .all(|k| d.optional.iter().any(|o| o == k) || !mechanism_declared(d, k))
    {
        return Err(at(
            "every declared mechanism is optional: one must define the result".into(),
        ));
    }
    if s.pending
        && !(d.strings.is_empty()
            && d.callers.is_empty()
            && d.callees.is_empty()
            && d.rtti.is_none()
            && d.signature.is_empty()
            && !d.has_new_mechanism())
    {
        return Err(at(
            "a pending entry has no discovery rules (that is what pending means)".into(),
        ));
    }
    if !s.pending
        && d.strings.is_empty()
        && d.callers.is_empty()
        && d.callees.is_empty()
        && d.rtti.is_none()
        && d.signature.is_empty()
        && !d.has_new_mechanism()
    {
        return Err(at("no discovery mechanism: a symbol needs strings, callers, callees, rtti, a signature, closures, main_from_entry, is_thread_entry or creates_thread_running".into()));
    }
    if s.validation.min_evidence_families == 0 {
        return Err(at("min_evidence_families must be at least 1".into()));
    }
    if s.validation.min_independent_evidence == 0 {
        return Err(at("min_independent_evidence must be at least 1".into()));
    }
    Ok(())
}

/// Combine files: ids must be unique across all of them, every `callers`/`callees` reference must
/// exist, and the reference graph must be acyclic.
pub fn merge(files: Vec<Vec<SymbolDef>>) -> Result<Vec<SymbolDef>, KnowledgeError> {
    let all: Vec<SymbolDef> = files.into_iter().flatten().collect();
    let mut seen = BTreeSet::new();
    for s in &all {
        if !seen.insert(s.id.as_str()) {
            return Err(invalid(
                "<merged>",
                format!("duplicate symbol id `{}`", s.id),
            ));
        }
    }
    for s in &all {
        for r in s
            .discovery
            .callers
            .iter()
            .chain(&s.discovery.callees)
            .chain(s.discovery.creates_thread_running.as_ref())
        {
            if !seen.contains(r.as_str()) {
                return Err(invalid(
                    "<merged>",
                    format!("symbol `{}` refers to unknown symbol `{r}`", s.id),
                ));
            }
            if *r == s.id {
                return Err(invalid(
                    "<merged>",
                    format!("symbol `{}` refers to itself", s.id),
                ));
            }
        }
    }
    order(&all)?;
    Ok(all)
}

/// Dependency order (dependencies first); an error names a cycle.
pub fn order(defs: &[SymbolDef]) -> Result<Vec<usize>, KnowledgeError> {
    let idx: BTreeMap<&str, usize> = defs
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id.as_str(), i))
        .collect();
    let mut state = vec![0u8; defs.len()];
    let mut out = Vec::with_capacity(defs.len());
    fn visit(
        i: usize,
        defs: &[SymbolDef],
        idx: &BTreeMap<&str, usize>,
        state: &mut [u8],
        out: &mut Vec<usize>,
    ) -> Result<(), KnowledgeError> {
        match state[i] {
            2 => return Ok(()),
            1 => {
                return Err(invalid(
                    "<merged>",
                    format!("circular dependency through symbol `{}`", defs[i].id),
                ));
            }
            _ => {}
        }
        state[i] = 1;
        for r in defs[i]
            .discovery
            .callers
            .iter()
            .chain(&defs[i].discovery.callees)
            .chain(defs[i].discovery.creates_thread_running.as_ref())
        {
            if let Some(&j) = idx.get(r.as_str()) {
                visit(j, defs, idx, state, out)?;
            }
        }
        state[i] = 2;
        out.push(i);
        Ok(())
    }
    for i in 0..defs.len() {
        visit(i, defs, &idx, &mut state, &mut out)?;
    }
    Ok(out)
}
