use std::collections::{BTreeMap, BTreeSet};

use rustone_binary::{Binary, find_exact_string};
use rustone_core::{Error, Result, Va};
use rustone_evidence::{
    Claim, Criteria, EvidenceId, EvidenceKind, EvidenceSet, NewEvidence, Validation, Verdict,
    decide,
};
use rustone_functions::{FunctionClass, FunctionTable};
use rustone_rtti::{RttiTable, SlotTarget, VtableRole};
use rustone_scanner::{Pattern, ScanCache, Scope};
use rustone_xrefs::{XrefIndex, XrefKind};

use crate::knowledge::{SymbolDef, order};
use crate::model::{CandidateInfo, MechanismOutcome, SymbolReport, SymbolResult, SymbolStatus};
use crate::startup::{Code, find_main, thread_creations};

/// Everything resolution may look at. Deliberately has no field for reference data.
pub struct Facts<'a> {
    pub bin: &'a Binary,
    pub ft: &'a FunctionTable,
    pub xrefs: &'a XrefIndex,
    pub rtti: &'a RttiTable,
}

/// Evidence not yet added to the set: only candidates that survive get theirs recorded.
struct Pending {
    ev: NewEvidence,
    /// Indices of earlier `Pending`s of the same claim that this one is derived from.
    local_deps: Vec<usize>,
}

/// One discovery mechanism's output: candidate address → the evidence it would contribute.
struct Gen {
    label: String,
    claims: BTreeMap<u64, Vec<Pending>>,
    note: Option<String>,
    /// Which `discovery` field produced it (`strings`, `callers`, …); matched against `optional`.
    kind: &'static str,
}

fn pending(
    kind: EvidenceKind,
    origin: &str,
    address: u64,
    method: String,
    description: String,
    deps: &[EvidenceId],
) -> Pending {
    Pending {
        ev: NewEvidence {
            kind,
            origin: origin.into(),
            address,
            method,
            description,
            validation: Validation::Accepted,
            reasons: vec![],
            dependencies: deps.to_vec(),
        },
        local_deps: vec![],
    }
}

/// Resolve every definition against the executable. Pure function of the facts and the knowledge.
pub fn resolve_all(
    f: &Facts<'_>,
    defs: &[SymbolDef],
    cache: &mut ScanCache,
) -> Result<SymbolReport> {
    let order = order(defs).map_err(|e| Error::Invalid(e.to_string()))?;
    let mut set = EvidenceSet::new(f.bin.id.sha256.clone());
    let mut done: BTreeMap<String, SymbolResult> = BTreeMap::new();
    for i in order {
        let r = resolve_one(f, &defs[i], &done, &mut set, cache)?;
        done.insert(defs[i].id.clone(), r);
    }
    let results = defs.iter().filter_map(|d| done.remove(&d.id)).collect();
    Ok(SymbolReport {
        executable: f.bin.id.sha256.clone(),
        build_id: f.bin.id.build_id.clone(),
        image_base: f.bin.header.image_base,
        engine_version: env!("CARGO_PKG_VERSION").to_string(),
        results,
        evidence: set,
    })
}

fn gen_strings(f: &Facts<'_>, d: &SymbolDef) -> Result<Gen> {
    let strs = &d.discovery.strings;
    let any = d.discovery.strings_mode == "any";
    let mut per: Vec<BTreeMap<u64, Pending>> = Vec::new();
    let mut missing = Vec::new();
    for s in strs {
        let mut m: BTreeMap<u64, Pending> = BTreeMap::new();
        for a in find_exact_string(f.bin, s)? {
            for r in f
                .xrefs
                .refs_to(a.0)
                .into_iter()
                .filter(|r| matches!(r.kind, XrefKind::AddressOf | XrefKind::DataAccess))
            {
                let Some(c) = f.ft.containing(r.from) else {
                    continue;
                };
                m.entry(c.function.start).or_insert_with(|| {
                    pending(
                        EvidenceKind::StringReference,
                        "string-xref",
                        c.function.start,
                        "exact NUL-delimited string search + RIP-relative code reference".into(),
                        format!("string {s:?} at {:#x} is referenced by the instruction at {:#x}, inside the function starting at {:#x}", a.0, r.from, c.function.start),
                        &[],
                    )
                });
            }
        }
        if m.is_empty() {
            missing.push(s.clone());
        }
        per.push(m);
    }
    let mut claims: BTreeMap<u64, Vec<Pending>> = BTreeMap::new();
    let mut note = None;
    if any {
        for m in per {
            for (a, p) in m {
                claims.entry(a).or_default().push(p);
            }
        }
    } else if missing.is_empty() {
        let mut keys: Option<BTreeSet<u64>> = None;
        for m in &per {
            let k: BTreeSet<u64> = m.keys().copied().collect();
            keys = Some(keys.map_or(k.clone(), |a| a.intersection(&k).copied().collect()));
        }
        let keys = keys.unwrap_or_default();
        for m in per {
            for (a, p) in m {
                if keys.contains(&a) {
                    claims.entry(a).or_default().push(p);
                }
            }
        }
        if claims.is_empty() {
            note = Some("each string is referenced by some function, but no function references all of them".into());
        }
    }
    if !missing.is_empty() {
        note = Some(format!(
            "no code reference found for string(s) {}",
            missing
                .iter()
                .map(|s| format!("{s:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        ));
        if !any {
            claims.clear();
        }
    }
    Ok(Gen {
        label: format!("strings ({})", if any { "any" } else { "all" }),
        claims,
        note,
        kind: "",
    })
}

fn gen_signature(
    f: &Facts<'_>,
    sig: &crate::knowledge::SignatureDef,
    cache: &mut ScanCache,
) -> Result<Gen> {
    let steps: Vec<&str> = sig.resolve.iter().map(String::as_str).collect();
    let pat = Pattern::parse_with(&sig.pattern, &steps)
        .map_err(|e| Error::Invalid(format!("signature: {e}")))?;
    let scope = Scope {
        sections: sig.sections.clone(),
        ..Scope::default()
    };
    let ms = cache.scan(f.bin, &pat, &scope, Some(f.ft))?;
    let mut claims: BTreeMap<u64, Vec<Pending>> = BTreeMap::new();
    for m in &ms {
        claims.entry(m.resolved).or_default().push(pending(
            EvidenceKind::BytePattern,
            "signature-scanner",
            m.resolved,
            format!("byte pattern `{}`", pat.canonical()),
            format!(
                "pattern matched at {:#x}{}",
                m.address,
                if m.resolved != m.address {
                    format!(", resolved to {:#x}", m.resolved)
                } else {
                    String::new()
                }
            ),
            &[],
        ));
    }
    let note = (ms.len() > 1).then(|| format!("signature matched {} locations", ms.len()));
    Ok(Gen {
        label: format!("signature `{}`", pat.canonical()),
        claims,
        note,
        kind: "",
    })
}

/// Evidence that rests on another symbol is only as good as that symbol: when the anchor is not
/// statically verified the relation is still reported, but it does not count toward verification.
fn anchored(mut p: Pending, anchor: &str, status: SymbolStatus) -> Pending {
    if status != SymbolStatus::StaticVerified {
        p.ev.validation = Validation::Inconclusive;
        p.ev.reasons.push(format!(
            "it rests on `{anchor}`, which is only {}",
            status.name()
        ));
    }
    p
}

fn gen_relation(
    f: &Facts<'_>,
    d: &SymbolDef,
    done: &BTreeMap<String, SymbolResult>,
    callers: bool,
) -> Vec<Gen> {
    let ids = if callers {
        &d.discovery.callers
    } else {
        &d.discovery.callees
    };
    ids.iter()
        .map(|id| {
            let label = format!("{} {id}", if callers { "called by" } else { "calls" });
            let mut g = Gen {
                label,
                claims: BTreeMap::new(),
                note: None,
                kind: "",
            };
            let Some(dep) = done.get(id) else {
                g.note = Some(format!("dependency `{id}` was not resolved"));
                return g;
            };
            let Some(addr) = dep.address.filter(|_| dep.status.has_address()) else {
                g.note = Some(format!(
                    "dependency `{id}` is {}: no address to relate to",
                    dep.status.name()
                ));
                return g;
            };
            if callers {
                // candidates = direct call targets inside the dependency's function
                let Some(func) = f.ft.get(addr).filter(|x| x.len > 0) else {
                    g.note = Some(format!(
                        "`{id}` at {addr:#x} has no known extent, its callees cannot be enumerated"
                    ));
                    return g;
                };
                let mut n: BTreeMap<u64, u32> = BTreeMap::new();
                for r in f
                    .xrefs
                    .refs_from(func.start, func.start + u64::from(func.len))
                    .into_iter()
                    .filter(|r| r.kind == XrefKind::Call)
                {
                    if f.ft.get(r.to).is_some() {
                        *n.entry(r.to).or_default() += 1;
                    }
                }
                for (t, c) in n {
                    g.claims.entry(t).or_default().push(anchored(
                        pending(
                            EvidenceKind::DirectCaller,
                            "call-graph",
                            t,
                            "direct call instructions inside the caller's function".into(),
                            format!("{c} direct call(s) to {t:#x} inside `{id}` ({addr:#x})"),
                            &dep.evidence,
                        ),
                        id,
                        dep.status,
                    ));
                }
            } else {
                let mut n: BTreeMap<u64, u32> = BTreeMap::new();
                for r in f
                    .xrefs
                    .refs_to(addr)
                    .into_iter()
                    .filter(|r| r.kind == XrefKind::Call)
                {
                    if let Some(c) = f.ft.containing(r.from).filter(|c| c.exact) {
                        *n.entry(c.function.start).or_default() += 1;
                    }
                }
                for (t, c) in n {
                    g.claims.entry(t).or_default().push(anchored(
                        pending(
                            EvidenceKind::DirectCallee,
                            "call-graph",
                            t,
                            "direct call instructions to the callee".into(),
                            format!(
                                "function {t:#x} makes {c} direct call(s) to `{id}` ({addr:#x})"
                            ),
                            &dep.evidence,
                        ),
                        id,
                        dep.status,
                    ));
                }
            }
            g
        })
        .collect()
}

fn gen_rtti(f: &Facts<'_>, d: &SymbolDef) -> Option<Gen> {
    let (name, slot) = (d.discovery.rtti.as_ref()?, d.discovery.vtable_slot?);
    let mut g = Gen {
        label: format!("vtable slot {slot} of {name}"),
        claims: BTreeMap::new(),
        note: None,
        kind: "",
    };
    let types: Vec<_> = f.rtti.types_named(name).collect();
    if types.is_empty() {
        g.note = Some(format!("no RTTI type named `{name}`"));
        return Some(g);
    }
    for t in types {
        let Some(v) = f.rtti.vtables_of(t).find(|v| v.role == VtableRole::Primary) else {
            g.note = Some(format!("type `{name}` has no recovered primary vtable"));
            continue;
        };
        match v.slots.get(slot as usize).map(|s| &s.target) {
            Some(SlotTarget::Function(a)) => {
                let root = pending(
                    EvidenceKind::RttiType,
                    "rtti",
                    t.typeinfo,
                    "Itanium typeinfo recovered through its name string".into(),
                    format!(
                        "type `{name}` has typeinfo {:#x} and primary vtable {:#x}",
                        t.typeinfo, v.start
                    ),
                    &[],
                );
                let mut slot_ev = pending(
                    EvidenceKind::VtableSlot,
                    "rtti",
                    *a,
                    "pointer in the vtable slot, read through its relocation".into(),
                    format!("slot {slot} of the primary vtable of `{name}` points to {a:#x}"),
                    &[],
                );
                slot_ev.local_deps = vec![0];
                g.claims.entry(*a).or_default().extend([root, slot_ev]);
            }
            _ => {
                g.note = Some(format!(
                    "slot {slot} of `{name}` is missing or not a function"
                ))
            }
        }
    }
    Some(g)
}

fn gen_main(f: &Facts<'_>) -> Gen {
    let mut g = Gen {
        label: "main from the ELF entry stub".into(),
        claims: BTreeMap::new(),
        note: None,
        kind: "",
    };
    let m = find_main(&Code {
        bin: f.bin,
        ft: f.ft,
        xrefs: f.xrefs,
    });
    match (m.main, m.failure) {
        (Some(a), _) => {
            let desc = format!(
                "entry {:#x} calls __libc_start_main at {:#x}; RDI (first argument = main, System V AMD64) is set at {:#x} by `{}` to {a:#x}",
                m.entry,
                m.call_site.unwrap_or(0),
                m.rdi_set_at.unwrap_or(0),
                m.how.unwrap_or_default()
            );
            g.claims.entry(a).or_default().push(pending(EvidenceKind::Relocation, "elf-entry", a, "ELF entry stub: __libc_start_main (resolved through its GOT relocation) and the register that carries main".into(), desc, &[]));
        }
        (None, why) => g.note = why.or_else(|| Some("no result".into())),
    }
    g
}

fn gen_thread_creator(
    f: &Facts<'_>,
    d: &SymbolDef,
    done: &BTreeMap<String, SymbolResult>,
) -> Option<Gen> {
    let id = d.discovery.creates_thread_running.as_ref()?;
    let mut g = Gen {
        label: format!("creates the thread whose entry is `{id}`"),
        claims: BTreeMap::new(),
        note: None,
        kind: "",
    };
    let Some(dep) = done.get(id) else {
        g.note = Some(format!("dependency `{id}` was not resolved"));
        return Some(g);
    };
    let Some(entry) = dep.address.filter(|_| dep.status.has_address()) else {
        g.note = Some(format!(
            "dependency `{id}` is {}: there is no entry address to look for",
            dep.status.name()
        ));
        return Some(g);
    };
    let all = thread_creations(&Code {
        bin: f.bin,
        ft: f.ft,
        xrefs: f.xrefs,
    });
    for t in all.iter().filter(|t| t.entry == Some(entry)) {
        g.claims.entry(t.creator).or_default().push(anchored(pending(EvidenceKind::Relocation, "thread-entry", t.creator, "call to pthread_create (resolved through its GOT relocation) with the start routine recovered from RDX".into(), format!("call at {:#x} passes {entry:#x} (`{id}`) as pthread_create's start routine (RDX set at {:#x} by `{}`)", t.site, t.entry_set_at.unwrap_or(0), t.how), &dep.evidence), id, dep.status));
    }
    if g.claims.is_empty() {
        let unknown = all.iter().filter(|t| t.entry.is_none()).count();
        g.note = Some(format!(
            "none of the {} pthread_create call(s) passes {entry:#x} ({unknown} had an undetermined start routine)",
            all.len()
        ));
    }
    Some(g)
}

/// Functions that some `pthread_create` call receives as its start routine.
fn gen_is_thread_entry(f: &Facts<'_>) -> Gen {
    let mut g = Gen {
        label: "is a pthread_create start routine".into(),
        claims: BTreeMap::new(),
        note: None,
        kind: "",
    };
    for t in thread_creations(&Code {
        bin: f.bin,
        ft: f.ft,
        xrefs: f.xrefs,
    }) {
        let Some(e) = t.entry.filter(|_| t.entry_is_function) else {
            continue;
        };
        g.claims.entry(e).or_default().push(pending(EvidenceKind::Relocation, "thread-entry", e, "call to pthread_create (resolved through its GOT relocation) with the start routine recovered from RDX".into(), format!("{e:#x} is passed to pthread_create by the call at {:#x} in {:#x} (RDX set at {:#x} by `{}`)", t.site, t.creator, t.entry_set_at.unwrap_or(0), t.how), &[]));
    }
    g
}

/// Functions that install the vtables of closures named after `rule.enclosing`.
fn gen_closures(f: &Facts<'_>, d: &SymbolDef) -> Option<Gen> {
    let rule = d.discovery.closures.as_ref()?;
    let mut g = Gen {
        label: format!("installs the vtables of closures of `{}`", rule.enclosing),
        claims: BTreeMap::new(),
        note: None,
        kind: "",
    };
    let wrappers: Vec<_> = f
        .rtti
        .types
        .iter()
        .filter(|t| t.mangled.contains(&rule.enclosing) && !t.vtables.is_empty())
        .collect();
    if wrappers.is_empty() {
        g.note = Some("no RTTI type with a vtable names that enclosing function".into());
        return Some(g);
    }
    let mut by_fn: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for t in &wrappers {
        let installers: BTreeSet<u64> = f
            .rtti
            .vtables_of(t)
            .flat_map(|v| v.installers.iter().copied())
            .collect();
        for i in installers {
            by_fn.entry(i).or_default().push(t.typeinfo);
        }
    }
    for (func, tis) in by_fn {
        if tis.len() as u32 >= rule.min_closures {
            // one piece of evidence per function: the closures are named by one enclosing function and
            // share one chain of reasoning, so they are not counted as separate pieces
            g.claims.entry(func).or_default().push(pending(EvidenceKind::RttiType, "rtti-closures", func, "closure type names -> typeinfo -> vtable address point -> code that loads it".into(), format!("{} closure wrapper types whose names embed `{}` have their vtables installed by this function (typeinfo {})", tis.len(), rule.enclosing, tis.iter().take(4).map(|t| format!("{t:#x}")).collect::<Vec<_>>().join(", ")), &[]));
        }
    }
    if g.claims.is_empty() {
        g.note = Some(format!(
            "{} wrapper type(s) found, but no function installs the vtables of {} or more of them",
            wrappers.len(),
            rule.min_closures
        ));
    }
    Some(g)
}

fn resolve_one(
    f: &Facts<'_>,
    d: &SymbolDef,
    done: &BTreeMap<String, SymbolResult>,
    set: &mut EvidenceSet,
    cache: &mut ScanCache,
) -> Result<SymbolResult> {
    let rva = |a: u64| a.wrapping_sub(f.bin.header.image_base);
    let mut r = SymbolResult {
        id: d.id.clone(),
        name: d.name.clone(),
        mangled: d.mangled.clone(),
        status: SymbolStatus::Unresolved,
        address: None,
        rva: None,
        candidates: vec![],
        reasons: vec![],
        mechanisms: vec![],
        evidence: vec![],
        abi: d.abi.clone(),
        notes: d.notes.clone(),
    };

    if d.pending {
        r.reasons.push("no discovery rule is known for this target, so it was not searched for (see the knowledge file)".into());
        return Ok(r);
    }
    let mut gens: Vec<Gen> = Vec::new();
    let mut add = |kind: &'static str, new: Vec<Gen>| {
        for mut g in new {
            g.kind = kind;
            gens.push(g);
        }
    };
    if !d.discovery.strings.is_empty() {
        add("strings", vec![gen_strings(f, d)?]);
    }
    for sg in &d.discovery.signature {
        add("signature", vec![gen_signature(f, sg, cache)?]);
    }
    add("callers", gen_relation(f, d, done, true));
    add("callees", gen_relation(f, d, done, false));
    add("rtti", gen_rtti(f, d).into_iter().collect());
    add("closures", gen_closures(f, d).into_iter().collect());
    if d.discovery.is_thread_entry {
        add("is_thread_entry", vec![gen_is_thread_entry(f)]);
    }
    if d.discovery.main_from_entry {
        add("main_from_entry", vec![gen_main(f)]);
    }
    add(
        "creates_thread_running",
        gen_thread_creator(f, d, done).into_iter().collect(),
    );

    for g in &gens {
        r.mechanisms.push(MechanismOutcome {
            label: g.label.clone(),
            candidates: g.claims.len(),
            failure: g
                .note
                .clone()
                .or_else(|| g.claims.is_empty().then(|| "nothing found".to_string())),
        });
        match (&g.note, g.claims.len()) {
            (Some(n), _) => r.reasons.push(format!("{}: {n}", g.label)),
            (None, 0) => r.reasons.push(format!("{}: nothing found", g.label)),
            (None, n) => r.reasons.push(format!("{}: {n} candidate(s)", g.label)),
        }
    }
    let optional = |g: &Gen| d.discovery.optional.iter().any(|o| o == g.kind);
    if gens.iter().any(|g| g.claims.is_empty() && !optional(g)) {
        r.reasons.push("at least one discovery mechanism found nothing, so no address satisfies the definition".into());
        return Ok(r);
    }
    // every required mechanism must agree
    let mut keys: Option<BTreeSet<u64>> = None;
    for g in gens.iter().filter(|g| !optional(g)) {
        let k: BTreeSet<u64> = g.claims.keys().copied().collect();
        keys = Some(keys.map_or(k.clone(), |a| a.intersection(&k).copied().collect()));
    }
    // A corroborating mechanism narrows and supports the result when it agrees; when it found
    // nothing, or found something else, it is recorded as failed and the result stands on the rest.
    if keys.as_ref().is_some_and(|k| !k.is_empty()) {
        for (i, g) in gens.iter_mut().enumerate() {
            if !optional(g) || g.claims.is_empty() {
                continue;
            }
            let have: BTreeSet<u64> = g.claims.keys().copied().collect();
            let agree: BTreeSet<u64> = keys
                .as_ref()
                .map(|k| k.intersection(&have).copied().collect())
                .unwrap_or_default();
            if agree.is_empty() {
                let why = format!(
                    "found {} candidate(s), none of which is a candidate of the required mechanisms: corroboration failed",
                    g.claims.len()
                );
                r.reasons.push(format!(
                    "{}: {why} (optional, so it neither supports nor vetoes)",
                    g.label
                ));
                if let Some(m) = r.mechanisms.get_mut(i) {
                    m.failure = Some(why);
                }
                g.claims.clear();
            } else {
                keys = Some(agree);
            }
        }
    }
    let keys = keys.unwrap_or_default();
    if keys.is_empty() {
        r.status = SymbolStatus::Rejected;
        r.reasons.push("the discovery mechanisms each found candidates, but none of them is a candidate for all: the evidence contradicts the definition".into());
        r.candidates = gens
            .iter()
            .flat_map(|g| g.claims.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(|&a| CandidateInfo {
                address: a,
                rva: rva(a),
                independent_evidence: 0,
                evidence: vec![],
                function: None,
            })
            .collect();
        return Ok(r);
    }

    // record evidence for the survivors only
    let mut claims = Vec::new();
    for &a in &keys {
        let mut ids: Vec<EvidenceId> = Vec::new();
        for g in &mut gens {
            let Some(list) = g.claims.remove(&a) else {
                continue;
            };
            let mut local: Vec<EvidenceId> = Vec::new();
            for mut p in list {
                for &l in &p.local_deps {
                    if let Some(&id) = local.get(l) {
                        p.ev.dependencies.push(id);
                    }
                }
                let id = set.add(p.ev)?;
                local.push(id);
                ids.push(id);
            }
        }
        if d.validation.require_function_boundary {
            let (v, why, desc) = match f.ft.get(a) {
                Some(func) => (
                    Validation::Accepted,
                    vec![],
                    format!(
                        "{a:#x} is the start of a {} function ({})",
                        match func.class {
                            FunctionClass::Confirmed => "confirmed",
                            FunctionClass::Candidate => "candidate",
                        },
                        func.source_names().join("+")
                    ),
                ),
                None => match f.ft.containing(a).filter(|c| c.exact) {
                    Some(c) => (
                        Validation::Rejected,
                        vec![format!(
                            "{a:#x} is {:#x} bytes inside the function starting at {:#x}",
                            a - c.function.start,
                            c.function.start
                        )],
                        "address is inside another function".to_string(),
                    ),
                    None => (
                        Validation::Rejected,
                        vec![format!("{a:#x} is not inside any recovered function")],
                        "address is not a known function".to_string(),
                    ),
                },
            };
            ids.push(set.add(NewEvidence {
                kind: EvidenceKind::FunctionBoundary,
                origin: "function-recovery".into(),
                address: a,
                method: "function table lookup".into(),
                description: desc,
                validation: v,
                reasons: why,
                dependencies: vec![],
            })?);
        }
        if d.validation.require_executable_region {
            let ok = f.bin.is_executable(a);
            let sec = f
                .bin
                .section_at(a)
                .map_or("none".to_string(), |s| s.name.clone());
            ids.push(set.add(NewEvidence {
                kind: EvidenceKind::InstructionProperty,
                origin: "binary".into(),
                address: a,
                method: "section permissions".into(),
                description: format!("{a:#x} lies in section {sec}, executable: {ok}"),
                validation: if ok {
                    Validation::Accepted
                } else {
                    Validation::Rejected
                },
                reasons: if ok {
                    vec![]
                } else {
                    vec![format!("{a:#x} is not in executable memory")]
                },
                dependencies: vec![],
            })?);
        }
        claims.push(Claim {
            address: a,
            evidence: ids,
        });
    }

    let criteria = Criteria {
        min_independent: d.validation.min_independent_evidence,
        min_families: d.validation.min_evidence_families,
        reject_ambiguous: d.validation.reject_ambiguous,
        require_function_boundary: d.validation.require_function_boundary,
        drop_on_rejected_evidence: true,
    };
    let dec = decide(set, &claims, &criteria);
    for (a, why) in &dec.dropped {
        r.reasons.push(format!("candidate {a:#x} dropped: {why}"));
    }
    for cl in &claims {
        let support = dec
            .support
            .iter()
            .find(|s| s.0 == cl.address)
            .map_or(0, |s| s.1);
        if dec.dropped.iter().any(|x| x.0 == cl.address) {
            continue;
        }
        r.candidates.push(CandidateInfo {
            address: cl.address,
            rva: rva(cl.address),
            independent_evidence: support,
            evidence: cl.evidence.clone(),
            function: f
                .ft
                .get(cl.address)
                .map(|x| (x.start, x.len, format!("{:?}", x.class).to_lowercase())),
        });
    }
    let pick = |r: &mut SymbolResult, a: u64| {
        r.address = Some(a);
        r.rva = Some(rva(a));
        r.evidence = claims
            .iter()
            .find(|c| c.address == a)
            .map(|c| c.evidence.clone())
            .unwrap_or_default();
    };
    match dec.verdict {
        Verdict::Verified { address } => {
            r.status = SymbolStatus::StaticVerified;
            pick(&mut r, address);
            let n = dec
                .support
                .iter()
                .find(|s| s.0 == address)
                .map_or(0, |s| s.1);
            r.reasons.push(format!("unique candidate with {n} independent piece(s) of evidence (>= {} required) spanning {} kind(s) of observation (>= {} required)", d.validation.min_independent_evidence, dec.families.iter().find(|x| x.0 == address).map_or(0, |x| x.1), d.validation.min_evidence_families));
        }
        Verdict::Candidate {
            address,
            have,
            need,
            families,
            need_families,
        } => {
            r.status = SymbolStatus::Candidate;
            pick(&mut r, address);
            r.reasons.push(format!("unique candidate, but static_verified needs {need} independent piece(s) of evidence spanning {need_families} kind(s) of observation, and there are {have} spanning {families}"));
        }
        Verdict::Ambiguous { addresses } => {
            r.status = SymbolStatus::Ambiguous;
            r.reasons.push(format!(
                "{} candidates remain ({}); the rules do not allow choosing one",
                addresses.len(),
                addresses
                    .iter()
                    .map(|a| format!("{a:#x}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        Verdict::Rejected => {
            r.status = SymbolStatus::Rejected;
            r.reasons
                .push("every candidate was invalidated by its own evidence".into());
        }
        Verdict::NoEvidence => {}
    }
    r.reasons.push("static identification only: the ABI is as declared by the knowledge file and unverified; nothing here was observed at runtime".into());
    let _ = Va(0);
    Ok(r)
}

/// Human-readable account of how a result came about.
pub fn explain(report: &SymbolReport, id: &str) -> Option<Vec<String>> {
    let r = report.get(id)?;
    let mut o = vec![
        format!("{} ({})", r.name, r.id),
        format!("status: {}", r.status.name()),
    ];
    if let Some(a) = r.address {
        o.push(format!("address: {a:#x}  rva: {:#x}", r.rva.unwrap_or(0)));
    }
    if let Some(m) = &r.mangled {
        o.push(format!("mangled: {m}"));
    }
    if let Some(n) = &r.notes {
        o.push(format!("notes: {n}"));
    }
    o.push("reasons:".into());
    o.extend(r.reasons.iter().map(|s| format!("  - {s}")));
    if !r.candidates.is_empty() {
        o.push("candidates:".into());
        for c in &r.candidates {
            let func = c
                .function
                .as_ref()
                .map_or("not a function start".to_string(), |(s, l, k)| {
                    format!("{k} function {s:#x} len {l}")
                });
            o.push(format!(
                "  - {:#x} (rva {:#x}), {} independent evidence, {func}",
                c.address, c.rva, c.independent_evidence
            ));
            for id in &c.evidence {
                if let Some(e) = report.evidence.get(*id) {
                    let deps = if e.dependencies.is_empty() {
                        String::new()
                    } else {
                        format!(
                            " <- {}",
                            e.dependencies
                                .iter()
                                .map(|d| format!("#{}", d.0))
                                .collect::<Vec<_>>()
                                .join(",")
                        )
                    };
                    o.push(format!(
                        "      #{} {:?} [{:?}]{deps}: {}",
                        id.0, e.kind, e.validation, e.description
                    ));
                }
            }
        }
    }
    o.push(format!(
        "abi (declared, {}): {} {}({})",
        r.abi.status,
        r.abi.return_type.as_deref().unwrap_or("?"),
        r.abi.calling_convention.as_deref().unwrap_or("?"),
        r.abi.parameters.join(", ")
    ));
    Some(o)
}
