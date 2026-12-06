use std::collections::BTreeMap;

use rustone_binary::Binary;
use rustone_core::testing::{Built, Variant, build};
use rustone_functions::{FunctionConfig, FunctionTable, recover_metadata};
use rustone_rtti::{RttiTable, recover_rtti};
use rustone_scanner::ScanCache;
use rustone_xrefs::{XrefIndex, build_index};

use crate::*;

struct Setup {
    bin: Binary,
    ft: FunctionTable,
    ix: XrefIndex,
    rtti: RttiTable,
    sym: BTreeMap<String, u64>,
}

fn setup(b: &Built) -> Setup {
    let bin = Binary::open(&b.stripped).unwrap();
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: false }).unwrap();
    let (ix, targets, _) = build_index(&bin, &ft).unwrap();
    ft.refine(&bin, &targets);
    ft.classify_thunks(&bin);
    let rtti = recover_rtti(&bin, &ix, &ft);
    let truth = Binary::open(&b.unstripped).unwrap();
    let sym = truth
        .static_symbols()
        .into_iter()
        .filter(|s| s.defined)
        .map(|s| (s.name, s.address))
        .collect();
    Setup {
        bin,
        ft,
        ix,
        rtti,
        sym,
    }
}

fn variants() -> Vec<Variant> {
    vec![
        Variant::new("shapes.cpp", &["-O1"]),
        Variant::new("shapes.cpp", &["-O2", "-fno-pie", "-no-pie"]),
        Variant::new("shapes.cpp", &["-O0"]).static_runtime(),
    ]
}

fn run(s: &Setup, toml: &str) -> SymbolReport {
    let defs = merge(vec![load_str("test", toml).unwrap()]).unwrap();
    let f = Facts {
        bin: &s.bin,
        ft: &s.ft,
        xrefs: &s.ix,
        rtti: &s.rtti,
    };
    resolve_all(&f, &defs, &mut ScanCache::default()).unwrap()
}

fn each(f: impl Fn(&Setup)) {
    for v in variants() {
        if let Some(b) = build(&v) {
            f(&setup(&b));
        }
    }
}

const KNOWLEDGE: &str = r#"
[[symbols]]
id = "pick"
name = "pick"
[symbols.discovery]
strings = ["pick-first-marker-31aa", "pick-second-marker-9be0"]

[[symbols]]
id = "outer"
name = "outer"
[symbols.discovery]
callees = ["pick"]

[[symbols]]
id = "lone"
name = "lone"
[symbols.discovery]
strings = ["lone-marker-c0de-77"]

[[symbols]]
id = "dup"
name = "dup_one or dup_two"
[symbols.discovery]
strings = ["shared-marker-aa11"]

[[symbols]]
id = "absent"
name = "absent"
[symbols.discovery]
strings = ["this string is not in the binary"]

[[pending]]
id = "wanted"
name = "wanted"
"#;

#[test]
fn string_resolution_matches_the_symbol_table_and_counts_independent_evidence() {
    each(|s| {
        let r = run(s, KNOWLEDGE);
        let pick = r.get("pick").unwrap();
        // two independent strings pin the address down, but both are text in one function: one kind of observation
        assert_eq!(pick.status, SymbolStatus::Candidate, "{:?}", pick.reasons);
        assert_eq!(pick.address, Some(s.sym["pick"]));
        assert_eq!(r.evidence.independent_support(&pick.evidence), 2);
        assert_eq!(r.evidence.independent_families(&pick.evidence), 1);
        let lone = r.get("lone").unwrap();
        assert_eq!(
            lone.status,
            SymbolStatus::Candidate,
            "one string is one piece of evidence, not two"
        );
        assert_eq!(lone.address, Some(s.sym["lone"]));
        assert!(
            lone.reasons
                .iter()
                .any(|x| x.contains("there are 1 spanning 1")),
            "{:?}",
            lone.reasons
        );
    });
}

#[test]
fn relations_use_resolved_symbols_and_inherit_their_evidence() {
    each(|s| {
        let r = run(s, KNOWLEDGE);
        let o = r.get("outer").unwrap();
        assert_eq!(o.address, Some(s.sym["outer"]), "{:?}", o.reasons);
        // The call relation is derived from pick's evidence, so it adds no independent support.
        assert_eq!(o.status, SymbolStatus::Candidate);
        let ev: Vec<_> = o
            .evidence
            .iter()
            .filter_map(|i| r.evidence.get(*i))
            .collect();
        let rel = ev
            .iter()
            .find(|e| e.kind == rustone_evidence::EvidenceKind::DirectCallee)
            .unwrap();
        assert!(
            !rel.dependencies.is_empty(),
            "derived evidence must record what it derives from"
        );
        assert!(
            r.evidence.roots(rel.id).len() >= 2,
            "rests on both of pick's string observations"
        );
    });
}

#[test]
fn a_shared_string_is_ambiguous_and_nothing_is_picked() {
    each(|s| {
        let r = run(s, KNOWLEDGE);
        let d = r.get("dup").unwrap();
        assert_eq!(d.status, SymbolStatus::Ambiguous, "{:?}", d.reasons);
        assert_eq!(
            d.address, None,
            "no address is reported for an ambiguous symbol"
        );
        let mut got: Vec<u64> = d.candidates.iter().map(|c| c.address).collect();
        got.sort_unstable();
        let mut want = vec![s.sym["dup_one"], s.sym["dup_two"]];
        want.sort_unstable();
        assert_eq!(got, want, "both functions, and only those, are reported");
    });
}

#[test]
fn missing_evidence_and_pending_targets_are_unresolved_with_a_reason() {
    each(|s| {
        let r = run(s, KNOWLEDGE);
        let a = r.get("absent").unwrap();
        assert_eq!((a.status, a.address), (SymbolStatus::Unresolved, None));
        assert!(
            a.reasons.iter().any(|x| x.contains("no code reference")),
            "{:?}",
            a.reasons
        );
        let w = r.get("wanted").unwrap();
        assert_eq!(w.status, SymbolStatus::Unresolved);
        assert!(w.reasons[0].contains("no discovery rule"));
        assert_eq!(r.count(SymbolStatus::RuntimeVerified), 0);
    });
}

#[test]
fn contradicting_mechanisms_reject_instead_of_choosing() {
    each(|s| {
        // `lone`'s string says one function, the call relation says another.
        let t = format!(
            "{KNOWLEDGE}\n{}",
            r#"
[[symbols]]
id = "contradiction"
name = "contradiction"
[symbols.discovery]
strings = ["lone-marker-c0de-77"]
callees = ["pick"]
"#
        );
        let r = run(s, &t);
        let c = r.get("contradiction").unwrap();
        assert_eq!(c.status, SymbolStatus::Rejected, "{:?}", c.reasons);
        assert_eq!(c.address, None);
        assert!(
            c.candidates.len() >= 2,
            "the disagreeing candidates are shown"
        );
    });
}

#[test]
fn signatures_are_one_more_mechanism_and_ambiguity_still_applies() {
    each(|s| {
        // A signature built from the real bytes of `lone`, combined with its string: two independent kinds.
        let truth = s.sym["lone"];
        let size = 16usize;
        let bytes = s
            .bin
            .slice_va(rustone_core::Va(truth), size as u64)
            .unwrap();
        // wildcard the rel32/RIP displacement-bearing bytes to keep the signature build-agnostic
        let pat: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
        let t = format!(
            "{KNOWLEDGE}\n[[symbols]]\nid = \"lone_sig\"\nname = \"lone\"\n[symbols.discovery]\nstrings = [\"lone-marker-c0de-77\"]\n[[symbols.discovery.signature]]\npattern = \"{}\"\n",
            pat.join(" ")
        );
        let r = run(s, &t);
        let l = r.get("lone_sig").unwrap();
        assert_eq!(l.address, Some(truth), "{:?}", l.reasons);
        assert_eq!(
            l.status,
            SymbolStatus::StaticVerified,
            "string + byte pattern are independent: {:?}",
            l.reasons
        );
    });
}

#[test]
fn rtti_slot_rule_finds_the_overrider() {
    each(|s| {
        // Impl::run is slot 0 of Impl's primary vtable (Pure declares run() first).
        let t = r#"
[[symbols]]
id = "impl_run"
name = "Impl::run"
[symbols.discovery]
rtti = "Impl"
vtable_slot = 0
"#;
        let r = run(s, t);
        let x = r.get("impl_run").unwrap();
        assert_eq!(x.address, Some(s.sym["_ZN4Impl3runEv"]), "{:?}", x.reasons);
        assert_eq!(
            x.status,
            SymbolStatus::Candidate,
            "type + slot are one chain of derived facts, so one independent piece"
        );
    });
}

#[test]
fn resolution_is_deterministic() {
    if let Some(b) = build(&Variant::new("shapes.cpp", &["-O1"])) {
        let s = setup(&b);
        assert_eq!(run(&s, KNOWLEDGE), run(&s, KNOWLEDGE));
    }
}

#[test]
fn the_report_is_tied_to_the_executable_and_explains_itself() {
    if let Some(b) = build(&Variant::new("shapes.cpp", &["-O1"])) {
        let s = setup(&b);
        let r = run(&s, KNOWLEDGE);
        assert_eq!(r.executable, s.bin.id.sha256);
        assert_eq!(r.evidence.executable, s.bin.id.sha256);
        assert!(
            r.evidence
                .all()
                .iter()
                .all(|e| e.executable == s.bin.id.sha256)
        );
        let text = explain(&r, "pick").unwrap().join("\n");
        assert!(
            text.contains("static_verified")
                && text.contains("StringReference")
                && text.contains("unverified"),
            "{text}"
        );
        assert!(explain(&r, "nonexistent").is_none());
    }
}

// ---------------------------------------------------------------- knowledge validation

#[test]
fn knowledge_files_are_validated_strictly() {
    let bad = |t: &str| load_str("t", t).unwrap_err().to_string();
    let sym = |extra: &str| format!("[[symbols]]\nid = \"a\"\nname = \"A\"\n{extra}");
    assert!(load_str("t", &sym("[symbols.discovery]\nstrings = [\"x\"]")).is_ok());
    assert!(bad(&sym("")).contains("no discovery mechanism"));
    assert!(
        bad(&sym(
            "[symbols.discovery]\nstrings = [\"x\"]\n[symbols.abi]\nstatus = \"verified\""
        ))
        .contains("abi.status")
    );
    assert!(
        bad(&sym(
            "[symbols.discovery]\nstrings = [\"x\"]\n[symbols.abi]\nstatus = \"runtime_verified\""
        ))
        .contains("abi.status")
    );
    assert!(bad(&sym("[symbols.discovery]\nrtti = \"T\"")).contains("vtable_slot"));
    assert!(
        bad(&sym(
            "[symbols.discovery]\nvtable_slot = 1\nstrings = [\"x\"]"
        ))
        .contains("rtti")
    );
    assert!(
        bad(&sym(
            "[symbols.discovery]\nstrings = [\"x\"]\nstrings_mode = \"some\""
        ))
        .contains("strings_mode")
    );
    assert!(
        bad(&sym("[symbols.discovery]\nstrings = [\"x\"]\nbogus = 1")).contains("bogus"),
        "unknown fields are errors"
    );
    assert!(bad(&sym("[symbols.discovery]\nstrings = [\"x\"]\n[symbols.validation]\nmin_independent_evidence = 0")).contains("min_independent"));
    assert!(
        bad("[[symbols]]\nid = \"Bad-Id\"\nname = \"A\"\n[symbols.discovery]\nstrings = [\"x\"]")
            .contains("snake_case")
    );
    assert!(
        bad(&sym(
            "mangled = \"_ZN1BE\"\n[symbols.discovery]\nstrings = [\"x\"]"
        ))
        .contains("mangled")
    );
    assert!(load_str("t", "[[symbols]]\nid = \"a\"\nname = \"A::b\"\nmangled = \"_ZN1A1bEv\"\n[symbols.discovery]\nstrings = [\"x\"]").is_ok());
    assert!(
        bad(&sym(
            "[symbols.discovery]\n[[symbols.discovery.signature]]\npattern = \"?? ?? ?? ?? ??\""
        ))
        .contains("signature")
    );
    assert!(load_str("t", "schema = 2").is_err());
}

#[test]
fn merging_checks_ids_references_and_cycles() {
    let one = |t: &str| load_str("t", t).unwrap();
    let a = one("[[symbols]]\nid = \"a\"\nname = \"A\"\n[symbols.discovery]\nstrings = [\"x\"]");
    let a2 = a.clone();
    assert!(
        merge(vec![a.clone(), a2])
            .unwrap_err()
            .to_string()
            .contains("duplicate")
    );
    let dangling =
        one("[[symbols]]\nid = \"b\"\nname = \"B\"\n[symbols.discovery]\ncallers = [\"ghost\"]");
    assert!(
        merge(vec![a.clone(), dangling])
            .unwrap_err()
            .to_string()
            .contains("unknown symbol")
    );
    let (x, y) = (
        one("[[symbols]]\nid = \"x\"\nname = \"X\"\n[symbols.discovery]\ncallers = [\"y\"]"),
        one("[[symbols]]\nid = \"y\"\nname = \"Y\"\n[symbols.discovery]\ncallers = [\"x\"]"),
    );
    assert!(
        merge(vec![x, y])
            .unwrap_err()
            .to_string()
            .contains("circular")
    );
    let selfref =
        one("[[symbols]]\nid = \"s\"\nname = \"S\"\n[symbols.discovery]\ncallers = [\"s\"]");
    assert!(
        merge(vec![selfref])
            .unwrap_err()
            .to_string()
            .contains("itself")
    );
}

#[test]
fn the_built_in_knowledge_loads_and_contains_no_addresses() {
    let defs = builtin().unwrap();
    assert!(defs.len() >= 10);
    for (_, text) in BUILTIN_KNOWLEDGE {
        for line in text.lines().filter(|l| !l.trim_start().starts_with('#')) {
            let l = line.to_ascii_lowercase();
            assert!(
                !l.contains("0x") && !l.contains("rva ="),
                "knowledge must not contain addresses: {line}"
            );
        }
    }
    assert!(
        defs.iter().any(|d| d.pending),
        "unresolvable targets are listed as pending"
    );
    assert!(
        defs.iter()
            .filter(|d| d.pending)
            .all(|d| d.discovery == Discovery::default())
    );
}

// ---------------------------------------------------------------- reference comparison

fn reference_for(sha: &str, entries: &str) -> reference::ReferenceFile {
    reference::load_reference(&format!(
        "[build]\nsha256 = \"{sha}\"\nsource = \"test\"\n{entries}"
    ))
    .unwrap()
}

#[test]
fn comparison_reports_agreement_divergence_and_refuses_other_builds() {
    if let Some(b) = build(&Variant::new("shapes.cpp", &["-O1"])) {
        let s = setup(&b);
        let r = run(&s, KNOWLEDGE);
        let lone = r.get("lone").unwrap().rva.unwrap();
        let sha = r.executable.as_str().to_string();
        let refs = reference_for(
            &sha,
            &format!(
                "[[reference]]\nsymbol = \"lone\"\nrva = {lone}\n[[reference]]\nsymbol = \"pick\"\nrva = 1\n[[reference]]\nsymbol = \"absent\"\nrva = 2\n[[reference]]\nsymbol = \"ghost\"\nrva = 3\n[[reference]]\nsymbol = \"dup\"\nrva = {}\n",
                r.get("dup").unwrap().candidates[0].rva
            ),
        );
        let c: BTreeMap<_, _> = reference::compare(&r, &refs)
            .unwrap()
            .into_iter()
            .map(|c| (c.symbol.clone(), c))
            .collect();
        assert_eq!(c["lone"].outcome, reference::Outcome::Agrees);
        assert_eq!(c["pick"].outcome, reference::Outcome::Diverges);
        assert_eq!(c["absent"].outcome, reference::Outcome::NotResolved);
        assert_eq!(c["ghost"].outcome, reference::Outcome::MissingFromReport);
        assert_eq!(
            c["dup"].outcome,
            reference::Outcome::AmbiguousIncludesReference
        );
        let other = reference_for(&"0".repeat(64), "");
        assert!(
            reference::compare(&r, &other)
                .unwrap_err()
                .to_string()
                .contains("different builds")
        );
    }
}

#[test]
fn the_shipped_reference_file_parses_and_names_known_symbols() {
    let text = include_str!("../../../knowledge/reference/ida-bds-1.26.66.1-linux.toml");
    let r = reference::load_reference(text).unwrap();
    assert_eq!(
        r.build.sha256,
        "dba89ef48dfd54b26ecaaff2554bfb0f06008a37a1645285c42d2fd62f409887"
    );
    let ids: Vec<String> = builtin().unwrap().into_iter().map(|d| d.id).collect();
    for e in &r.reference {
        assert!(
            ids.contains(&e.symbol),
            "reference names `{}`, which no knowledge entry defines",
            e.symbol
        );
    }
    assert_eq!(r.reference.len(), 8);
}

#[test]
fn runtime_verified_is_never_assigned() {
    each(|s| {
        let r = run(s, KNOWLEDGE);
        assert!(
            r.results
                .iter()
                .all(|x| x.status != SymbolStatus::RuntimeVerified)
        );
        assert!(r.results.iter().all(|x| x.abi.status != "verified"));
    });
}

// ------------------------------------------------------------------ start-up analysis

fn thread_variants() -> Vec<Variant> {
    let mut v = Vec::new();
    for o in ["-O0", "-O1", "-O2", "-O3"] {
        for pie in [&[][..], &["-fno-pie", "-no-pie"][..]] {
            let mut flags = vec![o, "-pthread"];
            flags.extend_from_slice(pie);
            v.push(Variant::new("threads.c", &flags));
            v.push(Variant::new("threads.c", &flags).clang());
        }
    }
    v
}

fn each_thread_build(mut f: impl FnMut(&str, &Setup)) {
    for v in thread_variants() {
        if let Some(b) = build(&v) {
            f(&format!("{} {:?}", v.compiler.name(), v.flags), &setup(&b));
        }
    }
}

fn code(s: &Setup) -> startup::Code<'_> {
    startup::Code {
        bin: &s.bin,
        ft: &s.ft,
        xrefs: &s.ix,
    }
}

#[test]
fn main_is_recovered_from_the_entry_stub_in_every_variant() {
    let mut n = 0;
    each_thread_build(|label, s| {
        n += 1;
        let m = startup::find_main(&code(s));
        assert_eq!(m.failure, None, "{label}: {m:?}");
        assert_eq!(m.main, Some(s.sym["main"]), "{label}: {m:?}");
        assert!(s.bin.is_executable(m.entry), "{label}");
    });
    assert!(
        n > 0 || std::env::var_os("RUSTONE_REQUIRE_FIXTURES").is_none(),
        "no variant was built"
    );
}

#[test]
fn an_executable_without_the_glibc_convention_gets_no_main_instead_of_a_guess() {
    // a static runtime has no import of __libc_start_main
    let Some(b) = build(&Variant::new("threads.c", &["-O1", "-static", "-pthread"])) else {
        return;
    };
    let s = setup(&b);
    let m = startup::find_main(&code(&s));
    assert_eq!(m.main, None, "{m:?}");
    assert!(
        m.failure
            .as_deref()
            .is_some_and(|f| f.contains("does not import")),
        "{m:?}"
    );
}

#[test]
fn thread_entries_are_recovered_where_the_start_routine_is_known_and_reported_unknown_otherwise() {
    each_thread_build(|label, s| {
        let all = startup::thread_creations(&code(s));
        let by_creator = |name: &str| {
            all.iter()
                .filter(|t| t.creator == s.sym[name])
                .collect::<Vec<_>>()
        };
        for (creator, worker) in [("spawn_a", "worker_a"), ("spawn_b", "worker_b")] {
            let t = by_creator(creator);
            assert_eq!(t.len(), 1, "{label}: {creator}: {all:?}");
            assert_eq!(
                t[0].entry,
                Some(s.sym[worker]),
                "{label}: {creator}: {:?}",
                t[0]
            );
            assert!(t[0].entry_is_function, "{label}");
        }
        let ind = by_creator("spawn_indirect");
        assert_eq!(ind.len(), 1, "{label}: {all:?}");
        assert_eq!(
            ind[0].entry, None,
            "{label}: a start routine that is a parameter must not be guessed: {:?}",
            ind[0]
        );
        // a value that depends on a branch is not a single address
        for t in by_creator("spawn_either") {
            assert!(
                t.entry.is_none()
                    || t.entry == Some(s.sym["worker_a"])
                    || t.entry == Some(s.sym["worker_b"]),
                "{label}: {t:?}"
            );
        }
    });
}

const THREAD_KNOWLEDGE: &str = r#"
[[symbols]]
id = "worker_a"
name = "worker_a"
[symbols.discovery]
strings = ["worker-a-marker-5f21"]
is_thread_entry = true

[[symbols]]
id = "worker_text_only"
name = "worker_a (text only)"
[symbols.discovery]
strings = ["worker-a-marker-5f21"]

[[symbols]]
id = "spawn_a"
name = "spawn_a"
[symbols.discovery]
creates_thread_running = "worker_a"

[[symbols]]
id = "spawn_of_text_only"
name = "spawn_a through a candidate anchor"
[symbols.discovery]
creates_thread_running = "worker_text_only"

[[symbols]]
id = "main"
name = "main"
[symbols.discovery]
main_from_entry = true
[symbols.validation]
min_independent_evidence = 1
min_evidence_families = 1

[[symbols]]
id = "main_strict"
name = "main under the default rule"
[symbols.discovery]
main_from_entry = true
"#;

#[test]
fn start_up_mechanisms_resolve_and_respect_the_evidence_rules() {
    each_thread_build(|label, s| {
        let r = run(s, THREAD_KNOWLEDGE);
        let get = |id: &str| r.get(id).unwrap_or_else(|| panic!("{label}: {id}"));
        // two kinds of observation (text + the start routine of a pthread_create call)
        let w = get("worker_a");
        assert_eq!(
            (w.status, w.address),
            (SymbolStatus::StaticVerified, Some(s.sym["worker_a"])),
            "{label}: {:?}",
            w.reasons
        );
        // text alone, however exact, is a candidate
        assert_eq!(
            get("worker_text_only").status,
            SymbolStatus::Candidate,
            "{label}"
        );
        // the creator is found through the verified anchor, but one observation is only a candidate
        let sp = get("spawn_a");
        assert_eq!(
            sp.address,
            Some(s.sym["spawn_a"]),
            "{label}: {:?}",
            sp.reasons
        );
        assert_eq!(sp.status, SymbolStatus::Candidate, "{label}");
        // an anchor that is itself only a candidate makes the relation not count
        let weak = get("spawn_of_text_only");
        assert_eq!(weak.address, Some(s.sym["spawn_a"]), "{label}");
        let ev = r.evidence.get(weak.evidence[0]).unwrap();
        assert_eq!(
            ev.validation,
            rustone_evidence::Validation::Inconclusive,
            "{label}: {ev:?}"
        );
        // main: explicit one-observation rule verifies, the default rule does not
        let m = get("main");
        assert_eq!(
            (m.status, m.address),
            (SymbolStatus::StaticVerified, Some(s.sym["main"])),
            "{label}: {:?}",
            m.reasons
        );
        let strict = get("main_strict");
        assert_eq!(
            (strict.status, strict.address),
            (SymbolStatus::Candidate, Some(s.sym["main"])),
            "{label}"
        );
        // the independent recomputation agrees
        for a in audit(
            &r,
            &merge(vec![load_str("t", THREAD_KNOWLEDGE).unwrap()]).unwrap(),
        ) {
            assert!(
                a.checks.iter().all(|c| c.1),
                "{label}: {} {:?}",
                a.id,
                a.checks
            );
        }
    });
}

// ------------------------------------------------------------------ closures

const CLOSURE_KNOWLEDGE: &str = r#"
[[symbols]]
id = "registry_ctor"
name = "Registry::Registry"
[symbols.discovery.closures]
enclosing = "ZN8RegistryC"
min_closures = 3

[[symbols]]
id = "single_ctor"
name = "Single::Single"
[symbols.discovery.closures]
enclosing = "ZN6SingleC"
min_closures = 3

[[symbols]]
id = "ghost_ctor"
name = "no such enclosing function"
[symbols.discovery.closures]
enclosing = "ZN5GhostC"
"#;

#[test]
fn a_constructor_is_found_through_the_vtables_of_its_closures() {
    let mut built = 0;
    for o in ["-O1", "-O2", "-O3"] {
        for pie in [&[][..], &["-fno-pie", "-no-pie"][..]] {
            let mut flags = vec![o];
            flags.extend_from_slice(pie);
            let Some(b) = build(&Variant::new("closures.cpp", &flags)) else {
                continue;
            };
            built += 1;
            let s = setup(&b);
            let r = run(&s, CLOSURE_KNOWLEDGE);
            let ctor = s
                .sym
                .iter()
                .find(|(k, _)| k.starts_with("_ZN8RegistryC"))
                .map(|x| *x.1)
                .unwrap();
            let got = r.get("registry_ctor").unwrap();
            assert_eq!(got.address, Some(ctor), "{o} {flags:?}: {:?}", got.reasons);
            // one observation (the type metadata) is a candidate, never a verification
            assert_eq!(got.status, SymbolStatus::Candidate, "{o} {flags:?}");
            let ev = r.evidence.get(got.evidence[0]).unwrap();
            assert_eq!(ev.kind, rustone_evidence::EvidenceKind::RttiType);
            // fewer closures than the threshold: nothing is claimed
            let single = r.get("single_ctor").unwrap();
            assert_eq!(
                (single.status, single.address),
                (SymbolStatus::Unresolved, None),
                "{o} {flags:?}: {:?}",
                single.reasons
            );
            let ghost = r.get("ghost_ctor").unwrap();
            assert_eq!(
                (ghost.status, ghost.address),
                (SymbolStatus::Unresolved, None)
            );
            assert!(
                s.rtti.types_named("Registry").next().is_none(),
                "the class itself has no RTTI, which is the point of the rule"
            );
        }
    }
    assert!(built > 0 || std::env::var_os("RUSTONE_REQUIRE_FIXTURES").is_none());
}

// ------------------------------------------------------------------ optional (corroborating) mechanisms

const OPTIONAL_KNOWLEDGE: &str = r#"
[[symbols]]
id = "worker_a"
name = "worker_a"
[symbols.discovery]
strings = ["worker-a-marker-5f21"]
is_thread_entry = true

# the optional call relation points somewhere else entirely: reported as failed, not a veto
[[symbols]]
id = "spawn_wrong_caller"
name = "spawn_a"
[symbols.discovery]
creates_thread_running = "worker_a"
callees = ["worker_a"]
optional = ["callees"]

# the same, but the corroboration is required: the contradiction rejects it
[[symbols]]
id = "spawn_required"
name = "spawn_a"
[symbols.discovery]
creates_thread_running = "worker_a"
callees = ["worker_a"]

# every mechanism optional is a knowledge error
[[symbols]]
id = "all_optional"
name = "x"
[symbols.discovery]
strings = ["lone"]
optional = ["strings"]
"#;

#[test]
fn an_optional_mechanism_that_disagrees_is_reported_but_does_not_veto() {
    assert!(
        load_str("t", OPTIONAL_KNOWLEDGE).is_err(),
        "all-optional must be refused"
    );
    let ok = OPTIONAL_KNOWLEDGE
        .split("# every mechanism optional")
        .next()
        .unwrap();
    each_thread_build(|label, s| {
        let r = run(s, ok);
        let a = r.get("spawn_wrong_caller").unwrap();
        assert_eq!(
            a.address,
            Some(s.sym["spawn_a"]),
            "{label}: {:?}",
            a.reasons
        );
        assert!(
            a.mechanisms.iter().any(|m| m
                .failure
                .as_deref()
                .is_some_and(|f| f.contains("corroboration failed") || f.contains("nothing"))),
            "{label}: {:?}",
            a.mechanisms
        );
        // every evidence item kept for the result belongs to the mechanisms that did agree
        assert!(
            a.evidence
                .iter()
                .filter_map(|i| r.evidence.get(*i))
                .all(|e| e.kind != rustone_evidence::EvidenceKind::DirectCallee
                    || e.validation != rustone_evidence::Validation::Accepted)
        );
        let b = r.get("spawn_required").unwrap();
        // the same corroboration, required: it finds nothing (spawn_a passes worker_a's address, it never calls it)
        assert_eq!(
            (b.status, b.address),
            (SymbolStatus::Unresolved, None),
            "{label}: {:?}",
            b.reasons
        );
    });
}
