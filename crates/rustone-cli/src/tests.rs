use std::path::{Path, PathBuf};

use clap::Parser;
use rustone_core::testing::{Variant, build};
use serde_json::{Value, json};

use crate::cache::{Cache, CacheKey, Codec, Lookup};
use crate::cli::Cli;
use crate::commands;
use crate::pipeline::{AnalysisConfig, CoreData, Session};

fn fixture() -> Option<PathBuf> {
    build(&Variant::new("shapes.cpp", &["-O1"])).map(|b| b.stripped)
}

fn cli(args: &[&str], cache: &Path) -> Cli {
    let mut v = vec!["rustone", "--cache-dir", cache.to_str().unwrap()];
    v.extend_from_slice(args);
    Cli::try_parse_from(v).unwrap()
}

fn run(args: &[&str], cache: &Path) -> crate::render::Out {
    commands::run(&cli(args, cache)).unwrap()
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

// ------------------------------------------------------------------ the analysis database

#[test]
fn cache_round_trips_and_is_keyed_by_executable_and_configuration() {
    for codec in [Codec::Json, Codec::Postcard] {
        let d = tempfile::tempdir().unwrap();
        let c = Cache::new(d.path(), codec);
        let sha = "ab".repeat(32);
        let k = CacheKey::new(&sha, "{}");
        assert!(matches!(
            c.load::<Vec<u32>>(&k, "x", 9, |_| Ok(())),
            Lookup::Miss
        ));
        c.store(&k, "x", 9, &vec![1u32, 2, 3]).unwrap();
        assert!(
            matches!(c.load::<Vec<u32>>(&k, "x", 9, |_| Ok(())), Lookup::Hit(v) if v == [1, 2, 3])
        );
        // another configuration, another executable, another kind: all misses or corrupt, never a hit
        assert!(matches!(
            c.load::<Vec<u32>>(&CacheKey::new(&sha, "{\"other\":1}"), "x", 9, |_| Ok(())),
            Lookup::Miss
        ));
        assert!(matches!(
            c.load::<Vec<u32>>(&CacheKey::new(&"cd".repeat(32), "{}"), "x", 9, |_| Ok(())),
            Lookup::Miss
        ));
        assert!(
            matches!(c.load::<Vec<u32>>(&k, "x", 8, |_| Ok(())), Lookup::Corrupt(m) if m.contains("kind"))
        );
        // the semantic check can veto a structurally valid file
        assert!(
            matches!(c.load::<Vec<u32>>(&k, "x", 9, |_| Err("nope".into())), Lookup::Corrupt(m) if m.contains("nope"))
        );
    }
}

#[test]
fn damaged_cache_files_are_never_trusted() {
    let d = tempfile::tempdir().unwrap();
    let c = Cache::new(d.path(), Codec::Postcard);
    let k = CacheKey::new(&"ab".repeat(32), "{}");
    c.store(&k, "x", 1, &vec![7u64; 100]).unwrap();
    let path = c.path(&k, "x").unwrap();
    let good = std::fs::read(&path).unwrap();
    let load = || c.load::<Vec<u64>>(&k, "x", 1, |_| Ok(()));
    assert!(matches!(load(), Lookup::Hit(_)));
    // every single flipped byte is detected (header, checksum or payload)
    for i in (0..good.len()).step_by(7) {
        let mut v = good.clone();
        v[i] ^= 0x55;
        std::fs::write(&path, &v).unwrap();
        assert!(
            matches!(load(), Lookup::Corrupt(_)),
            "flipping byte {i} went unnoticed"
        );
    }
    // truncation at any point
    for n in [0, 5, 20, 50, good.len() - 1] {
        std::fs::write(&path, &good[..n]).unwrap();
        assert!(matches!(load(), Lookup::Corrupt(_)), "truncated to {n}");
    }
    // trailing garbage
    let mut v = good.clone();
    v.extend_from_slice(b"junk");
    std::fs::write(&path, &v).unwrap();
    assert!(matches!(load(), Lookup::Corrupt(_)));
    // a directory where the file should be
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(matches!(load(), Lookup::Corrupt(_)));
}

#[test]
fn writes_are_atomic_and_leave_no_temporary_files() {
    let d = tempfile::tempdir().unwrap();
    let c = Cache::new(d.path(), Codec::Json);
    let k = CacheKey::new(&"ab".repeat(32), "{}");
    for i in 0..20u32 {
        c.store(&k, "x", 1, &vec![i; 10]).unwrap();
    }
    let dir = c.path(&k, "x").unwrap().parent().unwrap().to_path_buf();
    let names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["x.rsc"], "{names:?}");
}

#[test]
fn cache_paths_cannot_escape_the_root() {
    let d = tempfile::tempdir().unwrap();
    let c = Cache::new(d.path(), Codec::Json);
    let bad = CacheKey {
        sha256: "../../etc".into(),
        config: "x".into(),
    };
    assert!(c.path(&bad, "x").is_err());
    let k = CacheKey::new(&"ab".repeat(32), "{}");
    for name in ["../x", "a/b", "", "a.b", "a b"] {
        assert!(c.path(&k, name).is_err(), "{name:?}");
    }
    assert!(c.clear(Some("../..")).is_err());
}

#[test]
fn a_corrupt_database_file_is_recomputed_and_reported() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    let cache = Cache::new(d.path(), Codec::Postcard);
    let mut a = Session::open(&fx, AnalysisConfig::default(), Some(cache.clone())).unwrap();
    let want = a.core().unwrap().functions.functions.len();
    assert!(
        a.timings
            .iter()
            .any(|t| t.stage == "functions+xrefs" && !t.from_cache)
    );
    // second session: served from the database
    let mut b = Session::open(&fx, AnalysisConfig::default(), Some(cache.clone())).unwrap();
    assert_eq!(b.core().unwrap().functions.functions.len(), want);
    assert!(
        b.timings
            .iter()
            .any(|t| t.stage == "functions+xrefs" && t.from_cache)
    );
    assert!(b.cache_problems.is_empty());
    // damage the stored file
    let key = CacheKey::new(
        b.bin.id.sha256.as_str(),
        &AnalysisConfig::default().canonical(),
    );
    let path = cache.path(&key, "core").unwrap();
    let mut bytes = std::fs::read(&path).unwrap();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xFF;
    std::fs::write(&path, bytes).unwrap();
    let mut c = Session::open(&fx, AnalysisConfig::default(), Some(cache.clone())).unwrap();
    assert_eq!(
        c.core().unwrap().functions.functions.len(),
        want,
        "recomputed, same answer"
    );
    assert!(
        c.timings
            .iter()
            .any(|t| t.stage == "functions+xrefs" && !t.from_cache)
    );
    assert_eq!(c.cache_problems.len(), 1, "{:?}", c.cache_problems);
    // and the file was repaired
    let mut e = Session::open(&fx, AnalysisConfig::default(), Some(cache)).unwrap();
    e.core().unwrap();
    assert!(e.cache_problems.is_empty());
}

#[test]
fn different_configurations_do_not_share_results() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    let cache = Cache::new(d.path(), Codec::Postcard);
    let with = AnalysisConfig::default();
    let without = AnalysisConfig {
        functions: rustone_functions::FunctionConfig { use_symbols: false },
    };
    let mut a = Session::open(&fx, with, Some(cache.clone())).unwrap();
    a.core().unwrap();
    let mut b = Session::open(&fx, without, Some(cache)).unwrap();
    b.core().unwrap();
    assert!(
        b.timings
            .iter()
            .any(|t| t.stage == "functions+xrefs" && !t.from_cache),
        "a new configuration is computed, not read from another's entry"
    );
}

#[test]
fn analysis_is_deterministic_and_the_database_bytes_are_reproducible() {
    let Some(fx) = fixture() else { return };
    let mut out = Vec::new();
    for _ in 0..2 {
        let d = tempfile::tempdir().unwrap();
        let cache = Cache::new(d.path(), Codec::Postcard);
        let mut s = Session::open(&fx, AnalysisConfig::default(), Some(cache.clone())).unwrap();
        s.ensure_rtti().unwrap();
        let key = CacheKey::new(
            s.bin.id.sha256.as_str(),
            &AnalysisConfig::default().canonical(),
        );
        out.push((
            std::fs::read(cache.path(&key, "core").unwrap()).unwrap(),
            std::fs::read(cache.path(&key, "rtti").unwrap()).unwrap(),
        ));
    }
    assert!(out[0].0 == out[1].0, "core data differs between two runs");
    assert!(out[0].1 == out[1].1, "rtti data differs between two runs");
}

#[test]
fn a_cached_core_is_validated_against_its_invariants() {
    let Some(fx) = fixture() else { return };
    let mut s = Session::open(&fx, AnalysisConfig::default(), None).unwrap();
    let core = s.core().unwrap();
    assert!(core.validate().is_ok());
    // round-trip through the real codec and re-validate
    let bytes = postcard::to_stdvec(core).unwrap();
    let back: CoreData = postcard::from_bytes(&bytes).unwrap();
    assert!(back.validate().is_ok());
    assert_eq!(back.xrefs, core.xrefs);
    let mut bad = back;
    bad.functions.functions.swap(0, 1);
    assert!(bad.validate().is_err());
}

// ------------------------------------------------------------------ commands

#[test]
fn binary_commands_produce_text_and_json() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    let info = run(&["binary", "info", s(&fx)], d.path());
    assert!(info.text.contains("sha256") && info.text.contains("PIE"));
    assert_eq!(info.json["header"]["pie"], true);
    assert_eq!(info.json["sha256"].as_str().unwrap().len(), 64);

    let secs = run(&["binary", "sections", s(&fx)], d.path());
    assert!(secs.text.contains(".text") && secs.json["sections"].as_array().unwrap().len() > 10);

    let fns = run(
        &["binary", "functions", "--class", "confirmed", s(&fx)],
        d.path(),
    );
    assert!(fns.json["total"].as_u64().unwrap() > 5);
    let limited = run(&["--limit", "3", "binary", "functions", s(&fx)], d.path());
    assert_eq!(limited.json["functions"].as_array().unwrap().len(), 3);
    assert!(limited.text.contains("shown"), "a cut listing says so");
    let all = run(&["--limit", "0", "binary", "functions", s(&fx)], d.path());
    assert!(all.json["functions"].as_array().unwrap().len() > 3);

    let st = run(
        &["binary", "strings", "--contains", "lone-marker", s(&fx)],
        d.path(),
    );
    assert_eq!(st.json["total"], 1);
    let addr = st.json["strings"][0]["address"].as_u64().unwrap();

    let xr = run(
        &["binary", "xrefs", "--string", "lone-marker-c0de-77", s(&fx)],
        d.path(),
    );
    assert_eq!(
        xr.json["functions"].as_array().unwrap().len(),
        1,
        "{}",
        xr.text
    );
    let func = xr.json["functions"][0].as_u64().unwrap();
    let by_addr = run(
        &[
            "binary",
            "xrefs",
            "--address",
            &format!("{addr:#x}"),
            s(&fx),
        ],
        d.path(),
    );
    assert_eq!(by_addr.json["total"], 1);
    let none = run(
        &[
            "binary",
            "xrefs",
            "--string",
            "no such string anywhere",
            s(&fx),
        ],
        d.path(),
    );
    assert!(none.text.contains("does not occur"));

    let dis = run(
        &[
            "binary",
            "disasm",
            "--address",
            &format!("{func:#x}"),
            "--count",
            "4",
            s(&fx),
        ],
        d.path(),
    );
    assert_eq!(dis.json["instructions"].as_array().unwrap().len(), 4);
    let dfn = run(
        &[
            "binary",
            "disasm",
            "--address",
            &format!("{func:#x}"),
            "--function",
            s(&fx),
        ],
        d.path(),
    );
    assert!(dfn.text.contains("ret"), "{}", dfn.text);

    let rtti = run(&["binary", "rtti", "--name", "Widget", s(&fx)], d.path());
    assert!(
        rtti.text.contains("MultipleInheritance")
            && rtti.text.contains("base Shape")
            && rtti.text.contains("base Named"),
        "{}",
        rtti.text
    );
    let pr = run(&["binary", "rtti", "--priority", s(&fx)], d.path());
    assert!(
        pr.text.contains("NOT FOUND"),
        "none of the game classes exist in the fixture: {}",
        pr.text
    );
    let vt = run(
        &["binary", "vtables", "--name", "Widget", "--slots", s(&fx)],
        d.path(),
    );
    assert!(
        vt.text.contains("primary") && vt.text.contains("secondary") && vt.text.contains("thunk"),
        "{}",
        vt.text
    );
}

#[test]
fn bad_input_is_an_error_not_a_panic() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    let try_run = |args: &[&str]| commands::run(&cli(args, d.path()));
    assert!(try_run(&["binary", "info", "/no/such/file"]).is_err());
    assert!(try_run(&["binary", "disasm", "--address", "zzz", s(&fx)]).is_err());
    assert!(try_run(&["binary", "disasm", "--address", "0xdeadbeef0000", s(&fx)]).is_err());
    assert!(
        try_run(&["binary", "xrefs", s(&fx)]).is_err(),
        "needs --string or --address"
    );
    assert!(try_run(&["symbols", "explain", "--symbol", "ghost", s(&fx)]).is_err());
    let text = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(
        text.path(),
        "this is not an ELF file at all, just text, long enough to have a header",
    )
    .unwrap();
    assert!(try_run(&["binary", "info", s(text.path())]).is_err());
    assert!(
        Cli::try_parse_from([
            "rustone",
            "binary",
            "xrefs",
            "--string",
            "a",
            "--address",
            "1",
            "x"
        ])
        .is_err(),
        "conflicting options"
    );
    assert!(try_run(&["analyze", s(&fx), "--registry", "/no/such/registry"]).is_err());
}

const KNOWLEDGE: &str = r#"
[[symbols]]
id = "pick"
name = "pick"
[symbols.discovery]
strings = ["pick-first-marker-31aa", "pick-second-marker-9be0"]

[[symbols]]
id = "pick_lax"
name = "pick"
[symbols.discovery]
strings = ["pick-first-marker-31aa", "pick-second-marker-9be0"]
[symbols.validation]
min_evidence_families = 1

[[symbols]]
id = "lone"
name = "lone"
[symbols.discovery]
strings = ["lone-marker-c0de-77"]

[[symbols]]
id = "dup"
name = "dup"
[symbols.discovery]
strings = ["shared-marker-aa11"]
"#;

#[test]
fn symbols_commands_resolve_explain_and_verify() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    let k = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(k.path(), KNOWLEDGE).unwrap();
    let args = |cmd: &[&'static str]| -> Vec<String> {
        let mut v: Vec<String> = cmd.iter().map(|s| (*s).to_string()).collect();
        v.extend([
            "--no-builtin-knowledge".into(),
            "--knowledge".into(),
            s(k.path()).into(),
            s(&fx).into(),
        ]);
        v
    };
    let go = |cmd: &[&'static str]| {
        let a = args(cmd);
        let r: Vec<&str> = a.iter().map(String::as_str).collect();
        run(&r, d.path())
    };
    let scan = go(&["symbols", "scan"]);
    let by = |id: &str| {
        scan.json["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap()
            .clone()
    };
    assert_eq!(
        by("pick")["status"],
        "candidate",
        "two strings are one kind of observation"
    );
    assert_eq!(
        by("pick_lax")["status"],
        "static_verified",
        "the same evidence passes when the definition accepts one kind"
    );
    assert_eq!(by("lone")["status"], "candidate");
    assert_eq!(by("dup")["status"], "ambiguous");
    assert!(by("dup")["address"].is_null());
    let list = go(&["symbols", "list", "--status", "candidate"]);
    assert!(
        list.text.contains("lone") && !list.text.contains("pick_lax") && !list.text.contains("dup"),
        "{}",
        list.text
    );
    let ex = go(&["symbols", "explain", "--symbol", "pick_lax"]);
    assert!(
        ex.text.contains("static_verified")
            && ex.text.contains("StringReference")
            && ex.text.contains("unverified")
    );
    let ver = go(&["symbols", "verify"]);
    assert_eq!(ver.status, 0, "{}", ver.text);
    assert!(ver.text.contains("reproducible") && ver.text.contains("never runtime verified"));
    let au = go(&["symbols", "audit"]);
    assert_eq!(au.status, 0, "{}", au.text);
    let a = au.json["audit"].as_array().unwrap();
    let lax = a.iter().find(|x| x["id"] == "pick_lax").unwrap();
    assert_eq!(
        (lax["independent"].as_u64(), lax["families"].as_u64()),
        (Some(2), Some(1))
    );
    let dup = a.iter().find(|x| x["id"] == "dup").unwrap();
    assert_eq!(dup["status"], "ambiguous");
    assert!(dup["candidates"].as_u64().unwrap() >= 2);
}

#[test]
fn builtin_knowledge_alone_works_and_flags_are_validated() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    // the built-in knowledge is about the game; on a fixture everything is unresolved — not an error
    let r = run(&["symbols", "scan", s(&fx)], d.path());
    // `main` exists in every glibc program and is recovered from the entry stub; nothing else in the
    // built-in knowledge is about this program
    let st: Vec<(String, String)> = r.json["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| {
            (
                x["id"].as_str().unwrap().to_string(),
                x["status"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    assert!(
        st.iter().all(|(id, s)| s == "unresolved" || id == "main"),
        "{st:?}"
    );
    assert!(
        st.iter()
            .any(|(id, s)| id == "main" && s == "static_verified"),
        "{st:?}"
    );
    assert!(
        commands::run(&cli(
            &["symbols", "scan", "--no-builtin-knowledge", s(&fx)],
            d.path()
        ))
        .is_err()
    );
}

// ------------------------------------------------------------------ Bedrock Data

fn sample_manifest_for(sha: &str, size: u64, build_id: &str) -> Value {
    let mut v: Value = serde_json::from_str(include_str!("../../../fixtures/registry-sample/builds/dba89ef48dfd54b26ecaaff2554bfb0f06008a37a1645285c42d2fd62f409887.json")).unwrap();
    v["identity"]["executable_sha256"] = json!(sha);
    v["executable"]["sha256"] = json!(sha);
    v["executable"]["size"] = json!(size);
    v["identity"]["build_id"] = json!(build_id);
    v
}

fn event_for(sha: &str, requirement: &str, digit: char) -> Value {
    json!({
        "schema_version": 1, "id": format!("evt_{}", digit.to_string().repeat(32)), "event": "analysis_required", "observed_at": "2026-12-06T16:42:40Z",
        "build": { "version": "1.27.0.20", "channel": "preview", "platform": "linux", "architecture": "x86_64", "executable_sha256": sha },
        "previous_build": { "version": "1.26.66.1", "channel": "release", "platform": "linux", "architecture": "x86_64", "executable_sha256": "dba89ef48dfd54b26ecaaff2554bfb0f06008a37a1645285c42d2fd62f409887" },
        "source": { "id": "bedrock-data-impact", "url": null }, "evidence": [], "changes": ["code_changed"],
        "analysis": { "requirement": requirement, "reasons": ["executable_code_changed"], "rule": "content_region_changed", "engine_version": "impact-rules/1" },
    })
}

fn make_registry(root: &Path, layout: u32, manifest: Option<&Value>, events: &[Value]) {
    let mut idx: Value =
        serde_json::from_str(include_str!("../../../fixtures/registry-sample/index.json")).unwrap();
    idx["schema_version"] = json!(layout);
    std::fs::write(root.join("index.json"), idx.to_string()).unwrap();
    std::fs::create_dir_all(root.join("builds")).unwrap();
    if let Some(m) = manifest {
        std::fs::write(
            root.join("builds").join(format!(
                "{}.json",
                m["executable"]["sha256"].as_str().unwrap()
            )),
            m.to_string(),
        )
        .unwrap();
    }
    if !events.is_empty() {
        std::fs::create_dir_all(root.join("events")).unwrap();
        for e in events {
            std::fs::write(
                root.join("events")
                    .join(format!("{}.json", e["id"].as_str().unwrap())),
                e.to_string(),
            )
            .unwrap();
        }
    }
}

#[test]
fn analyze_cross_checks_the_registry_and_follows_event_plans() {
    let Some(fx) = fixture() else { return };
    let cache = tempfile::tempdir().unwrap();
    let info = run(&["binary", "info", s(&fx)], cache.path()).json;
    let (sha, size, bid) = (
        info["sha256"].as_str().unwrap().to_string(),
        info["size"].as_u64().unwrap(),
        info["build_id"].as_str().unwrap_or("").to_string(),
    );
    let manifest = sample_manifest_for(&sha, size, &bid);

    // layout 1, recorded, consistent
    let reg = tempfile::tempdir().unwrap();
    make_registry(reg.path(), 1, Some(&manifest), &[]);
    let r = run(
        &["analyze", s(&fx), "--registry", s(reg.path())],
        cache.path(),
    );
    assert_eq!(r.status, 0, "{}", r.text);
    assert_eq!(r.json["bedrock"]["recorded"], true);
    assert!(r.text.contains("manifest check") && r.text.contains("sha256 pass"));
    assert!(r.json["functions"]["confirmed"].as_u64().unwrap() > 0);
    assert!(!r.json["symbols"].is_null());

    // the manifest disagrees with the file (wrong size) -> failure status, still reported
    let reg2 = tempfile::tempdir().unwrap();
    make_registry(
        reg2.path(),
        1,
        Some(&sample_manifest_for(&sha, size + 1, &bid)),
        &[],
    );
    let r = run(
        &["analyze", s(&fx), "--registry", s(reg2.path())],
        cache.path(),
    );
    assert_eq!(r.status, 2);
    assert!(r.text.contains("does NOT match"), "{}", r.text);

    // not recorded: a note, not a failure
    let reg3 = tempfile::tempdir().unwrap();
    make_registry(reg3.path(), 1, None, &[]);
    let r = run(
        &["analyze", s(&fx), "--registry", s(reg3.path())],
        cache.path(),
    );
    assert_eq!(r.status, 0);
    assert!(
        r.text.contains("NOT recorded") || r.text.contains("no record"),
        "{}",
        r.text
    );

    // layout 2 with events: the plan is followed
    for (req, ran) in [
        ("not_required", false),
        ("metadata_review", false),
        ("manual_review", false),
        ("symbol_revalidation", true),
        ("structural_reanalysis", true),
        ("full_reanalysis", true),
    ] {
        let reg = tempfile::tempdir().unwrap();
        make_registry(reg.path(), 2, Some(&manifest), &[event_for(&sha, req, 'a')]);
        let r = run(
            &["analyze", s(&fx), "--registry", s(reg.path())],
            cache.path(),
        );
        assert_eq!(
            !r.json["stages"].as_array().unwrap().is_empty(),
            ran,
            "{req}: {}",
            r.text
        );
        if !ran {
            assert!(r.json["symbols"].is_null(), "{req}: nothing may run");
        }
    }
    // structural reanalysis includes RTTI, symbol revalidation does not need it for these rules
    let reg = tempfile::tempdir().unwrap();
    make_registry(
        reg.path(),
        2,
        Some(&manifest),
        &[event_for(&sha, "structural_reanalysis", 'b')],
    );
    let r = run(
        &["analyze", s(&fx), "--registry", s(reg.path())],
        cache.path(),
    );
    assert!(!r.json["rtti"].is_null());
    let reg = tempfile::tempdir().unwrap();
    make_registry(
        reg.path(),
        2,
        Some(&manifest),
        &[event_for(&sha, "symbol_revalidation", 'c')],
    );
    let r = run(
        &[
            "analyze",
            s(&fx),
            "--registry",
            s(reg.path()),
            "--no-builtin-knowledge",
            "--knowledge",
            &{
                let p = cache.path().join("k.toml");
                std::fs::write(&p, KNOWLEDGE).unwrap();
                p.to_string_lossy().into_owned()
            },
        ],
        cache.path(),
    );
    assert!(
        r.json["rtti"].is_null(),
        "the rules need no RTTI, so symbol revalidation skips it"
    );
}

#[test]
fn analyze_writes_a_json_report() {
    let Some(fx) = fixture() else { return };
    let cache = tempfile::tempdir().unwrap();
    let out = cache.path().join("report.json");
    run(&["analyze", s(&fx), "--out", s(&out)], cache.path());
    let v: Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(v["tool"]["name"], "rustone");
    assert_eq!(v["executable"]["sha256"].as_str().unwrap().len(), 64);
    assert!(v["peak_rss_bytes"].as_u64().unwrap_or(1) > 0);
}

#[test]
fn events_consume_validates_and_describes_plans() {
    let d = tempfile::tempdir().unwrap();
    let f = d.path().join("events.jsonl");
    let (a, b) = (
        event_for(&"8e".repeat(32), "symbol_revalidation", 'a'),
        event_for(&"8e".repeat(32), "full_reanalysis", 'b'),
    );
    std::fs::write(&f, format!("{a}\n{b}\n{a}\n")).unwrap();
    let r = run(&["events", "consume", s(&f)], d.path());
    assert_eq!(r.json["total"], 2, "duplicates collapse");
    assert!(
        r.text.contains("SymbolRevalidation")
            && r.text.contains("no analysis data is carried over"),
        "{}",
        r.text
    );
    // an invalid event is an error naming the problem
    let mut bad = a.clone();
    bad["schema_version"] = json!(9);
    std::fs::write(&f, bad.to_string()).unwrap();
    assert!(
        commands::run(&cli(&["events", "consume", s(&f)], d.path()))
            .unwrap_err()
            .to_string()
            .contains("not supported")
    );
    // with a registry, unknown builds are called out
    let reg = tempfile::tempdir().unwrap();
    make_registry(reg.path(), 2, None, &[]);
    std::fs::write(&f, a.to_string()).unwrap();
    let r = run(
        &["events", "consume", s(&f), "--registry", s(reg.path())],
        d.path(),
    );
    assert!(r.text.contains("NOT in registry"), "{}", r.text);
}

#[test]
fn cache_commands_report_and_clear() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    assert!(run(&["cache", "stats"], d.path()).text.contains("(empty)"));
    run(&["analyze", s(&fx)], d.path());
    let st = run(&["cache", "stats"], d.path());
    assert_eq!(st.json["executables"].as_array().unwrap().len(), 1);
    assert!(st.json["total_bytes"].as_u64().unwrap() > 0);
    let sha = st.json["executables"][0]["sha256"]
        .as_str()
        .unwrap()
        .to_string();
    let r = run(&["cache", "clear", "--executable", &sha], d.path());
    assert!(r.json["freed_bytes"].as_u64().unwrap() > 0);
    assert_eq!(
        run(&["cache", "stats"], d.path()).json["executables"]
            .as_array()
            .unwrap()
            .len(),
        0
    );
    run(&["analyze", s(&fx)], d.path());
    run(&["cache", "clear"], d.path());
    assert!(run(&["cache", "stats"], d.path()).text.contains("(empty)"));
    // --no-cache really writes nothing
    run(&["--no-cache", "analyze", s(&fx)], d.path());
    assert!(run(&["cache", "stats"], d.path()).text.contains("(empty)"));
    assert!(
        commands::run(&cli(
            &["cache", "clear", "--executable", "nothex"],
            d.path()
        ))
        .is_err()
    );
}

// ------------------------------------------------------------------ database audit

fn sha_of(c: char) -> String {
    c.to_string().repeat(64)
}

#[test]
fn a_file_moved_to_another_executables_directory_is_not_accepted() {
    let d = tempfile::tempdir().unwrap();
    let c = Cache::new(d.path(), Codec::Postcard);
    let (ka, kb) = (
        CacheKey::new(&sha_of('a'), "{}"),
        CacheKey::new(&sha_of('b'), "{}"),
    );
    c.store(&ka, "x", 1, &vec![1u32, 2, 3]).unwrap();
    let (pa, pb) = (c.path(&ka, "x").unwrap(), c.path(&kb, "x").unwrap());
    std::fs::create_dir_all(pb.parent().unwrap()).unwrap();
    std::fs::copy(&pa, &pb).unwrap();
    assert!(
        matches!(c.load::<Vec<u32>>(&kb, "x", 1, |_| Ok(())), Lookup::Corrupt(m) if m.contains("another executable"))
    );
    // the original is untouched
    assert!(matches!(
        c.load::<Vec<u32>>(&ka, "x", 1, |_| Ok(())),
        Lookup::Hit(_)
    ));
}

#[test]
fn builds_of_the_engine_do_not_read_each_others_entries() {
    let d = tempfile::tempdir().unwrap();
    let k = CacheKey::new(&sha_of('a'), "{}");
    let old = Cache::new(d.path(), Codec::Postcard).with_engine("0.0.1+aaaaaaaaaa");
    let new = Cache::new(d.path(), Codec::Postcard).with_engine("0.0.1+bbbbbbbbbb");
    old.store(&k, "x", 1, &vec![9u8]).unwrap();
    assert!(
        matches!(new.load::<Vec<u8>>(&k, "x", 1, |_| Ok(())), Lookup::Miss),
        "same package version, different sources: not shared"
    );
    assert!(matches!(
        old.load::<Vec<u8>>(&k, "x", 1, |_| Ok(())),
        Lookup::Hit(_)
    ));
    // and the engine id of this build includes a source digest, not just the package version
    assert!(
        crate::ENGINE_ID.contains('+') && crate::ENGINE_ID.len() > crate::ENGINE_VERSION.len() + 2,
        "{}",
        crate::ENGINE_ID
    );
}

#[test]
fn old_formats_other_schemas_and_oversized_files_are_refused() {
    let d = tempfile::tempdir().unwrap();
    let c = Cache::new(d.path(), Codec::Json);
    let k = CacheKey::new(&sha_of('a'), "{}");
    c.store(&k, "x", 1, &vec![1u32]).unwrap();
    let path = c.path(&k, "x").unwrap();
    let good = std::fs::read(&path).unwrap();
    let load = || c.load::<Vec<u32>>(&k, "x", 1, |_| Ok(()));
    let mut v = good.clone();
    v[8] = 1; // previous format version
    std::fs::write(&path, &v).unwrap();
    assert!(matches!(load(), Lookup::Corrupt(m) if m.contains("format")));
    let mut v = good.clone();
    v[11] ^= 1; // schema
    std::fs::write(&path, &v).unwrap();
    assert!(matches!(load(), Lookup::Corrupt(m) if m.contains("schema")));
    // a header that claims a huge payload is rejected by comparing with the real size
    let mut v = good.clone();
    v[79..87].copy_from_slice(&u64::MAX.to_le_bytes());
    std::fs::write(&path, &v).unwrap();
    assert!(matches!(load(), Lookup::Corrupt(m) if m.contains("truncated")));
    // a file larger than any the engine writes is not even read
    let f = std::fs::File::create(&path).unwrap();
    f.set_len(crate::cache::MAX_FILE + 1).unwrap();
    drop(f);
    assert!(matches!(load(), Lookup::Corrupt(m) if m.contains("not read")));
}

#[test]
fn an_interrupted_write_leaves_the_previous_entry_or_none_and_is_reported() {
    let d = tempfile::tempdir().unwrap();
    let c = Cache::new(d.path(), Codec::Postcard);
    let k = CacheKey::new(&sha_of('c'), "{}");
    let path = c.path(&k, "x").unwrap();
    // no previous entry, writer died after writing half of the temporary file
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    c.store(&k, "seed", 1, &vec![5u32; 1000]).unwrap();
    let seed = std::fs::read(c.path(&k, "seed").unwrap()).unwrap();
    std::fs::write(
        path.parent().unwrap().join(".tmp-99999-0"),
        &seed[..seed.len() / 2],
    )
    .unwrap();
    assert!(
        matches!(c.load::<Vec<u32>>(&k, "x", 1, |_| Ok(())), Lookup::Miss),
        "a partial temporary file is not an entry"
    );
    let st = c.stats().unwrap();
    assert_eq!(st.stale_temp_files, 1);
    assert_eq!(
        st.total_files, 1,
        "the temporary file is not counted as data"
    );
    // with a previous entry, a crash before the rename leaves it readable
    c.store(&k, "x", 1, &vec![1u32; 10]).unwrap();
    std::fs::write(
        path.parent().unwrap().join(".tmp-99999-1"),
        b"RSTNCACH-half",
    )
    .unwrap();
    assert!(matches!(c.load::<Vec<u32>>(&k, "x", 1, |_| Ok(())), Lookup::Hit(v) if v == [1; 10]));
    // later writes succeed regardless of the leftovers
    c.store(&k, "x", 1, &vec![2u32; 10]).unwrap();
    assert!(matches!(c.load::<Vec<u32>>(&k, "x", 1, |_| Ok(())), Lookup::Hit(v) if v == [2; 10]));
}

#[test]
fn concurrent_writers_and_readers_never_see_a_damaged_entry() {
    let d = tempfile::tempdir().unwrap();
    let k = CacheKey::new(&sha_of('d'), "{}");
    let payload: Vec<u64> = (0..50_000).collect();
    let stop = std::sync::atomic::AtomicBool::new(false);
    let corrupt = std::sync::atomic::AtomicUsize::new(0);
    let hits = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|s| {
        for _ in 0..4 {
            s.spawn(|| {
                let c = Cache::new(d.path(), Codec::Postcard);
                for _ in 0..40 {
                    c.store(&k, "x", 1, &payload).unwrap();
                }
            });
        }
        for _ in 0..4 {
            s.spawn(|| {
                let c = Cache::new(d.path(), Codec::Postcard);
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    match c.load::<Vec<u64>>(&k, "x", 1, |v| {
                        if v.len() == 50_000 {
                            Ok(())
                        } else {
                            Err("short".into())
                        }
                    }) {
                        Lookup::Corrupt(_) => {
                            corrupt.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Lookup::Hit(_) => {
                            hits.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Lookup::Miss => {}
                    }
                }
            });
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        // writers finish on their own; stop readers once the scope's writers are done
        s.spawn(|| {
            std::thread::sleep(std::time::Duration::from_millis(1500));
            stop.store(true, std::sync::atomic::Ordering::Relaxed);
        });
    });
    assert_eq!(
        corrupt.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "a reader saw a half-written or damaged entry"
    );
    assert!(hits.load(std::sync::atomic::Ordering::Relaxed) > 0);
    let st = Cache::new(d.path(), Codec::Postcard).stats().unwrap();
    assert_eq!(
        st.stale_temp_files, 0,
        "no temporary file may outlive its writer"
    );
}

#[test]
fn a_tampered_symbol_report_is_never_used_as_a_source_of_verified_symbols() {
    let Some(fx) = fixture() else { return };
    let d = tempfile::tempdir().unwrap();
    let cache = Cache::new(d.path(), Codec::Postcard);
    let k = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(k.path(), KNOWLEDGE).unwrap();
    let kargs = crate::cli::KnowledgeArgs {
        knowledge: vec![k.path().to_path_buf()],
        no_builtin_knowledge: true,
    };
    let defs = commands::load_knowledge(&kargs).unwrap();
    let mut s = Session::open(&fx, AnalysisConfig::default(), Some(cache.clone())).unwrap();
    let mut report = s.symbols(&defs, true).unwrap();
    let lone = report.results.iter().position(|r| r.id == "lone").unwrap();
    assert_eq!(
        report.results[lone].status,
        rustone_symbols::SymbolStatus::Candidate
    );
    // promote a candidate to verified without evidence, and store it as if it were genuine
    report.results[lone].status = rustone_symbols::SymbolStatus::StaticVerified;
    let key = CacheKey::new(
        s.bin.id.sha256.as_str(),
        &AnalysisConfig::default().canonical(),
    );
    let name = format!("symbols-{}", crate::pipeline::knowledge_digest(&defs));
    cache.store(&key, &name, 4, &report).unwrap();
    let mut s2 = Session::open(&fx, AnalysisConfig::default(), Some(cache.clone())).unwrap();
    let again = s2.symbols(&defs, true).unwrap();
    assert_eq!(
        again.results[lone].status,
        rustone_symbols::SymbolStatus::Candidate,
        "recomputed, not trusted"
    );
    assert!(
        s2.cache_problems.iter().any(|p| p.contains("audit failed")),
        "{:?}",
        s2.cache_problems
    );
    // a report that claims a runtime-verified symbol is refused outright
    report.results[lone].status = rustone_symbols::SymbolStatus::RuntimeVerified;
    cache.store(&key, &name, 4, &report).unwrap();
    let mut s3 = Session::open(&fx, AnalysisConfig::default(), Some(cache)).unwrap();
    let r3 = s3.symbols(&defs, true).unwrap();
    assert_eq!(r3.count(rustone_symbols::SymbolStatus::RuntimeVerified), 0);
    assert!(
        s3.cache_problems
            .iter()
            .any(|p| p.contains("runtime-verified")),
        "{:?}",
        s3.cache_problems
    );
}

#[test]
fn cached_core_data_from_another_executable_is_rejected_by_content() {
    let Some(fx) = fixture() else { return };
    let Some(other) =
        rustone_core::testing::build(&Variant::new("plain.c", &["-O1"])).map(|b| b.stripped)
    else {
        return;
    };
    let d = tempfile::tempdir().unwrap();
    let cache = Cache::new(d.path(), Codec::Postcard);
    let mut a = Session::open(&fx, AnalysisConfig::default(), Some(cache.clone())).unwrap();
    a.ensure_core().unwrap();
    // plant the fixture's (validly framed) data under the other executable's key
    let b = Session::open(&other, AnalysisConfig::default(), None).unwrap();
    let cfg = AnalysisConfig::default().canonical();
    let ka = CacheKey::new(a.bin.id.sha256.as_str(), &cfg);
    let kb = CacheKey::new(b.bin.id.sha256.as_str(), &cfg);
    let core = a.core_data().unwrap();
    cache.store(&kb, "core", 2, core).unwrap();
    let _ = ka;
    let mut b2 = Session::open(&other, AnalysisConfig::default(), Some(cache)).unwrap();
    b2.ensure_core().unwrap();
    assert_eq!(b2.cache_problems.len(), 1, "{:?}", b2.cache_problems);
    assert!(
        b2.cache_problems[0].contains("outside")
            || b2.cache_problems[0].contains("not in executable"),
        "{:?}",
        b2.cache_problems
    );
    assert!(
        b2.timings
            .iter()
            .any(|t| t.stage == "functions+xrefs" && !t.from_cache)
    );
}
