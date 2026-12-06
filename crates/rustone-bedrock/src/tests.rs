use rustone_binary::{Binary, testing::MiniElf};
use serde_json::{Value, json};

use crate::*;

const SAMPLE_MANIFEST: &str = include_str!(
    "../../../fixtures/registry-sample/builds/dba89ef48dfd54b26ecaaff2554bfb0f06008a37a1645285c42d2fd62f409887.json"
);
const SAMPLE_INDEX: &str = include_str!("../../../fixtures/registry-sample/index.json");
const SHA_A: &str = "dba89ef48dfd54b26ecaaff2554bfb0f06008a37a1645285c42d2fd62f409887";
const SHA_B: &str = "8e126a05a241919219c91bd3d917c2cc500ebf072d7888cfc88dd2c3658ff5db";

fn manifest_for(bin: &Binary) -> Value {
    let mut v: Value = serde_json::from_str(SAMPLE_MANIFEST).unwrap();
    v["identity"]["executable_sha256"] = json!(bin.id.sha256.as_str());
    v["executable"]["sha256"] = json!(bin.id.sha256.as_str());
    v["executable"]["size"] = json!(bin.id.size);
    v["identity"]["build_id"] = json!(bin.id.build_id.clone().unwrap_or_default());
    v
}

fn bin() -> Binary {
    Binary::from_bytes(
        MiniElf {
            build_id: Some(vec![0xAB; 20]),
            ..MiniElf::default()
        }
        .build(),
    )
    .unwrap()
}

fn event(kind: &str, requirement: Option<&str>, id_digit: char) -> Value {
    json!({
        "schema_version": 1,
        "id": format!("evt_{}", id_digit.to_string().repeat(32)),
        "event": kind,
        "observed_at": "2026-12-06T16:42:40Z",
        "build": { "version": "1.27.0.20", "channel": "preview", "platform": "linux", "architecture": "x86_64", "executable_sha256": SHA_B },
        "previous_build": { "version": "1.26.66.1", "channel": "release", "platform": "linux", "architecture": "x86_64", "executable_sha256": SHA_A },
        "source": { "id": "bedrock-data-impact", "url": null },
        "evidence": [ { "kind": "content_region_changed", "detail": "code", "old": "e2a0", "new": "ad52" } ],
        "changes": ["code_changed"],
        "analysis": requirement.map(|r| json!({ "requirement": r, "reasons": ["executable_code_changed"], "rule": "content_region_changed", "engine_version": "impact-rules/1" })),
    })
}

fn registry(layout: u32, with_manifest: Option<&Value>) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let mut idx: Value = serde_json::from_str(SAMPLE_INDEX).unwrap();
    idx["schema_version"] = json!(layout);
    std::fs::write(d.path().join("index.json"), idx.to_string()).unwrap();
    std::fs::create_dir_all(d.path().join("builds")).unwrap();
    if let Some(m) = with_manifest {
        let sha = m["executable"]["sha256"].as_str().unwrap();
        std::fs::write(
            d.path().join("builds").join(format!("{sha}.json")),
            m.to_string(),
        )
        .unwrap();
    }
    d
}

#[test]
fn the_published_sample_manifest_is_valid_against_the_vendored_schema() {
    let v: Value = serde_json::from_str(SAMPLE_MANIFEST).unwrap();
    let m = BuildManifest::from_value(v).unwrap();
    assert_eq!(
        (
            m.sha256(),
            m.identity.version.as_str(),
            m.identity.platform.as_str()
        ),
        (SHA_A, "1.26.66.1", "linux")
    );
    assert_eq!(
        m.signature.status, "unsigned",
        "the signature status is reported as recorded, not verified"
    );
}

#[test]
fn manifests_that_break_the_schema_or_contradict_themselves_are_rejected() {
    let mut v: Value = serde_json::from_str(SAMPLE_MANIFEST).unwrap();
    v["executable"]["sha256"] = json!("not-a-hash");
    assert!(matches!(
        BuildManifest::from_value(v),
        Err(rustone_core::Error::Schema(_))
    ));
    let mut v: Value = serde_json::from_str(SAMPLE_MANIFEST).unwrap();
    v["executable"]["sha256"] = json!(SHA_B);
    assert!(
        BuildManifest::from_value(v)
            .unwrap_err()
            .to_string()
            .contains("inconsistent")
    );
    let mut v: Value = serde_json::from_str(SAMPLE_MANIFEST).unwrap();
    v["surprise"] = json!(1);
    assert!(
        BuildManifest::from_value(v).is_err(),
        "the schema is closed"
    );
    let mut v: Value = serde_json::from_str(SAMPLE_MANIFEST).unwrap();
    v["schema_version"] = json!(2);
    assert!(BuildManifest::from_value(v).is_err());
}

#[test]
fn verification_accepts_the_matching_executable_and_names_every_mismatch() {
    let b = bin();
    let m = BuildManifest::from_value(manifest_for(&b)).unwrap();
    let ok = verify_executable(&m, &b);
    assert!(ok.ok(), "{ok:?}");
    assert!(
        ok.checks
            .iter()
            .any(|c| c.name == "build_id" && c.outcome == CheckOutcome::Pass)
    );

    // another binary: different hash and size
    let other = Binary::from_bytes(
        MiniElf {
            text: vec![0x90; 64],
            ..MiniElf::default()
        }
        .build(),
    )
    .unwrap();
    let bad = verify_executable(&m, &other);
    assert!(!bad.ok());
    let names: Vec<_> = bad.failures().iter().map(|c| c.name.as_str()).collect();
    assert!(
        names.contains(&"sha256") && names.contains(&"size"),
        "{names:?}"
    );

    // same bytes, wrong Build ID in the manifest: identity holds but the cross-check fails
    let mut v = manifest_for(&b);
    v["identity"]["build_id"] = json!("00".repeat(20));
    let m = BuildManifest::from_value(v).unwrap();
    let r = verify_executable(&m, &b);
    assert!(!r.ok());
    assert_eq!(r.failures().len(), 1);
    assert_eq!(r.failures()[0].name, "build_id");

    // no Build ID in the manifest: skipped, not failed
    let mut v = manifest_for(&b);
    v["identity"]["build_id"] = json!("");
    let r = verify_executable(&BuildManifest::from_value(v).unwrap(), &b);
    assert!(r.ok());
    assert!(
        r.checks
            .iter()
            .any(|c| c.name == "build_id" && c.outcome == CheckOutcome::Skipped)
    );
}

#[test]
fn registry_layouts_one_and_two_are_read_and_others_refused() {
    let b = bin();
    let m = manifest_for(&b);
    for layout in [1, 2] {
        let d = registry(layout, Some(&m));
        let r = Registry::open(d.path()).unwrap();
        assert_eq!(r.layout(), layout);
        let got = r.build(b.id.sha256.as_str()).unwrap().expect("recorded");
        assert_eq!(got.sha256(), b.id.sha256.as_str());
        assert!(
            r.build(SHA_B).unwrap().is_none(),
            "unknown build is None, not an error"
        );
        let (all, bad) = r.builds().unwrap();
        assert_eq!((all.len(), bad.len()), (1, 0));
    }
    let d = registry(3, None);
    assert!(matches!(
        Registry::open(d.path()),
        Err(rustone_core::Error::Unsupported(_))
    ));
    let d = tempfile::tempdir().unwrap();
    assert!(Registry::open(d.path()).is_err(), "no index.json");
    std::fs::write(
        d.path().join("index.json"),
        r#"{"format":"something-else","schema_version":1}"#,
    )
    .unwrap();
    assert!(
        Registry::open(d.path())
            .unwrap_err()
            .to_string()
            .contains("not a rustone-bedrock-data-registry")
    );
}

#[test]
fn registry_lookups_cannot_escape_the_directory_or_be_fooled_by_file_names() {
    let b = bin();
    let m = manifest_for(&b);
    let d = registry(1, Some(&m));
    let r = Registry::open(d.path()).unwrap();
    assert!(
        r.build("../index").is_err(),
        "not a hash: refused before touching the file system"
    );
    assert!(r.build("ABCDEF").is_err());
    // a manifest filed under the wrong hash
    let wrong = d.path().join("builds").join(format!("{SHA_B}.json"));
    std::fs::write(&wrong, m.to_string()).unwrap();
    assert!(
        r.build(SHA_B)
            .unwrap_err()
            .to_string()
            .contains("not the one its file name says")
    );
    // a corrupt file is reported by `builds()` next to the good ones
    std::fs::write(d.path().join("builds").join("junk.json"), "{ nope").unwrap();
    let (good, bad) = r.builds().unwrap();
    assert!(good.len() == 1 && bad.len() == 2, "{bad:?}");
}

#[test]
fn events_are_validated_deduplicated_and_ordered() {
    let a = event("analysis_required", Some("symbol_revalidation"), 'a');
    let b = event("build_discovered", None, 'b');
    let text = format!("{}\n{}\n{}\n", a, b, a); // `a` twice, identical
    let evs = parse_events(&text).unwrap();
    assert_eq!(evs.len(), 2, "re-exporting is idempotent");
    assert_eq!(evs[0].event, EventKind::AnalysisRequired);
    assert_eq!(
        evs[0].requirement(),
        Some(AnalysisRequirement::SymbolRevalidation)
    );
    assert_eq!(evs[1].requirement(), None);
    assert_eq!(evs[0].build.executable_sha256.as_deref(), Some(SHA_B));
    // a single object and an array parse too
    assert_eq!(parse_events(&a.to_string()).unwrap().len(), 1);
    assert_eq!(parse_events(&json!([a, b]).to_string()).unwrap().len(), 2);
    // same id, different content
    let mut a2 = a.clone();
    a2["changes"] = json!(["something_else"]);
    assert!(
        parse_events(&format!("{a}\n{a2}"))
            .unwrap_err()
            .to_string()
            .contains("different content")
    );
}

#[test]
fn events_that_break_the_contract_are_rejected() {
    let ok = event("analysis_required", Some("full_reanalysis"), 'c');
    let bad = |f: &dyn Fn(&mut Value)| {
        let mut v = ok.clone();
        f(&mut v);
        parse_events(&v.to_string()).unwrap_err().to_string()
    };
    assert!(
        bad(&|v| v["schema_version"] = json!(2)).contains("not supported"),
        "unknown versions are rejected explicitly"
    );
    assert!(
        bad(&|v| {
            v.as_object_mut().unwrap().remove("schema_version");
        })
        .contains("not supported")
    );
    assert!(bad(&|v| v["id"] = json!("evt_short")).contains("schema"));
    assert!(bad(&|v| v["event"] = json!("made_up")).contains("schema"));
    assert!(bad(&|v| v["analysis"]["requirement"] = json!("maybe")).contains("schema"));
    assert!(
        bad(&|v| v["observed_at"] = json!("yesterday")).contains("schema"),
        "date-time formats are asserted"
    );
    assert!(
        bad(&|v| v["extra"] = json!(true)).contains("schema"),
        "closed schema"
    );
    assert!(
        bad(&|v| v["analysis"] = Value::Null).contains("schema"),
        "analysis_required needs an analysis"
    );
    assert!(
        bad(&|v| v["build"]["executable_sha256"] = Value::Null).contains("schema"),
        "and a build hash"
    );
    assert!(bad(&|v| v["build"]["version"] = json!("1.2")).contains("schema"));
    assert!(parse_events("not json at all").is_err());
}

#[test]
fn every_requirement_has_a_plan_that_never_reuses_another_builds_data() {
    use AnalysisRequirement::*;
    let all = [
        NotRequired,
        MetadataReview,
        SymbolRevalidation,
        StructuralReanalysis,
        FullReanalysis,
        ManualReview,
    ];
    for r in all {
        let p = r.plan();
        assert_eq!(p.requirement, r);
        assert!(!p.reuses_previous_build_data, "{r:?}");
        assert!(!p.note.is_empty());
    }
    assert!(NotRequired.plan().stages.is_empty() && MetadataReview.plan().stages.is_empty());
    assert_eq!(
        ManualReview.plan().stages,
        [Stage::ManualReview],
        "nothing runs automatically"
    );
    let sym = SymbolRevalidation.plan().stages;
    assert!(
        sym.contains(&Stage::Symbols)
            && !sym.contains(&Stage::Rtti)
            && sym.contains(&Stage::RttiIfNeeded)
    );
    let st = StructuralReanalysis.plan().stages;
    assert!(
        st.contains(&Stage::Rtti)
            && st.contains(&Stage::Symbols)
            && !st.contains(&Stage::FullReport)
    );
    assert!(FullReanalysis.plan().stages.contains(&Stage::FullReport));
}

#[test]
fn events_are_read_from_files_and_registry_directories() {
    let d = registry(2, None);
    let evdir = d.path().join("events");
    std::fs::create_dir_all(&evdir).unwrap();
    let a = event("analysis_required", Some("structural_reanalysis"), 'd');
    std::fs::write(evdir.join("evt_d.json"), a.to_string()).unwrap();
    std::fs::write(evdir.join("notes.txt"), "ignored").unwrap();
    let r = Registry::open(d.path()).unwrap();
    assert_eq!(r.events().unwrap().len(), 1);
    assert_eq!(read_events(&evdir).unwrap().len(), 1);
    let jsonl = d.path().join("export.jsonl");
    std::fs::write(
        &jsonl,
        format!("{}\n{}\n", a, event("build_discovered", None, 'e')),
    )
    .unwrap();
    assert_eq!(read_events(&jsonl).unwrap().len(), 2);
    // layout 1 has no events even if a directory exists
    let d1 = registry(1, None);
    std::fs::create_dir_all(d1.path().join("events")).unwrap();
    assert!(
        Registry::open(d1.path())
            .unwrap()
            .events()
            .unwrap()
            .is_empty()
    );
}
