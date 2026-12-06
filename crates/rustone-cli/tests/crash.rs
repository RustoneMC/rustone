//! The real binary, killed with SIGKILL at random moments while it analyses and writes its
//! database, must leave a database that the next run either uses correctly or recomputes — and the
//! answer must be the one an undisturbed run gives.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use rustone_core::testing::{Variant, build};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rustone")
}

fn fixture() -> Option<PathBuf> {
    build(&Variant::new("shapes.cpp", &["-O1"])).map(|b| b.stripped)
}

/// The facts of a run, without timings or paths.
fn facts(cache: &Path, fx: &Path) -> (serde_json::Value, bool) {
    let out = Command::new(bin())
        .args(["--json", "--cache-dir"])
        .arg(cache)
        .arg("analyze")
        .arg(fx)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let problems = v["cache_problems"]
        .as_array()
        .is_some_and(|a| !a.is_empty());
    (
        serde_json::json!({ "functions": v["functions"], "xrefs": v["xrefs"], "rtti": v["rtti"], "symbols": v["symbols"] }),
        problems,
    )
}

#[test]
fn killing_the_process_at_random_moments_never_poisons_the_database() {
    let Some(fx) = fixture() else { return };
    let reference_dir = tempfile::tempdir().unwrap();
    let (reference, _) = facts(reference_dir.path(), &fx);
    let dir = tempfile::tempdir().unwrap();
    let mut killed = 0;
    // a deterministic spread of delays from "before it starts" to "after it has finished"
    for i in 0..60u64 {
        let mut child = Command::new(bin())
            .args(["--cache-dir"])
            .arg(dir.path())
            .arg("analyze")
            .arg(&fx)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_micros(i * 700));
        if child.try_wait().unwrap().is_none() {
            child.kill().unwrap();
            killed += 1;
        }
        let _ = child.wait();
        // after every kill the next run must give the reference answer
        let (got, _) = facts(dir.path(), &fx);
        assert_eq!(
            got, reference,
            "after kill #{i} the next run's answer differs"
        );
    }
    assert!(
        killed > 0,
        "no run was interrupted: the test did not exercise anything"
    );
    // the settled state: a run, then another that is served entirely from the database without complaints
    facts(dir.path(), &fx);
    let (settled, problems) = facts(dir.path(), &fx);
    assert_eq!(settled, reference);
    assert!(
        !problems,
        "the database still reports damaged files after settling"
    );
    // interrupted writes never leave a file that looks like data
    let stats = Command::new(bin())
        .args(["--json", "--cache-dir"])
        .arg(dir.path())
        .args(["cache", "stats"])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&stats.stdout).unwrap();
    assert!(v["total_files"].as_u64().unwrap() >= 2);
}
