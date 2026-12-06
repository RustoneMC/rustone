//! Computes a digest of the workspace's own sources so that analysis-database entries produced by
//! different builds of the engine can never be mistaken for each other, even when the package
//! version did not change. Falls back to `"unknown"` outside the workspace.

use std::path::{Path, PathBuf};

fn collect(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<_> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            collect(&p, out);
        } else if p.extension().is_some_and(|e| e == "rs" || e == "toml") {
            out.push(p);
        }
    }
}

fn main() {
    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default());
    let crates = manifest.join("..");
    let mut files = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&crates) {
        let mut dirs: Vec<_> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.join("Cargo.toml").exists())
            .collect();
        dirs.sort();
        for d in dirs {
            // tests and examples do not change what the engine computes
            println!("cargo:rerun-if-changed={}", d.join("src").display());
            collect(&d.join("src"), &mut files);
            files.push(d.join("Cargo.toml"));
        }
    }
    let knowledge = manifest.join("../../knowledge");
    println!("cargo:rerun-if-changed={}", knowledge.display());
    collect(&knowledge, &mut files);
    files.push(manifest.join("../../Cargo.lock"));
    let digest = if files.iter().all(|f| !f.exists()) {
        "unknown".to_string()
    } else {
        // FNV-1a over names and contents: a change detector, not a security primitive
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut feed = |bytes: &[u8]| {
            for &b in bytes {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
        };
        for f in &files {
            if let Ok(c) = std::fs::read(f) {
                feed(
                    f.strip_prefix(&crates)
                        .unwrap_or(f)
                        .to_string_lossy()
                        .as_bytes(),
                );
                feed(&c);
            }
            println!("cargo:rerun-if-changed={}", f.display());
        }
        format!("{h:016x}")[..10].to_string()
    };
    println!("cargo:rustc-env=RUSTONE_SOURCE_DIGEST={digest}");
}
