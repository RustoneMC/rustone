//! Final benchmarks of the analysis stages.
//!
//! `cargo run --release -p rustone-cli --example bench -- <executable> <threads> [repetitions]`
//!
//! One process per thread count (peak RSS is a high-water mark of the process, so thread counts
//! cannot share one). The rayon pool is sized to `<threads>`; every repetition recomputes from
//! scratch and nothing is read from the Rustone database except in the two `cache` rows, which
//! are what they say. The OS page cache is *warm* (the executable was read before; dropping it
//! needs root). Output is one JSON object: min / median / max in milliseconds per operation.

use std::path::PathBuf;
use std::time::Instant;

use rustone_binary::Binary;
use rustone_cli::cache::{Cache, Codec};
use rustone_cli::cli::KnowledgeArgs;
use rustone_cli::commands::load_knowledge;
use rustone_cli::pipeline::{AnalysisConfig, Session, peak_rss_bytes};
use rustone_functions::recover_metadata;
use rustone_rtti::recover_rtti;
use rustone_xrefs::build_index;
use sha2::{Digest, Sha256};

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

struct Series(Vec<(&'static str, Vec<f64>)>);

impl Series {
    fn push(&mut self, name: &'static str, v: f64) {
        match self.0.iter_mut().find(|(n, _)| *n == name) {
            Some((_, s)) => s.push(v),
            None => self.0.push((name, vec![v])),
        }
    }
    fn json(&self) -> serde_json::Value {
        let mut m = serde_json::Map::new();
        for (n, s) in &self.0 {
            let mut v = s.clone();
            v.sort_by(|a, b| a.total_cmp(b));
            m.insert(
                (*n).into(),
                serde_json::json!({
                    "min_ms": v[0], "median_ms": v[v.len() / 2], "max_ms": v[v.len() - 1], "runs": v.len(),
                }),
            );
        }
        serde_json::Value::Object(m)
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let (Some(path), Some(threads)) = (a.get(1), a.get(2).and_then(|t| t.parse::<usize>().ok()))
    else {
        eprintln!("usage: bench <executable> <threads> [repetitions]");
        std::process::exit(2);
    };
    let reps: usize = a.get(3).and_then(|r| r.parse().ok()).unwrap_or(5).max(5);
    let path = PathBuf::from(path);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .expect("thread pool");
    let defs = load_knowledge(&KnowledgeArgs {
        knowledge: vec![],
        no_builtin_knowledge: false,
    })
    .expect("built-in knowledge");
    let cfg = AnalysisConfig::default();
    let mut s = Series(vec![]);
    let (mut db_bytes, mut db_files) = (0u64, 0u64);

    for _ in 0..reps {
        pool.install(|| {
            let bytes = std::fs::read(&path).expect("read");
            let t = Instant::now();
            let _ = Sha256::digest(&bytes);
            s.push("sha256", ms(t));
            drop(bytes);

            let t = Instant::now();
            let bin = Binary::open(&path).expect("open");
            s.push("parse_and_hash", ms(t));

            let t = Instant::now();
            let mut ft = recover_metadata(&bin, &cfg.functions).expect("functions");
            s.push("function_recovery", ms(t));

            let t = Instant::now();
            let (xrefs, targets, _) = build_index(&bin, &ft).expect("xrefs");
            s.push("xref_index", ms(t));
            ft.refine(&bin, &targets);
            ft.classify_thunks(&bin);
            ft.compute_unknown(&bin);

            let t = Instant::now();
            let _ = recover_rtti(&bin, &xrefs, &ft);
            s.push("rtti_and_vtables", ms(t));

            // symbols resolved from a cold Session without a database
            let t = Instant::now();
            let mut sess = Session::open(&path, cfg.clone(), None).expect("session");
            let _ = sess.symbols(&defs, false).expect("symbols");
            s.push("full_analysis_no_db", ms(t));
            let sym_only: f64 = sess
                .timings
                .iter()
                .find(|t| t.stage == "symbols")
                .map_or(0.0, |t| t.millis);
            s.push("symbols_stage", sym_only);

            // database: write on the first run over an empty directory, read on the second
            let dir = tempfile::tempdir().expect("tmp");
            let cache = Cache::new(dir.path(), Codec::Postcard);
            let t = Instant::now();
            let mut w = Session::open(&path, cfg.clone(), Some(cache.clone())).expect("session");
            let _ = w.symbols(&defs, true).expect("symbols");
            s.push("full_analysis_and_db_write", ms(t));
            let t = Instant::now();
            let mut r = Session::open(&path, cfg.clone(), Some(cache.clone())).expect("session");
            let _ = r.symbols(&defs, true).expect("symbols");
            s.push("full_analysis_from_db", ms(t));
            assert!(
                r.timings.iter().skip(1).all(|t| t.from_cache),
                "the second run must come from the database: {:?}",
                r.timings
            );
            let st = cache.stats().expect("stats");
            (db_bytes, db_files) = (st.total_bytes, st.total_files);
        });
    }
    let out = serde_json::json!({
        "executable": path.display().to_string(),
        "threads": threads,
        "repetitions": reps,
        "peak_rss_mib": peak_rss_bytes().map(|b| b as f64 / 1048576.0),
        "db_bytes": db_bytes,
        "db_files": db_files,
        "os_page_cache": "warm",
        "operations": s.json(),
    });
    println!("{}", serde_json::to_string_pretty(&out).expect("json"));
}
