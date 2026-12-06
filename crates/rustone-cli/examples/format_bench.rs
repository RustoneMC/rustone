//! Decides the storage format of the analysis database by measurement.
//!
//! `cargo run --release -p rustone-cli --example format_bench -- <executable> [repetitions]`
//!
//! For each data set (functions+xrefs, rtti) and each codec it reports encoded size and the median
//! of N encode and decode times. Nothing is assumed: the default codec in `commands::DEFAULT_CODEC`
//! is whichever wins here on both size and decode time.

use std::time::Instant;

use rustone_cli::pipeline::{AnalysisConfig, Session};
use serde::{Serialize, de::DeserializeOwned};

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

fn bench<T: Serialize + DeserializeOwned>(name: &str, v: &T, reps: usize) {
    for (codec, enc, dec) in [
        (
            "json",
            (|v: &T| serde_json::to_vec(v).map_err(|e| e.to_string()))
                as fn(&T) -> Result<Vec<u8>, String>,
            (|b: &[u8]| {
                serde_json::from_slice::<T>(b)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            }) as fn(&[u8]) -> Result<(), String>,
        ),
        (
            "postcard",
            |v: &T| postcard::to_stdvec(v).map_err(|e| e.to_string()),
            |b: &[u8]| {
                postcard::from_bytes::<T>(b)
                    .map(|_| ())
                    .map_err(|e| e.to_string())
            },
        ),
    ] {
        let mut et = Vec::new();
        let mut dt = Vec::new();
        let mut size = 0;
        for _ in 0..reps {
            let t = Instant::now();
            let bytes = enc(v).unwrap_or_default();
            et.push(t.elapsed().as_secs_f64() * 1e3);
            size = bytes.len();
            let t = Instant::now();
            dec(&bytes).unwrap_or_else(|e| panic!("{codec} decode failed: {e}"));
            dt.push(t.elapsed().as_secs_f64() * 1e3);
        }
        println!(
            "{name:<16} {codec:<9} {:>9.1} MiB  encode {:>8.1} ms  decode {:>8.1} ms  (median of {reps})",
            size as f64 / 1048576.0,
            median(et),
            median(dt)
        );
    }
}

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: format_bench <executable> [repetitions]");
    let reps: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let mut s =
        Session::open(std::path::Path::new(&path), AnalysisConfig::default(), None).expect("open");
    s.ensure_rtti().expect("analysis");
    println!(
        "machine: {} logical CPUs; executable {}",
        std::thread::available_parallelism().map_or(0, |n| n.get()),
        s.bin.id.sha256
    );
    bench("functions+xrefs", s.core_data().expect("core"), reps);
    bench("rtti", s.rtti_data().expect("rtti"), reps);
}
