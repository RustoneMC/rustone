#!/usr/bin/env bash
# Reproduces docs/benchmarks.md.
#
#   benchmarks/run.sh /path/to/bedrock_server [out-dir]
#
# One process per thread count (peak RSS is a per-process high-water mark). Each process repeats
# every operation 5 times from scratch; the OS page cache is warm (the file was read before).
# Run it on an otherwise idle machine and record `uptime` with the results.
set -eu
exe=${1:?usage: benchmarks/run.sh /path/to/bedrock_server [out-dir]}
out=${2:-benchmarks/results}
mkdir -p "$out"
cargo build --release -q -p rustone-cli --example bench
uptime | tee "$out/uptime-before.txt"
for t in 1 2 4 8 12; do
  target/release/examples/bench "$exe" "$t" 5 > "$out/$(basename "$exe")-$t.json"
done
uptime | tee "$out/uptime-after.txt"
