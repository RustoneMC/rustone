# Candidate index

`TargetIndex::build(BuildView)` indexes **every function of one build** (parallel with rayon, result
independent of thread count) with a 32-bit `FunctionId` (index into the sorted function table).

Three feature tiers:

| Tier | When | Content |
|---|---|---|
| cheap global | at index time, whole executable | length, FNV-1a of bytes, strings (content hash), imports, vtable/type anchors, distinctive immediates and displacements, direct-call count |
| intermediate | on retrieved candidates | prescore from shared rare keys (IDF) |
| deep | on demand, `max_deep` candidates | `analyze_function`, fingerprints, normalized trigrams and bag, CFG Weisfeiler-Lehman labels, wildcard byte trigrams |

Storage: CSR offsets per function plus inverted indices as sorted `(key, FunctionId)` vectors, found by
two binary searches; a length-sorted vector for the size fallback. Rarity: `ln((N+1)/(df+0.5))`, floor 0.05.

Measured on the real BDS (release 578 069 functions, preview 594 941), see [benchmarks.md](benchmarks.md):
index build 0.65 s / 0.59 s, 83.5 / 71.0 MiB. Retrieval is limited by `max_candidates` (default 256).
Retrieval recall is reported separately from ranking (`retr` column in [matcher-validation.md](matcher-validation.md)).
