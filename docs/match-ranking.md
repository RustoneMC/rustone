# Match ranking

Sixteen components, each computed independently and reported with `FeatureAvailability`
(`Available, Missing, Partial, Unsupported, Incompatible`) and whether it contributed: raw bytes,
wildcard byte trigrams, normalized n-grams, normalized bag (order-insensitive), banded edit distance
(available, **off by default**: no measurable gain on the development corpus), CFG shape (Weisfeiler-Lehman),
branches, loops, dataflow, strings, imports (IDF-weighted Jaccard), field offsets, constants, calls,
vtable/type, context.

Combination: weighted mean over comparable components; `Partial` is scaled by 0.8; missing components
do not contribute; `coverage` is the share of weight that was comparable. Weights come from
`calibration::calibrate` on the **calibration corpus only**: weight = max(0, mean(true) - mean(five hardest
negatives)), normalized.

Decision rules (`ranking.rs`), in order: fatal contradiction -> `Rejected`; exact bytes -> `ExactBytes`
if unique on both sides else `Ambiguous`; low coverage or a tiny function with no anchor ->
`InsufficientEvidence`; score below accept (0.40) -> `NoMatch`; lead under the margin (0.12; a floor of
0.05 is a fixed design rule) or structurally identical twin -> `Ambiguous`; else `Candidate`.
`StrongCandidate` needs score >= 0.85, two independent observation kinds (code, lexical, loader, type,
graph; derived ones ignored), no contradiction >= Moderate, and reciprocity not failed.
Reciprocity (re-matching the best candidate in the source build) is corroboration, never proof.
