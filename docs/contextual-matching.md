# Contextual matching and propagation

Context seeds are pairs (source, target) with an origin: `Given`, `Anchor` or `Inferred`. Only `Given`
and `Anchor` can support new inferences (`ContextSeeds::usable`), so evidence is never circular: an
inferred pair never supports another inference. Neighbours are read from the CSR call graph; the
`Context` component only counts when comparable.

Propagation (`Matcher::propagate`) is experimental: it requires the pair to resemble itself
(`intrinsic_score >= accept`, context excluded), is bounded by depth, iterations and expansions,
records provenance back to a seed and drops conflicting inferences. Full cross-build propagation is v0.0.3.
Measured effect on the evaluation corpus: top-1 90.8% -> 91.1% (small; see [matcher-validation.md](matcher-validation.md)).
