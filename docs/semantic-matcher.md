# Semantic matcher (`rustone-matcher`, v0.0.2, experimental)

A hybrid, explainable, conservative function matcher between two builds of the same program. It
reuses `rustone-ir/cfg/semantic`, functions, xrefs, RTTI, symbols and evidence, and rewrites none of
them. **Scores are ordinal. They are not probabilities.** Not wired into the CLI (stage 2.6).

## Pipeline

1. **Exact identity**: identical bytes. `ExactBytes` only if unique in both builds, otherwise `Ambiguous`.
2. **Retrieval** (no pairwise comparison): inverted indices over strings, imports, vtable/type anchors,
   distinctive immediates and displacements, raw hash, contextual candidates, and a size fallback;
   keys with a posting list larger than `max_posting` are skipped as ubiquitous and counted.
3. **Structural ranking**: 16 independent components (see [match-ranking.md](match-ranking.md)); the
   cheap prescore selects `max_deep` candidates for deep analysis.
4. **Context**: neighbours in the call graph that are already matched ([contextual-matching.md](contextual-matching.md)).
5. **Evidence validation**: supporting and contradicting evidence; a fatal contradiction rejects.
The top score is never accepted blindly: acceptance needs score, coverage, margin to the runner-up and
(for `StrongCandidate`) two independent observations.

Decisions: `ExactBytes, StrongCandidate, Candidate, Ambiguous, Rejected, NoMatch, InsufficientEvidence`.

## API

`Matcher::new(&source_view, &target_index).with_source_index(..).with_seeds(..).with_cache(..)`;
trait `FunctionMatcher { retrieve_candidates(&FunctionFingerprint, MatchBudget); match_function(FunctionId, &TargetIndex, &MatchConfig) }`.
`MatchBudget` carries candidate limit, deep limit, top-k, posting limit, edit-distance cell budget and a
cooperative cancel flag. `MatchConfig` is versioned (`CONFIG_VERSION`); a foreign version, an unknown
function or an incompatible fingerprint schema is an error, not a degraded answer. Reports are
deterministic (verified across thread counts). `MatchReport::render` prints the explanation.

## Evidence engine

`integration::record_candidate` stores matcher results as `CrossBuildSimilarity` evidence. That kind
**never identifies** (it is outside `identifies()`), depends on one root evidence, can never promote
to `StaticVerified` and is never `RuntimeVerified`. A fatal contradiction is stored as `Rejected`.
The matcher confirms no ABI.

## Interface rules inherited from `rustone-semantic`

Different `schema_version` ⇒ no comparison; `Unavailable` is not `Different`; `Partial`,
`BudgetExceeded` and `Unsupported` are reported next to any match; an identical digest is evidence
under the model, not proof.
