# Matcher validation (experimental)

## Protocol

Three generated corpora, kept apart (`fixtures/gen/matcher_corpus.py`; C and C++ with templates and virtual
classes; functions `noinline`, some modified, removed or duplicated between the "old" and "new" source):
**development** (`matcher_dev*`: design decisions, ablations), **calibration** (`matcher_cal*`: weights and
thresholds, only via `examples/calibrate`), **evaluation** (`matcher_eval*`). The evaluation corpus was run
**once**, after the configuration was frozen; nothing was tuned on it. Binaries given to the matcher are
stripped; ground truth is the twin's symbol names, read only for scoring. Source build: GCC `-O2 -fno-pie`;
targets: O0, O1, O3, Os, evolved source at O2/O3, layout, PIE, regalloc, sched. **GCC only: Clang is not installed
here and is not validated.** Raw results: `benchmarks/results/matcher-eval.{txt,json}`.

Honest caveats: the corpora are small synthetic programs written by the same author as the matcher; a
fixed design rule (margin floor 0.05) and the default-off edit distance were decided from the *development* corpus.
A false acceptance on near-clone functions (`call/removed` 10%, `loop/modified` 10%) persists.

## Evaluation results (2170 queries, 2150 with a counterpart)

| metric | value |
|---|---|
| retrieval recall | 98.1% |
| top-1 / top-5 / top-10 | 90.8% / 95.8% / 96.8% (MRR 0.931) |
| accepted (Candidate, Strong, Exact) | 1724; precision 99.5%, recall 79.8%, false acceptance 0.4% |
| ambiguous / unresolved | 6.3% / 14.3% |
| decisions | ExactBytes 931 (all correct), StrongCandidate 59 (all correct), Candidate 734 (725 correct), Ambiguous 136, InsufficientEvidence 176, NoMatch 134 |
| C vs C++ | C top-1 90.3%, precision 99.5%; C++ top-1 94.8%, precision 99.5% |
| exact-bytes alone | answers 931 of 2150 (43.3% recall), all correct |

By scenario, top-1: O0 67.7%, O1 95.4%, O3 90.8%, Os 93.1%, evol-O2 91.8%, evol-O3 86.5%, layout 96.3%, PIE 94.9%,
regalloc 94.9%, sched 96.3%. **-O0 is the hard case**: 34.6% recall of accepted, 65% unresolved. All queries were
`CompleteWithinModel` in this corpus, so the completeness breakdown is uninformative.

## Ablation (top-1, threshold-free, evaluation corpus)

hybrid 90.8% (91.1% with context) vs wildcard byte patterns 75.1%, normalized instructions 66.6%, dataflow alone 66.7%,
strings+imports 60.2%, CFG alone 53.6%. Leave-one-out: removing fields+constants costs 6.6 points; removing strings
0.2; removing the other components ~0. So **the gain over byte patterns is real on this corpus (+15.7 points top-1)
but comes mostly from combining fields/constants with structure**; most individual components are redundant.
At -O3 and for the `layout` scenario wildcard byte patterns alone are as good as or better (90.8% / 96.3%).
With the raw-bytes channel off, accepted recall falls from 79.8% to 61.4% at 99.3% precision. Context adds 0.3 point.
Without a margin the precision drops to ~94% (curves in the result file).

## Adversarial tests

`fixtures/src/matcher_adversarial.c` (same CFG with other constants, same code with another condition or global,
shared strings with different functions, duplicates, atomic vs plain, signed vs unsigned) is tested at three
optimization levels: a pair is never accepted as the other member, and duplicates are `Ambiguous`.

## Real BDS, release 1.26.66.1 -> preview 1.27.0.20 (EXPERIMENTAL, no ground truth)

Preview addresses were not given. Reference: Rustone's independent symbol discovery on the preview (v0.0.1, itself
only 4 verified / 9 candidate on the preview). Raw: `benchmarks/results/matcher-bds-release-preview.txt`.

| query | matcher decision | top-1 on preview | independent symbol resolution |
|---|---|---|---|
| main | NoMatch (0.335 < 0.40; 4 875 B, partial CFG) | 0x410e5f0 | `main` = 0x410e5f0 (same) |
| DedicatedServer::start | Candidate 0.510 | 0x4156010 | candidate 0x4156010 (same) |
| dedicated server loop | NoMatch 0.389 | 0x4163ac0 | candidate 0x4163ac0 (same) |
| ServerInstance::start | NoMatch, reciprocal failed | 0xfb050f0 | candidate 0xa688c00 (**differs**; no strings/anchors) |
| server thread entry | Candidate 0.577 | 0xa6a6000 | 0xa6a6000 (same) |
| Minecraft::update | Candidate 0.561 | 0xb0d3fa0 | 0xb0d3fa0 (same) |
| Level::tick | Candidate 0.616 | 0xcc6c4c0 | 0xcc6c4c0 (same) |
| CommandRegistry ctor | Candidate 0.648 | 0xa5d29c0 | candidate 0xa5d29c0 (same) |

Agreement of the top-1 with the independent resolution: 7 of 8; the matcher accepted 5 and abstained on 3
(two of which had the right top-1 below the threshold; the third had no anchors and a wrong top-1, correctly
not accepted). **This is 8 functions: it is an illustration, not an accuracy.** Everything is `Partial`
completeness (jump tables / indirect flow in huge functions). A pseudo-truth experiment (60 byte-identical unique
function pairs, raw channel off) gave retrieval 70%, top-1 70%, 42 accepted, all 42 correct; it is biased to
small stable functions and is not ground truth.
