# Recovery validation (v0.0.2, stage 2.4)

Ground truth: the unstripped twin's `.symtab` (aliases once, zero-size separate, PLT not a false
positive). The engine only sees the stripped copy; "no unwind" removes `.eh_frame*` with objcopy.
Raw rows: `benchmarks/results/recovery-v2-dev-eval.txt` (v1 baseline: `recovery-v1-baseline.txt`).

## Development fixture (`functions.cpp`, GCC only, 10 builds per row group)

| | precision (min) | recall (mean) | recall (min) |
|---|---|---|---|
| Foundation, with unwind | 1.000 | 1.000 | 1.000 |
| Advanced, with unwind | 1.000 | 1.000 | 1.000 |
| Foundation, no unwind | 1.000 | 0.299 | 0.227 |
| Advanced, no unwind | 1.000 | 0.924 | 0.864 |

Boundaries: no wrong length in any build. Thunks: 6/6 at -O0, 2/2 at -O2/-O3/-Os without a wrong
claim (Foundation: 0/2). **Caveat:** the heuristics were tuned on this one fixture, and no separate
evaluation corpus was built, so these numbers are optimistic and are **not** a measure of
generalisation. Clang was not run (not installed). Not reached: the 70% mean-recall target is
exceeded on this fixture only.

## Real BDS (static; unwind used only as a partial reference, not ground truth)

| | Foundation | Advanced (unwind) | Advanced (no unwind) |
|---|---|---|---|
| release 1.26.66.1: confirmed / candidates | 577 713 / 356 | 577 718 / 356 | 505 527 / 52 339 (+674 ambiguous) |
| re-found reference-confirmed starts | – | 100% (same lengths) | 87.5% as confirmed |
| time, 5 reps (full pipeline incl. xrefs/RTTI) | 1.0–1.5 s | 2.4–3.2 s | 6.3–7.0 s |
| peak RSS | 544 MiB | 1 085 MiB | 1 423 MiB |
| preview 1.27.0.20 | 594 581 / 360 | 594 586 / 361 | 520 062 / 52 953 |

* With unwind the advanced engine adds 5 starts (6 on the preview) and changes no length. Time is
  **2–3×** Foundation, above the ≤2× target (the figure includes xref and RTTI passes that the
  Foundation number does not repeat equally); not fixed.
* Without unwind 52 k candidates are *not* claimed functions; ~12.5% of reference starts are
  not confirmed, and 1 711 common starts have a different length (traversal vs FDE), which means
  the no-unwind boundaries are not reliable on real code. The machine was loaded (load 6–8).
* The 17-symbol regression is unchanged (5 static_verified / 8 candidate / 4 unresolved) because
  the CLI still uses the Foundation path.
