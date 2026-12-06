# Validation of the semantic engine

Nothing here proves equivalence; it measures how the engine behaves where the answer is known.

## Corpora, and what each is for

| Corpus | Used for | Independence |
|---|---|---|
| hand-written assembly (`crates/rustone-semantic/src/tests.rs`) | exact expected effects: renaming, partial writes, flags, calls, stack, aliasing, merges, loops, jump tables, unknown instructions | written *with* the engine, to pin down intended behaviour — **development** |
| `fixtures/src/functions.cpp` (O0–O3, pie/no-pie) | determinism, structural sanity, "no unmodelled op is lost" | **development** (also v0.0.1's function-recovery corpus) |
| `fixtures/src/semantic.c` (O0–O3, Os, pie/no-pie) | similar-but-different pairs; stability across code generations | **evaluation**: written after the engine's behaviour was fixed; not used to tune it. One caveat in "Defects" below |
| real BDS 1.26.66.1, eight functions | coverage, convergence, time, memory | measurement only; no ground truth exists |

GCC only; Clang is not installed on the development machine, so there are **no Clang results**.

## Tests (58 new; the 122 of v0.0.1 still pass)

`rustone-ir` 12, `rustone-cfg` 6, `rustone-semantic` 40 (+1 ignored documentation printer). They cover:
register renaming; sub-register identity and zero-extension; constants, field offsets and
`this` fields; signed vs unsigned; block layout; flag effects (`inc` vs `add`, `adc`, idioms with
live/dead flags); abstract values (partial writes, wrap-around, `sar`, `rol`, `movsxd`, argument
copies and offsets, copy kill); calls (callee-saved kept, caller-saved lost); the stack (private
slots survive calls, escaped ones do not, overlapping writes, `push/pop`, alignment loses tracking);
merges and loops (agree/disagree, loop-invariant constants, nested depth); aliasing; unmodelled
instructions (`rdtsc`, `cpuid`, `rep movs`, `cmpxchg` clobber implicitly; `pxor` does not; operands
distinguish); use-def and def-use chains; reaching definitions at joins; arguments, returns and
forwarding; incomplete CFG; analysis budget (data-flow and CFG); load-address independence;
determinism at 1 and 8 threads; schema mismatch; comparison; frame removal; a `push` after code is
not a prologue; a proven jump table.

## Similar but different

15 pairs written to look alike and to differ — `x+20`/`x+40`, signed/unsigned `<`, two fields, `sar`
/`shr`, `shr 3`/`shr 4`, `<`/`<=` in a loop, `*3`/`*5`, two stores, `and`/`or`, `a−b`/`b−a`, a call
or not, `>=`/`>`, two `int` fields, `neg`/`not`, `zext`/`sext` — in 10 builds (5 optimization
levels × pie/no-pie): **150 comparisons, 0 collisions** in the instruction fingerprint.

## Stability across code generations, against a byte baseline

46 functions of `semantic.c`, `-O2 -fno-pie` against each variant (`raw-equal` = identical bytes,
the byte-pattern baseline; the function is the same source):

```
variant                   raw-equal  normalized-equal  of which bytes differ   cfg-equal
-O1                          24            26                  2                 39
-O3                          37            41                  4                 42
-Os                          31            33                  2                 38
-fno-schedule-insns2
  -fno-reorder-blocks        36            36                  0                 46
-ffixed-rbx/r12/r13          46            46                  0                 46
-fno-omit-frame-pointer      43            44                  1                 46
pie                          46            46                  0                 46
```

Read honestly: **normalization recovers 0–4 functions out of 46 beyond comparing bytes.** The
`-ffixed-*` variants did not change the code of these small functions at all (46/46 identical
bytes), so this measurement does **not** exercise register allocation; it cannot show that benefit.
The register-renaming benefit is demonstrated only by the hand-written pairs, which were written
knowing what the normalizer does. Within-block scheduling is *not* absorbed (10 functions at
`-fno-schedule-insns2`). The CFG fingerprint is far more stable (38–46 of 46) than the instruction
fingerprint. No Clang/GCC cross-compiler comparison was possible.

## The eight real functions

Targets supplied by the caller (BDS 1.26.66.1, sha256 `dba89ef4…409887`); nothing discovered them.
All CFGs complete, all data-flow converged in 2–4 sweeps. Single-thread wall time on a loaded
machine; memory is the peak RSS added by the analysis of that function.

| Function | Insns | Blocks (reachable) | Edges | Fully lifted | Steps | `this` fields / all | Calls | Unmodelled | Time | Peak +RSS |
|---|--:|--:|--:|--:|--:|--:|--:|--:|--:|--:|
| `main` | 991 | 200 (129) | 296 | 99.4 % | 1 096 | 0 / 0 | 134 | 6 | 2.2 ms | 0.3 MiB |
| `DedicatedServer::start` | 5 268 | 1 019 (876) | 1 549 | 98.7 % | 5 434 | 4 / 12 | 604 | 71 | 13.2 ms | — |
| dedicated server loop | 12 369 | 2 638 (2 259) | 4 028 | 98.7 % | 14 141 | 0 / 0 | 1 360 | 163 | 36.6 ms | 15.4 MiB |
| `ServerInstance::start` | 180 | 32 (31) | 45 | 98.9 % | 179 | 5 / 7 | 32 | 2 | 0.5 ms | — |
| server thread entry | 934 | 202 (177) | 310 | 98.2 % | 1 429 | 4 / 4 | 123 | 17 | 2.2 ms | — |
| `Minecraft::update` | 1 109 | 240 (213) | 371 | 98.4 % | 1 493 | 18 / 33 | 153 | 18 | 2.5 ms | — |
| `Level::tick` | 280 | 55 (45) | 82 | 99.6 % | 241 | 4 / 10 | 38 | 1 | 0.7 ms | — |
| `CommandRegistry` constructor | 18 053 | 3 817 (2 549) | 5 710 | 99.7 % | 16 247 | 80 / 80 | 1 722 | 47 | 45.7 ms | 27.4 MiB |

All eight are `Partial` (not `CompleteWithinModel`): the remaining unmodelled instructions are
`xorps`/`pxor` zero idioms (158 of the loop's 163), `cmpxchg`, `xchg [mem]`, `cdqe`, `rep movsq`,
`bt`. The large constructor — 18 053 instructions — is analysed in 46 ms with the default
budget (40 000 000 steps), using 16 247. Its 80 field accesses are all through argument 0.

"This field" counts are accesses through `rdi` and its tracked copies; `main` and the loop have none
because they do not receive an object. Nothing here says what a field *is*.

## Defects found by running the engine, and corrected

1. `r8b`–`r15b` and `sil`/`dil`: the decoder says `r13l`; every such instruction was `Unknown`, and
   the `Unknown` path dropped the register it could not parse. (Found on the real server: field
   accesses of `Minecraft::update` went from 9 to 33 once fixed.)
2. Unmodelled instructions with implicit effects (`rdtsc`, `cpuid`) left `rax`/`rbx` constant.
3. Unmodelled instructions lost immediates and memory operands, so two different `movups`
   compared equal.
4. The CFG digest counted fall-through and jump separately, so the same function laid out two ways
   hashed differently (a false *non*-equivalence).
5. A call at the very end of a function was reported as the function running off its end.

None of the five came from `semantic.c`: items 1 and 5 were found by analysing the real server,
items 2–4 while writing the hand-written tests (item 4 by a layout test that failed). `semantic.c`
was **not** used to change the engine; the evaluation figures above were taken after all five
fixes. (The `explain_robustness_differences` diagnostic prints the normal forms of the functions
that differ, which is how the within-block scheduling limit was identified; it led to no code
change.)
