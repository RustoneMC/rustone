# Limitations

What v0.0.1 does not do, does not know, or did not verify. Nothing here is hidden elsewhere in a
more flattering form.

## Scope

* **Static analysis only.** Nothing is executed, hooked, injected or attached to. `runtime_verified`
  is never assigned.
* **ABI is never verified.** Calling conventions, parameter lists and return types in the knowledge
  file are the author's expectation, carried through as `unverified`.
* **ELF64 x86-64 only.** No PE (the Windows `bedrock_server.exe`), no Mach-O, no AArch64, no 32-bit.
  The Windows builds are known to Rustone only as manifests in a registry.
* **Itanium C++ ABI only** for RTTI; MSVC RTTI is a different layout.
* **No cross-version recovery.** Each executable is analysed alone. There is no function matching
  between builds, no migration of results, and no claim that two functions at different addresses
  in different builds are "the same".
* **Rustone downloads nothing.** Executables come from the user.

## Function recovery

* Boundaries need unwind metadata. Without `.eh_frame` the engine finds only what control flow
  reveals: on the fixtures, recall 23 % – 46 %, all of it as candidates, no lengths. (The real BDS
  has unwind metadata.)
* **Thunks.** GCC at `-O1` and above folds or extends adjustor thunks; at `-O2`/`-O3` two
  structural thunks per fixture build are **not** recognised (0/2).
* Zero-size assembly symbols are mostly not recovered (2 of 7 in the fixture).
* **Clang was not run on the development machine.** The matrix exists and CI runs it; there are no
  Clang numbers yet.
* **ET_EXEC `[base+disp]` references.** In a non-PIE executable, a reference written as
  `lea rax,[rdi+disp32]` where the displacement is an absolute address is not indexed as a string
  reference. The fixture that exposed this was changed to avoid it; the gap is real. The BDS is PIE.
* Functions inside code the unwind tables do not cover and that no call, tail jump or vtable
  reaches are not found.

## RTTI

* 2 039 type names in the release stay mangled: 1 324 use C++20 constrained parameters (`Tk`),
  which the demangler does not support; for 715 the cause is not established.
* **The preview has 1 383 types against 59 500 in the release.** The cause was not established.
* Classes without a typeinfo are invisible to RTTI; `CommandRegistry` is one, and is reached only
  through its closures.

## Symbols

* 17 symbols were attempted on the BDS: 5 `static_verified`, 8 `candidate`, 4 `unresolved` (release).
  The four unresolved ones (`registerOverloadInternal`, `addEnumValues`, `executeCommand`,
  `compileCommand`) have **no rule**, because no evidence-based one was found
  ([command-intelligence.md](command-intelligence.md)).
* Most candidates stay candidates because their evidence is of one kind (one or several strings).
  That is the intended result of the verification rule, not a defect to be tuned away.
* **`main` uses a lowered verification threshold** (one observation of one kind), stated in the
  knowledge file. It is the only symbol that does.
* **The rule for `dedicated_server_start` was written with hindsight**: its first form was changed
  after comparing with manual reference values. The comparison data are never read while
  resolving, but the author had seen them. This is disclosed in the symbol's notes.
* The reference values are one analyst's reading of one executable, not ground truth.
* The knowledge was derived from the Linux 1.26.66.1 build. That an entry resolves on the preview
  says that its *definition* (strings, relations) still holds there; it does not say the function
  behaves the same.
* Knowledge is in English strings; a build with different strings resolves differently.

## The analysis database

* The checksum detects accidents, not an attacker who can write the cache directory (who could also
  replace the binary). Structural invariants and the symbol audit are re-checked on every read
  regardless.
* No eviction or size limit. `cache clear` is the only cleanup.
* Tested on btrfs only. A power loss can lose a just-written entry (the directory is not fsynced);
  it cannot leave a damaged one.
* The cache directory name carries a digest of the build's own sources, so a rebuilt `rustone`
  starts with an empty cache for each executable; old directories are not removed automatically.

## Measurements

* Benchmarks come from one laptop (i5-13420H, 12 threads, mixed performance and efficiency cores)
  that was **not idle** (another project's database benchmark was running). The OS page cache was
  warm; a cold cache was not measured (it needs root).
* Only the xref index and the symbol stage use multiple threads; speed-ups are 2.6× and 1.6× at 12
  threads on that machine and are not promised elsewhere.

## Continuous integration

* The workflows were written and **syntax-checked locally** (valid YAML, every job has `runs-on`
  and steps) but have **not run**: there is no repository to run them on yet. `actionlint`,
  `yamllint` and `cargo audit` were not available locally, so the dependency audit has never
  executed.
* Windows and macOS builds are not in CI and not claimed.

## Security notes

* `unsafe_code = "deny"` workspace-wide; no `unsafe` block exists.
* Input executables are treated as hostile: bounds-checked reads, checked arithmetic, bounded
  allocations and loops. A fuzzing campaign was not run; the guarantees rest on the structure of the
  code and on the tests that feed it truncated and malformed ELF files.


## Semantic engine (v0.0.2)

* **Equal fingerprints are evidence, never proof.** Nothing in the engine claims formal
  equivalence, and `CompleteWithinModel` means "within the implemented model".
* **Most real functions are `Partial`**: unmodelled instructions (SIMD zero idioms, `cmpxchg`,
  `xchg [mem]`, `rep movs`, x87) are conservatively over-approximated, not modelled. All eight
  functions of [semantic-validation.md](semantic-validation.md) are `Partial`.
* **Instruction order inside a block is part of the normal form.** Scheduling differences are not
  absorbed (10 of 46 functions at `-fno-schedule-insns2`). Commutative operand order is not
  canonicalized.
* **Normalization beyond bytes is modest on the evaluation corpus** (0–4 of 46 functions), and
  that corpus did not exercise register allocation; the benefit is shown only on hand-written
  pairs.
* **Every call is an unknown callee**: no inter-procedural effects, no knowledge of `noreturn`
  except a short documented list of imports (a terminal call to anything else makes the CFG
  `Partial`), no models of libc.
* Loads are never forwarded from memory except from tracked private stack slots; branch conditions
  do not refine values; at most 4 definitions are tracked per register (more become `Many`).
* **Exception edges are not built**: landing pads are unreachable blocks, not linked to the code
  that can throw. Jump tables are proven only for the common `cmp/ja/lea/movsxd/add/jmp` shape.
* Indirect calls (virtual calls, function pointers) are not edges of the call graph;
  `virtual_calls` is a pattern, not proof of a vtable.
* `Argument(i)`, "this field" and `args_read` are inferences from the System V convention, not
  signatures.
* Linux x86-64 System V only. No Clang results (not installed locally). The evaluation corpus is
  46 functions in one source file compiled by one compiler.
* The semantic engine is **not wired into the CLI** and has **no cache**: it is a library, used
  on demand per function. Whole-binary semantic analysis is not implemented.

## Matcher limitations (v0.0.2)

* **No Clang results**; GCC only, on small synthetic corpora written by the matcher's author. No global accuracy
  on the BDS is claimed; the release/preview run covers 8 functions and has no ground truth.
* -O0 builds are poorly matched (34.6% accepted recall); near-clone functions (`call`, `loop` variants) still
  produce false acceptances (~10% FAR in those kinds); duplicates and twins are only reported `Ambiguous`.
* Huge functions are `Partial` (indirect flow), so their score rests on fewer components.
* The ranking deadlines of §20 are missed for functions over ~5 KiB.
* Propagation is experimental and small in effect; full cross-build propagation is v0.0.3.
* Scores are ordinal; weights and thresholds were calibrated on one synthetic corpus and may not transfer.
* Normalization does not absorb instruction reordering (only the order-insensitive bag component does); safe
  def-use reordering was **not** implemented.
* Not wired into the CLI or the cache; matcher evidence never reaches `StaticVerified`.

## Advanced recovery (v0.0.2, stage 2.4)

* Tuned on one GCC fixture; no independent evaluation corpus; Clang not run.
* No-unwind real-BDS boundaries disagree with FDE lengths for ~1 700 starts; candidates are many.
* `this`-adjust deltas are not verified against IR/semantic; no evidence-engine bridge yet; the
  matcher is not consulted.
* With-unwind advanced time is 2–3× Foundation (target was ≤2×).
* Assembly fixtures, jump-table variety and cold/discontinuous cases were not added.
