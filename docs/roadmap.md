# Roadmap

These are *candidates* for later versions, ordered by what the limitations in
[limitations.md](limitations.md) make most useful. None of them exists in v0.0.1, and none is a
promise.

1. **First CI run.** Get the Clang half of the function-recovery matrix and the dependency audit,
   which have not been executed.
2. **Closing the four command symbols** with new kinds of evidence (argument types, typeinfo that
   names the class, strings inside the functions) rather than with looser rules.
3. **Thunk recognition at `-O2`/`-O3`** and the `[base+disp]` reference gap on non-PIE executables.
4. **Demangling** of C++20 constrained parameters, and an explanation for the 715 other names.
5. **Why the preview carries so little RTTI**: an investigation of the executable, not of the
   parser.
6. **ABI recovery** (argument counts, `this`, return registers) as a separate level of confirmation,
   still static.
7. **Dynamic validation** as a separate, opt-in tool with its own safety model. The static engine
   will never execute or hook the server.
8. **Matching between builds** using Bedrock Data's fingerprints, reported as evidence with
   explicit uncertainty, never as an automatic migration.
9. **PE / Windows** support, which needs its own unwind and RTTI parsers.

## v0.0.2 progress (workspace version still 0.0.1)

Done: `rustone-ir`, `rustone-cfg`, `rustone-semantic`, `rustone-matcher` (libraries, experimental). Not done:
CLI integration of the matcher (stage 2.6), cross-build propagation (v0.0.3), Clang validation, `-O0` improvements, function recovery v2 (no-unwind), thunk
classification at -O2/-O3, RTTI diagnostics for the preview, demangling of `Tk` names, the four
unresolved command symbols, CLI commands, cache v3, Bedrock Data semantic reports, Clang results.

## After stage 2.4

Independent eval corpus and Clang run; assembly fixtures; this-adjust verification via IR;
evidence-engine bridge; performance of the with-unwind path; CLI/cache v3 (stage 2.6).
