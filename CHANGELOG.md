# Changelog

## Unreleased — 0.0.2 (in progress): semantic engine

The workspace version is still 0.0.1. Done so far: `rustone-ir`, `rustone-cfg`,
`rustone-semantic`, `rustone-matcher` (libraries only, experimental). Not done: CLI commands, cache,
RTTI/thunk/demangling/command-symbol work, Clang validation.

* `rustone-matcher`: hybrid explainable matcher (compact inverted index, 16 components, anchors, context,
  calibrated decisions, `CrossBuildSimilarity` evidence that never verifies). See
  [docs/semantic-matcher.md](docs/semantic-matcher.md), [docs/matcher-validation.md](docs/matcher-validation.md).
* Fix: a terminal `call` is no longer assumed `noreturn`; it yields `Incomplete::TerminalCallMayReturn` unless
  it is a direct call to a known non-returning import.

* `rustone-ir`: typed register-transfer IR and x86-64 lifter; unmodelled instructions are never
  no-ops ([docs/ir.md](docs/ir.md)).
* `rustone-cfg`: per-function CFG with edge kinds and origins, proven jump tables, honest
  completeness, dominators / post-dominators / loops / SCC / cyclomatic complexity, DOT and JSON;
  compact whole-binary call graph in CSR form ([docs/control-flow-graph.md](docs/control-flow-graph.md)).
* `rustone-semantic`: abstract-interpretation data-flow with reaching definitions, liveness and
  `this`-field recovery ([docs/dataflow.md](docs/dataflow.md)); conservative normalization
  ([docs/instruction-normalization.md](docs/instruction-normalization.md)); six versioned
  fingerprint families, completeness report and the comparison interface for the matcher
  ([docs/semantic-fingerprints.md](docs/semantic-fingerprints.md)).
* Validation and measurements: [docs/semantic-validation.md](docs/semantic-validation.md),
  [docs/benchmarks.md](docs/benchmarks.md).
* Fixes found by running on the real server: `r8l`–`r15l` byte registers, dropped unreadable
  operands, `lock xadd`, operands of unmodelled instructions, `rustone-ir` register-number
  constants exported.

## 0.0.1 — Foundation

First version: static binary intelligence for ELF64 x86-64 executables, with the Bedrock Dedicated
Server (Linux) as the reference target. Nothing is executed, hooked or injected.

### Analysis

* ELF64 loader with bounds-checked reads, VA/RVA/file-offset types, `RELATIVE` / `GLOB_DAT` /
  `JUMP_SLOT` / `R_X86_64_64` / `DT_RELR` relocations, imports and strings.
* Function recovery from `.eh_frame`, symbols, direct calls, tail jumps and vtable slots, with
  thunks, interior targets and unknown regions kept separate. Measured against the symbol table of
  unstripped twins on a fixture population ([docs/function-recovery.md](docs/function-recovery.md)).
* Cross-reference index (calls, jumps, address-of, data access, pointers).
* Itanium RTTI: typeinfo, hierarchies, vtables, slots, installers.
* Byte-signature scanner that reports ambiguity instead of choosing the first match.
* Evidence engine: independence from dependency roots, evidence *families*, explicit decision
  rules, no scores.
* Symbol knowledge files (TOML), static resolution, and the start-up analysis: `main` from the ELF
  entry, `pthread_create` start routines, `CommandRegistry` through its closure types.
* `rustone symbols audit` recomputes independence and families from stored evidence.
* Analysis database (Postcard, atomic writes, per-executable isolation, integrity and invariants
  checked on read, symbol reports re-audited).
* Bedrock Data integration through its data contract (layouts 1 and 2, manifest checks, events).
* CLI: `binary`, `symbols`, `analyze`, `events`, `cache`.

### Fixed during finalization

* **68 RTTI "layout mismatch" cases** (60 single, 8 multiple inheritance) were one parser defect:
  type names were read with a 256-byte limit; real names reach 1 549 bytes. Limit is now 16 KiB,
  with a regression test (fails with the old limit).
* Evidence derived from the same observation could be counted twice, and two strings in one
  function could verify a symbol. Verification now needs independent evidence of at least two
  *kinds*; evidence anchored on a non-verified symbol does not count. Symbols that depended on
  the old rule are now `candidate`.
* A stale cached symbol report could survive a pipeline change; entries are now keyed by the engine's
  source digest and re-audited on load.
* `events consume` rejected the pretty-printed one-object-per-file layout that Bedrock Data writes.
* Clippy and unused-dependency warnings.

### Known limits

See [docs/limitations.md](docs/limitations.md). In short: static only, ABI unverified, four command
symbols unresolved, no Clang measurements yet, workflows not yet run.

## Unreleased (v0.0.2 work in progress; workspace version stays 0.0.1)

* Advanced function recovery without unwind metadata, thunk intelligence, code ownership and
  conflicts (`rustone_functions::recovery`, `thunks`); light decoder in `rustone-disasm`.
