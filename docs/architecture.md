# Architecture

Rustone is a Rust workspace (edition 2024, `unsafe_code = "deny"` for every crate) that reads an
ELF64 x86-64 executable and produces, statically, a structured account of what is in it. It never
runs, patches, hooks or injects the program it analyses, and it treats the executable as hostile
input: every offset is bounds-checked and every address computation is checked arithmetic.

## Crates

```
rustone-core        errors, checked address newtypes (Va, Rva, FileOffset), executable identity
rustone-binary      ELF64 loader: bounds-checked image, VA<->file translation, relocations, imports, strings
rustone-disasm      x86-64 decoding (iced-x86) into structured instructions
rustone-functions   function recovery: .eh_frame FDEs, symbols, control-flow evidence, thunks
rustone-xrefs       cross-reference index: calls, jumps, address-of, data access, pointers
rustone-rtti        Itanium C++ RTTI: typeinfo, class hierarchies, vtables, slots, installers
rustone-scanner     byte-signature engine with wildcards and rel32/RIP-relative resolution
rustone-evidence    what supports an identification, how independent it is, and the deciding rules
rustone-symbols     knowledge files (TOML), static resolution, start-up analysis, audit
rustone-bedrock     Bedrock Data integration through its versioned data contract
rustone-cli         the `rustone` command, the analysis pipeline and the analysis database
```

Dependencies only point downwards in that list:

```
core <- binary <- functions <- xrefs <- rtti
core <- binary <- scanner
core <- evidence
{binary, functions, xrefs, disasm, rtti, scanner, evidence} <- symbols
{core, binary} <- bedrock
everything <- cli
```

`rustone-bedrock` depends on the *data contract* published by Bedrock Data (JSON files and
schemas vendored in `schemas/`), never on the Bedrock Data repository or its code.

## Data flow of `rustone analyze`

```
 executable ──► rustone-binary ──► rustone-functions ──► rustone-xrefs ──► rustone-rtti
 (SHA-256,       sections,          FDEs, thunks,          6 million         types, vtables,
  Build ID)      relocations,       interior targets       references        slots, installers
                 imports, strings
                                                                   │
        knowledge/*.toml ───────────────► rustone-symbols ◄────────┘
                                          discovery mechanisms ─► evidence ─► decision ─► audit
```

Each stage is computed once per executable and kept in the analysis database
([cache.md](cache.md)). A later command that needs a stage reads it back after re-validating it.

## Design decisions

* **Evidence, not scores.** Identification is decided by explicit rules over independent
  observations ([evidence-engine.md](evidence-engine.md)). There is no confidence percentage.
* **No first-match-wins.** If a signature or relation matches several addresses the result is
  `ambiguous` with every candidate listed. Nothing picks the first.
* **One executable, one truth.** Evidence, cached data and registry manifests belong to one
  SHA-256. Nothing is carried from one build to another; there is no cross-version semantic
  recovery in v0.0.1.
* **Ground truth from the compiler, not from the tool.** Function recovery is tested on programs
  compiled on the spot; the truth is the `.symtab` of the unstripped twin, hidden from the engine
  that analyses the stripped one ([function-recovery.md](function-recovery.md)).
* **IDA addresses are comparison data only.** `knowledge/reference/` holds addresses a human found
  with a disassembler. They are used by `symbols verify` to *compare* with what Rustone derived and
  are never an input to resolution.
* **Reports can be re-checked.** `rustone symbols audit` recomputes independence and family counts
  from the stored evidence and fails if the stored status is not what the rules give.

## What is not here

No dynamic analysis, no process attach, no memory reading, no Windows/PE or Mach-O support, no
ABI recovery, no cross-version matching. See [limitations.md](limitations.md) and
[roadmap.md](roadmap.md).
