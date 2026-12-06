# Semantic fingerprints

```rust
pub struct FunctionFingerprint {
    pub schema_version: u32,             // SCHEMA_VERSION = 1
    pub raw: FingerprintHash,            // bytes
    pub instructions: FingerprintHash,   // normalized instruction stream
    pub control_flow: CfgFingerprint,
    pub calls: CallFingerprint,
    pub data: DataFingerprint,
    pub dataflow: Option<DataFlowFingerprint>,   // absent if the data-flow hit its budget
    pub completeness: AnalysisCompleteness,
}
```

**An equal digest is evidence, not proof of equivalence.** The digests are over a model (lifted IR,
this crate's CFG, the data-flow facts). Two functions can agree on everything modelled and differ
in what is not; `completeness` says how much was modelled.

## Hashing

SHA-256 truncated to 128 bits, always through `DomainHasher`: the domain
(`rustone.fp.raw`, `.instructions`, `.cfg`, `.calls`, `.calls.multiset`, `.data`, `.dataflow`) and
the schema version are hashed first, and every field is fixed-width or length-prefixed. A value
valid for one family cannot collide *by construction* with an input of another. Serialization is
byte-exact and independent of thread count, hash-map order or address (tested: 1 vs 8 threads give
identical JSON).

## The six families

| Family | What it is | Not in it |
|---|---|---|
| `raw` | the function's bytes (for unknown extent, the blocks found, in address order) | — (this *is* the byte baseline) |
| `instructions` | the normalized stream ([instruction-normalization.md](instruction-normalization.md)) | register names, block order, absolute addresses, frame code |
| `control_flow` | blocks, edges by layout-independent category (unconditional, conditional, tail, indirect, unresolved), loops with depth and canonical header, SCCs, cyclomatic complexity, irreducible edges, canonical edge list and immediate dominators | fall-through vs jump, true vs false side |
| `calls` | ordered call sequence by class (local function ordinal, import name, thunk, indirect register / memory with slot), a second **multiset** digest ignoring order, imports, virtual-dispatch slots | callee RVAs |
| `data` | string contents (hashed), constants other than 0/1/−1, argument-field accesses `(arg, offset, width, access)`, counts of global/imported references and stack slots | data addresses |
| `dataflow` | arguments read / forwarded, return shape (`rax` written, passthrough, `xmm0`), operation histogram, atomic ops, unknown memory effects, use-def shape | — |

Each family also exposes its readable features (`blocks`, `loops`, `imports`, `strings`, …), not
just the digest.

## Completeness

```
CompleteWithinModel | Partial | BudgetExceeded | Unsupported
```

plus the numbers: instructions, fully modelled, partially modelled (exact register effects, not
modelled: `cdqe`…), unknown, unresolved indirect jumps, unknown memory effects, calls (every call
is an unknown callee), dataflow converged, CFG complete, CFG reasons, and a list of limitations in
words. `CompleteWithinModel` means *within the implemented model*; it says nothing about the full
semantics of the CPU. Because SIMD zero idioms and `cmpxchg` are unmodelled, most large real
functions are `Partial`: on the real server, all eight functions measured are.

## Interface for the matcher

* `FunctionFingerprint::features() -> Features`: named sets of 64-bit item hashes
  (`cfg.shape`, `cfg.edge_kinds`, `calls.imports`, `calls.virtual_slots`, `calls.kinds`,
  `data.strings`, `data.constants`, `data.fields`, `flow.operations`, `flow.args`). Counts are
  bucketed by `log2`, so a function that grows slightly keeps most items.
* `FunctionFingerprint::compare(&other) -> Result<FingerprintComparison, CompareError>`: per
  family `Identical | Different | Unavailable`, Jaccard similarity per feature set, the features
  one side has and the other lacks, and a note that similarity is not a probability. **Schemas must
  match exactly**; otherwise `IncompatibleSchema`. A family that is `FingerprintHash::ZERO`
  (absent: budget) is `Unavailable`, never `Different`.
* `jaccard(&[u64], &[u64])` on sorted unique slices; `fingerprint_many(...)` computes fingerprints
  in parallel and keeps only the fingerprints.

There is **no ranking, no global candidate search and no acceptance threshold** in this crate;
that is the matcher's job.
