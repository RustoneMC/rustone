# Advanced function recovery (v0.0.2, stage 2.4)

`rustone_functions::recovery` recovers functions **without** relying on unwind metadata or
symbols, and classifies every start with explicit evidence. It sits next to the Foundation
recovery (`recover_metadata` + `FunctionTable::refine`), which is unchanged and still what the CLI
and cache use (CLI/cache integration is stage 2.6). Everything is static: nothing is executed,
no ABI is confirmed, nothing is `runtime_verified`.

```rust
let base = recover_metadata_with(&bin, /*use_unwind*/ false, /*use_symbols*/ true)?;
let report = recover_advanced(&bin, &base, &inputs, &RecoveryConfig::default())?;
```

The crate is *below* xrefs/RTTI/CFG, so references, vtable slots and thread entries are passed in
through `RecoveryInputs` (`rustone_xrefs::recovery_refs` builds the references). Orchestration
examples: `crates/rustone-rtti/examples/{recovery_eval,bds_recover}.rs`.

## Pipeline

1. **Seeds**: metadata (FDE, symbols, entry), call/jump/address-of references, relocated
   pointers, vtable slots, init/fini arrays. References are aggregated per target.
2. **Recursive traversal** (`traversal.rs`): an allocation-free light decoder follows flow from
   each *enabled* seed, tracking stack offset, resolving jump tables of the `lea/movsxd/add/jmp`
   shape with a bounds check, ending paths at `int3`, `ret`, jumps to believed functions or out
   of the window. A path that ends in a `call` is flagged `TERMINAL_CALL`; **noreturn is never
   assumed**. A detached block entered only by unconditional, frame-released jumps is treated as
   another function (tail call), not as part of this one.
3. **Rounds**: seeds become believed functions when structure is valid and an enabling reference
   comes from a believed referrer (or data/metadata). Newly believed starts inside another traced
   extent trigger a re-trace. Rounds are parallel (rayon) and merged in a fixed order.
4. **Evidence and states** (`evidence.rs`): evidence kinds belong to families (Metadata,
   CodeReference, DataReference, Structure). **Confirmed** = metadata, or ≥2 families.
   **Candidate** = referenced by a call/address-of/data pointer but not enough families.
   **Ambiguous** = start inside a believed extent. **Rejected** = invalid first instruction or
   jump-only support; rejected starts are counted, not listed. Structure counts only with valid
   flow, an exit, balanced stack and alignment after padding. A bare data word in read-only
   data counts for nothing; inside a complete candidate it is treated as a label.
5. **Boundaries** (`boundaries.rs`): a traced end is `Traversal` only if closed by padding, another
   start or the section end; otherwise `PartialTraversal`. Metadata boundaries win.
6. **Ownership** (`ownership.rs`, `conflicts.rs`): interval sweep into Function / Shared /
   Padding / EmbeddedData / Unknown; conflicts (interior reference, fall-through into a function,
   metadata mismatch, overlapping extents) are recorded, never resolved silently.
7. **Thunks** (`thunks.rs`): see [thunk-intelligence.md](thunk-intelligence.md).

Budgets (`max_steps`, `max_functions`, `max_function_insns`, `max_span`, `max_rounds`,
`max_chain`) and a cancellation flag are in `RecoveryConfig`; exhaustion/cancellation is reported
in `stats` and the result is partial, never silently complete.

## What it does not do

No address from the 17-symbol set is used by any mechanism. The matcher is not used for
boundaries. Tail-call analysis is limited to what the traversal sees (above). Jump-table
resolution covers two shapes only.
