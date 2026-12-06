# Data formats

Every format Rustone reads or writes, in one place. All JSON is produced with `--json`; every
number that is an address is a plain integer (decimal in JSON, hexadecimal in text).

| Format | Direction | Defined by | Details |
|---|---|---|---|
| Executable | in | ELF64, x86-64, little-endian, PIE or not | untrusted; every offset checked |
| Knowledge (TOML) | in | `crates/rustone-symbols/src/knowledge.rs`, schema `1` | [symbol-database.md](symbol-database.md) |
| Reference values (TOML) | in | `crates/rustone-symbols/src/reference.rs` | comparison only |
| Bedrock Data registry (JSON) | in | `schemas/build.schema.json`, `schemas/event.schema.json` | [bedrock-data.md](bedrock-data.md) |
| Analysis report (JSON / text) | out | `rustone analyze` | below |
| Symbol report (JSON / text) | out | `rustone symbols list|scan` | [symbol-database.md](symbol-database.md) |
| Audit (JSON / text) | out | `rustone symbols audit` | [evidence-engine.md](evidence-engine.md) |
| Analysis database (binary) | in/out | `crates/rustone-cli/src/cache.rs` | [cache.md](cache.md) |

## The executable

Accepted: ELF64 little-endian x86-64 (`ET_DYN` PIE or `ET_EXEC`). Anything else is refused with
the reason (a 32-bit file, a big-endian file, a truncated file, a section or program header that
points outside the file, overlapping or overflowing ranges). Relocations understood:
`R_X86_64_RELATIVE`, `R_X86_64_GLOB_DAT`, `R_X86_64_JUMP_SLOT`, `R_X86_64_64`, and `DT_RELR` packed
relative relocations. The identity of an executable is its **SHA-256** (and its GNU Build ID when
it has one); nothing is cached or compared under any other name.

The BDS is linked at image base 0, so for it VA = RVA = the address a disassembler shows. Addresses
in the three types `Va` (link-time), `Rva` (offset from the image base) and `FileOffset` are
distinct types in the code and cannot be mixed up.

## `rustone analyze --json`

```text
{
  "tool":       { "name", "version", "cache_schema" },
  "executable": { "sha256", "build_id", "size" },
  "functions":  { "confirmed", "candidates", "thunks", "interior_targets", "fde_count",
                  "fde_rejected", "symbol_functions", "unknown_region_bytes", "padding_bytes",
                  "anomalies", … },
  "xrefs":      { "total", "build": { instruction and reference counts } },
  "rtti":       { "typeinfo_candidates", "classes", "single_inheritance", "multiple_inheritance",
                  "hierarchies_proven", "unclassified", "demangle_failures", "vtables",
                  "secondary_vtables", "vtable_slots", "thunk_slots", "vtables_truncated",
                  "pure_virtual_slots" },
  "symbols":    { symbol report },
  "comparison": [ { symbol, outcome, resolved, reference } ]     // only with reference data
  "bedrock":    { registry layout, manifest checks }             // only with --registry
  "stages":     [ { "stage", "millis", "from_cache", "cache_bytes" } ],
  "peak_rss_bytes": …,
  "cache_problems": [ … ],                                       // entries found damaged and recomputed
  "notes":      [ … ]
}
```

`rustone analyze` exits with status 2 when the executable does not match its registry manifest, 1
for an error, 0 otherwise. A disagreement with the reference values is shown in `comparison` but
is not an exit status. `rustone symbols verify` and `symbols audit` exit 2 when one of their
checks fails.

## Function entries (`rustone --json binary functions`)

```json
{ "start": 69048480, "len": 43, "class": "confirmed", "sources": ["eh_frame", "entry_point"],
  "thunk": false, "exact_containment": true,
  "limitation": "start and length come from unwind metadata; the unwind table says where the function is, not what it is" }
```

`len` 0 means *unknown* (candidates). `limitation` states in words what the record does **not**
establish. Cross-reference kinds: `call`, `jump`, `cond_jump`, `address_of`, `data_access`,
`indirect_through_memory`, `pointer` (a relocated pointer in data) and `literal_pointer`.

## Evidence in a symbol report

```json
{ "id": 33, "kind": "StringReference", "family": "lexical", "validation": "accepted",
  "supports": true, "origin": "string-xref", "roots": [33],
  "description": "string \"ScoreboardObjectives\" at 0x112516a is referenced by the instruction at 0xa0c923e, inside the function starting at 0xa0c8160" }
```

`roots` are the observations the item ultimately rests on; two items are independent when their
roots are disjoint. `validation` is `accepted`, `rejected` or `inconclusive`; only accepted items
that identify (not boundary / instruction-property checks) support a result.

## Versioning

| What | Where | Changes when |
|---|---|---|
| Knowledge schema | `schema = 1` in each TOML | the knowledge format changes incompatibly |
| Cache format byte | file header (currently 2) | the file framing changes |
| `CACHE_SCHEMA` (currently 3) | file header and directory name | the *content* of any cached structure changes |
| Engine id | directory name: version + source digest | any source or built-in knowledge changes |
| Registry `schema_version` | `index.json` | decided by Bedrock Data; Rustone accepts 1 and 2 |

JSON field names are not yet promised to be stable across 0.x versions.
