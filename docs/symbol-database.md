# The symbol database: knowledge files and resolution

"Symbol database" in Rustone means the **knowledge**: TOML files that say *how to find* named
functions in an executable. They contain no addresses and no byte offsets copied from one build.
The shipped knowledge is `knowledge/symbols/command_intelligence.toml` (embedded in the binary);
more files can be added with `--knowledge`. Results are computed per executable and stored in the
analysis database ([cache.md](cache.md)).

```bash
rustone symbols list    /path/to/bedrock_server                       # states and addresses
rustone symbols explain /path/to/bedrock_server --symbol main         # every step for one symbol
rustone symbols audit   /path/to/bedrock_server                       # evidence, independence, checks
rustone symbols scan    /path/to/bedrock_server                       # recompute, ignoring a cached report
rustone symbols verify  /path/to/bedrock_server --reference knowledge/reference/ida-bds-1.26.66.1-linux.toml
rustone symbols list /path/to/exe --knowledge my.toml --no-builtin-knowledge
```

## A definition

```toml
schema = 1

[[symbols]]
id    = "level_tick"
name  = "Level::tick"
notes = "References its own profiler tag and is called by Minecraft::update."

[symbols.abi]                       # what the author EXPECTS; carried through, never verified
calling_convention = "sysv-x86-64"
parameters = ["Level*"]
status = "unverified"               # anything claiming "verified" is refused when the file loads

[symbols.discovery]                 # every mechanism listed must agree on the same address
strings = ["Level - tick"]          # the function references all of these exact strings
callers = ["minecraft_update"]      # and is called directly by the function resolved for that symbol

[symbols.validation]                # optional; the defaults are 2 observations of 2 kinds
min_independent_evidence = 2
min_evidence_families    = 2
```

## Discovery mechanisms

| Field | Finds | Evidence kind |
|---|---|---|
| `strings` (+ `strings_mode = "all" \| "any"`) | functions referencing exact strings | `string_reference` |
| `signature = [{ pattern, resolve, sections }]` | byte patterns with wildcards and `rel32` / `add` resolution; **more than one match is ambiguous, never first-wins** | `byte_pattern` |
| `callers = [ids]` / `callees = [ids]` | direct call relations to/from other resolved symbols | `direct_caller` / `direct_callee` |
| `rtti = "Name"`, `vtable_slot = n` | the function in slot *n* of the class's primary vtable | `rtti_type`, `vtable_slot` |
| `closures = { enclosing, min_closures }` | the function that installs the vtables of at least *n* lambda wrappers named after an enclosing function ([command-intelligence.md](command-intelligence.md)) | `rtti_type` |
| `main_from_entry = true` | `main`, from the ELF entry stub | `relocation` |
| `is_thread_entry = true` | start routines handed to `pthread_create` | `relocation` |
| `creates_thread_running = "id"` | the function that passes the resolved symbol to `pthread_create` | `relocation` |
| `optional = ["callers", …]` | marks mechanisms as corroborating only ([evidence-engine.md](evidence-engine.md)) | – |

Symbols are resolved in dependency order (a symbol that names another in `callers`, `callees` or
`creates_thread_running` waits for it); cycles are refused when the file loads. A relation to an
anchor that is not `static_verified` is recorded as `inconclusive` and not counted.

## Pending targets

```toml
[[pending]]
id    = "command_registry_add_enum_values"
name  = "CommandRegistry::addEnumValues"
notes = "No string or call relation known."
```

A `[[pending]]` entry is a target that was asked for and for which **no evidence-based rule is
known**. It is reported as `unresolved` with that reason, so that a report never silently omits
what it did not search for. Writing a rule that "happens to match something" (for example *slot 0
of some vtable*) would yield a candidate with a real name and no evidence behind it.

## What a report contains

`symbols list --json` (abridged):

```json
{
  "executable": "dba89ef4…",  "build_id": "5c51eac8…",  "image_base": 0,
  "results": [{
    "id": "server_thread_entry",
    "status": "static_verified",
    "address": 169271888,
    "candidates": [{ "address": 169271888, "independent_evidence": 3, "evidence": [0,1,2,3,4] }],
    "mechanisms": [{ "label": "strings (all)", "candidates": 1, "failure": null }, …],
    "reasons": ["unique candidate with 3 independent piece(s) of evidence (>= 2 required) …"],
    "abi": { "calling_convention": "sysv-x86-64", "status": "unverified" }
  }],
  "evidence": [ … ]
}
```

Every address in a result has the evidence that produced it; every mechanism that ran appears
with how many candidates it found and why it failed, if it did.

## Comparison with manual reference values

`knowledge/reference/ida-bds-1.26.66.1-linux.toml` holds eight addresses a person found with a
disassembler on **one** executable (identified by SHA-256). `symbols verify --reference` and
`analyze` compare Rustone's results with them and report `Agrees`, `Diverges`,
`AmbiguousIncludesReference` or `NotResolved`. The
reference values:

* are never read while resolving (the resolver does not receive them; only the separate compare
  step does) and never returned in place of a result;
* are refused for any other executable (a different SHA-256);
* are one analyst's reading, not ground truth. On the release, Rustone's independently derived
  results agree with all eight.

```
symbol                  outcome  resolved   reference
main                    Agrees   0x4930b20  0x4930b20
dedicated_server_start  Agrees   0x4973590  0x4973590
…                       8 of 8
```
