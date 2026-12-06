# Rustone

Binary intelligence for the **Minecraft Bedrock Dedicated Server** (Linux, x86-64): what is in the
executable, with the evidence for every claim. Version **0.0.1 "Foundation"**.

Rustone analyses a file. It never runs, patches, hooks or injects a server, never downloads one and
never redistributes one. Everything it says is *static*: it tells you where functions are, which
function a symbol most likely is and **why**, and what it could not establish. See
[docs/verification-levels.md](docs/verification-levels.md) for the difference between recovering a
function, identifying it, confirming its ABI and validating it at run time. Only the first two
exist here, and only statically.

## Build

```bash
cargo build --release          # Rust 1.90 or newer; produces target/release/rustone
cargo install --path crates/rustone-cli
```

## Try it

Any ELF64 x86-64 executable works for the generic commands; `rustone` can analyse itself:

```bash
rustone binary info      target/release/rustone
rustone binary sections  target/release/rustone
rustone binary functions target/release/rustone --limit 10
rustone binary strings   target/release/rustone --contains "rustone" --limit 5
rustone binary disasm    target/release/rustone --address "$(rustone --json binary info target/release/rustone | jq .header.entry)" --count 10
```

On a Bedrock Dedicated Server you supply (`bedrock_server`, Linux build):

```bash
rustone analyze /path/to/bedrock_server                         # functions, xrefs, RTTI, 17 symbols
rustone analyze /path/to/bedrock_server --registry /path/to/bedrock-data/registry
rustone binary rtti    /path/to/bedrock_server --limit 5
rustone binary vtables /path/to/bedrock_server --limit 5
rustone binary xrefs   /path/to/bedrock_server --string "Level - tick"

rustone symbols list    /path/to/bedrock_server
rustone symbols explain /path/to/bedrock_server --symbol command_registry_ctor
rustone symbols audit   /path/to/bedrock_server                 # evidence, independence, checks
rustone symbols verify  /path/to/bedrock_server --reference knowledge/reference/ida-bds-1.26.66.1-linux.toml

rustone events consume fixtures/registry-sample/events          # Bedrock Data events
rustone cache stats
rustone --json analyze /path/to/bedrock_server | jq '.stages, .peak_rss_bytes'
```

Examples that pipe to `jq` need [jq](https://jqlang.org/) installed.

The first `analyze` of a 253 MiB server takes about two seconds and writes a 100 MiB database;
the next takes under half a second ([docs/benchmarks.md](docs/benchmarks.md),
[docs/cache.md](docs/cache.md)). `--no-cache` turns the database off.

Results look like this (Linux 1.26.66.1, from `rustone symbols list`):

```
id                       status           address    cand.  name
server_thread_entry      static_verified  0xa16e250  1      server thread entry (hypothesis)
main                     static_verified  0x4930b20  1      main
command_registry_ctor    static_verified  0xa0c8160  1      CommandRegistry::CommandRegistry
dedicated_server_loop    candidate        0x497adb0  1      dedicated server loop
…
17 symbols … 5 static_verified, 8 candidate, 0 ambiguous, 0 rejected, 4 unresolved
(static identification only; none is runtime verified, and ABIs are unverified)
```

`static_verified` is deliberately hard to reach (two independent observations of two different
kinds). A `candidate` is a unique address with thinner evidence, not a guess.

## What is in the box

| Crate | Does |
|---|---|
| `rustone-binary` | bounds-checked ELF64 loader, relocations, imports, strings |
| `rustone-functions` | function recovery from unwind metadata, symbols and control flow |
| `rustone-xrefs` | cross-reference index |
| `rustone-rtti` | Itanium RTTI, hierarchies, vtables |
| `rustone-scanner` | byte-signature engine (ambiguity-aware) |
| `rustone-evidence` | what counts as independent evidence, and the rules that decide |
| `rustone-symbols` | knowledge files, resolution, start-up analysis, audit |
| `rustone-ir` | typed register-transfer IR and x86-64 lifter (v0.0.2, in progress) |
| `rustone-cfg` | per-function CFG, dominators, loops, jump tables, CSR call graph (v0.0.2, in progress) |
| `rustone-semantic` | data-flow, conservative normalization, semantic fingerprints (library; v0.0.2, in progress) |
| `rustone-bedrock` | Bedrock Data registry integration (data contract only) |
| `rustone-cli` | the `rustone` command and the analysis database |

## Documentation

| | |
|---|---|
| [verification-levels.md](docs/verification-levels.md) | function recovery vs identification vs ABI vs dynamic validation |
| [architecture.md](docs/architecture.md) | crates, data flow, decisions |
| [data-formats.md](docs/data-formats.md) | every input and output format |
| [function-recovery.md](docs/function-recovery.md) | method and measured precision / recall |
| [rtti.md](docs/rtti.md) | RTTI and vtables, and the 68-case investigation |
| [evidence-engine.md](docs/evidence-engine.md) | independence, families, decision rules, audit |
| [symbol-database.md](docs/symbol-database.md) | knowledge files and resolution |
| [command-intelligence.md](docs/command-intelligence.md) | start-up chain, CommandRegistry, what is unresolved |
| [cache.md](docs/cache.md) | the analysis database |
| [bedrock-data.md](docs/bedrock-data.md) | registry integration, release vs preview |
| [ir.md](docs/ir.md) / [control-flow-graph.md](docs/control-flow-graph.md) | IR and CFG / call graph (v0.0.2, in progress) |
| [dataflow.md](docs/dataflow.md) / [instruction-normalization.md](docs/instruction-normalization.md) | abstract interpretation and normal form |
| [semantic-fingerprints.md](docs/semantic-fingerprints.md) / [semantic-matcher.md](docs/semantic-matcher.md) | fingerprint families and the experimental cross-build matcher; see also [candidate-index](docs/candidate-index.md), [match-ranking](docs/match-ranking.md), [contextual-matching](docs/contextual-matching.md), [matcher-validation](docs/matcher-validation.md) |
| [semantic-validation.md](docs/semantic-validation.md) | tests, corpora, the eight real functions, defects found |
| [benchmarks.md](docs/benchmarks.md) | measurements and conditions |
| [limitations.md](docs/limitations.md) / [roadmap.md](docs/roadmap.md) | what it does not do |

## Development

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
RUSTONE_REQUIRE_FIXTURES=1 cargo test --workspace      # builds C/C++ fixtures with gcc, needs objcopy
RUSTONE_REQUIRE_CLANG=1 RUSTONE_REQUIRE_FIXTURES=1 cargo test --workspace   # and with clang
bash scripts/check-repo.sh                              # no executables, caches, credentials or IDA files
benchmarks/run.sh /path/to/bedrock_server
```

Without the `REQUIRE` variables, tests that need a compiler skip themselves instead of failing.
The repository contains no Bedrock server and no analysis cache; tests build their own fixtures.

Endstone's public documentation was read as technical background only; none of its code, layouts or
catalogue is used.
