# Benchmarks

Real measurements, reproducible with `benchmarks/run.sh`. They describe one machine on one day.
They are not guarantees, targets or a comparison with other tools.

## Conditions

| | |
|---|---|
| Date | 2026-12-06 |
| CPU | Intel Core i5-13420H (4 performance + 4 efficiency cores, 12 hardware threads, max 4.6 GHz, frequency scaling on) |
| Memory | 16 GiB |
| OS / FS | Linux 7.3.6 (Arch), btrfs |
| Compiler | rustc 1.100.1, `--release` |
| Executable | Bedrock Dedicated Server 1.26.66.1 Linux, 253.2 MiB, SHA-256 `dba89ef4…409887` |
| OS page cache | **warm.** The executable had been read before and the database files were just written. A cold cache could not be measured: dropping the page cache needs root. |
| Rustone database | Separate from the page cache and measured separately: "no db" recomputes everything, "from db" reads and re-validates the files Rustone wrote. |
| **Machine load** | **Not idle.** Another project's benchmark (PostgreSQL + a JVM, from a different session) was running the whole time; `uptime` showed a load average of 5.6–8.4 on 12 threads. The measurements at 4 threads and more compete with it, and the maxima in the tables include its spikes. I did not stop it: it is not mine. |
| Method | `crates/rustone-cli/examples/bench.rs`; one process per thread count; every operation repeated **5 times from scratch** inside a rayon pool of exactly N threads; min / median / max. |

## Thread scaling, BDS 1.26.66.1 (milliseconds: min / median / max of 5)

| Operation | 1 thread | 2 | 4 | 8 | 12 |
|---|---|---|---|---|---|
| SHA-256 of the file | 127 / 134 / 150 | 125 / 137 / 181 | 122 / 141 / 155 | 122 / 135 / 145 | 122 / 131 / 143 |
| ELF parse + hash (`Binary::open`) | 143 / 150 / 187 | 140 / 155 / 224 | 138 / 164 / 174 | 138 / 155 / 168 | 138 / 150 / 163 |
| Function recovery | 74 / 80 / 113 | 76 / 81 / 176 | 72 / 87 / 99 | 71 / 81 / 107 | 72 / 81 / 95 |
| Xref index (6.2 M refs) | 1038 / **1121** / 1451 | 634 / **717** / 1132 | 444 / **547** / 629 | 356 / **432** / 475 | 340 / **426** / 442 |
| RTTI + vtables | 451 / 459 / 550 | 411 / 448 / 562 | 414 / 464 / 518 | 402 / 474 / 544 | 421 / 457 / 507 |
| Symbols (17, from loaded data) | 645 / **702** / 710 | 514 / **520** / 616 | 425 / **493** / 506 | 424 / **457** / 525 | 381 / **440** / 448 |
| Full analysis, no database | 2646 / **2813** / 2924 | 2077 / **2161** / 3373 | 1764 / **2043** / 2173 | 1702 / **1869** / 2067 | 1589 / **1855** / 2018 |
| Full analysis + database write | 2903 / 3137 / 3192 | 2327 / 2461 / 2884 | 2012 / 2131 / 2408 | 1947 / 2095 / 2264 | 1899 / 1921 / 2235 |
| Full analysis from the database | 147 / 160 / 164 | 148 / 161 / 167 | 144 / 151 / 180 | 143 / 157 / 162 | 144 / 147 / 163 |
| Peak RSS of the benchmark process (MiB) | 1705 | 1714 | 1774 | 1802 | 1789 |

What this shows, and what it does not:

* Only two stages use more than one thread: the **xref index** (1121 → 426 ms, 2.6× at 12 threads;
  nearly flat from 8 to 12, which on this CPU is the 8 performance cores plus 4 slower ones) and the
  **symbol stage** (702 → 440 ms, 1.6×). Hashing, parsing, function recovery and RTTI are
  single-threaded; their columns differ only by noise.
* The full analysis goes from 2.8 s to 1.9 s (1.5×). The serial stages are the floor.
* With a load average above 5 from another process, differences between 4, 8 and 12 threads are
  within what the contention can explain for the stages that scale little. Only the 1 → 2 → 4
  trend of the xref index is clearly larger than the noise.
* "From the database" is dominated by hashing the executable (≈ 130–150 ms) so that the
  database entry can be bound to its SHA-256. Reading and re-validating the stored analysis is the
  remainder.
* The benchmark process's RSS (1.7–1.8 GiB) is **not** the RSS of the tool: the benchmark keeps the
  file bytes, several complete analyses and database copies alive in one process, five times over.
  See the next section for the tool.

## The tool itself (`rustone analyze`, default threads = 12), 5 runs each

| | wall time | peak RSS |
|---|---|---|
| no database (`--no-cache`) | 1.70 – 2.02 s | 569 – 573 MiB |
| first run, writing the database | 2.08 – 2.30 s | 641 – 643 MiB |
| from the database | 0.38 – 0.41 s | 475 MiB |

Database on disk (Postcard): **100.6 MiB** in 3 files: functions + xrefs 58.4 MiB, RTTI 42.2 MiB,
symbol report 20 KiB. JSON would have been 171.3 MiB for functions + xrefs alone, and decoded 4.6×
slower (59 ms vs 274 ms); that measurement is why Postcard is the default (`cargo run --release -p
rustone-cli --example format_bench -- <exe>`).

## BDS 1.27.0.20 preview (12 threads, 5 runs)

| Operation | min / median / max (ms) |
|---|---|
| ELF parse + hash | 144 / 155 / 161 |
| Function recovery | 82 / 85 / 90 |
| Xref index | 366 / 412 / 422 |
| RTTI + vtables | 17 / 19 / 20 |
| Full analysis, no database | 1235 / 1353 / 1508 |
| Full analysis from the database | 139 / 163 / 166 |

Peak RSS of the benchmark process 1504 MiB; database 61.9 MiB. RTTI takes 19 ms instead of 457
because the preview carries almost no RTTI: 1 383 types against 59 500 (see [bedrock-data.md](bedrock-data.md)).

## Preliminary baseline versus final

The preliminary figures are from the earlier phase of this version, on the same executable and
machine. They were never targets.

| | preliminary | final | note |
|---|---|---|---|
| Hash + open | ≈ 165 ms | 142 – 149 ms | |
| Functions + xrefs | ≈ 820 ms | 705 – 728 ms | |
| RTTI | ≈ 404 ms | 434 – 449 ms | slightly slower: it now keeps 68 hierarchies it used to drop and reads names up to 16 KiB |
| Symbols | ≈ 342 ms | 406 – 413 ms | slower: more mechanisms (entry stub, thread creation, closures), and every result is audited |
| Peak RSS | 603 MiB | 569 – 573 MiB | |
| Run with database | 396 ms | 378 – 407 ms | |
| Database | 89.7 MiB | 100.6 MiB | +10.9 MiB. The RTTI file stores the recovered long names and the 68 hierarchies; I did not measure how the increase splits between them |
| Statuses (17 symbols) | 4 verified, 6 candidate, 7 unresolved | 5 verified, 8 candidate, 4 unresolved | the verification rule is *stricter* now (two kinds of evidence); see [symbol-database.md](symbol-database.md) |
| Agreement with the IDA reference | 5 of 8 | 8 of 8 | comparison only; the reference is never used to resolve |
| Tests | CLI: 16 | whole workspace: 122 | |

Differences of a few percent between phases are within the run-to-run spread shown above, and the
machine was loaded; the slower RTTI and symbol stages are explained by added work, the faster ones
should not be read as optimisations.

## Reproducing

```bash
cargo build --release
benchmarks/run.sh /path/to/bedrock_server        # all thread counts, JSON in benchmarks/results/
target/release/rustone --json --no-cache analyze /path/to/bedrock_server | jq '.stages, .peak_rss_bytes'
```

The raw results of the run in this document are in `benchmarks/results/`.


## Semantic engine (v0.0.2), BDS 1.26.66.1

`cargo run --release -p rustone-semantic --example bench -- <exe> --json`; raw data in
`benchmarks/results/semantic-0.0.2.json`. A deterministic sample of every size class (every
*k*-th function of the class, so two runs measure the same functions), 5 repetitions, page cache
warm. **The machine was shared**: load average 7.35 at the start of the recorded run (3.3 in an
earlier run of the same binary), so absolute figures are pessimistic and noisy. Memory baselines
drift upwards between thread counts because glibc keeps freed arenas; the "extra peak" column is
the peak RSS reached *above* the resident size at the start of that measurement.

Size classes are by function length from the unwind table: small < 256 B, medium 256 B – 4 KiB,
large 4 KiB – 64 KiB, extreme ≥ 64 KiB. "Common function" in the targets below means *medium*.

Per-function wall time, single thread (µs: min / median / max):

| Class | n | Instructions (min / med / max) | CFG + lift + data-flow + normalize + fingerprint | Lift only (decode + IR) |
|---|--:|---|---|---|
| small | 400 | 1 / 11 / 73 | 4.6 / **26.5** / 162 | 0.4 / **5.6** / 44 |
| medium | 400 | 44 / 140 / 859 | 119 / **369** / 2 303 | 33 / 112 / 660 |
| large | 60 | 874 / 1 183 / 8 530 | 2 287 / 3 545 / 29 532 | 725 / 1 010 / 6 695 |
| extreme | 8 | 12 831 / 17 439 / 39 743 | 33 644 / 51 940 / 123 950 | 8 419 / 11 528 / 27 565 |

Time is dominated by CFG construction (decode, lift, block partition): 70–80 % at every size.
Memory of the single largest function of each class: small 0.3 MiB, large 7.3 MiB, extreme
70 MiB (a 39 743-instruction function, about 1.8 KiB per instruction). The eight real functions of
[semantic-validation.md](semantic-validation.md) needed 0.3–27 MiB each.

Throughput, all 868 sampled functions fingerprinted in parallel (ms: min / median / max of 5):

| Threads | min | median | max | extra peak RSS |
|--:|--:|--:|--:|--:|
| 1 | 963 | 1 035 | 1 042 | 86 MiB |
| 2 | 596 | 650 | 666 | 88 MiB |
| 4 | 401 | 430 | 575 | 34 MiB |
| 8 | 367 | 407 | 503 | 329 MiB |
| 12 | 319 | 372 | 413 | 95 MiB |

(The earlier, less loaded run measured 827 ms median at 1 thread and 230 ms at 8; 12 threads was
slower than 8 there, 330 ms, which is what a machine with 4 performance and 8 efficiency threads
doing other work looks like. Speed-up from 1 to 8 threads: 3.6× at load 3, 2.5× at load 7.)

Against the v0.0.2 targets: lifting a small function < 100 µs **met** (median 5.6 µs, max 44 µs
of the sample); fingerprinting a common (medium) function < 10 ms **met** (median 0.37 ms, max
2.3 ms); an extreme function is bounded by the configurable budget (the 18 053-instruction
`CommandRegistry` constructor takes 46–55 ms); determinism 100 % (every repetition, every thread
count, identical fingerprints, checked by the benchmark itself and by tests); silent loss of
unmodelled effects: none found (each unmodelled instruction is counted and widens the effects).

Not measured: cold page cache; whole-binary semantic analysis of all 578 069 functions (the engine
is meant to be used on demand; at the measured ~1 ms/function mean it would be minutes, which is
not claimed or tested); other machines.

## Matcher (v0.0.2, experimental)

Real BDS, one run on the release/preview pair, 12 threads, load average 3.45 at start (another project was
running), warm page cache, `target/release/examples/bds_match`. **One repetition: treat as indicative.**

| item | measured | target (§20) |
|---|---|---|
| load + function/xref/RTTI recovery (fingerprinting not involved) | 2.07 s release, 1.65 s preview | not a target |
| index build | 0.65 s (578 069 fns) / 0.59 s | <= 10 s: met |
| index memory | 83.5 MiB / 71.0 MiB (RSS growth 161 MiB for both) | <= 512 MiB: met |
| retrieval | 0.14 - 2.0 ms | <= 20 ms: met |
| ranking after deep analysis | 3 - 250 ms (largest function 93 KiB) | <= 100 ms: **missed for the biggest functions** |
| deep analysis of 24 candidates | 20 - 780 ms (fingerprinting included) | per pair <= 10 ms: met for small, **missed** for functions over ~5 KiB (~5-30 ms per pair) |
| peak RSS | 1295 MiB | <= 2 GiB: met |
| silently accepted ambiguities | 0 (duplicates are `Ambiguous`) | 0: met |

Synthetic corpus runs take ~0.5 s per 2170 queries. Cold cache, repetitions and thread scaling for the matcher were
not measured.
