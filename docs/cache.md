# The analysis database (cache)

Recovering functions, references and RTTI of a 250 MiB executable takes about two seconds. The
analysis database keeps those results so that the second run takes about 0.4 s. It is a cache:
deleting it never loses anything, and **nothing read from it is trusted without being checked**.

```bash
rustone analyze /path/to/bedrock_server                  # first run computes and writes
rustone analyze /path/to/bedrock_server                  # second run reads
rustone cache stats
rustone cache clear --executable <sha256>                # one executable
rustone --no-cache analyze /path/to/bedrock_server       # neither read nor write
rustone --cache-dir /tmp/rustone-db analyze /path/to/bedrock_server
```

The directory is `--cache-dir`, then `$RUSTONE_CACHE_DIR`, then `$XDG_CACHE_HOME/rustone`, then
`~/.cache/rustone`.

## Layout and isolation

```
<root>/<executable sha-256>/<engine>-s<schema>-<config hash>/{core.rsc, rtti.rsc, symbols-<knowledge digest>.rsc}
```

* **One directory per executable SHA-256.** Data never crosses executables: it is looked up by the
  hash of the bytes that were analysed, and the hash is also written *inside* each file.
* **Engine.** `ENGINE_ID` is the package version plus a digest of the workspace's own sources and
  built-in knowledge, computed at build time (`crates/rustone-cli/build.rs`). Two builds that
  differ in any source never share entries, even with the same version number; stale data from an
  older build is not read, it is simply not found.
* **Schema** (`CACHE_SCHEMA`) and **configuration hash**: a different schema or analysis
  configuration (function-recovery settings) is a different directory.
* **Symbol reports** are additionally keyed by a digest of the knowledge they were resolved with.

## File format

Every file is

```
magic "RSTNCACH" | format u8 | codec u8 | kind u8 | schema u32 | executable sha-256 (32 B)
  | payload sha-256 (32 B) | payload length u64 | payload
```

Payloads are encoded with **Postcard**, chosen by measurement (`cargo run --release -p rustone-cli
--example format_bench -- <exe>`): for functions + xrefs it is 58.4 MiB against 171.3 MiB for JSON
and decodes in 59 ms against 274 ms. JSON remains available as a codec for inspection.

## What is checked on every read

A file is a **hit** only if all of these hold; any failure is a *corrupt* entry, which is reported
(`cache_problems` in the JSON output, a note in the text output), deleted from consideration and
**recomputed from the executable**:

| Check | Defends against |
|---|---|
| size ≤ 1 GiB, checked from file metadata *before* reading | a huge or sparse file making the tool allocate unbounded memory |
| regular file, magic, format, codec, kind | foreign or old files |
| schema equals this build's | data from another layout |
| **executable SHA-256 in the header equals the one being analysed** | a file copied into another executable's directory |
| declared length equals the real payload length | truncation, appended data, a header that lies about a size |
| payload SHA-256 | bit rot, partial writes, accidental edits |
| the payload decodes (Postcard decoding is bounded by the payload) | garbage that passes the checksum |
| **structural invariants** of the decoded value: functions sorted and inside executable memory of *this* executable, every reference inside this executable's image, RTTI types and vtables inside the image | a file that decodes but describes another executable, or one damaged in a way that keeps it decodable |
| **symbol reports are re-audited**: executable matches, no `runtime_verified`, the same ids as the knowledge, and every check of `symbols audit` passes | a stored `static_verified` that the evidence does not support |

**A cached symbol report is never believed more than a fresh one would be.** A tampered report that
promotes a candidate to `static_verified`, or claims `runtime_verified`, is rejected and the
symbols are resolved again (tests: `a_tampered_symbol_report_is_never_used_as_a_source_of_verified_symbols`).

### What the checksum is not

It detects accidents. Someone who can write to the cache directory can also replace the `rustone`
binary, so a forged file with a recomputed checksum is outside the threat model; what the engine
guarantees is that structural invariants and the symbol audit are re-checked regardless.

## Writes

A write goes to a temporary file in the **same directory** (`.tmp-<pid>-<n>`), is flushed and
synced, then renamed over the final name. The rename is atomic, so a reader sees the old file, the
new file or nothing. If the process dies in between (power loss, `kill -9`):

* the final file is intact or absent, never half-written;
* the leftover `.tmp-*` is never read as an entry, is not counted as data, and is reported by
  `rustone cache stats` (a line in the text output, `stale_temp_files` in JSON);
* the next run simply recomputes and writes normally.

Concurrent processes analysing the same executable each write a complete file and the last rename
wins; they produce identical bytes (see determinism below), so which one wins does not matter.

## Determinism

The database is deterministic: two clean runs on the same executable write **byte-identical**
files. The index is sorted, nothing is timestamped and thread count does not change the result
(the parallel stages merge in a fixed order).

## Verified by tests and by a stress run

* `cached_core_data_from_another_executable_is_rejected_by_content`
* `a_file_moved_to_another_executables_directory_is_not_accepted`
* `builds_of_the_engine_do_not_read_each_others_entries`
* `old_formats_other_schemas_and_oversized_files_are_refused`
* `an_interrupted_write_leaves_the_previous_entry_or_none_and_is_reported`
* `concurrent_writers_and_readers_never_see_a_damaged_entry` (4 writers × 40 writes and 4 readers
  for 1.5 s: no reader saw a damaged entry, no temporary file survived)
* `killing_the_process_at_random_moments_never_poisons_the_database` (integration test: the real
  binary is killed with SIGKILL at 60 different moments; after every kill the next run gives the
  same facts as an undisturbed run)
* on the real BDS: the three database files written by two independent clean runs, and by a run
  with `RAYON_NUM_THREADS=1`, are byte-identical (same SHA-256 for each file);
* on the real BDS: 16 runs killed at random moments between 0.05 s and 2 s (9 actually
  interrupted); after every one the next run produced output identical to the reference run, and
  the settled database reports no problems.

## Not covered

* Disk-full and quota errors are reported as "could not write the cache" and the analysis
  continues without it; the behaviour on every filesystem was not tested (only btrfs here).
* There is no size limit or eviction policy: `cache clear` is the only way entries go away.
* `fsync` makes the *file* durable; the directory entry is not separately fsynced, so after a power
  loss a just-written entry may be absent (a miss), never damaged.
