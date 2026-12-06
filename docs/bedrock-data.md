# Bedrock Data integration

[Bedrock Data](https://github.com/RustoneMC/bedrock-data) is a separate project that discovers,
downloads, inspects and records builds of the Bedrock Dedicated Server. Rustone consumes **its
published data contract**, never its code or repository. Rustone never downloads a server and
never redistributes one; the executable is always a file you give it.

```bash
# the registry is a directory of JSON files (layout 1 or layout 2)
rustone analyze /path/to/bedrock_server --registry /path/to/bedrock-data/registry
rustone events consume /path/to/events --registry /path/to/registry
```

## What Rustone reads

| File | Used for |
|---|---|
| `index.json` | layout detection (`schema_version` 1 or 2) and where the other files are |
| `builds/<executable sha-256>.json` | the manifest of **one** executable: hashes, size, platform, architecture, Build ID, version, channel |
| `events/*.json` (layout 2) | events Bedrock Data produced: a build or a release was discovered, a preview appeared |

Both are validated against JSON Schemas vendored in `schemas/` (`build.schema.json`,
`event.schema.json`). Events may be a directory of pretty-printed files, JSON Lines, a JSON array, or
a mix.

## One manifest, one executable

Before a manifest is used, the executable is checked against it:

| Check | Source of truth on the Rustone side |
|---|---|
| SHA-256 | computed from the file's bytes |
| size | file size |
| architecture / platform | the ELF header (`x86_64`, Linux) |
| Build ID | the `NT_GNU_BUILD_ID` note |

What happens when they disagree, verified against copies of the **real** registry
(the real one was never modified: its files hash to the same value before and after):

| Scenario | Result |
|---|---|
| unmodified real registry, release 1.26.66.1 | all five checks pass; exit status 0 |
| the release manifest copied to the file name of **another** executable (preview) | **error**: the manifest "describes executable `dba89ef4…`, not the one its file name says"; nothing is attributed to the registry |
| the manifest of the **Windows** build stored under the Linux build's name | the same error |
| the manifest records a size one byte different | `size fail`, a note `the executable does NOT match its registry manifest: size`, exit status **2**; the registry information is not used for anything |
| the manifest records a different Build ID | `build_id fail`, the same note, exit status 2 |

The analysis itself never depends on the registry: the registry only adds an identity cross-check
and the recorded version. Nothing is transferred from one executable to another.

## Events shape the plan, not the facts

An event can carry an analysis requirement (for example *full re-analysis*, *manual review*,
*nothing to do*). `rustone analyze --registry` follows it: a manual-review requirement runs no
analysis and says so; "nothing needed" runs nothing and says how to analyse anyway. None of the 8
real events carried a requirement, so every plan was the default full analysis. The plan only
chooses which stages to run on *this* executable; it never imports results from another.

## Layouts

Layout 1 (what is published today) has `index.json`, `channels/`, `releases/`, `builds/`. Layout 2
adds `events/`, `fingerprints/`, `packages/` and `lineage.json`. Both were exercised for real:

* **Layout 1** with the real `bedrock-data/registry` (the Linux release is a recorded build).
* **Layout 2** with a **scratch copy** of that registry migrated by Bedrock Data's own
  `registry migrate`, and the 8 events its commands produced (`release_discovered`,
  `preview_discovered`, `build_discovered` for both platforms and both versions). Those events are
  genuine output of Bedrock Data, not hand-written; they are kept in
  `fixtures/registry-sample/events/` (metadata only, no executables).
* Tests additionally run the same checks against registries patched to describe a locally compiled
  fixture, so they need neither the proprietary executable nor the sibling repository.

```bash
rustone events consume fixtures/registry-sample/events
```

```
event id      kind                build                      requirement  plan  registry
evt_7f724c64  release_discovered  1.26.66.1 release windows  -            -     -
...
evt_b263c5bf  build_discovered    1.26.66.1 release linux    -            -     in registry
8 valid event(s)
no analysis data is carried over from a previous build: each plan applies to the new executable only
```

## Release and preview, compared

Both executables were analysed from scratch with the same knowledge file and **nothing carried
from one to the other**. The registry knows both (layout 2, all five manifest checks pass for each).

| | release 1.26.66.1 | preview 1.27.0.20 |
|---|---|---|
| SHA-256 | `dba89ef4…409887` | `8e126a05…ff5db` |
| Build ID | `5c51eac8…` | `a128aa4d…` |
| size | 253.2 MiB | 257.6 MiB |
| confirmed functions | 577 713 | 594 581 |
| thunks | 36 166 | 38 479 |
| references | 6 197 923 | 6 334 596 |
| RTTI types (vtables) | 59 500 (50 079) | 1 383 (1 125) |
| symbols | 5 verified, 8 candidate, 4 unresolved | 4 verified, 9 candidate, 4 unresolved |

Differences in the symbols:

* `command_registry_ctor` is `static_verified` in the release and a `candidate` in the preview: its
  corroboration through closure types needs RTTI the preview does not carry (the corroboration is
  reported as a *failed strategy*, and the strings alone give the candidate).
* `server_instance_start` is a `candidate` in both. In the preview the function that creates the
  server thread is not among the 257 functions the resolved loop calls directly, so that
  corroboration is reported as a **failed strategy** (it is optional, so it does not veto). Whether the call
  chain changed in the preview or the loop candidate is not the right function for that build was
  not investigated; the symbol stays a candidate either way.
* The four command symbols without a rule are unresolved in both.

**This is a comparison of two independent analyses, not a statement that any function in the
preview "is the same" as one in the release.** Addresses differ in every symbol; Rustone does not
map functions between versions, does not infer that an address that resolved in one build resolves
the same symbol in another, and there is no automatic migration of results. Resolving the same
definition on both builds being possible says that the definition (strings, relations) still
holds, not that the function's behaviour is unchanged.

## What is not implemented

Downloading, signature verification of the registry, fingerprint-based matching of functions
between builds, and any use of the registry's `lineage.json` or `fingerprints/`. Layout 2's extra
files are accepted and ignored.
