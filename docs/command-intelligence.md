# Command intelligence and start-up intelligence

What Rustone v0.0.1 can and cannot say about the start-up path and the command system of the Linux
Bedrock Dedicated Server. Everything here is **static** and every ABI is **unverified**
([verification-levels.md](verification-levels.md)). The knowledge lives in
`knowledge/symbols/command_intelligence.toml`: it contains **no addresses**, only how to look.

## Start-up chain

Each step is derived from the one before it, on the executable given. No address is written
anywhere.

```
ELF entry ── calls __libc_start_main ── RDI = main
main ── calls ──► DedicatedServer::start ── calls ──► the dedicated server loop
loop ── calls ──► ServerInstance::start ── pthread_create(…, entry, …) ──► the server thread entry
server thread entry ── calls ──► Minecraft::update ── calls ──► Level::tick
```

| Symbol | How it is found | State on 1.26.66.1 |
|---|---|---|
| `main` | ELF entry stub → call to `__libc_start_main` → value of `rdi` | `static_verified` |
| `starting_server_site` | the only function referencing `"Starting Server"` | `candidate` |
| `dedicated_server_start` | called by `main` **and** calls `starting_server_site` | `candidate` |
| `dedicated_server_loop` | references `runDedicatedServerLoop`, `Server started.`, `_shutdownServer` **and** is called by `dedicated_server_start` | `candidate` |
| `server_instance_start` | called by the loop (corroborating) **and** passes the server thread entry to `pthread_create` | `candidate` |
| `server_thread_entry` | references `Server - Update` and `MC_SERVER` **and** is a `pthread_create` start routine | `static_verified` |
| `minecraft_update` | references `Minecraft update` and is called by the thread entry | `static_verified` |
| `level_tick` | references `Level - tick` and is called by `minecraft_update` | `static_verified` |

A string is never accepted alone as a confirmation of a function; strings are one *family* of
evidence, and verification needs a second ([evidence-engine.md](evidence-engine.md)). The audit
(`rustone symbols audit`) states the exact reason each of the five `candidate`s in this chain is
not verified:

| Symbol | independent observations | kinds | why it stops at `candidate` |
|---|---|---|---|
| `starting_server_site` | 1 | 1 (text) | one string |
| `dedicated_server_loop` | 3 | 1 (text) | three strings are three observations but one *kind*; the call from `dedicated_server_start` is evidence anchored on a candidate, so it does not count |
| `dedicated_server_start` | 1 | 1 | it is found through `main`; that relation rests on the same observation `main` rests on, so it adds no independent one, and its other relation is anchored on a candidate |
| `server_instance_start` | 1 | 2 | the thread-creation relation inherits the two kinds of the thread entry's evidence, but it is *one* observation, derived from them |
| `registerCommand`, `registerAlias`, the two sites | 1 | 1 (text) | one string |

Of these, `dedicated_server_start`, `dedicated_server_loop` and `server_instance_start` have manual
reference values and agree with them; the others have none to compare with. They are `candidate`
because the evidence for them is thin, not because it conflicts.

### `main`, from the ELF entry

The entry stub of a glibc program ends by calling `__libc_start_main(main, …)`. The engine:

1. reads the entry stub (up to 256 bytes) and looks for a call to `__libc_start_main`, either
   through its PLT stub or through a GOT slot (`call [rip+disp]`), identifying the import by its
   dynamic symbol and relocation (`GLOB_DAT` / `JUMP_SLOT`);
2. scans backwards from the call for the instruction that sets `rdi`, following `lea rdi,
   [rip+disp]`, a load from a GOT slot with a `RELATIVE` relocation, a literal pointer, a
   register copy (two levels) and `mov rdi, imm` on a non-PIE image, stopping at calls that clobber
   it and merging across branch targets;
3. if the value is not an address of a function, or the executable does not import
   `__libc_start_main` at all (a static binary, a different libc), **returns no result with the
   reason.** Nothing is guessed.

This is exercised on GCC fixtures at several optimisation levels, PIE and non-PIE, and on a fixture
without glibc (which must produce no `main`). Clang fixtures run in CI only.

`main` is the only symbol with a lowered verification threshold (one observation of one kind), because
this chain is fixed by the System V / glibc convention and has no second *kind* of observation to
offer; the knowledge file says so and `symbols audit` shows it.

### The server thread entry and `ServerInstance::start`

`pthread_create(&thread, attr, start_routine, arg)` receives the routine in `rdx` (third argument).
For every call to the imported `pthread_create` the engine finds the value of `rdx` the same way as
above. The functions so obtained are the **thread entries** of the program (18 in the release); the
one that also references the two profiler tags is `server_thread_entry`, and the function whose call
passes it is `server_instance_start`. The strategy is reusable for any thread entry; it is not
specific to Minecraft.

### Disclosure: how `dedicated_server_start`'s rule was written

The first rule for `dedicated_server_start` was "calls the function that logs `Starting Server`".
That rule was written *after* the direct string lookup returned a helper rather than the start
routine, and that discovery was made while comparing with manual reference data (the IDA values in
`knowledge/reference/`). The additional rule `callers = ["main"]` was added afterwards from the
structure of the start-up code, so that the result also rests on the ELF entry stub and not only on
text. The comparison data are never read while resolving, but the rule's author had seen them, and
this is stated in the symbol's `notes`.

## CommandRegistry

### Why there is no direct RTTI

`CommandRegistry` has no typeinfo of its own in the release. An Itanium typeinfo for it would carry
the name `15CommandRegistry` as a string of its own; that string does not exist in the executable
(the text `15CommandRegistry` occurs only *inside* longer names, such as the closure names below).
Without a typeinfo there is no vtable to find through RTTI. Why the compiler did not emit one was
not established. The engine therefore does **not** report a vtable for the class and does not
fabricate one.

### The chain that does work: closures

The constructor creates `std::function` objects from its lambdas. Each lambda's closure type has a
mangled name that embeds the enclosing function, e.g.

```
ZN15CommandRegistryC1E24CommandRegistryArgumentsE3$_0
```

(`CommandRegistry::CommandRegistry(CommandRegistryArguments)`, lambda 0). The engine reconstructs:

```
closure type name ──► its std::function `__func` typeinfo ──► that class's vtable
                  ──► the function that installs that vtable (a `lea` of its address point)
                  ──► the constructor candidate
```

On the release this finds **18 closure wrapper types**, all of whose vtables are installed by one
function. That function also references `ScoreboardObjectives` and `EntityPropertySelector`: three
independent observations of two kinds (text and type metadata), so `command_registry_ctor` is
`static_verified` and it agrees with the manual reference value. The rule needs at least 3 closures
(`min_closures`), and it is declared `optional` so that an executable without that metadata is
reported as "closures: failed" rather than vetoing the strings.

On the **preview** the closure type names are not present, the corroboration fails, and the symbol
is a `candidate` from the strings alone.

## Command registration and execution symbols

| Symbol | Rule | State |
|---|---|---|
| `registerCommand` | string `Register Command <{}>` | `candidate` (one family) |
| `registerAlias` | string `Register Command <{}> Alias <{}>` | `candidate` (one family) |
| site of `commands.generic.invalidOrigin` | the string's single referencing function | `candidate`: a *site*, not a claim about which method it is |
| site of `INVALID_CHAINED_SUBCOMMAND` | the string's single referencing function | `candidate`: a site |
| `registerOverloadInternal` | none | **unresolved** (no rule) |
| `addEnumValues` | none | **unresolved** (no rule) |
| `MinecraftCommands::executeCommand` | none | **unresolved** (no rule) |
| `MinecraftCommands::compileCommand` | none | **unresolved** (no rule) |

The four unresolved symbols stay `[[pending]]` in the knowledge file, so every report says
"unresolved: no rule" rather than omitting them. What was tried:

* **Strings.** Nothing in the executable names `registerOverloadInternal`, `addEnumValues`,
  `executeCommand` or `compileCommand` or carries a message unique to them (the executable has
  `…_compileCommands` for an unrelated response class).
* **Call structure.** `registerCommand` is called from 93 functions (108 call sites): one per
  built-in command's setup. Those call 465 distinct functions, and one function in the
  CommandRegistry neighbourhood of the image (`0xa0e90c0` on this build) is called directly from 35
  of them and from 81 of the functions they call. That is consistent with an overload-registration
  helper, but also with `addEnumValues` or several other helpers, and **no independent
  observation of a second kind connects any address to any of these names.** Writing "the most
  called function near `registerCommand`" as a rule would produce a candidate carrying a real
  symbol name and no evidence behind it, so no rule was written.

Closing these needs either another kind of evidence (types of the arguments, a typeinfo that names
the class, a log string inside the function) or dynamic validation: both outside v0.0.1.

## The same symbols on the preview (1.27.0.20)

Resolved from the same knowledge file, with nothing carried over from the release
([bedrock-data.md](bedrock-data.md)):

| | release | preview |
|---|---|---|
| `static_verified` | 5 (`main`, `server_thread_entry`, `minecraft_update`, `level_tick`, `command_registry_ctor`) | 4 (same, without `command_registry_ctor`) |
| `candidate` | 8 | 9 |
| `unresolved` | 4 | 4 |
