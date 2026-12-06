# Function recovery

`rustone-functions` answers one question: *where are the functions?* It says nothing about what
they are (see [verification-levels.md](verification-levels.md)).

## How functions are found

1. **Unwind metadata.** Every FDE in `.eh_frame` (parsed with `gimli`) is a function with a known
   start and length: **confirmed**. Nothing needs to be guessed.
2. **Symbols and the entry point.** Defined `FUNC` symbols in `.dynsym` / `.symtab` (when present)
   and the ELF entry point are also **confirmed** starts.
3. **Control-flow evidence**, for code the unwind tables do not cover: the target of a direct
   `call`, the target of a direct tail `jmp` that leaves another function, and code addresses
   referenced from a recovered vtable slot. These give **candidates**: the start is
   suggested, the end is unknown, and the record says which of these sources proposed it.
4. **Refinement.** A branch or call target that falls strictly *inside* a confirmed function is
   recorded as an *interior target*, not as a new function.
5. **Thunks.** A function whose body is only an adjustment of `this` followed by a jump
   (`sub rdi, 16; jmp target`) is flagged as a thunk, with its target. PLT stubs are computed from
   the `jmp [slot]` instruction: `.plt` has a *single* FDE for all its stubs, so the table cannot
   say where one stub ends.

Each function therefore carries its **class** (`confirmed` or `candidate`), the **sources** that
established it, a thunk flag and its length (0 = unknown). Interior targets and the executable
bytes that belong to no function (`unknown regions`, alignment padding excluded) are reported next
to the table, so that what is *not* known is visible.

```bash
rustone binary functions /path/to/bedrock_server --limit 10
rustone --json binary functions /path/to/bedrock_server --limit 0 | jq 'length'
```

On the Linux BDS 1.26.66.1: 577 713 confirmed, 356 candidates, 36 166 thunks, 82 731 unknown bytes.

## How it was validated

`fixtures/src/functions.cpp` is a population of functions with deliberately different shapes:
small, identical bodies (identical-code folding), similar prologues with different bodies, inline,
tail calls, many control-flow paths, large, exception handling, single and multiple inheritance with
virtual destructors (so the compiler emits thunks), and a zero-size assembly symbol.

The tests compile it, for each combination of **compiler** (GCC; Clang when installed),
**optimisation** (`-O0` … `-O3`), **PIE / non-PIE** and **with / without unwind metadata**, keep
the unstripped binary as the *twin*, strip a copy, and recover functions from the **stripped** copy.
The truth is the twin's `.symtab`; the engine never sees it. Without unwind metadata means
`.eh_frame` and `.eh_frame_hdr` are removed with `objcopy` (compiler flags alone do not remove
them from C++ programs).

### What counts as what

| Situation | Treatment |
|---|---|
| **Aliases** (several symbols, one address: ICF, constructor pairs) | one function, counted once |
| **Zero-size symbols** | outside precision and recall (no extent to compare); whether each was found is reported on its own column |
| **Inline functions** | have no symbol and no code of their own: cannot be missed or invented; they only must not appear as false positives |
| **ICF** | folded copies are aliases of the survivor; a function present only as an alias is not a false negative |
| **PLT stubs** | not in `.symtab`; a recovered function inside `.plt*` is counted as a PLT function, **not** as a false positive |
| **Boundaries** | measured only for true positives with a known length: *exact* if equal to the symbol's size, *padded* if longer by ≤ 15 bytes of alignment |
| **Thunks** | truth is structural: a thunk-named symbol (`_ZTh`, `_ZTv`, `_ZTc`) whose last instruction is a jump. A thunk-named symbol that the optimiser folded into a plain function is counted separately (`+N` below) and never as a thunk |

### Results, GCC, fixture `functions.cpp`

One row per build; nothing is averaged. `prec`/`recall` are start addresses (all functions);
`c.prec`/`c.rec` count only *confirmed* functions; `bnd exact` is exact boundaries over true
positives with a length; `thunks` is found / truth, `+N` folded thunk-named symbols; `zero-sz` is
recovered / total; `cover` is the share of executable bytes inside a recovered function.

```
cc   opt  pie    unwind | truth found FP FN |  prec recall | c.prec c.rec | bnd exact | thunks    | zero-sz | cover
gcc  -O0  pie    yes    |    48    50  0  0 | 1.000 1.000 |  1.000 1.000 |   48/48   | 6/6  +0   |   2/7   | 97.2%
gcc  -O0  no-pie yes    |    50    52  0  0 | 1.000 1.000 |  1.000 1.000 |   50/50   | 6/6  +0   |   2/7   | 97.3%
gcc  -O1  pie    yes    |    37    39  0  0 | 1.000 1.000 |  1.000 1.000 |   37/37   | 0/0  +6   |   2/7   | 96.1%
gcc  -O1  no-pie yes    |    39    41  0  0 | 1.000 1.000 |  1.000 1.000 |   39/39   | 0/0  +6   |   2/7   | 96.3%
gcc  -O2  pie    yes    |    42    44  0  0 | 1.000 1.000 |  1.000 1.000 |   42/42   | 0/2  +4   |   2/7   | 92.4%
gcc  -O2  no-pie yes    |    44    46  0  0 | 1.000 1.000 |  1.000 1.000 |   44/44   | 0/2  +4   |   2/7   | 92.7%
gcc  -O3  pie    yes    |    42    44  0  0 | 1.000 1.000 |  1.000 1.000 |   42/42   | 0/2  +4   |   2/7   | 92.4%
gcc  -O3  no-pie yes    |    44    46  0  0 | 1.000 1.000 |  1.000 1.000 |   44/44   | 0/2  +4   |   2/7   | 92.6%
gcc  -O0  pie    no     |    48    24  0 26 | 1.000 0.458 |  1.000 0.021 |    0/0    | 0/6  +0   |   2/7   |  0.0%
gcc  -O0  no-pie no     |    50    24  0 28 | 1.000 0.440 |  1.000 0.020 |    0/0    | 0/6  +0   |   2/7   |  0.0%
gcc  -O1  pie    no     |    37    14  0 25 | 1.000 0.324 |  1.000 0.027 |    0/0    | 0/0  +6   |   2/7   |  0.0%
gcc  -O1  no-pie no     |    39    14  0 27 | 1.000 0.308 |  1.000 0.026 |    0/0    | 0/0  +6   |   2/7   |  0.0%
gcc  -O2  pie    no     |    42    12  0 32 | 1.000 0.238 |  1.000 0.024 |    0/0    | 0/2  +4   |   2/7   |  0.0%
gcc  -O2  no-pie no     |    44    12  0 34 | 1.000 0.227 |  1.000 0.023 |    0/0    | 0/2  +4   |   2/7   |  0.0%
gcc  -O3  pie    no     |    42    12  0 32 | 1.000 0.238 |  1.000 0.024 |    0/0    | 0/2  +4   |   2/7   |  0.0%
gcc  -O3  no-pie no     |    44    12  0 34 | 1.000 0.227 |  1.000 0.023 |    0/0    | 0/2  +4   |   2/7   |  0.0%
```

(`found` exceeds `truth` by the PLT stubs the engine also recovers; they are not false positives
by the rule above.)

Read honestly:

* **With unwind metadata: no false positives and no false negatives in any of the 8 builds**, and
  every boundary exact. That is a property of this fixture on this compiler, not a general claim.
* **Without unwind metadata, precision stays 1.000 and recall collapses to 23 % – 46 %.** Only
  what control flow and the dynamic symbols reveal is found (call and tail-jump targets, the entry
  point, vtable slots); nearly all of it is a candidate (`c.rec` 2 %), and no lengths
  are known (`bnd 0/0`, `cover` 0 %). Rustone reports these as candidates precisely so that they
  cannot be mistaken for the table it has with unwind data. Real BDS builds carry `.eh_frame`.
* **Thunks.** At `-O0` all 6 are recovered. From `-O1`, GCC folds adjustor thunks into plain
  functions or extends them (`sub rdi,16; mov esi,32; jmp operator delete`), and at `-O2`/`-O3` two
  structural thunks remain that the classifier **does not** recognise (0/2). That is a known miss
  and is not hidden.
* **Zero-size symbols:** 2 of 7 are recovered; the rest are reported as not found, because
  hand-written assembly without `.size` has no unwind data.
* **Coverage** falls from 97 % to 92 % at `-O2`/`-O3`; the missing bytes are reported as unknown,
  not attributed to functions.

### Clang

The same matrix runs for Clang when `clang` is installed (`Variant::clang()`); CI installs it and
sets `RUSTONE_REQUIRE_CLANG=1` so that its absence fails the job. **It was not run on the machine
where this version was developed (no Clang installed), so there are no Clang numbers in this
document.** Clang results should be read from the first CI run.

### Reproducing

```bash
RUSTONE_REQUIRE_FIXTURES=1 cargo test -p rustone-xrefs --test function_validation
RUSTONE_REQUIRE_FIXTURES=1 cargo run --release -p rustone-xrefs --example validate_functions
RUSTONE_REQUIRE_FIXTURES=1 cargo run --release -p rustone-xrefs --example validate_functions -- --lists   # the names behind each FP / FN
```
