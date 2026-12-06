# Instruction normalization

Goal: the same code compiled with a different register allocation, block layout, load address or
frame size gives the same normalized stream, and nothing that changes behaviour is erased. When the
normalizer cannot decide it **keeps the difference**: the cost is a missed match, never a false one.

## What is normalized

| Variation | How it disappears |
|---|---|
| register allocation | values are named by where they are *defined* (`TEMP_n`, numbered in a canonical order), arguments `ARG_i`; a use is named after its reaching definition(s) from the data-flow pass; several reaching definitions become a `PHI` named by the hash of their names |
| block layout | blocks are numbered in a canonical reverse post-order; a conditional branch is rewritten to its canonical condition (`jne X`+fall-through `Y` ≡ `je Y`+fall-through `X`); fall-throughs are explicit `GOTO`s |
| load address | an address becomes a class: string (by content), import (by name), function / data / code (by first-use ordinal) |
| frame code | the leading `push <callee-saved>; mov rbp,rsp; sub rsp,N` and the trailing `add rsp,N; pop <callee-saved>; leave` are dropped; stack slots are numbered by first use |
| no-ops | dropped |
| idioms | `xor r,r` / `sub r,r` → `ZERO` **only if the flags are dead afterwards**; `mov r,0` → `ZERO`; `test r,r` ≡ `cmp r,0` |

## What is never normalized

Immediates (`cmp eax,20` ≠ `cmp eax,40`), field offsets (`[ARG_0+0x90]` ≠ `[ARG_0+0x98]`, and
`ARG_0` ≠ `ARG_1`), operand widths and the identity of sub-registers (`mov al,5` ≠ `mov eax,5` ≠
`mov ah,5`), the condition (`jl` ≠ `jb`), the flags an operation writes (`inc` ≠ `add 1` when `CF`
is read), the mnemonic and operands of unmodelled instructions, memory access direction,
atomicity, and the dependency structure between values (two registers are *not* interchangeable:
`test rax` and `test rcx` differ when they hold different loads).

A prologue instruction is recognised only in the leading run of the entry block and an epilogue
only in the run before a `ret` or tail jump. A `push rbx` after other code is left alone.

## Example

Both of these (the second with `rcx` in place of `rax`):

```asm
mov rax, [rdi+0x90]
test rax, rax
je 1f
mov eax, 1
ret
1: xor eax, eax
ret
```

normalize to (output of `Normalized::render`, `print_documentation_examples` test):

```
B0:
  TEMP_0 = LOAD.64 [ARG_0+0x90]
  CMP0.64 TEMP_0
  BRANCH IF_E B2, B1
B1:
  TEMP_2 = MOVE.32 1
  RET
B2:
  TEMP_3 = ZERO.32
  RET
```

A function with a frame (`push rbp; mov rbp,rsp; sub rsp,16; mov dword [rbp-4],7; mov eax,[rbp-4];
add eax,edi; leave; ret`) becomes

```
B0:
  STORE.32 [SLOT_0], 7
  TEMP_0 = LOAD.32 [SLOT_0]
  TEMP_1 = ADD.32 TEMP_0 ARG_0
  RET
```

## Unreachable code

Landing pads have no reaching definitions. Each unreachable block is normalized on its own (a
register nobody wrote in that block is named by the order of its first read) and the blocks are
sorted by digest, so their order does not depend on layout. They are part of the digest.

## Known limits

* **The order of instructions inside a block is part of the normal form.** A scheduler that
  swaps two independent instructions changes it. Measured: with `-fno-schedule-insns2
  -fno-reorder-blocks`, 10 of 46 functions differ (`s_nested`: `add`/`and` swapped; `s_fields`: a
  load and a store to different fields of `this` swapped).
* Operand order of commutative operations is not canonicalized.
* A call's callee is identified by first-use ordinal (and by name for imports), not by what it
  does.
* Frame-pointer elimination is absorbed only when the frame code has the shapes above.

## Audit for the matcher (v0.0.2)

Register-allocation and scheduling differences are **not** absorbed by the normal form (no def-use reordering was
implemented: proving two reorderings equivalent requires memory and flag dependence analysis that the IR does not
carry for every instruction, so it was left conservative). The matcher compensates with an order-insensitive
multiset component. Measured on the matcher corpora, normalized instructions alone rank top-1 correctly for 66.6%
of queries against 75.1% for wildcarded byte trigrams, so normalization by itself does **not** beat byte patterns
there; the benefit appears only in the hybrid. The share of differences that are mere adjacent independent swaps
was not quantified.
