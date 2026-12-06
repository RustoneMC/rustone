# Data-flow

`rustone-semantic::dataflow` runs on one function's CFG. One forward pass of abstract
interpretation computes, at every block entry, the abstract value of each register, the contents of
known stack slots, the reaching definitions of every register and of the flags, and the live copy
relations; a second pass over the converged states records the facts.

## The domain

```
AbstractValue = Bottom | Constant(u64) | Argument(i) | ArgumentOffset{i, o}
              | StackOffset(o) | GlobalAddress(a) | Unknown
```

* `Argument(i)` is the incoming System V integer argument `i` (`rdi rsi rdx rcx r8 r9`). It is an
  **inference from the calling convention**; no signature is claimed.
* `StackOffset(o)` is the entry `rsp` plus `o`; `ArgumentOffset{0, o}` is a field of `this` if the
  function is a method (also an inference).
* **Merge** (join): `Bottom ⊔ x = x`, `x ⊔ x = x`, anything else `Unknown`. Height 3, so each
  register changes at most twice and the fix-point terminates; the budget bounds *cost*.
* Reaching definitions: a set of defining instructions per register, at most four; more become
  `Many` (sound, counted in the stats). The function entry defines the incoming registers
  (`ENTRY_DEF`). The flags are one location.
* Copies: `copy[a] = b` means gpr `a` currently holds a copy of gpr `b`; killed when either is
  written, kept at a join only if both sides have it.
* Stack slots: `(offset, width) → value`, at most 128; merged by intersection.

## Transfer

* A write replaces value and definition set. 32-bit writes zero-extend constants; 8/16-bit writes
  merge into a known constant or become `Unknown`; `ah` is its own thing.
* Constant arithmetic wraps at the operand width (`add eax,2` on `0xffffffff` is `1`); `sar`
  sign-extends from the operand width; `rol/ror` rotate within it.
* Pointer arithmetic (`lea`, `add`, `sub` with a constant) is tracked at 64 bits only.
* `x ^ x`, `x − x` give `Constant(0)`.
* **Calls** — every call is an unknown callee: `rax rcx rdx rsi rdi r8–r11` and all `xmm` become
  `Unknown`, defined *by the call*; callee-saved registers and `rsp` are kept.
* **Memory** — loads give `Unknown` (another thread or alias may have changed memory) except from
  a known stack slot. A store through an `Unknown` pointer clears the stack slots **only if a stack
  address has escaped** (stored to memory or passed in an argument register); a store through an
  argument or global pointer cannot reach this function's frame. An atomic instruction is treated
  as a store to an unknown address.
* **Unmodelled instructions** — every register they may write becomes `Unknown`; if they may have
  *implicit* effects (`cpuid`, `rdtsc`, `rep movs`, `cmpxchg`, any operand-less instruction not
  known to be harmless) **every** general-purpose register including `rsp` becomes `Unknown` and the
  stack slots are cleared. That costs precision, never soundness.
* `rsp` ceasing to be a known offset (`and rsp, -16`, `alloca`) sets `stack_tracking_lost`, which
  makes the function `Partial`.

No refinement along branch conditions is done.

## Chains

`DataflowResult::defs_for_use(insn, reg)` is the use-def chain; `uses_of_def(def, reg)` the
def-use chain (linear scan, for diagnostics). `uses_of(insn)` returns every register an instruction
reads with its reaching definitions.

## Liveness

Backward, per block, on a 33-bit mask (16 gpr, 16 xmm, flags). A call uses the argument registers
and defines the caller-saved ones; a return uses `rax rdx xmm0 xmm1` and the callee-saved registers;
a tail call or unresolved jump keeps arguments and callee-saved registers live. Per instruction it
also yields whether the flags are live afterwards, which the normalizer needs.

## Arguments and returns

* `args_read`: argument registers whose **incoming value is read by the function itself**.
* `args_forwarded`: argument registers live at entry only because a call or tail call may take them.
  The two are kept apart because a callee's arity is unknown.
* `returns`: the abstract values of `rax` at returns, and whether `rax` was written on some path /
  left as it came (`rax_written`, `rax_passthrough`: a void-like function), and whether `xmm0` was
  written.

## Facts

`fields` (`argument, offset, width, read|write|address`), `stack_slots`, `globals`, `calls` (target
and the abstract values of the six argument registers at the call). Unmodelled SIMD loads and
stores through `this` are recorded as field accesses too (direction inferred from operand order).

## Budget

`DataflowConfig { max_steps, max_use_records }`. When `max_steps` instruction transfers are used the
result has `converged == false`, a `limit`, and **no facts**: a half-converged state is not a
fix-point. Downstream, the normalized form and the dataflow fingerprint are absent and the function
is `BudgetExceeded`. A function of 18 053 instructions converges in 3 sweeps and 16 247 steps.
