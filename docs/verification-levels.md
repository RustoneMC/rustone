# Four different things that are easy to confuse

Rustone v0.0.1 only does the first two, and only statically. The words below are used with exactly
these meanings in the code, the CLI output and the other documents.

| Level | Question it answers | Example | Done in v0.0.1? |
|---|---|---|---|
| **Function recovery** | Where do functions start and end? | "there is a function at `0x4930b20`, 0x1f3 bytes long" | yes, from unwind metadata (`.eh_frame`), symbols and control flow |
| **Semantic identification** | Which function *is* `Level::tick`? | "`0xce2e340` is `Level::tick`, because …" | yes, as *static* evidence, with an explicit state |
| **ABI confirmation** | What are its arguments, return value, calling convention and object layout? | "`this` in `rdi`, one `float` in `xmm0`, returns `void`" | **no.** Every symbol carries its ABI as *unverified* |
| **Dynamic validation** | Does it behave as identified when the server runs? | "a breakpoint at `0xce2e340` fired once per game tick" | **no.** Nothing is executed, hooked or injected |

## Why the distinction matters

* A function can be recovered perfectly and be identified wrongly. Function recovery says nothing
  about meaning.
* A symbol can be identified correctly and have an unknown ABI. Knowing *which* function is
  `CommandRegistry::registerCommand` does not tell you how to call it.
* Even a correct static identification with a known ABI is not proof that the function does what
  its name says at run time. Only observing the running program can show that.

## Symbol states

States are claims about *evidence*, not probabilities.

| State | Meaning |
|---|---|
| `static_verified` | Enough independent evidence of enough different kinds, all consistent, no contradiction. Still static, still ABI-unverified. |
| `candidate` | One address is the only one the evidence allows, but the evidence is not enough to call it verified (too few independent observations, or too few *kinds* of observation). |
| `ambiguous` | Several addresses are equally supported. No address is returned as the answer. |
| `rejected` | The mechanisms that were run contradict each other or the definition. |
| `unresolved` | Nothing was found, or the symbol has no discovery rule yet (`[[pending]]` in the knowledge file). |
| `runtime_verified` | **Never assigned by v0.0.1.** The state exists in the model so that a later version can add it; `symbols audit` and the cache loader refuse any report that contains it. |

`static_verified` is deliberately hard to reach; see [evidence-engine.md](evidence-engine.md).
Having more `static_verified` symbols is not a goal. A `candidate` that stays a `candidate` because
its evidence is thin is the intended result.
