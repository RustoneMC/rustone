# Control-flow graph and call graph

`rustone-cfg` builds one function's CFG on demand and a compact whole-binary call graph.

## The CFG

Built by recursive descent from the function's entry, bounded by `CfgConfig`
(`max_instructions`, `max_blocks`, `max_jump_table_entries`, `unknown_extent_limit`). Only code
that control flow reaches is in the graph; when the function's extent is known (from `.eh_frame`),
the leftover code inside it is added as **unreachable** blocks — typically exception landing pads.
Padding (`nop`, `int3`) is skipped.

Every edge has a kind and an origin:

| Kind | Meaning |
|---|---|
| `Fallthrough`, `Jump` | sequential flow, unconditional jump |
| `ConditionalTrue` / `ConditionalFalse` | the two sides of a `jcc` |
| `TailCall` | a branch that leaves the function (`to` is `None`, `target` is the address) |
| `Indirect` | one entry of a **proven** jump table (`origin = JumpTable{table, index}`) |
| `Unresolved` | an indirect jump with no proven table, or an unfollowable target |
| `Exception` | reserved: landing pads are not linked to the code that can throw |

Calls do not end blocks. A `call` that is the **last instruction of a function of known extent**
is **not** assumed to be `noreturn`. Only a *direct* call to an import on a documented list of
known non-returning functions (`abort`, `exit`, `__cxa_throw`, `_Unwind_Resume`, `__stack_chk_fail`,
`pthread_exit`, `longjmp`, the `std::__throw_*` family, …; `is_known_noreturn_import` in
`callgraph.rs`) proves that the function ends there. Any other terminal call (an unknown callee, an
indirect call, a local function) makes the graph partial with `TerminalCallMayReturn { at }`, because
the code after it might be a missing continuation. Flow past the end without a call is `FallsOffEnd`.
Regression tests in `rustone-semantic` cover both outcomes.

### Jump tables are proved, not guessed

An indirect `jmp` gets edges only when, on the straight-line path that reaches it (the block and up
to three single-predecessor ancestors), an abstract evaluation shows
`base + sign_extend(i32 [table + 4·i])` with `base == table` (or a 64-bit pointer table), `i` bounded
by an unsigned compare on that path (`cmp i, N; ja default`), and every entry inside the function.
Otherwise the jump is `Unresolved` and the graph is partial. Nothing is inferred from "a table is
nearby".

### Completeness

`Completeness { reasons }` lists why a graph is partial: `UnresolvedIndirectJump`,
`InvalidInstruction`, `FallsOffEnd`, `TerminalCallMayReturn`, `UnknownExtent`, `BudgetExceeded`, `EntryNotExecutable`.
`UnreachableCode` and `UnmodelledInstructions` are recorded but do not make the *graph* partial.
`is_complete()` means "complete with respect to what is modelled", not "proved correct".

### Analyses (`Cfg::analyse`)

Reverse post-order, dominators (Cooper–Harvey–Kennedy), post-dominators (with a virtual exit),
natural loops with nesting depth, irreducible edges, strongly connected components (Tarjan),
cyclomatic complexity `E − N + 2` over reachable blocks, blocks that cannot reach an exit.
`to_dot` and `to_json` export; both are deterministic.

## The call graph

`CallGraph::build(bin, ft, xrefs)` keeps compressed sparse rows (forward and reverse) of
`(neighbour, kind, call-site count)`: a few bytes per edge, never objects. Edge kinds: `Direct`,
`Tail`, `ToThunk`, `ThunkTarget`, `Import` (through a PLT stub or a GOT slot, by dynamic symbol
name), `Interior` (a call into the middle of a function). Queries: `callers`, `callees`,
`reachable` (depth-limited BFS), `chains` (bounded path search, reports truncation), `subgraph`,
`sccs`.

Calls and jumps through a register or a non-GOT memory operand — virtual calls, function pointers —
are **not** edges of this graph; `Cfg::indirect_calls` and `Cfg::virtual_calls` find them per
function. `virtual_calls` is a *pattern* (`call [r+d]` with `r` loaded from memory in the same
block); nothing proves `r` is a vtable pointer.
