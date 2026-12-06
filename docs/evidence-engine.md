# Evidence Engine

`rustone-evidence` decides whether an address may be called *the* implementation of a symbol. It
has no scores and no probabilities. The result is one of a small set of states chosen by explicit
rules over counted, independent observations.

## Evidence

Every piece of evidence has a **kind**, an address, the **executable** it was observed in (a
set refuses evidence from another SHA-256), a **method** (how it was found), and the **ids of the
evidence it was derived from**.

| Kind | Identifies? | Family | Example |
|---|---|---|---|
| `string_reference` | yes | `lexical` | the function references `"Server started."` |
| `byte_pattern` | yes | `code` | a signature matched exactly once |
| `rtti_type`, `vtable_slot` | yes | `type` | slot 3 of the vtable of class `X` |
| `relocation` | yes | `loader` | `__libc_start_main` is called through this GOT slot; the ELF entry stub |
| `direct_caller`, `direct_callee` | yes | `graph` | this function is called by an already identified one |
| `function_boundary` | no | `check` | the address starts a function in the recovered table |
| `instruction_property` | no | `check` | the instruction at the site has the expected form |
| `manual_reference` | – | `manual` | reserved. Nothing produces it; manual reference data is only ever *compared* |

**Validation never identifies.** A boundary or instruction check can reject a claim ("this address
is the middle of a function") but never makes a claim more likely.

## Independence

Two pieces of evidence are independent only if their **dependency roots are disjoint**. The roots
of an observation are the observations it ultimately rests on, computed from the dependency graph,
never asserted by the code that produced it.

* Two string references in the same function are two independent observations.
* "Called by `A`" and "calls `B`" where both `A` and `B` were themselves identified from the same
  string are **one** observation: they share a root.
* Evidence derived from an anchor symbol that is not `static_verified` is `inconclusive`: it is
  recorded, listed in the audit, and does not support anything. Relations cannot launder a weak
  identification into a strong one.

## Families

Counting independent observations is not enough: two strings in one function are two observations
of the *same kind*. A symbol is `static_verified` only if its independent observations also span
at least `min_evidence_families` **different families** (default 2). A derived observation
inherits the families of its roots.

The practical consequence, visible in the real results: a function found only through strings is a
`candidate` however many strings it references. It becomes `static_verified` when a string *and*,
for instance, a type or graph relation agree on the same address.

## Decision rules

Per symbol, from the knowledge file's `[symbols.validation]`:

| Setting | Default | Meaning |
|---|---|---|
| `min_independent_evidence` | 2 | independent identifying observations required |
| `min_evidence_families` | 2 | different families those observations must span |

For each address the discovery mechanisms propose:

1. Evidence the validation rejects removes the address (it is reported, with the reason).
2. Addresses supported by **every required mechanism** remain; the rest are dropped.
3. No address left → `unresolved`, or `rejected` if mechanisms found candidates that contradict
   each other.
4. More than one address left → `ambiguous`. None is returned as the answer.
5. One address left with enough independent evidence **and** enough families → `static_verified`.
6. One address left with less → `candidate`, with the counts and the reason in the report.

`runtime_verified` is never produced.

### Optional (corroborating) mechanisms

A symbol can declare `optional = ["callers"]`. An optional mechanism supports the result when it
agrees with the required ones. When it finds nothing, or finds something else, it is recorded as a
*failed strategy* in the report and neither supports nor vetoes. At least one mechanism must stay
required. This exists because some corroborations hold in one build and not in another (see the
preview in [bedrock-data.md](bedrock-data.md)), and the right behaviour is to say so rather than to
hide the failure or let it veto a result that stands on its own.

### `main` is explicitly relaxed

`main` is identified through the ELF entry stub, the call to `__libc_start_main` and the value of
`rdi` at that call: one chain defined by the ABI of the C runtime, with no second kind of
observation available. Its validation is `min_independent_evidence = 1`,
`min_evidence_families = 1`, written in the knowledge file. It is the only symbol that uses
this, and the fact is visible in `symbols audit`.

## Auditing

```bash
rustone symbols audit /path/to/bedrock_server
rustone --json symbols audit /path/to/bedrock_server
```

For every symbol the audit prints: identity, state, RVA, candidate count, the mechanisms that were
declared, those that ran and found something, those that failed, contradicting evidence, every
piece of evidence with its family and whether it counts, the independent-evidence and family
counts against what the symbol requires, and the justification. It then **recomputes** the
independence and family counts from the stored evidence and checks:

* no symbol is `runtime_verified`;
* an address is present exactly when the status has one;
* for every `static_verified` symbol: the recomputed independent count and family count reach the
  rule, there is exactly one candidate, the chosen candidate carries no rejected evidence, and no
  boundary / instruction-property evidence is counted as identification;
* for every `candidate`: it is *below* the verification rule (a candidate that satisfies the rule
  but was not promoted is an inconsistency);
* an `ambiguous` result records no address.

The command exits with status 2 if any check fails. The analysis database applies the same checks
before it believes a stored report ([cache.md](cache.md)).
