# Thunk intelligence

`thunks::analyze` classifies a start by decoding it: `plt_stub`, `direct_jump`,
`tail_call_wrapper`, `argument_adjusting`, `this_adjusting`, `virtual`, `covariant_return`.
`resolve_chains` follows jump chains with a depth limit and cycle detection; a composed adjustment
is reported only when every link is modelled.

* `this_adjusting` requires a **vtable slot reference** to the function. A constant added to
  `rdi` followed by a jump without that reference is `argument_adjusting`, because
  `f(x){return g(x+1);}` looks the same. `argument_adjusting` is therefore not treated as a
  compiler adjustor.
* `ImportStub` is decided from the relocation of the GOT slot plus the dynamic symbol name.
* Recognising a pattern **never** confirms an ABI or a function by itself.
* Verification of the `this` delta against `rustone-ir`/`rustone-semantic` was **not** implemented
  in this stage (open item, see [roadmap.md](roadmap.md)).
