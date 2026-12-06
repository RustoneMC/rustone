# Intermediate representation

`rustone-ir` turns a decoded x86-64 instruction into a short list of typed operations with
explicit effects. It is the input to the CFG ([control-flow-graph.md](control-flow-graph.md)), the
data-flow engine ([dataflow.md](dataflow.md)) and the normalizer
([instruction-normalization.md](instruction-normalization.md)). It is *per function*: nothing here
holds the IR of more than the function being analysed.

## Shape

A register-transfer form, **not SSA**. Each decoded instruction becomes an [`IrInsn`] carrying

* `ops: Vec<Op>` — the operations, in order;
* `flags_read`, `flags_written`, `flags_undefined` — status flags (`CF PF AF ZF SF OF`) as a set;
* `atomic` — `lock`-prefixed, or a memory `xchg`;
* `role` — prologue / epilogue / none (filled in by the normalizer, not by the lifter).

Operands are `Src` (`Reg`, `Imm`, `Tmp`) and `Dst` (`Reg`, `Tmp`). A `Tmp` lives for one
instruction: it carries a loaded value between the `Load` and the operation that uses it. Value
numbering (which definition reaches which use) is *not* in the IR; the data-flow pass computes it.
This differs from the conceptual `Value::Temporary(ValueId)` of the v0.0.2 plan on purpose: a
register-transfer IR keeps the lifter small and lets reaching definitions be computed once, where
the control flow is known.

Registers are `RegRef { base, width, high8 }`. `base` is `Gpr(0..15)`, `Xmm(0..15)` or `Rip`;
`width` is 8/16/32/64/128/256; `high8` marks `ah/ch/dh/bh`. `ymm` names map onto the `xmm` of the
same number with width 256. Two references *overlap* when they share bits (`ah` and `al` do not).

| Operation | Meaning |
|---|---|
| `Load`, `Store` | memory read / write of `width` bits through a `Mem { base, index, scale, disp, seg, rip_target }` |
| `Move`, `Extend{signed}`, `Lea` | register moves, `movzx/movsx/movsxd`, address arithmetic |
| `Bin{Add Sub And Or Xor Shl Shr Sar Rol Ror Mul Adc Sbb}`, `Un{Neg Not Inc Dec Bswap}`, `Wide{Mul IMul Div IDiv}` | arithmetic; the destination is also the first source |
| `Compare{test}`, `SetCc`, `CMov` | `cmp/test`, `setcc`, `cmovcc` |
| `Push`, `Pop` | with their `rsp` effect |
| `Branch{cond}`, `Jump`, `JumpIndirect`, `Call`, `Return`, `Trap` | control flow; `Cond` is one of 16 conditions with the flags it reads |
| `Nop` | `nop`, `endbr64`, `pause` |
| `Unknown{mnemonic, reads, writes, memory, exact, imms, mem}` | **anything else** |

## Rules the lifter follows

1. **An unsupported instruction is never a no-op.** It becomes `Unknown`, which lists the registers
   it names (`reads`, `writes`), whether it touches memory, its immediates and its memory operand,
   and sets `flags_read = flags_undefined = ALL` unless its effect is known exactly. A partial
   lift is discarded in favour of `Unknown`.
2. **Operands that cannot be interpreted are not dropped.** An operand register that is not
   tracked at all (x87, MMX, mask, segment) is ignored; any *other* unreadable register widens the
   instruction to "may read and write every general-purpose register".
3. **A 32-bit register write zero-extends**; 8- and 16-bit writes merge into the old value
   (`RegRef::write_is_full`). `ah` is not `al`.
4. **Flags are per instruction**: `inc` writes every flag but `CF`, `add` all, logical operations
   leave `AF` undefined, a shift by `cl` both reads and writes (a zero count changes nothing).
5. **Signedness lives in the condition and the extension**, not in the data: `jl` vs `jb`,
   `movsx` vs `movzx`.
6. **Atomic** instructions keep their `lock` and are never merged or reordered by later passes.

## Coverage

Lifted: `mov movzx movsx movsxd lea push pop leave cmp test add sub and or xor adc sbb shl sal shr
sar rol ror inc dec neg not bswap imul mul div idiv xadd xchg(reg,reg) setcc cmovcc jcc jmp call
ret nop endbr64 pause int3 ud2 hlt` and the SIMD moves. Exact register effects but not modelled:
`cqo cdq cwd cwde cdqe syscall`. Everything else is `Unknown`.

On the real Bedrock server, the eight functions of [semantic-validation.md](semantic-validation.md)
are 98.2–99.7 % fully modelled; what remains is overwhelmingly `xorps`/`pxor` zero idioms,
`cmpxchg`, `xchg [mem]` and `rep movs`.

## Defects found by running on the real executable

* The decoder names the low byte of `r8`–`r15` `r13l`; the register parser only knew `r13b`.
  Every instruction using one of those fell back to `Unknown`, and the fallback **dropped** the
  register it could not read. Both are fixed (`low_bytes_of_extended_registers_are_lifted`,
  `an_operand_that_cannot_be_named_is_never_dropped`).
* `lock xadd` (the reference-count idiom of `std::shared_ptr`) was unmodelled; it is now a locked
  read-modify-write.
* Unmodelled instructions lost their immediates and memory operand, so `movups xmm0,[rdi+0x10]`
  and `[rdi+0x20]` were indistinguishable. `Unknown` now carries them.
