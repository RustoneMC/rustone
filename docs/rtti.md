# RTTI and vtables

`rustone-rtti` recovers the C++ run-time type information that the Itanium ABI makes a compiler
emit: type names, class hierarchies, vtables and their slots. It works on any ELF64 x86-64 program
built with the Itanium ABI (GCC and Clang); the Bedrock server is simply a large example of one.

## What is recovered

* **Typeinfo objects.** A typeinfo is `[pointer to a metatype vtable + 16][pointer to the mangled
  name]`, followed by base information for single and multiple inheritance. The metatype is one of
  three `__cxxabiv1` classes: `__class_type_info` (no bases), `__si_class_type_info` (one base) or
  `__vmi_class_type_info` (several, with per-base offset flags). Which address is which is **not
  assumed**; it is established without symbols from, in order: a defined or imported vtable
  symbol when the executable has one (dynamic libstdc++), the self-describing typeinfo of those
  runtime classes embedded in the executable (static libc++, which is the case of the BDS), and
  for the multiple-inheritance metatype, structural validation across every candidate. The report
  states which method identified each metatype and how many typeinfo it covers.
* **Names.** The typeinfo's name pointer leads to the mangled name (`N7Bedrock…E`), which is
  demangled when possible. Names that cannot be demangled are kept mangled, never dropped.
* **Hierarchies.** For `si` and `vmi` typeinfo the base pointers are followed and each base is
  validated as a typeinfo itself. A hierarchy counts as **proven** only when every base is a valid
  typeinfo.
* **Vtables.** Itanium vtables are laid out `[offset-to-top][typeinfo pointer][virtual function 0]…`,
  the address point being 16 bytes in. A vtable is accepted when the word before its address point
  is a recovered typeinfo. Slots are followed until the first word that is not provably a code
  pointer; thunk slots (adjusting `this` by `offset_to_top`) and pure-virtual slots are labelled.
  The truncation counter (`vtables_truncated`) is 0 on both real executables.
* **Installers.** A function that does `lea reg, [rip + vtable address point]` is where an object
  of that class gets its vtable: usually a constructor. Constructors are not named by RTTI; they
  are *found* through the vtable they install.

On a PIE the pointers inside these structures are not stored in the file: they are produced by
`R_X86_64_RELATIVE` relocations whose addend is the target. The loader (`rustone-binary`) applies
that table when reading a pointer, so a pointer that has no relocation is a literal value and is
labelled as such.

```bash
rustone binary rtti    /path/to/bedrock_server --limit 5
rustone binary vtables /path/to/bedrock_server --limit 5
rustone --json binary rtti /path/to/bedrock_server --limit 0 | jq 'length'
```

## Real results

| | release 1.26.66.1 | preview 1.27.0.20 |
|---|---|---|
| typeinfo candidates | 65 426 | 8 771 |
| classes (`class_type_info`) | 8 431 | 393 |
| single inheritance | 50 237 | 869 |
| multiple inheritance | 832 | 121 |
| hierarchies proven | **59 500** | 1 383 |
| names not demangled | 2 039 | 0 |
| vtables (secondary) | 50 079 (1 294) | 1 125 (174) |
| vtable slots (thunk slots) | 463 857 (34 894) | 9 955 (795) |

The preview has an order of magnitude less RTTI. **The cause was not established**: the preview
contains none of the mangled class-name strings that I searched for (`11ServerLevel`, `6Player`,
`5Level`) while the release contains each of them, so the type names are not merely hard to
reach, but whether they were stripped, renamed or compiled out cannot be told from the executable
alone. It is a property of that executable, not a parser defect I could find. Its practical
effect is that a symbol whose evidence depends on RTTI (`CommandRegistry`'s constructor) is a
`candidate` there and `static_verified` in the release; see [bedrock-data.md](bedrock-data.md).

## The 68 "layout mismatch" cases (60 single, 8 multiple inheritance)

An earlier phase of this version reported 68 typeinfo whose layout could not be interpreted, and
the question was whether the parser, the data or the relocations were at fault.

**Diagnosis: one parser defect.** The engine read a type's name with a limit of 256 bytes. The 68
typeinfo are valid; their type names are long template instantiations (for example
`NSt3__120__shared_ptr_emplaceIN8JsonUtil19JsonSchemaTypedNodeI…`), with mangled names up to
1 549 bytes in this executable. A name that did not fit in 256 bytes made the type look invalid, so the
hierarchies that depend on it were dropped as mismatches. Nothing was wrong with the relocations,
the addends, the layouts or the offset flags.

| Candidate cause | Result |
|---|---|
| parser defect | **all 68** (name read limit) |
| unsupported representation | none |
| missing relocation | none |
| invalid candidate | none |
| incomplete metadata | none |
| unknown cause | none |

**Fix:** the limit is 16 KiB (`MAX_NAME` in `crates/rustone-rtti/src/recover.rs`), documented
there. **Regression test:** `long_mangled_names_are_kept_and_their_derived_classes_are_proven`
builds a fixture (`fixtures/src/shapes.cpp`) with template instantiations whose mangled names are
several times longer than 256 bytes and checks that the base is kept and the derived class is
proven. I checked that it fails with the old limit (256) and passes with the new one. After the fix the 68 hierarchies are in the 59 500.

## What is still not demangled

2 039 names stay mangled. 1 324 of them use C++20 constrained template parameters (the `Tk`
marker, `registerComponent<TkNSt3__112derived_from…>`), which neither the `cpp_demangle` crate nor
`c++filt` handle. For the other 715 the cause was not established. They are kept, searchable by
their mangled form and counted in `names not demangled`; nothing is lost, but they cannot be looked
up by readable name.

## Limits

* Itanium ABI only. MSVC RTTI (Windows `bedrock_server.exe`) is a different layout and is not
  parsed.
* A class with no virtual functions has no vtable and may have no typeinfo; it is invisible to this
  analysis.
* Classes whose typeinfo is stripped or merged are absent (`CommandRegistry` in the release has no
  typeinfo of its own; see [symbol-database.md](symbol-database.md) for how it is reached anyway).
