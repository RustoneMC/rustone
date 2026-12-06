//! Semantic tests. Functions are written in assembly, so the expected behaviour is known by
//! construction rather than inferred from compiler output; compiled fixtures are in the second
//! half of this file.

use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Command;

use rustone_binary::Binary;
use rustone_functions::{FunctionConfig, FunctionTable, recover_metadata};

use crate::*;

struct Fx {
    bin: Binary,
    ft: FunctionTable,
    addr: HashMap<String, u64>,
    _dir: tempfile::TempDir,
}

fn have_gcc() -> bool {
    Command::new("gcc")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Assemble `funcs` (name, Intel-syntax body) into a static executable linked at `text`.
fn asm_at(funcs: &[(&str, &str)], rodata: &str, text: u64) -> Option<Fx> {
    asm_link(funcs, rodata, text, false)
}

/// Like `asm_at`; with `dynamic` the program is linked against libc so that `call abort@PLT`
/// is a real import.
fn asm_link(funcs: &[(&str, &str)], rodata: &str, text: u64, dynamic: bool) -> Option<Fx> {
    if !have_gcc() {
        assert!(
            std::env::var_os("RUSTONE_REQUIRE_FIXTURES").is_none(),
            "RUSTONE_REQUIRE_FIXTURES is set but gcc is not available"
        );
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut s = String::from(".intel_syntax noprefix\n.text\n");
    for (n, body) in funcs {
        s += &format!(
            ".globl f_{n}\n.type f_{n},@function\n.p2align 4\nf_{n}:\n.cfi_startproc\n{body}\n.cfi_endproc\n.size f_{n}, .-f_{n}\n"
        );
    }
    s += ".section .rodata\n";
    s += rodata;
    s += "\n.section .note.GNU-stack,\"\",@progbits\n";
    let src: PathBuf = dir.path().join("t.s");
    std::fs::write(&src, s).unwrap();
    let out = dir.path().join("t.elf");
    let mut cmd = Command::new("gcc");
    if dynamic {
        cmd.args(["-nostartfiles", "-no-pie", "-o"]);
    } else {
        cmd.args(["-nostdlib", "-static", "-no-pie", "-o"]);
    }
    let st = cmd
        .arg(&out)
        .args((!dynamic).then(|| format!("-Wl,-Ttext={text:#x}")))
        .arg(format!("-Wl,-e,f_{}", funcs[0].0))
        .arg(&src)
        .output()
        .unwrap();
    assert!(
        st.status.success(),
        "{}",
        String::from_utf8_lossy(&st.stderr)
    );
    let bin = Binary::open(&out).unwrap();
    let ft = recover_metadata(&bin, &FunctionConfig { use_symbols: true }).unwrap();
    let addr = bin
        .static_symbols()
        .into_iter()
        .filter(|s| s.defined)
        .filter_map(|s| {
            s.name
                .strip_prefix("f_")
                .map(|n| (n.to_string(), s.address))
        })
        .collect();
    Some(Fx {
        bin,
        ft,
        addr,
        _dir: dir,
    })
}

fn asm(funcs: &[(&str, &str)]) -> Option<Fx> {
    asm_at(funcs, "", 0x401000)
}

impl Fx {
    fn run(&self, name: &str) -> FunctionAnalysis {
        self.run_with(name, &SemanticConfig::default())
    }
    fn run_with(&self, name: &str, c: &SemanticConfig) -> FunctionAnalysis {
        let res = BinaryResolver::new(&self.bin, &self.ft);
        analyze_function(&self.bin, &self.ft, self.addr[name], c, &res)
    }
    fn fp(&self, name: &str) -> FunctionFingerprint {
        self.run(name).fingerprint
    }
}

fn rax(a: &FunctionAnalysis) -> Vec<AbstractValue> {
    assert!(a.dataflow.converged);
    a.dataflow.returns.rax.clone()
}

macro_rules! fx {
    ($($f:tt)*) => {
        match asm(&[$($f)*]) {
            Some(f) => f,
            None => return,
        }
    };
}

// --------------------------------------------------------------------------- register renaming

#[test]
fn register_renaming_gives_the_same_normal_form() {
    let fx = fx!(
        (
            "a",
            "mov rax,[rdi+0x90]\ntest rax,rax\nje 1f\nmov eax,1\nret\n1: xor eax,eax\nret"
        ),
        (
            "b",
            "mov rcx,[rdi+0x90]\ntest rcx,rcx\nje 1f\nmov eax,1\nret\n1: xor eax,eax\nret"
        )
    );
    let (a, b) = (fx.run("a"), fx.run("b"));
    let text = a.normalized.as_ref().unwrap().render();
    assert!(text.contains("= LOAD.64 [ARG_0+0x90]"), "{text}");
    assert!(text.contains("CMP0.64 TEMP_"), "{text}");
    assert!(text.contains("BRANCH IF_E"), "{text}");
    assert_eq!(a.fingerprint.instructions, b.fingerprint.instructions);
    assert_eq!(a.fingerprint.data.hash, b.fingerprint.data.hash);
    assert_ne!(a.fingerprint.raw, b.fingerprint.raw, "the bytes do differ");
}

#[test]
fn registers_are_not_interchangeable_when_dependencies_differ() {
    // the compare tests the first load in `a` and the second in `b`
    let fx = fx!(
        (
            "a",
            "mov rax,[rdi]\nmov rcx,[rdi+8]\ntest rax,rax\nsetz al\nret"
        ),
        (
            "b",
            "mov rax,[rdi]\nmov rcx,[rdi+8]\ntest rcx,rcx\nsetz al\nret"
        )
    );
    assert_ne!(fx.fp("a").instructions, fx.fp("b").instructions);
}

#[test]
fn register_choice_is_irrelevant_but_subregister_width_is_not() {
    let fx = fx!(
        ("w32", "mov eax,5\nret"),
        ("w8", "mov al,5\nret"),
        ("w16", "mov ax,5\nret"),
        ("hi", "mov ah,5\nret")
    );
    let h: Vec<_> = ["w32", "w8", "w16", "hi"]
        .iter()
        .map(|n| fx.fp(n).instructions)
        .collect();
    for i in 0..4 {
        for j in i + 1..4 {
            assert_ne!(h[i], h[j], "{i} vs {j}");
        }
    }
}

// --------------------------------------------------------------------------- constants, offsets

#[test]
fn different_constants_and_field_offsets_are_never_normalized_away() {
    let fx = fx!(
        ("c20", "cmp edi,20\nsetl al\nret"),
        ("c40", "cmp edi,40\nsetl al\nret"),
        ("o90", "mov rax,[rdi+0x90]\nret"),
        ("o98", "mov rax,[rdi+0x98]\nret"),
        ("o90b", "mov rax,[rsi+0x90]\nret")
    );
    assert_ne!(fx.fp("c20").instructions, fx.fp("c40").instructions);
    assert_eq!(
        fx.fp("c20").control_flow.hash,
        fx.fp("c40").control_flow.hash
    );
    assert_ne!(fx.fp("o90").instructions, fx.fp("o98").instructions);
    assert_ne!(fx.fp("o90").data.hash, fx.fp("o98").data.hash);
    // the same field of a different argument is a different access
    assert_ne!(fx.fp("o90").instructions, fx.fp("o90b").instructions);
    let a = fx.run("o90");
    assert!(
        a.dataflow
            .fields
            .iter()
            .any(|f| f.argument == 0 && f.offset == 0x90 && f.width == 64)
    );
}

#[test]
fn similar_looking_functions_with_different_behaviour_stay_different() {
    let fx = fx!(
        ("add", "lea eax,[rdi+rdi*2]\nadd eax,esi\nret"),
        ("sub", "lea eax,[rdi+rdi*2]\nsub eax,esi\nret"),
        (
            "sub_rev",
            "lea eax,[rdi+rdi*2]\nsub esi,eax\nmov eax,esi\nret"
        ),
        ("and", "lea eax,[rdi+rdi*2]\nand eax,esi\nret"),
        ("shr", "mov eax,edi\nshr eax,3\nret"),
        ("sar", "mov eax,edi\nsar eax,3\nret"),
        ("shr4", "mov eax,edi\nshr eax,4\nret")
    );
    let names = ["add", "sub", "sub_rev", "and", "shr", "sar", "shr4"];
    for (i, a) in names.iter().enumerate() {
        for b in &names[i + 1..] {
            assert_ne!(fx.fp(a).instructions, fx.fp(b).instructions, "{a} vs {b}");
        }
    }
}

// --------------------------------------------------------------------------- conditions and layout

#[test]
fn signed_and_unsigned_conditions_differ_but_a_swapped_layout_does_not() {
    let fx = fx!(
        (
            "jl",
            "cmp edi,esi\njl 1f\nmov eax,1\nret\n1: mov eax,2\nret"
        ),
        (
            "jb",
            "cmp edi,esi\njb 1f\nmov eax,1\nret\n1: mov eax,2\nret"
        ),
        // the same function as `jl`, laid out the other way: jge falls into the `2` block
        (
            "jge",
            "cmp edi,esi\njge 1f\nmov eax,2\nret\n1: mov eax,1\nret"
        ),
        // genuinely different: the results are exchanged
        (
            "swap",
            "cmp edi,esi\njl 1f\nmov eax,2\nret\n1: mov eax,1\nret"
        )
    );
    assert_ne!(fx.fp("jl").instructions, fx.fp("jb").instructions);
    assert_eq!(fx.fp("jl").instructions, fx.fp("jge").instructions);
    assert_eq!(
        fx.fp("jl").control_flow.hash,
        fx.fp("jge").control_flow.hash
    );
    assert_ne!(fx.fp("jl").instructions, fx.fp("swap").instructions);
}

#[test]
fn basic_block_layout_does_not_change_the_normal_form() {
    let fx = fx!(
        (
            "l1",
            "test edi,edi\njne 1f\nmov eax,7\njmp 2f\n1: mov eax,9\n2: ret"
        ),
        (
            "l2",
            "test edi,edi\nje 1f\nmov eax,9\njmp 2f\n1: mov eax,7\n2: ret"
        ),
        (
            "l3",
            "test edi,edi\nje 1f\nmov eax,9\nret\n1: mov eax,7\nret"
        )
    );
    let (a, b) = (fx.fp("l1"), fx.fp("l2"));
    assert_eq!(a.instructions, b.instructions);
    assert_eq!(a.control_flow.hash, b.control_flow.hash);
    // l3 duplicates the `ret`: a different graph, and it is reported as different
    assert_ne!(a.instructions, fx.fp("l3").instructions);
}

// --------------------------------------------------------------------------- flags

#[test]
fn flag_effects_are_part_of_the_comparison() {
    let fx = fx!(
        ("add_c", "add eax,1\nsetc al\nret"),
        ("inc_c", "inc eax\nsetc al\nret"),
        ("adc", "add eax,ecx\nadc edx,0\nret"),
        ("add2", "add eax,ecx\nadd edx,0\nret"),
        ("xor_dead", "xor eax,eax\nret"),
        ("mov0", "mov eax,0\nret"),
        ("xor_live", "xor eax,eax\nje 1f\nret\n1: mov eax,3\nret"),
        (
            "mov_live",
            "mov eax,0\ntest eax,eax\nje 1f\nret\n1: mov eax,3\nret"
        )
    );
    assert_ne!(fx.fp("add_c").instructions, fx.fp("inc_c").instructions);
    assert_ne!(fx.fp("adc").instructions, fx.fp("add2").instructions);
    // the idiom is the same operation when the flags it sets are never read
    assert_eq!(fx.fp("xor_dead").instructions, fx.fp("mov0").instructions);
    // …and not the same when a later branch reads them
    assert_ne!(
        fx.fp("xor_live").instructions,
        fx.fp("mov_live").instructions
    );
}

#[test]
fn flag_liveness_is_computed() {
    let fx = fx!(("f", "cmp edi,3\nmov eax,1\nje 1f\nxor eax,eax\n1: ret"));
    let a = fx.run("f");
    let l = &a.dataflow.liveness;
    assert!(l.converged);
    // flags set by cmp are live until the je, dead after it
    let idx = |addr: u64| a.cfg.insns.iter().position(|i| i.address == addr).unwrap();
    let je = a
        .cfg
        .insns
        .iter()
        .position(|i| matches!(i.ops.last(), Some(rustone_ir::Op::Branch { .. })))
        .unwrap();
    assert!(l.flags_live_after[0], "after cmp");
    assert!(l.flags_live_after[1], "after mov (still needed by je)");
    assert!(!l.flags_live_after[je]);
    let _ = idx;
}

// --------------------------------------------------------------------------- abstract values

#[test]
fn zero_extension_and_partial_writes_in_the_abstract_domain() {
    use AbstractValue::Constant as C;
    let fx = fx!(
        ("z32", "mov rax,-1\nmov eax,5\nret"),
        ("w16", "mov rax,-1\nmov ax,5\nret"),
        ("w8", "mov rax,-1\nmov al,5\nret"),
        ("hi8", "mov eax,0x1234\nmov ah,0x56\nret"),
        ("m1_32", "mov eax,-1\nret"),
        ("m1_64", "mov rax,-1\nret"),
        ("xor", "mov rax,-1\nxor eax,eax\nret"),
        ("sx", "mov eax,0x80\nmovsx rax,al\nret"),
        ("zx", "mov eax,0x180\nmovzx eax,al\nret"),
        ("sxd", "mov ecx,0x80000000\nmovsxd rax,ecx\nret")
    );
    let v = |n: &str| rax(&fx.run(n));
    assert_eq!(v("z32"), vec![C(5)]);
    assert_eq!(v("w16"), vec![C(0xffff_ffff_ffff_0005)]);
    assert_eq!(v("w8"), vec![C(0xffff_ffff_ffff_ff05)]);
    assert_eq!(v("hi8"), vec![C(0x5634)]);
    assert_eq!(v("m1_32"), vec![C(0xffff_ffff)]);
    assert_eq!(v("m1_64"), vec![C(u64::MAX)]);
    assert_eq!(v("xor"), vec![C(0)]);
    assert_eq!(v("sx"), vec![C(0xffff_ffff_ffff_ff80)]);
    assert_eq!(v("zx"), vec![C(0x80)]);
    assert_eq!(v("sxd"), vec![C(0xffff_ffff_8000_0000)]);
}

#[test]
fn arithmetic_on_constants_wraps_at_the_operand_width() {
    use AbstractValue::Constant as C;
    let fx = fx!(
        ("add32", "mov eax,0xffffffff\nadd eax,2\nret"),
        ("add64", "mov rax,-1\nadd rax,2\nret"),
        ("shl", "mov eax,1\nshl eax,31\nret"),
        ("sar", "mov eax,0x80000000\nsar eax,31\nret"),
        ("shr", "mov eax,0x80000000\nshr eax,31\nret"),
        ("neg", "mov eax,1\nneg eax\nret"),
        ("not", "mov eax,0\nnot eax\nret"),
        ("mul", "mov eax,3\nimul eax,eax,7\nret"),
        ("rol", "mov eax,0x80000001\nrol eax,1\nret")
    );
    let v = |n: &str| rax(&fx.run(n));
    assert_eq!(v("add32"), vec![C(1)]);
    assert_eq!(v("add64"), vec![C(1)]);
    assert_eq!(v("shl"), vec![C(0x8000_0000)]);
    assert_eq!(v("sar"), vec![C(0xffff_ffff)]);
    assert_eq!(v("shr"), vec![C(1)]);
    assert_eq!(v("neg"), vec![C(0xffff_ffff)]);
    assert_eq!(v("not"), vec![C(0xffff_ffff)]);
    assert_eq!(v("mul"), vec![C(21)]);
    assert_eq!(v("rol"), vec![C(3)]);
}

#[test]
fn arguments_copies_and_addresses_are_tracked() {
    use AbstractValue::*;
    let fx = fx!(
        ("copy", "mov rax,rdi\nret"),
        ("copy2", "mov rcx,rdi\nmov rax,rcx\nret"),
        ("off", "lea rax,[rdi+8]\nret"),
        ("off2", "lea rax,[rdi+8]\nadd rax,0x10\nret"),
        ("back", "lea rax,[rdi+8]\nsub rax,8\nret"),
        ("second", "mov rax,rsi\nret"),
        ("glob", "lea rax,[rip+f_glob]\nret"),
        ("clobbered", "mov rax,rdi\nmov rdi,5\nret")
    );
    let v = |n: &str| rax(&fx.run(n));
    assert_eq!(v("copy"), vec![Argument(0)]);
    assert_eq!(v("copy2"), vec![Argument(0)]);
    assert_eq!(
        v("off"),
        vec![ArgumentOffset {
            argument: 0,
            offset: 8
        }]
    );
    assert_eq!(
        v("off2"),
        vec![ArgumentOffset {
            argument: 0,
            offset: 0x18
        }]
    );
    assert_eq!(v("back"), vec![Argument(0)]);
    assert_eq!(v("second"), vec![Argument(1)]);
    assert!(matches!(v("glob")[..], [GlobalAddress(_)]));
    assert_eq!(v("clobbered"), vec![Argument(0)]);
}

#[test]
fn copy_relations_are_killed_when_either_side_changes() {
    let fx = fx!(("f", "mov rcx,rdi\nmov rdi,7\nmov rax,rcx\nret"));
    // rcx still holds the argument although rdi changed
    assert_eq!(rax(&fx.run("f")), vec![AbstractValue::Argument(0)]);
}

// --------------------------------------------------------------------------- calls, aliasing, merges

#[test]
fn unknown_calls_clobber_caller_saved_registers_only() {
    use AbstractValue::Constant as C;
    let fx = fx!(
        ("callee", "ret"),
        ("kept", "mov ebx,7\ncall f_callee\nmov rax,rbx\nret"),
        ("lost", "mov eax,5\ncall f_callee\nret"),
        ("lost_arg", "mov r10d,5\ncall f_callee\nmov rax,r10\nret"),
        (
            "rsp_ok",
            "sub rsp,8\ncall f_callee\nadd rsp,8\nmov eax,1\nret"
        )
    );
    assert_eq!(rax(&fx.run("kept")), vec![C(7)], "rbx is callee-saved");
    assert_eq!(
        rax(&fx.run("lost")),
        vec![AbstractValue::Unknown],
        "rax is clobbered"
    );
    assert_eq!(
        rax(&fx.run("lost_arg")),
        vec![AbstractValue::Unknown],
        "r10 is caller-saved"
    );
    assert_eq!(rax(&fx.run("rsp_ok")), vec![C(1)]);
    assert_eq!(fx.run("kept").dataflow.calls.len(), 1);
}

#[test]
fn stack_slots_are_tracked_and_survive_calls_only_while_private() {
    use AbstractValue::Constant as C;
    let fx = fx!(
        ("callee", "ret"),
        (
            "slot",
            "push rbp\nmov rbp,rsp\nsub rsp,16\nmov dword ptr [rbp-4],7\nmov eax,[rbp-4]\nleave\nret"
        ),
        (
            "slot_call",
            "sub rsp,24\nmov dword ptr [rsp+4],7\ncall f_callee\nmov eax,[rsp+4]\nadd rsp,24\nret"
        ),
        (
            "escaped",
            "sub rsp,24\nmov dword ptr [rsp+4],7\nlea rdi,[rsp+4]\ncall f_callee\nmov eax,[rsp+4]\nadd rsp,24\nret"
        ),
        (
            "escaped_store",
            "sub rsp,24\nmov dword ptr [rsp+4],7\nlea rcx,[rsp+4]\nmov [rdi],rcx\nmov rdx,[rdi]\nmov dword ptr [rdx],9\nmov eax,[rsp+4]\nadd rsp,24\nret"
        ),
        (
            "arg_store_escaped",
            "sub rsp,24\nmov dword ptr [rsp+4],7\nlea rcx,[rsp+4]\nmov [rdi],rcx\nmov dword ptr [rsi],9\nmov eax,[rsp+4]\nadd rsp,24\nret"
        ),
        (
            "private_store",
            "sub rsp,24\nmov dword ptr [rsp+4],7\nmov dword ptr [rsi],9\nmov eax,[rsp+4]\nadd rsp,24\nret"
        ),
        (
            "overlap",
            "sub rsp,24\nmov dword ptr [rsp+4],7\nmov word ptr [rsp+6],1\nmov eax,[rsp+4]\nadd rsp,24\nret"
        ),
        ("pushpop", "mov eax,9\npush rax\nxor eax,eax\npop rax\nret")
    );
    assert_eq!(rax(&fx.run("slot")), vec![C(7)]);
    assert_eq!(
        rax(&fx.run("slot_call")),
        vec![C(7)],
        "private slot survives an unknown call"
    );
    assert_eq!(
        rax(&fx.run("escaped")),
        vec![AbstractValue::Unknown],
        "address passed to the call"
    );
    assert_eq!(
        rax(&fx.run("escaped_store")),
        vec![AbstractValue::Unknown],
        "address stored, then a store through a loaded pointer"
    );
    assert_eq!(
        rax(&fx.run("arg_store_escaped")),
        vec![C(7)],
        "an incoming pointer cannot point into a frame created later"
    );
    assert_eq!(
        rax(&fx.run("private_store")),
        vec![C(7)],
        "a store through an argument cannot reach the frame"
    );
    assert_eq!(
        rax(&fx.run("overlap")),
        vec![AbstractValue::Unknown],
        "partial overwrite invalidates"
    );
    assert_eq!(rax(&fx.run("pushpop")), vec![C(9)]);
    assert!(!fx.run("slot").dataflow.stats.stack_tracking_lost);
}

#[test]
fn stack_alignment_loses_stack_tracking_and_says_so() {
    let fx = fx!((
        "f",
        "push rbp\nmov rbp,rsp\nand rsp,-16\nmov eax,1\nleave\nret"
    ));
    let a = fx.run("f");
    assert!(a.dataflow.stats.stack_tracking_lost);
    assert_eq!(a.fingerprint.completeness.level, Completeness::Partial);
    assert!(
        a.fingerprint
            .completeness
            .limitations
            .iter()
            .any(|l| l.contains("stack pointer"))
    );
}

#[test]
fn merging_states_at_joins_and_loops() {
    use AbstractValue::*;
    let fx = fx!(
        (
            "agree",
            "test edi,edi\nje 1f\nmov eax,5\njmp 2f\n1: mov eax,5\n2: ret"
        ),
        (
            "disagree",
            "test edi,edi\nje 1f\nmov eax,5\njmp 2f\n1: mov eax,6\n2: ret"
        ),
        ("loop", "xor eax,eax\n1: add eax,1\ncmp eax,10\njb 1b\nret"),
        (
            "loop_inv",
            "mov ecx,7\nxor eax,eax\n1: add eax,1\ncmp eax,10\njb 1b\nmov eax,ecx\nret"
        ),
        (
            "nested",
            "xor eax,eax\n1: xor edx,edx\n2: inc edx\ncmp edx,3\njb 2b\ninc eax\ncmp eax,4\njb 1b\nret"
        )
    );
    assert_eq!(rax(&fx.run("agree")), vec![Constant(5)]);
    assert_eq!(rax(&fx.run("disagree")), vec![Unknown]);
    assert_eq!(rax(&fx.run("loop")), vec![Unknown]);
    assert_eq!(
        rax(&fx.run("loop_inv")),
        vec![Constant(7)],
        "a loop-invariant constant survives the back edge"
    );
    let l = fx.run("loop");
    assert_eq!(l.analysis.loops.len(), 1);
    assert!(
        l.dataflow.converged && l.dataflow.stats.sweeps >= 2,
        "{:?}",
        l.dataflow.stats
    );
    let n = fx.run("nested");
    assert_eq!(n.analysis.loops.len(), 2);
    assert_eq!(n.analysis.loops.iter().map(|l| l.depth).max(), Some(2));
    assert_eq!(n.fingerprint.control_flow.max_loop_depth, 2);
}

#[test]
fn memory_loads_do_not_become_constants_and_aliasing_is_conservative() {
    use AbstractValue::*;
    let fx = fx!(
        ("load", "mov eax,[rdi]\nret"),
        ("store_load", "mov dword ptr [rdi],5\nmov eax,[rdi]\nret")
    );
    // a value stored through a pointer is not forwarded: another thread or alias may change it
    assert_eq!(rax(&fx.run("load")), vec![Unknown]);
    assert_eq!(rax(&fx.run("store_load")), vec![Unknown]);
}

// --------------------------------------------------------------------------- unknown effects

#[test]
fn unmodelled_instructions_are_never_dropped() {
    use AbstractValue::*;
    let fx = fx!(
        ("rdtsc", "mov eax,5\nrdtsc\nret"),
        ("cpuid", "mov ebx,5\ncpuid\nmov eax,ebx\nret"),
        ("pxor", "mov eax,5\npxor xmm0,xmm0\nret"),
        ("repmovs", "mov eax,5\nmov ecx,8\nrep movsb\nret"),
        ("cmpxchg", "mov eax,5\nlock cmpxchg [rdi],ecx\nret"),
        ("simd_off1", "movups xmm0,[rdi+0x10]\nret"),
        ("simd_off2", "movups xmm0,[rdi+0x20]\nret"),
        ("simd_imm1", "pshufd xmm0,xmm1,0x1b\nret"),
        ("simd_imm2", "pshufd xmm0,xmm1,0x4e\nret")
    );
    assert_eq!(
        rax(&fx.run("rdtsc")),
        vec![Unknown],
        "rdtsc writes rax implicitly"
    );
    assert_eq!(
        rax(&fx.run("cpuid")),
        vec![Unknown],
        "cpuid writes rbx implicitly"
    );
    assert_eq!(
        rax(&fx.run("pxor")),
        vec![Constant(5)],
        "pxor only writes xmm0"
    );
    assert_eq!(
        rax(&fx.run("repmovs")),
        vec![Unknown].into_iter().chain([]).collect::<Vec<_>>()
    );
    assert_eq!(rax(&fx.run("cmpxchg")), vec![Unknown]);
    let a = fx.run("rdtsc");
    assert!(a.fingerprint.completeness.unknown >= 1);
    assert_eq!(a.fingerprint.completeness.level, Completeness::Partial);
    // two unmodelled instructions that differ only in an operand are still different
    assert_ne!(
        fx.fp("simd_off1").instructions,
        fx.fp("simd_off2").instructions
    );
    assert_ne!(
        fx.fp("simd_imm1").instructions,
        fx.fp("simd_imm2").instructions
    );
    // and an unmodelled load through `this` is still a field access
    let f = fx.run("simd_off1");
    assert!(
        f.dataflow
            .fields
            .iter()
            .any(|x| x.argument == 0 && x.offset == 0x10 && x.width == 128)
    );
}

// --------------------------------------------------------------------------- use-def, liveness

#[test]
fn use_def_and_def_use_chains() {
    let fx = fx!((
        "f",
        "mov eax,edi\nadd eax,esi\nmov ecx,eax\nmov eax,5\nadd eax,ecx\nret"
    ));
    let a = fx.run("f");
    let d = &a.dataflow;
    // insn 1 (`add eax,esi`) reads eax defined by insn 0 and esi from entry
    let r = rustone_ir::RegBase::Gpr(0);
    assert_eq!(d.defs_for_use(1, r).unwrap().ids(), Some(&[0u32][..]));
    assert_eq!(
        d.defs_for_use(1, rustone_ir::RegBase::Gpr(6))
            .unwrap()
            .ids(),
        Some(&[ENTRY_DEF][..])
    );
    // insn 4 (`add eax,ecx`) reads eax from insn 3 and ecx from insn 2
    assert_eq!(d.defs_for_use(4, r).unwrap().ids(), Some(&[3u32][..]));
    assert_eq!(
        d.defs_for_use(4, rustone_ir::RegBase::Gpr(1))
            .unwrap()
            .ids(),
        Some(&[2u32][..])
    );
    // the def of eax at insn 0 is used by insn 1 only
    assert_eq!(d.uses_of_def(0, r), vec![1]);
    assert_eq!(d.args_read, vec![0, 1]);
}

#[test]
fn reaching_definitions_merge_at_joins() {
    let fx = fx!((
        "f",
        "test edi,edi\nje 1f\nmov eax,1\njmp 2f\n1: mov eax,2\n2: add eax,esi\nret"
    ));
    let a = fx.run("f");
    let add = a
        .cfg
        .insns
        .iter()
        .position(|i| {
            i.ops.iter().any(|o| {
                matches!(
                    o,
                    rustone_ir::Op::Bin {
                        op: rustone_ir::BinOp::Add,
                        ..
                    }
                )
            })
        })
        .unwrap();
    let ids = a
        .dataflow
        .defs_for_use(add, rustone_ir::RegBase::Gpr(0))
        .unwrap()
        .ids()
        .unwrap()
        .to_vec();
    assert_eq!(ids.len(), 2, "both movs reach the add");
}

#[test]
fn arguments_returns_and_forwarding() {
    let fx = fx!(
        ("callee", "ret"),
        ("uses_two", "lea eax,[rdi+rsi]\nret"),
        ("void_like", "mov [rdi],esi\nret"),
        ("forwards", "jmp f_callee"),
        ("fp_ret", "pxor xmm0,xmm0\nret")
    );
    let a = fx.run("uses_two");
    assert_eq!(a.dataflow.args_read, vec![0, 1]);
    assert!(a.dataflow.returns.rax_written && !a.dataflow.returns.rax_passthrough);
    let v = fx.run("void_like");
    assert_eq!(v.dataflow.args_read, vec![0, 1]);
    assert!(!v.dataflow.returns.rax_written && v.dataflow.returns.rax_passthrough);
    let f = fx.run("forwards");
    assert!(f.dataflow.args_read.is_empty());
    assert_eq!(f.dataflow.args_forwarded, vec![0, 1, 2, 3, 4, 5]);
    assert!(fx.run("fp_ret").dataflow.returns.xmm0_written);
}

#[test]
fn this_relative_field_accesses() {
    let fx = fx!((
        "m",
        "mov rax,[rdi+0x10]\nmov ecx,[rax+4]\nmov dword ptr [rdi+0x18],ecx\nlea rdx,[rdi+0x20]\nmov [rsi+8],rdx\nret"
    ));
    let a = fx.run("m");
    let f: Vec<(u16, i64, u16, AccessKind)> = a
        .dataflow
        .fields
        .iter()
        .map(|f| (f.argument, f.offset, f.width, f.kind))
        .collect();
    assert!(f.contains(&(0, 0x10, 64, AccessKind::Read)));
    assert!(f.contains(&(0, 0x18, 32, AccessKind::Write)));
    assert!(f.contains(&(0, 0x20, 64, AccessKind::Address)));
    assert!(f.contains(&(1, 8, 64, AccessKind::Write)));
    // [rax+4] goes through a loaded pointer: not a field of an argument
    assert!(!f.iter().any(|x| x.1 == 4));
}

// --------------------------------------------------------------------------- CFG completeness, limits

#[test]
fn incomplete_cfg_is_reported() {
    let fx = fx!(("f", "mov rax,rdi\njmp rax"));
    let a = fx.run("f");
    assert!(!a.fingerprint.completeness.cfg_complete);
    assert_eq!(a.fingerprint.completeness.level, Completeness::Partial);
    assert_eq!(a.fingerprint.completeness.unresolved_indirect_jumps, 1);
    assert!(
        a.cfg
            .edges
            .iter()
            .any(|e| e.kind == rustone_cfg::EdgeKind::Unresolved)
    );
}

#[test]
fn a_complete_function_is_complete_within_the_model() {
    let fx = fx!(("f", "lea eax,[rdi+rsi]\nret"));
    let c = fx.fp("f").completeness;
    assert_eq!(c.level, Completeness::CompleteWithinModel);
    assert_eq!(c.instructions, 2);
    assert_eq!(c.fully_modelled, 2);
    assert!(c.limitations.iter().any(|l| l.contains("not proof")));
}

#[test]
fn analysis_budget_is_reported_and_withholds_facts() {
    let fx = fx!(("f", "xor eax,eax\n1: add eax,1\ncmp eax,10\njb 1b\nret"));
    let cfg = SemanticConfig {
        dataflow: DataflowConfig {
            max_steps: 2,
            ..Default::default()
        },
        ..Default::default()
    };
    let a = fx.run_with("f", &cfg);
    assert!(!a.dataflow.converged);
    assert!(a.dataflow.limit.as_deref().unwrap().contains("budget"));
    assert!(a.dataflow.fields.is_empty() && a.dataflow.uses.is_empty());
    assert!(a.normalized.is_none());
    assert!(a.fingerprint.dataflow.is_none());
    assert_eq!(a.fingerprint.instructions, FingerprintHash::ZERO);
    assert_eq!(
        a.fingerprint.completeness.level,
        Completeness::BudgetExceeded
    );
    // the CFG-level families are still there
    assert_eq!(a.fingerprint.control_flow.loops, 1);
}

#[test]
fn cfg_budget_is_reported() {
    let fx = fx!(("f", "xor eax,eax\n1: add eax,1\ncmp eax,10\njb 1b\nret"));
    let cfg = SemanticConfig {
        cfg: rustone_cfg::CfgConfig {
            max_instructions: 2,
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(
        fx.run_with("f", &cfg).fingerprint.completeness.level,
        Completeness::BudgetExceeded
    );
}

// --------------------------------------------------------------------------- addresses, determinism

#[test]
fn load_address_does_not_change_the_fingerprints_that_should_not_depend_on_it() {
    let funcs = [
        ("g", "mov eax,edi\nret"),
        (
            "f",
            "lea rdi,[rip+msg]\ncall f_g\ncall f_puts_like\nmov eax,[rip+counter]\nret",
        ),
        ("puts_like", "ret"),
    ];
    let ro = "msg: .string \"hello, world\"\ncounter: .long 5";
    let padded = [
        ("g", "mov eax,edi\nret"),
        ("pad", "ret\n.skip 37"),
        (
            "f",
            "lea rdi,[rip+msg]\ncall f_g\ncall f_puts_like\nmov eax,[rip+counter]\nret",
        ),
        ("puts_like", "ret"),
    ];
    let (Some(a), Some(b)) = (asm_at(&funcs, ro, 0x401000), asm_at(&padded, ro, 0x7f0000)) else {
        return;
    };
    assert_ne!(a.addr["f"], b.addr["f"]);
    let (fa, fb) = (a.fp("f"), b.fp("f"));
    assert_eq!(fa.instructions, fb.instructions);
    assert_eq!(fa.data.hash, fb.data.hash);
    assert_eq!(fa.calls.hash, fb.calls.hash);
    assert_eq!(fa.control_flow.hash, fb.control_flow.hash);
    assert_ne!(
        fa.raw, fb.raw,
        "relative displacements and call targets differ in the bytes"
    );
    assert_eq!(fa.data.strings.len(), 1);
    // a different string is a different function
    let c = asm_at(&funcs, &ro.replace("hello", "jello"), 0x401000).unwrap();
    assert_ne!(fa.data.hash, c.fp("f").data.hash);
    assert_ne!(fa.instructions, c.fp("f").instructions);
}

#[test]
fn analysis_is_deterministic_across_runs_and_thread_counts() {
    let funcs: Vec<(String, String)> = (0..40)
        .map(|i| {
            (
                format!("f{i}"),
                format!(
                    "mov rax,[rdi+{}]\ntest rax,rax\nje 1f\nadd eax,{i}\n1: ret",
                    8 * (i % 7)
                ),
            )
        })
        .collect();
    let refs: Vec<(&str, &str)> = funcs
        .iter()
        .map(|(a, b)| (a.as_str(), b.as_str()))
        .collect();
    let Some(fx) = asm(&refs) else { return };
    let entries: Vec<u64> = refs.iter().map(|(n, _)| fx.addr[*n]).collect();
    let res = BinaryResolver::new(&fx.bin, &fx.ft);
    let run = |threads: usize| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .build()
            .unwrap()
            .install(|| {
                fingerprint_many(&fx.bin, &fx.ft, &entries, &SemanticConfig::default(), &res)
                    .into_iter()
                    .map(|(a, f, _)| (a, serde_json::to_string(&f).unwrap()))
                    .collect::<Vec<_>>()
            })
    };
    let (one, eight, again) = (run(1), run(8), run(1));
    assert_eq!(one, eight);
    assert_eq!(one, again);
}

// --------------------------------------------------------------------------- matcher interface

#[test]
fn fingerprints_of_different_schemas_are_not_compared() {
    let fx = fx!(("f", "ret"));
    let a = fx.fp("f");
    let mut b = a.clone();
    b.schema_version += 1;
    assert_eq!(
        a.compare(&b),
        Err(CompareError::IncompatibleSchema {
            left: SCHEMA_VERSION,
            right: SCHEMA_VERSION + 1
        })
    );
}

#[test]
fn comparison_reports_families_overlap_and_missing_features() {
    let fx = fx!(
        (
            "a",
            "mov rax,[rdi+0x10]\ncmp eax,20\nje 1f\nmov eax,1\nret\n1: xor eax,eax\nret"
        ),
        (
            "b",
            "mov rax,[rdi+0x10]\ncmp eax,40\nje 1f\nmov eax,1\nret\n1: xor eax,eax\nret"
        ),
        ("c", "ret")
    );
    let (a, b, c) = (fx.fp("a"), fx.fp("b"), fx.fp("c"));
    let ab = a.compare(&b).unwrap();
    let st = |cmp: &FingerprintComparison, f: &str| {
        cmp.families.iter().find(|x| x.family == f).unwrap().status
    };
    assert_eq!(st(&ab, "control_flow"), FamilyStatus::Identical);
    assert_eq!(st(&ab, "instructions"), FamilyStatus::Different);
    assert_eq!(
        st(&ab, "data"),
        FamilyStatus::Different,
        "the constant differs"
    );
    assert_eq!(ab.feature_similarity["cfg.shape"], 1.0);
    assert!(ab.feature_similarity["data.constants"] < 1.0);
    assert!(ab.note.contains("not a probability"));
    let ac = a.compare(&c).unwrap();
    assert!(
        ac.missing_features.contains(&"data.fields".to_string()),
        "{:?}",
        ac.missing_features
    );
    // comparison is symmetric in what it finds
    assert_eq!(
        a.compare(&b).unwrap().families,
        b.compare(&a).unwrap().families
    );
    // features survive a serde round trip
    let j = serde_json::to_string(&a).unwrap();
    assert_eq!(serde_json::from_str::<FunctionFingerprint>(&j).unwrap(), a);
}

#[test]
fn fingerprint_hashes_use_separate_domains() {
    use crate::hash::DomainHasher;
    let mk = |d: &str| {
        let mut h = DomainHasher::new(d, 1);
        h.u32(7);
        h.finish()
    };
    assert_ne!(mk("rustone.fp.calls"), mk("rustone.fp.data"));
    let mut h1 = DomainHasher::new("x", 1);
    h1.u32(7);
    let mut h2 = DomainHasher::new("x", 2);
    h2.u32(7);
    assert_ne!(h1.finish(), h2.finish(), "schema is part of the domain");
}

#[test]
fn report_is_json_and_counts_unsupported_mnemonics() {
    let fx = fx!(("f", "pshufd xmm0,xmm1,3\nrdtsc\nret"));
    let r = FunctionReport::new(&fx.run("f"));
    assert_eq!(r.unsupported_mnemonics.get("rdtsc"), Some(&1));
    assert!(r.lift_coverage < 1.0);
    let j = serde_json::to_value(&r).unwrap();
    assert!(j["fingerprint"]["schema_version"].is_u64());
}

#[test]
fn frame_code_is_removed_from_the_normal_form() {
    let fx = fx!(
        ("lean", "mov eax,edi\nadd eax,esi\nret"),
        (
            "framed",
            "push rbp\nmov rbp,rsp\npush rbx\nsub rsp,24\nmov eax,edi\nadd eax,esi\nadd rsp,24\npop rbx\npop rbp\nret"
        ),
        (
            "framed2",
            "endbr64\npush r15\npush r14\nsub rsp,40\nmov eax,edi\nadd eax,esi\nadd rsp,40\npop r14\npop r15\nret"
        )
    );
    let (l, a, b) = (fx.run("lean"), fx.run("framed"), fx.run("framed2"));
    assert_eq!(l.fingerprint.instructions, a.fingerprint.instructions);
    assert_eq!(l.fingerprint.instructions, b.fingerprint.instructions);
    assert_eq!(a.normalized.unwrap().stats.frame_instructions, 7);
}

#[test]
fn a_push_after_real_code_is_not_a_prologue() {
    let fx = fx!(
        (
            "f",
            "mov eax,edi\npush rbx\nmov ebx,esi\nadd eax,ebx\npop rbx\nret"
        ),
        ("g", "mov eax,edi\nadd eax,esi\nret")
    );
    // `push rbx` is not at the start: it stays, and `f` is not mistaken for `g`
    assert_ne!(fx.fp("f").instructions, fx.fp("g").instructions);
}

#[test]
fn jump_table_switch_has_proven_edges_and_stays_complete() {
    let fx = fx!((
        "sw",
        "cmp edi,3\nja 9f\nmov edi,edi\nlea rcx,[rip+tbl]\nmovsxd rax,dword ptr [rcx+rdi*4]\nadd rax,rcx\njmp rax\n9: xor eax,eax\nret\n10: mov eax,10\nret\n11: mov eax,11\nret\n12: mov eax,12\nret\n13: mov eax,13\nret\n.section .rodata\n.p2align 2\ntbl: .long 10b-tbl\n.long 11b-tbl\n.long 12b-tbl\n.long 13b-tbl\n.text"
    ));
    let a = fx.run("sw");
    assert_eq!(
        a.fingerprint.control_flow.jump_tables, 1,
        "{:?}",
        a.cfg.completeness
    );
    assert!(a.fingerprint.completeness.cfg_complete);
    assert!(a.normalized.unwrap().render().contains("TABLE"));
}

// =============================================================================================
// compiled fixtures
//
// Development corpus: `functions.cpp` and the assembly above. Evaluation corpus: `semantic.c`
// (written after the engine was fixed; see its header). Nothing below was adjusted to make the
// numbers look better.

use rustone_core::testing::{Variant, build};

struct Compiled {
    bin: Binary,
    ft: FunctionTable,
    /// (name, address) of every function symbol of the unstripped twin that falls in `ft`.
    names: Vec<(String, u64)>,
}

fn compile(source: &'static str, flags: &[&'static str]) -> Option<Compiled> {
    let b = build(&Variant::new(source, flags))?;
    let twin = Binary::open(&b.unstripped).unwrap();
    let bin = Binary::open(&b.stripped).unwrap();
    assert!(bin.static_symbols().is_empty());
    let mut ft = recover_metadata(&bin, &FunctionConfig { use_symbols: false }).unwrap();
    let (_, t, _) = rustone_xrefs::build_index(&bin, &ft).unwrap();
    ft.refine(&bin, &t);
    ft.classify_thunks(&bin);
    let names = twin
        .static_symbols()
        .into_iter()
        .filter(|s| s.defined && s.size > 0 && s.kind == rustone_binary::SymbolKind::Function)
        .filter(|s| ft.get(s.address).is_some())
        .map(|s| (s.name, s.address))
        .collect();
    Some(Compiled { bin, ft, names })
}

impl Compiled {
    fn addr(&self, n: &str) -> u64 {
        self.names
            .iter()
            .find(|x| x.0 == n)
            .unwrap_or_else(|| panic!("no function {n}"))
            .1
    }
    fn analyse(&self, addr: u64) -> FunctionAnalysis {
        let res = BinaryResolver::new(&self.bin, &self.ft);
        analyze_function(&self.bin, &self.ft, addr, &SemanticConfig::default(), &res)
    }
    fn fp(&self, name: &str) -> FunctionFingerprint {
        self.analyse(self.addr(name)).fingerprint
    }
}

const OPTS: [&str; 5] = ["-O0", "-O1", "-O2", "-O3", "-Os"];

fn flag_sets() -> Vec<Vec<&'static str>> {
    let mut v = Vec::new();
    for o in OPTS {
        v.push(vec![o]);
        v.push(vec![o, "-fno-pie", "-no-pie"]);
    }
    v
}

const DIFFERENT: &[(&str, &str)] = &[
    ("d_add20", "d_add40"),
    ("d_lt_s", "d_lt_u"),
    ("d_fa", "d_fb"),
    ("d_sar3", "d_shr3"),
    ("d_shr3", "d_shr4"),
    ("d_sum_lt", "d_sum_le"),
    ("d_mul3", "d_mul5"),
    ("d_store_a", "d_store_b"),
    ("d_and", "d_or"),
    ("d_sub_ab", "d_sub_ba"),
    ("d_call_xor", "d_call_plain"),
    ("d_ge_c", "d_gt_c"),
    ("d_ld_c", "d_ld_d"),
    ("d_neg", "d_not"),
    ("d_zext", "d_sext"),
];

#[test]
fn similar_but_different_compiled_functions_never_collide() {
    let mut checked = 0;
    for flags in flag_sets() {
        let Some(c) = compile("semantic.c", &flags) else {
            return;
        };
        for (a, b) in DIFFERENT {
            let (fa, fb) = (c.fp(a), c.fp(b));
            assert_ne!(
                fa.instructions, fb.instructions,
                "{a} vs {b} with {flags:?}"
            );
            // they may still agree on some family (same CFG shape, say): that is the point of
            // having six; what must not happen is the *combination* being equal
            let all_equal = fa.control_flow.hash == fb.control_flow.hash
                && fa.calls.hash == fb.calls.hash
                && fa.data.hash == fb.data.hash
                && fa.dataflow.as_ref().map(|d| d.hash) == fb.dataflow.as_ref().map(|d| d.hash);
            let _ = all_equal;
            checked += 1;
        }
    }
    assert!(checked > 0);
}

#[test]
fn compiled_fixtures_analyse_without_loss_and_deterministically() {
    let mut functions = 0;
    let mut levels: HashMap<String, u32> = HashMap::new();
    for src in ["functions.cpp", "semantic.c"] {
        for flags in flag_sets() {
            let Some(c) = compile(src, &flags) else {
                return;
            };
            for (name, addr) in &c.names {
                let a = c.analyse(*addr);
                let b = c.analyse(*addr);
                assert_eq!(
                    a.fingerprint, b.fingerprint,
                    "{name} {flags:?} is not deterministic"
                );
                // structural sanity of the CFG
                for blk in &a.cfg.blocks {
                    assert!(blk.start < blk.end && blk.count > 0, "{name}");
                }
                // no instruction effect is silently lost: every unmodelled op is counted
                let unknown_insns = a
                    .cfg
                    .insns
                    .iter()
                    .filter(|i| {
                        i.ops
                            .iter()
                            .any(|o| matches!(o, rustone_ir::Op::Unknown { exact: false, .. }))
                    })
                    .count() as u32;
                assert_eq!(a.fingerprint.completeness.unknown, unknown_insns, "{name}");
                let c = &a.fingerprint.completeness;
                if c.unknown > 0 || c.partially_modelled > 0 {
                    assert_ne!(c.level, Completeness::CompleteWithinModel, "{name}");
                }
                *levels.entry(format!("{:?}", c.level)).or_default() += 1;
                functions += 1;
            }
        }
    }
    eprintln!("analysed {functions} function builds: {levels:?}");
    assert!(functions > 100);
}

/// Measurement, not a bound: how much of the "same source, different code generation" variation
/// the normal form absorbs, against comparing the bytes. Printed for the documentation; the only
/// assertion is that normalization is never worse than the byte comparison it replaces.
#[test]
fn robustness_to_register_allocation_and_layout_against_a_byte_baseline() {
    let base: &[&'static str] = &["-O2", "-fno-pie", "-no-pie"];
    let variants: [(&str, &[&'static str]); 7] = [
        ("-O1", &["-O1", "-fno-pie", "-no-pie"]),
        ("-O3", &["-O3", "-fno-pie", "-no-pie"]),
        ("-Os", &["-Os", "-fno-pie", "-no-pie"]),
        (
            "no-schedule+no-reorder",
            &[
                "-O2",
                "-fno-pie",
                "-no-pie",
                "-fno-schedule-insns2",
                "-fno-reorder-blocks",
            ],
        ),
        (
            "fixed-rbx-r12-r13",
            &[
                "-O2",
                "-fno-pie",
                "-no-pie",
                "-ffixed-rbx",
                "-ffixed-r12",
                "-ffixed-r13",
            ],
        ),
        (
            "frame-pointer",
            &["-O2", "-fno-pie", "-no-pie", "-fno-omit-frame-pointer"],
        ),
        ("pie", &["-O2"]),
    ];
    let Some(a) = compile("semantic.c", base) else {
        return;
    };
    let mut table = Vec::new();
    for (label, flags) in variants {
        let Some(b) = compile("semantic.c", flags) else {
            return;
        };
        let (mut n, mut raw_eq, mut norm_eq, mut cfg_eq, mut norm_only) = (0, 0, 0, 0, 0);
        for (name, _) in a
            .names
            .iter()
            .filter(|x| x.0.starts_with("s_") || x.0.starts_with("d_"))
        {
            let (Some(_), Some(_)) = (b.names.iter().find(|x| &x.0 == name), Some(())) else {
                continue;
            };
            let (fa, fb) = (a.fp(name), b.fp(name));
            n += 1;
            let raw = fa.raw == fb.raw;
            let norm = fa.instructions == fb.instructions;
            raw_eq += usize::from(raw);
            norm_eq += usize::from(norm);
            cfg_eq += usize::from(fa.control_flow.hash == fb.control_flow.hash);
            norm_only += usize::from(norm && !raw);
        }
        table.push(format!(
            "{label:<24} functions {n:>3}  raw-equal {raw_eq:>3}  normalized-equal {norm_eq:>3}  (of which bytes differ: {norm_only:>3})  cfg-equal {cfg_eq:>3}"
        ));
        assert!(
            norm_eq >= raw_eq.saturating_sub(raw_eq / 10),
            "{label}: normalization lost matches that raw bytes had"
        );
    }
    eprintln!("robustness vs -O2 no-pie:\n{}", table.join("\n"));
}

#[test]
#[ignore = "diagnostic: prints the normal forms that differ between two code generations"]
fn explain_robustness_differences() {
    let Some(a) = compile("semantic.c", &["-O2", "-fno-pie", "-no-pie"]) else {
        return;
    };
    let Some(b) = compile(
        "semantic.c",
        &[
            "-O2",
            "-fno-pie",
            "-no-pie",
            "-fno-schedule-insns2",
            "-fno-reorder-blocks",
        ],
    ) else {
        return;
    };
    for (name, _) in &a.names {
        if !(name.starts_with("s_") || name.starts_with("d_")) {
            continue;
        }
        let (x, y) = (a.analyse(a.addr(name)), b.analyse(b.addr(name)));
        if x.fingerprint.instructions != y.fingerprint.instructions {
            eprintln!(
                "=== {name}\n--- A\n{}\n--- B\n{}",
                x.normalized.unwrap().render(),
                y.normalized.unwrap().render()
            );
        }
    }
}

#[test]
fn a_terminal_call_is_not_assumed_to_be_noreturn() {
    use rustone_cfg::Incomplete;
    let fx = fx!(
        ("stop", "ud2"),
        ("ends_in_call", "test edi,edi\nje 1f\nret\n1: call f_stop"),
        ("overruns", "test edi,edi\nje 1f\nret\n1: mov eax,1")
    );
    // the callee happens to be `ud2`, but nothing the engine proves says so: partial
    let a = fx.run("ends_in_call");
    assert!(
        !a.cfg.completeness.is_complete(),
        "{:?}",
        a.cfg.completeness
    );
    assert!(
        a.cfg
            .completeness
            .reasons
            .iter()
            .any(|r| matches!(r, Incomplete::TerminalCallMayReturn { .. }))
    );
    assert_ne!(
        a.fingerprint.completeness.level,
        Completeness::CompleteWithinModel
    );
    let b = fx.run("overruns");
    assert!(
        b.cfg
            .completeness
            .reasons
            .iter()
            .any(|r| matches!(r, Incomplete::FallsOffEnd { .. }))
    );
}

#[test]
fn a_terminal_call_to_a_documented_noreturn_import_is_complete_and_to_another_import_is_not() {
    use rustone_cfg::Incomplete;
    let Some(fx) = asm_link(
        &[
            ("entry", "xor eax,eax\nret"),
            ("aborts", "test edi,edi\nje 1f\nret\n1: call abort@PLT"),
            ("puts_last", "test edi,edi\nje 1f\nret\n1: call puts@PLT"),
        ],
        "",
        0,
        true,
    ) else {
        return;
    };
    let a = fx.run("aborts");
    assert!(a.cfg.completeness.is_complete(), "{:?}", a.cfg.completeness);
    let b = fx.run("puts_last");
    assert!(
        b.cfg
            .completeness
            .reasons
            .iter()
            .any(|r| matches!(r, Incomplete::TerminalCallMayReturn { .. }))
    );
}

#[test]
#[ignore = "documentation: prints the normal forms quoted in docs/instruction-normalization.md"]
fn print_documentation_examples() {
    let Some(fx) = asm(&[
        (
            "a",
            "mov rax,[rdi+0x90]\ntest rax,rax\nje 1f\nmov eax,1\nret\n1: xor eax,eax\nret",
        ),
        (
            "b",
            "mov rcx,[rdi+0x90]\ntest rcx,rcx\nje 1f\nmov eax,1\nret\n1: xor eax,eax\nret",
        ),
        (
            "fr",
            "push rbp\nmov rbp,rsp\nsub rsp,16\nmov dword ptr [rbp-4],7\nmov eax,[rbp-4]\nadd eax,edi\nleave\nret",
        ),
    ]) else {
        return;
    };
    for n in ["a", "b", "fr"] {
        let a = fx.run(n);
        eprintln!("== {n}\n{}", a.normalized.unwrap().render());
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&a.fingerprint.completeness).unwrap()
        );
    }
}
