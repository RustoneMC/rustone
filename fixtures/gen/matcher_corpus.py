#!/usr/bin/env python3
"""Deterministic generator of the matcher corpora.

    python3 fixtures/gen/matcher_corpus.py

writes, for each of the three roles (dev / cal / eval), into fixtures/src:

    matcher_<role>.c            C functions of many shapes
    matcher_<role>_cxx.cpp      templates, virtual classes (RTTI, vtables)
    matcher_<role>.manifest.json  ground-truth CLASSES of each function (read only by the
                                  evaluation harness, never by the matcher)

The roles use disjoint seeds. `-DEVOL=1` compiles an "evolved" build: some functions are removed,
some modified (one constant or one extra statement), some added. Everything is a pure function of
the seed, so the files are reproducible byte for byte.
"""
import json, random, sys, pathlib

ROLES = {"dev": 1001, "cal": 2002, "eval": 3003}
KEEP = "__attribute__((noinline,used))"
OPS = ["+", "-", "*", "^", "&", "|"]
CMP_S = ["<", "<=", ">", ">=", "==", "!="]


def const(r, big=False):
    return r.choice([r.randrange(2, 200), r.randrange(200, 70000), r.randrange(70000, 2**31 - 1)]) if big else r.randrange(2, 5000)


class Gen:
    def __init__(self, role, seed):
        self.r = random.Random(seed)
        self.role = role
        self.tag = role[0]
        self.funcs = []  # (name, text, cls, kind)
        self.count = 0

    def name(self, kind):
        self.count += 1
        return f"m{self.tag}_{self.count}_{kind}"

    # --- bodies -----------------------------------------------------------------------
    def body_arith(self, mod):
        r = self.r
        n = r.randrange(3, 7)
        lines = ["int t = a;"]
        for i in range(n):
            op = r.choice(OPS)
            var = r.choice(["a", "b", "c", "t"])
            k = const(r, True)
            lines.append(f"t = (t {op} {var}) {r.choice(OPS)} {k};")
        if r.random() < 0.5:
            lines.append(f"t ^= t >> {r.randrange(1, 17)};")
        if mod == "const":
            lines.append(f"t += {const(r)};")
        lines.append("return t;")
        return "int {n}(int a, int b, int c)", lines

    def body_field(self, mod):
        r = self.r
        fields = ["a", "b", "c", "d", "e", "g0", "g1", "g2"]
        lines = ["int acc = x;"]
        for _ in range(r.randrange(2, 6)):
            f = r.choice(fields)
            if r.random() < 0.4:
                lines.append(f"s->{f} = (s->{f} {r.choice(OPS)} {const(r)}) + acc;")
            else:
                lines.append(f"acc = acc {r.choice(OPS)} (int)s->{f};")
        if mod == "const":
            lines.append(f"acc += {const(r)};")
        lines.append("return acc;")
        return "int {n}(struct S *s, int x)", lines

    def body_loop(self, mod):
        r = self.r
        k = const(r)
        kind = r.choice(["sum", "max", "count", "stride", "xor"])
        step = r.choice([1, 1, 2, 3]) if kind == "stride" else 1
        cmpop = r.choice(["<", "<="])
        lines = ["int acc = 0;"]
        if kind == "sum":
            lines += [f"for (int i = 0; i {cmpop} n; i += {step}) acc += p[i] * {k};"]
        elif kind == "max":
            lines += ["acc = p[0];", f"for (int i = 1; i {cmpop} n; i++) if (p[i] > acc) acc = p[i] + {k % 7};"]
        elif kind == "count":
            lines += [f"for (int i = 0; i {cmpop} n; i++) if (p[i] {r.choice(CMP_S)} {k}) acc++;"]
        elif kind == "stride":
            lines += [f"for (int i = 0; i {cmpop} n; i += {step + 1}) acc ^= p[i] + {k};"]
        else:
            lines += [f"for (int i = 0; i {cmpop} n; i++) acc = (acc << {r.randrange(1, 5)}) ^ p[i] ^ {k};"]
        if mod == "const":
            lines.append(f"acc += {const(r)};")
        lines.append("return acc;")
        return "int {n}(int *p, int n)", lines

    def body_branchy(self, mod):
        r = self.r
        lines = []
        for i in range(r.randrange(3, 6)):
            u = r.random() < 0.4
            lhs = "b" if u else "a"
            lines.append(f"if ({lhs} {r.choice(CMP_S)} {const(r, True)}{'u' if u else ''}) return {const(r)};")
        if mod == "const":
            lines.append(f"if (a == {const(r)}) return {const(r)};")
        lines.append(f"return a {r.choice(OPS)} {const(r)};")
        return "int {n}(int a, unsigned b)", lines

    def body_str(self, mod):
        r = self.r
        uid = f"{self.role}-{self.count}-{r.randrange(10**6)}"
        lines = [
            f'if (x > {const(r)}) puts("message {uid}");',
            f'else printf("value %d tag {uid}\\n", x);',
        ]
        if mod == "const":
            lines.append(f"x += {const(r)};")
        lines.append(f"return x * {const(r)};")
        return "int {n}(int x)", lines

    def body_sw(self, mod):
        r = self.r
        keys = r.sample(range(0, 40), r.randrange(4, 8))
        lines = ["switch (x) {"]
        for k in keys:
            lines.append(f"case {k}: return {const(r, True)};")
        lines.append(f"default: return x {r.choice(OPS)} {const(r)};")
        if mod == "const":
            lines.insert(1, f"case 99: return {const(r)};")
        lines.append("}")
        return "int {n}(int x)", lines

    def body_small(self, mod):
        r = self.r
        k = const(r) + (7 if mod == "const" else 0)
        return "int {n}(int x)", [f"return x {r.choice(OPS)} {k};"]

    def body_imp(self, mod):
        r = self.r
        lines = [
            "char buf[64];",
            f"size_t n = strlen(s) + {r.randrange(1, 9)};",
            f"if (n > {r.randrange(10, 60)}) abort();" if r.random() < 0.5 else f"if (n > {r.randrange(10, 60)}) return -1;",
            "memcpy(buf, s, n < 64 ? n : 63);",
            f"return buf[0] + (int)n * {const(r)};",
        ]
        if mod == "const":
            lines.insert(2, f"n += {const(r)};")
        return "int {n}(const char *s)", lines

    def body_call(self, mod, callees):
        r = self.r
        lines = ["int acc = x;"]
        for c in callees:
            lines.append(f"acc = {c}(acc + {const(r)}) {r.choice(OPS)} acc;")
        if mod == "const":
            lines.append(f"acc += {const(r)};")
        lines.append("return acc;")
        return "int {n}(int x)", lines

    # --- assembly of the file ---------------------------------------------------------
    def emit(self, count):
        r = self.r
        kinds = [("arith", 14), ("field", 14), ("loop", 12), ("branchy", 12), ("str", 10), ("sw", 8), ("small", 14), ("imp", 6), ("call", 10)]
        out = []
        leaves = []  # names that can be safely called (never removed)
        manifest = {}
        for _ in range(count):
            kind = r.choices([k for k, _ in kinds], [w for _, w in kinds])[0]
            fate = r.choices(["same", "modified", "removed"], [78, 12, 10])[0]
            if kind == "call" and not leaves:
                kind = "arith"
            name = self.name(kind)
            if kind == "call":
                callees = r.sample(leaves, min(len(leaves), r.randrange(1, 4)))
                base = self.body_call("same", callees)
                mod_ = self.body_call("const", callees) if fate == "modified" else None
            else:
                fn = getattr(self, f"body_{kind}")
                state = self.r.getstate()
                base = fn("same")
                mod_ = None
                if fate == "modified":
                    # same random draws, plus one extra statement; the stream then continues
                    # from after the modified variant, so no two functions share draws
                    end = self.r.getstate()
                    self.r.setstate(state)
                    mod_ = fn("const")
            if kind != "call" and fate == "modified":
                pass
            if fate == "removed" and kind in ("small", "sw"):
                fate = "same"  # keep leaves stable; removal is exercised by other kinds
            sig, lines = base
            text = f"{KEEP} {sig.format(n=name)} {{\n    " + "\n    ".join(lines) + "\n}\n"
            if fate == "modified":
                sig2, lines2 = mod_
                text = (
                    f"#ifdef EVOL\n{KEEP} {sig2.format(n=name)} {{\n    " + "\n    ".join(lines2) + "\n}\n#else\n" + text + "#endif\n"
                )
            elif fate == "removed":
                text = f"#ifndef EVOL\n{text}#endif\n"
            else:
                if kind in ("small", "sw"):
                    leaves.append(name)
            out.append(text)
            manifest[name] = {"kind": kind, "fate": fate}
        # duplicates (identical bodies, different names) and near twins
        for i in range(max(2, count // 25)):
            k = const(r)
            a, b = self.name("dup"), self.name("dup")
            body = f"int @N@(int x) {{ return (x ^ {k}) * {k + 2}; }}"
            out.append(f"{KEEP} {body.replace('@N@', a)}\n{KEEP} {body.replace('@N@', b)}\n")
            manifest[a] = {"kind": "dup", "fate": "same"}
            manifest[b] = {"kind": "dup", "fate": "same"}
            leaves.append(a)
        for i in range(max(2, count // 25)):
            k = const(r, True)
            a, b = self.name("twin"), self.name("twin")
            c1, c2 = r.sample(["<", "<=", ">", ">="], 2)
            out.append(
                f"{KEEP} int {a}(int x) {{ if (x {c1} {k}) return x + 3; return x * 5; }}\n"
                f"{KEEP} int {b}(int x) {{ if (x {c2} {k + 1}) return x + 3; return x * 5; }}\n"
            )
            manifest[a] = {"kind": "twin", "fate": "same"}
            manifest[b] = {"kind": "twin", "fate": "same"}
        # added functions (EVOL only)
        for i in range(max(2, count // 20)):
            name = self.name("added")
            k = const(r, True)
            out.append(f"#ifdef EVOL\n{KEEP} int {name}(int x) {{ puts(\"added {self.role}-{i}-{k}\"); return x * {k}; }}\n#endif\n")
            manifest[name] = {"kind": "added", "fate": "added"}
        return out, manifest


def c_file(role, seed):
    g = Gen(role, seed)
    funcs, manifest = g.emit(170)
    head = f"""// GENERATED by fixtures/gen/matcher_corpus.py (role: {role}, seed {seed}). Do not edit.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct S {{ long a; int b; int c; char d; long e; int g0, g1, g2, g3; }};
"""
    body = "\n".join(funcs)
    names = [n for n, m in manifest.items() if m["fate"] != "added"]
    # a table of pointers keeps every function referenced (not inlined away, not dropped)
    table = ["static void *volatile sink;", "int main(int argc, char **argv) {", "    (void)argv;", "    struct S s = {1,2,3,4,5,6,7,8,9};", "    int arr[8] = {1,2,3,4,5,6,7,8};"]
    for n, m in manifest.items():
        if m["fate"] in ("removed",):
            table.append(f"#ifndef EVOL\n    sink = (void *){n};\n#endif")
        elif m["fate"] == "added":
            table.append(f"#ifdef EVOL\n    sink = (void *){n};\n#endif")
        else:
            table.append(f"    sink = (void *){n};")
    table += ["    return argc + (int)(long)sink + s.b + arr[0];", "}"]
    return head + body + "\n" + "\n".join(table) + "\n", manifest


def cxx_file(role, seed):
    r = random.Random(seed + 7)
    tag = role[0]
    out = [f"// GENERATED by fixtures/gen/matcher_corpus.py (role: {role}, seed {seed}). Do not edit.", "#include <cstdio>", "#include <cstring>", f"#define KEEP {KEEP}"]
    manifest = {}
    # templates: instantiations with different parameters
    out.append(f"template <int N> KEEP int tmpl_{tag}(int x) {{ int acc = x; for (int i = 0; i < N; i++) acc = acc * {r.randrange(3, 99)} + i; return acc; }}")
    out.append("static void *volatile sink;")
    insts = r.sample(range(2, 40), 8)
    # classes with virtual methods
    classes = []
    for ci in range(5):
        cname = f"C{tag}{ci}x{r.randrange(100, 999)}"
        base = classes[-1][0] if classes and r.random() < 0.6 else None
        out.append(f"struct {cname}" + (f" : {base}" if base else "") + " {")
        out.append(f"    int f{ci}; virtual ~{cname}() {{}}")
        methods = []
        for mi in range(3):
            mname = f"vm{ci}_{mi}"
            k1, k2 = r.randrange(2, 5000), r.randrange(2, 5000)
            op = r.choice(OPS)
            out.append(f"    {KEEP} virtual int {mname}(int x);")
            methods.append((mname, k1, k2, op))
        out.append("};")
        for (mname, k1, k2, op) in methods:
            out.append(f"KEEP int {cname}::{mname}(int x) {{ puts(\"{role}-{cname}-{mname}-{k1}\"); return (x {op} {k1}) + {k2} + f{ci}; }}")
            manifest[f"{cname}::{mname}"] = {"kind": "virtual", "fate": "same"}
        classes.append((cname, methods))
    out.append("int main(int argc, char **argv) {")
    out.append("    (void)argv;")
    for n in insts:
        out.append(f"    sink = (void *)&tmpl_{tag}<{n}>;")
        manifest[f"tmpl_{tag}<{n}>"] = {"kind": "template", "fate": "same"}
    for (cname, _) in classes:
        out.append(f"    {{ {cname} *o = new {cname}(); sink = o; o->vm{classes.index((cname,_))}_0(argc); delete o; }}")
    out.append("    return 0;\n}")
    return "\n".join(out) + "\n", manifest


def main():
    dest = pathlib.Path(__file__).resolve().parent.parent / "src"
    for role, seed in ROLES.items():
        c, m1 = c_file(role, seed)
        x, m2 = cxx_file(role, seed)
        (dest / f"matcher_{role}.c").write_text(c)
        (dest / f"matcher_{role}_cxx.cpp").write_text(x)
        (dest / f"matcher_{role}.manifest.json").write_text(json.dumps({"c": m1, "cxx": m2}, indent=1, sort_keys=True))
        print(role, seed, len(m1), len(m2))


if __name__ == "__main__":
    main()
