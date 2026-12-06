// A population of functions with deliberately different shapes, for measuring function recovery
// against the symbol table of the unstripped build.
#include <cstdio>
#include <cstring>
#include <stdexcept>

#define KEEP __attribute__((noinline, noipa, used))

// ---- small
KEEP int tiny_a(int x) { return x + 1; }
KEEP int tiny_b(int x) { return x ^ 0x55; }
KEEP void tiny_void() {}
KEEP int tiny_c(int x) { return -x; }

// ---- identical bodies (identical code folding may merge these into aliases)
KEEP int same_a(int x) { return x * 3 + 7; }
KEEP int same_b(int x) { return x * 3 + 7; }

// ---- similar prologues: the same frame setup, different bodies
extern "C" int sink(int);
KEEP int proto_1(int a, int b) { volatile int t[4]; t[0] = a; t[1] = b; return sink(t[0] + t[1]); }
KEEP int proto_2(int a, int b) { volatile int t[4]; t[0] = a; t[1] = b; return sink(t[0] - t[1]); }
KEEP int proto_3(int a, int b) { volatile int t[4]; t[0] = a; t[1] = b; return sink(t[0] * t[1]); }
extern "C" int sink(int v) { return v + 1; }

// ---- inline: no symbol exists for these when they are inlined
static inline int inl_small(int x) { return x * 5; }
__attribute__((always_inline)) static inline int inl_forced(int x) { return x - 11; }
KEEP int uses_inline(int x) { return inl_small(x) + inl_forced(x); }

// ---- tail calls
KEEP int tail_leaf(int x) { return x / 3; }
KEEP int tail_mid(int x) { return tail_leaf(x + 1); }
KEEP int tail_top(int x) { return tail_mid(x * 2); }

// ---- many control-flow paths
KEEP int paths(int x, int y) {
    int r = 0;
    for (int i = 0; i < x; i++) {
        if (i % 3 == 0) r += i;
        else if (i % 5 == 0) r -= y;
        else if (i % 7 == 0) { r ^= y; continue; }
        else r += y >> 1;
        if (r > 1000000) break;
    }
    switch (y) {
        case 0: r += 3; break;
        case 1: r += 5; break;
        case 2: r *= 2; break;
        case 3: r -= 9; break;
        case 4: r += 11; break;
        case 5: r ^= 0xff; break;
        case 6: r |= 0x100; break;
        case 7: r &= ~0xf; break;
        case 8: r += x; break;
        default: r -= x; break;
    }
    return r;
}

// ---- large
KEEP int big(int n) {
    volatile int acc = 0;
#define STEP(k) acc = acc + (n ^ k) * (k | 1); if (acc & 1) acc = acc + n; else acc = acc - k;
#define STEP8(k) STEP(k) STEP(k + 1) STEP(k + 2) STEP(k + 3) STEP(k + 4) STEP(k + 5) STEP(k + 6) STEP(k + 7)
    STEP8(0) STEP8(8) STEP8(16) STEP8(24) STEP8(32) STEP8(40) STEP8(48) STEP8(56)
    STEP8(64) STEP8(72) STEP8(80) STEP8(88) STEP8(96) STEP8(104) STEP8(112) STEP8(120)
    return acc;
}

// ---- exception handling (landing pads, possibly .cold parts)
KEEP int may_throw(int x) {
    if (x == 41) throw std::runtime_error("forty-one");
    return x + 1;
}
KEEP int catches(int x) {
    try {
        return may_throw(x) * 2;
    } catch (const std::exception& e) {
        return (int)std::strlen(e.what());
    }
}
struct Guard {
    int* p;
    KEEP explicit Guard(int* p) : p(p) { *p += 1; }
    KEEP ~Guard() { *p -= 1; }
};
KEEP int cleanup(int x) {
    int c = x;
    Guard g(&c);
    return may_throw(c);
}

// ---- inheritance: single, multiple, virtual destructors; the compiler emits thunks for the second base
struct A { virtual ~A() {} virtual int a() { return 1; } int pad_a = 0; };
struct B { virtual ~B() {} virtual int b() { return 2; } int pad_b = 0; };
struct C : A, B { int a() override { return 10; } int b() override { return 20; } ~C() override {} };
struct D : C { int b() override { return 30; } };
A* volatile g_a;
B* volatile g_b;
KEEP int virt() {
    C* c = new C;
    g_a = c;
    g_b = c;
    D* d = new D;
    return g_a->a() + g_b->b() + d->b();
}

// ---- zero-sized function symbol (hand-written assembly without `.size`)
__asm__(".text\n.globl zero_size_fn\n.type zero_size_fn,@function\nzero_size_fn:\n  movl $7, %eax\n  ret\n");
extern "C" int zero_size_fn();

typedef int (*Fn1)(int);
Fn1 volatile g_table[] = {tiny_a, tiny_b, tiny_c, same_a, same_b, tail_top, uses_inline, big, catches, cleanup};

int main(int argc, char**) {
    int r = 0;
    for (Fn1 f : g_table) r += f(argc);
    r += paths(argc, argc + 1) + proto_1(argc, 2) + proto_2(argc, 3) + proto_3(argc, 4) + virt() + zero_size_fn();
    tiny_void();
    std::printf("%d\n", r);
    return r == 1234567;
}
