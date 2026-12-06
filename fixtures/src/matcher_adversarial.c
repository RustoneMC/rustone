// Adversarial pairs for the matcher's negative corpus: each pair is written to look alike and to
// DIFFER. A matcher must not accept one as the other. Pairs are matched across builds; no pair
// member is a removed function of the other build.
#include <stdio.h>
#define KEEP __attribute__((noinline, used))
int ga, gb, gc;

// same CFG, different constants
KEEP int adv_cfg_a(int x) { if (x > 100) return x * 3 + 5; return x - 7; }
KEEP int adv_cfg_b(int x) { if (x > 900) return x * 11 + 5; return x - 3; }
// same instructions, different condition
KEEP int adv_cond_a(int x, int y) { if (x < y) return x + 41; return y + 97; }
KEEP int adv_cond_b(int x, int y) { if (x <= y) return x + 41; return y + 97; }
// same code, different globals
KEEP int adv_glob_a(int x) { ga += x; return ga * 13; }
KEEP int adv_glob_b(int x) { gb += x; return gb * 13; }
// the same two strings, different functions
KEEP int adv_str_a(int x) { puts("shared adversarial one"); puts("shared adversarial two"); return x * 17; }
KEEP int adv_str_b(int x) { puts("shared adversarial one"); puts("shared adversarial two"); return x ^ 0x5a5a; }
// one string each, otherwise the same shape
KEEP int adv_one_a(int x) { puts("only in a"); return x + 1234; }
KEEP int adv_one_b(int x) { puts("only in b"); return x + 1234; }
// identical bodies at two locations
KEEP int adv_dup_a(int x) { return (x ^ 0x1357) * 19; }
KEEP int adv_dup_b(int x) { return (x ^ 0x1357) * 19; }
// atomic vs plain
KEEP int adv_atom_a(int *p) { return __atomic_fetch_add(p, 5, __ATOMIC_SEQ_CST) + 100; }
KEEP int adv_atom_b(int *p) { int v = *p; *p = v + 5; return v + 100; }
// signed vs unsigned
KEEP int adv_sign_a(int x) { return x / 7 > 3000; }
KEEP int adv_sign_b(unsigned x) { return x / 7 > 3000u; }
// a chain, for context
KEEP int adv_leaf(int x) { return x * 7919 + 13; }
KEEP int adv_mid(int x) { return adv_leaf(x) + adv_leaf(x + 1) + 29; }
KEEP int adv_top(int x) { puts("adversarial top"); return adv_mid(x) * 3 + 8191; }

static void *volatile sink;
int main(int argc, char **argv) {
    (void)argv;
    sink = (void *)adv_cfg_a; sink = (void *)adv_cfg_b; sink = (void *)adv_cond_a; sink = (void *)adv_cond_b;
    sink = (void *)adv_glob_a; sink = (void *)adv_glob_b; sink = (void *)adv_str_a; sink = (void *)adv_str_b;
    sink = (void *)adv_one_a; sink = (void *)adv_one_b; sink = (void *)adv_dup_a; sink = (void *)adv_dup_b;
    sink = (void *)adv_atom_a; sink = (void *)adv_atom_b; sink = (void *)adv_sign_a; sink = (void *)adv_sign_b;
    sink = (void *)adv_leaf; sink = (void *)adv_mid; sink = (void *)adv_top;
    return argc;
}
