/* Evaluation corpus for the semantic engine (rustone-semantic).
 *
 * It was written after the engine's behaviour was fixed and is not used to tune it: results on it
 * are reported as they come. Development used hand-written assembly and fixtures/src/functions.cpp.
 *
 * Part 1 (`d_*`): pairs that look alike and DIFFER in behaviour. No build may fingerprint a pair
 *                 as equal.
 * Part 2 (`s_*`): ordinary functions, used to measure how stable the normal form is when the
 *                 same source is compiled with different register allocation and layout.
 */
#define KEEP __attribute__((noinline, used))

struct S {
    long a;
    long b;
    int c;
    int d;
    struct S *next;
};

extern int ext_call(int);
KEEP int ext_call(int x) { return x ^ 0x55; }
volatile int sink;

/* ---- part 1: similar and different --------------------------------------------------------- */
KEEP int d_add20(int x) { return x + 20; }
KEEP int d_add40(int x) { return x + 40; }
KEEP int d_lt_s(int a, int b) { return a < b; }
KEEP int d_lt_u(unsigned a, unsigned b) { return a < b; }
KEEP long d_fa(struct S *s) { return s->a; }
KEEP long d_fb(struct S *s) { return s->b; }
KEEP int d_sar3(int x) { return x >> 3; }
KEEP int d_shr3(unsigned x) { return x >> 3; }
KEEP int d_shr4(unsigned x) { return x >> 4; }
KEEP long d_sum_lt(struct S *s, long n) { long r = 0; for (long i = 0; i < n; i++) r += s->a + i; return r; }
KEEP long d_sum_le(struct S *s, long n) { long r = 0; for (long i = 0; i <= n; i++) r += s->a + i; return r; }
KEEP int d_mul3(int x) { return x * 3 + 1; }
KEEP int d_mul5(int x) { return x * 5 + 1; }
KEEP void d_store_a(struct S *s, long v) { s->a = v; }
KEEP void d_store_b(struct S *s, long v) { s->b = v; }
KEEP int d_and(int x, int y) { return x & y; }
KEEP int d_or(int x, int y) { return x | y; }
KEEP int d_sub_ab(int a, int b) { return a - b; }
KEEP int d_sub_ba(int a, int b) { return b - a; }
KEEP int d_call_xor(int x) { return ext_call(x) + 1; }
KEEP int d_call_plain(int x) { return x + 1; }
KEEP int d_ge_c(int x) { return x >= 100; }
KEEP int d_gt_c(int x) { return x > 100; }
KEEP int d_ld_c(struct S *s) { return s->c; }
KEEP int d_ld_d(struct S *s) { return s->d; }
KEEP long d_neg(long x) { return -x; }
KEEP long d_not(long x) { return ~x; }
KEEP unsigned long d_zext(unsigned x) { return x; }
KEEP long d_sext(int x) { return x; }

/* ---- part 2: ordinary functions ------------------------------------------------------------- */
KEEP long s_sum(struct S *s) {
    long r = 0;
    while (s) { r += s->a * 3 + s->b; s = s->next; }
    return r;
}
KEEP int s_clamp(int x, int lo, int hi) { return x < lo ? lo : x > hi ? hi : x; }
KEEP int s_count_bits(unsigned x) { int n = 0; while (x) { n += x & 1; x >>= 1; } return n; }
KEEP int s_find(const int *v, int n, int key) {
    for (int i = 0; i < n; i++) if (v[i] == key) return i;
    return -1;
}
KEEP void s_fill(int *v, int n, int val) { for (int i = 0; i < n; i++) v[i] = val + i; }
KEEP int s_switch(int x) {
    switch (x) {
    case 0: return 10;
    case 1: return 21;
    case 2: return 32;
    case 3: return 43;
    case 4: return 54;
    case 5: return 65;
    default: return -1;
    }
}
KEEP int s_calls(int x) {
    int r = ext_call(x);
    if (r > 10) r += ext_call(r);
    sink = r;
    return r * 2;
}
KEEP long s_fields(struct S *s, long v) {
    s->a = v;
    s->c = (int)v + s->d;
    s->b += s->a;
    return s->b;
}
KEEP int s_minmax(int a, int b, int c) {
    int m = a > b ? a : b;
    return m > c ? m : c;
}
KEEP unsigned s_hash(const unsigned char *p, int n) {
    unsigned h = 2166136261u;
    for (int i = 0; i < n; i++) { h ^= p[i]; h *= 16777619u; }
    return h;
}
KEEP int s_nested(int n) {
    int r = 0;
    for (int i = 0; i < n; i++)
        for (int j = 0; j < i; j++)
            r += (i ^ j) & 7;
    return r;
}
KEEP long s_div(long a, long b) { return b ? a / b : 0; }
KEEP int s_cmp_chain(int a, int b) {
    if (a == b) return 0;
    if (a < b) return -1;
    return 1;
}
KEEP void s_swap(struct S *x, struct S *y) {
    long t = x->a; x->a = y->a; y->a = t;
    t = x->b; x->b = y->b; y->b = t;
}
KEEP int s_atomic(int *p) { return __atomic_fetch_add(p, 3, __ATOMIC_SEQ_CST); }
KEEP double s_float(double a, double b) { return a * b + 1.5; }
KEEP int s_bool_chain(int a, int b, int c) { return (a && b) || (!c && a); }

int main(int argc, char **argv) {
    struct S s = {1, 2, 3, 4, 0};
    int v[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    unsigned char p[4] = {1, 2, 3, 4};
    long r = s_sum(&s) + s_clamp(argc, 0, 5) + s_count_bits(argc) + s_find(v, 8, argc) + s_switch(argc);
    s_fill(v, 8, argc);
    r += s_calls(argc) + s_fields(&s, argc) + s_minmax(argc, 1, 2) + s_hash(p, 4) + s_nested(argc);
    r += s_div(argc, 3) + s_cmp_chain(argc, 2) + s_atomic(&v[0]) + (long)s_float(argc, 2.0) + s_bool_chain(argc, 1, 0);
    s_swap(&s, &s);
    r += d_add20(argc) + d_add40(argc) + d_lt_s(argc, 3) + d_lt_u(argc, 3) + d_fa(&s) + d_fb(&s);
    r += d_sar3(argc) + d_shr3(argc) + d_shr4(argc) + d_sum_lt(&s, 3) + d_sum_le(&s, 3) + d_mul3(argc) + d_mul5(argc);
    d_store_a(&s, 1); d_store_b(&s, 2);
    r += d_and(argc, 3) + d_or(argc, 3) + d_sub_ab(argc, 2) + d_sub_ba(argc, 2) + d_call_xor(argc) + d_call_plain(argc);
    r += d_ge_c(argc) + d_gt_c(argc) + d_ld_c(&s) + d_ld_d(&s) + d_neg(argc) + d_not(argc) + d_zext(argc) + d_sext(argc);
    return (int)r + (int)(long)argv;
}
