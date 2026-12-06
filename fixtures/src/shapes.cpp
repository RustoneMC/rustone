// Fixture: single/multiple inheritance, virtual functions, thunks, string references.
// Every symbol is `noinline` and `used` so that optimised builds keep them as separate functions.
#include <cstdio>
#include <cstring>

#define KEEP __attribute__((noinline, noipa, used))

struct Base {
    int id = 1;
    virtual ~Base() {}
    virtual int area() const { return id; }
    virtual const char* label() const { return "base-label-unique-7f31"; }
};

struct Shape : Base {
    int w = 2, h = 3;
    int area() const override { return w * h; }
};

struct Named {
    int tag = 9;
    virtual int tag_id() const { return tag; }
    virtual void rename(int t) { tag = t; }
    virtual ~Named() {}
};

// multiple inheritance -> secondary vtable and this-adjusting thunks
struct Widget : Shape, Named {
    int tag_id() const override { return tag + 100; }
    void rename(int t) override { tag = t * 2; }
};

struct Pure {
    virtual int run() = 0;
    virtual ~Pure() {}
};
struct Impl : Pure {
    int run() override { return 42; }
};

extern "C" {
KEEP int plain_add(int a, int b) { return a + b; }
KEEP int plain_mul(int a, int b) { return a * b; }
KEEP int plain_add_twin(int a, int b) { return a + b + 0; }
KEEP const char* message_one() { return "fixture-message-alpha-3c91"; }
KEEP const char* message_two() { return "fixture-message-beta-8d02"; }
KEEP int chain_a(int x) { return plain_add(x, 1); }
KEEP int chain_b(int x) { return chain_a(plain_mul(x, 2)); }
KEEP int tiny() { return 1; }

// Symbol-resolution fixtures: unique strings, a function holding two of them, a unique caller,
// and two functions that share one string (an unavoidable ambiguity).
KEEP const char* pick(int k) { return k ? "pick-first-marker-31aa" : "pick-second-marker-9be0"; }
KEEP int outer(int k) { return (int)strlen(pick(k)) + 1; }
KEEP const char* dup_one() { return "shared-marker-aa11"; }
KEEP const char* dup_two() { return "shared-marker-aa11"; }
KEEP int dup_user(int k) { return (int)strlen(k ? dup_one() : dup_two()); }
KEEP const char* lone() { return "lone-marker-c0de-77"; }
KEEP int big_function(int n) {
    int s = 0;
    for (int i = 0; i < n; ++i) {
        s += plain_mul(i, 3);
        if (i % 7 == 0) s ^= plain_add(i, 5);
        if (i % 11 == 0) s -= chain_a(i);
    }
    return s;
}
}


// Long mangled type names (> 256 bytes): a base whose typeinfo name is this long was once dropped by
// an artificial name-length limit, leaving every derived class with an unresolved base.
struct AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0001 {};
struct AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0002 {};
struct AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0003 {};
struct AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0004 {};
struct AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0005 {};
template <class A, class B, class C, class D, class E>
struct LongNamed { virtual ~LongNamed() {} virtual int lv() { return 7; } };
struct LongDerived : LongNamed<AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0001, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0002, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0003, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0004, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0005> {
    int lv() override { return 8; }
};
LongNamed<AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0001, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0002, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0003, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0004, AVeryLongTypeNameUsedOnlyToInflateTheMangledTypeinfoName_0005>* volatile g_long;
KEEP int use_long() { g_long = new LongDerived; return g_long->lv(); }

// Objects escape through volatile pointers so the optimiser cannot devirtualise them away and
// the vtables, typeinfo and thunks must exist in the binary.
Base* volatile g_base;
Named* volatile g_named;
Pure* volatile g_pure;

KEEP void make_objects() {
    Widget* w = new Widget;
    g_base = w;
    g_named = w;
    g_pure = new Impl;
}

KEEP int use_shapes(int n) {
    make_objects();
    g_named->rename(n);
    return g_base->area() + g_named->tag_id() + g_pure->run() + (int)strlen(g_base->label());
}

int main(int argc, char**) {
    int r = use_long() + use_shapes(argc) + big_function(argc) + chain_b(argc) + tiny();
    r += (int)strlen(message_one()) + (int)strlen(message_two()) + outer(argc) + dup_user(argc) + (int)strlen(lone());
    std::printf("%d\n", r);
    return r == 12345 ? 1 : 0;
}
