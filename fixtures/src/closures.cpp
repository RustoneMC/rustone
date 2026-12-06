// Closures wrapped in polymorphic holders, created in a constructor of a class that itself has no
// vtable (so it has no typeinfo): the only type metadata naming the constructor is the closures'.
#define KEEP __attribute__((noinline, noipa, used))

struct Args { int n; };

struct Base {
    virtual ~Base() {}
    virtual int call() = 0;
};

template <class F>
struct Func : Base {
    F f;
    explicit Func(F f) : f(f) {}
    int call() override { return f(); }
};

template <class F>
Base* wrap(F f) { return new Func<F>(f); }

struct Registry {
    KEEP Registry(Args a);
    Base* items[4];
};

KEEP Registry::Registry(Args a) {
    int n = a.n;
    items[0] = wrap([n] { return n + 1; });
    items[1] = wrap([n] { return n * 2; });
    items[2] = wrap([n] { return n - 3; });
    items[3] = nullptr;
}

// A second constructor-like function with a single closure: below the rule's threshold.
struct Single {
    KEEP Single(Args a);
    Base* item;
};
KEEP Single::Single(Args a) {
    int n = a.n;
    item = wrap([n] { return n + 100; });
}

Registry* volatile g_registry;
Single* volatile g_single;

int main(int argc, char**) {
    g_registry = new Registry(Args{argc});
    g_single = new Single(Args{argc});
    return g_registry->items[0]->call() + g_single->item->call();
}
