/* Fixture: plain C, no RTTI. */
#include <stdio.h>
#include <string.h>

#define KEEP __attribute__((noinline, used))

KEEP int c_add(int a, int b) { return a + b; }
KEEP int c_sub(int a, int b) { return a - b; }
KEEP const char* c_name(void) { return "plain-c-fixture-name-52ae"; }
KEEP int c_loop(int n) {
    int s = 0;
    for (int i = 0; i < n; i++) s += c_add(i, c_sub(n, i));
    return s;
}
int main(int argc, char** argv) {
    (void)argv;
    printf("%d %d\n", c_loop(argc), (int)strlen(c_name()));
    return 0;
}
