/* Start-up and thread-creation fixture: main is reached through the ELF entry stub, and
 * pthread_create is called with start routines that are, or are not, statically known. */
#include <pthread.h>
#include <stdio.h>
#include <string.h>

#define KEEP __attribute__((noinline, noipa, used))

KEEP void* worker_a(void* arg) {
    volatile const char* tag = "worker-a-marker-5f21";
    (void)arg;
    return (void*)tag;
}

KEEP void* worker_b(void* arg) {
    volatile const char* tag = "worker-b-marker-77c3";
    (void)arg;
    return (void*)tag;
}

/* start routine known at the call site */
KEEP int spawn_a(void) {
    pthread_t t;
    if (pthread_create(&t, 0, worker_a, 0)) return -1;
    pthread_join(t, 0);
    return 0;
}

KEEP int spawn_b(int n) {
    pthread_t t;
    if (n > 2) printf("spawning %d\n", n);
    if (pthread_create(&t, 0, worker_b, (void*)(long)n)) return -1;
    pthread_join(t, 0);
    return 0;
}

/* start routine is a parameter: the analysis must say it does not know */
KEEP int spawn_indirect(void* (*f)(void*)) {
    pthread_t t;
    if (pthread_create(&t, 0, f, 0)) return -1;
    pthread_join(t, 0);
    return 0;
}

/* a branch joins between the definition and the call: the analysis must not trust either value */
KEEP int spawn_either(int flag) {
    pthread_t t;
    void* (*f)(void*) = flag ? worker_a : worker_b;
    if (pthread_create(&t, 0, f, 0)) return -1;
    pthread_join(t, 0);
    return 0;
}

int main(int argc, char** argv) {
    (void)argv;
    int r = spawn_a() + spawn_b(argc) + spawn_indirect(worker_a) + spawn_either(argc);
    printf("%d\n", r);
    return r == 12345;
}
