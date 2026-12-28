/* Fixture of tests/analysis_tests.rs: the listing, call graph, clone, string
 * heatmap and radar engines are checked against what this file says. */
extern int puts(const char *);
extern void abort(void) __attribute__((noreturn));

__attribute__((visibility("default"))) const char *const names[] = {
    "alpha_table_entry", "beta_table_entry"};

__attribute__((noinline)) int leaf(int x) {
    __asm__ volatile("" ::: "memory");
    return x * 3 + 1;
}

/* Two copies of one body, and one that differs by a constant. */
__attribute__((noinline)) int twin_a(int x) { return leaf(x) * leaf(x + 7) + 5; }
__attribute__((noinline)) int twin_b(int x) { return leaf(x) * leaf(x + 7) + 5; }
__attribute__((noinline)) int cousin(int x) { return leaf(x) * leaf(x + 9) + 5; }

/* Exported, so a call to it from inside goes through its import stub. */
__attribute__((visibility("default"), noinline)) int shared(int x) {
    __asm__ volatile("" ::: "memory");
    return x ^ 0x55;
}

/* A tail call. */
__attribute__((noinline)) int tail(int x) { return twin_a(x + 1); }

__attribute__((noinline)) void speak(void) {
    puts("the first message");
    puts("the second message");
}
__attribute__((noinline)) void speak_once(void) { puts("only one message here"); }

__attribute__((noinline)) void watch(void) {
    puts("/proc/self/status");
    puts("TracerPid:");
    puts("frida-server");
}

/* For the emulator's import stubs: ends the process when puts fails. */
__attribute__((visibility("default"))) int guarded(const char *text) {
    if (puts(text) < 0) {
        abort();
    }
    return 7;
}

__attribute__((visibility("default"))) int entry(int x) {
    speak();
    speak_once();
    watch();
    return tail(x) + twin_b(x) + cousin(x) + leaf(x) + shared(x);
}
