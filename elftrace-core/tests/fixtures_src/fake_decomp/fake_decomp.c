/* Stand-in for libnative_rt.so with the same C entry points, for testing the
 * decompiler helper process (ghidra_helper.rs) without a Ghidra build.
 * Address 0xdead crashes the process, 0xbeef hangs, anything else answers
 * with a listing that echoes what the engine was told. Also prints to stdout
 * on purpose: the helper must keep that out of its protocol channel. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int opened;
static int context_calls;
static int jumptables;
static int decompiles;
static char last_sig[128];
static void (*progress_cb)(const char *);

void ghidra_set_progress(void (*cb)(const char *)) {
    progress_cb = cb;
}

int ghidra_open(const char *home, const char *xml) {
    (void)home; (void)xml;
    printf("noise from the decompiler library\n");
    fflush(stdout);
    fprintf(stderr, "fake stderr from open\n");
    fflush(stderr);
    opened++;
    return 0;
}

int ghidra_set_signature(const char *name, int ret, const int *kinds, int n) {
    (void)ret; (void)kinds;
    snprintf(last_sig, sizeof last_sig, "%s/%d", name, n);
    return 0;
}

int ghidra_set_context(const char *reg, long long value, unsigned long long lo, unsigned long long hi) {
    (void)reg; (void)value; (void)lo; (void)hi;
    context_calls++;
    return 0;
}

int ghidra_set_jumptable(unsigned long long at, unsigned long long start, const unsigned long long *t, int n) {
    (void)at; (void)start; (void)t;
    if (n > 0) jumptables++;
    return 0;
}

char *ghidra_decompile_addr(unsigned long long addr, const char *name) {
    if (addr == 0xdead) abort();
    if (addr == 0xbeef) for (;;) sleep(1);
    decompiles++;
    if (progress_cb) progress_cb("fake: halfway");
    char *out = malloc(512);
    snprintf(out, 512,
             "void %s(void)\n{\n  /* opened %d, sig %s, ctx %d, jt %d, calls %d, pid %d */\n"
             "  progress_note();\n}\n",
             name, opened, last_sig, context_calls, jumptables, decompiles, (int)getpid());
    return out;
}
