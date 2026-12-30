/* Bogus control flow by hand, the way Obfuscator-LLVM leaves it: a test of
 * globals that always goes one way, and code that never runs on the other side.
 * Beside them, tests that only look like it and have to be left alone.
 *
 * bogus_<arch>_<level>.so, for tests/bogus_tests.rs. */

#define READ(v) (*(volatile int *)&(v))
/* Both halves are computed, as the obfuscator's `or` is. */
#define OPAQUE(a, b) ((READ(b) < 10) | (((READ(a) * (READ(a) - 1)) & 1) == 0))

int x, y; /* never written */
int flag; /* written by set_flag */
int kept; /* its address goes to another library */
int pointed; /* written only through the pointer below */
int *at_pointed = &pointed;
static int hidden_x, hidden_y; /* never written, and not exported */
volatile int sink;

extern void take(int *where);

__attribute__((noinline)) static int junk(int a) {
    sink ^= a;
    return a * 31 + 7;
}

int opaque_once(int a) {
    if (OPAQUE(x, y))
        sink = a + 1;
    else
        sink = junk(a);
    return sink;
}

/* The test is met again on every round. */
int opaque_loop(int n) {
    int total = 0;
    for (int i = 0; i < (n & 31); i++) {
        if (OPAQUE(x, y))
            total += i;
        else
            total = junk(total);
        sink = total;
    }
    return total;
}

int opaque_hidden(int a) {
    if (OPAQUE(hidden_x, hidden_y))
        return a * 3;
    return junk(a);
}

void set_flag(int v) { flag = v; }

int reads_flag(int a) {
    if (READ(flag) < 10)
        return a + 2;
    return junk(a);
}

void hand_out(void) { take(&kept); }

int reads_kept(int a) {
    if (READ(kept) < 10)
        return a + 3;
    return junk(a);
}

void store_through(int v) { *at_pointed = v; }

int reads_pointed(int a) {
    if (READ(pointed) < 10)
        return a + 6;
    return junk(a);
}

/* Changed only in ways that are easy to miss. */
static int counted_up, swapped, slots[4];

void count_up(void) { __atomic_fetch_add(&counted_up, 1, __ATOMIC_SEQ_CST); }
int swap_in(int v) { return __atomic_exchange_n(&swapped, v, __ATOMIC_ACQ_REL); }
void store_at(int i, int v) { slots[i] = v; }

int reads_counter(int a) {
    if (READ(counted_up) < 10)
        return a + 7;
    return junk(a);
}

int reads_swapped(int a) {
    if (READ(swapped) < 10)
        return a + 8;
    return junk(a);
}

int reads_slot(int a) {
    if (READ(slots[2]) < 10)
        return a + 9;
    return junk(a);
}

/* A test of the argument: nothing fixed about it. */
int plain(int a) {
    if (a < 10)
        return a + 4;
    return junk(a);
}
