/* Diff fixture v2: the counterpart of diff_v1.c. diff_changed no longer calls
 * the helper, diff_string uses a different literal, diff_removed is gone and
 * diff_added appears. */
#define KEEP __attribute__((noinline, used, visibility("default")))

KEEP int diff_helper(int x) { return x + 3; }

KEEP int diff_same(int x) {
    volatile int v = x;
    return v + 1;
}

KEEP int diff_changed(int x) {
    volatile int v = x;
    return v + 2;
}

KEEP const char *diff_string(void) { return "after"; }

KEEP int diff_added(int x) {
    volatile int v = x;
    return v + 13;
}
