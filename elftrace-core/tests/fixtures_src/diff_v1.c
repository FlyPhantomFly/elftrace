/* Diff fixture v1: a function that stays byte-identical, one whose call set
 * changes, one whose string changes, and one that disappears in v2. Built by
 * build-diff.sh with -fno-ipa-icf so identical bodies are not folded. */
#define KEEP __attribute__((noinline, used, visibility("default")))

KEEP int diff_helper(int x) { return x + 3; }

KEEP int diff_same(int x) {
    volatile int v = x;
    return v + 1;
}

KEEP int diff_changed(int x) { return diff_helper(x + 1); }

KEEP const char *diff_string(void) { return "before"; }

KEEP int diff_removed(int x) {
    volatile int v = x;
    return v + 11;
}
