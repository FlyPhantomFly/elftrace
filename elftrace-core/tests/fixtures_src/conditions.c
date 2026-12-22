/* Small functions whose meaning hangs on reading one flag the right way. */
#define E __attribute__((visibility("default"), noinline))

E int is_zero(int a) { return a == 0; }
E int is_set(int a) { return a != 0; }
E int bit_clear(int a) { return (a & 4) == 0; }
E int bit_set(int a) { return (a & 4) != 0; }
E int choose(int a, int *out) {
    if (a == 0) {
        *out = 7;
        return 1;
    }
    *out = 9;
    return 2;
}
E int call_pointer(int (*f)(int), int x) { return f(x) + 1; }
E unsigned mask(unsigned a, unsigned b) { return a & ~b; }
