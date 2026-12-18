/* Arguments past the register file (AAPCS64: past x7) travel on the stack, the
 * way a JNI native with more than eight parameters receives them. `tenth_arg`
 * returns only the two stack arguments, so the test fails if they were dropped
 * or written at the wrong offset. */
long stack_args(long a, long b, long c, long d, long e, long f, long g, long h,
                long i, long j) {
    (void)a;
    (void)b;
    (void)c;
    (void)d;
    (void)e;
    (void)f;
    (void)g;
    (void)h;
    return i * 1000 + j;
}
