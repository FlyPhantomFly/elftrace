/* Fixture for tests/emulator_tests.rs: the printf family served over guest
 * memory. Built by build-print.sh (arm64 and x86-64); keep the exported names
 * and behaviour in step with the assertions there. */
extern void *malloc(unsigned long);
extern int printf(const char *, ...);
extern int snprintf(char *, unsigned long, const char *, ...);
extern int vsnprintf(char *, unsigned long, const char *, __builtin_va_list);

char g_buf[64];

/* Returns the character count and leaves the text in g_buf. The hash stays
 * 32-bit so it reads the same on every target. */
static unsigned hash_of(const char *p, int n) {
    unsigned h = 0;
    int i;
    for (i = 0; i < n; i++) {
        h = h * 31u + (unsigned char)p[i];
    }
    return h * 100u + (unsigned)n;
}

int emu_printf_line(void) {
    return printf("n=%d hex=%x s=%s neg=%d\n", 42, 0xbeef, "ok", -7);
}

long emu_snprintf_hash(void) {
    char *p = (char *)malloc(64);
    int n = snprintf(p, 64, "%d/%s/%x", 5, "ab", 255);
    return hash_of(p, n);
}

long emu_snprintf_capped(void) {
    char *p = (char *)malloc(8);
    int n = snprintf(p, 4, "abcdef");
    return n * 1000 + p[0] + p[1] + p[2] + (p[3] == 0 ? 1 : 0);
}

static int fmt_into(char *buf, unsigned long cap, const char *fmt, ...) {
    __builtin_va_list ap;
    __builtin_va_start(ap, fmt);
    int n = vsnprintf(buf, cap, fmt, ap);
    __builtin_va_end(ap);
    return n;
}

long emu_vsnprintf_hash(void) {
    int n = fmt_into(g_buf, 64, "%d|%s|%c", 12, "ok", 'Z');
    return hash_of(g_buf, n);
}

/* Non-ASCII must reach the guest as the bytes it came in as, not re-encoded. */
long emu_snprintf_bytes(void) {
    char *p = (char *)malloc(16);
    int n = snprintf(p, 16, "%s", "\xc3\xa9");
    return n * 1000 + (unsigned char)p[0] * 256 + (unsigned char)p[1];
}

/* A width of a billion must not turn into a billion-byte buffer. */
long emu_snprintf_huge(void) {
    char *p = (char *)malloc(8);
    return snprintf(p, 8, "%1000000000d", 1);
}

/* Doubles arrive in the vector bank (arm64, x86-64) or as stack word pairs
 * (arm32, i386). */
long emu_snprintf_float(void) {
    char *p = (char *)malloc(64);
    int n = snprintf(p, 64, "%.3f|%e|%g", 1.5, 2.5, 0.0001);
    return hash_of(p, n);
}

long emu_vsnprintf_float(void) {
    int n = fmt_into(g_buf, 64, "%.2f/%.1e/%g", -3.25, 1234.0, 100000.0);
    return hash_of(g_buf, n);
}

long emu_vsnprintf_f(void) {
    int n = fmt_into(g_buf, 64, "%.2f", -3.25);
    return hash_of(g_buf, n);
}

long emu_vsnprintf_e(void) {
    int n = fmt_into(g_buf, 64, "%.1e", 1234.0);
    return hash_of(g_buf, n);
}

long emu_vsnprintf_g(void) {
    int n = fmt_into(g_buf, 64, "%g", 100000.0);
    return hash_of(g_buf, n);
}

void emu_printf_float(void) {
    printf("f=%.1f g=%g\n", 2.25, 1500.0);
}
