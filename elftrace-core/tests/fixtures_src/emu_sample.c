/* Fixture for tests/emulator_tests.rs: a tiny arm64-v8a shared object with no
 * libc dependency, built by build.sh. Keep the exported names and behaviour in
 * step with the assertions there. */
extern int emu_import_add(int a, int b);
extern unsigned long emu_import_len(const char *s);

int emu_add(int a, int b) { return a + b; }

int emu_call_import(int a, int b) { return emu_import_add(a, b) + 7; }

unsigned long emu_len(const char *s) { return emu_import_len(s); }

int emu_first_char(const char *s) { return s[0]; }

const char *emu_hello(void) { return "hello from emu"; }

int emu_fill(char *buf, int n) {
    int i;
    for (i = 0; i < n; i++) {
        buf[i] = (char)('A' + (i % 26));
    }
    buf[n] = 0;
    return n;
}

/* A named .bss block, so a test can point output_from at an image address
 * instead of going through the input buffer. */
char emu_scratch[16];

char *emu_fill_scratch(void) {
    emu_fill(emu_scratch, 5);
    return emu_scratch;
}
