/* Fixture for tests/emulator_tests.rs: allocator imports that the emulator
 * services from its own bump heap. Built for arm64 and x86-64 by build-heap.sh;
 * keep the exported names and behaviour in step with the assertions there. */
extern void *malloc(unsigned long n);
extern void *calloc(unsigned long n, unsigned long size);
extern void *realloc(void *p, unsigned long n);
extern void free(void *p);

int emu_alloc_write(int n) {
    char *p = (char *)malloc((unsigned long)n);
    int sum;
    if (!p) {
        return -1;
    }
    p[0] = 7;
    p[n - 1] = 9;
    sum = p[0] + p[n - 1];
    free(p);
    return sum;
}

int emu_alloc_too_big(void) {
    void *p = malloc(0x40000000UL);
    return p ? 1 : 0;
}

int emu_calloc_zero(int n) {
    unsigned char *p = (unsigned char *)calloc((unsigned long)n, 1);
    if (!p) {
        return -1;
    }
    return p[0] + p[n - 1];
}

int emu_realloc_keeps(int n) {
    char *p = (char *)malloc((unsigned long)n);
    char *q;
    if (!p) {
        return -1;
    }
    p[0] = 5;
    q = (char *)realloc(p, (unsigned long)(n * 2));
    if (!q) {
        return -2;
    }
    return q[0];
}

extern void *memcpy(void *dst, const void *src, unsigned long n);
extern void *memset(void *dst, int c, unsigned long n);
extern void *memchr(const void *s, int c, unsigned long n);
extern unsigned long strlen(const char *s);
extern int strcmp(const char *a, const char *b);
extern char *strncpy(char *dst, const char *src, unsigned long n);

static const char emu_text[] = "emulate";

int emu_memcpy_roundtrip(void) {
    char src[8];
    char dst[8];
    int i;
    for (i = 0; i < 8; i++) {
        src[i] = (char)(i + 1);
    }
    memcpy(dst, src, 8);
    return dst[0] + dst[7];
}

int emu_memset_fill(void) {
    char block[16];
    memset(block, 3, 16);
    return block[0] + block[15];
}

int emu_strlen_of_text(void) { return (int)strlen(emu_text); }

int emu_strcmp_order(void) { return strcmp("abc", "abd"); }

int emu_memchr_finds(void) {
    const char *hit = (const char *)memchr(emu_text, 'a', 7);
    return hit ? (int)(hit - emu_text) : -1;
}

/* A C++-shaped object for the construct-then-call path: the names are the
 * Itanium manglings g++ gives `struct EmuThing { EmuThing(); int value(); }`.
 * Like a real constructor it builds in the this/self its caller allocated. */
struct emu_thing {
    int value;
    int pad;
    int *tagged;
};

void *emu_thing_ctor(struct emu_thing *self) __asm__("_ZN8EmuThingC1Ev");
int emu_thing_value(struct emu_thing *self) __asm__("_ZN8EmuThing5valueEv");

void *emu_thing_ctor(struct emu_thing *self) {
    if (!self) {
        return 0;
    }
    self->value = 40;
    self->pad = 0;
    self->tagged = (int *)malloc(4);
    if (self->tagged) {
        *self->tagged = 2;
    }
    return self;
}

int emu_thing_value(struct emu_thing *self) {
    if (!self) {
        return -1;
    }
    return self->value + (self->tagged ? *self->tagged : 0);
}

int emu_strncpy_pad(void) {
    char block[8];
    strncpy(block, "hi", 8);
    return block[0] + block[1] + block[2];
}
