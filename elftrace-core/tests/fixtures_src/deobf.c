/* Fixture of tests/deobf_tests.rs: one of each thing the deobfuscation scan
 * looks for. The test says what it must find in each function. */
extern int puts(const char *);
extern long ptrace(int request, ...);
extern int kill(int pid, int signal);

/* "hidden message", XORed with 0x5a. */
__attribute__((visibility("default"))) const char scrambled[] = "23>>?4z7?));=?";

__attribute__((noinline)) void xor_decrypt(unsigned char *buffer, unsigned long length) {
    for (unsigned long i = 0; i < length; i++) {
        buffer[i] ^= 0x5a;
    }
}

__attribute__((noinline)) void stack_bytes(void) {
    volatile char word[8];
    word[0] = 's';
    word[1] = 'e';
    word[2] = 'c';
    word[3] = 'r';
    word[4] = 'e';
    word[5] = 't';
    word[6] = '!';
    word[7] = 0;
    puts((const char *)word);
}

__attribute__((noinline)) void stack_word(void) {
    volatile unsigned long long word = 0x0021646c726f7721ULL; /* "!world!" */
    puts((const char *)&word);
}

__attribute__((noinline)) int anti_debug(void) {
    if (ptrace(0, 0, 0, 0) < 0) {
        kill(0, 9);
        return 1;
    }
    puts("/proc/self/status");
    return 0;
}

__attribute__((noinline)) long raw_ptrace(void) {
#if defined(__aarch64__)
    register long x0 __asm__("x0") = 0;
    register long x8 __asm__("x8");
    __asm__ volatile("mov x8, #117\n\tsvc #0" : "+r"(x0), "=r"(x8) : : "memory");
    return x0;
#elif defined(__x86_64__)
    long result;
    __asm__ volatile("mov $101, %%eax\n\tsyscall" : "=a"(result) : : "rcx", "r11", "memory");
    return result;
#else
    register long r0 __asm__("r0") = 0;
    __asm__ volatile("push {r7}\n\tmov r7, #26\n\tsvc #0\n\tpop {r7}" : "+r"(r0) : : "memory");
    return r0;
#endif
}

/* A branch that goes nowhere, as bogus control flow leaves behind. */
__attribute__((noinline)) int bogus_flow(int x) {
#if defined(__x86_64__)
    __asm__ volatile("jmp 1f\n1:");
#else
    __asm__ volatile("b 1f\n1:");
#endif
    return x + 1;
}

__attribute__((noinline)) void trap_if(int x) {
    if (x == 42) {
        __builtin_trap();
    }
}

__attribute__((visibility("default"))) int entry(int x) {
    unsigned char buffer[sizeof(scrambled)];
    for (unsigned long i = 0; i < sizeof(scrambled); i++) {
        buffer[i] = (unsigned char)scrambled[i];
    }
    xor_decrypt(buffer, sizeof(scrambled) - 1);
    puts((const char *)buffer);
    stack_bytes();
    stack_word();
    trap_if(x);
    return anti_debug() + (int)raw_ptrace() + bogus_flow(x);
}
