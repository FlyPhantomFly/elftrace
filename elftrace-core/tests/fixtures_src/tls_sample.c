/* Fixture for tests/emulator_tests.rs: a read through the thread pointer, the
 * way a stack protector's prologue reaches its canary (tpidr_el0+40 on arm64,
 * %fs:0x28 on x86-64). Built by build-tls.sh; keep the exported names and
 * behaviour in step with the assertions there. The emulator maps a zeroed
 * thread-local block, so both functions return 0 when the read lands. */
long emu_tls_canary(void) {
#if defined(__aarch64__)
    unsigned long tp;
    __asm__ volatile("mrs %0, tpidr_el0" : "=r"(tp));
    return *(volatile unsigned long *)(tp + 40);
#elif defined(__arm__)
    unsigned long tp;
    __asm__ volatile("mrc p15, 0, %0, c13, c0, 3" : "=r"(tp));
    return *(volatile unsigned long *)(tp + 40);
#elif defined(__x86_64__)
    unsigned long guard;
    __asm__ volatile("movq %%fs:0x28, %0" : "=r"(guard));
    return (long)guard;
#elif defined(__i386__)
    unsigned long guard;
    __asm__ volatile("movl %%gs:0x28, %0" : "=r"(guard));
    return (long)guard;
#else
    return -1;
#endif
}
