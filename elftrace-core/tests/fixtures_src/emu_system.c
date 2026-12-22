/* Fixture for tests/emulator_system_tests.rs: what a self-protecting library
 * asks of the system. Built without a libc; the imports stay undefined. */
typedef unsigned long word;
#define API __attribute__((visibility("default"), noinline))

extern int __cxa_guard_acquire(void *);
extern void __cxa_guard_release(void *);
extern int pthread_once(int *, void (*)(void));
extern int pthread_key_create(unsigned *, void *);
extern int pthread_setspecific(unsigned, const void *);
extern void *pthread_getspecific(unsigned);
extern void *mmap(void *, word, int, int, int, long);
extern int munmap(void *, word);
extern int mprotect(void *, word, int);
extern int open(const char *, int, ...);
extern int *__errno(void);
extern int usleep(unsigned);
extern long time(long *);
extern long syscall(long, ...);
extern char *strstr(const char *, const char *);
extern char *strdup(const char *);
extern char *strcat(char *, const char *);
extern long strtol(const char *, char **, int);
extern int raise(int);
extern int missing_function(void);

#if defined(__aarch64__)
#define NR_GETPID 172
#define NR_OPENAT 56
#define NR_MMAP 222
#define NR_UNKNOWN 999
static long raw(long number, long a, long b, long c, long d, long e, long f) {
    register long x8 __asm__("x8") = number;
    register long x0 __asm__("x0") = a;
    register long x1 __asm__("x1") = b;
    register long x2 __asm__("x2") = c;
    register long x3 __asm__("x3") = d;
    register long x4 __asm__("x4") = e;
    register long x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
    return x0;
}
#elif defined(__arm__)
#define NR_GETPID 20
#define NR_OPENAT 322
#define NR_MMAP 192
#define NR_UNKNOWN 999
__attribute__((naked, target("arm"))) static long raw(long number, long a, long b, long c, long d,
                                                      long e, long f) {
    __asm__("push {r4, r5, r7, lr}\n mov r7, r0\n mov r0, r1\n mov r1, r2\n mov r2, r3\n"
            "ldr r3, [sp, #16]\n ldr r4, [sp, #20]\n ldr r5, [sp, #24]\n svc #0\n"
            "pop {r4, r5, r7, pc}");
}
#elif defined(__x86_64__)
#define NR_GETPID 39
#define NR_OPENAT 257
#define NR_MMAP 9
#define NR_UNKNOWN 999
static long raw(long number, long a, long b, long c, long d, long e, long f) {
    register long r10 __asm__("r10") = d;
    register long r8 __asm__("r8") = e;
    register long r9 __asm__("r9") = f;
    long result;
    __asm__ volatile("syscall" : "=a"(result)
                     : "a"(number), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9)
                     : "rcx", "r11", "memory");
    return result;
}
#else
#define NR_GETPID 20
#define NR_OPENAT 295
#define NR_MMAP 192
#define NR_UNKNOWN 999
__attribute__((naked)) static long raw(long number, long a, long b, long c, long d, long e, long f) {
    __asm__("push %ebx\n push %esi\n push %edi\n push %ebp\n mov 20(%esp), %eax\n"
            "mov 24(%esp), %ebx\n mov 28(%esp), %ecx\n mov 32(%esp), %edx\n mov 36(%esp), %esi\n"
            "mov 40(%esp), %edi\n mov 44(%esp), %ebp\n int $0x80\n"
            "pop %ebp\n pop %edi\n pop %esi\n pop %ebx\n ret");
}
#endif

/* Any syscall with any arguments, repeated. */
API long any_syscall(long number, long a, long b, long c, long d, long e, long f, int times) {
    long result = 0;
    while (times-- > 0) result = raw(number, a, b, c, d, e, f);
    return result;
}

/* A static local is initialised once, by the first caller. */
static word guard[2];
static int guarded;
API int static_local(void) {
    int round;
    for (round = 0; round < 3; round++) {
        if (*(volatile char *)guard == 0 && __cxa_guard_acquire(guard)) {
            guarded += 41;
            __cxa_guard_release(guard);
        }
    }
    return guarded + 1;
}

static int once, once_runs;
static void init(void) { once_runs++; }
API int runs_once(void) {
    pthread_once(&once, init);
    pthread_once(&once, init);
    return once_runs;
}

API int thread_local_value(void) {
    unsigned a, b;
    pthread_key_create(&a, 0);
    pthread_key_create(&b, 0);
    pthread_setspecific(a, (void *)7);
    return a != b && pthread_getspecific(b) == 0 ? (int)(word)pthread_getspecific(a) : -1;
}

/* A packer's shape: get memory, decrypt a function into it, make it
 * executable, call it. The plain bytes return 42. */
#if defined(__aarch64__)
static const unsigned char code[] = {0x40 ^ 0x5a, 0x05 ^ 0x5a, 0x80 ^ 0x5a, 0x52 ^ 0x5a,
                                     0xc0 ^ 0x5a, 0x03 ^ 0x5a, 0x5f ^ 0x5a, 0xd6 ^ 0x5a};
#elif defined(__arm__)
static const unsigned char code[] = {0x2a ^ 0x5a, 0x00 ^ 0x5a, 0xa0 ^ 0x5a, 0xe3 ^ 0x5a,
                                     0x1e ^ 0x5a, 0xff ^ 0x5a, 0x2f ^ 0x5a, 0xe1 ^ 0x5a};
#else
static const unsigned char code[] = {0xb8 ^ 0x5a, 0x2a ^ 0x5a, 0x5a, 0x5a, 0x5a, 0xc3 ^ 0x5a};
#endif
static int unpack(unsigned char *at) {
    unsigned i;
    if ((word)at >= (word)-4096) return -1;
    for (i = 0; i < sizeof(code); i++) ((volatile unsigned char *)at)[i] = code[i] ^ 0x5a;
    if (mprotect(at, 4096, 5) != 0) return -2;
    return ((int (*)(void))at)();
}
API int unpacks_with_libc(void) { return unpack(mmap(0, 4096, 3, 0x22, -1, 0)); }
API int unpacks_with_syscalls(void) {
    return unpack((unsigned char *)raw(NR_MMAP, 0, 4096, 3, 0x22, -1, 0));
}

API int use_after_unmap(void) {
    volatile int *at = mmap(0, 4096, 3, 0x22, -1, 0);
    *at = 5;
    munmap((void *)at, 4096);
    return *at;
}

API long asks_the_system(void) {
    if (raw(NR_GETPID, 0, 0, 0, 0, 0, 0) != syscall(NR_GETPID)) return -100;
    if (raw(NR_UNKNOWN, 0, 0, 0, 0, 0, 0) != -38) return -101;
    return raw(NR_OPENAT, -100, (long)"/proc/self/maps", 0, 0, 0, 0);
}

API int opens_a_file(void) {
    int file = open("/proc/self/status", 0);
    return file == -1 ? *__errno() : -1;
}

API long time_passes(void) {
    long start = time(0);
    usleep(3000000);
    return time(0) - start;
}

static char text[32];
API long strings(void) {
    char *end;
    char *copy = strdup("key=-0x1fz");
    long value = strtol(strstr(copy, "=") + 1, &end, 0);
    strcat(text, "end:");
    strcat(text, end);
    return value;
}

API int kills_itself(void) {
    raise(9);
    return 1;
}

API int breaks(void) {
    __builtin_debugtrap();
    return 1;
}

/* Spins in memory of its own, where only the block hooks can stop it. */
API int count_to(int n) {
    volatile int i = 0;
    while (i < n) i++;
    return i;
}

/* JNI: store fields and read them back. */
typedef void **env_t;
#define CALL(type, slot, ...) ((type(*)(__VA_ARGS__))((*(void ***)env)[slot]))
API long Java_Sample_fields(env_t env, void *self) {
    void *cls = CALL(void *, 31, env_t, void *)(env, self);
    void *count = CALL(void *, 94, env_t, void *, const char *, const char *)(env, cls, "count", "I");
    void *total = CALL(void *, 94, env_t, void *, const char *, const char *)(env, cls, "total", "J");
    void *flag = CALL(void *, 94, env_t, void *, const char *, const char *)(env, cls, "flag", "B");
    void *unset = CALL(void *, 94, env_t, void *, const char *, const char *)(env, cls, "unset", "I");
    CALL(void, 109, env_t, void *, void *, int)(env, self, count, -5);
    CALL(void, 110, env_t, void *, void *, long long)(env, self, total, 0x1122334455667788LL);
    CALL(void, 106, env_t, void *, void *, signed char)(env, self, flag, -1);
    if (CALL(int, 100, env_t, void *, void *)(env, self, count) != -5) return -1;
    if (CALL(long long, 101, env_t, void *, void *)(env, self, total) != 0x1122334455667788LL) return -2;
    if (CALL(signed char, 97, env_t, void *, void *)(env, self, flag) != -1) return -3;
    if (CALL(int, 100, env_t, void *, void *)(env, self, unset) != 0) return -4;
    return 77;
}
#if !defined(__i386__)
API int Java_Sample_doubles(env_t env, void *self) {
    void *id = CALL(void *, 94, env_t, void *, const char *, const char *)(env, self, "ratio", "D");
    void *small = CALL(void *, 94, env_t, void *, const char *, const char *)(env, self, "part", "F");
    CALL(void, 112, env_t, void *, void *, double)(env, self, id, 2.5);
    CALL(void, 111, env_t, void *, void *, float)(env, self, small, 0.5f);
    return CALL(double, 103, env_t, void *, void *)(env, self, id) == 2.5 &&
           CALL(float, 102, env_t, void *, void *)(env, self, small) == 0.5f;
}
#endif
