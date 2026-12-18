/* ARM32 NEON: the emulator must decode and execute a vector add and a vector
 * load, not just scalar VFP. Built for armeabi-v7a with -mfpu=neon. */
typedef unsigned v2u64 __attribute__((vector_size(16)));

v2u64 neon_add(v2u64 a, v2u64 b) {
    v2u64 r = a + b;
    r += (v2u64){0, 1};
    return r;
}

unsigned neon_load(const unsigned *p) {
    unsigned out[4];
    __builtin_memcpy(out, p, sizeof out);
    return out[0] + out[1] + out[2] + out[3];
}
