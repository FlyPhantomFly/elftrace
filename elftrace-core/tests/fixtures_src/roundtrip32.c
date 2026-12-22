/* Leaf functions of two int32_t arguments; see tests/roundtrip_tests.rs. */
#include <stdint.h>
typedef int32_t i32; typedef uint32_t u32;
#define F __attribute__((noinline, visibility("default")))
F i32 rt_add_shift(i32 a, i32 b) { return a + (b << 3); }
F i32 rt_sub_shift(i32 a, i32 b) { return a - (b >> 2); }
F i32 rt_or_shift_u(i32 a, i32 b) { return a | (i32)((u32)b >> 5); }
F i32 rt_lt_s(i32 a, i32 b) { return a < b; }
F i32 rt_lt_u(i32 a, i32 b) { return (u32)a < (u32)b; }
F i32 rt_le_s(i32 a, i32 b) { return a <= b; }
F i32 rt_max(i32 a, i32 b) { return a > b ? a : b; }
F i32 rt_min_u(i32 a, i32 b) { return (u32)a < (u32)b ? a : b; }
F i32 rt_abs(i32 a, i32 b) { return (a < 0 ? -a : a) + b; }
F i32 rt_mask_zero(i32 a, i32 b) { i32 m = a & b; return m ? m : 5; }
F i32 rt_count_down(i32 a, i32 b) { i32 n = (a & 15) + 1, s = b; do { s = s * 3 + n; __asm__("" : "+r"(s)); } while (--n); return s; }
F i32 rt_count_up(i32 a, i32 b) { i32 s = b; for (i32 i = 0; i < (a & 15); i++) { s ^= i + s * 5; __asm__("" : "+r"(s)); } return s; }
F i32 rt_const(i32 a, i32 b) { return (a ^ 0x12345678) + b; }
F i32 rt_sext8(i32 a, i32 b) { return (int8_t)a + b; }
F i32 rt_sext16(i32 a, i32 b) { return (int16_t)a - b; }
F i32 rt_zext8(i32 a, i32 b) { return (uint8_t)a * b; }
F i32 rt_field(i32 a, i32 b) { return ((a >> 7) & 0x1f) + b; }
F i32 rt_sfield(i32 a, i32 b) { return (i32)((u32)a << 10) >> 20 ^ b; }
F i32 rt_rot(i32 a, i32 b) { return (i32)(((u32)a >> 13) | ((u32)a << 19)) + b; }
F i32 rt_not(i32 a, i32 b) { return ~a | b; }
F i32 rt_bic(i32 a, i32 b) { return a & ~b; }
F i32 rt_shr_u(i32 a, i32 b) { return (i32)((u32)a >> 3) + b; }
F i32 rt_mul_sub(i32 a, i32 b) { return a - b * 7; }
F i32 rt_and_or(i32 a, i32 b) { return (a > 3 && b < 9) ? 11 : 22; }
F i32 rt_range(i32 a, i32 b) { return (a >= 10 && a <= 20) ? b : 0; }
F i32 rt_nested(i32 a, i32 b) { if (a > b) { if (a > 100) return 1; return 2; } if (b == 5) return 3; return a - b; }
F i32 rt_tern_chain(i32 a, i32 b) { return a < 0 ? -1 : a == 0 ? 0 : b; }
F i32 rt_bit_test(i32 a, i32 b) { if (a & 0x400) return b; return a; }
F i32 rt_reverse_sub(i32 a, i32 b) { return 100 - a - b; }
F i32 rt_saturate(i32 a, i32 b) { i32 v = a + (b >> 4); if (v < 0) v = 0; if (v > 255) v = 255; return v; }
F i32 rt_char_class(i32 a, i32 b) { u32 c = (u32)a & 0xff; return (c - '0' < 10u || (c | 32) - 'a' < 26u) ? b : -1; }
F i32 rt_or_chain(i32 a, i32 b) { return a == 1 || a == 7 || b == 20 ? 5 : 6; }
F i32 rt_sign_only(i32 a, i32 b) { return a < 0 ? b : 1; }
F i32 rt_popcount(i32 a, i32 b) { u32 x = (u32)a; i32 n = 0; while (x) { x &= x - 1; n++; __asm__("" : "+r"(n)); } return n + b; }
/* Too many live values for the registers: saved registers and a stack frame. */
F i32 rt_pressure(i32 a, i32 b) {
    i32 v[14];
    for (int i = 0; i < 14; i++) v[i] = (a ^ i) * (b + i);
    __asm__("" : : "r"(v) : "memory");
    i32 c = v[0] + v[7], d = v[1] ^ v[8], e = v[2] - v[9], f = v[3] | v[10], g = v[4] & v[11],
        h = v[5] + b, k = v[6] * 3, m = a - v[12], n = v[13];
    for (int i = 0; i < 3; i++) {
        c += d; d ^= e; e -= f; f += g; g ^= h; h += k; k -= m; m ^= n; n += c;
        __asm__("" : "+r"(c));
    }
    return c ^ (d + e) ^ (f - g) ^ (h + k * 5) ^ (m - n) ^ a ^ b;
}
F i32 rt_array(i32 a, i32 b) {
    volatile i32 v[4] = {a, b, a + b, a - b};
    return v[b & 3] * 2 + v[a & 3];
}
